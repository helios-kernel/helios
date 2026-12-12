extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::fmt;
use core::hash::Hasher;
use core::mem::MaybeUninit;

use arrayvec::ArrayVec;
use bytes::{Bytes, BytesMut};
use heapless::Deque;
use heapless::binary_heap::{BinaryHeap, Min};
use siphasher::sip::SipHasher24;

use crate::address::lifetime_deadline;
use crate::icmp_rate::IcmpRateLimit;
use crate::index::{IndexKey, SocketIndex};
use crate::secret::{KeyDomain, SipKey, StackSecret, write_address, write_endpoint};
use crate::{
    AddressLifetimes, AdvertisedAddress, ArpOperation, ArpPacket, BbrV3, CongestionControl,
    DEFAULT_POLL_BUDGET, DhcpDnsServers, EthernetAddress, EthernetFrame, EthernetProtocol,
    Icmpv4DestinationUnreachableCode, Icmpv4Echo, Icmpv4Packet, Icmpv6DestinationUnreachableCode,
    Icmpv6Echo, Icmpv6Packet, IpAddress, IpCidr, Ipv4Address, Ipv4Cidr, Ipv4Packet, Ipv6Address,
    Ipv6AddressEntry, Ipv6Cidr, Ipv6DnsServers, Ipv6Packet, Ipv6RouterConfiguration, Ipv6Scope,
    NdpOptions, NeighborDiscovery, PacketBuffer, RxChecksumReport, RxFrame, RxFrameOffload,
    SegmentationOffload, StackError, TcpCloseAction, TcpCloseKind, TcpEndpoint, TcpFlags,
    TcpHeader, TcpHeaderOptions, TcpPacket, TcpReceiveBuffer, TcpReceiveCounters,
    TcpReceiveDiagnostics, TcpSegmentBudget, TcpSocket, TcpState, TcpTransmitSegment,
    TransportChecksum, TxChecksum, TxFrameRef, TxSegmentation, UdpPacket, icmpv6_checksum_valid,
    interpret_router_advertisement, ipv4_checksum, partial_transport_checksum_completes,
    tcp_checksum_valid, udp_checksum_valid,
};

pub const MAX_ROUTES: usize = 32;
pub const MAX_NEIGHBORS: usize = 128;
pub const MAX_OUTBOUND_FRAMES: usize = 32;
pub const MAX_UDP_RX: usize = 64;
/// Echo exchanges remembered: requests sent and not yet answered, so a
/// reply or an ICMP error quoting one can be told from a forgery, and
/// answers kept until a waiter claims them.
///
/// A ping has one request outstanding at a time, so this only has to
/// absorb the requests an abandoned candidate left behind and the
/// replies that raced past their waiter's deadline. The oldest
/// exchange is forgotten once the table fills.
pub const MAX_ICMP_ECHO_EXCHANGES: usize = 8;
/// Next hops whose address resolution one stack paces at once: one per
/// entry the neighbor cache holds, since a resolution under way ends in
/// an entry there. A record is displaced only once its last request is
/// a full interval old, so this is also the most requests one stack puts
/// on the wire per interval.
const MAX_PENDING_RESOLUTIONS: usize = MAX_NEIGHBORS;
/// The time between two requests for the same address: RFC 1122 section
/// 2.3.2.1 asks for at most one ARP request per second per destination,
/// and RFC 4861 section 10 sets RETRANS_TIMER to 1000 ms.
const ADDRESS_RESOLUTION_RETRANSMIT_NANOS: u64 = 1_000_000_000;
/// Requests sent for one address before resolution is given up on.
/// RFC 4861 section 10 sets MAX_MULTICAST_SOLICIT to 3; RFC 1122 section
/// 2.3.2.1 asks only for a small bound, and ARP takes the same one.
const ADDRESS_RESOLUTION_MAX_REQUESTS: u8 = 3;
pub const MAX_UDP_SOCKETS: usize = 256;
pub const MAX_UDP_ERROR_QUEUE: usize = 64;
const MAX_UDP_ERROR_PAYLOAD_BYTES: usize = 1280;
pub const IFINDEX_LO: u32 = 1;
pub const IFINDEX_ETH0: u32 = 2;
pub const MAX_IPV4_MULTICAST_MEMBERSHIPS: usize = 64;
pub const MAX_PATH_MTU_ENTRIES: usize = 128;
pub const MAX_IPV4_REASSEMBLY_ENTRIES: usize = 32;
pub const MAX_IPV4_REASSEMBLY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_IPV4_REASSEMBLY_FRAGMENTS: usize = 8192;
/// Minimum IPv4 link MTU (RFC 791 section 3.2): used for interface MTU
/// validation, not as the floor for path MTU reductions.
const IPV4_MINIMUM_LINK_MTU: usize = 68;
/// Practical floor an IPv4 path MTU reduction may reach: 512 bytes of
/// payload plus 20-byte IPv4 and 20-byte TCP headers, matching Linux's
/// default `net.ipv4.route.min_pmtu`, rather than RFC 791 section 3.2's
/// 68-byte link minimum.
const IPV4_MINIMUM_PATH_MTU: usize = 552;
/// Minimum IPv6 link MTU (RFC 8200 section 5, RFC 8201 section 4).
const IPV6_MINIMUM_LINK_MTU: usize = 1280;
/// How long a learned path MTU reduction stands before expiring back to
/// the interface MTU so the path can be re-probed. RFC 1191 section 6.3
/// and RFC 8201 section 5.3 set a 5-minute floor and recommend 10 minutes.
const PATH_MTU_AGE_NANOS: u64 = 10 * 60 * 1_000_000_000;
const MINIMUM_INTERFACE_FRAME_MTU: usize = 14 + IPV4_MINIMUM_LINK_MTU;
const IPV4_MAX_HEADER_LEN: usize = 60;
const IPV4_FRAGMENT_BLOCK_SIZE: usize = 8;
const IPV4_MAX_FRAGMENT_BLOCKS: u16 = 8191;
const IPV4_MAX_REASSEMBLED_PACKET_LEN: usize = u16::MAX as usize;
const IPV4_MAX_REASSEMBLED_PAYLOAD_LEN: usize =
    IPV4_MAX_REASSEMBLED_PACKET_LEN - Ipv4Packet::MIN_HEADER_LEN;
const IPV4_REASSEMBLY_TIMEOUT_NANOS: u64 = 30_000_000_000;
/// What one cached fragment costs beyond its payload: the record the entry
/// keeps for it. Charged against [`MAX_IPV4_REASSEMBLY_BYTES`] so a flood of
/// tiny fragments is bounded by the budget in count as well as in bytes.
const IPV4_FRAGMENT_BOOKKEEPING_BYTES: usize = core::mem::size_of::<Ipv4Fragment>();
// Keep common small application datagrams out of the heap without moving a
// large inline block through the bounded receive queue.
// The previous path allocated one `Bytes` object per received UDP packet;
// divan showed `udp_receive_and_take/64` spending 64 allocations / 2.112 KiB.
// After this inline payload path, the same benchmark has zero measured
// allocations and moved 8.567 us -> 8.249 us; the mixed-port tail case moved
// 19.31 us -> 8.416 us because rotation no longer moves ref-counted payloads.
const UDP_INLINE_PAYLOAD_BYTES: usize = 128;
pub const MAX_TCP_SOCKETS: usize = 256;
pub const MAX_TCP_ACCEPT: usize = MAX_TCP_SOCKETS;
/// Capacity of the half-open table: connections a listener has answered with
/// a SYN-ACK and whose handshake has not completed.
///
/// One listener's backlog is at most [`MAX_TCP_ACCEPT`] and the stack holds at
/// most [`MAX_TCP_SOCKETS`] listeners, so the half-open population the
/// listeners are allowed in total can exceed any fixed table. The table is
/// sized for the largest single backlog, so a listener at the largest
/// backlog it may ask for can still hold all of it half-open, and the
/// listeners beyond that share it by eviction: a full table gives up the
/// oldest entry of the listener holding the most (see
/// `Stack::receive_tcp`). Spoofed SYNs therefore never cost more than this
/// many entries, none of which is a slot in the socket slab.
const MAX_TCP_HALF_OPEN: usize = MAX_TCP_ACCEPT;
/// Socket indices the stack addresses: the slab's `0..MAX_TCP_SOCKETS`,
/// then the half-open table's. Only the slab's indices ever become a
/// [`SocketId`]; the half-open range exists so that timers, demultiplexing
/// and the drive loop serve both through the same code. A full half-open
/// table therefore at most doubles the drive loop's walk and the endpoint
/// index's population, and the index and the timer heap are sized for it.
const MAX_TCP_SOCKET_INDICES: usize = MAX_TCP_SOCKETS + MAX_TCP_HALF_OPEN;
pub const DEFAULT_TCP_LISTEN_BACKLOG: TcpListenBacklog = TcpListenBacklog::new(128);
// Allocate TCP sockets in small slab chunks rather than one heap object per
// socket. Local divan `tcp_listen_many/64` moved from 64 allocations and
// 8.347 us median to 8 allocations and 8.033 us; chunk=4 measured worse at
// 16 allocations and 8.441 us.
const TCP_SOCKET_SLAB_CHUNK_SLOTS: usize = 8;
const TCP_SOCKET_SLAB_CHUNKS: usize = MAX_TCP_SOCKET_INDICES / TCP_SOCKET_SLAB_CHUNK_SLOTS;
// Keep the first chunk inline so the common first TCP listen/connect path does
// not allocate. Local divan moved `tcp_first_listen` from 8.868 us with one
// 3.776 KiB allocation to 5.915 us with no measured allocation; `tcp_listen_many/64`
// dropped one chunk allocation as well.
const TCP_SOCKET_HEAP_SLAB_CHUNKS: usize = TCP_SOCKET_SLAB_CHUNKS - 1;
const TCP_ENDPOINT_INDEX_SLOTS: usize = MAX_TCP_SOCKET_INDICES * 2;
const TCP_LISTENER_INDEX_SLOTS: usize = MAX_TCP_SOCKETS * 2;
const UDP_BINDING_INDEX_SLOTS: usize = MAX_UDP_SOCKETS * 2;
const MAX_TCP_TIMER_ENTRIES: usize = MAX_TCP_SOCKET_INDICES * 4;
const _: () = assert!(MAX_TCP_SOCKETS.is_multiple_of(TCP_SOCKET_SLAB_CHUNK_SLOTS));
const _: () = assert!(MAX_TCP_HALF_OPEN.is_multiple_of(TCP_SOCKET_SLAB_CHUNK_SLOTS));

/// Whether `index` addresses the half-open table rather than the socket slab.
const fn is_tcp_half_open_index(index: usize) -> bool {
    index >= MAX_TCP_SOCKETS
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct StackInstant {
    nanos: u64,
}

impl StackInstant {
    pub const fn from_nanos(nanos: u64) -> Self {
        Self { nanos }
    }

    pub const fn nanos(self) -> u64 {
        self.nanos
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackConfig {
    pub mac: EthernetAddress,
    pub mtu: usize,
    pub rx_budget: usize,
    pub rx_checksum_offload: RxChecksumOffload,
    /// The per-boot secret the stack's keyed functions (the initial
    /// sequence number function of RFC 6528 and the socket indexes' hash)
    /// derive their keys from. The embedding kernel draws it once and
    /// gives every stack the same value.
    pub secret: StackSecret,
    /// Seed TCP/UDP transmit checksums with the pseudo-header sum and
    /// let the device finish them; enabled by the embedding kernel only
    /// when the interface negotiated transmit checksum offload.
    pub tx_checksum_offload: bool,
    /// The interface's DMA can read borrowed packet bytes, so bulk TCP
    /// data leaves as a scatter frame: headers in the packet buffer,
    /// payload attached as the refcounted bytes the socket already
    /// holds, and the device reading them in place until it completes
    /// the descriptor.
    ///
    /// This is a device property the embedding kernel copies out of
    /// [`InterfaceCapabilities::direct_tx_dma`](crate::InterfaceCapabilities),
    /// not a policy knob: a device that can read borrowed bytes has no
    /// reason to be handed a copy. Scatter framing also needs
    /// `tx_checksum_offload`, because the device finishes the transport
    /// checksum over bytes the stack never assembled.
    pub direct_tx_dma: bool,
    /// Segmentation offload the embedding kernel enabled for this
    /// interface.
    ///
    /// With a TCP segmentation family on, the send path coalesces the
    /// MSS-sized segments it would have emitted one at a time into a
    /// single oversized frame carrying
    /// [`TxSegmentation`](crate::TxSegmentation) metadata, and the
    /// device splits it back up. This is a framing decision taken at
    /// transmit time only: the socket's in-flight queue still holds one
    /// record per MSS-sized segment, so retransmission, SACK, and loss
    /// recovery address exactly the segments the peer sees.
    pub segmentation: SegmentationOffload,
}

/// Byte offset of the checksum field inside a TCP header.
const TCP_CHECKSUM_FIELD_OFFSET: u16 = 16;
/// Minimum payload for the scatter transmit path; smaller segments copy
/// faster than the extra descriptor costs.
const TCP_SCATTER_MIN_PAYLOAD_BYTES: usize = 512;

/// The transport-layer half of an outgoing UDP datagram: everything
/// about it that does not depend on the address family, so that one
/// value travels from the send entry point down to the encoder.
#[derive(Clone, Copy)]
pub struct UdpEgress<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub payload: &'a [u8],
    pub hop_limit: u8,
}

/// The transport-layer half of an outgoing TCP segment, the TCP
/// counterpart of [`UdpEgress`].
#[derive(Clone, Copy)]
struct TcpEgress<'a> {
    header: TcpHeader,
    options: TcpHeaderOptions,
    payload: TcpTxPayload<'a>,
    hop_limit: u8,
}

/// The link- and network-layer addresses one outgoing frame is stamped
/// with. The two are always chosen together — the next hop's MAC is
/// resolved from the network destination — so they travel together.
#[derive(Clone, Copy)]
struct FramePath<A> {
    destination_mac: EthernetAddress,
    local_mac: EthernetAddress,
    source: A,
    destination: A,
}

/// Where a TCP segment leaves for: the next hop's link-layer address, or
/// the instant the next request for it may go out.
#[derive(Clone, Copy, Debug)]
enum TcpLink {
    Resolved(EthernetAddress),
    Unresolved { next_request_at: StackInstant },
}

/// What [`Stack::queue_tcp`] did with a segment.
#[derive(Clone, Copy, Debug)]
enum TcpQueued {
    /// The segment is in the outbound queue.
    Queued,
    /// The next hop has no link-layer address yet, so the segment was
    /// not queued; the next request for it may go out at
    /// `next_request_at`.
    Held { next_request_at: StackInstant },
}

impl TcpQueued {
    fn is_queued(self) -> bool {
        matches!(self, Self::Queued)
    }
}

/// How a queued TCP segment carries its payload to the frame encoders.
#[derive(Clone, Copy)]
enum TcpTxPayload<'a> {
    /// Payload bytes are copied into the packet buffer.
    Flat(&'a [u8]),
    /// Payload stays in its refcounted buffer and is attached to the
    /// frame for in-place device reads.
    Scatter(&'a Bytes),
    /// Several MSS-sized wire segments coalesced into one buffer for
    /// the device to split. Always scatter: an oversized burst does not
    /// fit a packet buffer.
    Segmented {
        payload: &'a Bytes,
        segment_bytes: u16,
    },
}

impl TcpTxPayload<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Flat(bytes) => bytes.len(),
            Self::Scatter(bytes) => bytes.len(),
            Self::Segmented { payload, .. } => payload.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Payload bytes of the largest packet this frame puts on the wire.
    /// A coalesced burst is checked against the path MTU per wire
    /// segment, because that is what the device emits.
    fn wire_segment_len(&self) -> usize {
        match self {
            Self::Segmented { segment_bytes, .. } => usize::from(*segment_bytes),
            other => other.len(),
        }
    }

    /// The refcounted payload a scatter-capable transmit path attaches
    /// to the frame.
    fn scatter_bytes(&self) -> Option<&Bytes> {
        match self {
            Self::Flat(_) => None,
            Self::Scatter(payload) | Self::Segmented { payload, .. } => Some(payload),
        }
    }
}
/// Byte offset of the checksum field inside a UDP header.
const UDP_CHECKSUM_FIELD_OFFSET: u16 = 6;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxChecksumOffload {
    pub ipv4: bool,
    pub tcp: bool,
    pub udp: bool,
}

impl StackConfig {
    pub const fn new(mac: EthernetAddress, mtu: usize, secret: StackSecret) -> Self {
        assert!(
            mtu >= MINIMUM_INTERFACE_FRAME_MTU,
            "MTU must hold a minimum IPv4 packet"
        );
        Self {
            mac,
            mtu,
            rx_budget: DEFAULT_POLL_BUDGET,
            rx_checksum_offload: RxChecksumOffload::none(),
            secret,
            tx_checksum_offload: false,
            direct_tx_dma: false,
            segmentation: SegmentationOffload::none(),
        }
    }

    pub const fn with_rx_budget(mut self, rx_budget: usize) -> Self {
        self.rx_budget = rx_budget;
        self
    }

    pub const fn with_tx_checksum_offload(mut self, enabled: bool) -> Self {
        self.tx_checksum_offload = enabled;
        self
    }

    pub const fn with_direct_tx_dma(mut self, enabled: bool) -> Self {
        self.direct_tx_dma = enabled;
        self
    }

    pub const fn with_segmentation_offload(mut self, segmentation: SegmentationOffload) -> Self {
        self.segmentation = segmentation;
        self
    }

    pub const fn with_rx_checksum_offload(mut self, offload: RxChecksumOffload) -> Self {
        self.rx_checksum_offload = offload;
        self
    }
}

impl RxChecksumOffload {
    pub const fn none() -> Self {
        Self {
            ipv4: false,
            tcp: false,
            udp: false,
        }
    }

    pub const fn new(ipv4: bool, tcp: bool, udp: bool) -> Self {
        Self { ipv4, tcp, udp }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketId(u32);

impl SocketId {
    pub const fn new(raw: u32) -> Self {
        assert!(raw != 0, "socket id must be non-zero");
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpSocketId(u32);

impl UdpSocketId {
    pub const fn new(raw: u32) -> Self {
        assert!(raw != 0, "UDP socket id must be non-zero");
        Self(raw)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpListenBacklog(u16);

impl TcpListenBacklog {
    pub const fn new(value: u16) -> Self {
        assert!(value != 0, "TCP listen backlog must be non-zero");
        Self(value)
    }

    pub const fn try_new(value: u16) -> Result<Self, StackError> {
        if value == 0 {
            return Err(StackError::InvalidListenBacklog);
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> u16 {
        self.0
    }

    const fn capacity(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsQueryId(u32);

/// Identifies one echo exchange. `destination` is the host that was
/// pinged, which is the source address of the reply that answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpEchoKey {
    pub destination: IpAddress,
    pub identifier: u16,
    pub sequence: u16,
}

/// The data an echo request carried, as its length and a digest.
///
/// RFC 792 and RFC 4443 have the replier return the request's data
/// unchanged, so a reply is compared with this. The digest is SipHash-2-4
/// under the all-zero key, which `siphasher` already provides for the
/// initial sequence numbers; it only detects a reply whose data is not
/// the request's, and the request's data is not a secret, so it needs no
/// key and holds no copy of the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IcmpEchoPayload {
    len: usize,
    digest: u64,
}

impl IcmpEchoPayload {
    fn of(bytes: &[u8]) -> Self {
        let mut hasher = SipHasher24::new();
        hasher.write(bytes);
        Self {
            len: bytes.len(),
            digest: hasher.finish(),
        }
    }
}

/// An echo request this stack put on the wire: unanswered until a reply
/// carrying its identifier, sequence and data arrives from the peer,
/// then answered until a waiter claims the reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IcmpEchoExchange {
    path: PathMtuKey,
    identifier: u16,
    sequence: u16,
    payload: IcmpEchoPayload,
    answered: bool,
}

impl IcmpEchoExchange {
    /// Whether this exchange is the one `key` names: the pinged host,
    /// identifier and sequence.
    fn is(&self, key: IcmpEchoKey) -> bool {
        self.path.destination == key.destination
            && self.identifier == key.identifier
            && self.sequence == key.sequence
    }
}

/// The answer to one echo request, held until the waiter for its key
/// claims it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpEchoReply {
    pub key: IcmpEchoKey,
    /// Length of the echoed data, which equals the length of the payload
    /// the request carried.
    pub payload_bytes: u16,
}

/// The fields of a Neighbor Advertisement (RFC 4861 section 4.4) the
/// stack acts on.
#[derive(Clone, Copy, Debug)]
struct NeighborAdvertisement<'a> {
    target: Ipv6Address,
    /// S flag: the advertisement answers a solicitation.
    solicited: bool,
    /// O flag: the advertised address replaces a cached one.
    override_cache: bool,
    options: NdpOptions<'a>,
}

/// What the network layer needs of the Ethernet frame an IP packet
/// arrived in.
#[derive(Clone, Copy, Debug)]
struct RxLink {
    source: EthernetAddress,
    /// The frame was addressed to a group (broadcast or multicast)
    /// rather than to this interface.
    group_destination: bool,
}

/// What a resolved neighbor's link-layer address is worth (RFC 4861 §7.3.2
/// without the unresolved state: an address still being asked for has no
/// link-layer address to hold and lives in the asking stack's pending
/// resolutions instead).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeighborState {
    Reachable,
    Stale,
    Delay,
    Probe,
}

/// A neighbor whose link-layer address is known.
///
/// This is the only neighbor a [`StackEvent::NeighborUpdated`] carries and
/// the only one a [`NeighborCache`] holds, so a request that is still
/// waiting for its answer cannot be published to, or replace an entry in,
/// anything that shares neighbors between stacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeighborEntry {
    pub ip: IpAddress,
    pub mac: EthernetAddress,
    pub state: NeighborState,
    pub updated_at: StackInstant,
}

/// An address whose link-layer address a stack is asking for: how many
/// requests went out and when the last one did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AddressResolution {
    target: IpAddress,
    requests: u8,
    last_request_at: StackInstant,
}

/// What [`PendingResolutions::request`] decided for one send that found
/// its next hop unresolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResolutionRequest {
    /// A request for the address is to go on the wire now.
    send: bool,
    /// The instant the next request for the address may go out, which is
    /// when a send that is waiting for the answer asks again.
    next_request_at: StackInstant,
}

/// The addresses one stack is asking for, and the pacing of the requests.
///
/// The records are this stack's own and are never published: the kernel
/// replaces every shard's neighbor cache with its own mirror whenever it
/// synchronizes the control plane, so neither the pacing nor a request
/// still waiting for its answer can live in the cache, and a request one
/// shard makes never touches the resolved entry another shard holds for
/// the same address. An answer (a resolved neighbor for the address,
/// from this stack's own traffic or from the control plane) ends the
/// resolution.
///
/// Concurrency: a plain value owned by one stack, like the cache; every
/// operation runs on the shard that owns the stack, under that shard's
/// lock. A Neighbor Advertisement received by another stack reaches the
/// record through [`Stack::answer_resolution`], which the kernel calls
/// from the demux under this stack's own lock, one shard lock at a time,
/// so the record is never read or written from two processors at once
/// and nothing here is shared.
#[derive(Clone, Debug, Default)]
struct PendingResolutions {
    entries: ArrayVec<AddressResolution, MAX_PENDING_RESOLUTIONS>,
}

impl PendingResolutions {
    const fn new() -> Self {
        Self {
            entries: ArrayVec::new_const(),
        }
    }

    /// Whether nothing is being asked for.
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether `target` is being asked for.
    fn contains(&self, target: IpAddress) -> bool {
        self.entries.iter().any(|entry| entry.target == target)
    }

    /// Decides whether a send that found `target` unresolved is to put a
    /// request for it on the wire at `now`: at most one request per
    /// [`ADDRESS_RESOLUTION_RETRANSMIT_NANOS`] and
    /// [`ADDRESS_RESOLUTION_MAX_REQUESTS`] of them (RFC 1122 section
    /// 2.3.2.1, RFC 4861 section 7.2.2). A send inside the interval, the
    /// ARP and the Neighbor Discovery path alike, only reports the
    /// resolution as pending.
    ///
    /// A new resolution displaces, when the table is full, only a record
    /// whose last request is a full interval old: displacing a younger one
    /// would let its address be asked for again at once. When every record
    /// is younger, the new address is refused and its send stays pending,
    /// so no number of distinct addresses lifts the per-address limit or
    /// the total of [`MAX_PENDING_RESOLUTIONS`] requests per interval.
    ///
    /// Once the last request has gone unanswered for a full interval the
    /// resolution has failed: it is forgotten, the call that noticed asks
    /// for nothing, and the next send to the address begins afresh.
    ///
    /// A request counts as sent when `send` is true, even if the output
    /// queue then has no room for the frame.
    ///
    /// `next_request_at` is the instant the pacing rules above next allow a
    /// request for `target`, which is one of:
    /// - request sent: `now` plus the interval, when the next request goes
    ///   out, or, after the last one, when the failure is noticed;
    /// - inside the interval: the end of the interval the last request
    ///   started, which is when the one pending is allowed to repeat;
    /// - refused because the table is full of younger records: the end of
    ///   the interval the oldest record's last request started, the first
    ///   instant a record can be displaced;
    /// - the call that notices a failed resolution: `now`, since the
    ///   resolution is forgotten and the next send begins afresh, which
    ///   asks at once.
    fn request(&mut self, target: IpAddress, now: StackInstant) -> ResolutionRequest {
        let interval_end = |last_request_at: StackInstant| {
            StackInstant::from_nanos(
                last_request_at
                    .nanos()
                    .saturating_add(ADDRESS_RESOLUTION_RETRANSMIT_NANOS),
            )
        };
        let interval_elapsed = |last_request_at: StackInstant| now >= interval_end(last_request_at);
        let refused = |next_request_at| ResolutionRequest {
            send: false,
            next_request_at,
        };
        match self
            .entries
            .iter()
            .position(|resolution| resolution.target == target)
        {
            Some(index) => {
                let resolution = &mut self.entries[index];
                if !interval_elapsed(resolution.last_request_at) {
                    return refused(interval_end(resolution.last_request_at));
                }
                if resolution.requests == ADDRESS_RESOLUTION_MAX_REQUESTS {
                    tracing::debug!(
                        ?target,
                        requests = resolution.requests,
                        "address resolution failed"
                    );
                    self.entries.swap_remove(index);
                    return refused(now);
                }
                resolution.requests += 1;
                resolution.last_request_at = now;
            }
            None => {
                if self.entries.is_full() {
                    let (oldest, last_request_at) = self
                        .entries
                        .iter()
                        .enumerate()
                        .map(|(index, resolution)| (index, resolution.last_request_at))
                        .min_by_key(|&(_, last_request_at)| last_request_at)
                        .unwrap_or_else(|| panic!("a full resolution table has an oldest entry"));
                    if !interval_elapsed(last_request_at) {
                        return refused(interval_end(last_request_at));
                    }
                    self.entries.swap_remove(oldest);
                }
                self.entries.push(AddressResolution {
                    target,
                    requests: 1,
                    last_request_at: now,
                });
            }
        }
        ResolutionRequest {
            send: true,
            next_request_at: interval_end(now),
        }
    }

    /// Forgets the resolution of `target`: its answer arrived.
    fn answer(&mut self, target: IpAddress) {
        if let Some(position) = self.entries.iter().position(|entry| entry.target == target) {
            self.entries.swap_remove(position);
        }
    }
}

/// A bounded cache of resolved neighbors.
///
/// Holds at most [`MAX_NEIGHBORS`] entries and never refuses an
/// insertion: when full, a new address displaces the entry that is cheapest
/// to lose. A pinned entry (a next hop the routes depend on) outlasts every
/// unpinned one, then a stale one goes before a live one, and the least
/// recently updated before the most recent. An entry that is evicted costs
/// one more ARP or Neighbor Discovery exchange the next time it is needed.
///
/// Concurrency: a plain value with no interior mutability. A stack owns one
/// (so does exactly one shard), and the control plane keeps its own copy
/// behind its lock.
#[derive(Clone, Debug, Default)]
pub struct NeighborCache {
    entries: ArrayVec<NeighborEntry, MAX_NEIGHBORS>,
}

impl NeighborCache {
    pub const fn new() -> Self {
        Self {
            entries: ArrayVec::new_const(),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = NeighborEntry> + '_ {
        self.entries.iter().copied()
    }

    pub fn get(&self, ip: IpAddress) -> Option<NeighborEntry> {
        self.entries.iter().find(|entry| entry.ip == ip).copied()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Inserts or replaces the entry for `entry.ip`, evicting when full.
    /// `pinned` names the addresses that must outlast every other entry.
    pub fn learn(&mut self, entry: NeighborEntry, pinned: impl Fn(IpAddress) -> bool) {
        if let Some(existing) = self.entries.iter_mut().find(|e| e.ip == entry.ip) {
            *existing = entry;
            return;
        }
        let Err(full) = self.entries.try_push(entry) else {
            return;
        };
        let victim = self.entries.iter_mut().min_by_key(|candidate| {
            let rank = match candidate.state {
                NeighborState::Stale => 0u8,
                NeighborState::Probe => 1,
                NeighborState::Delay => 2,
                NeighborState::Reachable => 3,
            };
            (pinned(candidate.ip), rank, candidate.updated_at)
        });
        if let Some(victim) = victim {
            *victim = full.element();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub destination: IpCidr,
    pub gateway: Option<IpAddress>,
    pub expires_at: Option<StackInstant>,
}

/// Routes a Router Advertisement may hold at once. RFC 4861 §6.3.4 lets a
/// host limit its prefix and default-router lists; half the table keeps
/// every advertisement a peer can send from displacing the connected
/// routes of addresses and the static routes the kernel configured.
pub const MAX_LEARNED_ROUTES: usize = MAX_ROUTES / 2;

/// Where a route came from, which decides who may displace it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteOrigin {
    /// Installed by a local decision: an address the kernel configured, a
    /// static route. Only another local decision removes it.
    Local,
    /// Learned from a Router Advertisement. Bounded by
    /// [`MAX_LEARNED_ROUTES`], carries the advertised lifetime, and gives
    /// way to a local route when the table is full.
    Learned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RouteEntry {
    route: Route,
    origin: RouteOrigin,
}

impl RouteEntry {
    fn is_learned(&self) -> bool {
        self.origin == RouteOrigin::Learned
    }

    fn same_path(&self, route: &Route) -> bool {
        self.route.destination == route.destination && self.route.gateway == route.gateway
    }

    /// Ordering key for displacement: a route with no expiry (an infinite
    /// lifetime) is the last to go.
    fn expiry_key(&self) -> u64 {
        self.route.expires_at.map_or(u64::MAX, StackInstant::nanos)
    }
}

/// A bounded route table.
///
/// Holds at most [`MAX_ROUTES`] routes. A local route
/// ([`add`](Self::add)) is refused for lack of room only when no learned
/// route can be displaced; a learned route ([`learn`](Self::learn)) never
/// displaces a local one, and at most [`MAX_LEARNED_ROUTES`] of them are
/// held. When a learned route has to go, the one that expires soonest does
/// (RFC 4861 §6.3.5 times prefixes and routers out by lifetime), and a new
/// route that would expire no later than every held one is refused
/// instead.
///
/// Concurrency: a plain value with no interior mutability. A stack owns
/// one, and the control plane keeps its own copy behind its lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteTable {
    routes: ArrayVec<RouteEntry, MAX_ROUTES>,
}

impl RouteTable {
    pub const fn new() -> Self {
        Self {
            routes: ArrayVec::new_const(),
        }
    }

    /// Installs a route from a local decision. When the table is full the
    /// learned route that expires soonest is displaced; with none to
    /// displace the route is refused with [`StackError::RouteTableFull`].
    /// A learned route for the same path becomes local.
    pub fn add(&mut self, route: Route) -> Result<(), StackError> {
        if let Some(existing) = self.routes.iter_mut().find(|entry| entry.same_path(&route)) {
            if existing.is_learned() {
                *existing = RouteEntry {
                    route,
                    origin: RouteOrigin::Local,
                };
            }
            return Ok(());
        }
        let entry = RouteEntry {
            route,
            origin: RouteOrigin::Local,
        };
        let Err(full) = self.routes.try_push(entry) else {
            return Ok(());
        };
        let victim = self
            .routes
            .iter_mut()
            .filter(|candidate| candidate.is_learned())
            .min_by_key(|candidate| candidate.expiry_key())
            .ok_or(StackError::RouteTableFull)?;
        *victim = full.element();
        Ok(())
    }

    /// Records a route learned from a Router Advertisement. A route for a
    /// path that is already held has its lifetime refreshed (RFC 4861
    /// §6.3.4) unless a local route owns the path.
    pub fn learn(&mut self, route: Route) -> Result<(), StackError> {
        if let Some(existing) = self.routes.iter_mut().find(|entry| entry.same_path(&route)) {
            if existing.is_learned() {
                existing.route.expires_at = route.expires_at;
            }
            return Ok(());
        }
        let entry = RouteEntry {
            route,
            origin: RouteOrigin::Learned,
        };
        let learned = self.routes.iter().filter(|e| e.is_learned()).count();
        if learned < MAX_LEARNED_ROUTES {
            return self
                .routes
                .try_push(entry)
                .map_err(|_| StackError::RouteTableFull);
        }
        let victim = self
            .routes
            .iter_mut()
            .filter(|candidate| candidate.is_learned())
            .min_by_key(|candidate| candidate.expiry_key())
            .ok_or(StackError::RouteTableFull)?;
        if entry.expiry_key() <= victim.expiry_key() {
            return Err(StackError::RouteTableFull);
        }
        *victim = entry;
        Ok(())
    }

    /// Withdraws a route a Router Advertisement announced (a default
    /// router whose lifetime is zero, RFC 4861 §6.3.4). A local route for
    /// the same path is not the network's to remove.
    pub fn withdraw_learned(&mut self, route: Route) {
        self.routes
            .retain(|entry| !(entry.is_learned() && entry.same_path(&route)));
    }

    /// Drops every learned route whose lifetime has run out at `now`.
    pub fn expire_learned(&mut self, now: StackInstant) {
        self.routes.retain(|entry| {
            !(entry.is_learned() && entry.route.expires_at.is_some_and(|at| at <= now))
        });
    }

    pub fn remove(&mut self, route: Route) {
        if let Some(index) = self.routes.iter().position(|entry| entry.same_path(&route)) {
            self.routes.remove(index);
        }
    }

    pub fn clear_ipv4(&mut self) {
        self.routes
            .retain(|entry| !matches!(entry.route.destination, IpCidr::Ipv4(_)));
    }

    pub fn clear_ipv6(&mut self) {
        self.routes
            .retain(|entry| !matches!(entry.route.destination, IpCidr::Ipv6(_)));
    }

    pub fn resolve(&self, destination: IpAddress) -> Option<Route> {
        self.iter()
            .filter(|route| match (route.destination, destination) {
                (IpCidr::Ipv4(cidr), IpAddress::Ipv4(address)) => cidr.contains(address),
                (IpCidr::Ipv6(cidr), IpAddress::Ipv6(address)) => cidr.contains(address),
                _ => false,
            })
            .max_by_key(|route| match route.destination {
                IpCidr::Ipv4(cidr) => cidr.prefix_len(),
                IpCidr::Ipv6(cidr) => cidr.prefix_len(),
            })
    }

    pub fn iter(&self) -> impl Iterator<Item = Route> + '_ {
        self.routes.iter().map(|entry| entry.route)
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Whether some route names `address` as its gateway.
    pub fn is_gateway(&self, address: IpAddress) -> bool {
        self.routes
            .iter()
            .any(|entry| entry.route.gateway == Some(address))
    }

    /// Whether `address` is reachable without a router: a gateway is by
    /// definition, and so is any address a connected route covers.
    pub fn is_on_link(&self, address: IpAddress) -> bool {
        self.is_gateway(address)
            || self
                .resolve(address)
                .is_some_and(|route| route.gateway.is_none())
    }
}

impl Default for RouteTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpLease {
    pub address: Ipv4Cidr,
    pub router: Option<Ipv4Address>,
    pub dns_servers: DhcpDnsServers,
    pub expires_at: Option<StackInstant>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpReceive {
    pub source: IpAddress,
    pub destination: IpAddress,
    pub local_address: IpAddress,
    pub ifindex: u32,
    pub source_port: u16,
    pub destination_port: u16,
    pub bytes: UdpPayload,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpEndpoint {
    pub address: IpAddress,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpSocketError {
    RemotePortUnreachable,
    RemoteNetworkUnreachable,
    RemoteHostUnreachable,
    RemoteProtocolUnreachable,
    RemoteCommunicationProhibited,
    RemoteMessageTooBig,
    RemoteTimeExceeded,
}

/// Path MTU discovery policy (`IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER`,
/// Linux `include/uapi/linux/in.h` `IP_PMTUDISC_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum PmtuDiscover {
    Dont = 0,
    #[default]
    Want = 1,
    Do = 2,
    Probe = 3,
    Interface = 4,
    Omit = 5,
}

impl PmtuDiscover {
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Dont),
            1 => Some(Self::Want),
            2 => Some(Self::Do),
            3 => Some(Self::Probe),
            4 => Some(Self::Interface),
            5 => Some(Self::Omit),
            _ => None,
        }
    }

    pub const fn raw(self) -> u8 {
        self as u8
    }

    pub const fn sets_df(self) -> bool {
        matches!(self, Self::Want | Self::Do | Self::Probe | Self::Interface)
    }

    pub const fn enforces_path_mtu(self) -> bool {
        matches!(self, Self::Want | Self::Do)
    }
}

/// Origin of a queued UDP extended error (`SO_EE_ORIGIN_*`,
/// Linux `include/uapi/linux/errqueue.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UdpErrorOrigin {
    Local = 1,
    Icmp = 2,
    Icmp6 = 3,
}

/// Reason classification for a queued UDP extended error, mapped onto Linux
/// `ee_errno` in the compatibility layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpExtendedErrorKind {
    NetworkUnreachable,
    HostUnreachable,
    ProtocolUnreachable,
    PortUnreachable,
    CommunicationProhibited,
    MessageTooBig,
    TimeExceeded,
}

impl UdpExtendedErrorKind {
    const fn into_udp(self) -> UdpSocketError {
        match self {
            Self::NetworkUnreachable => UdpSocketError::RemoteNetworkUnreachable,
            Self::HostUnreachable => UdpSocketError::RemoteHostUnreachable,
            Self::ProtocolUnreachable => UdpSocketError::RemoteProtocolUnreachable,
            Self::PortUnreachable => UdpSocketError::RemotePortUnreachable,
            Self::CommunicationProhibited => UdpSocketError::RemoteCommunicationProhibited,
            Self::MessageTooBig => UdpSocketError::RemoteMessageTooBig,
            Self::TimeExceeded => UdpSocketError::RemoteTimeExceeded,
        }
    }
}

/// One bounded entry on a UDP socket's `MSG_ERRQUEUE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpExtendedError {
    pub origin: UdpErrorOrigin,
    pub kind: UdpExtendedErrorKind,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub info: u32,
    pub offender: IpAddress,
    pub offender_ifindex: u32,
    pub original_destination: IpAddress,
    pub original_destination_port: u16,
    pub payload: UdpPayload,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpSocketBinding {
    pub local_address: Option<IpAddress>,
    pub local_port: u16,
    pub remote: Option<UdpEndpoint>,
}

impl UdpSocketBinding {
    pub const fn wildcard(local_port: u16) -> Self {
        Self {
            local_address: None,
            local_port,
            remote: None,
        }
    }

    pub const fn exact(local: UdpEndpoint) -> Self {
        Self {
            local_address: Some(local.address),
            local_port: local.port,
            remote: None,
        }
    }

    pub const fn connected(local: UdpEndpoint, remote: UdpEndpoint) -> Self {
        Self {
            local_address: Some(local.address),
            local_port: local.port,
            remote: Some(remote),
        }
    }

    fn accepts(self, source: IpAddress, source_port: u16, destination: IpAddress) -> bool {
        if !ip_address_families_match(source, destination) {
            return false;
        }
        if self.local_address.is_some_and(|local| local != destination) {
            return false;
        }
        match self.remote {
            Some(remote) => remote.address == source && remote.port == source_port,
            None => true,
        }
    }

    fn overlaps(self, other: Self) -> bool {
        self.local_port == other.local_port
            && optional_ip_addresses_overlap(self.local_address, other.local_address)
            && optional_udp_remotes_overlap(self.remote, other.remote)
    }

    fn exact_packet_binding(
        source: IpAddress,
        source_port: u16,
        destination: IpAddress,
        destination_port: u16,
    ) -> Self {
        Self {
            local_address: Some(destination),
            local_port: destination_port,
            remote: Some(UdpEndpoint {
                address: source,
                port: source_port,
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4MulticastMembership {
    pub group: Ipv4Address,
    pub interface: Ipv4Address,
    joins: u32,
}

impl Ipv4MulticastMembership {
    /// Builds a replicated IPv4 multicast membership entry.
    ///
    /// Panics if `group` is not a multicast address or `joins` is zero.
    pub fn new(group: Ipv4Address, interface: Ipv4Address, joins: u32) -> Self {
        assert!(group.is_multicast(), "multicast group must be class D");
        assert!(
            joins > 0,
            "multicast membership join count must be non-zero"
        );
        Self {
            group,
            interface,
            joins,
        }
    }

    pub const fn joins(self) -> u32 {
        self.joins
    }
}

/// A received datagram's bytes, owned by the queue that holds them.
///
/// Small datagrams live in the inline block and cost no allocation at
/// all; larger ones get a `BytesMut` this payload owns outright, never
/// the `Bytes` of the frame it was parsed out of. Every payload the
/// receive path builds is a slice of the frame the network driver handed
/// up, so keeping that slice keeps one of the driver's receive buffers
/// for as long as the datagram sits unread — up to [`MAX_UDP_RX`] of
/// them, which is enough to starve the driver's reassembly pool and stop
/// it taking frames off its ring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpPayload {
    inline: [u8; UDP_INLINE_PAYLOAD_BYTES],
    inline_len: u16,
    heap: Option<BytesMut>,
}

impl UdpPayload {
    pub fn copy_from_slice(bytes: &[u8]) -> Self {
        if bytes.len() <= UDP_INLINE_PAYLOAD_BYTES {
            return Self::inline_from_slice(bytes);
        }
        Self {
            inline: [0; UDP_INLINE_PAYLOAD_BYTES],
            inline_len: 0,
            heap: Some(BytesMut::from(bytes)),
        }
    }

    /// Keeps small datagrams inline and takes larger ones out of the
    /// frame they arrived in.
    ///
    /// `try_into_mut` keeps a buffer the caller already owns outright and
    /// copies anything shared. A frame from a network driver is built
    /// with `Bytes::from_owner`, which never reports itself unique, so a
    /// slice of one is always copied and the driver's buffer is released
    /// as soon as the frame is dropped.
    pub fn from_bytes(bytes: Bytes) -> Self {
        if bytes.len() <= UDP_INLINE_PAYLOAD_BYTES {
            return Self::inline_from_slice(bytes.as_ref());
        }
        Self {
            inline: [0; UDP_INLINE_PAYLOAD_BYTES],
            inline_len: 0,
            heap: Some(
                bytes
                    .try_into_mut()
                    .unwrap_or_else(|shared| BytesMut::from(shared.as_ref())),
            ),
        }
    }

    fn inline_from_slice(bytes: &[u8]) -> Self {
        let mut inline = [0; UDP_INLINE_PAYLOAD_BYTES];
        inline[..bytes.len()].copy_from_slice(bytes);
        Self {
            inline,
            inline_len: u16::try_from(bytes.len()).expect("UDP inline payload length exceeds u16"),
            heap: None,
        }
    }

    /// Returns the received payload bytes.
    pub fn as_slice(&self) -> &[u8] {
        if let Some(bytes) = self.heap.as_ref() {
            bytes.as_ref()
        } else {
            &self.inline[..usize::from(self.inline_len)]
        }
    }

    /// Converts the payload to reference-counted bytes for outer APIs.
    pub fn into_bytes(self) -> Bytes {
        match self.heap {
            Some(bytes) => bytes.freeze(),
            None => Bytes::copy_from_slice(&self.inline[..usize::from(self.inline_len)]),
        }
    }

    /// Converts at most `max_bytes` into reference-counted bytes.
    pub fn into_limited_bytes(self, max_bytes: usize) -> Bytes {
        let len = self.len().min(max_bytes);
        match self.heap {
            Some(mut bytes) => {
                bytes.truncate(len);
                bytes.freeze()
            }
            None => Bytes::copy_from_slice(&self.inline[..len]),
        }
    }
}

impl AsRef<[u8]> for UdpPayload {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl core::ops::Deref for UdpPayload {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpConnectTerminalError {
    RemotePortUnreachable,
    RemoteNetworkUnreachable,
    RemoteHostUnreachable,
    RemoteProtocolUnreachable,
    RemoteCommunicationProhibited,
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpAccept {
    pub socket: SocketId,
    pub remote: TcpEndpoint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TcpQueuedAccept {
    listener: SocketId,
    accepted: TcpAccept,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpListenerQueue {
    backlog: TcpListenBacklog,
    /// Connections this listener answered and has not handed out: the
    /// half-open ones plus the established ones on the accept queue. Bounded
    /// by the backlog.
    pending: usize,
    /// The part of `pending` still in the half-open table.
    half_open: usize,
}

impl TcpListenerQueue {
    const fn new(backlog: TcpListenBacklog) -> Self {
        Self {
            backlog,
            pending: 0,
            half_open: 0,
        }
    }

    const fn at_bound(&self) -> bool {
        self.pending == self.backlog.capacity()
    }

    /// Accounts a new half-open entry against the backlog.
    fn reserve_half_open(&mut self) {
        assert!(
            !self.at_bound(),
            "TCP listener backlog reserved past its bound"
        );
        self.pending += 1;
        self.half_open += 1;
    }

    /// A half-open entry left the table without being handed out: reset,
    /// timed out or evicted.
    fn release_half_open(&mut self) {
        assert!(
            self.half_open != 0,
            "TCP listener half-open accounting underflowed"
        );
        self.half_open -= 1;
        self.release();
    }

    /// A half-open entry completed its handshake and now waits on the accept
    /// queue, which keeps its place in the backlog.
    fn promote_half_open(&mut self) {
        assert!(
            self.half_open != 0,
            "TCP listener half-open accounting underflowed"
        );
        self.half_open -= 1;
    }

    fn release(&mut self) {
        assert!(
            self.pending != 0,
            "TCP listener backlog accounting underflowed"
        );
        self.pending -= 1;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpConnectState {
    Pending,
    Connected,
    Closed(TcpConnectTerminalError),
}

/// What a read found on a TCP socket.
///
/// A connection that can no longer deliver data reports why in the same
/// step: `Closed(TcpCloseKind::Graceful)` is end-of-stream, and every
/// other [`TcpCloseKind`] is a connection error the caller has to
/// surface rather than wait out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpReadState {
    Pending,
    Data(Bytes),
    Closed(TcpCloseKind),
}

/// The [`TcpReadState`] of a read that filled a caller-owned buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpReadIntoState {
    Pending,
    Data(usize),
    Closed(TcpCloseKind),
}

/// The send-side twin of [`TcpReadState`]: what a probe of a socket's
/// send path found.
///
/// `Pending` is the one answer that changes without the connection
/// ending — the transmit queue is full and the next drain frees it, so
/// a waiter parks. `Room` carries the bytes a write may queue right
/// now. `Closed` is every state that can no longer send — including the
/// FIN this side's `tcp_shutdown_send` queued — and carries how the
/// connection got there, so a caller reports a reset differently from a
/// local close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpSendState {
    Pending,
    Room(usize),
    Closed(TcpCloseKind),
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "an advertisement's configuration is inline so the event queue stays allocation-free; one is queued per Router Advertisement"
)]
pub enum StackEvent {
    DhcpConfigured(DhcpLease),
    /// A Router Advertisement completed stateless autoconfiguration.
    Ipv6Autoconfigured(Ipv6RouterConfiguration),
    NeighborUpdated(NeighborEntry),
    UdpDatagram {
        socket: UdpSocketId,
    },
    TcpConnected {
        socket: SocketId,
    },
    TcpReadable {
        socket: SocketId,
    },
    TcpClosed {
        socket: SocketId,
    },
}

/// What a socket slot has to tell its owner, one bit per kind.
///
/// Raising a bit that is already raised changes nothing: an owner that
/// drains late learns that the socket became readable or closed, never
/// how many times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotEvent(u8);

impl SlotEvent {
    const TCP_CONNECTED: Self = Self(1 << 0);
    const TCP_READABLE: Self = Self(1 << 1);
    const TCP_CLOSED: Self = Self(1 << 2);
    const UDP_DATAGRAM: Self = Self(1 << 3);
}

/// Per-slot event bits and the order in which slots became pending.
///
/// `queued` marks the slots that have an entry in `order`, so `order`
/// holds at most one entry per slot and never outgrows `SLOTS`. An entry
/// can outlive its bits when [`SlotEvents::forget`] clears a slot; `take`
/// discards it when it reaches the front.
#[derive(Clone, Debug)]
struct SlotEvents<const SLOTS: usize> {
    raised: [u8; SLOTS],
    queued: [bool; SLOTS],
    order: Deque<u16, SLOTS>,
}

impl<const SLOTS: usize> SlotEvents<SLOTS> {
    fn new() -> Self {
        Self {
            raised: [0; SLOTS],
            queued: [false; SLOTS],
            order: Deque::new(),
        }
    }

    fn raise(&mut self, slot: usize, event: SlotEvent) {
        if !self.queued[slot] {
            self.order
                .push_back(u16::try_from(slot).expect("event slot exceeds u16"))
                .unwrap_or_else(|_| unreachable!("a slot is queued once, so SLOTS entries fit"));
            self.queued[slot] = true;
        }
        self.raised[slot] |= event.0;
    }

    /// Drops whatever `slot` still owes. A socket id is its slot, so a
    /// slot handed to a new socket must not carry the previous socket's
    /// events into the new one's name.
    fn forget(&mut self, slot: usize) {
        self.raised[slot] = 0;
    }

    /// Lowest raised bit of the slot that has waited longest.
    fn take(&mut self) -> Option<(usize, SlotEvent)> {
        loop {
            let slot = usize::from(*self.order.front()?);
            let raised = self.raised[slot];
            let bit = raised.isolate_lowest_one();
            self.raised[slot] = raised & !bit;
            if self.raised[slot] == 0 {
                self.order.pop_front();
                self.queued[slot] = false;
            }
            if bit != 0 {
                return Some((slot, SlotEvent(bit)));
            }
        }
    }
}

/// The events the stack owes its owner, coalesced by what they describe.
///
/// A queue of occurrences would be sized by how often things happen; this
/// is sized by the state it summarises, so no push can find it full: one
/// bit per socket and kind, one entry per neighbour the cache can hold,
/// and the latest lease and Router Advertisement.
///
/// Concurrency: plain data owned by one stack, which one shard drives, so
/// every operation runs on the owner. Events come out in the order
/// DHCP lease, Router Advertisement, neighbours, TCP sockets, UDP sockets;
/// within a kind, in the order the subjects first became pending, except
/// that a socket slot reused before its previous socket's events were
/// taken keeps that place in line.
#[derive(Clone, Debug)]
struct StackEvents {
    dhcp: Option<DhcpLease>,
    ipv6: Option<Ipv6RouterConfiguration>,
    /// Neighbours with an update the owner has not taken, oldest first.
    /// The event carries the cache's current entry for the address, so
    /// only the address is kept.
    neighbors: ArrayVec<IpAddress, MAX_NEIGHBORS>,
    tcp: SlotEvents<MAX_TCP_SOCKETS>,
    udp: SlotEvents<MAX_UDP_SOCKETS>,
}

impl StackEvents {
    fn new() -> Self {
        Self {
            dhcp: None,
            ipv6: None,
            neighbors: ArrayVec::new(),
            tcp: SlotEvents::new(),
            udp: SlotEvents::new(),
        }
    }

    /// Records `event`. `neighbors` is the cache a neighbour update
    /// summarises: it has already learned the entry the event names.
    fn push(&mut self, event: StackEvent, neighbors: &NeighborCache) {
        match event {
            StackEvent::DhcpConfigured(lease) => self.dhcp = Some(lease),
            StackEvent::Ipv6Autoconfigured(configuration) => self.ipv6 = Some(configuration),
            StackEvent::NeighborUpdated(entry) => self.neighbor_updated(entry.ip, neighbors),
            StackEvent::UdpDatagram { socket } => self
                .udp
                .raise(udp_socket_index(socket), SlotEvent::UDP_DATAGRAM),
            StackEvent::TcpConnected { socket } => self
                .tcp
                .raise(socket_index(socket), SlotEvent::TCP_CONNECTED),
            StackEvent::TcpReadable { socket } => self
                .tcp
                .raise(socket_index(socket), SlotEvent::TCP_READABLE),
            StackEvent::TcpClosed { socket } => {
                self.tcp.raise(socket_index(socket), SlotEvent::TCP_CLOSED)
            }
        }
    }

    /// Called as a TCP slot is handed to a new socket.
    fn forget_tcp(&mut self, slot: usize) {
        self.tcp.forget(slot);
    }

    /// Called as a UDP slot is handed to a new socket.
    fn forget_udp(&mut self, slot: usize) {
        self.udp.forget(slot);
    }

    fn neighbor_updated(&mut self, ip: IpAddress, neighbors: &NeighborCache) {
        if self.neighbors.contains(&ip) {
            return;
        }
        if self.neighbors.is_full() {
            // The cache holds at most `MAX_NEIGHBORS` addresses and
            // already holds `ip`, which is not pending, so at least one
            // pending address has been evicted. Its update describes an
            // entry that no longer exists.
            let evicted = self
                .neighbors
                .iter()
                .position(|pending| neighbors.get(*pending).is_none())
                .expect("a full pending set and a cache holding a new address cannot overlap");
            self.neighbors.remove(evicted);
        }
        self.neighbors.push(ip);
    }

    fn take(&mut self, neighbors: &NeighborCache) -> Option<StackEvent> {
        if let Some(lease) = self.dhcp.take() {
            return Some(StackEvent::DhcpConfigured(lease));
        }
        if let Some(configuration) = self.ipv6.take() {
            return Some(StackEvent::Ipv6Autoconfigured(configuration));
        }
        while !self.neighbors.is_empty() {
            let ip = self.neighbors.remove(0);
            if let Some(entry) = neighbors.get(ip) {
                return Some(StackEvent::NeighborUpdated(entry));
            }
        }
        if let Some((slot, event)) = self.tcp.take() {
            let socket = socket_id(slot);
            return Some(match event {
                SlotEvent::TCP_CONNECTED => StackEvent::TcpConnected { socket },
                SlotEvent::TCP_READABLE => StackEvent::TcpReadable { socket },
                _ => StackEvent::TcpClosed { socket },
            });
        }
        let (slot, _) = self.udp.take()?;
        Some(StackEvent::UdpDatagram {
            socket: udp_socket_id(slot),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundBatchStatus {
    Empty,
    Deferred,
    Submitted {
        offered: usize,
        accepted: usize,
        accepted_bytes: usize,
    },
}

/// One heap-allocated chunk of TCP socket slots. Slots stay
/// uninitialised until the slab hands one out.
type TcpSocketSlabChunk<C> = Box<[MaybeUninit<TcpSocket<C>>]>;

struct TcpSocketSlab<C>
where
    C: CongestionControl,
{
    inline_slots: [MaybeUninit<TcpSocket<C>>; TCP_SOCKET_SLAB_CHUNK_SLOTS],
    heap_slots: [Option<TcpSocketSlabChunk<C>>; TCP_SOCKET_HEAP_SLAB_CHUNKS],
    occupied: [bool; MAX_TCP_SOCKET_INDICES],
    /// Free indices of the slab partition, `0..MAX_TCP_SOCKETS`.
    free: [usize; MAX_TCP_SOCKETS],
    free_len: usize,
    /// Free indices of the half-open partition, `MAX_TCP_SOCKETS..`.
    half_open_free: [usize; MAX_TCP_HALF_OPEN],
    half_open_free_len: usize,
    active: [usize; MAX_TCP_SOCKET_INDICES],
    active_positions: [usize; MAX_TCP_SOCKET_INDICES],
    active_len: usize,
    endpoint_index: TcpEndpointIndex,
    listener_index: TcpListenerIndex,
    terminal_errors: [Option<TcpConnectTerminalError>; MAX_TCP_SOCKET_INDICES],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpEndpointKey {
    local: TcpEndpoint,
    remote: TcpEndpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TcpTimerEntry {
    deadline_nanos: u64,
    generation: u32,
    socket_index: usize,
}

#[derive(Clone, Debug)]
struct UdpSocketSlab {
    sockets: [Option<UdpSocketState>; MAX_UDP_SOCKETS],
    free: [usize; MAX_UDP_SOCKETS],
    free_len: usize,
    active: [usize; MAX_UDP_SOCKETS],
    active_positions: [usize; MAX_UDP_SOCKETS],
    active_len: usize,
    binding_index: UdpBindingIndex,
}

#[derive(Clone, Debug)]
struct UdpSocketState {
    binding: UdpSocketBinding,
    pending_error: Option<UdpSocketError>,
    /// IPv4 TTL / IPv6 hop limit stamped on datagrams this socket sends.
    hop_limit: u8,
    recverr_v4: bool,
    recverr_v6: bool,
    pmtu_discover: PmtuDiscover,
    error_queue: VecDeque<UdpExtendedError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IcmpQuotedEndpoint {
    local: IpAddress,
    local_port: u16,
    remote: IpAddress,
    remote_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UdpQueuedReceive {
    socket: UdpSocketId,
    datagram: UdpReceive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PathMtuKey {
    source: IpAddress,
    destination: IpAddress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PathMtuEntry {
    key: PathMtuKey,
    mtu: usize,
    updated_at: StackInstant,
}

#[derive(Clone, Debug)]
struct PathMtuTable {
    entries: ArrayVec<PathMtuEntry, MAX_PATH_MTU_ENTRIES>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ipv4ReassemblyKey {
    source: Ipv4Address,
    destination: Ipv4Address,
    protocol: crate::IpProtocol,
    identification: u16,
}

/// One cached fragment. It owns a copy of its payload: the frame it arrived
/// in is the driver's receive buffer on loan for one receive pass, and a
/// fragment can sit here for [`IPV4_REASSEMBLY_TIMEOUT_NANOS`].
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ipv4Fragment {
    offset: usize,
    bytes: Box<[u8]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Ipv4ReassemblyEntry {
    key: Ipv4ReassemblyKey,
    header: [u8; IPV4_MAX_HEADER_LEN],
    header_len: usize,
    fragments: Vec<Ipv4Fragment>,
    total_payload_len: Option<usize>,
    cached_bytes: usize,
    updated_at: StackInstant,
}

#[derive(Clone, Debug)]
struct Ipv4ReassemblyCache {
    entries: ArrayVec<Ipv4ReassemblyEntry, MAX_IPV4_REASSEMBLY_ENTRIES>,
    cached_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ipv4ReassemblyResult {
    Complete(Bytes),
    NeedMoreFragments,
    InvalidFragment,
    CacheFull,
}

type TcpEndpointIndex = SocketIndex<TcpEndpointKey, TCP_ENDPOINT_INDEX_SLOTS>;
type TcpListenerIndex = SocketIndex<TcpEndpoint, TCP_LISTENER_INDEX_SLOTS>;
type UdpBindingIndex = SocketIndex<UdpSocketBinding, UDP_BINDING_INDEX_SLOTS>;

impl PathMtuKey {
    const fn new(source: IpAddress, destination: IpAddress) -> Self {
        Self {
            source,
            destination,
        }
    }

    fn hash(self) -> usize {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        hash = mix_ip_address(hash, self.source);
        hash = mix_ip_address(hash, self.destination);
        hash as usize
    }

    const fn minimum_path_mtu(self) -> usize {
        match (self.source, self.destination) {
            (IpAddress::Ipv4(_), IpAddress::Ipv4(_)) => IPV4_MINIMUM_PATH_MTU,
            (IpAddress::Ipv6(_), IpAddress::Ipv6(_)) => IPV6_MINIMUM_LINK_MTU,
            _ => panic!("PMTU key address families must match"),
        }
    }
}

impl PathMtuEntry {
    fn expired(&self, now: StackInstant) -> bool {
        now.nanos().saturating_sub(self.updated_at.nanos()) >= PATH_MTU_AGE_NANOS
    }
}

impl PathMtuTable {
    const fn new() -> Self {
        Self {
            entries: ArrayVec::new_const(),
        }
    }

    fn get(&self, key: PathMtuKey, now: StackInstant) -> Option<usize> {
        self.entries
            .iter()
            .find(|entry| entry.key == key && !entry.expired(now))
            .map(|entry| entry.mtu)
    }

    fn expire(&mut self, now: StackInstant) {
        let mut index = 0;
        while index < self.entries.len() {
            if self.entries[index].expired(now) {
                self.entries.swap_remove(index);
            } else {
                index += 1;
            }
        }
    }

    fn update_if_less(
        &mut self,
        key: PathMtuKey,
        new_mtu: usize,
        interface_ip_mtu: usize,
        now: StackInstant,
    ) -> bool {
        if new_mtu == 0 {
            return false;
        }
        self.expire(now);
        let clamped_mtu = new_mtu.max(key.minimum_path_mtu());
        if clamped_mtu >= interface_ip_mtu {
            return false;
        }
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.key == key) {
            if clamped_mtu < entry.mtu {
                entry.mtu = clamped_mtu;
                entry.updated_at = now;
                return true;
            }
            return false;
        }
        if self.entries.is_full() {
            let index = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(index, entry)| {
                    (
                        entry.updated_at,
                        entry.key.hash().abs_diff(key.hash()),
                        *index,
                    )
                })
                .map(|(index, _)| index)
                .expect("full PMTU table must contain at least one entry");
            self.entries[index] = PathMtuEntry {
                key,
                mtu: clamped_mtu,
                updated_at: now,
            };
            return true;
        }
        self.entries
            .try_push(PathMtuEntry {
                key,
                mtu: clamped_mtu,
                updated_at: now,
            })
            .unwrap_or_else(|_| panic!("PMTU table reported capacity but push failed"));
        true
    }

    fn update_next_lower(
        &mut self,
        key: PathMtuKey,
        from: usize,
        interface_ip_mtu: usize,
        now: StackInstant,
    ) -> bool {
        let Some(next) = next_lower_pmtu_plateau(from) else {
            return false;
        };
        self.update_if_less(key, next, interface_ip_mtu, now)
    }
}

impl Ipv4ReassemblyKey {
    const fn new(packet: Ipv4Packet<'_>) -> Self {
        Self {
            source: packet.source,
            destination: packet.destination,
            protocol: packet.protocol,
            identification: packet.identification,
        }
    }

    fn hash(self) -> usize {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        hash = mix_ip_address(hash, IpAddress::Ipv4(self.source));
        hash = mix_ip_address(hash, IpAddress::Ipv4(self.destination));
        hash = mix_u8(hash, self.protocol.number());
        hash = mix_u16(hash, self.identification);
        hash as usize
    }
}

impl Ipv4Fragment {
    fn end(&self) -> usize {
        self.offset
            .checked_add(self.bytes.len())
            .unwrap_or_else(|| panic!("IPv4 fragment byte range overflowed"))
    }

    fn range_matches(&self, offset: usize, bytes: &[u8]) -> bool {
        self.offset == offset && *self.bytes == *bytes
    }

    fn overlaps(&self, offset: usize, end: usize) -> bool {
        self.offset < end && offset < self.end()
    }
}

impl Ipv4ReassemblyEntry {
    fn new(key: Ipv4ReassemblyKey, updated_at: StackInstant) -> Self {
        Self {
            key,
            header: [0; IPV4_MAX_HEADER_LEN],
            header_len: 0,
            fragments: Vec::new(),
            total_payload_len: None,
            cached_bytes: 0,
            updated_at,
        }
    }

    const fn has_header(&self) -> bool {
        self.header_len != 0
    }

    fn expired(&self, now: StackInstant) -> bool {
        now.nanos().saturating_sub(self.updated_at.nanos()) >= IPV4_REASSEMBLY_TIMEOUT_NANOS
    }

    fn insert_fragment(
        &mut self,
        packet: Ipv4Packet<'_>,
        packet_bytes: &[u8],
        now: StackInstant,
    ) -> Ipv4FragmentInsert {
        let payload_bytes = packet.payload;
        let offset = usize::from(packet.fragment_offset_blocks) * IPV4_FRAGMENT_BLOCK_SIZE;
        let end = offset
            .checked_add(payload_bytes.len())
            .unwrap_or_else(|| panic!("validated IPv4 fragment offset overflowed"));
        if self
            .fragments
            .iter()
            .any(|fragment| fragment.range_matches(offset, payload_bytes))
        {
            if offset == 0
                && self.has_header()
                && self.header_bytes() != &packet_bytes[..packet.header_len]
            {
                return Ipv4FragmentInsert::Invalid;
            }
            self.updated_at = now;
            return Ipv4FragmentInsert::Duplicate;
        }
        if self
            .fragments
            .iter()
            .any(|fragment| fragment.overlaps(offset, end))
        {
            return Ipv4FragmentInsert::Invalid;
        }
        if self.fragments.len() == MAX_IPV4_REASSEMBLY_FRAGMENTS {
            return Ipv4FragmentInsert::Invalid;
        }
        if let Some(total_payload_len) = self.total_payload_len
            && (end > total_payload_len || (packet.more_fragments && end >= total_payload_len))
        {
            return Ipv4FragmentInsert::Invalid;
        }
        let mut added_bytes = payload_bytes
            .len()
            .checked_add(IPV4_FRAGMENT_BOOKKEEPING_BYTES)
            .unwrap_or_else(|| panic!("IPv4 reassembly cached byte count overflowed"));
        if offset == 0 {
            if self.has_header() {
                return Ipv4FragmentInsert::Invalid;
            }
            self.header[..packet.header_len].copy_from_slice(&packet_bytes[..packet.header_len]);
            self.header_len = packet.header_len;
            added_bytes = added_bytes
                .checked_add(packet.header_len)
                .unwrap_or_else(|| panic!("IPv4 reassembly cached byte count overflowed"));
        }
        if !packet.more_fragments {
            if self
                .total_payload_len
                .is_some_and(|total_payload_len| total_payload_len != end)
            {
                return Ipv4FragmentInsert::Invalid;
            }
            self.total_payload_len = Some(end);
        }
        if self.has_header()
            && self
                .total_payload_len
                .is_some_and(|total_payload_len| total_payload_len > self.max_payload_len())
        {
            return Ipv4FragmentInsert::Invalid;
        }
        self.fragments.push(Ipv4Fragment {
            offset,
            bytes: Box::from(payload_bytes),
        });
        self.fragments.sort_by_key(|fragment| fragment.offset);
        self.cached_bytes = self
            .cached_bytes
            .checked_add(added_bytes)
            .unwrap_or_else(|| panic!("IPv4 reassembly entry byte accounting overflowed"));
        self.updated_at = now;
        Ipv4FragmentInsert::Added {
            added_bytes,
            complete: self.complete(),
        }
    }

    fn reassemble(&self) -> Bytes {
        let total_payload_len = self
            .total_payload_len
            .expect("IPv4 reassembly requires final payload length");
        assert!(
            self.has_header(),
            "IPv4 reassembly requires first-fragment header"
        );
        assert!(
            self.complete(),
            "IPv4 reassembly cannot run with missing fragments"
        );
        let total_len = self
            .header_len
            .checked_add(total_payload_len)
            .unwrap_or_else(|| panic!("IPv4 reassembled packet length overflowed"));
        let total_len_u16 =
            u16::try_from(total_len).expect("IPv4 reassembled packet exceeds u16 total length");
        let mut packet = Vec::with_capacity(total_len);
        packet.extend_from_slice(self.header_bytes());
        packet.resize(total_len, 0);
        for fragment in &self.fragments {
            let start = self
                .header_len
                .checked_add(fragment.offset)
                .unwrap_or_else(|| panic!("IPv4 reassembled fragment start overflowed"));
            let end = start
                .checked_add(fragment.bytes.len())
                .unwrap_or_else(|| panic!("IPv4 reassembled fragment end overflowed"));
            packet[start..end].copy_from_slice(&fragment.bytes);
        }
        packet[2..4].copy_from_slice(&total_len_u16.to_be_bytes());
        packet[6..8].copy_from_slice(&0u16.to_be_bytes());
        packet[10..12].copy_from_slice(&0u16.to_be_bytes());
        let checksum = ipv4_checksum(&packet[..self.header_len]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        Bytes::from(packet)
    }

    fn complete(&self) -> bool {
        let Some(total_payload_len) = self.total_payload_len else {
            return false;
        };
        if !self.has_header() {
            return false;
        }
        let mut next_offset = 0usize;
        for fragment in &self.fragments {
            if fragment.offset != next_offset {
                return false;
            }
            next_offset = fragment.end();
        }
        next_offset == total_payload_len
    }

    fn header_bytes(&self) -> &[u8] {
        &self.header[..self.header_len]
    }

    const fn max_payload_len(&self) -> usize {
        IPV4_MAX_REASSEMBLED_PACKET_LEN - self.header_len
    }
}

impl Ipv4ReassemblyCache {
    const fn new() -> Self {
        Self {
            entries: ArrayVec::new_const(),
            cached_bytes: 0,
        }
    }

    fn process_fragment(
        &mut self,
        packet: Ipv4Packet<'_>,
        packet_bytes: &[u8],
        now: StackInstant,
    ) -> Ipv4ReassemblyResult {
        self.expire(now);
        if !Self::fragment_shape_valid(packet) {
            self.remove_key(Ipv4ReassemblyKey::new(packet));
            return Ipv4ReassemblyResult::InvalidFragment;
        }
        let key = Ipv4ReassemblyKey::new(packet);
        let fragment_offset = usize::from(packet.fragment_offset_blocks) * IPV4_FRAGMENT_BLOCK_SIZE;
        let fragment_end = fragment_offset
            .checked_add(packet.payload.len())
            .unwrap_or_else(|| panic!("validated IPv4 fragment offset overflowed"));
        if fragment_end > IPV4_MAX_REASSEMBLED_PAYLOAD_LEN {
            self.remove_key(key);
            return Ipv4ReassemblyResult::InvalidFragment;
        }
        let Some(index) = self.entry_index_or_insert(key, now) else {
            return Ipv4ReassemblyResult::CacheFull;
        };
        let header_added =
            if packet.fragment_offset_blocks == 0 && !self.entries[index].has_header() {
                packet.header_len
            } else {
                0
            };
        let expected_added = packet
            .payload
            .len()
            .checked_add(header_added)
            .and_then(|bytes| bytes.checked_add(IPV4_FRAGMENT_BOOKKEEPING_BYTES))
            .unwrap_or_else(|| panic!("IPv4 reassembly expected byte count overflowed"));
        if !self.make_room_for(index, expected_added) {
            return Ipv4ReassemblyResult::CacheFull;
        }
        let insert = self.entries[index].insert_fragment(packet, packet_bytes, now);
        match insert {
            Ipv4FragmentInsert::Duplicate => Ipv4ReassemblyResult::NeedMoreFragments,
            Ipv4FragmentInsert::Invalid => {
                self.remove_index(index);
                Ipv4ReassemblyResult::InvalidFragment
            }
            Ipv4FragmentInsert::Added {
                added_bytes,
                complete,
            } => {
                self.cached_bytes = self
                    .cached_bytes
                    .checked_add(added_bytes)
                    .unwrap_or_else(|| panic!("IPv4 reassembly cache byte accounting overflowed"));
                if complete {
                    let packet = self.entries[index].reassemble();
                    self.remove_index(index);
                    Ipv4ReassemblyResult::Complete(packet)
                } else {
                    Ipv4ReassemblyResult::NeedMoreFragments
                }
            }
        }
    }

    fn retain_destinations(&mut self, mut keep: impl FnMut(Ipv4ReassemblyKey) -> bool) {
        let mut index = 0;
        while index < self.entries.len() {
            if keep(self.entries[index].key) {
                index += 1;
            } else {
                self.remove_index(index);
            }
        }
    }

    /// When the entry that expires first does, or `None` with nothing
    /// cached. The stack's timer path wakes for it, so a fragment never
    /// outlives its timeout for want of another arrival.
    fn next_deadline(&self) -> Option<StackInstant> {
        self.entries
            .iter()
            .map(|entry| {
                entry
                    .updated_at
                    .nanos()
                    .saturating_add(IPV4_REASSEMBLY_TIMEOUT_NANOS)
            })
            .min()
            .map(StackInstant::from_nanos)
    }

    fn expire(&mut self, now: StackInstant) {
        let mut index = 0;
        while index < self.entries.len() {
            if self.entries[index].expired(now) {
                self.remove_index(index);
            } else {
                index += 1;
            }
        }
    }

    fn fragment_shape_valid(packet: Ipv4Packet<'_>) -> bool {
        packet.is_fragmented()
            && !packet.payload.is_empty()
            && (!packet.more_fragments
                || packet
                    .payload
                    .len()
                    .is_multiple_of(IPV4_FRAGMENT_BLOCK_SIZE))
            && packet.fragment_offset_blocks <= IPV4_MAX_FRAGMENT_BLOCKS
    }

    fn entry_index_or_insert(
        &mut self,
        key: Ipv4ReassemblyKey,
        now: StackInstant,
    ) -> Option<usize> {
        if let Some(index) = self.entries.iter().position(|entry| entry.key == key) {
            return Some(index);
        }
        if self.entries.is_full() {
            self.evict_for_key(key)?;
        }
        self.entries
            .try_push(Ipv4ReassemblyEntry::new(key, now))
            .unwrap_or_else(|_| panic!("IPv4 reassembly table reported room but insert failed"));
        Some(self.entries.len() - 1)
    }

    fn make_room_for(&mut self, protected_index: usize, bytes: usize) -> bool {
        while self
            .cached_bytes
            .checked_add(bytes)
            .is_some_and(|bytes| bytes > MAX_IPV4_REASSEMBLY_BYTES)
        {
            let Some(victim) = self.oldest_index_except(protected_index) else {
                return false;
            };
            self.remove_index(victim);
        }
        true
    }

    fn evict_for_key(&mut self, key: Ipv4ReassemblyKey) -> Option<()> {
        let index = self
            .entries
            .iter()
            .enumerate()
            .min_by_key(|(index, entry)| {
                (
                    entry.updated_at,
                    entry.key.hash().abs_diff(key.hash()),
                    *index,
                )
            })
            .map(|(index, _)| index)?;
        self.remove_index(index);
        Some(())
    }

    fn oldest_index_except(&self, protected_index: usize) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != protected_index)
            .min_by_key(|(index, entry)| (entry.updated_at, *index))
            .map(|(index, _)| index)
    }

    fn remove_key(&mut self, key: Ipv4ReassemblyKey) {
        if let Some(index) = self.entries.iter().position(|entry| entry.key == key) {
            self.remove_index(index);
        }
    }

    fn remove_index(&mut self, index: usize) {
        let entry = self.entries.remove(index);
        self.cached_bytes = self
            .cached_bytes
            .checked_sub(entry.cached_bytes)
            .expect("IPv4 reassembly byte accounting underflowed");
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ipv4FragmentInsert {
    Added { added_bytes: usize, complete: bool },
    Duplicate,
    Invalid,
}

impl<C> TcpSocketSlab<C>
where
    C: CongestionControl,
{
    fn new(index_key: SipKey) -> Self {
        Self {
            inline_slots: [const { MaybeUninit::uninit() }; TCP_SOCKET_SLAB_CHUNK_SLOTS],
            heap_slots: core::array::from_fn(|_| None),
            occupied: [false; MAX_TCP_SOCKET_INDICES],
            free: core::array::from_fn(|index| MAX_TCP_SOCKETS - 1 - index),
            free_len: MAX_TCP_SOCKETS,
            half_open_free: core::array::from_fn(|index| MAX_TCP_SOCKET_INDICES - 1 - index),
            half_open_free_len: MAX_TCP_HALF_OPEN,
            active: [0; MAX_TCP_SOCKET_INDICES],
            active_positions: [0; MAX_TCP_SOCKET_INDICES],
            active_len: 0,
            endpoint_index: TcpEndpointIndex::new(index_key),
            listener_index: TcpListenerIndex::new(index_key),
            terminal_errors: [None; MAX_TCP_SOCKET_INDICES],
        }
    }

    const fn active_len(&self) -> usize {
        self.active_len
    }

    const fn has_free_slot(&self) -> bool {
        self.free_len != 0
    }

    const fn has_free_half_open_slot(&self) -> bool {
        self.half_open_free_len != 0
    }

    /// Whether any half-open entry exists.
    const fn has_half_open(&self) -> bool {
        self.half_open_free_len != MAX_TCP_HALF_OPEN
    }

    fn active_index(&self, slot: usize) -> usize {
        *self
            .active
            .get(slot)
            .unwrap_or_else(|| panic!("TCP active socket slot {slot} is outside active set"))
    }

    fn get(&self, index: usize) -> Option<&TcpSocket<C>> {
        if self.occupied.get(index).copied().unwrap_or(false) {
            Some(self.slot_ref(index))
        } else {
            None
        }
    }

    fn get_mut(&mut self, index: usize) -> Option<&mut TcpSocket<C>> {
        if self.occupied.get(index).copied().unwrap_or(false) {
            Some(self.slot_mut(index))
        } else {
            None
        }
    }

    fn insert(&mut self, socket: TcpSocket<C>) -> SocketId {
        if self.free_len == 0 {
            panic!("TCP socket slab is full");
        };
        self.free_len -= 1;
        let index = self.free[self.free_len];
        self.place(index, socket);
        socket_id(index)
    }

    /// Stores `socket` in the half-open table and returns its index, which
    /// is never a [`SocketId`]: the socket becomes one only when
    /// [`Stack::promote_half_open`] moves it into the slab.
    fn insert_half_open(&mut self, socket: TcpSocket<C>) -> usize {
        if self.half_open_free_len == 0 {
            panic!("TCP half-open table is full");
        };
        self.half_open_free_len -= 1;
        let index = self.half_open_free[self.half_open_free_len];
        self.place(index, socket);
        index
    }

    fn place(&mut self, index: usize, socket: TcpSocket<C>) {
        self.materialize_slot_chunk(index);
        assert!(
            !self.occupied[index],
            "TCP socket slab free list is corrupt"
        );
        self.slot_storage_mut(index).write(socket);
        self.occupied[index] = true;
        self.terminal_errors[index] = None;
        self.insert_indices(index);
        self.insert_active(index);
    }

    fn remove(&mut self, index: usize) -> Option<TcpSocket<C>> {
        if !self.occupied.get(index).copied().unwrap_or(false) {
            return None;
        }
        self.remove_indices(index);
        // SAFETY: `self.occupied[index]` was checked above; it is set to `true` only
        // after `place` initializes the slot and cleared immediately below so the
        // moved-out `TcpSocket` cannot be read or dropped again.
        let socket = unsafe { self.slot_storage_mut(index).assume_init_read() };
        self.occupied[index] = false;
        self.terminal_errors[index] = None;
        self.remove_active(index);
        if is_tcp_half_open_index(index) {
            self.half_open_free[self.half_open_free_len] = index;
            self.half_open_free_len += 1;
        } else {
            self.free[self.free_len] = index;
            self.free_len += 1;
        }
        Some(socket)
    }

    fn insert_active(&mut self, index: usize) {
        assert!(
            self.active_len < MAX_TCP_SOCKET_INDICES,
            "TCP active socket index is full"
        );
        self.active_positions[index] = self.active_len;
        self.active[self.active_len] = index;
        self.active_len += 1;
    }

    fn remove_active(&mut self, index: usize) {
        assert!(self.active_len != 0, "TCP active socket index underflowed");
        let position = self.active_positions[index];
        assert!(
            position < self.active_len && self.active[position] == index,
            "TCP active socket index is corrupt"
        );
        self.active_len -= 1;
        let moved = self.active[self.active_len];
        self.active[position] = moved;
        self.active_positions[moved] = position;
    }

    fn find_endpoint(&self, local: TcpEndpoint, remote: TcpEndpoint) -> Option<usize> {
        self.endpoint_index
            .lookup(TcpEndpointKey::new(local, remote))
    }

    fn terminal_error(&self, index: usize) -> Option<TcpConnectTerminalError> {
        *self
            .terminal_errors
            .get(index)
            .unwrap_or_else(|| panic!("TCP terminal error index {index} is outside socket slab"))
    }

    fn set_terminal_error(&mut self, index: usize, error: TcpConnectTerminalError) {
        let slot = self
            .terminal_errors
            .get_mut(index)
            .unwrap_or_else(|| panic!("TCP terminal error index {index} is outside socket slab"));
        *slot = Some(error);
    }

    fn find_listener(&self, local: TcpEndpoint) -> Option<usize> {
        self.listener_index
            .lookup(local)
            .or_else(|| self.listener_index.lookup(wildcard_endpoint(local)))
    }

    fn insert_indices(&mut self, index: usize) {
        let Some(socket) = self.get(index) else {
            panic!("TCP socket slab cannot index an unoccupied slot");
        };
        // A closed socket keeps neither key: nothing may look it up.
        let (endpoint_key, listener_key) = if socket.state() == crate::TcpState::Closed {
            (None, None)
        } else {
            tcp_socket_endpoint_keys(socket)
        };
        if let Some(key) = endpoint_key {
            self.endpoint_index.insert(key, index);
        }
        if let Some(key) = listener_key {
            self.listener_index.insert(key, index);
        }
    }

    fn remove_indices(&mut self, index: usize) {
        let Some(socket) = self.get(index) else {
            panic!("TCP socket slab cannot de-index an unoccupied slot");
        };
        let (endpoint_key, listener_key) = tcp_socket_endpoint_keys(socket);
        if let Some(key) = endpoint_key {
            self.endpoint_index.remove_if_eq(key, index);
        }
        if let Some(key) = listener_key {
            self.listener_index.remove_if_eq(key, index);
        }
    }

    fn slot_ref(&self, index: usize) -> &TcpSocket<C> {
        let (chunk, slot) = socket_slot_chunk(index);
        // SAFETY: all callers (`get` and `Clone` over `active[..active_len]`) only
        // pass `index` when `self.occupied[index]` is `true`, so the slot is initialized.
        unsafe { self.chunk_ref(chunk)[slot].assume_init_ref() }
    }

    fn slot_mut(&mut self, index: usize) -> &mut TcpSocket<C> {
        let (chunk, slot) = socket_slot_chunk(index);
        // SAFETY: the sole caller (`get_mut`) checks `self.occupied[index]` is `true`,
        // so the slot holds an initialized `TcpSocket`.
        unsafe { self.chunk_mut(chunk)[slot].assume_init_mut() }
    }

    fn slot_storage_mut(&mut self, index: usize) -> &mut MaybeUninit<TcpSocket<C>> {
        let (chunk, slot) = socket_slot_chunk(index);
        &mut self.chunk_mut(chunk)[slot]
    }

    fn materialize_slot_chunk(&mut self, index: usize) {
        let (chunk, _) = socket_slot_chunk(index);
        if chunk == 0 {
            return;
        }
        let heap_chunk = chunk - 1;
        if self.heap_slots[heap_chunk].is_none() {
            self.heap_slots[heap_chunk] = Some(Box::<[TcpSocket<C>]>::new_uninit_slice(
                TCP_SOCKET_SLAB_CHUNK_SLOTS,
            ));
        }
    }

    fn chunk_ref(&self, chunk: usize) -> &[MaybeUninit<TcpSocket<C>>] {
        if chunk == 0 {
            return &self.inline_slots;
        }
        self.heap_slots
            .get(chunk - 1)
            .and_then(Option::as_deref)
            .expect("TCP socket chunk is not materialized")
    }

    fn chunk_mut(&mut self, chunk: usize) -> &mut [MaybeUninit<TcpSocket<C>>] {
        if chunk == 0 {
            return &mut self.inline_slots;
        }
        self.heap_slots
            .get_mut(chunk - 1)
            .and_then(Option::as_deref_mut)
            .expect("TCP socket chunk is not materialized")
    }
}

impl<C> Clone for TcpSocketSlab<C>
where
    C: CongestionControl,
{
    fn clone(&self) -> Self {
        let mut cloned = Self {
            inline_slots: [const { MaybeUninit::uninit() }; TCP_SOCKET_SLAB_CHUNK_SLOTS],
            heap_slots: core::array::from_fn(|chunk| {
                self.heap_slots[chunk]
                    .as_ref()
                    .map(|_| Box::<[TcpSocket<C>]>::new_uninit_slice(TCP_SOCKET_SLAB_CHUNK_SLOTS))
            }),
            occupied: core::array::from_fn(|_| false),
            free: self.free,
            free_len: self.free_len,
            half_open_free: self.half_open_free,
            half_open_free_len: self.half_open_free_len,
            active: self.active,
            active_positions: self.active_positions,
            active_len: self.active_len,
            endpoint_index: self.endpoint_index.clone(),
            listener_index: self.listener_index.clone(),
            terminal_errors: self.terminal_errors,
        };
        for active_slot in 0..self.active_len {
            let index = self.active[active_slot];
            cloned
                .slot_storage_mut(index)
                .write(self.slot_ref(index).clone());
            cloned.occupied[index] = true;
        }
        cloned
    }
}

impl<C> fmt::Debug for TcpSocketSlab<C>
where
    C: CongestionControl,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpSocketSlab")
            .field("free_len", &self.free_len)
            .field("active_len", &self.active_len)
            .finish_non_exhaustive()
    }
}

impl<C> Drop for TcpSocketSlab<C>
where
    C: CongestionControl,
{
    fn drop(&mut self) {
        for active_slot in 0..self.active_len {
            let index = self.active[active_slot];
            if self.occupied[index] {
                // SAFETY: `self.occupied[index]` is `true` only while the slot holds an
                // initialized `TcpSocket`, and clearing it immediately below ensures it is
                // dropped at most once.
                unsafe {
                    self.slot_storage_mut(index).assume_init_drop();
                }
                self.occupied[index] = false;
            }
        }
    }
}

impl TcpEndpointKey {
    const fn new(local: TcpEndpoint, remote: TcpEndpoint) -> Self {
        Self { local, remote }
    }
}

impl IndexKey for TcpEndpointKey {
    fn hash_into<H: Hasher>(self, hasher: &mut H) {
        write_endpoint(hasher, self.local);
        write_endpoint(hasher, self.remote);
    }
}

impl IndexKey for TcpEndpoint {
    fn hash_into<H: Hasher>(self, hasher: &mut H) {
        write_endpoint(hasher, self);
    }
}

impl UdpSocketState {
    const fn new(binding: UdpSocketBinding) -> Self {
        Self {
            binding,
            pending_error: None,
            hop_limit: crate::DEFAULT_HOP_LIMIT,
            recverr_v4: false,
            recverr_v6: false,
            pmtu_discover: PmtuDiscover::Want,
            error_queue: VecDeque::new(),
        }
    }

    fn push_extended_error(&mut self, error: UdpExtendedError) {
        if self.error_queue.len() >= MAX_UDP_ERROR_QUEUE {
            let _ = self.error_queue.pop_front();
        }
        self.pending_error = Some(error.kind.into_udp());
        self.error_queue.push_back(error);
    }

    fn take_extended_error(&mut self) -> Option<UdpExtendedError> {
        let entry = self.error_queue.pop_front()?;
        self.pending_error = self.error_queue.front().map(|next| next.kind.into_udp());
        Some(entry)
    }

    fn clear_recverr_origin(&mut self, origin: UdpErrorOrigin) {
        self.error_queue.retain(|entry| entry.origin != origin);
        if self.error_queue.is_empty() {
            self.pending_error = None;
        }
    }
}

impl UdpSocketSlab {
    fn new(index_key: SipKey) -> Self {
        Self {
            sockets: [const { None }; MAX_UDP_SOCKETS],
            free: core::array::from_fn(|index| MAX_UDP_SOCKETS - 1 - index),
            free_len: MAX_UDP_SOCKETS,
            active: [0; MAX_UDP_SOCKETS],
            active_positions: [0; MAX_UDP_SOCKETS],
            active_len: 0,
            binding_index: UdpBindingIndex::new(index_key),
        }
    }

    fn insert(&mut self, binding: UdpSocketBinding) -> Result<UdpSocketId, StackError> {
        if self.binding_overlaps(binding) {
            return Err(StackError::AddressInUse);
        }
        if self.free_len == 0 {
            panic!("UDP socket slab is full");
        }
        self.free_len -= 1;
        let index = self.free[self.free_len];
        assert!(
            self.sockets[index].is_none(),
            "UDP socket slab free list is corrupt"
        );
        self.sockets[index] = Some(UdpSocketState::new(binding));
        self.binding_index.insert(binding, index);
        self.insert_active(index);
        Ok(udp_socket_id(index))
    }

    fn rebind(&mut self, socket: UdpSocketId, binding: UdpSocketBinding) -> Result<(), StackError> {
        let index = udp_socket_index(socket);
        let old_binding = self
            .sockets
            .get(index)
            .and_then(Option::as_ref)
            .ok_or(StackError::UnknownSocket)?
            .binding;
        if old_binding == binding {
            return Ok(());
        }
        if self.binding_overlaps_except(binding, index) {
            return Err(StackError::AddressInUse);
        }
        let state = self
            .sockets
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(StackError::UnknownSocket)?;
        self.binding_index.remove(old_binding);
        state.binding = binding;
        state.pending_error = None;
        state.error_queue.clear();
        self.binding_index.insert(binding, index);
        Ok(())
    }

    fn remove(&mut self, index: usize) -> Option<UdpSocketState> {
        let socket = self.sockets.get_mut(index).and_then(Option::take)?;
        self.binding_index.remove(socket.binding);
        self.remove_active(index);
        self.free[self.free_len] = index;
        self.free_len += 1;
        Some(socket)
    }

    fn get(&self, index: usize) -> Option<&UdpSocketState> {
        self.sockets.get(index).and_then(Option::as_ref)
    }

    fn get_mut(&mut self, index: usize) -> Option<&mut UdpSocketState> {
        self.sockets.get_mut(index).and_then(Option::as_mut)
    }

    fn socket_for_packet(
        &self,
        source: IpAddress,
        source_port: u16,
        destination: IpAddress,
        destination_port: u16,
    ) -> Option<UdpSocketId> {
        let packet_binding = UdpSocketBinding::exact_packet_binding(
            source,
            source_port,
            destination,
            destination_port,
        );
        self.find_best_binding(packet_binding).map(udp_socket_id)
    }

    fn socket_for_connected_endpoint(
        &self,
        local: UdpEndpoint,
        remote: UdpEndpoint,
    ) -> Option<UdpSocketId> {
        self.binding_index
            .lookup(UdpSocketBinding::connected(local, remote))
            .or_else(|| {
                self.binding_index.lookup(UdpSocketBinding {
                    local_address: None,
                    local_port: local.port,
                    remote: Some(remote),
                })
            })
            .map(udp_socket_id)
    }

    fn set_pending_error(&mut self, socket: UdpSocketId, error: UdpSocketError) {
        let Some(state) = self
            .sockets
            .get_mut(udp_socket_index(socket))
            .and_then(Option::as_mut)
        else {
            panic!("UDP socket id resolved from index should exist");
        };
        state.pending_error = Some(error);
    }

    fn take_pending_error(
        &mut self,
        socket: UdpSocketId,
    ) -> Result<Option<UdpSocketError>, StackError> {
        self.sockets
            .get_mut(udp_socket_index(socket))
            .and_then(Option::as_mut)
            .map(|state| state.pending_error.take())
            .ok_or(StackError::UnknownSocket)
    }

    fn insert_active(&mut self, index: usize) {
        assert!(
            self.active_len < MAX_UDP_SOCKETS,
            "UDP active socket index is full"
        );
        self.active_positions[index] = self.active_len;
        self.active[self.active_len] = index;
        self.active_len += 1;
    }

    fn remove_active(&mut self, index: usize) {
        assert!(self.active_len != 0, "UDP active socket index underflowed");
        let position = self.active_positions[index];
        assert!(
            position < self.active_len && self.active[position] == index,
            "UDP active socket index is corrupt"
        );
        self.active_len -= 1;
        let moved = self.active[self.active_len];
        self.active[position] = moved;
        self.active_positions[moved] = position;
    }

    fn binding_overlaps(&self, binding: UdpSocketBinding) -> bool {
        self.binding_overlaps_except(binding, usize::MAX)
    }

    fn binding_overlaps_except(&self, binding: UdpSocketBinding, except_index: usize) -> bool {
        for active_slot in 0..self.active_len {
            let index = self.active[active_slot];
            if index == except_index {
                continue;
            }
            let socket = self
                .get(index)
                .expect("UDP active socket index referenced a missing socket");
            if socket.binding.overlaps(binding) {
                return true;
            }
        }
        false
    }

    fn find_best_binding(&self, packet_binding: UdpSocketBinding) -> Option<usize> {
        [
            packet_binding,
            UdpSocketBinding {
                remote: None,
                ..packet_binding
            },
            UdpSocketBinding {
                local_address: None,
                remote: packet_binding.remote,
                ..packet_binding
            },
            UdpSocketBinding {
                local_address: None,
                remote: None,
                ..packet_binding
            },
        ]
        .into_iter()
        .find_map(|candidate| self.binding_index.lookup(candidate))
        .or_else(|| self.find_overlapping_binding(packet_binding))
    }

    fn find_overlapping_binding(&self, packet_binding: UdpSocketBinding) -> Option<usize> {
        let remote = packet_binding
            .remote
            .expect("UDP packet binding must have a remote");
        let local_address = packet_binding
            .local_address
            .expect("UDP packet binding must have a local address");
        for active_slot in 0..self.active_len {
            let index = self.active[active_slot];
            let socket = self
                .get(index)
                .expect("UDP active socket index referenced a missing socket");
            if socket
                .binding
                .accepts(remote.address, remote.port, local_address)
            {
                return Some(index);
            }
        }
        None
    }
}

impl IndexKey for UdpSocketBinding {
    fn hash_into<H: Hasher>(self, hasher: &mut H) {
        match self.local_address {
            Some(address) => {
                hasher.write_u8(1);
                write_address(hasher, address);
            }
            None => hasher.write_u8(0),
        }
        hasher.write_u16(self.local_port);
        match self.remote {
            Some(remote) => {
                hasher.write_u8(1);
                write_address(hasher, remote.address);
                hasher.write_u16(remote.port);
            }
            None => hasher.write_u8(0),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Stack<C = BbrV3>
where
    C: CongestionControl,
{
    config: StackConfig,
    congestion: C,
    routes: RouteTable,
    path_mtu: PathMtuTable,
    ipv4_reassembly: Ipv4ReassemblyCache,
    ipv4_addresses: ArrayVec<Ipv4Cidr, 8>,
    /// Interface addresses. An autoconfigured entry carries its
    /// lifetimes and leaves the table, with its connected route, when its
    /// valid lifetime ends; [`Stack::drive_ipv6_autoconfig`] and every
    /// Router Advertisement advance them.
    ipv6_addresses: ArrayVec<Ipv6AddressEntry, 16>,
    /// Router-solicitation scheduling for stateless autoconfiguration.
    /// Owned by this stack, therefore by exactly one network shard; see
    /// the concurrency contract on [`crate::NeighborDiscovery`].
    ipv6_discovery: NeighborDiscovery,
    /// Recursive resolvers learned from a Router Advertisement's RDNSS
    /// option, the IPv6 counterpart of the DHCPv4 lease's DNS servers.
    ipv6_dns_servers: Ipv6DnsServers,
    ipv4_multicast_memberships: ArrayVec<Ipv4MulticastMembership, MAX_IPV4_MULTICAST_MEMBERSHIPS>,
    neighbors: NeighborCache,
    /// Addresses this stack has asked for and not had answered, with the
    /// pacing of the requests. Never published: a request belongs to the
    /// shard that made it.
    pending_resolutions: PendingResolutions,
    /// The bucket the ICMP and ICMPv6 errors this stack originates are
    /// drawn from.
    icmp_error_rate: IcmpRateLimit,
    /// The bucket echo replies of both families are drawn from, apart
    /// from the errors' so that a flood of echo requests, which any host
    /// can send, never silences them.
    icmp_echo_rate: IcmpRateLimit,
    outbound: OutboundFrameQueue,
    events: StackEvents,
    udp: UdpSocketSlab,
    udp_rx: Deque<UdpQueuedReceive, MAX_UDP_RX>,
    /// Echo requests sent from this shard, oldest first, each marked
    /// once its reply arrives. An unanswered one is what a reply or a
    /// path-MTU error quoting it has to match to be believed
    /// (RFC 5927 section 4.1); an answered one waits for its waiter.
    /// ICMP frames carry no port, so every reply lands on shard 0 and
    /// this table belongs to that shard alone.
    icmp_echo_exchanges: ArrayVec<IcmpEchoExchange, MAX_ICMP_ECHO_EXCHANGES>,
    udp_rx_counts: [u8; MAX_UDP_SOCKETS],
    tcp_accept: Deque<TcpQueuedAccept, MAX_TCP_ACCEPT>,
    tcp_listener_queues: TcpListenerQueues,
    /// The listener each unaccepted child was born under, indexed by the
    /// child's socket index: half-open entries and established connections
    /// still on the accept queue.
    tcp_listener_children: [Option<SocketId>; MAX_TCP_SOCKET_INDICES],
    /// Arrival order of the half-open entries, for eviction.
    tcp_half_open_ages: TcpHalfOpenAges,
    /// Connections the stack owns because their owner let go while they
    /// were still finishing an orderly close.
    tcp_orphans: TcpOrphans,
    /// The socket slab and, behind it, the half-open table: one set of
    /// indices, one endpoint index, one active list.
    tcp: TcpSocketSlab<C>,
    /// Position in the slab's active set where the next drive starts
    /// emitting: the socket whose turn the last full outbound queue cut
    /// short, so a socket late in the set is never behind every other
    /// socket on every drive. Taken modulo the set's current length.
    tcp_drive_start: usize,
    tcp_timers: BinaryHeap<TcpTimerEntry, Min, MAX_TCP_TIMER_ENTRIES>,
    tcp_timer_generations: [u32; MAX_TCP_SOCKET_INDICES],
    tcp_timer_deadlines: [Option<u64>; MAX_TCP_SOCKET_INDICES],
    tcp_receive_backpressured: [bool; MAX_TCP_SOCKET_INDICES],
    tcp_receive_backpressured_count: usize,
    tcp_transmit_counters: TcpTransmitCounters,
    tcp_receive_counters: TcpReceiveCounters,
}

/// The socket slots the stack is finishing on its own account.
///
/// A connection whose owner closed it while it still had a FIN sequence
/// to run has no owner left to read its events, drain its receive queue
/// or free its slot, so the stack keeps it and does all three itself.
/// Membership ends exactly when the socket reaches [`TcpState::Closed`]
/// and its slot, its endpoint and its timers go back to the slab.
///
/// Concurrency: this is `Stack` state, and a `Stack` belongs to one
/// shard, mutated behind `&mut self` by whichever processor holds that
/// shard. No operation here is reachable from another processor, so
/// nothing is atomic and nothing is padded. The set is a list rather
/// than a slot-wide bitmap because it is walked once per
/// [`Stack::drive_tcp`] and is empty on almost every walk.
#[derive(Clone, Debug)]
struct TcpOrphans {
    indices: ArrayVec<usize, MAX_TCP_SOCKETS>,
}

impl TcpOrphans {
    const fn new() -> Self {
        Self {
            indices: ArrayVec::new_const(),
        }
    }

    fn adopt(&mut self, index: usize) {
        if self.contains(index) {
            return;
        }
        self.indices
            .try_push(index)
            .unwrap_or_else(|_| panic!("TCP orphan set cannot exceed the socket slab"));
    }

    fn release(&mut self, index: usize) {
        if let Some(position) = self.indices.iter().position(|orphan| *orphan == index) {
            let _ = self.indices.swap_remove(position);
        }
    }

    fn contains(&self, index: usize) -> bool {
        self.indices.contains(&index)
    }

    fn len(&self) -> usize {
        self.indices.len()
    }

    /// The slot at `position` in the walk order, which
    /// [`TcpOrphans::release`] rearranges: a sweep that reclaims the
    /// orphan at `position` re-reads the same position rather than
    /// advancing past the one swapped into it.
    fn at(&self, position: usize) -> usize {
        *self
            .indices
            .get(position)
            .unwrap_or_else(|| panic!("TCP orphan position {position} is outside the orphan set"))
    }
}

/// When each half-open entry arrived, so a full table or a listener at its
/// backlog can give up the oldest.
///
/// An age is a position in arrival order, not a time: two SYNs in one
/// instant still have an order. Concurrency: `Stack` state, owned by one
/// shard, like [`TcpOrphans`].
#[derive(Clone, Debug)]
struct TcpHalfOpenAges {
    arrivals: [u64; MAX_TCP_HALF_OPEN],
    next: u64,
}

impl TcpHalfOpenAges {
    const fn new() -> Self {
        Self {
            arrivals: [0; MAX_TCP_HALF_OPEN],
            next: 0,
        }
    }

    /// Records that the entry at socket index `index` has just arrived.
    fn stamp(&mut self, index: usize) {
        self.arrivals[index - MAX_TCP_SOCKETS] = self.next;
        self.next += 1;
    }

    /// The arrival position of the entry at socket index `index`; smaller
    /// is older.
    fn arrival(&self, index: usize) -> u64 {
        self.arrivals[index - MAX_TCP_SOCKETS]
    }
}

/// What [`Stack::close_tcp_socket`] did with the socket it was handed.
///
/// The distinction matters to the caller only as bookkeeping: the
/// socket id is invalid either way from the moment the call returns,
/// because either the slot is already free or the stack owns what is
/// left of the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpCloseOutcome {
    /// The connection is over and its slot, port and timers are free.
    Reclaimed,
    /// The connection is running out its FIN sequence under the stack's
    /// ownership, and will be reclaimed when it reaches
    /// [`TcpState::Closed`].
    Finishing,
}

/// What this stack has put on the wire on behalf of its TCP sockets.
///
/// Cumulative and never reset, so a sample taken during a stall is read
/// against an earlier one rather than against zero. Kept on the stack
/// rather than on the socket because a socket that closes takes its own
/// history with it, and the question these answer — did this receiver
/// stop acknowledging, and did it reopen the window it closed — outlives
/// any one connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TcpTransmitCounters {
    acks_sent: u64,
    window_updates_sent: u64,
    retransmits_sent: u64,
}

/// A snapshot of what a stack's TCP layer is doing, for the statistics
/// path to report per shard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpStackCounters {
    /// Acknowledgements this stack has put on the wire, duplicates
    /// included.
    pub acks_sent: u64,
    /// Those of them that advertised a larger receive window than the
    /// peer had last been told about.
    pub window_updates_sent: u64,
    /// Segments retransmitted, by timer or by fast retransmit.
    pub retransmits_sent: u64,
    /// Connections this stack currently holds, orphans included: an
    /// orphan keeps its slot in the socket slab until the sweep reclaims
    /// it, and the count walks that slab.
    pub sockets: u32,
    /// How many of `sockets` are orphans: closed by their owner while the
    /// stack still runs out the connection (FIN exchange, retransmission,
    /// `TIME-WAIT`).
    pub orphan_sockets: u32,
    /// What those orphans still owe their peers, in bytes: sent and
    /// unacknowledged plus queued and unsent.
    pub orphan_send_queued_bytes: u64,
    /// Orphans in `FIN-WAIT-1`: their FIN is sent, unacknowledged.
    pub orphan_fin_wait_1: u32,
    /// Orphans in `FIN-WAIT-2`: their FIN is acknowledged, the peer's
    /// has not arrived.
    pub orphan_fin_wait_2: u32,
    /// Orphans in `CLOSING`: both FINs crossed, theirs unacknowledged.
    pub orphan_closing: u32,
    /// Orphans in `LAST-ACK`: the peer closed first and their FIN is
    /// unacknowledged.
    pub orphan_last_ack: u32,
    /// Orphans in `TIME-WAIT`: waiting out the 2MSL timer.
    pub orphan_time_wait: u32,
    /// Orphans in any other state (`CLOSED` awaiting the sweep,
    /// `ESTABLISHED`, `CLOSE-WAIT`, `SYN-SENT`, `SYN-RECEIVED`).
    pub orphan_other_state: u32,
    /// Orphans whose retransmission timer is armed: a sent segment
    /// awaits acknowledgement.
    pub orphan_retransmit_armed: u32,
    /// How many of them have a full receive queue and are refusing
    /// segments. A count that stays nonzero while `sockets` is zero is a
    /// leaked window, and the stack will refuse frames for ever.
    pub receive_backpressured_sockets: u32,
    /// The receive window those connections advertise between them, in
    /// bytes. Zero with a nonzero `sockets` is a shut receiver.
    pub receive_window_bytes: u64,
    /// In-order data waiting in receive queues that user space has not
    /// read yet, in bytes, summed across connections on this shard.
    pub receive_queued_bytes: u64,
    /// Data held in out-of-order reassembly queues across connections on
    /// this shard, in bytes.
    pub out_of_order_queued_bytes: u64,
    /// Segments received whose whole payload lies at or below
    /// `receive_next`, indicating the peer resent data it had already
    /// sent.
    pub peer_retransmits_received: u64,
    /// Duplicate acknowledgements requested by connections on this shard.
    pub duplicate_acks_requested: u64,
}

#[derive(Clone, Debug)]
struct OutboundFrameQueue {
    frames: [PacketBuffer; MAX_OUTBOUND_FRAMES],
    tcp_ack_keys: [Option<TcpAckReplaceKey>; MAX_OUTBOUND_FRAMES],
    ready: Deque<usize, MAX_OUTBOUND_FRAMES>,
    free: Deque<usize, MAX_OUTBOUND_FRAMES>,
}

#[derive(Clone)]
struct TcpListenerQueues {
    queues: [Option<TcpListenerQueue>; MAX_TCP_SOCKETS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpAckReplaceKey {
    local: TcpEndpoint,
    remote: TcpEndpoint,
    sequence: u32,
    acknowledgement: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpResetResponse {
    local: TcpEndpoint,
    remote: TcpEndpoint,
    header: TcpHeader,
}

impl TcpAckReplaceKey {
    /// Whether a queued acknowledgement is made redundant by a newer one.
    ///
    /// Only a *strictly* newer acknowledgement supersedes: two frames
    /// carrying the same acknowledgement are duplicate ACKs, and their
    /// count is the loss signal the peer counts to three before it
    /// fast-retransmits. Folding them into one slot is what leaves a
    /// hole to be recovered by the peer's retransmission timer instead.
    fn can_replace(self, replacement: Self) -> bool {
        self.local == replacement.local
            && self.remote == replacement.remote
            && self.sequence == replacement.sequence
            && crate::tcp::sequence_lt(self.acknowledgement, replacement.acknowledgement)
    }
}

impl OutboundFrameQueue {
    fn new() -> Self {
        let mut free = Deque::new();
        for index in 0..MAX_OUTBOUND_FRAMES {
            free.push_back(index)
                .unwrap_or_else(|_| panic!("outbound frame free queue overflowed during init"));
        }
        Self {
            frames: core::array::from_fn(|_| PacketBuffer::new()),
            tcp_ack_keys: [None; MAX_OUTBOUND_FRAMES],
            ready: Deque::new(),
            free,
        }
    }

    fn reserve(&mut self) -> Result<usize, StackError> {
        self.free.pop_front().ok_or(StackError::OutputQueueFull)
    }

    fn has_free_slot(&self) -> bool {
        !self.free.is_empty()
    }

    fn free_slots(&self) -> usize {
        self.free.len()
    }

    fn frame_mut(&mut self, slot: usize) -> &mut PacketBuffer {
        self.frames
            .get_mut(slot)
            .unwrap_or_else(|| panic!("outbound frame slot {slot} is outside slab"))
    }

    fn commit(&mut self, slot: usize) {
        self.ready
            .push_back(slot)
            .unwrap_or_else(|_| panic!("outbound ready queue overflowed after slot reserve"));
    }

    fn release(&mut self, slot: usize) {
        self.frame_mut(slot).clear();
        self.tcp_ack_keys[slot] = None;
        self.free
            .push_back(slot)
            .unwrap_or_else(|_| panic!("outbound free queue overflowed after slot release"));
    }

    fn push_front(&mut self, frame: PacketBuffer) {
        let slot = self
            .reserve()
            .unwrap_or_else(|_| panic!("outbound frame queue had no slot for restore"));
        *self.frame_mut(slot) = frame;
        self.tcp_ack_keys[slot] = None;
        self.ready
            .push_front(slot)
            .unwrap_or_else(|_| panic!("outbound ready queue overflowed after frame restore"));
    }

    fn pop(&mut self) -> Option<PacketBuffer> {
        let slot = self.ready.pop_front()?;
        let frame = core::mem::take(self.frame_mut(slot));
        self.tcp_ack_keys[slot] = None;
        self.free
            .push_back(slot)
            .unwrap_or_else(|_| panic!("outbound free queue overflowed after frame pop"));
        Some(frame)
    }

    fn set_tcp_ack_key(&mut self, slot: usize, key: TcpAckReplaceKey) {
        self.tcp_ack_keys[slot] = Some(key);
    }

    fn replace_ready_tcp_ack(
        &mut self,
        key: TcpAckReplaceKey,
        encode: impl FnOnce(&mut PacketBuffer) -> Result<(), StackError>,
    ) -> Result<bool, StackError> {
        let mut replacement = None;
        for slot in self.ready.iter().copied() {
            if self.tcp_ack_keys[slot].is_some_and(|queued| queued.can_replace(key)) {
                replacement = Some(slot);
                break;
            }
        }
        let Some(slot) = replacement else {
            return Ok(false);
        };
        let frame = self.frame_mut(slot);
        frame.clear();
        encode(frame)?;
        self.tcp_ack_keys[slot] = Some(key);
        Ok(true)
    }

    fn try_submit_slices<E>(
        &mut self,
        limit: usize,
        submit: impl FnOnce(&[TxFrameRef<'_>]) -> Result<Option<usize>, E>,
    ) -> Result<OutboundBatchStatus, E> {
        if limit == 0 || self.ready.is_empty() {
            return Ok(OutboundBatchStatus::Empty);
        }

        let mut frames = ArrayVec::<TxFrameRef<'_>, MAX_OUTBOUND_FRAMES>::new();
        for slot in self.ready.iter().copied().take(limit) {
            frames
                .try_push(self.frames[slot].as_tx_frame())
                .unwrap_or_else(|_| panic!("outbound slice batch exceeded frame queue capacity"));
        }
        let offered = frames.len();
        let Some(accepted) = submit(frames.as_slice())? else {
            return Ok(OutboundBatchStatus::Deferred);
        };
        assert!(
            accepted <= offered,
            "network interface accepted more frames than offered"
        );
        drop(frames);

        let mut accepted_bytes = 0usize;
        for _ in 0..accepted {
            let slot = self
                .ready
                .pop_front()
                .expect("outbound ready queue lost submitted frame");
            accepted_bytes = accepted_bytes.saturating_add(self.frames[slot].as_slice().len());
            self.release(slot);
        }
        Ok(OutboundBatchStatus::Submitted {
            offered,
            accepted,
            accepted_bytes,
        })
    }
}

impl TcpListenerQueues {
    const fn new() -> Self {
        Self {
            queues: [None; MAX_TCP_SOCKETS],
        }
    }

    fn insert(&mut self, listener: SocketId, backlog: TcpListenBacklog) {
        let index = socket_index(listener);
        assert!(
            self.queues[index].is_none(),
            "TCP listener queue already exists for socket"
        );
        self.queues[index] = Some(TcpListenerQueue::new(backlog));
    }

    fn remove(&mut self, listener: SocketId) -> Option<TcpListenerQueue> {
        self.queues[socket_index(listener)].take()
    }

    fn at_bound(&self, listener: SocketId) -> bool {
        self.queue(listener).at_bound()
    }

    fn half_open(&self, listener: SocketId) -> usize {
        self.queue(listener).half_open
    }

    fn reserve_half_open(&mut self, listener: SocketId) {
        self.queue_mut(listener).reserve_half_open();
    }

    fn release_half_open(&mut self, listener: SocketId) {
        self.queue_mut(listener).release_half_open();
    }

    fn promote_half_open(&mut self, listener: SocketId) {
        self.queue_mut(listener).promote_half_open();
    }

    fn release(&mut self, listener: SocketId) {
        self.queue_mut(listener).release();
    }

    fn queue(&self, listener: SocketId) -> &TcpListenerQueue {
        self.queues[socket_index(listener)]
            .as_ref()
            .unwrap_or_else(|| panic!("TCP listener socket has no backlog queue"))
    }

    fn queue_mut(&mut self, listener: SocketId) -> &mut TcpListenerQueue {
        self.queues[socket_index(listener)]
            .as_mut()
            .unwrap_or_else(|| panic!("TCP listener socket has no backlog queue"))
    }
}

impl fmt::Debug for TcpListenerQueues {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self.queues.iter().filter(|queue| queue.is_some()).count();
        formatter
            .debug_struct("TcpListenerQueues")
            .field("len", &len)
            .finish_non_exhaustive()
    }
}

impl Stack<BbrV3> {
    pub fn new(config: StackConfig) -> Self {
        Self::new_with_congestion(config, BbrV3::new(1460))
    }
}

impl<C> Stack<C>
where
    C: CongestionControl,
{
    pub fn new_with_congestion(config: StackConfig, congestion: C) -> Self {
        let index_key = config.secret.derive(KeyDomain::SocketIndex);
        Self {
            config,
            congestion,
            routes: RouteTable::new(),
            path_mtu: PathMtuTable::new(),
            ipv4_reassembly: Ipv4ReassemblyCache::new(),
            ipv4_addresses: ArrayVec::new(),
            ipv6_addresses: ArrayVec::new(),
            ipv6_discovery: NeighborDiscovery::new(),
            ipv6_dns_servers: Ipv6DnsServers::new(),
            ipv4_multicast_memberships: ArrayVec::new(),
            neighbors: NeighborCache::new(),
            pending_resolutions: PendingResolutions::new(),
            icmp_error_rate: IcmpRateLimit::new(),
            icmp_echo_rate: IcmpRateLimit::new(),
            outbound: OutboundFrameQueue::new(),
            events: StackEvents::new(),
            udp: UdpSocketSlab::new(index_key),
            udp_rx: Deque::new(),
            icmp_echo_exchanges: ArrayVec::new(),
            udp_rx_counts: [0; MAX_UDP_SOCKETS],
            tcp_accept: Deque::new(),
            tcp_listener_queues: TcpListenerQueues::new(),
            tcp_listener_children: [None; MAX_TCP_SOCKET_INDICES],
            tcp_half_open_ages: TcpHalfOpenAges::new(),
            tcp_orphans: TcpOrphans::new(),
            tcp: TcpSocketSlab::new(index_key),
            tcp_drive_start: 0,
            tcp_timers: BinaryHeap::new(),
            tcp_timer_generations: [0; MAX_TCP_SOCKET_INDICES],
            tcp_timer_deadlines: [None; MAX_TCP_SOCKET_INDICES],
            tcp_receive_backpressured: [false; MAX_TCP_SOCKET_INDICES],
            tcp_receive_backpressured_count: 0,
            tcp_transmit_counters: TcpTransmitCounters::default(),
            tcp_receive_counters: TcpReceiveCounters::default(),
        }
    }

    /// What this stack's TCP layer has sent and what it is advertising.
    pub fn tcp_counters(&self) -> TcpStackCounters {
        let mut sockets = 0u32;
        let mut orphan_sockets = 0u32;
        let mut orphan_send_queued_bytes = 0u64;
        let mut orphan_fin_wait_1 = 0u32;
        let mut orphan_fin_wait_2 = 0u32;
        let mut orphan_closing = 0u32;
        let mut orphan_last_ack = 0u32;
        let mut orphan_time_wait = 0u32;
        let mut orphan_other_state = 0u32;
        let mut orphan_retransmit_armed = 0u32;
        let mut receive_window_bytes = 0u64;
        let mut receive_queued_bytes = 0u64;
        let mut out_of_order_queued_bytes = 0u64;
        for active_slot in 0..self.tcp.active_len() {
            let index = self.tcp.active_index(active_slot);
            let Some(socket) = self.tcp.get(index) else {
                continue;
            };
            sockets += 1;
            if self.tcp_orphans.contains(index) {
                orphan_sockets += 1;
                orphan_send_queued_bytes =
                    orphan_send_queued_bytes.saturating_add(socket.send_queued_bytes());
                let by_state = match socket.state() {
                    TcpState::FinWait1 => &mut orphan_fin_wait_1,
                    TcpState::FinWait2 => &mut orphan_fin_wait_2,
                    TcpState::Closing => &mut orphan_closing,
                    TcpState::LastAck => &mut orphan_last_ack,
                    TcpState::TimeWait => &mut orphan_time_wait,
                    TcpState::Closed
                    | TcpState::Listen
                    | TcpState::SynSent
                    | TcpState::SynReceived
                    | TcpState::Established
                    | TcpState::CloseWait => &mut orphan_other_state,
                };
                *by_state += 1;
                orphan_retransmit_armed += u32::from(socket.retransmission_timer_armed());
            }
            receive_window_bytes = receive_window_bytes
                .saturating_add(u64::from(socket.advertised_receive_window_bytes()));
            receive_queued_bytes =
                receive_queued_bytes.saturating_add(socket.receive_queued_bytes() as u64);
            out_of_order_queued_bytes =
                out_of_order_queued_bytes.saturating_add(socket.out_of_order_queued_bytes() as u64);
        }
        TcpStackCounters {
            acks_sent: self.tcp_transmit_counters.acks_sent,
            window_updates_sent: self.tcp_transmit_counters.window_updates_sent,
            retransmits_sent: self.tcp_transmit_counters.retransmits_sent,
            sockets,
            orphan_sockets,
            orphan_send_queued_bytes,
            orphan_fin_wait_1,
            orphan_fin_wait_2,
            orphan_closing,
            orphan_last_ack,
            orphan_time_wait,
            orphan_other_state,
            orphan_retransmit_armed,
            receive_backpressured_sockets: self.tcp_receive_backpressured_count as u32,
            receive_window_bytes,
            receive_queued_bytes,
            out_of_order_queued_bytes,
            peer_retransmits_received: self.tcp_receive_counters.peer_retransmits_received,
            duplicate_acks_requested: self.tcp_receive_counters.duplicate_acks_requested,
        }
    }

    pub const fn config(&self) -> StackConfig {
        self.config
    }

    pub fn receive_backpressured(&self) -> bool {
        self.tcp_receive_backpressured_count != 0
    }

    pub fn routes(&self) -> &RouteTable {
        &self.routes
    }

    pub fn routes_mut(&mut self) -> &mut RouteTable {
        &mut self.routes
    }

    pub fn replace_routes(&mut self, routes: RouteTable) {
        self.routes = routes;
    }

    pub fn neighbors(&self) -> impl Iterator<Item = NeighborEntry> + '_ {
        self.neighbors.iter()
    }

    /// Applies a shared table of resolved neighbors to this stack.
    ///
    /// Replaces: every resolved entry, with `neighbors`, keeping the
    /// entries the cache would keep when the list is longer than its
    /// capacity (routes are replaced first so a gateway's entry is the one
    /// that survives). The table is the authority for resolved addresses,
    /// which is how a link reset that empties it empties every stack that
    /// applies it.
    ///
    /// Keeps: this stack's pending resolutions, which are its own and not
    /// in the table, so applying the table never makes it forget a request
    /// it is waiting on. A request the table answers is dropped, because
    /// its answer is now cached here.
    ///
    /// Nothing is downgraded: the table holds resolved neighbors only, so
    /// no entry it replaces can become a placeholder for an unresolved one.
    /// No [`StackEvent::NeighborUpdated`] is raised; the table is where the
    /// entries came from.
    pub fn replace_neighbors(&mut self, neighbors: impl IntoIterator<Item = NeighborEntry>) {
        self.neighbors.clear();
        let routes = &self.routes;
        for entry in neighbors {
            self.neighbors
                .learn(entry, |address| routes.is_gateway(address));
            self.pending_resolutions.answer(entry.ip);
        }
    }

    /// Caches a resolved neighbor, answers any request for it and reports
    /// it to whoever shares neighbors between stacks when the address is
    /// new or its link-layer address or state changed.
    pub fn learn_neighbor(&mut self, entry: NeighborEntry) {
        let changed = self
            .neighbors
            .get(entry.ip)
            .is_none_or(|existing| existing.mac != entry.mac || existing.state != entry.state);
        let routes = &self.routes;
        self.neighbors
            .learn(entry, |address| routes.is_gateway(address));
        // The address is resolved, so the requests for it are over.
        self.pending_resolutions.answer(entry.ip);
        if changed {
            self.push_event(StackEvent::NeighborUpdated(entry));
        }
    }

    fn push_event(&mut self, event: StackEvent) {
        self.events.push(event, &self.neighbors);
    }

    /// Adds an address and its connected route, or fails without changing
    /// either table when one is full.
    pub fn add_ipv4_address(&mut self, address: Ipv4Cidr) -> Result<(), StackError> {
        if self.ipv4_addresses.contains(&address) {
            return Ok(());
        }
        if self.ipv4_addresses.is_full() {
            return Err(StackError::AddressTableFull);
        }
        self.routes.add(Route {
            destination: IpCidr::Ipv4(address),
            gateway: None,
            expires_at: None,
        })?;
        self.ipv4_addresses
            .try_push(address)
            .map_err(|_| StackError::AddressTableFull)
    }

    pub fn remove_ipv4_address(&mut self, address: Ipv4Cidr) {
        if let Some(index) = self
            .ipv4_addresses
            .iter()
            .position(|existing| *existing == address)
        {
            self.ipv4_addresses.remove(index);
            self.remove_connected_route(IpCidr::Ipv4(address));
            self.ipv4_multicast_memberships
                .retain(|membership| membership.interface != address.address());
            self.prune_ipv4_reassembly_destinations();
        }
    }

    /// Removes the connected route an address installed, so that an
    /// address that comes and goes does not leave its route behind.
    fn remove_connected_route(&mut self, destination: IpCidr) {
        self.routes.remove(Route {
            destination,
            gateway: None,
            expires_at: None,
        });
    }

    pub fn clear_ipv4_addresses(&mut self) {
        for address in self.ipv4_addresses.clone() {
            self.remove_connected_route(IpCidr::Ipv4(address));
        }
        self.ipv4_addresses.clear();
        self.ipv4_multicast_memberships.clear();
        self.ipv4_reassembly.retain_destinations(|_| false);
    }

    pub fn join_ipv4_multicast(
        &mut self,
        group: Ipv4Address,
        interface: Ipv4Address,
    ) -> Result<(), StackError> {
        if !group.is_multicast() {
            return Err(StackError::InvalidMulticastGroup);
        }
        if !self.owns_ip_address(IpAddress::Ipv4(interface)) {
            return Err(StackError::MulticastInterfaceUnavailable);
        }
        if let Some(existing) = self
            .ipv4_multicast_memberships
            .iter_mut()
            .find(|membership| membership.group == group && membership.interface == interface)
        {
            existing.joins = existing
                .joins
                .checked_add(1)
                .expect("IPv4 multicast membership join count overflowed");
            return Ok(());
        }
        self.ipv4_multicast_memberships
            .try_push(Ipv4MulticastMembership {
                group,
                interface,
                joins: 1,
            })
            .map_err(|_| StackError::MulticastMembershipTableFull)
    }

    pub fn leave_ipv4_multicast(
        &mut self,
        group: Ipv4Address,
        interface: Ipv4Address,
    ) -> Result<(), StackError> {
        if !group.is_multicast() {
            return Err(StackError::InvalidMulticastGroup);
        }
        if !self.owns_ip_address(IpAddress::Ipv4(interface)) {
            return Err(StackError::MulticastInterfaceUnavailable);
        }
        let Some(index) = self
            .ipv4_multicast_memberships
            .iter()
            .position(|membership| membership.group == group && membership.interface == interface)
        else {
            return Err(StackError::MulticastMembershipNotFound);
        };
        let membership = &mut self.ipv4_multicast_memberships[index];
        membership.joins = membership
            .joins
            .checked_sub(1)
            .expect("IPv4 multicast membership join count underflowed");
        if membership.joins == 0 {
            self.ipv4_multicast_memberships.remove(index);
        }
        Ok(())
    }

    pub fn ipv4_multicast_memberships(&self) -> impl Iterator<Item = Ipv4MulticastMembership> + '_ {
        self.ipv4_multicast_memberships.iter().copied()
    }

    /// Replaces this stack's IPv4 multicast memberships with the control
    /// plane's active set, retaining only valid memberships for interfaces
    /// currently configured on this stack.
    pub fn replace_ipv4_multicast_memberships(
        &mut self,
        memberships: impl IntoIterator<Item = Ipv4MulticastMembership>,
    ) {
        self.ipv4_multicast_memberships.clear();
        for membership in memberships {
            if !membership.group.is_multicast()
                || membership.joins == 0
                || !self.owns_ip_address(IpAddress::Ipv4(membership.interface))
            {
                continue;
            }
            self.ipv4_multicast_memberships
                .try_push(membership)
                .unwrap_or_else(|_| panic!("IPv4 multicast membership table is full"));
        }
    }

    /// Adds an address with no lifetime (a manual or link-local one) and
    /// its connected route, or fails without changing either table when
    /// one is full.
    pub fn add_ipv6_address(&mut self, address: Ipv6Cidr) -> Result<(), StackError> {
        self.insert_ipv6_address(Ipv6AddressEntry::configured(address))
    }

    fn insert_ipv6_address(&mut self, entry: Ipv6AddressEntry) -> Result<(), StackError> {
        let address = entry.cidr();
        if self
            .ipv6_addresses
            .iter()
            .any(|existing| existing.cidr() == address)
        {
            return Ok(());
        }
        if self.ipv6_addresses.is_full() {
            return Err(StackError::AddressTableFull);
        }
        self.routes.add(Route {
            destination: IpCidr::Ipv6(address),
            gateway: None,
            expires_at: None,
        })?;
        self.ipv6_addresses
            .try_push(entry)
            .map_err(|_| StackError::AddressTableFull)
    }

    pub fn remove_ipv6_address(&mut self, address: Ipv6Cidr) {
        if let Some(index) = self
            .ipv6_addresses
            .iter()
            .position(|existing| existing.cidr() == address)
        {
            self.ipv6_addresses.remove(index);
            self.remove_connected_route(IpCidr::Ipv6(address));
        }
    }

    pub fn clear_ipv6_addresses(&mut self) {
        for entry in self.ipv6_addresses.clone() {
            self.remove_connected_route(IpCidr::Ipv6(entry.cidr()));
        }
        self.ipv6_addresses.clear();
    }

    /// Advances every autoconfigured address to `now`: one whose
    /// preferred lifetime has ended becomes deprecated, and one whose
    /// valid lifetime has ended is removed with its connected route
    /// (RFC 4862 §5.5.4).
    fn expire_ipv6_addresses(&mut self, now: StackInstant) {
        let routes = &mut self.routes;
        self.ipv6_addresses.retain(|entry| {
            let valid = entry.advance(now);
            if !valid {
                routes.remove(Route {
                    destination: IpCidr::Ipv6(entry.cidr()),
                    gateway: None,
                    expires_at: None,
                });
            }
            valid
        });
    }

    /// Applies the Prefix Information option an address was derived from
    /// (RFC 4862 §5.5.3 (d), (e)). An address already autoconfigured has
    /// its lifetimes updated under the two-hour rule; a new one is added
    /// unless its valid lifetime is zero. An address the kernel configured
    /// is not the network's to change.
    fn apply_advertised_ipv6_address(
        &mut self,
        advertised: AdvertisedAddress,
        now: StackInstant,
    ) -> Result<(), StackError> {
        if let Some(existing) = self
            .ipv6_addresses
            .iter_mut()
            .find(|entry| entry.cidr() == advertised.address)
        {
            if let Some(lifetimes) = existing.lifetimes_mut() {
                lifetimes.refresh(
                    now,
                    advertised.preferred_lifetime_seconds,
                    advertised.valid_lifetime_seconds,
                );
            }
            return Ok(());
        }
        if advertised.valid_lifetime_seconds == 0 {
            return Ok(());
        }
        self.insert_ipv6_address(Ipv6AddressEntry::autoconfigured(
            advertised.address,
            AddressLifetimes::from_advertised(
                now,
                advertised.preferred_lifetime_seconds,
                advertised.valid_lifetime_seconds,
            ),
        ))
    }

    pub fn primary_ipv4_address(&self) -> Option<Ipv4Cidr> {
        self.ipv4_addresses.first().copied()
    }

    pub fn ipv4_addresses(&self) -> impl Iterator<Item = Ipv4Cidr> + '_ {
        self.ipv4_addresses.iter().copied()
    }

    pub fn replace_ipv4_addresses(&mut self, addresses: impl IntoIterator<Item = Ipv4Cidr>) {
        self.ipv4_addresses.clear();
        for address in addresses {
            self.ipv4_addresses
                .try_push(address)
                .unwrap_or_else(|_| panic!("IPv4 address table is full"));
        }
        let ipv4_addresses = self.ipv4_addresses.clone();
        self.ipv4_multicast_memberships.retain(|membership| {
            ipv4_addresses_own(ipv4_addresses.as_slice(), membership.interface)
        });
        self.prune_ipv4_reassembly_destinations();
    }

    pub fn primary_ipv6_address(&self) -> Option<Ipv6Cidr> {
        self.ipv6_addresses.first().map(Ipv6AddressEntry::cidr)
    }

    /// The interface's addresses, deprecated ones included.
    pub fn ipv6_addresses(&self) -> impl Iterator<Item = Ipv6Cidr> + '_ {
        self.ipv6_addresses.iter().map(Ipv6AddressEntry::cidr)
    }

    /// The interface's addresses with the lifetimes of the autoconfigured
    /// ones.
    pub fn ipv6_address_entries(&self) -> impl Iterator<Item = Ipv6AddressEntry> + '_ {
        self.ipv6_addresses.iter().copied()
    }

    /// Replaces the address table with `entries`, lifetimes included. The
    /// connected routes travel with [`Self::replace_routes`].
    pub fn replace_ipv6_address_entries(
        &mut self,
        addresses: impl IntoIterator<Item = Ipv6AddressEntry>,
    ) {
        self.ipv6_addresses.clear();
        for address in addresses {
            self.ipv6_addresses
                .try_push(address)
                .unwrap_or_else(|_| panic!("IPv6 address table is full"));
        }
    }

    /// Installs `fe80::/64` + modified EUI-64 for this interface's MAC.
    ///
    /// RFC 4862 §5.3 makes the link-local address a precondition for
    /// Neighbor Discovery: it is the source address of the router
    /// solicitations that start autoconfiguration, so the embedding
    /// kernel calls this once the interface's hardware address is known.
    pub fn configure_ipv6_link_local(&mut self) -> Result<Ipv6Cidr, StackError> {
        let address = Ipv6Cidr::new(
            Ipv6Address::link_local_from_mac(self.config.mac),
            Ipv6Address::LINK_LOCAL_PREFIX_LEN,
        );
        self.add_ipv6_address(address)?;
        Ok(address)
    }

    /// The interface's link-local address, if one has been configured.
    pub fn ipv6_link_local_address(&self) -> Option<Ipv6Address> {
        self.ipv6_addresses
            .iter()
            .map(|entry| entry.cidr().address())
            .find(|address| address.is_link_local())
    }

    /// Whether a Router Advertisement has configured this interface.
    pub const fn ipv6_autoconfigured(&self) -> bool {
        self.ipv6_discovery.is_configured()
    }

    /// Recursive resolvers learned from Router Advertisements.
    pub fn ipv6_dns_servers(&self) -> impl Iterator<Item = Ipv6Address> + '_ {
        self.ipv6_dns_servers.iter().copied()
    }

    pub fn replace_ipv6_dns_servers(&mut self, servers: impl IntoIterator<Item = Ipv6Address>) {
        self.ipv6_dns_servers.clear();
        for server in servers {
            if self.ipv6_dns_servers.try_push(server).is_err() {
                break;
            }
        }
    }

    /// Returns the interface to the unconfigured state so router
    /// solicitation restarts.
    ///
    /// The kernel calls this when the link comes back: the router
    /// advertisement that configured the interface belongs to the link
    /// that just went away, and nothing else would ever solicit again.
    pub fn restart_ipv6_autoconfig(&mut self) {
        self.ipv6_discovery.reset();
    }

    /// Drives stateless address autoconfiguration one step: queues a
    /// Router Solicitation when one is due.
    ///
    /// Mirrors the DHCPv4 driver the kernel calls on its configuration
    /// poll. Both are pull-driven rather than timer-driven so the stack
    /// keeps no wall clock of its own; `now` comes from the caller.
    /// Solicitation stops once an advertisement arrives, so steady-state
    /// calls are free.
    pub fn drive_ipv6_autoconfig(&mut self, now: StackInstant) -> Result<(), StackError> {
        self.routes.expire_learned(now);
        self.expire_ipv6_addresses(now);
        if !self.ipv6_discovery.poll_solicitation(now) {
            return Ok(());
        }
        // RFC 4861 §4.1: solicit from the link-local address when one is
        // configured, and only then may the Source Link-Layer Address
        // option appear.
        let source = self
            .ipv6_link_local_address()
            .unwrap_or(Ipv6Address::UNSPECIFIED);
        self.queue_icmpv6_router_solicitation(source)
    }

    fn queue_icmpv6_router_solicitation(&mut self, source: Ipv6Address) -> Result<(), StackError> {
        let local_mac = self.config.mac;
        let destination = Ipv6Address::ALL_ROUTERS_LINK_LOCAL;
        let destination_mac = ipv6_multicast_mac(destination);
        let source_mac = (!source.is_unspecified()).then_some(local_mac);
        let icmp_len = if source_mac.is_some() {
            Icmpv6Packet::ROUTER_SOLICITATION_LEN
        } else {
            Icmpv6Packet::ROUTER_SOLICITATION_ANONYMOUS_LEN
        };
        self.queue_outbound_frame(|frame| {
            let storage = frame.storage_mut();
            let mut offset = EthernetFrame::encode_header(
                storage,
                destination_mac,
                local_mac,
                EthernetProtocol::Ipv6,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Ipv6Packet::encode_header(
                &mut storage[offset..],
                source,
                destination,
                crate::IpProtocol::Icmpv6,
                icmp_len,
                255,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Icmpv6Packet::encode_router_solicitation(
                &mut storage[offset..],
                source,
                destination,
                source_mac,
            )
            .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            Ok(())
        })
    }

    /// Applies one Router Advertisement's configuration: SLAAC
    /// addresses, on-link prefixes, the default route, and the RDNSS
    /// resolver list.
    fn apply_ipv6_router_configuration(
        &mut self,
        configuration: Ipv6RouterConfiguration,
        now: StackInstant,
    ) {
        if let Some(router_mac) = configuration.router_mac {
            self.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv6(configuration.router),
                mac: router_mac,
                state: NeighborState::Reachable,
                updated_at: now,
            });
        }

        self.routes.expire_learned(now);
        self.expire_ipv6_addresses(now);

        for prefix in configuration.on_link_prefixes.iter().copied() {
            // A connected route: on-link destinations resolve through
            // Neighbor Discovery rather than the router. It lives for
            // the prefix's valid lifetime (RFC 4861 §6.3.4).
            let route = Route {
                destination: IpCidr::Ipv6(prefix.prefix),
                gateway: None,
                expires_at: lifetime_deadline(now, prefix.valid_lifetime_seconds),
            };
            if let Err(error) = self.routes.learn(route) {
                tracing::debug!(?route, ?error, "advertised on-link prefix not retained");
            }
        }

        for advertised in configuration.addresses.iter().copied() {
            // A host that keeps advertising fresh prefixes must not be
            // able to overflow a fixed table, so a full table drops the
            // new address instead of asserting. What it did fill leaves
            // with the lifetimes the advertisements carried.
            if let Err(error) = self.apply_advertised_ipv6_address(advertised, now) {
                tracing::debug!(?advertised, ?error, "advertised address not configured");
            }
        }

        let default_route = Route {
            destination: IpCidr::Ipv6(Ipv6Cidr::new(Ipv6Address::UNSPECIFIED, 0)),
            gateway: Some(IpAddress::Ipv6(configuration.router)),
            expires_at: lifetime_deadline(now, u32::from(configuration.router_lifetime_seconds)),
        };
        if configuration.router_lifetime_seconds == 0 {
            self.routes.withdraw_learned(default_route);
        } else if let Err(error) = self.routes.learn(default_route) {
            tracing::debug!(?default_route, ?error, "advertised router not retained");
        }

        if !configuration.dns_servers.is_empty() {
            self.ipv6_dns_servers = configuration.dns_servers.clone();
        }

        if configuration.configures_interface() {
            self.ipv6_discovery.record_advertisement();
            self.push_event(StackEvent::Ipv6Autoconfigured(configuration));
        }
    }

    pub fn source_ipv4_address_for(&self, destination: Ipv4Address) -> Option<Ipv4Address> {
        self.source_ipv4_for(destination)
    }

    pub fn source_ipv6_address_for(&self, destination: Ipv6Address) -> Option<Ipv6Address> {
        self.source_ipv6_for(destination)
    }

    fn prune_ipv4_reassembly_destinations(&mut self) {
        let ipv4_addresses = self.ipv4_addresses.clone();
        self.ipv4_reassembly.retain_destinations(|key| {
            ipv4_addresses_own(ipv4_addresses.as_slice(), key.destination)
        });
    }

    pub fn receive_frame(&mut self, frame: &[u8], now: StackInstant) -> Result<(), StackError> {
        self.receive_frame_with_backpressure(frame, now).map(|_| ())
    }

    pub fn receive_frame_with_backpressure(
        &mut self,
        frame: &[u8],
        now: StackInstant,
    ) -> Result<bool, StackError> {
        // Wrap the borrowed frame in an owning Bytes so segment
        // payloads further down can be passed as owning Bytes
        // without a per-segment copy. A caller that hands us a plain
        // slice has no device metadata to go with it, so the frame is
        // verified in software throughout.
        let frame_bytes = Bytes::copy_from_slice(frame);
        self.receive_rx_frame(RxFrame::new(frame_bytes), now)
    }

    /// Device receive entry. Takes ownership of the frame so segment
    /// payloads can be sliced (zero-copy) into TCP receive queues, and
    /// carries the per-frame offload metadata the device reported so the
    /// protocol layers can decide what still has to be verified in
    /// software.
    pub fn receive_rx_frame(
        &mut self,
        frame: RxFrame,
        now: StackInstant,
    ) -> Result<bool, StackError> {
        let RxFrame {
            bytes: frame,
            offload,
        } = frame;
        let parsed = EthernetFrame::parse(frame.as_ref()).ok_or(StackError::MalformedPacket)?;
        // We need both the owning Bytes (for slicing payloads to
        // owning Bytes downstream) and the borrowed view (for
        // parser dispatch). Keep the same `frame` value alive for
        // the duration of the call.
        let payload_range = bytes_subrange(frame.as_ref(), parsed.payload);
        let payload_bytes = frame.slice(payload_range.clone());
        let offload = offload.advance(payload_range.start);
        let link = RxLink {
            source: parsed.source,
            // The group bit of the first octet marks broadcast and every
            // multicast destination (IEEE 802, I/G).
            group_destination: parsed.destination[0] & 1 == 1,
        };
        match parsed.protocol {
            EthernetProtocol::Ipv4 => self.receive_ipv4(link, &payload_bytes, offload, now),
            EthernetProtocol::Ipv6 => self.receive_ipv6(link, &payload_bytes, offload, now),
            EthernetProtocol::Arp => self.receive_arp(parsed.source, parsed.payload, now),
        }
    }

    pub fn take_outbound(&mut self) -> Option<PacketBuffer> {
        self.outbound.pop()
    }

    pub fn push_outbound_front(&mut self, frame: PacketBuffer) {
        self.outbound.push_front(frame);
    }

    pub fn try_submit_outbound_slices<E>(
        &mut self,
        limit: usize,
        submit: impl FnOnce(&[TxFrameRef<'_>]) -> Result<Option<usize>, E>,
    ) -> Result<OutboundBatchStatus, E> {
        self.outbound.try_submit_slices(limit, submit)
    }

    fn queue_outbound_frame<R>(
        &mut self,
        encode: impl FnOnce(&mut PacketBuffer) -> Result<R, StackError>,
    ) -> Result<R, StackError> {
        let slot = self.outbound.reserve()?;
        let frame = self.outbound.frame_mut(slot);
        frame.set_tx_checksum(None);
        match encode(frame) {
            Ok(result) => {
                self.outbound.commit(slot);
                Ok(result)
            }
            Err(error) => {
                self.outbound.release(slot);
                Err(error)
            }
        }
    }

    fn queue_tcp_ack_frame(
        &mut self,
        key: TcpAckReplaceKey,
        encode: impl Fn(&mut PacketBuffer) -> Result<(), StackError>,
    ) -> Result<(), StackError> {
        if self
            .outbound
            .replace_ready_tcp_ack(key, |frame| encode(frame))?
        {
            return Ok(());
        }
        let slot = self.outbound.reserve()?;
        let frame = self.outbound.frame_mut(slot);
        frame.set_tx_checksum(None);
        match encode(frame) {
            Ok(()) => {
                self.outbound.set_tcp_ack_key(slot, key);
                self.outbound.commit(slot);
                Ok(())
            }
            Err(error) => {
                self.outbound.release(slot);
                Err(error)
            }
        }
    }

    /// Takes the next event the stack owes its owner.
    ///
    /// The queue behind it summarises state rather than logging it, so
    /// it is bounded by that state (see [`StackEvents`]) and an owner
    /// that drains late sees each socket and neighbour once, however
    /// many times it changed.
    pub fn take_event(&mut self) -> Option<StackEvent> {
        self.events.take(&self.neighbors)
    }

    pub fn open_udp(&mut self, binding: UdpSocketBinding) -> Result<UdpSocketId, StackError> {
        let socket = self.udp.insert(binding)?;
        self.events.forget_udp(udp_socket_index(socket));
        Ok(socket)
    }

    pub fn rebind_udp(
        &mut self,
        socket: UdpSocketId,
        binding: UdpSocketBinding,
    ) -> Result<(), StackError> {
        self.udp.rebind(socket, binding)?;
        self.clear_udp_receive_queue(socket)?;
        Ok(())
    }

    pub fn remove_udp_socket(&mut self, socket: UdpSocketId) -> Result<(), StackError> {
        self.clear_udp_receive_queue(socket)?;
        self.udp
            .remove(udp_socket_index(socket))
            .ok_or(StackError::UnknownSocket)?;
        Ok(())
    }

    pub fn udp_binding_free(&self, binding: UdpSocketBinding) -> bool {
        !self.udp.binding_overlaps(binding)
    }

    pub fn take_udp(&mut self, socket: UdpSocketId) -> Result<Option<UdpReceive>, StackError> {
        self.udp_socket(socket)?;
        let index = udp_socket_index(socket);
        if self.udp_rx_counts[index] == 0 {
            return Ok(None);
        }
        if self
            .udp_rx
            .front()
            .is_some_and(|queued| queued.socket == socket)
        {
            let queued = self
                .udp_rx
                .pop_front()
                .expect("UDP receive queue front disappeared");
            self.udp_rx_counts[index] = self.udp_rx_counts[index]
                .checked_sub(1)
                .expect("UDP receive queue socket count underflowed");
            return Ok(Some(queued.datagram));
        }
        let len = self.udp_rx.len();
        for _ in 0..len {
            let queued = self
                .udp_rx
                .pop_front()
                .expect("UDP receive queue length changed while rotating");
            if queued.socket == socket {
                self.udp_rx_counts[index] = self.udp_rx_counts[index]
                    .checked_sub(1)
                    .expect("UDP receive queue socket count underflowed");
                return Ok(Some(queued.datagram));
            }
            self.udp_rx
                .push_back(queued)
                .unwrap_or_else(|_| panic!("UDP receive queue lost capacity while rotating"));
        }
        panic!("UDP receive socket count had no matching queued datagram");
    }

    /// Returns a reference to the next queued datagram for `socket` without
    /// removing it from the receive queue.
    pub fn peek_udp(&self, socket: UdpSocketId) -> Result<Option<&UdpReceive>, StackError> {
        self.udp_socket(socket)?;
        if self.udp_rx_counts[udp_socket_index(socket)] == 0 {
            return Ok(None);
        }
        Ok(self
            .udp_rx
            .iter()
            .find(|queued| queued.socket == socket)
            .map(|queued| &queued.datagram))
    }

    pub fn take_udp_error(
        &mut self,
        socket: UdpSocketId,
    ) -> Result<Option<UdpSocketError>, StackError> {
        self.udp.take_pending_error(socket)
    }

    /// Enables or disables `IP_RECVERR` (`ipv6 = false`) or `IPV6_RECVERR`
    /// (`ipv6 = true`) on a UDP socket. Disabling clears queued errors for
    /// that origin, matching Linux `net/ipv4/ip_sockglue.c`.
    pub fn set_udp_recverr(
        &mut self,
        socket: UdpSocketId,
        ipv6: bool,
        enabled: bool,
    ) -> Result<(), StackError> {
        let index = udp_socket_index(socket);
        self.udp_socket(socket)?;
        let state = self
            .udp
            .get_mut(index)
            .expect("UDP socket disappeared after a successful lookup");
        if ipv6 {
            state.recverr_v6 = enabled;
            if !enabled {
                state.clear_recverr_origin(UdpErrorOrigin::Icmp6);
            }
        } else {
            state.recverr_v4 = enabled;
            if !enabled {
                state.clear_recverr_origin(UdpErrorOrigin::Icmp);
                state.clear_recverr_origin(UdpErrorOrigin::Local);
            }
        }
        Ok(())
    }

    /// Sets the path MTU discovery policy (`IP_MTU_DISCOVER` /
    /// `IPV6_MTU_DISCOVER`) on a UDP socket.
    pub fn set_udp_pmtu_discover(
        &mut self,
        socket: UdpSocketId,
        mode: PmtuDiscover,
    ) -> Result<(), StackError> {
        let index = udp_socket_index(socket);
        self.udp_socket(socket)?;
        self.udp
            .get_mut(index)
            .expect("UDP socket disappeared after a successful lookup")
            .pmtu_discover = mode;
        Ok(())
    }

    /// Returns the path MTU discovery policy configured on `socket`.
    pub fn udp_pmtu_discover(&self, socket: UdpSocketId) -> Result<PmtuDiscover, StackError> {
        Ok(self.udp_socket(socket)?.pmtu_discover)
    }

    /// Reports whether `socket` has an error queued for `MSG_ERRQUEUE` or a
    /// pending socket error (`POLLERR`).
    pub fn udp_error_pending(&self, socket: UdpSocketId) -> Result<bool, StackError> {
        let state = self.udp_socket(socket)?;
        Ok(!state.error_queue.is_empty() || state.pending_error.is_some())
    }

    /// Dequeues the oldest entry from `socket`'s bounded `MSG_ERRQUEUE`.
    pub fn take_udp_extended_error(
        &mut self,
        socket: UdpSocketId,
    ) -> Result<Option<UdpExtendedError>, StackError> {
        let index = udp_socket_index(socket);
        self.udp_socket(socket)?;
        Ok(self
            .udp
            .get_mut(index)
            .expect("UDP socket disappeared after a successful lookup")
            .take_extended_error())
    }

    /// Peeks the oldest entry on `socket`'s bounded `MSG_ERRQUEUE` without
    /// consuming it.
    pub fn peek_udp_extended_error(
        &self,
        socket: UdpSocketId,
    ) -> Result<Option<&UdpExtendedError>, StackError> {
        Ok(self.udp_socket(socket)?.error_queue.front())
    }

    /// Returns the effective IP path MTU for a connected UDP socket (`IP_MTU`
    /// / `IPV6_MTU`), or `None` if `socket` is not connected.
    pub fn udp_path_mtu(
        &self,
        socket: UdpSocketId,
        now: StackInstant,
    ) -> Result<Option<usize>, StackError> {
        let state = self.udp_socket(socket)?;
        let Some(remote) = state.binding.remote else {
            return Ok(None);
        };
        let local_address = match state.binding.local_address {
            Some(addr) => addr,
            None => match remote.address {
                IpAddress::Ipv4(dst) => self
                    .source_ipv4_for(dst)
                    .map(IpAddress::Ipv4)
                    .ok_or(StackError::Unroutable)?,
                IpAddress::Ipv6(dst) => self
                    .source_ipv6_for(dst)
                    .map(IpAddress::Ipv6)
                    .ok_or(StackError::Unroutable)?,
            },
        };
        let key = PathMtuKey::new(local_address, remote.address);
        let frame_mtu = self.effective_path_frame_mtu(key, now);
        Ok(Some(frame_mtu.saturating_sub(EthernetFrame::HEADER_LEN)))
    }

    /// The initial send sequence number for a connection between `local`
    /// and `remote` opened at `now` (RFC 6528).
    ///
    /// An active open takes its `initial_sequence` from here, and a
    /// passive open takes the same value for the same four-tuple.
    pub fn tcp_initial_sequence(
        &self,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        now: StackInstant,
    ) -> u32 {
        crate::initial_sequence_number(&self.config.secret, local, remote, now)
    }

    pub fn open_tcp_connect(
        &mut self,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        initial_sequence: u32,
    ) -> Result<SocketId, StackError> {
        self.ensure_tcp_connect_unique(local, remote)?;
        self.ensure_tcp_slot_free()?;
        let socket = TcpSocket::connect(local, remote, initial_sequence, self.congestion.clone());
        Ok(self.insert_tcp(socket))
    }

    pub fn open_tcp_listen(
        &mut self,
        local: TcpEndpoint,
        backlog: TcpListenBacklog,
    ) -> Result<SocketId, StackError> {
        self.ensure_tcp_listen_unique(local)?;
        if backlog.capacity() > MAX_TCP_ACCEPT {
            return Err(StackError::InvalidListenBacklog);
        }
        self.ensure_tcp_slot_free()?;
        let socket = TcpSocket::listen(local, self.congestion.clone());
        let socket = self.insert_tcp(socket);
        self.tcp_listener_queues.insert(socket, backlog);
        Ok(socket)
    }

    pub fn tcp_connect_state(&self, socket: SocketId) -> Result<TcpConnectState, StackError> {
        let index = socket_index(socket);
        let socket = self.tcp_socket(socket)?;
        Ok(match socket.state() {
            crate::TcpState::Established => TcpConnectState::Connected,
            crate::TcpState::Closed | crate::TcpState::TimeWait => TcpConnectState::Closed(
                self.tcp
                    .terminal_error(index)
                    .unwrap_or(TcpConnectTerminalError::Closed),
            ),
            _ => TcpConnectState::Pending,
        })
    }

    /// Returns the local endpoint bound to `socket`, if any.
    pub fn tcp_local_endpoint(&self, socket: SocketId) -> Result<Option<TcpEndpoint>, StackError> {
        Ok(self.tcp_socket(socket)?.local_endpoint())
    }

    /// Returns the remote endpoint bound to `socket`, if any.
    pub fn tcp_remote_endpoint(&self, socket: SocketId) -> Result<Option<TcpEndpoint>, StackError> {
        Ok(self.tcp_socket(socket)?.remote_endpoint())
    }

    /// Returns the RFC 9293 connection state of `socket`.
    pub fn tcp_state(&self, socket: SocketId) -> Result<crate::TcpState, StackError> {
        Ok(self.tcp_socket(socket)?.state())
    }

    /// The receive state of one socket, for a caller that has to report
    /// why it made no progress.
    ///
    /// Read-only, and taken while the socket is still alive: the
    /// per-shard counters are folded in after a socket closes and so
    /// cannot describe the queues a stalled reader was waiting on
    /// (#166).
    pub fn tcp_receive_diagnostics(
        &self,
        socket: SocketId,
    ) -> Result<TcpReceiveDiagnostics, StackError> {
        Ok(self.tcp_socket(socket)?.receive_diagnostics())
    }

    /// Report whether `listener` has a completed connection waiting in the
    /// accept queue, without dequeuing it.
    ///
    /// `take_tcp_accept` is destructive, so readiness reporting (`poll`,
    /// `epoll`) cannot use it: observing a listener must not consume the
    /// connection the caller is about to accept.
    pub fn tcp_accept_pending(&self, listener: SocketId) -> Result<bool, StackError> {
        self.tcp_socket(listener)?;
        Ok(self
            .tcp_accept
            .iter()
            .any(|queued| queued.listener == listener))
    }

    /// Report whether `socket` would accept bytes from `queue_send_bytes`.
    ///
    /// `tcp_connect_state` folds every non-established state into `Pending`,
    /// which loses the distinction readiness reporting needs: a peer that
    /// half-closed (`CloseWait`) stops delivering data but still accepts
    /// ours, so the socket remains writable. A full transmit queue parks
    /// writability until ACKs drain capacity — reporting writable there
    /// would spin poll/epoll callers whose next write accepts zero bytes.
    /// Hop limit of the socket behind a transmit-queue index.
    ///
    /// The drive loop batches frames by index and queues them after the
    /// per-socket borrow ends, so the option is read back here rather than
    /// carried through every batch tuple.
    fn tcp_socket_hop_limit(&self, index: usize) -> u8 {
        self.tcp
            .get(index)
            .map_or(crate::DEFAULT_HOP_LIMIT, TcpSocket::hop_limit)
    }

    /// IPv4 TTL / IPv6 hop limit a TCP socket stamps on its frames.
    pub fn tcp_hop_limit(&self, socket: SocketId) -> Result<u8, StackError> {
        Ok(self.tcp_socket(socket)?.hop_limit())
    }

    /// Sets the TTL / hop limit for a TCP socket's outgoing frames.
    ///
    /// A listener passes its value on to every connection it accepts, so
    /// setting it before `listen` covers the SYN-ACK and everything after.
    pub fn set_tcp_hop_limit(&mut self, socket: SocketId, hop_limit: u8) -> Result<(), StackError> {
        self.tcp_socket_mut(socket)?.set_hop_limit(hop_limit);
        Ok(())
    }

    /// Hop limit a UDP socket stamps on its datagrams.
    pub fn udp_hop_limit(&self, socket: UdpSocketId) -> Result<u8, StackError> {
        Ok(self.udp_socket(socket)?.hop_limit)
    }

    /// Sets the TTL / hop limit for a UDP socket's outgoing datagrams.
    pub fn set_udp_hop_limit(
        &mut self,
        socket: UdpSocketId,
        hop_limit: u8,
    ) -> Result<(), StackError> {
        let index = udp_socket_index(socket);
        self.udp_socket(socket)?;
        self.udp
            .get_mut(index)
            .expect("UDP socket disappeared after a successful lookup")
            .hop_limit = hop_limit;
        Ok(())
    }

    pub fn tcp_send_ready(&self, socket: SocketId) -> Result<bool, StackError> {
        Ok(matches!(self.tcp_send_room(socket)?, TcpSendState::Room(_)))
    }

    /// What `socket`'s send side does with a write right now.
    ///
    /// `Pending` is a live connection whose transmit queue is full —
    /// the answer a waiter parks behind. `Room` is the byte count the
    /// queue takes. `Closed` is every state that can no longer send, so
    /// a caller parked on the answer wakes and reports the close instead
    /// of sleeping through it: `send_capacity_bytes` alone reports queue
    /// room on a dead socket and cannot be the probe.
    pub fn tcp_send_room(&self, socket: SocketId) -> Result<TcpSendState, StackError> {
        let socket = self.tcp_socket(socket)?;
        Ok(match socket.state() {
            crate::TcpState::Established | crate::TcpState::CloseWait => {
                match socket.send_capacity_bytes() {
                    0 => TcpSendState::Pending,
                    room => TcpSendState::Room(room),
                }
            }
            _ => TcpSendState::Closed(tcp_send_termination(socket)),
        })
    }

    /// Report whether `socket` has a datagram waiting, without dequeuing it.
    ///
    /// The counterpart of `tcp_accept_pending` for UDP: `take_udp` consumes
    /// the datagram, so readiness reporting needs this non-destructive view.
    pub fn udp_receive_pending(&self, socket: UdpSocketId) -> Result<bool, StackError> {
        self.udp_socket(socket)?;
        Ok(self.udp_rx_counts[udp_socket_index(socket)] != 0)
    }

    /// The soonest time [`Self::drive_tcp`] owes work: a TCP timer, or the
    /// expiry of the oldest incomplete IPv4 reassembly.
    pub fn next_tcp_deadline(&mut self) -> Option<StackInstant> {
        let reassembly = self.ipv4_reassembly.next_deadline();
        let tcp = loop {
            let Some(entry) = self.tcp_timers.peek().copied() else {
                break None;
            };
            if self.tcp_timer_entry_current(entry) {
                break Some(StackInstant::from_nanos(entry.deadline_nanos));
            }
            let _ = self.tcp_timers.pop();
        };
        match (tcp, reassembly) {
            (Some(tcp), Some(reassembly)) => Some(tcp.min(reassembly)),
            (tcp, reassembly) => tcp.or(reassembly),
        }
    }

    /// Runs the stack's timers: every TCP socket's, and the IPv4
    /// reassembly cache's expiry.
    ///
    /// Every active socket has its timers run and then, while the
    /// outbound queue has room, its turn on the wire. A turn lasts until
    /// the socket's send window, its pacing budget or the queue's room
    /// closes, so one pass puts a socket's whole burst on the queue and
    /// the device sees it as one batch.
    ///
    /// Turns go round the active set from the socket a full queue
    /// refused, so when the queue fills on every drive a socket still
    /// waits at most one lap of the set. A socket that filled the queue
    /// with its own burst was served, not refused: the next drive starts
    /// after it, because starting at it again would let the first socket
    /// of a lap take the whole queue every pass while the rest starve.
    /// With that rule a burst needs no cap of its own beyond the queue
    /// and the pacing budget; the socket that was refused leads the next
    /// pass and takes its turn at the whole queue. A full queue ends the
    /// turns, not the drive: whatever a socket did not emit stays pending
    /// on it for its next turn, and the timers and the orphan sweep
    /// still run. Nothing is marked sent before it has an outbound slot.
    pub fn drive_tcp(&mut self, now: StackInstant) -> Result<(), StackError> {
        self.ipv4_reassembly.expire(now);
        self.path_mtu.expire(now);
        // Nothing below inserts into or removes from the active set
        // before the sweep, so a position names one socket for the whole
        // walk.
        let active = self.tcp.active_len();
        let start = self.tcp_drive_start.checked_rem(active).unwrap_or(0);
        let mut emitting = true;
        let mut failure = None;
        for offset in 0..active {
            let position = (start + offset) % active;
            let index = self.tcp.active_index(position);
            let free_before = self.outbound.free_slots();
            match self.drive_tcp_socket(index, emitting, now) {
                Ok(()) => {}
                Err(StackError::OutputQueueFull) => {
                    emitting = false;
                    // Only the first refusal of a pass arrives here:
                    // sockets after it do not emit. A turn that took
                    // slots before the queue filled was served, and the
                    // next pass leads with the socket after it.
                    self.tcp_drive_start = if self.outbound.free_slots() == free_before {
                        position
                    } else {
                        position + 1
                    };
                }
                // Anything else belongs to this socket's path and ends
                // its turn, not the others'.
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        self.sweep_tcp_orphans(now);
        self.sweep_tcp_half_open();
        failure.map_or(Ok(()), Err)
    }

    /// Runs socket `index`'s timers and, when `emit` is set, its turn on
    /// the wire, then schedules its next deadline from what both left.
    fn drive_tcp_socket(
        &mut self,
        index: usize,
        emit: bool,
        now: StackInstant,
    ) -> Result<(), StackError> {
        let segment_budget = {
            let socket = self.active_tcp_socket(index);
            socket
                .local_endpoint()
                .zip(socket.remote_endpoint())
                .map(|(local, remote)| self.tcp_segment_budget_for(local, remote, now))
        };
        let socket = self.active_tcp_socket_mut(index);
        let previous_state = socket.state();
        socket.expire_timers(now.nanos());
        let closed_by_timers = socket.state() == crate::TcpState::Closed;
        let turn = match segment_budget {
            Some(budget) if emit && !closed_by_timers => self.emit_tcp_turn(index, budget, now),
            _ => Ok(()),
        };
        // Retirement is a transition, not a condition: a closed socket
        // stays in the active set until its owner drops it, and
        // repeating the retirement every drive would repeat its close
        // event too. It is judged once the turn is over because the
        // turn can close the socket as well: the retransmission limit
        // closes it when the retransmission is queued. A half-open entry
        // has no owner and no `SocketId`: it leaves the table in
        // `sweep_tcp_half_open`, silently.
        if self.active_tcp_socket(index).state() == crate::TcpState::Closed
            && previous_state != crate::TcpState::Closed
            && !is_tcp_half_open_index(index)
        {
            if self.tcp.terminal_error(index).is_none() {
                self.retire_closed_tcp_socket(index);
            }
            // An orphan's former owner is gone and its slot is about to
            // be handed to another connection, so an event naming it
            // would be read by whoever holds that slot next. The sweep
            // is the whole of its retirement.
            if !self.tcp_orphans.contains(index) {
                self.push_event(StackEvent::TcpClosed {
                    socket: socket_id(index),
                });
            }
        }
        self.schedule_tcp_timer(index);
        turn
    }

    /// Send due retransmissions until the window or pacing schedule stops
    /// them, then handshake, new data and the remaining acknowledgements.
    /// The outbound queue bounds the turn; its first refusal leaves the
    /// rest pending for a later drive.
    fn emit_tcp_turn(
        &mut self,
        index: usize,
        budget: TcpSegmentBudget,
        now: StackInstant,
    ) -> Result<(), StackError> {
        let (local, remote) = self.active_tcp_endpoints(index);
        while let Some(segment) = self
            .active_tcp_socket(index)
            .pending_retransmission_with_mtu(now.nanos(), budget.wire_segment())
        {
            if !self.emit_tcp_retransmission(index, &segment, now)? {
                return Ok(());
            }
            // The retransmission limit closes the connection, and a
            // closed connection owes its peer nothing more.
            if self.active_tcp_socket(index).state() == crate::TcpState::Closed {
                return Ok(());
            }
        }
        let socket = self.active_tcp_socket(index);
        if let Some(header) = socket.pending_syn() {
            let options = socket.pending_syn_options(now.nanos());
            match self.queue_tcp_control(index, local, remote, header, options, now)? {
                TcpQueued::Queued => self
                    .active_tcp_socket_mut(index)
                    .mark_syn_queued(now.nanos()),
                TcpQueued::Held { next_request_at } => {
                    // The handshake cannot go on until the SYN is
                    // out, and the data pass below would clear the
                    // wait just armed.
                    self.await_tcp_resolution(index, next_request_at);
                    return Ok(());
                }
            }
        } else if let Some(header) = socket.pending_syn_ack() {
            let options = socket.pending_syn_ack_options(now.nanos());
            match self.queue_tcp_control(index, local, remote, header, options, now)? {
                TcpQueued::Queued => self
                    .active_tcp_socket_mut(index)
                    .mark_syn_ack_queued(now.nanos()),
                TcpQueued::Held { next_request_at } => {
                    self.await_tcp_resolution(index, next_request_at);
                    return Ok(());
                }
            }
        }
        self.emit_tcp_data(index, local, remote, budget, now)?;
        self.emit_tcp_acks(index, local, remote, now)
    }

    fn active_tcp_socket(&self, index: usize) -> &TcpSocket<C> {
        self.tcp
            .get(index)
            .unwrap_or_else(|| panic!("TCP active socket index referenced a missing socket"))
    }

    fn active_tcp_socket_mut(&mut self, index: usize) -> &mut TcpSocket<C> {
        self.tcp
            .get_mut(index)
            .unwrap_or_else(|| panic!("TCP active socket index referenced a missing socket"))
    }

    fn active_tcp_endpoints(&self, index: usize) -> (TcpEndpoint, TcpEndpoint) {
        let socket = self.active_tcp_socket(index);
        socket
            .local_endpoint()
            .zip(socket.remote_endpoint())
            .expect("TCP socket lost its endpoints during a drive")
    }

    fn emit_tcp_retransmission(
        &mut self,
        index: usize,
        segment: &TcpTransmitSegment,
        now: StackInstant,
    ) -> Result<bool, StackError> {
        let sequence = segment.header.sequence;
        let identification = segment.sequence_len as u16;
        let hop_limit = self.tcp_socket_hop_limit(index);
        if self
            .queue_tcp(
                segment.local,
                segment.remote,
                TcpEgress {
                    header: segment.header,
                    options: segment.options,
                    payload: self.tcp_tx_payload(segment),
                    hop_limit,
                },
                identification,
                now,
            )?
            .is_queued()
        {
            self.active_tcp_socket_mut(index)
                .mark_retransmission_queued(sequence, now.nanos());
            self.tcp_transmit_counters.retransmits_sent += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Queues a segment that has no payload and no sequence-space
    /// bookkeeping beyond what its caller marks afterwards.
    fn queue_tcp_control(
        &mut self,
        index: usize,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        header: TcpHeader,
        options: TcpHeaderOptions,
        now: StackInstant,
    ) -> Result<TcpQueued, StackError> {
        let hop_limit = self.tcp_socket_hop_limit(index);
        self.queue_tcp(
            local,
            remote,
            TcpEgress {
                header,
                options,
                payload: TcpTxPayload::Flat(&[]),
                hop_limit,
            },
            index as u16,
            now,
        )
    }

    /// Makes socket `index`'s deadline the next request for the next
    /// hop's link-layer address rather than a pacing time its writer
    /// would be woken on again and again, so that a request or reply
    /// lost on the wire is asked for again on schedule.
    fn await_tcp_resolution(&mut self, index: usize, next_request_at: StackInstant) {
        self.active_tcp_socket_mut(index)
            .await_resolution(next_request_at.nanos());
    }

    /// Sends the segments `index` has queued, until its send window, its
    /// pacing budget or the outbound queue's room closes.
    ///
    /// Taking a segment moves it into flight, so the slot it will leave
    /// through and the link address it is bound for are secured before
    /// each take, and the frame is built for that address without a
    /// second lookup. The next hop is resolved once for the whole burst:
    /// every segment of a connection goes to the same one. A socket with
    /// nothing to send is still asked once, because asking is also what
    /// arms and clears its persist timer.
    ///
    /// A queue that fills while the socket still has data pending ends
    /// the turn with [`StackError::OutputQueueFull`], the rest staying
    /// owed on the socket.
    fn emit_tcp_data(
        &mut self,
        index: usize,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        budget: TcpSegmentBudget,
        now: StackInstant,
    ) -> Result<(), StackError> {
        let mut link = None;
        let mut first = true;
        loop {
            if self.active_tcp_socket(index).has_pending_transmit() {
                if !self.outbound.has_free_slot() {
                    return Err(StackError::OutputQueueFull);
                }
                if link.is_none() {
                    // Unresolved, the next hop has been solicited and
                    // the data stays queued on the socket until it
                    // answers.
                    match self.resolve_tcp_link_address(local, remote, now)? {
                        TcpLink::Resolved(resolved) => link = Some(resolved),
                        TcpLink::Unresolved { next_request_at } => {
                            self.await_tcp_resolution(index, next_request_at);
                            return Ok(());
                        }
                    }
                }
            } else if !first {
                return Ok(());
            }
            first = false;
            let Some(segment) = self
                .active_tcp_socket_mut(index)
                .take_transmit_segment(now.nanos(), budget)
            else {
                return Ok(());
            };
            let link = link.expect("a TCP socket with nothing pending produced a segment");
            let identification = segment.sequence_len as u16;
            let hop_limit = self.tcp_socket_hop_limit(index);
            // The segment is in flight from here on, so a failure would
            // lose it. Its slot and link address are secured above and
            // `budget` sized it to the path MTU this drive read, so
            // nothing is left that can refuse it.
            self.queue_tcp_frame(
                link,
                segment.local,
                segment.remote,
                TcpEgress {
                    header: segment.header,
                    options: segment.options,
                    payload: self.tcp_tx_payload(&segment),
                    hop_limit,
                },
                identification,
            )
            .unwrap_or_else(|error| {
                panic!("TCP segment taken into flight could not be queued: {error:?}")
            });
        }
    }

    /// Sends the acknowledgements `index` still owes.
    fn emit_tcp_acks(
        &mut self,
        index: usize,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        now: StackInstant,
    ) -> Result<(), StackError> {
        let socket = self.active_tcp_socket(index);
        let Some(header) = socket.pending_ack() else {
            return Ok(());
        };
        let options = socket.pending_ack_options(now.nanos());
        let acks = socket.pending_ack_count();
        // Every owed acknowledgement gets its own frame. All but the
        // first repeat the same acknowledgement number, which is
        // exactly the duplicate-ACK signal the peer counts before it
        // retransmits a hole ahead of its own timer.
        for ack in 0..acks {
            let queued = match self.queue_tcp_control(index, local, remote, header, options, now) {
                Ok(queued) => queued.is_queued(),
                // The first acknowledgement is what the peer is
                // owed; the duplicates behind it are a loss hint,
                // and must not take the last outbound slot from the
                // retransmission they are asking for.
                Err(StackError::OutputQueueFull) if ack != 0 => break,
                Err(error) => return Err(error),
            };
            if !queued {
                break;
            }
            let queued_ack = self.active_tcp_socket_mut(index).mark_ack_queued();
            self.tcp_transmit_counters.acks_sent += 1;
            if queued_ack.reopened_window {
                self.tcp_transmit_counters.window_updates_sent += 1;
            }
        }
        Ok(())
    }

    pub fn take_tcp_accept(&mut self, listener: SocketId) -> Result<Option<TcpAccept>, StackError> {
        self.tcp_socket(listener)?;
        let len = self.tcp_accept.len();
        for _ in 0..len {
            let queued = self
                .tcp_accept
                .pop_front()
                .expect("TCP accept queue length changed while rotating");
            if queued.listener == listener {
                self.tcp_listener_queues.release(listener);
                self.tcp_listener_children[socket_index(queued.accepted.socket)] = None;
                return Ok(Some(queued.accepted));
            }
            self.tcp_accept
                .push_back(queued)
                .unwrap_or_else(|_| panic!("TCP accept queue lost capacity while rotating"));
        }
        Ok(None)
    }

    /// Retires `socket` and everything that hung off it.
    ///
    /// `now` stamps the resets a listener owes: every connection its
    /// backlog still holds — handshaken, queued, and never accepted —
    /// is reset before it is dropped, because the peer completed a
    /// handshake with a port that is about to stop existing. Removing a
    /// connection queues nothing, so `now` goes unused on that path.
    pub fn remove_tcp_socket(
        &mut self,
        socket: SocketId,
        now: StackInstant,
    ) -> Result<(), StackError> {
        let index = socket_index(socket);
        let removing_listener = self.tcp_socket(socket)?.remote_endpoint().is_none();
        let listener = self.tcp_listener_children[index].take();
        if removing_listener {
            self.remove_tcp_listener_children(socket, now);
            self.remove_tcp_accepts_by_listener(socket);
        }
        let removed = self.tcp.remove(index).ok_or(StackError::UnknownSocket)?;
        self.clear_tcp_timer(index);
        self.clear_tcp_receive_backpressure(index);
        if removed.remote_endpoint().is_none() {
            self.tcp_listener_queues.remove(socket);
        } else if let Some(listener) = listener {
            self.tcp_listener_queues.release(listener);
        }
        self.tcp_listener_children[index] = None;
        self.remove_tcp_accepts_for(socket);
        Ok(())
    }

    /// Retires a connection the way RFC 9293 3.6 says a close ends one,
    /// rather than by dropping its socket.
    ///
    /// This is the entry point for every way a connection's owner can
    /// let go — a guest's explicit close, a descriptor table dying with
    /// its program, a resource destructor — and the owner supplies no
    /// policy: [`TcpSocket::close_action`] reads the socket's state and
    /// its receive queue and answers with the FIN, the reset, or the
    /// bare reclamation the peer is owed.
    ///
    /// A connection that still has a FIN sequence to run is adopted by
    /// the stack and finishes it with no owner, so the slot, the local
    /// port and the timers are released when the state machine reaches
    /// [`TcpState::Closed`] and not when the owner let go. The socket
    /// id is invalid to its former owner from the moment this returns,
    /// whichever outcome it reports.
    ///
    /// [`Stack::remove_tcp_socket`] remains the listener's retirement:
    /// a listener has no send sequence to close, and what its backlog
    /// is owed is the reset that path already sends.
    pub fn close_tcp_socket(
        &mut self,
        socket: SocketId,
        now: StackInstant,
    ) -> Result<TcpCloseOutcome, StackError> {
        let index = socket_index(socket);
        match self.tcp_socket(socket)?.close_action() {
            TcpCloseAction::Reclaim => {
                self.remove_tcp_socket(socket, now)?;
                Ok(TcpCloseOutcome::Reclaimed)
            }
            TcpCloseAction::Reset => {
                self.reset_tcp_socket(socket_id(index), now);
                self.remove_tcp_socket(socket, now)?;
                Ok(TcpCloseOutcome::Reclaimed)
            }
            TcpCloseAction::Finish => {
                self.tcp_socket_mut(socket)?.close_send();
                self.tcp_orphans.adopt(index);
                // Receive backpressure is a promise that the stack will
                // take frames again once this socket is drained, and an
                // orphan has nobody left to drain it (#143).
                self.clear_tcp_receive_backpressure(index);
                self.schedule_tcp_timer(index);
                Ok(TcpCloseOutcome::Finishing)
            }
        }
    }

    pub fn tcp_send_bytes(
        &mut self,
        socket: SocketId,
        bytes: &mut Bytes,
    ) -> Result<usize, StackError> {
        Ok(self.tcp_socket_mut(socket)?.queue_send_bytes(bytes))
    }

    pub fn tcp_shutdown_send(&mut self, socket: SocketId) -> Result<(), StackError> {
        let index = socket_index(socket);
        self.tcp_socket_mut(socket)?.close_send();
        self.schedule_tcp_timer(index);
        Ok(())
    }

    pub fn tcp_read(
        &mut self,
        socket: SocketId,
        max_bytes: usize,
        now: StackInstant,
    ) -> Result<TcpReadState, StackError> {
        let index = socket_index(socket);
        let socket = self.tcp_socket_mut(socket)?;
        let state = match socket.receive(max_bytes, now.nanos()) {
            Some(bytes) => TcpReadState::Data(bytes),
            None => match tcp_read_termination(socket) {
                Some(kind) => TcpReadState::Closed(kind),
                None => TcpReadState::Pending,
            },
        };
        self.schedule_tcp_timer(index);
        self.update_tcp_receive_backpressure(index);
        Ok(state)
    }

    pub fn tcp_read_into<S>(
        &mut self,
        socket: SocketId,
        sink: &mut S,
        now: StackInstant,
    ) -> Result<TcpReadIntoState, StackError>
    where
        S: TcpReceiveBuffer,
    {
        let index = socket_index(socket);
        let socket = self.tcp_socket_mut(socket)?;
        let state = match socket.receive_into(sink, now.nanos()) {
            Some(bytes) => TcpReadIntoState::Data(bytes),
            None => match tcp_read_termination(socket) {
                Some(kind) => TcpReadIntoState::Closed(kind),
                None => TcpReadIntoState::Pending,
            },
        };
        self.schedule_tcp_timer(index);
        self.update_tcp_receive_backpressure(index);
        Ok(state)
    }

    /// Copies queued receive bytes for `socket` into `sink` without consuming
    /// them or advancing the receive window.
    pub fn tcp_peek_into<S>(
        &self,
        socket: SocketId,
        skip_bytes: usize,
        sink: &mut S,
    ) -> Result<TcpReadIntoState, StackError>
    where
        S: TcpReceiveBuffer,
    {
        let socket = self.tcp_socket(socket)?;
        Ok(match socket.peek_into(skip_bytes, sink) {
            Some(bytes) => TcpReadIntoState::Data(bytes),
            None => match tcp_read_termination(socket) {
                Some(kind) => TcpReadIntoState::Closed(kind),
                None => TcpReadIntoState::Pending,
            },
        })
    }

    /// Returns the number of contiguous in-order bytes currently queued for `socket`.
    pub fn tcp_receive_queued_bytes(&self, socket: SocketId) -> Result<usize, StackError> {
        Ok(self.tcp_socket(socket)?.receive_queued_bytes())
    }

    pub fn send_udp(
        &mut self,
        socket: UdpSocketId,
        destination: IpAddress,
        destination_port: u16,
        payload: &[u8],
        identification: u16,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        self.send_udp_from(
            socket,
            None,
            destination,
            destination_port,
            payload,
            identification,
            now,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "supports optional per-packet IP_PKTINFO / IPV6_PKTINFO source override"
    )]
    pub fn send_udp_from(
        &mut self,
        socket: UdpSocketId,
        source: Option<IpAddress>,
        destination: IpAddress,
        destination_port: u16,
        payload: &[u8],
        identification: u16,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        let socket_state = self.udp_socket(socket)?;
        let binding = socket_state.binding;
        let hop_limit = socket_state.hop_limit;
        let pmtu_discover = socket_state.pmtu_discover;
        if binding
            .remote
            .is_some_and(|remote| remote.address != destination || remote.port != destination_port)
        {
            return Err(StackError::RemoteAddressMismatch);
        }
        let datagram = UdpEgress {
            source_port: binding.local_port,
            destination_port,
            payload,
            hop_limit,
        };
        let effective_source = if let Some(explicit) = source {
            if !ip_address_families_match(explicit, destination) {
                return Err(StackError::AddressFamilyMismatch);
            }
            if !self.owns_ip_address(explicit) {
                return Err(StackError::AddressNotAvailable);
            }
            Some(explicit)
        } else {
            binding.local_address
        };
        let dont_fragment = pmtu_discover.sets_df();
        let enforce_path_mtu = pmtu_discover.enforces_path_mtu();
        match (effective_source, destination) {
            (Some(IpAddress::Ipv4(source)), IpAddress::Ipv4(destination)) => self
                .send_udp_ipv4_from_with_pmtu(
                    source,
                    destination,
                    datagram,
                    identification,
                    dont_fragment,
                    enforce_path_mtu,
                    now,
                ),
            (Some(IpAddress::Ipv6(source)), IpAddress::Ipv6(destination)) => self
                .send_udp_ipv6_from_with_pmtu(source, destination, datagram, enforce_path_mtu, now),
            (None, IpAddress::Ipv4(destination)) => {
                let Some(source) = self.source_ipv4_for(destination) else {
                    return Err(StackError::Unroutable);
                };
                self.send_udp_ipv4_from_with_pmtu(
                    source,
                    destination,
                    datagram,
                    identification,
                    dont_fragment,
                    enforce_path_mtu,
                    now,
                )
            }
            (None, IpAddress::Ipv6(destination)) => {
                let Some(source) = self.source_ipv6_for(destination) else {
                    return Err(StackError::Unroutable);
                };
                self.send_udp_ipv6_from_with_pmtu(
                    source,
                    destination,
                    datagram,
                    enforce_path_mtu,
                    now,
                )
            }
            (Some(_), _) => Err(StackError::AddressFamilyMismatch),
        }
    }

    /// Sends an IPv4 datagram from the source address the routing table
    /// picks for `destination`.
    pub fn send_udp_ipv4(
        &mut self,
        destination: Ipv4Address,
        datagram: UdpEgress<'_>,
        identification: u16,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        let source = self
            .source_ipv4_for(destination)
            .ok_or(StackError::Unroutable)?;
        self.send_udp_ipv4_from(source, destination, datagram, identification, now)
    }

    /// Sends an IPv4 datagram from an explicit source address.
    ///
    /// The datagram carries its own TTL, so a guest's
    /// `set-unicast-hop-limit` reaches the wire through the same path
    /// that carries the stack default.
    pub fn send_udp_ipv4_from(
        &mut self,
        source: Ipv4Address,
        destination: Ipv4Address,
        datagram: UdpEgress<'_>,
        identification: u16,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        self.send_udp_ipv4_from_with_pmtu(
            source,
            destination,
            datagram,
            identification,
            true,
            true,
            now,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "propagates IP_MTU_DISCOVER Don't Fragment and path-MTU enforcement flags"
    )]
    fn send_udp_ipv4_from_with_pmtu(
        &mut self,
        source: Ipv4Address,
        destination: Ipv4Address,
        datagram: UdpEgress<'_>,
        identification: u16,
        dont_fragment: bool,
        enforce_path_mtu: bool,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        let next_hop = self.next_hop(IpAddress::Ipv4(destination));
        let next_hop = match next_hop {
            Some(IpAddress::Ipv4(next_hop)) => next_hop,
            Some(IpAddress::Ipv6(_)) => panic!("IPv4 route resolved to IPv6 next hop"),
            None => destination,
        };
        let destination_mac = if destination == Ipv4Address::BROADCAST {
            [0xff; 6]
        } else if destination.is_multicast() {
            ipv4_multicast_mac(destination)
        } else {
            let Some(destination_mac) = self.neighbor_mac(IpAddress::Ipv4(next_hop)) else {
                self.queue_arp_request(source, next_hop, now)?;
                return Ok(0);
            };
            destination_mac
        };
        self.queue_udp_ipv4(
            FramePath {
                destination_mac,
                local_mac: self.config.mac,
                source,
                destination,
            },
            datagram,
            identification,
            dont_fragment,
            enforce_path_mtu,
            now,
        )
    }

    /// Queues one ICMP echo request to `destination`, choosing ICMPv4 or
    /// ICMPv6 from the address family.
    ///
    /// Returns the number of payload bytes queued, or `0` when the next
    /// hop's link-layer address is still unknown: an ARP request or a
    /// neighbour solicitation went out in its place and the caller
    /// repeats the send once the neighbour answers, exactly as the UDP
    /// send path does.
    pub fn send_icmp_echo_request(
        &mut self,
        destination: IpAddress,
        identifier: u16,
        sequence: u16,
        payload: &[u8],
        identification: u16,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        match destination {
            IpAddress::Ipv4(destination) => self.send_icmpv4_echo_request(
                destination,
                identifier,
                sequence,
                payload,
                identification,
                now,
            ),
            IpAddress::Ipv6(destination) => {
                self.send_icmpv6_echo_request(destination, identifier, sequence, payload, now)
            }
        }
    }

    fn send_icmpv4_echo_request(
        &mut self,
        destination: Ipv4Address,
        identifier: u16,
        sequence: u16,
        payload: &[u8],
        identification: u16,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        let source = self
            .source_ipv4_for(destination)
            .ok_or(StackError::Unroutable)?;
        let next_hop = match self.next_hop(IpAddress::Ipv4(destination)) {
            Some(IpAddress::Ipv4(next_hop)) => next_hop,
            Some(IpAddress::Ipv6(_)) => panic!("IPv4 route resolved to IPv6 next hop"),
            None => destination,
        };
        let Some(destination_mac) = self.neighbor_mac(IpAddress::Ipv4(next_hop)) else {
            self.queue_arp_request(source, next_hop, now)?;
            return Ok(0);
        };
        let icmp_len = Icmpv4Packet::HEADER_LEN
            .checked_add(payload.len())
            .ok_or(StackError::PacketTooLarge)?;
        let path = PathMtuKey::new(IpAddress::Ipv4(source), IpAddress::Ipv4(destination));
        self.ensure_path_packet_fits(
            path,
            EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN,
            icmp_len,
            now,
        )?;
        let local_mac = self.config.mac;
        let sent = self.queue_outbound_frame(|frame| {
            let storage = frame.storage_mut();
            let mut offset = EthernetFrame::encode_header(
                storage,
                destination_mac,
                local_mac,
                EthernetProtocol::Ipv4,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Ipv4Packet::encode_header(
                &mut storage[offset..],
                source,
                destination,
                crate::IpProtocol::Icmp,
                icmp_len,
                identification,
                crate::DEFAULT_HOP_LIMIT,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Icmpv4Packet::encode_echo_request(
                &mut storage[offset..],
                identifier,
                sequence,
                payload,
            )
            .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            Ok(payload.len())
        })?;
        self.record_icmp_echo_request(path, identifier, sequence, payload);
        Ok(sent)
    }

    fn send_icmpv6_echo_request(
        &mut self,
        destination: Ipv6Address,
        identifier: u16,
        sequence: u16,
        payload: &[u8],
        now: StackInstant,
    ) -> Result<usize, StackError> {
        let source = self
            .source_ipv6_for(destination)
            .ok_or(StackError::Unroutable)?;
        let next_hop = match self.next_hop(IpAddress::Ipv6(destination)) {
            Some(IpAddress::Ipv6(next_hop)) => next_hop,
            Some(IpAddress::Ipv4(_)) => panic!("IPv6 route resolved to IPv4 next hop"),
            None => destination,
        };
        let destination_mac = if destination.is_multicast() {
            ipv6_multicast_mac(destination)
        } else {
            let Some(destination_mac) = self.neighbor_mac(IpAddress::Ipv6(next_hop)) else {
                self.queue_ndp_solicitation(source, next_hop, now)?;
                return Ok(0);
            };
            destination_mac
        };
        let icmp_len = Icmpv6Packet::ECHO_HEADER_LEN
            .checked_add(payload.len())
            .ok_or(StackError::PacketTooLarge)?;
        let path = PathMtuKey::new(IpAddress::Ipv6(source), IpAddress::Ipv6(destination));
        self.ensure_path_packet_fits(
            path,
            EthernetFrame::HEADER_LEN + Ipv6Packet::HEADER_LEN,
            icmp_len,
            now,
        )?;
        let local_mac = self.config.mac;
        let sent = self.queue_outbound_frame(|frame| {
            let storage = frame.storage_mut();
            let mut offset = EthernetFrame::encode_header(
                storage,
                destination_mac,
                local_mac,
                EthernetProtocol::Ipv6,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Ipv6Packet::encode_header(
                &mut storage[offset..],
                source,
                destination,
                crate::IpProtocol::Icmpv6,
                icmp_len,
                crate::DEFAULT_HOP_LIMIT,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Icmpv6Packet::encode_echo_request(
                &mut storage[offset..],
                source,
                destination,
                identifier,
                sequence,
                payload,
            )
            .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            Ok(payload.len())
        })?;
        self.record_icmp_echo_request(path, identifier, sequence, payload);
        Ok(sent)
    }

    /// Remembers an echo request that went on the wire, forgetting the
    /// oldest exchange once the table is full. Sending a key again
    /// replaces the exchange that held it.
    fn record_icmp_echo_request(
        &mut self,
        path: PathMtuKey,
        identifier: u16,
        sequence: u16,
        payload: &[u8],
    ) {
        let exchange = IcmpEchoExchange {
            path,
            identifier,
            sequence,
            payload: IcmpEchoPayload::of(payload),
            answered: false,
        };
        let key = IcmpEchoKey {
            destination: path.destination,
            identifier,
            sequence,
        };
        if let Some(held) = self
            .icmp_echo_exchanges
            .iter_mut()
            .find(|held| held.path == path && held.is(key))
        {
            *held = exchange;
            return;
        }
        if self.icmp_echo_exchanges.is_full() {
            self.icmp_echo_exchanges.remove(0);
        }
        self.icmp_echo_exchanges.push(exchange);
    }

    /// Whether the echo request `identifier`/`sequence` an ICMP error
    /// about `path` quotes is one this stack sent and has not seen
    /// answered.
    fn icmp_echo_request_outstanding(
        &self,
        path: PathMtuKey,
        identifier: u16,
        sequence: u16,
    ) -> bool {
        self.icmp_echo_exchanges.iter().any(|exchange| {
            !exchange.answered
                && exchange.path == path
                && exchange.identifier == identifier
                && exchange.sequence == sequence
        })
    }

    /// Claims the answer to one echo exchange, if it has arrived. An
    /// answer nobody claims is forgotten when newer exchanges push it
    /// out of the table, never reported to a later caller.
    pub fn take_icmp_echo_reply(&mut self, key: IcmpEchoKey) -> Option<IcmpEchoReply> {
        let index = self
            .icmp_echo_exchanges
            .iter()
            .position(|exchange| exchange.answered && exchange.is(key))?;
        let exchange = self.icmp_echo_exchanges.remove(index);
        Some(IcmpEchoReply {
            key,
            payload_bytes: u16::try_from(exchange.payload.len).unwrap_or(u16::MAX),
        })
    }

    /// Marks the request `key` names as answered, when `payload` is the
    /// data it carried. Any other reply is dropped and changes nothing:
    /// a reply nobody asked for, one repeated after the first, or one
    /// whose data is not the request's, none of which proves the peer
    /// answered.
    fn record_icmp_echo_reply(&mut self, key: IcmpEchoKey, payload: &[u8]) {
        let payload = IcmpEchoPayload::of(payload);
        if let Some(exchange) = self
            .icmp_echo_exchanges
            .iter_mut()
            .find(|exchange| !exchange.answered && exchange.is(key) && exchange.payload == payload)
        {
            exchange.answered = true;
        }
    }

    /// Sends an IPv6 datagram from the source address the routing table
    /// picks for `destination`.
    pub fn send_udp_ipv6(
        &mut self,
        destination: Ipv6Address,
        datagram: UdpEgress<'_>,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        let source = self
            .source_ipv6_for(destination)
            .ok_or(StackError::Unroutable)?;
        self.send_udp_ipv6_from(source, destination, datagram, now)
    }

    /// Sends an IPv6 datagram from an explicit source address, with the
    /// hop limit the datagram carries.
    pub fn send_udp_ipv6_from(
        &mut self,
        source: Ipv6Address,
        destination: Ipv6Address,
        datagram: UdpEgress<'_>,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        self.send_udp_ipv6_from_with_pmtu(source, destination, datagram, true, now)
    }

    fn send_udp_ipv6_from_with_pmtu(
        &mut self,
        source: Ipv6Address,
        destination: Ipv6Address,
        datagram: UdpEgress<'_>,
        enforce_path_mtu: bool,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        let next_hop = self.next_hop(IpAddress::Ipv6(destination));
        let next_hop = match next_hop {
            Some(IpAddress::Ipv6(next_hop)) => next_hop,
            Some(IpAddress::Ipv4(_)) => panic!("IPv6 route resolved to IPv4 next hop"),
            None => destination,
        };
        let destination_mac = if destination.is_multicast() {
            ipv6_multicast_mac(destination)
        } else {
            let Some(destination_mac) = self.neighbor_mac(IpAddress::Ipv6(next_hop)) else {
                self.queue_ndp_solicitation(source, next_hop, now)?;
                return Ok(0);
            };
            destination_mac
        };
        self.queue_udp_ipv6(
            FramePath {
                destination_mac,
                local_mac: self.config.mac,
                source,
                destination,
            },
            datagram,
            enforce_path_mtu,
            now,
        )
    }

    fn queue_udp_ipv4(
        &mut self,
        path: FramePath<Ipv4Address>,
        datagram: UdpEgress<'_>,
        identification: u16,
        dont_fragment: bool,
        enforce_path_mtu: bool,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        let payload = datagram.payload;
        let udp_len = UdpPacket::HEADER_LEN
            .checked_add(payload.len())
            .ok_or(StackError::PacketTooLarge)?;
        if enforce_path_mtu {
            self.ensure_path_packet_fits(
                PathMtuKey::new(
                    IpAddress::Ipv4(path.source),
                    IpAddress::Ipv4(path.destination),
                ),
                EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN,
                udp_len,
                now,
            )?;
        } else {
            let frame_len = (EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN)
                .checked_add(udp_len)
                .ok_or(StackError::PacketTooLarge)?;
            if frame_len > self.config.mtu {
                return Err(StackError::PacketTooLarge);
            }
        }
        let checksum = self.transport_checksum();
        self.queue_outbound_frame(|frame| {
            let storage = frame.storage_mut();
            let mut offset = EthernetFrame::encode_header(
                storage,
                path.destination_mac,
                path.local_mac,
                EthernetProtocol::Ipv4,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Ipv4Packet::encode_header_with_df(
                &mut storage[offset..],
                path.source,
                path.destination,
                crate::IpProtocol::Udp,
                udp_len,
                identification,
                datagram.hop_limit,
                dont_fragment,
            )
            .ok_or(StackError::OutputQueueFull)?;
            let transport_offset = offset;
            offset += UdpPacket::encode(
                &mut storage[offset..],
                IpAddress::Ipv4(path.source),
                IpAddress::Ipv4(path.destination),
                datagram.source_port,
                datagram.destination_port,
                payload,
                checksum,
            )
            .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            if matches!(checksum, TransportChecksum::DeviceOffload) {
                frame.set_tx_checksum(Some(TxChecksum {
                    start: transport_offset as u16,
                    offset: UDP_CHECKSUM_FIELD_OFFSET,
                }));
            }
            Ok(payload.len())
        })
    }

    fn queue_udp_ipv6(
        &mut self,
        path: FramePath<Ipv6Address>,
        datagram: UdpEgress<'_>,
        enforce_path_mtu: bool,
        now: StackInstant,
    ) -> Result<usize, StackError> {
        let payload = datagram.payload;
        let udp_len = UdpPacket::HEADER_LEN
            .checked_add(payload.len())
            .ok_or(StackError::PacketTooLarge)?;
        if enforce_path_mtu {
            self.ensure_path_packet_fits(
                PathMtuKey::new(
                    IpAddress::Ipv6(path.source),
                    IpAddress::Ipv6(path.destination),
                ),
                EthernetFrame::HEADER_LEN + Ipv6Packet::HEADER_LEN,
                udp_len,
                now,
            )?;
        } else {
            let frame_len = (EthernetFrame::HEADER_LEN + Ipv6Packet::HEADER_LEN)
                .checked_add(udp_len)
                .ok_or(StackError::PacketTooLarge)?;
            if frame_len > self.config.mtu {
                return Err(StackError::PacketTooLarge);
            }
        }
        let checksum = self.transport_checksum();
        self.queue_outbound_frame(|frame| {
            let storage = frame.storage_mut();
            let mut offset = EthernetFrame::encode_header(
                storage,
                path.destination_mac,
                path.local_mac,
                EthernetProtocol::Ipv6,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Ipv6Packet::encode_header(
                &mut storage[offset..],
                path.source,
                path.destination,
                crate::IpProtocol::Udp,
                udp_len,
                datagram.hop_limit,
            )
            .ok_or(StackError::OutputQueueFull)?;
            let transport_offset = offset;
            offset += UdpPacket::encode(
                &mut storage[offset..],
                IpAddress::Ipv6(path.source),
                IpAddress::Ipv6(path.destination),
                datagram.source_port,
                datagram.destination_port,
                payload,
                checksum,
            )
            .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            if matches!(checksum, TransportChecksum::DeviceOffload) {
                frame.set_tx_checksum(Some(TxChecksum {
                    start: transport_offset as u16,
                    offset: UDP_CHECKSUM_FIELD_OFFSET,
                }));
            }
            Ok(payload.len())
        })
    }

    /// Transmit checksum strategy for outgoing TCP/UDP frames.
    const fn transport_checksum(&self) -> TransportChecksum {
        if self.config.tx_checksum_offload {
            TransportChecksum::DeviceOffload
        } else {
            TransportChecksum::Software
        }
    }

    /// Chooses the payload representation for a queued data segment:
    /// a coalesced burst is always scatter (nothing else can carry it),
    /// otherwise scatter when the device reads borrowed bytes, offload
    /// seeds the checksum, and the payload is large enough to beat the
    /// copy.
    fn tcp_tx_payload<'a>(&self, segment: &'a TcpTransmitSegment) -> TcpTxPayload<'a> {
        let payload = &segment.payload;
        let segment_bytes = segment.segment_bytes as usize;
        if segment_bytes != 0 && payload.len() > segment_bytes {
            return TcpTxPayload::Segmented {
                payload,
                segment_bytes: u16::try_from(segment_bytes)
                    .expect("TCP segmentation MSS exceeds a virtio gso_size"),
            };
        }
        if self.config.direct_tx_dma
            && self.config.tx_checksum_offload
            && payload.len() >= TCP_SCATTER_MIN_PAYLOAD_BYTES
        {
            TcpTxPayload::Scatter(payload)
        } else {
            TcpTxPayload::Flat(payload)
        }
    }

    /// What one transmit frame may carry on this path: the wire-segment
    /// budget from the path MTU, plus the coalesced-frame budget when
    /// the interface segments this address family.
    ///
    /// Both are measured the same way, so the socket subtracts its TCP
    /// header and options from them identically.
    ///
    /// Segmentation rides on transmit checksum offload: the device
    /// finishes each segment's TCP checksum, so a frame it has to split
    /// must also be one it has to checksum (virtio 1.2 §5.1.6.2).
    fn tcp_segment_budget_for(
        &self,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        now: StackInstant,
    ) -> TcpSegmentBudget {
        let wire_segment = self.tcp_segment_mtu_for(local, remote, now);
        let (segments, packet_header_len) = match local.address {
            IpAddress::Ipv4(_) => (
                self.config.segmentation.tx_tcp_ipv4,
                EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN,
            ),
            IpAddress::Ipv6(_) => (
                self.config.segmentation.tx_tcp_ipv6,
                EthernetFrame::HEADER_LEN + Ipv6Packet::HEADER_LEN,
            ),
        };
        if !segments || !self.config.tx_checksum_offload {
            return TcpSegmentBudget::wire_segments(wire_segment);
        }
        let coalesced = self
            .config
            .segmentation
            .max_tx_frame_bytes
            .saturating_sub(packet_header_len)
            .max(wire_segment);
        TcpSegmentBudget::coalesced(wire_segment, coalesced)
    }

    /// The link address a TCP segment from `local` to `remote` leaves
    /// for, or, after asking for it, when the next request may go out.
    fn resolve_tcp_link_address(
        &mut self,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        now: StackInstant,
    ) -> Result<TcpLink, StackError> {
        match (local.address, remote.address) {
            (IpAddress::Ipv4(source), IpAddress::Ipv4(destination)) => {
                self.resolve_ipv4_link_address(source, destination, now)
            }
            (IpAddress::Ipv6(source), IpAddress::Ipv6(destination)) => {
                self.resolve_ipv6_link_address(source, destination, now)
            }
            _ => panic!("TCP endpoint address families must match"),
        }
    }

    fn resolve_ipv4_link_address(
        &mut self,
        source: Ipv4Address,
        destination: Ipv4Address,
        now: StackInstant,
    ) -> Result<TcpLink, StackError> {
        let next_hop = self.next_hop(IpAddress::Ipv4(destination));
        let next_hop = match next_hop {
            Some(IpAddress::Ipv4(next_hop)) => next_hop,
            Some(IpAddress::Ipv6(_)) => panic!("IPv4 route resolved to IPv6 next hop"),
            None => destination,
        };
        match self.neighbor_mac(IpAddress::Ipv4(next_hop)) {
            Some(mac) => Ok(TcpLink::Resolved(mac)),
            None => Ok(TcpLink::Unresolved {
                next_request_at: self.queue_arp_request(source, next_hop, now)?,
            }),
        }
    }

    fn resolve_ipv6_link_address(
        &mut self,
        source: Ipv6Address,
        destination: Ipv6Address,
        now: StackInstant,
    ) -> Result<TcpLink, StackError> {
        let next_hop = self.next_hop(IpAddress::Ipv6(destination));
        let next_hop = match next_hop {
            Some(IpAddress::Ipv6(next_hop)) => next_hop,
            Some(IpAddress::Ipv4(_)) => panic!("IPv6 route resolved to IPv4 next hop"),
            None => destination,
        };
        match self.neighbor_mac(IpAddress::Ipv6(next_hop)) {
            Some(mac) => Ok(TcpLink::Resolved(mac)),
            None => Ok(TcpLink::Unresolved {
                next_request_at: self.queue_ndp_solicitation(source, next_hop, now)?,
            }),
        }
    }

    /// Queues `segment`, or reports `false` after soliciting the next
    /// hop's link address when it is not yet resolved.
    fn queue_tcp(
        &mut self,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        segment: TcpEgress<'_>,
        identification: u16,
        now: StackInstant,
    ) -> Result<TcpQueued, StackError> {
        self.ensure_tcp_segment_fits(local, remote, &segment, now)?;
        let destination_mac = match self.resolve_tcp_link_address(local, remote, now)? {
            TcpLink::Resolved(destination_mac) => destination_mac,
            TcpLink::Unresolved { next_request_at } => {
                return Ok(TcpQueued::Held { next_request_at });
            }
        };
        self.queue_tcp_frame(destination_mac, local, remote, segment, identification)?;
        Ok(TcpQueued::Queued)
    }

    /// Checks `segment` against the path MTU. A coalesced burst is
    /// measured per wire segment: the device splits it into MSS-sized
    /// packets, and those are what the path has to carry.
    fn ensure_tcp_segment_fits(
        &self,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        segment: &TcpEgress<'_>,
        now: StackInstant,
    ) -> Result<(), StackError> {
        let tcp_len = segment
            .options
            .encoded_len()
            .and_then(|options_len| TcpPacket::MIN_HEADER_LEN.checked_add(options_len))
            .and_then(|header_len| header_len.checked_add(segment.payload.wire_segment_len()))
            .ok_or(StackError::PacketTooLarge)?;
        let header_len = match local.address {
            IpAddress::Ipv4(_) => EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN,
            IpAddress::Ipv6(_) => EthernetFrame::HEADER_LEN + Ipv6Packet::HEADER_LEN,
        };
        self.ensure_path_packet_fits(
            PathMtuKey::new(local.address, remote.address),
            header_len,
            tcp_len,
            now,
        )
    }

    /// Encodes `segment` for `destination_mac` into the outbound queue.
    fn queue_tcp_frame(
        &mut self,
        destination_mac: EthernetAddress,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        segment: TcpEgress<'_>,
        identification: u16,
    ) -> Result<(), StackError> {
        match (local.address, remote.address) {
            (IpAddress::Ipv4(source), IpAddress::Ipv4(destination)) => self.queue_tcp_ipv4(
                destination_mac,
                source,
                destination,
                segment,
                identification,
            ),
            (IpAddress::Ipv6(source), IpAddress::Ipv6(destination)) => {
                self.queue_tcp_ipv6(destination_mac, source, destination, segment)
            }
            _ => panic!("TCP endpoint address families must match"),
        }
    }

    fn queue_tcp_ipv4(
        &mut self,
        destination_mac: EthernetAddress,
        source: Ipv4Address,
        destination: Ipv4Address,
        segment: TcpEgress<'_>,
        identification: u16,
    ) -> Result<(), StackError> {
        let TcpEgress {
            header, payload, ..
        } = segment;
        let checksum = self.transport_checksum();
        let path = FramePath {
            destination_mac,
            local_mac: self.config.mac,
            source,
            destination,
        };
        if payload.is_empty() && is_replaceable_tcp_ack(header, &[]) {
            return self.queue_tcp_ack_frame(
                TcpAckReplaceKey {
                    local: TcpEndpoint {
                        address: IpAddress::Ipv4(source),
                        port: header.source_port,
                    },
                    remote: TcpEndpoint {
                        address: IpAddress::Ipv4(destination),
                        port: header.destination_port,
                    },
                    sequence: header.sequence,
                    acknowledgement: header.acknowledgement,
                },
                |frame| encode_tcp_ipv4_frame(frame, path, segment, identification, checksum),
            );
        }
        self.queue_outbound_frame(|frame| {
            encode_tcp_ipv4_frame(frame, path, segment, identification, checksum)
        })
    }

    fn queue_tcp_ipv6(
        &mut self,
        destination_mac: EthernetAddress,
        source: Ipv6Address,
        destination: Ipv6Address,
        segment: TcpEgress<'_>,
    ) -> Result<(), StackError> {
        let TcpEgress {
            header, payload, ..
        } = segment;
        let checksum = self.transport_checksum();
        let path = FramePath {
            destination_mac,
            local_mac: self.config.mac,
            source,
            destination,
        };
        if payload.is_empty() && is_replaceable_tcp_ack(header, &[]) {
            return self.queue_tcp_ack_frame(
                TcpAckReplaceKey {
                    local: TcpEndpoint {
                        address: IpAddress::Ipv6(source),
                        port: header.source_port,
                    },
                    remote: TcpEndpoint {
                        address: IpAddress::Ipv6(destination),
                        port: header.destination_port,
                    },
                    sequence: header.sequence,
                    acknowledgement: header.acknowledgement,
                },
                |frame| encode_tcp_ipv6_frame(frame, path, segment, checksum),
            );
        }
        self.queue_outbound_frame(|frame| encode_tcp_ipv6_frame(frame, path, segment, checksum))
    }

    fn receive_arp(
        &mut self,
        source_mac: EthernetAddress,
        bytes: &[u8],
        now: StackInstant,
    ) -> Result<bool, StackError> {
        let packet = ArpPacket::parse(bytes).ok_or(StackError::MalformedPacket)?;
        // An ARP sender is a neighbor only when it shares the link; a
        // sender outside every connected subnet (or the unspecified
        // address of a probe) is answered but never cached.
        if !packet.sender_protocol.is_unspecified()
            && self.is_on_link(IpAddress::Ipv4(packet.sender_protocol))
        {
            self.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(packet.sender_protocol),
                mac: packet.sender_hardware,
                state: NeighborState::Reachable,
                updated_at: now,
            });
        }
        if packet.operation == ArpOperation::Request
            && self
                .ipv4_addresses
                .iter()
                .any(|address| address.address() == packet.target_protocol)
        {
            self.queue_arp_reply(packet.target_protocol, packet.sender_protocol, source_mac)?;
        }
        Ok(false)
    }

    fn receive_ipv4(
        &mut self,
        link: RxLink,
        frame: &Bytes,
        offload: RxFrameOffload,
        now: StackInstant,
    ) -> Result<bool, StackError> {
        let packet = self.parse_ipv4(frame.as_ref())?;
        if packet.is_fragmented() {
            // Nothing not addressed to this host is worth a cache slot, and
            // the cache copies what it keeps: the frame is on loan for this
            // receive pass only.
            if !self.accepts_ipv4_destination(packet.protocol, packet.destination) {
                return Ok(false);
            }
            return match self
                .ipv4_reassembly
                .process_fragment(packet, frame.as_ref(), now)
            {
                Ipv4ReassemblyResult::Complete(packet_bytes) => {
                    let packet = self.parse_ipv4(packet_bytes.as_ref())?;
                    assert!(
                        !packet.is_fragmented(),
                        "IPv4 reassembly produced a fragmented packet"
                    );
                    // A device checksum report describes the fragment it
                    // arrived with, not the datagram reassembly just
                    // produced, so the reassembled packet is verified in
                    // software like any frame without metadata.
                    self.dispatch_ipv4(link, &packet_bytes, packet, RxFrameOffload::none(), now)
                }
                Ipv4ReassemblyResult::NeedMoreFragments
                | Ipv4ReassemblyResult::InvalidFragment
                | Ipv4ReassemblyResult::CacheFull => Ok(false),
            };
        }
        self.dispatch_ipv4(link, frame, packet, offload, now)
    }

    fn dispatch_ipv4(
        &mut self,
        link: RxLink,
        frame: &Bytes,
        packet: Ipv4Packet<'_>,
        offload: RxFrameOffload,
        now: StackInstant,
    ) -> Result<bool, StackError> {
        let payload_range = bytes_subrange(frame.as_ref(), packet.payload);
        let offload = offload.advance(payload_range.start);
        let payload_bytes = frame.slice(payload_range);
        match packet.protocol {
            crate::IpProtocol::Tcp => {
                if !self.accepts_ipv4_destination(packet.protocol, packet.destination) {
                    return Ok(false);
                }
                self.receive_tcp(
                    IpAddress::Ipv4(packet.source),
                    IpAddress::Ipv4(packet.destination),
                    &payload_bytes,
                    offload,
                    now,
                )
            }
            crate::IpProtocol::Udp => {
                if !self.accepts_ipv4_destination(packet.protocol, packet.destination) {
                    return Ok(false);
                }
                let consumed = self.receive_udp(
                    IpAddress::Ipv4(packet.source),
                    IpAddress::Ipv4(packet.destination),
                    payload_bytes,
                    offload,
                )?;
                if !consumed && should_send_icmpv4_error_for_destination(packet.destination) {
                    self.queue_icmpv4_port_unreachable(link, packet, frame.as_ref(), now)?;
                }
                Ok(false)
            }
            crate::IpProtocol::Icmp => {
                if !self.accepts_ipv4_destination(packet.protocol, packet.destination) {
                    return Ok(false);
                }
                self.receive_icmpv4(link, packet, now)
            }
            crate::IpProtocol::Icmpv6 => Ok(false),
        }
    }

    fn parse_ipv4<'a>(&self, bytes: &'a [u8]) -> Result<Ipv4Packet<'a>, StackError> {
        if self.config.rx_checksum_offload.ipv4 {
            Ipv4Packet::parse_without_checksum(bytes).ok_or(StackError::MalformedPacket)
        } else {
            Ipv4Packet::parse(bytes).ok_or(StackError::MalformedPacket)
        }
    }

    fn receive_ipv6(
        &mut self,
        link: RxLink,
        frame: &Bytes,
        offload: RxFrameOffload,
        now: StackInstant,
    ) -> Result<bool, StackError> {
        let packet = Ipv6Packet::parse(frame.as_ref()).ok_or(StackError::MalformedPacket)?;
        let payload_range = bytes_subrange(frame.as_ref(), packet.payload);
        let offload = offload.advance(payload_range.start);
        let payload_bytes = frame.slice(payload_range);
        match packet.next_header {
            crate::IpProtocol::Tcp => {
                if !self.owns_ip_address(IpAddress::Ipv6(packet.destination)) {
                    return Ok(false);
                }
                self.receive_tcp(
                    IpAddress::Ipv6(packet.source),
                    IpAddress::Ipv6(packet.destination),
                    &payload_bytes,
                    offload,
                    now,
                )
            }
            crate::IpProtocol::Udp => {
                if !self.owns_ip_address(IpAddress::Ipv6(packet.destination)) {
                    return Ok(false);
                }
                let consumed = self.receive_udp(
                    IpAddress::Ipv6(packet.source),
                    IpAddress::Ipv6(packet.destination),
                    payload_bytes,
                    offload,
                )?;
                if !consumed {
                    self.queue_icmpv6_port_unreachable(link, packet, frame.as_ref(), now)?;
                }
                Ok(false)
            }
            crate::IpProtocol::Icmpv6 => {
                if !self.accepts_ipv6_icmp_destination(packet.destination) {
                    return Ok(false);
                }
                self.receive_icmpv6(link, packet, now)
            }
            crate::IpProtocol::Icmp => Ok(false),
        }
    }

    fn source_ipv4_for(&self, destination: Ipv4Address) -> Option<Ipv4Address> {
        if destination.is_loopback() {
            return Some(destination);
        }
        self.ipv4_addresses
            .iter()
            .copied()
            .find(|cidr| cidr.contains(destination))
            .or_else(|| self.ipv4_addresses.first().copied())
            .map(Ipv4Cidr::address)
    }

    /// Picks a source address for `destination` following the parts of
    /// RFC 6724 §5 that matter to an interface holding a link-local
    /// address plus whatever SLAAC configured.
    ///
    /// Rule 8 (longest matching prefix) first: an address on the
    /// destination's own prefix always wins. Then rule 2 (appropriate
    /// scope): a link-local destination must be answered from a
    /// link-local source, and a destination of wider scope must not be
    /// answered from a link-local source, which would be unroutable off
    /// the link. Only when nothing else applies does the first
    /// configured address stand in.
    ///
    /// A deprecated address is passed over while any other address
    /// qualifies (RFC 6724 §5 rule 3, RFC 4862 §5.5.4), so it still
    /// serves a destination nothing else can reach.
    fn source_ipv6_for(&self, destination: Ipv6Address) -> Option<Ipv6Address> {
        if destination.is_loopback() {
            return Some(Ipv6Address::LOOPBACK);
        }
        self.source_ipv6_among(destination, |entry| !entry.is_deprecated())
            .or_else(|| self.source_ipv6_among(destination, |_| true))
            .or_else(|| {
                self.ipv6_addresses
                    .first()
                    .map(|entry| entry.cidr().address())
            })
    }

    /// The source address among the entries `usable` accepts that the
    /// rules of [`Self::source_ipv6_for`] pick, without the fallback to
    /// the first configured address.
    fn source_ipv6_among(
        &self,
        destination: Ipv6Address,
        usable: impl Fn(&Ipv6AddressEntry) -> bool,
    ) -> Option<Ipv6Address> {
        let mut candidates = self.ipv6_addresses.iter().filter(|entry| usable(entry));
        if let Some(entry) = candidates
            .clone()
            .find(|entry| entry.cidr().contains(destination))
        {
            return Some(entry.cidr().address());
        }
        let destination_scope = destination.scope();
        let same_scope = candidates
            .clone()
            .find(|entry| entry.cidr().address().scope() == destination_scope);
        let wider_scope = if destination_scope == Ipv6Scope::LinkLocal {
            // Nothing but a link-local source can reach a link-local
            // destination, so there is no wider-scope substitute.
            None
        } else {
            candidates.find(|entry| !entry.cidr().address().is_link_local())
        };
        same_scope
            .or(wider_scope)
            .map(|entry| entry.cidr().address())
    }

    /// Asks for `target`'s link-layer address when the pacing of
    /// [`PendingResolutions::request`] allows a request at `now`, and
    /// returns the instant the next request may go out (the cases are
    /// listed there). The request is this stack's own state: it writes no
    /// neighbor and raises no event.
    fn queue_ndp_solicitation(
        &mut self,
        source: Ipv6Address,
        target: Ipv6Address,
        now: StackInstant,
    ) -> Result<StackInstant, StackError> {
        let request = self
            .pending_resolutions
            .request(IpAddress::Ipv6(target), now);
        if request.send {
            let destination = target.solicited_node_multicast();
            let destination_mac = ipv6_multicast_mac(destination);
            self.queue_icmpv6_neighbor_solicitation(source, destination, target, destination_mac)?;
        }
        Ok(request.next_request_at)
    }

    fn queue_icmpv6_neighbor_solicitation(
        &mut self,
        source: Ipv6Address,
        destination: Ipv6Address,
        target: Ipv6Address,
        destination_mac: EthernetAddress,
    ) -> Result<(), StackError> {
        let local_mac = self.config.mac;
        self.queue_outbound_frame(|frame| {
            let storage = frame.storage_mut();
            let mut offset = EthernetFrame::encode_header(
                storage,
                destination_mac,
                local_mac,
                EthernetProtocol::Ipv6,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Ipv6Packet::encode_header(
                &mut storage[offset..],
                source,
                destination,
                crate::IpProtocol::Icmpv6,
                Icmpv6Packet::NEIGHBOR_MESSAGE_LEN,
                255,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Icmpv6Packet::encode_neighbor_solicitation(
                &mut storage[offset..],
                source,
                destination,
                target,
                local_mac,
            )
            .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            Ok(())
        })
    }

    fn queue_icmpv6_neighbor_advertisement(
        &mut self,
        source: Ipv6Address,
        destination: Ipv6Address,
        target: Ipv6Address,
        destination_mac: EthernetAddress,
    ) -> Result<(), StackError> {
        let local_mac = self.config.mac;
        self.queue_outbound_frame(|frame| {
            let storage = frame.storage_mut();
            let mut offset = EthernetFrame::encode_header(
                storage,
                destination_mac,
                local_mac,
                EthernetProtocol::Ipv6,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Ipv6Packet::encode_header(
                &mut storage[offset..],
                source,
                destination,
                crate::IpProtocol::Icmpv6,
                Icmpv6Packet::NEIGHBOR_MESSAGE_LEN,
                255,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Icmpv6Packet::encode_neighbor_advertisement(
                &mut storage[offset..],
                source,
                destination,
                target,
                local_mac,
            )
            .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            Ok(())
        })
    }

    fn next_hop(&self, destination: IpAddress) -> Option<IpAddress> {
        if is_loopback_ip(destination) {
            return None;
        }
        self.routes
            .resolve(destination)
            .and_then(|route| route.gateway)
    }

    /// Whether `address` shares the link with this stack, which is the
    /// only kind of address ARP and Neighbor Discovery may cache. IPv6
    /// link-local addresses and loopback addresses are on-link by
    /// construction.
    fn is_on_link(&self, address: IpAddress) -> bool {
        match address {
            IpAddress::Ipv4(ipv4) if ipv4.is_loopback() => true,
            IpAddress::Ipv6(ipv6) if ipv6.is_loopback() || ipv6.is_link_local() => true,
            _ => self.routes.is_on_link(address),
        }
    }

    /// The link-layer address frames for `ip` may be sent to: a stale or
    /// delayed entry still is one (RFC 4861 §7.3.3), a probed one is not.
    /// Loopback frames stay inside the host and carry the local MAC
    /// without ARP or Neighbor Discovery.
    fn neighbor_mac(&self, ip: IpAddress) -> Option<EthernetAddress> {
        if is_loopback_ip(ip) {
            return Some(self.config.mac);
        }
        self.neighbors
            .get(ip)
            .filter(|entry| {
                matches!(
                    entry.state,
                    NeighborState::Reachable | NeighborState::Stale | NeighborState::Delay
                )
            })
            .map(|entry| entry.mac)
    }

    /// Asks for `target`'s link-layer address when the pacing of
    /// [`PendingResolutions::request`] allows a request at `now`, and
    /// returns the instant the next request may go out (the cases are
    /// listed there). The request is this stack's own state: it writes no
    /// neighbor and raises no event.
    fn queue_arp_request(
        &mut self,
        source: Ipv4Address,
        target: Ipv4Address,
        now: StackInstant,
    ) -> Result<StackInstant, StackError> {
        let request = self
            .pending_resolutions
            .request(IpAddress::Ipv4(target), now);
        if request.send {
            self.queue_arp(
                [0xff; 6],
                ArpPacket {
                    operation: ArpOperation::Request,
                    sender_hardware: self.config.mac,
                    sender_protocol: source,
                    target_hardware: [0; 6],
                    target_protocol: target,
                },
            )?;
        }
        Ok(request.next_request_at)
    }

    fn queue_arp_reply(
        &mut self,
        source: Ipv4Address,
        target: Ipv4Address,
        target_mac: EthernetAddress,
    ) -> Result<(), StackError> {
        self.queue_arp(
            target_mac,
            ArpPacket {
                operation: ArpOperation::Reply,
                sender_hardware: self.config.mac,
                sender_protocol: source,
                target_hardware: target_mac,
                target_protocol: target,
            },
        )
    }

    fn queue_arp(
        &mut self,
        destination_mac: EthernetAddress,
        packet: ArpPacket,
    ) -> Result<(), StackError> {
        let local_mac = self.config.mac;
        self.queue_outbound_frame(|frame| {
            let storage = frame.storage_mut();
            let mut offset = EthernetFrame::encode_header(
                storage,
                destination_mac,
                local_mac,
                EthernetProtocol::Arp,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += packet
                .encode(&mut storage[offset..])
                .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            Ok(())
        })
    }

    /// Queues an IPv4 packet carrying the ICMP message `encode` writes,
    /// `icmp_len` octets long, to `destination_mac`.
    ///
    /// The packet is one atomic datagram (DF set, never fragmented), so
    /// its identification is free (RFC 6864 section 4.1) and is zero.
    fn queue_icmpv4(
        &mut self,
        destination_mac: EthernetAddress,
        source: Ipv4Address,
        destination: Ipv4Address,
        icmp_len: usize,
        encode: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Result<(), StackError> {
        let local_mac = self.config.mac;
        self.queue_outbound_frame(|frame| {
            let storage = frame.storage_mut();
            let mut offset = EthernetFrame::encode_header(
                storage,
                destination_mac,
                local_mac,
                EthernetProtocol::Ipv4,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Ipv4Packet::encode_header(
                &mut storage[offset..],
                source,
                destination,
                crate::IpProtocol::Icmp,
                icmp_len,
                0,
                crate::DEFAULT_HOP_LIMIT,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += encode(&mut storage[offset..]).ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            Ok(())
        })
    }

    /// The IPv6 counterpart of [`Self::queue_icmpv4`].
    fn queue_icmpv6(
        &mut self,
        destination_mac: EthernetAddress,
        source: Ipv6Address,
        destination: Ipv6Address,
        icmp_len: usize,
        encode: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Result<(), StackError> {
        let local_mac = self.config.mac;
        self.queue_outbound_frame(|frame| {
            let storage = frame.storage_mut();
            let mut offset = EthernetFrame::encode_header(
                storage,
                destination_mac,
                local_mac,
                EthernetProtocol::Ipv6,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += Ipv6Packet::encode_header(
                &mut storage[offset..],
                source,
                destination,
                crate::IpProtocol::Icmpv6,
                icmp_len,
                crate::DEFAULT_HOP_LIMIT,
            )
            .ok_or(StackError::OutputQueueFull)?;
            offset += encode(&mut storage[offset..]).ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            Ok(())
        })
    }

    /// Whether a reply of `payload_len` octets after `header_len` octets
    /// of headers fits one frame: the interface and path MTU, and the
    /// packet buffer the frame is built in. The stack never fragments.
    fn reply_fits_one_frame(
        &self,
        path: PathMtuKey,
        header_len: usize,
        payload_len: usize,
        now: StackInstant,
    ) -> bool {
        header_len
            .checked_add(payload_len)
            .is_some_and(|frame_len| {
                frame_len
                    <= self
                        .effective_path_frame_mtu(path, now)
                        .min(crate::ETHERNET_FRAME_BYTES)
            })
    }

    /// Answers a datagram for a port nobody listens on with ICMP port
    /// unreachable, unless RFC 1122 section 3.2.2 or the rate limit says
    /// not to. The quote is the original header at its real length, which
    /// IP options extend, and the first 8 octets after it (RFC 792).
    fn queue_icmpv4_port_unreachable(
        &mut self,
        link: RxLink,
        packet: Ipv4Packet<'_>,
        packet_bytes: &[u8],
        now: StackInstant,
    ) -> Result<(), StackError> {
        if !self.should_answer_ipv4_destination_unreachable(link, packet)
            || !self.icmp_error_rate.try_acquire(now)
        {
            return Ok(());
        }
        let quoted_len = packet
            .header_len
            .checked_add(8)
            .unwrap_or_else(|| panic!("ICMPv4 unreachable quote length overflowed"))
            .min(packet.total_len)
            .min(packet_bytes.len());
        let quoted = &packet_bytes[..quoted_len];
        let icmp_len = Icmpv4Packet::HEADER_LEN
            .checked_add(quoted.len())
            .unwrap_or_else(|| panic!("ICMPv4 unreachable quote length overflowed"));
        self.queue_icmpv4(
            link.source,
            packet.destination,
            packet.source,
            icmp_len,
            |output| {
                Icmpv4Packet::encode_destination_unreachable(
                    output,
                    Icmpv4Packet::DESTINATION_UNREACHABLE_PORT_CODE,
                    quoted,
                )
            },
        )
    }

    /// Whether an ICMP error may answer `packet` (RFC 1122 section
    /// 3.2.2, RFC 1812 section 4.3.2.7): it was sent to a unicast address
    /// of this host, not as a link-layer broadcast or multicast, by one
    /// host. The only error this stack originates answers a UDP datagram,
    /// so the rule against answering an ICMP error holds by construction,
    /// and reassembly before dispatch means no fragment is ever answered.
    fn should_answer_ipv4_destination_unreachable(
        &self,
        link: RxLink,
        packet: Ipv4Packet<'_>,
    ) -> bool {
        self.owns_ip_address(IpAddress::Ipv4(packet.destination))
            && !packet.destination.is_unspecified()
            && !packet.destination.is_multicast()
            && packet.destination.octets() != [255, 255, 255, 255]
            && !link.group_destination
            && self.is_ipv4_unicast_sender(packet.source)
    }

    /// Whether `source` names one host, which is what a reply or an
    /// error can be sent back to: not unspecified, multicast, loopback,
    /// class E (the limited broadcast address included) or the directed
    /// broadcast address of a connected subnet.
    fn is_ipv4_unicast_sender(&self, source: Ipv4Address) -> bool {
        !source.is_unspecified()
            && !source.is_multicast()
            && !source.is_loopback()
            && !source.is_class_e()
            && !self
                .ipv4_addresses
                .iter()
                .copied()
                .any(|local| ipv4_directed_broadcast(local) == Some(source))
    }

    /// The ICMPv6 counterpart of [`Self::queue_icmpv4_port_unreachable`].
    /// The message never exceeds the IPv6 minimum MTU of 1280 octets, nor
    /// what one frame of this interface holds (RFC 4443 section 2.4 (c)).
    fn queue_icmpv6_port_unreachable(
        &mut self,
        link: RxLink,
        packet: Ipv6Packet<'_>,
        packet_bytes: &[u8],
        now: StackInstant,
    ) -> Result<(), StackError> {
        if !self.should_answer_ipv6_destination_unreachable(link, packet)
            || !self.icmp_error_rate.try_acquire(now)
        {
            return Ok(());
        }
        let header_len = EthernetFrame::HEADER_LEN
            .checked_add(Ipv6Packet::HEADER_LEN)
            .and_then(|len| len.checked_add(Icmpv6Packet::DESTINATION_UNREACHABLE_HEADER_LEN))
            .unwrap_or_else(|| panic!("ICMPv6 unreachable header length overflowed"));
        let interface_capacity =
            self.config.mtu.checked_sub(header_len).unwrap_or_else(|| {
                panic!("MTU cannot hold ICMPv6 destination-unreachable headers")
            });
        let minimum_mtu_capacity = IPV6_MINIMUM_LINK_MTU
            - Ipv6Packet::HEADER_LEN
            - Icmpv6Packet::DESTINATION_UNREACHABLE_HEADER_LEN;
        let original_len = Ipv6Packet::HEADER_LEN + packet.payload.len();
        let quoted_len = original_len
            .min(packet_bytes.len())
            .min(interface_capacity)
            .min(minimum_mtu_capacity);
        let quoted = &packet_bytes[..quoted_len];
        let icmp_len = Icmpv6Packet::DESTINATION_UNREACHABLE_HEADER_LEN
            .checked_add(quoted.len())
            .unwrap_or_else(|| panic!("ICMPv6 unreachable quote length overflowed"));
        let source = packet.destination;
        let destination = packet.source;
        self.queue_icmpv6(link.source, source, destination, icmp_len, |output| {
            Icmpv6Packet::encode_destination_unreachable(
                output,
                source,
                destination,
                Icmpv6Packet::DESTINATION_UNREACHABLE_PORT_CODE,
                quoted,
            )
        })
    }

    /// The IPv6 counterpart of
    /// [`Self::should_answer_ipv4_destination_unreachable`] (RFC 4443
    /// section 2.4 (e)). The stack originates neither Packet Too Big nor
    /// Parameter Problem, so the exceptions of 2.4 (e.3) do not arise, and
    /// a packet with an extension header, a fragment one included, never
    /// parses.
    fn should_answer_ipv6_destination_unreachable(
        &self,
        link: RxLink,
        packet: Ipv6Packet<'_>,
    ) -> bool {
        self.owns_ip_address(IpAddress::Ipv6(packet.destination))
            && !packet.destination.is_unspecified()
            && !packet.destination.is_multicast()
            && !link.group_destination
            && is_ipv6_unicast_sender(packet.source)
    }

    /// Whether the device, not the stack, is answerable for this
    /// frame's transport checksum.
    ///
    /// Both halves have to agree. `negotiated` is the interface-wide
    /// capability the kernel configured from the feature set the device
    /// accepted, and the report is what the device said about the frame
    /// in hand: a device that validates checksums still delivers frames
    /// it did not validate, and one that never negotiated the feature
    /// cannot make a claim at all. A partial checksum is completed and
    /// checked against the packet the stack parsed (see
    /// [`partial_transport_checksum_completes`]); a frame that fails
    /// that falls through to the software verification, which fails it
    /// too, so a bad partial frame is dropped rather than delivered.
    fn device_owns_transport_checksum(
        &self,
        source: IpAddress,
        destination: IpAddress,
        protocol: crate::IpProtocol,
        segment: &[u8],
        offload: RxFrameOffload,
    ) -> bool {
        let (negotiated, checksum_field_offset) = match protocol {
            crate::IpProtocol::Tcp => (
                self.config.rx_checksum_offload.tcp,
                TCP_CHECKSUM_FIELD_OFFSET,
            ),
            crate::IpProtocol::Udp => (
                self.config.rx_checksum_offload.udp,
                UDP_CHECKSUM_FIELD_OFFSET,
            ),
            // No other protocol carries a transport checksum a device
            // reports on.
            _ => return false,
        };
        if !negotiated {
            return false;
        }
        match offload.checksum {
            RxChecksumReport::Unverified => false,
            RxChecksumReport::Validated => true,
            RxChecksumReport::Partial { start, offset } => {
                start == 0
                    && offset == checksum_field_offset
                    && partial_transport_checksum_completes(
                        source,
                        destination,
                        protocol,
                        segment,
                        usize::from(offset),
                    )
            }
        }
    }

    fn receive_tcp(
        &mut self,
        source: IpAddress,
        destination: IpAddress,
        bytes: &Bytes,
        offload: RxFrameOffload,
        now: StackInstant,
    ) -> Result<bool, StackError> {
        if !self.device_owns_transport_checksum(
            source,
            destination,
            crate::IpProtocol::Tcp,
            bytes.as_ref(),
            offload,
        ) && !tcp_checksum_valid(source, destination, bytes.as_ref())
        {
            return Err(StackError::MalformedPacket);
        }
        let packet = crate::TcpPacket::parse(bytes.as_ref()).ok_or(StackError::MalformedPacket)?;
        // Slice an owning Bytes for the TCP payload so the receive
        // queue downstream can retain ownership without per-segment
        // copy. `slice_ref` reuses the parent buffer without
        // allocating.
        let payload_bytes = bytes.slice_ref(packet.payload);
        let local_endpoint = TcpEndpoint {
            address: destination,
            port: packet.destination_port,
        };
        let remote_endpoint = TcpEndpoint {
            address: source,
            port: packet.source_port,
        };
        if let Some(index) = self.tcp.find_endpoint(local_endpoint, remote_endpoint) {
            let half_open = is_tcp_half_open_index(index);
            // The ACK that completes a handshake moves the connection into
            // the slab and onto the accept queue. With no slab slot it is
            // dropped before the socket sees it: the entry stays half-open,
            // its SYN-ACK retransmission draws the ACK again, and that one
            // completes it once a slot is free (RFC 9293 3.10.7.4 leaves
            // the connection in SYN-RECEIVED until a segment is
            // acceptable). The accept queue needs no such check: every
            // entry on it names a distinct slab socket other than its
            // listener, so it holds fewer than `MAX_TCP_ACCEPT` entries.
            if half_open
                && !self.tcp.has_free_slot()
                && self
                    .tcp
                    .get(index)
                    .expect("TCP endpoint index referenced a missing socket")
                    .completes_handshake(packet)
            {
                return Ok(false);
            }
            let (previous_state, current_state, outcome, receive_backpressured) = {
                let socket = self
                    .tcp
                    .get_mut(index)
                    .expect("TCP endpoint index referenced a missing socket");
                let previous_state = socket.state();
                let before = socket.receive_counters();
                let outcome = socket.on_segment(packet, payload_bytes, now.nanos());
                self.tcp_receive_counters
                    .fold(before, socket.receive_counters());
                (
                    previous_state,
                    socket.state(),
                    outcome,
                    socket.receive_backpressured(),
                )
            };
            // From here on the connection is named by its slab index: a
            // promoted half-open entry has just moved to one, and one that
            // stays half-open or was dropped has none and no owner to tell.
            let owned = if half_open {
                self.settle_half_open(index, current_state, remote_endpoint)
            } else {
                Some(index)
            };
            if let Some(owned) = owned {
                self.refresh_tcp_indices_after_state(owned);
                self.schedule_tcp_timer(owned);
                self.update_tcp_receive_backpressure(owned);
            }
            if previous_state == crate::TcpState::SynSent
                && current_state == crate::TcpState::Closed
            {
                self.tcp
                    .set_terminal_error(index, TcpConnectTerminalError::Closed);
            }
            if outcome.readable
                && let Some(owned) = owned
            {
                self.push_event(StackEvent::TcpReadable {
                    socket: socket_id(owned),
                });
            }
            // A segment that ended the connection — a peer RST above all
            // — leaves a blocked reader with nothing else to wait for,
            // so the closure is the wakeup.
            //
            // An orphan has no reader to wake and a slot another
            // connection is about to take, so its retirement is the
            // sweep in `drive_tcp` and nothing else.
            if let Some(owned) = owned
                && previous_state != crate::TcpState::Closed
                && current_state == crate::TcpState::Closed
                && !self.tcp_orphans.contains(owned)
            {
                self.push_event(StackEvent::TcpClosed {
                    socket: socket_id(owned),
                });
            }
            if outcome.receive_backpressure {
                return Err(StackError::ReceiveBackpressure);
            }
            if let Some(reset) = outcome.reset {
                self.queue_tcp(
                    reset.local,
                    reset.remote,
                    TcpEgress {
                        header: reset.header,
                        options: TcpHeaderOptions::empty(),
                        payload: TcpTxPayload::Flat(&[]),
                        hop_limit: crate::DEFAULT_HOP_LIMIT,
                    },
                    packet.acknowledgement as u16,
                    now,
                )?;
            }
            return Ok(receive_backpressured);
        }
        if packet.flags.contains(crate::TcpFlags::SYN)
            && !packet.flags.contains(crate::TcpFlags::ACK)
            && let Some(listener_index) = self.tcp.find_listener(local_endpoint)
        {
            let listener = self
                .tcp
                .get(listener_index)
                .expect("TCP listener index referenced a missing socket");
            assert!(
                listener.is_listening_on(destination, packet.destination_port),
                "TCP listener index resolved a non-listening socket"
            );
            let listener_hop_limit = listener.hop_limit();
            let listener_socket = socket_id(listener_index);
            // A SYN never takes a slab slot, only a half-open entry, and
            // makes room for it by eviction rather than by refusing: a
            // spoofed SYN's peer does not exist, so the oldest entry is
            // the likeliest to be dead, and a real client retransmits.
            // Eviction is silent for the same reason: there is nobody to
            // reset.
            if self.tcp_listener_queues.at_bound(listener_socket) {
                // A backlog full of established connections nobody has
                // accepted has no half-open entry to give up: the SYN is
                // dropped and the client retransmits it.
                let Some(victim) = self.oldest_half_open(Some(listener_socket)) else {
                    return Ok(false);
                };
                self.remove_half_open(victim);
            }
            if !self.tcp.has_free_half_open_slot() {
                let victim = self
                    .oldest_half_open(None)
                    .expect("a full half-open table has an entry to evict");
                self.remove_half_open(victim);
            }
            self.tcp_listener_queues.reserve_half_open(listener_socket);
            let local = TcpEndpoint {
                address: destination,
                port: packet.destination_port,
            };
            let initial_sequence = self.tcp_initial_sequence(local, remote_endpoint, now);
            let mut child = TcpSocket::accept(
                local,
                remote_endpoint,
                packet.sequence.wrapping_add(1),
                initial_sequence,
                self.congestion.clone(),
            );
            child.set_hop_limit(listener_hop_limit);
            child.record_peer_options(packet);
            let child = self.tcp.insert_half_open(child);
            self.schedule_tcp_timer(child);
            self.tcp_half_open_ages.stamp(child);
            self.tcp_listener_children[child] = Some(listener_socket);
            return Ok(false);
        }
        if let Some(reset) = self.tcp_reset_response(source, destination, packet) {
            // A segment whose four-tuple has no socket here. For an
            // established connection that is always a defect — either
            // the socket left the endpoint index, or the frame reached
            // a stack that never owned the flow — and the RST tears
            // down a healthy connection. `sockets` separates the two:
            // a stack holding none of them was not the flow's owner.
            tracing::debug!(
                ?local_endpoint,
                ?remote_endpoint,
                flags = ?packet.flags,
                sequence = packet.sequence,
                acknowledgement = packet.acknowledgement,
                payload_len = packet.payload.len(),
                sockets = self.tcp.active_len(),
                "TCP segment for an unknown four-tuple, answering with RST"
            );
            self.queue_tcp(
                reset.local,
                reset.remote,
                TcpEgress {
                    header: reset.header,
                    options: TcpHeaderOptions::empty(),
                    payload: TcpTxPayload::Flat(&[]),
                    hop_limit: crate::DEFAULT_HOP_LIMIT,
                },
                packet.sequence as u16,
                now,
            )?;
        }
        Ok(false)
    }

    fn receive_icmpv6(
        &mut self,
        link: RxLink,
        packet: Ipv6Packet<'_>,
        now: StackInstant,
    ) -> Result<bool, StackError> {
        if !icmpv6_checksum_valid(packet.source, packet.destination, packet.payload) {
            return Err(StackError::MalformedPacket);
        }
        match Icmpv6Packet::parse(packet.payload).ok_or(StackError::MalformedPacket)? {
            Icmpv6Packet::RouterAdvertisement(advertisement) => {
                // RFC 4861 §6.1.2: a valid advertisement has a link-local
                // source and an unmodified hop limit of 255.
                if !packet.source.is_link_local() || packet.hop_limit != 255 {
                    return Ok(false);
                }
                let configuration =
                    interpret_router_advertisement(advertisement, packet.source, self.config.mac);
                self.apply_ipv6_router_configuration(configuration, now);
            }
            Icmpv6Packet::NeighborSolicitation { target, options } => {
                self.receive_neighbor_solicitation(link, packet, target, options, now)?;
            }
            Icmpv6Packet::NeighborAdvertisement {
                target,
                solicited,
                override_cache,
                options,
            } => {
                self.receive_neighbor_advertisement(
                    packet,
                    NeighborAdvertisement {
                        target,
                        solicited,
                        override_cache,
                        options,
                    },
                    now,
                );
            }
            Icmpv6Packet::DestinationUnreachable(unreachable) => {
                self.receive_icmp_destination_unreachable(
                    IcmpDestinationUnreachable::Ipv6(unreachable),
                    IpAddress::Ipv6(packet.source),
                );
            }
            Icmpv6Packet::PacketTooBig(packet_too_big) => {
                self.receive_icmpv6_packet_too_big(packet_too_big, now);
                self.record_udp_icmpv6_error(
                    packet.source,
                    2,
                    0,
                    UdpExtendedErrorKind::MessageTooBig,
                    packet_too_big.mtu,
                    packet_too_big.original,
                );
            }
            Icmpv6Packet::TimeExceeded(time_exceeded) => {
                self.record_udp_icmpv6_error(
                    packet.source,
                    3,
                    time_exceeded.code,
                    UdpExtendedErrorKind::TimeExceeded,
                    0,
                    time_exceeded.original,
                );
            }
            Icmpv6Packet::EchoReply(echo) => {
                self.record_icmp_echo_reply(
                    IcmpEchoKey {
                        destination: IpAddress::Ipv6(packet.source),
                        identifier: echo.identifier,
                        sequence: echo.sequence,
                    },
                    echo.payload,
                );
            }
            Icmpv6Packet::EchoRequest(echo) => {
                self.answer_icmpv6_echo_request(link, packet, echo, now)?;
            }
        }
        Ok(false)
    }

    /// The checks RFC 4861 section 7.1 puts on a Neighbor Solicitation
    /// and a Neighbor Advertisement alike: the hop limit is 255, so the
    /// sender is on this link, the ICMP code is 0, the target is not a
    /// multicast address and every option has a length. The ICMP length
    /// of 24 octets or more is the parser's.
    fn neighbor_message_is_valid(
        packet: Ipv6Packet<'_>,
        target: Ipv6Address,
        options: NdpOptions<'_>,
    ) -> bool {
        packet.hop_limit == 255
            && packet.payload.get(1) == Some(&0)
            && !target.is_multicast()
            && options.is_well_formed()
    }

    /// Takes in a Neighbor Solicitation (RFC 4861 sections 7.1.1 and
    /// 7.2.3) and answers it when it asks for one of this host's
    /// addresses. A message that fails validation changes nothing.
    ///
    /// The sender's link-layer address option makes an entry only for an
    /// address on this link, and only a Stale one: the solicitation shows
    /// that the sender wants to reach this host, not that this host can
    /// reach it. Without the option there is nothing to cache.
    fn receive_neighbor_solicitation(
        &mut self,
        link: RxLink,
        packet: Ipv6Packet<'_>,
        target: Ipv6Address,
        options: NdpOptions<'_>,
        now: StackInstant,
    ) -> Result<(), StackError> {
        if !Self::neighbor_message_is_valid(packet, target, options) {
            return Ok(());
        }
        let sender_mac = options.source_link_layer_address();
        if packet.source.is_unspecified() {
            // Duplicate address detection (RFC 4861 section 7.2.4): there
            // is no sender to cache or to answer, and a solicitation to
            // any destination but a solicited-node multicast address, or
            // carrying a link-layer option, is invalid anyway.
            return Ok(());
        }
        if let Some(mac) = sender_mac
            && self.is_on_link(IpAddress::Ipv6(packet.source))
            && self
                .neighbors
                .get(IpAddress::Ipv6(packet.source))
                .is_none_or(|cached| cached.mac != mac)
        {
            self.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv6(packet.source),
                mac,
                state: NeighborState::Stale,
                updated_at: now,
            });
        }
        if self
            .ipv6_addresses
            .iter()
            .any(|entry| entry.cidr().address() == target)
        {
            // RFC 4861 section 4.3: prefer the solicitation's own source
            // link-layer option over the Ethernet header, which a bridge
            // or proxy may have rewritten.
            self.queue_icmpv6_neighbor_advertisement(
                target,
                packet.source,
                target,
                sender_mac.unwrap_or(link.source),
            )?;
        }
        Ok(())
    }

    /// Takes in a Neighbor Advertisement (RFC 4861 sections 7.1.2 and
    /// 7.2.5). A message that fails validation changes nothing, and one
    /// for an address nobody asked about creates no entry: only an
    /// address this stack is asking for (a pending resolution) or one it
    /// has an entry for is updated.
    ///
    /// An advertisement received here may also be the answer to another
    /// stack's pending resolution: the kernel offers it to that stack
    /// through [`Stack::answer_resolution`], which applies the same
    /// checks and completes nothing but a pending record.
    fn receive_neighbor_advertisement(
        &mut self,
        packet: Ipv6Packet<'_>,
        advertisement: NeighborAdvertisement<'_>,
        now: StackInstant,
    ) {
        let NeighborAdvertisement {
            target,
            solicited,
            override_cache,
            options,
        } = advertisement;
        if !Self::neighbor_advertisement_is_valid(packet, &advertisement) {
            return;
        }
        let ip = IpAddress::Ipv6(target);
        // RFC 4861 section 4.4: the target link-layer option names the
        // node the advertisement speaks for, which is not the Ethernet
        // source when a router proxies for it.
        let advertised_mac = options.target_link_layer_address();
        if self.complete_resolution(target, solicited, advertised_mac, now) {
            return;
        }
        if self.pending_resolutions.contains(ip) {
            // The address is being asked for but the advertisement carries
            // no address to answer with.
            return;
        }
        let Some(cached) = self.neighbors.get(ip) else {
            return;
        };
        let updated = if override_cache || advertised_mac.is_none_or(|mac| mac == cached.mac) {
            let mac = advertised_mac.unwrap_or(cached.mac);
            if !solicited && mac == cached.mac {
                // Neither the address nor the state changes, so there is
                // nothing to record, nor to republish to the control plane.
                return;
            }
            let state = if solicited {
                NeighborState::Reachable
            } else {
                NeighborState::Stale
            };
            NeighborEntry {
                mac,
                state,
                updated_at: now,
                ..cached
            }
        } else if cached.state == NeighborState::Reachable {
            // A different address without the override flag: suspect the
            // entry, but keep its address.
            NeighborEntry {
                state: NeighborState::Stale,
                ..cached
            }
        } else {
            return;
        };
        self.learn_neighbor(updated);
    }

    /// The checks a Neighbor Advertisement must pass before it changes
    /// anything (RFC 4861 section 7.1.2): the checks every neighbor
    /// message has, and a destination that is not a multicast address
    /// when the advertisement claims to answer a solicitation.
    fn neighbor_advertisement_is_valid(
        packet: Ipv6Packet<'_>,
        advertisement: &NeighborAdvertisement<'_>,
    ) -> bool {
        Self::neighbor_message_is_valid(packet, advertisement.target, advertisement.options)
            // An advertisement sent to a multicast address answers no
            // solicitation.
            && !(packet.destination.is_multicast() && advertisement.solicited)
    }

    /// Completes this stack's pending resolution of `target` with the
    /// address a validated advertisement carries: the entry is Reachable
    /// when the advertisement answers a solicitation and Stale when it
    /// does not, replaces whatever the cache holds, and ends the
    /// resolution. Returns whether it did; nothing changes when no
    /// resolution of `target` is pending or the advertisement carries no
    /// target link-layer address.
    fn complete_resolution(
        &mut self,
        target: Ipv6Address,
        solicited: bool,
        advertised_mac: Option<EthernetAddress>,
        now: StackInstant,
    ) -> bool {
        let ip = IpAddress::Ipv6(target);
        if !self.pending_resolutions.contains(ip) {
            return false;
        }
        let Some(mac) = advertised_mac else {
            return false;
        };
        self.learn_neighbor(NeighborEntry {
            ip,
            mac,
            state: if solicited {
                NeighborState::Reachable
            } else {
                NeighborState::Stale
            },
            updated_at: now,
        });
        true
    }

    /// The ARP half of [`Self::answer_resolution`]: a reply to one of
    /// this host's addresses from the address this stack is asking for.
    fn answer_arp_resolution(&mut self, bytes: &[u8], now: StackInstant) -> bool {
        let Some(packet) = ArpPacket::parse(bytes) else {
            return false;
        };
        let sender = IpAddress::Ipv4(packet.sender_protocol);
        if packet.operation != ArpOperation::Reply
            || !self
                .ipv4_addresses
                .iter()
                .any(|address| address.address() == packet.target_protocol)
            || !self.pending_resolutions.contains(sender)
        {
            return false;
        }
        self.learn_neighbor(NeighborEntry {
            ip: sender,
            mac: packet.sender_hardware,
            state: NeighborState::Reachable,
            updated_at: now,
        });
        true
    }

    /// A Neighbor Advertisement or an ARP reply this host received on
    /// another stack, offered to this one as the answer to a resolution
    /// it is pending; it changes nothing else. Returns whether the frame
    /// completed a resolution, in which case the neighbor is cached and
    /// reported through [`StackEvent::NeighborUpdated`].
    ///
    /// The frame is checked as [`Stack::receive_rx_frame`] checks it, and
    /// an advertisement (RFC 4861 section 7.2.5) or a reply for an
    /// address this stack is not asking for is discarded, so neither a
    /// neighbor this stack holds nor one it does not is created or
    /// updated here: updates belong to the stack that received the frame.
    ///
    /// Concurrency: runs on the shard that owns this stack, under its lock.
    pub fn answer_resolution(&mut self, frame: &RxFrame, now: StackInstant) -> bool {
        if self.pending_resolutions.is_empty() {
            return false;
        }
        let Some(ethernet) = EthernetFrame::parse(frame.bytes.as_ref()) else {
            return false;
        };
        match ethernet.protocol {
            EthernetProtocol::Arp => return self.answer_arp_resolution(ethernet.payload, now),
            EthernetProtocol::Ipv6 => {}
            _ => return false,
        }
        let Some(packet) = Ipv6Packet::parse(ethernet.payload) else {
            return false;
        };
        if packet.next_header != crate::IpProtocol::Icmpv6
            || !self.accepts_ipv6_icmp_destination(packet.destination)
            || !icmpv6_checksum_valid(packet.source, packet.destination, packet.payload)
        {
            return false;
        }
        let Some(Icmpv6Packet::NeighborAdvertisement {
            target,
            solicited,
            override_cache,
            options,
        }) = Icmpv6Packet::parse(packet.payload)
        else {
            return false;
        };
        let advertisement = NeighborAdvertisement {
            target,
            solicited,
            override_cache,
            options,
        };
        Self::neighbor_advertisement_is_valid(packet, &advertisement)
            && self.complete_resolution(target, solicited, options.target_link_layer_address(), now)
    }

    /// Answers an ICMPv6 echo request addressed to a unicast address of
    /// this host with an echo reply carrying the same identifier,
    /// sequence number and data (RFC 4443 sections 4.1 and 4.2).
    ///
    /// A request to a multicast address is not answered, which RFC 4443
    /// section 4.2 allows, and neither is one sent as a link-layer
    /// multicast or from an address that is no single host. The reply
    /// goes to the link-layer address the request came from and is built
    /// in the outbound packet buffer, so it holds no reference to the
    /// receive buffer. It is never larger than the request. A request
    /// whose reply would not fit one frame is dropped rather than cut
    /// short, since the reply must carry all of the data and the stack
    /// does not fragment.
    fn answer_icmpv6_echo_request(
        &mut self,
        link: RxLink,
        packet: Ipv6Packet<'_>,
        echo: Icmpv6Echo<'_>,
        now: StackInstant,
    ) -> Result<(), StackError> {
        if packet.destination.is_multicast()
            || link.group_destination
            || !is_ipv6_unicast_sender(packet.source)
        {
            return Ok(());
        }
        let source = packet.destination;
        let destination = packet.source;
        let icmp_len = Icmpv6Packet::ECHO_HEADER_LEN
            .checked_add(echo.payload.len())
            .ok_or(StackError::PacketTooLarge)?;
        let path = PathMtuKey::new(IpAddress::Ipv6(source), IpAddress::Ipv6(destination));
        if !self.reply_fits_one_frame(
            path,
            EthernetFrame::HEADER_LEN + Ipv6Packet::HEADER_LEN,
            icmp_len,
            now,
        ) {
            tracing::debug!(
                icmp_len,
                "dropping an echo request whose reply would not fit a frame"
            );
            return Ok(());
        }
        if !self.icmp_echo_rate.try_acquire(now) {
            return Ok(());
        }
        self.queue_icmpv6(link.source, source, destination, icmp_len, |output| {
            Icmpv6Packet::encode_echo_reply(
                output,
                source,
                destination,
                echo.identifier,
                echo.sequence,
                echo.payload,
            )
        })
    }

    /// The ICMPv4 counterpart of [`Self::answer_icmpv6_echo_request`]
    /// (RFC 1122 section 3.2.2.6). Only a request to a unicast address of
    /// this host gets here; one to a broadcast or multicast address is
    /// dropped before.
    fn answer_icmpv4_echo_request(
        &mut self,
        link: RxLink,
        packet: Ipv4Packet<'_>,
        echo: Icmpv4Echo<'_>,
        now: StackInstant,
    ) -> Result<(), StackError> {
        if link.group_destination || !self.is_ipv4_unicast_sender(packet.source) {
            return Ok(());
        }
        let source = packet.destination;
        let destination = packet.source;
        let icmp_len = Icmpv4Packet::HEADER_LEN
            .checked_add(echo.payload.len())
            .ok_or(StackError::PacketTooLarge)?;
        let path = PathMtuKey::new(IpAddress::Ipv4(source), IpAddress::Ipv4(destination));
        if !self.reply_fits_one_frame(
            path,
            EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN,
            icmp_len,
            now,
        ) {
            tracing::debug!(
                icmp_len,
                "dropping an echo request whose reply would not fit a frame"
            );
            return Ok(());
        }
        if !self.icmp_echo_rate.try_acquire(now) {
            return Ok(());
        }
        self.queue_icmpv4(link.source, source, destination, icmp_len, |output| {
            Icmpv4Packet::encode_echo_reply(output, echo.identifier, echo.sequence, echo.payload)
        })
    }

    fn receive_icmpv4(
        &mut self,
        link: RxLink,
        packet: Ipv4Packet<'_>,
        now: StackInstant,
    ) -> Result<bool, StackError> {
        match Icmpv4Packet::parse(packet.payload).ok_or(StackError::MalformedPacket)? {
            Icmpv4Packet::DestinationUnreachable(unreachable) => {
                if let Icmpv4DestinationUnreachableCode::FragmentationNeeded { next_hop_mtu } =
                    unreachable.code
                {
                    let resolved_mtu = self.receive_icmpv4_fragmentation_needed(
                        unreachable.original,
                        next_hop_mtu,
                        now,
                    );
                    let info = if next_hop_mtu != 0 {
                        u32::from(next_hop_mtu)
                    } else {
                        u32::try_from(resolved_mtu.unwrap_or(0)).unwrap_or(u32::MAX)
                    };
                    self.record_udp_icmpv4_error(
                        packet.source,
                        3,
                        unreachable.code.raw(),
                        UdpExtendedErrorKind::MessageTooBig,
                        info,
                        unreachable.original,
                    );
                    return Ok(false);
                }
                self.receive_icmp_destination_unreachable(
                    IcmpDestinationUnreachable::Ipv4(unreachable),
                    IpAddress::Ipv4(packet.source),
                );
            }
            Icmpv4Packet::TimeExceeded(time_exceeded) => {
                self.record_udp_icmpv4_error(
                    packet.source,
                    11,
                    time_exceeded.code,
                    UdpExtendedErrorKind::TimeExceeded,
                    0,
                    time_exceeded.original,
                );
            }
            Icmpv4Packet::EchoReply(echo) => {
                self.record_icmp_echo_reply(
                    IcmpEchoKey {
                        destination: IpAddress::Ipv4(packet.source),
                        identifier: echo.identifier,
                        sequence: echo.sequence,
                    },
                    echo.payload,
                );
            }
            Icmpv4Packet::EchoRequest(echo) => {
                self.answer_icmpv4_echo_request(link, packet, echo, now)?;
            }
        }
        Ok(false)
    }

    fn receive_icmp_destination_unreachable(
        &mut self,
        unreachable: IcmpDestinationUnreachable<'_>,
        offender: IpAddress,
    ) {
        let Some(error) = unreachable.transport_error() else {
            return;
        };
        match error.protocol {
            crate::IpProtocol::Udp => self.record_udp_remote_unreachable(
                error,
                offender,
                unreachable.type_code_and_original(),
            ),
            crate::IpProtocol::Tcp => self.record_tcp_remote_unreachable(error),
            crate::IpProtocol::Icmp | crate::IpProtocol::Icmpv6 => {}
        }
    }

    fn receive_icmpv4_fragmentation_needed(
        &mut self,
        original: &[u8],
        next_hop_mtu: u16,
        now: StackInstant,
    ) -> Option<usize> {
        let quoted = Ipv4Packet::parse_quoted(original)?;
        let key = PathMtuKey::new(
            IpAddress::Ipv4(quoted.source),
            IpAddress::Ipv4(quoted.destination),
        );
        let flow = self.quoted_flow(quoted.protocol, key, quoted.payload)?;
        let interface_ip_mtu = self.interface_ip_mtu();
        let decreased = if next_hop_mtu == 0 {
            self.path_mtu
                .update_next_lower(key, quoted.total_len, interface_ip_mtu, now)
        } else {
            self.path_mtu
                .update_if_less(key, usize::from(next_hop_mtu), interface_ip_mtu, now)
        };
        if decreased {
            self.mark_tcp_path_mtu_reduced(key, flow, now);
        }
        self.path_mtu.get(key, now)
    }

    fn receive_icmpv6_packet_too_big(
        &mut self,
        packet_too_big: crate::packet::Icmpv6PacketTooBig<'_>,
        now: StackInstant,
    ) {
        let Some(quoted) = Ipv6Packet::parse_quoted(packet_too_big.original) else {
            return;
        };
        let Ok(mtu) = usize::try_from(packet_too_big.mtu) else {
            return;
        };
        let key = PathMtuKey::new(
            IpAddress::Ipv6(quoted.source),
            IpAddress::Ipv6(quoted.destination),
        );
        let Some(flow) = self.quoted_flow(quoted.next_header, key, quoted.payload) else {
            return;
        };
        let interface_ip_mtu = self.interface_ip_mtu();
        if self
            .path_mtu
            .update_if_less(key, mtu, interface_ip_mtu, now)
        {
            self.mark_tcp_path_mtu_reduced(key, flow, now);
        }
    }

    /// The live flow the packet an ICMP error quotes belongs to, so the
    /// error can be a reply to something this stack sent; `None` when
    /// there is none (RFC 5927 section 4.1).
    ///
    /// A TCP segment must belong to a connection that has the quoted
    /// sequence number in flight, a UDP datagram to a bound socket, and
    /// an echo request to one this stack sent and has not seen answered.
    /// A quote too short to carry what is checked matches nothing.
    fn quoted_flow(
        &self,
        protocol: crate::IpProtocol,
        key: PathMtuKey,
        transport: &[u8],
    ) -> Option<QuotedFlow> {
        match protocol {
            crate::IpProtocol::Tcp => {
                let packet = crate::TcpPacket::parse_quoted(transport)?;
                let local = TcpEndpoint {
                    address: key.source,
                    port: packet.source_port,
                };
                let remote = TcpEndpoint {
                    address: key.destination,
                    port: packet.destination_port,
                };
                let index = self.tcp.find_endpoint(local, remote)?;
                self.tcp
                    .get(index)
                    .unwrap_or_else(|| panic!("TCP endpoint index referenced a missing socket"))
                    .sequence_in_flight(packet.sequence)
                    .then_some(QuotedFlow {
                        tcp_segment: Some((index, packet.sequence)),
                    })
            }
            crate::IpProtocol::Udp => {
                let ports = UdpPacket::parse_ports(transport)?;
                // The quoted packet travelled from this stack to its
                // peer, so the socket that owns it receives the reverse.
                self.udp
                    .socket_for_packet(key.destination, ports.destination, key.source, ports.source)
                    .map(|_| QuotedFlow { tcp_segment: None })
            }
            crate::IpProtocol::Icmp => {
                let echo = Icmpv4Packet::parse_quoted_echo_request(transport)?;
                self.icmp_echo_request_outstanding(key, echo.identifier, echo.sequence)
                    .then_some(QuotedFlow { tcp_segment: None })
            }
            crate::IpProtocol::Icmpv6 => {
                let echo = Icmpv6Packet::parse_quoted_echo_request(transport)?;
                self.icmp_echo_request_outstanding(key, echo.identifier, echo.sequence)
                    .then_some(QuotedFlow { tcp_segment: None })
            }
        }
    }

    fn mark_tcp_path_mtu_reduced(&mut self, key: PathMtuKey, flow: QuotedFlow, now: StackInstant) {
        let tcp_segment_mtu = self.tcp_segment_mtu_for_path(key, now);
        if let Some((quoted_index, sequence)) = flow.tcp_segment {
            self.tcp
                .get_mut(quoted_index)
                .unwrap_or_else(|| panic!("TCP PMTU endpoint index referenced a missing socket"))
                .mark_path_mtu_reduced(sequence, tcp_segment_mtu);
            self.schedule_tcp_timer(quoted_index);
        }
        let quoted_index = flow.tcp_segment.map(|(index, _)| index);
        for slot in 0..self.tcp.active_len() {
            let index = self.tcp.active_index(slot);
            if Some(index) == quoted_index {
                continue;
            }
            let matches_path = self.tcp.get(index).is_some_and(|socket| {
                socket
                    .local_endpoint()
                    .zip(socket.remote_endpoint())
                    .is_some_and(|(local, remote)| {
                        PathMtuKey::new(local.address, remote.address) == key
                    })
            });
            if matches_path {
                self.tcp
                    .get_mut(index)
                    .unwrap_or_else(|| {
                        panic!("TCP active socket index referenced a missing socket")
                    })
                    .resegment_for_path_mtu(tcp_segment_mtu);
                self.schedule_tcp_timer(index);
            }
        }
    }

    fn record_udp_remote_unreachable(
        &mut self,
        error: IcmpTransportError,
        offender: IpAddress,
        (icmp_type, icmp_code, quoted_udp_payload): (u8, u8, &[u8]),
    ) {
        let local = UdpEndpoint {
            address: error.endpoint.local,
            port: error.endpoint.local_port,
        };
        let remote = UdpEndpoint {
            address: error.endpoint.remote,
            port: error.endpoint.remote_port,
        };
        if let Some(socket) =
            self.udp
                .socket_for_packet(remote.address, remote.port, local.address, local.port)
        {
            let is_v6 = matches!(offender, IpAddress::Ipv6(_));
            let recverr_enabled = self
                .udp
                .get(udp_socket_index(socket))
                .is_some_and(|s| if is_v6 { s.recverr_v6 } else { s.recverr_v4 });
            if recverr_enabled {
                let origin = if is_v6 {
                    UdpErrorOrigin::Icmp6
                } else {
                    UdpErrorOrigin::Icmp
                };
                let bounded_len = quoted_udp_payload.len().min(MAX_UDP_ERROR_PAYLOAD_BYTES);
                let extended = UdpExtendedError {
                    origin,
                    kind: error.kind.into_extended(),
                    icmp_type,
                    icmp_code,
                    info: 0,
                    offender,
                    offender_ifindex: ifindex_for_address(offender),
                    original_destination: remote.address,
                    original_destination_port: remote.port,
                    payload: UdpPayload::copy_from_slice(&quoted_udp_payload[..bounded_len]),
                };
                self.udp
                    .get_mut(udp_socket_index(socket))
                    .expect("UDP socket id resolved from index should exist")
                    .push_extended_error(extended);
                return;
            }
        }
        if let Some(socket) = self.udp.socket_for_connected_endpoint(local, remote) {
            self.udp.set_pending_error(socket, error.kind.into_udp());
        }
    }

    fn record_udp_icmpv4_error(
        &mut self,
        offender: Ipv4Address,
        icmp_type: u8,
        icmp_code: u8,
        kind: UdpExtendedErrorKind,
        info: u32,
        original: &[u8],
    ) {
        let Some(quoted) = Ipv4Packet::parse_quoted(original) else {
            return;
        };
        if quoted.protocol != crate::IpProtocol::Udp {
            return;
        }
        let Some(ports) = UdpPacket::parse_ports(quoted.payload) else {
            return;
        };
        let local = IpAddress::Ipv4(quoted.source);
        let remote = IpAddress::Ipv4(quoted.destination);
        let Some(socket) =
            self.udp
                .socket_for_packet(remote, ports.destination, local, ports.source)
        else {
            return;
        };
        let index = udp_socket_index(socket);
        let Some(state) = self.udp.get_mut(index) else {
            return;
        };
        if !state.recverr_v4 {
            return;
        }
        let quoted_udp_payload = quoted.payload.get(UdpPacket::HEADER_LEN..).unwrap_or(&[]);
        let bounded_len = quoted_udp_payload.len().min(MAX_UDP_ERROR_PAYLOAD_BYTES);
        let offender_ip = IpAddress::Ipv4(offender);
        state.push_extended_error(UdpExtendedError {
            origin: UdpErrorOrigin::Icmp,
            kind,
            icmp_type,
            icmp_code,
            info,
            offender: offender_ip,
            offender_ifindex: ifindex_for_address(offender_ip),
            original_destination: remote,
            original_destination_port: ports.destination,
            payload: UdpPayload::copy_from_slice(&quoted_udp_payload[..bounded_len]),
        });
    }

    fn record_udp_icmpv6_error(
        &mut self,
        offender: Ipv6Address,
        icmp_type: u8,
        icmp_code: u8,
        kind: UdpExtendedErrorKind,
        info: u32,
        original: &[u8],
    ) {
        let Some(quoted) = Ipv6Packet::parse_quoted(original) else {
            return;
        };
        if quoted.next_header != crate::IpProtocol::Udp {
            return;
        }
        let Some(ports) = UdpPacket::parse_ports(quoted.payload) else {
            return;
        };
        let local = IpAddress::Ipv6(quoted.source);
        let remote = IpAddress::Ipv6(quoted.destination);
        let Some(socket) =
            self.udp
                .socket_for_packet(remote, ports.destination, local, ports.source)
        else {
            return;
        };
        let index = udp_socket_index(socket);
        let Some(state) = self.udp.get_mut(index) else {
            return;
        };
        if !state.recverr_v6 {
            return;
        }
        let quoted_udp_payload = quoted.payload.get(UdpPacket::HEADER_LEN..).unwrap_or(&[]);
        let bounded_len = quoted_udp_payload.len().min(MAX_UDP_ERROR_PAYLOAD_BYTES);
        let offender_ip = IpAddress::Ipv6(offender);
        state.push_extended_error(UdpExtendedError {
            origin: UdpErrorOrigin::Icmp6,
            kind,
            icmp_type,
            icmp_code,
            info,
            offender: offender_ip,
            offender_ifindex: ifindex_for_address(offender_ip),
            original_destination: remote,
            original_destination_port: ports.destination,
            payload: UdpPayload::copy_from_slice(&quoted_udp_payload[..bounded_len]),
        });
    }

    fn record_tcp_remote_unreachable(&mut self, error: IcmpTransportError) {
        let local = TcpEndpoint {
            address: error.endpoint.local,
            port: error.endpoint.local_port,
        };
        let remote = TcpEndpoint {
            address: error.endpoint.remote,
            port: error.endpoint.remote_port,
        };
        let Some(index) = self.tcp.find_endpoint(local, remote) else {
            return;
        };
        if self
            .tcp
            .get(index)
            .unwrap_or_else(|| panic!("TCP endpoint index referenced a missing socket"))
            .state()
            != crate::TcpState::SynSent
        {
            return;
        }
        // RFC 5927 section 4.1: only the SYN this connection has in
        // flight can have drawn the error.
        let Some(sequence) = error.sequence else {
            return;
        };
        if !self
            .tcp
            .get(index)
            .unwrap_or_else(|| panic!("TCP endpoint index referenced a missing socket"))
            .sequence_in_flight(sequence)
        {
            return;
        }
        self.tcp.set_terminal_error(index, error.kind.into_tcp());
        self.tcp
            .get_mut(index)
            .unwrap_or_else(|| panic!("TCP endpoint index referenced a missing socket"))
            .abort();
        self.refresh_tcp_indices_after_state(index);
        self.clear_tcp_timer(index);
        self.push_event(StackEvent::TcpClosed {
            socket: socket_id(index),
        });
    }

    fn receive_udp(
        &mut self,
        source: IpAddress,
        destination: IpAddress,
        bytes: Bytes,
        offload: RxFrameOffload,
    ) -> Result<bool, StackError> {
        if !self.device_owns_transport_checksum(
            source,
            destination,
            crate::IpProtocol::Udp,
            bytes.as_ref(),
            offload,
        ) && !udp_checksum_valid(source, destination, bytes.as_ref())
        {
            return Err(StackError::MalformedPacket);
        }
        let packet = UdpPacket::parse(bytes.as_ref()).ok_or(StackError::MalformedPacket)?;
        let Some(socket) = self.udp.socket_for_packet(
            source,
            packet.source_port,
            destination,
            packet.destination_port,
        ) else {
            return Ok(false);
        };
        let local_address = self.udp_local_address_for(destination);
        let ifindex = ifindex_for_address(destination);
        let datagram = UdpReceive {
            source,
            destination,
            local_address,
            ifindex,
            source_port: packet.source_port,
            destination_port: packet.destination_port,
            bytes: UdpPayload::from_bytes(
                bytes.slice(bytes_subrange(bytes.as_ref(), packet.payload)),
            ),
        };
        self.queue_udp_receive(socket, datagram);
        Ok(true)
    }

    fn queue_udp_receive(&mut self, socket: UdpSocketId, datagram: UdpReceive) {
        let index = udp_socket_index(socket);
        if self.udp_rx.is_full() && !self.evict_udp_receive_for(socket) {
            return;
        }
        self.udp_rx
            .push_back(UdpQueuedReceive { socket, datagram })
            .unwrap_or_else(|_| panic!("UDP receive queue reported full after fair eviction"));
        self.udp_rx_counts[index] = self.udp_rx_counts[index]
            .checked_add(1)
            .expect("UDP receive socket count overflowed");
    }

    fn evict_udp_receive_for(&mut self, socket: UdpSocketId) -> bool {
        let index = udp_socket_index(socket);
        let active = self.udp.active_len.max(1);
        let fair_share = MAX_UDP_RX.div_ceil(active).max(1);
        let victim = if usize::from(self.udp_rx_counts[index]) > fair_share {
            Some(socket)
        } else {
            self.udp.active[..self.udp.active_len]
                .iter()
                .copied()
                .filter(|candidate| usize::from(self.udp_rx_counts[*candidate]) > fair_share)
                .max_by_key(|candidate| self.udp_rx_counts[*candidate])
                .map(udp_socket_id)
        };
        let Some(victim) = victim else {
            return false;
        };
        let victim_index = udp_socket_index(victim);
        let len = self.udp_rx.len();
        for _ in 0..len {
            let queued = self
                .udp_rx
                .pop_front()
                .expect("UDP receive queue length changed during fair eviction");
            if queued.socket == victim {
                self.udp_rx_counts[victim_index] = self.udp_rx_counts[victim_index]
                    .checked_sub(1)
                    .expect("UDP receive queue socket count underflowed during fair eviction");
                return true;
            }
            self.udp_rx
                .push_back(queued)
                .unwrap_or_else(|_| panic!("UDP receive queue lost capacity during fair eviction"));
        }
        panic!("UDP receive socket count had no matching datagram during fair eviction");
    }

    fn udp_local_address_for(&self, destination: IpAddress) -> IpAddress {
        match destination {
            IpAddress::Ipv4(dst) => {
                if dst.is_loopback() {
                    return destination;
                }
                let is_broadcast = dst == Ipv4Address::BROADCAST
                    || self
                        .ipv4_addresses
                        .iter()
                        .copied()
                        .any(|local| ipv4_directed_broadcast(local) == Some(dst));
                if !dst.is_multicast() && !is_broadcast && self.owns_ip_address(destination) {
                    return destination;
                }
                self.primary_ipv4_address()
                    .map(|cidr| IpAddress::Ipv4(cidr.address()))
                    .unwrap_or(destination)
            }
            IpAddress::Ipv6(_) => destination,
        }
    }

    fn insert_tcp(&mut self, socket: TcpSocket<C>) -> SocketId {
        let id = self.tcp.insert(socket);
        self.events.forget_tcp(socket_index(id));
        self.schedule_tcp_timer(socket_index(id));
        id
    }

    /// Refuses an open the slab cannot hold. The slab's own panic stays
    /// for a corrupt free list: a full slab is reachable by a guest, so
    /// it is an error here, the way the inbound SYN path asks first.
    fn ensure_tcp_slot_free(&self) -> Result<(), StackError> {
        if self.tcp.has_free_slot() {
            Ok(())
        } else {
            Err(StackError::TcpSocketsExhausted)
        }
    }

    fn ensure_tcp_connect_unique(
        &self,
        local: TcpEndpoint,
        remote: TcpEndpoint,
    ) -> Result<(), StackError> {
        for active_slot in 0..self.tcp.active_len() {
            let index = self.tcp.active_index(active_slot);
            let Some(socket) = self.tcp.get(index) else {
                panic!("TCP active socket index referenced a missing socket");
            };
            if socket.state() == crate::TcpState::Closed {
                continue;
            }
            let Some(existing_local) = socket.local_endpoint() else {
                continue;
            };
            match socket.remote_endpoint() {
                Some(existing_remote) if existing_local == local && existing_remote == remote => {
                    return Err(StackError::AddressInUse);
                }
                None if tcp_listener_addresses_overlap(existing_local, local) => {
                    return Err(StackError::AddressInUse);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn ensure_tcp_listen_unique(&self, local: TcpEndpoint) -> Result<(), StackError> {
        for active_slot in 0..self.tcp.active_len() {
            let index = self.tcp.active_index(active_slot);
            let Some(socket) = self.tcp.get(index) else {
                panic!("TCP active socket index referenced a missing socket");
            };
            if socket.state() == crate::TcpState::Closed {
                continue;
            }
            let Some(existing_local) = socket.local_endpoint() else {
                continue;
            };
            if !tcp_listener_addresses_overlap(existing_local, local) {
                continue;
            }
            match socket.remote_endpoint() {
                None => return Err(StackError::AddressInUse),
                Some(_) if existing_local.port == local.port => {
                    return Err(StackError::AddressInUse);
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    fn refresh_tcp_indices_after_state(&mut self, index: usize) {
        let state = self
            .tcp
            .get(index)
            .expect("TCP socket disappeared while refreshing indices")
            .state();
        if state == crate::TcpState::Closed {
            self.retire_closed_tcp_socket(index);
        }
    }

    /// Takes a socket that has reached `Closed` out of every index the
    /// stack keeps about a *live* connection, while leaving the socket
    /// itself in the slab for the owner to read out and drop.
    ///
    /// De-indexing is what makes this irreversible: once the endpoint
    /// key is gone no segment can reach the socket again, so whatever
    /// its receive queue still holds is all it will ever hold. The
    /// receive-backpressure flag has to be surrendered in the same
    /// step. It is a promise that the *stack* will take frames again
    /// once this socket is drained, and a de-indexed socket can no
    /// longer make that promise good: the flag would stay raised until
    /// the owner closed the handle, and until then the shard reports
    /// itself unable to receive (#143).
    ///
    /// Both paths that close a socket — the state refresh after a
    /// segment and the timer drive — go through here so the two cannot
    /// drift apart again.
    fn retire_closed_tcp_socket(&mut self, index: usize) {
        self.tcp.remove_indices(index);
        self.clear_tcp_receive_backpressure(index);
        self.release_tcp_listener_child(index);
        self.remove_tcp_accepts_for(socket_id(index));
    }

    /// Reclaims every orphan the state machine has finished with, and
    /// resets the ones whose peer kept sending after the close.
    ///
    /// Membership, not a transition, is what the sweep tests. An orphan
    /// reaches [`TcpState::Closed`] two ways — a timer this drive
    /// expired, the `TIME-WAIT` 2MSL above all, and a segment the
    /// receive path handled between drives — and only the first is a
    /// transition a drive can observe.
    ///
    /// Data that arrives after the close has no reader and never will,
    /// which RFC 9293 3.6.1 answers with a reset. Without it an orphan
    /// in `FIN-WAIT-2` would sit on its slot and its advertised window
    /// against a peer that had no reason to send a FIN.
    fn sweep_tcp_orphans(&mut self, now: StackInstant) {
        let mut position = 0;
        while position < self.tcp_orphans.len() {
            let index = self.tcp_orphans.at(position);
            let socket = self
                .tcp
                .get(index)
                .unwrap_or_else(|| panic!("orphaned TCP socket {index} left the slab behind it"));
            if socket.state() == crate::TcpState::Closed {
                self.reclaim_tcp_orphan(index);
                continue;
            }
            if socket.receive_buffered_bytes() != 0 {
                // The sweep runs after a drive the outbound queue cut
                // short too. The orphan keeps its slot until a drive
                // with room, rather than going away with its reset
                // dropped.
                if !self.outbound.has_free_slot() {
                    position += 1;
                    continue;
                }
                self.reset_tcp_socket(socket_id(index), now);
                self.tcp
                    .get_mut(index)
                    .unwrap_or_else(|| {
                        panic!("orphaned TCP socket {index} left the slab behind it")
                    })
                    .abort();
                self.reclaim_tcp_orphan(index);
                continue;
            }
            position += 1;
        }
    }

    /// Frees an orphan's slot, its endpoint keys, its local port and
    /// its timers.
    ///
    /// The tail of [`Stack::remove_tcp_socket`], minus the parts only a
    /// listener has: an orphan is always a connection, so it has no
    /// backlog to reset and no listener queue of its own — only the
    /// backlog slot it may still hold in the listener it arrived on.
    fn reclaim_tcp_orphan(&mut self, index: usize) {
        self.tcp_orphans.release(index);
        let listener = self.tcp_listener_children[index].take();
        let removed = self.tcp.remove(index);
        assert!(
            removed.is_some(),
            "orphaned TCP socket {index} left the slab behind it"
        );
        self.clear_tcp_timer(index);
        self.clear_tcp_receive_backpressure(index);
        if let Some(listener) = listener {
            self.tcp_listener_queues.release(listener);
        }
        self.remove_tcp_accepts_for(socket_id(index));
    }

    /// Acts on the state a half-open entry's socket reached after a
    /// segment: a reset ends it, the handshake-completing ACK promotes it
    /// (whether the socket lands in `Established`, or straight in
    /// `CloseWait` when the completing ACK also carried a `FIN`), and
    /// anything else leaves it where it is. Returns the slab index of a
    /// promoted connection, the only outcome that leaves it with an owner.
    fn settle_half_open(
        &mut self,
        index: usize,
        state: crate::TcpState,
        remote: TcpEndpoint,
    ) -> Option<usize> {
        match state {
            crate::TcpState::Closed => {
                self.remove_half_open(index);
                None
            }
            crate::TcpState::Established | crate::TcpState::CloseWait => {
                Some(self.promote_half_open(index, remote))
            }
            _ => {
                self.schedule_tcp_timer(index);
                None
            }
        }
    }

    /// Moves a half-open entry whose handshake completed into the slab and
    /// onto its listener's accept queue, and returns its slab index.
    ///
    /// The connection gets its [`SocketId`] here, so nothing outside the
    /// stack ever names it before it is established; the listener's backlog
    /// reservation carries over unchanged. The caller has checked that the
    /// slab has a free slot.
    fn promote_half_open(&mut self, index: usize, remote: TcpEndpoint) -> usize {
        let listener = self.tcp_listener_children[index]
            .take()
            .expect("a half-open TCP entry resolves a listener");
        let socket = self
            .tcp
            .remove(index)
            .expect("a half-open TCP entry is in the table");
        self.clear_tcp_timer(index);
        self.tcp_listener_queues.promote_half_open(listener);
        let socket = self.insert_tcp(socket);
        self.tcp_listener_children[socket_index(socket)] = Some(listener);
        self.tcp_accept
            .push_back(TcpQueuedAccept {
                listener,
                accepted: TcpAccept { socket, remote },
            })
            .unwrap_or_else(|_| panic!("TCP accept queue is full"));
        socket_index(socket)
    }

    /// Drops a half-open entry that ended without being handed out: reset
    /// by its peer, out of retransmissions, or evicted. Silent, and frees
    /// its place in the listener's backlog.
    fn remove_half_open(&mut self, index: usize) {
        let listener = self.tcp_listener_children[index]
            .take()
            .expect("a half-open TCP entry resolves a listener");
        self.tcp
            .remove(index)
            .expect("a half-open TCP entry is in the table");
        self.clear_tcp_timer(index);
        self.tcp_listener_queues.release_half_open(listener);
    }

    /// The half-open entry to give up for a new SYN: the oldest of
    /// `listener` when one is named, otherwise the oldest of whichever
    /// listener holds the most entries.
    fn oldest_half_open(&self, listener: Option<SocketId>) -> Option<usize> {
        (MAX_TCP_SOCKETS..MAX_TCP_SOCKET_INDICES)
            .filter(|index| self.tcp.get(*index).is_some())
            .filter_map(|index| {
                let owner = self.tcp_listener_children[index]
                    .expect("a half-open TCP entry resolves a listener");
                if listener.is_some_and(|wanted| wanted != owner) {
                    return None;
                }
                let held = match listener {
                    Some(_) => 0,
                    None => self.tcp_listener_queues.half_open(owner),
                };
                Some((
                    index,
                    (
                        held,
                        core::cmp::Reverse(self.tcp_half_open_ages.arrival(index)),
                    ),
                ))
            })
            .max_by_key(|(_, rank)| *rank)
            .map(|(index, _)| index)
    }

    /// Reclaims the half-open entries whose socket reached
    /// [`TcpState::Closed`] without a segment, which is a handshake that
    /// ran out of SYN-ACK retransmissions.
    fn sweep_tcp_half_open(&mut self) {
        if !self.tcp.has_half_open() {
            return;
        }
        for index in MAX_TCP_SOCKETS..MAX_TCP_SOCKET_INDICES {
            if self
                .tcp
                .get(index)
                .is_some_and(|socket| socket.state() == crate::TcpState::Closed)
            {
                self.remove_half_open(index);
            }
        }
    }

    fn release_tcp_listener_child(&mut self, index: usize) {
        if let Some(listener) = self.tcp_listener_children[index].take() {
            self.tcp_listener_queues.release(listener);
        }
    }

    fn tcp_reset_response(
        &self,
        source: IpAddress,
        destination: IpAddress,
        packet: TcpPacket<'_>,
    ) -> Option<TcpResetResponse> {
        if packet.flags.contains(TcpFlags::RST) || !self.owns_ip_address(destination) {
            return None;
        }
        let sequence_len = tcp_segment_sequence_len(packet);
        let (flags, sequence, acknowledgement) = if packet.flags.contains(TcpFlags::ACK) {
            (TcpFlags::RST, packet.acknowledgement, 0)
        } else {
            (
                TcpFlags::RST.union(TcpFlags::ACK),
                0,
                packet.sequence.wrapping_add(sequence_len),
            )
        };
        Some(TcpResetResponse {
            local: TcpEndpoint {
                address: destination,
                port: packet.destination_port,
            },
            remote: TcpEndpoint {
                address: source,
                port: packet.source_port,
            },
            header: TcpHeader {
                source_port: packet.destination_port,
                destination_port: packet.source_port,
                sequence,
                acknowledgement,
                flags,
                window_size: 0,
            },
        })
    }

    /// Whether an IPv4 datagram of `protocol` sent to `destination` is for
    /// this host: UDP also takes broadcast and the multicast groups
    /// joined, everything else only an owned address.
    fn accepts_ipv4_destination(
        &self,
        protocol: crate::IpProtocol,
        destination: Ipv4Address,
    ) -> bool {
        match protocol {
            crate::IpProtocol::Udp => self.accepts_ipv4_udp_destination(destination),
            _ => self.owns_ip_address(IpAddress::Ipv4(destination)),
        }
    }

    fn accepts_ipv4_udp_destination(&self, destination: Ipv4Address) -> bool {
        self.owns_ip_address(IpAddress::Ipv4(destination))
            || destination == Ipv4Address::BROADCAST
            || self.has_ipv4_multicast_membership(destination)
            || self
                .ipv4_addresses
                .iter()
                .copied()
                .any(|local| ipv4_directed_broadcast(local) == Some(destination))
    }

    fn has_ipv4_multicast_membership(&self, group: Ipv4Address) -> bool {
        group.is_multicast()
            && self
                .ipv4_multicast_memberships
                .iter()
                .any(|membership| membership.group == group)
    }

    fn accepts_ipv6_icmp_destination(&self, destination: Ipv6Address) -> bool {
        self.owns_ip_address(IpAddress::Ipv6(destination)) || destination.is_multicast()
    }

    pub fn owns_ip_address(&self, address: IpAddress) -> bool {
        match address {
            IpAddress::Ipv4(address) => {
                address.is_loopback()
                    || self
                        .ipv4_addresses
                        .iter()
                        .any(|local| local.address() == address)
            }
            IpAddress::Ipv6(address) => {
                address.is_loopback()
                    || self
                        .ipv6_addresses
                        .iter()
                        .any(|local| local.cidr().address() == address)
            }
        }
    }

    fn schedule_tcp_timer(&mut self, index: usize) {
        let deadline = self.tcp.get(index).and_then(TcpSocket::next_deadline_nanos);
        self.schedule_tcp_timer_deadline(index, deadline);
    }

    fn schedule_tcp_timer_deadline(&mut self, index: usize, deadline: Option<u64>) {
        if self.tcp_timer_deadlines[index] == deadline {
            return;
        }
        self.tcp_timer_generations[index] = self.tcp_timer_generations[index].wrapping_add(1);
        self.tcp_timer_deadlines[index] = deadline;
        if let Some(deadline_nanos) = deadline {
            let entry = TcpTimerEntry {
                deadline_nanos,
                generation: self.tcp_timer_generations[index],
                socket_index: index,
            };
            if self.tcp_timers.push(entry).is_err() {
                self.rebuild_tcp_timer_heap();
            }
        }
    }

    fn clear_tcp_timer(&mut self, index: usize) {
        self.tcp_timer_generations[index] = self.tcp_timer_generations[index].wrapping_add(1);
        self.tcp_timer_deadlines[index] = None;
    }

    fn update_tcp_receive_backpressure(&mut self, index: usize) {
        let backpressured = self
            .tcp
            .get(index)
            .is_some_and(TcpSocket::receive_backpressured);
        match (self.tcp_receive_backpressured[index], backpressured) {
            (false, true) => {
                self.tcp_receive_backpressured[index] = true;
                self.tcp_receive_backpressured_count += 1;
            }
            (true, false) => {
                self.tcp_receive_backpressured[index] = false;
                assert!(
                    self.tcp_receive_backpressured_count != 0,
                    "TCP receive backpressure count is corrupt"
                );
                self.tcp_receive_backpressured_count -= 1;
            }
            _ => {}
        }
    }

    fn clear_tcp_receive_backpressure(&mut self, index: usize) {
        if self.tcp_receive_backpressured[index] {
            self.tcp_receive_backpressured[index] = false;
            assert!(
                self.tcp_receive_backpressured_count != 0,
                "TCP receive backpressure count is corrupt"
            );
            self.tcp_receive_backpressured_count -= 1;
        }
    }

    fn tcp_timer_entry_current(&self, entry: TcpTimerEntry) -> bool {
        self.tcp_timer_generations[entry.socket_index] == entry.generation
            && self.tcp_timer_deadlines[entry.socket_index] == Some(entry.deadline_nanos)
            && self
                .tcp
                .get(entry.socket_index)
                .is_some_and(|socket| socket.next_deadline_nanos() == Some(entry.deadline_nanos))
    }

    fn rebuild_tcp_timer_heap(&mut self) {
        self.tcp_timers.clear();
        for active_slot in 0..self.tcp.active_len() {
            let index = self.tcp.active_index(active_slot);
            let Some(deadline_nanos) = self.tcp_timer_deadlines[index] else {
                continue;
            };
            self.tcp_timers
                .push(TcpTimerEntry {
                    deadline_nanos,
                    generation: self.tcp_timer_generations[index],
                    socket_index: index,
                })
                .unwrap_or_else(|_| panic!("TCP timer heap is full during rebuild"));
        }
    }

    /// The socket a caller-held id names. A half-open entry is never
    /// nameable: its index is outside the slab's, so an id that reaches it
    /// is unknown like any other id that names nothing.
    fn tcp_socket(&self, id: SocketId) -> Result<&TcpSocket<C>, StackError> {
        let index = socket_index(id);
        if is_tcp_half_open_index(index) {
            return Err(StackError::UnknownSocket);
        }
        self.tcp.get(index).ok_or(StackError::UnknownSocket)
    }

    fn tcp_socket_mut(&mut self, id: SocketId) -> Result<&mut TcpSocket<C>, StackError> {
        let index = socket_index(id);
        if is_tcp_half_open_index(index) {
            return Err(StackError::UnknownSocket);
        }
        self.tcp.get_mut(index).ok_or(StackError::UnknownSocket)
    }

    fn udp_socket(&self, id: UdpSocketId) -> Result<&UdpSocketState, StackError> {
        self.udp
            .get(udp_socket_index(id))
            .ok_or(StackError::UnknownSocket)
    }

    fn clear_udp_receive_queue(&mut self, socket: UdpSocketId) -> Result<(), StackError> {
        let index = udp_socket_index(socket);
        self.udp_socket(socket)?;
        let len = self.udp_rx.len();
        for _ in 0..len {
            let queued = self
                .udp_rx
                .pop_front()
                .expect("UDP receive queue length changed while pruning");
            if queued.socket == socket {
                self.udp_rx_counts[index] = self.udp_rx_counts[index]
                    .checked_sub(1)
                    .expect("UDP receive queue socket count underflowed while pruning");
            } else {
                self.udp_rx
                    .push_back(queued)
                    .unwrap_or_else(|_| panic!("UDP receive queue lost capacity while pruning"));
            }
        }
        assert_eq!(
            self.udp_rx_counts[index], 0,
            "UDP receive queue count remained non-zero after pruning"
        );
        Ok(())
    }

    fn remove_tcp_accepts_for(&mut self, socket: SocketId) {
        let len = self.tcp_accept.len();
        for _ in 0..len {
            let queued = self
                .tcp_accept
                .pop_front()
                .expect("TCP accept queue length changed while pruning");
            if queued.accepted.socket != socket {
                self.tcp_accept
                    .push_back(queued)
                    .unwrap_or_else(|_| panic!("TCP accept queue lost capacity while pruning"));
            }
        }
    }

    fn remove_tcp_accepts_by_listener(&mut self, listener: SocketId) {
        let len = self.tcp_accept.len();
        for _ in 0..len {
            let queued = self
                .tcp_accept
                .pop_front()
                .expect("TCP accept queue length changed while pruning listener");
            if queued.listener == listener {
                self.tcp_listener_children[socket_index(queued.accepted.socket)] = None;
                self.remove_tcp_child_without_backlog_release(queued.accepted.socket);
            } else {
                self.tcp_accept.push_back(queued).unwrap_or_else(|_| {
                    panic!("TCP accept queue lost capacity while pruning listener")
                });
            }
        }
    }

    /// Tears down every connection the listener's backlog still owns.
    ///
    /// Ownership is `tcp_listener_children`, which records the listener
    /// a child was born under and is cleared the moment `take_tcp_accept`
    /// hands the child out. A connection the guest already accepted is
    /// therefore not a child any more, and outlives the listener it
    /// arrived on — it has its own owner, its own handle, and a peer
    /// exchanging data with it. Matching children by endpoint instead
    /// would sweep those up too, because an accepted connection keeps
    /// the local endpoint its listener is bound to.
    fn remove_tcp_listener_children(&mut self, listener: SocketId, now: StackInstant) {
        let mut children = ArrayVec::<SocketId, MAX_TCP_ACCEPT>::new();
        for (index, owner) in self.tcp_listener_children.iter().enumerate() {
            if *owner == Some(listener) {
                children
                    .try_push(socket_id(index))
                    .unwrap_or_else(|_| panic!("TCP listener child collection overflowed"));
            }
        }
        for child in children {
            self.reset_tcp_socket(child, now);
            self.remove_tcp_child_without_backlog_release(child);
        }
    }

    /// Queues the reset a connection is owed before it is dropped.
    ///
    /// Two paths reach it. A connection still in a listener's backlog
    /// finished a handshake and is waiting on a port that is about to
    /// stop existing. A connection whose owner closed it with data it
    /// had never read is being aborted rather than closed, which RFC
    /// 9293 3.6.1 answers with a reset because a FIN would tell the
    /// peer a truncated stream had ended in order. Either way, dropping
    /// the socket silently would leave the peer retransmitting until
    /// its own timeout, into a stack that no longer owns the
    /// four-tuple. The reset goes onto the same outbound queue a live
    /// socket's segments take, so it leaves with the next drive.
    ///
    /// A reset that cannot be queued — no route, no neighbour, a full
    /// output queue — is reported and dropped rather than failing the
    /// close: the connection is going away either way, and a reset is
    /// an unreliable notification even when it is sent.
    fn reset_tcp_socket(&mut self, socket: SocketId, now: StackInstant) {
        let index = socket_index(socket);
        let Some(socket) = self.tcp.get(index) else {
            return;
        };
        let (Some(local), Some(remote), Some(header)) = (
            socket.local_endpoint(),
            socket.remote_endpoint(),
            socket.pending_reset(),
        ) else {
            return;
        };
        let hop_limit = socket.hop_limit();
        let identification = header.sequence as u16;
        if let Err(error) = self.queue_tcp(
            local,
            remote,
            TcpEgress {
                header,
                options: TcpHeaderOptions::empty(),
                payload: TcpTxPayload::Flat(&[]),
                hop_limit,
            },
            identification,
            now,
        ) {
            tracing::debug!(?local, ?remote, ?error, "TCP reset could not be queued");
        }
    }

    fn remove_tcp_child_without_backlog_release(&mut self, socket: SocketId) {
        let index = socket_index(socket);
        self.tcp_listener_children[index] = None;
        if self.tcp.remove(index).is_none() {
            return;
        }
        self.clear_tcp_timer(index);
        self.clear_tcp_receive_backpressure(index);
        self.remove_tcp_accepts_for(socket);
    }

    fn interface_ip_mtu(&self) -> usize {
        self.config.mtu.saturating_sub(EthernetFrame::HEADER_LEN)
    }

    fn effective_path_frame_mtu(&self, key: PathMtuKey, now: StackInstant) -> usize {
        let path_frame_mtu = self
            .path_mtu
            .get(key, now)
            .and_then(|mtu| mtu.checked_add(EthernetFrame::HEADER_LEN))
            .unwrap_or(self.config.mtu);
        self.config.mtu.min(path_frame_mtu)
    }

    fn tcp_segment_mtu_for_path(&self, key: PathMtuKey, now: StackInstant) -> usize {
        let packet_header_len = match (key.source, key.destination) {
            (IpAddress::Ipv4(_), IpAddress::Ipv4(_)) => {
                EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN
            }
            (IpAddress::Ipv6(_), IpAddress::Ipv6(_)) => {
                EthernetFrame::HEADER_LEN + Ipv6Packet::HEADER_LEN
            }
            _ => panic!("TCP PMTU endpoints must have matching address families"),
        };
        self.effective_path_frame_mtu(key, now)
            .checked_sub(packet_header_len)
            .unwrap_or_else(|| panic!("path MTU cannot hold IP and Ethernet headers"))
    }

    fn tcp_segment_mtu_for(
        &self,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        now: StackInstant,
    ) -> usize {
        self.tcp_segment_mtu_for_path(PathMtuKey::new(local.address, remote.address), now)
    }

    fn ensure_path_packet_fits(
        &self,
        key: PathMtuKey,
        header_len: usize,
        payload_len: usize,
        now: StackInstant,
    ) -> Result<(), StackError> {
        let frame_len = header_len
            .checked_add(payload_len)
            .ok_or(StackError::PacketTooLarge)?;
        if frame_len > self.effective_path_frame_mtu(key, now) {
            return Err(StackError::PacketTooLarge);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IcmpDestinationUnreachable<'a> {
    Ipv4(crate::packet::Icmpv4DestinationUnreachable<'a>),
    Ipv6(crate::packet::Icmpv6DestinationUnreachable<'a>),
}

impl<'a> IcmpDestinationUnreachable<'a> {
    fn type_code_and_original(self) -> (u8, u8, &'a [u8]) {
        match self {
            Self::Ipv4(unreachable) => {
                let quoted_udp_payload = Ipv4Packet::parse_quoted(unreachable.original)
                    .and_then(|q| q.payload.get(UdpPacket::HEADER_LEN..))
                    .unwrap_or(&[]);
                (3, unreachable.code.raw(), quoted_udp_payload)
            }
            Self::Ipv6(unreachable) => {
                let quoted_udp_payload = Ipv6Packet::parse_quoted(unreachable.original)
                    .and_then(|q| q.payload.get(UdpPacket::HEADER_LEN..))
                    .unwrap_or(&[]);
                (1, unreachable.code.raw(), quoted_udp_payload)
            }
        }
    }

    fn transport_error(self) -> Option<IcmpTransportError> {
        match self {
            Self::Ipv4(unreachable) => {
                let quoted = Ipv4Packet::parse_quoted(unreachable.original)?;
                let ports = transport_ports(quoted.protocol, quoted.payload)?;
                Some(IcmpTransportError {
                    protocol: quoted.protocol,
                    sequence: quoted_tcp_sequence(quoted.protocol, quoted.payload),
                    kind: IcmpTransportErrorKind::from_ipv4_code(unreachable.code)?,
                    endpoint: IcmpQuotedEndpoint {
                        local: IpAddress::Ipv4(quoted.source),
                        local_port: ports.source,
                        remote: IpAddress::Ipv4(quoted.destination),
                        remote_port: ports.destination,
                    },
                })
            }
            Self::Ipv6(unreachable) => {
                let quoted = Ipv6Packet::parse_quoted(unreachable.original)?;
                let ports = transport_ports(quoted.next_header, quoted.payload)?;
                Some(IcmpTransportError {
                    protocol: quoted.next_header,
                    sequence: quoted_tcp_sequence(quoted.next_header, quoted.payload),
                    kind: IcmpTransportErrorKind::from_ipv6_code(unreachable.code)?,
                    endpoint: IcmpQuotedEndpoint {
                        local: IpAddress::Ipv6(quoted.source),
                        local_port: ports.source,
                        remote: IpAddress::Ipv6(quoted.destination),
                        remote_port: ports.destination,
                    },
                })
            }
        }
    }
}

/// The live flow an ICMP error's quoted packet belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QuotedFlow {
    /// The connection's socket index and the quoted segment's sequence
    /// number, when the flow is a TCP connection.
    tcp_segment: Option<(usize, u32)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IcmpTransportError {
    protocol: crate::IpProtocol,
    /// The sequence number of the quoted TCP segment, `None` for any
    /// other protocol or a quote too short to carry it.
    sequence: Option<u32>,
    endpoint: IcmpQuotedEndpoint,
    kind: IcmpTransportErrorKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IcmpTransportErrorKind {
    NetworkUnreachable,
    HostUnreachable,
    ProtocolUnreachable,
    PortUnreachable,
    CommunicationProhibited,
}

impl IcmpTransportErrorKind {
    const fn from_ipv4_code(code: Icmpv4DestinationUnreachableCode) -> Option<Self> {
        match code {
            Icmpv4DestinationUnreachableCode::Net
            | Icmpv4DestinationUnreachableCode::NetUnknown
            | Icmpv4DestinationUnreachableCode::NetTos => Some(Self::NetworkUnreachable),
            Icmpv4DestinationUnreachableCode::Host
            | Icmpv4DestinationUnreachableCode::HostUnknown
            | Icmpv4DestinationUnreachableCode::SourceHostIsolated
            | Icmpv4DestinationUnreachableCode::HostTos => Some(Self::HostUnreachable),
            Icmpv4DestinationUnreachableCode::Protocol => Some(Self::ProtocolUnreachable),
            Icmpv4DestinationUnreachableCode::Port => Some(Self::PortUnreachable),
            Icmpv4DestinationUnreachableCode::NetProhibited
            | Icmpv4DestinationUnreachableCode::HostProhibited
            | Icmpv4DestinationUnreachableCode::CommunicationProhibited => {
                Some(Self::CommunicationProhibited)
            }
            Icmpv4DestinationUnreachableCode::FragmentationNeeded { .. }
            | Icmpv4DestinationUnreachableCode::SourceRouteFailed
            | Icmpv4DestinationUnreachableCode::HostPrecedenceViolation
            | Icmpv4DestinationUnreachableCode::PrecedenceCutoff => None,
        }
    }

    const fn from_ipv6_code(code: Icmpv6DestinationUnreachableCode) -> Option<Self> {
        match code {
            Icmpv6DestinationUnreachableCode::NoRoute => Some(Self::NetworkUnreachable),
            Icmpv6DestinationUnreachableCode::AddressUnreachable
            | Icmpv6DestinationUnreachableCode::BeyondScope => Some(Self::HostUnreachable),
            Icmpv6DestinationUnreachableCode::PortUnreachable => Some(Self::PortUnreachable),
            Icmpv6DestinationUnreachableCode::AdminProhibited
            | Icmpv6DestinationUnreachableCode::RejectRoute => Some(Self::CommunicationProhibited),
            Icmpv6DestinationUnreachableCode::SourceAddressFailed => None,
        }
    }

    const fn into_udp(self) -> UdpSocketError {
        match self {
            Self::NetworkUnreachable => UdpSocketError::RemoteNetworkUnreachable,
            Self::HostUnreachable => UdpSocketError::RemoteHostUnreachable,
            Self::ProtocolUnreachable => UdpSocketError::RemoteProtocolUnreachable,
            Self::PortUnreachable => UdpSocketError::RemotePortUnreachable,
            Self::CommunicationProhibited => UdpSocketError::RemoteCommunicationProhibited,
        }
    }

    const fn into_extended(self) -> UdpExtendedErrorKind {
        match self {
            Self::NetworkUnreachable => UdpExtendedErrorKind::NetworkUnreachable,
            Self::HostUnreachable => UdpExtendedErrorKind::HostUnreachable,
            Self::ProtocolUnreachable => UdpExtendedErrorKind::ProtocolUnreachable,
            Self::PortUnreachable => UdpExtendedErrorKind::PortUnreachable,
            Self::CommunicationProhibited => UdpExtendedErrorKind::CommunicationProhibited,
        }
    }

    const fn into_tcp(self) -> TcpConnectTerminalError {
        match self {
            Self::NetworkUnreachable => TcpConnectTerminalError::RemoteNetworkUnreachable,
            Self::HostUnreachable => TcpConnectTerminalError::RemoteHostUnreachable,
            Self::ProtocolUnreachable => TcpConnectTerminalError::RemoteProtocolUnreachable,
            Self::PortUnreachable => TcpConnectTerminalError::RemotePortUnreachable,
            Self::CommunicationProhibited => TcpConnectTerminalError::RemoteCommunicationProhibited,
        }
    }
}

fn quoted_tcp_sequence(protocol: crate::IpProtocol, payload: &[u8]) -> Option<u32> {
    match protocol {
        crate::IpProtocol::Tcp => Some(TcpPacket::parse_quoted(payload)?.sequence),
        crate::IpProtocol::Udp | crate::IpProtocol::Icmp | crate::IpProtocol::Icmpv6 => None,
    }
}

fn transport_ports(protocol: crate::IpProtocol, payload: &[u8]) -> Option<crate::TransportPorts> {
    match protocol {
        crate::IpProtocol::Tcp => TcpPacket::parse_ports(payload),
        crate::IpProtocol::Udp => UdpPacket::parse_ports(payload),
        crate::IpProtocol::Icmp | crate::IpProtocol::Icmpv6 => None,
    }
}

fn ifindex_for_address(address: IpAddress) -> u32 {
    let is_loopback = match address {
        IpAddress::Ipv4(addr) => addr.is_loopback(),
        IpAddress::Ipv6(addr) => addr.is_loopback(),
    };
    if is_loopback {
        IFINDEX_LO
    } else {
        IFINDEX_ETH0
    }
}

fn is_replaceable_tcp_ack(header: TcpHeader, payload: &[u8]) -> bool {
    payload.is_empty() && header.flags == TcpFlags::ACK
}

fn tcp_listener_addresses_overlap(left: TcpEndpoint, right: TcpEndpoint) -> bool {
    if left.port != right.port {
        return false;
    }
    match (left.address, right.address) {
        (IpAddress::Ipv4(left), IpAddress::Ipv4(right)) => {
            left.is_unspecified() || right.is_unspecified() || left == right
        }
        (IpAddress::Ipv6(left), IpAddress::Ipv6(right)) => {
            left.is_unspecified() || right.is_unspecified() || left == right
        }
        _ => false,
    }
}

fn tcp_socket_endpoint_keys<C>(
    socket: &TcpSocket<C>,
) -> (Option<TcpEndpointKey>, Option<TcpEndpoint>)
where
    C: CongestionControl,
{
    let endpoint_key = socket
        .local_endpoint()
        .zip(socket.remote_endpoint())
        .map(|(local, remote)| TcpEndpointKey::new(local, remote));
    let listener_key = socket
        .local_endpoint()
        .filter(|_| socket.remote_endpoint().is_none());
    (endpoint_key, listener_key)
}

fn tcp_segment_sequence_len(packet: TcpPacket<'_>) -> u32 {
    u32::try_from(packet.payload.len())
        .unwrap_or_else(|_| panic!("TCP segment payload length exceeds u32"))
        .saturating_add(u32::from(packet.flags.contains(TcpFlags::SYN)))
        .saturating_add(u32::from(packet.flags.contains(TcpFlags::FIN)))
}

fn optional_ip_addresses_overlap(left: Option<IpAddress>, right: Option<IpAddress>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => left == right || ip_address_unspecified_overlap(left, right),
        (Some(_), None) | (None, Some(_)) | (None, None) => true,
    }
}

fn optional_udp_remotes_overlap(left: Option<UdpEndpoint>, right: Option<UdpEndpoint>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => {
            left.port == right.port
                && (left.address == right.address
                    || ip_address_unspecified_overlap(left.address, right.address))
        }
        (Some(_), None) | (None, Some(_)) | (None, None) => true,
    }
}

fn encode_tcp_ipv4_frame(
    frame: &mut PacketBuffer,
    path: FramePath<Ipv4Address>,
    segment: TcpEgress<'_>,
    identification: u16,
    checksum: TransportChecksum,
) -> Result<(), StackError> {
    let TcpEgress {
        header,
        options,
        payload,
        hop_limit,
    } = segment;
    let FramePath {
        destination_mac,
        local_mac,
        source,
        destination,
    } = path;
    let storage = frame.storage_mut();
    let mut offset =
        EthernetFrame::encode_header(storage, destination_mac, local_mac, EthernetProtocol::Ipv4)
            .ok_or(StackError::OutputQueueFull)?;
    let tcp_len = options
        .encoded_len()
        .and_then(|options_len| TcpPacket::MIN_HEADER_LEN.checked_add(options_len))
        .and_then(|header_len| header_len.checked_add(payload.len()))
        .ok_or(StackError::PacketTooLarge)?;
    offset += Ipv4Packet::encode_header(
        &mut storage[offset..],
        source,
        destination,
        crate::IpProtocol::Tcp,
        tcp_len,
        identification,
        hop_limit,
    )
    .ok_or(StackError::OutputQueueFull)?;
    let transport_offset = offset;
    match payload {
        TcpTxPayload::Flat(payload) => {
            offset += TcpPacket::encode_with_options(
                &mut storage[offset..],
                IpAddress::Ipv4(source),
                IpAddress::Ipv4(destination),
                header,
                options,
                payload,
                checksum,
            )
            .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
        }
        TcpTxPayload::Scatter(_) | TcpTxPayload::Segmented { .. } => {
            assert!(
                matches!(checksum, TransportChecksum::DeviceOffload),
                "scatter TCP frames require transmit checksum offload"
            );
            let scatter = payload
                .scatter_bytes()
                .expect("scatter TCP payload lost its refcounted bytes");
            offset += TcpPacket::encode_headers_scatter(
                &mut storage[offset..],
                IpAddress::Ipv4(source),
                IpAddress::Ipv4(destination),
                header,
                options,
                scatter.len(),
            )
            .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            frame.set_payload(Some(scatter.clone()));
            if let TcpTxPayload::Segmented { segment_bytes, .. } = payload {
                frame.set_tx_segmentation(Some(TxSegmentation {
                    ipv6: false,
                    header_len: u16::try_from(offset)
                        .expect("TCP frame header prefix exceeds a virtio hdr_len"),
                    segment_bytes,
                    ecn: header.flags.contains(TcpFlags::CWR),
                }));
            }
        }
    }
    if matches!(checksum, TransportChecksum::DeviceOffload) {
        frame.set_tx_checksum(Some(TxChecksum {
            start: transport_offset as u16,
            offset: TCP_CHECKSUM_FIELD_OFFSET,
        }));
    }
    Ok(())
}

fn encode_tcp_ipv6_frame(
    frame: &mut PacketBuffer,
    path: FramePath<Ipv6Address>,
    segment: TcpEgress<'_>,
    checksum: TransportChecksum,
) -> Result<(), StackError> {
    let TcpEgress {
        header,
        options,
        payload,
        hop_limit,
    } = segment;
    let FramePath {
        destination_mac,
        local_mac,
        source,
        destination,
    } = path;
    let storage = frame.storage_mut();
    let mut offset =
        EthernetFrame::encode_header(storage, destination_mac, local_mac, EthernetProtocol::Ipv6)
            .ok_or(StackError::OutputQueueFull)?;
    let tcp_len = options
        .encoded_len()
        .and_then(|options_len| TcpPacket::MIN_HEADER_LEN.checked_add(options_len))
        .and_then(|header_len| header_len.checked_add(payload.len()))
        .ok_or(StackError::PacketTooLarge)?;
    offset += Ipv6Packet::encode_header(
        &mut storage[offset..],
        source,
        destination,
        crate::IpProtocol::Tcp,
        tcp_len,
        hop_limit,
    )
    .ok_or(StackError::OutputQueueFull)?;
    let transport_offset = offset;
    match payload {
        TcpTxPayload::Flat(payload) => {
            offset += TcpPacket::encode_with_options(
                &mut storage[offset..],
                IpAddress::Ipv6(source),
                IpAddress::Ipv6(destination),
                header,
                options,
                payload,
                checksum,
            )
            .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
        }
        TcpTxPayload::Scatter(_) | TcpTxPayload::Segmented { .. } => {
            assert!(
                matches!(checksum, TransportChecksum::DeviceOffload),
                "scatter TCP frames require transmit checksum offload"
            );
            let scatter = payload
                .scatter_bytes()
                .expect("scatter TCP payload lost its refcounted bytes");
            offset += TcpPacket::encode_headers_scatter(
                &mut storage[offset..],
                IpAddress::Ipv6(source),
                IpAddress::Ipv6(destination),
                header,
                options,
                scatter.len(),
            )
            .ok_or(StackError::OutputQueueFull)?;
            frame.set_len(offset);
            frame.set_payload(Some(scatter.clone()));
            if let TcpTxPayload::Segmented { segment_bytes, .. } = payload {
                frame.set_tx_segmentation(Some(TxSegmentation {
                    ipv6: true,
                    header_len: u16::try_from(offset)
                        .expect("TCP frame header prefix exceeds a virtio hdr_len"),
                    segment_bytes,
                    ecn: header.flags.contains(TcpFlags::CWR),
                }));
            }
        }
    }
    if matches!(checksum, TransportChecksum::DeviceOffload) {
        frame.set_tx_checksum(Some(TxChecksum {
            start: transport_offset as u16,
            offset: TCP_CHECKSUM_FIELD_OFFSET,
        }));
    }
    Ok(())
}

/// Returns the `start..end` byte range of `subset` within `parent`.
/// Used to convert a borrowed slice that the parser produced into
/// an owning `Bytes::slice` view of the parent buffer.
///
/// Panics if `subset` is not a sub-slice of `parent`. Callers
/// always derive `subset` from `parent` via parsing helpers, so
/// this is a programming-error check rather than a runtime
/// validation.
fn bytes_subrange(parent: &[u8], subset: &[u8]) -> core::ops::Range<usize> {
    let parent_start = parent.as_ptr() as usize;
    let parent_end = parent_start + parent.len();
    let subset_start = subset.as_ptr() as usize;
    let subset_end = subset_start + subset.len();
    assert!(
        subset_start >= parent_start && subset_end <= parent_end,
        "bytes_subrange: subset is not within parent"
    );
    let start = subset_start - parent_start;
    start..start + subset.len()
}

/// Why a drained TCP socket will never produce another byte, or `None`
/// while it still can.
///
/// The receive queue being empty is not by itself a terminal condition:
/// what settles it is whether the peer's FIN has been consumed (every
/// state past `CLOSE-WAIT` on the receive side has consumed it) and, for
/// a socket already in `CLOSED`, the reason the state machine recorded
/// when it got there.
fn tcp_read_termination<C>(socket: &TcpSocket<C>) -> Option<TcpCloseKind>
where
    C: CongestionControl,
{
    match socket.state() {
        crate::TcpState::CloseWait
        | crate::TcpState::Closing
        | crate::TcpState::LastAck
        | crate::TcpState::TimeWait => Some(TcpCloseKind::Graceful),
        crate::TcpState::Closed => Some(socket.close_kind().unwrap_or_else(|| {
            panic!("TCP socket reached Closed without recording why it closed")
        })),
        crate::TcpState::Listen
        | crate::TcpState::SynSent
        | crate::TcpState::SynReceived
        | crate::TcpState::Established
        | crate::TcpState::FinWait1
        | crate::TcpState::FinWait2 => None,
    }
}

/// The close kind a send-side probe reports, for a socket that can no
/// longer send.
///
/// Unlike [`tcp_read_termination`] this is total: every state outside
/// `Established`/`CloseWait` answers `Closed` to a write, and the kind
/// says how it got there. `FinWait1`/`FinWait2`/`Closing`/`LastAck`/
/// `TimeWait` are the orderly close either side walked; a socket that
/// never established — `Listen`, `SynSent`, `SynReceived` — has no close
/// to record and reports `Graceful`, the same end the send side reads
/// as locally finished.
fn tcp_send_termination<C>(socket: &TcpSocket<C>) -> TcpCloseKind
where
    C: CongestionControl,
{
    match socket.state() {
        crate::TcpState::FinWait1
        | crate::TcpState::FinWait2
        | crate::TcpState::Closing
        | crate::TcpState::LastAck
        | crate::TcpState::TimeWait => TcpCloseKind::Graceful,
        crate::TcpState::Closed => socket
            .close_kind()
            .unwrap_or_else(|| panic!("TCP socket reached Closed without recording why it closed")),
        crate::TcpState::Listen
        | crate::TcpState::SynSent
        | crate::TcpState::SynReceived
        | crate::TcpState::Established
        | crate::TcpState::CloseWait => TcpCloseKind::Graceful,
    }
}

fn socket_id(index: usize) -> SocketId {
    let raw = u32::try_from(index + 1).unwrap_or_else(|_| panic!("socket index exceeds u32"));
    SocketId::new(raw)
}

fn udp_socket_id(index: usize) -> UdpSocketId {
    let raw = u32::try_from(index + 1).unwrap_or_else(|_| panic!("UDP socket index exceeds u32"));
    UdpSocketId::new(raw)
}

fn socket_index(socket: SocketId) -> usize {
    usize::try_from(socket.raw() - 1)
        .unwrap_or_else(|_| panic!("socket id does not fit into usize"))
}

fn udp_socket_index(socket: UdpSocketId) -> usize {
    usize::try_from(socket.raw() - 1)
        .unwrap_or_else(|_| panic!("UDP socket id does not fit into usize"))
}

const fn socket_slot_chunk(index: usize) -> (usize, usize) {
    (
        index / TCP_SOCKET_SLAB_CHUNK_SLOTS,
        index % TCP_SOCKET_SLAB_CHUNK_SLOTS,
    )
}

fn wildcard_endpoint(endpoint: TcpEndpoint) -> TcpEndpoint {
    TcpEndpoint {
        address: match endpoint.address {
            IpAddress::Ipv4(_) => IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
            IpAddress::Ipv6(_) => IpAddress::Ipv6(Ipv6Address::UNSPECIFIED),
        },
        port: endpoint.port,
    }
}

fn ip_address_families_match(left: IpAddress, right: IpAddress) -> bool {
    matches!(
        (left, right),
        (IpAddress::Ipv4(_), IpAddress::Ipv4(_)) | (IpAddress::Ipv6(_), IpAddress::Ipv6(_))
    )
}

fn ip_address_unspecified_overlap(left: IpAddress, right: IpAddress) -> bool {
    match (left, right) {
        (IpAddress::Ipv4(left), IpAddress::Ipv4(right)) => {
            left.is_unspecified() || right.is_unspecified()
        }
        (IpAddress::Ipv6(left), IpAddress::Ipv6(right)) => {
            left.is_unspecified() || right.is_unspecified()
        }
        _ => false,
    }
}

fn mix_ip_address(hash: u64, address: IpAddress) -> u64 {
    match address {
        IpAddress::Ipv4(address) => mix_bytes(hash, &address.octets()),
        IpAddress::Ipv6(address) => mix_bytes(hash, &address.octets()),
    }
}

fn mix_u8(hash: u64, value: u8) -> u64 {
    mix_bytes(hash, &[value])
}

fn mix_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn mix_u16(hash: u64, value: u16) -> u64 {
    mix_bytes(hash, &value.to_be_bytes())
}

fn next_lower_pmtu_plateau(from: usize) -> Option<usize> {
    [
        65_535usize,
        32_000,
        17_914,
        8_166,
        4_352,
        2_002,
        1_492,
        1_280,
        1_006,
        576,
        IPV4_MINIMUM_PATH_MTU,
    ]
    .into_iter()
    .find(|plateau| *plateau < from)
}

fn ipv4_directed_broadcast(cidr: Ipv4Cidr) -> Option<Ipv4Address> {
    if cidr.prefix_len() >= 31 {
        return None;
    }
    let mask = if cidr.prefix_len() == 0 {
        0
    } else {
        u32::MAX << (32 - cidr.prefix_len())
    };
    let network = u32::from_be_bytes(cidr.address().octets()) & mask;
    Some(Ipv4Address::new((network | !mask).to_be_bytes()))
}

const fn is_loopback_ip(address: IpAddress) -> bool {
    match address {
        IpAddress::Ipv4(ipv4) => ipv4.is_loopback(),
        IpAddress::Ipv6(ipv6) => ipv6.is_loopback(),
    }
}

fn ipv4_addresses_own(addresses: &[Ipv4Cidr], address: Ipv4Address) -> bool {
    addresses.iter().any(|local| local.address() == address)
}

fn should_send_icmpv4_error_for_destination(destination: Ipv4Address) -> bool {
    !destination.is_multicast() && destination != Ipv4Address::BROADCAST
}

/// Whether `source` names one host, which is what a reply or an error
/// can be sent back to: not unspecified, multicast or loopback.
fn is_ipv6_unicast_sender(source: Ipv6Address) -> bool {
    !source.is_unspecified() && !source.is_multicast() && !source.is_loopback()
}

fn ipv4_multicast_mac(address: Ipv4Address) -> EthernetAddress {
    let octets = address.octets();
    [0x01, 0x00, 0x5e, octets[1] & 0x7f, octets[2], octets[3]]
}

fn ipv6_multicast_mac(address: Ipv6Address) -> EthernetAddress {
    let octets = address.octets();
    [0x33, 0x33, octets[12], octets[13], octets[14], octets[15]]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NewReno;
    use crate::TcpFlags;
    use crate::{Ipv6AddressOrigin, Lifetime, TWO_HOURS_SECONDS, TcpSackBlock, TcpTimestampOption};
    use alloc::collections::BTreeSet;
    use alloc::vec;

    const LOCAL_MAC: EthernetAddress = [0x02, 0, 0, 0, 0, 1];
    const PEER_MAC: EthernetAddress = [0x02, 0, 0, 0, 0, 2];
    const TEST_SECRET: StackSecret = StackSecret::from_bytes([0x5a; 16]);

    fn tcp_segment(
        source: Ipv4Address,
        destination: Ipv4Address,
        header: TcpHeader,
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        tcp_segment_with_payload(source, destination, header, &[])
    }

    fn tcp_segment_with_payload(
        source: Ipv4Address,
        destination: Ipv4Address,
        header: TcpHeader,
        payload: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let mut segment = [0u8; crate::ETHERNET_FRAME_BYTES];
        let len = TcpPacket::encode(
            &mut segment,
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            header,
            payload,
            TransportChecksum::Software,
        )
        .expect("test TCP segment should fit");
        (segment, len)
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct TestTcpSynAck {
        sequence: u32,
        acknowledgement: u32,
        flags: TcpFlags,
        maximum_segment_size: Option<u16>,
        window_scale: Option<u8>,
        sack_permitted: bool,
        timestamp_present: bool,
    }

    fn drive_passive_open_to_syn_ack(
        stack: &mut Stack,
        peer: Ipv4Address,
        local: Ipv4Address,
        remote_port: u16,
        now: u64,
    ) -> TestTcpSynAck {
        let (syn, syn_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: remote_port,
                destination_port: 8080,
                sequence: 10,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn[..syn_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(now),
            )
            .expect("SYN should be handled by listener");
        stack
            .drive_tcp(StackInstant::from_nanos(now))
            .expect("SYN-ACK should be queued");

        let frame = stack
            .take_outbound()
            .expect("SYN-ACK frame should be queued");
        let bytes = Bytes::copy_from_slice(frame.as_slice());
        let ethernet = EthernetFrame::parse(bytes.as_ref()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let tcp = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        TestTcpSynAck {
            sequence: tcp.sequence,
            acknowledgement: tcp.acknowledgement,
            flags: tcp.flags,
            maximum_segment_size: tcp.options.maximum_segment_size(),
            window_scale: tcp.options.window_scale(),
            sack_permitted: tcp.options.sack_permitted(),
            timestamp_present: tcp.options.timestamp().is_some(),
        }
    }

    fn open_established_tcp_stack(local: Ipv4Address, peer: Ipv4Address) -> (Stack, SocketId) {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");
        stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("handshake ACK should be queued");
        let _ = stack
            .take_outbound()
            .expect("handshake ACK frame should be queued");
        while stack.take_event().is_some() {}
        (stack, socket)
    }

    fn open_pending_tcp_connect_stack(
        config: StackConfig,
    ) -> (Stack, SocketId, Ipv4Address, Ipv4Address) {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(config);
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        (stack, socket, local, peer)
    }

    fn udp_datagram(
        source: Ipv4Address,
        source_port: u16,
        destination: Ipv4Address,
        destination_port: u16,
        payload: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let mut datagram = [0u8; crate::ETHERNET_FRAME_BYTES];
        let len = UdpPacket::encode(
            &mut datagram,
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            source_port,
            destination_port,
            payload,
            TransportChecksum::Software,
        )
        .expect("test UDP datagram should fit");
        (datagram, len)
    }

    fn udp_datagram_v6(
        source: Ipv6Address,
        source_port: u16,
        destination: Ipv6Address,
        destination_port: u16,
        payload: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let mut datagram = [0u8; crate::ETHERNET_FRAME_BYTES];
        let len = UdpPacket::encode(
            &mut datagram,
            IpAddress::Ipv6(source),
            IpAddress::Ipv6(destination),
            source_port,
            destination_port,
            payload,
            TransportChecksum::Software,
        )
        .expect("test UDP datagram should fit");
        (datagram, len)
    }

    fn ipv4_udp_frame(
        source: Ipv4Address,
        source_port: u16,
        destination: Ipv4Address,
        destination_port: u16,
        payload: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv4)
                .expect("test Ethernet header should fit");
        offset += Ipv4Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            crate::IpProtocol::Udp,
            UdpPacket::HEADER_LEN + payload.len(),
            7,
            64,
        )
        .expect("test IPv4 header should fit");
        offset += UdpPacket::encode(
            &mut frame[offset..],
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            source_port,
            destination_port,
            payload,
            TransportChecksum::Software,
        )
        .expect("test UDP datagram should fit");
        (frame, offset)
    }

    fn ipv4_fragment_frame(
        source: Ipv4Address,
        destination: Ipv4Address,
        protocol: crate::IpProtocol,
        identification: u16,
        fragment_offset: usize,
        more_fragments: bool,
        payload: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        assert!(
            fragment_offset.is_multiple_of(IPV4_FRAGMENT_BLOCK_SIZE),
            "test fragment offset must be in IPv4 fragment blocks"
        );
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv4)
                .expect("test Ethernet header should fit");
        let ipv4_header = offset;
        offset += Ipv4Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            protocol,
            payload.len(),
            identification,
            64,
        )
        .expect("test IPv4 header should fit");
        let fragment_offset_blocks = u16::try_from(fragment_offset / IPV4_FRAGMENT_BLOCK_SIZE)
            .expect("test fragment offset should fit IPv4 field");
        let fragment = fragment_offset_blocks | if more_fragments { 0x2000 } else { 0 };
        frame[ipv4_header + 6..ipv4_header + 8].copy_from_slice(&fragment.to_be_bytes());
        frame[ipv4_header + 10..ipv4_header + 12].copy_from_slice(&0u16.to_be_bytes());
        let checksum = ipv4_checksum(&frame[ipv4_header..ipv4_header + Ipv4Packet::MIN_HEADER_LEN]);
        frame[ipv4_header + 10..ipv4_header + 12].copy_from_slice(&checksum.to_be_bytes());
        frame[offset..offset + payload.len()].copy_from_slice(payload);
        offset += payload.len();
        (frame, offset)
    }

    fn ipv4_udp_fragments(
        source: Ipv4Address,
        source_port: u16,
        destination: Ipv4Address,
        destination_port: u16,
        payload: &[u8],
        split_at: usize,
        identification: u16,
    ) -> (
        ([u8; crate::ETHERNET_FRAME_BYTES], usize),
        ([u8; crate::ETHERNET_FRAME_BYTES], usize),
    ) {
        assert!(
            split_at.is_multiple_of(IPV4_FRAGMENT_BLOCK_SIZE),
            "test first UDP fragment must be 8-byte aligned"
        );
        let (datagram, datagram_len) =
            udp_datagram(source, source_port, destination, destination_port, payload);
        let transport = &datagram[..datagram_len];
        let first = ipv4_fragment_frame(
            source,
            destination,
            crate::IpProtocol::Udp,
            identification,
            0,
            true,
            &transport[..split_at],
        );
        let second = ipv4_fragment_frame(
            source,
            destination,
            crate::IpProtocol::Udp,
            identification,
            split_at,
            false,
            &transport[split_at..],
        );
        (first, second)
    }

    fn ipv4_tcp_fragments(
        source: Ipv4Address,
        destination: Ipv4Address,
        header: TcpHeader,
        payload: &[u8],
        split_at: usize,
        identification: u16,
    ) -> (
        ([u8; crate::ETHERNET_FRAME_BYTES], usize),
        ([u8; crate::ETHERNET_FRAME_BYTES], usize),
    ) {
        assert!(
            split_at.is_multiple_of(IPV4_FRAGMENT_BLOCK_SIZE),
            "test first TCP fragment must be 8-byte aligned"
        );
        let (segment, segment_len) = tcp_segment_with_payload(source, destination, header, payload);
        let transport = &segment[..segment_len];
        let first = ipv4_fragment_frame(
            source,
            destination,
            crate::IpProtocol::Tcp,
            identification,
            0,
            true,
            &transport[..split_at],
        );
        let second = ipv4_fragment_frame(
            source,
            destination,
            crate::IpProtocol::Tcp,
            identification,
            split_at,
            false,
            &transport[split_at..],
        );
        (first, second)
    }

    fn ipv6_udp_frame(
        source: Ipv6Address,
        source_port: u16,
        destination: Ipv6Address,
        destination_port: u16,
        payload: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv6)
                .expect("test Ethernet header should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            crate::IpProtocol::Udp,
            UdpPacket::HEADER_LEN + payload.len(),
            64,
        )
        .expect("test IPv6 header should fit");
        offset += UdpPacket::encode(
            &mut frame[offset..],
            IpAddress::Ipv6(source),
            IpAddress::Ipv6(destination),
            source_port,
            destination_port,
            payload,
            TransportChecksum::Software,
        )
        .expect("test UDP datagram should fit");
        (frame, offset)
    }

    fn ipv4_icmp_port_unreachable_for_udp_frame(
        router: Ipv4Address,
        local: Ipv4Address,
        quoted_frame: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        ipv4_icmp_unreachable_for_udp_frame(
            router,
            local,
            quoted_frame,
            Icmpv4Packet::DESTINATION_UNREACHABLE_PORT_CODE,
        )
    }

    fn ipv4_icmp_unreachable_for_udp_frame(
        router: Ipv4Address,
        local: Ipv4Address,
        quoted_frame: &[u8],
        code: Icmpv4DestinationUnreachableCode,
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let ethernet =
            EthernetFrame::parse(quoted_frame).expect("quoted Ethernet frame should parse");
        let quoted = ethernet.payload;
        let quoted_len = quoted.len().min(Ipv4Packet::MIN_HEADER_LEN + 8);
        ipv4_icmp_unreachable(router, local, code, &quoted[..quoted_len])
    }

    fn ipv4_icmp_port_unreachable_for_tcp(
        router: Ipv4Address,
        local: Ipv4Address,
        source: Ipv4Address,
        destination: Ipv4Address,
        header: TcpHeader,
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        ipv4_icmp_unreachable_for_tcp(
            router,
            local,
            source,
            destination,
            header,
            Icmpv4Packet::DESTINATION_UNREACHABLE_PORT_CODE,
        )
    }

    fn ipv4_icmp_unreachable_for_tcp(
        router: Ipv4Address,
        local: Ipv4Address,
        source: Ipv4Address,
        destination: Ipv4Address,
        header: TcpHeader,
        code: Icmpv4DestinationUnreachableCode,
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let mut quoted = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset = Ipv4Packet::encode_header(
            &mut quoted,
            source,
            destination,
            crate::IpProtocol::Tcp,
            TcpPacket::MIN_HEADER_LEN,
            9,
            64,
        )
        .expect("quoted IPv4 header should fit");
        offset += TcpPacket::encode(
            &mut quoted[offset..],
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            header,
            &[],
            TransportChecksum::Software,
        )
        .expect("quoted TCP packet should fit");
        ipv4_icmp_unreachable(
            router,
            local,
            code,
            &quoted[..offset.min(Ipv4Packet::MIN_HEADER_LEN + 8)],
        )
    }

    fn ipv4_icmp_unreachable(
        router: Ipv4Address,
        local: Ipv4Address,
        code: Icmpv4DestinationUnreachableCode,
        quoted: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let icmp_len = Icmpv4Packet::HEADER_LEN + quoted.len();
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv4)
                .expect("test Ethernet header should fit");
        offset += Ipv4Packet::encode_header(
            &mut frame[offset..],
            router,
            local,
            crate::IpProtocol::Icmp,
            icmp_len,
            11,
            64,
        )
        .expect("ICMPv4 outer header should fit");
        offset += Icmpv4Packet::encode_destination_unreachable(&mut frame[offset..], code, quoted)
            .expect("ICMPv4 unreachable should fit");
        (frame, offset)
    }

    fn ipv6_icmp_port_unreachable_for_udp_frame(
        router: Ipv6Address,
        local: Ipv6Address,
        quoted_frame: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        ipv6_icmp_unreachable_for_udp_frame(
            router,
            local,
            quoted_frame,
            Icmpv6Packet::DESTINATION_UNREACHABLE_PORT_CODE,
        )
    }

    fn ipv6_icmp_unreachable_for_udp_frame(
        router: Ipv6Address,
        local: Ipv6Address,
        quoted_frame: &[u8],
        code: Icmpv6DestinationUnreachableCode,
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let ethernet =
            EthernetFrame::parse(quoted_frame).expect("quoted Ethernet frame should parse");
        let quoted = ethernet.payload;
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let icmp_len = Icmpv6Packet::DESTINATION_UNREACHABLE_HEADER_LEN + quoted.len();
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv6)
                .expect("test Ethernet header should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            router,
            local,
            crate::IpProtocol::Icmpv6,
            icmp_len,
            64,
        )
        .expect("ICMPv6 outer header should fit");
        offset += Icmpv6Packet::encode_destination_unreachable(
            &mut frame[offset..],
            router,
            local,
            code,
            quoted,
        )
        .expect("ICMPv6 unreachable should fit");
        (frame, offset)
    }

    fn ipv6_icmp_packet_too_big_for_frame(
        router: Ipv6Address,
        local: Ipv6Address,
        quoted_frame: &[u8],
        mtu: u32,
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let ethernet =
            EthernetFrame::parse(quoted_frame).expect("quoted Ethernet frame should parse");
        let quoted = ethernet.payload;
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let icmp_len = Icmpv6Packet::PACKET_TOO_BIG_HEADER_LEN + quoted.len();
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv6)
                .expect("test Ethernet header should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            router,
            local,
            crate::IpProtocol::Icmpv6,
            icmp_len,
            64,
        )
        .expect("ICMPv6 outer header should fit");
        offset +=
            Icmpv6Packet::encode_packet_too_big(&mut frame[offset..], router, local, mtu, quoted)
                .expect("ICMPv6 packet-too-big should fit");
        (frame, offset)
    }

    fn packet_buffer(bytes: &[u8]) -> PacketBuffer {
        let mut buffer = PacketBuffer::new();
        buffer.spare_capacity_mut()[..bytes.len()].copy_from_slice(bytes);
        buffer.set_len(bytes.len());
        buffer
    }

    #[test]
    fn outbound_restore_preserves_front_order() {
        let mut queue = OutboundFrameQueue::new();
        queue.push_front(packet_buffer(b"third"));
        queue.push_front(packet_buffer(b"second"));
        queue.push_front(packet_buffer(b"first"));

        assert_eq!(
            queue.pop().expect("first frame").as_slice(),
            b"first".as_slice()
        );
        assert_eq!(
            queue.pop().expect("second frame").as_slice(),
            b"second".as_slice()
        );
        assert_eq!(
            queue.pop().expect("third frame").as_slice(),
            b"third".as_slice()
        );
    }

    #[test]
    fn outbound_slice_submit_releases_only_accepted_prefix() {
        let mut queue = OutboundFrameQueue::new();
        queue.push_front(packet_buffer(b"third"));
        queue.push_front(packet_buffer(b"second"));
        queue.push_front(packet_buffer(b"first"));

        let status = queue
            .try_submit_slices(3, |frames| {
                assert_eq!(frames.len(), 3);
                assert_eq!(frames[0].bytes, b"first".as_slice());
                assert_eq!(frames[1].bytes, b"second".as_slice());
                assert_eq!(frames[2].bytes, b"third".as_slice());
                Ok::<Option<usize>, ()>(Some(2))
            })
            .expect("slice submit should succeed");
        assert_eq!(
            status,
            OutboundBatchStatus::Submitted {
                offered: 3,
                accepted: 2,
                accepted_bytes: b"first".len() + b"second".len()
            }
        );
        assert_eq!(
            queue.pop().expect("third frame").as_slice(),
            b"third".as_slice()
        );
        assert!(queue.pop().is_none());
    }

    #[test]
    fn outbound_slice_submit_deferred_preserves_ready_queue() {
        let mut queue = OutboundFrameQueue::new();
        queue.push_front(packet_buffer(b"second"));
        queue.push_front(packet_buffer(b"first"));

        let status = queue
            .try_submit_slices(2, |frames| {
                assert_eq!(frames.len(), 2);
                Ok::<Option<usize>, ()>(None)
            })
            .expect("deferred submit should succeed");
        assert_eq!(status, OutboundBatchStatus::Deferred);
        assert_eq!(
            queue.pop().expect("first frame").as_slice(),
            b"first".as_slice()
        );
        assert_eq!(
            queue.pop().expect("second frame").as_slice(),
            b"second".as_slice()
        );
    }

    #[test]
    fn queued_tcp_ack_is_replaced_before_submission() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });

        let queued = TcpHeader {
            source_port: 49152,
            destination_port: 80,
            sequence: 8,
            acknowledgement: 100,
            flags: TcpFlags::ACK,
            window_size: u16::MAX,
        };
        let replacement = TcpHeader {
            acknowledgement: 200,
            ..queued
        };
        assert!(
            queue_tcp_ipv4_segment(
                &mut stack,
                local,
                peer,
                TcpEgress {
                    header: queued,
                    options: TcpHeaderOptions::empty(),
                    payload: TcpTxPayload::Flat(&[]),
                    hop_limit: crate::DEFAULT_HOP_LIMIT,
                },
                1,
                StackInstant::from_nanos(1),
            )
            .expect("first ACK should queue")
        );
        assert!(
            queue_tcp_ipv4_segment(
                &mut stack,
                local,
                peer,
                TcpEgress {
                    header: replacement,
                    options: TcpHeaderOptions::empty(),
                    payload: TcpTxPayload::Flat(&[]),
                    hop_limit: crate::DEFAULT_HOP_LIMIT,
                },
                2,
                StackInstant::from_nanos(2),
            )
            .expect("replacement ACK should queue")
        );

        let frame = stack
            .take_outbound()
            .expect("coalesced ACK frame should remain queued");
        assert!(stack.take_outbound().is_none());
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let ack = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert_eq!(ack.acknowledgement, replacement.acknowledgement);
        assert_eq!(ack.sequence, replacement.sequence);
        assert_eq!(ack.flags, TcpFlags::ACK);
        assert!(ack.payload.is_empty());
    }

    /// A burst of out-of-order segments leaves three duplicate ACKs on
    /// the wire, so the peer fast-retransmits the hole.
    ///
    /// Two things used to collapse the burst into one frame: the socket
    /// recorded a single pending-ACK flag, and the outbound queue folded
    /// a queued ACK into any later one carrying the same acknowledgement.
    /// A peer without SACK then saw at most one duplicate, never reached
    /// the three-duplicate threshold, and waited out its retransmission
    /// timer instead — the 1.4–1.9 s stalls behind the aarch64 bench
    /// lane's `tcp-throughput` read timeout.
    #[test]
    fn an_out_of_order_burst_leaves_duplicate_acks_on_the_wire() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, _socket) = established_tcp_stack(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let payload = [0u8; 100];

        let deliver = |stack: &mut Stack, sequence: u32, now: u64| {
            let (segment, len) = tcp_segment_with_payload(
                peer,
                local,
                TcpHeader {
                    source_port: 80,
                    destination_port: 49152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                },
                &payload,
            );
            stack
                .receive_tcp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    &Bytes::copy_from_slice(&segment[..len]),
                    RxFrameOffload::none(),
                    StackInstant::from_nanos(now),
                )
                .expect("test TCP segment should be accepted");
        };

        // In-order data, acknowledged on its own drive: this is the
        // cumulative acknowledgement the duplicates repeat.
        deliver(&mut stack, 101, 2);
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("cumulative ACK should be queued");
        while stack.take_outbound().is_some() {}

        // One received burst: the segment at 201 is lost and everything
        // behind it arrives before the stack is driven again, exactly as
        // the packet pump drains a receive batch.
        for index in 0..4u32 {
            deliver(&mut stack, 301 + index * 100, 3 + u64::from(index));
        }
        stack
            .drive_tcp(StackInstant::from_nanos(7))
            .expect("duplicate ACKs should be queued");

        let mut duplicates = 0;
        while let Some(frame) = stack.take_outbound() {
            let ethernet =
                EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
            let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
            let ack = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
            assert_eq!(ack.acknowledgement, 201);
            assert!(ack.payload.is_empty());
            duplicates += 1;
        }
        assert!(
            duplicates >= 3,
            "an out-of-order burst must leave at least three duplicate ACKs, got {duplicates}"
        );
    }

    #[test]
    fn sack_acks_with_timestamps_stay_well_formed_on_the_wire() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let setup_stack = || {
            let mut stack = Stack::new(StackConfig::new(
                LOCAL_MAC,
                crate::ETHERNET_FRAME_BYTES,
                TEST_SECRET,
            ));
            stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(peer),
                mac: PEER_MAC,
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
            let _socket = stack
                .open_tcp_connect(
                    TcpEndpoint {
                        address: IpAddress::Ipv4(local),
                        port: 49152,
                    },
                    TcpEndpoint {
                        address: IpAddress::Ipv4(peer),
                        port: 80,
                    },
                    7,
                )
                .expect("test TCP connect should allocate a socket");
            stack
                .drive_tcp(StackInstant::from_nanos(1))
                .expect("SYN should be queued");
            let _ = stack.take_outbound().expect("SYN frame should be queued");

            let mut syn_ack = [0u8; 64];
            let syn_ack_len = TcpPacket::encode_with_options(
                &mut syn_ack,
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                TcpHeader {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 100,
                    acknowledgement: 8,
                    flags: TcpFlags::SYN.union(TcpFlags::ACK),
                    window_size: u16::MAX,
                },
                TcpHeaderOptions::empty()
                    .with_sack_permitted()
                    .with_timestamp(TcpTimestampOption {
                        value: 19,
                        echo_reply: 0,
                    }),
                &[],
                TransportChecksum::Software,
            )
            .expect("SYN-ACK with SACK and timestamp should encode");
            stack
                .receive_tcp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                    RxFrameOffload::none(),
                    StackInstant::from_nanos(2),
                )
                .expect("SYN-ACK should be accepted");
            stack
                .drive_tcp(StackInstant::from_nanos(2))
                .expect("handshake ACK should be queued");
            while stack.take_outbound().is_some() {}
            stack
        };

        let deliver = |stack: &mut Stack, sequence: u32, payload: &[u8], now: u64| {
            let (segment, len) = tcp_segment_with_payload(
                peer,
                local,
                TcpHeader {
                    source_port: 80,
                    destination_port: 49152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                },
                payload,
            );
            stack
                .receive_tcp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    &Bytes::copy_from_slice(&segment[..len]),
                    RxFrameOffload::none(),
                    StackInstant::from_nanos(now),
                )
                .expect("test TCP segment should be accepted");
        };

        // Case 1: one hole [101..201] followed by four contiguous segments -> one SACK block.
        let mut contiguous_stack = setup_stack();
        let chunk = [0xabu8; 100];
        for index in 0..4u32 {
            deliver(
                &mut contiguous_stack,
                201 + index * 100,
                &chunk,
                10 + u64::from(index),
            );
        }
        contiguous_stack
            .drive_tcp(StackInstant::from_nanos(20))
            .expect("coalesced SACK ACKs should be queued");
        let mut contiguous_acks = 0;
        while let Some(frame) = contiguous_stack.take_outbound() {
            let ethernet =
                EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
            let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
            let data_offset_words = ipv4.payload[12] >> 4;
            assert!((5..=15).contains(&data_offset_words));
            let ack = TcpPacket::parse(ipv4.payload).expect("TCP ACK should parse");
            assert_eq!(ack.acknowledgement, 101);
            assert!(ack.options.timestamp().is_some());
            assert_eq!(
                ack.options.sack_blocks().as_slice(),
                &[TcpSackBlock {
                    left_edge: 201,
                    right_edge: 601,
                }]
            );
            contiguous_acks += 1;
        }
        assert!(contiguous_acks >= 1);

        // Case 2: four separate holes -> three SACK blocks, most recent first.
        let mut multi_hole_stack = setup_stack();
        for (index, sequence) in [201u32, 401, 601, 801].into_iter().enumerate() {
            deliver(&mut multi_hole_stack, sequence, &chunk, 10 + index as u64);
        }
        multi_hole_stack
            .drive_tcp(StackInstant::from_nanos(20))
            .expect("three-block SACK ACKs should be queued");
        let mut multi_hole_acks = 0;
        while let Some(frame) = multi_hole_stack.take_outbound() {
            let ethernet =
                EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
            let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
            let data_offset_words = ipv4.payload[12] >> 4;
            assert!((5..=15).contains(&data_offset_words));
            let ack = TcpPacket::parse(ipv4.payload).expect("TCP ACK should parse");
            assert_eq!(ack.acknowledgement, 101);
            assert!(ack.options.timestamp().is_some());
            assert_eq!(
                ack.options.sack_blocks().as_slice(),
                &[
                    TcpSackBlock {
                        left_edge: 801,
                        right_edge: 901,
                    },
                    TcpSackBlock {
                        left_edge: 601,
                        right_edge: 701,
                    },
                    TcpSackBlock {
                        left_edge: 401,
                        right_edge: 501,
                    },
                ]
            );
            multi_hole_acks += 1;
        }
        assert!(multi_hole_acks >= 1);
    }

    #[test]
    fn queued_tcp_ack_with_different_sequence_is_not_replaced() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });

        let queued = TcpHeader {
            source_port: 49152,
            destination_port: 80,
            sequence: 8,
            acknowledgement: 100,
            flags: TcpFlags::ACK,
            window_size: u16::MAX,
        };
        let next_sequence = TcpHeader {
            sequence: 9,
            acknowledgement: 200,
            ..queued
        };
        assert!(
            queue_tcp_ipv4_segment(
                &mut stack,
                local,
                peer,
                TcpEgress {
                    header: queued,
                    options: TcpHeaderOptions::empty(),
                    payload: TcpTxPayload::Flat(&[]),
                    hop_limit: crate::DEFAULT_HOP_LIMIT,
                },
                1,
                StackInstant::from_nanos(1),
            )
            .expect("first ACK should queue")
        );
        assert!(
            queue_tcp_ipv4_segment(
                &mut stack,
                local,
                peer,
                TcpEgress {
                    header: next_sequence,
                    options: TcpHeaderOptions::empty(),
                    payload: TcpTxPayload::Flat(&[]),
                    hop_limit: crate::DEFAULT_HOP_LIMIT,
                },
                2,
                StackInstant::from_nanos(2),
            )
            .expect("different sequence ACK should queue")
        );

        let first = stack
            .take_outbound()
            .expect("first ACK frame should remain queued");
        let second = stack
            .take_outbound()
            .expect("second ACK frame should remain queued");
        assert!(stack.take_outbound().is_none());
        let first = EthernetFrame::parse(first.as_slice()).expect("Ethernet frame should parse");
        let first = Ipv4Packet::parse(first.payload).expect("IPv4 packet should parse");
        let first = TcpPacket::parse(first.payload).expect("TCP packet should parse");
        let second = EthernetFrame::parse(second.as_slice()).expect("Ethernet frame should parse");
        let second = Ipv4Packet::parse(second.payload).expect("IPv4 packet should parse");
        let second = TcpPacket::parse(second.payload).expect("TCP packet should parse");
        assert_eq!(first.sequence, queued.sequence);
        assert_eq!(second.sequence, next_sequence.sequence);
    }

    /// The sequence number a listener's SYN-ACK carries for a SYN from
    /// `peer:49152` to `local:8080` arriving at `now` nanoseconds, on a
    /// stack keyed with `secret`.
    fn passive_open_sequence(secret: StackSecret, now: u64) -> u32 {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            secret,
        ));
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("wildcard TCP listener should allocate");
        drive_passive_open_to_syn_ack(&mut stack, peer, local, 49152, now).sequence
    }

    #[test]
    fn passive_open_sequence_is_the_keyed_function_of_the_four_tuple() {
        let now = 8_000_000;
        let local = TcpEndpoint {
            address: IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 10])),
            port: 8080,
        };
        let remote = TcpEndpoint {
            address: IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 20])),
            port: 49152,
        };
        let stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));

        assert_eq!(
            passive_open_sequence(TEST_SECRET, now),
            stack.tcp_initial_sequence(local, remote, StackInstant::from_nanos(now)),
            "the passive open and the active open share one function"
        );
    }

    #[test]
    fn passive_open_sequence_depends_on_the_secret() {
        let now = 8_000_000;
        let other = StackSecret::from_bytes([0xa5; 16]);
        assert_ne!(
            passive_open_sequence(TEST_SECRET, now),
            passive_open_sequence(other, now),
            "two boots must not agree on a flow's sequence number"
        );
        // What the stack derived before the secret existed: the clock and
        // the two ports, which anyone on the path can compute.
        let unkeyed = (now as u32).wrapping_add(8080).wrapping_add(49152);
        assert_ne!(passive_open_sequence(TEST_SECRET, now), unkeyed);
        assert_ne!(passive_open_sequence(other, now), unkeyed);
    }

    #[test]
    fn passive_open_sequence_advances_with_the_clock() {
        let early = passive_open_sequence(TEST_SECRET, 4_000);
        let late = passive_open_sequence(TEST_SECRET, 4_004_000);
        assert_eq!(
            late.wrapping_sub(early),
            1_000,
            "RFC 6528 clock term ticks once per four microseconds"
        );
    }

    #[test]
    fn tcp_connect_rejects_duplicate_four_tuple() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let local = TcpEndpoint {
            address: IpAddress::Ipv4(local),
            port: 49152,
        };
        let remote = TcpEndpoint {
            address: IpAddress::Ipv4(peer),
            port: 80,
        };

        stack
            .open_tcp_connect(local, remote, 7)
            .expect("first TCP connect should allocate");

        assert_eq!(
            stack.open_tcp_connect(local, remote, 9),
            Err(StackError::AddressInUse)
        );
    }

    #[test]
    fn tcp_listen_rejects_overlapping_address_sets() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));

        stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("wildcard TCP listener should allocate");

        assert_eq!(
            stack.open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG
            ),
            Err(StackError::AddressInUse)
        );
    }

    #[test]
    fn tcp_connect_rejects_listener_address_overlap() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));

        stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 49152,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("wildcard TCP listener should allocate");

        assert_eq!(
            stack.open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            ),
            Err(StackError::AddressInUse)
        );
    }

    #[test]
    fn tcp_receive_rejects_bad_checksum() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket, _, _) = open_pending_tcp_connect_stack(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let (mut syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        syn_ack[16] ^= 0x80;

        assert_eq!(
            stack.receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            ),
            Err(StackError::MalformedPacket)
        );
        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Pending)
        );
    }

    /// A device that reports it validated the checksum is believed even
    /// when the checksum on the wire is wrong: the frame it validated is
    /// the one it delivered, and the bytes it handed over are the ones
    /// it summed.
    #[test]
    fn tcp_receive_trusts_a_device_validated_frame() {
        let config = StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
            .with_rx_checksum_offload(RxChecksumOffload::new(false, true, false));
        let (mut stack, socket, local, peer) = open_pending_tcp_connect_stack(config);
        let (mut syn_ack, syn_ack_len) = corrupt_tcp_syn_ack(peer, local);

        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::validated(),
                StackInstant::from_nanos(1),
            )
            .expect("TCP checksum-offloaded SYN-ACK should be accepted");
        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Connected)
        );
        let _ = &mut syn_ack;
    }

    /// The negotiated capability alone proves nothing: a device that can
    /// validate checksums still delivers frames it did not validate, and
    /// those are verified in software like any other.
    #[test]
    fn tcp_receive_verifies_a_frame_the_device_did_not_validate() {
        let config = StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
            .with_rx_checksum_offload(RxChecksumOffload::new(false, true, false));
        let (mut stack, socket, local, peer) = open_pending_tcp_connect_stack(config);
        let (syn_ack, syn_ack_len) = corrupt_tcp_syn_ack(peer, local);

        assert_eq!(
            stack.receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            ),
            Err(StackError::MalformedPacket)
        );
        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Pending)
        );
    }

    /// A frame carrying an unfinished partial checksum is completed by
    /// the stack: the sender left the pseudo-header sum in the checksum
    /// field, which is exactly what this stack's own transmit offload
    /// path writes, so the completion succeeds and the segment is
    /// delivered even though a software verification would reject it.
    #[test]
    fn tcp_receive_completes_a_partial_checksum_frame() {
        let config = StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
            .with_rx_checksum_offload(RxChecksumOffload::new(false, true, false));
        let (mut stack, socket, local, peer) = open_pending_tcp_connect_stack(config);
        let (mut syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        let partial = crate::tcp_pseudo_header_checksum(
            IpAddress::Ipv4(peer),
            IpAddress::Ipv4(local),
            syn_ack_len,
        );
        syn_ack[16..18].copy_from_slice(&partial.to_be_bytes());
        assert!(
            !crate::tcp_checksum_valid(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &syn_ack[..syn_ack_len],
            ),
            "a partial checksum must not pass software verification"
        );

        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::partial(0, 16),
                StackInstant::from_nanos(1),
            )
            .expect("a completed partial checksum should be accepted");
        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Connected)
        );
    }

    /// A partial report whose stored sum does not match the packet the
    /// stack parsed completes to a checksum the segment does not carry,
    /// and the frame is dropped.
    #[test]
    fn tcp_receive_drops_an_inconsistent_partial_checksum_frame() {
        let config = StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
            .with_rx_checksum_offload(RxChecksumOffload::new(false, true, false));
        let (mut stack, socket, local, peer) = open_pending_tcp_connect_stack(config);
        let (mut syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        // The pseudo-header sum of a longer segment than the one that
        // actually arrived: a truncated or mis-framed delivery.
        let partial = crate::tcp_pseudo_header_checksum(
            IpAddress::Ipv4(peer),
            IpAddress::Ipv4(local),
            syn_ack_len + 8,
        );
        syn_ack[16..18].copy_from_slice(&partial.to_be_bytes());

        assert_eq!(
            stack.receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::partial(0, 16),
                StackInstant::from_nanos(1),
            ),
            Err(StackError::MalformedPacket)
        );
        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Pending)
        );
    }

    /// A device with large receive offload coalesces several wire
    /// segments into one frame, so the receive path has to take a TCP
    /// segment far larger than the path MTU. Nothing between the
    /// Ethernet parser and the socket receive queue may cap a segment at
    /// the interface frame size: the coalesced frame is one segment, and
    /// its length is bounded by the receive window, not by the MTU.
    #[test]
    fn tcp_receive_accepts_a_coalesced_large_receive_segment() {
        const COALESCED_PAYLOAD_BYTES: usize = 16 * 1024;
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);
        let payload = alloc::vec![0xa5_u8; COALESCED_PAYLOAD_BYTES];
        let frame = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            &payload,
        );
        assert!(
            frame.len() > crate::ETHERNET_FRAME_BYTES,
            "a coalesced frame must exceed the interface frame size for this test to mean anything"
        );

        stack
            .receive_rx_frame(
                RxFrame::with_offload(
                    Bytes::from(frame),
                    RxFrameOffload {
                        checksum: RxChecksumReport::Validated,
                        large_receive_segment_bytes: Some(1460),
                        flow_hash: None,
                    },
                ),
                StackInstant::from_nanos(2),
            )
            .expect("a coalesced large receive frame should be accepted");

        let TcpReadState::Data(received) = stack
            .tcp_read(socket, COALESCED_PAYLOAD_BYTES, StackInstant::from_nanos(3))
            .expect("TCP socket should still exist")
        else {
            panic!("the coalesced segment payload should be readable");
        };
        assert_eq!(received.len(), COALESCED_PAYLOAD_BYTES);
        assert!(received.iter().all(|byte| *byte == 0xa5));
    }

    /// Encodes one Ethernet/IPv4/TCP frame of any length, for segments
    /// that do not fit the fixed interface frame buffer.
    fn ipv4_tcp_frame(
        source: Ipv4Address,
        destination: Ipv4Address,
        header: TcpHeader,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = alloc::vec![
            0_u8;
            EthernetFrame::HEADER_LEN
                + Ipv4Packet::MIN_HEADER_LEN
                + TcpPacket::MIN_HEADER_LEN
                + payload.len()
        ];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv4)
                .expect("test Ethernet header should fit");
        offset += Ipv4Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            crate::IpProtocol::Tcp,
            TcpPacket::MIN_HEADER_LEN + payload.len(),
            7,
            64,
        )
        .expect("test IPv4 header should fit");
        offset += TcpPacket::encode(
            &mut frame[offset..],
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            header,
            payload,
            TransportChecksum::Software,
        )
        .expect("test TCP segment should fit");
        frame.truncate(offset);
        frame
    }

    fn corrupt_tcp_syn_ack(
        peer: Ipv4Address,
        local: Ipv4Address,
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let (mut syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        syn_ack[16] ^= 0x80;
        (syn_ack, syn_ack_len)
    }

    #[test]
    fn tcp_connect_unacceptable_syn_ack_queues_reset_and_stays_pending() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 9,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );

        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("unacceptable SYN-ACK should be handled");

        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Pending)
        );
        let frame = stack.take_outbound().expect("RST frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let reset = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert_eq!(reset.source_port, 49152);
        assert_eq!(reset.destination_port, 80);
        assert_eq!(reset.sequence, 9);
        assert_eq!(reset.acknowledgement, 0);
        assert_eq!(reset.flags, TcpFlags::RST);
    }

    #[test]
    fn tcp_connect_resets_stale_ack_then_retransmits_syn_and_establishes() {
        let config = StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET);
        let (mut stack, socket, local, peer) = open_pending_tcp_connect_stack(config);
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        stack
            .drive_tcp(StackInstant::from_nanos(0))
            .expect("initial SYN should be queued");
        assert!(stack.take_outbound().is_some());

        let stale = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 9,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            &[],
        );
        stack
            .receive_frame(&stale, StackInstant::from_nanos(1))
            .expect("stale ACK should be handled");
        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Pending)
        );
        let frame = stack.take_outbound().expect("stale ACK must queue RST");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet");
        let reset = TcpPacket::parse(ipv4.payload).expect("TCP reset");
        assert_eq!(reset.sequence, 9);
        assert_eq!(reset.acknowledgement, 0);
        assert_eq!(reset.flags, TcpFlags::RST);
        assert!(crate::tcp_checksum_valid(
            IpAddress::Ipv4(local),
            IpAddress::Ipv4(peer),
            ipv4.payload,
        ));

        let retry_at = StackInstant::from_nanos(crate::tcp::TCP_INITIAL_RTO_NANOS);
        stack.drive_tcp(retry_at).expect("SYN should retransmit");
        let frame = stack.take_outbound().expect("retransmitted SYN");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet");
        let syn = TcpPacket::parse(ipv4.payload).expect("TCP SYN");
        assert_eq!(syn.sequence, 7);
        assert_eq!(syn.flags, TcpFlags::SYN);
        let syn_ack = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 200,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
            &[],
        );
        stack
            .receive_frame(&syn_ack, retry_at)
            .expect("fresh SYN-ACK should establish");
        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Connected)
        );
    }

    #[test]
    fn ipv4_icmp_port_unreachable_closes_pending_tcp_connect() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let local_endpoint = TcpEndpoint {
            address: IpAddress::Ipv4(local),
            port: 49152,
        };
        let remote_endpoint = TcpEndpoint {
            address: IpAddress::Ipv4(peer),
            port: 80,
        };
        let socket = stack
            .open_tcp_connect(local_endpoint, remote_endpoint, 7)
            .expect("test TCP connect should allocate a socket");
        let (icmp, icmp_len) = ipv4_icmp_port_unreachable_for_tcp(
            router,
            local,
            local,
            peer,
            TcpHeader {
                source_port: 49152,
                destination_port: 80,
                sequence: 7,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
        );

        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(1))
            .expect("ICMPv4 unreachable should be handled");

        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Closed(
                TcpConnectTerminalError::RemotePortUnreachable
            ))
        );
    }

    #[test]
    fn ipv4_icmp_host_unreachable_closes_pending_tcp_connect() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let local_endpoint = TcpEndpoint {
            address: IpAddress::Ipv4(local),
            port: 49152,
        };
        let remote_endpoint = TcpEndpoint {
            address: IpAddress::Ipv4(peer),
            port: 80,
        };
        let socket = stack
            .open_tcp_connect(local_endpoint, remote_endpoint, 7)
            .expect("test TCP connect should allocate a socket");
        let (icmp, icmp_len) = ipv4_icmp_unreachable_for_tcp(
            router,
            local,
            local,
            peer,
            TcpHeader {
                source_port: 49152,
                destination_port: 80,
                sequence: 7,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
            Icmpv4DestinationUnreachableCode::Host,
        );

        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(1))
            .expect("ICMPv4 host-unreachable should be handled");

        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Closed(
                TcpConnectTerminalError::RemoteHostUnreachable
            ))
        );
    }

    #[test]
    fn tcp_rst_during_connect_survives_drive_as_terminal_error() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (rst, rst_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::RST.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );

        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&rst[..rst_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("RST should close pending connect");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("closed terminal connect should survive TCP drive");

        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Closed(TcpConnectTerminalError::Closed))
        );
    }

    #[test]
    fn icmp_unreachable_quoting_a_sequence_outside_the_syn_leaves_connect_pending() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");

        // The ports match the live connect; the sequence number is one an
        // off-path sender, who never saw the SYN, would have to guess.
        for forged_sequence in [6, 8, 0x8000_0007] {
            let (icmp, icmp_len) = ipv4_icmp_port_unreachable_for_tcp(
                router,
                local,
                local,
                peer,
                TcpHeader {
                    source_port: 49152,
                    destination_port: 80,
                    sequence: forged_sequence,
                    acknowledgement: 0,
                    flags: TcpFlags::SYN,
                    window_size: u16::MAX,
                },
            );
            stack
                .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(1))
                .expect("ICMPv4 unreachable should be handled");
        }

        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Pending)
        );
    }

    #[test]
    fn ipv4_fragmentation_needed_for_an_address_pair_no_socket_owns_is_ignored() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let key = PathMtuKey::new(IpAddress::Ipv4(local), IpAddress::Ipv4(peer));
        let (quoted_udp, quoted_udp_len) = ipv4_udp_frame(local, 49152, peer, 53, b"payload");
        let (udp_icmp, udp_icmp_len) = ipv4_icmp_unreachable_for_udp_frame(
            router,
            local,
            &quoted_udp[..quoted_udp_len],
            Icmpv4DestinationUnreachableCode::FragmentationNeeded { next_hop_mtu: 576 },
        );
        let (tcp_icmp, tcp_icmp_len) = ipv4_icmp_unreachable_for_tcp(
            router,
            local,
            local,
            peer,
            TcpHeader {
                source_port: 49152,
                destination_port: 80,
                sequence: 8,
                acknowledgement: 0,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            Icmpv4DestinationUnreachableCode::FragmentationNeeded { next_hop_mtu: 576 },
        );

        for (icmp, icmp_len) in [(udp_icmp, udp_icmp_len), (tcp_icmp, tcp_icmp_len)] {
            stack
                .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(1))
                .expect("ICMPv4 fragmentation-needed should be handled");
        }

        assert_eq!(stack.path_mtu.get(key, StackInstant::from_nanos(1)), None);
    }

    #[test]
    fn ipv4_fragmentation_needed_quoting_a_sequence_not_in_flight_is_ignored() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let _socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (icmp, icmp_len) = ipv4_icmp_unreachable_for_tcp(
            router,
            local,
            local,
            peer,
            TcpHeader {
                source_port: 49152,
                destination_port: 80,
                sequence: 5000,
                acknowledgement: 0,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            Icmpv4DestinationUnreachableCode::FragmentationNeeded { next_hop_mtu: 576 },
        );

        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(1))
            .expect("ICMPv4 fragmentation-needed should be handled");

        assert_eq!(
            stack.path_mtu.get(
                PathMtuKey::new(IpAddress::Ipv4(local), IpAddress::Ipv4(peer)),
                StackInstant::from_nanos(1),
            ),
            None
        );
    }

    #[test]
    fn ipv6_packet_too_big_for_an_address_pair_no_socket_owns_is_ignored() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let router = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        let (quoted, quoted_len) = ipv6_udp_frame(local, 49152, peer, 53, b"payload");
        let (icmp, icmp_len) =
            ipv6_icmp_packet_too_big_for_frame(router, local, &quoted[..quoted_len], 1280);

        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(1))
            .expect("ICMPv6 Packet Too Big should be handled");

        assert_eq!(
            stack.path_mtu.get(
                PathMtuKey::new(IpAddress::Ipv6(local), IpAddress::Ipv6(peer)),
                StackInstant::from_nanos(1),
            ),
            None
        );
    }

    #[test]
    fn fragmentation_needed_quoting_an_outstanding_echo_request_lowers_the_path_mtu() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let key = PathMtuKey::new(IpAddress::Ipv4(local), IpAddress::Ipv4(peer));
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let sent = stack
            .send_icmp_echo_request(
                IpAddress::Ipv4(peer),
                7,
                1,
                &[0x5a; 64],
                3,
                StackInstant::from_nanos(1),
            )
            .expect("echo request should be queued");
        assert_eq!(sent, 64);
        let request = stack
            .take_outbound()
            .expect("echo request should be queued");
        // The same request with another sequence number: what a sender
        // that never saw the real one would have to guess.
        let mut forged = [0u8; crate::ETHERNET_FRAME_BYTES];
        let request_len = request.as_slice().len();
        forged[..request_len].copy_from_slice(request.as_slice());
        let sequence_offset =
            EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN + Icmpv4Packet::HEADER_LEN - 1;
        forged[sequence_offset] ^= 0x80;
        let fragmentation_needed =
            Icmpv4DestinationUnreachableCode::FragmentationNeeded { next_hop_mtu: 576 };

        let (icmp, icmp_len) = ipv4_icmp_unreachable_for_udp_frame(
            router,
            local,
            &forged[..request_len],
            fragmentation_needed,
        );
        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(2))
            .expect("ICMPv4 fragmentation-needed should be handled");
        assert_eq!(stack.path_mtu.get(key, StackInstant::from_nanos(2)), None);

        let (icmp, icmp_len) = ipv4_icmp_unreachable_for_udp_frame(
            router,
            local,
            request.as_slice(),
            fragmentation_needed,
        );
        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(3))
            .expect("ICMPv4 fragmentation-needed should be handled");
        assert_eq!(
            stack.path_mtu.get(key, StackInstant::from_nanos(3)),
            Some(576)
        );
    }

    #[test]
    fn packet_too_big_quoting_an_outstanding_echo_request_lowers_the_path_mtu() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let router = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let key = PathMtuKey::new(IpAddress::Ipv6(local), IpAddress::Ipv6(peer));
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let sent = stack
            .send_icmp_echo_request(
                IpAddress::Ipv6(peer),
                7,
                1,
                &[0x5a; 64],
                0,
                StackInstant::from_nanos(1),
            )
            .expect("echo request should be queued");
        assert_eq!(sent, 64);
        let request = stack
            .take_outbound()
            .expect("echo request should be queued");
        let mut forged = [0u8; crate::ETHERNET_FRAME_BYTES];
        let request_len = request.as_slice().len();
        forged[..request_len].copy_from_slice(request.as_slice());
        let sequence_offset =
            EthernetFrame::HEADER_LEN + Ipv6Packet::HEADER_LEN + Icmpv6Packet::ECHO_HEADER_LEN - 1;
        forged[sequence_offset] ^= 0x80;

        let (icmp, icmp_len) =
            ipv6_icmp_packet_too_big_for_frame(router, local, &forged[..request_len], 1280);
        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(2))
            .expect("ICMPv6 Packet Too Big should be handled");
        assert_eq!(stack.path_mtu.get(key, StackInstant::from_nanos(2)), None);

        let (icmp, icmp_len) =
            ipv6_icmp_packet_too_big_for_frame(router, local, request.as_slice(), 1280);
        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(3))
            .expect("ICMPv6 Packet Too Big should be handled");
        assert_eq!(
            stack.path_mtu.get(key, StackInstant::from_nanos(3)),
            Some(1280)
        );
    }

    /// A stack with one resolved peer, for the echo exchange tests, in
    /// either address family.
    struct EchoFixture {
        stack: Stack,
        local: IpAddress,
        peer: IpAddress,
    }

    impl EchoFixture {
        fn new(local: IpAddress, peer: IpAddress) -> Self {
            let mut stack = Stack::new(StackConfig::new(
                LOCAL_MAC,
                crate::ETHERNET_FRAME_BYTES,
                TEST_SECRET,
            ));
            match local {
                IpAddress::Ipv4(local) => stack
                    .add_ipv4_address(Ipv4Cidr::new(local, 24))
                    .expect("test address should be accepted"),
                IpAddress::Ipv6(local) => stack
                    .add_ipv6_address(Ipv6Cidr::new(local, 64))
                    .expect("test address should be accepted"),
            }
            stack.learn_neighbor(NeighborEntry {
                ip: peer,
                mac: PEER_MAC,
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
            Self { stack, local, peer }
        }

        /// One fixture per address family, boxed because a `Stack` is
        /// large and two of them by value overflow a test thread's stack.
        fn both() -> [Box<Self>; 2] {
            [
                Box::new(Self::new(
                    IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 10])),
                    IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 20])),
                )),
                Box::new(Self::new(
                    IpAddress::Ipv6(Ipv6Address::new([
                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                    ])),
                    IpAddress::Ipv6(Ipv6Address::new([
                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
                    ])),
                )),
            ]
        }

        fn key(&self, identifier: u16, sequence: u16) -> IcmpEchoKey {
            IcmpEchoKey {
                destination: self.peer,
                identifier,
                sequence,
            }
        }

        fn send_request(&mut self, identifier: u16, sequence: u16, payload: &[u8]) {
            let sent = self
                .stack
                .send_icmp_echo_request(
                    self.peer,
                    identifier,
                    sequence,
                    payload,
                    1,
                    StackInstant::from_nanos(1),
                )
                .expect("echo request should be queued");
            assert_eq!(sent, payload.len());
            self.stack
                .take_outbound()
                .expect("echo request frame should be queued");
        }

        /// Delivers an echo reply from the peer, as the link would.
        fn receive_reply(&mut self, identifier: u16, sequence: u16, payload: &[u8]) {
            let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
            let icmp_len = Icmpv4Packet::HEADER_LEN + payload.len();
            let mut offset = match (self.peer, self.local) {
                (IpAddress::Ipv4(peer), IpAddress::Ipv4(local)) => {
                    let mut offset = EthernetFrame::encode_header(
                        &mut frame,
                        LOCAL_MAC,
                        PEER_MAC,
                        EthernetProtocol::Ipv4,
                    )
                    .expect("test Ethernet header should fit");
                    offset += Ipv4Packet::encode_header(
                        &mut frame[offset..],
                        peer,
                        local,
                        crate::IpProtocol::Icmp,
                        icmp_len,
                        1,
                        64,
                    )
                    .expect("test IPv4 header should fit");
                    offset
                }
                (IpAddress::Ipv6(peer), IpAddress::Ipv6(local)) => {
                    let mut offset = EthernetFrame::encode_header(
                        &mut frame,
                        LOCAL_MAC,
                        PEER_MAC,
                        EthernetProtocol::Ipv6,
                    )
                    .expect("test Ethernet header should fit");
                    offset += Ipv6Packet::encode_header(
                        &mut frame[offset..],
                        peer,
                        local,
                        crate::IpProtocol::Icmpv6,
                        icmp_len,
                        64,
                    )
                    .expect("test IPv6 header should fit");
                    offset
                }
                _ => panic!("fixture addresses share one family"),
            };
            // Echo reply: type 0 (ICMPv4) or 129 (ICMPv6), code 0, then
            // the identifier, sequence and the data the request carried.
            let icmp = &mut frame[offset..offset + icmp_len];
            icmp.fill(0);
            icmp[4..6].copy_from_slice(&identifier.to_be_bytes());
            icmp[6..8].copy_from_slice(&sequence.to_be_bytes());
            icmp[Icmpv4Packet::HEADER_LEN..].copy_from_slice(payload);
            let checksum = match (self.peer, self.local) {
                (IpAddress::Ipv6(peer), IpAddress::Ipv6(local)) => {
                    icmp[0] = 129;
                    crate::icmpv6_checksum(peer, local, icmp)
                }
                _ => crate::internet_checksum(icmp),
            };
            icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
            offset += icmp_len;
            self.stack
                .receive_frame(&frame[..offset], StackInstant::from_nanos(2))
                .expect("the echo reply should be accepted");
        }
    }

    #[test]
    fn an_echo_reply_with_no_outstanding_request_is_not_banked() {
        for mut fixture in EchoFixture::both() {
            let key = fixture.key(7, 1);
            fixture.receive_reply(7, 1, &[0x5a; 56]);
            assert_eq!(fixture.stack.take_icmp_echo_reply(key), None);
        }
    }

    #[test]
    fn an_echo_reply_that_arrives_before_its_request_is_not_claimed_by_it() {
        for mut fixture in EchoFixture::both() {
            let key = fixture.key(7, 1);
            let payload = [0x5a; 56];
            fixture.receive_reply(7, 1, &payload);
            fixture.send_request(7, 1, &payload);
            assert_eq!(
                fixture.stack.take_icmp_echo_reply(key),
                None,
                "a reply that predates the request does not answer it"
            );
            // The request is still outstanding and its own reply works.
            fixture.receive_reply(7, 1, &payload);
            assert!(fixture.stack.take_icmp_echo_reply(key).is_some());
        }
    }

    #[test]
    fn an_echo_reply_with_other_data_is_not_banked_and_leaves_the_request_outstanding() {
        for mut fixture in EchoFixture::both() {
            let key = fixture.key(7, 1);
            let payload = [0x5a; 56];
            fixture.send_request(7, 1, &payload);
            let mut altered = payload;
            altered[55] ^= 1;
            fixture.receive_reply(7, 1, &altered);
            fixture.receive_reply(7, 1, &payload[..55]);
            fixture.receive_reply(7, 1, &[0x5a; 57]);
            assert_eq!(fixture.stack.take_icmp_echo_reply(key), None);

            fixture.receive_reply(7, 1, &payload);
            let reply = fixture
                .stack
                .take_icmp_echo_reply(key)
                .expect("the genuine reply is still accepted");
            assert_eq!(reply.key, key);
            assert_eq!(usize::from(reply.payload_bytes), payload.len());
        }
    }

    #[test]
    fn an_echo_reply_answers_its_request_once() {
        for mut fixture in EchoFixture::both() {
            let key = fixture.key(7, 1);
            let payload = [0x5a; 56];
            fixture.send_request(7, 1, &payload);
            fixture.receive_reply(7, 1, &payload);
            // A repeated reply finds no request left to answer.
            fixture.receive_reply(7, 1, &payload);
            let reply = fixture
                .stack
                .take_icmp_echo_reply(key)
                .expect("the matching reply is claimable");
            assert_eq!(reply.key, key);
            assert_eq!(usize::from(reply.payload_bytes), payload.len());
            assert_eq!(fixture.stack.take_icmp_echo_reply(key), None);
            fixture.receive_reply(7, 1, &payload);
            assert_eq!(fixture.stack.take_icmp_echo_reply(key), None);
        }
    }

    #[test]
    fn an_echo_reply_for_another_peer_identifier_or_sequence_is_not_banked() {
        for mut fixture in EchoFixture::both() {
            let key = fixture.key(7, 1);
            let payload = [0x5a; 56];
            fixture.send_request(7, 1, &payload);
            fixture.receive_reply(8, 1, &payload);
            fixture.receive_reply(7, 2, &payload);
            assert_eq!(fixture.stack.take_icmp_echo_reply(key), None);
        }
    }

    #[test]
    fn the_oldest_echo_exchange_is_forgotten_once_the_table_is_full() {
        for mut fixture in EchoFixture::both() {
            let payload = [0x5a; 16];
            let first = u16::try_from(MAX_ICMP_ECHO_EXCHANGES).unwrap() + 1;
            for sequence in 1..=first {
                fixture.send_request(7, sequence, &payload);
            }
            fixture.receive_reply(7, 1, &payload);
            assert_eq!(fixture.stack.take_icmp_echo_reply(fixture.key(7, 1)), None);
            fixture.receive_reply(7, first, &payload);
            assert!(
                fixture
                    .stack
                    .take_icmp_echo_reply(fixture.key(7, first))
                    .is_some()
            );
        }
    }

    #[test]
    fn icmp_port_unreachable_does_not_close_established_tcp() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let local_endpoint = TcpEndpoint {
            address: IpAddress::Ipv4(local),
            port: 49152,
        };
        let remote_endpoint = TcpEndpoint {
            address: IpAddress::Ipv4(peer),
            port: 80,
        };
        let socket = stack
            .open_tcp_connect(local_endpoint, remote_endpoint, 7)
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");
        let (icmp, icmp_len) = ipv4_icmp_port_unreachable_for_tcp(
            router,
            local,
            local,
            peer,
            TcpHeader {
                source_port: 49152,
                destination_port: 80,
                sequence: 7,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
        );

        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(2))
            .expect("late ICMPv4 unreachable should be handled");

        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Connected)
        );
    }

    #[test]
    fn udp_open_rejects_overlapping_address_sets() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));

        stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");

        assert_eq!(
            stack.open_udp(UdpSocketBinding::exact(UdpEndpoint {
                address: IpAddress::Ipv4(local),
                port: 4040,
            })),
            Err(StackError::AddressInUse)
        );
        assert_eq!(
            stack.open_udp(UdpSocketBinding::connected(
                UdpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 4040,
                },
                UdpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 53,
                },
            )),
            Err(StackError::AddressInUse)
        );
    }

    #[test]
    fn udp_connected_sockets_demux_by_four_tuple() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let first_peer = Ipv4Address::new([192, 0, 2, 20]);
        let second_peer = Ipv4Address::new([192, 0, 2, 30]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let first = stack
            .open_udp(UdpSocketBinding::connected(
                UdpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 4040,
                },
                UdpEndpoint {
                    address: IpAddress::Ipv4(first_peer),
                    port: 53,
                },
            ))
            .expect("first connected UDP socket should bind");
        let second = stack
            .open_udp(UdpSocketBinding::connected(
                UdpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 4040,
                },
                UdpEndpoint {
                    address: IpAddress::Ipv4(second_peer),
                    port: 53,
                },
            ))
            .expect("second connected UDP socket should bind");

        let (second_datagram, second_len) = udp_datagram(second_peer, 53, local, 4040, b"second");
        let (first_datagram, first_len) = udp_datagram(first_peer, 53, local, 4040, b"first");

        assert!(
            stack
                .receive_udp(
                    IpAddress::Ipv4(second_peer),
                    IpAddress::Ipv4(local),
                    Bytes::copy_from_slice(&second_datagram[..second_len]),
                    RxFrameOffload::none(),
                )
                .expect("second UDP datagram should be accepted")
        );
        assert!(
            stack
                .receive_udp(
                    IpAddress::Ipv4(first_peer),
                    IpAddress::Ipv4(local),
                    Bytes::copy_from_slice(&first_datagram[..first_len]),
                    RxFrameOffload::none(),
                )
                .expect("first UDP datagram should be accepted")
        );

        let first_datagram = stack
            .take_udp(first)
            .expect("first UDP socket should exist")
            .expect("first UDP datagram should be queued");
        assert_eq!(first_datagram.bytes.as_ref(), b"first");
        let second_datagram = stack
            .take_udp(second)
            .expect("second UDP socket should exist")
            .expect("second UDP datagram should be queued");
        assert_eq!(second_datagram.bytes.as_ref(), b"second");
    }

    #[test]
    fn udp_exact_bindings_on_same_port_are_address_family_scoped() {
        let local_v4 = Ipv4Address::new([192, 0, 2, 10]);
        let peer_v4 = Ipv4Address::new([192, 0, 2, 20]);
        let local_v6 =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer_v6 =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let v4 = stack
            .open_udp(UdpSocketBinding::exact(UdpEndpoint {
                address: IpAddress::Ipv4(local_v4),
                port: 4040,
            }))
            .expect("IPv4 exact UDP socket should bind");
        let v6 = stack
            .open_udp(UdpSocketBinding::exact(UdpEndpoint {
                address: IpAddress::Ipv6(local_v6),
                port: 4040,
            }))
            .expect("IPv6 exact UDP socket should bind on the same port");

        let (v6_datagram, v6_len) = udp_datagram_v6(peer_v6, 53, local_v6, 4040, b"v6");
        let (v4_datagram, v4_len) = udp_datagram(peer_v4, 53, local_v4, 4040, b"v4");

        assert!(
            stack
                .receive_udp(
                    IpAddress::Ipv6(peer_v6),
                    IpAddress::Ipv6(local_v6),
                    Bytes::copy_from_slice(&v6_datagram[..v6_len]),
                    RxFrameOffload::none(),
                )
                .expect("IPv6 UDP datagram should be accepted")
        );
        assert!(
            stack
                .receive_udp(
                    IpAddress::Ipv4(peer_v4),
                    IpAddress::Ipv4(local_v4),
                    Bytes::copy_from_slice(&v4_datagram[..v4_len]),
                    RxFrameOffload::none(),
                )
                .expect("IPv4 UDP datagram should be accepted")
        );

        let v4_datagram = stack
            .take_udp(v4)
            .expect("IPv4 UDP socket should exist")
            .expect("IPv4 UDP datagram should be queued");
        assert_eq!(v4_datagram.bytes.as_ref(), b"v4");
        assert_eq!(v4_datagram.destination, IpAddress::Ipv4(local_v4));
        let v6_datagram = stack
            .take_udp(v6)
            .expect("IPv6 UDP socket should exist")
            .expect("IPv6 UDP datagram should be queued");
        assert_eq!(v6_datagram.bytes.as_ref(), b"v6");
        assert_eq!(v6_datagram.destination, IpAddress::Ipv6(local_v6));
    }

    #[test]
    fn udp_exact_ipv4_binding_does_not_accept_ipv6_datagram() {
        let local_v4 = Ipv4Address::new([192, 0, 2, 10]);
        let local_v6 =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer_v6 =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let socket = stack
            .open_udp(UdpSocketBinding::exact(UdpEndpoint {
                address: IpAddress::Ipv4(local_v4),
                port: 4040,
            }))
            .expect("IPv4 exact UDP socket should bind");
        let (datagram, datagram_len) = udp_datagram_v6(peer_v6, 53, local_v6, 4040, b"v6");

        assert!(
            !stack
                .receive_udp(
                    IpAddress::Ipv6(peer_v6),
                    IpAddress::Ipv6(local_v6),
                    Bytes::copy_from_slice(&datagram[..datagram_len]),
                    RxFrameOffload::none(),
                )
                .expect("IPv6 UDP datagram should parse")
        );
        assert_eq!(stack.take_udp(socket), Ok(None));
    }

    #[test]
    fn ipv4_udp_foreign_unicast_destination_is_not_delivered() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let foreign = Ipv4Address::new([192, 0, 2, 11]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");
        let (frame, frame_len) = ipv4_udp_frame(peer, 53, foreign, 4040, b"foreign");

        stack
            .receive_frame(&frame[..frame_len], StackInstant::from_nanos(1))
            .expect("foreign UDP frame should parse");

        assert_eq!(stack.take_udp(socket), Ok(None));
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn ipv4_udp_limited_broadcast_destination_is_delivered() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");
        let (frame, frame_len) =
            ipv4_udp_frame(peer, 53, Ipv4Address::BROADCAST, 4040, b"broadcast");

        stack
            .receive_frame(&frame[..frame_len], StackInstant::from_nanos(1))
            .expect("broadcast UDP frame should parse");

        let received = stack
            .take_udp(socket)
            .expect("wildcard UDP socket should exist")
            .expect("broadcast UDP frame should be delivered");
        assert_eq!(
            received.destination,
            IpAddress::Ipv4(Ipv4Address::BROADCAST)
        );
        assert_eq!(received.bytes.as_ref(), b"broadcast");
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn ipv4_udp_directed_broadcast_destination_is_delivered() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");
        let directed_broadcast = Ipv4Address::new([192, 0, 2, 255]);
        let (frame, frame_len) = ipv4_udp_frame(peer, 53, directed_broadcast, 4040, b"directed");

        stack
            .receive_frame(&frame[..frame_len], StackInstant::from_nanos(1))
            .expect("directed broadcast UDP frame should parse");

        let received = stack
            .take_udp(socket)
            .expect("wildcard UDP socket should exist")
            .expect("directed broadcast UDP frame should be delivered");
        assert_eq!(received.destination, IpAddress::Ipv4(directed_broadcast));
        assert_eq!(received.bytes.as_ref(), b"directed");
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn ipv4_udp_joined_multicast_destination_is_delivered() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack
            .join_ipv4_multicast(group, local)
            .expect("IPv4 multicast group should join");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");
        let (frame, frame_len) = ipv4_udp_frame(peer, 5353, group, 4040, b"multicast");

        stack
            .receive_frame(&frame[..frame_len], StackInstant::from_nanos(1))
            .expect("joined multicast UDP frame should parse");

        let received = stack
            .take_udp(socket)
            .expect("wildcard UDP socket should exist")
            .expect("joined multicast UDP frame should be delivered");
        assert_eq!(received.destination, IpAddress::Ipv4(group));
        assert_eq!(received.bytes.as_ref(), b"multicast");
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn ipv4_udp_unjoined_multicast_destination_is_ignored_without_icmp() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");
        let (frame, frame_len) = ipv4_udp_frame(peer, 5353, group, 4040, b"multicast");

        stack
            .receive_frame(&frame[..frame_len], StackInstant::from_nanos(1))
            .expect("unjoined multicast UDP frame should parse");

        assert_eq!(stack.take_udp(socket), Ok(None));
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn ipv4_udp_multicast_leave_stops_delivery_after_last_reference() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack
            .join_ipv4_multicast(group, local)
            .expect("first IPv4 multicast join should succeed");
        stack
            .join_ipv4_multicast(group, local)
            .expect("second IPv4 multicast join should increment membership");
        assert_eq!(
            stack
                .ipv4_multicast_memberships()
                .next()
                .expect("multicast membership should exist")
                .joins(),
            2
        );
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");
        let (first, first_len) = ipv4_udp_frame(peer, 5353, group, 4040, b"first");
        let (second, second_len) = ipv4_udp_frame(peer, 5353, group, 4040, b"second");
        let (third, third_len) = ipv4_udp_frame(peer, 5353, group, 4040, b"third");

        stack
            .leave_ipv4_multicast(group, local)
            .expect("first IPv4 multicast leave should decrement membership");
        stack
            .receive_frame(&first[..first_len], StackInstant::from_nanos(1))
            .expect("multicast frame should parse while one reference remains");
        assert_eq!(
            stack
                .take_udp(socket)
                .expect("wildcard UDP socket should exist")
                .expect("multicast frame should be delivered")
                .bytes
                .as_ref(),
            b"first"
        );

        stack
            .leave_ipv4_multicast(group, local)
            .expect("second IPv4 multicast leave should remove membership");
        assert!(stack.ipv4_multicast_memberships().next().is_none());
        stack
            .receive_frame(&second[..second_len], StackInstant::from_nanos(2))
            .expect("unjoined multicast frame should parse after final leave");
        assert_eq!(stack.take_udp(socket), Ok(None));
        assert!(stack.take_outbound().is_none());

        assert_eq!(
            stack.leave_ipv4_multicast(group, local),
            Err(StackError::MulticastMembershipNotFound)
        );
        stack
            .receive_frame(&third[..third_len], StackInstant::from_nanos(3))
            .expect("unjoined multicast frame should still parse after failed leave");
        assert_eq!(stack.take_udp(socket), Ok(None));
    }

    #[test]
    fn ipv4_udp_multicast_join_validates_group_and_interface() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let other = Ipv4Address::new([192, 0, 2, 11]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let unicast = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");

        assert_eq!(
            stack.join_ipv4_multicast(unicast, local),
            Err(StackError::InvalidMulticastGroup)
        );
        assert_eq!(
            stack.join_ipv4_multicast(group, other),
            Err(StackError::MulticastInterfaceUnavailable)
        );
        stack
            .join_ipv4_multicast(group, local)
            .expect("owned interface should join IPv4 multicast group");
        stack.remove_ipv4_address(Ipv4Cidr::new(local, 24));
        assert!(stack.ipv4_multicast_memberships().next().is_none());
    }

    #[test]
    fn ipv4_udp_to_closed_joined_multicast_port_does_not_queue_icmp() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        stack
            .join_ipv4_multicast(group, local)
            .expect("IPv4 multicast group should join");
        let (frame, frame_len) = ipv4_udp_frame(peer, 5353, group, 4040, b"multicast");

        stack
            .receive_frame(&frame[..frame_len], StackInstant::from_nanos(1))
            .expect("closed multicast UDP frame should be handled");

        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn udp_send_ipv4_multicast_uses_multicast_mac_without_neighbor() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");

        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv4(group),
                5353,
                b"multicast",
                1,
                StackInstant::from_nanos(1),
            ),
            Ok(b"multicast".len())
        );

        let frame = stack
            .take_outbound()
            .expect("IPv4 multicast UDP frame should be queued without ARP");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.destination, [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
        assert_eq!(ethernet.source, LOCAL_MAC);
        assert_eq!(ethernet.protocol, EthernetProtocol::Ipv4);
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        assert_eq!(ipv4.source, local);
        assert_eq!(ipv4.destination, group);
        let udp = UdpPacket::parse(ipv4.payload).expect("UDP packet should parse");
        assert_eq!(udp.source_port, 4040);
        assert_eq!(udp.destination_port, 5353);
        assert_eq!(udp.payload, b"multicast");
        assert!(stack.take_outbound().is_none());
    }

    /// A socket's TTL must reach the wire, not just the socket record.
    ///
    /// The datagram path stamped a hardcoded 64 before, so `IP_TTL` and
    /// `set-unicast-hop-limit` were accepted and then discarded.
    #[test]
    fn udp_send_stamps_the_socket_hop_limit_on_the_ipv4_header() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");
        assert_eq!(stack.udp_hop_limit(socket), Ok(crate::DEFAULT_HOP_LIMIT));

        stack
            .set_udp_hop_limit(socket, 7)
            .expect("bound UDP socket should accept a hop limit");
        assert_eq!(stack.udp_hop_limit(socket), Ok(7));
        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv4(group),
                5353,
                b"ttl",
                1,
                StackInstant::from_nanos(1),
            ),
            Ok(b"ttl".len())
        );

        let frame = stack.take_outbound().expect("UDP frame should be queued");
        let ipv4 = Ipv4Packet::parse(&frame.as_slice()[EthernetFrame::HEADER_LEN..])
            .expect("IPv4 packet should parse");
        assert_eq!(ipv4.hop_limit, 7);
    }

    /// A listener's hop limit has to survive into the connections it accepts,
    /// so the SYN-ACK and everything after carries the guest's TTL.
    #[test]
    fn accepted_connections_inherit_the_listener_hop_limit() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let listener = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 8080,
                },
                TcpListenBacklog::new(1),
            )
            .expect("listener should open");
        stack
            .set_tcp_hop_limit(listener, 9)
            .expect("listener should accept a hop limit");

        let (syn, syn_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 4040,
                destination_port: 8080,
                sequence: 1000,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn[..syn_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN should be accepted by the listener");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("stack should emit the SYN-ACK");

        let frame = stack.take_outbound().expect("SYN-ACK should be queued");
        let ipv4 = Ipv4Packet::parse(&frame.as_slice()[EthernetFrame::HEADER_LEN..])
            .expect("IPv4 packet should parse");
        assert_eq!(ipv4.hop_limit, 9);
    }

    #[test]
    fn udp_send_with_tx_offload_seeds_pseudo_sum_and_metadata() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let mut stack = Stack::new(
            StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
                .with_tx_checksum_offload(true),
        );
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");

        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv4(group),
                5353,
                b"offloaded",
                1,
                StackInstant::from_nanos(1),
            ),
            Ok(b"offloaded".len())
        );

        let frame = stack
            .take_outbound()
            .expect("offloaded UDP frame should be queued");
        let transport_offset = EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN;
        let metadata = frame
            .tx_checksum()
            .expect("offloaded frame must carry checksum metadata");
        assert_eq!(metadata.start as usize, transport_offset);
        assert_eq!(metadata.offset, 6);

        // The checksum field holds the folded pseudo-header sum: when the
        // device continues the one's-complement sum over the transport
        // bytes (with the seeded field in place) and complements it, the
        // result must equal the software checksum of the same datagram.
        let bytes = frame.as_slice();
        let datagram = &bytes[transport_offset..];
        let seeded = u16::from_be_bytes([datagram[6], datagram[7]]);
        let device_sum = {
            let mut sum = u32::from(seeded);
            let (words, remainder) = datagram.as_chunks::<2>();
            for &word in words {
                sum += u32::from(u16::from_be_bytes(word));
            }
            if let [last] = remainder {
                sum += u32::from(*last) << 8;
            }
            // The seeded field itself was included once in the loop; the
            // device sums payload bytes treating the field as part of the
            // data, exactly as one's-complement arithmetic requires.
            sum -= u32::from(seeded);
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        };
        let mut verified = [0u8; crate::ETHERNET_FRAME_BYTES];
        verified[..datagram.len()].copy_from_slice(datagram);
        verified[6..8].copy_from_slice(&device_sum.to_be_bytes());
        assert!(
            crate::udp_checksum_valid(
                IpAddress::Ipv4(local),
                IpAddress::Ipv4(group),
                &verified[..datagram.len()],
            ),
            "device-completed checksum must validate in software"
        );
        assert!(stack.take_outbound().is_none());
    }

    /// Brings a TCP socket to Established over `config` and returns the
    /// stack plus the socket, with the handshake frames already drained.
    fn established_tcp_stack(config: StackConfig) -> (Stack, SocketId) {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(config);
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("SYN should be queued");
        let _ = stack.take_outbound().expect("SYN frame should be queued");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");
        stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("handshake ACK should be queued");
        let _ = stack
            .take_outbound()
            .expect("handshake ACK frame should be queued");
        (stack, socket)
    }

    /// Issue #809: a data segment is taken only for a next hop the stack
    /// has resolved. A miss asks for the address and leaves the bytes
    /// queued with nothing in flight, so the answer costs one round trip
    /// where a segment taken and lost to the miss costs a retransmission
    /// timeout.
    #[test]
    fn tcp_data_waits_for_an_unresolved_ipv4_next_hop() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = established_tcp_stack(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        // The handshake sent the SYN with sequence 7, so the first data
        // byte is sequence 8.
        const FIRST_DATA_SEQUENCE: u32 = 8;
        stack.replace_neighbors(core::iter::empty());
        stack
            .tcp_send_bytes(socket, &mut Bytes::from_static(b"hello"))
            .expect("data should queue on the established socket");

        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("the drive should ask for the peer's address");

        let request = stack
            .take_outbound()
            .expect("the miss asks for the peer's address");
        let ethernet =
            EthernetFrame::parse(request.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.protocol, EthernetProtocol::Arp);
        assert!(
            stack.take_outbound().is_none(),
            "the miss sends no TCP segment"
        );
        assert!(
            !stack
                .tcp_socket(socket)
                .expect("the socket exists")
                .sequence_in_flight(FIRST_DATA_SEQUENCE),
            "a segment the stack could not address must not be in flight"
        );
        assert!(
            stack
                .next_tcp_deadline()
                .is_none_or(|deadline| deadline > StackInstant::from_nanos(2)),
            "a socket waiting for resolution reports no past-due deadline"
        );

        let (reply, reply_len) = arp_frame(ArpOperation::Reply, PEER_MAC, peer, local);
        stack
            .receive_frame(&reply[..reply_len], StackInstant::from_nanos(3))
            .expect("the ARP reply should be handled");
        stack
            .drive_tcp(StackInstant::from_nanos(3))
            .expect("the resolved next hop should take the data");

        let frame = stack
            .take_outbound()
            .expect("the data leaves once resolved");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.destination, PEER_MAC);
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let tcp = TcpPacket::parse(ipv4.payload).expect("TCP segment should parse");
        assert_eq!(tcp.sequence, FIRST_DATA_SEQUENCE);
        assert_eq!(tcp.payload, b"hello");
    }

    /// The IPv6 form of the test above, with the router as next hop and
    /// a Neighbor Solicitation as the request.
    #[test]
    fn tcp_data_waits_for_an_unresolved_ipv6_next_hop() {
        const FIRST_DATA_SEQUENCE: u32 = 1001;
        let mut stack = autoconfigured_stack();
        let local_address = slaac_expected_address(LOCAL_MAC).address();
        let remote_address =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv6(local_address),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv6(remote_address),
                    port: 80,
                },
                FIRST_DATA_SEQUENCE - 1,
            )
            .expect("IPv6 TCP connect should allocate");
        stack
            .drive_tcp(StackInstant::from_nanos(10))
            .expect("SYN should be queued");
        while stack.take_outbound().is_some() {}
        let mut segment = [0u8; crate::ETHERNET_FRAME_BYTES];
        let segment_len = TcpPacket::encode(
            &mut segment,
            IpAddress::Ipv6(remote_address),
            IpAddress::Ipv6(local_address),
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 5000,
                acknowledgement: FIRST_DATA_SEQUENCE,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
            &[],
            TransportChecksum::Software,
        )
        .expect("test SYN-ACK should fit");
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, ROUTER_MAC, EthernetProtocol::Ipv6)
                .expect("test Ethernet header should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            remote_address,
            local_address,
            crate::IpProtocol::Tcp,
            segment_len,
            64,
        )
        .expect("test IPv6 header should fit");
        frame[offset..offset + segment_len].copy_from_slice(&segment[..segment_len]);
        offset += segment_len;
        stack
            .receive_frame(&frame[..offset], StackInstant::from_nanos(11))
            .expect("SYN-ACK should be handled");
        stack
            .drive_tcp(StackInstant::from_nanos(12))
            .expect("handshake ACK should be queued");
        while stack.take_outbound().is_some() {}

        stack.replace_neighbors(core::iter::empty());
        stack
            .tcp_send_bytes(socket, &mut Bytes::from_static(b"hello"))
            .expect("data should queue on the established socket");
        stack
            .drive_tcp(StackInstant::from_nanos(13))
            .expect("the drive should ask for the router's address");

        let request = stack
            .take_outbound()
            .expect("the miss asks for the router's address");
        let ethernet =
            EthernetFrame::parse(request.as_slice()).expect("Ethernet frame should parse");
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        assert_eq!(ipv6.next_header, crate::IpProtocol::Icmpv6);
        assert!(
            stack.take_outbound().is_none(),
            "the miss sends no TCP segment"
        );
        assert!(
            !stack
                .tcp_socket(socket)
                .expect("the socket exists")
                .sequence_in_flight(FIRST_DATA_SEQUENCE),
            "a segment the stack could not address must not be in flight"
        );
        assert!(
            stack
                .next_tcp_deadline()
                .is_none_or(|deadline| deadline > StackInstant::from_nanos(13)),
            "a socket waiting for resolution reports no past-due deadline"
        );

        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(ROUTER_LINK_LOCAL),
            mac: ROUTER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(14),
        });
        stack
            .drive_tcp(StackInstant::from_nanos(14))
            .expect("the resolved next hop should take the data");

        let frame = stack
            .take_outbound()
            .expect("the data leaves once resolved");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.destination, ROUTER_MAC);
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        let tcp = TcpPacket::parse(ipv6.payload).expect("TCP segment should parse");
        assert_eq!(tcp.sequence, FIRST_DATA_SEQUENCE);
        assert_eq!(tcp.payload, b"hello");
    }

    /// Segmentation capability of a device that splits IPv4 TCP up to a
    /// full IP packet, with the ECN modifier available.
    fn tso_ipv4_offload() -> SegmentationOffload {
        SegmentationOffload {
            tx_tcp_ipv4: true,
            tx_tcp_ipv6: false,
            rx_tcp_ipv4: false,
            rx_tcp_ipv6: false,
            max_tx_frame_bytes: u16::MAX as usize + EthernetFrame::HEADER_LEN,
            max_rx_frame_bytes: crate::ETHERNET_FRAME_BYTES,
            tx_tcp_ecn: true,
        }
    }

    /// Bulk TCP data leaves as a scatter frame whenever the interface
    /// says its DMA can read borrowed bytes: the payload the socket
    /// already holds is attached to the frame instead of copied into
    /// it, and the packet buffer carries only the headers.
    #[test]
    fn bulk_tcp_data_is_scattered_when_the_device_reads_borrowed_bytes() {
        let (mut stack, socket) = established_tcp_stack(
            StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
                .with_tx_checksum_offload(true)
                .with_direct_tx_dma(true),
        );
        let payload = vec![0x5a_u8; TCP_SCATTER_MIN_PAYLOAD_BYTES];
        stack
            .tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload))
            .expect("bulk TCP send should queue");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("TCP data should be queued");

        let frame = stack.take_outbound().expect("data frame should be queued");
        let attached = frame
            .payload()
            .expect("a scatter frame carries its payload by reference");
        assert_eq!(attached.as_ref(), payload.as_slice());
        assert_eq!(
            frame.as_slice().len(),
            EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN + TcpPacket::MIN_HEADER_LEN,
            "the packet buffer holds framing only"
        );
        assert!(frame.tx_segmentation().is_none());
    }

    /// The same send over an interface whose DMA cannot reach borrowed
    /// bytes copies the payload into the packet buffer, because that is
    /// the only memory the device will read.
    #[test]
    fn bulk_tcp_data_is_copied_when_the_device_cannot_read_borrowed_bytes() {
        let (mut stack, socket) = established_tcp_stack(
            StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
                .with_tx_checksum_offload(true),
        );
        let payload = vec![0x5a_u8; TCP_SCATTER_MIN_PAYLOAD_BYTES];
        stack
            .tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload))
            .expect("bulk TCP send should queue");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("TCP data should be queued");

        let frame = stack.take_outbound().expect("data frame should be queued");
        assert!(frame.payload().is_none());
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let tcp = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert_eq!(tcp.payload, payload.as_slice());
    }

    /// A TSO-capable interface gets one oversized frame instead of a
    /// train of MSS-sized ones: the whole congestion window in a single
    /// scatter payload, plus the metadata the device needs to split it
    /// back up. The payload bytes are the same bytes the socket queued,
    /// in the same order.
    #[test]
    fn a_tso_interface_receives_one_coalesced_frame_with_gso_metadata() {
        let (mut stack, socket) = established_tcp_stack(
            StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
                .with_tx_checksum_offload(true)
                .with_segmentation_offload(tso_ipv4_offload()),
        );
        let payload: Vec<u8> = (0..40 * 1024).map(|index| index as u8).collect();
        let queued = stack
            .tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload))
            .expect("bulk TCP send should queue");
        assert_eq!(queued, payload.len());
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("coalesced TCP data should be queued");

        let frame = stack
            .take_outbound()
            .expect("segmented data frame should be queued");
        let scattered = frame
            .payload()
            .expect("a coalesced frame carries its payload by reference");
        let segmentation = frame
            .tx_segmentation()
            .expect("a coalesced frame carries segmentation metadata");
        assert!(
            scattered.len() > usize::from(segmentation.segment_bytes),
            "a coalesced frame must outgrow one wire segment"
        );
        assert_eq!(scattered.as_ref(), &payload[..scattered.len()]);
        assert!(!segmentation.ipv6);
        assert!(!segmentation.ecn);
        // The header prefix the device replicates is exactly what the
        // encoder wrote into the packet buffer.
        assert_eq!(usize::from(segmentation.header_len), frame.as_slice().len());
        // The oversized frame on the wire is the header prefix followed
        // by the scatter payload; its IP length field describes the
        // whole burst, which is what the device fixes up per segment.
        let mut wire = Vec::from(frame.as_slice());
        wire.extend_from_slice(scattered.as_ref());
        let ethernet = EthernetFrame::parse(&wire).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let tcp = TcpPacket::parse(ipv4.payload).expect("TCP header should parse");
        assert_eq!(tcp.payload.len(), scattered.len());
        assert_eq!(
            usize::from(segmentation.segment_bytes),
            crate::ETHERNET_FRAME_BYTES
                - EthernetFrame::HEADER_LEN
                - Ipv4Packet::MIN_HEADER_LEN
                - TcpPacket::MIN_HEADER_LEN
                - tcp.options.raw().len(),
            "the device segments at the path MSS"
        );
    }

    /// The same send over an interface that segments nothing produces
    /// the MSS-sized frames the socket has always produced, with no
    /// segmentation metadata for a device that would not understand it.
    #[test]
    fn an_interface_without_segmentation_still_receives_mss_sized_frames() {
        let (mut stack, socket) = established_tcp_stack(
            StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
                .with_tx_checksum_offload(true),
        );
        let payload: Vec<u8> = (0..40 * 1024).map(|index| index as u8).collect();
        stack
            .tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload))
            .expect("bulk TCP send should queue");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("TCP data should be queued");

        let frame = stack.take_outbound().expect("data frame should be queued");
        assert!(frame.tx_segmentation().is_none());
        assert!(frame.payload().is_none());
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let tcp = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert_eq!(
            tcp.payload.len(),
            crate::ETHERNET_FRAME_BYTES
                - EthernetFrame::HEADER_LEN
                - Ipv4Packet::MIN_HEADER_LEN
                - TcpPacket::MIN_HEADER_LEN
                - tcp.options.raw().len()
        );
        assert_eq!(tcp.payload, &payload[..tcp.payload.len()]);
    }

    /// Coalescing changes framing, not accounting: the socket still
    /// records one in-flight segment per MSS-sized wire segment, so a
    /// retransmission after the burst addresses one segment, not the
    /// whole frame.
    #[test]
    fn a_coalesced_burst_still_retransmits_one_segment_at_a_time() {
        let (mut stack, socket) = established_tcp_stack(
            StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
                .with_tx_checksum_offload(true)
                .with_segmentation_offload(tso_ipv4_offload()),
        );
        let payload: Vec<u8> = (0..40 * 1024).map(|index| index as u8).collect();
        stack
            .tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload))
            .expect("bulk TCP send should queue");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("coalesced TCP data should be queued");
        let burst = stack
            .take_outbound()
            .expect("segmented data frame should be queued");
        let burst_bytes = burst
            .payload()
            .expect("a coalesced frame carries its payload")
            .len();
        let segment_bytes = usize::from(
            burst
                .tx_segmentation()
                .expect("a coalesced frame carries segmentation metadata")
                .segment_bytes,
        );
        assert!(burst_bytes > segment_bytes);

        let socket_state = stack.tcp_socket(socket).expect("socket should still exist");
        let retransmission = socket_state
            .pending_retransmission(crate::tcp::TCP_INITIAL_RTO_NANOS + 2)
            .expect("the first in-flight segment should come due");
        assert_eq!(retransmission.payload.len(), segment_bytes);
        assert_eq!(retransmission.payload.as_ref(), &payload[..segment_bytes]);
    }

    #[test]
    fn scatter_tcp_send_attaches_payload_and_seeds_pseudo_sum() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer_addr = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(
            StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
                .with_tx_checksum_offload(true)
                .with_direct_tx_dma(true),
        );
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer_addr),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });

        let header = TcpHeader {
            source_port: 40000,
            destination_port: 80,
            sequence: 1,
            acknowledgement: 1,
            flags: TcpFlags::ACK,
            window_size: u16::MAX,
        };
        let payload = Bytes::from(vec![0x5a_u8; TCP_SCATTER_MIN_PAYLOAD_BYTES]);
        assert!(
            queue_tcp_ipv4_segment(
                &mut stack,
                local,
                peer_addr,
                TcpEgress {
                    header,
                    options: TcpHeaderOptions::empty(),
                    payload: TcpTxPayload::Scatter(&payload),
                    hop_limit: crate::DEFAULT_HOP_LIMIT,
                },
                1,
                StackInstant::from_nanos(1),
            )
            .expect("scatter TCP segment should queue")
        );

        let frame = stack
            .take_outbound()
            .expect("scatter frame should be queued");
        let attached = frame.payload().expect("scatter frame keeps its payload");
        assert_eq!(attached.len(), payload.len());
        assert_eq!(attached.as_ref(), payload.as_ref());
        // Header buffer holds only the framing, not the payload bytes.
        assert!(frame.as_slice().len() < payload.len());
        let transport_offset = EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN;
        let metadata = frame
            .tx_checksum()
            .expect("scatter frame carries offload metadata");
        assert_eq!(metadata.start as usize, transport_offset);
        assert_eq!(metadata.offset, 16);

        // The seeded checksum equals the software pseudo-header sum over
        // the full segment length (headers + scattered payload).
        let segment_len = frame.as_slice().len() - transport_offset + payload.len();
        let seeded = u16::from_be_bytes([
            frame.as_slice()[transport_offset + 16],
            frame.as_slice()[transport_offset + 17],
        ]);
        assert_eq!(
            seeded,
            crate::tcp_pseudo_header_checksum(
                IpAddress::Ipv4(local),
                IpAddress::Ipv4(peer_addr),
                segment_len,
            )
        );
    }

    #[test]
    fn udp_send_without_tx_offload_carries_no_metadata() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");
        stack
            .send_udp(
                socket,
                IpAddress::Ipv4(group),
                5353,
                b"software",
                1,
                StackInstant::from_nanos(1),
            )
            .expect("software-checksum send should queue");

        let frame = stack.take_outbound().expect("frame should be queued");
        assert_eq!(frame.tx_checksum(), None);
    }

    #[test]
    fn ipv6_udp_foreign_unicast_destination_is_not_delivered() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let foreign =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let peer = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("wildcard UDP socket should bind");
        let (frame, frame_len) = ipv6_udp_frame(peer, 53, foreign, 4040, b"foreign");

        stack
            .receive_frame(&frame[..frame_len], StackInstant::from_nanos(1))
            .expect("foreign IPv6 UDP frame should parse");

        assert_eq!(stack.take_udp(socket), Ok(None));
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn ipv4_icmp_port_unreachable_records_connected_udp_error() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::connected(
                UdpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                UdpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 53,
                },
            ))
            .expect("connected UDP socket should bind");
        let (quoted, quoted_len) = ipv4_udp_frame(local, 49152, peer, 53, b"payload");
        let (icmp, icmp_len) =
            ipv4_icmp_port_unreachable_for_udp_frame(router, local, &quoted[..quoted_len]);

        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(1))
            .expect("ICMPv4 unreachable should be handled");

        assert_eq!(
            stack.take_udp_error(socket),
            Ok(Some(UdpSocketError::RemotePortUnreachable))
        );
        assert_eq!(stack.take_udp_error(socket), Ok(None));
    }

    #[test]
    fn ipv6_icmp_port_unreachable_records_connected_udp_error() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let router = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::connected(
                UdpEndpoint {
                    address: IpAddress::Ipv6(local),
                    port: 49152,
                },
                UdpEndpoint {
                    address: IpAddress::Ipv6(peer),
                    port: 53,
                },
            ))
            .expect("connected UDP socket should bind");
        let (quoted, quoted_len) = ipv6_udp_frame(local, 49152, peer, 53, b"payload");
        let (icmp, icmp_len) =
            ipv6_icmp_port_unreachable_for_udp_frame(router, local, &quoted[..quoted_len]);

        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(1))
            .expect("ICMPv6 unreachable should be handled");

        assert_eq!(
            stack.take_udp_error(socket),
            Ok(Some(UdpSocketError::RemotePortUnreachable))
        );
        assert_eq!(stack.take_udp_error(socket), Ok(None));
    }

    #[test]
    fn ipv4_icmp_network_unreachable_records_connected_udp_error() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::connected(
                UdpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                UdpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 53,
                },
            ))
            .expect("connected UDP socket should bind");
        let (quoted, quoted_len) = ipv4_udp_frame(local, 49152, peer, 53, b"payload");
        let (icmp, icmp_len) = ipv4_icmp_unreachable_for_udp_frame(
            router,
            local,
            &quoted[..quoted_len],
            Icmpv4DestinationUnreachableCode::Net,
        );

        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(1))
            .expect("ICMPv4 network-unreachable should be handled");

        assert_eq!(
            stack.take_udp_error(socket),
            Ok(Some(UdpSocketError::RemoteNetworkUnreachable))
        );
    }

    #[test]
    fn ipv6_icmp_admin_prohibited_records_connected_udp_error() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let router = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::connected(
                UdpEndpoint {
                    address: IpAddress::Ipv6(local),
                    port: 49152,
                },
                UdpEndpoint {
                    address: IpAddress::Ipv6(peer),
                    port: 53,
                },
            ))
            .expect("connected UDP socket should bind");
        let (quoted, quoted_len) = ipv6_udp_frame(local, 49152, peer, 53, b"payload");
        let (icmp, icmp_len) = ipv6_icmp_unreachable_for_udp_frame(
            router,
            local,
            &quoted[..quoted_len],
            Icmpv6DestinationUnreachableCode::AdminProhibited,
        );

        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(1))
            .expect("ICMPv6 admin-prohibited should be handled");

        assert_eq!(
            stack.take_udp_error(socket),
            Ok(Some(UdpSocketError::RemoteCommunicationProhibited))
        );
    }

    #[test]
    fn icmp_unreachable_ignores_unmatched_udp_quote() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let other_peer = Ipv4Address::new([192, 0, 2, 30]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::connected(
                UdpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                UdpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 53,
                },
            ))
            .expect("connected UDP socket should bind");
        let (quoted, quoted_len) = ipv4_udp_frame(local, 49152, other_peer, 53, b"payload");
        let (icmp, icmp_len) =
            ipv4_icmp_port_unreachable_for_udp_frame(router, local, &quoted[..quoted_len]);

        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(1))
            .expect("unmatched ICMPv4 unreachable should be handled");

        assert_eq!(stack.take_udp_error(socket), Ok(None));
    }

    #[test]
    fn udp_receive_rejects_bad_checksum() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (mut datagram, datagram_len) = udp_datagram(peer, 53, local, 4040, b"payload");
        datagram[6] ^= 0x80;

        assert_eq!(
            stack.receive_udp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                Bytes::copy_from_slice(&datagram[..datagram_len]),
                RxFrameOffload::none(),
            ),
            Err(StackError::MalformedPacket)
        );
        assert_eq!(stack.take_udp(socket), Ok(None));
    }

    #[test]
    fn udp_receive_trusts_a_device_validated_datagram() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let config = StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
            .with_rx_checksum_offload(RxChecksumOffload::new(false, false, true));
        let mut stack = Stack::new(config);
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (mut datagram, datagram_len) = udp_datagram(peer, 53, local, 4040, b"payload");
        datagram[6] ^= 0x80;

        assert!(
            stack
                .receive_udp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    Bytes::copy_from_slice(&datagram[..datagram_len]),
                    RxFrameOffload::validated(),
                )
                .expect("UDP checksum-offloaded datagram should be accepted")
        );
        let received = stack
            .take_udp(socket)
            .expect("UDP socket should exist")
            .expect("UDP datagram should be queued");
        assert_eq!(received.bytes.as_ref(), b"payload");
    }

    #[test]
    fn udp_receive_completes_a_partial_checksum_datagram() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let config = StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
            .with_rx_checksum_offload(RxChecksumOffload::new(false, false, true));
        let mut stack = Stack::new(config);
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (mut datagram, datagram_len) = udp_datagram(peer, 53, local, 4040, b"payload");
        let partial = crate::udp_pseudo_header_checksum(
            IpAddress::Ipv4(peer),
            IpAddress::Ipv4(local),
            datagram_len,
        );
        datagram[6..8].copy_from_slice(&partial.to_be_bytes());

        assert!(
            stack
                .receive_udp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    Bytes::copy_from_slice(&datagram[..datagram_len]),
                    RxFrameOffload::partial(0, 6),
                )
                .expect("a completed partial checksum should be accepted")
        );
        let received = stack
            .take_udp(socket)
            .expect("UDP socket should exist")
            .expect("UDP datagram should be queued");
        assert_eq!(received.bytes.as_ref(), b"payload");
    }

    #[test]
    fn ipv4_udp_receive_accepts_zero_checksum() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (mut datagram, datagram_len) = udp_datagram(peer, 53, local, 4040, b"payload");
        datagram[6] = 0;
        datagram[7] = 0;

        assert!(
            stack
                .receive_udp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    Bytes::copy_from_slice(&datagram[..datagram_len]),
                    RxFrameOffload::none(),
                )
                .expect("IPv4 UDP zero checksum should be accepted")
        );
        let received = stack
            .take_udp(socket)
            .expect("UDP socket should exist")
            .expect("UDP datagram should be queued");
        assert_eq!(received.bytes.as_ref(), b"payload");
    }

    #[test]
    fn ipv4_receive_trusts_configured_rx_header_checksum_offload() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let config = StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET)
            .with_rx_checksum_offload(RxChecksumOffload::new(true, false, false));
        let mut stack = Stack::new(config);
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (mut frame, frame_len) = ipv4_udp_frame(peer, 53, local, 4040, b"payload");
        frame[EthernetFrame::HEADER_LEN + 10] ^= 0x80;

        stack
            .receive_frame(&frame[..frame_len], StackInstant::from_nanos(1))
            .expect("IPv4 header-checksum-offloaded frame should be accepted");

        let received = stack
            .take_udp(socket)
            .expect("UDP socket should exist")
            .expect("UDP datagram should be queued");
        assert_eq!(received.bytes.as_ref(), b"payload");
    }

    /// A queued datagram must not keep the buffer the device filled.
    ///
    /// Every payload `receive_udp` builds is a slice of the frame the
    /// driver handed up, so storing it stores one of the driver's
    /// receive buffers until the datagram is read — up to `MAX_UDP_RX`
    /// of them. Datagrams above `UDP_INLINE_PAYLOAD_BYTES` are the case
    /// that used to keep the slice unchanged; the inline path always
    /// copied.
    #[test]
    fn ipv4_udp_large_payload_does_not_retain_the_device_buffer() {
        const LARGE_PAYLOAD: [u8; 1024] = [0x5a; 1024];

        struct TrackedFrame {
            bytes: Vec<u8>,
            released: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
        }

        impl AsRef<[u8]> for TrackedFrame {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }

        impl Drop for TrackedFrame {
            fn drop(&mut self) {
                self.released
                    .store(true, core::sync::atomic::Ordering::SeqCst);
            }
        }

        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (frame, frame_len) = ipv4_udp_frame(peer, 53, local, 4040, &LARGE_PAYLOAD);
        let released = alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
        let frame = Bytes::from_owner(TrackedFrame {
            bytes: frame[..frame_len].to_vec(),
            released: released.clone(),
        });

        stack
            .receive_rx_frame(RxFrame::new(frame.clone()), StackInstant::from_nanos(1))
            .expect("large UDP frame should parse");
        drop(frame);

        assert!(
            released.load(core::sync::atomic::Ordering::SeqCst),
            "a queued datagram must not hold the device buffer it arrived in"
        );
        let received = stack
            .take_udp(socket)
            .expect("UDP socket should exist")
            .expect("large UDP datagram should still be queued");
        assert_eq!(received.bytes.as_ref(), LARGE_PAYLOAD.as_slice());
    }

    /// A device buffer on loan: `released` counts how many have been
    /// dropped, so a test can tell which of them the stack still holds.
    struct LoanedFrame {
        bytes: Vec<u8>,
        released: alloc::sync::Arc<core::sync::atomic::AtomicUsize>,
    }

    impl AsRef<[u8]> for LoanedFrame {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }

    impl Drop for LoanedFrame {
        fn drop(&mut self) {
            self.released
                .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        }
    }

    fn loan_frame(
        frame: &([u8; crate::ETHERNET_FRAME_BYTES], usize),
        released: &alloc::sync::Arc<core::sync::atomic::AtomicUsize>,
    ) -> Bytes {
        Bytes::from_owner(LoanedFrame {
            bytes: frame.0[..frame.1].to_vec(),
            released: released.clone(),
        })
    }

    /// Queues more incomplete fragments than a receive ring has slots
    /// (256), each in its own loaned buffer, and requires every buffer to
    /// be back with the driver once its receive pass has returned.
    #[test]
    fn ipv4_queued_fragments_do_not_retain_device_buffers() {
        const FRAGMENTS: usize = 300;

        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let released = alloc::sync::Arc::new(core::sync::atomic::AtomicUsize::new(0));
        for index in 1..=FRAGMENTS {
            let frame = ipv4_fragment_frame(
                peer,
                local,
                crate::IpProtocol::Udp,
                0x2000,
                index * IPV4_FRAGMENT_BLOCK_SIZE,
                true,
                &[0xa5; IPV4_FRAGMENT_BLOCK_SIZE],
            );
            stack
                .receive_rx_frame(
                    RxFrame::new(loan_frame(&frame, &released)),
                    StackInstant::from_nanos(1),
                )
                .expect("incomplete fragment should be accepted");
        }
        assert!(
            stack.ipv4_reassembly.cached_bytes >= FRAGMENTS * IPV4_FRAGMENT_BLOCK_SIZE,
            "the fragments must actually be cached for this test to mean anything"
        );
        assert_eq!(
            released.load(core::sync::atomic::Ordering::SeqCst),
            FRAGMENTS,
            "a cached fragment must not hold the device buffer it arrived in"
        );
    }

    #[test]
    fn ipv4_fragment_for_another_host_is_not_cached() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let other = Ipv4Address::new([192, 0, 2, 99]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let frame = ipv4_fragment_frame(
            peer,
            other,
            crate::IpProtocol::Udp,
            0x2001,
            0,
            true,
            &[0x5a; 16],
        );
        stack
            .receive_frame(&frame.0[..frame.1], StackInstant::from_nanos(1))
            .expect("a fragment for another host is dropped, not an error");
        assert_eq!(stack.ipv4_reassembly.cached_bytes, 0);
        assert!(stack.ipv4_reassembly.entries.is_empty());
    }

    #[test]
    fn ipv4_reassembly_expires_from_the_stack_timer() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let frame = ipv4_fragment_frame(
            peer,
            local,
            crate::IpProtocol::Udp,
            0x2002,
            0,
            true,
            &[0x5a; 16],
        );
        let received_at = 1_000;
        stack
            .receive_frame(&frame.0[..frame.1], StackInstant::from_nanos(received_at))
            .expect("first fragment should be accepted");
        let expires_at = StackInstant::from_nanos(received_at + IPV4_REASSEMBLY_TIMEOUT_NANOS);
        assert_eq!(stack.next_tcp_deadline(), Some(expires_at));

        stack
            .drive_tcp(StackInstant::from_nanos(
                received_at + IPV4_REASSEMBLY_TIMEOUT_NANOS - 1,
            ))
            .expect("early drive should succeed");
        assert!(stack.ipv4_reassembly.cached_bytes > 0);

        stack
            .drive_tcp(expires_at)
            .expect("drive at the deadline should succeed");
        assert_eq!(stack.ipv4_reassembly.cached_bytes, 0);
        assert!(stack.ipv4_reassembly.entries.is_empty());
        assert_eq!(stack.next_tcp_deadline(), None);
    }

    /// Eight-byte fragments cost far more in bookkeeping than in payload,
    /// so the budget charges for the bookkeeping too.
    #[test]
    fn ipv4_reassembly_budget_counts_fragment_bookkeeping() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let frame = ipv4_fragment_frame(
            peer,
            local,
            crate::IpProtocol::Udp,
            0x2003,
            IPV4_FRAGMENT_BLOCK_SIZE,
            true,
            &[0x5a; IPV4_FRAGMENT_BLOCK_SIZE],
        );
        stack
            .receive_frame(&frame.0[..frame.1], StackInstant::from_nanos(1))
            .expect("fragment should be accepted");
        assert_eq!(
            stack.ipv4_reassembly.cached_bytes,
            IPV4_FRAGMENT_BLOCK_SIZE + IPV4_FRAGMENT_BOOKKEEPING_BYTES
        );
    }

    #[test]
    fn ipv4_udp_fragments_reassemble_and_deliver() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let payload = b"fragmented-udp-payload";
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (first, second) = ipv4_udp_fragments(peer, 53, local, 4040, payload, 16, 0x1234);

        stack
            .receive_frame(&first.0[..first.1], StackInstant::from_nanos(1))
            .expect("first UDP fragment should be accepted");
        assert_eq!(stack.take_udp(socket), Ok(None));
        stack
            .receive_frame(&second.0[..second.1], StackInstant::from_nanos(2))
            .expect("second UDP fragment should complete reassembly");

        let received = stack
            .take_udp(socket)
            .expect("UDP socket should exist")
            .expect("reassembled UDP datagram should be queued");
        assert_eq!(received.source, IpAddress::Ipv4(peer));
        assert_eq!(received.destination, IpAddress::Ipv4(local));
        assert_eq!(received.bytes.as_ref(), payload);
    }

    #[test]
    fn ipv4_udp_fragments_reassemble_out_of_order() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let payload = b"fragmented-udp-payload";
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (first, second) = ipv4_udp_fragments(peer, 53, local, 4040, payload, 16, 0x1235);

        stack
            .receive_frame(&second.0[..second.1], StackInstant::from_nanos(1))
            .expect("final UDP fragment should be accepted first");
        assert_eq!(stack.take_udp(socket), Ok(None));
        stack
            .receive_frame(&first.0[..first.1], StackInstant::from_nanos(2))
            .expect("initial UDP fragment should complete reassembly");

        let received = stack
            .take_udp(socket)
            .expect("UDP socket should exist")
            .expect("out-of-order reassembled datagram should be queued");
        assert_eq!(received.bytes.as_ref(), payload);
    }

    #[test]
    fn ipv4_udp_duplicate_fragment_is_ignored_until_missing_fragment_arrives() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let payload = b"fragmented-udp-payload";
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (first, second) = ipv4_udp_fragments(peer, 53, local, 4040, payload, 16, 0x1236);

        stack
            .receive_frame(&first.0[..first.1], StackInstant::from_nanos(1))
            .expect("first UDP fragment should be accepted");
        stack
            .receive_frame(&first.0[..first.1], StackInstant::from_nanos(2))
            .expect("duplicate UDP fragment should be ignored");
        assert_eq!(stack.take_udp(socket), Ok(None));
        stack
            .receive_frame(&second.0[..second.1], StackInstant::from_nanos(3))
            .expect("missing UDP fragment should complete reassembly");

        let received = stack
            .take_udp(socket)
            .expect("UDP socket should exist")
            .expect("deduplicated UDP datagram should be queued");
        assert_eq!(received.bytes.as_ref(), payload);
    }

    #[test]
    fn ipv4_udp_overlapping_fragment_drops_reassembly_state() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let payload = b"fragmented-udp-payload";
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (first, second) = ipv4_udp_fragments(peer, 53, local, 4040, payload, 16, 0x1237);
        let (datagram, datagram_len) = udp_datagram(peer, 53, local, 4040, payload);
        let overlap = ipv4_fragment_frame(
            peer,
            local,
            crate::IpProtocol::Udp,
            0x1237,
            8,
            true,
            &datagram[8..24.min(datagram_len)],
        );

        stack
            .receive_frame(&first.0[..first.1], StackInstant::from_nanos(1))
            .expect("first UDP fragment should be accepted");
        stack
            .receive_frame(&overlap.0[..overlap.1], StackInstant::from_nanos(2))
            .expect("overlapping UDP fragment should be dropped without surfacing an error");
        stack
            .receive_frame(&second.0[..second.1], StackInstant::from_nanos(3))
            .expect("remaining UDP fragment should not complete dropped state");

        assert_eq!(stack.take_udp(socket), Ok(None));
    }

    #[test]
    fn ipv4_udp_bad_non_final_fragment_is_ignored() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let payload = b"fragmented-udp-payload";
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (datagram, _) = udp_datagram(peer, 53, local, 4040, payload);
        let bad = ipv4_fragment_frame(
            peer,
            local,
            crate::IpProtocol::Udp,
            0x1238,
            0,
            true,
            &datagram[..9],
        );

        stack
            .receive_frame(&bad.0[..bad.1], StackInstant::from_nanos(1))
            .expect("misaligned non-final UDP fragment should be consumed");

        assert_eq!(stack.take_udp(socket), Ok(None));
        let (good, good_len) = ipv4_udp_frame(peer, 53, local, 4040, b"after-bad-fragment");
        stack
            .receive_frame(&good[..good_len], StackInstant::from_nanos(2))
            .expect("later non-fragment UDP frame should still parse");
        let received = stack
            .take_udp(socket)
            .expect("UDP socket should exist")
            .expect("later UDP datagram should be queued");
        assert_eq!(received.bytes.as_ref(), b"after-bad-fragment");
    }

    #[test]
    fn ipv6_udp_receive_rejects_zero_checksum() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (mut datagram, datagram_len) = udp_datagram_v6(peer, 53, local, 4040, b"payload");
        datagram[6] = 0;
        datagram[7] = 0;

        assert_eq!(
            stack.receive_udp(
                IpAddress::Ipv6(peer),
                IpAddress::Ipv6(local),
                Bytes::copy_from_slice(&datagram[..datagram_len]),
                RxFrameOffload::none(),
            ),
            Err(StackError::MalformedPacket)
        );
        assert_eq!(stack.take_udp(socket), Ok(None));
    }

    #[test]
    fn ipv4_udp_to_closed_local_port_queues_icmp_port_unreachable() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let (frame, frame_len) = ipv4_udp_frame(peer, 53, local, 4040, b"payload");

        stack
            .receive_frame(&frame[..frame_len], StackInstant::from_nanos(1))
            .expect("closed UDP frame should be handled");

        let response = stack
            .take_outbound()
            .expect("ICMP port-unreachable frame should be queued");
        let ethernet =
            EthernetFrame::parse(response.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.destination, PEER_MAC);
        assert_eq!(ethernet.source, LOCAL_MAC);
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        assert_eq!(ipv4.source, local);
        assert_eq!(ipv4.destination, peer);
        assert_eq!(ipv4.protocol, crate::IpProtocol::Icmp);
        let icmp = Icmpv4Packet::parse(ipv4.payload).expect("ICMPv4 packet should parse");
        let Icmpv4Packet::DestinationUnreachable(unreachable) = icmp else {
            panic!("expected ICMP destination unreachable");
        };
        assert_eq!(
            unreachable.code,
            Icmpv4Packet::DESTINATION_UNREACHABLE_PORT_CODE
        );
        assert_eq!(
            unreachable.original.len(),
            Ipv4Packet::MIN_HEADER_LEN + UdpPacket::HEADER_LEN
        );
        assert_eq!(&unreachable.original[12..16], &peer.octets());
        assert_eq!(&unreachable.original[16..20], &local.octets());
        assert_eq!(unreachable.original[9], crate::IpProtocol::Udp.number());
        let quoted_udp = &unreachable.original[Ipv4Packet::MIN_HEADER_LEN..];
        assert_eq!(u16::from_be_bytes([quoted_udp[0], quoted_udp[1]]), 53);
        assert_eq!(u16::from_be_bytes([quoted_udp[2], quoted_udp[3]]), 4040);
    }

    #[test]
    fn udp_send_rejects_payload_larger_than_mtu() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let payload = [0u8; crate::ETHERNET_FRAME_BYTES];

        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv4(peer),
                53,
                &payload,
                1,
                StackInstant::from_nanos(1),
            ),
            Err(StackError::PacketTooLarge)
        );
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn ipv6_packet_too_big_updates_udp_path_mtu() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let router = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let payload = [0u8; 1233];
        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv6(peer),
                53,
                &payload,
                1,
                StackInstant::from_nanos(1),
            ),
            Ok(payload.len())
        );
        let quoted = stack
            .take_outbound()
            .expect("initial UDP datagram should be queued");
        let (icmp, icmp_len) =
            ipv6_icmp_packet_too_big_for_frame(router, local, quoted.as_slice(), 1280);

        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(2))
            .expect("ICMPv6 Packet Too Big should update PMTU");

        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv6(peer),
                53,
                &payload,
                2,
                StackInstant::from_nanos(3),
            ),
            Err(StackError::PacketTooLarge)
        );
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn ipv6_udp_to_closed_local_port_queues_icmp_port_unreachable() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let (frame, frame_len) = ipv6_udp_frame(peer, 53, local, 4040, b"payload");

        stack
            .receive_frame(&frame[..frame_len], StackInstant::from_nanos(1))
            .expect("closed UDP IPv6 frame should be handled");

        let response = stack
            .take_outbound()
            .expect("ICMPv6 port-unreachable frame should be queued");
        let ethernet =
            EthernetFrame::parse(response.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.destination, PEER_MAC);
        assert_eq!(ethernet.source, LOCAL_MAC);
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        assert_eq!(ipv6.source, local);
        assert_eq!(ipv6.destination, peer);
        assert_eq!(ipv6.next_header, crate::IpProtocol::Icmpv6);
        let icmp = Icmpv6Packet::parse(ipv6.payload).expect("ICMPv6 packet should parse");
        let Icmpv6Packet::DestinationUnreachable(unreachable) = icmp else {
            panic!("expected ICMPv6 destination unreachable");
        };
        assert_eq!(
            unreachable.code,
            Icmpv6Packet::DESTINATION_UNREACHABLE_PORT_CODE
        );
        assert_eq!(
            unreachable.original.len(),
            Ipv6Packet::HEADER_LEN + UdpPacket::HEADER_LEN + b"payload".len()
        );
        assert_eq!(unreachable.original[6], crate::IpProtocol::Udp.number());
        assert_eq!(&unreachable.original[8..24], &peer.octets());
        assert_eq!(&unreachable.original[24..40], &local.octets());
        let quoted_udp = &unreachable.original[Ipv6Packet::HEADER_LEN..];
        assert_eq!(u16::from_be_bytes([quoted_udp[0], quoted_udp[1]]), 53);
        assert_eq!(u16::from_be_bytes([quoted_udp[2], quoted_udp[3]]), 4040);
    }

    #[test]
    fn udp_remove_socket_drops_queued_datagrams() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let (datagram, datagram_len) = udp_datagram(peer, 53, local, 4040, b"payload");
        assert!(
            stack
                .receive_udp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    Bytes::copy_from_slice(&datagram[..datagram_len]),
                    RxFrameOffload::none(),
                )
                .expect("UDP datagram should be accepted")
        );

        stack
            .remove_udp_socket(socket)
            .expect("UDP socket should be removable");

        assert_eq!(stack.take_udp(socket), Err(StackError::UnknownSocket));
        assert!(stack.open_udp(UdpSocketBinding::wildcard(4040)).is_ok());
    }

    #[test]
    fn udp_full_socket_queue_does_not_starve_other_socket() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let saturated = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("first UDP socket should bind");
        let other = stack
            .open_udp(UdpSocketBinding::wildcard(4041))
            .expect("second UDP socket should bind");
        let (saturated_datagram, saturated_len) = udp_datagram(peer, 53, local, 4040, b"saturated");
        for index in 0..MAX_UDP_RX {
            assert!(
                stack
                    .receive_udp(
                        IpAddress::Ipv4(peer),
                        IpAddress::Ipv4(local),
                        Bytes::copy_from_slice(&saturated_datagram[..saturated_len]),
                        RxFrameOffload::none(),
                    )
                    .unwrap_or_else(|error| {
                        panic!("UDP datagram {index} should be accepted: {error}")
                    })
            );
        }
        assert!(!stack.receive_backpressured());
        let (dropped, dropped_len) = udp_datagram(peer, 53, local, 4040, b"dropped");
        assert!(
            stack
                .receive_udp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    Bytes::copy_from_slice(&dropped[..dropped_len]),
                    RxFrameOffload::none(),
                )
                .expect("full UDP socket queue should drop without global backpressure")
        );
        let (other_datagram, other_len) = udp_datagram(peer, 53, local, 4041, b"other");
        assert!(
            stack
                .receive_udp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    Bytes::copy_from_slice(&other_datagram[..other_len]),
                    RxFrameOffload::none(),
                )
                .expect("other UDP socket should not be starved by saturated socket")
        );

        assert_eq!(
            stack
                .take_udp(other)
                .expect("other UDP socket should exist")
                .expect("other UDP datagram should be queued")
                .bytes
                .as_ref(),
            b"other"
        );
        let mut saturated_count = 0;
        while let Some(datagram) = stack
            .take_udp(saturated)
            .expect("saturated UDP socket should exist")
        {
            assert!(
                matches!(datagram.bytes.as_ref(), b"saturated" | b"dropped"),
                "unexpected saturated UDP payload"
            );
            saturated_count += 1;
        }
        assert_eq!(saturated_count, MAX_UDP_RX - 1);
    }

    #[test]
    fn ipv4_receive_does_not_learn_the_source_mac() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");

        let (segment, segment_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 10,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
        );
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv4)
                .expect("Ethernet header should fit");
        offset += Ipv4Packet::encode_header(
            &mut frame[offset..],
            peer,
            local,
            crate::IpProtocol::Tcp,
            segment_len,
            1,
            64,
        )
        .expect("IPv4 header should fit");
        frame[offset..offset + segment_len].copy_from_slice(&segment[..segment_len]);
        offset += segment_len;

        stack
            .receive_frame(&frame[..offset], StackInstant::from_nanos(1))
            .expect("closed-port SYN should queue a reset");

        assert_eq!(
            stack.neighbor_mac(IpAddress::Ipv4(peer)),
            None,
            "an IPv4 data frame must not teach the stack its sender's Ethernet address"
        );
    }

    #[test]
    fn tcp_unknown_syn_to_local_address_queues_reset_ack() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let (syn, syn_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 10,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
        );

        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn[..syn_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("closed-port SYN should be handled");

        let frame = stack.take_outbound().expect("RST frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let reset = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert_eq!(reset.source_port, 8080);
        assert_eq!(reset.destination_port, 49152);
        assert_eq!(reset.sequence, 0);
        assert_eq!(reset.acknowledgement, 11);
        assert_eq!(reset.flags, TcpFlags::RST.union(TcpFlags::ACK));
        assert!(reset.payload.is_empty());
    }

    #[test]
    fn tcp_unknown_ack_to_local_address_queues_reset() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let (ack, ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 10,
                acknowledgement: 99,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
        );

        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&ack[..ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("closed-port ACK should be handled");

        let frame = stack.take_outbound().expect("RST frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let reset = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert_eq!(reset.source_port, 8080);
        assert_eq!(reset.destination_port, 49152);
        assert_eq!(reset.sequence, 99);
        assert_eq!(reset.acknowledgement, 0);
        assert_eq!(reset.flags, TcpFlags::RST);
        assert!(reset.payload.is_empty());
    }

    #[test]
    fn tcp_unknown_reset_does_not_answer_reset() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let (reset, reset_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 10,
                acknowledgement: 99,
                flags: TcpFlags::RST,
                window_size: 0,
            },
        );

        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&reset[..reset_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("unknown RST should be ignored");

        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn tcp_wildcard_listener_ignores_foreign_unicast_destination() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let foreign = Ipv4Address::new([192, 0, 2, 11]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let listener = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("wildcard TCP listener should bind");
        let (segment, segment_len) = tcp_segment(
            peer,
            foreign,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 10,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
        );
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv4)
                .expect("Ethernet header should fit");
        offset += Ipv4Packet::encode_header(
            &mut frame[offset..],
            peer,
            foreign,
            crate::IpProtocol::Tcp,
            segment_len,
            1,
            64,
        )
        .expect("IPv4 header should fit");
        frame[offset..offset + segment_len].copy_from_slice(&segment[..segment_len]);
        offset += segment_len;

        stack
            .receive_frame(&frame[..offset], StackInstant::from_nanos(1))
            .expect("foreign TCP frame should parse");
        stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("TCP drive should not emit for foreign destination");

        assert_eq!(stack.take_tcp_accept(listener), Ok(None));
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn tcp_pure_ack_does_not_queue_readable_event() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, _) = open_established_tcp_stack(local, peer);
        let (ack, ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
        );

        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&ack[..ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("pure ACK should be accepted");

        assert!(stack.take_event().is_none());
    }

    #[test]
    fn tcp_payload_queues_readable_event() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);
        let (payload, payload_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            b"payload",
        );

        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&payload[..payload_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("payload should be accepted");

        assert_eq!(stack.take_event(), Some(StackEvent::TcpReadable { socket }));
        assert!(stack.take_event().is_none());
    }

    #[test]
    fn tcp_fin_queues_readable_event_for_eof() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);
        let (fin, fin_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
            },
        );

        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&fin[..fin_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("FIN should be accepted");

        assert_eq!(stack.take_event(), Some(StackEvent::TcpReadable { socket }));
        assert_eq!(
            stack.tcp_read(socket, 1, StackInstant::from_nanos(3)),
            Ok(TcpReadState::Closed(TcpCloseKind::Graceful))
        );
    }

    #[test]
    fn tcp_read_reports_reset_after_peer_rst_mid_stream() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);
        let (payload, payload_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            b"ok",
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&payload[..payload_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("payload should be accepted");
        let (reset, reset_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 103,
                acknowledgement: 8,
                flags: TcpFlags::RST.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&reset[..reset_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(3),
            )
            .expect("in-window RST should be accepted");

        assert_eq!(stack.take_event(), Some(StackEvent::TcpReadable { socket }));
        // The reset is a wakeup of its own: a reader parked on this
        // socket has nothing else left to wait for.
        assert_eq!(stack.take_event(), Some(StackEvent::TcpClosed { socket }));
        // Bytes the peer delivered before resetting are still the
        // reader's; the reset is what follows them.
        assert_eq!(
            stack.tcp_read(socket, 8, StackInstant::from_nanos(4)),
            Ok(TcpReadState::Data(Bytes::from_static(b"ok")))
        );
        assert_eq!(
            stack.tcp_read(socket, 8, StackInstant::from_nanos(5)),
            Ok(TcpReadState::Closed(TcpCloseKind::Reset))
        );
    }

    #[test]
    fn tcp_read_reports_eof_after_local_close_follows_peer_fin() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);
        let (fin, fin_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&fin[..fin_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("FIN should be accepted");
        stack
            .tcp_shutdown_send(socket)
            .expect("local close should follow the peer's FIN");

        // LAST-ACK has consumed the peer's FIN just as CLOSE-WAIT did,
        // so the stream is still over rather than pending.
        assert_eq!(
            stack.tcp_read(socket, 8, StackInstant::from_nanos(3)),
            Ok(TcpReadState::Closed(TcpCloseKind::Graceful))
        );
    }

    #[test]
    fn tcp_time_wait_expiry_queues_closed_event() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);
        stack
            .tcp_shutdown_send(socket)
            .expect("active close should start");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("FIN should be queued");
        let _ = stack.take_outbound().expect("FIN frame should be queued");
        let (fin_ack, fin_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 9,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&fin_ack[..fin_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(3),
            )
            .expect("peer FIN should enter TIME_WAIT");
        while stack.take_event().is_some() {}
        assert_eq!(
            stack.tcp_read(socket, 8, StackInstant::from_nanos(4)),
            Ok(TcpReadState::Closed(TcpCloseKind::Graceful))
        );

        stack
            .drive_tcp(StackInstant::from_nanos(
                3 + crate::tcp::TCP_TIME_WAIT_NANOS,
            ))
            .expect("TIME_WAIT timer should expire");

        assert_eq!(stack.take_event(), Some(StackEvent::TcpClosed { socket }));
        assert_eq!(
            stack.tcp_read(socket, 8, StackInstant::from_nanos(5)),
            Ok(TcpReadState::Closed(TcpCloseKind::Graceful))
        );
        // The retirement happens once, on the transition; a second
        // drive over the same closed socket has nothing to report.
        stack
            .drive_tcp(StackInstant::from_nanos(
                4 + crate::tcp::TCP_TIME_WAIT_NANOS,
            ))
            .expect("closed socket should stay closed");
        assert_eq!(stack.take_event(), None);
    }

    #[test]
    fn tcp_time_wait_retains_tuple_until_deadline() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let local_endpoint = TcpEndpoint {
            address: IpAddress::Ipv4(local),
            port: 49152,
        };
        let remote_endpoint = TcpEndpoint {
            address: IpAddress::Ipv4(peer),
            port: 80,
        };
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_tcp_connect(local_endpoint, remote_endpoint, 7)
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");
        stack
            .tcp_shutdown_send(socket)
            .expect("active close should start");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("FIN should be queued");
        let fin_frame = stack.take_outbound().expect("FIN frame should be queued");
        let ethernet =
            EthernetFrame::parse(fin_frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let fin = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert!(fin.flags.contains(TcpFlags::FIN));

        let (fin_ack, fin_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: fin.sequence.wrapping_add(1),
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
            },
        );
        let time_wait_started = 3;
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&fin_ack[..fin_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(time_wait_started),
            )
            .expect("peer FIN should enter TIME_WAIT");

        assert_eq!(
            stack.open_tcp_connect(local_endpoint, remote_endpoint, 99),
            Err(StackError::AddressInUse)
        );
        stack
            .drive_tcp(StackInstant::from_nanos(
                time_wait_started + crate::tcp::TCP_TIME_WAIT_NANOS,
            ))
            .expect("TIME_WAIT timer should expire");
        assert!(
            stack
                .open_tcp_connect(local_endpoint, remote_endpoint, 99)
                .is_ok()
        );
    }

    /// The endpoints [`open_established_tcp_stack`] connects, so a
    /// close test can ask whether the four-tuple is free again.
    fn established_endpoints(local: Ipv4Address, peer: Ipv4Address) -> (TcpEndpoint, TcpEndpoint) {
        (
            TcpEndpoint {
                address: IpAddress::Ipv4(local),
                port: 49152,
            },
            TcpEndpoint {
                address: IpAddress::Ipv4(peer),
                port: 80,
            },
        )
    }

    /// The flags, sequence and acknowledgement of the next queued
    /// frame, so a close test reads what went on the wire rather than
    /// the state the stack was left in.
    fn take_tcp_segment(stack: &mut Stack) -> Option<(TcpFlags, u32, u32)> {
        let frame = stack.take_outbound()?;
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let tcp = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        Some((tcp.flags, tcp.sequence, tcp.acknowledgement))
    }

    /// The peer's FIN, acknowledging everything this side has sent.
    fn deliver_peer_fin(
        stack: &mut Stack,
        local: Ipv4Address,
        peer: Ipv4Address,
        acknowledgement: u32,
        now: u64,
    ) {
        let (fin, fin_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&fin[..fin_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(now),
            )
            .expect("the peer's FIN should be accepted");
    }

    /// A close that follows an explicit shutdown adds nothing to the
    /// wire and finishes the sequence the shutdown started.
    ///
    /// On `dev` the close dropped the socket instead: the FIN had gone
    /// out, but the peer's FIN then met a stack that no longer owned
    /// the four-tuple, so it was answered with a bare reset from
    /// `tcp_reset_response` and the connection never reached
    /// `TIME-WAIT`.
    #[test]
    fn tcp_close_after_a_shutdown_finishes_the_sequence() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);

        stack
            .tcp_shutdown_send(socket)
            .expect("the guest's shutdown should start the close");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("the FIN should be queued");
        let (flags, fin_sequence, _) =
            take_tcp_segment(&mut stack).expect("the shutdown owes the peer a FIN");
        assert!(flags.contains(TcpFlags::FIN));
        while stack.take_outbound().is_some() {}

        assert_eq!(
            stack.close_tcp_socket(socket, StackInstant::from_nanos(3)),
            Ok(TcpCloseOutcome::Finishing),
            "a socket that has already sent its FIN finishes the sequence it started"
        );
        stack
            .drive_tcp(StackInstant::from_nanos(3))
            .expect("the close should queue nothing new");
        assert_eq!(
            take_tcp_segment(&mut stack),
            None,
            "the FIN is already on the wire; the close owes the peer nothing more"
        );

        deliver_peer_fin(&mut stack, local, peer, fin_sequence.wrapping_add(1), 4);
        stack
            .drive_tcp(StackInstant::from_nanos(4))
            .expect("the peer's FIN should be acknowledged");
        let (flags, _, acknowledgement) =
            take_tcp_segment(&mut stack).expect("TIME-WAIT owes the peer's FIN an acknowledgement");
        assert_eq!(flags, TcpFlags::ACK);
        assert_eq!(acknowledgement, 102);
        assert!(
            stack
                .tcp_read(socket, 8, StackInstant::from_nanos(5))
                .is_ok(),
            "the stack owns the socket until TIME-WAIT ends"
        );

        stack
            .drive_tcp(StackInstant::from_nanos(
                4 + crate::tcp::TCP_TIME_WAIT_NANOS,
            ))
            .expect("the 2MSL timer should expire");
        assert_eq!(
            stack.tcp_read(socket, 8, StackInstant::from_nanos(6)),
            Err(StackError::UnknownSocket),
            "the slot is released when the state machine reaches Closed"
        );
    }

    /// A close with nothing left to read is the ordinary close of RFC
    /// 9293 3.6, and the stack is what sends its FIN.
    ///
    /// On `dev` this assertion fails at the first `take_tcp_segment`:
    /// the close queued no segment at all, which is #224.
    #[test]
    fn tcp_close_with_an_empty_receive_queue_sends_a_fin() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);

        assert_eq!(
            stack.close_tcp_socket(socket, StackInstant::from_nanos(2)),
            Ok(TcpCloseOutcome::Finishing)
        );
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("the close should queue a FIN");
        let (flags, fin_sequence, _) =
            take_tcp_segment(&mut stack).expect("a close with nothing unread owes its peer a FIN");
        assert!(flags.contains(TcpFlags::FIN));
        assert_eq!(fin_sequence, 8, "the FIN carries this side's send sequence");

        deliver_peer_fin(&mut stack, local, peer, fin_sequence.wrapping_add(1), 3);
        stack
            .drive_tcp(StackInstant::from_nanos(
                3 + crate::tcp::TCP_TIME_WAIT_NANOS,
            ))
            .expect("the 2MSL timer should expire");
        assert_eq!(
            stack.tcp_read(socket, 8, StackInstant::from_nanos(4)),
            Err(StackError::UnknownSocket),
            "the orphan reclaims itself once the sequence is over"
        );
    }

    /// A close that abandons data nobody read is an abort, and RFC 9293
    /// 3.6.1 aborts with a reset rather than a FIN.
    ///
    /// On `dev` the close put nothing on the wire, so the peer went on
    /// believing in a connection whose reader had gone.
    #[test]
    fn tcp_close_with_unread_data_resets_and_reclaims_at_once() {
        const UNREAD: &[u8] = b"unread";

        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (local_endpoint, remote_endpoint) = established_endpoints(local, peer);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);

        let (data, data_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            UNREAD,
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&data[..data_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("the peer's data should be queued");
        while stack.take_outbound().is_some() {}

        assert_eq!(
            stack.close_tcp_socket(socket, StackInstant::from_nanos(3)),
            Ok(TcpCloseOutcome::Reclaimed),
            "an aborted connection has no sequence left to run"
        );
        let (flags, sequence, acknowledgement) =
            take_tcp_segment(&mut stack).expect("an abort owes its peer a reset");
        assert_eq!(flags, TcpFlags::RST.union(TcpFlags::ACK));
        assert_eq!(sequence, 8, "the reset carries this side's send sequence");
        assert_eq!(
            acknowledgement,
            101 + UNREAD.len() as u32,
            "and the acknowledgement this side would otherwise have sent"
        );

        assert_eq!(
            stack.tcp_read(socket, 8, StackInstant::from_nanos(4)),
            Err(StackError::UnknownSocket)
        );
        assert!(
            stack
                .open_tcp_connect(local_endpoint, remote_endpoint, 7)
                .is_ok(),
            "an abort frees the four-tuple immediately: there is no TIME-WAIT after a reset"
        );
    }

    /// An orphan holds its four-tuple for the whole of `TIME-WAIT` and
    /// hands back its slot, its port and its timers at the 2MSL
    /// deadline, with nobody left to tell.
    #[test]
    fn tcp_orphan_is_reclaimed_when_time_wait_expires() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (local_endpoint, remote_endpoint) = established_endpoints(local, peer);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);

        assert_eq!(
            stack.close_tcp_socket(socket, StackInstant::from_nanos(2)),
            Ok(TcpCloseOutcome::Finishing)
        );
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("the close should queue a FIN");
        let (flags, fin_sequence, _) =
            take_tcp_segment(&mut stack).expect("the close owes its peer a FIN");
        assert!(flags.contains(TcpFlags::FIN));

        let time_wait_started = 3;
        deliver_peer_fin(
            &mut stack,
            local,
            peer,
            fin_sequence.wrapping_add(1),
            time_wait_started,
        );
        assert_eq!(
            stack.open_tcp_connect(local_endpoint, remote_endpoint, 99),
            Err(StackError::AddressInUse),
            "TIME-WAIT holds the four-tuple whether or not the connection still has an owner"
        );
        while stack.take_event().is_some() {}

        stack
            .drive_tcp(StackInstant::from_nanos(
                time_wait_started + crate::tcp::TCP_TIME_WAIT_NANOS,
            ))
            .expect("the 2MSL timer should expire");
        assert_eq!(
            stack.tcp_read(socket, 8, StackInstant::from_nanos(5)),
            Err(StackError::UnknownSocket),
            "the orphan's slot goes back to the slab when it reaches Closed"
        );
        assert_eq!(
            stack.take_event(),
            None,
            "an orphan has no owner to tell that it closed"
        );
        assert!(
            stack
                .open_tcp_connect(local_endpoint, remote_endpoint, 99)
                .is_ok(),
            "and its local port is free again"
        );
    }

    /// An orphan that still owes its peer data is counted, with that
    /// data, until the sweep reclaims it; `sockets` counts it throughout.
    #[test]
    fn tcp_counters_report_orphans_with_their_queued_data_until_swept() {
        const PAYLOAD: &[u8] = &[0x5a; 100];
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);

        let live = stack.tcp_counters();
        assert_eq!((live.sockets, live.orphan_sockets), (1, 0));
        assert_eq!(live.orphan_send_queued_bytes, 0);

        assert_eq!(
            stack.tcp_send_bytes(socket, &mut Bytes::from_static(PAYLOAD)),
            Ok(PAYLOAD.len())
        );
        assert_eq!(
            stack.close_tcp_socket(socket, StackInstant::from_nanos(2)),
            Ok(TcpCloseOutcome::Finishing)
        );
        let orphaned = stack.tcp_counters();
        assert_eq!(
            (orphaned.sockets, orphaned.orphan_sockets),
            (1, 1),
            "an orphan keeps its slot, so `sockets` still counts it"
        );
        assert!(
            orphaned.orphan_send_queued_bytes >= PAYLOAD.len() as u64,
            "the unsent payload is still owed: {orphaned:?}"
        );

        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("the close should queue the data and a FIN");
        // The turn runs until the socket has nothing left to send, so
        // the FIN follows the data in the same pass.
        let mut sent = Vec::new();
        while let Some(segment) = take_tcp_segment(&mut stack) {
            sent.push(segment);
        }
        assert!(
            stack.tcp_counters().orphan_send_queued_bytes > 0,
            "sent but unacknowledged data is still owed"
        );

        // The peer acknowledges the data but not yet the FIN. This
        // side's data starts at sequence 8 (see
        // `open_established_tcp_stack`).
        let (ack, ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8 + PAYLOAD.len() as u32,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&ack[..ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(3),
            )
            .expect("the peer's acknowledgement should be accepted");
        stack
            .drive_tcp(StackInstant::from_nanos(3))
            .expect("the acknowledged data leaves only the FIN in flight");
        assert_eq!(
            take_tcp_segment(&mut stack),
            None,
            "the FIN went out with the data and is not resent"
        );
        let (flags, fin_sequence, _) = sent
            .iter()
            .copied()
            .find(|(flags, ..)| flags.contains(TcpFlags::FIN))
            .expect("the close owes its peer a FIN");
        assert!(flags.contains(TcpFlags::FIN));
        let finishing = stack.tcp_counters();
        assert_eq!(
            (
                finishing.orphan_fin_wait_1,
                finishing.orphan_fin_wait_2,
                finishing.orphan_closing,
                finishing.orphan_last_ack,
                finishing.orphan_time_wait,
                finishing.orphan_other_state,
                finishing.orphan_retransmit_armed,
            ),
            (1, 0, 0, 0, 0, 0, 1),
            "an orphan whose FIN is unacknowledged is in FIN-WAIT-1 with its timer armed"
        );

        let time_wait_started = 3;
        deliver_peer_fin(
            &mut stack,
            local,
            peer,
            fin_sequence.wrapping_add(1),
            time_wait_started,
        );
        let waiting = stack.tcp_counters();
        assert_eq!(
            (
                waiting.orphan_sockets,
                waiting.orphan_fin_wait_1,
                waiting.orphan_time_wait,
                waiting.orphan_other_state,
                waiting.orphan_retransmit_armed,
            ),
            (1, 0, 1, 0, 0),
            "the peer's FIN-ACK leaves the orphan in TIME-WAIT with nothing in flight"
        );
        stack
            .drive_tcp(StackInstant::from_nanos(
                time_wait_started + crate::tcp::TCP_TIME_WAIT_NANOS,
            ))
            .expect("the 2MSL timer should expire");
        let swept = stack.tcp_counters();
        assert_eq!(
            (
                swept.sockets,
                swept.orphan_sockets,
                swept.orphan_send_queued_bytes
            ),
            (0, 0, 0),
            "a swept orphan leaves the counters"
        );
        assert_eq!(
            (
                swept.orphan_time_wait,
                swept.orphan_other_state,
                swept.orphan_retransmit_armed
            ),
            (0, 0, 0),
            "a swept orphan leaves the counters"
        );
    }

    /// A slab that orphans fill is the stack's to report, not to panic
    /// on: a close keeps its socket for the whole of `TIME-WAIT`, so a
    /// guest that opens and closes faster than 2MSL drains reaches a
    /// full slab through calls it is entitled to make.
    #[test]
    fn tcp_open_reports_a_full_slab_of_time_wait_orphans() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let remote_endpoint = TcpEndpoint {
            address: IpAddress::Ipv4(peer),
            port: 80,
        };
        let endpoint_for = |index: usize| TcpEndpoint {
            address: IpAddress::Ipv4(local),
            port: 40_000 + u16::try_from(index).expect("slab index fits a port offset"),
        };
        let receive = |stack: &mut Stack, port: u16, header: TcpHeader, now: u64| {
            let (segment, len) = tcp_segment(
                peer,
                local,
                TcpHeader {
                    destination_port: port,
                    ..header
                },
            );
            stack
                .receive_tcp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    &Bytes::copy_from_slice(&segment[..len]),
                    RxFrameOffload::none(),
                    StackInstant::from_nanos(now),
                )
                .expect("the peer's segment should be accepted");
        };

        for index in 0..MAX_TCP_SOCKETS {
            let local_endpoint = endpoint_for(index);
            let socket = stack
                .open_tcp_connect(local_endpoint, remote_endpoint, 7)
                .expect("a slot is free while the slab is filling");
            receive(
                &mut stack,
                local_endpoint.port,
                TcpHeader {
                    source_port: 80,
                    destination_port: 0,
                    sequence: 100,
                    acknowledgement: 8,
                    flags: TcpFlags::SYN.union(TcpFlags::ACK),
                    window_size: u16::MAX,
                },
                1,
            );
            assert_eq!(
                stack.close_tcp_socket(socket, StackInstant::from_nanos(2)),
                Ok(TcpCloseOutcome::Finishing)
            );
            stack
                .drive_tcp(StackInstant::from_nanos(2))
                .expect("the close should queue a FIN");
            let mut fin_sequence = None;
            while let Some((flags, sequence, _)) = take_tcp_segment(&mut stack) {
                if flags.contains(TcpFlags::FIN) {
                    fin_sequence = Some(sequence);
                }
            }
            receive(
                &mut stack,
                local_endpoint.port,
                TcpHeader {
                    source_port: 80,
                    destination_port: 0,
                    sequence: 101,
                    acknowledgement: fin_sequence
                        .expect("the close owes its peer a FIN")
                        .wrapping_add(1),
                    flags: TcpFlags::ACK.union(TcpFlags::FIN),
                    window_size: u16::MAX,
                },
                3,
            );
            while stack.take_outbound().is_some() {}
            while stack.take_event().is_some() {}
        }

        assert_eq!(
            stack.open_tcp_connect(endpoint_for(MAX_TCP_SOCKETS), remote_endpoint, 7),
            Err(StackError::TcpSocketsExhausted)
        );
        assert_eq!(
            stack.open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 8080,
                },
                TcpListenBacklog::try_new(1).expect("a backlog of one is representable"),
            ),
            Err(StackError::TcpSocketsExhausted)
        );

        stack
            .drive_tcp(StackInstant::from_nanos(
                3 + crate::tcp::TCP_TIME_WAIT_NANOS,
            ))
            .expect("the 2MSL timers should expire");
        assert!(
            stack
                .open_tcp_connect(endpoint_for(MAX_TCP_SOCKETS), remote_endpoint, 7)
                .is_ok(),
            "the slots come back once TIME-WAIT drains"
        );
    }

    #[test]
    fn tcp_stack_accepts_replaceable_congestion_control() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new_with_congestion(
            StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET),
            NewReno::new(1460),
        );

        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");

        assert_eq!(
            stack
                .tcp_socket(socket)
                .expect("test socket should exist")
                .congestion()
                .algorithm_name(),
            "newreno"
        );
    }

    #[test]
    fn passive_open_queues_accepted_stream_after_handshake() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let listener = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("wildcard TCP listener should allocate");

        let syn_ack = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49152, 1);
        assert!(syn_ack.flags.contains(TcpFlags::SYN.union(TcpFlags::ACK)));
        assert_eq!(syn_ack.acknowledgement, 11);
        assert_eq!(syn_ack.maximum_segment_size, Some(1460));
        assert_eq!(
            syn_ack.window_scale,
            Some(crate::tcp::TCP_LOCAL_WINDOW_SCALE)
        );
        assert!(syn_ack.sack_permitted);
        assert!(syn_ack.timestamp_present);

        let (ack, ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: syn_ack.sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&ack[..ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("final ACK should establish accepted socket");

        let accepted = stack
            .take_tcp_accept(listener)
            .expect("accept poll should succeed")
            .expect("accepted stream should be queued");
        assert_eq!(
            accepted.remote,
            TcpEndpoint {
                address: IpAddress::Ipv4(peer),
                port: 49152,
            }
        );
    }

    #[test]
    fn removing_a_retired_socket_keeps_a_reused_four_tuple_indexed() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let listener = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("TCP listener should allocate");

        // Establish connection A on (local:8080, peer:49152).
        let syn_ack_a = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49152, 1);
        let (ack_a, ack_a_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: syn_ack_a.sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&ack_a[..ack_a_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("first handshake ACK should succeed");
        let first = stack
            .take_tcp_accept(listener)
            .expect("accept should succeed")
            .expect("first connection should be queued")
            .socket;

        // Reset connection A so it is retired (de-indexed) while still in the slab.
        let (rst_a, rst_a_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: 0,
                flags: TcpFlags::RST,
                window_size: 0,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&rst_a[..rst_a_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(3),
            )
            .expect("RST should retire the first connection");
        assert_eq!(stack.tcp_state(first), Ok(crate::TcpState::Closed));

        // Establish connection B on the exact same four-tuple before dropping A.
        let syn_ack_b = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49152, 4);
        let (ack_b, ack_b_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: syn_ack_b.sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&ack_b[..ack_b_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(5),
            )
            .expect("second handshake ACK should succeed");
        let second = stack
            .take_tcp_accept(listener)
            .expect("accept should succeed")
            .expect("second connection should be queued")
            .socket;
        assert_ne!(first, second);

        // Dropping the retired socket must not de-index the newer connection.
        stack
            .remove_tcp_socket(first, StackInstant::from_nanos(6))
            .expect("retired socket should be removed");

        let (data, data_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: syn_ack_b.sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            b"alive",
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&data[..data_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(7),
            )
            .expect("segment for the newer connection must still route");
        assert_eq!(
            stack.tcp_read(second, 16, StackInstant::from_nanos(8)),
            Ok(TcpReadState::Data(Bytes::from_static(b"alive")))
        );
    }

    #[test]
    fn passive_open_completing_ack_with_payload_and_fin_is_accepted_and_readable() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let listener = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("TCP listener should allocate");

        // Completing ACK carrying both payload and FIN.
        let syn_ack = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49152, 1);
        let (ack_fin, ack_fin_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: syn_ack.sequence.wrapping_add(1),
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
            },
            b"hello",
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&ack_fin[..ack_fin_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("completing ACK with payload and FIN should succeed");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("ACK for piggybacked payload and FIN should be queued");

        let frame = stack
            .take_outbound()
            .expect("stack must acknowledge piggybacked payload and FIN");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let tcp = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert_eq!(tcp.flags, TcpFlags::ACK);
        assert_eq!(tcp.acknowledgement, 17);

        let accepted = stack
            .take_tcp_accept(listener)
            .expect("accept should succeed")
            .expect("connection completed with FIN must still be accepted");
        assert_eq!(
            stack.tcp_state(accepted.socket),
            Ok(crate::TcpState::CloseWait)
        );
        assert_eq!(
            stack.tcp_read(accepted.socket, 32, StackInstant::from_nanos(3)),
            Ok(TcpReadState::Data(Bytes::from_static(b"hello")))
        );
        assert_eq!(
            stack.tcp_read(accepted.socket, 32, StackInstant::from_nanos(4)),
            Ok(TcpReadState::Closed(TcpCloseKind::Graceful))
        );

        // Completing ACK carrying payload without FIN stays Established.
        let syn_ack_data = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49153, 5);
        let (ack_data, ack_data_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 49153,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: syn_ack_data.sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            b"ping",
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&ack_data[..ack_data_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(6),
            )
            .expect("completing ACK with payload should succeed");
        stack
            .drive_tcp(StackInstant::from_nanos(6))
            .expect("ACK for piggybacked payload should be queued");
        let frame = stack
            .take_outbound()
            .expect("stack must acknowledge piggybacked payload");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let tcp = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert_eq!(tcp.flags, TcpFlags::ACK);
        assert_eq!(tcp.acknowledgement, 15);

        let accepted = stack
            .take_tcp_accept(listener)
            .expect("accept should succeed")
            .expect("connection completed with payload must be accepted");
        assert_eq!(
            stack.tcp_state(accepted.socket),
            Ok(crate::TcpState::Established)
        );
        assert_eq!(
            stack.tcp_read(accepted.socket, 32, StackInstant::from_nanos(7)),
            Ok(TcpReadState::Data(Bytes::from_static(b"ping")))
        );
    }

    #[test]
    fn time_wait_lost_final_ack_answers_retransmitted_fin_and_restarts_2msl() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let listener = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("TCP listener should allocate");

        let syn_ack = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49152, 1);
        let (ack, ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: syn_ack.sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&ack[..ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("handshake ACK should establish");
        let accepted = stack
            .take_tcp_accept(listener)
            .expect("accept should succeed")
            .expect("connection should be queued")
            .socket;

        // Active close: send FIN, peer ACKs and sends FIN -> enter TIME-WAIT.
        stack
            .tcp_shutdown_send(accepted)
            .expect("shutdown_send should succeed");
        stack
            .drive_tcp(StackInstant::from_nanos(3))
            .expect("FIN should be queued");
        let fin_frame = stack.take_outbound().expect("FIN frame should be queued");
        let fin_eth = EthernetFrame::parse(fin_frame.as_slice()).expect("Ethernet should parse");
        let fin_ip = Ipv4Packet::parse(fin_eth.payload).expect("IPv4 should parse");
        let fin_tcp = TcpPacket::parse(fin_ip.payload).expect("TCP should parse");
        assert!(fin_tcp.flags.contains(TcpFlags::FIN));

        let entered_time_wait_at = 10;
        let (peer_fin, peer_fin_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: fin_tcp.sequence.wrapping_add(1),
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&peer_fin[..peer_fin_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(entered_time_wait_at),
            )
            .expect("peer FIN should move socket to TIME-WAIT");
        assert_eq!(stack.tcp_state(accepted), Ok(crate::TcpState::TimeWait));

        // Drop the first final ACK to simulate network loss.
        stack
            .drive_tcp(StackInstant::from_nanos(entered_time_wait_at))
            .expect("initial TIME-WAIT ACK should be queued");
        let _lost_ack = stack
            .take_outbound()
            .expect("initial TIME-WAIT ACK should be emitted");

        // Peer retransmits FIN at RCV.NXT - 1 (sequence 11).
        let retransmitted_at = entered_time_wait_at + 1_000_000_000;
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&peer_fin[..peer_fin_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(retransmitted_at),
            )
            .expect("retransmitted FIN in TIME-WAIT should be handled");
        stack
            .drive_tcp(StackInstant::from_nanos(retransmitted_at))
            .expect("ACK for retransmitted FIN should be queued");

        let retry_ack = stack
            .take_outbound()
            .expect("retransmitted FIN in TIME-WAIT must draw a fresh ACK");
        let retry_eth = EthernetFrame::parse(retry_ack.as_slice()).expect("Ethernet should parse");
        let retry_ip = Ipv4Packet::parse(retry_eth.payload).expect("IPv4 should parse");
        let retry_tcp = TcpPacket::parse(retry_ip.payload).expect("TCP should parse");
        assert_eq!(retry_tcp.flags, TcpFlags::ACK);
        assert_eq!(retry_tcp.acknowledgement, 12);

        // Original 2MSL deadline passes without closing; the restarted 2MSL closes it.
        stack
            .drive_tcp(StackInstant::from_nanos(
                entered_time_wait_at + crate::tcp::TCP_TIME_WAIT_NANOS,
            ))
            .expect("drive at original 2MSL should succeed");
        assert_eq!(stack.tcp_state(accepted), Ok(crate::TcpState::TimeWait));

        stack
            .drive_tcp(StackInstant::from_nanos(
                retransmitted_at + crate::tcp::TCP_TIME_WAIT_NANOS,
            ))
            .expect("drive at restarted 2MSL should succeed");
        assert_eq!(stack.tcp_state(accepted), Ok(crate::TcpState::Closed));
    }

    /// Closing a listener resets the connections its backlog still
    /// holds.
    ///
    /// A queued connection has no other owner: nobody will ever accept
    /// it, and its peer finished a handshake with a port that is about
    /// to stop existing. Dropping the socket silently would leave that
    /// peer retransmitting until its own timeout, into a stack that no
    /// longer owns the four-tuple (#191).
    #[test]
    fn closing_a_listener_resets_the_backlog_it_never_handed_out() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let listener = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("wildcard TCP listener should allocate");
        let syn_ack = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49152, 1);
        let (ack, ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: syn_ack.sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&ack[..ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("final ACK should establish the accepted socket");
        assert!(
            stack
                .tcp_accept_pending(listener)
                .expect("the listener should report its queue"),
            "the connection is queued and nobody has accepted it"
        );
        while stack.take_outbound().is_some() {}

        stack
            .remove_tcp_socket(listener, StackInstant::from_nanos(3))
            .expect("the listener should be removable");

        let frame = stack
            .take_outbound()
            .expect("the queued connection should be reset");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let reset = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert_eq!(reset.source_port, 8080);
        assert_eq!(reset.destination_port, 49152);
        assert_eq!(reset.flags, TcpFlags::RST.union(TcpFlags::ACK));
        assert_eq!(
            reset.sequence,
            syn_ack.sequence.wrapping_add(1),
            "the reset carries the sequence the peer is expecting"
        );
        assert_eq!(reset.acknowledgement, 11);
        assert!(reset.payload.is_empty());
        assert!(
            stack.take_outbound().is_none(),
            "one reset, for the one connection that was queued"
        );

        assert!(stack.tcp_socket(listener).is_err());
        assert_eq!(
            stack.tcp.active_len(),
            0,
            "the listener and its backlog release every socket they held"
        );
    }

    /// A connection the guest already accepted outlives the listener it
    /// arrived on: it has its own handle and its own peer, and only the
    /// backlog belongs to the listener.
    #[test]
    fn closing_a_listener_leaves_an_accepted_connection_alive() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let listener = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("wildcard TCP listener should allocate");
        let syn_ack = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49152, 1);
        let (ack, ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: syn_ack.sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&ack[..ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("final ACK should establish the accepted socket");
        let accepted = stack
            .take_tcp_accept(listener)
            .expect("accept poll should succeed")
            .expect("the connection should be queued")
            .socket;
        while stack.take_outbound().is_some() {}

        stack
            .remove_tcp_socket(listener, StackInstant::from_nanos(3))
            .expect("the listener should be removable");

        assert!(
            stack.take_outbound().is_none(),
            "an accepted connection is not reset by its listener's close"
        );
        assert!(
            stack.tcp_socket(accepted).is_ok(),
            "an accepted connection outlives the listener it arrived on"
        );
        assert_eq!(
            stack
                .tcp_send_bytes(accepted, &mut Bytes::from_static(b"hello"))
                .expect("the accepted connection should still send"),
            5
        );
    }

    #[test]
    fn passive_open_backlog_limits_pending_and_ready_children() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let first_peer = Ipv4Address::new([192, 0, 2, 20]);
        let second_peer = Ipv4Address::new([192, 0, 2, 21]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        for peer in [first_peer, second_peer] {
            stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(peer),
                mac: PEER_MAC,
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
        }
        let listener = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8080,
                },
                TcpListenBacklog::new(1),
            )
            .expect("TCP listener should allocate");

        let first_syn_ack = drive_passive_open_to_syn_ack(&mut stack, first_peer, local, 49152, 1);

        let (first_ack, first_ack_len) = tcp_segment(
            first_peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: first_syn_ack.sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(first_peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&first_ack[..first_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(3),
            )
            .expect("first final ACK should establish accepted socket");
        assert!(stack.take_outbound().is_none());

        let (second_retry, second_retry_len) = tcp_segment(
            second_peer,
            local,
            TcpHeader {
                source_port: 49153,
                destination_port: 8080,
                sequence: 10,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(second_peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&second_retry[..second_retry_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(4),
            )
            .expect("ready-but-unaccepted backlog should still reject SYN");
        stack
            .drive_tcp(StackInstant::from_nanos(4))
            .expect("ready-backlog drive should not fail");
        assert!(stack.take_outbound().is_none());

        let accepted = stack
            .take_tcp_accept(listener)
            .expect("accept poll should succeed")
            .expect("first accepted stream should be queued");
        assert_eq!(accepted.remote.port, 49152);
        let second_syn_ack =
            drive_passive_open_to_syn_ack(&mut stack, second_peer, local, 49153, 5);
        assert!(
            second_syn_ack
                .flags
                .contains(TcpFlags::SYN.union(TcpFlags::ACK))
        );
    }

    #[test]
    fn passive_open_rst_releases_half_open_backlog_slot() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let first_peer = Ipv4Address::new([192, 0, 2, 20]);
        let second_peer = Ipv4Address::new([192, 0, 2, 21]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        for peer in [first_peer, second_peer] {
            stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(peer),
                mac: PEER_MAC,
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
        }
        stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8080,
                },
                TcpListenBacklog::new(1),
            )
            .expect("TCP listener should allocate");

        let _first_syn_ack = drive_passive_open_to_syn_ack(&mut stack, first_peer, local, 49152, 1);
        let (rst, rst_len) = tcp_segment(
            first_peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: 0,
                flags: TcpFlags::RST,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(first_peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&rst[..rst_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("half-open RST should be handled");

        let second_syn_ack =
            drive_passive_open_to_syn_ack(&mut stack, second_peer, local, 49153, 3);
        assert!(
            second_syn_ack
                .flags
                .contains(TcpFlags::SYN.union(TcpFlags::ACK))
        );
    }

    #[test]
    fn passive_open_out_of_window_rst_keeps_the_half_open_entry() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let first_peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(first_peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let listener = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8080,
                },
                TcpListenBacklog::new(1),
            )
            .expect("TCP listener should allocate");

        let _first_syn_ack = drive_passive_open_to_syn_ack(&mut stack, first_peer, local, 49152, 1);
        let (rst, rst_len) = tcp_segment(
            first_peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11 + (u32::from(u16::MAX) << crate::tcp::TCP_LOCAL_WINDOW_SCALE) + 1,
                acknowledgement: 0,
                flags: TcpFlags::RST,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(first_peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&rst[..rst_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("out-of-window half-open RST should be ignored");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("drive after an ignored RST should not fail");
        assert!(
            stack.take_outbound().is_none(),
            "RFC 5961 3.2: an out-of-window RST draws no challenge ACK"
        );

        assert!(
            is_half_open(&stack, first_peer, 49152, 8080),
            "an out-of-window RST leaves the half-open entry in place"
        );
        assert!(
            stack.tcp_listener_queues.at_bound(listener),
            "and keeps its place in the backlog"
        );
        assert_eq!(stack.tcp_listener_queues.half_open(listener), 1);
    }

    const HALF_OPEN_LOCAL: Ipv4Address = Ipv4Address::new([192, 0, 2, 10]);

    /// A distinct source address for the `index`th spoofed or genuine peer.
    fn half_open_peer(index: usize) -> Ipv4Address {
        Ipv4Address::new([10, 1, (index >> 8) as u8, index as u8])
    }

    fn half_open_stack() -> Stack {
        Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ))
    }

    fn half_open_listen(stack: &mut Stack, port: u16, backlog: usize) -> SocketId {
        stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port,
                },
                TcpListenBacklog::new(u16::try_from(backlog).expect("backlog fits u16")),
            )
            .expect("TCP listener should allocate")
    }

    fn half_open_deliver(
        stack: &mut Stack,
        peer: Ipv4Address,
        header: TcpHeader,
        now: u64,
    ) -> Result<bool, StackError> {
        let (segment, len) = tcp_segment(peer, HALF_OPEN_LOCAL, header);
        stack.receive_tcp(
            IpAddress::Ipv4(peer),
            IpAddress::Ipv4(HALF_OPEN_LOCAL),
            &Bytes::copy_from_slice(&segment[..len]),
            RxFrameOffload::none(),
            StackInstant::from_nanos(now),
        )
    }

    /// Delivers a SYN and returns the acknowledgement number the SYN-ACK
    /// it provokes carries, so a test can complete the handshake without
    /// driving the stack (the initial sequence number is a function of the
    /// four-tuple and the arrival time).
    fn half_open_syn(
        stack: &mut Stack,
        peer: Ipv4Address,
        source_port: u16,
        destination_port: u16,
        now: u64,
    ) -> u32 {
        half_open_deliver(
            stack,
            peer,
            TcpHeader {
                source_port,
                destination_port,
                sequence: 10,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
            now,
        )
        .expect("SYN should be handled");
        stack
            .tcp_initial_sequence(
                TcpEndpoint {
                    address: IpAddress::Ipv4(HALF_OPEN_LOCAL),
                    port: destination_port,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: source_port,
                },
                StackInstant::from_nanos(now),
            )
            .wrapping_add(1)
    }

    fn half_open_ack(
        stack: &mut Stack,
        peer: Ipv4Address,
        source_port: u16,
        destination_port: u16,
        acknowledgement: u32,
        now: u64,
    ) {
        half_open_deliver(
            stack,
            peer,
            TcpHeader {
                source_port,
                destination_port,
                sequence: 11,
                acknowledgement,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            now,
        )
        .expect("handshake ACK should be handled");
    }

    fn half_open_count(stack: &Stack) -> usize {
        (MAX_TCP_SOCKETS..MAX_TCP_SOCKET_INDICES)
            .filter(|index| stack.tcp.get(*index).is_some())
            .count()
    }

    fn slab_count(stack: &Stack) -> usize {
        (0..MAX_TCP_SOCKETS)
            .filter(|index| stack.tcp.get(*index).is_some())
            .count()
    }

    fn is_half_open(stack: &Stack, peer: Ipv4Address, source_port: u16, port: u16) -> bool {
        stack
            .tcp
            .find_endpoint(
                TcpEndpoint {
                    address: IpAddress::Ipv4(HALF_OPEN_LOCAL),
                    port,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: source_port,
                },
            )
            .is_some_and(is_tcp_half_open_index)
    }

    /// Spoofed SYNs from more distinct sources than the half-open table
    /// holds take no slab slot: the guest can still connect out, and a
    /// genuine client still completes a handshake and is accepted.
    #[test]
    fn syn_flood_leaves_the_slab_to_connects_and_genuine_clients() {
        let mut stack = half_open_stack();
        let listener = half_open_listen(&mut stack, 8080, MAX_TCP_ACCEPT);

        for spoofed in 0..MAX_TCP_SOCKETS + 44 {
            half_open_syn(&mut stack, half_open_peer(spoofed), 40000, 8080, 1);
        }
        assert_eq!(half_open_count(&stack), MAX_TCP_HALF_OPEN);
        assert_eq!(
            slab_count(&stack),
            1,
            "the flood holds no slab slot beyond the listener's"
        );

        let outbound = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(HALF_OPEN_LOCAL),
                    port: 50000,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::new([198, 51, 100, 1])),
                    port: 443,
                },
                1,
            )
            .expect("an outbound connect still finds a slab slot");

        let genuine = Ipv4Address::new([203, 0, 113, 7]);
        let acknowledgement = half_open_syn(&mut stack, genuine, 51000, 8080, 2);
        half_open_ack(&mut stack, genuine, 51000, 8080, acknowledgement, 3);
        let accepted = stack
            .take_tcp_accept(listener)
            .expect("accept poll should succeed")
            .expect("the genuine client completed its handshake");
        assert_eq!(accepted.remote.port, 51000);
        assert_eq!(
            stack.tcp_connect_state(accepted.socket),
            Ok(TcpConnectState::Connected)
        );
        assert_ne!(accepted.socket, outbound);
        assert_eq!(
            stack.tcp_send_bytes(accepted.socket, &mut Bytes::from_static(b"hello")),
            Ok(5),
            "an accepted connection is an ordinary slab socket"
        );
    }

    /// A half-open entry has no `SocketId`: an id that names the
    /// half-open range is unknown like any other that names nothing.
    #[test]
    fn half_open_entries_are_not_nameable_by_socket_id() {
        let mut stack = half_open_stack();
        half_open_listen(&mut stack, 8080, 4);
        half_open_syn(&mut stack, half_open_peer(0), 40000, 8080, 1);
        let index = (MAX_TCP_SOCKETS..MAX_TCP_SOCKET_INDICES)
            .find(|index| stack.tcp.get(*index).is_some())
            .expect("the SYN created a half-open entry");

        assert_eq!(
            stack.tcp_hop_limit(socket_id(index)),
            Err(StackError::UnknownSocket)
        );
        assert_eq!(
            stack.remove_tcp_socket(socket_id(index), StackInstant::from_nanos(2)),
            Err(StackError::UnknownSocket)
        );
        assert_eq!(half_open_count(&stack), 1);
    }

    /// A listener at its backlog answers a new SYN by evicting its oldest
    /// half-open entry, silently.
    #[test]
    fn listener_at_its_backlog_evicts_its_oldest_half_open_entry() {
        let mut stack = half_open_stack();
        half_open_listen(&mut stack, 8080, 3);
        for peer in 0..3 {
            half_open_syn(
                &mut stack,
                half_open_peer(peer),
                40000,
                8080,
                1 + peer as u64,
            );
        }
        assert_eq!(half_open_count(&stack), 3);

        half_open_syn(&mut stack, half_open_peer(3), 40000, 8080, 10);
        assert!(
            stack.take_outbound().is_none(),
            "eviction sends nothing: the evicted peer is owed no reset"
        );
        assert!(stack.take_event().is_none(), "eviction raises no event");
        assert!(!is_half_open(&stack, half_open_peer(0), 40000, 8080));
        for survivor in 1..4 {
            assert!(is_half_open(&stack, half_open_peer(survivor), 40000, 8080));
        }
        assert_eq!(half_open_count(&stack), 3);

        half_open_syn(&mut stack, half_open_peer(4), 40000, 8080, 11);
        assert!(!is_half_open(&stack, half_open_peer(1), 40000, 8080));
        assert!(is_half_open(&stack, half_open_peer(2), 40000, 8080));
    }

    /// A backlog full of established, unaccepted connections has no
    /// half-open entry to give up, so the SYN is dropped.
    #[test]
    fn listener_whose_backlog_is_all_established_drops_the_syn() {
        let mut stack = half_open_stack();
        let listener = half_open_listen(&mut stack, 8080, 1);
        let acknowledgement = half_open_syn(&mut stack, half_open_peer(0), 40000, 8080, 1);
        half_open_ack(
            &mut stack,
            half_open_peer(0),
            40000,
            8080,
            acknowledgement,
            2,
        );
        assert!(stack.tcp_accept_pending(listener).unwrap());

        half_open_syn(&mut stack, half_open_peer(1), 40000, 8080, 3);
        assert_eq!(half_open_count(&stack), 0, "nothing was evicted or added");
        assert!(stack.tcp_accept_pending(listener).unwrap());
    }

    /// A full table gives up the oldest entry of the listener holding the
    /// most, whichever listener the new SYN is for.
    #[test]
    fn full_table_evicts_the_oldest_entry_of_the_largest_listener() {
        let mut stack = half_open_stack();
        half_open_listen(&mut stack, 8080, MAX_TCP_ACCEPT);
        half_open_listen(&mut stack, 9090, MAX_TCP_ACCEPT);
        half_open_listen(&mut stack, 7070, MAX_TCP_ACCEPT);
        let big = MAX_TCP_HALF_OPEN - 6;
        for peer in 0..big {
            half_open_syn(&mut stack, half_open_peer(peer), 40000, 8080, 1);
        }
        for peer in 0..6 {
            half_open_syn(&mut stack, half_open_peer(1000 + peer), 40000, 9090, 2);
        }
        assert_eq!(half_open_count(&stack), MAX_TCP_HALF_OPEN);

        // A SYN for a small listener evicts from the big one, oldest first.
        half_open_syn(&mut stack, half_open_peer(2000), 40000, 7070, 3);
        assert!(!is_half_open(&stack, half_open_peer(0), 40000, 8080));
        assert!(is_half_open(&stack, half_open_peer(1), 40000, 8080));
        assert!(is_half_open(&stack, half_open_peer(2000), 40000, 7070));
        half_open_syn(&mut stack, half_open_peer(2001), 40000, 9090, 4);
        assert!(!is_half_open(&stack, half_open_peer(1), 40000, 8080));
        assert!(is_half_open(&stack, half_open_peer(1000), 40000, 9090));

        // A SYN for the big listener itself evicts that listener's oldest.
        half_open_syn(&mut stack, half_open_peer(2002), 40000, 8080, 5);
        assert!(!is_half_open(&stack, half_open_peer(2), 40000, 8080));
        assert!(is_half_open(&stack, half_open_peer(3), 40000, 8080));
        assert!(is_half_open(&stack, half_open_peer(2002), 40000, 8080));
        assert_eq!(half_open_count(&stack), MAX_TCP_HALF_OPEN);
        assert!(stack.take_outbound().is_none());
    }

    /// A completing ACK that finds the slab full is dropped with the entry
    /// kept, and the client's retransmission completes once a slot frees.
    #[test]
    fn completing_ack_finding_the_slab_full_succeeds_on_retransmission() {
        let mut stack = half_open_stack();
        let listener = half_open_listen(&mut stack, 8080, 4);
        let mut connects = ArrayVec::<SocketId, MAX_TCP_SOCKETS>::new();
        for port in 0..MAX_TCP_SOCKETS - 1 {
            connects.push(
                stack
                    .open_tcp_connect(
                        TcpEndpoint {
                            address: IpAddress::Ipv4(HALF_OPEN_LOCAL),
                            port: 20000 + port as u16,
                        },
                        TcpEndpoint {
                            address: IpAddress::Ipv4(Ipv4Address::new([198, 51, 100, 1])),
                            port: 443,
                        },
                        1,
                    )
                    .expect("outbound connect should allocate"),
            );
        }
        assert!(!stack.tcp.has_free_slot(), "the slab is full");

        let peer = half_open_peer(0);
        let acknowledgement = half_open_syn(&mut stack, peer, 40000, 8080, 1);
        assert_eq!(half_open_count(&stack), 1, "a SYN needs no slab slot");

        half_open_ack(&mut stack, peer, 40000, 8080, acknowledgement, 2);
        assert!(is_half_open(&stack, peer, 40000, 8080));
        assert!(!stack.tcp_accept_pending(listener).unwrap());
        assert!(
            stack.take_outbound().is_none(),
            "the dropped ACK is not answered with a reset"
        );

        stack
            .remove_tcp_socket(connects[0], StackInstant::from_nanos(3))
            .expect("a connect should be removable");
        half_open_ack(&mut stack, peer, 40000, 8080, acknowledgement, 4);
        assert_eq!(half_open_count(&stack), 0);
        let accepted = stack
            .take_tcp_accept(listener)
            .expect("accept poll should succeed")
            .expect("the retransmitted ACK completed the handshake");
        assert_eq!(accepted.remote.port, 40000);
    }

    /// A promoted connection is reached at its slab id: the endpoint
    /// index, the readable event and the read path all follow it out of
    /// the half-open table.
    #[test]
    fn promoted_connection_is_reached_at_its_slab_id() {
        let mut stack = half_open_stack();
        let listener = half_open_listen(&mut stack, 8080, 4);
        let peer = half_open_peer(0);
        let acknowledgement = half_open_syn(&mut stack, peer, 40000, 8080, 1);
        half_open_ack(&mut stack, peer, 40000, 8080, acknowledgement, 2);
        let accepted = stack
            .take_tcp_accept(listener)
            .expect("accept poll should succeed")
            .expect("the handshake completed");
        assert!(!is_tcp_half_open_index(socket_index(accepted.socket)));
        while stack.take_event().is_some() {}

        let (segment, len) = tcp_segment_with_payload(
            peer,
            HALF_OPEN_LOCAL,
            TcpHeader {
                source_port: 40000,
                destination_port: 8080,
                sequence: 11,
                acknowledgement,
                flags: TcpFlags::ACK.union(TcpFlags::PSH),
                window_size: u16::MAX,
            },
            b"hello",
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(HALF_OPEN_LOCAL),
                &Bytes::copy_from_slice(&segment[..len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(3),
            )
            .expect("data after the handshake should be handled");
        let mut readable = ArrayVec::<SocketId, 4>::new();
        while let Some(event) = stack.take_event() {
            if let StackEvent::TcpReadable { socket } = event {
                readable.push(socket);
            }
        }
        assert_eq!(readable.as_slice(), &[accepted.socket]);
        match stack
            .tcp_read(accepted.socket, 16, StackInstant::from_nanos(4))
            .expect("the accepted socket is readable by its id")
        {
            TcpReadState::Data(bytes) => assert_eq!(bytes.as_ref(), b"hello"),
            state => panic!("expected the peer's bytes, read {state:?}"),
        }
    }

    /// Two listeners holding the same number of entries in a full table
    /// give up whichever of their oldest entries arrived first.
    #[test]
    fn full_table_breaks_a_tie_between_listeners_by_age() {
        let mut stack = half_open_stack();
        half_open_listen(&mut stack, 8080, MAX_TCP_ACCEPT);
        half_open_listen(&mut stack, 9090, MAX_TCP_ACCEPT);
        half_open_listen(&mut stack, 7070, MAX_TCP_ACCEPT);
        let half = MAX_TCP_HALF_OPEN / 2;
        // 9090's first entry is the oldest in the table; 8080's entries
        // all arrive after it.
        half_open_syn(&mut stack, half_open_peer(1000), 40000, 9090, 1);
        for peer in 0..half {
            half_open_syn(&mut stack, half_open_peer(peer), 40000, 8080, 2);
        }
        for peer in 1..half {
            half_open_syn(&mut stack, half_open_peer(1000 + peer), 40000, 9090, 3);
        }
        assert_eq!(half_open_count(&stack), MAX_TCP_HALF_OPEN);

        half_open_syn(&mut stack, half_open_peer(2000), 40000, 7070, 4);
        assert!(!is_half_open(&stack, half_open_peer(1000), 40000, 9090));
        assert!(is_half_open(&stack, half_open_peer(0), 40000, 8080));
        assert!(is_half_open(&stack, half_open_peer(2000), 40000, 7070));
    }

    /// A half-open entry retransmits its SYN-ACK on the connection's
    /// retransmission timer and, out of retransmissions, leaves the table
    /// silently and frees its place in the backlog.
    #[test]
    fn half_open_entry_retransmits_its_syn_ack_and_times_out() {
        let mut stack = half_open_stack();
        let first = half_open_peer(0);
        let second = half_open_peer(1);
        for peer in [first, second] {
            stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(peer),
                mac: PEER_MAC,
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
        }
        half_open_listen(&mut stack, 8080, 1);

        let first_syn_ack =
            drive_passive_open_to_syn_ack(&mut stack, first, HALF_OPEN_LOCAL, 49152, 1);
        let mut retransmissions = 0;
        let mut now = 1;
        while let Some(deadline) = stack.next_tcp_deadline() {
            assert!(retransmissions < 32, "the entry never timed out");
            now = deadline.nanos();
            stack
                .drive_tcp(StackInstant::from_nanos(now))
                .expect("retransmission drive should succeed");
            while let Some(frame) = stack.take_outbound() {
                let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame");
                let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet");
                let tcp = TcpPacket::parse(ipv4.payload).expect("TCP packet");
                assert_eq!(tcp.flags, TcpFlags::SYN.union(TcpFlags::ACK));
                assert_eq!(tcp.sequence, first_syn_ack.sequence);
                retransmissions += 1;
            }
        }
        assert_eq!(
            retransmissions,
            usize::from(crate::tcp::TCP_MAX_RETRANSMISSIONS) + 1
        );
        assert_eq!(half_open_count(&stack), 0);
        assert_eq!(slab_count(&stack), 1);
        while let Some(event) = stack.take_event() {
            assert!(
                !matches!(event, StackEvent::TcpClosed { .. }),
                "a half-open entry is not a socket anyone was told about"
            );
        }

        // The backlog place is free again.
        let syn_ack =
            drive_passive_open_to_syn_ack(&mut stack, second, HALF_OPEN_LOCAL, 49153, now + 1);
        assert!(syn_ack.flags.contains(TcpFlags::SYN.union(TcpFlags::ACK)));
    }

    /// Closing a listener drops the half-open entries it still holds.
    #[test]
    fn closing_a_listener_drops_its_half_open_entries() {
        let mut stack = half_open_stack();
        let listener = half_open_listen(&mut stack, 8080, 8);
        for peer in 0..3 {
            half_open_syn(&mut stack, half_open_peer(peer), 40000, 8080, 1);
        }
        assert_eq!(half_open_count(&stack), 3);

        stack
            .remove_tcp_socket(listener, StackInstant::from_nanos(2))
            .expect("the listener should be removable");
        assert_eq!(half_open_count(&stack), 0);
        assert_eq!(stack.tcp.active_len(), 0);
    }

    #[test]
    fn tcp_exact_listener_accepts_syn() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("exact TCP listener should allocate");

        let (syn, syn_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 10,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn[..syn_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN should be accepted by exact listener");
        stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("SYN-ACK should be queued");

        let frame = stack
            .take_outbound()
            .expect("SYN-ACK frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let syn_ack = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert!(syn_ack.flags.contains(TcpFlags::SYN.union(TcpFlags::ACK)));
    }

    #[test]
    fn ipv4_tcp_fragments_reassemble_and_reach_listener() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 8080,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("TCP listener should bind");
        let (first, second) = ipv4_tcp_fragments(
            peer,
            local,
            TcpHeader {
                source_port: 49152,
                destination_port: 8080,
                sequence: 10,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
            &[],
            16,
            0x2345,
        );

        stack
            .receive_frame(&second.0[..second.1], StackInstant::from_nanos(1))
            .expect("final TCP fragment should be accepted first");
        stack
            .receive_frame(&first.0[..first.1], StackInstant::from_nanos(2))
            .expect("initial TCP fragment should complete SYN reassembly");
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("SYN-ACK should be queued after fragmented SYN");

        let frame = stack
            .take_outbound()
            .expect("fragmented SYN should queue SYN-ACK");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let syn_ack = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert!(syn_ack.flags.contains(TcpFlags::SYN.union(TcpFlags::ACK)));
    }

    #[test]
    fn tcp_read_reports_eof_after_fin_and_drained_payload() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");

        let (data_fin, data_fin_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
            },
            b"ok",
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&data_fin[..data_fin_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("data FIN should be accepted");

        assert_eq!(
            stack
                .tcp_read(socket, 8, StackInstant::from_nanos(3))
                .unwrap(),
            TcpReadState::Data(Bytes::from_static(b"ok"))
        );
        assert_eq!(
            stack
                .tcp_read(socket, 8, StackInstant::from_nanos(4))
                .unwrap(),
            TcpReadState::Closed(TcpCloseKind::Graceful)
        );
    }

    #[test]
    fn tcp_read_waits_for_missing_bytes_before_out_of_order_fin_eof() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");

        let (early_fin, early_fin_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 103,
                acknowledgement: 8,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&early_fin[..early_fin_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("out-of-order FIN should be tracked");
        assert_eq!(
            stack
                .tcp_read(socket, 8, StackInstant::from_nanos(3))
                .unwrap(),
            TcpReadState::Pending
        );

        let (payload, payload_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            b"ok",
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&payload[..payload_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(4),
            )
            .expect("missing payload should complete before FIN");

        assert_eq!(
            stack
                .tcp_read(socket, 8, StackInstant::from_nanos(5))
                .unwrap(),
            TcpReadState::Data(Bytes::from_static(b"ok"))
        );
        assert_eq!(
            stack
                .tcp_read(socket, 8, StackInstant::from_nanos(6))
                .unwrap(),
            TcpReadState::Closed(TcpCloseKind::Graceful)
        );
    }

    #[test]
    fn tcp_drive_piggybacks_ack_on_data_segment() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");
        let (request, request_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            b"r",
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&request[..request_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("payload should request an ACK");
        assert_eq!(
            stack
                .tcp_send_bytes(socket, &mut Bytes::from_static(b"w"))
                .unwrap(),
            1
        );

        stack
            .drive_tcp(StackInstant::from_nanos(3))
            .expect("data should be queued");

        let frame = stack.take_outbound().expect("data frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let data = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert!(data.flags.contains(TcpFlags::ACK));
        assert_eq!(data.payload, b"w");
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn ipv4_fragmentation_needed_caps_tcp_transmit_segment() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");
        stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("handshake ACK should be queued");
        let _ = stack
            .take_outbound()
            .expect("handshake ACK frame should be queued");
        // The error has to quote a segment the connection has in flight.
        assert_eq!(
            stack.tcp_send_bytes(socket, &mut Bytes::from_static(b"x")),
            Ok(1)
        );
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("first data should be queued");
        let _ = stack
            .take_outbound()
            .expect("first data frame should be queued");
        let (icmp, icmp_len) = ipv4_icmp_unreachable_for_tcp(
            router,
            local,
            local,
            peer,
            TcpHeader {
                source_port: 49152,
                destination_port: 80,
                sequence: 8,
                acknowledgement: 101,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            Icmpv4DestinationUnreachableCode::FragmentationNeeded { next_hop_mtu: 576 },
        );
        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(3))
            .expect("ICMPv4 fragmentation-needed should update PMTU");
        stack
            .drive_tcp(StackInstant::from_nanos(3))
            .expect("PMTU update should queue its eager retransmission");
        while stack.take_outbound().is_some() {}

        let payload = [0u8; 1024];
        assert_eq!(
            stack.tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload)),
            Ok(payload.len())
        );
        // A millisecond on: the first data segment set a pacing deadline
        // (BBR paces from its first packet, at the initial window per
        // millisecond until a round trip is measured), and this test is
        // about the segment size, not the departure time.
        stack
            .drive_tcp(StackInstant::from_nanos(1_000_000))
            .expect("PMTU-limited TCP data should be queued");

        let cap = 576 - Ipv4Packet::MIN_HEADER_LEN - TcpPacket::MIN_HEADER_LEN;
        let mut largest = 0;
        while let Some(frame) = stack.take_outbound() {
            let ethernet =
                EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
            let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
            let data = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
            assert!(data.payload.len() <= cap - data.options.raw().len());
            largest = largest.max(data.payload.len() + data.options.raw().len());
        }
        assert_eq!(largest, cap);
    }

    #[test]
    fn ipv4_fragmentation_needed_eagerly_retransmits_in_flight_tcp_segment() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");
        stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("handshake ACK should be queued");
        let _ = stack
            .take_outbound()
            .expect("handshake ACK frame should be queued");

        let payload = [0u8; 1024];
        assert_eq!(
            stack.tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload)),
            Ok(payload.len())
        );
        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("full-size TCP data should be queued");
        let original = stack
            .take_outbound()
            .expect("initial data frame should be queued");
        let ethernet =
            EthernetFrame::parse(original.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let original_tcp = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert_eq!(original_tcp.payload.len(), payload.len());

        let (icmp, icmp_len) = ipv4_icmp_unreachable_for_tcp(
            router,
            local,
            local,
            peer,
            TcpHeader {
                source_port: 49152,
                destination_port: 80,
                sequence: original_tcp.sequence,
                acknowledgement: original_tcp.acknowledgement,
                flags: original_tcp.flags,
                window_size: original_tcp.window_size,
            },
            Icmpv4DestinationUnreachableCode::FragmentationNeeded { next_hop_mtu: 576 },
        );
        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(3))
            .expect("ICMPv4 fragmentation-needed should update PMTU");
        stack
            .drive_tcp(StackInstant::from_nanos(3))
            .expect("PMTU update should queue an eager retransmission");

        let frame = stack
            .take_outbound()
            .expect("PMTU-limited retransmission should be queued before RTO");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let retransmit = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert_eq!(retransmit.sequence, original_tcp.sequence);
        assert_eq!(
            retransmit.payload.len(),
            576 - Ipv4Packet::MIN_HEADER_LEN
                - TcpPacket::MIN_HEADER_LEN
                - retransmit.options.raw().len()
        );
    }

    #[test]
    fn ipv4_path_mtu_ages_and_recovers_after_aging_interval() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let key = PathMtuKey::new(IpAddress::Ipv4(local), IpAddress::Ipv4(peer));
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let payload = [0x5au8; 1000];
        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv4(peer),
                53,
                &payload,
                1,
                StackInstant::from_nanos(1),
            ),
            Ok(payload.len())
        );
        let quoted = stack
            .take_outbound()
            .expect("initial UDP datagram should be queued");
        let (icmp, icmp_len) = ipv4_icmp_unreachable_for_udp_frame(
            router,
            local,
            quoted.as_slice(),
            Icmpv4DestinationUnreachableCode::FragmentationNeeded { next_hop_mtu: 576 },
        );
        let reduced_at = 3u64;
        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(reduced_at))
            .expect("ICMPv4 fragmentation-needed should update PMTU");

        let before_expiry = StackInstant::from_nanos(reduced_at + PATH_MTU_AGE_NANOS - 1);
        assert_eq!(stack.path_mtu.get(key, before_expiry), Some(576));
        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv4(peer),
                53,
                &payload,
                2,
                before_expiry,
            ),
            Err(StackError::PacketTooLarge)
        );

        let at_expiry = StackInstant::from_nanos(reduced_at + PATH_MTU_AGE_NANOS);
        assert_eq!(stack.path_mtu.get(key, at_expiry), None);
        assert_eq!(
            stack.effective_path_frame_mtu(key, at_expiry),
            crate::ETHERNET_FRAME_BYTES
        );
        stack
            .drive_tcp(at_expiry)
            .expect("drive_tcp should purge expired PMTU entries");
        assert!(stack.path_mtu.entries.is_empty());
        assert_eq!(
            stack.send_udp(socket, IpAddress::Ipv4(peer), 53, &payload, 3, at_expiry),
            Ok(payload.len())
        );
        assert!(stack.take_outbound().is_some());
    }

    #[test]
    fn ipv6_path_mtu_ages_and_recovers_after_aging_interval() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let router = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let key = PathMtuKey::new(IpAddress::Ipv6(local), IpAddress::Ipv6(peer));
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let payload = [0u8; 1233];
        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv6(peer),
                53,
                &payload,
                1,
                StackInstant::from_nanos(1),
            ),
            Ok(payload.len())
        );
        let quoted = stack
            .take_outbound()
            .expect("initial UDP datagram should be queued");
        let (icmp, icmp_len) =
            ipv6_icmp_packet_too_big_for_frame(router, local, quoted.as_slice(), 1280);
        let reduced_at = 2u64;
        stack
            .receive_frame(&icmp[..icmp_len], StackInstant::from_nanos(reduced_at))
            .expect("ICMPv6 Packet Too Big should update PMTU");

        let before_expiry = StackInstant::from_nanos(reduced_at + PATH_MTU_AGE_NANOS - 1);
        assert_eq!(stack.path_mtu.get(key, before_expiry), Some(1280));
        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv6(peer),
                53,
                &payload,
                2,
                before_expiry,
            ),
            Err(StackError::PacketTooLarge)
        );

        let at_expiry = StackInstant::from_nanos(reduced_at + PATH_MTU_AGE_NANOS);
        assert_eq!(stack.path_mtu.get(key, at_expiry), None);
        assert_eq!(
            stack.send_udp(socket, IpAddress::Ipv6(peer), 53, &payload, 3, at_expiry),
            Ok(payload.len())
        );
        assert!(stack.take_outbound().is_some());
    }

    #[test]
    fn ipv4_fragmentation_needed_below_practical_floor_clamps_to_minimum_path_mtu() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let key = PathMtuKey::new(IpAddress::Ipv4(local), IpAddress::Ipv4(peer));
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_udp(UdpSocketBinding::wildcard(4040))
            .expect("UDP socket should bind");
        let payload = [0x3cu8; 800];
        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv4(peer),
                53,
                &payload,
                1,
                StackInstant::from_nanos(1),
            ),
            Ok(payload.len())
        );
        let quoted = stack
            .take_outbound()
            .expect("initial UDP datagram should be queued");
        let (icmp, icmp_len) = ipv4_icmp_unreachable_for_udp_frame(
            router,
            local,
            quoted.as_slice(),
            Icmpv4DestinationUnreachableCode::FragmentationNeeded {
                next_hop_mtu: IPV4_MINIMUM_LINK_MTU as u16,
            },
        );
        let now = StackInstant::from_nanos(2);
        stack
            .receive_frame(&icmp[..icmp_len], now)
            .expect("ICMPv4 fragmentation-needed should be handled");

        assert_eq!(stack.path_mtu.get(key, now), Some(IPV4_MINIMUM_PATH_MTU));
        // A datagram sized for the practical floor fits; one byte over does not.
        let max_udp_payload =
            IPV4_MINIMUM_PATH_MTU - Ipv4Packet::MIN_HEADER_LEN - UdpPacket::HEADER_LEN;
        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv4(peer),
                53,
                &payload[..max_udp_payload],
                2,
                now,
            ),
            Ok(max_udp_payload)
        );
        assert!(stack.take_outbound().is_some());
        assert_eq!(
            stack.send_udp(
                socket,
                IpAddress::Ipv4(peer),
                53,
                &payload[..max_udp_payload + 1],
                3,
                now,
            ),
            Err(StackError::PacketTooLarge)
        );
        // Plateau fallback also stops at the practical floor rather than 68.
        assert_eq!(next_lower_pmtu_plateau(600), Some(576));
        assert_eq!(next_lower_pmtu_plateau(576), Some(IPV4_MINIMUM_PATH_MTU));
        assert_eq!(next_lower_pmtu_plateau(IPV4_MINIMUM_PATH_MTU), None);
    }

    #[test]
    fn ipv4_fragmentation_needed_resegments_all_oversized_in_flight_tcp_records() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");
        stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("handshake ACK should be queued");
        let _ = stack
            .take_outbound()
            .expect("handshake ACK frame should be queued");

        let total_len = 3 * 1460;
        let payload: Vec<u8> = (0..total_len).map(|index| (index % 251) as u8).collect();
        assert_eq!(
            stack.tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload)),
            Ok(total_len)
        );
        // Advance pacing so all three full-sized segments are in flight.
        let mut now_nanos = 2u64;
        let mut originals = Vec::new();
        while originals.len() < 3 {
            stack
                .drive_tcp(StackInstant::from_nanos(now_nanos))
                .expect("full-size TCP data should be queued");
            while let Some(frame) = stack.take_outbound() {
                let ethernet =
                    EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
                let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
                let tcp = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
                originals.push((
                    tcp.sequence,
                    tcp.acknowledgement,
                    tcp.flags,
                    tcp.window_size,
                    tcp.payload.len(),
                ));
            }
            if originals.len() < 3 {
                now_nanos = stack
                    .next_tcp_deadline()
                    .expect("pacing deadline should allow remaining segments")
                    .nanos();
            }
        }
        assert_eq!(originals.len(), 3);
        assert!(originals.iter().all(|(_, _, _, _, len)| *len == 1460));

        // Quote only the first in-flight segment; all three oversized records
        // must be re-segmented and retransmitted before RTO.
        let (first_seq, first_ack, first_flags, first_window, _) = originals[0];
        let (icmp, icmp_len) = ipv4_icmp_unreachable_for_tcp(
            router,
            local,
            local,
            peer,
            TcpHeader {
                source_port: 49152,
                destination_port: 80,
                sequence: first_seq,
                acknowledgement: first_ack,
                flags: first_flags,
                window_size: first_window,
            },
            Icmpv4DestinationUnreachableCode::FragmentationNeeded { next_hop_mtu: 576 },
        );
        let pmtu_at = StackInstant::from_nanos(now_nanos + 10);
        stack
            .receive_frame(&icmp[..icmp_len], pmtu_at)
            .expect("ICMPv4 fragmentation-needed should update PMTU");
        stack
            .drive_tcp(pmtu_at)
            .expect("PMTU update should retransmit all re-segmented records");

        let mut expected_seq = first_seq;
        let mut reassembled = Vec::new();
        let max_ip_len = 576;
        while let Some(frame) = stack.take_outbound() {
            let ethernet =
                EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
            let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
            assert!(
                ipv4.total_len <= max_ip_len,
                "re-segmented IPv4 packet {} exceeded new PMTU {max_ip_len}",
                ipv4.total_len
            );
            let tcp = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
            assert_eq!(tcp.sequence, expected_seq);
            expected_seq = expected_seq.wrapping_add(tcp.payload.len() as u32);
            reassembled.extend_from_slice(tcp.payload);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn tcp_drive_queues_delayed_ack_at_deadline() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");
        stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("handshake ACK should be queued");
        let _ = stack
            .take_outbound()
            .expect("handshake ACK frame should be queued");

        // The first TCP_QUICKACK_SEGMENTS inbound data segments are
        // answered at once; the segment under measurement has to arrive
        // past that window to belong to the delayed-ACK timer. The owed
        // acknowledgements collapse into one pure ACK on the next drive.
        let mut sequence = 101u32;
        for _ in 0..crate::tcp::TCP_QUICKACK_SEGMENTS {
            let (segment, segment_len) = tcp_segment_with_payload(
                peer,
                local,
                TcpHeader {
                    source_port: 80,
                    destination_port: 49152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                },
                b"x",
            );
            stack
                .receive_tcp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    &Bytes::copy_from_slice(&segment[..segment_len]),
                    RxFrameOffload::none(),
                    StackInstant::from_nanos(1),
                )
                .expect("quick-ack window segment should be accepted");
            sequence += 1;
        }
        stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("the window's owed ACK should be queued");
        while stack.take_outbound().is_some() {}

        let payload = [0u8; crate::tcp::TCP_RECEIVE_SEGMENT_BYTES];
        let received_at = 2;
        let (request, request_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            &payload,
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&request[..request_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(received_at),
            )
            .expect("payload should be accepted");
        assert_eq!(
            stack.next_tcp_deadline(),
            Some(StackInstant::from_nanos(
                received_at + crate::tcp::TCP_DELAYED_ACK_NANOS
            ))
        );
        stack
            .drive_tcp(StackInstant::from_nanos(
                received_at + crate::tcp::TCP_DELAYED_ACK_NANOS - 1,
            ))
            .expect("early TCP drive should not queue ACK");
        assert!(stack.take_outbound().is_none());

        stack
            .drive_tcp(StackInstant::from_nanos(
                received_at + crate::tcp::TCP_DELAYED_ACK_NANOS,
            ))
            .expect("delayed ACK should be queued");
        let frame = stack
            .take_outbound()
            .expect("delayed ACK frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let ack = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
        assert!(ack.flags.contains(TcpFlags::ACK));
        assert!(ack.payload.is_empty());
        assert!(stack.next_tcp_deadline().is_none());
    }

    #[test]
    fn tcp_receive_backpressure_is_indexed() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let socket = stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        let (syn_ack, syn_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&syn_ack[..syn_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1),
            )
            .expect("SYN-ACK should establish the socket");

        let payload = [0u8; crate::tcp::TCP_RECEIVE_SEGMENT_BYTES];
        for index in 0..crate::tcp::TCP_RECEIVE_BACKPRESSURE_SEGMENTS {
            let (segment, segment_len) = tcp_segment_with_payload(
                peer,
                local,
                TcpHeader {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 101 + index as u32 * crate::tcp::TCP_RECEIVE_SEGMENT_BYTES as u32,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                },
                &payload,
            );
            stack
                .receive_tcp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    &Bytes::copy_from_slice(&segment[..segment_len]),
                    RxFrameOffload::none(),
                    StackInstant::from_nanos(index as u64 + 2),
                )
                .expect("payload should be accepted");
        }
        assert!(stack.receive_backpressured());

        assert!(matches!(
            stack.tcp_read(
                socket,
                crate::tcp::TCP_RECEIVE_SEGMENT_BYTES,
                StackInstant::from_nanos(1000)
            ),
            Ok(TcpReadState::Data(_))
        ));
        assert!(!stack.receive_backpressured());
    }

    /// #143. A connection that reaches `Closed` on the *timer* path —
    /// a TIME-WAIT expiry here — is de-indexed and can never receive
    /// another segment, so whatever its receive queue still holds is
    /// all it will ever hold. Until the retirement surrendered the
    /// receive-backpressure flag with the endpoint index, the stack
    /// went on reporting itself unable to take a frame with no socket
    /// left that could ever relieve it: the guest stopped answering
    /// ARP and disappeared off the wire for the rest of the run.
    #[test]
    fn a_connection_that_closes_on_the_timer_path_surrenders_its_receive_window() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);

        // Fill the receive queue and leave it full: this is a receiver
        // that closed its window and has not read a byte back out.
        let payload = [0u8; crate::tcp::TCP_RECEIVE_SEGMENT_BYTES];
        let mut sequence = 101u32;
        for index in 0..crate::tcp::TCP_RECEIVE_BACKPRESSURE_SEGMENTS {
            let (segment, segment_len) = tcp_segment_with_payload(
                peer,
                local,
                TcpHeader {
                    source_port: 80,
                    destination_port: 49152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                },
                &payload,
            );
            stack
                .receive_tcp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    &Bytes::copy_from_slice(&segment[..segment_len]),
                    RxFrameOffload::none(),
                    StackInstant::from_nanos(index as u64 + 2),
                )
                .expect("a segment inside the window should be accepted");
            sequence = sequence.wrapping_add(crate::tcp::TCP_RECEIVE_SEGMENT_BYTES as u32);
        }
        assert!(
            stack.receive_backpressured(),
            "the unread queue should have closed the receive window"
        );

        // The connection now ends without the application reading:
        // active close, the peer's FIN-ACK, TIME-WAIT.
        stack
            .tcp_shutdown_send(socket)
            .expect("active close should start");
        stack
            .drive_tcp(StackInstant::from_nanos(1_000))
            .expect("FIN should be queued");
        let (fin_ack, fin_ack_len) = tcp_segment(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence,
                acknowledgement: 9,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
            },
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&fin_ack[..fin_ack_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(1_001),
            )
            .expect("the peer FIN should enter TIME-WAIT");
        assert!(
            stack.receive_backpressured(),
            "the queue is still full while the socket is in TIME-WAIT"
        );

        // The TIME-WAIT timer, and nothing else, closes the socket.
        stack
            .drive_tcp(StackInstant::from_nanos(
                1_001 + crate::tcp::TCP_TIME_WAIT_NANOS,
            ))
            .expect("the TIME-WAIT timer should expire");

        assert!(
            !stack.receive_backpressured(),
            "a de-indexed socket cannot be relieved, so it must not go on \
             refusing frames on the whole stack's behalf"
        );
        assert_eq!(
            stack.tcp_counters().receive_backpressured_sockets,
            0,
            "the backpressure bookkeeping must agree with the predicate"
        );
    }

    /// A stack with one wildcard listener on 8080 and the peer's
    /// neighbour resolved, for the tests that need a passive open.
    fn listening_tcp_stack(
        local: Ipv4Address,
        peer: Ipv4Address,
        backlog: TcpListenBacklog,
    ) -> (Stack, SocketId) {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let listener = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8080,
                },
                backlog,
            )
            .expect("wildcard TCP listener should bind");
        (stack, listener)
    }

    /// Delivers one segment from `peer`'s `remote_port` to the
    /// listener's port 8080.
    fn deliver_to_listener(
        stack: &mut Stack,
        local: Ipv4Address,
        peer: Ipv4Address,
        remote_port: u16,
        header: TcpHeader,
        payload: &[u8],
        now: u64,
    ) {
        let (segment, segment_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: remote_port,
                destination_port: 8080,
                ..header
            },
            payload,
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&segment[..segment_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(now),
            )
            .expect("segment for the listener's connection should be handled");
    }

    /// Drives the stack at `now` and counts the `TcpClosed` events for
    /// `socket` that it raised, discarding the frames it queued.
    fn drive_counting_closes(stack: &mut Stack, socket: SocketId, now: u64) -> usize {
        stack
            .drive_tcp(StackInstant::from_nanos(now))
            .expect("drive should not fail");
        while stack.take_outbound().is_some() {}
        let mut closes = 0;
        while let Some(event) = stack.take_event() {
            if event == (StackEvent::TcpClosed { socket }) {
                closes += 1;
            }
        }
        closes
    }

    /// #725. The retransmission limit closes a connection inside the
    /// turn that queues its retransmission, after the drive has looked
    /// for a close, and the next drive finds the socket already closed.
    /// The retirement has to happen in the drive that closes it: the
    /// four-tuple leaves the endpoint index, the receive window is
    /// surrendered and the close is announced once.
    #[test]
    fn a_connection_the_retransmission_limit_closes_is_retired() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, listener) = listening_tcp_stack(local, peer, DEFAULT_TCP_LISTEN_BACKLOG);
        let syn_ack = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49152, 1);
        deliver_to_listener(
            &mut stack,
            local,
            peer,
            49152,
            TcpHeader {
                source_port: 0,
                destination_port: 0,
                sequence: 11,
                acknowledgement: syn_ack.sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            &[],
            2,
        );
        let accepted = stack
            .take_tcp_accept(listener)
            .expect("listener should be live")
            .expect("the handshake ACK should complete the connection");
        let socket = accepted.socket;

        // The peer fills the receive queue and the application never
        // reads it back.
        let payload = [0u8; crate::tcp::TCP_RECEIVE_SEGMENT_BYTES];
        let mut sequence = 11u32;
        for index in 0..crate::tcp::TCP_RECEIVE_BACKPRESSURE_SEGMENTS {
            deliver_to_listener(
                &mut stack,
                local,
                peer,
                49152,
                TcpHeader {
                    source_port: 0,
                    destination_port: 0,
                    sequence,
                    acknowledgement: syn_ack.sequence.wrapping_add(1),
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                },
                &payload,
                index as u64 + 3,
            );
            sequence = sequence.wrapping_add(crate::tcp::TCP_RECEIVE_SEGMENT_BYTES as u32);
        }
        assert!(stack.receive_backpressured());

        // Data in flight to a peer that never answers again.
        assert_eq!(
            stack.tcp_send_bytes(socket, &mut Bytes::from_static(b"unanswered")),
            Ok(10)
        );
        while stack.take_event().is_some() {}
        let mut closes = 0;
        let mut now = 1_000_000_000u64;
        for _ in 0..=u32::from(crate::tcp::TCP_MAX_RETRANSMISSIONS) + 2 {
            closes += drive_counting_closes(&mut stack, socket, now);
            // Far past any backed-off retransmission timeout.
            now += 600_000_000_000;
        }
        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Closed(TcpConnectTerminalError::Closed))
        );
        assert_eq!(
            closes, 1,
            "the close is announced once, in the drive that made it"
        );
        assert!(
            !stack.receive_backpressured(),
            "a closed socket cannot be relieved and must not refuse frames for the stack"
        );
        assert_eq!(stack.tcp_counters().receive_backpressured_sockets, 0);

        // The four-tuple is free: the same remote endpoint opens a new
        // connection with the listener instead of reaching the dead one.
        let syn_ack = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49152, now);
        assert_eq!(
            syn_ack.flags,
            TcpFlags::SYN.union(TcpFlags::ACK),
            "the listener should answer the new SYN"
        );
        deliver_to_listener(
            &mut stack,
            local,
            peer,
            49152,
            TcpHeader {
                source_port: 0,
                destination_port: 0,
                sequence: 11,
                acknowledgement: syn_ack.sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            &[],
            now + 1,
        );
        let fresh = stack
            .take_tcp_accept(listener)
            .expect("listener should be live")
            .expect("the new connection should be accepted");
        assert_ne!(fresh.socket, socket);

        // Nothing announces the old socket again.
        for _ in 0..3 {
            now += 600_000_000_000;
            assert_eq!(drive_counting_closes(&mut stack, socket, now), 0);
        }
    }

    /// #725. A child still waiting in the listener's backlog that the
    /// retransmission limit closes gives its place back and leaves the
    /// accept queue clean.
    #[test]
    fn an_unaccepted_child_the_retransmission_limit_closes_gives_back_its_backlog_place() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, listener) = listening_tcp_stack(local, peer, TcpListenBacklog::new(1));
        // The SYN-ACK is never answered, so the child in SYN-RECEIVED
        // retransmits it until the limit.
        let syn_ack = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49152, 1);
        assert_eq!(syn_ack.flags, TcpFlags::SYN.union(TcpFlags::ACK));
        let mut now = 1_000_000_000u64;
        for _ in 0..=u32::from(crate::tcp::TCP_MAX_RETRANSMISSIONS) + 2 {
            stack
                .drive_tcp(StackInstant::from_nanos(now))
                .expect("drive should not fail");
            while stack.take_outbound().is_some() {}
            now += 600_000_000_000;
        }
        assert_eq!(stack.tcp_accept_pending(listener), Ok(false));
        assert_eq!(stack.take_tcp_accept(listener), Ok(None));

        // The only backlog place is free again: another remote's SYN is
        // answered rather than dropped.
        let syn_ack = drive_passive_open_to_syn_ack(&mut stack, peer, local, 49153, now);
        assert_eq!(syn_ack.flags, TcpFlags::SYN.union(TcpFlags::ACK));
    }

    /// A bulk receiver with a reader that lags behind the wire: the
    /// window closes, and every read has to be able to reopen it and
    /// say so on the wire. Drives a whole 64 MiB transfer through the
    /// stack a segment at a time, reading one segment back for every
    /// two that arrive, and asserts that the window never latches shut
    /// and that the reopening is advertised rather than merely felt.
    #[test]
    fn a_slow_reader_keeps_getting_its_receive_window_reopened() {
        /// The transfer the `tcp-throughput` workload runs.
        const TRANSFER_BYTES: usize = 64 * 1024 * 1024;
        const SEGMENT_BYTES: usize = crate::tcp::TCP_RECEIVE_SEGMENT_BYTES;

        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, socket) = open_established_tcp_stack(local, peer);

        let payload = [0u8; SEGMENT_BYTES];
        let mut sequence = 101u32;
        let mut now = 2u64;
        let mut delivered = 0usize;
        let mut read_back = 0usize;
        let mut refusals = 0usize;
        let mut window_closures = 0usize;
        while read_back < TRANSFER_BYTES {
            // A well-behaved sender: it fills exactly the window the
            // receiver last advertised and then waits to be told there
            // is more room. That wait is the whole point — a window
            // update that is never sent is a transfer that never
            // finishes.
            while delivered < TRANSFER_BYTES
                && stack.tcp_counters().receive_window_bytes >= SEGMENT_BYTES as u64
            {
                let (segment, segment_len) = tcp_segment_with_payload(
                    peer,
                    local,
                    TcpHeader {
                        source_port: 80,
                        destination_port: 49152,
                        sequence,
                        acknowledgement: 8,
                        flags: TcpFlags::ACK,
                        window_size: u16::MAX,
                    },
                    &payload,
                );
                now += 1;
                match stack.receive_tcp(
                    IpAddress::Ipv4(peer),
                    IpAddress::Ipv4(local),
                    &Bytes::copy_from_slice(&segment[..segment_len]),
                    RxFrameOffload::none(),
                    StackInstant::from_nanos(now),
                ) {
                    Ok(_) => {
                        sequence = sequence.wrapping_add(SEGMENT_BYTES as u32);
                        delivered += SEGMENT_BYTES;
                    }
                    // The receive queue filled before the advertised
                    // window ran out. The segment is lost exactly as it
                    // would be on the wire and the sender does not move
                    // past it.
                    Err(StackError::ReceiveBackpressure) => {
                        refusals += 1;
                        break;
                    }
                    Err(error) => panic!("unexpected receive error: {error:?}"),
                }
            }
            if stack.tcp_counters().receive_window_bytes < SEGMENT_BYTES as u64 {
                window_closures += 1;
            }

            // The application takes one segment per turn, so it is
            // always behind the wire and the window is always under
            // pressure.
            now += 1;
            match stack.tcp_read(socket, SEGMENT_BYTES, StackInstant::from_nanos(now)) {
                Ok(TcpReadState::Data(bytes)) => read_back += bytes.len(),
                Ok(TcpReadState::Pending) => {}
                other => panic!("unexpected read outcome: {other:?}"),
            }
            now += 1;
            stack
                .drive_tcp(StackInstant::from_nanos(now))
                .expect("the stack should drive its TCP timers");
            while stack.take_outbound().is_some() {}
            while stack.take_event().is_some() {}
        }

        assert_eq!(
            read_back, delivered,
            "every byte the wire delivered must reach the reader"
        );
        assert!(
            read_back >= TRANSFER_BYTES,
            "the whole transfer must arrive, and {read_back} of {TRANSFER_BYTES} did"
        );
        assert!(
            window_closures != 0,
            "a reader this far behind must have closed the window at least once"
        );
        assert!(
            !stack.receive_backpressured(),
            "the window must be open again once the reader has caught up"
        );

        let counters = stack.tcp_counters();
        assert!(
            counters.window_updates_sent != 0,
            "a window that closed and reopened owes the peer an update: it shut \
             {window_closures} times and refused {refusals} segments, and not one \
             update was advertised"
        );
        assert!(
            counters.acks_sent >= counters.window_updates_sent,
            "every window update is carried by an acknowledgement"
        );
        assert!(
            counters.receive_window_bytes != 0,
            "the drained receiver must be advertising room again"
        );
    }

    #[test]
    fn peer_retransmit_increments_counters() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, _socket) = open_established_tcp_stack(local, peer);

        let payload = b"hello";
        let (segment, segment_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            payload,
        );

        // Deliver an in-window segment.
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&segment[..segment_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("in-window segment should be accepted");

        assert_eq!(stack.tcp_counters().peer_retransmits_received, 0);

        // Deliver the same segment again.
        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&segment[..segment_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(3),
            )
            .expect("duplicate segment should be accepted");

        let counters = stack.tcp_counters();
        assert_eq!(counters.peer_retransmits_received, 1);
        assert!(counters.duplicate_acks_requested >= 1);
    }

    #[test]
    fn out_of_order_segment_queues_bytes() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let (mut stack, _socket) = open_established_tcp_stack(local, peer);

        let payload = b"out-of-order payload";
        let (segment, segment_len) = tcp_segment_with_payload(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 200,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            payload,
        );

        stack
            .receive_tcp(
                IpAddress::Ipv4(peer),
                IpAddress::Ipv4(local),
                &Bytes::copy_from_slice(&segment[..segment_len]),
                RxFrameOffload::none(),
                StackInstant::from_nanos(2),
            )
            .expect("out-of-order segment should be accepted");

        let counters = stack.tcp_counters();
        assert_eq!(counters.out_of_order_queued_bytes, payload.len() as u64);
        assert_eq!(counters.receive_queued_bytes, 0);
    }

    #[test]
    fn tcp_socket_slab_reuses_removed_slot() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let first = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8000,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("first TCP listener should allocate");
        let second = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8001,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("second TCP listener should allocate");
        assert_eq!(stack.tcp.active_len(), 2);

        stack
            .remove_tcp_socket(first, StackInstant::from_nanos(1))
            .expect("allocated socket should be removable");
        assert_eq!(stack.tcp.active_len(), 1);
        assert_eq!(stack.tcp.active_index(0), socket_index(second));

        let reused = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8002,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("reused TCP listener should allocate");

        assert_eq!(stack.tcp.active_len(), 2);
        assert_eq!(stack.tcp.active_index(0), socket_index(second));
        assert_eq!(stack.tcp.active_index(1), socket_index(reused));
        assert_eq!(reused.raw(), first.raw());
        assert_ne!(reused.raw(), second.raw());
    }

    #[test]
    fn tcp_socket_slab_clone_preserves_ids_and_independent_ownership() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let first = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8000,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("first TCP listener should allocate");
        let second = stack
            .open_tcp_listen(
                TcpEndpoint {
                    address: IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                    port: 8001,
                },
                DEFAULT_TCP_LISTEN_BACKLOG,
            )
            .expect("second TCP listener should allocate");

        let mut cloned = stack.clone();
        assert_eq!(cloned.tcp.active_len(), 2);
        assert_eq!(
            cloned
                .tcp_socket(first)
                .expect("first cloned socket should exist")
                .local_endpoint()
                .expect("first cloned socket should be bound")
                .port,
            8000
        );
        assert_eq!(
            cloned
                .tcp_socket(second)
                .expect("second cloned socket should exist")
                .local_endpoint()
                .expect("second cloned socket should be bound")
                .port,
            8001
        );

        cloned
            .remove_tcp_socket(first, StackInstant::from_nanos(1))
            .expect("cloned socket should be removable");
        assert!(cloned.tcp_socket(first).is_err());
        assert!(stack.tcp_socket(first).is_ok());
    }

    // ---------------------------------------------------------------
    // IPv6 Neighbor Discovery / SLAAC frame-level coverage.
    //
    // The prefix and router addresses below mirror QEMU's user-mode
    // network, which advertises fec0::/64 with the router at fec0::2
    // (link-local fe80::2) and a resolver at fec0::3.
    // ---------------------------------------------------------------

    const ROUTER_LINK_LOCAL: Ipv6Address =
        Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02]);
    const ROUTER_MAC: EthernetAddress = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];

    fn slaac_expected_address(mac: EthernetAddress) -> Ipv6Cidr {
        Ipv6Cidr::new(
            Ipv6Address::from_prefix_and_eui64(
                Ipv6Address::new([0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                mac,
            ),
            64,
        )
    }

    /// Encodes a Router Advertisement body carrying a source
    /// link-layer address, a `fec0::/64` on-link + autonomous prefix,
    /// an MTU option, and an RDNSS option for `fec0::3`.
    fn router_advertisement_body(
        output: &mut [u8],
        source: Ipv6Address,
        destination: Ipv6Address,
        router_lifetime_seconds: u16,
    ) -> usize {
        output[..16].fill(0);
        output[0] = 134;
        output[4] = 64;
        output[6..8].copy_from_slice(&router_lifetime_seconds.to_be_bytes());
        let mut offset = 16;

        output[offset..offset + 8].fill(0);
        output[offset] = 1;
        output[offset + 1] = 1;
        output[offset + 2..offset + 8].copy_from_slice(&ROUTER_MAC);
        offset += 8;

        output[offset..offset + 32].fill(0);
        output[offset] = 3;
        output[offset + 1] = 4;
        output[offset + 2] = 64;
        output[offset + 3] = 0xc0;
        output[offset + 4..offset + 8].copy_from_slice(&86_400u32.to_be_bytes());
        output[offset + 8..offset + 12].copy_from_slice(&14_400u32.to_be_bytes());
        output[offset + 16] = 0xfe;
        output[offset + 17] = 0xc0;
        offset += 32;

        output[offset..offset + 8].fill(0);
        output[offset] = 5;
        output[offset + 1] = 1;
        output[offset + 4..offset + 8].copy_from_slice(&1500u32.to_be_bytes());
        offset += 8;

        output[offset..offset + 24].fill(0);
        output[offset] = 25;
        output[offset + 1] = 3;
        output[offset + 4..offset + 8].copy_from_slice(&600u32.to_be_bytes());
        output[offset + 8] = 0xfe;
        output[offset + 9] = 0xc0;
        output[offset + 23] = 3;
        offset += 24;

        let checksum = crate::icmpv6_checksum(source, destination, &output[..offset]);
        output[2..4].copy_from_slice(&checksum.to_be_bytes());
        offset
    }

    fn router_advertisement_frame(
        router_lifetime_seconds: u16,
        hop_limit: u8,
        source: Ipv6Address,
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let destination = Ipv6Address::ALL_NODES_LINK_LOCAL;
        let mut body = [0u8; 256];
        let body_len =
            router_advertisement_body(&mut body, source, destination, router_lifetime_seconds);
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset = EthernetFrame::encode_header(
            &mut frame,
            ipv6_multicast_mac(destination),
            ROUTER_MAC,
            EthernetProtocol::Ipv6,
        )
        .expect("test Ethernet header should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            crate::IpProtocol::Icmpv6,
            body_len,
            hop_limit,
        )
        .expect("test IPv6 header should fit");
        frame[offset..offset + body_len].copy_from_slice(&body[..body_len]);
        offset += body_len;
        (frame, offset)
    }

    fn autoconfigured_stack() -> Stack {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");
        let (frame, len) = router_advertisement_frame(300, 255, ROUTER_LINK_LOCAL);
        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("router advertisement should be handled");
        stack
    }

    #[test]
    fn ipv6_link_local_is_derived_from_the_interface_mac() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let link_local = stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");

        assert_eq!(
            link_local,
            Ipv6Cidr::new(Ipv6Address::link_local_from_mac(LOCAL_MAC), 64)
        );
        assert_eq!(
            stack.ipv6_link_local_address(),
            Some(Ipv6Address::link_local_from_mac(LOCAL_MAC))
        );
        // The link-local prefix is installed as a connected route.
        assert_eq!(
            stack
                .routes()
                .resolve(IpAddress::Ipv6(ROUTER_LINK_LOCAL))
                .map(|route| route.gateway),
            Some(None)
        );
    }

    #[test]
    fn ipv6_autoconfig_queues_router_solicitation_from_link_local() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");

        stack
            .drive_ipv6_autoconfig(StackInstant::from_nanos(0))
            .expect("router solicitation should queue");

        let frame = stack
            .take_outbound()
            .expect("router solicitation frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(
            ethernet.destination,
            ipv6_multicast_mac(Ipv6Address::ALL_ROUTERS_LINK_LOCAL)
        );
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        assert_eq!(ipv6.source, Ipv6Address::link_local_from_mac(LOCAL_MAC));
        assert_eq!(ipv6.destination, Ipv6Address::ALL_ROUTERS_LINK_LOCAL);
        // RFC 4861 requires hop limit 255 on every NDP message.
        assert_eq!(ipv6.hop_limit, 255);
        assert!(crate::icmpv6_checksum_valid(
            ipv6.source,
            ipv6.destination,
            ipv6.payload
        ));
        assert_eq!(ipv6.payload[0], 133);
        // Source Link-Layer Address option.
        assert_eq!(ipv6.payload[8], 1);
        assert_eq!(&ipv6.payload[10..16], &LOCAL_MAC);

        // Inside the retransmit interval nothing more is queued.
        stack
            .drive_ipv6_autoconfig(StackInstant::from_nanos(1))
            .expect("second poll should be a no-op");
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn router_advertisement_configures_slaac_address_route_and_resolvers() {
        let mut stack = autoconfigured_stack();

        assert!(stack.ipv6_autoconfigured());
        assert!(
            stack
                .ipv6_addresses()
                .any(|address| address == slaac_expected_address(LOCAL_MAC))
        );
        let default_route = stack
            .routes()
            .resolve(IpAddress::Ipv6(Ipv6Address::new([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ])))
            .expect("default IPv6 route should exist");
        assert_eq!(
            default_route.gateway,
            Some(IpAddress::Ipv6(ROUTER_LINK_LOCAL))
        );
        assert_eq!(
            stack.ipv6_dns_servers().collect::<Vec<_>>(),
            vec![Ipv6Address::new([
                0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3
            ])]
        );
        // The router's link-layer address came from the advertisement's
        // source link-layer option, so no solicitation is needed to
        // reach it.
        assert!(
            stack
                .neighbors()
                .any(|entry| entry.ip == IpAddress::Ipv6(ROUTER_LINK_LOCAL)
                    && entry.mac == ROUTER_MAC)
        );
        let mut autoconfigured = false;
        while let Some(event) = stack.take_event() {
            if let StackEvent::Ipv6Autoconfigured(configuration) = event {
                assert_eq!(configuration.router, ROUTER_LINK_LOCAL);
                autoconfigured = true;
            }
        }
        assert!(
            autoconfigured,
            "an autoconfiguration event should be queued"
        );

        // Autoconfiguration stops soliciting once it has an answer.
        stack
            .drive_ipv6_autoconfig(StackInstant::from_nanos(2))
            .expect("configured interface should not solicit");
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn router_advertisement_with_modified_hop_limit_is_rejected() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");
        let (frame, len) = router_advertisement_frame(300, 64, ROUTER_LINK_LOCAL);

        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("forwarded advertisement should be dropped without error");

        assert!(!stack.ipv6_autoconfigured());
        assert!(
            !stack
                .ipv6_addresses()
                .any(|address| address == slaac_expected_address(LOCAL_MAC))
        );
    }

    #[test]
    fn router_advertisement_from_global_source_is_rejected() {
        let global = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");
        let (frame, len) = router_advertisement_frame(300, 255, global);

        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("non-link-local advertisement should be dropped without error");

        assert!(!stack.ipv6_autoconfigured());
    }

    #[test]
    fn zero_router_lifetime_withdraws_the_default_ipv6_route() {
        let mut stack = autoconfigured_stack();
        let (frame, len) = router_advertisement_frame(0, 255, ROUTER_LINK_LOCAL);

        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(2))
            .expect("router advertisement should be handled");

        let off_link = IpAddress::Ipv6(Ipv6Address::new([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]));
        assert!(stack.routes().resolve(off_link).is_none());
        // The on-link prefix survives: it is a connected route, not a
        // router-lifetime-scoped one.
        assert!(
            stack
                .routes()
                .resolve(IpAddress::Ipv6(Ipv6Address::new([
                    0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9
                ])))
                .is_some()
        );
    }

    const SECOND: u64 = 1_000_000_000;

    fn advertisement(
        router_lifetime_seconds: u16,
        prefix: Option<(u16, u32)>,
        autonomous: bool,
    ) -> Ipv6RouterConfiguration {
        let mut configuration = Ipv6RouterConfiguration {
            router: ROUTER_LINK_LOCAL,
            router_mac: None,
            router_lifetime_seconds,
            on_link_prefixes: Default::default(),
            addresses: Default::default(),
            link_mtu: None,
            hop_limit: None,
            dns_servers: Default::default(),
        };
        if let Some((index, valid_lifetime_seconds)) = prefix {
            configuration.on_link_prefixes.push(crate::OnLinkPrefix {
                prefix: Ipv6Cidr::new(prefix_network(index), 64),
                valid_lifetime_seconds,
            });
            if autonomous {
                configuration.addresses.push(advertised_address(
                    index,
                    valid_lifetime_seconds,
                    valid_lifetime_seconds,
                ));
            }
        }
        configuration
    }

    /// The `2001:db8:<index>::/64` prefix the SLAAC tests advertise.
    fn prefix_network(index: u16) -> Ipv6Address {
        Ipv6Address::new([
            0x20,
            0x01,
            0x0d,
            0xb8,
            (index >> 8) as u8,
            index as u8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ])
    }

    fn advertised_address(
        index: u16,
        preferred_lifetime_seconds: u32,
        valid_lifetime_seconds: u32,
    ) -> AdvertisedAddress {
        AdvertisedAddress {
            address: Ipv6Cidr::new(
                Ipv6Address::from_prefix_and_eui64(prefix_network(index), LOCAL_MAC),
                64,
            ),
            preferred_lifetime_seconds,
            valid_lifetime_seconds,
        }
    }

    /// An advertisement from a router that offers no route and one
    /// autonomous prefix, so only the address table reacts to it.
    fn address_advertisement(address: AdvertisedAddress) -> Ipv6RouterConfiguration {
        let mut configuration = advertisement(0, None, false);
        configuration.addresses.push(address);
        configuration
    }

    fn address_entry(stack: &Stack, address: AdvertisedAddress) -> Option<Ipv6AddressEntry> {
        stack
            .ipv6_address_entries()
            .find(|entry| entry.cidr() == address.address)
    }

    fn has_connected_route(stack: &Stack, address: AdvertisedAddress) -> bool {
        stack
            .routes()
            .iter()
            .any(|route| route.destination == IpCidr::Ipv6(address.address))
    }

    fn valid_lifetime(stack: &Stack, address: AdvertisedAddress) -> Lifetime {
        let Some(Ipv6AddressOrigin::Autoconfigured(lifetimes)) =
            address_entry(stack, address).map(|entry| entry.origin())
        else {
            panic!("the address should be autoconfigured");
        };
        lifetimes.valid()
    }

    fn seconds(seconds: u64) -> StackInstant {
        StackInstant::from_nanos(seconds * SECOND)
    }

    #[test]
    fn an_autoconfigured_address_is_removed_with_its_route_when_its_valid_lifetime_ends() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");
        let address = advertised_address(7, 50, 100);
        stack.apply_ipv6_router_configuration(address_advertisement(address), seconds(10));
        assert!(address_entry(&stack, address).is_some());
        assert!(has_connected_route(&stack, address));

        stack
            .drive_ipv6_autoconfig(seconds(109))
            .expect("autoconfig poll should succeed");
        assert!(
            address_entry(&stack, address).is_some(),
            "the address lives until its valid lifetime has run out"
        );

        stack
            .drive_ipv6_autoconfig(seconds(110))
            .expect("autoconfig poll should succeed");
        assert!(address_entry(&stack, address).is_none());
        assert!(!has_connected_route(&stack, address));
        assert!(
            stack.ipv6_link_local_address().is_some(),
            "an address with no lifetime never expires"
        );
    }

    #[test]
    fn a_deprecated_address_is_not_chosen_as_a_source_while_another_qualifies() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");
        let short = advertised_address(1, 50, 1000);
        let long = advertised_address(2, 500, 1000);
        stack.apply_ipv6_router_configuration(address_advertisement(short), seconds(0));
        stack.apply_ipv6_router_configuration(address_advertisement(long), seconds(0));
        let off_link =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let on_short_prefix =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]);
        assert_eq!(
            stack.source_ipv6_address_for(on_short_prefix),
            Some(short.address.address())
        );
        assert_eq!(
            stack.source_ipv6_address_for(off_link),
            Some(short.address.address())
        );

        stack
            .drive_ipv6_autoconfig(seconds(50))
            .expect("autoconfig poll should succeed");
        assert!(address_entry(&stack, short).is_some_and(|entry| entry.is_deprecated()));
        assert!(address_entry(&stack, long).is_some_and(|entry| !entry.is_deprecated()));
        // Rule 3 (avoid deprecated) outranks rule 8 (longest prefix).
        assert_eq!(
            stack.source_ipv6_address_for(on_short_prefix),
            Some(long.address.address())
        );
        assert_eq!(
            stack.source_ipv6_address_for(off_link),
            Some(long.address.address())
        );

        // With every global address deprecated, one still serves a
        // global destination rather than the link-local address.
        stack
            .drive_ipv6_autoconfig(seconds(500))
            .expect("autoconfig poll should succeed");
        assert!(address_entry(&stack, long).is_some_and(|entry| entry.is_deprecated()));
        let source = stack
            .source_ipv6_address_for(off_link)
            .expect("a deprecated address still serves");
        assert!(!source.is_link_local());
        // A deprecated address is still valid: it keeps answering.
        assert!(stack.owns_ip_address(IpAddress::Ipv6(source)));
    }

    #[test]
    fn an_advertisement_updates_a_configured_address_under_the_two_hour_rule() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let address = advertised_address(3, 3600, 86_400);
        stack.apply_ipv6_router_configuration(address_advertisement(address), seconds(0));
        assert_eq!(
            valid_lifetime(&stack, address),
            Lifetime::Until(seconds(86_400))
        );

        // A valid lifetime above two hours replaces the remaining one.
        let longer = advertised_address(3, 3600, 200_000);
        stack.apply_ipv6_router_configuration(address_advertisement(longer), seconds(10));
        assert_eq!(
            valid_lifetime(&stack, address),
            Lifetime::Until(seconds(200_010))
        );

        // A short one against a long remaining lifetime is cut to two
        // hours, never applied as announced.
        let forged = advertised_address(3, 0, 5);
        stack.apply_ipv6_router_configuration(address_advertisement(forged), seconds(100));
        assert_eq!(
            valid_lifetime(&stack, address),
            Lifetime::Until(seconds(100 + u64::from(TWO_HOURS_SECONDS)))
        );
        stack
            .drive_ipv6_autoconfig(seconds(200))
            .expect("autoconfig poll should succeed");
        assert!(
            address_entry(&stack, address).is_some(),
            "a forged short lifetime has not expired the address"
        );
        // The preferred lifetime is reset regardless.
        assert!(address_entry(&stack, address).is_some_and(|entry| entry.is_deprecated()));

        // With two hours or less remaining a shorter one is ignored.
        let ignored = advertised_address(3, 3600, 30);
        stack.apply_ipv6_router_configuration(address_advertisement(ignored), seconds(300));
        assert_eq!(
            valid_lifetime(&stack, address),
            Lifetime::Until(seconds(100 + u64::from(TWO_HOURS_SECONDS)))
        );
        assert!(address_entry(&stack, address).is_some_and(|entry| !entry.is_deprecated()));

        // One that outlasts what remains replaces it.
        let extended = advertised_address(3, 3600, 7_000);
        stack.apply_ipv6_router_configuration(address_advertisement(extended), seconds(5_000));
        assert_eq!(
            valid_lifetime(&stack, address),
            Lifetime::Until(seconds(12_000))
        );
    }

    #[test]
    fn a_zero_valid_lifetime_follows_the_two_hour_rule_for_an_existing_address() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let address = advertised_address(4, 3600, 86_400);
        stack.apply_ipv6_router_configuration(address_advertisement(address), seconds(0));

        let withdrawn = advertised_address(4, 0, 0);
        stack.apply_ipv6_router_configuration(address_advertisement(withdrawn), seconds(10));
        assert!(
            address_entry(&stack, address).is_some_and(|entry| entry.is_deprecated()),
            "a zero preferred lifetime deprecates the address at once"
        );
        let two_hours = Lifetime::Until(seconds(10 + u64::from(TWO_HOURS_SECONDS)));
        assert_eq!(valid_lifetime(&stack, address), two_hours);

        stack
            .drive_ipv6_autoconfig(seconds(10 + u64::from(TWO_HOURS_SECONDS)))
            .expect("autoconfig poll should succeed");
        assert!(address_entry(&stack, address).is_none());
        assert!(!has_connected_route(&stack, address));

        // A prefix never configured is not created by a zero lifetime.
        let unknown = advertised_address(5, 0, 0);
        stack.apply_ipv6_router_configuration(address_advertisement(unknown), seconds(20_000));
        assert!(address_entry(&stack, unknown).is_none());
        assert!(!has_connected_route(&stack, unknown));
    }

    #[test]
    fn a_flood_of_fresh_prefixes_leaves_the_table_when_their_lifetimes_end() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");
        for index in 0..64 {
            stack.apply_ipv6_router_configuration(
                address_advertisement(advertised_address(index, 500, 1000)),
                seconds(0),
            );
            while stack.take_event().is_some() {}
        }
        let flooded = stack.ipv6_addresses().count();
        assert_eq!(flooded, 16, "the flood fills the address table");

        // The router's own prefix finds the table full.
        let legitimate = advertised_address(500, 3600, 7200);
        stack.apply_ipv6_router_configuration(address_advertisement(legitimate), seconds(1));
        assert!(address_entry(&stack, legitimate).is_none());

        // The flood leaves with the lifetimes it carried, routes included.
        stack
            .drive_ipv6_autoconfig(seconds(1000))
            .expect("autoconfig poll should succeed");
        assert_eq!(stack.ipv6_addresses().count(), 1);
        assert!(stack.ipv6_link_local_address().is_some());
        assert_eq!(stack.routes().len(), 1);

        stack.apply_ipv6_router_configuration(address_advertisement(legitimate), seconds(1001));
        assert!(address_entry(&stack, legitimate).is_some());
        assert!(has_connected_route(&stack, legitimate));
    }

    fn learned_route_count(stack: &Stack) -> usize {
        stack
            .routes()
            .iter()
            .filter(|route| route.expires_at.is_some())
            .count()
    }

    #[test]
    fn router_advertisements_with_more_prefixes_than_the_table_holds_leave_the_stack_running() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let local = Ipv4Address::new([192, 0, 2, 10]);
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("address should be accepted");
        let gateway = Route {
            destination: IpCidr::Ipv4(Ipv4Cidr::new(Ipv4Address::UNSPECIFIED, 0)),
            gateway: Some(IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 1]))),
            expires_at: None,
        };
        stack
            .routes_mut()
            .add(gateway)
            .expect("static route should be accepted");

        // Several times the table's capacity, each with a fresh prefix
        // and a SLAAC address, then one with no room left for either.
        for index in 0..(4 * MAX_ROUTES as u16) {
            let now = StackInstant::from_nanos(u64::from(index) * SECOND);
            stack.apply_ipv6_router_configuration(
                advertisement(1800, Some((index, 3600 + u32::from(index))), true),
                now,
            );
            assert!(stack.routes().len() <= MAX_ROUTES);
            // The kernel drains events on every poll.
            while stack.take_event().is_some() {}
        }

        assert!(
            stack
                .routes()
                .iter()
                .any(|route| route.destination == gateway.destination
                    && route.gateway == gateway.gateway),
            "the static route outlasts everything the network advertised"
        );
        assert!(
            stack
                .routes()
                .resolve(IpAddress::Ipv4(local))
                .is_some_and(|route| route.gateway.is_none()),
            "the configured address keeps its connected route"
        );
        assert!(learned_route_count(&stack) <= MAX_ROUTES / 2);
        // The stack still takes frames and still configures addresses.
        let (frame, len) = router_advertisement_frame(300, 255, ROUTER_LINK_LOCAL);
        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("the stack keeps handling advertisements");
    }

    #[test]
    fn an_advertised_prefix_route_expires_with_its_valid_lifetime() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");
        let advertised = IpAddress::Ipv6(Ipv6Address::new([
            0x20, 0x01, 0x0d, 0xb8, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]));
        stack.apply_ipv6_router_configuration(
            advertisement(0, Some((7, 100)), false),
            StackInstant::from_nanos(10 * SECOND),
        );
        assert!(stack.routes().resolve(advertised).is_some());

        stack
            .drive_ipv6_autoconfig(StackInstant::from_nanos(109 * SECOND))
            .expect("autoconfig poll should succeed");
        assert!(
            stack.routes().resolve(advertised).is_some(),
            "the route lives until its lifetime has run out"
        );

        stack
            .drive_ipv6_autoconfig(StackInstant::from_nanos(110 * SECOND))
            .expect("autoconfig poll should succeed");
        assert!(stack.routes().resolve(advertised).is_none());
    }

    #[test]
    fn a_default_router_route_expires_and_is_refreshed_by_a_new_advertisement() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let off_link = IpAddress::Ipv6(Ipv6Address::new([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]));
        stack.apply_ipv6_router_configuration(
            advertisement(60, None, false),
            StackInstant::from_nanos(0),
        );
        // A refresh at 50 s moves the deadline to 110 s.
        stack.apply_ipv6_router_configuration(
            advertisement(60, None, false),
            StackInstant::from_nanos(50 * SECOND),
        );
        stack
            .drive_ipv6_autoconfig(StackInstant::from_nanos(100 * SECOND))
            .expect("autoconfig poll should succeed");
        assert!(stack.routes().resolve(off_link).is_some());

        stack
            .drive_ipv6_autoconfig(StackInstant::from_nanos(110 * SECOND))
            .expect("autoconfig poll should succeed");
        assert!(stack.routes().resolve(off_link).is_none());
    }

    #[test]
    fn an_advertisement_cannot_withdraw_a_route_the_kernel_configured() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let default_route = Route {
            destination: IpCidr::Ipv6(Ipv6Cidr::new(Ipv6Address::UNSPECIFIED, 0)),
            gateway: Some(IpAddress::Ipv6(ROUTER_LINK_LOCAL)),
            expires_at: None,
        };
        stack
            .routes_mut()
            .add(default_route)
            .expect("static route should be accepted");

        stack.apply_ipv6_router_configuration(
            advertisement(0, None, false),
            StackInstant::from_nanos(SECOND),
        );

        assert!(stack.routes().iter().any(|route| route == default_route));
    }

    #[test]
    fn repeated_dhcp_re_leases_do_not_grow_the_route_table() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let gateway = Route {
            destination: IpCidr::Ipv4(Ipv4Cidr::new(Ipv4Address::UNSPECIFIED, 0)),
            gateway: Some(IpAddress::Ipv4(Ipv4Address::new([10, 0, 0, 1]))),
            expires_at: None,
        };
        let baseline = {
            stack
                .routes_mut()
                .add(gateway)
                .expect("gateway should be accepted");
            stack.routes().len()
        };

        // Each NAK-then-ACK cycle hands out a different address.
        for host in 2..=250u8 {
            stack.clear_ipv4_addresses();
            stack
                .add_ipv4_address(Ipv4Cidr::new(Ipv4Address::new([10, 0, 0, host]), 24))
                .expect("a re-lease must always fit");
            assert_eq!(stack.routes().len(), baseline + 1);
        }

        stack.clear_ipv4_addresses();
        assert_eq!(stack.routes().len(), baseline);
    }

    #[test]
    fn adding_an_address_to_a_full_table_returns_an_error_and_changes_nothing() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        // Fill the route table with local routes.
        for index in 0..MAX_ROUTES as u8 {
            stack
                .routes_mut()
                .add(Route {
                    destination: IpCidr::Ipv4(Ipv4Cidr::new(
                        Ipv4Address::new([172, 16, index, 0]),
                        24,
                    )),
                    gateway: Some(IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 1]))),
                    expires_at: None,
                })
                .expect("route should fit");
        }
        let address = Ipv4Cidr::new(Ipv4Address::new([192, 0, 2, 10]), 24);
        assert_eq!(
            stack.add_ipv4_address(address),
            Err(StackError::RouteTableFull)
        );
        assert_eq!(stack.ipv4_addresses().count(), 0);
        assert_eq!(stack.routes().len(), MAX_ROUTES);

        // And a full address table.
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        let mut host = 0u8;
        while stack
            .add_ipv6_address(Ipv6Cidr::new(
                Ipv6Address::new([
                    0x20, 0x01, 0x0d, 0xb8, 0, host, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]),
                64,
            ))
            .is_ok()
        {
            host += 1;
        }
        let routes = stack.routes().len();
        assert_eq!(
            stack.add_ipv6_address(Ipv6Cidr::new(
                Ipv6Address::new([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
                ]),
                64,
            )),
            Err(StackError::AddressTableFull)
        );
        assert_eq!(stack.routes().len(), routes);
    }

    fn table_route(index: u8, expires_at: Option<u64>) -> Route {
        Route {
            destination: IpCidr::Ipv6(Ipv6Cidr::new(
                Ipv6Address::new([
                    0x20, 0x01, 0x0d, 0xb8, 0, index, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ]),
                64,
            )),
            gateway: None,
            expires_at: expires_at.map(StackInstant::from_nanos),
        }
    }

    #[test]
    fn a_learned_route_never_displaces_a_local_one_and_gives_way_to_it() {
        let mut table = RouteTable::new();
        for index in 0..MAX_ROUTES as u8 {
            table
                .add(table_route(index, None))
                .expect("local route should fit");
        }
        assert_eq!(
            table.learn(table_route(200, Some(10))),
            Err(StackError::RouteTableFull)
        );

        let mut table = RouteTable::new();
        for index in 0..MAX_LEARNED_ROUTES as u8 {
            table
                .learn(table_route(index, Some(100 + u64::from(index))))
                .expect("learned route should fit");
        }
        for index in 100..(100 + (MAX_ROUTES - MAX_LEARNED_ROUTES) as u8) {
            table
                .add(table_route(index, None))
                .expect("local route should fit");
        }
        assert_eq!(table.len(), MAX_ROUTES);
        // The local route displaces the learned route expiring soonest.
        table
            .add(table_route(250, None))
            .expect("a local route displaces a learned one");
        assert!(!table.iter().any(|route| route == table_route(0, Some(100))));
        assert!(table.iter().any(|route| route == table_route(250, None)));
        assert_eq!(table.len(), MAX_ROUTES);
    }

    #[test]
    fn advertisements_never_hold_more_than_half_the_table() {
        let mut table = RouteTable::new();
        for index in 0..MAX_ROUTES as u8 {
            // Each route outlives the one before, so every one is
            // accepted or replaces one; none may exceed the quota.
            let _ = table.learn(table_route(index, Some(100 + u64::from(index))));
            assert!(table.len() <= MAX_ROUTES / 2);
        }
        assert_eq!(table.len(), MAX_ROUTES / 2);
    }

    #[test]
    fn a_full_learned_set_replaces_the_soonest_expiring_route_only_for_a_longer_one() {
        let mut table = RouteTable::new();
        for index in 0..MAX_LEARNED_ROUTES as u8 {
            table
                .learn(table_route(index, Some(100 + u64::from(index))))
                .expect("learned route should fit");
        }
        assert_eq!(
            table.learn(table_route(200, Some(100))),
            Err(StackError::RouteTableFull)
        );
        table
            .learn(table_route(201, Some(500)))
            .expect("a longer-lived route replaces the soonest-expiring one");
        assert!(!table.iter().any(|route| route == table_route(0, Some(100))));
        assert!(
            table
                .iter()
                .any(|route| route == table_route(201, Some(500)))
        );
        // An infinite lifetime outranks every finite one.
        table
            .learn(table_route(202, None))
            .expect("an infinite lifetime is the longest");
        assert_eq!(table.len(), MAX_LEARNED_ROUTES);
    }

    #[test]
    fn neighbor_solicitation_for_a_slaac_address_is_answered() {
        let mut stack = autoconfigured_stack();
        let target = slaac_expected_address(LOCAL_MAC).address();
        let peer = Ipv6Address::new([0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        let destination = target.solicited_node_multicast();

        let mut body = [0u8; 64];
        let body_len = Icmpv6Packet::encode_neighbor_solicitation(
            &mut body,
            peer,
            destination,
            target,
            PEER_MAC,
        )
        .expect("neighbor solicitation should encode");
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset = EthernetFrame::encode_header(
            &mut frame,
            ipv6_multicast_mac(destination),
            PEER_MAC,
            EthernetProtocol::Ipv6,
        )
        .expect("test Ethernet header should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            peer,
            destination,
            crate::IpProtocol::Icmpv6,
            body_len,
            255,
        )
        .expect("test IPv6 header should fit");
        frame[offset..offset + body_len].copy_from_slice(&body[..body_len]);
        offset += body_len;

        stack
            .receive_frame(&frame[..offset], StackInstant::from_nanos(3))
            .expect("neighbor solicitation should be handled");

        let response = stack
            .take_outbound()
            .expect("neighbor advertisement should be queued");
        let ethernet =
            EthernetFrame::parse(response.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.destination, PEER_MAC);
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        assert_eq!(ipv6.source, target);
        assert_eq!(ipv6.destination, peer);
        assert_eq!(ipv6.hop_limit, 255);
        let Some(Icmpv6Packet::NeighborAdvertisement {
            target: advertised,
            solicited,
            override_cache,
            options,
        }) = Icmpv6Packet::parse(ipv6.payload)
        else {
            panic!("expected a neighbor advertisement");
        };
        assert_eq!(advertised, target);
        assert!(solicited);
        assert!(override_cache);
        assert_eq!(options.target_link_layer_address(), Some(LOCAL_MAC));
        // The solicitation's own source link-layer option seeded the
        // cache, as Stale (RFC 4861 section 7.2.3).
        assert!(
            stack
                .neighbors()
                .any(|entry| entry.ip == IpAddress::Ipv6(peer)
                    && entry.mac == PEER_MAC
                    && entry.state == NeighborState::Stale)
        );
    }

    #[test]
    fn neighbor_advertisement_without_override_keeps_the_cached_address() {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");
        // A link-local peer is on-link, so the advertisement reaches the
        // override rule instead of being dropped as an off-link target.
        let peer = Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });

        let impostor: EthernetAddress = [0x02, 0, 0, 0, 0, 0x99];
        let mut body = [0u8; 64];
        let body_len = Icmpv6Packet::encode_neighbor_advertisement(
            &mut body,
            peer,
            Ipv6Address::link_local_from_mac(LOCAL_MAC),
            peer,
            impostor,
        )
        .expect("neighbor advertisement should encode");
        // Clear the override bit that the encoder sets by default and
        // restore the checksum for the edited body.
        body[4] &= !0x20;
        body[2..4].fill(0);
        let checksum = crate::icmpv6_checksum(
            peer,
            Ipv6Address::link_local_from_mac(LOCAL_MAC),
            &body[..body_len],
        );
        body[2..4].copy_from_slice(&checksum.to_be_bytes());

        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, impostor, EthernetProtocol::Ipv6)
                .expect("test Ethernet header should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            peer,
            Ipv6Address::link_local_from_mac(LOCAL_MAC),
            crate::IpProtocol::Icmpv6,
            body_len,
            255,
        )
        .expect("test IPv6 header should fit");
        frame[offset..offset + body_len].copy_from_slice(&body[..body_len]);
        offset += body_len;

        stack
            .receive_frame(&frame[..offset], StackInstant::from_nanos(4))
            .expect("neighbor advertisement should be handled");

        assert!(
            stack
                .neighbors()
                .any(|entry| entry.ip == IpAddress::Ipv6(peer) && entry.mac == PEER_MAC),
            "an advertisement without the override bit must not replace a cached address"
        );
    }

    #[test]
    fn ipv6_udp_send_to_an_unknown_neighbor_solicits_it() {
        let mut stack = autoconfigured_stack();
        let peer = Ipv6Address::new([0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);

        assert_eq!(
            stack.send_udp_ipv6(
                peer,
                UdpEgress {
                    source_port: 4040,
                    destination_port: 8080,
                    payload: b"probe",
                    hop_limit: crate::DEFAULT_HOP_LIMIT,
                },
                StackInstant::from_nanos(5)
            ),
            Ok(0),
            "no payload bytes go out while the neighbor is being resolved"
        );

        let frame = stack
            .take_outbound()
            .expect("neighbor solicitation should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(
            ethernet.destination,
            ipv6_multicast_mac(peer.solicited_node_multicast())
        );
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        assert_eq!(ipv6.source, slaac_expected_address(LOCAL_MAC).address());
        let Some(Icmpv6Packet::NeighborSolicitation { target, options }) =
            Icmpv6Packet::parse(ipv6.payload)
        else {
            panic!("expected a neighbor solicitation");
        };
        assert_eq!(target, peer);
        assert_eq!(options.source_link_layer_address(), Some(LOCAL_MAC));
    }

    #[test]
    fn ipv6_udp_datagram_is_routed_through_the_advertised_default_router() {
        let mut stack = autoconfigured_stack();
        let remote = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        stack
            .send_udp_ipv6(
                remote,
                UdpEgress {
                    source_port: 4040,
                    destination_port: 8080,
                    payload: b"payload",
                    hop_limit: crate::DEFAULT_HOP_LIMIT,
                },
                StackInstant::from_nanos(6),
            )
            .expect("datagram should route through the advertised router");

        let frame = stack.take_outbound().expect("datagram should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        // Next hop is the router, so the frame carries the router's MAC
        // while the IPv6 destination stays the final remote address.
        assert_eq!(ethernet.destination, ROUTER_MAC);
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        assert_eq!(ipv6.source, slaac_expected_address(LOCAL_MAC).address());
        assert_eq!(ipv6.destination, remote);
        let udp = UdpPacket::parse(ipv6.payload).expect("UDP datagram should parse");
        assert_eq!(udp.payload, b"payload");
        assert!(crate::udp_checksum_valid(
            IpAddress::Ipv6(ipv6.source),
            IpAddress::Ipv6(ipv6.destination),
            ipv6.payload
        ));
    }

    #[test]
    fn tcp_over_ipv6_completes_the_handshake_against_frame_fixtures() {
        let mut stack = autoconfigured_stack();
        let local_address = slaac_expected_address(LOCAL_MAC).address();
        let remote_address =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let local = TcpEndpoint {
            address: IpAddress::Ipv6(local_address),
            port: 49152,
        };
        let remote = TcpEndpoint {
            address: IpAddress::Ipv6(remote_address),
            port: 80,
        };

        let socket = stack
            .open_tcp_connect(local, remote, 1000)
            .expect("IPv6 TCP connect should allocate");
        stack
            .drive_tcp(StackInstant::from_nanos(10))
            .expect("SYN should be queued");

        let frame = stack.take_outbound().expect("SYN frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.destination, ROUTER_MAC);
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        assert_eq!(ipv6.source, local_address);
        assert_eq!(ipv6.destination, remote_address);
        assert_eq!(ipv6.next_header, crate::IpProtocol::Tcp);
        let syn = TcpPacket::parse(ipv6.payload).expect("TCP segment should parse");
        assert!(syn.flags.contains(TcpFlags::SYN));
        assert!(crate::tcp_checksum_valid(
            IpAddress::Ipv6(ipv6.source),
            IpAddress::Ipv6(ipv6.destination),
            ipv6.payload
        ));

        // Feed the peer's SYN-ACK back in as a real v6 frame.
        let mut segment = [0u8; crate::ETHERNET_FRAME_BYTES];
        let segment_len = TcpPacket::encode(
            &mut segment,
            IpAddress::Ipv6(remote_address),
            IpAddress::Ipv6(local_address),
            TcpHeader {
                source_port: 80,
                destination_port: 49152,
                sequence: 5000,
                acknowledgement: syn.sequence.wrapping_add(1),
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
            &[],
            TransportChecksum::Software,
        )
        .expect("test SYN-ACK should fit");
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, ROUTER_MAC, EthernetProtocol::Ipv6)
                .expect("test Ethernet header should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            remote_address,
            local_address,
            crate::IpProtocol::Tcp,
            segment_len,
            64,
        )
        .expect("test IPv6 header should fit");
        frame[offset..offset + segment_len].copy_from_slice(&segment[..segment_len]);
        offset += segment_len;

        stack
            .receive_frame(&frame[..offset], StackInstant::from_nanos(11))
            .expect("SYN-ACK should be handled");

        assert_eq!(
            stack.tcp_connect_state(socket),
            Ok(TcpConnectState::Connected)
        );

        stack
            .drive_tcp(StackInstant::from_nanos(12))
            .expect("handshake ACK should be queued");
        let frame = stack.take_outbound().expect("ACK frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        let ack = TcpPacket::parse(ipv6.payload).expect("TCP segment should parse");
        assert!(ack.flags.contains(TcpFlags::ACK));
        assert!(!ack.flags.contains(TcpFlags::SYN));
        assert_eq!(ack.acknowledgement, 5001);
        assert!(crate::tcp_checksum_valid(
            IpAddress::Ipv6(ipv6.source),
            IpAddress::Ipv6(ipv6.destination),
            ipv6.payload
        ));
    }

    const GATEWAY: Ipv4Address = Ipv4Address::new([10, 0, 0, 1]);
    const LOCAL_V4: Ipv4Address = Ipv4Address::new([10, 0, 0, 2]);

    /// A stack on `10.0.0.0/16` with a resolved default gateway.
    fn stack_with_resolved_gateway() -> Stack {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(LOCAL_V4, 16))
            .expect("test address should be accepted");
        stack
            .routes_mut()
            .add(Route {
                destination: IpCidr::Ipv4(Ipv4Cidr::new(Ipv4Address::new([0, 0, 0, 0]), 0)),
                gateway: Some(IpAddress::Ipv4(GATEWAY)),
                expires_at: None,
            })
            .expect("default route should fit");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(GATEWAY),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        stack
    }

    fn arp_frame(
        operation: ArpOperation,
        sender_mac: EthernetAddress,
        sender: Ipv4Address,
        target: Ipv4Address,
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, [0xff; 6], sender_mac, EthernetProtocol::Arp)
                .expect("test Ethernet header should fit");
        offset += ArpPacket {
            operation,
            sender_hardware: sender_mac,
            sender_protocol: sender,
            target_hardware: [0; 6],
            target_protocol: target,
        }
        .encode(&mut frame[offset..])
        .expect("test ARP packet should fit");
        (frame, offset)
    }

    /// Delivers a UDP datagram claiming `source` from `mac` and drains the
    /// stack's answer so the output queue never fills.
    fn deliver_udp_from(stack: &mut Stack, mac: EthernetAddress, source: Ipv4Address, now: u64) {
        let (mut frame, len) = ipv4_udp_frame(source, 4000, LOCAL_V4, 9, b"x");
        frame[6..12].copy_from_slice(&mac);
        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(now))
            .expect("a datagram to a closed port should be handled");
        while stack.take_outbound().is_some() {}
        while stack.take_event().is_some() {}
    }

    #[test]
    fn more_distinct_sources_than_the_cache_holds_do_not_panic_the_stack() {
        let mut stack = stack_with_resolved_gateway();
        // Off-link sources, as a spoofing remote peer would use, and
        // twice the cache's capacity of them.
        for index in 0..(2 * MAX_NEIGHBORS as u32) {
            let source = Ipv4Address::new([198, 51, (index >> 8) as u8, index as u8]);
            deliver_udp_from(&mut stack, PEER_MAC, source, 1 + u64::from(index));
        }
        assert_eq!(
            stack.neighbors().count(),
            1,
            "data frames create no neighbor, so only the gateway is cached"
        );

        // On-link ARP senders are legitimate neighbors, and a LAN can
        // hold more of them than the cache: the excess evicts, never
        // panics, and the gateway keeps its entry.
        for index in 0..(2 * MAX_NEIGHBORS as u32) {
            let sender = Ipv4Address::new([10, 0, 1 + (index >> 8) as u8, index as u8]);
            let (frame, len) = arp_frame(
                ArpOperation::Reply,
                [0x02, 0, 0, 1, 0, index as u8],
                sender,
                LOCAL_V4,
            );
            stack
                .receive_frame(
                    &frame[..len],
                    StackInstant::from_nanos(1_000 + u64::from(index)),
                )
                .expect("an ARP reply should be handled");
            while stack.take_event().is_some() {}
        }
        assert_eq!(stack.neighbors().count(), MAX_NEIGHBORS);
        assert!(
            stack
                .neighbors()
                .any(|entry| entry.ip == IpAddress::Ipv4(GATEWAY) && entry.mac == PEER_MAC),
            "the gateway outlasts every other entry"
        );

        // The stack still answers.
        let (request, len) = arp_frame(
            ArpOperation::Request,
            [0x02, 0, 0, 2, 0, 1],
            Ipv4Address::new([10, 0, 9, 9]),
            LOCAL_V4,
        );
        stack
            .receive_frame(&request[..len], StackInstant::from_nanos(9_999))
            .expect("an ARP request should be handled");
        let reply = stack.take_outbound().expect("the ARP request is answered");
        let ethernet = EthernetFrame::parse(reply.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.protocol, EthernetProtocol::Arp);
    }

    #[test]
    fn an_ipv4_data_frame_cannot_move_a_resolved_gateway_entry() {
        let mut stack = stack_with_resolved_gateway();
        let impostor: EthernetAddress = [0x02, 0, 0, 0, 0, 0x99];

        // An on-link sender claims the gateway's address in a data frame.
        deliver_udp_from(&mut stack, impostor, GATEWAY, 5);

        let entry = stack
            .neighbors()
            .find(|entry| entry.ip == IpAddress::Ipv4(GATEWAY))
            .expect("the gateway stays cached");
        assert_eq!(entry.mac, PEER_MAC);
        assert_eq!(
            stack.neighbor_mac(IpAddress::Ipv4(GATEWAY)),
            Some(PEER_MAC),
            "outbound traffic still reaches the real gateway"
        );
    }

    #[test]
    fn an_arp_sender_outside_every_connected_subnet_is_not_cached() {
        let mut stack = stack_with_resolved_gateway();
        let (frame, len) = arp_frame(
            ArpOperation::Request,
            [0x02, 0, 0, 3, 0, 1],
            Ipv4Address::new([203, 0, 113, 7]),
            LOCAL_V4,
        );
        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(2))
            .expect("an ARP request should be handled");
        assert!(
            stack.take_outbound().is_some(),
            "the request is still answered"
        );
        assert_eq!(stack.neighbors().count(), 1);
    }

    /// Issue #809: a request for an address is the asking stack's own
    /// state. It raises no neighbor event, so nothing shared can hold it,
    /// it goes out at most once per interval however often the socket is
    /// driven, and applying a shared table that does not know the address
    /// leaves it outstanding.
    #[test]
    fn a_request_for_an_address_stays_with_the_stack_that_asked() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port: 49152,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(peer),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket");
        while stack.take_event().is_some() {}
        let protocol_of = |stack: &mut Stack| {
            let frame = stack.take_outbound()?;
            let ethernet = EthernetFrame::parse(frame.as_slice())?;
            Some(ethernet.protocol)
        };

        stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("the drive should ask for the peer's address");
        assert_eq!(protocol_of(&mut stack), Some(EthernetProtocol::Arp));
        assert!(stack.take_outbound().is_none());
        while let Some(event) = stack.take_event() {
            assert!(
                !matches!(event, StackEvent::NeighborUpdated(_)),
                "a request is not a neighbor: {event:?}"
            );
        }
        assert_eq!(stack.neighbors().count(), 0);

        stack
            .drive_tcp(StackInstant::from_nanos(2))
            .expect("the drive should not repeat the request");
        assert!(
            stack.take_outbound().is_none(),
            "a request goes out at most once per interval"
        );

        stack.replace_neighbors(core::iter::empty());
        stack
            .drive_tcp(StackInstant::from_nanos(3))
            .expect("the drive should not repeat the request");
        assert!(
            stack.take_outbound().is_none(),
            "applying a table that lacks the address keeps the request outstanding"
        );

        let retry_at = 1 + ADDRESS_RESOLUTION_RETRANSMIT_NANOS;
        stack
            .drive_tcp(StackInstant::from_nanos(retry_at))
            .expect("the drive should repeat the request");
        assert_eq!(protocol_of(&mut stack), Some(EthernetProtocol::Arp));

        stack.replace_neighbors([NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(retry_at),
        }]);
        stack
            .drive_tcp(StackInstant::from_nanos(retry_at + 1))
            .expect("the resolved next hop should take the SYN");
        assert_eq!(protocol_of(&mut stack), Some(EthernetProtocol::Ipv4));
    }

    #[test]
    fn a_full_cache_evicts_stale_and_probed_entries_before_reachable_ones() {
        let mut cache = NeighborCache::new();
        let entry = |last: u8, state, at| NeighborEntry {
            ip: IpAddress::Ipv4(Ipv4Address::new([10, 0, 0, last])),
            mac: PEER_MAC,
            state,
            updated_at: StackInstant::from_nanos(at),
        };
        let none = |_| false;
        cache.learn(entry(0, NeighborState::Probe, 1), none);
        cache.learn(entry(1, NeighborState::Stale, 50), none);
        for last in 2..MAX_NEIGHBORS as u8 {
            cache.learn(entry(last, NeighborState::Reachable, 100), none);
        }
        assert_eq!(cache.len(), MAX_NEIGHBORS);

        cache.learn(entry(200, NeighborState::Reachable, 200), none);
        assert!(
            cache
                .get(entry(1, NeighborState::Reachable, 0).ip)
                .is_none(),
            "a stale entry goes before a probed one, whatever their ages"
        );
        assert!(
            cache
                .get(entry(0, NeighborState::Reachable, 0).ip)
                .is_some()
        );

        cache.learn(entry(201, NeighborState::Reachable, 201), none);
        assert!(
            cache
                .get(entry(0, NeighborState::Reachable, 0).ip)
                .is_none()
        );

        // A pinned address survives even as the oldest reachable entry.
        let pinned = entry(2, NeighborState::Reachable, 100).ip;
        for last in 202..210u8 {
            cache.learn(entry(last, NeighborState::Reachable, 300), |ip| {
                ip == pinned
            });
        }
        assert!(cache.get(pinned).is_some());
        assert_eq!(cache.len(), MAX_NEIGHBORS);
    }

    // ---------------------------------------------------------------
    // Neighbor discovery validation, resolution pacing, ICMP error
    // output and the echo responder.
    // ---------------------------------------------------------------

    const SECOND_MAC: EthernetAddress = [0x02, 0, 0, 0, 0, 0x99];
    const LINK_LOCAL_PEER: Ipv6Address =
        Ipv6Address::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
    const ONE_SECOND: u64 = 1_000_000_000;

    fn link_local_stack() -> Stack {
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");
        stack
    }

    fn link_layer_option(kind: u8, mac: EthernetAddress) -> [u8; 8] {
        let mut option = [0u8; 8];
        option[0] = kind;
        option[1] = 1;
        option[2..8].copy_from_slice(&mac);
        option
    }

    /// An ICMPv6 neighbor message of `kind` (135 or 136) with `flags` in
    /// its first reserved octet, checksummed for the addresses it is
    /// sent between.
    fn neighbor_message(
        source: Ipv6Address,
        destination: Ipv6Address,
        kind: u8,
        code: u8,
        flags: u8,
        target: Ipv6Address,
        options: &[u8],
    ) -> ([u8; 128], usize) {
        let mut body = [0u8; 128];
        let len = 24 + options.len();
        body[0] = kind;
        body[1] = code;
        body[4] = flags;
        body[8..24].copy_from_slice(&target.octets());
        body[24..len].copy_from_slice(options);
        let checksum = crate::icmpv6_checksum(source, destination, &body[..len]);
        body[2..4].copy_from_slice(&checksum.to_be_bytes());
        (body, len)
    }

    /// An Ethernet frame carrying `body` in an IPv6 packet.
    fn ipv6_icmpv6_frame(
        source_mac: EthernetAddress,
        destination_mac: EthernetAddress,
        source: Ipv6Address,
        destination: Ipv6Address,
        hop_limit: u8,
        body: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset = EthernetFrame::encode_header(
            &mut frame,
            destination_mac,
            source_mac,
            EthernetProtocol::Ipv6,
        )
        .expect("test Ethernet header should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            crate::IpProtocol::Icmpv6,
            body.len(),
            hop_limit,
        )
        .expect("test IPv6 header should fit");
        frame[offset..offset + body.len()].copy_from_slice(body);
        (frame, offset + body.len())
    }

    #[derive(Clone, Copy)]
    struct TestNeighborMessage<'a> {
        source_mac: EthernetAddress,
        source: Ipv6Address,
        destination: Ipv6Address,
        hop_limit: u8,
        kind: u8,
        code: u8,
        flags: u8,
        target: Ipv6Address,
        options: &'a [u8],
    }

    /// The Ethernet frame that carries `message`.
    fn neighbor_message_frame(message: TestNeighborMessage<'_>) -> Vec<u8> {
        let (body, len) = neighbor_message(
            message.source,
            message.destination,
            message.kind,
            message.code,
            message.flags,
            message.target,
            message.options,
        );
        let destination_mac = if message.destination.is_multicast() {
            ipv6_multicast_mac(message.destination)
        } else {
            LOCAL_MAC
        };
        let (frame, frame_len) = ipv6_icmpv6_frame(
            message.source_mac,
            destination_mac,
            message.source,
            message.destination,
            message.hop_limit,
            &body[..len],
        );
        frame[..frame_len].to_vec()
    }

    /// Delivers one neighbor message to `stack` and returns the stack's
    /// outbound frames as `(destination MAC, IPv6 payload)` pairs.
    fn deliver_neighbor_message(
        stack: &mut Stack,
        message: TestNeighborMessage<'_>,
        now: u64,
    ) -> Vec<Vec<u8>> {
        stack
            .receive_frame(
                &neighbor_message_frame(message),
                StackInstant::from_nanos(now),
            )
            .expect("a neighbor message should be handled");
        let mut sent = Vec::new();
        while let Some(frame) = stack.take_outbound() {
            sent.push(frame.as_slice().to_vec());
        }
        sent
    }

    /// Offers one neighbor message to `stack` as another stack's
    /// answer, and returns whether the stack took it.
    fn offer_neighbor_message(
        stack: &mut Stack,
        message: TestNeighborMessage<'_>,
        now: u64,
    ) -> bool {
        stack.answer_resolution(
            &RxFrame::new(Bytes::from(neighbor_message_frame(message))),
            StackInstant::from_nanos(now),
        )
    }

    const NS: u8 = 135;
    const NA: u8 = 136;
    const NA_SOLICITED: u8 = 0x40;
    const NA_OVERRIDE: u8 = 0x20;

    fn cached(stack: &Stack, address: Ipv6Address) -> Option<NeighborEntry> {
        stack
            .neighbors()
            .find(|entry| entry.ip == IpAddress::Ipv6(address))
    }

    #[test]
    fn a_neighbor_solicitation_from_off_link_changes_nothing() {
        let mut stack = link_local_stack();
        let local = stack.ipv6_link_local_address().expect("link-local address");
        let known = NeighborEntry {
            ip: IpAddress::Ipv6(LINK_LOCAL_PEER),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        };
        stack.learn_neighbor(known);
        while stack.take_event().is_some() {}

        // A solicitation a router forwarded arrives with a hop limit
        // below 255 and claims the on-link peer's address with another
        // link-layer address.
        let sent = deliver_neighbor_message(
            &mut stack,
            TestNeighborMessage {
                source_mac: SECOND_MAC,
                source: LINK_LOCAL_PEER,
                destination: local,
                hop_limit: 64,
                kind: NS,
                code: 0,
                flags: 0,
                target: local,
                options: &link_layer_option(1, SECOND_MAC),
            },
            5,
        );

        assert!(sent.is_empty(), "a routed solicitation is not answered");
        assert_eq!(cached(&stack, LINK_LOCAL_PEER), Some(known));
        assert!(stack.take_event().is_none());
    }

    #[test]
    fn a_solicitation_creates_a_stale_entry_and_is_answered() {
        let mut stack = link_local_stack();
        let local = stack.ipv6_link_local_address().expect("link-local address");

        let sent = deliver_neighbor_message(
            &mut stack,
            TestNeighborMessage {
                source_mac: PEER_MAC,
                source: LINK_LOCAL_PEER,
                destination: local.solicited_node_multicast(),
                hop_limit: 255,
                kind: NS,
                code: 0,
                flags: 0,
                target: local,
                options: &link_layer_option(1, PEER_MAC),
            },
            5,
        );

        assert_eq!(sent.len(), 1, "the solicitation is answered");
        // RFC 4861 section 7.2.3: an entry made from a solicitation is
        // Stale until the neighbor's reachability is confirmed.
        assert_eq!(
            cached(&stack, LINK_LOCAL_PEER).map(|entry| (entry.mac, entry.state)),
            Some((PEER_MAC, NeighborState::Stale))
        );
    }

    #[test]
    fn a_malformed_neighbor_solicitation_changes_nothing() {
        let local = link_local_stack()
            .ipv6_link_local_address()
            .expect("link-local address");
        let solicited_node = local.solicited_node_multicast();
        let valid = TestNeighborMessage {
            source_mac: PEER_MAC,
            source: LINK_LOCAL_PEER,
            destination: solicited_node,
            hop_limit: 255,
            kind: NS,
            code: 0,
            flags: 0,
            target: local,
            options: &link_layer_option(1, PEER_MAC),
        };
        let zero_length_option = [1u8, 0, 0, 0, 0, 0, 0, 0];
        let truncated_option = [1u8, 2, 0, 0, 0, 0, 0, 0];
        let multicast_target = Ipv6Address::ALL_NODES_LINK_LOCAL;
        let rejected = [
            (
                "nonzero ICMP code",
                TestNeighborMessage { code: 1, ..valid },
            ),
            (
                "multicast target",
                TestNeighborMessage {
                    target: multicast_target,
                    ..valid
                },
            ),
            (
                "zero-length option",
                TestNeighborMessage {
                    options: &zero_length_option,
                    ..valid
                },
            ),
            (
                "option longer than the message",
                TestNeighborMessage {
                    options: &truncated_option,
                    ..valid
                },
            ),
            (
                "unspecified source carrying a link-layer option",
                TestNeighborMessage {
                    source: Ipv6Address::UNSPECIFIED,
                    ..valid
                },
            ),
            (
                "unspecified source to a unicast destination",
                TestNeighborMessage {
                    source: Ipv6Address::UNSPECIFIED,
                    destination: local,
                    options: &[],
                    ..valid
                },
            ),
        ];
        for (name, message) in rejected {
            let mut stack = link_local_stack();
            let sent = deliver_neighbor_message(&mut stack, message, 5);
            assert!(sent.is_empty(), "{name}: no answer");
            assert_eq!(stack.neighbors().count(), 0, "{name}: no cache entry");
        }

        let mut stack = link_local_stack();
        assert_eq!(
            deliver_neighbor_message(&mut stack, valid, 5).len(),
            1,
            "the unmodified solicitation is answered"
        );
    }

    #[test]
    fn an_unsolicited_neighbor_advertisement_creates_no_entry() {
        let mut stack = link_local_stack();
        let local = stack.ipv6_link_local_address().expect("link-local address");
        let message = TestNeighborMessage {
            source_mac: PEER_MAC,
            source: LINK_LOCAL_PEER,
            destination: local,
            hop_limit: 255,
            kind: NA,
            code: 0,
            flags: NA_OVERRIDE,
            target: LINK_LOCAL_PEER,
            options: &link_layer_option(2, PEER_MAC),
        };

        deliver_neighbor_message(&mut stack, message, 5);
        assert_eq!(stack.neighbors().count(), 0);

        assert!(
            !offer_neighbor_message(&mut stack, message, 6),
            "an advertisement nobody asked for answers nothing"
        );
        assert_eq!(stack.neighbors().count(), 0);
    }

    /// Issue #809: an advertisement another stack received is the answer
    /// to a resolution this stack is pending, and to nothing else: it
    /// neither creates an entry for an address nobody asked about nor
    /// updates one this stack holds, because updates belong to the stack
    /// that received the frame.
    #[test]
    fn an_answer_completes_only_a_pending_resolution() {
        // Each phase builds its own stack in its own frame: a `Stack` is
        // too large for one frame to hold several.
        fn local_address() -> Ipv6Address {
            link_local_stack()
                .ipv6_link_local_address()
                .expect("link-local address")
        }
        fn advertisement<'a>(
            local: Ipv6Address,
            target_option: &'a [u8],
            flags: u8,
            mac: EthernetAddress,
        ) -> TestNeighborMessage<'a> {
            TestNeighborMessage {
                source_mac: mac,
                source: LINK_LOCAL_PEER,
                destination: local,
                hop_limit: 255,
                kind: NA,
                code: 0,
                flags,
                target: LINK_LOCAL_PEER,
                options: target_option,
            }
        }
        fn make_pending(stack: &mut Stack, local: Ipv6Address) {
            stack
                .queue_ndp_solicitation(local, LINK_LOCAL_PEER, StackInstant::from_nanos(1))
                .expect("the solicitation should be queued");
            while stack.take_event().is_some() {}
        }

        let local = local_address();
        let target_option = link_layer_option(2, PEER_MAC);
        refused_without_a_pending_resolution(local, &target_option);
        takes_the_solicited_answer(local, &target_option);
        leaves_an_unsolicited_answer_stale(local, &target_option);

        fn refused_without_a_pending_resolution(local: Ipv6Address, target_option: &[u8]) {
            let mut stack = link_local_stack();
            assert!(
                !offer_neighbor_message(
                    &mut stack,
                    advertisement(local, target_option, NA_SOLICITED | NA_OVERRIDE, PEER_MAC),
                    5
                ),
                "nothing pending: the answer is refused"
            );
            assert_eq!(stack.neighbors().count(), 0, "nothing pending: no entry");

            let known = NeighborEntry {
                ip: IpAddress::Ipv6(LINK_LOCAL_PEER),
                mac: SECOND_MAC,
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            };
            stack.learn_neighbor(known);
            while stack.take_event().is_some() {}
            assert!(
                !offer_neighbor_message(
                    &mut stack,
                    advertisement(local, target_option, NA_SOLICITED | NA_OVERRIDE, PEER_MAC),
                    5
                ),
                "an entry without a pending resolution is not the answer's to update"
            );
            assert_eq!(cached(&stack, LINK_LOCAL_PEER), Some(known));
            assert!(stack.take_event().is_none(), "nothing is reported");
        }

        fn takes_the_solicited_answer(local: Ipv6Address, target_option: &[u8]) {
            let mut stack = link_local_stack();
            make_pending(&mut stack, local);
            assert!(
                offer_neighbor_message(
                    &mut stack,
                    advertisement(local, target_option, NA_SOLICITED | NA_OVERRIDE, PEER_MAC),
                    5
                ),
                "a pending resolution takes the answer"
            );
            assert_eq!(
                cached(&stack, LINK_LOCAL_PEER).map(|entry| (entry.mac, entry.state)),
                Some((PEER_MAC, NeighborState::Reachable))
            );
            assert!(
                !stack
                    .pending_resolutions
                    .contains(IpAddress::Ipv6(LINK_LOCAL_PEER)),
                "the record is gone"
            );
            let mut updates = 0;
            while let Some(event) = stack.take_event() {
                if matches!(event, StackEvent::NeighborUpdated(_)) {
                    updates += 1;
                }
            }
            assert_eq!(updates, 1, "one neighbor update is reported");
        }

        fn leaves_an_unsolicited_answer_stale(local: Ipv6Address, target_option: &[u8]) {
            let mut stack = link_local_stack();
            make_pending(&mut stack, local);
            assert!(offer_neighbor_message(
                &mut stack,
                advertisement(local, target_option, NA_OVERRIDE, PEER_MAC),
                5
            ));
            assert_eq!(
                cached(&stack, LINK_LOCAL_PEER).map(|entry| (entry.mac, entry.state)),
                Some((PEER_MAC, NeighborState::Stale)),
                "without the solicited flag the address is not yet confirmed"
            );
        }
    }

    /// Asking for one address does not make a stack take another stack's
    /// answer about a different one.
    #[test]
    fn an_answer_for_another_address_leaves_a_pending_resolution_alone() {
        let mut stack = link_local_stack();
        let local = stack.ipv6_link_local_address().expect("link-local address");
        stack
            .queue_ndp_solicitation(local, ROUTER_LINK_LOCAL, StackInstant::from_nanos(1))
            .expect("the solicitation should be queued");
        while stack.take_event().is_some() {}
        let target_option = link_layer_option(2, PEER_MAC);

        assert!(
            !offer_neighbor_message(
                &mut stack,
                TestNeighborMessage {
                    source_mac: PEER_MAC,
                    source: LINK_LOCAL_PEER,
                    destination: local,
                    hop_limit: 255,
                    kind: NA,
                    code: 0,
                    flags: NA_SOLICITED | NA_OVERRIDE,
                    target: LINK_LOCAL_PEER,
                    options: &target_option,
                },
                5
            ),
            "a resolution pending for another address is not answered by this one"
        );
        assert_eq!(cached(&stack, LINK_LOCAL_PEER), None);
        assert!(stack.take_event().is_none(), "nothing is reported");
        assert!(
            stack
                .pending_resolutions
                .contains(IpAddress::Ipv6(ROUTER_LINK_LOCAL)),
            "the other address is still being asked for"
        );
    }

    #[test]
    fn a_neighbor_advertisement_resolves_a_pending_resolution_only_as_the_rfc_says() {
        let local = link_local_stack()
            .ipv6_link_local_address()
            .expect("link-local address");
        fn advertise(
            destination: Ipv6Address,
            hop_limit: u8,
            flags: u8,
            options: &[u8],
        ) -> TestNeighborMessage<'_> {
            TestNeighborMessage {
                source_mac: PEER_MAC,
                source: LINK_LOCAL_PEER,
                destination,
                hop_limit,
                kind: NA,
                code: 0,
                flags,
                target: LINK_LOCAL_PEER,
                options,
            }
        }
        let target_option = link_layer_option(2, PEER_MAC);
        // The cached address and state after the message, and whether the
        // stack is still asking for the address. The message reaches the
        // stack that asked as a received frame and as another stack's
        // answer, which decide alike.
        let state_after = |message: TestNeighborMessage<'_>| {
            let outcome = |answered: bool| {
                let mut stack = link_local_stack();
                stack
                    .queue_ndp_solicitation(local, LINK_LOCAL_PEER, StackInstant::from_nanos(1))
                    .expect("the solicitation should be queued");
                if answered {
                    offer_neighbor_message(&mut stack, message, 5);
                } else {
                    deliver_neighbor_message(&mut stack, message, 5);
                }
                (
                    cached(&stack, LINK_LOCAL_PEER).map(|entry| (entry.mac, entry.state)),
                    stack
                        .pending_resolutions
                        .contains(IpAddress::Ipv6(LINK_LOCAL_PEER)),
                )
            };
            let received = outcome(false);
            assert_eq!(
                outcome(true),
                received,
                "an answer decides as the stack that received the frame does"
            );
            received
        };

        assert_eq!(
            state_after(advertise(
                local,
                255,
                NA_SOLICITED | NA_OVERRIDE,
                &target_option
            )),
            (Some((PEER_MAC, NeighborState::Reachable)), false),
            "a solicited advertisement completes the resolution"
        );
        assert_eq!(
            state_after(advertise(local, 255, NA_OVERRIDE, &target_option)),
            (Some((PEER_MAC, NeighborState::Stale)), false),
            "an unsolicited one gives an address that is not yet confirmed"
        );
        assert_eq!(
            state_after(advertise(local, 255, NA_SOLICITED, &[])),
            (None, true),
            "without a target link-layer address there is nothing to record"
        );
        assert_eq!(
            state_after(advertise(
                local,
                64,
                NA_SOLICITED | NA_OVERRIDE,
                &target_option
            )),
            (None, true),
            "an advertisement that was routed is dropped"
        );
        assert_eq!(
            state_after(advertise(local, 255, 0, &[2, 0, 0, 0, 0, 0, 0, 0])),
            (None, true),
            "an option of length zero voids the message"
        );
    }

    #[test]
    fn a_neighbor_advertisement_without_override_demotes_but_never_replaces_a_reachable_entry() {
        let mut stack = link_local_stack();
        let local = stack.ipv6_link_local_address().expect("link-local address");
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(LINK_LOCAL_PEER),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });

        deliver_neighbor_message(
            &mut stack,
            TestNeighborMessage {
                source_mac: SECOND_MAC,
                source: LINK_LOCAL_PEER,
                destination: local,
                hop_limit: 255,
                kind: NA,
                code: 0,
                flags: NA_SOLICITED,
                target: LINK_LOCAL_PEER,
                options: &link_layer_option(2, SECOND_MAC),
            },
            5,
        );
        assert_eq!(
            cached(&stack, LINK_LOCAL_PEER).map(|entry| (entry.mac, entry.state)),
            Some((PEER_MAC, NeighborState::Stale)),
            "RFC 4861 section 7.2.5: a reachable entry goes Stale, keeping its address"
        );

        deliver_neighbor_message(
            &mut stack,
            TestNeighborMessage {
                source_mac: SECOND_MAC,
                source: LINK_LOCAL_PEER,
                destination: local,
                hop_limit: 255,
                kind: NA,
                code: 0,
                flags: NA_SOLICITED,
                target: LINK_LOCAL_PEER,
                options: &link_layer_option(2, SECOND_MAC),
            },
            6,
        );
        assert_eq!(
            cached(&stack, LINK_LOCAL_PEER).map(|entry| (entry.mac, entry.state)),
            Some((PEER_MAC, NeighborState::Stale)),
            "a stale entry ignores a differing address without the override flag"
        );

        deliver_neighbor_message(
            &mut stack,
            TestNeighborMessage {
                source_mac: SECOND_MAC,
                source: LINK_LOCAL_PEER,
                destination: local,
                hop_limit: 255,
                kind: NA,
                code: 0,
                flags: NA_SOLICITED | NA_OVERRIDE,
                target: LINK_LOCAL_PEER,
                options: &link_layer_option(2, SECOND_MAC),
            },
            7,
        );
        assert_eq!(
            cached(&stack, LINK_LOCAL_PEER).map(|entry| (entry.mac, entry.state)),
            Some((SECOND_MAC, NeighborState::Reachable)),
            "an overriding solicited advertisement replaces the address"
        );
    }

    #[test]
    fn an_unsolicited_advertisement_that_changes_nothing_records_nothing() {
        let mut stack = link_local_stack();
        let local = stack.ipv6_link_local_address().expect("link-local address");
        let known = NeighborEntry {
            ip: IpAddress::Ipv6(LINK_LOCAL_PEER),
            mac: PEER_MAC,
            state: NeighborState::Stale,
            updated_at: StackInstant::from_nanos(0),
        };
        stack.learn_neighbor(known);
        while stack.take_event().is_some() {}

        let target_option = link_layer_option(2, PEER_MAC);
        for (flags, options) in [(NA_OVERRIDE, &target_option[..]), (0, &[][..])] {
            deliver_neighbor_message(
                &mut stack,
                TestNeighborMessage {
                    source_mac: PEER_MAC,
                    source: LINK_LOCAL_PEER,
                    destination: local,
                    hop_limit: 255,
                    kind: NA,
                    code: 0,
                    flags,
                    target: LINK_LOCAL_PEER,
                    options,
                },
                5,
            );
            assert_eq!(cached(&stack, LINK_LOCAL_PEER), Some(known), "{flags:#x}");
            assert!(
                stack.take_event().is_none(),
                "{flags:#x}: nothing to republish"
            );
        }
    }

    #[test]
    fn a_resolution_still_pending_after_the_cache_was_replaced_is_completed() {
        let mut stack = autoconfigured_stack();
        let local = stack.ipv6_link_local_address().expect("link-local address");
        let peer = Ipv6Address::new([0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        let send = |stack: &mut Stack, now: u64| {
            stack.send_udp_ipv6(
                peer,
                UdpEgress {
                    source_port: 4040,
                    destination_port: 8080,
                    payload: b"probe",
                    hop_limit: crate::DEFAULT_HOP_LIMIT,
                },
                StackInstant::from_nanos(now),
            )
        };
        assert_eq!(send(&mut stack, 0), Ok(0));
        while stack.take_outbound().is_some() {}
        assert_eq!(cached(&stack, peer), None, "a request is not a neighbor");
        // The kernel replaces a shard's cache with the control plane's
        // copy, which holds nothing for an address being asked for.
        stack.replace_neighbors([]);

        assert_eq!(send(&mut stack, ONE_SECOND), Ok(0));
        assert_eq!(stack.take_outbound().into_iter().count(), 1, "the repeat");
        assert_eq!(
            cached(&stack, peer),
            None,
            "the repeat writes no entry: the pending resolution is what the answer completes"
        );
        deliver_neighbor_message(
            &mut stack,
            TestNeighborMessage {
                source_mac: PEER_MAC,
                source: peer,
                destination: local,
                hop_limit: 255,
                kind: NA,
                code: 0,
                flags: NA_SOLICITED | NA_OVERRIDE,
                target: peer,
                options: &link_layer_option(2, PEER_MAC),
            },
            ONE_SECOND + 1,
        );
        assert_eq!(send(&mut stack, ONE_SECOND + 2), Ok(5));
    }

    #[test]
    fn an_advertisement_to_a_multicast_destination_is_not_solicited() {
        let mut stack = link_local_stack();
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(LINK_LOCAL_PEER),
            mac: PEER_MAC,
            state: NeighborState::Stale,
            updated_at: StackInstant::from_nanos(0),
        });

        deliver_neighbor_message(
            &mut stack,
            TestNeighborMessage {
                source_mac: PEER_MAC,
                source: LINK_LOCAL_PEER,
                destination: Ipv6Address::ALL_NODES_LINK_LOCAL,
                hop_limit: 255,
                kind: NA,
                code: 0,
                flags: NA_SOLICITED | NA_OVERRIDE,
                target: LINK_LOCAL_PEER,
                options: &link_layer_option(2, PEER_MAC),
            },
            5,
        );

        assert_eq!(
            cached(&stack, LINK_LOCAL_PEER).map(|entry| entry.state),
            Some(NeighborState::Stale),
            "RFC 4861 section 7.1.2: the Solicited flag must be clear"
        );
    }

    /// A stack on `10.0.0.0/16` whose default gateway is unresolved.
    fn stack_with_unresolved_gateway() -> Stack {
        let mut stack = stack_with_resolved_gateway();
        stack.replace_neighbors([]);
        while stack.take_event().is_some() {}
        stack
    }

    fn send_to_remote(stack: &mut Stack, now: u64) -> Result<usize, StackError> {
        stack.send_udp_ipv4(
            Ipv4Address::new([198, 51, 100, 7]),
            UdpEgress {
                source_port: 4040,
                destination_port: 8080,
                payload: b"probe",
                hop_limit: crate::DEFAULT_HOP_LIMIT,
            },
            1,
            StackInstant::from_nanos(now),
        )
    }

    #[test]
    fn an_unresolved_ipv4_next_hop_is_asked_for_once_a_second_and_a_bounded_number_of_times() {
        let mut stack = stack_with_unresolved_gateway();
        let mut requests = Vec::new();
        // A sender that retries every 100 ms for five seconds.
        for step in 0..=50u64 {
            let now = step * ONE_SECOND / 10;
            assert_eq!(
                send_to_remote(&mut stack, now),
                Ok(0),
                "a send to an unresolved next hop reports pending resolution"
            );
            while let Some(frame) = stack.take_outbound() {
                let ethernet =
                    EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
                assert_eq!(ethernet.protocol, EthernetProtocol::Arp);
                let arp = ArpPacket::parse(ethernet.payload).expect("ARP packet should parse");
                assert_eq!(arp.operation, ArpOperation::Request);
                assert_eq!(arp.target_protocol, GATEWAY);
                requests.push(now);
            }
            assert_eq!(
                stack.neighbors().count(),
                0,
                "a pending resolution is no neighbor"
            );
            while let Some(event) = stack.take_event() {
                assert!(
                    !matches!(event, StackEvent::NeighborUpdated(_)),
                    "a request raises no neighbor event: {event:?}"
                );
            }
        }

        assert_eq!(
            requests[..3],
            [0, ONE_SECOND, 2 * ONE_SECOND],
            "three requests, a second apart"
        );
        assert!(
            requests[3] > 3 * ONE_SECOND,
            "no fourth request while the third is still being waited on: {requests:?}"
        );
        assert!(
            requests
                .windows(2)
                .all(|pair| pair[1] - pair[0] >= ONE_SECOND),
            "never more than one request a second: {requests:?}"
        );
    }

    #[test]
    fn an_arp_reply_ends_the_resolution_and_the_send_goes_out() {
        let mut stack = stack_with_unresolved_gateway();
        assert_eq!(send_to_remote(&mut stack, 0), Ok(0));
        while stack.take_outbound().is_some() {}

        let (reply, len) = arp_frame(ArpOperation::Reply, PEER_MAC, GATEWAY, LOCAL_V4);
        stack
            .receive_frame(&reply[..len], StackInstant::from_nanos(1000))
            .expect("an ARP reply should be handled");

        assert_eq!(send_to_remote(&mut stack, 2000), Ok(5));
        let frame = stack.take_outbound().expect("the datagram is queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.protocol, EthernetProtocol::Ipv4);
        assert_eq!(ethernet.destination, PEER_MAC);
    }

    /// An ARP frame offered to `stack` as another stack's answer, and
    /// whether the stack took it.
    fn offer_arp(
        stack: &mut Stack,
        operation: ArpOperation,
        sender: Ipv4Address,
        target: Ipv4Address,
        now: u64,
    ) -> bool {
        let (frame, len) = arp_frame(operation, PEER_MAC, sender, target);
        stack.answer_resolution(
            &RxFrame::new(Bytes::copy_from_slice(&frame[..len])),
            StackInstant::from_nanos(now),
        )
    }

    #[test]
    fn an_arp_reply_answers_the_resolution_that_asked_for_it() {
        let mut stack = stack_with_unresolved_gateway();
        assert!(
            !offer_arp(&mut stack, ArpOperation::Reply, GATEWAY, LOCAL_V4, 1),
            "a reply nobody asked for is not learned through this path"
        );
        assert_eq!(stack.neighbors().count(), 0);

        assert_eq!(send_to_remote(&mut stack, 2), Ok(0));
        while stack.take_outbound().is_some() {}
        while stack.take_event().is_some() {}

        let other = Ipv4Address::new([10, 0, 0, 99]);
        assert!(
            !offer_arp(&mut stack, ArpOperation::Reply, other, LOCAL_V4, 3),
            "a reply from an address nobody is asking for is not an answer"
        );
        assert!(
            !offer_arp(&mut stack, ArpOperation::Reply, GATEWAY, other, 3),
            "a reply to an address that is not ours is not an answer"
        );
        assert!(
            !offer_arp(&mut stack, ArpOperation::Request, GATEWAY, LOCAL_V4, 3),
            "a request is not an answer"
        );
        assert_eq!(stack.neighbors().count(), 0);
        assert!(stack.take_event().is_none(), "nothing is reported");
        assert!(
            stack.pending_resolutions.contains(IpAddress::Ipv4(GATEWAY)),
            "the gateway is still being asked for"
        );

        assert!(offer_arp(
            &mut stack,
            ArpOperation::Reply,
            GATEWAY,
            LOCAL_V4,
            4
        ));
        assert_eq!(
            stack
                .neighbors()
                .map(|entry| (entry.ip, entry.mac, entry.state))
                .collect::<Vec<_>>(),
            [(IpAddress::Ipv4(GATEWAY), PEER_MAC, NeighborState::Reachable)]
        );
        assert!(matches!(
            stack.take_event(),
            Some(StackEvent::NeighborUpdated(entry)) if entry.ip == IpAddress::Ipv4(GATEWAY)
        ));
        assert!(
            !stack.pending_resolutions.contains(IpAddress::Ipv4(GATEWAY)),
            "the resolution is over"
        );
        assert_eq!(send_to_remote(&mut stack, 5), Ok(5));
    }

    #[test]
    fn cycling_through_more_unresolved_addresses_than_the_stack_paces_lifts_no_limit() {
        let mut stack = stack_with_unresolved_gateway();
        // Twice as many on-link addresses as resolutions are paced, each
        // sent to every 50 ms for seven seconds.
        let targets: Vec<Ipv4Address> = (0..2 * MAX_PENDING_RESOLUTIONS)
            .map(|index| Ipv4Address::new([10, 0, 1 + (index / 200) as u8, (index % 200) as u8]))
            .collect();
        let mut requests: Vec<(u64, Ipv4Address)> = Vec::new();
        for step in 0..140u64 {
            let now = step * ONE_SECOND / 20;
            for &target in &targets {
                let sent = stack.send_udp_ipv4(
                    target,
                    UdpEgress {
                        source_port: 4040,
                        destination_port: 8080,
                        payload: b"probe",
                        hop_limit: crate::DEFAULT_HOP_LIMIT,
                    },
                    1,
                    StackInstant::from_nanos(now),
                );
                assert_eq!(sent, Ok(0), "{target:?} is unresolved");
                // As the kernel's shard does after each pass.
                while stack.take_event().is_some() {}
                while let Some(frame) = stack.take_outbound() {
                    let ethernet = EthernetFrame::parse(frame.as_slice())
                        .expect("Ethernet frame should parse");
                    let arp = ArpPacket::parse(ethernet.payload).expect("ARP packet should parse");
                    assert_eq!(arp.operation, ArpOperation::Request);
                    requests.push((now, arp.target_protocol));
                }
            }
        }

        for &target in &targets {
            let times: Vec<u64> = requests
                .iter()
                .filter(|(_, asked)| *asked == target)
                .map(|(at, _)| *at)
                .collect();
            assert!(!times.is_empty(), "{target:?} is asked for in turn");
            assert!(
                times.windows(2).all(|pair| pair[1] - pair[0] >= ONE_SECOND),
                "{target:?} is asked for at most once a second: {times:?}"
            );
        }
        for (index, &(start, _)) in requests.iter().enumerate() {
            let in_window = requests[index..]
                .iter()
                .take_while(|(at, _)| *at < start + ONE_SECOND)
                .count();
            assert!(
                in_window <= MAX_PENDING_RESOLUTIONS,
                "{in_window} requests in the second from {start}"
            );
        }
    }

    #[test]
    fn an_unresolved_ipv6_next_hop_is_solicited_at_the_same_pace() {
        let mut stack = autoconfigured_stack();
        let peer = Ipv6Address::new([0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        let mut solicitations = Vec::new();
        while stack.take_event().is_some() {}
        for step in 0..=50u64 {
            let now = step * ONE_SECOND / 10;
            assert_eq!(
                stack.send_udp_ipv6(
                    peer,
                    UdpEgress {
                        source_port: 4040,
                        destination_port: 8080,
                        payload: b"probe",
                        hop_limit: crate::DEFAULT_HOP_LIMIT,
                    },
                    StackInstant::from_nanos(now),
                ),
                Ok(0)
            );
            while let Some(frame) = stack.take_outbound() {
                let ethernet =
                    EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
                let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
                assert!(matches!(
                    Icmpv6Packet::parse(ipv6.payload),
                    Some(Icmpv6Packet::NeighborSolicitation { target, .. }) if target == peer
                ));
                solicitations.push(now);
            }
            assert_eq!(
                cached(&stack, peer),
                None,
                "pending sends and retries write no entry"
            );
            while let Some(event) = stack.take_event() {
                assert!(
                    !matches!(event, StackEvent::NeighborUpdated(_)),
                    "a solicitation raises no neighbor event: {event:?}"
                );
            }
        }

        assert_eq!(solicitations[..3], [0, ONE_SECOND, 2 * ONE_SECOND]);
        assert!(solicitations[3] > 3 * ONE_SECOND, "{solicitations:?}");
        assert!(
            solicitations
                .windows(2)
                .all(|pair| pair[1] - pair[0] >= ONE_SECOND),
            "{solicitations:?}"
        );
    }

    /// A UDP datagram to a closed port inside an IPv4 header carrying
    /// `options` (a multiple of four octets).
    fn ipv4_udp_frame_with_options(
        source: Ipv4Address,
        destination: Ipv4Address,
        payload: &[u8],
        options: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        assert!(options.len().is_multiple_of(4));
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv4)
                .expect("test Ethernet header should fit");
        let header = offset;
        let header_len = Ipv4Packet::MIN_HEADER_LEN + options.len();
        let total_len = header_len + UdpPacket::HEADER_LEN + payload.len();
        frame[header] = 0x40 | (header_len / 4) as u8;
        frame[header + 2..header + 4].copy_from_slice(&(total_len as u16).to_be_bytes());
        frame[header + 4..header + 6].copy_from_slice(&7u16.to_be_bytes());
        frame[header + 8] = 64;
        frame[header + 9] = crate::IpProtocol::Udp.number();
        frame[header + 12..header + 16].copy_from_slice(&source.octets());
        frame[header + 16..header + 20].copy_from_slice(&destination.octets());
        frame[header + 20..header + header_len].copy_from_slice(options);
        let checksum = ipv4_checksum(&frame[header..header + header_len]);
        frame[header + 10..header + 12].copy_from_slice(&checksum.to_be_bytes());
        offset += header_len;
        offset += UdpPacket::encode(
            &mut frame[offset..],
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            53,
            4040,
            payload,
            TransportChecksum::Software,
        )
        .expect("test UDP datagram should fit");
        (frame, offset)
    }

    const IPV4_TEST_LOCAL: Ipv4Address = Ipv4Address::new([192, 0, 2, 10]);
    const IPV4_TEST_PEER: Ipv4Address = Ipv4Address::new([192, 0, 2, 20]);

    fn ipv4_test_stack() -> (Stack, Ipv4Address, Ipv4Address) {
        let local = IPV4_TEST_LOCAL;
        let peer = IPV4_TEST_PEER;
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        (stack, local, peer)
    }

    #[test]
    fn an_ipv4_error_quotes_the_whole_header_when_it_carries_options() {
        let (mut stack, local, peer) = ipv4_test_stack();
        // Four no-operation options: a 24-octet header.
        let (frame, len) = ipv4_udp_frame_with_options(peer, local, b"payload", &[1, 1, 1, 1]);

        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("closed UDP frame should be handled");

        let response = stack.take_outbound().expect("port unreachable is queued");
        let ethernet =
            EthernetFrame::parse(response.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let Some(Icmpv4Packet::DestinationUnreachable(unreachable)) =
            Icmpv4Packet::parse(ipv4.payload)
        else {
            panic!("expected an ICMP destination unreachable");
        };
        // RFC 792: the original header at its real length, then 64 bits.
        assert_eq!(
            unreachable.original,
            &frame[EthernetFrame::HEADER_LEN..][..24 + 8]
        );
    }

    fn ipv4_echo_frame(
        source: Ipv4Address,
        destination: Ipv4Address,
        payload: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let mut offset =
            EthernetFrame::encode_header(&mut frame, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv4)
                .expect("test Ethernet header should fit");
        offset += Ipv4Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            crate::IpProtocol::Icmp,
            Icmpv4Packet::HEADER_LEN + payload.len(),
            3,
            64,
        )
        .expect("test IPv4 header should fit");
        offset += Icmpv4Packet::encode_echo_request(&mut frame[offset..], 0x1234, 7, payload)
            .expect("test echo request should fit");
        (frame, offset)
    }

    #[test]
    fn an_ipv4_echo_request_to_a_unicast_address_is_answered() {
        let (mut stack, local, peer) = ipv4_test_stack();
        let payload: Vec<u8> = (0..=255u8).cycle().take(300).collect();
        let (frame, len) = ipv4_echo_frame(peer, local, &payload);

        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("echo request should be handled");

        let response = stack.take_outbound().expect("an echo reply is queued");
        let ethernet =
            EthernetFrame::parse(response.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.destination, PEER_MAC);
        assert_eq!(ethernet.source, LOCAL_MAC);
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        assert_eq!((ipv4.source, ipv4.destination), (local, peer));
        assert_eq!(ipv4.protocol, crate::IpProtocol::Icmp);
        let Some(Icmpv4Packet::EchoReply(reply)) = Icmpv4Packet::parse(ipv4.payload) else {
            panic!("expected an echo reply");
        };
        assert_eq!((reply.identifier, reply.sequence), (0x1234, 7));
        assert_eq!(reply.payload, payload.as_slice());
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn an_ipv4_echo_request_to_a_broadcast_address_is_not_answered() {
        let (mut stack, _, peer) = ipv4_test_stack();
        for destination in [
            Ipv4Address::BROADCAST,
            Ipv4Address::new([192, 0, 2, 255]),
            Ipv4Address::new([224, 0, 0, 1]),
        ] {
            let (frame, len) = ipv4_echo_frame(peer, destination, b"ping");
            stack
                .receive_frame(&frame[..len], StackInstant::from_nanos(1))
                .expect("echo request should be handled");
            assert!(stack.take_outbound().is_none(), "{destination:?}");
        }
    }

    #[test]
    fn an_ipv4_echo_reply_is_bounded_by_one_frame() {
        let (mut stack, local, peer) = ipv4_test_stack();
        // 1514-octet frame: 14 + 20 + 8 + 1472.
        let fits = [0xa5u8; 1472];
        let (frame, len) = ipv4_echo_frame(peer, local, &fits);
        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("echo request should be handled");
        assert!(
            stack.take_outbound().is_some(),
            "the largest reply that fits"
        );
    }

    #[test]
    fn an_echo_reply_that_would_exceed_the_interface_mtu_is_dropped() {
        // A 600-octet interface frame holds an IPv4 echo reply of 558
        // data octets and an IPv6 one of 538.
        // Each family builds its own stack in its own frame: a `Stack` is
        // too large for one frame to hold several.
        let config = StackConfig::new(LOCAL_MAC, 600, TEST_SECRET);
        ipv4_echo_replies_are_bounded_by_the_mtu(config);
        ipv6_echo_replies_are_bounded_by_the_mtu(config);

        fn ipv4_echo_replies_are_bounded_by_the_mtu(config: StackConfig) {
            let (local, peer) = (IPV4_TEST_LOCAL, IPV4_TEST_PEER);
            let mut stack = Stack::new(config);
            stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            for (payload_len, answered) in [(558, true), (559, false)] {
                let (frame, len) = ipv4_echo_frame(peer, local, &vec![0xa5; payload_len]);
                stack
                    .receive_frame(&frame[..len], StackInstant::from_nanos(1))
                    .expect("echo request should be handled");
                assert_eq!(stack.take_outbound().is_some(), answered, "{payload_len}");
            }
        }

        fn ipv6_echo_replies_are_bounded_by_the_mtu(config: StackConfig) {
            let mut stack = Stack::new(config);
            stack
                .configure_ipv6_link_local()
                .expect("link-local address should be accepted");
            let local = stack.ipv6_link_local_address().expect("link-local address");
            for (payload_len, answered) in [(538, true), (539, false)] {
                let (frame, len) =
                    ipv6_echo_frame(LINK_LOCAL_PEER, local, &vec![0xa5; payload_len]);
                stack
                    .receive_frame(&frame[..len], StackInstant::from_nanos(1))
                    .expect("echo request should be handled");
                assert_eq!(stack.take_outbound().is_some(), answered, "{payload_len}");
            }
        }
    }

    /// Delivers `frame` and counts the frames the stack answers with.
    fn answers_to(stack: &mut Stack, frame: &[u8], now: u64) -> usize {
        stack
            .receive_frame(frame, StackInstant::from_nanos(now))
            .expect("the frame should be handled");
        let mut answers = 0;
        while stack.take_outbound().is_some() {
            answers += 1;
        }
        answers
    }

    /// Delivers `frame` `count` times at `now` and counts the answers.
    fn answers_to_repeated(stack: &mut Stack, frame: &[u8], count: u32, now: u64) -> usize {
        (0..count).map(|_| answers_to(stack, frame, now)).sum()
    }

    #[test]
    fn icmp_errors_and_echo_replies_are_each_rate_limited_and_never_starve_each_other() {
        use crate::icmp_rate::{ICMP_BURST_MESSAGES, ICMP_MESSAGES_PER_SECOND};
        let (mut stack, local, peer) = ipv4_test_stack();
        let (closed_port, closed_len) = ipv4_udp_frame(peer, 53, local, 4040, b"x");
        let closed_port = &closed_port[..closed_len];
        let (echo, echo_len) = ipv4_echo_frame(peer, local, b"ping");
        let echo = &echo[..echo_len];

        assert_eq!(
            answers_to_repeated(&mut stack, echo, ICMP_BURST_MESSAGES + 10, 1),
            ICMP_BURST_MESSAGES as usize,
            "one burst of echo replies, no more"
        );
        assert_eq!(
            answers_to_repeated(&mut stack, closed_port, ICMP_BURST_MESSAGES + 10, 1),
            ICMP_BURST_MESSAGES as usize,
            "an echo flood leaves the errors their own burst"
        );
        assert_eq!(answers_to(&mut stack, echo, 1), 0);

        // One token accrues per 1 / rate seconds, in each bucket.
        let token = ONE_SECOND / u64::from(ICMP_MESSAGES_PER_SECOND);
        assert_eq!(answers_to(&mut stack, echo, 1 + token), 1);
        assert_eq!(answers_to(&mut stack, echo, 1 + token), 0);
        assert_eq!(answers_to(&mut stack, closed_port, 1 + token), 1);
        assert_eq!(answers_to(&mut stack, closed_port, 1 + token), 0);
    }

    #[test]
    fn icmpv6_errors_and_echo_replies_draw_from_the_same_buckets_as_icmpv4() {
        use crate::icmp_rate::ICMP_BURST_MESSAGES;
        let (mut stack, local, peer) = ipv4_test_stack();
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");
        let local_v6 = stack.ipv6_link_local_address().expect("link-local address");
        let (v4_error, v4_error_len) = ipv4_udp_frame(peer, 53, local, 4040, b"x");
        let (v6_error, v6_error_len) = ipv6_udp_frame(LINK_LOCAL_PEER, 53, local_v6, 4040, b"x");
        let (v4_echo, v4_echo_len) = ipv4_echo_frame(peer, local, b"ping");
        let (v6_echo, v6_echo_len) = ipv6_echo_frame(LINK_LOCAL_PEER, local_v6, b"ping");
        let half = ICMP_BURST_MESSAGES / 2;

        let errors = answers_to_repeated(&mut stack, &v4_error[..v4_error_len], half, 1)
            + answers_to_repeated(
                &mut stack,
                &v6_error[..v6_error_len],
                ICMP_BURST_MESSAGES,
                1,
            );
        assert_eq!(errors, ICMP_BURST_MESSAGES as usize);
        let replies = answers_to_repeated(&mut stack, &v6_echo[..v6_echo_len], half, 1)
            + answers_to_repeated(&mut stack, &v4_echo[..v4_echo_len], ICMP_BURST_MESSAGES, 1);
        assert_eq!(replies, ICMP_BURST_MESSAGES as usize);
    }

    #[test]
    fn no_icmpv4_error_answers_a_source_that_is_not_one_host() {
        let (mut stack, local, peer) = ipv4_test_stack();
        for source in [
            Ipv4Address::UNSPECIFIED,
            Ipv4Address::BROADCAST,
            Ipv4Address::new([192, 0, 2, 255]),
            Ipv4Address::new([224, 0, 0, 5]),
            Ipv4Address::new([127, 0, 0, 1]),
            Ipv4Address::new([240, 0, 0, 1]),
        ] {
            let (frame, len) = ipv4_udp_frame(source, 53, local, 4040, b"x");
            assert_eq!(answers_to(&mut stack, &frame[..len], 1), 0, "{source:?}");
        }
        let (frame, len) = ipv4_udp_frame(peer, 53, local, 4040, b"x");
        assert_eq!(
            answers_to(&mut stack, &frame[..len], 1),
            1,
            "a unicast host"
        );
    }

    #[test]
    fn no_icmpv4_error_answers_a_packet_sent_to_a_group() {
        let (mut stack, local, peer) = ipv4_test_stack();
        for destination in [
            Ipv4Address::BROADCAST,
            Ipv4Address::new([192, 0, 2, 255]),
            Ipv4Address::new([224, 0, 0, 1]),
        ] {
            let (frame, len) = ipv4_udp_frame(peer, 53, destination, 4040, b"x");
            assert_eq!(
                answers_to(&mut stack, &frame[..len], 1),
                0,
                "{destination:?}"
            );
        }
        // A unicast destination in a frame sent to the link-layer
        // broadcast address.
        let (mut frame, len) = ipv4_udp_frame(peer, 53, local, 4040, b"x");
        frame[..6].fill(0xff);
        assert_eq!(answers_to(&mut stack, &frame[..len], 1), 0);
    }

    #[test]
    fn no_icmpv6_error_answers_a_source_that_is_not_one_host_or_a_group() {
        let mut stack = link_local_stack();
        let local = stack.ipv6_link_local_address().expect("link-local address");
        for source in [
            Ipv6Address::UNSPECIFIED,
            Ipv6Address::LOOPBACK,
            Ipv6Address::ALL_NODES_LINK_LOCAL,
        ] {
            let (frame, len) = ipv6_udp_frame(source, 53, local, 4040, b"x");
            assert_eq!(answers_to(&mut stack, &frame[..len], 1), 0, "{source:?}");
        }
        let (frame, len) = ipv6_udp_frame(
            LINK_LOCAL_PEER,
            53,
            Ipv6Address::ALL_NODES_LINK_LOCAL,
            4040,
            b"x",
        );
        assert_eq!(
            answers_to(&mut stack, &frame[..len], 1),
            0,
            "multicast destination"
        );
        let (mut frame, len) = ipv6_udp_frame(LINK_LOCAL_PEER, 53, local, 4040, b"x");
        frame[..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
        assert_eq!(
            answers_to(&mut stack, &frame[..len], 1),
            0,
            "link-layer multicast"
        );
        let (frame, len) = ipv6_udp_frame(LINK_LOCAL_PEER, 53, local, 4040, b"x");
        assert_eq!(
            answers_to(&mut stack, &frame[..len], 1),
            1,
            "a unicast host"
        );
    }

    #[test]
    fn an_icmpv6_error_never_exceeds_the_ipv6_minimum_mtu() {
        let mut stack = link_local_stack();
        let local = stack.ipv6_link_local_address().expect("link-local address");
        // The datagram is 1448 octets of IPv6 packet, more than an error
        // may carry back.
        let (frame, len) = ipv6_udp_frame(LINK_LOCAL_PEER, 53, local, 4040, &[0x7e; 1400]);
        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("closed UDP frame should be handled");

        let response = stack.take_outbound().expect("port unreachable is queued");
        let ethernet =
            EthernetFrame::parse(response.as_slice()).expect("Ethernet frame should parse");
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        assert_eq!(
            Ipv6Packet::HEADER_LEN + ipv6.payload.len(),
            1280,
            "the largest message RFC 4443 section 2.4 (c) allows"
        );
        let Some(Icmpv6Packet::DestinationUnreachable(unreachable)) =
            Icmpv6Packet::parse(ipv6.payload)
        else {
            panic!("expected an ICMPv6 destination unreachable");
        };
        assert_eq!(
            unreachable.original,
            &frame[EthernetFrame::HEADER_LEN..][..unreachable.original.len()]
        );

        // A small interface holds less still.
        let mut stack = Stack::new(StackConfig::new(LOCAL_MAC, 600, TEST_SECRET));
        stack
            .configure_ipv6_link_local()
            .expect("link-local address should be accepted");
        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("closed UDP frame should be handled");
        let response = stack.take_outbound().expect("port unreachable is queued");
        assert_eq!(response.as_slice().len(), 600);
    }

    fn ipv6_echo_frame(
        source: Ipv6Address,
        destination: Ipv6Address,
        payload: &[u8],
    ) -> ([u8; crate::ETHERNET_FRAME_BYTES], usize) {
        let mut body = [0u8; crate::ETHERNET_FRAME_BYTES];
        let body_len =
            Icmpv6Packet::encode_echo_request(&mut body, source, destination, 0x4321, 9, payload)
                .expect("test echo request should fit");
        ipv6_icmpv6_frame(
            PEER_MAC,
            LOCAL_MAC,
            source,
            destination,
            64,
            &body[..body_len],
        )
    }

    #[test]
    fn an_ipv6_echo_request_to_a_unicast_address_is_answered() {
        let mut stack = link_local_stack();
        let local = stack.ipv6_link_local_address().expect("link-local address");
        let payload: Vec<u8> = (0..=255u8).cycle().take(300).collect();
        let (frame, len) = ipv6_echo_frame(LINK_LOCAL_PEER, local, &payload);

        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("echo request should be handled");

        let response = stack.take_outbound().expect("an echo reply is queued");
        let ethernet =
            EthernetFrame::parse(response.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.destination, PEER_MAC);
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        assert_eq!((ipv6.source, ipv6.destination), (local, LINK_LOCAL_PEER));
        assert!(crate::icmpv6_checksum_valid(
            ipv6.source,
            ipv6.destination,
            ipv6.payload
        ));
        let Some(Icmpv6Packet::EchoReply(reply)) = Icmpv6Packet::parse(ipv6.payload) else {
            panic!("expected an echo reply");
        };
        assert_eq!((reply.identifier, reply.sequence), (0x4321, 9));
        assert_eq!(reply.payload, payload.as_slice());
    }

    #[test]
    fn an_ipv6_echo_request_to_a_multicast_address_is_not_answered() {
        let mut stack = link_local_stack();
        let (frame, len) =
            ipv6_echo_frame(LINK_LOCAL_PEER, Ipv6Address::ALL_NODES_LINK_LOCAL, b"ping");
        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("echo request should be handled");
        assert!(stack.take_outbound().is_none());
    }

    #[test]
    fn no_echo_reply_answers_a_source_that_is_not_one_host_or_a_group_frame() {
        // Each family builds its own stack in its own frame: a `Stack` is
        // too large for one frame to hold several.
        ipv4_sources_are_not_answered();
        ipv6_sources_are_not_answered();

        fn ipv4_sources_are_not_answered() {
            let (mut stack, local, peer) = ipv4_test_stack();
            for source in [
                Ipv4Address::UNSPECIFIED,
                Ipv4Address::BROADCAST,
                Ipv4Address::new([192, 0, 2, 255]),
                Ipv4Address::new([224, 0, 0, 5]),
                Ipv4Address::new([127, 0, 0, 1]),
                Ipv4Address::new([240, 0, 0, 1]),
            ] {
                let (frame, len) = ipv4_echo_frame(source, local, b"ping");
                assert_eq!(answers_to(&mut stack, &frame[..len], 1), 0, "{source:?}");
            }
            let (mut frame, len) = ipv4_echo_frame(peer, local, b"ping");
            frame[..6].fill(0xff);
            assert_eq!(
                answers_to(&mut stack, &frame[..len], 1),
                0,
                "link-layer broadcast"
            );
        }

        fn ipv6_sources_are_not_answered() {
            let mut stack = link_local_stack();
            let local = stack.ipv6_link_local_address().expect("link-local address");
            for source in [
                Ipv6Address::UNSPECIFIED,
                Ipv6Address::LOOPBACK,
                Ipv6Address::ALL_NODES_LINK_LOCAL,
            ] {
                let (frame, len) = ipv6_echo_frame(source, local, b"ping");
                assert_eq!(answers_to(&mut stack, &frame[..len], 1), 0, "{source:?}");
            }
            let (mut frame, len) = ipv6_echo_frame(LINK_LOCAL_PEER, local, b"ping");
            frame[..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
            assert_eq!(
                answers_to(&mut stack, &frame[..len], 1),
                0,
                "link-layer multicast"
            );
        }
    }

    #[test]
    fn a_received_echo_request_is_not_taken_for_the_reply_to_one_sent() {
        let (mut stack, local, peer) = ipv4_test_stack();
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        // The frames below carry identifier 0x1234 and sequence 7.
        let key = IcmpEchoKey {
            destination: IpAddress::Ipv4(peer),
            identifier: 0x1234,
            sequence: 7,
        };
        assert_eq!(
            stack.send_icmp_echo_request(
                key.destination,
                key.identifier,
                key.sequence,
                b"ping",
                1,
                StackInstant::from_nanos(1),
            ),
            Ok(4)
        );
        while stack.take_outbound().is_some() {}

        // The peer asks the same question back.
        let (request, len) = ipv4_echo_frame(peer, local, b"ping");
        assert_eq!(answers_to(&mut stack, &request[..len], 2), 1);
        assert_eq!(stack.take_icmp_echo_reply(key), None);

        // Its answer is what completes the exchange.
        let (mut reply, len) = ipv4_echo_frame(peer, local, b"ping");
        let icmp = EthernetFrame::HEADER_LEN + Ipv4Packet::MIN_HEADER_LEN;
        Icmpv4Packet::encode_echo_reply(&mut reply[icmp..len], 0x1234, 7, b"ping")
            .expect("test echo reply should fit");
        answers_to(&mut stack, &reply[..len], 3);
        assert!(stack.take_icmp_echo_reply(key).is_some());
    }

    #[test]
    fn an_ipv6_echo_reply_is_bounded_by_one_frame() {
        let mut stack = link_local_stack();
        let local = stack.ipv6_link_local_address().expect("link-local address");
        // 1514-octet frame: 14 + 40 + 8 + 1452.
        let (frame, len) = ipv6_echo_frame(LINK_LOCAL_PEER, local, &[0x5a; 1452]);
        stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("echo request should be handled");
        assert!(
            stack.take_outbound().is_some(),
            "the largest reply that fits"
        );
    }

    const FLOW_LOCAL: Ipv4Address = Ipv4Address::new([192, 0, 2, 10]);
    const FLOW_PEER: Ipv4Address = Ipv4Address::new([192, 0, 2, 20]);
    const FLOW_FIRST_PORT: u16 = 40_000;
    /// The most sockets one drive may be asked to put on the wire before
    /// the test makes room: what the old fixed-size collections held.
    const OLD_BURST: u16 = 16;
    /// Peer initial sequence number of every flow, and what its SYN-ACK
    /// acknowledges (local initial sequence 7, plus the SYN).
    const FLOW_PEER_SEQUENCE: u32 = 100;
    const FLOW_LOCAL_NEXT: u32 = 8;

    fn at(nanos: u64) -> StackInstant {
        StackInstant::from_nanos(nanos)
    }

    /// Queues `segment` the way every TCP sender does, between the
    /// endpoints its header's ports name.
    fn queue_tcp_ipv4_segment(
        stack: &mut Stack,
        source: Ipv4Address,
        destination: Ipv4Address,
        segment: TcpEgress<'_>,
        identification: u16,
        now: StackInstant,
    ) -> Result<bool, StackError> {
        stack
            .queue_tcp(
                TcpEndpoint {
                    address: IpAddress::Ipv4(source),
                    port: segment.header.source_port,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(destination),
                    port: segment.header.destination_port,
                },
                segment,
                identification,
                now,
            )
            .map(TcpQueued::is_queued)
    }

    fn flow_peer_neighbor() -> NeighborEntry {
        NeighborEntry {
            ip: IpAddress::Ipv4(FLOW_PEER),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: at(0),
        }
    }

    fn flow_stack(peer_resolved: bool) -> Stack {
        flow_stack_with(BbrV3::new(1460), peer_resolved)
    }

    fn flow_stack_with<C: CongestionControl>(congestion: C, peer_resolved: bool) -> Stack<C> {
        let mut stack = Stack::new_with_congestion(
            StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET),
            congestion,
        );
        stack
            .add_ipv4_address(Ipv4Cidr::new(FLOW_LOCAL, 24))
            .expect("test address should be accepted");
        if peer_resolved {
            stack.learn_neighbor(flow_peer_neighbor());
        }
        stack
    }

    fn flow_connect<C: CongestionControl>(stack: &mut Stack<C>, flow: u16) -> SocketId {
        stack
            .open_tcp_connect(
                TcpEndpoint {
                    address: IpAddress::Ipv4(FLOW_LOCAL),
                    port: FLOW_FIRST_PORT + flow,
                },
                TcpEndpoint {
                    address: IpAddress::Ipv4(FLOW_PEER),
                    port: 80,
                },
                7,
            )
            .expect("test TCP connect should allocate a socket")
    }

    #[derive(Clone, Debug)]
    struct FlowFrame {
        flow: u16,
        flags: TcpFlags,
        sequence: u32,
        acknowledgement: u32,
        payload: Vec<u8>,
    }

    /// Every TCP frame the stack has queued, oldest first; frames that
    /// are not TCP from a flow (ARP and the like) are discarded.
    fn drain_flow_frames<C: CongestionControl>(stack: &mut Stack<C>) -> Vec<FlowFrame> {
        let mut frames = Vec::new();
        while let Some(frame) = stack.take_outbound() {
            let Some(ethernet) = EthernetFrame::parse(frame.as_slice()) else {
                continue;
            };
            let Some(ipv4) = Ipv4Packet::parse(ethernet.payload) else {
                continue;
            };
            if ipv4.protocol != crate::IpProtocol::Tcp {
                continue;
            }
            let tcp = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
            frames.push(FlowFrame {
                flow: tcp.source_port - FLOW_FIRST_PORT,
                flags: tcp.flags,
                sequence: tcp.sequence,
                acknowledgement: tcp.acknowledgement,
                payload: tcp.payload.to_vec(),
            });
        }
        frames
    }

    fn flow_receive<C: CongestionControl>(
        stack: &mut Stack<C>,
        flow: u16,
        flags: TcpFlags,
        sequence: u32,
        acknowledgement: u32,
        now: u64,
    ) {
        flow_receive_payload(stack, flow, flags, sequence, acknowledgement, &[], now);
    }

    fn flow_receive_payload<C: CongestionControl>(
        stack: &mut Stack<C>,
        flow: u16,
        flags: TcpFlags,
        sequence: u32,
        acknowledgement: u32,
        payload: &[u8],
        now: u64,
    ) {
        let (segment, len) = tcp_segment_with_payload(
            FLOW_PEER,
            FLOW_LOCAL,
            TcpHeader {
                source_port: 80,
                destination_port: FLOW_FIRST_PORT + flow,
                sequence,
                acknowledgement,
                flags,
                window_size: u16::MAX,
            },
            payload,
        );
        stack
            .receive_tcp(
                IpAddress::Ipv4(FLOW_PEER),
                IpAddress::Ipv4(FLOW_LOCAL),
                &Bytes::copy_from_slice(&segment[..len]),
                RxFrameOffload::none(),
                at(now),
            )
            .expect("peer segment should be accepted");
    }

    /// Opens `count` connections and answers every SYN, `OLD_BURST` at a
    /// time so the setup never asks one drive for more than the old
    /// collections held. Every socket ends established; with
    /// `owing_acks` each still owes the ACK of its handshake, all at
    /// once, and without it the ACKs have gone out.
    fn establish_flows<C: CongestionControl>(
        stack: &mut Stack<C>,
        count: u16,
        owing_acks: bool,
    ) -> Vec<SocketId> {
        let mut sockets = Vec::new();
        let syn_ack = |stack: &mut Stack<C>, flows: core::ops::Range<u16>| {
            for flow in flows {
                flow_receive(
                    stack,
                    flow,
                    TcpFlags::SYN.union(TcpFlags::ACK),
                    FLOW_PEER_SEQUENCE,
                    FLOW_LOCAL_NEXT,
                    1,
                );
            }
        };
        for first in (0..count).step_by(usize::from(OLD_BURST)) {
            let last = (first + OLD_BURST).min(count);
            sockets.extend((first..last).map(|flow| flow_connect(stack, flow)));
            stack.drive_tcp(at(1)).expect("SYNs should be queued");
            let syns = drain_flow_frames(stack);
            assert_eq!(syns.len(), usize::from(last - first));
            if !owing_acks {
                syn_ack(stack, first..last);
                stack.drive_tcp(at(1)).expect("ACKs should be queued");
                let acks = drain_flow_frames(stack);
                assert_eq!(acks.len(), usize::from(last - first));
            }
        }
        if owing_acks {
            syn_ack(stack, 0..count);
        }
        sockets
    }

    /// Drives until a drive queues nothing more, and returns every TCP
    /// frame the drives produced.
    fn settle<C: CongestionControl>(stack: &mut Stack<C>, now: u64) -> Vec<FlowFrame> {
        let mut frames = Vec::new();
        for _ in 0..32 {
            stack.drive_tcp(at(now)).expect("drive should succeed");
            let more = drain_flow_frames(stack);
            if more.is_empty() {
                return frames;
            }
            frames.extend(more);
        }
        panic!("the stack kept queueing frames across 32 drives");
    }

    fn flow_payload(flow: u16) -> Vec<u8> {
        vec![flow as u8 + 1; 50 + usize::from(flow)]
    }

    #[test]
    fn drive_queues_syns_for_more_sockets_than_a_burst_held() {
        let mut stack = flow_stack(true);
        for flow in 0..30 {
            flow_connect(&mut stack, flow);
        }
        stack.drive_tcp(at(1)).expect("SYNs should be queued");
        let frames = drain_flow_frames(&mut stack);
        assert_eq!(frames.len(), 30);
        assert!(frames.iter().all(|frame| frame.flags == TcpFlags::SYN));
        let flows: BTreeSet<u16> = frames.iter().map(|frame| frame.flow).collect();
        assert_eq!(flows.len(), 30);
    }

    #[test]
    fn syns_to_an_unresolved_next_hop_stay_pending_past_a_burst() {
        let mut stack = flow_stack(false);
        for flow in 0..20 {
            flow_connect(&mut stack, flow);
        }
        stack
            .drive_tcp(at(1))
            .expect("an unresolved next hop leaves the SYNs pending");
        assert!(drain_flow_frames(&mut stack).is_empty());

        stack.learn_neighbor(flow_peer_neighbor());
        stack.drive_tcp(at(2)).expect("SYNs should be queued");
        let frames = drain_flow_frames(&mut stack);
        let flows: BTreeSet<u16> = frames.iter().map(|frame| frame.flow).collect();
        assert_eq!(frames.len(), 20);
        assert_eq!(flows.len(), 20);
    }

    /// A SYN held for its next hop's address leaves the socket with the
    /// next request for that address as its deadline, and the request
    /// goes out again when it is reached.
    #[test]
    fn a_syn_held_for_an_unresolved_next_hop_arms_the_resolution_retry() {
        let mut stack = flow_stack(false);
        flow_connect(&mut stack, 0);
        stack
            .drive_tcp(at(1))
            .expect("an unresolved next hop leaves the SYN pending");
        let first = stack.take_outbound().expect("the next hop is asked for");
        let arp = |frame: &PacketBuffer| {
            let ethernet =
                EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
            assert_eq!(ethernet.protocol, EthernetProtocol::Arp);
            ArpPacket::parse(ethernet.payload).expect("ARP packet should parse")
        };
        assert_eq!(arp(&first).target_protocol, FLOW_PEER);
        assert!(stack.take_outbound().is_none(), "no SYN without an address");

        let retry = 1 + ONE_SECOND;
        assert_eq!(
            stack.next_tcp_deadline(),
            Some(at(retry)),
            "the socket waits for the next request, not for a pump timeout"
        );

        stack.drive_tcp(at(retry)).expect("the retry should run");
        let second = stack.take_outbound().expect("the request is repeated");
        assert_eq!(arp(&second).target_protocol, FLOW_PEER);
        assert!(stack.take_outbound().is_none());

        stack.learn_neighbor(flow_peer_neighbor());
        let frames = settle(&mut stack, retry + 1);
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert_eq!(frames[0].flags, TcpFlags::SYN);
    }

    #[test]
    fn syns_past_the_outbound_queue_wait_for_the_next_drive() {
        let mut stack = flow_stack(true);
        for flow in 0..100 {
            flow_connect(&mut stack, flow);
        }
        stack.drive_tcp(at(1)).expect("a full queue ends the pass");
        let first = drain_flow_frames(&mut stack);
        assert_eq!(first.len(), MAX_OUTBOUND_FRAMES);

        let mut flows: Vec<u16> = first.iter().map(|frame| frame.flow).collect();
        flows.extend(settle(&mut stack, 1).iter().map(|frame| frame.flow));
        // Each SYN left exactly once: a SYN is marked sent only after
        // it has a slot, so none was skipped and none repeated.
        flows.sort_unstable();
        assert_eq!(flows, (0..100).collect::<Vec<u16>>());
    }

    #[test]
    fn drive_acknowledges_more_sockets_than_a_burst_held() {
        let mut stack = flow_stack(true);
        establish_flows(&mut stack, 40, true);
        stack.drive_tcp(at(1)).expect("ACKs should be queued");
        let first = drain_flow_frames(&mut stack);
        assert_eq!(first.len(), MAX_OUTBOUND_FRAMES);

        let rest = settle(&mut stack, 1);
        let mut flows: Vec<u16> = first.iter().chain(&rest).map(|frame| frame.flow).collect();
        flows.sort_unstable();
        assert_eq!(flows, (0..40).collect::<Vec<u16>>());
        for frame in first.iter().chain(&rest) {
            assert_eq!(frame.flags, TcpFlags::ACK);
            assert_eq!(frame.acknowledgement, FLOW_PEER_SEQUENCE + 1);
        }
    }

    #[test]
    fn drive_sends_data_for_more_sockets_than_a_burst_held() {
        let mut stack = flow_stack(true);
        let sockets = establish_flows(&mut stack, 30, false);
        for (flow, socket) in sockets.iter().enumerate() {
            let payload = flow_payload(flow as u16);
            assert_eq!(
                stack.tcp_send_bytes(*socket, &mut Bytes::copy_from_slice(&payload)),
                Ok(payload.len())
            );
        }
        stack.drive_tcp(at(2)).expect("data should be queued");
        let frames = drain_flow_frames(&mut stack);
        assert_eq!(frames.len(), 30);
        for frame in &frames {
            assert_eq!(frame.payload, flow_payload(frame.flow), "{frame:?}");
            assert_eq!(frame.sequence, FLOW_LOCAL_NEXT);
        }
        assert!(settle(&mut stack, 2).is_empty());
    }

    #[test]
    fn a_full_outbound_queue_mid_pass_loses_no_data() {
        let mut stack = flow_stack(true);
        let sockets = establish_flows(&mut stack, OLD_BURST, false);
        for (flow, socket) in sockets.iter().enumerate() {
            let payload = flow_payload(flow as u16);
            assert_eq!(
                stack.tcp_send_bytes(*socket, &mut Bytes::copy_from_slice(&payload)),
                Ok(payload.len())
            );
        }
        // Leave room for half of the data frames.
        for _ in 0..MAX_OUTBOUND_FRAMES - usize::from(OLD_BURST) / 2 {
            stack
                .queue_arp_reply(FLOW_LOCAL, FLOW_PEER, PEER_MAC)
                .expect("filler frame should be queued");
        }

        stack
            .drive_tcp(at(2))
            .expect("a full outbound queue ends the pass without failing it");
        let mut frames = drain_flow_frames(&mut stack);
        assert_eq!(frames.len(), usize::from(OLD_BURST) / 2);
        // Same instant, far inside every retransmission timeout: what was
        // left behind has to come out of the next drive, not the timer.
        frames.extend(settle(&mut stack, 2));

        let mut flows: Vec<u16> = frames.iter().map(|frame| frame.flow).collect();
        flows.sort_unstable();
        assert_eq!(flows, (0..OLD_BURST).collect::<Vec<u16>>());
        for frame in &frames {
            assert_eq!(frame.payload, flow_payload(frame.flow), "{frame:?}");
            assert_eq!(frame.sequence, FLOW_LOCAL_NEXT);
        }
    }

    #[test]
    fn the_orphan_sweep_runs_when_the_outbound_queue_fills() {
        let mut stack = flow_stack(true);
        let sockets = establish_flows(&mut stack, 2, false);
        let (orphan, sender) = (sockets[0], sockets[1]);

        // The orphan closes: its FIN goes out and the peer's FIN-ACK
        // leaves it in TIME-WAIT with nobody left to read it.
        stack
            .close_tcp_socket(orphan, at(2))
            .expect("close should finish the connection");
        settle(&mut stack, 2);
        flow_receive(
            &mut stack,
            0,
            TcpFlags::FIN.union(TcpFlags::ACK),
            FLOW_PEER_SEQUENCE + 1,
            FLOW_LOCAL_NEXT + 1,
            2,
        );
        settle(&mut stack, 2);

        let payload = flow_payload(1);
        assert_eq!(
            stack.tcp_send_bytes(sender, &mut Bytes::copy_from_slice(&payload)),
            Ok(payload.len())
        );
        for _ in 0..MAX_OUTBOUND_FRAMES {
            stack
                .queue_arp_reply(FLOW_LOCAL, FLOW_PEER, PEER_MAC)
                .expect("filler frame should be queued");
        }
        let after_time_wait = 2 + crate::tcp::TCP_TIME_WAIT_NANOS + 1;
        stack
            .drive_tcp(at(after_time_wait))
            .expect("a full outbound queue ends the pass without failing it");

        assert_eq!(
            stack.tcp_connect_state(orphan),
            Err(StackError::UnknownSocket),
            "the sweep reclaims the expired orphan even though the pass ended full"
        );
        // The sender's data never got a slot, so it was never taken.
        assert!(drain_flow_frames(&mut stack).is_empty());
        let frames = settle(&mut stack, after_time_wait);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, payload);
        assert_eq!(frames[0].sequence, FLOW_LOCAL_NEXT);
    }

    #[test]
    fn closing_more_sockets_than_the_event_queue_held_never_overflows_it() {
        const SOCKETS: u16 = 70;
        let mut stack = flow_stack(true);
        let sockets = establish_flows(&mut stack, SOCKETS, false);
        // Each connection shuts its side down and is answered by the
        // peer's FIN, which leaves it in TIME-WAIT.
        for chunk in sockets.chunks(usize::from(OLD_BURST)) {
            for socket in chunk {
                stack
                    .tcp_shutdown_send(*socket)
                    .expect("shutdown should queue the FIN");
            }
            settle(&mut stack, 2);
        }
        for flow in 0..SOCKETS {
            flow_receive(
                &mut stack,
                flow,
                TcpFlags::FIN.union(TcpFlags::ACK),
                FLOW_PEER_SEQUENCE + 1,
                FLOW_LOCAL_NEXT + 1,
                2,
            );
            settle(&mut stack, 2);
        }
        // The owner drains on receive; from here the stack receives
        // nothing, and its timers alone close every socket.
        while stack.take_event().is_some() {}

        stack
            .drive_tcp(at(2 + crate::tcp::TCP_TIME_WAIT_NANOS + 1))
            .expect("expiring TIME-WAIT should not fail");

        let mut closed = BTreeSet::new();
        while let Some(event) = stack.take_event() {
            let StackEvent::TcpClosed { socket } = event else {
                panic!("unexpected event {event:?}");
            };
            assert!(
                closed.insert(socket_index(socket)),
                "{socket:?} reported twice"
            );
        }
        let expected: BTreeSet<usize> = sockets.into_iter().map(socket_index).collect();
        assert_eq!(closed, expected);
    }

    #[test]
    fn neighbor_events_are_bounded_by_the_neighbor_cache() {
        let mut stack = flow_stack(false);
        let neighbor = |index: u16, updated: u64| NeighborEntry {
            ip: IpAddress::Ipv4(Ipv4Address::new([10, 1, (index >> 8) as u8, index as u8])),
            mac: [0x02, 0, 0, 0, (index >> 8) as u8, index as u8],
            state: NeighborState::Reachable,
            updated_at: at(updated),
        };
        for index in 0..300 {
            stack.learn_neighbor(neighbor(index, 1));
        }
        // One address, updated over and over, is still one event.
        for round in 2..1000 {
            stack.learn_neighbor(neighbor(299, round));
        }

        let cached: Vec<NeighborEntry> = stack.neighbors().collect();
        let mut reported = Vec::new();
        while let Some(event) = stack.take_event() {
            let StackEvent::NeighborUpdated(entry) = event else {
                panic!("unexpected event {event:?}");
            };
            reported.push(entry);
        }
        assert_eq!(reported.len(), cached.len());
        assert!(reported.iter().all(|entry| cached.contains(entry)));
        for (position, entry) in reported.iter().enumerate() {
            assert!(
                reported[..position]
                    .iter()
                    .all(|other| other.ip != entry.ip),
                "{:?} reported twice",
                entry.ip
            );
        }
        assert!(reported.contains(&neighbor(299, 999)));
    }

    #[test]
    fn timestamp_only_neighbor_refresh_emits_no_event() {
        let mut stack = flow_stack(false);
        let ip = IpAddress::Ipv4(Ipv4Address::new([10, 1, 0, 5]));
        let mac = [0x02, 0, 0, 0, 0, 5];
        stack.learn_neighbor(NeighborEntry {
            ip,
            mac,
            state: NeighborState::Reachable,
            updated_at: at(10),
        });
        assert!(matches!(
            stack.take_event(),
            Some(StackEvent::NeighborUpdated(_))
        ));

        // Same IP, MAC and state with a newer timestamp refreshes `updated_at`
        // locally without emitting a redundant NeighborUpdated event.
        stack.learn_neighbor(NeighborEntry {
            ip,
            mac,
            state: NeighborState::Reachable,
            updated_at: at(20),
        });
        assert!(stack.take_event().is_none());
        assert_eq!(
            stack.neighbors().find(|e| e.ip == ip).map(|e| e.updated_at),
            Some(at(20))
        );

        // Changing MAC or state does emit NeighborUpdated.
        stack.learn_neighbor(NeighborEntry {
            ip,
            mac: [0x02, 0, 0, 0, 0, 6],
            state: NeighborState::Reachable,
            updated_at: at(30),
        });
        assert!(matches!(
            stack.take_event(),
            Some(StackEvent::NeighborUpdated(_))
        ));
    }

    /// More flows than the outbound queue holds, so that a drive that
    /// gives every flow a frame fills it.
    const CROWD: u16 = MAX_OUTBOUND_FRAMES as u16 + 8;

    #[test]
    fn a_late_socket_gets_its_turn_while_earlier_sockets_always_have_data() {
        let late = CROWD - 1;
        let mut stack = flow_stack(true);
        let sockets = establish_flows(&mut stack, CROWD, false);
        // Several segments each, so the flows ahead of the late one have
        // data on every drive the test makes.
        let busy = vec![0x42; 16 * 1024];
        for socket in &sockets[..usize::from(late)] {
            assert_eq!(
                stack.tcp_send_bytes(*socket, &mut Bytes::copy_from_slice(&busy)),
                Ok(busy.len())
            );
        }
        let payload = flow_payload(late);
        assert_eq!(
            stack.tcp_send_bytes(
                sockets[usize::from(late)],
                &mut Bytes::copy_from_slice(&payload),
            ),
            Ok(payload.len())
        );

        // A millisecond apart: past any pacing gap, far inside the RTO.
        let mut late_frames = Vec::new();
        let mut drives = 0;
        while late_frames.is_empty() {
            assert!(
                drives < CROWD,
                "the late socket waited more than a lap of the active set"
            );
            stack
                .drive_tcp(at(2 + u64::from(drives) * 1_000_000))
                .expect("a full outbound queue ends the turns, not the drive");
            let frames = drain_flow_frames(&mut stack);
            late_frames.extend(frames.iter().filter(|frame| frame.flow == late).cloned());
            // The queue stays contended until the late socket has been
            // served: the sockets ahead of it use whole drives.
            assert!(
                frames.len() == MAX_OUTBOUND_FRAMES || !late_frames.is_empty(),
                "drive {drives} fills the queue"
            );
            drives += 1;
        }
        // A turn takes as much of the queue as its window allows, so a
        // lap of the set takes several drives; each drive resumes after
        // the socket it served or at the one it refused, never back at
        // the front.
        assert_eq!(late_frames.len(), 1);
        assert_eq!(late_frames[0].payload, payload);
        assert_eq!(late_frames[0].sequence, FLOW_LOCAL_NEXT);
    }

    /// A controller with a window far wider than the peer's, so the
    /// peer's receive window is the only one that closes, and a pacing
    /// rate the test sets or leaves out.
    #[derive(Clone, Debug)]
    struct OpenWindow {
        pacing_rate: Option<crate::PacingRate>,
    }

    impl CongestionControl for OpenWindow {
        fn algorithm_name(&self) -> &'static str {
            "open-window-test"
        }

        fn on_packet_sent(&mut self, _packet: crate::congestion::PacketSent) {}

        fn on_ack(&mut self, _sample: crate::AckSample) -> crate::congestion::RecoveryAction {
            self.recovery()
        }

        fn on_congestion_event(
            &mut self,
            _event: crate::CongestionEvent,
        ) -> crate::congestion::RecoveryAction {
            self.recovery()
        }

        fn congestion_window(&self) -> crate::CongestionWindow {
            crate::CongestionWindow::new(1 << 20)
        }

        fn pacing_rate(&self) -> Option<crate::PacingRate> {
            self.pacing_rate
        }

        fn limits_delivery(&self) -> bool {
            false
        }
    }

    impl OpenWindow {
        fn recovery(&self) -> crate::congestion::RecoveryAction {
            crate::congestion::RecoveryAction {
                cwnd: self.congestion_window(),
                pacing_rate: self.pacing_rate,
            }
        }
    }

    /// Bytes a flow may have in flight: the peer's whole advertised
    /// window, which the flow helpers never scale.
    const FLOW_WINDOW: usize = u16::MAX as usize;

    fn bulk_payload() -> Vec<u8> {
        (0..FLOW_WINDOW - 1000)
            .map(|byte| (byte % 251) as u8)
            .collect()
    }

    /// The peer acknowledges every byte of `flow` that `frames` carry.
    fn acknowledge_flow(stack: &mut Stack<OpenWindow>, flow: u16, frames: &[FlowFrame], now: u64) {
        let acknowledged = frames
            .iter()
            .filter(|frame| frame.flow == flow)
            .map(|frame| frame.sequence.wrapping_add(frame.payload.len() as u32))
            .max_by_key(|end| end.wrapping_sub(FLOW_LOCAL_NEXT))
            .expect("the flow sent nothing to acknowledge");
        flow_receive(
            stack,
            flow,
            TcpFlags::ACK,
            FLOW_PEER_SEQUENCE + 1,
            acknowledged,
            now,
        );
    }

    #[test]
    fn a_wide_open_unpaced_sender_fills_the_queue_in_one_drive() {
        let mut stack = flow_stack_with(OpenWindow { pacing_rate: None }, true);
        let socket = establish_flows(&mut stack, 1, false)[0];
        let payload = bulk_payload();
        assert_eq!(
            stack.tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload)),
            Ok(payload.len())
        );

        stack.drive_tcp(at(2)).expect("one drive");
        let frames = drain_flow_frames(&mut stack);

        assert_eq!(
            frames.len(),
            MAX_OUTBOUND_FRAMES,
            "one drive hands the device a whole queue of segments"
        );
        let mut next = FLOW_LOCAL_NEXT;
        let mut sent = Vec::new();
        for frame in &frames {
            assert_eq!(frame.sequence, next, "segments go out in sequence order");
            next = next.wrapping_add(frame.payload.len() as u32);
            sent.extend_from_slice(&frame.payload);
        }
        assert_eq!(sent, payload[..sent.len()]);
    }

    #[test]
    fn a_paced_sender_emits_its_burst_allowance_and_holds_the_rate() {
        // 5 MB/s: a millisecond is 5,000 bytes, over two segments, so
        // the allowance is the millisecond and a segment is 292 us of
        // it.
        let rate = crate::PacingRate::from_bytes_per_second(5_000_000);
        let mut stack = flow_stack_with(
            OpenWindow {
                pacing_rate: Some(rate),
            },
            true,
        );
        let socket = establish_flows(&mut stack, 1, false)[0];
        let payload = bulk_payload();
        assert_eq!(
            stack.tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload)),
            Ok(payload.len())
        );

        let start = 2;
        stack.drive_tcp(at(start)).expect("first drive");
        let burst = drain_flow_frames(&mut stack);
        let segment = burst[0].payload.len();
        let segment_nanos = (segment as u64 * 1_000_000_000).div_ceil(rate.bytes_per_second());
        assert!(burst.len() >= 2, "a burst is never under two segments");
        assert_eq!(
            burst.len() as u64,
            1_000_000_u64.div_ceil(segment_nanos),
            "the burst is a millisecond of line time, rounded up to a segment"
        );

        // Before the burst's line time is paid back nothing more goes.
        stack.drive_tcp(at(start + 100_000)).expect("second drive");
        assert!(drain_flow_frames(&mut stack).is_empty());

        // Over 20 ms, polled every 10 us with the peer acknowledging
        // promptly, the stream goes out at the pacing rate to within
        // one burst.
        let mut frames = burst;
        for step in 0..2_000u64 {
            let now = start + step * 10_000;
            // The application always has more to send.
            let _ = stack.tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload));
            stack.drive_tcp(at(now)).expect("drive");
            let more = drain_flow_frames(&mut stack);
            if !more.is_empty() {
                frames.extend(more);
                acknowledge_flow(&mut stack, 0, &frames, now);
            }
        }
        let sent: usize = frames.iter().map(|frame| frame.payload.len()).sum();
        let expected = (rate.bytes_per_second() * 20_000_000 / 1_000_000_000) as usize;
        let burst_bytes = 5_000 + segment;
        assert!(
            sent.abs_diff(expected) <= burst_bytes,
            "{sent} bytes in 20 ms against {expected} at the rate"
        );
    }

    #[test]
    fn senders_sharing_a_queue_too_small_for_both_bursts_both_progress() {
        let mut stack = flow_stack_with(OpenWindow { pacing_rate: None }, true);
        let sockets = establish_flows(&mut stack, 2, false);
        let payload = bulk_payload();
        for socket in &sockets {
            assert_eq!(
                stack.tcp_send_bytes(*socket, &mut Bytes::copy_from_slice(&payload)),
                Ok(payload.len())
            );
        }

        let mut served = [0usize; 2];
        for drive in 0..4u64 {
            // Both senders always have more to send.
            for socket in &sockets {
                let _ = stack.tcp_send_bytes(*socket, &mut Bytes::copy_from_slice(&payload));
            }
            stack.drive_tcp(at(2 + drive)).expect("drive");
            let frames = drain_flow_frames(&mut stack);
            assert_eq!(
                frames.len(),
                MAX_OUTBOUND_FRAMES,
                "each sender alone could fill the queue"
            );
            for frame in &frames {
                served[usize::from(frame.flow)] += 1;
            }
            // The peer acknowledges at once, so a socket's window is
            // never what ends its turn.
            for flow in 0..2 {
                if frames.iter().any(|frame| frame.flow == flow) {
                    acknowledge_flow(&mut stack, flow, &frames, 2 + drive);
                }
            }
            if drive == 1 {
                assert!(
                    served.iter().all(|frames| *frames != 0),
                    "both senders were served within two drives: {served:?}"
                );
            }
        }
        assert!(served.iter().all(|frames| *frames >= MAX_OUTBOUND_FRAMES));
    }

    #[test]
    fn a_queue_filled_mid_burst_leaves_the_rest_owed_and_unsent() {
        let mut stack = flow_stack_with(OpenWindow { pacing_rate: None }, true);
        let sockets = establish_flows(&mut stack, 2, false);
        let data: Vec<Vec<u8>> = (0..2u8)
            .map(|flow| bulk_payload().into_iter().map(|byte| byte ^ flow).collect())
            .collect();
        for (socket, data) in sockets.iter().zip(&data) {
            assert_eq!(
                stack.tcp_send_bytes(*socket, &mut Bytes::copy_from_slice(data)),
                Ok(data.len())
            );
        }

        // The first flow's burst fills the queue with data still owed,
        // and the second flow's turn finds it full.
        stack.drive_tcp(at(2)).expect("a full queue ends the turns");
        let mut frames = drain_flow_frames(&mut stack);
        assert_eq!(frames.len(), MAX_OUTBOUND_FRAMES);
        assert!(frames.iter().all(|frame| frame.flow == 0));
        let in_flight: usize = frames.iter().map(|frame| frame.payload.len()).sum();
        assert_eq!(
            stack
                .tcp_socket(sockets[0])
                .expect("socket")
                .bytes_in_flight() as usize,
            in_flight,
            "exactly what was queued is in flight"
        );
        assert_eq!(
            stack
                .tcp_socket(sockets[1])
                .expect("socket")
                .bytes_in_flight(),
            0,
            "the refused turn sent nothing"
        );

        // The pump drains, the peer acknowledges, and the stream goes on.
        // Within the retransmission timeout, so any repeated sequence
        // would be a segment marked sent twice.
        let mut now = 3;
        let mut delivered: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
        let mut next = [FLOW_LOCAL_NEXT; 2];
        for round in 0..16 {
            for flow in 0..2u16 {
                if frames.iter().any(|frame| frame.flow == flow) {
                    acknowledge_flow(&mut stack, flow, &frames, now);
                }
            }
            for frame in frames.drain(..) {
                let flow = usize::from(frame.flow);
                assert_eq!(frame.sequence, next[flow], "round {round}: {frame:?}");
                next[flow] = next[flow].wrapping_add(frame.payload.len() as u32);
                delivered[flow].extend_from_slice(&frame.payload);
            }
            now += 1;
            stack.drive_tcp(at(now)).expect("drive");
            frames = drain_flow_frames(&mut stack);
            if frames.is_empty() {
                break;
            }
        }
        assert_eq!(delivered[0], data[0]);
        assert_eq!(delivered[1], data[1]);
    }

    #[test]
    fn a_turn_resends_every_loss_the_window_allows_before_new_data() {
        const MSS: usize = crate::ETHERNET_FRAME_BYTES
            - EthernetFrame::HEADER_LEN
            - Ipv4Packet::MIN_HEADER_LEN
            - TcpPacket::MIN_HEADER_LEN;
        for slots in [1, MAX_OUTBOUND_FRAMES] {
            let mut stack = Stack::new_with_congestion(
                StackConfig::new(LOCAL_MAC, crate::ETHERNET_FRAME_BYTES, TEST_SECRET),
                NewReno::new(MSS as u32),
            );
            stack
                .add_ipv4_address(Ipv4Cidr::new(FLOW_LOCAL, 24))
                .unwrap();
            stack.learn_neighbor(flow_peer_neighbor());
            let socket = establish_flows(&mut stack, 1, false)[0];
            let payload = vec![0x5a; 4 * MSS];
            assert_eq!(
                stack.tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload)),
                Ok(payload.len())
            );
            let original = settle(&mut stack, 2);
            assert_eq!(original.len(), 4);

            // Drop all four. The timeout's loss window admits one resend.
            let expired = 2 + 2 * crate::tcp::TCP_INITIAL_RTO_NANOS;
            stack.drive_tcp(at(expired)).unwrap();
            let first = drain_flow_frames(&mut stack);
            assert_eq!(first.len(), 1);
            assert_eq!(first[0].sequence, original[0].sequence);
            flow_receive(
                &mut stack,
                0,
                TcpFlags::ACK,
                FLOW_PEER_SEQUENCE + 1,
                original[1].sequence,
                expired + 1,
            );
            // Slow start has room for two lost segments. New data waits
            // behind the losses, even if the outbound queue fills midway.
            assert_eq!(
                stack.tcp_send_bytes(socket, &mut Bytes::from_static(b"new data")),
                Ok(8)
            );
            for _ in slots..MAX_OUTBOUND_FRAMES {
                stack
                    .queue_arp_reply(FLOW_LOCAL, FLOW_PEER, PEER_MAC)
                    .unwrap();
            }
            stack.drive_tcp(at(expired + 1)).unwrap();
            let mut repaired = drain_flow_frames(&mut stack);
            assert_eq!(repaired.len(), slots.min(2));
            if slots == 1 {
                stack.drive_tcp(at(expired + 1)).unwrap();
                repaired.extend(drain_flow_frames(&mut stack));
            }
            assert_eq!(repaired.len(), 2);
            for (actual, expected) in repaired.iter().zip(&original[1..3]) {
                assert_eq!(actual.sequence, expected.sequence);
                assert_eq!(actual.payload, expected.payload);
            }
            flow_receive(
                &mut stack,
                0,
                TcpFlags::ACK,
                FLOW_PEER_SEQUENCE + 1,
                original[3].sequence,
                expired + 2,
            );
            stack.drive_tcp(at(expired + 2)).unwrap();
            let last = drain_flow_frames(&mut stack);
            assert_eq!(last.len(), 2, "the last loss and new data share a turn");
            assert_eq!(last[0].sequence, original[3].sequence);
            assert_eq!(last[0].payload, original[3].payload);
            assert_eq!(last[1].sequence, FLOW_LOCAL_NEXT + payload.len() as u32);
            assert_eq!(last[1].payload, b"new data");
        }
    }

    #[test]
    fn retransmissions_past_the_outbound_queue_wait_for_the_next_drive() {
        let mut stack = flow_stack(true);
        let sockets = establish_flows(&mut stack, CROWD, false);
        for (flow, socket) in sockets.iter().enumerate() {
            let payload = flow_payload(flow as u16);
            assert_eq!(
                stack.tcp_send_bytes(*socket, &mut Bytes::copy_from_slice(&payload)),
                Ok(payload.len())
            );
        }
        assert_eq!(settle(&mut stack, 2).len(), usize::from(CROWD));

        // Nothing is acknowledged, so every flow's timer runs out at once.
        let expired = 2 + 2 * crate::tcp::TCP_INITIAL_RTO_NANOS;
        stack
            .drive_tcp(at(expired))
            .expect("a full outbound queue ends the turns, not the drive");
        let mut frames = drain_flow_frames(&mut stack);
        assert_eq!(frames.len(), MAX_OUTBOUND_FRAMES);
        frames.extend(settle(&mut stack, expired));

        // Each segment went out again exactly once: marked only once
        // queued, so none was skipped and none repeated.
        let mut flows: Vec<u16> = frames.iter().map(|frame| frame.flow).collect();
        flows.sort_unstable();
        assert_eq!(flows, (0..CROWD).collect::<Vec<u16>>());
        for frame in &frames {
            assert_eq!(frame.payload, flow_payload(frame.flow), "{frame:?}");
            assert_eq!(frame.sequence, FLOW_LOCAL_NEXT);
        }
        assert_eq!(stack.tcp_counters().retransmits_sent, u64::from(CROWD));
    }

    #[test]
    fn data_for_an_unresolved_next_hop_stays_on_its_socket() {
        let mut stack = flow_stack(true);
        let socket = establish_flows(&mut stack, 1, false)[0];
        // The peer's entry leaves the cache with the connection open.
        stack.replace_neighbors(core::iter::empty());
        let payload = flow_payload(0);
        assert_eq!(
            stack.tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload)),
            Ok(payload.len())
        );
        stack
            .drive_tcp(at(2))
            .expect("an unresolved next hop leaves the data pending");
        assert!(drain_flow_frames(&mut stack).is_empty());

        // The next drive after the answer, far inside the RTO, sends the
        // bytes from where the stream stood.
        stack.learn_neighbor(flow_peer_neighbor());
        let frames = settle(&mut stack, 2);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, payload);
        assert_eq!(frames[0].sequence, FLOW_LOCAL_NEXT);
    }

    #[test]
    fn a_socket_waiting_on_an_unresolved_next_hop_asks_at_the_resolution_pace() {
        let mut stack = flow_stack(true);
        let socket = establish_flows(&mut stack, 1, false)[0];
        stack.replace_neighbors(core::iter::empty());
        let payload = flow_payload(0);
        assert_eq!(
            stack.tcp_send_bytes(socket, &mut Bytes::copy_from_slice(&payload)),
            Ok(payload.len())
        );

        // A driver that runs the stack every 100 ms for four seconds, far
        // inside the retransmission timeout.
        let mut requests = Vec::new();
        for step in 0..=40u64 {
            let now = 2 + step * ONE_SECOND / 10;
            stack
                .drive_tcp(at(now))
                .expect("an unresolved next hop leaves the data pending");
            while let Some(frame) = stack.take_outbound() {
                let ethernet =
                    EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
                assert_eq!(
                    ethernet.protocol,
                    EthernetProtocol::Arp,
                    "the data waits for its next hop"
                );
                let arp = ArpPacket::parse(ethernet.payload).expect("ARP packet should parse");
                assert_eq!(arp.operation, ArpOperation::Request);
                assert_eq!(arp.target_protocol, FLOW_PEER);
                requests.push(now);
            }
        }

        assert_eq!(
            requests[..3],
            [2, 2 + ONE_SECOND, 2 + 2 * ONE_SECOND],
            "{requests:?}: a request a second, and no more than the limit of them"
        );
        assert_eq!(requests.len(), 4, "{requests:?}");
        assert!(
            requests[3] > 2 + 3 * ONE_SECOND && requests[3] < 2 + 4 * ONE_SECOND,
            "{requests:?}: the failed resolution begins afresh once it is noticed"
        );

        stack.learn_neighbor(flow_peer_neighbor());
        let frames = settle(&mut stack, 2 + 4 * ONE_SECOND);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, payload);
        assert_eq!(frames[0].sequence, FLOW_LOCAL_NEXT);
    }

    #[test]
    fn a_resolution_request_reports_when_the_next_may_go_out() {
        let instant = StackInstant::from_nanos;
        let address = |last: u8| IpAddress::Ipv4(Ipv4Address::new([10, 0, 0, last]));
        let sent = |now: u64| ResolutionRequest {
            send: true,
            next_request_at: instant(now + ONE_SECOND),
        };
        let refused = |next: u64| ResolutionRequest {
            send: false,
            next_request_at: instant(next),
        };
        let mut pending = PendingResolutions::new();

        assert_eq!(pending.request(address(0), instant(5)), sent(5));
        assert_eq!(
            pending.request(address(0), instant(6)),
            refused(5 + ONE_SECOND),
            "inside the interval: when the last request's interval ends"
        );
        assert_eq!(
            pending.request(address(0), instant(5 + ONE_SECOND)),
            sent(5 + ONE_SECOND)
        );
        assert_eq!(
            pending.request(address(0), instant(5 + 2 * ONE_SECOND)),
            sent(5 + 2 * ONE_SECOND)
        );
        assert_eq!(
            pending.request(address(0), instant(5 + 3 * ONE_SECOND)),
            refused(5 + 3 * ONE_SECOND),
            "the call that notices the failure: now, the next send begins afresh"
        );
        assert!(!pending.contains(address(0)));
        assert_eq!(
            pending.request(address(0), instant(5 + 3 * ONE_SECOND)),
            sent(5 + 3 * ONE_SECOND)
        );

        // A table full of records a second old takes a new address, and
        // one full of younger records refuses it until the oldest is a
        // full interval old.
        let mut pending = PendingResolutions::new();
        for last in 0..MAX_PENDING_RESOLUTIONS as u8 {
            assert_eq!(pending.request(address(last), instant(10)), sent(10));
        }
        let newcomer = address(MAX_PENDING_RESOLUTIONS as u8);
        assert_eq!(
            pending.request(newcomer, instant(11)),
            refused(10 + ONE_SECOND),
            "full of younger records: when the oldest can be displaced"
        );
        assert!(!pending.contains(newcomer));
        assert_eq!(
            pending.request(newcomer, instant(10 + ONE_SECOND)),
            sent(10 + ONE_SECOND)
        );
        assert!(pending.contains(newcomer));
        assert_eq!(pending.entries.len(), MAX_PENDING_RESOLUTIONS);
    }

    #[test]
    fn an_orphan_reset_waits_for_room_in_the_outbound_queue() {
        let mut stack = flow_stack(true);
        let orphan = establish_flows(&mut stack, 1, false)[0];
        // The owner closes; the peer acknowledges the FIN, which leaves
        // the orphan in FIN-WAIT-2, and then keeps sending into it.
        stack
            .close_tcp_socket(orphan, at(2))
            .expect("close should start the FIN sequence");
        assert!(
            settle(&mut stack, 2)
                .iter()
                .any(|frame| frame.flags.contains(TcpFlags::FIN))
        );
        flow_receive_payload(
            &mut stack,
            0,
            TcpFlags::ACK.union(TcpFlags::PSH),
            FLOW_PEER_SEQUENCE + 1,
            FLOW_LOCAL_NEXT + 1,
            b"nobody reads this",
            2,
        );

        for _ in 0..MAX_OUTBOUND_FRAMES {
            stack
                .queue_arp_reply(FLOW_LOCAL, FLOW_PEER, PEER_MAC)
                .expect("filler frame should be queued");
        }
        stack
            .drive_tcp(at(2))
            .expect("a full outbound queue ends the turns, not the drive");
        assert!(
            stack.tcp_connect_state(orphan).is_ok(),
            "the orphan keeps its slot until its reset has room"
        );

        assert!(drain_flow_frames(&mut stack).is_empty());
        let frames = settle(&mut stack, 2);
        assert!(
            frames
                .iter()
                .any(|frame| frame.flags.contains(TcpFlags::RST)),
            "{frames:?}"
        );
        assert_eq!(
            stack.tcp_connect_state(orphan),
            Err(StackError::UnknownSocket)
        );
    }

    #[test]
    fn a_reused_socket_slot_does_not_inherit_its_predecessors_events() {
        let mut stack = flow_stack(true);
        let first = establish_flows(&mut stack, 1, false)[0];
        while stack.take_event().is_some() {}
        // The peer resets the connection, which owes the owner a close
        // event; the owner drops the socket without draining it.
        flow_receive(&mut stack, 0, TcpFlags::RST, FLOW_PEER_SEQUENCE + 1, 0, 2);
        stack
            .remove_tcp_socket(first, at(2))
            .expect("the closed socket should be removed");

        let second = flow_connect(&mut stack, 1);
        assert_eq!(second, first, "the slot is handed straight back out");
        assert_eq!(stack.take_event(), None);
    }

    #[test]
    fn a_reused_socket_slot_reports_its_own_events() {
        let mut stack = flow_stack(true);
        let sockets = establish_flows(&mut stack, 2, false);
        while stack.take_event().is_some() {}
        // Both connections are reset; the first slot is reused before
        // the owner drains, and the new socket is then reset in turn.
        for flow in 0..2 {
            flow_receive(
                &mut stack,
                flow,
                TcpFlags::RST,
                FLOW_PEER_SEQUENCE + 1,
                0,
                2,
            );
        }
        stack
            .remove_tcp_socket(sockets[0], at(2))
            .expect("the closed socket should be removed");
        let reused = flow_connect(&mut stack, 2);
        assert_eq!(reused, sockets[0]);
        stack.drive_tcp(at(2)).expect("the SYN should be queued");
        flow_receive(
            &mut stack,
            2,
            TcpFlags::RST.union(TcpFlags::ACK),
            0,
            FLOW_LOCAL_NEXT,
            2,
        );

        let mut events = Vec::new();
        while let Some(event) = stack.take_event() {
            events.push(event);
        }
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(events.contains(&StackEvent::TcpClosed { socket: sockets[1] }));
        assert!(events.contains(&StackEvent::TcpClosed { socket: reused }));
    }

    #[test]
    fn udp_receive_preserves_destination_local_address_and_ifindex() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let lo4_addr = Ipv4Address::new([127, 0, 0, 1]);
        let local_v6 =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer_v6 =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack.add_ipv4_address(Ipv4Cidr::new(local, 24)).unwrap();
        stack.add_ipv6_address(Ipv6Cidr::new(local_v6, 64)).unwrap();
        let sock4 = stack.open_udp(UdpSocketBinding::wildcard(4040)).unwrap();
        let sock6 = stack.open_udp(UdpSocketBinding::wildcard(4041)).unwrap();

        let (unicast, unicast_len) = ipv4_udp_frame(peer, 5000, local, 4040, b"uni");
        stack
            .receive_frame(&unicast[..unicast_len], StackInstant::from_nanos(1))
            .unwrap();
        let rx = stack.take_udp(sock4).unwrap().unwrap();
        assert_eq!(rx.destination, IpAddress::Ipv4(local));
        assert_eq!(rx.local_address, IpAddress::Ipv4(local));
        assert_eq!(rx.ifindex, IFINDEX_ETH0);

        let (bcast, bcast_len) = ipv4_udp_frame(peer, 5000, Ipv4Address::BROADCAST, 4040, b"bcast");
        stack
            .receive_frame(&bcast[..bcast_len], StackInstant::from_nanos(2))
            .unwrap();
        let rx = stack.take_udp(sock4).unwrap().unwrap();
        assert_eq!(rx.destination, IpAddress::Ipv4(Ipv4Address::BROADCAST));
        assert_eq!(rx.local_address, IpAddress::Ipv4(local));
        assert_eq!(rx.ifindex, IFINDEX_ETH0);

        let (lo4, lo4_len) = ipv4_udp_frame(lo4_addr, 5000, lo4_addr, 4040, b"lo4");
        stack
            .receive_frame(&lo4[..lo4_len], StackInstant::from_nanos(3))
            .unwrap();
        let rx = stack.take_udp(sock4).unwrap().unwrap();
        assert_eq!(rx.destination, IpAddress::Ipv4(lo4_addr));
        assert_eq!(rx.local_address, IpAddress::Ipv4(lo4_addr));
        assert_eq!(rx.ifindex, IFINDEX_LO);

        let (v6, v6_len) = ipv6_udp_frame(peer_v6, 5000, local_v6, 4041, b"v6");
        stack
            .receive_frame(&v6[..v6_len], StackInstant::from_nanos(4))
            .unwrap();
        let rx = stack.take_udp(sock6).unwrap().unwrap();
        assert_eq!(rx.destination, IpAddress::Ipv6(local_v6));
        assert_eq!(rx.ifindex, IFINDEX_ETH0);

        let (lo6, lo6_len) = ipv6_udp_frame(
            Ipv6Address::LOOPBACK,
            5000,
            Ipv6Address::LOOPBACK,
            4041,
            b"lo6",
        );
        stack
            .receive_frame(&lo6[..lo6_len], StackInstant::from_nanos(5))
            .unwrap();
        let rx = stack.take_udp(sock6).unwrap().unwrap();
        assert_eq!(rx.destination, IpAddress::Ipv6(Ipv6Address::LOOPBACK));
        assert_eq!(rx.ifindex, IFINDEX_LO);
    }

    #[test]
    fn udp_recverr_queues_icmp_v4_and_v6_errors_and_bounds_queue_at_64() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let local_v6 =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer_v6 =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let router_v6 =
            Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack.add_ipv4_address(Ipv4Cidr::new(local, 24)).unwrap();
        stack.add_ipv6_address(Ipv6Cidr::new(local_v6, 64)).unwrap();
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(peer_v6),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });

        let sock4 = stack.open_udp(UdpSocketBinding::wildcard(41000)).unwrap();
        stack.set_udp_recverr(sock4, false, true).unwrap();
        stack
            .send_udp(
                sock4,
                IpAddress::Ipv4(peer),
                443,
                b"quic-probe",
                1,
                StackInstant::from_nanos(1),
            )
            .unwrap();
        let sent4 = stack.take_outbound().unwrap();
        let quoted4_ip = EthernetFrame::parse(sent4.as_slice()).unwrap().payload;

        // 1. ICMPv4 Fragmentation Needed -> MessageTooBig with info = 1280 + quoted payload.
        let (frag, frag_len) = ipv4_icmp_unreachable(
            router,
            local,
            Icmpv4DestinationUnreachableCode::FragmentationNeeded { next_hop_mtu: 1280 },
            quoted4_ip,
        );
        stack
            .receive_frame(&frag[..frag_len], StackInstant::from_nanos(2))
            .unwrap();
        assert!(stack.udp_error_pending(sock4).unwrap());

        // 2. ICMPv4 Time Exceeded -> TimeExceeded (type 11, code 0).
        let mut te_frame = [0u8; crate::ETHERNET_FRAME_BYTES];
        let te_icmp_len = Icmpv4Packet::HEADER_LEN + quoted4_ip.len();
        let mut off = EthernetFrame::encode_header(
            &mut te_frame,
            LOCAL_MAC,
            PEER_MAC,
            EthernetProtocol::Ipv4,
        )
        .unwrap();
        off += Ipv4Packet::encode_header(
            &mut te_frame[off..],
            router,
            local,
            crate::IpProtocol::Icmp,
            te_icmp_len,
            2,
            64,
        )
        .unwrap();
        off += Icmpv4Packet::encode_time_exceeded(&mut te_frame[off..], 0, quoted4_ip).unwrap();
        stack
            .receive_frame(&te_frame[..off], StackInstant::from_nanos(3))
            .unwrap();

        let err1 = stack.take_udp_extended_error(sock4).unwrap().unwrap();
        assert_eq!(err1.origin, UdpErrorOrigin::Icmp);
        assert_eq!(err1.kind, UdpExtendedErrorKind::MessageTooBig);
        assert_eq!(err1.icmp_type, 3);
        assert_eq!(err1.icmp_code, 4);
        assert_eq!(err1.info, 1280);
        assert_eq!(err1.offender, IpAddress::Ipv4(router));
        assert_eq!(err1.original_destination, IpAddress::Ipv4(peer));
        assert_eq!(err1.original_destination_port, 443);
        assert_eq!(err1.payload.as_slice(), b"quic-probe");

        let err2 = stack.take_udp_extended_error(sock4).unwrap().unwrap();
        assert_eq!(err2.kind, UdpExtendedErrorKind::TimeExceeded);
        assert_eq!(err2.icmp_type, 11);
        assert_eq!(err2.icmp_code, 0);
        assert!(!stack.udp_error_pending(sock4).unwrap());
        assert_eq!(stack.take_udp_extended_error(sock4).unwrap(), None);

        // 3. Overflow: 80 ICMP errors cap cleanly at MAX_UDP_ERROR_QUEUE (64).
        for seq in 0..80u8 {
            let (port_unreach, pu_len) = ipv4_icmp_unreachable(
                Ipv4Address::new([192, 0, 2, 100 + seq]),
                local,
                Icmpv4DestinationUnreachableCode::Port,
                quoted4_ip,
            );
            stack
                .receive_frame(
                    &port_unreach[..pu_len],
                    StackInstant::from_nanos(10 + u64::from(seq)),
                )
                .unwrap();
        }
        let mut drained = 0usize;
        let mut first_offender = None;
        while let Some(entry) = stack.take_udp_extended_error(sock4).unwrap() {
            first_offender.get_or_insert(entry.offender);
            drained += 1;
        }
        assert_eq!(drained, MAX_UDP_ERROR_QUEUE);
        assert_eq!(
            first_offender,
            Some(IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 100 + 16])))
        );
        assert!(!stack.udp_error_pending(sock4).unwrap());

        // 4. Disabling IP_RECVERR purges queued entries.
        let (port_unreach, pu_len) = ipv4_icmp_unreachable(
            peer,
            local,
            Icmpv4DestinationUnreachableCode::Port,
            quoted4_ip,
        );
        stack
            .receive_frame(&port_unreach[..pu_len], StackInstant::from_nanos(100))
            .unwrap();
        assert!(stack.udp_error_pending(sock4).unwrap());
        stack.set_udp_recverr(sock4, false, false).unwrap();
        assert!(!stack.udp_error_pending(sock4).unwrap());
        assert_eq!(stack.take_udp_extended_error(sock4).unwrap(), None);

        // 5. ICMPv6 Packet Too Big + Time Exceeded.
        let sock6 = stack.open_udp(UdpSocketBinding::wildcard(41001)).unwrap();
        stack.set_udp_recverr(sock6, true, true).unwrap();
        stack
            .send_udp(
                sock6,
                IpAddress::Ipv6(peer_v6),
                443,
                b"v6-probe",
                0,
                StackInstant::from_nanos(101),
            )
            .unwrap();
        let sent6 = stack.take_outbound().unwrap();
        let quoted6_ip = EthernetFrame::parse(sent6.as_slice()).unwrap().payload;

        let mut ptb6 = [0u8; crate::ETHERNET_FRAME_BYTES];
        let ptb6_len = Icmpv6Packet::PACKET_TOO_BIG_HEADER_LEN + quoted6_ip.len();
        let mut off6 =
            EthernetFrame::encode_header(&mut ptb6, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv6)
                .unwrap();
        off6 += Ipv6Packet::encode_header(
            &mut ptb6[off6..],
            router_v6,
            local_v6,
            crate::IpProtocol::Icmpv6,
            ptb6_len,
            64,
        )
        .unwrap();
        off6 += Icmpv6Packet::encode_packet_too_big(
            &mut ptb6[off6..],
            router_v6,
            local_v6,
            1280,
            quoted6_ip,
        )
        .unwrap();
        stack
            .receive_frame(&ptb6[..off6], StackInstant::from_nanos(102))
            .unwrap();

        let mut te6 = [0u8; crate::ETHERNET_FRAME_BYTES];
        let te6_len = Icmpv6Packet::TIME_EXCEEDED_HEADER_LEN + quoted6_ip.len();
        let mut off_te6 =
            EthernetFrame::encode_header(&mut te6, LOCAL_MAC, PEER_MAC, EthernetProtocol::Ipv6)
                .unwrap();
        off_te6 += Ipv6Packet::encode_header(
            &mut te6[off_te6..],
            router_v6,
            local_v6,
            crate::IpProtocol::Icmpv6,
            te6_len,
            64,
        )
        .unwrap();
        off_te6 += Icmpv6Packet::encode_time_exceeded(
            &mut te6[off_te6..],
            router_v6,
            local_v6,
            0,
            quoted6_ip,
        )
        .unwrap();
        stack
            .receive_frame(&te6[..off_te6], StackInstant::from_nanos(103))
            .unwrap();

        let err6_a = stack.take_udp_extended_error(sock6).unwrap().unwrap();
        assert_eq!(err6_a.origin, UdpErrorOrigin::Icmp6);
        assert_eq!(err6_a.kind, UdpExtendedErrorKind::MessageTooBig);
        assert_eq!(err6_a.icmp_type, 2);
        assert_eq!(err6_a.info, 1280);
        assert_eq!(err6_a.offender, IpAddress::Ipv6(router_v6));
        assert_eq!(err6_a.payload.as_slice(), b"v6-probe");

        let err6_b = stack.take_udp_extended_error(sock6).unwrap().unwrap();
        assert_eq!(err6_b.origin, UdpErrorOrigin::Icmp6);
        assert_eq!(err6_b.kind, UdpExtendedErrorKind::TimeExceeded);
        assert_eq!(err6_b.icmp_type, 3);
        assert!(!stack.udp_error_pending(sock6).unwrap());
    }

    #[test]
    fn udp_pmtu_discover_and_send_from_enforce_df_pmtu_and_source() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let unowned = Ipv4Address::new([192, 0, 2, 99]);
        let mut stack = Stack::new(StackConfig::new(
            LOCAL_MAC,
            crate::ETHERNET_FRAME_BYTES,
            TEST_SECRET,
        ));
        stack.add_ipv4_address(Ipv4Cidr::new(local, 24)).unwrap();
        stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(peer),
            mac: PEER_MAC,
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let sock = stack.open_udp(UdpSocketBinding::wildcard(42000)).unwrap();
        assert_eq!(
            stack.udp_path_mtu(sock, StackInstant::from_nanos(1)),
            Ok(None)
        );

        // Explicit unowned source is rejected with AddressNotAvailable.
        assert_eq!(
            stack.send_udp_from(
                sock,
                Some(IpAddress::Ipv4(unowned)),
                IpAddress::Ipv4(peer),
                443,
                b"hi",
                1,
                StackInstant::from_nanos(1),
            ),
            Err(StackError::AddressNotAvailable)
        );
        // Valid explicit source stamps IPv4 header with DF=1 by default.
        stack
            .send_udp_from(
                sock,
                Some(IpAddress::Ipv4(local)),
                IpAddress::Ipv4(peer),
                443,
                b"probe",
                2,
                StackInstant::from_nanos(2),
            )
            .unwrap();
        let frame = stack.take_outbound().unwrap();
        let eth = EthernetFrame::parse(frame.as_slice()).unwrap();
        let ip = Ipv4Packet::parse(eth.payload).unwrap();
        assert!(ip.dont_fragment);
        assert_eq!(ip.source, local);

        // Connect socket, check initial MTU (1500), lower PMTU to 1280 via ICMP FragNeeded.
        stack
            .rebind_udp(
                sock,
                UdpSocketBinding::connected(
                    UdpEndpoint {
                        address: IpAddress::Ipv4(local),
                        port: 42000,
                    },
                    UdpEndpoint {
                        address: IpAddress::Ipv4(peer),
                        port: 443,
                    },
                ),
            )
            .unwrap();
        assert_eq!(
            stack.udp_path_mtu(sock, StackInstant::from_nanos(3)),
            Ok(Some(1500))
        );
        let (frag, frag_len) = ipv4_icmp_unreachable(
            router,
            local,
            Icmpv4DestinationUnreachableCode::FragmentationNeeded { next_hop_mtu: 1280 },
            eth.payload,
        );
        stack
            .receive_frame(&frag[..frag_len], StackInstant::from_nanos(4))
            .unwrap();
        assert_eq!(
            stack.udp_path_mtu(sock, StackInstant::from_nanos(5)),
            Ok(Some(1280))
        );

        let large = [0x42u8; 1300];
        assert_eq!(
            stack.send_udp(
                sock,
                IpAddress::Ipv4(peer),
                443,
                &large,
                3,
                StackInstant::from_nanos(6)
            ),
            Err(StackError::PacketTooLarge)
        );

        // PROBE ignores cached PMTU and keeps DF=1.
        stack
            .set_udp_pmtu_discover(sock, PmtuDiscover::Probe)
            .unwrap();
        assert_eq!(
            stack.send_udp(
                sock,
                IpAddress::Ipv4(peer),
                443,
                &large,
                4,
                StackInstant::from_nanos(7)
            ),
            Ok(1300)
        );
        let probe_frame = stack.take_outbound().unwrap();
        let probe_ip = Ipv4Packet::parse(
            EthernetFrame::parse(probe_frame.as_slice())
                .unwrap()
                .payload,
        )
        .unwrap();
        assert!(probe_ip.dont_fragment);

        // DONT clears DF=0 and allows sending up to interface MTU.
        stack
            .set_udp_pmtu_discover(sock, PmtuDiscover::Dont)
            .unwrap();
        assert_eq!(
            stack.send_udp(
                sock,
                IpAddress::Ipv4(peer),
                443,
                &large,
                5,
                StackInstant::from_nanos(8)
            ),
            Ok(1300)
        );
        let dont_frame = stack.take_outbound().unwrap();
        let dont_ip =
            Ipv4Packet::parse(EthernetFrame::parse(dont_frame.as_slice()).unwrap().payload)
                .unwrap();
        assert!(!dont_ip.dont_fragment);
    }
}

#[cfg(test)]
mod socket_index_hash_tests {
    use alloc::vec::Vec;

    use super::*;

    const SECRET_A: StackSecret = StackSecret::from_bytes([0x11; StackSecret::BYTES]);
    const SECRET_B: StackSecret = StackSecret::from_bytes([0x22; StackSecret::BYTES]);
    const COLLIDING_TUPLES: usize = 32;
    /// More tuples than this sharing one home slot is a cluster, not chance:
    /// 32 keys over 1024 slots.
    const MAX_SHARED_HOME: usize = 3;

    fn index_under(secret: StackSecret) -> TcpEndpointIndex {
        TcpEndpointIndex::new(secret.derive(KeyDomain::SocketIndex))
    }

    fn endpoint(octets: [u8; 4], port: u16) -> TcpEndpoint {
        TcpEndpoint {
            address: IpAddress::Ipv4(Ipv4Address::new(octets)),
            port,
        }
    }

    /// The hash the index used before it was keyed: FNV-1a from the published
    /// offset basis over the address octets and big-endian ports, reduced
    /// modulo the table size. Kept here only to build tuples that collide
    /// under it.
    fn fnv_home(key: TcpEndpointKey) -> usize {
        fn mix(mut hash: u64, bytes: &[u8]) -> u64 {
            for byte in bytes {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            hash
        }
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for endpoint in [key.local, key.remote] {
            let IpAddress::Ipv4(address) = endpoint.address else {
                unreachable!("the test builds IPv4 tuples");
            };
            hash = mix(hash, &address.octets());
            hash = mix(hash, &endpoint.port.to_be_bytes());
        }
        hash as usize % TCP_ENDPOINT_INDEX_SLOTS
    }

    /// Four-tuples a remote sender could pick that all start probing at one
    /// slot under the old hash.
    fn tuples_colliding_under_fnv() -> Vec<TcpEndpointKey> {
        let local = endpoint([192, 0, 2, 10], 443);
        let remote_address = [198, 51, 100, 7];
        let key = |port| TcpEndpointKey::new(local, endpoint(remote_address, port));
        let target = fnv_home(key(1024));
        let tuples: Vec<_> = (1024..=u16::MAX)
            .map(key)
            .filter(|candidate| fnv_home(*candidate) == target)
            .take(COLLIDING_TUPLES)
            .collect();
        assert_eq!(tuples.len(), COLLIDING_TUPLES);
        tuples
    }

    fn largest_shared_home(homes: &[usize]) -> usize {
        homes
            .iter()
            .map(|home| homes.iter().filter(|other| *other == home).count())
            .max()
            .unwrap_or(0)
    }

    #[test]
    fn tuples_that_collide_under_the_old_hash_no_longer_share_a_probe_sequence() {
        let tuples = tuples_colliding_under_fnv();
        let old: Vec<usize> = tuples.iter().map(|key| fnv_home(*key)).collect();
        assert_eq!(
            largest_shared_home(&old),
            COLLIDING_TUPLES,
            "the tuples must form one cluster under the old hash"
        );

        let mut placements = Vec::new();
        for secret in [SECRET_A, SECRET_B] {
            let index = index_under(secret);
            let homes: Vec<usize> = tuples.iter().map(|key| index.home_slot(*key)).collect();
            assert!(
                largest_shared_home(&homes) <= MAX_SHARED_HOME,
                "{secret:?} still clusters the tuples: {homes:?}"
            );
            placements.push(homes);
        }
        // The two secrets do not agree on where one tuple lands, so the
        // layout cannot be computed without the secret.
        let agreeing = placements[0]
            .iter()
            .zip(&placements[1])
            .filter(|(first, second)| first == second)
            .count();
        assert!(
            agreeing <= MAX_SHARED_HOME,
            "two secrets placed {agreeing} tuples alike"
        );
    }

    #[test]
    fn the_colliding_tuples_insert_and_remove_under_a_keyed_index() {
        let tuples = tuples_colliding_under_fnv();
        let mut index = index_under(SECRET_A);
        for (position, key) in tuples.iter().enumerate() {
            index.insert(*key, position);
        }
        for (position, key) in tuples.iter().enumerate() {
            assert_eq!(index.lookup(*key), Some(position));
        }
        for key in &tuples {
            index.remove(*key);
        }
        for key in &tuples {
            assert_eq!(index.lookup(*key), None);
        }
    }

    #[test]
    fn two_stacks_with_different_secrets_place_one_tuple_differently() {
        let config =
            |secret| StackConfig::new([0x02, 0, 0, 0, 0, 1], crate::ETHERNET_FRAME_BYTES, secret);
        let stack_a = Stack::new(config(SECRET_A));
        let stack_a_again = Stack::new(config(SECRET_A));
        let stack_b = Stack::new(config(SECRET_B));
        let tuples = tuples_colliding_under_fnv();
        let home = |stack: &Stack, key| stack.tcp.endpoint_index.home_slot(key);
        let mut differing = 0;
        for key in &tuples {
            assert_eq!(
                home(&stack_a, *key),
                home(&stack_a_again, *key),
                "one secret must place a tuple the same way on every shard"
            );
            differing += usize::from(home(&stack_a, *key) != home(&stack_b, *key));
        }
        assert!(
            differing >= COLLIDING_TUPLES - MAX_SHARED_HOME,
            "only {differing} of {COLLIDING_TUPLES} tuples moved"
        );
    }
}
