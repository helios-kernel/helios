mod address;
use address::*;
mod error;
use error::*;
mod icmp;
use icmp::*;
mod packet;
use packet::*;
mod pump;
use pump::*;
mod routes;
use routes::*;
mod tcp;
use tcp::*;
mod udp;
use udp::*;
mod component;
mod shard;
use shard::*;
mod identifiers;
use identifiers::*;

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU32;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use core::task::Poll;
use core::time::Duration;

use bytes::Bytes;
use helios_hal::cpu::{Cpu, HardwarePerfCounterDelta, HardwarePerfCounters, current_processor};
use helios_hal::dma::DmaSpaceMark;
use helios_hal::io::IoError;
use helios_netstack::{
    ArpOperation, ArpPacket, DEFAULT_HOP_LIMIT, DHCP_CLIENT_PORT, DHCP_SERVER_PORT,
    DNS_MAX_CNAME_CHAIN, DNS_PORT, DestinationPortHashes, DhcpAction, DhcpClient, DhcpDestination,
    DhcpDnsServers, DhcpLease, DhcpPacket, DhcpTransmit, DnsHttpsOutcome, DnsQuery,
    DnsQuestionWriter, DnsRecordType, DnsResponse, DnsWireName, EthernetFrame, EthernetProtocol,
    FlowTuple, IcmpEchoKey, IcmpEchoReply, Icmpv4Packet, Icmpv6Packet, InterfaceEventMark,
    IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Cidr, Ipv4MulticastMembership, Ipv4Packet,
    Ipv6Address, Ipv6AddressEntry, Ipv6Packet, MAX_IPV4_MULTICAST_MEMBERSHIPS, MAX_OUTBOUND_FRAMES,
    NeighborCache, NeighborEntry, NetworkInterface as NetworkDevice, OutboundBatchStatus, Route,
    RouteTable, RxChecksumOffload, RxFrame, SegmentationOffload, Stack, StackConfig, StackError,
    StackEvent, StackInstant, StackSecret, TcpCloseKind, TcpConnectState, TcpConnectTerminalError,
    TcpEndpoint, TcpListenBacklog, TcpPacket, TcpReadIntoState, TcpReadState,
    TcpReceiveDiagnostics, TcpSendState, TcpStackCounters, UdpEgress, UdpEndpoint, UdpPacket,
    UdpPayload, UdpSocketBinding, UdpSocketError, flow_hash, next_transaction_id,
};
use spin::{Mutex as SpinMutex, RwLock as SpinRwLock};

use crate::{
    ComponentNetworkService, DnsError, DnsErrorKind, HttpsRecord, Ipv4Address as KernelIpv4Address,
    Ipv4Cidr as KernelIpv4Cidr, Ipv4Route as KernelIpv4Route, MacAddress, NetworkAdminBackend,
    NetworkBridgeRequest, NetworkControlError, NetworkErrorDetail, NetworkIpAddress, NetworkPortId,
    PacketFrame, PingError, PingErrorKind, PingReply, ProfileSink, ProgressMark, ProgressSignal,
    RegisteredTcpReadBuffer, RootEntropyHandle, TcpAccepted, TcpError, TcpErrorKind, TcpListener,
    TcpReadInto, TcpReadProgress, TcpWriteProgress, Timer, UdpBinding, UdpDatagram, UdpError,
    UdpErrorKind, UptimeClock,
};
use crate::{SocketReadiness, TcpConnectPoll};
use triomphe::Arc;

const EPHEMERAL_PORT_START: u16 = 49_152;
const EPHEMERAL_PORT_END: u16 = 65_535;

/// The shard that owns everything the flow hash cannot name.
///
/// ARP and ICMP carry no four-tuple, and the DHCP client's exchange is
/// broadcast at a moment when the interface has no address to hash
/// with, so all of them are demultiplexed here on every backend. It is
/// also where unqualified control-plane operations run, so a route the
/// ARP reply taught and the query that reads it meet on one shard.
///
/// A Neighbor Advertisement or an ARP reply is received here too, and
/// is then also offered to every other shard as the answer to a resolution that
/// shard is pending (`RxFrameOwner::ResolutionAnswer`).
const DEFAULT_SHARD_IDX: usize = 0;

const INTERNAL_DHCP_SOCKET_INDEX: usize = 0;
/// Datagram slab slots every shard keeps for its own use, so a
/// replicated bind never lands on top of one. Only the DHCP client
/// needs one: the resolver uses an ordinary connected socket.
const INTERNAL_UDP_RESERVED_SLOTS: usize = 1;
const LOCAL_NETWORK_PORT: NetworkPortId = NetworkPortId::new(0);
/// The longest a park waits on the interface's configuration duties
/// when the DHCP client has no earlier deadline.
///
/// The DHCP client names its own next deadline. IPv6 router
/// solicitation, which shares the duty, has no deadline the stack
/// exposes, so a park on the duty still wakes at this interval to
/// give a dropped solicitation its retransmission. One second is the
/// interval the duty was polled at when DHCP retransmitted on it, and
/// leaves a solicitation, which the stack paces at RFC 4861's
/// four-second `RTR_SOLICITATION_INTERVAL`, at most that late.
const CONFIGURATION_POLL_NANOS: u64 = 1_000_000_000;
const MAX_TCP_STREAM_HANDLES: usize = 256;
const MAX_TCP_LISTENER_HANDLES: usize = 64;
const MAX_UDP_SOCKET_HANDLES: usize = 256;
/// Polling cadence for a device that cannot interrupt.
///
/// Only the polling-only device model needs it: nothing on such a
/// device wakes a parked task, so a wait is cut into slices and the
/// caller re-drives the device on each one. Every interrupt-capable
/// path is event-driven instead — the device event for what this
/// processor drained, the owning shard's arrival signal for what
/// another processor drained on its behalf.
const NETWORK_PROGRESS_WAIT: Duration = Duration::from_micros(50);
/// How long an operation that owns a retransmission duty parks before
/// it re-drives that duty.
///
/// A query or a solicitation that was dropped on the wire produces no
/// event at all, so a purely event-driven wait would sit until the
/// caller's deadline and give up without ever asking twice. The
/// callers that own such a duty — the DNS resolver and the ping walk
/// while its next hop is still unresolved — bound their wait by this
/// instead. DHCP has deadlines of its own, which the client names, and
/// bounds its wait by those (`NetworkService::configuration_wait`).
const NETWORK_RETRANSMIT_WAIT: Duration = Duration::from_millis(250);
const NETWORK_RETRANSMIT_WAIT_NANOS: u64 = NETWORK_RETRANSMIT_WAIT.as_nanos() as u64;
// AArch64/HVF local TCP diagnostics showed that matching the borrowed RX
// batch to the virtio polling budget moves receive work in the right
// direction without changing protocol semantics: the two 64 MiB TCP
// throughput workloads, one over kernel sockets and one over guest
// sockets, went 92/102 ms -> 89/97 ms, and rx-drain ns/event went
// 915/962 -> 838/842. This is not the final network win; it just keeps the
// device-facing receive loop from reacquiring/reposting after every 8 frames.
const NETWORK_RX_BATCH_FRAMES: usize = 32;
const NETWORK_TX_BATCH_FRAMES: usize = MAX_OUTBOUND_FRAMES;
const NETWORK_MIN_POLL_BUDGET: usize = 8;
const NETWORK_MAX_POLL_BUDGET: usize = 128;
const NETWORK_BUSY_POLL_ROUNDS: usize = 8;
const NETWORK_POLLING_TCP_READ_ROUNDS: usize = NETWORK_BUSY_POLL_ROUNDS * 2;
// Helios-vs-Linux flamegraphs at ccc73e8 put the IO-bound hot path in
// `sock_recv` -> component-host TCP read -> `tcp-read-drive-network`, not in
// the syscall wrapper itself. The same run read 64 MiB through 11660 kernel TCP
// reads, only about 28.8 KiB/read despite a 1 MiB guest buffer. For polling NICs
// we therefore drain a bounded burst of already-ready RX frames before returning
// to the guest, amortizing component-host and TCP drive cost without waiting
// for an interrupt or timer.
const NETWORK_TCP_READ_BURST_ROUNDS: usize = NETWORK_BUSY_POLL_ROUNDS;

#[derive(Clone)]
pub struct NetworkService<CpuImpl, Device>
where
    CpuImpl: Cpu + Clone,
    Device: NetworkDevice,
{
    inner: Arc<NetworkServiceInner<CpuImpl, Device>>,
}

struct NetworkServiceInner<CpuImpl, Device>
where
    CpuImpl: Cpu + Clone,
    Device: NetworkDevice,
{
    cpu: CpuImpl,
    profiles: ProfileSink,
    /// The kernel's uptime clock, the origin every protocol deadline
    /// and every profile sample here is measured from.
    clock: UptimeClock,
    timer: Timer<CpuImpl>,
    device: Device,
    state: NetworkShardSet,
    /// Which processor drains each queue pair and which pairs are live
    /// (`routes`' module docs).
    pairs: PairRoutes,
    control: NetworkControlPlane,
    /// Adaptive poll budget shared across all shards. Lifted out of
    /// `NetworkShard` so its atomic-load reads on the network poll
    /// fast path do not have to acquire the per-shard SpinMutex.
    poll: NetworkPollState,
    /// `Stack::config().rx_budget` snapshot. The configured stack
    /// budget is set at Stack construction and never mutates, so we
    /// cache it outside the lock and avoid the
    /// `state.with(|s| s.stack.config().rx_budget)` round-trip on
    /// every receive iteration.
    stack_rx_budget: usize,
    /// Carrier the service last acted on. The device publishes link
    /// state out of its configuration-change interrupt, and every poll
    /// round compares it against this, so a link bounce reconfigures
    /// the interface exactly once without a task or a device poll of
    /// its own.
    link_up: AtomicBool,
    packet_taps: PacketTapRegistry,
    icmp_sockets: IcmpSocketRegistry,
}

/// Shared interface control-plane state replicated to every shard.
///
/// # SMP contract
///
/// Lock order is strictly `Shard -> ControlPlane`: no method on this
/// type ever locks a shard. Mutations run in place under `state.write()`
/// and increment `generation` (with `Release` ordering) only when a
/// replicated table actually changed. Shards compare their per-shard
/// `applied_generation` against `generation` (with `Acquire` ordering)
/// before locking either the shard or `state`, so an unchanged control
/// plane costs one atomic load per shard and zero table copies.
struct NetworkControlPlane {
    generation: AtomicU64,
    ipv4_configured: AtomicBool,
    ipv6_configured: AtomicBool,
    ipv6_resolver_ready: AtomicBool,
    active_multicast_memberships: AtomicUsize,
    state: SpinRwLock<ControlPlaneState>,
}

struct ControlPlaneState {
    ipv4_addresses: NetworkIpv4AddressTable,
    /// SLAAC-configured and link-local IPv6 addresses. Republished to
    /// every shard the same way the IPv4 table is, so a socket created
    /// on any processor sees the addresses autoconfiguration installed
    /// on the shard that received the Router Advertisement.
    ipv6_addresses: NetworkIpv6AddressTable,
    routes: RouteTable,
    neighbors: NeighborCache,
    dns_servers: DhcpDnsServers,
    /// Recursive resolvers learned from a Router Advertisement's RDNSS
    /// option, the IPv6 counterpart of the DHCPv4 resolver list.
    ipv6_dns_servers: NetworkIpv6DnsServers,
    /// Active IPv4 multicast memberships owned by bound UDP sockets,
    /// keyed by `(slot, group, interface)`.
    socket_multicast_v4: Vec<SocketMulticastMembership>,
    /// Reference-counted aggregate IPv4 multicast memberships across
    /// all sockets, replicated to every shard's `Stack`.
    ipv4_multicast_memberships: Vec<Ipv4MulticastMembership>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SocketMulticastMembership {
    slot: usize,
    group: Ipv4Address,
    interface: Ipv4Address,
    joins: u32,
}

#[derive(Clone, Debug)]
struct NetworkIpv4AddressTable {
    entries: Vec<Ipv4Cidr>,
}

#[derive(Clone, Debug)]
struct NetworkIpv6AddressTable {
    entries: Vec<Ipv6AddressEntry>,
}

#[derive(Clone, Debug, Default)]
struct NetworkIpv6DnsServers {
    entries: Vec<Ipv6Address>,
}

/// What one queue pair's shard has moved, and how often its processor
/// was interrupted for it.
///
/// One record per shard, which is one per processor: the spread across
/// them is what says whether steering is working. A device that steers
/// puts each flow's frames on the queue whose processor owns the socket,
/// so both the frame counts and the interrupt counts spread; a device
/// that cannot leaves every frame on the default shard and every
/// interrupt on one processor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkQueueStats {
    /// The shard, and therefore the processor and the queue pair.
    pub id: u32,
    /// Frames this shard's stack took off the device.
    pub rx_frames: u64,
    /// Frames it handed back to the device.
    pub tx_frames: u64,
    /// Interrupts the device raised for this pair's own message. Zero on
    /// a transport that cannot tell its queues apart.
    pub interrupts: u64,
    /// Frames the demux threw away because this shard's stack had no
    /// room for them. Already off the ring when they were refused, so
    /// they are lost and the peer has to retransmit.
    pub rx_refused_frames: u64,
    /// Receive drains of this pair the driver refused: a mergeable
    /// chain it cannot reconstruct, a header it cannot read, an offload
    /// combination the device may not report. One count per refused
    /// drain, not per frame. The frames the same drain had already
    /// taken are delivered anyway, so this climbing beside a climbing
    /// `rx_frames` is a device fault rate rather than a dead pair.
    pub rx_device_refusals: u64,
    /// Received frames the driver dropped because they exceeded its
    /// receive frame limit without violating a limit the device
    /// promised (for example, frames from a wider host link or carrying
    /// a VLAN tag when the device did not negotiate an MTU).
    pub rx_length_errors: u64,
    /// Acknowledgements this shard has put on the wire, duplicates
    /// included.
    pub tcp_acks_sent: u64,
    /// Those of them that advertised more receive room than the peer
    /// had last been told about. A receiver whose window shut and whose
    /// update count then stopped moving is a stalled transfer.
    pub tcp_window_updates_sent: u64,
    /// Segments this shard retransmitted, by timer or fast retransmit.
    pub tcp_retransmits_sent: u64,
    /// Connections this shard holds, orphans included.
    pub tcp_sockets: u32,
    /// How many of `tcp_sockets` are orphans: closed by their owner while
    /// the stack still runs out the connection.
    pub tcp_orphan_sockets: u32,
    /// What those orphans still owe their peers, in bytes: sent and
    /// unacknowledged plus queued and unsent.
    pub tcp_orphan_send_queued_bytes: u64,
    /// Orphans in `FIN-WAIT-1`: their FIN is sent, unacknowledged.
    pub tcp_orphan_fin_wait_1: u32,
    /// Orphans in `FIN-WAIT-2`: their FIN is acknowledged, the peer's has
    /// not arrived.
    pub tcp_orphan_fin_wait_2: u32,
    /// Orphans in `CLOSING`: both FINs crossed, theirs unacknowledged.
    pub tcp_orphan_closing: u32,
    /// Orphans in `LAST-ACK`: the peer closed first and their FIN is
    /// unacknowledged.
    pub tcp_orphan_last_ack: u32,
    /// Orphans in `TIME-WAIT`: waiting out the 2MSL timer.
    pub tcp_orphan_time_wait: u32,
    /// Orphans in any other state (`CLOSED` awaiting the sweep,
    /// `ESTABLISHED`, `CLOSE-WAIT`, `SYN-SENT`, `SYN-RECEIVED`).
    pub tcp_orphan_other_state: u32,
    /// Orphans whose retransmission timer is armed: a sent segment awaits
    /// acknowledgement.
    pub tcp_orphan_retransmit_armed: u32,
    /// How many of them are refusing segments for want of receive room.
    /// Nonzero with `tcp_sockets` at zero is a leaked window: the shard
    /// will refuse frames with no socket left that could relieve it.
    pub tcp_receive_backpressured_sockets: u32,
    /// The receive window those connections advertise between them, in
    /// bytes. Zero with connections open is a shut receiver.
    pub tcp_receive_window_bytes: u64,
    /// In-order payload bytes currently queued across live connections,
    /// waiting to be read.
    pub receive_queued_bytes: u64,
    /// Out-of-order payload bytes currently buffered across live
    /// connections, waiting on a hole to close.
    pub out_of_order_queued_bytes: u64,
    /// Segments this shard received whose payload sat wholly at or
    /// below receive_next.
    pub peer_retransmits_received: u64,
    /// Duplicate acknowledgements this shard requested because an
    /// out-of-order segment arrived.
    pub duplicate_acks_requested: u64,
    /// Times frame reception stalled because this queue pair's receive
    /// reassembly pool had no free buffers.
    pub rx_pool_stalls: u64,
    /// Free reassembly buffers currently available in this queue pair's
    /// receive pool. Zero if no pool is configured.
    pub rx_pool_free: u32,
}

/// Per-shard network counters, one entry per processor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkStats {
    pub queues: Vec<NetworkQueueStats>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TcpStreamId(NonZeroU32);

impl From<TcpStreamId> for u64 {
    fn from(id: TcpStreamId) -> Self {
        u64::from(id.0.get())
    }
}

impl From<TcpStreamId> for ShardHandle {
    fn from(id: TcpStreamId) -> Self {
        ShardHandle::from_raw(id.0)
    }
}

impl crate::NetworkHandle for TcpStreamId {
    fn into_raw(self) -> u64 {
        u64::from(self.0.get())
    }

    fn from_raw(raw: u64) -> Self {
        Self(non_zero_u32_handle("tcp stream", raw))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TcpListenerId(NonZeroU32);

impl From<TcpListenerId> for u64 {
    fn from(id: TcpListenerId) -> Self {
        u64::from(id.0.get())
    }
}

impl crate::NetworkHandle for TcpListenerId {
    fn into_raw(self) -> u64 {
        u64::from(self.0.get())
    }

    fn from_raw(raw: u64) -> Self {
        Self(non_zero_u32_handle("tcp listener", raw))
    }
}

impl From<TcpListenerId> for ReplicaHandle {
    fn from(id: TcpListenerId) -> Self {
        ReplicaHandle::from_raw(id.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UdpSocketId(NonZeroU32);

impl From<UdpSocketId> for u64 {
    fn from(id: UdpSocketId) -> Self {
        u64::from(id.0.get())
    }
}

impl crate::NetworkHandle for UdpSocketId {
    fn into_raw(self) -> u64 {
        u64::from(self.0.get())
    }

    fn from_raw(raw: u64) -> Self {
        Self(non_zero_u32_handle("udp socket", raw))
    }
}

/// The slab index behind a numeric handle name.
///
/// Every id these types carry was minted by this service and travels
/// only inside the kernel, so a value that is not one is a kernel bug
/// and stops here rather than becoming a handle to some other socket.
fn non_zero_u32_handle(kind: &str, raw: u64) -> NonZeroU32 {
    let raw =
        u32::try_from(raw).unwrap_or_else(|_| panic!("{kind} handle {raw} does not fit in u32"));
    NonZeroU32::new(raw).unwrap_or_else(|| panic!("{kind} handle must be non-zero"))
}

impl From<UdpSocketId> for ReplicaHandle {
    fn from(id: UdpSocketId) -> Self {
        ReplicaHandle::from_raw(id.0)
    }
}

/// Capacity of `helios_netstack::Stack`'s fixed IPv4 address table.
const MAX_IPV4_ADDRESSES: usize = 8;

impl NetworkControlPlane {
    fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            ipv4_configured: AtomicBool::new(false),
            ipv6_configured: AtomicBool::new(false),
            ipv6_resolver_ready: AtomicBool::new(false),
            active_multicast_memberships: AtomicUsize::new(0),
            state: SpinRwLock::new(ControlPlaneState {
                ipv4_addresses: NetworkIpv4AddressTable::new(),
                ipv6_addresses: NetworkIpv6AddressTable::new(),
                routes: RouteTable::new(),
                neighbors: NeighborCache::new(),
                dns_servers: DhcpDnsServers::new(),
                ipv6_dns_servers: NetworkIpv6DnsServers::default(),
                socket_multicast_v4: Vec::new(),
                ipv4_multicast_memberships: Vec::new(),
            }),
        }
    }

    #[inline]
    fn generation(&self) -> u64 {
        self.generation.load(AtomicOrdering::Acquire)
    }

    #[inline]
    fn bump_generation(&self) {
        self.generation.fetch_add(1, AtomicOrdering::Release);
    }

    #[inline]
    fn is_ipv4_configured(&self) -> bool {
        self.ipv4_configured.load(AtomicOrdering::Acquire)
    }

    #[inline]
    fn has_ipv6_address(&self) -> bool {
        self.ipv6_configured.load(AtomicOrdering::Acquire)
    }

    #[inline]
    fn has_ipv6_resolver(&self) -> bool {
        self.ipv6_resolver_ready.load(AtomicOrdering::Acquire)
    }

    fn refresh_readiness_flags(&self, state: &ControlPlaneState) {
        let has_ipv4 = !state.ipv4_addresses.entries.is_empty();
        let has_ipv6 = !state.ipv6_addresses.entries.is_empty();
        let has_ipv6_dns = !state.ipv6_dns_servers.entries.is_empty();
        self.ipv4_configured
            .store(has_ipv4, AtomicOrdering::Release);
        self.ipv6_configured
            .store(has_ipv6, AtomicOrdering::Release);
        self.ipv6_resolver_ready
            .store(has_ipv6 && has_ipv6_dns, AtomicOrdering::Release);
    }

    fn synchronize_shard_cell(&self, cell: &ShardCell) -> bool {
        let generation = self.generation();
        if cell.applied_generation.load(AtomicOrdering::Acquire) == generation {
            return false;
        }
        let mut shard = cell.inner.lock();
        self.synchronize_locked_shard(&mut shard, &cell.applied_generation)
    }

    fn synchronize_locked_shard(&self, shard: &mut NetworkShard, applied: &AtomicU64) -> bool {
        let generation = self.generation();
        if applied.load(AtomicOrdering::Relaxed) == generation {
            return false;
        }
        let state = self.state.read();
        let generation = self.generation();
        if applied.load(AtomicOrdering::Relaxed) == generation {
            return false;
        }
        shard
            .stack
            .replace_ipv4_addresses(state.ipv4_addresses.entries.iter().copied());
        shard
            .stack
            .replace_ipv6_address_entries(state.ipv6_addresses.entries.iter().copied());
        shard
            .stack
            .replace_ipv6_dns_servers(state.ipv6_dns_servers.entries.iter().copied());
        shard.stack.replace_routes(state.routes.clone());
        shard.stack.replace_neighbors(state.neighbors.iter());
        shard
            .stack
            .replace_ipv4_multicast_memberships(state.ipv4_multicast_memberships.iter().copied());
        shard.dns_servers = state.dns_servers.clone();
        drop(state);
        applied.store(generation, AtomicOrdering::Release);
        #[cfg(test)]
        {
            shard.control_plane_syncs += 1;
        }
        true
    }

    /// Drops everything the interface learned from the link.
    ///
    /// The shards pick this up through `synchronize_shard_cell` on their
    /// next poll, so the reset does not have to reach into them.
    fn reset_link_configuration(&self) {
        let mut state = self.state.write();
        state.ipv4_addresses.clear();
        state.ipv6_addresses.entries.clear();
        state.ipv6_dns_servers.entries.clear();
        state.routes = RouteTable::new();
        state.neighbors.clear();
        state.dns_servers.clear();
        state.socket_multicast_v4.clear();
        state.ipv4_multicast_memberships.clear();
        self.active_multicast_memberships
            .store(0, AtomicOrdering::Release);
        self.refresh_readiness_flags(&state);
        self.bump_generation();
    }

    fn shard_matches(state: &ControlPlaneState, shard: &NetworkShard) -> bool {
        state
            .ipv4_addresses
            .entries
            .iter()
            .copied()
            .eq(shard.stack.ipv4_addresses())
            && state
                .ipv6_addresses
                .entries
                .iter()
                .copied()
                .eq(shard.stack.ipv6_address_entries())
            && state
                .ipv6_dns_servers
                .entries
                .iter()
                .copied()
                .eq(shard.stack.ipv6_dns_servers())
            && state.routes == *shard.stack.routes()
            && state.dns_servers == shard.dns_servers
            && shard.stack.neighbors().all(|entry| {
                state.neighbors.get(entry.ip).is_some_and(|existing| {
                    existing.updated_at > entry.updated_at
                        || (existing.mac == entry.mac && existing.state == entry.state)
                })
            })
    }

    /// Publishes interface configuration learned by `shard` into the
    /// shared control plane, merging its neighbor entries per IP rather
    /// than replacing the cache so entries learned on other shards are
    /// never erased. Only bumps `generation` when something actually
    /// changed.
    fn publish_from_shard(&self, shard: &NetworkShard) {
        {
            let state = self.state.read();
            if Self::shard_matches(&state, shard) {
                return;
            }
        }
        let mut state = self.state.write();
        let mut changed = false;

        if !state
            .ipv4_addresses
            .entries
            .iter()
            .copied()
            .eq(shard.stack.ipv4_addresses())
        {
            state.ipv4_addresses.entries.clear();
            state
                .ipv4_addresses
                .entries
                .extend(shard.stack.ipv4_addresses());
            Self::prune_multicast_memberships(&mut state, &self.active_multicast_memberships);
            changed = true;
        }
        if !state
            .ipv6_addresses
            .entries
            .iter()
            .copied()
            .eq(shard.stack.ipv6_address_entries())
        {
            state.ipv6_addresses.entries.clear();
            state
                .ipv6_addresses
                .entries
                .extend(shard.stack.ipv6_address_entries());
            changed = true;
        }
        if !state
            .ipv6_dns_servers
            .entries
            .iter()
            .copied()
            .eq(shard.stack.ipv6_dns_servers())
        {
            state.ipv6_dns_servers.entries.clear();
            state
                .ipv6_dns_servers
                .entries
                .extend(shard.stack.ipv6_dns_servers());
            changed = true;
        }
        if state.routes != *shard.stack.routes() {
            state.routes = shard.stack.routes().clone();
            changed = true;
        }
        if state.dns_servers != shard.dns_servers {
            state.dns_servers = shard.dns_servers.clone();
            changed = true;
        }
        for entry in shard.stack.neighbors() {
            let existing = state.neighbors.get(entry.ip);
            if existing.is_some_and(|current| current.updated_at > entry.updated_at) {
                continue;
            }
            let entry_changed = existing
                .is_none_or(|current| current.mac != entry.mac || current.state != entry.state);
            let ControlPlaneState {
                routes, neighbors, ..
            } = &mut *state;
            neighbors.learn(entry, |address| routes.is_gateway(address));
            if entry_changed {
                changed = true;
            }
        }
        if changed {
            self.refresh_readiness_flags(&state);
            self.bump_generation();
        }
    }

    fn update_routes(
        &self,
        update: impl FnOnce(&mut RouteTable) -> Result<(), NetworkControlError>,
    ) -> Result<(), NetworkControlError> {
        let mut state = self.state.write();
        let before = state.routes.clone();
        update(&mut state.routes)?;
        if state.routes != before {
            self.bump_generation();
        }
        Ok(())
    }

    fn add_ipv4_address(&self, cidr: Ipv4Cidr) -> Result<(), NetworkControlError> {
        let mut state = self.state.write();
        let already_present = state.ipv4_addresses.entries.contains(&cidr);
        if !already_present && state.ipv4_addresses.entries.len() >= MAX_IPV4_ADDRESSES {
            return Err(NetworkControlError::InvalidAddress);
        }
        let connected_route = Route {
            destination: IpCidr::Ipv4(cidr),
            gateway: None,
            expires_at: None,
        };
        let routes_before = state.routes.clone();
        state
            .routes
            .add(connected_route)
            .map_err(|_| NetworkControlError::InvalidRoute)?;
        let mut changed = state.routes != routes_before;
        if !already_present {
            state.ipv4_addresses.add(cidr);
            changed = true;
        }
        if changed {
            self.refresh_readiness_flags(&state);
            self.bump_generation();
        }
        Ok(())
    }

    fn remove_ipv4_address(&self, cidr: Ipv4Cidr) {
        let mut state = self.state.write();
        let count_before = state.ipv4_addresses.entries.len();
        state.ipv4_addresses.remove(cidr);
        let routes_before = state.routes.clone();
        state.routes.remove(Route {
            destination: IpCidr::Ipv4(cidr),
            gateway: None,
            expires_at: None,
        });
        let changed =
            state.ipv4_addresses.entries.len() != count_before || state.routes != routes_before;
        if changed {
            Self::prune_multicast_memberships(&mut state, &self.active_multicast_memberships);
            self.refresh_readiness_flags(&state);
            self.bump_generation();
        }
    }

    fn clear_ipv4_addresses(&self) {
        let mut state = self.state.write();
        if state.ipv4_addresses.entries.is_empty() && state.ipv4_multicast_memberships.is_empty() {
            return;
        }
        {
            let ControlPlaneState {
                ipv4_addresses,
                routes,
                ..
            } = &mut *state;
            for cidr in ipv4_addresses.entries.drain(..) {
                routes.remove(Route {
                    destination: IpCidr::Ipv4(cidr),
                    gateway: None,
                    expires_at: None,
                });
            }
        }
        state.socket_multicast_v4.clear();
        state.ipv4_multicast_memberships.clear();
        self.active_multicast_memberships
            .store(0, AtomicOrdering::Release);
        self.refresh_readiness_flags(&state);
        self.bump_generation();
    }

    fn prune_multicast_memberships(state: &mut ControlPlaneState, active: &AtomicUsize) {
        let addresses = &state.ipv4_addresses.entries;
        state.socket_multicast_v4.retain(|entry| {
            addresses
                .iter()
                .any(|cidr| cidr.address() == entry.interface)
        });
        state.ipv4_multicast_memberships.retain(|entry| {
            addresses
                .iter()
                .any(|cidr| cidr.address() == entry.interface)
        });
        active.store(state.socket_multicast_v4.len(), AtomicOrdering::Release);
    }

    /// Records a neighbor a shard learned in place under the control
    /// plane's write lock so concurrent learners never clobber one
    /// another and no learn clones the table. The table is bounded like
    /// the stacks' own and evicts by the same policy, keeping the
    /// routes' gateways, so a flood of learned addresses cannot grow it.
    fn learn_neighbor(&self, entry: NeighborEntry) {
        let mut state = self.state.write();
        let existing = state.neighbors.get(entry.ip);
        if existing.is_some_and(|current| current.updated_at > entry.updated_at) {
            return;
        }
        let changed =
            existing.is_none_or(|current| current.mac != entry.mac || current.state != entry.state);
        let ControlPlaneState {
            routes, neighbors, ..
        } = &mut *state;
        neighbors.learn(entry, |address| routes.is_gateway(address));
        if changed {
            self.bump_generation();
        }
    }

    fn join_multicast_v4(
        &self,
        slot: usize,
        group: Ipv4Address,
        interface: Ipv4Address,
    ) -> Result<bool, UdpError> {
        let mut state = self.state.write();
        let interface = resolve_multicast_interface(&state.ipv4_addresses, interface)?;
        if !group.is_multicast() {
            return Err(multicast_join_error(StackError::InvalidMulticastGroup));
        }
        let aggregate_index = state
            .ipv4_multicast_memberships
            .iter()
            .position(|entry| entry.group == group && entry.interface == interface);
        if aggregate_index.is_none()
            && state.ipv4_multicast_memberships.len() >= MAX_IPV4_MULTICAST_MEMBERSHIPS
        {
            return Err(multicast_join_error(
                StackError::MulticastMembershipTableFull,
            ));
        }
        if let Some(existing) = state.socket_multicast_v4.iter_mut().find(|entry| {
            entry.slot == slot && entry.group == group && entry.interface == interface
        }) {
            existing.joins = existing
                .joins
                .checked_add(1)
                .expect("per-socket IPv4 multicast join count overflowed");
        } else {
            state.socket_multicast_v4.push(SocketMulticastMembership {
                slot,
                group,
                interface,
                joins: 1,
            });
            self.active_multicast_memberships
                .store(state.socket_multicast_v4.len(), AtomicOrdering::Release);
        }
        match aggregate_index {
            Some(index) => {
                let current = state.ipv4_multicast_memberships[index];
                let next_joins = current
                    .joins()
                    .checked_add(1)
                    .expect("aggregate IPv4 multicast join count overflowed");
                state.ipv4_multicast_memberships[index] =
                    Ipv4MulticastMembership::new(group, interface, next_joins);
            }
            None => {
                state
                    .ipv4_multicast_memberships
                    .push(Ipv4MulticastMembership::new(group, interface, 1));
            }
        }
        self.bump_generation();
        Ok(true)
    }

    fn leave_multicast_v4(
        &self,
        slot: usize,
        group: Ipv4Address,
        interface: Ipv4Address,
    ) -> Result<bool, UdpError> {
        let mut state = self.state.write();
        let interface = resolve_multicast_interface(&state.ipv4_addresses, interface)?;
        if !group.is_multicast() {
            return Err(multicast_leave_error(StackError::InvalidMulticastGroup));
        }
        let Some(socket_index) = state.socket_multicast_v4.iter().position(|entry| {
            entry.slot == slot && entry.group == group && entry.interface == interface
        }) else {
            return Err(multicast_leave_error(
                StackError::MulticastMembershipNotFound,
            ));
        };
        let socket_entry = &mut state.socket_multicast_v4[socket_index];
        socket_entry.joins = socket_entry
            .joins
            .checked_sub(1)
            .expect("per-socket IPv4 multicast join count underflowed");
        if socket_entry.joins == 0 {
            state.socket_multicast_v4.swap_remove(socket_index);
            self.active_multicast_memberships
                .store(state.socket_multicast_v4.len(), AtomicOrdering::Release);
        }
        let aggregate_index = state
            .ipv4_multicast_memberships
            .iter()
            .position(|entry| entry.group == group && entry.interface == interface)
            .expect("per-socket IPv4 multicast membership missing from aggregate table");
        let current = state.ipv4_multicast_memberships[aggregate_index];
        let next_joins = current
            .joins()
            .checked_sub(1)
            .expect("aggregate IPv4 multicast join count underflowed");
        if next_joins == 0 {
            state
                .ipv4_multicast_memberships
                .swap_remove(aggregate_index);
        } else {
            state.ipv4_multicast_memberships[aggregate_index] =
                Ipv4MulticastMembership::new(group, interface, next_joins);
        }
        self.bump_generation();
        Ok(true)
    }

    /// Releases every IPv4 multicast membership held by UDP socket `slot`.
    ///
    /// Returns `true` when at least one membership was released and the
    /// control-plane generation advanced.
    fn release_socket_multicast_v4(&self, slot: usize) -> bool {
        if self
            .active_multicast_memberships
            .load(AtomicOrdering::Acquire)
            == 0
        {
            return false;
        }
        let mut state = self.state.write();
        let mut released = false;
        let mut index = 0;
        while index < state.socket_multicast_v4.len() {
            if state.socket_multicast_v4[index].slot != slot {
                index += 1;
                continue;
            }
            let removed = state.socket_multicast_v4.swap_remove(index);
            released = true;
            let aggregate_index = state
                .ipv4_multicast_memberships
                .iter()
                .position(|entry| {
                    entry.group == removed.group && entry.interface == removed.interface
                })
                .expect("per-socket IPv4 multicast membership missing from aggregate table");
            let current = state.ipv4_multicast_memberships[aggregate_index];
            let next_joins = current
                .joins()
                .checked_sub(removed.joins)
                .expect("aggregate IPv4 multicast join count underflowed");
            if next_joins == 0 {
                state
                    .ipv4_multicast_memberships
                    .swap_remove(aggregate_index);
            } else {
                state.ipv4_multicast_memberships[aggregate_index] =
                    Ipv4MulticastMembership::new(removed.group, removed.interface, next_joins);
            }
        }
        if released {
            self.active_multicast_memberships
                .store(state.socket_multicast_v4.len(), AtomicOrdering::Release);
            self.bump_generation();
        }
        released
    }

    fn list_ipv4_routes(&self) -> Vec<KernelIpv4Route> {
        self.state
            .read()
            .routes
            .iter()
            .filter_map(|route| match (route.destination, route.gateway) {
                (IpCidr::Ipv4(destination), Some(IpAddress::Ipv4(gateway))) => {
                    Some(KernelIpv4Route::with_lifetimes(
                        map_ipv4_cidr(destination),
                        map_ipv4_address(gateway),
                        None,
                        route.expires_at.map(StackInstant::nanos),
                    ))
                }
                _ => None,
            })
            .collect()
    }

    fn list_ipv4_addresses(&self) -> Vec<KernelIpv4Cidr> {
        self.state
            .read()
            .ipv4_addresses
            .entries
            .iter()
            .copied()
            .map(map_ipv4_cidr)
            .collect()
    }

    fn owns_ip_address(&self, address: NetworkIpAddress) -> bool {
        match address {
            NetworkIpAddress::Ipv4(address) => {
                let target = map_kernel_ipv4_address(address);
                target.is_loopback()
                    || self
                        .state
                        .read()
                        .ipv4_addresses
                        .entries
                        .iter()
                        .any(|cidr| cidr.address() == target)
            }
            NetworkIpAddress::Ipv6(address) => {
                address.is_loopback()
                    || self
                        .state
                        .read()
                        .ipv6_addresses
                        .entries
                        .iter()
                        .any(|entry| entry.cidr().address() == address)
            }
        }
    }
}

fn resolve_multicast_interface(
    addresses: &NetworkIpv4AddressTable,
    interface: Ipv4Address,
) -> Result<Ipv4Address, UdpError> {
    let Some(primary) = addresses.entries.first().copied() else {
        return Err(UdpError {
            kind: UdpErrorKind::Unavailable,
            detail: NetworkErrorDetail::UdpMulticastInterfaceUnavailable,
        });
    };
    if interface == Ipv4Address::UNSPECIFIED {
        return Ok(primary.address());
    }
    if !addresses
        .entries
        .iter()
        .any(|cidr| cidr.address() == interface)
    {
        return Err(UdpError {
            kind: UdpErrorKind::Unavailable,
            detail: NetworkErrorDetail::UdpMulticastInterfaceUnavailable,
        });
    }
    Ok(interface)
}

impl NetworkIpv4AddressTable {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn add(&mut self, address: Ipv4Cidr) {
        if !self.entries.contains(&address) {
            self.entries.push(address);
        }
    }

    fn remove(&mut self, address: Ipv4Cidr) {
        if let Some(index) = self
            .entries
            .iter()
            .position(|existing| *existing == address)
        {
            self.entries.remove(index);
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

impl NetworkIpv6AddressTable {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

struct HandleSlab<T, const CAPACITY: usize> {
    slots: [Option<T>; CAPACITY],
    free: [usize; CAPACITY],
    free_len: usize,
}

impl<T, const CAPACITY: usize> HandleSlab<T, CAPACITY> {
    fn new() -> Self {
        assert!(
            CAPACITY != 0,
            "network handle slab capacity must be non-zero"
        );
        Self {
            slots: core::array::from_fn(|_| None),
            free: core::array::from_fn(|index| CAPACITY - 1 - index),
            free_len: CAPACITY,
        }
    }

    fn insert(&mut self, value: T) -> usize {
        if self.free_len == 0 {
            panic!("network handle slab is full");
        };
        self.free_len -= 1;
        let index = self.free[self.free_len];
        let slot = &mut self.slots[index];
        assert!(slot.is_none(), "network handle slab free list is corrupt");
        *slot = Some(value);
        index
    }

    /// Fills a slot chosen by the caller rather than by the free list.
    ///
    /// A replicated socket occupies the same slot in every shard's slab,
    /// so the slot is picked once by `ReplicaSlots` and then written
    /// here on each shard. The slot is removed from this slab's free
    /// list so a later `insert` cannot hand it out again.
    fn insert_at(&mut self, index: usize, value: T) {
        let slot = self
            .slots
            .get_mut(index)
            .unwrap_or_else(|| panic!("network handle slot {index} is outside the slab"));
        assert!(
            slot.is_none(),
            "network handle slot {index} is already occupied"
        );
        *slot = Some(value);
        let position = self.free[..self.free_len]
            .iter()
            .position(|free| *free == index)
            .unwrap_or_else(|| panic!("network handle slot {index} was not free"));
        self.free_len -= 1;
        self.free.swap(position, self.free_len);
    }

    fn get(&self, index: usize) -> Option<&T> {
        self.slots.get(index).and_then(Option::as_ref)
    }

    fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.slots.get_mut(index).and_then(Option::as_mut)
    }

    fn remove(&mut self, index: usize) -> Option<T> {
        let value = self.slots.get_mut(index).and_then(Option::take)?;
        self.free[self.free_len] = index;
        self.free_len += 1;
        Some(value)
    }

    fn iter(&self) -> impl Iterator<Item = &T> {
        self.slots.iter().flatten()
    }
}

impl<CpuImpl, DeviceImpl> NetworkService<CpuImpl, DeviceImpl>
where
    CpuImpl: Cpu + Clone,
    DeviceImpl: NetworkDevice,
{
    /// A service with one shard per processor, each carved from the
    /// memory of its processor's node out of `pool`. `cpu` and `pool`
    /// describe the same machine.
    pub fn new(
        cpu: CpuImpl,
        pool: &crate::memory::UserMemoryPool,
        profiles: ProfileSink,
        clock: UptimeClock,
        timer: Timer<CpuImpl>,
        device: DeviceImpl,
        root_entropy: RootEntropyHandle,
    ) -> Self {
        let transaction_id = cpu.now().ticks() as u32;
        let capabilities = device.capabilities();
        let rx_poll_budget = capabilities.events.rx_poll_budget;
        let tx_completion_budget = capabilities.events.tx_completion_budget;
        let rx_checksum_offload = RxChecksumOffload::new(
            capabilities.checksum.rx_ipv4,
            capabilities.checksum.rx_tcp,
            capabilities.checksum.rx_udp,
        );
        // The stack only ever attaches offload metadata when the device
        // finishes both TCP and UDP checksums; partial support would
        // force a per-frame protocol branch for no measured win.
        let tx_checksum_offload = capabilities.checksum.tx_tcp && capabilities.checksum.tx_udp;
        let mac = device.mac_address();
        let max_frame_len = device.max_frame_len();
        // One NetworkShard per processor. Each shard owns an
        // independent Stack, socket slabs, DHCP/DNS state, and port
        // allocator. Interface configuration runs on the default shard.
        // The shared control plane lazily replicates addresses, routes,
        // resolvers, neighbour entries and multicast memberships into
        // every stack. A shard publishes what it learns back, with
        // neighbour entries merged per address. Every Stack keeps a
        // shard-local copy so packet processing does not read the shared
        // control plane.
        let shard_count = pool.locality().processor_count();
        assert_eq!(
            shard_count,
            cpu.processor_count(),
            "the platform reports {} processors and the NUMA description {shard_count}",
            cpu.processor_count()
        );
        // We probe the configured rx_budget once via a throwaway
        // Stack — every shard's Stack uses the same StackConfig so
        // the value is identical across shards.
        // An oversized frame never fits a packet buffer: its payload
        // leaves as a borrowed scatter descriptor or not at all. A
        // device whose DMA cannot read borrowed bytes therefore
        // segments nothing, whatever its feature bits say.
        let segmentation = if capabilities.direct_tx_dma {
            capabilities.segmentation
        } else {
            SegmentationOffload::none()
        };
        // The secret of the stack's keyed functions (the initial sequence
        // number function of RFC 6528 and the socket indexes' hash) is
        // drawn once, here, and shared by every shard's stack, so a
        // flow's number does not depend on which shard opens it.
        let mut stack_secret = [0_u8; StackSecret::BYTES];
        root_entropy.fill(&mut stack_secret);
        let stack_config =
            StackConfig::new(mac, max_frame_len, StackSecret::from_bytes(stack_secret))
                .with_rx_budget(rx_poll_budget)
                .with_rx_checksum_offload(rx_checksum_offload)
                .with_tx_checksum_offload(tx_checksum_offload)
                .with_direct_tx_dma(capabilities.direct_tx_dma)
                .with_segmentation_offload(segmentation);
        let stack_rx_budget = Stack::new(stack_config).config().rx_budget;
        let state = NetworkShardSet::new(pool, |index| {
            let staggered_xid = transaction_id.wrapping_add(index as u32);
            NetworkShard::new(
                stack_config,
                staggered_xid,
                index,
                shard_count,
                root_entropy.clone(),
            )
        });
        // Shards are sized to the possible processors and never
        // re-partition; the pairs that are live follow the online set
        // instead (`routes`).
        let pairs = PairRoutes::new(device.queue_pair_count().max(1), shard_count);
        Self {
            inner: Arc::new(NetworkServiceInner {
                cpu,
                profiles,
                clock,
                timer,
                state,
                pairs,
                control: NetworkControlPlane::new(),
                poll: NetworkPollState::new(rx_poll_budget, tx_completion_budget, rx_poll_budget),
                stack_rx_budget,
                link_up: AtomicBool::new(device.link_state().is_up()),
                packet_taps: PacketTapRegistry::new(),
                icmp_sockets: IcmpSocketRegistry::new(),
                device,
            }),
        }
    }

    /// Per-shard frame, interrupt and TCP counters.
    ///
    /// The frame and interrupt counts are relaxed atomics outside the
    /// shard mutex, so reading them never contends with the receive path
    /// they measure. The TCP counters live inside the shard's stack and
    /// cost one uncontended lock each; a statistics sweep is rare and
    /// the alternative — mirroring six numbers out to atomics on every
    /// segment — would put the cost on the hot path instead.
    ///
    /// What these are for: a shard that stops moving frames while its
    /// window is shut and its window-update count is frozen is the
    /// stalled receiver of #143, and the shape is visible in one sample.
    pub fn stats(&self) -> NetworkStats {
        NetworkStats {
            queues: (0..self.inner.state.shard_count())
                .map(|idx| {
                    let (rx_frames, tx_frames) = self.inner.state.frame_counts(idx);
                    let tcp = self.inner.state.tcp_counters(idx);
                    NetworkQueueStats {
                        id: idx as u32,
                        rx_frames,
                        tx_frames,
                        interrupts: self.inner.device.queue_interrupts(idx),
                        rx_refused_frames: self.inner.state.refused_frame_count(idx),
                        rx_device_refusals: self.inner.state.device_refusal_count(idx),
                        rx_length_errors: self.inner.device.rx_length_errors(idx),
                        tcp_acks_sent: tcp.acks_sent,
                        tcp_window_updates_sent: tcp.window_updates_sent,
                        tcp_retransmits_sent: tcp.retransmits_sent,
                        tcp_sockets: tcp.sockets,
                        tcp_orphan_sockets: tcp.orphan_sockets,
                        tcp_orphan_send_queued_bytes: tcp.orphan_send_queued_bytes,
                        tcp_orphan_fin_wait_1: tcp.orphan_fin_wait_1,
                        tcp_orphan_fin_wait_2: tcp.orphan_fin_wait_2,
                        tcp_orphan_closing: tcp.orphan_closing,
                        tcp_orphan_last_ack: tcp.orphan_last_ack,
                        tcp_orphan_time_wait: tcp.orphan_time_wait,
                        tcp_orphan_other_state: tcp.orphan_other_state,
                        tcp_orphan_retransmit_armed: tcp.orphan_retransmit_armed,
                        tcp_receive_backpressured_sockets: tcp.receive_backpressured_sockets,
                        tcp_receive_window_bytes: tcp.receive_window_bytes,
                        receive_queued_bytes: tcp.receive_queued_bytes,
                        out_of_order_queued_bytes: tcp.out_of_order_queued_bytes,
                        peer_retransmits_received: tcp.peer_retransmits_received,
                        duplicate_acks_requested: tcp.duplicate_acks_requested,
                        rx_pool_stalls: self.inner.device.rx_pool_stalls(idx),
                        rx_pool_free: self.inner.device.rx_pool_free(idx),
                    }
                })
                .collect(),
        }
    }

    /// Returns the number of `NetworkShard` instances backing this
    /// service. Equal to `Cpu::processor_count()` at construction.
    /// Surfaced for diagnostics, perf bench dispatch, and the
    /// inspector statistics path.
    pub fn shard_count(&self) -> usize {
        self.inner.state.shard_count()
    }

    pub async fn ping(&self, host: &str, timeout_nanos: u64) -> Result<PingReply, PingError> {
        self.execute_ping(host, timeout_nanos).await
    }

    async fn execute_ping(&self, host: &str, timeout_nanos: u64) -> Result<PingReply, PingError> {
        let deadline_nanos = self.now_nanos().saturating_add(timeout_nanos);
        let candidates = self.resolve_host_ping(host, deadline_nanos).await?;
        // One identifier covers the whole request; the sequence number
        // separates the attempts, so a late reply to an abandoned
        // candidate can never be mistaken for the current one.
        let identifier = self
            .inner
            .state
            .with_mut(NetworkShard::draw_icmp_echo_identifier);
        let mut sequence: u16 = 0;
        // Every candidate shares the caller's deadline, exactly as the
        // connect walk does: a destination that is unreachable in one
        // family hands whatever time is left to the next address.
        attempt_each_address(&candidates, move |destination| {
            sequence = sequence.wrapping_add(1);
            self.echo_address(
                IcmpEchoKey {
                    destination,
                    identifier,
                    sequence,
                },
                deadline_nanos,
            )
        })
        .await
    }

    /// Sends one echo request and resolves with its round-trip time.
    ///
    /// The request is retransmitted only while the next hop's
    /// link-layer address is still unresolved; once it is on the wire
    /// the task parks on the device event, the default shard's arrival
    /// signal, or its own deadline — whichever comes first.
    async fn echo_address(
        &self,
        key: IcmpEchoKey,
        deadline_nanos: u64,
    ) -> Result<PingReply, PingError> {
        if matches!(key.destination, IpAddress::Ipv4(_)) {
            self.wait_for_ipv4_ping(deadline_nanos).await?;
        }
        let payload = icmp_echo_payload();
        let mut sent_at_nanos = None;
        loop {
            // ICMP carries no local port, so echo replies demux to the
            // default shard; the mark is taken before the reply is
            // looked for so a reply another processor drains in between
            // does not sleep this task to its deadline.
            let wait = self.default_shard_wait();
            self.drive_ping().await?;
            let now_nanos = self.now_nanos();
            match sent_at_nanos {
                None => {
                    let now = StackInstant::from_nanos(now_nanos);
                    let transmitted = self
                        .inner
                        .state
                        .with_mut(|state| state.send_icmp_echo_request(key, &payload, now))?;
                    if transmitted {
                        sent_at_nanos = Some(now_nanos);
                    }
                }
                Some(sent_at) => {
                    let reply: Option<IcmpEchoReply> = self
                        .inner
                        .state
                        .with_mut(|state| state.take_icmp_echo_reply(key));
                    if let Some(reply) = reply {
                        return Ok(PingReply {
                            address: map_ip_address(key.destination),
                            round_trip_nanos: self.now_nanos().saturating_sub(sent_at),
                            payload_bytes: reply.payload_bytes,
                        });
                    }
                }
            }
            if now_nanos >= deadline_nanos {
                return Err(PingError {
                    kind: PingErrorKind::Timeout,
                    detail: NetworkErrorDetail::IcmpEchoTimeout,
                });
            }
            self.drive_ping().await?;
            // Until the request is actually on the wire this walk owes
            // a retransmission — the next hop's link-layer address is
            // still being resolved and nothing will report that but the
            // caller's own retry. Once it is sent, the reply is the only
            // thing worth waking for.
            let bound = match sent_at_nanos {
                None => self.retransmit_wait(deadline_nanos, NETWORK_RETRANSMIT_WAIT),
                Some(_) => self.deadline_wait(deadline_nanos),
            };
            self.wait_for_shard_progress(wait, bound).await;
        }
    }

    async fn wait_for_ipv4_ping(&self, deadline_nanos: u64) -> Result<(), PingError> {
        self.wait_for_ipv4_configured(
            deadline_nanos,
            ping_configuration_timeout,
            ping_configuration_error,
        )
        .await
    }

    /// The source address this interface would use to reach
    /// `destination`.
    ///
    /// Read from the default shard because the control plane
    /// republishes the address table to every shard, so any of them
    /// answers the same — and it has to be answerable before a shard is
    /// chosen, since the answer is half of the flow the choice hashes.
    fn local_address_for(&self, destination: IpAddress) -> Option<IpAddress> {
        match destination {
            IpAddress::Ipv4(ipv4) if ipv4.is_loopback() => return Some(IpAddress::Ipv4(ipv4)),
            IpAddress::Ipv6(ipv6) if ipv6.is_loopback() => {
                return Some(IpAddress::Ipv6(Ipv6Address::LOOPBACK));
            }
            _ => {}
        }
        self.inner.state.with(|state| match destination {
            IpAddress::Ipv4(_) => state
                .stack
                .primary_ipv4_address()
                .map(|cidr| IpAddress::Ipv4(cidr.address())),
            IpAddress::Ipv6(_) => state
                .stack
                .primary_ipv6_address()
                .map(|cidr| IpAddress::Ipv6(cidr.address())),
        })
    }

    /// Every resolved address worth attempting for this destination,
    /// in the order the connect walk should try them.
    ///
    /// A dual-family lookup routinely returns AAAA records on a link
    /// where nothing configured an IPv6 address, and vice versa, so
    /// connecting blindly to the first answer would fail on exactly the
    /// hosts that also published a usable one. `ConnectCandidates`
    /// owns that ordering; `None` means the lookup produced nothing to
    /// attempt.
    fn usable_addresses(
        &self,
        addresses: impl IntoIterator<Item = NetworkIpAddress>,
    ) -> Option<ConnectCandidates> {
        ConnectCandidates::new(
            self.inner.control.is_ipv4_configured(),
            self.inner.control.has_ipv6_address(),
            addresses,
        )
    }

    async fn wait_for_ipv4_configured<Error>(
        &self,
        deadline_nanos: u64,
        timeout_error: fn() -> Error,
        configuration_error: fn(NetworkConfigurationError) -> Error,
    ) -> Result<(), Error> {
        self.wait_for_configured(
            deadline_nanos,
            timeout_error,
            configuration_error,
            |ready| ready,
        )
        .await
    }

    /// Waits until a resolver is reachable in either family.
    ///
    /// DNS does not require IPv4 specifically: a link that only ever
    /// completed IPv6 autoconfiguration still has a resolver if a Router
    /// Advertisement carried an RDNSS option, and the query goes out
    /// over IPv6. Gating this on the DHCPv4 lease alone would make that
    /// path unreachable.
    async fn wait_for_dns_configured<Error>(
        &self,
        deadline_nanos: u64,
        timeout_error: fn() -> Error,
        configuration_error: fn(NetworkConfigurationError) -> Error,
    ) -> Result<(), Error> {
        self.wait_for_configured(
            deadline_nanos,
            timeout_error,
            configuration_error,
            |ready| ready || self.has_ipv6_resolver(),
        )
        .await
    }

    /// Whether IPv6 autoconfiguration produced both an address to send
    /// from and a resolver to send to.
    fn has_ipv6_resolver(&self) -> bool {
        self.inner.control.has_ipv6_resolver()
    }

    async fn wait_for_configured<Error>(
        &self,
        deadline_nanos: u64,
        timeout_error: fn() -> Error,
        configuration_error: fn(NetworkConfigurationError) -> Error,
        ready: impl Fn(bool) -> bool,
    ) -> Result<(), Error> {
        self.synchronize_link_state();
        if ready(self.inner.control.is_ipv4_configured()) {
            self.synchronize_control_plane();
            return Ok(());
        }
        loop {
            // Interface configuration runs on the default shard, which
            // is where the DHCP exchange and the Router Advertisements
            // that answer it demux back to: neither has a flow the hash
            // can name.
            let wait = self.default_shard_wait();
            let ipv4_configured = self
                .drive_ipv4_configuration()
                .await
                .map_err(configuration_error)?;
            if ready(ipv4_configured) {
                return Ok(());
            }
            if self.now_nanos() >= deadline_nanos {
                return Err(timeout_error());
            }
            // A dropped DISCOVER or router solicitation produces no
            // event at all, so the wait is capped by the next deadline
            // of the configuration state machines.
            self.wait_for_shard_progress(
                wait,
                self.retransmit_wait(deadline_nanos, self.configuration_wait()),
            )
            .await;
        }
    }

    async fn drive_ipv4_configuration(&self) -> Result<bool, NetworkConfigurationError> {
        self.drive_network_for_pair(NetworkPollSource::Configuration, self.default_pair())
            .await
            .map_err(NetworkConfigurationError::Device)?;
        let now = StackInstant::from_nanos(self.now_nanos());
        // DHCP runs on the default shard, and so does IPv6 stateless
        // autoconfiguration: the DHCP exchange is broadcast at a moment
        // when the interface has no address to hash a flow with, and a
        // Router Advertisement is ICMPv6 with no ports at all, so the
        // shard that solicits is the shard that receives.
        // `publish_from_shard` republishes the resulting addresses and
        // routes to the rest of the set.
        let (configured, lease_changed, driven) = {
            let default_cell = self.inner.state.default_shard_cell();
            let mut state = default_cell.inner.lock();
            self.inner
                .control
                .synchronize_locked_shard(&mut state, &default_cell.applied_generation);
            let dhcp = state.drive_dhcp(now);
            let ipv6 = state.drive_ipv6_autoconfig(now);
            // A lease that ended leaves the shard unconfigured, and the
            // control plane still holding it: publishing is what takes
            // it back, and the sync below is what takes it off every
            // other shard. Both happen before a failure is reported,
            // because what the drive changed is already on the shard.
            if dhcp.lease_changed || state.is_configured() {
                self.inner.control.publish_from_shard(&state);
            }
            (
                state.is_configured(),
                dhcp.lease_changed,
                dhcp.result.and(ipv6),
            )
        };
        if configured || lease_changed {
            self.synchronize_control_plane();
        }
        driven.map_err(NetworkConfigurationError::Control)?;
        self.drive_network_for_pair(NetworkPollSource::Configuration, self.default_pair())
            .await
            .map_err(NetworkConfigurationError::Device)?;
        Ok(configured)
    }

    /// Advances the interface's own configuration — the DHCP exchange
    /// and router solicitation on the default shard — and publishes
    /// whatever they learned to the control plane.
    ///
    /// This is the no-operation path of `drive_ipv4_configuration`:
    /// the pump on pair 0 runs it on every
    /// poll round, so a dropped DISCOVER or solicitation is still
    /// retransmitted while every socket on the machine is parked. The
    /// default shard submits on pair zero, which is that pump's own
    /// pair, so a datagram queued here goes out on the same round's
    /// transmit pass. An operation that is itself configuring drives
    /// the same machines directly instead of waiting a round.
    fn drive_interface_configuration(&self) {
        let now = StackInstant::from_nanos(self.now_nanos());
        let default_cell = self.inner.state.default_shard_cell();
        let mut state = default_cell.inner.lock();
        self.inner
            .control
            .synchronize_locked_shard(&mut state, &default_cell.applied_generation);
        let dhcp = state.drive_dhcp(now);
        if let Err(error) = dhcp.result {
            tracing::debug!(?error, "failed to drive DHCP");
        }
        state.drive_ipv6_autoconfig(now).unwrap_or_else(|error| {
            tracing::debug!(?error, "failed to drive IPv6 autoconfiguration")
        });
        if dhcp.lease_changed || state.is_configured() {
            self.inner.control.publish_from_shard(&state);
        }
    }

    async fn drive_ping(&self) -> Result<(), PingError> {
        self.drive_network_for_pair(NetworkPollSource::Ping, self.default_pair())
            .await
            .map_err(|error| PingError::from_io(error, NetworkErrorDetail::VirtioAdvanceFailed))
    }

    fn pair_of_handle<H: Into<ShardHandle>>(&self, handle: H) -> usize {
        self.inner
            .pairs
            .pair_of_shard(self.inner.state.shard_idx_for_handle(handle))
    }

    fn default_pair(&self) -> usize {
        self.inner.pairs.pair_of_shard(DEFAULT_SHARD_IDX)
    }

    async fn drive_network(&self, source: NetworkPollSource) -> Result<(), IoError> {
        let _ = self.poll_network_once(source).await?;
        Ok(())
    }

    async fn drive_network_for_pair(
        &self,
        source: NetworkPollSource,
        owner_pair: usize,
    ) -> Result<(), IoError> {
        let _ = self
            .poll_network_once_for_pair(source, Some(owner_pair))
            .await?;
        Ok(())
    }

    fn synchronize_control_plane(&self) {
        for cell in self.inner.state.shards.iter() {
            self.inner.control.synchronize_shard_cell(cell);
        }
    }

    fn synchronize_pair_control_plane(&self, pair_idx: usize) {
        let layout = self.inner.pairs.layout();
        for (shard_idx, cell) in self.inner.state.shards.iter().enumerate() {
            if layout.pair_of_shard(shard_idx) == pair_idx {
                self.inner.control.synchronize_shard_cell(cell);
            }
        }
    }

    /// Acts on a carrier change the device reported.
    ///
    /// Everything the interface learned — addresses, routes, neighbours,
    /// resolvers — describes the link that was there, so losing carrier
    /// drops it and regaining carrier starts configuration again from
    /// DHCP DISCOVER and router solicitation. Nothing here waits on the
    /// device: the driver publishes link state from its
    /// configuration-change interrupt and this is one atomic load per
    /// poll round.
    fn synchronize_link_state(&self) {
        let link_up = self.inner.device.link_state().is_up();
        if self.inner.link_up.load(AtomicOrdering::Acquire) == link_up {
            return;
        }
        if self.inner.link_up.swap(link_up, AtomicOrdering::AcqRel) == link_up {
            return;
        }
        // A link that just came back has stale configuration from the
        // link that went away, and one that just went away has
        // configuration that no longer describes anything, so both
        // transitions drop it.
        self.inner.control.reset_link_configuration();
        if !link_up {
            tracing::info!("network link down: interface configuration dropped");
            return;
        }
        let transaction_id = next_transaction_id(self.now_nanos() as u32);
        self.inner.state.for_each(|shard| {
            shard.restart_link_configuration(transaction_id.wrapping_add(shard.shard_idx as u32));
        });
        tracing::info!("network link up: reconfiguring the interface");
    }

    /// The timer bound a pair's packet pump takes when a poll round
    /// found nothing.
    ///
    /// The pump has no caller deadline, but it does own the stack's
    /// timer duties for the shards its pair serves — TCP retransmit
    /// and delayed-ACK deadlines, and on pair 0's pump DHCP
    /// retransmission besides — so the park has to be bounded by the
    /// soonest of them. Left purely event-driven, a lost DHCP reply
    /// would never be retransmitted, because the wake that would drive
    /// the retransmit is the reply that never came.
    ///
    /// This is a bound on *timer* duties only, and never the mechanism
    /// by which the pump learns about work: everything a shard can
    /// hand it — a frame another processor drained, a read that
    /// relieved receive backpressure — raises the arrival signal the
    /// park races this bound against.
    fn pump_wait(&self, pair: usize, interface_wide: bool) -> Duration {
        let now = self.now_nanos();
        let next_tcp_deadline = self
            .inner
            .state
            .pair_tcp_deadline_nanos(pair, self.inner.pairs.layout())
            .map_or(CONFIGURATION_POLL_NANOS, |deadline| {
                deadline.saturating_sub(now).min(CONFIGURATION_POLL_NANOS)
            });
        let bound = Duration::from_nanos(next_tcp_deadline);
        // The configuration duty is pair 0's pump's alone, so its
        // park is bounded by the DHCP client's next deadline as well.
        let bound = if interface_wide {
            bound.min(self.configuration_wait())
        } else {
            bound
        };
        self.progress_wait(bound)
    }

    /// How long a park may last before the interface's configuration
    /// duties are due again: the DHCP client's next deadline — a
    /// retransmission, T1, T2 or the lease's expiry — and no longer than
    /// [`CONFIGURATION_POLL_NANOS`], which covers IPv6 router
    /// solicitation.
    fn configuration_wait(&self) -> Duration {
        let now = self.now_nanos();
        let deadline = self
            .inner
            .state
            .shard_for_default()
            .lock()
            .dhcp
            .next_deadline();
        let nanos = deadline.map_or(CONFIGURATION_POLL_NANOS, |deadline| {
            deadline
                .nanos()
                .saturating_sub(now)
                .min(CONFIGURATION_POLL_NANOS)
        });
        Duration::from_nanos(nanos)
    }

    /// The wait to hand [`Self::wait_for_progress`] for a caller that
    /// owns a bound of its own — an operation deadline, a retransmit
    /// interval, the next protocol timer.
    ///
    /// An interrupt-driven device wakes the wait the moment it makes
    /// progress, so the timer only has to cover the caller's own bound.
    /// A polling-only device has nothing to wake it, so the wait is cut
    /// into polling-cadence slices and the caller re-drives the device
    /// on each one.
    fn progress_wait(&self, bound: Duration) -> Duration {
        if self.inner.device.capabilities().events.interrupts {
            bound
        } else {
            bound.min(NETWORK_PROGRESS_WAIT)
        }
    }

    /// Samples everything an operation on `idx` must have marked before
    /// it inspects that shard.
    ///
    /// Callers take this first and inspect afterwards. Both marks in
    /// the returned wait are older than whatever the caller then looks
    /// at, so progress made in between resolves the park instead of
    /// being slept through — the shard's arrival for a frame another
    /// processor placed, and the interface's event counters for a frame
    /// still sitting in the ring.
    fn shard_wait(&self, idx: usize) -> NetworkWait {
        self.network_wait(
            self.inner.pairs.pair_of_shard(idx),
            self.inner.state.shard_wait(idx),
        )
    }

    /// The same for a waiter that belongs to no single shard: a
    /// replicated socket, whose next connection or datagram lands on
    /// whichever shard its flow hashes to.
    ///
    /// Such a waiter still watches one queue pair — the one this
    /// processor drains — because the cross-shard hand-off is the
    /// arrival signal's job, not the device's.
    fn any_shard_wait(&self) -> NetworkWait {
        let processor = current_processor();
        let queue_idx = self.inner.pairs.drained_by(processor).unwrap_or_else(|| {
            self.inner
                .pairs
                .pair_of_shard(self.inner.state.shard_idx_for_processor(processor))
        });
        self.network_wait(queue_idx, self.inner.state.any_shard_wait())
    }

    /// Samples the wait one queue pair's packet pump parks on.
    ///
    /// The pump is the pair's owner: it watches the pair's event mark
    /// for work the device reports there, and the arrival of the shard
    /// the pair's index names — which is also the signal raised for
    /// work queued on any shard the pair serves, since a shard's egress
    /// submits on the live pair it folds onto, and the signal a
    /// hand-off raises so the pump reads its pair again. The pump on
    /// pair 0 is the only one that also arms the device-wide channel:
    /// link and configuration events arrive on no pair, and nobody else
    /// may act on them.
    fn pump_shard_wait(&self, pair: usize, interface_wide: bool) -> NetworkWait {
        let mut device = self.inner.device.background_event_mark(pair);
        if !interface_wide {
            device.device = None;
        }
        NetworkWait {
            shard: self.inner.state.shard_wait(pair),
            queue_idx: pair,
            device,
            role: NetworkWaitRole::Pump,
        }
    }

    /// Samples the wait for the shard that owns `handle`.
    fn shard_wait_for_handle<H: Into<ShardHandle>>(&self, handle: H) -> NetworkWait {
        self.shard_wait(self.inner.state.shard_idx_for_handle(handle))
    }

    /// Samples the wait for a TCP reader on `handle`, claiming direct
    /// reader-before-pump drain priority when the caller is running on the
    /// processor that drains `handle`'s queue pair.
    fn direct_reader_wait_for_handle<H: Into<ShardHandle>>(&self, handle: H) -> NetworkWait {
        let idx = self.inner.state.shard_idx_for_handle(handle);
        let queue_idx = self.inner.pairs.pair_of_shard(idx);
        let role = if self.inner.pairs.drained_by(current_processor()) == Some(queue_idx) {
            NetworkWaitRole::DirectReader
        } else {
            NetworkWaitRole::Operation
        };
        NetworkWait {
            shard: self.inner.state.shard_wait(idx),
            queue_idx,
            device: self.inner.device.event_mark(queue_idx),
            role,
        }
    }

    /// Samples the wait for the shard that unqualified operations run
    /// on — DHCP, Router Advertisements and ICMP echo replies, none of
    /// which carry a flow the hash can name.
    fn default_shard_wait(&self) -> NetworkWait {
        self.shard_wait(self.inner.state.default_shard_idx())
    }

    /// Pairs a sampled shard arrival with the interface's event
    /// counters for the queue pair the wait will watch.
    ///
    /// The interface mark is taken here, in the same call, rather than
    /// at the park: an interrupt raised between the caller's last drain
    /// and its park would otherwise arm nothing, and a device whose
    /// receive ring has since filled raises no second one.
    fn network_wait(&self, queue_idx: usize, shard: ShardWait) -> NetworkWait {
        NetworkWait {
            shard,
            queue_idx,
            device: self.inner.device.event_mark(queue_idx),
            role: NetworkWaitRole::Operation,
        }
    }

    /// The wait every caller that parks on a shard takes.
    ///
    /// An operation belongs to exactly one shard, and the progress that
    /// ends its wait can be made by any processor. Three things can
    /// end it, and all three are races rather than polls:
    ///
    /// * the shard's arrival signal, raised by whichever processor
    ///   placed a frame in this shard, or by the read that relieved its
    ///   receive backpressure — the cross-task hand-off, and the only
    ///   one that covers work done on a foreign CPU;
    /// * the interface event, which covers frames still in the ring,
    ///   transmit completions, link changes and anything else the
    ///   device reports;
    /// * `duration`, the caller's own bound — its deadline, the
    ///   interval at which it owes a retransmission, or for the packet
    ///   pump the soonest protocol timer any shard owes.
    ///
    /// `wait` must have been sampled before the caller inspected its
    /// shard; [`Self::shard_wait`] and its siblings are the only way to
    /// build one, and progress that lands between that inspection and
    /// this park resolves immediately rather than sleeping through the
    /// wake. That is why the interface mark travels inside the wait
    /// instead of being taken here: a device event armed at the park is
    /// armed after the caller has already looked.
    async fn wait_for_shard_progress(&self, wait: NetworkWait, duration: Duration) {
        if duration.is_zero() {
            return;
        }

        let arrival = self
            .inner
            .state
            .arrival_for(wait.shard.target)
            .changed(wait.shard.mark);
        let mut arrival = core::pin::pin!(arrival);

        if !self.inner.device.capabilities().events.interrupts {
            // A polling-only device wakes nothing by itself, so
            // `progress_wait` has already cut `duration` into polling
            // slices and the caller re-drives on each one. Another
            // processor's drain still cuts the slice short.
            let timer = self.inner.timer.sleep_for(duration);
            let mut timer = core::pin::pin!(timer);
            core::future::poll_fn(|cx| {
                if arrival.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
                Poll::Pending
            })
            .await;
            return;
        }

        // The device event is taken on the pair this shard drains: a
        // completion on another pair is not progress this operation can
        // use, and on a device with per-queue interrupts that pair's
        // message is already delivered to this processor.
        match wait.role {
            NetworkWaitRole::Operation => {
                let event = self
                    .inner
                    .device
                    .wait_for_event_since(wait.queue_idx, wait.device);
                self.race_arrival_event_timer(arrival, event, duration)
                    .await;
            }
            NetworkWaitRole::DirectReader => {
                let event = self
                    .inner
                    .device
                    .wait_for_direct_event_since(wait.queue_idx, wait.device);
                self.race_arrival_event_timer(arrival, event, duration)
                    .await;
            }
            NetworkWaitRole::Pump => {
                let event = self
                    .inner
                    .device
                    .wait_for_background_event_since(wait.queue_idx, wait.device);
                self.race_arrival_event_timer(arrival, event, duration)
                    .await;
            }
        }
    }

    async fn race_arrival_event_timer<ArrivalFut, EventFut>(
        &self,
        mut arrival: core::pin::Pin<&mut ArrivalFut>,
        event: EventFut,
        duration: Duration,
    ) where
        ArrivalFut: core::future::Future<Output = ()>,
        EventFut: core::future::Future<Output = ()>,
    {
        let mut event = core::pin::pin!(event);
        if core::future::poll_fn(|cx| {
            Poll::Ready(arrival.as_mut().poll(cx).is_ready() || event.as_mut().poll(cx).is_ready())
        })
        .await
        {
            return;
        }

        let timer = self.inner.timer.sleep_for(duration);
        let mut timer = core::pin::pin!(timer);

        core::future::poll_fn(|cx| {
            if arrival.as_mut().poll(cx).is_ready() {
                return Poll::Ready(());
            }
            if event.as_mut().poll(cx).is_ready() {
                return Poll::Ready(());
            }
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(());
            }
            Poll::Pending
        })
        .await;
    }

    /// The wait for a caller whose only bound is its own deadline.
    fn deadline_wait(&self, deadline_nanos: u64) -> Duration {
        self.progress_wait(Duration::from_nanos(
            deadline_nanos.saturating_sub(self.now_nanos()),
        ))
    }

    /// The wait for a caller that owes a retransmission: whichever of
    /// its deadline and its retransmission interval comes first.
    fn retransmit_wait(&self, deadline_nanos: u64, interval: Duration) -> Duration {
        self.deadline_wait(deadline_nanos).min(interval)
    }

    /// Wakes the packet pump whose pair serves `shard_idx` so a segment
    /// a synchronous close queued leaves on the next executor turn
    /// rather than the next protocol timer (#232, #231).
    ///
    /// A shard's egress submits on the live pair it folds onto
    /// (`routes`), so the pump parked on that pair's arrival signal is
    /// the one to raise.
    ///
    /// Private because the kick is not a duty an owner can be asked to
    /// remember: every close that can queue a segment —
    /// [`NetworkService::tcp_close`] and
    /// [`NetworkService::tcp_listener_close`] — ends with it, so a
    /// `Drop` that retires a handle has nothing left to do (#231).
    fn wake_packet_pump(&self, shard_idx: usize) {
        let pair = self.inner.pairs.pair_of_shard(shard_idx);
        self.inner.state.raise_shard_progress(pair);
    }

    /// Wakes every pair's packet pump, for a close whose queued
    /// segments could sit on any shard — a replicated listener's
    /// backlog scatters them wherever a connection waited — and for a
    /// hand-off, after which every pump reads its pair again.
    fn wake_packet_pumps(&self) {
        for pair in 0..self.inner.pairs.brought_up() {
            self.inner.state.raise_shard_progress(pair);
        }
    }

    fn now_nanos(&self) -> u64 {
        self.inner.clock.now_nanos(&self.inner.cpu)
    }

    fn profile_start(&self) -> Option<NetworkPerfStart> {
        self.inner.profiles.enabled().then(|| NetworkPerfStart {
            nanos: self.now_nanos(),
            counters: self.inner.cpu.hardware_perf_counters(),
        })
    }

    fn record_network_profile(&self, phase: &'static str, start: Option<NetworkPerfStart>) {
        self.record_network_profile_events(phase, start, 0);
    }

    fn record_network_profile_events(
        &self,
        phase: &'static str,
        start: Option<NetworkPerfStart>,
        events: usize,
    ) {
        self.record_network_profile_events_bytes(phase, start, events, 0);
    }

    fn record_network_profile_events_bytes(
        &self,
        phase: &'static str,
        start: Option<NetworkPerfStart>,
        events: usize,
        bytes: usize,
    ) {
        if let Some(start) = start {
            self.record_network_profile_events_bytes_between(
                phase,
                Some(start),
                self.profile_start(),
                events,
                bytes,
            );
        }
    }

    fn record_network_profile_events_bytes_between(
        &self,
        phase: &'static str,
        start: Option<NetworkPerfStart>,
        end: Option<NetworkPerfStart>,
        events: usize,
        bytes: usize,
    ) {
        self.record_network_profile_span(
            phase,
            NetworkPerfSpan::between(start, end),
            events,
            bytes,
        );
    }

    fn record_network_profile_span(
        &self,
        phase: &'static str,
        span: Option<NetworkPerfSpan>,
        events: usize,
        bytes: usize,
    ) {
        let Some(NetworkPerfSpan {
            nanos: elapsed_nanos,
            counters,
        }) = span
        else {
            return;
        };
        self.inner.profiles.record_profile_stack_parts_nanos(
            crate::ProfileScope::Kernel,
            "kernel;network;",
            phase,
            elapsed_nanos,
        );
        self.inner.profiles.record_perf_metric_parts(
            crate::ProfileScope::Kernel,
            "kernel;network;",
            phase,
            crate::PerfSample {
                events: usize_to_u64(events, "network profile event count"),
                elapsed_nanos,
                counters,
                bytes: usize_to_u64(bytes, "network profile byte count"),
            },
        );
    }

    pub fn hardware_address(&self) -> [u8; 6] {
        self.inner.device.mac_address()
    }

    /// Whether the stack currently owns `address` as a configured local address.
    pub fn owns_ip_address(&self, address: NetworkIpAddress) -> bool {
        self.inner.control.owns_ip_address(address)
    }

    pub async fn ipv4_cidr(&self) -> Option<crate::Ipv4Cidr> {
        self.inner.control.list_ipv4_addresses().into_iter().next()
    }
}

const fn clamp_poll_budget(budget: usize) -> usize {
    if budget < NETWORK_MIN_POLL_BUDGET {
        NETWORK_MIN_POLL_BUDGET
    } else if budget > NETWORK_MAX_POLL_BUDGET {
        NETWORK_MAX_POLL_BUDGET
    } else {
        budget
    }
}

/// Data an echo request carries.
///
/// A conventional `ping` sends 56 data bytes, so a target or middlebox
/// that sizes its reply on the request sees the shape it expects; the
/// contents are a fixed ramp so a truncated or rewritten echo shows up
/// in the reported `payload_bytes`.
const ICMP_ECHO_PAYLOAD_BYTES: usize = 56;

fn icmp_echo_payload() -> [u8; ICMP_ECHO_PAYLOAD_BYTES] {
    core::array::from_fn(|index| index as u8)
}

fn usize_to_u64(value: usize, label: &'static str) -> u64 {
    u64::try_from(value).unwrap_or_else(|_| panic!("{label} does not fit into u64"))
}

/// A service whose stack already holds one established connection, for
/// a test that owns that connection from outside this module.
///
/// The wiring lives here because all of it does: the shard lock, the
/// local address, the neighbour entry, the stack socket and the stream
/// slot are private to `network::service`, while the owners whose
/// `Drop` retires a stream — a descriptor table, a guest socket
/// resource — are in `wasmtime_adapter`.
#[cfg(test)]
pub(crate) mod fixture {
    use super::*;

    use alloc::boxed::Box;
    use core::pin::Pin;
    use futures_lite::future::{block_on, poll_once};
    use helios_netstack::{
        ETHERNET_FRAME_BYTES, NeighborState, TcpFlags, TcpHeader, TransportChecksum,
    };

    use crate::ProgressChanged;

    /// The packet pump's park, sampled the way the pump takes one: the
    /// arrival mark first, then the state it means to sleep through.
    ///
    /// This is what a close test reads instead of the wire. Whether a
    /// FIN is on the outbound queue says nothing about when it leaves;
    /// the pump publishes it, and a pump nobody woke sleeps out its
    /// bound — the soonest protocol timer, `CONFIGURATION_POLL_NANOS` away
    /// on a guest with nothing else to send (#231).
    pub(crate) struct PumpPark<'a> {
        parked: Pin<Box<ProgressChanged<'a>>>,
    }

    impl PumpPark<'_> {
        /// Whether the park has been released since it was sampled.
        ///
        /// Polls it exactly once, as the executor would; a park still
        /// pending is left armed, so one sample answers both before and
        /// after the event under test.
        pub(crate) fn released(&mut self) -> bool {
            block_on(poll_once(self.parked.as_mut())).is_some()
        }
    }

    /// One TCP segment the stack put on its outbound queue, reduced to
    /// what a close test asks about.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct FixtureSegment {
        pub(crate) flags: TcpFlags,
        pub(crate) sequence: u32,
        pub(crate) acknowledgement: u32,
        pub(crate) payload_len: usize,
    }

    /// A connection whose clock the test moves: time passes only when
    /// the test says it does, so a paced sender, a retransmission timer
    /// and a round trip all run on the time the test states.
    pub(crate) struct EstablishedTcpFixture {
        service: NetworkService<
            crate::test_support::ManualClockCpu,
            crate::test_support::RecordingNetworkInterface,
        >,
        clock: crate::test_support::ManualClockCpu,
        stream: TcpStreamId,
    }

    impl EstablishedTcpFixture {
        const LOCAL: Ipv4Address = Ipv4Address::new([192, 0, 2, 10]);
        const PEER: Ipv4Address = Ipv4Address::new([192, 0, 2, 20]);
        const LOCAL_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
        const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 2];
        pub(crate) const LOCAL_PORT: u16 = 49_152;
        pub(crate) const PEER_PORT: u16 = 80;
        /// This side's initial send sequence, so a test can predict the
        /// sequence its FIN or its reset carries.
        pub(crate) const LOCAL_SEQUENCE: u32 = 7;
        /// The peer's, for the acknowledgement they carry back.
        pub(crate) const PEER_SEQUENCE: u32 = 100;
        /// The round trip the handshake measures: the SYN-ACK arrives
        /// this long after the SYN left. One millisecond is the order of
        /// a guest's path to its host, and any non-zero value gives the
        /// connection a real first sample rather than a zero one.
        pub(crate) const ROUND_TRIP_NANOS: u64 = 1_000_000;

        /// A connection in `ESTABLISHED`, with the handshake's own
        /// frames already drained so the next segment on the wire is
        /// whatever the test produces.
        pub(crate) fn new() -> Self {
            Self::with_interface(crate::test_support::RecordingNetworkInterface::new(1))
        }

        /// The same connection on an interface the test chose — one
        /// built `accepting_transmissions` when the test reads the wire
        /// rather than the stack's outbound queue.
        pub(crate) fn with_interface(
            device: crate::test_support::RecordingNetworkInterface,
        ) -> Self {
            let clock = crate::test_support::ManualClockCpu::new();
            let service = NetworkService::new(
                clock.clone(),
                crate::test_support::single_node_pool(1),
                crate::test_support::test_profile_sink(),
                crate::test_support::test_uptime_clock(),
                crate::test_support::test_timer(clock.clone()),
                device,
                crate::test_support::test_root_entropy(),
            );
            let fixture = Self {
                service,
                clock,
                stream: {
                    // Placeholder: replaced below once the shard has
                    // the socket. `TcpStreamId` is non-zero, so the
                    // stream slot has to come from the shard itself.
                    TcpStreamId(NonZeroU32::new(1).expect("one is non-zero"))
                },
            };
            let stream = {
                let mut shard = fixture
                    .service
                    .inner
                    .state
                    .shard_at(DEFAULT_SHARD_IDX)
                    .lock();
                shard
                    .stack
                    .add_ipv4_address(Ipv4Cidr::new(Self::LOCAL, 24))
                    .expect("test address should be accepted");
                shard.stack.learn_neighbor(NeighborEntry {
                    ip: IpAddress::Ipv4(Self::PEER),
                    mac: Self::PEER_MAC,
                    state: NeighborState::Reachable,
                    updated_at: StackInstant::from_nanos(0),
                });
                fixture.service.inner.control.publish_from_shard(&shard);
                let socket = shard
                    .stack
                    .open_tcp_connect(
                        TcpEndpoint {
                            address: IpAddress::Ipv4(Self::LOCAL),
                            port: Self::LOCAL_PORT,
                        },
                        TcpEndpoint {
                            address: IpAddress::Ipv4(Self::PEER),
                            port: Self::PEER_PORT,
                        },
                        Self::LOCAL_SEQUENCE,
                    )
                    .expect("the fixture connection should allocate a socket");
                shard.insert_tcp_stream(socket)
            };
            let fixture = Self { stream, ..fixture };
            // The SYN leaves, and its answer comes back a round trip
            // later.
            let _ = fixture.drive();
            fixture.advance(Self::ROUND_TRIP_NANOS);
            fixture.deliver(
                TcpHeader {
                    source_port: Self::PEER_PORT,
                    destination_port: Self::LOCAL_PORT,
                    sequence: Self::PEER_SEQUENCE,
                    acknowledgement: Self::LOCAL_SEQUENCE.wrapping_add(1),
                    flags: TcpFlags::SYN.union(TcpFlags::ACK),
                    window_size: u16::MAX,
                },
                &[],
            );
            let _ = fixture.drive();
            fixture
        }

        /// The service a component-host owner holds.
        pub(crate) fn service(
            &self,
        ) -> NetworkService<
            crate::test_support::ManualClockCpu,
            crate::test_support::RecordingNetworkInterface,
        > {
            self.service.clone()
        }

        /// Moves the connection's clock forward by `nanos`.
        pub(crate) fn advance(&self, nanos: u64) {
            self.clock.advance(nanos);
        }

        /// The stream handle a component-host owner holds.
        pub(crate) fn stream(&self) -> TcpStreamId {
            self.stream
        }

        /// Samples the park the packet pump would be sitting in, for a
        /// test that asks when a close's segment leaves rather than
        /// whether it was queued.
        ///
        /// The pump parks on the arrival signal of the shard its pair
        /// is named for — the shard this fixture's stream lives on,
        /// since a shard submits on the live pair it folds onto.
        pub(crate) fn pump_park(&self) -> PumpPark<'_> {
            let pair = self
                .service
                .inner
                .pairs
                .pair_of_shard(self.service.inner.state.shard_idx_for_handle(self.stream));
            let wait = self.service.inner.state.shard_wait(pair);
            PumpPark {
                parked: Box::pin(
                    self.service
                        .inner
                        .state
                        .arrival_for(wait.target)
                        .changed(wait.mark),
                ),
            }
        }

        /// The peer's segment as a wire frame, headers and payload
        /// joined.
        fn frame(&self, header: TcpHeader, payload: &[u8]) -> ([u8; ETHERNET_FRAME_BYTES], usize) {
            let mut frame = [0u8; ETHERNET_FRAME_BYTES];
            let mut offset = EthernetFrame::encode_header(
                &mut frame,
                Self::LOCAL_MAC,
                Self::PEER_MAC,
                EthernetProtocol::Ipv4,
            )
            .expect("the fixture Ethernet header should fit");
            let tcp_start = offset + Ipv4Packet::MIN_HEADER_LEN;
            let tcp_len = TcpPacket::encode(
                &mut frame[tcp_start..],
                IpAddress::Ipv4(Self::PEER),
                IpAddress::Ipv4(Self::LOCAL),
                header,
                payload,
                TransportChecksum::Software,
            )
            .expect("the fixture TCP segment should fit");
            offset += Ipv4Packet::encode_header(
                &mut frame[offset..],
                Self::PEER,
                Self::LOCAL,
                IpProtocol::Tcp,
                tcp_len,
                1,
                64,
            )
            .expect("the fixture IPv4 header should fit");
            (frame, offset + tcp_len)
        }

        /// Hands the peer's segment to the stack.
        pub(crate) fn deliver(&self, header: TcpHeader, payload: &[u8]) {
            let (frame, len) = self.frame(header, payload);
            self.service
                .inner
                .state
                .shard_at(DEFAULT_SHARD_IDX)
                .lock()
                .stack
                .receive_frame(
                    &frame[..len],
                    StackInstant::from_nanos(self.service.now_nanos()),
                )
                .expect("the fixture segment should be accepted");
        }

        /// The same segment arriving the way the device delivers one: in
        /// the queue pair's ring with the completion event raised, where
        /// the next network poll — not the test — dispatches it into the
        /// shard.
        pub(crate) fn deliver_rx(&self, header: TcpHeader, payload: &[u8]) {
            let (frame, len) = self.frame(header, payload);
            self.service.inner.device.deliver_on(0, &frame[..len]);
        }

        /// Drives the stack once and reports every TCP segment it
        /// queued, which is what a close test reads instead of the
        /// state the stack was left in.
        pub(crate) fn drive(&self) -> Vec<FixtureSegment> {
            let now = StackInstant::from_nanos(self.service.now_nanos());
            let mut shard = self.service.inner.state.shard_at(DEFAULT_SHARD_IDX).lock();
            shard
                .stack
                .drive_tcp(now)
                .expect("the fixture stack should drive");
            let mut segments = Vec::new();
            while let Some(frame) = shard.stack.take_outbound() {
                let Some(ethernet) = EthernetFrame::parse(frame.as_slice()) else {
                    continue;
                };
                let Some(ipv4) = Ipv4Packet::parse(ethernet.payload) else {
                    continue;
                };
                if ipv4.protocol != IpProtocol::Tcp {
                    continue;
                }
                let Some(tcp) = TcpPacket::parse(ipv4.payload) else {
                    continue;
                };
                segments.push(FixtureSegment {
                    flags: tcp.flags,
                    sequence: tcp.sequence,
                    acknowledgement: tcp.acknowledgement,
                    payload_len: tcp.payload.len(),
                });
            }
            segments
        }
    }

    impl<C, I> NetworkService<C, I>
    where
        C: Cpu + Clone,
        I: helios_netstack::NetworkInterface,
    {
        /// Installs static test IPv4/IPv6 interface addresses and an optional
        /// reachable neighbor entry, then publishes and syncs them across shards.
        pub(crate) fn configure_test_addresses(
            &self,
            ipv4: &[helios_netstack::Ipv4Cidr],
            ipv6: &[helios_netstack::Ipv6Cidr],
            neighbor: Option<(helios_netstack::IpAddress, [u8; 6])>,
        ) {
            {
                let mut shard = self.inner.state.shard_at(DEFAULT_SHARD_IDX).lock();
                for &cidr in ipv4 {
                    shard
                        .stack
                        .add_ipv4_address(cidr)
                        .expect("test IPv4 address should be accepted");
                }
                for &cidr in ipv6 {
                    shard
                        .stack
                        .add_ipv6_address(cidr)
                        .expect("test IPv6 address should be accepted");
                }
                if let Some((ip, mac)) = neighbor {
                    shard.stack.learn_neighbor(helios_netstack::NeighborEntry {
                        ip,
                        mac,
                        state: helios_netstack::NeighborState::Reachable,
                        updated_at: StackInstant::from_nanos(0),
                    });
                }
                self.inner.control.publish_from_shard(&shard);
            }
            self.synchronize_control_plane();
        }
    }
}

#[cfg(test)]
mod tests {
    /// The peer's hardware address in the frames these tests build.
    const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 2];

    use super::{
        DEFAULT_SHARD_IDX, RxFrameOwner, map_ipv4_cidr, rx_frame_owner, udp_configuration_error,
        udp_configuration_timeout,
    };
    use crate::{
        NetworkAdminBackend, NetworkErrorDetail, NetworkPortId, TcpError, TcpErrorKind,
        TcpStreamId, TcpWriteProgress,
    };
    use core::future::Future;
    use core::sync::atomic::AtomicU64;
    use core::time::Duration;
    use helios_netstack::{
        ArpOperation, ArpPacket, ETHERNET_FRAME_BYTES, EthernetFrame, EthernetProtocol,
        IcmpEchoKey, Icmpv4Packet, Icmpv6Packet, IpAddress, IpProtocol, Ipv4Address, Ipv4Cidr,
        Ipv4Packet, Ipv6Address, Ipv6Cidr, Ipv6Packet, MAX_OUTBOUND_FRAMES, NeighborEntry,
        NeighborState, StackConfig, StackError, StackInstant, StackSecret,
        TCP_RECEIVE_WINDOW_BYTES, TCP_TRANSMIT_BUFFER_BYTES, TcpEndpoint, TcpFlags, TcpHeader,
        TcpListenBacklog, TcpPacket, TransportChecksum, UdpEndpoint, UdpPacket, UdpPayload,
        UdpSocketBinding, internet_checksum,
    };

    use alloc::vec::Vec;
    use bytes::Bytes;
    use futures_lite::future::{block_on, poll_once};
    use helios_netstack::{
        DHCP_CLIENT_PORT, DHCP_SERVER_PORT, DhcpClient, DhcpMessageType, DhcpServerMessage,
        DhcpState, RxFrame,
    };

    use crate::test_support::{
        ManualClockCpu, RecordingNetworkInterface, RecordingSmpCpu, TestCpu, test_root_entropy,
    };

    use super::component::DnsQueryPair;
    use super::{
        AddressAttemptError, DhcpDnsServers, HandleSlab, NETWORK_BUSY_POLL_ROUNDS,
        NETWORK_TX_BATCH_FRAMES, NetworkIpAddress, NetworkPollBudget, NetworkPollProgress,
        NetworkPollScope, NetworkPollSource, NetworkPollState, NetworkPumpAction,
        NetworkPumpCadence, NetworkShard, ReplicaHandle, TcpListenerId, TcpReadProgress,
        UdpSocketId, icmp_echo_payload, limit_udp_datagram_bytes, map_ipv4_address, parse_ipv6,
        receive_pair_order,
    };

    fn ipv6_tcp_frame(
        source: Ipv6Address,
        destination: Ipv6Address,
        header: TcpHeader,
    ) -> ([u8; ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0; ETHERNET_FRAME_BYTES];
        let mut offset = EthernetFrame::encode_header(
            &mut frame,
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            EthernetProtocol::Ipv6,
        )
        .expect("test Ethernet header should fit");
        let tcp_start = offset + Ipv6Packet::HEADER_LEN;
        let tcp_len = TcpPacket::encode(
            &mut frame[tcp_start..],
            IpAddress::Ipv6(source),
            IpAddress::Ipv6(destination),
            header,
            &[],
            TransportChecksum::Software,
        )
        .expect("test TCP segment should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            IpProtocol::Tcp,
            tcp_len,
            64,
        )
        .expect("test IPv6 header should fit");
        (frame, offset + tcp_len)
    }

    fn ipv6_udp_frame(
        source: Ipv6Address,
        source_port: u16,
        destination: Ipv6Address,
        destination_port: u16,
        payload: &[u8],
    ) -> ([u8; ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0; ETHERNET_FRAME_BYTES];
        let mut offset = EthernetFrame::encode_header(
            &mut frame,
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            EthernetProtocol::Ipv6,
        )
        .expect("test Ethernet header should fit");
        let udp_start = offset + Ipv6Packet::HEADER_LEN;
        let udp_len = UdpPacket::encode(
            &mut frame[udp_start..],
            IpAddress::Ipv6(source),
            IpAddress::Ipv6(destination),
            source_port,
            destination_port,
            payload,
            TransportChecksum::Software,
        )
        .expect("test UDP datagram should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            IpProtocol::Udp,
            udp_len,
            64,
        )
        .expect("test IPv6 header should fit");
        (frame, offset + udp_len)
    }

    fn ipv6_packet_too_big_frame(
        router: Ipv6Address,
        local: Ipv6Address,
        quoted_frame: &[u8],
        mtu: u32,
    ) -> ([u8; ETHERNET_FRAME_BYTES], usize) {
        let ethernet =
            EthernetFrame::parse(quoted_frame).expect("quoted Ethernet frame should parse");
        let quoted = ethernet.payload;
        let mut frame = [0; ETHERNET_FRAME_BYTES];
        let icmp_len = Icmpv6Packet::PACKET_TOO_BIG_HEADER_LEN + quoted.len();
        let mut offset = EthernetFrame::encode_header(
            &mut frame,
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            EthernetProtocol::Ipv6,
        )
        .expect("test Ethernet header should fit");
        offset += Ipv6Packet::encode_header(
            &mut frame[offset..],
            router,
            local,
            IpProtocol::Icmpv6,
            icmp_len,
            64,
        )
        .expect("test IPv6 ICMPv6 header should fit");
        offset +=
            Icmpv6Packet::encode_packet_too_big(&mut frame[offset..], router, local, mtu, quoted)
                .expect("test ICMPv6 Packet Too Big should fit");
        (frame, offset)
    }

    fn ipv4_tcp_frame(
        source: Ipv4Address,
        destination: Ipv4Address,
        header: TcpHeader,
        payload: &[u8],
    ) -> ([u8; ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0; ETHERNET_FRAME_BYTES];
        let mut offset = EthernetFrame::encode_header(
            &mut frame,
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            EthernetProtocol::Ipv4,
        )
        .expect("test Ethernet header should fit");
        let tcp_start = offset + Ipv4Packet::MIN_HEADER_LEN;
        let tcp_len = TcpPacket::encode(
            &mut frame[tcp_start..],
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            header,
            payload,
            TransportChecksum::Software,
        )
        .expect("test TCP segment should fit");
        offset += Ipv4Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            IpProtocol::Tcp,
            tcp_len,
            1,
            64,
        )
        .expect("test IPv4 header should fit");
        (frame, offset + tcp_len)
    }

    fn ipv4_udp_frame(
        source: Ipv4Address,
        source_port: u16,
        destination: Ipv4Address,
        destination_port: u16,
        payload: &[u8],
    ) -> ([u8; ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0; ETHERNET_FRAME_BYTES];
        let mut offset = EthernetFrame::encode_header(
            &mut frame,
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            EthernetProtocol::Ipv4,
        )
        .expect("test Ethernet header should fit");
        let udp_start = offset + Ipv4Packet::MIN_HEADER_LEN;
        let udp_len = UdpPacket::encode(
            &mut frame[udp_start..],
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            source_port,
            destination_port,
            payload,
            TransportChecksum::Software,
        )
        .expect("test UDP datagram should fit");
        offset += Ipv4Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            IpProtocol::Udp,
            udp_len,
            1,
            64,
        )
        .expect("test IPv4 header should fit");
        (frame, offset + udp_len)
    }

    #[test]
    fn handle_slab_reuses_removed_slot() {
        let mut slab = HandleSlab::<u32, 3>::new();

        assert_eq!(slab.insert(10), 0);
        assert_eq!(slab.insert(20), 1);
        assert_eq!(slab.insert(30), 2);
        assert_eq!(slab.remove(1), Some(20));
        assert_eq!(slab.insert(40), 1);
        assert_eq!(slab.get(1), Some(&40));
    }

    #[test]
    #[should_panic(expected = "network handle slab is full")]
    fn handle_slab_panics_when_full() {
        let mut slab = HandleSlab::<u32, 1>::new();
        assert_eq!(slab.insert(10), 0);
        let _ = slab.insert(20);
    }

    #[test]
    fn udp_datagram_limit_copies_only_at_outer_api_boundary() {
        let bytes = UdpPayload::copy_from_slice(b"abcdef");

        let limited = limit_udp_datagram_bytes(bytes, 3);

        assert_eq!(limited.as_ref(), b"abc");
    }

    fn test_stack_config() -> StackConfig {
        StackConfig::new(
            [0x02, 0, 0, 0, 0, 1],
            ETHERNET_FRAME_BYTES,
            StackSecret::from_bytes([0x5a; StackSecret::BYTES]),
        )
        .with_rx_budget(8)
    }

    /// The first datagram slot a replicated bind may take: the DHCP
    /// client owns everything below it on every shard.
    const FIRST_TEST_UDP_SLOT: usize = super::INTERNAL_UDP_RESERVED_SLOTS;
    /// Listeners reserve nothing, so their first slot is zero.
    const FIRST_TEST_LISTENER_SLOT: usize = 0;

    /// A received frame the device reported no hash for, which is what
    /// every backend without `HASH_REPORT` delivers.
    fn unhashed(bytes: &[u8]) -> RxFrame {
        RxFrame::new(Bytes::copy_from_slice(bytes))
    }

    /// The one shard a frame belongs to. A frame the whole node owns has
    /// no single shard, and asking for it is a test's mistake.
    fn owning_shard(frame: &RxFrame, shard_count: usize) -> usize {
        match super::rx_frame_owner(frame, shard_count) {
            super::RxFrameOwner::Shard(shard_idx) => shard_idx,
            super::RxFrameOwner::ResolutionAnswer => {
                panic!("a Neighbor Advertisement has no single owning shard")
            }
        }
    }

    fn test_network_shard() -> NetworkShard {
        NetworkShard::new(test_stack_config(), 1, 0, 1, test_root_entropy())
    }

    /// Installs one shard's replica of a bound datagram socket and
    /// returns the id that names it, the way `execute_udp_bind` does
    /// for the whole set.
    fn bind_udp(shard: &mut NetworkShard, slot: usize, local_port: u16) -> UdpSocketId {
        shard
            .install_udp_bind(
                slot,
                NetworkIpAddress::Ipv4(crate::Ipv4Address::new([0, 0, 0, 0])),
                local_port,
            )
            .expect("test UDP socket should bind");
        UdpSocketId(ReplicaHandle::new(slot).get())
    }

    /// The same for a listener.
    fn listen_tcp(
        shard: &mut NetworkShard,
        slot: usize,
        local_address: NetworkIpAddress,
        local_port: u16,
        backlog: TcpListenBacklog,
    ) -> TcpListenerId {
        shard
            .install_tcp_listener(
                slot,
                local_address,
                local_port,
                backlog,
                helios_netstack::DEFAULT_HOP_LIMIT,
            )
            .expect("test TCP listener should bind");
        TcpListenerId(ReplicaHandle::new(slot).get())
    }

    /// A restored machine may be on another network, so a client that
    /// holds a lease asks the link to confirm it (INIT-REBOOT) and keeps
    /// the address while it waits; one with no lease has an exchange of
    /// its own under way and is left alone.
    #[test]
    fn a_restored_machine_asks_the_link_to_confirm_its_lease() {
        let mut shard = test_network_shard();
        assert!(
            !shard.begin_lease_revalidation(9, StackInstant::from_nanos(SECOND)),
            "a client still in INIT has no lease to confirm"
        );
        assert_eq!(shard.dhcp.state(), DhcpState::Init);
        let own_exchange = shard.dhcp.transaction_id();
        drive_dhcp_ok(&mut shard, SECOND);
        assert_eq!(shard.dhcp.state(), DhcpState::Selecting);
        assert!(
            !shard.begin_lease_revalidation(9, StackInstant::from_nanos(SECOND)),
            "a client mid-DISCOVER has no lease to confirm"
        );
        assert_eq!(shard.dhcp.state(), DhcpState::Selecting);
        assert_eq!(shard.dhcp.transaction_id(), own_exchange);

        let mut shard = dhcp_bound_shard();
        let start = 100 * SECOND;
        assert!(shard.begin_lease_revalidation(9, StackInstant::from_nanos(start)));
        assert_eq!(shard.dhcp.state(), DhcpState::Rebooting);
        assert_eq!(shard.dhcp.transaction_id(), 9);
        assert!(
            !drive_dhcp_ok(&mut shard, start),
            "a question about the lease changes nothing yet"
        );
        assert_eq!(
            shard.stack.ipv4_addresses().count(),
            1,
            "the address stays in use until the link answers"
        );
        let frames = drain_outbound(&mut shard);
        let (destination, port, payload) = dhcp_datagram(
            frames
                .last()
                .expect("a DHCP REQUEST frame should be queued"),
        );
        assert_eq!(destination, Ipv4Address::BROADCAST);
        assert_eq!(port, DHCP_SERVER_PORT);
        // The requested-IP option (50) names the held address.
        assert!(
            payload
                .windows(6)
                .any(|option| option == [50, 4, 192, 0, 2, 10])
        );
    }

    /// A link that never confirms the lease leaves the client no reason
    /// to trust it: after the attempts the shard takes the address, the
    /// route and the resolvers off the interface, and asks for a new
    /// lease.
    #[test]
    fn an_unconfirmed_lease_is_taken_off_the_interface() {
        let mut shard = dhcp_bound_shard();
        let start = 100 * SECOND;
        assert!(shard.begin_lease_revalidation(9, StackInstant::from_nanos(start)));

        for attempt in 0..4 {
            assert!(!drive_dhcp_ok(&mut shard, start + attempt * SECOND));
            assert_eq!(shard.stack.ipv4_addresses().count(), 1);
        }
        drain_outbound(&mut shard);

        assert!(
            drive_dhcp_ok(&mut shard, start + 4 * SECOND),
            "the lease ended"
        );

        assert_eq!(shard.stack.ipv4_addresses().count(), 0);
        assert!(!has_default_route(&shard));
        assert!(shard.dns_servers.is_empty());
        assert_eq!(shard.dhcp.state(), DhcpState::Selecting);
        let frames = drain_outbound(&mut shard);
        let (destination, port, _) = dhcp_datagram(
            frames
                .last()
                .expect("a DHCP DISCOVER frame should be queued"),
        );
        assert_eq!(destination, Ipv4Address::BROADCAST);
        assert_eq!(port, DHCP_SERVER_PORT);
    }

    /// A server on the new link may confirm another address than the one
    /// the machine held: the shard swaps the old one for it.
    #[test]
    fn a_confirmation_that_names_another_address_replaces_the_one_held() {
        let mut shard = dhcp_bound_shard();
        let start = 100 * SECOND;
        assert!(shard.begin_lease_revalidation(9, StackInstant::from_nanos(start)));
        drive_dhcp_ok(&mut shard, start);
        drain_outbound(&mut shard);
        let moved = Ipv4Address::new([192, 0, 2, 77]);
        let mut ack = dhcp_reply(&shard.dhcp, DhcpMessageType::Ack);
        ack.your_ip = moved;
        deliver_dhcp(&mut shard, &ack, start + SECOND);

        assert!(drive_dhcp_ok(&mut shard, start + SECOND));

        assert_eq!(shard.dhcp.state(), DhcpState::Bound);
        assert_eq!(shard.stack.ipv4_addresses().count(), 1);
        assert_eq!(
            shard.stack.primary_ipv4_address(),
            Some(Ipv4Cidr::new(moved, 24))
        );
    }

    /// A link that comes back is not the link that went away: the lease,
    /// the routes it pointed at and the resolvers that came with it are
    /// all stale, and nothing would ask the new link for an address
    /// unless the client is put back at the start.
    #[test]
    fn a_link_bounce_restarts_interface_configuration() {
        let mut shard = dhcp_bound_shard();
        assert_eq!(shard.dhcp.state(), DhcpState::Bound);

        shard.restart_link_configuration(9);

        assert_eq!(shard.dhcp.state(), DhcpState::Init);
        assert_eq!(shard.dhcp.transaction_id(), 9);
        assert_eq!(shard.stack.ipv4_addresses().count(), 0);
        assert!(shard.stack.routes().iter().next().is_none());
        assert!(shard.dns_servers.is_empty());

        // With the client back at Init the next configuration round
        // sends a fresh DISCOVER for the new link.
        drive_dhcp_ok(&mut shard, 1);
        assert_eq!(shard.dhcp.state(), DhcpState::Selecting);
        let frames = drain_outbound(&mut shard);
        let (destination, port, _) = dhcp_datagram(
            frames
                .last()
                .expect("a DHCP DISCOVER frame should be queued"),
        );
        assert_eq!(destination, Ipv4Address::BROADCAST);
        assert_eq!(port, DHCP_SERVER_PORT);
    }

    const SECOND: u64 = 1_000_000_000;
    const DHCP_SERVER: Ipv4Address = Ipv4Address::new([192, 0, 2, 1]);
    const DHCP_LEASED: Ipv4Address = Ipv4Address::new([192, 0, 2, 10]);
    const DHCP_ROUTER: Ipv4Address = Ipv4Address::new([192, 0, 2, 254]);
    const DHCP_LEASE_SECONDS: u32 = 3600;

    /// What `client`'s server would send back in `message_type`: a
    /// 24-bit lease of [`DHCP_LEASED`] with a router and a resolver
    /// for [`DHCP_LEASE_SECONDS`].
    fn dhcp_reply(client: &DhcpClient, message_type: DhcpMessageType) -> DhcpServerMessage {
        let mut dns_servers = DhcpDnsServers::new();
        dns_servers.push(DHCP_SERVER);
        DhcpServerMessage {
            message_type,
            transaction_id: client.transaction_id(),
            client_mac: test_stack_config().mac,
            your_ip: DHCP_LEASED,
            server_identifier: Some(DHCP_SERVER),
            subnet_mask: Some(Ipv4Address::new([255, 255, 255, 0])),
            router: Some(DHCP_ROUTER),
            dns_servers,
            lease_seconds: Some(DHCP_LEASE_SECONDS),
            renewal_seconds: None,
            rebinding_seconds: None,
        }
    }

    /// Puts a server's reply in the DHCP client's socket the way the
    /// receive path does: a broadcast datagram to port 68.
    fn deliver_dhcp(shard: &mut NetworkShard, message: &DhcpServerMessage, now: u64) {
        let mut payload = [0u8; 548];
        let len = message
            .encode(&mut payload)
            .expect("a DHCP reply should fit a datagram");
        let (frame, frame_len) = ipv4_udp_frame(
            DHCP_SERVER,
            DHCP_SERVER_PORT,
            Ipv4Address::BROADCAST,
            DHCP_CLIENT_PORT,
            &payload[..len],
        );
        shard
            .stack
            .receive_frame(&frame[..frame_len], StackInstant::from_nanos(now))
            .expect("a DHCP reply should be handled");
    }

    fn drain_outbound(shard: &mut NetworkShard) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        while let Some(frame) = shard.stack.take_outbound() {
            frames.push(frame.as_slice().to_vec());
        }
        frames
    }

    /// The destination address, the destination port and the payload of
    /// the IPv4 UDP datagram a frame carries.
    fn dhcp_datagram(frame: &[u8]) -> (Ipv4Address, u16, Vec<u8>) {
        let ethernet = EthernetFrame::parse(frame).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        let udp = UdpPacket::parse(ipv4.payload).expect("UDP datagram should parse");
        (ipv4.destination, udp.destination_port, udp.payload.to_vec())
    }

    /// Drives the shard's DHCP client at `now` nanoseconds, a drive that
    /// must not fail, and reports whether it changed the lease.
    fn drive_dhcp_ok(shard: &mut NetworkShard, now: u64) -> bool {
        let drive = shard.drive_dhcp(StackInstant::from_nanos(now));
        drive.result.expect("the DHCP drive should not fail");
        drive.lease_changed
    }

    /// Runs the shard's DHCP client through DISCOVER, OFFER and REQUEST
    /// at `start` nanoseconds, and leaves it waiting for the ACK.
    fn dhcp_offered(shard: &mut NetworkShard, start: u64) {
        assert!(!drive_dhcp_ok(shard, start), "DISCOVER changes no lease");
        let offer = dhcp_reply(&shard.dhcp, DhcpMessageType::Offer);
        deliver_dhcp(shard, &offer, start);
        assert!(!drive_dhcp_ok(shard, start), "REQUEST changes no lease");
        assert_eq!(shard.dhcp.state(), DhcpState::Requesting);
        drain_outbound(shard);
    }

    /// Runs the shard's DHCP client through DISCOVER, OFFER, REQUEST
    /// and ACK, the exchange starting at `start` nanoseconds.
    fn dhcp_exchange(shard: &mut NetworkShard, start: u64) {
        dhcp_offered(shard, start);
        let ack = dhcp_reply(&shard.dhcp, DhcpMessageType::Ack);
        deliver_dhcp(shard, &ack, start);
        assert!(
            drive_dhcp_ok(shard, start),
            "an installed lease is a change to the lease"
        );
        drain_outbound(shard);
    }

    /// A shard whose client holds a one hour lease from `0 s`.
    fn dhcp_bound_shard() -> NetworkShard {
        let mut shard = test_network_shard();
        dhcp_exchange(&mut shard, 0);
        assert_eq!(shard.dhcp.state(), DhcpState::Bound);
        assert_eq!(
            shard.stack.primary_ipv4_address(),
            Some(Ipv4Cidr::new(DHCP_LEASED, 24))
        );
        shard
    }

    fn has_default_route(shard: &NetworkShard) -> bool {
        shard
            .stack
            .routes()
            .iter()
            .any(|route| route.gateway.is_some())
    }

    /// RFC 2131 §4.4.5: at T1, half the lease, the client asks the
    /// server it leased from to renew, and the address stays configured
    /// while it waits and after the ACK.
    #[test]
    fn a_lease_is_renewed_at_t1() {
        let mut shard = dhcp_bound_shard();

        assert!(!drive_dhcp_ok(&mut shard, 1799 * SECOND));
        assert_eq!(shard.dhcp.state(), DhcpState::Bound);
        assert!(drain_outbound(&mut shard).is_empty());

        assert!(!drive_dhcp_ok(&mut shard, 1800 * SECOND));
        assert_eq!(shard.dhcp.state(), DhcpState::Renewing);
        assert_eq!(shard.stack.ipv4_addresses().count(), 1);
        // The REQUEST is unicast to the server, whose hardware address
        // this shard has not learned, so what left is the ARP request
        // for it; the client asks again a second later rather than a
        // minute.
        let frames = drain_outbound(&mut shard);
        let ethernet = EthernetFrame::parse(&frames[0]).expect("Ethernet frame should parse");
        assert_eq!(ethernet.protocol, EthernetProtocol::Arp);
        assert_eq!(
            shard.dhcp.next_deadline(),
            Some(StackInstant::from_nanos(1801 * SECOND))
        );

        let ack = dhcp_reply(&shard.dhcp, DhcpMessageType::Ack);
        deliver_dhcp(&mut shard, &ack, 1801 * SECOND);
        assert!(drive_dhcp_ok(&mut shard, 1801 * SECOND));
        assert_eq!(shard.dhcp.state(), DhcpState::Bound);
        // The renewed lease runs from the request at T1 (RFC 2131 §4.4.1).
        assert_eq!(
            shard.dhcp.lease().and_then(|lease| lease.expires_at),
            Some(StackInstant::from_nanos((1800 + 3600) * SECOND))
        );
        assert_eq!(shard.stack.ipv4_addresses().count(), 1);
    }

    /// RFC 2131 §4.4.5: at T2, seven eighths of the lease, the client
    /// asks every server by broadcast, with its address in `ciaddr`.
    #[test]
    fn a_lease_is_rebound_at_t2() {
        let mut shard = dhcp_bound_shard();
        drive_dhcp_ok(&mut shard, 1800 * SECOND);
        drain_outbound(&mut shard);

        assert!(!drive_dhcp_ok(&mut shard, 3150 * SECOND));

        assert_eq!(shard.dhcp.state(), DhcpState::Rebinding);
        let frames = drain_outbound(&mut shard);
        let (destination, port, payload) =
            dhcp_datagram(frames.last().expect("a REQUEST should be queued"));
        assert_eq!(destination, Ipv4Address::BROADCAST);
        assert_eq!(port, DHCP_SERVER_PORT);
        // `ciaddr` is the fourth word of the BOOTP header.
        assert_eq!(&payload[12..16], &DHCP_LEASED.octets());
        assert_eq!(shard.stack.ipv4_addresses().count(), 1);
    }

    /// RFC 2131 §4.4.5: a lease nobody renewed is given up at its
    /// expiry, with the router and the resolvers that came with it,
    /// and the client starts over from DISCOVER.
    #[test]
    fn an_expired_lease_is_removed() {
        let mut shard = dhcp_bound_shard();
        drive_dhcp_ok(&mut shard, 1800 * SECOND);
        drive_dhcp_ok(&mut shard, 3150 * SECOND);
        drain_outbound(&mut shard);
        assert!(has_default_route(&shard));
        assert!(!shard.dns_servers.is_empty());

        let changed = drive_dhcp_ok(&mut shard, 3600 * SECOND);

        assert!(changed);
        assert_eq!(shard.stack.ipv4_addresses().count(), 0);
        assert!(!has_default_route(&shard));
        assert!(shard.dns_servers.is_empty());
        assert_eq!(shard.dhcp.state(), DhcpState::Selecting);
        let frames = drain_outbound(&mut shard);
        let (destination, port, _) =
            dhcp_datagram(frames.last().expect("a DISCOVER should be queued"));
        assert_eq!(destination, Ipv4Address::BROADCAST);
        assert_eq!(port, DHCP_SERVER_PORT);
    }

    /// An ACK that carries no subnet mask is neither an error for
    /// whoever waits on an address nor a lease declined: the prefix is
    /// the one the address class names, 24 bits for 192.0.2.10
    /// (RFC 791 §3.2), and the interface is configured with it.
    #[test]
    fn an_ack_without_a_subnet_mask_configures_the_class_prefix() {
        let mut shard = test_network_shard();
        dhcp_offered(&mut shard, 0);
        let mut ack = dhcp_reply(&shard.dhcp, DhcpMessageType::Ack);
        ack.subnet_mask = None;
        deliver_dhcp(&mut shard, &ack, 0);

        let changed = drive_dhcp_ok(&mut shard, 0);

        assert!(changed);
        assert_eq!(shard.dhcp.state(), DhcpState::Bound);
        assert_eq!(
            shard.stack.primary_ipv4_address(),
            Some(Ipv4Cidr::new(DHCP_LEASED, 24))
        );
        assert!(has_default_route(&shard));
        assert!(drain_outbound(&mut shard).is_empty());
    }

    /// A lease the shard has no room for is not left bound in the
    /// client with nothing on the interface: the drive reports the
    /// failure and the change, keeps the addresses that were there, and
    /// the client starts over after its backoff.
    #[test]
    fn a_lease_the_shard_cannot_install_sends_the_client_back_to_init() {
        let mut shard = test_network_shard();
        let mut statics = 0;
        while shard
            .stack
            .add_ipv4_address(Ipv4Cidr::new(
                Ipv4Address::new([198, 51, 100, statics + 1]),
                32,
            ))
            .is_ok()
        {
            statics += 1;
        }
        dhcp_offered(&mut shard, 0);
        let ack = dhcp_reply(&shard.dhcp, DhcpMessageType::Ack);
        deliver_dhcp(&mut shard, &ack, 0);

        let drive = shard.drive_dhcp(StackInstant::from_nanos(0));

        assert!(matches!(
            drive.result,
            Err(crate::NetworkControlError::InvalidAddress)
        ));
        assert!(drive.lease_changed);
        assert_eq!(shard.dhcp.state(), DhcpState::Init);
        assert_eq!(shard.dhcp.lease(), None);
        assert_eq!(
            shard.dhcp.next_deadline(),
            Some(StackInstant::from_nanos(10 * SECOND))
        );
        assert_eq!(shard.stack.ipv4_addresses().count(), usize::from(statics));
        assert!(
            shard
                .stack
                .ipv4_addresses()
                .all(|address| address.address() != DHCP_LEASED)
        );
        assert!(!has_default_route(&shard));
        assert!(shard.dns_servers.is_empty());
        assert!(drain_outbound(&mut shard).is_empty());
    }

    /// A drive that took a NAK's lease off the shard and then could not
    /// queue the DISCOVER that follows still reports the removal, or the
    /// control plane would keep the refused address and the next sync
    /// would put it back.
    #[test]
    fn a_lease_change_is_reported_when_a_later_step_of_the_drive_fails() {
        let now = 1800 * SECOND;
        let mut shard = dhcp_bound_shard();
        drive_dhcp_ok(&mut shard, now);
        drain_outbound(&mut shard);
        let nak = dhcp_reply(&shard.dhcp, DhcpMessageType::Nak);
        deliver_dhcp(&mut shard, &nak, now);
        let filled = (0..=MAX_OUTBOUND_FRAMES).any(|_| {
            shard
                .stack
                .send_udp_ipv4_from(
                    Ipv4Address::UNSPECIFIED,
                    Ipv4Address::BROADCAST,
                    super::UdpEgress {
                        source_port: DHCP_CLIENT_PORT,
                        destination_port: DHCP_SERVER_PORT,
                        payload: b"filler",
                        hop_limit: super::DEFAULT_HOP_LIMIT,
                    },
                    0,
                    StackInstant::from_nanos(now),
                )
                .is_err()
        });
        assert!(filled, "the outbound queue should fill");

        let drive = shard.drive_dhcp(StackInstant::from_nanos(now));

        assert!(matches!(
            drive.result,
            Err(crate::NetworkControlError::BackendFault)
        ));
        assert!(drive.lease_changed);
        assert_eq!(shard.stack.ipv4_addresses().count(), 0);
        assert!(!has_default_route(&shard));
        // The client moved on, and its DISCOVER is due again a second on.
        assert_eq!(shard.dhcp.state(), DhcpState::Selecting);
        assert_eq!(
            shard.dhcp.next_deadline(),
            Some(StackInstant::from_nanos(now + SECOND))
        );
    }

    /// The service over a clock the test moves, with its DHCP client
    /// bound to a one hour lease at `0 s`, and the control plane told.
    fn dhcp_bound_service() -> (
        super::NetworkService<ManualClockCpu, RecordingNetworkInterface>,
        ManualClockCpu,
    ) {
        let cpu = ManualClockCpu::new();
        let service = super::NetworkService::new(
            cpu.clone(),
            crate::test_support::single_node_pool(1),
            crate::test_support::test_profile_sink(),
            crate::test_support::test_uptime_clock(),
            crate::test_support::test_timer(cpu.clone()),
            RecordingNetworkInterface::new(1),
            test_root_entropy(),
        );
        {
            let mut shard = service.inner.state.shard_for_default().lock();
            dhcp_exchange(&mut shard, 0);
            service.inner.control.publish_from_shard(&shard);
        }
        service.synchronize_control_plane();
        assert_eq!(
            service.inner.control.list_ipv4_addresses().len(),
            1,
            "the control plane learned the lease"
        );
        (service, cpu)
    }

    /// The regression this change is for: a NAK removed the address from
    /// the default shard alone, the control plane kept it, and the next
    /// synchronisation put it back on every shard.
    #[test]
    fn a_nak_while_renewing_leaves_no_shard_holding_the_address_after_a_sync() {
        let (service, cpu) = dhcp_bound_service();
        // A second shard, which an earlier sync gave the lease.
        let mut other = test_network_shard();
        let other_generation = AtomicU64::new(0);
        service
            .inner
            .control
            .synchronize_locked_shard(&mut other, &other_generation);
        assert_eq!(other.stack.ipv4_addresses().count(), 1);

        cpu.advance(1800 * SECOND);
        service.drive_interface_configuration();
        {
            let mut shard = service.inner.state.shard_for_default().lock();
            assert_eq!(shard.dhcp.state(), DhcpState::Renewing);
            let nak = dhcp_reply(&shard.dhcp, DhcpMessageType::Nak);
            deliver_dhcp(&mut shard, &nak, 1800 * SECOND);
        }
        service.drive_interface_configuration();
        service.synchronize_control_plane();
        // The poll round runs the sync again, and it has nothing to
        // put back.
        service.synchronize_control_plane();
        service
            .inner
            .control
            .synchronize_locked_shard(&mut other, &other_generation);

        assert!(service.inner.control.list_ipv4_addresses().is_empty());
        service.inner.state.for_each(|shard| {
            assert_eq!(shard.stack.ipv4_addresses().count(), 0);
            assert!(!has_default_route(shard));
            assert!(shard.dns_servers.is_empty());
        });
        assert_eq!(other.stack.ipv4_addresses().count(), 0);
        assert!(!has_default_route(&other));
        let shard = service.inner.state.shard_for_default().lock();
        assert_eq!(shard.dhcp.state(), DhcpState::Selecting);
    }

    /// A lease that expires leaves the control plane the same way.
    #[test]
    fn an_expired_lease_leaves_the_control_plane() {
        let (service, cpu) = dhcp_bound_service();

        cpu.advance(3600 * SECOND);
        service.drive_interface_configuration();
        service.synchronize_control_plane();

        assert!(service.inner.control.list_ipv4_addresses().is_empty());
        service.inner.state.for_each(|shard| {
            assert_eq!(shard.stack.ipv4_addresses().count(), 0);
            assert!(!has_default_route(shard));
        });
    }

    /// The pump's park ends when the DHCP client is next due, not a
    /// second later than a lease deadline and not on a timer nothing
    /// needs.
    #[test]
    fn the_configuration_wait_follows_the_dhcp_deadline() {
        let (service, cpu) = dhcp_bound_service();

        // T1 is half an hour away and the bound is the poll interval
        // that covers router solicitation.
        assert_eq!(
            service.configuration_wait(),
            core::time::Duration::from_nanos(super::CONFIGURATION_POLL_NANOS)
        );

        cpu.advance(1800 * SECOND - 250_000_000);
        assert_eq!(
            service.configuration_wait(),
            core::time::Duration::from_millis(250)
        );
    }

    #[test]
    fn parse_ipv6_accepts_compressed_numeric_hosts() {
        assert_eq!(
            parse_ipv6("2001:db8::1")
                .expect("compressed IPv6 address should parse")
                .octets(),
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert!(parse_ipv6("2001:db8:::1").is_none());
    }

    #[test]
    fn tcp_connect_to_ipv6_destination_uses_ipv6_source_address() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let remote = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        state.stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(remote),
            mac: [0x02, 0, 0, 0, 0, 2],
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });

        state
            .start_tcp_connect(
                IpAddress::Ipv6(local),
                IpAddress::Ipv6(remote),
                443,
                49_152,
                helios_netstack::DEFAULT_HOP_LIMIT,
                StackInstant::from_nanos(0),
            )
            .expect("IPv6 TCP connect should allocate a socket");
        state
            .stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("IPv6 TCP SYN should be queued");

        let frame = state
            .stack
            .take_outbound()
            .expect("IPv6 SYN frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        let tcp = TcpPacket::parse(ipv6.payload).expect("TCP packet should parse");
        assert_eq!(ipv6.source, local);
        assert_eq!(ipv6.destination, remote);
        assert_eq!(tcp.destination_port, 443);
        assert!(tcp.flags.contains(TcpFlags::SYN));
    }

    /// The IPv6 half of the QEMU user-networking failure in issue #36:
    /// slirp answers an IPv6 SYN with a RST on an IPv6-less host. The
    /// resulting error has to classify as address-specific, or the
    /// connect walk would report it instead of trying the A record.
    #[test]
    fn refused_ipv6_connect_reports_an_address_specific_error() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let remote = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        state.stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(remote),
            mac: [0x02, 0, 0, 0, 0, 2],
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let stream = state
            .start_tcp_connect(
                IpAddress::Ipv6(local),
                IpAddress::Ipv6(remote),
                443,
                49_152,
                helios_netstack::DEFAULT_HOP_LIMIT,
                StackInstant::from_nanos(0),
            )
            .expect("IPv6 TCP connect should allocate a socket");
        state
            .stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("IPv6 TCP SYN should be queued");
        let frame = state
            .stack
            .take_outbound()
            .expect("IPv6 SYN frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        let syn = TcpPacket::parse(ipv6.payload).expect("TCP packet should parse");

        let (reset, reset_len) = ipv6_tcp_frame(
            remote,
            local,
            TcpHeader {
                source_port: 443,
                destination_port: syn.source_port,
                sequence: 0,
                acknowledgement: syn.sequence.wrapping_add(1),
                flags: TcpFlags::RST.union(TcpFlags::ACK),
                window_size: 0,
            },
        );
        state
            .stack
            .receive_frame(&reset[..reset_len], StackInstant::from_nanos(2))
            .expect("IPv6 RST should be accepted");

        let error = state
            .poll_tcp_connect(stream)
            .expect_err("a refused connect should fail");
        assert_eq!(
            error.detail,
            crate::NetworkErrorDetail::TcpClosedDuringConnect
        );
        assert!(
            AddressAttemptError::is_address_specific(&error),
            "a refused candidate must fall through to the next resolved address"
        );
    }

    /// Issue #116: a connection the peer resets has to fail the read
    /// that is waiting on it, not sit in the read loop until the
    /// deadline turns a reset into a reported timeout.
    #[test]
    fn read_on_a_reset_connection_fails_with_connection_reset() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let remote = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        state.stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(remote),
            mac: [0x02, 0, 0, 0, 0, 2],
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let stream = state
            .start_tcp_connect(
                IpAddress::Ipv6(local),
                IpAddress::Ipv6(remote),
                443,
                49_152,
                helios_netstack::DEFAULT_HOP_LIMIT,
                StackInstant::from_nanos(0),
            )
            .expect("IPv6 TCP connect should allocate a socket");
        state
            .stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("IPv6 TCP SYN should be queued");
        let frame = state
            .stack
            .take_outbound()
            .expect("IPv6 SYN frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        let syn = TcpPacket::parse(ipv6.payload).expect("TCP packet should parse");

        let (syn_ack, syn_ack_len) = ipv6_tcp_frame(
            remote,
            local,
            TcpHeader {
                source_port: 443,
                destination_port: syn.source_port,
                sequence: 100,
                acknowledgement: syn.sequence.wrapping_add(1),
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
        );
        state
            .stack
            .receive_frame(&syn_ack[..syn_ack_len], StackInstant::from_nanos(2))
            .expect("IPv6 SYN-ACK should establish the stream");

        let (reset, reset_len) = ipv6_tcp_frame(
            remote,
            local,
            TcpHeader {
                source_port: 443,
                destination_port: syn.source_port,
                sequence: 101,
                acknowledgement: syn.sequence.wrapping_add(1),
                flags: TcpFlags::RST.union(TcpFlags::ACK),
                window_size: 0,
            },
        );
        state
            .stack
            .receive_frame(&reset[..reset_len], StackInstant::from_nanos(3))
            .expect("an in-window RST should be accepted");

        let Err(error) = state.poll_tcp_read(stream, 8, StackInstant::from_nanos(4)) else {
            panic!("a read on a reset connection must not report progress");
        };
        assert_eq!(error.kind, crate::TcpErrorKind::ConnectionReset);
        assert_eq!(error.detail, crate::NetworkErrorDetail::TcpConnectionReset);
    }

    /// Builds the ICMPv4 echo reply a host would send back for
    /// `request`, so the test drives the same bytes the wire would.
    fn ipv4_echo_reply_frame(
        source: Ipv4Address,
        destination: Ipv4Address,
        identifier: u16,
        sequence: u16,
        payload: &[u8],
    ) -> ([u8; ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0; ETHERNET_FRAME_BYTES];
        let mut offset = EthernetFrame::encode_header(
            &mut frame,
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            EthernetProtocol::Ipv4,
        )
        .expect("test Ethernet header should fit");
        let icmp_len = Icmpv4Packet::HEADER_LEN + payload.len();
        offset += Ipv4Packet::encode_header(
            &mut frame[offset..],
            source,
            destination,
            IpProtocol::Icmp,
            icmp_len,
            1,
            64,
        )
        .expect("test IPv4 header should fit");
        // RFC 792 echo reply: type 0, code 0, then the identifier,
        // sequence and echoed data the request carried.
        let icmp = &mut frame[offset..offset + icmp_len];
        icmp.fill(0);
        icmp[4..6].copy_from_slice(&identifier.to_be_bytes());
        icmp[6..8].copy_from_slice(&sequence.to_be_bytes());
        icmp[Icmpv4Packet::HEADER_LEN..].copy_from_slice(payload);
        let checksum = internet_checksum(icmp);
        icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
        (frame, offset + icmp_len)
    }

    /// The core of issue #38: a ping has to put an echo request on the
    /// wire, and the reply that answers it has to be claimable by the
    /// identifier and sequence the request carried.
    #[test]
    fn icmp_echo_request_is_transmitted_and_its_reply_is_claimed() {
        let local = Ipv4Address::new([10, 0, 2, 15]);
        let remote = Ipv4Address::new([10, 0, 2, 2]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        state.stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(remote),
            mac: [0x02, 0, 0, 0, 0, 2],
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let key = IcmpEchoKey {
            destination: IpAddress::Ipv4(remote),
            identifier: state.draw_icmp_echo_identifier(),
            sequence: 1,
        };
        let payload = icmp_echo_payload();

        assert!(
            state
                .send_icmp_echo_request(key, &payload, StackInstant::from_nanos(1))
                .expect("the echo request should queue"),
            "a resolved neighbour puts the request on the wire immediately"
        );

        let frame = state
            .stack
            .take_outbound()
            .expect("an echo request frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
        assert_eq!(ipv4.source, local);
        assert_eq!(ipv4.destination, remote);
        assert_eq!(ipv4.protocol, IpProtocol::Icmp);
        let request = match Icmpv4Packet::parse(ipv4.payload) {
            Some(Icmpv4Packet::EchoRequest(echo)) => echo,
            other => panic!("expected an ICMPv4 echo request, got {other:?}"),
        };
        assert_eq!(request.identifier, key.identifier);
        assert_eq!(request.sequence, key.sequence);
        assert_eq!(request.payload, payload.as_slice());

        assert!(
            state.take_icmp_echo_reply(key).is_none(),
            "no reply has arrived yet"
        );

        let (reply_frame, reply_len) =
            ipv4_echo_reply_frame(remote, local, key.identifier, key.sequence, request.payload);
        state
            .stack
            .receive_frame(&reply_frame[..reply_len], StackInstant::from_nanos(2))
            .expect("the echo reply should be accepted");

        let reply = state
            .take_icmp_echo_reply(key)
            .expect("the matching echo reply should be claimable");
        assert_eq!(reply.key, key);
        assert_eq!(usize::from(reply.payload_bytes), payload.len());
        assert!(
            state.take_icmp_echo_reply(key).is_none(),
            "a claimed reply is consumed"
        );
    }

    /// A reply whose identifier or sequence belongs to some other
    /// exchange must not satisfy this one, or a stale answer would be
    /// reported as this ping's round-trip time.
    #[test]
    fn icmp_echo_reply_with_another_key_is_not_claimed() {
        let local = Ipv4Address::new([10, 0, 2, 15]);
        let remote = Ipv4Address::new([10, 0, 2, 2]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        state.stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(remote),
            mac: [0x02, 0, 0, 0, 0, 2],
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let key = IcmpEchoKey {
            destination: IpAddress::Ipv4(remote),
            identifier: 0x4242,
            sequence: 1,
        };
        let payload = icmp_echo_payload();
        state
            .send_icmp_echo_request(key, &payload, StackInstant::from_nanos(1))
            .expect("the echo request should queue");
        let _ = state.stack.take_outbound();

        for (identifier, sequence) in [
            (key.identifier.wrapping_add(1), key.sequence),
            (key.identifier, key.sequence.wrapping_add(1)),
        ] {
            let (frame, len) = ipv4_echo_reply_frame(remote, local, identifier, sequence, &payload);
            state
                .stack
                .receive_frame(&frame[..len], StackInstant::from_nanos(2))
                .expect("the echo reply should be accepted");
        }

        assert!(
            state.take_icmp_echo_reply(key).is_none(),
            "a reply for another exchange must not answer this one"
        );
    }

    /// IPv6 targets take the ICMPv6 path with an IPv6 source address,
    /// which is what makes a AAAA-only host pingable at all.
    #[test]
    fn icmpv6_echo_request_uses_the_ipv6_source_address() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let remote = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        state.stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(remote),
            mac: [0x02, 0, 0, 0, 0, 2],
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let key = IcmpEchoKey {
            destination: IpAddress::Ipv6(remote),
            identifier: 7,
            sequence: 3,
        };
        let payload = icmp_echo_payload();

        assert!(
            state
                .send_icmp_echo_request(key, &payload, StackInstant::from_nanos(1))
                .expect("the ICMPv6 echo request should queue")
        );

        let frame = state
            .stack
            .take_outbound()
            .expect("an ICMPv6 echo request frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.protocol, EthernetProtocol::Ipv6);
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        assert_eq!(ipv6.source, local);
        assert_eq!(ipv6.destination, remote);
        let request = match Icmpv6Packet::parse(ipv6.payload) {
            Some(Icmpv6Packet::EchoRequest(echo)) => echo,
            other => panic!("expected an ICMPv6 echo request, got {other:?}"),
        };
        assert_eq!(request.identifier, key.identifier);
        assert_eq!(request.sequence, key.sequence);
        assert_eq!(request.payload, payload.as_slice());
    }

    /// An unresolved next hop sends an ARP request instead, and the
    /// caller learns nothing went out so it can retry rather than start
    /// timing a round trip that never began.
    #[test]
    fn icmp_echo_request_waits_for_the_neighbour_to_answer() {
        let local = Ipv4Address::new([10, 0, 2, 15]);
        let remote = Ipv4Address::new([10, 0, 2, 2]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let key = IcmpEchoKey {
            destination: IpAddress::Ipv4(remote),
            identifier: 9,
            sequence: 1,
        };

        assert!(
            !state
                .send_icmp_echo_request(key, &icmp_echo_payload(), StackInstant::from_nanos(1))
                .expect("an unresolved neighbour is not an error"),
            "nothing is on the wire until ARP resolves the next hop"
        );
        let frame = state
            .stack
            .take_outbound()
            .expect("an ARP request should be queued in its place");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.protocol, EthernetProtocol::Arp);
    }

    #[test]
    fn udp_send_to_ipv6_destination_uses_ipv6_source_address() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let remote = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        state.stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(remote),
            mac: [0x02, 0, 0, 0, 0, 2],
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = bind_udp(&mut state, FIRST_TEST_UDP_SLOT, 4040);

        let written = state
            .try_send_udp(
                socket,
                IpAddress::Ipv6(remote),
                53,
                b"hello",
                StackInstant::from_nanos(1),
            )
            .expect("IPv6 UDP datagram should queue");
        assert_eq!(written, 5);
        let frame = state
            .stack
            .take_outbound()
            .expect("IPv6 UDP frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        assert_eq!(ethernet.protocol, EthernetProtocol::Ipv6);
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        assert_eq!(ipv6.source, local);
        assert_eq!(ipv6.destination, remote);
        assert_eq!(ipv6.next_header, IpProtocol::Udp);
        let udp = UdpPacket::parse(ipv6.payload).expect("UDP packet should parse");
        assert_eq!(udp.source_port, 4040);
        assert_eq!(udp.destination_port, 53);
        assert_eq!(udp.payload, b"hello");
    }

    #[test]
    fn oversized_udp_send_reports_datagram_too_large() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let remote = Ipv4Address::new([192, 0, 2, 20]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        state.stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(remote),
            mac: [0x02, 0, 0, 0, 0, 2],
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let socket = bind_udp(&mut state, FIRST_TEST_UDP_SLOT, 4040);
        let payload = [0u8; ETHERNET_FRAME_BYTES];

        let error = state
            .try_send_udp(
                socket,
                IpAddress::Ipv4(remote),
                53,
                &payload,
                StackInstant::from_nanos(1),
            )
            .expect_err("oversized UDP datagram should fail");

        assert_eq!(error.detail, crate::NetworkErrorDetail::UdpDatagramTooLarge);
    }

    #[test]
    fn udp_receive_from_ipv6_source_preserves_typed_peer_address() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let remote = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        let socket = bind_udp(&mut state, FIRST_TEST_UDP_SLOT, 4040);
        let (frame, len) = ipv6_udp_frame(remote, 53, local, 4040, b"hello");

        state
            .stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("IPv6 UDP frame should be received");
        let datagram = state
            .poll_udp_receive(socket, usize::MAX)
            .expect("IPv6 UDP receive should poll")
            .expect("IPv6 UDP datagram should be queued");

        assert_eq!(datagram.address, NetworkIpAddress::Ipv6(remote));
        assert_eq!(datagram.port, 53);
        assert_eq!(datagram.bytes.as_ref(), b"hello");
    }

    #[test]
    fn connected_udp_receive_filters_at_stack_binding() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let expected_peer = Ipv4Address::new([192, 0, 2, 20]);
        let other_peer = Ipv4Address::new([192, 0, 2, 30]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = bind_udp(&mut state, FIRST_TEST_UDP_SLOT, 4040);
        state
            .connect_udp_socket(socket, IpAddress::Ipv4(expected_peer), 53)
            .expect("UDP socket should connect");

        let (other_frame, other_len) = ipv4_udp_frame(other_peer, 53, local, 4040, b"other");
        state
            .stack
            .receive_frame(&other_frame[..other_len], StackInstant::from_nanos(1))
            .expect("unmatched UDP frame should be handled");
        let (expected_frame, expected_len) =
            ipv4_udp_frame(expected_peer, 53, local, 4040, b"expected");
        state
            .stack
            .receive_frame(&expected_frame[..expected_len], StackInstant::from_nanos(2))
            .expect("matched UDP frame should be handled");

        let datagram = state
            .poll_udp_receive(socket, usize::MAX)
            .expect("UDP receive should poll")
            .expect("matched UDP datagram should be queued");
        assert_eq!(
            datagram.address,
            NetworkIpAddress::Ipv4(map_ipv4_address(expected_peer))
        );
        assert_eq!(datagram.port, 53);
        assert_eq!(datagram.bytes.as_ref(), b"expected");
        assert!(
            state
                .poll_udp_receive(socket, usize::MAX)
                .expect("UDP receive should poll")
                .is_none()
        );
    }

    #[test]
    fn udp_reconnect_updates_stack_binding() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let first_peer = Ipv4Address::new([192, 0, 2, 20]);
        let second_peer = Ipv4Address::new([192, 0, 2, 30]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = bind_udp(&mut state, FIRST_TEST_UDP_SLOT, 4040);
        state
            .connect_udp_socket(socket, IpAddress::Ipv4(first_peer), 53)
            .expect("UDP socket should connect");
        state
            .connect_udp_socket(socket, IpAddress::Ipv4(second_peer), 53)
            .expect("UDP socket should reconnect");

        let (first_frame, first_len) = ipv4_udp_frame(first_peer, 53, local, 4040, b"first");
        state
            .stack
            .receive_frame(&first_frame[..first_len], StackInstant::from_nanos(1))
            .expect("old peer UDP frame should be handled");
        let (second_frame, second_len) = ipv4_udp_frame(second_peer, 53, local, 4040, b"second");
        state
            .stack
            .receive_frame(&second_frame[..second_len], StackInstant::from_nanos(2))
            .expect("new peer UDP frame should be handled");

        let datagram = state
            .poll_udp_receive(socket, usize::MAX)
            .expect("UDP receive should poll")
            .expect("new peer UDP datagram should be queued");
        assert_eq!(
            datagram.address,
            NetworkIpAddress::Ipv4(map_ipv4_address(second_peer))
        );
        assert_eq!(datagram.bytes.as_ref(), b"second");
    }

    #[test]
    fn udp_disconnect_restores_wildcard_when_unambiguous() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let socket = bind_udp(&mut state, FIRST_TEST_UDP_SLOT, 4040);
        state
            .connect_udp_socket(socket, IpAddress::Ipv4(peer), 53)
            .expect("UDP socket should connect");
        state
            .disconnect_udp_socket(socket)
            .expect("UDP socket should disconnect");

        let (frame, len) = ipv4_udp_frame(peer, 53, local, 4040, b"wildcard");
        state
            .stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("UDP frame should be handled after disconnect");
        let datagram = state
            .poll_udp_receive(socket, usize::MAX)
            .expect("UDP receive should poll")
            .expect("wildcard UDP datagram should be queued");
        assert_eq!(datagram.bytes.as_ref(), b"wildcard");
    }

    #[test]
    fn udp_disconnect_rejects_ambiguous_wildcard_binding() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let first_peer = Ipv4Address::new([192, 0, 2, 20]);
        let second_peer = Ipv4Address::new([192, 0, 2, 30]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");
        let first = bind_udp(&mut state, FIRST_TEST_UDP_SLOT, 4040);
        state
            .connect_udp_socket(first, IpAddress::Ipv4(first_peer), 53)
            .expect("first UDP socket should connect");
        let second_stack_socket = state
            .stack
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
            .expect("second connected stack UDP socket should bind");
        let error = state
            .disconnect_udp_socket(first)
            .expect_err("disconnect should reject ambiguous wildcard binding");
        assert_eq!(error.kind, crate::UdpErrorKind::Unavailable);
        assert_eq!(error.detail, crate::NetworkErrorDetail::UdpPortInUse);
        state
            .stack
            .remove_udp_socket(second_stack_socket)
            .expect("the second connected socket should close");
    }

    /// The regression #31 describes: a reply for a socket on shard 1
    /// drained by the pump running on processor 0.
    ///
    /// Before the arrival signal existed nothing told shard 1 that its
    /// datagram had landed, and the waiting operation slept on the
    /// device event until its own deadline expired — which is what made
    /// `--smp 4` DNS lookups time out. The assertions here are that the
    /// wait ends *by notification*: it is pending before the foreign
    /// drain and ready after it, with no timer in the test at all, and
    /// the owning processor is sent an IPI because it is not the one
    /// that drained.
    #[test]
    fn reply_drained_on_a_foreign_processor_wakes_the_owning_shard() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        // Two shards, and this fixture is processor 0 — the shard that
        // owns port 49_153 is shard 1, so every hand-off below is
        // cross-processor.
        let cpu = RecordingSmpCpu::new(0, 2);
        let control = super::NetworkControlPlane::new();
        let state =
            super::NetworkShardSet::new(crate::test_support::single_node_pool(2), |index| {
                NetworkShard::new(
                    test_stack_config(),
                    1 + index as u32,
                    index,
                    2,
                    test_root_entropy(),
                )
            });
        // A bound datagram socket is replicated: the same slot on every
        // shard, with the receive path deciding which replica gets a
        // given datagram.
        let socket = UdpSocketId(ReplicaHandle::new(FIRST_TEST_UDP_SLOT).get());
        state
            .install_replica(
                FIRST_TEST_UDP_SLOT,
                |shard, slot| {
                    shard
                        .stack
                        .add_ipv4_address(Ipv4Cidr::new(local, 24))
                        .expect("test address should be accepted");
                    shard.install_udp_bind(
                        slot,
                        NetworkIpAddress::Ipv4(crate::Ipv4Address::new([0, 0, 0, 0])),
                        49_153,
                    )
                },
                NetworkShard::remove_udp_replica,
            )
            .expect("the bind should install on every shard");
        // The flow decides the shard, so the peer port is chosen to
        // make this a genuinely cross-processor delivery: the fixture
        // drains as processor 0 and the socket's replica on shard 1 is
        // the one that must be released.
        let owner = 1;
        let peer_port = (1024..u16::MAX)
            .find(|peer_port| {
                super::shard_idx_for_flow(
                    IpAddress::Ipv4(local),
                    49_153,
                    IpAddress::Ipv4(peer),
                    *peer_port,
                    state.shard_count(),
                ) == owner
            })
            .expect("some peer port hashes to the foreign shard");

        // The operation's park, taken the way every per-operation wait
        // takes it: mark first, then inspect.
        let wait = state.shard_wait(owner);
        assert!(
            state
                .shard_at(owner)
                .lock()
                .poll_udp_receive(socket, usize::MAX)
                .expect("bound UDP socket should poll")
                .is_none(),
            "nothing has arrived yet"
        );
        let mut parked = core::pin::pin!(state.arrival(owner).changed(wait.mark));
        assert!(
            block_on(poll_once(parked.as_mut())).is_none(),
            "the wait must park while the reply is still on the wire"
        );

        // Processor 0 drains the reply and demuxes it, exactly as the
        // packet pump does.
        let (reply, reply_len) = ipv4_udp_frame(peer, peer_port, local, 49_153, b"reply");
        let mut arrivals = super::ShardArrivals::new();
        match state.dispatch_rx_frame(
            &RxFrame::new(Bytes::copy_from_slice(&reply[..reply_len])),
            StackInstant::from_nanos(1),
            &control,
        ) {
            super::RxFrameDispatch::Delivered { shard_idx } => {
                assert_eq!(shard_idx, owner, "the reply belongs to the socket's shard");
                arrivals.record(shard_idx);
            }
            _ => panic!("the owning shard should have taken the reply"),
        }
        state.notify_arrivals(&arrivals);

        assert!(
            block_on(poll_once(parked)).is_some(),
            "the foreign drain must release the wait, not its deadline"
        );
        assert!(
            cpu.woken().is_empty(),
            "the signal wakes no processor by itself: the parked task's own \
             scheduler sends the IPI when it is woken"
        );
        assert!(
            state
                .shard_at(owner)
                .lock()
                .poll_udp_receive(socket, usize::MAX)
                .expect("bound UDP socket should poll")
                .is_some(),
            "the released operation must find its datagram"
        );
    }

    /// #158's other candidate, closed by construction: an echo reply
    /// drained on a processor that does not own the stream must release
    /// the reader parked on the stream's own shard.
    ///
    /// A request/response exchange parks on every single reply, so a
    /// hand-off that only worked when the drain happened to run on the
    /// owning processor would have shown up as a `tcp-latency` that
    /// advanced one delayed-ACK deadline at a time. It does not: the
    /// demux routes the reply to the shard the flow was placed on and
    /// the drain releases that shard's waiter, whichever processor ran
    /// it. Asserted with no timer in the test, so only the notification
    /// can end the park.
    #[test]
    fn an_echo_reply_drained_on_a_foreign_processor_wakes_the_tcp_reader() {
        const REPLY: [u8; 16] = [7; 16];

        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        // The fixture drains as processor 0 and the stream lives on
        // shard 1, so every hand-off below is cross-processor.
        let owner = 1;
        let cpu = RecordingSmpCpu::new(0, 2);
        let control = super::NetworkControlPlane::new();
        let state =
            super::NetworkShardSet::new(crate::test_support::single_node_pool(2), |index| {
                NetworkShard::new(
                    test_stack_config(),
                    1 + index as u32,
                    index,
                    2,
                    test_root_entropy(),
                )
            });
        // The port the connection is opened on is the one whose replies
        // hash back to the owning shard, exactly as
        // `open_ephemeral_tcp_connect` picks it.
        let local_port = (49_152..u16::MAX)
            .find(|local_port| {
                super::shard_idx_for_flow(
                    IpAddress::Ipv4(local),
                    *local_port,
                    IpAddress::Ipv4(peer),
                    80,
                    state.shard_count(),
                ) == owner
            })
            .expect("some ephemeral port hashes to the foreign shard");

        let stream = {
            let mut shard = state.shard_at(owner).lock();
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            let socket = shard
                .stack
                .open_tcp_connect(
                    TcpEndpoint {
                        address: IpAddress::Ipv4(local),
                        port: local_port,
                    },
                    TcpEndpoint {
                        address: IpAddress::Ipv4(peer),
                        port: 80,
                    },
                    7,
                )
                .expect("the test connection should allocate a socket");
            shard.insert_tcp_stream(socket)
        };
        assert_eq!(state.shard_idx_for_handle(stream), owner);

        let deliver = |header: TcpHeader, payload: &[u8], nanos: u64| {
            let (frame, len) = ipv4_tcp_frame(peer, local, header, payload);
            let mut arrivals = super::ShardArrivals::new();
            match state.dispatch_rx_frame(
                &unhashed(&frame[..len]),
                StackInstant::from_nanos(nanos),
                &control,
            ) {
                super::RxFrameDispatch::Delivered { shard_idx } => {
                    assert_eq!(
                        shard_idx, owner,
                        "the segment belongs to the stream's shard"
                    );
                    arrivals.record(shard_idx);
                }
                _ => panic!("the owning shard should have taken the segment"),
            }
            state.notify_arrivals(&arrivals);
        };

        deliver(
            TcpHeader {
                source_port: 80,
                destination_port: local_port,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
            &[],
            1,
        );

        // The reader's park, taken the way `execute_tcp_read_into`
        // takes it: mark the shard first, then find nothing to read.
        let wait = state.shard_wait(owner);
        assert!(
            matches!(
                state
                    .shard_at(owner)
                    .lock()
                    .poll_tcp_read(stream, REPLY.len(), StackInstant::from_nanos(2))
                    .expect("an established stream should poll"),
                TcpReadProgress::Pending
            ),
            "the reply is still on the wire"
        );
        let mut parked = core::pin::pin!(state.arrival(owner).changed(wait.mark));
        assert!(
            block_on(poll_once(parked.as_mut())).is_none(),
            "the reader must park until the reply is placed in its shard"
        );

        let woken_before_reply = cpu.woken().len();
        deliver(
            TcpHeader {
                source_port: 80,
                destination_port: local_port,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            &REPLY,
            3,
        );

        assert!(
            block_on(poll_once(parked)).is_some(),
            "the foreign drain must release the reader, not its deadline"
        );
        assert_eq!(
            cpu.woken().len(),
            woken_before_reply,
            "the signal wakes no processor by itself: the parked task's own \
             scheduler sends the IPI when it is woken"
        );
        assert!(
            matches!(
                state
                    .shard_at(owner)
                    .lock()
                    .poll_tcp_read(stream, REPLY.len(), StackInstant::from_nanos(4))
                    .expect("an established stream should poll"),
                TcpReadProgress::Data(ref bytes) if bytes.as_ref() == REPLY,
            ),
            "and the reply must be what the reader then reads"
        );
    }

    /// The regression #158 describes: a completed socket write leaves
    /// its bytes queued on the socket, and nothing in the system says
    /// that a socket has data to send.
    ///
    /// The bytes only become a segment when the stack is driven, and
    /// the events that drive it are a frame arriving, a transmit
    /// completing and a protocol timer expiring. A write is none of
    /// them: it raises no arrival, completes no descriptor and arms no
    /// timer, so a writer that queued its bytes and returned left the
    /// segment for the packet pump — which, having nothing to do, was
    /// parked for `CONFIGURATION_POLL_NANOS`.
    ///
    /// A request/response exchange therefore paid a second per round
    /// trip: `tcp-latency`'s 5000 sixteen-byte round trips could not
    /// finish inside the benchmark's 180 s iteration deadline, and the
    /// counters read at that deadline showed a socket that had made
    /// about two hundred round trips with an open window, no
    /// retransmissions and no refused frames.
    ///
    /// So the assertion is that the write itself puts the segment on
    /// the wire: after `tcp_write_all_bytes` returns, the payload is in
    /// the shard's outbound queue, with no poll, no timer and no pump
    /// in the test at all.
    #[test]
    fn a_udp_send_puts_its_datagram_on_the_device() {
        // A datagram that only reaches the shard's outbound queue waits
        // for the packet pump, and an idle pump parks for a second; the
        // sender has to publish it to the device itself (#181).
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let service = test_network_service_on(device.clone());
        let state = &service.inner.state;
        let owner = super::DEFAULT_SHARD_IDX;

        let socket = {
            let mut shard = state.shard_at(owner).lock();
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            shard.stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(peer),
                mac: PEER_MAC,
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
            service.inner.control.publish_from_shard(&shard);
            bind_udp(&mut shard, FIRST_TEST_UDP_SLOT, 4040)
        };

        let sent = block_on(service.udp_send_address(
            socket,
            NetworkIpAddress::Ipv4(map_ipv4_address(peer)),
            53,
            b"hello",
            u64::MAX,
        ))
        .expect("a five-byte datagram to a reachable neighbour should send");

        assert_eq!(sent, 5);
        let datagram = device.transmitted_frames().into_iter().find_map(|frame| {
            let ethernet = EthernetFrame::parse(&frame)?;
            let ipv4 = Ipv4Packet::parse(ethernet.payload)?;
            if ipv4.protocol != IpProtocol::Udp {
                return None;
            }
            let udp = UdpPacket::parse(ipv4.payload)?;
            (udp.destination_port == 53).then(|| udp.payload.to_vec())
        });
        assert_eq!(
            datagram.as_deref(),
            Some(&b"hello"[..]),
            "the datagram stayed in the outbound queue instead of reaching the device"
        );
        assert!(
            state.shard_at(owner).lock().stack.take_outbound().is_none(),
            "nothing should be left queued once the send returned"
        );
    }

    #[test]
    fn a_completed_tcp_write_leaves_its_payload_on_the_wire() {
        /// The `tcp-latency` request: sixteen bytes, which every
        /// congestion window and send queue has room for.
        const REQUEST: &[u8] = b"0123456789abcdef";
        let service = test_network_service();
        let state = &service.inner.state;
        let owner = super::DEFAULT_SHARD_IDX;
        let stream = established_tcp_stream(&service);

        block_on(service.tcp_write_all_bytes(stream, Bytes::from_static(REQUEST), u64::MAX))
            .expect("a sixteen-byte write into an open window should complete");

        let mut request_segment = None;
        let mut shard = state.shard_at(owner).lock();
        while let Some(frame) = shard.stack.take_outbound() {
            let Some(ethernet) = EthernetFrame::parse(frame.as_ref()) else {
                continue;
            };
            let Some(ipv4) = Ipv4Packet::parse(ethernet.payload) else {
                continue;
            };
            if ipv4.protocol != IpProtocol::Tcp {
                continue;
            }
            let Some(segment) = TcpPacket::parse(ipv4.payload) else {
                continue;
            };
            if segment.payload.is_empty() {
                continue;
            }
            request_segment = Some(segment.payload.to_vec());
            break;
        }

        assert_eq!(
            request_segment.as_deref(),
            Some(REQUEST),
            "the write must publish its own segment rather than leave it \
             for the packet pump's next wake"
        );
    }

    /// A piece the interface refused for want of transmit memory.
    fn refused(detail: NetworkErrorDetail) -> Result<Bytes, TcpError> {
        Err(TcpError {
            kind: TcpErrorKind::Unavailable,
            detail,
        })
    }

    /// A piece refused while the interface replenishes its transmit memory
    /// is drawn again once the interface says it is ready, and the write
    /// completes with it.
    #[test]
    fn a_write_whose_transmit_memory_is_replenishing_draws_its_piece_again() {
        const REQUEST: &[u8] = b"0123456789abcdef";
        let device = RecordingNetworkInterface::new(1);
        let service = test_network_service_on(device.clone());
        let stream = established_tcp_stream(&service);
        let mut draws = 0_usize;
        let pieces = core::iter::from_fn(|| {
            draws += 1;
            match draws {
                1 | 2 => {
                    // The interface's memory is back as the refusal is
                    // answered, which is what ends the park.
                    device.raise_space_signal();
                    Some(refused(NetworkErrorDetail::TransmitMemoryReplenishing))
                }
                3 => Some(Ok(Bytes::from_static(REQUEST))),
                _ => None,
            }
        });

        block_on(service.tcp_write_all(stream, pieces, u64::MAX))
            .expect("a piece drawn again after a replenish should be written");

        assert_eq!(
            draws, 4,
            "two refusals, the piece, and the end of the write"
        );
    }

    /// Exhausted transmit memory holds the write back as a full send queue
    /// does, so it fails only by its deadline and never as an error of its
    /// own.
    #[test]
    fn a_write_whose_transmit_memory_is_exhausted_fails_only_by_its_deadline() {
        let service = test_network_service();
        let stream = established_tcp_stream(&service);
        let pieces =
            core::iter::repeat_with(|| refused(NetworkErrorDetail::TransmitMemoryExhausted));

        let error = block_on(service.tcp_write_all(stream, pieces, 0))
            .expect_err("a write that is never given memory cannot complete");

        assert_eq!(error.kind, TcpErrorKind::Timeout);
        assert_eq!(error.detail, NetworkErrorDetail::TcpWriteTimeout);
    }

    /// The deadline covers a replenish as well: memory that is always on
    /// its way and never arrives ends the write when its time is up.
    #[test]
    fn a_write_whose_transmit_memory_keeps_replenishing_fails_by_its_deadline() {
        let service = test_network_service();
        let stream = established_tcp_stream(&service);
        let pieces =
            core::iter::repeat_with(|| refused(NetworkErrorDetail::TransmitMemoryReplenishing));

        let error = block_on(service.tcp_write_all(stream, pieces, 0))
            .expect_err("a write that is never given memory cannot complete");

        assert_eq!(error.kind, TcpErrorKind::Timeout);
        assert_eq!(error.detail, NetworkErrorDetail::TcpWriteTimeout);
    }

    /// A waker that reports each wake on a channel, so a test that parked
    /// a future can wait for the one wake it is owed instead of assuming
    /// another thread ran.
    struct ChannelWaker(std::sync::mpsc::Sender<()>);

    impl std::task::Wake for ChannelWaker {
        fn wake(self: std::sync::Arc<Self>) {
            let _ = self.0.send(());
        }
    }

    /// How long a test waits for a wake it is owed. A wake that never
    /// comes fails the test with this bound instead of hanging it.
    const OWED_WAKE: Duration = Duration::from_secs(5);

    fn channel_waker() -> (core::task::Waker, std::sync::mpsc::Receiver<()>) {
        let (sender, receiver) = std::sync::mpsc::channel();
        (
            core::task::Waker::from(std::sync::Arc::new(ChannelWaker(sender))),
            receiver,
        )
    }

    /// One draw of a `REQUEST`-sized piece from the interface's transmit
    /// memory, as a write's iterator makes it.
    fn draw_request_piece(
        service: &super::NetworkService<TestCpu, RecordingNetworkInterface>,
        request: &[u8],
    ) -> Result<Bytes, TcpError> {
        service
            .tcp_transmit_payload(request.len())
            .map(|mut payload| {
                payload.copy_from_slice(request);
                Bytes::from_owner(payload)
            })
    }

    /// A write refused `Exhausted` is released by the interface's space
    /// signal alone: the signal comes from another thread, raises no
    /// shard arrival and no queue event, and the write completes with its
    /// deadline still far off.
    #[test]
    fn a_write_held_back_by_transmit_memory_is_released_by_the_space_signal() {
        const REQUEST: &[u8] = b"0123456789abcdef";
        let device = RecordingNetworkInterface::new(1);
        let service = test_network_service_on(device.clone());
        let stream = established_tcp_stream(&service);
        device.refuse_transmit_payloads(helios_hal::io::IoError::Exhausted);
        let mut written = false;
        let pieces = core::iter::from_fn(|| {
            if written {
                return None;
            }
            let piece = draw_request_piece(&service, REQUEST);
            written = piece.is_ok();
            Some(piece)
        });
        let mut write = core::pin::pin!(service.tcp_write_all(
            stream,
            pieces,
            Duration::from_secs(60).as_nanos() as u64,
        ));
        let (waker, woken) = channel_waker();
        let mut cx = core::task::Context::from_waker(&waker);

        assert!(
            write.as_mut().poll(&mut cx).is_pending(),
            "a write refused for want of transmit memory parks"
        );
        std::thread::scope(|scope| {
            scope.spawn(|| device.release_transmit_space());
        });
        woken
            .recv_timeout(OWED_WAKE)
            .expect("the space signal must wake the parked write; no arrival or event is coming");
        assert!(
            matches!(
                write.as_mut().poll(&mut cx),
                core::task::Poll::Ready(Ok(()))
            ),
            "the write must draw its piece again and complete"
        );
    }

    /// The space signal is armed before the piece is asked for again: one
    /// raised after the write declared its wait, while that second ask is
    /// still being answered, ends the park before it begins.
    #[test]
    fn a_space_signal_raised_after_the_wait_was_declared_ends_the_park() {
        const REQUEST: &[u8] = b"0123456789abcdef";
        let device = RecordingNetworkInterface::new(1);
        let service = test_network_service_on(device.clone());
        let stream = established_tcp_stream(&service);
        device.refuse_transmit_payloads(helios_hal::io::IoError::Exhausted);
        let mut draws = 0_usize;
        let pieces = core::iter::from_fn(|| {
            draws += 1;
            match draws {
                // The first refusal.
                1 => Some(draw_request_piece(&service, REQUEST)),
                // The ask that tests the declared wait: refused, and the
                // memory comes back while it is being answered.
                2 => {
                    let refused = draw_request_piece(&service, REQUEST);
                    device.release_transmit_space();
                    Some(refused)
                }
                3 => Some(draw_request_piece(&service, REQUEST)),
                _ => None,
            }
        });
        let mut write = core::pin::pin!(service.tcp_write_all(
            stream,
            pieces,
            Duration::from_secs(60).as_nanos() as u64,
        ));
        let (waker, _woken) = channel_waker();
        let mut cx = core::task::Context::from_waker(&waker);

        assert!(
            matches!(
                write.as_mut().poll(&mut cx),
                core::task::Poll::Ready(Ok(()))
            ),
            "a signal raised between the declaration and the park must not be slept through"
        );
    }

    /// A reset ends a write held back for transmit memory with the
    /// connection's error, not with the write's timeout.
    #[test]
    fn a_reset_ends_a_write_held_back_for_transmit_memory() {
        const REQUEST: &[u8] = b"0123456789abcdef";
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let device = RecordingNetworkInterface::new(1);
        let service = test_network_service_on(device.clone());
        let state = &service.inner.state;
        let owner = super::DEFAULT_SHARD_IDX;
        let stream = established_tcp_stream(&service);
        device.refuse_transmit_payloads(helios_hal::io::IoError::Exhausted);
        let pieces = core::iter::repeat_with(|| draw_request_piece(&service, REQUEST));
        let mut write = core::pin::pin!(service.tcp_write_all(
            stream,
            pieces,
            Duration::from_secs(60).as_nanos() as u64,
        ));
        let (waker, woken) = channel_waker();
        let mut cx = core::task::Context::from_waker(&waker);
        assert!(
            write.as_mut().poll(&mut cx).is_pending(),
            "a write refused for want of transmit memory parks"
        );

        let (reset, reset_len) = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 7,
                destination_port: 49_152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::RST.union(TcpFlags::ACK),
                window_size: 0,
            },
            &[],
        );
        state
            .shard_at(owner)
            .lock()
            .stack
            .receive_frame(&reset[..reset_len], StackInstant::from_nanos(2))
            .expect("an in-window RST should be accepted");
        state.arrival_for(state.shard_wait(owner).target).signal();
        woken
            .recv_timeout(OWED_WAKE)
            .expect("the shard's arrival must wake the parked write");

        let core::task::Poll::Ready(Err(error)) = write.as_mut().poll(&mut cx) else {
            panic!("a write on a reset connection must end, not park again");
        };
        assert_eq!(error.kind, TcpErrorKind::ConnectionReset);
        assert_eq!(error.detail, NetworkErrorDetail::TcpConnectionReset);
    }

    /// Writability includes the interface's transmit memory: a stream with
    /// send room is not writable while the memory is short, and a
    /// `tcp_write_ready` parked on it resolves on the space signal alone.
    #[test]
    fn writability_waits_for_transmit_memory() {
        let device = RecordingNetworkInterface::new(1);
        let service = test_network_service_on(device.clone());
        let stream = established_tcp_stream(&service);
        assert!(
            matches!(service.tcp_send_room(stream), Ok(TcpWriteProgress::Room(_))),
            "an established stream with an empty send queue has room"
        );

        device.refuse_transmit_payloads(helios_hal::io::IoError::Exhausted);
        assert!(
            matches!(service.tcp_send_room(stream), Ok(TcpWriteProgress::Pending)),
            "room the interface cannot back with memory is not writable"
        );
        let mut ready = core::pin::pin!(service.tcp_write_ready(stream));
        let (waker, woken) = channel_waker();
        let mut cx = core::task::Context::from_waker(&waker);
        assert!(
            ready.as_mut().poll(&mut cx).is_pending(),
            "the writability wait parks while the memory is short"
        );

        std::thread::scope(|scope| {
            scope.spawn(|| device.release_transmit_space());
        });
        woken
            .recv_timeout(OWED_WAKE)
            .expect("the space signal must wake the writability wait");
        assert!(
            matches!(
                ready.as_mut().poll(&mut cx),
                core::task::Poll::Ready(Ok(()))
            ),
            "the wait resolves once the memory is back"
        );
        assert!(
            matches!(service.tcp_send_room(stream), Ok(TcpWriteProgress::Room(_))),
            "the room is reported again after the release"
        );
    }

    /// The regression #107 describes: a socket that is only receiving
    /// closes its receive window, and from that moment the pump's poll
    /// takes no frame, sends nothing and reports itself idle.
    ///
    /// The application read that makes room is then the only event in
    /// the system that can let the stack take a frame again, and it
    /// produces no frame of its own. Until it raised the shard's
    /// arrival signal the pump had nothing to wake it and slept to the
    /// soonest protocol deadline instead — and a pure receiver owes
    /// none, so that deadline was the DHCP retransmit interval a second
    /// away. Captures showed exactly that: 1000–1072 ms gaps in which
    /// the guest stopped acknowledging, with the peer window-blocked
    /// and no loss either side.
    ///
    /// The assertions are that the park ends *by notification*: the
    /// pump's wait is sampled the way `run_packet_pump` samples it, it
    /// is pending while the receive queue is full, and it is ready
    /// after the drain — with no timer in the test at all.
    #[test]
    fn draining_a_backpressured_socket_wakes_the_packet_pump() {
        /// The largest payload an IPv4 TCP segment carries in an
        /// Ethernet frame, which is what a bulk sender fills.
        const SEGMENT_BYTES: usize = ETHERNET_FRAME_BYTES
            - EthernetFrame::HEADER_LEN
            - Ipv4Packet::MIN_HEADER_LEN
            - TcpPacket::MIN_HEADER_LEN;

        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        // The receiving socket lives on shard 1 and this fixture is
        // processor 0, so the drain is the cross-processor hand-off the
        // pump depends on rather than a local one.
        let owner = 1;
        let cpu = RecordingSmpCpu::new(0, 2);
        let state =
            super::NetworkShardSet::new(crate::test_support::single_node_pool(2), |index| {
                NetworkShard::new(
                    test_stack_config(),
                    1 + index as u32,
                    index,
                    2,
                    test_root_entropy(),
                )
            });

        let stream = {
            let mut shard = state.shard_at(owner).lock();
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            let socket = shard
                .stack
                .open_tcp_connect(
                    TcpEndpoint {
                        address: IpAddress::Ipv4(local),
                        port: 49_152,
                    },
                    TcpEndpoint {
                        address: IpAddress::Ipv4(peer),
                        port: 80,
                    },
                    7,
                )
                .expect("the test connection should allocate a socket");
            shard.insert_tcp_stream(socket)
        };
        assert_eq!(
            state.shard_idx_for_handle(stream),
            owner,
            "the stream belongs to the shard that minted it"
        );

        let (syn_ack, syn_ack_len) = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49_152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
            &[],
        );
        state
            .shard_at(owner)
            .lock()
            .stack
            .receive_frame(&syn_ack[..syn_ack_len], StackInstant::from_nanos(1))
            .expect("the SYN-ACK should establish the connection");

        // Fill the receive queue until the stack refuses more. From
        // here the pump's poll receives nothing whatever the device has
        // waiting, which is what makes its progress idle.
        let payload = [0u8; SEGMENT_BYTES];
        let mut sequence = 101u32;
        let mut segments = 0usize;
        loop {
            if state.shard_at(owner).lock().stack.receive_backpressured() {
                break;
            }
            assert!(
                segments < TCP_RECEIVE_WINDOW_BYTES.div_ceil(SEGMENT_BYTES),
                "the receive window should close within its own capacity"
            );
            let (segment, segment_len) = ipv4_tcp_frame(
                peer,
                local,
                TcpHeader {
                    source_port: 80,
                    destination_port: 49_152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                },
                &payload,
            );
            state
                .shard_at(owner)
                .lock()
                .stack
                .receive_frame(
                    &segment[..segment_len],
                    StackInstant::from_nanos(2 + segments as u64),
                )
                .expect("a segment inside the window should be accepted");
            sequence = sequence.wrapping_add(SEGMENT_BYTES as u32);
            segments += 1;
        }

        // The pump's park, taken the way `run_packet_pump` takes it:
        // the pump on the socket's pair parks on that shard's arrival,
        // and the mark is sampled before the drain that would relieve
        // it — this fixture's two shards pair one-to-one with two
        // queue pairs.
        let wait = state.shard_wait(owner);
        let mut parked = core::pin::pin!(state.arrival_for(wait.target).changed(wait.mark));
        assert!(
            block_on(poll_once(parked.as_mut())).is_none(),
            "the pump must park while the receive queue is full"
        );

        // The application reads. Nothing else can make room, so this is
        // the whole event the pump is waiting for.
        let pairs = super::PairRoutes::new(2, 2);
        let read = state
            .with_handle_receive_drain(stream, &pairs, |shard| {
                shard.poll_tcp_read(stream, SEGMENT_BYTES, StackInstant::from_nanos(1_000))
            })
            .expect("the queued data should read");
        assert!(matches!(read, TcpReadProgress::Data(_)));
        assert!(
            !state.shard_at(owner).lock().stack.receive_backpressured(),
            "the read must have relieved the backpressure"
        );

        assert!(
            block_on(poll_once(parked)).is_some(),
            "the drain must release the pump's park, not the DHCP retransmit timer"
        );
        assert!(
            cpu.woken().is_empty(),
            "the signal wakes no processor by itself: the parked pump's own \
             scheduler sends the IPI when it is woken"
        );

        // A read that relieves nothing raises nothing: the signal is a
        // hand-off, not a heartbeat.
        let wait = state.shard_wait(owner);
        let mut parked = core::pin::pin!(state.arrival_for(wait.target).changed(wait.mark));
        let read = state
            .with_handle_receive_drain(stream, &pairs, |shard| {
                shard.poll_tcp_read(stream, SEGMENT_BYTES, StackInstant::from_nanos(1_001))
            })
            .expect("the rest of the queued data should read");
        assert!(matches!(read, TcpReadProgress::Data(_)));
        assert!(
            block_on(poll_once(parked.as_mut())).is_none(),
            "a read that was never blocking the pump must not wake it"
        );
    }

    /// An established TCP connection to a reachable neighbour on the
    /// default shard, with everything the handshake owed already taken
    /// off its outbound queue.
    fn established_tcp_stream(
        service: &super::NetworkService<TestCpu, RecordingNetworkInterface>,
    ) -> TcpStreamId {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let state = &service.inner.state;
        let owner = super::DEFAULT_SHARD_IDX;

        let stream = {
            let mut shard = state.shard_at(owner).lock();
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            shard.stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(peer),
                mac: PEER_MAC,
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
            service.inner.control.publish_from_shard(&shard);
            let socket = shard
                .stack
                .open_tcp_connect(
                    TcpEndpoint {
                        address: IpAddress::Ipv4(local),
                        port: 49_152,
                    },
                    TcpEndpoint {
                        address: IpAddress::Ipv4(peer),
                        port: 7,
                    },
                    7,
                )
                .expect("the test connection should allocate a socket");
            shard.insert_tcp_stream(socket)
        };

        let (syn_ack, syn_ack_len) = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 7,
                destination_port: 49_152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
            &[],
        );
        state
            .shard_at(owner)
            .lock()
            .stack
            .receive_frame(&syn_ack[..syn_ack_len], StackInstant::from_nanos(1))
            .expect("the SYN-ACK should establish the connection");

        // Everything the handshake owed is already queued.
        while state.shard_at(owner).lock().stack.take_outbound().is_some() {}
        stream
    }

    /// A service over an interface that reports events and moves no
    /// frames, which is all the wait needs.
    fn test_network_service() -> super::NetworkService<TestCpu, RecordingNetworkInterface> {
        test_network_service_on(RecordingNetworkInterface::new(1))
    }

    fn test_network_service_on(
        device: RecordingNetworkInterface,
    ) -> super::NetworkService<TestCpu, RecordingNetworkInterface> {
        let cpu = TestCpu::without_entropy();
        super::NetworkService::new(
            cpu,
            crate::test_support::single_node_pool(1),
            crate::test_support::test_profile_sink(),
            crate::test_support::test_uptime_clock(),
            crate::test_support::test_timer(cpu),
            device,
            test_root_entropy(),
        )
    }

    /// #131: the interface event a park races has to be marked before
    /// the caller inspects its own state, not when the park is built.
    ///
    /// The window is between the last time the caller drained the
    /// device and the moment it parks, and an interrupt that lands
    /// inside it is the last one there will be: the frames it announced
    /// are still in the receive ring, and a device with
    /// `VIRTIO_RING_F_EVENT_IDX` whose ring has filled raises nothing
    /// further. Nobody polls the interface after that — no ACKs, no ARP
    /// replies — which is what the x86 tap lane saw as the host's
    /// neighbour entry for a live guest going `FAILED` mid-transfer.
    ///
    /// So the assertion is that the park is over before it begins: the
    /// wait is sampled the way every receive samples it, the device
    /// raises its interrupt afterwards, and the park must not park.
    #[test]
    fn an_interface_event_raised_after_the_wait_was_sampled_ends_the_park() {
        let service = test_network_service();
        let device = service.inner.device.clone();

        // Sampled first, exactly as `execute_tcp_read_into` samples it
        // before polling the stack and driving the device.
        let wait = service.shard_wait(0);

        // The device completes a receive batch on the pair this wait
        // watches and raises its interrupt — after the caller's last
        // look, before its park.
        device.complete_on(0);

        // An hour, so nothing but the event can end this: a blocking
        // `sock_recv` passes `u64::MAX` and has no bound at all.
        let mut parked = core::pin::pin!(
            service.wait_for_shard_progress(wait, core::time::Duration::from_secs(3600))
        );
        assert!(
            block_on(poll_once(parked.as_mut())).is_some(),
            "an interface event raised between the sample and the park must end it"
        );
    }

    /// The other half of the same contract: a wait sampled after the
    /// device went quiet still parks. A mark that resolved every wait
    /// would turn the receive path into a spin.
    #[test]
    fn a_wait_sampled_after_the_last_event_still_parks() {
        let service = test_network_service();
        let device = service.inner.device.clone();

        device.complete_on(0);
        let wait = service.shard_wait(0);

        let mut parked = core::pin::pin!(
            service.wait_for_shard_progress(wait, core::time::Duration::from_secs(3600))
        );
        assert!(
            block_on(poll_once(parked.as_mut())).is_none(),
            "a wait taken after the event has nothing to observe yet"
        );
    }

    /// #378: a frame the device steers to pair B reaches a waiter
    /// parked on shard A through the pump that owns pair B.
    ///
    /// The pair's interrupt ends that pump's park and nobody else's —
    /// the operation parked on shard A watches pair A's counters and
    /// shard A's arrival signal, and a pair-B completion is neither.
    /// The woken pump drains its own pair, the demux places the frame
    /// in the shard its flow hashes to, and that shard's arrival signal
    /// is what ends the operation's park: one hop, and no broadcast —
    /// the broadcast was the rejected fix (#381), not the mechanism.
    #[test]
    fn a_frame_on_another_pair_reaches_its_shard_through_that_pairs_pump() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let service = test_network_service_smp(4, RecordingNetworkInterface::new(4));
        let device = service.inner.device.clone();
        // An address for the ARP exchange to answer on, so the frame
        // demuxes into the default shard rather than dropping.
        service
            .inner
            .state
            .shard_at(0)
            .lock()
            .stack
            .add_ipv4_address(Ipv4Cidr::new(local, 24))
            .expect("test address should be accepted");

        // Both marks are sampled before the interrupt lands, the way
        // `run_packet_pump` and every operation take theirs before
        // inspecting anything.
        let operation_wait = service.shard_wait(0);
        let pump_wait = service.pump_shard_wait(1, false);

        // The host steers the ARP request to pair 1.
        let (arp, arp_len) = arp_request_frame(peer, local);
        device.deliver_on(1, &arp[..arp_len]);

        // The interrupt is pair 1's: it ends that pump's park, and it
        // must not end the operation's — a completion on a pair the
        // wait does not watch is not progress it can use.
        let mut operation_parked = core::pin::pin!(
            service.wait_for_shard_progress(operation_wait, core::time::Duration::from_secs(3600))
        );
        assert!(
            block_on(poll_once(operation_parked.as_mut())).is_none(),
            "a completion on pair 1 must not wake a wait that watches pair 0"
        );
        let mut pump_parked = core::pin::pin!(
            service.wait_for_shard_progress(pump_wait, core::time::Duration::from_secs(3600))
        );
        assert!(
            block_on(poll_once(pump_parked.as_mut())).is_some(),
            "the pair's own interrupt ends its pump's park"
        );

        // The woken pump drains its own pair only: the ARP request
        // demuxes to the default shard, and the shard's arrival signal
        // — raised by the pump, not by the interrupt — ends the
        // operation's park.
        let poll = NetworkPollState::new(
            service.inner.poll.base_rx_budget,
            service.inner.poll.base_tx_completion_budget,
            service.inner.poll.base_tx_frame_budget,
        );
        block_on(service.poll_network_once_with_tcp_read(
            NetworkPollSource::Pump,
            None,
            true,
            NetworkPollScope::Pair {
                pair: 1,
                interface_wide: false,
            },
            &poll,
        ))
        .expect("the pair's pump drains it");

        assert!(
            block_on(poll_once(operation_parked.as_mut())).is_some(),
            "the pump hands the frame to its shard through the arrival signal"
        );
    }

    /// Two drainers of one receive ring deliver its frames to the stack
    /// in ring order (#776).
    ///
    /// The pair's pump is caught mid-delivery on its own thread: the
    /// first segments of a flow are in the socket, the next one is off
    /// the ring and in the pump's hands, the rest are still on the ring,
    /// and the pump holds the pair. An operation sweeping every pair —
    /// what any socket call on another processor does when its read
    /// finds no data — drains concurrently in that window. It must take
    /// nothing: had it taken the segments behind the one the pump is
    /// holding, it would land them first, and the stack would queue
    /// each one out of order behind a hole and owe the peer a duplicate
    /// acknowledgement for it. Once the pump finishes, the socket holds
    /// the whole flow in sequence with nothing out of order, no
    /// duplicate acknowledgement owed and no segment read as a resend.
    #[test]
    fn two_drainers_of_one_pair_deliver_a_flow_in_ring_order() {
        use super::fixture::EstablishedTcpFixture;

        const SEGMENTS: usize = 6;
        const SEGMENT_BYTES: usize = 100;
        const PAUSE_AFTER: usize = 2;

        let fixture = EstablishedTcpFixture::new();
        let service = fixture.service();
        let payloads: Vec<Vec<u8>> = (0..SEGMENTS)
            .map(|index| alloc::vec![b'a' + index as u8; SEGMENT_BYTES])
            .collect();
        for (index, payload) in payloads.iter().enumerate() {
            let offset = u32::try_from(index * SEGMENT_BYTES).expect("test offset fits");
            fixture.deliver_rx(
                TcpHeader {
                    source_port: EstablishedTcpFixture::PEER_PORT,
                    destination_port: EstablishedTcpFixture::LOCAL_PORT,
                    sequence: EstablishedTcpFixture::PEER_SEQUENCE + 1 + offset,
                    acknowledgement: EstablishedTcpFixture::LOCAL_SEQUENCE + 1,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                },
                payload,
            );
        }
        let pause = service.inner.device.pause_drain(0, PAUSE_AFTER);
        let pump_poll = NetworkPollState::new(
            service.inner.poll.base_rx_budget,
            service.inner.poll.base_tx_completion_budget,
            service.inner.poll.base_tx_frame_budget,
        );
        assert!(
            pump_poll.budget().rx_frames >= SEGMENTS,
            "the pump has to be able to take the whole flow in one pass"
        );

        let (pump, operation) = std::thread::scope(|scope| {
            let pump = scope.spawn(|| {
                block_on(service.poll_network_once_with_tcp_read(
                    NetworkPollSource::Pump,
                    None,
                    true,
                    NetworkPollScope::Pair {
                        pair: 0,
                        interface_wide: true,
                    },
                    &pump_poll,
                ))
                .expect("the pump drains its pair")
            });
            pause.wait_until_reached();
            let operation = block_on(service.poll_network_receive_once(NetworkPollSource::Tcp));
            // Resumed before anything here can panic, so a failure is
            // reported rather than left waiting on the paused pump.
            pause.resume();
            let pump = pump.join().expect("the pump thread finishes");
            let (operation, _) =
                operation.expect("the operation's sweep runs while the pump holds the pair");
            (pump, operation)
        });

        assert_eq!(
            operation.received_frames, 0,
            "a second drainer took frames from a pair another processor was delivering"
        );
        assert_eq!(pump.progress.received_frames, SEGMENTS);

        let counters = service.inner.state.tcp_counters(super::DEFAULT_SHARD_IDX);
        assert_eq!(counters.out_of_order_queued_bytes, 0);
        assert_eq!(counters.duplicate_acks_requested, 0);
        assert_eq!(counters.peer_retransmits_received, 0);
        let stream = fixture.stream();
        let now = StackInstant::from_nanos(service.now_nanos());
        let read = service
            .inner
            .state
            .with_handle(stream, |state| {
                state.poll_tcp_read(stream, SEGMENTS * SEGMENT_BYTES, now)
            })
            .expect("the stream is readable");
        let TcpReadProgress::Data(bytes) = read else {
            panic!("the flow did not reach the socket");
        };
        assert_eq!(bytes.as_ref(), payloads.concat().as_slice());
    }

    /// One pump per queue pair, decided from the topology: with more
    /// processors than pairs, exactly the lowest processor mapped to
    /// each pair runs one.
    ///
    /// The machine here is eight processors on a four-pair interface,
    /// so processor 5's shard submits on pair 1 — which processor 1's
    /// pump already owns — and processor 5 runs no pump. There is no
    /// race in it: `pump_assignment_for` answers the same way whenever
    /// each processor's run loop asks.
    #[test]
    fn each_pair_has_exactly_one_pump_when_processors_outnumber_pairs() {
        let service = test_network_service_smp(8, RecordingNetworkInterface::new(4));
        for processor in 0..8u16 {
            let assignment =
                service.pump_assignment_for(helios_hal::cpu::ProcessorId::new(processor));
            if usize::from(processor) < 4 {
                let assignment =
                    assignment.expect("a processor under the pair count owns its pair");
                assert_eq!(assignment.pair, usize::from(processor));
                assert_eq!(
                    assignment.interface_wide,
                    processor == 0,
                    "only the bootstrap processor's pump carries interface-wide duties"
                );
            } else {
                assert!(
                    assignment.is_none(),
                    "a processor whose shard folds onto a lower pair runs no pump"
                );
            }
        }
    }

    /// The other direction of the same invariant: a device that
    /// advertised more pairs than the machine has processors was
    /// clamped to the processor count at bring-up — the pair budget
    /// the backend handed the driver — so every negotiated pair still
    /// has exactly one processor's pump draining it.
    ///
    /// The machine here is two processors on an interface that came up
    /// with two pairs, which is what a four-pair device looks like once
    /// the budget has clamped it: the kernel only ever sees the
    /// negotiated count, and the assertion is that count maps one pump
    /// onto each pair with none left over and none doubled up.
    #[test]
    fn every_negotiated_pair_has_one_owner_when_the_device_was_clamped_to_the_processors() {
        let service = test_network_service_smp(2, RecordingNetworkInterface::new(2));
        let mut owners = [None; 2];
        for processor in 0..2u16 {
            let assignment = service
                .pump_assignment_for(helios_hal::cpu::ProcessorId::new(processor))
                .expect("a processor under the pair count owns its pair");
            assert!(
                owners[assignment.pair].is_none(),
                "pair {} is owned by two processors' pumps",
                assignment.pair
            );
            owners[assignment.pair] = Some(processor);
        }
        assert!(
            owners.iter().all(Option::is_some),
            "every negotiated pair has exactly one pump"
        );
    }

    fn online_set(processors: &[u16], possible: usize) -> crate::exec::OnlineSet {
        let set = crate::exec::OnlineSet::new(possible);
        for processor in processors {
            set.insert(helios_hal::cpu::ProcessorId::new(*processor));
        }
        set
    }

    /// With every online processor draining a pair, a departure shrinks
    /// the device's live pair count; the last pair's owner moves onto the
    /// departing pair with its interrupt, the pair that stopped is
    /// steered where its shards now fold, and the processor coming back
    /// takes up the pair that is not live and grows the count again.
    #[test]
    fn a_departing_pair_owner_shrinks_the_live_pairs_and_an_arrival_grows_them() {
        use helios_hal::cpu::ProcessorId;

        let device = RecordingNetworkInterface::new(4);
        let service = test_network_service_smp(4, device.clone());
        let online = online_set(&[0, 1, 2, 3], 4);

        service.hand_off_pair(ProcessorId::new(1), &online);
        assert_eq!(device.live_pairs(), 3);
        assert_eq!(
            device.steered(),
            [(1, ProcessorId::new(3)), (3, ProcessorId::new(0))],
            "pair 1 follows its new owner; pair 3 folds onto pair 0's owner"
        );
        assert!(service.pump_assignment_for(ProcessorId::new(1)).is_none());
        let moved = service
            .pump_assignment_for(ProcessorId::new(3))
            .expect("the last pair's owner moved onto the departing pair");
        assert_eq!(moved.pair, 1);
        assert!(!moved.interface_wide);
        let shard_pairs: Vec<usize> = (0..4)
            .map(|shard| service.inner.pairs.pair_of_shard(shard))
            .collect();
        assert_eq!(
            shard_pairs,
            [0, 1, 2, 0],
            "shard 3's pair stopped, so it folds onto a live one; every other shard stays"
        );

        online.remove(ProcessorId::new(1));
        service.take_up_pair(ProcessorId::new(1));
        assert_eq!(device.live_pairs(), 4);
        assert_eq!(device.steered().last(), Some(&(3, ProcessorId::new(1))));
        assert_eq!(
            service
                .pump_assignment_for(ProcessorId::new(1))
                .map(|assignment| assignment.pair),
            Some(3)
        );
    }

    /// With more processors than pairs, an idle online processor adopts
    /// the departing pair, the live count stays, and the idle pump's
    /// park on the routing table is released so it reads its new pair.
    #[test]
    fn an_idle_processor_adopts_a_departing_pair_and_its_pump_is_released() {
        use helios_hal::cpu::ProcessorId;

        let device = RecordingNetworkInterface::new(2);
        let service = test_network_service_smp(4, device.clone());
        let online = online_set(&[0, 1, 2, 3], 4);
        assert!(service.pump_assignment_for(ProcessorId::new(2)).is_none());
        let idle_mark = service.inner.pairs.mark();
        let mut idle_park = core::pin::pin!(service.inner.pairs.changed().changed(idle_mark));
        assert!(block_on(poll_once(idle_park.as_mut())).is_none());

        service.hand_off_pair(ProcessorId::new(1), &online);
        assert_eq!(device.live_pairs(), 2, "nothing stopped");
        assert_eq!(device.steered(), [(1, ProcessorId::new(2))]);
        assert_eq!(
            service
                .pump_assignment_for(ProcessorId::new(2))
                .map(|assignment| assignment.pair),
            Some(1)
        );
        assert!(
            block_on(poll_once(idle_park.as_mut())).is_some(),
            "the hand-off releases the idle pump's park"
        );

        // A processor that drains nothing hands nothing off.
        service.hand_off_pair(ProcessorId::new(3), &online);
        assert_eq!(device.steered().len(), 1);
    }

    /// An established connection on the departing processor's shard
    /// keeps working while its pair is out of service and after the
    /// processor comes back: the shard and its socket stay where they
    /// are, its data is drained by whichever pump owns the live pair it
    /// folds onto, and its acknowledgements leave on a live pair.
    #[test]
    fn a_connection_on_the_departing_shard_survives_offline_and_online() {
        use helios_hal::cpu::ProcessorId;

        const SEGMENT_BYTES: usize = 64;

        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([198, 51, 100, 20]);
        let device = RecordingNetworkInterface::accepting_transmissions(2);
        let service = test_network_service_smp(2, device.clone());
        let owner = 1usize;
        let local_port = (49_152u16..)
            .find(|port| {
                super::shard_idx_for_flow(
                    IpAddress::Ipv4(local),
                    *port,
                    IpAddress::Ipv4(peer),
                    80,
                    2,
                ) == owner
            })
            .expect("some ephemeral port hashes to the departing processor's shard");

        let stream = {
            let mut shard = service.inner.state.shard_at(owner).lock();
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            shard.stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(peer),
                mac: PEER_MAC,
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
            service.inner.control.publish_from_shard(&shard);
            let socket = shard
                .stack
                .open_tcp_connect(
                    TcpEndpoint {
                        address: IpAddress::Ipv4(local),
                        port: local_port,
                    },
                    TcpEndpoint {
                        address: IpAddress::Ipv4(peer),
                        port: 80,
                    },
                    7,
                )
                .expect("the test connection should allocate a socket");
            shard.insert_tcp_stream(socket)
        };
        let segment = |sequence: u32, flags: TcpFlags, payload: &[u8]| {
            ipv4_tcp_frame(
                peer,
                local,
                TcpHeader {
                    source_port: 80,
                    destination_port: local_port,
                    sequence,
                    acknowledgement: 8,
                    flags,
                    window_size: u16::MAX,
                },
                payload,
            )
        };
        let poll = NetworkPollState::new(
            service.inner.poll.base_rx_budget,
            service.inner.poll.base_tx_completion_budget,
            service.inner.poll.base_tx_frame_budget,
        );
        let pump_round = |pair: usize| {
            let outcome = block_on(service.poll_network_once_with_tcp_read(
                NetworkPollSource::Pump,
                None,
                true,
                NetworkPollScope::Pair {
                    pair,
                    interface_wide: pair == 0,
                },
                &poll,
            ))
            .expect("the pump drives its pair");
            assert_eq!(
                outcome.progress.received_frames, 1,
                "the pump on pair {pair} takes the segment off its ring"
            );
        };
        let read_all = || {
            let now = StackInstant::from_nanos(service.now_nanos());
            match service.inner.state.with_handle(stream, |shard| {
                shard.poll_tcp_read(stream, SEGMENT_BYTES * 4, now)
            }) {
                Ok(TcpReadProgress::Data(bytes)) => bytes.to_vec(),
                Ok(_) => panic!("the stream should have data to read"),
                Err(error) => panic!("the stream should be readable: {error}"),
            }
        };

        // Established before the departure, the way the other
        // connection fixtures establish one.
        let (frame, len) = segment(100, TcpFlags::SYN.union(TcpFlags::ACK), &[]);
        service
            .inner
            .state
            .shard_at(owner)
            .lock()
            .stack
            .receive_frame(&frame[..len], StackInstant::from_nanos(1))
            .expect("the SYN-ACK should establish the connection");

        // Processor 1 departs: its pair stops being live, and shard 1
        // folds onto pair 0, which processor 0's pump drains.
        let online = online_set(&[0, 1], 2);
        service.hand_off_pair(ProcessorId::new(1), &online);
        online.remove(ProcessorId::new(1));
        assert_eq!(device.live_pairs(), 1);
        assert_eq!(service.inner.pairs.pair_of_shard(owner), 0);
        let sent_before = device.transmitted_frames().len();
        let first = [b'a'; SEGMENT_BYTES];
        let (frame, len) = segment(101, TcpFlags::ACK, &first);
        device.deliver_on(0, &frame[..len]);
        pump_round(0);
        assert_eq!(
            service.inner.state.frame_counts(owner).0,
            1,
            "the segment drained off pair 0 reached the stream's shard"
        );
        let counters = service.inner.state.tcp_counters(owner);
        assert_eq!(
            (
                counters.receive_queued_bytes,
                counters.out_of_order_queued_bytes,
                counters.sockets
            ),
            (SEGMENT_BYTES as u64, 0, 1)
        );
        assert_eq!(read_all(), first);
        assert!(
            device.transmitted_frames().len() > sent_before,
            "the departed shard's acknowledgement left through pair 0's pump"
        );

        // Processor 1 is back and takes pair 1 up again.
        service.take_up_pair(ProcessorId::new(1));
        assert_eq!(device.live_pairs(), 2);
        assert_eq!(service.inner.pairs.pair_of_shard(owner), 1);
        let sent_before = device.transmitted_frames().len();
        let second = [b'b'; SEGMENT_BYTES];
        let sequence = 101 + u32::try_from(SEGMENT_BYTES).expect("segment fits");
        let (frame, len) = segment(sequence, TcpFlags::ACK, &second);
        device.deliver_on(1, &frame[..len]);
        pump_round(1);
        assert_eq!(read_all(), second);
        assert!(device.transmitted_frames().len() > sent_before);
        assert_eq!(
            device.transmitted_pairs()[sent_before..].to_vec(),
            alloc::vec![1; device.transmitted_frames().len() - sent_before],
            "the shard submits on its own pair again"
        );
    }

    /// A device reporting more pairs than the machine has processors
    /// is a bring-up bug — the clamp exists so this cannot happen — so
    /// the assignment fails fast naming both counts rather than
    /// leaving the tail pairs to collect frames nobody drains.
    #[test]
    #[should_panic(expected = "queue pairs on a 2-processor machine")]
    fn a_pair_count_past_the_processor_count_fails_fast() {
        let service = test_network_service_smp(2, RecordingNetworkInterface::new(4));
        let _ = service.pump_assignment_for(helios_hal::cpu::ProcessorId::new(0));
    }

    /// Of the pumps, only the bootstrap processor's arms the
    /// interface-wide channel: a link or configuration event arrives on
    /// no pair, and that pump is the one that acts on them. The others
    /// park on their pair's mark alone.
    #[test]
    fn only_the_bootstrap_pumps_wait_arms_the_device_wide_channel() {
        let service = test_network_service_smp(4, RecordingNetworkInterface::new(4));
        for processor in 0..4u16 {
            let assignment = service
                .pump_assignment_for(helios_hal::cpu::ProcessorId::new(processor))
                .expect("every processor owns a pair when the counts match");
            let wait = service.pump_shard_wait(assignment.pair, assignment.interface_wide);
            assert_eq!(
                wait.device.device.is_some(),
                processor == 0,
                "the device-wide leg belongs to the bootstrap pump alone"
            );
        }
    }

    /// And armed is what it has to be: a link or configuration event
    /// ends the bootstrap pump's park and ends no other pair's.
    #[test]
    fn a_device_wide_event_wakes_the_bootstrap_pump_alone() {
        let service = test_network_service_smp(4, RecordingNetworkInterface::new(4));
        let device = service.inner.device.clone();

        let bootstrap_wait = service.pump_shard_wait(0, true);
        let pair_wait = service.pump_shard_wait(1, false);

        device.complete_device();

        let mut bootstrap_parked = core::pin::pin!(
            service.wait_for_shard_progress(bootstrap_wait, core::time::Duration::from_secs(3600))
        );
        assert!(
            block_on(poll_once(bootstrap_parked.as_mut())).is_some(),
            "the interface-wide event is the bootstrap pump's to hear"
        );
        let mut pair_parked = core::pin::pin!(
            service.wait_for_shard_progress(pair_wait, core::time::Duration::from_secs(3600))
        );
        assert!(
            block_on(poll_once(pair_parked.as_mut())).is_none(),
            "a pair's pump parks on its pair alone"
        );
    }

    /// A service over an interface that reports events and moves no
    /// frames, on a machine of `processors` processors — the fixture
    /// the pump-ownership tests need, since the shard set is sized to
    /// the processors the machine reports.
    fn test_network_service_smp(
        processors: usize,
        device: RecordingNetworkInterface,
    ) -> super::NetworkService<RecordingSmpCpu, RecordingNetworkInterface> {
        let cpu = RecordingSmpCpu::new(0, processors);
        super::NetworkService::new(
            cpu.clone(),
            crate::test_support::single_node_pool(processors),
            crate::test_support::test_profile_sink(),
            crate::test_support::test_uptime_clock(),
            crate::test_support::test_timer(cpu),
            device,
            test_root_entropy(),
        )
    }

    /// The address family a resolution test runs over.
    #[derive(Clone, Copy)]
    enum ResolutionFamily {
        Ipv4,
        Ipv6,
    }

    /// What one transmitted frame was, as far as the resolution tests
    /// care.
    #[derive(Clone, Debug)]
    enum Wire {
        /// An ARP request or a Neighbor Solicitation.
        Resolution,
        Tcp {
            flags: TcpFlags,
            payload: Vec<u8>,
        },
        Other,
    }

    impl ResolutionFamily {
        const LOCAL_V4: Ipv4Address = Ipv4Address::new([192, 0, 2, 10]);
        const PEER_V4: Ipv4Address = Ipv4Address::new([192, 0, 2, 20]);
        /// The device's own address, which every frame a test injects is
        /// addressed to.
        const LOCAL_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];

        fn local(self) -> IpAddress {
            match self {
                Self::Ipv4 => IpAddress::Ipv4(Self::LOCAL_V4),
                Self::Ipv6 => IpAddress::Ipv6(connect_local()),
            }
        }

        fn peer(self) -> IpAddress {
            match self {
                Self::Ipv4 => IpAddress::Ipv4(Self::PEER_V4),
                Self::Ipv6 => IpAddress::Ipv6(connect_remote()),
            }
        }

        fn configure(self, shard: &mut NetworkShard) {
            match self {
                Self::Ipv4 => shard
                    .stack
                    .add_ipv4_address(Ipv4Cidr::new(Self::LOCAL_V4, 24)),
                Self::Ipv6 => shard
                    .stack
                    .add_ipv6_address(Ipv6Cidr::new(connect_local(), 64)),
            }
            .expect("test address should be accepted");
        }

        /// The peer's answer to a request for its link-layer address: an
        /// ARP reply or a solicited Neighbor Advertisement.
        fn resolution_reply(self) -> Vec<u8> {
            let mut frame = [0; ETHERNET_FRAME_BYTES];
            let len = match self {
                Self::Ipv4 => {
                    let offset = EthernetFrame::encode_header(
                        &mut frame,
                        Self::LOCAL_MAC,
                        PEER_MAC,
                        EthernetProtocol::Arp,
                    )
                    .expect("test Ethernet header should fit");
                    offset
                        + ArpPacket {
                            operation: ArpOperation::Reply,
                            sender_hardware: PEER_MAC,
                            sender_protocol: Self::PEER_V4,
                            target_hardware: Self::LOCAL_MAC,
                            target_protocol: Self::LOCAL_V4,
                        }
                        .encode(&mut frame[offset..])
                        .expect("test ARP reply should fit")
                }
                Self::Ipv6 => {
                    let mut body = [0u8; Icmpv6Packet::NEIGHBOR_MESSAGE_LEN];
                    Icmpv6Packet::encode_neighbor_advertisement(
                        &mut body,
                        connect_remote(),
                        connect_local(),
                        connect_remote(),
                        PEER_MAC,
                    )
                    .expect("test Neighbor Advertisement should fit");
                    let mut offset = EthernetFrame::encode_header(
                        &mut frame,
                        Self::LOCAL_MAC,
                        PEER_MAC,
                        EthernetProtocol::Ipv6,
                    )
                    .expect("test Ethernet header should fit");
                    offset += Ipv6Packet::encode_header(
                        &mut frame[offset..],
                        connect_remote(),
                        connect_local(),
                        IpProtocol::Icmpv6,
                        body.len(),
                        255,
                    )
                    .expect("test IPv6 header should fit");
                    frame[offset..offset + body.len()].copy_from_slice(&body);
                    offset + body.len()
                }
            };
            frame[..len].to_vec()
        }

        /// A segment from the peer to the device.
        fn tcp_from_peer(self, header: TcpHeader) -> Vec<u8> {
            let (frame, len) = match self {
                Self::Ipv4 => ipv4_tcp_frame(Self::PEER_V4, Self::LOCAL_V4, header, &[]),
                Self::Ipv6 => ipv6_tcp_frame(connect_remote(), connect_local(), header),
            };
            frame[..len].to_vec()
        }

        fn classify(self, frame: &[u8]) -> Wire {
            let Some(ethernet) = EthernetFrame::parse(frame) else {
                return Wire::Other;
            };
            let tcp = match self {
                Self::Ipv4 => {
                    if ethernet.protocol == EthernetProtocol::Arp {
                        return Wire::Resolution;
                    }
                    let Some(ipv4) = Ipv4Packet::parse(ethernet.payload) else {
                        return Wire::Other;
                    };
                    (ipv4.protocol == IpProtocol::Tcp).then(|| TcpPacket::parse(ipv4.payload))
                }
                Self::Ipv6 => {
                    let Some(ipv6) = Ipv6Packet::parse(ethernet.payload) else {
                        return Wire::Other;
                    };
                    if ipv6.next_header == IpProtocol::Icmpv6 {
                        return Wire::Resolution;
                    }
                    (ipv6.next_header == IpProtocol::Tcp).then(|| TcpPacket::parse(ipv6.payload))
                }
            };
            match tcp.flatten() {
                Some(tcp) => Wire::Tcp {
                    flags: tcp.flags,
                    payload: tcp.payload.to_vec(),
                },
                None => Wire::Other,
            }
        }
    }

    const PEER_PORT: u16 = 80;
    const LOCAL_SEQUENCE: u32 = 7;
    const PEER_SEQUENCE: u32 = 100;
    /// The shard the resolution tests open their connection on: not the
    /// default one.
    const OWNER: usize = 1;

    /// Two shards on two pairs, both with the local address and the
    /// control plane's copy of the first, and a connection opened on
    /// the second shard, which asks for the peer's address when polled.
    struct ConnectOnSecondShard {
        service: super::NetworkService<RecordingSmpCpu, RecordingNetworkInterface>,
        device: RecordingNetworkInterface,
        local_port: u16,
        socket: helios_netstack::SocketId,
    }

    impl ConnectOnSecondShard {
        fn open(family: ResolutionFamily) -> Self {
            let device = RecordingNetworkInterface::accepting_transmissions(2);
            let service = test_network_service_smp(2, device.clone());
            let state = &service.inner.state;
            assert_eq!(state.shard_count(), 2);
            for idx in 0..2 {
                family.configure(&mut state.shard_at(idx).lock());
            }
            service
                .inner
                .control
                .publish_from_shard(&state.shard_at(0).lock());
            let local_port = (49_152..u16::MAX)
                .find(|port| {
                    super::shard_idx_for_flow(family.local(), *port, family.peer(), PEER_PORT, 2)
                        == OWNER
                })
                .expect("some ephemeral port hashes to the second shard");
            let socket = {
                let mut shard = state.shard_at(OWNER).lock();
                let socket = shard
                    .stack
                    .open_tcp_connect(
                        TcpEndpoint {
                            address: family.local(),
                            port: local_port,
                        },
                        TcpEndpoint {
                            address: family.peer(),
                            port: PEER_PORT,
                        },
                        LOCAL_SEQUENCE,
                    )
                    .expect("the test connection should allocate a socket");
                shard.insert_tcp_stream(socket);
                socket
            };
            Self {
                service,
                device,
                local_port,
                socket,
            }
        }
    }

    /// Issue #809, the sequence the first connection of a boot takes: a
    /// connect whose flow hashes to a shard other than the default one
    /// asks for the peer's address from that shard, the reply is
    /// learned on the default shard, and the connection's own shard
    /// receives its SYN-ACK. The request that shard made is its own
    /// business and must not reach the control plane, where it would
    /// replace the resolved neighbour on every shard.
    fn a_pending_resolution_on_another_shard_leaves_the_resolved_neighbor(
        family: ResolutionFamily,
    ) {
        let ConnectOnSecondShard {
            service,
            device,
            local_port,
            socket,
        } = ConnectOnSecondShard::open(family);
        let state = &service.inner.state;

        // One interface-scope poll, and what it put on the wire.
        let mut seen = 0;
        let mut poll = || {
            block_on(service.poll_network_once(NetworkPollSource::Tcp))
                .expect("the poll should drive the device");
            let frames = device.transmitted_frames();
            let new = frames[seen..]
                .iter()
                .map(|frame| family.classify(frame))
                .collect::<Vec<_>>();
            seen = frames.len();
            new
        };

        let wire = poll();
        assert!(
            wire.iter().any(|wire| matches!(wire, Wire::Resolution)),
            "the shard asks for the peer's address: {wire:?}"
        );
        assert!(
            !wire.iter().any(|wire| matches!(wire, Wire::Tcp { .. })),
            "nothing is sent before the address is known: {wire:?}"
        );

        // The reply lands on the default shard. The next poll learns it,
        // and the one after hands it to the connection's shard.
        device.deliver_on(0, &family.resolution_reply());
        let wire = [poll(), poll()].concat();
        assert!(
            wire.iter().any(|wire| matches!(
                wire,
                Wire::Tcp { flags, .. } if flags.contains(TcpFlags::SYN)
            )),
            "the SYN leaves once the address is known: {wire:?}"
        );

        device.deliver_on(
            0,
            &family.tcp_from_peer(TcpHeader {
                source_port: PEER_PORT,
                destination_port: local_port,
                sequence: PEER_SEQUENCE,
                acknowledgement: LOCAL_SEQUENCE.wrapping_add(1),
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            }),
        );
        poll();

        state
            .shard_at(OWNER)
            .lock()
            .stack
            .tcp_send_bytes(socket, &mut Bytes::from_static(b"hello"))
            .expect("data should queue on the established socket");
        let wire = poll();

        for idx in 0..2 {
            let shard = state.shard_at(idx).lock();
            assert!(
                shard.stack.neighbors().any(|entry| {
                    entry.ip == family.peer()
                        && entry.mac == PEER_MAC
                        && entry.state == NeighborState::Reachable
                }),
                "shard {idx} lost the peer's resolved address"
            );
        }
        assert!(
            wire.iter().any(|wire| matches!(
                wire,
                Wire::Tcp { payload, .. } if payload == b"hello"
            )),
            "the poll sends the data: {wire:?}"
        );
        assert!(
            !wire.iter().any(|wire| matches!(wire, Wire::Resolution)),
            "the poll asks for nothing the shards already know: {wire:?}"
        );
    }

    #[test]
    fn a_pending_ipv4_resolution_on_another_shard_leaves_the_resolved_neighbor() {
        a_pending_resolution_on_another_shard_leaves_the_resolved_neighbor(ResolutionFamily::Ipv4);
    }

    #[test]
    fn a_pending_ipv6_resolution_on_another_shard_leaves_the_resolved_neighbor() {
        a_pending_resolution_on_another_shard_leaves_the_resolved_neighbor(ResolutionFamily::Ipv6);
    }

    /// Issue #847: a writer parked on a shut peer window sleeps until
    /// the stack's next protocol deadline. The pacing time the last
    /// send left behind is long past, and a deadline already past
    /// would arm a zero timer and spin the writer through the stack
    /// for as long as the window stays shut.
    #[test]
    fn a_writer_parked_on_a_closed_window_does_not_drive_the_stack_until_it_opens() {
        const PEER_PORT: u16 = 80;
        const LOCAL_PORT: u16 = 49_152;
        const LOCAL_SEQUENCE: u32 = 7;
        const PEER_SEQUENCE: u32 = 100;
        const FIRST_WRITE: &[u8] = b"hello";
        // The drives a connect, a send and a parked write take, with
        // room over. A spinning writer passes it within one poll.
        const DRIVES_UNTIL_PARKED: u64 = 8;
        const SECOND: u64 = 1_000_000_000;
        const HANDSHAKE_ROUND_TRIP: u64 = 10_000_000;

        let family = ResolutionFamily::Ipv4;
        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let cpu = ManualClockCpu::new();
        let service = super::NetworkService::new(
            cpu.clone(),
            crate::test_support::single_node_pool(1),
            crate::test_support::test_profile_sink(),
            crate::test_support::test_uptime_clock(),
            crate::test_support::test_timer(cpu.clone()),
            device.clone(),
            test_root_entropy(),
        );
        let state = &service.inner.state;
        family.configure(&mut state.shard_at(0).lock());
        service
            .inner
            .control
            .publish_from_shard(&state.shard_at(0).lock());
        let stream = {
            let mut shard = state.shard_at(0).lock();
            let socket = shard
                .stack
                .open_tcp_connect(
                    TcpEndpoint {
                        address: family.local(),
                        port: LOCAL_PORT,
                    },
                    TcpEndpoint {
                        address: family.peer(),
                        port: PEER_PORT,
                    },
                    LOCAL_SEQUENCE,
                )
                .expect("the test connection should allocate a socket");
            shard.insert_tcp_stream(socket)
        };
        let poll = || {
            block_on(service.poll_network_once(NetworkPollSource::Tcp))
                .expect("the poll should drive the device");
        };
        let from_peer = |sequence_offset: u32, acknowledged: u32, flags, window_size| {
            device.deliver_on(
                0,
                &family.tcp_from_peer(TcpHeader {
                    source_port: PEER_PORT,
                    destination_port: LOCAL_PORT,
                    sequence: PEER_SEQUENCE.wrapping_add(sequence_offset),
                    acknowledgement: LOCAL_SEQUENCE.wrapping_add(acknowledged),
                    flags,
                    window_size,
                }),
            );
        };

        poll();
        device.deliver_on(0, &family.resolution_reply());
        poll();
        poll();
        // The handshake's round trip is what gives the connection the
        // pacing rate its sends are spaced by.
        cpu.advance(HANDSHAKE_ROUND_TRIP);
        from_peer(0, 1, TcpFlags::SYN.union(TcpFlags::ACK), u16::MAX);
        poll();

        // The peer takes the first write, then shuts its window, long
        // after the pacing time that write set.
        block_on(service.tcp_write_some_bytes(stream, Bytes::from_static(FIRST_WRITE), u64::MAX))
            .expect("the established stream should take a write");
        cpu.advance(SECOND);
        from_peer(1, 1 + FIRST_WRITE.len() as u32, TcpFlags::ACK, 0);
        poll();

        // A write that fills the send queue and has nowhere to send it.
        let drives_before = device.receive_drains();
        device.panic_past_receive_drains(drives_before + DRIVES_UNTIL_PARKED);
        let writer = service.tcp_write_all_bytes(
            stream,
            Bytes::from(alloc::vec![0xa5; TCP_TRANSMIT_BUFFER_BYTES + 4096]),
            u64::MAX,
        );
        let mut writer = core::pin::pin!(writer);
        assert!(
            block_on(poll_once(writer.as_mut())).is_none(),
            "the write parks on the closed window"
        );
        let drives_parked = device.receive_drains() - drives_before;
        assert!(drives_parked <= DRIVES_UNTIL_PARKED);
        // The window opens: the wake the ACK raises is the one drive
        // that sends again. Once the window drains the transmit queue,
        // the remaining 4 KiB either finishes on this poll or stays parked.
        let frames_before = device.transmitted_frames().len();
        from_peer(1, 1 + FIRST_WRITE.len() as u32, TcpFlags::ACK, u16::MAX);
        if let Some(result) = block_on(poll_once(writer.as_mut())) {
            result.expect("the opened window write succeeds rather than failing");
        }
        let wire = device.transmitted_frames()[frames_before..]
            .iter()
            .map(|frame| family.classify(frame))
            .collect::<Vec<_>>();
        assert!(
            wire.iter()
                .any(|wire| matches!(wire, Wire::Tcp { payload, .. } if !payload.is_empty())),
            "the opened window releases the queued bytes: {wire:?}"
        );
        assert!(
            device.receive_drains() - drives_before <= 2 * DRIVES_UNTIL_PARKED,
            "the window opening costs a bounded number of drives"
        );
    }

    /// One poll of the receive path of queue pair `pair`, as that pair's
    /// pump runs it: it takes the pair's frames and never synchronizes
    /// the control plane.
    fn poll_pair_without_synchronizing(
        service: &super::NetworkService<RecordingSmpCpu, RecordingNetworkInterface>,
        pair: usize,
    ) {
        let poll = NetworkPollState::new(
            service.inner.poll.base_rx_budget,
            service.inner.poll.base_tx_completion_budget,
            service.inner.poll.base_tx_frame_budget,
        );
        block_on(service.poll_network_once_with_tcp_read(
            NetworkPollSource::Pump,
            None,
            true,
            NetworkPollScope::Pair {
                pair,
                interface_wide: false,
            },
            &poll,
        ))
        .expect("the pair's pump drains it");
    }

    /// Issue #809: the Neighbor Advertisement lands on the default
    /// shard's pair, and the pump that drains that pair never
    /// synchronizes the control plane. The shard that asked is answered
    /// by the dispatch itself, and its waiters are signalled.
    #[test]
    fn a_neighbor_advertisement_answers_the_shard_that_asked_without_a_synchronization() {
        a_resolution_reply_answers_the_shard_that_asked_without_a_synchronization(
            ResolutionFamily::Ipv6,
        );
    }

    /// Issue #899: an ARP reply is answered the same way, so a connect
    /// on a shard other than the default one does not wait for the
    /// control plane's next synchronization.
    #[test]
    fn an_arp_reply_answers_the_shard_that_asked_without_a_synchronization() {
        a_resolution_reply_answers_the_shard_that_asked_without_a_synchronization(
            ResolutionFamily::Ipv4,
        );
    }

    fn a_resolution_reply_answers_the_shard_that_asked_without_a_synchronization(
        family: ResolutionFamily,
    ) {
        let fixture = ConnectOnSecondShard::open(family);
        let service = &fixture.service;
        block_on(service.poll_network_once(NetworkPollSource::Tcp))
            .expect("the poll should drive the device");
        assert!(
            service
                .inner
                .state
                .shard_at(OWNER)
                .lock()
                .stack
                .neighbors()
                .all(|entry| entry.ip != family.peer()),
            "the shard has only asked"
        );

        // The mark is sampled before the answer arrives, the way every
        // operation takes its own.
        let asker_wait = service.shard_wait(OWNER);
        fixture.device.deliver_on(0, &family.resolution_reply());
        let mut parked = core::pin::pin!(
            service.wait_for_shard_progress(asker_wait, core::time::Duration::from_secs(3600))
        );
        assert!(
            block_on(poll_once(parked.as_mut())).is_none(),
            "a frame on pair 0 is not an event the asker's wait watches"
        );

        poll_pair_without_synchronizing(service, 0);

        assert!(
            block_on(poll_once(parked.as_mut())).is_some(),
            "the answered shard's waiters are signalled"
        );
        let learned = |entry: NeighborEntry| {
            entry.ip == family.peer()
                && entry.mac == PEER_MAC
                && entry.state == NeighborState::Reachable
        };
        assert!(
            service
                .inner
                .state
                .shard_at(OWNER)
                .lock()
                .stack
                .neighbors()
                .any(learned),
            "the shard that asked holds the answer"
        );
        assert!(
            service
                .inner
                .control
                .state
                .read()
                .neighbors
                .iter()
                .any(learned),
            "the control plane holds it"
        );
    }

    /// An advertisement for an address no shard asked about creates no
    /// entry anywhere, on the shard that received it or on the control
    /// plane (RFC 4861 section 7.2.5).
    #[test]
    fn an_unasked_neighbor_advertisement_creates_no_entry_on_any_shard() {
        an_unasked_resolution_reply_creates_no_entry_on_any_shard(ResolutionFamily::Ipv6);
    }

    /// An ARP reply nobody asked for is not learned through the answer
    /// path, on any shard but the one that received it.
    #[test]
    fn an_unasked_arp_reply_is_not_offered_to_another_shard() {
        let family = ResolutionFamily::Ipv4;
        let device = RecordingNetworkInterface::accepting_transmissions(2);
        let service = test_network_service_smp(2, device.clone());
        let state = &service.inner.state;
        for idx in 0..2 {
            family.configure(&mut state.shard_at(idx).lock());
        }

        device.deliver_on(0, &family.resolution_reply());
        poll_pair_without_synchronizing(&service, 0);

        assert!(
            state
                .shard_at(1)
                .lock()
                .stack
                .neighbors()
                .all(|entry| entry.ip != family.peer()),
            "shard 1 took an address nobody asked for"
        );
    }

    fn an_unasked_resolution_reply_creates_no_entry_on_any_shard(family: ResolutionFamily) {
        let device = RecordingNetworkInterface::accepting_transmissions(2);
        let service = test_network_service_smp(2, device.clone());
        let state = &service.inner.state;
        for idx in 0..2 {
            family.configure(&mut state.shard_at(idx).lock());
        }

        device.deliver_on(0, &family.resolution_reply());
        poll_pair_without_synchronizing(&service, 0);
        block_on(service.poll_network_once(NetworkPollSource::Tcp))
            .expect("the poll should drive the device");

        for idx in 0..2 {
            assert!(
                state
                    .shard_at(idx)
                    .lock()
                    .stack
                    .neighbors()
                    .all(|entry| entry.ip != family.peer()),
                "shard {idx} took an address nobody asked for"
            );
        }
        assert!(
            service
                .inner
                .control
                .state
                .read()
                .neighbors
                .iter()
                .all(|entry| entry.ip != family.peer()),
            "the control plane took an address nobody asked for"
        );
    }

    /// The receive rule and the placement rule have to agree, or a
    /// socket is opened on a shard its own frames never reach.
    #[test]
    fn a_frame_lands_on_the_shard_its_flow_was_placed_on() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([198, 51, 100, 20]);
        for shard_count in [1usize, 2, 3, 4, 8] {
            for local_port in [49_152u16, 50_000, 60_123] {
                for peer_port in [53u16, 443, 8080] {
                    let placed = super::shard_idx_for_flow(
                        IpAddress::Ipv4(local),
                        local_port,
                        IpAddress::Ipv4(peer),
                        peer_port,
                        shard_count,
                    );
                    let (frame, len) =
                        ipv4_udp_frame(peer, peer_port, local, local_port, b"payload");
                    assert_eq!(
                        owning_shard(&unhashed(&frame[..len]), shard_count),
                        placed,
                        "the demux and the placement rule must agree"
                    );
                    assert!(placed < shard_count);
                }
            }
        }
    }

    /// A device that reports its hash and one that does not must reach
    /// the same shard for the same frame, or a flow would move when the
    /// backend changes.
    #[test]
    fn a_reported_hash_and_a_computed_one_agree() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([198, 51, 100, 20]);
        for shard_count in [1usize, 2, 3, 4, 8] {
            for peer_port in [53u16, 443, 8080, 40_000] {
                let (frame, len) = ipv4_udp_frame(peer, peer_port, local, 49_153, b"payload");
                let computed = owning_shard(&unhashed(&frame[..len]), shard_count);

                // What the device would have written into the receive
                // header: the same function over the same bytes.
                let tuple = helios_netstack::FlowTuple::ipv4(peer, peer_port, local, 49_153);
                let reported = RxFrame::with_offload(
                    Bytes::copy_from_slice(&frame[..len]),
                    helios_netstack::RxFrameOffload {
                        flow_hash: Some(helios_netstack::flow_hash(&tuple)),
                        ..helios_netstack::RxFrameOffload::none()
                    },
                );
                assert_eq!(
                    owning_shard(&reported, shard_count),
                    computed,
                    "a steered frame and a software-hashed one belong to the same shard"
                );
            }
        }
    }

    /// A DHCP exchange has no address to hash a flow with, so it is
    /// owned by the default shard however its ports would hash.
    #[test]
    fn the_dhcp_exchange_stays_on_the_default_shard() {
        let server = Ipv4Address::new([192, 0, 2, 1]);
        let client = Ipv4Address::new([192, 0, 2, 10]);
        let broadcast = Ipv4Address::new([255, 255, 255, 255]);
        for shard_count in [1usize, 2, 4, 8] {
            let (offer, offer_len) = ipv4_udp_frame(
                server,
                helios_netstack::DHCP_SERVER_PORT,
                client,
                helios_netstack::DHCP_CLIENT_PORT,
                b"offer",
            );
            assert_eq!(
                owning_shard(&unhashed(&offer[..offer_len]), shard_count),
                super::DEFAULT_SHARD_IDX
            );
            let (discover, discover_len) = ipv4_udp_frame(
                Ipv4Address::UNSPECIFIED,
                helios_netstack::DHCP_CLIENT_PORT,
                broadcast,
                helios_netstack::DHCP_SERVER_PORT,
                b"discover",
            );
            assert_eq!(
                owning_shard(&unhashed(&discover[..discover_len]), shard_count),
                super::DEFAULT_SHARD_IDX
            );
        }
    }

    /// An ICMP error quotes the packet that provoked it, so it belongs
    /// to that flow's shard — the one with a socket to tell — and not
    /// to the default shard it would fall back to.
    #[test]
    fn an_icmp_error_follows_the_flow_it_quotes() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let router = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let shard_count = 4;
        let (sent, sent_len) = ipv6_udp_frame(local, 49_153, peer, 53, b"query");
        let (error, error_len) = ipv6_packet_too_big_frame(router, local, &sent[..sent_len], 1280);

        let flow = super::shard_idx_for_flow(
            IpAddress::Ipv6(local),
            49_153,
            IpAddress::Ipv6(peer),
            53,
            shard_count,
        );
        assert_eq!(
            owning_shard(&unhashed(&error[..error_len]), shard_count),
            flow
        );
    }

    /// Frames with no flow at all fall to the default shard, which is
    /// where the control plane that handles them runs.
    #[test]
    fn a_frame_without_a_flow_falls_to_the_default_shard() {
        for shard_count in [1usize, 2, 4] {
            assert_eq!(
                owning_shard(&unhashed(&[]), shard_count),
                super::DEFAULT_SHARD_IDX,
                "an unparseable frame has no flow"
            );
            let mut arp = [0u8; ETHERNET_FRAME_BYTES];
            let len = EthernetFrame::encode_header(
                &mut arp,
                [0x02, 0, 0, 0, 0, 1],
                [0xff; 6],
                EthernetProtocol::Arp,
            )
            .expect("test Ethernet header should fit");
            assert_eq!(
                owning_shard(&unhashed(&arp[..len]), shard_count),
                super::DEFAULT_SHARD_IDX,
                "ARP carries no ports"
            );
        }
    }

    /// A Neighbor Advertisement and an ARP reply answer whichever shard
    /// asked, so they belong to every shard; a Neighbor Solicitation and
    /// an ARP request, which only the default shard's control plane
    /// answers, stay with it.
    #[test]
    fn a_neighbor_advertisement_is_an_answer_for_every_shard() {
        let advertisement = ResolutionFamily::Ipv6.resolution_reply();
        let arp_reply = ResolutionFamily::Ipv4.resolution_reply();
        let (arp_request, arp_request_len) =
            arp_request_frame(ResolutionFamily::PEER_V4, ResolutionFamily::LOCAL_V4);
        let arp_request = &arp_request[..arp_request_len];
        let mut solicitation = [0; ETHERNET_FRAME_BYTES];
        let mut offset = EthernetFrame::encode_header(
            &mut solicitation,
            [0x33, 0x33, 0xff, 0, 0, 1],
            PEER_MAC,
            EthernetProtocol::Ipv6,
        )
        .expect("test Ethernet header should fit");
        let mut body = [0u8; Icmpv6Packet::NEIGHBOR_MESSAGE_LEN];
        Icmpv6Packet::encode_neighbor_solicitation(
            &mut body,
            connect_remote(),
            connect_local().solicited_node_multicast(),
            connect_local(),
            PEER_MAC,
        )
        .expect("test Neighbor Solicitation should fit");
        offset += Ipv6Packet::encode_header(
            &mut solicitation[offset..],
            connect_remote(),
            connect_local().solicited_node_multicast(),
            IpProtocol::Icmpv6,
            body.len(),
            255,
        )
        .expect("test IPv6 header should fit");
        solicitation[offset..offset + body.len()].copy_from_slice(&body);
        let solicitation = &solicitation[..offset + body.len()];

        for shard_count in [1usize, 2, 4, 8] {
            assert!(
                matches!(
                    super::rx_frame_owner(&unhashed(&advertisement), shard_count),
                    super::RxFrameOwner::ResolutionAnswer
                ),
                "an advertisement answers a resolution on any of {shard_count} shards"
            );
            assert_eq!(
                owning_shard(&unhashed(solicitation), shard_count),
                super::DEFAULT_SHARD_IDX,
                "a solicitation is the default shard's to answer"
            );
            assert!(
                matches!(
                    super::rx_frame_owner(&unhashed(&arp_reply), shard_count),
                    super::RxFrameOwner::ResolutionAnswer
                ),
                "an ARP reply answers a resolution on any of {shard_count} shards"
            );
            assert_eq!(
                owning_shard(&unhashed(arp_request), shard_count),
                super::DEFAULT_SHARD_IDX,
                "an ARP request is the default shard's"
            );
        }
    }

    /// Each shard walks its own contiguous slice of the ephemeral
    /// range, so two shards never hand out the same port at once and
    /// every port belongs to exactly one window.
    #[test]
    fn ephemeral_windows_partition_the_range() {
        for shard_count in [1usize, 2, 3, 4, 8] {
            let mut previous_end = None;
            for shard_idx in 0..shard_count {
                let mut shard = NetworkShard::new(
                    test_stack_config(),
                    1,
                    shard_idx,
                    shard_count,
                    test_root_entropy(),
                );
                let (first, last) = shard.ephemeral_window();
                assert!(first <= last);
                match previous_end {
                    None => assert_eq!(first, super::EPHEMERAL_PORT_START),
                    Some(previous) => assert_eq!(first, previous + 1),
                }
                previous_end = Some(last);
                let walk: Vec<u16> = shard.ephemeral_walk().collect();
                assert_eq!(
                    walk.len(),
                    usize::from(last - first) + 1,
                    "a walk tries every port of its window"
                );
                assert!(
                    walk.iter().all(|port| (first..=last).contains(port)),
                    "a walk stays inside its own window"
                );
            }
            assert_eq!(previous_end, Some(super::EPHEMERAL_PORT_END));
        }
    }

    /// An ephemeral port is not the next number after the last one: a
    /// sender who saw one connection's port could otherwise name the
    /// next. Ports come from the root generator, so a run of draws is
    /// neither ascending nor repeating.
    #[test]
    fn ephemeral_ports_are_not_handed_out_in_order() {
        let mut shard = test_network_shard();
        let ports: Vec<u16> = (0..32)
            .map(|_| {
                shard
                    .allocate_udp_local_port()
                    .expect("the window has free ports")
            })
            .collect();
        assert!(
            ports
                .windows(2)
                .any(|pair| pair[1] != pair[0].wrapping_add(1)),
            "consecutive draws were sequential: {ports:?}"
        );
        let mut distinct = ports.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert!(
            distinct.len() > 1,
            "draws from a 16384 port window were all one port: {ports:?}"
        );
        let (first, last) = shard.ephemeral_window();
        assert!(ports.iter().all(|port| (first..=last).contains(port)));
    }

    /// A port a socket already holds is never handed out again, however
    /// the walk starts.
    #[test]
    fn an_ephemeral_port_in_use_is_never_returned() {
        let mut shard = test_network_shard();
        let mut taken = Vec::new();
        for _ in 0..64 {
            let port = shard
                .allocate_udp_local_port()
                .expect("the window has free ports");
            assert!(!taken.contains(&port), "{port} was handed out while bound");
            shard
                .stack
                .open_udp(UdpSocketBinding::wildcard(port))
                .expect("the port the allocator returned binds");
            taken.push(port);
        }
    }

    const CONNECT_REMOTE_PORT: u16 = 443;

    fn connect_local() -> Ipv6Address {
        Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    }

    fn connect_remote() -> Ipv6Address {
        Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
    }

    /// A shard set whose every shard has the local address and a
    /// reachable neighbour, so a connect opened on any of them emits
    /// its SYN.
    fn connect_shard_set(shard_count: usize) -> super::NetworkShardSet {
        super::NetworkShardSet::new(
            crate::test_support::single_node_pool(shard_count),
            |index| {
                let mut shard = NetworkShard::new(
                    test_stack_config(),
                    1 + index as u32,
                    index,
                    shard_count,
                    test_root_entropy(),
                );
                shard
                    .stack
                    .add_ipv6_address(Ipv6Cidr::new(connect_local(), 64))
                    .expect("test address should be accepted");
                shard.stack.learn_neighbor(NeighborEntry {
                    ip: IpAddress::Ipv6(connect_remote()),
                    mac: [0x02, 0, 0, 0, 0, 2],
                    state: NeighborState::Reachable,
                    updated_at: StackInstant::from_nanos(0),
                });
                shard
            },
        )
    }

    fn connect_request() -> super::TcpConnectRequest {
        super::TcpConnectRequest {
            local: IpAddress::Ipv6(connect_local()),
            destination: IpAddress::Ipv6(connect_remote()),
            port: CONNECT_REMOTE_PORT,
            hop_limit: helios_netstack::DEFAULT_HOP_LIMIT,
            opened_at: StackInstant::from_nanos(0),
        }
    }

    /// Opens a connection from `local_port` on `shard` and leaves it
    /// non-closed, so it holds its four-tuple the way a TIME-WAIT
    /// socket does.
    fn hold_four_tuple(shard: &mut NetworkShard, local_port: u16) {
        let request = connect_request();
        shard
            .start_tcp_connect(
                request.local,
                request.destination,
                request.port,
                local_port,
                request.hop_limit,
                request.opened_at,
            )
            .expect("a free four-tuple should open");
    }

    /// The source port of every SYN this shard has queued.
    fn queued_syn_source_ports(shard: &mut NetworkShard) -> Vec<u16> {
        shard
            .stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("TCP SYNs should be queued");
        let mut ports = Vec::new();
        while let Some(frame) = shard.stack.take_outbound() {
            let ethernet =
                EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
            let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
            let tcp = TcpPacket::parse(ipv6.payload).expect("TCP packet should parse");
            assert!(tcp.flags.contains(TcpFlags::SYN));
            ports.push(tcp.source_port);
        }
        ports
    }

    /// The start of the window `first..=last` at the keyed position
    /// `keyed`, for a destination no connect has advanced yet.
    fn fresh_start(first: u16, last: u16, keyed: u32) -> super::ConnectStart {
        super::ConnectStart::new(first, last, keyed, super::ConnectCounters::default())
    }

    /// The candidates of the window `first..=last` for the connect of
    /// `connect_request` from shard `accepting` of `shard_count`, from
    /// the keyed start `keyed` with the destination's counters at zero.
    fn classified_candidates(
        first: u16,
        last: u16,
        keyed: u32,
        accepting: usize,
        shard_count: usize,
    ) -> super::EphemeralCandidates {
        let owners = connect_request().port_owners(shard_count);
        super::EphemeralCandidates::classify(fresh_start(first, last, keyed), |port| {
            owners.owner_of(port) == accepting
        })
    }

    /// The first port a connect from `shard` to `request`'s destination
    /// tries: the own port its start names.
    fn first_connect_port(shard: &NetworkShard, request: &super::TcpConnectRequest) -> u16 {
        let owners = request.port_owners(shard.shard_count);
        let (start, _) = shard.connect_start(request);
        super::EphemeralCandidates::classify(start, |port| owners.owner_of(port) == shard.shard_idx)
            .own_ports()
            .next()
            .expect("the shard owns a port of its window")
            .port
    }

    /// The owner of a port through [`super::PortOwners`] is what
    /// `shard_idx_for_flow` answers for every port of the ephemeral
    /// range, on several shard counts, in both families, and the
    /// default shard answers when the families form no tuple.
    #[test]
    fn port_owners_equal_the_flow_owner_for_every_ephemeral_port() {
        let v4_local = IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 7]));
        let v4_remote = IpAddress::Ipv4(Ipv4Address::new([198, 51, 100, 9]));
        let v6 = connect_request();
        for (local, remote, remote_port) in [
            (v4_local, v4_remote, 443),
            (v6.local, v6.destination, v6.port),
        ] {
            for shard_count in [1usize, 3, 4, 7] {
                let owners = super::PortOwners::new(local, remote, remote_port, shard_count);
                for port in super::EPHEMERAL_PORT_START..=super::EPHEMERAL_PORT_END {
                    assert_eq!(
                        owners.owner_of(port),
                        super::shard_idx_for_flow(local, port, remote, remote_port, shard_count),
                        "port {port} on {shard_count} shards to {remote:?}"
                    );
                }
            }
        }
        let mixed = super::PortOwners::new(v4_local, v6.destination, 443, 4);
        assert_eq!(mixed.owner_of(49_200), super::DEFAULT_SHARD_IDX);
    }

    /// Issue #790: every keyed start a destination can have, on every
    /// shard of a set, counted by the port its first connect takes with
    /// every port free. Each own port is taken `floor(W / n)` or
    /// `ceil(W / n)` times of the `W` starts and no foreign port is
    /// taken, however the shard's own ports are spaced in its window.
    /// Shard counts that do not divide the range leave the last window
    /// longer than the others.
    #[test]
    fn an_ephemeral_connect_takes_each_own_port_equally_often() {
        for shard_count in [3usize, 4, 7] {
            for accepting in 0..shard_count {
                let shard = NetworkShard::new(
                    test_stack_config(),
                    1,
                    accepting,
                    shard_count,
                    test_root_entropy(),
                );
                let (first, last) = shard.ephemeral_window();
                let window = u32::from(last - first) + 1;
                let mut taken = alloc::collections::BTreeMap::<u16, u32>::new();
                // The classification does not depend on the start.
                let owners = connect_request().port_owners(shard_count);
                let is_own: Vec<bool> = (first..=last)
                    .map(|port| owners.owner_of(port) == accepting)
                    .collect();
                let own_count = is_own.iter().filter(|own| **own).count() as u32;
                assert!(own_count != 0, "the fixture needs an own port");
                for keyed in 0..window {
                    let candidates = super::EphemeralCandidates::classify(
                        fresh_start(first, last, keyed),
                        |port| is_own[usize::from(port - first)],
                    );
                    let port = candidates
                        .own_ports()
                        .next()
                        .expect("an own port exists")
                        .port;
                    *taken.entry(port).or_default() += 1;
                }
                assert_eq!(
                    taken.len() as u32,
                    own_count,
                    "every own port is the first candidate of some start \
                     (shards {shard_count}, accepting {accepting})"
                );
                for (port, times) in &taken {
                    assert_eq!(
                        owners.owner_of(*port),
                        accepting,
                        "a foreign port {port} was taken first"
                    );
                    assert!(
                        *times == window / own_count || *times == window.div_ceil(own_count),
                        "port {port} was taken {times} times of {window} starts over \
                         {own_count} own ports (shards {shard_count}, accepting {accepting})"
                    );
                }
            }
        }
    }

    /// The own ports are tried in rank order from the start rank, each
    /// once, and the foreign ports each once from the keyed place, so
    /// together they are the window exactly once.
    #[test]
    fn the_candidates_cover_the_window_once() {
        let first = super::EPHEMERAL_PORT_START;
        let last = first + 1023;
        for draw in [0, 1, 511, 1022, 1023] {
            let candidates = classified_candidates(first, last, draw, 1, 4);
            let own: Vec<u16> = candidates
                .own_ports()
                .map(|candidate| candidate.port)
                .collect();
            let foreign: Vec<u16> = candidates
                .foreign_ports()
                .map(|candidate| candidate.port)
                .collect();
            let mut all = [own.clone(), foreign.clone()].concat();
            all.sort_unstable();
            assert_eq!(all, (first..=last).collect::<Vec<u16>>());
            let lowest = own
                .iter()
                .position(|port| Some(port) == own.iter().min())
                .expect("an own port exists");
            let mut ascending = own;
            ascending.rotate_left(lowest);
            assert!(ascending.windows(2).all(|pair| pair[0] < pair[1]));
            assert_eq!(
                foreign.first().copied(),
                (first + draw as u16..=last)
                    .chain(first..first + draw as u16)
                    .find(|port| !ascending.contains(port)),
                "the foreign ports start at the keyed place"
            );
        }
    }

    /// A connect opens on an own port whenever one is free: with every
    /// own port but one held, every draw takes that one.
    #[test]
    fn an_ephemeral_connect_takes_the_one_free_own_port() {
        const SHARDS: usize = 64;
        let (first, last) = {
            let shard = NetworkShard::new(test_stack_config(), 1, 0, SHARDS, test_root_entropy());
            shard.ephemeral_window()
        };
        let window = u32::from(last - first) + 1;
        let own: Vec<u16> = classified_candidates(first, last, 0, 0, SHARDS)
            .own_ports()
            .map(|candidate| candidate.port)
            .collect();
        assert!(own.len() > 2, "the fixture needs several own ports");
        for draw in (0..window).step_by(7).chain([window - 1]) {
            let state = connect_shard_set(SHARDS);
            let free = own[draw as usize % own.len()];
            let mut shard = state.shard_at(0).lock();
            for port in own.iter().filter(|port| **port != free) {
                hold_four_tuple(&mut shard, *port);
            }
            let candidates = classified_candidates(first, last, draw, 0, SHARDS);

            shard
                .open_tcp_connect_along_own_flows(&candidates, connect_request())
                .expect("an in-use candidate is not a failure")
                .expect("the one free own port opens");

            assert_eq!(
                queued_syn_source_ports(&mut shard)
                    .into_iter()
                    .filter(|port| *port == free)
                    .count(),
                1,
                "draw {draw} did not take the one free own port"
            );
        }
    }

    /// The owners of the local ports of a flow to the resolver
    /// [`connect_remote`] on the DNS port, as `open_resolver_socket`
    /// builds them.
    fn resolver_owners(shard_count: usize) -> super::PortOwners {
        super::PortOwners::new(
            IpAddress::Ipv6(connect_local()),
            IpAddress::Ipv6(connect_remote()),
            super::DNS_PORT,
            shard_count,
        )
    }

    /// Binds `port` on `shard` the way a datagram socket holds it.
    fn hold_udp_port(shard: &mut NetworkShard, port: u16) {
        shard
            .stack
            .open_udp(UdpSocketBinding::wildcard(port))
            .expect("a free datagram port binds");
    }

    /// Issue #831: every draw the resolver's port allocation can make,
    /// on every shard of a set, through the allocation function with
    /// every port free. Each own port is returned `floor(W / n)` or
    /// `ceil(W / n)` times of the `W` draws and no foreign port is,
    /// however the shard's own ports are spaced in its window.
    #[test]
    fn a_resolver_port_is_drawn_equally_often_from_each_own_port() {
        for shard_count in [3usize, 4, 7] {
            let state = connect_shard_set(shard_count);
            let owners = resolver_owners(shard_count);
            for accepting in 0..shard_count {
                let shard = state.shard_at(accepting).lock();
                let (first, last) = shard.ephemeral_window();
                let window = u32::from(last - first) + 1;
                let is_own: Vec<bool> = (first..=last)
                    .map(|port| owners.owner_of(port) == accepting)
                    .collect();
                let own_count = is_own.iter().filter(|own| **own).count() as u32;
                assert!(own_count != 0, "the fixture needs an own port");
                let mut taken = alloc::collections::BTreeMap::<u16, u32>::new();
                for draw in 0..window {
                    let candidates = super::EphemeralCandidates::classify(
                        super::ConnectStart::new(
                            first,
                            last,
                            draw,
                            super::ConnectCounters::default(),
                        ),
                        |port| is_own[usize::from(port - first)],
                    );
                    let port = shard
                        .allocate_udp_local_port_for(&candidates)
                        .expect("every port is free");
                    *taken.entry(port).or_default() += 1;
                }
                assert_eq!(
                    taken.len() as u32,
                    own_count,
                    "every own port is returned for some draw \
                     (shards {shard_count}, accepting {accepting})"
                );
                for (port, times) in &taken {
                    assert!(
                        is_own[usize::from(port - first)],
                        "a foreign port {port} was returned"
                    );
                    assert!(
                        *times == window / own_count || *times == window.div_ceil(own_count),
                        "port {port} was returned {times} times of {window} draws over \
                         {own_count} own ports (shards {shard_count}, accepting {accepting})"
                    );
                }
            }
        }
    }

    /// The allocation takes an own port whenever one is free: with
    /// every own port but one bound, every draw returns that one.
    #[test]
    fn a_resolver_port_is_the_one_free_own_port() {
        const SHARDS: usize = 64;
        let state = connect_shard_set(SHARDS);
        let owners = resolver_owners(SHARDS);
        let mut shard = state.shard_at(0).lock();
        let (first, last) = shard.ephemeral_window();
        let window = u32::from(last - first) + 1;
        let own: Vec<u16> = (first..=last)
            .filter(|port| owners.owner_of(*port) == 0)
            .collect();
        assert!(own.len() > 2, "the fixture needs several own ports");
        let free = own[own.len() / 2];
        for port in own.iter().filter(|port| **port != free) {
            hold_udp_port(&mut shard, *port);
        }
        for draw in 0..window {
            let candidates = super::EphemeralCandidates::classify(
                super::ConnectStart::new(first, last, draw, super::ConnectCounters::default()),
                |port| owners.owner_of(port) == 0,
            );
            assert_eq!(
                shard.allocate_udp_local_port_for(&candidates).ok(),
                Some(free),
                "draw {draw} did not take the one free own port"
            );
        }
    }

    /// With no own port free a free foreign port is returned, and with
    /// the whole window bound the allocation fails.
    #[test]
    fn a_resolver_port_falls_back_to_a_foreign_port_then_fails() {
        // A window small enough to bind whole: the stack holds
        // `MAX_UDP_SOCKETS` datagram sockets, and the window is 128.
        const SHARDS: usize = 128;
        let state = connect_shard_set(SHARDS);
        let owners = resolver_owners(SHARDS);
        // Classifies under the shard's own lock, so it comes first.
        // The first shard whose window holds an own port.
        let (accepting, candidates) = (0..SHARDS)
            .map(|accepting| {
                (
                    accepting,
                    state.classify_ephemeral_window(accepting, &owners),
                )
            })
            .find(|(_, candidates)| candidates.own_ports().next().is_some())
            .expect("the fixture needs a shard with an own port");
        let mut shard = state.shard_at(accepting).lock();
        let (first, last) = shard.ephemeral_window();
        for candidate in candidates.own_ports() {
            hold_udp_port(&mut shard, candidate.port);
        }

        let port = shard
            .allocate_udp_local_port_for(&candidates)
            .expect("a foreign port is free");
        assert!((first..=last).contains(&port));
        assert_ne!(owners.owner_of(port), accepting, "an own port was returned");

        for foreign in (first..=last).filter(|port| owners.owner_of(*port) != accepting) {
            hold_udp_port(&mut shard, foreign);
        }
        let error = shard
            .allocate_udp_local_port_for(&candidates)
            .expect_err("the whole window is bound");
        assert_eq!(error.detail, crate::NetworkErrorDetail::UdpNoEphemeralPorts);
    }

    /// Issue #788: a walk that starts on ports whose four-tuple to this
    /// remote a lingering connection still holds takes the next
    /// candidate instead of failing the connect.
    #[test]
    fn an_ephemeral_connect_skips_a_port_whose_four_tuple_is_held() {
        const HELD: u16 = 3;
        let state = connect_shard_set(1);
        let mut shard = state.shard_at(0).lock();
        let (first, last) = shard.ephemeral_window();
        for offset in 0..HELD {
            hold_four_tuple(&mut shard, first + offset);
        }
        let candidates = classified_candidates(first, last, 0, 0, 1);

        shard
            .open_tcp_connect_along_own_flows(&candidates, connect_request())
            .expect("an in-use candidate is not a failure")
            .expect("the candidate after the held ones opens");

        let mut ports = queued_syn_source_ports(&mut shard);
        ports.sort_unstable();
        let expected: Vec<u16> = (first..=first + HELD).collect();
        assert_eq!(
            ports, expected,
            "the new connection takes the first port after the held run"
        );
    }

    /// Issue #899: a connection belongs to the processor its caller
    /// names, not to whichever processor polls the connect task, so a
    /// connect handed to the global queue still opens on its owner's
    /// shard.
    #[test]
    fn a_connect_opens_on_the_shard_of_the_processor_that_requested_it() {
        for requested in 0..2u16 {
            let device = RecordingNetworkInterface::accepting_transmissions(2);
            let service = test_network_service_smp(2, device);
            let state = &service.inner.state;
            for idx in 0..2 {
                let mut shard = state.shard_at(idx).lock();
                shard
                    .stack
                    .add_ipv6_address(Ipv6Cidr::new(connect_local(), 64))
                    .expect("test address should be accepted");
                shard.stack.learn_neighbor(NeighborEntry {
                    ip: IpAddress::Ipv6(connect_remote()),
                    mac: PEER_MAC,
                    state: NeighborState::Reachable,
                    updated_at: StackInstant::from_nanos(0),
                });
            }

            // The task that runs the connect is polled by processor 0,
            // wherever the caller asked for it to belong.
            crate::test_processor_identity::set(helios_hal::cpu::ProcessorId::new(0));
            let mut connect = core::pin::pin!(service.tcp_connect_address(
                crate::NetworkIpAddress::Ipv6(connect_remote()),
                CONNECT_REMOTE_PORT,
                0,
                helios_netstack::DEFAULT_HOP_LIMIT,
                helios_hal::cpu::ProcessorId::new(requested),
                u64::MAX,
            ));
            assert!(
                block_on(poll_once(connect.as_mut())).is_none(),
                "no peer answers, so the handshake is still open"
            );

            for idx in 0..2 {
                let has_connection = state
                    .shard_at(idx)
                    .lock()
                    .stack
                    .next_tcp_deadline()
                    .is_some();
                assert_eq!(
                    has_connection,
                    idx == usize::from(requested),
                    "a connect requested for processor {requested} opened on shard {idx}"
                );
            }
        }
    }

    /// A connect that does not name its port keeps succeeding as
    /// four-tuples to one remote accumulate, and never reuses a port.
    #[test]
    fn repeated_ephemeral_connects_to_one_remote_never_collide() {
        const CONNECTS: usize = 100;
        let state = connect_shard_set(2);
        let mut ports = Vec::new();
        for _ in 0..CONNECTS {
            let stream = state
                .open_ephemeral_tcp_connect(0, connect_request())
                .expect("every connect finds a port");
            let owner = state.shard_idx_for_handle(stream);
            ports.extend(queued_syn_source_ports(&mut state.shard_at(owner).lock()));
        }
        let mut distinct = ports.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(ports.len(), CONNECTS);
        assert_eq!(
            distinct.len(),
            CONNECTS,
            "a local port was handed out twice"
        );
    }

    /// Connects to one remote, each closed before the next (so the
    /// four-tuple is free again, as it is for a guest that closed second
    /// or whose peer holds no state), never take a local port twice
    /// while the accepting shard's own-flow candidates of the window are
    /// not exhausted. The design's bound: a connect takes the first free
    /// own port at or after its start rank and the next start is the rank
    /// after it, so the taken ports ascend through the window's own ports
    /// and the first repeat is the connect after the last of them. This
    /// is the issue #881 reuse, which the previous uniformly random start
    /// made likely within a few connects.
    #[test]
    fn closed_connects_to_one_remote_walk_the_window_before_reusing_a_port() {
        const CONNECTS: usize = 600;
        let state = connect_shard_set(2);
        let (first, last) = state.shard_at(0).lock().ephemeral_window();
        let owners = connect_request().port_owners(2);
        let own_candidates = (first..=last)
            .filter(|port| owners.owner_of(*port) == 0)
            .count();
        assert!(
            own_candidates > CONNECTS,
            "the bound must not bite inside the test"
        );
        let mut ports = Vec::new();
        for _ in 0..CONNECTS {
            let stream = state
                .open_ephemeral_tcp_connect(0, connect_request())
                .expect("every connect finds a port");
            let owner = state.shard_idx_for_handle(stream);
            assert_eq!(owner, 0, "an own-flow candidate is free, so it is taken");
            let syn = queued_syn_source_ports(&mut state.shard_at(owner).lock());
            assert_eq!(syn.len(), 1);
            ports.push(syn[0]);
            state.with_handle(stream, |shard| {
                shard.remove_tcp_stream(stream, StackInstant::from_nanos(1));
            });
        }
        let mut distinct = ports.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(
            distinct.len(),
            CONNECTS,
            "a local port was reused: {ports:?}"
        );
    }

    /// Two destinations that differ in address or in port start at
    /// unrelated offsets of the window.
    #[test]
    fn different_remotes_start_at_unrelated_offsets() {
        let state = connect_shard_set(1);
        let shard = state.shard_at(0).lock();
        let start = |request: &super::TcpConnectRequest| first_connect_port(&shard, request);
        let base = connect_request();
        let mut starts = Vec::new();
        for step in 0..8_u8 {
            let mut octets = connect_remote().octets();
            octets[15] = step;
            starts.push(start(&super::TcpConnectRequest {
                destination: IpAddress::Ipv6(Ipv6Address::new(octets)),
                ..base
            }));
            starts.push(start(&super::TcpConnectRequest {
                port: CONNECT_REMOTE_PORT + 1 + u16::from(step),
                ..base
            }));
        }
        let mut distinct = starts.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(
            distinct.len(),
            starts.len(),
            "sixteen destinations of a 16384 port window started alike: {starts:?}"
        );
        let sequential = starts
            .windows(2)
            .all(|pair| pair[1] == pair[0].wrapping_add(1));
        assert!(
            !sequential,
            "starts follow the destination in order: {starts:?}"
        );
    }

    /// The first port of a destination depends on the shard's secret:
    /// another shard of the same service and another service's shard
    /// start the same destination at different offsets, so a sender that
    /// cannot read the key cannot name the port.
    #[test]
    fn the_first_port_of_a_destination_depends_on_the_shards_secret() {
        let offsets = |shard_idx: usize, fill: u8| -> Vec<u16> {
            let entropy = crate::RootEntropyHandle::new(
                crate::RootEntropy::from_platform(
                    &crate::test_support::TestCpu::with_entropy(fill),
                    None,
                    None,
                    crate::MachineGeneration::new(None),
                )
                .expect("the test CPU has an entropy source"),
            );
            let shard = NetworkShard::new(test_stack_config(), 1, shard_idx, 2, entropy);
            let (first, _) = shard.ephemeral_window();
            (0..16_u16)
                .map(|port| {
                    let request = super::TcpConnectRequest {
                        port: CONNECT_REMOTE_PORT + port,
                        ..connect_request()
                    };
                    first_connect_port(&shard, &request) - first
                })
                .collect()
        };
        let own = offsets(0, 0x5a);
        assert_eq!(own, offsets(0, 0x5a), "the same secret is deterministic");
        let agreeing = |other: Vec<u16>| own.iter().zip(&other).filter(|(a, b)| a == b).count();
        assert!(
            agreeing(offsets(1, 0x5a)) <= 1,
            "another shard of the service starts destinations alike"
        );
        assert!(
            agreeing(offsets(0, 0x5b)) <= 1,
            "another secret starts destinations alike"
        );
    }

    /// The ports of `first..=first + 63` that hash to the accepting
    /// shard 0 and to the other shard of a two-shard set.
    fn split_by_owner(first: u16) -> (Vec<u16>, Vec<u16>) {
        (first..first + 64).partition(|port| {
            super::shard_idx_for_flow(
                IpAddress::Ipv6(connect_local()),
                *port,
                IpAddress::Ipv6(connect_remote()),
                CONNECT_REMOTE_PORT,
                2,
            ) == 0
        })
    }

    /// Candidates that hash to another shard are tried on that shard,
    /// in walk order, once no candidate of the accepting shard opens.
    #[test]
    fn an_ephemeral_connect_falls_to_a_foreign_shard_candidate() {
        let first = super::EPHEMERAL_PORT_START;
        let state = connect_shard_set(2);
        let (own, foreign) = split_by_owner(first);
        assert!(foreign.len() >= 2, "the fixture needs two foreign ports");
        for port in &own {
            hold_four_tuple(&mut state.shard_at(0).lock(), *port);
        }
        hold_four_tuple(&mut state.shard_at(1).lock(), foreign[0]);
        let candidates = classified_candidates(first, first + 63, 0, 0, 2);

        let own_flow = state
            .shard_at(0)
            .lock()
            .open_tcp_connect_along_own_flows(&candidates, connect_request())
            .expect("an in-use candidate is not a failure");
        assert!(own_flow.is_none(), "every own-shard candidate is held");
        let stream = state
            .open_tcp_connect_along_foreign_flows(
                &candidates,
                &connect_request().port_owners(2),
                connect_request(),
            )
            .expect("the second foreign candidate opens")
            .stream;

        assert_eq!(state.shard_idx_for_handle(stream), 1);
        let mut ports = queued_syn_source_ports(&mut state.shard_at(1).lock());
        ports.sort_unstable();
        let mut expected = Vec::from([foreign[0], foreign[1]]);
        expected.sort_unstable();
        assert_eq!(ports, expected);
    }

    /// Only a window with every candidate in use fails the connect.
    #[test]
    fn an_ephemeral_connect_fails_only_when_every_candidate_is_held() {
        let first = super::EPHEMERAL_PORT_START;
        let state = connect_shard_set(2);
        let (own, foreign) = split_by_owner(first);
        for port in &own {
            hold_four_tuple(&mut state.shard_at(0).lock(), *port);
        }
        for port in &foreign {
            hold_four_tuple(&mut state.shard_at(1).lock(), *port);
        }
        let candidates = classified_candidates(first, first + 63, 0, 0, 2);

        let own_flow = state
            .shard_at(0)
            .lock()
            .open_tcp_connect_along_own_flows(&candidates, connect_request())
            .expect("an in-use candidate is not a failure");
        assert!(own_flow.is_none());
        let error = state
            .open_tcp_connect_along_foreign_flows(
                &candidates,
                &connect_request().port_owners(2),
                connect_request(),
            )
            .err()
            .expect("no candidate is free");
        assert_eq!(error.detail, crate::NetworkErrorDetail::TcpNoEphemeralPorts);
    }

    /// A port the program bound is one attempt: its conflict is
    /// reported as a start failure, never walked past.
    #[test]
    fn a_bound_port_whose_four_tuple_is_held_reports_the_conflict() {
        let mut shard = test_network_shard();
        shard
            .stack
            .add_ipv6_address(Ipv6Cidr::new(connect_local(), 64))
            .expect("test address should be accepted");
        let request = connect_request();
        hold_four_tuple(&mut shard, 50_000);

        let conflict = shard
            .start_tcp_connect(
                request.local,
                request.destination,
                request.port,
                50_000,
                request.hop_limit,
                request.opened_at,
            )
            .err()
            .expect("the held four-tuple cannot open twice");

        assert!(matches!(conflict, super::TcpConnectStartError::PortInUse));
        assert_eq!(
            conflict.into_tcp_error().detail,
            crate::NetworkErrorDetail::TcpConnectStartFailed
        );
    }

    /// A lookup's two question ids differ and are nonzero, and
    /// successive lookups are not counted up.
    #[test]
    fn dns_query_ids_are_random_and_distinct_within_a_lookup() {
        let mut shard = test_network_shard();
        let pairs: Vec<DnsQueryPair> = (0..32).map(|_| shard.draw_dns_query_pair()).collect();
        for pair in &pairs {
            assert_ne!(pair.a, pair.aaaa);
            assert_ne!(pair.a, 0);
            assert_ne!(pair.aaaa, 0);
        }
        let ids: Vec<u16> = pairs.iter().flat_map(|pair| [pair.a, pair.aaaa]).collect();
        assert!(
            ids.windows(2)
                .any(|pair| pair[1] != pair[0].wrapping_add(1)),
            "ids were handed out in order: {ids:?}"
        );
    }

    /// An echo identifier is nonzero, and successive pings are not
    /// counted up.
    #[test]
    fn icmp_echo_identifiers_are_random_and_nonzero() {
        let mut shard = test_network_shard();
        let identifiers: Vec<u16> = (0..32).map(|_| shard.draw_icmp_echo_identifier()).collect();
        assert!(identifiers.iter().all(|&identifier| identifier != 0));
        assert!(
            identifiers
                .windows(2)
                .any(|pair| pair[1] != pair[0].wrapping_add(1)),
            "identifiers were handed out in order: {identifiers:?}"
        );
    }

    /// Every draw maps to two different nonzero ids, the edges of both
    /// ranges included.
    #[test]
    fn a_dns_query_pair_never_repeats_an_id_or_uses_zero() {
        let last = DnsQueryPair::IDS - 1;
        for first in [0, 1, last / 2, last - 1, last] {
            for second in [0, 1, last / 2, last - 1] {
                let pair = DnsQueryPair::from_draws(first, second);
                assert_ne!(pair.a, pair.aaaa, "draws {first}, {second}");
                assert_ne!(pair.a, 0);
                assert_ne!(pair.aaaa, 0);
            }
        }
        assert_eq!(
            DnsQueryPair::from_draws(last, 0),
            DnsQueryPair {
                a: u16::MAX,
                aaaa: 1
            }
        );
    }

    /// The initial sequence number key is drawn once for the whole
    /// service, so every shard's stack agrees on a flow's number.
    #[test]
    fn every_shard_shares_one_sequence_number_key() {
        let service = test_network_service();
        let local = TcpEndpoint {
            address: IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 10])),
            port: 49_152,
        };
        let remote = TcpEndpoint {
            address: IpAddress::Ipv4(Ipv4Address::new([198, 51, 100, 7])),
            port: 443,
        };
        let now = StackInstant::from_nanos(1_000_000);
        let sequences: Vec<u32> = (0..service.inner.state.shard_count())
            .map(|index| {
                service
                    .inner
                    .state
                    .shard_at(index)
                    .lock()
                    .stack
                    .tcp_initial_sequence(local, remote, now)
            })
            .collect();
        assert!(sequences.windows(2).all(|pair| pair[0] == pair[1]));
    }

    /// A listener retired the way its owner retires it gives its port
    /// back, and the next listen can take it.
    ///
    /// `tcp_listener_close` is what every host boundary's `Drop` calls,
    /// and before #191 there was nothing for those drops to call: the
    /// listener stayed in every shard for the rest of the boot with its
    /// slab slot held and its port bound, and `is_tcp_local_port_free`
    /// consults exactly that list, so a leaked listener also refused
    /// the next bind.
    #[test]
    fn a_retired_listener_gives_its_port_back_to_the_next_listen() {
        let service = test_network_service();
        let local_address = NetworkIpAddress::Ipv4(crate::Ipv4Address::new([0, 0, 0, 0]));
        let listener = block_on(service.tcp_listen(
            local_address,
            8080,
            4,
            helios_netstack::DEFAULT_HOP_LIMIT,
        ))
        .expect("the first listen should take port 8080");
        assert_eq!(listener.local_port, 8080);
        for shard_idx in 0..service.inner.state.shard_count() {
            assert!(
                !service
                    .inner
                    .state
                    .shard_at(shard_idx)
                    .lock()
                    .is_tcp_local_port_free(8080),
                "a live listener holds its port on every shard"
            );
        }

        service.tcp_listener_close(listener.listener);

        for shard_idx in 0..service.inner.state.shard_count() {
            assert!(
                service
                    .inner
                    .state
                    .shard_at(shard_idx)
                    .lock()
                    .is_tcp_local_port_free(8080),
                "a retired listener releases its port on every shard"
            );
        }
        let second = block_on(service.tcp_listen(
            local_address,
            8080,
            4,
            helios_netstack::DEFAULT_HOP_LIMIT,
        ))
        .expect("the port the first listener held should bind again");
        assert_eq!(second.local_port, 8080);
    }

    /// A listener exists on every shard, and `accept` starts at the
    /// caller's own shard and then visits the rest, so a connection the
    /// receive path placed on a foreign shard is never stranded.
    #[test]
    fn accept_starts_at_the_callers_shard_and_visits_the_rest() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([198, 51, 100, 20]);
        let state =
            super::NetworkShardSet::new(crate::test_support::single_node_pool(3), |index| {
                NetworkShard::new(
                    test_stack_config(),
                    1 + index as u32,
                    index,
                    3,
                    test_root_entropy(),
                )
            });
        let listener = TcpListenerId(ReplicaHandle::new(FIRST_TEST_LISTENER_SLOT).get());
        state
            .install_replica(
                FIRST_TEST_LISTENER_SLOT,
                |shard, slot| {
                    shard
                        .stack
                        .add_ipv4_address(Ipv4Cidr::new(local, 24))
                        .expect("test address should be accepted");
                    shard.stack.learn_neighbor(NeighborEntry {
                        ip: IpAddress::Ipv4(peer),
                        mac: [0x02, 0, 0, 0, 0, 2],
                        state: NeighborState::Reachable,
                        updated_at: StackInstant::from_nanos(0),
                    });
                    shard.install_tcp_listener(
                        slot,
                        NetworkIpAddress::Ipv4(map_ipv4_address(local)),
                        8080,
                        TcpListenBacklog::new(2),
                        helios_netstack::DEFAULT_HOP_LIMIT,
                    )
                },
                |shard, slot| shard.remove_tcp_listener(slot, StackInstant::from_nanos(0)),
            )
            .expect("the listener should install on every shard");

        // A handshake delivered to shard 2 only: that is the replica
        // whose accept queue fills.
        let (syn, syn_len) = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 40_000,
                destination_port: 8080,
                sequence: 10,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
            },
            &[],
        );
        let syn_ack_sequence = {
            let mut shard = state.shard_at(2).lock();
            shard
                .stack
                .receive_frame(&syn[..syn_len], StackInstant::from_nanos(1))
                .expect("the foreign replica should take the SYN");
            shard
                .stack
                .drive_tcp(StackInstant::from_nanos(1))
                .expect("the replica should queue a SYN-ACK");
            let frame = shard
                .stack
                .take_outbound()
                .expect("the replica should queue a SYN-ACK");
            let ethernet =
                EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
            let ipv4 = Ipv4Packet::parse(ethernet.payload).expect("IPv4 packet should parse");
            let syn_ack = TcpPacket::parse(ipv4.payload).expect("TCP packet should parse");
            assert!(syn_ack.flags.contains(TcpFlags::SYN.union(TcpFlags::ACK)));
            syn_ack.sequence
        };
        let (ack, ack_len) = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 40_000,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: syn_ack_sequence.wrapping_add(1),
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            &[],
        );
        state
            .shard_at(2)
            .lock()
            .stack
            .receive_frame(&ack[..ack_len], StackInstant::from_nanos(2))
            .expect("the final ACK should establish the accepted socket");

        // Starting the walk on an empty shard still finds it, and the
        // accepted stream belongs to the shard that produced it.
        let accepted = state
            .find_in_replicas(0, |shard| shard.poll_tcp_accept(listener))
            .expect("the accept walk should not fail")
            .expect("a connection queued on any replica is acceptable");
        assert_eq!(
            state.shard_idx_for_handle(accepted.stream),
            2,
            "an accepted stream belongs to the shard whose replica took the SYN"
        );
        assert_eq!(accepted.port, 40_000);

        // Nothing is left over: the connection was taken exactly once.
        assert!(
            state
                .find_in_replicas(0, |shard| shard.poll_tcp_accept(listener))
                .expect("the accept walk should not fail")
                .is_none()
        );
    }

    /// A handle carries its owner, so an operation routes to the shard
    /// that minted it without anybody re-deriving where the socket
    /// "should" have been placed.
    #[test]
    fn a_handle_names_the_shard_that_minted_it() {
        use super::ShardHandle;

        for owner in [0usize, 1, 7, 4095] {
            for slot in [0usize, 1, 255, 4095] {
                let handle = ShardHandle::new(owner, slot);
                assert_eq!(handle.owner(), owner);
                assert_eq!(handle.slot(), slot);
                assert_eq!(ShardHandle::from_raw(handle.get()), handle);
            }
        }
    }

    /// Slot 0 of shard 0 has to be a usable handle, and no handle may
    /// be zero — the public ids are `NonZeroU32`.
    #[test]
    fn the_first_slot_of_the_first_shard_is_a_valid_handle() {
        let handle = super::ShardHandle::new(0, 0);
        assert_eq!(handle.get().get(), 1);
        assert_eq!(handle.owner(), 0);
        assert_eq!(handle.slot(), 0);
    }

    #[test]
    #[should_panic(expected = "carries no slab slot")]
    fn a_raw_handle_without_a_slot_is_rejected() {
        let raw = core::num::NonZeroU32::new(1 << 16).expect("owner-only handle is non-zero");
        let _ = super::ShardHandle::from_raw(raw);
    }

    /// A batch that lands several frames in the same shard releases it
    /// once, and a shard that took nothing is never signalled.
    #[test]
    fn shard_arrivals_deduplicate_within_one_receive_batch() {
        let cpu = RecordingSmpCpu::new(0, 4);
        let state =
            super::NetworkShardSet::new(crate::test_support::single_node_pool(4), |index| {
                NetworkShard::new(
                    test_stack_config(),
                    1 + index as u32,
                    index,
                    4,
                    test_root_entropy(),
                )
            });
        let mut arrivals = super::ShardArrivals::new();
        arrivals.record(2);
        arrivals.record(2);
        arrivals.record(0);

        assert_eq!(arrivals.iter().collect::<Vec<_>>(), alloc::vec![2, 0]);

        let marks: Vec<_> = (0..4).map(|idx| (idx, state.shard_wait(idx))).collect();
        state.notify_arrivals(&arrivals);

        for (shard_idx, wait) in marks {
            let touched = arrivals.iter().any(|idx| idx == shard_idx);
            let mut parked = core::pin::pin!(state.arrival(shard_idx).changed(wait.mark));
            assert_eq!(
                block_on(poll_once(parked.as_mut())).is_some(),
                touched,
                "only a shard that took a frame is released"
            );
        }
        // No signal costs an IPI of its own: the tasks it releases are
        // scheduled onto their processors, and that is where the wake
        // is sent.
        assert!(cpu.woken().is_empty());
    }

    /// A replicated bind exists on every shard, and an ICMPv6 Packet
    /// Too Big teaches the path MTU to the replica that receives it —
    /// which is the replica that will send on that path again.
    #[test]
    fn a_packet_too_big_caps_the_replica_that_received_it() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let router = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let state =
            super::NetworkShardSet::new(crate::test_support::single_node_pool(2), |index| {
                NetworkShard::new(
                    test_stack_config(),
                    1 + index as u32,
                    index,
                    2,
                    test_root_entropy(),
                )
            });
        let socket = UdpSocketId(ReplicaHandle::new(FIRST_TEST_UDP_SLOT).get());
        state
            .install_replica(
                FIRST_TEST_UDP_SLOT,
                |shard, slot| {
                    shard
                        .stack
                        .add_ipv6_address(Ipv6Cidr::new(local, 64))
                        .expect("test address should be accepted");
                    shard.stack.learn_neighbor(NeighborEntry {
                        ip: IpAddress::Ipv6(peer),
                        mac: [0x02, 0, 0, 0, 0, 2],
                        state: NeighborState::Reachable,
                        updated_at: StackInstant::from_nanos(0),
                    });
                    shard.install_udp_bind(
                        slot,
                        NetworkIpAddress::Ipv6(Ipv6Address::UNSPECIFIED),
                        49_153,
                    )
                },
                NetworkShard::remove_udp_replica,
            )
            .expect("the bind should install on every shard");

        let sender = super::shard_idx_for_flow(
            IpAddress::Ipv6(local),
            49_153,
            IpAddress::Ipv6(peer),
            53,
            state.shard_count(),
        );
        let payload = [0u8; 1233];
        let (packet_too_big, packet_too_big_len) = {
            let mut shard = state.shard_at(sender).lock();
            let written = shard
                .try_send_udp(
                    socket,
                    IpAddress::Ipv6(peer),
                    53,
                    &payload,
                    StackInstant::from_nanos(1),
                )
                .expect("the replica should queue the initial IPv6 UDP datagram");
            assert_eq!(written, payload.len());
            let quoted = shard
                .stack
                .take_outbound()
                .expect("the replica should queue the initial IPv6 UDP datagram");
            ipv6_packet_too_big_frame(router, local, quoted.as_slice(), 1280)
        };

        state
            .shard_at(sender)
            .lock()
            .stack
            .receive_frame(
                &packet_too_big[..packet_too_big_len],
                StackInstant::from_nanos(2),
            )
            .expect("ICMPv6 Packet Too Big should update the replica's PMTU");

        let error = state
            .shard_at(sender)
            .lock()
            .try_send_udp(
                socket,
                IpAddress::Ipv6(peer),
                53,
                &payload,
                StackInstant::from_nanos(3),
            )
            .expect_err("the learned PMTU should cap later UDP sends");
        assert_eq!(error.detail, crate::NetworkErrorDetail::UdpDatagramTooLarge);
    }

    #[test]
    fn udp_multicast_join_and_leave_update_stack_delivery() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let service = test_network_service_smp(1, device.clone());
        block_on(service.add_address(
            NetworkPortId::new(0),
            map_ipv4_cidr(Ipv4Cidr::new(local, 24)),
        ))
        .expect("test address should be accepted");
        let binding = block_on(service.udp_bind(
            NetworkIpAddress::Ipv4(crate::Ipv4Address::new([0, 0, 0, 0])),
            4040,
        ))
        .expect("UDP bind should succeed");
        let socket = binding.socket;
        let (first, first_len) = ipv4_udp_frame(peer, 5353, group, 4040, b"first");
        let (second, second_len) = ipv4_udp_frame(peer, 5353, group, 4040, b"second");
        let (third, third_len) = ipv4_udp_frame(peer, 5353, group, 4040, b"third");

        device.deliver_on(0, &first[..first_len]);
        block_on(service.poll_network_once(NetworkPollSource::Udp))
            .expect("poll should drain unjoined multicast frame");
        assert!(
            service
                .inner
                .state
                .shard_at(0)
                .lock()
                .poll_udp_receive(socket, usize::MAX)
                .expect("UDP receive should poll")
                .is_none()
        );

        block_on(service.udp_join_multicast_v4(
            socket,
            map_ipv4_address(group),
            crate::Ipv4Address::new([0, 0, 0, 0]),
        ))
        .expect("unspecified multicast interface should resolve to primary IPv4");
        device.deliver_on(0, &second[..second_len]);
        let datagram = block_on(service.udp_receive(socket, u32::MAX, 0))
            .expect("UDP receive should succeed")
            .expect("joined multicast frame should be queued");
        assert_eq!(
            datagram.address,
            NetworkIpAddress::Ipv4(map_ipv4_address(peer))
        );
        assert_eq!(datagram.port, 5353);
        assert_eq!(datagram.bytes.as_ref(), b"second");

        block_on(service.udp_leave_multicast_v4(
            socket,
            map_ipv4_address(group),
            crate::Ipv4Address::new([0, 0, 0, 0]),
        ))
        .expect("unspecified multicast interface should leave primary IPv4");
        device.deliver_on(0, &third[..third_len]);
        block_on(service.poll_network_once(NetworkPollSource::Udp))
            .expect("poll should drain left multicast frame");
        assert!(
            service
                .inner
                .state
                .shard_at(0)
                .lock()
                .poll_udp_receive(socket, usize::MAX)
                .expect("UDP receive should poll")
                .is_none()
        );
    }

    #[test]
    fn udp_multicast_join_maps_invalid_interface_and_group_errors() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let other = Ipv4Address::new([192, 0, 2, 11]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let unicast = Ipv4Address::new([192, 0, 2, 20]);
        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let service = test_network_service_smp(1, device);
        block_on(service.add_address(
            NetworkPortId::new(0),
            map_ipv4_cidr(Ipv4Cidr::new(local, 24)),
        ))
        .expect("test address should be accepted");
        let socket = block_on(service.udp_bind(
            NetworkIpAddress::Ipv4(crate::Ipv4Address::new([0, 0, 0, 0])),
            4040,
        ))
        .expect("UDP bind should succeed")
        .socket;

        let error = block_on(service.udp_join_multicast_v4(
            socket,
            map_ipv4_address(group),
            map_ipv4_address(other),
        ))
        .expect_err("unowned multicast interface should fail");
        assert_eq!(
            error.detail,
            crate::NetworkErrorDetail::UdpMulticastInterfaceUnavailable
        );

        let error = block_on(service.udp_join_multicast_v4(
            socket,
            map_ipv4_address(unicast),
            map_ipv4_address(local),
        ))
        .expect_err("unicast multicast group should fail");
        assert_eq!(
            error.detail,
            crate::NetworkErrorDetail::UdpMulticastJoinFailed
        );

        let error = block_on(service.udp_leave_multicast_v4(
            socket,
            map_ipv4_address(group),
            map_ipv4_address(local),
        ))
        .expect_err("unjoined multicast group leave should fail");
        assert_eq!(
            error.detail,
            crate::NetworkErrorDetail::UdpMulticastLeaveFailed
        );
    }

    #[test]
    fn multicast_membership_replicates_to_non_default_shards_and_is_owned_per_socket() {
        const SHARDS: usize = 4;
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let group = Ipv4Address::new([224, 0, 0, 251]);
        let unspecified = crate::Ipv4Address::new([0, 0, 0, 0]);
        let dst_port = 4040u16;

        let device = RecordingNetworkInterface::accepting_transmissions(SHARDS);
        let service = test_network_service_smp(SHARDS, device.clone());
        block_on(service.add_address(
            NetworkPortId::new(0),
            map_ipv4_cidr(Ipv4Cidr::new(local, 24)),
        ))
        .expect("test address should be accepted");

        // Choose a peer source port whose flow hash steers the multicast
        // datagram to a non-default shard.
        let (peer_port, target_shard) = (10_000u16..20_000)
            .find_map(|port| {
                let (frame, len) = ipv4_udp_frame(peer, port, group, dst_port, b"probe");
                let rx = RxFrame::new(Bytes::copy_from_slice(&frame[..len]));
                match rx_frame_owner(&rx, SHARDS) {
                    RxFrameOwner::Shard(idx) if idx != DEFAULT_SHARD_IDX => Some((port, idx)),
                    _ => None,
                }
            })
            .expect("a source port must hash to a non-default shard");
        assert_ne!(target_shard, DEFAULT_SHARD_IDX);

        let first = block_on(service.udp_bind(NetworkIpAddress::Ipv4(unspecified), dst_port))
            .expect("first UDP bind should succeed")
            .socket;
        let second = block_on(service.udp_bind(NetworkIpAddress::Ipv4(unspecified), 4041))
            .expect("second UDP bind should succeed")
            .socket;

        // Join on `first` and verify every shard receives the membership
        // and delivers a group datagram steered to `target_shard`.
        block_on(service.udp_join_multicast_v4(first, map_ipv4_address(group), unspecified))
            .expect("first socket multicast join should succeed");
        for shard_idx in 0..SHARDS {
            let shard = service.inner.state.shard_at(shard_idx).lock();
            assert_eq!(
                shard.stack.ipv4_multicast_memberships().count(),
                1,
                "shard {shard_idx} should hold the replicated multicast membership"
            );
        }

        let (frame1, len1) = ipv4_udp_frame(peer, peer_port, group, dst_port, b"shard-rx-1");
        device.deliver_on(target_shard, &frame1[..len1]);
        let received = block_on(service.udp_receive(first, u32::MAX, 0))
            .expect("UDP receive on non-default shard should succeed")
            .expect("multicast datagram on non-default shard should be delivered");
        assert_eq!(received.bytes.as_ref(), b"shard-rx-1");
        assert_eq!(received.port, peer_port);

        // `second` never joined: its leave must fail and must not drop
        // `first`'s membership.
        let err =
            block_on(service.udp_leave_multicast_v4(second, map_ipv4_address(group), unspecified))
                .expect_err("unjoined socket must not leave another socket's group");
        assert_eq!(
            err.detail,
            crate::NetworkErrorDetail::UdpMulticastLeaveFailed
        );

        // `second` joins and then leaves; `first`'s membership survives.
        block_on(service.udp_join_multicast_v4(second, map_ipv4_address(group), unspecified))
            .expect("second socket multicast join should succeed");
        block_on(service.udp_leave_multicast_v4(second, map_ipv4_address(group), unspecified))
            .expect("second socket multicast leave should undo only its own join");

        let (frame2, len2) = ipv4_udp_frame(peer, peer_port, group, dst_port, b"shard-rx-2");
        device.deliver_on(target_shard, &frame2[..len2]);
        let received = block_on(service.udp_receive(first, u32::MAX, 0))
            .expect("UDP receive after second socket leave should succeed")
            .expect("first socket should still receive group datagrams");
        assert_eq!(received.bytes.as_ref(), b"shard-rx-2");

        // Closing `first` releases its membership from every shard.
        service.udp_close(first);
        for shard_idx in 0..SHARDS {
            let shard = service.inner.state.shard_at(shard_idx).lock();
            assert_eq!(
                shard.stack.ipv4_multicast_memberships().count(),
                0,
                "closing the last joined socket must clear shard {shard_idx}'s membership"
            );
        }

        // A freshly bound socket on the same port must not receive group
        // traffic left behind by the closed socket.
        let third = block_on(service.udp_bind(NetworkIpAddress::Ipv4(unspecified), dst_port))
            .expect("rebind after close should succeed")
            .socket;
        let (frame3, len3) = ipv4_udp_frame(peer, peer_port, group, dst_port, b"shard-rx-3");
        device.deliver_on(target_shard, &frame3[..len3]);
        block_on(service.poll_network_once(NetworkPollSource::Udp))
            .expect("poll should drain unjoined multicast frame");
        assert!(
            service
                .inner
                .state
                .shard_at(target_shard)
                .lock()
                .poll_udp_receive(third, usize::MAX)
                .expect("UDP receive should poll")
                .is_none(),
            "multicast membership must not outlive the closed socket"
        );
        service.udp_close(second);
        service.udp_close(third);
    }

    #[test]
    fn concurrent_neighbor_learns_and_publish_from_shard_preserve_all_entries() {
        const SHARDS: usize = 4;
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let device = RecordingNetworkInterface::accepting_transmissions(SHARDS);
        let service = test_network_service_smp(SHARDS, device);
        block_on(service.add_address(
            NetworkPortId::new(0),
            map_ipv4_cidr(Ipv4Cidr::new(local, 24)),
        ))
        .expect("test address should be accepted");

        // Concurrent neighbor learns across threads must never clobber one
        // another.
        std::thread::scope(|scope| {
            for worker in 0..SHARDS {
                let control = &service.inner.control;
                scope.spawn(move || {
                    for offset in 0..4u8 {
                        let last_octet = 20 + (worker as u8) * 4 + offset;
                        control.learn_neighbor(NeighborEntry {
                            ip: IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, last_octet])),
                            mac: [0x02, 0x00, 0x00, 0x00, worker as u8, offset],
                            state: NeighborState::Reachable,
                            updated_at: StackInstant::from_nanos(100),
                        });
                    }
                });
            }
        });

        // Publishing from the default shard (which has not synced the
        // concurrent learns yet) must merge rather than overwrite them.
        {
            let default_shard = service.inner.state.shard_at(DEFAULT_SHARD_IDX).lock();
            service.inner.control.publish_from_shard(&default_shard);
        }
        service.synchronize_control_plane();

        for shard_idx in 0..SHARDS {
            let shard = service.inner.state.shard_at(shard_idx).lock();
            for worker in 0..SHARDS {
                for offset in 0..4u8 {
                    let last_octet = 20 + (worker as u8) * 4 + offset;
                    let ip = IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, last_octet]));
                    let expected_mac = [0x02, 0x00, 0x00, 0x00, worker as u8, offset];
                    let found = shard.stack.neighbors().find(|entry| entry.ip == ip);
                    assert_eq!(
                        found.map(|entry| entry.mac),
                        Some(expected_mac),
                        "shard {shard_idx} lost neighbor 192.0.2.{last_octet}"
                    );
                }
            }
        }

        // A timestamp-only refresh of an unchanged neighbor must not bump
        // the control-plane generation.
        let generation_before = service.inner.control.generation();
        service.inner.control.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 20])),
            mac: [0x02, 0x00, 0x00, 0x00, 0, 0],
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(200),
        });
        assert_eq!(
            service.inner.control.generation(),
            generation_before,
            "timestamp-only neighbor refresh must not advance control-plane generation"
        );
    }

    #[test]
    fn unchanged_control_plane_generation_skips_shard_resync_on_poll() {
        const SHARDS: usize = 4;
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let device = RecordingNetworkInterface::accepting_transmissions(SHARDS);
        let service = test_network_service_smp(SHARDS, device);
        block_on(service.add_address(
            NetworkPortId::new(0),
            map_ipv4_cidr(Ipv4Cidr::new(local, 24)),
        ))
        .expect("test address should be accepted");

        // One initial sync after configuration brought every shard up to
        // date.
        let syncs_after_config: Vec<u64> = (0..SHARDS)
            .map(|idx| service.inner.state.shard_at(idx).lock().control_plane_syncs)
            .collect();
        assert!(syncs_after_config.iter().all(|count| *count >= 1));

        // Repeated polls and sync calls with no control-plane mutation must
        // not copy any tables into any shard.
        let generation_before = service.inner.control.generation();
        for _ in 0..5 {
            block_on(service.poll_network_once(NetworkPollSource::Tcp))
                .expect("poll should succeed");
            service.synchronize_control_plane();
        }
        assert_eq!(service.inner.control.generation(), generation_before);
        for (idx, expected) in syncs_after_config.iter().enumerate() {
            assert_eq!(
                service.inner.state.shard_at(idx).lock().control_plane_syncs,
                *expected,
                "shard {idx} resynced despite unchanged control-plane generation"
            );
        }

        // A real neighbor change advances generation and triggers exactly
        // one resync per shard, after which polls are no-ops again.
        service.inner.control.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 99])),
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(10),
        });
        assert_eq!(service.inner.control.generation(), generation_before + 1);
        block_on(service.poll_network_once(NetworkPollSource::Tcp)).expect("poll should succeed");
        block_on(service.poll_network_once(NetworkPollSource::Tcp)).expect("poll should succeed");
        for (idx, expected) in syncs_after_config.iter().enumerate() {
            assert_eq!(
                service.inner.state.shard_at(idx).lock().control_plane_syncs,
                expected + 1,
                "shard {idx} should resync exactly once for one generation bump"
            );
        }
    }

    #[test]
    fn wait_for_configured_fast_path_skips_configuration_drive_when_already_configured() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let device = RecordingNetworkInterface::accepting_transmissions(2);
        let service = test_network_service_smp(2, device.clone());
        block_on(service.add_address(
            NetworkPortId::new(0),
            map_ipv4_cidr(Ipv4Cidr::new(local, 24)),
        ))
        .expect("test address should be accepted");

        let drains_before = device.receive_drains();
        let tx_before = device.transmitted_frames().len();
        let syncs_before = service.inner.state.shard_at(0).lock().control_plane_syncs;

        block_on(service.wait_for_ipv4_configured(
            1_000_000,
            udp_configuration_timeout,
            udp_configuration_error,
        ))
        .expect("configured interface should answer readiness immediately");

        assert_eq!(
            device.receive_drains(),
            drains_before,
            "already-configured wait_for_ipv4_configured must not poll the device"
        );
        assert_eq!(
            device.transmitted_frames().len(),
            tx_before,
            "already-configured wait_for_ipv4_configured must not transmit DHCP/RS frames"
        );
        assert_eq!(
            service.inner.state.shard_at(0).lock().control_plane_syncs,
            syncs_before,
            "already-configured fast path must not resync an up-to-date shard"
        );

        // IPv6-only resolver readiness must also take the fast path without
        // polling the device.
        let ipv6_device = RecordingNetworkInterface::accepting_transmissions(2);
        let ipv6_service = test_network_service_smp(2, ipv6_device.clone());
        {
            let mut shard = ipv6_service.inner.state.shard_at(0).lock();
            shard
                .stack
                .add_ipv6_address(Ipv6Cidr::new(
                    Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                    64,
                ))
                .expect("IPv6 address should install");
            shard.stack.replace_ipv6_dns_servers([Ipv6Address::new([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 53,
            ])]);
            ipv6_service.inner.control.publish_from_shard(&shard);
        }
        ipv6_service.synchronize_control_plane();
        let drains_before = ipv6_device.receive_drains();
        block_on(ipv6_service.wait_for_dns_configured(
            1_000_000,
            udp_configuration_timeout,
            udp_configuration_error,
        ))
        .expect("IPv6 resolver readiness should take the fast path");
        assert_eq!(
            ipv6_device.receive_drains(),
            drains_before,
            "already-configured IPv6 DNS readiness must not poll the device"
        );
    }

    #[test]
    fn tcp_listen_on_ipv6_address_accepts_ipv6_peer() {
        let local = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let remote = Ipv6Address::new([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut state = test_network_shard();
        state
            .stack
            .add_ipv6_address(Ipv6Cidr::new(local, 64))
            .expect("test address should be accepted");
        state.stack.learn_neighbor(NeighborEntry {
            ip: IpAddress::Ipv6(remote),
            mac: [0x02, 0, 0, 0, 0, 2],
            state: NeighborState::Reachable,
            updated_at: StackInstant::from_nanos(0),
        });
        let listener = listen_tcp(
            &mut state,
            FIRST_TEST_LISTENER_SLOT,
            NetworkIpAddress::Ipv6(local),
            8080,
            TcpListenBacklog::new(1),
        );

        let (syn, syn_len) = ipv6_tcp_frame(
            remote,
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
        state
            .stack
            .receive_frame(&syn[..syn_len], StackInstant::from_nanos(1))
            .expect("IPv6 SYN should be accepted by listener");
        state
            .stack
            .drive_tcp(StackInstant::from_nanos(1))
            .expect("IPv6 SYN-ACK should be queued");

        let frame = state
            .stack
            .take_outbound()
            .expect("IPv6 SYN-ACK frame should be queued");
        let ethernet = EthernetFrame::parse(frame.as_slice()).expect("Ethernet frame should parse");
        let ipv6 = Ipv6Packet::parse(ethernet.payload).expect("IPv6 packet should parse");
        let syn_ack = TcpPacket::parse(ipv6.payload).expect("TCP packet should parse");
        assert!(syn_ack.flags.contains(TcpFlags::SYN.union(TcpFlags::ACK)));

        let (ack, ack_len) = ipv6_tcp_frame(
            remote,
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
        state
            .stack
            .receive_frame(&ack[..ack_len], StackInstant::from_nanos(2))
            .expect("IPv6 final ACK should establish accepted socket");

        let accepted = state
            .poll_tcp_accept(listener)
            .expect("IPv6 accept should poll")
            .expect("accepted IPv6 stream should be queued");
        assert_eq!(accepted.address, NetworkIpAddress::Ipv6(remote));
        assert_eq!(accepted.port, 49152);
    }

    #[test]
    fn network_poll_state_adapts_tx_submit_budget() {
        let poll = NetworkPollState::new(8, 8, 8);
        assert_eq!(poll.budget().tx_frames, 8);

        poll.complete(NetworkPollProgress {
            received_frames: 0,
            reclaimed_tx: 0,
            transmitted_frames: 8,
            deferred_tx: false,
        });
        assert_eq!(poll.budget().tx_frames, 16);

        poll.complete(NetworkPollProgress {
            received_frames: 0,
            reclaimed_tx: 0,
            transmitted_frames: 0,
            deferred_tx: false,
        });
        assert_eq!(poll.budget().tx_frames, 8);
    }

    #[test]
    fn network_poll_progress_separates_receive_saturation() {
        let budget = NetworkPollBudget {
            rx_frames: 8,
            tx_completions: 8,
            tx_frames: 8,
        };
        let tx_only = NetworkPollProgress {
            received_frames: 0,
            reclaimed_tx: 8,
            transmitted_frames: 8,
            deferred_tx: false,
        };
        let rx_full = NetworkPollProgress {
            received_frames: 8,
            reclaimed_tx: 0,
            transmitted_frames: 0,
            deferred_tx: false,
        };

        assert!(!tx_only.receive_saturated(budget));
        assert!(tx_only.saturated(budget));
        assert!(rx_full.receive_saturated(budget));
    }

    #[test]
    fn network_poll_progress_counts_any_device_or_stack_work_as_busy() {
        assert!(
            NetworkPollProgress {
                received_frames: 0,
                reclaimed_tx: 0,
                transmitted_frames: 0,
                deferred_tx: false,
            }
            .is_idle()
        );

        for progress in [
            NetworkPollProgress {
                received_frames: 1,
                reclaimed_tx: 0,
                transmitted_frames: 0,
                deferred_tx: false,
            },
            NetworkPollProgress {
                received_frames: 0,
                reclaimed_tx: 1,
                transmitted_frames: 0,
                deferred_tx: false,
            },
            NetworkPollProgress {
                received_frames: 0,
                reclaimed_tx: 0,
                transmitted_frames: 1,
                deferred_tx: false,
            },
            NetworkPollProgress {
                received_frames: 0,
                reclaimed_tx: 0,
                transmitted_frames: 0,
                deferred_tx: true,
            },
        ] {
            assert!(!progress.is_idle());
        }
    }

    #[test]
    fn tx_batch_matches_outbound_slab_capacity() {
        assert_eq!(NETWORK_TX_BATCH_FRAMES, MAX_OUTBOUND_FRAMES);
    }

    #[test]
    fn packet_pump_continues_busy_slice_before_yielding() {
        let mut cadence = NetworkPumpCadence::new();
        let progress = NetworkPollProgress {
            received_frames: 1,
            reclaimed_tx: 0,
            transmitted_frames: 0,
            deferred_tx: false,
        };
        let budget = NetworkPollBudget {
            rx_frames: 8,
            tx_completions: 8,
            tx_frames: 8,
        };

        for _ in 1..NETWORK_BUSY_POLL_ROUNDS {
            assert_eq!(
                cadence.complete(progress, budget),
                NetworkPumpAction::Continue
            );
        }
        assert_eq!(cadence.complete(progress, budget), NetworkPumpAction::Yield);
        assert_eq!(
            cadence.complete(progress, budget),
            NetworkPumpAction::Continue
        );
    }

    #[test]
    fn packet_pump_idle_progress_resets_busy_slice() {
        let mut cadence = NetworkPumpCadence::new();
        let busy = NetworkPollProgress {
            received_frames: 0,
            reclaimed_tx: 1,
            transmitted_frames: 0,
            deferred_tx: false,
        };
        let idle = NetworkPollProgress {
            received_frames: 0,
            reclaimed_tx: 0,
            transmitted_frames: 0,
            deferred_tx: false,
        };
        let budget = NetworkPollBudget {
            rx_frames: 8,
            tx_completions: 8,
            tx_frames: 8,
        };

        assert_eq!(cadence.complete(busy, budget), NetworkPumpAction::Continue);
        assert_eq!(cadence.complete(idle, budget), NetworkPumpAction::Wait);
        for _ in 1..NETWORK_BUSY_POLL_ROUNDS {
            assert_eq!(cadence.complete(busy, budget), NetworkPumpAction::Continue);
        }
        assert_eq!(cadence.complete(busy, budget), NetworkPumpAction::Yield);
    }

    /// A poll drains every receive queue pair, not only the one its own
    /// processor owns. The host decides which pair a frame arrives on —
    /// a DHCP offer hashes differently from the discover that provoked
    /// it — so a sweep that stopped at the local pair stranded the
    /// reply on a multi-queue backend until some task happened to poll
    /// from the owning processor, which no backend guarantees.
    /// An ARP request from `peer` for `local`, as the host sends when
    /// its neighbour entry for the guest needs refreshing.
    fn arp_request_frame(
        peer: Ipv4Address,
        local: Ipv4Address,
    ) -> ([u8; ETHERNET_FRAME_BYTES], usize) {
        let mut frame = [0; ETHERNET_FRAME_BYTES];
        let offset =
            EthernetFrame::encode_header(&mut frame, [0xff; 6], PEER_MAC, EthernetProtocol::Arp)
                .expect("test Ethernet header should fit");
        let len = ArpPacket {
            operation: ArpOperation::Request,
            sender_hardware: PEER_MAC,
            sender_protocol: peer,
            target_hardware: [0; 6],
            target_protocol: local,
        }
        .encode(&mut frame[offset..])
        .expect("test ARP request should fit");
        (frame, offset + len)
    }

    /// #143. A TCP socket whose receive queue has filled closes its own
    /// receive window, and that is all it may close.
    ///
    /// The device drain used to ask one shard — the default one, not
    /// necessarily the one the flow had landed on — whether its window
    /// was open, and take *every* queue pair off the device when it was
    /// not. A single unread socket therefore stopped the guest taking
    /// frames of any kind: no ARP reply, no ICMP, no DHCP, and nothing
    /// for any other flow. On the x86 KVM lane that showed up as a
    /// running guest whose neighbour entry on the host went stale
    /// mid-transfer, `sendall` failing `EHOSTUNREACH`, and a download
    /// that never resumed.
    ///
    /// So the assertion is the one the host cares about: the window is
    /// shut, the read that would reopen it has not happened, and the
    /// guest still answers ARP.
    #[test]
    fn a_closed_receive_window_does_not_stop_the_guest_answering_arp() {
        /// The largest payload an IPv4 TCP segment carries in an
        /// Ethernet frame, which is what a bulk sender fills.
        const SEGMENT_BYTES: usize = ETHERNET_FRAME_BYTES
            - EthernetFrame::HEADER_LEN
            - Ipv4Packet::MIN_HEADER_LEN
            - TcpPacket::MIN_HEADER_LEN;

        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let service = test_network_service();
        let device = service.inner.device.clone();
        let state = &service.inner.state;
        let owner = super::DEFAULT_SHARD_IDX;

        let stream = {
            let mut shard = state.shard_at(owner).lock();
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            // Published, not merely installed: every poll pushes the
            // control plane's configuration back into the shards, so an
            // address only one shard knows about does not survive one.
            service.inner.control.publish_from_shard(&shard);
            let socket = shard
                .stack
                .open_tcp_connect(
                    TcpEndpoint {
                        address: IpAddress::Ipv4(local),
                        port: 49_152,
                    },
                    TcpEndpoint {
                        address: IpAddress::Ipv4(peer),
                        port: 80,
                    },
                    7,
                )
                .expect("the test connection should allocate a socket");
            shard.insert_tcp_stream(socket)
        };
        assert_eq!(
            state.shard_idx_for_handle(stream),
            owner,
            "the stream belongs to the shard that minted it"
        );

        let (syn_ack, syn_ack_len) = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49_152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
            &[],
        );
        state
            .shard_at(owner)
            .lock()
            .stack
            .receive_frame(&syn_ack[..syn_ack_len], StackInstant::from_nanos(1))
            .expect("the SYN-ACK should establish the connection");

        // Fill the receive queue and leave it full. Nothing reads it
        // back out, so from here the socket's window stays shut.
        let payload = [0u8; SEGMENT_BYTES];
        let mut sequence = 101u32;
        let mut segments = 0usize;
        while !state.shard_at(owner).lock().stack.receive_backpressured() {
            assert!(
                segments < TCP_RECEIVE_WINDOW_BYTES.div_ceil(SEGMENT_BYTES),
                "the receive window should close within its own capacity"
            );
            let (segment, segment_len) = ipv4_tcp_frame(
                peer,
                local,
                TcpHeader {
                    source_port: 80,
                    destination_port: 49_152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                },
                &payload,
            );
            state
                .shard_at(owner)
                .lock()
                .stack
                .receive_frame(
                    &segment[..segment_len],
                    StackInstant::from_nanos(2 + segments as u64),
                )
                .expect("a segment inside the window should be accepted");
            sequence = sequence.wrapping_add(SEGMENT_BYTES as u32);
            segments += 1;
        }
        while state.shard_at(owner).lock().stack.take_outbound().is_some() {}

        // The host asks who has the guest's address.
        let (arp, arp_len) = arp_request_frame(peer, local);
        device.deliver_on(0, &arp[..arp_len]);

        let (progress, _) = block_on(service.poll_network_receive_once(NetworkPollSource::Pump))
            .expect("the poll should drive the device");

        assert_eq!(
            progress.received_frames, 1,
            "the ARP request must come off the device however shut a TCP \
             socket's window is"
        );
        // The reply is somewhere in the outbound queue: the same poll
        // also drove the TCP timers, which owe this connection an
        // acknowledgement of their own.
        let mut arp_reply = None;
        let mut shard = state.shard_at(owner).lock();
        while let Some(frame) = shard.stack.take_outbound() {
            let Some(ethernet) = EthernetFrame::parse(frame.as_ref()) else {
                continue;
            };
            if ethernet.protocol != EthernetProtocol::Arp {
                continue;
            }
            arp_reply = ArpPacket::parse(ethernet.payload);
            break;
        }
        let arp_reply = arp_reply.expect("the guest must have an ARP reply to send");
        assert_eq!(arp_reply.operation, ArpOperation::Reply);
        assert_eq!(arp_reply.sender_protocol, local);
        assert_eq!(arp_reply.target_protocol, peer);
    }

    /// #209. A drain the driver refuses partway still delivers the
    /// frames it had already taken, and the refusal is counted.
    ///
    /// Those frames are off the ring by the time the refusal happens
    /// and no used entry can be put back, so a poll that reported the
    /// error on its own lost a whole batch of good frames for one
    /// malformed chain. Nothing counted them either, so the statistics
    /// said only that the shard had stopped moving frames — the same
    /// shape as a receiver that is merely slow.
    #[test]
    fn a_refused_drain_delivers_the_frames_it_took_and_counts_the_refusal() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let service = test_network_service();
        let device = service.inner.device.clone();

        let (arp, arp_len) = arp_request_frame(peer, local);
        device.deliver_on(0, &arp[..arp_len]);
        device.deliver_on(0, &arp[..arp_len]);
        // The malformed chain arrives behind them, inside the same
        // batch the drain is filling.
        device.refuse_on(0, helios_hal::io::IoError::DeviceFault);

        let Err(error) = block_on(service.poll_network_receive_once(NetworkPollSource::Pump))
        else {
            panic!("the refusal is still reported to the caller");
        };
        assert_eq!(error, helios_hal::io::IoError::DeviceFault);

        let queue = service.stats().queues[super::DEFAULT_SHARD_IDX];
        assert_eq!(
            queue.rx_frames, 2,
            "the frames the refused drain had already taken must reach their shard"
        );
        assert_eq!(
            queue.rx_device_refusals, 1,
            "the refusal must be counted where the loss can be seen"
        );
    }

    /// #651: a driver-refused receive drain still lets the poll drive
    /// TCP timers and transmit queued egress rather than returning
    /// early out of the receive loop.
    #[test]
    fn a_refused_receive_drain_still_drives_tcp_and_transmits_egress() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let service = test_network_service_on(device.clone());
        let state = &service.inner.state;
        let owner = super::DEFAULT_SHARD_IDX;

        let stream = {
            let mut shard = state.shard_at(owner).lock();
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            shard.stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(peer),
                mac: PEER_MAC,
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
            service.inner.control.publish_from_shard(&shard);
            let socket = shard
                .stack
                .open_tcp_connect(
                    TcpEndpoint {
                        address: IpAddress::Ipv4(local),
                        port: 49_152,
                    },
                    TcpEndpoint {
                        address: IpAddress::Ipv4(peer),
                        port: 80,
                    },
                    7,
                )
                .expect("the test connection should allocate a socket");
            shard.insert_tcp_stream(socket)
        };
        let (syn_ack, syn_ack_len) = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49_152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
            &[],
        );
        state
            .shard_at(owner)
            .lock()
            .stack
            .receive_frame(&syn_ack[..syn_ack_len], StackInstant::from_nanos(1))
            .expect("the SYN-ACK should establish the connection");
        while state.shard_at(owner).lock().stack.take_outbound().is_some() {}

        // Queue outbound TCP data that needs `drive_tcp` to segment and
        // `submit_network_transmit` to put on the wire, then deliver an
        // ARP request followed by a receive refusal on pair 0.
        let mut payload = Bytes::from_static(b"after-refusal");
        state
            .with_handle(stream, |shard| {
                shard.try_write_tcp_bytes(stream, &mut payload)
            })
            .expect("the established socket should queue outbound bytes");
        assert!(payload.is_empty());

        let (arp, arp_len) = arp_request_frame(peer, local);
        device.deliver_on(0, &arp[..arp_len]);
        device.refuse_on(0, helios_hal::io::IoError::DeviceFault);

        let poll = NetworkPollState::new(
            service.inner.poll.base_rx_budget,
            service.inner.poll.base_tx_completion_budget,
            service.inner.poll.base_tx_frame_budget,
        );
        let Err(error) = block_on(service.poll_network_once_with_tcp_read(
            NetworkPollSource::Pump,
            None,
            true,
            NetworkPollScope::Pair {
                pair: 0,
                interface_wide: true,
            },
            &poll,
        )) else {
            panic!("a pump still sees a refusal on its own pair");
        };
        assert_eq!(error, helios_hal::io::IoError::DeviceFault);

        let queue = service.stats().queues[owner];
        assert_eq!(queue.rx_frames, 1);
        assert_eq!(queue.rx_device_refusals, 1);

        let transmitted = device.transmitted_frames();
        assert!(
            transmitted.iter().any(|frame| {
                EthernetFrame::parse(frame)
                    .filter(|eth| eth.protocol == EthernetProtocol::Arp)
                    .and_then(|eth| ArpPacket::parse(eth.payload))
                    .is_some_and(|arp| arp.operation == ArpOperation::Reply)
            }),
            "the ARP reply generated before the refusal must still be transmitted"
        );
        assert!(
            transmitted.iter().any(|frame| {
                EthernetFrame::parse(frame)
                    .filter(|eth| eth.protocol == EthernetProtocol::Ipv4)
                    .and_then(|eth| Ipv4Packet::parse(eth.payload))
                    .filter(|ip| ip.protocol == IpProtocol::Tcp)
                    .and_then(|ip| TcpPacket::parse(ip.payload))
                    .is_some_and(|tcp| tcp.payload == b"after-refusal")
            }),
            "TCP timers and transmit must still run after a refused receive drain"
        );
    }

    /// #651: a driver-refused receive drain on pair 1 is counted
    /// against pair 1 and does not fail a stream whose own shard lives
    /// on pair 0, while a stream on pair 1 still observes its own
    /// pair's refusal.
    #[test]
    fn a_refused_receive_drain_only_reaches_operations_on_the_refusing_pair() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([198, 51, 100, 20]);
        let device = RecordingNetworkInterface::accepting_transmissions(2);
        let service = test_network_service_smp(2, device.clone());
        let state = &service.inner.state;

        let open_established = |owner: usize| {
            let local_port = (49_152u16..)
                .find(|port| {
                    super::shard_idx_for_flow(
                        IpAddress::Ipv4(local),
                        *port,
                        IpAddress::Ipv4(peer),
                        80,
                        2,
                    ) == owner
                })
                .expect("some ephemeral port hashes to the target shard");
            let mut shard = state.shard_at(owner).lock();
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            shard.stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(peer),
                mac: PEER_MAC,
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
            service.inner.control.publish_from_shard(&shard);
            let socket = shard
                .stack
                .open_tcp_connect(
                    TcpEndpoint {
                        address: IpAddress::Ipv4(local),
                        port: local_port,
                    },
                    TcpEndpoint {
                        address: IpAddress::Ipv4(peer),
                        port: 80,
                    },
                    7,
                )
                .expect("the test connection should allocate a socket");
            let stream = shard.insert_tcp_stream(socket);
            let (syn_ack, syn_ack_len) = ipv4_tcp_frame(
                peer,
                local,
                TcpHeader {
                    source_port: 80,
                    destination_port: local_port,
                    sequence: 100,
                    acknowledgement: 8,
                    flags: TcpFlags::SYN.union(TcpFlags::ACK),
                    window_size: u16::MAX,
                },
                &[],
            );
            shard
                .stack
                .receive_frame(&syn_ack[..syn_ack_len], StackInstant::from_nanos(1))
                .expect("the SYN-ACK should establish the connection");
            while shard.stack.take_outbound().is_some() {}
            stream
        };

        let stream_pair_0 = open_established(0);
        let stream_pair_1 = open_established(1);

        // Pair 1 faults while pair 0's stream writes: pair 0 must
        // succeed and transmit its data, and pair 1's refusal is still
        // counted against pair 1.
        device.refuse_on(1, helios_hal::io::IoError::DeviceFault);
        let written = block_on(service.tcp_write_some_bytes(
            stream_pair_0,
            Bytes::from_static(b"pair-zero-ok"),
            u64::MAX,
        ))
        .expect("a refusal on pair 1 must not fail a stream on pair 0");
        assert_eq!(written, b"pair-zero-ok".len());
        let stats = service.stats();
        assert_eq!(stats.queues[0].rx_device_refusals, 0);
        assert_eq!(stats.queues[1].rx_device_refusals, 1);
        assert!(
            device.transmitted_frames().iter().any(|frame| {
                EthernetFrame::parse(frame)
                    .filter(|eth| eth.protocol == EthernetProtocol::Ipv4)
                    .and_then(|eth| Ipv4Packet::parse(eth.payload))
                    .filter(|ip| ip.protocol == IpProtocol::Tcp)
                    .and_then(|ip| TcpPacket::parse(ip.payload))
                    .is_some_and(|tcp| tcp.payload == b"pair-zero-ok")
            }),
            "pair 0's write still reaches the wire"
        );

        // A refusal on pair 1 DOES reach a stream whose own pair is 1.
        device.refuse_on(1, helios_hal::io::IoError::DeviceFault);
        let err = block_on(service.drive_tcp_for_stream(stream_pair_1))
            .expect_err("a stream on pair 1 must observe a refusal on pair 1");
        assert_eq!(err.detail, NetworkErrorDetail::VirtioAdvanceFailed);
        assert_eq!(service.stats().queues[1].rx_device_refusals, 2);
    }

    /// #651: frames dispatched as `RxFrameDispatch::Backpressured` are
    /// already off the ring and must consume the poll's RX budget so a
    /// peer flooding a full receive queue cannot spin the drain loop
    /// without yielding, while refusals remain counted separately in
    /// `rx_refused_frames`.
    #[test]
    fn backpressured_receive_frames_consume_the_poll_rx_budget() {
        const SEGMENT_BYTES: usize = 64;

        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let service = test_network_service_on(device.clone());
        let state = &service.inner.state;
        let owner = super::DEFAULT_SHARD_IDX;

        let _stream = {
            let mut shard = state.shard_at(owner).lock();
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            service.inner.control.publish_from_shard(&shard);
            let socket = shard
                .stack
                .open_tcp_connect(
                    TcpEndpoint {
                        address: IpAddress::Ipv4(local),
                        port: 49_152,
                    },
                    TcpEndpoint {
                        address: IpAddress::Ipv4(peer),
                        port: 80,
                    },
                    7,
                )
                .expect("the test connection should allocate a socket");
            shard.insert_tcp_stream(socket)
        };
        let (syn_ack, syn_ack_len) = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49_152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
            },
            &[],
        );
        state
            .shard_at(owner)
            .lock()
            .stack
            .receive_frame(&syn_ack[..syn_ack_len], StackInstant::from_nanos(1))
            .expect("the SYN-ACK should establish the connection");

        // Fill the socket's out-of-order receive queue with
        // non-contiguous segments inside the open window until the
        // stack refuses the next one with `ReceiveBackpressure`.
        let payload = [0u8; SEGMENT_BYTES];
        let mut sequence = 101u32 + SEGMENT_BYTES as u32;
        let mut segments = 0usize;
        loop {
            assert!(
                segments <= 128,
                "out-of-order receive queue should saturate within its bounded capacity"
            );
            let (segment, segment_len) = ipv4_tcp_frame(
                peer,
                local,
                TcpHeader {
                    source_port: 80,
                    destination_port: 49_152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                },
                &payload,
            );
            match state.shard_at(owner).lock().stack.receive_frame(
                &segment[..segment_len],
                StackInstant::from_nanos(2 + segments as u64),
            ) {
                Ok(_) => {
                    sequence = sequence.wrapping_add((SEGMENT_BYTES * 2) as u32);
                    segments += 1;
                }
                Err(StackError::ReceiveBackpressure) => break,
                Err(error) => panic!("unexpected receive error while filling queue: {error:?}"),
            }
        }
        while state.shard_at(owner).lock().stack.take_outbound().is_some() {}

        let rx_budget = service
            .inner
            .poll
            .budget()
            .rx_frames
            .min(service.inner.stack_rx_budget);
        let overflow = 5usize;
        let (segment, segment_len) = ipv4_tcp_frame(
            peer,
            local,
            TcpHeader {
                source_port: 80,
                destination_port: 49_152,
                sequence,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
            },
            &payload,
        );
        for _ in 0..(rx_budget + overflow) {
            device.deliver_on(0, &segment[..segment_len]);
        }

        let (progress, budget) =
            block_on(service.poll_network_receive_once(NetworkPollSource::Pump))
                .expect("the poll should stop at its receive budget");
        assert_eq!(
            progress.received_frames, rx_budget,
            "every backpressured frame taken off the ring consumes the poll's RX budget"
        );
        let stats = service.stats().queues[owner];
        assert_eq!(
            stats.rx_frames, 0,
            "refused frames must stay out of rx_frames"
        );
        assert_eq!(
            stats.rx_refused_frames, rx_budget as u64,
            "refusals stay counted separately in rx_refused_frames"
        );
        let mut cadence = NetworkPumpCadence::new();
        assert_ne!(
            cadence.complete(progress, budget),
            NetworkPumpAction::Wait,
            "a backpressured drain is not idle"
        );

        // The remaining frames past the budget stayed on the ring for
        // the next poll round.
        let (second, _) = block_on(service.poll_network_receive_once(NetworkPollSource::Pump))
            .expect("the second poll drains the remaining backpressured frames");
        assert_eq!(second.received_frames, overflow);
        assert_eq!(
            service.stats().queues[owner].rx_refused_frames,
            (rx_budget + overflow) as u64
        );
    }

    /// #651: when transmit comes back `OutboundBatchStatus::Deferred`
    /// because another processor holds the pair's TX ring lock, a pump
    /// must not treat the round as idle and park on its timer; it
    /// yields to retry, and an operation that hits deferral wakes the
    /// pair's parked pump.
    #[test]
    fn deferred_egress_keeps_the_pump_from_parking_and_wakes_it_from_operations() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let device = RecordingNetworkInterface::accepting_transmissions(2);
        let service = test_network_service_smp(2, device.clone());
        let state = &service.inner.state;
        let owner = super::DEFAULT_SHARD_IDX;

        {
            let mut shard = state.shard_at(owner).lock();
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test address should be accepted");
            service.inner.control.publish_from_shard(&shard);
            // Queue an outbound ARP reply on shard 0 without sending it.
            let (arp, arp_len) = arp_request_frame(peer, local);
            shard
                .stack
                .receive_frame(&arp[..arp_len], StackInstant::from_nanos(1))
                .expect("ARP request should queue a reply");
        }

        let poll = NetworkPollState::new(
            service.inner.poll.base_rx_budget,
            service.inner.poll.base_tx_completion_budget,
            service.inner.poll.base_tx_frame_budget,
        );
        let mut cadence = NetworkPumpCadence::new();

        // Another processor holds pair 0's TX lock (e.g. reclaiming
        // completions in a receive-only burst).
        let tx_hold = device.hold_tx(0);
        let deferred = block_on(service.poll_network_once_with_tcp_read(
            NetworkPollSource::Pump,
            None,
            true,
            NetworkPollScope::Pair {
                pair: 0,
                interface_wide: true,
            },
            &poll,
        ))
        .expect("a deferred submit is not a device error");
        assert_eq!(deferred.progress.transmitted_frames, 0);
        assert!(deferred.progress.deferred_tx);
        assert!(!deferred.progress.is_idle());
        assert_eq!(
            cadence.complete(deferred.progress, deferred.budget),
            NetworkPumpAction::Yield,
            "a pump with deferred egress yields to retry instead of parking on its timer"
        );
        assert!(device.transmitted_frames().is_empty());

        // An interface-scoped operation that hits `Deferred` on pair 0
        // wakes pair 0's parked pump so the queued frame is not left
        // behind when the operation returns.
        let pump_wait = service.pump_shard_wait(0, true);
        let mut parked_pump = core::pin::pin!(
            service.wait_for_shard_progress(pump_wait, core::time::Duration::from_secs(3600))
        );
        assert!(block_on(poll_once(parked_pump.as_mut())).is_none());

        let (op_progress, _) = block_on(service.poll_network_once(NetworkPollSource::Tcp))
            .expect("the operation poll handles deferred egress cleanly");
        assert!(op_progress.deferred_tx);
        assert!(
            block_on(poll_once(parked_pump.as_mut())).is_some(),
            "a deferred submit from an operation must wake the pair's parked pump"
        );

        // Once the TX lock holder releases it, the next pump round
        // transmits the queued ARP reply and stops reporting deferred.
        drop(tx_hold);
        let sent = block_on(service.poll_network_once_with_tcp_read(
            NetworkPollSource::Pump,
            None,
            true,
            NetworkPollScope::Pair {
                pair: 0,
                interface_wide: true,
            },
            &poll,
        ))
        .expect("the pump transmits once the TX lock is released");
        assert!(sent.progress.transmitted_frames >= 1);
        assert!(!sent.progress.deferred_tx);
        let transmitted = device.transmitted_frames();
        assert_eq!(transmitted.len(), sent.progress.transmitted_frames);
        assert!(
            transmitted.iter().any(|frame| {
                EthernetFrame::parse(frame)
                    .filter(|eth| eth.protocol == EthernetProtocol::Arp)
                    .and_then(|eth| ArpPacket::parse(eth.payload))
                    .is_some_and(|arp| arp.operation == ArpOperation::Reply)
            }),
            "the deferred ARP reply must be transmitted once the TX lock is released"
        );
    }

    #[test]
    fn a_receive_sweep_covers_every_queue_pair_starting_with_the_local_one() {
        for pair_count in 1..=8usize {
            for local_pair in 0..pair_count {
                let visited: Vec<usize> = receive_pair_order(local_pair, pair_count).collect();

                assert_eq!(visited.len(), pair_count);
                assert_eq!(visited[0], local_pair);
                let mut sorted = visited.clone();
                sorted.sort_unstable();
                assert_eq!(sorted, (0..pair_count).collect::<Vec<_>>());
            }
        }
    }

    fn configure_ipv4_dns_service() -> (
        super::NetworkService<TestCpu, RecordingNetworkInterface>,
        RecordingNetworkInterface,
        Ipv4Address,
        Ipv4Address,
    ) {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let resolver = Ipv4Address::new([192, 0, 2, 53]);
        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let service = test_network_service_on(device.clone());
        service.inner.state.with_mut(|shard| {
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test IPv4 configuration should succeed");
            let _ = shard.dns_servers.try_push(resolver);
            shard.stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(resolver),
                mac: [0x02, 0, 0, 0, 0, 53],
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
            service.inner.control.publish_from_shard(shard);
        });
        service.synchronize_control_plane();
        (service, device, local, resolver)
    }

    fn decode_transmitted_udp_dns(frame: &[u8]) -> Option<(u16, u16, &[u8])> {
        let ethernet = EthernetFrame::parse(frame)?;
        if ethernet.protocol != EthernetProtocol::Ipv4 {
            return None;
        }
        let ipv4 = Ipv4Packet::parse(ethernet.payload)?;
        if ipv4.protocol != IpProtocol::Udp {
            return None;
        }
        let udp = UdpPacket::parse(ipv4.payload)?;
        if udp.destination_port != super::DNS_PORT || udp.payload.len() < 12 {
            return None;
        }
        let id = u16::from_be_bytes([udp.payload[0], udp.payload[1]]);
        Some((udp.source_port, id, udp.payload))
    }

    fn encode_https_reply_payload(
        query_id: u16,
        qname: &str,
        flags: u16,
        records: &[(&str, u16, u32, Vec<u8>)],
    ) -> Vec<u8> {
        let push_labels = |out: &mut Vec<u8>, domain: &str| {
            if domain == "." {
                out.push(0);
                return;
            }
            for label in domain.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
        };
        let mut out = Vec::new();
        out.extend_from_slice(&query_id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(records.len() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        push_labels(&mut out, qname);
        out.extend_from_slice(&65u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        for (owner, rtype, ttl, rdata) in records {
            push_labels(&mut out, owner);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        out
    }

    #[test]
    fn dns_resolve_https_short_circuits_ip_literals_and_rejects_malformed_names() {
        let service = test_network_service();
        assert_eq!(
            block_on(service.dns_resolve_https("192.0.2.1", 443, SECOND)).expect("IPv4 literal"),
            None
        );
        assert_eq!(
            block_on(service.dns_resolve_https("2001:db8::1", 443, SECOND)).expect("IPv6 literal"),
            None
        );
        assert_eq!(
            block_on(service.dns_resolve_https("[2001:db8::1]", 8443, SECOND))
                .expect("bracketed IPv6 literal"),
            None
        );
        let err = block_on(service.dns_resolve_https("", 443, SECOND))
            .expect_err("empty hostname must fail query construction");
        assert_eq!(err.kind, crate::DnsErrorKind::UnresolvedHost);
    }

    #[test]
    fn dns_resolve_https_queries_prefixed_qname_chases_alias_and_handles_rcodes() {
        let (service, device, local, resolver) = configure_ipv4_dns_service();
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);

        // 1. Non-443 port sends `_8443._https.example.com` Type 65 and decodes ServiceMode.
        {
            let mut fut = core::pin::pin!(service.dns_resolve_https("example.com", 8443, SECOND));
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            let tx = device.transmitted_frames();
            let (client_port, query_id, dns_wire) = tx
                .iter()
                .rev()
                .find_map(|frame| decode_transmitted_udp_dns(frame))
                .expect("expected outbound UDP DNS query");
            let expected_qname =
                super::DnsWireName::https_qname("example.com", 8443).expect("valid qname");
            assert_eq!(
                &dns_wire[12..12 + expected_qname.as_wire().len()],
                expected_qname.as_wire()
            );

            // ServiceMode: priority 1, target `.`, alpn=["h3"], port=8443, TTL 120s.
            let rdata = alloc::vec![
                0, 1, 0, // priority=1, target="."
                0, 1, 0, 3, 2, b'h', b'3', // alpn=["h3"]
                0, 3, 0, 2, 0x20, 0xfb, // port=8443
            ];
            let reply = encode_https_reply_payload(
                query_id,
                "_8443._https.example.com",
                0x8180,
                &[("_8443._https.example.com", 65, 120, rdata)],
            );
            let (frame, len) =
                ipv4_udp_frame(resolver, super::DNS_PORT, local, client_port, &reply);
            device.deliver_on(0, &frame[..len]);

            let core::task::Poll::Ready(Ok(Some(record))) = fut.as_mut().poll(&mut cx) else {
                panic!("expected Ready(Ok(Some(HttpsRecord)))");
            };
            assert_eq!(record.alpn, alloc::vec![alloc::string::String::from("h3")]);
            assert_eq!(record.port, Some(8443));
            assert_eq!(record.ttl_nanos, 120 * SECOND);
        }

        // 2. External AliasMode hop re-queries target and clamps TTL to minimum across hops.
        {
            let before = device.transmitted_frames().len();
            let mut fut = core::pin::pin!(service.dns_resolve_https("alias.test", 443, SECOND));
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            let tx = device.transmitted_frames();
            let (client_port, first_id, _) = decode_transmitted_udp_dns(&tx[before])
                .expect("expected first AliasMode hop query");

            let mut alias_rdata = alloc::vec![0, 0];
            alias_rdata.extend_from_slice(
                super::DnsWireName::from_host("real.test")
                    .expect("valid host")
                    .as_wire(),
            );
            let first_reply = encode_https_reply_payload(
                first_id,
                "alias.test",
                0x8180,
                &[("alias.test", 65, 45, alias_rdata)],
            );
            let (frame, len) =
                ipv4_udp_frame(resolver, super::DNS_PORT, local, client_port, &first_reply);
            device.deliver_on(0, &frame[..len]);

            let before_second = device.transmitted_frames().len();
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            let tx = device.transmitted_frames();
            let (_, second_id, second_wire) = decode_transmitted_udp_dns(&tx[before_second])
                .expect("expected follow-up query for real.test");
            let real_wire = super::DnsWireName::from_host("real.test").unwrap();
            assert_eq!(
                &second_wire[12..12 + real_wire.as_wire().len()],
                real_wire.as_wire()
            );

            let service_rdata = alloc::vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'3'];
            let second_reply = encode_https_reply_payload(
                second_id,
                "real.test",
                0x8180,
                &[("real.test", 65, 300, service_rdata)],
            );
            let (frame, len) =
                ipv4_udp_frame(resolver, super::DNS_PORT, local, client_port, &second_reply);
            device.deliver_on(0, &frame[..len]);

            let core::task::Poll::Ready(Ok(Some(record))) = fut.as_mut().poll(&mut cx) else {
                panic!("expected Ready(Ok(Some(HttpsRecord))) after AliasMode hop");
            };
            assert_eq!(record.alpn, alloc::vec![alloc::string::String::from("h3")]);
            assert_eq!(record.ttl_nanos, 45 * SECOND);
        }

        // 3. NXDOMAIN -> Ok(None), SERVFAIL -> Err(DnsError).
        for (rcode_flags, expect_none) in [(0x8183u16, true), (0x8182u16, false)] {
            let before = device.transmitted_frames().len();
            let mut fut = core::pin::pin!(service.dns_resolve_https("missing.test", 443, SECOND));
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            let tx = device.transmitted_frames();
            let (client_port, query_id, _) =
                decode_transmitted_udp_dns(&tx[before]).expect("expected query");
            let reply = encode_https_reply_payload(query_id, "missing.test", rcode_flags, &[]);
            let (frame, len) =
                ipv4_udp_frame(resolver, super::DNS_PORT, local, client_port, &reply);
            device.deliver_on(0, &frame[..len]);

            let core::task::Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) else {
                panic!("expected Ready after DNS response");
            };
            if expect_none {
                assert_eq!(outcome.expect("NXDOMAIN must return Ok(None)"), None);
            } else {
                let err = outcome.expect_err("SERVFAIL must surface a DnsError");
                assert_eq!(err.detail, crate::NetworkErrorDetail::DnsLookupFailed);
            }
        }
    }

    #[test]
    fn dns_resolve_https_enforces_combined_cross_packet_and_in_packet_hop_budget() {
        let (service, device, local, resolver) = configure_ipv4_dns_service();
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);

        // 1 external AliasMode hop + `DNS_MAX_CNAME_CHAIN` in-packet CNAME hops
        // totals `DNS_MAX_CNAME_CHAIN + 1` hops and must resolve to `Ok(None)`.
        for (in_packet_cnames, expect_some) in [
            (super::DNS_MAX_CNAME_CHAIN, false),
            (super::DNS_MAX_CNAME_CHAIN - 1, true),
        ] {
            let before = device.transmitted_frames().len();
            let mut fut = core::pin::pin!(service.dns_resolve_https("start.test", 443, SECOND));
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            let tx = device.transmitted_frames();
            let (client_port, first_id, _) = tx[before..]
                .iter()
                .rev()
                .find_map(|frame| decode_transmitted_udp_dns(frame))
                .expect("expected initial query");

            let mut alias_rdata = alloc::vec![0, 0];
            alias_rdata.extend_from_slice(
                super::DnsWireName::from_host("hop1.test")
                    .expect("valid host")
                    .as_wire(),
            );
            let first_reply = encode_https_reply_payload(
                first_id,
                "start.test",
                0x8180,
                &[("start.test", 65, 120, alias_rdata)],
            );
            let (frame, len) =
                ipv4_udp_frame(resolver, super::DNS_PORT, local, client_port, &first_reply);
            device.deliver_on(0, &frame[..len]);

            let before_second = device.transmitted_frames().len();
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            let tx = device.transmitted_frames();
            let (_, second_id, _) = tx[before_second..]
                .iter()
                .rev()
                .find_map(|frame| decode_transmitted_udp_dns(frame))
                .expect("expected follow-up query");

            let names: alloc::vec::Vec<alloc::string::String> = (1..=in_packet_cnames + 1)
                .map(|idx| alloc::format!("hop{idx}.test"))
                .collect();
            let mut records = alloc::vec::Vec::new();
            for pair in names.windows(2) {
                records.push((
                    pair[0].as_str(),
                    5u16,
                    120u32,
                    super::DnsWireName::from_host(&pair[1])
                        .expect("valid host")
                        .as_wire()
                        .to_vec(),
                ));
            }
            records.push((
                names[in_packet_cnames].as_str(),
                65u16,
                120u32,
                alloc::vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'3'],
            ));
            let second_reply = encode_https_reply_payload(second_id, "hop1.test", 0x8180, &records);
            let (frame, len) =
                ipv4_udp_frame(resolver, super::DNS_PORT, local, client_port, &second_reply);
            device.deliver_on(0, &frame[..len]);

            let core::task::Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) else {
                panic!("expected Ready after second DNS response");
            };
            let record = outcome.expect("chain budget check must not fail with DnsError");
            assert_eq!(record.is_some(), expect_some);
        }
    }

    #[test]
    fn loopback_ipv4_and_ipv6_tcp_and_udp_work_without_dhcp_or_nic_tx() {
        fn poll_ready<F: core::future::Future>(
            mut fut: core::pin::Pin<&mut F>,
            cx: &mut core::task::Context<'_>,
        ) -> F::Output {
            for _ in 0..16 {
                if let core::task::Poll::Ready(out) = fut.as_mut().poll(cx) {
                    return out;
                }
            }
            panic!("loopback future did not complete within 16 polls");
        }

        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let service = test_network_service_on(device.clone());
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);

        for loopback in [
            NetworkIpAddress::Ipv4(crate::Ipv4Address::new([127, 0, 0, 1])),
            NetworkIpAddress::Ipv6(Ipv6Address::LOOPBACK),
        ] {
            let listener = {
                let fut = core::pin::pin!(service.tcp_listen(loopback, 0, 4, 64));
                poll_ready(fut, &mut cx).expect("loopback tcp listen must succeed without DHCP")
            };
            assert_ne!(listener.local_port, 0);

            let client = {
                let fut = core::pin::pin!(service.tcp_connect_address(
                    loopback,
                    listener.local_port,
                    0,
                    64,
                    helios_hal::cpu::current_processor(),
                    SECOND,
                ));
                poll_ready(fut, &mut cx).expect("loopback tcp connect must succeed without DHCP")
            };
            let accepted = {
                let fut = core::pin::pin!(service.tcp_accept(listener.listener, SECOND));
                poll_ready(fut, &mut cx).expect("loopback tcp accept must succeed")
            };

            {
                let fut = core::pin::pin!(service.tcp_write_all_bytes(
                    client,
                    Bytes::from_static(b"hello"),
                    SECOND,
                ));
                poll_ready(fut, &mut cx).expect("loopback tcp write");
            }
            let received = {
                let fut = core::pin::pin!(service.tcp_read(accepted.stream, 32, SECOND));
                poll_ready(fut, &mut cx).expect("loopback tcp read")
            };
            let received: alloc::vec::Vec<u8> = received
                .into_iter()
                .flat_map(|chunk| chunk.to_vec())
                .collect();
            assert_eq!(received.as_slice(), b"hello");

            service.tcp_close(client);
            service.tcp_close(accepted.stream);
            service.tcp_listener_close(listener.listener);

            let udp_server = {
                let fut = core::pin::pin!(service.udp_bind(loopback, 0));
                poll_ready(fut, &mut cx).expect("loopback udp bind must succeed")
            };
            let udp_client = {
                let fut = core::pin::pin!(service.udp_bind(loopback, 0));
                poll_ready(fut, &mut cx).expect("loopback udp client bind must succeed")
            };
            let sent = {
                let fut = core::pin::pin!(service.udp_send_address(
                    udp_client.socket,
                    loopback,
                    udp_server.local_port,
                    b"dgram",
                    SECOND,
                ));
                poll_ready(fut, &mut cx).expect("loopback udp send_address")
            };
            assert_eq!(sent, 5);
            let dgram = {
                let fut = core::pin::pin!(service.udp_receive(udp_server.socket, 64, SECOND));
                poll_ready(fut, &mut cx)
                    .expect("loopback udp receive")
                    .expect("loopback udp datagram must arrive")
            };
            assert_eq!(dgram.bytes.as_ref(), b"dgram");
            assert_eq!(dgram.address, loopback);

            service.udp_close(udp_client.socket);
            service.udp_close(udp_server.socket);
        }

        assert!(
            device.transmitted_frames().is_empty(),
            "loopback traffic must never be transmitted onto the NIC"
        );
    }

    #[test]
    fn nonblocking_tcp_connect_start_defers_immediate_reset_to_poll() {
        fn poll_ready<F: core::future::Future>(
            mut fut: core::pin::Pin<&mut F>,
            cx: &mut core::task::Context<'_>,
        ) -> F::Output {
            for _ in 0..16 {
                if let core::task::Poll::Ready(out) = fut.as_mut().poll(cx) {
                    return out;
                }
            }
            panic!("non-blocking connect future did not complete within 16 polls");
        }

        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let service = test_network_service_on(device);
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);

        for loopback in [
            NetworkIpAddress::Ipv4(crate::Ipv4Address::new([127, 0, 0, 1])),
            NetworkIpAddress::Ipv6(Ipv6Address::LOOPBACK),
        ] {
            let (stream, progress) = {
                let fut = core::pin::pin!(service.tcp_connect_start(loopback, 65_432, 0, 64));
                poll_ready(fut, &mut cx)
                    .expect("non-blocking connect start must return Pending even on immediate RST")
            };
            assert_eq!(progress, crate::TcpConnectPoll::Pending);

            let error = {
                let fut = core::pin::pin!(service.tcp_connect_poll(stream));
                poll_ready(fut, &mut cx).expect_err("subsequent poll must report the peer RST")
            };
            assert_eq!(
                error.detail,
                crate::NetworkErrorDetail::TcpClosedDuringConnect
            );

            service.tcp_close(stream);

            let listener = {
                let fut = core::pin::pin!(service.tcp_listen(loopback, 0, 4, 64));
                poll_ready(fut, &mut cx).expect("loopback tcp listen must succeed")
            };
            let (client, progress) = {
                let fut = core::pin::pin!(service.tcp_connect_start(
                    loopback,
                    listener.local_port,
                    0,
                    64,
                ));
                poll_ready(fut, &mut cx).expect(
                    "non-blocking connect start must return Pending even on immediate loopback handshake",
                )
            };
            assert_eq!(progress, crate::TcpConnectPoll::Pending);

            let polled = {
                let fut = core::pin::pin!(service.tcp_connect_poll(client));
                poll_ready(fut, &mut cx).expect("subsequent poll must report Connected")
            };
            assert_eq!(polled, crate::TcpConnectPoll::Connected);

            service.tcp_close(client);
            service.tcp_listener_close(listener.listener);
        }
    }

    #[test]
    fn tcp_readiness_reports_error_on_listener_close_reset_and_not_graceful_close() {
        fn poll_ready<F: core::future::Future>(
            mut fut: core::pin::Pin<&mut F>,
            cx: &mut core::task::Context<'_>,
        ) -> F::Output {
            for _ in 0..16 {
                if let core::task::Poll::Ready(out) = fut.as_mut().poll(cx) {
                    return out;
                }
            }
            panic!("loopback future did not complete within 16 polls");
        }

        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let service = test_network_service_on(device);
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);

        for loopback in [
            NetworkIpAddress::Ipv4(crate::Ipv4Address::new([127, 0, 0, 1])),
            NetworkIpAddress::Ipv6(Ipv6Address::LOOPBACK),
        ] {
            // 1. Listener closed with an established unaccepted connection resets
            // the client; `tcp_readiness` must report both `hangup` and `error`.
            let listener = {
                let fut = core::pin::pin!(service.tcp_listen(loopback, 0, 1, 64));
                poll_ready(fut, &mut cx).expect("loopback tcp listen must succeed")
            };
            let (client, progress) = {
                let fut = core::pin::pin!(service.tcp_connect_start(
                    loopback,
                    listener.local_port,
                    0,
                    64,
                ));
                poll_ready(fut, &mut cx).expect("non-blocking connect start must succeed")
            };
            assert_eq!(progress, crate::TcpConnectPoll::Pending);
            let polled = {
                let fut = core::pin::pin!(service.tcp_connect_poll(client));
                poll_ready(fut, &mut cx).expect("loopback connect must complete")
            };
            assert_eq!(polled, crate::TcpConnectPoll::Connected);

            service.tcp_listener_close(listener.listener);

            let readiness = {
                let fut = core::pin::pin!(service.tcp_readiness(client));
                poll_ready(fut, &mut cx).expect("tcp_readiness after peer RST must succeed")
            };
            assert_eq!(
                readiness,
                crate::SocketReadiness {
                    readable: true,
                    writable: false,
                    hangup: true,
                    error: true,
                }
            );
            service.tcp_close(client);

            // 2. Graceful close (peer FIN after accept) must report `hangup`
            // without `error`.
            let listener = {
                let fut = core::pin::pin!(service.tcp_listen(loopback, 0, 4, 64));
                poll_ready(fut, &mut cx).expect("loopback tcp listen must succeed")
            };
            let client = {
                let fut = core::pin::pin!(service.tcp_connect_address(
                    loopback,
                    listener.local_port,
                    0,
                    64,
                    helios_hal::cpu::current_processor(),
                    SECOND,
                ));
                poll_ready(fut, &mut cx).expect("loopback tcp connect must succeed")
            };
            let accepted = {
                let fut = core::pin::pin!(service.tcp_accept(listener.listener, SECOND));
                poll_ready(fut, &mut cx).expect("loopback tcp accept must succeed")
            };
            service.tcp_close(accepted.stream);
            let readiness = {
                let fut = core::pin::pin!(service.tcp_readiness(client));
                poll_ready(fut, &mut cx).expect("tcp_readiness after graceful FIN must succeed")
            };
            assert!(readiness.readable);
            assert!(readiness.hangup);
            assert!(!readiness.error);

            service.tcp_close(client);
            service.tcp_listener_close(listener.listener);
        }
    }

    fn configure_ipv4_manual_clock_service() -> (
        super::NetworkService<ManualClockCpu, RecordingNetworkInterface>,
        ManualClockCpu,
        RecordingNetworkInterface,
        Ipv4Address,
        Ipv4Address,
        Ipv4Address,
    ) {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let resolver = Ipv4Address::new([192, 0, 2, 53]);
        let cpu = ManualClockCpu::new();
        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let service = super::NetworkService::new(
            cpu.clone(),
            crate::test_support::single_node_pool(1),
            crate::test_support::test_profile_sink(),
            crate::test_support::test_uptime_clock(),
            crate::test_support::test_timer(cpu.clone()),
            device.clone(),
            test_root_entropy(),
        );
        service.inner.state.with_mut(|shard| {
            shard
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("test IPv4 configuration should succeed");
            let _ = shard.dns_servers.try_push(resolver);
            shard.stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(peer),
                mac: [0x02, 0, 0, 0, 0, 20],
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
            shard.stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(resolver),
                mac: [0x02, 0, 0, 0, 0, 53],
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
            service.inner.control.publish_from_shard(shard);
        });
        service.synchronize_control_plane();
        (service, cpu, device, local, peer, resolver)
    }

    fn decode_dns_query_qtype(dns_wire: &[u8]) -> Option<u16> {
        let mut cursor = 12;
        while cursor < dns_wire.len() {
            let label_len = usize::from(dns_wire[cursor]);
            cursor += 1;
            if label_len == 0 {
                break;
            }
            cursor = cursor.checked_add(label_len)?;
        }
        if cursor + 4 > dns_wire.len() {
            return None;
        }
        Some(u16::from_be_bytes([dns_wire[cursor], dns_wire[cursor + 1]]))
    }

    fn encode_dns_address_reply_payload(
        query_id: u16,
        host: &str,
        qtype: u16,
        rdata: &[u8],
    ) -> Vec<u8> {
        let push_labels = |out: &mut Vec<u8>, domain: &str| {
            for label in domain.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
        };
        let mut out = Vec::new();
        out.extend_from_slice(&query_id.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        push_labels(&mut out, host);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        push_labels(&mut out, host);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    #[test]
    fn cancelled_tcp_connect_reclaims_stream_slot_and_stack_socket() {
        let (service, _cpu, device, _local, peer, _resolver) =
            configure_ipv4_manual_clock_service();
        let peer_addr = NetworkIpAddress::Ipv4(crate::Ipv4Address::new(peer.octets()));
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);

        // 1. Mid-flight cancellation at wait_for_tcp_progress releases both the
        //    stream table slot and the stack socket immediately.
        {
            let mut connect = core::pin::pin!(service.tcp_connect_address(
                peer_addr,
                80,
                49_500,
                64,
                helios_hal::cpu::current_processor(),
                5 * SECOND,
            ));
            assert!(
                connect.as_mut().poll(&mut cx).is_pending(),
                "connect without SYN-ACK must park"
            );
            service.inner.state.with(|shard| {
                assert_eq!(shard.tcp_streams.iter().count(), 1);
                assert_eq!(shard.stack.tcp_counters().sockets, 1);
            });
        }
        service.inner.state.with(|shard| {
            assert_eq!(
                shard.tcp_streams.iter().count(),
                0,
                "dropping an in-flight connect must release its stream slot"
            );
            let counters = shard.stack.tcp_counters();
            assert_eq!(
                counters.sockets, 0,
                "dropping an in-flight connect must reclaim its stack socket"
            );
            assert_eq!(counters.orphan_sockets, 0);
        });

        // 2. The same local port is immediately usable again, and an early
        //    drive_tcp() error also retires the stream and stack socket.
        device.refuse_on(0, helios_hal::io::IoError::DeviceFault);
        let Err(error) = block_on(service.tcp_connect_address(
            peer_addr,
            80,
            49_500,
            64,
            helios_hal::cpu::current_processor(),
            5 * SECOND,
        )) else {
            panic!("refused receive drain must fail drive_tcp");
        };
        assert_eq!(error.detail, crate::NetworkErrorDetail::VirtioAdvanceFailed);
        service.inner.state.with(|shard| {
            assert_eq!(
                shard.tcp_streams.iter().count(),
                0,
                "an early drive_tcp error must release the stream slot"
            );
            assert_eq!(
                shard.stack.tcp_counters().sockets,
                0,
                "an early drive_tcp error must reclaim the stack socket"
            );
        });
    }

    #[test]
    fn cancelled_dns_lookup_reclaims_resolver_socket_and_port() {
        let (service, _cpu, device, local, _peer, resolver) = configure_ipv4_manual_clock_service();
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);

        // 1. Mid-flight cancellation of dual-family dns_resolve releases the
        //    resolver UDP socket and its ephemeral port.
        let client_port = {
            let mut lookup = core::pin::pin!(service.dns_resolve("example.com", 5 * SECOND));
            assert!(
                lookup.as_mut().poll(&mut cx).is_pending(),
                "lookup without answers must park"
            );
            let tx = device.transmitted_frames();
            let (port, _, _) = tx
                .iter()
                .find_map(|frame| decode_transmitted_udp_dns(frame))
                .expect("lookup should transmit a DNS query");
            let connected = UdpSocketBinding::connected(
                UdpEndpoint {
                    address: IpAddress::Ipv4(local),
                    port,
                },
                UdpEndpoint {
                    address: IpAddress::Ipv4(resolver),
                    port: super::DNS_PORT,
                },
            );
            service.inner.state.with(|shard| {
                assert!(
                    !shard.stack.udp_binding_free(connected),
                    "resolver socket must hold its binding while lookup is in flight"
                );
            });
            port
        };
        let connected = UdpSocketBinding::connected(
            UdpEndpoint {
                address: IpAddress::Ipv4(local),
                port: client_port,
            },
            UdpEndpoint {
                address: IpAddress::Ipv4(resolver),
                port: super::DNS_PORT,
            },
        );
        service.inner.state.with(|shard| {
            assert!(
                shard.stack.udp_binding_free(connected),
                "dropping dns_resolve mid-flight must release its UDP resolver socket"
            );
            assert!(
                shard
                    .stack
                    .udp_binding_free(UdpSocketBinding::wildcard(client_port)),
                "dropping dns_resolve mid-flight must free its ephemeral port"
            );
        });

        // 2. Mid-flight cancellation of dns_resolve_https releases its socket too.
        let before = device.transmitted_frames().len();
        let https_port = {
            let mut lookup =
                core::pin::pin!(service.dns_resolve_https("example.com", 443, 5 * SECOND));
            assert!(
                lookup.as_mut().poll(&mut cx).is_pending(),
                "HTTPS lookup without answer must park"
            );
            let tx = device.transmitted_frames();
            let (port, _, _) = tx[before..]
                .iter()
                .find_map(|frame| decode_transmitted_udp_dns(frame))
                .expect("HTTPS lookup should transmit a DNS query");
            port
        };
        service.inner.state.with(|shard| {
            assert!(
                shard
                    .stack
                    .udp_binding_free(UdpSocketBinding::wildcard(https_port)),
                "dropping dns_resolve_https mid-flight must release its resolver socket and port"
            );
        });
    }

    #[test]
    fn dns_resolver_only_retransmits_unanswered_questions_after_retransmit_interval() {
        const MILLISECOND: u64 = 1_000_000;
        const DNS_QTYPE_A: u16 = 1;
        const DNS_QTYPE_AAAA: u16 = 28;
        const DNS_QTYPE_HTTPS: u16 = 65;

        let (service, cpu, device, local, _peer, resolver) = configure_ipv4_manual_clock_service();
        let waker = core::task::Waker::noop();
        let mut cx = core::task::Context::from_waker(waker);

        let dns_queries_since = |start: usize| -> Vec<(u16, u16, u16)> {
            device.transmitted_frames()[start..]
                .iter()
                .filter_map(|frame| {
                    let (port, id, wire) = decode_transmitted_udp_dns(frame)?;
                    let qtype = decode_dns_query_qtype(wire)?;
                    Some((port, id, qtype))
                })
                .collect()
        };

        // 1. Dual-family A + AAAA lookup.
        {
            let mut lookup = core::pin::pin!(service.dns_resolve("example.com", 5 * SECOND));
            assert!(lookup.as_mut().poll(&mut cx).is_pending());

            let initial = dns_queries_since(0);
            assert_eq!(initial.len(), 2, "initial poll sends one A and one AAAA");
            let client_port = initial[0].0;
            assert_eq!(initial[1].0, client_port);
            let a_id = initial
                .iter()
                .find(|(_, _, qtype)| *qtype == DNS_QTYPE_A)
                .expect("initial batch contains A query")
                .1;
            let aaaa_id = initial
                .iter()
                .find(|(_, _, qtype)| *qtype == DNS_QTYPE_AAAA)
                .expect("initial batch contains AAAA query")
                .1;

            // Unrelated device and shard wakes before NETWORK_RETRANSMIT_WAIT
            // must not trigger any retransmission.
            cpu.advance(50 * MILLISECOND);
            for _ in 0..3 {
                device.complete_on(0);
                service.inner.state.raise_shard_progress(0);
                assert!(lookup.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(
                dns_queries_since(0).len(),
                2,
                "unrelated wakes before the retransmit interval must not resend queries"
            );

            // Delivering the A answer wakes the lookup and banks A, but must
            // not retransmit the still-pending AAAA query before the interval.
            cpu.advance(50 * MILLISECOND);
            let a_reply = encode_dns_address_reply_payload(
                a_id,
                "example.com",
                DNS_QTYPE_A,
                &[192, 0, 2, 99],
            );
            let (frame, len) =
                ipv4_udp_frame(resolver, super::DNS_PORT, local, client_port, &a_reply);
            device.deliver_on(0, &frame[..len]);
            assert!(lookup.as_mut().poll(&mut cx).is_pending());
            assert_eq!(
                dns_queries_since(0).len(),
                2,
                "banking the A answer must not retransmit AAAA early"
            );

            // One millisecond before the original 250 ms retransmit deadline:
            // still no retransmission.
            cpu.advance(149 * MILLISECOND);
            device.complete_on(0);
            assert!(lookup.as_mut().poll(&mut cx).is_pending());
            assert_eq!(
                dns_queries_since(0).len(),
                2,
                "wakes before the original retransmit deadline must not resend"
            );

            // Reaching 250 ms from initial send fires the parked timer (proving
            // the intermediate wakes did not push the retransmit deadline out)
            // and retransmits only the unanswered AAAA question.
            cpu.advance(MILLISECOND);
            assert!(
                service.inner.timer.fire_expired() >= 1,
                "retransmit timer must expire at the original 250 ms deadline"
            );
            assert!(lookup.as_mut().poll(&mut cx).is_pending());
            let after_retry = dns_queries_since(0);
            assert_eq!(
                after_retry.len(),
                3,
                "only the unanswered AAAA question should be retransmitted"
            );
            assert_eq!(after_retry[2], (client_port, aaaa_id, DNS_QTYPE_AAAA));

            // Another unrelated wake before the second retransmit window does
            // not resend again.
            cpu.advance(100 * MILLISECOND);
            device.complete_on(0);
            assert!(lookup.as_mut().poll(&mut cx).is_pending());
            assert_eq!(dns_queries_since(0).len(), 3);

            // Answering AAAA completes the lookup with both families.
            let aaaa_bytes = Ipv6Address::new([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
            ]);
            let aaaa_reply = encode_dns_address_reply_payload(
                aaaa_id,
                "example.com",
                DNS_QTYPE_AAAA,
                &aaaa_bytes.octets(),
            );
            let (frame, len) =
                ipv4_udp_frame(resolver, super::DNS_PORT, local, client_port, &aaaa_reply);
            device.deliver_on(0, &frame[..len]);
            let core::task::Poll::Ready(Ok(addresses)) = lookup.as_mut().poll(&mut cx) else {
                panic!("expected lookup to complete once both answers arrive");
            };
            assert_eq!(addresses.len(), 2);
            assert!(
                addresses.contains(&NetworkIpAddress::Ipv4(crate::Ipv4Address::new([
                    192, 0, 2, 99
                ])))
            );
            assert!(addresses.contains(&NetworkIpAddress::Ipv6(aaaa_bytes)));
        }

        // 2. HTTPS (Type 65) lookup obeys the same retransmission pacing.
        {
            let start = device.transmitted_frames().len();
            let mut lookup =
                core::pin::pin!(service.dns_resolve_https("example.com", 443, 5 * SECOND));
            assert!(lookup.as_mut().poll(&mut cx).is_pending());
            let initial = dns_queries_since(start);
            assert_eq!(initial.len(), 1);
            assert_eq!(initial[0].2, DNS_QTYPE_HTTPS);

            cpu.advance(100 * MILLISECOND);
            device.complete_on(0);
            service.inner.state.raise_shard_progress(0);
            assert!(lookup.as_mut().poll(&mut cx).is_pending());
            assert_eq!(
                dns_queries_since(start).len(),
                1,
                "unrelated wakes must not retransmit HTTPS query early"
            );

            cpu.advance(150 * MILLISECOND);
            assert!(service.inner.timer.fire_expired() >= 1);
            assert!(lookup.as_mut().poll(&mut cx).is_pending());
            assert_eq!(
                dns_queries_since(start).len(),
                2,
                "HTTPS query should retransmit once the interval elapses"
            );
        }
    }

    /// Issue #899 (item 3): a reader parked on a connection whose queue pair
    /// is drained by its own processor takes foreground drain priority and
    /// wakes ahead of the background packet pump; a reader running on another
    /// processor does not suppress the pair's pump.
    #[test]
    fn a_direct_reader_on_its_own_processor_wakes_before_the_background_pump() {
        let device = RecordingNetworkInterface::new(2);
        let service = test_network_service_smp(2, device.clone());
        let stream = super::ShardHandle::new(1, 0);

        // 1. Reader on processor 1 (the processor that drains pair 1).
        crate::test_processor_identity::set(helios_hal::cpu::ProcessorId::new(1));
        service.inner.timer.bring_base_online();
        let pump_wait = service.pump_shard_wait(1, false);
        let reader_wait = service.direct_reader_wait_for_handle(stream);
        assert_eq!(reader_wait.role, super::NetworkWaitRole::DirectReader);

        let mut pump = core::pin::pin!(
            service.wait_for_shard_progress(pump_wait, core::time::Duration::from_secs(3600))
        );
        {
            let mut reader = core::pin::pin!(
                service.wait_for_shard_progress(reader_wait, core::time::Duration::from_secs(3600))
            );
            assert!(block_on(poll_once(pump.as_mut())).is_none());
            assert!(block_on(poll_once(reader.as_mut())).is_none());

            device.complete_on(1);
            assert!(
                block_on(poll_once(reader.as_mut())).is_some(),
                "local reader must wake on pair 1's completion"
            );
            assert!(
                block_on(poll_once(pump.as_mut())).is_none(),
                "background pump must stay asleep while the local reader drains pair 1"
            );
        }

        // 2. Once the direct reader has left, the pump wakes normally.
        device.complete_on(1);
        assert!(
            block_on(poll_once(pump.as_mut())).is_some(),
            "pump must wake when no direct reader is parked"
        );

        // 3. Reader on processor 0 (foreign to pair 1) does not suppress pair 1's pump.
        crate::test_processor_identity::set(helios_hal::cpu::ProcessorId::new(0));
        let pump_wait = service.pump_shard_wait(1, false);
        let reader_wait = service.direct_reader_wait_for_handle(stream);
        assert_eq!(reader_wait.role, super::NetworkWaitRole::Operation);

        let mut pump = core::pin::pin!(
            service.wait_for_shard_progress(pump_wait, core::time::Duration::from_secs(3600))
        );
        let mut reader = core::pin::pin!(
            service.wait_for_shard_progress(reader_wait, core::time::Duration::from_secs(3600))
        );
        assert!(block_on(poll_once(pump.as_mut())).is_none());
        assert!(block_on(poll_once(reader.as_mut())).is_none());

        device.complete_on(1);
        assert!(block_on(poll_once(reader.as_mut())).is_some());
        assert!(
            block_on(poll_once(pump.as_mut())).is_some(),
            "a foreign-processor reader must not suppress the pair's background pump"
        );
    }

    /// Issue #899 (item 2 + hotplug): departing processors re-enable device
    /// interrupts on any queue pair they hand off or stop so no pair stays
    /// suppressed with no processor polling it.
    #[test]
    fn hand_off_pair_re_enables_interrupts_on_moved_and_stopped_pairs() {
        // Case 1: Adopted departure (3 CPUs, 2 pairs; CPU 1 hands pair 1 to idle CPU 2).
        let adopted_dev = RecordingNetworkInterface::new(2);
        let adopted_svc = test_network_service_smp(3, adopted_dev.clone());
        let online3 = crate::exec::OnlineSet::new(3);
        for id in 0..3 {
            online3.insert(helios_hal::cpu::ProcessorId::new(id));
        }
        adopted_svc.hand_off_pair(helios_hal::cpu::ProcessorId::new(1), &online3);
        assert_eq!(adopted_dev.enabled_interrupt_pairs(), [1]);

        // Case 2: Shrunk departure (2 CPUs, 2 pairs; CPU 1 departs and pair 1 stops).
        let shrunk_dev = RecordingNetworkInterface::new(2);
        let shrunk_svc = test_network_service_smp(2, shrunk_dev.clone());
        let online2 = crate::exec::OnlineSet::new(2);
        for id in 0..2 {
            online2.insert(helios_hal::cpu::ProcessorId::new(id));
        }
        shrunk_svc.hand_off_pair(helios_hal::cpu::ProcessorId::new(1), &online2);
        assert_eq!(shrunk_dev.enabled_interrupt_pairs(), [1]);
    }

    #[test]
    fn udp_pktinfo_recverr_errqueue_and_pmtu_work_through_network_service() {
        let local = Ipv4Address::new([192, 0, 2, 10]);
        let peer = Ipv4Address::new([192, 0, 2, 20]);
        let router = Ipv4Address::new([192, 0, 2, 1]);
        let device = RecordingNetworkInterface::accepting_transmissions(1);
        let service = test_network_service_on(device.clone());

        {
            let mut state = service.inner.state.shard_for_default().lock();
            state
                .stack
                .add_ipv4_address(Ipv4Cidr::new(local, 24))
                .expect("add_ipv4_address");
            state.stack.learn_neighbor(NeighborEntry {
                ip: IpAddress::Ipv4(peer),
                mac: [0x02, 0, 0, 0, 0, 2],
                state: NeighborState::Reachable,
                updated_at: StackInstant::from_nanos(0),
            });
            service.inner.control.publish_from_shard(&state);
        }
        service.synchronize_control_plane();

        let binding = block_on(service.udp_bind(
            NetworkIpAddress::Ipv4(crate::Ipv4Address::new([0, 0, 0, 0])),
            41050,
        ))
        .expect("udp_bind must succeed");

        // 1. Incoming UDP frame preserves destination, local_address, and eth0 ifindex (2).
        let (udp_rx, udp_rx_len) = ipv4_udp_frame(peer, 5555, local, 41050, b"quic");
        device.deliver_on(0, &udp_rx[..udp_rx_len]);
        let dgram = block_on(service.udp_receive(binding.socket, 64, 0))
            .expect("udp_receive")
            .expect("datagram must arrive");
        assert_eq!(dgram.bytes.as_ref(), b"quic");
        assert_eq!(
            dgram.destination,
            NetworkIpAddress::Ipv4(crate::Ipv4Address::new(local.octets()))
        );
        assert_eq!(
            dgram.local_address,
            NetworkIpAddress::Ipv4(crate::Ipv4Address::new(local.octets()))
        );
        assert_eq!(dgram.ifindex, helios_netstack::IFINDEX_ETH0);

        // 2. Enable IP_RECVERR, send a datagram, inject ICMP FragNeeded (1280).
        assert_eq!(service.udp_mtu(binding.socket).unwrap(), None);
        service
            .udp_connect(
                binding.socket,
                NetworkIpAddress::Ipv4(crate::Ipv4Address::new(peer.octets())),
                443,
            )
            .unwrap();
        assert_eq!(service.udp_mtu(binding.socket).unwrap(), Some(1500));
        service
            .udp_set_recverr(binding.socket, false, true)
            .unwrap();

        let sent = block_on(service.udp_send_address_from(
            binding.socket,
            Some(NetworkIpAddress::Ipv4(crate::Ipv4Address::new(
                local.octets(),
            ))),
            Some(helios_netstack::IFINDEX_ETH0),
            NetworkIpAddress::Ipv4(crate::Ipv4Address::new(peer.octets())),
            443,
            b"mtu-probe",
            0,
        ))
        .expect("udp_send_address_from");
        assert_eq!(sent, 9);
        let tx = device.transmitted_frames();
        let last_tx = tx.last().expect("transmitted frame");
        let quoted_ip = EthernetFrame::parse(last_tx).unwrap().payload;

        let mut frag_icmp = [0u8; ETHERNET_FRAME_BYTES];
        let frag_len = Icmpv4Packet::HEADER_LEN + quoted_ip.len();
        let mut foff = EthernetFrame::encode_header(
            &mut frag_icmp,
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            EthernetProtocol::Ipv4,
        )
        .unwrap();
        foff += Ipv4Packet::encode_header(
            &mut frag_icmp[foff..],
            router,
            local,
            IpProtocol::Icmp,
            frag_len,
            2,
            64,
        )
        .unwrap();
        foff += Icmpv4Packet::encode_destination_unreachable(
            &mut frag_icmp[foff..],
            helios_netstack::Icmpv4DestinationUnreachableCode::FragmentationNeeded {
                next_hop_mtu: 1280,
            },
            quoted_ip,
        )
        .unwrap();
        device.deliver_on(0, &frag_icmp[..foff]);

        let readiness = block_on(service.udp_readiness(binding.socket)).expect("udp_readiness");
        assert!(
            readiness.error,
            "POLLERR must be raised when errqueue is non-empty"
        );
        assert_eq!(service.udp_mtu(binding.socket).unwrap(), Some(1280));

        let err = block_on(service.udp_take_extended_error(binding.socket, 64, false))
            .expect("udp_take_extended_error")
            .expect("extended error must be queued");
        assert_eq!(err.origin, helios_netstack::UdpErrorOrigin::Icmp);
        assert_eq!(
            err.kind,
            helios_netstack::UdpExtendedErrorKind::MessageTooBig
        );
        assert_eq!(err.info, 1280);
        assert_eq!(
            err.offender,
            NetworkIpAddress::Ipv4(crate::Ipv4Address::new(router.octets()))
        );
        assert_eq!(err.payload.as_ref(), b"mtu-probe");

        let readiness_after =
            block_on(service.udp_readiness(binding.socket)).expect("udp_readiness after drain");
        assert!(
            !readiness_after.error,
            "POLLERR must clear after errqueue drains"
        );

        // 3. PMTU probe mode bypasses cached 1280 PMTU on connected socket.
        service
            .udp_set_pmtu_discover(binding.socket, helios_netstack::PmtuDiscover::Probe)
            .unwrap();
        let big = [0xab_u8; 1300];
        let sent_big = block_on(service.udp_send_address(
            binding.socket,
            NetworkIpAddress::Ipv4(crate::Ipv4Address::new(peer.octets())),
            443,
            &big,
            0,
        ))
        .expect("Probe mode must allow > PMTU up to interface MTU");
        assert_eq!(sent_big, 1300);
        service.udp_close(binding.socket);
    }
}
