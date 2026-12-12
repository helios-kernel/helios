//! Socket objects shared by every ABI: TCP, UDP and socket-pair
//! descriptors, their family and their options, over the network boundary
//! [`SocketNetwork`] a platform implements.
//!
//! # Ownership and concurrency
//!
//! [`Socket`] is an `Arc`-shared open socket description, matching POSIX
//! `dup`/`dup2`/`fork` semantics: cloning a [`Socket`] shares the same
//! state machine, options, endpoint and socket-pair carry buffer across every
//! duplicate descriptor, and the endpoint is retired when the last owner
//! drops.
//!
//! - Synchronous state and option reads/transitions (`tcp_state`, `udp_state`,
//!   `with_tcp_mut`, `with_udp_mut`, `set_flag`, `set_size`, `set_time`,
//!   `pair_read_probe`, and `carry` updates) take a short `spin::Mutex` and
//!   never cross an `.await`.
//! - Async socket-pair receives (`recv_pair`) serialize concurrent readers
//!   across duplicates with a [`helios_sync::RawMutex`] (`try_lock` when
//!   non-blocking, `lock().await` when blocking) and take the short `carry`
//!   spin lock only before/after `.await`.
//!
//! Option numbers, socket type numbers and error codes are ABI encodings;
//! each ABI maps its own onto the typed [`SocketFlag`], [`SocketSize`],
//! [`SocketTime`] and [`SocketOptionError`] here.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use bytes::Bytes;
use core::convert::Infallible;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use helios_sync::{
    BYTE_CHANNEL_CAPACITY_BYTES, ByteReader, ByteWriter, ClosedPeer, Notify, RawMutex, TryRead,
    TryWrite, TryWriteSlice, byte_channel,
};
use spin::Mutex;
use thiserror::Error;

use crate::{
    FileDescriptor, InotifyWatcher, NoInotify, OpenDescription, PassedDescriptor, ReadinessEpoch,
};

/// Maximum number of file descriptors allowed in a single `SCM_RIGHTS`
/// ancillary message (Linux `include/net/scm.h` `SCM_MAX_FD`).
pub const SCM_MAX_FD: usize = 253;
/// Maximum number of queued messages or stream ancillary marks per direction
/// on an `AF_UNIX` socket pair, bounding kernel memory against floods.
pub const MAX_UNIX_QUEUED_MESSAGES: usize = 512;
/// Maximum total in-flight `SCM_RIGHTS` descriptors buffered in one direction
/// of an `AF_UNIX` socket pair.
pub const MAX_UNIX_INFLIGHT_FDS: usize = 1024;

/// What a platform's network gives the socket objects: its endpoint
/// handles, its address type, the per-socket limits its stack has, and
/// the retirement of an endpoint when its last owner goes away.
///
/// Every other socket operation (connect, send, receive, readiness) is the
/// platform's own call on the handle a socket reports through
/// [`Socket::handle`]; the objects here never perform I/O.
///
/// The close calls are synchronous because the owner that ends an
/// endpoint's life is a `Drop`, which cannot await. They are called from
/// whichever processor drops the last owner.
pub trait SocketNetwork: Clone + Send + Sync + 'static {
    /// A remote or local IP address on this network.
    type Address: Copy + Send + Sync + 'static;
    type TcpStream: Copy + Send + Sync + 'static;
    type TcpListener: Copy + Send + Sync + 'static;
    type UdpSocket: Copy + Send + Sync + 'static;
    type PacketSocket: Copy + Send + Sync + 'static;

    /// What the stack reserves and stamps per socket.
    const LIMITS: SocketLimits;

    /// Retires a connected stream.
    fn tcp_close(&self, stream: Self::TcpStream);

    /// Retires a listener, releasing its local port.
    fn tcp_listener_close(&self, listener: Self::TcpListener);

    /// Retires a datagram socket.
    fn udp_close(&self, socket: Self::UdpSocket);

    /// Retires a link-layer packet tap socket.
    fn packet_close(&self, socket: Self::PacketSocket);

    /// Retires a vsock listener handle.
    fn vsock_listener_close(&self, listener: u64) {
        let _ = listener;
    }

    /// Retires a connected vsock stream handle.
    fn vsock_stream_close(&self, stream: u64) {
        let _ = stream;
    }

    /// Retires an ICMP / ICMPv6 echo socket handle.
    fn icmp_close(&self, socket: u64) {
        let _ = socket;
    }

    /// Retires a connected cross-ABI `AF_UNIX` bridge stream handle.
    fn unix_bridge_close(&self, stream: u64) {
        let _ = stream;
    }
}

/// The per-socket facts of a network stack that options report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketLimits {
    /// The receive buffer the stack really reserves; a larger requested
    /// receive buffer is clamped to it so a read-back reports the
    /// effective size.
    pub receive_buffer_bytes: u64,
    /// The stack's per-socket transmit buffer, the ceiling of a requested
    /// send buffer.
    pub send_buffer_bytes: u64,
    /// The TTL / hop limit a new socket's packets carry.
    pub default_hop_limit: u8,
}

/// A network with no endpoints, for a descriptor table whose platform has
/// no network. Its sockets can still be socket pairs, which need none.
#[derive(Clone, Copy, Debug)]
pub enum NoNetwork {}

impl SocketNetwork for NoNetwork {
    type Address = Infallible;
    type TcpStream = Infallible;
    type TcpListener = Infallible;
    type UdpSocket = Infallible;
    type PacketSocket = Infallible;

    /// No stack reserves anything, so nothing clamps a requested buffer;
    /// 64 is the default TTL Linux's `ip_default_ttl` and RFC 1700 give.
    const LIMITS: SocketLimits = SocketLimits {
        receive_buffer_bytes: u64::MAX,
        send_buffer_bytes: u64::MAX,
        default_hop_limit: 64,
    };

    fn tcp_close(&self, stream: Infallible) {
        match stream {}
    }

    fn tcp_listener_close(&self, listener: Infallible) {
        match listener {}
    }

    fn udp_close(&self, socket: Infallible) {
        match socket {}
    }

    fn packet_close(&self, socket: Infallible) {
        match socket {}
    }
}

/// The address family a socket was opened with.
///
/// `socket(AF_INET6, ...)` and `socket(AF_INET, ...)` produce sockets that
/// differ in what a wildcard bind means and in which peer addresses they
/// accept, so the family is socket identity and travels with the socket
/// through every state transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketFamily {
    Ipv4,
    Ipv6,
}

/// Whether a socket carries a byte stream, datagrams, raw link frames, or
/// sequenced message-boundary packets (`SOCK_SEQPACKET`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    Stream,
    Datagram,
    Raw,
    SeqPacket,
}

impl SocketKind {
    /// True for record-oriented socket types that preserve per-send message
    /// boundaries and discard unread trailing bytes on short receives.
    pub const fn is_packet_oriented(self) -> bool {
        matches!(self, Self::Datagram | Self::SeqPacket)
    }
}

/// The transport protocol an IP socket speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

impl TransportProtocol {
    /// The protocol's IANA-assigned IP protocol number, the value every
    /// socket ABI reports for it (TCP 6, UDP 17).
    pub const fn number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }
}

/// A TCP stream a socket owns, retired when the last socket holding it
/// goes away: closing the descriptor, replacing its state, and dropping
/// the table a process takes with it when it exits all end here.
pub struct OwnedTcpStream<Net: SocketNetwork> {
    network: Net,
    stream: Net::TcpStream,
}

impl<Net: SocketNetwork> OwnedTcpStream<Net> {
    pub fn new(network: Net, stream: Net::TcpStream) -> Arc<Self> {
        Arc::new(Self { network, stream })
    }

    pub fn id(&self) -> Net::TcpStream {
        self.stream
    }
}

impl<Net: SocketNetwork> Drop for OwnedTcpStream<Net> {
    fn drop(&mut self) {
        self.network.tcp_close(self.stream);
    }
}

/// A TCP listener a socket owns, with the lifetime rule of
/// [`OwnedTcpStream`]; retiring it releases its local port.
pub struct OwnedTcpListener<Net: SocketNetwork> {
    network: Net,
    listener: Net::TcpListener,
}

impl<Net: SocketNetwork> OwnedTcpListener<Net> {
    pub fn new(network: Net, listener: Net::TcpListener) -> Arc<Self> {
        Arc::new(Self { network, listener })
    }

    pub fn id(&self) -> Net::TcpListener {
        self.listener
    }
}

impl<Net: SocketNetwork> Drop for OwnedTcpListener<Net> {
    fn drop(&mut self) {
        self.network.tcp_listener_close(self.listener);
    }
}

/// A datagram socket a socket owns, with the lifetime rule of
/// [`OwnedTcpStream`].
pub struct OwnedUdpSocket<Net: SocketNetwork> {
    network: Net,
    socket: Net::UdpSocket,
}

impl<Net: SocketNetwork> OwnedUdpSocket<Net> {
    pub fn new(network: Net, socket: Net::UdpSocket) -> Arc<Self> {
        Arc::new(Self { network, socket })
    }

    pub fn id(&self) -> Net::UdpSocket {
        self.socket
    }
}

impl<Net: SocketNetwork> Drop for OwnedUdpSocket<Net> {
    fn drop(&mut self) {
        self.network.udp_close(self.socket);
    }
}

/// A link-layer packet socket tap retired when its last owner drops.
pub struct OwnedPacketSocket<Net: SocketNetwork> {
    network: Net,
    socket: Net::PacketSocket,
}

impl<Net: SocketNetwork> OwnedPacketSocket<Net> {
    pub fn new(network: Net, socket: Net::PacketSocket) -> Arc<Self> {
        Arc::new(Self { network, socket })
    }

    pub fn id(&self) -> Net::PacketSocket {
        self.socket
    }
}

impl<Net: SocketNetwork> Drop for OwnedPacketSocket<Net> {
    fn drop(&mut self) {
        self.network.packet_close(self.socket);
    }
}

/// A vsock listener a socket owns, retired when its last owner drops.
pub struct OwnedVsockListener<Net: SocketNetwork> {
    network: Net,
    listener: u64,
}

impl<Net: SocketNetwork> OwnedVsockListener<Net> {
    pub fn new(network: Net, listener: u64) -> Arc<Self> {
        Arc::new(Self { network, listener })
    }

    pub fn id(&self) -> u64 {
        self.listener
    }
}

impl<Net: SocketNetwork> Drop for OwnedVsockListener<Net> {
    fn drop(&mut self) {
        self.network.vsock_listener_close(self.listener);
    }
}

/// A connected vsock stream a socket owns, retired when its last owner drops.
pub struct OwnedVsockStream<Net: SocketNetwork> {
    network: Net,
    stream: u64,
}

impl<Net: SocketNetwork> OwnedVsockStream<Net> {
    pub fn new(network: Net, stream: u64) -> Arc<Self> {
        Arc::new(Self { network, stream })
    }

    pub fn id(&self) -> u64 {
        self.stream
    }
}

impl<Net: SocketNetwork> Drop for OwnedVsockStream<Net> {
    fn drop(&mut self) {
        self.network.vsock_stream_close(self.stream);
    }
}

/// A connected cross-ABI `AF_UNIX` bridge stream retired when its last owner drops.
pub struct OwnedUnixBridge<Net: SocketNetwork> {
    network: Net,
    stream: u64,
    read_notify: Arc<Notify>,
    write_notify: Arc<Notify>,
}

impl<Net: SocketNetwork> OwnedUnixBridge<Net> {
    pub fn new(
        network: Net,
        stream: u64,
        read_notify: Arc<Notify>,
        write_notify: Arc<Notify>,
    ) -> Arc<Self> {
        Arc::new(Self {
            network,
            stream,
            read_notify,
            write_notify,
        })
    }

    pub fn id(&self) -> u64 {
        self.stream
    }

    pub fn read_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.read_notify)
    }

    pub fn write_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.write_notify)
    }
}

impl<Net: SocketNetwork> Drop for OwnedUnixBridge<Net> {
    fn drop(&mut self) {
        self.network.unix_bridge_close(self.stream);
    }
}

/// Shared state of a named `AF_UNIX` socket that starts unbound and may connect
/// to an explicitly granted cross-ABI bridge endpoint.
#[derive(Clone)]
pub enum UnixSocket<Net: SocketNetwork> {
    Unbound {
        options: SocketOptions,
    },
    Bridge {
        stream: Arc<OwnedUnixBridge<Net>>,
        peer_path: String,
        peer_credentials: UnixCredentials,
        options: SocketOptions,
    },
}

impl<Net: SocketNetwork> UnixSocket<Net> {
    pub fn options(&self) -> &SocketOptions {
        match self {
            Self::Unbound { options } | Self::Bridge { options, .. } => options,
        }
    }

    fn options_mut(&mut self) -> &mut SocketOptions {
        match self {
            Self::Unbound { options } | Self::Bridge { options, .. } => options,
        }
    }
}

/// Shared state of a vsock stream socket (`AF_VSOCK`).
#[derive(Clone)]
pub enum VsockSocket<Net: SocketNetwork> {
    Listening {
        listener: Arc<OwnedVsockListener<Net>>,
        local_cid: u32,
        local_port: u32,
        options: SocketOptions,
    },
    Connected {
        stream: Arc<OwnedVsockStream<Net>>,
        local_cid: u32,
        local_port: u32,
        peer_cid: u32,
        peer_port: u32,
        options: SocketOptions,
    },
}

impl<Net: SocketNetwork> VsockSocket<Net> {
    pub fn options(&self) -> &SocketOptions {
        match self {
            Self::Listening { options, .. } | Self::Connected { options, .. } => options,
        }
    }

    fn options_mut(&mut self) -> &mut SocketOptions {
        match self {
            Self::Listening { options, .. } | Self::Connected { options, .. } => options,
        }
    }
}

/// Shared state of a netlink socket (`AF_NETLINK`).
#[derive(Clone, Debug)]
pub struct NetlinkSocket {
    pub protocol: u32,
    pub port_id: u32,
    pub groups: u32,
    pub rx_queue: VecDeque<Bytes>,
    pub options: SocketOptions,
}

/// An ICMP / ICMPv6 echo socket handle retired when its last owner drops.
pub struct OwnedIcmpSocket<Net: SocketNetwork> {
    network: Net,
    socket: u64,
}

impl<Net: SocketNetwork> OwnedIcmpSocket<Net> {
    pub fn new(network: Net, socket: u64) -> Arc<Self> {
        Arc::new(Self { network, socket })
    }

    pub fn id(&self) -> u64 {
        self.socket
    }
}

impl<Net: SocketNetwork> Drop for OwnedIcmpSocket<Net> {
    fn drop(&mut self) {
        self.network.icmp_close(self.socket);
    }
}

/// Shared state of an `IPPROTO_ICMP` / `IPPROTO_ICMPV6` echo socket
/// (`SOCK_DGRAM` unprivileged ping socket or `SOCK_RAW` with `CAP_NET_RAW`).
#[derive(Clone)]
pub struct IcmpSocket<Net: SocketNetwork> {
    pub family: SocketFamily,
    pub is_raw: bool,
    pub protocol: i32,
    pub handle: Arc<OwnedIcmpSocket<Net>>,
    pub local_address: Option<Net::Address>,
    /// Assigned ICMP echo identifier (`SOCK_DGRAM` local port / id).
    pub local_id: u16,
    pub peer: Option<Net::Address>,
    pub recv_ttl: bool,
    pub options: SocketOptions,
}

/// Shared state of a link-layer packet socket (`AF_PACKET`).
#[derive(Clone)]
pub struct PacketSocket<Net: SocketNetwork> {
    pub handle: Arc<OwnedPacketSocket<Net>>,
    /// EtherType filter in host byte order (`0x0003` = `ETH_P_ALL`, `0x0800` = `ETH_P_IP`).
    pub protocol: u16,
    /// Bound interface index (`0` = any, `1` = `lo`, `2` = `eth0`).
    pub ifindex: u32,
    pub options: SocketOptions,
}

#[derive(Clone)]
pub enum TcpSocket<Net: SocketNetwork> {
    Unconnected {
        family: SocketFamily,
        options: SocketOptions,
    },
    Bound {
        family: SocketFamily,
        local_address: Net::Address,
        local_port: u16,
        options: SocketOptions,
    },
    Listening {
        family: SocketFamily,
        listener: Arc<OwnedTcpListener<Net>>,
        local_address: Net::Address,
        local_port: u16,
        options: SocketOptions,
    },
    Connecting {
        family: SocketFamily,
        stream: Arc<OwnedTcpStream<Net>>,
        peer_address: Net::Address,
        peer_port: u16,
        options: SocketOptions,
    },
    Connected {
        family: SocketFamily,
        stream: Arc<OwnedTcpStream<Net>>,
        peer_address: Net::Address,
        peer_port: u16,
        options: SocketOptions,
    },
}

#[derive(Clone)]
pub enum UdpSocket<Net: SocketNetwork> {
    Unbound {
        family: SocketFamily,
        options: SocketOptions,
    },
    Bound {
        family: SocketFamily,
        socket: Arc<OwnedUdpSocket<Net>>,
        local_address: Net::Address,
        local_port: u16,
        peer: Option<(Net::Address, u16)>,
        options: SocketOptions,
    },
}

/// Peer or sender credentials for `AF_UNIX` (`struct ucred`,
/// `include/uapi/linux/socket.h`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnixCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Ancillary data attached to one `AF_UNIX` socket-pair send or receive
/// (`SCM_RIGHTS` and/or `SCM_CREDENTIALS`).
#[derive(Clone)]
pub struct UnixAncillary<
    File: Clone,
    Net: SocketNetwork,
    Data: Clone,
    Watch: InotifyWatcher = NoInotify,
> {
    pub rights: Vec<PassedDescriptor<File, Net, Data, Watch>>,
    pub creds: Option<UnixCredentials>,
}

impl<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher> Default
    for UnixAncillary<File, Net, Data, Watch>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher>
    UnixAncillary<File, Net, Data, Watch>
{
    pub const fn new() -> Self {
        Self {
            rights: Vec::new(),
            creds: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rights.is_empty() && self.creds.is_none()
    }
}

/// Result of [`Socket::recv_pair_with_ancillary`].
pub struct PairRecv<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher = NoInotify>
{
    /// Payload bytes copied into the caller's buffer (truncated to `max_bytes`).
    pub data: Bytes,
    /// Full original message length prior to truncation (for `MSG_TRUNC`).
    pub full_len: usize,
    /// True when a record-oriented message (`Datagram` / `SeqPacket`) was
    /// longer than `max_bytes` (`MSG_TRUNC`).
    pub truncated: bool,
    /// True when the peer closed without delivering a message (distinct from a
    /// zero-length `Datagram` / `SeqPacket` message).
    pub eof: bool,
    /// Ancillary descriptors and/or credentials delivered with this read.
    pub ancillary: UnixAncillary<File, Net, Data, Watch>,
}

impl<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher>
    PairRecv<File, Net, Data, Watch>
{
    fn empty(eof: bool) -> Self {
        Self {
            data: Bytes::new(),
            full_len: 0,
            truncated: false,
            eof,
            ancillary: UnixAncillary::new(),
        }
    }
}

/// Error returned by [`Socket::recv_pair`] and [`Socket::recv_pair_with_ancillary`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairRecvError {
    /// The socket is not a socket pair.
    NotPair,
    /// Non-blocking receive found no buffered bytes and did not block.
    WouldBlock,
}

/// Error returned by [`Socket::send_pair`] and [`Socket::send_pair_with_ancillary`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairSendError {
    /// The socket is not a socket pair.
    NotPair,
    /// Non-blocking send found insufficient buffer space and did not block.
    WouldBlock,
    /// The peer end of the pair was closed.
    Closed,
    /// A single datagram or seqpacket message exceeded the pair's maximum
    /// message capacity.
    MessageTooLarge,
    /// More than [`SCM_MAX_FD`] file descriptors were attached to one message.
    TooManyRights,
}

/// An in-flight `Socket` stored inside an `AF_UNIX` receive queue.
///
/// Tracks `SharedSocket::inflight_count` so unreachable Unix-socket-in-Unix-socket
/// reference cycles are detected and broken deterministically on drop without
/// any global mutable state.
struct InflightSocket<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    inner: Option<Arc<SharedSocket<Net, File, Data, Watch>>>,
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher>
    InflightSocket<Net, File, Data, Watch>
{
    fn new(socket: Socket<Net, File, Data, Watch>) -> Self {
        let inner = Arc::clone(&socket.0);
        inner.inflight_count.fetch_add(1, Ordering::AcqRel);
        drop(socket);
        Self { inner: Some(inner) }
    }

    fn as_arc(&self) -> Option<&Arc<SharedSocket<Net, File, Data, Watch>>> {
        self.inner.as_ref()
    }

    fn clone_as_external(&self) -> Socket<Net, File, Data, Watch> {
        let inner = self
            .inner
            .as_ref()
            .expect("in-flight socket present while queued");
        Socket(Arc::clone(inner))
    }

    fn into_external(mut self) -> Socket<Net, File, Data, Watch> {
        let inner = self
            .inner
            .take()
            .expect("in-flight socket present when received");
        let prev = inner.inflight_count.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "inflight socket count underflow");
        Socket(inner)
    }

    fn disarm_take(&mut self) -> Option<Arc<SharedSocket<Net, File, Data, Watch>>> {
        let inner = self.inner.take()?;
        let prev = inner.inflight_count.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "inflight socket count underflow");
        Some(inner)
    }
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> Drop
    for InflightSocket<Net, File, Data, Watch>
{
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let prev = inner.inflight_count.fetch_sub(1, Ordering::AcqRel);
            debug_assert!(prev > 0, "inflight socket count underflow");
            let remaining_inflight = prev - 1;
            if remaining_inflight > 0
                && Arc::strong_count(&inner).saturating_sub(1) == remaining_inflight
            {
                collect_unreachable_cycles(inner, 0);
            }
        }
    }
}

enum InflightBody<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher> {
    Socket(InflightSocket<Net, File, Data, Watch>),
    Other(FileDescriptor<File, Net, Data, Watch>),
}

struct InflightDescriptor<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher> {
    body: InflightBody<File, Net, Data, Watch>,
    description: OpenDescription,
}

impl<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher>
    InflightDescriptor<File, Net, Data, Watch>
{
    fn from_passed(passed: PassedDescriptor<File, Net, Data, Watch>) -> Self {
        let body = match passed.descriptor {
            FileDescriptor::Socket(sock) => InflightBody::Socket(InflightSocket::new(sock)),
            other => InflightBody::Other(other),
        };
        Self {
            body,
            description: passed.description,
        }
    }

    fn clone_as_passed(&self) -> PassedDescriptor<File, Net, Data, Watch> {
        let descriptor = match &self.body {
            InflightBody::Socket(sock) => FileDescriptor::Socket(sock.clone_as_external()),
            InflightBody::Other(other) => other.clone(),
        };
        PassedDescriptor {
            descriptor,
            description: self.description.clone(),
        }
    }

    fn into_passed(self) -> PassedDescriptor<File, Net, Data, Watch> {
        let descriptor = match self.body {
            InflightBody::Socket(sock) => FileDescriptor::Socket(sock.into_external()),
            InflightBody::Other(other) => other,
        };
        PassedDescriptor {
            descriptor,
            description: self.description,
        }
    }

    fn socket_arc(&self) -> Option<&Arc<SharedSocket<Net, File, Data, Watch>>> {
        match &self.body {
            InflightBody::Socket(sock) => sock.as_arc(),
            InflightBody::Other(_) => None,
        }
    }

    fn disarm_into(
        mut self,
        sockets: &mut Vec<Arc<SharedSocket<Net, File, Data, Watch>>>,
        others: &mut Vec<FileDescriptor<File, Net, Data, Watch>>,
    ) {
        match &mut self.body {
            InflightBody::Socket(sock) => {
                if let Some(arc) = sock.disarm_take() {
                    sockets.push(arc);
                }
            }
            InflightBody::Other(_) => {
                let InflightBody::Other(other) = self.body else {
                    unreachable!();
                };
                others.push(other);
            }
        }
    }
}

struct InflightAncillary<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher> {
    rights: Vec<InflightDescriptor<File, Net, Data, Watch>>,
    creds: Option<UnixCredentials>,
}

impl<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher>
    InflightAncillary<File, Net, Data, Watch>
{
    fn from_passed(ancillary: UnixAncillary<File, Net, Data, Watch>) -> Self {
        Self {
            rights: ancillary
                .rights
                .into_iter()
                .map(InflightDescriptor::from_passed)
                .collect(),
            creds: ancillary.creds,
        }
    }

    fn clone_as_passed(&self) -> UnixAncillary<File, Net, Data, Watch> {
        UnixAncillary {
            rights: self
                .rights
                .iter()
                .map(InflightDescriptor::clone_as_passed)
                .collect(),
            creds: self.creds,
        }
    }

    fn into_passed(self) -> UnixAncillary<File, Net, Data, Watch> {
        UnixAncillary {
            rights: self
                .rights
                .into_iter()
                .map(InflightDescriptor::into_passed)
                .collect(),
            creds: self.creds,
        }
    }

    fn disarm_into(
        self,
        sockets: &mut Vec<Arc<SharedSocket<Net, File, Data, Watch>>>,
        others: &mut Vec<FileDescriptor<File, Net, Data, Watch>>,
    ) {
        for desc in self.rights {
            desc.disarm_into(sockets, others);
        }
    }
}

struct PairRecord<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher> {
    byte_len: usize,
    ancillary: InflightAncillary<File, Net, Data, Watch>,
}

struct StreamAncillaryMark<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher> {
    offset: u64,
    len: usize,
    ancillary: InflightAncillary<File, Net, Data, Watch>,
}

enum PairQueueKind<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher> {
    /// Record-oriented queue for `SocketKind::Datagram` and `SocketKind::SeqPacket`.
    Records(VecDeque<PairRecord<File, Net, Data, Watch>>),
    /// Byte-offset-aligned ancillary marks for `SocketKind::Stream`.
    StreamMarks(VecDeque<StreamAncillaryMark<File, Net, Data, Watch>>),
}

struct PairQueue<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher> {
    kind: PairQueueKind<File, Net, Data, Watch>,
    inflight_fds: usize,
    generation: u64,
}

impl<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher>
    PairQueue<File, Net, Data, Watch>
{
    fn new(kind: SocketKind) -> Self {
        let queue_kind = if kind.is_packet_oriented() {
            PairQueueKind::Records(VecDeque::new())
        } else {
            PairQueueKind::StreamMarks(VecDeque::new())
        };
        Self {
            kind: queue_kind,
            inflight_fds: 0,
            generation: 0,
        }
    }

    fn len(&self) -> usize {
        match &self.kind {
            PairQueueKind::Records(records) => records.len(),
            PairQueueKind::StreamMarks(marks) => marks.len(),
        }
    }

    fn has_room(&self, new_fds: usize) -> bool {
        self.len() < MAX_UNIX_QUEUED_MESSAGES
            && self.inflight_fds.saturating_add(new_fds) <= MAX_UNIX_INFLIGHT_FDS
    }

    fn front_record_probe_len(&self) -> usize {
        match &self.kind {
            PairQueueKind::Records(records) => records.front().map_or(0, |rec| rec.byte_len.max(1)),
            PairQueueKind::StreamMarks(_) => 0,
        }
    }

    fn visit_inflight_sockets(
        &self,
        mut visit: impl FnMut(&Arc<SharedSocket<Net, File, Data, Watch>>),
    ) {
        match &self.kind {
            PairQueueKind::Records(records) => {
                for rec in records {
                    for desc in &rec.ancillary.rights {
                        if let Some(arc) = desc.socket_arc() {
                            visit(arc);
                        }
                    }
                }
            }
            PairQueueKind::StreamMarks(marks) => {
                for mark in marks {
                    for desc in &mark.ancillary.rights {
                        if let Some(arc) = desc.socket_arc() {
                            visit(arc);
                        }
                    }
                }
            }
        }
    }

    fn drain_for_gc(
        &mut self,
        sockets: &mut Vec<Arc<SharedSocket<Net, File, Data, Watch>>>,
        others: &mut Vec<FileDescriptor<File, Net, Data, Watch>>,
    ) {
        self.inflight_fds = 0;
        self.generation = self.generation.wrapping_add(1);
        match &mut self.kind {
            PairQueueKind::Records(records) => {
                for rec in records.drain(..) {
                    rec.ancillary.disarm_into(sockets, others);
                }
            }
            PairQueueKind::StreamMarks(marks) => {
                for mark in marks.drain(..) {
                    mark.ancillary.disarm_into(sockets, others);
                }
            }
        }
    }
}

struct StreamCarry {
    bytes: Bytes,
    offset: u64,
}

impl StreamCarry {
    const fn new() -> Self {
        Self {
            bytes: Bytes::new(),
            offset: 0,
        }
    }
}

/// Deterministic, zero-global-state, SMP-safe cycle collector for closed
/// `AF_UNIX` socket-in-socket reference cycles.
///
/// Only invoked when a dropping socket reference leaves `inflight_count > 0`
/// and zero external references on the root (`Arc::strong_count` equals
/// `inflight_count`). Performs local trial-deletion over the forward-reachable
/// receive-queue graph without ever holding two queue locks simultaneously,
/// re-verifies queue generations and strong counts against concurrent SMP
/// activity, and drains provably unreachable queues iteratively.
type SharedSocketArc<Net, File, Data, Watch> = Arc<SharedSocket<Net, File, Data, Watch>>;

fn collect_unreachable_cycles<
    Net: SocketNetwork,
    File: Clone,
    Data: Clone,
    Watch: InotifyWatcher,
>(
    initial_root: SharedSocketArc<Net, File, Data, Watch>,
    initial_dying_refs: usize,
) {
    let mut worklist: VecDeque<(SharedSocketArc<Net, File, Data, Watch>, usize)> = VecDeque::new();
    worklist.push_back((initial_root, initial_dying_refs));

    while let Some((root, dying_root_refs)) = worklist.pop_front() {
        let mut nodes: Vec<SharedSocketArc<Net, File, Data, Watch>> = Vec::new();
        let mut edges: Vec<Vec<usize>> = Vec::new();
        let mut gens: Vec<u64> = Vec::new();
        let mut in_r: Vec<usize> = Vec::new();

        nodes.push(root);
        edges.push(Vec::new());
        gens.push(0);
        in_r.push(0);

        let mut scan = 0usize;
        while scan < nodes.len() {
            let mut targets: Vec<Arc<SharedSocket<Net, File, Data, Watch>>> = Vec::new();
            let gen_val = match &nodes[scan].body {
                SocketBody::Pair { read_queue, .. } => {
                    let guard = read_queue.lock();
                    guard.visit_inflight_sockets(|target| {
                        targets.push(Arc::clone(target));
                    });
                    guard.generation
                }
                _ => 0,
            };
            gens[scan] = gen_val;
            for target in targets {
                let target_ptr = Arc::as_ptr(&target);
                let idx = if let Some(pos) = nodes.iter().position(|n| Arc::as_ptr(n) == target_ptr)
                {
                    pos
                } else {
                    let pos = nodes.len();
                    nodes.push(target);
                    edges.push(Vec::new());
                    gens.push(0);
                    in_r.push(0);
                    pos
                };
                edges[scan].push(idx);
                in_r[idx] += 1;
            }
            scan += 1;
        }

        let n = nodes.len();
        let mut live = alloc::vec![false; n];
        let mut live_queue: VecDeque<usize> = VecDeque::new();
        let mut mutated_concurrently = false;

        for i in 0..n {
            let local_refs = 1 + if i == 0 { dying_root_refs } else { 0 };
            let strong = Arc::strong_count(&nodes[i]);
            let Some(outside) = strong.checked_sub(local_refs + in_r[i]) else {
                mutated_concurrently = true;
                break;
            };
            if outside > 0 {
                live[i] = true;
                live_queue.push_back(i);
            }
        }
        if mutated_concurrently {
            continue;
        }

        while let Some(u) = live_queue.pop_front() {
            for &v in &edges[u] {
                if !live[v] {
                    live[v] = true;
                    live_queue.push_back(v);
                }
            }
        }

        let dead_indices: Vec<usize> = (0..n).filter(|&i| !live[i]).collect();
        if dead_indices.is_empty() {
            continue;
        }

        // Re-verify generations and strong counts on dead nodes so a concurrent
        // SMP mutation between scanning and draining aborts safely.
        let mut verified = true;
        for &i in &dead_indices {
            let local_refs = 1 + if i == 0 { dying_root_refs } else { 0 };
            let gen_ok = match &nodes[i].body {
                SocketBody::Pair { read_queue, .. } => read_queue.lock().generation == gens[i],
                _ => true,
            };
            if !gen_ok || Arc::strong_count(&nodes[i]) != local_refs + in_r[i] {
                verified = false;
                break;
            }
        }
        if !verified {
            continue;
        }

        let mut drained_sockets: Vec<Arc<SharedSocket<Net, File, Data, Watch>>> = Vec::new();
        let mut drained_others: Vec<FileDescriptor<File, Net, Data, Watch>> = Vec::new();
        for &i in &dead_indices {
            if let SocketBody::Pair { read_queue, .. } = &nodes[i].body {
                read_queue
                    .lock()
                    .drain_for_gc(&mut drained_sockets, &mut drained_others);
            }
        }
        drop(drained_others);
        drop(nodes);

        // If any live downstream socket lost its last external ref concurrently
        // while we drained dead queues, sweep it iteratively without recursion.
        for sock in drained_sockets {
            let inflight = sock.inflight_count.load(Ordering::Acquire);
            if inflight > 0 && Arc::strong_count(&sock).saturating_sub(1) == inflight {
                worklist.push_back((sock, 0));
            }
        }
    }
}

enum SocketBody<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    Tcp(Mutex<TcpSocket<Net>>),
    Udp(Mutex<UdpSocket<Net>>),
    Pair {
        reader: ByteReader,
        writer: ByteWriter,
        carry: Mutex<StreamCarry>,
        recv_lock: RawMutex,
        /// Per-direction receive queue strongly owned only by this end so
        /// sending one end over itself does not create a peer-queue cycle.
        read_queue: Arc<Mutex<PairQueue<File, Net, Data, Watch>>>,
        /// Weak handle to the peer end's `read_queue`; upgrades fail with
        /// `PairSendError::Closed` once the peer end drops.
        write_queue: Weak<Mutex<PairQueue<File, Net, Data, Watch>>>,
        local_passcred: Arc<AtomicBool>,
        peer_passcred: Arc<AtomicBool>,
        peer_credentials: UnixCredentials,
        options: Mutex<SocketOptions>,
    },
    Netlink(Mutex<NetlinkSocket>),
    Packet(Mutex<PacketSocket<Net>>),
    Icmp(Mutex<IcmpSocket<Net>>),
    Vsock(Mutex<VsockSocket<Net>>),
    Unix(Mutex<UnixSocket<Net>>),
    RawIp {
        family: SocketFamily,
        protocol: i32,
        options: Mutex<SocketOptions>,
    },
}

struct SharedSocket<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    kind: SocketKind,
    protocol: Option<TransportProtocol>,
    nonblocking: AtomicBool,
    pending_error: AtomicI32,
    shutdown_read: AtomicBool,
    shutdown_write: AtomicBool,
    read_edge_epoch: AtomicU64,
    write_edge_epoch: AtomicU64,
    /// Number of `InflightSocket` references currently holding this socket
    /// inside `AF_UNIX` receive queues.
    inflight_count: AtomicUsize,
    body: SocketBody<Net, File, Data, Watch>,
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher>
    SharedSocket<Net, File, Data, Watch>
{
    fn new(
        kind: SocketKind,
        protocol: Option<TransportProtocol>,
        body: SocketBody<Net, File, Data, Watch>,
    ) -> Arc<Self> {
        Arc::new(Self {
            kind,
            protocol,
            nonblocking: AtomicBool::new(false),
            pending_error: AtomicI32::new(0),
            shutdown_read: AtomicBool::new(false),
            shutdown_write: AtomicBool::new(false),
            read_edge_epoch: AtomicU64::new(0),
            write_edge_epoch: AtomicU64::new(0),
            inflight_count: AtomicUsize::new(0),
            body,
        })
    }
}

/// Shared open socket description held in a descriptor entry.
///
/// # Concurrency contract
///
/// Clones share one [`SharedSocket`] via `Arc`. No operation fans out to other
/// processors, and no interrupt handler touches a `Socket` lock.
///
/// - **Lock-free**: immutable metadata, channel-end clones, and atomic status
///   words (`same_description`, `kind`, `protocol`, `is_tcp`, `is_udp`,
///   `is_pair`, `pair_ends`, `pair_writer`, `pair_peer_credentials`,
///   `pair_should_attach_creds`, `is_nonblocking`, `set_nonblocking`,
///   `take_pending_error`, `set_pending_error`, `is_shutdown_read`,
///   `mark_shutdown_read`, `is_shutdown_write`, `mark_shutdown_write`).
/// - **Synchronous `spin::Mutex`** (short critical section, never held across
///   `.await`, never nesting two queue locks): state and option reads/transitions
///   (`tcp_state`, `udp_state`, `with_tcp_mut`, `with_udp_mut`, `options`,
///   `set_flag`, `set_size`, `set_time`, `handle`, `family`, `pair_read_probe`,
///   `pair_queue`, and `carry` updates).
/// - **Async [`helios_sync::RawMutex`]**: `recv_pair` / `recv_pair_with_ancillary`
///   serialize concurrent socket-pair readers across duplicates (`try_lock` when
///   non-blocking, `lock().await` when blocking) and acquire spin locks only
///   synchronously before and after `.await`.
pub struct Socket<
    Net: SocketNetwork,
    File: Clone = Infallible,
    Data: Clone = u64,
    Watch: InotifyWatcher = NoInotify,
>(Arc<SharedSocket<Net, File, Data, Watch>>);

// SAFETY: `Socket` owns an `Arc<SharedSocket<Net, File, Data, Watch>>`. Every
// field of `SharedSocket` is `Send + Sync` when `Net: SocketNetwork`,
// `File: Clone + Send + Sync`, `Data: Clone + Send + Sync`, and
// `Watch: InotifyWatcher`: all mutable state is synchronized behind
// `spin::Mutex`, `helios_sync::RawMutex`, or atomics, and every handle type on
// `SocketNetwork` and `InotifyWatcher` is `Send + Sync + 'static`. Providing
// explicit `Send`/`Sync` impls breaks the coinductive auto-trait cycle between
// `Socket` and `FileDescriptor::Socket` in `SCM_RIGHTS` queues.
unsafe impl<
    Net: SocketNetwork,
    File: Clone + Send + Sync,
    Data: Clone + Send + Sync,
    Watch: InotifyWatcher,
> Send for Socket<Net, File, Data, Watch>
{
}

// SAFETY: See the `Send` impl above; shared references to `Socket` only access
// immutable metadata, atomics, or synchronized interior state.
unsafe impl<
    Net: SocketNetwork,
    File: Clone + Send + Sync,
    Data: Clone + Send + Sync,
    Watch: InotifyWatcher,
> Sync for Socket<Net, File, Data, Watch>
{
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> Clone
    for Socket<Net, File, Data, Watch>
{
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> Drop
    for Socket<Net, File, Data, Watch>
{
    fn drop(&mut self) {
        let inflight = self.0.inflight_count.load(Ordering::Acquire);
        if inflight > 0 && Arc::strong_count(&self.0).saturating_sub(1) == inflight {
            collect_unreachable_cycles(Arc::clone(&self.0), 1);
        }
    }
}

/// The network endpoint a socket currently owns.
///
/// Its traits are written out because a derive would bound them on the
/// network itself rather than on its handle types.
pub enum SocketHandle<Net: SocketNetwork> {
    TcpStream(Net::TcpStream),
    TcpListener(Net::TcpListener),
    UdpSocket(Net::UdpSocket),
    PacketSocket(Net::PacketSocket),
    IcmpSocket(u64),
    VsockListener(u64),
    VsockStream(u64),
}

impl<Net: SocketNetwork> Clone for SocketHandle<Net> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Net: SocketNetwork> Copy for SocketHandle<Net> {}

impl<Net: SocketNetwork> PartialEq for SocketHandle<Net>
where
    Net::TcpStream: PartialEq,
    Net::TcpListener: PartialEq,
    Net::UdpSocket: PartialEq,
    Net::PacketSocket: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::TcpStream(a), Self::TcpStream(b)) => a == b,
            (Self::TcpListener(a), Self::TcpListener(b)) => a == b,
            (Self::UdpSocket(a), Self::UdpSocket(b)) => a == b,
            (Self::PacketSocket(a), Self::PacketSocket(b)) => a == b,
            (Self::IcmpSocket(a), Self::IcmpSocket(b)) => a == b,
            (Self::VsockListener(a), Self::VsockListener(b)) => a == b,
            (Self::VsockStream(a), Self::VsockStream(b)) => a == b,
            _ => false,
        }
    }
}

impl<Net: SocketNetwork> Eq for SocketHandle<Net>
where
    Net::TcpStream: Eq,
    Net::TcpListener: Eq,
    Net::UdpSocket: Eq,
    Net::PacketSocket: Eq,
{
}

impl<Net: SocketNetwork> core::fmt::Debug for SocketHandle<Net>
where
    Net::TcpStream: core::fmt::Debug,
    Net::TcpListener: core::fmt::Debug,
    Net::UdpSocket: core::fmt::Debug,
    Net::PacketSocket: core::fmt::Debug,
{
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TcpStream(stream) => formatter.debug_tuple("TcpStream").field(stream).finish(),
            Self::TcpListener(listener) => formatter
                .debug_tuple("TcpListener")
                .field(listener)
                .finish(),
            Self::UdpSocket(socket) => formatter.debug_tuple("UdpSocket").field(socket).finish(),
            Self::PacketSocket(socket) => {
                formatter.debug_tuple("PacketSocket").field(socket).finish()
            }
            Self::IcmpSocket(socket) => formatter.debug_tuple("IcmpSocket").field(socket).finish(),
            Self::VsockListener(listener) => formatter
                .debug_tuple("VsockListener")
                .field(listener)
                .finish(),
            Self::VsockStream(stream) => {
                formatter.debug_tuple("VsockStream").field(stream).finish()
            }
        }
    }
}

fn take_or_peek_carry(carry: &mut StreamCarry, max_bytes: usize, peek: bool) -> Bytes {
    if peek {
        carry.bytes.slice(..carry.bytes.len().min(max_bytes))
    } else if carry.bytes.len() <= max_bytes {
        let len = carry.bytes.len();
        carry.offset = carry.offset.wrapping_add(len as u64);
        core::mem::take(&mut carry.bytes)
    } else {
        carry.offset = carry.offset.wrapping_add(max_bytes as u64);
        carry.bytes.split_to(max_bytes)
    }
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher>
    Socket<Net, File, Data, Watch>
{
    /// A TCP socket with no endpoint yet.
    pub fn tcp(family: SocketFamily) -> Self {
        Self::from_tcp(TcpSocket::Unconnected {
            family,
            options: SocketOptions::for_network::<Net>(),
        })
    }

    /// A UDP socket with no endpoint yet.
    pub fn udp(family: SocketFamily) -> Self {
        Self::from_udp(UdpSocket::Unbound {
            family,
            options: SocketOptions::for_network::<Net>(),
        })
    }

    /// Wraps an existing TCP socket state in a shared open description.
    pub fn from_tcp(tcp: TcpSocket<Net>) -> Self {
        Self(SharedSocket::new(
            SocketKind::Stream,
            Some(TransportProtocol::Tcp),
            SocketBody::Tcp(Mutex::new(tcp)),
        ))
    }

    /// Wraps an existing UDP socket state in a shared open description.
    pub fn from_udp(udp: UdpSocket<Net>) -> Self {
        Self(SharedSocket::new(
            SocketKind::Datagram,
            Some(TransportProtocol::Udp),
            SocketBody::Udp(Mutex::new(udp)),
        ))
    }

    /// An unbound Unix-domain socket (e.g. `socket(AF_UNIX, SOCK_STREAM, 0)`
    /// before `connect`, or `SOCK_DGRAM` for `if_nametoindex` / `SIOCGIF*`).
    pub fn unix_unbound(kind: SocketKind) -> Self {
        Self(SharedSocket::new(
            kind,
            None,
            SocketBody::Unix(Mutex::new(UnixSocket::Unbound {
                options: SocketOptions::for_network::<Net>(),
            })),
        ))
    }

    /// Whether this socket is an unbound `AF_UNIX` socket.
    pub fn is_unix_unbound(&self) -> bool {
        match &self.0.body {
            SocketBody::Unix(unix) => matches!(&*unix.lock(), UnixSocket::Unbound { .. }),
            _ => false,
        }
    }

    /// Whether this socket is connected to a cross-ABI `AF_UNIX` bridge.
    pub fn is_unix_bridge(&self) -> bool {
        match &self.0.body {
            SocketBody::Unix(unix) => matches!(&*unix.lock(), UnixSocket::Bridge { .. }),
            _ => false,
        }
    }

    /// Snapshot of the `AF_UNIX` socket state, or `None` if this is not a
    /// `SocketBody::Unix` socket.
    pub fn unix_state(&self) -> Option<UnixSocket<Net>> {
        match &self.0.body {
            SocketBody::Unix(unix) => Some(unix.lock().clone()),
            _ => None,
        }
    }

    /// Runs `f` synchronously against the `AF_UNIX` socket state under the
    /// short socket lock. Never `.await` inside `f`.
    pub fn with_unix_mut<R>(&self, f: impl FnOnce(&mut UnixSocket<Net>) -> R) -> Option<R> {
        match &self.0.body {
            SocketBody::Unix(unix) => Some(f(&mut unix.lock())),
            _ => None,
        }
    }

    /// Returns the connected cross-ABI bridge handle if this socket is in
    /// [`UnixSocket::Bridge`].
    pub fn unix_bridge_stream(&self) -> Option<Arc<OwnedUnixBridge<Net>>> {
        match &self.0.body {
            SocketBody::Unix(unix) => match &*unix.lock() {
                UnixSocket::Bridge { stream, .. } => Some(Arc::clone(stream)),
                UnixSocket::Unbound { .. } => None,
            },
            _ => None,
        }
    }

    /// Peer credentials for `SO_PEERCRED` on either an `AF_UNIX` pair or a
    /// connected cross-ABI `AF_UNIX` bridge socket.
    pub fn unix_peer_credentials(&self) -> Option<UnixCredentials> {
        match &self.0.body {
            SocketBody::Pair {
                peer_credentials, ..
            } => Some(*peer_credentials),
            SocketBody::Unix(unix) => match &*unix.lock() {
                UnixSocket::Bridge {
                    peer_credentials, ..
                } => Some(*peer_credentials),
                UnixSocket::Unbound { .. } => None,
            },
            _ => None,
        }
    }

    /// A raw IP control socket (`socket(AF_INET|AF_INET6, SOCK_RAW, proto)`),
    /// used by `udhcpc` and similar tools for `SIOCGIF*` interface queries.
    pub fn raw_ip(family: SocketFamily, protocol: i32) -> Self {
        Self(SharedSocket::new(
            SocketKind::Raw,
            None,
            SocketBody::RawIp {
                family,
                protocol,
                options: Mutex::new(SocketOptions::for_network::<Net>()),
            },
        ))
    }

    /// Raw IP protocol number if this is a `RawIp` socket.
    pub fn raw_ip_protocol(&self) -> Option<i32> {
        match self.0.body {
            SocketBody::RawIp { protocol, .. } => Some(protocol),
            _ => None,
        }
    }

    /// Two connected ends of a socket pair with default zero credentials.
    pub fn pair(kind: SocketKind) -> (Self, Self) {
        Self::pair_with_credentials(kind, UnixCredentials::default())
    }

    /// Two connected ends of an `AF_UNIX` socket pair, recording the creator's
    /// credentials for `SO_PEERCRED` (`net/unix/af_unix.c:unix_socketpair`).
    pub fn pair_with_credentials(kind: SocketKind, creds: UnixCredentials) -> (Self, Self) {
        let (left_writer, right_reader) = byte_channel();
        let (right_writer, left_reader) = byte_channel();
        let left_read_queue = Arc::new(Mutex::new(PairQueue::new(kind)));
        let right_read_queue = Arc::new(Mutex::new(PairQueue::new(kind)));
        let left_passcred = Arc::new(AtomicBool::new(false));
        let right_passcred = Arc::new(AtomicBool::new(false));
        let end = |reader,
                   writer,
                   read_queue: Arc<Mutex<PairQueue<File, Net, Data, Watch>>>,
                   write_queue: Weak<Mutex<PairQueue<File, Net, Data, Watch>>>,
                   local_passcred: Arc<AtomicBool>,
                   peer_passcred: Arc<AtomicBool>| {
            Self(SharedSocket::new(
                kind,
                None,
                SocketBody::Pair {
                    reader,
                    writer,
                    carry: Mutex::new(StreamCarry::new()),
                    recv_lock: RawMutex::new(),
                    read_queue,
                    write_queue,
                    local_passcred,
                    peer_passcred,
                    peer_credentials: creds,
                    options: Mutex::new(SocketOptions::for_network::<Net>()),
                },
            ))
        };
        let left_write_queue = Arc::downgrade(&right_read_queue);
        let right_write_queue = Arc::downgrade(&left_read_queue);
        (
            end(
                left_reader,
                left_writer,
                left_read_queue,
                left_write_queue,
                Arc::clone(&left_passcred),
                Arc::clone(&right_passcred),
            ),
            end(
                right_reader,
                right_writer,
                right_read_queue,
                right_write_queue,
                right_passcred,
                left_passcred,
            ),
        )
    }

    /// A netlink socket (`AF_NETLINK`) speaking `protocol` (e.g. `NETLINK_ROUTE`).
    pub fn netlink(kind: SocketKind, protocol: u32) -> Self {
        Self(SharedSocket::new(
            kind,
            None,
            SocketBody::Netlink(Mutex::new(NetlinkSocket {
                protocol,
                port_id: 0,
                groups: 0,
                rx_queue: VecDeque::new(),
                options: SocketOptions::for_network::<Net>(),
            })),
        ))
    }

    /// A link-layer packet socket (`AF_PACKET`) backed by a host tap handle.
    pub fn packet(kind: SocketKind, handle: Arc<OwnedPacketSocket<Net>>, protocol: u16) -> Self {
        Self(SharedSocket::new(
            kind,
            None,
            SocketBody::Packet(Mutex::new(PacketSocket {
                handle,
                protocol,
                ifindex: 0,
                options: SocketOptions::for_network::<Net>(),
            })),
        ))
    }

    /// An ICMP / ICMPv6 echo socket (`SOCK_DGRAM` ping socket or `SOCK_RAW`).
    pub fn icmp(
        family: SocketFamily,
        is_raw: bool,
        protocol: i32,
        handle: Arc<OwnedIcmpSocket<Net>>,
        local_id: u16,
    ) -> Self {
        Self(SharedSocket::new(
            if is_raw {
                SocketKind::Raw
            } else {
                SocketKind::Datagram
            },
            None,
            SocketBody::Icmp(Mutex::new(IcmpSocket {
                family,
                is_raw,
                protocol,
                handle,
                local_address: None,
                local_id,
                peer: None,
                recv_ttl: false,
                options: SocketOptions::for_network::<Net>(),
            })),
        ))
    }

    /// Whether this socket is an ICMP / ICMPv6 echo socket.
    pub fn is_icmp(&self) -> bool {
        matches!(self.0.body, SocketBody::Icmp(_))
    }

    /// Snapshot of the ICMP socket state, or `None` if not an ICMP socket.
    pub fn icmp_state(&self) -> Option<IcmpSocket<Net>> {
        match &self.0.body {
            SocketBody::Icmp(icmp) => Some(icmp.lock().clone()),
            _ => None,
        }
    }

    /// Runs `f` synchronously against the ICMP socket state under the short lock.
    pub fn with_icmp_mut<R>(&self, f: impl FnOnce(&mut IcmpSocket<Net>) -> R) -> Option<R> {
        match &self.0.body {
            SocketBody::Icmp(icmp) => Some(f(&mut icmp.lock())),
            _ => None,
        }
    }

    /// Wraps an existing vsock socket state in a shared open description.
    pub fn from_vsock(vsock: VsockSocket<Net>) -> Self {
        Self(SharedSocket::new(
            SocketKind::Stream,
            None,
            SocketBody::Vsock(Mutex::new(vsock)),
        ))
    }

    /// Whether this socket is a vsock stream socket (`AF_VSOCK`).
    pub fn is_vsock(&self) -> bool {
        matches!(self.0.body, SocketBody::Vsock(_))
    }

    /// Snapshot of the vsock socket state, or `None` if not a vsock socket.
    pub fn vsock_state(&self) -> Option<VsockSocket<Net>> {
        match &self.0.body {
            SocketBody::Vsock(vsock) => Some(vsock.lock().clone()),
            _ => None,
        }
    }

    /// Runs `f` synchronously against the vsock socket state under the short
    /// socket lock. Never `.await` inside `f`.
    pub fn with_vsock_mut<R>(&self, f: impl FnOnce(&mut VsockSocket<Net>) -> R) -> Option<R> {
        match &self.0.body {
            SocketBody::Vsock(vsock) => Some(f(&mut vsock.lock())),
            _ => None,
        }
    }

    /// Whether this socket is a netlink socket.
    pub fn is_netlink(&self) -> bool {
        matches!(self.0.body, SocketBody::Netlink(_))
    }

    /// Whether this socket is a link-layer packet socket.
    pub fn is_packet(&self) -> bool {
        matches!(self.0.body, SocketBody::Packet(_))
    }

    /// Snapshot of the netlink socket state, or `None` if not netlink.
    pub fn netlink_state(&self) -> Option<NetlinkSocket> {
        match &self.0.body {
            SocketBody::Netlink(nl) => Some(nl.lock().clone()),
            _ => None,
        }
    }

    /// Runs `f` with mutable access to the netlink socket state.
    pub fn with_netlink_mut<R>(&self, f: impl FnOnce(&mut NetlinkSocket) -> R) -> Option<R> {
        match &self.0.body {
            SocketBody::Netlink(nl) => Some(f(&mut nl.lock())),
            _ => None,
        }
    }

    /// Snapshot of the packet socket state, or `None` if not a packet socket.
    pub fn packet_state(&self) -> Option<PacketSocket<Net>> {
        match &self.0.body {
            SocketBody::Packet(pkt) => Some(pkt.lock().clone()),
            _ => None,
        }
    }

    /// Runs `f` with mutable access to the packet socket state.
    pub fn with_packet_mut<R>(&self, f: impl FnOnce(&mut PacketSocket<Net>) -> R) -> Option<R> {
        match &self.0.body {
            SocketBody::Packet(pkt) => Some(f(&mut pkt.lock())),
            _ => None,
        }
    }

    /// Whether `O_NONBLOCK` / `SOCK_NONBLOCK` is set on this open description.
    pub fn is_nonblocking(&self) -> bool {
        self.0.nonblocking.load(Ordering::Acquire)
    }

    /// Sets or clears `O_NONBLOCK` on this open description.
    pub fn set_nonblocking(&self, nonblocking: bool) {
        self.0.nonblocking.store(nonblocking, Ordering::Release);
    }

    /// Reads the latched asynchronous socket error (`SO_ERROR`) without clearing it.
    pub fn pending_error(&self) -> i32 {
        self.0.pending_error.load(Ordering::Acquire)
    }

    /// Reads and clears the latched asynchronous socket error (`SO_ERROR`).
    pub fn take_pending_error(&self) -> i32 {
        self.0.pending_error.swap(0, Ordering::AcqRel)
    }

    /// Latches an asynchronous socket error (`SO_ERROR`) for a later read.
    pub fn set_pending_error(&self, errno: i32) {
        self.0.pending_error.store(errno, Ordering::Release);
        self.0.read_edge_epoch.fetch_add(1, Ordering::Release);
        self.0.write_edge_epoch.fetch_add(1, Ordering::Release);
    }

    /// Whether the receive half has been shut down locally (`SHUT_RD`).
    pub fn is_shutdown_read(&self) -> bool {
        self.0.shutdown_read.load(Ordering::Acquire)
    }

    /// Marks the receive half as locally shut down (`SHUT_RD`).
    pub fn mark_shutdown_read(&self) {
        self.0.shutdown_read.store(true, Ordering::Release);
        self.0.read_edge_epoch.fetch_add(1, Ordering::Release);
    }

    /// Whether the send half has been shut down locally (`SHUT_WR`).
    pub fn is_shutdown_write(&self) -> bool {
        self.0.shutdown_write.load(Ordering::Acquire)
    }

    /// Marks the send half as locally shut down (`SHUT_WR`).
    pub fn mark_shutdown_write(&self) {
        self.0.shutdown_write.store(true, Ordering::Release);
        self.0.write_edge_epoch.fetch_add(1, Ordering::Release);
    }

    /// Records that a non-blocking receive drained the socket to `EAGAIN`,
    /// ensuring edge-triggered watchers observe subsequent arrivals even if
    /// new data lands before the next `epoll_wait`.
    pub fn note_read_drained(&self) {
        self.0.read_edge_epoch.fetch_add(1, Ordering::Release);
    }

    /// Records that a non-blocking send hit `EAGAIN`, ensuring edge-triggered
    /// watchers observe subsequent writability even if buffer space frees
    /// before the next `epoll_wait`.
    pub fn note_write_blocked(&self) {
        self.0.write_edge_epoch.fetch_add(1, Ordering::Release);
    }

    /// Monotonic per-direction readiness counters for edge-triggered epoll.
    pub fn readiness_epoch(&self) -> ReadinessEpoch {
        let extra_read = self.0.read_edge_epoch.load(Ordering::Acquire);
        let extra_write = self.0.write_edge_epoch.load(Ordering::Acquire);
        match &self.0.body {
            SocketBody::Pair { reader, writer, .. } => ReadinessEpoch {
                read: reader.read_generation().wrapping_add(extra_read),
                write: writer.write_generation().wrapping_add(extra_write),
            },
            SocketBody::Unix(unix) => match &*unix.lock() {
                UnixSocket::Bridge { stream, .. } => ReadinessEpoch {
                    read: stream.read_notify().generation().wrapping_add(extra_read),
                    write: stream.write_notify().generation().wrapping_add(extra_write),
                },
                UnixSocket::Unbound { .. } => ReadinessEpoch {
                    read: extra_read,
                    write: extra_write,
                },
            },
            _ => ReadinessEpoch {
                read: extra_read,
                write: extra_write,
            },
        }
    }

    /// The IP address family of this socket, or `None` for non-IP sockets.
    pub fn family(&self) -> Option<SocketFamily> {
        match &self.0.body {
            SocketBody::Tcp(tcp) => Some(tcp.lock().family()),
            SocketBody::Udp(udp) => Some(udp.lock().family()),
            SocketBody::Icmp(icmp) => Some(icmp.lock().family),
            SocketBody::RawIp { family, .. } => Some(*family),
            SocketBody::Pair { .. }
            | SocketBody::Netlink(_)
            | SocketBody::Packet(_)
            | SocketBody::Vsock(_)
            | SocketBody::Unix(_) => None,
        }
    }

    /// Whether `self` and `other` refer to the same open socket description.
    pub fn same_description(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Whether this socket is a TCP socket.
    pub fn is_tcp(&self) -> bool {
        matches!(self.0.body, SocketBody::Tcp(_))
    }

    /// Whether this socket is a UDP socket.
    pub fn is_udp(&self) -> bool {
        matches!(self.0.body, SocketBody::Udp(_))
    }

    /// Whether this socket is a socket pair.
    pub fn is_pair(&self) -> bool {
        matches!(self.0.body, SocketBody::Pair { .. })
    }

    /// Snapshot of the TCP socket state, or `None` if this is not a TCP socket.
    pub fn tcp_state(&self) -> Option<TcpSocket<Net>> {
        match &self.0.body {
            SocketBody::Tcp(tcp) => Some(tcp.lock().clone()),
            _ => None,
        }
    }

    /// Snapshot of the UDP socket state, or `None` if this is not a UDP socket.
    pub fn udp_state(&self) -> Option<UdpSocket<Net>> {
        match &self.0.body {
            SocketBody::Udp(udp) => Some(udp.lock().clone()),
            _ => None,
        }
    }

    /// Runs `f` synchronously against the TCP socket state under the short
    /// socket lock. Never `.await` inside `f`.
    pub fn with_tcp_mut<R>(&self, f: impl FnOnce(&mut TcpSocket<Net>) -> R) -> Option<R> {
        match &self.0.body {
            SocketBody::Tcp(tcp) => Some(f(&mut tcp.lock())),
            _ => None,
        }
    }

    /// Runs `f` synchronously against the UDP socket state under the short
    /// socket lock. Never `.await` inside `f`.
    pub fn with_udp_mut<R>(&self, f: impl FnOnce(&mut UdpSocket<Net>) -> R) -> Option<R> {
        match &self.0.body {
            SocketBody::Udp(udp) => Some(f(&mut udp.lock())),
            _ => None,
        }
    }

    /// The pair's channel ends, or `None` if this is not a socket pair.
    pub fn pair_ends(&self) -> Option<(ByteReader, ByteWriter)> {
        match &self.0.body {
            SocketBody::Pair { reader, writer, .. } => Some((reader.clone(), writer.clone())),
            _ => None,
        }
    }

    /// The pair's writer end, or `None` if this is not a socket pair.
    pub fn pair_writer(&self) -> Option<ByteWriter> {
        match &self.0.body {
            SocketBody::Pair { writer, .. } => Some(writer.clone()),
            _ => None,
        }
    }

    /// Synchronous probe of a socket pair's reader and currently buffered
    /// `carry` byte count (or queued packet indicator for `Datagram` /
    /// `SeqPacket` pairs, including zero-length messages).
    pub fn pair_read_probe(&self) -> Option<(ByteReader, usize)> {
        match &self.0.body {
            SocketBody::Pair {
                reader,
                carry,
                read_queue,
                ..
            } => {
                let buffered = if self.0.kind.is_packet_oriented() {
                    read_queue.lock().front_record_probe_len()
                } else {
                    carry.lock().bytes.len()
                };
                Some((reader.clone(), buffered))
            }
            _ => None,
        }
    }

    /// Peer credentials recorded when this `AF_UNIX` pair was created
    /// (`SO_PEERCRED`), or `None` if this is not a connected `AF_UNIX` pair.
    pub fn pair_peer_credentials(&self) -> Option<UnixCredentials> {
        match &self.0.body {
            SocketBody::Pair {
                peer_credentials, ..
            } => Some(*peer_credentials),
            _ => None,
        }
    }

    /// Whether sending on this `AF_UNIX` pair should implicitly attach the
    /// sender's credentials (because either end has `SO_PASSCRED` enabled,
    /// matching Linux `net/unix/af_unix.c:maybe_add_creds`).
    pub fn pair_should_attach_creds(&self) -> bool {
        match &self.0.body {
            SocketBody::Pair {
                local_passcred,
                peer_passcred,
                ..
            } => local_passcred.load(Ordering::Acquire) || peer_passcred.load(Ordering::Acquire),
            _ => false,
        }
    }

    /// True if the next unread byte of a `SocketKind::Stream` pair begins an
    /// ancillary-data mark (used by `MSG_WAITALL` to stop before merging across
    /// an ancillary boundary).
    pub fn pair_next_has_ancillary(&self) -> bool {
        let SocketBody::Pair {
            carry, read_queue, ..
        } = &self.0.body
        else {
            return false;
        };
        if self.0.kind.is_packet_oriented() {
            return true;
        }
        let carry_guard = carry.lock();
        let queue_guard = read_queue.lock();
        let PairQueueKind::StreamMarks(marks) = &queue_guard.kind else {
            return false;
        };
        let Some(front) = marks.front() else {
            return false;
        };
        if carry_guard.bytes.is_empty() {
            true
        } else {
            front.offset == carry_guard.offset
        }
    }

    /// True when the write direction of a socket pair can accept at least one
    /// message (both byte channel and bounded ancillary queue have room), or
    /// when the peer has closed.
    pub fn pair_is_writable(&self) -> bool {
        let SocketBody::Pair {
            writer,
            write_queue,
            ..
        } = &self.0.body
        else {
            return false;
        };
        if writer.is_reader_closed() {
            return true;
        }
        let Some(queue) = write_queue.upgrade() else {
            return true;
        };
        writer.is_writable() && queue.lock().has_room(0)
    }

    /// Sends bytes to the peer end of a socket pair without ancillary data,
    /// preserving per-send message boundaries on `Datagram` and `SeqPacket`.
    pub async fn send_pair(
        &self,
        data: Vec<u8>,
        nonblocking: bool,
    ) -> Result<usize, PairSendError> {
        self.send_pair_with_ancillary(data, UnixAncillary::new(), nonblocking)
            .await
    }

    /// Sends bytes and optional `AF_UNIX` ancillary data (`SCM_RIGHTS` and/or
    /// `SCM_CREDENTIALS`) to the peer end of a socket pair.
    pub async fn send_pair_with_ancillary(
        &self,
        data: Vec<u8>,
        ancillary: UnixAncillary<File, Net, Data, Watch>,
        nonblocking: bool,
    ) -> Result<usize, PairSendError> {
        let SocketBody::Pair {
            writer,
            write_queue,
            ..
        } = &self.0.body
        else {
            return Err(PairSendError::NotPair);
        };
        if ancillary.rights.len() > SCM_MAX_FD {
            return Err(PairSendError::TooManyRights);
        }
        let len = data.len();
        let new_fds = ancillary.rights.len();

        if !self.0.kind.is_packet_oriented() {
            // Linux `net/unix/af_unix.c:unix_stream_sendmsg`: zero-byte stream
            // send queues neither bytes nor ancillary data.
            if len == 0 {
                return if writer.is_reader_closed() || write_queue.strong_count() == 0 {
                    Err(PairSendError::Closed)
                } else {
                    Ok(0)
                };
            }
            if ancillary.is_empty() {
                if nonblocking {
                    return match writer.try_write_slice(&data) {
                        TryWriteSlice::Written(n) => Ok(n),
                        TryWriteSlice::Full => Err(PairSendError::WouldBlock),
                        TryWriteSlice::Closed => Err(PairSendError::Closed),
                    };
                }
                return match writer.write_slice(&data).await {
                    Ok(()) => Ok(len),
                    Err(ClosedPeer) => Err(PairSendError::Closed),
                };
            }

            let Some(queue) = write_queue.upgrade() else {
                return Err(PairSendError::Closed);
            };
            let mut pending_ancillary = Some(ancillary);
            let first_written = loop {
                let mut wait = writer.wait_state();
                let outcome = {
                    let mut guard = queue.lock();
                    if writer.is_reader_closed() {
                        Err(PairSendError::Closed)
                    } else if !guard.has_room(new_fds) {
                        Err(PairSendError::WouldBlock)
                    } else {
                        match writer.try_write_slice_with_offset(&data) {
                            (TryWriteSlice::Written(n), start_offset) => {
                                let anc = pending_ancillary
                                    .take()
                                    .expect("ancillary present once for first chunk");
                                let inflight = InflightAncillary::from_passed(anc);
                                if let PairQueueKind::StreamMarks(marks) = &mut guard.kind {
                                    marks.push_back(StreamAncillaryMark {
                                        offset: start_offset,
                                        len: n,
                                        ancillary: inflight,
                                    });
                                    guard.inflight_fds += new_fds;
                                    guard.generation = guard.generation.wrapping_add(1);
                                }
                                Ok(n)
                            }
                            (TryWriteSlice::Closed, _) => Err(PairSendError::Closed),
                            (TryWriteSlice::Full, _) => Err(PairSendError::WouldBlock),
                        }
                    }
                };
                match outcome {
                    Ok(n) => break n,
                    Err(PairSendError::WouldBlock) if !nonblocking => {
                        core::future::poll_fn(|cx| writer.poll_changed(cx, &mut wait)).await;
                    }
                    Err(err) => return Err(err),
                }
            };
            if first_written < len && !nonblocking {
                return match writer.write_slice(&data[first_written..]).await {
                    Ok(()) => Ok(len),
                    Err(ClosedPeer) => Ok(first_written),
                };
            }
            return Ok(first_written);
        }

        // Record-oriented (`SocketKind::Datagram` / `SocketKind::SeqPacket`).
        if len > BYTE_CHANNEL_CAPACITY_BYTES {
            return Err(PairSendError::MessageTooLarge);
        }
        let Some(queue) = write_queue.upgrade() else {
            return Err(PairSendError::Closed);
        };
        let mut bytes = Bytes::from(data);
        let mut pending_ancillary = Some(ancillary);
        loop {
            let mut wait = writer.wait_state();
            let retry = {
                let mut guard = queue.lock();
                if writer.is_reader_closed() {
                    return Err(PairSendError::Closed);
                }
                if !guard.has_room(new_fds) {
                    Some(bytes)
                } else if len == 0 {
                    let anc = pending_ancillary
                        .take()
                        .expect("ancillary present once for zero-length record");
                    let inflight = InflightAncillary::from_passed(anc);
                    if let PairQueueKind::Records(records) = &mut guard.kind {
                        records.push_back(PairRecord {
                            byte_len: 0,
                            ancillary: inflight,
                        });
                        guard.inflight_fds += new_fds;
                        guard.generation = guard.generation.wrapping_add(1);
                    }
                    drop(guard);
                    writer.notify_readable();
                    return Ok(0);
                } else {
                    match writer.try_write(bytes) {
                        TryWrite::Written => {
                            let anc = pending_ancillary
                                .take()
                                .expect("ancillary present once for record");
                            let inflight = InflightAncillary::from_passed(anc);
                            if let PairQueueKind::Records(records) = &mut guard.kind {
                                records.push_back(PairRecord {
                                    byte_len: len,
                                    ancillary: inflight,
                                });
                                guard.inflight_fds += new_fds;
                                guard.generation = guard.generation.wrapping_add(1);
                            }
                            return Ok(len);
                        }
                        TryWrite::Closed => return Err(PairSendError::Closed),
                        TryWrite::Full(returned) => Some(returned),
                    }
                }
            };
            if nonblocking {
                return Err(PairSendError::WouldBlock);
            }
            bytes = retry.expect("retry bytes present on full queue");
            core::future::poll_fn(|cx| writer.poll_changed(cx, &mut wait)).await;
        }
    }

    /// Receives up to `max_bytes` from a socket pair, discarding any attached
    /// ancillary data (used by `read`/`recvfrom`/WASIX callers).
    pub async fn recv_pair(
        &self,
        max_bytes: usize,
        nonblocking: bool,
        peek: bool,
    ) -> Result<Bytes, PairRecvError> {
        self.recv_pair_with_ancillary(max_bytes, nonblocking, peek)
            .await
            .map(|recv| recv.data)
    }

    /// Receives up to `max_bytes` and any attached `AF_UNIX` ancillary data
    /// from a socket pair, preserving message boundaries on `Datagram` /
    /// `SeqPacket` and ancillary boundaries on `Stream`.
    pub async fn recv_pair_with_ancillary(
        &self,
        max_bytes: usize,
        nonblocking: bool,
        peek: bool,
    ) -> Result<PairRecv<File, Net, Data, Watch>, PairRecvError> {
        let SocketBody::Pair {
            reader,
            carry,
            recv_lock,
            read_queue,
            ..
        } = &self.0.body
        else {
            return Err(PairRecvError::NotPair);
        };

        if !self.0.kind.is_packet_oriented() && max_bytes == 0 {
            return Ok(PairRecv::empty(false));
        }

        let _guard = if nonblocking {
            let Some(guard) = recv_lock.try_lock() else {
                return Err(PairRecvError::WouldBlock);
            };
            guard
        } else {
            recv_lock.lock().await
        };

        if self.0.kind.is_packet_oriented() {
            loop {
                let mut wait = reader.wait_state();
                let mut should_notify_writable = false;
                let maybe_result = {
                    let mut guard = read_queue.lock();
                    let PairQueue {
                        kind,
                        inflight_fds,
                        generation,
                    } = &mut *guard;
                    let PairQueueKind::Records(records) = kind else {
                        unreachable!("packet-oriented pair always uses Records queue");
                    };
                    if peek {
                        records.front().map(|rec| {
                            let take = max_bytes.min(rec.byte_len);
                            let data = if take == 0 {
                                Bytes::new()
                            } else {
                                match reader.try_peek_limit(take) {
                                    TryRead::Ready(bytes) => bytes,
                                    TryRead::Eof | TryRead::Pending => Bytes::new(),
                                }
                            };
                            PairRecv {
                                data,
                                full_len: rec.byte_len,
                                truncated: rec.byte_len > max_bytes,
                                eof: false,
                                ancillary: rec.ancillary.clone_as_passed(),
                            }
                        })
                    } else if let Some(rec) = records.pop_front() {
                        let fd_count = rec.ancillary.rights.len();
                        *inflight_fds = inflight_fds.saturating_sub(fd_count);
                        *generation = generation.wrapping_add(1);
                        let full_data = if rec.byte_len == 0 {
                            Bytes::new()
                        } else {
                            match reader.try_read_limit(rec.byte_len) {
                                TryRead::Ready(bytes) => bytes,
                                TryRead::Eof | TryRead::Pending => Bytes::new(),
                            }
                        };
                        should_notify_writable = true;
                        let take = max_bytes.min(full_data.len());
                        let data = if take < full_data.len() {
                            full_data.slice(..take)
                        } else {
                            full_data
                        };
                        Some(PairRecv {
                            data,
                            full_len: rec.byte_len,
                            truncated: rec.byte_len > max_bytes,
                            eof: false,
                            ancillary: rec.ancillary.into_passed(),
                        })
                    } else {
                        None
                    }
                };
                if should_notify_writable {
                    reader.notify_writable();
                }
                if let Some(result) = maybe_result {
                    return Ok(result);
                }
                if reader.is_writer_closed() || reader.is_reader_closed() {
                    return Ok(PairRecv::empty(true));
                }
                if nonblocking {
                    return Err(PairRecvError::WouldBlock);
                }
                core::future::poll_fn(|cx| reader.poll_changed(cx, &mut wait)).await;
            }
        }

        // Byte-stream (`SocketKind::Stream`): fill shared `carry` if empty.
        let need_fill = carry.lock().bytes.is_empty();
        if need_fill {
            loop {
                let mut wait = reader.wait_state();
                match reader.try_read_with_offset() {
                    (TryRead::Ready(bytes), offset) => {
                        let mut carry_guard = carry.lock();
                        carry_guard.bytes = bytes;
                        carry_guard.offset = offset;
                        break;
                    }
                    (TryRead::Eof, _) => return Ok(PairRecv::empty(true)),
                    (TryRead::Pending, _) => {
                        if nonblocking {
                            return Err(PairRecvError::WouldBlock);
                        }
                        core::future::poll_fn(|cx| reader.poll_changed(cx, &mut wait)).await;
                    }
                }
            }
        }

        let mut notify_writable = false;
        let result = {
            let mut carry_guard = carry.lock();
            let carry_start = carry_guard.offset;
            let carry_end = carry_start.wrapping_add(carry_guard.bytes.len() as u64);
            let mut queue_guard = read_queue.lock();
            let PairQueue {
                kind,
                inflight_fds,
                generation,
            } = &mut *queue_guard;
            let PairQueueKind::StreamMarks(marks) = kind else {
                unreachable!("stream pair always uses StreamMarks queue");
            };
            while marks.front().is_some_and(|mark| mark.offset < carry_start) {
                if let Some(stale) = marks.pop_front() {
                    *inflight_fds = inflight_fds.saturating_sub(stale.ancillary.rights.len());
                    *generation = generation.wrapping_add(1);
                    notify_writable = true;
                }
            }
            if let Some(front) = marks.front() {
                if front.offset == carry_start {
                    let limit = max_bytes.min(front.len).min(carry_guard.bytes.len());
                    let data = take_or_peek_carry(&mut carry_guard, limit, peek);
                    let ancillary = if peek {
                        front.ancillary.clone_as_passed()
                    } else {
                        let popped = marks.pop_front().expect("front mark present");
                        *inflight_fds = inflight_fds.saturating_sub(popped.ancillary.rights.len());
                        *generation = generation.wrapping_add(1);
                        notify_writable = true;
                        popped.ancillary.into_passed()
                    };
                    let len = data.len();
                    PairRecv {
                        data,
                        full_len: len,
                        truncated: false,
                        eof: false,
                        ancillary,
                    }
                } else if front.offset < carry_end {
                    let prefix_len = (front.offset - carry_start) as usize;
                    let limit = max_bytes.min(prefix_len);
                    let data = take_or_peek_carry(&mut carry_guard, limit, peek);
                    let len = data.len();
                    PairRecv {
                        data,
                        full_len: len,
                        truncated: false,
                        eof: false,
                        ancillary: UnixAncillary::new(),
                    }
                } else {
                    let data = take_or_peek_carry(&mut carry_guard, max_bytes, peek);
                    let len = data.len();
                    PairRecv {
                        data,
                        full_len: len,
                        truncated: false,
                        eof: false,
                        ancillary: UnixAncillary::new(),
                    }
                }
            } else {
                let data = take_or_peek_carry(&mut carry_guard, max_bytes, peek);
                let len = data.len();
                PairRecv {
                    data,
                    full_len: len,
                    truncated: false,
                    eof: false,
                    ancillary: UnixAncillary::new(),
                }
            }
        };
        if notify_writable {
            reader.notify_writable();
        }
        Ok(result)
    }

    pub fn options(&self) -> SocketOptions {
        match &self.0.body {
            SocketBody::Tcp(tcp) => *tcp.lock().options(),
            SocketBody::Udp(udp) => *udp.lock().options(),
            SocketBody::Pair { options, .. } | SocketBody::RawIp { options, .. } => *options.lock(),
            SocketBody::Unix(unix) => *unix.lock().options(),
            SocketBody::Netlink(nl) => nl.lock().options,
            SocketBody::Packet(pkt) => pkt.lock().options,
            SocketBody::Icmp(icmp) => icmp.lock().options,
            SocketBody::Vsock(vsock) => *vsock.lock().options(),
        }
    }

    fn with_options_mut<R>(&self, f: impl FnOnce(&mut SocketOptions) -> R) -> R {
        match &self.0.body {
            SocketBody::Tcp(tcp) => f(tcp.lock().options_mut()),
            SocketBody::Udp(udp) => f(udp.lock().options_mut()),
            SocketBody::Pair { options, .. } | SocketBody::RawIp { options, .. } => {
                f(&mut options.lock())
            }
            SocketBody::Unix(unix) => f(unix.lock().options_mut()),
            SocketBody::Netlink(nl) => f(&mut nl.lock().options),
            SocketBody::Packet(pkt) => f(&mut pkt.lock().options),
            SocketBody::Icmp(icmp) => f(&mut icmp.lock().options),
            SocketBody::Vsock(vsock) => f(vsock.lock().options_mut()),
        }
    }

    pub fn kind(&self) -> SocketKind {
        self.0.kind
    }

    /// The IP transport the socket speaks; a socket pair speaks none.
    pub fn protocol(&self) -> Option<TransportProtocol> {
        self.0.protocol
    }

    /// The network endpoint the socket owns, or `None` before it has
    /// connected, listened or bound, and for a socket pair.
    pub fn handle(&self) -> Option<SocketHandle<Net>> {
        match &self.0.body {
            SocketBody::Tcp(tcp) => match &*tcp.lock() {
                TcpSocket::Connected { stream, .. } | TcpSocket::Connecting { stream, .. } => {
                    Some(SocketHandle::TcpStream(stream.id()))
                }
                TcpSocket::Listening { listener, .. } => {
                    Some(SocketHandle::TcpListener(listener.id()))
                }
                TcpSocket::Unconnected { .. } | TcpSocket::Bound { .. } => None,
            },
            SocketBody::Udp(udp) => match &*udp.lock() {
                UdpSocket::Bound { socket, .. } => Some(SocketHandle::UdpSocket(socket.id())),
                UdpSocket::Unbound { .. } => None,
            },
            SocketBody::Pair { .. }
            | SocketBody::Netlink(_)
            | SocketBody::Unix(_)
            | SocketBody::RawIp { .. } => None,
            SocketBody::Packet(pkt) => Some(SocketHandle::PacketSocket(pkt.lock().handle.id())),
            SocketBody::Icmp(icmp) => Some(SocketHandle::IcmpSocket(icmp.lock().handle.id())),
            SocketBody::Vsock(vsock) => match &*vsock.lock() {
                VsockSocket::Listening { listener, .. } => {
                    Some(SocketHandle::VsockListener(listener.id()))
                }
                VsockSocket::Connected { stream, .. } => {
                    Some(SocketHandle::VsockStream(stream.id()))
                }
            },
        }
    }

    /// Records a boolean option.
    ///
    /// `SO_KEEPALIVE` has no keepalive timer behind it, and `TCP_NODELAY`
    /// cleared is a request for Nagle's algorithm, which the stack does not
    /// implement: it transmits as soon as the window allows. Accepting
    /// either would report a behaviour change that never happens, so both
    /// are [`SocketOptionError::Unsupported`]; clearing keepalive and
    /// setting nodelay describe what the stack already does and succeed.
    pub fn set_flag(&self, flag: SocketFlag, value: bool) -> Result<(), SocketOptionError> {
        if matches!(
            (flag, value),
            (SocketFlag::KeepAlive, true) | (SocketFlag::NoDelay, false)
        ) {
            return Err(SocketOptionError::Unsupported);
        }
        self.with_options_mut(|options| options.set_flag(flag, value));
        if flag == SocketFlag::PassCred
            && let SocketBody::Pair { local_passcred, .. } = &self.0.body
        {
            local_passcred.store(value, Ordering::Release);
        }
        Ok(())
    }

    /// Records a sized option. Buffer sizes clamp to what the network
    /// reserves per socket ([`SocketNetwork::LIMITS`]), so a read-back
    /// reports the effective value; a TTL outside `1..=255` is refused.
    /// The new TTL reaches a live endpoint only through the platform's
    /// own call on [`Socket::handle`].
    pub fn set_size(&self, option: SocketSize, size: u64) -> Result<(), SocketOptionError> {
        self.with_options_mut(|options| {
            match option {
                SocketSize::ReceiveBuffer => {
                    options.receive_buffer_size = size.min(Net::LIMITS.receive_buffer_bytes);
                }
                SocketSize::SendBuffer => {
                    options.send_buffer_size = size.min(Net::LIMITS.send_buffer_bytes);
                }
                SocketSize::ReceiveLowWater => options.receive_low_water = size,
                SocketSize::SendLowWater => options.send_low_water = size,
                SocketSize::Ttl => {
                    options.ttl = u8::try_from(size)
                        .ok()
                        .filter(|ttl| *ttl != 0)
                        .ok_or(SocketOptionError::Invalid)?;
                }
                SocketSize::MulticastTtlV4 => options.multicast_ttl_v4 = size,
            }
            Ok(())
        })
    }

    /// Records a timeout option; `None` clears it.
    pub fn set_time(&self, option: SocketTime, time: Option<u64>) {
        self.with_options_mut(|options| match option {
            SocketTime::ReceiveTimeout => options.receive_timeout = time,
            SocketTime::SendTimeout => options.send_timeout = time,
            SocketTime::ConnectTimeout => options.connect_timeout = time,
            SocketTime::AcceptTimeout => options.accept_timeout = time,
            SocketTime::Linger => options.linger = time,
        });
    }

    /// Records the path MTU discovery policy (`IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER`).
    pub fn set_pmtu_discover(&self, ipv6: bool, mode: PmtuDiscoverMode) {
        self.with_options_mut(|options| {
            if ipv6 {
                options.pmtu_discover_v6 = mode;
            } else {
                options.pmtu_discover_v4 = mode;
            }
        });
    }

    /// Records sticky `IPV6_PKTINFO` ancillary configuration.
    pub fn set_sticky_ipv6_pktinfo(&self, info: StickyIpv6PktInfo) {
        self.with_options_mut(|options| {
            options.sticky_ipv6_pktinfo = info;
        });
    }
}

impl<Net: SocketNetwork> TcpSocket<Net> {
    pub fn options(&self) -> &SocketOptions {
        match self {
            Self::Unconnected { options, .. }
            | Self::Bound { options, .. }
            | Self::Listening { options, .. }
            | Self::Connecting { options, .. }
            | Self::Connected { options, .. } => options,
        }
    }

    fn options_mut(&mut self) -> &mut SocketOptions {
        match self {
            Self::Unconnected { options, .. }
            | Self::Bound { options, .. }
            | Self::Listening { options, .. }
            | Self::Connecting { options, .. }
            | Self::Connected { options, .. } => options,
        }
    }

    pub fn family(&self) -> SocketFamily {
        match self {
            Self::Unconnected { family, .. }
            | Self::Bound { family, .. }
            | Self::Listening { family, .. }
            | Self::Connecting { family, .. }
            | Self::Connected { family, .. } => *family,
        }
    }
}

impl<Net: SocketNetwork> UdpSocket<Net> {
    pub fn options(&self) -> &SocketOptions {
        match self {
            Self::Unbound { options, .. } | Self::Bound { options, .. } => options,
        }
    }

    fn options_mut(&mut self) -> &mut SocketOptions {
        match self {
            Self::Unbound { options, .. } | Self::Bound { options, .. } => options,
        }
    }

    pub fn family(&self) -> SocketFamily {
        match self {
            Self::Unbound { family, .. } | Self::Bound { family, .. } => *family,
        }
    }
}

/// A boolean socket option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketFlag {
    ReusePort,
    ReuseAddr,
    NoDelay,
    DontRoute,
    OnlyV6,
    Broadcast,
    MulticastLoopV4,
    MulticastLoopV6,
    Promiscuous,
    Listening,
    KeepAlive,
    OobInline,
    PassCred,
    RecvPktInfoV4,
    RecvPktInfoV6,
    RecvErrV4,
    RecvErrV6,
}

impl SocketFlag {
    const fn bit(self) -> u32 {
        1 << self as u32
    }
}

/// Path MTU discovery policy (`IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER`,
/// Linux `include/uapi/linux/in.h` `IP_PMTUDISC_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum PmtuDiscoverMode {
    Dont = 0,
    #[default]
    Want = 1,
    Do = 2,
    Probe = 3,
    Interface = 4,
    Omit = 5,
}

impl PmtuDiscoverMode {
    pub const fn from_i32(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Dont),
            1 => Some(Self::Want),
            2 => Some(Self::Do),
            3 => Some(Self::Probe),
            4 => Some(Self::Interface),
            5 => Some(Self::Omit),
            _ => None,
        }
    }

    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Sticky `IPV6_PKTINFO` ancillary state (`struct in6_pktinfo`,
/// `include/uapi/linux/in6.h`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StickyIpv6PktInfo {
    pub addr: [u8; 16],
    pub ifindex: u32,
}

/// A sized socket option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketSize {
    ReceiveBuffer,
    SendBuffer,
    ReceiveLowWater,
    SendLowWater,
    Ttl,
    MulticastTtlV4,
}

/// A timeout socket option, in nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketTime {
    ReceiveTimeout,
    SendTimeout,
    ConnectTimeout,
    AcceptTimeout,
    Linger,
}

/// Why a socket refused an option.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum SocketOptionError {
    /// The stack has no mechanism for the requested behaviour.
    #[error("the network stack does not implement the requested socket behaviour")]
    Unsupported,
    /// The value is outside the option's range.
    #[error("socket option value out of range")]
    Invalid,
}

/// The default a new socket's send and receive buffers report: 64 KiB, the
/// value WASIX programs have always read back before setting one.
const DEFAULT_BUFFER_BYTES: u64 = 64 * 1024;
/// `SO_RCVLOWAT` and `SO_SNDLOWAT` default to 1 (socket(7)).
const DEFAULT_LOW_WATER_BYTES: u64 = 1;
/// `IP_MULTICAST_TTL` defaults to 1, keeping multicast on the local
/// network (ip(7)).
const DEFAULT_MULTICAST_TTL: u64 = 1;

/// A socket's options, as the socket records them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketOptions {
    flags: u32,
    receive_buffer_size: u64,
    send_buffer_size: u64,
    receive_low_water: u64,
    send_low_water: u64,
    ttl: u8,
    multicast_ttl_v4: u64,
    pmtu_discover_v4: PmtuDiscoverMode,
    pmtu_discover_v6: PmtuDiscoverMode,
    sticky_ipv6_pktinfo: StickyIpv6PktInfo,
    receive_timeout: Option<u64>,
    send_timeout: Option<u64>,
    connect_timeout: Option<u64>,
    accept_timeout: Option<u64>,
    linger: Option<u64>,
}

impl SocketOptions {
    /// The options a new socket on `Net` starts with.
    pub const fn for_network<Net: SocketNetwork>() -> Self {
        Self {
            flags: 0,
            receive_buffer_size: DEFAULT_BUFFER_BYTES,
            send_buffer_size: DEFAULT_BUFFER_BYTES,
            receive_low_water: DEFAULT_LOW_WATER_BYTES,
            send_low_water: DEFAULT_LOW_WATER_BYTES,
            ttl: Net::LIMITS.default_hop_limit,
            multicast_ttl_v4: DEFAULT_MULTICAST_TTL,
            pmtu_discover_v4: PmtuDiscoverMode::Want,
            pmtu_discover_v6: PmtuDiscoverMode::Want,
            sticky_ipv6_pktinfo: StickyIpv6PktInfo {
                addr: [0; 16],
                ifindex: 0,
            },
            receive_timeout: None,
            send_timeout: None,
            connect_timeout: None,
            accept_timeout: None,
            linger: None,
        }
    }

    fn set_flag(&mut self, flag: SocketFlag, value: bool) {
        if value {
            self.flags |= flag.bit();
        } else {
            self.flags &= !flag.bit();
        }
    }

    pub const fn flag(&self, flag: SocketFlag) -> bool {
        self.flags & flag.bit() != 0
    }

    pub const fn size(&self, option: SocketSize) -> u64 {
        match option {
            SocketSize::ReceiveBuffer => self.receive_buffer_size,
            SocketSize::SendBuffer => self.send_buffer_size,
            SocketSize::ReceiveLowWater => self.receive_low_water,
            SocketSize::SendLowWater => self.send_low_water,
            SocketSize::Ttl => self.ttl as u64,
            SocketSize::MulticastTtlV4 => self.multicast_ttl_v4,
        }
    }

    pub const fn time(&self, option: SocketTime) -> Option<u64> {
        match option {
            SocketTime::ReceiveTimeout => self.receive_timeout,
            SocketTime::SendTimeout => self.send_timeout,
            SocketTime::ConnectTimeout => self.connect_timeout,
            SocketTime::AcceptTimeout => self.accept_timeout,
            SocketTime::Linger => self.linger,
        }
    }

    /// The TTL / hop limit this socket's packets carry.
    pub const fn hop_limit(&self) -> u8 {
        self.ttl
    }

    /// Path MTU discovery policy (`IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER`).
    pub const fn pmtu_discover(&self, ipv6: bool) -> PmtuDiscoverMode {
        if ipv6 {
            self.pmtu_discover_v6
        } else {
            self.pmtu_discover_v4
        }
    }

    /// Sticky `IPV6_PKTINFO` ancillary state (`struct in6_pktinfo`).
    pub const fn sticky_ipv6_pktinfo(&self) -> StickyIpv6PktInfo {
        self.sticky_ipv6_pktinfo
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// A network whose endpoints are numbers and which counts closes.
    #[derive(Clone)]
    struct CountingNetwork(Arc<AtomicUsize>);

    impl SocketNetwork for CountingNetwork {
        type Address = [u8; 4];
        type TcpStream = u64;
        type TcpListener = u64;
        type UdpSocket = u64;
        type PacketSocket = u64;

        const LIMITS: SocketLimits = SocketLimits {
            receive_buffer_bytes: 4096,
            send_buffer_bytes: 8192,
            default_hop_limit: 64,
        };

        fn tcp_close(&self, _: u64) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn tcp_listener_close(&self, _: u64) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn udp_close(&self, _: u64) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn packet_close(&self, _: u64) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn the_endpoint_is_retired_when_the_last_duplicate_drops() {
        let closes = Arc::new(AtomicUsize::new(0));
        let network = CountingNetwork(closes.clone());
        let socket = Socket::<CountingNetwork>::from_tcp(TcpSocket::Connected {
            family: SocketFamily::Ipv4,
            stream: OwnedTcpStream::new(network, 7),
            peer_address: [10, 0, 2, 2],
            peer_port: 80,
            options: SocketOptions::for_network::<CountingNetwork>(),
        });
        let duplicate = socket.clone();
        assert_eq!(socket.handle(), Some(SocketHandle::TcpStream(7)));
        drop(socket);
        assert_eq!(closes.load(Ordering::Relaxed), 0);
        drop(duplicate);
        assert_eq!(closes.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn buffer_sizes_clamp_to_the_network_and_ttl_is_range_checked() {
        let socket = Socket::<CountingNetwork>::udp(SocketFamily::Ipv6);
        socket
            .set_size(SocketSize::ReceiveBuffer, u64::MAX)
            .unwrap();
        socket.set_size(SocketSize::SendBuffer, 100).unwrap();
        assert_eq!(socket.options().size(SocketSize::ReceiveBuffer), 4096);
        assert_eq!(socket.options().size(SocketSize::SendBuffer), 100);
        assert_eq!(
            socket.set_size(SocketSize::Ttl, 0),
            Err(SocketOptionError::Invalid)
        );
        assert_eq!(
            socket.set_size(SocketSize::Ttl, 256),
            Err(SocketOptionError::Invalid)
        );
        assert_eq!(socket.options().hop_limit(), 64);
        socket.set_size(SocketSize::Ttl, 9).unwrap();
        assert_eq!(socket.options().hop_limit(), 9);
        assert_eq!(socket.handle(), None);
    }

    #[test]
    fn flags_refuse_behaviour_the_stack_lacks() {
        let socket = Socket::<CountingNetwork>::tcp(SocketFamily::Ipv4);
        assert_eq!(
            socket.set_flag(SocketFlag::KeepAlive, true),
            Err(SocketOptionError::Unsupported)
        );
        assert_eq!(
            socket.set_flag(SocketFlag::NoDelay, false),
            Err(SocketOptionError::Unsupported)
        );
        socket.set_flag(SocketFlag::NoDelay, true).unwrap();
        socket.set_flag(SocketFlag::Broadcast, true).unwrap();
        assert!(socket.options().flag(SocketFlag::NoDelay));
        assert!(socket.options().flag(SocketFlag::Broadcast));
        assert!(!socket.options().flag(SocketFlag::KeepAlive));
        socket.set_flag(SocketFlag::Broadcast, false).unwrap();
        assert!(!socket.options().flag(SocketFlag::Broadcast));
    }

    #[test]
    fn a_pair_without_a_network_carries_bytes_between_its_ends() {
        let (left, right) = Socket::<NoNetwork>::pair(SocketKind::Stream);
        let writer = left.pair_writer().expect("left end has a writer");
        let (reader, carry_len) = right.pair_read_probe().expect("right end has a reader");
        assert_eq!(carry_len, 0);
        assert_eq!(right.kind(), SocketKind::Stream);
        assert!(writer.is_writable());
        assert!(!reader.is_readable());
        assert_eq!(left.protocol(), None);
        assert_eq!(left.handle(), None);
    }

    #[test]
    fn duplicates_share_state_options_and_pair_carry() {
        let tcp = Socket::<CountingNetwork>::tcp(SocketFamily::Ipv4);
        let tcp_dup = tcp.clone();
        assert!(tcp.same_description(&tcp_dup));
        tcp.set_flag(SocketFlag::ReuseAddr, true).unwrap();
        assert!(tcp_dup.options().flag(SocketFlag::ReuseAddr));
        tcp.with_tcp_mut(|slot| {
            *slot = TcpSocket::Bound {
                family: SocketFamily::Ipv4,
                local_address: [127, 0, 0, 1],
                local_port: 8080,
                options: *slot.options(),
            };
        });
        assert!(matches!(
            tcp_dup.tcp_state(),
            Some(TcpSocket::Bound {
                local_address: [127, 0, 0, 1],
                local_port: 8080,
                ..
            })
        ));

        let (left, right) = Socket::<NoNetwork>::pair(SocketKind::Stream);
        let right_dup = right.clone();
        let writer = left.pair_writer().unwrap();
        assert!(matches!(
            writer.try_write(Bytes::from_static(b"abcdef")),
            helios_sync::TryWrite::Written
        ));
        let first = futures_lite::future::block_on(right.recv_pair(2, false, false)).unwrap();
        assert_eq!(&first[..], b"ab");
        assert_eq!(right_dup.pair_read_probe().unwrap().1, 4);
        let second = futures_lite::future::block_on(right_dup.recv_pair(10, true, false)).unwrap();
        assert_eq!(&second[..], b"cdef");
    }

    #[test]
    fn datagram_pair_preserves_message_boundaries_and_large_datagrams() {
        let (left, right) = Socket::<NoNetwork>::pair(SocketKind::Datagram);
        let first_msg = b"first-dgram".to_vec();
        let second_msg = alloc::vec![0x5Au8; 96 * 1024];

        assert_eq!(
            futures_lite::future::block_on(left.send_pair(first_msg.clone(), true)),
            Ok(first_msg.len())
        );
        assert_eq!(
            futures_lite::future::block_on(left.send_pair(second_msg.clone(), true)),
            Ok(second_msg.len())
        );

        let peeked = futures_lite::future::block_on(right.recv_pair(64, true, true)).unwrap();
        assert_eq!(peeked.as_ref(), first_msg.as_slice());

        let got_first = futures_lite::future::block_on(right.recv_pair(64, true, false)).unwrap();
        assert_eq!(got_first.as_ref(), first_msg.as_slice());

        let got_second =
            futures_lite::future::block_on(right.recv_pair(128 * 1024, true, false)).unwrap();
        assert_eq!(got_second.len(), second_msg.len());
        assert_eq!(got_second.as_ref(), second_msg.as_slice());
    }

    #[test]
    fn seqpacket_pair_preserves_boundaries_truncates_short_reads_and_zero_len_packets() {
        let creds = UnixCredentials {
            pid: 42,
            uid: 1000,
            gid: 1000,
        };
        let (left, right) =
            Socket::<NoNetwork>::pair_with_credentials(SocketKind::SeqPacket, creds);
        assert_eq!(left.kind(), SocketKind::SeqPacket);
        assert_eq!(right.pair_peer_credentials(), Some(creds));

        // Zero-length packet is queued and delivered distinctly from EOF.
        assert_eq!(
            futures_lite::future::block_on(left.send_pair(Vec::new(), true)),
            Ok(0)
        );
        assert_eq!(right.pair_read_probe().unwrap().1, 1);
        let zero = futures_lite::future::block_on(right.recv_pair_with_ancillary(16, true, false))
            .unwrap();
        assert!(zero.data.is_empty());
        assert_eq!(zero.full_len, 0);
        assert!(!zero.truncated);
        assert!(!zero.eof);

        // Two discrete packets: short peek/recv reports truncation and discards tail on consume.
        assert_eq!(
            futures_lite::future::block_on(left.send_pair(b"abcdef".to_vec(), true)),
            Ok(6)
        );
        assert_eq!(
            futures_lite::future::block_on(left.send_pair(b"xy".to_vec(), true)),
            Ok(2)
        );

        let peeked =
            futures_lite::future::block_on(right.recv_pair_with_ancillary(3, true, true)).unwrap();
        assert_eq!(&peeked.data[..], b"abc");
        assert_eq!(peeked.full_len, 6);
        assert!(peeked.truncated);
        assert!(!peeked.eof);

        let short =
            futures_lite::future::block_on(right.recv_pair_with_ancillary(3, true, false)).unwrap();
        assert_eq!(&short.data[..], b"abc");
        assert_eq!(short.full_len, 6);
        assert!(short.truncated);

        // Tail "def" was discarded; next recv sees "xy" cleanly.
        let second =
            futures_lite::future::block_on(right.recv_pair_with_ancillary(16, true, false))
                .unwrap();
        assert_eq!(&second.data[..], b"xy");
        assert_eq!(second.full_len, 2);
        assert!(!second.truncated);

        // Empty non-blocking recv returns WouldBlock; closing peer yields EOF.
        assert_eq!(
            futures_lite::future::block_on(right.recv_pair_with_ancillary(16, true, false)).err(),
            Some(PairRecvError::WouldBlock)
        );
        drop(left);
        let eof = futures_lite::future::block_on(right.recv_pair_with_ancillary(16, true, false))
            .unwrap();
        assert!(eof.eof);
        assert!(eof.data.is_empty());
    }

    #[test]
    fn scm_rights_stream_boundaries_and_peek_preserve_ancillary_alignment() {
        use crate::{FileDescriptorEntry, MemfdHandle, OpenFile};

        let (left, right) = Socket::<NoNetwork, u32, u64>::pair(SocketKind::Stream);
        let memfd_a = MemfdHandle::new();
        let memfd_b = MemfdHandle::new();
        let entry_a = FileDescriptorEntry::<u32, NoNetwork, u64>::new(
            FileDescriptor::File(OpenFile::with_memfd_hold(1, memfd_a.acquire_hold())),
            true,
        );
        let entry_b = FileDescriptorEntry::<u32, NoNetwork, u64>::new(
            FileDescriptor::File(OpenFile::with_memfd_hold(2, memfd_b.acquire_hold())),
            false,
        );

        assert_eq!(
            futures_lite::future::block_on(left.send_pair(b"aaa".to_vec(), true)),
            Ok(3)
        );
        let anc_a = UnixAncillary {
            rights: alloc::vec![entry_a.to_passed()],
            creds: Some(UnixCredentials {
                pid: 10,
                uid: 100,
                gid: 200,
            }),
        };
        assert_eq!(
            futures_lite::future::block_on(left.send_pair_with_ancillary(
                b"bbb".to_vec(),
                anc_a,
                true
            )),
            Ok(3)
        );
        let anc_b = UnixAncillary {
            rights: alloc::vec![entry_b.to_passed()],
            creds: None,
        };
        assert_eq!(
            futures_lite::future::block_on(left.send_pair_with_ancillary(
                b"ccc".to_vec(),
                anc_b,
                true
            )),
            Ok(3)
        );
        assert_eq!(
            futures_lite::future::block_on(left.send_pair(b"ddd".to_vec(), true)),
            Ok(3)
        );
        // Drop sender's originals; in-flight holds keep both memfds alive.
        drop(entry_a);
        drop(entry_b);
        assert_eq!(memfd_a.live_holds(), 1);
        assert_eq!(memfd_b.live_holds(), 1);

        // Plain prefix stops before ancillary mark A.
        let r1 = futures_lite::future::block_on(right.recv_pair_with_ancillary(16, true, false))
            .unwrap();
        assert_eq!(&r1.data[..], b"aaa");
        assert!(r1.ancillary.is_empty());

        // Peek delivers A without consuming it.
        let p2 =
            futures_lite::future::block_on(right.recv_pair_with_ancillary(16, true, true)).unwrap();
        assert_eq!(&p2.data[..], b"bbb");
        assert_eq!(p2.ancillary.rights.len(), 1);
        assert_eq!(
            p2.ancillary.creds,
            Some(UnixCredentials {
                pid: 10,
                uid: 100,
                gid: 200
            })
        );
        drop(p2);
        assert_eq!(memfd_a.live_holds(), 1);

        // Consuming read gets A and stops before B.
        let r2 = futures_lite::future::block_on(right.recv_pair_with_ancillary(16, true, false))
            .unwrap();
        assert_eq!(&r2.data[..], b"bbb");
        assert_eq!(r2.ancillary.rights.len(), 1);
        drop(r2);
        assert_eq!(memfd_a.live_holds(), 0);

        // Partial 1-byte read of "ccc" delivers B once; remaining "cc" has no rights.
        let r3 =
            futures_lite::future::block_on(right.recv_pair_with_ancillary(1, true, false)).unwrap();
        assert_eq!(&r3.data[..], b"c");
        assert_eq!(r3.ancillary.rights.len(), 1);
        drop(r3);
        assert_eq!(memfd_b.live_holds(), 0);

        let r4 = futures_lite::future::block_on(right.recv_pair_with_ancillary(16, true, false))
            .unwrap();
        assert_eq!(&r4.data[..], b"ccddd");
        assert!(r4.ancillary.is_empty());
    }

    #[test]
    fn scm_rights_enforces_max_fd_and_queue_bounds() {
        use crate::FileDescriptorEntry;

        let (left, right) = Socket::<NoNetwork, u32, u64>::pair(SocketKind::SeqPacket);
        let null_entry =
            FileDescriptorEntry::<u32, NoNetwork, u64>::new(FileDescriptor::NullDevice, false);

        let too_many = UnixAncillary {
            rights: (0..=SCM_MAX_FD).map(|_| null_entry.to_passed()).collect(),
            creds: None,
        };
        assert_eq!(
            futures_lite::future::block_on(left.send_pair_with_ancillary(
                b"x".to_vec(),
                too_many,
                true
            )),
            Err(PairSendError::TooManyRights)
        );

        let max_ok = UnixAncillary {
            rights: (0..SCM_MAX_FD).map(|_| null_entry.to_passed()).collect(),
            creds: None,
        };
        assert_eq!(
            futures_lite::future::block_on(left.send_pair_with_ancillary(
                b"x".to_vec(),
                max_ok,
                true
            )),
            Ok(1)
        );

        let rec = futures_lite::future::block_on(right.recv_pair_with_ancillary(16, true, false))
            .unwrap();
        assert_eq!(rec.ancillary.rights.len(), SCM_MAX_FD);
    }

    #[test]
    fn unix_socket_cycle_collector_reclaims_self_mutual_and_feeder_cycles_without_leaks() {
        use crate::{FileDescriptorEntry, MemfdHandle, OpenFile};

        let make_memfd_passed = |handle: &MemfdHandle| {
            FileDescriptorEntry::<u32, NoNetwork, u64>::new(
                FileDescriptor::File(OpenFile::with_memfd_hold(1, handle.acquire_hold())),
                false,
            )
            .to_passed()
        };
        let make_sock_passed = |sock: &Socket<NoNetwork, u32, u64>| {
            FileDescriptorEntry::<u32, NoNetwork, u64>::new(
                FileDescriptor::Socket(sock.clone()),
                false,
            )
            .to_passed()
        };

        // 1. Self-cycle: s1 queued inside s1's own receive queue alongside a memfd.
        {
            let m = MemfdHandle::new();
            let (s0, s1) = Socket::<NoNetwork, u32, u64>::pair(SocketKind::SeqPacket);
            let anc = UnixAncillary {
                rights: alloc::vec![make_sock_passed(&s1), make_memfd_passed(&m)],
                creds: None,
            };
            assert_eq!(
                futures_lite::future::block_on(s0.send_pair_with_ancillary(
                    b"self".to_vec(),
                    anc,
                    true
                )),
                Ok(4)
            );
            assert_eq!(m.live_holds(), 1);
            drop(s0);
            assert_eq!(m.live_holds(), 1);
            drop(s1);
            assert_eq!(m.live_holds(), 0, "self-cycle must not leak memfd");
        }

        // 2. Mutual 2-cycle: s0 in s1's queue and s1 in s0's queue.
        {
            let m0 = MemfdHandle::new();
            let m1 = MemfdHandle::new();
            let (s0, s1) = Socket::<NoNetwork, u32, u64>::pair(SocketKind::Datagram);
            assert_eq!(
                futures_lite::future::block_on(s0.send_pair_with_ancillary(
                    b"a".to_vec(),
                    UnixAncillary {
                        rights: alloc::vec![make_sock_passed(&s0), make_memfd_passed(&m0)],
                        creds: None,
                    },
                    true,
                )),
                Ok(1)
            );
            assert_eq!(
                futures_lite::future::block_on(s1.send_pair_with_ancillary(
                    b"b".to_vec(),
                    UnixAncillary {
                        rights: alloc::vec![make_sock_passed(&s1), make_memfd_passed(&m1)],
                        creds: None,
                    },
                    true,
                )),
                Ok(1)
            );
            // Closing only s0 must NOT reclaim yet because s1 can still recv s0.
            drop(s0);
            assert_eq!(m0.live_holds(), 1);
            assert_eq!(m1.live_holds(), 1);
            // Closing s1 leaves an isolated 2-cycle; GC reclaims both immediately.
            drop(s1);
            assert_eq!(m0.live_holds(), 0, "mutual cycle must reclaim m0");
            assert_eq!(m1.live_holds(), 0, "mutual cycle must reclaim m1");
        }

        // 3. Cycle with an outgoing live socket L: closing the cycle frees its
        //    own resources while leaving L intact and usable.
        {
            let m_dead = MemfdHandle::new();
            let (s0, s1) = Socket::<NoNetwork, u32, u64>::pair(SocketKind::SeqPacket);
            let (live_w, live_r) = Socket::<NoNetwork, u32, u64>::pair(SocketKind::SeqPacket);
            assert_eq!(
                futures_lite::future::block_on(s0.send_pair_with_ancillary(
                    b"a".to_vec(),
                    UnixAncillary {
                        rights: alloc::vec![
                            make_sock_passed(&s1),
                            make_sock_passed(&live_r),
                            make_memfd_passed(&m_dead),
                        ],
                        creds: None,
                    },
                    true,
                )),
                Ok(1)
            );
            drop(s0);
            drop(s1);
            assert_eq!(
                m_dead.live_holds(),
                0,
                "cycle with live outgoing ref must reclaim"
            );
            assert_eq!(
                futures_lite::future::block_on(live_w.send_pair(b"ok".to_vec(), true)),
                Ok(2)
            );
            let got = futures_lite::future::block_on(live_r.recv_pair(8, true, false)).unwrap();
            assert_eq!(&got[..], b"ok");
        }

        // 4. Cycle fed by an external socket X: stays alive while X is open,
        //    then reclaims completely when X drops.
        {
            let m = MemfdHandle::new();
            let (s0, s1) = Socket::<NoNetwork, u32, u64>::pair(SocketKind::SeqPacket);
            let (x_w, x_r) = Socket::<NoNetwork, u32, u64>::pair(SocketKind::SeqPacket);
            assert_eq!(
                futures_lite::future::block_on(s0.send_pair_with_ancillary(
                    b"c".to_vec(),
                    UnixAncillary {
                        rights: alloc::vec![make_sock_passed(&s1), make_memfd_passed(&m)],
                        creds: None,
                    },
                    true,
                )),
                Ok(1)
            );
            assert_eq!(
                futures_lite::future::block_on(x_w.send_pair_with_ancillary(
                    b"f".to_vec(),
                    UnixAncillary {
                        rights: alloc::vec![make_sock_passed(&s1)],
                        creds: None,
                    },
                    true,
                )),
                Ok(1)
            );
            drop(s0);
            drop(s1);
            drop(x_w);
            assert_eq!(m.live_holds(), 1, "still reachable via x_r");
            drop(x_r);
            assert_eq!(
                m.live_holds(),
                0,
                "dropping feeder x_r must reclaim downstream cycle"
            );
        }
    }

    #[test]
    fn pmtu_discover_and_pktinfo_options_default_and_round_trip() {
        let socket = Socket::<CountingNetwork>::udp(SocketFamily::Ipv6);
        let dup = socket.clone();
        assert_eq!(
            socket.options().pmtu_discover(false),
            PmtuDiscoverMode::Want
        );
        assert_eq!(socket.options().pmtu_discover(true), PmtuDiscoverMode::Want);
        assert!(!socket.options().flag(SocketFlag::RecvPktInfoV4));
        assert!(!socket.options().flag(SocketFlag::RecvPktInfoV6));
        assert!(!socket.options().flag(SocketFlag::RecvErrV4));
        assert!(!socket.options().flag(SocketFlag::RecvErrV6));
        assert_eq!(
            socket.options().sticky_ipv6_pktinfo(),
            StickyIpv6PktInfo::default()
        );

        socket.set_flag(SocketFlag::RecvPktInfoV6, true).unwrap();
        socket.set_flag(SocketFlag::RecvErrV6, true).unwrap();
        socket.set_pmtu_discover(true, PmtuDiscoverMode::Probe);
        let sticky = StickyIpv6PktInfo {
            addr: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ifindex: 2,
        };
        socket.set_sticky_ipv6_pktinfo(sticky);

        assert!(dup.options().flag(SocketFlag::RecvPktInfoV6));
        assert!(dup.options().flag(SocketFlag::RecvErrV6));
        assert_eq!(dup.options().pmtu_discover(true), PmtuDiscoverMode::Probe);
        assert_eq!(dup.options().sticky_ipv6_pktinfo(), sticky);
    }
}
