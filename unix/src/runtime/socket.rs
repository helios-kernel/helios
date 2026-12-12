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

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use bytes::Bytes;
use core::convert::Infallible;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll};
use helios_sync::{
    BYTE_CHANNEL_CAPACITY_BYTES, ByteReadWait, ByteReader, ByteWriter, ClosedPeer, Notify,
    RawMutex, TryRead, TryWrite, TryWriteSlice, byte_channel,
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
/// Upper bound on a listening `AF_UNIX` socket's accept backlog.
pub const MAX_UNIX_BACKLOG: usize = 4096;
/// Number of 5-hex-digit Linux autobind slots (`0x00001..=0xfffff`).
const UNIX_AUTOBIND_MODULUS: u32 = 0x10_0000;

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

/// Bound address of an `AF_UNIX` socket (`struct sockaddr_un`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnixAddress {
    /// Filesystem pathname socket (raw path bytes passed to `bind`, without
    /// trailing NUL).
    Pathname(Vec<u8>),
    /// Abstract-namespace socket (bytes following the leading NUL byte).
    Abstract(Vec<u8>),
}

/// Stable registry lookup key for a bound `AF_UNIX` socket within one
/// container.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketKey {
    /// Pathname socket identified by container VFS `(DeviceId, inode)`.
    Inode { device: u64, inode: u64 },
    /// Abstract-namespace socket identified by the bytes after the leading NUL.
    Abstract(Vec<u8>),
}

/// Error returned by [`Socket::unix_bind`] and [`Socket::unix_autobind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixBindError {
    /// Socket is not an `AF_UNIX` socket or is already bound/connected.
    AlreadyBound,
    /// Another live socket is already bound to this key.
    AddressInUse,
    /// All 5-hex-digit autobind slots are currently occupied.
    Exhausted,
}

/// Error returned by [`Socket::unix_listen`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixListenError {
    /// Socket is not an `AF_UNIX` socket.
    NotUnix,
    /// Socket kind (`SOCK_DGRAM`) does not support `listen`.
    UnsupportedKind,
    /// Socket has not been bound yet.
    NotBound,
    /// Socket is already connected (or a `socketpair`).
    AlreadyConnected,
}

/// Error returned by [`Socket::unix_accept`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixAcceptError {
    /// Socket is not a listening `AF_UNIX` stream/seqpacket socket.
    NotListening,
    /// Socket kind (`SOCK_DGRAM`) does not support `accept`.
    UnsupportedKind,
    /// Non-blocking accept found no pending connections.
    WouldBlock,
    /// Listener was shut down for reading.
    Shutdown,
}

/// Error returned by [`Socket::unix_connect`] and [`Socket::unix_connect_bridge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixConnectError {
    /// Target is not listening or no longer exists in the registry.
    Refused,
    /// Target socket kind (`SOCK_STREAM` / `SOCK_SEQPACKET` / `SOCK_DGRAM`)
    /// does not match the caller's socket kind.
    WrongType,
    /// Non-blocking connect found a full listener backlog.
    WouldBlock,
    /// Stream/seqpacket socket is already connected.
    AlreadyConnected,
    /// Socket is in an invalid state for `connect` (e.g., listening).
    InvalidState,
}

/// Error returned by [`Socket::send_unix_dgram`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixDgramSendError {
    /// Socket is not a `SOCK_DGRAM` `AF_UNIX` socket.
    NotDgram,
    /// No destination address was supplied and no default peer is connected.
    NotConnected,
    /// Explicit destination was supplied on a connected `AF_UNIX` datagram socket.
    AlreadyConnected,
    /// Target datagram socket does not exist or was closed.
    Refused,
    /// Target socket is not `SOCK_DGRAM`.
    WrongType,
    /// Non-blocking send found target receive queue full.
    WouldBlock,
    /// Payload exceeded maximum datagram size.
    MessageTooLarge,
    /// More than [`SCM_MAX_FD`] file descriptors were attached.
    TooManyRights,
}

/// Result of [`Socket::recv_unix_dgram`].
pub struct UnixDgramRecv<
    File: Clone,
    Net: SocketNetwork,
    Data: Clone,
    Watch: InotifyWatcher = NoInotify,
> {
    pub data: Bytes,
    pub full_len: usize,
    pub truncated: bool,
    pub eof: bool,
    pub sender_addr: Option<UnixAddress>,
    pub ancillary: UnixAncillary<File, Net, Data, Watch>,
}

/// Result of [`Socket::unix_accept`].
pub struct UnixAccepted<
    Net: SocketNetwork,
    File: Clone = Infallible,
    Data: Clone = u64,
    Watch: InotifyWatcher = NoInotify,
> {
    pub socket: Socket<Net, File, Data, Watch>,
    pub peer_addr: Option<UnixAddress>,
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
    inner: Option<Socket<Net, File, Data, Watch>>,
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher>
    InflightSocket<Net, File, Data, Watch>
{
    fn new(socket: Socket<Net, File, Data, Watch>) -> Self {
        socket
            .shared()
            .inflight_count
            .fetch_add(1, Ordering::AcqRel);
        Self {
            inner: Some(socket),
        }
    }

    fn as_arc(&self) -> Option<&Arc<SharedSocket<Net, File, Data, Watch>>> {
        self.inner.as_ref().map(Socket::shared)
    }

    fn clone_as_external(&self) -> Socket<Net, File, Data, Watch> {
        self.inner
            .as_ref()
            .expect("in-flight socket present while queued")
            .clone()
    }

    fn into_external(mut self) -> Socket<Net, File, Data, Watch> {
        let sock = self
            .inner
            .take()
            .expect("in-flight socket present when received");
        let prev = sock.shared().inflight_count.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "inflight socket count underflow");
        sock
    }

    fn disarm_take(&mut self) -> Option<Arc<SharedSocket<Net, File, Data, Watch>>> {
        let sock = self.inner.take()?;
        let prev = sock.shared().inflight_count.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "inflight socket count underflow");
        Some(sock.into_raw_arc())
    }
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> Drop
    for InflightSocket<Net, File, Data, Watch>
{
    fn drop(&mut self) {
        if let Some(sock) = self.inner.take() {
            let prev = sock.shared().inflight_count.fetch_sub(1, Ordering::AcqRel);
            debug_assert!(prev > 0, "inflight socket count underflow");
            drop(sock);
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
    /// Atomic mirror of `records.len()` for `PairQueueKind::Records` (always `0`
    /// for `StreamMarks`), updated with `Release` under this queue's mutex so
    /// lock-free [`PairReader::poll_readable`] observes zero-byte packet records
    /// without re-parking in [`ByteReader::poll_readable`].
    queued_records: Arc<AtomicUsize>,
}

impl<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher>
    PairQueue<File, Net, Data, Watch>
{
    fn new(kind: SocketKind, queued_records: Arc<AtomicUsize>) -> Self {
        let queue_kind = if kind.is_packet_oriented() {
            PairQueueKind::Records(VecDeque::new())
        } else {
            PairQueueKind::StreamMarks(VecDeque::new())
        };
        Self {
            kind: queue_kind,
            inflight_fds: 0,
            generation: 0,
            queued_records,
        }
    }

    fn push_record(&mut self, record: PairRecord<File, Net, Data, Watch>, new_fds: usize) {
        if let PairQueueKind::Records(records) = &mut self.kind {
            records.push_back(record);
            self.inflight_fds += new_fds;
            self.generation = self.generation.wrapping_add(1);
            self.queued_records.store(records.len(), Ordering::Release);
        }
    }

    fn pop_record(&mut self) -> Option<PairRecord<File, Net, Data, Watch>> {
        let PairQueueKind::Records(records) = &mut self.kind else {
            return None;
        };
        let rec = records.pop_front()?;
        self.inflight_fds = self.inflight_fds.saturating_sub(rec.ancillary.rights.len());
        self.generation = self.generation.wrapping_add(1);
        self.queued_records.store(records.len(), Ordering::Release);
        Some(rec)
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
        self.queued_records.store(0, Ordering::Release);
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

struct UnixPairEnd<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    reader: ByteReader,
    writer: ByteWriter,
    carry: Mutex<StreamCarry>,
    recv_lock: RawMutex,
    /// Per-direction receive queue strongly owned only by this end so
    /// sending one end over itself does not create a peer-queue cycle.
    read_queue: Arc<Mutex<PairQueue<File, Net, Data, Watch>>>,
    /// Lock-free mirror of `read_queue`'s record count for [`PairReader`].
    read_queued_records: Arc<AtomicUsize>,
    /// Weak handle to the peer end's `read_queue`; upgrades fail with
    /// `PairSendError::Closed` once the peer end drops.
    write_queue: Weak<Mutex<PairQueue<File, Net, Data, Watch>>>,
    local_passcred: Arc<AtomicBool>,
    peer_passcred: Arc<AtomicBool>,
    peer_credentials: UnixCredentials,
}

/// Non-generic readiness handle for the receive direction of a connected
/// `AF_UNIX` pair (`socketpair` or connected named `AF_UNIX` stream/seqpacket).
///
/// Wraps [`ByteReader`] together with a lock-free atomic count of queued
/// packet records so level-triggered [`PairReader::poll_readable`] observes
/// zero-length `SOCK_SEQPACKET` / `SOCK_DGRAM` records (which store no bytes in
/// the byte ring) without re-parking in [`ByteReader::poll_readable`].
///
/// # Concurrency contract (SMP)
///
/// - `queued_records` is stored with `Ordering::Release` under `PairQueue`'s
///   mutex before [`ByteWriter::notify_readable`] advances the channel's
///   readable generation (`AcqRel` + `SeqCst` fence).
/// - [`PairReader::has_queued_record`] loads `queued_records` with
///   `Ordering::Acquire`, synchronizing with the sender's push before
///   [`PairReader::poll_readable`] parks on [`ByteReader::poll_changed`].
#[derive(Clone)]
pub struct PairReader {
    reader: ByteReader,
    queued_records: Arc<AtomicUsize>,
}

impl PairReader {
    /// Arms a wait state against the underlying channel's readable generation.
    pub fn wait_state(&self) -> ByteReadWait {
        self.reader.wait_state()
    }

    /// True when at least one packet record (including a zero-length record) is
    /// queued on a `Datagram` / `SeqPacket` pair.
    pub fn has_queued_record(&self) -> bool {
        self.queued_records.load(Ordering::Acquire) > 0
    }

    /// True when unread bytes or a queued packet record (including zero-length)
    /// are available to read.
    pub fn has_buffered_data(&self) -> bool {
        self.has_queued_record() || self.reader.has_buffered_data()
    }

    /// True after the peer's write half has closed or shut down (`SHUT_WR`).
    pub fn is_writer_closed(&self) -> bool {
        self.reader.is_writer_closed()
    }

    /// True after this end's read half has closed or shut down (`SHUT_RD`).
    pub fn is_reader_closed(&self) -> bool {
        self.reader.is_reader_closed()
    }

    /// True when unread bytes, a queued packet record, or closure is present.
    pub fn is_readable(&self) -> bool {
        self.has_queued_record() || self.reader.is_readable()
    }

    /// Level-triggered readiness poll: resolves immediately when bytes, a
    /// queued packet record (including a zero-byte record), or closure is
    /// present; otherwise parks until the readable signal advances.
    pub fn poll_readable(&self, cx: &mut Context<'_>, wait: &mut ByteReadWait) -> Poll<()> {
        loop {
            if self.is_readable() {
                return Poll::Ready(());
            }
            match self.reader.poll_changed(cx, wait) {
                Poll::Ready(()) => continue,
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Edge-triggered readiness poll: parks until the readable signal advances
    /// past `wait`, without returning immediately on an already-readable level.
    pub fn poll_changed(&self, cx: &mut Context<'_>, wait: &mut ByteReadWait) -> Poll<()> {
        self.reader.poll_changed(cx, wait)
    }
}

type UnixPairEndPair<Net, File, Data, Watch> = (
    Arc<UnixPairEnd<Net, File, Data, Watch>>,
    Arc<UnixPairEnd<Net, File, Data, Watch>>,
);

fn make_pair_ends<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher>(
    kind: SocketKind,
    left_peer_credentials: UnixCredentials,
    right_peer_credentials: UnixCredentials,
    left_passcred_init: bool,
    right_passcred_init: bool,
) -> UnixPairEndPair<Net, File, Data, Watch> {
    let (left_writer, right_reader) = byte_channel();
    let (right_writer, left_reader) = byte_channel();
    let left_queued_records = Arc::new(AtomicUsize::new(0));
    let right_queued_records = Arc::new(AtomicUsize::new(0));
    let left_read_queue = Arc::new(Mutex::new(PairQueue::new(
        kind,
        Arc::clone(&left_queued_records),
    )));
    let right_read_queue = Arc::new(Mutex::new(PairQueue::new(
        kind,
        Arc::clone(&right_queued_records),
    )));
    let left_passcred = Arc::new(AtomicBool::new(left_passcred_init));
    let right_passcred = Arc::new(AtomicBool::new(right_passcred_init));
    let left_write_queue = Arc::downgrade(&right_read_queue);
    let right_write_queue = Arc::downgrade(&left_read_queue);
    let left = Arc::new(UnixPairEnd {
        reader: left_reader,
        writer: left_writer,
        carry: Mutex::new(StreamCarry::new()),
        recv_lock: RawMutex::new(),
        read_queue: left_read_queue,
        read_queued_records: left_queued_records,
        write_queue: left_write_queue,
        local_passcred: Arc::clone(&left_passcred),
        peer_passcred: Arc::clone(&right_passcred),
        peer_credentials: left_peer_credentials,
    });
    let right = Arc::new(UnixPairEnd {
        reader: right_reader,
        writer: right_writer,
        carry: Mutex::new(StreamCarry::new()),
        recv_lock: RawMutex::new(),
        read_queue: right_read_queue,
        read_queued_records: right_queued_records,
        write_queue: right_write_queue,
        local_passcred: right_passcred,
        peer_passcred: left_passcred,
        peer_credentials: right_peer_credentials,
    });
    (left, right)
}

struct PendingUnixConnection<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    server_end: Arc<UnixPairEnd<Net, File, Data, Watch>>,
    client_addr: Option<UnixAddress>,
}

struct UnixListenerInner<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    backlog: usize,
    pending: VecDeque<PendingUnixConnection<Net, File, Data, Watch>>,
    closed: bool,
    generation: u64,
}

struct UnixListenerState<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    kind: SocketKind,
    address: UnixAddress,
    owner_credentials: UnixCredentials,
    passcred: AtomicBool,
    inner: Mutex<UnixListenerInner<Net, File, Data, Watch>>,
    accept_notify: Arc<Notify>,
    space_notify: Arc<Notify>,
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher>
    UnixListenerState<Net, File, Data, Watch>
{
    fn new(
        kind: SocketKind,
        address: UnixAddress,
        owner_credentials: UnixCredentials,
        passcred: bool,
        backlog: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            kind,
            address,
            owner_credentials,
            passcred: AtomicBool::new(passcred),
            inner: Mutex::new(UnixListenerInner {
                backlog: backlog.clamp(1, MAX_UNIX_BACKLOG),
                pending: VecDeque::new(),
                closed: false,
                generation: 0,
            }),
            accept_notify: Arc::new(Notify::new()),
            space_notify: Arc::new(Notify::new()),
        })
    }

    fn set_backlog(&self, backlog: usize) {
        let mut guard = self.inner.lock();
        let prev = guard.backlog;
        let next = backlog.clamp(1, MAX_UNIX_BACKLOG);
        guard.backlog = next;
        drop(guard);
        if next > prev {
            self.space_notify.notify_all();
        }
    }

    fn has_pending(&self) -> bool {
        !self.inner.lock().pending.is_empty()
    }

    fn is_closed(&self) -> bool {
        self.inner.lock().closed
    }

    fn close(&self) {
        let drained: Vec<_> = {
            let mut guard = self.inner.lock();
            guard.closed = true;
            guard.generation = guard.generation.wrapping_add(1);
            guard.pending.drain(..).collect()
        };
        drop(drained);
        self.accept_notify.notify_all();
        self.space_notify.notify_all();
    }

    fn visit_inflight_sockets_and_gen(
        &self,
        targets: &mut Vec<SharedSocketArc<Net, File, Data, Watch>>,
    ) -> u64 {
        let (base_gen, pending_queues): (u64, Vec<_>) = {
            let guard = self.inner.lock();
            let queues = guard
                .pending
                .iter()
                .map(|p| Arc::clone(&p.server_end.read_queue))
                .collect();
            (guard.generation, queues)
        };
        let mut combined = base_gen;
        for q in pending_queues {
            let guard = q.lock();
            guard.visit_inflight_sockets(|target| {
                targets.push(Arc::clone(target));
            });
            combined = combined.wrapping_add(guard.generation);
        }
        combined
    }

    fn check_gc_gen(&self, expected: u64) -> bool {
        let (base_gen, pending_queues): (u64, Vec<_>) = {
            let guard = self.inner.lock();
            let queues = guard
                .pending
                .iter()
                .map(|p| Arc::clone(&p.server_end.read_queue))
                .collect();
            (guard.generation, queues)
        };
        let mut combined = base_gen;
        for q in pending_queues {
            combined = combined.wrapping_add(q.lock().generation);
        }
        combined == expected
    }

    fn drain_for_gc(
        &self,
        sockets: &mut Vec<SharedSocketArc<Net, File, Data, Watch>>,
        others: &mut Vec<FileDescriptor<File, Net, Data, Watch>>,
    ) {
        let drained: Vec<_> = {
            let mut guard = self.inner.lock();
            guard.generation = guard.generation.wrapping_add(1);
            guard.pending.drain(..).collect()
        };
        for pending in drained {
            pending
                .server_end
                .read_queue
                .lock()
                .drain_for_gc(sockets, others);
        }
    }
}

struct OwnedUnixListener<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    state: Arc<UnixListenerState<Net, File, Data, Watch>>,
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> Drop
    for OwnedUnixListener<Net, File, Data, Watch>
{
    fn drop(&mut self) {
        self.state.close();
    }
}

struct UnixDgramMessage<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher> {
    data: Bytes,
    ancillary: InflightAncillary<File, Net, Data, Watch>,
    sender_addr: Option<UnixAddress>,
}

struct UnixDgramInner<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher> {
    messages: VecDeque<UnixDgramMessage<File, Net, Data, Watch>>,
    queued_bytes: usize,
    inflight_fds: usize,
    closed: bool,
    generation: u64,
}

impl<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher>
    UnixDgramInner<File, Net, Data, Watch>
{
    fn has_room(&self, msg_bytes: usize, new_fds: usize) -> bool {
        !self.closed
            && self.messages.len() < MAX_UNIX_QUEUED_MESSAGES
            && self.inflight_fds.saturating_add(new_fds) <= MAX_UNIX_INFLIGHT_FDS
            && (self.messages.is_empty()
                || self.queued_bytes.saturating_add(msg_bytes) <= BYTE_CHANNEL_CAPACITY_BYTES)
    }

    fn visit_inflight_sockets(
        &self,
        mut visit: impl FnMut(&Arc<SharedSocket<Net, File, Data, Watch>>),
    ) {
        for msg in &self.messages {
            for desc in &msg.ancillary.rights {
                if let Some(arc) = desc.socket_arc() {
                    visit(arc);
                }
            }
        }
    }

    fn drain_for_gc(
        &mut self,
        sockets: &mut Vec<SharedSocketArc<Net, File, Data, Watch>>,
        others: &mut Vec<FileDescriptor<File, Net, Data, Watch>>,
    ) {
        self.queued_bytes = 0;
        self.inflight_fds = 0;
        self.generation = self.generation.wrapping_add(1);
        for msg in self.messages.drain(..) {
            msg.ancillary.disarm_into(sockets, others);
        }
    }
}

struct UnixDgramMailbox<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    inner: Mutex<UnixDgramInner<File, Net, Data, Watch>>,
    read_notify: Arc<Notify>,
    space_notify: Arc<Notify>,
    passcred: AtomicBool,
    owner_credentials: Mutex<UnixCredentials>,
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher>
    UnixDgramMailbox<Net, File, Data, Watch>
{
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(UnixDgramInner {
                messages: VecDeque::new(),
                queued_bytes: 0,
                inflight_fds: 0,
                closed: false,
                generation: 0,
            }),
            read_notify: Arc::new(Notify::new()),
            space_notify: Arc::new(Notify::new()),
            passcred: AtomicBool::new(false),
            owner_credentials: Mutex::new(UnixCredentials::default()),
        })
    }

    fn has_messages(&self) -> bool {
        !self.inner.lock().messages.is_empty()
    }

    fn is_writable(&self) -> bool {
        let guard = self.inner.lock();
        guard.closed || guard.has_room(0, 0)
    }

    fn close(&self) {
        let drained: Vec<_> = {
            let mut guard = self.inner.lock();
            guard.closed = true;
            guard.queued_bytes = 0;
            guard.inflight_fds = 0;
            guard.generation = guard.generation.wrapping_add(1);
            guard.messages.drain(..).collect()
        };
        drop(drained);
        self.read_notify.notify_all();
        self.space_notify.notify_all();
    }
}

struct OwnedUnixDgramMailbox<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    mailbox: Arc<UnixDgramMailbox<Net, File, Data, Watch>>,
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher>
    OwnedUnixDgramMailbox<Net, File, Data, Watch>
{
    fn new() -> Self {
        Self {
            mailbox: UnixDgramMailbox::new(),
        }
    }
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> Drop
    for OwnedUnixDgramMailbox<Net, File, Data, Watch>
{
    fn drop(&mut self) {
        self.mailbox.close();
    }
}

struct UnixDgramPeer<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    mailbox: Weak<UnixDgramMailbox<Net, File, Data, Watch>>,
    address: UnixAddress,
    peer_credentials: UnixCredentials,
}

enum UnixRegistryTarget<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    BoundOnly { kind: SocketKind },
    Listening(Weak<UnixListenerState<Net, File, Data, Watch>>),
    Datagram(Weak<UnixDgramMailbox<Net, File, Data, Watch>>),
}

enum UnixLookupResult<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    BoundOnly { kind: SocketKind },
    Listening(Arc<UnixListenerState<Net, File, Data, Watch>>),
    Datagram(Arc<UnixDgramMailbox<Net, File, Data, Watch>>),
}

struct UnixRegistryEntry<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    binding_id: u64,
    address: UnixAddress,
    target: UnixRegistryTarget<Net, File, Data, Watch>,
}

struct UnixRegistryInner<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    entries: BTreeMap<UnixSocketKey, UnixRegistryEntry<Net, File, Data, Watch>>,
    next_binding_id: u64,
    next_autobind: u32,
}

/// Container-scoped registry of bound pathname (`(dev, ino)`) and abstract-namespace
/// `AF_UNIX` sockets.
///
/// # Concurrency contract
///
/// Clones share one `Arc<Mutex<_>>`. Every registry operation acquires the
/// short `spin::Mutex` synchronously, never crosses an `.await`, and never
/// acquires any `Socket` or queue lock while held.
pub struct UnixSocketRegistry<
    Net: SocketNetwork,
    File: Clone = Infallible,
    Data: Clone = u64,
    Watch: InotifyWatcher = NoInotify,
> {
    inner: Arc<Mutex<UnixRegistryInner<Net, File, Data, Watch>>>,
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> Clone
    for UnixSocketRegistry<Net, File, Data, Watch>
{
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> Default
    for UnixSocketRegistry<Net, File, Data, Watch>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher>
    UnixSocketRegistry<Net, File, Data, Watch>
{
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(UnixRegistryInner {
                entries: BTreeMap::new(),
                next_binding_id: 1,
                next_autobind: 1,
            })),
        }
    }

    /// Number of currently bound entries (for diagnostics and tests).
    pub fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }

    /// Whether the registry holds no bound sockets.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().entries.is_empty()
    }

    fn register(
        &self,
        key: UnixSocketKey,
        address: UnixAddress,
        target: UnixRegistryTarget<Net, File, Data, Watch>,
    ) -> Result<SharedUnixBinding<Net, File, Data, Watch>, UnixBindError> {
        let mut guard = self.inner.lock();
        if guard.entries.contains_key(&key) {
            return Err(UnixBindError::AddressInUse);
        }
        let binding_id = guard.next_binding_id;
        guard.next_binding_id = guard.next_binding_id.wrapping_add(1).max(1);
        guard.entries.insert(
            key.clone(),
            UnixRegistryEntry {
                binding_id,
                address: address.clone(),
                target,
            },
        );
        Ok(Arc::new(OwnedUnixBinding {
            registry: self.clone(),
            key,
            address,
            binding_id,
        }))
    }

    fn register_autobind(
        &self,
        target: UnixRegistryTarget<Net, File, Data, Watch>,
    ) -> Result<SharedUnixBinding<Net, File, Data, Watch>, UnixBindError> {
        let mut guard = self.inner.lock();
        for _ in 0..UNIX_AUTOBIND_MODULUS {
            let slot = guard.next_autobind;
            guard.next_autobind = (slot + 1) % UNIX_AUTOBIND_MODULUS;
            if slot == 0 {
                continue;
            }
            let name = format!("{slot:05x}").into_bytes();
            let key = UnixSocketKey::Abstract(name.clone());
            if !guard.entries.contains_key(&key) {
                let binding_id = guard.next_binding_id;
                guard.next_binding_id = guard.next_binding_id.wrapping_add(1).max(1);
                let address = UnixAddress::Abstract(name);
                guard.entries.insert(
                    key.clone(),
                    UnixRegistryEntry {
                        binding_id,
                        address: address.clone(),
                        target,
                    },
                );
                return Ok(Arc::new(OwnedUnixBinding {
                    registry: self.clone(),
                    key,
                    address,
                    binding_id,
                }));
            }
        }
        Err(UnixBindError::Exhausted)
    }

    fn set_listener(
        &self,
        key: &UnixSocketKey,
        binding_id: u64,
        listener: Weak<UnixListenerState<Net, File, Data, Watch>>,
    ) {
        let mut guard = self.inner.lock();
        if let Some(entry) = guard.entries.get_mut(key)
            && entry.binding_id == binding_id
        {
            entry.target = UnixRegistryTarget::Listening(listener);
        }
    }

    fn lookup(
        &self,
        key: &UnixSocketKey,
    ) -> Option<(UnixAddress, UnixLookupResult<Net, File, Data, Watch>)> {
        let guard = self.inner.lock();
        let entry = guard.entries.get(key)?;
        let result = match &entry.target {
            UnixRegistryTarget::BoundOnly { kind } => {
                Some(UnixLookupResult::BoundOnly { kind: *kind })
            }
            UnixRegistryTarget::Listening(weak) => weak.upgrade().map(UnixLookupResult::Listening),
            UnixRegistryTarget::Datagram(weak) => weak.upgrade().map(UnixLookupResult::Datagram),
        }?;
        Some((entry.address.clone(), result))
    }

    fn unregister(&self, key: &UnixSocketKey, binding_id: u64) {
        let mut guard = self.inner.lock();
        if guard
            .entries
            .get(key)
            .is_some_and(|entry| entry.binding_id == binding_id)
        {
            guard.entries.remove(key);
        }
    }
}

type SharedUnixBinding<Net, File, Data, Watch> = Arc<OwnedUnixBinding<Net, File, Data, Watch>>;

struct OwnedUnixBinding<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    registry: UnixSocketRegistry<Net, File, Data, Watch>,
    key: UnixSocketKey,
    address: UnixAddress,
    binding_id: u64,
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> Drop
    for OwnedUnixBinding<Net, File, Data, Watch>
{
    fn drop(&mut self) {
        self.registry.unregister(&self.key, self.binding_id);
    }
}

enum UnixSocketState<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    Unbound {
        options: SocketOptions,
    },
    Bound {
        binding: Arc<OwnedUnixBinding<Net, File, Data, Watch>>,
        options: SocketOptions,
    },
    Listening {
        listener: Arc<OwnedUnixListener<Net, File, Data, Watch>>,
        binding: Arc<OwnedUnixBinding<Net, File, Data, Watch>>,
        options: SocketOptions,
    },
    Connected {
        end: Arc<UnixPairEnd<Net, File, Data, Watch>>,
        _local_binding: Option<SharedUnixBinding<Net, File, Data, Watch>>,
        local_addr: Option<UnixAddress>,
        peer_addr: Option<UnixAddress>,
        options: SocketOptions,
    },
    Dgram {
        mailbox: Arc<OwnedUnixDgramMailbox<Net, File, Data, Watch>>,
        local_binding: Option<Arc<OwnedUnixBinding<Net, File, Data, Watch>>>,
        peer: Option<UnixDgramPeer<Net, File, Data, Watch>>,
        options: SocketOptions,
    },
    Bridge {
        stream: Arc<OwnedUnixBridge<Net>>,
        local_binding: Option<Arc<OwnedUnixBinding<Net, File, Data, Watch>>>,
        peer_path: String,
        peer_credentials: UnixCredentials,
        options: SocketOptions,
    },
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher>
    UnixSocketState<Net, File, Data, Watch>
{
    fn options(&self) -> &SocketOptions {
        match self {
            Self::Unbound { options }
            | Self::Bound { options, .. }
            | Self::Listening { options, .. }
            | Self::Connected { options, .. }
            | Self::Dgram { options, .. }
            | Self::Bridge { options, .. } => options,
        }
    }

    fn options_mut(&mut self) -> &mut SocketOptions {
        match self {
            Self::Unbound { options }
            | Self::Bound { options, .. }
            | Self::Listening { options, .. }
            | Self::Connected { options, .. }
            | Self::Dgram { options, .. }
            | Self::Bridge { options, .. } => options,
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
) {
    let mut worklist: VecDeque<SharedSocketArc<Net, File, Data, Watch>> = VecDeque::new();
    worklist.push_back(initial_root);

    while let Some(root) = worklist.pop_front() {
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
            let gen_val = nodes[scan].visit_inflight_sockets_and_gen(&mut targets);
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
            let local_refs = 1usize;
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
            let local_refs = 1usize;
            let gen_ok = nodes[i].check_gc_gen(gens[i]);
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
            nodes[i].drain_inflight_for_gc(&mut drained_sockets, &mut drained_others);
        }
        drop(drained_others);
        drop(nodes);

        // If any live downstream socket lost its last external ref concurrently
        // while we drained dead queues, sweep it iteratively without recursion.
        for sock in drained_sockets {
            let inflight = sock.inflight_count.load(Ordering::Acquire);
            if inflight > 0 && Arc::strong_count(&sock).saturating_sub(1) == inflight {
                worklist.push_back(sock);
            }
        }
    }
}

enum SocketBody<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> {
    Tcp(Mutex<TcpSocket<Net>>),
    Udp(Mutex<UdpSocket<Net>>),
    Pair {
        end: Arc<UnixPairEnd<Net, File, Data, Watch>>,
        options: Mutex<SocketOptions>,
    },
    Netlink(Mutex<NetlinkSocket>),
    Packet(Mutex<PacketSocket<Net>>),
    Icmp(Mutex<IcmpSocket<Net>>),
    Vsock(Mutex<VsockSocket<Net>>),
    Unix(Mutex<UnixSocketState<Net, File, Data, Watch>>),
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

    fn visit_inflight_sockets_and_gen(
        &self,
        targets: &mut Vec<SharedSocketArc<Net, File, Data, Watch>>,
    ) -> u64 {
        match &self.body {
            SocketBody::Pair { end, .. } => {
                let guard = end.read_queue.lock();
                guard.visit_inflight_sockets(|target| {
                    targets.push(Arc::clone(target));
                });
                guard.generation
            }
            SocketBody::Unix(unix) => {
                enum UnixGcTarget<
                    Net: SocketNetwork,
                    File: Clone,
                    Data: Clone,
                    Watch: InotifyWatcher,
                > {
                    Pair(Arc<Mutex<PairQueue<File, Net, Data, Watch>>>),
                    Dgram(Arc<UnixDgramMailbox<Net, File, Data, Watch>>),
                    Listener(Arc<UnixListenerState<Net, File, Data, Watch>>),
                    None,
                }
                let handle = match &*unix.lock() {
                    UnixSocketState::Connected { end, .. } => {
                        UnixGcTarget::Pair(Arc::clone(&end.read_queue))
                    }
                    UnixSocketState::Dgram { mailbox, .. } => {
                        UnixGcTarget::Dgram(Arc::clone(&mailbox.mailbox))
                    }
                    UnixSocketState::Listening { listener, .. } => {
                        UnixGcTarget::Listener(Arc::clone(&listener.state))
                    }
                    _ => UnixGcTarget::None,
                };
                match handle {
                    UnixGcTarget::Pair(queue) => {
                        let guard = queue.lock();
                        guard.visit_inflight_sockets(|target| {
                            targets.push(Arc::clone(target));
                        });
                        guard.generation
                    }
                    UnixGcTarget::Dgram(mailbox) => {
                        let guard = mailbox.inner.lock();
                        guard.visit_inflight_sockets(|target| {
                            targets.push(Arc::clone(target));
                        });
                        guard.generation
                    }
                    UnixGcTarget::Listener(listener) => {
                        listener.visit_inflight_sockets_and_gen(targets)
                    }
                    UnixGcTarget::None => 0,
                }
            }
            _ => 0,
        }
    }

    fn check_gc_gen(&self, expected: u64) -> bool {
        match &self.body {
            SocketBody::Pair { end, .. } => end.read_queue.lock().generation == expected,
            SocketBody::Unix(unix) => {
                let (pair_q, dgram_m, listener_s) = match &*unix.lock() {
                    UnixSocketState::Connected { end, .. } => {
                        (Some(Arc::clone(&end.read_queue)), None, None)
                    }
                    UnixSocketState::Dgram { mailbox, .. } => {
                        (None, Some(Arc::clone(&mailbox.mailbox)), None)
                    }
                    UnixSocketState::Listening { listener, .. } => {
                        (None, None, Some(Arc::clone(&listener.state)))
                    }
                    _ => (None, None, None),
                };
                if let Some(q) = pair_q {
                    q.lock().generation == expected
                } else if let Some(m) = dgram_m {
                    m.inner.lock().generation == expected
                } else if let Some(l) = listener_s {
                    l.check_gc_gen(expected)
                } else {
                    true
                }
            }
            _ => true,
        }
    }

    fn drain_inflight_for_gc(
        &self,
        sockets: &mut Vec<SharedSocketArc<Net, File, Data, Watch>>,
        others: &mut Vec<FileDescriptor<File, Net, Data, Watch>>,
    ) {
        match &self.body {
            SocketBody::Pair { end, .. } => {
                end.read_queue.lock().drain_for_gc(sockets, others);
            }
            SocketBody::Unix(unix) => {
                let (pair_q, dgram_m, listener_s) = match &*unix.lock() {
                    UnixSocketState::Connected { end, .. } => {
                        (Some(Arc::clone(&end.read_queue)), None, None)
                    }
                    UnixSocketState::Dgram { mailbox, .. } => {
                        (None, Some(Arc::clone(&mailbox.mailbox)), None)
                    }
                    UnixSocketState::Listening { listener, .. } => {
                        (None, None, Some(Arc::clone(&listener.state)))
                    }
                    _ => (None, None, None),
                };
                if let Some(q) = pair_q {
                    q.lock().drain_for_gc(sockets, others);
                } else if let Some(m) = dgram_m {
                    m.inner.lock().drain_for_gc(sockets, others);
                } else if let Some(l) = listener_s {
                    l.drain_for_gc(sockets, others);
                }
            }
            _ => {}
        }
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
///   `is_pair`, `is_unix`, `is_nonblocking`, `set_nonblocking`,
///   `take_pending_error`, `set_pending_error`, `is_shutdown_read`,
///   `mark_shutdown_read`, `is_shutdown_write`, `mark_shutdown_write`).
/// - **Synchronous `spin::Mutex`** (short critical section, never held across
///   `.await`, never nesting two queue locks): state and option reads/transitions
///   (`tcp_state`, `udp_state`, `with_tcp_mut`, `with_udp_mut`, `options`,
///   `set_flag`, `set_size`, `set_time`, `handle`, `family`, `pair_read_probe`,
///   `pair_queue`, `unix_bind`, `unix_listen`, and `carry` updates).
/// - **Async [`helios_sync::RawMutex`]**: `recv_pair` / `recv_pair_with_ancillary`
///   serialize concurrent socket-pair readers across duplicates (`try_lock` when
///   non-blocking, `lock().await` when blocking) and acquire spin locks only
///   synchronously before and after `.await`.
pub struct Socket<
    Net: SocketNetwork,
    File: Clone = Infallible,
    Data: Clone = u64,
    Watch: InotifyWatcher = NoInotify,
>(Option<Arc<SharedSocket<Net, File, Data, Watch>>>);

// SAFETY: `Socket` owns an `Option<Arc<SharedSocket<Net, File, Data, Watch>>>`.
// Every field of `SharedSocket` is `Send + Sync` when `Net: SocketNetwork`,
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
        Self(Some(Arc::clone(self.shared())))
    }
}

impl<Net: SocketNetwork, File: Clone, Data: Clone, Watch: InotifyWatcher> Drop
    for Socket<Net, File, Data, Watch>
{
    fn drop(&mut self) {
        if let Some(inner) = self.0.take() {
            let inflight = inner.inflight_count.load(Ordering::Acquire);
            if inflight > 0 && Arc::strong_count(&inner).saturating_sub(1) == inflight {
                collect_unreachable_cycles(inner);
            }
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
    fn from_shared(shared: Arc<SharedSocket<Net, File, Data, Watch>>) -> Self {
        Self(Some(shared))
    }

    fn shared(&self) -> &Arc<SharedSocket<Net, File, Data, Watch>> {
        self.0.as_ref().expect("live socket")
    }

    fn into_raw_arc(mut self) -> Arc<SharedSocket<Net, File, Data, Watch>> {
        self.0.take().expect("live socket")
    }

    fn pair_end(&self) -> Option<Arc<UnixPairEnd<Net, File, Data, Watch>>> {
        match &self.shared().body {
            SocketBody::Pair { end, .. } => Some(Arc::clone(end)),
            SocketBody::Unix(unix) => match &*unix.lock() {
                UnixSocketState::Connected { end, .. } => Some(Arc::clone(end)),
                _ => None,
            },
            _ => None,
        }
    }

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
        Self::from_shared(SharedSocket::new(
            SocketKind::Stream,
            Some(TransportProtocol::Tcp),
            SocketBody::Tcp(Mutex::new(tcp)),
        ))
    }

    /// Wraps an existing UDP socket state in a shared open description.
    pub fn from_udp(udp: UdpSocket<Net>) -> Self {
        Self::from_shared(SharedSocket::new(
            SocketKind::Datagram,
            Some(TransportProtocol::Udp),
            SocketBody::Udp(Mutex::new(udp)),
        ))
    }

    /// An unbound Unix-domain socket (`socket(AF_UNIX, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET, 0)`).
    pub fn unix_unbound(kind: SocketKind) -> Self {
        let state = if kind == SocketKind::Datagram {
            UnixSocketState::Dgram {
                mailbox: Arc::new(OwnedUnixDgramMailbox::new()),
                local_binding: None,
                peer: None,
                options: SocketOptions::for_network::<Net>(),
            }
        } else {
            UnixSocketState::Unbound {
                options: SocketOptions::for_network::<Net>(),
            }
        };
        Self::from_shared(SharedSocket::new(
            kind,
            None,
            SocketBody::Unix(Mutex::new(state)),
        ))
    }

    /// Whether this socket is any `AF_UNIX` socket (anonymous pair or named/abstract).
    pub fn is_unix(&self) -> bool {
        matches!(
            self.shared().body,
            SocketBody::Pair { .. } | SocketBody::Unix(_)
        )
    }

    /// Whether this socket is a `SocketBody::Unix` socket (created via `socket(AF_UNIX, ...)`).
    pub fn is_unix_domain(&self) -> bool {
        matches!(self.shared().body, SocketBody::Unix(_))
    }

    /// Whether this socket is an unbound `AF_UNIX` stream/seqpacket socket.
    pub fn is_unix_unbound(&self) -> bool {
        match &self.shared().body {
            SocketBody::Unix(unix) => matches!(&*unix.lock(), UnixSocketState::Unbound { .. }),
            _ => false,
        }
    }

    /// Whether this socket already holds a bound local `AF_UNIX` address or is
    /// already connected/listening.
    pub fn is_unix_bound_or_connected(&self) -> bool {
        match &self.shared().body {
            SocketBody::Pair { .. } => true,
            SocketBody::Unix(unix) => match &*unix.lock() {
                UnixSocketState::Unbound { .. } => false,
                UnixSocketState::Dgram { local_binding, .. } => local_binding.is_some(),
                UnixSocketState::Bound { .. }
                | UnixSocketState::Listening { .. }
                | UnixSocketState::Connected { .. }
                | UnixSocketState::Bridge { .. } => true,
            },
            _ => false,
        }
    }

    /// Whether this socket is a listening `AF_UNIX` stream/seqpacket socket.
    pub fn is_unix_listening(&self) -> bool {
        match &self.shared().body {
            SocketBody::Unix(unix) => matches!(&*unix.lock(), UnixSocketState::Listening { .. }),
            _ => false,
        }
    }

    /// Whether this socket is a `SOCK_DGRAM` `AF_UNIX` socket created via `socket(AF_UNIX, SOCK_DGRAM, 0)`.
    pub fn is_unix_dgram(&self) -> bool {
        match &self.shared().body {
            SocketBody::Unix(unix) => matches!(&*unix.lock(), UnixSocketState::Dgram { .. }),
            _ => false,
        }
    }

    /// Whether this socket is connected to a cross-ABI `AF_UNIX` bridge.
    pub fn is_unix_bridge(&self) -> bool {
        match &self.shared().body {
            SocketBody::Unix(unix) => matches!(&*unix.lock(), UnixSocketState::Bridge { .. }),
            _ => false,
        }
    }

    /// Whether this socket has a connected `UnixPair` transport (either a
    /// `socketpair` or a connected/accepted named `AF_UNIX` stream/seqpacket socket).
    pub fn has_pair_transport(&self) -> bool {
        match &self.shared().body {
            SocketBody::Pair { .. } => true,
            SocketBody::Unix(unix) => matches!(&*unix.lock(), UnixSocketState::Connected { .. }),
            _ => false,
        }
    }

    /// Returns the connected cross-ABI bridge handle if this socket is in
    /// the bridge state.
    pub fn unix_bridge_stream(&self) -> Option<Arc<OwnedUnixBridge<Net>>> {
        match &self.shared().body {
            SocketBody::Unix(unix) => match &*unix.lock() {
                UnixSocketState::Bridge { stream, .. } => Some(Arc::clone(stream)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Bound local `AF_UNIX` address for `getsockname`, or `None` if unbound / unnamed pair.
    pub fn unix_local_address(&self) -> Option<UnixAddress> {
        match &self.shared().body {
            SocketBody::Unix(unix) => match &*unix.lock() {
                UnixSocketState::Bound { binding, .. }
                | UnixSocketState::Listening { binding, .. } => Some(binding.address.clone()),
                UnixSocketState::Connected { local_addr, .. } => local_addr.clone(),
                UnixSocketState::Dgram { local_binding, .. }
                | UnixSocketState::Bridge { local_binding, .. } => {
                    local_binding.as_ref().map(|b| b.address.clone())
                }
                UnixSocketState::Unbound { .. } => None,
            },
            _ => None,
        }
    }

    /// Connected peer `AF_UNIX` address for `getpeername`.
    ///
    /// Returns `None` when not connected (`ENOTCONN`), `Some(None)` when
    /// connected to an unnamed peer (socketpair or unbound client), and
    /// `Some(Some(addr))` when the peer has a bound address.
    pub fn unix_peer_address(&self) -> Option<Option<UnixAddress>> {
        match &self.shared().body {
            SocketBody::Pair { .. } => Some(None),
            SocketBody::Unix(unix) => match &*unix.lock() {
                UnixSocketState::Connected { peer_addr, .. } => Some(peer_addr.clone()),
                UnixSocketState::Bridge { peer_path, .. } => {
                    Some(Some(UnixAddress::Pathname(peer_path.as_bytes().to_vec())))
                }
                UnixSocketState::Dgram {
                    peer: Some(peer), ..
                } => Some(Some(peer.address.clone())),
                UnixSocketState::Unbound { .. }
                | UnixSocketState::Bound { .. }
                | UnixSocketState::Listening { .. }
                | UnixSocketState::Dgram { peer: None, .. } => None,
            },
            _ => None,
        }
    }

    /// Peer credentials for `SO_PEERCRED` on an `AF_UNIX` pair, connected
    /// stream/seqpacket socket, connected datagram socket, or cross-ABI bridge.
    pub fn unix_peer_credentials(&self) -> Option<UnixCredentials> {
        match &self.shared().body {
            SocketBody::Pair { end, .. } => Some(end.peer_credentials),
            SocketBody::Unix(unix) => match &*unix.lock() {
                UnixSocketState::Connected { end, .. } => Some(end.peer_credentials),
                UnixSocketState::Bridge {
                    peer_credentials, ..
                } => Some(*peer_credentials),
                UnixSocketState::Dgram {
                    peer: Some(peer), ..
                } => Some(peer.peer_credentials),
                _ => None,
            },
            _ => None,
        }
    }

    /// Binds an unbound `AF_UNIX` socket to `key` and `address` in `registry`.
    pub fn unix_bind(
        &self,
        registry: &UnixSocketRegistry<Net, File, Data, Watch>,
        key: UnixSocketKey,
        address: UnixAddress,
        creds: UnixCredentials,
    ) -> Result<(), UnixBindError> {
        let SocketBody::Unix(unix) = &self.shared().body else {
            return Err(UnixBindError::AlreadyBound);
        };
        let mut guard = unix.lock();
        match &mut *guard {
            UnixSocketState::Unbound { options } => {
                let options = *options;
                let binding = registry.register(
                    key,
                    address,
                    UnixRegistryTarget::BoundOnly { kind: self.kind() },
                )?;
                *guard = UnixSocketState::Bound { binding, options };
                Ok(())
            }
            UnixSocketState::Dgram {
                mailbox,
                local_binding,
                ..
            } => {
                if local_binding.is_some() {
                    return Err(UnixBindError::AlreadyBound);
                }
                *mailbox.mailbox.owner_credentials.lock() = creds;
                let binding = registry.register(
                    key,
                    address,
                    UnixRegistryTarget::Datagram(Arc::downgrade(&mailbox.mailbox)),
                )?;
                *local_binding = Some(binding);
                Ok(())
            }
            _ => Err(UnixBindError::AlreadyBound),
        }
    }

    /// Binds an unbound `AF_UNIX` socket to a freshly allocated 5-hex-digit
    /// abstract-namespace address (`\0xxxxx`, Linux `addrlen == 2` autobind).
    pub fn unix_autobind(
        &self,
        registry: &UnixSocketRegistry<Net, File, Data, Watch>,
        creds: UnixCredentials,
    ) -> Result<UnixAddress, UnixBindError> {
        let SocketBody::Unix(unix) = &self.shared().body else {
            return Err(UnixBindError::AlreadyBound);
        };
        let mut guard = unix.lock();
        match &mut *guard {
            UnixSocketState::Unbound { options } => {
                let options = *options;
                let binding = registry
                    .register_autobind(UnixRegistryTarget::BoundOnly { kind: self.kind() })?;
                let address = binding.address.clone();
                *guard = UnixSocketState::Bound { binding, options };
                Ok(address)
            }
            UnixSocketState::Dgram {
                mailbox,
                local_binding,
                ..
            } => {
                if local_binding.is_some() {
                    return Err(UnixBindError::AlreadyBound);
                }
                *mailbox.mailbox.owner_credentials.lock() = creds;
                let binding = registry.register_autobind(UnixRegistryTarget::Datagram(
                    Arc::downgrade(&mailbox.mailbox),
                ))?;
                let address = binding.address.clone();
                *local_binding = Some(binding);
                Ok(address)
            }
            _ => Err(UnixBindError::AlreadyBound),
        }
    }

    /// Transitions a bound `SOCK_STREAM` / `SOCK_SEQPACKET` `AF_UNIX` socket
    /// to listening state (or updates backlog if already listening).
    pub fn unix_listen(
        &self,
        backlog: usize,
        creds: UnixCredentials,
    ) -> Result<(), UnixListenError> {
        if self.is_pair() {
            return Err(if self.kind() == SocketKind::Datagram {
                UnixListenError::UnsupportedKind
            } else {
                UnixListenError::AlreadyConnected
            });
        }
        let SocketBody::Unix(unix) = &self.shared().body else {
            return Err(UnixListenError::NotUnix);
        };
        let mut guard = unix.lock();
        match &mut *guard {
            UnixSocketState::Dgram { .. } => Err(UnixListenError::UnsupportedKind),
            UnixSocketState::Unbound { .. } => Err(UnixListenError::NotBound),
            UnixSocketState::Connected { .. } | UnixSocketState::Bridge { .. } => {
                Err(UnixListenError::AlreadyConnected)
            }
            UnixSocketState::Listening { listener, .. } => {
                listener.state.set_backlog(backlog);
                Ok(())
            }
            UnixSocketState::Bound { binding, options } => {
                let binding = Arc::clone(binding);
                let options = *options;
                let state = UnixListenerState::new(
                    self.kind(),
                    binding.address.clone(),
                    creds,
                    options.flag(SocketFlag::PassCred),
                    backlog,
                );
                binding.registry.set_listener(
                    &binding.key,
                    binding.binding_id,
                    Arc::downgrade(&state),
                );
                let listener = Arc::new(OwnedUnixListener { state });
                *guard = UnixSocketState::Listening {
                    listener,
                    binding,
                    options,
                };
                Ok(())
            }
        }
    }

    /// Accepts one pending connection on a listening `AF_UNIX` socket.
    pub async fn unix_accept(
        &self,
        nonblocking: bool,
    ) -> Result<UnixAccepted<Net, File, Data, Watch>, UnixAcceptError> {
        if self.kind() == SocketKind::Datagram {
            return Err(UnixAcceptError::UnsupportedKind);
        }
        let SocketBody::Unix(unix) = &self.shared().body else {
            return Err(UnixAcceptError::NotListening);
        };
        let listener = {
            let guard = unix.lock();
            match &*guard {
                UnixSocketState::Listening { listener, .. } => Arc::clone(&listener.state),
                _ => return Err(UnixAcceptError::NotListening),
            }
        };
        loop {
            let mut waiter = listener.accept_notify.waiter();
            let popped = {
                let mut guard = listener.inner.lock();
                if let Some(pending) = guard.pending.pop_front() {
                    guard.generation = guard.generation.wrapping_add(1);
                    Ok(Some(pending))
                } else if guard.closed || self.is_shutdown_read() {
                    Err(UnixAcceptError::Shutdown)
                } else {
                    Ok(None)
                }
            }?;
            if let Some(pending) = popped {
                listener.space_notify.notify_one();
                let mut options = self.options();
                options.set_flag(
                    SocketFlag::PassCred,
                    pending.server_end.local_passcred.load(Ordering::Acquire),
                );
                let peer_addr = pending.client_addr.clone();
                let accepted = Self::from_shared(SharedSocket::new(
                    listener.kind,
                    None,
                    SocketBody::Unix(Mutex::new(UnixSocketState::Connected {
                        end: pending.server_end,
                        _local_binding: None,
                        local_addr: Some(listener.address.clone()),
                        peer_addr: pending.client_addr,
                        options,
                    })),
                ));
                return Ok(UnixAccepted {
                    socket: accepted,
                    peer_addr,
                });
            }
            if nonblocking {
                return Err(UnixAcceptError::WouldBlock);
            }
            core::future::poll_fn(|cx| listener.accept_notify.poll_notified(cx, &mut waiter)).await;
        }
    }

    /// Transitions an unbound/bound `AF_UNIX` stream socket to a cross-ABI
    /// bridge connection.
    pub fn unix_connect_bridge(
        &self,
        stream: Arc<OwnedUnixBridge<Net>>,
        peer_path: String,
        peer_credentials: UnixCredentials,
    ) -> Result<(), UnixConnectError> {
        let SocketBody::Unix(unix) = &self.shared().body else {
            return Err(UnixConnectError::InvalidState);
        };
        let mut guard = unix.lock();
        match &*guard {
            UnixSocketState::Unbound { options } => {
                let options = *options;
                *guard = UnixSocketState::Bridge {
                    stream,
                    local_binding: None,
                    peer_path,
                    peer_credentials,
                    options,
                };
                Ok(())
            }
            UnixSocketState::Bound { binding, options } => {
                let binding = Arc::clone(binding);
                let options = *options;
                *guard = UnixSocketState::Bridge {
                    stream,
                    local_binding: Some(binding),
                    peer_path,
                    peer_credentials,
                    options,
                };
                Ok(())
            }
            UnixSocketState::Connected { .. } | UnixSocketState::Bridge { .. } => {
                Err(UnixConnectError::AlreadyConnected)
            }
            UnixSocketState::Listening { .. } | UnixSocketState::Dgram { .. } => {
                Err(UnixConnectError::InvalidState)
            }
        }
    }

    /// Dissolves a `SOCK_DGRAM` `AF_UNIX` socket's default peer (`connect(AF_UNSPEC)`).
    pub fn unix_dgram_disconnect(&self) -> bool {
        let SocketBody::Unix(unix) = &self.shared().body else {
            return false;
        };
        let mut guard = unix.lock();
        if let UnixSocketState::Dgram { peer, .. } = &mut *guard {
            *peer = None;
            true
        } else {
            false
        }
    }

    /// Connects an `AF_UNIX` socket (`SOCK_STREAM`, `SOCK_SEQPACKET`, or
    /// `SOCK_DGRAM`) to `key` in `registry`.
    pub async fn unix_connect(
        &self,
        registry: &UnixSocketRegistry<Net, File, Data, Watch>,
        key: &UnixSocketKey,
        creds: UnixCredentials,
        nonblocking: bool,
    ) -> Result<(), UnixConnectError> {
        if self.is_pair() {
            return Err(UnixConnectError::AlreadyConnected);
        }
        let SocketBody::Unix(unix) = &self.shared().body else {
            return Err(UnixConnectError::InvalidState);
        };

        if self.kind() == SocketKind::Datagram {
            let Some((peer_addr, found)) = registry.lookup(key) else {
                return Err(UnixConnectError::Refused);
            };
            let UnixLookupResult::Datagram(mailbox) = found else {
                return Err(UnixConnectError::WrongType);
            };
            let peer_credentials = *mailbox.owner_credentials.lock();
            let mut guard = unix.lock();
            let UnixSocketState::Dgram { peer, .. } = &mut *guard else {
                return Err(UnixConnectError::InvalidState);
            };
            *peer = Some(UnixDgramPeer {
                mailbox: Arc::downgrade(&mailbox),
                address: peer_addr,
                peer_credentials,
            });
            return Ok(());
        }

        // Stream / SeqPacket: inspect initial client state before looking up target.
        let (client_passcred, client_addr) = {
            let guard = unix.lock();
            match &*guard {
                UnixSocketState::Unbound { options } => (options.flag(SocketFlag::PassCred), None),
                UnixSocketState::Bound { binding, options } => (
                    options.flag(SocketFlag::PassCred),
                    Some(binding.address.clone()),
                ),
                UnixSocketState::Connected { .. } | UnixSocketState::Bridge { .. } => {
                    return Err(UnixConnectError::AlreadyConnected);
                }
                UnixSocketState::Listening { .. } | UnixSocketState::Dgram { .. } => {
                    return Err(UnixConnectError::InvalidState);
                }
            }
        };

        let Some((peer_addr, found)) = registry.lookup(key) else {
            return Err(UnixConnectError::Refused);
        };
        let listener = match found {
            UnixLookupResult::Listening(listener) => {
                if listener.kind != self.kind() {
                    return Err(UnixConnectError::WrongType);
                }
                listener
            }
            UnixLookupResult::BoundOnly { kind } => {
                return Err(if kind != self.kind() {
                    UnixConnectError::WrongType
                } else {
                    UnixConnectError::Refused
                });
            }
            UnixLookupResult::Datagram(_) => return Err(UnixConnectError::WrongType),
        };

        let client_end = loop {
            let mut waiter = listener.space_notify.waiter();
            let enqueued = {
                let mut guard = listener.inner.lock();
                if guard.closed {
                    return Err(UnixConnectError::Refused);
                }
                if guard.pending.len() < guard.backlog {
                    let (client_end, server_end) = make_pair_ends(
                        self.kind(),
                        listener.owner_credentials,
                        creds,
                        client_passcred,
                        listener.passcred.load(Ordering::Acquire),
                    );
                    guard.pending.push_back(PendingUnixConnection {
                        server_end,
                        client_addr: client_addr.clone(),
                    });
                    guard.generation = guard.generation.wrapping_add(1);
                    Some(client_end)
                } else {
                    None
                }
            };
            if let Some(client_end) = enqueued {
                listener.accept_notify.notify_all();
                break client_end;
            }
            if nonblocking {
                return Err(UnixConnectError::WouldBlock);
            }
            core::future::poll_fn(|cx| listener.space_notify.poll_notified(cx, &mut waiter)).await;
        };

        let mut guard = unix.lock();
        match &*guard {
            UnixSocketState::Unbound { options } => {
                let options = *options;
                client_end
                    .local_passcred
                    .store(options.flag(SocketFlag::PassCred), Ordering::Release);
                *guard = UnixSocketState::Connected {
                    end: client_end,
                    _local_binding: None,
                    local_addr: None,
                    peer_addr: Some(peer_addr),
                    options,
                };
                Ok(())
            }
            UnixSocketState::Bound { binding, options } => {
                let binding = Arc::clone(binding);
                let local_addr = Some(binding.address.clone());
                let options = *options;
                client_end
                    .local_passcred
                    .store(options.flag(SocketFlag::PassCred), Ordering::Release);
                *guard = UnixSocketState::Connected {
                    end: client_end,
                    _local_binding: Some(binding),
                    local_addr,
                    peer_addr: Some(peer_addr),
                    options,
                };
                Ok(())
            }
            UnixSocketState::Connected { .. } | UnixSocketState::Bridge { .. } => {
                Err(UnixConnectError::AlreadyConnected)
            }
            UnixSocketState::Listening { .. } | UnixSocketState::Dgram { .. } => {
                Err(UnixConnectError::InvalidState)
            }
        }
    }

    /// Sends one datagram with optional ancillary data from a `SOCK_DGRAM`
    /// `AF_UNIX` socket to either an explicit registry `dest_key` or the
    /// socket's connected default peer.
    pub async fn send_unix_dgram(
        &self,
        registry: Option<&UnixSocketRegistry<Net, File, Data, Watch>>,
        dest_key: Option<&UnixSocketKey>,
        data: Vec<u8>,
        mut ancillary: UnixAncillary<File, Net, Data, Watch>,
        sender_creds: UnixCredentials,
        nonblocking: bool,
    ) -> Result<usize, UnixDgramSendError> {
        if ancillary.rights.len() > SCM_MAX_FD {
            return Err(UnixDgramSendError::TooManyRights);
        }
        let len = data.len();
        if len > BYTE_CHANNEL_CAPACITY_BYTES {
            return Err(UnixDgramSendError::MessageTooLarge);
        }
        let new_fds = ancillary.rights.len();

        let SocketBody::Unix(unix) = &self.shared().body else {
            return Err(UnixDgramSendError::NotDgram);
        };
        let (sender_addr, local_passcred, connected_target) = {
            let guard = unix.lock();
            let UnixSocketState::Dgram {
                local_binding,
                peer,
                options,
                ..
            } = &*guard
            else {
                return Err(UnixDgramSendError::NotDgram);
            };
            if dest_key.is_some() && peer.is_some() {
                return Err(UnixDgramSendError::AlreadyConnected);
            }
            let connected_target = if dest_key.is_none() {
                let Some(peer) = peer.as_ref() else {
                    return Err(UnixDgramSendError::NotConnected);
                };
                let Some(target) = peer.mailbox.upgrade() else {
                    return Err(UnixDgramSendError::Refused);
                };
                Some(target)
            } else {
                None
            };
            (
                local_binding.as_ref().map(|b| b.address.clone()),
                options.flag(SocketFlag::PassCred),
                connected_target,
            )
        };

        let target_mailbox = if let Some(target) = connected_target {
            target
        } else {
            let key = dest_key.expect("dest_key present when not using connected peer");
            let Some(reg) = registry else {
                return Err(UnixDgramSendError::Refused);
            };
            match reg.lookup(key) {
                Some((_, UnixLookupResult::Datagram(mailbox))) => mailbox,
                Some((_, UnixLookupResult::Listening(_) | UnixLookupResult::BoundOnly { .. })) => {
                    return Err(UnixDgramSendError::WrongType);
                }
                None => return Err(UnixDgramSendError::Refused),
            }
        };

        if ancillary.creds.is_none()
            && (local_passcred || target_mailbox.passcred.load(Ordering::Acquire))
        {
            ancillary.creds = Some(sender_creds);
        }

        let bytes = Bytes::from(data);
        let mut pending = Some((bytes, ancillary, sender_addr));
        loop {
            let mut waiter = target_mailbox.space_notify.waiter();
            let delivered = {
                let mut guard = target_mailbox.inner.lock();
                if guard.closed {
                    return Err(UnixDgramSendError::Refused);
                }
                if guard.has_room(len, new_fds) {
                    let (bytes, anc, src_addr) =
                        pending.take().expect("pending datagram present once");
                    let inflight = InflightAncillary::from_passed(anc);
                    guard.messages.push_back(UnixDgramMessage {
                        data: bytes,
                        ancillary: inflight,
                        sender_addr: src_addr,
                    });
                    guard.queued_bytes = guard.queued_bytes.saturating_add(len);
                    guard.inflight_fds = guard.inflight_fds.saturating_add(new_fds);
                    guard.generation = guard.generation.wrapping_add(1);
                    true
                } else {
                    false
                }
            };
            if delivered {
                target_mailbox.read_notify.notify_all();
                return Ok(len);
            }
            if nonblocking {
                return Err(UnixDgramSendError::WouldBlock);
            }
            core::future::poll_fn(|cx| target_mailbox.space_notify.poll_notified(cx, &mut waiter))
                .await;
        }
    }

    /// Receives one datagram with optional sender address and ancillary data
    /// from a `SOCK_DGRAM` `AF_UNIX` socket.
    pub async fn recv_unix_dgram(
        &self,
        max_bytes: usize,
        nonblocking: bool,
        peek: bool,
    ) -> Result<UnixDgramRecv<File, Net, Data, Watch>, PairRecvError> {
        let SocketBody::Unix(unix) = &self.shared().body else {
            return Err(PairRecvError::NotPair);
        };
        let mailbox = {
            let guard = unix.lock();
            let UnixSocketState::Dgram { mailbox, .. } = &*guard else {
                return Err(PairRecvError::NotPair);
            };
            Arc::clone(&mailbox.mailbox)
        };
        loop {
            let mut waiter = mailbox.read_notify.waiter();
            let mut notify_space = false;
            let got = {
                let mut guard = mailbox.inner.lock();
                if peek {
                    guard.messages.front().map(|msg| {
                        let full_len = msg.data.len();
                        let take = max_bytes.min(full_len);
                        let data = if take < full_len {
                            msg.data.slice(..take)
                        } else {
                            msg.data.clone()
                        };
                        UnixDgramRecv {
                            data,
                            full_len,
                            truncated: full_len > max_bytes,
                            eof: false,
                            sender_addr: msg.sender_addr.clone(),
                            ancillary: msg.ancillary.clone_as_passed(),
                        }
                    })
                } else if let Some(msg) = guard.messages.pop_front() {
                    let full_len = msg.data.len();
                    let fd_count = msg.ancillary.rights.len();
                    guard.queued_bytes = guard.queued_bytes.saturating_sub(full_len);
                    guard.inflight_fds = guard.inflight_fds.saturating_sub(fd_count);
                    guard.generation = guard.generation.wrapping_add(1);
                    notify_space = true;
                    let take = max_bytes.min(full_len);
                    let data = if take < full_len {
                        msg.data.slice(..take)
                    } else {
                        msg.data
                    };
                    Some(UnixDgramRecv {
                        data,
                        full_len,
                        truncated: full_len > max_bytes,
                        eof: false,
                        sender_addr: msg.sender_addr,
                        ancillary: msg.ancillary.into_passed(),
                    })
                } else {
                    None
                }
            };
            if notify_space {
                mailbox.space_notify.notify_all();
            }
            if let Some(recv) = got {
                return Ok(recv);
            }
            if self.is_shutdown_read() {
                return Ok(UnixDgramRecv {
                    data: Bytes::new(),
                    full_len: 0,
                    truncated: false,
                    eof: true,
                    sender_addr: None,
                    ancillary: UnixAncillary::new(),
                });
            }
            if nonblocking {
                return Err(PairRecvError::WouldBlock);
            }
            core::future::poll_fn(|cx| mailbox.read_notify.poll_notified(cx, &mut waiter)).await;
        }
    }

    /// Readiness probe for a listening `AF_UNIX` socket: `(has_pending, is_shutdown)`.
    pub fn unix_listener_ready(&self) -> Option<(bool, bool)> {
        let SocketBody::Unix(unix) = &self.shared().body else {
            return None;
        };
        let guard = unix.lock();
        let UnixSocketState::Listening { listener, .. } = &*guard else {
            return None;
        };
        Some((
            listener.state.has_pending(),
            listener.state.is_closed() || self.is_shutdown_read(),
        ))
    }

    /// Wakeup `Notify` for a listening `AF_UNIX` socket's accept queue.
    pub fn unix_accept_notify(&self) -> Option<Arc<Notify>> {
        let SocketBody::Unix(unix) = &self.shared().body else {
            return None;
        };
        let guard = unix.lock();
        let UnixSocketState::Listening { listener, .. } = &*guard else {
            return None;
        };
        Some(Arc::clone(&listener.state.accept_notify))
    }

    /// Readiness probe for a `SOCK_DGRAM` `AF_UNIX` socket: `(readable, writable)`.
    pub fn unix_dgram_ready(&self) -> Option<(bool, bool)> {
        let SocketBody::Unix(unix) = &self.shared().body else {
            return None;
        };
        let guard = unix.lock();
        let UnixSocketState::Dgram { mailbox, peer, .. } = &*guard else {
            return None;
        };
        let readable = mailbox.mailbox.has_messages() || self.is_shutdown_read();
        let writable = !self.is_shutdown_write()
            && match peer {
                Some(p) => p.mailbox.upgrade().is_none_or(|m| m.is_writable()),
                None => true,
            };
        Some((readable, writable))
    }

    /// Wakeup `Notify` handles for a `SOCK_DGRAM` `AF_UNIX` socket:
    /// `(read_notify, optional peer space_notify)`.
    pub fn unix_dgram_notifies(&self) -> Option<(Arc<Notify>, Option<Arc<Notify>>)> {
        let SocketBody::Unix(unix) = &self.shared().body else {
            return None;
        };
        let guard = unix.lock();
        let UnixSocketState::Dgram { mailbox, peer, .. } = &*guard else {
            return None;
        };
        let read_notify = Arc::clone(&mailbox.mailbox.read_notify);
        let write_notify = peer
            .as_ref()
            .and_then(|p| p.mailbox.upgrade())
            .map(|m| Arc::clone(&m.space_notify));
        Some((read_notify, write_notify))
    }

    /// Shuts down a listening or datagram `AF_UNIX` socket locally.
    /// Returns `true` if handled, `false` if this socket is not a listening or
    /// datagram `AF_UNIX` socket.
    pub fn unix_shutdown_local(&self, shut_rd: bool, shut_wr: bool) -> bool {
        let SocketBody::Unix(unix) = &self.shared().body else {
            return false;
        };
        let (listener, mailbox) = {
            let guard = unix.lock();
            match &*guard {
                UnixSocketState::Listening { listener, .. } => {
                    (Some(Arc::clone(&listener.state)), None)
                }
                UnixSocketState::Dgram {
                    mailbox,
                    local_binding,
                    peer,
                    ..
                } if local_binding.is_some() || peer.is_some() => {
                    (None, Some(Arc::clone(&mailbox.mailbox)))
                }
                _ => return false,
            }
        };
        if shut_rd {
            self.mark_shutdown_read();
            if let Some(listener) = listener {
                listener.close();
            }
            if let Some(mailbox) = mailbox {
                mailbox.read_notify.notify_all();
            }
        }
        if shut_wr {
            self.mark_shutdown_write();
        }
        true
    }

    /// A raw IP control socket (`socket(AF_INET|AF_INET6, SOCK_RAW, proto)`),
    /// used by `udhcpc` and similar tools for `SIOCGIF*` interface queries.
    pub fn raw_ip(family: SocketFamily, protocol: i32) -> Self {
        Self::from_shared(SharedSocket::new(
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
        match self.shared().body {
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
        let (left_end, right_end) = make_pair_ends(kind, creds, creds, false, false);
        let wrap = |end| {
            Self::from_shared(SharedSocket::new(
                kind,
                None,
                SocketBody::Pair {
                    end,
                    options: Mutex::new(SocketOptions::for_network::<Net>()),
                },
            ))
        };
        (wrap(left_end), wrap(right_end))
    }

    /// A netlink socket (`AF_NETLINK`) speaking `protocol` (e.g. `NETLINK_ROUTE`).
    pub fn netlink(kind: SocketKind, protocol: u32) -> Self {
        Self::from_shared(SharedSocket::new(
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
        Self::from_shared(SharedSocket::new(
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
        Self::from_shared(SharedSocket::new(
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
        matches!(self.shared().body, SocketBody::Icmp(_))
    }

    /// Snapshot of the ICMP socket state, or `None` if not an ICMP socket.
    pub fn icmp_state(&self) -> Option<IcmpSocket<Net>> {
        match &self.shared().body {
            SocketBody::Icmp(icmp) => Some(icmp.lock().clone()),
            _ => None,
        }
    }

    /// Runs `f` synchronously against the ICMP socket state under the short lock.
    pub fn with_icmp_mut<R>(&self, f: impl FnOnce(&mut IcmpSocket<Net>) -> R) -> Option<R> {
        match &self.shared().body {
            SocketBody::Icmp(icmp) => Some(f(&mut icmp.lock())),
            _ => None,
        }
    }

    /// Wraps an existing vsock socket state in a shared open description.
    pub fn from_vsock(vsock: VsockSocket<Net>) -> Self {
        Self::from_shared(SharedSocket::new(
            SocketKind::Stream,
            None,
            SocketBody::Vsock(Mutex::new(vsock)),
        ))
    }

    /// Whether this socket is a vsock stream socket (`AF_VSOCK`).
    pub fn is_vsock(&self) -> bool {
        matches!(self.shared().body, SocketBody::Vsock(_))
    }

    /// Snapshot of the vsock socket state, or `None` if not a vsock socket.
    pub fn vsock_state(&self) -> Option<VsockSocket<Net>> {
        match &self.shared().body {
            SocketBody::Vsock(vsock) => Some(vsock.lock().clone()),
            _ => None,
        }
    }

    /// Runs `f` synchronously against the vsock socket state under the short
    /// socket lock. Never `.await` inside `f`.
    pub fn with_vsock_mut<R>(&self, f: impl FnOnce(&mut VsockSocket<Net>) -> R) -> Option<R> {
        match &self.shared().body {
            SocketBody::Vsock(vsock) => Some(f(&mut vsock.lock())),
            _ => None,
        }
    }

    /// Whether this socket is a netlink socket.
    pub fn is_netlink(&self) -> bool {
        matches!(self.shared().body, SocketBody::Netlink(_))
    }

    /// Whether this socket is a link-layer packet socket.
    pub fn is_packet(&self) -> bool {
        matches!(self.shared().body, SocketBody::Packet(_))
    }

    /// Snapshot of the netlink socket state, or `None` if not netlink.
    pub fn netlink_state(&self) -> Option<NetlinkSocket> {
        match &self.shared().body {
            SocketBody::Netlink(nl) => Some(nl.lock().clone()),
            _ => None,
        }
    }

    /// Runs `f` with mutable access to the netlink socket state.
    pub fn with_netlink_mut<R>(&self, f: impl FnOnce(&mut NetlinkSocket) -> R) -> Option<R> {
        match &self.shared().body {
            SocketBody::Netlink(nl) => Some(f(&mut nl.lock())),
            _ => None,
        }
    }

    /// Snapshot of the packet socket state, or `None` if not a packet socket.
    pub fn packet_state(&self) -> Option<PacketSocket<Net>> {
        match &self.shared().body {
            SocketBody::Packet(pkt) => Some(pkt.lock().clone()),
            _ => None,
        }
    }

    /// Runs `f` with mutable access to the packet socket state.
    pub fn with_packet_mut<R>(&self, f: impl FnOnce(&mut PacketSocket<Net>) -> R) -> Option<R> {
        match &self.shared().body {
            SocketBody::Packet(pkt) => Some(f(&mut pkt.lock())),
            _ => None,
        }
    }

    /// Whether `O_NONBLOCK` / `SOCK_NONBLOCK` is set on this open description.
    pub fn is_nonblocking(&self) -> bool {
        self.shared().nonblocking.load(Ordering::Acquire)
    }

    /// Sets or clears `O_NONBLOCK` on this open description.
    pub fn set_nonblocking(&self, nonblocking: bool) {
        self.shared()
            .nonblocking
            .store(nonblocking, Ordering::Release);
    }

    /// Reads the latched asynchronous socket error (`SO_ERROR`) without clearing it.
    pub fn pending_error(&self) -> i32 {
        self.shared().pending_error.load(Ordering::Acquire)
    }

    /// Reads and clears the latched asynchronous socket error (`SO_ERROR`).
    pub fn take_pending_error(&self) -> i32 {
        self.shared().pending_error.swap(0, Ordering::AcqRel)
    }

    /// Latches an asynchronous socket error (`SO_ERROR`) for a later read.
    pub fn set_pending_error(&self, errno: i32) {
        let shared = self.shared();
        shared.pending_error.store(errno, Ordering::Release);
        shared.read_edge_epoch.fetch_add(1, Ordering::Release);
        shared.write_edge_epoch.fetch_add(1, Ordering::Release);
    }

    /// Whether the receive half has been shut down locally (`SHUT_RD`).
    pub fn is_shutdown_read(&self) -> bool {
        self.shared().shutdown_read.load(Ordering::Acquire)
    }

    /// Marks the receive half as locally shut down (`SHUT_RD`).
    pub fn mark_shutdown_read(&self) {
        let shared = self.shared();
        shared.shutdown_read.store(true, Ordering::Release);
        shared.read_edge_epoch.fetch_add(1, Ordering::Release);
    }

    /// Whether the send half has been shut down locally (`SHUT_WR`).
    pub fn is_shutdown_write(&self) -> bool {
        self.shared().shutdown_write.load(Ordering::Acquire)
    }

    /// Marks the send half as locally shut down (`SHUT_WR`).
    pub fn mark_shutdown_write(&self) {
        let shared = self.shared();
        shared.shutdown_write.store(true, Ordering::Release);
        shared.write_edge_epoch.fetch_add(1, Ordering::Release);
    }

    /// Records that a non-blocking receive drained the socket to `EAGAIN`,
    /// ensuring edge-triggered watchers observe subsequent arrivals even if
    /// new data lands before the next `epoll_wait`.
    pub fn note_read_drained(&self) {
        self.shared()
            .read_edge_epoch
            .fetch_add(1, Ordering::Release);
    }

    /// Records that a non-blocking send hit `EAGAIN`, ensuring edge-triggered
    /// watchers observe subsequent writability even if buffer space frees
    /// before the next `epoll_wait`.
    pub fn note_write_blocked(&self) {
        self.shared()
            .write_edge_epoch
            .fetch_add(1, Ordering::Release);
    }

    /// Monotonic per-direction readiness counters for edge-triggered epoll.
    pub fn readiness_epoch(&self) -> ReadinessEpoch {
        let shared = self.shared();
        let extra_read = shared.read_edge_epoch.load(Ordering::Acquire);
        let extra_write = shared.write_edge_epoch.load(Ordering::Acquire);
        match &shared.body {
            SocketBody::Pair { end, .. } => ReadinessEpoch {
                read: end.reader.read_generation().wrapping_add(extra_read),
                write: end.writer.write_generation().wrapping_add(extra_write),
            },
            SocketBody::Unix(unix) => match &*unix.lock() {
                UnixSocketState::Connected { end, .. } => ReadinessEpoch {
                    read: end.reader.read_generation().wrapping_add(extra_read),
                    write: end.writer.write_generation().wrapping_add(extra_write),
                },
                UnixSocketState::Listening { listener, .. } => ReadinessEpoch {
                    read: listener
                        .state
                        .accept_notify
                        .generation()
                        .wrapping_add(extra_read),
                    write: extra_write,
                },
                UnixSocketState::Dgram { mailbox, peer, .. } => {
                    let write_gen = peer
                        .as_ref()
                        .and_then(|p| p.mailbox.upgrade())
                        .map_or(0, |m| m.space_notify.generation());
                    ReadinessEpoch {
                        read: mailbox
                            .mailbox
                            .read_notify
                            .generation()
                            .wrapping_add(extra_read),
                        write: write_gen.wrapping_add(extra_write),
                    }
                }
                UnixSocketState::Bridge { stream, .. } => ReadinessEpoch {
                    read: stream.read_notify().generation().wrapping_add(extra_read),
                    write: stream.write_notify().generation().wrapping_add(extra_write),
                },
                UnixSocketState::Unbound { .. } | UnixSocketState::Bound { .. } => ReadinessEpoch {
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
        match &self.shared().body {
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
        Arc::ptr_eq(self.shared(), other.shared())
    }

    /// Whether this socket is a TCP socket.
    pub fn is_tcp(&self) -> bool {
        matches!(self.shared().body, SocketBody::Tcp(_))
    }

    /// Whether this socket is a UDP socket.
    pub fn is_udp(&self) -> bool {
        matches!(self.shared().body, SocketBody::Udp(_))
    }

    /// Whether this socket is an anonymous socket pair (`socketpair`).
    pub fn is_pair(&self) -> bool {
        matches!(self.shared().body, SocketBody::Pair { .. })
    }

    /// Snapshot of the TCP socket state, or `None` if this is not a TCP socket.
    pub fn tcp_state(&self) -> Option<TcpSocket<Net>> {
        match &self.shared().body {
            SocketBody::Tcp(tcp) => Some(tcp.lock().clone()),
            _ => None,
        }
    }

    /// Snapshot of the UDP socket state, or `None` if this is not a UDP socket.
    pub fn udp_state(&self) -> Option<UdpSocket<Net>> {
        match &self.shared().body {
            SocketBody::Udp(udp) => Some(udp.lock().clone()),
            _ => None,
        }
    }

    /// Runs `f` synchronously against the TCP socket state under the short
    /// socket lock. Never `.await` inside `f`.
    pub fn with_tcp_mut<R>(&self, f: impl FnOnce(&mut TcpSocket<Net>) -> R) -> Option<R> {
        match &self.shared().body {
            SocketBody::Tcp(tcp) => Some(f(&mut tcp.lock())),
            _ => None,
        }
    }

    /// Runs `f` synchronously against the UDP socket state under the short
    /// socket lock. Never `.await` inside `f`.
    pub fn with_udp_mut<R>(&self, f: impl FnOnce(&mut UdpSocket<Net>) -> R) -> Option<R> {
        match &self.shared().body {
            SocketBody::Udp(udp) => Some(f(&mut udp.lock())),
            _ => None,
        }
    }

    /// The pair's channel ends, or `None` if this socket does not have a
    /// connected `UnixPair` transport.
    pub fn pair_ends(&self) -> Option<(ByteReader, ByteWriter)> {
        let end = self.pair_end()?;
        Some((end.reader.clone(), end.writer.clone()))
    }

    /// The pair's writer end, or `None` if this socket does not have a
    /// connected `UnixPair` transport.
    pub fn pair_writer(&self) -> Option<ByteWriter> {
        let end = self.pair_end()?;
        Some(end.writer.clone())
    }

    /// Synchronous probe of a socket pair's [`PairReader`] and currently
    /// buffered `carry` byte count (or queued packet indicator for `Datagram` /
    /// `SeqPacket` pairs, including zero-length messages).
    pub fn pair_read_probe(&self) -> Option<(PairReader, usize)> {
        let end = self.pair_end()?;
        let buffered = if self.shared().kind.is_packet_oriented() {
            end.read_queue.lock().front_record_probe_len()
        } else {
            end.carry.lock().bytes.len()
        };
        Some((
            PairReader {
                reader: end.reader.clone(),
                queued_records: Arc::clone(&end.read_queued_records),
            },
            buffered,
        ))
    }

    /// Peer credentials recorded when this `AF_UNIX` pair was created
    /// (`SO_PEERCRED`), or `None` if this is not a connected `AF_UNIX` pair.
    pub fn pair_peer_credentials(&self) -> Option<UnixCredentials> {
        let end = self.pair_end()?;
        Some(end.peer_credentials)
    }

    /// Whether sending on this `AF_UNIX` pair should implicitly attach the
    /// sender's credentials (because either end has `SO_PASSCRED` enabled,
    /// matching Linux `net/unix/af_unix.c:maybe_add_creds`).
    pub fn pair_should_attach_creds(&self) -> bool {
        let Some(end) = self.pair_end() else {
            return false;
        };
        end.local_passcred.load(Ordering::Acquire) || end.peer_passcred.load(Ordering::Acquire)
    }

    /// True if the next unread byte of a `SocketKind::Stream` pair begins an
    /// ancillary-data mark (used by `MSG_WAITALL` to stop before merging across
    /// an ancillary boundary).
    pub fn pair_next_has_ancillary(&self) -> bool {
        let Some(end) = self.pair_end() else {
            return false;
        };
        if self.shared().kind.is_packet_oriented() {
            return true;
        }
        let carry_guard = end.carry.lock();
        let queue_guard = end.read_queue.lock();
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
        let Some(end) = self.pair_end() else {
            return false;
        };
        if end.writer.is_reader_closed() {
            return true;
        }
        let Some(queue) = end.write_queue.upgrade() else {
            return true;
        };
        end.writer.is_writable() && queue.lock().has_room(0)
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
        let Some(end) = self.pair_end() else {
            return Err(PairSendError::NotPair);
        };
        let writer = &end.writer;
        let write_queue = &end.write_queue;
        if ancillary.rights.len() > SCM_MAX_FD {
            return Err(PairSendError::TooManyRights);
        }
        let len = data.len();
        let new_fds = ancillary.rights.len();

        if !self.shared().kind.is_packet_oriented() {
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
                    guard.push_record(
                        PairRecord {
                            byte_len: 0,
                            ancillary: inflight,
                        },
                        new_fds,
                    );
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
                            guard.push_record(
                                PairRecord {
                                    byte_len: len,
                                    ancillary: inflight,
                                },
                                new_fds,
                            );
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
        let Some(end) = self.pair_end() else {
            return Err(PairRecvError::NotPair);
        };
        let reader = &end.reader;
        let carry = &end.carry;
        let recv_lock = &end.recv_lock;
        let read_queue = &end.read_queue;

        if !self.shared().kind.is_packet_oriented() && max_bytes == 0 {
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

        if self.shared().kind.is_packet_oriented() {
            loop {
                let mut wait = reader.wait_state();
                let mut should_notify_writable = false;
                let maybe_result = {
                    let mut guard = read_queue.lock();
                    if peek {
                        let PairQueueKind::Records(records) = &guard.kind else {
                            unreachable!("packet-oriented pair always uses Records queue");
                        };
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
                    } else if let Some(rec) = guard.pop_record() {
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
                ..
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
        match &self.shared().body {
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
        match &self.shared().body {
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
        self.shared().kind
    }

    /// The IP transport the socket speaks; a socket pair speaks none.
    pub fn protocol(&self) -> Option<TransportProtocol> {
        self.shared().protocol
    }

    /// The network endpoint the socket owns, or `None` before it has
    /// connected, listened or bound, and for a socket pair.
    pub fn handle(&self) -> Option<SocketHandle<Net>> {
        match &self.shared().body {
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
        if flag == SocketFlag::PassCred {
            match &self.shared().body {
                SocketBody::Pair { end, .. } => {
                    end.local_passcred.store(value, Ordering::Release);
                }
                SocketBody::Unix(unix) => match &*unix.lock() {
                    UnixSocketState::Connected { end, .. } => {
                        end.local_passcred.store(value, Ordering::Release);
                    }
                    UnixSocketState::Listening { listener, .. } => {
                        listener.state.passcred.store(value, Ordering::Release);
                    }
                    UnixSocketState::Dgram { mailbox, .. } => {
                        mailbox.mailbox.passcred.store(value, Ordering::Release);
                    }
                    _ => {}
                },
                _ => {}
            }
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
    fn unix_named_stream_and_seqpacket_bind_listen_accept_connect_backlog() {
        use core::future::Future;
        use core::task::{Context, Poll, Waker};

        let registry = UnixSocketRegistry::<NoNetwork, u32, u64>::new();
        let server_creds = UnixCredentials {
            pid: 100,
            uid: 1000,
            gid: 1000,
        };
        let client_creds = UnixCredentials {
            pid: 200,
            uid: 2000,
            gid: 2000,
        };

        // Unbound listen fails with NotBound; dgram listen fails with UnsupportedKind.
        let srv = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Stream);
        assert_eq!(
            srv.unix_listen(4, server_creds),
            Err(UnixListenError::NotBound)
        );
        let dgram = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Datagram);
        assert_eq!(
            dgram.unix_listen(4, server_creds),
            Err(UnixListenError::UnsupportedKind)
        );

        let key = UnixSocketKey::Inode {
            device: 7,
            inode: 42,
        };
        let srv_addr = UnixAddress::Pathname(b"/tmp/test.sock".to_vec());
        assert_eq!(
            srv.unix_bind(&registry, key.clone(), srv_addr.clone(), server_creds),
            Ok(())
        );
        // Double bind on same socket -> AlreadyBound.
        assert_eq!(
            srv.unix_bind(
                &registry,
                UnixSocketKey::Abstract(b"other".to_vec()),
                UnixAddress::Abstract(b"other".to_vec()),
                server_creds,
            ),
            Err(UnixBindError::AlreadyBound)
        );
        // Duplicate bind on same key -> AddressInUse.
        let dup_srv = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Stream);
        assert_eq!(
            dup_srv.unix_bind(&registry, key.clone(), srv_addr.clone(), server_creds),
            Err(UnixBindError::AddressInUse)
        );

        // Connect before listen -> Refused (same kind) or WrongType (different kind).
        let c0 = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Stream);
        assert_eq!(
            futures_lite::future::block_on(c0.unix_connect(&registry, &key, client_creds, true)),
            Err(UnixConnectError::Refused)
        );
        let c_seq = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::SeqPacket);
        assert_eq!(
            futures_lite::future::block_on(c_seq.unix_connect(&registry, &key, client_creds, true)),
            Err(UnixConnectError::WrongType)
        );

        // Enable SO_PASSCRED on listener before listen(), listen with backlog=1.
        srv.set_flag(SocketFlag::PassCred, true).unwrap();
        assert_eq!(srv.unix_listen(1, server_creds), Ok(()));
        assert!(srv.is_unix_listening());
        assert_eq!(srv.unix_local_address(), Some(srv_addr.clone()));
        assert_eq!(srv.unix_listener_ready(), Some((false, false)));

        // Nonblocking accept on empty queue -> WouldBlock.
        assert!(matches!(
            futures_lite::future::block_on(srv.unix_accept(true)),
            Err(UnixAcceptError::WouldBlock)
        ));

        // Wrong kind connect to listening socket -> WrongType.
        assert_eq!(
            futures_lite::future::block_on(c_seq.unix_connect(&registry, &key, client_creds, true)),
            Err(UnixConnectError::WrongType)
        );

        // Bound client with SO_PASSCRED connects to fill backlog=1.
        let cli1 = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Stream);
        let cli1_addr = UnixAddress::Abstract(b"cli1".to_vec());
        assert_eq!(
            cli1.unix_bind(
                &registry,
                UnixSocketKey::Abstract(b"cli1".to_vec()),
                cli1_addr.clone(),
                client_creds,
            ),
            Ok(())
        );
        cli1.set_flag(SocketFlag::PassCred, true).unwrap();
        assert_eq!(
            futures_lite::future::block_on(cli1.unix_connect(&registry, &key, client_creds, true)),
            Ok(())
        );
        assert_eq!(srv.unix_listener_ready(), Some((true, false)));
        assert_eq!(cli1.unix_peer_credentials(), Some(server_creds));
        assert_eq!(cli1.unix_peer_address(), Some(Some(srv_addr.clone())));
        assert_eq!(cli1.unix_local_address(), Some(cli1_addr.clone()));

        // Backlog full: nonblocking connect -> WouldBlock; blocking connect waits until accept.
        let cli2 = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Stream);
        assert_eq!(
            futures_lite::future::block_on(cli2.unix_connect(&registry, &key, client_creds, true)),
            Err(UnixConnectError::WouldBlock)
        );
        let accepted1 = {
            let mut blocking_connect =
                core::pin::pin!(cli2.unix_connect(&registry, &key, client_creds, false));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                blocking_connect.as_mut().poll(&mut cx),
                Poll::Pending
            ));

            // Accept first connection -> wakes blocking_connect!
            let accepted1 = futures_lite::future::block_on(srv.unix_accept(true)).unwrap();
            assert_eq!(accepted1.peer_addr, Some(cli1_addr));
            assert_eq!(accepted1.socket.unix_peer_credentials(), Some(client_creds));
            assert_eq!(
                accepted1.socket.unix_local_address(),
                Some(srv_addr.clone())
            );
            assert!(accepted1.socket.options().flag(SocketFlag::PassCred));
            assert_eq!(blocking_connect.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
            accepted1
        };

        // Verify SO_PASSCRED propagation and data exchange on accepted stream.
        assert!(cli1.pair_should_attach_creds());
        assert!(accepted1.socket.pair_should_attach_creds());
        assert_eq!(
            futures_lite::future::block_on(cli1.send_pair_with_ancillary(
                b"hello".to_vec(),
                UnixAncillary {
                    rights: Vec::new(),
                    creds: Some(client_creds),
                },
                true,
            )),
            Ok(5)
        );
        let rx = futures_lite::future::block_on(
            accepted1.socket.recv_pair_with_ancillary(16, true, false),
        )
        .unwrap();
        assert_eq!(&rx.data[..], b"hello");
        assert_eq!(rx.ancillary.creds, Some(client_creds));

        // Blocking connect when backlog is full wakes with Refused if listener drops.
        let cli3 = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Stream);
        {
            let mut blocking3 =
                core::pin::pin!(cli3.unix_connect(&registry, &key, client_creds, false));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(blocking3.as_mut().poll(&mut cx), Poll::Pending));
            drop(srv);
            assert_eq!(
                blocking3.as_mut().poll(&mut cx),
                Poll::Ready(Err(UnixConnectError::Refused))
            );
        }
        drop(accepted1);
        drop(cli1);
        drop(cli2);
        drop(cli3);
        assert!(registry.is_empty(), "all bindings cleaned up on drop");

        // Named SOCK_SEQPACKET preserves packet boundaries and zero-len records.
        let sp_srv = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::SeqPacket);
        let sp_key = UnixSocketKey::Abstract(b"seq-srv".to_vec());
        let sp_addr = UnixAddress::Abstract(b"seq-srv".to_vec());
        assert_eq!(
            sp_srv.unix_bind(&registry, sp_key.clone(), sp_addr.clone(), server_creds),
            Ok(())
        );
        assert_eq!(sp_srv.unix_listen(2, server_creds), Ok(()));
        let sp_cli = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::SeqPacket);
        assert_eq!(
            futures_lite::future::block_on(sp_cli.unix_connect(
                &registry,
                &sp_key,
                client_creds,
                true
            )),
            Ok(())
        );
        let sp_acc = futures_lite::future::block_on(sp_srv.unix_accept(true)).unwrap();
        assert_eq!(sp_acc.peer_addr, None);
        assert_eq!(
            futures_lite::future::block_on(sp_cli.send_pair(b"alpha".to_vec(), true)),
            Ok(5)
        );
        assert_eq!(
            futures_lite::future::block_on(sp_cli.send_pair(Vec::new(), true)),
            Ok(0)
        );
        let m1 =
            futures_lite::future::block_on(sp_acc.socket.recv_pair_with_ancillary(3, true, false))
                .unwrap();
        assert_eq!(&m1.data[..], b"alp");
        assert_eq!(m1.full_len, 5);
        assert!(m1.truncated);
        let m2 =
            futures_lite::future::block_on(sp_acc.socket.recv_pair_with_ancillary(8, true, false))
                .unwrap();
        assert!(m2.data.is_empty());
        assert!(!m2.eof);
    }

    #[test]
    fn unix_autobind_allocates_unique_five_hex_digit_names_and_cleans_up() {
        let registry = UnixSocketRegistry::<NoNetwork, u32, u64>::new();
        let creds = UnixCredentials {
            pid: 1,
            uid: 0,
            gid: 0,
        };
        let s1 = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Stream);
        let s2 = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Datagram);
        let a1 = s1.unix_autobind(&registry, creds).unwrap();
        let a2 = s2.unix_autobind(&registry, creds).unwrap();
        assert_ne!(a1, a2);
        let UnixAddress::Abstract(n1) = &a1 else {
            panic!("expected abstract autobind address");
        };
        let UnixAddress::Abstract(n2) = &a2 else {
            panic!("expected abstract autobind address");
        };
        assert_eq!(n1.len(), 5);
        assert_eq!(n2.len(), 5);
        assert!(n1.iter().all(u8::is_ascii_hexdigit));
        assert!(n2.iter().all(u8::is_ascii_hexdigit));
        assert_eq!(
            s1.unix_autobind(&registry, creds),
            Err(UnixBindError::AlreadyBound)
        );
        assert_eq!(registry.len(), 2);
        drop(s1);
        drop(s2);
        assert!(registry.is_empty());
    }

    #[test]
    fn unix_dgram_named_sendto_recvfrom_connect_and_ancillary() {
        use crate::{FileDescriptorEntry, MemfdHandle, OpenFile};

        let registry = UnixSocketRegistry::<NoNetwork, u32, u64>::new();
        let srv_creds = UnixCredentials {
            pid: 10,
            uid: 100,
            gid: 100,
        };
        let cli_creds = UnixCredentials {
            pid: 20,
            uid: 200,
            gid: 200,
        };

        let srv = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Datagram);
        let srv_key = UnixSocketKey::Inode {
            device: 1,
            inode: 99,
        };
        let srv_addr = UnixAddress::Pathname(b"/tmp/dgram.sock".to_vec());
        assert_eq!(
            srv.unix_bind(&registry, srv_key.clone(), srv_addr.clone(), srv_creds),
            Ok(())
        );
        srv.set_flag(SocketFlag::PassCred, true).unwrap();

        let cli = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Datagram);
        let cli_addr = cli.unix_autobind(&registry, cli_creds).unwrap();

        let memfd = MemfdHandle::new();
        let entry = FileDescriptorEntry::<u32, NoNetwork, u64>::new(
            FileDescriptor::File(OpenFile::with_memfd_hold(1, memfd.acquire_hold())),
            false,
        );
        assert_eq!(
            futures_lite::future::block_on(cli.send_unix_dgram(
                Some(&registry),
                Some(&srv_key),
                b"ping-dgram".to_vec(),
                UnixAncillary {
                    rights: alloc::vec![entry.to_passed()],
                    creds: None,
                },
                cli_creds,
                true,
            )),
            Ok(10)
        );
        drop(entry);
        assert_eq!(memfd.live_holds(), 1);

        // Peek truncates without consuming.
        let peeked = futures_lite::future::block_on(srv.recv_unix_dgram(4, true, true)).unwrap();
        assert_eq!(&peeked.data[..], b"ping");
        assert_eq!(peeked.full_len, 10);
        assert!(peeked.truncated);
        assert_eq!(peeked.sender_addr, Some(cli_addr.clone()));
        assert_eq!(peeked.ancillary.creds, Some(cli_creds));
        assert_eq!(peeked.ancillary.rights.len(), 1);
        drop(peeked);
        assert_eq!(memfd.live_holds(), 1);

        // Consume delivers full payload, sender addr, creds, and fd.
        let got = futures_lite::future::block_on(srv.recv_unix_dgram(32, true, false)).unwrap();
        assert_eq!(&got.data[..], b"ping-dgram");
        assert!(!got.truncated);
        assert_eq!(got.sender_addr, Some(cli_addr));
        assert_eq!(got.ancillary.creds, Some(cli_creds));
        assert_eq!(got.ancillary.rights.len(), 1);
        drop(got);
        assert_eq!(memfd.live_holds(), 0);

        // Connected dgram supports default peer, rejects explicit dest with AlreadyConnected,
        // and connect(AF_UNSPEC) dissolves it.
        assert_eq!(
            futures_lite::future::block_on(cli.unix_connect(&registry, &srv_key, cli_creds, true)),
            Ok(())
        );
        assert_eq!(cli.unix_peer_address(), Some(Some(srv_addr)));
        assert_eq!(cli.unix_peer_credentials(), Some(srv_creds));
        assert_eq!(
            futures_lite::future::block_on(cli.send_unix_dgram(
                Some(&registry),
                Some(&srv_key),
                b"x".to_vec(),
                UnixAncillary::new(),
                cli_creds,
                true,
            )),
            Err(UnixDgramSendError::AlreadyConnected)
        );
        assert_eq!(
            futures_lite::future::block_on(cli.send_unix_dgram(
                Some(&registry),
                None,
                b"via-connect".to_vec(),
                UnixAncillary::new(),
                cli_creds,
                true,
            )),
            Ok(11)
        );
        let got2 = futures_lite::future::block_on(srv.recv_unix_dgram(32, true, false)).unwrap();
        assert_eq!(&got2.data[..], b"via-connect");

        // Closing server makes connected send return Refused.
        drop(srv);
        assert_eq!(
            futures_lite::future::block_on(cli.send_unix_dgram(
                Some(&registry),
                None,
                b"gone".to_vec(),
                UnixAncillary::new(),
                cli_creds,
                true,
            )),
            Err(UnixDgramSendError::Refused)
        );
        assert!(cli.unix_dgram_disconnect());
        assert_eq!(cli.unix_peer_address(), None);
        assert_eq!(
            futures_lite::future::block_on(cli.send_unix_dgram(
                Some(&registry),
                None,
                b"no-peer".to_vec(),
                UnixAncillary::new(),
                cli_creds,
                true,
            )),
            Err(UnixDgramSendError::NotConnected)
        );
    }

    #[test]
    fn unix_named_socket_cycle_collector_reclaims_dgram_and_pending_accept_cycles() {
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

        let registry = UnixSocketRegistry::<NoNetwork, u32, u64>::new();
        let creds = UnixCredentials {
            pid: 1,
            uid: 0,
            gid: 0,
        };

        // 1. Named SOCK_DGRAM self-cycle.
        {
            let m = MemfdHandle::new();
            let dgram = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::Datagram);
            let key = UnixSocketKey::Abstract(b"dgram-cycle".to_vec());
            dgram
                .unix_bind(
                    &registry,
                    key.clone(),
                    UnixAddress::Abstract(b"dgram-cycle".to_vec()),
                    creds,
                )
                .unwrap();
            assert_eq!(
                futures_lite::future::block_on(dgram.send_unix_dgram(
                    Some(&registry),
                    Some(&key),
                    b"self".to_vec(),
                    UnixAncillary {
                        rights: alloc::vec![make_sock_passed(&dgram), make_memfd_passed(&m)],
                        creds: None,
                    },
                    creds,
                    true,
                )),
                Ok(4)
            );
            assert_eq!(m.live_holds(), 1);
            drop(dgram);
            assert_eq!(m.live_holds(), 0, "dgram self-cycle must not leak memfd");
            assert!(registry.is_empty(), "dgram binding must be removed");
        }

        // 2. Listening socket holding itself in a pending unaccepted connection's queue.
        {
            let m = MemfdHandle::new();
            let srv = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::SeqPacket);
            let key = UnixSocketKey::Abstract(b"listen-cycle".to_vec());
            srv.unix_bind(
                &registry,
                key.clone(),
                UnixAddress::Abstract(b"listen-cycle".to_vec()),
                creds,
            )
            .unwrap();
            srv.unix_listen(4, creds).unwrap();
            let cli = Socket::<NoNetwork, u32, u64>::unix_unbound(SocketKind::SeqPacket);
            futures_lite::future::block_on(cli.unix_connect(&registry, &key, creds, true)).unwrap();
            assert_eq!(
                futures_lite::future::block_on(cli.send_pair_with_ancillary(
                    b"trap".to_vec(),
                    UnixAncillary {
                        rights: alloc::vec![make_sock_passed(&srv), make_memfd_passed(&m)],
                        creds: None,
                    },
                    true,
                )),
                Ok(4)
            );
            assert_eq!(m.live_holds(), 1);
            drop(cli);
            drop(srv);
            assert_eq!(
                m.live_holds(),
                0,
                "unaccepted pending-connection cycle must not leak memfd"
            );
            assert!(registry.is_empty(), "listener binding must be removed");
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

    #[test]
    fn zero_byte_packet_pair_wakes_pair_reader_prequeued_and_concurrent() {
        use futures::task::{ArcWake, waker};

        struct CountingWaker(AtomicUsize);
        impl ArcWake for CountingWaker {
            fn wake_by_ref(arc_self: &Arc<Self>) {
                arc_self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        for kind in [SocketKind::SeqPacket, SocketKind::Datagram] {
            let (left, right) = Socket::<NoNetwork>::pair(kind);
            let (reader, carry_len) = right.pair_read_probe().expect("pair reader");
            assert_eq!(carry_len, 0);
            assert!(!reader.has_queued_record());
            assert!(!reader.has_buffered_data());
            assert!(!reader.is_readable());

            // 1. Pre-queued zero-byte packet is immediately observable by PairReader.
            assert_eq!(
                futures_lite::future::block_on(left.send_pair(Vec::new(), true)),
                Ok(0)
            );
            let (reader_after, carry_after) = right.pair_read_probe().expect("pair reader");
            assert_eq!(carry_after, 1);
            assert!(reader_after.has_queued_record());
            assert!(reader_after.has_buffered_data());
            assert!(reader_after.is_readable());

            let wakes = Arc::new(CountingWaker(AtomicUsize::new(0)));
            let w = waker(Arc::clone(&wakes));
            let mut cx = Context::from_waker(&w);
            let mut wait = reader_after.wait_state();
            assert_eq!(
                reader_after.poll_readable(&mut cx, &mut wait),
                Poll::Ready(())
            );

            let recv =
                futures_lite::future::block_on(right.recv_pair_with_ancillary(16, true, false))
                    .expect("zero-byte record");
            assert!(recv.data.is_empty());
            assert!(!recv.eof);
            assert!(!reader.has_queued_record());
            assert!(!reader.has_buffered_data());
            assert!(!reader.is_readable());

            // 2. Concurrent zero-byte packet arrival wakes a parked level-triggered
            // PairReader without re-parking in ByteReader::poll_readable.
            let wakes = Arc::new(CountingWaker(AtomicUsize::new(0)));
            let w = waker(Arc::clone(&wakes));
            let mut cx = Context::from_waker(&w);
            let mut wait = reader.wait_state();
            assert_eq!(reader.poll_readable(&mut cx, &mut wait), Poll::Pending);

            assert_eq!(
                futures_lite::future::block_on(left.send_pair(Vec::new(), true)),
                Ok(0)
            );
            assert!(
                wakes.0.load(Ordering::SeqCst) >= 1,
                "zero-byte {kind:?} send must wake parked PairReader"
            );
            assert_eq!(
                reader.poll_readable(&mut cx, &mut wait),
                Poll::Ready(()),
                "parked level-triggered PairReader must resolve on zero-byte {kind:?} record"
            );

            // Draining the zero-byte record clears readiness again.
            let recv2 =
                futures_lite::future::block_on(right.recv_pair_with_ancillary(16, true, false))
                    .expect("second zero-byte record");
            assert!(recv2.data.is_empty());
            assert!(!recv2.eof);
            assert!(!reader.is_readable());
            let mut wait2 = reader.wait_state();
            assert_eq!(reader.poll_readable(&mut cx, &mut wait2), Poll::Pending);
        }
    }
}
