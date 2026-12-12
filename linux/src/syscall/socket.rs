//! Linux socket system calls over the shared [`helios_unix::Socket`] objects.
//!
//! `helios-linux` stays `#![no_std]` and independent of `helios-kernel`: this
//! module decodes the Linux ABI (`sockaddr`, `msghdr`, `mmsghdr`, `setsockopt`
//! / `getsockopt`, `MSG_*` and `SOCK_*` flags) and delegates network I/O and
//! container authority checks through the [`Network`] trait.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bytes::Bytes;
use core::future::Future;
use helios_hal::fs::WritePosition;
use helios_unix::{
    InotifyWatcher, OwnedIcmpSocket, OwnedPacketSocket, OwnedTcpListener, OwnedTcpStream,
    OwnedUdpSocket, OwnedUnixBridge, OwnedVsockStream, PairRecvError, PairSendError,
    PassedDescriptor, PmtuDiscoverMode, SCM_MAX_FD, Socket, SocketFamily, SocketFlag, SocketKind,
    SocketNetwork, SocketOptionError, SocketSize, SocketTime, StickyIpv6PktInfo, TcpSocket,
    TransportProtocol, UdpSocket, UnixAcceptError, UnixAddress, UnixAncillary, UnixBindError,
    UnixConnectError, UnixCredentials, UnixDgramSendError, UnixListenError, UnixSocketKey,
    UnixSocketRegistry, VsockSocket,
};

use super::icmp::{self, IPPROTO_ICMP, IPPROTO_ICMPV6, IcmpDatagram};
use super::io::descriptor_errno;
use super::netlink::{self, AF_NETLINK, IFINDEX_ETH0, IFINDEX_LO, NETLINK_ROUTE};
use super::packet::{self, AF_PACKET, SockaddrLl};
use super::{
    Descriptor, Descriptors, EACCES, EBADF, EFAULT, EINVAL, EPERM, Entry, MAX_RW_COUNT, Process,
    Resources, UserMemory, errno,
};

// Linux UAPI address families (`include/linux/socket.h`).
pub const AF_UNSPEC: u16 = 0;
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const AF_VSOCK: u16 = 40;

// Linux UAPI socket types and creation flags (`include/linux/net.h`).
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const SOCK_RAW: u32 = 3;
const SOCK_SEQPACKET: u32 = 5;
const SOCK_TYPE_MASK: u32 = 0x0f;
pub(crate) const SOCK_NONBLOCK: u32 = 0x0800;
const SOCK_CLOEXEC: u32 = 0x80000;

// Linux UAPI IP protocols (`include/uapi/linux/in.h`).
const IPPROTO_IP: i32 = 0;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_UDP: i32 = 17;
const IPPROTO_IPV6: i32 = 41;

// Linux UAPI `MSG_*` flags (`include/linux/socket.h`).
const MSG_OOB: u32 = 0x01;
pub(crate) const MSG_PEEK: u32 = 0x02;
const MSG_CTRUNC: u32 = 0x08;
pub(crate) const MSG_TRUNC: u32 = 0x20;
pub(crate) const MSG_DONTWAIT: u32 = 0x40;
const MSG_WAITALL: u32 = 0x100;
const MSG_ERRQUEUE: u32 = 0x2000;
const MSG_WAITFORONE: u32 = 0x10000;
const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;

// Linux UAPI `SHUT_*` constants.
const SHUT_RD: u32 = 0;
const SHUT_WR: u32 = 1;
const SHUT_RDWR: u32 = 2;

// Linux UAPI socket option levels and names (`include/uapi/asm-generic/socket.h`,
// `include/uapi/linux/in.h`, `include/uapi/linux/in6.h`, `include/uapi/linux/tcp.h`).
const SOL_SOCKET: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_DONTROUTE: i32 = 5;
const SO_BROADCAST: i32 = 6;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_KEEPALIVE: i32 = 9;
const SO_OOBINLINE: i32 = 10;
const SO_LINGER: i32 = 13;
const SO_REUSEPORT: i32 = 15;
const SO_PASSCRED: i32 = 16;
const SO_PEERCRED: i32 = 17;
const SO_RCVLOWAT: i32 = 18;
const SO_SNDLOWAT: i32 = 19;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const SO_BINDTODEVICE: i32 = 25;
const SO_TIMESTAMP: i32 = 29;
const SO_ACCEPTCONN: i32 = 30;
const SO_PROTOCOL: i32 = 38;
const SO_DOMAIN: i32 = 39;

// Linux UAPI `SOL_SOCKET` ancillary message types (`include/linux/socket.h`).
const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;

/// Size of `struct cmsghdr` on 64-bit Linux (16 bytes).
const CMSG_HDR_LEN: usize = 16;
/// Size of `struct ucred` on Linux (`pid_t + uid_t + gid_t` = 12 bytes).
const UCRED_LEN: usize = 12;
/// `DEFAULT_OVERFLOWUID` / `DEFAULT_OVERFLOWGID` (`include/linux/highuid.h`),
/// reported when `SO_PASSCRED` receives a message sent without attached creds.
const OVERFLOW_UID: u32 = 65_534;
const OVERFLOW_GID: u32 = 65_534;
/// Upper bound on a `sendmsg` control buffer (`msg_controllen`).
const MAX_CONTROL_LEN: usize = 65_536;

const SOL_PACKET: i32 = 263;
const PACKET_AUXDATA: i32 = 8;

const TCP_NODELAY: i32 = 1;

const IP_TOS: i32 = 1;
const IP_TTL: i32 = 2;
const IP_PKTINFO: i32 = 8;
const IP_MTU_DISCOVER: i32 = 10;
const IP_RECVERR: i32 = 11;
const IP_RECVTTL: i32 = 12;
const IP_MTU: i32 = 14;
const IP_MULTICAST_TTL: i32 = 33;
const IP_MULTICAST_LOOP: i32 = 34;
const IP_ADD_MEMBERSHIP: i32 = 35;
const IP_DROP_MEMBERSHIP: i32 = 36;

const IPV6_CHECKSUM: i32 = 7;
const IPV6_UNICAST_HOPS: i32 = 16;
const IPV6_MULTICAST_LOOP: i32 = 19;
const IPV6_ADD_MEMBERSHIP: i32 = 20;
const IPV6_DROP_MEMBERSHIP: i32 = 21;
const IPV6_MTU_DISCOVER: i32 = 23;
const IPV6_MTU: i32 = 24;
const IPV6_RECVERR: i32 = 25;
const IPV6_V6ONLY: i32 = 26;
const IPV6_RECVPKTINFO: i32 = 49;
const IPV6_PKTINFO: i32 = 50;
const IPV6_RECVHOPLIMIT: i32 = 51;
const IPV6_HOPLIMIT: i32 = 52;

/// Size of `struct in_pktinfo` (`include/uapi/linux/in.h`).
const IN_PKTINFO_LEN: usize = 12;
/// Size of `struct in6_pktinfo` (`include/uapi/linux/in6.h`).
const IN6_PKTINFO_LEN: usize = 20;
/// Size of `struct sock_extended_err` (`include/uapi/linux/errqueue.h`).
const SOCK_EXTENDED_ERR_LEN: usize = 16;
const SO_EE_ORIGIN_LOCAL: u8 = 1;
const SO_EE_ORIGIN_ICMP6: u8 = 3;

const ICMP6_FILTER: i32 = 1;

// Linux errno values (`include/uapi/asm-generic/errno.h`).
pub const ENOENT: u64 = 2;
pub const EAGAIN: u64 = 11;
pub const ENODEV: u64 = 19;
pub const ESPIPE: u64 = 29;
pub const EPIPE: u64 = 32;
pub const ENOTSOCK: u64 = 88;
pub const EDESTADDRREQ: u64 = 89;
pub const EMSGSIZE: u64 = 90;
pub const EPROTOTYPE: u64 = 91;
pub const ENOPROTOOPT: u64 = 92;
pub const EPROTONOSUPPORT: u64 = 93;
pub const ESOCKTNOSUPPORT: u64 = 94;
pub const EOPNOTSUPP: u64 = 95;
pub const EAFNOSUPPORT: u64 = 97;
pub const EADDRINUSE: u64 = 98;
pub const EADDRNOTAVAIL: u64 = 99;
pub const ENETDOWN: u64 = 100;
pub const ENETUNREACH: u64 = 101;
pub const ECONNABORTED: u64 = 103;
pub const ECONNRESET: u64 = 104;
pub const ENOBUFS: u64 = 105;
pub const EISCONN: u64 = 106;
pub const ENOTCONN: u64 = 107;
pub const ETIMEDOUT: u64 = 110;
pub const ECONNREFUSED: u64 = 111;
pub const EHOSTUNREACH: u64 = 113;
pub const EALREADY: u64 = 114;
pub const EINPROGRESS: u64 = 115;

// Linux socket flags for `socket`/`socketpair`/`accept4`.

/// Maximum `iovec` entries accepted in one `sendmsg` / `recvmsg` (`UIO_MAXIOV`).
const UIO_MAXIOV: usize = 1024;
/// Maximum `mmsghdr` entries accepted in one `sendmmsg` / `recvmmsg` (`UIO_MAXIOV`).
const MAX_MMSG: usize = 1024;

/// Size of `struct sockaddr_in` (16 bytes).
const SOCKADDR_IN_LEN: usize = 16;
/// Size of `struct sockaddr_in6` (28 bytes).
const SOCKADDR_IN6_LEN: usize = 28;
/// Size of `struct sockaddr_vm` (16 bytes, `include/uapi/linux/vm_sockets.h`).
const SOCKADDR_VM_LEN: usize = 16;
/// Maximum `sun_path` length in `struct sockaddr_un` (`include/uapi/linux/un.h`).
const UNIX_PATH_MAX: usize = 108;
/// Size of `struct msghdr` on 64-bit Linux (56 bytes).
const MSGHDR_LEN: usize = 56;
/// Size of `struct mmsghdr` on 64-bit Linux (64 bytes).
const MMSGHDR_LEN: usize = 64;
/// Size of `struct iovec` on 64-bit Linux (16 bytes).
const IOVEC_LEN: usize = 16;
/// Maximum payload bytes copied per `sendfile` iteration.
const SENDFILE_CHUNK: usize = 65_536;

/// IPv4 or IPv6 address in host-neutral octet form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl IpAddr {
    pub const fn unspecified(family: SocketFamily) -> Self {
        match family {
            SocketFamily::Ipv4 => Self::V4([0; 4]),
            SocketFamily::Ipv6 => Self::V6([0; 16]),
        }
    }

    pub const fn family(self) -> SocketFamily {
        match self {
            Self::V4(_) => SocketFamily::Ipv4,
            Self::V6(_) => SocketFamily::Ipv6,
        }
    }
}

/// IP address paired with a transport port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketAddr {
    pub ip: IpAddr,
    pub port: u16,
}

/// Progress of a non-blocking TCP connection attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectProgress {
    Pending,
    Connected,
}

/// Non-destructive readiness of one network socket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketReady {
    pub readable: bool,
    pub writable: bool,
    pub hangup: bool,
    pub error: bool,
}

/// Process identity and Linux capability flags needed by socket operations.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SocketContext {
    pub pid: u32,
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub cap_net_admin: bool,
    pub cap_net_raw: bool,
    pub cap_sys_admin: bool,
    pub cap_setuid: bool,
    pub cap_setgid: bool,
}

impl SocketContext {
    const fn effective_ucred(self) -> UnixCredentials {
        UnixCredentials {
            pid: self.pid,
            uid: self.euid,
            gid: self.egid,
        }
    }

    /// Validates explicit `SCM_CREDENTIALS` against caller credentials and
    /// capabilities, matching Linux v6.12 `net/core/scm.c:scm_check_creds`.
    fn validate_scm_credentials(
        self,
        pid: i32,
        uid: u32,
        gid: u32,
    ) -> Result<UnixCredentials, u64> {
        if pid < 0 || uid == u32::MAX || gid == u32::MAX {
            return Err(EPERM);
        }
        let pid_ok = (pid as u32) == self.pid || self.cap_sys_admin;
        let uid_ok = uid == self.ruid || uid == self.euid || uid == self.suid || self.cap_setuid;
        let gid_ok = gid == self.rgid || gid == self.egid || gid == self.sgid || self.cap_setgid;
        if pid_ok && uid_ok && gid_ok {
            Ok(UnixCredentials {
                pid: pid as u32,
                uid,
                gid,
            })
        } else {
            Err(EPERM)
        }
    }
}

const fn cmsg_align(len: usize) -> Option<usize> {
    match len.checked_add(7) {
        Some(sum) => Some(sum & !7),
        None => None,
    }
}

/// One IPv4 address + prefix length configured on the primary interface (`eth0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4InterfaceAddress {
    pub address: [u8; 4],
    pub prefix: u8,
}

/// One IPv4 route entry in the shared kernel routing table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4RouteEntry {
    pub destination: [u8; 4],
    pub prefix: u8,
    pub gateway: Option<[u8; 4]>,
}

/// One raw link-layer frame received on an `AF_PACKET` socket.
#[derive(Clone, Debug)]
pub struct PacketFrameData {
    pub ifindex: u32,
    pub protocol: u16,
    pub bytes: Bytes,
    pub original_len: usize,
}

/// Received packet-destination metadata for `IP_PKTINFO` / `IPV6_PKTINFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpPktInfo {
    pub destination: IpAddr,
    pub local_address: IpAddr,
    pub ifindex: u32,
}

/// Received UDP datagram together with packet-info metadata.
#[derive(Clone, Debug)]
pub struct UdpRecvPacket {
    pub data: Bytes,
    pub peer: SocketAddr,
    pub original_len: usize,
    pub pktinfo: Option<UdpPktInfo>,
}

/// Per-message `IP_PKTINFO` / `IPV6_PKTINFO` overrides for `sendmsg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpSendInfo {
    pub source: Option<IpAddr>,
    pub ifindex: Option<u32>,
}

/// One extended error entry dequeued via `MSG_ERRQUEUE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpRecvError {
    pub errno: u32,
    pub origin: u8,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub info: u32,
    pub data: u32,
    pub offender: IpAddr,
    pub offender_ifindex: u32,
    pub peer: SocketAddr,
    pub payload: Bytes,
    pub original_len: usize,
}

/// Network and container-authority boundary the Linux socket syscalls call.
///
/// Every `Err(u64)` carries a positive Linux errno (e.g. `EACCES`, `EPERM`,
/// `ECONNREFUSED`, `EAGAIN`).
/// An accepted `AF_VSOCK` connection together with its local and peer
/// `(cid, port)` endpoints.
pub struct AcceptedVsockStream<N: SocketNetwork> {
    pub stream: Arc<OwnedVsockStream<N>>,
    pub local_cid: u32,
    pub local_port: u32,
    pub peer_cid: u32,
    pub peer_port: u32,
}

pub trait Network<N: SocketNetwork> {
    fn to_ip(&self, address: N::Address) -> IpAddr;
    fn encode_ip(&self, ip: IpAddr) -> N::Address;

    fn check_tcp_open(&self) -> Result<(), u64> {
        Err(ENETDOWN)
    }

    fn check_udp_open(&self) -> Result<(), u64> {
        Err(ENETDOWN)
    }

    fn check_tcp_bind(&self, local_port: u16) -> Result<(), u64> {
        let _ = local_port;
        Err(ENETDOWN)
    }

    fn check_udp_bind(&self, local_port: u16) -> Result<(), u64> {
        let _ = local_port;
        Err(ENETDOWN)
    }

    fn tcp_listen(
        &self,
        local: SocketAddr,
        backlog: u16,
        hop_limit: u8,
    ) -> impl Future<Output = Result<(Arc<OwnedTcpListener<N>>, u16), u64>> + Send + '_ {
        let _ = (local, backlog, hop_limit);
        core::future::ready(Err(ENETDOWN))
    }

    fn tcp_accept(
        &self,
        listener: N::TcpListener,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<(Arc<OwnedTcpStream<N>>, SocketAddr), u64>> + Send + '_ {
        let _ = (listener, timeout_nanos);
        core::future::ready(Err(ENETDOWN))
    }

    fn tcp_connect(
        &self,
        remote: SocketAddr,
        local_port: u16,
        hop_limit: u8,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<Arc<OwnedTcpStream<N>>, u64>> + Send + '_ {
        let _ = (remote, local_port, hop_limit, timeout_nanos);
        core::future::ready(Err(ENETDOWN))
    }

    fn tcp_connect_start(
        &self,
        remote: SocketAddr,
        local_port: u16,
        hop_limit: u8,
    ) -> impl Future<Output = Result<(Arc<OwnedTcpStream<N>>, ConnectProgress), u64>> + Send + '_
    {
        let _ = (remote, local_port, hop_limit);
        core::future::ready(Err(ENETDOWN))
    }

    fn tcp_connect_poll(
        &self,
        stream: N::TcpStream,
    ) -> impl Future<Output = Result<ConnectProgress, u64>> + Send + '_ {
        let _ = stream;
        core::future::ready(Err(ENETDOWN))
    }

    fn tcp_local_endpoint(&self, stream: N::TcpStream) -> Result<Option<SocketAddr>, u64> {
        let _ = stream;
        Ok(None)
    }

    fn tcp_set_hop_limit(&self, stream: N::TcpStream, hop_limit: u8) -> Result<(), u64> {
        let _ = (stream, hop_limit);
        Ok(())
    }

    fn tcp_listener_set_hop_limit(
        &self,
        listener: N::TcpListener,
        hop_limit: u8,
    ) -> Result<(), u64> {
        let _ = (listener, hop_limit);
        Ok(())
    }

    fn tcp_read(
        &self,
        stream: N::TcpStream,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> impl Future<Output = Result<Option<Bytes>, u64>> + Send + '_ {
        let _ = (stream, max_bytes, timeout_nanos, peek);
        core::future::ready(Err(ENETDOWN))
    }

    fn tcp_write(
        &self,
        stream: N::TcpStream,
        bytes: Bytes,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<usize, u64>> + Send + '_ {
        let _ = (stream, bytes, timeout_nanos);
        core::future::ready(Err(ENETDOWN))
    }

    fn tcp_shutdown_send(
        &self,
        stream: N::TcpStream,
    ) -> impl Future<Output = Result<(), u64>> + Send + '_ {
        let _ = stream;
        core::future::ready(Err(ENETDOWN))
    }

    fn tcp_readiness(
        &self,
        stream: N::TcpStream,
    ) -> impl Future<Output = Result<SocketReady, u64>> + Send + '_ {
        let _ = stream;
        core::future::ready(Err(ENETDOWN))
    }

    fn tcp_listener_readiness(
        &self,
        listener: N::TcpListener,
    ) -> impl Future<Output = Result<SocketReady, u64>> + Send + '_ {
        let _ = listener;
        core::future::ready(Err(ENETDOWN))
    }

    fn udp_bind(
        &self,
        local: SocketAddr,
        hop_limit: u8,
    ) -> impl Future<Output = Result<(Arc<OwnedUdpSocket<N>>, u16), u64>> + Send + '_ {
        let _ = (local, hop_limit);
        core::future::ready(Err(ENETDOWN))
    }

    fn udp_connect(&self, socket: N::UdpSocket, remote: SocketAddr) -> Result<(), u64> {
        let _ = (socket, remote);
        Err(ENETDOWN)
    }

    fn udp_disconnect(&self, socket: N::UdpSocket) -> Result<(), u64> {
        let _ = socket;
        Err(ENETDOWN)
    }

    fn udp_set_hop_limit(&self, socket: N::UdpSocket, hop_limit: u8) -> Result<(), u64> {
        let _ = (socket, hop_limit);
        Ok(())
    }

    fn udp_set_recverr(&self, socket: N::UdpSocket, ipv6: bool, enabled: bool) -> Result<(), u64> {
        let _ = (socket, ipv6, enabled);
        Ok(())
    }

    fn udp_set_pmtu_discover(
        &self,
        socket: N::UdpSocket,
        mode: PmtuDiscoverMode,
    ) -> Result<(), u64> {
        let _ = (socket, mode);
        Ok(())
    }

    fn udp_mtu(&self, socket: N::UdpSocket) -> Result<Option<u32>, u64> {
        let _ = socket;
        Ok(None)
    }

    fn udp_send<'a>(
        &'a self,
        socket: N::UdpSocket,
        remote: SocketAddr,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<usize, u64>> + Send + 'a {
        let _ = (socket, remote, bytes, timeout_nanos);
        core::future::ready(Err(ENETDOWN))
    }

    fn udp_send_with_info<'a>(
        &'a self,
        socket: N::UdpSocket,
        remote: SocketAddr,
        info: UdpSendInfo,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<usize, u64>> + Send + 'a {
        let _ = info;
        self.udp_send(socket, remote, bytes, timeout_nanos)
    }

    fn udp_receive(
        &self,
        socket: N::UdpSocket,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> impl Future<Output = Result<Option<(Bytes, SocketAddr, usize)>, u64>> + Send + '_ {
        let _ = (socket, max_bytes, timeout_nanos, peek);
        core::future::ready(Err(ENETDOWN))
    }

    fn udp_receive_with_pktinfo(
        &self,
        socket: N::UdpSocket,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> impl Future<Output = Result<Option<UdpRecvPacket>, u64>> + Send + '_ {
        let _ = (socket, max_bytes, timeout_nanos, peek);
        core::future::ready(Err(ENETDOWN))
    }

    fn udp_recv_errqueue(
        &self,
        socket: N::UdpSocket,
        max_bytes: u32,
        peek: bool,
    ) -> impl Future<Output = Result<Option<UdpRecvError>, u64>> + Send + '_ {
        let _ = (socket, max_bytes, peek);
        core::future::ready(Ok(None))
    }

    fn udp_readiness(
        &self,
        socket: N::UdpSocket,
    ) -> impl Future<Output = Result<SocketReady, u64>> + Send + '_ {
        let _ = socket;
        core::future::ready(Err(ENETDOWN))
    }

    fn check_multicast_v4(&self) -> Result<(), u64> {
        Err(ENETDOWN)
    }

    fn udp_join_multicast_v4(
        &self,
        socket: N::UdpSocket,
        group: [u8; 4],
        interface: [u8; 4],
    ) -> impl Future<Output = Result<(), u64>> + Send + '_ {
        let _ = (socket, group, interface);
        core::future::ready(Err(ENETDOWN))
    }

    fn udp_leave_multicast_v4(
        &self,
        socket: N::UdpSocket,
        group: [u8; 4],
        interface: [u8; 4],
    ) -> impl Future<Output = Result<(), u64>> + Send + '_ {
        let _ = (socket, group, interface);
        core::future::ready(Err(ENETDOWN))
    }

    fn check_multicast_v6(&self) -> Result<(), u64> {
        Err(ENETDOWN)
    }

    fn interface_mac(&self) -> impl Future<Output = Result<[u8; 6], u64>> + Send + '_ {
        core::future::ready(Err(ENETDOWN))
    }

    fn list_ipv4_addresses(
        &self,
    ) -> impl Future<Output = Result<Vec<Ipv4InterfaceAddress>, u64>> + Send + '_ {
        core::future::ready(Err(ENETDOWN))
    }

    fn add_ipv4_address(
        &self,
        address: Ipv4InterfaceAddress,
    ) -> impl Future<Output = Result<(), u64>> + Send + '_ {
        let _ = address;
        core::future::ready(Err(EPERM))
    }

    fn remove_ipv4_address(
        &self,
        address: Ipv4InterfaceAddress,
    ) -> impl Future<Output = Result<(), u64>> + Send + '_ {
        let _ = address;
        core::future::ready(Err(EPERM))
    }

    fn list_ipv4_routes(
        &self,
    ) -> impl Future<Output = Result<Vec<Ipv4RouteEntry>, u64>> + Send + '_ {
        core::future::ready(Err(ENETDOWN))
    }

    fn add_ipv4_route(
        &self,
        route: Ipv4RouteEntry,
    ) -> impl Future<Output = Result<(), u64>> + Send + '_ {
        let _ = route;
        core::future::ready(Err(EPERM))
    }

    fn remove_ipv4_route(
        &self,
        route: Ipv4RouteEntry,
    ) -> impl Future<Output = Result<(), u64>> + Send + '_ {
        let _ = route;
        core::future::ready(Err(EPERM))
    }

    fn check_net_admin(&self) -> Result<(), u64> {
        Err(EPERM)
    }

    fn packet_open(&self, protocol: u16) -> Result<Arc<OwnedPacketSocket<N>>, u64> {
        let _ = protocol;
        Err(EPERM)
    }

    fn packet_bind(&self, socket: N::PacketSocket, protocol: u16, ifindex: u32) -> Result<(), u64> {
        let _ = (socket, protocol, ifindex);
        Err(ENETDOWN)
    }

    fn packet_send<'a>(
        &'a self,
        socket: N::PacketSocket,
        ifindex: u32,
        frame: &'a [u8],
    ) -> impl Future<Output = Result<usize, u64>> + Send + 'a {
        let _ = (socket, ifindex, frame);
        core::future::ready(Err(ENETDOWN))
    }

    fn packet_receive(
        &self,
        socket: N::PacketSocket,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> impl Future<Output = Result<Option<PacketFrameData>, u64>> + Send + '_ {
        let _ = (socket, max_bytes, timeout_nanos, peek);
        core::future::ready(Err(ENETDOWN))
    }

    fn packet_readiness(
        &self,
        socket: N::PacketSocket,
    ) -> impl Future<Output = Result<SocketReady, u64>> + Send + '_ {
        let _ = socket;
        core::future::ready(Err(ENETDOWN))
    }

    fn vsock_accept(
        &self,
        listener: u64,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<AcceptedVsockStream<N>, u64>> + Send + '_ {
        let _ = (listener, timeout_nanos);
        core::future::ready(Err(EOPNOTSUPP))
    }

    fn vsock_read(
        &self,
        stream: u64,
        max_bytes: usize,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<Option<Bytes>, u64>> + Send + '_ {
        let _ = (stream, max_bytes, timeout_nanos);
        core::future::ready(Err(EOPNOTSUPP))
    }

    fn vsock_write(
        &self,
        stream: u64,
        bytes: Bytes,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<usize, u64>> + Send + '_ {
        let _ = (stream, bytes, timeout_nanos);
        core::future::ready(Err(EOPNOTSUPP))
    }

    fn vsock_shutdown(
        &self,
        stream: u64,
        read: bool,
        write: bool,
    ) -> impl Future<Output = Result<(), u64>> + Send + '_ {
        let _ = (stream, read, write);
        core::future::ready(Err(EOPNOTSUPP))
    }

    fn vsock_listener_readiness(
        &self,
        listener: u64,
    ) -> impl Future<Output = Result<SocketReady, u64>> + Send + '_ {
        let _ = listener;
        core::future::ready(Err(EOPNOTSUPP))
    }

    fn vsock_stream_readiness(
        &self,
        stream: u64,
    ) -> impl Future<Output = Result<SocketReady, u64>> + Send + '_ {
        let _ = stream;
        core::future::ready(Err(EOPNOTSUPP))
    }

    fn check_icmp_open(&self, is_raw: bool) -> Result<(), u64> {
        let _ = is_raw;
        Err(ENETDOWN)
    }

    fn icmp_open(
        &self,
        family: SocketFamily,
        is_raw: bool,
    ) -> Result<(Arc<OwnedIcmpSocket<N>>, u16), u64> {
        let _ = (family, is_raw);
        Err(ENETDOWN)
    }

    fn icmp_bind(&self, socket: u64, requested_id: u16) -> Result<u16, u64> {
        let _ = (socket, requested_id);
        Err(ENETDOWN)
    }

    fn icmp_send<'a>(
        &'a self,
        socket: u64,
        destination: IpAddr,
        identifier: u16,
        sequence: u16,
        payload: &'a [u8],
        hop_limit: u8,
    ) -> impl Future<Output = Result<(), u64>> + Send + 'a {
        let _ = (
            socket,
            destination,
            identifier,
            sequence,
            payload,
            hop_limit,
        );
        core::future::ready(Err(ENETDOWN))
    }

    fn icmp_receive(
        &self,
        socket: u64,
        timeout_nanos: u64,
        peek: bool,
    ) -> impl Future<Output = Result<Option<IcmpDatagram>, u64>> + Send + '_ {
        let _ = (socket, timeout_nanos, peek);
        core::future::ready(Err(ENETDOWN))
    }

    fn icmp_readiness(
        &self,
        socket: u64,
    ) -> impl Future<Output = Result<SocketReady, u64>> + Send + '_ {
        let _ = socket;
        core::future::ready(Err(ENETDOWN))
    }

    /// Whether normalized container path `path` is backed by an explicitly
    /// granted cross-ABI `AF_UNIX` bridge.
    fn has_unix_bridge(&self, path: &str) -> bool {
        let _ = path;
        false
    }

    /// Connects an unbound `AF_UNIX` stream socket to an explicitly granted
    /// cross-ABI bridge at normalized container path `path`.
    fn unix_bridge_connect<'a>(
        &'a self,
        path: &'a str,
        nonblocking: bool,
    ) -> impl Future<Output = Result<(Arc<OwnedUnixBridge<N>>, UnixCredentials), u64>> + Send + 'a
    {
        let _ = (path, nonblocking);
        core::future::ready(Err(ENOENT))
    }

    /// Half-closes or closes a connected cross-ABI `AF_UNIX` bridge stream.
    fn unix_bridge_shutdown(
        &self,
        stream: u64,
        read: bool,
        write: bool,
    ) -> impl Future<Output = Result<(), u64>> + Send + '_ {
        let _ = (stream, read, write);
        core::future::ready(Err(EOPNOTSUPP))
    }

    /// Non-destructive readiness of a connected cross-ABI `AF_UNIX` bridge stream.
    fn unix_bridge_readiness(
        &self,
        stream: u64,
    ) -> impl Future<Output = Result<SocketReady, u64>> + Send + '_ {
        let _ = stream;
        core::future::ready(Err(EOPNOTSUPP))
    }
}

/// Ancillary `SCM_RIGHTS` descriptor list transferred across a [`UnixBridge`].
pub type PassedRights<R> = Vec<
    PassedDescriptor<
        <R as Resources>::File,
        <R as Resources>::Network,
        <R as Resources>::Data,
        <R as Resources>::Inotify,
    >,
>;

/// Result of one [`UnixBridge::unix_bridge_recv`] call: `(bytes, eof, rights)`.
pub type UnixBridgeRecv<R> = (Bytes, bool, PassedRights<R>);

/// Container-scoped `AF_UNIX` socket registry typed for [`Resources`] `R`.
pub type ResourceUnixRegistry<R> = UnixSocketRegistry<
    <R as Resources>::Network,
    <R as Resources>::File,
    <R as Resources>::Data,
    <R as Resources>::Inotify,
>;

/// Cross-ABI `AF_UNIX` bridge payload and `SCM_RIGHTS` translation boundary.
///
/// Separate from [`Network`] because translating `SCM_RIGHTS` descriptors
/// depends on the process's [`Resources`] descriptor set (`memfd` open files)
/// without leaking kernel types into `helios-linux`.
pub trait UnixBridge<R: Resources> {
    fn unix_bridge_send(
        &self,
        stream: u64,
        data: Bytes,
        rights: PassedRights<R>,
        nonblocking: bool,
    ) -> impl Future<Output = Result<usize, u64>> + Send + '_ {
        let _ = (stream, data, rights, nonblocking);
        core::future::ready(Err(EOPNOTSUPP))
    }

    fn unix_bridge_recv(
        &self,
        stream: u64,
        max_bytes: usize,
        nonblocking: bool,
        peek: bool,
        accept_rights: bool,
        creds: UnixCredentials,
    ) -> impl Future<Output = Result<UnixBridgeRecv<R>, u64>> + Send + '_ {
        let _ = (stream, max_bytes, nonblocking, peek, accept_rights, creds);
        core::future::ready(Err(EOPNOTSUPP))
    }

    /// Container-scoped registry for named (pathname) and abstract-namespace
    /// `AF_UNIX` sockets.
    fn unix_socket_registry(&self) -> Option<&ResourceUnixRegistry<R>> {
        None
    }

    /// Creates a `NodeKind::Socket` (`S_IFSOCK`) node at `path` (resolved
    /// relative to `cwd`) inside the container VFS with `0o777 & !umask`
    /// permissions, returning its stable `(device, inode)` key.
    fn bind_unix_socket_path<'a>(
        &'a self,
        cwd: &'a str,
        path: &'a str,
        umask: u32,
        creds: &'a super::Credentials,
    ) -> impl Future<Output = Result<(u64, u64), u64>> + Send + 'a {
        let _ = (cwd, path, umask, creds);
        core::future::ready(Err(EOPNOTSUPP))
    }

    /// Resolves `path` (relative to `cwd`, following symlinks inside the
    /// container VFS) for `AF_UNIX` `connect`/`sendto`, checking write
    /// permission and `NodeKind::Socket` (`ECONNREFUSED` for non-socket nodes),
    /// returning its stable `(device, inode)` key.
    fn lookup_unix_socket_path<'a>(
        &'a self,
        cwd: &'a str,
        path: &'a str,
        creds: &'a super::Credentials,
    ) -> impl Future<Output = Result<(u64, u64), u64>> + Send + 'a {
        let _ = (cwd, path, creds);
        core::future::ready(Err(ENOENT))
    }
}

type ResourceSocket<R> = Socket<
    <R as Resources>::Network,
    <R as Resources>::File,
    <R as Resources>::Data,
    <R as Resources>::Inotify,
>;
type ResourceAncillary<R> = UnixAncillary<
    <R as Resources>::File,
    <R as Resources>::Network,
    <R as Resources>::Data,
    <R as Resources>::Inotify,
>;

fn get_socket<R: Resources>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    fd: i32,
) -> Result<ResourceSocket<R>, u64> {
    match descriptors.lock().get_entry(fd) {
        Some(entry) => match &entry.descriptor {
            Descriptor::<R>::Socket(socket) => Ok(socket.clone()),
            _ => Err(ENOTSOCK),
        },
        None => Err(EBADF),
    }
}

/// Decoded `struct sockaddr_un` (`include/uapi/linux/un.h`).
pub(crate) enum ParsedUnixAddr {
    /// `AF_UNSPEC` (`connect(AF_UNSPEC)` to dissolve a `SOCK_DGRAM` association).
    Unspec,
    /// `AF_UNIX` with `addrlen == 2` (autobind in `bind`, invalid elsewhere).
    Unnamed,
    /// Filesystem pathname socket (`raw` preserves caller path; `normalized`
    /// resolves against `cwd` for cross-ABI bridge matching).
    Pathname { raw: String, normalized: String },
    /// Abstract-namespace socket (`\0<bytes>`).
    Abstract(Vec<u8>),
}

/// Parses `struct sockaddr_un` (`include/uapi/linux/un.h`, Linux v6.12
/// `net/unix/af_unix.c:unix_mkname`).
async fn parse_sockaddr_un<M: UserMemory>(
    memory: &M,
    addr: u64,
    addrlen: u32,
    cwd: &str,
    allow_unspec: bool,
) -> Result<ParsedUnixAddr, u64> {
    let addrlen = addrlen as usize;
    if !(2..=2 + UNIX_PATH_MAX).contains(&addrlen) {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 2 + UNIX_PATH_MAX];
    memory
        .read(addr, &mut raw[..addrlen])
        .await
        .map_err(|_| EFAULT)?;
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    if family == AF_UNSPEC && allow_unspec {
        return Ok(ParsedUnixAddr::Unspec);
    }
    if family != AF_UNIX {
        return Err(EAFNOSUPPORT);
    }
    if addrlen == 2 {
        return Ok(ParsedUnixAddr::Unnamed);
    }
    let path_bytes = &raw[2..addrlen];
    if path_bytes[0] == 0 {
        return Ok(ParsedUnixAddr::Abstract(path_bytes[1..].to_vec()));
    }
    let nul_pos = path_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(path_bytes.len());
    if nul_pos == 0 {
        return Err(EINVAL);
    }
    let raw_path = core::str::from_utf8(&path_bytes[..nul_pos]).map_err(|_| EINVAL)?;
    Ok(ParsedUnixAddr::Pathname {
        raw: String::from(raw_path),
        normalized: normalize_unix_path(cwd, raw_path),
    })
}

fn encode_sockaddr_un(addr: Option<&UnixAddress>, out: &mut [u8; 2 + UNIX_PATH_MAX]) -> usize {
    out.fill(0);
    out[0..2].copy_from_slice(&AF_UNIX.to_le_bytes());
    match addr {
        None => 2,
        Some(UnixAddress::Pathname(path)) => {
            let copy_len = path.len().min(UNIX_PATH_MAX);
            out[2..2 + copy_len].copy_from_slice(&path[..copy_len]);
            if copy_len < UNIX_PATH_MAX {
                out[2 + copy_len] = 0;
                2 + copy_len + 1
            } else {
                2 + UNIX_PATH_MAX
            }
        }
        Some(UnixAddress::Abstract(name)) => {
            out[2] = 0;
            let copy_len = name.len().min(UNIX_PATH_MAX - 1);
            out[3..3 + copy_len].copy_from_slice(&name[..copy_len]);
            3 + copy_len
        }
    }
}

async fn write_sockaddr_un<M: UserMemory>(
    memory: &mut M,
    addr_ptr: u64,
    addrlen_ptr: u64,
    addr: Option<&UnixAddress>,
) -> Result<(), u64> {
    let mut encoded = [0u8; 2 + UNIX_PATH_MAX];
    let total = encode_sockaddr_un(addr, &mut encoded);
    write_sockaddr_bytes(memory, addr_ptr, addrlen_ptr, &encoded[..total]).await
}

fn normalize_unix_path(cwd: &str, path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    if !path.starts_with('/') {
        for part in cwd.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    segments.pop();
                }
                seg => segments.push(seg),
            }
        }
    }
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            seg => segments.push(seg),
        }
    }
    if segments.is_empty() {
        return String::from("/");
    }
    let mut out = String::new();
    for seg in segments {
        out.push('/');
        out.push_str(seg);
    }
    out
}

async fn parse_sockaddr<M: UserMemory>(
    memory: &M,
    addr: u64,
    addrlen: u32,
) -> Result<Option<SocketAddr>, u64> {
    if addrlen < 2 {
        return Err(EINVAL);
    }
    let mut family_bytes = [0u8; 2];
    memory
        .read(addr, &mut family_bytes)
        .await
        .map_err(|_| EFAULT)?;
    let family = u16::from_le_bytes(family_bytes);
    match family {
        AF_UNSPEC => Ok(None),
        AF_INET => {
            if (addrlen as usize) < SOCKADDR_IN_LEN {
                return Err(EINVAL);
            }
            let mut raw = [0u8; SOCKADDR_IN_LEN];
            memory.read(addr, &mut raw).await.map_err(|_| EFAULT)?;
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let ip = IpAddr::V4([raw[4], raw[5], raw[6], raw[7]]);
            Ok(Some(SocketAddr { ip, port }))
        }
        AF_INET6 => {
            if (addrlen as usize) < SOCKADDR_IN6_LEN {
                return Err(EINVAL);
            }
            let mut raw = [0u8; SOCKADDR_IN6_LEN];
            memory.read(addr, &mut raw).await.map_err(|_| EFAULT)?;
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[8..24]);
            Ok(Some(SocketAddr {
                ip: IpAddr::V6(octets),
                port,
            }))
        }
        _ => Err(EAFNOSUPPORT),
    }
}

fn encode_sockaddr(addr: SocketAddr, out: &mut [u8; SOCKADDR_IN6_LEN]) -> usize {
    out.fill(0);
    match addr.ip {
        IpAddr::V4(octets) => {
            out[0..2].copy_from_slice(&AF_INET.to_le_bytes());
            out[2..4].copy_from_slice(&addr.port.to_be_bytes());
            out[4..8].copy_from_slice(&octets);
            SOCKADDR_IN_LEN
        }
        IpAddr::V6(octets) => {
            out[0..2].copy_from_slice(&AF_INET6.to_le_bytes());
            out[2..4].copy_from_slice(&addr.port.to_be_bytes());
            out[8..24].copy_from_slice(&octets);
            SOCKADDR_IN6_LEN
        }
    }
}

async fn write_sockaddr_bytes<M: UserMemory>(
    memory: &mut M,
    addr_ptr: u64,
    addrlen_ptr: u64,
    encoded: &[u8],
) -> Result<(), u64> {
    if addr_ptr == 0 {
        return Ok(());
    }
    if addrlen_ptr == 0 {
        return Err(EFAULT);
    }
    let mut len_bytes = [0u8; 4];
    memory
        .read(addrlen_ptr, &mut len_bytes)
        .await
        .map_err(|_| EFAULT)?;
    let raw_len = i32::from_le_bytes(len_bytes);
    if raw_len < 0 {
        return Err(EINVAL);
    }
    let copy_len = (raw_len as usize).min(encoded.len());
    if copy_len > 0 {
        memory
            .write(addr_ptr, &encoded[..copy_len])
            .await
            .map_err(|_| EFAULT)?;
    }
    memory
        .write(addrlen_ptr, &(encoded.len() as u32).to_le_bytes())
        .await
        .map_err(|_| EFAULT)?;
    Ok(())
}

fn encode_sockaddr_vm(cid: u32, port: u32, out: &mut [u8; SOCKADDR_VM_LEN]) {
    out.fill(0);
    out[0..2].copy_from_slice(&AF_VSOCK.to_ne_bytes());
    out[4..8].copy_from_slice(&port.to_ne_bytes());
    out[8..12].copy_from_slice(&cid.to_ne_bytes());
}

async fn write_sockaddr_vm<M: UserMemory>(
    memory: &mut M,
    addr_ptr: u64,
    addrlen_ptr: u64,
    cid: u32,
    port: u32,
) -> Result<(), u64> {
    let mut buf = [0u8; SOCKADDR_VM_LEN];
    encode_sockaddr_vm(cid, port, &mut buf);
    write_sockaddr_bytes(memory, addr_ptr, addrlen_ptr, &buf).await
}

async fn write_sockaddr<M: UserMemory>(
    memory: &mut M,
    addr_ptr: u64,
    addrlen_ptr: u64,
    addr: SocketAddr,
) -> Result<(), u64> {
    let mut buf = [0u8; SOCKADDR_IN6_LEN];
    let len = encode_sockaddr(addr, &mut buf);
    write_sockaddr_bytes(memory, addr_ptr, addrlen_ptr, &buf[..len]).await
}

fn effective_timeout(configured: Option<u64>, nonblocking: bool) -> u64 {
    effective_timeout_bounded(configured, nonblocking, None)
}

fn effective_timeout_bounded(
    configured: Option<u64>,
    nonblocking: bool,
    bound: Option<u64>,
) -> u64 {
    if nonblocking {
        0
    } else {
        let base = configured.unwrap_or(u64::MAX);
        match bound {
            Some(limit) => base.min(limit),
            None => base,
        }
    }
}

/// Polls an in-flight non-blocking TCP connection, transitioning the socket to
/// `Connected` on success or `Unconnected` (with `SO_ERROR` latched) on error.
pub(crate) async fn poll_connecting<
    N: SocketNetwork,
    F: Clone,
    D: Clone,
    W: InotifyWatcher,
    Net: Network<N>,
>(
    socket: &Socket<N, F, D, W>,
    net: &Net,
) -> Option<Result<ConnectProgress, u64>> {
    let Some(TcpSocket::Connecting { stream, .. }) = socket.tcp_state() else {
        return None;
    };
    let stream_id = stream.id();
    match net.tcp_connect_poll(stream_id).await {
        Ok(ConnectProgress::Pending) => Some(Ok(ConnectProgress::Pending)),
        Ok(ConnectProgress::Connected) => {
            socket.with_tcp_mut(|slot| {
                if let TcpSocket::Connecting {
                    family,
                    stream,
                    peer_address,
                    peer_port,
                    options,
                } = slot.clone()
                {
                    *slot = TcpSocket::Connected {
                        family,
                        stream,
                        peer_address,
                        peer_port,
                        options,
                    };
                }
            });
            socket.set_pending_error(0);
            Some(Ok(ConnectProgress::Connected))
        }
        Err(err) => {
            socket.with_tcp_mut(|slot| {
                if let TcpSocket::Connecting {
                    family, options, ..
                } = slot
                {
                    let family = *family;
                    let options = *options;
                    *slot = TcpSocket::Unconnected { family, options };
                }
            });
            socket.set_pending_error(err as i32);
            Some(Err(err))
        }
    }
}

pub(crate) fn socket<R: Resources, Net: Network<R::Network>>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    ctx: SocketContext,
    net: &Net,
) -> u64 {
    let domain = args[0] as u32;
    let raw_type = args[1] as u32;
    let protocol = args[2] as i32;

    let flags = raw_type & !SOCK_TYPE_MASK;
    if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return errno(EINVAL);
    }
    let nonblocking = flags & SOCK_NONBLOCK != 0;
    let cloexec = flags & SOCK_CLOEXEC != 0;
    let sock_type = raw_type & SOCK_TYPE_MASK;

    let sock = match domain as u16 {
        AF_INET | AF_INET6 => {
            let family = if domain as u16 == AF_INET {
                SocketFamily::Ipv4
            } else {
                SocketFamily::Ipv6
            };
            match sock_type {
                SOCK_STREAM => {
                    if protocol != 0 && protocol != IPPROTO_TCP {
                        return errno(EPROTONOSUPPORT);
                    }
                    if let Err(err) = net.check_tcp_open() {
                        return errno(err);
                    }
                    ResourceSocket::<R>::tcp(family)
                }
                SOCK_DGRAM => {
                    let is_icmp = (family == SocketFamily::Ipv4 && protocol == IPPROTO_ICMP)
                        || (family == SocketFamily::Ipv6 && protocol == IPPROTO_ICMPV6);
                    if is_icmp {
                        if let Err(err) = net.check_icmp_open(false) {
                            return errno(err);
                        }
                        let (handle, local_id) = match net.icmp_open(family, false) {
                            Ok(opened) => opened,
                            Err(err) => return errno(err),
                        };
                        ResourceSocket::<R>::icmp(family, false, protocol, handle, local_id)
                    } else {
                        if protocol != 0 && protocol != IPPROTO_UDP {
                            return errno(EPROTONOSUPPORT);
                        }
                        if let Err(err) = net.check_udp_open() {
                            return errno(err);
                        }
                        ResourceSocket::<R>::udp(family)
                    }
                }
                SOCK_RAW => {
                    if !ctx.cap_net_raw {
                        return errno(EPERM);
                    }
                    let is_icmp = (family == SocketFamily::Ipv4 && protocol == IPPROTO_ICMP)
                        || (family == SocketFamily::Ipv6 && protocol == IPPROTO_ICMPV6);
                    if is_icmp {
                        if let Err(err) = net.check_icmp_open(true) {
                            return errno(err);
                        }
                        let (handle, local_id) = match net.icmp_open(family, true) {
                            Ok(opened) => opened,
                            Err(err) => return errno(err),
                        };
                        ResourceSocket::<R>::icmp(family, true, protocol, handle, local_id)
                    } else {
                        if !(0..=255).contains(&protocol) {
                            return errno(EPROTONOSUPPORT);
                        }
                        ResourceSocket::<R>::raw_ip(family, protocol)
                    }
                }
                SOCK_SEQPACKET => return errno(ESOCKTNOSUPPORT),
                _ => return errno(EINVAL),
            }
        }
        AF_UNIX => {
            if protocol != 0 {
                return errno(EPROTONOSUPPORT);
            }
            let kind = match sock_type {
                SOCK_STREAM => SocketKind::Stream,
                SOCK_DGRAM => SocketKind::Datagram,
                SOCK_SEQPACKET => SocketKind::SeqPacket,
                _ => return errno(EPROTOTYPE),
            };
            ResourceSocket::<R>::unix_unbound(kind)
        }
        AF_NETLINK => {
            if sock_type != SOCK_RAW && sock_type != SOCK_DGRAM {
                return errno(EPROTOTYPE);
            }
            if protocol as u32 != NETLINK_ROUTE {
                return errno(EPROTONOSUPPORT);
            }
            let kind = if sock_type == SOCK_RAW {
                SocketKind::Raw
            } else {
                SocketKind::Datagram
            };
            ResourceSocket::<R>::netlink(kind, NETLINK_ROUTE)
        }
        AF_PACKET => {
            let kind = match sock_type {
                SOCK_RAW => SocketKind::Raw,
                SOCK_DGRAM => SocketKind::Datagram,
                _ => return errno(EPROTOTYPE),
            };
            if !ctx.cap_net_raw {
                return errno(EPERM);
            }
            let host_protocol = u16::from_be(protocol as u16);
            let handle = match net.packet_open(host_protocol) {
                Ok(handle) => handle,
                Err(err) => return errno(err),
            };
            ResourceSocket::<R>::packet(kind, handle, host_protocol)
        }
        _ => return errno(EAFNOSUPPORT),
    };
    if nonblocking {
        sock.set_nonblocking(true);
    }
    let entry = Entry::<R>::new(Descriptor::<R>::Socket(sock), cloexec);
    if nonblocking {
        entry.set_fdflags(helios_unix::FDFLAG_NONBLOCK);
    }
    match descriptors.lock().insert_entry(entry) {
        Ok(fd) => u64::from(fd),
        Err(err) => descriptor_errno(err),
    }
}

pub(crate) async fn socketpair<R: Resources, M: UserMemory>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    ctx: SocketContext,
    memory: &mut M,
) -> u64 {
    let domain = args[0] as u32;
    let raw_type = args[1] as u32;
    let protocol = args[2] as i32;
    let sv_ptr = args[3];

    match domain as u16 {
        AF_UNIX => {}
        AF_INET | AF_INET6 => return errno(EOPNOTSUPP),
        _ => return errno(EAFNOSUPPORT),
    }
    let flags = raw_type & !SOCK_TYPE_MASK;
    if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return errno(EINVAL);
    }
    let kind = match raw_type & SOCK_TYPE_MASK {
        SOCK_STREAM => SocketKind::Stream,
        SOCK_DGRAM => SocketKind::Datagram,
        SOCK_SEQPACKET => SocketKind::SeqPacket,
        _ => return errno(EINVAL),
    };
    if protocol != 0 {
        return errno(EPROTONOSUPPORT);
    }
    if memory.check_writable(sv_ptr, 8).await.is_err() {
        return errno(EFAULT);
    }
    let nonblocking = flags & SOCK_NONBLOCK != 0;
    let cloexec = flags & SOCK_CLOEXEC != 0;
    let (first, second) = ResourceSocket::<R>::pair_with_credentials(kind, ctx.effective_ucred());
    if nonblocking {
        first.set_nonblocking(true);
        second.set_nonblocking(true);
    }
    let entry0 = Entry::<R>::new(Descriptor::<R>::Socket(first), cloexec);
    let entry1 = Entry::<R>::new(Descriptor::<R>::Socket(second), cloexec);
    if nonblocking {
        entry0.set_fdflags(helios_unix::FDFLAG_NONBLOCK);
        entry1.set_fdflags(helios_unix::FDFLAG_NONBLOCK);
    }
    let (fd0, fd1) = {
        let mut table = descriptors.lock();
        let fd0 = match table.insert_entry(entry0) {
            Ok(fd) => fd,
            Err(err) => return descriptor_errno(err),
        };
        let fd1 = match table.insert_entry(entry1) {
            Ok(fd) => fd,
            Err(err) => {
                let _ = table.close(fd0 as i32);
                return descriptor_errno(err);
            }
        };
        (fd0, fd1)
    };
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&(fd0 as i32).to_le_bytes());
    out[4..8].copy_from_slice(&(fd1 as i32).to_le_bytes());
    if memory.write(sv_ptr, &out).await.is_err() {
        let mut table = descriptors.lock();
        let _ = table.close(fd0 as i32);
        let _ = table.close(fd1 as i32);
        return errno(EFAULT);
    }
    0
}

#[expect(
    clippy::too_many_arguments,
    reason = "bind takes descriptors, cwd, umask, credentials, syscall args, socket context, memory, and network"
)]
pub(crate) async fn bind<R: Resources, M: UserMemory, Net: Network<R::Network> + UnixBridge<R>>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    cwd: &str,
    umask: u32,
    creds: &super::Credentials,
    args: [u64; 6],
    ctx: SocketContext,
    memory: &M,
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let addr_ptr = args[1];
    let addrlen = args[2] as u32;
    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    if sock.is_unix() {
        let parsed = match parse_sockaddr_un(memory, addr_ptr, addrlen, cwd, false).await {
            Ok(parsed) => parsed,
            Err(err) => return errno(err),
        };
        if sock.is_unix_bound_or_connected() {
            return errno(EINVAL);
        }
        let Some(registry) = net.unix_socket_registry() else {
            return errno(EOPNOTSUPP);
        };
        let ucred = ctx.effective_ucred();
        let bind_err = |err: UnixBindError| match err {
            UnixBindError::AlreadyBound => errno(EINVAL),
            UnixBindError::AddressInUse => errno(EADDRINUSE),
            UnixBindError::Exhausted => errno(ENOBUFS),
        };
        return match parsed {
            ParsedUnixAddr::Unspec => errno(EAFNOSUPPORT),
            ParsedUnixAddr::Unnamed => match sock.unix_autobind(registry, ucred) {
                Ok(_) => 0,
                Err(err) => bind_err(err),
            },
            ParsedUnixAddr::Abstract(name) => {
                let key = UnixSocketKey::Abstract(name.clone());
                let address = UnixAddress::Abstract(name);
                match sock.unix_bind(registry, key, address, ucred) {
                    Ok(()) => 0,
                    Err(err) => bind_err(err),
                }
            }
            ParsedUnixAddr::Pathname { raw, normalized } => {
                if net.has_unix_bridge(&normalized) {
                    return errno(EADDRINUSE);
                }
                let (device, inode) = match net.bind_unix_socket_path(cwd, &raw, umask, creds).await
                {
                    Ok(id) => id,
                    Err(err) => return errno(err),
                };
                let key = UnixSocketKey::Inode { device, inode };
                let address = UnixAddress::Pathname(raw.into_bytes());
                match sock.unix_bind(registry, key, address, ucred) {
                    Ok(()) => 0,
                    Err(err) => bind_err(err),
                }
            }
        };
    }
    if sock.is_netlink() {
        return match netlink::bind(&sock, addr_ptr, addrlen, ctx, memory).await {
            Ok(()) => 0,
            Err(err) => errno(err),
        };
    }
    if sock.is_packet() {
        return match packet::bind(&sock, addr_ptr, addrlen, memory, net).await {
            Ok(()) => 0,
            Err(err) => errno(err),
        };
    }
    let Some(target) = (match parse_sockaddr(memory, addr_ptr, addrlen).await {
        Ok(target) => target,
        Err(err) => return errno(err),
    }) else {
        return errno(EAFNOSUPPORT);
    };

    if sock.is_icmp() {
        return match icmp::bind(&sock, target, net) {
            Ok(()) => 0,
            Err(err) => errno(err),
        };
    }

    if let Some(udp) = sock.udp_state() {
        let UdpSocket::Unbound { family, options } = udp else {
            return errno(EINVAL);
        };
        if target.ip.family() != family {
            return errno(EAFNOSUPPORT);
        }
        if let Err(err) = net.check_udp_bind(target.port) {
            return errno(err);
        }
        let (owned, local_port) = match net.udp_bind(target, options.hop_limit()).await {
            Ok(bound) => bound,
            Err(err) => return errno(err),
        };
        if let Err(err) = apply_udp_bound_options(&sock, owned.id(), family, net) {
            return errno(err);
        }
        let local_address = net.encode_ip(target.ip);
        return sock
            .with_udp_mut(|slot| match *slot {
                UdpSocket::Unbound { family, options } => {
                    *slot = UdpSocket::Bound {
                        family,
                        socket: owned,
                        local_address,
                        local_port,
                        peer: None,
                        options,
                    };
                    0
                }
                UdpSocket::Bound { .. } => errno(EINVAL),
            })
            .unwrap_or_else(|| errno(EINVAL));
    }

    if let Some(tcp) = sock.tcp_state() {
        let TcpSocket::Unconnected { family, .. } = tcp else {
            return errno(EINVAL);
        };
        if target.ip.family() != family {
            return errno(EAFNOSUPPORT);
        }
        if let Err(err) = net.check_tcp_bind(target.port) {
            return errno(err);
        }
        let local_address = net.encode_ip(target.ip);
        return sock
            .with_tcp_mut(|slot| match *slot {
                TcpSocket::Unconnected { family, options } => {
                    *slot = TcpSocket::Bound {
                        family,
                        local_address,
                        local_port: target.port,
                        options,
                    };
                    0
                }
                _ => errno(EINVAL),
            })
            .unwrap_or_else(|| errno(EINVAL));
    }

    errno(EINVAL)
}

pub(crate) async fn listen<R: Resources, Net: Network<R::Network>>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    ctx: SocketContext,
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let raw_backlog = args[1] as i32;
    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    if sock.is_unix() {
        let backlog = if raw_backlog <= 0 {
            1
        } else {
            raw_backlog as usize
        };
        return match sock.unix_listen(backlog, ctx.effective_ucred()) {
            Ok(()) => 0,
            Err(UnixListenError::UnsupportedKind) => errno(EOPNOTSUPP),
            Err(UnixListenError::NotBound | UnixListenError::AlreadyConnected) => errno(EINVAL),
            Err(UnixListenError::NotUnix) => errno(EOPNOTSUPP),
        };
    }
    let Some(tcp) = sock.tcp_state() else {
        return errno(EOPNOTSUPP);
    };
    let (local, hop_limit) = match tcp {
        TcpSocket::Unconnected { family, options } => (
            SocketAddr {
                ip: IpAddr::unspecified(family),
                port: 0,
            },
            options.hop_limit(),
        ),
        TcpSocket::Bound {
            local_address,
            local_port,
            options,
            ..
        } => (
            SocketAddr {
                ip: net.to_ip(local_address),
                port: local_port,
            },
            options.hop_limit(),
        ),
        TcpSocket::Listening { .. } => return 0,
        TcpSocket::Connecting { .. } | TcpSocket::Connected { .. } => return errno(EINVAL),
    };
    if let Err(err) = net.check_tcp_bind(local.port) {
        return errno(err);
    }
    let backlog = if raw_backlog <= 0 {
        1
    } else {
        u16::try_from(raw_backlog).unwrap_or(u16::MAX)
    };
    let (listener, local_port) = match net.tcp_listen(local, backlog, hop_limit).await {
        Ok(bound) => bound,
        Err(err) => return errno(err),
    };
    let local_address = net.encode_ip(local.ip);
    sock.with_tcp_mut(|slot| match *slot {
        TcpSocket::Unconnected { family, options }
        | TcpSocket::Bound {
            family, options, ..
        } => {
            *slot = TcpSocket::Listening {
                family,
                listener,
                local_address,
                local_port,
                options,
            };
            0
        }
        TcpSocket::Listening { .. } => 0,
        TcpSocket::Connecting { .. } | TcpSocket::Connected { .. } => errno(EINVAL),
    })
    .unwrap_or_else(|| errno(EINVAL))
}

pub(crate) async fn accept<R: Resources, M: UserMemory, Net: Network<R::Network>>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    memory: &mut M,
    net: &Net,
    with_flags: bool,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let addr_ptr = args[1];
    let addrlen_ptr = args[2];
    let flags = if with_flags { args[3] as u32 } else { 0 };
    if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return errno(EINVAL);
    }
    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    if sock.is_unix() {
        let accepted = match sock.unix_accept(sock.is_nonblocking()).await {
            Ok(accepted) => accepted,
            Err(UnixAcceptError::UnsupportedKind) => return errno(EOPNOTSUPP),
            Err(UnixAcceptError::NotListening | UnixAcceptError::Shutdown) => return errno(EINVAL),
            Err(UnixAcceptError::WouldBlock) => return errno(EAGAIN),
        };
        if let Err(err) =
            write_sockaddr_un(memory, addr_ptr, addrlen_ptr, accepted.peer_addr.as_ref()).await
        {
            return errno(err);
        }
        if flags & SOCK_NONBLOCK != 0 {
            accepted.socket.set_nonblocking(true);
        }
        let cloexec = flags & SOCK_CLOEXEC != 0;
        let entry = Entry::<R>::new(Descriptor::<R>::Socket(accepted.socket), cloexec);
        if flags & SOCK_NONBLOCK != 0 {
            entry.set_fdflags(helios_unix::FDFLAG_NONBLOCK);
        }
        return match descriptors.lock().insert_entry(entry) {
            Ok(new_fd) => u64::from(new_fd),
            Err(err) => descriptor_errno(err),
        };
    }
    if let Some(vsock) = sock.vsock_state() {
        let VsockSocket::Listening {
            listener, options, ..
        } = vsock
        else {
            return errno(EINVAL);
        };
        let nonblocking = sock.is_nonblocking();
        let timeout = effective_timeout(options.time(SocketTime::AcceptTimeout), nonblocking);
        let accepted = match net.vsock_accept(listener.id(), timeout).await {
            Ok(accepted) => accepted,
            Err(ETIMEDOUT) => return errno(EAGAIN),
            Err(err) => return errno(err),
        };
        if let Err(err) = write_sockaddr_vm(
            memory,
            addr_ptr,
            addrlen_ptr,
            accepted.peer_cid,
            accepted.peer_port,
        )
        .await
        {
            return errno(err);
        }
        let accepted = ResourceSocket::<R>::from_vsock(VsockSocket::Connected {
            stream: accepted.stream,
            local_cid: accepted.local_cid,
            local_port: accepted.local_port,
            peer_cid: accepted.peer_cid,
            peer_port: accepted.peer_port,
            options,
        });
        if flags & SOCK_NONBLOCK != 0 {
            accepted.set_nonblocking(true);
        }
        let cloexec = flags & SOCK_CLOEXEC != 0;
        let entry = Entry::<R>::new(Descriptor::<R>::Socket(accepted), cloexec);
        if flags & SOCK_NONBLOCK != 0 {
            entry.set_fdflags(helios_unix::FDFLAG_NONBLOCK);
        }
        return match descriptors.lock().insert_entry(entry) {
            Ok(new_fd) => u64::from(new_fd),
            Err(err) => descriptor_errno(err),
        };
    }
    let Some(tcp) = sock.tcp_state() else {
        return errno(EOPNOTSUPP);
    };
    let TcpSocket::Listening {
        family,
        listener,
        options,
        ..
    } = tcp
    else {
        return errno(EINVAL);
    };
    let nonblocking = sock.is_nonblocking();
    let timeout = effective_timeout(options.time(SocketTime::AcceptTimeout), nonblocking);
    let (stream, peer) = match net.tcp_accept(listener.id(), timeout).await {
        Ok(accepted) => accepted,
        Err(ETIMEDOUT) => return errno(EAGAIN),
        Err(err) => return errno(err),
    };
    if let Err(err) = write_sockaddr(memory, addr_ptr, addrlen_ptr, peer).await {
        return errno(err);
    }
    let peer_address = net.encode_ip(peer.ip);
    let accepted = ResourceSocket::<R>::from_tcp(TcpSocket::Connected {
        family,
        stream,
        peer_address,
        peer_port: peer.port,
        options,
    });
    if flags & SOCK_NONBLOCK != 0 {
        accepted.set_nonblocking(true);
    }
    let cloexec = flags & SOCK_CLOEXEC != 0;
    let entry = Entry::<R>::new(Descriptor::<R>::Socket(accepted), cloexec);
    if flags & SOCK_NONBLOCK != 0 {
        entry.set_fdflags(helios_unix::FDFLAG_NONBLOCK);
    }
    match descriptors.lock().insert_entry(entry) {
        Ok(new_fd) => u64::from(new_fd),
        Err(err) => descriptor_errno(err),
    }
}

fn install_udp_lazy_bind<N: SocketNetwork, F: Clone, D: Clone, W: InotifyWatcher>(
    sock: &Socket<N, F, D, W>,
    owned: Arc<OwnedUdpSocket<N>>,
    local_address: N::Address,
    local_port: u16,
) -> Arc<OwnedUdpSocket<N>> {
    // Another thread may have bound the same socket while `udp_bind` was
    // awaiting; keep the winning handle so the caller never operates on a
    // losing socket that drops and closes as soon as the lock releases.
    let mut pending = Some(owned);
    sock.with_udp_mut(|slot| match slot {
        UdpSocket::Unbound { family, options } => {
            let family = *family;
            let options = *options;
            let socket = pending.take().expect("pending socket exists once");
            let handle = Arc::clone(&socket);
            *slot = UdpSocket::Bound {
                family,
                socket,
                local_address,
                local_port,
                peer: None,
                options,
            };
            handle
        }
        UdpSocket::Bound { socket, .. } => Arc::clone(socket),
    })
    .unwrap_or_else(|| pending.expect("socket was not moved when not UDP"))
}

pub(crate) async fn connect<
    R: Resources,
    M: UserMemory,
    Net: Network<R::Network> + UnixBridge<R>,
>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    cwd: &str,
    creds: &super::Credentials,
    args: [u64; 6],
    ctx: SocketContext,
    memory: &M,
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let addr_ptr = args[1];
    let addrlen = args[2] as u32;
    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    if sock.is_pair() {
        return errno(EISCONN);
    }
    if sock.is_unix_domain() {
        if sock.has_pair_transport() || sock.is_unix_bridge() {
            return errno(EISCONN);
        }
        if sock.is_unix_listening() {
            return errno(EINVAL);
        }
        let parsed =
            match parse_sockaddr_un(memory, addr_ptr, addrlen, cwd, sock.is_unix_dgram()).await {
                Ok(parsed) => parsed,
                Err(err) => return errno(err),
            };
        if matches!(parsed, ParsedUnixAddr::Unspec) {
            let _ = sock.unix_dgram_disconnect();
            return 0;
        }
        let key = match parsed {
            ParsedUnixAddr::Unspec => unreachable!(),
            ParsedUnixAddr::Unnamed => return errno(EINVAL),
            ParsedUnixAddr::Abstract(name) => UnixSocketKey::Abstract(name),
            ParsedUnixAddr::Pathname { raw, normalized } => {
                if net.has_unix_bridge(&normalized) {
                    if sock.kind() != SocketKind::Stream {
                        return errno(EPROTOTYPE);
                    }
                    let (stream, peer_credentials) = match net
                        .unix_bridge_connect(&normalized, sock.is_nonblocking())
                        .await
                    {
                        Ok(connected) => connected,
                        Err(err) => return errno(err),
                    };
                    return match sock.unix_connect_bridge(stream, normalized, peer_credentials) {
                        Ok(()) => 0,
                        Err(UnixConnectError::AlreadyConnected) => errno(EISCONN),
                        Err(_) => errno(EINVAL),
                    };
                }
                let (device, inode) = match net.lookup_unix_socket_path(cwd, &raw, creds).await {
                    Ok(id) => id,
                    Err(err) => return errno(err),
                };
                UnixSocketKey::Inode { device, inode }
            }
        };
        let Some(registry) = net.unix_socket_registry() else {
            return errno(ECONNREFUSED);
        };
        return match sock
            .unix_connect(registry, &key, ctx.effective_ucred(), sock.is_nonblocking())
            .await
        {
            Ok(()) => 0,
            Err(UnixConnectError::Refused) => errno(ECONNREFUSED),
            Err(UnixConnectError::WrongType) => errno(EPROTOTYPE),
            Err(UnixConnectError::WouldBlock) => errno(EAGAIN),
            Err(UnixConnectError::AlreadyConnected) => errno(EISCONN),
            Err(UnixConnectError::InvalidState) => errno(EINVAL),
        };
    }
    let parsed = match parse_sockaddr(memory, addr_ptr, addrlen).await {
        Ok(parsed) => parsed,
        Err(err) => return errno(err),
    };

    if sock.is_icmp() {
        return match icmp::connect(&sock, parsed, net) {
            Ok(()) => 0,
            Err(err) => errno(err),
        };
    }

    if let Some(udp) = sock.udp_state() {
        let Some(remote) = parsed else {
            // `connect(..., AF_UNSPEC)` dissolves a UDP association.
            if let UdpSocket::Bound { socket, .. } = udp {
                if let Err(err) = net.udp_disconnect(socket.id()) {
                    return errno(err);
                }
                sock.with_udp_mut(|slot| {
                    if let UdpSocket::Bound { peer, .. } = slot {
                        *peer = None;
                    }
                });
            }
            return 0;
        };
        let (udp_socket, family) = match udp {
            UdpSocket::Bound { socket, family, .. } => (socket, family),
            UdpSocket::Unbound { family, options } => {
                if remote.ip.family() != family {
                    return errno(EAFNOSUPPORT);
                }
                if let Err(err) = net.check_udp_bind(0) {
                    return errno(err);
                }
                let local = SocketAddr {
                    ip: IpAddr::unspecified(family),
                    port: 0,
                };
                let (owned, local_port) = match net.udp_bind(local, options.hop_limit()).await {
                    Ok(bound) => bound,
                    Err(err) => return errno(err),
                };
                let local_address = net.encode_ip(local.ip);
                let bound = install_udp_lazy_bind(&sock, owned, local_address, local_port);
                if let Err(err) = apply_udp_bound_options(&sock, bound.id(), family, net) {
                    return errno(err);
                }
                (bound, family)
            }
        };
        if remote.ip.family() != family {
            return errno(EAFNOSUPPORT);
        }
        if let Err(err) = net.udp_connect(udp_socket.id(), remote) {
            return errno(err);
        }
        let peer_addr = net.encode_ip(remote.ip);
        sock.with_udp_mut(|slot| {
            if let UdpSocket::Bound { peer, .. } = slot {
                *peer = Some((peer_addr, remote.port));
            }
        });
        return 0;
    }

    let Some(tcp) = sock.tcp_state() else {
        return errno(EOPNOTSUPP);
    };
    let Some(remote) = parsed else {
        return errno(EAFNOSUPPORT);
    };
    if matches!(tcp, TcpSocket::Connecting { .. }) {
        return match poll_connecting(&sock, net).await {
            Some(Ok(ConnectProgress::Pending)) => errno(EALREADY),
            Some(Ok(ConnectProgress::Connected)) => 0,
            Some(Err(err)) => {
                let _ = sock.take_pending_error();
                errno(err)
            }
            None => errno(EISCONN),
        };
    }
    let (local_port, family, options) = match tcp {
        TcpSocket::Unconnected { family, options } => (0, family, options),
        TcpSocket::Bound {
            local_port,
            family,
            options,
            ..
        } => (local_port, family, options),
        TcpSocket::Connected { .. } | TcpSocket::Listening { .. } => return errno(EISCONN),
        TcpSocket::Connecting { .. } => unreachable!(),
    };
    if remote.ip.family() != family {
        return errno(EAFNOSUPPORT);
    }
    if let Err(err) = net.check_tcp_open() {
        return errno(err);
    }
    let peer_address = net.encode_ip(remote.ip);
    if sock.is_nonblocking() {
        let (stream, progress) = match net
            .tcp_connect_start(remote, local_port, options.hop_limit())
            .await
        {
            Ok(started) => started,
            Err(err) => return errno(err),
        };
        let status = match progress {
            ConnectProgress::Connected => 0,
            ConnectProgress::Pending => errno(EINPROGRESS),
        };
        sock.with_tcp_mut(|slot| match *slot {
            TcpSocket::Unconnected { family, options }
            | TcpSocket::Bound {
                family, options, ..
            } => {
                *slot = match progress {
                    ConnectProgress::Connected => TcpSocket::Connected {
                        family,
                        stream,
                        peer_address,
                        peer_port: remote.port,
                        options,
                    },
                    ConnectProgress::Pending => TcpSocket::Connecting {
                        family,
                        stream,
                        peer_address,
                        peer_port: remote.port,
                        options,
                    },
                };
            }
            _ => {}
        });
        return status;
    }

    let timeout = effective_timeout(options.time(SocketTime::ConnectTimeout), false);
    let stream = match net
        .tcp_connect(remote, local_port, options.hop_limit(), timeout)
        .await
    {
        Ok(stream) => stream,
        Err(err) => return errno(err),
    };
    sock.with_tcp_mut(|slot| match *slot {
        TcpSocket::Unconnected { family, options }
        | TcpSocket::Bound {
            family, options, ..
        } => {
            *slot = TcpSocket::Connected {
                family,
                stream,
                peer_address,
                peer_port: remote.port,
                options,
            };
            0
        }
        _ => errno(EISCONN),
    })
    .unwrap_or_else(|| errno(EINVAL))
}

pub(crate) async fn getsockname<R: Resources, M: UserMemory, Net: Network<R::Network>>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    memory: &mut M,
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let addr_ptr = args[1];
    let addrlen_ptr = args[2];
    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    if sock.is_unix() {
        let addr = sock.unix_local_address();
        return match write_sockaddr_un(memory, addr_ptr, addrlen_ptr, addr.as_ref()).await {
            Ok(()) => 0,
            Err(err) => errno(err),
        };
    }
    if sock.is_netlink() {
        return match netlink::getsockname(&sock, addr_ptr, addrlen_ptr, memory).await {
            Ok(()) => 0,
            Err(err) => errno(err),
        };
    }
    if sock.is_packet() {
        return match packet::getsockname(&sock, addr_ptr, addrlen_ptr, memory, net).await {
            Ok(()) => 0,
            Err(err) => errno(err),
        };
    }
    if sock.is_icmp() {
        let addr = match icmp::getsockname(&sock, net) {
            Ok(addr) => addr,
            Err(err) => return errno(err),
        };
        return match write_sockaddr(memory, addr_ptr, addrlen_ptr, addr).await {
            Ok(()) => 0,
            Err(err) => errno(err),
        };
    }
    if let Some(vsock) = sock.vsock_state() {
        let (cid, port) = match vsock {
            VsockSocket::Listening {
                local_cid,
                local_port,
                ..
            }
            | VsockSocket::Connected {
                local_cid,
                local_port,
                ..
            } => (local_cid, local_port),
        };
        return match write_sockaddr_vm(memory, addr_ptr, addrlen_ptr, cid, port).await {
            Ok(()) => 0,
            Err(err) => errno(err),
        };
    }
    let addr = if let Some(tcp) = sock.tcp_state() {
        match tcp {
            TcpSocket::Unconnected { family, .. } => SocketAddr {
                ip: IpAddr::unspecified(family),
                port: 0,
            },
            TcpSocket::Bound {
                local_address,
                local_port,
                ..
            }
            | TcpSocket::Listening {
                local_address,
                local_port,
                ..
            } => SocketAddr {
                ip: net.to_ip(local_address),
                port: local_port,
            },
            TcpSocket::Connecting { family, stream, .. }
            | TcpSocket::Connected { family, stream, .. } => {
                match net.tcp_local_endpoint(stream.id()) {
                    Ok(Some(endpoint)) => endpoint,
                    Ok(None) => SocketAddr {
                        ip: IpAddr::unspecified(family),
                        port: 0,
                    },
                    Err(err) => return errno(err),
                }
            }
        }
    } else if let Some(udp) = sock.udp_state() {
        match udp {
            UdpSocket::Unbound { family, .. } => SocketAddr {
                ip: IpAddr::unspecified(family),
                port: 0,
            },
            UdpSocket::Bound {
                local_address,
                local_port,
                ..
            } => SocketAddr {
                ip: net.to_ip(local_address),
                port: local_port,
            },
        }
    } else {
        return errno(ENOTSOCK);
    };
    match write_sockaddr(memory, addr_ptr, addrlen_ptr, addr).await {
        Ok(()) => 0,
        Err(err) => errno(err),
    }
}

pub(crate) async fn getpeername<R: Resources, M: UserMemory, Net: Network<R::Network>>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    memory: &mut M,
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let addr_ptr = args[1];
    let addrlen_ptr = args[2];
    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    if sock.is_unix() {
        let Some(peer_addr) = sock.unix_peer_address() else {
            return errno(ENOTCONN);
        };
        return match write_sockaddr_un(memory, addr_ptr, addrlen_ptr, peer_addr.as_ref()).await {
            Ok(()) => 0,
            Err(err) => errno(err),
        };
    }
    if sock.is_icmp() {
        let addr = match icmp::getpeername(&sock, net) {
            Ok(addr) => addr,
            Err(err) => return errno(err),
        };
        return match write_sockaddr(memory, addr_ptr, addrlen_ptr, addr).await {
            Ok(()) => 0,
            Err(err) => errno(err),
        };
    }
    if let Some(vsock) = sock.vsock_state() {
        return match vsock {
            VsockSocket::Connected {
                peer_cid,
                peer_port,
                ..
            } => {
                match write_sockaddr_vm(memory, addr_ptr, addrlen_ptr, peer_cid, peer_port).await {
                    Ok(()) => 0,
                    Err(err) => errno(err),
                }
            }
            VsockSocket::Listening { .. } => errno(ENOTCONN),
        };
    }
    let _ = poll_connecting(&sock, net).await;
    let addr = if let Some(tcp) = sock.tcp_state() {
        match tcp {
            TcpSocket::Connected {
                peer_address,
                peer_port,
                ..
            } => SocketAddr {
                ip: net.to_ip(peer_address),
                port: peer_port,
            },
            _ => return errno(ENOTCONN),
        }
    } else if let Some(udp) = sock.udp_state() {
        match udp {
            UdpSocket::Bound {
                peer: Some((peer_address, peer_port)),
                ..
            } => SocketAddr {
                ip: net.to_ip(peer_address),
                port: peer_port,
            },
            _ => return errno(ENOTCONN),
        }
    } else if sock.raw_ip_protocol().is_some() {
        return errno(ENOTCONN);
    } else {
        return errno(ENOTSOCK);
    };
    match write_sockaddr(memory, addr_ptr, addrlen_ptr, addr).await {
        Ok(()) => 0,
        Err(err) => errno(err),
    }
}

/// Core send routine shared by `write`, `writev`, `sendto`, `sendmsg`,
/// `sendmmsg` and `sendfile`.
/// Optional destination address passed to [`socket_send`].
pub(crate) enum SendDest {
    Inet(SocketAddr),
    Netlink,
    Packet(SockaddrLl),
    Unix {
        addr: ParsedUnixAddr,
        cwd: String,
        creds: super::Credentials,
    },
}

pub(crate) async fn socket_send<R: Resources, Net: Network<R::Network> + UnixBridge<R>>(
    sock: &ResourceSocket<R>,
    data: Vec<u8>,
    flags: u32,
    dest: Option<SendDest>,
    ctx: SocketContext,
    net: &Net,
) -> Result<usize, u64> {
    socket_send_with_ancillary::<R, _>(
        sock,
        data,
        UnixAncillary::new(),
        UdpSendInfo::default(),
        flags,
        dest,
        ctx,
        net,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "carries parsed Unix ancillary and IP_PKTINFO / IPV6_PKTINFO send overrides"
)]
async fn socket_send_with_ancillary<R: Resources, Net: Network<R::Network> + UnixBridge<R>>(
    sock: &ResourceSocket<R>,
    data: Vec<u8>,
    mut ancillary: ResourceAncillary<R>,
    mut send_info: UdpSendInfo,
    flags: u32,
    dest: Option<SendDest>,
    ctx: SocketContext,
    net: &Net,
) -> Result<usize, u64> {
    if flags & MSG_OOB != 0 {
        return Err(EOPNOTSUPP);
    }
    if sock.is_shutdown_write() {
        return Err(EPIPE);
    }
    let nonblocking = sock.is_nonblocking() || (flags & MSG_DONTWAIT != 0);

    if sock.is_netlink() {
        return netlink::send(sock, &data, ctx, net).await;
    }

    if sock.is_packet() {
        let sll = match dest {
            Some(SendDest::Packet(sll)) => Some(sll),
            Some(_) => return Err(EAFNOSUPPORT),
            None => None,
        };
        return packet::send(sock, &data, sll, net).await;
    }

    if sock.has_pair_transport() {
        if dest.is_some() {
            return Err(EISCONN);
        }
        // Linux `net/unix/af_unix.c:maybe_add_creds`: attach implicit sender
        // credentials whenever either end has `SO_PASSCRED` enabled and no
        // explicit `SCM_CREDENTIALS` was supplied.
        if ancillary.creds.is_none() && sock.pair_should_attach_creds() {
            ancillary.creds = Some(ctx.effective_ucred());
        }
        return match sock
            .send_pair_with_ancillary(data, ancillary, nonblocking)
            .await
        {
            Ok(sent) => Ok(sent),
            Err(PairSendError::WouldBlock) => Err(EAGAIN),
            Err(PairSendError::Closed) => Err(EPIPE),
            Err(PairSendError::MessageTooLarge) => Err(EMSGSIZE),
            Err(PairSendError::TooManyRights) => Err(EINVAL),
            Err(PairSendError::NotPair) => Err(ENOTSOCK),
        };
    }

    if let Some(stream) = sock.unix_bridge_stream() {
        if dest.is_some() {
            return Err(EISCONN);
        }
        return net
            .unix_bridge_send(
                stream.id(),
                Bytes::from(data),
                ancillary.rights,
                nonblocking,
            )
            .await;
    }

    if sock.is_unix_dgram() {
        let dest_key = match dest {
            None => None,
            Some(SendDest::Unix { addr, cwd, creds }) => {
                if sock.unix_peer_address().is_some() {
                    return Err(EISCONN);
                }
                match addr {
                    ParsedUnixAddr::Unspec => return Err(EAFNOSUPPORT),
                    ParsedUnixAddr::Unnamed => return Err(EINVAL),
                    ParsedUnixAddr::Abstract(name) => Some(UnixSocketKey::Abstract(name)),
                    ParsedUnixAddr::Pathname { raw, normalized } => {
                        if net.has_unix_bridge(&normalized) {
                            return Err(EPROTOTYPE);
                        }
                        let (device, inode) =
                            net.lookup_unix_socket_path(&cwd, &raw, &creds).await?;
                        Some(UnixSocketKey::Inode { device, inode })
                    }
                }
            }
            Some(_) => return Err(EAFNOSUPPORT),
        };
        return match sock
            .send_unix_dgram(
                net.unix_socket_registry(),
                dest_key.as_ref(),
                data,
                ancillary,
                ctx.effective_ucred(),
                nonblocking,
            )
            .await
        {
            Ok(sent) => Ok(sent),
            Err(UnixDgramSendError::NotDgram) => Err(ENOTSOCK),
            Err(UnixDgramSendError::NotConnected) => Err(ENOTCONN),
            Err(UnixDgramSendError::AlreadyConnected) => Err(EISCONN),
            Err(UnixDgramSendError::Refused) => Err(ECONNREFUSED),
            Err(UnixDgramSendError::WrongType) => Err(EPROTOTYPE),
            Err(UnixDgramSendError::WouldBlock) => Err(EAGAIN),
            Err(UnixDgramSendError::MessageTooLarge) => Err(EMSGSIZE),
            Err(UnixDgramSendError::TooManyRights) => Err(EINVAL),
        };
    }

    if sock.is_unix_domain() {
        return Err(ENOTCONN);
    }

    let dest = match dest {
        Some(SendDest::Inet(addr)) => Some(addr),
        Some(_) => return Err(EAFNOSUPPORT),
        None => None,
    };

    if sock.is_icmp() {
        return icmp::send(sock, &data, dest, net).await;
    }

    if sock.is_tcp() {
        if let Some(res) = poll_connecting(sock, net).await {
            match res {
                Ok(ConnectProgress::Pending) => return Err(EAGAIN),
                Ok(ConnectProgress::Connected) => {}
                Err(err) => {
                    let _ = sock.take_pending_error();
                    return Err(err);
                }
            }
        }
        let Some(TcpSocket::Connected {
            stream, options, ..
        }) = sock.tcp_state()
        else {
            return Err(EPIPE);
        };
        let timeout = effective_timeout(options.time(SocketTime::SendTimeout), nonblocking);
        return match net.tcp_write(stream.id(), Bytes::from(data), timeout).await {
            Ok(written) => Ok(written),
            Err(ETIMEDOUT) => Err(EAGAIN),
            Err(err) => Err(err),
        };
    }

    if let Some(vsock) = sock.vsock_state() {
        let VsockSocket::Connected {
            stream, options, ..
        } = vsock
        else {
            return Err(EPIPE);
        };
        let timeout = effective_timeout(options.time(SocketTime::SendTimeout), nonblocking);
        return match net
            .vsock_write(stream.id(), Bytes::from(data), timeout)
            .await
        {
            Ok(written) => Ok(written),
            Err(ETIMEDOUT) => Err(EAGAIN),
            Err(err) => Err(err),
        };
    }

    if let Some(udp) = sock.udp_state() {
        let (family, udp_socket, remote, options) = match udp {
            UdpSocket::Bound {
                family,
                socket,
                peer,
                options,
                ..
            } => {
                let remote = match dest {
                    Some(addr) => {
                        if addr.ip.family() != family {
                            return Err(EAFNOSUPPORT);
                        }
                        addr
                    }
                    None => match peer {
                        Some((addr, port)) => SocketAddr {
                            ip: net.to_ip(addr),
                            port,
                        },
                        None => return Err(EDESTADDRREQ),
                    },
                };
                (family, socket, remote, options)
            }
            UdpSocket::Unbound { family, options } => {
                let Some(remote) = dest else {
                    return Err(EDESTADDRREQ);
                };
                if remote.ip.family() != family {
                    return Err(EAFNOSUPPORT);
                }
                net.check_udp_bind(0)?;
                let local = SocketAddr {
                    ip: IpAddr::unspecified(family),
                    port: 0,
                };
                let (owned, local_port) = net.udp_bind(local, options.hop_limit()).await?;
                let local_address = net.encode_ip(local.ip);
                let bound = install_udp_lazy_bind(sock, owned, local_address, local_port);
                apply_udp_bound_options(sock, bound.id(), family, net)?;
                (family, bound, remote, options)
            }
        };
        if send_info.source.is_none() && send_info.ifindex.is_none() && family == SocketFamily::Ipv6
        {
            let sticky = options.sticky_ipv6_pktinfo();
            if sticky.addr != [0; 16] {
                send_info.source = Some(IpAddr::V6(sticky.addr));
            }
            if sticky.ifindex != 0 {
                send_info.ifindex = Some(sticky.ifindex);
            }
        }
        if let Some(src) = send_info.source
            && src.family() != remote.ip.family()
        {
            return Err(EINVAL);
        }
        if let Some(ifindex) = send_info.ifindex
            && ifindex != 0
            && ifindex != IFINDEX_LO
            && ifindex != IFINDEX_ETH0
        {
            return Err(ENODEV);
        }
        let timeout = effective_timeout(options.time(SocketTime::SendTimeout), nonblocking);
        return match net
            .udp_send_with_info(udp_socket.id(), remote, send_info, &data, timeout)
            .await
        {
            Ok(sent) => Ok(sent),
            Err(ETIMEDOUT) => Err(EAGAIN),
            Err(err) => Err(err),
        };
    }

    if sock.raw_ip_protocol().is_some() {
        return Err(EOPNOTSUPP);
    }

    Err(ENOTSOCK)
}

/// Result of [`socket_recv`]: received bytes, optional peer address, and
/// original datagram length before truncation (for `MSG_TRUNC`).
pub(crate) enum RecvPeer {
    Inet(SocketAddr),
    Netlink { pid: u32, groups: u32 },
    Packet(SockaddrLl),
    Unix(UnixAddress),
}

pub(crate) struct RecvResult<F: Clone, N: SocketNetwork, D: Clone, W: InotifyWatcher> {
    pub data: Bytes,
    pub peer: Option<RecvPeer>,
    pub full_len: usize,
    pub truncated: bool,
    pub eof: bool,
    pub icmp_ttl: Option<u8>,
    pub udp_pktinfo: Option<UdpPktInfo>,
    pub errqueue_error: Option<UdpRecvError>,
    pub ancillary: UnixAncillary<F, N, D, W>,
}

impl<F: Clone, N: SocketNetwork, D: Clone, W: InotifyWatcher> RecvResult<F, N, D, W> {
    fn plain(
        data: Bytes,
        peer: Option<RecvPeer>,
        full_len: usize,
        truncated: bool,
        eof: bool,
    ) -> Self {
        Self {
            data,
            peer,
            full_len,
            truncated,
            eof,
            icmp_ttl: None,
            udp_pktinfo: None,
            errqueue_error: None,
            ancillary: UnixAncillary::new(),
        }
    }
}

/// Core receive routine shared by `read`, `recvfrom`, `recvmsg`, `recvmmsg`
/// and `sendfile`.
pub(crate) async fn socket_recv<R: Resources, Net: Network<R::Network> + UnixBridge<R>>(
    sock: &ResourceSocket<R>,
    max_len: usize,
    flags: u32,
    net: &Net,
) -> Result<RecvResult<R::File, R::Network, R::Data, R::Inotify>, u64> {
    socket_recv_bounded::<R, _>(
        sock,
        max_len,
        flags,
        None,
        false,
        UnixCredentials::default(),
        net,
    )
    .await
}

async fn socket_recv_bounded<R: Resources, Net: Network<R::Network> + UnixBridge<R>>(
    sock: &ResourceSocket<R>,
    max_len: usize,
    flags: u32,
    timeout_bound: Option<u64>,
    accept_rights: bool,
    creds: UnixCredentials,
    net: &Net,
) -> Result<RecvResult<R::File, R::Network, R::Data, R::Inotify>, u64> {
    if flags & MSG_OOB != 0 {
        return Err(EOPNOTSUPP);
    }
    if sock.is_shutdown_read() && flags & MSG_ERRQUEUE == 0 {
        return Ok(RecvResult::plain(Bytes::new(), None, 0, false, true));
    }
    let nonblocking = sock.is_nonblocking() || (flags & MSG_DONTWAIT != 0);
    let peek = flags & MSG_PEEK != 0;
    let waitall = flags & MSG_WAITALL != 0 && !nonblocking && !peek;

    // Linux `net/ipv4/ip_sockglue.c:ip_recv_error` / `net/ipv6/datagram.c:ipv6_recv_error`:
    // `MSG_ERRQUEUE` always returns immediately (`EAGAIN` when the queue is empty).
    if flags & MSG_ERRQUEUE != 0 {
        if let Some(UdpSocket::Bound { socket, .. }) = sock.udp_state() {
            let req = u32::try_from(max_len).unwrap_or(u32::MAX);
            match net.udp_recv_errqueue(socket.id(), req, peek).await? {
                Some(err) => {
                    let truncated = err.original_len > max_len;
                    let data = if err.payload.len() > max_len {
                        err.payload.slice(..max_len)
                    } else {
                        err.payload.clone()
                    };
                    let peer = err.peer;
                    let original_len = err.original_len;
                    return Ok(RecvResult {
                        data,
                        peer: Some(RecvPeer::Inet(peer)),
                        full_len: original_len,
                        truncated,
                        eof: false,
                        icmp_ttl: None,
                        udp_pktinfo: None,
                        errqueue_error: Some(err),
                        ancillary: UnixAncillary::new(),
                    });
                }
                None => {
                    sock.note_read_drained();
                    return Err(EAGAIN);
                }
            }
        }
        return Err(EAGAIN);
    }

    if sock.is_netlink() {
        let (data, orig_len) = netlink::recv(sock, max_len, flags)?;
        let truncated = orig_len > data.len();
        return Ok(RecvResult {
            data: Bytes::from(data),
            peer: Some(RecvPeer::Netlink { pid: 0, groups: 0 }),
            full_len: orig_len,
            truncated,
            eof: false,
            icmp_ttl: None,
            udp_pktinfo: None,
            errqueue_error: None,
            ancillary: UnixAncillary::new(),
        });
    }

    if sock.is_packet() {
        let options = sock.options();
        let timeout = effective_timeout_bounded(
            options.time(SocketTime::ReceiveTimeout),
            nonblocking,
            timeout_bound,
        );
        let (data, orig_len, sll) = packet::recv(sock, max_len, flags, timeout, net).await?;
        let truncated = orig_len > data.len();
        return Ok(RecvResult {
            data: Bytes::from(data),
            peer: Some(RecvPeer::Packet(sll)),
            full_len: orig_len,
            truncated,
            eof: false,
            icmp_ttl: None,
            udp_pktinfo: None,
            errqueue_error: None,
            ancillary: UnixAncillary::new(),
        });
    }

    if sock.is_icmp() {
        let options = sock.options();
        let timeout = effective_timeout_bounded(
            options.time(SocketTime::ReceiveTimeout),
            nonblocking,
            timeout_bound,
        );
        let (data, peer, full_len, ttl) = icmp::recv(sock, max_len, timeout, peek, net).await?;
        let truncated = full_len > data.len();
        return Ok(RecvResult {
            data,
            peer: Some(RecvPeer::Inet(peer)),
            full_len,
            truncated,
            eof: false,
            icmp_ttl: Some(ttl),
            udp_pktinfo: None,
            errqueue_error: None,
            ancillary: UnixAncillary::new(),
        });
    }

    if sock.has_pair_transport() {
        if sock.kind().is_packet_oriented() {
            let received = match sock
                .recv_pair_with_ancillary(max_len, nonblocking, peek)
                .await
            {
                Ok(received) => received,
                Err(PairRecvError::WouldBlock) => return Err(EAGAIN),
                Err(PairRecvError::NotPair) => return Err(ENOTSOCK),
            };
            return Ok(RecvResult {
                data: received.data,
                peer: None,
                full_len: received.full_len,
                truncated: received.truncated,
                eof: received.eof,
                icmp_ttl: None,
                udp_pktinfo: None,
                errqueue_error: None,
                ancillary: received.ancillary,
            });
        }
        if max_len == 0 {
            return Ok(RecvResult::plain(Bytes::new(), None, 0, false, false));
        }
        let first = match sock
            .recv_pair_with_ancillary(max_len, nonblocking, peek)
            .await
        {
            Ok(first) => first,
            Err(PairRecvError::WouldBlock) => return Err(EAGAIN),
            Err(PairRecvError::NotPair) => return Err(ENOTSOCK),
        };
        if !waitall
            || first.eof
            || first.data.is_empty()
            || !first.ancillary.is_empty()
            || first.data.len() >= max_len
        {
            let len = first.data.len();
            return Ok(RecvResult {
                data: first.data,
                peer: None,
                full_len: len,
                truncated: false,
                eof: first.eof,
                icmp_ttl: None,
                udp_pktinfo: None,
                errqueue_error: None,
                ancillary: first.ancillary,
            });
        }
        let mut received = first.data.to_vec();
        while received.len() < max_len && !sock.pair_next_has_ancillary() {
            let need = max_len - received.len();
            match sock.recv_pair_with_ancillary(need, nonblocking, peek).await {
                Ok(chunk) if chunk.eof || chunk.data.is_empty() => break,
                Ok(chunk) => received.extend_from_slice(&chunk.data),
                Err(PairRecvError::WouldBlock) => break,
                Err(PairRecvError::NotPair) => return Err(ENOTSOCK),
            }
        }
        let len = received.len();
        return Ok(RecvResult::plain(
            Bytes::from(received),
            None,
            len,
            false,
            false,
        ));
    }

    if let Some(stream) = sock.unix_bridge_stream() {
        if max_len == 0 && !accept_rights {
            return Ok(RecvResult::plain(Bytes::new(), None, 0, false, false));
        }
        let (first_data, first_eof, first_rights) = net
            .unix_bridge_recv(
                stream.id(),
                max_len,
                nonblocking,
                peek,
                accept_rights,
                creds,
            )
            .await?;
        if !waitall
            || first_eof
            || first_data.is_empty()
            || !first_rights.is_empty()
            || first_data.len() >= max_len
        {
            let len = first_data.len();
            return Ok(RecvResult {
                data: first_data,
                peer: None,
                full_len: len,
                truncated: false,
                eof: first_eof,
                icmp_ttl: None,
                udp_pktinfo: None,
                errqueue_error: None,
                ancillary: UnixAncillary {
                    rights: first_rights,
                    creds: None,
                },
            });
        }
        let mut received = first_data.to_vec();
        while received.len() < max_len {
            let need = max_len - received.len();
            match net
                .unix_bridge_recv(stream.id(), need, false, peek, false, creds)
                .await
            {
                Ok((chunk, eof, _)) if eof || chunk.is_empty() => break,
                Ok((chunk, _, _)) => received.extend_from_slice(&chunk),
                Err(_) => break,
            }
        }
        let len = received.len();
        return Ok(RecvResult::plain(
            Bytes::from(received),
            None,
            len,
            false,
            false,
        ));
    }

    if sock.is_tcp() {
        if let Some(res) = poll_connecting(sock, net).await {
            match res {
                Ok(ConnectProgress::Pending) => return Err(EAGAIN),
                Ok(ConnectProgress::Connected) => {}
                Err(err) => {
                    let _ = sock.take_pending_error();
                    return Err(err);
                }
            }
        }
        let Some(TcpSocket::Connected {
            stream, options, ..
        }) = sock.tcp_state()
        else {
            return Err(ENOTCONN);
        };
        if max_len == 0 {
            return Ok(RecvResult::plain(Bytes::new(), None, 0, false, false));
        }
        let timeout = effective_timeout_bounded(
            options.time(SocketTime::ReceiveTimeout),
            nonblocking,
            timeout_bound,
        );
        let mut received = Vec::new();
        loop {
            let need = max_len.saturating_sub(received.len());
            if need == 0 {
                break;
            }
            let req = u32::try_from(need).unwrap_or(u32::MAX);
            match net.tcp_read(stream.id(), req, timeout, peek).await {
                Ok(Some(chunk)) if !chunk.is_empty() => {
                    received.extend_from_slice(&chunk);
                    if !waitall {
                        break;
                    }
                }
                Ok(_) => break,
                Err(ETIMEDOUT) => {
                    if received.is_empty() {
                        sock.note_read_drained();
                        return Err(EAGAIN);
                    }
                    break;
                }
                Err(err) => {
                    if received.is_empty() {
                        return Err(err);
                    }
                    break;
                }
            }
        }
        let len = received.len();
        return Ok(RecvResult::plain(
            Bytes::from(received),
            None,
            len,
            false,
            len == 0,
        ));
    }

    if let Some(vsock) = sock.vsock_state() {
        let VsockSocket::Connected {
            stream, options, ..
        } = vsock
        else {
            return Err(ENOTCONN);
        };
        if peek {
            return Err(EOPNOTSUPP);
        }
        if max_len == 0 {
            return Ok(RecvResult::plain(Bytes::new(), None, 0, false, false));
        }
        let timeout = effective_timeout_bounded(
            options.time(SocketTime::ReceiveTimeout),
            nonblocking,
            timeout_bound,
        );
        let mut received = Vec::new();
        loop {
            let need = max_len.saturating_sub(received.len());
            if need == 0 {
                break;
            }
            match net.vsock_read(stream.id(), need, timeout).await {
                Ok(Some(chunk)) if !chunk.is_empty() => {
                    received.extend_from_slice(&chunk);
                    if !waitall {
                        break;
                    }
                }
                Ok(_) => break,
                Err(ETIMEDOUT) => {
                    if received.is_empty() {
                        sock.note_read_drained();
                        return Err(EAGAIN);
                    }
                    break;
                }
                Err(err) => {
                    if received.is_empty() {
                        return Err(err);
                    }
                    break;
                }
            }
        }
        let len = received.len();
        return Ok(RecvResult::plain(
            Bytes::from(received),
            None,
            len,
            false,
            len == 0,
        ));
    }

    if let Some(udp) = sock.udp_state() {
        let UdpSocket::Bound {
            socket, options, ..
        } = udp
        else {
            return Err(EAGAIN);
        };
        let timeout = effective_timeout_bounded(
            options.time(SocketTime::ReceiveTimeout),
            nonblocking,
            timeout_bound,
        );
        let req = u32::try_from(max_len).unwrap_or(u32::MAX);
        match net
            .udp_receive_with_pktinfo(socket.id(), req, timeout, peek)
            .await
        {
            Ok(Some(packet)) => {
                let truncated = packet.original_len > max_len;
                let data = if packet.data.len() > max_len {
                    packet.data.slice(..max_len)
                } else {
                    packet.data
                };
                return Ok(RecvResult {
                    data,
                    peer: Some(RecvPeer::Inet(packet.peer)),
                    full_len: packet.original_len,
                    truncated,
                    eof: false,
                    icmp_ttl: None,
                    udp_pktinfo: packet.pktinfo,
                    errqueue_error: None,
                    ancillary: UnixAncillary::new(),
                });
            }
            Ok(None) => return Err(EAGAIN),
            Err(ETIMEDOUT) => return Err(EAGAIN),
            Err(err) => return Err(err),
        }
    }

    if sock.is_unix_dgram() {
        let received = match sock.recv_unix_dgram(max_len, nonblocking, peek).await {
            Ok(received) => received,
            Err(PairRecvError::WouldBlock) => return Err(EAGAIN),
            Err(PairRecvError::NotPair) => return Err(ENOTSOCK),
        };
        return Ok(RecvResult {
            data: received.data,
            peer: received.sender_addr.map(RecvPeer::Unix),
            full_len: received.full_len,
            truncated: received.truncated,
            eof: received.eof,
            icmp_ttl: None,
            udp_pktinfo: None,
            errqueue_error: None,
            ancillary: received.ancillary,
        });
    }

    if sock.is_unix_listening() {
        return Err(EINVAL);
    }

    if sock.is_unix_domain() {
        return Err(ENOTCONN);
    }
    if sock.raw_ip_protocol().is_some() {
        return Err(EOPNOTSUPP);
    }

    Err(ENOTSOCK)
}

async fn parse_send_dest<N: SocketNetwork, F: Clone, D: Clone, W: InotifyWatcher, M: UserMemory>(
    sock: &Socket<N, F, D, W>,
    cwd: &str,
    creds: &super::Credentials,
    memory: &M,
    addr: u64,
    addrlen: u32,
) -> Result<Option<SendDest>, u64> {
    if addr == 0 || addrlen == 0 {
        return Ok(None);
    }
    if sock.is_unix() {
        let parsed = parse_sockaddr_un(memory, addr, addrlen, cwd, false).await?;
        return Ok(Some(SendDest::Unix {
            addr: parsed,
            cwd: String::from(cwd),
            creds: creds.clone(),
        }));
    }
    if sock.is_netlink() {
        let _ = netlink::read_sockaddr_nl(memory, addr, addrlen).await?;
        return Ok(Some(SendDest::Netlink));
    }
    if sock.is_packet() {
        let sll = packet::read_sockaddr_ll(memory, addr, addrlen).await?;
        return Ok(Some(SendDest::Packet(sll)));
    }
    match parse_sockaddr(memory, addr, addrlen).await? {
        Some(a) => Ok(Some(SendDest::Inet(a))),
        None => Err(EAFNOSUPPORT),
    }
}

async fn write_recv_peer<M: UserMemory>(
    memory: &mut M,
    addr: u64,
    addrlen_ptr: u64,
    peer: RecvPeer,
) -> Result<(), u64> {
    match peer {
        RecvPeer::Inet(a) => write_sockaddr(memory, addr, addrlen_ptr, a).await,
        RecvPeer::Netlink { pid, groups } => {
            netlink::write_sockaddr_nl(memory, addr, addrlen_ptr, pid, groups).await
        }
        RecvPeer::Packet(sll) => packet::write_sockaddr_ll(memory, addr, addrlen_ptr, sll).await,
        RecvPeer::Unix(unix_addr) => {
            write_sockaddr_un(memory, addr, addrlen_ptr, Some(&unix_addr)).await
        }
    }
}

pub(crate) async fn sendto<
    R: Resources,
    M: UserMemory,
    Net: Network<R::Network> + UnixBridge<R>,
>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    cwd: &str,
    creds: &super::Credentials,
    args: [u64; 6],
    ctx: SocketContext,
    memory: &M,
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let buf_ptr = args[1];
    let len = args[2].min(MAX_RW_COUNT) as usize;
    let flags = args[3] as u32;
    let dest_ptr = args[4];
    let addrlen = args[5] as u32;

    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    let dest = match parse_send_dest(&sock, cwd, creds, memory, dest_ptr, addrlen).await {
        Ok(dest) => dest,
        Err(err) => return errno(err),
    };
    let mut data = vec![0u8; len];
    if len > 0 && memory.read(buf_ptr, &mut data).await.is_err() {
        return errno(EFAULT);
    }
    match socket_send::<R, _>(&sock, data, flags, dest, ctx, net).await {
        Ok(sent) => sent as u64,
        Err(err) => errno(err),
    }
}

pub(crate) async fn recvfrom<
    R: Resources,
    M: UserMemory,
    Net: Network<R::Network> + UnixBridge<R>,
>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    memory: &mut M,
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let buf_ptr = args[1];
    let len = args[2].min(MAX_RW_COUNT) as usize;
    let flags = args[3] as u32;
    let src_ptr = args[4];
    let addrlen_ptr = args[5];

    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    if len > 0 && memory.check_writable(buf_ptr, len).await.is_err() {
        return errno(EFAULT);
    }
    let result = match socket_recv::<R, _>(&sock, len, flags, net).await {
        Ok(result) => result,
        Err(err) => return errno(err),
    };
    if !result.data.is_empty() && memory.write(buf_ptr, &result.data).await.is_err() {
        return errno(EFAULT);
    }
    if let Some(peer) = result.peer {
        if let Err(err) = write_recv_peer(memory, src_ptr, addrlen_ptr, peer).await {
            return errno(err);
        }
    } else if src_ptr != 0
        && addrlen_ptr != 0
        && sock.is_unix_dgram()
        && let Err(err) = write_sockaddr_bytes(memory, src_ptr, addrlen_ptr, &[]).await
    {
        return errno(err);
    }
    let reported = if flags & MSG_TRUNC != 0 {
        result.full_len
    } else {
        result.data.len()
    };
    reported as u64
}

struct MsgHdr {
    msg_name: u64,
    msg_namelen: u32,
    msg_iov: u64,
    msg_iovlen: usize,
    msg_control: u64,
    msg_controllen: u64,
    msg_flags: u32,
}

async fn read_msghdr<M: UserMemory>(memory: &M, ptr: u64) -> Result<MsgHdr, u64> {
    let mut raw = [0u8; MSGHDR_LEN];
    memory.read(ptr, &mut raw).await.map_err(|_| EFAULT)?;
    let msg_name = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let msg_namelen = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let msg_iov = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    let raw_iovlen = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    if raw_iovlen > UIO_MAXIOV as u64 {
        return Err(EMSGSIZE);
    }
    let msg_control = u64::from_le_bytes(raw[32..40].try_into().unwrap());
    let msg_controllen = u64::from_le_bytes(raw[40..48].try_into().unwrap());
    let msg_flags = u32::from_le_bytes(raw[48..52].try_into().unwrap());
    Ok(MsgHdr {
        msg_name,
        msg_namelen,
        msg_iov,
        msg_iovlen: raw_iovlen as usize,
        msg_control,
        msg_controllen,
        msg_flags,
    })
}

async fn read_iovecs<M: UserMemory>(
    memory: &M,
    iov_ptr: u64,
    iovlen: usize,
) -> Result<Vec<(u64, usize)>, u64> {
    let mut iovecs = Vec::with_capacity(iovlen);
    let mut total = 0usize;
    for index in 0..iovlen {
        let mut raw = [0u8; IOVEC_LEN];
        let offset = (index as u64)
            .checked_mul(IOVEC_LEN as u64)
            .and_then(|o| iov_ptr.checked_add(o))
            .ok_or(EFAULT)?;
        memory.read(offset, &mut raw).await.map_err(|_| EFAULT)?;
        let base = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let len = usize::try_from(len).map_err(|_| EINVAL)?;
        total = total.checked_add(len).ok_or(EINVAL)?;
        if total as u64 > MAX_RW_COUNT {
            return Err(EINVAL);
        }
        iovecs.push((base, len));
    }
    Ok(iovecs)
}

/// Parses `SOL_SOCKET` ancillary messages (`SCM_RIGHTS`, `SCM_CREDENTIALS`)
/// from a `sendmsg` control buffer, following Linux v6.12
/// `net/core/scm.c:__scm_send` and `include/linux/socket.h:CMSG_OK`.
fn parse_send_cmsgs<R: Resources>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    control: &[u8],
    ctx: SocketContext,
) -> Result<ResourceAncillary<R>, u64> {
    let mut ancillary = UnixAncillary::new();
    let mut pos = 0usize;
    while control.len().saturating_sub(pos) >= CMSG_HDR_LEN {
        let remaining = control.len() - pos;
        let raw_len = u64::from_le_bytes(control[pos..pos + 8].try_into().unwrap());
        let level = i32::from_le_bytes(control[pos + 8..pos + 12].try_into().unwrap());
        let ty = i32::from_le_bytes(control[pos + 12..pos + 16].try_into().unwrap());
        let cmsg_len = usize::try_from(raw_len).map_err(|_| EINVAL)?;
        if cmsg_len < CMSG_HDR_LEN || cmsg_len > remaining {
            return Err(EINVAL);
        }
        let data = &control[pos + CMSG_HDR_LEN..pos + cmsg_len];
        if level == SOL_SOCKET {
            match ty {
                SCM_RIGHTS => {
                    let count = data.len() / 4;
                    if ancillary
                        .rights
                        .len()
                        .checked_add(count)
                        .is_none_or(|total| total > SCM_MAX_FD)
                    {
                        return Err(EINVAL);
                    }
                    if count > 0 {
                        let table = descriptors.lock();
                        for &chunk in data.as_chunks::<4>().0 {
                            let fd = i32::from_le_bytes(chunk);
                            let entry = table.get_entry(fd).ok_or(EBADF)?;
                            ancillary.rights.push(entry.to_passed());
                        }
                    }
                }
                SCM_CREDENTIALS => {
                    if data.len() != UCRED_LEN {
                        return Err(EINVAL);
                    }
                    let pid = i32::from_le_bytes(data[0..4].try_into().unwrap());
                    let uid = u32::from_le_bytes(data[4..8].try_into().unwrap());
                    let gid = u32::from_le_bytes(data[8..12].try_into().unwrap());
                    ancillary.creds = Some(ctx.validate_scm_credentials(pid, uid, gid)?);
                }
                _ => return Err(EINVAL),
            }
        }
        let step = cmsg_align(cmsg_len).ok_or(EINVAL)?;
        if step >= remaining {
            break;
        }
        pos += step;
    }
    Ok(ancillary)
}

/// Parses `IPPROTO_IP` / `IPPROTO_IPV6` control messages (`IP_PKTINFO`,
/// `IPV6_PKTINFO`) from a `sendmsg` control buffer, following Linux v6.12
/// `net/ipv4/ip_sockglue.c:ip_cmsg_send` and
/// `net/ipv6/datagram.c:ip6_datagram_send_ctl`.
fn parse_inet_send_cmsgs(control: &[u8], family: SocketFamily) -> Result<UdpSendInfo, u64> {
    let mut info = UdpSendInfo::default();
    let mut pos = 0usize;
    while control.len().saturating_sub(pos) >= CMSG_HDR_LEN {
        let remaining = control.len() - pos;
        let raw_len = u64::from_le_bytes(control[pos..pos + 8].try_into().unwrap());
        let level = i32::from_le_bytes(control[pos + 8..pos + 12].try_into().unwrap());
        let ty = i32::from_le_bytes(control[pos + 12..pos + 16].try_into().unwrap());
        let cmsg_len = usize::try_from(raw_len).map_err(|_| EINVAL)?;
        if cmsg_len < CMSG_HDR_LEN || cmsg_len > remaining {
            return Err(EINVAL);
        }
        let data = &control[pos + CMSG_HDR_LEN..pos + cmsg_len];
        match (level, ty) {
            (IPPROTO_IP, IP_PKTINFO) => {
                if data.len() != IN_PKTINFO_LEN {
                    return Err(EINVAL);
                }
                let ifindex = i32::from_le_bytes(data[0..4].try_into().unwrap());
                if ifindex < 0 {
                    return Err(EINVAL);
                }
                let spec_dst = [data[4], data[5], data[6], data[7]];
                info.ifindex = (ifindex != 0).then_some(ifindex as u32);
                info.source = (spec_dst != [0; 4]).then_some(IpAddr::V4(spec_dst));
            }
            (IPPROTO_IPV6, IPV6_PKTINFO) => {
                if family != SocketFamily::Ipv6 || data.len() != IN6_PKTINFO_LEN {
                    return Err(EINVAL);
                }
                let mut addr = [0u8; 16];
                addr.copy_from_slice(&data[0..16]);
                let ifindex = i32::from_le_bytes(data[16..20].try_into().unwrap());
                if ifindex < 0 {
                    return Err(EINVAL);
                }
                info.ifindex = (ifindex != 0).then_some(ifindex as u32);
                info.source = (addr != [0; 16]).then_some(IpAddr::V6(addr));
            }
            _ => return Err(EINVAL),
        }
        let step = cmsg_align(cmsg_len).ok_or(EINVAL)?;
        if step >= remaining {
            break;
        }
        pos += step;
    }
    Ok(info)
}

#[expect(
    clippy::too_many_arguments,
    reason = "writes one aligned cmsghdr entry into user memory while tracking control offset and truncation"
)]
async fn write_recv_cmsg<M: UserMemory>(
    memory: &mut M,
    msg_control: u64,
    msg_controllen: u64,
    ctl_off: &mut usize,
    out_flags: &mut u32,
    level: i32,
    ty: i32,
    payload: &[u8],
) -> Result<(), u64> {
    let avail = usize::try_from(msg_controllen).unwrap_or(usize::MAX);
    let rem = avail.saturating_sub(*ctl_off);
    let cmsg_len = CMSG_HDR_LEN + payload.len();
    if msg_control == 0 || rem < cmsg_len {
        *out_flags |= MSG_CTRUNC;
        return Ok(());
    }
    let write_len = cmsg_align(cmsg_len).unwrap_or(cmsg_len).min(rem);
    let mut cmsg = vec![0u8; write_len];
    cmsg[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
    cmsg[8..12].copy_from_slice(&level.to_le_bytes());
    cmsg[12..16].copy_from_slice(&ty.to_le_bytes());
    cmsg[CMSG_HDR_LEN..cmsg_len].copy_from_slice(payload);
    match msg_control.checked_add(*ctl_off as u64) {
        Some(dst) => {
            memory.write(dst, &cmsg).await.map_err(|_| EFAULT)?;
            *ctl_off += write_len;
        }
        None => {
            *out_flags |= MSG_CTRUNC;
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "sends one msghdr with descriptor table, socket, cwd, credentials, user pointer, flags, context, memory, and network"
)]
async fn sendmsg_one<R: Resources, M: UserMemory, Net: Network<R::Network> + UnixBridge<R>>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    sock: &ResourceSocket<R>,
    cwd: &str,
    creds: &super::Credentials,
    msg_ptr: u64,
    flags: u32,
    ctx: SocketContext,
    memory: &M,
    net: &Net,
) -> Result<usize, u64> {
    let hdr = read_msghdr(memory, msg_ptr).await?;
    let dest = parse_send_dest(sock, cwd, creds, memory, hdr.msg_name, hdr.msg_namelen).await?;
    let iovecs = read_iovecs(memory, hdr.msg_iov, hdr.msg_iovlen).await?;
    let (ancillary, send_info) = if hdr.msg_controllen > 0 {
        let ctl_len = usize::try_from(hdr.msg_controllen).map_err(|_| ENOBUFS)?;
        if ctl_len > MAX_CONTROL_LEN {
            return Err(ENOBUFS);
        }
        if hdr.msg_control == 0 {
            return Err(EFAULT);
        }
        let mut control = vec![0u8; ctl_len];
        memory
            .read(hdr.msg_control, &mut control)
            .await
            .map_err(|_| EFAULT)?;
        if sock.is_unix() {
            (
                parse_send_cmsgs::<R>(descriptors, &control, ctx)?,
                UdpSendInfo::default(),
            )
        } else if let Some(family) = sock.family() {
            (
                UnixAncillary::new(),
                parse_inet_send_cmsgs(&control, family)?,
            )
        } else {
            (UnixAncillary::new(), UdpSendInfo::default())
        }
    } else {
        (UnixAncillary::new(), UdpSendInfo::default())
    };
    let total: usize = iovecs.iter().map(|(_, len)| *len).sum();
    let mut data = Vec::with_capacity(total);
    for (base, len) in iovecs {
        if len == 0 {
            continue;
        }
        let start = data.len();
        data.resize(start + len, 0);
        memory
            .read(base, &mut data[start..])
            .await
            .map_err(|_| EFAULT)?;
    }
    socket_send_with_ancillary::<R, _>(sock, data, ancillary, send_info, flags, dest, ctx, net)
        .await
}

struct RecvMsgArgs {
    msg_ptr: u64,
    flags: u32,
    timeout_bound: Option<u64>,
    creds: UnixCredentials,
}

async fn recvmsg_one<R: Resources, M: UserMemory, Net: Network<R::Network> + UnixBridge<R>>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    sock: &ResourceSocket<R>,
    args: RecvMsgArgs,
    memory: &mut M,
    net: &Net,
) -> Result<(usize, bool), u64> {
    let RecvMsgArgs {
        msg_ptr,
        flags,
        timeout_bound,
        creds,
    } = args;
    let hdr = read_msghdr(memory, msg_ptr).await?;
    let iovecs = read_iovecs(memory, hdr.msg_iov, hdr.msg_iovlen).await?;
    let total: usize = iovecs.iter().map(|(_, len)| *len).sum();
    for &(base, len) in &iovecs {
        if len > 0 && memory.check_writable(base, len).await.is_err() {
            return Err(EFAULT);
        }
    }
    let cmsg_cloexec = flags & MSG_CMSG_CLOEXEC != 0;
    let mut result = socket_recv_bounded::<R, _>(
        sock,
        total,
        flags & !MSG_CMSG_CLOEXEC,
        timeout_bound,
        true,
        creds,
        net,
    )
    .await?;
    let mut offset = 0usize;
    for (base, len) in iovecs {
        if offset >= result.data.len() {
            break;
        }
        let take = len.min(result.data.len() - offset);
        if take > 0 {
            memory
                .write(base, &result.data[offset..offset + take])
                .await
                .map_err(|_| EFAULT)?;
            offset += take;
        }
    }
    let out_namelen = if let Some(peer) = result.peer {
        if hdr.msg_name != 0 {
            let mut encoded = [0u8; 2 + UNIX_PATH_MAX];
            let full = match peer {
                RecvPeer::Inet(addr) => {
                    let mut inet_buf = [0u8; SOCKADDR_IN6_LEN];
                    let len = encode_sockaddr(addr, &mut inet_buf);
                    encoded[..len].copy_from_slice(&inet_buf[..len]);
                    len
                }
                RecvPeer::Netlink { pid, groups } => {
                    encoded[0..2].copy_from_slice(&AF_NETLINK.to_ne_bytes());
                    encoded[4..8].copy_from_slice(&pid.to_ne_bytes());
                    encoded[8..12].copy_from_slice(&groups.to_ne_bytes());
                    netlink::SOCKADDR_NL_LEN
                }
                RecvPeer::Packet(sll) => {
                    encoded[0..2].copy_from_slice(&AF_PACKET.to_ne_bytes());
                    encoded[2..4].copy_from_slice(&sll.protocol.to_be_bytes());
                    encoded[4..8].copy_from_slice(&(sll.ifindex as i32).to_ne_bytes());
                    encoded[8..10].copy_from_slice(&sll.hatype.to_ne_bytes());
                    encoded[10] = sll.pkttype;
                    encoded[11] = sll.halen;
                    encoded[12..20].copy_from_slice(&sll.addr);
                    packet::SOCKADDR_LL_LEN
                }
                RecvPeer::Unix(unix_addr) => encode_sockaddr_un(Some(&unix_addr), &mut encoded),
            };
            let copy = (hdr.msg_namelen as usize).min(full);
            if copy > 0 {
                memory
                    .write(hdr.msg_name, &encoded[..copy])
                    .await
                    .map_err(|_| EFAULT)?;
            }
            full as u32
        } else {
            0
        }
    } else {
        0
    };
    // Linux `net/socket.c:___sys_recvmsg`: preserve `MSG_CMSG_CLOEXEC` in
    // output `msg_flags`.
    let mut out_flags = (flags & MSG_CMSG_CLOEXEC) | if result.truncated { MSG_TRUNC } else { 0 };
    let mut out_controllen = 0u64;
    let mut fds_touched = !result.ancillary.rights.is_empty();
    if let Some(err) = result.errqueue_error {
        out_flags |= MSG_ERRQUEUE;
        let is_v6 = err.origin == SO_EE_ORIGIN_ICMP6 || matches!(err.offender, IpAddr::V6(_));
        let (level, ty, offender_len) = if is_v6 {
            (IPPROTO_IPV6, IPV6_RECVERR, SOCKADDR_IN6_LEN)
        } else {
            (IPPROTO_IP, IP_RECVERR, SOCKADDR_IN_LEN)
        };
        let mut payload = [0u8; SOCK_EXTENDED_ERR_LEN + SOCKADDR_IN6_LEN];
        payload[0..4].copy_from_slice(&err.errno.to_le_bytes());
        payload[4] = err.origin;
        payload[5] = err.icmp_type;
        payload[6] = err.icmp_code;
        payload[7] = 0;
        payload[8..12].copy_from_slice(&err.info.to_le_bytes());
        payload[12..16].copy_from_slice(&err.data.to_le_bytes());
        if err.origin != SO_EE_ORIGIN_LOCAL {
            let mut offender_raw = [0u8; SOCKADDR_IN6_LEN];
            encode_sockaddr(
                SocketAddr {
                    ip: err.offender,
                    port: 0,
                },
                &mut offender_raw,
            );
            if let IpAddr::V6(octets) = err.offender
                && octets[0] == 0xfe
                && (octets[1] & 0xc0) == 0x80
            {
                offender_raw[24..28].copy_from_slice(&err.offender_ifindex.to_le_bytes());
            }
            payload[SOCK_EXTENDED_ERR_LEN..SOCK_EXTENDED_ERR_LEN + offender_len]
                .copy_from_slice(&offender_raw[..offender_len]);
        }
        let mut ctl_off = 0usize;
        write_recv_cmsg(
            memory,
            hdr.msg_control,
            hdr.msg_controllen,
            &mut ctl_off,
            &mut out_flags,
            level,
            ty,
            &payload[..SOCK_EXTENDED_ERR_LEN + offender_len],
        )
        .await?;
        out_controllen = ctl_off as u64;
    } else if let Some(pktinfo) = result.udp_pktinfo {
        let mut ctl_off = 0usize;
        match (pktinfo.destination, pktinfo.local_address) {
            (IpAddr::V4(dst), IpAddr::V4(spec_dst))
                if sock.options().flag(SocketFlag::RecvPktInfoV4) =>
            {
                let mut payload = [0u8; IN_PKTINFO_LEN];
                payload[0..4].copy_from_slice(&(pktinfo.ifindex as i32).to_le_bytes());
                payload[4..8].copy_from_slice(&spec_dst);
                payload[8..12].copy_from_slice(&dst);
                write_recv_cmsg(
                    memory,
                    hdr.msg_control,
                    hdr.msg_controllen,
                    &mut ctl_off,
                    &mut out_flags,
                    IPPROTO_IP,
                    IP_PKTINFO,
                    &payload,
                )
                .await?;
            }
            (IpAddr::V6(dst), _) if sock.options().flag(SocketFlag::RecvPktInfoV6) => {
                let mut payload = [0u8; IN6_PKTINFO_LEN];
                payload[0..16].copy_from_slice(&dst);
                payload[16..20].copy_from_slice(&(pktinfo.ifindex as i32).to_le_bytes());
                write_recv_cmsg(
                    memory,
                    hdr.msg_control,
                    hdr.msg_controllen,
                    &mut ctl_off,
                    &mut out_flags,
                    IPPROTO_IPV6,
                    IPV6_PKTINFO,
                    &payload,
                )
                .await?;
            }
            _ => {}
        }
        out_controllen = ctl_off as u64;
    } else if let (Some(ttl), Some(icmp_state)) = (result.icmp_ttl, sock.icmp_state())
        && icmp_state.recv_ttl
        && hdr.msg_control != 0
    {
        const CMSG_LEN_I32: u64 = 20;
        const CMSG_SPACE_I32: u64 = 24;
        if hdr.msg_controllen >= CMSG_SPACE_I32 {
            let (level, ty) = match icmp_state.family {
                SocketFamily::Ipv4 => (IPPROTO_IP, IP_TTL),
                SocketFamily::Ipv6 => (IPPROTO_IPV6, IPV6_HOPLIMIT),
            };
            let mut cmsg = [0u8; 24];
            cmsg[0..8].copy_from_slice(&CMSG_LEN_I32.to_le_bytes());
            cmsg[8..12].copy_from_slice(&level.to_le_bytes());
            cmsg[12..16].copy_from_slice(&ty.to_le_bytes());
            cmsg[16..20].copy_from_slice(&i32::from(ttl).to_le_bytes());
            memory
                .write(hdr.msg_control, &cmsg)
                .await
                .map_err(|_| EFAULT)?;
            out_controllen = CMSG_SPACE_I32;
        } else {
            out_flags |= MSG_CTRUNC;
        }
    } else if sock.is_unix() {
        // Linux `include/net/scm.h:scm_recv_unix`: emit `SCM_CREDENTIALS`
        // first (when `SO_PASSCRED` is set on the receiving socket), then
        // `SCM_RIGHTS`.
        let avail = usize::try_from(hdr.msg_controllen).unwrap_or(usize::MAX);
        let mut ctl_off = 0usize;
        let mut ctl_faulted = false;

        if !result.eof && sock.options().flag(SocketFlag::PassCred) {
            const CMSG_LEN_UCRED: usize = CMSG_HDR_LEN + UCRED_LEN; // 28
            const CMSG_SPACE_UCRED: usize = 32;
            let rem = avail.saturating_sub(ctl_off);
            if hdr.msg_control == 0 || rem < CMSG_LEN_UCRED {
                out_flags |= MSG_CTRUNC;
            } else {
                let creds = result.ancillary.creds.unwrap_or(UnixCredentials {
                    pid: 0,
                    uid: OVERFLOW_UID,
                    gid: OVERFLOW_GID,
                });
                let write_len = rem.min(CMSG_SPACE_UCRED);
                let mut cmsg = [0u8; CMSG_SPACE_UCRED];
                cmsg[0..8].copy_from_slice(&(CMSG_LEN_UCRED as u64).to_le_bytes());
                cmsg[8..12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
                cmsg[12..16].copy_from_slice(&SCM_CREDENTIALS.to_le_bytes());
                cmsg[16..20].copy_from_slice(&(creds.pid as i32).to_le_bytes());
                cmsg[20..24].copy_from_slice(&creds.uid.to_le_bytes());
                cmsg[24..28].copy_from_slice(&creds.gid.to_le_bytes());
                match hdr.msg_control.checked_add(ctl_off as u64).ok_or(()) {
                    Ok(dst) if memory.write(dst, &cmsg[..write_len]).await.is_ok() => {
                        ctl_off += write_len;
                    }
                    _ => {
                        out_flags |= MSG_CTRUNC;
                        ctl_faulted = true;
                    }
                }
            }
        }

        if !result.ancillary.rights.is_empty() {
            let total_rights = result.ancillary.rights.len();
            let rem = avail.saturating_sub(ctl_off);
            if ctl_faulted || hdr.msg_control == 0 || rem < CMSG_HDR_LEN + 4 {
                out_flags |= MSG_CTRUNC;
                result.ancillary.rights.clear();
            } else {
                let max_fds = (rem - CMSG_HDR_LEN) / 4;
                let want = total_rights.min(max_fds);
                if want < total_rights {
                    out_flags |= MSG_CTRUNC;
                }
                let cmsg_len = CMSG_HDR_LEN + want * 4;
                let write_len = cmsg_align(cmsg_len).unwrap_or(cmsg_len).min(rem);
                let dst = hdr.msg_control.checked_add(ctl_off as u64);
                let writable = match dst {
                    Some(addr) => memory.check_writable(addr, write_len).await.is_ok(),
                    None => false,
                };
                if !writable {
                    out_flags |= MSG_CTRUNC;
                    result.ancillary.rights.clear();
                } else {
                    let dst = dst.expect("checked Some above");
                    // Install all `want` descriptors atomically under the
                    // descriptor table lock; on `RLIMIT_NOFILE` overflow
                    // partway through, roll back every fd installed in this
                    // batch without leaking descriptors or open-file refs.
                    let installed: Result<Vec<i32>, ()> = {
                        let mut table = descriptors.lock();
                        let mut fds = Vec::with_capacity(want);
                        let mut ok = true;
                        for passed in result.ancillary.rights.drain(..want) {
                            let entry = Entry::<R>::from_passed(passed, cmsg_cloexec);
                            match table.insert_entry(entry) {
                                Ok(fd) => fds.push(fd as i32),
                                Err(_) => {
                                    for prev in fds.drain(..) {
                                        let _ = table.close(prev);
                                    }
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok { Ok(fds) } else { Err(()) }
                    };
                    result.ancillary.rights.clear();
                    match installed {
                        Ok(fds) => {
                            let mut cmsg = vec![0u8; write_len];
                            cmsg[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
                            cmsg[8..12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
                            cmsg[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
                            for (i, &fd) in fds.iter().enumerate() {
                                let base = CMSG_HDR_LEN + i * 4;
                                cmsg[base..base + 4].copy_from_slice(&fd.to_le_bytes());
                            }
                            if memory.write(dst, &cmsg).await.is_err() {
                                // Atomic rollback if user memory faulted after
                                // installation (e.g. concurrent munmap).
                                let mut table = descriptors.lock();
                                for fd in fds {
                                    let _ = table.close(fd);
                                }
                                out_flags |= MSG_CTRUNC;
                            } else {
                                ctl_off += write_len;
                                fds_touched = true;
                            }
                        }
                        Err(()) => {
                            out_flags |= MSG_CTRUNC;
                        }
                    }
                }
            }
        }

        out_controllen = ctl_off as u64;
    }
    // Write back `msg_namelen`, `msg_controllen`, and `msg_flags`.
    memory
        .write(msg_ptr + 8, &out_namelen.to_le_bytes())
        .await
        .map_err(|_| EFAULT)?;
    memory
        .write(msg_ptr + 40, &out_controllen.to_le_bytes())
        .await
        .map_err(|_| EFAULT)?;
    memory
        .write(msg_ptr + 48, &out_flags.to_le_bytes())
        .await
        .map_err(|_| EFAULT)?;
    let _ = hdr.msg_flags;
    let reported = if flags & MSG_TRUNC != 0 {
        result.full_len
    } else {
        result.data.len()
    };
    Ok((reported, fds_touched))
}

pub(crate) async fn sendmsg<
    R: Resources,
    M: UserMemory,
    Net: Network<R::Network> + UnixBridge<R>,
>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    cwd: &str,
    creds: &super::Credentials,
    args: [u64; 6],
    ctx: SocketContext,
    memory: &M,
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let msg_ptr = args[1];
    let flags = args[2] as u32;
    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    match sendmsg_one::<R, _, _>(
        descriptors,
        &sock,
        cwd,
        creds,
        msg_ptr,
        flags,
        ctx,
        memory,
        net,
    )
    .await
    {
        Ok(sent) => sent as u64,
        Err(err) => errno(err),
    }
}

pub(crate) async fn recvmsg<
    R: Resources,
    M: UserMemory,
    Net: Network<R::Network> + UnixBridge<R>,
>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    ctx: SocketContext,
    memory: &mut M,
    net: &Net,
) -> (u64, bool) {
    let fd = args[0] as u32 as i32;
    let msg_ptr = args[1];
    let flags = args[2] as u32;
    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return (errno(err), false),
    };
    match recvmsg_one::<R, _, _>(
        descriptors,
        &sock,
        RecvMsgArgs {
            msg_ptr,
            flags,
            timeout_bound: None,
            creds: ctx.effective_ucred(),
        },
        memory,
        net,
    )
    .await
    {
        Ok((read, fds_touched)) => (read as u64, fds_touched),
        Err(err) => (errno(err), false),
    }
}

pub(crate) async fn sendmmsg<
    R: Resources,
    M: UserMemory,
    Net: Network<R::Network> + UnixBridge<R>,
>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    cwd: &str,
    creds: &super::Credentials,
    args: [u64; 6],
    ctx: SocketContext,
    memory: &mut M,
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let vec_ptr = args[1];
    let vlen = (args[2] as u32 as usize).min(MAX_MMSG);
    let flags = args[3] as u32;
    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    let mut sent_count = 0usize;
    for index in 0..vlen {
        let Some(entry_ptr) = (index as u64)
            .checked_mul(MMSGHDR_LEN as u64)
            .and_then(|o| vec_ptr.checked_add(o))
        else {
            return if sent_count > 0 {
                sent_count as u64
            } else {
                errno(EFAULT)
            };
        };
        match sendmsg_one::<R, _, _>(
            descriptors,
            &sock,
            cwd,
            creds,
            entry_ptr,
            flags,
            ctx,
            memory,
            net,
        )
        .await
        {
            Ok(bytes) => {
                if memory
                    .write(entry_ptr + 56, &(bytes as u32).to_le_bytes())
                    .await
                    .is_err()
                {
                    return if sent_count > 0 {
                        sent_count as u64
                    } else {
                        errno(EFAULT)
                    };
                }
                sent_count += 1;
            }
            Err(err) => {
                return if sent_count > 0 {
                    sent_count as u64
                } else {
                    errno(err)
                };
            }
        }
    }
    sent_count as u64
}

pub(crate) async fn recvmmsg<
    R: Resources,
    M: UserMemory,
    Net: Network<R::Network> + UnixBridge<R> + super::Clock,
>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    ctx: SocketContext,
    memory: &mut M,
    net: &Net,
) -> (u64, bool) {
    let fd = args[0] as u32 as i32;
    let vec_ptr = args[1];
    let vlen = (args[2] as u32 as usize).min(MAX_MMSG);
    let mut flags = args[3] as u32;
    let timeout_ptr = args[4];
    let deadline = if timeout_ptr != 0 {
        let mut raw = [0u8; 16];
        if memory.read(timeout_ptr, &mut raw).await.is_err() {
            return (errno(EFAULT), false);
        }
        let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
        let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            return (errno(EINVAL), false);
        }
        let timeout_nanos = (sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nsec as u64);
        Some(net.now_nanos().saturating_add(timeout_nanos))
    } else {
        None
    };
    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return (errno(err), false),
    };
    let wait_for_one = flags & MSG_WAITFORONE != 0;
    flags &= !MSG_WAITFORONE;
    let mut recv_count = 0usize;
    let mut any_fds_touched = false;
    for index in 0..vlen {
        let timeout_bound = if let Some(end) = deadline {
            let rem = end.saturating_sub(net.now_nanos());
            if rem == 0 && recv_count > 0 {
                break;
            }
            Some(rem)
        } else {
            None
        };
        let Some(entry_ptr) = (index as u64)
            .checked_mul(MMSGHDR_LEN as u64)
            .and_then(|o| vec_ptr.checked_add(o))
        else {
            return (
                if recv_count > 0 {
                    recv_count as u64
                } else {
                    errno(EFAULT)
                },
                any_fds_touched,
            );
        };
        let iter_flags = if (wait_for_one && recv_count > 0) || timeout_bound == Some(0) {
            flags | MSG_DONTWAIT
        } else {
            flags
        };
        match recvmsg_one::<R, _, _>(
            descriptors,
            &sock,
            RecvMsgArgs {
                msg_ptr: entry_ptr,
                flags: iter_flags,
                timeout_bound,
                creds: ctx.effective_ucred(),
            },
            memory,
            net,
        )
        .await
        {
            Ok((bytes, fds_touched)) => {
                any_fds_touched |= fds_touched;
                if memory
                    .write(entry_ptr + 56, &(bytes as u32).to_le_bytes())
                    .await
                    .is_err()
                {
                    return (
                        if recv_count > 0 {
                            recv_count as u64
                        } else {
                            errno(EFAULT)
                        },
                        any_fds_touched,
                    );
                }
                recv_count += 1;
            }
            Err(err) => {
                return (
                    if recv_count > 0 {
                        recv_count as u64
                    } else {
                        errno(err)
                    },
                    any_fds_touched,
                );
            }
        }
    }
    (recv_count as u64, any_fds_touched)
}

pub(crate) async fn shutdown<R: Resources, Net: Network<R::Network>>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let how = args[1] as u32;
    if !matches!(how, SHUT_RD | SHUT_WR | SHUT_RDWR) {
        return errno(EINVAL);
    }
    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    let shut_rd = matches!(how, SHUT_RD | SHUT_RDWR);
    let shut_wr = matches!(how, SHUT_WR | SHUT_RDWR);

    if let Some((reader, writer)) = sock.pair_ends() {
        if shut_rd {
            sock.mark_shutdown_read();
            reader.close();
        }
        if shut_wr {
            sock.mark_shutdown_write();
            writer.close();
        }
        return 0;
    }

    let _ = poll_connecting(&sock, net).await;
    if let Some(tcp) = sock.tcp_state() {
        let TcpSocket::Connected { stream, .. } = tcp else {
            return errno(ENOTCONN);
        };
        if shut_rd {
            sock.mark_shutdown_read();
        }
        if shut_wr {
            sock.mark_shutdown_write();
            if let Err(err) = net.tcp_shutdown_send(stream.id()).await {
                return errno(err);
            }
        }
        return 0;
    }

    if let Some(vsock) = sock.vsock_state() {
        let VsockSocket::Connected { stream, .. } = vsock else {
            return errno(ENOTCONN);
        };
        if shut_rd {
            sock.mark_shutdown_read();
        }
        if shut_wr {
            sock.mark_shutdown_write();
        }
        if let Err(err) = net.vsock_shutdown(stream.id(), shut_rd, shut_wr).await {
            return errno(err);
        }
        return 0;
    }

    if let Some(udp) = sock.udp_state() {
        if !matches!(udp, UdpSocket::Bound { peer: Some(_), .. }) {
            return errno(ENOTCONN);
        }
        if shut_rd {
            sock.mark_shutdown_read();
        }
        if shut_wr {
            sock.mark_shutdown_write();
        }
        return 0;
    }

    if let Some(icmp_state) = sock.icmp_state() {
        if icmp_state.peer.is_none() {
            return errno(ENOTCONN);
        }
        if shut_rd {
            sock.mark_shutdown_read();
        }
        if shut_wr {
            sock.mark_shutdown_write();
        }
        return 0;
    }

    if let Some(stream) = sock.unix_bridge_stream() {
        if shut_rd {
            sock.mark_shutdown_read();
        }
        if shut_wr {
            sock.mark_shutdown_write();
        }
        if let Err(err) = net
            .unix_bridge_shutdown(stream.id(), shut_rd, shut_wr)
            .await
        {
            return errno(err);
        }
        return 0;
    }

    if sock.unix_shutdown_local(shut_rd, shut_wr) {
        return 0;
    }

    if sock.is_unix_domain() || sock.raw_ip_protocol().is_some() {
        return errno(ENOTCONN);
    }

    errno(ENOTSOCK)
}

pub(crate) async fn sendfile<
    R: Resources,
    M: super::VirtualMemory,
    O: Network<R::Network> + UnixBridge<R> + super::Stdio + super::Filesystem<R>,
>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &mut M,
    output: &mut O,
) -> u64 {
    let out_fd = args[0] as u32 as i32;
    let in_fd = args[1] as u32 as i32;
    let offset_ptr = args[2];
    let count = args[3].min(MAX_RW_COUNT) as usize;

    let (out_entry, in_entry) = {
        let table = process.shared.descriptors.lock();
        let Some(out_entry) = table.get_entry(out_fd).cloned() else {
            return errno(EBADF);
        };
        let Some(in_entry) = table.get_entry(in_fd).cloned() else {
            return errno(EBADF);
        };
        (out_entry, in_entry)
    };

    // Linux `fs/read_write.c:do_sendfile`: `in_fd` must be a readable regular
    // file (mmap-capable). Non-seekable inputs (pipes, sockets, stdin) fail
    // with `ESPIPE` when `offset != NULL` and `EINVAL` when `offset == NULL`.
    let in_open = match &in_entry.descriptor {
        Descriptor::<R>::File(open) => {
            if !matches!(
                output.file_access(open.node()),
                super::FileAccess::ReadOnly | super::FileAccess::ReadWrite
            ) {
                return errno(EBADF);
            }
            if output.file_is_directory(open.node()) {
                return errno(EINVAL);
            }
            open.clone()
        }
        _ => {
            return if offset_ptr != 0 {
                errno(ESPIPE)
            } else {
                errno(EINVAL)
            };
        }
    };

    let explicit_offset = if offset_ptr != 0 {
        if memory.check_writable(offset_ptr, 8).await.is_err() {
            return errno(EFAULT);
        }
        let mut raw = [0u8; 8];
        if memory.read(offset_ptr, &mut raw).await.is_err() {
            return errno(EFAULT);
        }
        let off = i64::from_le_bytes(raw);
        if off < 0 {
            return errno(EINVAL);
        }
        Some(off as u64)
    } else {
        None
    };

    match &out_entry.descriptor {
        Descriptor::<R>::Socket(_)
        | Descriptor::<R>::PipeWrite { .. }
        | Descriptor::<R>::Stdout
        | Descriptor::<R>::Stderr => {}
        Descriptor::<R>::File(out_open) => {
            if !matches!(
                output.file_access(out_open.node()),
                super::FileAccess::WriteOnly | super::FileAccess::ReadWrite
            ) {
                return errno(EBADF);
            }
            if output.file_is_directory(out_open.node()) {
                return errno(EINVAL);
            }
            // Linux `fs/read_write.c:do_sendfile` rejects `O_APPEND` on `out_fd`.
            if out_entry.fdflags() & helios_unix::FDFLAG_APPEND != 0 {
                return errno(EINVAL);
            }
        }
        _ => return errno(EINVAL),
    }

    if count == 0 {
        return 0;
    }

    super::memory::flush_file_shared_mappings(process, in_open.node(), memory, output).await;

    let out_nonblocking = out_entry.fdflags() & helios_unix::FDFLAG_NONBLOCK != 0;
    let mut total_sent = 0usize;

    while total_sent < count {
        let chunk_len = (count - total_sent).min(SENDFILE_CHUNK);
        // Never hold `in_open`'s position lock across `out_fd` I/O or
        // `out_open.lock_position()` — holding both deadlocks `sendfile(fd, fd, NULL, n)`
        // and concurrent opposite-direction transfers.
        let read_pos = match explicit_offset {
            Some(base) => base.saturating_add(total_sent as u64),
            None => in_open.lock_position().await.get(),
        };
        let chunk = match output.read_at(in_open.node(), read_pos, chunk_len).await {
            Ok(bytes) => bytes,
            Err(_) => {
                if total_sent > 0 {
                    break;
                }
                return errno(super::EIO);
            }
        };
        if chunk.is_empty() {
            break;
        }
        let sent = match &out_entry.descriptor {
            Descriptor::<R>::Socket(sock) => {
                match socket_send::<R, _>(
                    sock,
                    chunk.to_vec(),
                    0,
                    None,
                    SocketContext::default(),
                    output,
                )
                .await
                {
                    Ok(n) => n,
                    Err(err) => {
                        if total_sent > 0 {
                            break;
                        }
                        return errno(err);
                    }
                }
            }
            Descriptor::<R>::PipeWrite { writer, .. } => {
                let len = chunk.len();
                if out_nonblocking {
                    match writer.try_write(chunk) {
                        helios_sync::TryWrite::Written => len,
                        helios_sync::TryWrite::Full(_) => {
                            if total_sent > 0 {
                                break;
                            }
                            return errno(EAGAIN);
                        }
                        helios_sync::TryWrite::Closed => {
                            if total_sent > 0 {
                                break;
                            }
                            return errno(EPIPE);
                        }
                    }
                } else {
                    match writer.write(chunk).await {
                        Ok(()) => len,
                        Err(helios_sync::ClosedPeer) => {
                            if total_sent > 0 {
                                break;
                            }
                            return errno(EPIPE);
                        }
                    }
                }
            }
            Descriptor::<R>::Stdout => match output.write(super::Stream::Stdout, &chunk).await {
                Ok(n) => n,
                Err(err) => {
                    if total_sent > 0 {
                        break;
                    }
                    return errno(match err {
                        super::WriteError::Denied => EACCES,
                        super::WriteError::Io => EPIPE,
                        super::WriteError::Interrupted => super::EINTR,
                        super::WriteError::WouldBlock => EAGAIN,
                    });
                }
            },
            Descriptor::<R>::Stderr => match output.write(super::Stream::Stderr, &chunk).await {
                Ok(n) => n,
                Err(err) => {
                    if total_sent > 0 {
                        break;
                    }
                    return errno(match err {
                        super::WriteError::Denied => EACCES,
                        super::WriteError::Io => EPIPE,
                        super::WriteError::Interrupted => super::EINTR,
                        super::WriteError::WouldBlock => EAGAIN,
                    });
                }
            },
            Descriptor::<R>::File(out_open) => {
                let creds = process.credentials.lock().clone();
                let landed = {
                    let mut out_pos = out_open.lock_position().await;
                    let pos = WritePosition::At(out_pos.get());
                    match output.write_at(out_open.node(), pos, &chunk, &creds).await {
                        Ok(landed) => {
                            out_pos.set(landed.offset.saturating_add(landed.len as u64));
                            landed
                        }
                        Err(_) => {
                            if total_sent > 0 {
                                break;
                            }
                            return errno(super::EIO);
                        }
                    }
                };
                if landed.len > 0 {
                    super::memory::sync_write_to_shared_mappings(
                        process,
                        out_open.node(),
                        landed.offset,
                        &chunk[..landed.len],
                        memory,
                        output,
                    )
                    .await;
                }
                landed.len
            }
            _ => unreachable!(),
        };
        if explicit_offset.is_none() && sent > 0 {
            let mut pos = in_open.lock_position().await;
            pos.set(read_pos.saturating_add(sent as u64));
        }
        total_sent += sent;
        if sent < chunk_len {
            break;
        }
    }

    if let Some(base) = explicit_offset {
        let updated = base.saturating_add(total_sent as u64) as i64;
        if memory
            .write(offset_ptr, &updated.to_le_bytes())
            .await
            .is_err()
        {
            return errno(EFAULT);
        }
    }
    total_sent as u64
}

async fn read_opt_i32<M: UserMemory>(memory: &M, ptr: u64, len: u32) -> Result<i32, u64> {
    if (len as usize) < 4 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 4];
    memory.read(ptr, &mut raw).await.map_err(|_| EFAULT)?;
    Ok(i32::from_le_bytes(raw))
}

/// Reads an option value that Linux (`ip(7)`) accepts as either a 1-byte
/// `unsigned char` (`optlen == 1`) or a 4-byte `int` (`optlen >= 4`).
async fn read_opt_i32_or_u8<M: UserMemory>(memory: &M, ptr: u64, len: u32) -> Result<i32, u64> {
    if len == 1 {
        let mut raw = [0u8; 1];
        memory.read(ptr, &mut raw).await.map_err(|_| EFAULT)?;
        Ok(i32::from(raw[0]))
    } else {
        read_opt_i32(memory, ptr, len).await
    }
}

async fn write_opt_bytes<M: UserMemory>(
    memory: &mut M,
    val_ptr: u64,
    len_ptr: u64,
    bytes: &[u8],
) -> Result<(), u64> {
    let mut len_raw = [0u8; 4];
    memory
        .read(len_ptr, &mut len_raw)
        .await
        .map_err(|_| EFAULT)?;
    let avail = i32::from_le_bytes(len_raw);
    if avail < 0 {
        return Err(EINVAL);
    }
    let copy = (avail as usize).min(bytes.len());
    if copy > 0 {
        memory
            .write(val_ptr, &bytes[..copy])
            .await
            .map_err(|_| EFAULT)?;
    }
    memory
        .write(len_ptr, &(copy as u32).to_le_bytes())
        .await
        .map_err(|_| EFAULT)?;
    Ok(())
}

fn option_error_errno(err: SocketOptionError) -> u64 {
    match err {
        SocketOptionError::Unsupported => EOPNOTSUPP,
        SocketOptionError::Invalid => EINVAL,
    }
}

fn apply_hop_limit<N: SocketNetwork, F: Clone, D: Clone, W: InotifyWatcher, Net: Network<N>>(
    sock: &Socket<N, F, D, W>,
    hop_limit: u8,
    net: &Net,
) -> Result<(), u64> {
    if let Some(tcp) = sock.tcp_state() {
        match tcp {
            TcpSocket::Connected { stream, .. } | TcpSocket::Connecting { stream, .. } => {
                net.tcp_set_hop_limit(stream.id(), hop_limit)?;
            }
            TcpSocket::Listening { listener, .. } => {
                net.tcp_listener_set_hop_limit(listener.id(), hop_limit)?;
            }
            TcpSocket::Unconnected { .. } | TcpSocket::Bound { .. } => {}
        }
    } else if let Some(UdpSocket::Bound { socket, .. }) = sock.udp_state() {
        net.udp_set_hop_limit(socket.id(), hop_limit)?;
    }
    Ok(())
}

fn apply_udp_bound_options<
    N: SocketNetwork,
    F: Clone,
    D: Clone,
    W: InotifyWatcher,
    Net: Network<N>,
>(
    sock: &Socket<N, F, D, W>,
    udp_socket: N::UdpSocket,
    family: SocketFamily,
    net: &Net,
) -> Result<(), u64> {
    let options = sock.options();
    net.udp_set_hop_limit(udp_socket, options.hop_limit())?;
    if options.flag(SocketFlag::RecvErrV4) {
        net.udp_set_recverr(udp_socket, false, true)?;
    }
    if options.flag(SocketFlag::RecvErrV6) {
        net.udp_set_recverr(udp_socket, true, true)?;
    }
    net.udp_set_pmtu_discover(
        udp_socket,
        options.pmtu_discover(family == SocketFamily::Ipv6),
    )?;
    Ok(())
}

fn ip_level_matches<N: SocketNetwork, F: Clone, D: Clone, W: InotifyWatcher>(
    sock: &Socket<N, F, D, W>,
    level: i32,
) -> bool {
    match level {
        // Linux `net/ipv6/ipv6_sockglue.c:ipv6_setsockopt` delegates `SOL_IP`
        // options on non-raw IPv6 sockets to `ip_setsockopt`.
        IPPROTO_IP => {
            sock.family() == Some(SocketFamily::Ipv4)
                || (sock.family() == Some(SocketFamily::Ipv6) && sock.raw_ip_protocol().is_none())
        }
        IPPROTO_IPV6 => sock.family() == Some(SocketFamily::Ipv6),
        _ => false,
    }
}

fn validate_ifindex(ifindex: i32) -> Result<u32, u64> {
    if ifindex < 0 {
        return Err(EINVAL);
    }
    let idx = ifindex as u32;
    if idx != 0 && idx != IFINDEX_LO && idx != IFINDEX_ETH0 {
        return Err(ENODEV);
    }
    Ok(idx)
}

pub(crate) async fn setsockopt<R: Resources, M: UserMemory, Net: Network<R::Network>>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    memory: &M,
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let level = args[1] as i32;
    let optname = args[2] as i32;
    let optval = args[3];
    let optlen = args[4] as u32;

    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };

    match (level, optname) {
        (SOL_SOCKET, SO_REUSEADDR)
        | (SOL_SOCKET, SO_REUSEPORT)
        | (SOL_SOCKET, SO_KEEPALIVE)
        | (SOL_SOCKET, SO_BROADCAST)
        | (SOL_SOCKET, SO_DONTROUTE)
        | (SOL_SOCKET, SO_OOBINLINE)
        | (SOL_SOCKET, SO_PASSCRED)
        | (IPPROTO_TCP, TCP_NODELAY)
        | (IPPROTO_IP, IP_MULTICAST_LOOP)
        | (IPPROTO_IPV6, IPV6_V6ONLY)
        | (IPPROTO_IPV6, IPV6_MULTICAST_LOOP) => {
            if level == IPPROTO_TCP && !sock.is_tcp() {
                return errno(EOPNOTSUPP);
            }
            let raw_val = if (level, optname) == (IPPROTO_IP, IP_MULTICAST_LOOP) {
                read_opt_i32_or_u8(memory, optval, optlen).await
            } else {
                read_opt_i32(memory, optval, optlen).await
            };
            let val = match raw_val {
                Ok(v) => v != 0,
                Err(err) => return errno(err),
            };
            let flag = match (level, optname) {
                (SOL_SOCKET, SO_REUSEADDR) => SocketFlag::ReuseAddr,
                (SOL_SOCKET, SO_REUSEPORT) => SocketFlag::ReusePort,
                (SOL_SOCKET, SO_KEEPALIVE) => SocketFlag::KeepAlive,
                (SOL_SOCKET, SO_BROADCAST) => SocketFlag::Broadcast,
                (SOL_SOCKET, SO_DONTROUTE) => SocketFlag::DontRoute,
                (SOL_SOCKET, SO_OOBINLINE) => SocketFlag::OobInline,
                (SOL_SOCKET, SO_PASSCRED) => SocketFlag::PassCred,
                (IPPROTO_TCP, TCP_NODELAY) => SocketFlag::NoDelay,
                (IPPROTO_IP, IP_MULTICAST_LOOP) => SocketFlag::MulticastLoopV4,
                (IPPROTO_IPV6, IPV6_V6ONLY) => SocketFlag::OnlyV6,
                (IPPROTO_IPV6, IPV6_MULTICAST_LOOP) => SocketFlag::MulticastLoopV6,
                _ => unreachable!(),
            };
            match sock.set_flag(flag, val) {
                Ok(()) => 0,
                Err(err) => errno(option_error_errno(err)),
            }
        }
        (SOL_SOCKET, SO_BINDTODEVICE) => {
            let unbind = if optlen == 0 {
                true
            } else {
                let len = (optlen as usize).min(16);
                let mut name = vec![0u8; len];
                if memory.read(optval, &mut name).await.is_err() {
                    return errno(EFAULT);
                }
                let nul = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                if nul == 0 {
                    true
                } else {
                    let ifindex = match netlink::lookup_ifindex(&name[..nul]) {
                        Ok(idx) => idx,
                        Err(err) => return errno(err),
                    };
                    if let Some(pkt) = sock.packet_state() {
                        if let Err(err) = net.packet_bind(pkt.handle.id(), pkt.protocol, ifindex) {
                            return errno(err);
                        }
                        let _ = sock.with_packet_mut(|p| p.ifindex = ifindex);
                        return 0;
                    }
                    if sock.is_icmp() {
                        return 0;
                    }
                    return errno(EOPNOTSUPP);
                }
            };
            if unbind {
                if let Some(pkt) = sock.packet_state() {
                    if let Err(err) = net.packet_bind(pkt.handle.id(), pkt.protocol, 0) {
                        return errno(err);
                    }
                    let _ = sock.with_packet_mut(|p| p.ifindex = 0);
                }
                0
            } else {
                0
            }
        }
        (IPPROTO_IP, IP_PKTINFO)
        | (IPPROTO_IP, IP_RECVERR)
        | (IPPROTO_IPV6, IPV6_RECVPKTINFO)
        | (IPPROTO_IPV6, IPV6_RECVERR) => {
            if !ip_level_matches(&sock, level) {
                return errno(ENOPROTOOPT);
            }
            let raw_val = if level == IPPROTO_IP {
                read_opt_i32_or_u8(memory, optval, optlen).await
            } else {
                read_opt_i32(memory, optval, optlen).await
            };
            let val = match raw_val {
                Ok(v) => v != 0,
                Err(err) => return errno(err),
            };
            let flag = match (level, optname) {
                (IPPROTO_IP, IP_PKTINFO) => SocketFlag::RecvPktInfoV4,
                (IPPROTO_IP, IP_RECVERR) => SocketFlag::RecvErrV4,
                (IPPROTO_IPV6, IPV6_RECVPKTINFO) => SocketFlag::RecvPktInfoV6,
                (IPPROTO_IPV6, IPV6_RECVERR) => SocketFlag::RecvErrV6,
                _ => unreachable!(),
            };
            if let Err(err) = sock.set_flag(flag, val) {
                return errno(option_error_errno(err));
            }
            if matches!(
                (level, optname),
                (IPPROTO_IP, IP_RECVERR) | (IPPROTO_IPV6, IPV6_RECVERR)
            ) && let Some(UdpSocket::Bound { socket, .. }) = sock.udp_state()
                && let Err(err) = net.udp_set_recverr(socket.id(), level == IPPROTO_IPV6, val)
            {
                return errno(err);
            }
            0
        }
        (IPPROTO_IP, IP_MTU_DISCOVER) | (IPPROTO_IPV6, IPV6_MTU_DISCOVER) => {
            if !ip_level_matches(&sock, level) {
                return errno(ENOPROTOOPT);
            }
            let raw_val = if level == IPPROTO_IP {
                read_opt_i32_or_u8(memory, optval, optlen).await
            } else {
                read_opt_i32(memory, optval, optlen).await
            };
            let val = match raw_val {
                Ok(v) => v,
                Err(err) => return errno(err),
            };
            let Some(mode) = PmtuDiscoverMode::from_i32(val) else {
                return errno(EINVAL);
            };
            let is_v6 = level == IPPROTO_IPV6;
            sock.set_pmtu_discover(is_v6, mode);
            if let Some(UdpSocket::Bound { family, socket, .. }) = sock.udp_state()
                && ((is_v6 && family == SocketFamily::Ipv6)
                    || (!is_v6 && family == SocketFamily::Ipv4))
                && let Err(err) = net.udp_set_pmtu_discover(socket.id(), mode)
            {
                return errno(err);
            }
            0
        }
        (IPPROTO_IPV6, IPV6_PKTINFO) => {
            if !ip_level_matches(&sock, IPPROTO_IPV6) {
                return errno(ENOPROTOOPT);
            }
            if optlen == 0 {
                sock.set_sticky_ipv6_pktinfo(StickyIpv6PktInfo::default());
                return 0;
            }
            if (optlen as usize) < IN6_PKTINFO_LEN {
                return errno(EINVAL);
            }
            let mut raw = [0u8; IN6_PKTINFO_LEN];
            if memory.read(optval, &mut raw).await.is_err() {
                return errno(EFAULT);
            }
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&raw[0..16]);
            let ifindex =
                match validate_ifindex(i32::from_le_bytes(raw[16..20].try_into().unwrap())) {
                    Ok(idx) => idx,
                    Err(err) => return errno(err),
                };
            sock.set_sticky_ipv6_pktinfo(StickyIpv6PktInfo { addr, ifindex });
            0
        }
        (IPPROTO_IP, IP_RECVTTL) if sock.is_icmp() => {
            let val = match read_opt_i32(memory, optval, optlen).await {
                Ok(v) => v != 0,
                Err(err) => return errno(err),
            };
            let _ = sock.with_icmp_mut(|slot| slot.recv_ttl = val);
            0
        }
        (IPPROTO_IPV6, IPV6_RECVHOPLIMIT) if sock.is_icmp() => {
            let val = match read_opt_i32(memory, optval, optlen).await {
                Ok(v) => v != 0,
                Err(err) => return errno(err),
            };
            let _ = sock.with_icmp_mut(|slot| slot.recv_ttl = val);
            0
        }
        (IPPROTO_IP, IP_TOS) => match read_opt_i32_or_u8(memory, optval, optlen).await {
            Ok(_) => 0,
            Err(err) => errno(err),
        },
        (SOL_SOCKET, SO_TIMESTAMP) => match read_opt_i32(memory, optval, optlen).await {
            Ok(_) => 0,
            Err(err) => errno(err),
        },
        (IPPROTO_IPV6, IPV6_CHECKSUM) if sock.is_icmp() => {
            match read_opt_i32(memory, optval, optlen).await {
                Ok(_) => 0,
                Err(err) => errno(err),
            }
        }
        (IPPROTO_ICMPV6, ICMP6_FILTER) if sock.is_icmp() => {
            if optlen > 0
                && memory
                    .read(optval, &mut vec![0u8; (optlen as usize).min(64)])
                    .await
                    .is_err()
            {
                return errno(EFAULT);
            }
            0
        }
        (SOL_PACKET, PACKET_AUXDATA) if sock.is_packet() => {
            let val = match read_opt_i32(memory, optval, optlen).await {
                Ok(v) => v,
                Err(err) => return errno(err),
            };
            if val == 0 { 0 } else { errno(EOPNOTSUPP) }
        }
        (SOL_SOCKET, SO_RCVBUF)
        | (SOL_SOCKET, SO_SNDBUF)
        | (SOL_SOCKET, SO_RCVLOWAT)
        | (SOL_SOCKET, SO_SNDLOWAT) => {
            let val = match read_opt_i32(memory, optval, optlen).await {
                Ok(v) if v >= 0 => v as u64,
                Ok(_) => return errno(EINVAL),
                Err(err) => return errno(err),
            };
            let size = match optname {
                SO_RCVBUF => SocketSize::ReceiveBuffer,
                SO_SNDBUF => SocketSize::SendBuffer,
                SO_RCVLOWAT => SocketSize::ReceiveLowWater,
                SO_SNDLOWAT => SocketSize::SendLowWater,
                _ => unreachable!(),
            };
            match sock.set_size(size, val) {
                Ok(()) => 0,
                Err(err) => errno(option_error_errno(err)),
            }
        }
        (IPPROTO_IP, IP_TTL) | (IPPROTO_IPV6, IPV6_UNICAST_HOPS) => {
            let val = match read_opt_i32(memory, optval, optlen).await {
                Ok(-1) => 64u64,
                Ok(v) if (1..=255).contains(&v) => v as u64,
                Ok(_) => return errno(EINVAL),
                Err(err) => return errno(err),
            };
            if let Err(err) = sock.set_size(SocketSize::Ttl, val) {
                return errno(option_error_errno(err));
            }
            match apply_hop_limit(&sock, val as u8, net) {
                Ok(()) => 0,
                Err(err) => errno(err),
            }
        }
        (IPPROTO_IP, IP_MULTICAST_TTL) => {
            let val = match read_opt_i32_or_u8(memory, optval, optlen).await {
                Ok(-1) => 1u64,
                Ok(v) if (0..=255).contains(&v) => v as u64,
                Ok(_) => return errno(EINVAL),
                Err(err) => return errno(err),
            };
            match sock.set_size(SocketSize::MulticastTtlV4, val) {
                Ok(()) => 0,
                Err(err) => errno(option_error_errno(err)),
            }
        }
        (SOL_SOCKET, SO_RCVTIMEO) | (SOL_SOCKET, SO_SNDTIMEO) => {
            if (optlen as usize) < 16 {
                return errno(EINVAL);
            }
            let mut raw = [0u8; 16];
            if memory.read(optval, &mut raw).await.is_err() {
                return errno(EFAULT);
            }
            let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
            let usec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
            if sec < 0 || !(0..1_000_000).contains(&usec) {
                return errno(EINVAL);
            }
            let nanos = if sec == 0 && usec == 0 {
                None
            } else {
                Some(
                    (sec as u64)
                        .saturating_mul(1_000_000_000)
                        .saturating_add((usec as u64).saturating_mul(1_000)),
                )
            };
            let opt = if optname == SO_RCVTIMEO {
                SocketTime::ReceiveTimeout
            } else {
                SocketTime::SendTimeout
            };
            sock.set_time(opt, nanos);
            0
        }
        (SOL_SOCKET, SO_LINGER) => {
            if (optlen as usize) < 8 {
                return errno(EINVAL);
            }
            let mut raw = [0u8; 8];
            if memory.read(optval, &mut raw).await.is_err() {
                return errno(EFAULT);
            }
            let onoff = i32::from_le_bytes(raw[0..4].try_into().unwrap());
            let linger_sec = i32::from_le_bytes(raw[4..8].try_into().unwrap());
            if onoff != 0 && linger_sec < 0 {
                return errno(EINVAL);
            }
            let nanos = if onoff == 0 {
                None
            } else {
                Some((linger_sec as u64).saturating_mul(1_000_000_000))
            };
            sock.set_time(SocketTime::Linger, nanos);
            0
        }
        (IPPROTO_IP, IP_ADD_MEMBERSHIP) | (IPPROTO_IP, IP_DROP_MEMBERSHIP) => {
            let Some(udp) = sock.udp_state() else {
                return errno(ENOPROTOOPT);
            };
            if (optlen as usize) < 8 {
                return errno(EINVAL);
            }
            let mut raw = [0u8; 8];
            if memory.read(optval, &mut raw).await.is_err() {
                return errno(EFAULT);
            }
            let group = [raw[0], raw[1], raw[2], raw[3]];
            let interface = [raw[4], raw[5], raw[6], raw[7]];
            if let Err(err) = net.check_multicast_v4() {
                return errno(err);
            }
            let udp_socket = match udp {
                UdpSocket::Bound { socket, .. } => socket,
                UdpSocket::Unbound { family, options } => {
                    if optname == IP_DROP_MEMBERSHIP {
                        return errno(EINVAL);
                    }
                    if let Err(err) = net.check_udp_bind(0) {
                        return errno(err);
                    }
                    let local = SocketAddr {
                        ip: IpAddr::unspecified(family),
                        port: 0,
                    };
                    let (owned, local_port) = match net.udp_bind(local, options.hop_limit()).await {
                        Ok(bound) => bound,
                        Err(err) => return errno(err),
                    };
                    let local_address = net.encode_ip(local.ip);
                    let bound = install_udp_lazy_bind(&sock, owned, local_address, local_port);
                    if let Err(err) = apply_udp_bound_options(&sock, bound.id(), family, net) {
                        return errno(err);
                    }
                    bound
                }
            };
            let res = if optname == IP_ADD_MEMBERSHIP {
                net.udp_join_multicast_v4(udp_socket.id(), group, interface)
                    .await
            } else {
                net.udp_leave_multicast_v4(udp_socket.id(), group, interface)
                    .await
            };
            match res {
                Ok(()) => 0,
                Err(err) => errno(err),
            }
        }
        (IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP) | (IPPROTO_IPV6, IPV6_DROP_MEMBERSHIP) => {
            if !sock.is_udp() {
                return errno(ENOPROTOOPT);
            }
            if (optlen as usize) < 20 {
                return errno(EINVAL);
            }
            let mut raw = [0u8; 20];
            if memory.read(optval, &mut raw).await.is_err() {
                return errno(EFAULT);
            }
            match net.check_multicast_v6() {
                Ok(()) => errno(EOPNOTSUPP),
                Err(err) => errno(err),
            }
        }
        _ => errno(ENOPROTOOPT),
    }
}

pub(crate) async fn getsockopt<R: Resources, M: UserMemory, Net: Network<R::Network>>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    memory: &mut M,
    net: &Net,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let level = args[1] as i32;
    let optname = args[2] as i32;
    let optval = args[3];
    let optlen_ptr = args[4];

    let sock = match get_socket::<R>(descriptors, fd) {
        Ok(sock) => sock,
        Err(err) => return errno(err),
    };
    let options = sock.options();

    match (level, optname) {
        (SOL_SOCKET, SO_ERROR) => {
            let _ = poll_connecting(&sock, net).await;
            let err = sock.take_pending_error();
            match write_opt_bytes(memory, optval, optlen_ptr, &err.to_le_bytes()).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (SOL_SOCKET, SO_TYPE) => {
            let ty: i32 = match sock.kind() {
                SocketKind::Stream => SOCK_STREAM as i32,
                SocketKind::Datagram => SOCK_DGRAM as i32,
                SocketKind::Raw => SOCK_RAW as i32,
                SocketKind::SeqPacket => SOCK_SEQPACKET as i32,
            };
            match write_opt_bytes(memory, optval, optlen_ptr, &ty.to_le_bytes()).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (SOL_SOCKET, SO_PEERCRED) => {
            // Linux `net/core/sock.c:cred_to_ucred`: connected `AF_UNIX`
            // sockets report peer `(pid, euid, egid)`; unconnected/non-unix
            // sockets report `{ pid: 0, uid: -1, gid: -1 }`.
            let (pid, uid, gid) = match sock.unix_peer_credentials() {
                Some(creds) => (creds.pid as i32, creds.uid, creds.gid),
                None => (0i32, u32::MAX, u32::MAX),
            };
            let mut raw = [0u8; UCRED_LEN];
            raw[0..4].copy_from_slice(&pid.to_le_bytes());
            raw[4..8].copy_from_slice(&uid.to_le_bytes());
            raw[8..12].copy_from_slice(&gid.to_le_bytes());
            match write_opt_bytes(memory, optval, optlen_ptr, &raw).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (SOL_SOCKET, SO_PROTOCOL) => {
            let proto: i32 = if let Some(nl) = sock.netlink_state() {
                nl.protocol as i32
            } else if let Some(pkt) = sock.packet_state() {
                i32::from(pkt.protocol.to_be())
            } else if let Some(icmp_state) = sock.icmp_state() {
                icmp_state.protocol
            } else if let Some(raw_proto) = sock.raw_ip_protocol() {
                raw_proto
            } else {
                match sock.protocol() {
                    Some(TransportProtocol::Tcp) => IPPROTO_TCP,
                    Some(TransportProtocol::Udp) => IPPROTO_UDP,
                    None => 0,
                }
            };
            match write_opt_bytes(memory, optval, optlen_ptr, &proto.to_le_bytes()).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (SOL_SOCKET, SO_DOMAIN) => {
            let domain: i32 = if sock.is_netlink() {
                i32::from(AF_NETLINK)
            } else if sock.is_packet() {
                i32::from(AF_PACKET)
            } else if sock.is_vsock() {
                i32::from(AF_VSOCK)
            } else {
                match sock.family() {
                    Some(SocketFamily::Ipv4) => i32::from(AF_INET),
                    Some(SocketFamily::Ipv6) => i32::from(AF_INET6),
                    None => i32::from(AF_UNIX),
                }
            };
            match write_opt_bytes(memory, optval, optlen_ptr, &domain.to_le_bytes()).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (SOL_SOCKET, SO_ACCEPTCONN) => {
            let listening: i32 = i32::from(
                matches!(sock.tcp_state(), Some(TcpSocket::Listening { .. }))
                    || matches!(sock.vsock_state(), Some(VsockSocket::Listening { .. }))
                    || sock.is_unix_listening(),
            );
            match write_opt_bytes(memory, optval, optlen_ptr, &listening.to_le_bytes()).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (SOL_SOCKET, SO_REUSEADDR)
        | (SOL_SOCKET, SO_REUSEPORT)
        | (SOL_SOCKET, SO_KEEPALIVE)
        | (SOL_SOCKET, SO_BROADCAST)
        | (SOL_SOCKET, SO_DONTROUTE)
        | (SOL_SOCKET, SO_OOBINLINE)
        | (SOL_SOCKET, SO_PASSCRED)
        | (IPPROTO_TCP, TCP_NODELAY)
        | (IPPROTO_IP, IP_MULTICAST_LOOP)
        | (IPPROTO_IPV6, IPV6_V6ONLY)
        | (IPPROTO_IPV6, IPV6_MULTICAST_LOOP) => {
            if level == IPPROTO_TCP && !sock.is_tcp() {
                return errno(EOPNOTSUPP);
            }
            let flag = match (level, optname) {
                (SOL_SOCKET, SO_REUSEADDR) => SocketFlag::ReuseAddr,
                (SOL_SOCKET, SO_REUSEPORT) => SocketFlag::ReusePort,
                (SOL_SOCKET, SO_KEEPALIVE) => SocketFlag::KeepAlive,
                (SOL_SOCKET, SO_BROADCAST) => SocketFlag::Broadcast,
                (SOL_SOCKET, SO_DONTROUTE) => SocketFlag::DontRoute,
                (SOL_SOCKET, SO_OOBINLINE) => SocketFlag::OobInline,
                (SOL_SOCKET, SO_PASSCRED) => SocketFlag::PassCred,
                (IPPROTO_TCP, TCP_NODELAY) => SocketFlag::NoDelay,
                (IPPROTO_IP, IP_MULTICAST_LOOP) => SocketFlag::MulticastLoopV4,
                (IPPROTO_IPV6, IPV6_V6ONLY) => SocketFlag::OnlyV6,
                (IPPROTO_IPV6, IPV6_MULTICAST_LOOP) => SocketFlag::MulticastLoopV6,
                _ => unreachable!(),
            };
            let val: i32 = i32::from(options.flag(flag));
            match write_opt_bytes(memory, optval, optlen_ptr, &val.to_le_bytes()).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (SOL_SOCKET, SO_RCVBUF)
        | (SOL_SOCKET, SO_SNDBUF)
        | (SOL_SOCKET, SO_RCVLOWAT)
        | (SOL_SOCKET, SO_SNDLOWAT)
        | (IPPROTO_IP, IP_TTL)
        | (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
        | (IPPROTO_IP, IP_MULTICAST_TTL) => {
            let size = match (level, optname) {
                (SOL_SOCKET, SO_RCVBUF) => SocketSize::ReceiveBuffer,
                (SOL_SOCKET, SO_SNDBUF) => SocketSize::SendBuffer,
                (SOL_SOCKET, SO_RCVLOWAT) => SocketSize::ReceiveLowWater,
                (SOL_SOCKET, SO_SNDLOWAT) => SocketSize::SendLowWater,
                (IPPROTO_IP, IP_TTL) | (IPPROTO_IPV6, IPV6_UNICAST_HOPS) => SocketSize::Ttl,
                (IPPROTO_IP, IP_MULTICAST_TTL) => SocketSize::MulticastTtlV4,
                _ => unreachable!(),
            };
            let val = options.size(size).min(i32::MAX as u64) as i32;
            match write_opt_bytes(memory, optval, optlen_ptr, &val.to_le_bytes()).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (SOL_SOCKET, SO_RCVTIMEO) | (SOL_SOCKET, SO_SNDTIMEO) => {
            let opt = if optname == SO_RCVTIMEO {
                SocketTime::ReceiveTimeout
            } else {
                SocketTime::SendTimeout
            };
            let nanos = options.time(opt).unwrap_or(0);
            let sec = (nanos / 1_000_000_000) as i64;
            let usec = ((nanos % 1_000_000_000) / 1_000) as i64;
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&sec.to_le_bytes());
            raw[8..16].copy_from_slice(&usec.to_le_bytes());
            match write_opt_bytes(memory, optval, optlen_ptr, &raw).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (IPPROTO_IP, IP_PKTINFO)
        | (IPPROTO_IP, IP_RECVERR)
        | (IPPROTO_IPV6, IPV6_RECVPKTINFO)
        | (IPPROTO_IPV6, IPV6_RECVERR) => {
            if !ip_level_matches(&sock, level) {
                return errno(ENOPROTOOPT);
            }
            let flag = match (level, optname) {
                (IPPROTO_IP, IP_PKTINFO) => SocketFlag::RecvPktInfoV4,
                (IPPROTO_IP, IP_RECVERR) => SocketFlag::RecvErrV4,
                (IPPROTO_IPV6, IPV6_RECVPKTINFO) => SocketFlag::RecvPktInfoV6,
                (IPPROTO_IPV6, IPV6_RECVERR) => SocketFlag::RecvErrV6,
                _ => unreachable!(),
            };
            let val: i32 = i32::from(options.flag(flag));
            match write_opt_bytes(memory, optval, optlen_ptr, &val.to_le_bytes()).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (IPPROTO_IP, IP_MTU_DISCOVER) | (IPPROTO_IPV6, IPV6_MTU_DISCOVER) => {
            if !ip_level_matches(&sock, level) {
                return errno(ENOPROTOOPT);
            }
            let val = options.pmtu_discover(level == IPPROTO_IPV6).as_i32();
            match write_opt_bytes(memory, optval, optlen_ptr, &val.to_le_bytes()).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (IPPROTO_IPV6, IPV6_PKTINFO) => {
            if !ip_level_matches(&sock, IPPROTO_IPV6) {
                return errno(ENOPROTOOPT);
            }
            let sticky = options.sticky_ipv6_pktinfo();
            let mut raw = [0u8; IN6_PKTINFO_LEN];
            raw[0..16].copy_from_slice(&sticky.addr);
            raw[16..20].copy_from_slice(&(sticky.ifindex as i32).to_le_bytes());
            match write_opt_bytes(memory, optval, optlen_ptr, &raw).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (IPPROTO_IP, IP_MTU) | (IPPROTO_IPV6, IPV6_MTU) => {
            if !ip_level_matches(&sock, level) {
                return errno(ENOPROTOOPT);
            }
            let mtu = if let Some(udp) = sock.udp_state() {
                match udp {
                    UdpSocket::Bound {
                        socket,
                        peer: Some(_),
                        ..
                    } => match net.udp_mtu(socket.id()) {
                        Ok(Some(mtu)) => mtu as i32,
                        Ok(None) => return errno(ENOTCONN),
                        Err(err) => return errno(err),
                    },
                    _ => return errno(ENOTCONN),
                }
            } else if let Some(TcpSocket::Connected { .. }) = sock.tcp_state() {
                1500
            } else {
                return errno(ENOTCONN);
            };
            match write_opt_bytes(memory, optval, optlen_ptr, &mtu.to_le_bytes()).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (IPPROTO_IP, IP_RECVTTL) | (IPPROTO_IPV6, IPV6_RECVHOPLIMIT) if sock.is_icmp() => {
            let enabled = sock.icmp_state().is_some_and(|slot| slot.recv_ttl);
            match write_opt_bytes(
                memory,
                optval,
                optlen_ptr,
                &i32::from(enabled).to_le_bytes(),
            )
            .await
            {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        (SOL_SOCKET, SO_LINGER) => {
            let mut raw = [0u8; 8];
            if let Some(nanos) = options.time(SocketTime::Linger) {
                raw[0..4].copy_from_slice(&1i32.to_le_bytes());
                raw[4..8].copy_from_slice(&((nanos / 1_000_000_000) as i32).to_le_bytes());
            }
            match write_opt_bytes(memory, optval, optlen_ptr, &raw).await {
                Ok(()) => 0,
                Err(e) => errno(e),
            }
        }
        _ => errno(ENOPROTOOPT),
    }
}

/// Computes the Linux `epoll` readiness bitmask for a socket descriptor.
pub(crate) async fn socket_epoll_ready<
    N: SocketNetwork,
    F: Clone,
    D: Clone,
    W: InotifyWatcher,
    Net: Network<N>,
>(
    sock: &Socket<N, F, D, W>,
    interest: u32,
    net: &Net,
) -> u32 {
    const EPOLLIN: u32 = 0x001;
    const EPOLLOUT: u32 = 0x004;
    const EPOLLERR: u32 = 0x008;
    const EPOLLHUP: u32 = 0x010;
    const EPOLLRDNORM: u32 = 0x040;
    const EPOLLWRNORM: u32 = 0x100;
    const EPOLLRDHUP: u32 = 0x2000;

    if let Some((reader, carry_len)) = sock.pair_read_probe() {
        // Matches Linux `net/unix/af_unix.c:unix_poll`:
        // - `RCV_SHUTDOWN` (`rcv_closed`) sets `EPOLLRDHUP | EPOLLIN | EPOLLRDNORM`.
        // - `EPOLLHUP` is only raised when BOTH halves are shut down
        //   (`sk_shutdown == SHUTDOWN_MASK`, e.g., peer `close()`, `SHUT_RDWR`,
        //   or bidirectional half-close). A one-sided half-close such as
        //   `shutdown(peer, SHUT_RD)` + `shutdown(self, SHUT_WR)` keeps `EPOLLHUP`
        //   clear while the local read side remains open.
        // - Writable is still reported when `SEND_SHUTDOWN` is set (matching
        //   `unix_writable`) so `poll(POLLOUT)` wakes and surfaces `EPIPE`.
        let mut ready = 0;
        if sock.pending_error() != 0 {
            ready |= EPOLLERR;
        }
        if carry_len > 0 || reader.has_buffered_data() {
            ready |= EPOLLIN | EPOLLRDNORM;
        }
        let rcv_closed = reader.is_writer_closed() || sock.is_shutdown_read();
        let snd_closed = sock.is_shutdown_write()
            || sock
                .pair_writer()
                .is_some_and(|writer| writer.is_reader_closed());
        if rcv_closed {
            ready |= EPOLLIN | EPOLLRDNORM | EPOLLRDHUP;
        }
        if rcv_closed && snd_closed {
            ready |= EPOLLHUP;
        }
        if sock.pair_is_writable() {
            ready |= EPOLLOUT | EPOLLWRNORM;
        }
        return ready & (interest | EPOLLERR | EPOLLHUP);
    }

    if let Some((has_pending, is_shutdown)) = sock.unix_listener_ready() {
        let mut ready = 0;
        if has_pending {
            ready |= EPOLLIN | EPOLLRDNORM;
        }
        if is_shutdown {
            ready |= EPOLLIN | EPOLLRDNORM | EPOLLHUP;
        }
        return ready & (interest | EPOLLERR | EPOLLHUP);
    }

    if let Some((readable, writable)) = sock.unix_dgram_ready() {
        let mut ready = 0;
        if readable {
            ready |= EPOLLIN | EPOLLRDNORM;
        }
        if sock.is_shutdown_read() {
            ready |= EPOLLIN | EPOLLRDNORM | EPOLLRDHUP;
        }
        if sock.is_shutdown_read() && sock.is_shutdown_write() {
            ready |= EPOLLHUP;
        }
        if writable {
            ready |= EPOLLOUT | EPOLLWRNORM;
        }
        return ready & (interest | EPOLLERR | EPOLLHUP);
    }

    if let Some(stream) = sock.unix_bridge_stream() {
        let ready = match net.unix_bridge_readiness(stream.id()).await {
            Ok(state) => {
                let mut mask = 0;
                if state.readable || sock.is_shutdown_read() {
                    mask |= EPOLLIN;
                }
                if state.writable && !sock.is_shutdown_write() {
                    mask |= EPOLLOUT;
                }
                if state.hangup {
                    mask |= EPOLLIN | EPOLLRDHUP;
                    if sock.is_shutdown_write() || !state.writable {
                        mask |= EPOLLHUP;
                    }
                }
                if state.error {
                    mask |= EPOLLERR;
                }
                mask
            }
            Err(_) => EPOLLERR | EPOLLHUP,
        };
        return ready & (interest | EPOLLERR | EPOLLHUP);
    }

    if sock.is_unix_domain() {
        return (EPOLLOUT | EPOLLHUP) & (interest | EPOLLERR | EPOLLHUP);
    }

    if let Some(res) = poll_connecting(sock, net).await {
        return match res {
            Ok(ConnectProgress::Pending) => 0,
            Ok(ConnectProgress::Connected) => EPOLLOUT & (interest | EPOLLERR | EPOLLHUP),
            Err(_) => (EPOLLOUT | EPOLLERR | EPOLLHUP) & (interest | EPOLLERR | EPOLLHUP),
        };
    }

    if let Some(tcp) = sock.tcp_state() {
        let ready = match tcp {
            TcpSocket::Connected { stream, .. } => match net.tcp_readiness(stream.id()).await {
                Ok(state) => {
                    let mut mask = 0;
                    if state.readable || sock.is_shutdown_read() {
                        mask |= EPOLLIN;
                    }
                    if state.writable && !sock.is_shutdown_write() {
                        mask |= EPOLLOUT;
                    }
                    if state.hangup {
                        mask |= EPOLLIN | EPOLLRDHUP;
                        if sock.is_shutdown_write() || !state.writable {
                            mask |= EPOLLHUP;
                        }
                    }
                    // Linux `tcp_poll` (`net/ipv4/tcp.c`) sets `EPOLLERR` when
                    // `sk->sk_err != 0` (set by `tcp_reset` on peer RST, abort,
                    // or retransmission timeout).
                    if state.error {
                        mask |= EPOLLERR;
                    }
                    mask
                }
                Err(_) => EPOLLERR | EPOLLHUP,
            },
            TcpSocket::Listening { listener, .. } => {
                match net.tcp_listener_readiness(listener.id()).await {
                    Ok(state) if state.readable => EPOLLIN,
                    Ok(_) => 0,
                    Err(_) => EPOLLERR,
                }
            }
            TcpSocket::Unconnected { .. } | TcpSocket::Bound { .. } => EPOLLOUT | EPOLLHUP,
            TcpSocket::Connecting { .. } => 0,
        };
        return ready & (interest | EPOLLERR | EPOLLHUP);
    }

    if let Some(udp) = sock.udp_state() {
        let ready = match udp {
            UdpSocket::Bound { socket, .. } => match net.udp_readiness(socket.id()).await {
                Ok(state) => {
                    let mut mask = 0;
                    if state.readable {
                        mask |= EPOLLIN;
                    }
                    if state.writable {
                        mask |= EPOLLOUT;
                    }
                    if state.error {
                        mask |= EPOLLERR;
                    }
                    mask
                }
                Err(_) => EPOLLERR,
            },
            UdpSocket::Unbound { .. } => EPOLLOUT,
        };
        return ready & (interest | EPOLLERR | EPOLLHUP);
    }

    if let Some(vsock) = sock.vsock_state() {
        let ready = match vsock {
            VsockSocket::Connected { stream, .. } => {
                match net.vsock_stream_readiness(stream.id()).await {
                    Ok(state) => {
                        let mut mask = 0;
                        if state.readable || sock.is_shutdown_read() {
                            mask |= EPOLLIN;
                        }
                        if state.writable && !sock.is_shutdown_write() {
                            mask |= EPOLLOUT;
                        }
                        if state.hangup {
                            mask |= EPOLLIN | EPOLLRDHUP;
                            if sock.is_shutdown_write() || !state.writable {
                                mask |= EPOLLHUP;
                            }
                        }
                        mask
                    }
                    Err(_) => EPOLLERR | EPOLLHUP,
                }
            }
            VsockSocket::Listening { listener, .. } => {
                match net.vsock_listener_readiness(listener.id()).await {
                    Ok(state) if state.readable => EPOLLIN,
                    Ok(_) => 0,
                    Err(_) => EPOLLERR,
                }
            }
        };
        return ready & (interest | EPOLLERR | EPOLLHUP);
    }

    if sock.is_netlink() {
        let state = netlink::readiness(sock);
        let mut mask = 0;
        if state.readable {
            mask |= EPOLLIN;
        }
        if state.writable {
            mask |= EPOLLOUT;
        }
        return mask & (interest | EPOLLERR | EPOLLHUP);
    }

    if sock.is_packet() {
        let ready = match packet::readiness(sock, net).await {
            Ok(state) => {
                let mut mask = 0;
                if state.readable {
                    mask |= EPOLLIN;
                }
                if state.writable {
                    mask |= EPOLLOUT;
                }
                mask
            }
            Err(_) => EPOLLERR,
        };
        return ready & (interest | EPOLLERR | EPOLLHUP);
    }

    if sock.is_icmp() {
        let ready = match icmp::readiness(sock, net).await {
            Ok(state) => {
                let mut mask = 0;
                if state.readable {
                    mask |= EPOLLIN;
                }
                if state.writable {
                    mask |= EPOLLOUT;
                }
                mask
            }
            Err(_) => EPOLLERR,
        };
        return ready & (interest | EPOLLERR | EPOLLHUP);
    }

    0
}
