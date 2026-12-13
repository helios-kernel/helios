extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use core::future::Future;
use core::ptr;

use crate::InstanceId;
use crate::memory::{GuestResidency, SwapFaultError};
use bytes::Bytes;
use helios_hal::cpu::ProcessorId;
use helios_hal::fs::{FsError, NodeKind, WritePosition, WriteProgress};
use helios_hal::io::IoError;
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{VirtAddr, VirtRange};
use thiserror::Error;

/// A guest's scattered read buffer, registered with the TCP stack so the
/// bytes a stream received are copied out of its receive queue straight
/// into guest memory, once.
///
/// # Concurrency
///
/// One task drives the buffer: the host call that registered it, whose
/// every poll is a turn of the instance that owns the memory. Each copy
/// into it runs synchronously inside such a poll, under the lock of the
/// shard that holds the stream, and lands only on a page that the same
/// synchronous step has just seen present. A page is detached only from
/// an instance that is off every processor (see [`GuestResidency`]), so a
/// page seen present stays present until the copy is done; the check and
/// the copy never straddle an await.
///
/// A page that is out stops the copy in front of it. Whatever the stack
/// could not hand over stays in the stream's receive queue,
/// [`Self::awaits_page`] answers `true`, and [`Self::bring_in_next_page`]
/// faults the page in. That await ends the turn, and the read that is
/// retried afterwards checks every page again.
enum TcpReadBacking<'a> {
    /// Exclusively borrowed Rust slice: statically live, resident, and alias-free.
    #[cfg(any(feature = "linux", test))]
    Slice(&'a mut [u8]),
    /// Registered guest linear-memory scatter ranges with optional swap residency.
    Guest {
        memory_base: usize,
        /// `(offset, len)` spans of linear memory, in the order they fill.
        ranges: &'a [(usize, usize)],
        /// `None` on a machine that cannot swap, where every page is present.
        residency: Option<GuestResidency>,
        /// `true` when backed by a Wasm `SharedMemory` where another guest
        /// thread may concurrently read or write the same bytes.
        shared: bool,
    },
}

pub struct RegisteredTcpReadBuffer<'a> {
    backing: TcpReadBacking<'a>,
    capacity: usize,
    written: usize,
}

impl<'a> RegisteredTcpReadBuffer<'a> {
    /// A buffer over an exclusively borrowed Rust slice.
    #[cfg(any(feature = "linux", test))]
    pub(crate) fn from_slice(buf: &'a mut [u8]) -> Self {
        let capacity = buf.len();
        Self {
            backing: TcpReadBacking::Slice(buf),
            capacity,
            written: 0,
        }
    }

    /// A buffer over the `ranges` of the linear memory at `memory_base`.
    ///
    /// # Safety
    ///
    /// Every range lies inside that linear memory, which stays mapped and
    /// in place for as long as the buffer lives. When `shared` is `false`,
    /// nothing else touches those bytes meanwhile (the owning guest is
    /// suspended in the host call that holds the buffer). When `shared` is
    /// `true`, writes use atomic byte stores to avoid data races with
    /// concurrent Wasm threads. `residency` is the machine's swap, or `None`
    /// only where no guest page is ever absent.
    pub(crate) unsafe fn new(
        memory_base: usize,
        ranges: &'a [(usize, usize)],
        residency: Option<GuestResidency>,
        shared: bool,
    ) -> Self {
        let capacity = ranges.iter().fold(0usize, |total, (_, len)| {
            total
                .checked_add(*len)
                .expect("registered TCP receive buffer capacity overflowed")
        });
        Self {
            backing: TcpReadBacking::Guest {
                memory_base,
                ranges,
                residency,
                shared,
            },
            capacity,
            written: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    pub const fn written(&self) -> usize {
        self.written
    }

    /// Whether the page the next byte lands on is swapped out, so the
    /// buffer takes nothing until [`Self::bring_in_next_page`] has run.
    pub fn awaits_page(&self) -> bool {
        self.next_page().is_some_and(|(residency, next)| {
            residency.first_swapped(VirtRange::new(next, 1)).is_some()
        })
    }

    /// Faults in the page the next byte lands on, if it is out. Present
    /// once this resolves, and only then: the caller retries its read,
    /// which checks again in the poll that copies.
    pub async fn bring_in_next_page(&self) -> Result<(), SwapFaultError> {
        let Some((residency, next)) = self.next_page() else {
            return Ok(());
        };
        match residency.fault_in_first_swapped(VirtRange::new(next, 1)) {
            Some(fault) => fault.await,
            None => Ok(()),
        }
    }

    /// The machine's swap and the host address of the next byte, while
    /// the buffer has room on a machine that swaps.
    fn next_page(&self) -> Option<(&GuestResidency, VirtAddr)> {
        match &self.backing {
            #[cfg(any(feature = "linux", test))]
            TcpReadBacking::Slice(_) => None,
            TcpReadBacking::Guest {
                memory_base,
                ranges,
                residency,
                ..
            } => {
                let residency = residency.as_ref()?;
                let mut skip = self.written;
                for &(start, len) in *ranges {
                    if skip < len {
                        let addr = memory_base
                            .checked_add(start)
                            .and_then(|v| v.checked_add(skip))
                            .expect("registered TCP receive buffer address overflowed");
                        return Some((residency, VirtAddr::new(addr)));
                    }
                    skip -= len;
                }
                None
            }
        }
    }
}

impl helios_netstack::TcpReceiveBuffer for RegisteredTcpReadBuffer<'_> {
    /// No room while the next page is out, which is what makes the stack
    /// leave its bytes queued.
    fn remaining_capacity(&self) -> usize {
        if self.awaits_page() {
            return 0;
        }
        self.capacity - self.written
    }

    /// Copies as much of `bytes` as fits, a page at a time for guest memory,
    /// each page checked present just before it is written, and stops in
    /// front of the first page that is out.
    fn write_from(&mut self, bytes: &[u8]) -> usize {
        let taken = match &mut self.backing {
            #[cfg(any(feature = "linux", test))]
            TcpReadBacking::Slice(buf) => {
                let remaining = &mut buf[self.written..];
                let count = remaining.len().min(bytes.len());
                remaining[..count].copy_from_slice(&bytes[..count]);
                count
            }
            TcpReadBacking::Guest {
                memory_base,
                ranges,
                residency,
                shared,
            } => {
                let mut taken = 0usize;
                let mut skip = self.written;
                'ranges: for &(start, len) in *ranges {
                    if taken == bytes.len() {
                        break;
                    }
                    if skip >= len {
                        skip -= len;
                        continue;
                    }
                    let mut offset = skip;
                    skip = 0;
                    while offset < len && taken < bytes.len() {
                        let at = memory_base
                            .checked_add(start)
                            .and_then(|v| v.checked_add(offset))
                            .expect("registered TCP receive buffer address overflowed");
                        let page_end = (at / PhysFrame::SIZE + 1) * PhysFrame::SIZE;
                        let span = (page_end - at).min(len - offset).min(bytes.len() - taken);
                        let is_present = residency.as_ref().is_none_or(|residency| {
                            residency
                                .first_swapped(VirtRange::new(VirtAddr::new(at), span))
                                .is_none()
                        });
                        if !is_present {
                            break 'ranges;
                        }
                        if *shared {
                            let dst = at as *mut u8;
                            for (index, &byte) in bytes[taken..taken + span].iter().enumerate() {
                                let slot = dst.wrapping_add(index);
                                // SAFETY: the span lies inside the validated shared linear
                                // memory on a page just seen present; `AtomicU8` stores
                                // avoid data races with concurrent Wasm threads.
                                let atomic =
                                    unsafe { core::sync::atomic::AtomicU8::from_ptr(slot) };
                                atomic.store(byte, core::sync::atomic::Ordering::Relaxed);
                            }
                        } else {
                            // SAFETY: `taken < bytes.len()` is checked by the loop guard,
                            // so `bytes.as_ptr().add(taken)` stays within `bytes`.
                            let src = unsafe { bytes.as_ptr().add(taken) };
                            // SAFETY: the span lies inside the linear memory the
                            // constructor's contract names, on a page this step has
                            // just seen present, `src` has at least `span` readable
                            // bytes (`span <= bytes.len() - taken`), and the copy
                            // completes before anything can await (see the type's
                            // concurrency notes).
                            unsafe {
                                ptr::copy_nonoverlapping(src, at as *mut u8, span);
                            }
                        }
                        offset += span;
                        taken += span;
                    }
                }
                taken
            }
        };
        self.written += taken;
        taken
    }
}

/// A TCP write's bytes, produced one piece at a time in memory the
/// interface transmits from ([`ComponentNetworkService::tcp_payload`]).
///
/// Each piece is at most one socket's send buffer
/// ([`helios_netstack::TCP_TRANSMIT_BUFFER_BYTES`]), so a write drawn
/// through this iterator holds one piece of transmit memory beyond what
/// the socket's send queue holds, however long the write.
/// `fill(offset, piece)` copies bytes `offset..offset + piece.len()` of
/// the write into `piece`: the one copy the write makes, straight from
/// the caller's memory. It runs when the
/// writer asks for the next piece, after the previous one was queued, so
/// the source has to stay readable for the whole write — a guest call
/// that blocks its caller, or a stream buffer the guest has lent until
/// it is marked read.
pub struct TcpPayloadPieces<'a, Net, Fill> {
    service: &'a Net,
    len: usize,
    offset: usize,
    fill: Fill,
}

impl<Net, Fill> Iterator for TcpPayloadPieces<'_, Net, Fill>
where
    Net: ComponentNetworkService,
    Fill: FnMut(usize, &mut [u8]),
{
    type Item = Result<Bytes, TcpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset == self.len {
            return None;
        }
        let offset = self.offset;
        let piece_len = (self.len - offset).min(helios_netstack::TCP_TRANSMIT_BUFFER_BYTES);
        let fill = &mut self.fill;
        let piece = self
            .service
            .tcp_payload(piece_len, |piece| fill(offset, piece));
        if piece.is_ok() {
            self.offset += piece_len;
        }
        Some(piece)
    }
}

/// A [`Bytes`] payload produced one piece at a time in memory the interface
/// transmits from ([`ComponentNetworkService::tcp_payload`]).
pub struct TcpBytesPieces<Net> {
    service: Net,
    bytes: Bytes,
    offset: usize,
}

impl<Net: ComponentNetworkService> Iterator for TcpBytesPieces<Net> {
    type Item = Result<Bytes, TcpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset == self.bytes.len() {
            return None;
        }
        let offset = self.offset;
        let piece_len = (self.bytes.len() - offset).min(helios_netstack::TCP_TRANSMIT_BUFFER_BYTES);
        let slice = &self.bytes[offset..offset + piece_len];
        let piece = self
            .service
            .tcp_payload(piece_len, |piece| piece.copy_from_slice(slice));
        if piece.is_ok() {
            self.offset += piece_len;
        }
        Some(piece)
    }
}

/// What a read into a [`RegisteredTcpReadBuffer`] came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpReadInto {
    /// This many bytes landed in the buffer: fewer than it holds only
    /// when the stream had fewer queued, and none only for a buffer with
    /// no room.
    Data(usize),
    /// The peer's send side is done.
    Eof,
    /// Bytes were waiting, but the page they would land on could not be
    /// brought back from swap: the guest's memory is gone. The bytes are
    /// still queued on the stream.
    PageLost(SwapFaultError),
}

#[derive(Clone, Debug)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ExecResult {
    pub instance_id: InstanceId,
    pub exit_code: u32,
    pub output: ExecOutput,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum PingErrorKind {
    #[error("host could not be resolved")]
    UnresolvedHost,
    #[error("operation timed out")]
    Timeout,
    #[error("network service is unavailable")]
    Unavailable,
    #[error("internal network error")]
    Internal,
}

impl PingErrorKind {
    pub const fn from_io(error: IoError) -> Self {
        match error {
            IoError::Unsupported
            | IoError::PermissionDenied
            | IoError::ReadOnly
            | IoError::Replenishing
            | IoError::Exhausted => PingErrorKind::Unavailable,
            IoError::NotFound
            | IoError::AlreadyExists
            | IoError::NotDirectory
            | IoError::IsDirectory
            | IoError::DirectoryNotEmpty
            | IoError::InvalidBufferLength { .. }
            | IoError::InvalidDeviceConfig(_)
            | IoError::OutOfBounds
            | IoError::DeviceFault => PingErrorKind::Internal,
        }
    }
}

#[derive(Clone, Debug, Error)]
#[error("{kind}: {detail}")]
pub struct PingError {
    pub kind: PingErrorKind,
    pub detail: NetworkErrorDetail,
}

impl PingError {
    pub const fn from_io(error: IoError, detail: NetworkErrorDetail) -> Self {
        Self {
            kind: PingErrorKind::from_io(error),
            detail,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Address {
    octets: [u8; 4],
}

impl Ipv4Address {
    pub const fn new(octets: [u8; 4]) -> Self {
        Self { octets }
    }

    pub const fn octets(self) -> [u8; 4] {
        self.octets
    }

    pub fn write_dotted_decimal(self, buffer: &mut [u8; 15]) -> &str {
        let mut cursor = 0;
        for (index, octet) in self.octets.into_iter().enumerate() {
            if index != 0 {
                buffer[cursor] = b'.';
                cursor += 1;
            }
            cursor += write_decimal_u8(octet, &mut buffer[cursor..]);
        }
        // SAFETY: all bytes written by `write_decimal_u8` and the separators
        // above are ASCII digits or dots.
        unsafe { core::str::from_utf8_unchecked(&buffer[..cursor]) }
    }
}

fn write_decimal_u8(value: u8, buffer: &mut [u8]) -> usize {
    if value >= 100 {
        buffer[0] = b'0' + (value / 100);
        buffer[1] = b'0' + ((value / 10) % 10);
        buffer[2] = b'0' + (value % 10);
        3
    } else if value >= 10 {
        buffer[0] = b'0' + (value / 10);
        buffer[1] = b'0' + (value % 10);
        2
    } else {
        buffer[0] = b'0' + value;
        1
    }
}

#[derive(Clone, Debug)]
pub struct PingReply {
    /// The address that answered, in whichever family the echo request
    /// went out.
    pub address: NetworkIpAddress,
    pub round_trip_nanos: u64,
    pub payload_bytes: u16,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum DnsErrorKind {
    #[error("host could not be resolved")]
    UnresolvedHost,
    #[error("operation timed out")]
    Timeout,
    #[error("DNS service is unavailable")]
    Unavailable,
    #[error("internal DNS error")]
    Internal,
}

impl DnsErrorKind {
    pub const fn from_io(error: IoError) -> Self {
        match error {
            IoError::Unsupported
            | IoError::PermissionDenied
            | IoError::ReadOnly
            | IoError::Replenishing
            | IoError::Exhausted => DnsErrorKind::Unavailable,
            IoError::NotFound
            | IoError::AlreadyExists
            | IoError::NotDirectory
            | IoError::IsDirectory
            | IoError::DirectoryNotEmpty
            | IoError::InvalidBufferLength { .. }
            | IoError::InvalidDeviceConfig(_)
            | IoError::OutOfBounds
            | IoError::DeviceFault => DnsErrorKind::Internal,
        }
    }
}

#[derive(Clone, Debug, Error)]
#[error("{kind}: {detail}")]
pub struct DnsError {
    pub kind: DnsErrorKind,
    pub detail: NetworkErrorDetail,
}

impl DnsError {
    pub const fn from_io(error: IoError, detail: NetworkErrorDetail) -> Self {
        Self {
            kind: DnsErrorKind::from_io(error),
            detail,
        }
    }
}

/// Usable RFC 9460 Type 65 (`HTTPS`) service parameters resolved for an origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsRecord {
    /// ALPN protocol identifiers from `SvcParamKey` 1, in wire order.
    pub alpn: Vec<String>,
    /// Alternative port from `SvcParamKey` 3, when overridden.
    pub port: Option<u16>,
    /// Minimum TTL across the answer chain, in nanoseconds.
    pub ttl_nanos: u64,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum TcpErrorKind {
    #[error("host could not be resolved")]
    UnresolvedHost,
    #[error("operation timed out")]
    Timeout,
    #[error("connection reset by peer")]
    ConnectionReset,
    #[error("connection aborted")]
    ConnectionAborted,
    #[error("permission denied")]
    PermissionDenied,
    #[error("TCP service is unavailable")]
    Unavailable,
    #[error("internal TCP error")]
    Internal,
}

impl TcpErrorKind {
    pub const fn from_io(error: IoError) -> Self {
        match error {
            IoError::PermissionDenied | IoError::ReadOnly => TcpErrorKind::PermissionDenied,
            IoError::Unsupported | IoError::Replenishing | IoError::Exhausted => {
                TcpErrorKind::Unavailable
            }
            IoError::NotFound
            | IoError::AlreadyExists
            | IoError::NotDirectory
            | IoError::IsDirectory
            | IoError::DirectoryNotEmpty
            | IoError::InvalidBufferLength { .. }
            | IoError::InvalidDeviceConfig(_)
            | IoError::OutOfBounds
            | IoError::DeviceFault => TcpErrorKind::Internal,
        }
    }
}

#[derive(Clone, Debug, Error)]
#[error("{kind}: {detail}")]
pub struct TcpError {
    pub kind: TcpErrorKind,
    pub detail: NetworkErrorDetail,
}

impl TcpError {
    pub const fn from_io(error: IoError, detail: NetworkErrorDetail) -> Self {
        Self {
            kind: TcpErrorKind::from_io(error),
            detail,
        }
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum UdpErrorKind {
    #[error("host could not be resolved")]
    UnresolvedHost,
    #[error("address family is not supported")]
    Unsupported,
    #[error("operation timed out")]
    Timeout,
    #[error("permission denied")]
    PermissionDenied,
    #[error("UDP service is unavailable")]
    Unavailable,
    #[error("internal UDP error")]
    Internal,
}

impl UdpErrorKind {
    pub const fn from_io(error: IoError) -> Self {
        match error {
            IoError::Unsupported
            | IoError::PermissionDenied
            | IoError::ReadOnly
            | IoError::Replenishing
            | IoError::Exhausted => UdpErrorKind::Unavailable,
            IoError::NotFound
            | IoError::AlreadyExists
            | IoError::NotDirectory
            | IoError::IsDirectory
            | IoError::DirectoryNotEmpty
            | IoError::InvalidBufferLength { .. }
            | IoError::InvalidDeviceConfig(_)
            | IoError::OutOfBounds
            | IoError::DeviceFault => UdpErrorKind::Internal,
        }
    }
}

#[derive(Clone, Debug, Error)]
#[error("{kind}: {detail}")]
pub struct UdpError {
    pub kind: UdpErrorKind,
    pub detail: NetworkErrorDetail,
}

impl UdpError {
    pub const fn from_io(error: IoError, detail: NetworkErrorDetail) -> Self {
        Self {
            kind: UdpErrorKind::from_io(error),
            detail,
        }
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum NetworkErrorDetail {
    #[error("network configuration timed out")]
    NetworkConfigurationTimeout,
    #[error("network service is unavailable")]
    NetworkServiceUnavailable,
    #[error("network authority is missing required rights")]
    NetworkAuthorityMissing,
    #[error("privileged bind authority is required for this port")]
    PrivilegedBindDenied,
    #[error("requested local address is not available")]
    AddressNotAvailable,
    #[error("virtio network device advance failed")]
    VirtioAdvanceFailed,
    #[error("DNS servers are not configured")]
    DnsServersUnavailable,
    #[error("DNS query could not be started")]
    DnsQueryStartFailed,
    #[error("DNS lookup timed out")]
    DnsLookupTimeout,
    #[error("DNS lookup failed")]
    DnsLookupFailed,
    #[error("DNS lookup returned no IPv4 address")]
    DnsNoIpv4Address,
    #[error("address family is not supported by this operation")]
    UnsupportedAddressFamily,
    #[error("DNS result is not ready")]
    DnsResultNotReady,
    #[error("ICMP echo request timed out")]
    IcmpEchoTimeout,
    #[error("ICMP echo request could not be queued")]
    IcmpQueueFailed,
    #[error("TCP connect timed out")]
    TcpConnectTimeout,
    #[error("TCP connect could not be started")]
    TcpConnectStartFailed,
    #[error("TCP stream closed during connect")]
    TcpClosedDuringConnect,
    #[error("TCP remote port is unreachable")]
    TcpRemotePortUnreachable,
    #[error("TCP remote network is unreachable")]
    TcpRemoteNetworkUnreachable,
    #[error("TCP remote host is unreachable")]
    TcpRemoteHostUnreachable,
    #[error("TCP remote protocol is unreachable")]
    TcpRemoteProtocolUnreachable,
    #[error("TCP remote communication is prohibited")]
    TcpRemoteCommunicationProhibited,
    #[error("TCP listen could not be started")]
    TcpListenStartFailed,
    #[error("TCP accept timed out")]
    TcpAcceptTimeout,
    #[error("TCP listener closed unexpectedly")]
    TcpListenerClosedUnexpectedly,
    #[error("TCP write timed out")]
    TcpWriteTimeout,
    #[error("TCP write could not be queued")]
    TcpWriteQueueFailed,
    /// The interface's transmit memory has none free now and more is on
    /// its way. A write awaits it and asks again.
    #[error("transmit memory is being replenished")]
    TransmitMemoryReplenishing,
    /// The interface's transmit memory cannot grow. A write waits for
    /// queued payloads to leave the wire, as it does for a full send
    /// queue.
    #[error("transmit memory is exhausted")]
    TransmitMemoryExhausted,
    #[error("TCP stream is no longer writable")]
    TcpNoLongerWritable,
    #[error("TCP read timed out")]
    TcpReadTimeout,
    #[error("TCP connection was reset by the peer")]
    TcpConnectionReset,
    #[error("TCP connection was aborted")]
    TcpConnectionAborted,
    #[error("TCP peer stopped acknowledging")]
    TcpPeerUnresponsive,
    #[error("TCP receive failed")]
    TcpReceiveFailed,
    #[error("TCP stream closed unexpectedly")]
    TcpClosedUnexpectedly,
    #[error("no ephemeral TCP ports are available")]
    TcpNoEphemeralPorts,
    #[error("no TCP socket slots are available")]
    TcpNoSocketSlots,
    #[error("UDP send timed out")]
    UdpSendTimeout,
    #[error("UDP receive timed out")]
    UdpReceiveTimeout,
    #[error("UDP local port is already in use")]
    UdpPortInUse,
    #[error("UDP bind failed")]
    UdpBindFailed,
    #[error("UDP connect failed")]
    UdpConnectFailed,
    #[error("UDP disconnect failed")]
    UdpDisconnectFailed,
    #[error("UDP datagram exceeds transmit capacity")]
    UdpDatagramTooLarge,
    #[error("UDP datagram could not be queued")]
    UdpQueueFailed,
    #[error("UDP receive failed")]
    UdpReceiveFailed,
    #[error("UDP remote port is unreachable")]
    UdpRemotePortUnreachable,
    #[error("UDP remote network is unreachable")]
    UdpRemoteNetworkUnreachable,
    #[error("UDP remote host is unreachable")]
    UdpRemoteHostUnreachable,
    #[error("UDP remote protocol is unreachable")]
    UdpRemoteProtocolUnreachable,
    #[error("UDP remote communication is prohibited")]
    UdpRemoteCommunicationProhibited,
    #[error("no ephemeral UDP ports are available")]
    UdpNoEphemeralPorts,
    #[error("UDP multicast interface is unavailable")]
    UdpMulticastInterfaceUnavailable,
    #[error("UDP multicast group could not be joined")]
    UdpMulticastJoinFailed,
    #[error("UDP multicast group could not be left")]
    UdpMulticastLeaveFailed,
    #[error("requested network interface does not exist")]
    UdpInterfaceUnavailable,
    #[error("unknown TCP stream")]
    UnknownTcpStream,
    #[error("unknown UDP socket")]
    UnknownUdpSocket,
    #[error("internal network invariant failed")]
    InternalInvariant,
}

impl NetworkErrorDetail {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkConfigurationTimeout => "network configuration timed out",
            Self::NetworkServiceUnavailable => "network service is unavailable",
            Self::NetworkAuthorityMissing => "network authority is missing required rights",
            Self::PrivilegedBindDenied => "privileged bind authority is required for this port",
            Self::AddressNotAvailable => "requested local address is not available",
            Self::VirtioAdvanceFailed => "virtio network device advance failed",
            Self::DnsServersUnavailable => "DNS servers are not configured",
            Self::DnsQueryStartFailed => "DNS query could not be started",
            Self::DnsLookupTimeout => "DNS lookup timed out",
            Self::DnsLookupFailed => "DNS lookup failed",
            Self::DnsNoIpv4Address => "DNS lookup returned no IPv4 address",
            Self::UnsupportedAddressFamily => "address family is not supported by this operation",
            Self::DnsResultNotReady => "DNS result is not ready",
            Self::IcmpEchoTimeout => "ICMP echo request timed out",
            Self::IcmpQueueFailed => "ICMP echo request could not be queued",
            Self::TcpConnectTimeout => "TCP connect timed out",
            Self::TcpConnectStartFailed => "TCP connect could not be started",
            Self::TcpClosedDuringConnect => "TCP stream closed during connect",
            Self::TcpRemotePortUnreachable => "TCP remote port is unreachable",
            Self::TcpRemoteNetworkUnreachable => "TCP remote network is unreachable",
            Self::TcpRemoteHostUnreachable => "TCP remote host is unreachable",
            Self::TcpRemoteProtocolUnreachable => "TCP remote protocol is unreachable",
            Self::TcpRemoteCommunicationProhibited => "TCP remote communication is prohibited",
            Self::TcpListenStartFailed => "TCP listen could not be started",
            Self::TcpAcceptTimeout => "TCP accept timed out",
            Self::TcpListenerClosedUnexpectedly => "TCP listener closed unexpectedly",
            Self::TcpWriteTimeout => "TCP write timed out",
            Self::TcpWriteQueueFailed => "TCP write could not be queued",
            Self::TransmitMemoryReplenishing => "transmit memory is being replenished",
            Self::TransmitMemoryExhausted => "transmit memory is exhausted",
            Self::TcpNoLongerWritable => "TCP stream is no longer writable",
            Self::TcpReadTimeout => "TCP read timed out",
            Self::TcpConnectionReset => "TCP connection was reset by the peer",
            Self::TcpConnectionAborted => "TCP connection was aborted",
            Self::TcpPeerUnresponsive => "TCP peer stopped acknowledging",
            Self::TcpReceiveFailed => "TCP receive failed",
            Self::TcpClosedUnexpectedly => "TCP stream closed unexpectedly",
            Self::TcpNoEphemeralPorts => "no ephemeral TCP ports are available",
            Self::TcpNoSocketSlots => "no TCP socket slots are available",
            Self::UdpSendTimeout => "UDP send timed out",
            Self::UdpReceiveTimeout => "UDP receive timed out",
            Self::UdpPortInUse => "UDP local port is already in use",
            Self::UdpBindFailed => "UDP bind failed",
            Self::UdpConnectFailed => "UDP connect failed",
            Self::UdpDisconnectFailed => "UDP disconnect failed",
            Self::UdpDatagramTooLarge => "UDP datagram exceeds transmit capacity",
            Self::UdpQueueFailed => "UDP datagram could not be queued",
            Self::UdpReceiveFailed => "UDP receive failed",
            Self::UdpRemotePortUnreachable => "UDP remote port is unreachable",
            Self::UdpRemoteNetworkUnreachable => "UDP remote network is unreachable",
            Self::UdpRemoteHostUnreachable => "UDP remote host is unreachable",
            Self::UdpRemoteProtocolUnreachable => "UDP remote protocol is unreachable",
            Self::UdpRemoteCommunicationProhibited => "UDP remote communication is prohibited",
            Self::UdpNoEphemeralPorts => "no ephemeral UDP ports are available",
            Self::UdpMulticastInterfaceUnavailable => "UDP multicast interface is unavailable",
            Self::UdpMulticastJoinFailed => "UDP multicast group could not be joined",
            Self::UdpMulticastLeaveFailed => "UDP multicast group could not be left",
            Self::UdpInterfaceUnavailable => "requested network interface does not exist",
            Self::UnknownTcpStream => "unknown TCP stream",
            Self::UnknownUdpSocket => "unknown UDP socket",
            Self::InternalInvariant => "internal network invariant failed",
        }
    }
}

#[derive(Clone, Debug)]
pub struct UdpDatagram {
    pub address: NetworkIpAddress,
    pub port: u16,
    pub destination: NetworkIpAddress,
    pub local_address: NetworkIpAddress,
    pub ifindex: u32,
    pub bytes: Bytes,
    /// Full payload length of the datagram before truncation to the caller's buffer.
    pub original_len: usize,
}

/// One extended error dequeued from a UDP socket's `MSG_ERRQUEUE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpExtendedErrorRecord {
    pub origin: helios_netstack::UdpErrorOrigin,
    pub kind: helios_netstack::UdpExtendedErrorKind,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub info: u32,
    pub offender: NetworkIpAddress,
    pub offender_ifindex: u32,
    pub original_destination: NetworkIpAddress,
    pub original_destination_port: u16,
    pub payload: Bytes,
    pub original_len: usize,
}

/// One raw link-layer Ethernet frame delivered to an `AF_PACKET` socket.
#[derive(Clone, Debug)]
pub struct PacketFrame {
    /// Linux interface index (`1` = `lo`, `2` = `eth0`).
    pub ifindex: u32,
    /// Ethernet protocol (EtherType) in host byte order (for example `0x0800`).
    pub protocol: u16,
    /// Frame bytes, truncated to the caller's requested maximum length.
    pub bytes: Bytes,
    /// Full original frame length before truncation.
    pub original_len: usize,
}

/// One ICMP / ICMPv6 packet delivered to an open ICMP echo socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcmpEchoDatagram {
    /// Remote sender IP address.
    pub source: NetworkIpAddress,
    /// Local destination IP address.
    pub destination: NetworkIpAddress,
    /// Received IPv4 TTL or IPv6 hop limit.
    pub ttl: u8,
    /// Raw ICMP / ICMPv6 payload starting at the ICMP type byte.
    pub payload: Bytes,
}

#[derive(Clone, Debug)]
pub struct UdpBinding<Socket> {
    pub socket: Socket,
    pub local_port: u16,
}

#[derive(Clone, Debug)]
pub struct TcpListener<Listener> {
    pub listener: Listener,
    pub local_port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkIpAddress {
    Ipv4(Ipv4Address),
    Ipv6(helios_netstack::Ipv6Address),
}

impl NetworkIpAddress {
    /// Whether this address is the wildcard (`0.0.0.0` or `::`).
    #[must_use]
    pub const fn is_unspecified(self) -> bool {
        match self {
            Self::Ipv4(address) => u32::from_be_bytes(address.octets()) == 0,
            Self::Ipv6(address) => address.is_unspecified(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TcpAccepted<Stream> {
    pub stream: Stream,
    pub address: NetworkIpAddress,
    pub port: u16,
}

/// Non-destructive readiness of one socket, as `poll_oneoff` and
/// `epoll_wait` observe it.
///
/// Readiness reporting cannot use the ordinary receive/accept entry points:
/// those dequeue the very data the caller is about to read. Every field here
/// is derived from a probe that leaves the socket's queues untouched.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketReadiness {
    /// A receive would return data now, or end-of-stream when `hangup` is
    /// also set. For a listener this means an accept would succeed.
    pub readable: bool,
    /// A send would make progress now.
    pub writable: bool,
    /// The peer closed its send side, so receives report end-of-stream.
    pub hangup: bool,
    /// The connection terminated with an error (reset, abort, or timeout), so
    /// readiness probes report `POLLERR`/`EPOLLERR`.
    pub error: bool,
}

/// Current handshake progress of a non-blocking TCP connection attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpConnectPoll {
    /// The three-way handshake is still in flight.
    Pending,
    /// The stream is established and ready for I/O.
    Connected,
}

/// What a non-parking poll of a TCP stream's receive queue found.
///
/// The tri-state a `read` that must never block resolves to: bytes to
/// hand the caller, the peer's send side done, or nothing ready — which
/// is the caller's signal to park on the stream's readiness, not to poll
/// again.
pub enum TcpReadProgress {
    Pending,
    Data(Bytes),
    Eof,
}

/// What a TCP stream's send side answered — the send twin of
/// [`TcpReadProgress`], reported by the `tcp_send_room` probe and by
/// `tcp_try_write` itself.
///
/// `Pending` is the one answer that changes without the connection
/// ending: the send queue is full and the next drain frees it, so the
/// caller parks on the stream's readiness. `Room` carries a byte count
/// — the capacity a `write` may queue when the probe answered, the
/// count the write just queued when `tcp_try_write` answered. `Closed`
/// is a connection that cannot send again — this side's shutdown, the
/// peer's reset, the retransmission limit — and carries the error its
/// next write reports, so a waiter resolves and names the state instead
/// of sleeping through it.
#[derive(Debug)]
pub enum TcpWriteProgress {
    Pending,
    Room(usize),
    Closed(TcpError),
}

/// What the component host needs of the machine's network service.
///
/// The host is generic over this the way it is generic over
/// [`helios_hal::cpu::Cpu`]: the backend names the one service its
/// machine has, and every socket call from a component compiles to a
/// direct call on it. The trait carries nothing of its own — it names
/// the contracts together so a generic item that only passes the
/// service along spells one bound instead of three.
pub trait ComponentHostNetwork:
    ComponentNetworkService + crate::NetworkAdminBackend + NetworkPacketPump
{
}

impl<Service> ComponentHostNetwork for Service where
    Service: ComponentNetworkService + crate::NetworkAdminBackend + NetworkPacketPump
{
}

/// The queue-pair packet pump a network service runs per processor, and
/// the hand-off of a processor's pair when it goes offline or online.
///
/// A queue pair's interrupt is routed to one processor, so the pump
/// that drains the pair is pinned to it: every online processor runs
/// one as a local task, which its network lifecycle step spawns on the
/// way up and cancels on the way down. Which pair a processor owns is
/// the service's routing table's answer, never which task got there
/// first, and it changes only through the two hand-off calls below.
///
/// # Concurrency contract
///
/// `hand_off_queue_pair` and `take_up_queue_pair` run on the processor
/// they name, from its lifecycle step, while the initiator of the
/// transition holds the lifecycle's transition lock: at most one runs
/// at a time, and never during a machine freeze. They are synchronous
/// and take no lock a pump or a socket operation holds; the device
/// command they issue is polled for its acknowledgement.
pub trait NetworkPacketPump {
    /// Runs the packet pump of `processor` for as long as the task is
    /// not cancelled: it drains whichever pair the processor owns and
    /// parks while it owns none.
    fn run_packet_pump(
        &self,
        processor: helios_hal::cpu::ProcessorId,
    ) -> impl Future<Output = ()> + Send + '_;

    /// Hands the pair `departing` owns to an online processor, steering
    /// its interrupt and the device's live pair count, before
    /// `departing` leaves `online`.
    fn hand_off_queue_pair(
        &self,
        departing: helios_hal::cpu::ProcessorId,
        online: &crate::exec::OnlineSet,
    );

    /// Gives `arriving` a pair when the device has one that is not
    /// live, after `arriving` restarted or refused to go offline.
    fn take_up_queue_pair(&self, arriving: helios_hal::cpu::ProcessorId);

    /// Polls the queue pair `processor` owns while `processor` is
    /// idle-polling, waking its waiters without an interrupt.
    fn poll_local_queue_pair(&self, processor: helios_hal::cpu::ProcessorId) -> bool {
        let _ = processor;
        false
    }

    /// Re-enables interrupts on `processor`'s queue pair under
    /// `LocalInterruptsMasked` right before halting, fences, and re-tests
    /// for pending completions. Returns `true` to abort halting.
    fn prepare_park_queue_pair(&self, processor: helios_hal::cpu::ProcessorId) -> bool {
        let _ = processor;
        false
    }

    /// Suppresses interrupts on `processor`'s queue pair after leaving a
    /// halt for the upcoming active and idle-polling phase.
    fn leave_park_queue_pair(&self, processor: helios_hal::cpu::ProcessorId) {
        let _ = processor;
    }
}

/// A network handle's stable numeric name.
///
/// A handle is normally carried as the service's own type, which keeps
/// a stream, a listener and a datagram socket from being confused for
/// one another. One owner cannot: a component's socket resource types
/// are handed to the bindings generator by path, and a path carries no
/// type parameter, so those types stay concrete however generic the
/// host around them is. They name what they own by id, and the generic
/// store turns the id back into a handle at every call and at every
/// retirement.
///
/// `from_raw` is the exact inverse of `into_raw` for every id the
/// service minted. An id from anywhere else is a kernel bug, not a
/// guest input — the numbers never leave the kernel — so an
/// implementation panics rather than inventing a handle.
pub trait NetworkHandle: Copy + Send + Sync + 'static {
    fn into_raw(self) -> u64;

    fn from_raw(raw: u64) -> Self;
}

impl NetworkHandle for u64 {
    fn into_raw(self) -> u64 {
        self
    }

    fn from_raw(raw: u64) -> Self {
        raw
    }
}

pub trait ComponentNetworkService: Clone + Send + Sync + 'static {
    type TcpStream: NetworkHandle;
    type TcpListener: NetworkHandle;
    type UdpSocket: NetworkHandle;

    /// Probe a connected stream without consuming buffered bytes.
    fn tcp_readiness(
        &self,
        stream: Self::TcpStream,
    ) -> impl Future<Output = Result<SocketReadiness, TcpError>> + Send + '_;

    /// Probe a listener without consuming a queued connection.
    fn tcp_listener_readiness(
        &self,
        listener: Self::TcpListener,
    ) -> impl Future<Output = Result<SocketReadiness, TcpError>> + Send + '_;

    /// Wait up to `timeout_nanos` for `listener` to have a queued connection
    /// without consuming it. Returns `Ok(false)` on timeout.
    fn tcp_listener_wait_readable(
        &self,
        listener: Self::TcpListener,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<bool, TcpError>> + Send + '_ {
        let _ = timeout_nanos;
        async move {
            self.tcp_listener_readiness(listener)
                .await
                .map(|readiness| readiness.readable)
        }
    }

    /// Probe a bound datagram socket without consuming a queued datagram.
    fn udp_readiness(
        &self,
        socket: Self::UdpSocket,
    ) -> impl Future<Output = Result<SocketReadiness, UdpError>> + Send + '_;

    fn hardware_address(&self) -> [u8; 6];

    /// Whether the stack currently owns `address` as a configured local address.
    fn owns_ip_address(&self, address: NetworkIpAddress) -> bool;

    /// Asks the DHCP server whether the lease the interface holds is
    /// still good, after a machine restore may have moved the machine to
    /// another network. An interface that is not DHCP-configured does
    /// nothing. Resolves once the question is on the wire; the answer
    /// is applied by the service's own packet pumps, an ACK keeping the
    /// lease and a NAK or silence starting configuration over. Called
    /// only by the machine-generation reactions task.
    fn revalidate_lease(&self) -> impl Future<Output = ()> + Send + '_;

    fn ipv4_cidr(&self) -> impl Future<Output = Option<crate::Ipv4Cidr>> + Send + '_;

    fn ping<'a>(
        &'a self,
        host: &'a str,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<PingReply, PingError>> + Send + 'a;

    fn dns_resolve<'a>(
        &'a self,
        host: &'a str,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<Vec<NetworkIpAddress>, DnsError>> + Send + 'a;

    fn dns_resolve_https<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<Option<HttpsRecord>, DnsError>> + Send + 'a;

    /// Returns the DNS resolver addresses currently configured on this link,
    /// in the same preference order `dns_resolve` uses (DHCP IPv4 first, else
    /// IPv6 RDNSS).
    fn dns_servers(&self) -> Vec<NetworkIpAddress>;

    fn tcp_connect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<Self::TcpStream, TcpError>> + Send + 'a;

    fn tcp_connect_from<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        local_port: u16,
        hop_limit: u8,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<Self::TcpStream, TcpError>> + Send + 'a;

    /// Connects with an explicit IPv4 TTL / IPv6 hop limit.
    ///
    /// The hop limit is applied before the SYN leaves the stack, so a guest
    /// that sets it on an unconnected socket sees it on every packet of the
    /// connection rather than from the first data segment onwards.
    ///
    /// `processor` is the processor the connection belongs to: the one
    /// its owner runs on, read by the caller before it hands the connect
    /// to a task that may be polled anywhere. The connection is opened
    /// on that processor's shard, so its segments are received where its
    /// reader runs.
    fn tcp_connect_address(
        &self,
        remote_address: NetworkIpAddress,
        port: u16,
        local_port: u16,
        hop_limit: u8,
        processor: ProcessorId,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<Self::TcpStream, TcpError>> + Send + '_;

    /// Begins a TCP connection attempt without waiting for the three-way
    /// handshake to complete. Drives the stack once so the initial SYN is
    /// queued immediately and returns whether the connection is already
    /// established or still pending.
    fn tcp_connect_start(
        &self,
        remote_address: NetworkIpAddress,
        port: u16,
        local_port: u16,
        hop_limit: u8,
    ) -> impl Future<Output = Result<(Self::TcpStream, TcpConnectPoll), TcpError>> + Send + '_;

    /// Drives the stack and inspects a pending TCP connection attempt.
    fn tcp_connect_poll(
        &self,
        stream: Self::TcpStream,
    ) -> impl Future<Output = Result<TcpConnectPoll, TcpError>> + Send + '_;

    /// Returns the local IP address and port bound to `stream`, if any.
    fn tcp_local_endpoint(
        &self,
        stream: Self::TcpStream,
    ) -> Result<Option<(NetworkIpAddress, u16)>, TcpError>;

    /// Listens with an explicit hop limit, inherited by accepted connections
    /// so their SYN-ACK carries it too.
    fn tcp_listen(
        &self,
        local_address: NetworkIpAddress,
        local_port: u16,
        backlog: u16,
        hop_limit: u8,
    ) -> impl Future<Output = Result<TcpListener<Self::TcpListener>, TcpError>> + Send + '_;

    /// Retargets a connected stream's TTL / hop limit.
    fn tcp_set_hop_limit(&self, stream: Self::TcpStream, hop_limit: u8) -> Result<(), TcpError>;

    /// Retargets a listener's TTL / hop limit.
    fn tcp_listener_set_hop_limit(
        &self,
        listener: Self::TcpListener,
        hop_limit: u8,
    ) -> Result<(), TcpError>;

    fn tcp_accept(
        &self,
        listener: Self::TcpListener,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<TcpAccepted<Self::TcpStream>, TcpError>> + Send + '_;

    /// Memory the interface transmits a TCP payload from in place.
    type TxPayload: AsRef<[u8]> + AsMut<[u8]> + Send + Sync + 'static;

    /// At least `bytes` of memory the interface can transmit from.
    ///
    /// Every byte a TCP write queues lives in such memory: the stack
    /// hands queued payload to the device by reference, so a write
    /// copies its source here once and never through an intermediate
    /// buffer. `bytes` is non-zero: an empty write names no memory and
    /// has nothing to move.
    fn tcp_transmit_payload(&self, bytes: usize) -> Result<Self::TxPayload, TcpError>;

    /// A `len`-byte payload that `fill` writes, frozen for queuing.
    fn tcp_payload(&self, len: usize, fill: impl FnOnce(&mut [u8])) -> Result<Bytes, TcpError> {
        let mut payload = self.tcp_transmit_payload(len)?;
        fill(&mut payload.as_mut()[..len]);
        let mut frozen = Bytes::from_owner(payload);
        frozen.truncate(len);
        Ok(frozen)
    }

    /// A `len`-byte write that `fill` copies piece by piece into transmit
    /// memory, as [`TcpPayloadPieces`] describes.
    fn tcp_payload_pieces<Fill>(&self, len: usize, fill: Fill) -> TcpPayloadPieces<'_, Self, Fill>
    where
        Fill: FnMut(usize, &mut [u8]),
    {
        TcpPayloadPieces {
            service: self,
            len,
            offset: 0,
            fill,
        }
    }

    /// A [`Bytes`] payload copied piece by piece into transmit memory.
    fn tcp_bytes_pieces(&self, bytes: Bytes) -> TcpBytesPieces<Self> {
        TcpBytesPieces {
            service: self.clone(),
            bytes,
            offset: 0,
        }
    }

    /// Writes every piece `pieces` yields, in order, each one frozen from
    /// [`tcp_payload`](Self::tcp_payload) memory.
    ///
    /// A piece is drawn only once the one before it is queued, so a lazy
    /// iterator ([`TcpPayloadPieces`]) holds one piece of transmit memory
    /// beyond the send queue at a time. The timeout covers the whole
    /// write, not each piece. A piece refused for want of transmit memory
    /// is not an error of the write: the write is held back, as it is by
    /// a full send queue, and the same piece is drawn again once memory
    /// may be available. It ends with the stream's close error or its
    /// timeout; any other piece failure ends it at once.
    fn tcp_write_all<'a, Pieces>(
        &'a self,
        stream: Self::TcpStream,
        pieces: Pieces,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<(), TcpError>> + Send + 'a
    where
        Pieces: Iterator<Item = Result<Bytes, TcpError>> + Send + 'a;

    /// Writes one payload frozen from [`tcp_payload`](Self::tcp_payload)
    /// memory.
    fn tcp_write_all_bytes<'a>(
        &'a self,
        stream: Self::TcpStream,
        bytes: Bytes,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<(), TcpError>> + Send + 'a {
        self.tcp_write_all(stream, core::iter::once(Ok(bytes)), timeout_nanos)
    }

    /// Writes up to `bytes.len()` bytes to `stream`, returning a partial count
    /// if some bytes were queued before the send window filled or `timeout_nanos`
    /// expired. Fails with `TcpErrorKind::Timeout` only when zero bytes could be
    /// queued before the deadline.
    fn tcp_write_some_bytes<'a>(
        &'a self,
        stream: Self::TcpStream,
        bytes: Bytes,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<usize, TcpError>> + Send + 'a {
        async move {
            let len = bytes.len();
            self.tcp_write_all_bytes(stream, bytes, timeout_nanos)
                .await?;
            Ok(len)
        }
    }

    /// Writes pieces from `pieces` to `stream` in order, returning the total
    /// byte count queued before the send queue filled, transmit memory stayed
    /// unavailable, the stream closed, or `timeout_nanos` expired. Fails only
    /// when zero bytes could be queued.
    fn tcp_write_some<Pieces>(
        &self,
        stream: Self::TcpStream,
        pieces: Pieces,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<usize, TcpError>> + Send + '_
    where
        Pieces: Iterator<Item = Result<Bytes, TcpError>> + Send + 'static,
    {
        async move {
            let mut written = 0usize;
            for piece in pieces {
                let piece = match piece {
                    Ok(piece) => piece,
                    Err(error) => {
                        return if written > 0 { Ok(written) } else { Err(error) };
                    }
                };
                let piece_len = piece.len();
                let piece_timeout = if written > 0 { 0 } else { timeout_nanos };
                match self
                    .tcp_write_some_bytes(stream, piece, piece_timeout)
                    .await
                {
                    Ok(queued) => {
                        written += queued;
                        if queued < piece_len {
                            break;
                        }
                    }
                    Err(error) => {
                        return if written > 0 { Ok(written) } else { Err(error) };
                    }
                }
            }
            Ok(written)
        }
    }

    fn tcp_read<'a>(
        &'a self,
        stream: Self::TcpStream,
        max_bytes: u32,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<Option<Bytes>, TcpError>> + Send + 'a;

    /// Waits up to `timeout_nanos` for `stream` to have received bytes
    /// and copies them out of its receive queue straight into `buffer`.
    ///
    /// The copy runs on the caller's own poll, a page of the buffer at a
    /// time, each page checked present just before it is written (see
    /// [`RegisteredTcpReadBuffer`]). A page that is out is faulted in and
    /// the copy carried on within the same deadline; bytes that could not
    /// be handed over stay queued.
    fn tcp_read_into<'a>(
        &'a self,
        stream: Self::TcpStream,
        buffer: &'a mut RegisteredTcpReadBuffer<'_>,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<TcpReadInto, TcpError>> + Send + 'a;

    /// Waits up to `timeout_nanos` for `stream` to have received bytes
    /// and copies them into `buffer` without consuming them from the
    /// stream's receive queue.
    fn tcp_peek_into<'a>(
        &'a self,
        stream: Self::TcpStream,
        buffer: &'a mut RegisteredTcpReadBuffer<'_>,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<TcpReadInto, TcpError>> + Send + 'a;

    fn tcp_shutdown_send(
        &self,
        stream: Self::TcpStream,
    ) -> impl Future<Output = Result<(), TcpError>> + Send + '_;

    /// Retires a stream. Synchronous because the owner that ends a
    /// stream's life is a `Drop`, which cannot await.
    ///
    /// An implementation publishes what the retirement queued before it
    /// returns, the way a completed write publishes its payload (#181).
    /// A close leaves a FIN sequence to run or a reset on the outbound
    /// queue and puts no frame on the wire by itself, so an owner that
    /// had to ask for the transmission separately would be an owner
    /// that could forget to (#231).
    fn tcp_close(&self, stream: Self::TcpStream);

    /// Retires a listener, releasing the local port it held. Connections
    /// already accepted are streams of their own and live on; ones still
    /// queued in the backlog are reset. Synchronous for the same reason
    /// [`ComponentNetworkService::tcp_close`] is, and it publishes
    /// those resets for the same reason.
    fn tcp_listener_close(&self, listener: Self::TcpListener);

    fn udp_bind(
        &self,
        local_address: NetworkIpAddress,
        local_port: u16,
    ) -> impl Future<Output = Result<UdpBinding<Self::UdpSocket>, UdpError>> + Send + '_;

    fn udp_connect(
        &self,
        socket: Self::UdpSocket,
        remote_address: NetworkIpAddress,
        port: u16,
    ) -> Result<(), UdpError>;

    fn udp_disconnect(&self, socket: Self::UdpSocket) -> Result<(), UdpError>;

    /// Retargets a bound datagram socket's TTL / hop limit.
    fn udp_set_hop_limit(&self, socket: Self::UdpSocket, hop_limit: u8) -> Result<(), UdpError>;

    /// Enables or disables `IP_RECVERR` (`ipv6 = false`) or `IPV6_RECVERR`
    /// (`ipv6 = true`) on a bound UDP socket.
    fn udp_set_recverr(
        &self,
        socket: Self::UdpSocket,
        ipv6: bool,
        enabled: bool,
    ) -> Result<(), UdpError> {
        let _ = (socket, ipv6, enabled);
        Ok(())
    }

    /// Configures path MTU discovery policy (`IP_MTU_DISCOVER` /
    /// `IPV6_MTU_DISCOVER`) on a bound UDP socket.
    fn udp_set_pmtu_discover(
        &self,
        socket: Self::UdpSocket,
        mode: helios_netstack::PmtuDiscover,
    ) -> Result<(), UdpError> {
        let _ = (socket, mode);
        Ok(())
    }

    /// Returns the effective path IP MTU for a connected UDP socket (`IP_MTU` /
    /// `IPV6_MTU`), or `None` if unconnected.
    fn udp_mtu(&self, socket: Self::UdpSocket) -> Result<Option<u32>, UdpError> {
        let _ = socket;
        Ok(None)
    }

    /// Sends a UDP datagram with optional `IP_PKTINFO` / `IPV6_PKTINFO` source
    /// IP and interface index overrides.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors udp_send_address with optional IP_PKTINFO source and ifindex"
    )]
    fn udp_send_address_from<'a>(
        &'a self,
        socket: Self::UdpSocket,
        source: Option<NetworkIpAddress>,
        ifindex: Option<u32>,
        remote_address: NetworkIpAddress,
        port: u16,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<u64, UdpError>> + Send + 'a {
        let _ = (source, ifindex);
        self.udp_send_address(socket, remote_address, port, bytes, timeout_nanos)
    }

    /// Dequeues (or peeks) the oldest extended error from a UDP socket's
    /// bounded `MSG_ERRQUEUE`.
    fn udp_take_extended_error<'a>(
        &'a self,
        socket: Self::UdpSocket,
        max_bytes: u32,
        peek: bool,
    ) -> impl Future<Output = Result<Option<UdpExtendedErrorRecord>, UdpError>> + Send + 'a {
        let _ = (socket, max_bytes, peek);
        core::future::ready(Ok(None))
    }

    fn udp_send<'a>(
        &'a self,
        socket: Self::UdpSocket,
        host: &'a str,
        port: u16,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<u64, UdpError>> + Send + 'a;

    fn udp_send_address<'a>(
        &'a self,
        socket: Self::UdpSocket,
        remote_address: NetworkIpAddress,
        port: u16,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<u64, UdpError>> + Send + 'a;

    fn udp_receive<'a>(
        &'a self,
        socket: Self::UdpSocket,
        max_bytes: u32,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<Option<UdpDatagram>, UdpError>> + Send + 'a;

    /// Waits up to `timeout_nanos` for a datagram on `socket` and returns a
    /// copy without removing it from the receive queue.
    fn udp_peek<'a>(
        &'a self,
        socket: Self::UdpSocket,
        max_bytes: u32,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<Option<UdpDatagram>, UdpError>> + Send + 'a;

    fn udp_join_multicast_v4(
        &self,
        socket: Self::UdpSocket,
        group: Ipv4Address,
        interface: Ipv4Address,
    ) -> impl Future<Output = Result<(), UdpError>> + Send + '_;

    fn udp_leave_multicast_v4(
        &self,
        socket: Self::UdpSocket,
        group: Ipv4Address,
        interface: Ipv4Address,
    ) -> impl Future<Output = Result<(), UdpError>> + Send + '_;

    /// Retires a datagram socket. Synchronous because the owner that
    /// ends a socket's life is a `Drop`, which cannot await.
    ///
    /// A datagram socket owes its peers no shutdown sequence, so unlike
    /// the TCP closes this queues nothing and publishes nothing.
    fn udp_close(&self, socket: Self::UdpSocket);

    /// Opens an `AF_PACKET` tap receiving frames matching `protocol` (host byte
    /// order; `0x0003` / `ETH_P_ALL` matches every EtherType).
    fn packet_open(&self, protocol: u16) -> Result<u64, UdpError> {
        let _ = protocol;
        Err(UdpError {
            kind: UdpErrorKind::Unsupported,
            detail: NetworkErrorDetail::UnsupportedAddressFamily,
        })
    }

    /// Rebinds an open `AF_PACKET` tap to `protocol` (host byte order) and
    /// `ifindex` (`0` = any interface, `1` = `lo`, `2` = `eth0`).
    fn packet_bind(&self, socket: u64, protocol: u16, ifindex: u32) -> Result<(), UdpError> {
        let _ = (socket, protocol, ifindex);
        Err(UdpError {
            kind: UdpErrorKind::Unsupported,
            detail: NetworkErrorDetail::UnsupportedAddressFamily,
        })
    }

    /// Transmits a raw Ethernet frame on `ifindex` (`0` or `2` = `eth0`, `1` = `lo`).
    fn packet_send<'a>(
        &'a self,
        socket: u64,
        ifindex: u32,
        frame: &'a [u8],
    ) -> impl Future<Output = Result<usize, UdpError>> + Send + 'a {
        let _ = (socket, ifindex, frame);
        async {
            Err(UdpError {
                kind: UdpErrorKind::Unsupported,
                detail: NetworkErrorDetail::UnsupportedAddressFamily,
            })
        }
    }

    /// Waits up to `timeout_nanos` for one raw Ethernet frame on `socket`.
    fn packet_receive<'a>(
        &'a self,
        socket: u64,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> impl Future<Output = Result<Option<PacketFrame>, UdpError>> + Send + 'a {
        let _ = (socket, max_bytes, timeout_nanos, peek);
        async {
            Err(UdpError {
                kind: UdpErrorKind::Unsupported,
                detail: NetworkErrorDetail::UnsupportedAddressFamily,
            })
        }
    }

    /// Non-destructive readiness of an `AF_PACKET` tap, driving the device RX
    /// ring before probing so `epoll_wait`/`poll` observe freshly arrived frames.
    fn packet_readiness(
        &self,
        socket: u64,
    ) -> impl Future<Output = Result<SocketReadiness, UdpError>> + Send + '_ {
        let _ = socket;
        async { Ok(SocketReadiness::default()) }
    }

    /// Retires an `AF_PACKET` tap. Synchronous because `Drop` calls it.
    fn packet_close(&self, socket: u64) {
        let _ = socket;
    }

    /// Opens an `IPPROTO_ICMP` / `IPPROTO_ICMPV6` echo socket, returning
    /// `(socket_id, local_id)`.
    fn icmp_open(&self, ipv6: bool, is_raw: bool) -> Result<(u64, u16), UdpError> {
        let _ = (ipv6, is_raw);
        Err(UdpError {
            kind: UdpErrorKind::Unsupported,
            detail: NetworkErrorDetail::UnsupportedAddressFamily,
        })
    }

    /// Binds an open ICMP socket to `requested_id` (`0` allocates an ephemeral ID).
    fn icmp_bind(&self, socket: u64, requested_id: u16) -> Result<u16, UdpError> {
        let _ = (socket, requested_id);
        Err(UdpError {
            kind: UdpErrorKind::Unsupported,
            detail: NetworkErrorDetail::UnsupportedAddressFamily,
        })
    }

    /// Transmits an ICMP / ICMPv6 echo request on `socket`.
    fn icmp_send<'a>(
        &'a self,
        socket: u64,
        destination: NetworkIpAddress,
        identifier: u16,
        sequence: u16,
        payload: &'a [u8],
        hop_limit: u8,
    ) -> impl Future<Output = Result<(), UdpError>> + Send + 'a {
        let _ = (
            socket,
            destination,
            identifier,
            sequence,
            payload,
            hop_limit,
        );
        async {
            Err(UdpError {
                kind: UdpErrorKind::Unsupported,
                detail: NetworkErrorDetail::UnsupportedAddressFamily,
            })
        }
    }

    /// Waits up to `timeout_nanos` for one ICMP / ICMPv6 packet on `socket`.
    fn icmp_receive(
        &self,
        socket: u64,
        timeout_nanos: u64,
        peek: bool,
    ) -> impl Future<Output = Result<Option<IcmpEchoDatagram>, UdpError>> + Send + '_ {
        let _ = (socket, timeout_nanos, peek);
        async {
            Err(UdpError {
                kind: UdpErrorKind::Unsupported,
                detail: NetworkErrorDetail::UnsupportedAddressFamily,
            })
        }
    }

    /// Non-destructive readiness of an ICMP socket.
    fn icmp_readiness(
        &self,
        socket: u64,
    ) -> impl Future<Output = Result<SocketReadiness, UdpError>> + Send + '_ {
        let _ = socket;
        async { Ok(SocketReadiness::default()) }
    }

    /// Retires an ICMP echo socket. Synchronous because `Drop` calls it.
    fn icmp_close(&self, socket: u64) {
        let _ = socket;
    }
}

pub trait ComponentNetworkState<Service>: Clone + Send + 'static
where
    Service: ComponentNetworkService,
{
    fn network_service(&self) -> Option<Service>;
}

#[derive(Clone, Debug)]
pub struct HostDirEntry {
    pub name: String,
    /// What the host's listing says the entry is, or `None` when it does
    /// not say (`DT_UNKNOWN` with a qid type that decides nothing): the
    /// caller then asks for the entry's attributes.
    pub kind: Option<NodeKind>,
    /// The entry's inode number on the host (`qid.path` over 9p, `d_ino`
    /// on the hosted backend).
    pub inode: u64,
}

/// How much of one directory the caller of [`HostFileSystem::read_dir`] is
/// prepared to hold. The host is the source of the listing and decides how
/// long it is, so the caller states what it can afford; a listing that goes
/// past either bound fails with [`HostFsError::DirectoryTooLarge`] instead
/// of being cut short.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostDirLimit {
    /// Most entries one listing may hold.
    pub max_entries: usize,
    /// Most bytes of entry names one listing may hold in total.
    pub max_name_bytes: usize,
}

impl HostDirLimit {
    /// Fails when a listing of `entries` entries whose names total
    /// `name_bytes` bytes is past either bound.
    pub fn check(self, entries: usize, name_bytes: usize) -> Result<(), HostFsError> {
        if entries > self.max_entries || name_bytes > self.max_name_bytes {
            return Err(HostFsError::DirectoryTooLarge {
                max_entries: self.max_entries,
                max_name_bytes: self.max_name_bytes,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AuthorityDomain(u64);

impl AuthorityDomain {
    pub const GUEST_BOOTFS: Self = Self(1);
    pub const HOST_SHARE_9P: Self = Self(2);
    /// Synthetic character devices the kernel exposes to guests (`/dev/null`).
    /// They belong to no real filesystem, so they need a device id of their
    /// own for `st_dev` to stay distinct from bootfs and the host share.
    pub const GUEST_DEVICES: Self = Self(3);
    /// Every namespace's private root layer: the writable tree each process
    /// tree keeps over the boot image.
    pub const GUEST_ROOT_LAYER: Self = Self(4);
    /// The first id the mount table hands to a filesystem it mounts; every
    /// later one counts up from here.
    pub const FIRST_MOUNTED: Self = Self(5);
    const HOST_DEVICE_NAMESPACE: u64 = 1 << 63;

    pub const fn new(raw: u64) -> Self {
        assert!(raw != 0, "authority domain id zero is reserved");
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn host_device(device: u64) -> Self {
        Self(Self::HOST_DEVICE_NAMESPACE | device)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ObjectIdentity {
    domain: AuthorityDomain,
    local: u64,
}

impl ObjectIdentity {
    pub const fn new(domain: AuthorityDomain, local: u64) -> Self {
        Self { domain, local }
    }

    pub const fn domain(self) -> AuthorityDomain {
        self.domain
    }

    pub const fn local(self) -> u64 {
        self.local
    }
}

#[derive(Clone, Debug)]
pub struct HostMetadata {
    pub identity: ObjectIdentity,
    pub qid_path: u64,
    pub qid_type: u8,
    pub mode: u32,
    /// The owner and group the host reports (`Rgetattr.uid`, `.gid`).
    pub uid: u32,
    pub gid: u32,
    /// The device number a character or block device node names
    /// (`Rgetattr.rdev`); zero for every other kind.
    pub rdev: u64,
    pub size: u64,
    /// Hard-link count reported by the host (`Rgetattr.nlink`).
    pub link_count: u64,
    /// Last access time in nanoseconds since the Unix epoch.
    pub access_nanos: u64,
    /// Last data modification time in nanoseconds since the Unix epoch.
    pub modified_nanos: u64,
    /// Last status change time in nanoseconds since the Unix epoch.
    pub status_nanos: u64,
}

/// What a node created on the host share is made with: its permission bits
/// and its group, the two a 9P2000.L creation carries (`Tlcreate` and
/// `Tmkdir` take a mode and a gid, `Tsymlink` a gid). The owner is the
/// server's to assign from the identity the session attached as, as it is
/// for Linux's own 9p client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostCreation {
    /// The permission, set-id and sticky bits (`07777`).
    pub permissions: u32,
    pub gid: u32,
}

impl HostMetadata {
    /// The object's kind, from the file type bits of `mode` (`S_IFMT`).
    /// The qid type cannot say: it names no device, FIFO or socket.
    pub fn kind(&self) -> Result<NodeKind, HostFsError> {
        node_kind_from_mode(self.mode)
    }

    /// Refuses, before anything is opened, the objects the host's open
    /// must not reach: the kinds [`NodeKind::open_refusal`] names, and a
    /// symbolic link, which the kernel resolves by `read_link` and a host
    /// that followed it on open could point at any of them.
    pub fn require_openable(&self) -> Result<(), HostFsError> {
        let kind = self.kind()?;
        let refusal = match kind {
            NodeKind::Symlink => Some(FsError::Loop),
            kind => kind.open_refusal(),
        };
        match refusal {
            None => Ok(()),
            Some(refusal) => Err(HostFsError::Refused { kind, refusal }),
        }
    }
}

/// The kind a POSIX `st_mode` names. A value whose file type bits are none
/// of the seven is a host that broke the protocol.
fn node_kind_from_mode(mode: u32) -> Result<NodeKind, HostFsError> {
    // `S_IFMT` and its values, from `<sys/stat.h>` and the Linux `stat(7)`.
    match mode & 0o170_000 {
        0o140_000 => Ok(NodeKind::Socket),
        0o120_000 => Ok(NodeKind::Symlink),
        0o100_000 => Ok(NodeKind::File),
        0o060_000 => Ok(NodeKind::BlockDevice),
        0o040_000 => Ok(NodeKind::Directory),
        0o020_000 => Ok(NodeKind::CharacterDevice),
        0o010_000 => Ok(NodeKind::Fifo),
        _ => Err(HostFsError::Protocol("getattr mode has no file type")),
    }
}

#[derive(Clone, Debug, Error)]
pub enum HostFsError {
    #[error("transport error: {0}")]
    Transport(IoError),
    #[error("protocol error: {0}")]
    Protocol(&'static str),
    #[error("server error code {0}")]
    Server(u32),
    #[error("invalid utf-8")]
    Utf8,
    /// A name or path component the host share's wire format cannot
    /// carry: longer than `max_len` bytes, the most one string field of
    /// a request holds under the session's negotiated message size.
    #[error("name of {len} bytes exceeds the {max_len} bytes the host share can carry")]
    NameTooLong { len: usize, max_len: usize },
    #[error(
        "directory listing exceeds the caller's limit of {max_entries} entries or \
         {max_name_bytes} name bytes"
    )]
    DirectoryTooLarge {
        max_entries: usize,
        max_name_bytes: usize,
    },
    /// The object is a kind the kernel never opens, so nothing was
    /// sent to the host to open it.
    #[error("host share object is a {kind:?}, which the kernel never opens")]
    Refused { kind: NodeKind, refusal: FsError },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostFsErrorKind {
    Access,
    Already,
    BadDescriptor,
    Busy,
    Deadlock,
    Quota,
    Exist,
    FileTooLarge,
    IllegalByteSequence,
    InProgress,
    Interrupted,
    Invalid,
    IsDirectory,
    Loop,
    TooManyLinks,
    MessageSize,
    NameTooLong,
    NoDevice,
    NoEntry,
    NoLock,
    OutOfMemory,
    NoSpace,
    NotDirectory,
    NotEmpty,
    NotRecoverable,
    Unsupported,
    NoTty,
    NoSuchDevice,
    Overflow,
    NotPermitted,
    Pipe,
    ReadOnly,
    InvalidSeek,
    TextFileBusy,
    CrossDevice,
    Stale,
    Io,
    /// A kind the kernel never opens, with the error that refuses it.
    Refused(FsError),
}

impl HostFsError {
    pub const fn kind(&self) -> HostFsErrorKind {
        // 9P2000.L `Rlerror` carries Linux `include/uapi/asm-generic/errno-base.h`
        // and `include/uapi/asm-generic/errno.h` values.
        const EPERM: u32 = 1;
        const ENOENT: u32 = 2;
        const EINTR: u32 = 4;
        const EIO: u32 = 5;
        const ENXIO: u32 = 6;
        const EBADF: u32 = 9;
        const ENOMEM: u32 = 12;
        const EACCES: u32 = 13;
        const EBUSY: u32 = 16;
        const EEXIST: u32 = 17;
        const EXDEV: u32 = 18;
        const ENODEV: u32 = 19;
        const ENOTDIR: u32 = 20;
        const EISDIR: u32 = 21;
        const EINVAL: u32 = 22;
        const ENOTTY: u32 = 25;
        const ETXTBSY: u32 = 26;
        const EFBIG: u32 = 27;
        const ENOSPC: u32 = 28;
        const ESPIPE: u32 = 29;
        const EROFS: u32 = 30;
        const EMLINK: u32 = 31;
        const EPIPE: u32 = 32;
        const EDEADLK: u32 = 35;
        const ENAMETOOLONG: u32 = 36;
        const ENOLCK: u32 = 37;
        const ENOSYS: u32 = 38;
        const ENOTEMPTY: u32 = 39;
        const ELOOP: u32 = 40;
        const EOVERFLOW: u32 = 75;
        const EILSEQ: u32 = 84;
        const EMSGSIZE: u32 = 90;
        const EOPNOTSUPP: u32 = 95;
        const EALREADY: u32 = 114;
        const EINPROGRESS: u32 = 115;
        const ESTALE: u32 = 116;
        const EDQUOT: u32 = 122;
        const ENOTRECOVERABLE: u32 = 131;

        match self {
            HostFsError::Transport(IoError::NotFound) => HostFsErrorKind::NoEntry,
            HostFsError::Transport(IoError::AlreadyExists) => HostFsErrorKind::Exist,
            HostFsError::Transport(IoError::NotDirectory) => HostFsErrorKind::NotDirectory,
            HostFsError::Transport(IoError::IsDirectory) => HostFsErrorKind::IsDirectory,
            HostFsError::Transport(IoError::DirectoryNotEmpty) => HostFsErrorKind::NotEmpty,
            HostFsError::Transport(IoError::PermissionDenied) => HostFsErrorKind::NotPermitted,
            HostFsError::Transport(IoError::ReadOnly) => HostFsErrorKind::ReadOnly,
            HostFsError::Transport(IoError::Unsupported) => HostFsErrorKind::Unsupported,
            HostFsError::NameTooLong { .. } => HostFsErrorKind::NameTooLong,
            HostFsError::Utf8 => HostFsErrorKind::IllegalByteSequence,
            HostFsError::Refused { refusal, .. } => HostFsErrorKind::Refused(*refusal),
            HostFsError::Transport(IoError::InvalidBufferLength { .. })
            | HostFsError::Transport(IoError::InvalidDeviceConfig(_))
            | HostFsError::Transport(IoError::OutOfBounds)
            | HostFsError::Transport(IoError::DeviceFault)
            | HostFsError::Transport(IoError::Replenishing)
            | HostFsError::Transport(IoError::Exhausted)
            | HostFsError::Protocol(_)
            | HostFsError::DirectoryTooLarge { .. } => HostFsErrorKind::Io,
            HostFsError::Server(code) => match *code {
                EPERM => HostFsErrorKind::NotPermitted,
                ENOENT => HostFsErrorKind::NoEntry,
                EINTR => HostFsErrorKind::Interrupted,
                EIO => HostFsErrorKind::Io,
                ENXIO => HostFsErrorKind::NoSuchDevice,
                EBADF => HostFsErrorKind::BadDescriptor,
                ENOMEM => HostFsErrorKind::OutOfMemory,
                EACCES => HostFsErrorKind::Access,
                EBUSY => HostFsErrorKind::Busy,
                EEXIST => HostFsErrorKind::Exist,
                EXDEV => HostFsErrorKind::CrossDevice,
                ENODEV => HostFsErrorKind::NoDevice,
                ENOTDIR => HostFsErrorKind::NotDirectory,
                EISDIR => HostFsErrorKind::IsDirectory,
                EINVAL => HostFsErrorKind::Invalid,
                ENOTTY => HostFsErrorKind::NoTty,
                ETXTBSY => HostFsErrorKind::TextFileBusy,
                EFBIG => HostFsErrorKind::FileTooLarge,
                ENOSPC => HostFsErrorKind::NoSpace,
                ESPIPE => HostFsErrorKind::InvalidSeek,
                EROFS => HostFsErrorKind::ReadOnly,
                EMLINK => HostFsErrorKind::TooManyLinks,
                EPIPE => HostFsErrorKind::Pipe,
                EDEADLK => HostFsErrorKind::Deadlock,
                ENAMETOOLONG => HostFsErrorKind::NameTooLong,
                ENOLCK => HostFsErrorKind::NoLock,
                ENOSYS | EOPNOTSUPP => HostFsErrorKind::Unsupported,
                ENOTEMPTY => HostFsErrorKind::NotEmpty,
                ELOOP => HostFsErrorKind::Loop,
                EOVERFLOW => HostFsErrorKind::Overflow,
                EILSEQ => HostFsErrorKind::IllegalByteSequence,
                EMSGSIZE => HostFsErrorKind::MessageSize,
                EALREADY => HostFsErrorKind::Already,
                EINPROGRESS => HostFsErrorKind::InProgress,
                ESTALE => HostFsErrorKind::Stale,
                EDQUOT => HostFsErrorKind::Quota,
                ENOTRECOVERABLE => HostFsErrorKind::NotRecoverable,
                _ => HostFsErrorKind::Io,
            },
        }
    }
}

/// What a machine restore or a device reset did to the host share, as far
/// as the kernel can tell from its cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostShareRestore {
    /// The host's 9p server is the one the session was attached to and
    /// still knows it. What the kernel remembered is stale: cached
    /// answers carry ages on a monotonic clock that did not advance
    /// while the machine was stopped.
    ServerKept,
    /// The server no longer knows the session or any fid in it, because
    /// the kernel came back from an image taken before the server saw
    /// them, or because the virtio 9p device itself was reset
    /// ([`crate::ResetDevice::HostShare`]). The session is dropped
    /// without a `Tclunk`, and the next operation attaches again.
    SessionLost,
}

/// A host-share write [`HostFileSystem::prepare_write`] staged.
///
/// A write lands in rounds: each round's destinations are staged before
/// its bytes, filled synchronously, and then sent. An implementation
/// bounds a round by the destinations it can hold at once (the 9p
/// client's request pool), never by the write's length; the rounds'
/// lengths sum to the prepared length and land in order at consecutive
/// offsets.
///
/// Dropping a staged or filled write before its submit returns what it
/// holds (its destinations, its open file) and leaves the file as it
/// was: the rounds already submitted have landed, this one has not.
/// Dropping a submit's future part way may leave part of its round
/// written.
///
/// Concurrency: a staged write is owned by the task that prepared it and
/// moved, never shared; for its whole life it counts as an operation in
/// flight on the share, so a snapshot hold waits for it.
pub trait HostWrite: Send + Sized {
    /// The round once its bytes are in.
    type Filled: HostFilledWrite<Next = Self>;

    /// The bytes this round stages.
    fn staged_len(&self) -> usize;

    /// Writes this round's bytes into its destinations. `fill` is called
    /// once per destination region, in write order, with the region's
    /// offset from the start of the whole write; the regions cover
    /// [`Self::staged_len`] bytes exactly.
    fn fill<F>(self, fill: F) -> Self::Filled
    where
        F: FnMut(usize, &mut [u8]);
}

/// A round of a [`HostWrite`] whose bytes are in, ready to send.
pub trait HostFilledWrite: Send + Sized {
    /// The staged write the next round continues as.
    type Next;

    /// Sends the round in order, checking that the host took every byte
    /// of it, and resolves with the next round staged or, after the last,
    /// the offset the whole write began at.
    fn submit(self) -> impl Future<Output = Result<WriteProgress<Self::Next>, HostFsError>> + Send;
}

/// The write of a host filesystem that refuses every write before it is
/// staged.
impl HostWrite for core::convert::Infallible {
    type Filled = Self;

    fn staged_len(&self) -> usize {
        match *self {}
    }

    fn fill<F>(self, _: F) -> Self
    where
        F: FnMut(usize, &mut [u8]),
    {
        match self {}
    }
}

impl HostFilledWrite for core::convert::Infallible {
    type Next = Self;

    async fn submit(self) -> Result<WriteProgress<Self>, HostFsError> {
        match self {}
    }
}

pub trait HostFileSystem: Clone + Send + Sync + 'static {
    /// The write [`Self::prepare_write`] stages.
    type Write: HostWrite + 'static;

    /// How this filesystem's caches have been serving the kernel, or
    /// `None` from an implementation that caches nothing.
    fn cache_stats(&self) -> Option<crate::HostFsCacheStats>;

    /// Brings the filesystem's own state in line with a machine restore
    /// or a reset of its device:
    /// an implementation with a session and caches drops what `restore`
    /// says is stale, and one with neither does nothing. Called by the
    /// machine-generation reactions task, never concurrently with
    /// itself; operations may be in flight on other tasks.
    fn after_machine_restore(
        &self,
        restore: HostShareRestore,
    ) -> impl Future<Output = ()> + Send + '_;

    /// Releases the host share so the VMM may snapshot the machine, and
    /// holds it released: resolves once every operation in flight has
    /// finished and the share's session and fids are returned to the
    /// host. Operations issued from the moment this is called wait
    /// rather than fail, until the hold ends through
    /// [`Self::snapshot_finished`] or a machine restore reaches
    /// [`Self::after_machine_restore`]. Calling it while the hold is
    /// already in force is harmless. An implementation with no session
    /// has nothing to release and resolves at once.
    fn prepare_snapshot(&self) -> impl Future<Output = ()> + Send + '_;

    /// Ends a hold taken by [`Self::prepare_snapshot`] because the
    /// snapshot is over and this machine, the source, runs on. Waiting
    /// operations resume and the session is attached again. A no-op when
    /// no hold is in force, which is the case once a machine restore has
    /// already ended it.
    fn snapshot_finished(&self);

    fn stat_path<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Future<Output = Result<HostMetadata, HostFsError>> + Send + 'a;
    /// Lists `path`, failing with [`HostFsError::DirectoryTooLarge`] when the
    /// directory is past `limit`.
    fn read_dir<'a>(
        &'a self,
        path: &'a str,
        limit: HostDirLimit,
    ) -> impl Future<Output = Result<Vec<HostDirEntry>, HostFsError>> + Send + 'a;
    fn read_file<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Future<Output = Result<Vec<u8>, HostFsError>> + Send + 'a;
    fn read_file_range<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
        max_bytes: u32,
    ) -> impl Future<Output = Result<Vec<u8>, HostFsError>> + Send + 'a;
    /// Stages a write of `len` bytes to `path` at `position`: opens the
    /// file, resolves where the bytes land (an append reads the host's
    /// current end of file, so concurrent growth is not overwritten) and
    /// readies the destinations the first round of bytes goes into.
    /// Nothing reaches the file until [`HostFilledWrite::submit`].
    fn prepare_write<'a>(
        &'a self,
        path: &'a str,
        position: WritePosition,
        len: usize,
    ) -> impl Future<Output = Result<Self::Write, HostFsError>> + Send + 'a;
    /// Flushes host-side buffers for `path` (9p `Tfsync`).
    fn sync_file<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Future<Output = Result<(), HostFsError>> + Send + 'a;
    fn truncate_file<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Future<Output = Result<(), HostFsError>> + Send + 'a;
    fn set_file_size<'a>(
        &'a self,
        path: &'a str,
        size: u64,
    ) -> impl Future<Output = Result<(), HostFsError>> + Send + 'a;
    fn set_times<'a>(
        &'a self,
        path: &'a str,
        access_nanos: Option<u64>,
        modified_nanos: Option<u64>,
    ) -> impl Future<Output = Result<(), HostFsError>> + Send + 'a;
    /// Creates the regular file `path`, made as `creation` says.
    fn create_file<'a>(
        &'a self,
        path: &'a str,
        creation: HostCreation,
    ) -> impl Future<Output = Result<(), HostFsError>> + Send + 'a;
    /// Creates the directory `path`, made as `creation` says.
    fn create_directory<'a>(
        &'a self,
        path: &'a str,
        creation: HostCreation,
    ) -> impl Future<Output = Result<(), HostFsError>> + Send + 'a;
    fn remove<'a>(
        &'a self,
        path: &'a str,
        directory: bool,
    ) -> impl Future<Output = Result<(), HostFsError>> + Send + 'a;
    fn rename<'a>(
        &'a self,
        source: &'a str,
        destination: &'a str,
    ) -> impl Future<Output = Result<(), HostFsError>> + Send + 'a;
    fn hard_link<'a>(
        &'a self,
        source: &'a str,
        destination: &'a str,
    ) -> impl Future<Output = Result<(), HostFsError>> + Send + 'a;
    /// Creates the symbolic link `link_path` to `target`, in group `gid`;
    /// a link's mode is always `0777`.
    fn symlink<'a>(
        &'a self,
        target: &'a str,
        link_path: &'a str,
        gid: u32,
    ) -> impl Future<Output = Result<(), HostFsError>> + Send + 'a;
    fn read_link<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Future<Output = Result<String, HostFsError>> + Send + 'a;
}

#[cfg(test)]
mod tests {
    use super::{Ipv4Address, RegisteredTcpReadBuffer};
    use helios_netstack::TcpReceiveBuffer;

    #[test]
    fn registered_tcp_read_buffer_from_slice_writes_chunks_and_stops_at_capacity() {
        let mut storage = [0u8; 5];
        let mut buffer = RegisteredTcpReadBuffer::from_slice(&mut storage);

        assert_eq!(buffer.capacity(), 5);
        assert_eq!(buffer.written(), 0);
        assert_eq!(buffer.remaining_capacity(), 5);
        assert!(!buffer.awaits_page());

        assert_eq!(buffer.write_from(b"ab"), 2);
        assert_eq!(buffer.written(), 2);
        assert_eq!(buffer.remaining_capacity(), 3);
        assert!(!buffer.awaits_page());

        assert_eq!(buffer.write_from(b"cdefg"), 3);
        assert_eq!(buffer.written(), 5);
        assert_eq!(buffer.remaining_capacity(), 0);
        assert!(!buffer.awaits_page());

        assert_eq!(buffer.write_from(b"h"), 0);
        assert_eq!(buffer.written(), 5);
        assert_eq!(buffer.remaining_capacity(), 0);
        assert!(!buffer.awaits_page());

        assert_eq!(&storage, b"abcde");
    }

    #[test]
    fn ipv4_dotted_decimal_uses_caller_buffer() {
        let mut buffer = [0; 15];
        assert_eq!(
            Ipv4Address::new([192, 168, 0, 1]).write_dotted_decimal(&mut buffer),
            "192.168.0.1"
        );

        let mut buffer = [0; 15];
        assert_eq!(
            Ipv4Address::new([255, 255, 255, 255]).write_dotted_decimal(&mut buffer),
            "255.255.255.255"
        );

        let mut buffer = [0; 15];
        assert_eq!(
            Ipv4Address::new([0, 0, 0, 0]).write_dotted_decimal(&mut buffer),
            "0.0.0.0"
        );
    }
}
