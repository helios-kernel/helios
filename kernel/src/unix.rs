//! Capability bridge for optional UNIX process bookkeeping, and the
//! machine's network as the shared UNIX socket objects see it.

use crate::settings::{Setting, SettingUnit};
use crate::{ComponentNetworkService, Ipv4Address, NetworkIpAddress};
use helios_unix::{DescriptorLimit, SocketFamily, SocketLimits, SocketNetwork};

// A limit is a `usize` and a setting's amount is a `u64`; the conversions
// below are lossless only where both have the same width, which every
// target the kernel runs on does.
const _: () = assert!(usize::BITS == u64::BITS);

/// The machine-wide setting a new process's descriptor limit starts from.
/// A running process keeps the limit it was created with.
pub struct DescriptorLimitSetting;

impl Setting for DescriptorLimitSetting {
    const NAME: &'static str = "process.descriptor-limit";
    const DESCRIPTION: &'static str =
        "Descriptor numbers a new process may hand out; one past the highest it may open.";
    const UNIT: SettingUnit = SettingUnit::Count;
    type Value = DescriptorLimit;
    const DEFAULT: DescriptorLimit = DescriptorLimit::DEFAULT;

    fn to_raw(value: DescriptorLimit) -> u64 {
        u64::try_from(value.get()).expect("usize is no wider than u64, asserted above")
    }

    fn from_raw(raw: u64) -> DescriptorLimit {
        DescriptorLimit::new(usize::try_from(raw).expect("usize is as wide as u64, asserted above"))
    }
}

/// The machine's network service as `helios-unix`'s sockets see it: the
/// network the socket descriptors of every UNIX ABI the kernel hosts live
/// on. It names the service's handle types and forwards the close calls,
/// and adds nothing of its own.
#[derive(Clone)]
pub(crate) struct UnixNetwork<Service, Vsock = crate::NoVsock> {
    service: Option<Service>,
    vsock: Option<Vsock>,
    unix_bridges: Option<crate::UnixBridgeTable>,
}

impl<Service: ComponentNetworkService, Vsock: crate::ComponentVsockService>
    UnixNetwork<Service, Vsock>
{
    pub(crate) const fn new(service: Service) -> Self {
        Self {
            service: Some(service),
            vsock: None,
            unix_bridges: None,
        }
    }

    pub(crate) const fn with_vsock(service: Option<Service>, vsock: Option<Vsock>) -> Self {
        Self {
            service,
            vsock,
            unix_bridges: None,
        }
    }

    #[cfg(feature = "linux")]
    pub(crate) const fn with_unix_bridges(unix_bridges: crate::UnixBridgeTable) -> Self {
        Self {
            service: None,
            vsock: None,
            unix_bridges: Some(unix_bridges),
        }
    }
}

impl<Service: ComponentNetworkService, Vsock: crate::ComponentVsockService> SocketNetwork
    for UnixNetwork<Service, Vsock>
{
    type Address = NetworkIpAddress;
    type TcpStream = Service::TcpStream;
    type TcpListener = Service::TcpListener;
    type UdpSocket = Service::UdpSocket;
    type PacketSocket = u64;

    /// The netstack's receive window and transmit buffer, and its default
    /// hop limit.
    const LIMITS: SocketLimits = SocketLimits {
        receive_buffer_bytes: helios_netstack::TCP_RECEIVE_WINDOW_BYTES as u64,
        send_buffer_bytes: helios_netstack::TCP_TRANSMIT_BUFFER_BYTES as u64,
        default_hop_limit: helios_netstack::DEFAULT_HOP_LIMIT,
    };

    fn tcp_close(&self, stream: Self::TcpStream) {
        if let Some(service) = self.service.as_ref() {
            service.tcp_close(stream);
        }
    }

    fn tcp_listener_close(&self, listener: Self::TcpListener) {
        if let Some(service) = self.service.as_ref() {
            service.tcp_listener_close(listener);
        }
    }

    fn udp_close(&self, socket: Self::UdpSocket) {
        if let Some(service) = self.service.as_ref() {
            service.udp_close(socket);
        }
    }

    fn packet_close(&self, socket: Self::PacketSocket) {
        if let Some(service) = self.service.as_ref() {
            service.packet_close(socket);
        }
    }

    fn icmp_close(&self, socket: u64) {
        if let Some(service) = self.service.as_ref() {
            service.icmp_close(socket);
        }
    }

    fn vsock_listener_close(&self, listener: u64) {
        if let Some(vsock) = self.vsock.as_ref() {
            let _ = vsock.close_listener(crate::VsockListenerId::from_u64(listener));
        }
    }

    fn vsock_stream_close(&self, stream: u64) {
        if let Some(vsock) = self.vsock.as_ref() {
            vsock.close_sync(crate::VsockStreamId::from_u64(stream));
        }
    }

    fn unix_bridge_close(&self, stream: u64) {
        if let Some(bridges) = self.unix_bridges.as_ref() {
            bridges.remove(stream);
        }
    }
}

/// The wildcard local address of `family`: `0.0.0.0` or `::`.
pub(crate) const fn unspecified_address(family: SocketFamily) -> NetworkIpAddress {
    match family {
        SocketFamily::Ipv4 => NetworkIpAddress::Ipv4(Ipv4Address::new([0, 0, 0, 0])),
        SocketFamily::Ipv6 => NetworkIpAddress::Ipv6(helios_netstack::Ipv6Address::UNSPECIFIED),
    }
}

/// Whether a socket of `family` may use `address`. There is no
/// v4-mapped-v6 path: the netstack keeps the two families in separate
/// socket address spaces, so accepting a v4 address on a v6 socket would
/// produce a socket that cannot be described back to its program.
pub(crate) const fn family_accepts(family: SocketFamily, address: NetworkIpAddress) -> bool {
    matches!(
        (family, address),
        (SocketFamily::Ipv4, NetworkIpAddress::Ipv4(_))
            | (SocketFamily::Ipv6, NetworkIpAddress::Ipv6(_))
    )
}

#[cfg(test)]
mod network_tests {
    use super::{family_accepts, unspecified_address};
    use crate::{Ipv4Address, NetworkIpAddress};
    use helios_unix::SocketFamily;

    #[test]
    fn each_family_has_its_own_wildcard_and_accepts_only_its_addresses() {
        let v4 = NetworkIpAddress::Ipv4(Ipv4Address::new([10, 0, 2, 2]));
        let v6 = NetworkIpAddress::Ipv6(helios_netstack::Ipv6Address::UNSPECIFIED);
        assert_eq!(
            unspecified_address(SocketFamily::Ipv4),
            NetworkIpAddress::Ipv4(Ipv4Address::new([0, 0, 0, 0]))
        );
        assert_eq!(unspecified_address(SocketFamily::Ipv6), v6);
        assert!(family_accepts(SocketFamily::Ipv4, v4));
        assert!(!family_accepts(SocketFamily::Ipv4, v6));
        assert!(family_accepts(SocketFamily::Ipv6, v6));
        assert!(!family_accepts(SocketFamily::Ipv6, v4));
    }
}
