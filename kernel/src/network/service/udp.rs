use super::*;

#[derive(Clone, Copy)]
pub(super) struct UdpSocketState {
    pub(super) stack_socket: helios_netstack::UdpSocketId,
    pub(super) binding: UdpSocketBinding,
    pub(super) bound_local_address: Option<IpAddress>,
}

impl<CpuImpl, DeviceImpl> NetworkService<CpuImpl, DeviceImpl>
where
    CpuImpl: Cpu + Clone,
    DeviceImpl: NetworkDevice,
{
    pub async fn udp_bind(
        &self,
        local_address: NetworkIpAddress,
        local_port: u16,
    ) -> Result<UdpBinding<UdpSocketId>, UdpError> {
        self.execute_udp_bind(local_address, local_port).await
    }

    pub fn udp_connect(
        &self,
        socket: UdpSocketId,
        remote_address: NetworkIpAddress,
        port: u16,
    ) -> Result<(), UdpError> {
        self.execute_udp_connect(socket, remote_address, port)
    }

    pub fn udp_disconnect(&self, socket: UdpSocketId) -> Result<(), UdpError> {
        self.execute_udp_disconnect(socket)
    }

    /// Retargets a bound datagram socket's IPv4 TTL / IPv6 hop limit.
    pub fn udp_set_hop_limit(&self, socket: UdpSocketId, hop_limit: u8) -> Result<(), UdpError> {
        self.inner.state.for_each_replica("udp hop limit", |state| {
            state.set_udp_hop_limit(socket, hop_limit)
        })
    }

    /// Enables or disables `IP_RECVERR` (`ipv6 = false`) or `IPV6_RECVERR`
    /// (`ipv6 = true`) on every replica of `socket`.
    pub fn udp_set_recverr(
        &self,
        socket: UdpSocketId,
        ipv6: bool,
        enabled: bool,
    ) -> Result<(), UdpError> {
        self.inner.state.for_each_replica("udp recverr", |state| {
            state.set_udp_recverr(socket, ipv6, enabled)
        })
    }

    /// Retargets a bound datagram socket's PMTU discovery mode across every
    /// replica.
    pub fn udp_set_pmtu_discover(
        &self,
        socket: UdpSocketId,
        mode: helios_netstack::PmtuDiscover,
    ) -> Result<(), UdpError> {
        self.inner
            .state
            .for_each_replica("udp pmtu discover", |state| {
                state.set_udp_pmtu_discover(socket, mode)
            })
    }

    /// Returns the effective path IP MTU for a connected UDP socket (`IP_MTU` /
    /// `IPV6_MTU`), or `None` if unconnected.
    pub fn udp_mtu(&self, socket: UdpSocketId) -> Result<Option<u32>, UdpError> {
        let now = StackInstant::from_nanos(self.now_nanos());
        let mut min_mtu: Option<u32> = None;
        self.inner.state.for_each_replica("udp mtu", |state| {
            let stack_socket = state.udp_socket(socket)?.stack_socket;
            let mtu = state
                .stack
                .udp_path_mtu(stack_socket, now)
                .map_err(|_| UdpError {
                    kind: UdpErrorKind::Unavailable,
                    detail: NetworkErrorDetail::UnknownUdpSocket,
                })?;
            if let Some(mtu) = mtu {
                let mtu = u32::try_from(mtu).unwrap_or(u32::MAX);
                min_mtu = Some(min_mtu.map_or(mtu, |current| current.min(mtu)));
            }
            Ok(())
        })?;
        Ok(min_mtu)
    }

    pub async fn udp_send(
        &self,
        socket: UdpSocketId,
        host: &str,
        port: u16,
        bytes: &[u8],
        timeout_nanos: u64,
    ) -> Result<u64, UdpError> {
        self.execute_udp_send(socket, host, port, bytes, timeout_nanos)
            .await
    }

    pub async fn udp_send_address(
        &self,
        socket: UdpSocketId,
        remote_address: NetworkIpAddress,
        port: u16,
        bytes: &[u8],
        timeout_nanos: u64,
    ) -> Result<u64, UdpError> {
        self.execute_udp_send_address_from(
            socket,
            None,
            None,
            remote_address,
            port,
            bytes,
            timeout_nanos,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "propagates IP_PKTINFO / IPV6_PKTINFO source address and interface index"
    )]
    pub async fn udp_send_address_from(
        &self,
        socket: UdpSocketId,
        source: Option<NetworkIpAddress>,
        ifindex: Option<u32>,
        remote_address: NetworkIpAddress,
        port: u16,
        bytes: &[u8],
        timeout_nanos: u64,
    ) -> Result<u64, UdpError> {
        self.execute_udp_send_address_from(
            socket,
            source,
            ifindex,
            remote_address,
            port,
            bytes,
            timeout_nanos,
        )
        .await
    }

    pub async fn udp_take_extended_error(
        &self,
        socket: UdpSocketId,
        max_bytes: u32,
        peek: bool,
    ) -> Result<Option<crate::UdpExtendedErrorRecord>, UdpError> {
        self.drive_udp().await?;
        let start = self.receiving_shard_idx();
        self.inner.state.find_in_replicas(start, |state| {
            state.poll_udp_extended_error(socket, max_bytes as usize, peek)
        })
    }

    pub async fn udp_receive(
        &self,
        socket: UdpSocketId,
        max_bytes: u32,
        timeout_nanos: u64,
    ) -> Result<Option<UdpDatagram>, UdpError> {
        self.execute_udp_receive(socket, max_bytes, timeout_nanos, false)
            .await
    }

    pub async fn udp_peek(
        &self,
        socket: UdpSocketId,
        max_bytes: u32,
        timeout_nanos: u64,
    ) -> Result<Option<UdpDatagram>, UdpError> {
        self.execute_udp_receive(socket, max_bytes, timeout_nanos, true)
            .await
    }

    /// Probe a bound socket's receive queue without consuming a datagram.
    ///
    /// Like the TCP probe this drives the device first: a datagram that has
    /// not been demuxed into the stack yet is invisible to the queue check.
    /// A bound UDP socket is always writable — sends are not window-limited.
    pub async fn udp_readiness(&self, socket: UdpSocketId) -> Result<SocketReadiness, UdpError> {
        self.drive_udp().await?;
        // Readable means "some replica has a datagram queued", so the
        // probe walks them the same way `receive` does.
        let mut readable = false;
        let mut error = false;
        let _ = self
            .inner
            .state
            .find_in_replicas(self.receiving_shard_idx(), |state| {
                let stack_socket = state.udp_socket(socket)?.stack_socket;
                if state
                    .stack
                    .udp_receive_pending(stack_socket)
                    .map_err(|_| UdpError {
                        kind: UdpErrorKind::Unavailable,
                        detail: NetworkErrorDetail::UdpReceiveFailed,
                    })?
                {
                    readable = true;
                }
                if state
                    .stack
                    .udp_error_pending(stack_socket)
                    .map_err(|_| UdpError {
                        kind: UdpErrorKind::Unavailable,
                        detail: NetworkErrorDetail::UdpReceiveFailed,
                    })?
                {
                    error = true;
                }
                Ok((readable && error).then_some(()))
            })?;
        Ok(SocketReadiness {
            readable,
            writable: true,
            hangup: false,
            error,
        })
    }

    /// The shard a receive walk starts at: this processor's own, which
    /// it can drain without touching another CPU's cache.
    fn receiving_shard_idx(&self) -> usize {
        self.inner
            .state
            .shard_idx_for_processor(helios_hal::cpu::current_processor())
    }

    pub async fn udp_join_multicast_v4(
        &self,
        socket: UdpSocketId,
        group: KernelIpv4Address,
        interface: KernelIpv4Address,
    ) -> Result<(), UdpError> {
        self.execute_udp_join_multicast_v4(socket, group, interface)
            .await
    }

    pub async fn udp_leave_multicast_v4(
        &self,
        socket: UdpSocketId,
        group: KernelIpv4Address,
        interface: KernelIpv4Address,
    ) -> Result<(), UdpError> {
        self.execute_udp_leave_multicast_v4(socket, group, interface)
            .await
    }

    /// Retires `socket`, freeing its slab slot, its replica on every
    /// shard, and any IPv4 multicast memberships it owned.
    ///
    /// Synchronous on purpose, exactly as `tcp_close` is: retirement is
    /// a shard-lock update with nothing to await, and the owner that
    /// has to run it is a `Drop`. A future here would mean the only way
    /// to end a socket's life is to spawn a task, and a task spawned
    /// from a dying instance is a task that may never run — which is
    /// how a datagram socket outlived the program that opened it
    /// (#190).
    ///
    /// Unlike the TCP closes this queues nothing, so it kicks nothing:
    /// a datagram socket owes its peers no shutdown sequence, and
    /// retiring its replicas drops receive queues rather than producing
    /// a segment. There is no pump wake here because the pump would
    /// have nothing to publish (#231).
    pub fn udp_close(&self, socket: UdpSocketId) {
        let slot = ReplicaHandle::from(socket).slot();
        let mut multicast_changed = false;
        self.inner
            .state
            .for_each_replica("udp close", |state| {
                state.remove_udp_replica(slot);
                if state.shard_idx == DEFAULT_SHARD_IDX {
                    multicast_changed = self.inner.control.release_socket_multicast_v4(slot);
                }
                Ok::<(), core::convert::Infallible>(())
            })
            .unwrap_or_else(|infallible| match infallible {});
        if multicast_changed {
            self.synchronize_control_plane();
        }
        self.inner.state.udp_slots.release(slot);
    }

    pub(super) async fn execute_udp_bind(
        &self,
        local_address: NetworkIpAddress,
        local_port: u16,
    ) -> Result<UdpBinding<UdpSocketId>, UdpError> {
        if !local_address.is_unspecified() && !self.owns_ip_address(local_address) {
            return Err(UdpError {
                kind: UdpErrorKind::Unavailable,
                detail: NetworkErrorDetail::AddressNotAvailable,
            });
        }
        self.synchronize_control_plane();
        // A datagram socket cannot belong to one shard: even when bound to
        // a local IP, peers arrive from arbitrary sources and each flow
        // hashes wherever it hashes. The socket is therefore installed on
        // every shard in one slab slot the whole set agrees on, each with
        // its own receive queue.
        let slot = self.inner.state.udp_slots.allocate().ok_or(UdpError {
            kind: UdpErrorKind::Unavailable,
            detail: NetworkErrorDetail::UdpPortInUse,
        })?;
        // The port is chosen once and bound identically on every
        // replica, so which shard answered cannot change the socket's
        // local port.
        let local_port = match local_port {
            0 => self
                .inner
                .state
                .shard_for_default()
                .lock()
                .allocate_udp_local_port(),
            port => Ok(port),
        };
        let local_port = match local_port {
            Ok(port) => port,
            Err(error) => {
                self.inner.state.udp_slots.release(slot);
                return Err(error);
            }
        };
        let install = self.inner.state.install_replica(
            slot,
            |shard, slot| shard.install_udp_bind(slot, local_address, local_port),
            NetworkShard::remove_udp_replica,
        );
        if let Err(error) = install {
            self.inner.state.udp_slots.release(slot);
            return Err(error);
        }
        Ok(UdpBinding {
            socket: UdpSocketId(ReplicaHandle::new(slot).get()),
            local_port,
        })
    }

    pub(super) fn execute_udp_connect(
        &self,
        socket: UdpSocketId,
        remote_address: NetworkIpAddress,
        port: u16,
    ) -> Result<(), UdpError> {
        self.synchronize_control_plane();
        let destination = map_network_ip_address(remote_address);
        // Every replica is retargeted: a connected socket only accepts
        // datagrams from its peer, and a replica left wildcard-bound
        // would still take one whose hash landed on it.
        self.inner.state.for_each_replica("udp connect", |state| {
            state.connect_udp_socket(socket, destination, port)
        })
    }

    pub(super) fn execute_udp_disconnect(&self, socket: UdpSocketId) -> Result<(), UdpError> {
        self.inner
            .state
            .for_each_replica("udp disconnect", |state| {
                state.disconnect_udp_socket(socket)
            })
    }

    pub(super) async fn execute_udp_send(
        &self,
        socket: UdpSocketId,
        host: &str,
        port: u16,
        bytes: &[u8],
        timeout_nanos: u64,
    ) -> Result<u64, UdpError> {
        let deadline_nanos = self.now_nanos().saturating_add(timeout_nanos);
        let candidates = self.resolve_host_udp(host, deadline_nanos).await?;
        // A name resolved in both families can answer with a family
        // this link cannot source, so the send walks the candidates the
        // same way a connect does, on the same shared deadline.
        attempt_each_address(&candidates, move |destination| async move {
            match destination {
                IpAddress::Ipv4(address) => {
                    self.execute_udp_send_ipv4(socket, address, port, bytes, deadline_nanos)
                        .await
                }
                IpAddress::Ipv6(_) => {
                    self.execute_udp_send_ip(socket, destination, port, bytes)
                        .await
                }
            }
        })
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "carries optional IP_PKTINFO / IPV6_PKTINFO source and ifindex overrides"
    )]
    pub(super) async fn execute_udp_send_address_from(
        &self,
        socket: UdpSocketId,
        source: Option<NetworkIpAddress>,
        ifindex: Option<u32>,
        remote_address: NetworkIpAddress,
        port: u16,
        bytes: &[u8],
        timeout_nanos: u64,
    ) -> Result<u64, UdpError> {
        let deadline_nanos = self.now_nanos().saturating_add(timeout_nanos);
        let remote_is_loopback = match remote_address {
            NetworkIpAddress::Ipv4(destination) => {
                map_kernel_ipv4_address(destination).is_loopback()
            }
            NetworkIpAddress::Ipv6(destination) => destination.is_loopback(),
        };
        if let Some(idx) = ifindex
            && idx != 0
        {
            if idx != helios_netstack::IFINDEX_LO && idx != helios_netstack::IFINDEX_ETH0 {
                return Err(UdpError {
                    kind: UdpErrorKind::Unavailable,
                    detail: NetworkErrorDetail::UdpInterfaceUnavailable,
                });
            }
            if (idx == helios_netstack::IFINDEX_LO) != remote_is_loopback {
                return Err(UdpError {
                    kind: UdpErrorKind::Unavailable,
                    detail: NetworkErrorDetail::UdpRemoteNetworkUnreachable,
                });
            }
        }
        let source = source
            .filter(|addr| !addr.is_unspecified())
            .map(map_network_ip_address);
        match remote_address {
            NetworkIpAddress::Ipv4(destination) => {
                self.execute_udp_send_ipv4_from(
                    socket,
                    source,
                    map_kernel_ipv4_address(destination),
                    port,
                    bytes,
                    deadline_nanos,
                )
                .await
            }
            NetworkIpAddress::Ipv6(destination) => {
                self.execute_udp_send_ip_from(
                    socket,
                    source,
                    IpAddress::Ipv6(destination),
                    port,
                    bytes,
                )
                .await
            }
        }
    }

    pub(super) async fn execute_udp_send_ipv4(
        &self,
        socket: UdpSocketId,
        destination: Ipv4Address,
        port: u16,
        bytes: &[u8],
        deadline_nanos: u64,
    ) -> Result<u64, UdpError> {
        self.execute_udp_send_ipv4_from(socket, None, destination, port, bytes, deadline_nanos)
            .await
    }

    pub(super) async fn execute_udp_send_ipv4_from(
        &self,
        socket: UdpSocketId,
        source: Option<IpAddress>,
        destination: Ipv4Address,
        port: u16,
        bytes: &[u8],
        deadline_nanos: u64,
    ) -> Result<u64, UdpError> {
        if !destination.is_loopback() {
            self.wait_for_ipv4_udp(deadline_nanos).await?;
        }
        self.execute_udp_send_ip_from(socket, source, IpAddress::Ipv4(destination), port, bytes)
            .await
    }

    pub(super) async fn execute_udp_send_ip(
        &self,
        socket: UdpSocketId,
        destination: IpAddress,
        port: u16,
        bytes: &[u8],
    ) -> Result<u64, UdpError> {
        self.execute_udp_send_ip_from(socket, None, destination, port, bytes)
            .await
    }

    pub(super) async fn execute_udp_send_ip_from(
        &self,
        socket: UdpSocketId,
        source: Option<IpAddress>,
        destination: IpAddress,
        port: u16,
        bytes: &[u8],
    ) -> Result<u64, UdpError> {
        self.synchronize_control_plane();
        let now = StackInstant::from_nanos(self.now_nanos());
        // Every replica carries the same binding, so the frame this
        // produces is identical whichever one sends it; the caller's own
        // shard is the one that costs no cross-processor traffic.
        let shard_idx = self.receiving_shard_idx();
        let written = self
            .inner
            .state
            .shard_at(shard_idx)
            .lock()
            .try_send_udp_from(socket, source, destination, port, bytes, now)?;
        // Queuing the datagram puts it in the shard's outbound queue and
        // raises no signal, so the sender publishes it to the device on
        // its own task rather than leaving it for the packet pump, whose
        // idle park would hold it for a second (#181, the UDP twin of
        // #158's TCP write).
        self.drive_udp_for_shard(shard_idx).await?;
        Ok(u64::try_from(written).unwrap_or_else(|_| panic!("udp write length exceeds u64")))
    }

    pub(super) async fn execute_udp_receive(
        &self,
        socket: UdpSocketId,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> Result<Option<UdpDatagram>, UdpError> {
        let deadline_nanos = self.now_nanos().saturating_add(timeout_nanos);
        loop {
            // A bound socket has a receive queue on every shard, and a
            // datagram lands on whichever one its peer's flow hashes to,
            // so the walk starts at this processor's own and the wait
            // watches the whole set. Nothing here owes a retransmission,
            // so the only other bound is the caller's deadline.
            let wait = self.any_shard_wait();
            let start = self.receiving_shard_idx();
            self.drive_udp().await?;
            let received = self.inner.state.find_in_replicas(start, |state| {
                state.poll_udp_datagram(socket, max_bytes as usize, peek)
            })?;
            match received {
                Some(datagram) => return Ok(Some(datagram)),
                None => {
                    if self.now_nanos() >= deadline_nanos {
                        return Err(UdpError {
                            kind: UdpErrorKind::Timeout,
                            detail: NetworkErrorDetail::UdpReceiveTimeout,
                        });
                    }
                    self.wait_for_shard_progress(wait, self.deadline_wait(deadline_nanos))
                        .await;
                }
            }
        }
    }

    pub(super) async fn execute_udp_join_multicast_v4(
        &self,
        socket: UdpSocketId,
        group: KernelIpv4Address,
        interface: KernelIpv4Address,
    ) -> Result<(), UdpError> {
        let slot = ReplicaHandle::from(socket).slot();
        let changed = self.inner.state.with(|state| {
            let _ = state.udp_socket(socket)?;
            self.inner.control.join_multicast_v4(
                slot,
                map_kernel_ipv4_address(group),
                map_kernel_ipv4_address(interface),
            )
        })?;
        if changed {
            self.synchronize_control_plane();
        }
        Ok(())
    }

    pub(super) async fn execute_udp_leave_multicast_v4(
        &self,
        socket: UdpSocketId,
        group: KernelIpv4Address,
        interface: KernelIpv4Address,
    ) -> Result<(), UdpError> {
        let slot = ReplicaHandle::from(socket).slot();
        let changed = self.inner.state.with(|state| {
            let _ = state.udp_socket(socket)?;
            self.inner.control.leave_multicast_v4(
                slot,
                map_kernel_ipv4_address(group),
                map_kernel_ipv4_address(interface),
            )
        })?;
        if changed {
            self.synchronize_control_plane();
        }
        Ok(())
    }

    pub(super) async fn wait_for_ipv4_udp(&self, deadline_nanos: u64) -> Result<(), UdpError> {
        self.wait_for_ipv4_configured(
            deadline_nanos,
            udp_configuration_timeout,
            udp_configuration_error,
        )
        .await
    }

    pub(super) async fn resolve_host_udp(
        &self,
        host: &str,
        deadline_nanos: u64,
    ) -> Result<ConnectCandidates, UdpError> {
        if let Some(address) = parse_ipv4(host) {
            return Ok(ConnectCandidates::literal(IpAddress::Ipv4(address)));
        }
        if let Some(address) = parse_ipv6(host) {
            return Ok(ConnectCandidates::literal(IpAddress::Ipv6(address)));
        }
        let timeout_nanos = deadline_nanos.saturating_sub(self.now_nanos());
        let addresses = self
            .execute_dns_resolve(host, timeout_nanos)
            .await
            .map_err(|error| UdpError {
                kind: match error.kind {
                    DnsErrorKind::Timeout => UdpErrorKind::Timeout,
                    DnsErrorKind::Unavailable | DnsErrorKind::Internal => UdpErrorKind::Unavailable,
                    DnsErrorKind::UnresolvedHost => UdpErrorKind::UnresolvedHost,
                },
                detail: error.detail,
            })?;
        self.usable_addresses(addresses).ok_or(UdpError {
            kind: UdpErrorKind::UnresolvedHost,
            detail: NetworkErrorDetail::DnsNoIpv4Address,
        })
    }

    pub(super) async fn drive_udp(&self) -> Result<(), UdpError> {
        self.drive_network(NetworkPollSource::Udp)
            .await
            .map_err(|error| UdpError::from_io(error, NetworkErrorDetail::VirtioAdvanceFailed))
    }

    pub(super) async fn drive_udp_for_shard(&self, shard_idx: usize) -> Result<(), UdpError> {
        self.drive_network_for_pair(
            NetworkPollSource::Udp,
            self.inner.pairs.pair_of_shard(shard_idx),
        )
        .await
        .map_err(|error| UdpError::from_io(error, NetworkErrorDetail::VirtioAdvanceFailed))
    }
}

impl NetworkShard {
    /// Installs this shard's replica of a bound datagram socket into
    /// `slot`.
    ///
    /// The slot and the port are decided once for the whole set, so
    /// every replica of the same socket answers to the same handle and
    /// binds the same port.
    pub(super) fn install_udp_bind(
        &mut self,
        slot: usize,
        local_address: NetworkIpAddress,
        local_port: u16,
    ) -> Result<(), UdpError> {
        let binding = udp_socket_binding(local_address, local_port);
        if !self.stack.udp_binding_free(binding) {
            return Err(UdpError {
                kind: UdpErrorKind::Unavailable,
                detail: NetworkErrorDetail::UdpPortInUse,
            });
        }
        let stack_socket = self.stack.open_udp(binding).map_err(map_udp_bind_error)?;
        self.udp_sockets.insert_at(
            slot,
            UdpSocketState {
                stack_socket,
                binding,
                bound_local_address: binding.local_address,
            },
        );
        Ok(())
    }

    pub(super) fn connect_udp_socket(
        &mut self,
        socket: UdpSocketId,
        destination: IpAddress,
        port: u16,
    ) -> Result<(), UdpError> {
        let slot = ReplicaHandle::from(socket).slot();
        let state = *self.udp_socket(socket)?;
        let local = match state.bound_local_address {
            Some(local_address) => {
                if !matches!(
                    (local_address, destination),
                    (IpAddress::Ipv4(_), IpAddress::Ipv4(_))
                        | (IpAddress::Ipv6(_), IpAddress::Ipv6(_))
                ) {
                    return Err(UdpError {
                        kind: UdpErrorKind::Unsupported,
                        detail: NetworkErrorDetail::UnsupportedAddressFamily,
                    });
                }
                UdpEndpoint {
                    address: local_address,
                    port: state.binding.local_port,
                }
            }
            None => self
                .udp_local_endpoint(state.binding.local_port, destination)
                .map_err(map_udp_connect_error)?,
        };
        let remote = UdpEndpoint {
            address: destination,
            port,
        };
        let binding = UdpSocketBinding::connected(local, remote);
        self.stack
            .rebind_udp(state.stack_socket, binding)
            .map_err(map_udp_connect_error)?;
        let state = self
            .udp_sockets
            .get_mut(slot)
            .unwrap_or_else(|| panic!("UDP socket disappeared during connect"));
        state.binding = binding;
        Ok(())
    }

    pub(super) fn set_udp_hop_limit(
        &mut self,
        socket: UdpSocketId,
        hop_limit: u8,
    ) -> Result<(), UdpError> {
        let stack_socket = self.udp_socket(socket)?.stack_socket;
        self.stack
            .set_udp_hop_limit(stack_socket, hop_limit)
            .map_err(|_| UdpError {
                kind: UdpErrorKind::Unavailable,
                detail: NetworkErrorDetail::UnknownUdpSocket,
            })
    }

    pub(super) fn set_udp_recverr(
        &mut self,
        socket: UdpSocketId,
        ipv6: bool,
        enabled: bool,
    ) -> Result<(), UdpError> {
        let stack_socket = self.udp_socket(socket)?.stack_socket;
        self.stack
            .set_udp_recverr(stack_socket, ipv6, enabled)
            .map_err(|_| UdpError {
                kind: UdpErrorKind::Unavailable,
                detail: NetworkErrorDetail::UnknownUdpSocket,
            })
    }

    pub(super) fn set_udp_pmtu_discover(
        &mut self,
        socket: UdpSocketId,
        mode: helios_netstack::PmtuDiscover,
    ) -> Result<(), UdpError> {
        let stack_socket = self.udp_socket(socket)?.stack_socket;
        self.stack
            .set_udp_pmtu_discover(stack_socket, mode)
            .map_err(|_| UdpError {
                kind: UdpErrorKind::Unavailable,
                detail: NetworkErrorDetail::UnknownUdpSocket,
            })
    }

    pub(super) fn disconnect_udp_socket(&mut self, socket: UdpSocketId) -> Result<(), UdpError> {
        let slot = ReplicaHandle::from(socket).slot();
        let state = *self.udp_socket(socket)?;
        if state.binding.remote.is_none() {
            return Err(UdpError {
                kind: UdpErrorKind::Unavailable,
                detail: NetworkErrorDetail::UdpDisconnectFailed,
            });
        }
        let binding = UdpSocketBinding {
            local_address: state.bound_local_address,
            local_port: state.binding.local_port,
            remote: None,
        };
        self.stack
            .rebind_udp(state.stack_socket, binding)
            .map_err(map_udp_disconnect_error)?;
        let state = self
            .udp_sockets
            .get_mut(slot)
            .unwrap_or_else(|| panic!("UDP socket disappeared during disconnect"));
        state.binding = binding;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn try_send_udp(
        &mut self,
        socket: UdpSocketId,
        destination: IpAddress,
        port: u16,
        bytes: &[u8],
        now: StackInstant,
    ) -> Result<usize, UdpError> {
        self.try_send_udp_from(socket, None, destination, port, bytes, now)
    }

    pub(super) fn try_send_udp_from(
        &mut self,
        socket: UdpSocketId,
        source: Option<IpAddress>,
        destination: IpAddress,
        port: u16,
        bytes: &[u8],
        now: StackInstant,
    ) -> Result<usize, UdpError> {
        let stack_socket = self.udp_socket(socket)?.stack_socket;
        if let Some(error) = self
            .stack
            .take_udp_error(stack_socket)
            .map_err(|_| UdpError {
                kind: UdpErrorKind::Unavailable,
                detail: NetworkErrorDetail::UnknownUdpSocket,
            })?
        {
            return Err(map_udp_socket_error(error));
        }
        self.stack
            .send_udp_from(
                stack_socket,
                source,
                destination,
                port,
                bytes,
                socket.0.get() as u16,
                now,
            )
            .map_err(|error| {
                tracing::debug!(?error, "failed to queue UDP datagram");
                map_udp_send_error(error)
            })
    }

    #[cfg(test)]
    pub(super) fn poll_udp_receive(
        &mut self,
        socket: UdpSocketId,
        max_bytes: usize,
    ) -> Result<Option<UdpDatagram>, UdpError> {
        self.poll_udp_datagram(socket, max_bytes, false)
    }

    pub(super) fn poll_udp_datagram(
        &mut self,
        socket: UdpSocketId,
        max_bytes: usize,
        peek: bool,
    ) -> Result<Option<UdpDatagram>, UdpError> {
        let stack_socket = self.udp_socket(socket)?.stack_socket;
        if let Some(error) = self
            .stack
            .take_udp_error(stack_socket)
            .map_err(|_| UdpError {
                kind: UdpErrorKind::Unavailable,
                detail: NetworkErrorDetail::UnknownUdpSocket,
            })?
        {
            return Err(map_udp_socket_error(error));
        }
        if peek {
            let Some(datagram) = self.stack.peek_udp(stack_socket).map_err(|_| UdpError {
                kind: UdpErrorKind::Unavailable,
                detail: NetworkErrorDetail::UdpReceiveFailed,
            })?
            else {
                return Ok(None);
            };
            let slice = datagram.bytes.as_slice();
            let original_len = slice.len();
            return Ok(Some(UdpDatagram {
                address: map_ip_address(datagram.source),
                port: datagram.source_port,
                destination: map_ip_address(datagram.destination),
                local_address: map_ip_address(datagram.local_address),
                ifindex: datagram.ifindex,
                bytes: Bytes::copy_from_slice(&slice[..original_len.min(max_bytes)]),
                original_len,
            }));
        }
        let Some(datagram) = self.stack.take_udp(stack_socket).map_err(|_| UdpError {
            kind: UdpErrorKind::Unavailable,
            detail: NetworkErrorDetail::UdpReceiveFailed,
        })?
        else {
            return Ok(None);
        };
        let original_len = datagram.bytes.len();
        Ok(Some(UdpDatagram {
            address: map_ip_address(datagram.source),
            port: datagram.source_port,
            destination: map_ip_address(datagram.destination),
            local_address: map_ip_address(datagram.local_address),
            ifindex: datagram.ifindex,
            bytes: limit_udp_datagram_bytes(datagram.bytes, max_bytes),
            original_len,
        }))
    }

    pub(super) fn poll_udp_extended_error(
        &mut self,
        socket: UdpSocketId,
        max_bytes: usize,
        peek: bool,
    ) -> Result<Option<crate::UdpExtendedErrorRecord>, UdpError> {
        let stack_socket = self.udp_socket(socket)?.stack_socket;
        if peek {
            let Some(err) = self
                .stack
                .peek_udp_extended_error(stack_socket)
                .map_err(|_| UdpError {
                    kind: UdpErrorKind::Unavailable,
                    detail: NetworkErrorDetail::UnknownUdpSocket,
                })?
            else {
                return Ok(None);
            };
            let slice = err.payload.as_slice();
            let original_len = slice.len();
            return Ok(Some(crate::UdpExtendedErrorRecord {
                origin: err.origin,
                kind: err.kind,
                icmp_type: err.icmp_type,
                icmp_code: err.icmp_code,
                info: err.info,
                offender: map_ip_address(err.offender),
                offender_ifindex: err.offender_ifindex,
                original_destination: map_ip_address(err.original_destination),
                original_destination_port: err.original_destination_port,
                payload: Bytes::copy_from_slice(&slice[..original_len.min(max_bytes)]),
                original_len,
            }));
        }
        let Some(err) = self
            .stack
            .take_udp_extended_error(stack_socket)
            .map_err(|_| UdpError {
                kind: UdpErrorKind::Unavailable,
                detail: NetworkErrorDetail::UnknownUdpSocket,
            })?
        else {
            return Ok(None);
        };
        let original_len = err.payload.len();
        Ok(Some(crate::UdpExtendedErrorRecord {
            origin: err.origin,
            kind: err.kind,
            icmp_type: err.icmp_type,
            icmp_code: err.icmp_code,
            info: err.info,
            offender: map_ip_address(err.offender),
            offender_ifindex: err.offender_ifindex,
            original_destination: map_ip_address(err.original_destination),
            original_destination_port: err.original_destination_port,
            payload: limit_udp_datagram_bytes(err.payload, max_bytes),
            original_len,
        }))
    }

    /// Drops this shard's replica of a bound socket, used both to close
    /// one and to unwind a partial install.
    pub(super) fn remove_udp_replica(&mut self, slot: usize) {
        if let Some(socket) = self.udp_sockets.remove(slot) {
            self.stack
                .remove_udp_socket(socket.stack_socket)
                .unwrap_or_else(|_| panic!("UDP handle referenced an unknown stack socket"));
        }
    }

    pub(super) fn udp_socket(&self, socket: UdpSocketId) -> Result<&UdpSocketState, UdpError> {
        let slot = ReplicaHandle::from(socket).slot();
        self.udp_sockets.get(slot).ok_or(UdpError {
            kind: UdpErrorKind::Unavailable,
            detail: NetworkErrorDetail::UnknownUdpSocket,
        })
    }

    pub(super) fn internal_udp_socket(
        &self,
        slot: usize,
        expected_port: u16,
    ) -> helios_netstack::UdpSocketId {
        let state = self
            .udp_sockets
            .get(slot)
            .unwrap_or_else(|| panic!("internal UDP socket slot {slot} is not initialized"));
        assert_eq!(
            state.binding.local_port, expected_port,
            "internal UDP socket slot {slot} has unexpected local port"
        );
        state.stack_socket
    }

    /// Allocates an ephemeral datagram port for a flow to a known
    /// peer, preferring one whose answers hash back to this shard.
    ///
    /// The same trade as the TCP form: ownership follows the hash
    /// whatever port is chosen, and aiming at this shard is what keeps
    /// a socket opened on this processor being received on it. The
    /// first free port among this shard's own `candidates` is taken,
    /// uniform over them when all are free; with none free, the first
    /// free port that hashes elsewhere, which still works because the
    /// caller opens the socket on the shard the flow hashes to.
    ///
    /// `candidates` classify this shard's window
    /// ([`NetworkShardSet::classify_ephemeral_window`]) outside the
    /// lock; only the free check runs under this shard's lock, which
    /// the caller holds. The caller opens the socket afterwards, on
    /// the flow's owning shard and under that shard's lock, so the bind
    /// has never been part of this step and the classification's
    /// placement changes nothing about it.
    pub(super) fn allocate_udp_local_port_for(
        &self,
        candidates: &EphemeralCandidates,
    ) -> Result<u16, UdpError> {
        candidates
            .own_ports()
            .map(|candidate| candidate.port)
            .chain(candidates.foreign_ports().map(|candidate| candidate.port))
            .find(|port| self.is_udp_local_port_free(*port))
            .ok_or(UdpError {
                kind: UdpErrorKind::Unavailable,
                detail: NetworkErrorDetail::UdpNoEphemeralPorts,
            })
    }

    pub(super) fn allocate_udp_local_port(&mut self) -> Result<u16, UdpError> {
        for candidate in self.ephemeral_walk() {
            if self.is_udp_local_port_free(candidate) {
                return Ok(candidate);
            }
        }
        Err(UdpError {
            kind: UdpErrorKind::Unavailable,
            detail: NetworkErrorDetail::UdpNoEphemeralPorts,
        })
    }

    pub(super) fn is_udp_local_port_free(&self, port: u16) -> bool {
        self.stack
            .udp_binding_free(UdpSocketBinding::wildcard(port))
    }

    pub(super) fn udp_local_endpoint(
        &self,
        local_port: u16,
        destination: IpAddress,
    ) -> Result<UdpEndpoint, StackError> {
        let address = match destination {
            IpAddress::Ipv4(destination) => self
                .stack
                .source_ipv4_address_for(destination)
                .map(IpAddress::Ipv4)
                .or_else(|| {
                    self.stack
                        .primary_ipv4_address()
                        .map(|cidr| IpAddress::Ipv4(cidr.address()))
                }),
            IpAddress::Ipv6(destination) => self
                .stack
                .source_ipv6_address_for(destination)
                .map(IpAddress::Ipv6)
                .or_else(|| {
                    self.stack
                        .primary_ipv6_address()
                        .map(|cidr| IpAddress::Ipv6(cidr.address()))
                }),
        }
        .ok_or(StackError::Unroutable)?;
        Ok(UdpEndpoint {
            address,
            port: local_port,
        })
    }
}

pub(super) fn limit_udp_datagram_bytes(bytes: UdpPayload, max_bytes: usize) -> Bytes {
    bytes.into_limited_bytes(max_bytes)
}

fn udp_socket_binding(local_address: NetworkIpAddress, local_port: u16) -> UdpSocketBinding {
    if local_address.is_unspecified() {
        UdpSocketBinding::wildcard(local_port)
    } else {
        UdpSocketBinding::exact(UdpEndpoint {
            address: map_network_ip_address(local_address),
            port: local_port,
        })
    }
}
