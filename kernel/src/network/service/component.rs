use alloc::string::String;

use super::*;

impl<CpuImpl, DeviceImpl> NetworkService<CpuImpl, DeviceImpl>
where
    CpuImpl: Cpu + Clone,
    DeviceImpl: NetworkDevice,
{
    pub async fn dns_resolve(
        &self,
        host: &str,
        timeout_nanos: u64,
    ) -> Result<Vec<NetworkIpAddress>, DnsError> {
        self.execute_dns_resolve(host, timeout_nanos).await
    }

    pub async fn dns_resolve_https(
        &self,
        host: &str,
        port: u16,
        timeout_nanos: u64,
    ) -> Result<Option<HttpsRecord>, DnsError> {
        self.execute_dns_resolve_https(host, port, timeout_nanos)
            .await
    }

    /// Queries RFC 9460 Type 65 (`HTTPS`) records for `host:port`.
    ///
    /// IP literals have no `HTTPS` record (`Ok(None)`), and `NODATA`,
    /// `NXDOMAIN`, and `AliasMode` `.` also answer `Ok(None)`. An `AliasMode`
    /// target whose own `HTTPS` RRSet was not included in the packet is
    /// re-queried on the same connected resolver socket within the remaining
    /// [`DNS_MAX_CNAME_CHAIN`] hop budget.
    pub(super) async fn execute_dns_resolve_https(
        &self,
        host: &str,
        port: u16,
        timeout_nanos: u64,
    ) -> Result<Option<HttpsRecord>, DnsError> {
        if is_ip_literal(host) {
            return Ok(None);
        }
        let qname = DnsWireName::https_qname(host, port).ok_or(DnsError {
            kind: DnsErrorKind::UnresolvedHost,
            detail: NetworkErrorDetail::DnsQueryStartFailed,
        })?;
        let deadline_nanos = self.now_nanos().saturating_add(timeout_nanos);
        self.wait_for_dns_transport(deadline_nanos).await?;
        let resolver = self.resolver_endpoint()?;
        let socket = self.open_resolver_socket(resolver)?;
        self.resolve_https_through(&socket, qname, deadline_nanos)
            .await
    }

    async fn resolve_https_through(
        &self,
        socket: &ResolverSocket,
        mut qname: DnsWireName,
        deadline_nanos: u64,
    ) -> Result<Option<HttpsRecord>, DnsError> {
        let mut hops_remaining = DNS_MAX_CNAME_CHAIN;
        let mut min_ttl_seconds: Option<u32> = None;
        let mut visited: Vec<DnsWireName> = vec![qname];
        let mut next_alias = qname;

        loop {
            let query_id = self
                .inner
                .state
                .shard_at(socket.shard_idx)
                .lock()
                .draw_dns_query_id();
            let mut send_state = DnsQuestionSendState::default();
            let step = loop {
                let wait = self.shard_wait(socket.shard_idx);
                self.drive_dns_for_shard(socket.shard_idx).await?;
                let now_nanos = self.now_nanos();
                let now = StackInstant::from_nanos(now_nanos);
                let (polled, attempted_send) = {
                    let mut shard = self.inner.state.shard_at(socket.shard_idx).lock();
                    let ready = if send_state.has_sent() {
                        shard.poll_dns_https_response(
                            socket,
                            query_id,
                            &qname,
                            hops_remaining,
                            &mut next_alias,
                        )?
                    } else {
                        None
                    };
                    if ready.is_some() {
                        (ready, false)
                    } else if now_nanos < deadline_nanos
                        && send_state.due(now_nanos, NETWORK_RETRANSMIT_WAIT_NANOS)
                    {
                        if shard.send_dns_wire_query(
                            socket,
                            query_id,
                            &qname,
                            DnsRecordType::Https,
                            now,
                        )? {
                            send_state.record_sent(now_nanos);
                        }
                        let polled = shard.poll_dns_https_response(
                            socket,
                            query_id,
                            &qname,
                            hops_remaining,
                            &mut next_alias,
                        )?;
                        (polled, true)
                    } else {
                        (None, false)
                    }
                };
                if let Some(polled) = polled {
                    break polled;
                }
                if now_nanos >= deadline_nanos {
                    return Err(DnsError {
                        kind: DnsErrorKind::Timeout,
                        detail: NetworkErrorDetail::DnsLookupTimeout,
                    });
                }
                if attempted_send {
                    self.drive_dns_for_shard(socket.shard_idx).await?;
                }
                let next_wake_nanos = send_state
                    .next_retransmit_nanos(now_nanos, NETWORK_RETRANSMIT_WAIT_NANOS)
                    .min(deadline_nanos);
                self.wait_for_shard_progress(wait, self.deadline_wait(next_wake_nanos))
                    .await;
            };

            match step {
                PolledHttpsResponse::Service(mut record) => {
                    if let Some(chain_ttl) = min_ttl_seconds {
                        record.ttl_nanos =
                            record.ttl_nanos.min(u64::from(chain_ttl) * 1_000_000_000);
                    }
                    return Ok(Some(record));
                }
                PolledHttpsResponse::NoRecord => return Ok(None),
                PolledHttpsResponse::ServerFailure => {
                    return Err(DnsError {
                        kind: DnsErrorKind::Unavailable,
                        detail: NetworkErrorDetail::DnsLookupFailed,
                    });
                }
                PolledHttpsResponse::Alias { ttl_seconds, hops } => {
                    if hops > hops_remaining || visited.contains(&next_alias) {
                        return Ok(None);
                    }
                    hops_remaining -= hops;
                    min_ttl_seconds =
                        Some(min_ttl_seconds.map_or(ttl_seconds, |min| min.min(ttl_seconds)));
                    visited.push(next_alias);
                    qname = next_alias;
                }
            }
        }
    }

    /// Resolves `host` to every address the resolver knows, in both
    /// families.
    ///
    /// One `A` and one `AAAA` question go out together under separate
    /// ids and both answers are collected before returning, because
    /// the guest's name-lookup interface hands it one address stream
    /// covering both families and cannot ask again for the other one.
    /// A resolver that answers only one of the two still yields that
    /// family once the deadline passes rather than failing the lookup.
    pub(super) async fn execute_dns_resolve(
        &self,
        host: &str,
        timeout_nanos: u64,
    ) -> Result<Vec<NetworkIpAddress>, DnsError> {
        if let Some(address) = parse_ipv4(host) {
            return Ok(vec![NetworkIpAddress::Ipv4(map_ipv4_address(address))]);
        }
        if let Some(address) = parse_ipv6(host) {
            return Ok(vec![NetworkIpAddress::Ipv6(address)]);
        }
        let deadline_nanos = self.now_nanos().saturating_add(timeout_nanos);
        self.wait_for_dns_transport(deadline_nanos).await?;
        // The lookup runs on its own connected socket rather than a
        // shared well-known port: a connected socket's four-tuple is
        // known when it is opened, so it is placed on the shard its
        // answers will demux to, and two lookups on two processors no
        // longer share one queue on one shard.
        let resolver = self.resolver_endpoint()?;
        let socket = self.open_resolver_socket(resolver)?;
        self.resolve_through(&socket, host, deadline_nanos).await
    }

    /// Runs one dual-family lookup over an already-open resolver socket.
    ///
    /// The lookup's two question ids are drawn at random from the
    /// socket's shard. An answer is matched on this lookup's own
    /// socket, so the ids have to differ from each other and from
    /// nothing else: no lookup holds an id another could want.
    async fn resolve_through(
        &self,
        socket: &ResolverSocket,
        host: &str,
        deadline_nanos: u64,
    ) -> Result<Vec<NetworkIpAddress>, DnsError> {
        let queries = self
            .inner
            .state
            .shard_at(socket.shard_idx)
            .lock()
            .draw_dns_query_pair();
        let mut answers = DnsAnswers::new();
        loop {
            // The answers land in the socket's own shard, whichever
            // processor drained them off the device. The mark is taken
            // before they are polled, so a response that arrives in
            // between resolves the wait instead of being slept through —
            // the exact case that made `--smp 4` DNS lookups time out
            // while the per-operation wait was a device-event wait.
            let wait = self.shard_wait(socket.shard_idx);
            self.drive_dns_for_shard(socket.shard_idx).await?;
            let now_nanos = self.now_nanos();
            let attempted_send = {
                let mut shard = self.inner.state.shard_at(socket.shard_idx).lock();
                shard.poll_dns_responses(socket, queries, host, &mut answers)?;
                if !answers.complete() && now_nanos < deadline_nanos {
                    shard.send_dns_queries(
                        socket,
                        queries,
                        host,
                        &mut answers,
                        now_nanos,
                        NETWORK_RETRANSMIT_WAIT_NANOS,
                    )?
                } else {
                    false
                }
            };
            if answers.complete() {
                return answers.finish();
            }
            if now_nanos >= deadline_nanos {
                if answers.answered_any() {
                    return answers.finish();
                }
                return Err(DnsError {
                    kind: DnsErrorKind::Timeout,
                    detail: NetworkErrorDetail::DnsLookupTimeout,
                });
            }
            if attempted_send {
                self.drive_dns_for_shard(socket.shard_idx).await?;
            }
            // A dropped query is answered by nothing, so the resolver
            // owns its own retransmission and bounds the wait by the
            // soonest unanswered question's next retry deadline.
            let next_wake_nanos = answers
                .next_retransmit_nanos(now_nanos, NETWORK_RETRANSMIT_WAIT_NANOS)
                .min(deadline_nanos);
            self.wait_for_shard_progress(wait, self.deadline_wait(next_wake_nanos))
                .await;
        }
    }

    /// Returns the DNS resolver addresses currently known on this link in the
    /// same order [`resolver_endpoint`](Self::resolver_endpoint) selects them:
    /// DHCP IPv4 resolvers when present, otherwise IPv6 RDNSS resolvers.
    pub fn dns_servers(&self) -> Vec<NetworkIpAddress> {
        self.inner.state.with(|state| {
            if !state.dns_servers.is_empty() {
                state
                    .dns_servers
                    .iter()
                    .copied()
                    .map(|addr| NetworkIpAddress::Ipv4(map_ipv4_address(addr)))
                    .collect()
            } else {
                state
                    .stack
                    .ipv6_dns_servers()
                    .map(NetworkIpAddress::Ipv6)
                    .collect()
            }
        })
    }

    /// The resolver this link can actually reach.
    ///
    /// A DHCP-supplied resolver is preferred because the IPv4 path is
    /// always configured first; a Router Advertisement's RDNSS servers
    /// stand in on a link that offers IPv6 only.
    fn resolver_endpoint(&self) -> Result<IpAddress, DnsError> {
        self.inner
            .state
            .with(|state| {
                state
                    .dns_servers
                    .first()
                    .copied()
                    .map(IpAddress::Ipv4)
                    .or_else(|| state.stack.ipv6_dns_servers().next().map(IpAddress::Ipv6))
            })
            .ok_or(DnsError {
                kind: DnsErrorKind::Unavailable,
                detail: NetworkErrorDetail::DnsServersUnavailable,
            })
    }

    /// Opens a connected socket to `resolver` on the shard that will
    /// receive its answers, owned by a drop guard that releases the
    /// socket and its ephemeral port on every exit path, cancellation
    /// included.
    fn open_resolver_socket(
        &self,
        resolver: IpAddress,
    ) -> Result<ResolverSocketGuard<'_, CpuImpl, DeviceImpl>, DnsError> {
        let processor = helios_hal::cpu::current_processor();
        let shard_idx = self.inner.state.shard_idx_for_processor(processor);
        let shard_count = self.inner.state.shard_count();
        // The port is picked on this processor's shard, preferring one
        // whose answers hash back here, and the socket is then opened
        // on whichever shard the flow actually hashes to — so the
        // lookup's answers are demultiplexed straight into the queue
        // this call is about to poll.
        fn start_failed<E>(_: E) -> DnsError {
            DnsError {
                kind: DnsErrorKind::Unavailable,
                detail: NetworkErrorDetail::DnsQueryStartFailed,
            }
        }
        let source = self
            .inner
            .state
            .shard_at(shard_idx)
            .lock()
            .udp_local_endpoint(0, resolver)
            .map_err(start_failed)?
            .address;
        let candidates = self.inner.state.classify_ephemeral_window(
            shard_idx,
            &PortOwners::new(source, resolver, DNS_PORT, shard_count),
        );
        let (local, local_port) = {
            let shard = self.inner.state.shard_at(shard_idx).lock();
            let local_port = shard
                .allocate_udp_local_port_for(&candidates)
                .map_err(start_failed)?;
            let local = shard
                .udp_local_endpoint(local_port, resolver)
                .map_err(|_| DnsError {
                    kind: DnsErrorKind::Unavailable,
                    detail: NetworkErrorDetail::DnsServersUnavailable,
                })?;
            (local, local_port)
        };
        let shard_idx =
            shard_idx_for_flow(local.address, local_port, resolver, DNS_PORT, shard_count);
        let binding = UdpSocketBinding::connected(
            local,
            UdpEndpoint {
                address: resolver,
                port: DNS_PORT,
            },
        );
        let stack_socket = self
            .inner
            .state
            .shard_at(shard_idx)
            .lock()
            .stack
            .open_udp(binding)
            .map_err(start_failed)?;
        Ok(ResolverSocketGuard {
            service: self,
            socket: ResolverSocket {
                shard_idx,
                stack_socket,
                resolver,
            },
        })
    }

    /// Releases the socket and its ephemeral port. A lookup that timed
    /// out releases it just like one that answered, so an abandoned
    /// query cannot leak a port or keep matching later datagrams.
    fn close_resolver_socket(&self, socket: &ResolverSocket) {
        self.inner
            .state
            .shard_at(socket.shard_idx)
            .lock()
            .stack
            .remove_udp_socket(socket.stack_socket)
            .unwrap_or_else(|_| panic!("resolver socket referenced an unknown stack socket"));
    }

    pub(super) async fn wait_for_dns_transport(&self, deadline_nanos: u64) -> Result<(), DnsError> {
        self.wait_for_dns_configured(
            deadline_nanos,
            dns_configuration_timeout,
            dns_configuration_error,
        )
        .await
    }

    /// Every address worth an echo request for this destination, in the
    /// order the ping walk should try them.
    ///
    /// Echo works in both families, so a name is resolved the same way
    /// a connect resolves it: the dual-family answer is ordered by what
    /// this link can actually source, and a target that is unreachable
    /// in one family falls through to the next.
    pub(super) async fn resolve_host_ping(
        &self,
        host: &str,
        deadline_nanos: u64,
    ) -> Result<ConnectCandidates, PingError> {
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
            .map_err(|error| PingError {
                kind: match error.kind {
                    DnsErrorKind::Timeout => PingErrorKind::Timeout,
                    DnsErrorKind::Unavailable | DnsErrorKind::Internal => {
                        PingErrorKind::Unavailable
                    }
                    DnsErrorKind::UnresolvedHost => PingErrorKind::UnresolvedHost,
                },
                detail: error.detail,
            })?;
        self.usable_addresses(addresses).ok_or(PingError {
            kind: PingErrorKind::UnresolvedHost,
            detail: NetworkErrorDetail::DnsNoIpv4Address,
        })
    }

    /// Asks the DHCP server whether the lease the interface holds is
    /// still good, once the machine has been restored.
    ///
    /// The DHCP client lives on the default shard, so that is the one
    /// state this touches, under its own lock for the length of one
    /// message. Live TCP is left alone: a connection keeps working if
    /// the lease is confirmed. Resolves once the REQUEST has
    /// been handed to the device; the packet pumps carry the exchange
    /// on from there, retransmitting it on the client's own deadline.
    pub(super) async fn revalidate_lease(&self) {
        let now_nanos = self.now_nanos();
        let transaction_id = next_transaction_id(now_nanos as u32);
        let begun = self.inner.state.with_mut(|state| {
            state.begin_lease_revalidation(transaction_id, StackInstant::from_nanos(now_nanos))
        });
        if !begun {
            return;
        }
        tracing::info!("machine restored: re-validating the DHCP lease");
        // The configuration duty runs the client, which queues the
        // REQUEST that is due, and submitting it puts it on the device.
        self.drive_interface_configuration();
        if let Err(error) = self
            .drive_network_for_pair(NetworkPollSource::Configuration, self.default_pair())
            .await
        {
            tracing::warn!(?error, "the lease re-validation could not be sent");
        }
    }

    pub(super) async fn drive_dns_for_shard(&self, shard_idx: usize) -> Result<(), DnsError> {
        self.drive_network_for_pair(
            NetworkPollSource::Dns,
            self.inner.pairs.pair_of_shard(shard_idx),
        )
        .await
        .map_err(|error| DnsError::from_io(error, NetworkErrorDetail::VirtioAdvanceFailed))
    }

    pub(super) async fn acquire_dhcp_address(&self) -> Result<KernelIpv4Cidr, NetworkControlError> {
        loop {
            // The lease is negotiated on the default shard, which is
            // where the offer demuxes back to.
            let wait = self.default_shard_wait();
            self.drive_network_for_pair(NetworkPollSource::Configuration, self.default_pair())
                .await
                .map_err(|_| NetworkControlError::BackendFault)?;
            let now = StackInstant::from_nanos(self.now_nanos());
            let (next, drive) = self.inner.state.with_mut(|state| {
                let drive = state.drive_dhcp(now);
                if drive.lease_changed || state.is_configured() {
                    self.inner.control.publish_from_shard(state);
                }
                (state.stack.primary_ipv4_address().map(map_ipv4_cidr), drive)
            });
            if drive.lease_changed || next.is_some() {
                self.synchronize_control_plane();
            }
            drive.result?;
            if let Some(cidr) = next {
                return Ok(cidr);
            }
            self.drive_network_for_pair(NetworkPollSource::Configuration, self.default_pair())
                .await
                .map_err(|_| NetworkControlError::BackendFault)?;
            // This walk has no caller deadline of its own; a dropped
            // DISCOVER is retried when the client's next deadline
            // passes, and an offer that lands sooner wakes it through
            // the shard.
            self.wait_for_shard_progress(wait, self.progress_wait(self.configuration_wait()))
                .await;
        }
    }
}

impl<CpuImpl, DeviceImpl> ComponentNetworkService for NetworkService<CpuImpl, DeviceImpl>
where
    CpuImpl: Cpu + Clone,
    DeviceImpl: NetworkDevice,
{
    type TcpStream = TcpStreamId;
    type TcpListener = TcpListenerId;
    type UdpSocket = UdpSocketId;
    type TxPayload = DeviceImpl::TxPayload;

    fn hardware_address(&self) -> [u8; 6] {
        NetworkService::hardware_address(self)
    }

    fn owns_ip_address(&self, address: NetworkIpAddress) -> bool {
        NetworkService::owns_ip_address(self, address)
    }

    async fn revalidate_lease(&self) {
        NetworkService::revalidate_lease(self).await;
    }

    async fn ipv4_cidr(&self) -> Option<crate::Ipv4Cidr> {
        NetworkService::ipv4_cidr(self).await
    }

    async fn ping<'a>(&'a self, host: &'a str, timeout_nanos: u64) -> Result<PingReply, PingError> {
        NetworkService::ping(self, host, timeout_nanos).await
    }

    async fn dns_resolve<'a>(
        &'a self,
        host: &'a str,
        timeout_nanos: u64,
    ) -> Result<Vec<NetworkIpAddress>, DnsError> {
        NetworkService::dns_resolve(self, host, timeout_nanos).await
    }

    async fn dns_resolve_https<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        timeout_nanos: u64,
    ) -> Result<Option<HttpsRecord>, DnsError> {
        NetworkService::dns_resolve_https(self, host, port, timeout_nanos).await
    }

    fn dns_servers(&self) -> Vec<NetworkIpAddress> {
        NetworkService::dns_servers(self)
    }

    async fn tcp_connect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        timeout_nanos: u64,
    ) -> Result<Self::TcpStream, TcpError> {
        NetworkService::tcp_connect(self, host, port, timeout_nanos).await
    }

    async fn tcp_connect_from<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        local_port: u16,
        hop_limit: u8,
        timeout_nanos: u64,
    ) -> Result<Self::TcpStream, TcpError> {
        NetworkService::tcp_connect_from(self, host, port, local_port, hop_limit, timeout_nanos)
            .await
    }

    async fn tcp_connect_address(
        &self,
        remote_address: NetworkIpAddress,
        port: u16,
        local_port: u16,
        hop_limit: u8,
        timeout_nanos: u64,
    ) -> Result<Self::TcpStream, TcpError> {
        NetworkService::tcp_connect_address(
            self,
            remote_address,
            port,
            local_port,
            hop_limit,
            timeout_nanos,
        )
        .await
    }

    async fn tcp_connect_start(
        &self,
        remote_address: NetworkIpAddress,
        port: u16,
        local_port: u16,
        hop_limit: u8,
    ) -> Result<(Self::TcpStream, TcpConnectPoll), TcpError> {
        NetworkService::tcp_connect_start(self, remote_address, port, local_port, hop_limit).await
    }

    async fn tcp_connect_poll(&self, stream: Self::TcpStream) -> Result<TcpConnectPoll, TcpError> {
        NetworkService::tcp_connect_poll(self, stream).await
    }

    fn tcp_local_endpoint(
        &self,
        stream: Self::TcpStream,
    ) -> Result<Option<(NetworkIpAddress, u16)>, TcpError> {
        NetworkService::tcp_local_endpoint(self, stream)
    }

    async fn tcp_listen(
        &self,
        local_address: NetworkIpAddress,
        local_port: u16,
        backlog: u16,
        hop_limit: u8,
    ) -> Result<TcpListener<Self::TcpListener>, TcpError> {
        NetworkService::tcp_listen(self, local_address, local_port, backlog, hop_limit).await
    }

    fn tcp_set_hop_limit(&self, stream: Self::TcpStream, hop_limit: u8) -> Result<(), TcpError> {
        NetworkService::tcp_set_hop_limit(self, stream, hop_limit)
    }

    fn tcp_listener_set_hop_limit(
        &self,
        listener: Self::TcpListener,
        hop_limit: u8,
    ) -> Result<(), TcpError> {
        NetworkService::tcp_listener_set_hop_limit(self, listener, hop_limit)
    }

    async fn tcp_accept(
        &self,
        listener: Self::TcpListener,
        timeout_nanos: u64,
    ) -> Result<TcpAccepted<Self::TcpStream>, TcpError> {
        NetworkService::tcp_accept(self, listener, timeout_nanos).await
    }

    async fn tcp_readiness(&self, stream: Self::TcpStream) -> Result<SocketReadiness, TcpError> {
        NetworkService::tcp_readiness(self, stream).await
    }

    async fn tcp_listener_readiness(
        &self,
        listener: Self::TcpListener,
    ) -> Result<SocketReadiness, TcpError> {
        NetworkService::tcp_listener_readiness(self, listener).await
    }

    async fn tcp_listener_wait_readable(
        &self,
        listener: Self::TcpListener,
        timeout_nanos: u64,
    ) -> Result<bool, TcpError> {
        NetworkService::tcp_listener_wait_readable(self, listener, timeout_nanos).await
    }

    async fn udp_readiness(&self, socket: Self::UdpSocket) -> Result<SocketReadiness, UdpError> {
        NetworkService::udp_readiness(self, socket).await
    }

    fn tcp_transmit_payload(&self, bytes: usize) -> Result<Self::TxPayload, TcpError> {
        NetworkService::tcp_transmit_payload(self, bytes)
    }

    async fn tcp_write_all<'a, Pieces>(
        &'a self,
        stream: Self::TcpStream,
        pieces: Pieces,
        timeout_nanos: u64,
    ) -> Result<(), TcpError>
    where
        Pieces: Iterator<Item = Result<Bytes, TcpError>> + Send + 'a,
    {
        NetworkService::tcp_write_all(self, stream, pieces, timeout_nanos).await
    }

    async fn tcp_write_all_bytes(
        &self,
        stream: Self::TcpStream,
        bytes: Bytes,
        timeout_nanos: u64,
    ) -> Result<(), TcpError> {
        NetworkService::tcp_write_all_bytes(self, stream, bytes, timeout_nanos).await
    }

    async fn tcp_write_some_bytes(
        &self,
        stream: Self::TcpStream,
        bytes: Bytes,
        timeout_nanos: u64,
    ) -> Result<usize, TcpError> {
        NetworkService::tcp_write_some_bytes(self, stream, bytes, timeout_nanos).await
    }

    async fn tcp_read(
        &self,
        stream: Self::TcpStream,
        max_bytes: u32,
        timeout_nanos: u64,
    ) -> Result<Option<Bytes>, TcpError> {
        NetworkService::tcp_read(self, stream, max_bytes, timeout_nanos).await
    }

    async fn tcp_read_into<'a>(
        &'a self,
        stream: Self::TcpStream,
        buffer: &'a mut RegisteredTcpReadBuffer<'_>,
        timeout_nanos: u64,
    ) -> Result<crate::TcpReadInto, TcpError> {
        NetworkService::tcp_read_into(self, stream, buffer, timeout_nanos).await
    }

    async fn tcp_peek_into<'a>(
        &'a self,
        stream: Self::TcpStream,
        buffer: &'a mut RegisteredTcpReadBuffer<'_>,
        timeout_nanos: u64,
    ) -> Result<crate::TcpReadInto, TcpError> {
        NetworkService::tcp_peek_into(self, stream, buffer, timeout_nanos).await
    }

    async fn tcp_shutdown_send(&self, stream: Self::TcpStream) -> Result<(), TcpError> {
        NetworkService::tcp_shutdown_send(self, stream).await
    }

    fn tcp_close(&self, stream: Self::TcpStream) {
        NetworkService::tcp_close(self, stream);
    }

    fn tcp_listener_close(&self, listener: Self::TcpListener) {
        NetworkService::tcp_listener_close(self, listener);
    }

    async fn udp_bind(
        &self,
        local_address: NetworkIpAddress,
        local_port: u16,
    ) -> Result<UdpBinding<Self::UdpSocket>, UdpError> {
        NetworkService::udp_bind(self, local_address, local_port).await
    }

    fn udp_connect(
        &self,
        socket: Self::UdpSocket,
        remote_address: NetworkIpAddress,
        port: u16,
    ) -> Result<(), UdpError> {
        NetworkService::udp_connect(self, socket, remote_address, port)
    }

    fn udp_disconnect(&self, socket: Self::UdpSocket) -> Result<(), UdpError> {
        NetworkService::udp_disconnect(self, socket)
    }

    fn udp_set_hop_limit(&self, socket: Self::UdpSocket, hop_limit: u8) -> Result<(), UdpError> {
        NetworkService::udp_set_hop_limit(self, socket, hop_limit)
    }

    async fn udp_send<'a>(
        &'a self,
        socket: Self::UdpSocket,
        host: &'a str,
        port: u16,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> Result<u64, UdpError> {
        NetworkService::udp_send(self, socket, host, port, bytes, timeout_nanos).await
    }

    async fn udp_send_address<'a>(
        &'a self,
        socket: Self::UdpSocket,
        remote_address: NetworkIpAddress,
        port: u16,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> Result<u64, UdpError> {
        NetworkService::udp_send_address(self, socket, remote_address, port, bytes, timeout_nanos)
            .await
    }

    async fn udp_receive(
        &self,
        socket: Self::UdpSocket,
        max_bytes: u32,
        timeout_nanos: u64,
    ) -> Result<Option<UdpDatagram>, UdpError> {
        NetworkService::udp_receive(self, socket, max_bytes, timeout_nanos).await
    }

    async fn udp_peek(
        &self,
        socket: Self::UdpSocket,
        max_bytes: u32,
        timeout_nanos: u64,
    ) -> Result<Option<UdpDatagram>, UdpError> {
        NetworkService::udp_peek(self, socket, max_bytes, timeout_nanos).await
    }

    async fn udp_join_multicast_v4(
        &self,
        group: KernelIpv4Address,
        interface: KernelIpv4Address,
    ) -> Result<(), UdpError> {
        NetworkService::udp_join_multicast_v4(self, group, interface).await
    }

    async fn udp_leave_multicast_v4(
        &self,
        group: KernelIpv4Address,
        interface: KernelIpv4Address,
    ) -> Result<(), UdpError> {
        NetworkService::udp_leave_multicast_v4(self, group, interface).await
    }

    fn udp_close(&self, socket: Self::UdpSocket) {
        NetworkService::udp_close(self, socket);
    }

    fn packet_open(&self, protocol: u16) -> Result<u64, UdpError> {
        NetworkService::packet_open(self, protocol)
    }

    fn packet_bind(&self, socket: u64, protocol: u16, ifindex: u32) -> Result<(), UdpError> {
        NetworkService::packet_bind(self, socket, protocol, ifindex)
    }

    async fn packet_send<'a>(
        &'a self,
        socket: u64,
        ifindex: u32,
        frame: &'a [u8],
    ) -> Result<usize, UdpError> {
        NetworkService::packet_send(self, socket, ifindex, frame).await
    }

    async fn packet_receive(
        &self,
        socket: u64,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> Result<Option<PacketFrame>, UdpError> {
        NetworkService::packet_receive(self, socket, max_bytes, timeout_nanos, peek).await
    }

    async fn packet_readiness(&self, socket: u64) -> Result<SocketReadiness, UdpError> {
        NetworkService::packet_readiness(self, socket).await
    }

    fn packet_close(&self, socket: u64) {
        NetworkService::packet_close(self, socket);
    }

    fn icmp_open(&self, ipv6: bool, is_raw: bool) -> Result<(u64, u16), UdpError> {
        NetworkService::icmp_open(self, ipv6, is_raw)
    }

    fn icmp_bind(&self, socket: u64, requested_id: u16) -> Result<u16, UdpError> {
        NetworkService::icmp_bind(self, socket, requested_id)
    }

    async fn icmp_send<'a>(
        &'a self,
        socket: u64,
        destination: NetworkIpAddress,
        identifier: u16,
        sequence: u16,
        payload: &'a [u8],
        hop_limit: u8,
    ) -> Result<(), UdpError> {
        NetworkService::icmp_send(
            self,
            socket,
            destination,
            identifier,
            sequence,
            payload,
            hop_limit,
        )
        .await
    }

    async fn icmp_receive(
        &self,
        socket: u64,
        timeout_nanos: u64,
        peek: bool,
    ) -> Result<Option<crate::IcmpEchoDatagram>, UdpError> {
        NetworkService::icmp_receive(self, socket, timeout_nanos, peek).await
    }

    async fn icmp_readiness(&self, socket: u64) -> Result<SocketReadiness, UdpError> {
        NetworkService::icmp_readiness(self, socket).await
    }

    fn icmp_close(&self, socket: u64) {
        NetworkService::icmp_close(self, socket);
    }
}

impl<CpuImpl, DeviceImpl> NetworkAdminBackend for NetworkService<CpuImpl, DeviceImpl>
where
    CpuImpl: Cpu + Clone,
    DeviceImpl: NetworkDevice,
{
    fn network_stats(&self) -> crate::NetworkStats {
        NetworkService::stats(self)
    }

    fn list_inet_sockets(&self) -> (Vec<crate::InetTcpSocket>, Vec<crate::InetUdpSocket>) {
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        let mut next_inode = 1u64;

        // Listeners and UDP sockets are replicated across shards, so shard 0
        // holds the complete set without duplicates.
        {
            let shard = self.inner.state.shard_at(DEFAULT_SHARD_IDX).lock();
            for listener in shard.tcp_listeners.iter() {
                let local_addr = match shard.stack.tcp_local_endpoint(listener.stack_socket) {
                    Ok(Some(ep)) => match ep.address {
                        IpAddress::Ipv4(v4) => v4.octets(),
                        IpAddress::Ipv6(_) => continue,
                    },
                    _ => [0, 0, 0, 0],
                };
                tcp.push(crate::InetTcpSocket {
                    local_addr,
                    local_port: listener.local_port,
                    remote_addr: [0, 0, 0, 0],
                    remote_port: 0,
                    // Linux `include/net/tcp_states.h`: `TCP_LISTEN = 10`.
                    state: 0x0A,
                    uid: 0,
                    inode: next_inode,
                });
                next_inode += 1;
            }
            for sock in shard.udp_sockets.iter() {
                let local_addr = match sock.bound_local_address.or(sock.binding.local_address) {
                    Some(IpAddress::Ipv4(v4)) => v4.octets(),
                    Some(IpAddress::Ipv6(_)) => continue,
                    None => [0, 0, 0, 0],
                };
                let (remote_addr, remote_port, state) = match sock.binding.remote {
                    Some(ep) => match ep.address {
                        IpAddress::Ipv4(v4) => (v4.octets(), ep.port, 0x01),
                        IpAddress::Ipv6(_) => continue,
                    },
                    None => ([0, 0, 0, 0], 0, 0x07),
                };
                udp.push(crate::InetUdpSocket {
                    local_addr,
                    local_port: sock.binding.local_port,
                    remote_addr,
                    remote_port,
                    state,
                    uid: 0,
                    inode: next_inode,
                });
                next_inode += 1;
            }
        }

        // Connected/active TCP streams are partitioned across shards.
        self.inner.state.for_each(|shard| {
            for &stack_socket in shard.tcp_streams.iter() {
                let Ok(Some(local_ep)) = shard.stack.tcp_local_endpoint(stack_socket) else {
                    continue;
                };
                let IpAddress::Ipv4(local_v4) = local_ep.address else {
                    continue;
                };
                let (remote_addr, remote_port) = match shard.stack.tcp_remote_endpoint(stack_socket)
                {
                    Ok(Some(ep)) => match ep.address {
                        IpAddress::Ipv4(v4) => (v4.octets(), ep.port),
                        IpAddress::Ipv6(_) => continue,
                    },
                    _ => ([0, 0, 0, 0], 0),
                };
                let state = match shard.stack.tcp_state(stack_socket) {
                    // Linux `include/net/tcp_states.h`.
                    Ok(helios_netstack::TcpState::Established) => 0x01,
                    Ok(helios_netstack::TcpState::SynSent) => 0x02,
                    Ok(helios_netstack::TcpState::SynReceived) => 0x03,
                    Ok(helios_netstack::TcpState::FinWait1) => 0x04,
                    Ok(helios_netstack::TcpState::FinWait2) => 0x05,
                    Ok(helios_netstack::TcpState::TimeWait) => 0x06,
                    Ok(helios_netstack::TcpState::Closed) => 0x07,
                    Ok(helios_netstack::TcpState::CloseWait) => 0x08,
                    Ok(helios_netstack::TcpState::LastAck) => 0x09,
                    Ok(helios_netstack::TcpState::Listen) => 0x0A,
                    Ok(helios_netstack::TcpState::Closing) => 0x0B,
                    Err(_) => continue,
                };
                tcp.push(crate::InetTcpSocket {
                    local_addr: local_v4.octets(),
                    local_port: local_ep.port,
                    remote_addr,
                    remote_port,
                    state,
                    uid: 0,
                    inode: next_inode,
                });
                next_inode += 1;
            }
        });

        (tcp, udp)
    }

    async fn bridge_port(
        &self,
        port: NetworkPortId,
        _: NetworkBridgeRequest,
    ) -> Result<(), NetworkControlError> {
        require_local_network_port(port)?;
        Err(NetworkControlError::BridgeUnavailable)
    }

    async fn unbridge_port(&self, port: NetworkPortId) -> Result<(), NetworkControlError> {
        require_local_network_port(port)?;
        Err(NetworkControlError::BridgeUnavailable)
    }

    async fn acquire_dhcp(
        &self,
        port: NetworkPortId,
    ) -> Result<KernelIpv4Cidr, NetworkControlError> {
        require_local_network_port(port)?;
        self.acquire_dhcp_address().await
    }

    async fn add_address(
        &self,
        port: NetworkPortId,
        address: KernelIpv4Cidr,
    ) -> Result<(), NetworkControlError> {
        require_local_network_port(port)?;
        self.inner.control.update_ipv4_addresses(|addresses| {
            addresses.add(map_kernel_ipv4_cidr(address));
            Ok(())
        })?;
        let connected_route = Route {
            destination: IpCidr::Ipv4(map_kernel_ipv4_cidr(address)),
            gateway: None,
            expires_at: None,
        };
        self.inner.control.update_routes(|routes| {
            routes
                .add(connected_route)
                .map_err(|_| NetworkControlError::InvalidRoute)
        })?;
        let mut result = Ok(());
        self.inner.state.for_each(|state| {
            if result.is_ok() {
                self.inner.control.synchronize_shard(state);
                if let Err(error) = state.add_ipv4_address(address) {
                    result = Err(error);
                }
            }
        });
        result
    }

    async fn remove_address(
        &self,
        port: NetworkPortId,
        address: KernelIpv4Cidr,
    ) -> Result<(), NetworkControlError> {
        require_local_network_port(port)?;
        self.inner.control.update_ipv4_addresses(|addresses| {
            addresses.remove(map_kernel_ipv4_cidr(address));
            Ok(())
        })?;
        self.inner.control.update_routes(|routes| {
            routes.remove(Route {
                destination: IpCidr::Ipv4(map_kernel_ipv4_cidr(address)),
                gateway: None,
                expires_at: None,
            });
            Ok(())
        })?;
        self.inner.state.for_each(|state| {
            self.inner.control.synchronize_shard(state);
            state.remove_ipv4_address(address);
        });
        Ok(())
    }

    async fn clear_addresses(&self, port: NetworkPortId) -> Result<(), NetworkControlError> {
        require_local_network_port(port)?;
        self.inner.control.update_ipv4_addresses(|addresses| {
            addresses.clear();
            Ok(())
        })?;
        self.inner.control.update_routes(|routes| {
            for cidr in self.inner.state.with(NetworkShard::list_ipv4_addresses) {
                routes.remove(Route {
                    destination: IpCidr::Ipv4(map_kernel_ipv4_cidr(cidr)),
                    gateway: None,
                    expires_at: None,
                });
            }
            Ok(())
        })?;
        self.inner
            .state
            .for_each(NetworkShard::clear_ipv4_addresses);
        Ok(())
    }

    async fn list_addresses(
        &self,
        port: NetworkPortId,
    ) -> Result<Vec<KernelIpv4Cidr>, NetworkControlError> {
        require_local_network_port(port)?;
        Ok(self.inner.control.list_ipv4_addresses())
    }

    async fn mac_address(&self, port: NetworkPortId) -> Result<MacAddress, NetworkControlError> {
        require_local_network_port(port)?;
        Ok(MacAddress::new(self.hardware_address()))
    }

    async fn set_gateway(
        &self,
        port: NetworkPortId,
        gateway: KernelIpv4Address,
    ) -> Result<(), NetworkControlError> {
        require_local_network_port(port)?;
        self.inner.control.update_routes(|routes| {
            routes
                .add(Route {
                    destination: IpCidr::Ipv4(Ipv4Cidr::new(Ipv4Address::UNSPECIFIED, 0)),
                    gateway: Some(IpAddress::Ipv4(map_kernel_ipv4_address(gateway))),
                    expires_at: None,
                })
                .map_err(|_| NetworkControlError::InvalidRoute)
        })?;
        let mut result = Ok(());
        self.inner.state.for_each(|state| {
            if result.is_ok() {
                self.inner.control.synchronize_shard(state);
                if let Err(error) = state.set_default_ipv4_gateway(gateway) {
                    result = Err(error);
                }
            }
        });
        result
    }

    async fn add_route(
        &self,
        port: NetworkPortId,
        route: KernelIpv4Route,
    ) -> Result<(), NetworkControlError> {
        require_local_network_port(port)?;
        self.inner.control.update_routes(|routes| {
            routes
                .add(Route {
                    destination: IpCidr::Ipv4(map_kernel_ipv4_cidr(route.destination())),
                    gateway: Some(IpAddress::Ipv4(map_kernel_ipv4_address(route.gateway()))),
                    expires_at: route.expires_at_nanos().map(StackInstant::from_nanos),
                })
                .map_err(|_| NetworkControlError::InvalidRoute)
        })?;
        let mut result = Ok(());
        self.inner.state.for_each(|state| {
            if result.is_ok() {
                self.inner.control.synchronize_shard(state);
                if let Err(error) = state.add_ipv4_route(route) {
                    result = Err(error);
                }
            }
        });
        result
    }

    async fn remove_route(
        &self,
        port: NetworkPortId,
        route: KernelIpv4Route,
    ) -> Result<(), NetworkControlError> {
        require_local_network_port(port)?;
        self.inner.control.update_routes(|routes| {
            routes.remove(Route {
                destination: IpCidr::Ipv4(map_kernel_ipv4_cidr(route.destination())),
                gateway: Some(IpAddress::Ipv4(map_kernel_ipv4_address(route.gateway()))),
                expires_at: route.expires_at_nanos().map(StackInstant::from_nanos),
            });
            Ok(())
        })?;
        self.inner.state.for_each(|state| {
            self.inner.control.synchronize_shard(state);
            state.remove_ipv4_route(route);
        });
        Ok(())
    }

    async fn clear_routes(&self, port: NetworkPortId) -> Result<(), NetworkControlError> {
        require_local_network_port(port)?;
        self.inner.control.update_routes(|routes| {
            routes.clear_ipv4();
            Ok(())
        })?;
        self.inner.state.for_each(NetworkShard::clear_ipv4_routes);
        Ok(())
    }

    async fn list_routes(
        &self,
        port: NetworkPortId,
    ) -> Result<Vec<KernelIpv4Route>, NetworkControlError> {
        require_local_network_port(port)?;
        Ok(self.inner.control.list_ipv4_routes())
    }
}

/// What one [`NetworkShard::drive_dhcp`] did.
#[must_use]
pub(super) struct DhcpDrive {
    /// Whether the drive installed or removed a lease on the shard,
    /// which is when the control plane has to be told: an address
    /// installed has to reach it, and an address removed has to leave
    /// it, or the next `synchronize_shard` puts the old one back. It is
    /// reported even when a later step failed, because the shard has
    /// already changed.
    pub(super) lease_changed: bool,
    /// The first step that failed. The drive stops there, and the next
    /// one takes up the messages and deadlines it left.
    pub(super) result: Result<(), NetworkControlError>,
}

impl NetworkShard {
    /// Hands the DHCP client every server message that has arrived and
    /// whatever is due at `now`, and applies what it asks for.
    pub(super) fn drive_dhcp(&mut self, now: StackInstant) -> DhcpDrive {
        let mut lease_changed = false;
        let result = self.run_dhcp(now, &mut lease_changed);
        DhcpDrive {
            lease_changed,
            result,
        }
    }

    fn run_dhcp(
        &mut self,
        now: StackInstant,
        lease_changed: &mut bool,
    ) -> Result<(), NetworkControlError> {
        let socket = self.internal_udp_socket(INTERNAL_DHCP_SOCKET_INDEX, DHCP_CLIENT_PORT);
        while let Some(datagram) = self
            .stack
            .take_udp(socket)
            .unwrap_or_else(|error| panic!("DHCP UDP socket disappeared: {error}"))
        {
            let Some(message) =
                DhcpPacket::parse(&datagram.bytes).and_then(DhcpPacket::server_message)
            else {
                continue;
            };
            let action = self.dhcp.on_message(now, &message);
            self.apply_dhcp_action(action, now, lease_changed)?;
        }
        // A step that moves the client on can owe a message at once: the
        // DISCOVER after a lease was removed, say. It is asked until it
        // has nothing due.
        loop {
            let action = self.dhcp.poll(now);
            if action == DhcpAction::None {
                return Ok(());
            }
            self.apply_dhcp_action(action, now, lease_changed)?;
        }
    }

    /// Does what the DHCP client asked for, and records in
    /// `lease_changed` when that touched the lease this shard holds.
    fn apply_dhcp_action(
        &mut self,
        action: DhcpAction,
        now: StackInstant,
        lease_changed: &mut bool,
    ) -> Result<(), NetworkControlError> {
        match action {
            DhcpAction::None => Ok(()),
            DhcpAction::Send(transmit) => self.send_dhcp_transmit(transmit, now),
            DhcpAction::Install { lease, replaces } => {
                *lease_changed = true;
                if let Some(replaced) = replaces {
                    self.remove_dhcp_lease(&replaced);
                }
                if let Err(error) = self.install_dhcp_lease(&lease) {
                    // Whatever part of the lease went in comes back out,
                    // and the client, which believes itself bound, is
                    // told it holds nothing and starts over.
                    self.remove_dhcp_lease(&lease);
                    self.dhcp.lease_not_installed(now);
                    return Err(error);
                }
                Ok(())
            }
            DhcpAction::Remove(lease) => {
                *lease_changed = true;
                self.remove_dhcp_lease(&lease);
                Ok(())
            }
        }
    }

    /// Configures what a lease names: its address with the connected
    /// route that comes with it, its default route and its resolvers.
    fn install_dhcp_lease(&mut self, lease: &DhcpLease) -> Result<(), NetworkControlError> {
        self.stack
            .add_ipv4_address(lease.address)
            .map_err(|_| NetworkControlError::InvalidAddress)?;
        if let Some(router) = lease.router {
            self.set_default_ipv4_gateway(map_ipv4_address(router))?;
        }
        self.dns_servers = lease.dns_servers.clone();
        Ok(())
    }

    /// Takes back what a lease configured: its address with the
    /// connected route that came with it, its default route and its
    /// resolvers. Addresses and routes somebody else configured stay.
    fn remove_dhcp_lease(&mut self, lease: &DhcpLease) {
        self.stack.remove_ipv4_address(lease.address);
        if let Some(router) = lease.router {
            self.stack.routes_mut().remove(Route {
                destination: IpCidr::Ipv4(Ipv4Cidr::new(Ipv4Address::UNSPECIFIED, 0)),
                gateway: Some(IpAddress::Ipv4(router)),
                expires_at: None,
            });
        }
        self.dns_servers.clear();
    }

    /// Starts INIT-REBOOT for the lease the interface holds, after a
    /// machine restore that may have moved it to another network.
    ///
    /// Returns whether a question was begun: only a client that holds a
    /// lease has one to ask about, and one that does not has an exchange
    /// of its own under way, which already asks the link for an address.
    /// The REQUEST itself leaves with the next DHCP drive, which also
    /// retransmits it and, when nobody answers, ends the lease; the
    /// address stays in use until then.
    pub(super) fn begin_lease_revalidation(
        &mut self,
        transaction_id: u32,
        now: StackInstant,
    ) -> bool {
        self.dhcp.revalidate(now, transaction_id)
    }

    /// Queues one client message, and tells the client when a unicast
    /// one could not leave yet because the server's hardware address is
    /// still being resolved: the ARP request went out in its place.
    fn send_dhcp_transmit(
        &mut self,
        transmit: DhcpTransmit,
        now: StackInstant,
    ) -> Result<(), NetworkControlError> {
        let DhcpTransmit {
            message,
            destination,
        } = transmit;
        let mut payload = [0u8; 548];
        let len = message
            .encode(&mut payload)
            .ok_or(NetworkControlError::BackendFault)?;
        let destination_address = match destination {
            DhcpDestination::Broadcast => Ipv4Address::BROADCAST,
            DhcpDestination::Server(server) => server,
        };
        let queued = self
            .stack
            .send_udp_ipv4_from(
                message.client_ip,
                destination_address,
                UdpEgress {
                    source_port: DHCP_CLIENT_PORT,
                    destination_port: DHCP_SERVER_PORT,
                    payload: &payload[..len],
                    hop_limit: DEFAULT_HOP_LIMIT,
                },
                message.transaction_id as u16,
                now,
            )
            .map_err(|_| NetworkControlError::BackendFault)?;
        if queued == 0 {
            self.dhcp.retry_unresolved(now);
        }
        Ok(())
    }

    /// Identifier for the next echo exchange this shard starts, drawn
    /// from the shard's random stream so an off-path sender cannot guess
    /// the key a reply has to carry.
    pub(super) fn draw_icmp_echo_identifier(&mut self) -> u16 {
        self.entropy.nonzero_u16()
    }

    /// Queues the echo request `key` describes.
    ///
    /// Reports whether the request reached the transmit queue: a `false`
    /// means the next hop's link-layer address is still being resolved
    /// and an ARP request or neighbour solicitation went out instead, so
    /// the caller repeats the send once the neighbour answers.
    pub(super) fn send_icmp_echo_request(
        &mut self,
        key: IcmpEchoKey,
        payload: &[u8],
        now: StackInstant,
    ) -> Result<bool, PingError> {
        self.stack
            .send_icmp_echo_request(
                key.destination,
                key.identifier,
                key.sequence,
                payload,
                key.sequence,
                now,
            )
            .map(|queued| queued != 0)
            .map_err(|_| PingError {
                kind: PingErrorKind::Unavailable,
                detail: NetworkErrorDetail::IcmpQueueFailed,
            })
    }

    /// Claims the reply to `key`, if one has arrived on this shard.
    pub(super) fn take_icmp_echo_reply(&mut self, key: IcmpEchoKey) -> Option<IcmpEchoReply> {
        self.stack.take_icmp_echo_reply(key)
    }

    /// The two question ids one dual-family lookup will carry, drawn
    /// from the shard's random stream.
    pub(super) fn draw_dns_query_pair(&mut self) -> DnsQueryPair {
        DnsQueryPair::from_draws(
            self.entropy.below(DnsQueryPair::IDS),
            self.entropy.below(DnsQueryPair::IDS - 1),
        )
    }

    /// One nonzero question id for a single-record lookup (`HTTPS`).
    pub(super) fn draw_dns_query_id(&mut self) -> u16 {
        self.entropy.nonzero_u16()
    }

    /// Sends whichever of the pair's unanswered questions is due for
    /// initial transmission or retransmission once `interval_nanos` has
    /// elapsed since it was last queued on the wire.
    ///
    /// Returns whether at least one transmit attempt reached the stack
    /// (including neighbor resolution queued when the resolver's
    /// link-layer address is still unresolved), so the caller knows
    /// whether to flush outbound frames before parking.
    pub(super) fn send_dns_queries(
        &mut self,
        socket: &ResolverSocket,
        queries: DnsQueryPair,
        host: &str,
        answers: &mut DnsAnswers,
        now_nanos: u64,
        interval_nanos: u64,
    ) -> Result<bool, DnsError> {
        let now = StackInstant::from_nanos(now_nanos);
        let mut attempted = false;
        if !answers.a_answered && answers.a_send.due(now_nanos, interval_nanos) {
            attempted = true;
            if self.send_dns_query(socket, queries.a, host, DnsRecordType::A, now)? {
                answers.a_send.record_sent(now_nanos);
            }
        }
        if !answers.aaaa_answered && answers.aaaa_send.due(now_nanos, interval_nanos) {
            attempted = true;
            if self.send_dns_query(socket, queries.aaaa, host, DnsRecordType::Aaaa, now)? {
                answers.aaaa_send.record_sent(now_nanos);
            }
        }
        Ok(attempted)
    }

    /// Queues one wire-encoded DNS query on `socket`, returning `true`
    /// when the datagram was queued and `false` when neighbor resolution
    /// went out in its place.
    pub(super) fn send_dns_wire_query(
        &mut self,
        socket: &ResolverSocket,
        query_id: u16,
        qname: &DnsWireName,
        record: DnsRecordType,
        now: StackInstant,
    ) -> Result<bool, DnsError> {
        let mut payload = [0u8; 512];
        let len = DnsQuestionWriter::new(&mut payload)
            .write_wire_query(query_id, qname, record)
            .ok_or(DnsError {
                kind: DnsErrorKind::UnresolvedHost,
                detail: NetworkErrorDetail::DnsQueryStartFailed,
            })?;
        self.stack
            .send_udp(
                socket.stack_socket,
                socket.resolver,
                DNS_PORT,
                &payload[..len],
                query_id,
                now,
            )
            .map(|queued| queued != 0)
            .map_err(|_| DnsError {
                kind: DnsErrorKind::Unavailable,
                detail: NetworkErrorDetail::DnsQueryStartFailed,
            })
    }

    fn send_dns_query(
        &mut self,
        socket: &ResolverSocket,
        query_id: u16,
        host: &str,
        record: DnsRecordType,
        now: StackInstant,
    ) -> Result<bool, DnsError> {
        let mut payload = [0u8; 512];
        let len = DnsQuestionWriter::new(&mut payload)
            .write_query(query_id, host, record)
            .ok_or(DnsError {
                kind: DnsErrorKind::UnresolvedHost,
                detail: NetworkErrorDetail::DnsQueryStartFailed,
            })?;
        self.stack
            .send_udp(
                socket.stack_socket,
                socket.resolver,
                DNS_PORT,
                &payload[..len],
                query_id,
                now,
            )
            .map(|queued| queued != 0)
            .map_err(|_| DnsError {
                kind: DnsErrorKind::Unavailable,
                detail: NetworkErrorDetail::DnsQueryStartFailed,
            })
    }

    /// Drains this lookup's resolver socket, banking whichever of the
    /// pair's answers have arrived.
    ///
    /// A datagram counts as an answer only when its id selects one of
    /// the pair and the question it repeats is `host` with that id's
    /// record type: anything else, a forgery included, is dropped and
    /// leaves the question outstanding.
    pub(super) fn poll_dns_responses(
        &mut self,
        socket: &ResolverSocket,
        queries: DnsQueryPair,
        host: &str,
        answers: &mut DnsAnswers,
    ) -> Result<(), DnsError> {
        let socket = socket.stack_socket;
        while let Some(datagram) = self.stack.take_udp(socket).map_err(|_| DnsError {
            kind: DnsErrorKind::Unavailable,
            detail: NetworkErrorDetail::DnsQueryStartFailed,
        })? {
            let Some(response) = DnsResponse::parse(&datagram.bytes) else {
                continue;
            };
            let record = if response.id() == queries.a {
                DnsRecordType::A
            } else if response.id() == queries.aaaa {
                DnsRecordType::Aaaa
            } else {
                continue;
            };
            let Some(message) = response.message(DnsQuery { name: host, record }) else {
                continue;
            };
            match record {
                DnsRecordType::A => answers.a_answered = true,
                DnsRecordType::Aaaa => answers.aaaa_answered = true,
                DnsRecordType::Https => unreachable!("HTTPS uses poll_dns_https_response"),
            }
            answers.extend(message.addresses.iter().copied());
        }
        Ok(())
    }

    pub(super) fn poll_dns_https_response(
        &mut self,
        socket: &ResolverSocket,
        query_id: u16,
        qname: &DnsWireName,
        max_hops: usize,
        alias_out: &mut DnsWireName,
    ) -> Result<Option<PolledHttpsResponse>, DnsError> {
        let socket = socket.stack_socket;
        let mut resolved = None;
        while let Some(datagram) = self.stack.take_udp(socket).map_err(|_| DnsError {
            kind: DnsErrorKind::Unavailable,
            detail: NetworkErrorDetail::DnsQueryStartFailed,
        })? {
            if resolved.is_some() {
                continue;
            }
            let Some(response) = DnsResponse::parse(&datagram.bytes) else {
                continue;
            };
            if response.id() != query_id {
                continue;
            }
            let Some(outcome) = response.https_outcome(qname, max_hops) else {
                continue;
            };
            resolved = Some(match outcome {
                DnsHttpsOutcome::Service(record) => PolledHttpsResponse::Service(HttpsRecord {
                    alpn: record
                        .alpn
                        .iter()
                        .map(|&protocol| String::from(protocol))
                        .collect(),
                    port: record.port,
                    ttl_nanos: u64::from(record.ttl_seconds) * 1_000_000_000,
                }),
                DnsHttpsOutcome::Alias {
                    target,
                    ttl_seconds,
                    hops,
                } => {
                    *alias_out = target;
                    PolledHttpsResponse::Alias { ttl_seconds, hops }
                }
                DnsHttpsOutcome::NoRecord => PolledHttpsResponse::NoRecord,
                DnsHttpsOutcome::ServerFailure(_) => PolledHttpsResponse::ServerFailure,
            });
        }
        Ok(resolved)
    }

    /// Drives IPv6 stateless address autoconfiguration one step:
    /// installs the link-local address on first call and queues a
    /// Router Solicitation when one is due.
    pub(super) fn drive_ipv6_autoconfig(
        &mut self,
        now: StackInstant,
    ) -> Result<(), NetworkControlError> {
        if self.stack.ipv6_link_local_address().is_none() {
            self.stack
                .configure_ipv6_link_local()
                .map_err(|_| NetworkControlError::BackendFault)?;
        }
        self.stack
            .drive_ipv6_autoconfig(now)
            .map_err(|_| NetworkControlError::BackendFault)
    }
}

/// One lookup's connected socket to a resolver.
///
/// Both questions of a dual-family lookup share it, so their answers
/// arrive on one queue on one shard — the shard the socket's four-tuple
/// belongs to, which is where the receive path places them.
pub(super) struct ResolverSocket {
    pub(super) shard_idx: usize,
    pub(super) stack_socket: helios_netstack::UdpSocketId,
    pub(super) resolver: IpAddress,
}

/// Drop guard that owns a [`ResolverSocket`] for the life of one lookup.
///
/// Releases the UDP socket and its ephemeral port when the lookup
/// finishes, fails early, or is dropped mid-flight at any `.await`.
struct ResolverSocketGuard<'a, CpuImpl, DeviceImpl>
where
    CpuImpl: Cpu + Clone,
    DeviceImpl: NetworkDevice,
{
    service: &'a NetworkService<CpuImpl, DeviceImpl>,
    socket: ResolverSocket,
}

impl<CpuImpl, DeviceImpl> core::ops::Deref for ResolverSocketGuard<'_, CpuImpl, DeviceImpl>
where
    CpuImpl: Cpu + Clone,
    DeviceImpl: NetworkDevice,
{
    type Target = ResolverSocket;

    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}

impl<CpuImpl, DeviceImpl> Drop for ResolverSocketGuard<'_, CpuImpl, DeviceImpl>
where
    CpuImpl: Cpu + Clone,
    DeviceImpl: NetworkDevice,
{
    fn drop(&mut self) {
        self.service.close_resolver_socket(&self.socket);
    }
}

/// Retransmission timer state for one outstanding DNS question.
#[derive(Clone, Copy, Debug, Default)]
struct DnsQuestionSendState {
    last_sent_nanos: Option<u64>,
}

impl DnsQuestionSendState {
    fn has_sent(&self) -> bool {
        self.last_sent_nanos.is_some()
    }

    fn due(&self, now_nanos: u64, interval_nanos: u64) -> bool {
        match self.last_sent_nanos {
            None => true,
            Some(last_sent) => now_nanos.saturating_sub(last_sent) >= interval_nanos,
        }
    }

    fn record_sent(&mut self, now_nanos: u64) {
        self.last_sent_nanos = Some(now_nanos);
    }

    fn next_retransmit_nanos(&self, now_nanos: u64, interval_nanos: u64) -> u64 {
        match self.last_sent_nanos {
            None => now_nanos.saturating_add(interval_nanos),
            Some(last_sent) => last_sent.saturating_add(interval_nanos),
        }
    }
}

/// The two question ids one dual-family lookup has outstanding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DnsQueryPair {
    pub(super) a: u16,
    pub(super) aaaa: u16,
}

impl DnsQueryPair {
    /// Ids a question may carry: every nonzero 16-bit value.
    pub(super) const IDS: u32 = NONZERO_U16_VALUES;

    /// The pair two uniform draws select: `first` in `0..IDS` picks the
    /// `A` id, and `second` in `0..IDS - 1` picks the `AAAA` id among
    /// the ids that are left, so the two always differ and neither is
    /// zero.
    pub(super) fn from_draws(first: u32, second: u32) -> Self {
        debug_assert!(first < Self::IDS && second < Self::IDS - 1);
        // Both sums are reduced below `IDS` before the `1 +`, so each
        // id lies in `1..=u16::MAX`.
        Self {
            a: (1 + first) as u16,
            aaaa: (1 + (first + 1 + second) % Self::IDS) as u16,
        }
    }
}

/// Answers accumulated for one dual-family lookup.
///
/// Both questions share the lookup's resolver socket, so answers arrive
/// interleaved with each other; this keeps per-lookup state out of the
/// shard.
pub(super) struct DnsAnswers {
    addresses: Vec<NetworkIpAddress>,
    a_answered: bool,
    aaaa_answered: bool,
    a_send: DnsQuestionSendState,
    aaaa_send: DnsQuestionSendState,
}

impl DnsAnswers {
    fn new() -> Self {
        Self {
            addresses: Vec::new(),
            a_answered: false,
            aaaa_answered: false,
            a_send: DnsQuestionSendState::default(),
            aaaa_send: DnsQuestionSendState::default(),
        }
    }

    fn next_retransmit_nanos(&self, now_nanos: u64, interval_nanos: u64) -> u64 {
        let mut next = u64::MAX;
        if !self.a_answered {
            next = next.min(self.a_send.next_retransmit_nanos(now_nanos, interval_nanos));
        }
        if !self.aaaa_answered {
            next = next.min(
                self.aaaa_send
                    .next_retransmit_nanos(now_nanos, interval_nanos),
            );
        }
        next
    }

    fn extend(&mut self, addresses: impl IntoIterator<Item = IpAddress>) {
        for address in addresses {
            let address = map_ip_address(address);
            if !self.addresses.contains(&address) {
                self.addresses.push(address);
            }
        }
    }

    fn complete(&self) -> bool {
        self.a_answered && self.aaaa_answered
    }

    fn answered_any(&self) -> bool {
        self.a_answered || self.aaaa_answered
    }

    /// A resolver that answered but returned no address for either
    /// family means the name does not resolve, which is distinct from
    /// the resolver never answering at all.
    fn finish(self) -> Result<Vec<NetworkIpAddress>, DnsError> {
        if self.addresses.is_empty() {
            return Err(DnsError {
                kind: DnsErrorKind::UnresolvedHost,
                detail: NetworkErrorDetail::DnsNoIpv4Address,
            });
        }
        Ok(self.addresses)
    }
}

pub(super) enum PolledHttpsResponse {
    Service(HttpsRecord),
    Alias { ttl_seconds: u32, hops: usize },
    NoRecord,
    ServerFailure,
}

fn is_ip_literal(host: &str) -> bool {
    parse_ipv4(host).is_some()
        || parse_ipv6(host).is_some()
        || host
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .and_then(parse_ipv6)
            .is_some()
}
