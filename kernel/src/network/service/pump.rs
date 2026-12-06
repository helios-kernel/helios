use super::*;

#[derive(Clone, Copy)]
pub(super) struct NetworkPollBudget {
    pub(super) rx_frames: usize,
    pub(super) tx_completions: usize,
    pub(super) tx_frames: usize,
}

#[derive(Clone, Copy)]
pub(super) struct NetworkPollProgress {
    pub(super) received_frames: usize,
    pub(super) reclaimed_tx: usize,
    pub(super) transmitted_frames: usize,
    pub(super) deferred_tx: bool,
}

#[derive(Clone, Copy)]
pub(super) struct NetworkTransmitOutcome {
    pub(super) transmitted_frames: usize,
    pub(super) deferred: bool,
}

#[derive(Clone, Copy)]
pub(super) struct NetworkTcpReadProbe {
    pub(super) stream: TcpStreamId,
    pub(super) max_bytes: usize,
    pub(super) profile_prefix: TcpReadPhasePrefix,
}

pub(super) struct NetworkPollOutcome {
    pub(super) progress: NetworkPollProgress,
    pub(super) budget: NetworkPollBudget,
    pub(super) tcp_read: Option<Result<TcpReadProgress, TcpError>>,
}

#[derive(Clone, Copy)]
pub(super) enum NetworkTransmitStop {
    Drained,
    Budget,
    RingFull,
}

/// The queue pair one processor's packet pump owns right now, read from
/// the routing table (`routes`) rather than decided by whichever task
/// happens to run first.
///
/// `pair` names everything the pump covers: the queue pair it drains
/// and submits on, and the shard whose arrival it parks on —
/// `shard == pair` in the shard-per-processor layout the service
/// builds. `interface_wide` marks the pump on pair 0, the one pair that
/// is live for the interface's whole life: the only one that also
/// carries the duties no pair owns.
#[derive(Clone, Copy)]
pub struct NetworkPumpAssignment {
    pub(crate) pair: usize,
    pub(crate) interface_wide: bool,
}

#[derive(Clone, Copy)]
pub(super) enum NetworkPollSource {
    Pump,
    Ping,
    Dns,
    Tcp,
    Udp,
    Configuration,
}

/// What of the interface one poll round serves.
///
/// The split is between the packet pump and everyone else. A pump is
/// one queue pair's owner and works only what that pair carries; a
/// socket operation that polls is the stack's whole driver while it
/// runs, so it works everything.
#[derive(Clone, Copy)]
pub(super) enum NetworkPollScope {
    /// Every queue pair's rings and every shard's timers and egress,
    /// plus the interface-wide duties — what an operation driving the
    /// stack itself needs.
    ///
    /// `owner_pair` names the queue pair that belongs to the caller
    /// when the operation is scoped to a single shard (a TCP stream,
    /// a resolver socket, default-shard configuration or ping). A
    /// driver-refused receive drain on another pair is still counted
    /// against that pair and never fails an operation whose own pair
    /// it does not concern; `None` means every pair belongs to the
    /// caller (a replicated listener or datagram socket, or an
    /// unqualified poll).
    Interface { owner_pair: Option<usize> },
    /// One queue pair: its rings, and the shards whose egress submits
    /// on it. `interface_wide` is set on the pump that owns pair 0
    /// alone, the one pair live for the interface's whole life — link
    /// and configuration events and control-plane publication belong
    /// to it, because they arrive on no pair at all.
    Pair { pair: usize, interface_wide: bool },
}

impl NetworkPollScope {
    /// Whether this poll acts on link and configuration state and
    /// republishes the control plane — true for operations, which keep
    /// their whole-interface shape, and for pair 0's pump, which
    /// carries the duties no pair owns.
    pub(super) const fn interface_wide(self) -> bool {
        match self {
            Self::Interface { .. } => true,
            Self::Pair { interface_wide, .. } => interface_wide,
        }
    }

    /// Whether this poll drives the timers and submits the egress of a
    /// shard that folds onto `shard_pair`. A pump serves the shards that
    /// submit on its pair, so with more shards than live pairs the
    /// pair's pump still covers every shard the pair carries.
    pub(super) fn serves_shard_on(self, shard_pair: usize) -> bool {
        match self {
            Self::Interface { .. } => true,
            Self::Pair { pair, .. } => shard_pair == pair,
        }
    }

    /// Whether a driver-refused receive drain on `pair_idx` concerns
    /// the caller of this poll.
    pub(super) const fn reports_refusal_on(self, pair_idx: usize) -> bool {
        match self {
            Self::Interface {
                owner_pair: Some(owner),
            } => pair_idx == owner,
            Self::Interface { owner_pair: None } => true,
            Self::Pair { pair, .. } => pair_idx == pair,
        }
    }

    /// The queue pairs this poll drains and reclaims: an operation
    /// sweeps every pair starting at its own; a pump visits only the
    /// pair it owns.
    pub(super) fn pairs(self, local_pair: usize, pair_count: usize) -> NetworkPollPairs {
        match self {
            Self::Interface { .. } => {
                NetworkPollPairs::Sweep(receive_pair_order(local_pair, pair_count))
            }
            Self::Pair { pair, .. } => NetworkPollPairs::One(core::iter::once(pair)),
        }
    }

    /// Whether this poll owes the interface's configuration state
    /// machines — the DHCP exchange and router solicitation — a drive.
    /// An operation that is configuring drives them itself through
    /// `drive_ipv4_configuration`; the duty otherwise belongs to pair
    /// 0's pump, which is the only task still advancing the interface
    /// when no socket is polling it.
    pub(super) const fn drives_configuration(self) -> bool {
        matches!(
            self,
            Self::Pair {
                interface_wide: true,
                ..
            }
        )
    }
}

/// The pair walk [`NetworkPollScope::pairs`] returns: either the
/// operation's sweep of every pair starting at its own, or the pump's
/// single pair.
pub(super) enum NetworkPollPairs {
    Sweep(ReceivePairOrder),
    One(core::iter::Once<usize>),
}

impl Iterator for NetworkPollPairs {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        match self {
            Self::Sweep(pairs) => pairs.next(),
            Self::One(pair) => pair.next(),
        }
    }
}

impl NetworkPollProgress {
    pub(super) const fn is_idle(self) -> bool {
        self.received_frames == 0
            && self.reclaimed_tx == 0
            && self.transmitted_frames == 0
            && !self.deferred_tx
    }

    pub(super) const fn receive_saturated(self, budget: NetworkPollBudget) -> bool {
        budget.rx_frames != 0 && self.received_frames >= budget.rx_frames
    }

    pub(super) const fn saturated(self, budget: NetworkPollBudget) -> bool {
        self.receive_saturated(budget)
            || self.reclaimed_tx >= budget.tx_completions
            || self.transmitted_frames >= budget.tx_frames
    }
}

impl NetworkTransmitStop {
    pub(super) const fn profile_phase(self, source: NetworkPollSource) -> &'static str {
        match (self, source) {
            (Self::Drained, NetworkPollSource::Pump) => "tx-submit-drained-pump",
            (Self::Drained, NetworkPollSource::Ping) => "tx-submit-drained-ping",
            (Self::Drained, NetworkPollSource::Dns) => "tx-submit-drained-dns",
            (Self::Drained, NetworkPollSource::Tcp) => "tx-submit-drained-tcp",
            (Self::Drained, NetworkPollSource::Udp) => "tx-submit-drained-udp",
            (Self::Drained, NetworkPollSource::Configuration) => "tx-submit-drained-configuration",
            (Self::Budget, NetworkPollSource::Pump) => "tx-submit-budget-pump",
            (Self::Budget, NetworkPollSource::Ping) => "tx-submit-budget-ping",
            (Self::Budget, NetworkPollSource::Dns) => "tx-submit-budget-dns",
            (Self::Budget, NetworkPollSource::Tcp) => "tx-submit-budget-tcp",
            (Self::Budget, NetworkPollSource::Udp) => "tx-submit-budget-udp",
            (Self::Budget, NetworkPollSource::Configuration) => "tx-submit-budget-configuration",
            (Self::RingFull, NetworkPollSource::Pump) => "tx-submit-ring-full-pump",
            (Self::RingFull, NetworkPollSource::Ping) => "tx-submit-ring-full-ping",
            (Self::RingFull, NetworkPollSource::Dns) => "tx-submit-ring-full-dns",
            (Self::RingFull, NetworkPollSource::Tcp) => "tx-submit-ring-full-tcp",
            (Self::RingFull, NetworkPollSource::Udp) => "tx-submit-ring-full-udp",
            (Self::RingFull, NetworkPollSource::Configuration) => {
                "tx-submit-ring-full-configuration"
            }
        }
    }
}

impl NetworkPollSource {
    pub(super) const fn tx_immediate_phase(self) -> &'static str {
        match self {
            Self::Pump => "tx-submit-immediate-pump",
            Self::Ping => "tx-submit-immediate-ping",
            Self::Dns => "tx-submit-immediate-dns",
            Self::Tcp => "tx-submit-immediate-tcp",
            Self::Udp => "tx-submit-immediate-udp",
            Self::Configuration => "tx-submit-immediate-configuration",
        }
    }

    pub(super) const fn tx_immediate_device_phase(self) -> &'static str {
        match self {
            Self::Pump => "tx-submit-immediate-device-pump",
            Self::Ping => "tx-submit-immediate-device-ping",
            Self::Dns => "tx-submit-immediate-device-dns",
            Self::Tcp => "tx-submit-immediate-device-tcp",
            Self::Udp => "tx-submit-immediate-device-udp",
            Self::Configuration => "tx-submit-immediate-device-configuration",
        }
    }

    pub(super) const fn rx_drain_phase(self) -> &'static str {
        match self {
            Self::Pump => "rx-drain-pump",
            Self::Ping => "rx-drain-ping",
            Self::Dns => "rx-drain-dns",
            Self::Tcp => "rx-drain-tcp",
            Self::Udp => "rx-drain-udp",
            Self::Configuration => "rx-drain-configuration",
        }
    }

    pub(super) const fn rx_ring_phase(self) -> &'static str {
        match self {
            Self::Pump => "rx-ring-pump",
            Self::Ping => "rx-ring-ping",
            Self::Dns => "rx-ring-dns",
            Self::Tcp => "rx-ring-tcp",
            Self::Udp => "rx-ring-udp",
            Self::Configuration => "rx-ring-configuration",
        }
    }

    pub(super) const fn rx_dispatch_phase(self) -> &'static str {
        match self {
            Self::Pump => "rx-dispatch-pump",
            Self::Ping => "rx-dispatch-ping",
            Self::Dns => "rx-dispatch-dns",
            Self::Tcp => "rx-dispatch-tcp",
            Self::Udp => "rx-dispatch-udp",
            Self::Configuration => "rx-dispatch-configuration",
        }
    }

    pub(super) const fn rx_signal_phase(self) -> &'static str {
        match self {
            Self::Pump => "rx-signal-pump",
            Self::Ping => "rx-signal-ping",
            Self::Dns => "rx-signal-dns",
            Self::Tcp => "rx-signal-tcp",
            Self::Udp => "rx-signal-udp",
            Self::Configuration => "rx-signal-configuration",
        }
    }

    pub(super) const fn tx_reclaim_phase(self) -> &'static str {
        match self {
            Self::Pump => "tx-reclaim-pump",
            Self::Ping => "tx-reclaim-ping",
            Self::Dns => "tx-reclaim-dns",
            Self::Tcp => "tx-reclaim-tcp",
            Self::Udp => "tx-reclaim-udp",
            Self::Configuration => "tx-reclaim-configuration",
        }
    }

    pub(super) const fn tcp_drive_phase(self) -> &'static str {
        match self {
            Self::Pump => "tcp-drive-pump",
            Self::Ping => "tcp-drive-ping",
            Self::Dns => "tcp-drive-dns",
            Self::Tcp => "tcp-drive-tcp",
            Self::Udp => "tcp-drive-udp",
            Self::Configuration => "tcp-drive-configuration",
        }
    }
}

/// Adaptive poll budget. The base values are constants from device
/// capabilities; the live budgets are tuned in `complete()` based on
/// per-cycle progress so a saturated stack widens its budget while
/// an idle stack contracts it.
///
/// Reads happen on every network poll iteration. Storing the live
/// fields as `AtomicUsize` keeps that read off the lock — pre-Phase
/// 4.x the read had to acquire the global `SpinMutex<NetworkShard>`
/// just to copy three integers. Writes only happen in `complete()`,
/// which is racy by design (concurrent shards complete and update
/// the same atomic) but the outcome is a heuristic so the natural
/// last-writer-wins is acceptable.
pub(super) struct NetworkPollState {
    pub(super) base_rx_budget: usize,
    pub(super) base_tx_completion_budget: usize,
    pub(super) base_tx_frame_budget: usize,
    pub(super) rx_budget: AtomicUsize,
    pub(super) tx_completion_budget: AtomicUsize,
    pub(super) tx_frame_budget: AtomicUsize,
}

pub(super) struct NetworkPumpCadence {
    pub(super) busy_rounds: usize,
}

#[derive(Clone, Copy)]
pub(super) struct NetworkPerfStart {
    pub(super) nanos: u64,
    pub(super) counters: HardwarePerfCounters,
}

/// Time and hardware counters spent between two profile samples.
///
/// A span is what a phase records, and unlike a pair of samples it can
/// be summed over disjoint intervals and taken out of the interval that
/// encloses them — which is how a phase that runs in slices inside
/// another one, like the receive demux inside the device's hold of a
/// ring, is reported apart from it.
#[derive(Clone, Copy, Default)]
pub(super) struct NetworkPerfSpan {
    pub(super) nanos: u64,
    pub(super) counters: HardwarePerfCounterDelta,
}

impl NetworkPerfSpan {
    /// The span between two samples, or `None` when profiling was off
    /// for either of them.
    pub(super) fn between(
        start: Option<NetworkPerfStart>,
        end: Option<NetworkPerfStart>,
    ) -> Option<Self> {
        let (start, end) = (start?, end?);
        Some(Self {
            nanos: end.nanos.saturating_sub(start.nanos),
            counters: end.counters.delta_since(start.counters),
        })
    }

    /// Adds a disjoint interval to this one.
    pub(super) fn add(&mut self, other: Self) {
        self.nanos = self.nanos.saturating_add(other.nanos);
        self.counters = HardwarePerfCounterDelta {
            reference_cycles: self
                .counters
                .reference_cycles
                .saturating_add(other.counters.reference_cycles),
            cpu_cycles: self
                .counters
                .cpu_cycles
                .saturating_add(other.counters.cpu_cycles),
            instructions_retired: self
                .counters
                .instructions_retired
                .saturating_add(other.counters.instructions_retired),
        };
    }

    /// This span without `nested`, an interval inside it.
    pub(super) fn excluding(self, nested: Self) -> Self {
        Self {
            nanos: self.nanos.saturating_sub(nested.nanos),
            counters: HardwarePerfCounterDelta {
                reference_cycles: self
                    .counters
                    .reference_cycles
                    .saturating_sub(nested.counters.reference_cycles),
                cpu_cycles: self
                    .counters
                    .cpu_cycles
                    .saturating_sub(nested.counters.cpu_cycles),
                instructions_retired: self
                    .counters
                    .instructions_retired
                    .saturating_sub(nested.counters.instructions_retired),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NetworkPumpAction {
    Continue,
    Yield,
    Wait,
}

impl<CpuImpl, DeviceImpl> NetworkService<CpuImpl, DeviceImpl>
where
    CpuImpl: Cpu + Clone,
    DeviceImpl: NetworkDevice,
{
    /// The queue pair a processor's packet pump drains now, if any.
    ///
    /// Read from the routing table (`routes`): at boot pair `i` is
    /// processor `i`'s, so with more processors than pairs the rest
    /// drain none, and a processor going offline or online moves pairs
    /// between processors from then on. More pairs than processors
    /// cannot happen: bring-up clamps the pairs a device activates to
    /// the processor count it is handed as the pair budget, and the
    /// table refuses such a device when the service is built.
    ///
    /// The interface-wide duties belong to the pump on pair 0, which is
    /// live as long as the interface is.
    pub(crate) fn pump_assignment_for(
        &self,
        processor: helios_hal::cpu::ProcessorId,
    ) -> Option<NetworkPumpAssignment> {
        self.inner
            .pairs
            .drained_by(processor)
            .map(|pair| NetworkPumpAssignment {
                pair,
                interface_wide: pair == 0,
            })
    }

    /// Drives whichever queue pair `processor` owns, for as long as the
    /// task runs.
    ///
    /// Every online processor runs one of these as a local task, which
    /// its network lifecycle step spawns on the way up and cancels on
    /// the way down, after it has handed the pair to another processor
    /// — so the pump is never pinned work an offline has to wait out.
    /// It reads its pair at the top of every round
    /// ([`Self::pump_assignment_for`]); a processor that owns none parks
    /// on the routing table's change signal, armed before the read.
    ///
    /// The pump parks on `shard_wait(pair)`: the pair's event mark for
    /// work the device reports there, and the arrival of the shard its
    /// index names — the signal raised for a frame another processor
    /// drained into it, for work queued on any shard the pair serves,
    /// and for a hand-off. On a wake it drains its own pair only, hands
    /// each frame to the shard its flow hashes to through the existing
    /// demux, reclaims the pair's transmit completions, drives the TCP
    /// timers of the shards the pair serves, and submits their egress
    /// back onto the pair. It never sweeps the other pairs — that is the
    /// whole point (#378): a completion the host steered to pair `q`
    /// wakes pump `q` and nobody else.
    ///
    /// The pump on pair 0 additionally carries the duties no pair has —
    /// link and configuration events and control-plane publication — and
    /// is the only one that arms the device-wide channel to learn of
    /// them.
    pub async fn run_packet_pump(&self, processor: helios_hal::cpu::ProcessorId) -> ! {
        let mut cadence = NetworkPumpCadence::new();
        // The adaptive budget is the pump's own: a pair running hot
        // widens its own drain rather than every pair's.
        let poll = NetworkPollState::new(
            self.inner.poll.base_rx_budget,
            self.inner.poll.base_tx_completion_budget,
            self.inner.poll.base_tx_frame_budget,
        );
        loop {
            // Armed before the pair is read: a hand-off publishes the
            // table and then raises the signal.
            let routes_changed = self.inner.pairs.mark();
            let Some(NetworkPumpAssignment {
                pair,
                interface_wide,
            }) = self.pump_assignment_for(processor)
            else {
                cadence.reset();
                self.inner.pairs.changed().changed(routes_changed).await;
                continue;
            };
            let scope = NetworkPollScope::Pair {
                pair,
                interface_wide,
            };
            // Like every other waiter, the pump samples the mark
            // *before* the poll that decides whether to park, so
            // progress made in between is not slept through.
            let wait = self.pump_shard_wait(pair, interface_wide);
            match self
                .poll_network_once_with_tcp_read(NetworkPollSource::Pump, None, true, scope, &poll)
                .await
            {
                Ok(outcome) => match cadence.complete(outcome.progress, outcome.budget) {
                    NetworkPumpAction::Continue => {}
                    NetworkPumpAction::Yield => crate::yield_now().await,
                    NetworkPumpAction::Wait => {
                        self.wait_for_shard_progress(wait, self.pump_wait(pair, interface_wide))
                            .await;
                    }
                },
                Err(error) => {
                    cadence.reset();
                    tracing::debug!(?error, "network packet pump failed to drive device");
                    self.wait_for_shard_progress(wait, self.pump_wait(pair, interface_wide))
                        .await;
                }
            }
        }
    }

    pub(super) async fn poll_network_once(
        &self,
        source: NetworkPollSource,
    ) -> Result<(NetworkPollProgress, NetworkPollBudget), IoError> {
        self.poll_network_once_for_pair(source, None).await
    }

    pub(super) async fn poll_network_once_for_pair(
        &self,
        source: NetworkPollSource,
        owner_pair: Option<usize>,
    ) -> Result<(NetworkPollProgress, NetworkPollBudget), IoError> {
        let outcome = self
            .poll_network_once_with_tcp_read(
                source,
                None,
                true,
                NetworkPollScope::Interface { owner_pair },
                &self.inner.poll,
            )
            .await?;
        Ok((outcome.progress, outcome.budget))
    }

    #[cfg(test)]
    pub(super) async fn poll_network_receive_once(
        &self,
        source: NetworkPollSource,
    ) -> Result<(NetworkPollProgress, NetworkPollBudget), IoError> {
        self.poll_network_receive_once_for_pair(source, None).await
    }

    pub(super) async fn poll_network_receive_once_for_pair(
        &self,
        source: NetworkPollSource,
        owner_pair: Option<usize>,
    ) -> Result<(NetworkPollProgress, NetworkPollBudget), IoError> {
        let outcome = self
            .poll_network_once_with_tcp_read(
                source,
                None,
                false,
                NetworkPollScope::Interface { owner_pair },
                &self.inner.poll,
            )
            .await?;
        Ok((outcome.progress, outcome.budget))
    }

    /// Drains the egress this poll scope owns onto its ring and rings
    /// the doorbell: every shard's for an operation driving the
    /// interface, the shards that submit on the pump's pair for a
    /// pump.
    ///
    /// Synchronous because nothing in it awaits: the stack's outbound
    /// drain and the device's `try_lock` submit both complete where they
    /// are called, which is what lets a non-blocking socket `write`
    /// publish its own segment on the caller's task.
    pub(super) fn submit_network_transmit(
        &self,
        source: NetworkPollSource,
        budget: NetworkPollBudget,
        scope: NetworkPollScope,
    ) -> Result<NetworkTransmitOutcome, IoError> {
        let mut transmitted = 0usize;
        let mut transmitted_bytes = 0usize;
        let mut deferred = false;
        let transmit_started = self.profile_start();
        let mut transmit_stop = NetworkTransmitStop::Drained;
        let shard_count = self.inner.state.shard_count();
        // One layout for the round: a shard is submitted on the pair the
        // scope check folded it onto.
        let layout = self.inner.pairs.layout();
        while transmitted < budget.tx_frames {
            let mut immediate_submitted = false;
            deferred = false;
            for shard_idx in 0..shard_count {
                let shard_pair = layout.pair_of_shard(shard_idx);
                if !scope.serves_shard_on(shard_pair) {
                    continue;
                }
                if transmitted >= budget.tx_frames {
                    break;
                }
                let remaining_budget = budget.tx_frames - transmitted;
                let immediate_started = self.profile_start();
                let mut immediate_device_started = None;
                let mut immediate_device_finished = None;
                let mut loopback_frames: Vec<RxFrame> = Vec::new();
                let mut offered_to_device = 0usize;
                let immediate = {
                    let mut state = self.inner.state.shard_at(shard_idx).lock();
                    state.stack.try_submit_outbound_slices(
                        remaining_budget.min(NETWORK_TX_BATCH_FRAMES),
                        |frames| {
                            let loopback_prefix = frames
                                .iter()
                                .take_while(|frame| is_loopback_tx_frame(frame))
                                .count();
                            if loopback_prefix != 0 {
                                loopback_frames.reserve(loopback_prefix);
                                for frame in &frames[..loopback_prefix] {
                                    loopback_frames.push(tx_frame_to_loopback_rx(frame));
                                }
                                return Ok(Some(loopback_prefix));
                            }
                            let device_prefix = frames
                                .iter()
                                .take_while(|frame| !is_loopback_tx_frame(frame))
                                .count();
                            offered_to_device = device_prefix;
                            immediate_device_started = self.profile_start();
                            // Zero-copy: only the header prefix is
                            // copied into the device's slot, and the
                            // device keeps each accepted payload's
                            // handle until its descriptor completes, so
                            // releasing the outbound slot here is safe.
                            // A shard submits on the live pair it
                            // folds onto, which is also how the scope's
                            // `serves_shard_on` picked this shard.
                            let result = self.inner.device.try_transmit_scatter_immediate_on(
                                shard_pair,
                                &frames[..device_prefix],
                            );
                            immediate_device_finished = self.profile_start();
                            result
                        },
                    )
                }?;
                if !loopback_frames.is_empty() {
                    let now = StackInstant::from_nanos(self.now_nanos());
                    let mut batch = RxBatchDelivery::new();
                    for frame in &loopback_frames {
                        self.deliver_rx_frame(frame, now, &mut batch);
                    }
                    self.inner.state.notify_arrivals(&batch.arrivals);
                }
                match immediate {
                    OutboundBatchStatus::Empty => {}
                    // Another processor holds this queue pair's TX ring
                    // lock — possibly only to reclaim completions rather
                    // than to submit — so queued frames remain on this
                    // shard. Record the deferral so a pump does not
                    // treat the round as idle, and when an operation
                    // hits it, wake the pair's pump so the frames do not
                    // wait for its timer.
                    OutboundBatchStatus::Deferred => {
                        deferred = true;
                        if !matches!(scope, NetworkPollScope::Pair { .. }) {
                            self.inner.state.raise_shard_progress(shard_pair);
                        }
                    }
                    OutboundBatchStatus::Submitted {
                        offered: _,
                        accepted,
                        accepted_bytes,
                    } => {
                        immediate_submitted = true;
                        self.record_network_profile_events_bytes_between(
                            source.tx_immediate_device_phase(),
                            immediate_device_started,
                            immediate_device_finished,
                            accepted,
                            accepted_bytes,
                        );
                        self.record_network_profile_events_bytes(
                            source.tx_immediate_phase(),
                            immediate_started,
                            accepted,
                            accepted_bytes,
                        );
                        self.inner.state.record_transmitted(shard_idx, accepted);
                        transmitted += accepted;
                        transmitted_bytes = transmitted_bytes.saturating_add(accepted_bytes);
                        if offered_to_device != 0 && accepted < offered_to_device {
                            transmit_stop = NetworkTransmitStop::RingFull;
                            break;
                        }
                    }
                }
            }
            if matches!(transmit_stop, NetworkTransmitStop::RingFull) {
                break;
            }
            if !immediate_submitted {
                break;
            }
        }
        if transmitted >= budget.tx_frames {
            transmit_stop = NetworkTransmitStop::Budget;
        }
        if transmitted != 0 {
            self.record_network_profile_events_bytes(
                transmit_stop.profile_phase(source),
                transmit_started,
                transmitted,
                transmitted_bytes,
            );
        }
        Ok(NetworkTransmitOutcome {
            transmitted_frames: transmitted,
            deferred,
        })
    }
}

impl<CpuImpl, DeviceImpl> NetworkService<CpuImpl, DeviceImpl>
where
    CpuImpl: Cpu + Clone,
    DeviceImpl: NetworkDevice,
{
    /// Hands the pair `departing` drains to an online processor, as the
    /// routing table plans it (`routes`).
    ///
    /// Runs on `departing` from its network lifecycle step, before the
    /// processor leaves the online set and while the initiator holds the
    /// transition lock; `online` still holds `departing`. In order: a
    /// shrink publishes the smaller live count, so no new submission
    /// lands on the pair that stops, and tells the device; the moved
    /// pair's interrupt is steered to its new owner before the owner is
    /// published, so the new owner's first round, which polls the pair
    /// before it parks, sees every completion whose interrupt went to
    /// `departing`; the pair that stopped being live is steered to the
    /// owner of the pair its shards now fold onto, so a late completion
    /// on it never interrupts a stopped processor; and every pump is
    /// woken to read its pair again. The departing processor's own pump
    /// is cancelled by the caller afterwards.
    ///
    /// A device that refuses a live count it accepted at bring-up is a
    /// device fault the interface cannot run past, and panics naming the
    /// count.
    pub(crate) fn hand_off_pair(
        &self,
        departing: helios_hal::cpu::ProcessorId,
        online: &crate::exec::OnlineSet,
    ) {
        let pairs = &self.inner.pairs;
        let departure = pairs.plan_departure(departing, online);
        match departure {
            Departure::Idle => return,
            Departure::Adopted { pair, by } => {
                self.inner.device.steer_queue_pair(pair, by);
                // Re-enable interrupts on the moved pair after steering so
                // completions never stall while `departing` stops polling
                // and `by` picks up ownership.
                self.inner.device.enable_interrupts_on(pair);
                pairs.publish_owner(pair, by);
                pairs.publish_drain(by, Some(pair));
            }
            Departure::Shrunk { pair, active, by } => {
                pairs.publish_active(active);
                self.set_live_pairs(active);
                if let Some(by) = by {
                    self.inner.device.steer_queue_pair(pair, by);
                    self.inner.device.enable_interrupts_on(pair);
                    pairs.publish_owner(pair, by);
                    pairs.publish_drain(by, Some(pair));
                }
                let stopped = active;
                let fold_owner = pairs.owner(pairs.layout().pair_of_shard(stopped));
                self.inner.device.steer_queue_pair(stopped, fold_owner);
                // Nobody idle-polls a stopped pair anymore, so any late
                // completion on it must arrive by interrupt on `fold_owner`.
                self.inner.device.enable_interrupts_on(stopped);
                pairs.publish_owner(stopped, fold_owner);
            }
        }
        pairs.publish_drain(departing, None);
        pairs.announce();
        self.wake_packet_pumps();
        tracing::info!(
            processor = departing.id(),
            ?departure,
            live_pairs = pairs.layout().active(),
            "network queue pair handed off"
        );
    }

    /// Gives `arriving` the next pair when one is not live, as the
    /// routing table plans it (`routes`).
    ///
    /// Runs on `arriving` from its network lifecycle step, after a
    /// restart or after a refused offline, while the initiator holds the
    /// transition lock. The pair is steered to `arriving` and published
    /// as its own before the device is told it is live, so the pump that
    /// drains it exists before the device delivers on it; the live count
    /// is published last, so no shard submits on the pair before the
    /// device reads it.
    pub(crate) fn take_up_pair(&self, arriving: helios_hal::cpu::ProcessorId) {
        let pairs = &self.inner.pairs;
        let arrival = pairs.plan_arrival(arriving);
        let Arrival::Grown { pair } = arrival else {
            return;
        };
        self.inner.device.steer_queue_pair(pair, arriving);
        pairs.publish_owner(pair, arriving);
        pairs.publish_drain(arriving, Some(pair));
        self.set_live_pairs(pair + 1);
        pairs.publish_active(pair + 1);
        pairs.announce();
        self.wake_packet_pumps();
        tracing::info!(
            processor = arriving.id(),
            pair,
            live_pairs = pair + 1,
            "network queue pair taken up"
        );
    }

    fn set_live_pairs(&self, live: usize) {
        self.inner
            .device
            .set_active_queue_pairs(live)
            .unwrap_or_else(|error| {
                panic!(
                    "the network device refused {live} live queue pairs, a count it accepted at \
                     bring-up: {error}"
                )
            });
    }
}

impl<CpuImpl, DeviceImpl> crate::NetworkPacketPump for NetworkService<CpuImpl, DeviceImpl>
where
    CpuImpl: Cpu + Clone,
    DeviceImpl: NetworkDevice,
{
    async fn run_packet_pump(&self, processor: helios_hal::cpu::ProcessorId) {
        self.run_packet_pump(processor).await
    }

    fn hand_off_queue_pair(
        &self,
        departing: helios_hal::cpu::ProcessorId,
        online: &crate::exec::OnlineSet,
    ) {
        self.hand_off_pair(departing, online);
    }

    fn take_up_queue_pair(&self, arriving: helios_hal::cpu::ProcessorId) {
        self.take_up_pair(arriving);
    }

    fn poll_local_queue_pair(&self, processor: helios_hal::cpu::ProcessorId) -> bool {
        let Some(pair) = self.inner.pairs.drained_by(processor) else {
            return false;
        };
        self.inner.device.poll_completions_on(pair)
    }

    fn prepare_park_queue_pair(&self, processor: helios_hal::cpu::ProcessorId) -> bool {
        let Some(pair) = self.inner.pairs.drained_by(processor) else {
            return false;
        };
        self.inner.device.prepare_park_on(pair)
    }

    fn leave_park_queue_pair(&self, processor: helios_hal::cpu::ProcessorId) {
        let Some(pair) = self.inner.pairs.drained_by(processor) else {
            return;
        };
        self.inner.device.leave_park_on(pair);
    }
}

impl NetworkPollState {
    pub(super) fn new(
        rx_budget: usize,
        tx_completion_budget: usize,
        tx_frame_budget: usize,
    ) -> Self {
        let rx_budget = clamp_poll_budget(rx_budget);
        let tx_completion_budget = clamp_poll_budget(tx_completion_budget);
        let tx_frame_budget = clamp_poll_budget(tx_frame_budget);
        Self {
            base_rx_budget: rx_budget,
            base_tx_completion_budget: tx_completion_budget,
            base_tx_frame_budget: tx_frame_budget,
            rx_budget: AtomicUsize::new(rx_budget),
            tx_completion_budget: AtomicUsize::new(tx_completion_budget),
            tx_frame_budget: AtomicUsize::new(tx_frame_budget),
        }
    }

    pub(super) fn budget(&self) -> NetworkPollBudget {
        NetworkPollBudget {
            rx_frames: self.rx_budget.load(AtomicOrdering::Relaxed),
            tx_completions: self.tx_completion_budget.load(AtomicOrdering::Relaxed),
            tx_frames: self.tx_frame_budget.load(AtomicOrdering::Relaxed),
        }
    }

    pub(super) fn complete(&self, progress: NetworkPollProgress) {
        let rx_current = self.rx_budget.load(AtomicOrdering::Relaxed);
        self.rx_budget.store(
            adjust_poll_budget(
                rx_current,
                self.base_rx_budget,
                progress.received_frames >= rx_current,
                progress.is_idle(),
            ),
            AtomicOrdering::Relaxed,
        );
        let tx_completion_current = self.tx_completion_budget.load(AtomicOrdering::Relaxed);
        self.tx_completion_budget.store(
            adjust_poll_budget(
                tx_completion_current,
                self.base_tx_completion_budget,
                progress.reclaimed_tx >= tx_completion_current,
                progress.is_idle(),
            ),
            AtomicOrdering::Relaxed,
        );
        let tx_frame_current = self.tx_frame_budget.load(AtomicOrdering::Relaxed);
        self.tx_frame_budget.store(
            adjust_poll_budget(
                tx_frame_current,
                self.base_tx_frame_budget,
                progress.transmitted_frames >= tx_frame_current,
                progress.is_idle(),
            ),
            AtomicOrdering::Relaxed,
        );
    }
}

impl NetworkPumpCadence {
    pub(super) const fn new() -> Self {
        Self { busy_rounds: 0 }
    }

    pub(super) fn complete(
        &mut self,
        progress: NetworkPollProgress,
        budget: NetworkPollBudget,
    ) -> NetworkPumpAction {
        if progress.is_idle() {
            self.reset();
            return NetworkPumpAction::Wait;
        }

        // Queued egress was deferred behind another processor's TX ring
        // hold and nothing else moved this round: yield one executor
        // turn rather than spinning on the hold or parking on a timer.
        if progress.deferred_tx
            && progress.received_frames == 0
            && progress.reclaimed_tx == 0
            && progress.transmitted_frames == 0
        {
            self.reset();
            return NetworkPumpAction::Yield;
        }

        self.busy_rounds = self.busy_rounds.saturating_add(1);
        if self.busy_rounds >= NETWORK_BUSY_POLL_ROUNDS {
            self.reset();
            return NetworkPumpAction::Yield;
        }

        if progress.saturated(budget) {
            return NetworkPumpAction::Continue;
        }

        NetworkPumpAction::Continue
    }

    pub(super) fn reset(&mut self) {
        self.busy_rounds = 0;
    }
}

pub(super) fn adjust_poll_budget(
    current: usize,
    base: usize,
    saturated: bool,
    idle: bool,
) -> usize {
    if saturated {
        return clamp_poll_budget(current.saturating_mul(2));
    }
    if idle && current > base {
        return current / 2;
    }
    current
}

/// TCP read call sites that record profile phases. Typed so a new read
/// path cannot reach profiling without extending the exhaustive phase
/// table below; the old stringly table panicked at runtime when the
/// registered-buffer reads introduced prefixes it never listed.
#[derive(Clone, Copy, Debug)]
pub(super) enum TcpReadPhasePrefix {
    Initial,
    AfterDrive,
    Polling,
    IntoInitial,
    IntoAfterDrive,
    IntoPolling,
}

/// Read progress outcome folded into the recorded phase name.
#[derive(Clone, Copy, Debug)]
pub(super) enum TcpReadPhaseOutcome {
    Pending,
    Ready,
    Eof,
}

pub(super) const fn tcp_read_profile_phase(
    prefix: TcpReadPhasePrefix,
    outcome: TcpReadPhaseOutcome,
) -> &'static str {
    use TcpReadPhaseOutcome as Outcome;
    use TcpReadPhasePrefix as Prefix;
    match (prefix, outcome) {
        (Prefix::Initial, Outcome::Pending) => "tcp-read-initial-pending",
        (Prefix::Initial, Outcome::Ready) => "tcp-read-initial-ready",
        (Prefix::Initial, Outcome::Eof) => "tcp-read-initial-eof",
        (Prefix::AfterDrive, Outcome::Pending) => "tcp-read-after-drive-pending",
        (Prefix::AfterDrive, Outcome::Ready) => "tcp-read-after-drive-ready",
        (Prefix::AfterDrive, Outcome::Eof) => "tcp-read-after-drive-eof",
        (Prefix::Polling, Outcome::Pending) => "tcp-read-polling-pending",
        (Prefix::Polling, Outcome::Ready) => "tcp-read-polling-ready",
        (Prefix::Polling, Outcome::Eof) => "tcp-read-polling-eof",
        (Prefix::IntoInitial, Outcome::Pending) => "tcp-read-into-initial-pending",
        (Prefix::IntoInitial, Outcome::Ready) => "tcp-read-into-initial-ready",
        (Prefix::IntoInitial, Outcome::Eof) => "tcp-read-into-initial-eof",
        (Prefix::IntoAfterDrive, Outcome::Pending) => "tcp-read-into-after-drive-pending",
        (Prefix::IntoAfterDrive, Outcome::Ready) => "tcp-read-into-after-drive-ready",
        (Prefix::IntoAfterDrive, Outcome::Eof) => "tcp-read-into-after-drive-eof",
        (Prefix::IntoPolling, Outcome::Pending) => "tcp-read-into-polling-pending",
        (Prefix::IntoPolling, Outcome::Ready) => "tcp-read-into-polling-ready",
        (Prefix::IntoPolling, Outcome::Eof) => "tcp-read-into-polling-eof",
    }
}

/// Returns `true` when `frame` is an Ethernet IPv4 or IPv6 frame whose
/// destination address is a host loopback address (`127.0.0.0/8` or `::1`).
fn is_loopback_tx_frame(frame: &helios_netstack::TxFrameRef<'_>) -> bool {
    const ETH_HEADER_LEN: usize = 14;
    const ETHERTYPE_IPV4: [u8; 2] = [0x08, 0x00];
    const ETHERTYPE_IPV6: [u8; 2] = [0x86, 0xdd];
    let bytes = frame.bytes;
    if bytes.len() < ETH_HEADER_LEN {
        return false;
    }
    match [bytes[12], bytes[13]] {
        ETHERTYPE_IPV4 => {
            bytes.len() >= ETH_HEADER_LEN + 20
                && Ipv4Address::new([bytes[30], bytes[31], bytes[32], bytes[33]]).is_loopback()
        }
        ETHERTYPE_IPV6 => {
            if bytes.len() < ETH_HEADER_LEN + 40 {
                return false;
            }
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&bytes[38..54]);
            Ipv6Address::new(dst).is_loopback()
        }
        _ => false,
    }
}

/// Materializes an outbound loopback frame into an owned `RxFrame` for
/// in-kernel receive delivery, carrying validated checksum and any
/// segmentation metadata.
fn tx_frame_to_loopback_rx(frame: &helios_netstack::TxFrameRef<'_>) -> RxFrame {
    let payload_len = frame.payload.map_or(0, bytes::Bytes::len);
    let mut raw = Vec::with_capacity(frame.bytes.len() + payload_len);
    raw.extend_from_slice(frame.bytes);
    if let Some(payload) = frame.payload {
        raw.extend_from_slice(payload.as_ref());
    }
    let offload = helios_netstack::RxFrameOffload {
        checksum: helios_netstack::RxChecksumReport::Validated,
        large_receive_segment_bytes: frame.segmentation.map(|seg| seg.segment_bytes),
        flow_hash: None,
    };
    RxFrame::with_offload(bytes::Bytes::from(raw), offload)
}
