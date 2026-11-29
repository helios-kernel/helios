//! TCP connection state machine.
//!
//! # Segmentation is a framing decision, not a protocol one
//!
//! A socket always accounts for what it sends at MSS granularity: one
//! [`TcpInFlightSegment`] per MSS-sized segment, one congestion-control
//! `on_packet_sent` per MSS-sized segment, and retransmission, SACK,
//! and loss recovery addressing individual MSS-sized sequence ranges.
//!
//! When the interface segments in hardware,
//! [`TcpSocket::take_transmit_segment`] coalesces the run of MSS-sized
//! segments it was about to emit into one oversized buffer and reports
//! the MSS in [`TcpTransmitSegment::segment_bytes`], so the frame
//! encoder can attach the device's segmentation metadata. The bytes,
//! the sequence numbers, and the bookkeeping are identical either way;
//! only the number of descriptors handed to the NIC changes. Nothing
//! below this module may assume a transmitted segment and an in-flight
//! record are one to one.

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;

use bytes::{Bytes, BytesMut};
use heapless::{Deque, Vec as HeapVec};

use crate::delivery_rate::{AckDelivery, DeliveryRateSampler, SendSnapshot};
use crate::{
    AckSample, CongestionControl, CongestionEvent, IpAddress, LostPacket, MAX_TCP_SACK_BLOCKS,
    PacketSent, RecoveryAction, RecoveryTrigger, TcpFlags, TcpHeader, TcpHeaderOptions, TcpPacket,
    TcpReceiveBuffer, TcpSackBlock, TcpSackBlocks, TcpTimestampOption,
};

pub(crate) const TCP_RECEIVE_SEGMENT_BYTES: usize = 1460;
pub const TCP_RECEIVE_WINDOW_BYTES: usize = 1024 * 1024;
pub const MAX_TCP_RECEIVE_SEGMENTS: usize =
    TCP_RECEIVE_WINDOW_BYTES.div_ceil(TCP_RECEIVE_SEGMENT_BYTES);
pub const MAX_TCP_OUT_OF_ORDER_SEGMENTS: usize = 32;
pub const MAX_TCP_QUEUED_SEGMENTS: usize = 32;
/// In-flight (sent, unacknowledged) segment capacity. Sized so a full
/// transmit window of MSS-sized segments fits: the old 32-segment cap
/// (about 46 KiB) sat below a plain 64 KiB peer window and the first
/// bulk upload overflowed it.
pub const MAX_TCP_IN_FLIGHT_SEGMENTS: usize = MAX_TCP_RECEIVE_SEGMENTS;
pub const TCP_TRANSMIT_BUFFER_BYTES: usize = TCP_RECEIVE_WINDOW_BYTES;
// Local divan `tcp_ack_discards_in_flight_segments` and
// `tcp_single_segment_transmit` keep this reservation tied to measured stream
// shape rather than a round capacity. The 10-segment reservation covers the
// current bulk transmit bench without growth and moved first/bulk in-flight
// allocation from 2.048 KiB to 1.28 KiB versus 16 reserved segments.
const TCP_QUEUED_INITIAL_SEGMENTS: usize = 10;
// Local divan `tcp_receive_contiguous_read` showed that 128 KiB receive
// coalescing plus a small segmented queue beats the old 64 KiB/full-window
// queue metadata path: 23/64/128 KiB medians moved from
// 11.02/10.94/12.72 us to 7.875/7.208/7.214 us, and per-iteration
// allocation dropped from 121.4 KB to about 65.76 KB.
const TCP_RECEIVE_COALESCE_BYTES: usize = 128 * 1024;
const TCP_RECEIVE_INLINE_SEGMENTS: usize = 4;
const TCP_RECEIVE_OVERFLOW_INITIAL_SEGMENTS: usize = 64;
// Throughput beats zero-copy purity here: divan showed a 32 KiB first
// allocation keeps receive coalescing faster without the old 64 KiB burst tax.
const TCP_RECEIVE_BYTES: usize = MAX_TCP_RECEIVE_SEGMENTS * TCP_RECEIVE_SEGMENT_BYTES;
const TCP_RECEIVE_BACKPRESSURE_BYTES: usize =
    TCP_RECEIVE_BACKPRESSURE_SEGMENTS * TCP_RECEIVE_SEGMENT_BYTES;
const TCP_DELAYED_ACK_SEGMENTS: u8 = 2;
/// RFC 5681 section 3.2 and RFC 6675 section 2 `DupThresh`: duplicate
/// acknowledgements (or SACKed segments / `(DupThresh - 1) * SMSS`
/// SACKed bytes above an unacknowledged segment) that declare a loss.
const TCP_DUPLICATE_ACK_THRESHOLD: u8 = 3;
// A peer that coalesces its small writes (a Linux sender without
// TCP_NODELAY) holds its next write until the segment in flight is
// acknowledged, so leaving a fresh connection's first segments to the
// 40 ms delayed-ACK timer stalls the very exchanges that open its
// congestion window. Linux answers a young connection's inbound
// segments immediately under a quick-ack budget of the same order.
pub(crate) const TCP_QUICKACK_SEGMENTS: u8 = 16;
const TCP_WINDOW_UPDATE_BYTES: u16 = (TCP_RECEIVE_SEGMENT_BYTES * 4) as u16;
/// Acknowledgements a socket may owe at once.
///
/// The stack is driven in batches: a whole burst of received frames is
/// demultiplexed before the transmit side runs, so the count of ACKs a
/// socket owes has to survive the batch. RFC 5681 3.2 requires an
/// immediate duplicate ACK for every out-of-order segment, and the peer
/// needs three of them before it will fast-retransmit; a single pending
/// flag collapses the whole burst into one ACK and leaves the peer with
/// nothing to do but wait out its retransmission timeout. One cumulative
/// ACK plus four duplicates clears that threshold with a spare, and stays
/// far below the outbound frame slab so a lossy burst cannot starve data
/// transmission.
const TCP_MAX_QUEUED_ACKS: u8 = 5;
pub(crate) const TCP_LOCAL_WINDOW_SCALE: u8 = 4;
const TCP_MAX_WINDOW_SCALE: u8 = 14;
pub(crate) const TCP_RECEIVE_BACKPRESSURE_SEGMENTS: usize = MAX_TCP_RECEIVE_SEGMENTS - 4;
pub const TCP_INITIAL_RTO_NANOS: u64 = 1_000_000_000;
pub const TCP_MIN_RTO_NANOS: u64 = 200_000_000;
pub const TCP_MAX_RTO_NANOS: u64 = 60_000_000_000;
pub const TCP_MAX_RETRANSMISSIONS: u8 = 5;
pub const TCP_DELAYED_ACK_NANOS: u64 = 40_000_000;
pub const TCP_TIME_WAIT_NANOS: u64 = 60_000_000_000;
/// Challenge ACKs one connection sends per
/// [`TCP_CHALLENGE_ACK_INTERVAL_NANOS`]. RFC 5961 section 7 requires the
/// rate to be limited and leaves the figure to the implementation; ten a
/// second keeps a legitimate peer's resynchronisation attempts answered
/// while capping what a forger can make this connection emit. The budget
/// belongs to the connection: a counter shared across connections is the
/// side channel of CVE-2016-5696.
const TCP_CHALLENGE_ACK_LIMIT: u8 = 10;
const TCP_CHALLENGE_ACK_INTERVAL_NANOS: u64 = 1_000_000_000;

/// How much of the transmit queue a socket may put into one frame.
///
/// Both budgets are TCP header-plus-payload bytes, measured from the
/// same place: `wire_segment` is what one packet on the wire may carry,
/// and `coalesced` is what one frame handed to a segmenting interface
/// may carry before the device splits it back into wire segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpSegmentBudget {
    wire_segment: usize,
    coalesced: usize,
}

impl TcpSegmentBudget {
    /// An interface that segments nothing: every frame is one wire
    /// segment.
    pub const fn wire_segments(wire_segment: usize) -> Self {
        Self {
            wire_segment,
            coalesced: wire_segment,
        }
    }

    /// An interface that splits an oversized frame into `wire_segment`
    /// sized packets, accepting `coalesced` bytes per frame.
    pub const fn coalesced(wire_segment: usize, coalesced: usize) -> Self {
        Self {
            wire_segment,
            coalesced,
        }
    }

    /// TCP header-plus-payload bytes of one packet on the wire.
    /// Retransmission is always framed one wire segment at a time.
    pub const fn wire_segment(self) -> usize {
        self.wire_segment
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TcpEndpoint {
    pub address: IpAddress,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpTransmitSegment {
    pub local: TcpEndpoint,
    pub remote: TcpEndpoint,
    pub header: TcpHeader,
    pub options: TcpHeaderOptions,
    pub payload: Bytes,
    pub sequence_len: u32,
    /// Payload bytes the peer sees per wire segment.
    ///
    /// Equal to `payload.len()` for everything the socket emits at MSS
    /// granularity. A transmit-time coalesced burst carries several
    /// MSS-sized segments in one buffer and reports the MSS here, so
    /// the frame encoder can hand the device the segmentation metadata
    /// it needs to split the burst back up. Retransmission and loss
    /// recovery never see a burst: the in-flight queue records one
    /// entry per MSS-sized segment regardless of how they were framed.
    pub segment_bytes: u32,
    pub retransmission: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpSegmentOutcome {
    pub recovery: Option<RecoveryAction>,
    pub readable: bool,
    pub receive_backpressure: bool,
    pub reset: Option<TcpReset>,
}

/// What a socket's receive side has seen from its peer since it was
/// opened. Running totals the stack folds into its own per-shard
/// counters after every segment, so a socket that closes takes nothing
/// with it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpReceiveCounters {
    /// Segments whose whole payload lay at or below `receive_next`: the
    /// peer resent data this side had already acknowledged.
    pub peer_retransmits_received: u64,
    /// Calls to `request_duplicate_ack`, one per segment that arrived
    /// out of order or out of window.
    pub duplicate_acks_requested: u64,
}

impl TcpReceiveCounters {
    /// Adds what one socket saw between two snapshots to a running
    /// total. The stack calls it after every segment, so the total
    /// outlives the socket.
    pub fn fold(&mut self, before: Self, after: Self) {
        self.peer_retransmits_received = self.peer_retransmits_received.saturating_add(
            after
                .peer_retransmits_received
                .wrapping_sub(before.peer_retransmits_received),
        );
        self.duplicate_acks_requested = self.duplicate_acks_requested.saturating_add(
            after
                .duplicate_acks_requested
                .wrapping_sub(before.duplicate_acks_requested),
        );
    }
}

/// One half-open range of sequence space, `start..end`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpSequenceRange {
    pub start: u32,
    pub end: u32,
}

/// The acknowledgement a socket most recently put on the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpAckSnapshot {
    pub acknowledgement: u32,
    /// The receive window that acknowledgement carried, in bytes rather
    /// than in the header's scaled units.
    pub window_bytes: u32,
}

/// The segment a socket most recently took off the wire, whether or not
/// the receive path went on to accept it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpSegmentSnapshot {
    pub sequence: u32,
    pub payload_len: u32,
}

/// Everything the receive side of one socket holds at a single instant.
///
/// A read that times out reports this, so a stall names the state that
/// produced it while the socket still exists: the per-shard counters are
/// read after the workload has exited, by which time the socket is gone
/// and its queues with it (#166).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpReceiveDiagnostics {
    pub state: TcpState,
    pub receive_next: u32,
    /// Bytes queued in order, waiting for the reader.
    pub receive_queued_bytes: usize,
    /// Bytes held aside behind a hole in the sequence space.
    pub out_of_order_queued_bytes: usize,
    pub out_of_order_segments: usize,
    /// The range immediately behind the hole and the one furthest from
    /// it: with `receive_next` they say how wide the hole is and how far
    /// past it the peer has already sent.
    pub first_out_of_order: Option<TcpSequenceRange>,
    pub last_out_of_order: Option<TcpSequenceRange>,
    pub advertised_window_bytes: u32,
    pub last_ack: Option<TcpAckSnapshot>,
    pub last_segment: Option<TcpSegmentSnapshot>,
}

/// What one acknowledgement put on the wire was for.
///
/// A pure ACK is indistinguishable from a window update on the wire, so
/// the socket says which it meant. A receiver that stops making progress
/// while its window stays shut is a different fault from one whose window
/// reopened and whose update never left the guest, and only this
/// separates them (#143).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpAckQueued {
    /// The acknowledgement carries a receive window larger than the one
    /// the peer was last told about.
    pub reopened_window: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpReset {
    pub local: TcpEndpoint,
    pub remote: TcpEndpoint,
    pub header: TcpHeader,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TcpInFlightSegment {
    header: TcpHeader,
    options: TcpHeaderOptions,
    payload: Bytes,
    sequence_len: u32,
    /// The connection's delivery state when this segment was last
    /// transmitted, its send time included. Held inline: the record the
    /// retransmission queue already keeps is where the delivery-rate
    /// sampler's per-segment state lives.
    sent: SendSnapshot,
    retransmissions: u8,
    /// Queued for eager retransmission after a path-MTU reduction split or
    /// invalidated this segment. Cleared when retransmitted, SACKed, or
    /// cumulatively acknowledged.
    pmtu_retransmit: bool,
    sacked: bool,
    /// Counted into the connection's delivered total, by a SACK block
    /// or the cumulative acknowledgement. Never cleared: a SACK the
    /// retransmission timer forgets (`sacked` goes false) does not make
    /// the bytes undelivered for the rate sampler, and nothing is
    /// counted twice.
    delivered: bool,
    /// Declared lost and not retransmitted since.
    lost: bool,
    /// Retransmitted speculatively by RFC 6675 section 4 rule (3) before
    /// `IsLost` declared the original lost. Both copies remain counted in
    /// `pipe_bytes` until `IsLost`, a SACK, a cumulative ACK, or an RTO
    /// resolves the original.
    speculative_retransmit: bool,
}

impl TcpInFlightSegment {
    const fn new(
        header: TcpHeader,
        options: TcpHeaderOptions,
        payload: Bytes,
        sequence_len: u32,
        sent: SendSnapshot,
    ) -> Self {
        Self {
            header,
            options,
            payload,
            sequence_len,
            sent,
            retransmissions: 0,
            pmtu_retransmit: false,
            sacked: false,
            delivered: false,
            lost: false,
            speculative_retransmit: false,
        }
    }

    const fn sent_at_nanos(&self) -> u64 {
        self.sent.send_time_nanos
    }

    fn payload_mtu(&self, tcp_segment_mtu: usize) -> Option<usize> {
        let header_len = self
            .options
            .encoded_len()
            .and_then(|options_len| TcpPacket::MIN_HEADER_LEN.checked_add(options_len))
            .expect("TCP options length exceeded 40-byte limit");
        tcp_segment_mtu.checked_sub(header_len)
    }
}

/// A loss-recovery episode: it ends when the cumulative acknowledgement
/// reaches `point`, the highest sequence sent when it began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpRecovery {
    point: u32,
    phase: TcpRecoveryPhase,
}

/// How a loss-recovery episode began, and what it still owes the
/// retransmission timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpRecoveryPhase {
    /// Fast retransmit and fast recovery without SACK (RFC 5681
    /// section 3.2, RFC 6582 section 3.2).
    Fast(TcpFastRecoveryTimer),
    /// SACK-based multi-hole loss recovery (RFC 6675).
    Sack(TcpSackRecovery),
    /// The retransmission timer expired. Everything outstanding was
    /// declared lost, and is resent from `SND.UNA` as the congestion
    /// window opens (RFC 5681 section 3.1).
    Timeout,
}

/// RFC 6675 scoreboard cursor for an active SACK loss-recovery episode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpSackRecovery {
    /// Exclusive end of the highest sequence range retransmitted during
    /// this episode (RFC 6675 `HighRxt`, initialized to `SND.UNA`).
    /// Any segment with `sequence_leq(high_rxt, segment.header.sequence)`
    /// has not yet been retransmitted in this episode.
    high_rxt: u32,
}

impl TcpRecoveryPhase {
    const fn trigger(self) -> RecoveryTrigger {
        match self {
            Self::Fast(_) | Self::Sack(_) => RecoveryTrigger::FastRetransmit,
            Self::Timeout => RecoveryTrigger::RetransmissionTimeout,
        }
    }
}

/// RFC 6582's `recover`: the highest sequence number transmitted when the
/// last loss-recovery episode began, kept after the episode ends.
///
/// Section 3.2 step 2: on the third duplicate ACK the sender "checks the
/// value of recover", and if the cumulative acknowledgement does not
/// cover more than it, "the TCP does not enter fast retransmit".
/// Section 4 gives the reason after a timeout: the sender resent
/// segments the receiver already held, and the duplicates those draw
/// "are simply an indication that the sender has unnecessarily
/// retransmitted at least three packets". Some of those resends arrive
/// after the episode's own cumulative ACK, so the check outlives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpRecover {
    sequence: u32,
    /// The episode was a timeout's: duplicates at or below `sequence`
    /// answer its unnecessary resends, so they report no delivery
    /// either.
    after_timeout: bool,
}

impl TcpRecover {
    /// Whether a duplicate ACK for `acknowledgement` comes from before
    /// `recover`, and so may not start fast retransmit.
    fn covers(self, acknowledgement: u32) -> bool {
        sequence_leq(acknowledgement, self.sequence)
    }
}

/// The retransmission timer during fast recovery.
///
/// RFC 6582 section 3.2 step 3 resets the timer "for the first partial
/// ACK that arrives during fast recovery" and for no later one. Each
/// partial ACK still resends the next hole, but the timer keeps running
/// from the first, so a run of holes longer than a timeout's worth of
/// round trips falls to the timeout and is resent as the window opens,
/// rather than one segment per round trip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpFastRecoveryTimer {
    /// No partial ACK yet: the first partial ACK restarts the connection's
    /// retransmission timer.
    AwaitingPartialAck,
    /// The first partial ACK already restarted the connection's
    /// retransmission timer; later partial ACKs leave it running.
    Restarted,
}

/// Bytes a peer that sends no SACK reported received past the hole, one
/// segment per duplicate ACK, as the pipe estimate counts them: Linux's
/// Reno `sacked_out`, which `tcp_add_reno_sack` raises.
///
/// It is an estimate of what is in the network, so it ends with the
/// state it describes. `tcp_fastretrans_alert` resets it
/// (`tcp_reset_reno_sack`) in its `TCP_CA_Recovery` case once `snd_una`
/// reaches `high_seq`, and `tcp_timeout_mark_lost` resets it when a
/// timeout declares everything outstanding lost.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TcpRenoLeftNetwork(u32);

impl TcpRenoLeftNetwork {
    const fn bytes(self) -> u32 {
        self.0
    }

    fn add(&mut self, bytes: u32) {
        self.0 += bytes;
    }

    /// A cumulative ACK covered `bytes` the estimate may have counted;
    /// they have left the outstanding data, so they leave it too
    /// (`tcp_remove_reno_sacks`).
    fn cover(&mut self, bytes: u32) {
        self.0 = self.0.saturating_sub(bytes);
    }
}

/// Bytes duplicate ACKs from a peer that sends no SACK counted into
/// `C.delivered` that no cumulative acknowledgement has covered yet.
///
/// Each duplicate reports one segment delivered past the hole, so it is
/// counted when it arrives; the cumulative ACK that later covers those
/// segments counts only what the duplicates did not. Without that, a
/// recovery round on such a path delivers nothing until the hole is
/// repaired and then a window at once, and every rate and volume sample
/// of the round reads as a few segments.
///
/// Unlike [`TcpRenoLeftNetwork`] it is accounting, not an estimate: it
/// outlives a recovery episode and a timeout until cumulative ACKs have
/// set all of it against what they cover, so each byte enters
/// `C.delivered` once. Linux keeps one counter for both, and its
/// `tcp_remove_reno_sacks` counts `max(acked - sacked_out, 1)`, which
/// counts again what a reset `sacked_out` no longer remembers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TcpRenoDeliveredCredit(u32);

impl TcpRenoDeliveredCredit {
    #[cfg(test)]
    const fn bytes(self) -> u32 {
        self.0
    }

    fn add(&mut self, bytes: u32) {
        self.0 += bytes;
    }

    /// Sets the credit against `bytes` a cumulative ACK covers, and
    /// returns how many of them it had already counted.
    fn consume(&mut self, bytes: u32) -> u32 {
        let counted = bytes.min(self.0);
        self.0 -= counted;
        counted
    }
}

/// Why a segment already sent goes out again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpRetransmissionCause {
    /// The retransmission timer expired, and RFC 6298 section 5.4 resends
    /// the earliest unacknowledged segment.
    Timeout,
    /// The third duplicate ACK (RFC 5681 section 3.2), a partial ACK
    /// without SACK (RFC 6582 section 3.2 step 3), or RFC 6675 section 5
    /// step (4.3) on entering SACK loss recovery named this hole.
    FastRetransmit,
    /// A smaller path MTU left this segment too large to arrive.
    PathMtu,
    /// RFC 6675 `NextSeg` rule (1): a segment `IsLost` declared lost
    /// during SACK recovery, resent as `cwnd - pipe` and pacing allow.
    SackLost,
    /// RFC 6675 `NextSeg` rule (3): an unsacked segment below the
    /// highest SACKed octet, resent when no lost segment or new data
    /// can be sent and `cwnd - pipe` and pacing allow.
    SackUnsacked,
    /// The last timeout declared this segment lost, and the congestion
    /// window has room for it (RFC 5681 section 3.1).
    LostAfterTimeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpPersistProbe {
    sequence: u32,
    sequence_len: u32,
    fin: bool,
}

/// One segment held aside until the hole in front of it is filled.
///
/// The payload is a `BytesMut` the socket owns outright, never the
/// `Bytes` the caller passed in. Every payload reaching [`TcpSocket::on_segment`]
/// is a slice of the frame the network driver handed up, so keeping it
/// keeps one of the driver's receive buffers; a driver whose buffers are
/// all parked in reassembly queues stops taking frames off its ring, and
/// the retransmission that would fill the hole is the frame it stops
/// taking. The contiguous path already copies out of the frame for the
/// same reason (see `push_receive_segment_owned`), and the owning type
/// here is what makes that rule hold for the out-of-order path too.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TcpOutOfOrderSegment {
    sequence: u32,
    payload: BytesMut,
    /// Monotonic generation stamped whenever a received segment creates,
    /// extends, bridges, or re-touches this contiguous block, so
    /// [`TcpSocket::pending_ack_options`] can emit SACK blocks in RFC 2018 §4
    /// most-recently-received order.
    recency: u64,
}

#[derive(Clone, Debug)]
struct TcpOutOfOrderStorage {
    segments: HeapVec<TcpOutOfOrderSegment, MAX_TCP_OUT_OF_ORDER_SEGMENTS>,
    next_recency: u64,
}

// Hot TCP sockets should pay for the state they actually touch, not for every
// possible TCP path up front. Keeping receive, out-of-order, transmit, and
// in-flight queues lazy moved tcp_first_listen from 5.496 KiB to 344 B.
#[derive(Clone, Debug)]
struct TcpOutOfOrderQueue {
    storage: Box<TcpOutOfOrderStorage>,
}

impl TcpOutOfOrderQueue {
    fn new() -> Self {
        Self {
            storage: Box::new(TcpOutOfOrderStorage {
                segments: HeapVec::new(),
                next_recency: 1,
            }),
        }
    }

    fn next_recency(&mut self) -> u64 {
        let recency = self.storage.next_recency;
        self.storage.next_recency = self.storage.next_recency.wrapping_add(1);
        recency
    }

    fn first(&self) -> Option<&TcpOutOfOrderSegment> {
        self.storage.segments.first()
    }

    fn last(&self) -> Option<&TcpOutOfOrderSegment> {
        self.len().checked_sub(1).map(|index| &self[index])
    }

    fn push(&mut self, segment: TcpOutOfOrderSegment) -> Result<(), TcpOutOfOrderSegment> {
        self.storage.segments.push(segment)
    }

    fn remove(&mut self, index: usize) -> TcpOutOfOrderSegment {
        self.storage.segments.remove(index)
    }

    fn len(&self) -> usize {
        self.storage.segments.len()
    }

    fn swap(&mut self, left: usize, right: usize) {
        self.storage.segments.swap(left, right);
    }

    fn iter(&self) -> impl Iterator<Item = &TcpOutOfOrderSegment> {
        self.storage.segments.iter()
    }
}

impl core::ops::Index<usize> for TcpOutOfOrderQueue {
    type Output = TcpOutOfOrderSegment;

    fn index(&self, index: usize) -> &Self::Output {
        &self.storage.segments[index]
    }
}

impl core::ops::IndexMut<usize> for TcpOutOfOrderQueue {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.storage.segments[index]
    }
}

#[derive(Clone, Debug)]
struct TcpTransmitQueue {
    // Sequential writes normally hold only the unsent tail after splitting a
    // Bytes buffer by MSS. Keeping that single element inline moved local
    // divan `tcp_send_bytes_segments_without_copy` from 2 allocations / 2.56
    // KiB to 1 allocation / 2.048 KiB, with median 414.2 ns -> 409.9 ns.
    front: Option<Bytes>,
    overflow: Option<VecDeque<Bytes>>,
    len: usize,
    queued_bytes: usize,
}

impl TcpTransmitQueue {
    fn new() -> Self {
        Self {
            front: None,
            overflow: None,
            len: 0,
            queued_bytes: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn is_full(&self) -> bool {
        self.len >= MAX_TCP_QUEUED_SEGMENTS || self.queued_bytes >= TCP_TRANSMIT_BUFFER_BYTES
    }

    fn front(&self) -> Option<&Bytes> {
        self.front.as_ref()
    }

    fn remaining_bytes_capacity(&self) -> usize {
        if self.len >= MAX_TCP_QUEUED_SEGMENTS {
            return 0;
        }
        TCP_TRANSMIT_BUFFER_BYTES.saturating_sub(self.queued_bytes)
    }

    fn push_back(&mut self, bytes: Bytes) -> Result<(), Bytes> {
        assert!(
            !bytes.is_empty(),
            "TCP transmit queue cannot store empty bytes"
        );
        let len = bytes.len();
        if self.is_full() || len > self.remaining_bytes_capacity() {
            return Err(bytes);
        }
        if self.front.is_none() {
            self.front = Some(bytes);
        } else {
            self.overflow_mut().push_back(bytes);
        }
        self.len = self
            .len
            .checked_add(1)
            .expect("TCP transmit queue segment count overflowed");
        self.queued_bytes = self
            .queued_bytes
            .checked_add(len)
            .expect("TCP transmit queued byte count overflowed");
        Ok(())
    }

    fn push_front(&mut self, bytes: Bytes) -> Result<(), Bytes> {
        assert!(
            !bytes.is_empty(),
            "TCP transmit queue cannot store empty bytes"
        );
        let len = bytes.len();
        if self.is_full() || len > self.remaining_bytes_capacity() {
            return Err(bytes);
        }
        if let Some(front) = self.front.replace(bytes) {
            self.overflow_mut().push_front(front);
        }
        self.len = self
            .len
            .checked_add(1)
            .expect("TCP transmit queue segment count overflowed");
        self.queued_bytes = self
            .queued_bytes
            .checked_add(len)
            .expect("TCP transmit queued byte count overflowed");
        Ok(())
    }

    fn pop_front(&mut self) -> Option<Bytes> {
        let bytes = self.front.take()?;
        self.len -= 1;
        assert!(
            self.queued_bytes >= bytes.len(),
            "TCP transmit queued byte count is corrupt"
        );
        self.queued_bytes -= bytes.len();
        self.front = self.overflow.as_mut().and_then(VecDeque::pop_front);
        if self.overflow.as_ref().is_some_and(VecDeque::is_empty) {
            self.overflow = None;
        }
        Some(bytes)
    }

    fn discard_front_bytes(&mut self, bytes: usize) {
        assert!(bytes != 0, "TCP transmit queue cannot discard zero bytes");
        let mut remaining = bytes;
        while remaining != 0 {
            let mut front = self
                .pop_front()
                .expect("TCP transmit queue lost persist-probed bytes");
            if front.len() > remaining {
                let _ = front.split_to(remaining);
                self.push_front(front).unwrap_or_else(|_| {
                    panic!("TCP transmit queue lost capacity while discarding probe bytes")
                });
                return;
            }
            remaining -= front.len();
        }
    }

    fn overflow_mut(&mut self) -> &mut VecDeque<Bytes> {
        self.overflow
            .get_or_insert_with(|| VecDeque::with_capacity(TCP_QUEUED_INITIAL_SEGMENTS))
    }
}

/// A bounded segment queue could not accept a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpQueueFull;

#[derive(Clone, Debug)]
struct TcpInFlightQueue {
    segments: VecDeque<TcpInFlightSegment>,
}

impl TcpInFlightQueue {
    fn new() -> Self {
        Self {
            segments: VecDeque::with_capacity(TCP_QUEUED_INITIAL_SEGMENTS),
        }
    }

    fn front(&self) -> Option<&TcpInFlightSegment> {
        self.segments.front()
    }

    fn front_mut(&mut self) -> Option<&mut TcpInFlightSegment> {
        self.segments.front_mut()
    }

    /// Appends a sent segment, or reports the queue full.
    ///
    /// A rejected segment is dropped rather than handed back: every
    /// caller gates on [`Self::is_full`] before it commits to sending,
    /// so a rejection here is a bug in that gate and nothing downstream
    /// wants the bytes returned.
    fn push_back(&mut self, segment: TcpInFlightSegment) -> Result<(), TcpQueueFull> {
        if self.is_full() {
            return Err(TcpQueueFull);
        }
        self.segments.push_back(segment);
        Ok(())
    }

    fn is_full(&self) -> bool {
        self.segments.len() >= MAX_TCP_IN_FLIGHT_SEGMENTS
    }

    fn pop_front(&mut self) -> Option<TcpInFlightSegment> {
        self.segments.pop_front()
    }

    fn clear(&mut self) {
        self.segments.clear();
    }

    fn iter(&self) -> impl Iterator<Item = &TcpInFlightSegment> {
        self.segments.iter()
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = &mut TcpInFlightSegment> {
        self.segments.iter_mut()
    }

    /// Segment records the queue can still take before it is full.
    fn remaining_capacity(&self) -> usize {
        MAX_TCP_IN_FLIGHT_SEGMENTS.saturating_sub(self.segments.len())
    }

    /// Re-segments every in-flight record larger than `tcp_segment_mtu` into
    /// contiguous `<= payload_mtu` records and marks every unsacked chunk
    /// produced from an oversized record (and any unsacked record containing
    /// `quoted_sequence`) for eager PMTU retransmission.
    ///
    /// Returns the total number of records marked for PMTU retransmission.
    fn resegment_for_path_mtu(
        &mut self,
        quoted_sequence: Option<u32>,
        tcp_segment_mtu: usize,
    ) -> usize {
        let needs_split = self.segments.iter().any(|segment| {
            segment
                .payload_mtu(tcp_segment_mtu)
                .is_some_and(|payload_mtu| payload_mtu != 0 && segment.payload.len() > payload_mtu)
        });
        if !needs_split {
            if let Some(sequence) = quoted_sequence
                && let Some(segment) = self.segments.iter_mut().find(|segment| {
                    sequence_leq(segment.header.sequence, sequence)
                        && sequence_lt(sequence, segment_end(segment))
                        && !segment.sacked
                })
            {
                segment.pmtu_retransmit = true;
            }
            return self
                .segments
                .iter()
                .filter(|segment| segment.pmtu_retransmit)
                .count();
        }

        let old = core::mem::take(&mut self.segments);
        let mut rebuilt = VecDeque::with_capacity(old.len());
        let mut pending = 0usize;
        for mut segment in old {
            let payload_mtu = segment.payload_mtu(tcp_segment_mtu).unwrap_or(0);
            if payload_mtu != 0 && segment.payload.len() > payload_mtu {
                let mut remaining = segment.payload;
                let payload_seq_len = u32::try_from(remaining.len())
                    .expect("TCP in-flight payload length exceeds u32");
                let extra_seq = segment
                    .sequence_len
                    .checked_sub(payload_seq_len)
                    .expect("TCP in-flight sequence length smaller than payload");
                let mut chunk_sequence = segment.header.sequence;
                let non_last_flags = segment
                    .header
                    .flags
                    .difference(TcpFlags::PSH.union(TcpFlags::FIN));
                while !remaining.is_empty() {
                    let take = remaining.len().min(payload_mtu);
                    let chunk_payload = remaining.split_to(take);
                    let is_last = remaining.is_empty();
                    let chunk_seq_len = u32::try_from(take)
                        .expect("TCP re-segmented payload length exceeds u32")
                        .checked_add(if is_last { extra_seq } else { 0 })
                        .expect("TCP re-segmented sequence length overflowed");
                    let pmtu_retransmit = !segment.sacked;
                    if pmtu_retransmit {
                        pending += 1;
                    }
                    rebuilt.push_back(TcpInFlightSegment {
                        header: TcpHeader {
                            sequence: chunk_sequence,
                            flags: if is_last {
                                segment.header.flags
                            } else {
                                non_last_flags
                            },
                            ..segment.header
                        },
                        options: segment.options,
                        payload: chunk_payload,
                        sequence_len: chunk_seq_len,
                        sent: segment.sent,
                        retransmissions: segment.retransmissions,
                        pmtu_retransmit,
                        sacked: segment.sacked,
                        delivered: segment.delivered,
                        lost: segment.lost,
                        speculative_retransmit: segment.speculative_retransmit,
                    });
                    chunk_sequence = chunk_sequence.wrapping_add(chunk_seq_len);
                }
            } else {
                if !segment.sacked
                    && quoted_sequence.is_some_and(|sequence| {
                        sequence_leq(segment.header.sequence, sequence)
                            && sequence_lt(sequence, segment_end(&segment))
                    })
                {
                    segment.pmtu_retransmit = true;
                }
                if segment.pmtu_retransmit {
                    pending += 1;
                }
                rebuilt.push_back(segment);
            }
        }
        self.segments = rebuilt;
        pending
    }
}

#[derive(Clone, Debug)]
struct TcpReceiveQueue {
    inline: Box<Deque<BytesMut, TCP_RECEIVE_INLINE_SEGMENTS>>,
    overflow: Option<VecDeque<BytesMut>>,
    len: usize,
}

impl TcpReceiveQueue {
    fn new() -> Self {
        Self {
            inline: Box::new(Deque::new()),
            overflow: None,
            len: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn is_full(&self) -> bool {
        self.len >= MAX_TCP_RECEIVE_SEGMENTS
    }

    fn back_mut(&mut self) -> Option<&mut BytesMut> {
        if let Some(back) = self.overflow.as_mut().and_then(VecDeque::back_mut) {
            return Some(back);
        }
        self.inline.back_mut()
    }

    fn push_back(&mut self, bytes: BytesMut) -> Result<(), BytesMut> {
        if self.is_full() {
            return Err(bytes);
        }
        if let Some(overflow) = self.overflow.as_mut() {
            overflow.push_back(bytes);
            self.len += 1;
            return Ok(());
        }
        match self.inline.push_back(bytes) {
            Ok(()) => {
                self.len += 1;
                Ok(())
            }
            Err(bytes) => {
                let mut overflow = VecDeque::with_capacity(TCP_RECEIVE_OVERFLOW_INITIAL_SEGMENTS);
                overflow.push_back(bytes);
                self.overflow = Some(overflow);
                self.len += 1;
                Ok(())
            }
        }
    }

    fn push_front(&mut self, bytes: BytesMut) -> Result<(), BytesMut> {
        if self.is_full() {
            return Err(bytes);
        }
        match self.inline.push_front(bytes) {
            Ok(()) => {
                self.len += 1;
                Ok(())
            }
            Err(bytes) => {
                let moved = self
                    .inline
                    .pop_back()
                    .expect("full TCP receive inline queue had no tail segment");
                let overflow = self.overflow.get_or_insert_with(|| {
                    VecDeque::with_capacity(TCP_RECEIVE_OVERFLOW_INITIAL_SEGMENTS)
                });
                overflow.push_front(moved);
                self.inline.push_front(bytes).unwrap_or_else(|_| {
                    panic!("TCP receive inline queue stayed full after moving tail to overflow")
                });
                self.len += 1;
                Ok(())
            }
        }
    }

    fn pop_front(&mut self) -> Option<BytesMut> {
        if let Some(bytes) = self.inline.pop_front() {
            self.len -= 1;
            return Some(bytes);
        }
        let overflow = self.overflow.as_mut()?;
        let bytes = overflow.pop_front();
        if bytes.is_some() {
            self.len -= 1;
        }
        if overflow.is_empty() {
            self.overflow = None;
        }
        bytes
    }

    fn iter(&self) -> impl Iterator<Item = &BytesMut> {
        self.inline
            .iter()
            .chain(self.overflow.iter().flat_map(VecDeque::iter))
    }
}

#[cfg(test)]
impl TcpReceiveQueue {
    fn len(&self) -> usize {
        self.len
    }

    fn overflow_len(&self) -> usize {
        self.overflow.as_ref().map_or(0, VecDeque::len)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpRetransmissionTimer {
    smoothed_rtt_nanos: Option<u64>,
    rtt_variance_nanos: u64,
    timeout_nanos: u64,
}

impl TcpRetransmissionTimer {
    const fn new() -> Self {
        Self {
            smoothed_rtt_nanos: None,
            rtt_variance_nanos: 0,
            timeout_nanos: TCP_INITIAL_RTO_NANOS,
        }
    }

    const fn timeout_nanos(self) -> u64 {
        self.timeout_nanos
    }

    fn note_rtt(&mut self, rtt_nanos: u64) {
        if rtt_nanos == 0 {
            return;
        }
        if let Some(smoothed) = self.smoothed_rtt_nanos {
            let error = smoothed.abs_diff(rtt_nanos);
            self.rtt_variance_nanos = (self.rtt_variance_nanos * 3 + error) / 4;
            self.smoothed_rtt_nanos = Some((smoothed * 7 + rtt_nanos) / 8);
        } else {
            self.smoothed_rtt_nanos = Some(rtt_nanos);
            self.rtt_variance_nanos = rtt_nanos / 2;
        }
        let smoothed = self
            .smoothed_rtt_nanos
            .expect("TCP RTO estimator lost initialized RTT");
        self.timeout_nanos = smoothed
            .saturating_add(self.rtt_variance_nanos.saturating_mul(4))
            .clamp(TCP_MIN_RTO_NANOS, TCP_MAX_RTO_NANOS);
    }

    fn backed_off_timeout_nanos(self, backoffs: u8) -> u64 {
        let shift = backoffs.min(6);
        self.timeout_nanos()
            .saturating_mul(1u64 << shift)
            .min(TCP_MAX_RTO_NANOS)
    }
}

/// Connection-level retransmission timer (RFC 6298 section 5).
///
/// Armed whenever unacknowledged data is in flight and disarmed once all
/// outstanding data is acknowledged. `backoffs` counts consecutive timer
/// expiries since new data was last acknowledged; non-timeout resends
/// (fast retransmit, path-MTU, post-timeout loss resends) leave it
/// unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpRtoTimer {
    deadline_nanos: u64,
    backoffs: u8,
}

impl TcpRtoTimer {
    const fn deadline_nanos(self) -> u64 {
        self.deadline_nanos
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpPersistTimer {
    deadline_nanos: u64,
    probes_sent: u8,
}

impl TcpPersistTimer {
    fn new(now_nanos: u64, retransmission_timer: TcpRetransmissionTimer) -> Self {
        Self {
            deadline_nanos: now_nanos.saturating_add(retransmission_timer.timeout_nanos()),
            probes_sent: 0,
        }
    }

    const fn deadline_nanos(self) -> u64 {
        self.deadline_nanos
    }

    fn note_probe_sent(&mut self, now_nanos: u64, retransmission_timer: TcpRetransmissionTimer) {
        self.probes_sent = self.probes_sent.saturating_add(1);
        self.deadline_nanos = now_nanos
            .saturating_add(retransmission_timer.backed_off_timeout_nanos(self.probes_sent));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

#[derive(Clone, Debug)]
pub struct TcpSocket<C>
where
    C: CongestionControl,
{
    local: Option<TcpEndpoint>,
    remote: Option<TcpEndpoint>,
    state: TcpState,
    /// Set by every transition into [`TcpState::Closed`], from the reason
    /// the transition carried, and cleared by every transition out of it.
    /// A reader holding a closed connection asks this whether the stream
    /// ended or the connection did.
    close_kind: Option<TcpCloseKind>,
    congestion: C,
    send_next: u32,
    send_unacknowledged: u32,
    receive_next: u32,
    advertised_window: u16,
    /// The right edge of the receive window as the peer was last told
    /// it: `receive_next` plus the window that went out with it, in
    /// bytes. RFC 9293 3.8.6.2.1 forbids moving it left, and
    /// `refresh_advertised_window` is where that rule is kept.
    receive_window_right_edge: u32,
    peer_max_segment_size: usize,
    /// Scale applied to our advertised window. Zero until the handshake
    /// proves the peer sent a window-scale option; RFC 7323 only permits
    /// scaling when both SYNs carried the option.
    local_window_scale: u8,
    peer_window_scale: u8,
    peer_receive_window: u32,
    peer_sack_permitted: bool,
    peer_timestamp: Option<TcpTimestampOption>,
    receive_queue: Option<TcpReceiveQueue>,
    receive_queued_bytes: usize,
    receive_fin_sequence: Option<u32>,
    out_of_order: Option<TcpOutOfOrderQueue>,
    out_of_order_queued_bytes: usize,
    receive_counters: TcpReceiveCounters,
    /// The last acknowledgement this socket handed to the transmit path,
    /// and the last segment its peer handed to the receive path. Both
    /// exist for [`TcpSocket::receive_diagnostics`]: a stalled reader has
    /// to be able to say whether the socket had stopped hearing from the
    /// peer or had stopped answering it.
    last_ack_sent: Option<TcpAckSnapshot>,
    last_segment_received: Option<TcpSegmentSnapshot>,
    transmit_queue: Option<TcpTransmitQueue>,
    in_flight: Option<TcpInFlightQueue>,
    bytes_in_flight: u32,
    /// The connection's delivery-rate state (draft-ietf-ccwg-bbr
    /// section 4.1): what it has delivered and lost, and whether it is
    /// application-limited.
    rate: DeliveryRateSampler,
    /// The loss-recovery episode in progress.
    recovery: Option<TcpRecovery>,
    /// RFC 6582's `recover`; `None` until the first episode, which
    /// matches the RFC's initial value, the initial send sequence.
    recover: Option<TcpRecover>,
    /// Bytes of the in-flight segments declared lost and not
    /// retransmitted since.
    lost_bytes: u32,
    /// Bytes of in-flight segments retransmitted speculatively by RFC 6675
    /// section 4 rule (3) while their original transmission is not yet
    /// known lost or SACKed.
    speculative_retransmit_bytes: u32,
    /// What duplicate ACKs from a peer that sends no SACK say has left
    /// the network past the hole, as the pipe counts it.
    reno_left_network: TcpRenoLeftNetwork,
    /// What those duplicate ACKs counted into `C.delivered` that no
    /// cumulative acknowledgement has covered yet.
    reno_delivered_credit: TcpRenoDeliveredCredit,
    /// Bytes of the in-flight segments a SACK block covers.
    sacked_bytes: u32,
    /// `C.is_cwnd_limited`: the congestion window was full after some
    /// transmission in the window of data that ends at
    /// `cwnd_usage_sequence`. Latched as Linux's `tcp_cwnd_validate`
    /// latches it: a limited transmission sets it, and it is recomputed
    /// by the first transmission after that window is acknowledged.
    cwnd_limited: bool,
    cwnd_usage_sequence: Option<u32>,
    syn_queued: bool,
    syn_ack_queued: bool,
    fin_queued: bool,
    /// Acknowledgements this socket owes its peer. Counted rather than
    /// flagged so a batch of out-of-order segments produces the
    /// duplicate ACKs that drive the peer's fast retransmit.
    pending_acks: u8,
    duplicate_ack_count: u8,
    fast_retransmit_pending: bool,
    pmtu_retransmit_pending: usize,
    retransmission_timer: TcpRetransmissionTimer,
    rto_timer: Option<TcpRtoTimer>,
    persist_timer: Option<TcpPersistTimer>,
    persist_probe: Option<TcpPersistProbe>,
    /// What the pacing rate has been charged for; `None` while the
    /// controller reports no rate.
    pacing: Option<TcpPacingBudget>,
    /// While set, the socket has something to send and no link-layer
    /// address to send it to, and this is when the stack asks again. It
    /// replaces the pacing deadline in [`Self::next_deadline_nanos`]: a
    /// pacing deadline that has already passed would wake the socket's
    /// writer again and again for a segment nothing can address.
    resolution_retry_nanos: Option<u64>,
    delayed_ack_deadline_nanos: Option<u64>,
    time_wait_deadline_nanos: Option<u64>,
    unacked_receive_segments: u8,
    /// Inbound data segments this connection still answers
    /// immediately; once spent, [`TCP_DELAYED_ACK_SEGMENTS`] and the
    /// delayed-ACK timer take over.
    quickack_segments_remaining: u8,
    pending_window_update_bytes: u32,
    /// Whether the acknowledgement this socket owes exists to
    /// reopen its receive window rather than to acknowledge data.
    /// Read once, when the ACK is actually put on the wire, so the
    /// count reflects window updates *sent* and not window updates
    /// merely wanted.
    pending_ack_reopens_window: bool,
    /// The largest window the peer has advertised (RFC 5961 MAX.SND.WND),
    /// in bytes. It bounds how old an acknowledgement may be and still be
    /// believed.
    max_peer_receive_window: u32,
    /// Start of the interval the challenge-ACK budget is counted in, and
    /// the challenge ACKs spent in it. Per connection, by RFC 5961
    /// section 7.
    challenge_ack_interval_start_nanos: Option<u64>,
    challenge_acks_in_interval: u8,
    /// IPv4 TTL / IPv6 hop limit stamped on every frame this socket emits.
    hop_limit: u8,
}

/// Why a [`TcpSocket`] moved from one [`TcpState`] to another.
///
/// Every transition records one of these, so a packet capture can be
/// matched against the route the state machine actually took instead of
/// the route its output shape suggests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpStateChangeReason {
    /// A listening socket was opened.
    Listen,
    /// An active open queued its SYN.
    Connect,
    /// A listener's child socket was created for an inbound SYN.
    Accept,
    /// The `TIME-WAIT` 2MSL timer elapsed.
    TimeWaitExpired,
    /// A segment exceeded [`TCP_MAX_RETRANSMISSIONS`] retransmissions.
    RetransmissionLimit,
    /// `SYN-SENT` received an acceptable RST.
    SynSentReset,
    /// `SYN-SENT` received an acceptable SYN-ACK.
    SynSentEstablished,
    /// `SYN-RECEIVED` received a RST at exactly the next sequence.
    SynReceivedReset,
    /// `SYN-RECEIVED` received the ACK completing the handshake.
    SynReceivedEstablished,
    /// A synchronised state received a RST at exactly the next sequence.
    PeerReset,
    /// The peer's FIN was consumed in sequence.
    PeerFin,
    /// The application closed its send side.
    LocalClose,
    /// The peer acknowledged our FIN.
    FinAcknowledged,
    /// The socket was aborted locally.
    Abort,
}

/// How a connection that reached [`TcpState::Closed`] ended, from the
/// point of view of an application still holding it.
///
/// [`TcpStateChangeReason`] records the route the state machine took;
/// this is the part of that route a reader has to act on, and it is the
/// only distinction the stack's callers need to tell an exhausted stream
/// from a broken connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpCloseKind {
    /// The connection ended in order: the peer's FIN arrived in sequence
    /// behind everything it sent, so the reader has the whole stream.
    Graceful,
    /// The connection was reset by a RST at exactly the next sequence.
    Reset,
    /// The local side aborted the connection.
    Aborted,
    /// The peer stopped acknowledging and the retransmission limit ran
    /// out with data still unacknowledged.
    Unresponsive,
}

/// What retiring a socket owes its peer, from RFC 9293 3.6.
///
/// The owner of a connection never decides this: it says only that it
/// has let go, and the socket's own state and receive queue decide what
/// goes on the wire. Keeping the decision here is what makes every way
/// a connection can end — a guest's explicit close, a descriptor table
/// dying with its program, a resource destructor — reach the same
/// three answers.
///
/// The value is a snapshot of the socket it was read from and is
/// consumed by the same `&mut Stack` that read it; it carries no
/// ownership and outlives nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpCloseAction {
    /// Nothing was ever synchronised under this four-tuple, or the
    /// connection has already reached [`TcpState::Closed`]. RFC 9293
    /// 3.10.4 deletes the transmission control block and returns, with
    /// nothing on the wire.
    Reclaim,
    /// The connection is abandoned with data its owner will never read,
    /// or from a half-open state that has no FIN to send. RFC 9293
    /// 3.6.1 aborts with a reset rather than a FIN, because a FIN would
    /// promise the peer a stream that was in fact truncated.
    Reset,
    /// The orderly close of RFC 9293 3.6: the FIN is already on the
    /// wire, or [`TcpSocket::close_send`] is about to put it there, and
    /// the socket runs `FIN-WAIT`/`CLOSING`/`TIME-WAIT` to its end
    /// before its slot is reclaimed.
    Finish,
}

impl TcpStateChangeReason {
    /// How a socket that entered [`TcpState::Closed`] through this
    /// transition reads to the application holding it.
    ///
    /// `None` for the reasons that only open or advance a connection;
    /// those never name a transition into `Closed`.
    pub const fn close_kind(self) -> Option<TcpCloseKind> {
        match self {
            Self::TimeWaitExpired | Self::PeerFin | Self::LocalClose | Self::FinAcknowledged => {
                Some(TcpCloseKind::Graceful)
            }
            Self::SynSentReset | Self::SynReceivedReset | Self::PeerReset => {
                Some(TcpCloseKind::Reset)
            }
            Self::Abort => Some(TcpCloseKind::Aborted),
            Self::RetransmissionLimit => Some(TcpCloseKind::Unresponsive),
            Self::Listen
            | Self::Connect
            | Self::Accept
            | Self::SynSentEstablished
            | Self::SynReceivedEstablished => None,
        }
    }
}

impl<C> TcpSocket<C>
where
    C: CongestionControl,
{
    pub fn closed(congestion: C) -> Self {
        Self {
            local: None,
            remote: None,
            state: TcpState::Closed,
            close_kind: None,
            congestion,
            send_next: 0,
            send_unacknowledged: 0,
            receive_next: 0,
            advertised_window: receive_window_size(0, 0),
            receive_window_right_edge: 0,
            peer_max_segment_size: TCP_RECEIVE_SEGMENT_BYTES,
            local_window_scale: 0,
            peer_window_scale: 0,
            peer_receive_window: u32::from(u16::MAX),
            peer_sack_permitted: false,
            peer_timestamp: None,
            receive_queue: None,
            receive_queued_bytes: 0,
            receive_fin_sequence: None,
            out_of_order: None,
            out_of_order_queued_bytes: 0,
            receive_counters: TcpReceiveCounters::default(),
            last_ack_sent: None,
            last_segment_received: None,
            transmit_queue: None,
            in_flight: None,
            bytes_in_flight: 0,
            rate: DeliveryRateSampler::new(),
            recovery: None,
            recover: None,
            lost_bytes: 0,
            speculative_retransmit_bytes: 0,
            reno_left_network: TcpRenoLeftNetwork::default(),
            reno_delivered_credit: TcpRenoDeliveredCredit::default(),
            sacked_bytes: 0,
            cwnd_limited: false,
            cwnd_usage_sequence: None,
            syn_queued: false,
            syn_ack_queued: false,
            fin_queued: false,
            pending_acks: 0,
            duplicate_ack_count: 0,
            fast_retransmit_pending: false,
            pmtu_retransmit_pending: 0,
            retransmission_timer: TcpRetransmissionTimer::new(),
            rto_timer: None,
            persist_timer: None,
            persist_probe: None,
            pacing: None,
            resolution_retry_nanos: None,
            delayed_ack_deadline_nanos: None,
            time_wait_deadline_nanos: None,
            unacked_receive_segments: 0,
            quickack_segments_remaining: TCP_QUICKACK_SEGMENTS,
            pending_window_update_bytes: 0,
            pending_ack_reopens_window: false,
            max_peer_receive_window: u32::from(u16::MAX),
            challenge_ack_interval_start_nanos: None,
            challenge_acks_in_interval: 0,
            hop_limit: crate::DEFAULT_HOP_LIMIT,
        }
    }

    /// IPv4 TTL / IPv6 hop limit this socket stamps on outgoing frames.
    pub const fn hop_limit(&self) -> u8 {
        self.hop_limit
    }

    /// Sets the TTL / hop limit for frames this socket emits from now on.
    pub const fn set_hop_limit(&mut self, hop_limit: u8) {
        self.hop_limit = hop_limit;
    }

    pub fn listen(local: TcpEndpoint, congestion: C) -> Self {
        let mut socket = Self::closed(congestion);
        socket.local = Some(local);
        socket.set_state(TcpState::Listen, TcpStateChangeReason::Listen);
        socket
    }

    pub fn connect(
        local: TcpEndpoint,
        remote: TcpEndpoint,
        initial_sequence: u32,
        congestion: C,
    ) -> Self {
        let mut socket = Self::closed(congestion);
        socket.local = Some(local);
        socket.remote = Some(remote);
        socket.set_state(TcpState::SynSent, TcpStateChangeReason::Connect);
        socket.send_next = initial_sequence.wrapping_add(1);
        socket.send_unacknowledged = initial_sequence;
        socket
    }

    pub fn accept(
        local: TcpEndpoint,
        remote: TcpEndpoint,
        receive_next: u32,
        initial_sequence: u32,
        congestion: C,
    ) -> Self {
        let mut socket = Self::closed(congestion);
        socket.local = Some(local);
        socket.remote = Some(remote);
        socket.set_state(TcpState::SynReceived, TcpStateChangeReason::Accept);
        socket.set_receive_base(receive_next);
        socket.send_next = initial_sequence.wrapping_add(1);
        socket.send_unacknowledged = initial_sequence;
        socket
    }

    pub const fn state(&self) -> TcpState {
        self.state
    }

    /// How this connection ended, once it reached [`TcpState::Closed`]
    /// through a transition.
    ///
    /// `None` while the connection is live, and for a socket that has
    /// never left the `Closed` it was constructed in.
    pub const fn close_kind(&self) -> Option<TcpCloseKind> {
        self.close_kind
    }

    /// The single place [`TcpSocket::state`] changes.
    ///
    /// Routing every transition through here keeps the debug-level
    /// record complete: a socket that leaves the stack's endpoint index
    /// has, by construction, logged the reason it reached
    /// [`TcpState::Closed`].
    fn set_state(&mut self, next: TcpState, reason: TcpStateChangeReason) {
        let previous = self.state;
        if previous == next {
            return;
        }
        self.state = next;
        self.close_kind = if next == TcpState::Closed {
            Some(reason.close_kind().unwrap_or_else(|| {
                panic!("TCP transition into Closed carried the non-terminal reason {reason:?}")
            }))
        } else {
            None
        };
        tracing::debug!(
            ?previous,
            ?next,
            ?reason,
            local = ?self.local,
            remote = ?self.remote,
            send_unacknowledged = self.send_unacknowledged,
            send_next = self.send_next,
            receive_next = self.receive_next,
            bytes_in_flight = self.bytes_in_flight,
            "TCP state change"
        );
    }

    pub const fn local_endpoint(&self) -> Option<TcpEndpoint> {
        self.local
    }

    pub const fn remote_endpoint(&self) -> Option<TcpEndpoint> {
        self.remote
    }

    pub fn congestion(&self) -> &C {
        &self.congestion
    }

    /// `C.is_cwnd_limited` as the last acknowledgement reported it.
    #[cfg(test)]
    pub(crate) const fn cwnd_limited(&self) -> bool {
        self.cwnd_limited
    }

    /// RFC 6298's RTO before any backoff.
    #[cfg(test)]
    pub(crate) const fn retransmission_timeout_nanos(&self) -> u64 {
        self.retransmission_timer.timeout_nanos()
    }

    pub fn pending_syn(&self) -> Option<TcpHeader> {
        if self.state != TcpState::SynSent || self.syn_queued {
            return None;
        }
        let local = self.local?;
        let remote = self.remote?;
        Some(TcpHeader {
            source_port: local.port,
            destination_port: remote.port,
            sequence: self.send_unacknowledged,
            acknowledgement: 0,
            flags: TcpFlags::SYN,
            // The window field in a SYN segment is never scaled.
            window_size: receive_window_size(self.receive_buffered_bytes(), 0),
        })
    }

    pub fn pending_syn_ack(&self) -> Option<TcpHeader> {
        if self.state != TcpState::SynReceived || self.syn_ack_queued {
            return None;
        }
        let local = self.local?;
        let remote = self.remote?;
        Some(TcpHeader {
            source_port: local.port,
            destination_port: remote.port,
            sequence: self.send_unacknowledged,
            acknowledgement: self.receive_next,
            flags: TcpFlags::SYN.union(TcpFlags::ACK),
            // The window field in a SYN segment is never scaled.
            window_size: receive_window_size(self.receive_buffered_bytes(), 0),
        })
    }

    pub fn mark_syn_queued(&mut self, now_nanos: u64) {
        assert!(
            self.state == TcpState::SynSent,
            "SYN can only be queued while connecting"
        );
        let header = self.pending_syn().expect("SYN header disappeared");
        self.syn_queued = true;
        // A SYN carries no data and nothing can be queued behind it, so
        // the connection is application-limited from its first
        // transmission: the handshake's acknowledgement measures one
        // byte over a round trip, and seeding the bandwidth model with
        // that would be "one byte per round trip" (#158).
        self.check_if_application_limited();
        let sent = self.note_packet_sent(1, now_nanos);
        self.in_flight_mut()
            .push_back(TcpInFlightSegment::new(
                header,
                syn_header_options(now_nanos, None),
                Bytes::new(),
                1,
                sent,
            ))
            .expect("TCP in-flight queue is full");
        self.arm_rto_if_stopped(now_nanos);
    }

    pub fn mark_syn_ack_queued(&mut self, now_nanos: u64) {
        assert!(
            self.state == TcpState::SynReceived,
            "SYN-ACK can only be queued for a half-open accepted socket"
        );
        let header = self.pending_syn_ack().expect("SYN-ACK header disappeared");
        let options = syn_header_options(
            now_nanos,
            self.peer_timestamp.map(|timestamp| timestamp.value),
        );
        self.syn_ack_queued = true;
        self.check_if_application_limited();
        let sent = self.note_packet_sent(1, now_nanos);
        self.in_flight_mut()
            .push_back(TcpInFlightSegment::new(
                header,
                options,
                Bytes::new(),
                1,
                sent,
            ))
            .expect("TCP in-flight queue is full");
        self.arm_rto_if_stopped(now_nanos);
    }

    /// The reset this socket owes its peer when the local side tears
    /// the connection down instead of closing it.
    ///
    /// A connection still queued in a listener's backlog has no other
    /// way to end: the listener is going away, nobody will ever accept
    /// the connection, and the peer completed a handshake it believes
    /// in. RFC 9293 answers that with a reset rather than a FIN, so the
    /// peer learns at once instead of retransmitting into a stack that
    /// no longer owns the four-tuple.
    ///
    /// `None` for a socket with no peer — a listener, or one that never
    /// left `Closed` — which has no four-tuple to reset.
    pub fn pending_reset(&self) -> Option<TcpHeader> {
        let local = self.local?;
        let remote = self.remote?;
        Some(TcpHeader {
            source_port: local.port,
            destination_port: remote.port,
            sequence: self.send_next,
            // The peer validates a reset against its own receive
            // window, so it carries the acknowledgement this side would
            // otherwise have sent.
            acknowledgement: self.receive_next,
            flags: TcpFlags::RST.union(TcpFlags::ACK),
            window_size: 0,
        })
    }

    /// Acknowledgements this socket still owes its peer.
    ///
    /// Everything past the first is a duplicate ACK: the receive
    /// sequence has not moved, so the peer reads the repetition as the
    /// loss signal it needs.
    pub const fn pending_ack_count(&self) -> u8 {
        self.pending_acks
    }

    pub fn pending_ack(&self) -> Option<TcpHeader> {
        if self.pending_acks == 0 {
            return None;
        }
        let local = self.local?;
        let remote = self.remote?;
        Some(TcpHeader {
            source_port: local.port,
            destination_port: remote.port,
            sequence: self.send_next,
            acknowledgement: self.receive_next,
            flags: TcpFlags::ACK,
            window_size: self.advertised_window,
        })
    }

    /// Consumes one owed acknowledgement. A frame carries exactly one,
    /// so a socket owing duplicates stays pending until each has been
    /// put on the wire.
    /// Consumes one owed acknowledgement and reports whether that
    /// frame is the window update the peer is waiting on. Only the
    /// first frame of a duplicate-ACK run can be: the duplicates behind
    /// it repeat the same window.
    pub fn mark_ack_queued(&mut self) -> TcpAckQueued {
        self.note_ack_emitted();
        TcpAckQueued {
            reopened_window: core::mem::take(&mut self.pending_ack_reopens_window),
        }
    }

    /// The receive window this socket is currently advertising, in
    /// bytes rather than in the header's scaled units.
    pub fn advertised_receive_window_bytes(&self) -> u32 {
        self.local_receive_window_bytes()
    }

    /// In-order data currently waiting in the receive queue that user
    /// space has not read yet, in bytes.
    pub fn receive_queued_bytes(&self) -> usize {
        self.receive_queued_bytes
    }

    /// Data this side still owes the peer, in bytes: what has been sent
    /// and not yet acknowledged, plus what is queued and not yet sent. A
    /// SYN or FIN in flight counts as one byte, as it does in sequence
    /// space.
    pub fn send_queued_bytes(&self) -> u64 {
        let unsent = self
            .transmit_queue
            .as_ref()
            .map_or(0, |queue| queue.queued_bytes as u64);
        u64::from(self.bytes_in_flight) + unsent
    }

    /// Whether the retransmission timer is armed: a sent segment awaits
    /// acknowledgement, and [`Self::next_deadline_nanos`] includes its
    /// retransmission deadline.
    pub fn retransmission_timer_armed(&self) -> bool {
        self.rto_timer.is_some()
    }

    /// Data held in the out-of-order reassembly queue, in bytes.
    pub fn out_of_order_queued_bytes(&self) -> usize {
        self.out_of_order_queued_bytes
    }

    /// What the receive side has seen from the peer since the socket
    /// was opened.
    pub fn receive_counters(&self) -> TcpReceiveCounters {
        self.receive_counters
    }

    pub fn pending_ack_options(&self, now_nanos: u64) -> TcpHeaderOptions {
        let options = self.timestamped_options(now_nanos);
        let max_blocks = options.max_sack_blocks();
        let mut blocks = TcpSackBlocks::empty();
        if self.peer_sack_permitted
            && max_blocks != 0
            && let Some(out_of_order) = self.out_of_order.as_ref()
        {
            // RFC 2018 §4: report the contiguous block holding the most
            // recently received segment first, followed by the most recently
            // reported remaining blocks, capped to what fits inside the
            // 40-byte TCP options budget beside this ACK's other options.
            let mut selected = [(0u64, TcpSackBlock::default()); MAX_TCP_SACK_BLOCKS];
            let mut selected_len = 0usize;
            for segment in out_of_order.iter() {
                let candidate = (
                    segment.recency,
                    TcpSackBlock {
                        left_edge: segment.sequence,
                        right_edge: segment_end_from_parts(segment.sequence, segment.payload.len()),
                    },
                );
                let mut pos = selected_len;
                while pos > 0 && candidate.0 > selected[pos - 1].0 {
                    if pos < max_blocks {
                        selected[pos] = selected[pos - 1];
                    }
                    pos -= 1;
                }
                if pos < max_blocks {
                    selected[pos] = candidate;
                    if selected_len < max_blocks {
                        selected_len += 1;
                    }
                }
            }
            for &(_, block) in &selected[..selected_len] {
                blocks
                    .push(block)
                    .expect("selected SACK blocks must fit in TcpSackBlocks");
            }
        }
        options.with_sack_blocks(blocks)
    }

    pub const fn advertised_window(&self) -> u16 {
        self.advertised_window
    }

    pub fn pending_syn_options(&self, now_nanos: u64) -> TcpHeaderOptions {
        syn_header_options(now_nanos, None)
    }

    pub fn pending_syn_ack_options(&self, now_nanos: u64) -> TcpHeaderOptions {
        syn_header_options(
            now_nanos,
            self.peer_timestamp.map(|timestamp| timestamp.value),
        )
    }

    pub const fn peer_max_segment_size(&self) -> usize {
        self.peer_max_segment_size
    }

    /// Bytes sent and not yet acknowledged, for tests that compare what
    /// a drive marked in flight with what it queued.
    #[cfg(test)]
    pub(crate) const fn bytes_in_flight(&self) -> u32 {
        self.bytes_in_flight
    }

    pub const fn peer_window_scale(&self) -> u8 {
        self.peer_window_scale
    }

    /// Scale applied to our advertised window: zero unless the peer's
    /// SYN negotiated window scaling.
    pub const fn local_window_scale(&self) -> u8 {
        self.local_window_scale
    }

    pub const fn peer_receive_window(&self) -> u32 {
        self.peer_receive_window
    }

    pub const fn peer_sack_permitted(&self) -> bool {
        self.peer_sack_permitted
    }

    pub const fn peer_timestamp(&self) -> Option<TcpTimestampOption> {
        self.peer_timestamp
    }

    /// The receive side of this socket, whole, at this instant.
    pub fn receive_diagnostics(&self) -> TcpReceiveDiagnostics {
        let out_of_order = self.out_of_order.as_ref();
        TcpReceiveDiagnostics {
            state: self.state,
            receive_next: self.receive_next,
            receive_queued_bytes: self.receive_queued_bytes,
            out_of_order_queued_bytes: self.out_of_order_queued_bytes,
            out_of_order_segments: out_of_order.map_or(0, TcpOutOfOrderQueue::len),
            first_out_of_order: out_of_order
                .and_then(TcpOutOfOrderQueue::first)
                .map(out_of_order_range),
            last_out_of_order: out_of_order
                .and_then(TcpOutOfOrderQueue::last)
                .map(out_of_order_range),
            advertised_window_bytes: self.local_receive_window_bytes(),
            last_ack: self.last_ack_sent,
            last_segment: self.last_segment_received,
        }
    }

    pub fn receive_backpressured(&self) -> bool {
        self.receive_buffered_bytes() >= TCP_RECEIVE_BACKPRESSURE_BYTES
    }

    pub fn is_listening_on(&self, address: IpAddress, port: u16) -> bool {
        let Some(local) = self.local else {
            return false;
        };
        self.state == TcpState::Listen
            && local.port == port
            && match (local.address, address) {
                (IpAddress::Ipv4(local), IpAddress::Ipv4(address)) => {
                    local.is_unspecified() || local == address
                }
                (IpAddress::Ipv6(local), IpAddress::Ipv6(address)) => {
                    local.is_unspecified() || local == address
                }
                _ => false,
            }
    }

    /// Bytes `queue_send_bytes` would accept right now. Zero when the
    /// transmit queue is full, so readiness reporting can avoid claiming
    /// writability that the next write would reject.
    pub fn send_capacity_bytes(&self) -> usize {
        self.transmit_queue.as_ref().map_or(
            TCP_TRANSMIT_BUFFER_BYTES,
            TcpTransmitQueue::remaining_bytes_capacity,
        )
    }

    /// Queues the head of `bytes` for transmission and returns how many
    /// bytes it took, leaving the rest in `bytes`.
    ///
    /// The segment is queued as the handle it arrives in and is never
    /// copied, so the caller decides where the bytes live: a payload the
    /// device transmits from in place has to come from the interface that
    /// sends it ([`crate::NetworkInterface::transmit_payload`]).
    pub fn queue_send_bytes(&mut self, bytes: &mut Bytes) -> usize {
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            return 0;
        }
        // Draft-ietf-ccwg-bbr section 4.1.2.4: on each write, before the
        // data is queued, a connection that had run dry while its window
        // was open has put a bubble in the pipe.
        self.check_if_application_limited();
        let writable = bytes.len().min(self.transmit_queue.as_ref().map_or(
            TCP_TRANSMIT_BUFFER_BYTES,
            TcpTransmitQueue::remaining_bytes_capacity,
        ));
        if writable != 0 {
            let segment = bytes.split_to(writable);
            self.transmit_queue_mut()
                .push_back(segment)
                .unwrap_or_else(|_| {
                    panic!("TCP transmit queue reported full after capacity check")
                });
        }
        writable
    }

    /// Takes the next segment this socket wants on the wire.
    ///
    /// `budget` says what one frame may carry: a
    /// [`TcpSegmentBudget::wire_segments`] budget keeps the socket
    /// emitting one MSS-sized segment per call, and a
    /// [`TcpSegmentBudget::coalesced`] one lets it hand a segmenting
    /// interface a whole run of them at once. Whatever the framing, the
    /// in-flight queue records one entry per MSS-sized segment, so
    /// retransmission, SACK, and loss recovery keep addressing
    /// individual segments.
    pub fn take_transmit_segment(
        &mut self,
        now_nanos: u64,
        budget: TcpSegmentBudget,
    ) -> Option<TcpTransmitSegment> {
        // A caller takes only for a next hop it resolved, so the wait
        // for a link-layer address is over.
        self.resolution_retry_nanos = None;
        self.arm_persist_timer_if_needed(now_nanos);
        let local = self.local?;
        let remote = self.remote?;
        let persist_probe = self.pending_persist_probe(now_nanos);
        // After a timeout the window goes to what it declared lost first;
        // new sequence space waits until none is left unsent.
        if persist_probe.is_none() && self.awaiting_lost_resend() {
            return None;
        }
        let available_window = if persist_probe.is_some() {
            1
        } else {
            self.available_send_window()
        };
        if available_window == 0 {
            return None;
        }
        // A full in-flight queue closes the effective send window until
        // ACKs drain it; emitting another segment would have nowhere to
        // record its retransmission state.
        if persist_probe.is_none()
            && self
                .in_flight
                .as_ref()
                .is_some_and(TcpInFlightQueue::is_full)
        {
            return None;
        }
        if matches!(
            self.state,
            TcpState::Established | TcpState::CloseWait | TcpState::FinWait1 | TcpState::LastAck
        ) && !self.fin_queued
            && let Some(segment) = self.take_data_segment(
                local,
                remote,
                available_window,
                budget,
                now_nanos,
                persist_probe,
            )
        {
            return Some(segment);
        }

        if !self.transmit_queue_is_empty() {
            return None;
        }

        if !matches!(self.state, TcpState::FinWait1 | TcpState::LastAck) || self.fin_queued {
            return None;
        }

        if let Some(persist_probe) = persist_probe.filter(|probe| probe.fin) {
            return self.take_fin_segment(local, remote, now_nanos, true, persist_probe.sequence);
        }

        if self.peer_receive_window == 0 {
            self.arm_persist_timer_if_needed(now_nanos);
            return None;
        }

        self.take_fin_segment(local, remote, now_nanos, false, self.send_next)
    }

    fn take_fin_segment(
        &mut self,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        now_nanos: u64,
        persist_probe: bool,
        sequence: u32,
    ) -> Option<TcpTransmitSegment> {
        let header = TcpHeader {
            source_port: local.port,
            destination_port: remote.port,
            sequence,
            acknowledgement: self.receive_next,
            flags: TcpFlags::ACK.union(TcpFlags::FIN),
            window_size: self.advertised_window,
        };
        let options = self.timestamped_options(now_nanos);
        self.note_ack_emitted();
        if persist_probe {
            self.mark_persist_probe_queued(
                TcpPersistProbe {
                    sequence,
                    sequence_len: 1,
                    fin: true,
                },
                now_nanos,
            );
        } else {
            self.fin_queued = true;
            self.send_next = self.send_next.wrapping_add(1);
            self.persist_timer = None;
            let sent = self.note_packet_sent(1, now_nanos);
            self.in_flight_mut()
                .push_back(TcpInFlightSegment::new(
                    header,
                    options,
                    Bytes::new(),
                    1,
                    sent,
                ))
                .expect("TCP in-flight queue is full");
            self.arm_rto_if_stopped(now_nanos);
            self.note_cwnd_usage();
        }
        Some(TcpTransmitSegment {
            local,
            remote,
            header,
            options,
            payload: Bytes::new(),
            sequence_len: 1,
            segment_bytes: 0,
            retransmission: false,
        })
    }

    /// Records that the segment this socket would send has no link-layer
    /// address to go to yet, and that the stack asks for one again at
    /// `retry_nanos`.
    ///
    /// Until the socket takes a segment again, `retry_nanos` is its
    /// transmit deadline in place of the pacing deadline, which a stalled
    /// pacing clock leaves in the past.
    pub fn await_resolution(&mut self, retry_nanos: u64) {
        self.resolution_retry_nanos = Some(retry_nanos);
    }

    pub fn expire_timers(&mut self, now_nanos: u64) {
        // The wait for a link-layer address is over; whether the socket
        // still has anything to send is for the drive that follows to
        // find, and it re-arms the wait if the address is still missing.
        if self
            .resolution_retry_nanos
            .is_some_and(|deadline| now_nanos >= deadline)
        {
            self.resolution_retry_nanos = None;
        }
        if self
            .delayed_ack_deadline_nanos
            .is_some_and(|deadline| now_nanos >= deadline)
        {
            self.request_ack();
        }
        if self.state == TcpState::TimeWait
            && self
                .time_wait_deadline_nanos
                .is_some_and(|deadline| now_nanos >= deadline)
        {
            self.set_state(TcpState::Closed, TcpStateChangeReason::TimeWaitExpired);
            self.time_wait_deadline_nanos = None;
        }
    }

    pub fn next_deadline_nanos(&self) -> Option<u64> {
        let rto_deadline = self.retransmission_deadline_nanos();
        // A socket waiting for a link-layer address cannot send at its
        // pacing time, so the time it asks again stands in for it. The
        // pacing time, when the budget's debt has drained, is when the
        // socket next sends only while the windows would let it: a
        // window-blocked socket waits on an ACK, and its passed pacing
        // time would otherwise report a timer that is always due. After
        // a timeout, the next send may be a segment declared lost.
        let transmit_deadline = self.resolution_retry_nanos.or_else(|| {
            self.pacing
                .map(TcpPacingBudget::drained_at_nanos)
                .filter(|_| {
                    self.paced_retransmission_candidate().is_some()
                        || (!self.awaiting_lost_resend() && self.can_send_new_data())
                })
        });
        let persist_deadline = self.persist_timer.map(TcpPersistTimer::deadline_nanos);
        min_deadline(
            min_deadline(
                min_deadline(
                    min_deadline(rto_deadline, transmit_deadline),
                    persist_deadline,
                ),
                self.delayed_ack_deadline_nanos,
            ),
            self.time_wait_deadline_nanos,
        )
    }

    fn take_data_segment(
        &mut self,
        local: TcpEndpoint,
        remote: TcpEndpoint,
        available: usize,
        budget: TcpSegmentBudget,
        now_nanos: u64,
        persist_probe: Option<TcpPersistProbe>,
    ) -> Option<TcpTransmitSegment> {
        if persist_probe.is_none() && self.pacing.is_some_and(|pacing| !pacing.is_open(now_nanos)) {
            return None;
        }
        let options = self.timestamped_options(now_nanos);
        let tcp_header_len = options
            .encoded_len()
            .and_then(|options_len| TcpPacket::MIN_HEADER_LEN.checked_add(options_len))
            .expect("TCP options length exceeded 40-byte limit");
        let payload_mtu = budget.wire_segment.checked_sub(tcp_header_len)?;
        if payload_mtu == 0 {
            return None;
        }
        // The segment size the pacing budget is sized in: what a full
        // segment on this path carries, whatever the window leaves
        // room for right now.
        let pacing_segment = self.peer_max_segment_size.min(payload_mtu);
        // Coalescing is on only when the interface asked for a frame
        // wider than one wire segment; otherwise the socket emits
        // exactly one segment per call, as it always has.
        let coalesced_payload = (budget.coalesced > budget.wire_segment)
            .then(|| budget.coalesced.saturating_sub(tcp_header_len));
        let persist_probe = persist_probe.filter(|probe| !probe.fin);
        let is_persist_probe = persist_probe.is_some();
        let maximum_segment = available.min(self.peer_max_segment_size).min(payload_mtu);
        // Every MSS-sized segment inside a coalesced burst still needs
        // its own in-flight record, so the burst can never be longer
        // than the queue has room for.
        let in_flight_room = self.in_flight.as_ref().map_or(
            MAX_TCP_IN_FLIGHT_SEGMENTS,
            TcpInFlightQueue::remaining_capacity,
        );
        let burst_limit = match coalesced_payload.filter(|_| !is_persist_probe) {
            Some(coalesced_payload) => coalesced_payload
                .min(available)
                .min(maximum_segment.saturating_mul(in_flight_room))
                .max(maximum_segment),
            None => maximum_segment,
        };
        if burst_limit == 0 {
            return None;
        }
        let mut payload = if is_persist_probe {
            self.transmit_queue.as_ref()?.front()?.slice(..1)
        } else {
            self.transmit_queue.as_mut()?.pop_front()?
        };
        if payload.len() > burst_limit {
            let tail = payload.split_off(burst_limit);
            if !is_persist_probe {
                self.transmit_queue_mut()
                    .push_front(tail)
                    .unwrap_or_else(|_| panic!("TCP transmit queue lost capacity while splitting"));
            }
        }
        let payload_len = payload.len();
        let sequence_len = u32::try_from(payload_len).unwrap_or(u32::MAX);
        let sequence = persist_probe.map_or(self.send_next, |probe| probe.sequence);
        let header = TcpHeader {
            source_port: local.port,
            destination_port: remote.port,
            sequence,
            acknowledgement: self.receive_next,
            flags: TcpFlags::ACK.union(TcpFlags::PSH),
            window_size: self.advertised_window,
        };
        if is_persist_probe {
            self.mark_persist_probe_queued(
                TcpPersistProbe {
                    sequence,
                    sequence_len,
                    fin: false,
                },
                now_nanos,
            );
        } else {
            // Split the burst back into MSS-sized in-flight records.
            // Congestion control sees exactly the packet train the
            // device will put on the wire.
            let mut offset = 0usize;
            while offset < payload_len {
                let chunk_len = maximum_segment.min(payload_len - offset);
                let chunk_sequence_len = chunk_len as u32;
                let chunk_header = TcpHeader {
                    sequence: sequence.wrapping_add(offset as u32),
                    ..header
                };
                self.send_next = self.send_next.wrapping_add(chunk_sequence_len);
                // Every segment of a coalesced burst shares this send
                // time; the rate sampler's newest-segment rule breaks
                // the tie by sequence.
                let sent = self.note_packet_sent(chunk_sequence_len, now_nanos);
                self.in_flight_mut()
                    .push_back(TcpInFlightSegment::new(
                        chunk_header,
                        options,
                        payload.slice(offset..offset + chunk_len),
                        chunk_sequence_len,
                        sent,
                    ))
                    .expect("TCP in-flight queue is full");
                offset += chunk_len;
            }
            self.arm_rto_if_stopped(now_nanos);
            self.note_cwnd_usage();
            self.charge_pacing(sequence_len, pacing_segment, now_nanos);
        }
        self.note_ack_emitted();
        Some(TcpTransmitSegment {
            local,
            remote,
            header,
            options,
            payload,
            sequence_len,
            segment_bytes: maximum_segment as u32,
            retransmission: false,
        })
    }

    pub fn pending_retransmission(&self, now_nanos: u64) -> Option<TcpTransmitSegment> {
        self.pending_retransmission_with_mtu(now_nanos, usize::MAX)
    }

    pub fn pending_retransmission_with_mtu(
        &self,
        now_nanos: u64,
        tcp_segment_mtu: usize,
    ) -> Option<TcpTransmitSegment> {
        let (_, in_flight) = self.next_retransmission(now_nanos)?;
        let local = self.local?;
        let remote = self.remote?;
        let payload_mtu = tcp_segment_mtu.checked_sub(
            in_flight
                .options
                .encoded_len()
                .and_then(|options_len| TcpPacket::MIN_HEADER_LEN.checked_add(options_len))
                .expect("TCP options length exceeded 40-byte limit"),
        )?;
        if payload_mtu == 0 && !in_flight.payload.is_empty() {
            return None;
        }
        let payload_len = in_flight.payload.len().min(payload_mtu);
        let sequence_len = if in_flight.payload.is_empty() {
            in_flight.sequence_len
        } else {
            u32::try_from(payload_len).unwrap_or(u32::MAX)
        };
        // RFC 7323 section 3.2: TSval is the clock when the segment is
        // sent, and a retransmission is sent now. Its ACK then echoes
        // this transmission, so the echo is a round trip of it alone
        // (section 4.1) and not of the wait since the first one.
        let options = if in_flight.options.timestamp().is_some() {
            in_flight.options.with_timestamp(TcpTimestampOption {
                value: timestamp_value(now_nanos),
                echo_reply: self.peer_timestamp.map_or(0, |timestamp| timestamp.value),
            })
        } else {
            in_flight.options
        };
        Some(TcpTransmitSegment {
            local,
            remote,
            header: in_flight.header,
            options,
            payload: in_flight.payload.slice(..payload_len),
            sequence_len,
            segment_bytes: payload_len as u32,
            retransmission: true,
        })
    }

    fn first_unsacked_in_flight(&self) -> Option<&TcpInFlightSegment> {
        self.in_flight
            .as_ref()?
            .iter()
            .find(|segment| !segment.sacked)
    }

    /// The segment this socket resends next at `now_nanos`, and why.
    ///
    /// An expired timer comes first: RFC 6298 section 5.4 resends the
    /// earliest unacknowledged segment, whatever else is pending. A hole
    /// fast retransmit or a partial ACK named comes next, then a segment
    /// a smaller path MTU left too large. During SACK recovery (RFC 6675
    /// `NextSeg`) or after a timeout, pending lost segments go out front
    /// first while the congestion window exceeds the pipe, at the pacing
    /// rate, ahead of any new data.
    fn next_retransmission(
        &self,
        now_nanos: u64,
    ) -> Option<(TcpRetransmissionCause, &TcpInFlightSegment)> {
        if self
            .retransmission_deadline_nanos()
            .is_some_and(|deadline| now_nanos >= deadline)
        {
            let front = self.in_flight.as_ref()?.front()?;
            return Some((TcpRetransmissionCause::Timeout, front));
        }
        if self.fast_retransmit_pending {
            return self
                .first_unsacked_in_flight()
                .map(|segment| (TcpRetransmissionCause::FastRetransmit, segment));
        }
        if self.pmtu_retransmit_pending != 0 {
            return self
                .in_flight
                .as_ref()?
                .iter()
                .find(|segment| segment.pmtu_retransmit && !segment.sacked)
                .map(|segment| (TcpRetransmissionCause::PathMtu, segment));
        }
        if self.pacing.is_none_or(|pacing| pacing.is_open(now_nanos)) {
            return self.paced_retransmission_candidate();
        }
        None
    }

    /// A retransmission governed by `cwnd - pipe` and the pacing schedule:
    /// RFC 6675 `NextSeg` rules (1) and (3) during SACK recovery, or
    /// post-timeout loss recovery (`LostAfterTimeout`).
    fn paced_retransmission_candidate(
        &self,
    ) -> Option<(TcpRetransmissionCause, &TcpInFlightSegment)> {
        match self.recovery.map(|recovery| recovery.phase) {
            Some(TcpRecoveryPhase::Timeout) => {
                if !self.lost_resend_open() {
                    return None;
                }
                self.in_flight
                    .as_ref()?
                    .iter()
                    .find(|segment| segment.lost)
                    .map(|segment| (TcpRetransmissionCause::LostAfterTimeout, segment))
            }
            Some(TcpRecoveryPhase::Sack(sack)) => self.sack_next_retransmission(sack),
            Some(TcpRecoveryPhase::Fast(_)) | None => None,
        }
    }

    /// RFC 6675 section 4 `NextSeg` retransmission selection (rules 1 and 3;
    /// rule 2 hands off to [`Self::take_transmit_segment`] for new data).
    fn sack_next_retransmission(
        &self,
        sack: TcpSackRecovery,
    ) -> Option<(TcpRetransmissionCause, &TcpInFlightSegment)> {
        let in_flight = self.in_flight.as_ref()?;
        // Rule (1): smallest unsacked segment past `HighRxt` that `IsLost`
        // marked lost, within the peer's advertised receive window.
        if let Some(segment) = in_flight.iter().find(|segment| {
            segment.lost
                && !segment.sacked
                && sequence_leq(sack.high_rxt, segment.header.sequence)
                && self.in_send_window(segment)
        }) {
            return self
                .cwnd_allows_retransmit(segment)
                .then_some((TcpRetransmissionCause::SackLost, segment));
        }
        // Rule (2): if new data can be transmitted, let `take_transmit_segment`
        // send it before falling back to speculative retransmission.
        if self.can_send_new_data() {
            return None;
        }
        // Rule (3): no lost segment and no new data can be sent; resend
        // the smallest unsacked segment past `HighRxt` below `HighSack`.
        let high_sack = self.high_sack_sequence()?;
        let segment = in_flight.iter().find(|segment| {
            !segment.sacked
                && !segment.lost
                && sequence_leq(sack.high_rxt, segment.header.sequence)
                && sequence_lt(segment.header.sequence, high_sack)
                && self.in_send_window(segment)
        })?;
        self.cwnd_allows_retransmit(segment)
            .then_some((TcpRetransmissionCause::SackUnsacked, segment))
    }

    fn in_send_window(&self, segment: &TcpInFlightSegment) -> bool {
        segment_end(segment).wrapping_sub(self.send_unacknowledged) <= self.peer_receive_window
    }

    fn cwnd_allows_retransmit(&self, segment: &TcpInFlightSegment) -> bool {
        let pipe = self.pipe_bytes();
        let cwnd = self.congestion.congestion_window().bytes();
        pipe == 0 || cwnd.saturating_sub(pipe) >= segment.sequence_len
    }

    fn can_send_new_data(&self) -> bool {
        matches!(
            self.state,
            TcpState::Established | TcpState::CloseWait | TcpState::FinWait1 | TcpState::LastAck
        ) && !self.fin_queued
            && !self.transmit_queue_is_empty()
            && self.available_send_window() != 0
            && !self
                .in_flight
                .as_ref()
                .is_some_and(TcpInFlightQueue::is_full)
    }

    fn high_sack_sequence(&self) -> Option<u32> {
        if self.sacked_bytes == 0 {
            return None;
        }
        self.in_flight
            .as_ref()?
            .iter()
            .filter(|segment| segment.sacked)
            .last()
            .map(segment_end)
    }

    /// When the connection-level retransmission timer expires, if armed
    /// (RFC 6298 section 5).
    fn retransmission_deadline_nanos(&self) -> Option<u64> {
        self.rto_timer.map(TcpRtoTimer::deadline_nanos)
    }

    /// RFC 6298 section 5.1: start the retransmission timer if not running.
    fn arm_rto_if_stopped(&mut self, now_nanos: u64) {
        if self.rto_timer.is_none() {
            self.rto_timer = Some(TcpRtoTimer {
                deadline_nanos: now_nanos.saturating_add(self.retransmission_timer.timeout_nanos()),
                backoffs: 0,
            });
        }
    }

    /// RFC 6298 section 5.3: restart the retransmission timer for the
    /// current unbacked-off RTO after new data is acknowledged.
    fn restart_rto_timer(&mut self, now_nanos: u64) {
        self.rto_timer = Some(TcpRtoTimer {
            deadline_nanos: now_nanos.saturating_add(self.retransmission_timer.timeout_nanos()),
            backoffs: 0,
        });
    }

    /// Refreshes the timer deadline after a non-timeout retransmission of
    /// the front segment, preserving the existing backoff count (RFC 6298
    /// section 5.5 backs off only on timer expiry).
    fn refresh_rto_deadline(&mut self, now_nanos: u64) {
        let backoffs = self.rto_timer.map_or(0, |timer| timer.backoffs);
        self.rto_timer = Some(TcpRtoTimer {
            deadline_nanos: now_nanos
                .saturating_add(self.retransmission_timer.backed_off_timeout_nanos(backoffs)),
            backoffs,
        });
    }

    /// RFC 6298 sections 5.5 and 5.6: back off the RTO and restart the
    /// timer after an expiry.
    fn back_off_rto_timer(&mut self, now_nanos: u64) {
        let backoffs = self
            .rto_timer
            .map_or(0, |timer| timer.backoffs)
            .saturating_add(1);
        self.rto_timer = Some(TcpRtoTimer {
            deadline_nanos: now_nanos
                .saturating_add(self.retransmission_timer.backed_off_timeout_nanos(backoffs)),
            backoffs,
        });
    }

    fn in_fast_recovery_after_partial_ack(&self) -> bool {
        matches!(
            self.recovery,
            Some(TcpRecovery {
                phase: TcpRecoveryPhase::Fast(TcpFastRecoveryTimer::Restarted),
                ..
            })
        )
    }

    /// The socket is in a timeout or SACK recovery episode and still holds
    /// segments declared lost that it has not resent. New data waits for
    /// them (RFC 5681 section 3.1 and RFC 6675 section 4 rule 1).
    fn awaiting_lost_resend(&self) -> bool {
        self.lost_bytes != 0 && (self.in_timeout_recovery() || self.in_sack_recovery())
    }

    /// A segment a timeout declared lost may be resent now: the
    /// congestion window exceeds the pipe, which excludes what is lost.
    fn lost_resend_open(&self) -> bool {
        self.lost_bytes != 0
            && self.in_timeout_recovery()
            && self.pipe_bytes() < self.congestion.congestion_window().bytes()
    }

    /// Records that the segment at `sequence`, the one
    /// [`Self::pending_retransmission_with_mtu`] returned at
    /// `now_nanos`, was queued for the wire.
    pub fn mark_retransmission_queued(&mut self, sequence: u32, now_nanos: u64) {
        let Some((cause, segment)) = self.next_retransmission(now_nanos) else {
            return;
        };
        assert_eq!(
            segment.header.sequence, sequence,
            "a TCP retransmission was marked that the socket did not ask for"
        );
        let is_front = self
            .in_flight
            .as_ref()
            .and_then(TcpInFlightQueue::front)
            .is_some_and(|front| front.header.sequence == sequence);
        if cause == TcpRetransmissionCause::FastRetransmit {
            self.fast_retransmit_pending = false;
        }
        let new_timeout = cause == TcpRetransmissionCause::Timeout;
        let Some(in_flight) = self.in_flight.as_mut().and_then(|queue| {
            queue
                .iter_mut()
                .find(|segment| segment.header.sequence == sequence)
        }) else {
            return;
        };
        in_flight.retransmissions = in_flight.retransmissions.saturating_add(1);
        if in_flight.retransmissions > TCP_MAX_RETRANSMISSIONS {
            self.set_state(TcpState::Closed, TcpStateChangeReason::RetransmissionLimit);
            self.bytes_in_flight = 0;
            self.lost_bytes = 0;
            self.speculative_retransmit_bytes = 0;
            self.reno_left_network = TcpRenoLeftNetwork::default();
            self.reno_delivered_credit = TcpRenoDeliveredCredit::default();
            self.sacked_bytes = 0;
            self.recovery = None;
            self.pmtu_retransmit_pending = 0;
            self.rto_timer = None;
            if let Some(in_flight) = self.in_flight.as_mut() {
                in_flight.clear();
            }
            return;
        }
        if in_flight.pmtu_retransmit {
            in_flight.pmtu_retransmit = false;
            self.pmtu_retransmit_pending -= 1;
        }
        if new_timeout {
            self.on_retransmission_timeout();
            self.declare_outstanding_lost(now_nanos);
        }
        // Resent, a segment declared lost is back in the pipe.
        let in_flight = self
            .in_flight
            .as_mut()
            .and_then(|queue| {
                queue
                    .iter_mut()
                    .find(|segment| segment.header.sequence == sequence)
            })
            .expect("declaring losses removes nothing from the in-flight queue");
        let segment_len = in_flight.sequence_len;
        let end_sequence = segment_end(in_flight);
        if in_flight.lost {
            in_flight.lost = false;
            self.lost_bytes -= segment_len;
        }
        if cause == TcpRetransmissionCause::SackUnsacked && !in_flight.speculative_retransmit {
            in_flight.speculative_retransmit = true;
            self.speculative_retransmit_bytes += segment_len;
        }
        if matches!(
            cause,
            TcpRetransmissionCause::FastRetransmit
                | TcpRetransmissionCause::SackLost
                | TcpRetransmissionCause::SackUnsacked
        ) && let Some(TcpRecovery {
            phase: TcpRecoveryPhase::Sack(sack),
            ..
        }) = self.recovery.as_mut()
            && sequence_lt(sack.high_rxt, end_sequence)
        {
            sack.high_rxt = end_sequence;
        }
        let pipe = self.pipe_bytes();
        let outstanding = self.bytes_in_flight;
        let in_flight = self
            .in_flight
            .as_mut()
            .and_then(|queue| {
                queue
                    .iter_mut()
                    .find(|segment| segment.header.sequence == sequence)
            })
            .expect("the segment being resent is in flight");
        in_flight.sent = self.rate.on_packet_sent(outstanding, pipe, now_nanos);
        let packet = PacketSent {
            bytes: in_flight.sequence_len,
            bytes_in_flight: pipe,
            delivered: self.rate.delivered(),
            app_limited: in_flight.sent.is_app_limited,
            now_nanos,
        };
        self.congestion.on_packet_sent(packet);
        match cause {
            TcpRetransmissionCause::Timeout => {
                self.back_off_rto_timer(now_nanos);
                self.start_recovery(TcpRecoveryPhase::Timeout, now_nanos);
            }
            // It takes the place of new data, so it takes new data's
            // place in the pacing schedule too.
            TcpRetransmissionCause::LostAfterTimeout
            | TcpRetransmissionCause::SackLost
            | TcpRetransmissionCause::SackUnsacked => {
                self.arm_rto_if_stopped(now_nanos);
                self.charge_pacing(packet.bytes, packet.bytes as usize, now_nanos);
            }
            TcpRetransmissionCause::FastRetransmit => {
                if !self.in_fast_recovery_after_partial_ack() {
                    self.refresh_rto_deadline(now_nanos);
                }
            }
            TcpRetransmissionCause::PathMtu => {
                if is_front && !self.in_fast_recovery_after_partial_ack() {
                    self.refresh_rto_deadline(now_nanos);
                }
            }
        }
    }

    /// Whether `sequence` was sent and is still unacknowledged
    /// (`SND.UNA <= sequence < SND.NXT`). For a connection in `SYN-SENT`
    /// that is exactly the SYN's sequence number.
    ///
    /// RFC 5927 section 4.1: an ICMP error quoting a sequence number
    /// outside this range did not come from a segment this connection
    /// has in flight, so whoever sent it did not see one.
    pub(crate) fn sequence_in_flight(&self, sequence: u32) -> bool {
        sequence_leq(self.send_unacknowledged, sequence) && sequence_lt(sequence, self.send_next)
    }

    /// Re-segments every unacknowledged record larger than `tcp_segment_mtu`
    /// and marks the resulting unsacked chunks (and the unsacked record
    /// holding `sequence`, if any) for eager PMTU retransmission.
    pub fn mark_path_mtu_reduced(&mut self, sequence: u32, tcp_segment_mtu: usize) {
        let Some(in_flight) = self.in_flight.as_mut() else {
            return;
        };
        self.pmtu_retransmit_pending =
            in_flight.resegment_for_path_mtu(Some(sequence), tcp_segment_mtu);
    }

    /// Re-segments any oversized unacknowledged records on a connection
    /// sharing a path whose MTU decreased.
    pub(crate) fn resegment_for_path_mtu(&mut self, tcp_segment_mtu: usize) {
        let Some(in_flight) = self.in_flight.as_mut() else {
            return;
        };
        self.pmtu_retransmit_pending = in_flight.resegment_for_path_mtu(None, tcp_segment_mtu);
    }

    pub fn receive(&mut self, max_bytes: usize, now_nanos: u64) -> Option<Bytes> {
        if max_bytes == 0 {
            return (!self.receive_queue_is_empty()).then(Bytes::new);
        }
        self.consume_pending_receive_fin(now_nanos);
        let previous_window = self.advertised_window;
        let mut bytes = self.pop_receive_segment()?;
        if bytes.len() >= max_bytes {
            if bytes.len() > max_bytes {
                let tail = bytes.split_off(max_bytes);
                self.push_front_receive_segment(tail);
            }
            self.complete_receive_drain(previous_window, now_nanos);
            return Some(bytes.freeze());
        }

        if self.receive_queue_is_empty() {
            self.complete_receive_drain(previous_window, now_nanos);
            return Some(bytes.freeze());
        }

        let merge_len = self.receive_merge_len(bytes.len(), max_bytes);
        while bytes.len() < merge_len {
            let Some(mut next) = self.pop_receive_segment() else {
                break;
            };
            let remaining = merge_len - bytes.len();
            if next.len() > remaining {
                let tail = next.split_off(remaining);
                bytes.unsplit(next);
                self.push_front_receive_segment(tail);
                break;
            }
            bytes.unsplit(next);
        }
        self.complete_receive_drain(previous_window, now_nanos);
        Some(bytes.freeze())
    }

    pub fn receive_into<S>(&mut self, sink: &mut S, now_nanos: u64) -> Option<usize>
    where
        S: TcpReceiveBuffer,
    {
        if sink.remaining_capacity() == 0 {
            return (!self.receive_queue_is_empty()).then_some(0);
        }
        self.consume_pending_receive_fin(now_nanos);
        let previous_window = self.advertised_window;
        let mut written_total = 0usize;

        loop {
            let Some(mut bytes) = self.pop_receive_segment() else {
                if written_total == 0 {
                    return None;
                }
                break;
            };
            let remaining_before = sink.remaining_capacity();
            let written = sink.write_from(bytes.as_ref());
            assert!(
                written <= bytes.len(),
                "TCP receive sink wrote more bytes than the source segment"
            );
            assert!(
                written != 0 || remaining_before == 0 || bytes.is_empty(),
                "TCP receive sink made no progress with available capacity"
            );
            written_total = written_total
                .checked_add(written)
                .expect("TCP receive sink byte count overflowed");
            if written < bytes.len() {
                let tail = bytes.split_off(written);
                self.push_front_receive_segment(tail);
                break;
            }
            if sink.remaining_capacity() == 0 || self.receive_queue_is_empty() {
                break;
            }
        }

        self.complete_receive_drain(previous_window, now_nanos);
        Some(written_total)
    }

    /// Copies queued receive bytes into `sink` without consuming them.
    ///
    /// Skips `skip_bytes` already delivered into `sink` on an earlier pass
    /// before a guest page fault paused the copy.
    pub fn peek_into<S>(&self, mut skip_bytes: usize, sink: &mut S) -> Option<usize>
    where
        S: TcpReceiveBuffer,
    {
        if sink.remaining_capacity() == 0 {
            return (self.receive_queued_bytes > skip_bytes).then_some(0);
        }
        let queue = self.receive_queue.as_ref()?;
        let mut written_total = 0usize;
        for segment in queue.iter() {
            if skip_bytes >= segment.len() {
                skip_bytes -= segment.len();
                continue;
            }
            let slice = &segment.as_ref()[skip_bytes..];
            skip_bytes = 0;
            let remaining_before = sink.remaining_capacity();
            let written = sink.write_from(slice);
            assert!(
                written <= slice.len(),
                "TCP receive sink wrote more bytes than the source segment"
            );
            assert!(
                written != 0 || remaining_before == 0 || slice.is_empty(),
                "TCP receive sink made no progress with available capacity"
            );
            written_total = written_total
                .checked_add(written)
                .expect("TCP receive sink byte count overflowed");
            if written < slice.len() || sink.remaining_capacity() == 0 {
                break;
            }
        }
        (written_total != 0).then_some(written_total)
    }

    fn receive_merge_len(&self, first_len: usize, max_bytes: usize) -> usize {
        first_len
            .saturating_add(self.receive_queued_bytes)
            .min(max_bytes)
    }

    fn complete_receive_drain(&mut self, previous_window: u16, now_nanos: u64) {
        let drained_segments = self.drain_contiguous_out_of_order();
        self.consume_pending_receive_fin(now_nanos);
        self.refresh_advertised_window();
        let reopens_window = self.should_advertise_window_update(previous_window);
        if drained_segments != 0 || reopens_window {
            self.pending_ack_reopens_window |= reopens_window;
            self.request_ack();
        }
    }

    /// Whether `packet` would move this connection out of `SYN-RECEIVED`:
    /// an acceptable ACK, neither RST nor SYN, of exactly the SYN-ACK this
    /// socket sent.
    ///
    /// Lets the stack decide whether it can take the connection on before
    /// the segment is applied, since applying it is irreversible.
    pub(crate) fn completes_handshake(&self, packet: TcpPacket<'_>) -> bool {
        self.state == TcpState::SynReceived
            && packet.flags.contains(TcpFlags::ACK)
            && !packet.flags.contains(TcpFlags::RST)
            && !packet.flags.contains(TcpFlags::SYN)
            && self.receive_sequence_acceptable(packet.sequence, receive_sequence_len(packet))
            && packet.acknowledgement == self.send_next
    }

    pub fn on_segment(
        &mut self,
        packet: TcpPacket<'_>,
        payload_bytes: Bytes,
        now_nanos: u64,
    ) -> TcpSegmentOutcome {
        match self.state {
            TcpState::SynSent if packet.flags.contains(TcpFlags::RST) => {
                if !packet.flags.contains(TcpFlags::ACK)
                    || !self.syn_sent_ack_acceptable(packet.acknowledgement)
                {
                    return TcpSegmentOutcome::default();
                }
                self.set_state(TcpState::Closed, TcpStateChangeReason::SynSentReset);
                // A reset is not a timeout: the controller is told
                // nothing, and the outcome reports where it stands.
                TcpSegmentOutcome {
                    recovery: Some(self.congestion_state()),
                    readable: false,
                    receive_backpressure: false,
                    reset: None,
                }
            }
            TcpState::SynSent
                if packet.flags.contains(TcpFlags::ACK)
                    && !self.syn_sent_ack_acceptable(packet.acknowledgement) =>
            {
                TcpSegmentOutcome {
                    reset: self.unacceptable_ack_reset(packet.acknowledgement),
                    ..TcpSegmentOutcome::default()
                }
            }
            TcpState::SynSent if packet.flags.contains(TcpFlags::SYN.union(TcpFlags::ACK)) => {
                self.record_peer_options(packet);
                self.remote = self.remote.map(|mut remote| {
                    remote.port = packet.source_port;
                    remote
                });
                self.set_receive_base(packet.sequence.wrapping_add(1));
                // The SYN was sent application-limited (see
                // `mark_syn_queued`), so this acknowledgement's sample is
                // too.
                let action = self.acknowledge_sent(
                    packet.acknowledgement,
                    now_nanos,
                    packet.options.timestamp(),
                    false,
                    false,
                );
                self.set_state(
                    TcpState::Established,
                    TcpStateChangeReason::SynSentEstablished,
                );
                self.pending_acks = self.pending_acks.max(1);
                TcpSegmentOutcome {
                    recovery: action,
                    readable: false,
                    receive_backpressure: false,
                    reset: None,
                }
            }
            TcpState::SynReceived if packet.flags.contains(TcpFlags::RST) => {
                // RFC 5961 section 3.2.
                if packet.sequence == self.receive_next {
                    self.set_state(TcpState::Closed, TcpStateChangeReason::SynReceivedReset);
                } else if self
                    .receive_sequence_acceptable(packet.sequence, receive_sequence_len(packet))
                {
                    self.request_challenge_ack(now_nanos);
                }
                TcpSegmentOutcome::default()
            }
            TcpState::SynReceived if packet.flags.contains(TcpFlags::ACK) => {
                if !self.receive_sequence_acceptable(packet.sequence, receive_sequence_len(packet))
                {
                    // RFC 9293 3.10.7.4: an unacceptable segment is answered
                    // with an acknowledgement and dropped without leaving
                    // SYN-RECEIVED.
                    self.request_ack();
                    return TcpSegmentOutcome::default();
                }
                if packet.flags.contains(TcpFlags::SYN) {
                    // RFC 5961 section 4.2.
                    self.request_challenge_ack(now_nanos);
                    return TcpSegmentOutcome::default();
                }
                if !self.completes_handshake(packet) {
                    return TcpSegmentOutcome {
                        reset: self.unacceptable_ack_reset(packet.acknowledgement),
                        ..TcpSegmentOutcome::default()
                    };
                }
                self.last_segment_received = Some(TcpSegmentSnapshot {
                    sequence: packet.sequence,
                    payload_len: u32::try_from(packet.payload.len()).unwrap_or(u32::MAX),
                });
                self.update_peer_receive_window(packet.window_size);
                self.record_peer_timestamp(packet.options.timestamp());
                let action = self.acknowledge_sent(
                    packet.acknowledgement,
                    now_nanos,
                    packet.options.timestamp(),
                    false,
                    false,
                );
                self.set_state(
                    TcpState::Established,
                    TcpStateChangeReason::SynReceivedEstablished,
                );
                // RFC 9293 3.10.7.4: once the ACK moves the connection to
                // ESTABLISHED, continue processing the segment's payload and
                // FIN as a synchronised segment.
                self.process_synchronized_payload_and_fin(packet, payload_bytes, now_nanos, action)
            }
            TcpState::Established
            | TcpState::FinWait1
            | TcpState::FinWait2
            | TcpState::CloseWait
            | TcpState::Closing
            | TcpState::LastAck => {
                self.last_segment_received = Some(TcpSegmentSnapshot {
                    sequence: packet.sequence,
                    payload_len: u32::try_from(packet.payload.len()).unwrap_or(u32::MAX),
                });
                if packet.flags.contains(TcpFlags::RST) {
                    // RFC 5961 section 3.2: only the exact next sequence
                    // resets; elsewhere in the window the peer is asked to
                    // repeat itself, and outside it nothing happens.
                    if packet.sequence == self.receive_next {
                        self.set_state(TcpState::Closed, TcpStateChangeReason::PeerReset);
                        return TcpSegmentOutcome {
                            recovery: Some(self.congestion_state()),
                            readable: false,
                            receive_backpressure: false,
                            reset: None,
                        };
                    }
                    if self
                        .receive_sequence_acceptable(packet.sequence, receive_sequence_len(packet))
                    {
                        self.request_challenge_ack(now_nanos);
                    }
                    return TcpSegmentOutcome::default();
                }
                // RFC 5961 section 4.2: a SYN on a synchronised connection
                // is answered with a challenge ACK whatever its sequence
                // number; a genuine restart answers it with a RST.
                if packet.flags.contains(TcpFlags::SYN) {
                    self.request_challenge_ack(now_nanos);
                    return TcpSegmentOutcome::default();
                }
                if !packet.flags.contains(TcpFlags::ACK) {
                    return TcpSegmentOutcome::default();
                }
                // RFC 5961 section 5.2: an acknowledgement outside
                // `SND.UNA - MAX.SND.WND ..= SND.NXT` drops the segment,
                // payload included, and is answered with an ACK.
                if self.acknowledges_unsent_data(packet.acknowledgement)
                    || self.acknowledges_ancient_data(packet.acknowledgement)
                {
                    self.request_challenge_ack(now_nanos);
                    return TcpSegmentOutcome::default();
                }
                if !self.receive_sequence_acceptable(packet.sequence, receive_sequence_len(packet))
                {
                    // RFC 9293 3.10.7.4: every unacceptable segment is
                    // answered with an acknowledgement of its own.
                    self.record_old_payload(packet.sequence, packet.payload.len());
                    self.request_duplicate_ack();
                    return TcpSegmentOutcome::default();
                }
                let duplicate_ack_eligible = self.duplicate_ack_eligible(packet);
                let action = if sequence_lt(packet.acknowledgement, self.send_unacknowledged) {
                    None
                } else {
                    self.update_peer_receive_window(packet.window_size);
                    self.record_peer_timestamp(packet.options.timestamp());
                    let newly_sacked = self.apply_sack_blocks(packet.options.sack_blocks());
                    self.acknowledge_sent(
                        packet.acknowledgement,
                        now_nanos,
                        packet.options.timestamp(),
                        duplicate_ack_eligible,
                        newly_sacked,
                    )
                };
                self.process_synchronized_payload_and_fin(packet, payload_bytes, now_nanos, action)
            }
            // A RST is ignored whatever its sequence number: honouring
            // one would end TIME-WAIT early (RFC 1337's hazard 1), so a
            // challenge ACK would only ask the peer for a RST that changes
            // nothing.
            TcpState::TimeWait if packet.flags.contains(TcpFlags::RST) => {
                TcpSegmentOutcome::default()
            }
            // RFC 9293 section 3.10.7.4 has TIME-WAIT answer a SYN as
            // every other synchronised state does, with a challenge ACK
            // (RFC 5961 section 4.2), short of RFC 6191's timestamp test,
            // which this stack does not run.
            TcpState::TimeWait if packet.flags.contains(TcpFlags::SYN) => {
                self.request_challenge_ack(now_nanos);
                TcpSegmentOutcome::default()
            }
            TcpState::TimeWait => {
                let seq_len = receive_sequence_len(packet);
                if packet.flags.contains(TcpFlags::FIN)
                    && packet.flags.contains(TcpFlags::ACK)
                    && packet.sequence.wrapping_add(seq_len) == self.receive_next
                {
                    // RFC 9293 3.10.7.4: a retransmitted FIN ends at
                    // `RCV.NXT` because the first copy already advanced past
                    // it; acknowledge it and restart the 2MSL timer.
                    self.enter_time_wait(now_nanos);
                    self.request_ack();
                } else if !self.receive_sequence_acceptable(packet.sequence, seq_len) {
                    // RFC 9293 3.10.7.4: every other unacceptable segment
                    // receives an ACK without restarting 2MSL.
                    self.request_ack();
                }
                TcpSegmentOutcome::default()
            }
            _ => TcpSegmentOutcome::default(),
        }
    }

    fn process_synchronized_payload_and_fin(
        &mut self,
        packet: TcpPacket<'_>,
        payload_bytes: Bytes,
        now_nanos: u64,
        recovery: Option<RecoveryAction>,
    ) -> TcpSegmentOutcome {
        let mut readable = false;
        if !packet.payload.is_empty()
            && matches!(
                self.state,
                TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
            )
        {
            match self.receive_payload(packet.sequence, payload_bytes, now_nanos) {
                Ok(payload_readable) => readable |= payload_readable,
                Err(()) => {
                    self.refresh_advertised_window();
                    // The segment was dropped for want of queue
                    // space, so it is a hole to the peer just
                    // like a lost one.
                    self.request_duplicate_ack();
                    return TcpSegmentOutcome {
                        recovery,
                        readable: false,
                        receive_backpressure: true,
                        reset: None,
                    };
                }
            }
        }
        if packet.flags.contains(TcpFlags::FIN) {
            readable |= self.note_receive_fin(packet.sequence, packet.payload.len(), now_nanos);
        }
        TcpSegmentOutcome {
            recovery,
            readable,
            receive_backpressure: false,
            reset: None,
        }
    }

    /// What retiring this socket owes its peer.
    ///
    /// A socket that has already sent its FIN finishes the sequence it
    /// started, whatever is left in its receive queue: the peer was
    /// told the stream ended in order and a reset would retract that.
    /// A socket that has not is abandoning undelivered data if its
    /// receive queue is non-empty, and RFC 9293 3.6.1 makes that an
    /// abort; with an empty queue it is the ordinary close, and the FIN
    /// is what the peer is owed.
    pub fn close_action(&self) -> TcpCloseAction {
        match self.state {
            TcpState::Closed | TcpState::Listen | TcpState::SynSent => TcpCloseAction::Reclaim,
            TcpState::FinWait1
            | TcpState::FinWait2
            | TcpState::Closing
            | TcpState::LastAck
            | TcpState::TimeWait => TcpCloseAction::Finish,
            // A handshake the peer believes in that never became a
            // stream: there is no send sequence to close and nobody to
            // hand the connection to.
            TcpState::SynReceived => TcpCloseAction::Reset,
            TcpState::Established | TcpState::CloseWait => {
                if self.receive_buffered_bytes() == 0 {
                    TcpCloseAction::Finish
                } else {
                    TcpCloseAction::Reset
                }
            }
        }
    }

    pub fn close_send(&mut self) {
        let next = match self.state {
            TcpState::Established => TcpState::FinWait1,
            TcpState::CloseWait => TcpState::LastAck,
            state => state,
        };
        self.set_state(next, TcpStateChangeReason::LocalClose);
    }

    pub fn abort(&mut self) {
        self.set_state(TcpState::Closed, TcpStateChangeReason::Abort);
        self.bytes_in_flight = 0;
        self.receive_queue = None;
        self.receive_queued_bytes = 0;
        self.receive_fin_sequence = None;
        self.out_of_order = None;
        self.out_of_order_queued_bytes = 0;
        self.transmit_queue = None;
        self.in_flight = None;
        self.lost_bytes = 0;
        self.speculative_retransmit_bytes = 0;
        self.reno_left_network = TcpRenoLeftNetwork::default();
        self.reno_delivered_credit = TcpRenoDeliveredCredit::default();
        self.sacked_bytes = 0;
        self.recovery = None;
        self.recover = None;
        self.syn_queued = false;
        self.syn_ack_queued = false;
        self.fin_queued = false;
        self.pending_acks = 0;
        self.duplicate_ack_count = 0;
        self.fast_retransmit_pending = false;
        self.pmtu_retransmit_pending = 0;
        self.rto_timer = None;
        self.persist_timer = None;
        self.persist_probe = None;
        self.pacing = None;
        self.resolution_retry_nanos = None;
        self.delayed_ack_deadline_nanos = None;
        self.time_wait_deadline_nanos = None;
        self.unacked_receive_segments = 0;
        self.quickack_segments_remaining = TCP_QUICKACK_SEGMENTS;
        self.pending_window_update_bytes = 0;
        self.pending_ack_reopens_window = false;
    }

    fn discard_acked_segments(&mut self, acknowledgement: u32) {
        loop {
            let Some(front) = self.in_flight.as_ref().and_then(TcpInFlightQueue::front) else {
                return;
            };
            if sequence_leq(segment_end(front), acknowledgement) {
                if front.sacked {
                    self.sacked_bytes -= front.sequence_len;
                }
                if front.pmtu_retransmit {
                    self.pmtu_retransmit_pending -= 1;
                }
                if front.lost {
                    self.lost_bytes -= front.sequence_len;
                }
                if front.speculative_retransmit {
                    self.speculative_retransmit_bytes -= front.sequence_len;
                }
                let Some(in_flight) = self.in_flight.as_mut() else {
                    return;
                };
                let _ = in_flight.pop_front();
                continue;
            }
            if sequence_lt(front.header.sequence, acknowledgement) {
                let trim = usize::try_from(acknowledgement.wrapping_sub(front.header.sequence))
                    .expect("TCP partial ACK trim does not fit usize");
                let Some(in_flight) = self.in_flight.as_mut() else {
                    return;
                };
                let front = in_flight
                    .front_mut()
                    .expect("TCP in-flight queue lost front during partial ACK trim");
                front.header.sequence = acknowledgement;
                if !front.payload.is_empty() {
                    assert!(
                        trim <= front.payload.len(),
                        "TCP partial ACK trim exceeds in-flight payload"
                    );
                    let _ = front.payload.split_to(trim);
                }
                let trim = u32::try_from(trim).expect("TCP partial ACK trim exceeds u32");
                front.sequence_len = front.sequence_len.saturating_sub(trim);
                if front.sacked {
                    self.sacked_bytes -= trim;
                }
                if front.lost {
                    self.lost_bytes -= trim;
                }
                if front.speculative_retransmit {
                    self.speculative_retransmit_bytes -= trim;
                }
            }
            return;
        }
    }

    fn discard_acked_persist_probe(&mut self, acknowledgement: u32) -> u32 {
        let Some(probe) = self.persist_probe else {
            return 0;
        };
        if sequence_lt(probe.sequence, acknowledgement) {
            self.persist_probe = None;
            let acked = acknowledgement
                .wrapping_sub(probe.sequence)
                .min(probe.sequence_len);
            if !probe.fin {
                self.transmit_queue
                    .as_mut()
                    .expect("TCP persist probe payload lost transmit queue")
                    .discard_front_bytes(
                        usize::try_from(acked).expect("TCP persist probe ACK exceeds usize"),
                    );
                self.send_next = self.send_next.wrapping_add(acked);
            }
            if probe.fin && !self.fin_queued {
                self.fin_queued = true;
                self.send_next = self.send_next.wrapping_add(1);
            }
            return acked;
        }
        0
    }

    fn highest_sent_sequence(&self) -> u32 {
        self.persist_probe.map_or(self.send_next, |probe| {
            let probe_end = probe.sequence.wrapping_add(probe.sequence_len);
            if sequence_lt(self.send_next, probe_end) {
                probe_end
            } else {
                self.send_next
            }
        })
    }

    fn refresh_persist_after_ack(&mut self, now_nanos: u64) {
        if self.peer_receive_window != 0 {
            self.persist_timer = None;
            self.persist_probe = None;
        } else {
            self.arm_persist_timer_if_needed(now_nanos);
        }
    }

    fn acknowledges_unsent_data(&self, acknowledgement: u32) -> bool {
        sequence_lt(self.highest_sent_sequence(), acknowledgement)
    }

    /// RFC 5961 section 5: an acknowledgement older than
    /// `SND.UNA - MAX.SND.WND` cannot come from this connection's peer.
    fn acknowledges_ancient_data(&self, acknowledgement: u32) -> bool {
        sequence_lt(
            acknowledgement,
            self.send_unacknowledged
                .wrapping_sub(self.max_peer_receive_window),
        )
    }

    /// Queues the ACK that answers a segment RFC 5961 declines to act on
    /// (an in-window RST, a SYN, an acknowledgement outside the
    /// acceptable range), unless this connection has spent its
    /// challenge-ACK budget for the interval (section 7).
    fn request_challenge_ack(&mut self, now_nanos: u64) {
        let interval_over = self.challenge_ack_interval_start_nanos.is_none_or(|start| {
            now_nanos.saturating_sub(start) >= TCP_CHALLENGE_ACK_INTERVAL_NANOS
        });
        if interval_over {
            self.challenge_ack_interval_start_nanos = Some(now_nanos);
            self.challenge_acks_in_interval = 0;
        }
        if self.challenge_acks_in_interval < TCP_CHALLENGE_ACK_LIMIT {
            self.challenge_acks_in_interval += 1;
            self.request_ack();
        }
    }

    fn syn_sent_ack_acceptable(&self, acknowledgement: u32) -> bool {
        sequence_lt(self.send_unacknowledged, acknowledgement)
            && sequence_leq(acknowledgement, self.send_next)
    }

    fn unacceptable_ack_reset(&self, acknowledgement: u32) -> Option<TcpReset> {
        let local = self.local?;
        let remote = self.remote?;
        Some(TcpReset {
            local,
            remote,
            header: TcpHeader {
                source_port: local.port,
                destination_port: remote.port,
                sequence: acknowledgement,
                acknowledgement: 0,
                flags: TcpFlags::RST,
                window_size: 0,
            },
        })
    }

    fn receive_sequence_acceptable(&self, sequence: u32, len: u32) -> bool {
        let window = self.local_receive_window_bytes();
        if len == 0 {
            return if window == 0 {
                sequence == self.receive_next
            } else {
                self.sequence_in_receive_window(sequence, window)
            };
        }
        if window == 0 {
            return false;
        }
        self.sequence_in_receive_window(sequence, window)
            || self.sequence_in_receive_window(sequence.wrapping_add(len - 1), window)
    }

    fn sequence_in_receive_window(&self, sequence: u32, window: u32) -> bool {
        let window_end = self.receive_next.wrapping_add(window);
        sequence_leq(self.receive_next, sequence) && sequence_lt(sequence, window_end)
    }

    fn local_receive_window_bytes(&self) -> u32 {
        u32::from(self.advertised_window) << self.local_window_scale
    }

    /// Processes an acknowledgement at or above `SND.UNA`.
    ///
    /// `newly_sacked` says the SACK blocks it carried marked segments
    /// that were not marked before; only then does delivery accounting
    /// look past the cumulative point.
    fn acknowledge_sent(
        &mut self,
        acknowledgement: u32,
        now_nanos: u64,
        timestamp: Option<TcpTimestampOption>,
        duplicate_ack_eligible: bool,
        newly_sacked: bool,
    ) -> Option<RecoveryAction> {
        // Draft-ietf-ccwg-bbr section 4.1.2.4: at the start of ACK
        // processing, before the estimate of what is in flight moves.
        self.check_if_application_limited();
        let mut delivery = AckDelivery::default();
        if sequence_leq(acknowledgement, self.send_unacknowledged) {
            let newest_original =
                self.deliver_acknowledged(None, newly_sacked, &mut delivery, now_nanos);
            // RFC 6675 section 2: a segment carrying a SACK block that
            // marks previously unsacked octets above HighACK is also a
            // duplicate ACK even when it carries data or a window update.
            let duplicate = acknowledgement == self.send_unacknowledged
                && (duplicate_ack_eligible || (self.peer_sack_permitted && newly_sacked));
            let loss = if self.peer_sack_permitted {
                self.update_sack_loss_recovery(duplicate, now_nanos)
            } else {
                // After a timeout the sender resends segments the peer may
                // already hold, and each such resend draws a duplicate that
                // reports no new delivery (RFC 6582 section 4). Linux's
                // `tcp_process_loss` counts a duplicate delivered only for new
                // data sent past the episode; this sender sends none until
                // the episode's losses are resent, so a duplicate at or below
                // the timeout's `recover` counts nothing.
                let answers_timeout_resend = self.recover.is_some_and(|recover| {
                    recover.after_timeout && recover.covers(self.send_unacknowledged)
                });
                if duplicate && !answers_timeout_resend {
                    self.count_reno_sack(&mut delivery, now_nanos);
                }
                duplicate
                    .then(|| self.note_duplicate_ack(now_nanos))
                    .flatten()
            };
            // A window update carried by an ACK that acknowledges
            // nothing new still reopens the window the probe asked about.
            self.refresh_persist_after_ack(now_nanos);
            return self
                .finish_ack(&delivery, newest_original, timestamp, now_nanos)
                .or(loss);
        }
        let mut acked = acknowledgement.wrapping_sub(self.send_unacknowledged);
        if let Some(probe) = self.persist_probe
            && sequence_leq(
                acknowledgement,
                probe.sequence.wrapping_add(probe.sequence_len),
            )
            && sequence_leq(self.send_next, probe.sequence)
        {
            acked = self.send_next.wrapping_sub(self.send_unacknowledged);
        }
        let newest_original = self.deliver_acknowledged(
            Some(acknowledgement),
            newly_sacked,
            &mut delivery,
            now_nanos,
        );
        self.retransmission_timer.note_rtt(self.ack_rtt_nanos(
            acknowledgement,
            now_nanos,
            timestamp,
        ));
        self.send_unacknowledged = acknowledgement;
        self.duplicate_ack_count = 0;
        self.fast_retransmit_pending = false;
        let probe_acked = self.discard_acked_persist_probe(acknowledgement);
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(acked);
        self.discard_acked_segments(acknowledgement);
        if probe_acked != 0 {
            self.rate
                .on_unrecorded_delivered(&mut delivery, probe_acked, now_nanos);
        }
        let recovery_ended = self
            .recovery
            .is_some_and(|recovery| sequence_leq(recovery.point, acknowledgement))
            .then(|| {
                self.recovery = None;
                // `tcp_fastretrans_alert` leaving `TCP_CA_Recovery`.
                self.reno_left_network = TcpRenoLeftNetwork::default();
                self.congestion
                    .on_congestion_event(CongestionEvent::RecoveryEnded { now_nanos })
            });
        // RFC 6298 sections 5.2 and 5.3: turn off the retransmission timer
        // once all outstanding data is acknowledged; otherwise restart it for
        // the current RTO whenever new data is acknowledged, subject to RFC
        // 6582 section 3.2 step 3 during non-SACK fast recovery (only the first
        // partial ACK of the episode restarts the timer, while every partial
        // ACK resends the next hole). With SACK (RFC 6675 section 5),
        // scoreboard `IsLost` detects every remaining hole past `HighRxt`
        // without spuriously resending holes already retransmitted in this
        // episode.
        let has_in_flight = self
            .in_flight
            .as_ref()
            .is_some_and(|in_flight| in_flight.front().is_some());
        let partial_ack_loss = if !has_in_flight {
            self.rto_timer = None;
            None
        } else {
            match self.recovery.as_mut() {
                Some(TcpRecovery {
                    phase: TcpRecoveryPhase::Fast(timer),
                    ..
                }) => {
                    let restart = *timer == TcpFastRecoveryTimer::AwaitingPartialAck;
                    if restart {
                        *timer = TcpFastRecoveryTimer::Restarted;
                        self.restart_rto_timer(now_nanos);
                    }
                    self.fast_retransmit_pending = self.first_unsacked_in_flight().is_some();
                    self.declare_first_unsacked_lost(now_nanos)
                }
                Some(TcpRecovery {
                    phase: TcpRecoveryPhase::Sack(sack),
                    ..
                }) => {
                    if sequence_lt(sack.high_rxt, self.send_unacknowledged) {
                        sack.high_rxt = self.send_unacknowledged;
                    }
                    let high_rxt = sack.high_rxt;
                    self.restart_rto_timer(now_nanos);
                    self.mark_sack_lost_segments(high_rxt, now_nanos)
                }
                Some(TcpRecovery {
                    phase: TcpRecoveryPhase::Timeout,
                    ..
                }) => {
                    self.restart_rto_timer(now_nanos);
                    None
                }
                None => {
                    self.restart_rto_timer(now_nanos);
                    if self.peer_sack_permitted && self.sacked_bytes != 0 {
                        self.update_sack_loss_recovery(false, now_nanos)
                    } else {
                        None
                    }
                }
            }
        };
        if self.fin_queued && sequence_leq(self.send_next, acknowledgement) {
            match self.state {
                TcpState::FinWait1 => {
                    self.set_state(TcpState::FinWait2, TcpStateChangeReason::FinAcknowledged);
                }
                TcpState::Closing => self.enter_time_wait(now_nanos),
                TcpState::LastAck => {
                    self.set_state(TcpState::Closed, TcpStateChangeReason::FinAcknowledged);
                }
                _ => {}
            }
        }
        self.refresh_persist_after_ack(now_nanos);
        self.finish_ack(&delivery, newest_original, timestamp, now_nanos)
            .or(partial_ack_loss)
            .or(recovery_ended)
    }

    /// Counts what an acknowledgement delivered into the rate sampler:
    /// every segment the cumulative acknowledgement `cumulative` covers,
    /// the acknowledged prefix of one it splits, and every segment a
    /// SACK block marked, each once over the connection's lifetime.
    ///
    /// Returns the send time of the most recently sent delivered segment
    /// that was never retransmitted: the one whose round trip is
    /// unambiguous (RFC 6298 section 3's Karn's algorithm).
    fn deliver_acknowledged(
        &mut self,
        cumulative: Option<u32>,
        newly_sacked: bool,
        delivery: &mut AckDelivery,
        now_nanos: u64,
    ) -> Option<u64> {
        let in_flight = self.in_flight.as_mut()?;
        let mut newest_original = None;
        // `tcp_remove_reno_sacks`: what the duplicates already counted is
        // not counted again. A first covered segment that was resent is
        // the hole they were waiting for, which no duplicate reports, and
        // counts in full; every other covered byte is set against the
        // credit first, since credit left from an earlier episode
        // describes segments past that episode, not this one's hole.
        let mut first = true;
        for segment in in_flight.iter_mut() {
            let covered = cumulative.is_some_and(|ack| sequence_leq(segment_end(segment), ack));
            let split =
                cumulative.filter(|ack| !covered && sequence_lt(segment.header.sequence, *ack));
            if !covered && split.is_none() && !segment.sacked {
                if newly_sacked {
                    continue;
                }
                // The queue is in sequence order: past the cumulative
                // point only a SACK delivers anything.
                break;
            }
            if segment.delivered {
                continue;
            }
            let mut bytes = match split {
                Some(ack) if !segment.sacked => ack.wrapping_sub(segment.header.sequence),
                _ => {
                    segment.delivered = true;
                    if segment.lost {
                        segment.lost = false;
                        self.lost_bytes -= segment.sequence_len;
                    }
                    segment.sequence_len
                }
            };
            let repaired_hole = first && segment.retransmissions != 0;
            first = false;
            if !repaired_hole {
                self.reno_left_network.cover(bytes);
                bytes -= self.reno_delivered_credit.consume(bytes);
            }
            self.rate
                .on_packet_delivered(delivery, &segment.sent, bytes, now_nanos);
            if segment.retransmissions == 0 {
                newest_original = Some(
                    newest_original.map_or(segment.sent_at_nanos(), |newest: u64| {
                        newest.max(segment.sent_at_nanos())
                    }),
                );
            }
        }
        newest_original
    }

    /// `tcp_add_reno_sack`: a duplicate ACK from a peer that sends no
    /// SACK reports one segment past the hole delivered. It counts into
    /// `C.delivered` now, bounded, as Linux's `tcp_limit_reno_sacked`
    /// bounds it, by what is outstanding past the holes. No segment
    /// record says which segment it was, so it times nothing.
    fn count_reno_sack(&mut self, delivery: &mut AckDelivery, now_nanos: u64) {
        let Some(front) = self.in_flight.as_ref().and_then(TcpInFlightQueue::front) else {
            return;
        };
        let holes = front.sequence_len.max(self.lost_bytes);
        let limit = self.bytes_in_flight.saturating_sub(holes);
        let segment = u32::try_from(self.peer_max_segment_size).unwrap_or(u32::MAX);
        let credited = segment.min(limit.saturating_sub(self.reno_left_network.bytes()));
        if credited == 0 {
            return;
        }
        self.reno_left_network.add(credited);
        self.reno_delivered_credit.add(credited);
        self.rate
            .on_unrecorded_delivered(delivery, credited, now_nanos);
    }

    /// Generates the acknowledgement's rate sample and hands it to the
    /// congestion controller, if it delivered anything.
    fn finish_ack(
        &mut self,
        delivery: &AckDelivery,
        newest_original_sent: Option<u64>,
        timestamp: Option<TcpTimestampOption>,
        now_nanos: u64,
    ) -> Option<RecoveryAction> {
        if delivery.newly_acked() == 0 {
            return None;
        }
        let send_time_rtt = newest_original_sent.map(|sent| now_nanos.saturating_sub(sent));
        // The sampler's minimum round trip bounds believable sampling
        // intervals from below, so it takes only send-time round trips,
        // at the clock's resolution: a millisecond timestamp echo would
        // round a sub-millisecond path up and discard its samples.
        let rate = self.rate.generate(delivery, send_time_rtt);
        let action = self.congestion.on_ack(AckSample {
            newly_acked: delivery.newly_acked(),
            delivered: self.rate.delivered(),
            bytes_in_flight: self.pipe_bytes(),
            rtt_nanos: send_time_rtt.or_else(|| timestamp_rtt_nanos(now_nanos, timestamp)),
            smoothed_rtt_nanos: self.retransmission_timer.smoothed_rtt_nanos,
            rate,
            cwnd_limited: self.cwnd_limited,
            has_selective_acks: self.peer_sack_permitted,
            now_nanos,
        });
        if self.congestion.limits_delivery() {
            self.rate.mark_app_limited(self.pipe_bytes());
        }
        Some(action)
    }

    /// RFC 5681 section 3.2 (without SACK): the third duplicate ACK
    /// retransmits the first unacknowledged segment, once. Every
    /// duplicate after it reports a segment that left the network and
    /// resends nothing; a further hole is repaired by the partial ACK
    /// the retransmission draws (RFC 6582 section 3.2, step 3).
    /// Duplicates that do not acknowledge past [`TcpRecover`] start
    /// nothing (step 2).
    fn note_duplicate_ack(&mut self, now_nanos: u64) -> Option<RecoveryAction> {
        self.first_unsacked_in_flight()?;
        self.duplicate_ack_count = self.duplicate_ack_count.saturating_add(1);
        if self.duplicate_ack_count != TCP_DUPLICATE_ACK_THRESHOLD || self.fast_retransmit_pending {
            return None;
        }
        if self
            .recover
            .is_some_and(|recover| recover.covers(self.send_unacknowledged))
        {
            return None;
        }
        self.fast_retransmit_pending = true;
        let lost = self.declare_first_unsacked_lost(now_nanos);
        let started = self.recovery.is_none().then(|| {
            self.start_recovery(
                TcpRecoveryPhase::Fast(TcpFastRecoveryTimer::AwaitingPartialAck),
                now_nanos,
            )
        });
        started.or(lost)
    }

    /// RFC 6675 section 5: SACK-based loss detection and recovery entry.
    ///
    /// Enters SACK loss recovery when either `IsLost(SND.UNA)` holds or
    /// `DupThresh` duplicate ACKs arrive, marks every unsacked segment
    /// satisfying `IsLost` past `HighRxt` as lost, and queues the
    /// section 5 step (4.3) entry retransmission of `SND.UNA`. Once in
    /// SACK recovery, later ACKs keep scanning the scoreboard so newly
    /// detected holes are retransmitted in the same round trip.
    fn update_sack_loss_recovery(
        &mut self,
        duplicate: bool,
        now_nanos: u64,
    ) -> Option<RecoveryAction> {
        if duplicate {
            self.duplicate_ack_count = self.duplicate_ack_count.saturating_add(1);
        }
        match self.recovery.map(|recovery| recovery.phase) {
            Some(TcpRecoveryPhase::Timeout | TcpRecoveryPhase::Fast(_)) => None,
            Some(TcpRecoveryPhase::Sack(sack)) => {
                self.mark_sack_lost_segments(sack.high_rxt, now_nanos)
            }
            None => {
                let head_lost = self.is_head_sack_lost();
                let dup_thresh_reached = duplicate
                    && self.duplicate_ack_count >= TCP_DUPLICATE_ACK_THRESHOLD
                    && self.first_unsacked_in_flight().is_some();
                if !head_lost && !dup_thresh_reached {
                    return None;
                }
                let high_rxt = self.send_unacknowledged;
                let mut lost = self.mark_sack_lost_segments(high_rxt, now_nanos);
                // If DupThresh duplicates arrived with fewer than DupThresh
                // SACKed segments above SND.UNA (for example, no SACK blocks
                // were carried), still declare SND.UNA lost for step (4.3).
                if self
                    .in_flight
                    .as_ref()
                    .and_then(TcpInFlightQueue::front)
                    .is_some_and(|segment| !segment.sacked && !segment.lost)
                {
                    lost = self.declare_first_unsacked_lost(now_nanos).or(lost);
                }
                let started = self.start_recovery(
                    TcpRecoveryPhase::Sack(TcpSackRecovery { high_rxt }),
                    now_nanos,
                );
                self.fast_retransmit_pending = true;
                Some(started).or(lost)
            }
        }
    }

    /// RFC 6675 section 4 `IsLost` predicate for the head segment
    /// (`SND.UNA`). Because SACKed counts above a segment decrease
    /// monotonically with sequence number, `SND.UNA` is lost whenever
    /// any segment in the scoreboard satisfies `IsLost`.
    fn is_head_sack_lost(&self) -> bool {
        if self.sacked_bytes == 0 {
            return false;
        }
        let Some(in_flight) = self.in_flight.as_ref() else {
            return false;
        };
        let Some(front) = in_flight.front() else {
            return false;
        };
        if front.sacked {
            return false;
        }
        let sacked_packets_above = in_flight.iter().filter(|segment| segment.sacked).count();
        self.is_sack_lost(sacked_packets_above, self.sacked_bytes)
    }

    fn is_sack_lost(&self, sacked_packets_above: usize, sacked_bytes_above: u32) -> bool {
        let smss = u32::try_from(self.peer_max_segment_size).unwrap_or(u32::MAX);
        is_sack_lost_threshold(sacked_packets_above, sacked_bytes_above, smss)
    }

    /// Scans the scoreboard in sequence order and declares lost every
    /// unsacked segment past `high_rxt` that satisfies RFC 6675 `IsLost`.
    /// Also resolves any earlier rule (3) speculative retransmission whose
    /// original is now proven lost, dropping its duplicate pipe charge.
    fn mark_sack_lost_segments(&mut self, high_rxt: u32, now_nanos: u64) -> Option<RecoveryAction> {
        if self.sacked_bytes == 0 {
            return None;
        }
        let smss = u32::try_from(self.peer_max_segment_size).unwrap_or(u32::MAX);
        let in_flight = self.in_flight.as_mut()?;
        let mut sacked_packets_above = in_flight.iter().filter(|segment| segment.sacked).count();
        let mut sacked_bytes_above = self.sacked_bytes;
        let mut last_action = None;
        for segment in in_flight.iter_mut() {
            if segment.sacked {
                sacked_packets_above -= 1;
                sacked_bytes_above -= segment.sequence_len;
                continue;
            }
            if !is_sack_lost_threshold(sacked_packets_above, sacked_bytes_above, smss) {
                break;
            }
            if segment.speculative_retransmit {
                segment.speculative_retransmit = false;
                self.speculative_retransmit_bytes -= segment.sequence_len;
                if !segment.delivered {
                    let lost = self.rate.mark_lost(segment.sequence_len);
                    last_action = Some(self.congestion.on_congestion_event(
                        CongestionEvent::PacketLost(LostPacket {
                            bytes: segment.sequence_len,
                            sent: segment.sent,
                            lost,
                            delivered: self.rate.delivered(),
                            has_selective_acks: self.peer_sack_permitted,
                            now_nanos,
                        }),
                    ));
                }
                continue;
            }
            if sequence_lt(segment.header.sequence, high_rxt) {
                continue;
            }
            if let Some(action) = Self::declare_lost(
                segment,
                &mut self.rate,
                &mut self.congestion,
                &mut self.lost_bytes,
                self.peer_sack_permitted,
                now_nanos,
            ) {
                last_action = Some(action);
            }
        }
        last_action
    }

    /// Declares lost the segment fast retransmit is about to resend.
    fn declare_first_unsacked_lost(&mut self, now_nanos: u64) -> Option<RecoveryAction> {
        let segment = self
            .in_flight
            .as_mut()?
            .iter_mut()
            .find(|segment| !segment.sacked)?;
        Self::declare_lost(
            segment,
            &mut self.rate,
            &mut self.congestion,
            &mut self.lost_bytes,
            self.peer_sack_permitted,
            now_nanos,
        )
    }

    /// Declares lost everything outstanding that was not delivered, as a
    /// retransmission timeout does (RFC 6298 section 5, RFC 5681's loss
    /// window).
    fn declare_outstanding_lost(&mut self, now_nanos: u64) {
        let Some(in_flight) = self.in_flight.as_mut() else {
            return;
        };
        for segment in in_flight.iter_mut() {
            let _ = Self::declare_lost(
                segment,
                &mut self.rate,
                &mut self.congestion,
                &mut self.lost_bytes,
                self.peer_sack_permitted,
                now_nanos,
            );
        }
    }

    /// Marks one unsacked segment lost for pipe accounting (`segment.lost`
    /// and `lost_bytes`), and counts it into `C.lost` and reports it unless
    /// it was already counted as delivered (such as a segment whose SACK
    /// was cleared on RTO for RFC 2018 reneging).
    fn declare_lost(
        segment: &mut TcpInFlightSegment,
        rate: &mut DeliveryRateSampler,
        congestion: &mut C,
        lost_bytes: &mut u32,
        has_selective_acks: bool,
        now_nanos: u64,
    ) -> Option<RecoveryAction> {
        if segment.sacked || segment.lost {
            return None;
        }
        segment.lost = true;
        *lost_bytes += segment.sequence_len;
        if segment.delivered {
            return None;
        }
        let lost = rate.mark_lost(segment.sequence_len);
        Some(
            congestion.on_congestion_event(CongestionEvent::PacketLost(LostPacket {
                bytes: segment.sequence_len,
                sent: segment.sent,
                lost,
                delivered: rate.delivered(),
                has_selective_acks,
                now_nanos,
            })),
        )
    }

    /// Opens a loss-recovery episode that lasts until everything sent so
    /// far is acknowledged.
    fn start_recovery(&mut self, phase: TcpRecoveryPhase, now_nanos: u64) -> RecoveryAction {
        let point = self.highest_sent_sequence();
        self.recovery = Some(TcpRecovery { point, phase });
        // RFC 6582 section 3.2 steps 2 and 4: fast retransmit and a
        // timeout both record the highest sequence transmitted.
        self.recover = Some(TcpRecover {
            sequence: point,
            after_timeout: phase == TcpRecoveryPhase::Timeout,
        });
        self.congestion
            .on_congestion_event(CongestionEvent::RecoveryStarted {
                trigger: phase.trigger(),
                outstanding_bytes: self.bytes_in_flight,
                bytes_in_flight: self.pipe_bytes(),
                now_nanos,
            })
    }

    /// The congestion controller's current window and pacing rate.
    fn congestion_state(&self) -> RecoveryAction {
        RecoveryAction {
            cwnd: self.congestion.congestion_window(),
            pacing_rate: self.congestion.pacing_rate(),
        }
    }

    /// Draft-ietf-ccwg-bbr's `CheckIfApplicationLimited`: nothing left
    /// to send, no lost data waiting to be resent, and room in the
    /// window means the connection is about to leave a gap in the pipe.
    /// Segments this socket has taken are on the wire, so there is no
    /// lower-layer queue (`C.pending_transmissions`) to wait for.
    fn check_if_application_limited(&mut self) {
        if !self.has_pending_transmit()
            && self.lost_bytes == 0
            && self.pmtu_retransmit_pending == 0
            && self.pipe_bytes() < self.congestion.congestion_window().bytes()
        {
            self.rate.mark_app_limited(self.pipe_bytes());
        }
    }

    /// Counts a transmission of `bytes` new sequence space into what is
    /// outstanding, snapshots the delivery state for it, and reports it
    /// to the congestion controller.
    fn note_packet_sent(&mut self, bytes: u32, now_nanos: u64) -> SendSnapshot {
        let in_flight_before = self.bytes_in_flight;
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(bytes);
        let pipe = self.pipe_bytes();
        let sent = self.rate.on_packet_sent(in_flight_before, pipe, now_nanos);
        self.congestion.on_packet_sent(PacketSent {
            bytes,
            bytes_in_flight: pipe,
            delivered: self.rate.delivered(),
            app_limited: sent.is_app_limited,
            now_nanos,
        });
        sent
    }

    /// Updates `cwnd_limited` after a transmission.
    fn note_cwnd_usage(&mut self) {
        let limited = self.pipe_bytes() >= self.congestion.congestion_window().bytes();
        let window_acknowledged = self
            .cwnd_usage_sequence
            .is_none_or(|sequence| sequence_leq(sequence, self.send_unacknowledged));
        if limited || window_acknowledged {
            self.cwnd_limited = limited;
            self.cwnd_usage_sequence = Some(self.send_next);
        }
    }

    /// Marks the segments `blocks` fully covers as selectively
    /// acknowledged, and says whether any was not marked before.
    fn apply_sack_blocks(&mut self, blocks: TcpSackBlocks) -> bool {
        let mut newly_sacked = false;
        for block in blocks.as_slice() {
            if !self.sack_block_in_send_range(*block) {
                continue;
            }
            let Some(in_flight) = self.in_flight.as_mut() else {
                return newly_sacked;
            };
            for segment in in_flight.iter_mut() {
                if sequence_leq(block.left_edge, segment.header.sequence)
                    && sequence_leq(segment_end(segment), block.right_edge)
                    && !segment.sacked
                {
                    newly_sacked = true;
                    segment.sacked = true;
                    if segment.pmtu_retransmit {
                        segment.pmtu_retransmit = false;
                        self.pmtu_retransmit_pending -= 1;
                    }
                    self.sacked_bytes += segment.sequence_len;
                    if segment.lost {
                        segment.lost = false;
                        self.lost_bytes -= segment.sequence_len;
                    }
                    if segment.speculative_retransmit {
                        segment.speculative_retransmit = false;
                        self.speculative_retransmit_bytes -= segment.sequence_len;
                    }
                }
            }
        }
        newly_sacked
    }

    fn sack_block_in_send_range(&self, block: TcpSackBlock) -> bool {
        sequence_lt(block.left_edge, block.right_edge)
            && sequence_lt(self.send_unacknowledged, block.left_edge)
            && sequence_leq(block.right_edge, self.send_next)
    }

    fn on_retransmission_timeout(&mut self) {
        self.duplicate_ack_count = 0;
        self.fast_retransmit_pending = false;
        if let Some(in_flight) = self.in_flight.as_mut() {
            for segment in in_flight.iter_mut() {
                segment.sacked = false;
                segment.speculative_retransmit = false;
            }
        }
        self.sacked_bytes = 0;
        self.speculative_retransmit_bytes = 0;
        // `tcp_timeout_mark_lost`: everything outstanding is about to be
        // declared lost, which the estimate would otherwise overlap.
        self.reno_left_network = TcpRenoLeftNetwork::default();
    }

    /// `C.inflight`, RFC 6675's pipe: what was sent and is still
    /// believed in the network. Outstanding data less what the peer
    /// selectively acknowledged, what was declared lost and not resent,
    /// plus any rule (3) speculative retransmissions whose originals are
    /// not yet proven lost, and, from a peer that sends no SACK, less
    /// what its duplicate ACKs reported delivered.
    ///
    /// The duplicate-ACK estimate is bounded against the losses known
    /// when each duplicate arrived, and losses declared after it may
    /// overlap it, so that last term saturates as Linux's
    /// `tcp_packets_in_flight` relies on `tcp_limit_reno_sacked` to.
    fn pipe_bytes(&self) -> u32 {
        (self.bytes_in_flight - self.sacked_bytes - self.lost_bytes)
            .saturating_add(self.speculative_retransmit_bytes)
            .saturating_sub(self.reno_left_network.bytes())
    }

    fn in_timeout_recovery(&self) -> bool {
        self.recovery
            .is_some_and(|recovery| recovery.phase == TcpRecoveryPhase::Timeout)
    }

    fn in_sack_recovery(&self) -> bool {
        self.recovery
            .is_some_and(|recovery| matches!(recovery.phase, TcpRecoveryPhase::Sack(_)))
    }

    /// The round trip the retransmission timer learns from an
    /// acknowledgement of `acknowledgement`: the timestamp echo when the
    /// peer sent one, else the send time of the last segment it covers,
    /// else zero (no sample).
    ///
    /// An acknowledgement that covers a retransmitted segment gives no
    /// send-time sample at all (RFC 6298 section 3, Karn's algorithm).
    /// It may answer the retransmission rather than the original, and
    /// the segments it covers past that one were waiting at the peer for
    /// the hole to fill, so their send times measure the repair, not the
    /// path. Linux skips the sample on the same condition
    /// (`FLAG_RETRANS_DATA_ACKED` in `tcp_clean_rtx_queue`).
    fn ack_rtt_nanos(
        &self,
        acknowledgement: u32,
        now_nanos: u64,
        timestamp: Option<TcpTimestampOption>,
    ) -> u64 {
        let mut rtt_nanos = 0;
        if let Some(in_flight) = self.in_flight.as_ref() {
            for segment in in_flight.iter() {
                if !sequence_leq(segment_end(segment), acknowledgement) {
                    break;
                }
                if segment.retransmissions != 0 {
                    rtt_nanos = 0;
                    break;
                }
                rtt_nanos = now_nanos.saturating_sub(segment.sent_at_nanos());
            }
        }
        timestamp_rtt_nanos(now_nanos, timestamp).unwrap_or(rtt_nanos)
    }

    /// Anchors the receive window on the sequence number the peer's SYN
    /// established. Called once per connection, before any data: from
    /// here on the window's right edge only ever moves right.
    fn set_receive_base(&mut self, receive_next: u32) {
        self.receive_next = receive_next;
        self.receive_window_right_edge = receive_next;
        self.refresh_advertised_window();
    }

    /// Recomputes the advertised window from the free receive space,
    /// without ever moving the window's right edge left.
    ///
    /// Free space alone is not a window. Out-of-order data buffered
    /// behind a hole consumes space without advancing `receive_next`, so
    /// a free-space window retracts the edge the peer was already told
    /// about, and `receive_sequence_acceptable` then refuses segments
    /// the peer sent legally - including, once the retraction reaches
    /// `receive_next`, the retransmission that would fill the hole,
    /// which a reader holding an empty in-order queue can never unblock
    /// by draining. RFC 9293 3.8.6.2.1 forbids the retraction, and the
    /// receiver is free to drop what it has no room for and let the peer
    /// resend it (#166).
    fn refresh_advertised_window(&mut self) {
        let free = receive_window_size(self.receive_buffered_bytes(), self.local_window_scale);
        // What is still open at the edge the peer was last told about,
        // in the scaled units the header carries: comparing there and
        // not in bytes keeps this rule from firing on the truncation
        // `receive_window_size` already does. In-order data advances
        // `receive_next` by exactly what it buffers, so the two agree
        // and the window is the free space; out-of-order data does not,
        // and the edge holds.
        self.advertised_window = if sequence_lt(self.receive_next, self.receive_window_right_edge) {
            let open = self
                .receive_window_right_edge
                .wrapping_sub(self.receive_next)
                >> self.local_window_scale;
            free.max(u16::try_from(open).unwrap_or(u16::MAX))
        } else {
            free
        };
        self.receive_window_right_edge = self
            .receive_next
            .wrapping_add(u32::from(self.advertised_window) << self.local_window_scale);
    }

    /// Everything the receive path is holding for this socket: the
    /// in-order bytes a reader has not taken, and the out-of-order
    /// bytes waiting on the gap in front of them.
    pub fn receive_buffered_bytes(&self) -> usize {
        self.receive_queued_bytes
            .checked_add(self.out_of_order_queued_bytes)
            .expect("TCP receive buffered byte count overflowed")
    }

    fn receive_queue_is_empty(&self) -> bool {
        self.receive_queue
            .as_ref()
            .is_none_or(TcpReceiveQueue::is_empty)
    }

    fn receive_queue_is_full(&self) -> bool {
        self.receive_queue
            .as_ref()
            .is_some_and(TcpReceiveQueue::is_full)
    }

    fn receive_queue_mut(&mut self) -> &mut TcpReceiveQueue {
        self.receive_queue.get_or_insert_with(TcpReceiveQueue::new)
    }

    fn out_of_order_mut(&mut self) -> &mut TcpOutOfOrderQueue {
        self.out_of_order
            .get_or_insert_with(TcpOutOfOrderQueue::new)
    }

    fn transmit_queue_is_empty(&self) -> bool {
        self.transmit_queue
            .as_ref()
            .is_none_or(TcpTransmitQueue::is_empty)
    }

    fn transmit_queue_mut(&mut self) -> &mut TcpTransmitQueue {
        self.transmit_queue
            .get_or_insert_with(TcpTransmitQueue::new)
    }

    fn in_flight_mut(&mut self) -> &mut TcpInFlightQueue {
        self.in_flight.get_or_insert_with(TcpInFlightQueue::new)
    }

    fn push_receive_payload(&mut self, payload: Bytes) -> Result<(), ()> {
        if payload.is_empty() {
            return Ok(());
        }

        // Coalesce small consecutive segments into the back of the
        // receive queue's BytesMut. This `extend_from_slice` is the
        // only copy in the receive path now: large segments and
        // out-of-order fragments are pushed as Bytes via
        // `push_receive_segment_owned` without re-copying.
        if let Some(queue) = self.receive_queue.as_mut()
            && let Some(back) = queue.back_mut()
            && back.len().saturating_add(payload.len()) <= TCP_RECEIVE_COALESCE_BYTES
        {
            back.extend_from_slice(payload.as_ref());
            self.receive_queued_bytes = self
                .receive_queued_bytes
                .checked_add(payload.len())
                .expect("TCP receive queued byte count overflowed");
            return Ok(());
        }

        self.push_receive_segment_owned(payload).map_err(|_| ())
    }

    /// Push an owning `Bytes` into the receive queue without
    /// re-copying when possible. The current queue type is
    /// `BytesMut`; we recover ownership via `try_into_mut` (succeeds
    /// when the payload's Arc refcount is 1 — the typical case for
    /// virtio zero-copy buffers) and fall back to a one-shot
    /// `BytesMut::from(slice)` only on shared payloads. Once the
    /// queue stores `Bytes` directly this becomes pure zero-copy.
    fn push_receive_segment_owned(&mut self, bytes: Bytes) -> Result<(), Bytes> {
        let len = bytes.len();
        let buffer = bytes
            .try_into_mut()
            .unwrap_or_else(|shared| BytesMut::from(shared.as_ref()));
        self.receive_queue_mut()
            .push_back(buffer)
            .map_err(|buffer| buffer.freeze())?;
        self.receive_queued_bytes = self
            .receive_queued_bytes
            .checked_add(len)
            .expect("TCP receive queued byte count overflowed");
        Ok(())
    }

    fn push_front_receive_segment(&mut self, bytes: BytesMut) {
        let len = bytes.len();
        self.receive_queue_mut()
            .push_front(bytes)
            .unwrap_or_else(|_| panic!("TCP receive queue lost capacity while splitting"));
        self.receive_queued_bytes = self
            .receive_queued_bytes
            .checked_add(len)
            .expect("TCP receive queued byte count overflowed");
    }

    fn pop_receive_segment(&mut self) -> Option<BytesMut> {
        let bytes = self.receive_queue.as_mut()?.pop_front()?;
        assert!(
            self.receive_queued_bytes >= bytes.len(),
            "TCP receive queued byte count is corrupt"
        );
        self.receive_queued_bytes -= bytes.len();
        Some(bytes)
    }

    /// Counts a segment whose whole payload lies at or below
    /// `receive_next` as a retransmission by the peer. Two paths see
    /// one: the acceptability check refuses a segment that is entirely
    /// old, and `receive_payload` catches the same shape when the
    /// window check let it through by its end edge.
    fn record_old_payload(&mut self, sequence: u32, payload_len: usize) {
        let payload_len = u32::try_from(payload_len).unwrap_or(u32::MAX);
        if payload_len == 0 {
            return;
        }
        if sequence_leq(sequence.wrapping_add(payload_len), self.receive_next) {
            self.receive_counters.peer_retransmits_received = self
                .receive_counters
                .peer_retransmits_received
                .saturating_add(1);
        }
    }

    fn receive_payload(
        &mut self,
        sequence: u32,
        payload: Bytes,
        now_nanos: u64,
    ) -> Result<bool, ()> {
        let payload_len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let payload_end = sequence.wrapping_add(payload_len);
        if sequence_leq(payload_end, self.receive_next) {
            // Data the peer already had acknowledged. It resent it
            // because it believes something was lost, so answer every
            // copy rather than one per batch.
            self.record_old_payload(sequence, payload.len());
            self.request_duplicate_ack();
            return Ok(false);
        }

        if sequence_lt(sequence, self.receive_next) {
            let trim = usize::try_from(self.receive_next.wrapping_sub(sequence))
                .expect("TCP receive overlap trim does not fit usize");
            return self.receive_payload(self.receive_next, payload.slice(trim..), now_nanos);
        }

        if sequence == self.receive_next {
            return self.push_contiguous_payload(payload, now_nanos);
        }

        self.insert_out_of_order_payload(sequence, payload)?;
        self.refresh_advertised_window();
        self.request_duplicate_ack();
        Ok(false)
    }

    fn push_contiguous_payload(&mut self, payload: Bytes, now_nanos: u64) -> Result<bool, ()> {
        let payload_len = payload.len();
        self.push_receive_payload(payload)?;
        self.receive_next = self
            .receive_next
            .wrapping_add(u32::try_from(payload_len).unwrap_or(u32::MAX));
        let drained_segments = self.drain_contiguous_out_of_order();
        self.refresh_advertised_window();
        // Duplicate acknowledgements owed for a hole all carry the old
        // `receive_next`. Once it advances they would repeat the new one
        // and read to the peer as a loss report for data it has not lost,
        // so the advance settles them to the single immediate
        // acknowledgement of RFC 5681 §4.2.
        let settles_duplicates = payload_len != 0 && self.pending_acks > 1;
        if drained_segments == 0 && !settles_duplicates {
            self.note_inbound_payload(now_nanos);
        } else {
            self.pending_acks = 0;
            self.request_ack();
        }
        Ok(payload_len != 0 || drained_segments != 0)
    }

    fn drain_contiguous_out_of_order(&mut self) -> usize {
        let mut drained = 0;
        loop {
            let remove_stale = {
                let Some(out_of_order) = self.out_of_order.as_ref() else {
                    return drained;
                };
                let Some(segment) = out_of_order.first() else {
                    return drained;
                };
                let segment_end = segment_end_from_parts(segment.sequence, segment.payload.len());
                if sequence_lt(self.receive_next, segment.sequence) {
                    return drained;
                }
                if !sequence_leq(segment_end, self.receive_next) && self.receive_queue_is_full() {
                    return drained;
                }
                sequence_leq(segment_end, self.receive_next)
            };

            if remove_stale {
                let stale = self
                    .out_of_order
                    .as_mut()
                    .expect("TCP out-of-order queue disappeared during stale removal")
                    .remove(0);
                self.out_of_order_queued_bytes = self
                    .out_of_order_queued_bytes
                    .checked_sub(stale.payload.len())
                    .expect("TCP out-of-order byte count underflowed");
                continue;
            }

            let mut segment = self
                .out_of_order
                .as_mut()
                .expect("TCP out-of-order queue disappeared during drain")
                .remove(0);
            self.out_of_order_queued_bytes = self
                .out_of_order_queued_bytes
                .checked_sub(segment.payload.len())
                .expect("TCP out-of-order byte count underflowed");
            if sequence_lt(segment.sequence, self.receive_next) {
                let trim = usize::try_from(self.receive_next.wrapping_sub(segment.sequence))
                    .expect("TCP out-of-order overlap trim does not fit usize");
                let _ = segment.payload.split_to(trim);
                segment.sequence = self.receive_next;
            }
            let len = segment.payload.len();
            self.push_receive_payload(segment.payload.freeze())
                .unwrap_or_else(|_| panic!("TCP receive queue reported full after capacity check"));
            self.receive_next = self
                .receive_next
                .wrapping_add(u32::try_from(len).unwrap_or(u32::MAX));
            drained += 1;
        }
    }

    fn note_receive_fin(&mut self, sequence: u32, payload_len: usize, now_nanos: u64) -> bool {
        let fin_sequence = segment_end_from_parts(sequence, payload_len);
        if sequence_lt(fin_sequence, self.receive_next) {
            self.request_ack();
            return false;
        }
        self.receive_fin_sequence = Some(fin_sequence);
        if self.consume_pending_receive_fin(now_nanos) {
            return true;
        }
        if self.receive_fin_sequence.is_some() {
            self.request_ack();
        }
        false
    }

    fn consume_pending_receive_fin(&mut self, now_nanos: u64) -> bool {
        if self.receive_fin_sequence != Some(self.receive_next) {
            return false;
        }
        self.receive_fin_sequence = None;
        self.receive_next = self.receive_next.wrapping_add(1);
        match self.state {
            TcpState::Established => {
                self.set_state(TcpState::CloseWait, TcpStateChangeReason::PeerFin);
            }
            TcpState::FinWait1 => {
                self.set_state(TcpState::Closing, TcpStateChangeReason::PeerFin);
            }
            TcpState::FinWait2 => self.enter_time_wait(now_nanos),
            _ => {}
        }
        self.request_ack();
        true
    }

    fn insert_out_of_order_payload(&mut self, sequence: u32, payload: Bytes) -> Result<(), ()> {
        let end = segment_end_from_parts(sequence, payload.len());
        let mut cursor_sequence = sequence;
        let mut cursor_offset = 0;
        let mut fragments =
            HeapVec::<(u32, usize, usize), { MAX_TCP_OUT_OF_ORDER_SEGMENTS + 1 }>::new();
        let mut overlapping_index = None;

        if let Some(out_of_order) = self.out_of_order.as_ref() {
            for (index, existing) in out_of_order.iter().enumerate() {
                let existing_end =
                    segment_end_from_parts(existing.sequence, existing.payload.len());
                if sequence_leq(existing_end, cursor_sequence) {
                    continue;
                }
                if sequence_leq(end, existing.sequence) {
                    break;
                }
                overlapping_index = Some(index);
                if sequence_lt(cursor_sequence, existing.sequence) {
                    let fragment_len =
                        usize::try_from(existing.sequence.wrapping_sub(cursor_sequence))
                            .expect("TCP out-of-order fragment length does not fit usize");
                    fragments
                        .push((cursor_sequence, cursor_offset, cursor_offset + fragment_len))
                        .map_err(|_| ())?;
                }
                if sequence_leq(end, existing_end) {
                    cursor_sequence = end;
                    cursor_offset = payload.len();
                    break;
                }
                let skip = usize::try_from(existing_end.wrapping_sub(cursor_sequence))
                    .expect("TCP out-of-order overlap length does not fit usize");
                cursor_sequence = existing_end;
                cursor_offset += skip;
            }
        }

        if sequence_lt(cursor_sequence, end) {
            fragments
                .push((cursor_sequence, cursor_offset, payload.len()))
                .map_err(|_| ())?;
        }

        if fragments.is_empty() {
            // A duplicate of already-queued out-of-order data still triggers
            // an ACK whose first SACK block must name the contiguous block
            // containing the segment (RFC 2018 §4).
            if let Some(index) = overlapping_index {
                let out_of_order = self.out_of_order_mut();
                let recency = out_of_order.next_recency();
                out_of_order[index].recency = recency;
            }
            return Ok(());
        }

        for (fragment_sequence, start, end) in fragments {
            self.insert_out_of_order_fragment(fragment_sequence, payload.slice(start..end))?;
        }
        Ok(())
    }

    fn insert_out_of_order_fragment(&mut self, sequence: u32, payload: Bytes) -> Result<(), ()> {
        if payload.is_empty() {
            return Ok(());
        }
        let len = payload.len();
        let end = segment_end_from_parts(sequence, len);
        let out_of_order = self.out_of_order_mut();

        let insert_index = out_of_order
            .iter()
            .position(|existing| sequence_lt(sequence, existing.sequence))
            .unwrap_or(out_of_order.len());

        let touches_left = insert_index != 0
            && segment_end_from_parts(
                out_of_order[insert_index - 1].sequence,
                out_of_order[insert_index - 1].payload.len(),
            ) == sequence;
        let touches_right =
            insert_index < out_of_order.len() && out_of_order[insert_index].sequence == end;

        match (touches_left, touches_right) {
            (true, true) => {
                let right = out_of_order.remove(insert_index);
                let recency = out_of_order.next_recency();
                let left = &mut out_of_order[insert_index - 1];
                left.payload.reserve(len + right.payload.len());
                left.payload.extend_from_slice(payload.as_ref());
                left.payload.extend_from_slice(right.payload.as_ref());
                left.recency = recency;
            }
            (true, false) => {
                let recency = out_of_order.next_recency();
                let left = &mut out_of_order[insert_index - 1];
                left.payload.extend_from_slice(payload.as_ref());
                left.recency = recency;
            }
            (false, true) => {
                let recency = out_of_order.next_recency();
                let right = &mut out_of_order[insert_index];
                let mut merged = BytesMut::with_capacity(len + right.payload.len());
                merged.extend_from_slice(payload.as_ref());
                merged.extend_from_slice(right.payload.as_ref());
                right.sequence = sequence;
                right.payload = merged;
                right.recency = recency;
            }
            (false, false) => {
                if out_of_order.len() == MAX_TCP_OUT_OF_ORDER_SEGMENTS {
                    return Err(());
                }
                // Take the bytes out of the frame they arrived in, exactly as
                // `push_receive_segment_owned` does on the contiguous path:
                // `try_into_mut` keeps a buffer this socket already owns, and a
                // slice of a driver frame — which is what every fragment here is
                // — is copied instead of parking the driver's receive buffer for
                // as long as the hole lasts.
                let payload = payload
                    .try_into_mut()
                    .unwrap_or_else(|shared| BytesMut::from(shared.as_ref()));
                let recency = out_of_order.next_recency();
                let segment = TcpOutOfOrderSegment {
                    sequence,
                    payload,
                    recency,
                };
                out_of_order
                    .push(segment)
                    .unwrap_or_else(|_| panic!("TCP out-of-order queue overflowed after check"));
                let mut index = out_of_order.len() - 1;
                while index > insert_index {
                    out_of_order.swap(index, index - 1);
                    index -= 1;
                }
            }
        }

        self.out_of_order_queued_bytes = self
            .out_of_order_queued_bytes
            .checked_add(len)
            .expect("TCP out-of-order byte count overflowed");
        Ok(())
    }

    fn note_inbound_payload(&mut self, now_nanos: u64) {
        self.unacked_receive_segments = self.unacked_receive_segments.saturating_add(1);
        let quickack = self.quickack_segments_remaining != 0;
        self.quickack_segments_remaining = self.quickack_segments_remaining.saturating_sub(1);
        if quickack || self.unacked_receive_segments >= TCP_DELAYED_ACK_SEGMENTS {
            self.request_ack();
        } else if self.delayed_ack_deadline_nanos.is_none() {
            self.delayed_ack_deadline_nanos = Some(now_nanos.saturating_add(TCP_DELAYED_ACK_NANOS));
        }
    }

    pub(crate) fn record_peer_options(&mut self, packet: TcpPacket<'_>) {
        if let Some(mss) = packet.options.maximum_segment_size() {
            self.peer_max_segment_size = usize::from(mss).clamp(1, TCP_RECEIVE_SEGMENT_BYTES);
        }
        if let Some(shift) = packet.options.window_scale() {
            self.peer_window_scale = shift.min(TCP_MAX_WINDOW_SCALE);
        }
        // RFC 7323: window scaling is in effect only when both SYNs carry
        // the option; we always offer it, so the peer's SYN decides.
        self.local_window_scale = if packet.options.window_scale().is_some() {
            TCP_LOCAL_WINDOW_SCALE
        } else {
            0
        };
        self.refresh_advertised_window();
        // RFC 7323 §2.2: the window field in a SYN or SYN-ACK is never
        // scaled, even though that segment is what carries the option.
        self.peer_receive_window = u32::from(packet.window_size);
        self.max_peer_receive_window = self.peer_receive_window;
        self.peer_sack_permitted = packet.options.sack_permitted();
        self.record_peer_timestamp(packet.options.timestamp());
    }

    fn record_peer_timestamp(&mut self, timestamp: Option<TcpTimestampOption>) {
        if let Some(timestamp) = timestamp {
            self.peer_timestamp = Some(timestamp);
        }
    }

    fn update_peer_receive_window(&mut self, window_size: u16) {
        self.peer_receive_window = self.scaled_peer_receive_window(window_size);
        self.max_peer_receive_window = self.max_peer_receive_window.max(self.peer_receive_window);
    }

    fn scaled_peer_receive_window(&self, window_size: u16) -> u32 {
        u32::from(window_size) << self.peer_window_scale
    }

    fn duplicate_ack_eligible(&self, packet: TcpPacket<'_>) -> bool {
        packet.acknowledgement == self.send_unacknowledged
            && packet.payload.is_empty()
            && !packet.flags.contains(TcpFlags::SYN)
            && !packet.flags.contains(TcpFlags::FIN)
            && !packet.flags.contains(TcpFlags::RST)
            && self.scaled_peer_receive_window(packet.window_size) == self.peer_receive_window
    }

    /// What may be sent now: the congestion window bounds the pipe
    /// (RFC 6675 section 5, step 4.3's `cwnd - pipe`), and the peer's
    /// window bounds the sequence space outstanding.
    fn available_send_window(&self) -> usize {
        let congestion_window = self
            .congestion
            .congestion_window()
            .bytes()
            .saturating_sub(self.pipe_bytes());
        let receive_window = self
            .peer_receive_window
            .saturating_sub(self.bytes_in_flight);
        congestion_window.min(receive_window) as usize
    }

    /// Charges the pacing budget for `bytes` just sent. `segment` is the
    /// payload of a full segment on this path, which sizes the burst
    /// allowance.
    fn charge_pacing(&mut self, bytes: u32, segment: usize, now_nanos: u64) {
        self.pacing = self.congestion.pacing_rate().map(|rate| {
            let (paid_until_nanos, burst_end_nanos) = match self.pacing {
                Some(pacing) if now_nanos < pacing.paid_until_nanos => {
                    (pacing.paid_until_nanos, pacing.burst_end_nanos)
                }
                _ => (
                    now_nanos,
                    now_nanos.saturating_add(pacing_burst_allowance_nanos(segment, rate)),
                ),
            };
            TcpPacingBudget {
                paid_until_nanos: paid_until_nanos
                    .saturating_add(pacing_interval_nanos(bytes, rate)),
                burst_end_nanos,
            }
        });
    }

    fn timestamped_options(&self, now_nanos: u64) -> TcpHeaderOptions {
        let Some(peer_timestamp) = self.peer_timestamp else {
            return TcpHeaderOptions::empty();
        };
        TcpHeaderOptions::empty().with_timestamp(TcpTimestampOption {
            value: timestamp_value(now_nanos),
            echo_reply: peer_timestamp.value,
        })
    }

    /// Records one acknowledgement leaving the socket. Every outgoing
    /// header carries `receive_next` and `advertised_window`, so the
    /// snapshot is taken here rather than at each of the three places a
    /// header is built.
    ///
    /// The frame acknowledges everything received so far whether or not
    /// it is a pure ACK — a data segment or a FIN discharges the
    /// delayed-ACK bookkeeping exactly the same way.
    fn note_ack_emitted(&mut self) {
        self.pending_acks = self.pending_acks.saturating_sub(1);
        self.delayed_ack_deadline_nanos = None;
        self.unacked_receive_segments = 0;
        self.last_ack_sent = Some(TcpAckSnapshot {
            acknowledgement: self.receive_next,
            window_bytes: self.local_receive_window_bytes(),
        });
    }

    fn request_ack(&mut self) {
        self.pending_acks = self.pending_acks.max(1);
        self.delayed_ack_deadline_nanos = None;
        self.unacked_receive_segments = 0;
        self.pending_window_update_bytes = 0;
    }

    /// Queues one more acknowledgement on top of whatever is already
    /// owed, for a segment that could not advance the receive sequence.
    ///
    /// The peer counts these: three repetitions of the same
    /// acknowledgement are what tell it to retransmit the hole without
    /// waiting for its timer, and a receiver with no SACK to offer —
    /// which is every peer that did not negotiate it — has no other way
    /// to say so.
    fn request_duplicate_ack(&mut self) {
        self.receive_counters.duplicate_acks_requested = self
            .receive_counters
            .duplicate_acks_requested
            .saturating_add(1);
        self.pending_acks = self.pending_acks.saturating_add(1).min(TCP_MAX_QUEUED_ACKS);
        self.delayed_ack_deadline_nanos = None;
        self.unacked_receive_segments = 0;
        self.pending_window_update_bytes = 0;
    }

    fn has_persist_pending_data(&self) -> bool {
        if !matches!(
            self.state,
            TcpState::Established | TcpState::CloseWait | TcpState::FinWait1 | TcpState::LastAck
        ) {
            return false;
        }
        !self.transmit_queue_is_empty()
            || (matches!(self.state, TcpState::FinWait1 | TcpState::LastAck) && !self.fin_queued)
    }

    /// Whether the socket holds bytes, or a FIN, that
    /// [`TcpSocket::take_transmit_segment`] could still put on the wire.
    ///
    /// Taking a segment moves it into flight, so a caller that has to
    /// secure somewhere to send it first asks this before taking: a
    /// `false` answer means a take cannot produce a segment.
    pub fn has_pending_transmit(&self) -> bool {
        self.has_persist_pending_data()
    }

    fn arm_persist_timer_if_needed(&mut self, now_nanos: u64) {
        if self.peer_receive_window != 0 || !self.has_persist_pending_data() {
            self.persist_timer = None;
            return;
        }
        if self.persist_timer.is_none() {
            self.persist_timer = Some(TcpPersistTimer::new(now_nanos, self.retransmission_timer));
        }
    }

    fn pending_persist_probe(&self, now_nanos: u64) -> Option<TcpPersistProbe> {
        if self.peer_receive_window != 0 {
            return None;
        }
        let timer = self.persist_timer?;
        if now_nanos < timer.deadline_nanos() {
            return None;
        }
        if !self.transmit_queue_is_empty() {
            return Some(TcpPersistProbe {
                sequence: self.send_next,
                sequence_len: 1,
                fin: false,
            });
        }
        (matches!(self.state, TcpState::FinWait1 | TcpState::LastAck) && !self.fin_queued)
            .then_some(TcpPersistProbe {
                sequence: self.send_next,
                sequence_len: 1,
                fin: true,
            })
    }

    fn mark_persist_probe_queued(&mut self, probe: TcpPersistProbe, now_nanos: u64) {
        self.persist_probe = Some(probe);
        self.persist_timer
            .get_or_insert_with(|| TcpPersistTimer::new(now_nanos, self.retransmission_timer))
            .note_probe_sent(now_nanos, self.retransmission_timer);
    }

    fn enter_time_wait(&mut self, now_nanos: u64) {
        self.set_state(TcpState::TimeWait, TcpStateChangeReason::PeerFin);
        self.time_wait_deadline_nanos = Some(now_nanos.saturating_add(TCP_TIME_WAIT_NANOS));
    }

    fn should_advertise_window_update(&mut self, previous_window: u16) -> bool {
        if self.advertised_window <= previous_window {
            return false;
        }
        if previous_window == 0 {
            return true;
        }
        // The advertised window field counts scaled units; accumulate the
        // delta in bytes so the update threshold means the same thing with
        // and without a negotiated window scale.
        let delta_bytes =
            u32::from(self.advertised_window - previous_window) << self.local_window_scale;
        self.pending_window_update_bytes =
            self.pending_window_update_bytes.saturating_add(delta_bytes);
        self.pending_window_update_bytes >= u32::from(TCP_WINDOW_UPDATE_BYTES)
    }
}

fn out_of_order_range(segment: &TcpOutOfOrderSegment) -> TcpSequenceRange {
    TcpSequenceRange {
        start: segment.sequence,
        end: segment_end_from_parts(segment.sequence, segment.payload.len()),
    }
}

fn receive_window_size(queued_bytes: usize, scale: u8) -> u16 {
    let bytes = TCP_RECEIVE_BYTES.saturating_sub(queued_bytes);
    (bytes >> scale).min(u16::MAX as usize) as u16
}

fn syn_header_options(now_nanos: u64, echo_reply: Option<u32>) -> TcpHeaderOptions {
    TcpHeaderOptions::empty()
        .with_maximum_segment_size(TCP_RECEIVE_SEGMENT_BYTES as u16)
        .with_window_scale(TCP_LOCAL_WINDOW_SCALE)
        .with_sack_permitted()
        .with_timestamp(TcpTimestampOption {
            value: timestamp_value(now_nanos),
            echo_reply: echo_reply.unwrap_or(0),
        })
}

fn segment_end(segment: &TcpInFlightSegment) -> u32 {
    segment.header.sequence.wrapping_add(segment.sequence_len)
}

/// RFC 6675 section 4 `IsLost`: at least `DupThresh` SACKed segments or
/// more than `(DupThresh - 1) * SMSS` SACKed bytes lie above the segment.
fn is_sack_lost_threshold(sacked_packets_above: usize, sacked_bytes_above: u32, smss: u32) -> bool {
    sacked_packets_above >= usize::from(TCP_DUPLICATE_ACK_THRESHOLD)
        || sacked_bytes_above > u32::from(TCP_DUPLICATE_ACK_THRESHOLD - 1).saturating_mul(smss)
}

fn segment_end_from_parts(sequence: u32, len: usize) -> u32 {
    sequence.wrapping_add(u32::try_from(len).unwrap_or(u32::MAX))
}

fn receive_sequence_len(packet: TcpPacket<'_>) -> u32 {
    u32::try_from(packet.payload.len())
        .unwrap_or(u32::MAX)
        .saturating_add(u32::from(packet.flags.contains(TcpFlags::FIN)))
}

pub(crate) fn sequence_leq(lhs: u32, rhs: u32) -> bool {
    lhs == rhs || (rhs.wrapping_sub(lhs) as i32) >= 0
}

pub(crate) fn sequence_lt(lhs: u32, rhs: u32) -> bool {
    lhs != rhs && sequence_leq(lhs, rhs)
}

fn timestamp_value(now_nanos: u64) -> u32 {
    (now_nanos / 1_000_000) as u32
}

fn timestamp_echo_rtt_nanos(now_nanos: u64, timestamp: TcpTimestampOption) -> u64 {
    u64::from(timestamp_value(now_nanos).wrapping_sub(timestamp.echo_reply)) * 1_000_000
}

/// The round trip a timestamp echo measures, if the peer echoed one.
///
/// The timestamp option's clock ticks in milliseconds, so an echo that
/// comes back inside the same tick resolves to zero. Zero is not a
/// round-trip time, it is "shorter than this clock can say", and it must
/// not replace a send-time measurement, which has nanosecond resolution:
/// a path fast enough to answer inside a millisecond would otherwise
/// report no round trip at all and leave every consumer of the sample —
/// the retransmission timer and the congestion controller's minimum-RTT
/// estimate — with nothing to work from.
fn timestamp_rtt_nanos(now_nanos: u64, timestamp: Option<TcpTimestampOption>) -> Option<u64> {
    timestamp
        .filter(|timestamp| timestamp.echo_reply != 0)
        .map(|timestamp| timestamp_echo_rtt_nanos(now_nanos, timestamp))
        .filter(|rtt_nanos| *rtt_nanos != 0)
}

fn pacing_interval_nanos(bytes: u32, rate: crate::PacingRate) -> u64 {
    ((u64::from(bytes) * 1_000_000_000) / rate.bytes_per_second()).max(1)
}

/// Longest stretch of line time one pass may send ahead of the pacing
/// rate: one millisecond, the quantum Linux sizes a TSO burst to
/// (`sk_pacing_rate >> sk_pacing_shift`, with `sk_pacing_shift` 10, in
/// `tcp_tso_autosize`).
const TCP_PACING_BURST_NANOS: u64 = 1_000_000;

/// Segments a burst may never be smaller than: `tcp_min_tso_segs` in
/// Linux's `tcp_tso_autosize`, so a low rate still sends in pairs.
const TCP_PACING_MIN_BURST_SEGMENTS: u32 = 2;

/// How far ahead of the pacing rate a socket may send: a millisecond
/// of line time, but never less than two segments' worth.
fn pacing_burst_allowance_nanos(segment: usize, rate: crate::PacingRate) -> u64 {
    let minimum_bytes = u32::try_from(segment)
        .unwrap_or(u32::MAX)
        .saturating_mul(TCP_PACING_MIN_BURST_SEGMENTS);
    TCP_PACING_BURST_NANOS.max(pacing_interval_nanos(minimum_bytes, rate))
}

/// A socket's pacing budget: what the rate has been charged for.
///
/// Sending `n` bytes at rate `r` pays for `n / r` of line time, so
/// `paid_until_nanos` is the instant the bytes sent so far would have
/// finished leaving at the rate. A burst starts only once everything
/// sent has been paid for (`now >= paid_until_nanos`, so idle time
/// banks no credit) and runs while `paid_until_nanos` is below
/// `burst_end_nanos`, one burst allowance past the instant it started.
/// The socket then waits for the debt to drain before the next burst,
/// so a pass emits a burst rather than a segment, and the bytes sent
/// by any instant exceed rate times time by at most one allowance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpPacingBudget {
    paid_until_nanos: u64,
    burst_end_nanos: u64,
}

impl TcpPacingBudget {
    fn is_open(self, now_nanos: u64) -> bool {
        now_nanos >= self.paid_until_nanos || self.paid_until_nanos < self.burst_end_nanos
    }

    /// The instant a socket that has used its burst may send again.
    fn drained_at_nanos(self) -> u64 {
        self.paid_until_nanos
    }
}

fn min_deadline(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BbrV3, CongestionWindow, Ipv4Address, NewReno, PacingRate, TcpOptions, TcpSackBlock,
        TcpSackBlocks, TransportChecksum,
    };

    /// Test fixture that derives the owning `Bytes` payload from a
    /// `TcpPacket`'s borrowed `&[u8]` view via
    /// `Bytes::copy_from_slice` and forwards to `on_segment`.
    /// Production callers already hold the parent frame as `Bytes`
    /// and slice into it directly without this copy.
    fn deliver_segment<C: CongestionControl>(
        socket: &mut TcpSocket<C>,
        packet: TcpPacket<'_>,
        now_nanos: u64,
    ) -> TcpSegmentOutcome {
        let payload = Bytes::copy_from_slice(packet.payload);
        socket.on_segment(packet, payload, now_nanos)
    }

    #[derive(Clone, Debug)]
    struct FixedPacing {
        cwnd: CongestionWindow,
        pacing_rate: Option<PacingRate>,
    }

    impl FixedPacing {
        const fn new(cwnd: CongestionWindow, pacing_rate: Option<PacingRate>) -> Self {
            Self { cwnd, pacing_rate }
        }
    }

    impl CongestionControl for FixedPacing {
        fn algorithm_name(&self) -> &'static str {
            "fixed-pacing-test"
        }

        fn on_packet_sent(&mut self, _packet: PacketSent) {}

        fn on_ack(&mut self, _sample: AckSample) -> RecoveryAction {
            RecoveryAction {
                cwnd: self.cwnd,
                pacing_rate: self.pacing_rate,
            }
        }

        fn on_congestion_event(&mut self, _event: CongestionEvent) -> RecoveryAction {
            RecoveryAction {
                cwnd: self.cwnd,
                pacing_rate: self.pacing_rate,
            }
        }

        fn congestion_window(&self) -> CongestionWindow {
            self.cwnd
        }

        fn pacing_rate(&self) -> Option<PacingRate> {
            self.pacing_rate
        }

        fn limits_delivery(&self) -> bool {
            false
        }
    }

    /// A send record for an in-flight segment a test builds by hand.
    fn test_send_snapshot(send_time_nanos: u64) -> SendSnapshot {
        SendSnapshot {
            delivered: 0,
            delivered_time_nanos: send_time_nanos,
            first_send_time_nanos: send_time_nanos,
            send_time_nanos,
            lost: 0,
            tx_in_flight: 1,
            is_app_limited: false,
        }
    }

    fn endpoint(port: u16) -> TcpEndpoint {
        TcpEndpoint {
            address: IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 1])),
            port,
        }
    }

    fn peer(port: u16) -> TcpEndpoint {
        TcpEndpoint {
            address: IpAddress::Ipv4(Ipv4Address::new([192, 0, 2, 2])),
            port,
        }
    }

    fn sack_options_bytes(block: TcpSackBlock) -> [u8; 10] {
        let left = block.left_edge.to_be_bytes();
        let right = block.right_edge.to_be_bytes();
        [
            5, 10, left[0], left[1], left[2], left[3], right[0], right[1], right[2], right[3],
        ]
    }

    fn established_socket() -> TcpSocket<BbrV3> {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();
        socket
    }

    /// Like [`established_socket`], but the peer negotiates window
    /// scaling so our advertised window is scaled too.
    fn established_scaled_socket() -> TcpSocket<BbrV3> {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::parse(&[3, 3, TCP_LOCAL_WINDOW_SCALE, 0])
                    .expect("window scale option should parse"),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();
        socket
    }

    fn established_fixed_pacing_socket(rate: PacingRate) -> TcpSocket<FixedPacing> {
        established_fixed_pacing_socket_with_window(16, rate)
    }

    fn established_fixed_pacing_socket_with_window(
        window_bytes: u32,
        rate: PacingRate,
    ) -> TcpSocket<FixedPacing> {
        let mut socket = TcpSocket::connect(
            endpoint(49152),
            peer(80),
            7,
            FixedPacing::new(CongestionWindow::new(window_bytes), Some(rate)),
        );
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();
        socket
    }

    #[test]
    fn syn_is_tracked_for_rto_retransmission() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));

        socket.mark_syn_queued(0);

        assert_eq!(
            socket.pending_retransmission(TCP_INITIAL_RTO_NANOS - 1),
            None
        );
        let segment = socket
            .pending_retransmission(TCP_INITIAL_RTO_NANOS)
            .expect("SYN should retransmit after initial RTO");
        assert!(segment.retransmission);
        assert_eq!(segment.header.sequence, 7);
        assert!(segment.header.flags.contains(TcpFlags::SYN));
    }

    #[test]
    fn syn_sent_resets_unacceptable_acks_with_or_without_syn() {
        for flags in [
            TcpFlags::ACK,
            TcpFlags::SYN.union(TcpFlags::ACK),
            TcpFlags::FIN.union(TcpFlags::ACK),
        ] {
            for acknowledgement in [7, 9] {
                let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
                socket.mark_syn_queued(0);
                let outcome = deliver_segment(
                    &mut socket,
                    TcpPacket {
                        source_port: 80,
                        destination_port: 49152,
                        sequence: 100,
                        acknowledgement,
                        flags,
                        window_size: u16::MAX,
                        options: TcpOptions::empty(),
                        payload: &[],
                    },
                    TCP_INITIAL_RTO_NANOS,
                );
                assert_eq!(socket.state(), TcpState::SynSent);
                assert_eq!(socket.receive_next, 0);
                assert_eq!(socket.send_unacknowledged, 7);
                let reset = outcome.reset.unwrap_or_else(|| {
                    panic!("unacceptable SYN-SENT ACK {acknowledgement} with {flags:?} must request a reset")
                });
                assert_eq!(reset.header.sequence, acknowledgement);
                assert_eq!(reset.header.acknowledgement, 0);
                assert_eq!(reset.header.flags, TcpFlags::RST);
                assert!(
                    socket
                        .pending_retransmission(TCP_INITIAL_RTO_NANOS)
                        .is_some()
                );
            }
        }
    }

    #[test]
    fn syn_sent_ignores_rst_without_acceptable_ack() {
        for (flags, acknowledgement) in [
            (TcpFlags::RST, 0),
            (TcpFlags::RST.union(TcpFlags::ACK), 7),
            (TcpFlags::RST.union(TcpFlags::ACK), 9),
            (TcpFlags::RST.union(TcpFlags::SYN).union(TcpFlags::ACK), 9),
        ] {
            let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
            socket.mark_syn_queued(0);
            let outcome = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 100,
                    acknowledgement,
                    flags,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &[],
                },
                TCP_INITIAL_RTO_NANOS,
            );
            assert_eq!(socket.state(), TcpState::SynSent);
            assert_eq!(outcome, TcpSegmentOutcome::default());
            assert!(
                socket
                    .pending_retransmission(TCP_INITIAL_RTO_NANOS)
                    .is_some()
            );
        }
    }

    #[test]
    fn syn_sent_acceptable_ack_without_syn_does_not_establish_or_reset() {
        for flags in [TcpFlags::ACK, TcpFlags::FIN.union(TcpFlags::ACK)] {
            let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
            socket.mark_syn_queued(0);
            let outcome = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 100,
                    acknowledgement: 8,
                    flags,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &[],
                },
                TCP_INITIAL_RTO_NANOS,
            );
            assert_eq!(socket.state(), TcpState::SynSent);
            assert_eq!(outcome, TcpSegmentOutcome::default());
            assert_eq!(socket.send_unacknowledged, 7);
            assert!(
                socket
                    .pending_retransmission(TCP_INITIAL_RTO_NANOS)
                    .is_some()
            );
        }
    }

    #[test]
    fn syn_received_accepts_in_window_rst() {
        let mut socket = TcpSocket::accept(endpoint(8080), peer(49152), 11, 99, BbrV3::new(1460));
        socket.mark_syn_ack_queued(0);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: 0,
                flags: TcpFlags::RST,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::Closed);
    }

    #[test]
    fn syn_received_drops_out_of_window_rst() {
        let mut socket = TcpSocket::accept(endpoint(8080), peer(49152), 11, 99, BbrV3::new(1460));
        socket.mark_syn_ack_queued(0);
        let far_sequence = socket
            .receive_next
            .wrapping_add(u32::from(socket.advertised_window()) << TCP_LOCAL_WINDOW_SCALE)
            .wrapping_add(1);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 49152,
                destination_port: 8080,
                sequence: far_sequence,
                acknowledgement: 0,
                flags: TcpFlags::RST,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::SynReceived);
    }

    #[test]
    fn syn_received_unacceptable_ack_requests_reset() {
        let mut socket = TcpSocket::accept(endpoint(8080), peer(49152), 11, 99, BbrV3::new(1460));
        socket.mark_syn_ack_queued(0);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: 101,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(socket.state(), TcpState::SynReceived);
        let reset = outcome
            .reset
            .expect("unacceptable SYN-RECEIVED ACK must request a reset");
        assert_eq!(reset.header.sequence, 101);
        assert_eq!(reset.header.acknowledgement, 0);
        assert_eq!(reset.header.flags, TcpFlags::RST);
    }

    #[test]
    fn syn_received_completing_ack_delivers_piggybacked_payload() {
        let mut socket = TcpSocket::accept(endpoint(8080), peer(49152), 11, 99, BbrV3::new(1460));
        socket.mark_syn_ack_queued(0);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: 100,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"hello",
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(socket.state(), TcpState::Established);
        assert!(outcome.readable);
        assert_eq!(outcome.reset, None);
        let ack = socket
            .pending_ack()
            .expect("piggybacked payload on completing ACK must be acknowledged");
        assert_eq!(ack.acknowledgement, 16);
        assert_eq!(
            socket.receive(16, TCP_INITIAL_RTO_NANOS + 1),
            Some(Bytes::from_static(b"hello"))
        );
    }

    #[test]
    fn syn_received_completing_ack_delivers_payload_and_fin() {
        let mut socket = TcpSocket::accept(endpoint(8080), peer(49152), 11, 99, BbrV3::new(1460));
        socket.mark_syn_ack_queued(0);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 49152,
                destination_port: 8080,
                sequence: 11,
                acknowledgement: 100,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"bye",
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(socket.state(), TcpState::CloseWait);
        assert!(outcome.readable);
        assert_eq!(outcome.reset, None);
        let ack = socket
            .pending_ack()
            .expect("payload and FIN on completing ACK must be acknowledged");
        assert_eq!(ack.acknowledgement, 15);
        assert_eq!(
            socket.receive(16, TCP_INITIAL_RTO_NANOS + 1),
            Some(Bytes::from_static(b"bye"))
        );
        assert_eq!(socket.receive(16, TCP_INITIAL_RTO_NANOS + 2), None);
    }

    #[test]
    fn syn_received_unacceptable_sequence_ack_does_not_establish() {
        let mut socket = TcpSocket::accept(endpoint(8080), peer(49152), 11, 99, BbrV3::new(1460));
        socket.mark_syn_ack_queued(0);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 49152,
                destination_port: 8080,
                sequence: 10,
                acknowledgement: 100,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::SynReceived);
        let ack = socket
            .pending_ack()
            .expect("unacceptable segment in SYN-RECEIVED must draw an ACK");
        assert_eq!(ack.acknowledgement, 11);
    }

    #[test]
    fn retransmission_timer_tracks_rtt_and_clamps_timeout() {
        let mut timer = TcpRetransmissionTimer::new();

        timer.note_rtt(20_000_000);

        assert_eq!(timer.timeout_nanos(), TCP_MIN_RTO_NANOS);
        assert_eq!(timer.backed_off_timeout_nanos(2), TCP_MIN_RTO_NANOS * 4);
    }

    #[test]
    fn ack_discards_fully_covered_in_flight_data() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"hello")),
            5
        );
        let data = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("established socket should transmit queued bytes");
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: data.header.sequence + data.sequence_len,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(
            socket.pending_retransmission(TCP_INITIAL_RTO_NANOS * 4),
            None
        );
    }

    #[test]
    fn ack_rtt_uses_in_flight_send_timestamp() {
        let mut socket = established_socket();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"hello")),
            5
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 7;
        let data = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("established socket should transmit queued bytes");
        let acked_at = sent_at + 123;

        let rtt = socket.ack_rtt_nanos(data.header.sequence + data.sequence_len, acked_at, None);

        assert_eq!(rtt, 123);
    }

    #[test]
    fn a_retransmission_is_acknowledged_with_a_round_trip_of_its_own() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::parse(&[8, 10, 0, 0, 0, 9, 0, 0, 0, 0])
                    .expect("timestamp option should parse"),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"hello")),
            5
        );
        let sent_at = 2 * TCP_INITIAL_RTO_NANOS;
        let first = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("established socket should transmit queued bytes");

        let retransmitted_at = sent_at + socket.retransmission_timer.timeout_nanos();
        let retransmission = socket
            .pending_retransmission(retransmitted_at)
            .expect("the segment should come due after its timeout");
        socket.mark_retransmission_queued(first.header.sequence, retransmitted_at);
        let echoed = retransmission
            .options
            .timestamp()
            .expect("the retransmission carries a timestamp");

        let round_trip = 3_000_000;
        let acked_at = retransmitted_at + round_trip;
        let rtt_nanos = socket.ack_rtt_nanos(
            first.header.sequence + first.sequence_len,
            acked_at,
            Some(TcpTimestampOption {
                value: 10,
                echo_reply: echoed.value,
            }),
        );

        assert!(
            rtt_nanos <= round_trip,
            "a sample of {rtt_nanos} ns is longer than the {round_trip} ns since the retransmission",
        );
        assert_eq!(echoed.value, timestamp_value(retransmitted_at));
    }

    #[test]
    fn ack_rtt_uses_timestamp_echo_when_present() {
        let socket = established_socket();
        let rtt_nanos = socket.ack_rtt_nanos(
            8,
            TCP_INITIAL_RTO_NANOS + 7_000_000,
            Some(TcpTimestampOption {
                value: 0,
                echo_reply: timestamp_value(TCP_INITIAL_RTO_NANOS),
            }),
        );

        assert_eq!(rtt_nanos, 7_000_000);
    }

    #[test]
    fn three_duplicate_acks_queue_fast_retransmit_before_rto() {
        let mut socket = established_socket();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"hello")),
            5
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 7;
        let data = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("established socket should transmit queued bytes");

        for index in 0u64..3 {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 101,
                    acknowledgement: data.header.sequence,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &[],
                },
                sent_at + index,
            );
        }

        let retransmit = socket
            .pending_retransmission(sent_at + 3)
            .expect("third duplicate ACK should trigger fast retransmit");
        assert!(retransmit.retransmission);
        assert_eq!(retransmit.header.sequence, data.header.sequence);
        assert_eq!(retransmit.payload, data.payload);
    }

    /// A connection whose congestion window is `segments` full segments
    /// and which does not pace, so a test of what ACKs do can send a
    /// whole flight at one instant. `options` is what the peer's SYN-ACK
    /// carries.
    fn established_window_socket(segments: u32, options: TcpOptions<'_>) -> TcpSocket<FixedPacing> {
        let window = segments * TCP_RECEIVE_SEGMENT_BYTES as u32;
        let mut socket = TcpSocket::connect(
            endpoint(49152),
            peer(80),
            7,
            FixedPacing::new(CongestionWindow::new(window), None),
        );
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options,
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();
        socket
    }

    /// One full segment on the wire: the TCP header and an MSS.
    fn full_segment_budget() -> TcpSegmentBudget {
        TcpSegmentBudget::wire_segments(TcpPacket::MIN_HEADER_LEN + TCP_RECEIVE_SEGMENT_BYTES)
    }

    /// Queues and sends `segments` full segments at `now`, and returns
    /// the sequence number of the first.
    fn send_flight<C: CongestionControl>(
        socket: &mut TcpSocket<C>,
        segments: u32,
        now: u64,
    ) -> u32 {
        let payload = alloc::vec![0x5a; segments as usize * TCP_RECEIVE_SEGMENT_BYTES];
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::copy_from_slice(&payload)),
            payload.len()
        );
        let first = socket.send_next;
        for _ in 0..segments {
            let segment = socket
                .take_transmit_segment(now, full_segment_budget())
                .expect("the window holds the flight");
            assert_eq!(segment.sequence_len as usize, TCP_RECEIVE_SEGMENT_BYTES);
        }
        first
    }

    #[test]
    fn duplicates_past_the_third_resend_nothing() {
        let mut socket = established_window_socket(6, TcpOptions::empty());
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let hole = send_flight(&mut socket, 6, sent_at);

        for duplicate in 1..=5 {
            let now = sent_at + duplicate;
            let _ = deliver_segment(&mut socket, peer_ack(hole, u16::MAX), now);
            let pending = socket.pending_retransmission(now);
            if duplicate == 3 {
                let retransmit = pending.expect("the third duplicate ACK retransmits the hole");
                assert_eq!(retransmit.header.sequence, hole);
                socket.mark_retransmission_queued(hole, now);
            } else {
                assert_eq!(pending, None, "duplicate {duplicate} resends nothing");
            }
        }
    }

    #[test]
    fn an_ack_covering_a_retransmission_takes_no_round_trip_sample() {
        // The peer holds five segments behind a lost first one; the ACK
        // the resend draws covers all six, and the originals' send
        // times are the repair's length, not the path's round trip.
        let mut socket = established_window_socket(6, TcpOptions::empty());
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let hole = send_flight(&mut socket, 6, sent_at);
        for duplicate in 1..=3 {
            let _ = deliver_segment(&mut socket, peer_ack(hole, u16::MAX), sent_at + duplicate);
        }
        socket.mark_retransmission_queued(hole, sent_at + 3);
        let before = socket.retransmission_timer;
        // Two seconds: far past any round trip the flight measured.
        let repaired_at = sent_at + 2_000_000_000;
        let everything = socket.send_next;
        let _ = deliver_segment(&mut socket, peer_ack(everything, u16::MAX), repaired_at);
        assert_eq!(socket.send_unacknowledged, socket.send_next);
        assert_eq!(
            socket.retransmission_timer, before,
            "Karn's algorithm: no sample from an acknowledgement of a retransmission"
        );
    }

    #[test]
    fn only_the_first_partial_ack_restarts_the_retransmission_timer() {
        // RFC 6582 section 3.2 step 3: every partial ACK resends the next
        // hole, but only the first restarts the timer, so a long run of
        // holes reaches the timeout instead of one segment a round trip.
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let mut socket = established_window_socket(8, TcpOptions::empty());
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let hole = send_flight(&mut socket, 8, sent_at);
        for duplicate in 1..=3 {
            let _ = deliver_segment(&mut socket, peer_ack(hole, u16::MAX), sent_at + duplicate);
        }
        socket.mark_retransmission_queued(hole, sent_at + 3);
        let timeout = socket.retransmission_timer.timeout_nanos();

        let first_partial = sent_at + 10;
        let _ = deliver_segment(&mut socket, peer_ack(hole + mss, u16::MAX), first_partial);
        socket.mark_retransmission_queued(hole + mss, first_partial);
        let second_partial = first_partial + 20;
        let _ = deliver_segment(
            &mut socket,
            peer_ack(hole + 2 * mss, u16::MAX),
            second_partial,
        );
        let retransmit = socket
            .pending_retransmission(second_partial)
            .expect("every partial ACK resends the next hole");
        assert_eq!(retransmit.header.sequence, hole + 2 * mss);
        socket.mark_retransmission_queued(hole + 2 * mss, second_partial);

        let expiry = first_partial + timeout;
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(expiry),
            "the timer runs from the first partial ACK, not the last resend"
        );
        assert_eq!(socket.pending_retransmission(expiry - 1), None);
        let timed_out = socket
            .pending_retransmission(expiry)
            .expect("the timer restarted by the first partial ACK expires");
        assert_eq!(
            timed_out.header.sequence,
            hole + 2 * mss,
            "a timeout resends the earliest unacknowledged segment"
        );
    }

    #[test]
    fn after_a_timeout_lost_segments_go_before_new_data() {
        // RFC 5681 section 3.1: after a timeout the sender resends from
        // SND.UNA as the window allows; new data waits for the losses.
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let mut socket = established_window_socket(4, TcpOptions::empty());
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let first = send_flight(&mut socket, 4, sent_at);
        let more = alloc::vec![0x5a; 2 * TCP_RECEIVE_SEGMENT_BYTES];
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::copy_from_slice(&more)),
            more.len()
        );

        let expiry = sent_at + socket.retransmission_timer.timeout_nanos();
        let timed_out = socket
            .pending_retransmission(expiry)
            .expect("the timer expires with the flight unacknowledged");
        assert_eq!(timed_out.header.sequence, first);
        socket.mark_retransmission_queued(first, expiry);

        // The timeout declared the rest of the flight lost, so one
        // segment is in the pipe and the window has room for three.
        for index in 1..4 {
            assert_eq!(
                socket.take_transmit_segment(expiry, full_segment_budget()),
                None,
                "new data waits while a lost segment is unsent"
            );
            let resend = socket
                .pending_retransmission(expiry)
                .expect("the window has room for the next lost segment");
            assert_eq!(resend.header.sequence, first + index * mss);
            socket.mark_retransmission_queued(resend.header.sequence, expiry);
        }
        assert_eq!(
            socket.pending_retransmission(expiry),
            None,
            "the window is full of resends"
        );

        let acknowledged = first + 4 * mss;
        let _ = deliver_segment(&mut socket, peer_ack(acknowledged, u16::MAX), expiry + 20);
        let new_data = socket
            .take_transmit_segment(expiry + 20, full_segment_budget())
            .expect("with every loss repaired, new data goes");
        assert_eq!(new_data.header.sequence, acknowledged);
    }

    #[test]
    fn a_partial_ack_resends_the_next_hole() {
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let mut socket = established_window_socket(6, TcpOptions::empty());
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let hole = send_flight(&mut socket, 6, sent_at);
        for duplicate in 1..=3 {
            let _ = deliver_segment(&mut socket, peer_ack(hole, u16::MAX), sent_at + duplicate);
        }
        socket.mark_retransmission_queued(hole, sent_at + 3);

        // The resend fills the first hole, and the ACK it draws stops at
        // the second, short of everything sent before recovery began.
        let now = sent_at + 4;
        let _ = deliver_segment(&mut socket, peer_ack(hole + mss, u16::MAX), now);
        let retransmit = socket
            .pending_retransmission(now)
            .expect("a partial ACK resends the next hole at once");
        assert_eq!(retransmit.header.sequence, hole + mss);
    }

    #[test]
    fn fast_retransmit_does_not_back_off_retransmission_timer() {
        // RFC 6298 section 5.5 backs the timer off only when the
        // retransmission timer expires. Losing a fast retransmission
        // must therefore time out one unbacked-off RTO after it was
        // sent, and only subsequent timer expiries double the timeout.
        let mut socket = established_window_socket(6, TcpOptions::empty());
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let hole = send_flight(&mut socket, 6, sent_at);
        let rto = socket.retransmission_timer.timeout_nanos();

        let fast_at = sent_at + 3;
        for duplicate in 1..=3 {
            let _ = deliver_segment(&mut socket, peer_ack(hole, u16::MAX), sent_at + duplicate);
        }
        let fast = socket
            .pending_retransmission(fast_at)
            .expect("the third duplicate ACK resends the hole");
        assert_eq!(fast.header.sequence, hole);
        socket.mark_retransmission_queued(hole, fast_at);

        let first_timeout = fast_at + rto;
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(first_timeout),
            "a fast retransmit leaves the backoff at zero"
        );
        assert_eq!(socket.pending_retransmission(first_timeout - 1), None);
        let timed_out = socket
            .pending_retransmission(first_timeout)
            .expect("a lost fast retransmission times out after one RTO");
        assert_eq!(timed_out.header.sequence, hole);
        socket.mark_retransmission_queued(hole, first_timeout);
        while let Some(lost) = socket.pending_retransmission(first_timeout) {
            socket.mark_retransmission_queued(lost.header.sequence, first_timeout);
        }

        let second_timeout = first_timeout + 2 * rto;
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(second_timeout),
            "the first timer expiry backs the timeout off once"
        );
        assert_eq!(socket.pending_retransmission(second_timeout - 1), None);
        let second = socket
            .pending_retransmission(second_timeout)
            .expect("the backed-off timer expires after two RTOs");
        assert_eq!(second.header.sequence, hole);
        socket.mark_retransmission_queued(hole, second_timeout);

        assert_eq!(
            socket.next_deadline_nanos(),
            Some(second_timeout + 4 * rto),
            "the second timer expiry backs the timeout off again"
        );
    }

    #[test]
    fn path_mtu_retransmit_leaves_timer_backoff_unchanged() {
        let mut socket = established_window_socket(4, TcpOptions::empty());
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let first = send_flight(&mut socket, 1, sent_at);
        let rto = socket.retransmission_timer.timeout_nanos();
        let small_mtu = TcpPacket::MIN_HEADER_LEN + 512;

        // A PMTU resend before any timeout leaves the backoff at zero.
        let pmtu_at = sent_at + 10;
        socket.mark_path_mtu_reduced(first + 64, small_mtu);
        let mut resent_bytes = 0usize;
        while let Some(resend) = socket.pending_retransmission_with_mtu(pmtu_at, small_mtu) {
            assert_eq!(resend.header.sequence, first + resent_bytes as u32);
            resent_bytes += resend.payload.len();
            socket.mark_retransmission_queued(resend.header.sequence, pmtu_at);
        }
        assert_eq!(resent_bytes, TCP_RECEIVE_SEGMENT_BYTES);

        let first_timeout = pmtu_at + rto;
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(first_timeout),
            "a PMTU resend does not back off the timer"
        );
        // Karn's algorithm still rejects a send-time RTT sample for the
        // retransmitted segment.
        assert_eq!(
            socket.ack_rtt_nanos(first + TCP_RECEIVE_SEGMENT_BYTES as u32, pmtu_at + 50, None),
            0
        );

        // After a real timer expiry raises the backoff to 1, another
        // PMTU resend preserves that backoff instead of doubling it.
        let timed_out = socket
            .pending_retransmission_with_mtu(first_timeout, small_mtu)
            .expect("the unbacked-off timer expires after one RTO");
        assert_eq!(timed_out.header.sequence, first);
        socket.mark_retransmission_queued(first, first_timeout);
        while let Some(lost) = socket.pending_retransmission_with_mtu(first_timeout, small_mtu) {
            socket.mark_retransmission_queued(lost.header.sequence, first_timeout);
        }
        assert_eq!(socket.next_deadline_nanos(), Some(first_timeout + 2 * rto));

        let second_pmtu_at = first_timeout + 5;
        let smaller_mtu = TcpPacket::MIN_HEADER_LEN + 256;
        socket.mark_path_mtu_reduced(first + 64, smaller_mtu);
        let mut second_resent_bytes = 0usize;
        while let Some(second_resend) =
            socket.pending_retransmission_with_mtu(second_pmtu_at, smaller_mtu)
        {
            assert_eq!(
                second_resend.header.sequence,
                first + second_resent_bytes as u32
            );
            second_resent_bytes += second_resend.payload.len();
            socket.mark_retransmission_queued(second_resend.header.sequence, second_pmtu_at);
        }
        assert_eq!(second_resent_bytes, TCP_RECEIVE_SEGMENT_BYTES);
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(second_pmtu_at + 2 * rto),
            "a PMTU resend leaves an existing backoff where it was"
        );
    }

    #[test]
    fn lost_after_timeout_resend_does_not_back_off_its_own_timer() {
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let mut socket = established_window_socket(4, TcpOptions::empty());
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let first = send_flight(&mut socket, 2, sent_at);
        let rto = socket.retransmission_timer.timeout_nanos();

        let expiry = sent_at + rto;
        let timed_out = socket
            .pending_retransmission(expiry)
            .expect("the oldest segment times out after one RTO");
        assert_eq!(timed_out.header.sequence, first);
        socket.mark_retransmission_queued(first, expiry);

        let second = socket
            .pending_retransmission(expiry)
            .expect("the window resends the next lost segment");
        assert_eq!(second.header.sequence, first + mss);
        socket.mark_retransmission_queued(second.header.sequence, expiry);

        // While the timed-out first segment is unacknowledged, the backed-off
        // connection timer drives the deadline.
        assert_eq!(socket.next_deadline_nanos(), Some(expiry + 2 * rto));

        // Once the first segment is acknowledged, RFC 6298 section 5.3 restarts
        // the connection timer for one unbacked-off RTO from the ACK time.
        let ack_at = expiry + 10;
        let _ = deliver_segment(&mut socket, peer_ack(first + mss, u16::MAX), ack_at);
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(ack_at + rto),
            "acknowledging new data restarts the RTO timer without backoff"
        );
    }

    #[test]
    fn selective_acks_open_the_congestion_window_by_what_they_cover() {
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let sack_permitted = TcpOptions::parse(&[4, 2, 0, 0]).expect("SACK-permitted should parse");
        let mut socket = established_window_socket(4, sack_permitted);
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let hole = send_flight(&mut socket, 4, sent_at);
        let more = [0x5a; TCP_RECEIVE_SEGMENT_BYTES];
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::copy_from_slice(&more)),
            more.len()
        );
        assert_eq!(
            socket.take_transmit_segment(sent_at, full_segment_budget()),
            None,
            "four segments fill a four-segment window"
        );

        let block = sack_options_bytes(TcpSackBlock {
            left_edge: hole + mss,
            right_edge: hole + 3 * mss,
        });
        let now = sent_at + 1;
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                options: TcpOptions::parse(&block).expect("SACK block should parse"),
                ..peer_ack(hole, u16::MAX)
            },
            now,
        );
        let segment = socket
            .take_transmit_segment(now, full_segment_budget())
            .expect("two segments left the network, so new data may follow");
        assert_eq!(segment.header.sequence, hole + 4 * mss);
    }

    fn sack_options_multi(blocks: &[TcpSackBlock]) -> alloc::vec::Vec<u8> {
        let unpadded = 2 + blocks.len() * 8;
        let padded = unpadded.div_ceil(4) * 4;
        let mut bytes = alloc::vec![1u8; padded];
        bytes[0] = 5;
        bytes[1] = u8::try_from(unpadded).expect("SACK option length fits u8");
        for (index, block) in blocks.iter().enumerate() {
            let offset = 2 + index * 8;
            bytes[offset..offset + 4].copy_from_slice(&block.left_edge.to_be_bytes());
            bytes[offset + 4..offset + 8].copy_from_slice(&block.right_edge.to_be_bytes());
        }
        bytes
    }

    #[test]
    fn sack_resends_three_non_adjacent_holes_before_any_cumulative_ack() {
        // Flight of 10 segments (0..10); segments 0, 2 and 4 are dropped
        // while 1, 3, 5, 6, 7, 8, 9 arrive at the peer. Every hole is
        // declared lost by RFC 6675 `IsLost` and resent before any
        // cumulative ACK advances past segment 0.
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let sack_permitted = TcpOptions::parse(&[4, 2, 0, 0]).expect("SACK-permitted should parse");
        let mut socket = established_window_socket(10, sack_permitted);
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let base = send_flight(&mut socket, 10, sent_at);
        let rto = socket.retransmission_timer.timeout_nanos();

        let ack_schedule = [
            // Segment 1 arrives -> 1 SACK above seg 0 (not lost yet).
            alloc::vec![TcpSackBlock {
                left_edge: base + mss,
                right_edge: base + 2 * mss,
            }],
            // Segment 3 arrives -> 2 SACKs above seg 0 (not lost yet).
            alloc::vec![
                TcpSackBlock {
                    left_edge: base + 3 * mss,
                    right_edge: base + 4 * mss,
                },
                TcpSackBlock {
                    left_edge: base + mss,
                    right_edge: base + 2 * mss,
                },
            ],
            // Segment 5 arrives -> 3 SACKs above seg 0 (`IsLost(0)` true!).
            alloc::vec![
                TcpSackBlock {
                    left_edge: base + 5 * mss,
                    right_edge: base + 6 * mss,
                },
                TcpSackBlock {
                    left_edge: base + 3 * mss,
                    right_edge: base + 4 * mss,
                },
                TcpSackBlock {
                    left_edge: base + mss,
                    right_edge: base + 2 * mss,
                },
            ],
            // Segment 6 arrives -> 3 SACKs above seg 2 (`IsLost(2)` true!).
            alloc::vec![
                TcpSackBlock {
                    left_edge: base + 5 * mss,
                    right_edge: base + 7 * mss,
                },
                TcpSackBlock {
                    left_edge: base + 3 * mss,
                    right_edge: base + 4 * mss,
                },
                TcpSackBlock {
                    left_edge: base + mss,
                    right_edge: base + 2 * mss,
                },
            ],
            // Segment 7 arrives -> 3 SACKs above seg 4 (`IsLost(4)` true!).
            alloc::vec![
                TcpSackBlock {
                    left_edge: base + 5 * mss,
                    right_edge: base + 8 * mss,
                },
                TcpSackBlock {
                    left_edge: base + 3 * mss,
                    right_edge: base + 4 * mss,
                },
                TcpSackBlock {
                    left_edge: base + mss,
                    right_edge: base + 2 * mss,
                },
            ],
        ];

        let mut resent = alloc::vec::Vec::new();
        for (index, blocks) in ack_schedule.iter().enumerate() {
            let now = sent_at + 10 + index as u64;
            let raw = sack_options_multi(blocks);
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    options: TcpOptions::parse(&raw).expect("SACK blocks should parse"),
                    ..peer_ack(base, u16::MAX)
                },
                now,
            );
            while let Some(retransmit) = socket.pending_retransmission(now) {
                resent.push(retransmit.header.sequence);
                socket.mark_retransmission_queued(retransmit.header.sequence, now);
            }
        }

        assert_eq!(
            resent,
            alloc::vec![base, base + 2 * mss, base + 4 * mss],
            "all three non-adjacent holes must be resent before any cumulative ACK"
        );
        assert_eq!(socket.send_unacknowledged, base);
        assert_eq!(socket.lost_bytes, 0);
        // None of the SACK retransmissions backed off RTO (RFC 6298 §5.5).
        assert_eq!(socket.next_deadline_nanos(), Some(sent_at + 12 + rto));
    }

    #[test]
    fn sack_is_lost_triggers_all_holes_from_one_ack_without_three_dup_acks() {
        // Even if earlier duplicate ACKs were lost or coalesced, a single
        // ACK whose SACK blocks place >= 3 segments above all three holes
        // enters SACK recovery and resends every hole at once.
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let sack_permitted = TcpOptions::parse(&[4, 2, 0, 0]).expect("SACK-permitted should parse");
        let mut socket = established_window_socket(10, sack_permitted);
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let base = send_flight(&mut socket, 10, sent_at);

        let now = sent_at + 10;
        let raw = sack_options_multi(&[
            TcpSackBlock {
                left_edge: base + 5 * mss,
                right_edge: base + 10 * mss,
            },
            TcpSackBlock {
                left_edge: base + 3 * mss,
                right_edge: base + 4 * mss,
            },
            TcpSackBlock {
                left_edge: base + mss,
                right_edge: base + 2 * mss,
            },
        ]);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                options: TcpOptions::parse(&raw).expect("SACK blocks should parse"),
                ..peer_ack(base, u16::MAX)
            },
            now,
        );
        let mut resent = alloc::vec::Vec::new();
        while let Some(retransmit) = socket.pending_retransmission(now) {
            resent.push(retransmit.header.sequence);
            socket.mark_retransmission_queued(retransmit.header.sequence, now);
        }
        assert_eq!(resent, alloc::vec![base, base + 2 * mss, base + 4 * mss]);
    }

    #[test]
    fn sack_next_seg_respects_cwnd_minus_pipe_and_snd_wnd() {
        // Send 10 segments, drop 0, 2 and 4; SACK 1, 3, 5, 6, 7 while 8 and
        // 9 remain in flight (pipe = 2 MSS). With cwnd = 4 MSS, cwnd - pipe
        // holds only 2 retransmissions (0 and 2); segment 4 waits until
        // segment 8 is SACKed, and new data cannot jump ahead of segment 4.
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let sack_permitted = TcpOptions::parse(&[4, 2, 0, 0]).expect("SACK-permitted should parse");
        let mut socket = established_window_socket(10, sack_permitted);
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let base = send_flight(&mut socket, 10, sent_at);
        let extra = alloc::vec![0x5a; 2 * TCP_RECEIVE_SEGMENT_BYTES];
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::copy_from_slice(&extra)),
            extra.len()
        );
        socket.congestion = FixedPacing::new(CongestionWindow::new(4 * mss), None);

        let now = sent_at + 10;
        let raw = sack_options_multi(&[
            TcpSackBlock {
                left_edge: base + 5 * mss,
                right_edge: base + 8 * mss,
            },
            TcpSackBlock {
                left_edge: base + 3 * mss,
                right_edge: base + 4 * mss,
            },
            TcpSackBlock {
                left_edge: base + mss,
                right_edge: base + 2 * mss,
            },
        ]);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                options: TcpOptions::parse(&raw).expect("SACK blocks should parse"),
                ..peer_ack(base, u16::MAX)
            },
            now,
        );

        let mut first_pass = alloc::vec::Vec::new();
        while let Some(retransmit) = socket.pending_retransmission(now) {
            first_pass.push(retransmit.header.sequence);
            socket.mark_retransmission_queued(retransmit.header.sequence, now);
        }
        assert_eq!(first_pass, alloc::vec![base, base + 2 * mss]);
        assert_eq!(socket.pipe_bytes(), 4 * mss);
        assert_eq!(socket.lost_bytes, mss);
        assert_eq!(
            socket.take_transmit_segment(now, full_segment_budget()),
            None,
            "new data waits while a lost hole is still unsent"
        );

        // Shrink snd_wnd below segment 4's end while SACKing segment 8
        // (opening cwnd - pipe to 1 MSS): segment 4 must still wait for
        // snd_wnd to cover it.
        let now = sent_at + 11;
        let raw = sack_options_multi(&[
            TcpSackBlock {
                left_edge: base + 5 * mss,
                right_edge: base + 9 * mss,
            },
            TcpSackBlock {
                left_edge: base + 3 * mss,
                right_edge: base + 4 * mss,
            },
            TcpSackBlock {
                left_edge: base + mss,
                right_edge: base + 2 * mss,
            },
        ]);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                options: TcpOptions::parse(&raw).expect("SACK blocks should parse"),
                ..peer_ack(base, (4 * mss) as u16)
            },
            now,
        );
        assert_eq!(socket.pipe_bytes(), 3 * mss);
        assert_eq!(
            socket.pending_retransmission(now),
            None,
            "segment 4 ends at 5 MSS > snd_wnd (4 MSS)"
        );

        // Reopen snd_wnd: segment 4 is now retransmitted immediately.
        let now = sent_at + 12;
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                options: TcpOptions::parse(&raw).expect("SACK blocks should parse"),
                ..peer_ack(base, u16::MAX)
            },
            now,
        );
        let third = socket
            .pending_retransmission(now)
            .expect("opening snd_wnd releases the waiting lost hole");
        assert_eq!(third.header.sequence, base + 4 * mss);
        socket.mark_retransmission_queued(third.header.sequence, now);
        assert_eq!(socket.lost_bytes, 0);
        assert_eq!(socket.pipe_bytes(), 4 * mss);
    }

    #[test]
    fn sack_partial_ack_does_not_retransmit_already_resent_hole() {
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let sack_permitted = TcpOptions::parse(&[4, 2, 0, 0]).expect("SACK-permitted should parse");
        let mut socket = established_window_socket(8, sack_permitted);
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let base = send_flight(&mut socket, 8, sent_at);
        let rto = socket.retransmission_timer.timeout_nanos();

        // Drop segments 0 and 2; SACK 1, 3, 4, 5, 6, 7.
        let resend_at = sent_at + 10;
        let raw = sack_options_multi(&[
            TcpSackBlock {
                left_edge: base + 3 * mss,
                right_edge: base + 8 * mss,
            },
            TcpSackBlock {
                left_edge: base + mss,
                right_edge: base + 2 * mss,
            },
        ]);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                options: TcpOptions::parse(&raw).expect("SACK blocks should parse"),
                ..peer_ack(base, u16::MAX)
            },
            resend_at,
        );
        let mut resent = alloc::vec::Vec::new();
        while let Some(retransmit) = socket.pending_retransmission(resend_at) {
            resent.push(retransmit.header.sequence);
            socket.mark_retransmission_queued(retransmit.header.sequence, resend_at);
        }
        assert_eq!(resent, alloc::vec![base, base + 2 * mss]);

        // Segment 0 arrives and draws a partial cumulative ACK covering
        // 0 and 1 (advancing SND.UNA to segment 2). Because segment 2 was
        // already retransmitted in this episode, it is not sent again.
        let partial_at = resend_at + 20;
        let raw = sack_options_multi(&[TcpSackBlock {
            left_edge: base + 3 * mss,
            right_edge: base + 8 * mss,
        }]);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                options: TcpOptions::parse(&raw).expect("SACK blocks should parse"),
                ..peer_ack(base + 2 * mss, u16::MAX)
            },
            partial_at,
        );
        assert_eq!(
            socket.pending_retransmission(partial_at),
            None,
            "already-retransmitted segment 2 must not be resent on the partial ACK"
        );
        // RFC 6298 section 5.3: the partial cumulative ACK acknowledged new
        // data while unacknowledged data remains, restarting the connection
        // RTO timer for one unbacked-off RTO from `partial_at`.
        assert_eq!(socket.next_deadline_nanos(), Some(partial_at + rto));
    }

    #[test]
    fn sack_rule_three_resends_unsacked_hole_below_high_sack_when_app_limited() {
        // Send 6 segments (0..6) with no new data queued; drop 0 and 3,
        // SACK 1, 2, 4, 5. Segment 0 is `IsLost` (4 SACKs above); segment
        // 3 has only 2 SACKs above (not `IsLost`), but RFC 6675 rule (3)
        // resends it once because no new data is available, counting both
        // copies in `pipe_bytes` until SACK/ACK resolves it.
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let sack_permitted = TcpOptions::parse(&[4, 2, 0, 0]).expect("SACK-permitted should parse");
        let mut socket = established_window_socket(6, sack_permitted);
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let base = send_flight(&mut socket, 6, sent_at);

        let now = sent_at + 10;
        let raw = sack_options_multi(&[
            TcpSackBlock {
                left_edge: base + 4 * mss,
                right_edge: base + 6 * mss,
            },
            TcpSackBlock {
                left_edge: base + mss,
                right_edge: base + 3 * mss,
            },
        ]);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                options: TcpOptions::parse(&raw).expect("SACK blocks should parse"),
                ..peer_ack(base, u16::MAX)
            },
            now,
        );

        let mut resent = alloc::vec::Vec::new();
        while let Some(retransmit) = socket.pending_retransmission(now) {
            resent.push(retransmit.header.sequence);
            socket.mark_retransmission_queued(retransmit.header.sequence, now);
        }
        assert_eq!(resent, alloc::vec![base, base + 3 * mss]);
        assert_eq!(socket.speculative_retransmit_bytes, mss);
        // Pipe holds seg 0 (1x) + seg 3 original and speculative copy (2x).
        assert_eq!(socket.pipe_bytes(), 3 * mss);

        // Once segment 3 is SACKed, both its in-flight and speculative
        // charges leave the pipe.
        let raw = sack_options_multi(&[TcpSackBlock {
            left_edge: base + mss,
            right_edge: base + 6 * mss,
        }]);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                options: TcpOptions::parse(&raw).expect("SACK blocks should parse"),
                ..peer_ack(base, u16::MAX)
            },
            now + 1,
        );
        assert_eq!(socket.speculative_retransmit_bytes, 0);
        assert_eq!(socket.pipe_bytes(), mss);
    }

    #[test]
    fn duplicates_without_sack_count_one_segment_delivered_each() {
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let mut socket = established_window_socket(6, TcpOptions::empty());
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let hole = send_flight(&mut socket, 6, sent_at);
        let delivered_before = socket.rate.delivered();

        for duplicate in 1..=5 {
            let now = sent_at + duplicate;
            let _ = deliver_segment(&mut socket, peer_ack(hole, u16::MAX), now);
            if duplicate == 3 {
                socket.mark_retransmission_queued(hole, now);
            }
        }
        // Each duplicate reported one segment past the hole delivered,
        // and only the resent hole is still in the network.
        assert_eq!(
            socket.rate.delivered() - delivered_before,
            u64::from(5 * mss)
        );
        assert_eq!(socket.pipe_bytes(), mss);

        // The cumulative ACK that covers everything counts only the hole.
        let _ = deliver_segment(&mut socket, peer_ack(hole + 6 * mss, u16::MAX), sent_at + 6);
        assert_eq!(
            socket.rate.delivered() - delivered_before,
            u64::from(6 * mss)
        );
        assert_eq!(socket.reno_left_network.bytes(), 0);
        assert_eq!(socket.reno_delivered_credit.bytes(), 0);
        assert_eq!(socket.pipe_bytes(), 0);
    }

    #[test]
    fn duplicate_credit_left_after_recovery_counts_once_and_leaves_the_pipe() {
        // Two segments sent during recovery, past its recovery point,
        // draw duplicates of their own; the ACK that ends the episode
        // does not cover them, so their credit outlives it.
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let mut socket = established_window_socket(6, TcpOptions::empty());
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let hole = send_flight(&mut socket, 4, sent_at);
        let delivered_before = socket.rate.delivered();
        for duplicate in 1..=3 {
            let _ = deliver_segment(&mut socket, peer_ack(hole, u16::MAX), sent_at + duplicate);
        }
        socket.mark_retransmission_queued(hole, sent_at + 3);
        let past_recovery = send_flight(&mut socket, 2, sent_at + 4);
        assert_eq!(past_recovery, hole + 4 * mss);
        for duplicate in 5..=6 {
            let _ = deliver_segment(&mut socket, peer_ack(hole, u16::MAX), sent_at + duplicate);
        }
        assert_eq!(
            socket.rate.delivered() - delivered_before,
            u64::from(5 * mss),
            "every duplicate reported one segment delivered"
        );

        let _ = deliver_segment(&mut socket, peer_ack(hole + 4 * mss, u16::MAX), sent_at + 7);
        assert_eq!(socket.recovery, None, "the recovery point is acknowledged");
        assert_eq!(
            socket.pipe_bytes(),
            2 * mss,
            "the estimate ended with the episode: the pipe is what is outstanding"
        );
        assert_eq!(
            socket.rate.delivered() - delivered_before,
            u64::from(6 * mss)
        );

        let _ = deliver_segment(&mut socket, peer_ack(hole + 6 * mss, u16::MAX), sent_at + 8);
        assert_eq!(
            socket.rate.delivered() - delivered_before,
            u64::from(6 * mss),
            "the segments the duplicates counted are not counted again"
        );
        assert_eq!(socket.reno_delivered_credit.bytes(), 0);
    }

    #[test]
    fn a_window_blocked_socket_reports_no_passed_pacing_deadline() {
        let rate = PacingRate::from_bytes_per_second(1_000_000);
        // A 16-byte window: one 16-byte segment fills it.
        let mut socket = established_fixed_pacing_socket(rate);
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(&[0x5a; 64])),
            64
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let segment = socket
            .take_transmit_segment(sent_at, full_segment_budget())
            .expect("the window holds one segment");
        assert_eq!(segment.sequence_len, 16);

        // Well past the 16 µs the pacing rate spaces segments by, the
        // window is still full: the socket's next deadline is its
        // retransmission timer, not a pacing deadline already behind it.
        let now = sent_at + 1_000_000;
        assert_eq!(
            socket.take_transmit_segment(now, full_segment_budget()),
            None
        );
        let deadline = socket
            .next_deadline_nanos()
            .expect("the segment's retransmission timer is armed");
        assert!(
            deadline > now,
            "a deadline of {deadline} at {now} would fire at once and send nothing"
        );
    }

    #[test]
    fn a_peer_reset_leaves_the_congestion_window_alone() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, NewReno::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();
        let window = socket.congestion().congestion_window();

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                flags: TcpFlags::RST,
                ..peer_ack(8, u16::MAX)
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );
        assert_eq!(socket.state(), TcpState::Closed);
        // A reset ends the connection; it says nothing about the path.
        assert_eq!(outcome.recovery.map(|action| action.cwnd), Some(window));
        assert_eq!(socket.congestion().congestion_window(), window);
    }

    #[test]
    fn data_carrying_same_ack_does_not_trigger_fast_retransmit() {
        let mut socket = established_socket();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"hello")),
            5
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 7;
        let data = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("established socket should transmit queued bytes");

        for index in 0u64..3 {
            let payload = [b'a' + u8::try_from(index).expect("test byte offset fits u8")];
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 101 + u32::try_from(index).expect("test sequence offset fits u32"),
                    acknowledgement: data.header.sequence,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &payload,
                },
                sent_at + index,
            );
        }

        assert_eq!(socket.duplicate_ack_count, 0);
        assert_eq!(socket.pending_retransmission(sent_at + 3), None);
    }

    #[test]
    fn window_update_same_ack_does_not_trigger_fast_retransmit() {
        let mut socket = established_socket();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"hello")),
            5
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 7;
        let data = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("established socket should transmit queued bytes");

        for (index, window_size) in [4096u16, 8192, 16_384].into_iter().enumerate() {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 101,
                    acknowledgement: data.header.sequence,
                    flags: TcpFlags::ACK,
                    window_size,
                    options: TcpOptions::empty(),
                    payload: &[],
                },
                sent_at + u64::try_from(index).expect("test timestamp fits u64"),
            );
        }

        assert_eq!(socket.duplicate_ack_count, 0);
        assert_eq!(socket.pending_retransmission(sent_at + 3), None);
        assert_eq!(socket.peer_receive_window(), 16_384);
    }

    #[test]
    fn sack_blocks_before_cumulative_ack_or_after_send_next_are_ignored() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::parse(&[2, 4, 0, 4]).expect("MSS option should parse"),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefgh")),
            8
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 7;
        let first = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("first segment should transmit");
        let second_send_at = socket
            .next_deadline_nanos()
            .expect("paced second segment should have a deadline");
        let second = socket
            .take_transmit_segment(second_send_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("second segment should transmit");
        let mut blocks = TcpSackBlocks::empty();
        blocks
            .push(TcpSackBlock {
                left_edge: first.header.sequence,
                right_edge: first.header.sequence + first.sequence_len,
            })
            .expect("single SACK block should fit");
        blocks
            .push(TcpSackBlock {
                left_edge: second.header.sequence,
                right_edge: second.header.sequence + second.sequence_len + 1,
            })
            .expect("second SACK block should fit");
        socket.apply_sack_blocks(blocks);

        {
            let in_flight = socket
                .in_flight
                .as_ref()
                .expect("test should have data in flight");
            let mut segments = in_flight.iter();
            assert!(
                !segments
                    .next()
                    .expect("first segment should remain in flight")
                    .sacked
            );
            assert!(
                !segments
                    .next()
                    .expect("second segment should remain in flight")
                    .sacked
            );
        }

        for index in 0..3 {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 101,
                    acknowledgement: first.header.sequence,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &[],
                },
                sent_at + 2 + index,
            );
        }

        let retransmit = socket
            .pending_retransmission(sent_at + 5)
            .expect("duplicate ACKs should still retransmit the first unsacked segment");
        assert_eq!(retransmit.header.sequence, first.header.sequence);
        assert_eq!(retransmit.payload, first.payload);
    }

    #[test]
    fn valid_sack_marks_only_in_range_in_flight_segments() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::parse(&[2, 4, 0, 4]).expect("MSS option should parse"),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefghijkl")),
            12
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 7;
        let first = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("first segment should transmit");
        let second_send_at = socket
            .next_deadline_nanos()
            .expect("paced second segment should have a deadline");
        let second = socket
            .take_transmit_segment(second_send_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("second segment should transmit");
        assert!(sequence_lt(first.header.sequence, second.header.sequence));
        let mut blocks = TcpSackBlocks::empty();
        blocks
            .push(TcpSackBlock {
                left_edge: second.header.sequence,
                right_edge: second.header.sequence + second.sequence_len,
            })
            .expect("valid SACK block should fit");
        socket.apply_sack_blocks(blocks);

        let in_flight = socket
            .in_flight
            .as_ref()
            .expect("test should have data in flight");
        let mut segments = in_flight.iter();
        assert!(
            !segments
                .next()
                .expect("first segment should remain in flight")
                .sacked
        );
        assert!(
            segments
                .next()
                .expect("second segment should remain in flight")
                .sacked
        );
    }

    #[test]
    fn retransmission_timeout_clears_stale_sack_state() {
        let mut socket = established_socket();
        socket.peer_max_segment_size = 4;
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefgh")),
            8
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 7;
        let first = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("first segment should transmit");
        let second_send_at = socket
            .next_deadline_nanos()
            .expect("paced second segment should have a deadline");
        let second = socket
            .take_transmit_segment(second_send_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("second segment should transmit");
        let mut blocks = TcpSackBlocks::empty();
        blocks
            .push(TcpSackBlock {
                left_edge: second.header.sequence,
                right_edge: second.header.sequence + second.sequence_len,
            })
            .expect("single SACK block should fit");
        let sack_options = sack_options_bytes(blocks.as_slice()[0]);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: first.header.sequence,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::parse(&sack_options).expect("SACK option should parse"),
                payload: &[],
            },
            sent_at + 1,
        );
        assert!(
            socket
                .in_flight
                .as_ref()
                .expect("test should have in-flight data")
                .iter()
                .any(|segment| segment.header.sequence == second.header.sequence && segment.sacked)
        );
        let retransmit_at = socket
            .next_deadline_nanos()
            .expect("first in-flight segment should arm RTO");
        let retransmit = socket
            .pending_retransmission(retransmit_at)
            .expect("RTO should retransmit first unacknowledged segment");
        assert_eq!(retransmit.header.sequence, first.header.sequence);
        socket.mark_retransmission_queued(retransmit.header.sequence, retransmit_at);

        let in_flight = socket
            .in_flight
            .as_ref()
            .expect("test should keep in-flight data after RTO");
        assert!(in_flight.iter().all(|segment| !segment.sacked));
        assert_eq!(socket.duplicate_ack_count, 0);

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: second.header.sequence,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            retransmit_at + 1,
        );
        for index in 0..3 {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 101,
                    acknowledgement: second.header.sequence,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &[],
                },
                retransmit_at + 2 + index,
            );
        }
        // RFC 6582 section 4: duplicates that arrive before the cumulative
        // ACK passes what was outstanding at the timeout do not enter fast
        // retransmit; `second`, whose SACK mark was cleared on RTO (RFC 2018
        // section 8 / RFC 6675 section 5.1), is resent under post-timeout
        // loss recovery instead.
        assert!(!socket.fast_retransmit_pending);
        assert!(socket.in_timeout_recovery());
        let retransmit = socket
            .pending_retransmission(retransmit_at + 5)
            .expect("second segment should remain eligible for post-timeout retransmission");
        assert_eq!(retransmit.header.sequence, second.header.sequence);
        assert_eq!(retransmit.payload, second.payload);
        socket.mark_retransmission_queued(retransmit.header.sequence, retransmit_at + 5);
        assert_eq!(socket.pending_retransmission(retransmit_at + 6), None);
        let second_expiry = socket
            .next_deadline_nanos()
            .expect("the second segment is still timed");
        let timed_out = socket
            .pending_retransmission(second_expiry)
            .expect("second segment should still time out if its resend is lost");
        assert_eq!(timed_out.header.sequence, second.header.sequence);
        assert_eq!(timed_out.payload, second.payload);
    }

    #[test]
    fn old_ack_with_sack_blocks_is_ignored_after_cumulative_ack() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::parse(&[2, 4, 0, 4]).expect("MSS option should parse"),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefgh")),
            8
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 7;
        let first = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("first segment should transmit");
        let second_send_at = socket
            .next_deadline_nanos()
            .expect("paced second segment should have a deadline");
        let second = socket
            .take_transmit_segment(second_send_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("second segment should transmit");
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: second.header.sequence + second.sequence_len,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            second_send_at + 1,
        );
        assert_eq!(socket.bytes_in_flight, 0);
        let mut blocks = TcpSackBlocks::empty();
        blocks
            .push(TcpSackBlock {
                left_edge: second.header.sequence,
                right_edge: second.header.sequence + second.sequence_len,
            })
            .expect("single SACK block should fit");
        let sack_options = sack_options_bytes(blocks.as_slice()[0]);

        for index in 0..3 {
            let outcome = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 101,
                    acknowledgement: first.header.sequence,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::parse(&sack_options).expect("SACK option should parse"),
                    payload: &[],
                },
                second_send_at + 2 + index,
            );
            assert_eq!(outcome, TcpSegmentOutcome::default());
        }

        assert_eq!(socket.duplicate_ack_count, 0);
        assert_eq!(
            socket.pending_retransmission(second_send_at + TCP_INITIAL_RTO_NANOS),
            None
        );
        assert_eq!(socket.bytes_in_flight, 0);
        assert!(
            socket
                .in_flight
                .as_ref()
                .is_none_or(|queue| queue.front().is_none())
        );
    }

    #[test]
    fn queue_send_bytes_reuses_payload_storage() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        let mut payload = Bytes::from_static(b"hello");
        let payload_ptr = payload.as_ptr();
        assert_eq!(socket.queue_send_bytes(&mut payload), 5);
        assert!(payload.is_empty());
        let segment = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("established socket should transmit queued bytes");
        assert_eq!(segment.payload.as_ref(), b"hello");
        assert_eq!(segment.payload.as_ptr(), payload_ptr);
    }

    #[test]
    fn full_in_flight_queue_closes_emission_instead_of_panicking() {
        let mut socket = established_scaled_socket();
        socket.update_peer_receive_window(u16::MAX);
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"pending payload")),
            15
        );

        // Saturate the in-flight queue the way a long bulk upload does
        // once the congestion window has grown past it; before the
        // emission gate the next segment panicked on the full queue.
        let local = endpoint(49152);
        let remote = peer(80);
        for value in 0..MAX_TCP_IN_FLIGHT_SEGMENTS {
            socket
                .in_flight_mut()
                .push_back(TcpInFlightSegment::new(
                    TcpHeader {
                        source_port: local.port,
                        destination_port: remote.port,
                        sequence: value as u32,
                        acknowledgement: 0,
                        flags: TcpFlags::ACK,
                        window_size: u16::MAX,
                    },
                    TcpHeaderOptions::empty(),
                    Bytes::from_static(b"x"),
                    1,
                    test_send_snapshot(0),
                ))
                .expect("in-flight fill within capacity");
        }

        assert!(
            socket
                .take_transmit_segment(
                    TCP_INITIAL_RTO_NANOS,
                    TcpSegmentBudget::wire_segments(usize::MAX)
                )
                .is_none(),
            "a full in-flight queue must close the send window"
        );
    }

    #[test]
    fn transmit_and_in_flight_queues_preserve_capacity() {
        let mut transmit = TcpTransmitQueue::new();
        for value in 0..MAX_TCP_QUEUED_SEGMENTS {
            transmit
                .push_back(Bytes::copy_from_slice(&[value as u8]))
                .expect("transmit queue should accept capacity segment");
        }
        assert!(transmit.push_back(Bytes::from_static(b"full")).is_err());
        for value in 0..MAX_TCP_QUEUED_SEGMENTS {
            let bytes = transmit
                .pop_front()
                .expect("transmit queue should preserve queued segment");
            assert_eq!(bytes.as_ref(), &[value as u8]);
        }
        assert!(transmit.is_empty());
        assert_eq!(
            transmit.remaining_bytes_capacity(),
            TCP_TRANSMIT_BUFFER_BYTES
        );

        let mut in_flight = TcpInFlightQueue::new();
        let local = endpoint(49152);
        let remote = peer(80);
        for value in 0..MAX_TCP_IN_FLIGHT_SEGMENTS {
            in_flight
                .push_back(TcpInFlightSegment::new(
                    TcpHeader {
                        source_port: local.port,
                        destination_port: remote.port,
                        sequence: value as u32,
                        acknowledgement: 0,
                        flags: TcpFlags::ACK,
                        window_size: u16::MAX,
                    },
                    TcpHeaderOptions::empty(),
                    Bytes::copy_from_slice(&[value as u8]),
                    1,
                    test_send_snapshot(value as u64),
                ))
                .expect("in-flight queue should accept capacity segment");
        }
        assert!(
            in_flight
                .push_back(TcpInFlightSegment::new(
                    TcpHeader {
                        source_port: local.port,
                        destination_port: remote.port,
                        sequence: MAX_TCP_IN_FLIGHT_SEGMENTS as u32,
                        acknowledgement: 0,
                        flags: TcpFlags::ACK,
                        window_size: u16::MAX,
                    },
                    TcpHeaderOptions::empty(),
                    Bytes::from_static(b"full"),
                    1,
                    test_send_snapshot(0),
                ))
                .is_err()
        );
        for value in 0..MAX_TCP_QUEUED_SEGMENTS {
            let segment = in_flight
                .pop_front()
                .expect("in-flight queue should preserve queued segment");
            assert_eq!(segment.payload.as_ref(), &[value as u8]);
        }
    }

    #[test]
    fn peer_mss_option_caps_transmit_segment_size() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::parse(&[2, 4, 0, 4]).expect("MSS option should parse"),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(socket.peer_max_segment_size(), 4);
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefghij")),
            10
        );
        let first = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 1,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("queued bytes should produce a capped segment");

        assert_eq!(first.payload.as_ref(), b"abcd");
    }

    #[test]
    fn path_mtu_caps_transmit_segment_size() {
        let mut socket = established_socket();

        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefghij")),
            10
        );
        let first = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 1,
                TcpSegmentBudget::wire_segments(TcpPacket::MIN_HEADER_LEN + 4),
            )
            .expect("path MTU should allow a capped data segment");
        let second_send_at = socket
            .next_deadline_nanos()
            .expect("PMTU split second segment should have a pacing deadline");
        let second = socket
            .take_transmit_segment(
                second_send_at,
                TcpSegmentBudget::wire_segments(TcpPacket::MIN_HEADER_LEN + 4),
            )
            .expect("remaining bytes should stay queued after PMTU split");

        assert_eq!(first.payload.as_ref(), b"abcd");
        assert_eq!(second.payload.as_ref(), b"efgh");
    }

    #[test]
    fn path_mtu_reduction_queues_eager_retransmission_without_rto() {
        let mut socket = established_socket();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefgh")),
            8
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 7;
        let data = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("queued data should transmit");

        socket.mark_path_mtu_reduced(data.header.sequence, TcpPacket::MIN_HEADER_LEN + 3);
        let retransmit = socket
            .pending_retransmission_with_mtu(sent_at + 1, TcpPacket::MIN_HEADER_LEN + 3)
            .expect("PMTU reduction should trigger retransmission before RTO");

        assert_eq!(retransmit.header.sequence, data.header.sequence);
        assert_eq!(retransmit.sequence_len, 3);
        assert_eq!(retransmit.payload.as_ref(), b"abc");
    }

    #[test]
    fn path_mtu_reduction_inside_segment_clears_after_retransmission() {
        let mut socket = established_socket();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefgh")),
            8
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 7;
        let data = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("queued data should transmit");

        let small_mtu = TcpPacket::MIN_HEADER_LEN + 3;
        socket.mark_path_mtu_reduced(data.header.sequence + 3, small_mtu);
        let mut resent = alloc::vec::Vec::new();
        while let Some(retransmit) = socket.pending_retransmission_with_mtu(sent_at + 1, small_mtu)
        {
            resent.push((
                retransmit.header.sequence,
                retransmit.payload.as_ref().to_vec(),
            ));
            socket.mark_retransmission_queued(retransmit.header.sequence, sent_at + 1);
        }
        assert_eq!(
            resent,
            alloc::vec![
                (data.header.sequence, b"abc".to_vec()),
                (data.header.sequence + 3, b"def".to_vec()),
                (data.header.sequence + 6, b"gh".to_vec()),
            ]
        );

        assert_eq!(
            socket.pending_retransmission_with_mtu(sent_at + 2, small_mtu),
            None
        );
    }

    #[test]
    fn partial_ack_trims_in_flight_retransmission_payload() {
        let mut socket = established_socket();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefgh")),
            8
        );
        let data = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 1,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("queued data should transmit");
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: data.header.sequence + 3,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 2,
        );
        let retransmit_at = socket
            .next_deadline_nanos()
            .expect("partial ACK should leave the unacked tail on the RTO timer");

        let retransmit = socket
            .pending_retransmission_with_mtu(retransmit_at, TcpPacket::MIN_HEADER_LEN + 2)
            .expect("unacked tail should remain eligible for retransmission");

        assert_eq!(retransmit.header.sequence, data.header.sequence + 3);
        assert_eq!(retransmit.sequence_len, 2);
        assert_eq!(retransmit.payload.as_ref(), b"de");
    }

    #[test]
    fn ack_above_send_next_is_rejected_without_advancing_send_state() {
        let mut socket = established_socket();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefgh")),
            8
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let data = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("queued data should transmit");
        let delivered_before = socket.rate.delivered();
        let send_unacknowledged_before = socket.send_unacknowledged;
        let peer_receive_window_before = socket.peer_receive_window();
        let mut blocks = TcpSackBlocks::empty();
        blocks
            .push(TcpSackBlock {
                left_edge: data.header.sequence,
                right_edge: data.header.sequence + data.sequence_len,
            })
            .expect("single SACK block should fit");
        let sack_options = sack_options_bytes(blocks.as_slice()[0]);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: data.header.sequence + data.sequence_len + 1,
                flags: TcpFlags::ACK,
                window_size: 1,
                options: TcpOptions::parse(&sack_options).expect("SACK option should parse"),
                payload: &[],
            },
            sent_at + 1,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.send_unacknowledged, send_unacknowledged_before);
        assert_eq!(socket.bytes_in_flight, data.sequence_len);
        assert_eq!(socket.rate.delivered(), delivered_before);
        assert_eq!(socket.peer_receive_window(), peer_receive_window_before);
        let in_flight = socket
            .in_flight
            .as_ref()
            .and_then(TcpInFlightQueue::front)
            .expect("invalid ACK must leave data in flight");
        assert_eq!(in_flight.header.sequence, data.header.sequence);
        assert!(!in_flight.sacked);
        assert!(socket.pending_ack().is_some());

        let retransmit_at = socket
            .next_deadline_nanos()
            .expect("invalid ACK must leave original RTO armed");
        let retransmit = socket
            .pending_retransmission(retransmit_at)
            .expect("original in-flight data must remain retransmittable");
        assert_eq!(retransmit.header.sequence, data.header.sequence);
        assert_eq!(retransmit.payload, data.payload);
    }

    #[test]
    fn ack_above_send_next_preserves_pmtu_retransmission_marker() {
        let mut socket = established_socket();
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefgh")),
            8
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let data = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("queued data should transmit");
        let small_mtu = TcpPacket::MIN_HEADER_LEN + 3;
        socket.mark_path_mtu_reduced(data.header.sequence, small_mtu);

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: data.header.sequence + data.sequence_len + 1,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            sent_at + 1,
        );

        assert_eq!(socket.pmtu_retransmit_pending, 3);
        let retransmit = socket
            .pending_retransmission_with_mtu(sent_at + 2, small_mtu)
            .expect("invalid ACK must not clear PMTU-triggered retransmission");
        assert_eq!(retransmit.header.sequence, data.header.sequence);
        assert_eq!(retransmit.payload.as_ref(), b"abc");
    }

    #[derive(Clone, Debug)]
    struct RecordingCongestion<C> {
        inner: C,
        rto_events: usize,
        fast_retransmit_events: usize,
    }

    impl<C> RecordingCongestion<C> {
        const fn new(inner: C) -> Self {
            Self {
                inner,
                rto_events: 0,
                fast_retransmit_events: 0,
            }
        }
    }

    impl<C: CongestionControl> CongestionControl for RecordingCongestion<C> {
        fn algorithm_name(&self) -> &'static str {
            self.inner.algorithm_name()
        }

        fn on_packet_sent(&mut self, packet: PacketSent) {
            self.inner.on_packet_sent(packet);
        }

        fn on_ack(&mut self, sample: AckSample) -> RecoveryAction {
            self.inner.on_ack(sample)
        }

        fn on_congestion_event(&mut self, event: CongestionEvent) -> RecoveryAction {
            if let CongestionEvent::RecoveryStarted { trigger, .. } = event {
                match trigger {
                    RecoveryTrigger::RetransmissionTimeout => self.rto_events += 1,
                    RecoveryTrigger::FastRetransmit => self.fast_retransmit_events += 1,
                }
            }
            self.inner.on_congestion_event(event)
        }

        fn congestion_window(&self) -> CongestionWindow {
            self.inner.congestion_window()
        }

        fn pacing_rate(&self) -> Option<PacingRate> {
            self.inner.pacing_rate()
        }

        fn limits_delivery(&self) -> bool {
            self.inner.limits_delivery()
        }
    }

    #[test]
    fn path_mtu_reduction_resegments_all_oversized_records_without_timeout_event() {
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let sack_permitted = TcpOptions::parse(&[4, 2, 0, 0]).expect("SACK-permitted should parse");
        let controller =
            RecordingCongestion::new(FixedPacing::new(CongestionWindow::new(4 * mss), None));
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, controller);
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: sack_permitted,
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();

        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let first = send_flight(&mut socket, 4, sent_at);
        let rto = socket.retransmission_timer.timeout_nanos();

        // SACK the third segment so we verify SACKed segments are split
        // without changing `sacked_bytes` and are not unnecessarily resent.
        let sack_options = sack_options_bytes(TcpSackBlock {
            left_edge: first + 2 * mss,
            right_edge: first + 3 * mss,
        });
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: first,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::parse(&sack_options).expect("SACK option should parse"),
                payload: &[],
            },
            sent_at + 1,
        );
        assert_eq!(socket.sacked_bytes, mss);

        let new_payload_mss = 512usize;
        let small_mtu = TcpPacket::MIN_HEADER_LEN + new_payload_mss;
        let pmtu_at = sent_at + 10;
        socket.mark_path_mtu_reduced(first, small_mtu);

        // Every in-flight record (including SACKed ones) must now be <= new_payload_mss,
        // and byte accounting must remain exact.
        assert_eq!(socket.bytes_in_flight, 4 * mss);
        assert_eq!(socket.sacked_bytes, mss);
        assert!(
            socket
                .in_flight
                .as_ref()
                .expect("in-flight segments should exist")
                .iter()
                .all(|segment| segment.payload.len() <= new_payload_mss)
        );

        let mut resent_ranges = alloc::vec::Vec::new();
        while let Some(resend) = socket.pending_retransmission_with_mtu(pmtu_at, small_mtu) {
            assert!(resend.payload.len() <= new_payload_mss);
            resent_ranges.push((resend.header.sequence, resend.sequence_len));
            socket.mark_retransmission_queued(resend.header.sequence, pmtu_at);
        }

        // All three unsacked segments (0, 1, 3) were re-segmented into 3 chunks
        // each (512 + 512 + 436) and resent as one PMTU event; the SACKed third
        // segment was skipped.
        assert_eq!(resent_ranges.len(), 9);
        let resent_bytes: u32 = resent_ranges.iter().map(|(_, len)| *len).sum();
        assert_eq!(resent_bytes, 3 * mss);
        assert!(
            resent_ranges
                .iter()
                .all(|(seq, _)| !(*seq >= first + 2 * mss && *seq < first + 3 * mss)),
            "already-SACKed segment should not be retransmitted for PMTU"
        );
        assert_eq!(
            socket.congestion.rto_events, 0,
            "PMTU retransmission must not fire a RetransmissionTimeout congestion event"
        );
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(pmtu_at + rto),
            "PMTU retransmission must not back off the RTO timer"
        );
        assert_eq!(
            socket.pending_retransmission_with_mtu(pmtu_at + 1, small_mtu),
            None
        );
    }

    #[test]
    fn multiple_losses_after_one_rto_fire_single_timeout_congestion_event() {
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let sack_permitted = TcpOptions::parse(&[4, 2, 0, 0]).expect("SACK-permitted should parse");
        let controller = RecordingCongestion::new(crate::NewReno::new(mss));
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, controller);
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: sack_permitted,
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();

        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        let first = send_flight(&mut socket, 4, sent_at);
        let rto = socket.retransmission_timer.timeout_nanos();

        // SACK the fourth segment before RTO so its SACK mark is cleared on
        // timeout while `delivered` remains true; previously its stale
        // per-segment timestamp fired a fresh RTO as soon as earlier segments
        // were acknowledged.
        let sack_options = sack_options_bytes(TcpSackBlock {
            left_edge: first + 3 * mss,
            right_edge: first + 4 * mss,
        });
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: first,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::parse(&sack_options).expect("SACK option should parse"),
                payload: &[],
            },
            sent_at + 1,
        );

        let t1 = sent_at + rto;
        let timed_out = socket
            .pending_retransmission(t1)
            .expect("the connection RTO should fire at sent_at + rto");
        assert_eq!(timed_out.header.sequence, first);
        socket.mark_retransmission_queued(first, t1);
        assert_eq!(socket.congestion.rto_events, 1);
        assert_eq!(socket.next_deadline_nanos(), Some(t1 + 2 * rto));
        // NewReno reduces cwnd to 1 MSS on RTO, so no further segment can go yet.
        assert_eq!(socket.pending_retransmission(t1), None);

        // ACK for the first segment arrives: RFC 6298 section 5.3 restarts the
        // connection RTO timer, NewReno opens cwnd to 2 MSS, and segment 1
        // goes as LostAfterTimeout rather than a fresh timeout.
        let t2 = t1 + 50_000_000;
        let _ = deliver_segment(&mut socket, peer_ack(first + mss, u16::MAX), t2);
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(t2 + socket.retransmission_timer.timeout_nanos())
        );
        let second = socket
            .pending_retransmission(t2)
            .expect("the second lost segment should resend as LostAfterTimeout");
        assert_eq!(second.header.sequence, first + mss);
        socket.mark_retransmission_queued(second.header.sequence, t2);
        assert_eq!(socket.congestion.rto_events, 1);

        // ACK for segment 1 opens cwnd further and restarts the connection RTO
        // timer again, releasing segment 2 as LostAfterTimeout.
        let t3 = t2 + 50_000_000;
        let _ = deliver_segment(&mut socket, peer_ack(first + 2 * mss, u16::MAX), t3);
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(t3 + socket.retransmission_timer.timeout_nanos())
        );
        let third = socket
            .pending_retransmission(t3)
            .expect("the third lost segment should resend as LostAfterTimeout");
        assert_eq!(third.header.sequence, first + 2 * mss);
        socket.mark_retransmission_queued(third.header.sequence, t3);
        assert_eq!(socket.congestion.rto_events, 1);

        // ACK covering segment 2 leaves segment 3 (whose SACK was cleared by
        // the RTO and was not re-SACKed) unacknowledged: it resends as
        // `LostAfterTimeout` rather than firing a fresh timeout, and the
        // connection timer stays at `t4 + RTO`.
        let t4 = t3 + 50_000_000;
        let _ = deliver_segment(&mut socket, peer_ack(first + 3 * mss, u16::MAX), t4);
        let fourth = socket
            .pending_retransmission(t4)
            .expect("the fourth segment (SACK cleared on RTO) should resend as LostAfterTimeout");
        assert_eq!(fourth.header.sequence, first + 3 * mss);
        socket.mark_retransmission_queued(fourth.header.sequence, t4);
        assert_eq!(socket.congestion.rto_events, 1);
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(t4 + socket.retransmission_timer.timeout_nanos())
        );

        let t5 = t4 + 50_000_000;
        let _ = deliver_segment(&mut socket, peer_ack(first + 4 * mss, u16::MAX), t5);
        assert_eq!(socket.congestion.rto_events, 1);
        assert_eq!(socket.next_deadline_nanos(), None);
        assert!(!socket.retransmission_timer_armed());
    }

    #[test]
    fn ack_of_new_data_restarts_connection_rto_timer_per_rfc_6298() {
        let mss = TCP_RECEIVE_SEGMENT_BYTES as u32;
        let mut socket = established_window_socket(4, TcpOptions::empty());
        let sent_at = TCP_INITIAL_RTO_NANOS + 100;
        let first = send_flight(&mut socket, 1, sent_at);
        let initial_rto = socket.retransmission_timer.timeout_nanos();
        assert_eq!(socket.next_deadline_nanos(), Some(sent_at + initial_rto));

        // RFC 6298 section 5.1: sending a second segment while the timer is
        // already running leaves the deadline at the first segment's expiry.
        let more = alloc::vec![0x33u8; TCP_RECEIVE_SEGMENT_BYTES];
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::copy_from_slice(&more)),
            more.len()
        );
        let second = socket
            .take_transmit_segment(sent_at + 10_000_000, full_segment_budget())
            .expect("second segment should transmit");
        assert_eq!(second.header.sequence, first + mss);
        assert_eq!(socket.next_deadline_nanos(), Some(sent_at + initial_rto));

        // RFC 6298 section 5.3: an ACK acknowledging new data while
        // unacknowledged data remains restarts the timer to `now + RTO`.
        let ack_at = sent_at + initial_rto - 10_000_000;
        let _ = deliver_segment(&mut socket, peer_ack(first + mss, u16::MAX), ack_at);
        let updated_rto = socket.retransmission_timer.timeout_nanos();
        assert_eq!(socket.next_deadline_nanos(), Some(ack_at + updated_rto));
        assert_eq!(socket.pending_retransmission(sent_at + initial_rto), None);

        // RFC 6298 section 5.2: once all outstanding data is acknowledged,
        // the retransmission timer is turned off.
        let _ = deliver_segment(&mut socket, peer_ack(first + 2 * mss, u16::MAX), ack_at + 1);
        assert_eq!(socket.next_deadline_nanos(), None);
        assert!(!socket.retransmission_timer_armed());
    }

    #[test]
    fn synchronized_state_drops_payload_without_ack_bit() {
        let mut socket = established_socket();
        let receive_next_before = socket.receive_next;
        let peer_receive_window_before = socket.peer_receive_window();

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next_before,
                acknowledgement: 0,
                flags: TcpFlags::PSH,
                window_size: 1,
                options: TcpOptions::empty(),
                payload: b"abc",
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.receive_next, receive_next_before);
        assert_eq!(socket.receive(16, TCP_INITIAL_RTO_NANOS + 2), None);
        assert_eq!(socket.peer_receive_window(), peer_receive_window_before);
        assert_eq!(socket.pending_ack(), None);
    }

    #[test]
    fn synchronized_state_drops_fin_without_ack_bit() {
        let mut socket = established_socket();
        let receive_next_before = socket.receive_next;

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next_before,
                acknowledgement: 0,
                flags: TcpFlags::FIN,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::Established);
        assert_eq!(socket.receive_next, receive_next_before);
        assert_eq!(socket.receive(16, TCP_INITIAL_RTO_NANOS + 2), None);
        assert_eq!(socket.pending_ack(), None);
    }

    #[test]
    fn synchronized_state_drops_out_of_window_rst() {
        let mut socket = established_socket();
        let receive_next_before = socket.receive_next;
        let far_sequence = receive_next_before
            .wrapping_add(u32::from(socket.advertised_window()) << TCP_LOCAL_WINDOW_SCALE)
            .wrapping_add(1);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: far_sequence,
                acknowledgement: 0,
                flags: TcpFlags::RST,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::Established);
        assert_eq!(socket.receive_next, receive_next_before);
        assert_eq!(socket.pending_ack(), None);
    }

    #[test]
    fn synchronized_state_accepts_in_window_rst() {
        let mut socket = established_socket();
        let receive_next_before = socket.receive_next;

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next_before,
                acknowledgement: 0,
                flags: TcpFlags::RST,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(socket.state(), TcpState::Closed);
        assert!(outcome.recovery.is_some());
    }

    #[test]
    fn synchronized_state_answers_in_window_syn_with_challenge_ack() {
        let mut socket = established_socket();
        let receive_next_before = socket.receive_next;

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next_before,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::Established);
        let ack = socket
            .pending_ack()
            .expect("an in-window SYN must draw a challenge ACK");
        assert_eq!(ack.acknowledgement, receive_next_before);
        assert_eq!(ack.sequence, socket.send_next);
    }

    #[test]
    fn synchronized_state_answers_bare_syn_with_challenge_ack() {
        let mut socket = established_socket();
        let far_sequence = socket.receive_next.wrapping_add(1 << 30);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: far_sequence,
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::Established);
        assert!(socket.pending_ack().is_some());
    }

    #[test]
    fn synchronized_state_answers_in_window_rst_off_the_next_sequence_with_challenge_ack() {
        let mut socket = established_socket();
        let receive_next_before = socket.receive_next;

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next_before.wrapping_add(1000),
                acknowledgement: 0,
                flags: TcpFlags::RST,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::Established);
        let ack = socket
            .pending_ack()
            .expect("an in-window RST off RCV.NXT must draw a challenge ACK");
        assert_eq!(ack.acknowledgement, receive_next_before);
    }

    #[test]
    fn syn_received_answers_in_window_rst_off_the_next_sequence_with_challenge_ack() {
        let mut socket = TcpSocket::accept(endpoint(8080), peer(49152), 11, 99, BbrV3::new(1460));
        socket.mark_syn_ack_queued(0);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 49152,
                destination_port: 8080,
                sequence: 12,
                acknowledgement: 0,
                flags: TcpFlags::RST,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::SynReceived);
        assert!(socket.pending_ack().is_some());
    }

    #[test]
    fn ack_older_than_the_peer_window_drops_the_segment_and_draws_an_ack() {
        let mut socket = established_socket();
        let receive_next_before = socket.receive_next;
        // SND.UNA is 8, so this wraps below zero: the comparison has to
        // survive the sequence space's wraparound.
        let ancient = socket
            .send_unacknowledged
            .wrapping_sub(socket.max_peer_receive_window + 1);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next_before,
                acknowledgement: ancient,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"forged",
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.receive_next, receive_next_before);
        assert_eq!(socket.receive(16, TCP_INITIAL_RTO_NANOS + 2), None);
        let ack = socket
            .pending_ack()
            .expect("an ACK outside the acceptable range must draw an ACK");
        assert_eq!(ack.acknowledgement, receive_next_before);
    }

    #[test]
    fn ack_within_the_peer_window_behind_send_unacknowledged_still_delivers_payload() {
        let mut socket = established_socket();
        let behind = socket.send_unacknowledged.wrapping_sub(1000);
        let receive_next = socket.receive_next;

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next,
                acknowledgement: behind,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"late",
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        let received = socket
            .receive(16, TCP_INITIAL_RTO_NANOS + 2)
            .expect("a reordered old ACK is within RFC 5961's range");
        assert_eq!(received.as_ref(), b"late");
    }

    #[test]
    fn challenge_acks_are_limited_per_connection_and_per_interval() {
        let forge = |socket: &mut TcpSocket<BbrV3>, now_nanos: u64| {
            let receive_next = socket.receive_next;
            let _ = deliver_segment(
                socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: receive_next,
                    acknowledgement: 0,
                    flags: TcpFlags::SYN,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &[],
                },
                now_nanos,
            );
            let sent = socket.pending_ack().is_some();
            if sent {
                socket.mark_ack_queued();
            }
            sent
        };
        let now = TCP_INITIAL_RTO_NANOS + 1;
        let mut attacked = established_socket();
        let mut bystander = established_socket();

        let sent = (0..u64::from(TCP_CHALLENGE_ACK_LIMIT) * 3)
            .filter(|_| forge(&mut attacked, now))
            .count();
        assert_eq!(sent, usize::from(TCP_CHALLENGE_ACK_LIMIT));

        // The attacked connection's exhausted budget says nothing about
        // another connection's.
        assert!(forge(&mut bystander, now));
        // The budget renews with the next interval.
        assert!(forge(&mut attacked, now + TCP_CHALLENGE_ACK_INTERVAL_NANOS));
    }

    #[test]
    fn synchronized_state_rejects_out_of_window_syn_with_ack() {
        let mut socket = established_socket();
        let receive_next_before = socket.receive_next;
        let far_sequence = receive_next_before
            .wrapping_add(u32::from(socket.advertised_window()) << TCP_LOCAL_WINDOW_SCALE)
            .wrapping_add(1);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: far_sequence,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::Established);
        let ack = socket
            .pending_ack()
            .expect("out-of-window SYN must request an ACK");
        assert_eq!(ack.acknowledgement, receive_next_before);
    }

    #[test]
    fn peer_window_scale_expands_tracked_receive_window() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: 4,
                options: TcpOptions::parse(&[3, 3, 3, 0]).expect("window scale should parse"),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(socket.peer_window_scale(), 3);
        // RFC 7323 §2.2: the SYN-ACK's own window field is never scaled.
        assert_eq!(socket.peer_receive_window(), 4);

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: 4,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(socket.peer_receive_window(), 32);
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefghijklmnopqrstuvwxyz")),
            26
        );
        let segment = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 1,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("scaled peer receive window should allow data");

        assert_eq!(segment.payload.len(), 26);
    }

    #[test]
    fn advertised_window_stays_unscaled_without_peer_wscale() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(socket.state(), TcpState::Established);
        assert_eq!(socket.local_window_scale(), 0);
        // Large enough that the pre-fix scaled window drops below the
        // u16 cap and would fail the unscaled assertion.
        let payload = [0_u8; 1460];
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &payload,
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );
        assert_eq!(
            socket.advertised_window(),
            u16::MAX,
            "without negotiated scaling the raw window must not be shifted"
        );
    }

    #[test]
    fn advertised_window_scales_after_peer_wscale() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::parse(&[3, 3, 3, 0]).expect("window scale should parse"),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(socket.state(), TcpState::Established);
        assert_eq!(socket.local_window_scale(), TCP_LOCAL_WINDOW_SCALE);
        assert_eq!(
            socket.advertised_window(),
            receive_window_size(0, TCP_LOCAL_WINDOW_SCALE),
        );
    }

    #[test]
    fn syn_ack_window_is_unscaled_even_when_negotiated() {
        let mut child = TcpSocket::accept(endpoint(80), peer(49152), 101, 700, BbrV3::new(1460));
        child.record_peer_options(TcpPacket {
            source_port: 49152,
            destination_port: 80,
            sequence: 100,
            acknowledgement: 0,
            flags: TcpFlags::SYN,
            window_size: u16::MAX,
            options: TcpOptions::parse(&[3, 3, 3, 0]).expect("window scale should parse"),
            payload: &[],
        });

        assert_eq!(child.local_window_scale(), TCP_LOCAL_WINDOW_SCALE);
        let syn_ack = child
            .pending_syn_ack()
            .expect("accepted child owes a SYN-ACK");
        assert_eq!(
            syn_ack.window_size,
            receive_window_size(0, 0),
            "the window field in a SYN segment is never scaled"
        );
    }

    #[test]
    fn peer_receive_window_caps_transmitted_send_bytes() {
        let mut socket = established_socket();
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: 4,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(socket.peer_receive_window(), 4);
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefghij")),
            10
        );
        let first = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 2,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("peer receive window should allow a capped segment");
        assert_eq!(first.payload.as_ref(), b"abcd");
        assert_eq!(
            socket.take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 3,
                TcpSegmentBudget::wire_segments(usize::MAX)
            ),
            None
        );
    }

    #[test]
    fn zero_peer_receive_window_buffers_until_window_update() {
        let mut socket = established_socket();
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: 0,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(socket.peer_receive_window(), 0);
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefghij")),
            10
        );
        assert_eq!(
            socket.take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 2,
                TcpSegmentBudget::wire_segments(usize::MAX)
            ),
            None
        );

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: 10,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 3,
        );
        let segment = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 4,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("window update should release locally buffered bytes");

        assert_eq!(segment.payload.as_ref(), b"abcdefghij");
    }

    #[test]
    fn zero_peer_receive_window_probe_sends_one_byte_after_rto() {
        let mut socket = established_socket();
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: 0,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );
        assert_eq!(socket.queue_send_bytes(&mut Bytes::from_static(b"abc")), 3);

        let rto = socket.retransmission_timer.timeout_nanos();
        let first_deadline = TCP_INITIAL_RTO_NANOS + 2 + rto;
        assert_eq!(
            socket.take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 2,
                TcpSegmentBudget::wire_segments(usize::MAX)
            ),
            None
        );
        assert_eq!(socket.next_deadline_nanos(), Some(first_deadline));

        let probe = socket
            .take_transmit_segment(first_deadline, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("persist timer should send a one-byte probe");
        assert_eq!(probe.payload.as_ref(), b"a");
        assert_eq!(probe.header.sequence, 8);
        assert_eq!(probe.sequence_len, 1);
        assert!(!probe.retransmission);
        assert_eq!(socket.bytes_in_flight, 0);
        assert_eq!(socket.send_next, 8);

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: 0,
                options: TcpOptions::empty(),
                payload: &[],
            },
            first_deadline + 1,
        );
        assert_eq!(socket.next_deadline_nanos(), Some(first_deadline + rto * 2));
        assert_eq!(
            socket.take_transmit_segment(
                first_deadline + rto,
                TcpSegmentBudget::wire_segments(usize::MAX)
            ),
            None
        );
        let second = socket
            .take_transmit_segment(
                first_deadline + rto * 2,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("persist probe should exponentially back off");
        assert_eq!(second.payload.as_ref(), b"a");
        assert_eq!(second.header.sequence, 8);
    }

    #[test]
    fn zero_peer_receive_window_probe_clears_when_window_opens() {
        let mut socket = established_socket();
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: 0,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );
        assert_eq!(socket.queue_send_bytes(&mut Bytes::from_static(b"abc")), 3);
        let deadline = TCP_INITIAL_RTO_NANOS + 2 + socket.retransmission_timer.timeout_nanos();
        assert_eq!(
            socket.take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 2,
                TcpSegmentBudget::wire_segments(usize::MAX)
            ),
            None
        );
        let _probe = socket
            .take_transmit_segment(deadline, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("persist timer should send a one-byte probe");

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 9,
                flags: TcpFlags::ACK,
                window_size: 32,
                options: TcpOptions::empty(),
                payload: &[],
            },
            deadline + 1,
        );
        assert_eq!(socket.peer_receive_window(), 32);
        assert_eq!(socket.next_deadline_nanos(), None);

        let segment = socket
            .take_transmit_segment(deadline + 2, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("opened window should transmit queued data normally");
        assert_eq!(segment.payload.as_ref(), b"bc");
        assert_eq!(segment.header.sequence, 9);
    }

    fn peer_ack(acknowledgement: u32, window_size: u16) -> TcpPacket<'static> {
        TcpPacket {
            source_port: 80,
            destination_port: 49152,
            sequence: 101,
            acknowledgement,
            flags: TcpFlags::ACK,
            window_size,
            options: TcpOptions::empty(),
            payload: &[],
        }
    }

    #[test]
    fn window_update_at_snd_una_retires_probe_and_keeps_stream_intact() {
        let mut socket = established_socket();
        let _ = deliver_segment(&mut socket, peer_ack(8, 0), TCP_INITIAL_RTO_NANOS + 1);
        assert_eq!(socket.queue_send_bytes(&mut Bytes::from_static(b"abc")), 3);
        let deadline = TCP_INITIAL_RTO_NANOS + 2 + socket.retransmission_timer.timeout_nanos();
        assert_eq!(
            socket.take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 2,
                TcpSegmentBudget::wire_segments(usize::MAX)
            ),
            None
        );
        let probe = socket
            .take_transmit_segment(deadline, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("persist timer should send a one-byte probe");
        assert_eq!(probe.payload.as_ref(), b"a");
        assert_eq!(probe.header.sequence, 8);

        // The window reopens with an ACK that acknowledges nothing new.
        let _ = deliver_segment(&mut socket, peer_ack(8, 32), deadline + 1);
        assert_eq!(socket.peer_receive_window(), 32);

        let mut delivered = alloc::vec::Vec::new();
        let first = socket
            .take_transmit_segment(deadline + 2, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("opened window should transmit queued data normally");
        assert_eq!(first.header.sequence, 8);
        delivered.extend_from_slice(&first.payload);
        assert_eq!(socket.queue_send_bytes(&mut Bytes::from_static(b"def")), 3);
        let second = socket
            // Past the pacing interval the first segment scheduled.
            .take_transmit_segment(
                deadline + 1_000_000_000,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("opened window should transmit later data normally");
        assert_eq!(second.header.sequence, 8 + first.payload.len() as u32);
        delivered.extend_from_slice(&second.payload);
        assert_eq!(delivered, b"abcdef");

        let _ = deliver_segment(&mut socket, peer_ack(14, 32), deadline + 2_000_000_000);
        assert_eq!(socket.send_unacknowledged, 14);
        assert_eq!(socket.send_next, 14);
        assert_eq!(socket.bytes_in_flight, 0);
        assert!(socket.transmit_queue_is_empty());
        assert!(
            socket
                .in_flight
                .as_ref()
                .is_none_or(|queue| queue.front().is_none())
        );
    }

    #[test]
    fn probe_at_sequence_wraparound_is_acknowledged() {
        let mut socket = established_socket();
        let _ = deliver_segment(&mut socket, peer_ack(8, 0), TCP_INITIAL_RTO_NANOS + 1);
        socket.send_unacknowledged = u32::MAX;
        socket.send_next = u32::MAX;
        assert_eq!(socket.queue_send_bytes(&mut Bytes::from_static(b"abc")), 3);
        let deadline = TCP_INITIAL_RTO_NANOS + 2 + socket.retransmission_timer.timeout_nanos();
        assert_eq!(
            socket.take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 2,
                TcpSegmentBudget::wire_segments(usize::MAX)
            ),
            None
        );
        let probe = socket
            .take_transmit_segment(deadline, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("persist timer should send a one-byte probe");
        assert_eq!(probe.payload.as_ref(), b"a");
        assert_eq!(probe.header.sequence, u32::MAX);

        // ACK 0 acknowledges the probe byte, and its window update must
        // not be discarded as an acknowledgement of unsent data.
        let _ = deliver_segment(&mut socket, peer_ack(0, 32), deadline + 1);
        assert_eq!(socket.peer_receive_window(), 32);
        assert_eq!(socket.send_unacknowledged, 0);
        assert_eq!(socket.send_next, 0);

        let segment = socket
            .take_transmit_segment(deadline + 2, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("opened window should transmit the rest of the queue");
        assert_eq!(segment.payload.as_ref(), b"bc");
        assert_eq!(segment.header.sequence, 0);
    }

    #[test]
    fn zero_peer_receive_window_probes_queued_fin() {
        let mut socket = established_socket();
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: 0,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );
        socket.close_send();
        assert_eq!(socket.state(), TcpState::FinWait1);

        let deadline = TCP_INITIAL_RTO_NANOS + 2 + socket.retransmission_timer.timeout_nanos();
        assert_eq!(
            socket.take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 2,
                TcpSegmentBudget::wire_segments(usize::MAX)
            ),
            None
        );
        let probe = socket
            .take_transmit_segment(deadline, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("persist timer should probe queued FIN");
        assert!(probe.payload.is_empty());
        assert!(probe.header.flags.contains(TcpFlags::FIN));
        assert_eq!(probe.header.sequence, 8);
        assert_eq!(socket.send_next, 8);
        assert!(!socket.fin_queued);

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 9,
                flags: TcpFlags::ACK,
                window_size: 0,
                options: TcpOptions::empty(),
                payload: &[],
            },
            deadline + 1,
        );
        assert_eq!(socket.state(), TcpState::FinWait2);
        assert_eq!(socket.send_next, 9);
        assert!(socket.fin_queued);
    }

    #[test]
    fn local_transmit_buffer_capacity_preserves_unqueued_tail() {
        let mut socket = established_socket();
        let mut payload = BytesMut::with_capacity(TCP_TRANSMIT_BUFFER_BYTES + 1);
        payload.resize(TCP_TRANSMIT_BUFFER_BYTES + 1, 0x5a);
        let mut payload = payload.freeze();

        assert_eq!(
            socket.queue_send_bytes(&mut payload),
            TCP_TRANSMIT_BUFFER_BYTES
        );
        assert_eq!(payload.len(), 1);
        assert_eq!(socket.queue_send_bytes(&mut Bytes::from_static(b"x")), 0);

        let segment = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 1,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("local transmit buffer should drain through normal send path");
        assert_eq!(segment.payload.len(), TCP_RECEIVE_SEGMENT_BYTES);
        assert_eq!(socket.queue_send_bytes(&mut Bytes::from_static(b"x")), 1);
    }

    /// #158: a request/response exchange must be paced by the path, not
    /// by its own handshake.
    ///
    /// The SYN-ACK acknowledges one byte — the sequence number the SYN
    /// consumed — after one round trip. Taken as a delivery-rate sample
    /// that reads as one byte per round trip, three to four orders of
    /// magnitude below any real path, and because every later
    /// acknowledgement of a ping-pong flow *is* application-limited,
    /// nothing can ever revise it. `bench-x86-64-linux` measured the
    /// consequence: with a 6.5 ms handshake the pacing rate came out at
    /// 441 B/s, each sixteen-byte request waited 36.3 ms for its pacing
    /// deadline, and `tcp-latency`'s five thousand round trips needed
    /// 181 s against a 180 s deadline.
    #[test]
    fn a_request_response_flow_is_not_paced_by_its_handshake() {
        const HANDSHAKE_RTT_NANOS: u64 = 6_500_000;
        const REQUEST: [u8; 16] = [7; 16];

        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            HANDSHAKE_RTT_NANOS,
        );
        socket.mark_ack_queued();

        // A window's worth of data one round trip apart, which is what a
        // connection that has delivered nothing may assume — not the one
        // byte its handshake happened to acknowledge.
        let rate = socket
            .congestion()
            .pacing_rate()
            .expect("the handshake round trip is enough to pace the first window");
        // Draft-ietf-ccwg-bbr `InitPacingRate`: the startup pacing gain
        // (2.77) over the initial window per smoothed round trip.
        assert_eq!(
            rate.bytes_per_second(),
            1460 * 10 * 1_000_000_000 / HANDSHAKE_RTT_NANOS * 2770 / 1000,
            "the initial rate is the initial window over the handshake round trip, \
             with the startup gain"
        );

        // The exchange itself: request, reply, request. The second
        // request is the one the pacing deadline used to hold.
        let request_at = HANDSHAKE_RTT_NANOS;
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(&REQUEST)),
            REQUEST.len()
        );
        let first = socket
            .take_transmit_segment(request_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("the first request should transmit");
        assert_eq!(first.payload.as_ref(), &REQUEST);

        let reply_at = request_at + HANDSHAKE_RTT_NANOS;
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8 + REQUEST.len() as u32,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &REQUEST,
            },
            reply_at,
        );

        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(&REQUEST)),
            REQUEST.len()
        );
        let second = socket
            .take_transmit_segment(reply_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("the next request must not wait on a pacing deadline of its own");
        assert_eq!(second.payload.as_ref(), &REQUEST);
    }

    /// The other half: a flow that does fill its window is still paced
    /// by what the path delivered, so the fix above does not turn the
    /// pacing rate into a constant.
    #[test]
    fn a_bulk_flow_is_paced_by_the_delivery_rate_it_measured() {
        const HANDSHAKE_RTT_NANOS: u64 = 6_500_000;

        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            HANDSHAKE_RTT_NANOS,
        );
        socket.mark_ack_queued();

        let payload = [9u8; TCP_RECEIVE_SEGMENT_BYTES * 4];
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::copy_from_slice(&payload)),
            payload.len()
        );
        let sent_at = HANDSHAKE_RTT_NANOS;
        let segment = socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("the first window should transmit");
        let acked = segment.sequence_len;

        // The application still has data queued when the acknowledgement
        // lands, so this sample measures the path.
        let delivery_rtt_nanos = 200_000;
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8 + acked,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            sent_at + delivery_rtt_nanos,
        );

        let rate = socket
            .congestion()
            .pacing_rate()
            .expect("a delivered window paces the flow");
        // `SetPacingRateWithGain`: the startup gain (2.77) over the
        // measured bandwidth, less the 1% pacing margin. The one segment
        // left an idle connection, so its sample runs from its own send.
        assert_eq!(
            rate.bytes_per_second(),
            u64::from(acked) * 1_000_000_000 / delivery_rtt_nanos * 2770 / 1000 * 99 / 100,
            "a bandwidth-limited sample must replace the initial estimate"
        );
    }

    #[test]
    fn closed_peer_window_reports_the_persist_deadline_not_a_past_pacing_time() {
        let mut socket = established_fixed_pacing_socket(PacingRate::from_bytes_per_second(1_000));
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefgh")),
            8
        );
        let sent_at = TCP_INITIAL_RTO_NANOS + 1;
        socket
            .take_transmit_segment(sent_at, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("first paced segment should transmit immediately");
        // The peer acknowledges everything and closes its window, long
        // after the pacing time the send left behind.
        let now = sent_at + 1_000_000_000;
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 16,
                flags: TcpFlags::ACK,
                window_size: 0,
                options: TcpOptions::empty(),
                payload: &[],
            },
            now,
        );
        assert_eq!(socket.queue_send_bytes(&mut Bytes::from_static(b"ijkl")), 4);
        assert_eq!(
            socket.take_transmit_segment(now, TcpSegmentBudget::wire_segments(usize::MAX)),
            None
        );

        let deadline = socket
            .next_deadline_nanos()
            .expect("queued data behind a closed window keeps the persist timer");
        assert!(
            deadline > now,
            "deadline {deadline} must lie after now {now}, not at the stale pacing time"
        );
        assert_eq!(
            Some(deadline),
            socket.persist_timer.map(TcpPersistTimer::deadline_nanos)
        );
    }

    #[test]
    fn pacing_rate_delays_next_data_segment() {
        // Four payload bytes a segment at 1000 B/s: 4 ms of line time a
        // segment and, at two segments, an 8 ms burst allowance.
        let mut socket = established_fixed_pacing_socket(PacingRate::from_bytes_per_second(1_000));
        let start = TCP_INITIAL_RTO_NANOS + 1;
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefghijkl")),
            12
        );
        for expected in [b"abcd", b"efgh"] {
            let segment = socket
                .take_transmit_segment(start, FOUR_BYTE_SEGMENTS)
                .expect("the burst allowance covers two segments");
            assert_eq!(segment.payload.as_ref(), expected);
        }
        assert_eq!(socket.next_deadline_nanos(), Some(start + 8_000_000));
        assert_eq!(
            socket.take_transmit_segment(start + 1, FOUR_BYTE_SEGMENTS),
            None,
            "the burst is spent and its line time is not yet paid back"
        );

        let third = socket
            .take_transmit_segment(start + 8_000_000, FOUR_BYTE_SEGMENTS)
            .expect("paying the burst back releases the next one");
        assert_eq!(third.payload.as_ref(), b"ijkl");
    }

    /// One segment carries four payload bytes: a bare header and no
    /// options.
    const FOUR_BYTE_SEGMENTS: TcpSegmentBudget =
        TcpSegmentBudget::wire_segments(TcpPacket::MIN_HEADER_LEN + 4);

    #[test]
    fn a_pacing_burst_is_a_millisecond_and_never_under_two_segments() {
        let rate = PacingRate::from_bytes_per_second(1_000_000_000);
        // 1 ms at 1 GB/s is 1,000,000 bytes, far over two segments.
        assert_eq!(pacing_burst_allowance_nanos(1460, rate), 1_000_000);
        // At 1000 B/s a millisecond is one byte, so two 4-byte segments
        // (8 ms) set the allowance.
        let slow = PacingRate::from_bytes_per_second(1_000);
        assert_eq!(pacing_burst_allowance_nanos(4, slow), 8_000_000);
    }

    #[test]
    fn a_paced_socket_sends_a_burst_then_holds_the_average_rate() {
        // 1 MB/s with full-size segments: 1 ms is 1000 bytes, under two
        // segments, so the allowance is two segments.
        let mut socket = established_fixed_pacing_socket_with_window(
            u32::from(u16::MAX),
            PacingRate::from_bytes_per_second(1_000_000),
        );
        let mss = socket.peer_max_segment_size();
        let payload = alloc::vec![0x5a; 8 * 1024];
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::copy_from_slice(&payload)),
            payload.len()
        );
        let budget = TcpSegmentBudget::wire_segments(usize::MAX);
        let start = TCP_INITIAL_RTO_NANOS + 1;
        let mut sent = 0usize;
        let mut sent_by_pass = alloc::vec::Vec::new();
        // Every 100 us for 20 ms.
        for step in 0..200u64 {
            let now = start + step * 100_000;
            let before = sent;
            while let Some(segment) = socket.take_transmit_segment(now, budget) {
                sent += segment.payload.len();
                // Keep the window and the in-flight queue open.
                let _ = deliver_segment(
                    &mut socket,
                    peer_ack(
                        segment.header.sequence.wrapping_add(segment.sequence_len),
                        u16::MAX,
                    ),
                    now,
                );
            }
            if sent != before {
                sent_by_pass.push(sent - before);
            }
            let elapsed = now - start;
            // 1 MB/s is one byte per 1000 ns. Bytes sent never exceed
            // rate x time by more than one burst.
            assert!(
                sent as u64 <= elapsed / 1_000 + 2 * mss as u64,
                "{sent} bytes by {elapsed} ns is over the rate plus one burst"
            );
        }
        // Whole bursts, each after the previous one's line time has
        // been paid back, until the 8 KiB payload is out.
        assert_eq!(sent_by_pass, [2 * mss, 2 * mss, 8 * 1024 - 4 * mss]);
    }

    #[test]
    fn paced_close_waits_for_queued_data_before_fin() {
        let mut socket = established_fixed_pacing_socket(PacingRate::from_bytes_per_second(1_000));
        let start = TCP_INITIAL_RTO_NANOS + 1;
        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"abcdefgh")),
            8
        );
        for expected in [b"abcd", b"efgh"] {
            let segment = socket
                .take_transmit_segment(start, FOUR_BYTE_SEGMENTS)
                .expect("the burst allowance covers two segments");
            assert_eq!(segment.payload.as_ref(), expected);
        }
        assert_eq!(socket.queue_send_bytes(&mut Bytes::from_static(b"ijkl")), 4);

        socket.close_send();
        assert_eq!(socket.state(), TcpState::FinWait1);
        assert_eq!(
            socket.take_transmit_segment(start + 1, FOUR_BYTE_SEGMENTS),
            None
        );

        let second = socket
            .take_transmit_segment(start + 8_000_000, FOUR_BYTE_SEGMENTS)
            .expect("paced data must be transmitted before FIN");
        assert_eq!(second.payload.as_ref(), b"ijkl");

        let fin = socket
            .take_transmit_segment(start + 12_000_000, FOUR_BYTE_SEGMENTS)
            .expect("FIN should follow drained queued data");
        assert!(fin.payload.is_empty());
        assert!(fin.header.flags.contains(TcpFlags::FIN));
    }

    #[test]
    fn active_close_sends_queued_data_before_fin_and_enters_fin_wait2() {
        let mut socket = established_socket();
        assert_eq!(socket.queue_send_bytes(&mut Bytes::from_static(b"hi")), 2);
        socket.close_send();
        assert_eq!(socket.state(), TcpState::FinWait1);

        let data = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 1,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("active close must drain queued data before FIN");
        assert_eq!(data.payload.as_ref(), b"hi");
        assert!(data.header.flags.contains(TcpFlags::PSH));
        assert!(!data.header.flags.contains(TcpFlags::FIN));

        let fin = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 2,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("active close must queue FIN after data");
        assert!(fin.payload.is_empty());
        assert_eq!(fin.sequence_len, 1);
        assert!(fin.header.flags.contains(TcpFlags::FIN));
        assert_eq!(
            fin.header.sequence,
            data.header.sequence + data.sequence_len
        );

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: fin.header.sequence + 1,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 3,
        );
        assert_eq!(socket.state(), TcpState::FinWait2);
    }

    #[test]
    fn time_wait_closes_after_deadline() {
        let mut socket = established_socket();
        socket.close_send();
        let fin = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 1,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("active close must queue FIN");
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: fin.header.sequence + 1,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 2,
        );
        assert_eq!(socket.state(), TcpState::FinWait2);

        let fin_received_at = TCP_INITIAL_RTO_NANOS + 3;
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: fin.header.sequence + 1,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            fin_received_at,
        );
        assert_eq!(socket.state(), TcpState::TimeWait);
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(fin_received_at + TCP_TIME_WAIT_NANOS)
        );

        socket.expire_timers(fin_received_at + TCP_TIME_WAIT_NANOS - 1);
        assert_eq!(socket.state(), TcpState::TimeWait);
        socket.expire_timers(fin_received_at + TCP_TIME_WAIT_NANOS);
        assert_eq!(socket.state(), TcpState::Closed);
        assert_eq!(socket.next_deadline_nanos(), None);
    }

    #[test]
    fn time_wait_out_of_window_fin_does_not_restart_deadline() {
        let mut socket = established_socket();
        socket.close_send();
        let fin = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 1,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("active close must queue FIN");
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: fin.header.sequence + 1,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 2,
        );
        let fin_received_at = TCP_INITIAL_RTO_NANOS + 3;
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: fin.header.sequence + 1,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            fin_received_at,
        );
        let original_deadline = socket
            .next_deadline_nanos()
            .expect("TIME_WAIT should arm a deadline");
        socket.mark_ack_queued();
        let far_sequence = socket
            .receive_next
            .wrapping_add(u32::from(socket.advertised_window()) << TCP_LOCAL_WINDOW_SCALE)
            .wrapping_add(1);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: far_sequence,
                acknowledgement: fin.header.sequence + 1,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            fin_received_at + 1,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::TimeWait);
        assert_eq!(socket.next_deadline_nanos(), Some(original_deadline));
        let ack = socket
            .pending_ack()
            .expect("unacceptable out-of-window FIN in TIME-WAIT must still be acknowledged");
        assert_eq!(ack.acknowledgement, socket.receive_next);
    }

    #[test]
    fn time_wait_retransmitted_fin_restarts_deadline_and_acks() {
        let mut socket = time_wait_socket();
        let receive_next = socket.receive_next;
        let send_next = socket.send_next;
        let first_retransmit_at = TCP_INITIAL_RTO_NANOS + 50;

        // Retransmitted bare FIN at RCV.NXT - 1.
        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next.wrapping_sub(1),
                acknowledgement: send_next,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            first_retransmit_at,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::TimeWait);
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(first_retransmit_at + TCP_TIME_WAIT_NANOS)
        );
        let ack = socket
            .pending_ack()
            .expect("retransmitted FIN in TIME-WAIT must be acknowledged");
        assert_eq!(ack.acknowledgement, receive_next);
        socket.mark_ack_queued();

        // Retransmitted data + FIN ending at RCV.NXT.
        let second_retransmit_at = first_retransmit_at + 50;
        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next.wrapping_sub(5),
                acknowledgement: send_next,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"last",
            },
            second_retransmit_at,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::TimeWait);
        let restarted_deadline = second_retransmit_at + TCP_TIME_WAIT_NANOS;
        assert_eq!(socket.next_deadline_nanos(), Some(restarted_deadline));
        let ack = socket
            .pending_ack()
            .expect("retransmitted payload+FIN in TIME-WAIT must be acknowledged");
        assert_eq!(ack.acknowledgement, receive_next);
        socket.mark_ack_queued();

        // An unacceptable non-FIN segment gets an ACK without restarting 2MSL.
        let stale_at = second_retransmit_at + 50;
        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next.wrapping_sub(4),
                acknowledgement: send_next,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"old",
            },
            stale_at,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.next_deadline_nanos(), Some(restarted_deadline));
        let ack = socket
            .pending_ack()
            .expect("unacceptable non-FIN segment in TIME-WAIT must draw an ACK");
        assert_eq!(ack.acknowledgement, receive_next);
        socket.mark_ack_queued();

        // An acceptable pure ACK at RCV.NXT draws no ACK and keeps the deadline.
        let pure_ack_at = stale_at + 50;
        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next,
                acknowledgement: send_next,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            pure_ack_at,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.next_deadline_nanos(), Some(restarted_deadline));
        assert!(socket.pending_ack().is_none());
    }

    /// An active close the peer has finished: the socket sits in
    /// TIME-WAIT with nothing owed.
    fn time_wait_socket() -> TcpSocket<BbrV3> {
        let mut socket = established_socket();
        socket.close_send();
        let fin = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 1,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("active close must queue FIN");
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: fin.header.sequence + 1,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 2,
        );
        assert_eq!(socket.state(), TcpState::TimeWait);
        socket.mark_ack_queued();
        socket
    }

    #[test]
    fn time_wait_answers_syn_with_challenge_ack() {
        let mut socket = time_wait_socket();
        let receive_next = socket.receive_next;

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next.wrapping_add(1 << 30),
                acknowledgement: 0,
                flags: TcpFlags::SYN,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 3,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::TimeWait);
        let ack = socket
            .pending_ack()
            .expect("a SYN in TIME-WAIT must draw a challenge ACK");
        assert_eq!(ack.acknowledgement, receive_next);
    }

    #[test]
    fn time_wait_ignores_rst_even_at_the_next_sequence() {
        let mut socket = time_wait_socket();
        let receive_next = socket.receive_next;

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next,
                acknowledgement: 0,
                flags: TcpFlags::RST,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 3,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.state(), TcpState::TimeWait);
        assert!(socket.pending_ack().is_none());
    }

    #[test]
    fn passive_close_sends_fin_and_closes_after_fin_ack() {
        let mut socket = established_socket();
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK.union(TcpFlags::FIN),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );
        assert_eq!(socket.state(), TcpState::CloseWait);

        socket.close_send();
        assert_eq!(socket.state(), TcpState::LastAck);
        let fin = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 2,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("passive close must queue FIN from LAST-ACK");
        assert!(fin.header.flags.contains(TcpFlags::FIN));

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 102,
                acknowledgement: fin.header.sequence + 1,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 3,
        );
        assert_eq!(socket.state(), TcpState::Closed);
    }

    #[test]
    fn data_transmit_piggybacks_pending_ack() {
        let mut socket = established_socket();
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"r",
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );
        assert!(socket.pending_ack().is_some());
        assert_eq!(socket.queue_send_bytes(&mut Bytes::from_static(b"w")), 1);

        let segment = socket
            .take_transmit_segment(
                TCP_INITIAL_RTO_NANOS + 2,
                TcpSegmentBudget::wire_segments(usize::MAX),
            )
            .expect("queued data must transmit");
        assert!(segment.header.flags.contains(TcpFlags::ACK));
        assert_eq!(socket.pending_ack(), None);
    }

    #[test]
    fn receive_window_tracks_queued_payload_segments() {
        let mut socket = established_scaled_socket();
        let open_window = socket.advertised_window();
        let payload = [0u8; TCP_RECEIVE_SEGMENT_BYTES];
        let queued_segments = 4;
        for index in 0..queued_segments {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 101 + index as u32 * TCP_RECEIVE_SEGMENT_BYTES as u32,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &payload,
                },
                TCP_INITIAL_RTO_NANOS + index as u64 + 1,
            );
        }
        assert!(socket.advertised_window() < open_window);
        assert_eq!(
            socket.receive(TCP_RECEIVE_SEGMENT_BYTES, 2).as_deref(),
            Some(&payload[..])
        );
        assert!(socket.advertised_window() < open_window);
        for _ in 1..queued_segments {
            assert_eq!(
                socket.receive(TCP_RECEIVE_SEGMENT_BYTES, 4).as_deref(),
                Some(&payload[..])
            );
        }
        assert_eq!(socket.advertised_window(), open_window);
    }

    #[test]
    fn full_size_receive_payloads_ack_every_two_segments() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();
        // Past the quick-ack window every segment belongs to the
        // delayed-ack rules.
        socket.quickack_segments_remaining = 0;

        let payload = [0u8; TCP_RECEIVE_SEGMENT_BYTES];
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &payload,
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );
        assert_eq!(socket.pending_ack(), None);

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101 + TCP_RECEIVE_SEGMENT_BYTES as u32,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &payload,
            },
            TCP_INITIAL_RTO_NANOS + 2,
        );
        assert!(socket.pending_ack().is_some());
    }

    #[test]
    fn full_size_receive_payload_delayed_ack_expires() {
        let mut socket = established_socket();
        socket.quickack_segments_remaining = 0;
        let payload = [0u8; TCP_RECEIVE_SEGMENT_BYTES];
        let received_at = TCP_INITIAL_RTO_NANOS + 1;
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &payload,
            },
            received_at,
        );
        assert_eq!(socket.pending_ack(), None);
        assert_eq!(
            socket.next_deadline_nanos(),
            Some(received_at + TCP_DELAYED_ACK_NANOS)
        );

        socket.expire_timers(received_at + TCP_DELAYED_ACK_NANOS - 1);
        assert_eq!(socket.pending_ack(), None);
        socket.expire_timers(received_at + TCP_DELAYED_ACK_NANOS);
        assert!(socket.pending_ack().is_some());
        assert_eq!(socket.next_deadline_nanos(), None);
    }

    /// Inside the quick-ack window every inbound segment — a small one
    /// included — is acknowledged at once so a peer holding back its
    /// next write behind Nagle is not stalled on the delayed-ack timer.
    #[test]
    fn quickack_window_receive_payload_ack_is_immediate() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"ok",
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );
        assert!(socket.pending_ack().is_some());
    }

    /// Once the quick-ack window is spent a small segment waits on the
    /// delayed-ack timer like any other, and the next outbound segment
    /// carries the acknowledgement with it.
    #[test]
    fn small_receive_payload_delayed_ack_rides_next_outbound_segment() {
        let mut socket = established_socket();
        socket.quickack_segments_remaining = 0;

        let received_at = TCP_INITIAL_RTO_NANOS + 1;
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"ok",
            },
            received_at,
        );
        assert_eq!(socket.pending_ack(), None);
        assert_eq!(
            socket.delayed_ack_deadline_nanos,
            Some(received_at + TCP_DELAYED_ACK_NANOS)
        );

        assert_eq!(
            socket.queue_send_bytes(&mut Bytes::from_static(b"reply")),
            5
        );
        let segment = socket
            .take_transmit_segment(received_at + 1, TcpSegmentBudget::wire_segments(usize::MAX))
            .expect("queued data should carry the delayed acknowledgement");
        assert_eq!(segment.header.acknowledgement, socket.receive_next);
        assert_eq!(segment.payload.as_ref(), b"reply");
        assert_eq!(socket.delayed_ack_deadline_nanos, None);
        assert_eq!(socket.pending_ack(), None);
    }

    #[test]
    fn receive_aggregates_segments_up_to_read_budget() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();

        for (index, payload) in [b"abc".as_slice(), b"def".as_slice(), b"ghij".as_slice()]
            .into_iter()
            .enumerate()
        {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 101 + index as u32 * 3,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload,
                },
                TCP_INITIAL_RTO_NANOS + index as u64 + 1,
            );
        }

        assert_eq!(socket.receive(7, 2).as_deref(), Some(b"abcdefg".as_slice()));
        assert_eq!(socket.receive(7, 3).as_deref(), Some(b"hij".as_slice()));
    }

    #[test]
    fn receive_single_segment_does_not_allocate_merge_buffer() {
        let mut socket = established_socket();
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"abc",
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(
            socket.receive(usize::MAX, 2).as_deref(),
            Some(b"abc".as_slice())
        );
    }

    #[test]
    fn receive_merge_len_uses_available_bytes_not_read_budget() {
        let mut socket = established_socket();
        for (index, payload) in [b"abc".as_slice(), b"defg".as_slice()]
            .into_iter()
            .enumerate()
        {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 101 + index as u32 * 3,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload,
                },
                TCP_INITIAL_RTO_NANOS + index as u64 + 1,
            );
        }

        assert_eq!(socket.receive_merge_len(0, usize::MAX), 7);
        assert_eq!(socket.receive_merge_len(0, 5), 5);
    }

    #[test]
    fn receive_queue_spills_without_reordering_segments() {
        let mut queue = TcpReceiveQueue::new();
        for value in 0..(TCP_RECEIVE_INLINE_SEGMENTS + 4) {
            queue
                .push_back(BytesMut::from([value as u8].as_slice()))
                .expect("receive queue should accept test segment");
        }

        assert_eq!(queue.len(), TCP_RECEIVE_INLINE_SEGMENTS + 4);
        assert_eq!(queue.overflow_len(), 4);
        for value in 0..(TCP_RECEIVE_INLINE_SEGMENTS + 4) {
            let bytes = queue
                .pop_front()
                .expect("receive queue should preserve queued segment");
            assert_eq!(bytes.as_ref(), &[value as u8]);
        }
        assert!(queue.is_empty());
    }

    #[test]
    fn receive_queue_push_front_preserves_overflow_order() {
        let mut queue = TcpReceiveQueue::new();
        for value in 1..=(TCP_RECEIVE_INLINE_SEGMENTS + 2) {
            queue
                .push_back(BytesMut::from([value as u8].as_slice()))
                .expect("receive queue should accept test segment");
        }
        queue
            .push_front(BytesMut::from([0].as_slice()))
            .expect("receive queue should accept split head segment");

        for value in 0..=(TCP_RECEIVE_INLINE_SEGMENTS + 2) {
            let bytes = queue
                .pop_front()
                .expect("receive queue should preserve front insertion order");
            assert_eq!(bytes.as_ref(), &[value as u8]);
        }
        assert!(queue.is_empty());
    }

    #[test]
    fn out_of_order_receive_payload_reassembles_after_gap_arrives() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 104,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"def",
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        let ack = socket
            .pending_ack()
            .expect("out-of-order payload must request duplicate ACK");
        assert_eq!(ack.acknowledgement, 101);
        assert_eq!(socket.receive(16, 2), None);

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"abc",
            },
            TCP_INITIAL_RTO_NANOS + 2,
        );

        let ack = socket
            .pending_ack()
            .expect("gap fill should acknowledge the reassembled range");
        assert_eq!(ack.acknowledgement, 107);
        assert_eq!(socket.receive(16, 3).as_deref(), Some(b"abcdef".as_slice()));
    }

    #[test]
    fn out_of_window_receive_payload_is_rejected_with_ack() {
        let mut socket = established_socket();
        let receive_next_before = socket.receive_next;
        let far_sequence = receive_next_before
            .wrapping_add(u32::from(socket.advertised_window()) << TCP_LOCAL_WINDOW_SCALE)
            .wrapping_add(1);

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: far_sequence,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"abc",
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(outcome, TcpSegmentOutcome::default());
        assert_eq!(socket.receive_next, receive_next_before);
        assert_eq!(socket.out_of_order_queued_bytes, 0);
        assert_eq!(socket.receive(16, TCP_INITIAL_RTO_NANOS + 2), None);
        let ack = socket
            .pending_ack()
            .expect("out-of-window payload must request an ACK");
        assert_eq!(ack.acknowledgement, receive_next_before);
    }

    #[test]
    fn in_window_out_of_order_receive_payload_is_retained() {
        let mut socket = established_socket();
        socket.mark_ack_queued();
        let receive_next_before = socket.receive_next;

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next_before + 3,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"def",
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(socket.receive_next, receive_next_before);
        assert_eq!(socket.out_of_order_queued_bytes, 3);
        let ack = socket
            .pending_ack()
            .expect("out-of-order payload must request a duplicate ACK");
        assert_eq!(ack.acknowledgement, receive_next_before);
    }

    /// Out-of-order data must not keep the buffer the device filled.
    ///
    /// Every payload reaching `on_segment` is a slice of the frame the
    /// driver handed up, so holding it holds one of the driver's
    /// receive buffers. The in-order path already knows that and copies
    /// (`push_receive_segment_owned`); the out-of-order queue stored the
    /// caller's `Bytes` unchanged, so a hole in the sequence space
    /// parked one device buffer per queued segment for as long as the
    /// hole lasted.
    #[test]
    fn out_of_order_receive_payload_does_not_retain_the_device_buffer() {
        struct TrackedBuffer {
            bytes: [u8; 3],
            released: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
        }

        impl AsRef<[u8]> for TrackedBuffer {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }

        impl Drop for TrackedBuffer {
            fn drop(&mut self) {
                self.released
                    .store(true, core::sync::atomic::Ordering::SeqCst);
            }
        }

        let released = alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
        let mut socket = established_socket();
        socket.mark_ack_queued();
        let receive_next_before = socket.receive_next;
        let payload = Bytes::from_owner(TrackedBuffer {
            bytes: *b"def",
            released: released.clone(),
        });

        let _ = socket.on_segment(
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next_before + 3,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"def",
            },
            payload,
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(
            socket.out_of_order_queued_bytes, 3,
            "the segment itself must still be queued out of order"
        );
        assert!(
            released.load(core::sync::atomic::Ordering::SeqCst),
            "queuing a segment out of order must not hold the device buffer it arrived in"
        );
    }

    #[test]
    fn zero_receive_window_rejects_payload_but_accepts_empty_ack_at_receive_next() {
        let mut socket = established_socket();
        let payload = [0u8; TCP_RECEIVE_SEGMENT_BYTES];
        let mut sequence = socket.receive_next;
        while socket.advertised_window() != 0 {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &payload,
                },
                TCP_INITIAL_RTO_NANOS + u64::from(sequence),
            );
            sequence = sequence.wrapping_add(TCP_RECEIVE_SEGMENT_BYTES as u32);
        }
        socket.mark_ack_queued();
        let receive_next_before = socket.receive_next;
        let queued_before = socket.receive_queued_bytes;

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next_before,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"x",
            },
            TCP_INITIAL_RTO_NANOS + 9,
        );

        assert_eq!(socket.receive_next, receive_next_before);
        assert_eq!(socket.receive_queued_bytes, queued_before);
        assert!(socket.pending_ack().is_some());
        socket.mark_ack_queued();

        let outcome = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: receive_next_before,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: 4,
                options: TcpOptions::empty(),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS + 10,
        );

        assert!(!outcome.receive_backpressure);
        assert_eq!(socket.peer_receive_window(), 4);
    }

    /// A hole must not cost the peer the window it was already given.
    ///
    /// Out-of-order data buffered behind a hole consumes receive space
    /// without advancing `receive_next`, so a window computed from free
    /// space alone retracts the right edge the peer was told about.
    /// `receive_sequence_acceptable` then refuses segments the peer sent
    /// legally, each refusal costing it another retransmission timeout,
    /// and a reader whose in-order queue is empty has nothing to drain
    /// that would reopen the window (#166). RFC 9293 3.8.6.2.1 forbids
    /// the retraction: the receiver drops what it has no room for and
    /// lets the peer resend it.
    #[test]
    fn out_of_order_data_never_retracts_the_advertised_receive_window() {
        // The segment size a GRO peer delivers over virtio-net, which is
        // what makes the retraction big enough to bite within one window.
        const GRO_BYTES: usize = 64 * 1024;

        let mut socket = established_scaled_socket();
        let hole = socket.receive_next;
        let right_edge = hole.wrapping_add(socket.advertised_receive_window_bytes());
        let payload = [7u8; GRO_BYTES];

        let mut sequence = hole.wrapping_add(GRO_BYTES as u32);
        let mut buffered = 0usize;
        let mut now_nanos = TCP_INITIAL_RTO_NANOS;
        while sequence_leq(sequence.wrapping_add(GRO_BYTES as u32), right_edge) {
            now_nanos += 1;
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &payload,
                },
                now_nanos,
            );
            buffered += GRO_BYTES;
            let diagnostics = socket.receive_diagnostics();
            assert_eq!(
                diagnostics.out_of_order_queued_bytes, buffered,
                "a segment inside the advertised window was refused at {sequence}"
            );
            assert!(
                sequence_leq(
                    right_edge,
                    socket
                        .receive_next
                        .wrapping_add(socket.advertised_receive_window_bytes()),
                ),
                "the receive window's right edge retracted at {sequence}"
            );
            sequence = sequence.wrapping_add(GRO_BYTES as u32);
        }
        assert!(buffered != 0, "the window must hold more than one segment");
        assert_eq!(socket.receive_next, hole);

        // The retransmission that fills the hole releases every byte
        // behind it to the reader.
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: hole,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &payload,
            },
            now_nanos + 1,
        );
        let diagnostics = socket.receive_diagnostics();
        assert_eq!(diagnostics.out_of_order_queued_bytes, 0);
        assert_eq!(diagnostics.receive_queued_bytes, buffered + GRO_BYTES);
        assert_eq!(
            diagnostics.receive_next, sequence,
            "every buffered byte behind the hole became readable"
        );
    }

    #[test]
    fn receive_diagnostics_report_the_hole_a_stalled_reader_waits_on() {
        let mut socket = established_socket();
        let hole = socket.receive_next;
        let payload = [7u8; 4];

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: hole + 8,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &payload,
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );
        socket.mark_ack_queued();

        let diagnostics = socket.receive_diagnostics();
        assert_eq!(diagnostics.state, TcpState::Established);
        assert_eq!(diagnostics.receive_next, hole);
        assert_eq!(diagnostics.receive_queued_bytes, 0);
        assert_eq!(diagnostics.out_of_order_queued_bytes, payload.len());
        assert_eq!(diagnostics.out_of_order_segments, 1);
        assert_eq!(
            diagnostics.first_out_of_order,
            Some(TcpSequenceRange {
                start: hole + 8,
                end: hole + 8 + payload.len() as u32,
            })
        );
        assert_eq!(
            diagnostics.first_out_of_order,
            diagnostics.last_out_of_order
        );
        assert_eq!(
            diagnostics.last_segment,
            Some(TcpSegmentSnapshot {
                sequence: hole + 8,
                payload_len: payload.len() as u32,
            })
        );
        assert_eq!(
            diagnostics.last_ack,
            Some(TcpAckSnapshot {
                acknowledgement: hole,
                window_bytes: socket.advertised_receive_window_bytes(),
            })
        );
    }

    #[test]
    fn out_of_order_receive_payload_drains_sorted_segments() {
        let mut socket = established_socket();
        socket.mark_ack_queued();

        for (sequence, payload) in [(107, b"ghi".as_slice()), (104, b"def".as_slice())] {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload,
                },
                TCP_INITIAL_RTO_NANOS + u64::from(sequence),
            );
        }
        assert_eq!(socket.receive(16, 2), None);

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"abc",
            },
            TCP_INITIAL_RTO_NANOS + 3,
        );

        assert_eq!(
            socket.receive(16, 3).as_deref(),
            Some(b"abcdefghi".as_slice())
        );
    }

    #[test]
    fn out_of_order_drain_coalesces_receive_queue_tail() {
        let mut socket = established_socket();
        socket.mark_ack_queued();

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 107,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"ghi",
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"abc",
            },
            TCP_INITIAL_RTO_NANOS + 2,
        );

        assert_eq!(
            socket
                .receive_queue
                .as_ref()
                .expect("receive queue must be allocated")
                .len(),
            1
        );
        assert_eq!(socket.receive_queued_bytes, 3);

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 104,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"def",
            },
            TCP_INITIAL_RTO_NANOS + 3,
        );

        let queue = socket
            .receive_queue
            .as_ref()
            .expect("receive queue must remain allocated");
        assert_eq!(queue.len(), 1);
        assert_eq!(socket.receive_queued_bytes, 9);
        assert_eq!(
            socket.receive(16, 4).as_deref(),
            Some(b"abcdefghi".as_slice())
        );
    }

    #[test]
    fn pending_ack_options_report_out_of_order_sack_blocks() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::parse(&[4, 2, 0, 0]).expect("SACK-permitted should parse"),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();

        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 104,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"def",
            },
            TCP_INITIAL_RTO_NANOS + 1,
        );

        assert_eq!(
            socket
                .pending_ack_options(TCP_INITIAL_RTO_NANOS + 2)
                .sack_blocks()
                .as_slice(),
            &[TcpSackBlock {
                left_edge: 104,
                right_edge: 107,
            }]
        );
    }

    #[test]
    fn pending_ack_options_echo_peer_timestamp() {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::parse(&[8, 10, 0, 0, 0, 9, 0, 0, 0, 0])
                    .expect("timestamp option should parse"),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );

        assert_eq!(
            socket
                .pending_ack_options(TCP_INITIAL_RTO_NANOS + 2_000_000)
                .timestamp(),
            Some(TcpTimestampOption {
                value: timestamp_value(TCP_INITIAL_RTO_NANOS + 2_000_000),
                echo_reply: 9,
            })
        );
    }

    fn established_sack_socket(with_timestamp: bool) -> TcpSocket<BbrV3> {
        let mut socket = TcpSocket::connect(endpoint(49152), peer(80), 7, BbrV3::new(1460));
        socket.mark_syn_queued(0);
        let raw_options: &[u8] = if with_timestamp {
            &[4, 2, 8, 10, 0, 0, 0, 9, 0, 0, 0, 0]
        } else {
            &[4, 2, 0, 0]
        };
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 100,
                acknowledgement: 8,
                flags: TcpFlags::SYN.union(TcpFlags::ACK),
                window_size: u16::MAX,
                options: TcpOptions::parse(raw_options).expect("SYN-ACK options should parse"),
                payload: &[],
            },
            TCP_INITIAL_RTO_NANOS,
        );
        socket.mark_ack_queued();
        socket
    }

    #[test]
    fn out_of_order_contiguous_segments_coalesce_into_one_sack_block_with_timestamps() {
        let mut socket = established_sack_socket(true);

        // One missing segment [101..104] followed by four contiguous segments
        // [104..107], [107..110], [110..113], [113..116].
        for (index, (sequence, payload)) in [
            (104, b"def".as_slice()),
            (107, b"ghi".as_slice()),
            (110, b"jkl".as_slice()),
            (113, b"mno".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload,
                },
                TCP_INITIAL_RTO_NANOS + 1 + index as u64,
            );
        }

        let diagnostics = socket.receive_diagnostics();
        assert_eq!(diagnostics.out_of_order_segments, 1);
        assert_eq!(diagnostics.out_of_order_queued_bytes, 12);

        let ack_header = socket.pending_ack().expect("duplicate ACK should be owed");
        let ack_options = socket.pending_ack_options(TCP_INITIAL_RTO_NANOS + 2_000_000);
        assert_eq!(
            ack_options.sack_blocks().as_slice(),
            &[TcpSackBlock {
                left_edge: 104,
                right_edge: 116,
            }]
        );
        assert!(ack_options.timestamp().is_some());

        let mut encoded = [0u8; 64];
        let encoded_len = TcpPacket::encode_with_options(
            &mut encoded,
            endpoint(49152).address,
            peer(80).address,
            ack_header,
            ack_options,
            &[],
            TransportChecksum::Software,
        )
        .expect("ACK with timestamp and coalesced SACK block must encode");
        assert!(encoded_len <= TcpPacket::MAX_HEADER_LEN);
        let parsed = TcpPacket::parse(&encoded[..encoded_len]).expect("ACK must parse");
        assert_eq!(
            parsed.options.sack_blocks().as_slice(),
            &[TcpSackBlock {
                left_edge: 104,
                right_edge: 116,
            }]
        );
        assert!(parsed.options.timestamp().is_some());

        // Fill the hole and verify all coalesced bytes drain in exact order.
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"abc",
            },
            TCP_INITIAL_RTO_NANOS + 3_000_000,
        );
        assert_eq!(socket.receive_diagnostics().out_of_order_segments, 0);
        assert_eq!(
            socket
                .receive(32, TCP_INITIAL_RTO_NANOS + 4_000_000)
                .as_deref(),
            Some(b"abcdefghijklmno".as_slice())
        );
    }

    #[test]
    fn out_of_order_prepend_bridge_and_overlap_coalesce_cleanly() {
        let mut socket = established_sack_socket(false);

        // Arrive out of order: tail [110..113], head [104..107], overlapping bridge [106..111].
        for (index, (sequence, payload)) in [
            (110, b"jkl".as_slice()),
            (104, b"def".as_slice()),
            (106, b"fghij".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload,
                },
                TCP_INITIAL_RTO_NANOS + 1 + index as u64,
            );
        }

        let diagnostics = socket.receive_diagnostics();
        assert_eq!(diagnostics.out_of_order_segments, 1);
        assert_eq!(diagnostics.out_of_order_queued_bytes, 9);
        assert_eq!(
            socket
                .pending_ack_options(TCP_INITIAL_RTO_NANOS + 10)
                .sack_blocks()
                .as_slice(),
            &[TcpSackBlock {
                left_edge: 104,
                right_edge: 113,
            }]
        );

        // Prepend immediately before [104..113] -> [102..113].
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 102,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"bc",
            },
            TCP_INITIAL_RTO_NANOS + 11,
        );
        assert_eq!(socket.receive_diagnostics().out_of_order_segments, 1);
        assert_eq!(socket.receive_diagnostics().out_of_order_queued_bytes, 11);

        // Fill the single missing byte [101..102].
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"a",
            },
            TCP_INITIAL_RTO_NANOS + 12,
        );
        assert_eq!(
            socket.receive(32, TCP_INITIAL_RTO_NANOS + 13).as_deref(),
            Some(b"abcdefghijkl".as_slice())
        );
    }

    #[test]
    fn pending_ack_options_cap_sack_blocks_with_timestamps_and_order_mru_first() {
        let mut socket = established_sack_socket(true);

        // Four separate holes arriving out of sequence order:
        // [122..125], [104..107], [116..119], [110..113].
        for (index, (sequence, payload)) in [
            (122, b"444".as_slice()),
            (104, b"111".as_slice()),
            (116, b"333".as_slice()),
            (110, b"222".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload,
                },
                TCP_INITIAL_RTO_NANOS + 1 + index as u64,
            );
        }

        // With timestamps negotiated, at most 3 SACK blocks fit, in MRU order.
        let ack_header = socket.pending_ack().expect("duplicate ACK should be owed");
        let ack_options = socket.pending_ack_options(TCP_INITIAL_RTO_NANOS + 2_000_000);
        assert_eq!(
            ack_options.sack_blocks().as_slice(),
            &[
                TcpSackBlock {
                    left_edge: 110,
                    right_edge: 113,
                },
                TcpSackBlock {
                    left_edge: 116,
                    right_edge: 119,
                },
                TcpSackBlock {
                    left_edge: 104,
                    right_edge: 107,
                },
            ]
        );
        assert!(ack_options.timestamp().is_some());

        let mut encoded = [0u8; 64];
        let encoded_len = TcpPacket::encode_with_options(
            &mut encoded,
            endpoint(49152).address,
            peer(80).address,
            ack_header,
            ack_options,
            &[],
            TransportChecksum::Software,
        )
        .expect("three-block SACK ACK with timestamp must encode");
        assert!(encoded_len <= TcpPacket::MAX_HEADER_LEN);
        assert_ne!(encoded[12] >> 4, 0);
        let parsed = TcpPacket::parse(&encoded[..encoded_len]).expect("ACK must parse");
        assert_eq!(
            parsed.options.sack_blocks().as_slice(),
            ack_options.sack_blocks().as_slice()
        );

        // Extending the oldest block [122..125] with [125..128] promotes it to first.
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 125,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"555",
            },
            TCP_INITIAL_RTO_NANOS + 3_000_000,
        );
        assert_eq!(
            socket
                .pending_ack_options(TCP_INITIAL_RTO_NANOS + 3_000_000)
                .sack_blocks()
                .as_slice(),
            &[
                TcpSackBlock {
                    left_edge: 122,
                    right_edge: 128,
                },
                TcpSackBlock {
                    left_edge: 110,
                    right_edge: 113,
                },
                TcpSackBlock {
                    left_edge: 116,
                    right_edge: 119,
                },
            ]
        );

        // A duplicate segment inside an existing block [104..107] also promotes it to first.
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 104,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: b"111",
            },
            TCP_INITIAL_RTO_NANOS + 4_000_000,
        );
        assert_eq!(
            socket
                .pending_ack_options(TCP_INITIAL_RTO_NANOS + 4_000_000)
                .sack_blocks()
                .as_slice(),
            &[
                TcpSackBlock {
                    left_edge: 104,
                    right_edge: 107,
                },
                TcpSackBlock {
                    left_edge: 122,
                    right_edge: 128,
                },
                TcpSackBlock {
                    left_edge: 110,
                    right_edge: 113,
                },
            ]
        );
    }

    #[test]
    fn pending_ack_options_without_timestamps_emit_four_sack_blocks_mru_first() {
        let mut socket = established_sack_socket(false);

        for (index, (sequence, payload)) in [
            (104, b"111".as_slice()),
            (116, b"333".as_slice()),
            (110, b"222".as_slice()),
            (122, b"444".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload,
                },
                TCP_INITIAL_RTO_NANOS + 1 + index as u64,
            );
        }

        let ack_header = socket.pending_ack().expect("duplicate ACK should be owed");
        let ack_options = socket.pending_ack_options(TCP_INITIAL_RTO_NANOS + 2_000_000);
        assert_eq!(ack_options.timestamp(), None);
        assert_eq!(
            ack_options.sack_blocks().as_slice(),
            &[
                TcpSackBlock {
                    left_edge: 122,
                    right_edge: 125,
                },
                TcpSackBlock {
                    left_edge: 110,
                    right_edge: 113,
                },
                TcpSackBlock {
                    left_edge: 116,
                    right_edge: 119,
                },
                TcpSackBlock {
                    left_edge: 104,
                    right_edge: 107,
                },
            ]
        );

        let mut encoded = [0u8; 64];
        let encoded_len = TcpPacket::encode_with_options(
            &mut encoded,
            endpoint(49152).address,
            peer(80).address,
            ack_header,
            ack_options,
            &[],
            TransportChecksum::Software,
        )
        .expect("four-block SACK ACK without timestamps must encode");
        assert!(encoded_len <= TcpPacket::MAX_HEADER_LEN);
        let parsed = TcpPacket::parse(&encoded[..encoded_len]).expect("ACK must parse");
        assert_eq!(
            parsed.options.sack_blocks().as_slice(),
            ack_options.sack_blocks().as_slice()
        );
    }

    #[test]
    fn receive_window_update_ack_is_thresholded() {
        let mut socket = established_scaled_socket();

        let payload = [0u8; TCP_RECEIVE_SEGMENT_BYTES];
        let queued_segments =
            MAX_TCP_RECEIVE_SEGMENTS - (u16::MAX as usize / TCP_RECEIVE_SEGMENT_BYTES) + 4;
        for index in 0..queued_segments {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 101 + index as u32 * TCP_RECEIVE_SEGMENT_BYTES as u32,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &payload,
                },
                TCP_INITIAL_RTO_NANOS + index as u64 + 1,
            );
        }
        socket.mark_ack_queued();

        // Drain in multiples of the 16-byte scale unit so every drain
        // frees exactly the same number of advertised-window units and
        // the byte-threshold crossing lands on a deterministic step.
        let drain_bytes = TCP_RECEIVE_SEGMENT_BYTES & !((1 << TCP_LOCAL_WINDOW_SCALE) - 1);
        let update_segments = usize::from(TCP_WINDOW_UPDATE_BYTES).div_ceil(drain_bytes);
        for _ in 1..update_segments {
            assert_eq!(
                socket.receive(drain_bytes, 2).map(|bytes| bytes.len()),
                Some(drain_bytes)
            );
            assert_eq!(socket.pending_ack(), None);
        }
        assert_eq!(
            socket.receive(drain_bytes, 4).map(|bytes| bytes.len()),
            Some(drain_bytes)
        );
        assert!(socket.pending_ack().is_some());
    }

    /// A hole in the stream owes the peer one duplicate ACK per
    /// out-of-order segment, not one per batch.
    ///
    /// The stack is driven once per received burst, so an ACK the socket
    /// only records as a flag collapses the whole burst into a single
    /// acknowledgement. A peer without SACK — every peer that did not
    /// negotiate it, QEMU's slirp among them — then never counts the
    /// three duplicates that trigger a fast retransmit and recovers the
    /// hole on its retransmission timer instead, which cost 1.4–1.9 s
    /// per loss on the aarch64 bench lane.
    #[test]
    fn out_of_order_segments_owe_one_duplicate_ack_each() {
        let mut socket = established_socket();
        let payload = [0u8; 100];

        // In-order data first, so the peer already holds the cumulative
        // acknowledgement every later duplicate repeats.
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &payload,
            },
            1,
        );
        while socket.pending_ack().is_some() {
            socket.mark_ack_queued();
        }
        assert_eq!(socket.pending_ack_count(), 0);

        // The segment at 201 is the hole; everything after it arrives.
        for index in 0..4u32 {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 301 + index * 100,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &payload,
                },
                2 + u64::from(index),
            );
        }

        assert_eq!(socket.pending_ack_count(), 4);
        let mut acknowledgements = 0;
        while let Some(header) = socket.pending_ack() {
            assert_eq!(header.acknowledgement, 201);
            socket.mark_ack_queued();
            acknowledgements += 1;
        }
        assert_eq!(acknowledgements, 4);
    }

    /// An established socket that has received peer data up to 201 and
    /// owes no acknowledgement.
    fn socket_with_receive_next_201() -> TcpSocket<BbrV3> {
        let mut socket = established_socket();
        let payload = [0u8; 100];
        let _ = deliver_segment(
            &mut socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence: 101,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &payload,
            },
            1,
        );
        while socket.pending_ack().is_some() {
            socket.mark_ack_queued();
        }
        socket
    }

    fn deliver_payload_at(socket: &mut TcpSocket<BbrV3>, sequence: u32, now_nanos: u64) {
        let payload = [0u8; 100];
        let _ = deliver_segment(
            socket,
            TcpPacket {
                source_port: 80,
                destination_port: 49152,
                sequence,
                acknowledgement: 8,
                flags: TcpFlags::ACK,
                window_size: u16::MAX,
                options: TcpOptions::empty(),
                payload: &payload,
            },
            now_nanos,
        );
    }

    /// Filling the hole settles the duplicates owed for it to the one
    /// acknowledgement of the advance, so the peer never counts them.
    #[test]
    fn filling_the_hole_settles_owed_duplicate_acks_to_one() {
        let mut socket = socket_with_receive_next_201();
        for index in 0..4u32 {
            deliver_payload_at(&mut socket, 301 + index * 100, 2 + u64::from(index));
        }
        assert_eq!(socket.pending_ack_count(), 4);

        deliver_payload_at(&mut socket, 201, 10);

        assert_eq!(socket.pending_ack_count(), 1);
        let header = socket.pending_ack().expect("the advance owes an ACK");
        assert_eq!(header.acknowledgement, 701);
    }

    /// A segment that advances `receive_next` without reaching the next
    /// queued segment owes one immediate acknowledgement; the hole that
    /// remains owes one more per segment arriving ahead of it.
    #[test]
    fn partly_filled_hole_owes_one_ack_then_one_per_later_segment() {
        let mut socket = socket_with_receive_next_201();
        for index in 0..3u32 {
            deliver_payload_at(&mut socket, 401 + index * 100, 2 + u64::from(index));
        }
        assert_eq!(socket.pending_ack_count(), 3);

        deliver_payload_at(&mut socket, 201, 10);

        assert_eq!(socket.pending_ack_count(), 1);
        let header = socket.pending_ack().expect("the advance owes an ACK");
        assert_eq!(header.acknowledgement, 301);

        deliver_payload_at(&mut socket, 701, 11);
        deliver_payload_at(&mut socket, 801, 12);
        assert_eq!(socket.pending_ack_count(), 3);
        let mut acknowledgements = 0;
        while let Some(header) = socket.pending_ack() {
            assert_eq!(header.acknowledgement, 301);
            socket.mark_ack_queued();
            acknowledgements += 1;
        }
        assert_eq!(acknowledgements, 3);
    }

    /// The queue of owed acknowledgements is bounded: a peer that keeps
    /// pushing segments into a hole cannot make the socket owe an
    /// unbounded burst of frames.
    #[test]
    fn owed_duplicate_acks_are_capped() {
        let mut socket = established_socket();
        let payload = [0u8; 100];
        for index in 0..(u32::from(TCP_MAX_QUEUED_ACKS) + 8) {
            let _ = deliver_segment(
                &mut socket,
                TcpPacket {
                    source_port: 80,
                    destination_port: 49152,
                    sequence: 301 + index * 100,
                    acknowledgement: 8,
                    flags: TcpFlags::ACK,
                    window_size: u16::MAX,
                    options: TcpOptions::empty(),
                    payload: &payload,
                },
                1 + u64::from(index),
            );
        }
        assert_eq!(socket.pending_ack_count(), TCP_MAX_QUEUED_ACKS);
    }
}
