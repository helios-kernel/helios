//! virtio-snd driver: PCM playback, with the jacks and channel maps the
//! device publishes.
//!
//! The device is a sound card with a command protocol. Four queues serve
//! it (virtio 1.2 §5.14.2): the control queue carries every question and
//! every state change, the event queue carries what the device reports
//! without being asked, and the transmit and receive queues carry the
//! samples themselves — transmit towards the device, receive back from
//! it. Only playback is driven here, so the receive queue is programmed
//! and left empty: a queue the driver never posts a buffer on is a queue
//! the device has nothing to complete, which is how a capture-capable
//! device is told this driver is not recording.
//!
//! A stream is a state machine and the control queue is how it is
//! driven: `PCM_SET_PARAMS` fixes the format, rate, channel count and
//! period, `PCM_PREPARE` makes the device allocate, `PCM_START` begins
//! its clock, and `PCM_STOP` and `PCM_RELEASE` undo the two. Every
//! reply carries a status word and every status word is checked against
//! the four the specification defines; a code outside them is a device
//! fault rather than a refusal, because it answers a question this
//! driver never asked.
//!
//! # Transmit
//!
//! One period is one chain: a four-byte `virtio_snd_pcm_xfer` naming the
//! stream, the caller's period, and an eight-byte
//! `virtio_snd_pcm_status` the device writes back. The status carries
//! `latency_bytes` — how much the device still held unplayed when it
//! took this period — which is the only number a device can state its
//! latency in, and the one the audio service reports.
//!
//! The driver never allocates a period. The bytes are the caller's, on
//! loan to the device between the submission and the completion, and the
//! transmit queue is deep enough that a caller with several `write`
//! futures alive at once has several periods in flight: a device that
//! runs out between two periods plays a gap, and the gap is audible.
//!
//! # Receive memory
//!
//! The event ring *is* the buffer pool. One eight-byte
//! `virtio_snd_event` is allocated per descriptor at bring-up and
//! recycled for the lifetime of the device: a used buffer is decoded
//! into a value and reposted before the queue lock is released, so
//! nothing on the receive path allocates and no reader can pin a buffer
//! the device needs back (AGENTS.md §3.1).
//!
//! # Concurrency contract
//!
//! Every entry point takes `&self` and may be called from any processor.
//! Control commands and transmits go through the shared
//! `submit_control`/`await_completion` pair on their own queues, so a
//! queue lock is held only long enough to publish a chain and never
//! across an await: several commands and several periods are in flight
//! at once and completions are routed back by descriptor identifier.
//! `next_event` serialises on the event ring's own async mutex, parks on
//! the device interrupt when the ring is empty, and never holds the lock
//! across an await; it is the device's single reader. The configured
//! period length of each stream is a per-stream atomic rather than a
//! lock, because it is the one fact a transmit needs and a
//! `PCM_SET_PARAMS` on another processor is the only thing that changes
//! it. `handle_interrupt` runs in interrupt context: it acknowledges the
//! device and wakes waiters, and does nothing else.

use core::sync::atomic::{AtomicU32, Ordering};

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use async_lock::Mutex as AsyncMutex;

use helios_hal::audio::{
    AudioError, AudioEvent, AudioResult, ChannelMap, ChannelMapId, ChannelMapList, ChannelPosition,
    ChannelPositions, JackId, JackInfo, JackList, MAX_CHANNEL_MAPS, MAX_CHANNELS, MAX_JACKS,
    MAX_STREAMS, PcmParams, PlaybackDevice, SampleFormat, SampleFormats, SampleRate, SampleRates,
    StreamDirection, StreamId, StreamInfo, StreamList, XferStatus,
};
use helios_hal::io::{IoError, IoResult};
use helios_hal::iommu::DmaAccess;

use spin::Mutex as SpinMutex;

use crate::bus::DeviceBus;
use crate::features::{NegotiatedFeatures, RING_FEATURES, negotiate, renegotiate};
use crate::inflight::{
    InFlight, await_completion, drain_to_idle, reinitialize_requests, submit_control, submit_lent,
};
use crate::journal::{Journal, allocate_dma_buffer};
use crate::notify::Notify;
use crate::queue::{
    ControlSlots, Part, SlotPool, TransportBuffer, VirtQueue, control_slots, exchange_blocking,
    negotiated_queue_size,
};
use crate::resume::{
    DeviceReset, Lost, PolledError, QuiesceError, ReinitError, conclude, driver_ok, polled_command,
};
use crate::transport::{DeviceStatus, DeviceType, VirtioTransport};

/// The control queue: every question and every state change.
const CONTROL_QUEUE_INDEX: u16 = 0;
/// The event queue: what the device reports without being asked.
const EVENT_QUEUE_INDEX: u16 = 1;
/// The transmit queue: periods on their way to the device.
const TX_QUEUE_INDEX: u16 = 2;
/// The receive queue: periods on their way back from it. Programmed and
/// never posted, because this driver does not capture.
const RX_QUEUE_INDEX: u16 = 3;

/// Depth the driver asks for on the control queue. A stream's whole
/// state machine is five commands, and a machine drives a handful of
/// streams, so this is more than the ring will ever hold at once.
const CONTROL_QUEUE_SIZE: u16 = 16;
/// Depth of the event ring, and therefore how many things the device may
/// have reported before the reader has taken any of them back. A period
/// elapsing is the frequent one, and a reader that has not run for
/// sixteen periods has problems this ring cannot fix.
const EVENT_QUEUE_SIZE: u16 = 16;
/// Depth of the transmit ring. A period is a few milliseconds, so this
/// is what lets a caller keep the device fed across a scheduling gap
/// without the ring becoming the thing that stalls.
const TX_QUEUE_SIZE: u16 = 64;
/// The receive ring carries nothing. It is programmed at its smallest
/// legal depth because a device presents four queues and a driver that
/// left one unprogrammed would be telling it the queue is absent.
const RX_QUEUE_SIZE: u16 = 1;

/// A control chain is the request and the writable reply.
const CONTROL_CHAIN_LIMIT: u16 = 2;
/// An event is a single writable buffer.
const EVENT_CHAIN_LIMIT: u16 = 1;
/// A transmit chain is the transfer header, the period, and the writable
/// status.
const TX_CHAIN_LIMIT: u16 = 3;
/// Nothing is ever chained on the receive queue.
const RX_CHAIN_LIMIT: u16 = 1;

/// Byte offsets in `struct virtio_snd_config` (virtio 1.2 §5.14.4).
const CONFIG_JACKS: usize = 0;
const CONFIG_STREAMS: usize = 4;
const CONFIG_CHMAPS: usize = 8;

/// Request codes (virtio 1.2 §5.14.6).
const R_JACK_INFO: u32 = 1;
const R_PCM_INFO: u32 = 0x0100;
const R_PCM_SET_PARAMS: u32 = 0x0101;
const R_PCM_PREPARE: u32 = 0x0102;
const R_PCM_RELEASE: u32 = 0x0103;
const R_PCM_START: u32 = 0x0104;
const R_PCM_STOP: u32 = 0x0105;
const R_CHMAP_INFO: u32 = 0x0200;

/// Event codes.
const EVT_JACK_CONNECTED: u32 = 0x1000;
const EVT_JACK_DISCONNECTED: u32 = 0x1001;
const EVT_PCM_PERIOD_ELAPSED: u32 = 0x1100;
const EVT_PCM_XRUN: u32 = 0x1101;

/// Status codes, shared by every control reply and every transfer
/// status.
const S_OK: u32 = 0x8000;
const S_BAD_MSG: u32 = 0x8001;
const S_NOT_SUPP: u32 = 0x8002;
const S_IO_ERR: u32 = 0x8003;

/// `struct virtio_snd_hdr`: one little-endian code.
const HEADER_BYTES: usize = 4;
/// `struct virtio_snd_query_info`: a header, a first item, a count and
/// the size of one item.
const QUERY_INFO_BYTES: usize = HEADER_BYTES + 12;
/// `struct virtio_snd_pcm_hdr`: a header and a stream identifier.
const PCM_HEADER_BYTES: usize = HEADER_BYTES + 4;
/// `struct virtio_snd_pcm_set_params`: a PCM header, the buffer and
/// period sizes, a feature word, and the channel count, format and rate.
const SET_PARAMS_BYTES: usize = PCM_HEADER_BYTES + 16;
/// `struct virtio_snd_pcm_info`.
const PCM_INFO_BYTES: usize = 32;
/// `struct virtio_snd_jack_info`.
const JACK_INFO_BYTES: usize = 24;
/// `struct virtio_snd_chmap_info`.
const CHMAP_INFO_BYTES: usize = 24;
/// `struct virtio_snd_event`: a code and the identifier it names.
const EVENT_BYTES: usize = 8;
/// `struct virtio_snd_pcm_xfer`: the stream a period belongs to.
const XFER_HEADER_BYTES: usize = 4;
/// `struct virtio_snd_pcm_status`: a status code and a latency.
const XFER_STATUS_BYTES: usize = 8;

/// The largest reply either query in this driver asks for.
const MAX_JACK_INFO_REPLY: usize = HEADER_BYTES + MAX_JACKS * JACK_INFO_BYTES;
const MAX_CHMAP_INFO_REPLY: usize = HEADER_BYTES + MAX_CHANNEL_MAPS * CHMAP_INFO_BYTES;
const MAX_PCM_INFO_REPLY: usize = HEADER_BYTES + MAX_STREAMS * PCM_INFO_BYTES;

/// The largest control request: `PCM_SET_PARAMS`, which every other
/// request is shorter than. A control slot's request area holds it.
const CONTROL_REQUEST_BYTES: usize = SET_PARAMS_BYTES;
/// The largest control reply, which a control slot's response area holds.
const CONTROL_RESPONSE_BYTES: usize = {
    let mut largest = MAX_PCM_INFO_REPLY;
    if MAX_JACK_INFO_REPLY > largest {
        largest = MAX_JACK_INFO_REPLY;
    }
    if MAX_CHMAP_INFO_REPLY > largest {
        largest = MAX_CHMAP_INFO_REPLY;
    }
    largest
};

/// `VIRTIO_SND_D_OUTPUT` and `VIRTIO_SND_D_INPUT`.
const D_OUTPUT: u8 = 0;
const D_INPUT: u8 = 1;

/// `VIRTIO_SND_JACK_F_REMAP`: the driver may point the jack at another
/// stream.
const JACK_F_REMAP: u32 = 1 << 0;

/// Every channel position the specification defines, in wire order
/// (virtio 1.2 §5.14.6.6.4.1). The table is the translation between the
/// wire's numbering and the contract's vocabulary, and it is a table
/// rather than arithmetic so that a position the specification adds
/// later is a compile error here instead of a silent mismatch.
const CHANNEL_POSITIONS: [ChannelPosition; 37] = [
    ChannelPosition::None,
    ChannelPosition::NotApplicable,
    ChannelPosition::Mono,
    ChannelPosition::FrontLeft,
    ChannelPosition::FrontRight,
    ChannelPosition::RearLeft,
    ChannelPosition::RearRight,
    ChannelPosition::FrontCenter,
    ChannelPosition::LowFrequency,
    ChannelPosition::SideLeft,
    ChannelPosition::SideRight,
    ChannelPosition::RearCenter,
    ChannelPosition::FrontLeftCenter,
    ChannelPosition::FrontRightCenter,
    ChannelPosition::RearLeftCenter,
    ChannelPosition::RearRightCenter,
    ChannelPosition::FrontLeftWide,
    ChannelPosition::FrontRightWide,
    ChannelPosition::FrontLeftHigh,
    ChannelPosition::FrontCenterHigh,
    ChannelPosition::FrontRightHigh,
    ChannelPosition::TopCenter,
    ChannelPosition::TopFrontLeft,
    ChannelPosition::TopFrontRight,
    ChannelPosition::TopFrontCenter,
    ChannelPosition::TopRearLeft,
    ChannelPosition::TopRearRight,
    ChannelPosition::TopRearCenter,
    ChannelPosition::TopFrontLeftCenter,
    ChannelPosition::TopFrontRightCenter,
    ChannelPosition::TopSideLeft,
    ChannelPosition::TopSideRight,
    ChannelPosition::LeftLowFrequency,
    ChannelPosition::RightLowFrequency,
    ChannelPosition::BottomCenter,
    ChannelPosition::BottomLeftCenter,
    ChannelPosition::BottomRightCenter,
];

/// Everything the device said about itself at bring-up.
///
/// The stream descriptions are what every later request is checked
/// against — a format the stream does not accept is refused here rather
/// than at the device — and the counts are what the boot line reports.
/// A jack's connected state is *not* read from here: it changes when
/// somebody pulls a plug, so [`PlaybackDevice::jacks`] asks the device
/// again.
#[derive(Clone, Debug)]
struct SoundTopology {
    streams: StreamList,
    jacks: JackList,
    chmaps: ChannelMapList,
}

impl SoundTopology {
    /// The topology of a device that has been programmed and not yet
    /// asked what it is. It never survives bring-up: `new` replaces it
    /// with what the device answered, and a device that answers with no
    /// playback stream is refused.
    fn empty() -> Self {
        Self {
            streams: StreamList::new(),
            jacks: JackList::new(),
            chmaps: ChannelMapList::new(),
        }
    }
}

/// How far a stream has been driven through the state machine of
/// virtio 1.2 §5.14.6.6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamPhase {
    /// `PCM_SET_PARAMS` has not been accepted.
    Unconfigured,
    /// Parameters are set; also where `PCM_RELEASE` leaves a stream.
    ParamsSet,
    /// `PCM_PREPARE` has allocated the device side; `PCM_STOP` leaves a
    /// stream here too.
    Prepared,
    /// `PCM_START` has begun the device's clock.
    Running,
}

/// What the device has acknowledged a stream to be, which is everything
/// a device that lost its state needs to be told again.
///
/// A command's change is filed with the [`Journal`] when the command is
/// submitted and applied here when its answer is first seen, by the
/// waiter or by a quiesce that reaped the completion for it, and only if
/// the answer is `VIRTIO_SND_S_OK`. A command that was never submitted,
/// or that the device refused, leaves no trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StreamRecord {
    params: Option<PcmParams>,
    phase: StreamPhase,
    /// The phase a quiesce released the stream from so that the periods
    /// it held could complete: the re-initialisation drives the stream
    /// back to it.
    resume: Option<StreamPhase>,
}

impl StreamRecord {
    const UNCONFIGURED: Self = Self {
        params: None,
        phase: StreamPhase::Unconfigured,
        resume: None,
    };
}

/// What one acknowledged command does to a stream's record.
#[derive(Clone, Copy, Debug)]
struct StreamChange {
    stream: StreamId,
    kind: ChangeKind,
}

#[derive(Clone, Copy, Debug)]
enum ChangeKind {
    /// `PCM_SET_PARAMS`: the stream has these parameters and nothing
    /// beyond them.
    Params(PcmParams),
    /// `PCM_PREPARE`, `PCM_START`, `PCM_STOP` or `PCM_RELEASE`: the
    /// stream is in this phase.
    Phase(StreamPhase),
}

/// The event ring together with the buffer pool that backs it.
///
/// Slot bookkeeping lives beside the queue rather than behind a lock of
/// its own because every path that touches it already holds the event
/// queue: a completion is drained, its event decoded, and the slot
/// reposted before the lock is released.
struct EventRing<T: VirtioTransport> {
    queue: VirtQueue<T>,
    /// One `EVENT_BYTES` slot per descriptor, in one device-reachable
    /// allocation: the pool is fixed at bring-up and every slot has the
    /// same size, so there is nothing for a per-slot allocation to
    /// express.
    slots: SlotPool<TransportBuffer<T>>,
    /// Which slot each outstanding descriptor identifier carries.
    slot_for_token: Box<[u16]>,
}

pub struct VirtioSndDevice<T: VirtioTransport> {
    pub(crate) transport: T,
    control: AsyncMutex<VirtQueue<T>>,
    control_inflight: InFlight<{ CONTROL_QUEUE_SIZE as usize }>,
    /// Control requests and their replies, one slot per descriptor.
    control_slots: ControlSlots<TransportBuffer<T>>,
    tx: AsyncMutex<VirtQueue<T>>,
    tx_inflight: InFlight<{ TX_QUEUE_SIZE as usize }, Option<TransportBuffer<T>>>,
    /// The transfer header and the status the device answers with, one
    /// slot per descriptor. The period is copied into a DMA buffer owned by
    /// the in-flight entry until completion.
    tx_slots: ControlSlots<TransportBuffer<T>>,
    /// Programmed so the device sees four queues, and never posted: this
    /// driver plays and does not record.
    rx: AsyncMutex<VirtQueue<T>>,
    events: AsyncMutex<EventRing<T>>,
    /// Raised by every device interrupt: a completion may be waiting on
    /// either the control queue or the transmit queue.
    completions: Notify,
    /// Raised when the device published on the event ring.
    event_arrivals: Notify,
    topology: SoundTopology,
    /// The period length each stream was last configured with, or zero
    /// for a stream nothing has configured. Written by `set_params` and
    /// read by `write`, which is the whole of its use; an atomic rather
    /// than a lock because there is nothing else in the word to keep
    /// consistent with it.
    period_bytes: [AtomicU32; MAX_STREAMS],
    /// What the device has acknowledged each stream to be, for a device
    /// that has to be told again after a reset. A spin lock held for a
    /// copy or one update, never across a call into the queue.
    records: SpinMutex<[StreamRecord; MAX_STREAMS]>,
    /// The stream commands submitted and not yet collected, whose
    /// acknowledgement updates `records`.
    commands: Journal<StreamChange, T, { CONTROL_QUEUE_SIZE as usize }>,
    /// Set once a restore command timed out and the device is lost.
    lost: Lost,
    /// How many of each kind of item the device presented at bring-up,
    /// to compare with what a reset device presents.
    counts: ItemCounts,
    features: NegotiatedFeatures,
}

/// How many of each kind of item the device's configuration space says
/// it presents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ItemCounts {
    streams: usize,
    jacks: usize,
    chmaps: usize,
}

impl<T: VirtioTransport> VirtioSndDevice<T> {
    /// Programs the device and its four queues, and reads everything it
    /// says about itself.
    ///
    /// The three information queries run here, on the bring-up path,
    /// because the answers are what every later request is validated
    /// against and what the boot line names. They are device handshakes
    /// rather than waits on software state — the device answers out of
    /// its own model without needing anything from this machine first —
    /// which is why the used ring may be polled for them the way
    /// virtio-gpu polls for its display info. `&mut` access to the
    /// control queue is the exclusion that makes the poll correct: the
    /// device has been handed nowhere else yet.
    pub fn new(transport: T) -> IoResult<Self> {
        let (mut device, counts) = Self::program(transport)?;
        let transport = &device.transport;
        device.topology = read_topology(
            transport,
            device.control.get_mut(),
            &device.control_inflight,
            &device.control_slots,
            counts,
        )
        .map_err(topology_fault)?;
        device.check_playable()?;
        Ok(device)
    }

    /// The same device with a topology a test supplies, so the request
    /// paths can be driven without a device model to answer the
    /// bring-up queries. Everything else is what [`Self::new`] builds.
    #[cfg(test)]
    fn with_topology(transport: T, topology: SoundTopology) -> IoResult<Self> {
        let (mut device, _counts) = Self::program(transport)?;
        device.topology = topology;
        device.check_playable()?;
        Ok(device)
    }

    /// Negotiates, programs the four queues, fills the event ring and
    /// tells the device a driver is ready. No question is asked of the
    /// device here beyond its configuration space.
    fn program(transport: T) -> IoResult<(Self, ItemCounts)> {
        if transport.device_type() != DeviceType::Sound {
            return Err(IoError::Unsupported);
        }

        // VIRTIO_SND_F_CTLS is deliberately not asked for: it adds the
        // mixer control protocol, which is a different contract from
        // this one and has no consumer in the tree.
        let features = negotiate(&transport, RING_FEATURES)?;

        let control_size =
            negotiated_queue_size(&transport, CONTROL_QUEUE_INDEX, CONTROL_QUEUE_SIZE)?;
        let event_size = negotiated_queue_size(&transport, EVENT_QUEUE_INDEX, EVENT_QUEUE_SIZE)?;
        let tx_size = negotiated_queue_size(&transport, TX_QUEUE_INDEX, TX_QUEUE_SIZE)?;
        let rx_size = negotiated_queue_size(&transport, RX_QUEUE_INDEX, RX_QUEUE_SIZE)?;

        let control = VirtQueue::new(
            &transport,
            CONTROL_QUEUE_INDEX,
            control_size,
            CONTROL_CHAIN_LIMIT,
            features,
        )?;
        let mut event_queue = VirtQueue::new(
            &transport,
            EVENT_QUEUE_INDEX,
            event_size,
            EVENT_CHAIN_LIMIT,
            features,
        )?;
        let tx = VirtQueue::new(
            &transport,
            TX_QUEUE_INDEX,
            tx_size,
            TX_CHAIN_LIMIT,
            features,
        )?;
        let rx = VirtQueue::new(
            &transport,
            RX_QUEUE_INDEX,
            rx_size,
            RX_CHAIN_LIMIT,
            features,
        )?;

        let counts = ItemCounts {
            streams: counted(&transport, CONFIG_STREAMS, MAX_STREAMS, "streams")?,
            jacks: counted(&transport, CONFIG_JACKS, MAX_JACKS, "jacks")?,
            chmaps: counted(&transport, CONFIG_CHMAPS, MAX_CHANNEL_MAPS, "channel maps")?,
        };
        if counts.streams == 0 {
            return Err(IoError::InvalidDeviceConfig(
                "virtio-snd device presents no PCM streams",
            ));
        }

        let control_table = control_slots(
            &transport,
            &control,
            CONTROL_REQUEST_BYTES,
            CONTROL_RESPONSE_BYTES,
        )?;
        let tx_table = control_slots(&transport, &tx, XFER_HEADER_BYTES, XFER_STATUS_BYTES)?;

        let mut slots = SlotPool::new(transport.bus().dma(), usize::from(event_size), EVENT_BYTES)?;
        let mut slot_for_token = vec![0_u16; usize::from(event_size)].into_boxed_slice();
        for index in 0..usize::from(event_size) {
            let slot = slots.slot_mut(index);
            let token = event_queue.submit_output_deferred(&transport, slot)?;
            slot_for_token[usize::from(token)] =
                u16::try_from(index).map_err(|_| IoError::DeviceFault)?;
        }
        event_queue.publish();

        transport.set_status(
            DeviceStatus::ACKNOWLEDGE
                | DeviceStatus::DRIVER
                | DeviceStatus::FEATURES_OK
                | DeviceStatus::DRIVER_OK,
        );
        event_queue.notify(&transport);

        let device = Self {
            transport,
            control: AsyncMutex::new(control),
            control_inflight: InFlight::new(),
            control_slots: control_table,
            tx: AsyncMutex::new(tx),
            tx_inflight: InFlight::new(),
            tx_slots: tx_table,
            rx: AsyncMutex::new(rx),
            events: AsyncMutex::new(EventRing {
                queue: event_queue,
                slots,
                slot_for_token,
            }),
            completions: Notify::new(),
            event_arrivals: Notify::new(),
            topology: SoundTopology::empty(),
            period_bytes: [const { AtomicU32::new(0) }; MAX_STREAMS],
            records: SpinMutex::new([StreamRecord::UNCONFIGURED; MAX_STREAMS]),
            commands: Journal::new(),
            lost: Lost::new(),
            counts,
            features,
        };
        Ok((device, counts))
    }

    /// Refuses a device that describes nothing this driver can play.
    fn check_playable(&self) -> IoResult<()> {
        if self
            .topology
            .streams
            .iter()
            .any(|stream| stream.direction == StreamDirection::Playback)
        {
            return Ok(());
        }
        Err(IoError::InvalidDeviceConfig(
            "virtio-snd device presents no playback stream",
        ))
    }

    /// The feature set this device negotiated.
    pub fn features(&self) -> NegotiatedFeatures {
        self.features
    }

    /// The jacks the device described at bring-up, with the connected
    /// state they had then.
    pub fn jack_topology(&self) -> &JackList {
        &self.topology.jacks
    }

    /// The channel maps the device published at bring-up.
    pub fn channel_map_topology(&self) -> &ChannelMapList {
        &self.topology.chmaps
    }

    /// Acknowledges the device's interrupt and wakes whoever it was for.
    ///
    /// Two kinds of waiter exist: tasks parked on a queue completion and
    /// the single reader parked on the event ring. Both are broadcast
    /// to, because an interrupt says only that something happened.
    pub fn handle_interrupt(&self) {
        self.transport.ack_interrupt();
        self.completions.notify_all();
        self.event_arrivals.notify_all();
    }

    /// Runs one control command, checks the status it answers with, and
    /// ensures the device wrote every byte the caller asked for.
    async fn control_command(
        &self,
        reply_name: &'static str,
        request: &[u8],
        response: &mut [u8],
    ) -> AudioResult<usize> {
        let written = {
            let ticket = submit_control(
                &self.control_inflight,
                &self.control,
                &self.transport,
                &self.control_slots,
                &[Part::Request(request), Part::Response(response.len())],
            )
            .await?;
            let reply =
                await_completion(&self.control, ticket, || self.completions.notified()).await?;
            let written = usize::try_from(reply.written()).map_err(|_| IoError::DeviceFault)?;
            let copied = written.min(response.len());
            response[..copied].copy_from_slice(&reply.response()[..copied]);
            written
        };
        if written < HEADER_BYTES {
            return Err(AudioError::ShortReply {
                reply: reply_name,
                expected: response.len(),
                actual: written,
            });
        }
        check_status(status_of(&response[..HEADER_BYTES])?)?;
        if written < response.len() {
            return Err(AudioError::ShortReply {
                reply: reply_name,
                expected: response.len(),
                actual: written,
            });
        }
        Ok(written.min(response.len()))
    }

    /// Runs one command whose whole body is a PCM header.
    async fn stream_command(&self, code: u32, stream: StreamId) -> AudioResult<()> {
        self.playback_stream(stream)?;
        let phase = match code {
            R_PCM_PREPARE | R_PCM_STOP => StreamPhase::Prepared,
            R_PCM_START => StreamPhase::Running,
            R_PCM_RELEASE => StreamPhase::ParamsSet,
            _ => unreachable!("a stream command is prepare, start, stop or release"),
        };
        let request = encode_pcm_header(code, stream);
        self.acknowledged(
            &request,
            StreamChange {
                stream,
                kind: ChangeKind::Phase(phase),
            },
        )
        .await
    }

    /// Runs one command that changes a stream's state and records the
    /// change once the device has answered it, however that answer
    /// reaches this task. See [`crate::journal`].
    async fn acknowledged(&self, request: &[u8], change: StreamChange) -> AudioResult<()> {
        let (sent, ticket, displaced) = self
            .commands
            .send(
                &self.control_inflight,
                &self.control,
                &self.transport,
                &self.control_slots,
                &[request],
                HEADER_BYTES,
                change,
            )
            .await?;
        // The cancelled command this one's identifier belonged to was
        // answered by the device: its change is the record's to take.
        displaced.settle(Self::accepted, |change| self.apply(*change));
        // A command whose queue faulted stays filed: the device may still
        // write its answer buffer (see `crate::journal`).
        let reply = await_completion(&self.control, ticket, || self.completions.notified()).await?;
        sent.settle(Self::accepted, |change| self.apply(*change));
        self.commands.forget(&sent);
        if (reply.written() as usize) < HEADER_BYTES {
            return Err(IoError::DeviceFault.into());
        }
        drop(reply);
        check_status(status_of(&sent.response())?)
    }

    /// Whether a command's answer says the device took it.
    fn accepted(response: &[u8]) -> bool {
        status_of(response) == Ok(S_OK)
    }

    /// Applies one acknowledged command to its stream's record.
    fn apply(&self, change: StreamChange) {
        self.record(change.stream, |record| {
            match change.kind {
                ChangeKind::Params(params) => {
                    record.params = Some(params);
                    record.phase = StreamPhase::ParamsSet;
                }
                ChangeKind::Phase(phase) => record.phase = phase,
            }
            // The caller drove the stream, so whatever a quiesce had
            // released it from is no longer what it is to be brought
            // back to.
            record.resume = None;
        });
    }

    /// Changes `stream`'s record.
    fn record(&self, stream: StreamId, change: impl FnOnce(&mut StreamRecord)) {
        change(&mut self.records.lock()[stream.index() as usize]);
    }

    /// The description of `stream`, refusing one this device does not
    /// present and one that records rather than plays.
    fn playback_stream(&self, stream: StreamId) -> AudioResult<&StreamInfo> {
        let info = self
            .topology
            .streams
            .iter()
            .find(|info| info.id == stream)
            .ok_or(AudioError::UnknownStream(stream))?;
        if info.direction != StreamDirection::Playback {
            return Err(AudioError::NotPlayback(stream));
        }
        Ok(info)
    }

    /// The slot holding `stream`'s configured period length.
    ///
    /// The identifier is the device's own index, checked against the
    /// stream list before it reaches here, so it always names a slot.
    fn period_slot(&self, stream: StreamId) -> AudioResult<&AtomicU32> {
        self.period_bytes
            .get(stream.index() as usize)
            .ok_or(AudioError::UnknownStream(stream))
    }

    /// Waits for every command and every period the device owns to
    /// complete, so the device may be reset. See [`crate::resume`] for
    /// the contract; `expired` says when the caller's deadline has
    /// passed.
    ///
    /// The commands the control queue held are settled first, so the
    /// record holds what the device acknowledged, including answers this
    /// reap collected for waiters that have not run.
    ///
    /// A device completes the periods of a stream when the stream is
    /// released: `PCM_RELEASE` requires it to complete all pending I/O
    /// messages (virtio 1.2 §5.14.6.6.5.1), while `PCM_STOP` only changes
    /// the stream's state and a device may hold a period until its clock
    /// reaches it. So every prepared or running stream is stopped, if it
    /// was running, and released, and remembered: [`Self::reinitialize`]
    /// drives it back to the phase it was in. Every such stream is
    /// released, not only one with a period outstanding, because no count
    /// a writer keeps can say which periods the device still holds once a
    /// writer is cancelled, and a release with nothing pending completes
    /// at once. The event ring is not waited on, and the receive queue is
    /// never posted.
    pub fn quiesce(&self, mut expired: impl FnMut() -> bool) -> Result<(), QuiesceError> {
        drain_to_idle(
            &self.control_inflight,
            &self.control,
            &self.transport,
            CONTROL_QUEUE_INDEX,
            &mut expired,
        )?;
        self.commands
            .settle_all(Self::accepted, |change| self.apply(*change));
        for index in 0..MAX_STREAMS {
            let stream = StreamId::new(index as u32);
            let phase = self.records.lock()[index].phase;
            if !matches!(phase, StreamPhase::Prepared | StreamPhase::Running) {
                continue;
            }
            if phase == StreamPhase::Running {
                self.quiesce_command(R_PCM_STOP, stream, &mut expired)?;
            }
            self.quiesce_command(R_PCM_RELEASE, stream, &mut expired)?;
            self.record(stream, |record| {
                record.phase = StreamPhase::ParamsSet;
                record.resume = Some(phase);
            });
        }
        drain_to_idle(
            &self.tx_inflight,
            &self.tx,
            &self.transport,
            TX_QUEUE_INDEX,
            &mut expired,
        )
    }

    /// One stream command run by polling, for a machine that is frozen:
    /// whether the device answered it with `VIRTIO_SND_S_OK`.
    fn polled_status(
        &self,
        request: &[u8],
        expired: &mut impl FnMut() -> bool,
    ) -> Result<bool, PolledError> {
        let (response, written) = polled_command(
            &self.transport,
            &self.control,
            request,
            HEADER_BYTES,
            expired,
        )?;
        Ok(written as usize >= HEADER_BYTES && Self::accepted(&response))
    }

    /// A stream command a quiesce runs, as the error a quiesce reports.
    fn quiesce_command(
        &self,
        code: u32,
        stream: StreamId,
        expired: &mut impl FnMut() -> bool,
    ) -> Result<(), QuiesceError> {
        let device = DeviceType::Sound;
        let request = encode_pcm_header(code, stream);
        match self.polled_status(&request, expired) {
            Ok(true) => Ok(()),
            Ok(false) | Err(PolledError::Queue(_)) => Err(QuiesceError::DeviceFault {
                device,
                queue: CONTROL_QUEUE_INDEX,
            }),
            Err(PolledError::Expired) => Err(QuiesceError::RequestsStillInFlight {
                device,
                queue: CONTROL_QUEUE_INDEX,
                count: 1,
            }),
            Err(PolledError::Busy) => Err(QuiesceError::QueueBusy {
                device,
                queue: CONTROL_QUEUE_INDEX,
            }),
        }
    }

    /// Brings a reset device back with the features it had, after
    /// [`Self::quiesce`].
    ///
    /// The queues are programmed again at their memory and the event
    /// ring is stocked again. The device must still present the streams,
    /// jacks and channel maps it did, and every stream is driven back
    /// through `PCM_SET_PARAMS`, `PCM_PREPARE` and, for one that was
    /// running, `PCM_START`, to the phase the record says it was in or
    /// the quiesce released it from. Those commands are polled, because
    /// the machine is frozen: `expired` bounds each answer.
    ///
    /// A restore command that outlives `expired` loses the device for
    /// good: every later call answers [`ReinitError::DeviceLost`]. Any
    /// failure leaves the device FAILED and fails every parked command.
    pub fn reinitialize(&self, expired: impl FnMut() -> bool) -> Result<DeviceReset, ReinitError> {
        self.lost.refuse(DeviceType::Sound)?;
        let outcome = self.lost.observe(self.restore(expired));
        conclude(&self.transport, outcome, |resumed| {
            self.control_inflight.resume(resumed);
            self.tx_inflight.resume(resumed);
        })
    }

    fn restore(&self, mut expired: impl FnMut() -> bool) -> Result<DeviceReset, ReinitError> {
        let device = DeviceType::Sound;
        renegotiate(&self.transport, self.features)?;
        reinitialize_requests(&self.control, &self.transport, CONTROL_QUEUE_INDEX)?;
        reinitialize_requests(&self.tx, &self.transport, TX_QUEUE_INDEX)?;
        self.rx
            .try_lock()
            .ok_or(ReinitError::QueueBusy {
                device,
                queue: RX_QUEUE_INDEX,
            })?
            .reinitialize(&self.transport)?;
        {
            let mut events = self.events.try_lock().ok_or(ReinitError::QueueBusy {
                device,
                queue: EVENT_QUEUE_INDEX,
            })?;
            let EventRing {
                queue,
                slots,
                slot_for_token,
            } = &mut *events;
            queue.reinitialize_discarding(&self.transport)?;
            queue
                .restock(&self.transport, slots.slots_mut(), slot_for_token)
                .map_err(|error| ReinitError::Restore {
                    device,
                    what: "the event buffers",
                    error,
                })?;
        }
        let found = ItemCounts {
            streams: counted(&self.transport, CONFIG_STREAMS, MAX_STREAMS, "streams").map_err(
                |_| ReinitError::DeviceChanged {
                    device,
                    what: "the number of streams",
                },
            )?,
            jacks: counted(&self.transport, CONFIG_JACKS, MAX_JACKS, "jacks").map_err(|_| {
                ReinitError::DeviceChanged {
                    device,
                    what: "the number of jacks",
                }
            })?,
            chmaps: counted(
                &self.transport,
                CONFIG_CHMAPS,
                MAX_CHANNEL_MAPS,
                "channel maps",
            )
            .map_err(|_| ReinitError::DeviceChanged {
                device,
                what: "the number of channel maps",
            })?,
        };
        if found != self.counts {
            return Err(ReinitError::DeviceChanged {
                device,
                what: "the number of streams, jacks or channel maps",
            });
        }
        driver_ok(&self.transport);
        self.events
            .try_lock()
            .expect("the event lock was just released")
            .queue
            .notify(&self.transport);

        for index in 0..MAX_STREAMS {
            let stream = StreamId::new(index as u32);
            let record = self.records.lock()[index];
            let Some(params) = record.params else {
                continue;
            };
            // Where the stream is to end up: the phase a quiesce
            // released it from, or else the one the device had
            // acknowledged.
            let target = record.resume.unwrap_or(record.phase);
            let mut steps: [Option<(Vec<u8>, &'static str)>; 3] = [None, None, None];
            steps[0] = Some((
                encode_set_params(stream, &params).to_vec(),
                "a stream's parameters",
            ));
            if matches!(target, StreamPhase::Prepared | StreamPhase::Running) {
                steps[1] = Some((
                    encode_pcm_header(R_PCM_PREPARE, stream).to_vec(),
                    "a prepared stream",
                ));
            }
            if target == StreamPhase::Running {
                steps[2] = Some((
                    encode_pcm_header(R_PCM_START, stream).to_vec(),
                    "a running stream",
                ));
            }
            for (request, what) in steps.into_iter().flatten() {
                match self.polled_status(&request, &mut expired) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(ReinitError::Restore {
                            device,
                            what,
                            error: IoError::DeviceFault,
                        });
                    }
                    Err(PolledError::Expired) => {
                        return Err(ReinitError::RestoreTimedOut { device, what });
                    }
                    Err(PolledError::Busy) => {
                        return Err(ReinitError::QueueBusy {
                            device,
                            queue: CONTROL_QUEUE_INDEX,
                        });
                    }
                    Err(PolledError::Queue(error)) => {
                        return Err(ReinitError::Restore {
                            device,
                            what,
                            error,
                        });
                    }
                }
            }
            self.record(stream, |record| {
                record.phase = target;
                record.resume = None;
            });
        }
        Ok(DeviceReset { device })
    }

    /// Takes one event out of the ring, if the device has published one,
    /// and reposts the slot it came in.
    fn take_event(state: &mut EventRing<T>, transport: &T) -> AudioResult<Option<AudioEvent>> {
        let EventRing {
            queue,
            slots,
            slot_for_token,
        } = state;
        let Some((token, used_len)) = queue.pop_used_with_len()? else {
            return Ok(None);
        };
        let index = usize::from(
            *slot_for_token
                .get(usize::from(token))
                .ok_or(IoError::DeviceFault)?,
        );
        let slot = slots.slot_mut(index);
        // The slot goes back to the device whatever the event turns out
        // to be: a fault that also leaked a buffer would shrink the ring
        // on top of dropping the report.
        let decoded = decode_event(slot, used_len);
        let token = queue.submit_output_deferred(transport, slot)?;
        slot_for_token[usize::from(token)] =
            u16::try_from(index).map_err(|_| IoError::DeviceFault)?;
        queue.publish();
        queue.notify(transport);
        decoded.map(Some)
    }
}

impl<T: VirtioTransport> PlaybackDevice for VirtioSndDevice<T> {
    /// The streams the device described at bring-up.
    ///
    /// Read straight back rather than asked for again: a stream's
    /// direction, formats and rates are properties of the silicon, and
    /// the device answered them once while it was being brought up.
    fn stream_topology(&self) -> &StreamList {
        &self.topology.streams
    }

    async fn jacks(&self) -> AudioResult<JackList> {
        let count = self.topology.jacks.len();
        if count == 0 {
            return Ok(JackList::new());
        }
        let expected = HEADER_BYTES + count * JACK_INFO_BYTES;
        let request = encode_query_info(R_JACK_INFO, count, JACK_INFO_BYTES);
        let mut response = [0_u8; MAX_JACK_INFO_REPLY];
        let written = self
            .control_command("JACK_INFO", &request, &mut response[..expected])
            .await?;
        decode_jacks(&response[..written], count)
    }

    async fn channel_maps(&self) -> AudioResult<ChannelMapList> {
        let count = self.topology.chmaps.len();
        if count == 0 {
            return Ok(ChannelMapList::new());
        }
        let expected = HEADER_BYTES + count * CHMAP_INFO_BYTES;
        let request = encode_query_info(R_CHMAP_INFO, count, CHMAP_INFO_BYTES);
        let mut response = [0_u8; MAX_CHMAP_INFO_REPLY];
        let written = self
            .control_command("CHMAP_INFO", &request, &mut response[..expected])
            .await?;
        decode_channel_maps(&response[..written], count)
    }

    async fn set_params(&self, stream: StreamId, params: PcmParams) -> AudioResult<()> {
        let info = *self.playback_stream(stream)?;
        check_params(&info, &params)?;
        let request = encode_set_params(stream, &params);
        self.acknowledged(
            &request,
            StreamChange {
                stream,
                kind: ChangeKind::Params(params),
            },
        )
        .await?;
        // Only once the device has taken them: a length remembered for a
        // configuration the device refused would let the next `write`
        // hand it a period it never agreed to.
        self.period_slot(stream)?
            .store(params.period_bytes, Ordering::Release);
        Ok(())
    }

    async fn prepare(&self, stream: StreamId) -> AudioResult<()> {
        self.stream_command(R_PCM_PREPARE, stream).await
    }

    async fn start(&self, stream: StreamId) -> AudioResult<()> {
        self.stream_command(R_PCM_START, stream).await
    }

    async fn stop(&self, stream: StreamId) -> AudioResult<()> {
        self.stream_command(R_PCM_STOP, stream).await
    }

    async fn release(&self, stream: StreamId) -> AudioResult<()> {
        // The parameters survive a release — the specification puts the
        // stream back in the state `PCM_SET_PARAMS` left it in — so the
        // remembered period length stays with it. The device may not
        // answer the request while an I/O message for the stream is
        // still pending (virtio 1.2 §5.14.6.6.5.1 "Stream Release"):
        // every `write` this driver submitted has resolved by the time
        // it returns, which is where the trait's flush ordering comes
        // from.
        self.stream_command(R_PCM_RELEASE, stream).await
    }

    async fn write(&self, stream: StreamId, period: &[u8]) -> AudioResult<XferStatus> {
        self.playback_stream(stream)?;
        let period_bytes = self.period_slot(stream)?.load(Ordering::Acquire);
        if period_bytes == 0 {
            return Err(AudioError::NotConfigured(stream));
        }
        if period.len() as u64 != u64::from(period_bytes) {
            return Err(AudioError::PeriodLength {
                stream,
                period_bytes,
                actual: period.len(),
            });
        }

        let header: [u8; XFER_HEADER_BYTES] = stream.index().to_le_bytes();
        let mut status = [0_u8; XFER_STATUS_BYTES];
        let mut dma_period = allocate_dma_buffer(
            self.transport.bus().dma(),
            period.len(),
            DmaAccess::READ,
            false,
        )
        .await?;
        dma_period.as_mut()[..period.len()].copy_from_slice(period);
        let written = {
            // The header and the status live in the period's control slot;
            // the period payload lives in `dma_period`, parked in
            // `tx_inflight` until the device returns the chain.
            let ticket = submit_lent(
                &self.tx_inflight,
                &self.tx,
                &self.transport,
                &self.tx_slots,
                &[
                    Part::Request(&header),
                    Part::LentRead {
                        buffer: 0,
                        range: 0..period.len(),
                    },
                    Part::Response(XFER_STATUS_BYTES),
                ],
                Some(dma_period),
            )
            .await
            .map_err(|error| error.into_error())?;
            let reply = await_completion(&self.tx, ticket, || self.completions.notified()).await?;
            status.copy_from_slice(reply.response());
            reply.written()
        };
        if (written as usize) < XFER_STATUS_BYTES {
            // The device returned the chain without saying what it did
            // with the period, so nothing here can say whether it was
            // played.
            return Err(IoError::DeviceFault.into());
        }
        check_status(status_of(&status)?)?;
        Ok(XferStatus {
            latency_bytes: word_at(&status, 4)?,
        })
    }

    async fn next_event(&self) -> AudioResult<AudioEvent> {
        loop {
            // Armed before the ring is drained: an event the device
            // publishes in between belongs to this wait, not to the next
            // interrupt.
            let notified = self.event_arrivals.notified();
            {
                let mut state = self.events.lock().await;
                if let Some(event) = Self::take_event(&mut state, &self.transport)? {
                    return Ok(event);
                }
                // The ring is empty, so this reader is about to park and
                // nobody is looking at the device: it hands the interrupt
                // line back to the platform before it does.
                //
                // The interrupt-status register is read-to-clear, and on
                // a transport whose interrupt line is a function of it —
                // virtio-mmio's is — a status nobody reads holds that
                // line asserted. A line that never falls never rises
                // again, so an edge-triggered controller sees no further
                // interrupt and the device goes silent for the life of
                // the machine. A sound device reports without being
                // asked, so it can raise its line before the platform has
                // routed that line anywhere, and the reader's first park
                // is what clears the raise nobody could deliver.
                //
                // Acknowledging reads and clears every cause across all
                // queues on the device, so a used-buffer or configuration
                // cause raised for a control command or transmit period
                // may have been withdrawn here before `handle_interrupt`
                // runs. Wake completion waiters whenever any cause was
                // pending so none of them parks on a cause this reader
                // cleared.
                if self.transport.ack_interrupt().is_pending() {
                    self.completions.notify_all();
                }
                // The device may have published between the drain above
                // and that acknowledgement, in which case the line it
                // raised has just been cleared and the ring holds an
                // event the wait below would never be woken for.
                if let Some(event) = Self::take_event(&mut state, &self.transport)? {
                    return Ok(event);
                }
            }
            notified.await;
        }
    }
}

impl<T: VirtioTransport> Drop for VirtioSndDevice<T> {
    fn drop(&mut self) {
        self.control.get_mut().shutdown(&self.transport);
        self.events.get_mut().queue.shutdown(&self.transport);
        self.tx.get_mut().shutdown(&self.transport);
        self.rx.get_mut().shutdown(&self.transport);
    }
}

/// Announces one sound device on the line a backend's boot log carries.
///
/// It lives here rather than in each backend because the three of them
/// would otherwise each render the same topology their own way, and a
/// boot line is evidence: it has to read the same whichever machine
/// produced it (AGENTS.md §1). The formats and rates are the first
/// playback stream's, because that is the stream a machine with one
/// sound card plays down; the rest of the topology goes to the debug log
/// rather than lengthening the line.
pub(crate) fn report_snd_online<T: VirtioTransport>(device: &VirtioSndDevice<T>, transport: &str) {
    let streams = device.stream_topology();
    let playback = streams
        .iter()
        .find(|stream| stream.direction == StreamDirection::Playback)
        .expect("bring-up refuses a virtio-snd device with no playback stream");
    tracing::info!(
        "virtio-snd online transport={transport} streams={} jacks={} rates={} formats={}",
        streams.len(),
        device.jack_topology().len(),
        playback.rates,
        playback.formats
    );
    for stream in streams {
        tracing::debug!(
            stream = stream.id.index(),
            direction = ?stream.direction,
            channels_min = stream.channels_min,
            channels_max = stream.channels_max,
            "virtio-snd stream"
        );
    }
    for jack in device.jack_topology() {
        tracing::debug!(
            jack = jack.id.index(),
            connected = jack.connected,
            defconf = jack.hda_defconf,
            remappable = jack.remappable,
            "virtio-snd jack"
        );
    }
    for chmap in device.channel_map_topology() {
        tracing::debug!(
            chmap = chmap.id.index(),
            direction = ?chmap.direction,
            channels = chmap.positions.len(),
            "virtio-snd channel map"
        );
    }
}

/// One configuration count, refused when it is more than the contract
/// holds.
fn counted<T: VirtioTransport>(
    transport: &T,
    offset: usize,
    limit: usize,
    what: &'static str,
) -> IoResult<usize> {
    let count = transport.read_config_u32(offset) as usize;
    if count > limit {
        tracing::error!(count, limit, what, "virtio-snd device presents too many");
        return Err(IoError::InvalidDeviceConfig(
            "virtio-snd device presents more streams, jacks or channel maps than the audio contract holds",
        ));
    }
    Ok(count)
}

/// Turns a bring-up query failure into the transport error a
/// constructor answers with, naming what the device did on the way.
fn topology_fault(error: AudioError) -> IoError {
    tracing::error!(%error, "virtio-snd did not describe itself at bring-up");
    match error {
        AudioError::Transport(io) => io,
        _ => IoError::DeviceFault,
    }
}

/// Reads the three descriptions the device answers with, on the
/// bring-up path.
fn read_topology<T: VirtioTransport>(
    transport: &T,
    control: &mut VirtQueue<T>,
    inflight: &InFlight<{ CONTROL_QUEUE_SIZE as usize }>,
    slots: &ControlSlots<TransportBuffer<T>>,
    counts: ItemCounts,
) -> AudioResult<SoundTopology> {
    let ItemCounts {
        streams,
        jacks,
        chmaps,
    } = counts;
    let mut ask = |reply: &'static str, request: &[u8], response_bytes: usize| {
        query_blocking(
            transport,
            control,
            inflight,
            slots,
            reply,
            request,
            response_bytes,
        )
    };
    let reply = ask(
        "PCM_INFO",
        &encode_query_info(R_PCM_INFO, streams, PCM_INFO_BYTES),
        HEADER_BYTES + streams * PCM_INFO_BYTES,
    )?;
    let streams = decode_streams(&reply, streams)?;

    let jacks = if jacks == 0 {
        JackList::new()
    } else {
        let reply = ask(
            "JACK_INFO",
            &encode_query_info(R_JACK_INFO, jacks, JACK_INFO_BYTES),
            HEADER_BYTES + jacks * JACK_INFO_BYTES,
        )?;
        decode_jacks(&reply, jacks)?
    };

    let chmaps = if chmaps == 0 {
        ChannelMapList::new()
    } else {
        let reply = ask(
            "CHMAP_INFO",
            &encode_query_info(R_CHMAP_INFO, chmaps, CHMAP_INFO_BYTES),
            HEADER_BYTES + chmaps * CHMAP_INFO_BYTES,
        )?;
        decode_channel_maps(&reply, chmaps)?
    };

    Ok(SoundTopology {
        streams,
        jacks,
        chmaps,
    })
}

/// One control round trip on the bring-up path, polled rather than
/// awaited.
///
/// The request and the reply travel in the control slot of the chain's
/// head descriptor, the memory the device owns, and the reply is copied
/// out of it into `response`. Nothing the device reads or writes is on
/// the boot stack, which the platform maps outside what the device's DMA
/// pool translates.
fn query_blocking<T: VirtioTransport>(
    transport: &T,
    queue: &mut VirtQueue<T>,
    inflight: &InFlight<{ CONTROL_QUEUE_SIZE as usize }>,
    slots: &ControlSlots<TransportBuffer<T>>,
    reply_name: &'static str,
    request: &[u8],
    response_bytes: usize,
) -> AudioResult<Vec<u8>> {
    let mut response = vec![0_u8; response_bytes];
    let written = exchange_blocking(
        inflight,
        queue,
        transport,
        slots,
        &[Part::Request(request), Part::Response(response_bytes)],
        &mut response,
    )?;
    let written = usize::try_from(written).map_err(|_| IoError::DeviceFault)?;
    if written < HEADER_BYTES {
        return Err(AudioError::ShortReply {
            reply: reply_name,
            expected: response_bytes,
            actual: written,
        });
    }
    check_status(status_of(&response[..HEADER_BYTES])?)?;
    if written < response_bytes {
        return Err(AudioError::ShortReply {
            reply: reply_name,
            expected: response_bytes,
            actual: written,
        });
    }
    response.truncate(written.min(response_bytes));
    Ok(response)
}

/// Whether the parameters describe something this stream can play.
///
/// Every one of these is checked here rather than left to the device
/// because the device's own refusal is a single `BAD_MSG` that says
/// nothing about which field was wrong.
fn check_params(info: &StreamInfo, params: &PcmParams) -> AudioResult<()> {
    if params.periods().is_none() {
        return Err(AudioError::InvalidParams(info.id));
    }
    if !info.formats.contains(params.format) || !info.rates.contains(params.rate) {
        return Err(AudioError::InvalidParams(info.id));
    }
    if params.channels < info.channels_min || params.channels > info.channels_max {
        return Err(AudioError::InvalidParams(info.id));
    }
    let frame_bytes = params.frame_bytes();
    if frame_bytes == 0 || !(params.period_bytes as usize).is_multiple_of(frame_bytes) {
        // A period that ends mid-frame leaves the device to decide what
        // the missing channels play.
        return Err(AudioError::InvalidParams(info.id));
    }
    Ok(())
}

/// Turns a status word into either "this is the answer that was asked
/// for" or the typed refusal it carries.
fn check_status(code: u32) -> AudioResult<()> {
    match code {
        S_OK => Ok(()),
        S_BAD_MSG => Err(AudioError::BadMessage),
        S_NOT_SUPP => Err(AudioError::NotSupported),
        S_IO_ERR => Err(AudioError::DeviceIo),
        code => Err(AudioError::UnexpectedResponse { code }),
    }
}

/// The status word a reply opens with.
fn status_of(response: &[u8]) -> AudioResult<u32> {
    word_at(response, 0)
}

fn word_at(bytes: &[u8], offset: usize) -> AudioResult<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .and_then(|slice| slice.try_into().ok())
            .ok_or(IoError::DeviceFault)?,
    ))
}

fn long_at(bytes: &[u8], offset: usize) -> AudioResult<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .and_then(|slice| slice.try_into().ok())
            .ok_or(IoError::DeviceFault)?,
    ))
}

/// `struct virtio_snd_query_info` asking for every item of one kind.
fn encode_query_info(code: u32, count: usize, item_bytes: usize) -> [u8; QUERY_INFO_BYTES] {
    let mut bytes = [0_u8; QUERY_INFO_BYTES];
    bytes[0..4].copy_from_slice(&code.to_le_bytes());
    // Always from the first item: the driver holds every one of them, so
    // there is no window to ask for.
    bytes[8..12].copy_from_slice(
        &u32::try_from(count)
            .expect("the item count is bounded by the audio contract")
            .to_le_bytes(),
    );
    bytes[12..16].copy_from_slice(
        &u32::try_from(item_bytes)
            .expect("an item size is a small constant")
            .to_le_bytes(),
    );
    bytes
}

/// `struct virtio_snd_pcm_hdr`: a command naming one stream.
fn encode_pcm_header(code: u32, stream: StreamId) -> [u8; PCM_HEADER_BYTES] {
    let mut bytes = [0_u8; PCM_HEADER_BYTES];
    bytes[0..4].copy_from_slice(&code.to_le_bytes());
    bytes[4..8].copy_from_slice(&stream.index().to_le_bytes());
    bytes
}

/// `struct virtio_snd_pcm_set_params`.
fn encode_set_params(stream: StreamId, params: &PcmParams) -> [u8; SET_PARAMS_BYTES] {
    let mut bytes = [0_u8; SET_PARAMS_BYTES];
    bytes[0..4].copy_from_slice(&R_PCM_SET_PARAMS.to_le_bytes());
    bytes[4..8].copy_from_slice(&stream.index().to_le_bytes());
    bytes[8..12].copy_from_slice(&params.buffer_bytes.to_le_bytes());
    bytes[12..16].copy_from_slice(&params.period_bytes.to_le_bytes());
    // No PCM feature is asked for: message polling and shared-memory
    // periods are alternatives to the event ring this driver reads.
    bytes[16..20].copy_from_slice(&0_u32.to_le_bytes());
    bytes[20] = params.channels;
    bytes[21] = wire_format(params.format);
    bytes[22] = wire_rate(params.rate);
    bytes
}

/// Decodes one used event slot.
fn decode_event(slot: &[u8], used_len: u32) -> AudioResult<AudioEvent> {
    // The device writes whole events and nothing else; a short or long
    // one means the ring and the device disagree about the buffer, and
    // guessing which half is real would report something that never
    // happened.
    if usize::try_from(used_len).ok() != Some(EVENT_BYTES) {
        return Err(AudioError::MalformedEvent {
            expected: EVENT_BYTES,
            actual: used_len,
        });
    }
    let code = word_at(slot, 0)?;
    let data = word_at(slot, 4)?;
    match code {
        EVT_JACK_CONNECTED => Ok(AudioEvent::JackConnected(JackId::new(data))),
        EVT_JACK_DISCONNECTED => Ok(AudioEvent::JackDisconnected(JackId::new(data))),
        EVT_PCM_PERIOD_ELAPSED => Ok(AudioEvent::PeriodElapsed(StreamId::new(data))),
        EVT_PCM_XRUN => Ok(AudioEvent::Underrun(StreamId::new(data))),
        code => Err(AudioError::UnexpectedResponse { code }),
    }
}

/// Ensures an information reply covers its header plus every expected item.
fn check_reply_len(reply: &'static str, response: &[u8], expected: usize) -> AudioResult<()> {
    if response.len() < expected {
        return Err(AudioError::ShortReply {
            reply,
            expected,
            actual: response.len(),
        });
    }
    Ok(())
}

/// Decodes the `struct virtio_snd_pcm_info` array of a `PCM_INFO` reply.
fn decode_streams(response: &[u8], count: usize) -> AudioResult<StreamList> {
    check_reply_len("PCM_INFO", response, HEADER_BYTES + count * PCM_INFO_BYTES)?;
    let mut streams = StreamList::new();
    for index in 0..count {
        let entry = item(response, index, PCM_INFO_BYTES)?;
        let direction = direction_from_wire(entry[24])?;
        streams.push(StreamInfo {
            id: StreamId::new(u32::try_from(index).map_err(|_| IoError::DeviceFault)?),
            direction,
            formats: decode_formats(long_at(entry, 8)?),
            rates: decode_rates(long_at(entry, 16)?),
            channels_min: entry[25],
            channels_max: entry[26],
        });
    }
    Ok(streams)
}

/// Decodes the `struct virtio_snd_jack_info` array of a `JACK_INFO`
/// reply.
fn decode_jacks(response: &[u8], count: usize) -> AudioResult<JackList> {
    check_reply_len(
        "JACK_INFO",
        response,
        HEADER_BYTES + count * JACK_INFO_BYTES,
    )?;
    let mut jacks = JackList::new();
    for index in 0..count {
        let entry = item(response, index, JACK_INFO_BYTES)?;
        jacks.push(JackInfo {
            id: JackId::new(u32::try_from(index).map_err(|_| IoError::DeviceFault)?),
            connected: entry[16] != 0,
            hda_fn_nid: word_at(entry, 0)?,
            hda_defconf: word_at(entry, 8)?,
            hda_caps: word_at(entry, 12)?,
            remappable: word_at(entry, 4)? & JACK_F_REMAP != 0,
        });
    }
    Ok(jacks)
}

/// Decodes the `struct virtio_snd_chmap_info` array of a `CHMAP_INFO`
/// reply.
fn decode_channel_maps(response: &[u8], count: usize) -> AudioResult<ChannelMapList> {
    check_reply_len(
        "CHMAP_INFO",
        response,
        HEADER_BYTES + count * CHMAP_INFO_BYTES,
    )?;
    let mut maps = ChannelMapList::new();
    for index in 0..count {
        let entry = item(response, index, CHMAP_INFO_BYTES)?;
        let channels = usize::from(entry[5]);
        if channels > MAX_CHANNELS {
            return Err(IoError::InvalidDeviceConfig(
                "virtio-snd channel map names more channels than one map may carry",
            )
            .into());
        }
        let mut positions = ChannelPositions::new();
        for position in &entry[6..6 + channels] {
            positions.push(*CHANNEL_POSITIONS.get(usize::from(*position)).ok_or(
                IoError::InvalidDeviceConfig(
                    "virtio-snd channel map names a position the specification does not define",
                ),
            )?);
        }
        maps.push(ChannelMap {
            id: ChannelMapId::new(u32::try_from(index).map_err(|_| IoError::DeviceFault)?),
            direction: direction_from_wire(entry[4])?,
            positions,
        });
    }
    Ok(maps)
}

/// The `index`th item of an information reply, past the status header.
fn item(response: &[u8], index: usize, item_bytes: usize) -> AudioResult<&[u8]> {
    let start = HEADER_BYTES + index * item_bytes;
    Ok(response
        .get(start..start + item_bytes)
        .ok_or(IoError::DeviceFault)?)
}

/// The formats a `PCM_INFO` bitmap names, restricted to the ones the
/// audio contract carries.
///
/// A format the contract does not name is dropped rather than refused:
/// a device that also offers mu-law is not a broken device, it is a
/// device offering something nothing here produces.
fn decode_formats(bitmap: u64) -> SampleFormats {
    let mut formats = SampleFormats::new();
    for bit in 0..u64::BITS {
        if bitmap & (1 << bit) == 0 {
            continue;
        }
        if let Some(format) = format_from_wire(bit) {
            formats.insert(format);
        }
    }
    formats
}

/// The rates a `PCM_INFO` bitmap names.
fn decode_rates(bitmap: u64) -> SampleRates {
    let mut rates = SampleRates::new();
    for bit in 0..u64::BITS {
        if bitmap & (1 << bit) == 0 {
            continue;
        }
        if let Some(rate) = rate_from_wire(bit) {
            rates.insert(rate);
        }
    }
    rates
}

fn direction_from_wire(direction: u8) -> AudioResult<StreamDirection> {
    match direction {
        D_OUTPUT => Ok(StreamDirection::Playback),
        D_INPUT => Ok(StreamDirection::Capture),
        _ => Err(IoError::InvalidDeviceConfig(
            "virtio-snd device reports a stream direction that is neither output nor input",
        )
        .into()),
    }
}

/// The wire number of a sample format (`enum virtio_snd_pcm_fmt`, virtio
/// 1.2 §5.14.6.6.3.1).
const fn wire_format(format: SampleFormat) -> u8 {
    match format {
        SampleFormat::S8 => 3,
        SampleFormat::U8 => 4,
        SampleFormat::S16 => 5,
        SampleFormat::U16 => 6,
        SampleFormat::S32 => 17,
        SampleFormat::U32 => 18,
        SampleFormat::Float => 19,
        SampleFormat::Float64 => 20,
    }
}

const fn format_from_wire(bit: u32) -> Option<SampleFormat> {
    match bit {
        3 => Some(SampleFormat::S8),
        4 => Some(SampleFormat::U8),
        5 => Some(SampleFormat::S16),
        6 => Some(SampleFormat::U16),
        17 => Some(SampleFormat::S32),
        18 => Some(SampleFormat::U32),
        19 => Some(SampleFormat::Float),
        20 => Some(SampleFormat::Float64),
        _ => None,
    }
}

/// The wire number of a rate (`enum virtio_snd_pcm_rate`).
const fn wire_rate(rate: SampleRate) -> u8 {
    match rate {
        SampleRate::Hz5512 => 0,
        SampleRate::Hz8000 => 1,
        SampleRate::Hz11025 => 2,
        SampleRate::Hz16000 => 3,
        SampleRate::Hz22050 => 4,
        SampleRate::Hz32000 => 5,
        SampleRate::Hz44100 => 6,
        SampleRate::Hz48000 => 7,
        SampleRate::Hz64000 => 8,
        SampleRate::Hz88200 => 9,
        SampleRate::Hz96000 => 10,
        SampleRate::Hz176400 => 11,
        SampleRate::Hz192000 => 12,
        SampleRate::Hz384000 => 13,
    }
}

const fn rate_from_wire(bit: u32) -> Option<SampleRate> {
    match bit {
        0 => Some(SampleRate::Hz5512),
        1 => Some(SampleRate::Hz8000),
        2 => Some(SampleRate::Hz11025),
        3 => Some(SampleRate::Hz16000),
        4 => Some(SampleRate::Hz22050),
        5 => Some(SampleRate::Hz32000),
        6 => Some(SampleRate::Hz44100),
        7 => Some(SampleRate::Hz48000),
        8 => Some(SampleRate::Hz64000),
        9 => Some(SampleRate::Hz88200),
        10 => Some(SampleRate::Hz96000),
        11 => Some(SampleRate::Hz176400),
        12 => Some(SampleRate::Hz192000),
        13 => Some(SampleRate::Hz384000),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
