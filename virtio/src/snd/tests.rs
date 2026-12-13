//! virtio-snd driver tests.
//!
//! The device side is played by hand: a request is read out of the chain
//! the driver published, a canned reply is written into its writable
//! buffer, and the completion is raised. That is what lets a test assert
//! on the exact wire bytes the driver emits and on how it reads the
//! bytes a real device would answer with.
//!
//! The topology a device answers its three bring-up queries with is
//! built here from those same wire bytes and handed to the driver
//! through [`VirtioSndDevice::with_topology`], because the bring-up
//! queries are polled: a single-threaded test cannot both be inside the
//! poll and be the device answering it. The decoders those queries run
//! are exercised directly, on the bytes QEMU's device answers with, and
//! the poll's own obligation — clearing the interrupt its completion
//! raised — is exercised through the shared
//! [`VirtQueue::reap_blocking`](crate::queue::VirtQueue::reap_blocking) on
//! the driver's real control queue.

use core::future::Future;
use core::pin::{Pin, pin};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use alloc::sync::Arc;
use alloc::vec::Vec;
use futures_lite::future::{block_on, poll_once};
use spin::Mutex;

use helios_hal::audio::{
    AudioError, AudioEvent, ChannelPosition, JackId, PcmParams, PlaybackDevice, SampleFormat,
    SampleFormats, SampleRate, SampleRates, StreamDirection, StreamId, XferStatus,
};
use helios_hal::io::IoError;

use super::{
    CHMAP_INFO_BYTES, CONTROL_QUEUE_INDEX, EVENT_BYTES, EVT_JACK_CONNECTED, EVT_PCM_PERIOD_ELAPSED,
    EVT_PCM_XRUN, HEADER_BYTES, JACK_INFO_BYTES, PCM_HEADER_BYTES, PCM_INFO_BYTES, R_PCM_PREPARE,
    R_PCM_RELEASE, R_PCM_SET_PARAMS, R_PCM_START, R_PCM_STOP, S_IO_ERR, S_NOT_SUPP, S_OK,
    SoundTopology, VirtioSndDevice, XFER_STATUS_BYTES, decode_channel_maps, decode_event,
    decode_jacks, decode_streams, read_topology,
};
use crate::features::RenegotiateError;
use crate::resume::{DeviceReset, QuiesceError, ReinitError};
use crate::testing::{FakeTransport, FakeTransportConfig};
use crate::transport::{
    DeviceStatus, DeviceType, InterruptStatus, VirtioFeatures, VirtioTransport,
};

/// `VIRTIO_SND_PCM_FMT_*` wire numbers QEMU's device offers.
const FMT_S16: u32 = 5;
const FMT_S32: u32 = 17;
const FMT_FLOAT: u32 = 19;
/// `VIRTIO_SND_PCM_RATE_*` wire numbers.
const RATE_8000: u32 = 1;
const RATE_44100: u32 = 6;
const RATE_48000: u32 = 7;
const RATE_192000: u32 = 12;

/// `VIRTIO_SND_CHMAP_FL` and `VIRTIO_SND_CHMAP_FR`.
const CHMAP_FL: u8 = 3;
const CHMAP_FR: u8 = 4;

fn transport_with(streams: u32, jacks: u32, chmaps: u32) -> FakeTransport {
    let transport = FakeTransport::new(FakeTransportConfig {
        device_type: DeviceType::Sound,
        offered_features: VirtioFeatures::VERSION_1.bits(),
        queue_size: 8,
        supports_queue_reset: false,
        absent_queues: &[],
    });
    transport.set_config_u32(super::CONFIG_JACKS, jacks);
    transport.set_config_u32(super::CONFIG_STREAMS, streams);
    transport.set_config_u32(super::CONFIG_CHMAPS, chmaps);
    transport
}

/// `struct virtio_snd_pcm_info` for one stream, as a device answers it.
fn pcm_info(direction: u8, formats: &[u32], rates: &[u32], channels: (u8, u8)) -> Vec<u8> {
    let mut bytes = alloc::vec![0_u8; PCM_INFO_BYTES];
    let formats: u64 = formats.iter().map(|bit| 1_u64 << bit).sum();
    let rates: u64 = rates.iter().map(|bit| 1_u64 << bit).sum();
    bytes[8..16].copy_from_slice(&formats.to_le_bytes());
    bytes[16..24].copy_from_slice(&rates.to_le_bytes());
    bytes[24] = direction;
    bytes[25] = channels.0;
    bytes[26] = channels.1;
    bytes
}

/// `struct virtio_snd_jack_info`.
fn jack_info(connected: bool, defconf: u32, remappable: bool) -> Vec<u8> {
    let mut bytes = alloc::vec![0_u8; JACK_INFO_BYTES];
    bytes[4..8].copy_from_slice(&u32::from(remappable).to_le_bytes());
    bytes[8..12].copy_from_slice(&defconf.to_le_bytes());
    bytes[16] = u8::from(connected);
    bytes
}

/// `struct virtio_snd_chmap_info`.
fn chmap_info(direction: u8, positions: &[u8]) -> Vec<u8> {
    let mut bytes = alloc::vec![0_u8; CHMAP_INFO_BYTES];
    bytes[4] = direction;
    bytes[5] = u8::try_from(positions.len()).expect("a test map is short");
    bytes[6..6 + positions.len()].copy_from_slice(positions);
    bytes
}

/// An information reply: the status word, then the items.
fn info_reply(status: u32, items: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = status.to_le_bytes().to_vec();
    for item in items {
        bytes.extend_from_slice(item);
    }
    bytes
}

/// The topology QEMU's `virtio-sound-pci` answers with: one playback
/// stream, one jack, one stereo channel map. Decoded from the wire bytes
/// rather than written out as values, so the driver's own decoders are
/// what the rest of the tests are built on.
fn qemu_topology() -> SoundTopology {
    let streams = decode_streams(
        &info_reply(
            S_OK,
            &[pcm_info(
                0,
                &[FMT_S16, FMT_S32, FMT_FLOAT],
                &[RATE_8000, RATE_44100, RATE_48000, RATE_192000],
                (1, 2),
            )],
        ),
        1,
    )
    .expect("the QEMU stream description decodes");
    let jacks = decode_jacks(&info_reply(S_OK, &[jack_info(true, 0x0141_0110, false)]), 1)
        .expect("the QEMU jack description decodes");
    let chmaps = decode_channel_maps(
        &info_reply(S_OK, &[chmap_info(0, &[CHMAP_FL, CHMAP_FR])]),
        1,
    )
    .expect("the QEMU channel map decodes");
    SoundTopology {
        streams,
        jacks,
        chmaps,
    }
}

/// A device with one playback stream, one jack and one channel map.
fn device() -> VirtioSndDevice<FakeTransport> {
    VirtioSndDevice::with_topology(transport_with(1, 1, 1), qemu_topology())
        .expect("the sound device should initialize")
}

/// The parameters QEMU's stream accepts: stereo 16-bit at 48 kHz, four
/// periods of 2048 bytes each.
fn params() -> PcmParams {
    PcmParams {
        rate: SampleRate::Hz48000,
        channels: 2,
        format: SampleFormat::S16,
        buffer_bytes: 8192,
        period_bytes: 2048,
    }
}

const STREAM: StreamId = StreamId::new(0);

/// Polls `future` once, expecting it to park on a control command, and
/// hands back the descriptor that command was published under.
///
/// The descriptor is read before the poll rather than assumed: a chain
/// takes as many descriptors as it has buffers and gives them back when
/// its completion is drained, so which identifier a command lands on is
/// the ring's business and not a number a test may spell out.
fn pending_control<Output>(
    device: &VirtioSndDevice<FakeTransport>,
    future: Pin<&mut impl Future<Output = Output>>,
) -> u16 {
    let token = device
        .control
        .try_lock()
        .expect("a parked driver does not hold the control queue lock")
        .next_free_descriptor();
    assert!(
        block_on(poll_once(future)).is_none(),
        "the command is still with the device"
    );
    token
}

/// The transmit-queue counterpart of [`pending_control`].
fn pending_tx<Output>(
    device: &VirtioSndDevice<FakeTransport>,
    future: Pin<&mut impl Future<Output = Output>>,
) -> u16 {
    let token = device
        .tx
        .try_lock()
        .expect("a parked driver does not hold the transmit queue lock")
        .next_free_descriptor();
    assert!(
        block_on(poll_once(future)).is_none(),
        "the period is still with the device"
    );
    token
}

/// The bytes the driver made readable in control chain `token`.
fn control_request(device: &VirtioSndDevice<FakeTransport>, token: u16) -> Vec<u8> {
    device
        .control
        .try_lock()
        .expect("a parked driver does not hold the control queue lock")
        .device_request(token)
}

/// The bytes the driver made readable in transmit chain `token`: the
/// transfer header followed by the period itself.
fn tx_request(device: &VirtioSndDevice<FakeTransport>, token: u16) -> Vec<u8> {
    device
        .tx
        .try_lock()
        .expect("a parked driver does not hold the transmit queue lock")
        .device_request(token)
}

/// Plays the device: writes `response` into control chain `token`'s
/// writable buffer and raises the interrupt.
fn answer_control(device: &VirtioSndDevice<FakeTransport>, token: u16, response: &[u8]) {
    let queue = device
        .control
        .try_lock()
        .expect("a parked driver does not hold the control queue lock");
    let written = queue.device_respond(token, response);
    queue.device_complete(token, written);
    drop(queue);
    device.handle_interrupt();
}

/// The transmit-queue counterpart of [`answer_control`].
fn answer_tx(device: &VirtioSndDevice<FakeTransport>, token: u16, status: u32, latency: u32) {
    let mut response = [0_u8; XFER_STATUS_BYTES];
    response[0..4].copy_from_slice(&status.to_le_bytes());
    response[4..8].copy_from_slice(&latency.to_le_bytes());
    let queue = device
        .tx
        .try_lock()
        .expect("a parked driver does not hold the transmit queue lock");
    let written = queue.device_respond(token, &response);
    queue.device_complete(token, written);
    drop(queue);
    device.handle_interrupt();
}

/// Runs one control command to completion, answering it with `status`,
/// and hands back the request bytes the driver emitted.
fn round_trip<Output>(
    device: &VirtioSndDevice<FakeTransport>,
    mut future: Pin<&mut impl Future<Output = Output>>,
    status: u32,
) -> (Vec<u8>, Output) {
    let token = pending_control(device, future.as_mut());
    let request = control_request(device, token);
    answer_control(device, token, &status.to_le_bytes());
    let outcome =
        block_on(poll_once(future)).expect("an answered command resolves on the next poll");
    (request, outcome)
}

/// Plays the device on the event ring: writes `event` into the slot
/// descriptor `token` carries, publishes the completion, and raises the
/// interrupt.
fn report(device: &VirtioSndDevice<FakeTransport>, token: u16, code: u32, data: u32) {
    let mut state = device
        .events
        .try_lock()
        .expect("a parked driver does not hold the event queue lock");
    let index = usize::from(state.slot_for_token[usize::from(token)]);
    let slot = state.slots.slot_mut(index);
    slot[0..4].copy_from_slice(&code.to_le_bytes());
    slot[4..8].copy_from_slice(&data.to_le_bytes());
    state.queue.device_complete(token, EVENT_BYTES as u32);
    drop(state);
    device.handle_interrupt();
}

fn command_of(request: &[u8]) -> u32 {
    u32::from_le_bytes(request[0..4].try_into().expect("a request header"))
}

fn word_at(request: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        request[offset..offset + 4]
            .try_into()
            .expect("a four-byte field"),
    )
}

#[test]
fn a_wrong_device_type_is_rejected() {
    let rejected = VirtioSndDevice::with_topology(
        FakeTransport::new(FakeTransportConfig {
            device_type: DeviceType::Gpu,
            ..FakeTransportConfig::default()
        }),
        qemu_topology(),
    )
    .err();
    assert_eq!(rejected, Some(IoError::Unsupported));
}

/// A device with no stream at all describes nothing a driver could
/// program, so bring-up says so instead of leaving a sound card that
/// answers every request with `BAD_MSG`.
#[test]
fn a_device_with_no_streams_is_refused() {
    assert_eq!(
        VirtioSndDevice::with_topology(transport_with(0, 1, 1), qemu_topology()).err(),
        Some(IoError::InvalidDeviceConfig(
            "virtio-snd device presents no PCM streams"
        ))
    );
}

/// A device that only records is not a playback device, and a machine
/// that believed it was would open a stream nothing ever comes out of.
#[test]
fn a_device_with_only_capture_streams_is_refused() {
    let capture_only = SoundTopology {
        streams: decode_streams(
            &info_reply(S_OK, &[pcm_info(1, &[FMT_S16], &[RATE_48000], (1, 2))]),
            1,
        )
        .expect("a capture stream decodes"),
        ..qemu_topology()
    };

    assert_eq!(
        VirtioSndDevice::with_topology(transport_with(1, 1, 1), capture_only).err(),
        Some(IoError::InvalidDeviceConfig(
            "virtio-snd device presents no playback stream"
        ))
    );
}

/// The `PCM_INFO` reply is the only thing that says what a stream can
/// play. QEMU's answers with three formats and a dense rate span, and
/// both have to survive into the values a boot line is rendered from.
#[test]
fn a_pcm_info_reply_describes_what_the_stream_plays() {
    let streams = decode_streams(
        &info_reply(
            S_OK,
            &[
                pcm_info(
                    0,
                    &[FMT_S16, FMT_S32, FMT_FLOAT],
                    &[RATE_8000, RATE_44100, RATE_48000, RATE_192000],
                    (1, 2),
                ),
                pcm_info(1, &[FMT_S16], &[RATE_48000], (1, 1)),
            ],
        ),
        2,
    )
    .expect("two stream descriptions decode");

    assert_eq!(streams.len(), 2);
    assert_eq!(streams[0].id, StreamId::new(0));
    assert_eq!(streams[0].direction, StreamDirection::Playback);
    assert_eq!(streams[0].channels_min, 1);
    assert_eq!(streams[0].channels_max, 2);
    assert_eq!(
        streams[0].formats,
        SampleFormats::new()
            .with(SampleFormat::S16)
            .with(SampleFormat::S32)
            .with(SampleFormat::Float)
    );
    assert_eq!(
        streams[0].rates,
        SampleRates::new()
            .with(SampleRate::Hz8000)
            .with(SampleRate::Hz44100)
            .with(SampleRate::Hz48000)
            .with(SampleRate::Hz192000)
    );
    assert_eq!(streams[1].direction, StreamDirection::Capture);
}

/// A format the audio contract does not name is dropped rather than
/// refused: a device that also offers mu-law is a device offering
/// something nothing here produces, not a broken one.
#[test]
fn a_format_outside_the_contract_is_not_reported() {
    /// `VIRTIO_SND_PCM_FMT_MU_LAW`.
    const FMT_MU_LAW: u32 = 1;

    let streams = decode_streams(
        &info_reply(
            S_OK,
            &[pcm_info(0, &[FMT_MU_LAW, FMT_S16], &[RATE_48000], (2, 2))],
        ),
        1,
    )
    .expect("the stream description decodes");

    assert_eq!(
        streams[0].formats,
        SampleFormats::new().with(SampleFormat::S16)
    );
}

/// A stream whose direction byte is neither output nor input is a
/// device this driver cannot reason about, and guessing which it meant
/// would open a recording stream as a playback one.
#[test]
fn a_stream_with_an_unknown_direction_is_a_device_fault() {
    let refused = decode_streams(
        &info_reply(S_OK, &[pcm_info(7, &[FMT_S16], &[RATE_48000], (2, 2))]),
        1,
    )
    .expect_err("an unknown direction is refused");

    assert_eq!(
        refused,
        AudioError::Transport(IoError::InvalidDeviceConfig(
            "virtio-snd device reports a stream direction that is neither output nor input"
        ))
    );
}

#[test]
fn a_jack_info_reply_describes_the_connector() {
    let jacks = decode_jacks(
        &info_reply(
            S_OK,
            &[
                jack_info(true, 0x0141_0110, false),
                jack_info(false, 0x0122_1210, true),
            ],
        ),
        2,
    )
    .expect("two jack descriptions decode");

    assert_eq!(jacks[0].id, JackId::new(0));
    assert!(jacks[0].connected);
    assert_eq!(jacks[0].hda_defconf, 0x0141_0110);
    assert!(!jacks[0].remappable);
    assert!(!jacks[1].connected);
    assert!(jacks[1].remappable);
}

#[test]
fn a_chmap_info_reply_describes_the_speaker_layout() {
    let maps = decode_channel_maps(
        &info_reply(S_OK, &[chmap_info(0, &[CHMAP_FL, CHMAP_FR])]),
        1,
    )
    .expect("a stereo map decodes");

    assert_eq!(maps[0].direction, StreamDirection::Playback);
    assert_eq!(
        maps[0].positions.as_slice(),
        [ChannelPosition::FrontLeft, ChannelPosition::FrontRight]
    );
}

/// A position outside the specification's list is a device this driver
/// cannot place in a room, and a silent `none` would put a channel
/// nowhere without saying so.
#[test]
fn a_channel_position_the_specification_does_not_define_is_refused() {
    let refused = decode_channel_maps(&info_reply(S_OK, &[chmap_info(0, &[200])]), 1)
        .expect_err("an undefined position is refused");

    assert_eq!(
        refused,
        AudioError::Transport(IoError::InvalidDeviceConfig(
            "virtio-snd channel map names a position the specification does not define"
        ))
    );
}

/// The whole state machine, in the order the hardware defines it, with
/// the wire bytes of every step asserted.
#[test]
fn a_stream_runs_from_parameters_to_release() {
    let device = device();
    let period = alloc::vec![0x5a_u8; params().period_bytes as usize];

    let (request, outcome) = round_trip(&device, pin!(device.set_params(STREAM, params())), S_OK);
    assert_eq!(outcome, Ok(()));
    assert_eq!(command_of(&request), R_PCM_SET_PARAMS);
    assert_eq!(word_at(&request, 4), STREAM.index());
    assert_eq!(word_at(&request, 8), params().buffer_bytes);
    assert_eq!(word_at(&request, 12), params().period_bytes);
    assert_eq!(
        word_at(&request, 16),
        0,
        "no PCM feature is asked for: the event ring is what this driver reads"
    );
    assert_eq!(request[20], 2, "channels");
    assert_eq!(request[21], 5, "VIRTIO_SND_PCM_FMT_S16");
    assert_eq!(request[22], 7, "VIRTIO_SND_PCM_RATE_48000");

    let (request, outcome) = round_trip(&device, pin!(device.prepare(STREAM)), S_OK);
    assert_eq!(outcome, Ok(()));
    assert_eq!(request.len(), PCM_HEADER_BYTES);
    assert_eq!(command_of(&request), R_PCM_PREPARE);
    assert_eq!(word_at(&request, 4), STREAM.index());

    let (request, outcome) = round_trip(&device, pin!(device.start(STREAM)), S_OK);
    assert_eq!(outcome, Ok(()));
    assert_eq!(command_of(&request), R_PCM_START);
    assert_eq!(word_at(&request, 4), STREAM.index());

    // One period: the transfer header names the stream, the period
    // follows it unchanged, and the status carries the latency back.
    let mut transfer = pin!(device.write(STREAM, &period));
    let token = pending_tx(&device, transfer.as_mut());
    let request = tx_request(&device, token);
    assert_eq!(word_at(&request, 0), STREAM.index());
    assert_eq!(&request[4..], period.as_slice());
    answer_tx(&device, token, S_OK, 4096);
    assert_eq!(
        block_on(poll_once(transfer)),
        Some(Ok(helios_hal::audio::XferStatus {
            latency_bytes: 4096
        })),
        "the completion carries what the device still held unplayed"
    );

    let (request, outcome) = round_trip(&device, pin!(device.stop(STREAM)), S_OK);
    assert_eq!(outcome, Ok(()));
    assert_eq!(command_of(&request), R_PCM_STOP);

    let (request, outcome) = round_trip(&device, pin!(device.release(STREAM)), S_OK);
    assert_eq!(outcome, Ok(()));
    assert_eq!(command_of(&request), R_PCM_RELEASE);
}

/// Every status the specification defines has a name of its own, and a
/// code outside them is the device answering a question this driver
/// never asked.
#[test]
fn every_status_the_device_can_answer_with_is_typed() {
    let device = device();

    let (_, outcome) = round_trip(&device, pin!(device.prepare(STREAM)), S_NOT_SUPP);
    assert_eq!(outcome, Err(AudioError::NotSupported));

    let (_, outcome) = round_trip(&device, pin!(device.start(STREAM)), S_IO_ERR);
    assert_eq!(outcome, Err(AudioError::DeviceIo));

    let (_, outcome) = round_trip(&device, pin!(device.stop(STREAM)), 0x8001);
    assert_eq!(outcome, Err(AudioError::BadMessage));

    let (_, outcome) = round_trip(&device, pin!(device.release(STREAM)), 0x1234);
    assert_eq!(
        outcome,
        Err(AudioError::UnexpectedResponse { code: 0x1234 })
    );
}

/// A period the device refuses to describe is a period nothing can say
/// was played, so the transfer fails rather than reporting a latency the
/// device never stated.
#[test]
fn a_transfer_the_device_refuses_is_typed() {
    let device = device();
    let period = alloc::vec![0_u8; params().period_bytes as usize];
    let _ = round_trip(&device, pin!(device.set_params(STREAM, params())), S_OK);

    let mut transfer = pin!(device.write(STREAM, &period));
    let token = pending_tx(&device, transfer.as_mut());
    answer_tx(&device, token, S_IO_ERR, 0);

    assert_eq!(
        block_on(poll_once(transfer)),
        Some(Err(AudioError::DeviceIo))
    );
}

/// A stream nothing has configured has no period length, so nothing can
/// say what a caller's buffer is a period of.
#[test]
fn a_period_before_the_parameters_is_refused() {
    let device = device();

    assert_eq!(
        block_on(poll_once(pin!(device.write(STREAM, &[0_u8; 2048])))),
        Some(Err(AudioError::NotConfigured(STREAM)))
    );
}

/// A short period would leave the device playing whatever the rest of
/// its buffer held, which is audible, so it is refused rather than
/// padded.
#[test]
fn a_period_of_the_wrong_length_is_refused() {
    let device = device();
    let _ = round_trip(&device, pin!(device.set_params(STREAM, params())), S_OK);

    assert_eq!(
        block_on(poll_once(pin!(device.write(STREAM, &[0_u8; 1024])))),
        Some(Err(AudioError::PeriodLength {
            stream: STREAM,
            period_bytes: 2048,
            actual: 1024,
        }))
    );
}

/// Parameters the device would refuse are refused here, where the field
/// that is wrong can still be named: the device's own answer is a single
/// `BAD_MSG`.
#[test]
fn parameters_the_stream_cannot_take_are_refused_before_the_device_sees_them() {
    let device = device();
    let refusals = [
        PcmParams {
            format: SampleFormat::U8,
            ..params()
        },
        PcmParams {
            rate: SampleRate::Hz384000,
            ..params()
        },
        PcmParams {
            channels: 6,
            ..params()
        },
        PcmParams {
            period_bytes: 3000,
            ..params()
        },
        PcmParams {
            period_bytes: 2049,
            buffer_bytes: 2049,
            ..params()
        },
    ];

    // Bring-up kicked the event ring; nothing else may reach the device.
    let kicks = device.transport.kick_count();
    for params in refusals {
        assert_eq!(
            block_on(poll_once(pin!(device.set_params(STREAM, params)))),
            Some(Err(AudioError::InvalidParams(STREAM))),
            "{params:?} names something the stream cannot play"
        );
    }
    assert_eq!(
        device.transport.kick_count(),
        kicks,
        "nothing reached the device"
    );
}

/// A stream this device does not present, and one that records rather
/// than plays, are both refused before a request is built.
#[test]
fn a_stream_that_cannot_be_played_to_is_refused() {
    let mut topology = qemu_topology();
    topology.streams = decode_streams(
        &info_reply(
            S_OK,
            &[
                pcm_info(0, &[FMT_S16], &[RATE_48000], (1, 2)),
                pcm_info(1, &[FMT_S16], &[RATE_48000], (1, 1)),
            ],
        ),
        2,
    )
    .expect("the stream descriptions decode");
    let device = VirtioSndDevice::with_topology(transport_with(2, 1, 1), topology)
        .expect("a device with a playback stream initializes");

    assert_eq!(
        block_on(poll_once(pin!(device.prepare(StreamId::new(1))))),
        Some(Err(AudioError::NotPlayback(StreamId::new(1))))
    );
    assert_eq!(
        block_on(poll_once(pin!(device.prepare(StreamId::new(7))))),
        Some(Err(AudioError::UnknownStream(StreamId::new(7))))
    );
}

/// An underrun is what the device says when the caller did not keep up,
/// and it is the one event a player has to act on.
#[test]
fn an_underrun_reaches_the_reader() {
    let device = device();
    report(&device, 0, EVT_PCM_XRUN, STREAM.index());

    assert_eq!(
        block_on(poll_once(pin!(device.next_event()))),
        Some(Ok(AudioEvent::Underrun(STREAM)))
    );
}

/// The events arrive in the order the device published them, and the
/// ring is the whole buffer pool: a slot that was read has to be back
/// with the device before the reader returns, or a device that reports
/// more than the ring is deep stalls on a guest that is keeping up.
#[test]
fn events_arrive_in_order_and_their_slots_go_straight_back() {
    let device = device();
    report(&device, 0, EVT_PCM_PERIOD_ELAPSED, 0);
    report(&device, 1, super::EVT_JACK_DISCONNECTED, 0);

    assert_eq!(
        block_on(poll_once(pin!(device.next_event()))),
        Some(Ok(AudioEvent::PeriodElapsed(STREAM)))
    );
    assert_eq!(
        block_on(poll_once(pin!(device.next_event()))),
        Some(Ok(AudioEvent::JackDisconnected(JackId::new(0))))
    );
    // Descriptor 0 is available again, which is only true if the driver
    // reposted it: the ring was full of receive buffers.
    report(&device, 0, super::EVT_JACK_CONNECTED, 0);
    assert_eq!(
        block_on(poll_once(pin!(device.next_event()))),
        Some(Ok(AudioEvent::JackConnected(JackId::new(0))))
    );
    assert!(
        block_on(poll_once(pin!(device.next_event()))).is_none(),
        "a drained ring parks instead of inventing an event"
    );
}

/// A reader that finds nothing left never parks on an interrupt the
/// device has already raised.
///
/// virtio-mmio derives its interrupt line from a read-to-clear status
/// register, so a status nobody reads holds the line asserted, and a
/// line that never falls never rises again.
#[test]
fn a_park_leaves_no_interrupt_outstanding() {
    let device = device();
    // The device reported before anyone could be listening, which is
    // what a device with an event ring does.
    device.transport.raise_interrupt(1);

    assert!(
        block_on(poll_once(pin!(device.next_event()))).is_none(),
        "an empty ring parks the reader"
    );
    assert!(
        !device.transport.ack_interrupt().used_buffer,
        "the park cleared the interrupt the device had raised"
    );
}

/// A command dropped while the device holds it keeps its slot, so the
/// bytes the device reads are still the command's and the next command
/// gets a slot of its own.
#[test]
fn a_dropped_control_command_keeps_its_slot_until_the_device_completes_it() {
    let device = device();
    let token = {
        let mut dropped = pin!(device.set_params(STREAM, params()));
        pending_control(&device, dropped.as_mut())
    };
    let request = control_request(&device, token);
    assert_eq!(command_of(&request), R_PCM_SET_PARAMS);
    assert!(!device.control_inflight.is_idle(token));

    let mut next = pin!(device.set_params(STREAM, params()));
    let second = pending_control(&device, next.as_mut());
    assert_ne!(token, second, "the held slot is not handed out again");
    assert_eq!(control_request(&device, token), request);

    answer_control(&device, token, &S_OK.to_le_bytes());
    // Whichever waiter drains the used ring routes the late completion.
    assert!(block_on(poll_once(next.as_mut())).is_none());
    assert!(device.control_inflight.is_idle(token));
}

/// Drops a `set_params` once it is with the device and lets the device
/// answer it with `status`. Commands that run to completion then free
/// the identifier the dropped one held, and the ring hands identifiers
/// out in turn, so they are issued until the next one to be handed out
/// is that identifier again. Hands back the device and that identifier.
fn reused_identifier_after_a_cancelled_set_params(
    status: u32,
) -> (VirtioSndDevice<FakeTransport>, u16) {
    /// More commands than the control ring has descriptors.
    const TURNS: usize = 64;

    let device = device();
    let token = {
        let mut dropped = pin!(device.set_params(STREAM, params()));
        pending_control(&device, dropped.as_mut())
    };
    answer_control(&device, token, &status.to_le_bytes());
    for _ in 0..TURNS {
        let next = device
            .control
            .try_lock()
            .expect("a parked driver does not hold the control queue lock")
            .next_free_descriptor();
        if next == token {
            assert!(device.control_inflight.is_idle(token));
            assert_eq!(
                device.records.lock()[0].params,
                None,
                "nobody has applied the cancelled command's answer yet"
            );
            return (device, token);
        }
        let (_, outcome) = round_trip(&device, pin!(device.stop(STREAM)), S_OK);
        assert_eq!(outcome, Ok(()));
    }
    panic!("the ring never handed the cancelled command's identifier out again");
}

/// A command whose waiter was cancelled and which the device then
/// accepted still reaches the record when its identifier is reused: the
/// command filed under the identifier next settles it.
#[test]
fn a_cancelled_command_the_device_accepted_is_recorded_when_its_identifier_is_reused() {
    let (device, token) = reused_identifier_after_a_cancelled_set_params(S_OK);

    let mut next = pin!(device.prepare(STREAM));
    let second = pending_control(&device, next.as_mut());

    assert_eq!(
        token, second,
        "the second command took the freed identifier"
    );
    assert_eq!(
        device.records.lock()[0].params,
        Some(params()),
        "the cancelled command's change was displaced unsettled"
    );
}

/// The same when the device refused it: the change is not applied.
#[test]
fn a_cancelled_command_the_device_refused_is_not_recorded_when_its_identifier_is_reused() {
    let (device, token) = reused_identifier_after_a_cancelled_set_params(S_IO_ERR);

    let mut next = pin!(device.prepare(STREAM));
    let second = pending_control(&device, next.as_mut());

    assert_eq!(
        token, second,
        "the second command took the freed identifier"
    );
    assert_eq!(device.records.lock()[0].params, None);
}

/// The same obligation on the bring-up path, where nothing waits on an
/// interrupt and a status register left set therefore costs the bring-up
/// nothing at all — and costs every asynchronous request afterwards
/// everything.
#[test]
fn a_bring_up_query_clears_the_interrupt_its_answer_raised() {
    let device = device();
    let request = alloc::vec![0_u8; HEADER_BYTES];
    let mut response = alloc::vec![0_u8; HEADER_BYTES];

    let mut queue = device
        .control
        .try_lock()
        .expect("bring-up owns the control queue");
    let token = queue
        .submit(
            &device.transport,
            &[request.as_slice()],
            &mut [response.as_mut_slice()],
        )
        .expect("the control queue has room for one query");
    // The device answers and raises its line, exactly as it does while
    // the bring-up path is inside its poll.
    let written = queue.device_respond(token, &S_OK.to_le_bytes());
    queue.device_complete(token, written);
    device.transport.raise_interrupt(1);

    assert_eq!(
        queue
            .reap_blocking(&device.transport, token)
            .expect("the bring-up request completes"),
        written
    );
    assert!(
        !device.transport.ack_interrupt().used_buffer,
        "the bring-up query cleared the interrupt its own answer raised"
    );
}

#[test]
fn an_event_round_trips_through_its_wire_bytes() {
    let mut bytes = [0_u8; EVENT_BYTES];
    bytes[0..4].copy_from_slice(&EVT_PCM_PERIOD_ELAPSED.to_le_bytes());
    bytes[4..8].copy_from_slice(&3_u32.to_le_bytes());

    assert_eq!(
        decode_event(&bytes, EVENT_BYTES as u32),
        Ok(AudioEvent::PeriodElapsed(StreamId::new(3)))
    );
    assert_eq!(
        decode_event(&bytes, 4),
        Err(AudioError::MalformedEvent {
            expected: EVENT_BYTES,
            actual: 4,
        }),
        "a partial event is a device that disagrees with its own ring"
    );
    bytes[0..4].copy_from_slice(&0x4321_u32.to_le_bytes());
    assert_eq!(
        decode_event(&bytes, EVENT_BYTES as u32),
        Err(AudioError::UnexpectedResponse { code: 0x4321 })
    );
}

/// Plays the device for a driver that is polling it: answers the one
/// control command the driver has outstanding, and records the control
/// request it read. The oldest period is completed only once a
/// `PCM_RELEASE` has been seen, because that is the command the
/// specification makes complete pending I/O messages
/// (virtio 1.2 §5.14.6.6.5.1) and QEMU's `PCM_STOP` only changes the
/// stream's state.
fn play_device(device: &VirtioSndDevice<FakeTransport>, requests: &mut Vec<Vec<u8>>) {
    let control = device
        .control
        .try_lock()
        .expect("a polling driver does not hold the control queue lock")
        .device_in_flight_heads();
    if let Some(&token) = control.first() {
        requests.push(control_request(device, token));
        answer_control(device, token, &S_OK.to_le_bytes());
        return;
    }
    if !requests
        .iter()
        .any(|request| command_of(request) == R_PCM_RELEASE)
    {
        return;
    }
    let tx = device
        .tx
        .try_lock()
        .expect("a polling driver does not hold the transmit queue lock")
        .device_in_flight_heads();
    if let Some(&token) = tx.first() {
        answer_tx(device, token, S_OK, 0);
    }
}

/// Drives a stream to `PCM_START` and leaves one period with the device.
fn running_stream_and_a_period(device: &VirtioSndDevice<FakeTransport>) -> Vec<u8> {
    for step in 0..3 {
        let (_, outcome) = match step {
            0 => round_trip(device, pin!(device.set_params(STREAM, params())), S_OK),
            1 => round_trip(device, pin!(device.prepare(STREAM)), S_OK),
            _ => round_trip(device, pin!(device.start(STREAM)), S_OK),
        };
        assert_eq!(outcome, Ok(()));
    }
    alloc::vec![0x5a_u8; params().period_bytes as usize]
}

/// A quiesce releases a running stream that holds a period, which is
/// what makes the device complete it (stopping alone does not), and the
/// period's writer still gets its answer afterwards.
#[test]
fn quiesce_releases_a_running_stream_and_waits_for_its_periods() {
    let device = device();
    let period = running_stream_and_a_period(&device);
    let mut write = pin!(device.write(STREAM, &period));
    pending_tx(&device, write.as_mut());

    let mut requests = Vec::new();
    device
        .quiesce(|| {
            play_device(&device, &mut requests);
            false
        })
        .expect("the device answers inside the deadline");

    let commands: Vec<u32> = requests.iter().map(|request| command_of(request)).collect();
    assert_eq!(commands, [R_PCM_STOP, R_PCM_RELEASE]);
    assert_eq!(
        block_on(poll_once(write.as_mut())),
        Some(Ok(helios_hal::audio::XferStatus { latency_bytes: 0 })),
        "the completion reaped during the quiesce is still the writer's"
    );
}

#[test]
fn quiesce_gives_up_when_the_deadline_passes() {
    let device = device();
    let (_, outcome) = round_trip(&device, pin!(device.set_params(STREAM, params())), S_OK);
    assert_eq!(outcome, Ok(()));
    let period = alloc::vec![0_u8; params().period_bytes as usize];
    let mut write = pin!(device.write(STREAM, &period));
    pending_tx(&device, write.as_mut());

    assert_eq!(
        device.quiesce(|| true),
        Err(QuiesceError::RequestsStillInFlight {
            device: DeviceType::Sound,
            queue: 2,
            count: 1,
        })
    );
}

/// The device lost the stream; it is driven back through the commands
/// that built it, in order, and then plays again.
#[test]
fn a_reset_device_gets_its_streams_back_with_the_features_it_had() {
    let device = device();
    let period = running_stream_and_a_period(&device);
    let mut write = pin!(device.write(STREAM, &period));
    pending_tx(&device, write.as_mut());
    let mut ignored = Vec::new();
    device
        .quiesce(|| {
            play_device(&device, &mut ignored);
            false
        })
        .expect("the device answers inside the deadline");
    assert!(block_on(poll_once(write.as_mut())).is_some());

    device.transport.reset_behind_the_driver();
    let mut requests = Vec::new();
    assert_eq!(
        device.reinitialize(|| {
            play_device(&device, &mut requests);
            false
        }),
        Ok(DeviceReset {
            device: DeviceType::Sound
        })
    );
    let commands: Vec<u32> = requests.iter().map(|request| command_of(request)).collect();
    assert_eq!(commands, [R_PCM_SET_PARAMS, R_PCM_PREPARE, R_PCM_START]);
    assert_eq!(word_at(&requests[0], 8), params().buffer_bytes);
    assert_eq!(device.transport.driver_features(), device.features().bits());
    assert_eq!(device.transport.driver_reset_count(), 2);

    // The ring starts again and the stream takes a period.
    let mut next = pin!(device.write(STREAM, &period));
    let token = pending_tx(&device, next.as_mut());
    answer_tx(&device, token, S_OK, 1);
    assert_eq!(
        block_on(poll_once(next)),
        Some(Ok(helios_hal::audio::XferStatus { latency_bytes: 1 }))
    );
    // The event ring was posted again whole.
    report(&device, 0, EVT_PCM_XRUN, 0);
    assert!(block_on(poll_once(pin!(device.next_event()))).is_some());
}

#[test]
fn a_device_that_never_answers_a_restore_command_times_out() {
    let device = device();
    let _ = running_stream_and_a_period(&device);
    assert_eq!(
        device.reinitialize(|| true),
        Err(ReinitError::RestoreTimedOut {
            device: DeviceType::Sound,
            what: "a stream's parameters",
        })
    );
}

#[test]
fn a_device_that_offers_fewer_features_after_the_reset_is_refused() {
    let device = device();
    device
        .transport
        .withdraw_features(VirtioFeatures::VERSION_1.bits());
    assert_eq!(
        device.reinitialize(|| false),
        Err(ReinitError::Renegotiate(
            RenegotiateError::FeatureWithdrawn {
                device: DeviceType::Sound,
                bit: 32,
            }
        ))
    );
}

#[test]
fn a_device_that_presents_other_streams_is_refused() {
    let device = device();
    device.transport.set_config_u32(super::CONFIG_STREAMS, 2);
    assert_eq!(
        device.reinitialize(|| false),
        Err(ReinitError::DeviceChanged {
            device: DeviceType::Sound,
            what: "the number of streams, jacks or channel maps",
        })
    );
}

/// A command the device refused is not remembered: the reset device is
/// not told about a stream it never agreed to.
#[test]
fn a_refused_command_leaves_no_record_to_restore() {
    let device = device();
    let (_, outcome) = round_trip(&device, pin!(device.set_params(STREAM, params())), S_IO_ERR);
    assert!(outcome.is_err());

    let mut requests = Vec::new();
    let _reset = device
        .reinitialize(|| {
            play_device(&device, &mut requests);
            false
        })
        .expect("a device with nothing to restore comes back");
    assert!(requests.is_empty());
}

/// Quiesces, resets the device behind the driver and re-initialises it,
/// answering every command, and returns the commands it was asked to
/// restore.
fn quiesce_and_reinitialize(device: &VirtioSndDevice<FakeTransport>) -> Vec<u32> {
    let mut ignored = Vec::new();
    device
        .quiesce(|| {
            play_device(device, &mut ignored);
            false
        })
        .expect("the device answers inside the deadline");
    device.transport.reset_behind_the_driver();
    let mut requests = Vec::new();
    let _reset = device
        .reinitialize(|| {
            play_device(device, &mut requests);
            false
        })
        .expect("the device comes back");
    requests.iter().map(|request| command_of(request)).collect()
}

/// The machine froze after the task decided to send a command and before
/// the command reached the device, with the task parked for room in the
/// ring. The record holds only what the device acknowledged, so the
/// command is not replayed; the device has never heard of it, and the
/// task's own submission after the thaw is the one that counts.
#[test]
fn a_command_that_never_reached_the_device_is_not_replayed() {
    let device = device();
    // Fill the control ring with queries nobody has answered.
    let mut parked = Vec::new();
    while device
        .control
        .try_lock()
        .expect("a parked driver does not hold the control queue lock")
        .has_room_for(2)
    {
        let mut query = alloc::boxed::Box::pin(device.jacks());
        assert!(block_on(poll_once(query.as_mut())).is_none());
        parked.push(query);
    }
    let mut set = pin!(device.set_params(STREAM, params()));
    assert!(
        block_on(poll_once(set.as_mut())).is_none(),
        "no room in the ring, so the command was not submitted"
    );

    assert_eq!(quiesce_and_reinitialize(&device), [], "nothing to restore");

    // The thaw: the queries collect their answers, and the parked
    // command goes out on the re-programmed ring and is acknowledged.
    for query in &mut parked {
        let _ = block_on(poll_once(query.as_mut()));
    }
    let in_flight = device
        .control
        .try_lock()
        .expect("a parked driver does not hold the control queue lock")
        .device_in_flight_heads();
    assert!(in_flight.is_empty(), "the command was not submitted yet");
    assert!(block_on(poll_once(set.as_mut())).is_none());
    let token = device
        .control
        .try_lock()
        .expect("a parked driver does not hold the control queue lock")
        .device_in_flight_heads()[0];
    answer_control(&device, token, &S_OK.to_le_bytes());
    assert_eq!(block_on(poll_once(set.as_mut())), Some(Ok(())));
    assert_eq!(device.records.lock()[0].params, Some(params()));
}

/// A command the device answered while the machine was freezing is in
/// the record even though its caller has not run since: the quiesce
/// reaped the answer for it.
#[test]
fn a_command_answered_during_the_freeze_is_replayed_once() {
    let device = device();
    let mut set = pin!(device.set_params(STREAM, params()));
    let token = pending_control(&device, set.as_mut());
    answer_control(&device, token, &S_OK.to_le_bytes());
    assert_eq!(
        device.records.lock()[0].params,
        None,
        "nobody has seen the answer yet"
    );

    assert_eq!(quiesce_and_reinitialize(&device), [R_PCM_SET_PARAMS]);

    assert_eq!(
        block_on(poll_once(set.as_mut())),
        Some(Ok(())),
        "the waiter still gets its answer"
    );
    assert_eq!(
        device.records.lock()[0].params,
        Some(params()),
        "and applying it again changes nothing"
    );
}

/// The same for a refusal: the quiesce reaps it, and the record never
/// held the command, so a reset device is not told about it.
#[test]
fn a_command_refused_during_the_freeze_is_not_replayed() {
    let device = device();
    let mut set = pin!(device.set_params(STREAM, params()));
    let token = pending_control(&device, set.as_mut());
    answer_control(&device, token, &S_IO_ERR.to_le_bytes());

    assert_eq!(quiesce_and_reinitialize(&device), []);

    assert!(matches!(
        block_on(poll_once(set.as_mut())),
        Some(Err(AudioError::DeviceIo))
    ));
}

/// A restore command that outlived its deadline is still the device's,
/// so the device is lost: a second attempt is an error, not a panic.
#[test]
fn a_device_lost_by_a_timed_out_restore_is_refused_afterwards() {
    let device = device();
    let _ = running_stream_and_a_period(&device);
    assert!(matches!(
        device.reinitialize(|| true),
        Err(ReinitError::RestoreTimedOut { .. })
    ));
    assert_eq!(
        device.reinitialize(|| false),
        Err(ReinitError::DeviceLost {
            device: DeviceType::Sound
        })
    );
}

/// A re-initialisation that fails leaves the device FAILED and every
/// command after it failing fast, instead of parking for a completion
/// that will never come.
#[test]
fn a_failed_reinitialization_fails_the_commands_that_follow() {
    let device = device();
    device.transport.set_config_u32(super::CONFIG_STREAMS, 2);
    assert!(matches!(
        device.reinitialize(|| false),
        Err(ReinitError::DeviceChanged { .. })
    ));
    assert!(
        device
            .transport
            .status()
            .contains(crate::transport::DeviceStatus::FAILED)
    );

    assert_eq!(
        block_on(poll_once(device.prepare(STREAM))),
        Some(Err(AudioError::Transport(IoError::DeviceFault)))
    );
}

struct CountingWaker {
    wakes: AtomicUsize,
}

impl CountingWaker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            wakes: AtomicUsize::new(0),
        })
    }

    fn count(&self) -> usize {
        self.wakes.load(Ordering::Acquire)
    }
}

impl std::task::Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::AcqRel);
    }
}

fn poll_with_waker<Output>(
    future: Pin<&mut impl Future<Output = Output>>,
    waker: &Waker,
) -> Poll<Output> {
    let mut cx = Context::from_waker(waker);
    future.poll(&mut cx)
}

/// When the event reader acknowledges a pending interrupt before parking,
/// a used-buffer or configuration-change cause raised for a control or
/// transmit completion is cleared from the transport. Completion waiters
/// must be woken so none of them parks on a cause the reader consumed.
#[test]
fn event_reader_acknowledgement_wakes_parked_control_and_tx_waiters() {
    let device = device();
    let (_, outcome) = round_trip(&device, pin!(device.set_params(STREAM, params())), S_OK);
    assert_eq!(outcome, Ok(()));
    let period = alloc::vec![0x5a_u8; params().period_bytes as usize];

    let control_counter = CountingWaker::new();
    let control_waker = Waker::from(control_counter.clone());
    let mut control = pin!(device.prepare(STREAM));
    let control_token = device
        .control
        .try_lock()
        .expect("a parked driver does not hold the control queue lock")
        .next_free_descriptor();
    assert!(poll_with_waker(control.as_mut(), &control_waker).is_pending());

    let tx_counter = CountingWaker::new();
    let tx_waker = Waker::from(tx_counter.clone());
    let mut tx = pin!(device.write(STREAM, &period));
    let tx_token = device
        .tx
        .try_lock()
        .expect("a parked driver does not hold the transmit queue lock")
        .next_free_descriptor();
    assert!(poll_with_waker(tx.as_mut(), &tx_waker).is_pending());

    // Parking the event reader with no pending interrupt must not spuriously
    // wake completion waiters.
    assert!(block_on(poll_once(pin!(device.next_event()))).is_none());
    assert_eq!(control_counter.count(), 0);
    assert_eq!(tx_counter.count(), 0);

    // Complete both rings and raise a used-buffer interrupt without calling
    // `handle_interrupt`, simulating a level-triggered line cleared by
    // `next_event` before the IRQ handler runs.
    {
        let queue = device
            .control
            .try_lock()
            .expect("a parked driver does not hold the control queue lock");
        let written = queue.device_respond(control_token, &S_OK.to_le_bytes());
        queue.device_complete(control_token, written);
    }
    {
        let mut status = [0_u8; XFER_STATUS_BYTES];
        status[0..4].copy_from_slice(&S_OK.to_le_bytes());
        status[4..8].copy_from_slice(&512_u32.to_le_bytes());
        let queue = device
            .tx
            .try_lock()
            .expect("a parked driver does not hold the transmit queue lock");
        let written = queue.device_respond(tx_token, &status);
        queue.device_complete(tx_token, written);
    }
    device.transport.raise_interrupt(1);

    // The event ring is empty, so `next_event` acknowledges the interrupt,
    // wakes completion waiters, and parks without waking itself.
    assert!(block_on(poll_once(pin!(device.next_event()))).is_none());
    assert!(
        !device.transport.ack_interrupt().is_pending(),
        "the event reader cleared the pending interrupt"
    );
    assert!(
        control_counter.count() > 0,
        "the control waiter was woken when the event reader cleared the interrupt"
    );
    assert!(
        tx_counter.count() > 0,
        "the transmit waiter was woken when the event reader cleared the interrupt"
    );
    assert_eq!(
        poll_with_waker(control.as_mut(), &control_waker),
        Poll::Ready(Ok(()))
    );
    assert_eq!(
        poll_with_waker(tx.as_mut(), &tx_waker),
        Poll::Ready(Ok(XferStatus { latency_bytes: 512 }))
    );

    // A configuration-change cause cleared on the event reader's path also
    // wakes completion waiters.
    let cfg_counter = CountingWaker::new();
    let cfg_waker = Waker::from(cfg_counter.clone());
    let mut start = pin!(device.start(STREAM));
    let start_token = device
        .control
        .try_lock()
        .expect("a parked driver does not hold the control queue lock")
        .next_free_descriptor();
    assert!(poll_with_waker(start.as_mut(), &cfg_waker).is_pending());
    {
        let queue = device
            .control
            .try_lock()
            .expect("a parked driver does not hold the control queue lock");
        let written = queue.device_respond(start_token, &S_OK.to_le_bytes());
        queue.device_complete(start_token, written);
    }
    device.transport.raise_interrupt(2);

    assert!(block_on(poll_once(pin!(device.next_event()))).is_none());
    assert!(cfg_counter.count() > 0);
    assert_eq!(
        poll_with_waker(start.as_mut(), &cfg_waker),
        Poll::Ready(Ok(()))
    );
}

/// An event with an unknown code or a wrong used length fails with a
/// typed decode error after reposting its slot, so subsequent valid
/// events on the same slots still arrive. A ring fault that does not
/// repost its slot reports a transport fault instead.
#[test]
fn undecodable_events_repost_their_slots_and_following_valid_events_still_arrive() {
    let device = device();

    report(&device, 0, 0x9999, 0);
    {
        let state = device
            .events
            .try_lock()
            .expect("a parked driver does not hold the event queue lock");
        state.queue.device_complete(1, 4);
    }
    device.handle_interrupt();

    assert_eq!(
        block_on(poll_once(pin!(device.next_event()))),
        Some(Err(AudioError::UnexpectedResponse { code: 0x9999 }))
    );
    assert_eq!(
        block_on(poll_once(pin!(device.next_event()))),
        Some(Err(AudioError::MalformedEvent {
            expected: EVENT_BYTES,
            actual: 4,
        }))
    );

    // Both slots 0 and 1 were reposted, so reusing them delivers valid events.
    report(&device, 0, EVT_PCM_XRUN, STREAM.index());
    report(&device, 1, EVT_JACK_CONNECTED, 0);
    assert_eq!(
        block_on(poll_once(pin!(device.next_event()))),
        Some(Ok(AudioEvent::Underrun(STREAM)))
    );
    assert_eq!(
        block_on(poll_once(pin!(device.next_event()))),
        Some(Ok(AudioEvent::JackConnected(JackId::new(0))))
    );

    // An out-of-range descriptor id faults the ring without reposting.
    {
        let state = device
            .events
            .try_lock()
            .expect("a parked driver does not hold the event queue lock");
        state.queue.device_complete(99, EVENT_BYTES as u32);
    }
    device.handle_interrupt();
    assert_eq!(
        block_on(poll_once(pin!(device.next_event()))),
        Some(Err(AudioError::Transport(IoError::DeviceFault)))
    );
}

/// Runtime `JACK_INFO` and `CHMAP_INFO` queries reject replies shorter
/// than the header plus every requested entry instead of decoding
/// zero-filled buffer bytes, while still surfacing status errors.
#[test]
fn short_runtime_info_replies_are_refused_with_reply_name() {
    let device = device();

    // Header-only `S_OK` reply to `jacks()`: missing the jack entry.
    let mut jacks = pin!(device.jacks());
    let token = pending_control(&device, jacks.as_mut());
    answer_control(&device, token, &S_OK.to_le_bytes());
    assert_eq!(
        block_on(poll_once(jacks)),
        Some(Err(AudioError::ShortReply {
            reply: "JACK_INFO",
            expected: HEADER_BYTES + JACK_INFO_BYTES,
            actual: HEADER_BYTES,
        }))
    );

    // Truncated header to `jacks()`.
    let mut jacks = pin!(device.jacks());
    let token = pending_control(&device, jacks.as_mut());
    answer_control(&device, token, &[0x00, 0x80]);
    assert_eq!(
        block_on(poll_once(jacks)),
        Some(Err(AudioError::ShortReply {
            reply: "JACK_INFO",
            expected: HEADER_BYTES + JACK_INFO_BYTES,
            actual: 2,
        }))
    );

    // Status error is reported as the status error, not a short reply.
    let mut jacks = pin!(device.jacks());
    let token = pending_control(&device, jacks.as_mut());
    answer_control(&device, token, &S_NOT_SUPP.to_le_bytes());
    assert_eq!(
        block_on(poll_once(jacks)),
        Some(Err(AudioError::NotSupported))
    );

    // Full `JACK_INFO` reply succeeds.
    let mut jacks = pin!(device.jacks());
    let token = pending_control(&device, jacks.as_mut());
    answer_control(
        &device,
        token,
        &info_reply(S_OK, &[jack_info(false, 0x0141_0110, true)]),
    );
    let list = block_on(poll_once(jacks))
        .expect("answered query resolves")
        .expect("complete JACK_INFO decodes");
    assert_eq!(list.len(), 1);
    assert!(!list[0].connected);
    assert!(list[0].remappable);

    // Header-only `S_OK` reply to `channel_maps()`: missing the map entry.
    let mut chmaps = pin!(device.channel_maps());
    let token = pending_control(&device, chmaps.as_mut());
    answer_control(&device, token, &S_OK.to_le_bytes());
    assert_eq!(
        block_on(poll_once(chmaps)),
        Some(Err(AudioError::ShortReply {
            reply: "CHMAP_INFO",
            expected: HEADER_BYTES + CHMAP_INFO_BYTES,
            actual: HEADER_BYTES,
        }))
    );

    // Full `CHMAP_INFO` reply succeeds.
    let mut chmaps = pin!(device.channel_maps());
    let token = pending_control(&device, chmaps.as_mut());
    answer_control(
        &device,
        token,
        &info_reply(S_OK, &[chmap_info(0, &[CHMAP_FL, CHMAP_FR])]),
    );
    let maps = block_on(poll_once(chmaps))
        .expect("answered query resolves")
        .expect("complete CHMAP_INFO decodes");
    assert_eq!(maps.len(), 1);
    assert_eq!(
        maps[0].positions.as_slice(),
        [ChannelPosition::FrontLeft, ChannelPosition::FrontRight]
    );
}

/// Split-ring coordinates recorded for the control queue so
/// [`RespondingTransport`] can answer polled bring-up queries
/// synchronously on `notify_queue`.
struct ControlRingGeometry {
    size: u16,
    desc_area: u64,
    driver_area: u64,
    device_area: u64,
    last_avail_idx: u16,
    used_idx: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SplitDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SplitUsedElem {
    id: u32,
    len: u32,
}

/// A [`FakeTransport`] wrapper that immediately answers each control-queue
/// kick with the next scripted reply bytes, allowing polled bring-up paths
/// (`query_blocking` / `read_topology` / `VirtioSndDevice::new`) to run
/// deterministically on a single thread.
struct RespondingTransport {
    inner: FakeTransport,
    control: Mutex<Option<ControlRingGeometry>>,
    replies: Mutex<Vec<Vec<u8>>>,
}

impl RespondingTransport {
    fn new(streams: u32, jacks: u32, chmaps: u32, mut replies: Vec<Vec<u8>>) -> Self {
        replies.reverse();
        Self {
            inner: transport_with(streams, jacks, chmaps),
            control: Mutex::new(None),
            replies: Mutex::new(replies),
        }
    }

    fn answer_pending_control(&self) {
        const DESC_FLAG_NEXT: u16 = 1;
        const DESC_FLAG_WRITE: u16 = 2;

        let mut guard = self.control.lock();
        let Some(ring) = guard.as_mut() else {
            return;
        };
        let ring_len = usize::from(ring.size);
        let driver_base = crate::testing::dma_ptr_for(ring.driver_area, 4 + ring_len * 2 + 2);
        let desc_base = crate::testing::dma_ptr_for(
            ring.desc_area,
            ring_len * core::mem::size_of::<SplitDesc>(),
        );
        let device_base = crate::testing::dma_ptr_for(
            ring.device_area,
            4 + ring_len * core::mem::size_of::<SplitUsedElem>() + 2,
        );
        let driver_u16 = crate::queue::cast_aligned_mut::<u16>(driver_base);
        let avail_idx_ptr = driver_u16.wrapping_add(1);
        // SAFETY: `driver_area` is a resident split available ring whose
        // `avail.idx` sits at `u16` offset 1.
        let avail_idx = unsafe { avail_idx_ptr.read_volatile() };
        while ring.last_avail_idx != avail_idx {
            let reply = self
                .replies
                .lock()
                .pop()
                .expect("test supplied a reply for every control kick");
            let avail_slot = usize::from(ring.last_avail_idx & (ring.size - 1));
            let head_ptr = driver_u16.wrapping_add(2 + avail_slot);
            // SAFETY: `avail_slot < ring.size`, so `u16` offset `2 + avail_slot`
            // lies inside the resident available ring.
            let head = unsafe { head_ptr.read_volatile() };
            ring.last_avail_idx = ring.last_avail_idx.wrapping_add(1);

            let mut cursor = head;
            let mut written = 0_usize;
            let descs = crate::queue::cast_aligned_mut::<SplitDesc>(desc_base);
            loop {
                let desc_ptr = descs.wrapping_add(usize::from(cursor));
                // SAFETY: `cursor < ring.size`, so `desc_ptr` points to a
                // valid descriptor inside the resident descriptor table.
                let desc = unsafe { desc_ptr.read_volatile() };
                if desc.flags & DESC_FLAG_WRITE != 0 && written < reply.len() {
                    let take = core::cmp::min(desc.len as usize, reply.len() - written);
                    let dst_ptr = crate::testing::dma_ptr_for(desc.addr, take);
                    // SAFETY: the driver marked this descriptor writable and
                    // `take <= desc.len` lies within its identity-mapped DMA
                    // buffer.
                    let dst = unsafe { core::slice::from_raw_parts_mut(dst_ptr, take) };
                    dst.copy_from_slice(&reply[written..written + take]);
                    written += take;
                }
                if desc.flags & DESC_FLAG_NEXT == 0 {
                    break;
                }
                cursor = desc.next;
            }

            let used_slot = usize::from(ring.used_idx & (ring.size - 1));
            let elem_ptr =
                crate::queue::cast_aligned_mut::<SplitUsedElem>(device_base.wrapping_add(4))
                    .wrapping_add(used_slot);
            // SAFETY: `used_slot < ring.size`, so `elem_ptr` is aligned and
            // lies inside the resident used ring.
            unsafe {
                elem_ptr.write_volatile(SplitUsedElem {
                    id: u32::from(head),
                    len: u32::try_from(written).expect("reply length fits u32"),
                });
            }
            let idx_ptr = crate::queue::cast_aligned_mut::<u16>(device_base).wrapping_add(1);
            ring.used_idx = ring.used_idx.wrapping_add(1);
            // SAFETY: `used.idx` sits at `u16` offset 1 of the resident used
            // ring.
            unsafe {
                idx_ptr.write_volatile(ring.used_idx);
            }
            self.inner.raise_interrupt(1);
        }
    }
}

impl VirtioTransport for RespondingTransport {
    type Bus = <FakeTransport as VirtioTransport>::Bus;

    fn bus(&self) -> &Self::Bus {
        self.inner.bus()
    }

    fn device_type(&self) -> DeviceType {
        self.inner.device_type()
    }

    fn reset(&self) {
        self.inner.reset();
    }

    fn status(&self) -> DeviceStatus {
        self.inner.status()
    }

    fn set_status(&self, status: DeviceStatus) {
        self.inner.set_status(status);
    }

    fn device_features(&self) -> u64 {
        self.inner.device_features()
    }

    fn set_driver_features(&self, features: u64) {
        self.inner.set_driver_features(features);
    }

    fn queue_max_size(&self, index: u16) -> u16 {
        self.inner.queue_max_size(index)
    }

    fn set_queue(
        &self,
        index: u16,
        size: u16,
        descriptor_area: u64,
        driver_area: u64,
        device_area: u64,
    ) {
        if index == CONTROL_QUEUE_INDEX {
            *self.control.lock() = Some(ControlRingGeometry {
                size,
                desc_area: descriptor_area,
                driver_area,
                device_area,
                last_avail_idx: 0,
                used_idx: 0,
            });
        }
        self.inner
            .set_queue(index, size, descriptor_area, driver_area, device_area);
    }

    fn notify_queue(&self, index: u16) {
        self.inner.notify_queue(index);
        if index == CONTROL_QUEUE_INDEX {
            self.answer_pending_control();
        }
    }

    fn notify_queue_with_data(&self, index: u16, data: u32) {
        self.inner.notify_queue_with_data(index, data);
        if index == CONTROL_QUEUE_INDEX {
            self.answer_pending_control();
        }
    }

    fn supports_queue_reset(&self) -> bool {
        self.inner.supports_queue_reset()
    }

    fn reset_queue(&self, index: u16) -> helios_hal::io::IoResult<()> {
        self.inner.reset_queue(index)
    }

    fn ack_interrupt(&self) -> InterruptStatus {
        self.inner.ack_interrupt()
    }

    fn config_generation(&self) -> u8 {
        self.inner.config_generation()
    }

    fn read_config_u16(&self, offset: usize) -> u16 {
        self.inner.read_config_u16(offset)
    }

    fn read_config_u32(&self, offset: usize) -> u32 {
        self.inner.read_config_u32(offset)
    }

    fn write_config_u32(&self, offset: usize, value: u32) {
        self.inner.write_config_u32(offset, value);
    }

    fn write_config_u8(&self, offset: usize, value: u8) {
        self.inner.write_config_u8(offset, value);
    }
}

/// Bring-up `PCM_INFO`, `JACK_INFO`, and `CHMAP_INFO` queries must reject
/// short replies with a typed fault naming the reply instead of decoding
/// zero-filled buffer bytes.
#[test]
fn short_bring_up_info_replies_are_refused_with_reply_name() {
    let one_stream = pcm_info(0, &[FMT_S16], &[RATE_48000], (1, 2));

    // Device advertises 2 streams, writes `S_OK` + only 1 stream entry.
    let (mut dev, counts) = VirtioSndDevice::program(RespondingTransport::new(
        2,
        0,
        0,
        alloc::vec![info_reply(S_OK, core::slice::from_ref(&one_stream))],
    ))
    .expect("programming succeeds");
    assert_eq!(
        read_topology(
            &dev.transport,
            dev.control.get_mut(),
            &dev.control_inflight,
            &dev.control_slots,
            counts,
        )
        .err(),
        Some(AudioError::ShortReply {
            reply: "PCM_INFO",
            expected: HEADER_BYTES + 2 * PCM_INFO_BYTES,
            actual: HEADER_BYTES + PCM_INFO_BYTES,
        })
    );

    // Header-only `PCM_INFO` reply is refused by `VirtioSndDevice::new` as well.
    assert_eq!(
        VirtioSndDevice::new(RespondingTransport::new(
            1,
            0,
            0,
            alloc::vec![S_OK.to_le_bytes().to_vec()],
        ))
        .err(),
        Some(IoError::DeviceFault)
    );

    // Status error on `PCM_INFO` stays typed as `DeviceIo`, not `ShortReply`.
    let (mut dev, counts) = VirtioSndDevice::program(RespondingTransport::new(
        1,
        0,
        0,
        alloc::vec![S_IO_ERR.to_le_bytes().to_vec()],
    ))
    .expect("programming succeeds");
    assert_eq!(
        read_topology(
            &dev.transport,
            dev.control.get_mut(),
            &dev.control_inflight,
            &dev.control_slots,
            counts,
        )
        .err(),
        Some(AudioError::DeviceIo)
    );

    // Full `PCM_INFO`, short `JACK_INFO`.
    let (mut dev, counts) = VirtioSndDevice::program(RespondingTransport::new(
        1,
        1,
        0,
        alloc::vec![
            info_reply(S_OK, core::slice::from_ref(&one_stream)),
            S_OK.to_le_bytes().to_vec(),
        ],
    ))
    .expect("programming succeeds");
    assert_eq!(
        read_topology(
            &dev.transport,
            dev.control.get_mut(),
            &dev.control_inflight,
            &dev.control_slots,
            counts,
        )
        .err(),
        Some(AudioError::ShortReply {
            reply: "JACK_INFO",
            expected: HEADER_BYTES + JACK_INFO_BYTES,
            actual: HEADER_BYTES,
        })
    );

    // Full `PCM_INFO` + `JACK_INFO`, short `CHMAP_INFO`.
    let (mut dev, counts) = VirtioSndDevice::program(RespondingTransport::new(
        1,
        1,
        1,
        alloc::vec![
            info_reply(S_OK, core::slice::from_ref(&one_stream)),
            info_reply(S_OK, &[jack_info(true, 0x0141_0110, false)]),
            S_OK.to_le_bytes().to_vec(),
        ],
    ))
    .expect("programming succeeds");
    assert_eq!(
        read_topology(
            &dev.transport,
            dev.control.get_mut(),
            &dev.control_inflight,
            &dev.control_slots,
            counts,
        )
        .err(),
        Some(AudioError::ShortReply {
            reply: "CHMAP_INFO",
            expected: HEADER_BYTES + CHMAP_INFO_BYTES,
            actual: HEADER_BYTES,
        })
    );

    // Complete bring-up replies succeed end-to-end.
    let dev = VirtioSndDevice::new(RespondingTransport::new(
        1,
        1,
        1,
        alloc::vec![
            info_reply(S_OK, &[one_stream]),
            info_reply(S_OK, &[jack_info(true, 0x0141_0110, false)]),
            info_reply(S_OK, &[chmap_info(0, &[CHMAP_FL, CHMAP_FR])]),
        ],
    ))
    .expect("complete bring-up replies initialize the device");
    assert_eq!(dev.stream_topology().len(), 1);
    assert_eq!(dev.jack_topology().len(), 1);
    assert_eq!(dev.channel_map_topology().len(), 1);
}
