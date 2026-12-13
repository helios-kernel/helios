//! Standalone user-mode audio mixer plugin (`programs/audio-mixer`).
//!
//! Claims a `helios:system/audio` playback stream, negotiates a canonical
//! hardware format (preferring 48 kHz stereo `signed-16` or `float-32`), and
//! mixes concurrent playback streams from both:
//! - WASI / Helios native clients over framed `helios:system/ipc` (`audio-mixer`)
//! - Linux container clients speaking PulseAudio native protocol over the
//!   cross-ABI `AF_UNIX` `IpcListener` bridge (`/run/pulse/native`)

#![forbid(unsafe_code)]

pub mod error;
pub mod mixer;
pub mod pulse;
pub mod wasi_proto;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::env;
use std::rc::Rc;
use std::time::{Duration, Instant};

use helios_api::audio::{AudioError, Feedback, Format, Playback, frame_bytes};
use helios_api::channel::{Receiver, Sender, bounded};
use helios_api::ipc::{self, Attachment, Endpoint, IpcError, Listener, SharedBuffer};
use helios_api::task::{sleep, spawn};
use thiserror::Error;

use crate::mixer::{MixReport, MixerEngine, PcmFormat, PcmSampleFormat, select_device_format};
use crate::pulse::{
    PULSE_NATIVE_CHANNEL, PstreamDecoder, PulseSession, encode_request_packet,
    encode_underflow_packet,
};
use crate::wasi_proto::{
    MAX_WASI_PCM_BYTES, WASI_MIXER_CHANNEL, WasiFrameDecoder, WasiMixerErrorCode, WasiMixerRequest,
    WasiMixerResponse, WasiSession, encode_frame,
};

/// Kernel audio period duration in microseconds (matches `kernel::audio::PERIOD_MICROS`).
const PERIOD_MICROS: u64 = 10_000;

/// Bounded per-client outbound notification queue depth.
const CLIENT_OUTBOUND_QUEUE_DEPTH: usize = 128;

/// Maximum bytes pulled from an IPC endpoint per read call (64 KiB).
const IPC_READ_CHUNK_BYTES: u32 = 64 * 1024;

/// Maximum concurrent client IPC connections accepted by the mixer.
const MAX_CLIENTS: usize = 64;

/// Feedback items drained per stream read burst.
const FEEDBACK_BATCH: usize = 64;

/// Maximum time to wait for a sound device to appear when none is ready at boot.
const DEVICE_WAIT_POLL: Duration = Duration::from_millis(100);

#[derive(Debug, Error)]
enum MixerRuntimeError {
    #[error("usage: audio-mixer [--stream <id>] [--listen-only]")]
    Usage,
    #[error("--stream requires a numeric stream id, not {value:?}")]
    InvalidStreamArg { value: String },
    #[error("audio service error: {0}")]
    Audio(#[from] AudioError),
    #[error("IPC service error: {0:?}")]
    Ipc(IpcError),
    #[error("sound device has no mixer-compatible playback format")]
    NoSupportedFormat,
    #[error("sound device stopped taking mixed PCM samples")]
    DeviceStreamEnded,
}

impl From<IpcError> for MixerRuntimeError {
    fn from(value: IpcError) -> Self {
        Self::Ipc(value)
    }
}

struct Options {
    stream: Option<u32>,
    listen_only: bool,
}

fn parse_options() -> Result<Options, MixerRuntimeError> {
    let mut opts = Options {
        stream: None,
        listen_only: false,
    };
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--stream" => {
                let value = args.next().ok_or(MixerRuntimeError::Usage)?;
                let parsed = value
                    .parse::<u32>()
                    .map_err(|_| MixerRuntimeError::InvalidStreamArg { value })?;
                opts.stream = Some(parsed);
            }
            "--listen-only" => opts.listen_only = true,
            _ => return Err(MixerRuntimeError::Usage),
        }
    }
    Ok(opts)
}

enum ClientKind {
    Wasi(WasiSession),
    Pulse(PulseSession),
}

struct ClientEntry {
    kind: ClientKind,
    outbound_tx: Sender<Vec<u8>>,
}

struct MixerCoordinator {
    mixer: MixerEngine,
    next_client_id: u64,
    clients: BTreeMap<u64, ClientEntry>,
    stream_owners: BTreeMap<u64, u64>,
    started_at: Instant,
}

impl MixerCoordinator {
    fn new(output: PcmFormat) -> Result<Self, MixerRuntimeError> {
        let mixer = MixerEngine::new(output).map_err(|_| MixerRuntimeError::NoSupportedFormat)?;
        Ok(Self {
            mixer,
            next_client_id: 1,
            clients: BTreeMap::new(),
            stream_owners: BTreeMap::new(),
            started_at: Instant::now(),
        })
    }

    fn now_usec(&self) -> u64 {
        self.started_at.elapsed().as_micros() as u64
    }

    fn register_wasi_client(&mut self, outbound_tx: Sender<Vec<u8>>) -> Option<u64> {
        if self.clients.len() >= MAX_CLIENTS {
            return None;
        }
        let id = self.next_client_id;
        self.next_client_id = self.next_client_id.saturating_add(1);
        self.clients.insert(
            id,
            ClientEntry {
                kind: ClientKind::Wasi(WasiSession::new(id)),
                outbound_tx,
            },
        );
        Some(id)
    }

    fn register_pulse_client(&mut self, outbound_tx: Sender<Vec<u8>>) -> Option<u64> {
        if self.clients.len() >= MAX_CLIENTS {
            return None;
        }
        let id = self.next_client_id;
        self.next_client_id = self.next_client_id.saturating_add(1);
        self.clients.insert(
            id,
            ClientEntry {
                kind: ClientKind::Pulse(PulseSession::new(id)),
                outbound_tx,
            },
        );
        Some(id)
    }

    fn disconnect_client(&mut self, client_id: u64) {
        let removed_streams = self.mixer.remove_client(client_id);
        for stream_id in removed_streams {
            self.stream_owners.remove(&stream_id);
        }
        self.clients.remove(&client_id);
    }

    fn sync_stream_owners(&mut self, client_id: u64, before_count: usize) {
        let _ = before_count;
        self.stream_owners.retain(|&stream_id, &mut owner| {
            owner != client_id || self.mixer.stream_belongs_to(stream_id, owner)
        });
    }

    fn mix_and_dispatch(&mut self, period_frames: usize, out_bytes: &mut Vec<u8>) {
        let report = self.mixer.mix_period(period_frames, out_bytes);
        self.dispatch_report(&report);
    }

    fn dispatch_report(&mut self, report: &MixReport) {
        for &stream_id in &report.drained {
            let Some(client_id) = self.stream_owners.remove(&stream_id) else {
                continue;
            };
            let Some(client) = self.clients.get_mut(&client_id) else {
                continue;
            };
            match &mut client.kind {
                ClientKind::Wasi(session) => {
                    if session.take_pending_drain(stream_id)
                        && let Ok(frame) =
                            encode_frame(&WasiMixerResponse::StreamDrained { stream_id })
                    {
                        let _ = client.outbound_tx.try_send(frame);
                    }
                }
                ClientKind::Pulse(session) => {
                    for pkt in session.take_drained_replies(stream_id) {
                        let _ = client.outbound_tx.try_send(pkt);
                    }
                }
            }
        }

        for &(stream_id, offset) in &report.underruns {
            let Some(&client_id) = self.stream_owners.get(&stream_id) else {
                continue;
            };
            let Some(client) = self.clients.get(&client_id) else {
                continue;
            };
            if let ClientKind::Pulse(session) = &client.kind
                && let Some(channel) = session.channel_for_stream(stream_id)
            {
                let pkt = encode_underflow_packet(channel, offset, session.protocol_version());
                let _ = client.outbound_tx.try_send(pkt);
            }
        }

        for &(stream_id, request_bytes) in &report.credits {
            let Some(&client_id) = self.stream_owners.get(&stream_id) else {
                continue;
            };
            let Some(client) = self.clients.get(&client_id) else {
                continue;
            };
            if let ClientKind::Pulse(session) = &client.kind
                && let Some(channel) = session.channel_for_stream(stream_id)
            {
                let pkt = encode_request_packet(channel, request_bytes as u32);
                let _ = client.outbound_tx.try_send(pkt);
            }
        }
    }
}

async fn endpoint_writer_loop(endpoint: Rc<Endpoint>, rx: Receiver<Vec<u8>>) {
    while let Ok(bytes) = rx.recv().await {
        if endpoint.write(bytes).await.is_err() {
            break;
        }
    }
}

async fn serve_wasi_endpoint(coord: Rc<RefCell<MixerCoordinator>>, endpoint: Endpoint) {
    let endpoint = Rc::new(endpoint);
    let (out_tx, out_rx) = bounded::<Vec<u8>>(CLIENT_OUTBOUND_QUEUE_DEPTH);
    let Some(client_id) = coord.borrow_mut().register_wasi_client(out_tx.clone()) else {
        return;
    };

    let writer_ep = Rc::clone(&endpoint);
    spawn(async move {
        endpoint_writer_loop(writer_ep, out_rx).await;
    });

    let mut decoder = WasiFrameDecoder::new();
    let mut pending_buffers: Vec<SharedBuffer> = Vec::new();

    loop {
        let msg = match endpoint.recv_message(IPC_READ_CHUNK_BYTES).await {
            Ok(Some(msg)) => msg,
            Ok(None) | Err(_) => break,
        };
        let mut unsupported_attachment = false;
        for attachment in msg.attachments {
            match attachment {
                Attachment::SharedBuffer(buf) => {
                    if pending_buffers.len() >= 8 {
                        pending_buffers.remove(0);
                    }
                    pending_buffers.push(buf);
                }
                Attachment::GpuBuffer(_)
                | Attachment::GpuImage(_)
                | Attachment::Timeline(_)
                | Attachment::SignalSource(_) => {
                    unsupported_attachment = true;
                    break;
                }
            }
        }
        if unsupported_attachment {
            break;
        }
        if decoder.push(&msg.bytes).is_err() {
            break;
        }

        let mut disconnect = false;
        loop {
            let req = match decoder.next_frame::<WasiMixerRequest>() {
                Ok(Some(req)) => req,
                Ok(None) => break,
                Err(_) => {
                    disconnect = true;
                    break;
                }
            };

            let shared_bytes = if let WasiMixerRequest::SubmitSharedPcm { offset, len, .. } = &req {
                if *len as usize > MAX_WASI_PCM_BYTES {
                    Some(Err(WasiMixerResponse::Error {
                        stream_id: None,
                        code: WasiMixerErrorCode::InvalidRequest,
                        message: format!(
                            "shared PCM read {len} bytes exceeds maximum {MAX_WASI_PCM_BYTES}"
                        ),
                    }))
                } else if let Some(buf) = pending_buffers.pop() {
                    match buf.read_at(*offset, *len) {
                        Ok(bytes) => Some(Ok(bytes)),
                        Err(err) => Some(Err(WasiMixerResponse::Error {
                            stream_id: None,
                            code: WasiMixerErrorCode::InvalidRequest,
                            message: format!("shared buffer read failed: {err:?}"),
                        })),
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let response = match shared_bytes {
                Some(Err(err_resp)) => Some(err_resp),
                Some(Ok(bytes)) => {
                    let mut guard = coord.borrow_mut();
                    process_wasi_request(&mut guard, client_id, req, Some(&bytes))
                }
                None => {
                    let mut guard = coord.borrow_mut();
                    process_wasi_request(&mut guard, client_id, req, None)
                }
            };

            if let Some(resp) = response
                && let Ok(frame) = encode_frame(&resp)
                && out_tx.try_send(frame).is_err()
            {
                disconnect = true;
                break;
            }
        }
        if disconnect {
            break;
        }
    }

    coord.borrow_mut().disconnect_client(client_id);
}

fn process_wasi_request(
    coord: &mut MixerCoordinator,
    client_id: u64,
    req: WasiMixerRequest,
    shared_pcm: Option<&[u8]>,
) -> Option<WasiMixerResponse> {
    let before = coord.mixer.stream_count();
    let mut entry = coord.clients.remove(&client_id)?;
    let resp = match &mut entry.kind {
        ClientKind::Wasi(session) => session.handle_request(&mut coord.mixer, req, shared_pcm),
        ClientKind::Pulse(_) => None,
    };
    coord.clients.insert(client_id, entry);
    if let Some(WasiMixerResponse::StreamOpened { stream_id, .. }) = &resp {
        coord.stream_owners.insert(*stream_id, client_id);
    }
    coord.sync_stream_owners(client_id, before);
    resp
}

async fn serve_pulse_endpoint(coord: Rc<RefCell<MixerCoordinator>>, endpoint: Endpoint) {
    let endpoint = Rc::new(endpoint);
    let (out_tx, out_rx) = bounded::<Vec<u8>>(CLIENT_OUTBOUND_QUEUE_DEPTH);
    let Some(client_id) = coord.borrow_mut().register_pulse_client(out_tx.clone()) else {
        return;
    };

    let writer_ep = Rc::clone(&endpoint);
    spawn(async move {
        endpoint_writer_loop(writer_ep, out_rx).await;
    });

    let mut decoder = PstreamDecoder::new();
    loop {
        let chunk = match endpoint.read(IPC_READ_CHUNK_BYTES).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) | Err(_) => break,
        };
        if decoder.push(&chunk).is_err() {
            break;
        }

        let mut disconnect = false;
        loop {
            let packet = match decoder.next_packet() {
                Ok(Some(pkt)) => pkt,
                Ok(None) => break,
                Err(_) => {
                    disconnect = true;
                    break;
                }
            };

            let step = {
                let mut guard = coord.borrow_mut();
                let now_usec = guard.now_usec();
                let before = guard.mixer.stream_count();
                let Some(mut entry) = guard.clients.remove(&client_id) else {
                    break;
                };
                let result = match &mut entry.kind {
                    ClientKind::Pulse(session) => {
                        session.handle_packet(&mut guard.mixer, &packet, now_usec)
                    }
                    ClientKind::Wasi(_) => Ok(Default::default()),
                };
                guard.clients.insert(client_id, entry);
                guard.sync_stream_owners(client_id, before);
                result
            };

            // Index any newly created stream IDs for this Pulse client.
            if step.is_ok() {
                let mut guard = coord.borrow_mut();
                index_client_streams(&mut guard, client_id);
            }

            match step {
                Ok(s) => {
                    for pkt in s.outbound {
                        if out_tx.try_send(pkt).is_err() {
                            disconnect = true;
                            break;
                        }
                    }
                    if s.should_close {
                        disconnect = true;
                        break;
                    }
                }
                Err(_) => {
                    disconnect = true;
                    break;
                }
            }
        }

        if disconnect {
            break;
        }
    }

    coord.borrow_mut().disconnect_client(client_id);
}

fn index_client_streams(coord: &mut MixerCoordinator, client_id: u64) {
    for id in coord.mixer.stream_ids_for_client(client_id) {
        coord.stream_owners.entry(id).or_insert(client_id);
    }
}

/// Accepts incoming PulseAudio native client endpoints on a cross-ABI
/// `helios:system/ipc.listener` (such as `/run/pulse/native`).
async fn serve_pulse_listener(coord: Rc<RefCell<MixerCoordinator>>, listener: Listener) {
    while let Ok(Some(endpoint)) = listener.accept().await {
        let client_coord = Rc::clone(&coord);
        spawn(async move {
            serve_pulse_endpoint(client_coord, endpoint).await;
        });
    }
}

/// Accepts incoming WASI mixer client endpoints on a `helios:system/ipc.listener`.
async fn serve_wasi_listener(coord: Rc<RefCell<MixerCoordinator>>, listener: Listener) {
    while let Ok(Some(endpoint)) = listener.accept().await {
        let client_coord = Rc::clone(&coord);
        spawn(async move {
            serve_wasi_endpoint(client_coord, endpoint).await;
        });
    }
}

fn claim_and_negotiate_playback(
    stream_arg: Option<u32>,
) -> Result<(Playback, Format), MixerRuntimeError> {
    let playback = match stream_arg {
        Some(id) => Playback::claim(id)?,
        None => Playback::claim_default()?,
    };
    let info = playback.info();
    let desired = select_device_format(&info).ok_or(MixerRuntimeError::NoSupportedFormat)?;
    Ok((playback, desired))
}

fn take_granted_endpoints() -> (Vec<Endpoint>, Vec<Endpoint>) {
    let mut wasi_eps = Vec::new();
    for name in [
        WASI_MIXER_CHANNEL,
        "wasi-audio",
        "wasi-0",
        "wasi-1",
        "wasi-2",
        "wasi-3",
    ] {
        if let Some(ep) = ipc::take(name) {
            wasi_eps.push(ep);
        }
    }
    let mut pulse_eps = Vec::new();
    for name in [
        PULSE_NATIVE_CHANNEL,
        "pulse",
        "pulse-0",
        "pulse-1",
        "pulse-2",
        "pulse-3",
    ] {
        if let Some(ep) = ipc::take(name) {
            pulse_eps.push(ep);
        }
    }
    (wasi_eps, pulse_eps)
}

#[helios_api::main]
async fn main() -> Result<(), MixerRuntimeError> {
    let options = parse_options()?;
    let (wasi_eps, pulse_eps) = take_granted_endpoints();

    let (playback, desired) = if options.listen_only {
        loop {
            if let Ok(pair) = claim_and_negotiate_playback(options.stream) {
                break pair;
            }
            sleep(DEVICE_WAIT_POLL).await;
        }
    } else {
        claim_and_negotiate_playback(options.stream)?
    };

    let negotiated = playback.negotiate(desired).await?;
    let output_format = PcmFormat {
        rate: negotiated.rate,
        channels: negotiated.channels,
        sample_format: PcmSampleFormat::from_wit(negotiated.sample_format),
    };
    let coord = Rc::new(RefCell::new(MixerCoordinator::new(output_format)?));

    println!(
        "audio-mixer:negotiated rate={} channels={} period_micros={PERIOD_MICROS}",
        negotiated.rate, negotiated.channels
    );

    // Spawn hardware feedback monitor so xruns are observed and device latency
    // is propagated into MixerEngine for PulseAudio latency queries.
    let mut feedback = playback.feedback();
    let fb_coord = Rc::clone(&coord);
    let fb_frame_bytes = frame_bytes(negotiated).max(1);
    let fb_rate = u64::from(negotiated.rate).max(1);
    spawn(async move {
        loop {
            let (result, burst) = feedback.read(Vec::with_capacity(FEEDBACK_BATCH)).await;
            for item in burst {
                match item {
                    Feedback::LatencyBytes(bytes) => {
                        let frames = u64::from(bytes) / (fb_frame_bytes as u64);
                        let usec = frames.saturating_mul(1_000_000) / fb_rate;
                        fb_coord.borrow_mut().mixer.set_device_latency_usec(usec);
                    }
                    Feedback::Xrun => {
                        println!("audio-mixer:xrun");
                    }
                }
            }
            if helios_api::stream_closed(result) {
                return;
            }
        }
    });

    // Spawn tasks for all pre-granted WASI and PulseAudio endpoints.
    for ep in wasi_eps {
        let c = Rc::clone(&coord);
        spawn(async move {
            serve_wasi_endpoint(c, ep).await;
        });
    }
    for ep in pulse_eps {
        let c = Rc::clone(&coord);
        spawn(async move {
            serve_pulse_endpoint(c, ep).await;
        });
    }

    // Create bounded WASI and PulseAudio cross-ABI listeners ready for incoming
    // component or Linux `/run/pulse/native` socket bridge connections.
    let (wasi_listener, _wasi_connector) = ipc::listen(0);
    let (pulse_listener, _pulse_connector) = ipc::listen(0);
    {
        let c = Rc::clone(&coord);
        spawn(async move {
            serve_wasi_listener(c, wasi_listener).await;
        });
    }
    {
        let c = Rc::clone(&coord);
        spawn(async move {
            serve_pulse_listener(c, pulse_listener).await;
        });
    }

    let period_frames = ((u64::from(negotiated.rate) * PERIOD_MICROS) / 1_000_000).max(1) as usize;
    let period_bytes = period_frames * frame_bytes(negotiated);

    let (mut samples_writer, samples_taken) = playback.samples();

    let pump_result = loop {
        let mut batch = Vec::with_capacity(period_bytes);
        coord
            .borrow_mut()
            .mix_and_dispatch(period_frames, &mut batch);
        let batch_len = batch.len();
        let unwritten = samples_writer.write_all(batch).await;
        if !unwritten.is_empty() && unwritten.len() <= batch_len {
            break Err(MixerRuntimeError::DeviceStreamEnded);
        }
    };

    drop(samples_writer);
    let _ = samples_taken.finished().await;
    let _ = playback.stop().await;
    pump_result
}
