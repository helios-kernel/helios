//! Framed WASI / Helios native audio mixing IPC protocol (`helios:audio/mixer`).
//!
//! Each control or PCM frame on a `helios:system/ipc.endpoint` carries a 4-byte
//! little-endian length prefix followed by a `postcard` payload, bounded by
//! [`MAX_WASI_FRAME_BYTES`]. Wasm clients can submit inline PCM chunks via
//! [`WasiMixerRequest::WritePcm`] or zero-trust capability-scoped shared buffers
//! via [`WasiMixerRequest::SubmitSharedPcm`] + `ipc.send-message`.

use std::collections::{BTreeMap, BTreeSet};

use helios_api::ipc::{Attachment, Endpoint, SharedBuffer};
use serde::{Deserialize, Serialize};

use crate::error::{MixerError, WasiProtoError};
use crate::mixer::{
    MAX_CONCURRENT_STREAMS, MAX_STREAM_RING_BYTES, MixerEngine, PcmFormat, PcmSampleFormat,
    StreamConfig,
};

/// Default IPC grant name for native WASI mixer clients.
pub const WASI_MIXER_CHANNEL: &str = "audio-mixer";

/// Current wire protocol version.
pub const WASI_MIXER_PROTOCOL_VERSION: u32 = 1;

/// Maximum serialized IPC frame payload accepted in either direction (256 KiB).
pub const MAX_WASI_FRAME_BYTES: usize = 256 * 1024;

/// Maximum PCM payload accepted in a single `WritePcm` or `SubmitSharedPcm` call (128 KiB).
pub const MAX_WASI_PCM_BYTES: usize = 128 * 1024;

/// Maximum client name length accepted in `Hello`.
pub const MAX_CLIENT_NAME_BYTES: usize = 128;

/// PCM sample layout transmitted over the WASI mixer protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireSampleFormat {
    Unsigned8,
    Signed8,
    Signed16Le,
    Unsigned16Le,
    Signed24Le,
    Signed32Le,
    Unsigned32Le,
    Float32Le,
    Float64Le,
}

impl From<WireSampleFormat> for PcmSampleFormat {
    fn from(value: WireSampleFormat) -> Self {
        match value {
            WireSampleFormat::Unsigned8 => Self::Unsigned8,
            WireSampleFormat::Signed8 => Self::Signed8,
            WireSampleFormat::Signed16Le => Self::Signed16Le,
            WireSampleFormat::Unsigned16Le => Self::Unsigned16Le,
            WireSampleFormat::Signed24Le => Self::Signed24Le,
            WireSampleFormat::Signed32Le => Self::Signed32Le,
            WireSampleFormat::Unsigned32Le => Self::Unsigned32Le,
            WireSampleFormat::Float32Le => Self::Float32Le,
            WireSampleFormat::Float64Le => Self::Float64Le,
        }
    }
}

impl TryFrom<PcmSampleFormat> for WireSampleFormat {
    type Error = MixerError;

    fn try_from(value: PcmSampleFormat) -> Result<Self, Self::Error> {
        match value {
            PcmSampleFormat::Unsigned8 => Ok(Self::Unsigned8),
            PcmSampleFormat::Signed8 => Ok(Self::Signed8),
            PcmSampleFormat::Signed16Le => Ok(Self::Signed16Le),
            PcmSampleFormat::Unsigned16Le => Ok(Self::Unsigned16Le),
            PcmSampleFormat::Signed24Le => Ok(Self::Signed24Le),
            PcmSampleFormat::Signed32Le => Ok(Self::Signed32Le),
            PcmSampleFormat::Unsigned32Le => Ok(Self::Unsigned32Le),
            PcmSampleFormat::Float32Le => Ok(Self::Float32Le),
            PcmSampleFormat::Float64Le => Ok(Self::Float64Le),
            PcmSampleFormat::Signed16Be
            | PcmSampleFormat::Signed24In32Le
            | PcmSampleFormat::Signed32Be
            | PcmSampleFormat::Float32Be => Err(MixerError::UnsupportedDeviceFormat),
        }
    }
}

/// Request sent from a WASI client to the audio mixer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum WasiMixerRequest {
    Hello {
        protocol_version: u32,
        client_name: String,
    },
    OpenStream {
        rate: u32,
        channels: u8,
        sample_format: WireSampleFormat,
        volume: f32,
        muted: bool,
    },
    WritePcm {
        stream_id: u64,
        samples: Vec<u8>,
    },
    /// Reads `len` bytes starting at `offset` from the attached [`SharedBuffer`].
    SubmitSharedPcm {
        stream_id: u64,
        offset: u64,
        len: u32,
    },
    SetPaused {
        stream_id: u64,
        paused: bool,
    },
    SetVolume {
        stream_id: u64,
        volume: f32,
        muted: bool,
    },
    FlushStream {
        stream_id: u64,
    },
    DrainStream {
        stream_id: u64,
    },
    CloseStream {
        stream_id: u64,
    },
    GetLatency {
        stream_id: u64,
    },
}

/// Structured error code returned in [`WasiMixerResponse::Error`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasiMixerErrorCode {
    UnsupportedVersion,
    TooManyStreams,
    InvalidFormat,
    UnknownStream,
    BufferFull,
    UnalignedPcm,
    InvalidVolume,
    InvalidRequest,
}

/// Response sent from the audio mixer back to a WASI client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasiMixerResponse {
    HelloAck {
        protocol_version: u32,
        mixer_rate: u32,
        mixer_channels: u8,
        mixer_format: WireSampleFormat,
        max_streams: u16,
        ring_capacity_bytes: u32,
    },
    StreamOpened {
        stream_id: u64,
        ring_capacity_bytes: u32,
    },
    PcmAck {
        stream_id: u64,
        accepted_bytes: u32,
        writable_bytes: u32,
    },
    StreamDrained {
        stream_id: u64,
    },
    Latency {
        stream_id: u64,
        queued_bytes: u32,
        writable_bytes: u32,
        played_frames: u64,
        underruns: u64,
        device_latency_usec: u64,
    },
    Ok {
        stream_id: u64,
    },
    Error {
        stream_id: Option<u64>,
        code: WasiMixerErrorCode,
        message: String,
    },
}

/// Encodes `message` as `len_le_u32 || postcard_bytes`.
pub fn encode_frame<T: Serialize>(message: &T) -> Result<Vec<u8>, WasiProtoError> {
    let payload = postcard::to_allocvec(message)?;
    if payload.len() > MAX_WASI_FRAME_BYTES {
        return Err(WasiProtoError::FrameTooLarge {
            len: payload.len(),
            max: MAX_WASI_FRAME_BYTES,
        });
    }
    let len = payload.len() as u32;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Bounded incremental decoder for length-prefixed `postcard` frames.
#[derive(Default)]
pub struct WasiFrameDecoder {
    buf: Vec<u8>,
}

impl WasiFrameDecoder {
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Appends raw bytes read from an IPC endpoint while enforcing the frame
    /// size ceiling on the buffered accumulator.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), WasiProtoError> {
        let next_len = self.buf.len().saturating_add(bytes.len());
        if next_len > 4 + MAX_WASI_FRAME_BYTES {
            self.buf.clear();
            return Err(WasiProtoError::FrameTooLarge {
                len: next_len,
                max: MAX_WASI_FRAME_BYTES,
            });
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Decodes the next complete frame if all its bytes are buffered.
    pub fn next_frame<T: for<'de> Deserialize<'de>>(
        &mut self,
    ) -> Result<Option<T>, WasiProtoError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if len > MAX_WASI_FRAME_BYTES {
            self.buf.clear();
            return Err(WasiProtoError::FrameTooLarge {
                len,
                max: MAX_WASI_FRAME_BYTES,
            });
        }
        let total = 4 + len;
        if self.buf.len() < total {
            return Ok(None);
        }
        let decoded = postcard::from_bytes(&self.buf[4..total]).map_err(WasiProtoError::Decode)?;
        self.buf.drain(..total);
        Ok(Some(decoded))
    }
}

/// Per-client WASI mixer session state machine.
pub struct WasiSession {
    client_id: u64,
    client_name: String,
    streams: BTreeSet<u64>,
    pending_drains: BTreeMap<u64, ()>,
}

impl WasiSession {
    /// Creates a new WASI client session bound to `client_id`.
    #[must_use]
    pub fn new(client_id: u64) -> Self {
        Self {
            client_id,
            client_name: String::from("wasi-client"),
            streams: BTreeSet::new(),
            pending_drains: BTreeMap::new(),
        }
    }

    /// Returns the client's negotiated name.
    #[must_use]
    pub fn client_name(&self) -> &str {
        &self.client_name
    }

    /// Returns whether `stream_id` has a pending drain acknowledgment.
    #[must_use]
    pub fn take_pending_drain(&mut self, stream_id: u64) -> bool {
        self.streams.remove(&stream_id);
        self.pending_drains.remove(&stream_id).is_some()
    }

    /// Processes one decoded request against `mixer`, optionally returning an
    /// immediate [`WasiMixerResponse`]. (`DrainStream` defers its response until
    /// `MixerEngine::mix_period` reports the stream drained when samples remain.)
    pub fn handle_request(
        &mut self,
        mixer: &mut MixerEngine,
        request: WasiMixerRequest,
        shared_pcm: Option<&[u8]>,
    ) -> Option<WasiMixerResponse> {
        match request {
            WasiMixerRequest::Hello {
                protocol_version,
                client_name,
            } => {
                if protocol_version != WASI_MIXER_PROTOCOL_VERSION {
                    return Some(WasiMixerResponse::Error {
                        stream_id: None,
                        code: WasiMixerErrorCode::UnsupportedVersion,
                        message: format!(
                            "unsupported WASI mixer version {protocol_version} (expected {WASI_MIXER_PROTOCOL_VERSION})"
                        ),
                    });
                }
                if !client_name.is_empty() {
                    let trimmed: String = client_name.chars().take(MAX_CLIENT_NAME_BYTES).collect();
                    self.client_name = trimmed;
                }
                let out = mixer.output_format();
                let mixer_format = WireSampleFormat::try_from(out.sample_format)
                    .unwrap_or(WireSampleFormat::Signed16Le);
                Some(WasiMixerResponse::HelloAck {
                    protocol_version: WASI_MIXER_PROTOCOL_VERSION,
                    mixer_rate: out.rate,
                    mixer_channels: out.channels,
                    mixer_format,
                    max_streams: MAX_CONCURRENT_STREAMS as u16,
                    ring_capacity_bytes: MAX_STREAM_RING_BYTES as u32,
                })
            }
            WasiMixerRequest::OpenStream {
                rate,
                channels,
                sample_format,
                volume,
                muted,
            } => {
                if !volume.is_finite() || volume < 0.0 {
                    return Some(WasiMixerResponse::Error {
                        stream_id: None,
                        code: WasiMixerErrorCode::InvalidVolume,
                        message: String::from("volume must be finite and non-negative"),
                    });
                }
                let pcm_format = PcmFormat {
                    rate,
                    channels,
                    sample_format: sample_format.into(),
                };
                let mut config = StreamConfig::with_defaults(pcm_format);
                config.muted = muted;
                config.channel_volumes = [volume; crate::mixer::MAX_CHANNELS];
                match mixer.open_stream(self.client_id, config) {
                    Ok(stream_id) => {
                        self.streams.insert(stream_id);
                        let cap = mixer
                            .snapshot(stream_id)
                            .map(|s| s.ring_capacity_bytes as u32)
                            .unwrap_or(MAX_STREAM_RING_BYTES as u32);
                        Some(WasiMixerResponse::StreamOpened {
                            stream_id,
                            ring_capacity_bytes: cap,
                        })
                    }
                    Err(err) => Some(map_mixer_error(None, err)),
                }
            }
            WasiMixerRequest::WritePcm { stream_id, samples } => {
                if !self.streams.contains(&stream_id) {
                    return Some(unknown_stream_error(stream_id));
                }
                if samples.len() > MAX_WASI_PCM_BYTES {
                    return Some(WasiMixerResponse::Error {
                        stream_id: Some(stream_id),
                        code: WasiMixerErrorCode::InvalidRequest,
                        message: format!(
                            "PCM write {} bytes exceeds maximum {MAX_WASI_PCM_BYTES}",
                            samples.len()
                        ),
                    });
                }
                Some(self.push_pcm_slice(mixer, stream_id, &samples))
            }
            WasiMixerRequest::SubmitSharedPcm {
                stream_id,
                offset: _,
                len,
            } => {
                if !self.streams.contains(&stream_id) {
                    return Some(unknown_stream_error(stream_id));
                }
                if len as usize > MAX_WASI_PCM_BYTES {
                    return Some(WasiMixerResponse::Error {
                        stream_id: Some(stream_id),
                        code: WasiMixerErrorCode::InvalidRequest,
                        message: format!(
                            "shared PCM read {len} bytes exceeds maximum {MAX_WASI_PCM_BYTES}"
                        ),
                    });
                }
                let Some(bytes) = shared_pcm else {
                    return Some(WasiMixerResponse::Error {
                        stream_id: Some(stream_id),
                        code: WasiMixerErrorCode::InvalidRequest,
                        message: String::from(
                            "SubmitSharedPcm requires a shared-buffer attachment",
                        ),
                    });
                };
                Some(self.push_pcm_slice(mixer, stream_id, bytes))
            }
            WasiMixerRequest::SetPaused { stream_id, paused } => {
                if !self.streams.contains(&stream_id) {
                    return Some(unknown_stream_error(stream_id));
                }
                Some(match mixer.set_corked(stream_id, paused) {
                    Ok(()) => WasiMixerResponse::Ok { stream_id },
                    Err(err) => map_mixer_error(Some(stream_id), err),
                })
            }
            WasiMixerRequest::SetVolume {
                stream_id,
                volume,
                muted,
            } => {
                if !self.streams.contains(&stream_id) {
                    return Some(unknown_stream_error(stream_id));
                }
                if let Err(err) = mixer.set_uniform_volume(stream_id, volume) {
                    return Some(map_mixer_error(Some(stream_id), err));
                }
                if let Err(err) = mixer.set_muted(stream_id, muted) {
                    return Some(map_mixer_error(Some(stream_id), err));
                }
                Some(WasiMixerResponse::Ok { stream_id })
            }
            WasiMixerRequest::FlushStream { stream_id } => {
                if !self.streams.contains(&stream_id) {
                    return Some(unknown_stream_error(stream_id));
                }
                self.pending_drains.remove(&stream_id);
                Some(match mixer.flush_stream(stream_id) {
                    Ok(()) => WasiMixerResponse::Ok { stream_id },
                    Err(err) => map_mixer_error(Some(stream_id), err),
                })
            }
            WasiMixerRequest::DrainStream { stream_id } => {
                if !self.streams.contains(&stream_id) {
                    return Some(unknown_stream_error(stream_id));
                }
                match mixer.start_drain(stream_id) {
                    Ok(true) => {
                        self.streams.remove(&stream_id);
                        Some(WasiMixerResponse::StreamDrained { stream_id })
                    }
                    Ok(false) => {
                        self.pending_drains.insert(stream_id, ());
                        None
                    }
                    Err(err) => Some(map_mixer_error(Some(stream_id), err)),
                }
            }
            WasiMixerRequest::CloseStream { stream_id } => {
                if !self.streams.remove(&stream_id) {
                    return Some(unknown_stream_error(stream_id));
                }
                self.pending_drains.remove(&stream_id);
                Some(match mixer.close_stream(stream_id) {
                    Ok(()) => WasiMixerResponse::Ok { stream_id },
                    Err(err) => map_mixer_error(Some(stream_id), err),
                })
            }
            WasiMixerRequest::GetLatency { stream_id } => {
                if !self.streams.contains(&stream_id) {
                    return Some(unknown_stream_error(stream_id));
                }
                Some(match mixer.snapshot(stream_id) {
                    Ok(snap) => WasiMixerResponse::Latency {
                        stream_id,
                        queued_bytes: snap.queued_bytes as u32,
                        writable_bytes: snap.writable_bytes as u32,
                        played_frames: snap.played_frames,
                        underruns: snap.underruns,
                        device_latency_usec: mixer.device_latency_usec(),
                    },
                    Err(err) => map_mixer_error(Some(stream_id), err),
                })
            }
        }
    }

    fn push_pcm_slice(
        &self,
        mixer: &mut MixerEngine,
        stream_id: u64,
        bytes: &[u8],
    ) -> WasiMixerResponse {
        match mixer.push_pcm(stream_id, bytes) {
            Ok(writable) => WasiMixerResponse::PcmAck {
                stream_id,
                accepted_bytes: bytes.len() as u32,
                writable_bytes: writable as u32,
            },
            Err(err) => map_mixer_error(Some(stream_id), err),
        }
    }
}

fn unknown_stream_error(stream_id: u64) -> WasiMixerResponse {
    WasiMixerResponse::Error {
        stream_id: Some(stream_id),
        code: WasiMixerErrorCode::UnknownStream,
        message: format!("unknown stream {stream_id}"),
    }
}

fn map_mixer_error(stream_id: Option<u64>, err: MixerError) -> WasiMixerResponse {
    let code = match err {
        MixerError::TooManyStreams { .. } => WasiMixerErrorCode::TooManyStreams,
        MixerError::InvalidFormat { .. }
        | MixerError::RingCapacityExceeded { .. }
        | MixerError::UnsupportedDeviceFormat => WasiMixerErrorCode::InvalidFormat,
        MixerError::UnknownStream { .. } => WasiMixerErrorCode::UnknownStream,
        MixerError::BufferFull { .. } => WasiMixerErrorCode::BufferFull,
        MixerError::UnalignedPcm { .. } => WasiMixerErrorCode::UnalignedPcm,
        MixerError::InvalidVolume => WasiMixerErrorCode::InvalidVolume,
    };
    WasiMixerResponse::Error {
        stream_id,
        code,
        message: err.to_string(),
    }
}

/// Typed async client helper for WASI components talking to `audio-mixer` over
/// `helios:system/ipc.endpoint`.
pub struct WasiMixerClient {
    endpoint: Endpoint,
    decoder: WasiFrameDecoder,
}

impl WasiMixerClient {
    /// Wraps an already-connected `helios:system/ipc.endpoint`.
    #[must_use]
    pub const fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            decoder: WasiFrameDecoder::new(),
        }
    }

    /// Sends a request without capability attachments and awaits the next response.
    pub async fn call(
        &mut self,
        request: &WasiMixerRequest,
    ) -> Result<WasiMixerResponse, WasiClientError> {
        let frame = encode_frame(request)?;
        self.endpoint.write(frame).await?;
        self.read_response().await
    }

    /// Submits PCM from a `SharedBuffer` via `ipc.send-message` and awaits `PcmAck`.
    pub async fn submit_shared_pcm(
        &mut self,
        stream_id: u64,
        buffer: SharedBuffer,
        offset: u64,
        len: u32,
    ) -> Result<WasiMixerResponse, WasiClientError> {
        let frame = encode_frame(&WasiMixerRequest::SubmitSharedPcm {
            stream_id,
            offset,
            len,
        })?;
        self.endpoint
            .send_message(frame, vec![Attachment::SharedBuffer(buffer)])
            .await?;
        self.read_response().await
    }

    async fn read_response(&mut self) -> Result<WasiMixerResponse, WasiClientError> {
        loop {
            if let Some(resp) = self.decoder.next_frame()? {
                return Ok(resp);
            }
            let Some(chunk) = self.endpoint.read(64 * 1024).await? else {
                return Err(WasiClientError::Closed);
            };
            self.decoder.push(&chunk)?;
        }
    }
}

/// Errors returned by [`WasiMixerClient`].
#[derive(Debug, thiserror::Error)]
pub enum WasiClientError {
    #[error("IPC transport error: {0:?}")]
    Ipc(helios_api::ipc::IpcError),
    #[error("WASI mixer framing error: {0}")]
    Proto(#[from] WasiProtoError),
    #[error("audio mixer closed the IPC endpoint")]
    Closed,
}

impl From<helios_api::ipc::IpcError> for WasiClientError {
    fn from(value: helios_api::ipc::IpcError) -> Self {
        Self::Ipc(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_mixer() -> MixerEngine {
        MixerEngine::new(PcmFormat {
            rate: 48_000,
            channels: 2,
            sample_format: PcmSampleFormat::Signed16Le,
        })
        .unwrap()
    }

    #[test]
    fn frame_roundtrip_and_oversized_rejection() {
        let req = WasiMixerRequest::OpenStream {
            rate: 44_100,
            channels: 2,
            sample_format: WireSampleFormat::Signed16Le,
            volume: 0.75,
            muted: false,
        };
        let encoded = encode_frame(&req).unwrap();
        let mut dec = WasiFrameDecoder::new();
        dec.push(&encoded[..3]).unwrap();
        assert!(dec.next_frame::<WasiMixerRequest>().unwrap().is_none());
        dec.push(&encoded[3..]).unwrap();
        assert_eq!(dec.next_frame::<WasiMixerRequest>().unwrap(), Some(req));

        // Oversized header rejected immediately without allocation panic.
        let bad_len = ((MAX_WASI_FRAME_BYTES as u32) + 1).to_le_bytes();
        dec.push(&bad_len).unwrap();
        assert!(matches!(
            dec.next_frame::<WasiMixerRequest>(),
            Err(WasiProtoError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn wasi_session_lifecycle_pause_volume_drain_and_client_cleanup() {
        let mut mixer = test_mixer();
        let mut session = WasiSession::new(7);

        let hello = session
            .handle_request(
                &mut mixer,
                WasiMixerRequest::Hello {
                    protocol_version: WASI_MIXER_PROTOCOL_VERSION,
                    client_name: String::from("test-wasi-player"),
                },
                None,
            )
            .unwrap();
        assert!(matches!(hello, WasiMixerResponse::HelloAck { .. }));
        assert_eq!(session.client_name(), "test-wasi-player");

        let opened = session
            .handle_request(
                &mut mixer,
                WasiMixerRequest::OpenStream {
                    rate: 48_000,
                    channels: 2,
                    sample_format: WireSampleFormat::Signed16Le,
                    volume: 1.0,
                    muted: false,
                },
                None,
            )
            .unwrap();
        let WasiMixerResponse::StreamOpened { stream_id, .. } = opened else {
            panic!("expected StreamOpened, got {opened:?}");
        };

        // Write 2 frames (8 bytes), pause, resume, drain.
        let ack = session
            .handle_request(
                &mut mixer,
                WasiMixerRequest::WritePcm {
                    stream_id,
                    samples: vec![0x10, 0x00, 0x10, 0x00, 0x20, 0x00, 0x20, 0x00],
                },
                None,
            )
            .unwrap();
        assert!(matches!(
            ack,
            WasiMixerResponse::PcmAck {
                accepted_bytes: 8,
                ..
            }
        ));

        let paused = session
            .handle_request(
                &mut mixer,
                WasiMixerRequest::SetPaused {
                    stream_id,
                    paused: true,
                },
                None,
            )
            .unwrap();
        assert_eq!(paused, WasiMixerResponse::Ok { stream_id });

        let vol = session
            .handle_request(
                &mut mixer,
                WasiMixerRequest::SetVolume {
                    stream_id,
                    volume: 0.5,
                    muted: false,
                },
                None,
            )
            .unwrap();
        assert_eq!(vol, WasiMixerResponse::Ok { stream_id });

        // Drain defers while samples remain, then resolves once mixed out.
        assert!(
            session
                .handle_request(
                    &mut mixer,
                    WasiMixerRequest::DrainStream { stream_id },
                    None
                )
                .is_none()
        );
        let mut out = Vec::new();
        let report = mixer.mix_period(4, &mut out);
        assert_eq!(report.drained, vec![stream_id]);
        assert!(session.take_pending_drain(stream_id));
        assert_eq!(mixer.stream_count(), 0);
    }

    #[test]
    fn wasi_session_shared_pcm_latency_flush_and_error_guards() {
        let mut mixer = test_mixer();
        let mut session = WasiSession::new(3);

        // Version mismatch returns structured UnsupportedVersion error.
        let bad_ver = session
            .handle_request(
                &mut mixer,
                WasiMixerRequest::Hello {
                    protocol_version: 99,
                    client_name: String::from("bad"),
                },
                None,
            )
            .unwrap();
        assert!(matches!(
            bad_ver,
            WasiMixerResponse::Error {
                code: WasiMixerErrorCode::UnsupportedVersion,
                ..
            }
        ));

        let opened = session
            .handle_request(
                &mut mixer,
                WasiMixerRequest::OpenStream {
                    rate: 48_000,
                    channels: 2,
                    sample_format: WireSampleFormat::Signed16Le,
                    volume: 1.0,
                    muted: false,
                },
                None,
            )
            .unwrap();
        let WasiMixerResponse::StreamOpened { stream_id, .. } = opened else {
            panic!("expected StreamOpened");
        };

        // SubmitSharedPcm without attachment fails cleanly.
        let missing = session
            .handle_request(
                &mut mixer,
                WasiMixerRequest::SubmitSharedPcm {
                    stream_id,
                    offset: 0,
                    len: 8,
                },
                None,
            )
            .unwrap();
        assert!(matches!(
            missing,
            WasiMixerResponse::Error {
                code: WasiMixerErrorCode::InvalidRequest,
                ..
            }
        ));

        // SubmitSharedPcm with attached buffer bytes succeeds and updates latency.
        let ok = session
            .handle_request(
                &mut mixer,
                WasiMixerRequest::SubmitSharedPcm {
                    stream_id,
                    offset: 0,
                    len: 8,
                },
                Some(&[1, 0, 1, 0, 2, 0, 2, 0]),
            )
            .unwrap();
        assert!(matches!(
            ok,
            WasiMixerResponse::PcmAck {
                accepted_bytes: 8,
                ..
            }
        ));

        let lat = session
            .handle_request(&mut mixer, WasiMixerRequest::GetLatency { stream_id }, None)
            .unwrap();
        assert!(matches!(
            lat,
            WasiMixerResponse::Latency {
                queued_bytes: 8,
                ..
            }
        ));

        let flushed = session
            .handle_request(
                &mut mixer,
                WasiMixerRequest::FlushStream { stream_id },
                None,
            )
            .unwrap();
        assert_eq!(flushed, WasiMixerResponse::Ok { stream_id });
        assert_eq!(mixer.snapshot(stream_id).unwrap().queued_bytes, 0);

        let closed = session
            .handle_request(
                &mut mixer,
                WasiMixerRequest::CloseStream { stream_id },
                None,
            )
            .unwrap();
        assert_eq!(closed, WasiMixerResponse::Ok { stream_id });
        assert_eq!(mixer.stream_count(), 0);
    }
}
