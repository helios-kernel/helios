//! Typed errors for the user-mode `audio-mixer` plugin.

use thiserror::Error;

/// Errors returned by the bounded PCM [`crate::mixer::MixerEngine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum MixerError {
    #[error("stream limit reached ({max} concurrent streams maximum)")]
    TooManyStreams { max: usize },
    #[error("invalid audio format (rate={rate}, channels={channels}): {detail}")]
    InvalidFormat {
        rate: u32,
        channels: u8,
        detail: &'static str,
    },
    #[error("requested ring capacity {requested} bytes exceeds maximum {max} bytes")]
    RingCapacityExceeded { requested: usize, max: usize },
    #[error("unknown playback stream {id}")]
    UnknownStream { id: u64 },
    #[error("stream {id} buffer full (needed {needed} bytes, {free} free)")]
    BufferFull { id: u64, needed: usize, free: usize },
    #[error("PCM payload length {len} is not a multiple of frame size {frame_bytes} bytes")]
    UnalignedPcm { len: usize, frame_bytes: usize },
    #[error("invalid volume value (must be finite and non-negative)")]
    InvalidVolume,
    #[error("sound device does not expose any mixer-supported playback format")]
    UnsupportedDeviceFormat,
}

/// Errors encoding or decoding framed WASI mixer IPC messages.
#[derive(Debug, Error)]
pub enum WasiProtoError {
    #[error("WASI mixer frame length {len} exceeds maximum {max} bytes")]
    FrameTooLarge { len: usize, max: usize },
    #[error("failed to encode WASI mixer frame: {0}")]
    Encode(#[from] postcard::Error),
    #[error("failed to decode WASI mixer frame: {0}")]
    Decode(postcard::Error),
    #[error("client exceeded maximum concurrent streams")]
    StreamLimitExceeded,
    #[error("invalid WASI mixer request: {detail}")]
    InvalidRequest { detail: &'static str },
}

/// Errors parsing or framing PulseAudio native protocol packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum PulseError {
    #[error("PulseAudio frame length {len} exceeds maximum {max} bytes")]
    FrameTooLarge { len: usize, max: usize },
    #[error("unexpected end of PulseAudio frame")]
    TruncatedFrame,
    #[error("unsupported PulseAudio packet flags {flags:#x}")]
    UnsupportedPacketFlags { flags: u32 },
    #[error("unexpected PulseAudio tag byte {tag:#x} (expected {expected})")]
    UnexpectedTag { tag: u8, expected: &'static str },
    #[error("PulseAudio string exceeded maximum {max} bytes")]
    StringTooLong { max: usize },
    #[error("PulseAudio string is not valid UTF-8 or missing NUL terminator")]
    InvalidString,
    #[error("PulseAudio proplist or format list exceeded maximum {max} entries")]
    CollectionTooLarge { max: usize },
    #[error("PulseAudio protocol violation: {detail}")]
    ProtocolViolation { detail: &'static str },
    #[error("PulseAudio sample spec invalid: {detail}")]
    InvalidSampleSpec { detail: &'static str },
    #[error("unknown PulseAudio playback channel {channel}")]
    UnknownChannel { channel: u32 },
}
