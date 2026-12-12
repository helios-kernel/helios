//! Minimal PulseAudio native protocol (`pstream` + `tagstruct`) over the
//! cross-ABI `AF_UNIX` socket bridge (`/run/pulse/native`).
//!
//! Targets Chromium's `libpulse` audio output backend and standard PulseAudio
//! clients: negotiates non-SHM inline PCM framing in `PA_COMMAND_AUTH`, serves
//! server/sink discovery, creates/corks/flushes/drains/deletes playback
//! streams backed by [`MixerEngine`], reports playback latency, and emits
//! `PA_COMMAND_REQUEST` / `PA_COMMAND_UNDERFLOW` notifications.

use std::collections::{BTreeMap, VecDeque};

use crate::error::PulseError;
use crate::mixer::{
    MAX_CHANNELS, MAX_STREAM_RING_BYTES, MixerEngine, PcmFormat, PcmSampleFormat, StreamConfig,
};

/// Default Linux container socket bridge path for PulseAudio native clients.
pub const PULSE_NATIVE_SOCKET_PATH: &str = "/run/pulse/native";

/// Default IPC grant name for a pre-wired PulseAudio endpoint.
pub const PULSE_NATIVE_CHANNEL: &str = "pulse-native";

/// PulseAudio native protocol version advertised by the server (v35).
pub const PA_PROTOCOL_VERSION: u32 = 35;

/// Fixed byte length of the `pstream` packet descriptor header.
pub const PA_PSTREAM_DESCRIPTOR_SIZE: usize = 20;

/// Special `pstream` channel indicating a control `tagstruct` packet.
pub const PA_CHANNEL_CONTROL: u32 = u32::MAX;

/// Maximum PulseAudio packet payload accepted (256 KiB).
pub const MAX_PA_FRAME_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 string length accepted inside a `tagstruct`.
pub const MAX_PA_STRING_BYTES: usize = 4096;

/// Maximum entries accepted inside one `PA_TAG_PROPLIST`.
pub const MAX_PA_PROPLIST_ENTRIES: usize = 64;

/// Maximum `FormatInfo` entries accepted inside `CREATE_PLAYBACK_STREAM`.
pub const MAX_PA_FORMAT_INFOS: usize = 16;

/// Default PulseAudio sink name exported by the mixer.
pub const DEFAULT_SINK_NAME: &str = "helios_default_sink";

/// Unity volume in PulseAudio fixed-point (`0x10000`).
pub const PA_VOLUME_NORM: u32 = 0x0001_0000;

const PA_FLAG_SHMMASK: u32 = 0xFF00_0000;
const PA_FLAG_SEEKMASK: u32 = 0x0000_00FF;
const PA_VERSION_FLAG_MASK: u32 = 0x0000_FFFF;

const PA_ENCODING_PCM: u8 = 1;
const PA_SINK_RUNNING: u32 = 0;

/// PulseAudio native protocol command opcodes.
pub mod cmd {
    pub const ERROR: u32 = 0;
    pub const REPLY: u32 = 2;
    pub const CREATE_PLAYBACK_STREAM: u32 = 3;
    pub const DELETE_PLAYBACK_STREAM: u32 = 4;
    pub const CREATE_RECORD_STREAM: u32 = 5;
    pub const EXIT: u32 = 7;
    pub const AUTH: u32 = 8;
    pub const SET_CLIENT_NAME: u32 = 9;
    pub const LOOKUP_SINK: u32 = 10;
    pub const DRAIN_PLAYBACK_STREAM: u32 = 12;
    pub const GET_PLAYBACK_LATENCY: u32 = 14;
    pub const GET_SERVER_INFO: u32 = 19;
    pub const GET_SINK_INFO: u32 = 20;
    pub const GET_SINK_INFO_LIST: u32 = 21;
    pub const GET_SOURCE_INFO: u32 = 22;
    pub const GET_SOURCE_INFO_LIST: u32 = 23;
    pub const SUBSCRIBE: u32 = 34;
    pub const SET_SINK_INPUT_VOLUME: u32 = 36;
    pub const CORK_PLAYBACK_STREAM: u32 = 40;
    pub const FLUSH_PLAYBACK_STREAM: u32 = 41;
    pub const TRIGGER_PLAYBACK_STREAM: u32 = 42;
    pub const SET_PLAYBACK_STREAM_NAME: u32 = 45;
    pub const PREBUF_PLAYBACK_STREAM: u32 = 59;
    pub const REQUEST: u32 = 61;
    pub const UNDERFLOW: u32 = 63;
    pub const SET_SINK_INPUT_MUTE: u32 = 69;
    pub const STARTED: u32 = 81;
}

/// PulseAudio error codes (`pa_error_code_t`).
pub mod err {
    pub const COMMAND: u32 = 2;
    pub const INVALID: u32 = 3;
    pub const NOENTITY: u32 = 5;
    pub const PROTOCOL: u32 = 7;
    pub const INTERNAL: u32 = 10;
    pub const VERSION: u32 = 17;
    pub const TOOLARGE: u32 = 18;
    pub const NOTSUPPORTED: u32 = 19;
}

/// PulseAudio sample format codes (`pa_sample_format_t`).
pub mod sample_fmt {
    pub const U8: u8 = 0;
    pub const S16LE: u8 = 3;
    pub const S16BE: u8 = 4;
    pub const FLOAT32LE: u8 = 5;
    pub const FLOAT32BE: u8 = 6;
    pub const S32LE: u8 = 7;
    pub const S32BE: u8 = 8;
    pub const S24LE: u8 = 9;
    pub const S24_32LE: u8 = 11;
}

/// PulseAudio `tagstruct` wire type tags.
mod tag {
    pub const STRING: u8 = b't';
    pub const STRING_NULL: u8 = b'N';
    pub const U32: u8 = b'L';
    pub const U8: u8 = b'B';
    pub const U64: u8 = b'R';
    pub const S64: u8 = b'r';
    pub const SAMPLE_SPEC: u8 = b'a';
    pub const ARBITRARY: u8 = b'x';
    pub const BOOLEAN_TRUE: u8 = b'1';
    pub const BOOLEAN_FALSE: u8 = b'0';
    pub const TIMEVAL: u8 = b'T';
    pub const USEC: u8 = b'U';
    pub const CHANNEL_MAP: u8 = b'm';
    pub const CVOLUME: u8 = b'v';
    pub const PROPLIST: u8 = b'P';
    pub const VOLUME: u8 = b'V';
    pub const FORMAT_INFO: u8 = b'f';
}

/// Parsed 20-byte `pstream` packet descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PstreamDescriptor {
    pub length: u32,
    pub channel: u32,
    pub offset: i64,
    pub flags: u32,
}

impl PstreamDescriptor {
    /// Decodes a 20-byte big-endian descriptor.
    pub fn decode(bytes: &[u8; PA_PSTREAM_DESCRIPTOR_SIZE]) -> Result<Self, PulseError> {
        let length = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let channel = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let offset = i64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let flags = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if (length as usize) > MAX_PA_FRAME_BYTES {
            return Err(PulseError::FrameTooLarge {
                len: length as usize,
                max: MAX_PA_FRAME_BYTES,
            });
        }
        if (flags & PA_FLAG_SHMMASK) != 0 {
            return Err(PulseError::UnsupportedPacketFlags { flags });
        }
        if (flags & !PA_FLAG_SEEKMASK) != 0 {
            return Err(PulseError::UnsupportedPacketFlags { flags });
        }
        Ok(Self {
            length,
            channel,
            offset,
            flags,
        })
    }

    /// Encodes a 20-byte big-endian descriptor.
    #[must_use]
    pub fn encode(self) -> [u8; PA_PSTREAM_DESCRIPTOR_SIZE] {
        let mut out = [0u8; PA_PSTREAM_DESCRIPTOR_SIZE];
        out[0..4].copy_from_slice(&self.length.to_be_bytes());
        out[4..8].copy_from_slice(&self.channel.to_be_bytes());
        out[8..16].copy_from_slice(&self.offset.to_be_bytes());
        out[16..20].copy_from_slice(&self.flags.to_be_bytes());
        out
    }
}

/// Complete decoded `pstream` packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PstreamPacket {
    pub descriptor: PstreamDescriptor,
    pub payload: Vec<u8>,
}

/// Bounded incremental decoder for PulseAudio `pstream` frames.
#[derive(Default)]
pub struct PstreamDecoder {
    buf: Vec<u8>,
}

impl PstreamDecoder {
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Appends raw socket bytes while enforcing the maximum frame buffer bound.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), PulseError> {
        let next_len = self.buf.len().saturating_add(bytes.len());
        if next_len > PA_PSTREAM_DESCRIPTOR_SIZE + MAX_PA_FRAME_BYTES {
            self.buf.clear();
            return Err(PulseError::FrameTooLarge {
                len: next_len,
                max: MAX_PA_FRAME_BYTES,
            });
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Pops and returns the next complete packet if buffered.
    pub fn next_packet(&mut self) -> Result<Option<PstreamPacket>, PulseError> {
        if self.buf.len() < PA_PSTREAM_DESCRIPTOR_SIZE {
            return Ok(None);
        }
        let header: [u8; PA_PSTREAM_DESCRIPTOR_SIZE] = self.buf[..PA_PSTREAM_DESCRIPTOR_SIZE]
            .try_into()
            .expect("slice length checked");
        let descriptor = PstreamDescriptor::decode(&header)?;
        let total = PA_PSTREAM_DESCRIPTOR_SIZE + descriptor.length as usize;
        if self.buf.len() < total {
            return Ok(None);
        }
        let payload = self.buf[PA_PSTREAM_DESCRIPTOR_SIZE..total].to_vec();
        self.buf.drain(..total);
        Ok(Some(PstreamPacket {
            descriptor,
            payload,
        }))
    }
}

/// Encodes a control `tagstruct` packet with `channel = PA_CHANNEL_CONTROL`.
#[must_use]
pub fn encode_control_packet(payload: &[u8]) -> Vec<u8> {
    let desc = PstreamDescriptor {
        length: payload.len() as u32,
        channel: PA_CHANNEL_CONTROL,
        offset: 0,
        flags: 0,
    };
    let mut out = Vec::with_capacity(PA_PSTREAM_DESCRIPTOR_SIZE + payload.len());
    out.extend_from_slice(&desc.encode());
    out.extend_from_slice(payload);
    out
}

/// Encodes a PCM memblock packet on playback `channel`.
#[must_use]
pub fn encode_pcm_packet(channel: u32, pcm: &[u8]) -> Vec<u8> {
    let desc = PstreamDescriptor {
        length: pcm.len() as u32,
        channel,
        offset: 0,
        flags: 0,
    };
    let mut out = Vec::with_capacity(PA_PSTREAM_DESCRIPTOR_SIZE + pcm.len());
    out.extend_from_slice(&desc.encode());
    out.extend_from_slice(pcm);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaSampleSpec {
    pub format: u8,
    pub channels: u8,
    pub rate: u32,
}

impl PaSampleSpec {
    fn from_mixer(fmt: PcmFormat) -> Self {
        let format = match fmt.sample_format {
            PcmSampleFormat::Unsigned8 => sample_fmt::U8,
            PcmSampleFormat::Signed16Le => sample_fmt::S16LE,
            PcmSampleFormat::Signed16Be => sample_fmt::S16BE,
            PcmSampleFormat::Float32Le => sample_fmt::FLOAT32LE,
            PcmSampleFormat::Float32Be => sample_fmt::FLOAT32BE,
            PcmSampleFormat::Signed32Le => sample_fmt::S32LE,
            PcmSampleFormat::Signed32Be => sample_fmt::S32BE,
            PcmSampleFormat::Signed24Le => sample_fmt::S24LE,
            PcmSampleFormat::Signed24In32Le => sample_fmt::S24_32LE,
            _ => sample_fmt::S16LE,
        };
        Self {
            format,
            channels: fmt.channels,
            rate: fmt.rate,
        }
    }

    fn to_pcm_format(self) -> Result<PcmFormat, PulseError> {
        let sample_format = match self.format {
            sample_fmt::U8 => PcmSampleFormat::Unsigned8,
            sample_fmt::S16LE => PcmSampleFormat::Signed16Le,
            sample_fmt::S16BE => PcmSampleFormat::Signed16Be,
            sample_fmt::FLOAT32LE => PcmSampleFormat::Float32Le,
            sample_fmt::FLOAT32BE => PcmSampleFormat::Float32Be,
            sample_fmt::S32LE => PcmSampleFormat::Signed32Le,
            sample_fmt::S32BE => PcmSampleFormat::Signed32Be,
            sample_fmt::S24LE => PcmSampleFormat::Signed24Le,
            sample_fmt::S24_32LE => PcmSampleFormat::Signed24In32Le,
            _ => {
                return Err(PulseError::InvalidSampleSpec {
                    detail: "unsupported PulseAudio PCM sample format",
                });
            }
        };
        let fmt = PcmFormat {
            rate: self.rate,
            channels: self.channels,
            sample_format,
        };
        fmt.validate().map_err(|_| PulseError::InvalidSampleSpec {
            detail: "sample rate or channel count out of range",
        })?;
        Ok(fmt)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaChannelMap {
    pub channels: u8,
    pub map: [u8; MAX_CHANNELS],
}

impl PaChannelMap {
    fn default_for(channels: u8) -> Self {
        let mut map = [0u8; MAX_CHANNELS];
        if channels == 1 {
            map[0] = 0; // PA_CHANNEL_POSITION_MONO
        } else {
            for (idx, slot) in map.iter_mut().take(usize::from(channels)).enumerate() {
                *slot = (idx + 1) as u8; // FRONT_LEFT = 1, FRONT_RIGHT = 2, ...
            }
        }
        Self { channels, map }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaCVolume {
    pub channels: u8,
    pub values: [u32; MAX_CHANNELS],
}

impl PaCVolume {
    fn normal(channels: u8) -> Self {
        Self {
            channels,
            values: [PA_VOLUME_NORM; MAX_CHANNELS],
        }
    }

    fn to_linear_gains(&self) -> [f32; MAX_CHANNELS] {
        let mut out = [1.0_f32; MAX_CHANNELS];
        for (idx, slot) in out.iter_mut().take(usize::from(self.channels)).enumerate() {
            // PulseAudio maps volume linearly / cubically; clamping normalized linear ratio keeps
            // Unity (0x10000) == 1.0 and Muted (0) == 0.0 cleanly.
            *slot = (self.values[idx] as f64 / f64::from(PA_VOLUME_NORM)) as f32;
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaTimeval {
    pub sec: u32,
    pub usec: u32,
}

/// Big-endian PulseAudio `tagstruct` encoder.
#[derive(Default)]
pub struct TagWriter {
    buf: Vec<u8>,
}

impl TagWriter {
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn put_u32(&mut self, v: u32) {
        self.buf.push(tag::U32);
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_u8(&mut self, v: u8) {
        self.buf.push(tag::U8);
        self.buf.push(v);
    }

    pub fn put_u64(&mut self, v: u64) {
        self.buf.push(tag::U64);
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_s64(&mut self, v: i64) {
        self.buf.push(tag::S64);
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_usec(&mut self, v: u64) {
        self.buf.push(tag::USEC);
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_bool(&mut self, v: bool) {
        self.buf.push(if v {
            tag::BOOLEAN_TRUE
        } else {
            tag::BOOLEAN_FALSE
        });
    }

    pub fn put_string(&mut self, s: Option<&str>) {
        match s {
            Some(text) => {
                self.buf.push(tag::STRING);
                self.buf.extend_from_slice(text.as_bytes());
                self.buf.push(0);
            }
            None => self.buf.push(tag::STRING_NULL),
        }
    }

    pub fn put_arbitrary(&mut self, data: &[u8]) {
        self.buf.push(tag::ARBITRARY);
        self.buf
            .extend_from_slice(&(data.len() as u32).to_be_bytes());
        self.buf.extend_from_slice(data);
    }

    pub fn put_sample_spec(&mut self, spec: PaSampleSpec) {
        self.buf.push(tag::SAMPLE_SPEC);
        self.buf.push(spec.format);
        self.buf.push(spec.channels);
        self.buf.extend_from_slice(&spec.rate.to_be_bytes());
    }

    pub fn put_channel_map(&mut self, map: &PaChannelMap) {
        self.buf.push(tag::CHANNEL_MAP);
        self.buf.push(map.channels);
        self.buf
            .extend_from_slice(&map.map[..usize::from(map.channels)]);
    }

    pub fn put_cvolume(&mut self, vol: &PaCVolume) {
        self.buf.push(tag::CVOLUME);
        self.buf.push(vol.channels);
        for &v in vol.values.iter().take(usize::from(vol.channels)) {
            self.buf.extend_from_slice(&v.to_be_bytes());
        }
    }

    pub fn put_volume(&mut self, volume: u32) {
        self.buf.push(tag::VOLUME);
        self.buf.extend_from_slice(&volume.to_be_bytes());
    }

    pub fn put_timeval(&mut self, tv: PaTimeval) {
        self.buf.push(tag::TIMEVAL);
        self.buf.extend_from_slice(&tv.sec.to_be_bytes());
        self.buf.extend_from_slice(&tv.usec.to_be_bytes());
    }

    pub fn put_proplist(&mut self, entries: &[(&str, &str)]) {
        self.buf.push(tag::PROPLIST);
        for &(key, value) in entries {
            self.put_string(Some(key));
            let mut val_bytes = value.as_bytes().to_vec();
            val_bytes.push(0);
            self.put_u32(val_bytes.len() as u32);
            self.put_arbitrary(&val_bytes);
        }
        self.put_string(None);
    }

    pub fn put_format_info(&mut self, encoding: u8, proplist: &[(&str, &str)]) {
        self.buf.push(tag::FORMAT_INFO);
        self.put_u8(encoding);
        self.put_proplist(proplist);
    }
}

/// Bounds-checked big-endian PulseAudio `tagstruct` decoder.
pub struct TagReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> TagReader<'a> {
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], PulseError> {
        let end = self.pos.checked_add(n).ok_or(PulseError::TruncatedFrame)?;
        if end > self.bytes.len() {
            return Err(PulseError::TruncatedFrame);
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn expect_tag(
        &mut self,
        expected_tag: u8,
        expected_name: &'static str,
    ) -> Result<(), PulseError> {
        let b = self.take(1)?[0];
        if b != expected_tag {
            return Err(PulseError::UnexpectedTag {
                tag: b,
                expected: expected_name,
            });
        }
        Ok(())
    }

    pub fn get_u32(&mut self) -> Result<u32, PulseError> {
        self.expect_tag(tag::U32, "u32")?;
        let raw = self.take(4)?;
        Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    pub fn get_u8(&mut self) -> Result<u8, PulseError> {
        self.expect_tag(tag::U8, "u8")?;
        Ok(self.take(1)?[0])
    }

    pub fn get_bool(&mut self) -> Result<bool, PulseError> {
        let b = self.take(1)?[0];
        match b {
            tag::BOOLEAN_TRUE => Ok(true),
            tag::BOOLEAN_FALSE => Ok(false),
            other => Err(PulseError::UnexpectedTag {
                tag: other,
                expected: "bool",
            }),
        }
    }

    pub fn get_string(&mut self) -> Result<Option<String>, PulseError> {
        let b = self.take(1)?[0];
        match b {
            tag::STRING_NULL => Ok(None),
            tag::STRING => {
                let remaining = &self.bytes[self.pos..];
                let Some(nul) = remaining.iter().position(|&c| c == 0) else {
                    return Err(PulseError::InvalidString);
                };
                if nul > MAX_PA_STRING_BYTES {
                    return Err(PulseError::StringTooLong {
                        max: MAX_PA_STRING_BYTES,
                    });
                }
                let text = core::str::from_utf8(&remaining[..nul])
                    .map_err(|_| PulseError::InvalidString)?
                    .to_owned();
                self.pos += nul + 1;
                Ok(Some(text))
            }
            other => Err(PulseError::UnexpectedTag {
                tag: other,
                expected: "string",
            }),
        }
    }

    pub fn get_arbitrary(&mut self) -> Result<Vec<u8>, PulseError> {
        self.expect_tag(tag::ARBITRARY, "arbitrary")?;
        let len_raw = self.take(4)?;
        let len = u32::from_be_bytes([len_raw[0], len_raw[1], len_raw[2], len_raw[3]]) as usize;
        if len > MAX_PA_FRAME_BYTES {
            return Err(PulseError::FrameTooLarge {
                len,
                max: MAX_PA_FRAME_BYTES,
            });
        }
        Ok(self.take(len)?.to_vec())
    }

    pub fn get_sample_spec(&mut self) -> Result<PaSampleSpec, PulseError> {
        self.expect_tag(tag::SAMPLE_SPEC, "sample_spec")?;
        let raw = self.take(6)?;
        Ok(PaSampleSpec {
            format: raw[0],
            channels: raw[1],
            rate: u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]),
        })
    }

    pub fn get_channel_map(&mut self) -> Result<PaChannelMap, PulseError> {
        self.expect_tag(tag::CHANNEL_MAP, "channel_map")?;
        let channels = self.take(1)?[0];
        if usize::from(channels) > MAX_CHANNELS {
            return Err(PulseError::InvalidSampleSpec {
                detail: "channel map exceeds maximum channels",
            });
        }
        let raw = self.take(usize::from(channels))?;
        let mut map = [0u8; MAX_CHANNELS];
        map[..usize::from(channels)].copy_from_slice(raw);
        Ok(PaChannelMap { channels, map })
    }

    pub fn get_cvolume(&mut self) -> Result<PaCVolume, PulseError> {
        self.expect_tag(tag::CVOLUME, "cvolume")?;
        let channels = self.take(1)?[0];
        if usize::from(channels) > MAX_CHANNELS {
            return Err(PulseError::InvalidSampleSpec {
                detail: "cvolume exceeds maximum channels",
            });
        }
        let mut values = [PA_VOLUME_NORM; MAX_CHANNELS];
        for slot in values.iter_mut().take(usize::from(channels)) {
            let raw = self.take(4)?;
            *slot = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        }
        Ok(PaCVolume { channels, values })
    }

    pub fn get_timeval(&mut self) -> Result<PaTimeval, PulseError> {
        self.expect_tag(tag::TIMEVAL, "timeval")?;
        let raw = self.take(8)?;
        Ok(PaTimeval {
            sec: u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]),
            usec: u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }

    pub fn get_proplist(&mut self) -> Result<Vec<(String, Vec<u8>)>, PulseError> {
        self.expect_tag(tag::PROPLIST, "proplist")?;
        let mut out = Vec::new();
        while let Some(key) = self.get_string()? {
            if out.len() >= MAX_PA_PROPLIST_ENTRIES {
                return Err(PulseError::CollectionTooLarge {
                    max: MAX_PA_PROPLIST_ENTRIES,
                });
            }
            let _declared_len = self.get_u32()?;
            let value = self.get_arbitrary()?;
            out.push((key, value));
        }
        Ok(out)
    }

    pub fn skip_format_info(&mut self) -> Result<(), PulseError> {
        self.expect_tag(tag::FORMAT_INFO, "format_info")?;
        let _encoding = self.get_u8()?;
        let _proplist = self.get_proplist()?;
        Ok(())
    }
}

/// Encodes a server-to-client `PA_COMMAND_REQUEST` packet.
#[must_use]
pub fn encode_request_packet(channel: u32, bytes: u32) -> Vec<u8> {
    let mut w = TagWriter::new();
    w.put_u32(cmd::REQUEST);
    w.put_u32(u32::MAX);
    w.put_u32(channel);
    w.put_u32(bytes);
    encode_control_packet(&w.into_bytes())
}

/// Encodes a server-to-client `PA_COMMAND_UNDERFLOW` packet.
#[must_use]
pub fn encode_underflow_packet(channel: u32, offset: i64, protocol_version: u32) -> Vec<u8> {
    let mut w = TagWriter::new();
    w.put_u32(cmd::UNDERFLOW);
    w.put_u32(u32::MAX);
    w.put_u32(channel);
    if protocol_version >= 23 {
        w.put_s64(offset);
    }
    encode_control_packet(&w.into_bytes())
}

/// Encodes a server-to-client `PA_COMMAND_STARTED` packet.
#[must_use]
pub fn encode_started_packet(channel: u32) -> Vec<u8> {
    let mut w = TagWriter::new();
    w.put_u32(cmd::STARTED);
    w.put_u32(u32::MAX);
    w.put_u32(channel);
    encode_control_packet(&w.into_bytes())
}

/// Encodes an empty `PA_COMMAND_REPLY` packet for `tag`.
#[must_use]
pub fn encode_empty_reply(tag: u32) -> Vec<u8> {
    let mut w = TagWriter::new();
    w.put_u32(cmd::REPLY);
    w.put_u32(tag);
    encode_control_packet(&w.into_bytes())
}

fn encode_error_reply(tag: u32, code: u32) -> Vec<u8> {
    let mut w = TagWriter::new();
    w.put_u32(cmd::ERROR);
    w.put_u32(tag);
    w.put_u32(code);
    encode_control_packet(&w.into_bytes())
}

#[derive(Clone, Debug)]
struct PulseStreamBinding {
    mixer_stream_id: u64,
    tlength: u32,
    started_sent: bool,
    pending_drain_tags: VecDeque<u32>,
}

/// Result of processing one PulseAudio packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PulseStep {
    /// Serialized `pstream` packets to write back to the client.
    pub outbound: Vec<Vec<u8>>,
    /// Whether the client requested `PA_COMMAND_EXIT`.
    pub should_close: bool,
}

/// Per-connection PulseAudio native protocol state machine.
pub struct PulseSession {
    client_id: u64,
    client_name: String,
    authenticated: bool,
    protocol_version: u32,
    next_channel: u32,
    channels: BTreeMap<u32, PulseStreamBinding>,
    stream_to_channel: BTreeMap<u64, u32>,
}

impl PulseSession {
    /// Creates a new PulseAudio native protocol session bound to `client_id`.
    #[must_use]
    pub fn new(client_id: u64) -> Self {
        Self {
            client_id,
            client_name: String::from("pulse-client"),
            authenticated: false,
            protocol_version: PA_PROTOCOL_VERSION,
            next_channel: 0,
            channels: BTreeMap::new(),
            stream_to_channel: BTreeMap::new(),
        }
    }

    /// Negotiated protocol version after `PA_COMMAND_AUTH`.
    #[must_use]
    pub const fn protocol_version(&self) -> u32 {
        self.protocol_version
    }

    /// Negotiated client name after `PA_COMMAND_SET_CLIENT_NAME`.
    #[must_use]
    pub fn client_name(&self) -> &str {
        &self.client_name
    }

    /// Maps a [`MixerEngine`] stream ID back to this session's PulseAudio channel.
    #[must_use]
    pub fn channel_for_stream(&self, stream_id: u64) -> Option<u32> {
        self.stream_to_channel.get(&stream_id).copied()
    }

    /// Pops all pending `PA_COMMAND_DRAIN_PLAYBACK_STREAM` tags for a drained stream.
    pub fn take_drained_replies(&mut self, stream_id: u64) -> Vec<Vec<u8>> {
        let Some(channel) = self.stream_to_channel.remove(&stream_id) else {
            return Vec::new();
        };
        let Some(mut binding) = self.channels.remove(&channel) else {
            return Vec::new();
        };
        binding
            .pending_drain_tags
            .drain(..)
            .map(encode_empty_reply)
            .collect()
    }

    /// Handles one decoded `pstream` packet (control command or PCM memblock).
    pub fn handle_packet(
        &mut self,
        mixer: &mut MixerEngine,
        packet: &PstreamPacket,
        now_usec: u64,
    ) -> Result<PulseStep, PulseError> {
        if packet.descriptor.channel != PA_CHANNEL_CONTROL {
            return self.handle_pcm_packet(mixer, packet.descriptor.channel, &packet.payload);
        }

        let mut reader = TagReader::new(&packet.payload);
        let command = reader.get_u32()?;
        let tag = reader.get_u32()?;

        if command != cmd::AUTH && !self.authenticated {
            return Err(PulseError::ProtocolViolation {
                detail: "command sent before PA_COMMAND_AUTH",
            });
        }

        let mut step = PulseStep::default();
        match command {
            cmd::AUTH => {
                let version_and_flags = reader.get_u32()?;
                let _cookie = reader.get_arbitrary()?;
                let client_ver = version_and_flags & PA_VERSION_FLAG_MASK;
                if client_ver < 8 {
                    step.outbound.push(encode_error_reply(tag, err::VERSION));
                    step.should_close = true;
                    return Ok(step);
                }
                self.authenticated = true;
                self.protocol_version = client_ver.min(PA_PROTOCOL_VERSION);
                let mut w = TagWriter::new();
                w.put_u32(cmd::REPLY);
                w.put_u32(tag);
                // Explicitly leave SHM and memfd flag bits 0 so libpulse sends
                // inline PCM frames over the Unix socket bridge.
                w.put_u32(self.protocol_version);
                step.outbound.push(encode_control_packet(&w.into_bytes()));
            }
            cmd::SET_CLIENT_NAME => {
                if self.protocol_version >= 13 {
                    let props = reader.get_proplist()?;
                    for (k, v) in props {
                        if k == "application.name" {
                            let trimmed = v.split(|&b| b == 0).next().unwrap_or(&[]);
                            if let Ok(name) = core::str::from_utf8(trimmed)
                                && !name.is_empty()
                            {
                                self.client_name = name.to_owned();
                            }
                        }
                    }
                } else if let Some(name) = reader.get_string()?
                    && !name.is_empty()
                {
                    self.client_name = name;
                }
                let mut w = TagWriter::new();
                w.put_u32(cmd::REPLY);
                w.put_u32(tag);
                w.put_u32(self.client_id as u32);
                step.outbound.push(encode_control_packet(&w.into_bytes()));
            }
            cmd::GET_SERVER_INFO => {
                let out_fmt = mixer.output_format();
                let spec = PaSampleSpec::from_mixer(out_fmt);
                let map = PaChannelMap::default_for(spec.channels);
                let mut w = TagWriter::new();
                w.put_u32(cmd::REPLY);
                w.put_u32(tag);
                w.put_string(Some("pulseaudio"));
                w.put_string(Some("16.1.0"));
                w.put_string(Some("helios"));
                w.put_string(Some("helios"));
                w.put_sample_spec(spec);
                w.put_string(Some(DEFAULT_SINK_NAME));
                w.put_string(None);
                w.put_u32(0);
                if self.protocol_version >= 15 {
                    w.put_channel_map(&map);
                }
                step.outbound.push(encode_control_packet(&w.into_bytes()));
            }
            cmd::LOOKUP_SINK => {
                let name = reader.get_string()?;
                match name.as_deref() {
                    Some(DEFAULT_SINK_NAME) | Some("@DEFAULT_SINK@") => {
                        let mut w = TagWriter::new();
                        w.put_u32(cmd::REPLY);
                        w.put_u32(tag);
                        w.put_u32(0);
                        step.outbound.push(encode_control_packet(&w.into_bytes()));
                    }
                    _ => step.outbound.push(encode_error_reply(tag, err::NOENTITY)),
                }
            }
            cmd::GET_SINK_INFO => {
                let sink_idx = reader.get_u32()?;
                let sink_name = reader.get_string()?;
                let matches = (sink_idx == 0 && sink_name.is_none())
                    || (sink_idx == u32::MAX
                        && matches!(
                            sink_name.as_deref(),
                            Some(DEFAULT_SINK_NAME) | Some("@DEFAULT_SINK@") | None
                        ));
                if matches {
                    let mut w = TagWriter::new();
                    w.put_u32(cmd::REPLY);
                    w.put_u32(tag);
                    self.write_default_sink_info(mixer, &mut w);
                    step.outbound.push(encode_control_packet(&w.into_bytes()));
                } else {
                    step.outbound.push(encode_error_reply(tag, err::NOENTITY));
                }
            }
            cmd::GET_SINK_INFO_LIST => {
                let mut w = TagWriter::new();
                w.put_u32(cmd::REPLY);
                w.put_u32(tag);
                self.write_default_sink_info(mixer, &mut w);
                step.outbound.push(encode_control_packet(&w.into_bytes()));
            }
            cmd::GET_SOURCE_INFO => {
                let _idx = reader.get_u32()?;
                let _name = reader.get_string()?;
                step.outbound.push(encode_error_reply(tag, err::NOENTITY));
            }
            cmd::GET_SOURCE_INFO_LIST => {
                step.outbound.push(encode_empty_reply(tag));
            }
            cmd::SUBSCRIBE => {
                let _mask = reader.get_u32()?;
                step.outbound.push(encode_empty_reply(tag));
            }
            cmd::CREATE_PLAYBACK_STREAM => {
                self.handle_create_playback_stream(mixer, tag, &mut reader, &mut step)?;
            }
            cmd::CREATE_RECORD_STREAM => {
                step.outbound
                    .push(encode_error_reply(tag, err::NOTSUPPORTED));
            }
            cmd::DELETE_PLAYBACK_STREAM => {
                let channel = reader.get_u32()?;
                let Some(binding) = self.channels.remove(&channel) else {
                    step.outbound.push(encode_error_reply(tag, err::NOENTITY));
                    return Ok(step);
                };
                self.stream_to_channel.remove(&binding.mixer_stream_id);
                let _ = mixer.close_stream(binding.mixer_stream_id);
                step.outbound.push(encode_empty_reply(tag));
            }
            cmd::CORK_PLAYBACK_STREAM => {
                let channel = reader.get_u32()?;
                let corked = reader.get_bool()?;
                let Some(binding) = self.channels.get(&channel) else {
                    step.outbound.push(encode_error_reply(tag, err::NOENTITY));
                    return Ok(step);
                };
                if mixer.set_corked(binding.mixer_stream_id, corked).is_err() {
                    step.outbound.push(encode_error_reply(tag, err::INTERNAL));
                } else {
                    step.outbound.push(encode_empty_reply(tag));
                }
            }
            cmd::FLUSH_PLAYBACK_STREAM => {
                let channel = reader.get_u32()?;
                let Some(binding) = self.channels.get_mut(&channel) else {
                    step.outbound.push(encode_error_reply(tag, err::NOENTITY));
                    return Ok(step);
                };
                if mixer.flush_stream(binding.mixer_stream_id).is_err() {
                    step.outbound.push(encode_error_reply(tag, err::INTERNAL));
                } else {
                    for drain_tag in binding.pending_drain_tags.drain(..) {
                        step.outbound.push(encode_empty_reply(drain_tag));
                    }
                    step.outbound.push(encode_empty_reply(tag));
                    step.outbound
                        .push(encode_request_packet(channel, binding.tlength));
                }
            }
            cmd::TRIGGER_PLAYBACK_STREAM | cmd::PREBUF_PLAYBACK_STREAM => {
                let channel = reader.get_u32()?;
                let Some(binding) = self.channels.get(&channel) else {
                    step.outbound.push(encode_error_reply(tag, err::NOENTITY));
                    return Ok(step);
                };
                let _ = mixer.trigger_stream(binding.mixer_stream_id);
                step.outbound.push(encode_empty_reply(tag));
            }
            cmd::DRAIN_PLAYBACK_STREAM => {
                let channel = reader.get_u32()?;
                let Some(binding) = self.channels.get_mut(&channel) else {
                    step.outbound.push(encode_error_reply(tag, err::NOENTITY));
                    return Ok(step);
                };
                match mixer.start_drain(binding.mixer_stream_id) {
                    Ok(true) => {
                        let stream_id = binding.mixer_stream_id;
                        self.channels.remove(&channel);
                        self.stream_to_channel.remove(&stream_id);
                        step.outbound.push(encode_empty_reply(tag));
                    }
                    Ok(false) => {
                        binding.pending_drain_tags.push_back(tag);
                    }
                    Err(_) => step.outbound.push(encode_error_reply(tag, err::INTERNAL)),
                }
            }
            cmd::GET_PLAYBACK_LATENCY => {
                let channel = reader.get_u32()?;
                let client_tv = reader.get_timeval()?;
                let Some(binding) = self.channels.get(&channel) else {
                    step.outbound.push(encode_error_reply(tag, err::NOENTITY));
                    return Ok(step);
                };
                let Ok(snap) = mixer.snapshot(binding.mixer_stream_id) else {
                    step.outbound.push(encode_error_reply(tag, err::INTERNAL));
                    return Ok(step);
                };
                let server_tv = PaTimeval {
                    sec: (now_usec / 1_000_000) as u32,
                    usec: (now_usec % 1_000_000) as u32,
                };
                let playing_usec =
                    snap.played_frames.saturating_mul(1_000_000) / u64::from(snap.format.rate);
                let mut w = TagWriter::new();
                w.put_u32(cmd::REPLY);
                w.put_u32(tag);
                w.put_usec(mixer.device_latency_usec());
                w.put_usec(0);
                w.put_bool(!snap.corked && snap.queued_bytes > 0);
                w.put_timeval(client_tv);
                w.put_timeval(server_tv);
                w.put_s64(snap.write_index);
                w.put_s64(snap.read_index);
                if self.protocol_version >= 13 {
                    w.put_u64(0);
                    w.put_u64(playing_usec);
                }
                step.outbound.push(encode_control_packet(&w.into_bytes()));
            }
            cmd::SET_SINK_INPUT_VOLUME => {
                let channel = reader.get_u32()?;
                let cvol = reader.get_cvolume()?;
                let Some(binding) = self.channels.get(&channel) else {
                    step.outbound.push(encode_error_reply(tag, err::NOENTITY));
                    return Ok(step);
                };
                let gains = cvol.to_linear_gains();
                if mixer
                    .set_volumes(
                        binding.mixer_stream_id,
                        &gains[..usize::from(cvol.channels)],
                    )
                    .is_err()
                {
                    step.outbound.push(encode_error_reply(tag, err::INVALID));
                } else {
                    step.outbound.push(encode_empty_reply(tag));
                }
            }
            cmd::SET_SINK_INPUT_MUTE => {
                let channel = reader.get_u32()?;
                let muted = reader.get_bool()?;
                let Some(binding) = self.channels.get(&channel) else {
                    step.outbound.push(encode_error_reply(tag, err::NOENTITY));
                    return Ok(step);
                };
                let _ = mixer.set_muted(binding.mixer_stream_id, muted);
                step.outbound.push(encode_empty_reply(tag));
            }
            cmd::SET_PLAYBACK_STREAM_NAME => {
                let channel = reader.get_u32()?;
                let _name = reader.get_string()?;
                if self.channels.contains_key(&channel) {
                    step.outbound.push(encode_empty_reply(tag));
                } else {
                    step.outbound.push(encode_error_reply(tag, err::NOENTITY));
                }
            }
            cmd::EXIT => {
                step.outbound.push(encode_empty_reply(tag));
                step.should_close = true;
            }
            _ => {
                step.outbound.push(encode_error_reply(tag, err::COMMAND));
            }
        }
        Ok(step)
    }

    fn handle_pcm_packet(
        &mut self,
        mixer: &mut MixerEngine,
        channel: u32,
        pcm: &[u8],
    ) -> Result<PulseStep, PulseError> {
        let Some(binding) = self.channels.get_mut(&channel) else {
            return Err(PulseError::UnknownChannel { channel });
        };
        if mixer.push_pcm(binding.mixer_stream_id, pcm).is_err() {
            return Err(PulseError::ProtocolViolation {
                detail: "PCM payload unaligned or exceeded stream ring capacity",
            });
        }
        let mut step = PulseStep::default();
        if !binding.started_sent
            && let Ok(snap) = mixer.snapshot(binding.mixer_stream_id)
            && !snap.corked
            && snap.started
        {
            binding.started_sent = true;
            step.outbound.push(encode_started_packet(channel));
        }
        Ok(step)
    }

    fn write_default_sink_info(&self, mixer: &MixerEngine, w: &mut TagWriter) {
        let out_fmt = mixer.output_format();
        let spec = PaSampleSpec::from_mixer(out_fmt);
        let map = PaChannelMap::default_for(spec.channels);
        let vol = PaCVolume::normal(spec.channels);
        w.put_u32(0);
        w.put_string(Some(DEFAULT_SINK_NAME));
        w.put_string(Some("Helios Audio Mixer"));
        w.put_sample_spec(spec);
        w.put_channel_map(&map);
        w.put_u32(u32::MAX);
        w.put_cvolume(&vol);
        w.put_bool(false);
        w.put_u32(u32::MAX);
        w.put_string(None);
        w.put_usec(mixer.device_latency_usec());
        w.put_string(Some("helios-audio-mixer"));
        w.put_u32(0);
        if self.protocol_version >= 13 {
            w.put_proplist(&[("device.description", "Helios Audio Mixer")]);
            w.put_usec(mixer.device_latency_usec());
        }
        if self.protocol_version >= 15 {
            w.put_volume(PA_VOLUME_NORM);
            w.put_u32(PA_SINK_RUNNING);
            w.put_u32(65_537);
            w.put_u32(u32::MAX);
        }
        if self.protocol_version >= 16 {
            w.put_u32(0);
            w.put_string(None);
        }
        if self.protocol_version >= 21 {
            w.put_u8(1);
            w.put_format_info(PA_ENCODING_PCM, &[]);
        }
    }

    fn handle_create_playback_stream(
        &mut self,
        mixer: &mut MixerEngine,
        tag: u32,
        reader: &mut TagReader<'_>,
        step: &mut PulseStep,
    ) -> Result<(), PulseError> {
        let spec = reader.get_sample_spec()?;
        let channel_map = reader.get_channel_map()?;
        let _sink_index = reader.get_u32()?;
        let _sink_name = reader.get_string()?;
        let req_maxlength = reader.get_u32()?;
        let corked = reader.get_bool()?;
        let req_tlength = reader.get_u32()?;
        let req_prebuf = reader.get_u32()?;
        let req_minreq = reader.get_u32()?;
        let _sync_id = reader.get_u32()?;
        let cvolume = reader.get_cvolume()?;

        if self.protocol_version >= 12 {
            for _ in 0..7 {
                let _flag = reader.get_bool()?;
            }
        }
        let mut muted = false;
        if self.protocol_version >= 13 {
            muted = reader.get_bool()?;
            let _adjust_latency = reader.get_bool()?;
            let _proplist = reader.get_proplist()?;
        }
        let mut volume_set = true;
        if self.protocol_version >= 14 {
            volume_set = reader.get_bool()?;
            let _early_requests = reader.get_bool()?;
        }
        let mut muted_set = true;
        if self.protocol_version >= 15 {
            muted_set = reader.get_bool()?;
            let _dont_inhibit = reader.get_bool()?;
            let _fail_on_suspend = reader.get_bool()?;
        }
        if self.protocol_version >= 17 {
            let _relative_volume = reader.get_bool()?;
        }
        if self.protocol_version >= 18 {
            let _passthrough = reader.get_bool()?;
        }
        if self.protocol_version >= 21 && !reader.is_empty() {
            let n_formats = reader.get_u8()? as usize;
            if n_formats > MAX_PA_FORMAT_INFOS {
                return Err(PulseError::CollectionTooLarge {
                    max: MAX_PA_FORMAT_INFOS,
                });
            }
            for _ in 0..n_formats {
                reader.skip_format_info()?;
            }
        }

        let Ok(pcm_format) = spec.to_pcm_format() else {
            step.outbound.push(encode_error_reply(tag, err::INVALID));
            return Ok(());
        };
        if channel_map.channels != 0 && channel_map.channels != spec.channels {
            step.outbound.push(encode_error_reply(tag, err::INVALID));
            return Ok(());
        }
        if cvolume.channels != 0 && cvolume.channels != spec.channels {
            step.outbound.push(encode_error_reply(tag, err::INVALID));
            return Ok(());
        }

        let frame_bytes = pcm_format.frame_bytes();
        let align_down = |bytes: usize| ((bytes / frame_bytes) * frame_bytes).max(frame_bytes);

        let max_ring = align_down(MAX_STREAM_RING_BYTES);
        let maxlength = if req_maxlength == u32::MAX {
            max_ring
        } else {
            align_down((req_maxlength as usize).clamp(frame_bytes, max_ring))
        };
        let default_tlength =
            align_down(((pcm_format.rate as usize * 40) / 1000) * frame_bytes).min(maxlength);
        let tlength = if req_tlength == u32::MAX {
            default_tlength
        } else {
            align_down((req_tlength as usize).clamp(frame_bytes, maxlength))
        };
        let minreq = if req_minreq == u32::MAX {
            align_down((tlength / 4).max(frame_bytes))
        } else {
            align_down((req_minreq as usize).clamp(frame_bytes, tlength))
        };
        let prebuf = if req_prebuf == u32::MAX {
            tlength
        } else {
            ((req_prebuf as usize) / frame_bytes * frame_bytes).min(tlength)
        };

        let mut config = StreamConfig::with_defaults(pcm_format);
        config.ring_capacity_bytes = maxlength;
        config.target_fill_bytes = tlength;
        config.prebuf_bytes = prebuf;
        config.minreq_bytes = minreq;
        config.initial_credit_bytes = tlength;
        config.corked = corked;
        config.muted = if muted_set { muted } else { false };
        if volume_set && cvolume.channels == spec.channels {
            config.channel_volumes = cvolume.to_linear_gains();
        }

        let stream_id = match mixer.open_stream(self.client_id, config) {
            Ok(id) => id,
            Err(_) => {
                step.outbound.push(encode_error_reply(tag, err::TOOLARGE));
                return Ok(());
            }
        };

        let channel = self.next_channel;
        self.next_channel = self.next_channel.saturating_add(1);
        let effective_map = if channel_map.channels == spec.channels {
            channel_map
        } else {
            PaChannelMap::default_for(spec.channels)
        };

        self.channels.insert(
            channel,
            PulseStreamBinding {
                mixer_stream_id: stream_id,
                tlength: tlength as u32,
                started_sent: false,
                pending_drain_tags: VecDeque::new(),
            },
        );
        self.stream_to_channel.insert(stream_id, channel);

        let mut w = TagWriter::new();
        w.put_u32(cmd::REPLY);
        w.put_u32(tag);
        w.put_u32(channel);
        w.put_u32(channel);
        w.put_u32(tlength as u32);
        if self.protocol_version >= 9 {
            w.put_u32(maxlength as u32);
            w.put_u32(tlength as u32);
            w.put_u32(prebuf as u32);
            w.put_u32(minreq as u32);
        }
        if self.protocol_version >= 12 {
            w.put_sample_spec(spec);
            w.put_channel_map(&effective_map);
            w.put_u32(0);
            w.put_string(Some(DEFAULT_SINK_NAME));
            w.put_bool(false);
        }
        if self.protocol_version >= 13 {
            w.put_usec(mixer.device_latency_usec());
        }
        if self.protocol_version >= 21 {
            w.put_format_info(PA_ENCODING_PCM, &[]);
        }
        step.outbound.push(encode_control_packet(&w.into_bytes()));
        Ok(())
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

    fn packet_from_tagwriter(w: TagWriter) -> PstreamPacket {
        let bytes = encode_control_packet(&w.into_bytes());
        let mut dec = PstreamDecoder::new();
        dec.push(&bytes).unwrap();
        dec.next_packet().unwrap().unwrap()
    }

    fn decode_reply_cmd(bytes: &[u8]) -> (u32, u32, TagReader<'_>) {
        let header: [u8; PA_PSTREAM_DESCRIPTOR_SIZE] =
            bytes[..PA_PSTREAM_DESCRIPTOR_SIZE].try_into().unwrap();
        let desc = PstreamDescriptor::decode(&header).unwrap();
        assert_eq!(desc.channel, PA_CHANNEL_CONTROL);
        let payload = &bytes[PA_PSTREAM_DESCRIPTOR_SIZE..];
        let mut reader = TagReader::new(payload);
        let c = reader.get_u32().unwrap();
        let t = reader.get_u32().unwrap();
        // Re-construct reader starting after cmd + tag by returning values; caller can parse rest
        // directly if needed, or return offset:
        let _ = (c, t);
        let mut r2 = TagReader::new(payload);
        let cmd_id = r2.get_u32().unwrap();
        let tag = r2.get_u32().unwrap();
        (cmd_id, tag, r2)
    }

    fn auth_handshake(session: &mut PulseSession, mixer: &mut MixerEngine) {
        let mut w = TagWriter::new();
        w.put_u32(cmd::AUTH);
        w.put_u32(1);
        // Client asks for SHM + memfd + v35; server must strip SHM/memfd flags.
        w.put_u32(0xC000_0023);
        w.put_arbitrary(&[0u8; 256]);
        let step = session
            .handle_packet(mixer, &packet_from_tagwriter(w), 1_000)
            .unwrap();
        assert_eq!(step.outbound.len(), 1);
        let (reply_cmd, tag, mut r) = decode_reply_cmd(&step.outbound[0]);
        assert_eq!(reply_cmd, cmd::REPLY);
        assert_eq!(tag, 1);
        assert_eq!(r.get_u32().unwrap(), 35);
    }

    #[test]
    fn handshake_server_info_and_sink_discovery() {
        let mut mixer = test_mixer();
        let mut session = PulseSession::new(1);
        auth_handshake(&mut session, &mut mixer);

        // SET_CLIENT_NAME
        let mut w = TagWriter::new();
        w.put_u32(cmd::SET_CLIENT_NAME);
        w.put_u32(2);
        w.put_proplist(&[("application.name", "chromium-renderer")]);
        let step = session
            .handle_packet(&mut mixer, &packet_from_tagwriter(w), 2_000)
            .unwrap();
        let (reply_cmd, tag, mut r) = decode_reply_cmd(&step.outbound[0]);
        assert_eq!((reply_cmd, tag), (cmd::REPLY, 2));
        assert_eq!(r.get_u32().unwrap(), 1);
        assert_eq!(session.client_name(), "chromium-renderer");

        // GET_SERVER_INFO
        let mut w = TagWriter::new();
        w.put_u32(cmd::GET_SERVER_INFO);
        w.put_u32(3);
        let step = session
            .handle_packet(&mut mixer, &packet_from_tagwriter(w), 3_000)
            .unwrap();
        let (reply_cmd, tag, mut r) = decode_reply_cmd(&step.outbound[0]);
        assert_eq!((reply_cmd, tag), (cmd::REPLY, 3));
        assert_eq!(r.get_string().unwrap().as_deref(), Some("pulseaudio"));
        assert_eq!(r.get_string().unwrap().as_deref(), Some("16.1.0"));
        assert_eq!(r.get_string().unwrap().as_deref(), Some("helios"));
        assert_eq!(r.get_string().unwrap().as_deref(), Some("helios"));
        let spec = r.get_sample_spec().unwrap();
        assert_eq!(spec.rate, 48_000);
        assert_eq!(spec.channels, 2);
        assert_eq!(r.get_string().unwrap().as_deref(), Some(DEFAULT_SINK_NAME));

        // GET_SINK_INFO_LIST
        let mut w = TagWriter::new();
        w.put_u32(cmd::GET_SINK_INFO_LIST);
        w.put_u32(4);
        let step = session
            .handle_packet(&mut mixer, &packet_from_tagwriter(w), 4_000)
            .unwrap();
        let (reply_cmd, tag, mut r) = decode_reply_cmd(&step.outbound[0]);
        assert_eq!((reply_cmd, tag), (cmd::REPLY, 4));
        assert_eq!(r.get_u32().unwrap(), 0);
        assert_eq!(r.get_string().unwrap().as_deref(), Some(DEFAULT_SINK_NAME));
    }

    #[test]
    fn create_playback_stream_feed_pcm_cork_flush_latency_and_delete() {
        let mut mixer = test_mixer();
        let mut session = PulseSession::new(42);
        auth_handshake(&mut session, &mut mixer);

        let spec = PaSampleSpec {
            format: sample_fmt::S16LE,
            channels: 2,
            rate: 48_000,
        };
        let map = PaChannelMap::default_for(2);
        let vol = PaCVolume::normal(2);

        let mut w = TagWriter::new();
        w.put_u32(cmd::CREATE_PLAYBACK_STREAM);
        w.put_u32(10);
        w.put_sample_spec(spec);
        w.put_channel_map(&map);
        w.put_u32(u32::MAX);
        w.put_string(None);
        w.put_u32(u32::MAX); // maxlength default
        w.put_bool(false); // corked
        w.put_u32(8192); // tlength
        w.put_u32(0); // prebuf
        w.put_u32(1024); // minreq
        w.put_u32(0); // sync_id
        w.put_cvolume(&vol);
        for _ in 0..7 {
            w.put_bool(false);
        }
        w.put_bool(false); // muted
        w.put_bool(false); // adjust_latency
        w.put_proplist(&[("media.name", "Chromium Audio")]);
        w.put_bool(true); // volume_set
        w.put_bool(false); // early_requests
        w.put_bool(true); // muted_set
        w.put_bool(false);
        w.put_bool(false);
        w.put_bool(false);
        w.put_bool(false);
        w.put_u8(1);
        w.put_format_info(PA_ENCODING_PCM, &[]);

        let step = session
            .handle_packet(&mut mixer, &packet_from_tagwriter(w), 10_000)
            .unwrap();
        let (reply_cmd, tag, mut r) = decode_reply_cmd(&step.outbound[0]);
        assert_eq!((reply_cmd, tag), (cmd::REPLY, 10));
        let channel = r.get_u32().unwrap();
        let _sink_input = r.get_u32().unwrap();
        let requested_bytes = r.get_u32().unwrap();
        assert_eq!(channel, 0);
        assert_eq!(requested_bytes, 8192);
        assert_eq!(mixer.stream_count(), 1);

        // Feed PCM memblock on channel 0.
        let mut pcm = Vec::new();
        for _ in 0..256 {
            pcm.extend_from_slice(&1000_i16.to_le_bytes());
            pcm.extend_from_slice(&(-1000_i16).to_le_bytes());
        }
        let pcm_pkt_bytes = encode_pcm_packet(channel, &pcm);
        let mut dec = PstreamDecoder::new();
        dec.push(&pcm_pkt_bytes).unwrap();
        let pcm_pkt = dec.next_packet().unwrap().unwrap();
        let pcm_step = session.handle_packet(&mut mixer, &pcm_pkt, 11_000).unwrap();
        assert_eq!(pcm_step.outbound.len(), 1);
        let (started_cmd, _, _) = decode_reply_cmd(&pcm_step.outbound[0]);
        assert_eq!(started_cmd, cmd::STARTED);

        // Mix 128 frames (512 bytes), verify latency report, cork, flush, delete.
        let mut mixed = Vec::new();
        mixer.mix_period(128, &mut mixed);
        assert_eq!(mixed.len(), 512);

        let mut w_lat = TagWriter::new();
        w_lat.put_u32(cmd::GET_PLAYBACK_LATENCY);
        w_lat.put_u32(11);
        w_lat.put_u32(channel);
        w_lat.put_timeval(PaTimeval { sec: 1, usec: 500 });
        let lat_step = session
            .handle_packet(&mut mixer, &packet_from_tagwriter(w_lat), 25_000)
            .unwrap();
        let (lat_cmd, lat_tag, mut r_lat) = decode_reply_cmd(&lat_step.outbound[0]);
        assert_eq!((lat_cmd, lat_tag), (cmd::REPLY, 11));
        assert_eq!(r_lat.get_u64_tag_or_usec(), Some(40_000));

        // CORK
        let mut w_cork = TagWriter::new();
        w_cork.put_u32(cmd::CORK_PLAYBACK_STREAM);
        w_cork.put_u32(12);
        w_cork.put_u32(channel);
        w_cork.put_bool(true);
        let cork_step = session
            .handle_packet(&mut mixer, &packet_from_tagwriter(w_cork), 26_000)
            .unwrap();
        assert_eq!(decode_reply_cmd(&cork_step.outbound[0]).0, cmd::REPLY);

        // FLUSH
        let mut w_flush = TagWriter::new();
        w_flush.put_u32(cmd::FLUSH_PLAYBACK_STREAM);
        w_flush.put_u32(13);
        w_flush.put_u32(channel);
        let flush_step = session
            .handle_packet(&mut mixer, &packet_from_tagwriter(w_flush), 27_000)
            .unwrap();
        assert_eq!(flush_step.outbound.len(), 2);
        assert_eq!(decode_reply_cmd(&flush_step.outbound[1]).0, cmd::REQUEST);

        // DELETE
        let mut w_del = TagWriter::new();
        w_del.put_u32(cmd::DELETE_PLAYBACK_STREAM);
        w_del.put_u32(14);
        w_del.put_u32(channel);
        let del_step = session
            .handle_packet(&mut mixer, &packet_from_tagwriter(w_del), 28_000)
            .unwrap();
        assert_eq!(decode_reply_cmd(&del_step.outbound[0]).0, cmd::REPLY);
        assert_eq!(mixer.stream_count(), 0);
    }

    #[test]
    fn rejects_oversized_shm_and_malformed_frames_without_panic() {
        let mut dec = PstreamDecoder::new();
        // Oversized packet descriptor rejected immediately.
        let bad_desc = [
            0x00, 0x10, 0x00, 0x00, // length = 1 MiB > 256 KiB
            0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        dec.push(&bad_desc).unwrap();
        assert!(matches!(
            dec.next_packet(),
            Err(PulseError::FrameTooLarge { .. })
        ));

        // SHM flags rejected cleanly.
        let mut dec2 = PstreamDecoder::new();
        let shm_desc = [
            0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0,
        ];
        dec2.push(&shm_desc).unwrap();
        assert!(matches!(
            dec2.next_packet(),
            Err(PulseError::UnsupportedPacketFlags { .. })
        ));

        // Command before AUTH rejected cleanly.
        let mut mixer = test_mixer();
        let mut session = PulseSession::new(9);
        let mut w = TagWriter::new();
        w.put_u32(cmd::GET_SERVER_INFO);
        w.put_u32(1);
        assert!(matches!(
            session.handle_packet(&mut mixer, &packet_from_tagwriter(w), 0),
            Err(PulseError::ProtocolViolation { .. })
        ));

        // PCM on unknown channel rejected cleanly after AUTH.
        auth_handshake(&mut session, &mut mixer);
        let bad_pcm = PstreamPacket {
            descriptor: PstreamDescriptor {
                length: 4,
                channel: 99,
                offset: 0,
                flags: 0,
            },
            payload: vec![0, 0, 0, 0],
        };
        assert!(matches!(
            session.handle_packet(&mut mixer, &bad_pcm, 0),
            Err(PulseError::UnknownChannel { channel: 99 })
        ));
    }

    #[test]
    fn pulse_sink_lookup_drain_volume_mute_and_dual_abi_mixing() {
        let mut mixer = test_mixer();
        let mut pulse = PulseSession::new(1);
        auth_handshake(&mut pulse, &mut mixer);

        // LOOKUP_SINK + CREATE_RECORD_STREAM (unsupported)
        let mut w_lookup = TagWriter::new();
        w_lookup.put_u32(cmd::LOOKUP_SINK);
        w_lookup.put_u32(20);
        w_lookup.put_string(Some("@DEFAULT_SINK@"));
        let step = pulse
            .handle_packet(&mut mixer, &packet_from_tagwriter(w_lookup), 0)
            .unwrap();
        let (c, t, mut r) = decode_reply_cmd(&step.outbound[0]);
        assert_eq!((c, t), (cmd::REPLY, 20));
        assert_eq!(r.get_u32().unwrap(), 0);

        let mut w_rec = TagWriter::new();
        w_rec.put_u32(cmd::CREATE_RECORD_STREAM);
        w_rec.put_u32(21);
        let rec_step = pulse
            .handle_packet(&mut mixer, &packet_from_tagwriter(w_rec), 0)
            .unwrap();
        let (rc, rt, mut rr) = decode_reply_cmd(&rec_step.outbound[0]);
        assert_eq!((rc, rt), (cmd::ERROR, 21));
        assert_eq!(rr.get_u32().unwrap(), err::NOTSUPPORTED);

        // Create PulseAudio playback stream + WASI stream concurrently and mix both.
        let mut w_stream = TagWriter::new();
        w_stream.put_u32(cmd::CREATE_PLAYBACK_STREAM);
        w_stream.put_u32(22);
        w_stream.put_sample_spec(PaSampleSpec {
            format: sample_fmt::S16LE,
            channels: 2,
            rate: 48_000,
        });
        w_stream.put_channel_map(&PaChannelMap::default_for(2));
        w_stream.put_u32(u32::MAX);
        w_stream.put_string(None);
        w_stream.put_u32(4096);
        w_stream.put_bool(false);
        w_stream.put_u32(2048);
        w_stream.put_u32(0);
        w_stream.put_u32(256);
        w_stream.put_u32(0);
        w_stream.put_cvolume(&PaCVolume::normal(2));
        for _ in 0..7 {
            w_stream.put_bool(false);
        }
        w_stream.put_bool(false);
        w_stream.put_bool(false);
        w_stream.put_proplist(&[]);
        w_stream.put_bool(true);
        w_stream.put_bool(false);
        w_stream.put_bool(true);
        w_stream.put_bool(false);
        w_stream.put_bool(false);
        w_stream.put_bool(false);
        w_stream.put_bool(false);
        let create_step = pulse
            .handle_packet(&mut mixer, &packet_from_tagwriter(w_stream), 0)
            .unwrap();
        let (_, _, mut cr) = decode_reply_cmd(&create_step.outbound[0]);
        let ch = cr.get_u32().unwrap();

        // Feed 1 frame (4 bytes) to PulseAudio stream: +4000
        let pcm_pkt = encode_pcm_packet(ch, &[0xA0, 0x0F, 0xA0, 0x0F]);
        let mut dec = PstreamDecoder::new();
        for b in &pcm_pkt {
            dec.push(core::slice::from_ref(b)).unwrap();
        }
        let pkt = dec.next_packet().unwrap().unwrap();
        pulse.handle_packet(&mut mixer, &pkt, 100).unwrap();

        // Add a WASI client stream concurrently: +6000
        let mut wasi = crate::wasi_proto::WasiSession::new(2);
        let opened = wasi
            .handle_request(
                &mut mixer,
                crate::wasi_proto::WasiMixerRequest::OpenStream {
                    rate: 48_000,
                    channels: 2,
                    sample_format: crate::wasi_proto::WireSampleFormat::Signed16Le,
                    volume: 1.0,
                    muted: false,
                },
                None,
            )
            .unwrap();
        let crate::wasi_proto::WasiMixerResponse::StreamOpened {
            stream_id: wasi_sid,
            ..
        } = opened
        else {
            panic!("expected WASI stream");
        };
        wasi.handle_request(
            &mut mixer,
            crate::wasi_proto::WasiMixerRequest::WritePcm {
                stream_id: wasi_sid,
                samples: vec![0x70, 0x17, 0x70, 0x17],
            },
            None,
        )
        .unwrap();

        // Request drain on PulseAudio stream (deferred while 1 frame remains).
        let mut w_drain = TagWriter::new();
        w_drain.put_u32(cmd::DRAIN_PLAYBACK_STREAM);
        w_drain.put_u32(23);
        w_drain.put_u32(ch);
        let drain_step = pulse
            .handle_packet(&mut mixer, &packet_from_tagwriter(w_drain), 200)
            .unwrap();
        assert!(drain_step.outbound.is_empty());

        let mut out = Vec::new();
        let report = mixer.mix_period(2, &mut out);
        assert_eq!(report.active_streams, 2);
        let l0 = i16::from_le_bytes([out[0], out[1]]);
        assert!((l0 - 10_000).abs() <= 2);

        assert_eq!(report.drained.len(), 1);
        let drain_replies = pulse.take_drained_replies(report.drained[0]);
        assert_eq!(drain_replies.len(), 1);
        let (dc, dt, _) = decode_reply_cmd(&drain_replies[0]);
        assert_eq!((dc, dt), (cmd::REPLY, 23));

        // EXIT sets should_close.
        let mut w_exit = TagWriter::new();
        w_exit.put_u32(cmd::EXIT);
        w_exit.put_u32(24);
        let exit_step = pulse
            .handle_packet(&mut mixer, &packet_from_tagwriter(w_exit), 300)
            .unwrap();
        assert!(exit_step.should_close);
    }

    impl TagReader<'_> {
        fn get_u64_tag_or_usec(&mut self) -> Option<u64> {
            let b = self.take(1).ok()?[0];
            if b != tag::USEC && b != tag::U64 {
                return None;
            }
            let raw = self.take(8).ok()?;
            Some(u64::from_be_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]))
        }
    }
}
