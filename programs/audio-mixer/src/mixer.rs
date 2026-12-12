//! Bounded multi-stream PCM mixer engine.
//!
//! Pure safe Rust with zero OS or Wasmtime runtime dependencies so every mixing,
//! resampling, format-conversion, saturation, backpressure, and lifecycle rule
//! runs directly in host unit tests as well as inside the `wasm32-wasip3`
//! user-mode mixer plugin.

use std::collections::BTreeMap;

use helios_api::audio::{Format, SampleFormat, StreamInfo};

use crate::error::MixerError;

/// Maximum concurrent client playback streams allowed across all ABIs.
pub const MAX_CONCURRENT_STREAMS: usize = 32;

/// Hard upper bound on per-stream PCM ring buffer storage (256 KiB).
pub const MAX_STREAM_RING_BYTES: usize = 256 * 1024;

/// Minimum supported PCM sample rate (Hz).
pub const MIN_SAMPLE_RATE: u32 = 8_000;

/// Maximum supported PCM sample rate (Hz).
pub const MAX_SAMPLE_RATE: u32 = 192_000;

/// Maximum supported channels per interleaved PCM frame.
pub const MAX_CHANNELS: usize = 8;

/// Maximum allowed per-channel linear volume gain (+12 dB).
pub const MAX_VOLUME_GAIN: f32 = 4.0;

/// Canonical preferred mixer output rate (Hz).
pub const PREFERRED_OUTPUT_RATE: u32 = 48_000;

/// Canonical preferred mixer output channels (stereo).
pub const PREFERRED_OUTPUT_CHANNELS: u8 = 2;

/// PCM sample layout supported by [`MixerEngine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcmSampleFormat {
    Unsigned8,
    Signed8,
    Signed16Le,
    Signed16Be,
    Unsigned16Le,
    Signed24Le,
    Signed24In32Le,
    Signed32Le,
    Signed32Be,
    Unsigned32Le,
    Float32Le,
    Float32Be,
    Float64Le,
}

impl PcmSampleFormat {
    /// Bytes occupied by one sample of one channel.
    #[must_use]
    pub const fn bytes_per_sample(self) -> usize {
        match self {
            Self::Unsigned8 | Self::Signed8 => 1,
            Self::Signed16Le | Self::Signed16Be | Self::Unsigned16Le => 2,
            Self::Signed24Le => 3,
            Self::Signed24In32Le
            | Self::Signed32Le
            | Self::Signed32Be
            | Self::Unsigned32Le
            | Self::Float32Le
            | Self::Float32Be => 4,
            Self::Float64Le => 8,
        }
    }

    /// Converts from a `helios:system/audio` sample format.
    #[must_use]
    pub const fn from_wit(format: SampleFormat) -> Self {
        match format {
            SampleFormat::Signed8 => Self::Signed8,
            SampleFormat::Unsigned8 => Self::Unsigned8,
            SampleFormat::Signed16 => Self::Signed16Le,
            SampleFormat::Unsigned16 => Self::Unsigned16Le,
            SampleFormat::Signed32 => Self::Signed32Le,
            SampleFormat::Unsigned32 => Self::Unsigned32Le,
            SampleFormat::Float32 => Self::Float32Le,
            SampleFormat::Float64 => Self::Float64Le,
        }
    }

    /// Converts to a `helios:system/audio` sample format when representable.
    #[must_use]
    pub const fn to_wit(self) -> Option<SampleFormat> {
        match self {
            Self::Signed8 => Some(SampleFormat::Signed8),
            Self::Unsigned8 => Some(SampleFormat::Unsigned8),
            Self::Signed16Le => Some(SampleFormat::Signed16),
            Self::Unsigned16Le => Some(SampleFormat::Unsigned16),
            Self::Signed32Le => Some(SampleFormat::Signed32),
            Self::Unsigned32Le => Some(SampleFormat::Unsigned32),
            Self::Float32Le => Some(SampleFormat::Float32),
            Self::Float64Le => Some(SampleFormat::Float64),
            Self::Signed16Be
            | Self::Signed24Le
            | Self::Signed24In32Le
            | Self::Signed32Be
            | Self::Float32Be => None,
        }
    }
}

/// Validated PCM stream format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcmFormat {
    pub rate: u32,
    pub channels: u8,
    pub sample_format: PcmSampleFormat,
}

impl PcmFormat {
    /// Validates sample rate and channel bounds.
    pub fn validate(self) -> Result<Self, MixerError> {
        if !(MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&self.rate) {
            return Err(MixerError::InvalidFormat {
                rate: self.rate,
                channels: self.channels,
                detail: "sample rate out of supported 8000..=192000 Hz range",
            });
        }
        if self.channels == 0 || usize::from(self.channels) > MAX_CHANNELS {
            return Err(MixerError::InvalidFormat {
                rate: self.rate,
                channels: self.channels,
                detail: "channel count out of supported 1..=8 range",
            });
        }
        Ok(self)
    }

    /// Bytes occupied by one interleaved frame across all channels.
    #[must_use]
    pub const fn frame_bytes(self) -> usize {
        self.sample_format.bytes_per_sample() * self.channels as usize
    }
}

/// Chooses the canonical mixer hardware format matching `info`'s advertised
/// capabilities (`48 kHz`, stereo, `signed-16` or `float-32` preferred).
#[must_use]
pub fn select_device_format(info: &StreamInfo) -> Option<Format> {
    if info.rates.is_empty() || info.formats.is_empty() || info.channels_min == 0 {
        return None;
    }
    if info.channels_min > info.channels_max || usize::from(info.channels_min) > MAX_CHANNELS {
        return None;
    }

    let rate = if info.rates.contains(&PREFERRED_OUTPUT_RATE) {
        PREFERRED_OUTPUT_RATE
    } else if info.rates.contains(&44_100) {
        44_100
    } else {
        info.rates
            .iter()
            .copied()
            .filter(|rate| (MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(rate))
            .max()?
    };

    let channels_max = info.channels_max.min(MAX_CHANNELS as u8);
    let channels = PREFERRED_OUTPUT_CHANNELS.clamp(info.channels_min, channels_max);

    let preferred_formats = [
        SampleFormat::Signed16,
        SampleFormat::Float32,
        SampleFormat::Signed32,
        SampleFormat::Unsigned8,
        SampleFormat::Signed8,
        SampleFormat::Unsigned16,
        SampleFormat::Unsigned32,
        SampleFormat::Float64,
    ];
    let sample_format = preferred_formats
        .into_iter()
        .find(|candidate| info.formats.contains(candidate))?;

    Some(Format {
        rate,
        channels,
        sample_format,
    })
}

/// Fixed-capacity byte ring buffer inside Wasm linear memory.
#[derive(Debug)]
struct ByteRing {
    buf: Vec<u8>,
    head: usize,
    len: usize,
}

impl ByteRing {
    fn new(capacity: usize) -> Self {
        Self {
            buf: vec![0; capacity],
            head: 0,
            len: 0,
        }
    }

    const fn capacity(&self) -> usize {
        self.buf.len()
    }

    const fn len(&self) -> usize {
        self.len
    }

    const fn free(&self) -> usize {
        self.buf.len().saturating_sub(self.len)
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    fn push(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() > self.free() {
            return false;
        }
        if bytes.is_empty() {
            return true;
        }
        let cap = self.buf.len();
        let tail = (self.head + self.len) % cap;
        let first = bytes.len().min(cap - tail);
        self.buf[tail..tail + first].copy_from_slice(&bytes[..first]);
        let rem = bytes.len() - first;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&bytes[first..]);
        }
        self.len += bytes.len();
        true
    }

    fn pop_into(&mut self, dst: &mut [u8]) -> bool {
        if dst.len() > self.len {
            return false;
        }
        if dst.is_empty() {
            return true;
        }
        let cap = self.buf.len();
        let first = dst.len().min(cap - self.head);
        dst[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        let rem = dst.len() - first;
        if rem > 0 {
            dst[first..].copy_from_slice(&self.buf[..rem]);
        }
        self.head = (self.head + dst.len()) % cap;
        self.len -= dst.len();
        true
    }
}

/// Configuration for opening a stream in [`MixerEngine`].
#[derive(Clone, Copy, Debug)]
pub struct StreamConfig {
    pub format: PcmFormat,
    /// Requested ring buffer capacity in bytes (capped at [`MAX_STREAM_RING_BYTES`]).
    pub ring_capacity_bytes: usize,
    /// Target buffered fill level for `credits` notifications (capped at ring capacity).
    pub target_fill_bytes: usize,
    /// Minimum buffered threshold before starting playback (`0` = start immediately).
    pub prebuf_bytes: usize,
    /// Minimum refill threshold before emitting a credit notification.
    pub minreq_bytes: usize,
    /// Initial outstanding client write credit.
    pub initial_credit_bytes: usize,
    pub corked: bool,
    pub muted: bool,
    pub channel_volumes: [f32; MAX_CHANNELS],
}

impl StreamConfig {
    /// Creates a stream configuration with standard defaults (256 KiB ring, unmuted, unity gain).
    #[must_use]
    pub const fn with_defaults(format: PcmFormat) -> Self {
        Self {
            format,
            ring_capacity_bytes: MAX_STREAM_RING_BYTES,
            target_fill_bytes: MAX_STREAM_RING_BYTES,
            prebuf_bytes: 0,
            minreq_bytes: 4096,
            initial_credit_bytes: 0,
            corked: false,
            muted: false,
            channel_volumes: [1.0; MAX_CHANNELS],
        }
    }
}

/// Snapshot of a live playback stream inside [`MixerEngine`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StreamSnapshot {
    pub id: u64,
    pub client_id: u64,
    pub format: PcmFormat,
    pub ring_capacity_bytes: usize,
    pub queued_bytes: usize,
    pub writable_bytes: usize,
    pub corked: bool,
    pub muted: bool,
    pub draining: bool,
    pub started: bool,
    pub write_index: i64,
    pub read_index: i64,
    pub played_frames: u64,
    pub underruns: u64,
}

/// Per-period report returned by [`MixerEngine::mix_period`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MixReport {
    /// Number of streams that contributed non-corked frames this period.
    pub active_streams: usize,
    /// Stream IDs that finished draining and were removed from the mixer.
    pub drained: Vec<u64>,
    /// `(stream_id, read_index)` for streams that transitioned into underrun this period.
    pub underruns: Vec<(u64, i64)>,
    /// `(stream_id, request_bytes)` for streams ready for more client PCM.
    pub credits: Vec<(u64, usize)>,
}

struct StreamState {
    id: u64,
    client_id: u64,
    format: PcmFormat,
    frame_bytes: usize,
    ring: ByteRing,
    target_fill_bytes: usize,
    prebuf_bytes: usize,
    minreq_bytes: usize,
    outstanding_credit_bytes: usize,
    corked: bool,
    muted: bool,
    draining: bool,
    started: bool,
    had_audio_since_start: bool,
    in_underrun: bool,
    volumes: [f32; MAX_CHANNELS],
    write_index: i64,
    read_index: i64,
    played_frames: u64,
    underruns: u64,
    // Linear resampler state (32.32 fixed-point phase between curr_frame and next_frame).
    step_fp: u64,
    phase_fp: u64,
    curr_frame: [f32; MAX_CHANNELS],
    next_frame: [f32; MAX_CHANNELS],
    has_curr: bool,
    has_next: bool,
    frame_scratch: [u8; MAX_CHANNELS * 8],
}

impl StreamState {
    fn pop_decoded_frame(&mut self) -> Option<[f32; MAX_CHANNELS]> {
        let fb = self.frame_bytes;
        if !self.ring.pop_into(&mut self.frame_scratch[..fb]) {
            return None;
        }
        self.read_index = self.read_index.saturating_add(fb as i64);
        let mut out = [0.0_f32; MAX_CHANNELS];
        let bps = self.format.sample_format.bytes_per_sample();
        let ch_count = usize::from(self.format.channels);
        for (ch, slot) in out.iter_mut().take(ch_count).enumerate() {
            let start = ch * bps;
            *slot = decode_sample(
                self.format.sample_format,
                &self.frame_scratch[start..start + bps],
            );
        }
        Some(out)
    }

    fn reset_resampler(&mut self) {
        self.phase_fp = 0;
        self.curr_frame = [0.0; MAX_CHANNELS];
        self.next_frame = [0.0; MAX_CHANNELS];
        self.has_curr = false;
        self.has_next = false;
    }

    /// Consumes and mixes up to `output_frames` into `accum`, returning whether
    /// this stream finished draining or entered underrun.
    fn mix_into(
        &mut self,
        output_frames: usize,
        out_channels: usize,
        accum: &mut [f32],
    ) -> StreamMixOutcome {
        let mut outcome = StreamMixOutcome::default();
        if self.corked {
            return outcome;
        }

        if !self.started {
            if self.draining || self.ring.len() >= self.prebuf_bytes {
                self.started = true;
            } else {
                return outcome;
            }
        }

        outcome.active = true;
        let in_channels = usize::from(self.format.channels);

        if self.step_fp == (1_u64 << 32) {
            // Fast 1:1 path when input rate equals hardware output rate.
            for frame_idx in 0..output_frames {
                let Some(in_frame) = self.pop_decoded_frame() else {
                    if self.draining {
                        outcome.drained = true;
                    } else if self.had_audio_since_start && !self.in_underrun {
                        self.in_underrun = true;
                        self.underruns = self.underruns.saturating_add(1);
                        outcome.entered_underrun = true;
                    }
                    break;
                };
                self.had_audio_since_start = true;
                self.in_underrun = false;
                self.played_frames = self.played_frames.saturating_add(1);
                if !self.muted {
                    let base = frame_idx * out_channels;
                    add_mapped_frame(
                        &in_frame,
                        in_channels,
                        &self.volumes,
                        &mut accum[base..base + out_channels],
                    );
                }
            }
            return outcome;
        }

        // Resampling path with continuous 32.32 fixed-point phase across periods.
        if !self.has_curr {
            if let Some(frame) = self.pop_decoded_frame() {
                self.curr_frame = frame;
                self.has_curr = true;
            } else if self.draining {
                outcome.drained = true;
                return outcome;
            } else {
                if self.had_audio_since_start && !self.in_underrun {
                    self.in_underrun = true;
                    self.underruns = self.underruns.saturating_add(1);
                    outcome.entered_underrun = true;
                }
                return outcome;
            }
        }
        if !self.has_next
            && let Some(frame) = self.pop_decoded_frame()
        {
            self.next_frame = frame;
            self.has_next = true;
        }

        for frame_idx in 0..output_frames {
            if !self.has_curr {
                if self.draining {
                    outcome.drained = true;
                } else if self.had_audio_since_start && !self.in_underrun {
                    self.in_underrun = true;
                    self.underruns = self.underruns.saturating_add(1);
                    outcome.entered_underrun = true;
                }
                break;
            }
            if !self.has_next {
                if !self.draining {
                    if self.had_audio_since_start && !self.in_underrun {
                        self.in_underrun = true;
                        self.underruns = self.underruns.saturating_add(1);
                        outcome.entered_underrun = true;
                    }
                    break;
                }
                // Draining the final buffered frame: interpolate toward itself.
                self.next_frame = self.curr_frame;
            }

            self.had_audio_since_start = true;
            self.in_underrun = false;
            self.played_frames = self.played_frames.saturating_add(1);

            if !self.muted {
                let frac = (self.phase_fp as f32) / 4_294_967_296.0_f32;
                let mut interp = [0.0_f32; MAX_CHANNELS];
                for ch in 0..in_channels {
                    let a = self.curr_frame[ch];
                    let b = self.next_frame[ch];
                    interp[ch] = a + (b - a) * frac;
                }
                let base = frame_idx * out_channels;
                add_mapped_frame(
                    &interp,
                    in_channels,
                    &self.volumes,
                    &mut accum[base..base + out_channels],
                );
            }

            self.phase_fp = self.phase_fp.saturating_add(self.step_fp);
            while self.phase_fp >= (1_u64 << 32) {
                self.phase_fp -= 1_u64 << 32;
                if self.has_next {
                    self.curr_frame = self.next_frame;
                    if let Some(frame) = self.pop_decoded_frame() {
                        self.next_frame = frame;
                        self.has_next = true;
                    } else {
                        self.has_next = false;
                    }
                } else {
                    self.has_curr = false;
                    break;
                }
            }
        }

        if self.draining && !self.has_curr && self.ring.len() == 0 {
            outcome.drained = true;
        }
        outcome
    }
}

#[derive(Default)]
struct StreamMixOutcome {
    active: bool,
    drained: bool,
    entered_underrun: bool,
}

/// Bounded multi-stream PCM mixer.
///
/// Owns up to [`MAX_CONCURRENT_STREAMS`] client streams, each backed by an
/// independently bounded ring buffer (`<=` [`MAX_STREAM_RING_BYTES`]), and
/// mixes active streams into a single negotiated hardware output format with
/// linear resampling, channel up/down-mixing, and saturating clipping.
pub struct MixerEngine {
    output: PcmFormat,
    next_stream_id: u64,
    device_latency_usec: u64,
    streams: BTreeMap<u64, StreamState>,
    mix_accum: Vec<f32>,
}

impl MixerEngine {
    /// Creates a mixer targeting `output`.
    pub fn new(output: PcmFormat) -> Result<Self, MixerError> {
        let output = output.validate()?;
        Ok(Self {
            output,
            next_stream_id: 1,
            device_latency_usec: 40_000,
            streams: BTreeMap::new(),
            mix_accum: Vec::new(),
        })
    }

    /// Returns the mixer's canonical hardware output format.
    #[must_use]
    pub const fn output_format(&self) -> PcmFormat {
        self.output
    }

    /// Updates the reported hardware sink latency in microseconds.
    pub const fn set_device_latency_usec(&mut self, usec: u64) {
        self.device_latency_usec = usec;
    }

    /// Returns the latest reported hardware sink latency in microseconds.
    #[must_use]
    pub const fn device_latency_usec(&self) -> u64 {
        self.device_latency_usec
    }

    /// Number of currently open streams across all clients.
    #[must_use]
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Opens a new playback stream owned by `client_id`.
    pub fn open_stream(&mut self, client_id: u64, config: StreamConfig) -> Result<u64, MixerError> {
        if self.streams.len() >= MAX_CONCURRENT_STREAMS {
            return Err(MixerError::TooManyStreams {
                max: MAX_CONCURRENT_STREAMS,
            });
        }
        let format = config.format.validate()?;
        if config.ring_capacity_bytes > MAX_STREAM_RING_BYTES {
            return Err(MixerError::RingCapacityExceeded {
                requested: config.ring_capacity_bytes,
                max: MAX_STREAM_RING_BYTES,
            });
        }
        for &vol in config
            .channel_volumes
            .iter()
            .take(usize::from(format.channels))
        {
            if !vol.is_finite() || vol < 0.0 {
                return Err(MixerError::InvalidVolume);
            }
        }

        let frame_bytes = format.frame_bytes();
        let raw_cap = config.ring_capacity_bytes.max(frame_bytes);
        let aligned_cap = (raw_cap / frame_bytes) * frame_bytes;
        if aligned_cap == 0 || aligned_cap > MAX_STREAM_RING_BYTES {
            return Err(MixerError::RingCapacityExceeded {
                requested: config.ring_capacity_bytes,
                max: MAX_STREAM_RING_BYTES,
            });
        }

        let mut volumes = [1.0_f32; MAX_CHANNELS];
        for (dst, &src) in volumes
            .iter_mut()
            .zip(config.channel_volumes.iter())
            .take(usize::from(format.channels))
        {
            *dst = src.min(MAX_VOLUME_GAIN);
        }

        let id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.saturating_add(1);

        let step_fp = if format.rate == self.output.rate {
            1_u64 << 32
        } else {
            ((u128::from(format.rate) << 32) / u128::from(self.output.rate)) as u64
        };

        let target_fill_bytes = config.target_fill_bytes.clamp(frame_bytes, aligned_cap);
        let prebuf_bytes = config.prebuf_bytes.min(aligned_cap);
        let minreq_bytes = config.minreq_bytes.clamp(frame_bytes, aligned_cap);

        let state = StreamState {
            id,
            client_id,
            format,
            frame_bytes,
            ring: ByteRing::new(aligned_cap),
            target_fill_bytes,
            prebuf_bytes,
            minreq_bytes,
            outstanding_credit_bytes: config.initial_credit_bytes.min(aligned_cap),
            corked: config.corked,
            muted: config.muted,
            draining: false,
            started: prebuf_bytes == 0,
            had_audio_since_start: false,
            in_underrun: false,
            volumes,
            write_index: 0,
            read_index: 0,
            played_frames: 0,
            underruns: 0,
            step_fp,
            phase_fp: 0,
            curr_frame: [0.0; MAX_CHANNELS],
            next_frame: [0.0; MAX_CHANNELS],
            has_curr: false,
            has_next: false,
            frame_scratch: [0; MAX_CHANNELS * 8],
        };

        self.streams.insert(id, state);
        Ok(id)
    }

    /// Closes a single stream by ID.
    pub fn close_stream(&mut self, id: u64) -> Result<(), MixerError> {
        self.streams
            .remove(&id)
            .map(|_| ())
            .ok_or(MixerError::UnknownStream { id })
    }

    /// Immediately removes every stream owned by `client_id` and returns their IDs.
    pub fn remove_client(&mut self, client_id: u64) -> Vec<u64> {
        let ids: Vec<u64> = self
            .streams
            .iter()
            .filter_map(|(&id, stream)| (stream.client_id == client_id).then_some(id))
            .collect();
        for id in &ids {
            self.streams.remove(id);
        }
        ids
    }

    /// Pushes frame-aligned interleaved PCM bytes into stream `id`.
    ///
    /// Returns the remaining writable byte capacity on success, or
    /// [`MixerError::BufferFull`] if `bytes` exceeds the ring's free capacity.
    pub fn push_pcm(&mut self, id: u64, bytes: &[u8]) -> Result<usize, MixerError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(MixerError::UnknownStream { id })?;
        if !bytes.len().is_multiple_of(stream.frame_bytes) {
            return Err(MixerError::UnalignedPcm {
                len: bytes.len(),
                frame_bytes: stream.frame_bytes,
            });
        }
        let free = stream.ring.free();
        if bytes.len() > free {
            return Err(MixerError::BufferFull {
                id,
                needed: bytes.len(),
                free,
            });
        }
        if !bytes.is_empty() {
            let pushed = stream.ring.push(bytes);
            debug_assert!(pushed);
            stream.write_index = stream.write_index.saturating_add(bytes.len() as i64);
            stream.outstanding_credit_bytes =
                stream.outstanding_credit_bytes.saturating_sub(bytes.len());
            stream.in_underrun = false;
        }
        Ok(stream.ring.free())
    }

    /// Sets a stream's paused (`corked`) state.
    pub fn set_corked(&mut self, id: u64, corked: bool) -> Result<(), MixerError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(MixerError::UnknownStream { id })?;
        stream.corked = corked;
        Ok(())
    }

    /// Sets a stream's mute flag.
    pub fn set_muted(&mut self, id: u64, muted: bool) -> Result<(), MixerError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(MixerError::UnknownStream { id })?;
        stream.muted = muted;
        Ok(())
    }

    /// Sets uniform linear volume across all channels of stream `id`.
    pub fn set_uniform_volume(&mut self, id: u64, volume: f32) -> Result<(), MixerError> {
        if !volume.is_finite() || volume < 0.0 {
            return Err(MixerError::InvalidVolume);
        }
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(MixerError::UnknownStream { id })?;
        let clamped = volume.min(MAX_VOLUME_GAIN);
        let ch_count = usize::from(stream.format.channels);
        for slot in stream.volumes.iter_mut().take(ch_count) {
            *slot = clamped;
        }
        Ok(())
    }

    /// Sets per-channel linear volumes for stream `id`.
    pub fn set_volumes(&mut self, id: u64, volumes: &[f32]) -> Result<(), MixerError> {
        for &vol in volumes {
            if !vol.is_finite() || vol < 0.0 {
                return Err(MixerError::InvalidVolume);
            }
        }
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(MixerError::UnknownStream { id })?;
        let ch_count = usize::from(stream.format.channels);
        for (idx, slot) in stream.volumes.iter_mut().take(ch_count).enumerate() {
            let val = volumes.get(idx).copied().unwrap_or(1.0);
            *slot = val.min(MAX_VOLUME_GAIN);
        }
        Ok(())
    }

    /// Discards all buffered samples and resets resampler state for stream `id`.
    pub fn flush_stream(&mut self, id: u64) -> Result<(), MixerError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(MixerError::UnknownStream { id })?;
        let dropped = stream.ring.len() as i64;
        stream.ring.clear();
        stream.reset_resampler();
        stream.read_index = stream.read_index.saturating_add(dropped);
        stream.draining = false;
        stream.started = stream.prebuf_bytes == 0;
        stream.had_audio_since_start = false;
        stream.in_underrun = false;
        stream.outstanding_credit_bytes = 0;
        Ok(())
    }

    /// Immediately ends pre-buffering wait on stream `id`.
    pub fn trigger_stream(&mut self, id: u64) -> Result<(), MixerError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(MixerError::UnknownStream { id })?;
        stream.started = true;
        Ok(())
    }

    /// Marks stream `id` to drain remaining buffered samples and then close.
    ///
    /// Returns `Ok(true)` if the stream had zero queued samples and was removed
    /// immediately; `Ok(false)` if samples remain and drain will complete after
    /// subsequent [`Self::mix_period`] calls.
    pub fn start_drain(&mut self, id: u64) -> Result<bool, MixerError> {
        let empty = {
            let stream = self
                .streams
                .get_mut(&id)
                .ok_or(MixerError::UnknownStream { id })?;
            stream.draining = true;
            stream.corked = false;
            stream.started = true;
            stream.ring.len() == 0 && !stream.has_curr
        };
        if empty {
            self.streams.remove(&id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Returns a diagnostic/latency snapshot of stream `id`.
    pub fn snapshot(&self, id: u64) -> Result<StreamSnapshot, MixerError> {
        let stream = self
            .streams
            .get(&id)
            .ok_or(MixerError::UnknownStream { id })?;
        Ok(StreamSnapshot {
            id: stream.id,
            client_id: stream.client_id,
            format: stream.format,
            ring_capacity_bytes: stream.ring.capacity(),
            queued_bytes: stream.ring.len(),
            writable_bytes: stream.ring.free(),
            corked: stream.corked,
            muted: stream.muted,
            draining: stream.draining,
            started: stream.started,
            write_index: stream.write_index,
            read_index: stream.read_index,
            played_frames: stream.played_frames,
            underruns: stream.underruns,
        })
    }

    /// Returns whether `stream_id` belongs to `client_id`.
    #[must_use]
    pub fn stream_belongs_to(&self, stream_id: u64, client_id: u64) -> bool {
        self.streams
            .get(&stream_id)
            .is_some_and(|stream| stream.client_id == client_id)
    }

    /// Returns all active stream IDs owned by `client_id`.
    #[must_use]
    pub fn stream_ids_for_client(&self, client_id: u64) -> Vec<u64> {
        self.streams
            .iter()
            .filter_map(|(&id, stream)| (stream.client_id == client_id).then_some(id))
            .collect()
    }

    /// Mixes `output_frames` of audio across all active streams into `out_bytes`
    /// in [`Self::output_format`] with saturating clipping.
    pub fn mix_period(&mut self, output_frames: usize, out_bytes: &mut Vec<u8>) -> MixReport {
        let out_channels = usize::from(self.output.channels);
        let sample_count = output_frames.saturating_mul(out_channels);
        self.mix_accum.clear();
        self.mix_accum.resize(sample_count, 0.0);

        let mut report = MixReport::default();

        if output_frames > 0 {
            let stream_ids: Vec<u64> = self.streams.keys().copied().collect();
            for id in stream_ids {
                let Some(stream) = self.streams.get_mut(&id) else {
                    continue;
                };
                let outcome = stream.mix_into(output_frames, out_channels, &mut self.mix_accum);
                if outcome.active {
                    report.active_streams += 1;
                }
                if outcome.entered_underrun {
                    report.underruns.push((id, stream.read_index));
                }
                if outcome.drained {
                    report.drained.push(id);
                    continue;
                }
                if !stream.draining && !stream.corked {
                    let accounted = stream
                        .ring
                        .len()
                        .saturating_add(stream.outstanding_credit_bytes);
                    let deficit = stream.target_fill_bytes.saturating_sub(accounted);
                    let free = stream.ring.free();
                    let request = deficit.min(free);
                    if request >= stream.minreq_bytes {
                        stream.outstanding_credit_bytes =
                            stream.outstanding_credit_bytes.saturating_add(request);
                        report.credits.push((id, request));
                    }
                }
            }
            for id in &report.drained {
                self.streams.remove(id);
            }
        }

        out_bytes.clear();
        let bps = self.output.sample_format.bytes_per_sample();
        out_bytes.reserve(sample_count.saturating_mul(bps));
        for &sample in &self.mix_accum {
            encode_sample(
                self.output.sample_format,
                sample.clamp(-1.0, 1.0),
                out_bytes,
            );
        }
        report
    }
}

fn add_mapped_frame(
    in_frame: &[f32; MAX_CHANNELS],
    in_channels: usize,
    volumes: &[f32; MAX_CHANNELS],
    out_frame: &mut [f32],
) {
    let out_channels = out_frame.len();
    if in_channels == 1 {
        let mono = in_frame[0] * volumes[0];
        for dst in out_frame {
            *dst += mono;
        }
        return;
    }
    if out_channels == 1 {
        let mut sum = 0.0_f32;
        for ch in 0..in_channels {
            sum += in_frame[ch] * volumes[ch];
        }
        out_frame[0] += sum / (in_channels as f32);
        return;
    }
    for (ch, dst) in out_frame.iter_mut().enumerate() {
        let src_ch = if ch < in_channels {
            ch
        } else {
            ch % in_channels
        };
        *dst += in_frame[src_ch] * volumes[src_ch];
    }
}

fn decode_sample(format: PcmSampleFormat, bytes: &[u8]) -> f32 {
    match format {
        PcmSampleFormat::Unsigned8 => (f32::from(bytes[0]) - 128.0) / 128.0,
        PcmSampleFormat::Signed8 => f32::from(bytes[0] as i8) / 128.0,
        PcmSampleFormat::Signed16Le => {
            let v = i16::from_le_bytes([bytes[0], bytes[1]]);
            f32::from(v) / 32_768.0
        }
        PcmSampleFormat::Signed16Be => {
            let v = i16::from_be_bytes([bytes[0], bytes[1]]);
            f32::from(v) / 32_768.0
        }
        PcmSampleFormat::Unsigned16Le => {
            let v = u16::from_le_bytes([bytes[0], bytes[1]]);
            (f32::from(v) - 32_768.0) / 32_768.0
        }
        PcmSampleFormat::Signed24Le => {
            let sign_ext = if (bytes[2] & 0x80) != 0 { 0xFF } else { 0x00 };
            let v = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], sign_ext]);
            (v as f32) / 8_388_608.0
        }
        PcmSampleFormat::Signed24In32Le => {
            let v = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let clamped = v.clamp(-8_388_608, 8_388_607);
            (clamped as f32) / 8_388_608.0
        }
        PcmSampleFormat::Signed32Le => {
            let v = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            (v as f64 / 2_147_483_648.0) as f32
        }
        PcmSampleFormat::Signed32Be => {
            let v = i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            (v as f64 / 2_147_483_648.0) as f32
        }
        PcmSampleFormat::Unsigned32Le => {
            let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            ((f64::from(v) - 2_147_483_648.0) / 2_147_483_648.0) as f32
        }
        PcmSampleFormat::Float32Le => {
            let v = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if v.is_finite() { v } else { 0.0 }
        }
        PcmSampleFormat::Float32Be => {
            let v = f32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if v.is_finite() { v } else { 0.0 }
        }
        PcmSampleFormat::Float64Le => {
            let v = f64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            if v.is_finite() { v as f32 } else { 0.0 }
        }
    }
}

fn encode_sample(format: PcmSampleFormat, sample: f32, out: &mut Vec<u8>) {
    let s = if sample.is_finite() {
        sample.clamp(-1.0, 1.0)
    } else {
        0.0
    };
    match format {
        PcmSampleFormat::Unsigned8 => {
            let scaled = ((s * 127.0) + 128.0).round().clamp(0.0, 255.0) as u8;
            out.push(scaled);
        }
        PcmSampleFormat::Signed8 => {
            let scaled = (s * 127.0).round().clamp(-128.0, 127.0) as i8;
            out.push(scaled as u8);
        }
        PcmSampleFormat::Signed16Le => {
            let scaled = (s * 32_767.0).round().clamp(-32_768.0, 32_767.0) as i16;
            out.extend_from_slice(&scaled.to_le_bytes());
        }
        PcmSampleFormat::Signed16Be => {
            let scaled = (s * 32_767.0).round().clamp(-32_768.0, 32_767.0) as i16;
            out.extend_from_slice(&scaled.to_be_bytes());
        }
        PcmSampleFormat::Unsigned16Le => {
            let scaled = ((s * 32_767.0) + 32_768.0).round().clamp(0.0, 65_535.0) as u16;
            out.extend_from_slice(&scaled.to_le_bytes());
        }
        PcmSampleFormat::Signed24Le => {
            let scaled = (s * 8_388_607.0).round().clamp(-8_388_608.0, 8_388_607.0) as i32;
            let bytes = scaled.to_le_bytes();
            out.extend_from_slice(&bytes[..3]);
        }
        PcmSampleFormat::Signed24In32Le => {
            let scaled = (s * 8_388_607.0).round().clamp(-8_388_608.0, 8_388_607.0) as i32;
            out.extend_from_slice(&scaled.to_le_bytes());
        }
        PcmSampleFormat::Signed32Le => {
            let scaled = (f64::from(s) * 2_147_483_647.0)
                .round()
                .clamp(-2_147_483_648.0, 2_147_483_647.0) as i32;
            out.extend_from_slice(&scaled.to_le_bytes());
        }
        PcmSampleFormat::Signed32Be => {
            let scaled = (f64::from(s) * 2_147_483_647.0)
                .round()
                .clamp(-2_147_483_648.0, 2_147_483_647.0) as i32;
            out.extend_from_slice(&scaled.to_be_bytes());
        }
        PcmSampleFormat::Unsigned32Le => {
            let scaled = (f64::from(s) * 2_147_483_647.0 + 2_147_483_648.0)
                .round()
                .clamp(0.0, 4_294_967_295.0) as u32;
            out.extend_from_slice(&scaled.to_le_bytes());
        }
        PcmSampleFormat::Float32Le => out.extend_from_slice(&s.to_le_bytes()),
        PcmSampleFormat::Float32Be => out.extend_from_slice(&s.to_be_bytes()),
        PcmSampleFormat::Float64Le => out.extend_from_slice(&f64::from(s).to_le_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stereo_s16_48k() -> PcmFormat {
        PcmFormat {
            rate: 48_000,
            channels: 2,
            sample_format: PcmSampleFormat::Signed16Le,
        }
    }

    fn s16_bytes(samples: &[i16]) -> Vec<u8> {
        let mut out = Vec::with_capacity(samples.len() * 2);
        for &s in samples {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }

    fn decode_s16_le(bytes: &[u8]) -> Vec<i16> {
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| i16::from_le_bytes(*c))
            .collect()
    }

    #[test]
    fn negotiates_canonical_device_format() {
        let info = StreamInfo {
            id: 0,
            rates: vec![22_050, 44_100, 48_000, 96_000],
            formats: vec![SampleFormat::Float32, SampleFormat::Signed16],
            channels_min: 1,
            channels_max: 6,
        };
        let fmt = select_device_format(&info).expect("supported format");
        assert_eq!(fmt.rate, 48_000);
        assert_eq!(fmt.channels, 2);
        assert_eq!(fmt.sample_format, SampleFormat::Signed16);

        let float_only = StreamInfo {
            id: 1,
            rates: vec![44_100],
            formats: vec![SampleFormat::Float32],
            channels_min: 1,
            channels_max: 1,
        };
        let fmt2 = select_device_format(&float_only).expect("float mono fallback");
        assert_eq!(fmt2.rate, 44_100);
        assert_eq!(fmt2.channels, 1);
        assert_eq!(fmt2.sample_format, SampleFormat::Float32);
    }

    #[test]
    fn mixes_multiple_streams_with_saturating_clipping() {
        let mut mixer = MixerEngine::new(stereo_s16_48k()).unwrap();
        let s1 = mixer
            .open_stream(1, StreamConfig::with_defaults(stereo_s16_48k()))
            .unwrap();
        let s2 = mixer
            .open_stream(2, StreamConfig::with_defaults(stereo_s16_48k()))
            .unwrap();

        mixer
            .push_pcm(s1, &s16_bytes(&[20_000, -20_000, 10_000, -5_000]))
            .unwrap();
        mixer
            .push_pcm(s2, &s16_bytes(&[20_000, -20_000, 5_000, 2_000]))
            .unwrap();

        let mut out = Vec::new();
        let report = mixer.mix_period(2, &mut out);
        assert_eq!(report.active_streams, 2);
        let decoded = decode_s16_le(&out);
        assert_eq!(decoded.len(), 4);
        // Frame 0 saturates cleanly at +32767 / -32767 rather than wrapping.
        assert_eq!(decoded[0], 32_767);
        assert_eq!(decoded[1], -32_767);
        // Frame 1 sums linearly within range.
        assert!((decoded[2] - 15_000).abs() <= 2);
        assert!((decoded[3] - (-3_000)).abs() <= 2);
    }

    #[test]
    fn converts_u8_f32_and_mono_to_stereo_cleanly() {
        let mut mixer = MixerEngine::new(stereo_s16_48k()).unwrap();
        let mono_u8 = mixer
            .open_stream(
                1,
                StreamConfig::with_defaults(PcmFormat {
                    rate: 48_000,
                    channels: 1,
                    sample_format: PcmSampleFormat::Unsigned8,
                }),
            )
            .unwrap();
        let mono_f32 = mixer
            .open_stream(
                2,
                StreamConfig::with_defaults(PcmFormat {
                    rate: 48_000,
                    channels: 1,
                    sample_format: PcmSampleFormat::Float32Le,
                }),
            )
            .unwrap();

        // U8 128 = 0.0, 255 = +0.9921875; F32 = -0.5 -> sum ~ +0.492 on both L and R.
        mixer.push_pcm(mono_u8, &[128, 255]).unwrap();
        let mut f32_bytes = Vec::new();
        f32_bytes.extend_from_slice(&0.25_f32.to_le_bytes());
        f32_bytes.extend_from_slice(&(-0.5_f32).to_le_bytes());
        mixer.push_pcm(mono_f32, &f32_bytes).unwrap();

        let mut out = Vec::new();
        mixer.mix_period(2, &mut out);
        let decoded = decode_s16_le(&out);
        // Frame 0: 0 + 0.25 => ~8192 on both L and R.
        assert!((decoded[0] - 8192).abs() <= 4);
        assert_eq!(decoded[0], decoded[1]);
        // Frame 1: ~0.992 - 0.5 = ~0.492 => ~16127 on both L and R.
        assert!((decoded[2] - 16_127).abs() <= 16);
        assert_eq!(decoded[2], decoded[3]);
    }

    #[test]
    fn linear_resampler_upsamples_24k_to_48k_across_periods() {
        let mut mixer = MixerEngine::new(stereo_s16_48k()).unwrap();
        let s = mixer
            .open_stream(
                1,
                StreamConfig::with_defaults(PcmFormat {
                    rate: 24_000,
                    channels: 1,
                    sample_format: PcmSampleFormat::Float32Le,
                }),
            )
            .unwrap();

        // Feed 4 frames at 24 kHz: [0.0, 0.4, 0.8, 0.4]
        let mut bytes = Vec::new();
        for val in [0.0_f32, 0.4, 0.8, 0.4] {
            bytes.extend_from_slice(&val.to_le_bytes());
        }
        mixer.push_pcm(s, &bytes).unwrap();

        let mut out1 = Vec::new();
        mixer.mix_period(3, &mut out1);
        let d1 = decode_s16_le(&out1);
        // Expected 24k->48k frames at t=0.0, 0.5, 1.0: 0.0, 0.2, 0.4
        assert!((d1[0]).abs() <= 2);
        assert!((d1[2] - (0.2 * 32_767.0) as i16).abs() <= 4);
        assert!((d1[4] - (0.4 * 32_767.0) as i16).abs() <= 4);

        // Next period continues seamlessly from t=1.5 -> 0.6, t=2.0 -> 0.8
        let mut out2 = Vec::new();
        mixer.mix_period(2, &mut out2);
        let d2 = decode_s16_le(&out2);
        assert!((d2[0] - (0.6 * 32_767.0) as i16).abs() <= 4);
        assert!((d2[2] - (0.8 * 32_767.0) as i16).abs() <= 4);
    }

    #[test]
    fn enforces_max_streams_ring_bounds_and_alignment() {
        let mut mixer = MixerEngine::new(stereo_s16_48k()).unwrap();
        // Oversized ring capacity rejected.
        let mut too_big = StreamConfig::with_defaults(stereo_s16_48k());
        too_big.ring_capacity_bytes = MAX_STREAM_RING_BYTES + 4;
        assert!(matches!(
            mixer.open_stream(1, too_big),
            Err(MixerError::RingCapacityExceeded { .. })
        ));

        // Up to MAX_CONCURRENT_STREAMS allowed; 33rd rejected.
        for i in 0..MAX_CONCURRENT_STREAMS {
            mixer
                .open_stream(i as u64, StreamConfig::with_defaults(stereo_s16_48k()))
                .unwrap();
        }
        assert!(matches!(
            mixer.open_stream(99, StreamConfig::with_defaults(stereo_s16_48k())),
            Err(MixerError::TooManyStreams {
                max: MAX_CONCURRENT_STREAMS
            })
        ));

        // Client disconnect immediately frees its streams.
        assert_eq!(mixer.remove_client(0), vec![1]);
        assert_eq!(mixer.stream_count(), MAX_CONCURRENT_STREAMS - 1);

        // Ring backpressure & alignment checks on a bounded small ring.
        let mut small = StreamConfig::with_defaults(stereo_s16_48k());
        small.ring_capacity_bytes = 8; // 2 stereo s16 frames
        let s = mixer.open_stream(200, small).unwrap();
        assert!(matches!(
            mixer.push_pcm(s, &[1, 2, 3]),
            Err(MixerError::UnalignedPcm {
                len: 3,
                frame_bytes: 4
            })
        ));
        assert_eq!(
            mixer
                .push_pcm(s, &s16_bytes(&[100, 100, 200, 200]))
                .unwrap(),
            0
        );
        assert!(matches!(
            mixer.push_pcm(s, &s16_bytes(&[300, 300])),
            Err(MixerError::BufferFull {
                needed: 4,
                free: 0,
                ..
            })
        ));
    }

    #[test]
    fn cork_mute_volume_flush_drain_and_underrun_semantics() {
        let mut mixer = MixerEngine::new(stereo_s16_48k()).unwrap();
        let s = mixer
            .open_stream(1, StreamConfig::with_defaults(stereo_s16_48k()))
            .unwrap();
        mixer
            .push_pcm(s, &s16_bytes(&[10_000, 10_000, 10_000, 10_000]))
            .unwrap();

        // Corked: does not consume buffered samples.
        mixer.set_corked(s, true).unwrap();
        let mut out = Vec::new();
        let r1 = mixer.mix_period(1, &mut out);
        assert_eq!(r1.active_streams, 0);
        assert_eq!(decode_s16_le(&out), vec![0, 0]);
        assert_eq!(mixer.snapshot(s).unwrap().queued_bytes, 8);

        // Uncork + 50% volume: plays 1 frame at half amplitude.
        mixer.set_corked(s, false).unwrap();
        mixer.set_uniform_volume(s, 0.5).unwrap();
        mixer.mix_period(1, &mut out);
        assert!((decode_s16_le(&out)[0] - 5_000).abs() <= 2);

        // Mute consumes samples at playback rate while outputting silence.
        mixer.set_muted(s, true).unwrap();
        mixer.mix_period(1, &mut out);
        assert_eq!(decode_s16_le(&out), vec![0, 0]);
        assert_eq!(mixer.snapshot(s).unwrap().queued_bytes, 0);

        // Next period hits underrun once until more audio arrives.
        let r_underrun = mixer.mix_period(1, &mut out);
        assert_eq!(r_underrun.underruns.len(), 1);
        let r_still_dry = mixer.mix_period(1, &mut out);
        assert!(r_still_dry.underruns.is_empty());

        // Drain plays remaining samples and removes stream.
        mixer.set_muted(s, false).unwrap();
        mixer.push_pcm(s, &s16_bytes(&[4_000, 4_000])).unwrap();
        assert!(!mixer.start_drain(s).unwrap());
        let r_drain = mixer.mix_period(2, &mut out);
        assert_eq!(r_drain.drained, vec![s]);
        assert_eq!(mixer.stream_count(), 0);
    }

    #[test]
    fn downsamples_96k_and_converts_s24_s32_s16be_to_float32_output() {
        let f32_out = PcmFormat {
            rate: 48_000,
            channels: 1,
            sample_format: PcmSampleFormat::Float32Le,
        };
        let mut mixer = MixerEngine::new(f32_out).unwrap();

        // 96 kHz stereo S16BE -> 48 kHz mono Float32Le (step = 2.0)
        let s_96k = mixer
            .open_stream(
                1,
                StreamConfig::with_defaults(PcmFormat {
                    rate: 96_000,
                    channels: 2,
                    sample_format: PcmSampleFormat::Signed16Be,
                }),
            )
            .unwrap();
        let mut be_bytes = Vec::new();
        for v in [16_384_i16, 16_384, 0, 0, 8_192, 8_192, 0, 0] {
            be_bytes.extend_from_slice(&v.to_be_bytes());
        }
        mixer.push_pcm(s_96k, &be_bytes).unwrap();

        // 48 kHz mono S24LE stream
        let s_24 = mixer
            .open_stream(
                2,
                StreamConfig::with_defaults(PcmFormat {
                    rate: 48_000,
                    channels: 1,
                    sample_format: PcmSampleFormat::Signed24Le,
                }),
            )
            .unwrap();
        let s24_half: i32 = 4_194_304; // +0.5 in 24-bit signed
        let mut s24_bytes = Vec::new();
        for _ in 0..2 {
            s24_bytes.extend_from_slice(&s24_half.to_le_bytes()[..3]);
        }
        mixer.push_pcm(s_24, &s24_bytes).unwrap();

        let mut out = Vec::new();
        mixer.mix_period(2, &mut out);
        assert_eq!(out.len(), 8);
        let f0 = f32::from_le_bytes(out[0..4].try_into().unwrap());
        let f1 = f32::from_le_bytes(out[4..8].try_into().unwrap());
        // Frame 0: 0.5 (96k idx 0) + 0.5 (s24) = 1.0 (clamped)
        assert!((f0 - 1.0).abs() < 0.01);
        // Frame 1: 0.25 (96k idx 2) + 0.5 (s24) = 0.75
        assert!((f1 - 0.75).abs() < 0.01);
    }

    #[test]
    fn prebuf_credits_and_multi_client_disconnect_isolation() {
        let mut mixer = MixerEngine::new(stereo_s16_48k()).unwrap();
        let mut cfg = StreamConfig::with_defaults(stereo_s16_48k());
        cfg.ring_capacity_bytes = 64;
        cfg.target_fill_bytes = 32;
        cfg.prebuf_bytes = 16;
        cfg.minreq_bytes = 8;
        cfg.initial_credit_bytes = 32;

        let s1 = mixer.open_stream(10, cfg).unwrap();
        let s2 = mixer
            .open_stream(20, StreamConfig::with_defaults(stereo_s16_48k()))
            .unwrap();

        // Only 8 bytes pushed (< prebuf 16): stream 10 does not play yet.
        mixer
            .push_pcm(s1, &s16_bytes(&[1000, 1000, 1000, 1000]))
            .unwrap();
        mixer.push_pcm(s2, &s16_bytes(&[2000, 2000])).unwrap();

        let mut out = Vec::new();
        let r1 = mixer.mix_period(1, &mut out);
        assert_eq!(r1.active_streams, 1);
        assert_eq!(decode_s16_le(&out), vec![2000, 2000]);
        assert_eq!(mixer.snapshot(s1).unwrap().queued_bytes, 8);

        // Push 16 more bytes -> crosses prebuf -> starts playing and emits credit refill.
        mixer.push_pcm(s1, &s16_bytes(&[500; 8])).unwrap();
        let r2 = mixer.mix_period(4, &mut out);
        assert_eq!(r2.active_streams, 2);
        assert!(!r2.credits.is_empty());

        // Removing client 10 removes s1 while s2 stays intact.
        assert_eq!(mixer.remove_client(10), vec![s1]);
        assert!(mixer.snapshot(s1).is_err());
        assert!(mixer.snapshot(s2).is_ok());
    }
}
