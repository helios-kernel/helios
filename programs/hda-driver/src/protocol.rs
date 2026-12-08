//! Intel High Definition Audio (Revision 1.0a) register offsets, CORB/RIRB
//! verb encoding, stream format encoding, BDL descriptors, and codec parameter
//! decoding.
//!
//! Pure wire definitions with zero runtime or hardware dependencies so every
//! bit-level invariant is unit-tested on the host.

use helios_api::audio_driver::SampleFormat;

/// Controller MMIO register byte offsets inside BAR0 (Intel HDA Spec §3.3).
pub mod reg {
    /// Global Capabilities (16-bit, RO).
    pub const GCAP: usize = 0x00;
    /// Global Control (32-bit, RW).
    pub const GCTL: usize = 0x08;
    /// State Change Status (16-bit, RWC).
    pub const STATESTS: usize = 0x0e;
    /// Interrupt Control (32-bit, RW).
    pub const INTCTL: usize = 0x20;
    /// Interrupt Status (32-bit, RO).
    pub const INTSTS: usize = 0x24;

    /// CORB Lower Base Address (32-bit, RW).
    pub const CORBLBASE: usize = 0x40;
    /// CORB Upper Base Address (32-bit, RW).
    pub const CORBUBASE: usize = 0x44;
    /// CORB Write Pointer (16-bit, RW).
    pub const CORBWP: usize = 0x48;
    /// CORB Read Pointer (16-bit, RW).
    pub const CORBRP: usize = 0x4a;
    /// CORB Control (8-bit, RW).
    pub const CORBCTL: usize = 0x4c;
    /// CORB Status (8-bit, RWC).
    pub const CORBSTS: usize = 0x4d;
    /// CORB Size (8-bit, RW/RO).
    pub const CORBSIZE: usize = 0x4e;

    /// RIRB Lower Base Address (32-bit, RW).
    pub const RIRBLBASE: usize = 0x50;
    /// RIRB Upper Base Address (32-bit, RW).
    pub const RIRBUBASE: usize = 0x54;
    /// RIRB Write Pointer (16-bit, RW).
    pub const RIRBWP: usize = 0x58;
    /// Response Interrupt Count (16-bit, RW).
    pub const RINTCNT: usize = 0x5a;
    /// RIRB Control (8-bit, RW).
    pub const RIRBCTL: usize = 0x5c;
    /// RIRB Status (8-bit, RWC).
    pub const RIRBSTS: usize = 0x5d;
    /// RIRB Size (8-bit, RW/RO).
    pub const RIRBSIZE: usize = 0x5e;

    /// Base offset of Stream Descriptor 0; each descriptor occupies `0x20` bytes.
    pub const STREAM_DESC_BASE: usize = 0x80;
    pub const STREAM_DESC_STRIDE: usize = 0x20;

    /// Stream Descriptor relative offsets (Intel HDA Spec §3.3.35–§3.3.42).
    pub const SD_CTL_LO: usize = 0x00;
    pub const SD_CTL_HI: usize = 0x02;
    pub const SD_STS: usize = 0x03;
    pub const SD_LPIB: usize = 0x04;
    pub const SD_CBL: usize = 0x08;
    pub const SD_LVI: usize = 0x0c;
    pub const SD_FMT: usize = 0x12;
    pub const SD_BDPL: usize = 0x18;
    pub const SD_BDPU: usize = 0x1c;
}

/// Bit definitions for controller and stream registers.
pub mod bits {
    /// `GCTL.CRST`: Controller Reset (0 = in reset, 1 = active).
    pub const GCTL_CRST: u32 = 1 << 0;

    /// `INTCTL` / `INTSTS`: Global and Controller interrupt enable/status bits.
    pub const INT_GIE: u32 = 1 << 31;
    pub const INT_CIE: u32 = 1 << 30;

    /// `CORBRP.CORBRPRST`: CORB Read Pointer Reset handshake bit.
    pub const CORBRP_RST: u16 = 1 << 15;
    /// `CORBCTL.CORBRUN`: CORB DMA Engine Run.
    pub const CORBCTL_RUN: u8 = 1 << 1;

    /// `RIRBWP.RIRBWPRST`: RIRB Write Pointer Reset (write 1 to clear WP to 0).
    pub const RIRBWP_RST: u16 = 1 << 15;
    /// `RIRBCTL.RINTCTL`: Response Interrupt Control (latches `RIRBSTS.RINTFL`
    /// after `RINTCNT` responses).
    pub const RIRBCTL_INT_EN: u8 = 1 << 0;
    /// `RIRBCTL.RIRBDMAEN`: RIRB DMA Engine Run.
    pub const RIRBCTL_DMAEN: u8 = 1 << 1;
    /// `RIRBSTS.RINTFL` (W1C) and `RIRBSTS.RIRBOIS` (W1C).
    pub const RIRBSTS_INTFL: u8 = 1 << 0;
    pub const RIRBSTS_OIS: u8 = 1 << 2;

    /// `SD_CTL` low 16-bit control flags.
    pub const SD_CTL_SRST: u16 = 1 << 0;
    pub const SD_CTL_RUN: u16 = 1 << 1;
    pub const SD_CTL_IOCE: u16 = 1 << 2;
    pub const SD_CTL_FEIE: u16 = 1 << 3;
    pub const SD_CTL_DEIE: u16 = 1 << 4;

    /// `SD_STS` status bits (W1C).
    pub const SD_STS_BCIS: u8 = 1 << 2;
    pub const SD_STS_FIFOE: u8 = 1 << 3;
    pub const SD_STS_DESE: u8 = 1 << 4;
    pub const SD_STS_CLEAR_ALL: u8 = SD_STS_BCIS | SD_STS_FIFOE | SD_STS_DESE;
}

/// Codec parameter IDs for `GET_PARAMETER` (Intel HDA Spec §7.3.4).
pub mod param {
    pub const SUBORDINATE_NODE_COUNT: u8 = 0x04;
    pub const FUNCTION_GROUP_TYPE: u8 = 0x05;
    pub const AUDIO_WIDGET_CAP: u8 = 0x09;
    pub const PCM_SIZE_RATE: u8 = 0x0a;
    pub const PIN_CAPS: u8 = 0x0c;
    pub const INPUT_AMP_CAPS: u8 = 0x0d;
    pub const OUTPUT_AMP_CAPS: u8 = 0x12;
}

/// Widget type values in `AUDIO_WIDGET_CAP[23:20]` (Intel HDA Spec §7.3.4.6).
pub mod widget_type {
    pub const AUDIO_OUTPUT_DAC: u8 = 0x0;
    pub const PIN_COMPLEX: u8 = 0x4;
}

/// Decoded Global Capabilities register (`GCAP`, Intel HDA Spec §3.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobalCaps {
    /// Number of Output Streams Supported.
    pub output_streams: u8,
    /// Number of Input Streams Supported.
    pub input_streams: u8,
    /// Number of Bidirectional Streams Supported.
    pub bidir_streams: u8,
    /// Whether the controller supports 64-bit DMA addresses.
    pub supports_64bit: bool,
}

impl GlobalCaps {
    pub const fn parse(raw: u16) -> Self {
        Self {
            output_streams: ((raw >> 12) & 0x0f) as u8,
            input_streams: ((raw >> 8) & 0x0f) as u8,
            bidir_streams: ((raw >> 3) & 0x1f) as u8,
            supports_64bit: (raw & 1) != 0,
        }
    }

    /// Stream descriptor index of the first Output Stream (input streams come first).
    pub const fn first_output_stream_index(self) -> usize {
        self.input_streams as usize
    }

    /// BAR0 byte offset of output stream `output_index` (`0..output_streams`).
    pub const fn output_stream_offset(self, output_index: usize) -> usize {
        reg::STREAM_DESC_BASE
            + (self.first_output_stream_index() + output_index) * reg::STREAM_DESC_STRIDE
    }
}

/// Selects the largest ring size supported by `CORBSZCAP` / `RIRBSZCAP`.
///
/// Returns `(size_code, entry_count)` where `size_code` is written to bits `[1:0]`
/// of `CORBSIZE` / `RIRBSIZE`.
pub const fn select_ring_size(size_reg: u8) -> Option<(u8, usize)> {
    let cap = (size_reg >> 4) & 0x0f;
    if (cap & 0b0100) != 0 {
        Some((0b10, 256))
    } else if (cap & 0b0010) != 0 {
        Some((0b01, 16))
    } else if (cap & 0b0001) != 0 {
        Some((0b00, 2))
    } else {
        None
    }
}

/// Encodes a 32-bit HDA codec verb (Intel HDA Spec §7.3.1).
pub const fn encode_verb(cad: u8, nid: u8, verb_and_payload: u32) -> u32 {
    ((cad as u32 & 0x0f) << 28) | ((nid as u32) << 20) | (verb_and_payload & 0x000f_ffff)
}

/// `GET_PARAMETER` verb (`0xf00` + 8-bit parameter ID).
pub const fn verb_get_parameter(cad: u8, nid: u8, param_id: u8) -> u32 {
    encode_verb(cad, nid, 0x000f_0000 | (param_id as u32))
}

/// `SET_CONVERTER_FORMAT` verb (`0x2` + 16-bit stream format).
pub const fn verb_set_converter_format(cad: u8, nid: u8, fmt: u16) -> u32 {
    encode_verb(cad, nid, 0x0002_0000 | (fmt as u32))
}

/// `SET_AMP_GAIN_MUTE` verb (`0x3` + 16-bit amplifier payload).
///
/// Configures the output amplifier on both Left and Right channels, unmuted,
/// at `gain` (0..=0x7f).
pub const fn verb_set_output_amp_gain(cad: u8, nid: u8, gain: u8) -> u32 {
    // Bit 15 = Set Output Amp, Bit 13 = Set Left, Bit 12 = Set Right, Bit 7 = 0 (Unmute).
    let payload: u32 = (1 << 15) | (1 << 13) | (1 << 12) | ((gain & 0x7f) as u32);
    encode_verb(cad, nid, 0x0003_0000 | payload)
}

/// `SET_AMP_GAIN_MUTE` verb (`0x3`) targeting the input amplifier (index 0) on
/// both Left and Right channels, unmuted, at `gain` (0..=0x7f).
pub const fn verb_set_input_amp_gain(cad: u8, nid: u8, gain: u8) -> u32 {
    // Bit 14 = Set Input Amp, Bit 13 = Set Left, Bit 12 = Set Right, Bit 7 = 0 (Unmute).
    let payload: u32 = (1 << 14) | (1 << 13) | (1 << 12) | ((gain & 0x7f) as u32);
    encode_verb(cad, nid, 0x0003_0000 | payload)
}

/// `SET_POWER_STATE` verb (`0x705` + power state; `0` = D0 full power).
pub const fn verb_set_power_state(cad: u8, nid: u8, state: u8) -> u32 {
    encode_verb(cad, nid, 0x0007_0500 | ((state & 0x0f) as u32))
}

/// `SET_CONVERTER_STREAM_CHANNEL` verb (`0x706` + `(stream_tag << 4) | channel`).
pub const fn verb_set_converter_stream_channel(cad: u8, nid: u8, tag: u8, channel: u8) -> u32 {
    let payload = (((tag & 0x0f) << 4) | (channel & 0x0f)) as u32;
    encode_verb(cad, nid, 0x0007_0600 | payload)
}

/// `SET_PIN_WIDGET_CONTROL` verb (`0x707` + control flags; `0x40` = Out Enable).
pub const fn verb_set_pin_widget_control(cad: u8, nid: u8, control: u8) -> u32 {
    encode_verb(cad, nid, 0x0007_0700 | (control as u32))
}

/// `SET_EAPD_BTL_ENABLE` verb (`0x70c` + flags; `0x02` = EAPD).
pub const fn verb_set_eapd_enable(cad: u8, nid: u8, flags: u8) -> u32 {
    encode_verb(cad, nid, 0x0007_0c00 | (flags as u32))
}

/// `GET_CONFIGURATION_DEFAULT` verb (`0xf1c00`).
pub const fn verb_get_config_default(cad: u8, nid: u8) -> u32 {
    encode_verb(cad, nid, 0x000f_1c00)
}

/// Decodes `(start_nid, count)` from a `SUBORDINATE_NODE_COUNT` response.
pub const fn decode_subordinate_nodes(resp: u32) -> (u8, u8) {
    let start = ((resp >> 16) & 0xff) as u8;
    let count = (resp & 0xff) as u8;
    (start, count)
}

/// Extracts the 4-bit widget type from `AUDIO_WIDGET_CAP`.
pub const fn decode_widget_type(widget_cap: u32) -> u8 {
    ((widget_cap >> 20) & 0x0f) as u8
}

/// Whether `CONFIG_DEFAULT` describes a physically connected output jack
/// (port connectivity bits `[31:30] != 0b01` No Physical Connection, and default
/// device bits `[23:20]` in Line Out / Speaker / HP Out / Digital Out).
pub const fn is_output_pin_config(config_default: u32) -> bool {
    let connectivity = (config_default >> 30) & 0b11;
    if connectivity == 0b01 {
        return false;
    }
    let default_dev = (config_default >> 20) & 0x0f;
    matches!(default_dev, 0x0..=0x3)
}

/// Extracts the nominal 0 dB gain offset from `OUTPUT_AMP_CAPS[6:0]`, clamping
/// to `NUM_STEPS` (`OUTPUT_AMP_CAPS[14:8]`).
pub const fn nominal_amp_gain(amp_caps: u32) -> u8 {
    let offset = (amp_caps & 0x7f) as u8;
    let num_steps = ((amp_caps >> 8) & 0x7f) as u8;
    if offset <= num_steps {
        offset
    } else {
        num_steps
    }
}

/// Supported sample rates advertised by `PCM_SIZE_RATE` bits `[11:0]`
/// (Intel HDA Spec §7.3.4.7).
pub fn decode_pcm_rates(pcm_param: u32) -> Vec<u32> {
    const RATE_TABLE: [(u32, u32); 11] = [
        (0, 8_000),
        (1, 11_025),
        (2, 16_000),
        (3, 22_050),
        (4, 32_000),
        (5, 44_100),
        (6, 48_000),
        (7, 88_200),
        (8, 96_000),
        (9, 176_400),
        (10, 192_000),
    ];
    let mut rates = Vec::new();
    for (bit, hz) in RATE_TABLE {
        if (pcm_param & (1 << bit)) != 0 {
            rates.push(hz);
        }
    }
    if rates.is_empty() {
        // Intel HDA §7.3.4.7: 48 kHz is always mandatory on HDA codecs.
        rates.push(48_000);
    }
    rates
}

/// Supported linear PCM formats advertised by `PCM_SIZE_RATE` bits `[20:16]`
/// (Intel HDA Spec §7.3.4.7).
pub fn decode_pcm_formats(pcm_param: u32) -> Vec<SampleFormat> {
    let mut formats = Vec::new();
    if (pcm_param & (1 << 16)) != 0 {
        formats.push(SampleFormat::Signed8);
    }
    if (pcm_param & (1 << 17)) != 0 {
        formats.push(SampleFormat::Signed16);
    }
    if (pcm_param & (1 << 20)) != 0 {
        formats.push(SampleFormat::Signed32);
    }
    if formats.is_empty() {
        // Intel HDA §7.3.4.7: 16-bit PCM is always mandatory on HDA codecs.
        formats.push(SampleFormat::Signed16);
    }
    formats
}

/// Encodes `(rate_hz, channels, format)` into the 16-bit HDA Stream Format
/// descriptor (`SD_FMT` and `SET_CONVERTER_FORMAT`, Intel HDA Spec §3.7.1).
pub const fn encode_stream_format(rate_hz: u32, channels: u8, format: SampleFormat) -> Option<u16> {
    if channels == 0 || channels > 16 {
        return None;
    }
    // (base_44k1, mult_code, div_code)
    let (base, mult, div): (u16, u16, u16) = match rate_hz {
        8_000 => (0, 0, 5),   // 48 kHz / 6
        11_025 => (1, 0, 3),  // 44.1 kHz / 4
        16_000 => (0, 0, 2),  // 48 kHz / 3
        22_050 => (1, 0, 1),  // 44.1 kHz / 2
        32_000 => (0, 1, 2),  // 48 kHz * 2 / 3
        44_100 => (1, 0, 0),  // 44.1 kHz * 1 / 1
        48_000 => (0, 0, 0),  // 48 kHz * 1 / 1
        88_200 => (1, 1, 0),  // 44.1 kHz * 2 / 1
        96_000 => (0, 1, 0),  // 48 kHz * 2 / 1
        176_400 => (1, 3, 0), // 44.1 kHz * 4 / 1
        192_000 => (0, 3, 0), // 48 kHz * 4 / 1
        _ => return None,
    };
    let bits_code: u16 = match format {
        SampleFormat::Signed8 => 0,
        SampleFormat::Signed16 => 1,
        SampleFormat::Signed32 => 4,
        _ => return None,
    };
    let chan_code = (channels - 1) as u16;
    Some((base << 14) | (mult << 11) | (div << 8) | (bits_code << 4) | chan_code)
}

/// Encodes one 16-byte Buffer Descriptor List entry (Intel HDA Spec §3.6.3).
pub fn encode_bdl_entry(phys_addr: u64, length: u32, ioc: bool) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&phys_addr.to_le_bytes());
    bytes[8..12].copy_from_slice(&length.to_le_bytes());
    bytes[12..16].copy_from_slice(&u32::from(ioc).to_le_bytes());
    bytes
}

/// Computes how many BDL period boundaries `SD_LPIB` crossed between
/// `prev_slot` and `cur_lpib`, returning `(completed_periods, next_slot)`.
pub const fn completed_periods_from_lpib(
    prev_slot: usize,
    cur_lpib: u32,
    period_bytes: u32,
    periods: usize,
    bcis_set: bool,
) -> (usize, usize) {
    if period_bytes == 0 || periods == 0 {
        return (0, prev_slot);
    }
    let cur_slot = ((cur_lpib / period_bytes) as usize) % periods;
    let crossed = (cur_slot + periods - (prev_slot % periods)) % periods;
    if crossed == 0 && bcis_set {
        // When BCIS fired and LPIB already wrapped back to the same slot (or
        // stayed at boundary), advance by one period so the FIFO never stalls.
        (1, (prev_slot + 1) % periods)
    } else {
        (crossed, cur_slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ich9_gcap_and_computes_first_output_stream() {
        // QEMU ich9-intel-hda: 4 OSS, 4 ISS, 0 BSS, 64OK=1 -> 0x4401.
        let caps = GlobalCaps::parse(0x4401);
        assert_eq!(caps.output_streams, 4);
        assert_eq!(caps.input_streams, 4);
        assert_eq!(caps.bidir_streams, 0);
        assert!(caps.supports_64bit);
        assert_eq!(caps.first_output_stream_index(), 4);
        assert_eq!(caps.output_stream_offset(0), 0x100);
        assert_eq!(caps.output_stream_offset(1), 0x120);
    }

    #[test]
    fn encodes_standard_hda_stream_formats() {
        // 48 kHz stereo S16: base=0, mult=0, div=0, bits=1, chan=1 -> 0x0011.
        assert_eq!(
            encode_stream_format(48_000, 2, SampleFormat::Signed16),
            Some(0x0011)
        );
        // 44.1 kHz stereo S16: base=1, mult=0, div=0, bits=1, chan=1 -> 0x4011.
        assert_eq!(
            encode_stream_format(44_100, 2, SampleFormat::Signed16),
            Some(0x4011)
        );
        // 96 kHz mono S32: base=0, mult=1, div=0, bits=4, chan=0 -> 0x0840.
        assert_eq!(
            encode_stream_format(96_000, 1, SampleFormat::Signed32),
            Some(0x0840)
        );
        // Unsupported float / 0 channels / odd rate rejected cleanly.
        assert_eq!(encode_stream_format(48_000, 2, SampleFormat::Float32), None);
        assert_eq!(
            encode_stream_format(48_000, 0, SampleFormat::Signed16),
            None
        );
        assert_eq!(encode_stream_format(5_512, 2, SampleFormat::Signed16), None);
    }

    #[test]
    fn encodes_corb_verbs_and_bdl_entries() {
        assert_eq!(
            verb_get_parameter(0, 1, param::SUBORDINATE_NODE_COUNT),
            0x001f_0004
        );
        assert_eq!(verb_set_converter_format(0, 2, 0x0011), 0x0022_0011);
        assert_eq!(verb_set_converter_stream_channel(0, 2, 1, 0), 0x0027_0610);
        assert_eq!(verb_set_pin_widget_control(0, 3, 0x40), 0x0037_0740);

        let bdl = encode_bdl_entry(0x1234_5678_9abc_0000, 1920, true);
        assert_eq!(
            u64::from_le_bytes(bdl[0..8].try_into().unwrap()),
            0x1234_5678_9abc_0000
        );
        assert_eq!(u32::from_le_bytes(bdl[8..12].try_into().unwrap()), 1920);
        assert_eq!(u32::from_le_bytes(bdl[12..16].try_into().unwrap()), 1);
    }

    #[test]
    fn decodes_pcm_capabilities_and_ring_sizes() {
        let pcm = (1 << 5) | (1 << 6) | (1 << 17) | (1 << 20);
        assert_eq!(decode_pcm_rates(pcm), vec![44_100, 48_000]);
        assert_eq!(
            decode_pcm_formats(pcm),
            vec![SampleFormat::Signed16, SampleFormat::Signed32]
        );
        assert_eq!(select_ring_size(0x40), Some((0b10, 256)));
        assert_eq!(select_ring_size(0x20), Some((0b01, 16)));
        assert_eq!(select_ring_size(0x10), Some((0b00, 2)));
        assert_eq!(select_ring_size(0x00), None);
    }

    #[test]
    fn tracks_cyclic_lpib_period_completions_with_wraparound() {
        // 4 periods of 1920 bytes (CBL = 7680).
        let (done, slot) = completed_periods_from_lpib(0, 1920, 1920, 4, true);
        assert_eq!((done, slot), (1, 1));
        let (done, slot) = completed_periods_from_lpib(1, 3840, 1920, 4, true);
        assert_eq!((done, slot), (1, 2));
        let (done, slot) = completed_periods_from_lpib(2, 5760, 1920, 4, true);
        assert_eq!((done, slot), (1, 3));
        // Wrap from slot 3 back to 0.
        let (done, slot) = completed_periods_from_lpib(3, 0, 1920, 4, true);
        assert_eq!((done, slot), (1, 0));
        // Coalesced 2-period advance.
        let (done, slot) = completed_periods_from_lpib(1, 5760, 1920, 4, true);
        assert_eq!((done, slot), (2, 3));
    }
}
