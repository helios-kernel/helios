//! Experimental isolated user-mode Intel HD Audio driver plugin (`#5`).
//!
//! Runs inside the ordinary Wasmtime user-mode sandbox under `world audio-driver`:
//! - Claims a granted Intel HD Audio PCI endpoint (`ich9-intel-hda` / `intel-hda`,
//!   PCI class `04:03:00`, vendor `0x8086`) via `helios:system/device`.
//! - Maps BAR0 directly into linear memory (`map-region`) so every controller
//!   and stream descriptor register access is a direct volatile load/store with
//!   zero per-register host calls.
//! - Allocates physically contiguous, pinned DMA memory (`dma-alloc`) for the
//!   CORB/RIRB codec rings, Buffer Descriptor List (BDL), and cyclic PCM
//!   playback buffer.
//! - Discovers the attached HDA codec (`hda-duplex`) via CORB/RIRB verbs and
//!   configures its DAC and output Pin widgets.
//! - Drives PCM playback over a 4-period BDL ring with interrupt-driven
//!   completions delivered on `stream<interrupt-event>` (`ack` + `unmask`),
//!   exporting `helios:system/audio-driver` so `helios:system/audio` serves
//!   programs like `audio-test` transparently.

#![forbid(unsafe_code)]

mod protocol;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::{Ordering, fence};
use std::time::Duration;

use helios_api::audio_driver::{
    Error as AudioError, Event as AudioEvent, Guest, GuestDriver, PcmParams, StreamInfo, XferStatus,
};
use helios_api::channel::{Receiver, Sender, bounded};
use helios_api::device::{DeviceError, DeviceGrant, DmaRegion, MappedRegion, RawError};
use helios_api::stream_closed;
use helios_api::task::{sleep, spawn};

use protocol::{
    GlobalCaps, bits, completed_periods_from_lpib, decode_pcm_formats, decode_pcm_rates,
    decode_subordinate_nodes, decode_widget_type, encode_bdl_entry, encode_stream_format,
    is_output_pin_config, nominal_amp_gain, param, reg, select_ring_size, verb_get_config_default,
    verb_get_parameter, verb_set_converter_format, verb_set_converter_stream_channel,
    verb_set_eapd_enable, verb_set_input_amp_gain, verb_set_output_amp_gain,
    verb_set_pin_widget_control, verb_set_power_state, widget_type,
};

mod bindings {
    pub use ::helios_api::bindings::*;
}

/// Control DMA page layout (4 KiB, all sub-structures 128-byte aligned).
const CTRL_DMA_BYTES: usize = 4096;
const CORB_OFFSET: usize = 0x000;
const RIRB_OFFSET: usize = 0x400;
const BDL_OFFSET: usize = 0xc00;
const MAX_BDL_ENTRIES: usize = 8;

/// Cyclic PCM playback DMA buffer size (64 KiB: fits 4 periods up to 192 kHz stereo S32).
const PCM_DMA_BYTES: usize = 64 * 1024;

/// Non-zero HDA stream tag bound between Output Stream Descriptor 0 and the codec DAC.
const PLAYBACK_STREAM_TAG: u8 = 1;

/// Maximum wait iterations for register reset handshakes (1 ms each).
const HANDSHAKE_TIMEOUT_MS: usize = 500;

/// Event channel capacity between the interrupt pump and `next-event`.
const EVENT_CHANNEL_DEPTH: usize = 64;

/// Maximum codec widgets scanned inside the Audio Function Group.
const MAX_AFG_WIDGETS: u8 = 64;

/// Discovered playback output path inside the attached HDA codec.
#[derive(Clone, Copy)]
struct CodecOutputPath {
    cad: u8,
    afg_nid: u8,
    dac_nid: u8,
    pin_nid: u8,
    dac_in_gain: Option<u8>,
    dac_out_gain: Option<u8>,
    pin_in_gain: Option<u8>,
    pin_out_gain: Option<u8>,
    pin_has_eapd: bool,
}

#[derive(Clone, Copy)]
struct ConfiguredStream {
    sd_fmt: u16,
    buffer_bytes: u32,
    period_bytes: u32,
    periods: usize,
}

struct PendingWrite {
    reply: Sender<Result<XferStatus, AudioError>>,
}

/// Active HDA hardware state shared between exported async methods and the
/// background interrupt task inside this single-threaded Wasm store.
///
/// Field drop order is load-bearing: `grant` MUST drop BEFORE `mmio`,
/// `ctrl_dma`, and `pcm_dma` so the kernel unmaps MMIO/DMA spans and masks
/// hardware interrupts before linear-memory pages return to the allocator.
struct HdaController {
    grant: DeviceGrant,
    mmio: MappedRegion,
    ctrl_dma: DmaRegion,
    pcm_dma: DmaRegion,
    caps: GlobalCaps,
    output_sd_offset: usize,
    output_stream_irq_bit: u32,
    corb_entries: usize,
    corb_wp: usize,
    rirb_entries: usize,
    rirb_rp: usize,
    codec: CodecOutputPath,
    configured: Option<ConfiguredStream>,
    prepared: bool,
    running: bool,
    drained: bool,
    next_write_slot: usize,
    last_completed_slot: usize,
    in_flight: VecDeque<PendingWrite>,
    slot_freed_waiters: VecDeque<Sender<()>>,
    event_tx: Sender<AudioEvent>,
    event_rx: Receiver<AudioEvent>,
}

impl HdaController {
    fn map_device_error(err: DeviceError) -> AudioError {
        match err {
            DeviceError::Raw(RawError::BudgetExhausted) | DeviceError::Block(_) => {
                AudioError::OutOfMemory
            }
            _ => AudioError::DeviceFault,
        }
    }

    fn read_u8(&self, offset: usize) -> Result<u8, AudioError> {
        self.mmio
            .read_u8(offset)
            .map_err(|_| AudioError::DeviceFault)
    }

    fn write_u8(&self, offset: usize, value: u8) -> Result<(), AudioError> {
        self.mmio
            .write_u8(offset, value)
            .map_err(|_| AudioError::DeviceFault)
    }

    fn read_u16(&self, offset: usize) -> Result<u16, AudioError> {
        self.mmio
            .read_u16(offset)
            .map_err(|_| AudioError::DeviceFault)
    }

    fn write_u16(&self, offset: usize, value: u16) -> Result<(), AudioError> {
        self.mmio
            .write_u16(offset, value)
            .map_err(|_| AudioError::DeviceFault)
    }

    fn read_u32(&self, offset: usize) -> Result<u32, AudioError> {
        self.mmio
            .read_u32(offset)
            .map_err(|_| AudioError::DeviceFault)
    }

    fn write_u32(&self, offset: usize, value: u32) -> Result<(), AudioError> {
        self.mmio
            .write_u32(offset, value)
            .map_err(|_| AudioError::DeviceFault)
    }

    /// Resets the controller, brings up CORB/RIRB, discovers the attached
    /// codec's output DAC + Pin path, and returns the opened controller and
    /// its advertised playback stream info.
    async fn open(device_name: &str) -> Result<(Rc<RefCell<Self>>, Vec<StreamInfo>), AudioError> {
        let grant = DeviceGrant::claim(device_name).map_err(Self::map_device_error)?;
        let mmio = grant.map_region(0).map_err(Self::map_device_error)?;
        let ctrl_dma = grant
            .dma_alloc(CTRL_DMA_BYTES as u64, 4096)
            .map_err(Self::map_device_error)?;
        let pcm_dma = grant
            .dma_alloc(PCM_DMA_BYTES as u64, 4096)
            .map_err(Self::map_device_error)?;

        let raw_gcap = mmio
            .read_u16(reg::GCAP)
            .map_err(|_| AudioError::DeviceFault)?;
        let gcap = GlobalCaps::parse(raw_gcap);
        println!(
            "hda-driver: claimed {device_name} gcap={raw_gcap:#06x} oss={} iss={} 64bit={}",
            gcap.output_streams, gcap.input_streams, gcap.supports_64bit
        );
        if gcap.output_streams == 0 {
            return Err(AudioError::Unavailable);
        }
        let output_sd_offset = gcap.output_stream_offset(0);
        let output_stream_irq_bit = 1u32 << gcap.first_output_stream_index();
        let (event_tx, event_rx) = bounded(EVENT_CHANNEL_DEPTH);

        let mut ctrl = Self {
            grant,
            mmio,
            ctrl_dma,
            pcm_dma,
            caps: gcap,
            output_sd_offset,
            output_stream_irq_bit,
            corb_entries: 0,
            corb_wp: 0,
            rirb_entries: 0,
            rirb_rp: 0,
            codec: CodecOutputPath {
                cad: 0,
                afg_nid: 1,
                dac_nid: 2,
                pin_nid: 3,
                dac_in_gain: None,
                dac_out_gain: None,
                pin_in_gain: None,
                pin_out_gain: None,
                pin_has_eapd: false,
            },
            configured: None,
            prepared: false,
            running: false,
            drained: false,
            next_write_slot: 0,
            last_completed_slot: 0,
            in_flight: VecDeque::new(),
            slot_freed_waiters: VecDeque::new(),
            event_tx,
            event_rx,
        };

        ctrl.reset_controller().await?;
        let cad = ctrl.discover_codec().await?;
        ctrl.init_corb_rirb().await?;
        let (codec_path, stream_info) = ctrl.discover_output_path(cad).await?;
        println!(
            "hda-driver: codec cad={} afg={} dac={} pin={} rates={:?} formats={:?}",
            codec_path.cad,
            codec_path.afg_nid,
            codec_path.dac_nid,
            codec_path.pin_nid,
            stream_info.rates,
            stream_info.formats,
        );
        ctrl.codec = codec_path;

        // Enable Global Interrupt Enable so stream completion MSIs reach the
        // host once a stream starts. Controller interrupts (CIE) stay off
        // because CORB/RIRB verbs are polled via RIRBWP.
        ctrl.write_u32(reg::INTCTL, bits::INT_GIE)?;

        let irq_count = ctrl.grant.interrupt_count();
        let irq_stream = ctrl.grant.interrupts();
        for index in 0..irq_count {
            ctrl.grant.unmask(index).map_err(Self::map_device_error)?;
        }

        let shared = Rc::new(RefCell::new(ctrl));
        let irq_ctrl = Rc::clone(&shared);
        spawn(async move {
            let mut stream = irq_stream;
            loop {
                let (res, batch) = stream.read(Vec::with_capacity(8)).await;
                for event in batch {
                    let mut guard = irq_ctrl.borrow_mut();
                    guard.handle_interrupt();
                    let _ = guard.grant.ack(event.index);
                    let _ = guard.grant.unmask(event.index);
                }
                if stream_closed(res) {
                    return;
                }
            }
        });

        Ok((shared, vec![stream_info]))
    }

    async fn reset_controller(&mut self) -> Result<(), AudioError> {
        // Mask all controller interrupts and halt CORB/RIRB before reset.
        self.write_u32(reg::INTCTL, 0)?;
        self.write_u8(reg::CORBCTL, 0)?;
        self.write_u8(reg::RIRBCTL, 0)?;

        // Clear any stale STATESTS bits BEFORE entering reset. On real HDA
        // hardware, codecs set STATESTS when exiting reset (CRST=0 -> 1); on
        // QEMU's intel-hda, intel_hda_reset() populates STATESTS when entering
        // reset (CRST=0), so clearing STATESTS afterwards would wipe it.
        self.write_u16(reg::STATESTS, 0x7fff)?;

        // Assert CRST=0 (enter reset).
        let gctl = self.read_u32(reg::GCTL)?;
        self.write_u32(reg::GCTL, gctl & !bits::GCTL_CRST)?;
        for _ in 0..HANDSHAKE_TIMEOUT_MS {
            if (self.read_u32(reg::GCTL)? & bits::GCTL_CRST) == 0 {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }
        if (self.read_u32(reg::GCTL)? & bits::GCTL_CRST) != 0 {
            return Err(AudioError::DeviceFault);
        }

        // Deassert CRST=1 (exit reset).
        self.write_u32(reg::GCTL, bits::GCTL_CRST)?;
        for _ in 0..HANDSHAKE_TIMEOUT_MS {
            if (self.read_u32(reg::GCTL)? & bits::GCTL_CRST) != 0 {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }
        if (self.read_u32(reg::GCTL)? & bits::GCTL_CRST) == 0 {
            return Err(AudioError::DeviceFault);
        }

        // Intel HDA Spec §4.3: wait at least 521 us for codecs to report presence.
        sleep(Duration::from_millis(2)).await;
        Ok(())
    }

    async fn discover_codec(&mut self) -> Result<u8, AudioError> {
        for _ in 0..50 {
            let statests = self.read_u16(reg::STATESTS)? & 0x7fff;
            if statests != 0 {
                let cad = statests.trailing_zeros() as u8;
                // Acknowledge state-change status bits.
                self.write_u16(reg::STATESTS, statests)?;
                return Ok(cad);
            }
            sleep(Duration::from_millis(2)).await;
        }
        Err(AudioError::Unavailable)
    }

    async fn init_corb_rirb(&mut self) -> Result<(), AudioError> {
        self.ctrl_dma.bytes_mut().fill(0);
        let ctrl_phys = self.ctrl_dma.physical_address();
        let corb_phys = ctrl_phys + CORB_OFFSET as u64;
        let rirb_phys = ctrl_phys + RIRB_OFFSET as u64;

        // 1. Stop CORB and wait until CORBRUN clears.
        self.write_u8(reg::CORBCTL, 0)?;
        for _ in 0..HANDSHAKE_TIMEOUT_MS {
            if (self.read_u8(reg::CORBCTL)? & bits::CORBCTL_RUN) == 0 {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }

        let corb_size_reg = self.read_u8(reg::CORBSIZE)?;
        let (corb_code, corb_entries) =
            select_ring_size(corb_size_reg).ok_or(AudioError::DeviceFault)?;
        self.write_u8(reg::CORBSIZE, (corb_size_reg & !0x03) | corb_code)?;
        self.write_u32(reg::CORBLBASE, corb_phys as u32)?;
        self.write_u32(
            reg::CORBUBASE,
            if self.caps.supports_64bit {
                (corb_phys >> 32) as u32
            } else {
                0
            },
        )?;

        // Reset CORB Read Pointer handshake (Intel HDA Spec §3.3.21).
        // Real hardware latches CORBRP_RST within one 20.8 us frame; QEMU
        // completes the reset synchronously without latching bit 15, so bound
        // the latch poll to a few milliseconds before clearing bit 15.
        self.write_u16(reg::CORBRP, bits::CORBRP_RST)?;
        for _ in 0..5 {
            if (self.read_u16(reg::CORBRP)? & bits::CORBRP_RST) != 0 {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }
        self.write_u16(reg::CORBRP, 0)?;
        for _ in 0..HANDSHAKE_TIMEOUT_MS {
            if (self.read_u16(reg::CORBRP)? & bits::CORBRP_RST) == 0 {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }
        self.write_u16(reg::CORBWP, 0)?;
        self.corb_entries = corb_entries;
        self.corb_wp = 0;

        // 2. Stop RIRB and configure base, size, WP reset, and interrupt threshold.
        self.write_u8(reg::RIRBCTL, 0)?;
        for _ in 0..HANDSHAKE_TIMEOUT_MS {
            if (self.read_u8(reg::RIRBCTL)? & bits::RIRBCTL_DMAEN) == 0 {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }
        let rirb_size_reg = self.read_u8(reg::RIRBSIZE)?;
        let (rirb_code, rirb_entries) =
            select_ring_size(rirb_size_reg).ok_or(AudioError::DeviceFault)?;
        self.write_u8(reg::RIRBSIZE, (rirb_size_reg & !0x03) | rirb_code)?;
        self.write_u32(reg::RIRBLBASE, rirb_phys as u32)?;
        self.write_u32(
            reg::RIRBUBASE,
            if self.caps.supports_64bit {
                (rirb_phys >> 32) as u32
            } else {
                0
            },
        )?;
        self.write_u16(reg::RIRBWP, bits::RIRBWP_RST)?;
        self.write_u16(reg::RINTCNT, 1)?;
        self.write_u8(reg::RIRBSTS, bits::RIRBSTS_INTFL | bits::RIRBSTS_OIS)?;
        self.rirb_entries = rirb_entries;
        self.rirb_rp = 0;

        // 3. Start both CORB and RIRB DMA engines. Enable RIRBCTL.RINTCTL so
        // RIRBSTS.RINTFL latches on every response and W1C resets the
        // controller's response counter cleanly.
        self.write_u8(reg::CORBSTS, 0x01)?;
        self.write_u8(reg::CORBCTL, bits::CORBCTL_RUN)?;
        self.write_u8(reg::RIRBCTL, bits::RIRBCTL_DMAEN | bits::RIRBCTL_INT_EN)?;
        Ok(())
    }

    async fn send_verb(&mut self, verb: u32) -> Result<u32, AudioError> {
        let next_wp = (self.corb_wp + 1) % self.corb_entries;
        let offset = CORB_OFFSET + next_wp * 4;
        self.ctrl_dma.bytes_mut()[offset..offset + 4].copy_from_slice(&verb.to_le_bytes());
        fence(Ordering::Release);
        self.corb_wp = next_wp;
        self.write_u16(reg::CORBWP, next_wp as u16)?;

        for _ in 0..HANDSHAKE_TIMEOUT_MS {
            let wp = (self.read_u16(reg::RIRBWP)? & 0xff) as usize;
            if wp != self.rirb_rp {
                fence(Ordering::Acquire);
                self.rirb_rp = (self.rirb_rp + 1) % self.rirb_entries;
                let resp_off = RIRB_OFFSET + self.rirb_rp * 8;
                let resp = u32::from_le_bytes(
                    self.ctrl_dma.bytes()[resp_off..resp_off + 4]
                        .try_into()
                        .unwrap(),
                );
                // Clear RIRB status bits (W1C) to reset the controller's
                // response interrupt counter for subsequent verbs.
                self.write_u8(reg::RIRBSTS, bits::RIRBSTS_INTFL | bits::RIRBSTS_OIS)?;
                return Ok(resp);
            }
            sleep(Duration::from_millis(1)).await;
        }
        println!(
            "hda-driver: send_verb timeout verb={verb:#010x} corbwp={} corbrp={} corbctl={:#x} corbsts={:#x} rirbwp={} rirb_rp={} rirbctl={:#x} rirbsts={:#x}",
            self.read_u16(reg::CORBWP).unwrap_or(0xffff),
            self.read_u16(reg::CORBRP).unwrap_or(0xffff),
            self.read_u8(reg::CORBCTL).unwrap_or(0xff),
            self.read_u8(reg::CORBSTS).unwrap_or(0xff),
            self.read_u16(reg::RIRBWP).unwrap_or(0xffff),
            self.rirb_rp,
            self.read_u8(reg::RIRBCTL).unwrap_or(0xff),
            self.read_u8(reg::RIRBSTS).unwrap_or(0xff),
        );
        Err(AudioError::DeviceFault)
    }

    async fn discover_output_path(
        &mut self,
        cad: u8,
    ) -> Result<(CodecOutputPath, StreamInfo), AudioError> {
        let root_nodes = self
            .send_verb(verb_get_parameter(cad, 0, param::SUBORDINATE_NODE_COUNT))
            .await?;
        let (fg_start, fg_count) = decode_subordinate_nodes(root_nodes);
        let mut afg_nid = None;
        for nid in fg_start..fg_start.saturating_add(fg_count) {
            let fg_type = self
                .send_verb(verb_get_parameter(cad, nid, param::FUNCTION_GROUP_TYPE))
                .await?;
            if (fg_type & 0xff) == 0x01 {
                afg_nid = Some(nid);
                break;
            }
        }
        let afg_nid = match afg_nid {
            Some(nid) => nid,
            None => {
                println!(
                    "hda-driver: no Audio Function Group found (cad={cad} root_nodes={root_nodes:#x})"
                );
                return Err(AudioError::Unavailable);
            }
        };

        // Power up the Audio Function Group to D0.
        let _ = self
            .send_verb(verb_set_power_state(cad, afg_nid, 0))
            .await?;
        let afg_pcm = self
            .send_verb(verb_get_parameter(cad, afg_nid, param::PCM_SIZE_RATE))
            .await?;
        let afg_in_amp = self
            .send_verb(verb_get_parameter(cad, afg_nid, param::INPUT_AMP_CAPS))
            .await?;
        let afg_out_amp = self
            .send_verb(verb_get_parameter(cad, afg_nid, param::OUTPUT_AMP_CAPS))
            .await?;

        let afg_nodes = self
            .send_verb(verb_get_parameter(
                cad,
                afg_nid,
                param::SUBORDINATE_NODE_COUNT,
            ))
            .await?;
        let (w_start, w_count) = decode_subordinate_nodes(afg_nodes);
        let scan_count = w_count.min(MAX_AFG_WIDGETS);

        let mut dac_nid = None;
        let mut dac_pcm = 0u32;
        let mut dac_in_gain = None;
        let mut dac_out_gain = None;
        let mut pin_nid = None;
        let mut fallback_pin_nid = None;
        let mut pin_in_gain = None;
        let mut pin_out_gain = None;
        let mut pin_has_eapd = false;

        for nid in w_start..w_start.saturating_add(scan_count) {
            let wcap = self
                .send_verb(verb_get_parameter(cad, nid, param::AUDIO_WIDGET_CAP))
                .await?;
            let has_in_amp = (wcap & (1 << 1)) != 0;
            let has_out_amp = (wcap & (1 << 2)) != 0;
            let amp_override = (wcap & (1 << 3)) != 0;
            match decode_widget_type(wcap) {
                widget_type::AUDIO_OUTPUT_DAC if dac_nid.is_none() => {
                    dac_nid = Some(nid);
                    dac_pcm = self
                        .send_verb(verb_get_parameter(cad, nid, param::PCM_SIZE_RATE))
                        .await?;
                    if has_in_amp {
                        let caps = if amp_override {
                            self.send_verb(verb_get_parameter(cad, nid, param::INPUT_AMP_CAPS))
                                .await?
                        } else {
                            afg_in_amp
                        };
                        dac_in_gain = Some(nominal_amp_gain(caps));
                    }
                    if has_out_amp {
                        let caps = if amp_override {
                            self.send_verb(verb_get_parameter(cad, nid, param::OUTPUT_AMP_CAPS))
                                .await?
                        } else {
                            afg_out_amp
                        };
                        dac_out_gain = Some(nominal_amp_gain(caps));
                    }
                }
                widget_type::PIN_COMPLEX if pin_nid.is_none() => {
                    let pin_caps = self
                        .send_verb(verb_get_parameter(cad, nid, param::PIN_CAPS))
                        .await?;
                    // Bit 4 = Output Capable.
                    if (pin_caps & (1 << 4)) != 0 {
                        let cfg = self.send_verb(verb_get_config_default(cad, nid)).await?;
                        let in_gain = if has_in_amp {
                            let caps = if amp_override {
                                self.send_verb(verb_get_parameter(cad, nid, param::INPUT_AMP_CAPS))
                                    .await?
                            } else {
                                afg_in_amp
                            };
                            Some(nominal_amp_gain(caps))
                        } else {
                            None
                        };
                        let out_gain = if has_out_amp {
                            let caps = if amp_override {
                                self.send_verb(verb_get_parameter(cad, nid, param::OUTPUT_AMP_CAPS))
                                    .await?
                            } else {
                                afg_out_amp
                            };
                            Some(nominal_amp_gain(caps))
                        } else {
                            None
                        };
                        let has_eapd = (pin_caps & (1 << 16)) != 0;
                        if is_output_pin_config(cfg) {
                            pin_nid = Some(nid);
                            pin_in_gain = in_gain;
                            pin_out_gain = out_gain;
                            pin_has_eapd = has_eapd;
                        } else if fallback_pin_nid.is_none() {
                            fallback_pin_nid = Some(nid);
                            pin_in_gain = in_gain;
                            pin_out_gain = out_gain;
                            pin_has_eapd = has_eapd;
                        }
                    }
                }
                _ => {}
            }
        }

        let dac_nid = match dac_nid {
            Some(nid) => nid,
            None => {
                println!(
                    "hda-driver: no output DAC widget found (cad={cad} afg={afg_nid} afg_nodes={afg_nodes:#x})"
                );
                return Err(AudioError::Unavailable);
            }
        };
        let pin_nid = match pin_nid.or(fallback_pin_nid) {
            Some(nid) => nid,
            None => {
                println!(
                    "hda-driver: no output Pin widget found (cad={cad} afg={afg_nid} dac={dac_nid})"
                );
                return Err(AudioError::Unavailable);
            }
        };

        let effective_pcm = if dac_pcm != 0 { dac_pcm } else { afg_pcm };
        let rates = decode_pcm_rates(effective_pcm);
        let formats = decode_pcm_formats(effective_pcm);

        let path = CodecOutputPath {
            cad,
            afg_nid,
            dac_nid,
            pin_nid,
            dac_in_gain,
            dac_out_gain,
            pin_in_gain,
            pin_out_gain,
            pin_has_eapd,
        };
        let info = StreamInfo {
            id: 0,
            rates,
            formats,
            channels_min: 1,
            channels_max: 2,
        };
        Ok((path, info))
    }

    fn set_params(&mut self, stream: u32, params: PcmParams) -> Result<(), AudioError> {
        if stream != 0 {
            return Err(AudioError::NoSuchStream);
        }
        let sd_fmt = encode_stream_format(
            params.format.rate,
            params.format.channels,
            params.format.sample_format,
        )
        .ok_or(AudioError::UnsupportedFormat)?;
        if params.period_bytes == 0
            || params.buffer_bytes == 0
            || !params.buffer_bytes.is_multiple_of(params.period_bytes)
            || (params.buffer_bytes as usize) > PCM_DMA_BYTES
        {
            return Err(AudioError::UnsupportedFormat);
        }
        let periods = (params.buffer_bytes / params.period_bytes) as usize;
        // Intel HDA Spec §3.3.38: BDL must hold at least 2 entries (`LVI >= 1`).
        if !(2..=MAX_BDL_ENTRIES).contains(&periods) {
            return Err(AudioError::UnsupportedFormat);
        }
        self.configured = Some(ConfiguredStream {
            sd_fmt,
            buffer_bytes: params.buffer_bytes,
            period_bytes: params.period_bytes,
            periods,
        });
        Ok(())
    }

    async fn send_verb_shared(ctrl: &Rc<RefCell<Self>>, verb: u32) -> Result<u32, AudioError> {
        {
            let mut guard = ctrl.borrow_mut();
            let next_wp = (guard.corb_wp + 1) % guard.corb_entries;
            let offset = CORB_OFFSET + next_wp * 4;
            guard.ctrl_dma.bytes_mut()[offset..offset + 4].copy_from_slice(&verb.to_le_bytes());
            fence(Ordering::Release);
            guard.corb_wp = next_wp;
            guard.write_u16(reg::CORBWP, next_wp as u16)?;
        }
        for _ in 0..HANDSHAKE_TIMEOUT_MS {
            {
                let mut guard = ctrl.borrow_mut();
                let wp = (guard.read_u16(reg::RIRBWP)? & 0xff) as usize;
                if wp != guard.rirb_rp {
                    fence(Ordering::Acquire);
                    guard.rirb_rp = (guard.rirb_rp + 1) % guard.rirb_entries;
                    let resp_off = RIRB_OFFSET + guard.rirb_rp * 8;
                    let resp = u32::from_le_bytes(
                        guard.ctrl_dma.bytes()[resp_off..resp_off + 4]
                            .try_into()
                            .unwrap(),
                    );
                    guard.write_u8(reg::RIRBSTS, bits::RIRBSTS_INTFL | bits::RIRBSTS_OIS)?;
                    return Ok(resp);
                }
            }
            sleep(Duration::from_millis(1)).await;
        }
        Err(AudioError::DeviceFault)
    }

    async fn reset_output_stream_shared(ctrl: &Rc<RefCell<Self>>) -> Result<(), AudioError> {
        let base = {
            let guard = ctrl.borrow();
            let base = guard.output_sd_offset;
            let ctl = guard.read_u16(base + reg::SD_CTL_LO)?;
            guard.write_u16(base + reg::SD_CTL_LO, ctl & !bits::SD_CTL_RUN)?;
            base
        };
        for _ in 0..HANDSHAKE_TIMEOUT_MS {
            if (ctrl.borrow().read_u16(base + reg::SD_CTL_LO)? & bits::SD_CTL_RUN) == 0 {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }

        // Assert SRST=1. Real hardware sets SRST within one frame; QEMU resets
        // the stream synchronously without latching bit 0, so bound the latch
        // poll before deasserting SRST=0.
        ctrl.borrow()
            .write_u16(base + reg::SD_CTL_LO, bits::SD_CTL_SRST)?;
        for _ in 0..5 {
            if (ctrl.borrow().read_u16(base + reg::SD_CTL_LO)? & bits::SD_CTL_SRST) != 0 {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }
        // Deassert SRST=0.
        ctrl.borrow().write_u16(base + reg::SD_CTL_LO, 0)?;
        for _ in 0..HANDSHAKE_TIMEOUT_MS {
            if (ctrl.borrow().read_u16(base + reg::SD_CTL_LO)? & bits::SD_CTL_SRST) == 0 {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }
        ctrl.borrow()
            .write_u8(base + reg::SD_STS, bits::SD_STS_CLEAR_ALL)?;
        Ok(())
    }

    async fn prepare_shared(ctrl: &Rc<RefCell<Self>>, stream: u32) -> Result<(), AudioError> {
        if stream != 0 {
            return Err(AudioError::NoSuchStream);
        }
        let cfg = {
            let mut guard = ctrl.borrow_mut();
            let cfg = guard.configured.ok_or(AudioError::NotNegotiated)?;
            guard.running = false;
            cfg
        };
        Self::reset_output_stream_shared(ctrl).await?;

        let c = {
            let mut guard = ctrl.borrow_mut();
            guard.pcm_dma.bytes_mut()[..cfg.buffer_bytes as usize].fill(0);
            let pcm_phys = guard.pcm_dma.physical_address();
            for idx in 0..cfg.periods {
                let addr = pcm_phys + (idx as u64) * u64::from(cfg.period_bytes);
                let entry = encode_bdl_entry(addr, cfg.period_bytes, true);
                let off = BDL_OFFSET + idx * 16;
                guard.ctrl_dma.bytes_mut()[off..off + 16].copy_from_slice(&entry);
            }
            fence(Ordering::Release);

            let base = guard.output_sd_offset;
            let bdl_phys = guard.ctrl_dma.physical_address() + BDL_OFFSET as u64;
            guard.write_u8(base + reg::SD_CTL_HI, PLAYBACK_STREAM_TAG << 4)?;
            guard.write_u32(base + reg::SD_CBL, cfg.buffer_bytes)?;
            guard.write_u16(base + reg::SD_LVI, (cfg.periods - 1) as u16)?;
            guard.write_u16(base + reg::SD_FMT, cfg.sd_fmt)?;
            guard.write_u32(base + reg::SD_BDPL, bdl_phys as u32)?;
            guard.write_u32(
                base + reg::SD_BDPU,
                if guard.caps.supports_64bit {
                    (bdl_phys >> 32) as u32
                } else {
                    0
                },
            )?;
            guard.codec
        };

        // Configure the codec DAC and output Pin widgets for this stream.
        let _ = Self::send_verb_shared(ctrl, verb_set_power_state(c.cad, c.afg_nid, 0)).await?;
        let _ = Self::send_verb_shared(ctrl, verb_set_power_state(c.cad, c.dac_nid, 0)).await?;
        let _ = Self::send_verb_shared(ctrl, verb_set_power_state(c.cad, c.pin_nid, 0)).await?;
        let _ = Self::send_verb_shared(
            ctrl,
            verb_set_converter_format(c.cad, c.dac_nid, cfg.sd_fmt),
        )
        .await?;
        let _ = Self::send_verb_shared(
            ctrl,
            verb_set_converter_stream_channel(c.cad, c.dac_nid, PLAYBACK_STREAM_TAG, 0),
        )
        .await?;
        if let Some(gain) = c.dac_in_gain {
            let _ = Self::send_verb_shared(ctrl, verb_set_input_amp_gain(c.cad, c.dac_nid, gain))
                .await?;
        }
        if let Some(gain) = c.dac_out_gain {
            let _ = Self::send_verb_shared(ctrl, verb_set_output_amp_gain(c.cad, c.dac_nid, gain))
                .await?;
        }
        if let Some(gain) = c.pin_in_gain {
            let _ = Self::send_verb_shared(ctrl, verb_set_input_amp_gain(c.cad, c.pin_nid, gain))
                .await?;
        }
        if let Some(gain) = c.pin_out_gain {
            let _ = Self::send_verb_shared(ctrl, verb_set_output_amp_gain(c.cad, c.pin_nid, gain))
                .await?;
        }
        // 0x40 = Pin Widget Control: Out Enable.
        let _ = Self::send_verb_shared(ctrl, verb_set_pin_widget_control(c.cad, c.pin_nid, 0x40))
            .await?;
        if c.pin_has_eapd {
            let _ =
                Self::send_verb_shared(ctrl, verb_set_eapd_enable(c.cad, c.pin_nid, 0x02)).await?;
        }

        let mut guard = ctrl.borrow_mut();
        guard.next_write_slot = 0;
        guard.last_completed_slot = 0;
        guard.drained = false;
        guard.in_flight.clear();
        guard.prepared = true;
        Ok(())
    }

    fn start(&mut self, stream: u32) -> Result<(), AudioError> {
        if stream != 0 {
            return Err(AudioError::NoSuchStream);
        }
        if !self.prepared {
            return Err(AudioError::NotNegotiated);
        }
        let base = self.output_sd_offset;
        self.write_u8(base + reg::SD_STS, bits::SD_STS_CLEAR_ALL)?;
        self.write_u32(reg::INTCTL, bits::INT_GIE | self.output_stream_irq_bit)?;
        self.write_u8(base + reg::SD_CTL_HI, PLAYBACK_STREAM_TAG << 4)?;
        self.write_u16(
            base + reg::SD_CTL_LO,
            bits::SD_CTL_RUN | bits::SD_CTL_IOCE | bits::SD_CTL_FEIE | bits::SD_CTL_DEIE,
        )?;
        self.running = true;
        self.drained = false;
        Ok(())
    }

    async fn stop_shared(ctrl: &Rc<RefCell<Self>>, stream: u32) -> Result<(), AudioError> {
        if stream != 0 {
            return Err(AudioError::NoSuchStream);
        }
        let base = {
            let mut guard = ctrl.borrow_mut();
            guard.running = false;
            guard.drained = false;
            let base = guard.output_sd_offset;
            let ctl = guard.read_u16(base + reg::SD_CTL_LO)?;
            guard.write_u16(base + reg::SD_CTL_LO, ctl & !bits::SD_CTL_RUN)?;
            base
        };
        for _ in 0..HANDSHAKE_TIMEOUT_MS {
            if (ctrl.borrow().read_u16(base + reg::SD_CTL_LO)? & bits::SD_CTL_RUN) == 0 {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }
        ctrl.borrow().write_u32(reg::INTCTL, bits::INT_GIE)?;
        Ok(())
    }

    async fn release_shared(ctrl: &Rc<RefCell<Self>>, stream: u32) -> Result<(), AudioError> {
        if stream != 0 {
            return Err(AudioError::NoSuchStream);
        }
        let (cad, dac_nid) = {
            let mut guard = ctrl.borrow_mut();
            guard.running = false;
            guard.drained = false;
            guard.prepared = false;
            let _ = guard.write_u32(reg::INTCTL, bits::INT_GIE);
            (guard.codec.cad, guard.codec.dac_nid)
        };
        let _ = Self::reset_output_stream_shared(ctrl).await;
        let _ = Self::send_verb_shared(ctrl, verb_set_converter_stream_channel(cad, dac_nid, 0, 0))
            .await;

        let mut guard = ctrl.borrow_mut();
        while let Some(pending) = guard.in_flight.pop_front() {
            let _ = pending.reply.try_send(Ok(XferStatus { latency_bytes: 0 }));
        }
        while let Some(waiter) = guard.slot_freed_waiters.pop_front() {
            let _ = waiter.try_send(());
        }
        Ok(())
    }

    fn handle_interrupt(&mut self) {
        let Ok(intsts) = self.read_u32(reg::INTSTS) else {
            return;
        };
        if (intsts & bits::INT_CIE) != 0
            && let Ok(rirbsts) = self.read_u8(reg::RIRBSTS)
            && (rirbsts & (bits::RIRBSTS_INTFL | bits::RIRBSTS_OIS)) != 0
        {
            let _ = self.write_u8(reg::RIRBSTS, rirbsts);
        }

        let base = self.output_sd_offset;
        let Ok(sd_sts) = self.read_u8(base + reg::SD_STS) else {
            return;
        };
        if (sd_sts & bits::SD_STS_CLEAR_ALL) == 0 {
            return;
        }
        let _ = self.write_u8(base + reg::SD_STS, sd_sts & bits::SD_STS_CLEAR_ALL);

        let Some(cfg) = self.configured else {
            return;
        };
        let bcis = (sd_sts & bits::SD_STS_BCIS) != 0;
        let fifoe = (sd_sts & bits::SD_STS_FIFOE) != 0;
        let cur_lpib = self.read_u32(base + reg::SD_LPIB).unwrap_or(0);
        let prev_slot = self.last_completed_slot;
        let (completed, next_slot) =
            completed_periods_from_lpib(prev_slot, cur_lpib, cfg.period_bytes, cfg.periods, bcis);
        self.last_completed_slot = next_slot;

        for step in 0..completed {
            // Zero each completed BDL slot so that while the stream stays
            // running to flush the codec/backend tail, the cyclic DMA ring
            // feeds silence rather than replaying stale samples.
            let done_slot = (prev_slot + step) % cfg.periods;
            let start = done_slot * (cfg.period_bytes as usize);
            let end = start + (cfg.period_bytes as usize);
            self.pcm_dma.bytes_mut()[start..end].fill(0);

            if let Some(pending) = self.in_flight.pop_front() {
                let latency_bytes = (self.in_flight.len() as u32) * cfg.period_bytes;
                let _ = pending.reply.try_send(Ok(XferStatus { latency_bytes }));
                if let Some(waiter) = self.slot_freed_waiters.pop_front() {
                    let _ = waiter.try_send(());
                }
                let _ = self.event_tx.try_send(AudioEvent::PeriodElapsed(0));
            }
        }
        fence(Ordering::Release);
        // Keep `SD_CTL_RUN` asserted when `in_flight` drains so the codec's
        // internal output FIFO finishes playing out cleanly during the client's
        // settle window. If the client later resumes writing while still
        // running, `write` reports the genuine mid-stream underrun.
        if self.running && self.in_flight.is_empty() {
            self.drained = true;
        }
        if fifoe && self.running {
            let _ = self.event_tx.try_send(AudioEvent::Underrun(0));
        }
    }
}

pub struct HdaDriver {
    controller: RefCell<Option<Rc<RefCell<HdaController>>>>,
}

impl GuestDriver for HdaDriver {
    fn new() -> Self {
        Self {
            controller: RefCell::new(None),
        }
    }

    async fn open(&self, device_name: String) -> Result<Vec<StreamInfo>, AudioError> {
        self.controller.borrow_mut().take();
        let (controller, streams) = HdaController::open(&device_name).await?;
        *self.controller.borrow_mut() = Some(controller);
        Ok(streams)
    }

    async fn set_params(&self, stream: u32, params: PcmParams) -> Result<(), AudioError> {
        let ctrl = self
            .controller
            .borrow()
            .clone()
            .ok_or(AudioError::Unavailable)?;
        ctrl.borrow_mut().set_params(stream, params)
    }

    async fn prepare(&self, stream: u32) -> Result<(), AudioError> {
        let ctrl = self
            .controller
            .borrow()
            .clone()
            .ok_or(AudioError::Unavailable)?;
        HdaController::prepare_shared(&ctrl, stream).await
    }

    async fn start(&self, stream: u32) -> Result<(), AudioError> {
        let ctrl = self
            .controller
            .borrow()
            .clone()
            .ok_or(AudioError::Unavailable)?;
        ctrl.borrow_mut().start(stream)
    }

    async fn stop(&self, stream: u32) -> Result<(), AudioError> {
        let ctrl = self
            .controller
            .borrow()
            .clone()
            .ok_or(AudioError::Unavailable)?;
        HdaController::stop_shared(&ctrl, stream).await
    }

    async fn release(&self, stream: u32) -> Result<(), AudioError> {
        let ctrl = self
            .controller
            .borrow()
            .clone()
            .ok_or(AudioError::Unavailable)?;
        HdaController::release_shared(&ctrl, stream).await
    }

    async fn write(&self, stream: u32, samples: Vec<u8>) -> Result<XferStatus, AudioError> {
        if stream != 0 {
            return Err(AudioError::NoSuchStream);
        }
        let ctrl = self
            .controller
            .borrow()
            .clone()
            .ok_or(AudioError::Unavailable)?;

        // Wait for a free BDL slot if all periods are currently in flight.
        let reply_rx = loop {
            let wait_rx = {
                let mut guard = ctrl.borrow_mut();
                if !guard.prepared {
                    return Err(AudioError::NotNegotiated);
                }
                let cfg = guard.configured.ok_or(AudioError::NotNegotiated)?;
                if samples.len() != cfg.period_bytes as usize {
                    return Err(AudioError::UnsupportedFormat);
                }
                if guard.in_flight.len() < cfg.periods {
                    if guard.running && guard.drained {
                        // The stream drained while still active and the client
                        // has now resumed feeding samples: align the write slot
                        // ahead of hardware's current slot and report the xrun.
                        guard.drained = false;
                        guard.next_write_slot = (guard.last_completed_slot + 1) % cfg.periods;
                        let _ = guard.event_tx.try_send(AudioEvent::Underrun(0));
                    }
                    let slot = guard.next_write_slot;
                    let start = slot * (cfg.period_bytes as usize);
                    let end = start + samples.len();
                    guard.pcm_dma.bytes_mut()[start..end].copy_from_slice(&samples);
                    fence(Ordering::Release);
                    guard.next_write_slot = (slot + 1) % cfg.periods;

                    let (tx, rx) = bounded(1);
                    guard.in_flight.push_back(PendingWrite { reply: tx });
                    break rx;
                }
                let (tx, rx) = bounded(1);
                guard.slot_freed_waiters.push_back(tx);
                rx
            };
            if wait_rx.recv().await.is_err() {
                return Err(AudioError::DeviceFault);
            }
        };

        reply_rx
            .recv()
            .await
            .unwrap_or(Err(AudioError::DeviceFault))
    }

    async fn next_event(&self) -> Result<AudioEvent, AudioError> {
        let rx = {
            let ctrl = self
                .controller
                .borrow()
                .clone()
                .ok_or(AudioError::Unavailable)?;
            ctrl.borrow().event_rx.clone()
        };
        rx.recv().await.map_err(|_| AudioError::DeviceFault)
    }
}

pub struct Component;

impl Guest for Component {
    type Driver = HdaDriver;
}

bindings::export!(Component);
