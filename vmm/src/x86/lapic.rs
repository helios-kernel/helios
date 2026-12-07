//! Per-vCPU x86-64 xAPIC (Local APIC) MMIO emulation at `0xfee0_0000`.
//!
//! Supports APIC ID/version, SVR, TPR/PPR, EOI, ICR delivery (Fixed IPI, INIT,
//! and SIPI for SMP bring-up and CPU hotplug), and LVT oneshot/periodic timers
//! driven by the monotonic nanosecond clock.

use helios_api::hv::{GuestPhysAddr, IoAccess};

use crate::error::Result;

/// Standard architectural xAPIC MMIO base address and size (4 KiB).
pub const LAPIC_BASE: GuestPhysAddr = GuestPhysAddr::new(0xfee0_0000);
pub const LAPIC_SIZE: u64 = 0x1000;

/// Architectural `IA32_APIC_BASE` MSR index and flags.
pub const IA32_APIC_BASE_MSR: u32 = 0x0000_001b;
const APIC_BASE_BSP: u64 = 1 << 8;
const APIC_BASE_ENABLE: u64 = 1 << 11;

/// Virtual LAPIC timer base bus frequency (1 MHz -> 1_000 ns per bus tick,
/// matching the crystal clock advertised by CPUID leaf `0x15`).
const LAPIC_TIMER_TICK_NS: u128 = 1_000;

/// SVR Software APIC Enable bit.
const SVR_ENABLE: u32 = 1 << 8;
/// LVT Mask bit.
const LVT_MASKED: u32 = 1 << 16;
/// LVT Timer mode bits [18:17]: 0 = oneshot, 1 = periodic.
const LVT_TIMER_MODE_PERIODIC: u32 = 1 << 17;

/// Action requested by an ICR write or EOI write on a vCPU's Local APIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LapicAction {
    /// Deliver fixed interrupt `vector` to `target_cpu`.
    DeliverIpi { target_cpu: u32, vector: u8 },
    /// Put `target_cpu` into INIT / wait-for-SIPI state.
    Init { target_cpu: u32 },
    /// Start `target_cpu` in 16-bit real mode at `CS = vector << 8, RIP = 0`.
    Sipi { target_cpu: u32, vector: u8 },
    /// Broadcast EOI for `vector` to the I/O APIC (for level-triggered GSIs).
    Eoi { vector: u8 },
    /// Deliver a coalesced pending IRR vector on this same vCPU after EOI.
    DeliverLocal { vector: u8 },
}

/// Emulated per-vCPU xAPIC state.
pub struct Lapic {
    id: u32,
    apic_base: u64,
    tpr: u32,
    ldr: u32,
    dfr: u32,
    svr: u32,
    isr: [u32; 8],
    tmr: [u32; 8],
    irr: [u32; 8],
    esr: u32,
    icr_low: u32,
    icr_high: u32,
    lvt_timer: u32,
    lvt_thermal: u32,
    lvt_perf: u32,
    lvt_lint0: u32,
    lvt_lint1: u32,
    lvt_error: u32,
    timer_initial: u32,
    timer_dcr: u32,
    timer_start_ns: u64,
    timer_period_ns: u64,
    timer_deadline_ns: Option<u64>,
}

impl Lapic {
    pub fn new(id: u32) -> Self {
        let mut apic_base = LAPIC_BASE.raw() | APIC_BASE_ENABLE;
        if id == 0 {
            apic_base |= APIC_BASE_BSP;
        }
        Self {
            id,
            apic_base,
            tpr: 0,
            ldr: 0,
            dfr: 0xffff_ffff,
            svr: 0x0000_00ff,
            isr: [0; 8],
            tmr: [0; 8],
            irr: [0; 8],
            esr: 0,
            icr_low: 0,
            icr_high: 0,
            lvt_timer: LVT_MASKED,
            lvt_thermal: LVT_MASKED,
            lvt_perf: LVT_MASKED,
            lvt_lint0: LVT_MASKED,
            lvt_lint1: LVT_MASKED,
            lvt_error: LVT_MASKED,
            timer_initial: 0,
            timer_dcr: 0,
            timer_start_ns: 0,
            timer_period_ns: 0,
            timer_deadline_ns: None,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new(self.id);
    }

    pub const fn apic_base(&self) -> u64 {
        self.apic_base
    }

    pub fn set_apic_base(&mut self, value: u64) {
        // Keep the architectural BSP bit on CPU 0 and clear reserved high bits.
        let bsp = if self.id == 0 { APIC_BASE_BSP } else { 0 };
        self.apic_base = (value & 0x000f_ffff_ffff_f800) | bsp;
    }

    pub const fn software_enabled(&self) -> bool {
        self.svr & SVR_ENABLE != 0 && self.apic_base & APIC_BASE_ENABLE != 0
    }

    pub const fn timer_deadline(&self) -> Option<u64> {
        self.timer_deadline_ns
    }

    pub const fn ldr(&self) -> u32 {
        self.ldr
    }

    pub const fn dfr(&self) -> u32 {
        self.dfr
    }

    /// Records `vector` in `IRR` and, when no earlier interrupt is currently
    /// in service (`ISR == 0`), promotes the highest-priority pending `IRR`
    /// vector into `ISR` and returns it for immediate injection into the vCPU.
    ///
    /// Keeping at most one vector in service at a time guarantees FIFO vCPU
    /// injection queues stay aligned with `ISR` priority and never overflow.
    pub fn raise_vector(&mut self, vector: u8, level_triggered: bool) -> Option<u8> {
        if vector < 16 {
            return None;
        }
        let word = usize::from(vector >> 5);
        let bit = 1u32 << (vector & 31);
        self.irr[word] |= bit;
        if level_triggered {
            self.tmr[word] |= bit;
        } else {
            self.tmr[word] &= !bit;
        }
        if self.highest_isr().is_some() {
            return None;
        }
        let next = self.highest_irr()?;
        let nw = usize::from(next >> 5);
        let nb = 1u32 << (next & 31);
        self.irr[nw] &= !nb;
        self.isr[nw] |= nb;
        Some(next)
    }

    fn highest_irr(&self) -> Option<u8> {
        for word in (0..8).rev() {
            if self.irr[word] != 0 {
                let bit = 31 - self.irr[word].leading_zeros();
                return Some(((word as u32) * 32 + bit) as u8);
            }
        }
        None
    }

    fn highest_isr(&self) -> Option<u8> {
        for word in (0..8).rev() {
            if self.isr[word] != 0 {
                let bit = 31 - self.isr[word].leading_zeros();
                return Some(((word as u32) * 32 + bit) as u8);
            }
        }
        None
    }

    fn ppr(&self) -> u32 {
        let isr_prio = self.highest_isr().map_or(0, |v| u32::from(v & 0xf0));
        let tpr_prio = self.tpr & 0xf0;
        if tpr_prio >= isr_prio {
            self.tpr & 0xff
        } else {
            isr_prio
        }
    }

    fn timer_divider(&self) -> u128 {
        let code = ((self.timer_dcr >> 1) & 4) | (self.timer_dcr & 3);
        match code {
            0 => 2,
            1 => 4,
            2 => 8,
            3 => 16,
            4 => 32,
            5 => 64,
            6 => 128,
            _ => 1,
        }
    }

    fn current_timer_count(&self, now_ns: u64) -> u32 {
        let Some(deadline) = self.timer_deadline_ns else {
            return 0;
        };
        let step_ns = LAPIC_TIMER_TICK_NS * self.timer_divider();
        if self.lvt_timer & LVT_TIMER_MODE_PERIODIC != 0 && self.timer_period_ns > 0 {
            let elapsed = u128::from(now_ns.saturating_sub(self.timer_start_ns))
                % u128::from(self.timer_period_ns);
            let remaining = u128::from(self.timer_period_ns).saturating_sub(elapsed);
            (remaining / step_ns).min(u128::from(self.timer_initial)) as u32
        } else if now_ns >= deadline {
            0
        } else {
            (u128::from(deadline - now_ns) / step_ns).min(u128::from(self.timer_initial)) as u32
        }
    }

    /// Checks whether the LAPIC timer has expired at `now_ns`. If so, advances
    /// a periodic deadline or disarms a oneshot timer, and returns the LVT
    /// vector to inject (when unmasked and APIC is software-enabled).
    ///
    /// For a periodic timer whose previous tick is still in service (`ISR`),
    /// skips coalescing a back-to-back duplicate tick and spaces the next
    /// deadline from `now_ns` so slow nested-VM exits cannot livelock the vCPU.
    pub fn poll_timer(&mut self, now_ns: u64) -> Option<u8> {
        let deadline = self.timer_deadline_ns?;
        if now_ns < deadline {
            return None;
        }
        let periodic = self.lvt_timer & LVT_TIMER_MODE_PERIODIC != 0 && self.timer_period_ns > 0;
        if periodic {
            self.timer_deadline_ns = Some(now_ns.saturating_add(self.timer_period_ns));
        } else {
            self.timer_deadline_ns = None;
        }
        if self.software_enabled() && self.lvt_timer & LVT_MASKED == 0 {
            let vector = (self.lvt_timer & 0xff) as u8;
            if vector >= 16 {
                let word = usize::from(vector >> 5);
                let bit = 1u32 << (vector & 31);
                if periodic && (self.isr[word] | self.irr[word]) & bit != 0 {
                    return None;
                }
                return Some(vector);
            }
        }
        None
    }

    /// Matches a logical destination byte against this LAPIC's LDR/DFR.
    pub fn matches_logical(&self, dest: u8) -> bool {
        let logical_id = (self.ldr >> 24) as u8;
        if (self.dfr >> 28) == 0xf {
            // Flat model: bitwise OR overlap.
            (logical_id & dest) != 0
        } else {
            // Cluster model: upper 4 bits cluster ID, lower 4 bits mask.
            (logical_id & 0xf0) == (dest & 0xf0) && ((logical_id & 0x0f) & (dest & 0x0f)) != 0
        }
    }

    /// Dispatches an MMIO access at `offset` (`0..0x1000`) within `LAPIC_BASE`.
    pub fn access(
        &mut self,
        offset: u64,
        access: IoAccess,
        now_ns: u64,
        total_cpus: u32,
        logical_ids: &[(u32, u32)],
        actions: &mut Vec<LapicAction>,
    ) -> Result<u64> {
        let write_val = match access {
            IoAccess::Read(_) => None,
            IoAccess::Write(write) => Some(write.value as u32),
        };
        let value = match offset & !0xf {
            0x020 => {
                if let Some(val) = write_val {
                    self.id = val >> 24;
                }
                self.id << 24
            }
            0x030 => 0x0005_0014, // Version 0x14, Max LVT Entry = 5 (6 LVTs)
            0x080 => {
                if let Some(val) = write_val {
                    self.tpr = val & 0xff;
                }
                self.tpr
            }
            0x090 => 0, // APR
            0x0a0 => self.ppr(),
            0x0b0 => {
                if write_val.is_some()
                    && let Some(vec) = self.highest_isr()
                {
                    let word = usize::from(vec >> 5);
                    let bit = 1u32 << (vec & 31);
                    self.isr[word] &= !bit;
                    if self.tmr[word] & bit != 0 {
                        actions.push(LapicAction::Eoi { vector: vec });
                    }
                    if let Some(next_vec) = self.highest_irr() {
                        let nw = usize::from(next_vec >> 5);
                        let nb = 1u32 << (next_vec & 31);
                        self.irr[nw] &= !nb;
                        self.isr[nw] |= nb;
                        actions.push(LapicAction::DeliverLocal { vector: next_vec });
                    }
                    // When finishing a periodic timer tick, ensure the next
                    // periodic firing gives the guest a full period to make
                    // forward progress even if the EOI exit itself exceeded
                    // `timer_period_ns`.
                    if self.lvt_timer & LVT_TIMER_MODE_PERIODIC != 0
                        && self.timer_period_ns > 0
                        && (self.lvt_timer & 0xff) as u8 == vec
                        && self.timer_deadline_ns.is_some()
                    {
                        self.timer_deadline_ns = Some(now_ns.saturating_add(self.timer_period_ns));
                    }
                }
                0
            }
            0x0d0 => {
                if let Some(val) = write_val {
                    self.ldr = val & 0xff00_0000;
                }
                self.ldr
            }
            0x0e0 => {
                if let Some(val) = write_val {
                    self.dfr = val | 0x0fff_ffff;
                }
                self.dfr
            }
            0x0f0 => {
                if let Some(val) = write_val {
                    self.svr = val;
                }
                self.svr
            }
            0x100..=0x170 => self.isr[((offset - 0x100) / 0x10) as usize],
            0x180..=0x1f0 => self.tmr[((offset - 0x180) / 0x10) as usize],
            0x200..=0x270 => self.irr[((offset - 0x200) / 0x10) as usize],
            0x280 => {
                if write_val.is_some() {
                    self.esr = 0;
                }
                self.esr
            }
            0x300 => {
                if let Some(val) = write_val {
                    // Delivery status bit (12) is always cleared (instant delivery).
                    self.icr_low = val & !(1 << 12);
                    self.dispatch_icr(total_cpus, logical_ids, actions);
                }
                self.icr_low
            }
            0x310 => {
                if let Some(val) = write_val {
                    self.icr_high = val & 0xff00_0000;
                }
                self.icr_high
            }
            0x320 => {
                if let Some(val) = write_val {
                    self.lvt_timer = val;
                }
                self.lvt_timer
            }
            0x330 => {
                if let Some(val) = write_val {
                    self.lvt_thermal = val;
                }
                self.lvt_thermal
            }
            0x340 => {
                if let Some(val) = write_val {
                    self.lvt_perf = val;
                }
                self.lvt_perf
            }
            0x350 => {
                if let Some(val) = write_val {
                    self.lvt_lint0 = val;
                }
                self.lvt_lint0
            }
            0x360 => {
                if let Some(val) = write_val {
                    self.lvt_lint1 = val;
                }
                self.lvt_lint1
            }
            0x370 => {
                if let Some(val) = write_val {
                    self.lvt_error = val;
                }
                self.lvt_error
            }
            0x380 => {
                if let Some(val) = write_val {
                    self.timer_initial = val;
                    if val == 0 {
                        self.timer_deadline_ns = None;
                        self.timer_period_ns = 0;
                    } else {
                        let period = u128::from(val)
                            .saturating_mul(self.timer_divider())
                            .saturating_mul(LAPIC_TIMER_TICK_NS);
                        let period_ns = u64::try_from(period).unwrap_or(u64::MAX).max(1);
                        self.timer_start_ns = now_ns;
                        self.timer_period_ns = period_ns;
                        self.timer_deadline_ns = Some(now_ns.saturating_add(period_ns));
                    }
                }
                self.timer_initial
            }
            0x390 => self.current_timer_count(now_ns),
            0x3e0 => {
                if let Some(val) = write_val {
                    self.timer_dcr = val & 0x0b;
                }
                self.timer_dcr
            }
            _ => 0,
        };
        Ok(u64::from(value))
    }

    fn dispatch_icr(
        &self,
        total_cpus: u32,
        logical_ids: &[(u32, u32)],
        actions: &mut Vec<LapicAction>,
    ) {
        let vector = (self.icr_low & 0xff) as u8;
        let delivery_mode = (self.icr_low >> 8) & 0x7;
        let dest_mode_logical = (self.icr_low & (1 << 11)) != 0;
        let level_assert = (self.icr_low & (1 << 14)) != 0;
        let shorthand = (self.icr_low >> 18) & 0x3;
        let dest = (self.icr_high >> 24) as u8;

        let mut targets = Vec::new();
        match shorthand {
            1 => targets.push(self.id),
            2 => targets.extend(0..total_cpus),
            3 => targets.extend((0..total_cpus).filter(|&cpu| cpu != self.id)),
            _ => {
                if !dest_mode_logical {
                    if dest == 0xff {
                        targets.extend(0..total_cpus);
                    } else if u32::from(dest) < total_cpus {
                        targets.push(u32::from(dest));
                    }
                } else {
                    for (cpu, &(ldr, dfr)) in logical_ids.iter().enumerate() {
                        let lid = (ldr >> 24) as u8;
                        let matched = if (dfr >> 28) == 0xf {
                            (lid & dest) != 0
                        } else {
                            (lid & 0xf0) == (dest & 0xf0) && ((lid & 0x0f) & (dest & 0x0f)) != 0
                        };
                        if matched {
                            targets.push(cpu as u32);
                        }
                    }
                }
            }
        }

        match delivery_mode {
            0 => {
                // Fixed IPI
                for target_cpu in targets {
                    actions.push(LapicAction::DeliverIpi { target_cpu, vector });
                }
            }
            1 => {
                // Lowest priority: deliver to first matching CPU.
                if let Some(&target_cpu) = targets.first() {
                    actions.push(LapicAction::DeliverIpi { target_cpu, vector });
                }
            }
            5 => {
                // INIT IPI (ignore INIT level de-assert).
                if level_assert {
                    for target_cpu in targets {
                        if target_cpu != 0 {
                            actions.push(LapicAction::Init { target_cpu });
                        }
                    }
                }
            }
            6 => {
                // Startup IPI (SIPI).
                for target_cpu in targets {
                    if target_cpu != 0 {
                        actions.push(LapicAction::Sipi { target_cpu, vector });
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_api::hv::{IoWidth, IoWrite};

    #[test]
    fn lapic_timer_oneshot_and_periodic_and_icr_sipi() {
        let mut lapic = Lapic::new(0);
        let mut actions = Vec::new();
        let logical = [(0u32, 0xffff_ffffu32), (0, 0xffff_ffff)];

        // Enable SVR and arm oneshot timer (vector 0xef, div=1, count=100 -> 1_000_000 ns).
        lapic
            .access(
                0x0f0,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 0x1ff,
                }),
                0,
                2,
                &logical,
                &mut actions,
            )
            .unwrap();
        lapic
            .access(
                0x3e0,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 0x0b, // divide by 1
                }),
                0,
                2,
                &logical,
                &mut actions,
            )
            .unwrap();
        lapic
            .access(
                0x320,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 0xef,
                }),
                0,
                2,
                &logical,
                &mut actions,
            )
            .unwrap();
        lapic
            .access(
                0x380,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 100,
                }),
                1000,
                2,
                &logical,
                &mut actions,
            )
            .unwrap();
        let expected_period = (100 * LAPIC_TIMER_TICK_NS) as u64;
        assert_eq!(lapic.timer_deadline(), Some(1000 + expected_period));
        assert_eq!(
            lapic
                .access(
                    0x390,
                    IoAccess::Read(IoWidth::Dword),
                    1000 + expected_period / 2,
                    2,
                    &logical,
                    &mut actions
                )
                .unwrap(),
            50
        );
        assert_eq!(lapic.poll_timer(1000 + expected_period - 1), None);
        assert_eq!(lapic.poll_timer(1000 + expected_period), Some(0xef));
        assert_eq!(lapic.timer_deadline(), None);

        // Send SIPI vector 0x99 to CPU 1.
        lapic
            .access(
                0x310,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 1 << 24,
                }),
                11_000,
                2,
                &logical,
                &mut actions,
            )
            .unwrap();
        lapic
            .access(
                0x300,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: (6 << 8) | 0x99,
                }),
                11_000,
                2,
                &logical,
                &mut actions,
            )
            .unwrap();
        assert_eq!(
            actions,
            vec![LapicAction::Sipi {
                target_cpu: 1,
                vector: 0x99
            }]
        );
    }

    #[test]
    fn lapic_priority_arbitration_eoi_and_periodic_pacing() {
        let mut lapic = Lapic::new(0);
        let mut actions = Vec::new();
        let logical = [(0u32, 0xffff_ffffu32)];

        // Software-enable APIC.
        lapic
            .access(
                0x0f0,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 0x1ff,
                }),
                0,
                1,
                &logical,
                &mut actions,
            )
            .unwrap();

        // Single-in-flight: first vector enters ISR; concurrent arrivals queue in IRR.
        assert_eq!(lapic.raise_vector(0x35, true), Some(0x35));
        assert_eq!(lapic.raise_vector(0x35, true), None);
        assert_eq!(lapic.raise_vector(0x40, false), None);
        assert_eq!(lapic.raise_vector(0xec, false), None);

        // EOI for level-triggered 0x35 notifies IOAPIC and promotes highest IRR (0xec).
        lapic
            .access(
                0x0b0,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 0,
                }),
                1000,
                1,
                &logical,
                &mut actions,
            )
            .unwrap();
        assert_eq!(
            actions,
            vec![
                LapicAction::Eoi { vector: 0x35 },
                LapicAction::DeliverLocal { vector: 0xec }
            ]
        );
        actions.clear();

        // EOI for 0xec promotes 0x40.
        lapic
            .access(
                0x0b0,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 0,
                }),
                2000,
                1,
                &logical,
                &mut actions,
            )
            .unwrap();
        assert_eq!(actions, vec![LapicAction::DeliverLocal { vector: 0x40 }]);
        actions.clear();

        // EOI for 0x40 promotes queued 0x35.
        lapic
            .access(
                0x0b0,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 0,
                }),
                3000,
                1,
                &logical,
                &mut actions,
            )
            .unwrap();
        assert_eq!(actions, vec![LapicAction::DeliverLocal { vector: 0x35 }]);
        actions.clear();

        // Final EOI clears 0x35 and drains ISR/IRR.
        lapic
            .access(
                0x0b0,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 0,
                }),
                4000,
                1,
                &logical,
                &mut actions,
            )
            .unwrap();
        assert_eq!(actions, vec![LapicAction::Eoi { vector: 0x35 }]);
        actions.clear();

        // Arm a 1 ms periodic timer on vector 0xec (mode = 1 << 17, div = 1, init = 1000).
        lapic
            .access(
                0x3e0,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 0x0b,
                }),
                10_000,
                1,
                &logical,
                &mut actions,
            )
            .unwrap();
        lapic
            .access(
                0x320,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: (1 << 17) | 0xec,
                }),
                10_000,
                1,
                &logical,
                &mut actions,
            )
            .unwrap();
        lapic
            .access(
                0x380,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 1000,
                }),
                10_000,
                1,
                &logical,
                &mut actions,
            )
            .unwrap();
        let period = (1000 * LAPIC_TIMER_TICK_NS) as u64;
        assert_eq!(lapic.poll_timer(10_000 + period), Some(0xec));
        assert_eq!(lapic.raise_vector(0xec, false), Some(0xec));
        // While 0xec is still in ISR, a late poll does not pile up another periodic tick.
        assert_eq!(lapic.poll_timer(10_000 + 3 * period), None);
        assert_eq!(lapic.timer_deadline(), Some(10_000 + 4 * period));
    }
}
