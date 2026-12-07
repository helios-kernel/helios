//! Intel 8254 Programmable Interval Timer (`0x40..=0x43`, Port B `0x61`).
//!
//! Backs Linux's `quick_pit_calibrate` (Channel 2 + Port B gate/OUT2) and
//! legacy `global_clock_event` (Channel 0 -> I/O APIC GSI 0) using the host's
//! monotonic nanosecond clock.

use helios_api::hv::{IoAccess, PioDevice, PioRange};

use crate::error::{Error, Result};

/// Standard PC PIT I/O port base, register count, and I/O APIC GSI.
pub const PIT_PORT_BASE: u16 = 0x0040;
pub const PIT_PORT_COUNT: u16 = 4;
pub const PIT_PORT_B: u16 = 0x0061;
pub const PIT_GSI: u32 = 0;

/// Architectural Intel 8254 oscillator frequency (1.193182 MHz).
const PIT_HZ: u128 = 1_193_182;

#[derive(Clone, Copy, Debug)]
struct Channel {
    mode: u8,
    access_mode: u8,
    reload: u32,
    start_ns: u64,
    armed: bool,
    write_high: bool,
    read_high: bool,
    pending_low: u8,
    latched: Option<u16>,
    next_irq_ns: Option<u64>,
}

impl Default for Channel {
    fn default() -> Self {
        Self {
            mode: 2,
            access_mode: 3,
            reload: 0x1_0000,
            start_ns: 0,
            armed: false,
            write_high: false,
            read_high: false,
            pending_low: 0,
            latched: None,
            next_irq_ns: None,
        }
    }
}

impl Channel {
    fn period_ns(&self) -> u64 {
        let ticks = u128::from(self.reload.max(1));
        ((ticks * 1_000_000_000) / PIT_HZ).max(1) as u64
    }

    fn elapsed_ticks(&self, now_ns: u64) -> u128 {
        if !self.armed {
            return 0;
        }
        (u128::from(now_ns.saturating_sub(self.start_ns)) * PIT_HZ) / 1_000_000_000
    }

    fn current_count(&self, now_ns: u64) -> u16 {
        let reload = u128::from(self.reload.max(1));
        let elapsed = self.elapsed_ticks(now_ns);
        let rem = match self.mode {
            0 => reload.saturating_sub(elapsed),
            _ => reload - (elapsed % reload),
        };
        (rem & 0xffff) as u16
    }

    fn out_high(&self, now_ns: u64) -> bool {
        if !self.armed {
            return false;
        }
        let reload = u128::from(self.reload.max(1));
        let elapsed = self.elapsed_ticks(now_ns);
        match self.mode {
            0 => elapsed >= reload,
            2 => (elapsed % reload) != reload - 1,
            3 => (elapsed % reload) < (reload / 2),
            _ => true,
        }
    }

    fn arm(&mut self, reload_u16: u16, now_ns: u64, schedule_irq: bool) {
        self.reload = if reload_u16 == 0 {
            0x1_0000
        } else {
            u32::from(reload_u16)
        };
        self.start_ns = now_ns;
        self.armed = true;
        self.next_irq_ns = if schedule_irq {
            Some(now_ns.saturating_add(self.period_ns()))
        } else {
            None
        };
    }

    fn read_data(&mut self, now_ns: u64) -> u8 {
        let value = self.latched.unwrap_or_else(|| self.current_count(now_ns));
        match self.access_mode {
            1 => {
                self.latched = None;
                value as u8
            }
            2 => {
                self.latched = None;
                (value >> 8) as u8
            }
            _ => {
                if !self.read_high {
                    self.read_high = true;
                    value as u8
                } else {
                    self.read_high = false;
                    self.latched = None;
                    (value >> 8) as u8
                }
            }
        }
    }

    fn write_data(&mut self, byte: u8, now_ns: u64, schedule_irq: bool) {
        match self.access_mode {
            1 => self.arm(u16::from(byte), now_ns, schedule_irq),
            2 => self.arm(u16::from(byte) << 8, now_ns, schedule_irq),
            _ => {
                if !self.write_high {
                    self.pending_low = byte;
                    self.write_high = true;
                } else {
                    self.write_high = false;
                    let reload = u16::from(self.pending_low) | (u16::from(byte) << 8);
                    self.arm(reload, now_ns, schedule_irq);
                }
            }
        }
    }
}

/// Emulated Intel 8254 PIT (Channels 0..2 + Port B `0x61`).
pub struct Pit8254 {
    range: PioRange,
    channels: [Channel; 3],
    port_b: u8,
}

impl Default for Pit8254 {
    fn default() -> Self {
        Self::new()
    }
}

impl Pit8254 {
    pub fn new() -> Self {
        Self {
            range: PioRange::new(PIT_PORT_BASE, PIT_PORT_COUNT).expect("PIT PIO range is valid"),
            channels: [Channel::default(); 3],
            port_b: 0,
        }
    }

    pub const fn irq0_deadline(&self) -> Option<u64> {
        self.channels[0].next_irq_ns
    }

    /// Returns `true` if Channel 0 expired at `now_ns` and should pulse IRQ 0.
    pub fn poll_irq0(&mut self, now_ns: u64) -> bool {
        let ch = &mut self.channels[0];
        let Some(deadline) = ch.next_irq_ns else {
            return false;
        };
        if now_ns < deadline {
            return false;
        }
        if matches!(ch.mode, 2 | 3) {
            let period = ch.period_ns();
            let periods = ((now_ns - deadline) / period) + 1;
            ch.next_irq_ns = Some(deadline.saturating_add(periods.saturating_mul(period)));
        } else {
            ch.next_irq_ns = None;
        }
        true
    }

    pub fn access_port_b(&mut self, access: IoAccess, now_ns: u64) -> u64 {
        match access {
            IoAccess::Read(_) => {
                let mut val = self.port_b & 0x0f;
                if self.channels[2].out_high(now_ns) {
                    val |= 1 << 5;
                }
                u64::from(val)
            }
            IoAccess::Write(write) => {
                let next = write.value as u8 & 0x03;
                let prev_gate = self.port_b & 1 != 0;
                let next_gate = next & 1 != 0;
                self.port_b = next;
                if !prev_gate && next_gate {
                    self.channels[2].start_ns = now_ns;
                    self.channels[2].armed = true;
                } else if !next_gate {
                    self.channels[2].armed = false;
                }
                0
            }
        }
    }
}

impl PioDevice<u64> for Pit8254 {
    type Error = Error;

    fn range(&self) -> PioRange {
        self.range
    }

    fn access(&mut self, offset: u16, access: IoAccess, now_ns: &u64) -> Result<u64> {
        let now_ns = *now_ns;
        let value = match (offset, access) {
            (0..=2, IoAccess::Read(_)) => {
                u64::from(self.channels[usize::from(offset)].read_data(now_ns))
            }
            (0..=2, IoAccess::Write(write)) => {
                let idx = usize::from(offset);
                let schedule_irq = idx == 0;
                self.channels[idx].write_data(write.value as u8, now_ns, schedule_irq);
                0
            }
            (3, IoAccess::Write(write)) => {
                let cmd = write.value as u8;
                let sel = usize::from((cmd >> 6) & 3);
                if sel < 3 {
                    let access_mode = (cmd >> 4) & 3;
                    let ch = &mut self.channels[sel];
                    if access_mode == 0 {
                        // Counter Latch Command
                        ch.latched = Some(ch.current_count(now_ns));
                        ch.read_high = false;
                    } else {
                        ch.access_mode = access_mode;
                        ch.mode = (cmd >> 1) & 7;
                        if ch.mode >= 6 {
                            ch.mode -= 4;
                        }
                        ch.write_high = false;
                        ch.read_high = false;
                        ch.latched = None;
                        if sel == 0 {
                            ch.next_irq_ns = None;
                        }
                    }
                }
                0
            }
            _ => 0,
        };
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_api::hv::{IoWidth, IoWrite};

    #[test]
    fn pit_channel2_port_b_countdown_and_channel0_irq() {
        let mut pit = Pit8254::new();
        // Enable Channel 2 gate on port 0x61, program mode 0 with count 1193 (~1 ms).
        pit.access_port_b(
            IoAccess::Write(IoWrite {
                width: IoWidth::Byte,
                value: 0x01,
            }),
            0,
        );
        pit.access(
            3,
            IoAccess::Write(IoWrite {
                width: IoWidth::Byte,
                value: 0xb0, // ch2, lo/hi, mode 0
            }),
            &0,
        )
        .unwrap();
        pit.access(
            2,
            IoAccess::Write(IoWrite {
                width: IoWidth::Byte,
                value: 1193 & 0xff,
            }),
            &0,
        )
        .unwrap();
        pit.access(
            2,
            IoAccess::Write(IoWrite {
                width: IoWidth::Byte,
                value: 1193 >> 8,
            }),
            &0,
        )
        .unwrap();
        assert_eq!(
            pit.access_port_b(IoAccess::Read(IoWidth::Byte), 500_000) & (1 << 5),
            0
        );
        assert_ne!(
            pit.access_port_b(IoAccess::Read(IoWidth::Byte), 1_100_000) & (1 << 5),
            0
        );

        // Channel 0 periodic mode 2 with count 1193 (~1 ms).
        pit.access(
            3,
            IoAccess::Write(IoWrite {
                width: IoWidth::Byte,
                value: 0x34,
            }),
            &0,
        )
        .unwrap();
        pit.access(
            0,
            IoAccess::Write(IoWrite {
                width: IoWidth::Byte,
                value: 1193 & 0xff,
            }),
            &0,
        )
        .unwrap();
        pit.access(
            0,
            IoAccess::Write(IoWrite {
                width: IoWidth::Byte,
                value: 1193 >> 8,
            }),
            &0,
        )
        .unwrap();
        assert!(pit.irq0_deadline().is_some());
        assert!(!pit.poll_irq0(500_000));
        assert!(pit.poll_irq0(1_100_000));
    }
}
