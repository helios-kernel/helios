//! NS16550A COM1 serial console (`0x3f8..=0x3ff`, IRQ 4) on the static PIO bus.

use std::collections::VecDeque;

use helios_api::hv::{IoAccess, PioDevice, PioRange, TRANSFER_CHUNK_BYTES};

use crate::error::{Error, Result};

/// Standard PC COM1 I/O port base, register count, and I/O APIC GSI.
pub const COM1_PORT_BASE: u16 = 0x03f8;
pub const COM1_PORT_COUNT: u16 = 8;
pub const COM1_GSI: u32 = 4;

const IER_RX_AVAIL: u8 = 1 << 0;
const IER_THRE: u8 = 1 << 1;
const LCR_DLAB: u8 = 1 << 7;
const MCR_LOOPBACK: u8 = 1 << 4;
const LSR_DATA_READY: u8 = 1 << 0;
const LSR_THRE: u8 = 1 << 5;
const LSR_TEMT: u8 = 1 << 6;
const MSR_DCD_DSR_CTS: u8 = 0xb0;

/// Emulated NS16550A UART for Linux `earlycon=uart,io,0x3f8` and `ttyS0`.
pub struct Serial16550 {
    range: PioRange,
    ier: u8,
    fcr: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    thre_pending: bool,
    rx: VecDeque<u8>,
    tx_buffer: Vec<u8>,
    flush_ready: bool,
}

impl Default for Serial16550 {
    fn default() -> Self {
        Self::new()
    }
}

impl Serial16550 {
    pub fn new() -> Self {
        Self {
            range: PioRange::new(COM1_PORT_BASE, COM1_PORT_COUNT).expect("COM1 PIO range is valid"),
            ier: 0,
            fcr: 0,
            lcr: 0x03, // 8N1
            mcr: 0,
            scr: 0,
            dll: 0x0c, // 9600 baud divisor
            dlm: 0,
            thre_pending: false,
            rx: VecDeque::new(),
            tx_buffer: Vec::new(),
            flush_ready: false,
        }
    }

    pub fn irq_asserted(&self) -> bool {
        (self.ier & IER_RX_AVAIL != 0 && !self.rx.is_empty())
            || (self.ier & IER_THRE != 0 && self.thre_pending)
    }

    pub fn take_ready(&mut self) -> Option<Vec<u8>> {
        if !self.flush_ready {
            return None;
        }
        self.flush_ready = false;
        Some(core::mem::take(&mut self.tx_buffer))
    }

    pub fn take_all(&mut self) -> Option<Vec<u8>> {
        self.flush_ready = false;
        if self.tx_buffer.is_empty() {
            None
        } else {
            Some(core::mem::take(&mut self.tx_buffer))
        }
    }

    fn read_iir(&mut self) -> u8 {
        let fifo_bits = if self.fcr & 1 != 0 { 0xc0 } else { 0x00 };
        if self.ier & IER_RX_AVAIL != 0 && !self.rx.is_empty() {
            fifo_bits | 0x04
        } else if self.ier & IER_THRE != 0 && self.thre_pending {
            self.thre_pending = false;
            fifo_bits | 0x02
        } else {
            fifo_bits | 0x01
        }
    }

    fn read_msr(&self) -> u8 {
        if self.mcr & MCR_LOOPBACK != 0 {
            let mut msr = 0u8;
            if self.mcr & 0x01 != 0 {
                msr |= 0x20; // DTR -> DSR
            }
            if self.mcr & 0x02 != 0 {
                msr |= 0x10; // RTS -> CTS
            }
            if self.mcr & 0x04 != 0 {
                msr |= 0x40; // OUT1 -> RI
            }
            if self.mcr & 0x08 != 0 {
                msr |= 0x80; // OUT2 -> DCD
            }
            msr
        } else {
            MSR_DCD_DSR_CTS
        }
    }
}

impl<Ctx> PioDevice<Ctx> for Serial16550 {
    type Error = Error;

    fn range(&self) -> PioRange {
        self.range
    }

    fn access(&mut self, offset: u16, access: IoAccess, _ctx: &Ctx) -> Result<u64> {
        let dlab = self.lcr & LCR_DLAB != 0;
        let value = match (offset, access) {
            (0, IoAccess::Read(_)) if dlab => u64::from(self.dll),
            (0, IoAccess::Write(write)) if dlab => {
                self.dll = write.value as u8;
                0
            }
            (0, IoAccess::Read(_)) => u64::from(self.rx.pop_front().unwrap_or(0)),
            (0, IoAccess::Write(write)) => {
                let byte = write.value as u8;
                if self.mcr & MCR_LOOPBACK != 0 {
                    if self.rx.len() < 64 {
                        self.rx.push_back(byte);
                    }
                } else {
                    self.tx_buffer.push(byte);
                    if byte == b'\n' || self.tx_buffer.len() >= TRANSFER_CHUNK_BYTES {
                        self.flush_ready = true;
                    }
                }
                self.thre_pending = true;
                0
            }
            (1, IoAccess::Read(_)) if dlab => u64::from(self.dlm),
            (1, IoAccess::Write(write)) if dlab => {
                self.dlm = write.value as u8;
                0
            }
            (1, IoAccess::Read(_)) => u64::from(self.ier),
            (1, IoAccess::Write(write)) => {
                let prev = self.ier;
                self.ier = write.value as u8 & 0x0f;
                if prev & IER_THRE == 0 && self.ier & IER_THRE != 0 {
                    self.thre_pending = true;
                }
                0
            }
            (2, IoAccess::Read(_)) => u64::from(self.read_iir()),
            (2, IoAccess::Write(write)) => {
                let val = write.value as u8;
                self.fcr = val & 0xc1;
                if val & 0x02 != 0 {
                    self.rx.clear();
                }
                0
            }
            (3, IoAccess::Read(_)) => u64::from(self.lcr),
            (3, IoAccess::Write(write)) => {
                self.lcr = write.value as u8;
                0
            }
            (4, IoAccess::Read(_)) => u64::from(self.mcr),
            (4, IoAccess::Write(write)) => {
                self.mcr = write.value as u8 & 0x1f;
                0
            }
            (5, IoAccess::Read(_)) => {
                let mut lsr = LSR_THRE | LSR_TEMT;
                if !self.rx.is_empty() {
                    lsr |= LSR_DATA_READY;
                }
                u64::from(lsr)
            }
            (6, IoAccess::Read(_)) => u64::from(self.read_msr()),
            (7, IoAccess::Read(_)) => u64::from(self.scr),
            (7, IoAccess::Write(write)) => {
                self.scr = write.value as u8;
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
    fn serial_16550_buffers_lines_and_handles_loopback_probe() {
        let mut com1 = Serial16550::new();
        for &b in b"boot\n" {
            com1.access(
                0,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Byte,
                    value: u64::from(b),
                }),
                &(),
            )
            .unwrap();
        }
        assert_eq!(com1.take_ready(), Some(b"boot\n".to_vec()));

        // Linux 8250 driver probes loopback via MCR bit 4.
        com1.access(
            4,
            IoAccess::Write(IoWrite {
                width: IoWidth::Byte,
                value: u64::from(MCR_LOOPBACK | 0x0b),
            }),
            &(),
        )
        .unwrap();
        com1.access(
            0,
            IoAccess::Write(IoWrite {
                width: IoWidth::Byte,
                value: 0x5a,
            }),
            &(),
        )
        .unwrap();
        assert_eq!(
            com1.access(0, IoAccess::Read(IoWidth::Byte), &()).unwrap(),
            0x5a
        );
    }
}
