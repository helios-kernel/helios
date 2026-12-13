#![no_std]
#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::missing_safety_doc,
    clippy::borrow_as_ptr,
    clippy::ptr_as_ptr,
    clippy::cast_ptr_alignment,
    clippy::transmute_ptr_to_ptr
)]

use core::num::NonZeroU16;
use core::ops::RangeInclusive;
use core::ptr::NonNull;
use core::time::Duration;

use helios_hal::mmio::MmioWindow;
use helios_hal::watchdog::{ProgressCounter, Watchdog};
use pci_types::{CommandRegister, ConfigRegionAccess, EndpointHeader, PciAddress, PciHeader};

pub const INTEL_VENDOR_ID: u16 = 0x8086;
pub const I6300ESB_DEVICE_ID: u16 = 0x25ab;
pub const DEFAULT_WATCHDOG_TIMEOUT_SECONDS: u16 = 30;
const WATCHDOG_TIMEOUT_SECONDS_ENV: Option<&str> = option_env!("HELIOS_WATCHDOG_TIMEOUT_SECS");

const ESB_CONFIG_REG: u16 = 0x60;
const ESB_LOCK_REG: u16 = 0x68;
const ESB_TIMER1_REG: usize = 0x00;
const ESB_TIMER2_REG: usize = 0x04;
const ESB_RELOAD_REG: usize = 0x0c;
const ESB_MMIO_BYTES: usize = 0x10;
const ESB_DISABLE_TIMER1_INTERRUPT: u16 = 0x0003;
const ESB_WDT_ENABLE: u8 = 0x01 << 1;
const ESB_WDT_TIMEOUT: u16 = 0x01 << 9;
const ESB_WDT_RELOAD: u16 = 0x01 << 8;
const ESB_UNLOCK1: u16 = 0x80;
const ESB_UNLOCK2: u16 = 0x86;
const PCI_MAX_DEVICE: u8 = 32;
const PCI_MAX_FUNCTION: u8 = 8;

pub trait PciConfigIo: ConfigRegionAccess {
    fn read_u8(&self, address: PciAddress, offset: u16) -> u8;
    fn read_u16(&self, address: PciAddress, offset: u16) -> u16;
    fn write_u8(&self, address: PciAddress, offset: u16, value: u8);
    fn write_u16(&self, address: PciAddress, offset: u16, value: u16);
}

#[derive(Clone)]
pub struct I6300EsbWatchdog<Access>
where
    Access: PciConfigIo + Clone + Send + Sync + 'static,
{
    timeout: Duration,
    progress: ProgressCounter,
    device: Option<I6300EsbDevice<Access>>,
}

#[derive(Clone)]
struct I6300EsbDevice<Access>
where
    Access: PciConfigIo + Clone + Send + Sync + 'static,
{
    access: Access,
    address: PciAddress,
    mmio: MmioWindow,
}

pub fn discover_watchdog<Access, Translate>(
    access: Access,
    buses: RangeInclusive<u8>,
    translate_bar_address: Translate,
) -> I6300EsbWatchdog<Access>
where
    Access: PciConfigIo + Clone + Send + Sync + 'static,
    Translate: Fn(usize) -> usize,
{
    let Some(address) = find_i6300esb(&access, buses) else {
        return disabled();
    };

    let timeout = configured_timeout_seconds();
    // SAFETY: `find_i6300esb` verified `address` is a valid PCI Type 0 endpoint
    // device, and `0x10` is the 4-byte-aligned BAR0 register in its header.
    let bar0 = unsafe { access.read(address, 0x10) };
    assert!(
        bar0 & 0x1 == 0,
        "i6300esb BAR0 unexpectedly used I/O space at {address}"
    );
    let bus_address = (bar0 as usize) & !0x0f;
    assert!(
        bus_address != 0,
        "i6300esb BAR0 was not assigned a memory base address"
    );
    let base_address = translate_bar_address(bus_address);
    let base_ptr = NonNull::new(base_address as *mut u8)
        .expect("i6300esb BAR0 translated to a null MMIO address");
    // SAFETY: `translate_bar_address` maps the 16-byte i6300esb BAR0 MMIO
    // register block for the lifetime of the kernel; `initialize` enables
    // `MEMORY_ENABLE` before any MMIO write and callers serialize register
    // sequences inside `critical_section`.
    let mmio = unsafe { MmioWindow::new(base_ptr, ESB_MMIO_BYTES) };
    let device = I6300EsbDevice {
        access,
        address,
        mmio,
    };
    device.initialize(timeout);

    I6300EsbWatchdog {
        timeout: Duration::from_secs(u64::from(timeout.get())),
        progress: ProgressCounter::new(),
        device: Some(device),
    }
}

pub fn disabled<Access>() -> I6300EsbWatchdog<Access>
where
    Access: PciConfigIo + Clone + Send + Sync + 'static,
{
    I6300EsbWatchdog {
        timeout: Duration::ZERO,
        progress: ProgressCounter::new(),
        device: None,
    }
}

pub fn find_i6300esb<Access>(access: &Access, buses: RangeInclusive<u8>) -> Option<PciAddress>
where
    Access: PciConfigIo,
{
    for bus in buses {
        for device in 0..PCI_MAX_DEVICE {
            let slot = PciAddress::new(0, bus, device, 0);
            let header = PciHeader::new(slot);
            let (vendor, _) = header.id(access);
            if vendor == u16::MAX {
                continue;
            }

            let function_count = if header.has_multiple_functions(access) {
                PCI_MAX_FUNCTION
            } else {
                1
            };
            for function in 0..function_count {
                let address = PciAddress::new(0, bus, device, function);
                let header = PciHeader::new(address);
                let (vendor, device_id) = header.id(access);
                if vendor == u16::MAX {
                    continue;
                }
                if vendor == INTEL_VENDOR_ID && device_id == I6300ESB_DEVICE_ID {
                    EndpointHeader::from_header(header, access).unwrap_or_else(|| {
                        panic!("PCI function {address} matched i6300esb id but was not an endpoint")
                    });
                    return Some(address);
                }
            }
        }
    }

    None
}

impl<Access> Watchdog for I6300EsbWatchdog<Access>
where
    Access: PciConfigIo + Clone + Send + Sync + 'static,
{
    fn progress(&self) -> ProgressCounter {
        self.progress.clone()
    }

    fn is_enabled(&self) -> bool {
        self.device.is_some()
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }

    fn arm(&self) {
        let Some(device) = &self.device else {
            return;
        };
        device.arm(self.timeout);
    }

    fn pet(&self) {
        let Some(device) = &self.device else {
            return;
        };
        device.pet();
    }

    fn disarm(&self) {
        let Some(device) = &self.device else {
            return;
        };
        device.disarm();
    }
}

impl<Access> I6300EsbDevice<Access>
where
    Access: PciConfigIo + Clone + Send + Sync + 'static,
{
    fn initialize(&self, timeout: NonZeroU16) {
        let command = self.access.read_u16(self.address, 0x04);
        self.access.write_u16(
            self.address,
            0x04,
            command | CommandRegister::MEMORY_ENABLE.bits(),
        );
        // WDT_CONFIG is not read-back-identical: QEMU's model decodes the
        // 2-byte write into internal state and reconstructs reads from it
        // (int-type masked with 0x11), so writing 0x0003 reads back 0x0001
        // by design. Config-space reachability is verified functionally by
        // the WDT_LOCK read-back in `arm`, which the model round-trips.
        self.access
            .write_u16(self.address, ESB_CONFIG_REG, ESB_DISABLE_TIMER1_INTERRUPT);
        self.disarm();
        self.clear_timeout_latched();
        self.program_timeout(timeout);
    }

    fn arm(&self, timeout: Duration) {
        let timeout_seconds = timeout
            .as_secs()
            .try_into()
            .ok()
            .and_then(NonZeroU16::new)
            .unwrap_or_else(|| panic!("watchdog timeout {timeout:?} does not fit in i6300esb"));
        self.program_timeout(timeout_seconds);
        self.pet();
        self.access
            .write_u8(self.address, ESB_LOCK_REG, ESB_WDT_ENABLE);
        assert!(
            self.access.read_u8(self.address, ESB_LOCK_REG) & ESB_WDT_ENABLE != 0,
            "i6300esb enable bit did not stick"
        );
    }

    fn pet(&self) {
        critical_section::with(|_| {
            self.unlock_registers();
            self.write_reload(ESB_WDT_RELOAD);
        });
        self.flush_posted_writes();
    }

    fn disarm(&self) {
        critical_section::with(|_| {
            self.unlock_registers();
            self.write_reload(ESB_WDT_RELOAD);
            self.access.write_u8(self.address, ESB_LOCK_REG, 0);
        });
        self.flush_posted_writes();
    }

    fn program_timeout(&self, timeout: NonZeroU16) {
        let seconds = u32::from(timeout.get());
        assert!(
            seconds <= 2 * 0x03ff,
            "i6300esb timeout must be in 1..=2046 seconds, got {seconds}"
        );
        let reload_ticks = seconds << 9;
        critical_section::with(|_| {
            self.unlock_registers();
            self.write_timer(ESB_TIMER1_REG, reload_ticks);
            self.unlock_registers();
            self.write_timer(ESB_TIMER2_REG, reload_ticks);
            self.unlock_registers();
            self.write_reload(ESB_WDT_RELOAD);
        });
        self.flush_posted_writes();
    }

    fn clear_timeout_latched(&self) {
        critical_section::with(|_| {
            self.unlock_registers();
            self.write_reload(ESB_WDT_TIMEOUT | ESB_WDT_RELOAD);
        });
    }

    fn unlock_registers(&self) {
        self.write_reload(ESB_UNLOCK1);
        self.write_reload(ESB_UNLOCK2);
    }

    fn write_timer(&self, offset: usize, value: u32) {
        self.mmio.write_u32(offset, value);
    }

    fn write_reload(&self, value: u16) {
        self.mmio.write_u16(ESB_RELOAD_REG, value);
    }

    fn flush_posted_writes(&self) {
        let _ = self.access.read_u8(self.address, ESB_LOCK_REG);
    }
}

fn configured_timeout_seconds() -> NonZeroU16 {
    let seconds = match WATCHDOG_TIMEOUT_SECONDS_ENV {
        Some(raw) => raw.parse::<u16>().unwrap_or_else(|error| {
            panic!("invalid HELIOS_WATCHDOG_TIMEOUT_SECS={raw:?}: {error}")
        }),
        None => DEFAULT_WATCHDOG_TIMEOUT_SECONDS,
    };
    NonZeroU16::new(seconds).expect("HELIOS_WATCHDOG_TIMEOUT_SECS must be non-zero")
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::num::NonZeroU16;
    use core::ptr::NonNull;
    use core::time::Duration;
    use std::sync::{Arc, Mutex};

    use helios_hal::mmio::MmioWindow;
    use pci_types::{CommandRegister, ConfigRegionAccess, PciAddress};

    use super::{
        ESB_CONFIG_REG, ESB_DISABLE_TIMER1_INTERRUPT, ESB_LOCK_REG, ESB_MMIO_BYTES, ESB_RELOAD_REG,
        ESB_TIMER1_REG, ESB_TIMER2_REG, ESB_UNLOCK2, ESB_WDT_ENABLE, ESB_WDT_RELOAD,
        I6300EsbDevice, PciConfigIo,
    };

    #[derive(Clone)]
    struct FakePciConfig {
        bytes: Arc<Mutex<[u8; 256]>>,
    }

    impl FakePciConfig {
        fn new() -> Self {
            Self {
                bytes: Arc::new(Mutex::new([0; 256])),
            }
        }
    }

    impl ConfigRegionAccess for FakePciConfig {
        unsafe fn read(&self, _address: PciAddress, offset: u16) -> u32 {
            let start = usize::from(offset);
            let bytes = self.bytes.lock().expect("lock poisoned");
            u32::from_le_bytes(bytes[start..start + 4].try_into().expect("4-byte slice"))
        }

        unsafe fn write(&self, _address: PciAddress, offset: u16, value: u32) {
            let start = usize::from(offset);
            let mut bytes = self.bytes.lock().expect("lock poisoned");
            bytes[start..start + 4].copy_from_slice(&value.to_le_bytes());
        }
    }

    impl PciConfigIo for FakePciConfig {
        fn read_u8(&self, _address: PciAddress, offset: u16) -> u8 {
            self.bytes.lock().expect("lock poisoned")[usize::from(offset)]
        }

        fn read_u16(&self, _address: PciAddress, offset: u16) -> u16 {
            let start = usize::from(offset);
            let bytes = self.bytes.lock().expect("lock poisoned");
            u16::from_le_bytes(bytes[start..start + 2].try_into().expect("2-byte slice"))
        }

        fn write_u8(&self, _address: PciAddress, offset: u16, value: u8) {
            self.bytes.lock().expect("lock poisoned")[usize::from(offset)] = value;
        }

        fn write_u16(&self, _address: PciAddress, offset: u16, value: u16) {
            let start = usize::from(offset);
            let mut bytes = self.bytes.lock().expect("lock poisoned");
            bytes[start..start + 2].copy_from_slice(&value.to_le_bytes());
        }
    }

    #[repr(align(4))]
    struct EsbRegisters([u8; ESB_MMIO_BYTES]);

    #[test]
    fn i6300esb_programs_timers_arms_pets_and_disarms_via_mmio_window() {
        let access = FakePciConfig::new();
        let address = PciAddress::new(0, 0, 1, 0);
        let mut regs = EsbRegisters([0; ESB_MMIO_BYTES]);
        let base = NonNull::new(regs.0.as_mut_ptr()).expect("register array pointer is non-null");
        // SAFETY: `regs.0` is an owned 16-byte 4-byte-aligned buffer alive for
        // the duration of this test and accessed solely through `mmio`.
        let mmio = unsafe { MmioWindow::new(base, ESB_MMIO_BYTES) };
        let device = I6300EsbDevice {
            access: access.clone(),
            address,
            mmio,
        };

        device.initialize(NonZeroU16::new(30).expect("non-zero"));
        assert_ne!(
            access.read_u16(address, 0x04) & CommandRegister::MEMORY_ENABLE.bits(),
            0
        );
        assert_eq!(
            access.read_u16(address, ESB_CONFIG_REG),
            ESB_DISABLE_TIMER1_INTERRUPT
        );
        assert_eq!(mmio.read_u32(ESB_TIMER1_REG), 30 << 9);
        assert_eq!(mmio.read_u32(ESB_TIMER2_REG), 30 << 9);
        assert_eq!(mmio.read_u16(ESB_RELOAD_REG), ESB_WDT_RELOAD);

        device.arm(Duration::from_secs(12));
        assert_eq!(access.read_u8(address, ESB_LOCK_REG), ESB_WDT_ENABLE);
        assert_eq!(mmio.read_u32(ESB_TIMER1_REG), 12 << 9);
        assert_eq!(mmio.read_u32(ESB_TIMER2_REG), 12 << 9);

        device.unlock_registers();
        assert_eq!(mmio.read_u16(ESB_RELOAD_REG), ESB_UNLOCK2);

        device.pet();
        assert_eq!(mmio.read_u16(ESB_RELOAD_REG), ESB_WDT_RELOAD);

        device.disarm();
        assert_eq!(access.read_u8(address, ESB_LOCK_REG), 0);
    }
}
