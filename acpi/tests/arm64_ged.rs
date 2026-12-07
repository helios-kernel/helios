//! Synthetic AArch64 ACPI Generic Event Device (`ACPI0013`) integration tests.
//!
//! Exercises both arm64 hypervisor CPU-hotplug models end-to-end through the
//! AML interpreter, [`GedDevices`], [`NotifyRecorder`], and
//! [`ProcessorObjects<GiccProcessorId>`]:
//!
//! 1. **Cloud Hypervisor model**: `ACPI0013` GED with `SystemMemory` status
//!    register (`EREG`), `ACPI0007` processor objects identified by `_UID`
//!    (no `_MAT`), dynamic `_STA` backed by MMIO (`PRST`), `_EJ0`, and `_OST`.
//! 2. **QEMU arm64 model**: `ACPI0007` processor objects carrying an 82-byte
//!    MADT GICC `_MAT` buffer whose `MPIDR` diverges from `_UID` (cluster
//!    affinity `0x100`), plus `_STA`, `_EJ0`, and `_OST`.
//! 3. **Error, edge, and multi-IRQ cases**: multi-interrupt `_CRS` dispatching
//!    on `Arg0`, disabled GED skipped via `_STA`, missing/duplicate GED
//!    interrupts, missing/non-method `_EVT`, spurious `Device Check` when
//!    `_STA == 0`, non-processor `Notify`, processor state-change `Notify`,
//!    unrecognized `Notify` answered via `_OST`, and out-of-possible-set slot
//!    failures.

use std::str::FromStr;
use std::sync::{Arc, Mutex};

use acpi::aml::AmlError;
use acpi::aml::namespace::AmlName;
use acpi::sdt::SdtHeader;
use acpi::sdt::fadt::Fadt;
use acpi::{Handle, Handler, PciAddress, RawPhysicalMapping};
use helios_acpi::ged::{GedDevices, GedError, GedTrigger};
use helios_acpi::namespace::{interpreter, load_definition_block};
use helios_acpi::processor::{
    GiccProcessorId, InterruptControllerEntry, ProcessorError, ProcessorObjects, decode_mat,
};
use helios_acpi::{Interpreter, Notification, NotifyRecorder};
use helios_hal::cpu::ProcessorId;
use helios_hal::processor_hotplug::{HotplugAction, HotplugOutcome, HotplugRequest};

/// MMIO base of the synthetic GED event status register (`EREG`).
const GED_MMIO_BASE: usize = 0x0908_0000;
/// MMIO base of the synthetic per-CPU hotplug status/control block (`PRST`).
///
/// Layout per CPU `i` (16 bytes stride at `PRST + i * 16`):
/// - `+0`: flags (`bit 0` = present, `bit 1` = insert pending, `bit 2` = remove pending,
///   `bit 3` = eject write)
/// - `+4`: last `_OST` source event written by AML
/// - `+8`: last `_OST` status code written by AML
/// - `+12`: custom notify value override (0 = normal insert/remove)
const CPU_MMIO_BASE: usize = 0x0909_0000;

/// GED event bit for CPU hotplug scan (matches Cloud Hypervisor / QEMU GED).
const GED_EVENT_CPU: u32 = 1 << 1;
/// GED event bit for a non-processor device (power button).
const GED_EVENT_PWRB: u32 = 1 << 0;

/// GSIVs declared by the synthetic GED `_CRS`.
const GED_CPU_GSIV: u32 = 41; // SPI 9
const GED_AUX_GSIV: u32 = 42; // SPI 10

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct CpuSlot {
    mpidr: u64,
    uid: u32,
    present: bool,
    inserting: bool,
    removing: bool,
    ost_event: u32,
    ost_status: u32,
    custom_notify: u32,
}

#[derive(Debug)]
struct Arm64Machine {
    ged_status: u32,
    cpus: Vec<CpuSlot>,
}

impl Arm64Machine {
    fn new(cpus: Vec<CpuSlot>) -> Self {
        Self {
            ged_status: 0,
            cpus,
        }
    }

    fn plug(&mut self, index: usize) {
        self.cpus[index].present = true;
        self.cpus[index].inserting = true;
        self.ged_status |= GED_EVENT_CPU;
    }

    fn spurious_device_check(&mut self, index: usize) {
        self.cpus[index].present = false;
        self.cpus[index].inserting = true;
        self.ged_status |= GED_EVENT_CPU;
    }

    fn request_unplug(&mut self, index: usize) {
        self.cpus[index].removing = true;
        self.ged_status |= GED_EVENT_CPU;
    }

    fn trigger_custom_notify(&mut self, index: usize, value: u32) {
        self.cpus[index].custom_notify = value;
        self.ged_status |= GED_EVENT_CPU;
    }

    fn trigger_power_button(&mut self) {
        self.ged_status |= GED_EVENT_PWRB;
    }

    fn read_mmio_u32(&self, address: usize) -> u32 {
        if address == GED_MMIO_BASE {
            return self.ged_status;
        }
        let Some(rel) = address.checked_sub(CPU_MMIO_BASE) else {
            panic!("unexpected MMIO read at {address:#x}");
        };
        let index = rel / 16;
        let field = rel % 16;
        let cpu = self.cpus[index];
        match field {
            0 => {
                u32::from(cpu.present)
                    | (u32::from(cpu.inserting) << 1)
                    | (u32::from(cpu.removing) << 2)
            }
            4 => cpu.ost_event,
            8 => cpu.ost_status,
            12 => cpu.custom_notify,
            _ => panic!("unexpected CPU MMIO read at {address:#x}"),
        }
    }

    fn write_mmio_u32(&mut self, address: usize, value: u32) {
        if address == GED_MMIO_BASE {
            // Write-one-to-clear GED status bits.
            self.ged_status &= !value;
            return;
        }
        let Some(rel) = address.checked_sub(CPU_MMIO_BASE) else {
            panic!("unexpected MMIO write at {address:#x} = {value:#x}");
        };
        let index = rel / 16;
        let field = rel % 16;
        let cpu = &mut self.cpus[index];
        match field {
            0 => {
                if value & 2 != 0 {
                    cpu.inserting = false;
                }
                if value & 4 != 0 {
                    cpu.removing = false;
                }
                if value & 8 != 0 {
                    assert!(index != 0, "bootstrap CPU must never be ejected");
                    cpu.present = false;
                }
            }
            4 => cpu.ost_event = value,
            8 => cpu.ost_status = value,
            12 => cpu.custom_notify = value,
            _ => panic!("unexpected CPU MMIO write at {address:#x} = {value:#x}"),
        }
    }
}

#[derive(Clone)]
struct MmHandler(Arc<Mutex<Arm64Machine>>);

impl MmHandler {
    fn machine(&self) -> std::sync::MutexGuard<'_, Arm64Machine> {
        self.0.lock().unwrap()
    }
}

impl Handler for MmHandler {
    unsafe fn map_physical_region<T>(&self, address: usize, _size: usize) -> RawPhysicalMapping<T> {
        panic!("unexpected map_physical_region at {address:#x}")
    }

    unsafe fn unmap_physical_region<T>(&self, _region: RawPhysicalMapping<T>) {}

    fn read_u8(&self, address: usize) -> u8 {
        self.machine().read_mmio_u32(address) as u8
    }

    fn read_u16(&self, address: usize) -> u16 {
        self.machine().read_mmio_u32(address) as u16
    }

    fn read_u32(&self, address: usize) -> u32 {
        self.machine().read_mmio_u32(address)
    }

    fn read_u64(&self, address: usize) -> u64 {
        u64::from(self.machine().read_mmio_u32(address))
    }

    fn write_u8(&self, address: usize, value: u8) {
        self.machine().write_mmio_u32(address, u32::from(value));
    }

    fn write_u16(&self, address: usize, value: u16) {
        self.machine().write_mmio_u32(address, u32::from(value));
    }

    fn write_u32(&self, address: usize, value: u32) {
        self.machine().write_mmio_u32(address, value);
    }

    fn write_u64(&self, address: usize, value: u64) {
        self.machine().write_mmio_u32(address, value as u32);
    }

    fn read_io_u8(&self, port: u16) -> u8 {
        panic!("AArch64 has no SystemIO port {port:#x}")
    }

    fn read_io_u16(&self, port: u16) -> u16 {
        panic!("AArch64 has no SystemIO port {port:#x}")
    }

    fn read_io_u32(&self, port: u16) -> u32 {
        panic!("AArch64 has no SystemIO port {port:#x}")
    }

    fn write_io_u8(&self, port: u16, _value: u8) {
        panic!("AArch64 has no SystemIO port {port:#x}")
    }

    fn write_io_u16(&self, port: u16, _value: u16) {
        panic!("AArch64 has no SystemIO port {port:#x}")
    }

    fn write_io_u32(&self, port: u16, _value: u32) {
        panic!("AArch64 has no SystemIO port {port:#x}")
    }

    fn read_pci_u8(&self, address: PciAddress, offset: u16) -> u8 {
        panic!("unexpected PCI read {address:?}+{offset:#x}")
    }

    fn read_pci_u16(&self, address: PciAddress, offset: u16) -> u16 {
        panic!("unexpected PCI read {address:?}+{offset:#x}")
    }

    fn read_pci_u32(&self, address: PciAddress, offset: u16) -> u32 {
        panic!("unexpected PCI read {address:?}+{offset:#x}")
    }

    fn write_pci_u8(&self, address: PciAddress, offset: u16, _value: u8) {
        panic!("unexpected PCI write {address:?}+{offset:#x}")
    }

    fn write_pci_u16(&self, address: PciAddress, offset: u16, _value: u16) {
        panic!("unexpected PCI write {address:?}+{offset:#x}")
    }

    fn write_pci_u32(&self, address: PciAddress, offset: u16, _value: u32) {
        panic!("unexpected PCI write {address:?}+{offset:#x}")
    }

    fn nanos_since_boot(&self) -> u64 {
        0
    }

    fn stall(&self, _microseconds: u64) {}

    fn sleep(&self, _milliseconds: u64) {}

    fn create_mutex(&self) -> Handle {
        Handle(0)
    }

    fn acquire(&self, _mutex: Handle, _timeout: u16) -> Result<(), AmlError> {
        Ok(())
    }

    fn release(&self, _mutex: Handle) {}
}

// --- Minimal ACPI 6.5 AML bytecode builders for tests ---

const ARG0: u8 = 0x68;
const ARG1: u8 = 0x69;
const LOCAL0: u8 = 0x60;

fn aml_pkg_len(payload_len: usize) -> Vec<u8> {
    if payload_len + 1 < 64 {
        vec![(payload_len + 1) as u8]
    } else if payload_len + 2 < 4096 {
        let total = payload_len + 2;
        vec![(1 << 6) | ((total & 0x0f) as u8), (total >> 4) as u8]
    } else {
        let total = payload_len + 3;
        vec![
            (2 << 6) | ((total & 0x0f) as u8),
            ((total >> 4) & 0xff) as u8,
            ((total >> 12) & 0xff) as u8,
        ]
    }
}

fn aml_seg(name: &str) -> [u8; 4] {
    let mut seg = *b"____";
    for (dst, src) in seg.iter_mut().zip(name.as_bytes()) {
        *dst = *src;
    }
    seg
}

fn aml_int(value: u64) -> Vec<u8> {
    match value {
        0 => vec![0x00],
        1 => vec![0x01],
        2..=0xff => vec![0x0a, value as u8],
        0x100..=0xffff => {
            let mut out = vec![0x0b];
            out.extend_from_slice(&(value as u16).to_le_bytes());
            out
        }
        0x1_0000..=0xffff_ffff => {
            let mut out = vec![0x0c];
            out.extend_from_slice(&(value as u32).to_le_bytes());
            out
        }
        _ => {
            let mut out = vec![0x0e];
            out.extend_from_slice(&value.to_le_bytes());
            out
        }
    }
}

fn aml_string(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + 2);
    out.push(0x0d);
    out.extend_from_slice(text.as_bytes());
    out.push(0x00);
    out
}

fn aml_buffer(bytes: &[u8]) -> Vec<u8> {
    let mut inner = aml_int(bytes.len() as u64);
    inner.extend_from_slice(bytes);
    let mut out = vec![0x11];
    out.extend_from_slice(&aml_pkg_len(inner.len()));
    out.extend_from_slice(&inner);
    out
}

fn aml_name(name: &str, value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x08];
    out.extend_from_slice(&aml_seg(name));
    out.extend_from_slice(value);
    out
}

fn aml_scope(name: &str, body: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    if let Some(rest) = name.strip_prefix('\\') {
        inner.push(b'\\');
        inner.extend_from_slice(&aml_seg(rest));
    } else {
        inner.extend_from_slice(&aml_seg(name));
    }
    inner.extend_from_slice(body);
    let mut out = vec![0x10];
    out.extend_from_slice(&aml_pkg_len(inner.len()));
    out.extend_from_slice(&inner);
    out
}

fn aml_device(name: &str, body: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.extend_from_slice(&aml_seg(name));
    inner.extend_from_slice(body);
    let mut out = vec![0x5b, 0x82];
    out.extend_from_slice(&aml_pkg_len(inner.len()));
    out.extend_from_slice(&inner);
    out
}

fn aml_method(name: &str, arg_count: u8, body: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.extend_from_slice(&aml_seg(name));
    inner.push(arg_count & 0x07);
    inner.extend_from_slice(body);
    let mut out = vec![0x14];
    out.extend_from_slice(&aml_pkg_len(inner.len()));
    out.extend_from_slice(&inner);
    out
}

fn aml_op_region_sysmem(name: &str, base: u64, length: u64) -> Vec<u8> {
    let mut out = vec![0x5b, 0x80];
    out.extend_from_slice(&aml_seg(name));
    out.push(0x00); // SystemMemory
    out.extend_from_slice(&aml_int(base));
    out.extend_from_slice(&aml_int(length));
    out
}

fn aml_field_dword(region: &str, fields: &[(&str, usize)]) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.extend_from_slice(&aml_seg(region));
    inner.push(0x03); // DWordAcc, NoLock, Preserve
    for &(field_name, bits) in fields {
        inner.extend_from_slice(&aml_seg(field_name));
        inner.extend_from_slice(&aml_pkg_len(bits - 1));
    }
    let mut out = vec![0x5b, 0x81];
    out.extend_from_slice(&aml_pkg_len(inner.len()));
    out.extend_from_slice(&inner);
    out
}

fn aml_return(expr: &[u8]) -> Vec<u8> {
    let mut out = vec![0xa4];
    out.extend_from_slice(expr);
    out
}

fn aml_store(source: &[u8], target: &[u8]) -> Vec<u8> {
    let mut out = vec![0x70];
    out.extend_from_slice(source);
    out.extend_from_slice(target);
    out
}

fn aml_notify(object_path: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x86];
    out.extend_from_slice(object_path);
    out.extend_from_slice(value);
    out
}

fn aml_if(predicate: &[u8], body: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.extend_from_slice(predicate);
    inner.extend_from_slice(body);
    let mut out = vec![0xa0];
    out.extend_from_slice(&aml_pkg_len(inner.len()));
    out.extend_from_slice(&inner);
    out
}

fn aml_lequal(lhs: &[u8], rhs: &[u8]) -> Vec<u8> {
    let mut out = vec![0x93];
    out.extend_from_slice(lhs);
    out.extend_from_slice(rhs);
    out
}

fn aml_lnot(expr: &[u8]) -> Vec<u8> {
    let mut out = vec![0x92];
    out.extend_from_slice(expr);
    out
}

fn aml_and(lhs: &[u8], rhs: &[u8]) -> Vec<u8> {
    let mut out = vec![0x7b];
    out.extend_from_slice(lhs);
    out.extend_from_slice(rhs);
    out.push(0x00); // NullName target
    out
}

fn aml_root_path(segments: &[&str]) -> Vec<u8> {
    let mut out = vec![b'\\'];
    match segments.len() {
        1 => out.extend_from_slice(&aml_seg(segments[0])),
        2 => {
            out.push(0x2e); // DualNamePrefix
            out.extend_from_slice(&aml_seg(segments[0]));
            out.extend_from_slice(&aml_seg(segments[1]));
        }
        n => {
            out.push(0x2f); // MultiNamePrefix
            out.push(n as u8);
            for seg in segments {
                out.extend_from_slice(&aml_seg(seg));
            }
        }
    }
    out
}

/// Encodes one ACPI 6.5 §6.4.3.6 Extended Interrupt Descriptor (`0x89`).
fn extended_interrupt_descriptor(irqs: &[u32], edge: bool) -> Vec<u8> {
    let payload_len = (2 + irqs.len() * 4) as u16;
    let flags: u8 = 0x01 | if edge { 1 << 1 } else { 0 }; // Consumer | Mode
    let mut out = vec![0x89];
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.push(flags);
    out.push(irqs.len() as u8);
    for &gsiv in irqs {
        out.extend_from_slice(&gsiv.to_le_bytes());
    }
    out
}

fn resource_template(descriptors: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for desc in descriptors {
        bytes.extend_from_slice(desc);
    }
    bytes.extend_from_slice(&[0x79, 0x00]); // EndTag
    aml_buffer(&bytes)
}

/// Builds an 82-byte MADT GICC structure (ACPI 6.5 §5.2.12.14) for `_MAT`.
fn gicc_mat_structure(uid: u32, mpidr: u64, flags: u32) -> Vec<u8> {
    let mut entry = vec![0_u8; 82];
    entry[0] = 0x0b;
    entry[1] = 82;
    entry[8..12].copy_from_slice(&uid.to_le_bytes());
    entry[12..16].copy_from_slice(&flags.to_le_bytes());
    entry[68..76].copy_from_slice(&mpidr.to_le_bytes());
    entry
}

fn wrap_dsdt(aml_body: &[u8]) -> Vec<u8> {
    let total = size_of::<SdtHeader>() + aml_body.len();
    let mut table = vec![0_u8; total];
    table[0..4].copy_from_slice(b"DSDT");
    table[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    table[8] = 2; // ACPI 2.0+ (64-bit integers)
    table[size_of::<SdtHeader>()..].copy_from_slice(aml_body);
    let sum = table.iter().fold(0_u8, |acc, &b| acc.wrapping_add(b));
    table[9] = 0_u8.wrapping_sub(sum);
    table
}

fn hw_reduced_fadt() -> Box<Fadt> {
    let mut bytes = vec![0_u8; size_of::<Fadt>()];
    bytes[0..4].copy_from_slice(b"FACP");
    let len = bytes.len() as u32;
    bytes[4..8].copy_from_slice(&len.to_le_bytes());
    bytes[8] = 6;
    // Bit 20: HW_REDUCED_ACPI.
    bytes[112..116].copy_from_slice(&(1_u32 << 20).to_le_bytes());
    // SAFETY: `Fadt` is a packed plain-data ACPI structure of this exact size.
    unsafe { Box::new(core::ptr::read_unaligned(bytes.as_ptr().cast::<Fadt>())) }
}

/// Builds a synthetic arm64 DSDT containing:
/// - `\_SB.PWRB`: power button (`PNP0C0C`) to test non-processor notifications
/// - `\_SB.C000` .. `\_SB.C00N`: `ACPI0007` processor objects (with `_UID`,
///   dynamic `_STA`, optional `_MAT`, `_EJ0` on non-boot CPUs, and `_OST`)
/// - `\_SB.GED0`: `ACPI0013` Generic Event Device with `_CRS` and `_EVT(Arg0)`
fn build_arm64_dsdt(cpus: &[CpuSlot], include_mat: bool, edge_irq: bool) -> Vec<u8> {
    let mut sb_body = Vec::new();

    // Non-processor device: power button.
    let pwrb = aml_device("PWRB", &aml_name("_HID", &aml_string("PNP0C0C")));
    sb_body.extend_from_slice(&pwrb);

    // Processor devices C000..C00N.
    let mut cscn_body = Vec::new();
    for (idx, cpu) in cpus.iter().enumerate() {
        let dev_name = format!("C{idx:03}");
        let mmio_base = (CPU_MMIO_BASE + idx * 16) as u64;
        let mut dev_body = Vec::new();
        dev_body.extend_from_slice(&aml_name("_HID", &aml_string("ACPI0007")));
        dev_body.extend_from_slice(&aml_name("_UID", &aml_int(u64::from(cpu.uid))));
        if include_mat {
            let mat = gicc_mat_structure(cpu.uid, cpu.mpidr, 1);
            dev_body.extend_from_slice(&aml_name("_MAT", &aml_buffer(&mat)));
        }
        dev_body.extend_from_slice(&aml_op_region_sysmem("PRST", mmio_base, 16));
        dev_body.extend_from_slice(&aml_field_dword(
            "PRST",
            &[("CFLG", 32), ("OSTE", 32), ("OSTS", 32), ("CNTF", 32)],
        ));

        // Method (_STA, 0): returns 0x0f if (CFLG & 1) != 0 else 0x00.
        let mut sta_body = Vec::new();
        sta_body.extend_from_slice(&aml_if(
            &aml_lnot(&aml_lequal(
                &aml_and(&aml_seg("CFLG"), &aml_int(1)),
                &aml_int(0),
            )),
            &aml_return(&aml_int(0x0f)),
        ));
        sta_body.extend_from_slice(&aml_return(&aml_int(0x00)));
        dev_body.extend_from_slice(&aml_method("_STA", 0, &sta_body));

        // Method (_EJ0, 1) on non-bootstrap processors only (just like QEMU/Cloud Hypervisor).
        if idx != 0 {
            let ej0_body = aml_store(&aml_int(8), &aml_seg("CFLG"));
            dev_body.extend_from_slice(&aml_method("_EJ0", 1, &ej0_body));
        }

        // Method (_OST, 3): stores Arg0 -> OSTE, Arg1 -> OSTS.
        let mut ost_body = Vec::new();
        ost_body.extend_from_slice(&aml_store(&[ARG0], &aml_seg("OSTE")));
        ost_body.extend_from_slice(&aml_store(&[ARG1], &aml_seg("OSTS")));
        dev_body.extend_from_slice(&aml_method("_OST", 3, &ost_body));

        sb_body.extend_from_slice(&aml_device(&dev_name, &dev_body));

        // In CSCN: check remove bit (4), insert bit (2), and custom notify field.
        let cflg_path = aml_root_path(&["_SB_", &dev_name, "CFLG"]);
        let cntf_path = aml_root_path(&["_SB_", &dev_name, "CNTF"]);
        let dev_path = aml_root_path(&["_SB_", &dev_name]);

        let mut rm_body = Vec::new();
        rm_body.extend_from_slice(&aml_store(&aml_int(4), &cflg_path));
        rm_body.extend_from_slice(&aml_notify(&dev_path, &aml_int(0x03)));
        cscn_body.extend_from_slice(&aml_if(
            &aml_lnot(&aml_lequal(&aml_and(&cflg_path, &aml_int(4)), &aml_int(0))),
            &rm_body,
        ));

        let mut ins_body = Vec::new();
        ins_body.extend_from_slice(&aml_store(&aml_int(2), &cflg_path));
        ins_body.extend_from_slice(&aml_notify(&dev_path, &aml_int(0x01)));
        cscn_body.extend_from_slice(&aml_if(
            &aml_lnot(&aml_lequal(&aml_and(&cflg_path, &aml_int(2)), &aml_int(0))),
            &ins_body,
        ));

        let mut custom_body = Vec::new();
        custom_body.extend_from_slice(&aml_store(&cntf_path, &[LOCAL0]));
        custom_body.extend_from_slice(&aml_store(&aml_int(0), &cntf_path));
        custom_body.extend_from_slice(&aml_notify(&dev_path, &[LOCAL0]));
        cscn_body.extend_from_slice(&aml_if(
            &aml_lnot(&aml_lequal(&cntf_path, &aml_int(0))),
            &custom_body,
        ));
    }

    sb_body.extend_from_slice(&aml_method("CSCN", 0, &cscn_body));

    // Generic Event Device \_SB.GED0 with two GSIVs (GED_CPU_GSIV and GED_AUX_GSIV).
    let mut ged_body = Vec::new();
    ged_body.extend_from_slice(&aml_name("_HID", &aml_string("ACPI0013")));
    let crs = resource_template(&[extended_interrupt_descriptor(
        &[GED_CPU_GSIV, GED_AUX_GSIV],
        edge_irq,
    )]);
    ged_body.extend_from_slice(&aml_name("_CRS", &crs));
    ged_body.extend_from_slice(&aml_op_region_sysmem("EREG", GED_MMIO_BASE as u64, 4));
    ged_body.extend_from_slice(&aml_field_dword("EREG", &[("ESEL", 32)]));

    // Method (_EVT, 1):
    //   Local0 = ESEL
    //   ESEL = Local0   (acknowledge)
    //   if Arg0 == GED_CPU_GSIV && (Local0 & GED_EVENT_CPU) != 0 { \_SB.CSCN() }
    //   if Arg0 == GED_AUX_GSIV && (Local0 & GED_EVENT_PWRB) != 0 { Notify(\_SB.PWRB, 0x80) }
    let mut evt_body = Vec::new();
    evt_body.extend_from_slice(&aml_store(&aml_seg("ESEL"), &[LOCAL0]));
    evt_body.extend_from_slice(&aml_store(&[LOCAL0], &aml_seg("ESEL")));

    let cpu_branch = aml_if(
        &aml_lnot(&aml_lequal(
            &aml_and(&[LOCAL0], &aml_int(u64::from(GED_EVENT_CPU))),
            &aml_int(0),
        )),
        &aml_root_path(&["_SB_", "CSCN"]),
    );
    evt_body.extend_from_slice(&aml_if(
        &aml_lequal(&[ARG0], &aml_int(u64::from(GED_CPU_GSIV))),
        &cpu_branch,
    ));

    let pwrb_branch = aml_if(
        &aml_lnot(&aml_lequal(
            &aml_and(&[LOCAL0], &aml_int(u64::from(GED_EVENT_PWRB))),
            &aml_int(0),
        )),
        &aml_notify(&aml_root_path(&["_SB_", "PWRB"]), &aml_int(0x80)),
    );
    evt_body.extend_from_slice(&aml_if(
        &aml_lequal(&[ARG0], &aml_int(u64::from(GED_AUX_GSIV))),
        &pwrb_branch,
    ));

    ged_body.extend_from_slice(&aml_method("_EVT", 1, &evt_body));
    sb_body.extend_from_slice(&aml_device("GED0", &ged_body));

    wrap_dsdt(&aml_scope("\\_SB", &sb_body))
}

struct Arm64Harness {
    model: MmHandler,
    recorder: NotifyRecorder<MmHandler>,
    interpreter: Interpreter<NotifyRecorder<MmHandler>>,
    ged: GedDevices,
    cpus: Vec<CpuSlot>,
}

impl Arm64Harness {
    fn new(cpus: Vec<CpuSlot>, include_mat: bool, edge_irq: bool) -> Self {
        let dsdt = build_arm64_dsdt(&cpus, include_mat, edge_irq);
        let model = MmHandler(Arc::new(Mutex::new(Arm64Machine::new(cpus.clone()))));
        let recorder = NotifyRecorder::new(model.clone());
        let fadt = hw_reduced_fadt();
        let interpreter = interpreter(&fadt, dsdt[8], recorder.clone()).unwrap();
        load_definition_block(&interpreter, &dsdt, 0).unwrap();
        let ged = GedDevices::discover(&interpreter).unwrap();
        Self {
            model,
            recorder,
            interpreter,
            ged,
            cpus,
        }
    }

    fn slot_of(&self, identity: GiccProcessorId) -> Option<ProcessorId> {
        let index = match identity {
            GiccProcessorId::Madt { mpidr, .. } => {
                self.cpus.iter().position(|cpu| cpu.mpidr == mpidr)?
            }
            GiccProcessorId::Uid(uid) => self.cpus.iter().position(|cpu| cpu.uid == uid)?,
        };
        Some(ProcessorId::new(index as u16))
    }

    fn fire_ged(&self, gsiv: u32) -> Vec<Notification> {
        self.ged.run(gsiv, &self.interpreter).unwrap();
        self.recorder.take()
    }

    fn cpu(&self, index: usize) -> CpuSlot {
        self.model.machine().cpus[index]
    }
}

fn default_cpus(present_count: usize) -> Vec<CpuSlot> {
    // Cluster affinity diverges from ACPI UID starting at CPU 2 to verify
    // both MPIDR (`_MAT`) and UID (`_UID`) resolution paths.
    let layouts = [
        (0x0000_u64, 0_u32),
        (0x0001_u64, 1_u32),
        (0x0100_u64, 2_u32),
        (0x0101_u64, 3_u32),
    ];
    layouts
        .into_iter()
        .enumerate()
        .map(|(idx, (mpidr, uid))| CpuSlot {
            mpidr,
            uid,
            present: idx < present_count,
            ..CpuSlot::default()
        })
        .collect()
}

fn aml_path(path: &str) -> AmlName {
    AmlName::from_str(path).unwrap()
}

#[test]
fn ged_discovery_decodes_multi_irq_crs_and_trigger_modes() {
    let edge = Arm64Harness::new(default_cpus(2), false, true);
    assert_eq!(edge.ged.events().len(), 2);
    assert_eq!(edge.ged.events()[0].gsiv, GED_CPU_GSIV);
    assert_eq!(edge.ged.events()[0].trigger, GedTrigger::Edge);
    assert_eq!(edge.ged.events()[0].device, aml_path("\\_SB_.GED0"));
    assert_eq!(edge.ged.events()[0].evt_path, aml_path("\\_SB_.GED0._EVT"));
    assert_eq!(edge.ged.events()[1].gsiv, GED_AUX_GSIV);
    assert_eq!(edge.ged.events()[1].trigger, GedTrigger::Edge);

    let level = Arm64Harness::new(default_cpus(2), false, false);
    assert_eq!(level.ged.events()[0].trigger, GedTrigger::Level);
    assert_eq!(level.ged.events()[1].trigger, GedTrigger::Level);
}

/// Cloud Hypervisor model: `ACPI0007` processors with `_UID` and `_STA` (no `_MAT`).
#[test]
fn cloud_hypervisor_uid_hot_add_and_hot_remove_flow() {
    let harness = Arm64Harness::new(default_cpus(2), false, true);
    let mut processors = ProcessorObjects::<GiccProcessorId>::default();

    // Hot-add CPU 2.
    harness.model.machine().plug(2);
    let notifications = harness.fire_ged(GED_CPU_GSIV);
    assert_eq!(
        notifications,
        [Notification {
            object: aml_path("\\_SB_.C002"),
            value: 1,
        }]
    );
    assert_eq!(harness.model.machine().ged_status, 0);
    assert!(!harness.cpu(2).inserting);

    let requests = processors
        .requests(&harness.interpreter, notifications, |id| {
            harness.slot_of(id)
        })
        .unwrap();
    let insert = HotplugRequest {
        processor: ProcessorId::new(2),
        action: HotplugAction::Insert,
    };
    assert_eq!(requests, [insert]);

    processors
        .report(&harness.interpreter, insert, HotplugOutcome::Completed)
        .unwrap();
    assert_eq!(
        (harness.cpu(2).ost_event, harness.cpu(2).ost_status),
        (1, 0)
    );

    // Hot-remove CPU 2.
    harness.model.machine().request_unplug(2);
    let notifications = harness.fire_ged(GED_CPU_GSIV);
    let requests = processors
        .requests(&harness.interpreter, notifications, |id| {
            harness.slot_of(id)
        })
        .unwrap();
    let eject = HotplugRequest {
        processor: ProcessorId::new(2),
        action: HotplugAction::Eject,
    };
    assert_eq!(requests, [eject]);
    assert!(harness.cpu(2).present, "CPU stays present until _EJ0 runs");

    processors
        .eject(&harness.interpreter, ProcessorId::new(2))
        .unwrap();
    assert!(!harness.cpu(2).present, "_EJ0 releases CPU back to VMM");
    processors
        .report(&harness.interpreter, eject, HotplugOutcome::Completed)
        .unwrap();
    assert_eq!(
        (harness.cpu(2).ost_event, harness.cpu(2).ost_status),
        (3, 0)
    );
}

/// QEMU arm64 model: `ACPI0007` processors with `_MAT` carrying GICC MPIDR.
#[test]
fn qemu_mat_gicc_resolves_clustered_mpidr_and_handles_simultaneous_events() {
    let harness = Arm64Harness::new(default_cpus(3), true, false);
    let mut processors = ProcessorObjects::<GiccProcessorId>::default();

    // Simultaneous unplug of CPU 1 and plug of CPU 3 (MPIDR 0x0101).
    harness.model.machine().request_unplug(1);
    harness.model.machine().plug(3);

    let requests = processors
        .requests(&harness.interpreter, harness.fire_ged(GED_CPU_GSIV), |id| {
            harness.slot_of(id)
        })
        .unwrap();
    assert_eq!(
        requests,
        [
            HotplugRequest {
                processor: ProcessorId::new(1),
                action: HotplugAction::Eject,
            },
            HotplugRequest {
                processor: ProcessorId::new(3),
                action: HotplugAction::Insert,
            },
        ]
    );
}

#[test]
fn spurious_device_check_with_sta_absent_raises_no_insert_request() {
    let harness = Arm64Harness::new(default_cpus(2), false, true);
    let mut processors = ProcessorObjects::<GiccProcessorId>::default();

    // Device Check (0x01) arrives for CPU 3 while its `_STA` returns 0x00.
    harness.model.machine().spurious_device_check(3);
    let notifications = harness.fire_ged(GED_CPU_GSIV);
    assert_eq!(notifications.len(), 1);

    let requests = processors
        .requests(&harness.interpreter, notifications, |id| {
            harness.slot_of(id)
        })
        .unwrap();
    assert!(
        requests.is_empty(),
        "spurious Device Check on absent processor must not emit Insert"
    );
}

#[test]
fn bootstrap_eject_without_ej0_and_busy_eject_and_unrecognized_notify_report_ost() {
    let harness = Arm64Harness::new(default_cpus(2), false, true);
    let mut processors = ProcessorObjects::<GiccProcessorId>::default();

    // 1. Eject on C000 (no `_EJ0`) -> refused in firmware via `_OST(3, 0x80)`.
    harness.model.machine().request_unplug(0);
    let requests = processors
        .requests(&harness.interpreter, harness.fire_ged(GED_CPU_GSIV), |id| {
            harness.slot_of(id)
        })
        .unwrap();
    assert!(requests.is_empty());
    assert_eq!(
        (harness.cpu(0).ost_event, harness.cpu(0).ost_status),
        (3, 0x80)
    );

    // 2. Eject on C001 refused as Busy -> `_OST(3, 0x82)` and stays present.
    harness.model.machine().request_unplug(1);
    let requests = processors
        .requests(&harness.interpreter, harness.fire_ged(GED_CPU_GSIV), |id| {
            harness.slot_of(id)
        })
        .unwrap();
    assert_eq!(requests.len(), 1);
    processors
        .report(&harness.interpreter, requests[0], HotplugOutcome::Busy)
        .unwrap();
    assert_eq!(
        (
            harness.cpu(1).ost_event,
            harness.cpu(1).ost_status,
            harness.cpu(1).present,
        ),
        (3, 0x82, true)
    );

    // 3. Processor state-change Notify (0x80..=0x82) is ignored silently.
    harness.model.machine().trigger_custom_notify(1, 0x80);
    let requests = processors
        .requests(&harness.interpreter, harness.fire_ged(GED_CPU_GSIV), |id| {
            harness.slot_of(id)
        })
        .unwrap();
    assert!(requests.is_empty());

    // 4. Unrecognized Notify (0x42) is answered via `_OST(0x42, 0x02)`.
    harness.model.machine().trigger_custom_notify(1, 0x42);
    let requests = processors
        .requests(&harness.interpreter, harness.fire_ged(GED_CPU_GSIV), |id| {
            harness.slot_of(id)
        })
        .unwrap();
    assert!(requests.is_empty());
    assert_eq!(
        (harness.cpu(1).ost_event, harness.cpu(1).ost_status),
        (0x42, 0x02)
    );
}

#[test]
fn non_processor_ged_notify_is_ignored_and_unknown_slot_fails_fast() {
    let harness = Arm64Harness::new(default_cpus(2), false, true);
    let mut processors = ProcessorObjects::<GiccProcessorId>::default();

    // Second GED GSIV fires power-button Notify(\_SB.PWRB, 0x80) -> ignored.
    harness.model.machine().trigger_power_button();
    let notifications = harness.fire_ged(GED_AUX_GSIV);
    assert_eq!(
        notifications,
        [Notification {
            object: aml_path("\\_SB_.PWRB"),
            value: 0x80,
        }]
    );
    let requests = processors
        .requests(&harness.interpreter, notifications, |id| {
            harness.slot_of(id)
        })
        .unwrap();
    assert!(requests.is_empty());

    // Notified processor outside the boot MADT possible set fails fast with its identity.
    harness.model.machine().plug(3);
    let err = processors
        .requests(&harness.interpreter, harness.fire_ged(GED_CPU_GSIV), |_| {
            None
        })
        .unwrap_err();
    assert!(
        matches!(&err, ProcessorError::NoSlot { path, entry }
            if path.to_string() == "\\_SB_.C003" && entry == "Uid(3)"),
        "unexpected error: {err}"
    );
}

#[test]
fn ged_discovery_validates_sta_evt_and_crs_errors() {
    let model = MmHandler(Arc::new(Mutex::new(Arm64Machine::new(Vec::new()))));
    let fadt = hw_reduced_fadt();

    let eval_ged = |sb_body: &[u8]| {
        let dsdt = wrap_dsdt(&aml_scope("\\_SB", sb_body));
        let interp = interpreter(&fadt, dsdt[8], NotifyRecorder::new(model.clone())).unwrap();
        load_definition_block(&interp, &dsdt, 0).unwrap();
        GedDevices::discover(&interp)
    };

    // 1. Disabled GED (`_STA == 0`) is skipped cleanly.
    let mut disabled = Vec::new();
    disabled.extend_from_slice(&aml_name("_HID", &aml_string("ACPI0013")));
    disabled.extend_from_slice(&aml_name("_STA", &aml_int(0)));
    let found = eval_ged(&aml_device("GED0", &disabled)).unwrap();
    assert!(found.is_empty());

    // 2. GED without `_EVT` fails with `MissingEvt`.
    let mut no_evt = Vec::new();
    no_evt.extend_from_slice(&aml_name("_HID", &aml_string("ACPI0013")));
    no_evt.extend_from_slice(&aml_name(
        "_CRS",
        &resource_template(&[extended_interrupt_descriptor(&[41], true)]),
    ));
    assert!(matches!(
        eval_ged(&aml_device("GED0", &no_evt)),
        Err(GedError::MissingEvt { .. })
    ));

    // 3. GED whose `_CRS` declares no interrupt fails with `MissingInterrupts`.
    let mut no_irq = Vec::new();
    no_irq.extend_from_slice(&aml_name("_HID", &aml_string("ACPI0013")));
    no_irq.extend_from_slice(&aml_name("_CRS", &resource_template(&[])));
    no_irq.extend_from_slice(&aml_method("_EVT", 1, &[]));
    assert!(matches!(
        eval_ged(&aml_device("GED0", &no_irq)),
        Err(GedError::MissingInterrupts { .. })
    ));

    // 4. Two GED devices declaring the same GSIV fail with `DuplicateInterrupt`.
    let mut one_ged = Vec::new();
    one_ged.extend_from_slice(&aml_name("_HID", &aml_string("ACPI0013")));
    one_ged.extend_from_slice(&aml_name(
        "_CRS",
        &resource_template(&[extended_interrupt_descriptor(&[41], true)]),
    ));
    one_ged.extend_from_slice(&aml_method("_EVT", 1, &[]));
    let mut dup = aml_device("GED0", &one_ged);
    dup.extend_from_slice(&aml_device("GED1", &one_ged));
    assert!(matches!(
        eval_ged(&dup),
        Err(GedError::DuplicateInterrupt { gsiv: 41, .. })
    ));

    // 5. Running an unknown GSIV fails with `UnknownInterrupt`.
    let valid = eval_ged(&aml_device("GED0", &one_ged)).unwrap();
    let dsdt = wrap_dsdt(&aml_scope("\\_SB", &aml_device("GED0", &one_ged)));
    let interp = interpreter(&fadt, dsdt[8], NotifyRecorder::new(model)).unwrap();
    load_definition_block(&interp, &dsdt, 0).unwrap();
    assert!(matches!(
        valid.run(99, &interp),
        Err(GedError::UnknownInterrupt { gsiv: 99 })
    ));
}

#[test]
fn gicc_mat_decodes_mpidr_affinity_and_uid_across_revisions() {
    // 82-byte ACPI 6.3+ GICC with non-affinity upper MPIDR bit 31 set.
    let gicc82 = gicc_mat_structure(7, 0x8000_0001_0000_0203, 1);
    assert_eq!(
        decode_mat::<GiccProcessorId>(&gicc82),
        Some(GiccProcessorId::Madt {
            mpidr: 0x0000_0001_0000_0203,
            uid: 7,
        })
    );

    // 76-byte ACPI 5.0 GICC preceded by a non-processor GICD entry (type 0x0c).
    let mut gicd = vec![0_u8; 24];
    gicd[0] = 0x0c;
    gicd[1] = 24;
    let mut gicc76 = gicc_mat_structure(2, 0x0100, 1);
    gicc76.truncate(76);
    gicc76[1] = 76;
    let mut combined = gicd;
    combined.extend_from_slice(&gicc76);
    assert_eq!(
        decode_mat::<GiccProcessorId>(&combined),
        Some(GiccProcessorId::Madt {
            mpidr: 0x0100,
            uid: 2,
        })
    );

    // Truncated structure is rejected.
    let mut short = vec![0_u8; 40];
    short[0] = 0x0b;
    short[1] = 40;
    assert_eq!(GiccProcessorId::decode(&short), None);
}
