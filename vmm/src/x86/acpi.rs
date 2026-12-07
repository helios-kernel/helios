//! Minimal x86-64 ACPI 6.x tables (RSDP, XSDT, FADT, MADT, DSDT) and
//! ACPI Power Management / PM Timer / Reset PIO device.

use helios_api::hv::{GuestMemory, GuestPhysAddr, IoAccess, PioDevice, PioRange};

use crate::boot::{VIRTIO_MMIO_STRIDE, VirtioSlot};
use crate::error::{Error, Result};

/// Guest physical addresses of the ACPI tables inside the reserved BIOS hole.
pub const ACPI_RSDP_ADDR: GuestPhysAddr = GuestPhysAddr::new(0x000e_0000);
const ACPI_XSDT_ADDR: GuestPhysAddr = GuestPhysAddr::new(0x000e_0100);
const ACPI_FADT_ADDR: GuestPhysAddr = GuestPhysAddr::new(0x000e_0200);
const ACPI_MADT_ADDR: GuestPhysAddr = GuestPhysAddr::new(0x000e_0400);
const ACPI_DSDT_ADDR: GuestPhysAddr = GuestPhysAddr::new(0x000e_2000);

/// Base I/O port for ACPI PM registers (`PM1a_EVT`, `PM1a_CNT`, `PM_TMR`, `RESET`).
pub const ACPI_PM_PORT_BASE: u16 = 0x0600;
pub const ACPI_PM_PORT_COUNT: u16 = 0x0010;
const PM1A_EVT_PORT: u16 = ACPI_PM_PORT_BASE;
const PM1A_CNT_PORT: u16 = ACPI_PM_PORT_BASE + 0x04;
const PM_TMR_PORT: u16 = ACPI_PM_PORT_BASE + 0x08;
const RESET_PORT: u16 = ACPI_PM_PORT_BASE + 0x0c;

/// ACPI SCI interrupt line (unused, left unasserted).
pub const ACPI_SCI_GSI: u16 = 9;
/// Value written to `RESET_PORT` by Linux `acpi_reboot`.
const ACPI_RESET_VALUE: u8 = 0x01;
/// `PM1a_CNT.SCI_EN` bit (ACPI §4.8.3.2.1): set at reset because `SMI_CMD == 0`
/// means hardware is already in ACPI mode so ACPICA registers `\_S5` poweroff.
const PM1_CNT_SCI_EN: u16 = 1 << 0;
/// `PM1a_CNT.SLP_EN` bit (ACPI §4.8.3.2.1).
const PM1_CNT_SLP_EN: u64 = 1 << 13;
/// Architectural ACPI PM Timer tick rate (3.579545 MHz).
const ACPI_PM_TIMER_HZ: u128 = 3_579_545;

const LAPIC_PHYS_ADDR: u32 = 0xfee0_0000;
const IOAPIC_PHYS_ADDR: u32 = 0xfec0_0000;
const IOAPIC_ID: u8 = 0xfe;

fn acpi_checksum(bytes: &[u8]) -> u8 {
    let sum = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    0u8.wrapping_sub(sum)
}

fn build_sdt_header(sig: &[u8; 4], revision: u8, total_len: usize) -> [u8; 36] {
    let mut hdr = [0u8; 36];
    hdr[0..4].copy_from_slice(sig);
    hdr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    hdr[8] = revision;
    hdr[10..16].copy_from_slice(b"HELIOS");
    hdr[16..24].copy_from_slice(b"HELIOSVM");
    hdr[24..28].copy_from_slice(&1u32.to_le_bytes()); // OEM revision
    hdr[28..32].copy_from_slice(b"HLOS");
    hdr[32..36].copy_from_slice(&1u32.to_le_bytes()); // Creator revision
    hdr
}

fn finalize_sdt(mut table: Vec<u8>) -> Vec<u8> {
    let len = table.len() as u32;
    table[4..8].copy_from_slice(&len.to_le_bytes());
    table[9] = 0;
    table[9] = acpi_checksum(&table);
    table
}

/// Writes an ACPI 12-byte Generic Address Structure for an I/O port register.
fn write_io_gas(dst: &mut [u8], bit_width: u8, access_size: u8, port: u16) {
    dst[0] = 1; // SystemIO
    dst[1] = bit_width;
    dst[2] = 0; // bit offset
    dst[3] = access_size;
    dst[4..12].copy_from_slice(&u64::from(port).to_le_bytes());
}

fn build_rsdp(xsdt: GuestPhysAddr) -> [u8; 36] {
    let mut rsdp = [0u8; 36];
    rsdp[0..8].copy_from_slice(b"RSD PTR ");
    rsdp[9..15].copy_from_slice(b"HELIOS");
    rsdp[15] = 2; // ACPI 2.0+
    rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
    rsdp[24..32].copy_from_slice(&xsdt.raw().to_le_bytes());
    rsdp[8] = acpi_checksum(&rsdp[..20]);
    rsdp[32] = acpi_checksum(&rsdp);
    rsdp
}

fn build_xsdt(entries: &[GuestPhysAddr]) -> Vec<u8> {
    let mut table = Vec::with_capacity(36 + entries.len() * 8);
    table.extend_from_slice(&build_sdt_header(b"XSDT", 1, 36 + entries.len() * 8));
    for addr in entries {
        table.extend_from_slice(&addr.raw().to_le_bytes());
    }
    finalize_sdt(table)
}

fn build_fadt(dsdt: GuestPhysAddr) -> Vec<u8> {
    const FADT_LEN: usize = 276;
    let mut fadt = vec![0u8; FADT_LEN];
    fadt[0..36].copy_from_slice(&build_sdt_header(b"FACP", 6, FADT_LEN));

    fadt[40..44].copy_from_slice(&(dsdt.raw() as u32).to_le_bytes());
    fadt[46..48].copy_from_slice(&ACPI_SCI_GSI.to_le_bytes());
    fadt[56..60].copy_from_slice(&u32::from(PM1A_EVT_PORT).to_le_bytes());
    fadt[64..68].copy_from_slice(&u32::from(PM1A_CNT_PORT).to_le_bytes());
    fadt[76..80].copy_from_slice(&u32::from(PM_TMR_PORT).to_le_bytes());
    fadt[88] = 4; // PM1_EVT_LEN
    fadt[89] = 2; // PM1_CNT_LEN
    fadt[91] = 4; // PM_TMR_LEN
    // FADT Flags: WBINVD | PROC_C1 | PWR_BUTTON | SLP_BUTTON | FIX_RTC | TMR_VAL_EXT | RESET_REG_SUP
    let flags: u32 = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 8) | (1 << 10);
    fadt[112..116].copy_from_slice(&flags.to_le_bytes());
    write_io_gas(&mut fadt[116..128], 8, 1, RESET_PORT);
    fadt[128] = ACPI_RESET_VALUE;
    fadt[140..148].copy_from_slice(&dsdt.raw().to_le_bytes()); // X_DSDT
    write_io_gas(&mut fadt[148..160], 32, 2, PM1A_EVT_PORT); // X_PM1a_EVT_BLK
    write_io_gas(&mut fadt[172..184], 16, 2, PM1A_CNT_PORT); // X_PM1a_CNT_BLK
    write_io_gas(&mut fadt[208..220], 32, 3, PM_TMR_PORT); // X_PM_TMR_BLK

    finalize_sdt(fadt)
}

fn build_madt(cpus: u32) -> Vec<u8> {
    let mut table = Vec::with_capacity(44 + (cpus as usize) * 8 + 12);
    table.extend_from_slice(&build_sdt_header(b"APIC", 4, 0));
    table.extend_from_slice(&LAPIC_PHYS_ADDR.to_le_bytes());
    // Flags = 0 (no legacy dual-8259 PC-AT PIC).
    table.extend_from_slice(&0u32.to_le_bytes());

    for id in 0..cpus {
        let apic_id = id as u8;
        // Type 0: Processor Local APIC (length 8, flags = 1 Enabled).
        table.extend_from_slice(&[0, 8, apic_id, apic_id, 1, 0, 0, 0]);
    }
    // Type 1: I/O APIC (length 12, GSI base 0).
    table.extend_from_slice(&[1, 12, IOAPIC_ID, 0]);
    table.extend_from_slice(&IOAPIC_PHYS_ADDR.to_le_bytes());
    table.extend_from_slice(&0u32.to_le_bytes());

    finalize_sdt(table)
}

/// Encodes an AML `PkgLength` (ACPI §20.2.4) covering `body_len` bytes plus the
/// length of the `PkgLength` field itself.
fn append_pkg_length(out: &mut Vec<u8>, body_len: usize) {
    if body_len < 0x3f {
        out.push((body_len + 1) as u8);
    } else if body_len + 2 <= 0x0fff {
        let total = body_len + 2;
        out.push(0x40 | ((total & 0x0f) as u8));
        out.push(((total >> 4) & 0xff) as u8);
    } else {
        let total = body_len + 3;
        out.push(0x80 | ((total & 0x0f) as u8));
        out.push(((total >> 4) & 0xff) as u8);
        out.push(((total >> 12) & 0xff) as u8);
    }
}

fn append_aml_int(out: &mut Vec<u8>, value: u32) {
    match value {
        0 => out.push(0x00),
        1 => out.push(0x01),
        2..=0xff => {
            out.push(0x0a);
            out.push(value as u8);
        }
        0x100..=0xffff => {
            out.push(0x0b);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        _ => {
            out.push(0x0c);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn append_aml_buffer(out: &mut Vec<u8>, data: &[u8]) {
    let mut inner = Vec::with_capacity(data.len() + 5);
    append_aml_int(&mut inner, data.len() as u32);
    inner.extend_from_slice(data);
    out.push(0x11); // BufferOp
    append_pkg_length(out, inner.len());
    out.extend_from_slice(&inner);
}

fn build_com1_device_aml() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"COM1");
    // Name (_HID, EisaId("PNP0501")) -> 0x0105d041
    body.push(0x08);
    body.extend_from_slice(b"_HID");
    body.push(0x0c);
    body.extend_from_slice(&0x0105_d041u32.to_le_bytes());
    // Name (_UID, 0)
    body.push(0x08);
    body.extend_from_slice(b"_UID");
    body.push(0x00);
    // Name (_CRS, ResourceTemplate { IO(0x3f8, 8), Interrupt(Edge, ActiveHigh) { 4 } })
    let mut crs = Vec::new();
    crs.extend_from_slice(&[0x47, 0x01, 0xf8, 0x03, 0xf8, 0x03, 0x01, 0x08]);
    crs.extend_from_slice(&[0x89, 0x06, 0x00, 0x03, 0x01]);
    crs.extend_from_slice(&4u32.to_le_bytes());
    crs.extend_from_slice(&[0x79, 0x00]); // EndTag
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    append_aml_buffer(&mut body, &crs);

    let mut dev = Vec::with_capacity(body.len() + 6);
    dev.extend_from_slice(&[0x5b, 0x82]); // DeviceOp
    append_pkg_length(&mut dev, body.len());
    dev.extend_from_slice(&body);
    dev
}

fn build_virtio_mmio_device_aml(index: usize, slot: VirtioSlot) -> Vec<u8> {
    let mut body = Vec::new();
    let name = format!("V{index:03X}");
    body.extend_from_slice(&name.as_bytes()[..4]);
    // Name (_HID, "LNRO0005")
    body.push(0x08);
    body.extend_from_slice(b"_HID");
    body.push(0x0d);
    body.extend_from_slice(b"LNRO0005\0");
    // Name (_UID, index)
    body.push(0x08);
    body.extend_from_slice(b"_UID");
    append_aml_int(&mut body, index as u32);
    // Name (_CRS, ResourceTemplate { Memory32Fixed(RW, base, 0x1000), Interrupt(Level, ActiveHigh) { gsi } })
    let mut crs = Vec::new();
    crs.extend_from_slice(&[0x86, 0x09, 0x00, 0x01]);
    crs.extend_from_slice(&(slot.base.raw() as u32).to_le_bytes());
    crs.extend_from_slice(&(VIRTIO_MMIO_STRIDE as u32).to_le_bytes());
    // Extended Interrupt Descriptor: Consumer (bit 0), Level-Triggered (bit 1=0), Active-High (bit 2=0).
    crs.extend_from_slice(&[0x89, 0x06, 0x00, 0x01, 0x01]);
    crs.extend_from_slice(&slot.irq.to_le_bytes());
    crs.extend_from_slice(&[0x79, 0x00]); // EndTag
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    append_aml_buffer(&mut body, &crs);

    let mut dev = Vec::with_capacity(body.len() + 6);
    dev.extend_from_slice(&[0x5b, 0x82]); // DeviceOp
    append_pkg_length(&mut dev, body.len());
    dev.extend_from_slice(&body);
    dev
}

fn build_dsdt(virtio_slots: &[VirtioSlot]) -> Vec<u8> {
    let mut aml = Vec::new();
    // Name (\_S5_, Package (4) { 5, 5, 0, 0 }) for clean ACPI S5 poweroff.
    aml.extend_from_slice(&[
        0x08, b'_', b'S', b'5', b'_', 0x12, 0x08, 0x04, 0x0a, 0x05, 0x0a, 0x05, 0x00, 0x00,
    ]);

    let mut sb_body = Vec::new();
    sb_body.extend_from_slice(b"_SB_");
    sb_body.extend_from_slice(&build_com1_device_aml());
    for (index, &slot) in virtio_slots.iter().enumerate() {
        sb_body.extend_from_slice(&build_virtio_mmio_device_aml(index, slot));
    }
    aml.push(0x10); // ScopeOp
    append_pkg_length(&mut aml, sb_body.len());
    aml.extend_from_slice(&sb_body);

    let mut table = Vec::with_capacity(36 + aml.len());
    table.extend_from_slice(&build_sdt_header(b"DSDT", 2, 36 + aml.len()));
    table.extend_from_slice(&aml);
    finalize_sdt(table)
}

/// Builds and publishes RSDP, XSDT, FADT, MADT, and DSDT into guest RAM.
pub fn write_tables(
    memory: &impl GuestMemory,
    cpus: u32,
    virtio_slots: &[VirtioSlot],
) -> Result<()> {
    let rsdp = build_rsdp(ACPI_XSDT_ADDR);
    let xsdt = build_xsdt(&[ACPI_FADT_ADDR, ACPI_MADT_ADDR]);
    let fadt = build_fadt(ACPI_DSDT_ADDR);
    let madt = build_madt(cpus);
    let dsdt = build_dsdt(virtio_slots);

    if ACPI_MADT_ADDR.raw() + madt.len() as u64 > ACPI_DSDT_ADDR.raw() {
        return Err(Error::Config("ACPI MADT exceeds reserved table window"));
    }
    if ACPI_DSDT_ADDR.raw() + dsdt.len() as u64 > 0x0010_0000 {
        return Err(Error::Config("ACPI DSDT exceeds BIOS ROM window"));
    }

    memory.write_slice(ACPI_RSDP_ADDR, &rsdp)?;
    memory.write_slice(ACPI_XSDT_ADDR, &xsdt)?;
    memory.write_slice(ACPI_FADT_ADDR, &fadt)?;
    memory.write_slice(ACPI_MADT_ADDR, &madt)?;
    memory.write_slice(ACPI_DSDT_ADDR, &dsdt)?;
    memory.publish(ACPI_RSDP_ADDR, 0x2_0000)?;
    Ok(())
}

/// ACPI Power Management, 32-bit PM Timer, and Reset PIO device (`0x600..0x610`).
pub struct AcpiPm {
    range: PioRange,
    pm1_en: u16,
    pm1_cnt: u16,
    shutdown_requested: bool,
}

impl Default for AcpiPm {
    fn default() -> Self {
        Self::new()
    }
}

impl AcpiPm {
    pub fn new() -> Self {
        Self {
            range: PioRange::new(ACPI_PM_PORT_BASE, ACPI_PM_PORT_COUNT)
                .expect("ACPI PM PIO range is valid"),
            pm1_en: 0,
            pm1_cnt: PM1_CNT_SCI_EN,
            shutdown_requested: false,
        }
    }

    pub const fn shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }

    pub fn request_shutdown(&mut self) {
        self.shutdown_requested = true;
    }

    fn pm_timer_ticks(now_ns: u64) -> u32 {
        ((u128::from(now_ns) * ACPI_PM_TIMER_HZ) / 1_000_000_000) as u32
    }
}

impl PioDevice<u64> for AcpiPm {
    type Error = Error;

    fn range(&self) -> PioRange {
        self.range
    }

    fn access(&mut self, offset: u16, access: IoAccess, now_ns: &u64) -> Result<u64> {
        let value = match (offset, access) {
            (0x00, IoAccess::Read(_)) => 0,
            (0x02, IoAccess::Read(_)) => u64::from(self.pm1_en),
            (0x02, IoAccess::Write(write)) => {
                self.pm1_en = write.value as u16;
                0
            }
            (0x04, IoAccess::Read(_)) => u64::from(self.pm1_cnt),
            (0x04, IoAccess::Write(write)) => {
                self.pm1_cnt = write.value as u16;
                if write.value & PM1_CNT_SLP_EN != 0 {
                    self.shutdown_requested = true;
                }
                0
            }
            (0x08, IoAccess::Read(_)) => u64::from(Self::pm_timer_ticks(*now_ns)),
            (0x0c, IoAccess::Write(write)) => {
                if (write.value as u8) == ACPI_RESET_VALUE {
                    self.shutdown_requested = true;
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
    fn acpi_tables_have_valid_checksums_and_pm_device_handles_s5_and_timer() {
        let rsdp = build_rsdp(ACPI_XSDT_ADDR);
        assert_eq!(&rsdp[0..8], b"RSD PTR ");
        assert_eq!(rsdp[..20].iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
        assert_eq!(rsdp.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);

        let xsdt = build_xsdt(&[ACPI_FADT_ADDR, ACPI_MADT_ADDR]);
        assert_eq!(xsdt.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);

        let fadt = build_fadt(ACPI_DSDT_ADDR);
        assert_eq!(fadt.len(), 276);
        assert_eq!(fadt.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);

        let madt = build_madt(4);
        assert_eq!(madt.len(), 44 + 4 * 8 + 12);
        assert_eq!(madt.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);

        let slots = [
            VirtioSlot {
                base: GuestPhysAddr::new(0xd000_0000),
                irq: 5,
            },
            VirtioSlot {
                base: GuestPhysAddr::new(0xd000_1000),
                irq: 6,
            },
        ];
        let dsdt = build_dsdt(&slots);
        assert_eq!(dsdt.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
        assert!(dsdt.windows(8).any(|w| w == b"LNRO0005"));
        assert!(dsdt.windows(4).any(|w| w == b"_S5_"));

        let mut pm = AcpiPm::new();
        assert!(!pm.shutdown_requested());
        // With SMI_CMD == 0, PM1a_CNT exposes SCI_EN (bit 0) at reset so ACPICA
        // enters ACPI mode and enables \_S5 power-off without an SMI handshake.
        assert_eq!(
            pm.access(0x04, IoAccess::Read(IoWidth::Word), &0).unwrap(),
            1
        );
        let t0 = pm
            .access(0x08, IoAccess::Read(IoWidth::Dword), &1_000_000_000)
            .unwrap();
        assert_eq!(t0, 3_579_545);
        pm.access(
            0x04,
            IoAccess::Write(IoWrite {
                width: IoWidth::Word,
                value: 0x3400,
            }),
            &0,
        )
        .unwrap();
        assert!(pm.shutdown_requested());
    }
}
