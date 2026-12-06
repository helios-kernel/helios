//! One AML namespace built from the DSDT and every SSDT.
//!
//! Concurrency contract: an [`Interpreter`] has one thread of control.
//! Its handler's mutexes are the backend's, and the backends this tree
//! has evaluate methods from one processor only; nothing here adds
//! exclusion of its own.

use core::str::FromStr;

use acpi::aml::namespace::AmlName;
use acpi::aml::op_region::{OpRegion, RegionHandler};
use acpi::aml::{AmlError, BaseInterpreter};
use acpi::registers::FixedRegisters;
use acpi::sdt::fadt::Fadt;
use acpi::sdt::{SdtHeader, Signature};
use acpi::{AcpiError, AcpiTables, AmlTable, Handler, PhysicalMapping};
use alloc::sync::Arc;

/// The region handler type of the interpreters this tree builds.
///
/// No backend installs an operation-region handler: the interpreter
/// serves system-memory, system-I/O and PCI-configuration regions itself,
/// through its [`Handler`]. The type has no values, which keeps the
/// interpreter free of the
/// `dyn RegionHandler` the `acpi` crate's own `Interpreter` alias imposes.
pub enum NoRegionHandler {}

impl RegionHandler for NoRegionHandler {
    fn read_u8(&self, _region: &OpRegion) -> Result<u8, AmlError> {
        match *self {}
    }

    fn read_u16(&self, _region: &OpRegion) -> Result<u16, AmlError> {
        match *self {}
    }

    fn read_u32(&self, _region: &OpRegion) -> Result<u32, AmlError> {
        match *self {}
    }

    fn read_u64(&self, _region: &OpRegion) -> Result<u64, AmlError> {
        match *self {}
    }

    fn write_u8(&self, _region: &OpRegion, _value: u8) -> Result<(), AmlError> {
        match *self {}
    }

    fn write_u16(&self, _region: &OpRegion, _value: u16) -> Result<(), AmlError> {
        match *self {}
    }

    fn write_u32(&self, _region: &OpRegion, _value: u32) -> Result<(), AmlError> {
        match *self {}
    }

    fn write_u64(&self, _region: &OpRegion, _value: u64) -> Result<(), AmlError> {
        match *self {}
    }
}

/// The AML interpreter, over the handler `H`.
pub type Interpreter<H> = BaseInterpreter<H, NoRegionHandler>;

/// Why the namespace could not be built.
#[derive(Debug, thiserror::Error)]
pub enum NamespaceError {
    #[error("the ACPI tables carry no FADT")]
    MissingFadt,
    #[error("the FADT's fixed register blocks cannot be used: {0:?}")]
    FixedRegisters(AcpiError),
    #[error("the ACPI tables carry no DSDT: {0:?}")]
    MissingDsdt(AcpiError),
    #[error(
        "AML table at {address:#x} is {table_bytes} bytes, shorter than its {header_bytes}-byte header"
    )]
    Truncated {
        address: usize,
        table_bytes: usize,
        header_bytes: usize,
    },
    #[error(
        "AML table at {address:#x} header declares {declared_bytes} bytes, \
         but {actual_bytes} bytes were mapped"
    )]
    LengthMismatch {
        address: usize,
        declared_bytes: usize,
        actual_bytes: usize,
    },
    #[error("AML table at {address:#x} has invalid signature {found:?} (expected {expected})")]
    InvalidSignature {
        address: usize,
        expected: &'static str,
        found: [u8; 4],
    },
    #[error("AML table at {address:#x} failed ACPI checksum verification (sum={checksum:#04x})")]
    InvalidChecksum { address: usize, checksum: u8 },
    #[error("loading the AML table at {address:#x} failed: {error:?}")]
    Load { address: usize, error: AmlError },
}

/// An empty namespace whose fixed registers are the FADT's, for tables of
/// the DSDT's `revision` (which fixes the integer width).
pub fn interpreter<H: Handler>(
    fadt: &Fadt,
    revision: u8,
    handler: H,
) -> Result<Interpreter<H>, NamespaceError> {
    // The constructor takes its register block as an `Arc`.
    let registers = Arc::new(
        FixedRegisters::new(fadt, handler.clone()).map_err(NamespaceError::FixedRegisters)?,
    );
    Ok(Interpreter::new(handler, revision, registers, None))
}

/// Validates an ACPI AML definition block (`DSDT` or `SSDT`) and returns the
/// AML bytecode slice past its 36-byte [`SdtHeader`].
///
/// Checks that:
/// - `table` is at least `size_of::<SdtHeader>()` bytes long;
/// - the 4-byte signature matches `expected` when specified, or is `DSDT` or
///   `SSDT` otherwise;
/// - the header's little-endian `length` field is at least
///   `size_of::<SdtHeader>()` and matches `table.len()`;
/// - the ACPI byte checksum over all `table.len()` bytes sums to zero modulo
///   256 (ACPI 6.5 §5.2.6).
pub fn validate_definition_block(
    table: &[u8],
    expected: Option<Signature>,
    address: usize,
) -> Result<&[u8], NamespaceError> {
    let header_bytes = core::mem::size_of::<SdtHeader>();
    if table.len() < header_bytes {
        return Err(NamespaceError::Truncated {
            address,
            table_bytes: table.len(),
            header_bytes,
        });
    }
    let found = [table[0], table[1], table[2], table[3]];
    let (valid_signature, expected_label) = match expected {
        Some(sig) if sig == Signature::DSDT => (found == *b"DSDT", "DSDT"),
        Some(sig) if sig == Signature::SSDT => (found == *b"SSDT", "SSDT"),
        Some(_) => (false, "AML definition block"),
        None => (found == *b"DSDT" || found == *b"SSDT", "DSDT or SSDT"),
    };
    if !valid_signature {
        return Err(NamespaceError::InvalidSignature {
            address,
            expected: expected_label,
            found,
        });
    }
    let declared_bytes = u32::from_le_bytes([table[4], table[5], table[6], table[7]]) as usize;
    if declared_bytes < header_bytes {
        return Err(NamespaceError::Truncated {
            address,
            table_bytes: declared_bytes,
            header_bytes,
        });
    }
    if declared_bytes != table.len() {
        return Err(NamespaceError::LengthMismatch {
            address,
            declared_bytes,
            actual_bytes: table.len(),
        });
    }
    let checksum = table.iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte));
    if checksum != 0 {
        return Err(NamespaceError::InvalidChecksum { address, checksum });
    }
    Ok(&table[header_bytes..])
}

/// Loads one definition block, `table` being the whole table, header
/// included; `address` names it in an error.
pub fn load_definition_block<H: Handler>(
    interpreter: &Interpreter<H>,
    table: &[u8],
    address: usize,
) -> Result<(), NamespaceError> {
    let stream = validate_definition_block(table, None, address)?;
    interpreter
        .load_table(stream)
        .map_err(|error| NamespaceError::Load { address, error })
}

/// Loads the DSDT and every SSDT `tables` lists into a fresh namespace
/// interpreted through `handler`.
pub fn load_namespace<T: Handler, H: Handler>(
    tables: &AcpiTables<T>,
    handler: &H,
) -> Result<Interpreter<H>, NamespaceError> {
    let fadt = tables
        .find_table::<Fadt>()
        .ok_or(NamespaceError::MissingFadt)?;
    let dsdt = tables.dsdt().map_err(NamespaceError::MissingDsdt)?;
    let interpreter = interpreter(&fadt, dsdt.revision, handler.clone())?;
    load_table(&interpreter, handler, dsdt, Signature::DSDT)?;
    for ssdt in tables.ssdts() {
        load_table(&interpreter, handler, ssdt, Signature::SSDT)?;
    }
    Ok(interpreter)
}

fn load_table<H: Handler>(
    interpreter: &Interpreter<H>,
    handler: &H,
    table: AmlTable,
    expected: Signature,
) -> Result<(), NamespaceError> {
    let header_bytes = core::mem::size_of::<SdtHeader>();
    let length = table.length as usize;
    if length < header_bytes {
        return Err(NamespaceError::Truncated {
            address: table.phys_address,
            table_bytes: length,
            header_bytes,
        });
    }
    // SAFETY: `table.phys_address` comes from the FADT (`dsdt`) or RSDT/XSDT
    // (`ssdts`). `acpi`'s `dsdt()`/`ssdts()` copy `header.length` without
    // validating the length, signature, or checksum, so `length >= header_bytes`
    // is enforced above before mapping, and `validate_definition_block` verifies
    // the signature, header length, and ACPI checksum before any AML bytes are
    // handed to the interpreter.
    let mapping =
        unsafe { PhysicalMapping::<_, u8>::new(table.phys_address, length, handler.clone()) };
    // SAFETY: `mapping` is live and points to the mapped ACPI table bytes.
    let ptr = unsafe { mapping.as_ptr() };
    // SAFETY: the mapping covers `length` readable bytes and outlives `bytes`.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, length) };
    let stream = validate_definition_block(bytes, Some(expected), table.phys_address)?;
    interpreter
        .load_table(stream)
        .map_err(|error| NamespaceError::Load {
            address: table.phys_address,
            error,
        })
}

/// `scope.segment`, for a single name segment.
pub fn child(scope: &AmlName, segment: &str) -> Result<AmlName, AmlError> {
    AmlName::from_str(segment)?.resolve(scope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn build_aml_table(signature: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = core::mem::size_of::<SdtHeader>() + payload.len();
        let mut table = vec![0_u8; total];
        table[0..4].copy_from_slice(&signature);
        table[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        table[8] = 2; // ACPI 2.0+ revision
        table[core::mem::size_of::<SdtHeader>()..].copy_from_slice(payload);
        let sum = table.iter().fold(0_u8, |acc, &byte| acc.wrapping_add(byte));
        table[9] = 0_u8.wrapping_sub(sum);
        table
    }

    #[test]
    fn valid_dsdt_and_ssdt_pass_validation() {
        let payload = [0x10_u8, 0x20, 0x30];
        let dsdt = build_aml_table(*b"DSDT", &payload);
        let ssdt = build_aml_table(*b"SSDT", &payload);

        assert_eq!(
            validate_definition_block(&dsdt, Some(Signature::DSDT), 0x1000).unwrap(),
            &payload
        );
        assert_eq!(
            validate_definition_block(&ssdt, Some(Signature::SSDT), 0x2000).unwrap(),
            &payload
        );
        assert_eq!(
            validate_definition_block(&dsdt, None, 0x1000).unwrap(),
            &payload
        );
        assert_eq!(
            validate_definition_block(&ssdt, None, 0x2000).unwrap(),
            &payload
        );
    }

    #[test]
    fn table_shorter_than_header_is_rejected_without_underflow() {
        let short = [0_u8; 12];
        let err = validate_definition_block(&short, Some(Signature::DSDT), 0x4000).unwrap_err();
        assert!(matches!(
            err,
            NamespaceError::Truncated {
                address: 0x4000,
                table_bytes: 12,
                header_bytes: 36,
            }
        ));
    }

    #[test]
    fn header_length_below_header_size_is_rejected() {
        let mut table = build_aml_table(*b"DSDT", &[0x01, 0x02]);
        table[4..8].copy_from_slice(&20_u32.to_le_bytes());
        let err = validate_definition_block(&table, Some(Signature::DSDT), 0x5000).unwrap_err();
        assert!(matches!(
            err,
            NamespaceError::Truncated {
                address: 0x5000,
                table_bytes: 20,
                header_bytes: 36,
            }
        ));
    }

    #[test]
    fn header_length_mismatch_is_rejected() {
        let mut table = build_aml_table(*b"DSDT", &[0x01, 0x02]);
        let wrong_len = (table.len() as u32) + 4;
        table[4..8].copy_from_slice(&wrong_len.to_le_bytes());
        let err = validate_definition_block(&table, Some(Signature::DSDT), 0x6000).unwrap_err();
        assert!(matches!(
            err,
            NamespaceError::LengthMismatch {
                address: 0x6000,
                declared_bytes: 42,
                actual_bytes: 38,
            }
        ));
    }

    #[test]
    fn wrong_signature_is_rejected() {
        let facp = build_aml_table(*b"FACP", &[0x00]);
        let err = validate_definition_block(&facp, None, 0x7000).unwrap_err();
        assert!(matches!(
            err,
            NamespaceError::InvalidSignature {
                address: 0x7000,
                expected: "DSDT or SSDT",
                found,
            } if found == *b"FACP"
        ));

        let ssdt = build_aml_table(*b"SSDT", &[0x00]);
        let err = validate_definition_block(&ssdt, Some(Signature::DSDT), 0x8000).unwrap_err();
        assert!(matches!(
            err,
            NamespaceError::InvalidSignature {
                address: 0x8000,
                expected: "DSDT",
                found,
            } if found == *b"SSDT"
        ));
    }

    #[test]
    fn bad_checksum_is_rejected() {
        let mut table = build_aml_table(*b"SSDT", &[0xde, 0xad, 0xbe, 0xef]);
        table[9] = table[9].wrapping_add(1);
        let err = validate_definition_block(&table, Some(Signature::SSDT), 0x9000).unwrap_err();
        assert!(matches!(
            err,
            NamespaceError::InvalidChecksum {
                address: 0x9000,
                checksum: 1,
            }
        ));
    }

    #[derive(Clone)]
    struct TestMemoryHandler;

    impl Handler for TestMemoryHandler {
        unsafe fn map_physical_region<T>(
            &self,
            physical_address: usize,
            size: usize,
        ) -> acpi::RawPhysicalMapping<T> {
            let start = core::ptr::NonNull::new(physical_address as *mut T)
                .expect("test table has non-null address");
            // SAFETY: the physical address is an owned test buffer kept alive
            // for the duration of the test, mapped 1:1.
            unsafe { acpi::RawPhysicalMapping::new(physical_address, start, size, size) }
        }

        unsafe fn unmap_physical_region<T>(&self, _region: acpi::RawPhysicalMapping<T>) {}

        fn read_u8(&self, _address: usize) -> u8 {
            unreachable!()
        }
        fn read_u16(&self, _address: usize) -> u16 {
            unreachable!()
        }
        fn read_u32(&self, _address: usize) -> u32 {
            unreachable!()
        }
        fn read_u64(&self, _address: usize) -> u64 {
            unreachable!()
        }
        fn write_u8(&self, _address: usize, _value: u8) {
            unreachable!()
        }
        fn write_u16(&self, _address: usize, _value: u16) {
            unreachable!()
        }
        fn write_u32(&self, _address: usize, _value: u32) {
            unreachable!()
        }
        fn write_u64(&self, _address: usize, _value: u64) {
            unreachable!()
        }
        fn read_io_u8(&self, _port: u16) -> u8 {
            unreachable!()
        }
        fn read_io_u16(&self, _port: u16) -> u16 {
            unreachable!()
        }
        fn read_io_u32(&self, _port: u16) -> u32 {
            unreachable!()
        }
        fn write_io_u8(&self, _port: u16, _value: u8) {
            unreachable!()
        }
        fn write_io_u16(&self, _port: u16, _value: u16) {
            unreachable!()
        }
        fn write_io_u32(&self, _port: u16, _value: u32) {
            unreachable!()
        }
        fn read_pci_u8(&self, _address: acpi::PciAddress, _offset: u16) -> u8 {
            unreachable!()
        }
        fn read_pci_u16(&self, _address: acpi::PciAddress, _offset: u16) -> u16 {
            unreachable!()
        }
        fn read_pci_u32(&self, _address: acpi::PciAddress, _offset: u16) -> u32 {
            unreachable!()
        }
        fn write_pci_u8(&self, _address: acpi::PciAddress, _offset: u16, _value: u8) {
            unreachable!()
        }
        fn write_pci_u16(&self, _address: acpi::PciAddress, _offset: u16, _value: u16) {
            unreachable!()
        }
        fn write_pci_u32(&self, _address: acpi::PciAddress, _offset: u16, _value: u32) {
            unreachable!()
        }
        fn nanos_since_boot(&self) -> u64 {
            0
        }
        fn stall(&self, _microseconds: u64) {}
        fn sleep(&self, _milliseconds: u64) {}
        fn create_mutex(&self) -> acpi::Handle {
            acpi::Handle(0)
        }
        fn acquire(&self, _mutex: acpi::Handle, _timeout: u16) -> Result<(), AmlError> {
            Ok(())
        }
        fn release(&self, _mutex: acpi::Handle) {}
    }

    fn build_fadt(dsdt_addr: u64) -> Vec<u8> {
        let len = core::mem::size_of::<Fadt>();
        let mut fadt = vec![0_u8; len];
        fadt[0..4].copy_from_slice(b"FACP");
        fadt[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        fadt[8] = 6; // ACPI 6.x so X_DSDT is consulted
        // `x_dsdt` sits at offset 140 in ACPI 6.x FADT.
        fadt[140..148].copy_from_slice(&dsdt_addr.to_le_bytes());
        // Mark hardware-reduced ACPI (flag bit 20 at offset 112) so FixedRegisters succeeds with zero PM blocks.
        fadt[112..116].copy_from_slice(&(1_u32 << 20).to_le_bytes());
        let sum = fadt.iter().fold(0_u8, |acc, &b| acc.wrapping_add(b));
        fadt[9] = 0_u8.wrapping_sub(sum);
        fadt
    }

    fn build_xsdt(entries: &[u64]) -> Vec<u8> {
        let payload: Vec<u8> = entries.iter().flat_map(|addr| addr.to_le_bytes()).collect();
        build_aml_table(*b"XSDT", &payload)
    }

    #[test]
    fn load_namespace_rejects_truncated_and_corrupted_dsdt_and_ssdt() {
        // 1. DSDT header declares length < 36 (would wrap unchecked subtraction).
        let mut short_dsdt = build_aml_table(*b"DSDT", &[]);
        short_dsdt[4..8].copy_from_slice(&12_u32.to_le_bytes());
        let fadt = build_fadt(short_dsdt.as_ptr() as u64);
        let xsdt = build_xsdt(&[fadt.as_ptr() as u64]);
        // SAFETY: `xsdt`, `fadt`, and `short_dsdt` live for the duration of this test.
        let tables =
            unsafe { AcpiTables::from_rsdt(TestMemoryHandler, xsdt.as_ptr() as usize, 8) }.unwrap();
        let err = load_namespace(&tables, &TestMemoryHandler).err().unwrap();
        assert!(matches!(
            err,
            NamespaceError::Truncated {
                table_bytes: 12,
                header_bytes: 36,
                ..
            }
        ));

        // 2. DSDT with wrong signature (`acpi::dsdt()` does not check signature).
        let wrong_sig_dsdt = build_aml_table(*b"BAD!", &[]);
        let fadt = build_fadt(wrong_sig_dsdt.as_ptr() as u64);
        let xsdt = build_xsdt(&[fadt.as_ptr() as u64]);
        // SAFETY: `xsdt`, `fadt`, and `wrong_sig_dsdt` live for the duration of this test.
        let tables =
            unsafe { AcpiTables::from_rsdt(TestMemoryHandler, xsdt.as_ptr() as usize, 8) }.unwrap();
        let err = load_namespace(&tables, &TestMemoryHandler).err().unwrap();
        assert!(matches!(
            err,
            NamespaceError::InvalidSignature {
                expected: "DSDT",
                found,
                ..
            } if found == *b"BAD!"
        ));

        // 3. Valid empty DSDT + SSDT with bad checksum.
        let valid_dsdt = build_aml_table(*b"DSDT", &[]);
        let mut bad_ssdt = build_aml_table(*b"SSDT", &[]);
        bad_ssdt[9] = bad_ssdt[9].wrapping_add(7);
        let fadt = build_fadt(valid_dsdt.as_ptr() as u64);
        let xsdt = build_xsdt(&[fadt.as_ptr() as u64, bad_ssdt.as_ptr() as u64]);
        // SAFETY: `xsdt`, `fadt`, `valid_dsdt`, and `bad_ssdt` live for the duration of this test.
        let tables =
            unsafe { AcpiTables::from_rsdt(TestMemoryHandler, xsdt.as_ptr() as usize, 8) }.unwrap();
        let err = load_namespace(&tables, &TestMemoryHandler).err().unwrap();
        assert!(matches!(
            err,
            NamespaceError::InvalidChecksum { checksum: 7, .. }
        ));
    }
}
