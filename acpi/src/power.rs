//! ACPI power-off (`S5`) and system-reset (`RESET_REG` / 8042) parameters
//! decoded from the FADT and the AML namespace.
//!
//! - [`discover_s5`]: resolves `PM1a_CNT_BLK` (and optional `PM1b_CNT_BLK`)
//!   from the FADT together with the `\_S5` sleep-type package from the DSDT/SSDT
//!   namespace (ACPI 6.5 §4.8.3.2.1, §7.4.2).
//! - [`discover_reset`]: resolves the FADT `RESET_REG` / `RESET_VALUE` when
//!   `RESET_REG_SUP` is set, or the legacy 8042 keyboard-controller reset when
//!   permitted by `IAPC_BOOT_ARCH` (ACPI 6.5 §4.8.3.6, §5.2.9).
//!
//! Concurrency contract: both functions run once on the bootstrap processor
//! while bringing up ACPI, before the machine leaves boot. Neither retains
//! locks or shared mutable state.

use alloc::vec::Vec;
use core::mem::offset_of;
use core::str::FromStr;

use acpi::address::AddressSpace;
use acpi::aml::AmlError;
use acpi::aml::namespace::AmlName;
use acpi::aml::object::Object;
use acpi::sdt::fadt::Fadt;
use acpi::{AcpiError, Handler};

use crate::namespace::Interpreter;

/// Minimum FADT byte length that includes both `RESET_REG` and `RESET_VALUE`
/// (ACPI 6.5 Table 5.9, offsets 116..129).
const FADT_RESET_VALUE_END: usize = offset_of!(Fadt, reset_value) + 1;

/// ACPI S5 soft-off register ports and sleep-type values decoded from the
/// FADT (`PM1a_CNT_BLK` / optional `PM1b_CNT_BLK`) and DSDT/AML `\_S5` package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiS5Shutdown {
    pub pm1a_cnt_port: u16,
    pub pm1b_cnt_port: Option<u16>,
    pub slp_typ_a: u8,
    pub slp_typ_b: u8,
}

impl AcpiS5Shutdown {
    /// Bit shift of `SLP_TYP` in `PM1x_CNT` (ACPI 6.5 §4.8.3.2.1, bits 12:10).
    pub const SLP_TYP_SHIFT: u16 = 10;
    /// `SLP_EN` bit in `PM1x_CNT` (ACPI 6.5 §4.8.3.2.1, bit 13).
    pub const SLP_EN: u16 = 1 << 13;

    pub const fn pm1a_value(self) -> u16 {
        (((self.slp_typ_a & 0x7) as u16) << Self::SLP_TYP_SHIFT) | Self::SLP_EN
    }

    pub const fn pm1b_value(self) -> u16 {
        (((self.slp_typ_b & 0x7) as u16) << Self::SLP_TYP_SHIFT) | Self::SLP_EN
    }
}

/// Why ACPI S5 soft-off parameters could not be decoded.
#[derive(Debug, thiserror::Error)]
pub enum AcpiS5Error {
    #[error("reading FADT PM1a_CNT_BLK failed: {0:?}")]
    Pm1aControlBlock(AcpiError),
    #[error(
        "FADT PM1a_CNT_BLK is absent or not a 16-bit System I/O port \
         (space {address_space:?}, address {address:#x})"
    )]
    UnsupportedPm1aControlBlock {
        address_space: AddressSpace,
        address: u64,
    },
    #[error("reading FADT PM1b_CNT_BLK failed: {0:?}")]
    Pm1bControlBlock(AcpiError),
    #[error(
        "FADT PM1b_CNT_BLK is not a 16-bit System I/O port \
         (space {address_space:?}, address {address:#x})"
    )]
    UnsupportedPm1bControlBlock {
        address_space: AddressSpace,
        address: u64,
    },
    #[error("evaluating AML \\_S5 failed: {0:?}")]
    EvaluateS5(AmlError),
    #[error("the DSDT/SSDT AML namespace defines no \\_S5 object")]
    MissingS5,
    #[error("AML \\_S5 did not evaluate to a package")]
    S5NotAPackage,
    #[error("AML \\_S5 package has no integer SLP_TYPa element")]
    MissingSleepTypeA,
}

/// System reset mechanism decoded from the ACPI FADT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpiReset {
    /// FADT `RESET_REG` in System I/O space (`RESET_REG_SUP` set, ACPI 6.5 §4.8.3.6).
    SystemIo { port: u16, value: u8 },
    /// FADT `RESET_REG` in System Memory space (`RESET_REG_SUP` set, ACPI 6.5 §4.8.3.6).
    SystemMemory { physical_address: u64, value: u8 },
    /// Legacy 8042 keyboard controller reset pulse (`0x64` <- `0xfe`).
    KeyboardController8042,
}

/// Why no ACPI or legacy system-reset mechanism could be decoded from the FADT.
#[derive(Debug, thiserror::Error)]
pub enum AcpiResetError {
    #[error("decoding FADT RESET_REG failed: {0:?}")]
    InvalidResetRegister(AcpiError),
    #[error(
        "FADT RESET_REG is unsupported (space {address_space:?}, address {address:#x}, \
         bit_width {bit_width}, bit_offset {bit_offset}); ACPI 6.5 §4.8.3.6 requires an 8-bit \
         System I/O or System Memory register at bit offset 0"
    )]
    UnsupportedResetRegister {
        address_space: AddressSpace,
        address: u64,
        bit_width: u8,
        bit_offset: u8,
    },
    #[error(
        "FADT advertises neither RESET_REG_SUP nor an 8042 keyboard controller \
         in IAPC_BOOT_ARCH"
    )]
    NoResetMechanism,
}

/// Parses the FADT `PM1a_CNT_BLK` (and optional `PM1b_CNT_BLK`) I/O ports
/// and evaluates the AML `\_S5` sleep-type package for ACPI S5 soft-off.
pub fn discover_s5<H: Handler>(
    fadt: &Fadt,
    namespace: &Interpreter<H>,
) -> Result<AcpiS5Shutdown, AcpiS5Error> {
    let pm1a = fadt
        .pm1a_control_block()
        .map_err(AcpiS5Error::Pm1aControlBlock)?;
    let pm1a_cnt_port = if pm1a.address_space == AddressSpace::SystemIo && pm1a.address != 0 {
        u16::try_from(pm1a.address).map_err(|_| AcpiS5Error::UnsupportedPm1aControlBlock {
            address_space: pm1a.address_space,
            address: pm1a.address,
        })?
    } else {
        return Err(AcpiS5Error::UnsupportedPm1aControlBlock {
            address_space: pm1a.address_space,
            address: pm1a.address,
        });
    };

    let pm1b_cnt_port = match fadt
        .pm1b_control_block()
        .map_err(AcpiS5Error::Pm1bControlBlock)?
    {
        Some(gas) if gas.address != 0 => {
            if gas.address_space != AddressSpace::SystemIo {
                return Err(AcpiS5Error::UnsupportedPm1bControlBlock {
                    address_space: gas.address_space,
                    address: gas.address,
                });
            }
            let port = u16::try_from(gas.address).map_err(|_| {
                AcpiS5Error::UnsupportedPm1bControlBlock {
                    address_space: gas.address_space,
                    address: gas.address,
                }
            })?;
            Some(port)
        }
        _ => None,
    };

    let s5_name = AmlName::from_str("\\_S5").expect("static AML path \\_S5 is valid");
    let s5_obj = namespace
        .evaluate_if_present(s5_name, Vec::new())
        .map_err(AcpiS5Error::EvaluateS5)?
        .ok_or(AcpiS5Error::MissingS5)?;
    let Object::Package(elements) = &*s5_obj else {
        return Err(AcpiS5Error::S5NotAPackage);
    };
    let slp_typ_a = elements
        .first()
        .and_then(|element| element.as_integer().ok())
        .map(|value| (value & 0x7) as u8)
        .ok_or(AcpiS5Error::MissingSleepTypeA)?;
    let slp_typ_b = elements
        .get(1)
        .and_then(|element| element.as_integer().ok())
        .map_or(slp_typ_a, |value| (value & 0x7) as u8);

    Ok(AcpiS5Shutdown {
        pm1a_cnt_port,
        pm1b_cnt_port,
        slp_typ_a,
        slp_typ_b,
    })
}

/// Decodes the FADT's reset mechanism: `RESET_REG` when `RESET_REG_SUP` is
/// set, else the legacy 8042 keyboard controller when permitted by the FADT
/// revision or `IAPC_BOOT_ARCH`.
pub fn discover_reset(fadt: &Fadt) -> Result<AcpiReset, AcpiResetError> {
    let revision = fadt.header.revision;
    let length = fadt.header.length as usize;
    let flags = fadt.flags;
    let iapc_boot_arch = fadt.iapc_boot_arch;

    if revision >= 2 && length >= FADT_RESET_VALUE_END && flags.supports_system_reset_via_fadt() {
        let gas = fadt
            .reset_register()
            .map_err(AcpiResetError::InvalidResetRegister)?;
        let value = fadt.reset_value;
        if gas.bit_width != 8 || gas.bit_offset != 0 || gas.address == 0 {
            return Err(AcpiResetError::UnsupportedResetRegister {
                address_space: gas.address_space,
                address: gas.address,
                bit_width: gas.bit_width,
                bit_offset: gas.bit_offset,
            });
        }
        return match gas.address_space {
            AddressSpace::SystemIo => {
                let port = u16::try_from(gas.address).map_err(|_| {
                    AcpiResetError::UnsupportedResetRegister {
                        address_space: gas.address_space,
                        address: gas.address,
                        bit_width: gas.bit_width,
                        bit_offset: gas.bit_offset,
                    }
                })?;
                Ok(AcpiReset::SystemIo { port, value })
            }
            AddressSpace::SystemMemory => Ok(AcpiReset::SystemMemory {
                physical_address: gas.address,
                value,
            }),
            other => Err(AcpiResetError::UnsupportedResetRegister {
                address_space: other,
                address: gas.address,
                bit_width: gas.bit_width,
                bit_offset: gas.bit_offset,
            }),
        };
    }

    // ACPI 6.5 §5.2.9.3: FADT revision 1 predates `IAPC_BOOT_ARCH`, so legacy
    // PC platforms assume an 8042 controller; revision 2+ reports it explicitly.
    if revision < 2 || iapc_boot_arch.motherboard_implements_8042() {
        return Ok(AcpiReset::KeyboardController8042);
    }

    Err(AcpiResetError::NoResetMechanism)
}

#[cfg(test)]
mod tests {
    use core::mem::size_of;

    use acpi::address::AddressSpace;
    use acpi::sdt::fadt::Fadt;

    use super::{AcpiReset, AcpiResetError, AcpiS5Shutdown, FADT_RESET_VALUE_END, discover_reset};

    /// Builds a zeroed FADT with the given `revision`, `length`, `iapc_boot_arch`,
    /// `flags`, and optional `RESET_REG` + `RESET_VALUE` bytes.
    fn synthetic_fadt(
        revision: u8,
        length: u32,
        iapc_boot_arch: u16,
        flags: u32,
        reset_reg: Option<(u8, u8, u8, u64, u8)>,
    ) -> Fadt {
        let mut bytes = [0_u8; size_of::<Fadt>()];
        bytes[0..4].copy_from_slice(b"FACP");
        bytes[4..8].copy_from_slice(&length.to_le_bytes());
        bytes[8] = revision;
        // ACPI 6.5 Table 5.9 fixed offsets.
        bytes[109..111].copy_from_slice(&iapc_boot_arch.to_le_bytes());
        bytes[112..116].copy_from_slice(&flags.to_le_bytes());
        if let Some((space, bit_width, bit_offset, address, value)) = reset_reg {
            bytes[116] = space;
            bytes[117] = bit_width;
            bytes[118] = bit_offset;
            bytes[119] = 1; // Byte access
            bytes[120..128].copy_from_slice(&address.to_le_bytes());
            bytes[128] = value;
        }
        // SAFETY: `Fadt` is a packed plain-data struct and `bytes` has exact size.
        unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<Fadt>()) }
    }

    #[test]
    fn s5_pm1_control_values_encode_sleep_type_and_enable() {
        let s5 = AcpiS5Shutdown {
            pm1a_cnt_port: 0x0604,
            pm1b_cnt_port: Some(0x0608),
            slp_typ_a: 0,
            slp_typ_b: 5,
        };
        assert_eq!(s5.pm1a_value(), 1 << 13);
        assert_eq!(s5.pm1b_value(), (5 << 10) | (1 << 13));

        // Bits above 2:0 are masked per ACPI 6.5 §4.8.3.2.1.
        let masked = AcpiS5Shutdown {
            pm1a_cnt_port: 0x0604,
            pm1b_cnt_port: None,
            slp_typ_a: 0xff,
            slp_typ_b: 0,
        };
        assert_eq!(masked.pm1a_value(), (0x7 << 10) | (1 << 13));
    }

    #[test]
    fn discover_reset_uses_fadt_system_io_register() {
        let fadt = synthetic_fadt(
            3,
            FADT_RESET_VALUE_END as u32,
            0,
            1 << 10, // RESET_REG_SUP
            Some((1, 8, 0, 0x0cf9, 0x0f)),
        );
        assert_eq!(
            discover_reset(&fadt).expect("FADT SystemIo RESET_REG should decode"),
            AcpiReset::SystemIo {
                port: 0x0cf9,
                value: 0x0f,
            }
        );
    }

    #[test]
    fn discover_reset_uses_fadt_system_memory_register() {
        let fadt = synthetic_fadt(
            3,
            FADT_RESET_VALUE_END as u32,
            0,
            1 << 10, // RESET_REG_SUP
            Some((0, 8, 0, 0xfed0_0010, 0x06)),
        );
        assert_eq!(
            discover_reset(&fadt).expect("FADT SystemMemory RESET_REG should decode"),
            AcpiReset::SystemMemory {
                physical_address: 0xfed0_0010,
                value: 0x06,
            }
        );
    }

    #[test]
    fn discover_reset_rejects_malformed_fadt_reset_register() {
        let fadt = synthetic_fadt(
            3,
            FADT_RESET_VALUE_END as u32,
            1 << 1,  // 8042 present, but RESET_REG_SUP is explicitly set with bad width
            1 << 10, // RESET_REG_SUP
            Some((1, 16, 0, 0x0cf9, 0x0f)),
        );
        match discover_reset(&fadt) {
            Err(AcpiResetError::UnsupportedResetRegister {
                address_space: AddressSpace::SystemIo,
                address: 0x0cf9,
                bit_width: 16,
                bit_offset: 0,
            }) => {}
            other => panic!("expected UnsupportedResetRegister, got {other:?}"),
        }
    }

    #[test]
    fn discover_reset_falls_back_to_8042_when_advertised_without_reset_reg() {
        let fadt = synthetic_fadt(3, FADT_RESET_VALUE_END as u32, 1 << 1, 0, None);
        assert_eq!(
            discover_reset(&fadt).expect("8042 flag should authorize keyboard reset"),
            AcpiReset::KeyboardController8042
        );

        // ACPI 1.0 FADT (revision 1) predates IAPC_BOOT_ARCH.
        let legacy = synthetic_fadt(1, 116, 0, 0, None);
        assert_eq!(
            discover_reset(&legacy).expect("ACPI 1.0 FADT assumes legacy 8042"),
            AcpiReset::KeyboardController8042
        );
    }

    #[test]
    fn discover_reset_fails_when_neither_reset_reg_nor_8042_is_present() {
        let fadt = synthetic_fadt(3, FADT_RESET_VALUE_END as u32, 0, 0, None);
        assert!(matches!(
            discover_reset(&fadt),
            Err(AcpiResetError::NoResetMechanism)
        ));
    }
}
