//! GICv3 topology extracted from the ACPI Multiple APIC Description Table
//! (MADT, ACPI 6.5 §5.2.12).
//!
//! Concurrency contract: [`parse_madt_gic`] reads the mapped MADT in place
//! without allocation and returns an owned value; no lock or shared mutable
//! state exists.

use acpi::sdt::madt::{Madt, MadtEntry};
use arrayvec::ArrayVec;
use core::pin::Pin;
use thiserror::Error;

/// Maximum GICv3 redistributor discovery ranges retained from one MADT.
pub const MAX_GIC_REDISTRIBUTOR_REGIONS: usize = 64;

/// Maximum GICC processor entries retained from one MADT.
pub const MAX_GIC_PROCESSORS: usize = 64;

/// A physical MMIO window reported by firmware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirmwareMmioRegion {
    pub base: u64,
    pub size: u64,
}

/// One processor's redistributor frame affinity from a MADT GICC entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MadtGicRedistributorAffinity {
    pub mpidr: u64,
    pub base: u64,
}

/// The GICv3 distributor, every redistributor discovery range, and every GICC
/// redistributor affinity entry published in a MADT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MadtGicDescription {
    pub distributor_base: u64,
    pub redistributor_regions: ArrayVec<FirmwareMmioRegion, MAX_GIC_REDISTRIBUTOR_REGIONS>,
    pub redistributors: ArrayVec<MadtGicRedistributorAffinity, MAX_GIC_PROCESSORS>,
}

/// Why a MADT's GICv3 topology could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum MadtGicError {
    #[error("the MADT declares no GIC distributor")]
    MissingDistributor,
    #[error("the MADT declares no GIC redistributor discovery range")]
    MissingRedistributorRange,
    #[error("the MADT declares a zero-length GIC redistributor discovery range at {base:#x}")]
    EmptyRedistributorRange { base: u64 },
    #[error("the MADT declares more than {max} GIC redistributor discovery ranges")]
    TooManyRedistributorRanges { max: usize },
    #[error("the MADT declares more than {max} GICC processor entries")]
    TooManyProcessors { max: usize },
}

/// GICC flags bit 0: processor is enabled and ready at boot (ACPI 6.5 Table 5.38).
pub const GICC_ENABLED: u32 = 1 << 0;

/// GICC flags bit 3: processor is disabled at boot but can be brought online
/// at runtime (ACPI 6.5 Table 5.38, introduced in ACPI 6.3).
pub const GICC_ONLINE_CAPABLE: u32 = 1 << 3;

/// One possible AArch64 processor described by a MADT GICC entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PossibleGiccProcessor {
    /// Affinity fields of `MPIDR_EL1` (`mpidr & MPIDR_AFFINITY_MASK`).
    pub mpidr: u64,
    /// ACPI Processor UID paired with this processor in the MADT and SRAT.
    pub processor_uid: u32,
    /// Whether the GICC `Enabled` flag was set at boot. When `false`, the
    /// entry's `Online Capable` flag was set and firmware may hot-add it later.
    pub present: bool,
}

/// Iterates every usable (enabled or online-capable) GICC processor in `madt`
/// in table order, without allocating.
///
/// A GICC entry with `Enabled` set is present at boot; one with `Enabled`
/// clear and `Online Capable` set (ACPI 6.5 §5.2.12.14, Table 5.38) is
/// possible and may be hot-added at runtime. Entries with neither flag set
/// are unusable and skipped.
pub fn possible_gicc_processors(
    madt: Pin<&Madt>,
) -> impl Iterator<Item = PossibleGiccProcessor> + '_ {
    madt.entries().filter_map(|entry| {
        let MadtEntry::Gicc(gicc) = entry else {
            return None;
        };
        let flags = gicc.flags;
        let present = flags & GICC_ENABLED != 0;
        let online_capable = flags & GICC_ONLINE_CAPABLE != 0;
        (present || online_capable).then_some(PossibleGiccProcessor {
            mpidr: gicc.mpidr & crate::MPIDR_AFFINITY_MASK,
            processor_uid: gicc.processor_uid,
            present,
        })
    })
}

/// Extracts the GICv3 distributor, all `GicRedistributor` discovery ranges,
/// and all `Gicc` processor entries from `madt`.
pub fn parse_madt_gic(madt: Pin<&Madt>) -> Result<MadtGicDescription, MadtGicError> {
    let mut distributor_base = None;
    let mut redistributor_regions = ArrayVec::new();
    let mut redistributors = ArrayVec::new();

    for entry in madt.entries() {
        match entry {
            MadtEntry::Gicd(gicd) => {
                distributor_base = Some(gicd.physical_base_address);
            }
            MadtEntry::GicRedistributor(gicr) => {
                let base = gicr.discovery_range_base_address;
                let size = u64::from(gicr.discovery_range_length);
                if size == 0 {
                    return Err(MadtGicError::EmptyRedistributorRange { base });
                }
                redistributor_regions
                    .try_push(FirmwareMmioRegion { base, size })
                    .map_err(|_| MadtGicError::TooManyRedistributorRanges {
                        max: MAX_GIC_REDISTRIBUTOR_REGIONS,
                    })?;
            }
            MadtEntry::Gicc(gicc) => {
                redistributors
                    .try_push(MadtGicRedistributorAffinity {
                        mpidr: gicc.mpidr,
                        base: gicc.gicr_base_address,
                    })
                    .map_err(|_| MadtGicError::TooManyProcessors {
                        max: MAX_GIC_PROCESSORS,
                    })?;
            }
            _ => {}
        }
    }

    let distributor_base = distributor_base.ok_or(MadtGicError::MissingDistributor)?;
    if redistributor_regions.is_empty() {
        return Err(MadtGicError::MissingRedistributorRange);
    }

    Ok(MadtGicDescription {
        distributor_base,
        redistributor_regions,
        redistributors,
    })
}
