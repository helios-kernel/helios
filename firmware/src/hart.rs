//! Dense logical-processor to physical RISC-V hart ID mapping built from a
//! flattened device tree's usable `/cpus` nodes.
//!
//! Concurrency contract: [`RiscvHartMap`] is constructed once on the bootstrap
//! hart and read immutably from any hart afterwards without locks or atomics.

use arrayvec::ArrayVec;
use fdt::Fdt;
use fdt::standard_nodes::Cpu;
use helios_hal::cpu::ProcessorId;
use thiserror::Error;

use crate::ProcessorIdentities;

/// Maximum usable RISC-V harts tracked by the dense logical processor map
/// (one bit per processor in a `usize` mask on 64-bit targets).
pub const MAX_RISCV_HARTS: usize = usize::BITS as usize;

/// One SBI `HartMask` `(mask, base)` batch covering a set of physical hart IDs
/// within `base..base + usize::BITS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbiHartMaskBatch {
    pub mask: usize,
    pub base: usize,
}

/// Why a RISC-V hart map could not be constructed from the device tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RiscvHartMapError {
    #[error("FDT does not describe any usable RISC-V hart")]
    NoUsableHarts,
    #[error("FDT cpu node status property is not valid UTF-8")]
    InvalidStatusProperty,
    #[error("FDT describes more than {max} usable RISC-V harts")]
    TooManyHarts { max: usize },
    #[error("FDT describes duplicate usable RISC-V hart id {hart_id}")]
    DuplicateHartId { hart_id: u64 },
    #[error("bootstrap hart id {hart_id} is not among the FDT's usable harts")]
    BootstrapHartMissing { hart_id: u64 },
}

/// Whether a `/cpus/cpu*` node describes a hart the kernel can run.
///
/// Per Devicetree Specification §2.3.4, `status` defaults to `"okay"` when
/// absent; `"disabled"`, `"reserved"`, and `"fail"` harts are excluded.
pub fn cpu_node_is_usable(cpu: Cpu<'_, '_>) -> Result<bool, RiscvHartMapError> {
    match cpu.property("status") {
        None => Ok(true),
        Some(status) => {
            let text = status
                .as_str()
                .ok_or(RiscvHartMapError::InvalidStatusProperty)?;
            Ok(text == "okay")
        }
    }
}

/// Bijective map between dense logical [`ProcessorId`] indices (`0..len()`)
/// and physical RISC-V hart IDs reported by firmware.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RiscvHartMap {
    hart_ids: ArrayVec<u64, MAX_RISCV_HARTS>,
}

impl RiscvHartMap {
    /// Builds the map from every usable `/cpus/cpu*` node in `fdt`, preserving
    /// firmware discovery order.
    pub fn from_fdt(fdt: &Fdt<'_>) -> Result<Self, RiscvHartMapError> {
        let mut hart_ids = ArrayVec::new();
        for cpu in fdt.cpus() {
            if !cpu_node_is_usable(cpu)? {
                continue;
            }
            let hart_id = cpu.ids().first() as u64;
            if hart_ids.contains(&hart_id) {
                return Err(RiscvHartMapError::DuplicateHartId { hart_id });
            }
            hart_ids
                .try_push(hart_id)
                .map_err(|_| RiscvHartMapError::TooManyHarts {
                    max: MAX_RISCV_HARTS,
                })?;
        }
        if hart_ids.is_empty() {
            return Err(RiscvHartMapError::NoUsableHarts);
        }
        Ok(Self { hart_ids })
    }

    /// Builds a map directly from physical hart IDs.
    pub fn from_hart_ids(harts: impl IntoIterator<Item = u64>) -> Result<Self, RiscvHartMapError> {
        let mut hart_ids = ArrayVec::new();
        for hart_id in harts {
            if hart_ids.contains(&hart_id) {
                return Err(RiscvHartMapError::DuplicateHartId { hart_id });
            }
            hart_ids
                .try_push(hart_id)
                .map_err(|_| RiscvHartMapError::TooManyHarts {
                    max: MAX_RISCV_HARTS,
                })?;
        }
        if hart_ids.is_empty() {
            return Err(RiscvHartMapError::NoUsableHarts);
        }
        Ok(Self { hart_ids })
    }

    /// Number of usable logical processors in the map.
    pub fn len(&self) -> usize {
        self.hart_ids.len()
    }

    /// Always false for a constructed map; provided for API completeness.
    pub fn is_empty(&self) -> bool {
        self.hart_ids.is_empty()
    }

    /// Physical hart ID for dense logical `processor`, if in range.
    pub fn hart_id(&self, processor: ProcessorId) -> Option<u64> {
        self.hart_ids.get(usize::from(processor.id())).copied()
    }

    /// Dense logical [`ProcessorId`] for physical `hart_id`, if present.
    pub fn processor_for_hart(&self, hart_id: u64) -> Option<ProcessorId> {
        self.hart_ids
            .iter()
            .position(|&id| id == hart_id)
            .map(|index| ProcessorId::new(index as u16))
    }

    /// Looks up the dense logical [`ProcessorId`] of the bootstrap hart.
    pub fn bootstrap_processor(&self, bsp_hart_id: u64) -> Result<ProcessorId, RiscvHartMapError> {
        self.processor_for_hart(bsp_hart_id)
            .ok_or(RiscvHartMapError::BootstrapHartMissing {
                hart_id: bsp_hart_id,
            })
    }

    /// Packs the physical hart IDs corresponding to the set logical processor
    /// bits in `logical_mask` into minimal SBI `(mask, base)` batches.
    ///
    /// Bits in `logical_mask` at or above `self.len()` are ignored.
    pub fn sbi_hart_mask_batches(&self, logical_mask: usize) -> SbiHartMaskBatches<'_> {
        let valid_mask = if self.hart_ids.len() == usize::BITS as usize {
            usize::MAX
        } else {
            (1usize << self.hart_ids.len()) - 1
        };
        SbiHartMaskBatches {
            map: self,
            remaining: logical_mask & valid_mask,
        }
    }
}

impl ProcessorIdentities for RiscvHartMap {
    fn processor_count(&self) -> usize {
        self.hart_ids.len()
    }

    fn hardware_id(&self, processor: ProcessorId) -> u64 {
        self.hart_id(processor).unwrap_or_else(|| {
            panic!(
                "processor {} is outside the RISC-V hart map of {} harts",
                processor.id(),
                self.hart_ids.len()
            )
        })
    }
}

impl ProcessorIdentities for &RiscvHartMap {
    fn processor_count(&self) -> usize {
        (*self).processor_count()
    }

    fn hardware_id(&self, processor: ProcessorId) -> u64 {
        (*self).hardware_id(processor)
    }
}

/// Iterator producing minimal SBI `(mask, base)` batches for a logical
/// processor bitmask.
pub struct SbiHartMaskBatches<'a> {
    map: &'a RiscvHartMap,
    remaining: usize,
}

impl Iterator for SbiHartMaskBatches<'_> {
    type Item = SbiHartMaskBatch;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let mut base = usize::MAX;
        let mut scan = self.remaining;
        while scan != 0 {
            let index = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let hart = usize::try_from(self.map.hart_ids[index])
                .expect("RISC-V physical hart id fits in usize");
            if hart < base {
                base = hart;
            }
        }
        let mut mask = 0usize;
        let mut scan = self.remaining;
        while scan != 0 {
            let index = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let hart = usize::try_from(self.map.hart_ids[index])
                .expect("RISC-V physical hart id fits in usize");
            if let Some(shift) = hart.checked_sub(base)
                && shift < usize::BITS as usize
            {
                mask |= 1usize << shift;
                self.remaining &= !(1usize << index);
            }
        }
        Some(SbiHartMaskBatch { mask, base })
    }
}
