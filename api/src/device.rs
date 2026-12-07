//! Safe userland wrapper over `helios:system/device@0.1.0`.
//!
//! A user-mode driver claims its granted device, maps MMIO regions directly
//! into its own linear memory via [`Block`], allocates physically contiguous
//! pinned DMA buffers via [`Backed`], and consumes masked-on-delivery
//! interrupt events from a WASI 0.3 stream.

use thiserror::Error;

use crate::bindings::helios::system::device as raw;
use crate::memory::{Backed, Block, BlockError};
use crate::wit_bindgen::StreamReader;

pub use crate::bindings::helios::system::device::{
    Error as RawError, InterruptEvent, MemoryKind, Region,
};

/// Why a device-grant operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum DeviceError {
    #[error("device grant error: {0:?}")]
    Raw(RawError),
    #[error("linear-memory page allocation failed: {0}")]
    Block(#[from] BlockError),
    #[error(
        "MMIO register offset {offset:#x} (width {width}) is outside mapped region of {len:#x} bytes"
    )]
    RegisterOutOfBounds {
        offset: usize,
        width: usize,
        len: usize,
    },
    #[error("MMIO register offset {offset:#x} is not aligned to {align} bytes")]
    RegisterMisaligned { offset: usize, align: usize },
}

impl From<RawError> for DeviceError {
    fn from(error: RawError) -> Self {
        Self::Raw(error)
    }
}

/// Lists every discovered hardware device this component is authorized to claim.
pub fn available() -> Vec<String> {
    raw::available()
}

/// One MMIO register window mapped into this component's linear memory.
///
/// The backing [`Block`] must outlive the [`DeviceGrant`] (or be dropped only
/// after the grant is dropped, so the kernel has already restored the span to
/// ordinary zeroed memory). [`DeviceGrant::map_region`] stores the region's
/// pages alongside the grant or hands back a [`MappedRegion`] whose drop order
/// is managed by the caller.
pub struct MappedRegion {
    block: Block,
    region: Region,
}

impl MappedRegion {
    /// Physical address and attributes reported by discovery.
    pub const fn region(&self) -> Region {
        self.region
    }

    /// Length of the mapped device region in bytes.
    pub const fn len(&self) -> usize {
        self.block.len()
    }

    /// Always false for a valid mapped device region.
    pub const fn is_empty(&self) -> bool {
        self.block.is_empty()
    }

    fn check_access(&self, offset: usize, width: usize) -> Result<*mut u8, DeviceError> {
        if !offset.is_multiple_of(width) {
            return Err(DeviceError::RegisterMisaligned {
                offset,
                align: width,
            });
        }
        let end = offset
            .checked_add(width)
            .ok_or(DeviceError::RegisterOutOfBounds {
                offset,
                width,
                len: self.block.len(),
            })?;
        if end > self.block.len() {
            return Err(DeviceError::RegisterOutOfBounds {
                offset,
                width,
                len: self.block.len(),
            });
        }
        let base = self.block.span().offset as usize as *mut u8;
        // SAFETY: `offset + width <= self.block.len()` and `base` points to the
        // start of the mapped linear-memory span.
        Ok(unsafe { base.add(offset) })
    }

    /// Volatile 8-bit MMIO register read.
    pub fn read_u8(&self, offset: usize) -> Result<u8, DeviceError> {
        let ptr = self.check_access(offset, 1)?;
        // SAFETY: `check_access` verified bounds inside the kernel-mapped MMIO region.
        Ok(unsafe { ptr.read_volatile() })
    }

    /// Volatile 8-bit MMIO register write.
    pub fn write_u8(&self, offset: usize, value: u8) -> Result<(), DeviceError> {
        let ptr = self.check_access(offset, 1)?;
        // SAFETY: `check_access` verified bounds inside the kernel-mapped MMIO region.
        unsafe { ptr.write_volatile(value) };
        Ok(())
    }

    /// Volatile 16-bit little-endian MMIO register read.
    pub fn read_u16(&self, offset: usize) -> Result<u16, DeviceError> {
        let ptr = self.check_access(offset, 2)?.cast::<u16>();
        // SAFETY: `check_access` verified 2-byte alignment and bounds inside the
        // kernel-mapped MMIO region.
        Ok(unsafe { ptr.read_volatile() })
    }

    /// Volatile 16-bit little-endian MMIO register write.
    pub fn write_u16(&self, offset: usize, value: u16) -> Result<(), DeviceError> {
        let ptr = self.check_access(offset, 2)?.cast::<u16>();
        // SAFETY: `check_access` verified 2-byte alignment and bounds inside the
        // kernel-mapped MMIO region.
        unsafe { ptr.write_volatile(value) };
        Ok(())
    }

    /// Volatile 32-bit little-endian MMIO register read.
    pub fn read_u32(&self, offset: usize) -> Result<u32, DeviceError> {
        let ptr = self.check_access(offset, 4)?.cast::<u32>();
        // SAFETY: `check_access` verified 4-byte alignment and bounds inside the
        // kernel-mapped MMIO region.
        Ok(unsafe { ptr.read_volatile() })
    }

    /// Volatile 32-bit little-endian MMIO register write.
    pub fn write_u32(&self, offset: usize, value: u32) -> Result<(), DeviceError> {
        let ptr = self.check_access(offset, 4)?.cast::<u32>();
        // SAFETY: `check_access` verified 4-byte alignment and bounds inside the
        // kernel-mapped MMIO region.
        unsafe { ptr.write_volatile(value) };
        Ok(())
    }

    /// Volatile 64-bit little-endian MMIO register read.
    pub fn read_u64(&self, offset: usize) -> Result<u64, DeviceError> {
        let ptr = self.check_access(offset, 8)?.cast::<u64>();
        // SAFETY: `check_access` verified 8-byte alignment and bounds inside the
        // kernel-mapped MMIO region.
        Ok(unsafe { ptr.read_volatile() })
    }

    /// Volatile 64-bit little-endian MMIO register write.
    pub fn write_u64(&self, offset: usize, value: u64) -> Result<(), DeviceError> {
        let ptr = self.check_access(offset, 8)?.cast::<u64>();
        // SAFETY: `check_access` verified 8-byte alignment and bounds inside the
        // kernel-mapped MMIO region.
        unsafe { ptr.write_volatile(value) };
        Ok(())
    }
}

/// One physically contiguous, pinned DMA buffer mapped into linear memory.
///
/// The underlying [`Backed`] drops the kernel handle before freeing the
/// linear-memory [`Block`]; callers must also drop [`DeviceGrant`] before
/// freeing any [`DmaRegion`] blocks if the grant keeps the view alive until
/// release.
pub struct DmaRegion {
    backed: Backed<raw::DmaBuffer>,
}

impl DmaRegion {
    /// Device-visible address (physical address or IOVA when confined).
    pub fn physical_address(&self) -> u64 {
        self.backed.resource().physical_address()
    }

    /// Byte length of the pinned DMA buffer (whole wasm pages).
    pub const fn len(&self) -> usize {
        self.backed.len()
    }

    /// Always false for a valid DMA buffer.
    pub const fn is_empty(&self) -> bool {
        self.backed.is_empty()
    }

    /// Shared byte view of the DMA buffer.
    pub fn bytes(&self) -> &[u8] {
        self.backed.bytes()
    }

    /// Mutable byte view of the DMA buffer.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        self.backed.bytes_mut()
    }

    /// Raw pointer to the start of the DMA buffer in linear memory, for
    /// volatile descriptor ring reads and writes.
    pub fn as_ptr(&self) -> *mut u8 {
        self.backed.span().offset as usize as *mut u8
    }
}

/// Exclusive ownership of one discovered hardware device.
pub struct DeviceGrant {
    grant: raw::Grant,
}

impl DeviceGrant {
    /// Claim exclusive ownership of the discovered device `name`.
    pub fn claim(name: &str) -> Result<Self, DeviceError> {
        let grant = raw::claim(name)?;
        Ok(Self { grant })
    }

    /// Platform path name of this device.
    pub fn name(&self) -> String {
        self.grant.name()
    }

    /// Hardware classification reported by discovery.
    pub fn hardware_id(&self) -> String {
        self.grant.hardware_id()
    }

    /// All physical ranges the device exposes.
    pub fn regions(&self) -> Vec<Region> {
        self.grant.regions()
    }

    /// Map region `index` into a freshly allocated page-aligned linear-memory
    /// block.
    pub fn map_region(&self, index: u32) -> Result<MappedRegion, DeviceError> {
        let regions = self.grant.regions();
        let region = *regions
            .get(index as usize)
            .ok_or(DeviceError::Raw(RawError::NoSuchIndex))?;
        let block = Block::zeroed(region.bytes)?;
        self.grant.map_region(index, block.span())?;
        Ok(MappedRegion { block, region })
    }

    /// Number of interrupt sources this grant delivers.
    pub fn interrupt_count(&self) -> u32 {
        self.grant.interrupt_count()
    }

    /// Subscribe to masked-on-delivery interrupt events.
    pub fn interrupts(&self) -> StreamReader<InterruptEvent> {
        self.grant.interrupts()
    }

    /// Acknowledge interrupt delivery `index`. Does not unmask.
    pub fn ack(&self, index: u32) -> Result<(), DeviceError> {
        self.grant.ack(index)?;
        Ok(())
    }

    /// Mask interrupt source `index`.
    pub fn mask(&self, index: u32) -> Result<(), DeviceError> {
        self.grant.mask(index)?;
        Ok(())
    }

    /// Unmask interrupt source `index`.
    pub fn unmask(&self, index: u32) -> Result<(), DeviceError> {
        self.grant.unmask(index)?;
        Ok(())
    }

    /// Pin a physically contiguous zeroed DMA buffer of at least `bytes`
    /// (rounded up to whole 64 KiB wasm pages), aligned to `align`.
    pub fn dma_alloc(&self, bytes: u64, align: u64) -> Result<DmaRegion, DeviceError> {
        let block = Block::whole_pages(bytes)?;
        let resource = self.grant.dma_alloc(align, block.span())?;
        Ok(DmaRegion {
            backed: Backed::new(resource, block),
        })
    }

    /// Whether the platform confines this device behind an IOMMU domain.
    pub fn confined(&self) -> bool {
        self.grant.confined()
    }
}
