//! virtio-console over PCI or MMIO for the RISC-V backend.
//!
//! Concurrency contract: the device is discovered and programmed on the
//! bootstrap hart before external interrupts are unmasked. Afterwards
//! [`helios_kernel::DebugConsole`] serialises every runtime console record
//! through [`try_write`], which submits a single read-only DMA descriptor on
//! `transmitq` with interrupts suppressed and reaps completion synchronously.

extern crate alloc;

use alloc::sync::Arc;

use fdt::Fdt;
use helios_virtio::{DeviceType, VirtioBusTransport, VirtioConsoleDevice};
use spin::Once;

use crate::iommu::{self, Confinement, RiscvDmaArenas, RiscvVirtioTransport};
use crate::pci::{PciHostController, VirtioFunctions};

pub(crate) type RiscvVirtioConsoleDevice = VirtioConsoleDevice<RiscvVirtioTransport>;

static ACTIVE_CONSOLE: Once<Arc<RiscvVirtioConsoleDevice>> = Once::new();

/// Discovers and brings up the platform's virtio-console device (PCI first,
/// then MMIO) and publishes it as the backend's runtime fast console transport.
pub(crate) fn install(
    fdt: &Fdt<'_>,
    pci: Option<&PciHostController>,
    pci_virtio: Option<&VirtioFunctions>,
    arenas: &mut RiscvDmaArenas,
    confinement: Option<&mut Confinement>,
    processors: usize,
) -> Option<Arc<RiscvVirtioConsoleDevice>> {
    let device = discover_console_device(fdt, pci, pci_virtio, arenas, confinement, processors)?;
    let device = Arc::new(device);
    ACTIVE_CONSOLE.call_once(|| Arc::clone(&device));
    Some(device)
}

/// Writes one runtime kernel console record over `virtio-console` when online
/// and active, returning `false` to fall back to the platform UART.
pub(crate) fn try_write(record: &[u8]) -> bool {
    ACTIVE_CONSOLE
        .get()
        .is_some_and(|console| console.try_write_bytes(record))
}

/// Routes subsequent console writes back to the platform UART before shutdown
/// or reboot.
pub(crate) fn deactivate() {
    if let Some(console) = ACTIVE_CONSOLE.get() {
        console.deactivate();
    }
}

fn discover_console_device(
    fdt: &Fdt<'_>,
    pci: Option<&PciHostController>,
    pci_virtio: Option<&VirtioFunctions>,
    arenas: &mut RiscvDmaArenas,
    confinement: Option<&mut Confinement>,
    processors: usize,
) -> Option<RiscvVirtioConsoleDevice> {
    if let (Some(pci), Some(function)) =
        (pci, pci_virtio.and_then(|v| v.first(DeviceType::Console)))
    {
        pci.assign_unassigned_memory_bars(function.address);
        let dma = iommu::dma_pool(
            arenas,
            confinement,
            Some(function.address),
            iommu::SMALL_DMA_CHUNK_BYTES,
            processors,
        );
        let transport =
            VirtioBusTransport::pci(&pci.config_access(), function.address, pci, dma, None)
                .unwrap_or_else(|error| {
                    panic!(
                        "failed to initialize virtio-console PCI transport at {}: {error}",
                        function.address
                    )
                });
        let device = VirtioConsoleDevice::new(transport).unwrap_or_else(|error| {
            panic!(
                "failed to initialize virtio-console PCI device at {}: {error}",
                function.address
            )
        });
        tracing::info!(
            "virtio console online transport=pci function={}",
            function.address
        );
        return Some(device);
    }

    let candidate = helios_virtio::mmio_candidates(fdt)
        .find(|candidate| crate::matches_virtio_mmio_device(candidate.base, DeviceType::Console))?;
    let base = candidate.base;
    let virt_base = crate::vmm::map_mmio_range(base, candidate.size);
    let header = core::ptr::NonNull::new(virt_base as *mut u8)
        .unwrap_or_else(|| panic!("virtio MMIO base {base:#x} was unexpectedly null"));
    let dma = iommu::dma_pool(arenas, None, None, iommu::SMALL_DMA_CHUNK_BYTES, processors);
    // SAFETY: `candidate` comes from `mmio_candidates(fdt)` and matched
    // `DeviceType::Console` on the bootstrap hart before interrupts are
    // unmasked, so `header..header + candidate.size` is a mapped VirtIO MMIO
    // console register block with exclusive driver access.
    let transport = unsafe { VirtioBusTransport::mmio(header, candidate.size, dma) }
        .unwrap_or_else(|error| {
            panic!("failed to initialize virtio-console MMIO transport at {base:#x}: {error}")
        });
    let device = VirtioConsoleDevice::new(transport).unwrap_or_else(|error| {
        panic!("failed to initialize virtio-console device at {base:#x}: {error}")
    });
    tracing::info!("virtio console online transport=mmio base={base:#x}");
    Some(device)
}
