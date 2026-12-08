//! virtio-console over PCI or MMIO for the AArch64 backend.
//!
//! Concurrency contract: the device is discovered and programmed on the
//! bootstrap processor before IRQs are unmasked. Afterwards
//! [`helios_kernel::DebugConsole`] serialises every runtime console record
//! through [`try_write`], which submits a single read-only DMA descriptor on
//! `transmitq` with interrupts suppressed and reaps completion synchronously.

extern crate alloc;

use helios_hal::cpu::Cpu;
use helios_virtio::{DeviceType, VirtioBusTransport, VirtioConsoleDevice};
use spin::Once;
use triomphe::Arc;

use crate::PlatformDevices;
use crate::iommu::{self, Aarch64VirtioTransport};

pub(crate) type Aarch64VirtioConsoleDevice = VirtioConsoleDevice<Aarch64VirtioTransport>;

static ACTIVE_CONSOLE: Once<Arc<Aarch64VirtioConsoleDevice>> = Once::new();

/// Discovers and brings up the platform's virtio-console device (PCI first,
/// then MMIO) and publishes it as the backend's runtime fast console transport.
pub(crate) fn install(
    devices: &mut PlatformDevices<'_>,
) -> Option<Arc<Aarch64VirtioConsoleDevice>> {
    let device = discover_console_device(devices)?;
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
    devices: &mut PlatformDevices<'_>,
) -> Option<Aarch64VirtioConsoleDevice> {
    let PlatformDevices {
        cpu,
        platform,
        pci,
        pci_virtio,
        arenas,
        confinement,
        physical_memory_offset,
        handoff,
    } = devices;
    let platform = *platform;
    let pci = *pci;
    let pci_virtio = *pci_virtio;
    let arenas = &mut **arenas;
    let confinement = confinement.as_deref_mut();
    let physical_memory_offset = *physical_memory_offset;
    let handoff = *handoff;
    let processors = cpu.processor_count();
    if let (Some(pci), Some(function)) =
        (pci, pci_virtio.and_then(|v| v.first(DeviceType::Console)))
    {
        pci.assign_unassigned_memory_bars(function.address);
        let dma = iommu::dma_pool(
            arenas,
            confinement,
            Some(function.address),
            physical_memory_offset,
            iommu::SMALL_DMA_CHUNK_BYTES,
            processors,
        );
        let transport = VirtioBusTransport::pci(&pci.access(), function.address, pci, dma, None)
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

    let candidate = crate::virtio_slots(
        platform,
        physical_memory_offset,
        handoff,
        DeviceType::Console,
    )
    .next()?;
    assert!(
        candidate.region.size != 0,
        "AArch64 virtio-console node has zero MMIO size"
    );
    crate::map_mmio_range(
        candidate.region.base,
        candidate.region.size,
        physical_memory_offset,
        handoff,
    );
    let virtual_base = crate::mmio_virtual_base(candidate.region.base, physical_memory_offset);
    assert!(
        virtual_base.is_multiple_of(core::mem::align_of::<u32>()),
        "virtio MMIO base {virtual_base:#x} is not 4-byte aligned"
    );
    let header = core::ptr::NonNull::new(virtual_base as *mut u8)
        .unwrap_or_else(|| panic!("virtio MMIO base {virtual_base:#x} was unexpectedly null"));
    let dma = iommu::dma_pool(
        arenas,
        None,
        None,
        physical_memory_offset,
        iommu::SMALL_DMA_CHUNK_BYTES,
        processors,
    );
    // SAFETY: `map_mmio_range` mapped `header..header + candidate.region.size`
    // as Device-nGnRnE, the device is brought up on the bootstrap processor
    // before IRQs are unmasked with exclusive register access, and `dma`
    // translates using the kernel's direct-map offset.
    let transport = unsafe { VirtioBusTransport::mmio(header, candidate.region.size, dma) }
        .unwrap_or_else(|error| {
            panic!(
                "failed to initialize virtio-console MMIO transport at {:#x}: {error}",
                candidate.region.base
            )
        });
    let device = VirtioConsoleDevice::new(transport).unwrap_or_else(|error| {
        panic!(
            "failed to initialize virtio-console device at {:#x}: {error}",
            candidate.region.base
        )
    });
    tracing::info!(
        "virtio console online transport=mmio base={:#x}",
        candidate.region.base
    );
    Some(device)
}
