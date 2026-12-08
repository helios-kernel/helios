//! virtio-console over PCI for the x86 backend.
//!
//! Concurrency contract: the function is discovered and programmed on the
//! bootstrap processor before interrupts are enabled. Afterwards
//! [`helios_kernel::DebugConsole`] serialises every runtime console record
//! through [`try_write`], which submits a single read-only DMA descriptor on
//! `transmitq` with interrupts suppressed and reaps completion synchronously.

extern crate alloc;

use alloc::sync::Arc;

use helios_virtio::{DeviceType, VirtioConsoleDevice, VirtioPciTransport};
use pci_types::PciAddress;
use spin::Once;

use crate::iommu::X86DmaPool;
use crate::pci::{PciRoot, VirtioFunctions};

pub(crate) type X86VirtioConsoleDevice = VirtioConsoleDevice<VirtioPciTransport<X86DmaPool>>;

static ACTIVE_CONSOLE: Once<Arc<X86VirtioConsoleDevice>> = Once::new();

/// The PCI function that carries the platform's virtio-console device.
pub(crate) fn discover(virtio: &VirtioFunctions) -> Option<PciAddress> {
    virtio.find_virtio_function(DeviceType::Console)
}

/// Brings up the virtio-console function at `address` and publishes it as the
/// backend's runtime fast console transport.
pub(crate) fn install(
    pci: &PciRoot,
    address: PciAddress,
    dma: X86DmaPool,
) -> Arc<X86VirtioConsoleDevice> {
    let device = helios_virtio::console_from_pci(&pci.access(), address, pci, dma, None)
        .unwrap_or_else(|error| {
            panic!("failed to initialize the virtio-console function at {address}: {error}")
        });
    let device = Arc::new(device);
    ACTIVE_CONSOLE.call_once(|| Arc::clone(&device));
    tracing::info!("virtio console online transport=pci function={address}");
    device
}

/// Writes one runtime kernel console record over `virtio-console` when online
/// and active, returning `false` to fall back to COM1.
pub(crate) fn try_write(record: &[u8]) -> bool {
    ACTIVE_CONSOLE
        .get()
        .is_some_and(|console| console.try_write_bytes(record))
}

/// Routes subsequent console writes back to COM1 before shutdown or reboot.
pub(crate) fn deactivate() {
    if let Some(console) = ACTIVE_CONSOLE.get() {
        console.deactivate();
    }
}
