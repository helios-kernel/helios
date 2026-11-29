use arm_gic::{IntId, Trigger};
use helios_hal::cpu::Cpu;
use helios_hal::watchdog::Watchdog;
use helios_kernel::{Kernel, NetworkDevice, SingleLineSteering, VirtioNetworkAdapter};
use helios_virtio::{DeviceType, VirtioBusTransport, VirtioNetDevice};

use crate::iommu::{self, Aarch64DmaArenas, Aarch64VirtioTransport, Confinement};
use crate::pci::{PciRoot, VirtioFunctions};
use crate::platform::PlatformDescription;

pub(crate) type Aarch64VirtioNetTransport = Aarch64VirtioTransport;
pub(crate) type Aarch64VirtioNetDevice = VirtioNetDevice<Aarch64VirtioNetTransport>;
pub(crate) type VirtioNetworkDevice =
    VirtioNetworkAdapter<Aarch64VirtioNetTransport, SingleLineSteering<crate::Aarch64Cpu>>;

/// The network device the bootstrap processor brought up, together with
/// the interrupt the firmware routes it to.
pub(crate) struct NetworkInterrupt {
    pub(crate) interrupt: IntId,
    pub(crate) trigger: Trigger,
    pub(crate) device: VirtioNetworkDevice,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn install<WatchdogImpl, MeasuredBootImpl>(
    cpu: &crate::Aarch64Cpu,
    kernel: &Kernel<crate::Aarch64Cpu, WatchdogImpl, MeasuredBootImpl>,
    platform: &PlatformDescription,
    pci: Option<&PciRoot>,
    pci_virtio: Option<&VirtioFunctions>,
    arenas: &mut Aarch64DmaArenas,
    confinement: Option<&mut Confinement>,
    physical_memory_offset: usize,
    handoff: &crate::LimineBootHandoff,
    debug_state: &crate::debug_state::RuntimeState,
) -> Option<NetworkInterrupt>
where
    WatchdogImpl: Watchdog + Clone,
    MeasuredBootImpl: helios_hal::measured_boot::MeasuredBoot,
{
    let pair_budget = helios_virtio::QueuePairBudget::new(cpu.processor_count());
    let Some(network) = discover_network_device(
        cpu,
        platform,
        pci,
        pci_virtio,
        arenas,
        confinement,
        physical_memory_offset,
        handoff,
        pair_budget,
    ) else {
        tracing::warn!("virtio network device was not discovered on the platform bus");
        return None;
    };
    kernel.install_network_interface(debug_state, network.device.clone());
    tracing::info!(
        pair_budget = pair_budget.get(),
        queue_pairs = network.device.queue_pair_count(),
        "virtio network online interrupt={:?}",
        network.interrupt
    );
    Some(network)
}

pub(crate) fn has_network_device(
    platform: &PlatformDescription,
    pci_virtio: Option<&VirtioFunctions>,
) -> bool {
    pci_virtio.is_some_and(|v| v.count(DeviceType::Network) != 0)
        || crate::count_virtio_mmio_devices(platform, DeviceType::Network) != 0
}

#[allow(clippy::too_many_arguments)]
fn discover_network_device(
    cpu: &crate::Aarch64Cpu,
    platform: &PlatformDescription,
    pci: Option<&PciRoot>,
    pci_virtio: Option<&VirtioFunctions>,
    arenas: &mut Aarch64DmaArenas,
    confinement: Option<&mut Confinement>,
    physical_memory_offset: usize,
    handoff: &crate::LimineBootHandoff,
    pair_budget: helios_virtio::QueuePairBudget,
) -> Option<NetworkInterrupt> {
    if let (Some(pci), Some(function)) =
        (pci, pci_virtio.and_then(|v| v.first(DeviceType::Network)))
    {
        pci.assign_unassigned_memory_bars(function.address);
        let dma = iommu::dma_pool(
            arenas,
            confinement,
            Some(function.address),
            physical_memory_offset,
            iommu::LARGE_DMA_CHUNK_BYTES,
            cpu.processor_count(),
        );
        let transport = VirtioBusTransport::pci(&pci.access(), function.address, pci, dma, None)
            .unwrap_or_else(|error| {
                panic!(
                    "failed to initialize virtio-net PCI transport at {}: {error}",
                    function.address
                )
            });
        let device = VirtioNetDevice::new(transport, pair_budget).unwrap_or_else(|error| {
            panic!(
                "failed to initialize virtio-net PCI device at {}: {error}",
                function.address
            )
        });
        return Some(NetworkInterrupt {
            interrupt: function.interrupt,
            trigger: function.trigger,
            device: VirtioNetworkDevice::new(device, SingleLineSteering::new(*cpu)),
        });
    }

    let candidate = crate::virtio_slots(
        platform,
        physical_memory_offset,
        handoff,
        DeviceType::Network,
    )
    .next()?;
    let (interrupt, trigger) = (candidate.interrupt.intid(), candidate.interrupt.trigger);
    let physical_base = candidate.region.base;
    let size = candidate.region.size;
    assert!(size != 0, "AArch64 virtio-net node has zero MMIO size");
    crate::map_mmio_page(physical_base, physical_memory_offset, handoff);
    let virtual_base = crate::mmio_virtual_base(physical_base, physical_memory_offset);
    let header = core::ptr::NonNull::new(virtual_base as *mut u8)
        .unwrap_or_else(|| panic!("virtio MMIO base {virtual_base:#x} was unexpectedly null"));
    let dma = iommu::dma_pool(
        arenas,
        None,
        None,
        physical_memory_offset,
        iommu::LARGE_DMA_CHUNK_BYTES,
        cpu.processor_count(),
    );
    // SAFETY: `header` points to the permanently mapped `size`-byte virtio-net
    // MMIO register block from the platform description, and no other driver
    // accesses this device's registers.
    let transport =
        unsafe { VirtioBusTransport::mmio(header, size, dma) }.unwrap_or_else(|error| {
            panic!("failed to initialize virtio-net MMIO transport at {physical_base:#x}: {error}")
        });
    let device = VirtioNetDevice::new(transport, pair_budget).unwrap_or_else(|error| {
        panic!("failed to initialize virtio-net device at {physical_base:#x}: {error}")
    });
    Some(NetworkInterrupt {
        interrupt,
        trigger,
        device: VirtioNetworkDevice::new(device, SingleLineSteering::new(*cpu)),
    })
}
