//! Handing this machine's non-virtio PCI endpoints to user-mode drivers.
//!
//! The backend's whole part in the device path is here: three write-once hook
//! tables (`DeviceVmHooks`, `DeviceInterruptHooks`, `DeviceDmaHooks`) and PCI
//! discovery that turns every unclaimed MSI-X or MSI endpoint with
//! frame-aligned memory BARs into a published [`DeviceGrant`]. Nothing about
//! drivers, plugins, or Wasmtime appears in this file — a grant is a capability
//! over hardware, and who ends up holding it is the kernel's business.
//!
//! # Security boundaries
//!
//! - **MSI-X table isolation.** Any BAR that holds the function's MSI-X table
//!   or PBA is either skipped (when dedicated) or clipped down to the frame
//!   boundary below the table/PBA offset, so a user-mode driver never gains
//!   direct MMIO write access to host interrupt routing entries.
//! - **Bus-master lifecycle.** Every granted PCI endpoint starts with
//!   `BUS_MASTER_ENABLE` cleared. Claiming the grant calls `activate_dma` to
//!   enable `MEMORY_ENABLE | BUS_MASTER_ENABLE`; dropping or killing the
//!   owner calls `quiesce_dma`, which clears `BUS_MASTER_ENABLE` (flushed by a
//!   PCI config read-back) and unmaps any dynamic IOMMU mappings before pinned
//!   DMA frames return to the user pool.
//!
//! # SMP contract
//!
//! All three hook tables and the discovered PCI slot table are written once on
//! the bootstrap processor before secondary processors start or interrupts are
//! enabled. [`mask`] and [`unmask`] issue a single aligned volatile 32-bit
//! store to the mapped MSI-X table entry's Vector Control register and are
//! serialised per source by `InterruptRelay`'s `IrqSafeMutex`.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;

use helios_hal::device::{DeviceRegion, DeviceRegionAttributes, DmaCapability, IommuDomain};
use helios_hal::dma::DmaForeignMapping;
use helios_hal::iommu::{DmaAccess, DmaTranslation, PhysicalRange};
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::VirtAddr;
use helios_kernel::{
    ChunkDomain, DEFAULT_DMA_BUDGET_BYTES, DeviceDmaHooks, DeviceGrant, DeviceGrantRegistry,
    DeviceInterruptHooks, DeviceInterruptRoute, DeviceName, DeviceVmHooks, DmaBudget, DmaBuffer,
    GrantError, GrantInterrupt, IommuForeignMapping, MAX_DEVICE_INTERRUPTS, MAX_GRANT_INTERRUPTS,
    MAX_GRANT_REGIONS, MAX_GRANTS,
};
use pci_types::{EndpointHeader, PciAddress, PciHeader};
use spin::{Mutex, Once};

use crate::exceptions::DEVICE_INTERRUPT_VECTORS;
use crate::iommu::{Confinement, X86IommuDomain, X86VirtioIommuDevice};
use crate::pci::{MsixMessage, MsixTable, PciMemoryBar, PciMsiLayout, PciMsixLayout, PciRoot};
use crate::vmm::X86UserAddressSpace;

/// Virtio PCI vendor ID (OASIS / Red Hat). Every virtio function is driven in
/// the kernel and never published as a user-mode grant.
const VIRTIO_VENDOR_ID: u16 = 0x1af4;

/// PCI base classes for chipset/infrastructure devices that are never offered
/// as user-mode driver grants.
const PCI_CLASS_MEMORY: u8 = 0x05;
const PCI_CLASS_BRIDGE: u8 = 0x06;
const PCI_CLASS_BASE_SYSTEM: u8 = 0x08;
const PCI_CLASS_SERIAL_BUS: u8 = 0x0c;
const PCI_SUBCLASS_SMBUS: u8 = 0x05;

/// Cap MSI-X vectors bound per granted PCI function so a single multi-queue
/// controller cannot exhaust all [`MAX_DEVICE_INTERRUPTS`] IDT slots.
const MAX_VECTORS_PER_GRANTED_DEVICE: usize = 2;

/// Interrupt mechanism discovered on a grantable PCI endpoint.
#[derive(Clone, Copy)]
enum PciInterruptCapability {
    Msix(PciMsixLayout),
    Msi(PciMsiLayout),
}

/// One non-virtio PCI endpoint discovered during boot enumeration.
pub(crate) struct GrantablePciDevice {
    pub(crate) address: PciAddress,
    name: DeviceName,
    hardware_id: DeviceName,
    regions: Vec<DeviceRegion>,
    interrupts: PciInterruptCapability,
}

/// Runtime state for one bound interrupt vector of a granted PCI device.
#[derive(Clone, Copy)]
enum GrantedVectorBinding {
    Msix {
        table: MsixTable,
        entry: u16,
    },
    Msi {
        address: PciAddress,
        layout: PciMsiLayout,
    },
}

/// Runtime state for one bound IDT vector of a granted PCI device.
#[derive(Clone, Copy)]
struct GrantedVector {
    vector: u8,
    binding: GrantedVectorBinding,
}

/// Optional dynamic IOMMU confinement state held for one granted PCI device.
struct GrantedIommu {
    domain: X86IommuDomain,
    mappings: Mutex<Vec<IommuForeignMapping<Arc<X86VirtioIommuDevice>>>>,
}

/// Runtime state for one published PCI device grant, used by `DeviceDmaHooks`.
struct GrantedPciDevice {
    name: DeviceName,
    address: PciAddress,
    iommu: Option<GrantedIommu>,
}

/// Write-once table holding all granted PCI devices and their MSI-X vectors.
struct GrantedPciTable {
    pci: PciRoot,
    devices: Vec<GrantedPciDevice>,
    vectors: Vec<GrantedVector>,
}

static GRANTED_TABLE: Once<GrantedPciTable> = Once::new();

fn kernel_alias(frame: PhysFrame) -> VirtAddr {
    crate::vmm::user_address_space().kernel_alias(frame)
}

static VM_HOOKS: DeviceVmHooks =
    DeviceVmHooks::for_address_space::<X86UserAddressSpace>(kernel_alias);

fn set_vector_masked(raw_vector: u32, masked: bool) {
    let vector = u8::try_from(raw_vector).unwrap_or_else(|_| {
        panic!("x86 device interrupt source {raw_vector} does not fit an IDT vector")
    });
    let table = GRANTED_TABLE
        .get()
        .expect("a granted PCI interrupt was masked before x86 published device grants");
    let slot = table
        .vectors
        .iter()
        .find(|entry| entry.vector == vector)
        .unwrap_or_else(|| {
            panic!("x86 device interrupt vector {vector:#x} is not bound to any granted PCI device")
        });
    match slot.binding {
        GrantedVectorBinding::Msix { table, entry } => table.set_entry_masked(entry, masked),
        GrantedVectorBinding::Msi { address, layout } => {
            table.pci.set_msi_masked(address, layout, masked);
        }
    }
}

fn mask(source: u32) {
    set_vector_masked(source, true);
}

fn unmask(source: u32) {
    set_vector_masked(source, false);
}

fn activate_dma(grant: &DeviceGrant) {
    let Some(table) = GRANTED_TABLE.get() else {
        return;
    };
    let Some(device) = table.devices.iter().find(|dev| dev.name == *grant.name()) else {
        return;
    };
    table.pci.set_bus_master(device.address, true);
}

fn map_dma(grant: &DeviceGrant, physical: PhysicalRange) -> Result<u64, GrantError> {
    let Some(table) = GRANTED_TABLE.get() else {
        return DeviceDmaHooks::direct_map(grant, physical);
    };
    let Some(device) = table.devices.iter().find(|dev| dev.name == *grant.name()) else {
        return DeviceDmaHooks::direct_map(grant, physical);
    };
    let Some(iommu) = &device.iommu else {
        return DeviceDmaHooks::direct_map(grant, physical);
    };
    let mapping = iommu
        .domain
        .map_foreign(physical, DmaAccess::READ | DmaAccess::WRITE)
        .map_err(|_| GrantError::Unreachable)?;
    let device_address = mapping.device_address().get();
    iommu.mappings.lock().push(mapping);
    Ok(device_address)
}

fn quiesce_dma(grant: &DeviceGrant, _buffers: &[DmaBuffer]) -> bool {
    let Some(table) = GRANTED_TABLE.get() else {
        return false;
    };
    let Some(device) = table.devices.iter().find(|dev| dev.name == *grant.name()) else {
        return false;
    };
    // Clearing Bus Master Enable (followed by config read-back inside
    // `set_bus_master`) stops the PCI function from issuing any further DMA
    // memory requests.
    table.pci.set_bus_master(device.address, false);
    if let Some(iommu) = &device.iommu {
        // Dropping every `IommuForeignMapping` unmaps the pinned buffers from
        // the function's private IOMMU domain and frees their IOVAs.
        iommu.mappings.lock().clear();
    }
    true
}

static INTERRUPT_HOOKS: DeviceInterruptHooks = DeviceInterruptHooks { mask, unmask };
static DMA_HOOKS: DeviceDmaHooks = DeviceDmaHooks {
    activate: activate_dma,
    map: map_dma,
    quiesce: quiesce_dma,
};

/// Install the backend's half of the device path.
///
/// Runs right after the user address space exists and before the PCI bus is
/// walked, so that both frame-buffer views and discovered PCI device grants
/// find every hook table installed.
pub(crate) fn install_hooks() {
    helios_kernel::install_device_vm_hooks(&VM_HOOKS);
    helios_kernel::install_device_interrupt_hooks(&INTERRUPT_HOOKS);
    helios_kernel::install_device_dma_hooks(&DMA_HOOKS);
}

/// Clips a PCI memory BAR so neither the MSI-X table nor the PBA is ever
/// mapped into a user-mode driver's linear memory.
fn clip_bar_excluding_msix(bar: PciMemoryBar, msix: Option<PciMsixLayout>) -> Option<DeviceRegion> {
    let mut limit = bar.bytes;
    if let Some(msix) = msix {
        if msix.table_bar == bar.slot {
            limit = limit.min(u64::from(msix.table_offset));
        }
        if msix.pba_bar == bar.slot {
            limit = limit.min(u64::from(msix.pba_offset));
        }
    }
    let frame = PhysFrame::SIZE as u64;
    let clipped = limit & !(frame - 1);
    if clipped == 0 || !bar.base.is_multiple_of(frame) {
        return None;
    }
    let attributes = if bar.prefetchable {
        DeviceRegionAttributes::PREFETCHABLE_MEMORY
    } else {
        DeviceRegionAttributes::REGISTERS
    };
    Some(DeviceRegion::new(
        PhysicalRange::new(bar.base, clipped),
        attributes,
    ))
}

fn is_kernel_or_system_function(
    vendor_id: u16,
    device_id: u16,
    base_class: u8,
    sub_class: u8,
) -> bool {
    if vendor_id == VIRTIO_VENDOR_ID {
        return true;
    }
    if vendor_id == i6300esb::INTEL_VENDOR_ID && device_id == i6300esb::I6300ESB_DEVICE_ID {
        return true;
    }
    matches!(
        base_class,
        PCI_CLASS_MEMORY | PCI_CLASS_BRIDGE | PCI_CLASS_BASE_SYSTEM
    ) || (base_class == PCI_CLASS_SERIAL_BUS && sub_class == PCI_SUBCLASS_SMBUS)
}

/// Discovers non-virtio PCI endpoints that can be safely isolated and handed
/// to user-mode drivers.
pub(crate) fn discover_grantable(
    pci: &PciRoot,
    functions: &[PciAddress],
) -> Vec<GrantablePciDevice> {
    let access = pci.access();
    let mut discovered = Vec::new();
    for &address in functions {
        let header = PciHeader::new(address);
        let (vendor_id, device_id) = header.id(access);
        let (_, base_class, sub_class, prog_if) = header.revision_and_class(access);
        if EndpointHeader::from_header(header, access).is_none() {
            continue;
        }
        if is_kernel_or_system_function(vendor_id, device_id, base_class, sub_class) {
            continue;
        }
        if helios_virtio::virtio_pci_device_type(&access, address).is_some() {
            continue;
        }
        let interrupts = if let Some(msix) = pci.msix_layout(address)
            && msix.table_size > 0
        {
            PciInterruptCapability::Msix(msix)
        } else if let Some(msi) = pci.msi_layout(address) {
            PciInterruptCapability::Msi(msi)
        } else {
            tracing::debug!(
                function = %address,
                vendor = format_args!("{vendor_id:#06x}"),
                device = format_args!("{device_id:#06x}"),
                "skipping non-virtio PCI endpoint with neither MSI-X nor MSI capability"
            );
            continue;
        };
        let msix_layout = match interrupts {
            PciInterruptCapability::Msix(msix) => Some(msix),
            PciInterruptCapability::Msi(_) => None,
        };
        let mut regions = Vec::new();
        for bar in pci.memory_bars(address) {
            if regions.len() >= MAX_GRANT_REGIONS {
                break;
            }
            if let Some(region) = clip_bar_excluding_msix(bar, msix_layout) {
                regions.push(region);
            }
        }
        if regions.is_empty() {
            tracing::warn!(
                function = %address,
                vendor = format_args!("{vendor_id:#06x}"),
                device = format_args!("{device_id:#06x}"),
                "skipping non-virtio PCI endpoint with no frame-aligned MMIO BAR outside MSI-X"
            );
            continue;
        }
        let name_text = format!(
            "pci:{:04x}:{:02x}:{:02x}.{:x}",
            address.segment(),
            address.bus(),
            address.device(),
            address.function()
        );
        let hardware_id_text = format!(
            "pci:class={base_class:02x}{sub_class:02x}{prog_if:02x},\
             vendor={vendor_id:04x},device={device_id:04x}"
        );
        let Ok(name) = DeviceName::new(&name_text) else {
            continue;
        };
        let Ok(hardware_id) = DeviceName::new(&hardware_id_text) else {
            continue;
        };
        if discovered.len() >= MAX_GRANTS {
            tracing::warn!(
                function = %address,
                limit = MAX_GRANTS,
                "more grantable PCI endpoints than MAX_GRANTS; ignoring remainder"
            );
            break;
        }
        discovered.push(GrantablePciDevice {
            address,
            name,
            hardware_id,
            regions,
            interrupts,
        });
    }
    discovered
}

/// Publishes every discovered non-virtio PCI endpoint into `registry`, binds
/// its MSI-X vectors masked, clears bus mastering until claimed, and returns
/// the interrupt routes for `DeviceInterruptRoutes`.
pub(crate) fn publish_grants(
    pci: &PciRoot,
    discovered: Vec<GrantablePciDevice>,
    mut confinement: Option<&mut Confinement>,
    destination_apic_id: u32,
    registry: &DeviceGrantRegistry,
) -> Vec<(u8, DeviceInterruptRoute)> {
    if discovered.is_empty() {
        return Vec::new();
    }

    let mut grants = Vec::new();
    let mut granted_devices = Vec::new();
    let mut granted_vectors = Vec::new();
    let mut pending_routes = Vec::new();
    let mut next_vector_slot = 0usize;

    'devices: for device in discovered {
        let remaining = DEVICE_INTERRUPT_VECTORS
            .len()
            .saturating_sub(next_vector_slot);
        let requested_vectors = match device.interrupts {
            PciInterruptCapability::Msix(msix) => usize::from(msix.table_size)
                .min(MAX_VECTORS_PER_GRANTED_DEVICE)
                .min(MAX_GRANT_INTERRUPTS),
            PciInterruptCapability::Msi(_) => 1,
        };
        let vector_count = requested_vectors.min(remaining);
        if vector_count == 0 {
            tracing::warn!(
                device = %device.name,
                limit = MAX_DEVICE_INTERRUPTS,
                "exhausted x86 granted-device IDT vectors; skipping remaining PCI grants"
            );
            break;
        }

        let vectors = &DEVICE_INTERRUPT_VECTORS[next_vector_slot..next_vector_slot + vector_count];
        next_vector_slot += vector_count;

        let messages: Vec<MsixMessage> = vectors
            .iter()
            .map(|&vector| MsixMessage {
                vector,
                destination_apic_id,
            })
            .collect();
        // Keep bus mastering off until a user-mode driver claims the grant.
        pci.set_bus_master(device.address, false);
        let bindings: Vec<GrantedVectorBinding> = match device.interrupts {
            PciInterruptCapability::Msix(_) => {
                let table = pci.bind_msix_vectors_masked(device.address, &messages);
                (0..vectors.len())
                    .map(|entry_idx| GrantedVectorBinding::Msix {
                        table,
                        entry: entry_idx as u16,
                    })
                    .collect()
            }
            PciInterruptCapability::Msi(layout) => {
                pci.bind_msi_vector_masked(device.address, layout, messages[0]);
                alloc::vec![GrantedVectorBinding::Msi {
                    address: device.address,
                    layout,
                }]
            }
        };

        let confined = confinement
            .as_deref_mut()
            .and_then(|c| c.take_domain_with_endpoint(device.address));
        let (iommu_domain_meta, granted_iommu) = match confined {
            Some((domain, endpoint)) => {
                let meta = IommuDomain::new(domain.domain_id(), endpoint);
                (
                    Some(meta),
                    Some(GrantedIommu {
                        domain,
                        mappings: Mutex::new(Vec::new()),
                    }),
                )
            }
            None => (None, None),
        };

        let mut grant = DeviceGrant::new(
            device.name,
            DmaBudget {
                capability: DmaCapability {
                    address_bits: u64::BITS,
                    coherent: true,
                    translation: if iommu_domain_meta.is_some() {
                        DmaTranslation::confined()
                    } else {
                        DmaTranslation::direct()
                    },
                },
                byte_budget: DEFAULT_DMA_BUDGET_BYTES,
            },
        )
        .with_hardware_id(device.hardware_id);
        if let Some(meta) = iommu_domain_meta {
            grant = grant.confined_to(meta);
        }
        for region in device.regions {
            match grant.with_region(region) {
                Ok(updated) => grant = updated,
                Err(error) => {
                    tracing::warn!(
                        device = %device.name,
                        %error,
                        "x86 PCI region rejected by DeviceGrant"
                    );
                    continue 'devices;
                }
            }
        }
        let mut device_vectors = Vec::with_capacity(vectors.len());
        let mut device_routes = Vec::with_capacity(vectors.len());
        for (&vector, &binding) in vectors.iter().zip(bindings.iter()) {
            match grant.with_interrupt(GrantInterrupt::new(u32::from(vector))) {
                Ok(updated) => grant = updated,
                Err(error) => {
                    tracing::warn!(
                        device = %device.name,
                        %error,
                        "x86 PCI interrupt rejected by DeviceGrant"
                    );
                    continue 'devices;
                }
            }
            device_vectors.push(GrantedVector { vector, binding });
            device_routes.push((device.name, vector));
        }
        granted_vectors.extend(device_vectors);
        pending_routes.extend(device_routes);

        granted_devices.push(GrantedPciDevice {
            name: device.name,
            address: device.address,
            iommu: granted_iommu,
        });
        grants.push(grant);
    }

    if grants.is_empty() {
        return Vec::new();
    }

    GRANTED_TABLE.call_once(|| GrantedPciTable {
        pci: *pci,
        devices: granted_devices,
        vectors: granted_vectors,
    });

    registry.publish(grants).unwrap_or_else(|error| {
        panic!("x86 could not publish the machine's PCI device grants: {error}")
    });

    let mut routes = Vec::with_capacity(pending_routes.len());
    for (name, vector) in pending_routes {
        let Some(published) = registry.device(name.as_str()) else {
            continue;
        };
        routes.push((
            vector,
            DeviceInterruptRoute::new(published.clone(), GrantInterrupt::new(u32::from(vector))),
        ));
    }
    routes
}
