//! The flattened device tree, decoded into a [`PlatformDescription`].
//!
//! This is the description QEMU's `virt` board publishes when it is
//! booted with ACPI disabled, and the one every real device-tree
//! platform publishes. The walk is the one the backend has always done;
//! it now produces the shared description instead of handing each
//! device module its own view of the blob.

use arm_gic::Trigger;
use fdt::Fdt;
use fdt::node::FdtNode;
use helios_firmware::VirtioIommuTopology;
use helios_virtio::{InterruptTrigger, MmioInterrupt};

use super::{
    ConsoleDescription, GicDescription, GrantableDevice, MAX_GRANTABLE_DEVICES, MmioRegion,
    PciHostDescription, PciMemoryWindowDesc, PlatformDescription, PlatformError, PlatformSource,
    PsciConduit, Slots, SpiInterrupt, VirtioMmioSlot,
};

/// `compatible` string of the interrupt controller this backend drives.
const GIC_V3: &str = "arm,gic-v3";
/// `compatible` strings of the PSCI service node, 0.2 and later.
const PSCI: [&str; 2] = ["arm,psci-1.0", "arm,psci-0.2"];
/// `compatible` string of the console UART.
const PL011: &str = "arm,pl011";
/// `compatible` string of the real-time clock.
const PL031: &str = "arm,pl031";
/// `compatible` string of a virtio transport slot, which the virtio
/// walk already claims.
const VIRTIO_MMIO: &str = "virtio,mmio";
/// `compatible` string of the generic ECAM PCIe host bridge.
const PCI_HOST_ECAM: &str = "pci-host-ecam-generic";
/// `compatible` string of a TPM's FIFO interface over MMIO, the one
/// QEMU writes for its `tpm-tis-device` (`hw/core/sysbus-fdt.c`,
/// `add_tpm_tis_fdt_node`).
const TPM_TIS_MMIO: &str = "tcg,tpm-tis-mmio";

const PCI_RANGE_IO_SPACE: u8 = 0x01;
const PCI_RANGE_MEMORY32_SPACE: u8 = 0x02;
const PCI_RANGE_MEMORY64_SPACE: u8 = 0x03;
const GIC_SPI_TYPE: u32 = 0;

/// The mapping granule a grant's region has to respect.
const FRAME: usize = helios_hal::pmm::PhysFrame::SIZE;

/// Parses the blob Limine handed over.
pub(super) fn parse(dtb: usize) -> Result<Fdt<'static>, PlatformError> {
    // SAFETY: Limine's DTB response points at a flattened device tree
    // that stays mapped for the life of the kernel, and `Fdt::from_ptr`
    // validates the header before reading anything else.
    unsafe { Fdt::from_ptr(dtb as *const u8) }
        .map_err(|_| PlatformError::DeviceTree("Limine's DTB response is not a valid blob"))
}

/// The console UART, without touching anything else in the tree.
pub(super) fn console(fdt: &Fdt<'static>) -> Result<ConsoleDescription, PlatformError> {
    let node = find_compatible(fdt, PL011).ok_or(PlatformError::DeviceTreeMissing(
        "arm,pl011 console UART node",
    ))?;
    Ok(ConsoleDescription {
        region: first_region(&node, PL011)?,
        interrupt: node_interrupt(fdt, &node).ok_or(PlatformError::DeviceTreeMissing(
            "shared peripheral interrupt on the arm,pl011 console UART node",
        ))?,
    })
}

pub(super) fn describe(
    fdt: &Fdt<'static>,
    console: ConsoleDescription,
) -> Result<PlatformDescription, PlatformError> {
    let mut virtio = Slots::new();
    for candidate in helios_virtio::mmio_candidates(fdt) {
        let interrupt = candidate.interrupt.ok_or(PlatformError::DeviceTree(
            "a virtio,mmio node declares no interrupt, so its completions could only be polled",
        ))?;
        virtio.push(
            VirtioMmioSlot {
                region: MmioRegion {
                    base: candidate.base,
                    size: candidate.size,
                },
                interrupt: spi(interrupt)?,
            },
            "virtio-mmio transports",
        );
    }
    let (pci, iommu) = pci_and_iommu(fdt)?;
    Ok(PlatformDescription {
        source: PlatformSource::DeviceTree,
        console,
        gic: gic(fdt)?,
        psci: psci(fdt)?,
        rtc: find_compatible(fdt, PL031)
            .map(|node| first_region(&node, PL031))
            .transpose()?,
        virtio,
        pci,
        iommu,
        grantable: grantable(fdt),
        tpm: tpm(fdt)?,
        boot_entropy_seed: helios_hal::entropy::device_tree_seed(fdt),
    })
}

/// The TPM's FIFO interface, when the tree has a `tcg,tpm-tis-mmio`
/// node.
///
/// QEMU puts the node on its platform bus (`/platform-bus@c000000`),
/// whose children name addresses relative to the bus, so the node's
/// `reg` is translated through the bus's `ranges` into the root's
/// address space. A node directly under the root needs no translation;
/// one nested deeper than one bus is refused rather than read at the
/// wrong address.
fn tpm(fdt: &Fdt<'static>) -> Result<Option<super::TpmDescription>, PlatformError> {
    let is_tpm = |node: &FdtNode<'_, '_>| {
        node.compatible()
            .is_some_and(|entries| entries.all().any(|entry| entry == TPM_TIS_MMIO))
    };
    let described = |base: usize| super::TpmDescription::Described {
        base: base as u64,
        interface: helios_tpm::InterfaceDescription::DeviceTreeFifo,
    };
    let root_cells = fdt.root().cell_sizes();
    for node in fdt
        .find_node("/")
        .into_iter()
        .flat_map(|root| root.children())
    {
        if is_tpm(&node) {
            return Ok(Some(described(first_region(&node, TPM_TIS_MMIO)?.base)));
        }
        for child in node.children() {
            if is_tpm(&child) {
                let region = first_region(&child, TPM_TIS_MMIO)?;
                let base = translate(&node, root_cells.address_cells, region.base)?;
                return Ok(Some(described(base)));
            }
        }
    }
    if find_compatible(fdt, TPM_TIS_MMIO).is_some() {
        return Err(PlatformError::DeviceTree(
            "the tcg,tpm-tis-mmio node sits deeper than one bus below the root, whose address \
             translation this backend does not follow",
        ));
    }
    Ok(None)
}

/// The root-space address of `address` on `bus`, through the bus's
/// `ranges`: each entry is a child address, a parent address and a
/// length, in the bus's `#address-cells`, its parent's
/// `#address-cells` and the bus's `#size-cells` (Devicetree
/// Specification, "ranges"). An empty `ranges` is the identity.
fn translate(
    bus: &FdtNode<'_, '_>,
    parent_address_cells: usize,
    address: usize,
) -> Result<usize, PlatformError> {
    let ranges = bus.property("ranges").ok_or(PlatformError::DeviceTree(
        "the bus above the tcg,tpm-tis-mmio node has no ranges property, so its addresses do \
         not reach the processor",
    ))?;
    if ranges.value.is_empty() {
        return Ok(address);
    }
    let cells = bus.cell_sizes();
    let child_bytes = cells.address_cells * 4;
    let parent_bytes = parent_address_cells * 4;
    let size_bytes = cells.size_cells * 4;
    let entry_bytes = child_bytes + parent_bytes + size_bytes;
    if entry_bytes == 0 || !ranges.value.len().is_multiple_of(entry_bytes) {
        return Err(PlatformError::DeviceTree(
            "the bus above the tcg,tpm-tis-mmio node has a ranges property of the wrong size",
        ));
    }
    for entry in ranges.value.chunks_exact(entry_bytes) {
        let (child, rest) = entry.split_at(child_bytes);
        let (parent, size) = rest.split_at(parent_bytes);
        let (Some(child), Some(parent), Some(size)) = (
            crate::fdt_cells(child),
            crate::fdt_cells(parent),
            crate::fdt_cells(size),
        ) else {
            return Err(PlatformError::DeviceTree(
                "a ranges entry above the tcg,tpm-tis-mmio node is not one or two cells per field",
            ));
        };
        if let Some(offset) = address.checked_sub(child).filter(|offset| *offset < size) {
            return parent.checked_add(offset).ok_or(PlatformError::DeviceTree(
                "the tcg,tpm-tis-mmio node translates past the end of the address space",
            ));
        }
    }
    Err(PlatformError::DeviceTree(
        "no ranges entry of its bus covers the tcg,tpm-tis-mmio node's registers",
    ))
}

/// Every node this backend has no driver for and can hand to one in
/// user memory.
///
/// The filter is deliberately narrow, because a grant is a real
/// capability over real hardware. A node qualifies when it has a
/// register window, raises an interrupt this GIC can route, and is not
/// something the kernel drives itself. Nodes that describe the machine
/// rather than a device — the processors, the memory, `chosen`, the
/// architected timer — have no `reg` and an `interrupts` property at
/// most, so they never reach the region check.
///
/// A node whose window is not frame-aligned is skipped with a warning
/// rather than refused: it is a device this backend cannot isolate,
/// not a machine it cannot boot. Mapping it would put a neighbour's
/// registers in the same page, which is the one thing a grant must
/// never do.
fn grantable(fdt: &Fdt<'static>) -> Slots<GrantableDevice, MAX_GRANTABLE_DEVICES> {
    let mut devices = Slots::new();
    for node in fdt.all_nodes() {
        if drives_itself(&node) {
            continue;
        }
        // The region is checked first: most of what a tree describes is
        // the machine rather than a device — the processors, the
        // memory, `chosen`, the architected timer — and none of it has
        // a register window.
        let Some(region) = described_region(&node) else {
            continue;
        };
        let Some(interrupt) = node_interrupt(fdt, &node) else {
            continue;
        };
        if !region.base.is_multiple_of(FRAME) || !region.size.is_multiple_of(FRAME) {
            tracing::warn!(
                node = node.name,
                base = region.base,
                size = region.size,
                "the device tree describes a device whose window is not frame-aligned; \
                 it cannot be isolated and is not offered to a driver"
            );
            continue;
        }
        devices.push(
            GrantableDevice {
                name: node.name,
                region,
                interrupt,
                coherent: node.property("dma-coherent").is_some(),
            },
            "grantable devices",
        );
    }
    devices
}

/// The register window a node declares, when it declares one this
/// backend can read.
///
/// Unlike [`first_region`], a missing or oddly shaped `reg` is an
/// answer rather than an error: this walks nodes nobody chose.
fn described_region(node: &FdtNode<'_, '_>) -> Option<MmioRegion> {
    let region = node.raw_reg().and_then(|mut regions| regions.next())?;
    let base = crate::fdt_cells(region.address)?;
    let size = crate::fdt_cells(region.size)?;
    (size != 0).then_some(MmioRegion { base, size })
}

/// Whether the kernel drives this node itself.
fn drives_itself(node: &FdtNode<'_, '_>) -> bool {
    node.compatible().is_some_and(|entries| {
        entries.all().any(|entry| {
            matches!(
                entry,
                GIC_V3 | PL011 | PL031 | VIRTIO_MMIO | PCI_HOST_ECAM | TPM_TIS_MMIO
            )
        })
    })
}

fn pci_and_iommu(
    fdt: &Fdt<'static>,
) -> Result<(Option<PciHostDescription>, Option<VirtioIommuTopology>), PlatformError> {
    let Some(node) = find_compatible(fdt, PCI_HOST_ECAM) else {
        return Ok((None, None));
    };
    let ecam = first_region(&node, PCI_HOST_ECAM)?;
    let segment = match node.property("linux,pci-domain") {
        None => 0,
        Some(prop) => {
            let value = be_u32(prop.value).ok_or(PlatformError::DeviceTree(
                "PCI `linux,pci-domain` is not a single 32-bit cell",
            ))?;
            u16::try_from(value).map_err(|_| {
                PlatformError::DeviceTree("PCI `linux,pci-domain` does not fit in u16")
            })?
        }
    };
    let (bus_start, bus_end) = match node.property("bus-range") {
        None => (0, 255),
        Some(prop) => {
            if prop.value.len() != 8 {
                return Err(PlatformError::DeviceTree(
                    "PCI `bus-range` must contain two 32-bit cells",
                ));
            }
            let start = be_u32(&prop.value[0..4]).ok_or(PlatformError::DeviceTree(
                "PCI `bus-range` start cell is malformed",
            ))?;
            let end = be_u32(&prop.value[4..8]).ok_or(PlatformError::DeviceTree(
                "PCI `bus-range` end cell is malformed",
            ))?;
            let start = u8::try_from(start).map_err(|_| {
                PlatformError::DeviceTree("PCI `bus-range` start does not fit in u8")
            })?;
            let end = u8::try_from(end)
                .map_err(|_| PlatformError::DeviceTree("PCI `bus-range` end does not fit in u8"))?;
            if start > end {
                return Err(PlatformError::DeviceTree(
                    "PCI `bus-range` start exceeds end",
                ));
            }
            (start, end)
        }
    };

    let parent_address_cells = fdt.root().cell_sizes().address_cells;
    let memory_windows = pci_memory_windows(&node, parent_address_cells)?;
    let intx = pci_interrupt_map(fdt, &node, bus_start)?;
    let iommu = helios_firmware::parse_devicetree_pci_iommu(fdt, &node, segment)?;

    Ok((
        Some(PciHostDescription {
            ecam_base: ecam.base,
            segment,
            bus_start,
            bus_end,
            memory_windows,
            intx,
        }),
        iommu,
    ))
}

fn pci_memory_windows(
    node: &FdtNode<'_, '_>,
    parent_address_cells: usize,
) -> Result<Slots<PciMemoryWindowDesc, { super::MAX_PCI_MEMORY_WINDOWS }>, PlatformError> {
    let ranges = node.property("ranges").ok_or(PlatformError::DeviceTree(
        "PCI host node is missing `ranges`",
    ))?;
    let child_cells = node.cell_sizes();
    if child_cells.address_cells != 3 {
        return Err(PlatformError::DeviceTree(
            "PCI host `#address-cells` must be 3",
        ));
    }
    let entry_cells = child_cells.address_cells + parent_address_cells + child_cells.size_cells;
    let entry_bytes = entry_cells * 4;
    if entry_bytes == 0 || !ranges.value.len().is_multiple_of(entry_bytes) {
        return Err(PlatformError::DeviceTree(
            "PCI host `ranges` length is not a whole number of entries",
        ));
    }

    let mut windows = Slots::new();
    for entry in ranges.value.chunks_exact(entry_bytes) {
        let child_hi = be_u32(&entry[0..4])
            .ok_or(PlatformError::DeviceTree("PCI `ranges` entry is truncated"))?;
        let space = (child_hi >> 24) as u8;
        if space == PCI_RANGE_IO_SPACE {
            continue;
        }
        if space != PCI_RANGE_MEMORY32_SPACE && space != PCI_RANGE_MEMORY64_SPACE {
            return Err(PlatformError::DeviceTree(
                "PCI `ranges` declares an unsupported address space code",
            ));
        }
        let pci_base = (u64::from(be_u32(&entry[4..8]).unwrap_or(0)) << 32)
            | u64::from(be_u32(&entry[8..12]).unwrap_or(0));
        let parent_offset = child_cells.address_cells * 4;
        let cpu_base =
            be_cells_u64(&entry[parent_offset..parent_offset + parent_address_cells * 4]).ok_or(
                PlatformError::DeviceTree("PCI `ranges` parent address cell count is unsupported"),
            )?;
        let size_offset = parent_offset + parent_address_cells * 4;
        let size = be_cells_u64(&entry[size_offset..size_offset + child_cells.size_cells * 4])
            .ok_or(PlatformError::DeviceTree(
                "PCI `ranges` size cell count is unsupported",
            ))?;
        if size == 0 {
            return Err(PlatformError::DeviceTree(
                "PCI `ranges` memory window has zero size",
            ));
        }
        windows.push(
            PciMemoryWindowDesc {
                pci_base,
                cpu_base,
                size,
            },
            "PCI memory windows",
        );
    }
    if windows.len() == 0 {
        return Err(PlatformError::DeviceTree(
            "PCI host `ranges` exposes no memory-mapped apertures",
        ));
    }
    Ok(windows)
}

fn pci_interrupt_map(
    fdt: &Fdt<'_>,
    node: &FdtNode<'_, '_>,
    bus_start: u8,
) -> Result<[[Option<SpiInterrupt>; 4]; 32], PlatformError> {
    let mut table = [[None; 4]; 32];
    let (Some(map_prop), Some(mask_prop)) = (
        node.property("interrupt-map"),
        node.property("interrupt-map-mask"),
    ) else {
        return Ok(table);
    };
    if mask_prop.value.len() != 16 {
        return Err(PlatformError::DeviceTree(
            "PCI `interrupt-map-mask` must be 4 cells (16 bytes)",
        ));
    }
    let mask_hi = be_u32(&mask_prop.value[0..4]).unwrap_or(0);
    let mask_pin = be_u32(&mask_prop.value[12..16]).unwrap_or(0);

    let bytes = map_prop.value;
    if !bytes.len().is_multiple_of(4) {
        return Err(PlatformError::DeviceTree(
            "PCI `interrupt-map` length is not a multiple of 4 bytes",
        ));
    }

    let mut offset = 0;
    while offset < bytes.len() {
        if offset + 20 > bytes.len() {
            return Err(PlatformError::DeviceTree(
                "PCI `interrupt-map` entry is truncated",
            ));
        }
        let entry_hi = be_u32(&bytes[offset..offset + 4]).unwrap_or(0);
        let entry_pin = be_u32(&bytes[offset + 12..offset + 16]).unwrap_or(0);
        let parent_phandle = be_u32(&bytes[offset + 16..offset + 20]).unwrap_or(0);
        offset += 20;

        let parent = fdt
            .find_phandle(parent_phandle)
            .ok_or(PlatformError::DeviceTree(
                "PCI `interrupt-map` references an unknown interrupt-parent phandle",
            ))?;
        // Per DTSpec §2.4.3.1, the interrupt-parent's `#address-cells`
        // defaults to 0 when omitted.
        let parent_address_cells = parent
            .property("#address-cells")
            .and_then(|prop| be_u32(prop.value))
            .unwrap_or(0) as usize;
        let parent_irq_cells = parent
            .property("#interrupt-cells")
            .and_then(|prop| be_u32(prop.value))
            .ok_or(PlatformError::DeviceTree(
                "PCI interrupt parent is missing `#interrupt-cells`",
            ))? as usize;
        let tail_bytes = (parent_address_cells + parent_irq_cells) * 4;
        if offset + tail_bytes > bytes.len() {
            return Err(PlatformError::DeviceTree(
                "PCI `interrupt-map` parent interrupt specifier is truncated",
            ));
        }
        offset += parent_address_cells * 4;
        if parent_irq_cells != 3 {
            return Err(PlatformError::DeviceTree(
                "AArch64 PCI interrupt parent does not use the 3-cell GICv3 specifier",
            ));
        }
        let irq_type = be_u32(&bytes[offset..offset + 4]).unwrap_or(u32::MAX);
        let irq_number = be_u32(&bytes[offset + 4..offset + 8]).unwrap_or(0);
        let irq_flags = be_u32(&bytes[offset + 8..offset + 12]).unwrap_or(0);
        offset += 12;

        if irq_type != GIC_SPI_TYPE {
            return Err(PlatformError::DeviceTree(
                "AArch64 PCI `interrupt-map` maps to a non-SPI GIC interrupt",
            ));
        }
        let trigger = match irq_flags & 0xf {
            0x1 | 0x2 => Trigger::Edge,
            0x4 | 0x8 => Trigger::Level,
            _ => {
                return Err(PlatformError::DeviceTree(
                    "AArch64 PCI `interrupt-map` declares an unknown trigger mode",
                ));
            }
        };
        let interrupt = SpiInterrupt {
            number: irq_number,
            trigger,
        };

        for dev in 0_u8..32 {
            let child_hi = (u32::from(bus_start) << 16) | (u32::from(dev) << 11);
            if (child_hi & mask_hi) != (entry_hi & mask_hi) {
                continue;
            }
            for pin in 1_u8..=4 {
                if (u32::from(pin) & mask_pin) == (entry_pin & mask_pin) {
                    table[usize::from(dev)][usize::from(pin - 1)] = Some(interrupt);
                }
            }
        }
    }

    Ok(table)
}

fn be_u32(bytes: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn be_cells_u64(bytes: &[u8]) -> Option<u64> {
    match bytes.len() {
        4 => Some(u64::from(be_u32(bytes)?)),
        8 => Some((u64::from(be_u32(&bytes[0..4])?) << 32) | u64::from(be_u32(&bytes[4..8])?)),
        _ => None,
    }
}

fn gic(fdt: &Fdt<'_>) -> Result<GicDescription, PlatformError> {
    let node = find_compatible(fdt, GIC_V3).ok_or(PlatformError::DeviceTreeMissing(
        "arm,gic-v3 interrupt controller node",
    ))?;
    let region_count = match node.property("#redistributor-regions") {
        Some(regions) => {
            let count =
                crate::fdt_cells_to_usize(regions.value, "AArch64 GIC #redistributor-regions");
            if count == 0 {
                return Err(PlatformError::DeviceTree(
                    "the GIC declares zero redistributor regions",
                ));
            }
            count
        }
        None => 1,
    };
    let mut reg = node.raw_reg().ok_or(PlatformError::DeviceTree(
        "the GIC node has no reg property",
    ))?;
    let distributor = reg.next().ok_or(PlatformError::DeviceTree(
        "the GIC node has no distributor reg entry",
    ))?;
    let mut redistributor_regions = Slots::new();
    for _ in 0..region_count {
        let redistributor = reg.next().ok_or(PlatformError::DeviceTree(
            "the GIC node has fewer redistributor reg entries than #redistributor-regions",
        ))?;
        redistributor_regions.push(
            MmioRegion {
                base: crate::fdt_cells_to_usize(redistributor.address, "AArch64 GICR reg address"),
                size: crate::fdt_cells_to_usize(redistributor.size, "AArch64 GICR reg size"),
            },
            "GIC redistributor discovery ranges",
        );
    }
    Ok(GicDescription {
        distributor: MmioRegion {
            base: crate::fdt_cells_to_usize(distributor.address, "AArch64 GICD reg address"),
            size: crate::fdt_cells_to_usize(distributor.size, "AArch64 GICD reg size"),
        },
        redistributor_regions,
        // A device tree names the redistributor ranges but not which
        // frame in them belongs to which processor; the driver matches
        // each frame by the affinity it reports for itself.
        redistributors: Slots::new(),
    })
}

/// The conduit of the `psci` node, when the tree has one this backend
/// can call.
///
/// Only the PSCI 0.2 and later bindings are taken: they fix the function
/// identifiers, where the original `arm,psci` binding names them in
/// properties of the node and is not something any platform this backend
/// runs on publishes.
fn psci(fdt: &Fdt<'_>) -> Result<Option<PsciConduit>, PlatformError> {
    let Some(node) = fdt.all_nodes().find(|node| {
        node.compatible()
            .is_some_and(|entries| entries.all().any(|entry| PSCI.contains(&entry)))
    }) else {
        return Ok(None);
    };
    let method = node
        .property("method")
        .and_then(|method| method.as_str())
        .ok_or(PlatformError::DeviceTree(
            "the psci node has no method property",
        ))?;
    match method {
        "hvc" => Ok(Some(PsciConduit::Hvc)),
        "smc" => Ok(Some(PsciConduit::Smc)),
        _ => Err(PlatformError::DeviceTree(
            "the psci node's method is neither hvc nor smc",
        )),
    }
}

fn spi(interrupt: MmioInterrupt) -> Result<SpiInterrupt, PlatformError> {
    let trigger = interrupt.trigger.ok_or(PlatformError::DeviceTree(
        "a device interrupt specifier declares no trigger mode",
    ))?;
    Ok(SpiInterrupt {
        number: interrupt.number,
        trigger: match trigger {
            InterruptTrigger::Edge => Trigger::Edge,
            InterruptTrigger::Level => Trigger::Level,
        },
    })
}

fn find_compatible<'b, 'a: 'b>(fdt: &'b Fdt<'a>, compatible: &str) -> Option<FdtNode<'b, 'a>> {
    fdt.all_nodes().find(|node| {
        node.compatible()
            .is_some_and(|entries| entries.all().any(|entry| entry == compatible))
    })
}

fn first_region(node: &FdtNode<'_, '_>, what: &str) -> Result<MmioRegion, PlatformError> {
    let region = node
        .raw_reg()
        .and_then(|mut regions| regions.next())
        .ok_or(PlatformError::DeviceTree(
            "a device node has no reg property",
        ))?;
    let size = crate::fdt_cells_to_usize(region.size, what);
    if size == 0 {
        return Err(PlatformError::DeviceTree(
            "a device node's reg property has zero size",
        ));
    }
    Ok(MmioRegion {
        base: crate::fdt_cells_to_usize(region.address, what),
        size,
    })
}

/// The interrupt a non-virtio device node declares, if any.
///
/// Reuses the virtio walk's specifier decoder: the `interrupts`
/// property has the same shape whatever device declares it, and the
/// GIC's three-cell binding is the only one an AArch64 tree uses.
fn node_interrupt<'b, 'a: 'b>(fdt: &'b Fdt<'a>, node: &FdtNode<'b, 'a>) -> Option<SpiInterrupt> {
    match helios_virtio::node_interrupt_kind(fdt, node)? {
        helios_virtio::NodeInterrupt::Shared(interrupt) => spi(interrupt).ok(),
        // A private peripheral interrupt belongs to one processor and
        // is not routed by affinity, so it is not something this
        // backend can hand to a driver.
        helios_virtio::NodeInterrupt::Private => None,
    }
}
