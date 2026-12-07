//! ACPI, decoded into a [`PlatformDescription`].
//!
//! This is the description QEMU's `virt` board publishes with ACPI
//! enabled, and the only one an Arm SBBR server platform publishes at
//! all. Three sources feed the description:
//!
//! * the **MADT** gives the GIC distributor frame, the redistributor
//!   discovery range, and one GICC entry per processor naming its MPIDR
//!   and its own redistributor frame;
//! * the **SPCR** gives the console UART the firmware was already using
//!   for redirection, which is the same port the kernel takes over;
//! * the **DSDT** (plus any SSDTs) describes everything else as AML
//!   device objects, so the virtio-mmio transports are found by
//!   evaluating `_HID` and `_CRS`.
//!
//! The calendar is the one thing an ACPI-described machine does not
//! hand over here. A PL031 is an AMBA primecell with no ACPI hardware
//! ID — Linux's own driver binds it from the device tree only — and the
//! ACPI answer is the Time and Alarm Device, which this kernel does not
//! implement. [`describe`] reports no RTC device; the bootloader can
//! still hand the kernel a calendar sample from the firmware-owned RTC.
//!
//! Concurrency contract: table discovery and [`describe`] run on the
//! bootstrap processor during bring-up, before any secondary is started.
//! The AML interpreter and its [`NotifyRecorder`] are returned in
//! [`AcpiRuntime`] and handed to the bootstrap-pinned processor hotplug
//! task (`crate::hotplug`), so AML evaluation still has one thread of
//! control on the bootstrap processor for the life of the machine.

use acpi::address::AddressSpace;
use acpi::aml::AmlError;
use acpi::aml::namespace::{AmlName, NamespaceLevel};
use acpi::aml::object::Object;
use acpi::aml::resource::{self, AddressSpaceResourceType, MemoryRangeDescriptor, Resource};
use acpi::platform::PciConfigRegions;
use acpi::sdt::Signature;
use acpi::sdt::fadt::Fadt;
use acpi::sdt::madt::Madt;
use acpi::sdt::spcr::Spcr;
use acpi::{AcpiTables, Handle, Handler, PciAddress, RawPhysicalMapping};
use alloc::string::String;
use alloc::vec::Vec;
use arm_gic::Trigger;
use core::str::FromStr;
use helios_firmware::{
    AcpiNuma, FirmwareIommuError, FirmwareNumaError, GiccUidKey, MadtGicError,
    PossibleGiccProcessor, ProcessorIdentities, VIOT_SIGNATURE, VirtioIommuTopology,
    parse_madt_gic, parse_viot, possible_gicc_processors,
};
use helios_hal::cpu::Timebase;
use helios_tpm::{AcpiTpm2, AcpiTpm2Locality, InterfaceDescription};
use thiserror::Error;

use super::{
    ConsoleDescription, GicDescription, MAX_PROCESSORS, MmioRegion, PciHostDescription,
    PciMemoryWindowDesc, PlatformDescription, PlatformSource, PsciConduit, RedistributorAffinity,
    Slots, SpiInterrupt, TpmDescription, VirtioMmioSlot,
};

/// The first 32 INTIDs are software-generated and private peripheral
/// interrupts; ACPI's global system interrupt vector for a shared
/// peripheral interrupt is `32 + SPI index`.
const FIRST_SPI_INTID: u32 = 32;

/// `_HID` of QEMU's virtio-mmio transport, an ARM Linaro identifier.
const VIRTIO_MMIO_HID: &str = "LNRO0005";

/// `_HID` of a PCI Express / PCI root host bridge.
const PCI_EXPRESS_ROOT_HID: &str = "PNP0A08";
const PCI_ROOT_HID: &str = "PNP0A03";

/// `_HID` of a TPM 2.0 device object (TCG ACPI Specification, "TPM 2.0
/// device object"; QEMU's `TPM0`).
const TPM_HID: &str = "MSFT0101";

const TPM2_SIGNATURE: &str = "TPM2";

/// The `acpi` crate's own errors, plus the ones this decode adds.
#[derive(Debug, Error)]
pub(crate) enum AcpiError {
    #[error("the ACPI tables could not be read: {0:?}")]
    Tables(acpi::AcpiError),
    #[error("the ACPI tables contain no {0:?} table")]
    MissingTable(Signature),
    #[error("the SPCR declares no console: the firmware redirects to no serial port")]
    NoConsole,
    #[error(
        "the SPCR names no global system interrupt for the console UART; the debug console could \
         only be polled"
    )]
    ConsoleInterruptMissing,
    #[error(
        "the SPCR console is in address space {0:?}; AArch64 consoles are memory mapped and this \
         kernel has no other way to reach one"
    )]
    ConsoleAddressSpace(AddressSpace),
    #[error(transparent)]
    MadtGic(#[from] MadtGicError),
    #[error("interpreting the DSDT failed: {0:?}")]
    Aml(AmlError),
    #[error(transparent)]
    Namespace(helios_acpi::NamespaceError),
    #[error("the {0} device's _CRS declares no {1}")]
    ResourceMissing(String, &'static str),
    #[error("the {0} device's _CRS declares {1} interrupts; exactly one is required")]
    InterruptCount(String, usize),
    #[error(
        "global system interrupt {0} is below the first shared peripheral interrupt; only SPIs \
         can be routed to a processor"
    )]
    NotAnSpi(u32),
    #[error("the ACPI TPM2 table is malformed: {0}")]
    Tpm2(helios_tpm::AcpiTpm2Error),
    #[error(
        "the ACPI TPM2 table names the FIFO interface, and the DSDT has no MSFT0101 device whose \
         _CRS says where it is"
    )]
    Tpm2WithoutDevice,
    #[error("the ACPI VIOT table is invalid: {0}")]
    Viot(#[from] FirmwareIommuError),
}

/// The handler this backend's AML interpreter runs through, queuing every
/// AML `Notify` for the processor-hotplug task.
pub(crate) type NotifyingAcpiHandler = helios_acpi::NotifyRecorder<Aarch64AcpiHandler>;

/// The AML interpreter this backend builds and retains for runtime GED events.
pub(crate) type AcpiNamespace = helios_acpi::Interpreter<NotifyingAcpiHandler>;

/// The retained AML namespace and its notification recorder, handed from
/// [`describe`] to the bootstrap-pinned processor-hotplug task.
pub(crate) struct AcpiRuntime {
    pub(crate) namespace: AcpiNamespace,
    pub(crate) recorder: NotifyingAcpiHandler,
}

type Interpreter = AcpiNamespace;

/// The ACPI tables Limine's RSDP led to.
pub(crate) struct AcpiPlatformTables {
    tables: AcpiTables<Aarch64AcpiHandler>,
    handler: Aarch64AcpiHandler,
}

/// Opens the tables at the given RSDP.
pub(super) fn open(rsdp: usize) -> Result<AcpiPlatformTables, AcpiError> {
    let handler = Aarch64AcpiHandler {
        physical_memory_offset: crate::physical_memory_offset(),
        timebase: crate::timebase(),
        bootstrap_mpidr: crate::read_mpidr_affinity(),
    };
    // SAFETY: the address is the one the bootloader read out of the EFI
    // configuration table, and `from_rsdp` validates the signature and
    // checksum before trusting anything it points at.
    let tables =
        unsafe { AcpiTables::from_rsdp(handler.clone(), rsdp) }.map_err(AcpiError::Tables)?;
    Ok(AcpiPlatformTables { tables, handler })
}

/// The machine's NUMA description from the SRAT and SLIT, each processor
/// keyed by the ACPI processor UID its MADT GICC entry pairs with its
/// MPIDR.
///
/// Allocation-free, so this runs before the kernel has a heap: every
/// table is read in place through its mapping.
pub(super) fn numa<Identities: ProcessorIdentities>(
    tables: &AcpiPlatformTables,
    identities: Identities,
) -> Result<
    AcpiNuma<Aarch64AcpiHandler, Identities, GiccUidKey<Aarch64AcpiHandler>>,
    FirmwareNumaError,
> {
    let key = GiccUidKey::new(&tables.tables)?;
    AcpiNuma::new(&tables.tables, identities, key)
}

/// The console the firmware was redirecting to, from the SPCR.
///
/// Allocation-free, so this can run before the kernel has a heap: the
/// SPCR is a fixed-layout table read straight out of the mapping.
pub(super) fn console(tables: &AcpiPlatformTables) -> Result<ConsoleDescription, AcpiError> {
    let spcr = tables
        .tables
        .find_table::<Spcr>()
        .ok_or(AcpiError::MissingTable(Signature::SPCR))?;
    let address = spcr
        .base_address()
        .ok_or(AcpiError::NoConsole)?
        .map_err(AcpiError::Tables)?;
    if address.address_space != AddressSpace::SystemMemory {
        return Err(AcpiError::ConsoleAddressSpace(address.address_space));
    }
    let interrupt = spcr
        .global_system_interrupt()
        .ok_or(AcpiError::ConsoleInterruptMissing)
        .and_then(spi_from_gsiv)?;
    Ok(ConsoleDescription {
        region: MmioRegion {
            base: address.address as usize,
            // The SPCR names the register block but not its length; a
            // PL011's registers fit in the one page every AArch64 MMIO
            // mapping in this backend is made of.
            size: crate::PAGE_BYTES,
        },
        // A UART line is edge-triggered nowhere on this platform, and
        // the SPCR's interrupt-type flags say nothing about trigger
        // mode.
        interrupt: SpiInterrupt {
            number: interrupt,
            trigger: Trigger::Level,
        },
    })
}

/// Every usable (enabled or online-capable) processor listed in the MADT
/// GICC entries, in table order.
///
/// Allocation-free, so this runs before the kernel has a heap to size the
/// possible processor set for NUMA and per-processor structures.
pub(super) fn possible_processors(
    tables: &AcpiPlatformTables,
) -> Result<Slots<PossibleGiccProcessor, MAX_PROCESSORS>, AcpiError> {
    let madt = tables
        .tables
        .find_table::<Madt>()
        .ok_or(AcpiError::MissingTable(Signature::MADT))?;
    let mut found = Slots::new();
    for entry in possible_gicc_processors(madt.get()) {
        found.push(entry, "MADT GICC processors");
    }
    Ok(found)
}

/// The GIC from the MADT and the devices from the DSDT, returning the
/// populated AML namespace and notification recorder for runtime GED
/// evaluation.
///
/// Runs after the kernel heap and VMM direct-map helpers exist so AML
/// `_CRS` / `SystemMemory` accesses can map any unmapped MMIO window.
pub(super) fn describe(
    tables: &AcpiPlatformTables,
    console: ConsoleDescription,
) -> Result<(PlatformDescription, AcpiRuntime), AcpiError> {
    let gic = gic(tables)?;
    let recorder = helios_acpi::NotifyRecorder::new(tables.handler.clone());
    let interpreter = load_namespace(tables, &recorder)?;
    let mut virtio = Slots::new();
    let mut tpm_device = None;
    let mut pci_root_device = None;
    for (name, hid) in devices(&interpreter)? {
        if hid == VIRTIO_MMIO_HID {
            let (region, interrupt) = memory_and_interrupt_resource(&interpreter, &name)?;
            virtio.push(
                VirtioMmioSlot { region, interrupt },
                "virtio-mmio transports",
            );
        } else if hid == TPM_HID {
            tpm_device = Some(name);
        } else if (hid == PCI_EXPRESS_ROOT_HID || hid == PCI_ROOT_HID) && pci_root_device.is_none()
        {
            pci_root_device = Some(name);
        }
    }
    let pci = pci_host(tables, &interpreter, pci_root_device.as_ref())?;
    let iommu = viot(tables)?;
    let tpm = tpm(tables, &interpreter, tpm_device.as_ref())?;
    // Discard any notifications emitted while walking static boot resources.
    let _ = recorder.take();
    Ok((
        PlatformDescription {
            source: PlatformSource::Acpi,
            console,
            gic,
            psci: psci(tables)?,
            // See the module comment: ACPI describes a calendar through the
            // Time and Alarm Device, not through the PL031 the device-tree
            // path finds.
            rtc: None,
            virtio,
            pci,
            iommu,
            // The AML walk above looks for virtio transports specifically,
            // by their hardware id. Naming every other device in the
            // namespace, deciding which the kernel does not drive, and
            // reading each one's interrupt out of its `_CRS` is a second
            // enumeration, and this description says what it knows rather
            // than guessing: an ACPI-described machine offers no grantable
            // device yet.
            grantable: Slots::new(),
            tpm,
            // ACPI has no counterpart to the device tree's
            // `/chosen/rng-seed`, so an ACPI-described machine starts from
            // the processor's own random source alone until the entropy
            // device joins it.
            boot_entropy_seed: None,
        },
        AcpiRuntime {
            namespace: interpreter,
            recorder,
        },
    ))
}

/// Discovers the PCIe ECAM host bridge from `MCFG` together with the root
/// bridge device's `_CRS` memory windows and `_PRT` INTx routing table.
fn pci_host(
    tables: &AcpiPlatformTables,
    interpreter: &Interpreter,
    bridge: Option<&AmlName>,
) -> Result<Option<PciHostDescription>, AcpiError> {
    let Some(bridge) = bridge else {
        return Ok(None);
    };
    let config_regions = match PciConfigRegions::new(&tables.tables) {
        Ok(regions) => regions,
        Err(acpi::AcpiError::TableNotFound(_)) => return Ok(None),
        Err(error) => return Err(AcpiError::Tables(error)),
    };
    let segment = match interpreter
        .evaluate_if_present(child(bridge, "_SEG")?, Vec::new())
        .map_err(AcpiError::Aml)?
    {
        Some(object) => match *object {
            Object::Integer(value) => value as u16,
            _ => 0,
        },
        None => 0,
    };
    let Some(region) = config_regions
        .regions
        .iter()
        .find(|entry| entry.pci_segment_group == segment)
    else {
        return Ok(None);
    };

    let mut memory_windows = Slots::new();
    for entry in current_resources(interpreter, bridge)? {
        if let Resource::AddressSpace(descriptor) = entry
            && descriptor.resource_type == AddressSpaceResourceType::MemoryRange
        {
            let pci_base = descriptor.address_range.0;
            let size = if descriptor.length != 0 {
                descriptor.length
            } else {
                descriptor
                    .address_range
                    .1
                    .saturating_sub(descriptor.address_range.0)
                    .saturating_add(1)
            };
            if size == 0 {
                continue;
            }
            let cpu_base = pci_base.wrapping_add(descriptor.translation_offset);
            memory_windows.push(
                PciMemoryWindowDesc {
                    pci_base,
                    cpu_base,
                    size,
                },
                "PCI memory windows",
            );
        }
    }
    if memory_windows.len() == 0 {
        return Err(AcpiError::ResourceMissing(
            alloc::format!("{bridge}"),
            "PCI memory window",
        ));
    }

    let mut intx = [[None; 4]; 32];
    let prt_path = child(bridge, "_PRT")?;
    if let Some(prt) = interpreter
        .evaluate_if_present(prt_path.clone(), Vec::new())
        .map_err(AcpiError::Aml)?
    {
        decode_prt(&prt, &prt_path, interpreter, &mut intx)?;
    }

    Ok(Some(PciHostDescription {
        ecam_base: region.base_address as usize,
        segment: region.pci_segment_group,
        bus_start: region.bus_number_start,
        bus_end: region.bus_number_end,
        memory_windows,
        intx,
    }))
}

/// Decodes an evaluated `_PRT` package (ACPI 6.5 §6.2.13) into the root-bus
/// `[device][pin]` GICv3 SPI routing table, supporting both direct GSIs and
/// PCI interrupt link objects.
fn decode_prt(
    prt: &Object,
    prt_path: &AmlName,
    interpreter: &Interpreter,
    intx: &mut [[Option<SpiInterrupt>; 4]; 32],
) -> Result<(), AcpiError> {
    let Object::Package(entries) = prt else {
        return Err(AcpiError::Aml(AmlError::PrtInvalidAddress));
    };
    for entry in entries {
        let Object::Package(fields) = &**entry else {
            return Err(AcpiError::Aml(AmlError::PrtInvalidAddress));
        };
        if fields.len() < 4 {
            return Err(AcpiError::Aml(AmlError::PrtInvalidAddress));
        }
        let Object::Integer(address) = *fields[0] else {
            return Err(AcpiError::Aml(AmlError::PrtInvalidAddress));
        };
        let device = ((address >> 16) & 0xffff) as usize;
        let function = (address & 0xffff) as u16;
        if device >= 32 || (function != 0xffff && function != 0) {
            continue;
        }
        let Object::Integer(pin) = *fields[1] else {
            return Err(AcpiError::Aml(AmlError::PrtInvalidPin));
        };
        let Ok(pin_index) = usize::try_from(pin) else {
            return Err(AcpiError::Aml(AmlError::PrtInvalidPin));
        };
        if pin_index >= 4 {
            return Err(AcpiError::Aml(AmlError::PrtInvalidPin));
        }

        let source = fields[2].clone().unwrap_reference();
        let link_object = match &*source {
            Object::NamePath { name, scope } => Some(
                interpreter
                    .namespace
                    .lock()
                    .search_for_level(name, scope)
                    .map_err(AcpiError::Aml)?,
            ),
            Object::String(name) => {
                let parsed = AmlName::from_str(name).map_err(AcpiError::Aml)?;
                Some(
                    interpreter
                        .namespace
                        .lock()
                        .search_for_level(&parsed, prt_path)
                        .map_err(AcpiError::Aml)?,
                )
            }
            _ => None,
        };

        let interrupt = match link_object {
            Some(link_name) => {
                let resources = current_resources(interpreter, &link_name)?;
                let irq = resources
                    .iter()
                    .find_map(|item| match item {
                        Resource::Irq(irq) => Some(irq),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        AcpiError::ResourceMissing(alloc::format!("{link_name}"), "interrupt")
                    })?;
                let &[gsiv] = irq.irqs.as_slice() else {
                    return Err(AcpiError::InterruptCount(
                        alloc::format!("{link_name}"),
                        irq.irqs.len(),
                    ));
                };
                SpiInterrupt {
                    number: spi_from_gsiv(gsiv)?,
                    trigger: match irq.trigger {
                        resource::InterruptTrigger::Edge => Trigger::Edge,
                        resource::InterruptTrigger::Level => Trigger::Level,
                    },
                }
            }
            None => {
                if !matches!(*source, Object::Integer(0)) {
                    return Err(AcpiError::Aml(AmlError::PrtInvalidSource));
                }
                let Object::Integer(gsi) = *fields[3] else {
                    return Err(AcpiError::Aml(AmlError::PrtInvalidGsi));
                };
                let gsiv =
                    u32::try_from(gsi).map_err(|_| AcpiError::Aml(AmlError::PrtInvalidGsi))?;
                SpiInterrupt {
                    number: spi_from_gsiv(gsiv)?,
                    trigger: Trigger::Level,
                }
            }
        };
        intx[device][pin_index] = Some(interrupt);
    }
    Ok(())
}

/// Parses the ACPI `VIOT` table into a [`VirtioIommuTopology`], if present.
fn viot(tables: &AcpiPlatformTables) -> Result<Option<VirtioIommuTopology>, AcpiError> {
    let Some((physical_address, header)) = tables
        .tables
        .table_headers()
        .find(|(_, header)| header.signature.as_str() == VIOT_SIGNATURE)
    else {
        return Ok(None);
    };
    let length = header.length as usize;
    // SAFETY: `physical_address` and `length` come from the RSDT entry the
    // firmware published, and firmware tables sit in the direct map.
    let mapping = unsafe {
        tables
            .handler
            .map_physical_region::<u8>(physical_address, length)
    };
    // SAFETY: `bytes` below only reads from `virtual_start` through an
    // immutable slice of the static ACPI table, creating no mutable alias.
    let virtual_start = unsafe { mapping.virtual_start() };
    // SAFETY: `mapping` covers `length` bytes of the static ACPI table in the
    // direct map and `unmap_physical_region` is a no-op.
    let bytes = unsafe { core::slice::from_raw_parts(virtual_start.as_ptr(), length) };
    Ok(Some(parse_viot(bytes)?))
}

/// The TPM the TPM2 table describes, when there is one.
///
/// The table names the interface by its start method. For the CRB it
/// names the control area, whose page is locality 0; for the FIFO
/// interface it names no address, and the `MSFT0101` device's `_CRS`
/// does, which is how QEMU's `virt` publishes its `tpm-tis-device`
/// (`hw/arm/virt-acpi-build.c`, `acpi_dsdt_add_tpm`).
fn tpm(
    tables: &AcpiPlatformTables,
    interpreter: &Interpreter,
    device: Option<&AmlName>,
) -> Result<Option<TpmDescription>, AcpiError> {
    let Some((physical_address, header)) = tables
        .tables
        .table_headers()
        .find(|(_, header)| header.signature.as_str() == TPM2_SIGNATURE)
    else {
        return Ok(None);
    };
    // `SdtHeader` is packed, so the field is copied out first.
    let length = header.length as usize;
    // SAFETY: `physical_address` and `length` come from the RSDT entry the
    // firmware published, and firmware tables sit in the direct map.
    let mapping = unsafe {
        tables
            .handler
            .map_physical_region::<u8>(physical_address, length)
    };
    // SAFETY: `bytes` below only reads from `virtual_start` through an
    // immutable slice of the static ACPI table, creating no mutable alias.
    let virtual_start = unsafe { mapping.virtual_start() };
    // SAFETY: `mapping` covers `length` bytes of the static ACPI table in the
    // direct map and `unmap_physical_region` is a no-op.
    let bytes = unsafe { core::slice::from_raw_parts(virtual_start.as_ptr(), length) };
    let table = AcpiTpm2::parse(bytes).map_err(AcpiError::Tpm2)?;
    let interface = InterfaceDescription::AcpiStartMethod(table.start_method());
    Ok(Some(match table.locality().map_err(AcpiError::Tpm2)? {
        AcpiTpm2Locality::Crb { base } => TpmDescription::Described { base, interface },
        AcpiTpm2Locality::Fifo => {
            let device = device.ok_or(AcpiError::Tpm2WithoutDevice)?;
            TpmDescription::Described {
                base: memory_resource(interpreter, device)?.base as u64,
                interface,
            }
        }
        AcpiTpm2Locality::Unsupported { start_method } => {
            TpmDescription::Unsupported { start_method }
        }
    }))
}

fn gic(tables: &AcpiPlatformTables) -> Result<GicDescription, AcpiError> {
    let madt = tables
        .tables
        .find_table::<Madt>()
        .ok_or(AcpiError::MissingTable(Signature::MADT))?;
    let parsed = parse_madt_gic(madt.get())?;
    let mut redistributor_regions = Slots::new();
    for region in parsed.redistributor_regions {
        redistributor_regions.push(
            MmioRegion {
                base: region.base as usize,
                size: region.size as usize,
            },
            "GIC redistributor discovery ranges",
        );
    }
    let mut redistributors = Slots::new();
    for entry in parsed.redistributors {
        redistributors.push(
            RedistributorAffinity {
                mpidr: entry.mpidr,
                base: entry.base as usize,
            },
            "processors",
        );
    }
    Ok(GicDescription {
        distributor: MmioRegion {
            base: parsed.distributor_base as usize,
            // The MADT gives the distributor's base but not its
            // length: GICD_* registers occupy a fixed 64KiB
            // frame in every GIC architecture version.
            size: GICD_FRAME_BYTES,
        },
        redistributor_regions,
        redistributors,
    })
}

/// A GICD register frame is 64KiB in every GIC architecture version.
const GICD_FRAME_BYTES: usize = 0x1_0000;

/// The PSCI conduit the FADT's ARM boot architecture flags declare.
fn psci(tables: &AcpiPlatformTables) -> Result<Option<PsciConduit>, AcpiError> {
    let fadt = tables
        .tables
        .find_table::<Fadt>()
        .ok_or(AcpiError::MissingTable(Signature::FADT))?;
    let flags = fadt.arm_boot_arch;
    Ok(flags.implements_psci().then(|| {
        if flags.use_hvc_as_psci_conduit() {
            PsciConduit::Hvc
        } else {
            PsciConduit::Smc
        }
    }))
}

/// Loads the DSDT and every SSDT into a fresh AML namespace.
///
/// On the hardware-reduced ACPI that every AArch64 platform uses, the
/// PM1 blocks are absent and map to an empty system-IO address that the
/// register block never touches. Constructing them is what the
/// interpreter's `Store` opcode needs to exist; nothing here reads or
/// writes them.
fn load_namespace(
    tables: &AcpiPlatformTables,
    recorder: &NotifyingAcpiHandler,
) -> Result<Interpreter, AcpiError> {
    helios_acpi::load_namespace(&tables.tables, recorder).map_err(AcpiError::Namespace)
}

/// Every device object in the namespace that names a hardware ID,
/// paired with that ID.
fn devices(interpreter: &Interpreter) -> Result<Vec<(AmlName, String)>, AcpiError> {
    let mut named = Vec::new();
    interpreter
        .namespace
        .lock()
        .traverse(|name, level: &NamespaceLevel| {
            if level.kind == acpi::aml::namespace::NamespaceLevelKind::Device {
                named.push(name.clone());
            }
            Ok(true)
        })
        .map_err(AcpiError::Aml)?;
    let mut devices = Vec::with_capacity(named.len());
    for name in named {
        let hid = child(&name, "_HID")?;
        let Some(object) = interpreter
            .evaluate_if_present(hid, Vec::new())
            .map_err(AcpiError::Aml)?
        else {
            continue;
        };
        match &*object {
            Object::String(hid) => devices.push((name, hid.clone())),
            // PCI root bridges (e.g. QEMU's `PCI0`) spell `_HID` as a
            // compressed EISA integer (`EISAID("PNP0A08")`).
            Object::Integer(raw) => {
                if let Some(hid) = decode_eisa_id(*raw) {
                    devices.push((name, hid));
                }
            }
            _ => {}
        }
    }
    Ok(devices)
}

/// Decodes an ACPI compressed 32-bit EISA ID (`EISAID("PNP0A08")`) into its
/// 7-character ASCII identifier.
fn decode_eisa_id(raw: u64) -> Option<String> {
    let bytes = u32::try_from(raw).ok()?.to_le_bytes();
    let c0 = ((bytes[0] >> 2) & 0x1f) + b'@';
    let c1 = (((bytes[0] & 0x03) << 3) | ((bytes[1] >> 5) & 0x07)) + b'@';
    let c2 = (bytes[1] & 0x1f) + b'@';
    if !c0.is_ascii_uppercase() || !c1.is_ascii_uppercase() || !c2.is_ascii_uppercase() {
        return None;
    }
    let product = u16::from_be_bytes([bytes[2], bytes[3]]);
    Some(alloc::format!(
        "{}{}{}{:04X}",
        c0 as char,
        c1 as char,
        c2 as char,
        product
    ))
}

/// The single fixed memory range a device's `_CRS` declares.
fn memory_resource(interpreter: &Interpreter, device: &AmlName) -> Result<MmioRegion, AcpiError> {
    let resources = current_resources(interpreter, device)?;
    resources
        .iter()
        .find_map(|entry| match entry {
            Resource::MemoryRange(MemoryRangeDescriptor::FixedLocation {
                base_address,
                range_length,
                ..
            }) => Some(MmioRegion {
                base: *base_address as usize,
                size: *range_length as usize,
            }),
            _ => None,
        })
        .ok_or_else(|| AcpiError::ResourceMissing(alloc::format!("{device}"), "memory range"))
}

/// The fixed memory range and the interrupt a device's `_CRS` declares.
fn memory_and_interrupt_resource(
    interpreter: &Interpreter,
    device: &AmlName,
) -> Result<(MmioRegion, SpiInterrupt), AcpiError> {
    let region = memory_resource(interpreter, device)?;
    let resources = current_resources(interpreter, device)?;
    let irq = resources
        .iter()
        .find_map(|entry| match entry {
            Resource::Irq(irq) => Some(irq),
            _ => None,
        })
        .ok_or_else(|| AcpiError::ResourceMissing(alloc::format!("{device}"), "interrupt"))?;
    let &[gsiv] = irq.irqs.as_slice() else {
        return Err(AcpiError::InterruptCount(
            alloc::format!("{device}"),
            irq.irqs.len(),
        ));
    };
    Ok((
        region,
        SpiInterrupt {
            number: spi_from_gsiv(gsiv)?,
            trigger: match &irq.trigger {
                resource::InterruptTrigger::Edge => Trigger::Edge,
                resource::InterruptTrigger::Level => Trigger::Level,
            },
        },
    ))
}

fn current_resources(
    interpreter: &Interpreter,
    device: &AmlName,
) -> Result<Vec<Resource>, AcpiError> {
    let crs = interpreter
        .evaluate(child(device, "_CRS")?, Vec::new())
        .map_err(AcpiError::Aml)?;
    resource::resource_descriptor_list(crs).map_err(AcpiError::Aml)
}

fn child(device: &AmlName, segment: &str) -> Result<AmlName, AcpiError> {
    AmlName::from_str(segment)
        .and_then(|segment| segment.resolve(device))
        .map_err(AcpiError::Aml)
}

pub(crate) fn spi_from_gsiv(gsiv: u32) -> Result<u32, AcpiError> {
    gsiv.checked_sub(FIRST_SPI_INTID)
        .ok_or(AcpiError::NotAnSpi(gsiv))
}

/// Reaches physical memory through the bootloader's direct map.
///
/// Every address the ACPI tables name is either firmware memory, which
/// Limine leaves in the higher-half direct map, or a device register
/// window, which the caller maps before it is touched. Nothing here
/// creates a mapping, so `unmap_physical_region` has nothing to undo.
#[derive(Clone)]
pub(crate) struct Aarch64AcpiHandler {
    physical_memory_offset: usize,
    timebase: Timebase,
    /// Affinity of the processor the interpreter is allowed to run on;
    /// see the mutex hooks below.
    bootstrap_mpidr: usize,
}

impl Aarch64AcpiHandler {
    fn physical_to_virtual<T>(&self, physical_address: usize) -> core::ptr::NonNull<T> {
        let virtual_address = physical_address
            .checked_add(self.physical_memory_offset)
            .unwrap_or_else(|| panic!("ACPI physical mapping overflow at {physical_address:#x}"));
        core::ptr::NonNull::new(virtual_address as *mut T)
            .unwrap_or_else(|| panic!("ACPI physical mapping produced a null virtual pointer"))
    }
}

impl Handler for Aarch64AcpiHandler {
    unsafe fn map_physical_region<T>(
        &self,
        physical_address: usize,
        size: usize,
    ) -> RawPhysicalMapping<T> {
        let virtual_start = self.physical_to_virtual(physical_address);
        // SAFETY: the virtual address is the direct-map alias of the
        // physical range, which no other mapping of this handler aliases
        // mutably, and `unmap_physical_region` has nothing to undo.
        unsafe { RawPhysicalMapping::new(physical_address, virtual_start, size, size) }
    }

    unsafe fn unmap_physical_region<T>(&self, _region: RawPhysicalMapping<T>) {}

    fn read_u8(&self, address: usize) -> u8 {
        let virt = crate::vmm::ensure_acpi_memory(address, 1, self.physical_memory_offset);
        // SAFETY: `ensure_acpi_memory` mapped the physical ACPI SystemMemory
        // location into the direct map as readable memory or Device-nGnRnE.
        unsafe { (virt as *const u8).read_volatile() }
    }

    fn read_u16(&self, address: usize) -> u16 {
        let virt = crate::vmm::ensure_acpi_memory(address, 2, self.physical_memory_offset);
        // SAFETY: `ensure_acpi_memory` mapped the physical ACPI SystemMemory
        // location into the direct map as readable memory or Device-nGnRnE.
        unsafe { (virt as *const u16).read_volatile() }
    }

    fn read_u32(&self, address: usize) -> u32 {
        let virt = crate::vmm::ensure_acpi_memory(address, 4, self.physical_memory_offset);
        // SAFETY: `ensure_acpi_memory` mapped the physical ACPI SystemMemory
        // location into the direct map as readable memory or Device-nGnRnE.
        unsafe { (virt as *const u32).read_volatile() }
    }

    fn read_u64(&self, address: usize) -> u64 {
        let virt = crate::vmm::ensure_acpi_memory(address, 8, self.physical_memory_offset);
        // SAFETY: `ensure_acpi_memory` mapped the physical ACPI SystemMemory
        // location into the direct map as readable memory or Device-nGnRnE.
        unsafe { (virt as *const u64).read_volatile() }
    }

    fn write_u8(&self, address: usize, value: u8) {
        let virt = crate::vmm::ensure_acpi_memory(address, 1, self.physical_memory_offset);
        // SAFETY: `ensure_acpi_memory` mapped the physical ACPI SystemMemory
        // location into the direct map as writable memory or Device-nGnRnE.
        unsafe { (virt as *mut u8).write_volatile(value) }
    }

    fn write_u16(&self, address: usize, value: u16) {
        let virt = crate::vmm::ensure_acpi_memory(address, 2, self.physical_memory_offset);
        // SAFETY: `ensure_acpi_memory` mapped the physical ACPI SystemMemory
        // location into the direct map as writable memory or Device-nGnRnE.
        unsafe { (virt as *mut u16).write_volatile(value) }
    }

    fn write_u32(&self, address: usize, value: u32) {
        let virt = crate::vmm::ensure_acpi_memory(address, 4, self.physical_memory_offset);
        // SAFETY: `ensure_acpi_memory` mapped the physical ACPI SystemMemory
        // location into the direct map as writable memory or Device-nGnRnE.
        unsafe { (virt as *mut u32).write_volatile(value) }
    }

    fn write_u64(&self, address: usize, value: u64) {
        let virt = crate::vmm::ensure_acpi_memory(address, 8, self.physical_memory_offset);
        // SAFETY: `ensure_acpi_memory` mapped the physical ACPI SystemMemory
        // location into the direct map as writable memory or Device-nGnRnE.
        unsafe { (virt as *mut u64).write_volatile(value) }
    }

    fn read_io_u8(&self, port: u16) -> u8 {
        panic!("AArch64 has no I/O port space; ACPI asked to read port {port:#x}")
    }

    fn read_io_u16(&self, port: u16) -> u16 {
        panic!("AArch64 has no I/O port space; ACPI asked to read port {port:#x}")
    }

    fn read_io_u32(&self, port: u16) -> u32 {
        panic!("AArch64 has no I/O port space; ACPI asked to read port {port:#x}")
    }

    fn write_io_u8(&self, port: u16, _value: u8) {
        panic!("AArch64 has no I/O port space; ACPI asked to write port {port:#x}")
    }

    fn write_io_u16(&self, port: u16, _value: u16) {
        panic!("AArch64 has no I/O port space; ACPI asked to write port {port:#x}")
    }

    fn write_io_u32(&self, port: u16, _value: u32) {
        panic!("AArch64 has no I/O port space; ACPI asked to write port {port:#x}")
    }

    fn read_pci_u8(&self, address: PciAddress, offset: u16) -> u8 {
        panic!("ACPI asked to read PCI config {address:?}+{offset:#x} before the host bridge is up")
    }

    fn read_pci_u16(&self, address: PciAddress, offset: u16) -> u16 {
        panic!("ACPI asked to read PCI config {address:?}+{offset:#x} before the host bridge is up")
    }

    fn read_pci_u32(&self, address: PciAddress, offset: u16) -> u32 {
        panic!("ACPI asked to read PCI config {address:?}+{offset:#x} before the host bridge is up")
    }

    fn write_pci_u8(&self, address: PciAddress, offset: u16, _value: u8) {
        panic!(
            "ACPI asked to write PCI config {address:?}+{offset:#x} before the host bridge is up"
        )
    }

    fn write_pci_u16(&self, address: PciAddress, offset: u16, _value: u16) {
        panic!(
            "ACPI asked to write PCI config {address:?}+{offset:#x} before the host bridge is up"
        )
    }

    fn write_pci_u32(&self, address: PciAddress, offset: u16, _value: u32) {
        panic!(
            "ACPI asked to write PCI config {address:?}+{offset:#x} before the host bridge is up"
        )
    }

    fn nanos_since_boot(&self) -> u64 {
        self.timebase.ticks_to_nanos(crate::read_counter())
    }

    fn stall(&self, microseconds: u64) {
        let ticks = self
            .timebase
            .frequency()
            .saturating_mul(microseconds)
            .wrapping_div(1_000_000);
        let deadline = crate::read_counter().saturating_add(ticks);
        while crate::read_counter() < deadline {
            core::hint::spin_loop();
        }
    }

    fn sleep(&self, milliseconds: u64) {
        self.stall(milliseconds.saturating_mul(1_000));
    }

    /// AML mutexes need no state on this platform, and the handle is
    /// therefore the same for every one of them.
    ///
    /// A mutex exists to keep two threads of control out of the same
    /// AML region. The interpreter this backend builds has exactly one:
    /// during bring-up it runs inside [`describe`] on the bootstrap
    /// processor before any secondary starts, and afterwards it is owned
    /// exclusively by the bootstrap-pinned processor-hotplug task, which
    /// runs each AML evaluation synchronously without yielding. With one
    /// thread of control, every acquire succeeds immediately — including
    /// the recursive acquire AML is allowed to make — and every release
    /// has nothing to hand over. [`Self::acquire`] asserts the invariant
    /// rather than assuming it, so an interpreter that ever ran
    /// somewhere else would fail here instead of silently losing mutual
    /// exclusion.
    fn create_mutex(&self) -> Handle {
        Handle(0)
    }

    fn acquire(&self, _mutex: Handle, _timeout: u16) -> Result<(), AmlError> {
        assert!(
            crate::read_mpidr_affinity() == self.bootstrap_mpidr,
            "the AML interpreter ran outside the bootstrap processor, where its mutexes \
             would no longer provide mutual exclusion"
        );
        Ok(())
    }

    fn release(&self, _mutex: Handle) {}
}
