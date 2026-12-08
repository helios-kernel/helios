//! x86 PCI adaptation: legacy (0xCF8/0xCFC) configuration access, bus
//! enumeration, BAR mapping and MSI-X vector binding.
//!
//! q35 exposes every device Helios cares about through segment 0, so the
//! legacy configuration mechanism is sufficient and avoids depending on
//! the ACPI MCFG table for device discovery. Extended (>0xff) config
//! space is only needed by the watchdog, which keeps its own ECAM
//! accessor.

use alloc::vec::Vec;
use core::ptr::NonNull;

use helios_hal::io::{IoError, IoResult};
use helios_virtio::{DeviceType, PciMmioMapper};
use pci_types::capability::PciCapability;
use pci_types::{
    Bar, CommandRegister, ConfigRegionAccess, EndpointHeader, PciAddress, PciHeader,
    PciPciBridgeHeader,
};
use x86_64::instructions::port::{PortReadOnly, PortWriteOnly};

const PCI_CONFIG_ADDRESS_PORT: u16 = 0x0cf8;
const PCI_CONFIG_DATA_PORT: u16 = 0x0cfc;
const PCI_INVALID_VENDOR_ID: u16 = 0xffff;
const PCI_MAX_DEVICES: u8 = 32;
const PCI_MAX_FUNCTIONS: u8 = 8;

/// Local-APIC message address range used by MSI/MSI-X on x86.
const MSI_ADDRESS_BASE: u64 = 0xfee0_0000;
const MSI_DESTINATION_SHIFT: u32 = 12;

/// MSI-X table entry layout, in bytes.
const MSIX_ENTRY_BYTES: usize = 16;
const MSIX_ENTRY_ADDRESS_LOW: usize = 0x0;
const MSIX_ENTRY_ADDRESS_HIGH: usize = 0x4;
const MSIX_ENTRY_DATA: usize = 0x8;
const MSIX_ENTRY_VECTOR_CONTROL: usize = 0xc;
const MSIX_VECTOR_CONTROL_MASKED: u32 = 1 << 0;

/// The MSI-X table entry Helios binds a single-message function to.
/// One entry per device keeps the interrupt path a single IDT vector,
/// which is all a device whose queues are drained by one processor
/// needs.
pub(crate) const MSIX_VIRTIO_ENTRY: u16 = 0;

/// One assigned memory BAR of a PCI endpoint, sized during enumeration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PciMemoryBar {
    pub(crate) slot: u8,
    pub(crate) base: u64,
    pub(crate) bytes: u64,
    pub(crate) prefetchable: bool,
}

/// PCI capability ID for standard Message Signaled Interrupts (PCI 3.0 §6.8.1).
const PCI_CAP_ID_MSI: u8 = 0x05;
/// PCI status register bit indicating a Capabilities List is present.
const PCI_STATUS_CAP_LIST: u16 = 1 << 4;
/// PCI MSI Message Control bit definitions.
const PCI_MSI_CTRL_ENABLE: u16 = 1 << 0;
const PCI_MSI_CTRL_MME_MASK: u16 = 0b111 << 4;
const PCI_MSI_CTRL_64BIT: u16 = 1 << 7;
const PCI_MSI_CTRL_PVM: u16 = 1 << 8;

/// Standard PCI MSI capability layout of an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PciMsiLayout {
    pub(crate) cap_offset: u8,
    pub(crate) is_64bit: bool,
    pub(crate) per_vector_mask: bool,
}

/// MSI-X table and PBA placement of a PCI endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PciMsixLayout {
    pub(crate) table_size: u16,
    pub(crate) table_bar: u8,
    pub(crate) table_offset: u32,
    pub(crate) pba_bar: u8,
    pub(crate) pba_offset: u32,
}

/// One MSI-X message: the IDT vector it raises and the local APIC it is
/// delivered to.
///
/// The destination is what makes per-queue vectors worth having — a
/// queue pair's completions are delivered to the processor that drains
/// that pair, instead of to whichever processor owns the function's only
/// vector and then has to hand the work across a core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MsixMessage {
    pub(crate) vector: u8,
    pub(crate) destination_apic_id: u32,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct LegacyPciConfigAccess;

impl LegacyPciConfigAccess {
    pub(crate) const fn new() -> Self {
        Self
    }

    pub(crate) fn read_u8(&self, address: PciAddress, offset: u16) -> u8 {
        let aligned_offset = offset & !0b11;
        let shift = ((offset & 0b11) * 8) as u32;
        // SAFETY: `aligned_offset` is 4-byte aligned and `LegacyPciConfigAccess::read`
        // validates segment 0 and the 256-byte legacy configuration space bounds.
        let word = unsafe { self.read(address, aligned_offset) };
        ((word >> shift) & 0xff) as u8
    }

    pub(crate) fn read_u16(&self, address: PciAddress, offset: u16) -> u16 {
        let aligned_offset = offset & !0b11;
        let shift = ((offset & 0b10) * 8) as u32;
        // SAFETY: `aligned_offset` is 4-byte aligned and `LegacyPciConfigAccess::read`
        // validates segment 0 and the 256-byte legacy configuration space bounds.
        let word = unsafe { self.read(address, aligned_offset) };
        ((word >> shift) & 0xffff) as u16
    }

    pub(crate) fn write_u8(&self, address: PciAddress, offset: u16, value: u8) {
        let aligned_offset = offset & !0b11;
        let shift = ((offset & 0b11) * 8) as u32;
        // SAFETY: `aligned_offset` is 4-byte aligned and `LegacyPciConfigAccess::read`
        // validates segment 0 and the 256-byte legacy configuration space bounds.
        let mut data = unsafe { self.read(address, aligned_offset) };
        data &= !(0xff_u32 << shift);
        data |= u32::from(value) << shift;
        // SAFETY: `aligned_offset` is 4-byte aligned, within the 256-byte legacy
        // configuration space, and read-modify-writes only the target byte.
        unsafe { self.write(address, aligned_offset, data) };
    }

    pub(crate) fn write_u16(&self, address: PciAddress, offset: u16, value: u16) {
        let aligned_offset = offset & !0b11;
        let shift = ((offset & 0b10) * 8) as u32;
        // SAFETY: `aligned_offset` is 4-byte aligned and `LegacyPciConfigAccess::read`
        // validates segment 0 and the 256-byte legacy configuration space bounds.
        let mut data = unsafe { self.read(address, aligned_offset) };
        data &= !(0xffff_u32 << shift);
        data |= u32::from(value) << shift;
        // SAFETY: `aligned_offset` is 4-byte aligned, within the 256-byte legacy
        // configuration space, and read-modify-writes only the target 16-bit word.
        unsafe { self.write(address, aligned_offset, data) };
    }

    fn config_address(address: PciAddress, offset: u16) -> u32 {
        assert!(
            address.segment() == 0,
            "legacy PCI config-space access only supports segment 0, got {}",
            address.segment()
        );
        assert!(
            offset & 0b11 == 0,
            "legacy PCI config-space access requires aligned offsets, got {offset:#x}"
        );
        assert!(
            offset < 0x100,
            "legacy PCI config-space access only supports the first 256 bytes, got {offset:#x}"
        );

        (1_u32 << 31)
            | (u32::from(address.bus()) << 16)
            | (u32::from(address.device()) << 11)
            | (u32::from(address.function()) << 8)
            | u32::from(offset)
    }
}

impl ConfigRegionAccess for LegacyPciConfigAccess {
    unsafe fn read(&self, address: PciAddress, offset: u16) -> u32 {
        let config_address = Self::config_address(address, offset);
        critical_section::with(|_| {
            // SAFETY: `0x0cf8` is the standard x86 PCI configuration address port,
            // and `critical_section::with` serializes the address/data port pair
            // across processors and interrupts.
            unsafe {
                PortWriteOnly::<u32>::new(PCI_CONFIG_ADDRESS_PORT).write(config_address);
            }
            // SAFETY: `0x0cfc` is the standard x86 PCI configuration data port,
            // latched by the preceding address write in this critical section.
            unsafe { PortReadOnly::<u32>::new(PCI_CONFIG_DATA_PORT).read() }
        })
    }

    unsafe fn write(&self, address: PciAddress, offset: u16, value: u32) {
        let config_address = Self::config_address(address, offset);
        critical_section::with(|_| {
            // SAFETY: `0x0cf8` is the standard x86 PCI configuration address port,
            // and `critical_section::with` serializes the address/data port pair
            // across processors and interrupts.
            unsafe {
                PortWriteOnly::<u32>::new(PCI_CONFIG_ADDRESS_PORT).write(config_address);
            }
            // SAFETY: `0x0cfc` is the standard x86 PCI configuration data port,
            // latched by the preceding address write in this critical section,
            // and the caller guarantees this configuration register write is valid.
            unsafe {
                PortWriteOnly::<u32>::new(PCI_CONFIG_DATA_PORT).write(value);
            }
        });
    }
}

/// The x86 PCI root: configuration access plus the HHDM offset every BAR
/// mapping is expressed against.
#[derive(Clone, Copy)]
pub(crate) struct PciRoot {
    access: LegacyPciConfigAccess,
    physical_memory_offset: usize,
}

impl PciRoot {
    pub(crate) const fn new(physical_memory_offset: usize) -> Self {
        Self {
            access: LegacyPciConfigAccess::new(),
            physical_memory_offset,
        }
    }

    pub(crate) fn access(&self) -> LegacyPciConfigAccess {
        self.access
    }

    /// Every function present in segment 0, discovered by walking root bus 0
    /// and following PCI-to-PCI bridges.
    ///
    /// A slot is probed at function 0 alone unless that function is
    /// there and sets the multi-function bit of its header type: the PCI
    /// Local Bus Specification requires every device to implement
    /// function 0 and to set that bit when it implements any other, so
    /// an empty slot costs one configuration read instead of eight.
    /// Following bridges visits only populated buses rather than all 256,
    /// avoiding tens of thousands of hypervisor port-I/O exits at boot.
    fn walk_functions(&self) -> Vec<PciAddress> {
        let mut visited = [0_u64; 4];
        let mut pending = Vec::new();
        let mark_bus = |bus: u8, visited: &mut [u64; 4], pending: &mut Vec<u8>| {
            let word = &mut visited[usize::from(bus / 64)];
            let bit = 1_u64 << (bus % 64);
            if *word & bit == 0 {
                *word |= bit;
                pending.push(bus);
            }
        };

        // Always scan bus 0; if the host bridge at 00:00.0 is multi-function,
        // each present function represents an additional root bus.
        mark_bus(0, &mut visited, &mut pending);
        let root_host = PciHeader::new(PciAddress::new(0, 0, 0, 0));
        if root_host.id(self.access).0 != PCI_INVALID_VENDOR_ID
            && root_host.has_multiple_functions(self.access)
        {
            for function in 1..PCI_MAX_FUNCTIONS {
                let candidate = PciAddress::new(0, 0, 0, function);
                if PciHeader::new(candidate).id(self.access).0 != PCI_INVALID_VENDOR_ID {
                    mark_bus(function, &mut visited, &mut pending);
                }
            }
        }

        let mut found = Vec::new();
        let mut cursor = 0;
        while cursor < pending.len() {
            let bus = pending[cursor];
            cursor += 1;
            for device in 0..PCI_MAX_DEVICES {
                let first = PciAddress::new(0, bus, device, 0);
                let header = PciHeader::new(first);
                let (vendor_id, _) = header.id(self.access);
                if vendor_id == PCI_INVALID_VENDOR_ID {
                    continue;
                }
                let function_count = if header.has_multiple_functions(self.access) {
                    PCI_MAX_FUNCTIONS
                } else {
                    1
                };
                for function in 0..function_count {
                    let address = PciAddress::new(0, bus, device, function);
                    let header = PciHeader::new(address);
                    if function != 0 && header.id(self.access).0 == PCI_INVALID_VENDOR_ID {
                        continue;
                    }
                    found.push(address);
                    if let Some(bridge) = PciPciBridgeHeader::from_header(header, self.access) {
                        let secondary = bridge.secondary_bus_number(self.access);
                        mark_bus(secondary, &mut visited, &mut pending);
                    }
                }
            }
        }
        found
    }

    /// Every virtio function in segment 0, found by one walk of the bus.
    ///
    /// Each device class is looked up in what this returns rather than by
    /// a walk of its own, so boot pays for the bus once however many
    /// classes the backend drives.
    pub(crate) fn virtio_functions(&self) -> VirtioFunctions {
        let all_functions = self.walk_functions();
        let functions = all_functions
            .iter()
            .copied()
            .filter_map(|address| {
                helios_virtio::virtio_pci_device_type(&self.access, address)
                    .map(|device_type| (address, device_type))
            })
            .collect();
        VirtioFunctions {
            root: *self,
            all_functions,
            functions,
        }
    }

    /// Reads the MSI-X capability layout of `address`, or `None` when the
    /// function is not an endpoint or exposes no MSI-X capability.
    pub(crate) fn msix_layout(&self, address: PciAddress) -> Option<PciMsixLayout> {
        let header = PciHeader::new(address);
        let endpoint = EndpointHeader::from_header(header, self.access)?;
        endpoint
            .capabilities(self.access)
            .find_map(|capability| match capability {
                PciCapability::MsiX(msix) => Some(PciMsixLayout {
                    table_size: msix.table_size(),
                    table_bar: msix.table_bar(),
                    table_offset: msix.table_offset(),
                    pba_bar: msix.pba_bar(),
                    pba_offset: msix.pba_offset(),
                }),
                _ => None,
            })
    }

    /// Probes and returns every assigned memory BAR of PCI endpoint `address`.
    ///
    /// Sizing a BAR drives all-ones probe values through it (PCI Local Bus
    /// Specification §6.2.5.1), so memory and I/O decode are disabled for the
    /// duration of the probe and restored afterwards.
    pub(crate) fn memory_bars(&self, address: PciAddress) -> Vec<PciMemoryBar> {
        let header = PciHeader::new(address);
        let Some(mut endpoint) = EndpointHeader::from_header(header, self.access) else {
            return Vec::new();
        };
        let saved_command = endpoint.header().command(self.access);
        endpoint.update_command(self.access, |command| {
            command & !(CommandRegister::MEMORY_ENABLE | CommandRegister::IO_ENABLE)
        });
        let mut bars = Vec::new();
        let mut slot = 0u8;
        while slot < 6 {
            match endpoint.bar(slot, self.access) {
                Some(Bar::Memory32 {
                    address,
                    size,
                    prefetchable,
                }) => {
                    if address != 0 && size != 0 {
                        bars.push(PciMemoryBar {
                            slot,
                            base: u64::from(address),
                            bytes: u64::from(size),
                            prefetchable,
                        });
                    }
                    slot += 1;
                }
                Some(Bar::Memory64 {
                    address,
                    size,
                    prefetchable,
                }) => {
                    if address != 0 && size != 0 {
                        bars.push(PciMemoryBar {
                            slot,
                            base: address,
                            bytes: size,
                            prefetchable,
                        });
                    }
                    slot += 2;
                }
                Some(Bar::Io { .. }) | None => {
                    slot += 1;
                }
            }
        }
        endpoint.update_command(self.access, |_| saved_command);
        bars
    }

    /// Enables or disables memory decode and bus mastering on PCI endpoint
    /// `address`, flushing posted writes with a configuration read-back.
    pub(crate) fn set_bus_master(&self, address: PciAddress, enabled: bool) {
        let header = PciHeader::new(address);
        let Some(mut endpoint) = EndpointHeader::from_header(header, self.access) else {
            return;
        };
        endpoint.update_command(self.access, |command| {
            if enabled {
                command
                    | CommandRegister::MEMORY_ENABLE
                    | CommandRegister::BUS_MASTER_ENABLE
                    | CommandRegister::INTERRUPT_DISABLE
            } else {
                (command & !CommandRegister::BUS_MASTER_ENABLE) | CommandRegister::INTERRUPT_DISABLE
            }
        });
        // Configuration read-back guarantees the command write reached the
        // PCI function before any DMA buffers are returned to the pool.
        let _ = endpoint.header().command(self.access);
    }

    /// Locates the PCI MSI capability (`0x05`) of `address`, if present.
    pub(crate) fn msi_layout(&self, address: PciAddress) -> Option<PciMsiLayout> {
        let header = PciHeader::new(address);
        let status = self.access.read_u16(address, 0x06);
        if status & PCI_STATUS_CAP_LIST == 0 {
            return None;
        }
        EndpointHeader::from_header(header, self.access)?;
        let mut ptr = self.access.read_u8(address, 0x34) & !0b11;
        // Guard against malformed capability loops (PCI config space holds at
        // most 48 4-byte aligned capabilities in 0x40..0x100).
        for _ in 0..48 {
            if ptr < 0x40 {
                break;
            }
            let cap_id = self.access.read_u8(address, u16::from(ptr));
            let next = self.access.read_u8(address, u16::from(ptr) + 1) & !0b11;
            if cap_id == PCI_CAP_ID_MSI {
                let ctrl = self.access.read_u16(address, u16::from(ptr) + 2);
                return Some(PciMsiLayout {
                    cap_offset: ptr,
                    is_64bit: (ctrl & PCI_MSI_CTRL_64BIT) != 0,
                    per_vector_mask: (ctrl & PCI_MSI_CTRL_PVM) != 0,
                });
            }
            ptr = next;
        }
        None
    }

    /// Programs a single-vector PCI MSI capability for `address` targeting
    /// `message` and leaves it masked/disabled until [`Self::set_msi_masked`]
    /// unmasks it.
    pub(crate) fn bind_msi_vector_masked(
        &self,
        address: PciAddress,
        layout: PciMsiLayout,
        message: MsixMessage,
    ) {
        let cap = u16::from(layout.cap_offset);
        // Disable MSI and legacy INTx before writing address/data registers.
        let mut ctrl = self.access.read_u16(address, cap + 2);
        ctrl &= !(PCI_MSI_CTRL_ENABLE | PCI_MSI_CTRL_MME_MASK);
        self.access.write_u16(address, cap + 2, ctrl);

        let message_address =
            MSI_ADDRESS_BASE | (u64::from(message.destination_apic_id) << MSI_DESTINATION_SHIFT);
        // SAFETY: `cap + 4` is 4-byte aligned within the validated PCI MSI capability.
        unsafe {
            self.access.write(address, cap + 4, message_address as u32);
        }
        if layout.is_64bit {
            // SAFETY: `cap + 8` is 4-byte aligned upper address in a 64-bit MSI capability.
            unsafe {
                self.access
                    .write(address, cap + 8, (message_address >> 32) as u32);
            }
            self.access
                .write_u16(address, cap + 12, u16::from(message.vector));
            if layout.per_vector_mask {
                // SAFETY: `cap + 16` is the 32-bit Mask Bits register for 64-bit PVM MSI.
                unsafe {
                    self.access.write(address, cap + 16, 1);
                }
            }
        } else {
            self.access
                .write_u16(address, cap + 8, u16::from(message.vector));
            if layout.per_vector_mask {
                // SAFETY: `cap + 12` is the 32-bit Mask Bits register for 32-bit PVM MSI.
                unsafe {
                    self.access.write(address, cap + 12, 1);
                }
            }
        }
        // Leave MSI disabled if no per-vector mask exists; when PVM is present,
        // enable MSI with mask bit 0 set so pending edges are latched in hardware.
        if layout.per_vector_mask {
            self.access
                .write_u16(address, cap + 2, ctrl | PCI_MSI_CTRL_ENABLE);
        }
        // Read back control word to flush posted config writes.
        let _ = self.access.read_u16(address, cap + 2);
    }

    /// Masks or unmasks a bound single-vector PCI MSI endpoint.
    ///
    /// Safe from interrupt context: [`LegacyPciConfigAccess`] serialises the
    /// `0xCF8`/`0xCFC` port pair under `critical_section::with`.
    pub(crate) fn set_msi_masked(&self, address: PciAddress, layout: PciMsiLayout, masked: bool) {
        let cap = u16::from(layout.cap_offset);
        if layout.per_vector_mask {
            let mask_offset = if layout.is_64bit { cap + 16 } else { cap + 12 };
            let value = u32::from(masked);
            // SAFETY: `mask_offset` is the 4-byte aligned MSI Mask Bits register.
            unsafe {
                self.access.write(address, mask_offset, value);
            }
            // SAFETY: read-back flushes the posted mask write.
            let _ = unsafe { self.access.read(address, mask_offset) };
        } else {
            let ctrl = self.access.read_u16(address, cap + 2);
            let next = if masked {
                ctrl & !PCI_MSI_CTRL_ENABLE
            } else {
                (ctrl & !PCI_MSI_CTRL_MME_MASK) | PCI_MSI_CTRL_ENABLE
            };
            self.access.write_u16(address, cap + 2, next);
            let _ = self.access.read_u16(address, cap + 2);
        }
    }

    /// Points one MSI-X table entry of `address` at `vector` on the
    /// local APIC of `destination_apic_id` and enables MSI-X on the
    /// function.
    ///
    /// Returns the table index the virtio common configuration should
    /// bind its queues to.
    pub(crate) fn bind_msix_vector(
        &self,
        address: PciAddress,
        vector: u8,
        destination_apic_id: u32,
    ) -> helios_virtio::MsixBinding {
        let table = self.bind_msix_vectors(
            address,
            &[MsixMessage {
                vector,
                destination_apic_id,
            }],
        );
        helios_virtio::MsixBinding::shared(table.first_entry())
    }

    /// Entries in the MSI-X table of `address`, or `None` when the
    /// function exposes no MSI-X capability at all.
    ///
    /// The table is the device's, and a function that offers four
    /// entries steers four messages however many processors the machine
    /// has. Callers that size a request from something on this side of
    /// the bus — a processor count, a queue-pair count — bound it by
    /// this first; [`Self::bind_msix_vectors`] treats overrunning the
    /// table as the programming error it is rather than truncating
    /// silently.
    pub(crate) fn msix_table_size(&self, address: PciAddress) -> Option<u16> {
        let header = PciHeader::new(address);
        let endpoint = EndpointHeader::from_header(header, self.access)?;
        endpoint
            .capabilities(self.access)
            .find_map(|capability| match capability {
                PciCapability::MsiX(msix) => Some(msix.table_size()),
                _ => None,
            })
    }

    /// Points the first `messages.len()` MSI-X table entries of
    /// `address` at the given vectors and local APICs, and enables MSI-X
    /// on the function.
    ///
    /// Returns the programmed table, whose first entry is always zero;
    /// the caller decides which structure each entry belongs to, and may
    /// later point one at another processor ([`MsixTable::retarget`]).
    ///
    /// # Concurrency contract
    ///
    /// Called during single-processor bring-up, before the vectors it
    /// programs can fire. The destinations may name secondary
    /// processors that are not started yet: a message to a parked local
    /// APIC is held by it, not lost.
    pub(crate) fn bind_msix_vectors(
        &self,
        address: PciAddress,
        messages: &[MsixMessage],
    ) -> MsixTable {
        self.bind_msix_vectors_with_mask(address, messages, false)
    }

    /// Like [`Self::bind_msix_vectors`], but leaves every programmed entry's
    /// per-vector mask bit set so no message fires until the owning driver
    /// explicitly unmasks it.
    pub(crate) fn bind_msix_vectors_masked(
        &self,
        address: PciAddress,
        messages: &[MsixMessage],
    ) -> MsixTable {
        self.bind_msix_vectors_with_mask(address, messages, true)
    }

    fn bind_msix_vectors_with_mask(
        &self,
        address: PciAddress,
        messages: &[MsixMessage],
        start_masked: bool,
    ) -> MsixTable {
        let header = PciHeader::new(address);
        let mut endpoint = EndpointHeader::from_header(header, self.access)
            .unwrap_or_else(|| panic!("PCI function {address} is not an endpoint"));
        let mut capability = endpoint
            .capabilities(self.access)
            .find_map(|capability| match capability {
                PciCapability::MsiX(msix) => Some(msix),
                _ => None,
            })
            .unwrap_or_else(|| panic!("PCI function {address} exposes no MSI-X capability"));
        assert!(
            usize::from(capability.table_size()) >= messages.len(),
            "PCI function {address} has an MSI-X table of {} entries, too small for {} messages",
            capability.table_size(),
            messages.len()
        );

        // Sizing a BAR drives all-ones probe values through it, so
        // memory decode has to be off for the duration.
        endpoint.update_command(self.access, |command| {
            command & !CommandRegister::MEMORY_ENABLE
        });
        let table_bar = read_memory_bar(&endpoint, self.access, capability.table_bar());
        endpoint.update_command(self.access, |command| {
            command | CommandRegister::MEMORY_ENABLE
        });

        let table_offset = usize::try_from(capability.table_offset())
            .unwrap_or_else(|_| panic!("MSI-X table offset for {address} does not fit in usize"));
        let base = self
            .map_region(
                table_bar + table_offset as u64,
                MSIX_ENTRY_BYTES * messages.len(),
            )
            .unwrap_or_else(|error| panic!("failed to map the MSI-X table of {address}: {error}"))
            .cast::<u32>();
        let table = MsixTable {
            base,
            entries: u16::try_from(messages.len()).unwrap_or_else(|_| {
                panic!(
                    "{} MSI-X messages exceed the table's u16 index",
                    messages.len()
                )
            }),
        };

        for (index, message) in messages.iter().enumerate() {
            table.write_entry_with_mask(index as u16, *message, start_masked);
        }

        capability.set_function_mask(false, self.access);
        capability.set_enabled(true, self.access);
        assert!(
            capability.enabled(self.access),
            "PCI function {address} refused to enable MSI-X"
        );
        table
    }
}

/// The MSI-X table entries [`PciRoot::bind_msix_vectors`] programmed,
/// mapped for the kernel's lifetime.
///
/// # Concurrency contract
///
/// Entries are written at bring-up and afterwards only by
/// [`Self::retarget`], whose caller serialises it per entry. Every write
/// masks the entry first and unmasks it last, so the function never
/// sends a message from a half-written entry; a message it raises while
/// the entry is masked is held in the entry's pending bit, as MSI-X
/// per-vector masking requires, and sent to the new destination on the
/// unmask, so nothing is lost.
#[derive(Clone, Copy)]
pub(crate) struct MsixTable {
    base: NonNull<u32>,
    entries: u16,
}

// SAFETY: `base` is a device register window mapped for the kernel's
// lifetime, and every access to it is a volatile write of one aligned
// dword to an entry the caller serialises (see the type's contract).
unsafe impl Send for MsixTable {}
// SAFETY: as for `Send`: shared handles only ever issue the serialised
// volatile writes `retarget` makes.
unsafe impl Sync for MsixTable {}

impl MsixTable {
    /// The first entry programmed.
    pub(crate) const fn first_entry(self) -> u16 {
        MSIX_VIRTIO_ENTRY
    }

    /// Points `entry` at `message` from the next message on, while the
    /// function runs.
    pub(crate) fn retarget(self, entry: u16, message: MsixMessage) {
        assert!(
            message.destination_apic_id <= u32::from(u8::MAX),
            "MSI-X without interrupt remapping cannot target APIC id {}",
            message.destination_apic_id
        );
        self.write_entry(entry, message);
    }

    /// Writes one 32-bit MSI-X table register inside a validated entry.
    ///
    /// # Safety
    ///
    /// `entry` must point to the start of a mapped 16-byte MSI-X table entry,
    /// `byte_offset` must be a 4-byte aligned register offset within that
    /// entry, and the caller must serialize writes to that entry.
    unsafe fn write_entry_dword(entry: *mut u32, byte_offset: usize, value: u32) {
        // SAFETY: the caller guarantees `byte_offset` stays within the mapped
        // 16-byte MSI-X table entry pointed to by `entry`.
        let register = unsafe { entry.byte_add(byte_offset) };
        // SAFETY: `register` is a 4-byte aligned, mapped MMIO register inside
        // the MSI-X table entry, serialized by the caller.
        unsafe { register.write_volatile(value) };
    }

    /// Sets or clears the per-vector mask bit of `index`.
    ///
    /// Safe from interrupt context: performs a single aligned 32-bit volatile
    /// store to the mapped MSI-X table entry's Vector Control register.
    pub(crate) fn set_entry_masked(self, index: u16, masked: bool) {
        assert!(
            index < self.entries,
            "MSI-X entry {index} is outside the {} entries this table programmed",
            self.entries
        );
        // SAFETY: `index` is inside the window mapped for `entries`
        // entries of `MSIX_ENTRY_BYTES` each.
        let entry = unsafe {
            self.base
                .as_ptr()
                .byte_add(usize::from(index) * MSIX_ENTRY_BYTES)
        };
        let value = if masked {
            MSIX_VECTOR_CONTROL_MASKED
        } else {
            0
        };
        // SAFETY: `MSIX_ENTRY_VECTOR_CONTROL` is an aligned dword register in
        // `entry`, serialized per source by `InterruptRelay`'s `IrqSafeMutex`.
        unsafe {
            Self::write_entry_dword(entry, MSIX_ENTRY_VECTOR_CONTROL, value);
        }
    }

    fn write_entry(self, index: u16, message: MsixMessage) {
        self.write_entry_with_mask(index, message, false);
    }

    fn write_entry_with_mask(self, index: u16, message: MsixMessage, leave_masked: bool) {
        assert!(
            index < self.entries,
            "MSI-X entry {index} is outside the {} entries this table programmed",
            self.entries
        );
        // SAFETY: `index` is inside the window mapped for `entries`
        // entries of `MSIX_ENTRY_BYTES` each.
        let entry = unsafe {
            self.base
                .as_ptr()
                .byte_add(usize::from(index) * MSIX_ENTRY_BYTES)
        };
        let message_address =
            MSI_ADDRESS_BASE | (u64::from(message.destination_apic_id) << MSI_DESTINATION_SHIFT);
        // SAFETY: `MSIX_ENTRY_VECTOR_CONTROL` is an aligned dword register in
        // `entry`, inside the mapped MSI-X table.
        unsafe {
            Self::write_entry_dword(entry, MSIX_ENTRY_VECTOR_CONTROL, MSIX_VECTOR_CONTROL_MASKED);
        }
        // SAFETY: `MSIX_ENTRY_ADDRESS_LOW` is an aligned dword register in
        // `entry`, inside the mapped MSI-X table.
        unsafe {
            Self::write_entry_dword(entry, MSIX_ENTRY_ADDRESS_LOW, message_address as u32);
        }
        // SAFETY: `MSIX_ENTRY_ADDRESS_HIGH` is an aligned dword register in
        // `entry`, inside the mapped MSI-X table.
        unsafe {
            Self::write_entry_dword(
                entry,
                MSIX_ENTRY_ADDRESS_HIGH,
                (message_address >> 32) as u32,
            );
        }
        // SAFETY: `MSIX_ENTRY_DATA` is an aligned dword register in `entry`,
        // inside the mapped MSI-X table.
        unsafe {
            Self::write_entry_dword(entry, MSIX_ENTRY_DATA, u32::from(message.vector));
        }
        if !leave_masked {
            // SAFETY: `MSIX_ENTRY_VECTOR_CONTROL` is an aligned dword register in
            // `entry`, inside the mapped MSI-X table; unmasking last commits the entry.
            unsafe {
                Self::write_entry_dword(entry, MSIX_ENTRY_VECTOR_CONTROL, 0);
            }
        }
    }
}

/// The virtio functions of segment 0 and the device class each carries,
/// in bus order, as one walk of the bus found them.
pub(crate) struct VirtioFunctions {
    root: PciRoot,
    all_functions: Vec<PciAddress>,
    functions: Vec<(PciAddress, DeviceType)>,
}

impl VirtioFunctions {
    /// Every PCI function discovered in segment 0 during the boot bus walk.
    pub(crate) fn all_functions(&self) -> &[PciAddress] {
        &self.all_functions
    }
    /// Locates the first modern virtio function of the requested type that
    /// exposes an MSI-X capability.
    pub(crate) fn find_virtio_function(&self, device_type: DeviceType) -> Option<PciAddress> {
        self.find_virtio_functions(device_type).next()
    }

    /// Locates the first modern virtio function of the requested type,
    /// regardless of whether it exposes an MSI-X capability.
    ///
    /// Used by drivers that poll ISR status instead of binding MSI-X
    /// (`virtio-balloon-pci`).
    pub(crate) fn find_virtio_function_any(&self, device_type: DeviceType) -> Option<PciAddress> {
        self.functions.iter().find_map(|(address, function_type)| {
            (*function_type == device_type).then_some(*address)
        })
    }

    /// Every modern virtio function of the requested type, in bus order.
    ///
    /// Device classes the platform exposes more than once — block
    /// devices, where the boot image and the kernel's own disk sit on
    /// the same bus — are brought up from this rather than from the
    /// first match.
    pub(crate) fn find_virtio_functions(
        &self,
        device_type: DeviceType,
    ) -> impl Iterator<Item = PciAddress> + '_ {
        self.functions
            .iter()
            .filter(move |(_, function_type)| *function_type == device_type)
            .map(|(address, _)| *address)
            .filter(move |address| {
                // MSI-X is the only interrupt path this backend programs:
                // every driver it installs is bound to a message, and there
                // is no INTx fallback to fall back to. A function without
                // one is a function the kernel cannot drive, which is the
                // same situation as the device not being there — and the
                // callers all handle that. Panicking the machine over an
                // optional device would not.
                if self.root.msix_table_size(*address).is_none() {
                    tracing::warn!(
                        function = %address,
                        ?device_type,
                        "ignoring a virtio function that exposes no MSI-X capability"
                    );
                    return false;
                }
                true
            })
    }
}

impl PciMmioMapper for PciRoot {
    fn map_region(&self, bar_address: u64, bytes: usize) -> IoResult<NonNull<u8>> {
        let physical_start = usize::try_from(bar_address).map_err(|_| IoError::OutOfBounds)?;
        let virtual_start =
            crate::smp::map_mmio_window(self.physical_memory_offset, physical_start, bytes);
        NonNull::new(virtual_start as *mut u8).ok_or(IoError::DeviceFault)
    }
}

fn read_memory_bar(endpoint: &EndpointHeader, access: LegacyPciConfigAccess, slot: u8) -> u64 {
    match endpoint.bar(slot, access) {
        Some(Bar::Memory32 { address, .. }) => u64::from(address),
        Some(Bar::Memory64 { address, .. }) => address,
        Some(Bar::Io { .. }) | None => {
            panic!("PCI BAR{slot} is not an assigned memory BAR")
        }
    }
}
