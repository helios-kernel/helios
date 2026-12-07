//! A device for a machine that has none.
//!
//! The hosted backend has no bus to walk and no controller to program,
//! but the kernel's device-grant path is hardware-independent: what it
//! needs is a physical range it can map, a source it can hold off, and
//! memory it can pin. This module supplies all three out of the host
//! process, so map, unmap, interrupt delivery, pinning and reclaim can
//! be exercised end to end without hardware.
//!
//! The device's registers are an ordinary host allocation, backed by an
//! unlinked temporary file and mapped shared. That backing is what makes
//! them a *device*: file-backed pages can appear at a second address, so
//! the kernel mapping them into an owner's memory produces a real alias
//! — a write through the owner's mapping is visible through the
//! backend's, exactly as a register write is visible to hardware. An
//! anonymous mapping could not do that, and copying would test nothing.
//!
//! # Concurrency contract
//!
//! The published devices are built once, during bring-up, and read from
//! every thread afterwards. `mask` and `unmask` record what a controller
//! would have been told; there is no controller, so nothing races.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use helios_hal::device::{DeviceRegion, DeviceRegionAttributes, DmaCapability, DmaPlacement};
use helios_hal::iommu::{DmaTranslation, PhysicalRange};
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{AddressSpace, AddressSpaceError, PageFlags, VirtAddr, VirtRange};
use helios_kernel::{
    DeviceDmaHooks, DeviceGrant, DeviceInterruptHooks, DeviceName, DeviceVmHooks, DmaBudget,
    DmaBuffer, GrantError, GrantInterrupt, install_device_dma_hooks,
    install_device_interrupt_hooks, install_device_vm_hooks,
};

use crate::vmm::{HostedAddressSpace, host_mapping_granule, shared_backing_file};

/// The name the hosted machine publishes its device under.
pub const HOSTED_DEVICE_NAME: &str = "hosted:device0";

/// The interrupt the hosted device raises.
///
/// Nothing delivers it on its own: a test forwards it through the
/// registry, which is what a controller would have done.
pub const HOSTED_DEVICE_INTERRUPT: u32 = 1;

/// Bytes of registers the hosted device exposes.
///
/// Two host pages, so a test can prove that a second region lands at its
/// own granule rather than inside the first one's page.
fn register_bytes() -> usize {
    2 * host_mapping_granule() as usize
}

/// Most memory the kernel will pin for the hosted device.
const HOSTED_DMA_BUDGET_BYTES: u64 = 1 << 20;

/// One host-backed range standing in for a device's registers.
struct HostedDeviceMemory {
    /// The unlinked temporary file the pages live in. Held open for the
    /// life of the process: the mapping the kernel installs for an owner
    /// is made from it.
    descriptor: i32,
    /// Where the backend's own view of the registers lives, which is
    /// what a hosted "physical address" is.
    base: usize,
    bytes: usize,
}

/// Where the host pages behind a region live.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DeviceBacking {
    pub(crate) descriptor: i32,
    pub(crate) offset: libc::off_t,
}

impl HostedDeviceMemory {
    /// Allocate `bytes` of shared, file-backed memory and map the
    /// backend's own view of it.
    ///
    /// # Panics
    ///
    /// Panics when the host refuses the allocation. A hosted machine
    /// that cannot make a temporary file has no device to publish and no
    /// weaker device worth publishing instead.
    fn new(bytes: usize) -> Self {
        let descriptor = shared_backing_file(bytes)
            .expect("the hosted device needs a temporary file for its registers");
        // SAFETY: the descriptor names a regular file of exactly
        // `bytes`, and the kernel picks the address.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                descriptor,
                0,
            )
        };
        assert!(
            base != libc::MAP_FAILED,
            "the hosted device's registers must be mappable"
        );
        Self {
            descriptor,
            base: base as usize,
            bytes,
        }
    }

    fn region(&self, attributes: DeviceRegionAttributes) -> DeviceRegion {
        DeviceRegion::new(
            PhysicalRange::new(self.base as u64, self.bytes as u64),
            attributes,
        )
    }

    fn backing_for(&self, region: &DeviceRegion) -> Option<DeviceBacking> {
        let start = region.physical.start as usize;
        let end = start.checked_add(region.physical.bytes as usize)?;
        if start < self.base || end > self.base + self.bytes {
            return None;
        }
        Some(DeviceBacking {
            descriptor: self.descriptor,
            offset: (start - self.base) as libc::off_t,
        })
    }

    /// The backend's own view of the registers, for a test that wants to
    /// prove an owner's write reached the device.
    ///
    /// Exposed as `[AtomicU8]` rather than `[u8]` because the same shared
    /// file pages can be concurrently mutated through an owner's aliased
    /// mapping.
    fn as_slice(&self) -> &[AtomicU8] {
        // SAFETY: the mapping is live for the life of the process, covers
        // `bytes` initialised bytes, and `AtomicU8` has alignment 1 with
        // interior mutability so concurrent writes through an aliased shared
        // mapping do not violate shared-reference immutability.
        unsafe { std::slice::from_raw_parts(self.base as *const AtomicU8, self.bytes) }
    }
}

/// Everything the hosted machine's device path owns: the address space
/// the kernel maps through, the device's memory, and what a controller
/// would have been told.
struct HostedDevicePlatform {
    address_space: HostedAddressSpace,
    memory: HostedDeviceMemory,
    masked: AtomicU64,
    unmasked: AtomicU64,
    quiesced: AtomicU64,
}

static PLATFORM: OnceLock<HostedDevicePlatform> = OnceLock::new();

fn platform() -> &'static HostedDevicePlatform {
    PLATFORM.get_or_init(|| HostedDevicePlatform {
        address_space: HostedAddressSpace::new(),
        memory: HostedDeviceMemory::new(register_bytes()),
        masked: AtomicU64::new(0),
        unmasked: AtomicU64::new(0),
        quiesced: AtomicU64::new(0),
    })
}

pub(crate) fn backing_for(region: &DeviceRegion) -> Option<DeviceBacking> {
    PLATFORM
        .get()
        .and_then(|platform| platform.memory.backing_for(region))
}

/// The address space the hosted device's mappings live in.
///
/// A caller reserves the owner's linear memory out of this space, so
/// the kernel's mappings land where the owner would see them.
pub fn device_address_space() -> &'static HostedAddressSpace {
    &platform().address_space
}

/// The backend's own view of the device's registers.
pub fn device_registers() -> &'static [AtomicU8] {
    platform().memory.as_slice()
}

/// How many times a controller would have been told to hold the
/// device's source off, and to let it through again.
pub fn interrupt_controller_counts() -> (u64, u64) {
    let platform = platform();
    (
        platform.masked.load(Ordering::Relaxed),
        platform.unmasked.load(Ordering::Relaxed),
    )
}

fn allocate_run(bytes: usize, placement: DmaPlacement) -> Result<PhysicalRange, AddressSpaceError> {
    platform().address_space.allocate_run(bytes, placement)
}

fn free_run(run: PhysicalRange, align: u64) -> Result<(), AddressSpaceError> {
    platform().address_space.free_run(run, align)
}

fn substitute_memory(
    virt: VirtRange,
    physical: PhysicalRange,
    flags: PageFlags,
) -> Result<(), AddressSpaceError> {
    platform()
        .address_space
        .substitute_memory(virt, physical, flags)
}

fn substitute_device(virt: VirtRange, region: DeviceRegion) -> Result<(), AddressSpaceError> {
    platform().address_space.substitute_device(virt, region)
}

fn restore(virt: VirtRange) -> Result<(), AddressSpaceError> {
    platform().address_space.restore(virt)
}

fn withdraw(virt: VirtRange) -> Result<(), AddressSpaceError> {
    platform().address_space.withdraw(virt)
}

fn mapping_granule() -> u64 {
    host_mapping_granule()
}

fn mask(source: u32) {
    debug_assert_eq!(source, HOSTED_DEVICE_INTERRUPT);
    platform().masked.fetch_add(1, Ordering::Relaxed);
}

fn unmask(source: u32) {
    debug_assert_eq!(source, HOSTED_DEVICE_INTERRUPT);
    platform().unmasked.fetch_add(1, Ordering::Relaxed);
}

/// There is no physical memory under this backend: a run's "frame" is
/// the host address its backing already lives at, so the kernel's alias
/// for it is itself.
fn kernel_alias(frame: PhysFrame) -> VirtAddr {
    VirtAddr::new(frame.phys_addr())
}

static VM_HOOKS: DeviceVmHooks = DeviceVmHooks {
    allocate_run,
    free_run,
    substitute_memory,
    substitute_device,
    restore,
    withdraw,
    mapping_granule,
    kernel_alias,
};

/// How many times a reclaimed lease asked the platform to quiesce DMA
/// on the hosted device.
#[cfg(test)]
pub fn dma_quiesce_count() -> u64 {
    platform().quiesced.load(Ordering::Relaxed)
}

fn quiesce_dma(_grant: &DeviceGrant, _buffers: &[DmaBuffer]) -> bool {
    platform().quiesced.fetch_add(1, Ordering::Relaxed);
    // The hosted device has no hardware bus master issuing asynchronous
    // DMA into pinned runs, so reclaim can release its buffers at once.
    true
}

static INTERRUPT_HOOKS: DeviceInterruptHooks = DeviceInterruptHooks { mask, unmask };
static DMA_HOOKS: DeviceDmaHooks = DeviceDmaHooks {
    activate: DeviceDmaHooks::noop_activate,
    map: DeviceDmaHooks::direct_map,
    quiesce: quiesce_dma,
};

/// Install the hosted machine's device surface and build the one grant
/// it publishes.
///
/// Called during bring-up, before the registry publishes anything. The
/// grant is a single register file with one interrupt and a megabyte of
/// pinnable memory: the smallest shape that exercises every part of the
/// path.
pub fn hosted_device_grants() -> Result<[DeviceGrant; 1], GrantError> {
    install_device_vm_hooks(&VM_HOOKS);
    install_device_interrupt_hooks(&INTERRUPT_HOOKS);
    install_device_dma_hooks(&DMA_HOOKS);
    let platform = platform();
    let grant = DeviceGrant::new(
        DeviceName::new(HOSTED_DEVICE_NAME)?,
        DmaBudget {
            capability: DmaCapability {
                // The host process's own addresses are what this device
                // would issue, so its reach is the machine's.
                address_bits: usize::BITS,
                coherent: true,
                translation: DmaTranslation::direct(),
            },
            byte_budget: HOSTED_DMA_BUDGET_BYTES,
        },
    )
    .with_hardware_id(DeviceName::new("hosted:device")?)
    .with_region(platform.memory.region(DeviceRegionAttributes::REGISTERS))?
    .with_interrupt(GrantInterrupt::new(HOSTED_DEVICE_INTERRUPT))?;
    Ok([grant])
}
