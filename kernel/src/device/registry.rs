//! Every device the machine is willing to grant away, and who has it.
//!
//! Discovery publishes the whole set once, during bring-up: a backend
//! walks its bus or its firmware description, builds a [`DeviceGrant`]
//! per device it is not driving itself, and hands them here. Nothing is
//! added afterwards, so the set every processor reads is immutable and
//! needs no lock.
//!
//! A device goes to exactly one owner. The claim is a compare-exchange
//! on the device's own flag, so two supervisors racing for the same
//! device produce one lease and one [`GrantError::AlreadyClaimed`]
//! rather than two drivers writing the same registers.
//!
//! # Concurrency contract
//!
//! [`DeviceGrantRegistry::publish`] runs once on the bootstrap processor
//! before secondary processors start. Every other method is lock-free
//! and safe from any processor; [`DeviceGrantRegistry::forward`] is
//! additionally safe from interrupt context.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use arrayvec::ArrayVec;
use spin::Once;
use triomphe::Arc;

use alloc::vec::Vec;

use super::grant::{DeviceGrant, DeviceName, GrantError, GrantInterrupt};
use super::interrupt::InterruptRelay;
use super::lease::{GrantLease, PublishedDevice};
use super::platform::{activate_device_dma, device_hooks_installed};
use crate::buffer::ViewGroup;
use crate::io::ExternalInterruptHandler;
use crate::process::DeviceGrantClaimCap;
use crate::{Notify, NotifyWaiter};

/// Devices one machine may grant away.
///
/// The bound is deliberate: grant bookkeeping is kernel memory, and a
/// machine that wants to hand a hundred devices to user-mode drivers is
/// a machine whose discovery needs a policy rather than a bigger array.
pub const MAX_GRANTS: usize = 8;

/// The set of devices discovery published, and their owners.
pub struct DeviceGrantRegistry {
    devices: Once<ArrayVec<Arc<PublishedDevice>, MAX_GRANTS>>,
    version: AtomicU64,
    changed: Notify,
}

impl DeviceGrantRegistry {
    pub const fn new() -> Self {
        Self {
            devices: Once::new(),
            version: AtomicU64::new(0),
            changed: Notify::new(),
        }
    }

    /// Monotonic version bumped whenever discovery publishes device grants.
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    /// Waiter notified whenever discovery publishes device grants.
    pub fn changed_waiter(&self) -> NotifyWaiter {
        self.changed.waiter()
    }

    pub fn poll_changed(
        &self,
        cx: &mut core::task::Context<'_>,
        waiter: &mut NotifyWaiter,
    ) -> core::task::Poll<()> {
        self.changed.poll_notified(cx, waiter)
    }

    /// Publish everything discovery found. Called once, during
    /// bring-up.
    ///
    /// The platform surface has to be installed first: a device whose
    /// registers cannot be mapped and whose interrupts cannot be masked
    /// is not a device anyone can be handed, and failing here names the
    /// bring-up order rather than leaving the failure for the first
    /// driver.
    pub fn publish<Grants>(&self, grants: Grants) -> Result<(), GrantError>
    where
        Grants: IntoIterator<Item = DeviceGrant>,
    {
        if !device_hooks_installed() {
            return Err(GrantError::PlatformUnavailable);
        }
        let mut published: ArrayVec<Arc<PublishedDevice>, MAX_GRANTS> = ArrayVec::new();
        for grant in grants {
            if published
                .iter()
                .any(|device| device.grant.name() == grant.name())
            {
                return Err(GrantError::DuplicateName);
            }
            let relay = InterruptRelay::new(grant.interrupts());
            let device = Arc::new(PublishedDevice {
                grant,
                relay,
                claimed: AtomicBool::new(false),
                quarantine: spin::Mutex::new(Vec::new()),
            });
            published
                .try_push(device)
                .map_err(|_| GrantError::RegistryFull)?;
        }
        let count = published.len();
        let installed = self.devices.call_once(|| published);
        assert!(
            installed.len() == count,
            "device discovery published its grants more than once"
        );
        for device in installed {
            tracing::info!(
                target: "helios_kernel::device",
                device = %device.grant.name(),
                regions = device.grant.regions().len(),
                interrupts = device.grant.interrupts().len(),
                dma_budget_bytes = device.grant.dma().byte_budget,
                confined = device.grant.confinement().is_some(),
                "device grant published"
            );
        }
        self.version.fetch_add(1, Ordering::AcqRel);
        self.changed.notify_all();
        Ok(())
    }

    /// What the inspector shows for one granted device.
    ///
    /// A granted device is an ordinary part of the machine's inventory
    /// rather than a hidden one, so this reads the same way the block
    /// device and the network queues do: what the hardware is, who has
    /// it, and how its interrupts have been flowing.
    pub fn snapshot(&self) -> Vec<GrantedDeviceSnapshot> {
        self.devices()
            .iter()
            .map(|device| {
                let interrupts = device.relay().stats();
                GrantedDeviceSnapshot {
                    name: *device.grant.name(),
                    hardware_id: *device.grant.hardware_id(),
                    region_bytes: device.grant.region_bytes(),
                    regions: device.grant.regions().len() as u32,
                    interrupt_count: device.grant.interrupts().len() as u32,
                    dma_budget_bytes: device.grant.dma().byte_budget,
                    confined: device.grant.confinement().is_some(),
                    claimed: device.is_claimed(),
                    interrupts_forwarded: interrupts.forwarded,
                    interrupts_coalesced: interrupts.coalesced,
                    masked_sources: interrupts.masked,
                }
            })
            .collect()
    }

    /// Every device discovery published, whether or not it has an owner.
    ///
    /// This is what the inspector lists: a granted device is an ordinary
    /// part of the machine's inventory, not a hidden one.
    pub fn devices(&self) -> &[Arc<PublishedDevice>] {
        self.devices.get().map_or(&[], |devices| devices.as_slice())
    }

    /// The device `name` names, whether or not it has an owner.
    pub fn device(&self, name: &str) -> Option<&Arc<PublishedDevice>> {
        self.devices()
            .iter()
            .find(|device| device.grant.name().as_str() == name)
    }

    /// Take exclusive ownership of the device `cap` names. Every view the
    /// owner is later given of the device — a region, a ring — goes in
    /// `views`, the set that ends when the lease does.
    ///
    /// The cap is the proof that the caller's authority names this
    /// device; it can only be derived from an authority that does, so
    /// the registry never sees a name its caller was not granted. A
    /// device the machine did not publish is
    /// [`GrantError::NotFound`].
    ///
    /// The second caller for a device that already has an owner gets
    /// [`GrantError::AlreadyClaimed`]; there is no queue, because a
    /// driver waiting for hardware another driver holds is a
    /// provisioning mistake rather than a transient shortage.
    pub fn claim(
        &self,
        cap: DeviceGrantClaimCap,
        views: ViewGroup,
    ) -> Result<GrantLease, GrantError> {
        let name = cap.name().as_str();
        let device = self.device(name).ok_or(GrantError::NotFound)?;
        device
            .claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| GrantError::AlreadyClaimed)?;
        activate_device_dma(&device.grant);
        tracing::info!(
            target: "helios_kernel::device",
            device = name,
            "device grant claimed"
        );
        Ok(GrantLease::new(device.clone(), views))
    }

    /// Hand `source` to whichever published device raises it.
    ///
    /// Called from interrupt context by a backend whose controller
    /// delivers granted sources through the same path as its own
    /// devices'. Returns false when no published device owns the source,
    /// so the backend fails fast with controller context in the message.
    #[must_use]
    pub fn forward(&self, source: GrantInterrupt) -> bool {
        self.devices()
            .iter()
            .any(|device| device.relay.forward(source))
    }
}

impl Default for DeviceGrantRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// The route a backend installs for one of a granted device's
/// interrupts.
///
/// Installed at boot against the published device, so it stays valid
/// across every owner the device has: an owner's death masks the source
/// and leaves the route in place for the owner that replaces it.
pub struct DeviceInterruptRoute {
    device: Arc<PublishedDevice>,
    source: GrantInterrupt,
}

impl DeviceInterruptRoute {
    pub fn new(device: Arc<PublishedDevice>, source: GrantInterrupt) -> Self {
        assert!(
            device.relay().index_of(source).is_some(),
            "an interrupt route was installed for a source the device does not raise"
        );
        Self { device, source }
    }
}

impl ExternalInterruptHandler for DeviceInterruptRoute {
    fn handle_interrupt(&self) {
        assert!(
            self.device.relay().forward(self.source),
            "a device interrupt route delivered a source its device does not raise"
        );
    }
}

/// One granted device, as the inspector lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantedDeviceSnapshot {
    /// The name discovery published, which is the firmware's own.
    pub name: DeviceName,
    /// Hardware classification reported by discovery.
    pub hardware_id: DeviceName,
    /// Register space the grant covers, across all its regions.
    pub region_bytes: u64,
    pub regions: u32,
    pub interrupt_count: u32,
    pub dma_budget_bytes: u64,
    /// Whether an I/O translation unit confines the device's own reads
    /// and writes.
    pub confined: bool,
    /// Whether an instance currently holds it.
    pub claimed: bool,
    /// Interrupts the kernel has handed to the owner.
    pub interrupts_forwarded: u64,
    /// Interrupts that arrived while one was already outstanding, and
    /// were therefore folded into it.
    pub interrupts_coalesced: u64,
    /// Sources currently held off at the controller, waiting for the
    /// owner to acknowledge.
    pub masked_sources: u32,
}
