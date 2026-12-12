//! GICv3 bring-up for the AArch64 backend.
//!
//! Concurrency contract: every distributor and redistributor write goes
//! through [`Gic`]'s spin lock, and every taker holds it with interrupts
//! masked on the local processor — [`Gic::with_state`] is the only
//! way in, and it opens a critical section first.
//!
//! That is not belt and braces. Most writes happen during bring-up, but
//! [`Gic::set_device_interrupt_enabled`] does not: a user-mode driver
//! unmasks its own line from an ordinary task, with interrupts enabled,
//! while a granted-device interrupt landing on that same processor
//! masks the line from the interrupt handler. Without the critical
//! section the handler would spin on a lock held by the task it
//! interrupted, on its own processor, forever.
//!
//! The interrupt path's other half never takes the lock at all:
//! acknowledging and ending an interrupt are `ICC_*_EL1` system-register
//! accesses private to the running processor.

use alloc::vec::Vec;
use core::ptr::NonNull;

use arm_gic::gicv3::registers::{Gicd, GicrSgi};
use arm_gic::gicv3::{
    GicCpuInterface, GicDistributor, GicRedistributor, GicRedistributorIterator, SgiTarget,
    SgiTargetGroup,
};
use arm_gic::{IntId, InterruptGroup, Trigger, UniqueMmioPointer};
use arm_sysregs::el1::accessors::write_icc_ctlr_el1;
use arm_sysregs::el1::registers::IccCtlrEl1;
use spin::Mutex;

use crate::platform::GicDescription;

/// The kernel runs at non-secure EL1, where group 1 interrupts are the
/// ones signalled as IRQ.
const GROUP: InterruptGroup = InterruptGroup::Group1;

/// BSA architected timer interrupts: EL1 virtual is INTID 27, EL2
/// virtual is INTID 28. Under VHE the host's CNTV accesses alias CNTHV.
pub(crate) fn host_timer_interrupt() -> IntId {
    if crate::current_exception_level() == 2 << 2 {
        IntId::ppi(12)
    } else {
        IntId::ppi(11)
    }
}

/// Software-generated interrupt that pulls one specific processor out
/// of `wfi`. It carries no payload: taking it is the whole message.
pub(crate) const WAKE_SGI: IntId = IntId::sgi(0);

/// Software-generated interrupt that issues a targeted cross-processor memory
/// and instruction-stream serializing barrier to a specific processor. Keeps
/// the default highest non-secure priority (`0x80`, matching [`WAKE_SGI`]) so
/// a processor entering wake-only parking still acknowledges an in-flight
/// barrier SGI without deadlocking.
pub(crate) const BARRIER_SGI: IntId = IntId::sgi(1);

/// Lowest priority value the CPU interface accepts, so every interrupt
/// the distributor signals reaches the processor. The driver's default
/// settings give each interrupt the highest non-secure priority.
const PRIORITY_MASK_ALL: u8 = 0xff;

/// The priority of every interrupt but the wake SGI: the timer PPI and
/// each device interrupt are given this, and the wake SGI keeps the
/// highest non-secure priority every interrupt starts at
/// ([`arm_gic::gicv3::HIGHEST_NS_PRIORITY`], 0x80). The two differ in
/// bit 5, which every implementation carries (a GICv3 implements at
/// least the top four bits of a non-secure priority), so a priority
/// mask between them separates the wake from everything else.
const DEVICE_PRIORITY: u8 = 0xa0;

/// The priority mask that lets only the wake SGI through. The CPU
/// interface signals an interrupt only when its priority is numerically
/// below the mask, so a mask equal to [`DEVICE_PRIORITY`] passes the
/// wake SGI at 0x80 and nothing at [`DEVICE_PRIORITY`] or below it in
/// urgency.
const WAKE_ONLY_PRIORITY_MASK: u8 = DEVICE_PRIORITY;

/// Affinity bits of `MPIDR_EL1`: Aff0..Aff2 in the low word and Aff3 in
/// bits 32..40. `GICR_TYPER.Affinity` is reported in the same shape.
const MPIDR_AFFINITY_MASK: u64 = 0x0000_00ff_00ff_ffff;

/// Recorded distributor configuration for one device SPI so post-resume
/// reinitialization restores every routed interrupt identically.
#[derive(Clone, Copy)]
struct DeviceInterruptRecord {
    intid: IntId,
    trigger: Trigger,
    mpidr: u64,
    enabled: bool,
}

struct GicState {
    distributor: GicDistributor<'static>,
    redistributors: Vec<GicRedistributor<'static>>,
    device_interrupts: Vec<DeviceInterruptRecord>,
}

/// The platform's interrupt controller.
pub(crate) struct Gic {
    inner: Mutex<GicState>,
}

impl Gic {
    fn with_state<R>(&self, act: impl FnOnce(&mut GicState) -> R) -> R {
        critical_section::with(|_| {
            let mut state = self.inner.lock();
            act(&mut state)
        })
    }

    /// Maps the controller, configures the distributor, and brings up
    /// the bootstrap processor's CPU interface.
    ///
    /// Every interrupt is left disabled: the kernel enables exactly the
    /// timer PPI on each processor and the device SPIs it has routes
    /// for, so an interrupt the firmware left armed fails loudly in the
    /// dispatcher instead of being silently acknowledged.
    pub(crate) fn new(
        description: &GicDescription,
        processor_mpidrs: impl Iterator<Item = u64> + Clone,
        bootstrap_mpidr: u64,
        physical_memory_offset: usize,
        handoff: &crate::LimineBootHandoff,
    ) -> Self {
        let processor_count = processor_mpidrs.clone().count();
        description.check_covers(processor_mpidrs);
        crate::map_mmio_range(
            description.distributor.base,
            description.distributor.size,
            physical_memory_offset,
            handoff,
        );
        let distributor = NonNull::new(crate::mmio_virtual_base(
            description.distributor.base,
            physical_memory_offset,
        ) as *mut Gicd)
        .unwrap_or_else(|| panic!("AArch64 GIC distributor mapped to a null address"));
        // SAFETY: the distributor window was just mapped as device memory from
        // the platform's own description, and this is the only driver
        // instance the kernel constructs.
        let mut distributor = GicDistributor::new(unsafe { UniqueMmioPointer::new(distributor) });

        let mut redistributors = Vec::with_capacity(processor_count);
        for region in description.redistributor_regions.iter() {
            assert!(
                region.size >= size_of::<GicrSgi>(),
                "AArch64 GIC redistributor region at {:#x} ({:#x} bytes) is smaller than one \
                 redistributor frame",
                region.base,
                region.size,
            );
            crate::map_mmio_range(region.base, region.size, physical_memory_offset, handoff);
            let base = NonNull::new(
                crate::mmio_virtual_base(region.base, physical_memory_offset) as *mut GicrSgi,
            )
            .unwrap_or_else(|| panic!("AArch64 GIC redistributor mapped to a null address"));
            // SAFETY: `region` was just mapped as device memory covering its
            // redistributor discovery range, and this is the only driver
            // instance constructed. Iteration is additionally bounded by
            // `region.size` below.
            let mut iter = unsafe { GicRedistributorIterator::new(base) }.unwrap_or_else(|error| {
                panic!(
                    "AArch64 GICv3 redistributor discovery at {:#x} failed: {error}",
                    region.base
                )
            });
            let first = iter.next().unwrap_or_else(|| {
                panic!(
                    "AArch64 GICv3 redistributor region at {:#x} yielded no frames",
                    region.base
                )
            });
            let stride_bytes = if first.typer().virtual_lpis_supported() {
                2 * size_of::<GicrSgi>()
            } else {
                size_of::<GicrSgi>()
            };
            assert!(
                region.size >= stride_bytes,
                "AArch64 GIC redistributor region at {:#x} ({:#x} bytes) is smaller than one \
                 {stride_bytes:#x}-byte frame",
                region.base,
                region.size,
            );
            let max_frames = region.size / stride_bytes;
            redistributors.push(first);
            for redist in iter.take(max_frames.saturating_sub(1)) {
                redistributors.push(redist);
            }
        }

        let bootstrap = redistributor_index(&redistributors, bootstrap_mpidr);
        setup_gic(&mut distributor, &mut redistributors, bootstrap);
        disable_all_interrupts(&mut distributor, &mut redistributors);
        tracing::info!(
            "GICv3 online gicd={:#x} gicr_regions={} redistributors={} processors={processor_count} \
             bootstrap_redistributor={bootstrap}",
            description.distributor.base,
            description.redistributor_regions.len(),
            redistributors.len(),
        );
        Self {
            inner: Mutex::new(GicState {
                distributor,
                redistributors,
                device_interrupts: Vec::new(),
            }),
        }
    }

    /// Initialises the calling processor's CPU interface and enables the
    /// interrupts private to it.
    pub(crate) fn attach_current_processor(&self, mpidr: u64) {
        let timer = host_timer_interrupt();
        let index = self.with_state(|state| {
            let index = redistributor_index(&state.redistributors, mpidr);
            let redistributor = &mut state.redistributors[index];
            init_cpu(redistributor);
            GicCpuInterface::enable_group1(true);
            GicCpuInterface::set_priority_mask(PRIORITY_MASK_ALL);
            redistributor
                .set_interrupt_priority(timer, DEVICE_PRIORITY)
                .unwrap_or_else(|error| {
                    panic!(
                        "AArch64 GIC could not set the priority of {timer:?} on \
                         redistributor {index}: {error}"
                    )
                });
            for intid in [timer, WAKE_SGI, BARRIER_SGI] {
                redistributor
                    .enable_interrupt(intid, true)
                    .unwrap_or_else(|error| {
                        panic!(
                            "AArch64 GIC could not enable {intid:?} on redistributor {index}: {error}"
                        )
                    });
            }
            if crate::current_exception_level() == 2 << 2 {
                // BSA: virtual-interface maintenance, EL2 physical slice
                // timer. Guest timer deadlines use the EL2 timer; their
                // physical PPIs stay disabled while vGIC delivers them.
                for intid in [IntId::ppi(9), IntId::ppi(10)] {
                    redistributor
                        .set_interrupt_priority(intid, DEVICE_PRIORITY)
                        .expect("GICv3 virtualization PPI priority");
                    redistributor
                        .enable_interrupt(intid, true)
                        .expect("GICv3 virtualization PPI enable");
                }
            }
            index
        });
        tracing::debug!("GICv3 cpu interface online mpidr={mpidr:#x} redistributor={index}");
    }

    /// Quiesces the calling processor's CPU interface and redistributor
    /// for a PSCI power-down, the inverse of [`Gic::attach_current_processor`].
    ///
    /// The CPU interface stops signalling first, then the private
    /// interrupts this backend enabled are disabled, and last the
    /// redistributor is told the processor is asleep and the call waits for
    /// it to say that nothing is left in flight, which the GIC requires
    /// before the processor loses power.
    pub(crate) fn detach_current_processor(&self, mpidr: u64) {
        let timer = host_timer_interrupt();
        let index = self.with_state(|state| {
            let index = redistributor_index(&state.redistributors, mpidr);
            let redistributor = &mut state.redistributors[index];
            GicCpuInterface::enable_group1(false);
            for intid in [timer, WAKE_SGI, BARRIER_SGI] {
                redistributor
                    .enable_interrupt(intid, false)
                    .unwrap_or_else(|error| {
                        panic!(
                            "AArch64 GIC could not disable {intid:?} on redistributor {index}: {error}"
                        )
                    });
            }
            if crate::current_exception_level() == 2 << 2 {
                for intid in [IntId::ppi(9), IntId::ppi(10)] {
                    redistributor
                        .enable_interrupt(intid, false)
                        .expect("GICv3 virtualization PPI disable");
                }
            }
            redistributor
                .mark_core_asleep()
                .unwrap_or_else(|error| {
                    panic!("AArch64 GIC redistributor {index} could not be put to sleep: {error}")
                });
            index
        });
        tracing::debug!("GICv3 cpu interface offline mpidr={mpidr:#x} redistributor={index}");
    }

    /// Routes a device interrupt to the processor with `mpidr` and
    /// enables it with the trigger mode the device tree declared.
    pub(crate) fn enable_device_interrupt(&self, intid: IntId, trigger: Trigger, mpidr: u64) {
        self.with_state(|state| {
            configure_device_interrupt(&mut state.distributor, intid, trigger, mpidr, true);
            if let Some(existing) = state
                .device_interrupts
                .iter_mut()
                .find(|record| record.intid == intid)
            {
                existing.trigger = trigger;
                existing.mpidr = mpidr;
                existing.enabled = true;
            } else {
                state.device_interrupts.push(DeviceInterruptRecord {
                    intid,
                    trigger,
                    mpidr,
                    enabled: true,
                });
            }
        });
        tracing::info!("GICv3 routed {intid:?} to mpidr={mpidr:#x} trigger={trigger:?}");
    }

    /// Masks or unmasks an already-routed device interrupt.
    ///
    /// This is the distributor half of the device path's flow control.
    /// The kernel masks a device's interrupt the moment it takes one,
    /// so the driver, which runs in user memory and may be descheduled
    /// for a long time, cannot be re-entered by a line it has not
    /// serviced yet; the driver's `unmask` is what arms the line again.
    /// Routing and trigger mode are untouched, so an unmask restores
    /// exactly the configuration bring-up established.
    ///
    /// This is the one taker of the distributor lock that runs outside
    /// bring-up, and it runs from both sides: a driver's `unmask` on a
    /// task, and the kernel's `mask` in interrupt context. The critical
    /// section inside [`Gic::with_state`] is what keeps the second
    /// from landing on a processor whose own task holds the lock.
    pub(crate) fn set_device_interrupt_enabled(&self, intid: IntId, enabled: bool) {
        self.with_state(|state| {
            state
                .distributor
                .enable_interrupt(intid, enabled)
                .unwrap_or_else(|error| {
                    panic!("AArch64 GIC could not set the enable of {intid:?}: {error}")
                });
            if let Some(existing) = state
                .device_interrupts
                .iter_mut()
                .find(|record| record.intid == intid)
            {
                existing.enabled = enabled;
            }
        });
    }

    /// Re-initializes the distributor, replays every recorded device SPI route,
    /// and re-attaches the bootstrap processor's CPU interface after resuming
    /// from a hibernate image.
    pub(crate) fn reinitialize_after_resume(&self, bootstrap_mpidr: u64) {
        self.with_state(|state| {
            let bootstrap = redistributor_index(&state.redistributors, bootstrap_mpidr);
            setup_gic(&mut state.distributor, &mut state.redistributors, bootstrap);
            disable_all_interrupts(&mut state.distributor, &mut state.redistributors);
            for record in &state.device_interrupts {
                configure_device_interrupt(
                    &mut state.distributor,
                    record.intid,
                    record.trigger,
                    record.mpidr,
                    record.enabled,
                );
            }
        });
        self.attach_current_processor(bootstrap_mpidr);
    }
}

fn init_cpu(redistributor: &mut GicRedistributor<'static>) {
    GicCpuInterface::enable_system_register_el1();
    // Ignore `AlreadyAwake` if firmware left the redistributor awake.
    let _ = redistributor.mark_core_awake();
    // Disable `ICC_PMR_EL1` hints, use combined EOI/deactivate, and separate
    // Group 0 and Group 1 binary points.
    write_icc_ctlr_el1(IccCtlrEl1::empty());
}

fn setup_gic(
    distributor: &mut GicDistributor<'static>,
    redistributors: &mut [GicRedistributor<'static>],
    bootstrap: usize,
) {
    init_cpu(&mut redistributors[bootstrap]);
    for redistributor in redistributors.iter_mut() {
        redistributor.configure_default_settings();
    }
    distributor.configure_default_settings();
    GicCpuInterface::enable_group1(true);
}

fn disable_all_interrupts(
    distributor: &mut GicDistributor<'static>,
    redistributors: &mut [GicRedistributor<'static>],
) {
    distributor.enable_all_interrupts(false);
    for redistributor in redistributors.iter_mut() {
        redistributor.enable_all_interrupts(false);
    }
}

fn configure_device_interrupt(
    distributor: &mut GicDistributor<'static>,
    intid: IntId,
    trigger: Trigger,
    mpidr: u64,
    enabled: bool,
) {
    distributor
        .set_interrupt_priority(intid, DEVICE_PRIORITY)
        .unwrap_or_else(|error| {
            panic!("AArch64 GIC could not set the priority of {intid:?}: {error}")
        });
    distributor
        .set_routing(intid, Some(mpidr & MPIDR_AFFINITY_MASK))
        .unwrap_or_else(|error| panic!("AArch64 GIC could not route {intid:?}: {error}"));
    distributor
        .set_trigger(intid, trigger)
        .unwrap_or_else(|error| {
            panic!("AArch64 GIC could not set the trigger of {intid:?}: {error}")
        });
    distributor
        .enable_interrupt(intid, enabled)
        .unwrap_or_else(|error| panic!("AArch64 GIC could not enable {intid:?}: {error}"));
}

/// Sends software-generated interrupt `intid` to the single processor with
/// `mpidr`, preceded by `dsb ish` so prior normal-memory stores are visible to
/// the target PE before the SGI is delivered (Arm GICv3 §12.2.21).
fn send_sgi_to_mpidr(intid: IntId, mpidr: u64, label: &str) {
    let affinity0 = (mpidr & 0xff) as u8;
    assert!(
        affinity0 < 16,
        "AArch64 processor MPIDR {mpidr:#x} has an affinity 0 outside a single SGI target list"
    );
    // SAFETY: `dsb ish` orders prior shared-memory writes before the
    // `ICC_SGI1R_EL1` system-register write below.
    unsafe {
        core::arch::asm!("dsb ish", options(nostack, preserves_flags));
    }
    GicCpuInterface::send_sgi(
        intid,
        SgiTarget::List {
            affinity3: ((mpidr >> 32) & 0xff) as u8,
            affinity2: ((mpidr >> 16) & 0xff) as u8,
            affinity1: ((mpidr >> 8) & 0xff) as u8,
            target_list: 1 << affinity0,
        },
        SgiTargetGroup::CurrentGroup1,
    )
    .unwrap_or_else(|error| panic!("AArch64 GIC could not send the {label} SGI: {error}"));
}

/// Sends the wake SGI to the single processor with `mpidr`.
///
/// Unlike the `sev` this replaces, the interrupt reaches only its
/// target, so waking one task no longer drags every parked processor
/// out of `wfi`.
pub(crate) fn send_wake(mpidr: u64) {
    send_sgi_to_mpidr(WAKE_SGI, mpidr, "wake");
}

/// Sends the cross-processor serializing barrier SGI to the single processor
/// with `mpidr`.
#[cfg(feature = "native-users")]
pub(crate) fn send_barrier_sgi(mpidr: u64) {
    send_sgi_to_mpidr(BARRIER_SGI, mpidr, "barrier");
}

/// Lets only the wake SGI through the calling processor's CPU
/// interface, and answers the mask it replaced.
///
/// Every other interrupt the distributor routes here stays pending in
/// the GIC until [`restore_priority_mask`] lifts the mask. The mask is a
/// register private to the running processor, so no lock is needed.
pub(crate) fn raise_priority_mask_to_wake_only() -> u8 {
    let previous = GicCpuInterface::get_priority_mask();
    GicCpuInterface::set_priority_mask(WAKE_ONLY_PRIORITY_MASK);
    // The mask has to be in force before the caller unmasks IRQ or waits.
    // SAFETY: `isb` takes no operands and touches no memory.
    unsafe {
        core::arch::asm!("isb", options(nomem, nostack, preserves_flags));
    }
    previous
}

/// Puts back the mask [`raise_priority_mask_to_wake_only`] replaced.
pub(crate) fn restore_priority_mask(previous: u8) {
    GicCpuInterface::set_priority_mask(previous);
    // SAFETY: `isb` takes no operands and touches no memory.
    unsafe {
        core::arch::asm!("isb", options(nomem, nostack, preserves_flags));
    }
}

/// Acknowledges the highest priority pending interrupt, if any.
pub(crate) fn acknowledge_interrupt() -> Option<IntId> {
    GicCpuInterface::get_and_acknowledge_interrupt(GROUP)
}

/// Drops the priority of an acknowledged interrupt and deactivates it.
pub(crate) fn end_interrupt(intid: IntId) {
    GicCpuInterface::end_interrupt(intid, GROUP);
}

/// Finds the redistributor frame belonging to the processor with
/// `mpidr`. Redistributor order is implementation defined, so the frame
/// is matched by the affinity each one reports rather than assumed to
/// follow the boot processor order.
fn redistributor_index(redistributors: &[GicRedistributor<'static>], mpidr: u64) -> usize {
    let affinity = mpidr & MPIDR_AFFINITY_MASK;
    redistributors
        .iter()
        .position(|redist| redist.typer().core_mpidr() == affinity)
        .unwrap_or_else(|| panic!("AArch64 GIC has no redistributor for MPIDR {mpidr:#x}"))
}
