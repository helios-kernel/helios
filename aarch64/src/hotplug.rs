//! ACPI processor hotplug on AArch64: Generic Event Devices (`ACPI0013`),
//! their GICv3 SPIs, and the AML `_EVT` / `Notify` / `_STA` / `_EJ0` / `_OST`
//! handshake.
//!
//! Hypervisors on arm64 (Cloud Hypervisor, QEMU `virt`) announce vCPU hot-add
//! and hot-remove by raising a GED SPI. The GICv3 delivers that SPI to the
//! bootstrap processor, where [`GedEvents::on_interrupt`] masks a level-triggered
//! line at the distributor, latches the interrupt and wakes the hotplug task.
//! That task — pinned to the bootstrap processor by
//! [`helios_kernel::Kernel::spawn_processor_hotplug`] — evaluates `_EVT(gsiv)`
//! in the retained AML namespace, unmasks a level-triggered line once `_EVT`
//! has cleared the GED status register, translates processor `Notify` events
//! into [`HotplugRequest`]s through `helios_acpi::processor::ProcessorObjects`,
//! and drives the kernel's shared processor lifecycle; removals wait for PSCI
//! `CPU_OFF` to complete before executing `_EJ0(1)` and reporting `_OST`.
//!
//! # Concurrency contract
//!
//! The GED IRQ handler and the hotplug task both run on the bootstrap
//! processor, which never goes offline. They share only [`GedEvents`]:
//! per-interrupt `AtomicBool` latches, a reference to the [`Gic`] (whose own
//! distributor lock runs inside a critical section, safe from both task and
//! interrupt context), and a coalesced kernel [`Notify`] permit so a latch
//! between the task's drain and its park is never lost. The AML interpreter
//! and [`ProcessorObjects`] belong exclusively to the hotplug task.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use arm_gic::{IntId, Trigger};
use helios_acpi::ged::{GedDevices, GedTrigger};
use helios_acpi::processor::{GiccProcessorId, ProcessorObjects};
use helios_hal::cpu::ProcessorId;
use helios_hal::processor_hotplug::{HotplugOutcome, HotplugRequest, ProcessorHotplug};
use helios_kernel::Notify;

use crate::Aarch64Cpu;
use crate::gic::Gic;
use crate::platform::{AcpiNamespace, AcpiRuntime, NotifyingAcpiHandler, spi_from_gsiv};

struct GedInterruptEntry {
    gsiv: u32,
    intid: IntId,
    trigger: Trigger,
    latched: AtomicBool,
}

/// What the GED IRQ handler and the bootstrap hotplug task share.
pub(crate) struct GedEvents {
    entries: Box<[GedInterruptEntry]>,
    gic: &'static Gic,
    signal: Notify,
}

impl GedEvents {
    /// IRQ-context entry point on the bootstrap processor.
    ///
    /// Returns `true` when `intid` belongs to a discovered GED interrupt:
    /// masks the line at the distributor when level-triggered (to prevent an
    /// interrupt storm before `_EVT` clears the GED status register), latches
    /// the entry, and signals the hotplug task.
    pub(crate) fn on_interrupt(&self, intid: IntId) -> bool {
        let Some(entry) = self.entries.iter().find(|entry| entry.intid == intid) else {
            return false;
        };
        if entry.trigger == Trigger::Level {
            self.gic.set_device_interrupt_enabled(intid, false);
        }
        entry.latched.store(true, Ordering::Release);
        self.signal.notify_one_coalesced();
        true
    }

    /// Drains every GED interrupt latched since the previous pass, in
    /// discovery order.
    fn take_latched(&self) -> Vec<(u32, IntId, Trigger)> {
        self.entries
            .iter()
            .filter_map(|entry| {
                entry.latched.swap(false, Ordering::AcqRel).then_some((
                    entry.gsiv,
                    entry.intid,
                    entry.trigger,
                ))
            })
            .collect()
    }
}

/// The hotplug task's owned half: the retained AML namespace, notification
/// recorder, discovered GED methods, and resolved processor objects.
pub(crate) struct Aarch64ProcessorHotplug {
    namespace: AcpiNamespace,
    recorder: NotifyingAcpiHandler,
    events: &'static GedEvents,
    ged: GedDevices,
    processors: ProcessorObjects<GiccProcessorId>,
    cpu: Aarch64Cpu,
}

/// Discovers every enabled ACPI Generic Event Device (`ACPI0013`), installs
/// the IRQ latch on the bootstrap processor, and routes each GED SPI through
/// the GICv3.
///
/// Runs once on the bootstrap processor while IRQs are still masked and before
/// any secondary starts. Returns `None` when the DSDT/SSDTs declare no usable
/// `ACPI0013` device or the FADT advertises no PSCI conduit.
pub(crate) fn install(
    cpu: &Aarch64Cpu,
    acpi: AcpiRuntime,
    enable_spi: &mut impl FnMut(IntId, Trigger),
) -> Option<Aarch64ProcessorHotplug> {
    let ged = GedDevices::discover(&acpi.namespace)
        .unwrap_or_else(|error| panic!("AArch64 ACPI GED discovery failed: {error}"));
    if ged.is_empty() {
        tracing::info!(
            "no ACPI Generic Event Device (ACPI0013); hypervisor processor hotplug unavailable"
        );
        return None;
    }
    if cpu.platform_state().psci_optional().is_none() {
        tracing::warn!(
            "ACPI Generic Event Device found, but FADT advertises no PSCI conduit; \
             processor hotplug disabled"
        );
        return None;
    }

    let entries: Box<[GedInterruptEntry]> = ged
        .events()
        .iter()
        .map(|event| {
            let spi = spi_from_gsiv(event.gsiv).unwrap_or_else(|error| {
                panic!(
                    "AArch64 ACPI GED {} interrupt {}: {error}",
                    event.device, event.gsiv
                )
            });
            let trigger = match event.trigger {
                GedTrigger::Edge => Trigger::Edge,
                GedTrigger::Level => Trigger::Level,
            };
            GedInterruptEntry {
                gsiv: event.gsiv,
                intid: IntId::spi(spi),
                trigger,
                latched: AtomicBool::new(false),
            }
        })
        .collect();

    let events: &'static GedEvents = Box::leak(Box::new(GedEvents {
        entries,
        gic: cpu.platform_state().gic(),
        signal: Notify::new(),
    }));
    cpu.platform_state().install_ged_events(events);
    for entry in &events.entries {
        enable_spi(entry.intid, entry.trigger);
    }

    let served: Vec<_> = ged
        .events()
        .iter()
        .map(|event| {
            alloc::format!(
                "{} (gsiv={}, {:?})",
                event.evt_path,
                event.gsiv,
                event.trigger
            )
        })
        .collect();
    tracing::info!(events = ?served, "ACPI Generic Event Device online");

    Some(Aarch64ProcessorHotplug {
        namespace: acpi.namespace,
        recorder: acpi.recorder,
        events,
        ged,
        processors: ProcessorObjects::default(),
        cpu: *cpu,
    })
}

impl ProcessorHotplug for Aarch64ProcessorHotplug {
    async fn requests(&mut self) -> Vec<HotplugRequest> {
        loop {
            self.events.signal.notified().await;
            for (gsiv, intid, trigger) in self.events.take_latched() {
                self.ged
                    .run(gsiv, &self.namespace)
                    .unwrap_or_else(|error| panic!("AArch64 ACPI GED: {error}"));
                if trigger == Trigger::Level {
                    self.cpu
                        .platform_state()
                        .gic()
                        .set_device_interrupt_enabled(intid, true);
                }
            }
            let platform = self.cpu.platform_state();
            let requests = self
                .processors
                .requests(
                    &self.namespace,
                    self.recorder.take(),
                    |identity| match identity {
                        GiccProcessorId::Madt { mpidr, .. } => platform.processor_with_mpidr(mpidr),
                        GiccProcessorId::Uid(uid) => platform.processor_with_acpi_uid(uid),
                    },
                )
                .unwrap_or_else(|error| panic!("AArch64 processor hotplug: {error}"));
            if !requests.is_empty() {
                return requests;
            }
        }
    }

    async fn eject(&mut self, processor: ProcessorId) {
        let platform = self.cpu.platform_state();
        let deadline = crate::read_counter()
            .checked_add(platform.stop_reach_ticks())
            .unwrap_or_else(|| panic!("AArch64 eject deadline overflow"));
        while !platform.has_stopped(processor) {
            assert!(
                crate::read_counter() <= deadline,
                "AArch64 processor {} went offline but never completed PSCI CPU_OFF, so it \
                 cannot be released to firmware",
                processor.id()
            );
            helios_kernel::yield_now().await;
        }
        self.processors
            .eject(&self.namespace, processor)
            .unwrap_or_else(|error| panic!("AArch64 processor hotplug: {error}"));
        tracing::info!(processor = processor.id(), "Processor released to firmware");
    }

    fn report(&mut self, request: HotplugRequest, outcome: HotplugOutcome) {
        self.processors
            .report(&self.namespace, request, outcome)
            .unwrap_or_else(|error| panic!("AArch64 processor hotplug: {error}"));
    }
}
