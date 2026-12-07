//! Per-boot bring-up phase timing on the [`BOOT_PHASES_TARGET`] tracing target.
//!
//! Each bring-up boundary records the kernel's monotonic uptime in nanoseconds
//! into a fixed-capacity array of atomic slots owned by [`crate::RuntimeState`].
//! Nothing is emitted per boundary: once both secondary bring-up
//! (`secondaries-online`) and root supervisor instantiation (`init-spawned`)
//! have completed, whichever processor completes the pair emits a single
//! structured `INFO` event carrying every recorded phase, so the serial write
//! lands once outside the measured boot path and without racing across CPUs.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

/// The `tracing` target the one-line boot report is emitted under.
pub const BOOT_PHASES_TARGET: &str = "helios_kernel::boot::phases";

/// Sentinel stored in slots that have not been recorded yet.
const UNRECORDED: u64 = u64::MAX;

/// Completion bit recorded when the bootstrap processor finishes starting
/// secondary processors.
const SECONDARIES_ONLINE_BIT: u8 = 1 << 0;
/// Completion bit recorded when the root supervisor (`init`) has been
/// instantiated and is entering its root entry point.
const INIT_SPAWNED_BIT: u8 = 1 << 1;
/// Both halves of bring-up that may race across processors on SMP boots.
const EMIT_READY_MASK: u8 = SECONDARIES_ONLINE_BIT | INIT_SPAWNED_BIT;

/// One bring-up boundary in kernel boot order.
///
/// Each variant owns one slot in [`BootTimeline`]; the emitted `INFO` event
/// carries its monotonic uptime in nanoseconds under [`Self::field_name`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootPhase {
    /// `prime_bootstrap_allocator` finished partitioning boot memory into the
    /// kernel heap and user memory pool.
    AllocatorPrimed,
    /// `log::init_logger` installed the kernel console subscriber.
    LoggerUp,
    /// The root cryptographic DRBG was seeded and installed on `RuntimeState`.
    RootEntropySeeded,
    /// Platform devices, interrupt routes, and hibernate/generation hooks were
    /// installed on the bootstrap processor.
    DevicesInstalled,
    /// The shared component runtime engine was constructed.
    EngineBuilt,
    /// `UserProgramService` was constructed and published on `RuntimeState`.
    ProgramServiceReady,
    /// The bootstrap processor finished starting every secondary processor
    /// present at boot.
    SecondariesOnline,
    /// The root supervisor component (`init`) was deserialized and instantiated
    /// and is entering its root entry point.
    InitSpawned,
}

impl BootPhase {
    /// Number of bring-up phases tracked in [`BootTimeline`].
    pub const LEN: usize = 8;

    /// Every bring-up phase in chronological boot order.
    pub const ALL: [Self; Self::LEN] = [
        Self::AllocatorPrimed,
        Self::LoggerUp,
        Self::RootEntropySeeded,
        Self::DevicesInstalled,
        Self::EngineBuilt,
        Self::ProgramServiceReady,
        Self::SecondariesOnline,
        Self::InitSpawned,
    ];

    /// Stable kebab-case name of this boundary.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllocatorPrimed => "allocator-primed",
            Self::LoggerUp => "logger-up",
            Self::RootEntropySeeded => "root-entropy-seeded",
            Self::DevicesInstalled => "devices-installed",
            Self::EngineBuilt => "engine-built",
            Self::ProgramServiceReady => "program-service-ready",
            Self::SecondariesOnline => "secondaries-online",
            Self::InitSpawned => "init-spawned",
        }
    }

    /// Structured tracing field carrying this boundary's monotonic uptime in
    /// nanoseconds.
    pub const fn field_name(self) -> &'static str {
        match self {
            Self::AllocatorPrimed => "allocator_primed_ns",
            Self::LoggerUp => "logger_up_ns",
            Self::RootEntropySeeded => "root_entropy_seeded_ns",
            Self::DevicesInstalled => "devices_installed_ns",
            Self::EngineBuilt => "engine_built_ns",
            Self::ProgramServiceReady => "program_service_ready_ns",
            Self::SecondariesOnline => "secondaries_online_ns",
            Self::InitSpawned => "init_spawned_ns",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::AllocatorPrimed => 0,
            Self::LoggerUp => 1,
            Self::RootEntropySeeded => 2,
            Self::DevicesInstalled => 3,
            Self::EngineBuilt => 4,
            Self::ProgramServiceReady => 5,
            Self::SecondariesOnline => 6,
            Self::InitSpawned => 7,
        }
    }

    const fn completion_bit(self) -> u8 {
        match self {
            Self::SecondariesOnline => SECONDARIES_ONLINE_BIT,
            Self::InitSpawned => INIT_SPAWNED_BIT,
            Self::AllocatorPrimed
            | Self::LoggerUp
            | Self::RootEntropySeeded
            | Self::DevicesInstalled
            | Self::EngineBuilt
            | Self::ProgramServiceReady => 0,
        }
    }
}

/// Fixed-capacity timeline of kernel bring-up boundaries.
///
/// Owned by [`crate::RuntimeState`] with no heap allocation and no global
/// mutable static. Each slot is written at most once using an atomic
/// compare-exchange (`Release`), and emission reads every slot (`Acquire`)
/// once both [`BootPhase::SecondariesOnline`] and [`BootPhase::InitSpawned`]
/// have been recorded.
pub struct BootTimeline {
    at_ns: [AtomicU64; BootPhase::LEN],
    completion_mask: AtomicU8,
    emitted: AtomicBool,
}

impl BootTimeline {
    /// Creates an empty timeline with every slot unrecorded.
    pub const fn new() -> Self {
        Self {
            at_ns: [const { AtomicU64::new(UNRECORDED) }; BootPhase::LEN],
            completion_mask: AtomicU8::new(0),
            emitted: AtomicBool::new(false),
        }
    }

    /// Records the monotonic uptime in nanoseconds for `phase`.
    ///
    /// Recording a phase that was already stamped is a no-op so earlier
    /// bring-up measurements are never overwritten. When `phase` completes the
    /// `{SecondariesOnline, InitSpawned}` pair, emits the single structured
    /// boot-phase line on [`BOOT_PHASES_TARGET`].
    pub fn record_ns(&self, phase: BootPhase, uptime_ns: u64) {
        let clamped = uptime_ns.min(UNRECORDED - 1);
        let _ = self.at_ns[phase.index()].compare_exchange(
            UNRECORDED,
            clamped,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        let bit = phase.completion_bit();
        if bit != 0 {
            let previous = self.completion_mask.fetch_or(bit, Ordering::AcqRel);
            if (previous | bit) == EMIT_READY_MASK {
                self.emit_once();
            }
        }
    }

    /// Returns the recorded monotonic uptime in nanoseconds for `phase`, or
    /// `None` if that boundary has not been recorded.
    pub fn at_ns(&self, phase: BootPhase) -> Option<u64> {
        let value = self.at_ns[phase.index()].load(Ordering::Acquire);
        (value != UNRECORDED).then_some(value)
    }

    /// Number of bring-up boundaries currently recorded.
    pub fn recorded(&self) -> u64 {
        self.at_ns
            .iter()
            .filter(|slot| slot.load(Ordering::Acquire) != UNRECORDED)
            .count() as u64
    }

    /// Emits the single structured boot-phase line if it has not been emitted
    /// yet. Returns `true` for the single caller that emitted the event.
    pub fn emit_once(&self) -> bool {
        if self
            .emitted
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        self.emit();
        true
    }

    /// Emits the structured `INFO` event carrying every recorded phase's
    /// monotonic uptime in nanoseconds.
    fn emit(&self) {
        tracing::info!(
            target: BOOT_PHASES_TARGET,
            phase_count = self.recorded(),
            allocator_primed_ns = self.at_ns(BootPhase::AllocatorPrimed),
            logger_up_ns = self.at_ns(BootPhase::LoggerUp),
            root_entropy_seeded_ns = self.at_ns(BootPhase::RootEntropySeeded),
            devices_installed_ns = self.at_ns(BootPhase::DevicesInstalled),
            engine_built_ns = self.at_ns(BootPhase::EngineBuilt),
            program_service_ready_ns = self.at_ns(BootPhase::ProgramServiceReady),
            secondaries_online_ns = self.at_ns(BootPhase::SecondariesOnline),
            init_spawned_ns = self.at_ns(BootPhase::InitSpawned),
        );
    }
}

impl Default for BootTimeline {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::sync::Arc;
    use core::fmt::Write;
    use spin::Mutex;

    use super::{BOOT_PHASES_TARGET, BootPhase, BootTimeline};
    use crate::log::KernelConsoleSubscriber;

    #[derive(Clone, Default)]
    struct CaptureConsole(Arc<Mutex<String>>);

    impl Write for CaptureConsole {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            self.0.lock().push_str(s);
            Ok(())
        }
    }

    #[test]
    fn boot_phase_names_and_fields_are_stable() {
        let expected = [
            (
                BootPhase::AllocatorPrimed,
                "allocator-primed",
                "allocator_primed_ns",
            ),
            (BootPhase::LoggerUp, "logger-up", "logger_up_ns"),
            (
                BootPhase::RootEntropySeeded,
                "root-entropy-seeded",
                "root_entropy_seeded_ns",
            ),
            (
                BootPhase::DevicesInstalled,
                "devices-installed",
                "devices_installed_ns",
            ),
            (BootPhase::EngineBuilt, "engine-built", "engine_built_ns"),
            (
                BootPhase::ProgramServiceReady,
                "program-service-ready",
                "program_service_ready_ns",
            ),
            (
                BootPhase::SecondariesOnline,
                "secondaries-online",
                "secondaries_online_ns",
            ),
            (BootPhase::InitSpawned, "init-spawned", "init_spawned_ns"),
        ];
        assert_eq!(expected.len(), BootPhase::LEN);
        assert_eq!(BootPhase::ALL.len(), BootPhase::LEN);
        for (index, (phase, name, field)) in expected.into_iter().enumerate() {
            assert_eq!(BootPhase::ALL[index], phase);
            assert_eq!(phase.as_str(), name);
            assert_eq!(phase.field_name(), field);
        }
        assert_eq!(BOOT_PHASES_TARGET, "helios_kernel::boot::phases");
    }

    #[test]
    fn first_record_wins_and_unrecorded_phases_return_none() {
        let timeline = BootTimeline::new();
        assert_eq!(timeline.recorded(), 0);
        assert_eq!(timeline.at_ns(BootPhase::AllocatorPrimed), None);

        timeline.record_ns(BootPhase::AllocatorPrimed, 1_250_000);
        timeline.record_ns(BootPhase::AllocatorPrimed, 9_999_999);
        assert_eq!(timeline.at_ns(BootPhase::AllocatorPrimed), Some(1_250_000));
        assert_eq!(timeline.recorded(), 1);
    }

    #[test]
    fn emits_one_structured_line_once_both_terminal_phases_arrive_in_boot_order() {
        let capture = CaptureConsole::default();
        let subscriber = KernelConsoleSubscriber::new(capture.clone());
        let timeline = BootTimeline::new();

        tracing::subscriber::with_default(subscriber, || {
            timeline.record_ns(BootPhase::AllocatorPrimed, 1_000);
            timeline.record_ns(BootPhase::LoggerUp, 2_000);
            timeline.record_ns(BootPhase::RootEntropySeeded, 3_000);
            timeline.record_ns(BootPhase::DevicesInstalled, 4_000);
            timeline.record_ns(BootPhase::EngineBuilt, 5_000);
            timeline.record_ns(BootPhase::ProgramServiceReady, 6_000);
            timeline.record_ns(BootPhase::SecondariesOnline, 7_000);
            assert!(
                capture.0.lock().is_empty(),
                "timeline must not emit before init is spawned"
            );

            timeline.record_ns(BootPhase::InitSpawned, 8_000);
            // Repeated recordings and explicit emit_once must not duplicate the line.
            timeline.record_ns(BootPhase::InitSpawned, 9_000);
            assert!(!timeline.emit_once());
        });

        let output = capture.0.lock().clone();
        let lines: alloc::vec::Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 1, "expected exactly one line, got: {output:?}");
        let line = lines[0];
        assert!(line.contains("[helios_kernel::boot::phases]"), "{line}");
        assert!(line.contains("phase_count=8"), "{line}");
        for (index, phase) in BootPhase::ALL.into_iter().enumerate() {
            let expected = alloc::format!("{}={}", phase.field_name(), (index + 1) * 1_000);
            assert!(line.contains(&expected), "missing {expected} in {line}");
        }
    }

    #[test]
    fn emits_once_when_init_spawned_precedes_secondaries_online() {
        let capture = CaptureConsole::default();
        let subscriber = KernelConsoleSubscriber::new(capture.clone());
        let timeline = BootTimeline::new();

        tracing::subscriber::with_default(subscriber, || {
            timeline.record_ns(BootPhase::ProgramServiceReady, 10_000);
            timeline.record_ns(BootPhase::InitSpawned, 15_000);
            assert!(
                capture.0.lock().is_empty(),
                "timeline must wait for secondaries_online when init finishes first"
            );
            timeline.record_ns(BootPhase::SecondariesOnline, 16_000);
        });

        let output = capture.0.lock().clone();
        let lines: alloc::vec::Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 1, "expected exactly one line, got: {output:?}");
        let line = lines[0];
        assert!(line.contains("phase_count=3"), "{line}");
        assert!(line.contains("program_service_ready_ns=10000"), "{line}");
        assert!(line.contains("init_spawned_ns=15000"), "{line}");
        assert!(line.contains("secondaries_online_ns=16000"), "{line}");
        assert!(
            !line.contains("allocator_primed_ns="),
            "unrecorded phases must be omitted: {line}"
        );
    }
}
