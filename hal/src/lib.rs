#![no_std]
extern crate alloc;
use core::fmt::Write;

use crate::cpu::ProcessorId;

pub mod audio;
pub mod balloon;
pub mod boot;
pub mod cpu;
pub mod critical_section;
pub mod device;
pub mod display;
pub mod dma;
pub mod entropy;
pub mod fs;
pub mod fs_management;
pub mod generation;
pub mod hv;
pub mod input;
pub mod interrupt;
pub mod io;
pub mod iommu;
pub mod measured_boot;
pub mod measured_boot_model;
pub mod memory;
pub mod mmio;
pub mod native;
pub mod numa;
pub mod pmm;
pub mod processor_hotplug;
pub mod resource;
pub mod rtc;
pub mod serial;
pub mod tagging;
pub mod vmm;
pub mod vmm_test_harness;
pub mod vsock;
pub mod watchdog;

/// `value` rounded up to the next multiple of `align`, which must be a
/// power of two.
///
/// Panics when the rounding overflows: a wrapped address is a smaller
/// address, and a caller that checks the result against the end of a
/// region would accept it.
pub const fn align_up(value: usize, align: usize) -> usize {
    assert!(align.is_power_of_two(), "alignment must be a power of two");
    let mask = align - 1;
    match value.checked_add(mask) {
        Some(next) => next & !mask,
        None => panic!("alignment overflow"),
    }
}

/// `value` rounded down to a multiple of `align`, which must be a power
/// of two.
pub const fn align_down(value: usize, align: usize) -> usize {
    assert!(align.is_power_of_two(), "alignment must be a power of two");
    value & !(align - 1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessorStartupPolicy {
    BootstrapOnly,
    StartAllSecondaries,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessorTopology {
    pub bootstrap_processor: ProcessorId,
    pub configured_processors: usize,
    pub startup_policy: ProcessorStartupPolicy,
}

impl ProcessorTopology {
    pub const fn bootstrap_only(bootstrap_processor: ProcessorId) -> Self {
        Self {
            bootstrap_processor,
            configured_processors: 1,
            startup_policy: ProcessorStartupPolicy::BootstrapOnly,
        }
    }

    pub fn start_all_secondaries(
        bootstrap_processor: ProcessorId,
        configured_processors: usize,
    ) -> Self {
        assert!(
            configured_processors != 0,
            "configured processor count must be greater than zero"
        );
        Self {
            bootstrap_processor,
            configured_processors,
            startup_policy: ProcessorStartupPolicy::StartAllSecondaries,
        }
    }

    pub const fn with_startup_policy(self, startup_policy: ProcessorStartupPolicy) -> Self {
        Self {
            startup_policy,
            ..self
        }
    }
}

/// How a device's DMA addresses relate to physical memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaModel {
    /// A device address is a physical address, and the kernel's virtual
    /// addresses are physical addresses too.
    Identity,
    /// A device address is a physical address the kernel reaches through
    /// a fixed virtual offset.
    Translated,
    /// A device address is an I/O virtual address an IOMMU translates,
    /// so a device only reaches the ranges its domain maps.
    Iommu,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceInventory {
    pub has_debug_serial: bool,
    pub has_network: bool,
    pub block_device_count: usize,
    pub has_host_share: bool,
    /// A hardware entropy device the kernel can read continuously.
    pub has_entropy_device: bool,
    /// A memory balloon the host resizes the guest's memory through.
    pub has_memory_balloon: bool,
    /// A vsock transport: the machine can reach whatever is hosting it
    /// without a network.
    pub has_vsock: bool,
}

impl DeviceInventory {
    pub const fn new() -> Self {
        Self {
            has_debug_serial: false,
            has_network: false,
            block_device_count: 0,
            has_host_share: false,
            has_entropy_device: false,
            has_memory_balloon: false,
            has_vsock: false,
        }
    }

    pub const fn with_debug_serial(self) -> Self {
        Self {
            has_debug_serial: true,
            ..self
        }
    }

    pub const fn with_network(self) -> Self {
        Self {
            has_network: true,
            ..self
        }
    }

    pub const fn with_block_devices(self, block_device_count: usize) -> Self {
        Self {
            block_device_count,
            ..self
        }
    }

    pub const fn with_host_share(self) -> Self {
        Self {
            has_host_share: true,
            ..self
        }
    }

    pub const fn with_entropy_device(self) -> Self {
        Self {
            has_entropy_device: true,
            ..self
        }
    }

    pub const fn with_memory_balloon(self) -> Self {
        Self {
            has_memory_balloon: true,
            ..self
        }
    }

    pub const fn with_vsock(self) -> Self {
        Self {
            has_vsock: true,
            ..self
        }
    }
}

pub struct Platform<
    Console: Write + Send + 'static,
    Cpu: cpu::Cpu,
    WatchdogImpl = watchdog::NoWatchdog,
    MeasuredBootImpl = measured_boot::NoMeasuredBoot,
> where
    WatchdogImpl: watchdog::Watchdog,
    MeasuredBootImpl: measured_boot::MeasuredBoot,
{
    pub console: Console,
    pub cpu: Cpu,
    pub topology: ProcessorTopology,
    pub timer_frequency_hz: u64,
    pub dma_model: DmaModel,
    pub devices: DeviceInventory,
    pub watchdog: WatchdogImpl,
    /// The platform's measured-boot device, present only when the chain
    /// that loaded the kernel measured it into that device.
    pub measured_boot: Option<MeasuredBootImpl>,
    /// Boot-time kernel image section boundaries, firmware memory map,
    /// bootloader-reclaimable ranges, DTB range, and payload metadata.
    pub boot_memory: Option<boot::BootMemoryMetadata>,
}

impl<Console: Write + Send + 'static, Cpu: cpu::Cpu> Platform<Console, Cpu> {
    pub fn new(console: Console, cpu: Cpu) -> Self {
        Self::with_watchdog(console, cpu, watchdog::NoWatchdog)
    }
}

impl<Console: Write + Send + 'static, Cpu: cpu::Cpu, WatchdogImpl>
    Platform<Console, Cpu, WatchdogImpl>
where
    WatchdogImpl: watchdog::Watchdog,
{
    pub fn with_watchdog(console: Console, cpu: Cpu, watchdog: WatchdogImpl) -> Self {
        let topology = ProcessorTopology::start_all_secondaries(
            cpu.bootstrap_processor(),
            cpu.processor_count(),
        );
        let timer_frequency_hz = cpu.timebase().frequency();
        Self {
            console,
            cpu,
            topology,
            timer_frequency_hz,
            dma_model: DmaModel::Identity,
            devices: DeviceInventory::new(),
            watchdog,
            measured_boot: None,
            boot_memory: None,
        }
    }
}

impl<Console: Write + Send + 'static, Cpu: cpu::Cpu, WatchdogImpl, MeasuredBootImpl>
    Platform<Console, Cpu, WatchdogImpl, MeasuredBootImpl>
where
    WatchdogImpl: watchdog::Watchdog,
    MeasuredBootImpl: measured_boot::MeasuredBoot,
{
    /// The same platform with `measured_boot` as its measured-boot
    /// device. A backend passes `None` when the device is absent or the
    /// chain that loaded the kernel did not measure into it.
    pub fn with_measured_boot<Next: measured_boot::MeasuredBoot>(
        self,
        measured_boot: Option<Next>,
    ) -> Platform<Console, Cpu, WatchdogImpl, Next> {
        let Self {
            console,
            cpu,
            topology,
            timer_frequency_hz,
            dma_model,
            devices,
            watchdog,
            measured_boot: _,
            boot_memory,
        } = self;
        Platform {
            console,
            cpu,
            topology,
            timer_frequency_hz,
            dma_model,
            devices,
            watchdog,
            measured_boot,
            boot_memory,
        }
    }

    pub fn with_boot_memory(self, boot_memory: boot::BootMemoryMetadata) -> Self {
        Self {
            boot_memory: Some(boot_memory),
            ..self
        }
    }

    pub fn with_topology(self, topology: ProcessorTopology) -> Self {
        Self { topology, ..self }
    }

    pub fn with_timer_frequency_hz(self, timer_frequency_hz: u64) -> Self {
        Self {
            timer_frequency_hz,
            ..self
        }
    }

    pub fn with_dma_model(self, dma_model: DmaModel) -> Self {
        Self { dma_model, ..self }
    }

    pub fn with_devices(self, devices: DeviceInventory) -> Self {
        Self { devices, ..self }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt;

    #[test]
    fn alignment_rounds_both_ways_and_leaves_aligned_values_alone() {
        assert_eq!(align_up(0x1001, 0x1000), 0x2000);
        assert_eq!(align_up(0x2000, 0x1000), 0x2000);
        assert_eq!(align_down(0x1fff, 0x1000), 0x1000);
        assert_eq!(align_down(0x1000, 0x1000), 0x1000);
    }

    #[test]
    #[should_panic(expected = "alignment overflow")]
    fn rounding_up_past_the_address_space_panics_instead_of_wrapping() {
        let _ = align_up(usize::MAX, 0x1000);
    }

    #[test]
    #[should_panic(expected = "alignment must be a power of two")]
    fn a_non_power_of_two_alignment_is_rejected() {
        let _ = align_up(0x1000, 0x600);
    }

    struct TestConsole;

    impl fmt::Write for TestConsole {
        fn write_str(&mut self, _s: &str) -> fmt::Result {
            Ok(())
        }
    }

    #[derive(Clone, Copy)]
    struct TestCpu {
        timebase: cpu::Timebase,
    }

    impl TestCpu {
        fn new() -> Self {
            Self {
                timebase: cpu::Timebase::new(24_000_000),
            }
        }
    }

    impl cpu::Cpu for TestCpu {
        type Hypervisor = core::convert::Infallible;
        type Native = core::convert::Infallible;
        const TIMER_INTERRUPT: cpu::TimerInterrupt = cpu::TimerInterrupt::Deadline;

        fn processor_count(&self) -> usize {
            4
        }

        fn bootstrap_processor(&self) -> ProcessorId {
            ProcessorId::new(1)
        }

        fn park_current(&self, _masked: critical_section::LocalInterruptsMasked) {
            panic!("test CPU should not park")
        }

        type WakeOnlyMask = ();

        fn mask_to_wake_only(&self) {
            panic!("test CPU should not park")
        }

        fn park_wake_only(&self, _word: &core::sync::atomic::AtomicU8, _held: u8) {
            panic!("test CPU should not park")
        }

        fn start_processor(&self, _processor: ProcessorId) {
            panic!("test CPU should not start processors")
        }

        fn wake_processor(&self, _processor: ProcessorId) {
            panic!("test CPU should not wake processors")
        }

        fn stop_current(&self) {
            panic!("test CPU should not stop processors")
        }

        fn restart_processor(&self, _processor: ProcessorId) {
            panic!("test CPU should not restart processors")
        }

        fn now(&self) -> cpu::Instant {
            cpu::Instant::new(0)
        }

        fn timebase(&self) -> cpu::Timebase {
            self.timebase
        }

        fn set_deadline(&self, _deadline: cpu::Instant) {
            panic!("test CPU should not set deadlines")
        }

        fn publish_executable(&self, _ptr: *const u8, _len: usize) {}

        fn unpublish_executable(&self, _ptr: *const u8, _len: usize) {}

        fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
            None
        }

        fn shutdown(&self) -> ! {
            panic!("test CPU should not shut down")
        }

        fn reboot(&self) -> ! {
            panic!("test CPU should not reboot")
        }
    }

    #[test]
    fn platform_new_captures_cpu_defaults() {
        let platform = Platform::new(TestConsole, TestCpu::new());

        assert_eq!(
            platform.topology,
            ProcessorTopology::start_all_secondaries(ProcessorId::new(1), 4)
        );
        assert_eq!(platform.timer_frequency_hz, 24_000_000);
        assert_eq!(platform.dma_model, DmaModel::Identity);
        assert_eq!(platform.devices, DeviceInventory::new());
        assert!(platform.measured_boot.is_none());
    }

    #[test]
    fn a_measured_boot_device_replaces_the_absent_one() {
        use crate::measured_boot::{MeasuredBoot, MeasurementRegister, MeasurementSet};
        use crate::measured_boot_model::MeasuredBootModel;

        let registers =
            MeasurementSet::of(&[MeasurementRegister::new(4), MeasurementRegister::new(9)]);
        let platform = Platform::new(TestConsole, TestCpu::new())
            .with_measured_boot(Some(MeasuredBootModel::new(registers)));

        let device = platform
            .measured_boot
            .expect("the platform must carry the device it was given");
        assert_eq!(device.kernel_image_registers(), registers);
    }

    #[test]
    fn platform_builders_override_platform_facts() {
        let platform = Platform::new(TestConsole, TestCpu::new())
            .with_topology(
                ProcessorTopology::start_all_secondaries(ProcessorId::new(1), 4)
                    .with_startup_policy(ProcessorStartupPolicy::BootstrapOnly),
            )
            .with_timer_frequency_hz(1_000_000)
            .with_dma_model(DmaModel::Translated)
            .with_devices(
                DeviceInventory::new()
                    .with_debug_serial()
                    .with_network()
                    .with_block_devices(2)
                    .with_host_share(),
            );

        assert_eq!(
            platform.topology.startup_policy,
            ProcessorStartupPolicy::BootstrapOnly
        );
        assert_eq!(platform.timer_frequency_hz, 1_000_000);
        assert_eq!(platform.dma_model, DmaModel::Translated);
        assert_eq!(
            platform.devices,
            DeviceInventory::new()
                .with_debug_serial()
                .with_network()
                .with_block_devices(2)
                .with_host_share()
        );
    }
}
