#![no_std]
#![no_main]

extern crate alloc;

mod balloon;
mod block;
mod boot;
mod device;
mod entropy;
mod exceptions;
mod extended_state;
mod gpu;
mod hibernate;
mod host_fs;
mod hotplug;
#[cfg(feature = "hv")]
mod hv;
mod input;
mod ioapic;
mod iommu;
mod isolation;
mod memory_type;
mod mtrr;
#[cfg(feature = "native-users")]
mod native;
mod net;
mod pci;
mod rtc;
mod smp;
mod snd;
mod tpm;
mod vmgenid;
mod vsock;
mod watchdog;

mod debug_state {
    /// The network service this machine's virtio-net function backs.
    pub(crate) type NetworkService =
        helios_kernel::NetworkService<crate::X86Cpu, crate::net::VirtioNetworkDevice>;
    /// The vsock service this machine's virtio-vsock function backs.
    pub(crate) type VsockService = helios_kernel::VsockService<
        crate::X86Cpu,
        alloc::sync::Arc<crate::vsock::X86VirtioVsockDevice>,
    >;
    pub(crate) type RuntimeState =
        helios_kernel::HostRuntimeState<crate::X86Cpu, NetworkService, Storage, VsockService>;
    pub(crate) type ProgramService =
        helios_kernel::UserProgramService<crate::X86Cpu, NetworkService, Storage, VsockService>;

    /// This machine's storage: the virtio-9p host share and the
    /// virtio-blk disks.
    #[derive(Clone, Copy)]
    pub(crate) struct Storage;

    impl helios_kernel::Storage for Storage {
        type HostShare = crate::host_fs::HostFileSystemService;
        type Disk = crate::block::X86VirtioBlockDevice;
    }
}

use acpi::sdt::fadt::Fadt;
use acpi::sdt::madt::Madt;
use acpi::{AcpiTables, PhysicalMapping};
use alloc::sync::Arc;
use core::arch::asm;
use core::arch::global_asm;
use core::arch::x86_64::{__cpuid, __cpuid_count, _rdrand64_step, _rdtsc};
use core::ops::Range;
use core::sync::atomic::{AtomicU8, Ordering, compiler_fence};
use helios_acpi::power::{AcpiReset, discover_reset, discover_s5};
use helios_artifact::{ProbeAnswers, cwasm_target_isa_levels};
use helios_firmware::{AcpiNuma, LocalApicKey, ProcessorIdentities};
use helios_hal::boot::{
    BootMemoryKind, BootMemoryMap, BootMemoryMetadata, BootModules, BootPayloadMetadata,
    BootPhysicalRange, BootReservedRanges, KernelImageSections, KernelSectionRange,
    usable_node_regions, usable_region_segments,
};
use helios_hal::cpu::{
    BspSnapshotContext, BspSuspendSlot, Cpu, Instant, ProcessorId, ResumeHandoff,
    ResumeHandoffWire, SnapshotPoint, SnapshotUnsupported, Timebase, TimerInterrupt,
    X86_64SnapshotContext, current_processor,
};
use helios_hal::critical_section::{LocalInterruptsMasked, ProcessorIdentity};
use helios_hal::entropy::{EntropyQuality, EntropyUnavailable};
use helios_hal::memory::MemoryRegion;
use helios_hal::numa::NumaTopology;
use helios_hal::pmm::PhysFrame;
use helios_hal::serial::ByteSerial;
use helios_hal::watchdog::Watchdog;
use helios_hal::{
    DeviceInventory, DmaModel, Platform, ProcessorStartupPolicy, ProcessorTopology, align_up,
};
use helios_kernel::DebugSerialAccess;
// Keep the unified kernel libm dependency's soft-float feature active.
use libm as _;
use x86_64::instructions::port::{Port, PortReadOnly, PortWriteOnly};
use x86_64::registers::control::{Cr0, Cr0Flags, Cr4Flags};

const COM1_BASE: u16 = 0x3f8;
const COM1_DATA: u16 = COM1_BASE;
const COM1_INTERRUPT_ENABLE: u16 = COM1_BASE + 1;
const COM1_FIFO_CONTROL: u16 = COM1_BASE + 2;
const COM1_LINE_CONTROL: u16 = COM1_BASE + 3;
const COM1_MODEM_CONTROL: u16 = COM1_BASE + 4;
const COM1_LINE_STATUS: u16 = COM1_BASE + 5;
const LSR_DATA_READY: u8 = 0x01;
const LSR_TX_EMPTY: u8 = 0x20;
/// Standard NS16550A transmit FIFO depth, enabled by `FCR = 0xc7` in
/// [`serial_uart_init`]. When `LSR_TX_EMPTY` (`THRE`) is set, all 16
/// transmit FIFO slots are empty and can be filled without re-polling LSR.
const UART_TX_FIFO_BYTES: usize = 16;
/// Interrupt enable register bits: received-data-available (`ERBFI`) and
/// transmit-holding-register-empty (`ETBEI`). Both share `COM1_INTERRUPT_ENABLE`
/// (`0x3f9`), so all updates are serialized through [`COM1_IER_SHADOW`].
const IER_RECEIVED_DATA: u8 = 0x01;
const IER_TX_EMPTY: u8 = 0x02;
static COM1_IER_SHADOW: spin::Mutex<u8> = spin::Mutex::new(0);
const PIT_COMMAND: u16 = 0x43;
const PIT_CHANNEL2_DATA: u16 = 0x42;
const PIT_SPEAKER_GATE: u16 = 0x61;
const PIT_BASE_HZ: u64 = 1_193_182;
const PIT_CALIBRATION_HZ: u64 = 100;
const PAGE_BYTES: usize = 4096;
pub(crate) const KERNEL_STACK_BYTES: usize = 4 * 1024 * 1024;
static CRITICAL_SECTION_STATE: helios_hal::critical_section::CriticalSectionState =
    helios_hal::critical_section::CriticalSectionState::new();

/// CR0 bits every processor runs with, set by `_start` on the bootstrap
/// processor and by the secondary wakeup trampoline: MP (Intel SDM Vol. 3A
/// §2.5), and WP, so supervisor writes honour read-only mappings (§2.5, and
/// §4.6.1 for the access rights it enforces).
const CR0_SET: Cr0Flags = Cr0Flags::MONITOR_COPROCESSOR.union(Cr0Flags::WRITE_PROTECT);
/// CR0 bits every processor runs with clear: EM and TS (Vol. 3A §2.5, so SSE
/// does not fault), and CD and NW, because INIT leaves both set (Vol. 3A
/// Table 10-1) and Helios never runs with caching disabled.
const CR0_CLEAR: Cr0Flags = Cr0Flags::EMULATE_COPROCESSOR
    .union(Cr0Flags::TASK_SWITCHED)
    .union(Cr0Flags::CACHE_DISABLE)
    .union(Cr0Flags::NOT_WRITE_THROUGH);

// `cr0_set` and `cr0_clear` are the trampoline's mask operands; paging and
// protected mode are the mode switch itself and stay in the file.
global_asm!(
    include_str!("secondary_wakeup.S"),
    cr0_set = const CR0_SET.bits() as u32,
    cr0_clear = const !(CR0_CLEAR.bits() as u32),
);
global_asm!(include_str!("mem.S"));

mod vmm;
pub use vmm::X86UserAddressSpace;

struct X86InterruptOps;

impl helios_hal::critical_section::InterruptOps for X86InterruptOps {
    fn interrupts_enabled() -> bool {
        x86_64::instructions::interrupts::are_enabled()
    }

    fn disable_interrupts() {
        x86_64::instructions::interrupts::disable();
    }

    unsafe fn enable_interrupts() {
        x86_64::instructions::interrupts::enable();
    }

    fn current_identity() -> ProcessorIdentity {
        smp::current_identity()
    }
}

struct X86CriticalSection;

critical_section::set_impl!(X86CriticalSection);

// The processor-local half, for locks that carry their own spin word
// and need only to keep this processor's interrupt handler out.
helios_hal::critical_section::set_local_interrupt_mask_impl!(X86InterruptOps);

// SAFETY: `CRITICAL_SECTION_STATE` masks interrupts on the current processor
// and serializes cross-processor entry via a re-entrant spinlock keyed by
// `X86InterruptOps::current_identity()`, upholding `critical_section::Impl`.
unsafe impl critical_section::Impl for X86CriticalSection {
    unsafe fn acquire() -> usize {
        // SAFETY: `critical_section` pairs every `acquire` with a matching
        // `release` carrying the returned token.
        unsafe { CRITICAL_SECTION_STATE.acquire::<X86InterruptOps>() }
    }

    unsafe fn release(restore_state: usize) {
        // SAFETY: `critical_section` guarantees `restore_state` came from the
        // matching `acquire` on `CRITICAL_SECTION_STATE`.
        unsafe { CRITICAL_SECTION_STATE.release::<X86InterruptOps>(restore_state) }
    }
}

#[unsafe(no_mangle)]
#[unsafe(naked)]
extern "C" fn _start() -> ! {
    core::arch::naked_asm!("jmp {start}", start = sym start);
}

/// Kernel entry from the bootloader. The kernel is compiled with SSE
/// enabled, but the Limine x86_64 handoff does not guarantee an
/// SSE-enabled machine state (the Limine 9 EFI loader hands off with
/// CR4.OSFXSR clear), so no compiler-generated code may run before the
/// FPU/SSE control bits are set: LLVM freely emits SSE moves into early
/// boot code. This naked stub is the only pre-SSE code in the kernel;
/// `x86_kernel_main` enables OSXSAVE and the CPUID-reported XCR0 in Rust
/// after it has configured COM1.
///
/// # Safety
/// Called only by the bootloader entry, with the Limine handoff installed.
#[unsafe(naked)]
unsafe extern "C" fn start() -> ! {
    core::arch::naked_asm!(
        "mov rax, cr0",
        "and eax, {cr0_clear}",
        "or eax, {cr0_set}",
        "mov cr0, rax",
        "mov rax, cr4",
        "or eax, {cr4_set}",
        "mov cr4, rax",
        "fninit",
        "jmp {main}",
        cr0_clear = const !(CR0_CLEAR.bits() as u32),
        cr0_set = const CR0_SET.bits() as u32,
        cr4_set = const (Cr4Flags::OSFXSR.bits() as u32
            | Cr4Flags::OSXMMEXCPT_ENABLE.bits() as u32),
        main = sym x86_kernel_main,
    )
}

fn x86_kernel_main() -> ! {
    // Before anything else: every line below may read this processor's
    // identity at `fs:0`, and the bootstrap processor has no runtime to point
    // `IA32_FS_BASE` at until the heap and the ACPI tables exist.
    smp::install_bootstrap_anchor();
    let tsc_base = read_tsc();
    // The one place COM1 is configured; see `serial_uart_init`.
    serial_uart_init();
    // Before anything can map device memory write-combined; every
    // secondary processor programs the same table on its own way in.
    memory_type::program_page_attribute_table();
    let xcr0 = extended_state::enable_on_bootstrap_processor();
    let user_isolation = isolation::UserIsolation::enable_on_bootstrap_processor();
    assert!(
        boot::base_revision_supported(),
        "Limine bootloader does not support the required base protocol revision"
    );
    let handoff = boot::limine_boot_handoff();
    // Publish the firmware linear framebuffer for early panic output without
    // writing a pixel during normal bring-up so Limine's splash remains on
    // screen until `virtio-gpu` claims scanout.
    if let Some(framebuffer) = handoff.framebuffer {
        helios_kernel::attach_panic_framebuffer(framebuffer);
    }
    let physical_memory_offset = boot::physical_memory_offset();
    let reserved_ranges = boot_reserved_ranges(&handoff);
    let reserved_wakeup_page = reserve_wakeup_page(&handoff, &reserved_ranges);
    let rsdp_address = handoff
        .tables
        .acpi_rsdp
        .unwrap_or_else(|| panic!("Limine handoff did not include an ACPI RSDP address"));
    // The MADT and the SRAT/SLIT are read in place before the bootstrap
    // allocator is primed: the processor count and each processor's and
    // each memory range's node size its per-processor and per-node
    // structures.
    // The processor count is the MADT's possible set, so a processor
    // firmware hot-adds later was counted, and placed on its SRAT node,
    // here.
    let pre_heap_tables = pre_heap_acpi_tables(rsdp_address, physical_memory_offset);
    let processors = MadtProcessors::new(&pre_heap_tables);
    let processor_count = processors.processor_count();
    let numa = AcpiNuma::new(&pre_heap_tables, processors, LocalApicKey)
        .unwrap_or_else(|error| panic!("x86 NUMA discovery failed: {error}"));
    // `smp` numbers processors in MADT order, whose first entry is this one,
    // the bootstrap processor. `install_bootstrap_anchor` seeded `fs:[8]` with
    // processor 0 before anything could allocate.
    assert_eq!(
        current_processor(),
        ProcessorId::new(0),
        "x86 bootstrap processor identity must be seeded before priming the allocator"
    );
    let pool = helios_kernel::prime_bootstrap_allocator(
        boot_memory_regions(
            &handoff,
            physical_memory_offset,
            &reserved_ranges,
            Some(reserved_wakeup_page.clone()),
            &numa,
        ),
        &numa,
    );
    let allocator_primed_ticks = read_tsc().saturating_sub(tsc_base);
    let wakeup_page_phys = reserved_wakeup_page.start as u64;
    let wakeup_page = (processor_count > 1).then_some(reserved_wakeup_page);
    let timebase = Timebase::new(detect_tsc_frequency_hz());
    let payload = helios_kernel::BootPayload::from_boot_modules(&handoff.modules);
    let debug_state = debug_state::RuntimeState::new(
        timebase,
        processor_count,
        0,
        payload,
        helios_kernel::GuestIsa::for_build_target(Some(detect_x86_native_feature)),
    );
    debug_state.record_boot_phase_at(
        helios_kernel::BootPhase::AllocatorPrimed,
        allocator_primed_ticks,
    );
    // Every processor's periodic timer samples the instruction it
    // interrupted while instruction sampling runs
    // (`smp::handle_local_timer_interrupt`).
    debug_state
        .instruction_sampler()
        .install_capture(smp::instruction_sample_capture(handoff.kernel.virtual_base));
    let boot = smp::build_boot_context(
        rsdp_address,
        smp::PhysicalOffsetAcpiHandler {
            physical_memory_offset,
            tsc_base,
            timebase,
        },
        wakeup_page,
        debug_state.clone(),
        xcr0,
        user_isolation,
        pool,
    );
    smp::activate_runtime(boot.bootstrap_runtime());
    // The local APIC is enabled once, here, and never re-attached on the
    // interrupt or IPI paths (`smp::ProcessorRuntime::attach_local_apic`).
    smp::current_runtime().attach_local_apic();
    exceptions::install_for_current_processor();
    let console = serial_console(debug_state.clone());
    let cpu = X86Cpu::new(boot.platform());
    vmm::install_user_address_space(physical_memory_offset, cpu.processor_count());
    device::install_hooks();
    exceptions::verify_page_fault_returns();
    #[cfg(feature = "hv")]
    let hv_discovery = hv::Hypervisor::discover(cpu.platform_state());
    #[cfg(feature = "hv")]
    if let Ok(ref hypervisor) = hv_discovery {
        cpu.platform_state().install_hypervisor(hypervisor.clone());
        hypervisor.enable_on_current_processor();
    }
    let pci = pci::PciRoot::new(physical_memory_offset);
    // The translation topology is read before any device is programmed:
    // whether a function is confined decides which addresses its driver
    // may publish, and that has to be settled before the first ring is
    // allocated.
    let iommu_topology = iommu::discover(rsdp_address, physical_memory_offset);
    let virtio = pci.virtio_functions();
    let network_function = net::discover(&virtio);
    let host_share_function = host_fs::discover(&virtio);
    let entropy_function = entropy::discover(&virtio);
    let balloon_function = balloon::discover(&virtio);
    let vsock_function = vsock::discover(&virtio);
    let display_function = gpu::discover(&virtio);
    let input_functions = input::discover(&virtio);
    let sound_function = snd::discover(&virtio);
    let block_functions = block::discover(&virtio);
    // The TPM is checked before the kernel exists, because whether the
    // kernel is handed one is part of the platform it is built from; the
    // outcome is reported once the logger is up.
    let (measured_boot, measured_boot_discovery) = tpm::discover(
        rsdp_address,
        physical_memory_offset,
        cpu.clone(),
        handoff.tables.measurement_log,
    );
    let mut devices = DeviceInventory::new().with_debug_serial();
    if network_function.is_some() {
        devices = devices.with_network();
    }
    if host_share_function.is_some() {
        devices = devices.with_host_share();
    }
    if entropy_function.is_some() {
        devices = devices.with_entropy_device();
    }
    if balloon_function.is_some() {
        devices = devices.with_memory_balloon();
    }
    if vsock_function.is_some() {
        devices = devices.with_vsock();
    }
    if !block_functions.is_empty() {
        devices = devices.with_block_devices(block_functions.len());
    }
    cpu.platform_state().install_devices(devices);
    let boot_memory = collect_boot_memory_metadata(
        &handoff,
        physical_memory_offset,
        &debug_state.payload_digest(),
    );
    let kernel = helios_kernel::init_with_watchdog(
        Platform::with_watchdog(console, cpu.clone(), cpu.watchdog())
            .with_topology(
                ProcessorTopology::start_all_secondaries(
                    cpu.bootstrap_processor(),
                    cpu.processor_count(),
                )
                .with_startup_policy(ProcessorStartupPolicy::BootstrapOnly),
            )
            .with_dma_model(if iommu_topology.is_some() {
                DmaModel::Iommu
            } else {
                DmaModel::Translated
            })
            .with_devices(devices)
            .with_measured_boot(measured_boot)
            .with_boot_memory(boot_memory),
        cpu.platform_state().executor_group(),
    );
    smp::current_runtime().install_timer(kernel.timer());
    // The first line the logger can carry. The bootloader decides where
    // the kernel runs, so a runtime address means nothing against the
    // image's own symbols until it is shifted by this base; the inspector
    // reads this exact line out of the debug serial log to symbolise the
    // vCPUs of a guest that stopped answering.
    tracing::info!(
        virtual_base = format_args!("{:#x}", handoff.kernel.virtual_base),
        physical_base = format_args!("{:#x}", handoff.kernel.physical_base),
        "kernel image loaded"
    );
    if measured_boot_discovery.is_refusal() {
        tracing::warn!("{measured_boot_discovery}");
    } else {
        tracing::info!("{measured_boot_discovery}");
    }
    // Once the logger is up, so the bootstrap processor's result is in the
    // log beside every secondary's; still before any user code can run.
    #[cfg(feature = "native-users")]
    native::verify_user_isolation(user_isolation);
    let (xsave_standard_bytes, xsave_max_bytes) = extended_state::xsave_sizes();
    let supervisor_state = extended_state::supervisor_state_support();
    tracing::info!(
        xcr0 = format_args!("{:#x}", xcr0.bits()),
        xsave_standard_bytes,
        xsave_max_bytes,
        avx512 = xcr0.bits() & extended_state::AVX512_STATE != 0,
        xsaves = supervisor_state.xsaves,
        xss_supported = format_args!("{:#x}", supervisor_state.xss_mask),
        "x86 extended state enabled"
    );
    #[cfg(feature = "hv")]
    match hv_discovery {
        Ok(hypervisor) => hypervisor.log_online(),
        Err(reason) => tracing::info!(%reason, "x86 Intel VT-x hypervisor unavailable"),
    }
    let debug_state = cpu.debug_state();
    // The root DRBG is seeded before any component can ask for random
    // bytes. x86 has no firmware seed to read — the boot protocol here
    // is ACPI, not a device tree — so `RDSEED`/`RDRAND` is the
    // pre-executor source, and a processor without one refuses to boot
    // here rather than running with a predictable stream.
    //
    // Unlike the device-tree backends, this one cannot take the
    // bring-up read of its entropy device instead: that device is a PCI
    // function which has to be confined in its virtio-iommu domain
    // before it is programmed, and that pass also programs the block
    // device, which needs the root DRBG this call produces. It joins
    // through the reseed task once the executor runs.
    // QEMU's `vmgenid` device publishes the VM generation ID window
    // through an ACPI SSDT. It is found before the root DRBG is seeded so
    // that the identifier the machine boots with is the one every later
    // observation is compared against.
    // The machine's one AML namespace: vmgenid is found in it here, and
    // the processor-hotplug task owns it once the SCI is routed.
    let acpi_handler = smp::PhysicalOffsetAcpiHandler {
        physical_memory_offset,
        tsc_base,
        timebase,
    };
    // SAFETY: the RSDP address comes from the bootloader's handoff and the
    // handler maps through the direct map it left in place.
    let acpi_tables = unsafe { acpi::AcpiTables::from_rsdp(acpi_handler.clone(), rsdp_address) }
        .unwrap_or_else(|error| panic!("failed to parse ACPI tables: {error:?}"));
    let acpi_recorder = helios_acpi::NotifyRecorder::new(acpi_handler);
    let acpi_namespace = helios_acpi::load_namespace(&acpi_tables, &acpi_recorder)
        .unwrap_or_else(|error| panic!("x86 ACPI: {error}"));
    let fadt = acpi_tables
        .find_table::<Fadt>()
        .unwrap_or_else(|| panic!("x86 ACPI: the ACPI tables carry no FADT"));
    let s5_discovery = discover_s5(&fadt, &acpi_namespace);
    match &s5_discovery {
        Ok(s5) => {
            tracing::info!(
                pm1a_cnt_port = format_args!("{:#x}", s5.pm1a_cnt_port),
                pm1b_cnt_port = ?s5.pm1b_cnt_port,
                slp_typ_a = s5.slp_typ_a,
                slp_typ_b = s5.slp_typ_b,
                "ACPI S5 soft-off discovered"
            );
        }
        Err(error) => {
            tracing::warn!(
                %error,
                "ACPI S5 soft-off parameters (FADT PM1a_CNT_BLK / \\_S5) unavailable"
            );
        }
    }
    cpu.platform_state().install_acpi_s5(s5_discovery);

    let reset_discovery = discover_reset(&fadt).map(|reset| match reset {
        AcpiReset::SystemIo { port, value } => smp::X86ResetAction::SystemIo { port, value },
        AcpiReset::SystemMemory {
            physical_address,
            value,
        } => {
            let physical = usize::try_from(physical_address).unwrap_or_else(|_| {
                panic!("x86 ACPI RESET_REG physical address {physical_address:#x} overflows usize")
            });
            let virtual_address = smp::map_mmio_window(physical_memory_offset, physical, 1);
            smp::X86ResetAction::SystemMemory {
                virtual_address,
                value,
            }
        }
        AcpiReset::KeyboardController8042 => smp::X86ResetAction::KeyboardController8042,
    });
    match &reset_discovery {
        Ok(action) => {
            tracing::info!(?action, "x86 system reset mechanism discovered");
        }
        Err(error) => {
            tracing::warn!(
                %error,
                "x86 system reset mechanism (FADT RESET_REG / IAPC_BOOT_ARCH 8042) unavailable"
            );
        }
    }
    cpu.platform_state().install_acpi_reset(reset_discovery);
    let vmgenid_window = vmgenid::discover(&acpi_namespace, physical_memory_offset);
    let machine_generation =
        helios_kernel::MachineGeneration::new(vmgenid_window.map(|found| found.window));
    match vmgenid_window {
        Some(found) => tracing::info!(
            address = format_args!("{:#x}", found.address.get()),
            // The 16 bytes in the order they sit in the window.
            generation = format_args!(
                "{:032x}",
                u128::from_be_bytes(*found.window.read().as_bytes())
            ),
            "vmgenid online"
        ),
        None => tracing::info!(
            "no VM generation ID device; restores of this machine are invisible to it"
        ),
    }
    debug_state.install_machine_generation(machine_generation.clone());
    // Entropy observes the generation on every draw; this task bounds how
    // late the other reactions to a restore notice it.
    helios_kernel::spawn_generation_probe(&kernel, &machine_generation);
    let root_entropy = helios_kernel::seed_root_entropy(
        &cpu,
        None,
        None::<&helios_kernel::NoEntropyDevice>,
        machine_generation,
    );
    debug_state.install_root_entropy(root_entropy.clone());
    debug_state.record_boot_phase(helios_kernel::BootPhase::RootEntropySeeded, &cpu);
    // Settle the TPM-sealed machine seed early so `HibernateAuthKey` is
    // available for the early-boot resume probe without settling TPM twice.
    helios_kernel::settle_boot_signing_keys(&kernel, &debug_state);
    // The calendar is read once, here, before any component can ask
    // what time it is. The TSC carries wall time forward from that
    // reading; only a machine restore re-reads it, which the reactions
    // task does with the same clock.
    let rtc = rtc::discover(rsdp_address, physical_memory_offset);
    match &rtc {
        Some(rtc) => {
            debug_state.seed_wall_clock(cpu.now().ticks(), rtc);
        }
        None => {
            tracing::warn!("the FADT points at no readable CMOS clock; wall time reads as uptime");
        }
    }
    // Devices are brought up while the bootstrap processor still runs
    // with interrupts masked, so their MSI-X routes are published before
    // the first message can be delivered.
    let mut hibernate_devices = install_pci_devices(
        &cpu,
        &kernel,
        PciDeviceBringUp {
            pci: &pci,
            pool,
            physical_memory_offset,
            iommu_topology,
            network_function,
            host_share_function,
            entropy_function,
            balloon_function,
            vsock_function,
            display_function,
            input_functions: &input_functions,
            sound_function,
            block_functions: &block_functions,
        },
        &debug_state,
        root_entropy.clone(),
    );
    // Early-boot hibernate resume probe: runs synchronously on the BSP with
    // interrupts still masked, BEFORE starting secondaries, enabling swap, or
    // launching `init`. Diverges into the restore trampoline on a valid image.
    let wakeup_page_range =
        wakeup_page_phys..wakeup_page_phys + helios_hal::pmm::PhysFrame::SIZE as u64;
    hibernate::probe_and_resume_if_present(
        &cpu,
        &kernel,
        &debug_state,
        pool,
        &root_entropy,
        rtc.as_ref(),
        &mut hibernate_devices,
        physical_memory_offset,
        core::slice::from_ref(&wakeup_page_range),
    );
    let hibernate_receiver = debug_state.install_hibernate_service();
    kernel.spawn_local_detached(hibernate::serve_hibernate_requests(
        cpu.clone(),
        kernel.hibernate_handle(),
        debug_state.clone(),
        pool,
        hibernate_devices,
        hibernate_receiver,
        DEBUG_SERIAL_WRITER,
    ));
    helios_kernel::install_generation_reactions(&kernel, debug_state.clone(), rtc);
    // The SCI is routed with this processor's interrupts still masked,
    // after its latch is installed, so no delivery precedes its handler.
    let processor_hotplug = hotplug::install(&cpu, &acpi_tables, acpi_namespace, acpi_recorder);
    smp::join_shootdown_targets();
    x86_64::instructions::interrupts::enable();
    if let Some(firmware) = processor_hotplug {
        kernel.spawn_processor_hotplug(firmware);
    }
    debug_state.record_boot_phase(helios_kernel::BootPhase::DevicesInstalled, &cpu);
    let program_service = helios_kernel::install_component_host_program_service(
        &kernel,
        &cpu,
        &debug_state,
        read_debug_serial,
        DEBUG_SERIAL_WRITER,
    );
    smp::current_runtime().install_program_service(
        program_service.unwrap_or_else(|| panic!("x86 bootstrap did not install program service")),
    );
    if current_processor() == cpu.bootstrap_processor() {
        for processor in helios_kernel::component_host_processors_to_start(
            cpu.processor_count(),
            cpu.bootstrap_processor(),
        ) {
            // A possible processor that is not present stays offline: its
            // slot is built, and `ProcessorControl::online` starts it.
            if cpu.state.present_at_boot(processor) {
                cpu.start_processor(processor);
            }
        }
    }
    #[cfg(helios_hv_self_test)]
    kernel.spawn_local_detached(hv::self_test::run(cpu.clone(), kernel.processor_control()));
    run_current_processor(cpu, kernel, debug_state)
}

/// Brings up the virtio-PCI devices the platform exposes and publishes
/// their MSI-X routes to every processor.
///
/// A device's configuration message is addressed to the bootstrap local
/// APIC, but a multi-queue network device steers each queue pair's
/// message to the processor that drains the pair, so every processor
/// has to be able to dispatch a device vector. This runs while the
/// bootstrap processor is the only one online and its interrupts are
/// still masked, so the table is in place before the first message can
/// be delivered anywhere. The routes are installed unconditionally so
/// an interrupt from a device the kernel never claimed fails loudly
/// instead of being silently acknowledged.
struct PciDeviceBringUp<'a> {
    pci: &'a pci::PciRoot,
    pool: &'static helios_kernel::UserMemoryPool,
    physical_memory_offset: usize,
    iommu_topology: Option<iommu::IommuTopology>,
    network_function: Option<pci_types::PciAddress>,
    host_share_function: Option<pci_types::PciAddress>,
    entropy_function: Option<pci_types::PciAddress>,
    balloon_function: Option<pci_types::PciAddress>,
    vsock_function: Option<pci_types::PciAddress>,
    display_function: Option<pci_types::PciAddress>,
    input_functions: &'a [pci_types::PciAddress],
    sound_function: Option<pci_types::PciAddress>,
    block_functions: &'a [pci_types::PciAddress],
}

fn install_pci_devices<WatchdogImpl, MeasuredBootImpl>(
    cpu: &X86Cpu,
    kernel: &helios_kernel::Kernel<X86Cpu, WatchdogImpl, MeasuredBootImpl>,
    bring_up: PciDeviceBringUp<'_>,
    debug_state: &debug_state::RuntimeState,
    root_entropy: helios_kernel::RootEntropyHandle,
) -> hibernate::X86HibernateDevices
where
    WatchdogImpl: Watchdog + Clone,
    MeasuredBootImpl: helios_hal::measured_boot::MeasuredBoot,
{
    let PciDeviceBringUp {
        pci,
        pool,
        physical_memory_offset,
        iommu_topology,
        network_function,
        host_share_function,
        entropy_function,
        balloon_function,
        vsock_function,
        display_function,
        input_functions,
        sound_function,
        block_functions,
    } = bring_up;
    let destination_apic_id = cpu.bootstrap_apic_id();
    let processors = cpu.processor_count();
    let mut routes = exceptions::DeviceInterruptRoutes::new();
    let mut hibernate_devices =
        hibernate::X86HibernateDevices::new(cpu.clone(), debug_state.machine_generation_handle());
    // Every virtio function the kernel is about to drive has to be in a
    // domain before it is programmed, so the whole set is confined in
    // one pass from the same discovered inventory.
    let confined: alloc::vec::Vec<pci_types::PciAddress> = host_share_function
        .into_iter()
        .chain(network_function)
        .chain(entropy_function)
        .chain(balloon_function)
        .chain(vsock_function)
        .chain(display_function)
        .chain(input_functions.iter().copied())
        .chain(sound_function)
        .chain(block_functions.iter().copied())
        .collect();
    let mut confinement = iommu_topology
        .map(|topology| iommu::confine_devices(pci, topology, physical_memory_offset, &confined));
    if let Some(confinement) = &confinement {
        hibernate_devices.iommu = Some(confinement.device());
        let report = confinement.report();
        debug_state.install_iommu_report(report.clone());
        // The unit has no interrupt of its own to report a fault on, so
        // the kernel collects them on a task that sleeps between polls.
        kernel.spawn_detached(iommu::watch_faults(
            confinement.device(),
            report,
            kernel.timer(),
        ));
    } else {
        tracing::info!(
            "no virtio-iommu in the ACPI topology; device DMA reaches all of physical memory"
        );
    }
    let mut dma_arenas = iommu::X86DmaArenas::new(helios_kernel::UserPoolChunks::new(pool));
    if let Some(address) = host_share_function {
        let dma = iommu::dma_pool(
            &mut dma_arenas,
            confinement.as_mut(),
            address,
            physical_memory_offset,
            iommu::LARGE_DMA_CHUNK_BYTES,
            processors,
        );
        let transport = host_fs::install(
            cpu,
            pci,
            address,
            dma,
            exceptions::HOST_FS_INTERRUPT_VECTOR,
            destination_apic_id,
            debug_state,
        );
        hibernate_devices.host_fs = Some(transport.clone());
        routes.set_host_fs(exceptions::HOST_FS_INTERRUPT_VECTOR, transport);
    } else {
        tracing::warn!("virtio 9p device was not discovered on the PCI bus");
    }
    if let Some(address) = network_function {
        let dma = iommu::dma_pool(
            &mut dma_arenas,
            confinement.as_mut(),
            address,
            physical_memory_offset,
            iommu::LARGE_DMA_CHUNK_BYTES,
            processors,
        );
        let interrupts = net::install(
            cpu,
            kernel,
            net::PciFunction {
                root: pci,
                address,
                dma,
            },
            net::MsixDelivery {
                vector: exceptions::NETWORK_INTERRUPT_VECTOR,
                destination_apic_id,
            },
            debug_state,
        );
        hibernate_devices.network = Some(interrupts.configuration.device().clone());
        for (vector, handler) in interrupts.queues {
            routes.add_network(vector, handler);
        }
        routes.add_network(
            exceptions::NETWORK_INTERRUPT_VECTOR,
            interrupts.configuration,
        );
    } else {
        tracing::warn!("virtio network device was not discovered on the PCI bus");
    }
    if let Some(address) = entropy_function {
        let dma = iommu::dma_pool(
            &mut dma_arenas,
            confinement.as_mut(),
            address,
            physical_memory_offset,
            iommu::SMALL_DMA_CHUNK_BYTES,
            processors,
        );
        let device = entropy::install(
            kernel,
            pci,
            address,
            dma,
            exceptions::ENTROPY_INTERRUPT_VECTOR,
            destination_apic_id,
            root_entropy.clone(),
        );
        hibernate_devices.entropy = Some(device.device().clone());
        routes.set_entropy(exceptions::ENTROPY_INTERRUPT_VECTOR, device);
    } else {
        tracing::warn!("virtio entropy device was not discovered on the PCI bus");
    }
    if let Some(address) = vsock_function {
        let dma = iommu::dma_pool(
            &mut dma_arenas,
            confinement.as_mut(),
            address,
            physical_memory_offset,
            iommu::LARGE_DMA_CHUNK_BYTES,
            processors,
        );
        let device = vsock::install(
            cpu,
            kernel,
            net::PciFunction {
                root: pci,
                address,
                dma,
            },
            net::MsixDelivery {
                vector: exceptions::VSOCK_INTERRUPT_VECTOR,
                destination_apic_id,
            },
            debug_state,
        );
        hibernate_devices.vsock = Some(device.device().clone());
        routes.set_vsock(exceptions::VSOCK_INTERRUPT_VECTOR, device);
    } else {
        tracing::warn!("virtio vsock device was not discovered on the PCI bus");
    }
    if let Some(address) = display_function {
        let dma = iommu::dma_pool(
            &mut dma_arenas,
            confinement.as_mut(),
            address,
            physical_memory_offset,
            iommu::LARGE_DMA_CHUNK_BYTES,
            processors,
        );
        let device = gpu::install(
            cpu,
            kernel,
            net::PciFunction {
                root: pci,
                address,
                dma,
            },
            net::MsixDelivery {
                vector: exceptions::DISPLAY_INTERRUPT_VECTOR,
                destination_apic_id,
            },
            debug_state,
        );
        hibernate_devices.display = Some(device.device().clone());
        routes.set_display(exceptions::DISPLAY_INTERRUPT_VECTOR, device);
    } else {
        tracing::info!("no virtio-gpu function on the PCI bus; this machine has no display");
    }
    if let Some(address) = balloon_function {
        let dma = iommu::dma_pool(
            &mut dma_arenas,
            confinement.as_mut(),
            address,
            physical_memory_offset,
            iommu::SMALL_DMA_CHUNK_BYTES,
            processors,
        );
        let installed = balloon::install(
            kernel,
            pci,
            address,
            dma,
            debug_state.machine_generation_handle(),
        );
        hibernate_devices.balloon = Some(installed.device);
        debug_state.install_memory_balloon(installed.handle);
    }
    if input_functions.is_empty() {
        tracing::info!("no virtio-input function on the PCI bus; this machine has no input device");
    }
    let input_devices: alloc::vec::Vec<(pci_types::PciAddress, iommu::X86DmaPool)> =
        input_functions
            .iter()
            .map(|address| {
                let dma = iommu::dma_pool(
                    &mut dma_arenas,
                    confinement.as_mut(),
                    *address,
                    physical_memory_offset,
                    iommu::SMALL_DMA_CHUNK_BYTES,
                    processors,
                );
                (*address, dma)
            })
            .collect();
    for device in input::install(
        kernel,
        pci,
        &input_devices,
        destination_apic_id,
        debug_state,
    ) {
        hibernate_devices
            .inputs
            .push(device.device.device().clone());
        routes.add_input(device.vector, device.device);
    }
    if let Some(address) = sound_function {
        let dma = iommu::dma_pool(
            &mut dma_arenas,
            confinement.as_mut(),
            address,
            physical_memory_offset,
            iommu::SMALL_DMA_CHUNK_BYTES,
            processors,
        );
        let device = snd::install(
            kernel,
            net::PciFunction {
                root: pci,
                address,
                dma,
            },
            net::MsixDelivery {
                vector: exceptions::SOUND_INTERRUPT_VECTOR,
                destination_apic_id,
            },
            debug_state,
        );
        hibernate_devices.sound = Some(device.device().clone());
        routes.set_sound(exceptions::SOUND_INTERRUPT_VECTOR, device);
    } else {
        tracing::info!("no virtio-snd function on the PCI bus; this machine has no sound device");
    }
    if block_functions.is_empty() {
        tracing::warn!("virtio block device was not discovered on the PCI bus");
    }
    let block_devices: alloc::vec::Vec<(pci_types::PciAddress, iommu::X86DmaPool)> =
        block_functions
            .iter()
            .map(|address| {
                let dma = iommu::dma_pool(
                    &mut dma_arenas,
                    confinement.as_mut(),
                    *address,
                    physical_memory_offset,
                    iommu::LARGE_DMA_CHUNK_BYTES,
                    processors,
                );
                (*address, dma)
            })
            .collect();
    let (swap_handle, swap_disk) = helios_kernel::install_swap::<_, block::SwapBackend>(
        kernel.spawner(),
        kernel.timer(),
        cpu.clone(),
        debug_state.instance_registry(),
        kernel.native_spaces(),
    );
    debug_state.install_swap(swap_handle);
    for block in block::install(
        cpu,
        kernel,
        pci,
        &block_devices,
        destination_apic_id,
        debug_state,
        root_entropy,
        swap_disk,
    ) {
        hibernate_devices.blocks.push(block.device.device().clone());
        routes.add_block(block.vector, block.device);
    }
    kernel.spawn_detached(helios_kernel::maintain_dma_arenas(
        dma_arenas,
        kernel.timer(),
    ));
    // COM1 interrupts through the I/O APIC, not MSI-X, but its vector
    // registers beside the message-signalled routes. The redirection
    // entry is armed only once the table is installed, so no delivery
    // can precede its handler.
    routes.set_debug_serial(
        exceptions::DEBUG_SERIAL_INTERRUPT_VECTOR,
        DebugSerial::console().interrupt_handler::<DebugSerial>(),
    );
    cpu.platform_state().install_device_interrupts(routes);
    cpu.platform_state().io_apics().program_redirection(
        ioapic::COM1,
        exceptions::DEBUG_SERIAL_INTERRUPT_VECTOR,
        destination_apic_id,
    );
    hibernate_devices
}

/// The ACPI tables, opened before the bootstrap allocator is primed.
/// Nothing read through them may allocate: MADT and SRAT entries are
/// walked in place rather than collected into `AcpiPlatform`.
fn pre_heap_acpi_tables(
    rsdp_address: usize,
    physical_memory_offset: usize,
) -> AcpiTables<smp::PhysicalOffsetAcpiHandler> {
    let handler = smp::PhysicalOffsetAcpiHandler {
        physical_memory_offset,
        tsc_base: 0,
        timebase: Timebase::new(1),
    };
    // SAFETY: `rsdp_address` comes from the bootloader's Limine handoff and
    // `handler` maps physical ACPI tables via the bootloader's direct physical map.
    unsafe { AcpiTables::from_rsdp(handler, rsdp_address) }
        .unwrap_or_else(|error| panic!("failed to parse ACPI tables before the heap: {error:?}"))
}

/// Each possible processor's local APIC id, present or not
/// ([`smp::possible_processors`]), in MADT entry order: the order `smp`
/// numbers processors in, whose first entry is the bootstrap processor.
/// The possible set, not the present one, sizes every per-processor and
/// per-node structure, so a processor firmware hot-adds later already
/// has its slot on the node the SRAT gives it. Read in place, so it
/// answers before the heap exists.
struct MadtProcessors {
    madt: PhysicalMapping<smp::PhysicalOffsetAcpiHandler, Madt>,
}

impl MadtProcessors {
    fn new(tables: &AcpiTables<smp::PhysicalOffsetAcpiHandler>) -> Self {
        let madt = tables
            .find_table::<Madt>()
            .unwrap_or_else(|| panic!("ACPI tables did not expose an MADT"));
        let processors = Self { madt };
        assert!(
            processors.apic_ids().next().is_some(),
            "MADT did not list any possible processors"
        );
        processors
    }

    fn apic_ids(&self) -> impl Iterator<Item = u32> + '_ {
        smp::possible_processors(self.madt.get()).map(|processor| processor.apic_id)
    }
}

impl ProcessorIdentities for MadtProcessors {
    fn processor_count(&self) -> usize {
        self.apic_ids().count()
    }

    fn hardware_id(&self, processor: ProcessorId) -> u64 {
        let index = usize::from(processor.id());
        self.apic_ids()
            .nth(index)
            .map(u64::from)
            .unwrap_or_else(|| panic!("the MADT names no possible processor {index}"))
    }
}

#[cfg(target_os = "none")]
global_asm!(include_str!("snapshot.S"));

#[repr(C)]
struct X86CaptureResult {
    status: u64,
    handoff_phys: u64,
}

unsafe extern "C" {
    static __helios_text_start: u8;
    static __helios_text_end: u8;
    static __helios_rodata_start: u8;
    static __helios_rodata_end: u8;
    static __helios_data_start: u8;
    static __helios_data_end: u8;
    static __helios_bss_start: u8;
    static __helios_bss_end: u8;
    fn helios_x86_capture_and_suspend(
        ctx: *mut X86_64SnapshotContext,
        callback: extern "C" fn(*const X86_64SnapshotContext, *mut core::ffi::c_void),
        opaque: *mut core::ffi::c_void,
    ) -> X86CaptureResult;
}

extern "C" fn x86_suspend_trampoline<F, T>(
    raw: *const X86_64SnapshotContext,
    opaque: *mut core::ffi::c_void,
) where
    F: FnOnce(BspSnapshotContext) -> T,
{
    // SAFETY: `helios_x86_capture_and_suspend` populates `raw` before invoking
    // this trampoline strictly below `raw.rsp`.
    let context = unsafe { BspSnapshotContext::from_x86_64(&*raw) };
    // SAFETY: `opaque` is the unique live `BspSuspendSlot<F, T>` owned by
    // `X86Cpu::capture_bsp_state`, invoked once on the initial capture path.
    unsafe { BspSuspendSlot::<F, T>::invoke(opaque, context) };
}

const _: () = {
    assert!(core::mem::offset_of!(X86_64SnapshotContext, rbx) == 0x00);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, rbp) == 0x08);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, r12) == 0x10);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, r13) == 0x18);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, r14) == 0x20);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, r15) == 0x28);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, rsp) == 0x30);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, rip) == 0x38);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, rflags) == 0x40);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, cr3) == 0x48);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, cr0) == 0x50);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, cr4) == 0x58);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, efer) == 0x60);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, fs_base) == 0x68);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, gs_base) == 0x70);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, mxcsr) == 0x78);
    assert!(core::mem::offset_of!(X86_64SnapshotContext, fcw) == 0x7c);
};

fn x86_section_range(
    start_sym: *const u8,
    end_sym: *const u8,
    handoff: &boot::LimineBootHandoff,
) -> KernelSectionRange {
    let vstart = start_sym.addr() as u64;
    let vend = end_sym.addr() as u64;
    let len = vend
        .checked_sub(vstart)
        .unwrap_or_else(|| panic!("x86 kernel section end {vend:#x} precedes start {vstart:#x}"));
    let offset = vstart
        .checked_sub(handoff.kernel.virtual_base)
        .unwrap_or_else(|| {
            panic!(
                "x86 kernel section {vstart:#x} precedes virtual base {:#x}",
                handoff.kernel.virtual_base
            )
        });
    let pstart = handoff
        .kernel
        .physical_base
        .checked_add(offset)
        .expect("x86 kernel section physical address overflow");
    KernelSectionRange::new(pstart, vstart, len)
}

fn collect_boot_memory_metadata(
    handoff: &boot::LimineBootHandoff,
    physical_memory_offset: usize,
    payload_sha256: &[u8; 32],
) -> BootMemoryMetadata {
    let text = x86_section_range(
        &raw const __helios_text_start,
        &raw const __helios_text_end,
        handoff,
    );
    let rodata = x86_section_range(
        &raw const __helios_rodata_start,
        &raw const __helios_rodata_end,
        handoff,
    );
    let data = x86_section_range(
        &raw const __helios_data_start,
        &raw const __helios_data_end,
        handoff,
    );
    let bss = x86_section_range(
        &raw const __helios_bss_start,
        &raw const __helios_bss_end,
        handoff,
    );
    let image_end_virt = [
        text.virtual_end(),
        rodata.virtual_end(),
        data.virtual_end(),
        bss.virtual_end(),
    ]
    .into_iter()
    .max()
    .unwrap_or(handoff.kernel.virtual_base);
    let image_len = image_end_virt
        .saturating_sub(handoff.kernel.virtual_base)
        .next_multiple_of(PhysFrame::SIZE as u64);
    let mut metadata = BootMemoryMetadata {
        kernel_sections: KernelImageSections {
            image: Some(KernelSectionRange::new(
                handoff.kernel.physical_base,
                handoff.kernel.virtual_base,
                image_len,
            )),
            text,
            rodata,
            data,
            bss,
            uninit: None,
            stack: None,
        },
        physical_memory_offset,
        ..BootMemoryMetadata::default()
    };

    for region in handoff.memory_map.regions() {
        let _ = metadata.firmware_memory_map.try_push(region);
        if region.kind == BootMemoryKind::BootloaderReclaimable {
            let _ = metadata
                .bootloader_reclaimable
                .try_push(BootPhysicalRange::new(region.start, region.end));
        }
    }

    if let Some(dtb_addr) = handoff.tables.device_tree_blob {
        // Flattened Device Tree header starts with big-endian magic 0xd00dfeed
        // followed by big-endian totalsize at byte offset 4.
        // SAFETY: Limine provided a mapped readable DTB header at `dtb_addr`.
        let header = unsafe { core::slice::from_raw_parts(dtb_addr as *const u8, 8) };
        let magic = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        if magic == 0xd00d_feed {
            let total_size = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
            let phys = dtb_addr
                .checked_sub(physical_memory_offset)
                .unwrap_or(dtb_addr) as u64;
            metadata.device_tree_blob = Some(BootPhysicalRange::from_start_len(
                phys,
                u64::from(total_size),
            ));
        }
    }

    for module in handoff.modules.modules() {
        let is_bootfs = module
            .path
            .rsplit(|&byte| byte == b'/')
            .next()
            .is_some_and(|name| name == b"helios-bootfs");
        if is_bootfs {
            let phys = module
                .address
                .checked_sub(physical_memory_offset)
                .unwrap_or(module.address) as u64;
            metadata.boot_payload = Some(BootPayloadMetadata {
                physical_address: phys,
                len: module.size as u64,
                sha256: *payload_sha256,
            });
            break;
        }
    }

    metadata
}

fn boot_reserved_ranges(handoff: &boot::LimineBootHandoff) -> BootReservedRanges {
    let executable_bytes = align_up(
        usize::try_from(handoff.kernel.size).unwrap_or_else(|_| {
            panic!(
                "Limine executable file size does not fit usize: {}",
                handoff.kernel.size
            )
        }),
        PAGE_BYTES,
    );
    let loaded_executable_start =
        usize::try_from(handoff.kernel.physical_base).unwrap_or_else(|_| {
            panic!(
                "Limine executable physical base does not fit usize: {:#x}",
                handoff.kernel.physical_base
            )
        });
    let loaded_executable_end = loaded_executable_start
        .checked_add(executable_bytes)
        .unwrap_or_else(|| {
            panic!(
                "Limine executable loaded range overflow: start={loaded_executable_start:#x}, len={executable_bytes:#x}"
            )
        });
    let file_start = handoff.kernel.file_address;
    let file_end = file_start.checked_add(executable_bytes).unwrap_or_else(|| {
        panic!("Limine executable file range overflow: start={file_start:#x}, len={executable_bytes:#x}")
    });

    let mut reserved = BootReservedRanges::new();
    reserved.reserve(loaded_executable_start..loaded_executable_end);
    reserved.reserve(file_start..file_end);
    reserved
}

fn reserve_wakeup_page(
    handoff: &boot::LimineBootHandoff,
    reserved_ranges: &BootReservedRanges,
) -> Range<usize> {
    handoff
        .memory_map
        .regions()
        .flat_map(|region| usable_region_segments(region, reserved_ranges))
        .flatten()
        .find_map(|segment| {
            let start = align_up(segment.start, smp::WAKEUP_PAGE_BYTES);
            let end = segment.end.min(smp::SIPI_MAX_PHYSICAL_ADDRESS);
            (start
                .checked_add(smp::WAKEUP_PAGE_BYTES)
                .is_some_and(|next| next <= end))
            .then_some(start..start + smp::WAKEUP_PAGE_BYTES)
        })
        .unwrap_or_else(|| panic!("failed to reserve a low-memory wakeup page for x86 AP startup"))
}

/// The usable memory the kernel may own, each region on its node.
fn boot_memory_regions<'n, Numa: NumaTopology>(
    handoff: &boot::LimineBootHandoff,
    physical_memory_offset: usize,
    reserved_ranges: &BootReservedRanges,
    excluded: Option<Range<usize>>,
    numa: &'n Numa,
) -> impl Iterator<Item = MemoryRegion> + use<'n, Numa> {
    let mut reserved_ranges = reserved_ranges.clone();
    if let Some(excluded) = excluded {
        reserved_ranges.reserve(excluded);
    }
    handoff.memory_map.regions().flat_map(move |region| {
        // SAFETY: Limine's usable entries are RAM nothing else owns, mapped
        // in the higher-half direct map at `physical_memory_offset`, and
        // the kernel image, modules and the wakeup page are reserved out.
        unsafe { usable_node_regions(region, &reserved_ranges, physical_memory_offset, numa) }
    })
}

/// The kernel console: every record is retained for the debugger and
/// mirrored to the debug UART, as it is on aarch64.
///
/// Mirroring is not a debugging aid to switch on when something breaks.
/// Anything the kernel reports before the inspector's RPC transport
/// exists — device discovery, feature negotiation, the reason a device
/// refused to come up — reaches the outside world through this UART or
/// through nowhere at all, and a bring-up failure is exactly the case
/// where the transport never arrives. x86 used to mirror only under the
/// watchdog self-test, which is why a panic in PCI bring-up left a boot
/// log holding the panic line and nothing that explained it.
///
/// The port itself is already configured by the time any console exists:
/// `serial_uart_init` runs once, on the bootstrap processor, and a
/// console built on an application processor writes to the port that
/// processor's siblings are already using.
fn serial_console(
    debug_state: debug_state::RuntimeState,
) -> helios_kernel::RecordingConsole<debug_state::RuntimeState, impl FnMut() -> u64> {
    helios_kernel::RecordingConsole::new(debug_state, read_tsc, Some(DEBUG_SERIAL_WRITER))
}

#[derive(Clone)]
pub struct X86Cpu {
    state: Arc<smp::X86PlatformState>,
}

impl X86Cpu {
    fn new(state: Arc<smp::X86PlatformState>) -> Self {
        Self { state }
    }

    pub(crate) fn platform_state(&self) -> &smp::X86PlatformState {
        &self.state
    }

    pub(crate) fn debug_state(&self) -> debug_state::RuntimeState {
        self.state.debug_state()
    }

    /// Local-APIC id of the bootstrap processor: the destination every
    /// device MSI-X message is addressed to.
    /// The local APIC an MSI-X message for `processor` must target.
    ///
    /// Falls back to the bootstrap processor's APIC for a slot ACPI did
    /// not describe, so a vector is never programmed with a destination
    /// no processor answers.
    pub(crate) fn apic_id_of_processor(&self, processor: helios_hal::cpu::ProcessorId) -> u32 {
        self.state
            .apic_id_of(processor)
            .unwrap_or_else(|| self.bootstrap_apic_id())
    }

    pub(crate) fn bootstrap_apic_id(&self) -> u32 {
        let bootstrap = self.state.bootstrap_processor();
        self.state
            .apic_id_of(bootstrap)
            .unwrap_or_else(|| panic!("x86 bootstrap processor {bootstrap:?} has no local-APIC id"))
    }

    pub(crate) fn watchdog(&self) -> crate::watchdog::X86Watchdog {
        self.state.watchdog()
    }
}

/// The processor identity `hal` publishes as a linkage contract.
///
/// `fs` carries this processor's anchor from `install_bootstrap_anchor`
/// onwards, which `x86_kernel_main` runs before the heap and the ACPI
/// tables exist, so this answers on every path including one that holds
/// no state at all.
#[unsafe(no_mangle)]
extern "Rust" fn helios_current_processor() -> ProcessorId {
    smp::current_processor()
}

/// Reads `CR8`, the local APIC's task-priority class.
fn read_cr8() -> u64 {
    let value: u64;
    // SAFETY: reading CR8 has no side effect.
    unsafe {
        asm!("mov {}, cr8", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Writes `CR8`, the local APIC's task-priority class.
///
/// # Safety
///
/// The class decides which interrupts the processor takes: the caller
/// restores the previous value before it relies on an interrupt that the
/// new one withholds.
unsafe fn write_cr8(value: u64) {
    // SAFETY: forwarded to the caller.
    unsafe {
        asm!("mov cr8, {}", in(reg) value, options(nomem, nostack, preserves_flags));
    }
}

/// `CR8` raised to [`exceptions::WAKE_ONLY_TASK_PRIORITY`] on the
/// processor that took it, and put back to what it was when dropped.
///
/// The local APIC then holds every vector below class 14 pending (the
/// timer, the device vectors, the APIC error) and still delivers the
/// wake and shootdown IPIs, which sit in class 14. It leaves the
/// interrupt flag alone. `CR8` is the processor's own register, so the
/// value is not `Send`.
pub struct X86WakeOnlyMask {
    previous: u64,
    _processor_local: core::marker::PhantomData<*mut ()>,
}

impl Drop for X86WakeOnlyMask {
    fn drop(&mut self) {
        compiler_fence(Ordering::SeqCst);
        // SAFETY: restores the value read when the mask was raised.
        unsafe { write_cr8(self.previous) };
    }
}

impl Cpu for X86Cpu {
    #[cfg(feature = "hv")]
    type Hypervisor = hv::Hypervisor;
    #[cfg(not(feature = "hv"))]
    type Hypervisor = core::convert::Infallible;
    #[cfg(feature = "native-users")]
    type Native = native::X86Native;
    #[cfg(not(feature = "native-users"))]
    type Native = core::convert::Infallible;
    #[cfg(feature = "native-users")]
    fn native(&self) -> Result<&Self::Native, helios_hal::native::NativeUnavailable> {
        self.state.user_isolation().require()?;
        Ok(&native::X86Native)
    }
    #[cfg(feature = "hv")]
    fn hv(&self) -> Option<&Self::Hypervisor> {
        self.state.hypervisor()
    }
    // The local APIC timer runs in periodic mode at the scheduler tick;
    // `set_deadline` only starts it.
    const TIMER_INTERRUPT: TimerInterrupt = TimerInterrupt::Periodic;

    fn processor_count(&self) -> usize {
        self.state.processor_count()
    }

    fn bootstrap_processor(&self) -> ProcessorId {
        self.state.bootstrap_processor()
    }

    fn park_current(&self, masked: LocalInterruptsMasked) {
        // HLT halts the processor until an unmasked interrupt fires.
        // The caller masked IRQs before its final ready-work re-test and
        // hands the guard here: no local interrupt handler (device
        // completion, timer tick, wake IPI) can run between that re-test
        // and the halt. Any local or remote interrupt raised after masking
        // stays pending in the LAPIC IRR, and any remote wake published
        // through `wake_processor` also sets `wake_pending`.
        //
        // While halted, this processor leaves the active TLB-shootdown set
        // (`smp::enter_idle_tlb`) so broadcasters skip sending it IPIs. On
        // wake, `cli` immediately re-masks interrupts and
        // `smp::exit_idle_tlb` rejoins the active set and flushes the local
        // TLB if any shootdown generation advanced during the halt, before
        // `drop(masked)` re-enables interrupts.
        //
        // `sti` has a one-instruction shadow, so `sti; hlt` is atomic: an
        // interrupt already pending or arriving between the two cannot be
        // taken and forgotten before the halt.
        assert!(
            !x86_64::instructions::interrupts::are_enabled(),
            "x86 park_current was entered with interrupts unmasked"
        );
        assert!(
            masked.was_enabled(),
            "x86 park_current was entered under an outer interrupt mask, where HLT never returns"
        );
        if smp::current_runtime().take_wake_pending() {
            drop(masked);
            return;
        }
        smp::enter_idle_tlb();
        compiler_fence(Ordering::SeqCst);
        // SAFETY: interrupts are currently masked after checking `wake_pending`
        // and leaving the active TLB set; `sti; hlt` atomically enables
        // interrupts and halts until the next unmasked interrupt arrives, and
        // `cli` restores the masked state `masked` owns before `exit_idle_tlb`
        // runs and `drop(masked)` re-enables interrupts.
        unsafe {
            core::arch::asm!("sti; hlt; cli", options(nostack));
        }
        compiler_fence(Ordering::SeqCst);
        smp::exit_idle_tlb();
        drop(masked);
    }

    type WakeOnlyMask = X86WakeOnlyMask;

    fn mask_to_wake_only(&self) -> X86WakeOnlyMask {
        // Raise the task-priority register so the local APIC holds every
        // vector below class 14 pending: the timer, the device vectors,
        // the APIC error. The wake and shootdown IPIs sit in class 14 and
        // still get through (`exceptions::WAKE_INTERRUPT_VECTOR`).
        // `mov cr8` is the 64-bit form of the TPR write and works in
        // xAPIC and x2APIC mode alike.
        let previous = read_cr8();
        // SAFETY: CR8 is the task-priority register, and raising it only
        // withholds interrupts; the guard puts the previous value back.
        unsafe { write_cr8(exceptions::WAKE_ONLY_TASK_PRIORITY) };
        compiler_fence(Ordering::SeqCst);
        X86WakeOnlyMask {
            previous,
            _processor_local: core::marker::PhantomData,
        }
    }

    fn park_wake_only(&self, word: &AtomicU8, held: u8) {
        assert!(
            !x86_64::instructions::interrupts::are_enabled(),
            "x86 park_wake_only was entered with interrupts enabled, before the finer mask \
             was in place"
        );
        let mask = self.mask_to_wake_only();
        if word.load(Ordering::Acquire) == held {
            smp::enter_idle_tlb();
            while word.load(Ordering::Acquire) == held {
                // `sti; hlt` is atomic: a wake IPI already pending, or one
                // that arrives during the halt, completes it, and the
                // handler runs in the instruction shadow before `cli`.
                // Nothing else can be taken, because the register above
                // withholds it. The word was tested with interrupts masked,
                // so a store made after the test raises a wake that this
                // halt completes on. Any in-flight TLB shootdown IPI sent
                // before `enter_idle_tlb` became visible is still admitted by
                // `mask` and acknowledged cleanly.
                compiler_fence(Ordering::SeqCst);
                // SAFETY: interrupts were masked on entry and are masked
                // again before the next test.
                unsafe {
                    core::arch::asm!("sti; hlt; cli", options(nostack));
                }
                compiler_fence(Ordering::SeqCst);
            }
            smp::exit_idle_tlb();
        }
        drop(mask);
        // The wake the loop took, or one that raced it, leaves its latch
        // set; `park_current` would take it as a wake for work it does
        // not have.
        smp::current_runtime().take_wake_pending();
    }

    fn start_processor(&self, processor: ProcessorId) {
        self.state
            .start_processor(processor, secondary_start_rust as *const () as usize);
    }

    /// Saves the callee-saved context, leaves the shootdown set, masks the
    /// local APIC timer and halts with interrupts masked until
    /// [`Cpu::restart_processor`] sends INIT/SIPI; the handshake and what
    /// is re-seeded on the way back are in `smp::stop_current_processor`.
    fn stop_current(&self) {
        smp::stop_current_processor(&self.state);
    }

    /// May land at any point after the kernel published the stop: the
    /// restart waits for the processor to reach its halt, then claims the
    /// stop with a compare-exchange, so it restarts the processor exactly
    /// once (`smp::X86PlatformState::restart_processor`).
    fn restart_processor(&self, processor: ProcessorId) {
        self.state
            .restart_processor(processor, smp::resume_current_rust as *const () as usize);
    }

    fn wake_processor(&self, processor: ProcessorId) {
        // Publish before signalling: `park_current` runs under masked
        // interrupts, so a target on its way into HLT either sees this
        // store or takes the pending IPI.
        if let Some(apic_id) = self.state.publish_wake(processor) {
            smp::send_wake_ipi(apic_id);
        }
    }

    fn now(&self) -> Instant {
        let offset = self.state.timebase_offset();
        let base = self.state.tsc_base();
        Instant::new(read_tsc().saturating_sub(base).saturating_add(offset))
    }

    fn continue_timebase(&self, floor: Instant) {
        self.state.continue_timebase(read_tsc(), floor.ticks());
    }

    fn timebase(&self) -> Timebase {
        self.state.timebase()
    }

    fn set_deadline(&self, deadline: Instant) {
        let _ = deadline;
        smp::ensure_local_scheduler_timer(exceptions::TIMER_INTERRUPT_VECTOR);
    }

    fn publish_executable(&self, ptr: *const u8, len: usize) {
        helios_kernel::runtime_memory::publish_code_memory(ptr, len);
    }

    fn unpublish_executable(&self, ptr: *const u8, len: usize) {
        helios_kernel::runtime_memory::unpublish_code_memory(ptr, len);
    }

    fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
        Some(detect_x86_native_feature)
    }

    fn has_lazy_commit_virtual_memory(&self) -> bool {
        // `X86UserAddressSpace` reserves four-level-paging ranges without
        // touching a frame and commits them page by page on request, so the
        // runtime can pre-reserve a 4 GiB slot per linear memory out of the
        // 32 TiB user window and pay physical memory only for what a guest
        // actually touches.
        true
    }

    fn fill_entropy(&self, buffer: &mut [u8]) -> Result<EntropyQuality, EntropyUnavailable> {
        if !x86_has_rdrand() {
            return Err(EntropyUnavailable);
        }
        fill_with_rdrand(buffer);
        Ok(EntropyQuality::Cryptographic)
    }

    fn capture_bsp_state<T, F>(
        &self,
        on_captured: F,
    ) -> Result<SnapshotPoint<T>, SnapshotUnsupported>
    where
        F: FnOnce(BspSnapshotContext) -> T,
    {
        const IA32_EFER: u32 = 0xc000_0080;
        const IA32_FS_BASE: u32 = 0xc000_0100;
        const IA32_GS_BASE: u32 = 0xc000_0101;
        // SAFETY: `IA32_EFER` is always present in 64-bit long mode and reading it has no side effects.
        let efer = unsafe { x86_64::registers::model_specific::Msr::new(IA32_EFER).read() };
        // SAFETY: `IA32_FS_BASE` is always present in 64-bit long mode and reading it has no side effects.
        let fs_base = unsafe { x86_64::registers::model_specific::Msr::new(IA32_FS_BASE).read() };
        // SAFETY: `IA32_GS_BASE` is always present in 64-bit long mode and reading it has no side effects.
        let gs_base = unsafe { x86_64::registers::model_specific::Msr::new(IA32_GS_BASE).read() };
        let mut raw = X86_64SnapshotContext {
            efer,
            fs_base,
            gs_base,
            ..X86_64SnapshotContext::default()
        };
        let mut slot = BspSuspendSlot::new(on_captured);
        #[cfg(feature = "hv")]
        hv::teardown_current_processor();
        // SAFETY: `&raw mut raw` is a valid, aligned `X86_64SnapshotContext`
        // matching the offsets pinned for `helios_x86_capture_and_suspend`,
        // and `&raw mut slot` stays live on this frame across the callback.
        let result = unsafe {
            helios_x86_capture_and_suspend(
                &raw mut raw,
                x86_suspend_trampoline::<F, T>,
                (&raw mut slot).cast(),
            )
        };
        if result.status == 0 {
            #[cfg(feature = "hv")]
            if let Some(hypervisor) = self.state.hypervisor() {
                hypervisor.enable_on_current_processor();
            }
            Ok(SnapshotPoint::Captured(slot.take_output()))
        } else {
            let handoff_virt = (result.handoff_phys as usize)
                .checked_add(self.state.physical_memory_offset())
                .expect("hibernate resume handoff address overflows HHDM");
            let wire_ptr =
                core::ptr::with_exposed_provenance_mut::<ResumeHandoffWire>(handoff_virt);
            // SAFETY: `result.handoff_phys` points to the `ResumeHandoffWire`
            // placed on the safe trampoline page by the boot kernel, readable
            // in the image kernel's HHDM while the machine is still frozen.
            let wire = unsafe { core::ptr::read_volatile(wire_ptr) };
            // SAFETY: wipe fresh entropy from the free trampoline page after reading.
            unsafe {
                core::ptr::write_bytes(wire_ptr, 0, 1);
            }
            Ok(SnapshotPoint::Resumed(ResumeHandoff::from_wire(wire)))
        }
    }

    fn wait_processor_stopped(&self, processor: ProcessorId) {
        while !self.state.has_stopped(processor) {
            core::hint::spin_loop();
        }
    }

    fn restore_bsp_post_resume_state(&self) {
        self.state.restore_bsp_post_resume_state();
        // Keep `CR8` at wake-only priority while enabling `IF=1`, matching
        // `FrozenMachine`'s contract until `thaw()` drops the wake-only mask.
        // SAFETY: `CR8` is the task-priority register; raising it holds off
        // device and timer interrupts while admitting wake/shootdown IPIs.
        unsafe { write_cr8(exceptions::WAKE_ONLY_TASK_PRIORITY) };
        x86_64::instructions::interrupts::enable();
    }

    fn shutdown(&self) -> ! {
        let s5 = self
            .state
            .acpi_s5()
            .unwrap_or_else(|| {
                panic!(
                    "x86 shutdown failed: ACPI S5 soft-off was not initialized \
                     (expected FADT PM1a_CNT_BLK and DSDT \\_S5)"
                )
            })
            .as_ref()
            .unwrap_or_else(|error| {
                panic!(
                    "x86 shutdown failed: no ACPI S5 soft-off mechanism available \
                     (checked FADT PM1a_CNT_BLK and DSDT \\_S5): {error}"
                )
            });

        DEBUG_CONSOLE.disable_async_tx_and_flush(&DebugSerial);
        x86_64::instructions::interrupts::disable();
        // SAFETY: `pm1a_cnt_port` is the ACPI FADT PM1a_CNT_BLK I/O port
        // validated during ACPI bring-up; writing `(SLP_TYPa << 10) | SLP_EN`
        // triggers an ACPI S5 soft-off (ACPI 6.5 §4.8.3.2.1).
        unsafe {
            PortWriteOnly::<u16>::new(s5.pm1a_cnt_port).write(s5.pm1a_value());
        }
        if let Some(pm1b_port) = s5.pm1b_cnt_port {
            // SAFETY: `pm1b_port` is the ACPI FADT PM1b_CNT_BLK I/O port
            // validated during ACPI bring-up; writing `(SLP_TYPb << 10) | SLP_EN`
            // completes the ACPI S5 soft-off transition.
            unsafe {
                PortWriteOnly::<u16>::new(pm1b_port).write(s5.pm1b_value());
            }
        }
        wait_for_x86_power_transition(self);
        panic!(
            "x86 shutdown failed: ACPI S5 soft-off write to PM1a_CNT_BLK {:#x} \
             (value {:#x}) did not power off the machine",
            s5.pm1a_cnt_port,
            s5.pm1a_value()
        )
    }

    fn reboot(&self) -> ! {
        let action = *self
            .state
            .acpi_reset()
            .unwrap_or_else(|| {
                panic!(
                    "x86 reboot failed: ACPI reset discovery was not initialized \
                     (expected FADT RESET_REG or IAPC_BOOT_ARCH 8042)"
                )
            })
            .as_ref()
            .unwrap_or_else(|error| {
                panic!(
                    "x86 reboot failed: no reset mechanism available \
                     (checked FADT RESET_REG and IAPC_BOOT_ARCH 8042): {error}"
                )
            });

        DEBUG_CONSOLE.disable_async_tx_and_flush(&DebugSerial);
        x86_64::instructions::interrupts::disable();
        match action {
            smp::X86ResetAction::SystemIo { port, value } => {
                // SAFETY: `port` and `value` come from the FADT `RESET_REG` /
                // `RESET_VALUE` validated during ACPI bring-up (ACPI 6.5 §4.8.3.6).
                unsafe {
                    PortWriteOnly::<u8>::new(port).write(value);
                }
            }
            smp::X86ResetAction::SystemMemory {
                virtual_address,
                value,
            } => {
                // SAFETY: `virtual_address` is the 1-byte FADT `RESET_REG` MMIO
                // address mapped during ACPI bring-up (ACPI 6.5 §4.8.3.6).
                unsafe {
                    core::ptr::write_volatile(
                        core::ptr::with_exposed_provenance_mut::<u8>(virtual_address),
                        value,
                    );
                }
            }
            smp::X86ResetAction::KeyboardController8042 => {
                // SAFETY: `0x64` is the standard x86 8042 keyboard-controller command
                // port authorized by the FADT, and writing `0xfe` pulses CPU reset.
                unsafe {
                    PortWriteOnly::new(0x64).write(0xfe_u8);
                }
            }
        }
        wait_for_x86_power_transition(self);
        panic!("x86 reboot failed: {action:?} did not reset the machine")
    }
}

/// Bounded wait after writing an x86 power-off or reset register so the
/// chipset or hypervisor can complete the transition asynchronously without
/// emitting a spurious panic, while still failing fast if the write had no
/// effect. Two seconds covers physical PSU / chipset latency and loaded VMM
/// teardown.
const X86_POWER_TRANSITION_TIMEOUT_SECONDS: u64 = 2;

fn wait_for_x86_power_transition(cpu: &X86Cpu) {
    let ticks = cpu
        .timebase()
        .frequency()
        .saturating_mul(X86_POWER_TRANSITION_TIMEOUT_SECONDS);
    let deadline = cpu.now().ticks().saturating_add(ticks);
    while cpu.now().ticks() < deadline {
        core::hint::spin_loop();
    }
}

fn x86_has_rdrand() -> bool {
    __cpuid(1).ecx & (1 << 30) != 0
}

fn fill_with_rdrand(buffer: &mut [u8]) {
    let (words, remainder) = buffer.as_chunks_mut::<{ core::mem::size_of::<u64>() }>();
    for word in words {
        *word = rdrand64().to_le_bytes();
    }

    if !remainder.is_empty() {
        let word = rdrand64().to_le_bytes();
        remainder.copy_from_slice(&word[..remainder.len()]);
    }
}

#[target_feature(enable = "rdrand")]
unsafe fn rdrand64_enabled() -> Option<u64> {
    let mut value = 0_u64;
    for _ in 0..10 {
        if _rdrand64_step(&mut value) == 1 {
            return Some(value);
        }
    }
    None
}

fn rdrand64() -> u64 {
    // SAFETY: `fill_entropy` checked `x86_has_rdrand()` (CPUID.01H:ECX[30])
    // before calling `fill_with_rdrand`.
    unsafe { rdrand64_enabled() }.expect("x86 RDRAND failed after retries")
}

fn run_current_processor<WatchdogImpl, MeasuredBootImpl>(
    cpu: X86Cpu,
    kernel: helios_kernel::Kernel<X86Cpu, WatchdogImpl, MeasuredBootImpl>,
    debug_state: debug_state::RuntimeState,
) -> !
where
    WatchdogImpl: Watchdog + Clone,
    MeasuredBootImpl: helios_hal::measured_boot::MeasuredBoot,
{
    helios_kernel::run_component_host_processor_forever(
        cpu,
        kernel,
        debug_state,
        read_debug_serial,
        DEBUG_SERIAL_WRITER,
    );
}

#[unsafe(no_mangle)]
extern "C" fn secondary_start_rust(
    boot: *const smp::BootContext,
    runtime: *const smp::ProcessorRuntime,
) -> ! {
    // SAFETY: the secondary wakeup trampoline passes the immutable static
    // `BootContext` pointer initialized by the bootstrap processor before
    // starting secondaries.
    let boot = unsafe { &*boot };
    // SAFETY: the secondary wakeup trampoline passes this processor's
    // per-processor `ProcessorRuntime` allocated for the kernel's lifetime.
    let runtime = unsafe { &*runtime };
    assert_eq!(
        current_processor(),
        ProcessorId::new(runtime.logical_id()),
        "x86 secondary processor identity must be seeded before its first allocation"
    );
    // CR0 and the FPU/SSE control bits are set by the secondary wakeup
    // trampoline; this checks the CR0 it left.
    let cr0 = Cr0::read();
    assert!(
        cr0.contains(CR0_SET) && !cr0.intersects(CR0_CLEAR),
        "x86 secondary processor entered Rust with CR0 {cr0:?}; Helios requires every \
         processor to run with {CR0_SET:?} set and {CR0_CLEAR:?} clear"
    );
    // OSXSAVE and the bootstrap processor's XCR0 are set here, before any
    // guest code can run on this processor.
    //
    // COM1 is deliberately not configured here: the bootstrap processor
    // configured it before it woke anyone, and configuring it again is
    // destructive rather than idempotent. See `serial_uart_init`.
    extended_state::enable_on_secondary_processor(boot.xcr0());
    // SMEP and SMAP before this processor can run anything a user page
    // could hold.
    boot.user_isolation().enable_on_secondary_processor();
    // The same page-attribute table the bootstrap processor runs with,
    // before this processor can touch a write-combined mapping.
    memory_type::program_page_attribute_table();
    // And the bootstrap processor's MTRRs, which a started processor
    // leaves reset without.
    boot.mtrrs().apply();
    // Guest code is compiled once for the ISA level the bootstrap processor
    // satisfies and runs on any processor, so every processor must answer
    // every level feature the same way. XCR0 is programmed, which the AVX
    // answers depend on.
    let isa_answers = probe_isa_answers();
    assert_eq!(
        isa_answers,
        boot.isa_answers(),
        "x86 processor with initial APIC ID {} answers the ISA level features differently from \
         the bootstrap processor; Helios requires every processor to offer the same features",
        __cpuid(1).ebx >> 24
    );
    smp::activate_runtime(runtime);
    smp::current_runtime().attach_local_apic();
    exceptions::install_for_current_processor();
    exceptions::verify_page_fault_returns();
    #[cfg(feature = "hv")]
    if let Some(hypervisor) = boot.platform().hypervisor() {
        hypervisor.enable_on_current_processor();
    }
    #[cfg(feature = "native-users")]
    native::verify_user_isolation(boot.user_isolation());

    let debug_state = boot.platform().debug_state();
    let console = serial_console(debug_state.clone());
    let cpu = X86Cpu::new(boot.platform());
    let kernel = helios_kernel::init_with_watchdog(
        Platform::with_watchdog(console, cpu.clone(), cpu.watchdog())
            .with_devices(cpu.platform_state().devices()),
        boot.platform().executor_group(),
    );
    smp::current_runtime().install_timer(kernel.timer());
    smp::join_shootdown_targets();
    x86_64::instructions::interrupts::enable();
    boot.platform().update_com1_irq_routing();
    let program_service = debug_state
        .program_service()
        .unwrap_or_else(|| panic!("x86 secondary started before program service installation"));
    smp::current_runtime().install_program_service(program_service);
    #[cfg(helios_hv_self_test)]
    if current_processor() == ProcessorId::new(1) {
        let platform = boot.platform();
        kernel.spawn_local_detached(async move {
            platform.hv_test().serve().await;
        });
    }
    run_current_processor(cpu, kernel, debug_state)
}

/// What `detect_x86_native_feature` answers for every ISA level feature on
/// the executing processor.
pub(crate) fn probe_isa_answers() -> ProbeAnswers {
    cwasm_target_isa_levels("x86_64-unknown-none")
        .probe_answers(detect_x86_native_feature)
        .unwrap_or_else(|error| panic!("x86 native feature probe is incomplete: {error}"))
}

fn detect_x86_native_feature(feature: &str) -> Option<bool> {
    fn xgetbv0() -> u64 {
        let eax: u32;
        let edx: u32;
        // SAFETY: the caller checked CPUID.01H:ECX[27] (OSXSAVE) so `xgetbv`
        // with `ecx = 0` is supported and reads XCR0 without side effects.
        unsafe {
            asm!(
                "xgetbv",
                in("ecx") 0_u32,
                lateout("eax") eax,
                lateout("edx") edx,
                options(nomem, nostack, preserves_flags),
            );
        }
        ((edx as u64) << 32) | u64::from(eax)
    }

    let max_basic = __cpuid(0).eax;
    let max_extended = __cpuid(0x8000_0000).eax;
    let leaf1 = __cpuid(1);
    let leaf7 = (max_basic >= 7).then(|| __cpuid_count(7, 0));
    let osxsave = (leaf1.ecx & (1 << 27)) != 0;
    let xcr0 = osxsave.then(xgetbv0).unwrap_or(0);
    let avx_os_enabled = (leaf1.ecx & (1 << 28)) != 0 && (xcr0 & 0b110) == 0b110;
    let avx512_os_enabled = avx_os_enabled && (xcr0 & 0b1110_0000) == 0b1110_0000;
    match feature {
        "cmpxchg16b" => Some(leaf1.ecx & (1 << 13) != 0),
        "sse3" => Some(leaf1.ecx & (1 << 0) != 0),
        "ssse3" => Some(leaf1.ecx & (1 << 9) != 0),
        "sse4.1" => Some(leaf1.ecx & (1 << 19) != 0),
        "sse4.2" => Some(leaf1.ecx & (1 << 20) != 0),
        "popcnt" => Some(leaf1.ecx & (1 << 23) != 0),
        "avx" => Some(avx_os_enabled),
        "avx2" => Some(leaf7.is_some_and(|leaf| leaf.ebx & (1 << 5) != 0) && avx_os_enabled),
        "fma" => Some(leaf1.ecx & (1 << 12) != 0 && avx_os_enabled),
        "bmi1" => Some(leaf7.is_some_and(|leaf| leaf.ebx & (1 << 3) != 0)),
        "bmi2" => Some(leaf7.is_some_and(|leaf| leaf.ebx & (1 << 8) != 0)),
        "avx512bitalg" => {
            Some(leaf7.is_some_and(|leaf| leaf.ecx & (1 << 12) != 0) && avx512_os_enabled)
        }
        "avx512dq" => {
            Some(leaf7.is_some_and(|leaf| leaf.ebx & (1 << 17) != 0) && avx512_os_enabled)
        }
        "avx512f" => Some(leaf7.is_some_and(|leaf| leaf.ebx & (1 << 16) != 0) && avx512_os_enabled),
        "avx512vl" => {
            Some(leaf7.is_some_and(|leaf| leaf.ebx & (1 << 31) != 0) && avx512_os_enabled)
        }
        "avx512vbmi" => {
            Some(leaf7.is_some_and(|leaf| leaf.ecx & (1 << 1) != 0) && avx512_os_enabled)
        }
        "lzcnt" => Some(max_extended >= 0x8000_0001 && __cpuid(0x8000_0001).ecx & (1 << 5) != 0),
        _ => None,
    }
}

pub(crate) fn read_tsc() -> u64 {
    // SAFETY: x86_64 always provides the `rdtsc` instruction, and reading the
    // timestamp counter has no memory side effects.
    unsafe { _rdtsc() }
}

fn detect_tsc_frequency_hz() -> u64 {
    let max_basic = __cpuid(0).eax;
    if max_basic >= 0x15 {
        let leaf_15 = __cpuid(0x15);
        let denominator = u64::from(leaf_15.eax);
        let numerator = u64::from(leaf_15.ebx);
        let crystal_hz = u64::from(leaf_15.ecx);
        if denominator != 0 && numerator != 0 && crystal_hz != 0 {
            let tsc_hz = (u128::from(crystal_hz) * u128::from(numerator)) / u128::from(denominator);
            let tsc_hz =
                u64::try_from(tsc_hz).expect("computed TSC frequency does not fit into u64");
            assert!(tsc_hz != 0, "computed TSC frequency is zero");
            return tsc_hz;
        }
    }

    if max_basic >= 0x16 {
        let base_mhz = u64::from(__cpuid(0x16).eax);
        if base_mhz != 0 {
            let tsc_hz = base_mhz.saturating_mul(1_000_000);
            assert!(tsc_hz != 0, "computed TSC frequency is zero");
            return tsc_hz;
        }
    }

    calibrate_tsc_via_pit()
}

fn calibrate_tsc_via_pit() -> u64 {
    let pit_count = u16::try_from(PIT_BASE_HZ / PIT_CALIBRATION_HZ)
        .expect("PIT calibration divisor overflowed u16");

    let mut speaker: Port<u8> = Port::new(PIT_SPEAKER_GATE);
    // SAFETY: `PIT_SPEAKER_GATE` (`0x61`) is the standard x86 system control
    // port B for PIT channel 2 gating, and calibration runs once on the
    // bootstrap processor before APs start.
    let speaker_state = unsafe { speaker.read() };

    // Route PIT channel 2 output to the gate without enabling the speaker.
    // SAFETY: `PIT_SPEAKER_GATE` (`0x61`) gates PIT channel 2; preserving the
    // remaining bits keeps unrelated system control lines unchanged.
    unsafe {
        speaker.write((speaker_state | 0x01) & !0x02);
    }

    let mut command: PortWriteOnly<u8> = PortWriteOnly::new(PIT_COMMAND);
    let mut channel2: PortWriteOnly<u8> = PortWriteOnly::new(PIT_CHANNEL2_DATA);
    // SAFETY: `PIT_COMMAND` (`0x43`) is the standard 8254 PIT mode/command port;
    // `0xb0` selects channel 2, lobyte/hibyte, mode 0.
    unsafe {
        command.write(0xB0);
    }
    // SAFETY: `PIT_CHANNEL2_DATA` (`0x42`) is the 8254 PIT channel 2 data port,
    // expecting the low byte of the count after the `0xb0` command.
    unsafe {
        channel2.write((pit_count & 0x00ff) as u8);
    }
    // SAFETY: `PIT_CHANNEL2_DATA` (`0x42`) expects the high byte of the count
    // after the low byte written above.
    unsafe {
        channel2.write((pit_count >> 8) as u8);
    }

    let start = read_tsc();
    loop {
        // SAFETY: `PIT_SPEAKER_GATE` (`0x61`) bit 5 reflects PIT channel 2
        // output state.
        let state = unsafe { speaker.read() };
        if state & 0x20 != 0 {
            break;
        }
        core::hint::spin_loop();
    }
    let elapsed = read_tsc().saturating_sub(start);

    // SAFETY: restores the `PIT_SPEAKER_GATE` (`0x61`) state read before
    // calibration.
    unsafe {
        speaker.write(speaker_state);
    }

    let tsc_hz = elapsed.saturating_mul(PIT_CALIBRATION_HZ);
    assert!(
        tsc_hz != 0,
        "PIT-based TSC calibration produced zero frequency"
    );
    tsc_hz
}

/// Configures COM1, exactly once, on the bootstrap processor before it
/// wakes any application processor.
///
/// This is a reset, not an idempotent setup. Writing `0xc7` to the FIFO
/// control register clears both FIFOs, throwing away every transmit byte
/// the device has accepted but not yet handed to the host; and raising
/// DLAB in the line control register turns the data port into the baud
/// divisor latch, so a byte another processor writes during that window
/// lands in the divisor instead of on the wire.
///
/// Every processor used to run this from `secondary_start_rust` and again
/// from `serial_console`, which was harmless only while x86 mirrored the
/// kernel log to this UART under the watchdog self-test alone. Once the
/// console mirrored unconditionally the bootstrap processor was streaming
/// the boot log through the FIFO while the application processors came
/// up, and each of them silently ate part of it: issue #98 is a stage
/// marker that reached the inspector as `"[KDBG engine:o"` because the
/// `k]\n` behind it was cleared out of the FIFO.
fn serial_uart_init() {
    let setup_writes = [
        (COM1_INTERRUPT_ENABLE, 0x00_u8),
        (COM1_LINE_CONTROL, 0x80_u8),
        (COM1_DATA, 0x01_u8),
        (COM1_INTERRUPT_ENABLE, 0x00_u8),
        (COM1_LINE_CONTROL, 0x03_u8),
        // The divisor latch is closed, so this reaches the real IER. The
        // receive interrupt stays off until the first input waiter arms
        // it through `ByteSerial::enable_receive_interrupt`.
        (COM1_INTERRUPT_ENABLE, 0x00_u8),
        (COM1_FIFO_CONTROL, 0xc7_u8),
        (COM1_MODEM_CONTROL, 0x0b_u8),
    ];
    for (port, value) in setup_writes {
        // SAFETY: `port` is a standard COM1 16550 UART register (`0x3f8..=0x3fc`),
        // and `serial_uart_init` runs once on the bootstrap processor before
        // any other processor or console writer accesses the UART.
        unsafe {
            PortWriteOnly::new(port).write(value);
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DebugSerial;

impl ByteSerial for DebugSerial {
    fn try_read_byte(&self) -> Option<u8> {
        let mut status: PortReadOnly<u8> = PortReadOnly::new(COM1_LINE_STATUS);
        // SAFETY: `COM1_LINE_STATUS` (`0x3fd`) is the standard COM1 16550 LSR port.
        let lsr = unsafe { status.read() };
        if lsr & LSR_DATA_READY == 0 {
            return None;
        }
        // SAFETY: `COM1_DATA` (`0x3f8`) is the COM1 receive buffer register (DLAB
        // is closed after `serial_uart_init`) and LSR reported data ready.
        Some(unsafe { Port::new(COM1_DATA).read() })
    }

    fn write_bytes(&self, bytes: &[u8]) {
        for chunk in bytes.chunks(UART_TX_FIFO_BYTES) {
            while !serial_tx_ready() {
                core::hint::spin_loop();
            }
            // SAFETY: `serial_uart_init` enabled the 16-byte 16550A FIFO and
            // cleared DLAB, `serial_tx_ready` observed `LSR_TX_EMPTY` so all
            // 16 TX FIFO slots are empty, and `chunk.len() <= UART_TX_FIFO_BYTES`.
            unsafe {
                serial_write_fifo_chunk(chunk);
            }
        }
    }

    fn try_write_bytes(&self, bytes: &[u8]) -> usize {
        if bytes.is_empty() || !serial_tx_ready() {
            return 0;
        }
        let chunk_len = bytes.len().min(UART_TX_FIFO_BYTES);
        // SAFETY: `serial_uart_init` enabled the 16-byte 16550A FIFO and
        // cleared DLAB, `serial_tx_ready` observed `LSR_TX_EMPTY` so all 16
        // TX FIFO slots are empty, and `chunk_len <= UART_TX_FIFO_BYTES`.
        unsafe {
            serial_write_fifo_chunk(&bytes[..chunk_len]);
        }
        chunk_len
    }

    fn has_receive_data(&self) -> bool {
        let mut status: PortReadOnly<u8> = PortReadOnly::new(COM1_LINE_STATUS);
        // SAFETY: `COM1_LINE_STATUS` (`0x3fd`) is the standard COM1 16550 LSR port.
        unsafe { status.read() & LSR_DATA_READY != 0 }
    }

    fn enable_receive_interrupt(&self) {
        let _masked = LocalInterruptsMasked::new();
        let mut ier = COM1_IER_SHADOW.lock();
        *ier |= IER_RECEIVED_DATA;
        // SAFETY: `COM1_INTERRUPT_ENABLE` (`0x3f9`) is the COM1 16550 IER port
        // and DLAB is closed after `serial_uart_init`.
        unsafe {
            PortWriteOnly::new(COM1_INTERRUPT_ENABLE).write(*ier);
        }
    }

    fn disable_receive_interrupt(&self) {
        let _masked = LocalInterruptsMasked::new();
        let mut ier = COM1_IER_SHADOW.lock();
        *ier &= !IER_RECEIVED_DATA;
        // SAFETY: `COM1_INTERRUPT_ENABLE` (`0x3f9`) is the COM1 16550 IER port
        // and DLAB is closed after `serial_uart_init`.
        unsafe {
            PortWriteOnly::new(COM1_INTERRUPT_ENABLE).write(*ier);
        }
    }

    fn enable_transmit_interrupt(&self) {
        let _masked = LocalInterruptsMasked::new();
        let mut ier = COM1_IER_SHADOW.lock();
        if *ier & IER_TX_EMPTY == 0 {
            *ier |= IER_TX_EMPTY;
            // SAFETY: `COM1_INTERRUPT_ENABLE` (`0x3f9`) is the COM1 16550 IER
            // port and DLAB is closed after `serial_uart_init`. Setting ETBEI
            // while THRE is set raises IRQ 4 immediately in hardware.
            unsafe {
                PortWriteOnly::new(COM1_INTERRUPT_ENABLE).write(*ier);
            }
        }
    }

    fn disable_transmit_interrupt(&self) {
        let _masked = LocalInterruptsMasked::new();
        let mut ier = COM1_IER_SHADOW.lock();
        if *ier & IER_TX_EMPTY != 0 {
            *ier &= !IER_TX_EMPTY;
            // SAFETY: `COM1_INTERRUPT_ENABLE` (`0x3f9`) is the COM1 16550 IER
            // port and DLAB is closed after `serial_uart_init`.
            unsafe {
                PortWriteOnly::new(COM1_INTERRUPT_ENABLE).write(*ier);
            }
        }
    }
}

pub(crate) fn enable_debug_serial_async_tx() {
    DEBUG_CONSOLE.enable_async_tx(&DebugSerial);
}

pub(crate) fn disable_debug_serial_async_tx() {
    DEBUG_CONSOLE.disable_async_tx_and_flush(&DebugSerial);
}

pub(crate) fn mask_com1_transmit_interrupt() {
    DebugSerial.disable_transmit_interrupt();
}

pub(crate) fn reset_com1_ier_shadow() {
    let _masked = LocalInterruptsMasked::new();
    let mut ier = COM1_IER_SHADOW.lock();
    *ier = 0;
    // SAFETY: `COM1_INTERRUPT_ENABLE` (`0x3f9`) is the COM1 16550 IER port.
    unsafe {
        PortWriteOnly::new(COM1_INTERRUPT_ENABLE).write(0x00_u8);
    }
}

/// Writes `chunk` (at most [`UART_TX_FIFO_BYTES`] bytes) to `COM1_DATA` with a
/// single `rep outsb` string I/O instruction so a hypervisor services the whole
/// 16550A FIFO burst in one VM exit instead of one exit per byte.
///
/// # Safety
///
/// - `serial_uart_init` has enabled the 16-byte 16550A FIFO and cleared DLAB.
/// - `serial_tx_ready()` has just observed `LSR_TX_EMPTY`, so all 16 TX FIFO
///   slots are empty.
/// - `chunk.len() <= UART_TX_FIFO_BYTES`.
unsafe fn serial_write_fifo_chunk(chunk: &[u8]) {
    debug_assert!(chunk.len() <= UART_TX_FIFO_BYTES);
    let mut ptr = chunk.as_ptr();
    let mut count = chunk.len();
    // SAFETY: Caller guarantees the 16550A TX FIFO accepts `count` bytes on
    // `COM1_DATA`, `ptr..ptr + count` is readable for the duration of
    // `rep outsb`, and `DF == 0` is invariant under the x86-64 ABI and all
    // kernel entry stubs.
    unsafe {
        asm!(
            "rep outsb",
            in("dx") COM1_DATA,
            inout("rsi") ptr,
            inout("rcx") count,
            options(nostack, readonly, preserves_flags),
        );
    }
    let _ = (ptr, count);
}

/// The port a panicking processor writes its report to.
///
/// COM1, the same port everything else on this machine writes to, and
/// reached the same way: `x86_kernel_main` configures it before
/// anything can panic, and reconfiguring it here would clear the
/// transmit FIFO — discarding the tail of the very log that explains
/// the panic.
struct PanicConsolePort;

impl helios_kernel::PanicSerial for PanicConsolePort {
    fn write_bytes(bytes: &[u8]) {
        DebugSerial.write_bytes(bytes);
    }
}

fn serial_tx_ready() -> bool {
    let mut status: PortReadOnly<u8> = PortReadOnly::new(COM1_LINE_STATUS);
    // SAFETY: `COM1_LINE_STATUS` (`0x3fd`) is the standard COM1 16550 LSR port.
    unsafe { status.read() & LSR_TX_EMPTY != 0 }
}

/// The console that owns the right to write to COM1.
static DEBUG_CONSOLE: helios_kernel::DebugConsole = helios_kernel::DebugConsole::new();

impl DebugSerialAccess for DebugSerial {
    type Port = Self;

    fn port() -> Self {
        // COM1 is configured once, by `serial_uart_init` on the
        // bootstrap processor, before anything can write to it.
        Self
    }

    fn console() -> &'static helios_kernel::DebugConsole {
        &DEBUG_CONSOLE
    }
}

fn read_debug_serial(buffer: &mut alloc::vec::Vec<u8>, max_bytes: u32) {
    helios_kernel::read_debug_serial::<DebugSerial>(buffer, max_bytes);
}

/// The kernel's writer for this machine's debug UART.
///
/// Every byte the kernel or a guest puts on the port goes through the
/// console this names; the backend supplies only the accessor.
const DEBUG_SERIAL_WRITER: helios_kernel::DebugSerialWriter =
    helios_kernel::DebugSerialWriter::of::<DebugSerial>();

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    helios_kernel::emit_panic_report::<PanicConsolePort>(info);
    helios_kernel::panic_log(info);
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_tls_get(slot: usize) -> *mut u8 {
    smp::current_runtime().wasmtime_tls.get(slot)
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_tls_set(slot: usize, ptr: *mut u8) {
    smp::current_runtime().wasmtime_tls.set(slot, ptr);
}

/// The executing processor's guest stack-limit word, the location the
/// kernel's engines publish stack limits to
/// (`helios_hal::cpu::GUEST_STACK_LIMIT_OFFSET`).
#[unsafe(no_mangle)]
extern "C" fn wasmtime_processor_stack_limit() -> *mut usize {
    smp::current_guest_stack_limit().as_ptr()
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_init_traps(handler: helios_kernel::KernelNativeTrapHandler) -> i32 {
    helios_kernel::install_native_trap_handler(handler);
    0
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_parking_wait(timeout_nanos: u64) -> bool {
    helios_kernel::park_wasmtime_waiter(smp::current_runtime().timer(), timeout_nanos)
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_parking_unpark() {
    helios_kernel::unpark_wasmtime_waiters();
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_monotonic_nanos() -> u64 {
    helios_kernel::wasmtime_monotonic_nanos(smp::current_runtime().timer())
}
