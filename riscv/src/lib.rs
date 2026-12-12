#![no_std]
#![no_main]

extern crate alloc;
mod balloon;
mod block;
mod console;
mod device;
mod efi;
mod entropy;
mod gpu;
mod hibernate;
mod host_fs;
mod input;
mod iommu;
mod net;
mod pci;
mod rtc;
mod snd;
mod tpm;
mod vsock;
mod watchdog;

mod debug_state {
    /// The network service this machine's virtio-net device backs.
    pub(crate) type NetworkService =
        helios_kernel::NetworkService<crate::RiscvCpu, crate::net::VirtioNetworkDevice>;
    /// The vsock service this machine's virtio-vsock device backs.
    pub(crate) type VsockService = helios_kernel::VsockService<
        crate::RiscvCpu,
        alloc::sync::Arc<crate::vsock::RiscvVirtioVsockDevice>,
    >;
    pub(crate) type RuntimeState =
        helios_kernel::HostRuntimeState<crate::RiscvCpu, NetworkService, Storage, VsockService>;
    pub(crate) type ProgramService =
        helios_kernel::UserProgramService<crate::RiscvCpu, NetworkService, Storage, VsockService>;

    /// This machine's storage: the virtio-9p host share and the
    /// virtio-blk disks.
    #[derive(Clone, Copy)]
    pub(crate) struct Storage;

    impl helios_kernel::Storage for Storage {
        type HostShare = crate::host_fs::HostFileSystemService;
        type Disk = crate::block::RiscvVirtioBlockDevice;
    }
}

use ns16550a::{
    Break, DLAB, LineControlConfig, ParityBit, ParitySelect, StickParity, StopBits, Uart,
    WordLength,
};

/// 16550 interrupt-enable register; this port arms only the
/// received-data condition.
const UART_IER: usize = 1;
const UART_IER_RDI: u8 = 1 << 0;

/// Platform discovery inputs threaded through virtio device bring-up.
pub(crate) struct PlatformDevices<'a, 'fdt> {
    pub(crate) cpu: &'a RiscvCpu,
    pub(crate) fdt: &'a Fdt<'fdt>,
    pub(crate) pci: Option<&'a pci::PciHostController>,
    pub(crate) pci_virtio: Option<&'a pci::VirtioFunctions>,
    pub(crate) arenas: &'a mut iommu::RiscvDmaArenas,
    pub(crate) confinement: Option<&'a mut iommu::Confinement>,
}

/// Debugger byte transport backed by the machine's boot UART. Kernel tracing
/// stays in memory so the line remains reserved for RPC traffic after boot.
#[derive(Clone, Copy)]
pub(crate) struct DebugTransport {
    uart_base: usize,
    /// The PLIC line the same device-tree node routes the port's
    /// interrupt to.
    plic_line: net::PlicInterrupt,
}

impl DebugTransport {
    pub(crate) fn discover(fdt: &Fdt<'_>) -> Option<Self> {
        let chosen = fdt.find_node("/chosen")?;
        let stdout_path = chosen
            .properties()
            .find(|property| property.name == "stdin-path")
            .or_else(|| {
                chosen
                    .properties()
                    .find(|property| property.name == "stdout-path")
            })?;
        let path = core::str::from_utf8(stdout_path.value)
            .ok()?
            .trim_end_matches('\0')
            .split(':')
            .next()?;
        let node = fdt
            .find_node(path)
            .or_else(|| fdt.aliases().and_then(|aliases| aliases.resolve_node(path)))?;
        let region = node.reg()?.next()?;
        // The PLIC's specifier is a bare source number, the same
        // one-cell binding the grant walk decodes.
        let plic_line = helios_virtio::node_interrupt(fdt, &node)
            .and_then(net::PlicInterrupt::from_specifier)
            .unwrap_or_else(|| {
                panic!(
                    "the {} debug UART node declares no PLIC source in its interrupts cell; \
                     the serial line could only be polled",
                    node.name
                )
            });
        let size = region.size.unwrap_or(0x1000).max(0x1000);
        let uart_base = vmm::map_mmio_range(region.starting_address as usize, size);
        Some(Self {
            uart_base,
            plic_line,
        })
    }

    pub(crate) fn try_read_byte(&self) -> Option<u8> {
        Uart::new(self.uart_base).get()
    }

    pub(crate) fn write_bytes(&self, bytes: &[u8]) {
        let uart = Uart::new(self.uart_base);
        for &byte in bytes {
            while uart.put(byte).is_none() {
                core::hint::spin_loop();
            }
        }
    }
}

impl ByteSerial for DebugTransport {
    fn try_read_byte(&self) -> Option<u8> {
        DebugTransport::try_read_byte(self)
    }

    fn write_bytes(&self, bytes: &[u8]) {
        DebugTransport::write_bytes(self, bytes);
    }

    /// Received data is the only condition this port arms, so a plain
    /// write of exactly that bit rather than a read-modify-write.
    /// Idempotent, and callable from interrupt context: a register
    /// write, no lock, no allocation.
    fn enable_receive_interrupt(&self) {
        let ier = (self.uart_base + UART_IER) as *mut u8;
        // SAFETY: `uart_base` came from the FDT node's `reg` window and is
        // identity-mapped 16550 MMIO; `UART_IER` is the 1-byte interrupt-enable
        // register and the divisor latch was cleared during `publish_debug_transport`.
        unsafe { ier.write_volatile(UART_IER_RDI) };
    }

    fn disable_receive_interrupt(&self) {
        let ier = (self.uart_base + UART_IER) as *mut u8;
        // SAFETY: `uart_base` came from the FDT node's `reg` window and is
        // identity-mapped 16550 MMIO; `UART_IER` is the 1-byte interrupt-enable
        // register.
        unsafe { ier.write_volatile(0) };
    }
}

use helios_virtio::DeviceType;

/// Probes a VirtIO MMIO device candidate after mapping its register page into
/// the higher-half direct map.
pub(crate) fn matches_virtio_mmio_device(base: usize, expected: DeviceType) -> bool {
    let virt_base = vmm::map_mmio_range(base, 0x1000);
    // SAFETY: `base` came from `helios_virtio::mmio_candidates(fdt)`, and
    // `vmm::map_mmio_range` mapped its register page in HHDM.
    unsafe { helios_virtio::mmio_device_matches(virt_base, expected) }
}

pub(crate) fn count_virtio_mmio_devices(fdt: &Fdt<'_>, expected: DeviceType) -> usize {
    helios_virtio::mmio_candidates(fdt)
        .filter(|candidate| matches_virtio_mmio_device(candidate.base, expected))
        .count()
}

use core::arch::{asm, global_asm};
use core::num::NonZeroUsize;
use core::ops::Range;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering, compiler_fence};

use crossbeam_utils::CachePadded;
use fdt::Fdt;
use helios_firmware::{DeviceTreeNuma, MAX_RISCV_HARTS, RiscvHartMap, cpu_node_is_usable};
use helios_hal::boot::{
    BootFirmwareTables, BootFramebuffer, BootHandoff, BootKernelImage, BootMemoryKind,
    BootMemoryMap, BootMemoryMetadata, BootMemoryRegion, BootModule, BootModules,
    BootPayloadMetadata, BootPhysicalRange, BootPixelChannel, BootPixelLayout, BootReservedRanges,
    FirmwareKind, KernelImageSections, KernelSectionRange, usable_node_regions,
};
use helios_hal::cpu::{
    BspSnapshotContext, BspSuspendSlot, Cpu, GUEST_STACK_LIMIT_OFFSET, Instant, ProcessorId,
    ResumeHandoff, ResumeHandoffWire, Riscv64SnapshotContext, SnapshotPoint, SnapshotUnsupported,
    Timebase, TimerInterrupt, current_processor,
};
use helios_hal::critical_section::{LocalInterruptsMasked, ProcessorIdentity};
use helios_hal::pmm::PhysFrame;
use helios_hal::serial::ByteSerial;
use helios_hal::{DeviceInventory, DmaModel, ProcessorStartupPolicy, ProcessorTopology};
use helios_kernel::{
    DebugSerialAccess, KernelException, KernelExceptionCause, KernelNativeTrapHandler, Timer,
    WasmtimeTlsSlots,
};
use limine::BaseRevision;
use limine::file::File;
use limine::firmware::{
    FIRMWARE_TYPE_EFI32, FIRMWARE_TYPE_EFI64, FIRMWARE_TYPE_SBI, FIRMWARE_TYPE_X86BIOS,
};
use limine::framebuffer::FRAMEBUFFER_RGB;
use limine::memmap::{
    Entry, MEMMAP_ACPI_NVS, MEMMAP_ACPI_RECLAIMABLE, MEMMAP_BOOTLOADER_RECLAIMABLE,
    MEMMAP_EXECUTABLE_AND_MODULES, MEMMAP_RESERVED, MEMMAP_USABLE,
};
use limine::mp::MpInfo;
use limine::paging::PagingMode;
use limine::request::{
    BspHartidRequest, DtbRequest, EfiRequest, ExecutableAddressRequest, ExecutableCmdlineRequest,
    ExecutableFileRequest, FirmwareTypeRequest, FlantermParamsRequest, FramebufferRequest,
    HhdmRequest, MemmapRequest, ModulesRequest, MpRequest, PagingModeRequest, StackSizeRequest,
};
use r_efi::efi::SystemTable;
use riscv::interrupt::Trap;
use riscv::interrupt::supervisor::{Exception, Interrupt};
use spin::Once;

mod lifecycle;
mod trap;

pub use trap::{GeneralRegs, TrapFrame};

const KERNEL_STACK_BYTES: usize = 4 * 1024 * 1024;

global_asm!(
    include_str!("entry.S"),
    boot_stack_bytes = const KERNEL_STACK_BYTES,
);
global_asm!(include_str!("secondary_entry.S"));
global_asm!(include_str!("snapshot.S"));

#[used]
static BASE_REVISION: BaseRevision = BaseRevision::with_revision(6);
#[used]
static HHDM_REQUEST: HhdmRequest = HhdmRequest::new();
#[used]
static MEMORY_MAP_REQUEST: MemmapRequest = MemmapRequest::new();
#[used]
static EXECUTABLE_ADDRESS_REQUEST: ExecutableAddressRequest = ExecutableAddressRequest::new();
#[used]
static EXECUTABLE_FILE_REQUEST: ExecutableFileRequest = ExecutableFileRequest::new();
#[used]
static EXECUTABLE_CMDLINE_REQUEST: ExecutableCmdlineRequest = ExecutableCmdlineRequest::new();
#[used]
static MODULE_REQUEST: ModulesRequest = ModulesRequest::new();
#[used]
static MP_REQUEST: MpRequest = MpRequest::new(0);
#[used]
static PAGING_MODE_REQUEST: PagingModeRequest =
    PagingModeRequest::new_exact(PagingMode::RISCV_SV48);
#[used]
static BSP_HARTID_REQUEST: BspHartidRequest = BspHartidRequest::new();
#[used]
static FIRMWARE_TYPE_REQUEST: FirmwareTypeRequest = FirmwareTypeRequest::new();
#[used]
static DEVICE_TREE_BLOB_REQUEST: DtbRequest = DtbRequest::new();
#[used]
static EFI_SYSTEM_TABLE_REQUEST: EfiRequest = EfiRequest::new();
#[used]
static FRAMEBUFFER_REQUEST: FramebufferRequest = FramebufferRequest::new();
/// Advertising `FlantermParamsRequest` instructs Limine v12 to preserve the
/// bootloader splash pixels on the linear GOP framebuffer across kernel entry
/// rather than clearing the screen before `_start`.
#[used]
static FLANTERM_PARAMS_REQUEST: FlantermParamsRequest = FlantermParamsRequest::new();
#[used]
static STACK_SIZE_REQUEST: StackSizeRequest = StackSizeRequest::new(KERNEL_STACK_BYTES as u64);
/// The firmware's TPM event log, which the measured-boot discovery reads
/// to learn whether Limine measured the kernel (`tpm::discover`).
#[used]
static TPM_EVENT_LOG_REQUEST: helios_kernel::LimineTpmEventLogRequest =
    helios_kernel::LimineTpmEventLogRequest::new();

/// One bit of [`ONLINE_HARTS`] and [`STARTED_HARTS`] per dense logical processor index.
const MAX_TRACKED_HARTS: usize = MAX_RISCV_HARTS;
const SSTATUS_SPP_BIT: usize = 1 << 8;

/// Dense logical processors that have entered the kernel and can therefore be
/// parked in `wfi` or targeted by SBI `send_ipi` / `remote_sfence_vma`.
static ONLINE_HARTS: AtomicUsize = AtomicUsize::new(0);
/// Dense logical processors already released from Limine's SMP spin loop via
/// `MpInfo::bootstrap`.
static STARTED_HARTS: AtomicUsize = AtomicUsize::new(0);
/// Per-hart pending-wake latch, set by [`RiscvCpu::wake_processor`] before
/// sending an SBI IPI and consumed by [`RiscvCpu::park_current`] under masked
/// supervisor interrupts.
///
/// Each entry lives on its own cache line (`CachePadded`) because any hart may
/// store `true` while the owning hart swaps it back to `false`.
static WAKE_PENDING: [CachePadded<AtomicBool>; MAX_TRACKED_HARTS] =
    [const { CachePadded::new(AtomicBool::new(false)) }; MAX_TRACKED_HARTS];

fn wake_pending_slot(hart: ProcessorId) -> &'static AtomicBool {
    let index = usize::from(hart.id());
    WAKE_PENDING
        .get(index)
        .unwrap_or_else(|| panic!("hart {index} is outside the {MAX_TRACKED_HARTS} harts tracked"))
}

/// Bijective mapping between dense logical `ProcessorId` indices and physical
/// RISC-V hart IDs reported by firmware.
static HART_MAP: Once<RiscvHartMap> = Once::new();
static MP_INFOS: Once<[Option<&'static MpInfo>; MAX_TRACKED_HARTS]> = Once::new();
static SECONDARY_BOOT_STATE: Once<SecondaryBootState> = Once::new();
static CRITICAL_SECTION_STATE: helios_hal::critical_section::CriticalSectionState =
    helios_hal::critical_section::CriticalSectionState::new();
/// Shared monotonic tick offset added to the RISC-V `time` CSR so [`Cpu::now`]
/// continues strictly forward across hibernate/resume and [`Cpu::set_deadline`]
/// translates deadlines back into raw `time` CSR ticks for `sbi_rt::set_timer`.
static TIMEBASE_OFFSET: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct SecondaryBootState {
    cpu: RiscvCpu,
    watchdog: watchdog::RiscvWatchdog,
    debug_state: debug_state::RuntimeState,
    executor_group: helios_kernel::ExecutorGroup,
    mirror_to_uart: bool,
    devices: DeviceInventory,
    dma_model: DmaModel,
    boot_memory: BootMemoryMetadata,
}

const SSTATUS_SIE_BIT: usize = 1 << 1;
const SSTATUS_SPIE_BIT: usize = 1 << 5;

struct SupervisorInterruptOps;

impl helios_hal::critical_section::InterruptOps for SupervisorInterruptOps {
    fn interrupts_enabled() -> bool {
        riscv::register::sstatus::read().sie()
    }

    fn disable_interrupts() {
        riscv::interrupt::supervisor::disable();
    }

    unsafe fn enable_interrupts() {
        // SAFETY: the caller upholds `InterruptOps::enable_interrupts` that
        // supervisor interrupts may be enabled here.
        unsafe { riscv::interrupt::supervisor::enable() };
    }

    fn current_identity() -> ProcessorIdentity {
        read_hart_identity()
    }
}

struct SupervisorCriticalSection;

critical_section::set_impl!(SupervisorCriticalSection);

// The processor-local half, for locks that carry their own spin word
// and need only to keep this processor's interrupt handler out.
helios_hal::critical_section::set_local_interrupt_mask_impl!(SupervisorInterruptOps);

// SAFETY: `CRITICAL_SECTION_STATE` synchronises supervisor-mode critical
// sections across harts using each hart's `ProcessorIdentity` from `tp`.
unsafe impl critical_section::Impl for SupervisorCriticalSection {
    unsafe fn acquire() -> usize {
        // SAFETY: the caller pairs each `acquire` with a matching `release`.
        unsafe { CRITICAL_SECTION_STATE.acquire::<SupervisorInterruptOps>() }
    }

    unsafe fn release(restore_state: usize) {
        // SAFETY: `restore_state` was returned by the matching `acquire`.
        unsafe { CRITICAL_SECTION_STATE.release::<SupervisorInterruptOps>(restore_state) }
    }
}

/// The hart's local block, addressed by `tp` once [`HartRuntime::install`]
/// has run.
///
/// The layout is `#[repr(C)]` because compiled guest code reads
/// `guest_stack_limit` as `GUEST_STACK_LIMIT_OFFSET(tp)`; the offset is
/// asserted below.
#[repr(C)]
struct HartRuntime {
    /// The stack every trap on this hart is built on once
    /// [`HartRuntime::install`] has published it through `sscratch`.
    trap_stack: Range<usize>,
    /// The stack limit of the guest running on this hart, under
    /// [`GUEST_STACK_LIMIT_OFFSET`]'s contract: Wasmtime publishes it through
    /// `wasmtime_processor_stack_limit`, and any hart may store the interrupt
    /// sentinel into it.
    guest_stack_limit: AtomicUsize,
    hart_id: ProcessorId,
    timer: Timer<RiscvCpu>,
    wasmtime_tls: WasmtimeTlsSlots,
    /// The PLIC domains this hart takes interrupts for, if any; the
    /// `SupervisorExternal` trap arm claims from them.
    external_interrupts: Option<net::HartInterrupts>,
    program_service: Once<debug_state::ProgramService>,
    /// The stack a kernel exception the kernel did not resolve is handed
    /// to the runtime from (`trap::hand_over_trap`). It is not the trap
    /// stack because the hand-over gives that back before the runtime's
    /// handler runs, so the next trap can carve its region at the top.
    hand_over_stack: Range<usize>,
    /// The record of this hart's trap hand-over self-check.
    hand_over_probe: trap::HandOverProbe,
}

const _: () = assert!(
    core::mem::offset_of!(HartRuntime, guest_stack_limit) == GUEST_STACK_LIMIT_OFFSET as usize,
    "compiled guest code would compare its stack pointer against the wrong word"
);

impl HartRuntime {
    /// Publishes this runtime as the hart's identity.
    ///
    /// Hart-local runtime state lives in `tp`, which the trap entry saves
    /// and restores with the rest of the integer file.
    /// This keeps trap entry correct while still giving the kernel a cheap
    /// per-hart lookup path. The hart already carried a bootstrapping identity
    /// in `tp`; this replaces it, and both forms are distinguishable, so the
    /// critical section never confuses two harts for one.
    ///
    /// The runtime must outlive the hart: `run_hart` never returns, so the
    /// stack frame holding it lives as long as the hart does.
    fn install(&self) {
        write_hart_identity(ProcessorIdentity::installed(self));
        // SAFETY: `trap_stack` came from `allocate_trap_stack` for this
        // hart, and this is the only writer of `sscratch` outside the
        // trap entry and exit.
        unsafe {
            trap::seed_trap_stack(&self.trap_stack);
        }
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    fatal_panic(info)
}

/// The kernel console: every record is retained for the debugger and,
/// when the debug UART is carrying the kernel log, mirrored to it
/// through the port's own console.
///
/// The mirror is the port's [`helios_kernel::DebugSerialWriter`] and
/// nothing else. It used to be a byte loop over `sbi_rt::console_write_byte`,
/// which reaches the very same 16550 the debugger's `[KDBG …]` markers
/// go to — but beside the console that owns it rather than through it,
/// so a marker emitted while a tracing record was mid-write came out
/// spliced into it (#164).
fn kernel_console(
    debug_state: debug_state::RuntimeState,
    mirror_to_uart: bool,
) -> helios_kernel::RecordingConsole<debug_state::RuntimeState, impl FnMut() -> u64> {
    helios_kernel::RecordingConsole::new(
        debug_state,
        riscv::register::time::read64,
        mirror_to_uart.then_some(DEBUG_SERIAL_WRITER),
    )
}

#[derive(Clone)]
pub struct RiscvCpu {
    bootstrap_hart: ProcessorId,
    hart_count: usize,
    timebase: Timebase,
}

impl RiscvCpu {
    pub(crate) fn new(bootstrap_hart: ProcessorId, hart_count: usize, timebase: Timebase) -> Self {
        Self {
            bootstrap_hart,
            hart_count,
            timebase,
        }
    }
}

/// The processor identity `hal` publishes as a linkage contract.
///
/// `tp` carries the dense logical processor index during early boot (once the
/// hart map has been constructed) and the installed [`HartRuntime`] pointer
/// afterwards, so this answers from bootstrap onwards without exposing raw
/// physical hart IDs.
#[unsafe(no_mangle)]
extern "Rust" fn helios_current_processor() -> ProcessorId {
    match installed_hart_runtime() {
        Some(runtime) => runtime.hart_id,
        None => {
            let logical_id = read_hart_identity()
                .hardware_id()
                .expect("an identity without a runtime address carries a logical processor index");
            ProcessorId::new(
                u16::try_from(logical_id)
                    .expect("riscv logical processor index does not fit a processor id"),
            )
        }
    }
}

/// The supervisor timer and external interrupt enables cleared on the
/// hart that took them, and put back as they were when dropped. Only the
/// software interrupt, the wake, stays enabled meanwhile; the rest stays
/// pending in `sip`. `sie` is the hart's own register, so the value is
/// not `Send`; it leaves `sstatus.SIE` alone.
pub struct RiscvWakeOnlyMask {
    timer: bool,
    external: bool,
    _processor_local: core::marker::PhantomData<*mut ()>,
}

impl Drop for RiscvWakeOnlyMask {
    fn drop(&mut self) {
        compiler_fence(Ordering::SeqCst);
        if self.timer {
            // SAFETY: restores the `sie.STIE` bit saved when the mask was raised.
            unsafe { riscv::register::sie::set_stimer() };
        }
        if self.external {
            // SAFETY: restores the `sie.SEIE` bit saved when the mask was raised.
            unsafe { riscv::register::sie::set_sext() };
        }
    }
}

impl Cpu for RiscvCpu {
    type Hypervisor = core::convert::Infallible;
    type Native = core::convert::Infallible;
    // SBI `set_timer` programs this hart's one-shot comparator.
    const TIMER_INTERRUPT: TimerInterrupt = TimerInterrupt::Deadline;

    fn processor_count(&self) -> usize {
        self.hart_count
    }

    fn bootstrap_processor(&self) -> ProcessorId {
        self.bootstrap_hart
    }

    fn park_current(&self, masked: LocalInterruptsMasked) {
        assert!(
            !riscv::register::sstatus::read().sie(),
            "RISC-V park_current was entered with supervisor interrupts enabled"
        );
        assert!(
            masked.was_enabled(),
            "RISC-V park_current was entered under an outer interrupt mask"
        );
        // The caller cleared `sstatus.SIE` before its final ready-work re-test
        // and hands the guard here: no supervisor interrupt handler can run
        // between the re-test and the halt. Any interrupt enabled in `sie`
        // (timer, external device, or wake software interrupt) raised after
        // masking stays pending in `sip`, and `wfi` completes on any pending
        // enabled interrupt even while `sstatus.SIE` is clear. Dropping
        // `masked` afterwards re-enables `sstatus.SIE` and delivers it.
        if !wake_pending_slot(current_processor()).swap(false, Ordering::AcqRel) {
            riscv::asm::wfi();
        }
        drop(masked);
    }

    type WakeOnlyMask = RiscvWakeOnlyMask;

    fn mask_to_wake_only(&self) -> RiscvWakeOnlyMask {
        // The wake is the supervisor software interrupt; the timer and the
        // external interrupt (every device) are taken out of `sie`, so
        // they stay pending in `sip` and a `wfi` neither ends on them nor
        // delivers them. The shootdown is an SBI call that needs no
        // supervisor interrupt on this hart.
        let sie = riscv::register::sie::read();
        let (timer, external) = (sie.stimer(), sie.sext());
        // SAFETY: `RiscvWakeOnlyMask` restores `stimer` when dropped.
        unsafe { riscv::register::sie::clear_stimer() };
        // SAFETY: `RiscvWakeOnlyMask` restores `sext` when dropped.
        unsafe { riscv::register::sie::clear_sext() };
        compiler_fence(Ordering::SeqCst);
        RiscvWakeOnlyMask {
            timer,
            external,
            _processor_local: core::marker::PhantomData,
        }
    }

    fn park_wake_only(&self, word: &AtomicU8, held: u8) {
        assert!(
            !riscv::register::sstatus::read().sie(),
            "RISC-V park_wake_only was entered with supervisor interrupts enabled, before the \
             enable set was narrowed"
        );
        // A `wfi` ends on any pending interrupt that `sie` enables,
        // whatever `sstatus.SIE` says, so a wake raised between the test
        // below and the `wfi` completes it at once.
        let mask = self.mask_to_wake_only();
        while word.load(Ordering::Acquire) == held {
            riscv::asm::wfi();
            // The wait leaves the software interrupt pending: taking it
            // runs the trap handler that clears it. Nothing else is
            // enabled in `sie`, so nothing else is taken in the window.
            // SAFETY: the window is closed again on the next line.
            unsafe { riscv::interrupt::supervisor::enable() };
            riscv::interrupt::supervisor::disable();
        }
        drop(mask);
        // The wake the loop took, or one that raced it, leaves its latch
        // set; `park_current` would take it as a wake for work it does
        // not have.
        wake_pending_slot(current_processor()).store(false, Ordering::Release);
    }

    fn start_processor(&self, hart: ProcessorId) {
        let bit = hart_bit(hart);
        if STARTED_HARTS.fetch_or(bit, Ordering::AcqRel) & bit != 0 {
            self.wake_processor(hart);
            return;
        }
        lifecycle::assert_never_stopped(hart);
        mp_info_for_hart(hart).bootstrap(_limine_secondary_entry, 0);
    }

    fn stop_current(&self) {
        lifecycle::stop_current();
    }

    fn restart_processor(&self, hart: ProcessorId) {
        lifecycle::restart_processor(hart);
    }

    fn wait_processor_stopped(&self, hart: ProcessorId) {
        lifecycle::wait_hart_stopped(hart);
    }

    fn restore_bsp_post_resume_state(&self) {
        // SAFETY: `sscratch` was restored by the restore trampoline before
        // returning here.
        unsafe { trap::install_trap_vector() };
        if let Some(runtime) = installed_hart_runtime()
            && let Some(interrupts) = runtime.external_interrupts
        {
            interrupts.open();
        }
        sbi_rt::set_timer(u64::MAX);
        // SAFETY: clears any stale pending supervisor software interrupt bit
        // while supervisor interrupts are masked.
        unsafe {
            riscv::register::sip::clear_ssoft();
        }
        wake_pending_slot(current_processor()).store(false, Ordering::Release);
    }

    fn wake_processor(&self, hart: ProcessorId) {
        if current_processor() == hart {
            wake_pending_slot(hart).store(true, Ordering::Release);
            return;
        }

        if !hart_is_online(hart) {
            // The hart has not entered the kernel yet, so it cannot be parked
            // in `wfi`. Sending it an IPI would be rejected by SBI with
            // `SBI_ERR_INVALID_PARAM`, and there is nothing to wake: the hart
            // observes every queued task once it reaches the scheduler.
            return;
        }

        // Publish before signalling: `park_current` runs under masked
        // supervisor interrupts, so a target on its way into `wfi` either
        // observes this store or takes the pending software interrupt.
        wake_pending_slot(hart).store(true, Ordering::Release);

        let hart_id = hart_id_for_processor(hart);
        let ret = sbi_rt::send_ipi(sbi_rt::HartMask::from_mask_base(1, hart_id));
        if ret.is_ok() {
            return;
        }

        panic!(
            "failed to wake processor {} (hart {hart_id}) via SBI IPI: error={} value={}",
            hart.id(),
            ret.error,
            ret.value
        );
    }

    fn now(&self) -> Instant {
        let offset = TIMEBASE_OFFSET.load(Ordering::Acquire);
        Instant::new(riscv::register::time::read64().saturating_add(offset))
    }

    fn continue_timebase(&self, floor: Instant) {
        let raw = riscv::register::time::read64();
        let new_offset = floor.ticks().saturating_add(1).saturating_sub(raw);
        TIMEBASE_OFFSET.store(new_offset, Ordering::Release);
    }

    fn timebase(&self) -> Timebase {
        self.timebase
    }

    fn set_deadline(&self, deadline: Instant) {
        let offset = TIMEBASE_OFFSET.load(Ordering::Acquire);
        sbi_rt::set_timer(deadline.ticks().saturating_sub(offset));
    }

    fn publish_executable(&self, ptr: *const u8, len: usize) {
        helios_kernel::runtime_memory::publish_code_memory(ptr, len);
        // Every hart is fenced before the range is handed out. A range is
        // executable only between this call and `unpublish_executable`, so
        // a reused range is fenced here again before anything runs it.
        fence_instruction_streams();
    }

    fn unpublish_executable(&self, ptr: *const u8, len: usize) {
        helios_kernel::runtime_memory::unpublish_code_memory(ptr, len);
    }

    fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
        None
    }

    fn has_lazy_commit_virtual_memory(&self) -> bool {
        // `RiscvUserAddressSpace` reserves Sv48 virtual ranges without
        // touching a frame and commits them page by page on request, so the
        // runtime can pre-reserve a 4 GiB slot per linear memory out of the
        // 32 TiB user window and pay physical memory only for what a guest
        // actually touches.
        true
    }

    fn capture_bsp_state<T, F>(
        &self,
        on_captured: F,
    ) -> Result<SnapshotPoint<T>, SnapshotUnsupported>
    where
        F: FnOnce(BspSnapshotContext) -> T,
    {
        let sscratch: u64;
        let sie: u64;
        let satp: u64;
        let stvec: u64;
        // SAFETY: reading `sscratch` has no side effects.
        unsafe {
            asm!("csrr {}, sscratch", out(reg) sscratch, options(nomem, nostack));
        }
        // SAFETY: reading `sie` has no side effects.
        unsafe {
            asm!("csrr {}, sie", out(reg) sie, options(nomem, nostack));
        }
        // SAFETY: reading `satp` has no side effects.
        unsafe {
            asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack));
        }
        // SAFETY: reading `stvec` has no side effects.
        unsafe {
            asm!("csrr {}, stvec", out(reg) stvec, options(nomem, nostack));
        }
        let mut raw = Riscv64SnapshotContext {
            sscratch,
            sie,
            satp,
            stvec,
            sstatus: riscv::register::sstatus::read().bits() as u64,
            ..Riscv64SnapshotContext::default()
        };
        let mut slot = BspSuspendSlot::new(on_captured);

        // SAFETY: `&raw mut raw` is a valid, aligned `Riscv64SnapshotContext`
        // matching the offsets pinned for `__helios_riscv_capture_and_suspend`,
        // and `&raw mut slot` stays live on this frame across the callback.
        let result = unsafe {
            __helios_riscv_capture_and_suspend(
                &raw mut raw,
                riscv_suspend_trampoline::<F, T>,
                (&raw mut slot).cast(),
            )
        };
        if result.status == 0 {
            Ok(SnapshotPoint::Captured(slot.take_output()))
        } else {
            let handoff_virt = vmm::phys_to_virt(result.handoff_phys as usize);
            let handoff_ptr =
                core::ptr::with_exposed_provenance_mut::<ResumeHandoffWire>(handoff_virt);
            // SAFETY: the restore trampoline wrote a valid `ResumeHandoffWire`
            // at `result.handoff_phys` on the safe trampoline page, reachable
            // through this kernel's higher-half direct map.
            let wire = unsafe { core::ptr::read(handoff_ptr) };
            // Wipe the handoff copy (which contains fresh boot entropy) once consumed.
            // SAFETY: `handoff_ptr` is exclusively owned by this resuming BSP.
            unsafe {
                core::ptr::write_volatile(handoff_ptr, ResumeHandoffWire::default());
            }
            Ok(SnapshotPoint::Resumed(ResumeHandoff::from_wire(wire)))
        }
    }

    fn shutdown(&self) -> ! {
        console::deactivate();
        mask_interrupts();
        let ret = sbi_rt::system_reset(sbi_rt::Shutdown, sbi_rt::NoReason);
        panic!(
            "RISC-V shutdown failed: SBI SRST system_reset(Shutdown) returned error={} value={}",
            ret.error, ret.value
        );
    }

    fn reboot(&self) -> ! {
        console::deactivate();
        mask_interrupts();
        let ret = sbi_rt::system_reset(sbi_rt::ColdReboot, sbi_rt::NoReason);
        panic!(
            "RISC-V reboot failed: SBI SRST system_reset(ColdReboot) returned error={} value={}",
            ret.error, ret.value
        );
    }
}

mod vmm;
pub use vmm::RiscvUserAddressSpace;

#[derive(Clone, Copy)]
struct LimineMemoryMap {
    entries: &'static [&'static Entry],
}

impl BootMemoryMap for LimineMemoryMap {
    type Iter = core::iter::Map<
        core::iter::Copied<core::slice::Iter<'static, &'static Entry>>,
        fn(&'static Entry) -> BootMemoryRegion,
    >;

    fn regions(&self) -> Self::Iter {
        self.entries.iter().copied().map(convert_memory_region)
    }
}

#[derive(Clone, Copy)]
struct LimineModules {
    files: &'static [&'static File],
}

impl BootModules<'static> for LimineModules {
    type Iter = core::iter::Map<
        core::iter::Copied<core::slice::Iter<'static, &'static File>>,
        fn(&'static File) -> BootModule<'static>,
    >;

    fn modules(&self) -> Self::Iter {
        self.files.iter().copied().map(convert_module)
    }
}

pub(crate) type LimineBootHandoff = BootHandoff<'static, LimineMemoryMap, LimineModules>;

fn physical_memory_offset() -> usize {
    HHDM_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide an HHDM response"))
        .offset as usize
}

fn efi_system_table() -> Option<NonNull<SystemTable>> {
    EFI_SYSTEM_TABLE_REQUEST.response().map(|response| {
        NonNull::new(response.address.cast::<SystemTable>().cast_mut())
            .unwrap_or_else(|| panic!("Limine's EFI system table response holds a null address"))
    })
}

fn limine_boot_handoff() -> LimineBootHandoff {
    let memory_map = LimineMemoryMap {
        entries: MEMORY_MAP_REQUEST
            .response()
            .unwrap_or_else(|| panic!("Limine did not provide a memory map response"))
            .entries(),
    };
    let executable_address = EXECUTABLE_ADDRESS_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide an executable address response"));
    let executable_file = EXECUTABLE_FILE_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide an executable file response"))
        .executable_file();
    let firmware = FIRMWARE_TYPE_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide a firmware type response"))
        .firmware_type;
    let firmware = convert_firmware_kind(firmware);
    assert!(
        firmware == FirmwareKind::Uefi64,
        "RISC-V backend requires Limine UEFI64 boot, got {firmware:?}"
    );
    BootHandoff {
        memory_map,
        kernel: BootKernelImage {
            physical_base: executable_address.physical_base,
            virtual_base: executable_address.virtual_base,
            file_address: executable_file.data().as_ptr() as usize,
            size: executable_file.data().len() as u64,
        },
        command_line: EXECUTABLE_CMDLINE_REQUEST
            .response()
            .unwrap_or_else(|| panic!("Limine did not provide an executable command-line response"))
            .cmdline()
            .as_bytes(),
        modules: LimineModules {
            files: MODULE_REQUEST
                .response()
                .map(|response| response.modules())
                .unwrap_or(&[]),
        },
        firmware,
        tables: BootFirmwareTables {
            acpi_rsdp: None,
            device_tree_blob: DEVICE_TREE_BLOB_REQUEST
                .response()
                .map(|response| response.dtb_ptr as usize),
            measurement_log: TPM_EVENT_LOG_REQUEST.measurement_log(),
        },
        framebuffer: limine_framebuffer(),
    }
}

fn limine_framebuffer() -> Option<BootFramebuffer> {
    let response = FRAMEBUFFER_REQUEST.response()?;
    response.framebuffers().iter().copied().find_map(|fb| {
        if fb.memory_model != FRAMEBUFFER_RGB {
            return None;
        }
        let base = NonNull::new(fb.address().cast::<u8>())?;
        let width = u32::try_from(fb.width).ok()?;
        let height = u32::try_from(fb.height).ok()?;
        let pitch = u32::try_from(fb.pitch).ok()?;
        let framebuffer = BootFramebuffer {
            base,
            width,
            height,
            pitch,
            bpp: fb.bpp,
            layout: BootPixelLayout::new(
                BootPixelChannel::new(fb.red_mask_size, fb.red_mask_shift),
                BootPixelChannel::new(fb.green_mask_size, fb.green_mask_shift),
                BootPixelChannel::new(fb.blue_mask_size, fb.blue_mask_shift),
            ),
        };
        framebuffer.is_valid().then_some(framebuffer)
    })
}

fn convert_memory_region(entry: &'static Entry) -> BootMemoryRegion {
    BootMemoryRegion {
        start: entry.base,
        end: entry.base + entry.length,
        kind: if entry.type_ == MEMMAP_USABLE {
            BootMemoryKind::Usable
        } else if entry.type_ == MEMMAP_BOOTLOADER_RECLAIMABLE {
            BootMemoryKind::BootloaderReclaimable
        } else if entry.type_ == MEMMAP_EXECUTABLE_AND_MODULES {
            BootMemoryKind::KernelAndModules
        } else if entry.type_ == MEMMAP_ACPI_RECLAIMABLE {
            BootMemoryKind::AcpiReclaimable
        } else if entry.type_ == MEMMAP_ACPI_NVS {
            BootMemoryKind::AcpiNvs
        } else if entry.type_ == MEMMAP_RESERVED {
            BootMemoryKind::Reserved
        } else {
            BootMemoryKind::Unusable
        },
    }
}

fn convert_module(file: &'static File) -> BootModule<'static> {
    BootModule {
        address: file.data().as_ptr() as usize,
        size: file.data().len(),
        path: file.path().as_bytes(),
        command_line: file.cmdline().as_bytes(),
    }
}

fn convert_firmware_kind(firmware: u64) -> FirmwareKind {
    if firmware == FIRMWARE_TYPE_EFI32 {
        FirmwareKind::Uefi32
    } else if firmware == FIRMWARE_TYPE_EFI64 {
        FirmwareKind::Uefi64
    } else if firmware == FIRMWARE_TYPE_SBI {
        FirmwareKind::Sbi
    } else if firmware == FIRMWARE_TYPE_X86BIOS {
        panic!("Limine BIOS boot is not supported on RISC-V")
    } else {
        panic!("Limine reported an unknown firmware type {firmware:#x}")
    }
}

pub(crate) fn hart_map() -> &'static RiscvHartMap {
    HART_MAP
        .get()
        .expect("RISC-V hart map accessed before bootstrap initialization")
}

pub(crate) fn hart_id_for_processor(processor: ProcessorId) -> usize {
    let hart_id = hart_map().hart_id(processor).unwrap_or_else(|| {
        panic!(
            "no physical hart id recorded for processor {}",
            processor.id()
        )
    });
    usize::try_from(hart_id).unwrap_or_else(|_| {
        panic!(
            "physical hart id {hart_id} for processor {} does not fit in usize",
            processor.id()
        )
    })
}

pub(crate) fn processor_for_hart_id(hart_id: u64) -> Option<ProcessorId> {
    hart_map().processor_for_hart(hart_id)
}

pub(crate) fn mp_info_for_hart(hart: ProcessorId) -> &'static MpInfo {
    let table = MP_INFOS
        .get()
        .expect("Limine MP table accessed before bootstrap initialization");
    table
        .get(usize::from(hart.id()))
        .copied()
        .flatten()
        .unwrap_or_else(|| panic!("no Limine MP entry recorded for processor {}", hart.id()))
}

fn register_limine_mp_infos(map: &RiscvHartMap) {
    let response = MP_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide a RISC-V MP response"));
    let cpus = response.cpus();
    let mut table = [None; MAX_TRACKED_HARTS];
    for &info in cpus {
        let Some(processor) = map.processor_for_hart(info.hartid) else {
            continue;
        };
        let index = usize::from(processor.id());
        assert!(
            table[index].is_none(),
            "Limine MP response listed duplicate hartid {}",
            info.hartid
        );
        table[index] = Some(info);
    }
    for (index, slot) in table.iter().enumerate().take(map.len()) {
        let processor = ProcessorId::new(index as u16);
        assert!(
            slot.is_some(),
            "Limine MP response omitted usable FDT hart {}",
            map.hart_id(processor)
                .expect("processor index within map length")
        );
    }
    MP_INFOS.call_once(|| table);
}

#[unsafe(no_mangle)]
extern "C" fn riscv_kernel_main() -> ! {
    let boot_ticks = riscv::register::time::read64();
    assert!(
        BASE_REVISION.is_supported() || BASE_REVISION.actual_revision() == Some(6),
        "Limine bootloader does not support the required base protocol revision"
    );
    let bsp_hart_id = BSP_HARTID_REQUEST
        .response()
        .map(|response| response.bsp_hartid)
        .or_else(|| MP_REQUEST.response().map(|response| response.bsp_hartid))
        .unwrap_or_else(|| panic!("Limine did not provide the RISC-V bootstrap hart id"));
    // Seed a valid bootstrapping identity in `tp` for early single-hart
    // critical sections until the FDT hart map yields the bootstrap
    // processor's dense logical index below.
    write_hart_identity(ProcessorIdentity::bootstrapping(0));

    let paging = PAGING_MODE_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide a paging mode response"));
    assert_eq!(
        paging.mode,
        PagingMode::RISCV_SV48,
        "RISC-V backend requires Sv48 paging"
    );

    let handoff = limine_boot_handoff();
    if let Some(framebuffer) = handoff.framebuffer {
        helios_kernel::attach_panic_framebuffer(framebuffer);
    }
    let hhdm_offset = physical_memory_offset();
    // SAFETY: called once on the bootstrap hart before any secondary hart
    // starts or any dynamic mapping is created.
    unsafe {
        vmm::adopt_limine_paging(
            hhdm_offset,
            handoff.kernel.virtual_base as usize,
            handoff.kernel.physical_base as usize,
        );
    }
    vmm::install_runtime_memory_hooks();

    let limine_dtb_addr = handoff
        .tables
        .device_tree_blob
        .unwrap_or_else(|| panic!("Limine did not provide a device tree blob response"));
    // Prefer the untouched firmware DTB from the UEFI configuration table so
    // `/memory` nodes with `numa-node-id` are preserved (Limine strips them
    // from its `DtbRequest` copy). Reserve its physical range out of the
    // bootstrap allocator in case firmware left it in `MEMMAP_USABLE`.
    let (fdt, firmware_dtb_range) = match efi::FirmwareTreeLocator::new(
        efi_system_table(),
        handoff.memory_map.entries,
        hhdm_offset,
    )
    .open()
    .unwrap_or_else(|error| panic!("failed to read firmware device tree from EFI table: {error}"))
    {
        Some(tree) => (tree.fdt, Some(tree.physical_range)),
        None => {
            // SAFETY: Limine mapped the DTB copy in HHDM and keeps it alive for
            // the kernel's lifetime.
            let fdt = unsafe { Fdt::from_ptr(limine_dtb_addr as *const u8) }
                .expect("Limine did not provide a valid FDT");
            (fdt, None)
        }
    };

    let hart_map = RiscvHartMap::from_fdt(&fdt)
        .unwrap_or_else(|error| panic!("FDT RISC-V hart discovery failed: {error}"));
    let bootstrap_processor = hart_map
        .bootstrap_processor(bsp_hart_id)
        .unwrap_or_else(|error| panic!("RISC-V bootstrap hart lookup failed: {error}"));
    HART_MAP.call_once(|| hart_map);
    // Publish the bootstrap processor's dense logical index in `tp` before any
    // subsystem queries `helios_current_processor`.
    write_hart_identity(ProcessorIdentity::bootstrapping(usize::from(
        bootstrap_processor.id(),
    )));

    let hart_count = self::hart_map().len();
    register_limine_mp_infos(self::hart_map());

    let first_cpu = fdt
        .cpus()
        .find(|cpu| cpu_node_is_usable(*cpu).unwrap_or(false))
        .expect("FDT does not describe any usable CPU");
    let timebase = Timebase::new(first_cpu.timebase_frequency() as u64);
    let numa = DeviceTreeNuma::new(&fdt, self::hart_map())
        .unwrap_or_else(|error| panic!("FDT NUMA description refused: {error}"));
    STARTED_HARTS.fetch_or(hart_bit(bootstrap_processor), Ordering::Release);
    mark_hart_online(bootstrap_processor);

    let reserved_ranges = boot_reserved_ranges(&handoff, firmware_dtb_range.clone());
    let memory_regions = handoff.memory_map.regions().flat_map(|region| {
        // SAFETY: Limine's usable entries are RAM nothing else owns, mapped in
        // the higher-half direct map at `hhdm_offset`, and the kernel image is
        // reserved out.
        unsafe { usable_node_regions(region, &reserved_ranges, hhdm_offset, &numa) }
    });
    assert_eq!(
        helios_hal::cpu::current_processor(),
        bootstrap_processor,
        "RISC-V bootstrap hart identity must be seeded before priming the allocator"
    );
    let pool = helios_kernel::prime_bootstrap_allocator(memory_regions, &numa);
    let allocator_primed_ticks = riscv::register::time::read64();
    let executor_group = helios_kernel::ExecutorGroup::new(pool);

    let payload = helios_kernel::BootPayload::from_boot_modules(&handoff.modules);
    let debug_state = debug_state::RuntimeState::new(
        timebase,
        hart_count,
        boot_ticks,
        payload,
        // The RISC-V `Cpu` answers no feature probe (`native_feature_probe`).
        helios_kernel::GuestIsa::for_build_target(None),
    );
    debug_state.record_boot_phase_at(
        helios_kernel::BootPhase::AllocatorPrimed,
        allocator_primed_ticks,
    );
    debug_state.install_executor_group(executor_group);
    let has_debug_transport = publish_debug_transport(DebugTransport::discover(&fdt));
    let watchdog = watchdog::discover(&fdt);
    let pci = pci::PciHostController::discover(&fdt);
    let pci_virtio = pci.as_ref().map(pci::PciHostController::virtio_functions);
    let iommu_topology = pci.as_ref().and_then(pci::PciHostController::iommu);
    let has_vsock = vsock::has_vsock_device(&fdt, pci_virtio.as_ref());
    let mirror_to_uart = has_debug_transport;
    let console = kernel_console(debug_state.clone(), mirror_to_uart);
    let cpu = RiscvCpu::new(bootstrap_processor, hart_count, timebase);

    let mut devices = DeviceInventory::new();
    if has_debug_transport {
        devices = devices.with_debug_serial();
    }
    if net::has_network_device(&fdt, pci_virtio.as_ref()) {
        devices = devices.with_network();
    }
    let block_device_count = block::count_block_devices(&fdt, pci_virtio.as_ref());
    if block_device_count != 0 {
        devices = devices.with_block_devices(block_device_count);
    }
    if host_fs::has_9p_device(&fdt, pci_virtio.as_ref()) {
        devices = devices.with_host_share();
    }
    if entropy::has_entropy_device(&fdt, pci_virtio.as_ref()) {
        devices = devices.with_entropy_device();
    }
    if balloon::has_balloon_device(&fdt, pci_virtio.as_ref()) {
        devices = devices.with_memory_balloon();
    }
    if has_vsock {
        devices = devices.with_vsock();
    }
    let has_display = gpu::has_display_device(&fdt, pci_virtio.as_ref());
    let input_count = input::count_input_devices(&fdt, pci_virtio.as_ref());
    let has_sound = snd::has_sound_device(&fdt, pci_virtio.as_ref());

    let (measured_boot, measured_boot_discovery) = tpm::discover(&fdt, &handoff, cpu.clone());
    let dma_model = if iommu_topology.is_some() {
        DmaModel::Iommu
    } else {
        DmaModel::Translated
    };
    let boot_memory =
        collect_boot_memory_metadata(&handoff, hhdm_offset, &debug_state.payload_digest());
    let kernel = helios_kernel::init_with_watchdog(
        helios_kernel::Platform::with_watchdog(console, cpu.clone(), watchdog.clone())
            .with_topology(
                ProcessorTopology::start_all_secondaries(bootstrap_processor, hart_count)
                    .with_startup_policy(ProcessorStartupPolicy::BootstrapOnly),
            )
            .with_timer_frequency_hz(timebase.frequency())
            .with_dma_model(dma_model)
            .with_devices(devices)
            .with_measured_boot(measured_boot)
            .with_boot_memory(boot_memory.clone()),
        executor_group,
    );
    if measured_boot_discovery.is_refusal() {
        tracing::warn!("{measured_boot_discovery}");
    } else {
        tracing::info!("{measured_boot_discovery}");
    }
    if !has_display {
        tracing::info!("no virtio-gpu device discovered; this machine has no display");
    }
    if input_count == 0 {
        tracing::info!("no virtio-input device discovered; this machine has no input device");
    }
    if !has_sound {
        tracing::info!("no virtio-snd device discovered; this machine has no sound device");
    }
    if let Some(pci) = pci.as_ref() {
        pci.reserve_assigned_memory_bars();
    }
    let mut confinement = match (pci.as_ref(), pci_virtio.as_ref(), iommu_topology) {
        (Some(pci), Some(pci_virtio), Some(topology)) => {
            let confined = pci_virtio.addresses();
            let confinement = iommu::confine_devices(pci, topology, &confined);
            let report = confinement.report();
            debug_state.install_iommu_report(report.clone());
            kernel.spawn_detached(iommu::watch_faults(
                confinement.device(),
                report,
                kernel.timer(),
            ));
            Some(confinement)
        }
        _ => {
            tracing::info!(
                "no virtio-iommu in the device tree topology; device DMA reaches physical \
                 memory directly"
            );
            None
        }
    };
    let mut dma_arenas = iommu::RiscvDmaArenas::new(helios_kernel::UserPoolChunks::new(pool));
    let entropy_device = entropy::bring_up(
        &fdt,
        pci.as_ref(),
        pci_virtio.as_ref(),
        &mut dma_arenas,
        confinement.as_mut(),
        hart_count,
    );
    let generation = helios_kernel::MachineGeneration::new(None);
    debug_state.install_machine_generation(generation.clone());
    let root_entropy = helios_kernel::seed_root_entropy(
        &cpu,
        helios_hal::entropy::device_tree_seed(&fdt),
        entropy_device.as_ref().map(|entropy| &entropy.device),
        generation,
    );
    debug_state.install_root_entropy(root_entropy.clone());
    debug_state.record_boot_phase(helios_kernel::BootPhase::RootEntropySeeded, &cpu);
    helios_kernel::settle_boot_signing_keys(&kernel, &debug_state);
    let rtc = rtc::discover(&fdt);
    match &rtc {
        Some(rtc) => {
            debug_state.seed_wall_clock(cpu.now().ticks(), rtc);
        }
        None => {
            tracing::warn!("no goldfish RTC in the device tree; the wall clock reads as uptime");
        }
    }
    let mut hibernate_devices =
        hibernate::RiscvHibernateDevices::new(cpu.clone(), debug_state.machine_generation_handle());
    hibernate_devices.iommu = confinement.as_ref().map(iommu::Confinement::device);

    let mut domains = net::InterruptDomains::discover(&fdt, bootstrap_processor);
    device::install_hooks();
    if let Some(transport) = DEBUG_TRANSPORT.get().copied() {
        assert!(
            domains.takes(transport.plic_line.controller),
            "the device tree wires the debug UART to the interrupt controller at {:#x}, in \
             which no hart has a PLIC supervisor-external context; the serial line could \
             only be polled",
            transport.plic_line.controller.base()
        );
        domains.attach_debug_serial(
            transport.plic_line,
            DebugTransport::console().interrupt_handler::<DebugTransport>(),
        );
    }
    let mut platform_devices = PlatformDevices {
        cpu: &cpu,
        fdt: &fdt,
        pci: pci.as_ref(),
        pci_virtio: pci_virtio.as_ref(),
        arenas: &mut dma_arenas,
        confinement: confinement.as_mut(),
    };
    if let Some(network) =
        net::install_network_service(&mut platform_devices, &kernel, &debug_state)
    {
        hibernate_devices.network = Some(network.device.device().clone());
        domains.attach_network(network);
    }
    if let Some(host_fs) = host_fs::install(
        platform_devices.cpu,
        platform_devices.fdt,
        platform_devices.pci,
        platform_devices.pci_virtio,
        platform_devices.arenas,
        platform_devices.confinement.as_deref_mut(),
        &debug_state,
    ) {
        hibernate_devices.host_fs = Some(host_fs.transport.clone());
        domains.attach_host_fs(host_fs);
    }
    if let Some(console) = console::install(
        platform_devices.fdt,
        platform_devices.pci,
        platform_devices.pci_virtio,
        platform_devices.arenas,
        platform_devices.confinement.as_deref_mut(),
        platform_devices.cpu.processor_count(),
    ) {
        hibernate_devices.console = Some(console);
    }
    if let Some(entropy) = entropy_device {
        hibernate_devices.entropy = Some(entropy.device.device().clone());
        entropy::install(&kernel, &entropy, root_entropy.clone());
        domains.attach_entropy(entropy);
    }
    if let Some(balloon) = balloon::install(
        &mut platform_devices,
        &kernel,
        debug_state.machine_generation_handle(),
    ) {
        hibernate_devices.balloon = Some(balloon.handler.device().clone());
        debug_state.install_memory_balloon(balloon.handle.clone());
        domains.attach_balloon(balloon);
    }
    if let Some(vsock) = vsock::install(&mut platform_devices, &kernel, &debug_state) {
        hibernate_devices.vsock = Some(vsock.device.device().clone());
        domains.attach_vsock(vsock);
    }
    if let Some(display) = gpu::install(&mut platform_devices, &kernel, &debug_state) {
        hibernate_devices.display = Some(display.device.device().clone());
        domains.attach_display(display);
    }
    for device in input::install(&mut platform_devices, &kernel, &debug_state) {
        hibernate_devices
            .inputs
            .push(device.device.device().clone());
        domains.attach_input(device);
    }
    if let Some(sound) = snd::install(&mut platform_devices, &kernel, &debug_state) {
        hibernate_devices.sound = Some(sound.device.device().clone());
        domains.attach_sound(sound);
    }
    let native_spaces = kernel.native_spaces();
    native_spaces.attach_page_cache(debug_state.root_namespace().page_cache().clone());
    let (swap_handle, swap_disk) = helios_kernel::install_swap::<_, block::SwapBackend>(
        kernel.spawner(),
        kernel.timer(),
        cpu.clone(),
        debug_state.uptime_clock(),
        debug_state.instance_registry(),
        native_spaces,
    );
    debug_state.install_swap(swap_handle);
    for block in block::install(
        &mut platform_devices,
        &kernel,
        &debug_state,
        root_entropy.clone(),
        swap_disk,
    ) {
        hibernate_devices.blocks.push(block.device.device().clone());
        domains.attach_block(block);
    }
    kernel.spawn_detached(helios_kernel::maintain_dma_arenas(
        dma_arenas,
        kernel.timer(),
    ));
    let extra_protected = firmware_dtb_range.map(|range| (range.start as u64)..(range.end as u64));
    hibernate::probe_and_resume_if_present(
        &cpu,
        &kernel,
        &watchdog,
        &debug_state,
        pool,
        &root_entropy,
        rtc.as_ref(),
        &mut hibernate_devices,
        extra_protected.as_slice(),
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
        mirror_to_uart,
    ));
    helios_kernel::install_generation_reactions(&kernel, debug_state.clone(), rtc);
    let grants = device::publish_grants(&fdt, debug_state.device_grants(), &domains);
    for (line, route) in grants {
        domains.attach_device(line, route);
    }
    net::publish_interrupt_domains(domains);

    SECONDARY_BOOT_STATE.call_once(|| SecondaryBootState {
        cpu: cpu.clone(),
        watchdog: watchdog.clone(),
        debug_state: debug_state.clone(),
        executor_group,
        mirror_to_uart,
        devices,
        dma_model,
        boot_memory,
    });

    let hart_runtime = HartRuntime {
        trap_stack: trap::allocate_trap_stack(),
        guest_stack_limit: AtomicUsize::new(usize::MAX),
        hart_id: bootstrap_processor,
        timer: kernel.timer(),
        wasmtime_tls: WasmtimeTlsSlots::new(),
        external_interrupts: net::HartInterrupts::of(bootstrap_processor),
        program_service: Once::new(),
        hand_over_stack: trap::allocate_trap_stack(),
        hand_over_probe: trap::HandOverProbe::new(),
    };
    hart_runtime.install();
    if let Some(interrupts) = hart_runtime.external_interrupts {
        interrupts.open();
    }
    debug_state.record_boot_phase(helios_kernel::BootPhase::DevicesInstalled, &cpu);
    let program_service = helios_kernel::install_component_host_program_service(
        &kernel,
        &cpu,
        &debug_state,
        read_debug_serial,
        DEBUG_SERIAL_WRITER,
    )
    .unwrap_or_else(|| {
        debug_state
            .program_service()
            .unwrap_or_else(|| panic!("RISC-V bootstrap hart failed to install program service"))
    });
    hart_runtime.program_service.call_once(|| program_service);
    // SAFETY: `hart_runtime` is installed with its trap stack, hand-over
    // stack, external interrupts, and `program_service` initialised.
    unsafe {
        configure_interrupts();
    }
    for processor in
        helios_kernel::component_host_processors_to_start(hart_count, bootstrap_processor)
    {
        cpu.start_processor(processor);
    }
    helios_kernel::run_component_host_processor_forever(
        cpu,
        kernel,
        debug_state,
        read_debug_serial,
        DEBUG_SERIAL_WRITER,
    );
}

#[unsafe(no_mangle)]
extern "C" fn riscv_secondary_main(mp_info: &'static MpInfo) -> ! {
    let hart_id = mp_info.hartid;
    let current_hart = processor_for_hart_id(hart_id).unwrap_or_else(|| {
        panic!("secondary hart id {hart_id} is not present in the FDT RISC-V hart map")
    });
    write_hart_identity(ProcessorIdentity::bootstrapping(usize::from(
        current_hart.id(),
    )));
    assert_eq!(
        helios_hal::cpu::current_processor(),
        current_hart,
        "RISC-V secondary hart identity must be seeded before its first allocation"
    );
    // Join `ONLINE_HARTS` before flushing the local TLB so any remote fence
    // either preceded this join or targets this hart.
    mark_hart_online(current_hart);
    // SAFETY: bootstrap hart already adopted Limine's Sv48 root table.
    unsafe {
        vmm::activate_paging();
    }
    let state = SECONDARY_BOOT_STATE
        .get()
        .expect("secondary hart entered before bootstrap published SecondaryBootState");
    let cpu = state.cpu.clone();
    let debug_state = state.debug_state.clone();
    let console = kernel_console(debug_state.clone(), state.mirror_to_uart);
    let kernel = helios_kernel::init_with_watchdog(
        helios_kernel::Platform::with_watchdog(console, cpu.clone(), state.watchdog.clone())
            .with_topology(
                ProcessorTopology::start_all_secondaries(
                    cpu.bootstrap_processor(),
                    cpu.processor_count(),
                )
                .with_startup_policy(ProcessorStartupPolicy::BootstrapOnly),
            )
            .with_timer_frequency_hz(cpu.timebase().frequency())
            .with_dma_model(state.dma_model)
            .with_devices(state.devices)
            .with_boot_memory(state.boot_memory.clone()),
        state.executor_group,
    );
    let hart_runtime = HartRuntime {
        trap_stack: trap::allocate_trap_stack(),
        guest_stack_limit: AtomicUsize::new(usize::MAX),
        hart_id: current_hart,
        timer: kernel.timer(),
        wasmtime_tls: WasmtimeTlsSlots::new(),
        external_interrupts: net::HartInterrupts::of(current_hart),
        program_service: Once::new(),
        hand_over_stack: trap::allocate_trap_stack(),
        hand_over_probe: trap::HandOverProbe::new(),
    };
    hart_runtime.install();
    if let Some(interrupts) = hart_runtime.external_interrupts {
        interrupts.open();
    }
    let program_service = debug_state.program_service().unwrap_or_else(|| {
        panic!("RISC-V hart {hart_id} started before program service installation")
    });
    hart_runtime.program_service.call_once(|| program_service);
    // SAFETY: `hart_runtime` is installed with its trap stack, hand-over
    // stack, external interrupts, and `program_service` initialised.
    unsafe {
        configure_interrupts();
    }
    helios_kernel::run_component_host_processor_forever(
        cpu,
        kernel,
        debug_state,
        read_debug_serial,
        DEBUG_SERIAL_WRITER,
    );
}

/// The Rust half of the supervisor trap entry in `trap.S`.
#[unsafe(no_mangle)]
extern "C" fn __helios_riscv_trap_dispatch(tf: &mut TrapFrame) {
    trap_dispatch(tf);
}

#[inline(never)]
fn trap_dispatch(tf: &mut TrapFrame) {
    if let Some(runtime) = installed_hart_runtime() {
        trap::assert_frame_on_trap_stack(tf, &runtime.trap_stack);
    }
    match riscv::register::scause::read().cause().try_into() {
        Ok(Trap::Interrupt(Interrupt::SupervisorTimer)) => {
            // Every hart's timer interrupt ends the slice of every guest
            // on the machine that has run one.
            if let Some(program_service) = current_hart_runtime().program_service.get() {
                program_service.preempt_overdue_guests();
            }
            current_hart_runtime().timer.handle_interrupt();
        }
        Ok(Trap::Interrupt(Interrupt::SupervisorSoft)) => {
            if let Some(runtime) = installed_hart_runtime() {
                runtime.hand_over_probe.record_interrupt(tf);
            }
            // SAFETY: clears the pending supervisor software interrupt after
            // recording it in `hand_over_probe`.
            unsafe {
                riscv::register::sip::clear_ssoft();
            }
        }
        Ok(Trap::Interrupt(Interrupt::SupervisorExternal)) => {
            let runtime = current_hart_runtime();
            let interrupts = runtime.external_interrupts.as_ref().unwrap_or_else(|| {
                panic!(
                    "unhandled hardware interrupt without registered dispatch: interrupt={:?}, tf={tf:#x?}",
                    Interrupt::SupervisorExternal
                )
            });
            interrupts.handle();
        }
        // The trap hand-over self-check's second trap is resolved in place.
        Ok(Trap::Exception(Exception::Breakpoint))
            if installed_hart_runtime()
                .is_some_and(|runtime| runtime.hand_over_probe.resolve_returning_trap(tf)) => {}
        Ok(Trap::Exception(exception)) => {
            handle_exception(exception, tf);
        }
        Err(err) => {
            panic!("invalid supervisor trap cause: {err:?}, tf={tf:#x?}");
        }
    }
}

#[repr(C)]
struct RiscvCaptureResult {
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
    static _hart_restart: u8;
    static _hart_restart_virtual: u8;
    fn _limine_secondary_entry(mp_info: &MpInfo) -> !;
    fn __helios_riscv_capture_and_suspend(
        ctx: *mut Riscv64SnapshotContext,
        callback: extern "C" fn(*const Riscv64SnapshotContext, *mut core::ffi::c_void),
        opaque: *mut core::ffi::c_void,
    ) -> RiscvCaptureResult;
}

extern "C" fn riscv_suspend_trampoline<F, T>(
    raw: *const Riscv64SnapshotContext,
    opaque: *mut core::ffi::c_void,
) where
    F: FnOnce(BspSnapshotContext) -> T,
{
    // SAFETY: `__helios_riscv_capture_and_suspend` populates `raw` before
    // invoking this trampoline strictly below `raw.sp`.
    let context = unsafe { BspSnapshotContext::from_riscv64(&*raw) };
    // SAFETY: `opaque` is the unique live `BspSuspendSlot<F, T>` owned by
    // `RiscvCpu::capture_bsp_state`, invoked once on the initial capture path.
    unsafe { BspSuspendSlot::<F, T>::invoke(opaque, context) };
}

const _: () = {
    assert!(core::mem::offset_of!(Riscv64SnapshotContext, ra) == 0x00);
    assert!(core::mem::offset_of!(Riscv64SnapshotContext, sp) == 0x08);
    assert!(core::mem::offset_of!(Riscv64SnapshotContext, gp) == 0x10);
    assert!(core::mem::offset_of!(Riscv64SnapshotContext, tp) == 0x18);
    assert!(core::mem::offset_of!(Riscv64SnapshotContext, s) == 0x20);
    assert!(core::mem::offset_of!(Riscv64SnapshotContext, fs) == 0x80);
    assert!(core::mem::offset_of!(Riscv64SnapshotContext, fcsr) == 0xe0);
};

fn kernel_section_range(start_sym: *const u8, end_sym: *const u8) -> KernelSectionRange {
    let vstart = start_sym.addr();
    let vend = end_sym.addr();
    let len = vend.checked_sub(vstart).unwrap_or_else(|| {
        panic!("RISC-V kernel section end {vend:#x} precedes start {vstart:#x}")
    });
    let pstart = vmm::kernel_virt_to_phys(vstart) as u64;
    KernelSectionRange::new(pstart, vstart as u64, len as u64)
}

fn boot_reserved_ranges(
    handoff: &LimineBootHandoff,
    firmware_dtb_range: Option<Range<usize>>,
) -> BootReservedRanges {
    let mut reserved = BootReservedRanges::new();
    let image_end_virt = [
        (&raw const __helios_text_end).addr(),
        (&raw const __helios_rodata_end).addr(),
        (&raw const __helios_data_end).addr(),
        (&raw const __helios_bss_end).addr(),
    ]
    .into_iter()
    .max()
    .unwrap_or(handoff.kernel.virtual_base as usize);
    let image_len = image_end_virt
        .saturating_sub(handoff.kernel.virtual_base as usize)
        .next_multiple_of(PhysFrame::SIZE);
    let start = handoff.kernel.physical_base as usize;
    reserved.reserve(start..start.saturating_add(image_len));
    if let Some(dtb_range) = firmware_dtb_range {
        let aligned_start = dtb_range.start & !(PhysFrame::SIZE - 1);
        let aligned_end = dtb_range.end.next_multiple_of(PhysFrame::SIZE);
        reserved.reserve(aligned_start..aligned_end);
    }
    reserved
}

fn collect_boot_memory_metadata(
    handoff: &LimineBootHandoff,
    physical_memory_offset: usize,
    payload_sha256: &[u8; 32],
) -> BootMemoryMetadata {
    let text = kernel_section_range(&raw const __helios_text_start, &raw const __helios_text_end);
    let rodata = kernel_section_range(
        &raw const __helios_rodata_start,
        &raw const __helios_rodata_end,
    );
    let data = kernel_section_range(&raw const __helios_data_start, &raw const __helios_data_end);
    let bss = kernel_section_range(&raw const __helios_bss_start, &raw const __helios_bss_end);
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
        // SAFETY: Limine provided a mapped readable device tree blob at `dtb_addr`.
        if let Ok(fdt) = unsafe { Fdt::from_ptr(dtb_addr as *const u8) } {
            let phys = dtb_addr
                .checked_sub(physical_memory_offset)
                .unwrap_or(dtb_addr) as u64;
            metadata.device_tree_blob = Some(BootPhysicalRange::from_start_len(
                phys,
                fdt.total_size() as u64,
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

fn hart_bit(hart: ProcessorId) -> usize {
    let index = usize::from(hart.id());
    assert!(
        index < MAX_TRACKED_HARTS,
        "hart {index} is outside the {MAX_TRACKED_HARTS} harts this backend tracks"
    );

    1 << index
}

/// Publishes the current hart as a valid IPI target.
///
/// Called before the hart can reach any parking point, so a waker that misses
/// the publication still cannot lose a wakeup: the hart drains the run queues
/// after this point.
fn mark_hart_online(hart: ProcessorId) {
    ONLINE_HARTS.fetch_or(hart_bit(hart), Ordering::Release);
}

fn hart_is_online(hart: ProcessorId) -> bool {
    ONLINE_HARTS.load(Ordering::Acquire) & hart_bit(hart) != 0
}

/// Orders every hart's instruction fetch after the stores made to code memory
/// so far.
///
/// `fence.i` is the only ordering RISC-V defines between a store to an
/// instruction's memory and a fetch of it, and it affects only the hart that
/// executes it. The current hart fences itself, then `sbi_remote_fence_i`
/// (SBI specification, chapter 8 "RFENCE Extension", function 0) has every
/// hart the firmware runs execute `fence.i`.
pub(crate) fn fence_instruction_streams() {
    // SAFETY: `fence.i` synchronises this hart's instruction fetches with
    // stores to executable memory and touches no memory or stack operands.
    unsafe {
        core::arch::asm!("fence.i", options(nostack, preserves_flags));
    }
    // A hart mask base of `usize::MAX` addresses all available harts.
    let ret = sbi_rt::remote_fence_i(sbi_rt::HartMask::from_mask_base(0, usize::MAX));
    assert!(
        ret.is_ok(),
        "SBI remote_fence_i failed: error={} value={}",
        ret.error,
        ret.value
    );
}

pub(crate) fn hart_status(hart: ProcessorId) -> usize {
    let hart_id = hart_id_for_processor(hart);
    let ret = sbi_rt::hart_get_status(hart_id);
    if ret.is_ok() {
        return ret.value;
    }

    panic!(
        "failed to query processor {} (hart {hart_id}) via SBI HSM: error={} value={}",
        hart.id(),
        ret.error,
        ret.value
    );
}

fn current_hart_runtime() -> &'static HartRuntime {
    installed_hart_runtime().expect("hart runtime is not installed")
}

pub(crate) fn current_hart_id() -> ProcessorId {
    current_hart_runtime().hart_id
}

/// The machine's debug UART, published by the first hart to discover it.
///
/// The port is a machine-wide device: every hart resolves the same
/// `/chosen` node to the same register block, so it is described once
/// here rather than copied into each hart's runtime.
static DEBUG_TRANSPORT: Once<DebugTransport> = Once::new();

/// The console that owns the right to write to that port.
///
/// Every byte the kernel or a guest puts on the boot UART is ordered by
/// this one transmit role: the kernel log, the debugger's stage markers
/// and the inspector's RPC frames alike.
static DEBUG_CONSOLE: helios_kernel::DebugConsole = helios_kernel::DebugConsole::new();

/// Publishes the discovered UART, and reports whether this machine has
/// one at all.
///
/// Every hart calls this with the description it read from the same
/// device tree, so the value is installed once and read afterwards.
fn publish_debug_transport(discovered: Option<DebugTransport>) -> bool {
    if let Some(transport) = discovered {
        DEBUG_TRANSPORT.call_once(|| {
            // The interrupt-enable register shares its offset with the
            // high divisor latch, so the line-control register is set
            // here — eight data bits, one stop bit, no parity, latch
            // closed — rather than inherited from whatever the firmware
            // left: an IER write behind an open latch would corrupt the
            // divisor and never arm the line. Firmware already picked
            // the divisor; it is not touched.
            Uart::new(transport.uart_base).set_lcr(LineControlConfig {
                word_length: WordLength::EIGHT,
                stop_bits: StopBits::ONE,
                parity_bit: ParityBit::DISABLE,
                parity_select: ParitySelect::EVEN,
                stick_parity: StickParity::DISABLE,
                break_: Break::DISABLE,
                dlab: DLAB::CLEAR,
            });
            transport
        });
    }
    DEBUG_TRANSPORT.get().is_some()
}

impl DebugSerialAccess for DebugTransport {
    type Port = Self;

    fn port() -> Self {
        *DEBUG_TRANSPORT
            .get()
            .expect("the debug UART was reached before the device tree described it")
    }

    fn console() -> &'static helios_kernel::DebugConsole {
        &DEBUG_CONSOLE
    }

    fn try_write_fast_console(record: &[u8]) -> bool {
        console::try_write(record)
    }
}

fn read_debug_serial(buffer: &mut alloc::vec::Vec<u8>, max_bytes: u32) {
    helios_kernel::read_debug_serial::<DebugTransport>(buffer, max_bytes);
}

/// The kernel's writer for this machine's debug UART.
///
/// Every byte the kernel or a guest puts on the port goes through the
/// console this names; the backend supplies only the accessor.
const DEBUG_SERIAL_WRITER: helios_kernel::DebugSerialWriter =
    helios_kernel::DebugSerialWriter::of::<DebugTransport>();

#[unsafe(no_mangle)]
extern "C" fn wasmtime_tls_get(slot: usize) -> *mut u8 {
    installed_hart_runtime().map_or(core::ptr::null_mut(), |runtime| {
        runtime.wasmtime_tls.get(slot)
    })
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_tls_set(slot: usize, ptr: *mut u8) {
    current_hart_runtime().wasmtime_tls.set(slot, ptr);
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_init_traps(handler: KernelNativeTrapHandler) -> i32 {
    helios_kernel::install_native_trap_handler(handler);
    0
}

/// # Safety
/// Must be called once per hart after [`HartRuntime::install`] has seeded its
/// trap stack and hand-over stack and populated `program_service`.
unsafe fn configure_interrupts() {
    // SAFETY: the caller guarantees `HartRuntime::install` already seeded
    // `sscratch` with this hart's trap stack.
    unsafe { trap::install_trap_vector() };
    // SAFETY: the trap vector is installed, so supervisor software interrupts
    // can be handled safely.
    unsafe { riscv::register::sie::set_ssoft() };
    // SAFETY: the trap vector and timer are ready to handle supervisor timer
    // interrupts.
    unsafe { riscv::register::sie::set_stimer() };
    // SAFETY: the trap vector and PLIC dispatch are ready to handle
    // supervisor external interrupts.
    unsafe { riscv::register::sie::set_sext() };
    // SAFETY: `stvec` and `sie` are configured, so enabling supervisor
    // interrupts is safe.
    unsafe { riscv::register::sstatus::set_sie() };
    // The entry is live from here, so this is the first moment the hart can
    // prove it round-trips the floating-point file. §3.4: every hart proves
    // it for itself, because `FS` and the trap vector are per-hart state.
    trap::verify_trap_preserves_fp_state();
    // `sscratch` and the hand-over stack are per-hart state too.
    trap::verify_trap_hand_over();
}

/// Handles one synchronous exception.
///
/// Returns only when the fault was resolved in place and the trap
/// epilogue should restore the interrupted context and run the faulting
/// instruction again. Every other path diverges: into the hand-over to
/// the runtime's trap handler (`trap::hand_over_trap`), which leaves the
/// trap stack for good, or into a panic.
fn handle_exception(exception: Exception, tf: &mut TrapFrame) {
    let stval = riscv::register::stval::read();
    let mut stack_fault = helios_kernel::StackFault::Elsewhere;
    if let Some(addr) = kernel_exception_faulting_address(exception, stval) {
        let addr = helios_hal::vmm::VirtAddr::new(addr);
        let access = page_fault_access(exception);
        if trap_origin(tf) == TrapOrigin::Kernel {
            // A page fault on a leaf that is valid and grants the access is
            // not a fault the guest or the swap policy can answer: either a
            // hart without hardware accessed/dirty updates (Svade) is asking
            // for the bit the ageing pass cleared, or it cached the leaf while
            // it was invalid. Set the bit or fence the page and retry.
            if let Some(access) = access
                && vmm::user_address_space()
                    .is_some_and(|space| space.resolve_spurious_fault(addr, access))
            {
                return;
            }
            if let Some(access) = access
                && vmm::user_address_space().is_some_and(|space| {
                    matches!(space.resolve_demand_zero_fault(addr, access), Ok(true))
                })
            {
                return;
            }
            if exception == Exception::StorePageFault {
                match vmm::classify_write_fault(stval) {
                    helios_kernel::WriteFaultAction::StaleTlb => {
                        vmm::invalidate_local_page(stval);
                        return;
                    }
                    helios_kernel::WriteFaultAction::CopyOnWrite => {
                        if matches!(vmm::resolve_cow_fault(stval), Ok(true)) {
                            return;
                        }
                    }
                    helios_kernel::WriteFaultAction::Unhandled => {}
                }
            }
            match helios_kernel::classify_user_page_fault(addr) {
                // A swapped-out page is ours to resolve, and resolving it
                // means waiting for the swap device. Redirect the faulting
                // context onto a kernel trampoline running on its own stack,
                // which can block the fiber the way a host call does. Only an
                // outermost frame can: a fault inside a trap handler has no
                // fiber stack to block on, and falls through to the report
                // below.
                helios_kernel::UserPageFault::Swapped => {
                    if let Some(access) = access
                        && trap::is_outermost_frame(tf)
                    {
                        // SAFETY: `tf` is the outermost frame the entry built,
                        // and the `sp` it recorded is the faulting context's
                        // live precommitted stack.
                        unsafe {
                            trap::enter_swap_fault_trampoline(tf, addr.raw(), access);
                        }
                        return;
                    }
                }
                // Everything else — guard pages included — still belongs to
                // the runtime.
                helios_kernel::UserPageFault::Unclaimed(fault) => stack_fault = fault,
            }
        } else {
            stack_fault = helios_kernel::classify_stack_fault(addr);
        }
    }
    match trap_origin(tf) {
        TrapOrigin::Kernel => {
            let Some(cause) = kernel_exception_cause(exception) else {
                panic!(
                    "kernel exception: {exception:?}, sepc={:#x}, stval={:#x}{stack_fault}, \
                     tf={tf:#x?}",
                    tf.sepc, stval,
                );
            };
            let refusal = trap::hand_over_trap(
                trap::TrapHandOver {
                    exception: KernelException {
                        cause,
                        instruction_pointer: tf.sepc,
                        frame_pointer: tf.general.s0,
                        faulting_address: kernel_exception_faulting_address(exception, stval),
                    },
                    cause: exception,
                    stval,
                    stack_fault,
                    frame_address: core::ptr::from_ref(tf) as usize,
                    frame: *tf,
                },
                tf,
            );
            panic!(
                "kernel exception: {exception:?}, sepc={:#x}, stval={:#x}{stack_fault}, \
                 tf={tf:#x?}; not handed to the runtime because {refusal}",
                tf.sepc, stval,
            )
        }
        TrapOrigin::User => handle_user_exception(exception, stval, tf),
    }
}

fn kernel_exception_cause(exception: Exception) -> Option<KernelExceptionCause> {
    match exception {
        Exception::InstructionMisaligned
        | Exception::InstructionFault
        | Exception::InstructionPageFault => Some(KernelExceptionCause::InstructionFault),
        Exception::IllegalInstruction => Some(KernelExceptionCause::IllegalInstruction),
        Exception::Breakpoint => Some(KernelExceptionCause::Breakpoint),
        Exception::LoadMisaligned
        | Exception::LoadFault
        | Exception::StoreMisaligned
        | Exception::StoreFault
        | Exception::LoadPageFault
        | Exception::StorePageFault => Some(KernelExceptionCause::DataFault),
        Exception::UserEnvCall | Exception::SupervisorEnvCall => None,
    }
}

/// The access a page fault was raised for, `None` for every exception
/// that is not one (an access fault, a misaligned access and the rest
/// never have a leaf to fix up or a swap entry to read).
fn page_fault_access(exception: Exception) -> Option<vmm::FaultAccess> {
    match exception {
        Exception::LoadPageFault => Some(vmm::FaultAccess::Load),
        Exception::StorePageFault => Some(vmm::FaultAccess::Store),
        Exception::InstructionPageFault => Some(vmm::FaultAccess::Fetch),
        _ => None,
    }
}

fn kernel_exception_faulting_address(exception: Exception, stval: usize) -> Option<usize> {
    match exception {
        Exception::InstructionMisaligned
        | Exception::InstructionFault
        | Exception::InstructionPageFault
        | Exception::LoadMisaligned
        | Exception::LoadFault
        | Exception::StoreMisaligned
        | Exception::StoreFault
        | Exception::LoadPageFault
        | Exception::StorePageFault => Some(stval),
        Exception::IllegalInstruction
        | Exception::Breakpoint
        | Exception::UserEnvCall
        | Exception::SupervisorEnvCall => None,
    }
}

fn handle_user_exception(exception: Exception, stval: usize, tf: &TrapFrame) -> ! {
    panic!(
        "unhandled user trap: exception={exception:?}, sepc={:#x}, stval={:#x}, tf={tf:#x?}",
        tf.sepc, stval,
    )
}

/// The port a panicking hart writes its report to.
///
/// SBI, not the debugger's transport: firmware answers whatever state
/// the kernel left the machine in, and a byte it refuses is a byte
/// nothing can be done about here.
struct PanicConsolePort;

impl helios_kernel::PanicSerial for PanicConsolePort {
    fn write_bytes(bytes: &[u8]) {
        for &byte in bytes {
            if sbi_rt::console_write_byte(byte).is_err() {
                return;
            }
        }
    }
}

fn fatal_panic(info: &core::panic::PanicInfo<'_>) -> ! {
    mask_interrupts();

    // Nothing follows the report: the hart shuts down next.
    helios_kernel::emit_panic_report::<PanicConsolePort>(info);

    // SBI shutdown is a request, not a guarantee: a firmware that refuses it
    // returns here, and the hart must not run on past a fatal panic.
    sbi_rt::system_reset(sbi_rt::Shutdown, sbi_rt::NoReason);
    halt_forever()
}

fn mask_interrupts() {
    riscv::interrupt::supervisor::disable();
    // SAFETY: masking all supervisor interrupts on a panicking hart before
    // emitting the panic report and halting.
    unsafe { riscv::register::sie::clear_ssoft() };
    // SAFETY: masking all supervisor interrupts on a panicking hart before
    // emitting the panic report and halting.
    unsafe { riscv::register::sie::clear_stimer() };
    // SAFETY: masking all supervisor interrupts on a panicking hart before
    // emitting the panic report and halting.
    unsafe { riscv::register::sie::clear_sext() };
    compiler_fence(Ordering::SeqCst);
}

fn halt_forever() -> ! {
    loop {
        riscv::asm::wfi();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrapOrigin {
    Kernel,
    User,
}

fn trap_origin(tf: &TrapFrame) -> TrapOrigin {
    if tf.sstatus & SSTATUS_SPP_BIT != 0 {
        TrapOrigin::Kernel
    } else {
        TrapOrigin::User
    }
}

fn current_hart_runtime_ptr() -> usize {
    let runtime_ptr: usize;
    // SAFETY: reading `tp` has no side effects and modifies no memory or flags.
    unsafe {
        asm!("mv {}, tp", out(reg) runtime_ptr, options(nomem, nostack, preserves_flags));
    }
    runtime_ptr
}

/// The identity this hart carries in `tp`: its bootstrapping form until
/// [`HartRuntime::install`] replaces it with the runtime address.
fn read_hart_identity() -> ProcessorIdentity {
    let word = NonZeroUsize::new(current_hart_runtime_ptr())
        .expect("tp lost the hart identity `run_hart` seeded");
    ProcessorIdentity::from_raw(word)
}

fn write_hart_identity(identity: ProcessorIdentity) {
    // SAFETY: `tp` is reserved by this kernel for the current hart's
    // `ProcessorIdentity` word; `options(nostack, preserves_flags)` holds.
    unsafe {
        asm!("mv tp, {}", in(reg) identity.raw(), options(nostack, preserves_flags));
    }
}

/// The installed runtime, or `None` while the hart still carries only its
/// bootstrapping identity.
fn installed_hart_runtime() -> Option<&'static HartRuntime> {
    let address = read_hart_identity().runtime_address()?;
    // SAFETY: only `HartRuntime::install` publishes a runtime address, and it
    // does so from a `&'static HartRuntime`.
    Some(unsafe { &*(address.get() as *const HartRuntime) })
}

/// The executing hart's guest stack-limit word, the location the kernel's
/// engines publish stack limits to
/// (`helios_hal::cpu::GUEST_STACK_LIMIT_OFFSET`).
#[unsafe(no_mangle)]
extern "C" fn wasmtime_processor_stack_limit() -> *mut usize {
    current_hart_runtime().guest_stack_limit.as_ptr()
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_parking_wait(timeout_nanos: u64) -> bool {
    helios_kernel::park_wasmtime_waiter(&current_hart_runtime().timer, timeout_nanos)
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_parking_unpark() {
    helios_kernel::unpark_wasmtime_waiters();
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_monotonic_nanos() -> u64 {
    helios_kernel::wasmtime_monotonic_nanos(&current_hart_runtime().timer)
}
