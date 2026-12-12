#![no_std]
#![no_main]

extern crate alloc;

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use alloc::boxed::Box;
use arm_gic::IntId;
use helios_artifact::{ProbeAnswers, cwasm_target_isa_levels};
use helios_firmware::ProcessorIdentities;
use helios_hal::boot::{
    BootFirmwareTables, BootFramebuffer, BootHandoff, BootKernelImage, BootMemoryKind,
    BootMemoryMap, BootMemoryMetadata, BootMemoryRegion, BootModule, BootModules,
    BootPayloadMetadata, BootPhysicalRange, BootPixelChannel, BootPixelLayout, BootReservedRanges,
    FirmwareKind, KernelImageSections, KernelSectionRange, usable_node_regions,
};
use helios_hal::cpu::{
    Aarch64SnapshotContext, BspSnapshotContext, BspSuspendSlot, ControlFlowIntegrity, Cpu,
    GUEST_STACK_LIMIT_OFFSET, HardwarePerfCounters, Instant, ProcessorId, ResumeHandoff,
    ResumeHandoffWire, SnapshotPoint, SnapshotUnsupported, Timebase, TimerInterrupt,
    current_processor,
};
use helios_hal::critical_section::{LocalInterruptsMasked, ProcessorIdentity};
use helios_hal::entropy::{EntropyQuality, EntropyUnavailable};
use helios_hal::numa::NumaTopology;
use helios_hal::pmm::PhysFrame;
use helios_hal::rtc::UnixSeconds;
use helios_hal::serial::ByteSerial;
use helios_hal::tagging::MemoryTagging;
use helios_hal::{
    DeviceInventory, DmaModel, Platform, ProcessorStartupPolicy, ProcessorTopology, align_up,
};
use helios_kernel::{
    CrossProcessorBarrier, DebugSerialAccess, DebugSerialInterrupt, KernelException,
    KernelExceptionCause, PerProcessor, Timer, UserMemoryPool, WasmtimeTlsSlots,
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
use limine::request::{
    DateAtBootRequest, DtbRequest, EfiRequest, ExecutableAddressRequest, ExecutableCmdlineRequest,
    ExecutableFileRequest, FirmwareTypeRequest, FlantermParamsRequest, FramebufferRequest,
    HhdmRequest, MemmapRequest, ModulesRequest, MpRequest, RsdpRequest, StackSizeRequest,
};
use r_efi::efi::SystemTable;
use spin::Once;

const KERNEL_STACK_BYTES: usize = 4 * 1024 * 1024;
const EXCEPTION_STACK_BYTES: usize = 64 * 1024;
/// Bytes the IRQ entry reserves on the per-processor exception stack for
/// `x0`-`x30`, `elr_el1`, `spsr_el1`, `fpsr`, `fpcr` and `q0`-`q31`.
const IRQ_FRAME_BYTES: usize = 0x320;
/// Bytes the synchronous-exception entry reserves for the complete
/// interrupted context: `x0`-`x30`, `elr_el1`, `spsr_el1`, the
/// interrupted `SP_EL1`, `q0`-`q31`, `fpsr` and `fpcr`. The whole
/// FP/SIMD file is saved because a fault can be redirected into kernel
/// code that clobbers it, and the guest it interrupted must not notice.
const SYNC_FRAME_BYTES: usize = 0x320;
/// `SPSR_EL1.BTYPE` (bits `[11:10]`, Arm ARM C5.2.19): the branch-type state
/// recorded when an exception is taken before the target instruction executes.
/// Clearing it on an `elr` redirect simulates a `ret` so the landing
/// instruction is not required to be a BTI landing pad.
const SPSR_BTYPE_MASK: u64 = 0b11 << 10;

const PAGE_BYTES: usize = 4096;
const MMIO_BLOCK_BYTES: usize = 2 * 1024 * 1024;
const PAGE_TABLE_ENTRIES: usize = 512;
const PAGE_TABLE_INDEX_MASK: usize = PAGE_TABLE_ENTRIES - 1;
const PAGE_TABLE_DESCRIPTOR: u64 = 0b11;
const BLOCK_DESCRIPTOR: u64 = 0b01;
const PAGE_VALID: u64 = 1;
const PAGE_ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;
const PAGE_AF: u64 = 1 << 10;
const PAGE_ATTR_INDEX_SHIFT: u64 = 2;
const PAGE_ATTR_DEVICE_INDEX: u64 = 7;
const PAGE_PXN: u64 = 1 << 53;
const PAGE_UXN: u64 = 1 << 54;
const MAIR_DEVICE_ATTR_INDEX_SHIFT: u64 = PAGE_ATTR_DEVICE_INDEX * 8;
const MAIR_DEVICE_NGNRNE: u64 = 0x00;
/// The MAIR index a write-combined mapping selects: Normal memory,
/// inner and outer non-cacheable, which lets stores gather and merge
/// without any cache holding them — what a host renderer means by
/// write-combining.
const PAGE_ATTR_NORMAL_NC_INDEX: u64 = 6;
const MAIR_NORMAL_NC_ATTR_INDEX_SHIFT: u64 = PAGE_ATTR_NORMAL_NC_INDEX * 8;
/// `0b0100_0100`: Normal memory, outer non-cacheable, inner
/// non-cacheable (Arm ARM D19.2 "MAIR_EL1", the `Attr<n>` encoding).
const MAIR_NORMAL_NON_CACHEABLE: u64 = 0x44;
/// Platform discovery inputs threaded through virtio device bring-up.
pub(crate) struct PlatformDevices<'a> {
    pub(crate) cpu: &'a Aarch64Cpu,
    pub(crate) platform: &'a platform::PlatformDescription,
    pub(crate) pci: Option<&'a pci::PciRoot>,
    pub(crate) pci_virtio: Option<&'a pci::VirtioFunctions>,
    pub(crate) arenas: &'a mut iommu::Aarch64DmaArenas,
    pub(crate) confinement: Option<&'a mut iommu::Confinement>,
    pub(crate) physical_memory_offset: usize,
    pub(crate) handoff: &'a LimineBootHandoff,
}

const PL011_DATA: usize = 0x000;
const PL011_FLAG: usize = 0x018;
const PL011_FLAG_RXFE: u32 = 1 << 4;
const PL011_FLAG_TXFF: u32 = 1 << 5;
const PL011_IFLS: usize = 0x034;
const PL011_IMSC: usize = 0x038;
const PL011_ICR: usize = 0x044;
/// Receive and receive-timeout interrupt bits, which share their
/// positions across the mask and clear registers.
const PL011_INT_RX: u32 = 1 << 4;
const PL011_INT_RT: u32 = 1 << 6;

#[cfg(target_os = "none")]
global_asm!(
    include_str!("entry.S"),
    boot_stack_bytes = const KERNEL_STACK_BYTES,
    exception_stack_bytes = const EXCEPTION_STACK_BYTES,
    irq_frame_bytes = const IRQ_FRAME_BYTES,
    sync_frame_bytes = const SYNC_FRAME_BYTES,
    native_users = const cfg!(feature = "native-users") as u8,
);

#[cfg(target_os = "none")]
global_asm!(include_str!("snapshot.S"));

#[repr(C)]
struct Aarch64CaptureResult {
    status: u64,
    handoff_phys: u64,
}

unsafe extern "C" {
    static __helios_aarch64_exception_vectors: u8;
    static __helios_aarch64_boot_exception_stack_top: u8;
    static __helios_text_start: u8;
    static __helios_text_end: u8;
    static __helios_rodata_start: u8;
    static __helios_rodata_end: u8;
    static __helios_data_start: u8;
    static __helios_data_end: u8;
    static __helios_bss_start: u8;
    static __helios_bss_end: u8;
    fn __helios_aarch64_capture_and_suspend(
        ctx: *mut Aarch64SnapshotContext,
        callback: extern "C" fn(*const Aarch64SnapshotContext, *mut core::ffi::c_void),
        opaque: *mut core::ffi::c_void,
    ) -> Aarch64CaptureResult;
    /// Returns to a context saved by the synchronous-exception entry,
    /// from kernel code running on the interrupted stack.
    ///
    /// # Safety
    ///
    /// `frame` must be a [`SyncTrapFrame`] the entry wrote, sitting
    /// exactly `SYNC_FRAME_BYTES` below the SP it recorded, and the
    /// caller must be running on that same stack. Diverges.
    fn __helios_aarch64_swap_fault_resume(frame: *mut SyncTrapFrame) -> !;
}

extern "C" fn aarch64_suspend_trampoline<F, T>(
    raw: *const Aarch64SnapshotContext,
    opaque: *mut core::ffi::c_void,
) where
    F: FnOnce(BspSnapshotContext) -> T,
{
    // SAFETY: `__helios_aarch64_capture_and_suspend` populates `raw` before
    // invoking this trampoline strictly below `raw.sp`.
    let context = unsafe { BspSnapshotContext::from_aarch64(&*raw) };
    // SAFETY: `opaque` is the unique live `BspSuspendSlot<F, T>` owned by
    // `Aarch64Cpu::capture_bsp_state`, invoked once on the initial capture path.
    unsafe { BspSuspendSlot::<F, T>::invoke(opaque, context) };
}

macro_rules! read_aarch64_sysreg {
    ($name:literal) => {{
        let value: u64;
        // SAFETY: reading an EL1 architectural system register has no side effects.
        unsafe {
            asm!(
                concat!("mrs {value}, ", $name),
                value = out(reg) value,
                options(nomem, nostack, preserves_flags),
            );
        }
        value
    }};
}

const _: () = {
    assert!(core::mem::offset_of!(Aarch64SnapshotContext, callee_saved) == 0x00);
    assert!(core::mem::offset_of!(Aarch64SnapshotContext, sp) == 0x60);
    assert!(core::mem::offset_of!(Aarch64SnapshotContext, fp_callee_saved) == 0x68);
    assert!(core::mem::offset_of!(Aarch64SnapshotContext, fpcr) == 0xa8);
};

/// The interrupted context a synchronous exception saved.
///
/// Layout is pinned by `entry.S`; the assertions below keep the two from
/// drifting apart.
#[repr(C, align(16))]
struct SyncTrapFrame {
    /// `x0`-`x30`.
    x: [u64; 31],
    elr: u64,
    spsr: u64,
    /// The `SP_EL1` the interrupted context was running on.
    sp: u64,
    fpsr: u64,
    fpcr: u64,
    /// `q0`-`q31`.
    v: [u128; 32],
}

/// The interrupted context an IRQ saved.
///
/// The same context a synchronous exception saves, minus the
/// interrupted `SP_EL1`: the IRQ entry never leaves `SP_EL1`, so there
/// is nothing to record. The FP/SIMD file is saved for the same reason
/// it is there — an interrupt lands on kernel code that keeps live
/// state in `q` registers, and the handler is ordinary Rust that
/// clobbers them.
///
/// Layout is pinned by `entry.S`; the assertions below keep the two from
/// drifting apart.
#[repr(C, align(16))]
struct IrqTrapFrame {
    /// `x0`-`x30`.
    x: [u64; 31],
    elr: u64,
    spsr: u64,
    fpsr: u64,
    fpcr: u64,
    /// `q0`-`q31`.
    v: [u128; 32],
}

const _: () = {
    assert!(core::mem::size_of::<IrqTrapFrame>() == IRQ_FRAME_BYTES);
    assert!(core::mem::offset_of!(IrqTrapFrame, elr) == 0xf8);
    assert!(core::mem::offset_of!(IrqTrapFrame, spsr) == 0x100);
    assert!(core::mem::offset_of!(IrqTrapFrame, fpsr) == 0x108);
    assert!(core::mem::offset_of!(IrqTrapFrame, fpcr) == 0x110);
    assert!(core::mem::offset_of!(IrqTrapFrame, v) == 0x120);
    assert!(core::mem::size_of::<SyncTrapFrame>() == SYNC_FRAME_BYTES);
    assert!(core::mem::offset_of!(SyncTrapFrame, elr) == 0xf8);
    assert!(core::mem::offset_of!(SyncTrapFrame, spsr) == 0x100);
    assert!(core::mem::offset_of!(SyncTrapFrame, sp) == 0x108);
    assert!(core::mem::offset_of!(SyncTrapFrame, fpsr) == 0x110);
    assert!(core::mem::offset_of!(SyncTrapFrame, fpcr) == 0x118);
    assert!(core::mem::offset_of!(SyncTrapFrame, v) == 0x120);
};

mod vmm;
pub use vmm::Aarch64UserAddressSpace;
mod balloon;
mod block;
mod cfi;
mod console;
mod device;
mod entropy;
mod gic;
mod gpu;
mod hand_over;
mod hibernate;
mod host_fs;
mod hotplug;
#[cfg(feature = "hv")]
pub mod hv;
mod input;
mod iommu;
mod isolation;
mod lifecycle;
#[cfg(feature = "native-users")]
mod native;
mod net;
mod pci;
mod platform;
mod rtc;
mod snd;
mod tagging;
mod tpm;
mod vsock;

mod debug_state {
    /// The network service this machine's virtio-net device backs.
    pub(crate) type NetworkService =
        helios_kernel::NetworkService<crate::Aarch64Cpu, crate::net::VirtioNetworkDevice>;
    /// The vsock service this machine's virtio-vsock device backs.
    pub(crate) type VsockService = helios_kernel::VsockService<
        crate::Aarch64Cpu,
        alloc::sync::Arc<crate::vsock::Aarch64VirtioVsockDevice>,
    >;
    pub(crate) type RuntimeState =
        helios_kernel::HostRuntimeState<crate::Aarch64Cpu, NetworkService, Storage, VsockService>;
    pub(crate) type ProgramService =
        helios_kernel::UserProgramService<crate::Aarch64Cpu, NetworkService, Storage, VsockService>;

    /// This machine's storage: the virtio-9p host share and the
    /// virtio-blk disks.
    #[derive(Clone, Copy)]
    pub(crate) struct Storage;

    impl helios_kernel::Storage for Storage {
        type HostShare = crate::host_fs::HostFileSystemService;
        type Disk = crate::block::Aarch64VirtioBlockDevice;
    }
}

/// Interrupt routes the bootstrap processor installs for the virtio
/// devices it brought up. Every device SPI is delivered to that
/// processor, so the routes live in its per-processor runtime.
pub(crate) type DeviceInterruptRoutes = helios_kernel::ExternalInterruptRoutes<
    IntId,
    net::VirtioNetworkDevice,
    host_fs::HostFsTransportService,
    entropy::VirtioEntropyDevice,
    balloon::VirtioBalloonInterrupt,
    vsock::VirtioVsockDevice,
    gpu::VirtioDisplayDevice,
    input::VirtioInputDevice,
    snd::VirtioSoundDevice,
    block::VirtioBlockDevice,
    DebugSerialInterrupt<DebugSerial>,
>;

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
static FIRMWARE_TYPE_REQUEST: FirmwareTypeRequest = FirmwareTypeRequest::new();
#[used]
static DATE_AT_BOOT_REQUEST: DateAtBootRequest = DateAtBootRequest::new();
#[used]
static DEVICE_TREE_BLOB_REQUEST: DtbRequest = DtbRequest::new();
#[used]
static RSDP_REQUEST: RsdpRequest = RsdpRequest::new();
#[used]
static FRAMEBUFFER_REQUEST: FramebufferRequest = FramebufferRequest::new();
/// Advertising `FlantermParamsRequest` instructs Limine v12 to preserve the
/// bootloader splash pixels on the linear GOP framebuffer across kernel entry
/// rather than clearing the screen before `_start`.
#[used]
static FLANTERM_PARAMS_REQUEST: FlantermParamsRequest = FlantermParamsRequest::new();
/// The UEFI system table, whose configuration table names the firmware's
/// own device tree (`platform::efi`).
#[used]
static EFI_SYSTEM_TABLE_REQUEST: EfiRequest = EfiRequest::new();
#[used]
static STACK_SIZE_REQUEST: StackSizeRequest = StackSizeRequest::new(KERNEL_STACK_BYTES as u64);
/// The firmware's TPM event log, which the measured-boot discovery reads
/// to learn whether Limine measured the kernel (`tpm::discover`).
#[used]
static TPM_EVENT_LOG_REQUEST: helios_kernel::LimineTpmEventLogRequest =
    helios_kernel::LimineTpmEventLogRequest::new();
static DEBUG_SERIAL_BASE: AtomicUsize = AtomicUsize::new(0);
static CRITICAL_SECTION_STATE: helios_hal::critical_section::CriticalSectionState =
    helios_hal::critical_section::CriticalSectionState::new();

#[repr(align(4096))]
struct PageTable(UnsafeCell<[u64; PAGE_TABLE_ENTRIES]>);

// SAFETY: the static `MMIO_PAGE_TABLE_*` instances are only mutated on the
// bootstrap processor during early MMIO mapping before any secondary processor
// starts.
unsafe impl Sync for PageTable {}

impl PageTable {
    const fn new() -> Self {
        Self(UnsafeCell::new([0; PAGE_TABLE_ENTRIES]))
    }

    fn as_mut_ptr(&self) -> *mut u64 {
        self.0.get().cast()
    }

    fn clear(&self) {
        // SAFETY: `self.0` holds `[u64; PAGE_TABLE_ENTRIES]` and `clear` is
        // called only while this static backing table is exclusively owned on
        // the bootstrap processor before being linked into TTBR1.
        unsafe {
            core::ptr::write_bytes(self.as_mut_ptr(), 0, PAGE_TABLE_ENTRIES);
        }
    }

    fn physical_address(&self, handoff: &LimineBootHandoff) -> usize {
        kernel_virtual_to_physical(self.as_mut_ptr() as usize, handoff)
    }
}

static MMIO_PAGE_TABLE_0: PageTable = PageTable::new();
static MMIO_PAGE_TABLE_1: PageTable = PageTable::new();
static MMIO_PAGE_TABLE_2: PageTable = PageTable::new();

/// The processor's local block, addressed by `tpidr_el1`.
///
/// The layout is `#[repr(C)]` because compiled guest code reads
/// `guest_stack_limit` at `tpidr_el1 + GUEST_STACK_LIMIT_OFFSET`; the offset
/// is asserted below.
#[repr(C)]
struct ProcessorRuntime {
    logical_id: u16,
    _reserved: u16,
    /// Block size in bytes for the `DC ZVA` cache-line zero
    /// instruction, cached from `DCZID_EL0` at processor bring-up.
    /// Zero means DC ZVA is prohibited on this PE (`DCZID_EL0.DZP`
    /// is set) and callers must fall back to a generic memset.
    dc_zva_block_bytes: AtomicU32,
    started: AtomicBool,
    /// Set by `wake_processor` before it sends the wake SGI, cleared by
    /// `park_current` under masked interrupts. It closes the window
    /// between the run loop finding its queue empty and the `wfi` that
    /// parks: a wake published in that window is observed instead of
    /// slept through.
    wake_pending: AtomicBool,
    /// The stack limit of the guest running on this processor, under
    /// [`GUEST_STACK_LIMIT_OFFSET`]'s contract: Wasmtime publishes it through
    /// `wasmtime_processor_stack_limit`, and any processor may store the
    /// interrupt sentinel into it.
    guest_stack_limit: AtomicUsize,
    exception_stack: ExceptionStack,
    /// The stack a synchronous exception the kernel did not resolve is
    /// handed to the runtime from (`hand_over`). It is not the exception
    /// stack because the hand-over gives that back before the runtime's
    /// handler runs, so the next exception can build its frame at the
    /// top.
    hand_over_stack: ExceptionStack,
    wasmtime_tls: WasmtimeTlsSlots,
    /// This processor's kernel timer, published once its own
    /// `helios_kernel::init` has run so the timer PPI can advance it.
    timer: Once<Timer<Aarch64Cpu>>,
    /// The component-host program service, published on every processor
    /// so the timer PPI can preempt the guest running here.
    program_service: Once<debug_state::ProgramService>,
    /// Device interrupt routes, installed on the bootstrap processor
    /// only: every device SPI is routed to it.
    device_interrupts: Once<DeviceInterruptRoutes>,
    /// ACPI Generic Event Device interrupt latch, installed on the bootstrap
    /// processor when the DSDT publishes an `ACPI0013` device.
    ged_events: Once<&'static hotplug::GedEvents>,
    /// The record of this processor's trap hand-over self-check.
    hand_over_probe: hand_over::HandOverProbe,
    /// The record of this processor's MTE synchronous tag-check self-check.
    tag_check_probe: tagging::TagCheckProbe,
    /// Selected at bring-up, so IRQ dispatch does not probe the exception level.
    timer_interrupt: IntId,
    /// The record of this processor's check that EL1 can neither fetch
    /// from nor access a user page (`native::verify_user_isolation`).
    #[cfg(feature = "native-users")]
    isolation_probe: native::IsolationProbe,
    /// Platform-owned targeted cross-processor serializing barrier coordinator,
    /// published once during [`Aarch64PlatformState::from_possible`].
    processor_barrier: Once<&'static ProcessorBarrier>,
}

/// Platform-owned targeted cross-processor serializing barrier coordinator,
/// owned by [`Aarch64PlatformState`] and reached through each processor's
/// [`ProcessorRuntime`].
///
/// Sends unicast [`gic::BARRIER_SGI`] SGIs strictly to processors in the
/// caller's target mask, never waking parked idle processors or interrupting
/// unrelated address spaces.
pub(crate) struct ProcessorBarrier {
    coordinator: CrossProcessorBarrier,
    #[cfg(feature = "native-users")]
    mpidrs: Box<[u64]>,
}

impl ProcessorBarrier {
    fn new(mpidrs: &[u64]) -> Self {
        let coordinator = CrossProcessorBarrier::new(mpidrs.len());
        Self {
            coordinator,
            #[cfg(feature = "native-users")]
            mpidrs: mpidrs.into(),
        }
    }

    pub(crate) fn join(&self, processor: ProcessorId) {
        self.coordinator.join(processor);
    }

    pub(crate) fn leave(&self, processor: ProcessorId) {
        self.coordinator.leave(processor);
    }

    #[cfg(feature = "native-users")]
    fn synchronize(&self, target_mask: u64) {
        let current = current_processor();
        let interrupts_enabled = read_daif() & DAIF_IRQ_MASKED == 0;
        self.coordinator
            .synchronize(target_mask, current, interrupts_enabled, |target| {
                gic::send_barrier_sgi(self.mpidrs[usize::from(target.id())]);
            });
    }

    fn handle_interrupt(&self) {
        self.coordinator.handle_interrupt(current_processor(), || {
            // `dsb ish; isb` ensures full inner-shareable memory ordering and
            // context synchronization on this PE prior to the ACK store
            // (Arm ARM D1.7.1; EL0/EL1 exception entry and `eret` also perform
            // context synchronization).
            // SAFETY: barrier instructions only; touch no memory or stack.
            unsafe {
                asm!("dsb ish", "isb", options(nostack, preserves_flags));
            }
        });
    }
}

/// Issues a synchronous serializing SGI to every online processor whose bit is
/// set in `target_mask` (excluding the calling processor).
#[cfg(feature = "native-users")]
pub(crate) fn serialize_processors(target_mask: u64) {
    current_processor_runtime()
        .processor_barrier()
        .synchronize(target_mask);
}

impl ProcessorRuntime {
    fn new(logical_id: u16) -> Self {
        Self {
            logical_id,
            _reserved: 0,
            dc_zva_block_bytes: AtomicU32::new(0),
            started: AtomicBool::new(false),
            wake_pending: AtomicBool::new(false),
            guest_stack_limit: AtomicUsize::new(usize::MAX),
            exception_stack: ExceptionStack::new(),
            hand_over_stack: ExceptionStack::new(),
            wasmtime_tls: WasmtimeTlsSlots::new(),
            timer: Once::new(),
            program_service: Once::new(),
            device_interrupts: Once::new(),
            ged_events: Once::new(),
            hand_over_probe: hand_over::HandOverProbe::new(),
            tag_check_probe: tagging::TagCheckProbe::new(),
            timer_interrupt: gic::host_timer_interrupt(),
            #[cfg(feature = "native-users")]
            isolation_probe: native::IsolationProbe::new(),
            processor_barrier: Once::new(),
        }
    }

    fn processor_barrier(&self) -> &'static ProcessorBarrier {
        self.processor_barrier.get().copied().expect(
            "AArch64 cross-processor barrier was read before Aarch64PlatformState published it",
        )
    }
}

const _: () = assert!(
    core::mem::offset_of!(ProcessorRuntime, guest_stack_limit) == GUEST_STACK_LIMIT_OFFSET as usize,
    "compiled guest code would compare its stack pointer against the wrong word"
);

#[repr(C, align(16))]
struct ExceptionStack([u8; EXCEPTION_STACK_BYTES]);

impl ExceptionStack {
    const fn new() -> Self {
        Self([0; EXCEPTION_STACK_BYTES])
    }

    /// The stack's bytes; its top is `end`, 16-byte aligned.
    fn range(&self) -> core::ops::Range<usize> {
        let base = core::ptr::from_ref(self) as usize;
        base..base + EXCEPTION_STACK_BYTES
    }
}

pub(crate) struct Aarch64ProcessorSlot {
    /// Affinity bits of this processor's `MPIDR_EL1` (`mpidr & MPIDR_AFFINITY_MASK`).
    pub(crate) mpidr: u64,
    /// ACPI Processor UID from the MADT GICC entry, when booted via ACPI.
    acpi_uid: Option<u32>,
    /// Limine MP mailbox for processors present at boot; `None` for
    /// online-capable processors hot-added at runtime through PSCI `CPU_ON`.
    pub(crate) mp_info: Option<&'static MpInfo>,
    runtime: ProcessorRuntime,
    /// Whether the processor is in service, and what it resumes from.
    power: lifecycle::ProcessorPower,
    /// Random tag generator seed (`RGSR_EL1.SEED`) drawn on the bootstrap
    /// processor from `RootEntropy` before this processor starts.
    mte_seed: AtomicU16,
}

pub(crate) struct Aarch64PlatformState {
    processors: PerProcessor<Aarch64ProcessorSlot>,
    /// The PSCI service that stops and restarts processors, when the
    /// platform describes one.
    psci: Option<lifecycle::Psci>,
    timebase: Timebase,
    /// Monotonic tick offset added to `CNTVCT_EL0` so [`Cpu::now`] continues
    /// strictly forward across hibernate/resume and [`Cpu::set_deadline`]
    /// translates deadlines back into hardware counter ticks.
    timebase_offset: AtomicU64,
    physical_memory_offset: usize,
    /// Control-flow integrity capabilities probed on the bootstrap processor
    /// before any other starts and never written again (`cfi`).
    control_flow_integrity: ControlFlowIntegrity,
    /// The key every processor installs, held only while the secondaries
    /// start (`cfi`).
    instruction_key: cfi::SharedInstructionKey,
    /// What memory tagging every processor checks, fixed on the bootstrap
    /// processor before the `Cpu` reaches the kernel (`tagging`).
    memory_tagging: MemoryTagging,
    debug_state: Once<debug_state::RuntimeState>,
    gic: Once<gic::Gic>,
    #[cfg(feature = "hv")]
    hypervisor: Once<hv::Hypervisor>,
    #[cfg(helios_hv_self_test)]
    hv_test: hv::self_test::Remote,
    /// The bootstrap processor's answer to every ISA level feature. Written
    /// once before any secondary starts; each secondary compares its own.
    isa_answers: ProbeAnswers,
    /// The bootstrap processor's kernel isolation, which every processor
    /// enables and matches (`isolation`). Immutable.
    user_isolation: isolation::UserIsolation,
    /// Shared executor group built once on the bootstrap processor and passed
    /// explicitly to every processor's kernel initialization.
    executor_group: helios_kernel::ExecutorGroup,
    /// Platform-owned targeted serializing barrier state, shared by every
    /// processor through [`ProcessorRuntime::processor_barrier`].
    processor_barrier: ProcessorBarrier,
}

/// What `detect_aarch64_native_feature` answers for every ISA level feature
/// on the executing processor.
fn probe_isa_answers() -> ProbeAnswers {
    cwasm_target_isa_levels("aarch64-unknown-none")
        .probe_answers(detect_aarch64_native_feature)
        .unwrap_or_else(|error| panic!("AArch64 native feature probe is incomplete: {error}"))
}

impl Aarch64PlatformState {
    /// Every possible processor's slot, each in memory of its processor's node.
    ///
    /// A slot outlives every stop and restart of its processor: its node
    /// is the one the NUMA description gave it, and its power state and
    /// resume context are found again when it comes back. Possible-but-not-
    /// present processors (from MADT `Online Capable` GICC entries) get slots
    /// here and stay offline until hot-added.
    fn from_possible(
        possible: &PossibleProcessors,
        timebase: Timebase,
        physical_memory_offset: usize,
        pool: &'static UserMemoryPool,
        psci: Option<platform::PsciConduit>,
        memory_tagging: MemoryTagging,
    ) -> &'static Self {
        assert_eq!(
            pool.locality().processor_count(),
            possible.len(),
            "the NUMA locality and firmware processor table disagree on the processor count"
        );
        let executor_group = helios_kernel::ExecutorGroup::new(pool);
        let processors = PerProcessor::new(pool, |processor, _| {
            let entry = possible.get(processor);
            Aarch64ProcessorSlot {
                mpidr: entry.mpidr,
                acpi_uid: entry.acpi_uid,
                mp_info: entry.mp_info,
                runtime: ProcessorRuntime::new(processor.id()),
                power: lifecycle::ProcessorPower::new(),
                mte_seed: AtomicU16::new(1),
            }
        });
        let mpidrs: alloc::vec::Vec<u64> = processors.iter().map(|(_, slot)| slot.mpidr).collect();
        let processor_barrier = ProcessorBarrier::new(&mpidrs);
        let state: &'static Self = Box::leak(Box::new(Self {
            processors,
            psci: psci.map(lifecycle::Psci::new),
            timebase,
            timebase_offset: AtomicU64::new(0),
            physical_memory_offset,
            control_flow_integrity: cfi::bootstrap_capability(),
            instruction_key: cfi::SharedInstructionKey::new(),
            memory_tagging,
            debug_state: Once::new(),
            gic: Once::new(),
            #[cfg(feature = "hv")]
            hypervisor: Once::new(),
            #[cfg(helios_hv_self_test)]
            hv_test: hv::self_test::Remote::new(),
            isa_answers: probe_isa_answers(),
            user_isolation: isolation::UserIsolation::probe(),
            executor_group,
            processor_barrier,
        }));
        let barrier = &state.processor_barrier;
        for (_, slot) in state.processors.iter() {
            slot.runtime.processor_barrier.call_once(|| barrier);
        }
        state
    }

    fn executor_group(&self) -> helios_kernel::ExecutorGroup {
        self.executor_group
    }

    fn install_debug_state(&self, debug_state: debug_state::RuntimeState) {
        assert!(
            self.debug_state.get().is_none(),
            "AArch64 debug state was installed more than once"
        );
        self.debug_state.call_once(|| debug_state);
    }

    fn debug_state(&self) -> debug_state::RuntimeState {
        self.debug_state
            .get()
            .unwrap_or_else(|| panic!("AArch64 secondary processor started before debug state"))
            .clone()
    }

    fn install_gic(&self, gic: gic::Gic) -> &gic::Gic {
        assert!(
            self.gic.get().is_none(),
            "AArch64 interrupt controller was installed more than once"
        );
        self.gic.call_once(|| gic)
    }

    pub(crate) fn gic(&'static self) -> &'static gic::Gic {
        self.gic
            .get()
            .unwrap_or_else(|| panic!("AArch64 processor ran before the interrupt controller"))
    }

    pub(crate) fn install_ged_events(&'static self, events: &'static hotplug::GedEvents) {
        let runtime = self.bootstrap_runtime();
        assert!(
            runtime.ged_events.get().is_none(),
            "AArch64 GED events were installed more than once"
        );
        runtime.ged_events.call_once(|| events);
    }

    /// The PSCI service a processor is stopped and restarted through.
    fn psci(&self) -> lifecycle::Psci {
        self.psci.unwrap_or_else(|| {
            panic!(
                "the platform describes no PSCI service (a device tree psci node, or the FADT's \
                 PSCI_COMPLIANT flag), so a processor cannot be stopped or restarted"
            )
        })
    }

    /// The PSCI service when the platform describes one.
    pub(crate) fn psci_optional(&self) -> Option<lifecycle::Psci> {
        self.psci
    }

    fn bootstrap_mpidr(&self) -> u64 {
        self.processors.get(ProcessorId::new(0)).mpidr
    }

    /// The MPIDR of every possible processor, bootstrap first.
    fn processor_mpidrs(&self) -> impl Iterator<Item = u64> + Clone + '_ {
        self.processors.iter().map(|(_, slot)| slot.mpidr)
    }

    fn bootstrap_runtime(&'static self) -> &'static ProcessorRuntime {
        &self.processors.get(ProcessorId::new(0)).runtime
    }

    fn processor_count(&self) -> usize {
        self.processors.len()
    }

    pub(crate) fn processor_slot(&self, processor: ProcessorId) -> &Aarch64ProcessorSlot {
        self.processors
            .try_get(processor)
            .unwrap_or_else(|| panic!("AArch64 processor {} is out of range", processor.id()))
    }

    fn present_at_boot(&self, processor: ProcessorId) -> bool {
        self.processor_slot(processor).mp_info.is_some()
    }

    pub(crate) fn processor_with_mpidr(&self, mpidr: u64) -> Option<ProcessorId> {
        let affinity = mpidr & platform::MPIDR_AFFINITY_MASK;
        self.processors
            .iter()
            .find(|(_, slot)| slot.mpidr == affinity)
            .map(|(processor, _)| processor)
    }

    pub(crate) fn processor_with_acpi_uid(&self, uid: u32) -> Option<ProcessorId> {
        self.processors
            .iter()
            .find(|(_, slot)| slot.acpi_uid == Some(uid))
            .map(|(processor, _)| processor)
    }

    /// Whether `processor` executes nothing: it never started, or it has
    /// entered `STOPPING` and firmware reports it powered off via PSCI
    /// `AFFINITY_INFO`.
    pub(crate) fn has_stopped(&self, processor: ProcessorId) -> bool {
        let slot = self.processor_slot(processor);
        !slot.runtime.started.load(Ordering::Acquire)
            || slot.power.is_stopped(self.psci(), slot.mpidr)
    }

    pub(crate) fn stop_reach_ticks(&self) -> u64 {
        self.timebase.frequency() * lifecycle::OFF_DEADLINE_SECONDS
    }

    fn processor_slot_by_mpidr(&self, mpidr: u64) -> &Aarch64ProcessorSlot {
        let affinity = mpidr & platform::MPIDR_AFFINITY_MASK;
        self.processors
            .iter()
            .map(|(_, slot)| slot)
            .find(|slot| slot.mpidr == affinity)
            .unwrap_or_else(|| panic!("AArch64 processor MPIDR {mpidr:#x} is unknown"))
    }

    fn start_processor(&'static self, processor: ProcessorId) {
        assert!(
            processor.id() != 0,
            "AArch64 bootstrap processor cannot be started twice"
        );
        let slot = self.processor_slot(processor);
        assert!(
            !slot.runtime.started.load(Ordering::Acquire),
            "AArch64 processor {} was started more than once",
            processor.id()
        );
        let hot_added = match slot.mp_info {
            Some(mp_info) => {
                mp_info.bootstrap(aarch64_secondary_entry, self as *const _ as u64);
                false
            }
            None => {
                let stack_top = allocate_secondary_stack();
                let boot_exception_stack_top =
                    &raw const __helios_aarch64_boot_exception_stack_top as usize;
                // Temporarily publish the machine's live instruction key for
                // the hot-added processor and wipe the RAM copy as soon as
                // `started` confirms it has installed it.
                cfi::publish_current_key(&self.instruction_key);
                slot.power.cold_start(lifecycle::ColdStartParams {
                    psci: self.psci(),
                    mpidr: slot.mpidr,
                    stack_top,
                    boot_exception_stack_top,
                    state_ptr: self as *const _ as u64,
                    entry: aarch64_hotplug_secondary_entry as *const () as usize as u64,
                    mte_active: self.memory_tagging.checking.is_some(),
                });
                true
            }
        };
        let deadline = read_counter()
            .checked_add(self.timebase.frequency())
            .unwrap_or_else(|| panic!("AArch64 secondary startup deadline overflow"));
        while !slot.runtime.started.load(Ordering::Acquire) {
            assert!(
                read_counter() <= deadline,
                "AArch64 processor {} MPIDR {:#x} did not reach Rust startup",
                processor.id(),
                slot.mpidr
            );
            core::hint::spin_loop();
        }
        if hot_added {
            self.instruction_key.wipe();
        }
    }
}

/// Allocates a 16-byte aligned kernel stack for a hot-added processor that
/// Limine did not boot, returning its top address.
fn allocate_secondary_stack() -> usize {
    let layout = alloc::alloc::Layout::from_size_align(KERNEL_STACK_BYTES, 16)
        .expect("AArch64 secondary kernel stack layout is valid");
    // SAFETY: `KERNEL_STACK_BYTES` is non-zero and 16-byte aligned.
    let base = unsafe { alloc::alloc::alloc_zeroed(layout) };
    if base.is_null() {
        alloc::alloc::handle_alloc_error(layout);
    }
    base as usize + KERNEL_STACK_BYTES
}

/// One possible processor discovered before the heap exists.
#[derive(Clone, Copy)]
struct PossibleProcessor {
    mpidr: u64,
    acpi_uid: Option<u32>,
    mp_info: Option<&'static MpInfo>,
}

/// Fixed-capacity list of possible processors built before the heap exists,
/// bootstrap processor at index 0.
struct PossibleProcessors {
    entries: platform::Slots<PossibleProcessor, { platform::MAX_PROCESSORS }>,
}

impl PossibleProcessors {
    fn discover(tables: &platform::PlatformTables) -> Self {
        let response = MP_REQUEST
            .response()
            .unwrap_or_else(|| panic!("Limine did not provide an AArch64 MP response"));
        let limine_cpus = response.cpus();
        assert!(
            !limine_cpus.is_empty(),
            "Limine AArch64 MP response did not describe any CPU"
        );
        let bsp_mpidr = response.bsp_mpidr & platform::MPIDR_AFFINITY_MASK;
        let find_limine = |mpidr: u64| {
            limine_cpus
                .iter()
                .copied()
                .find(|cpu| cpu.mpidr & platform::MPIDR_AFFINITY_MASK == mpidr)
        };
        let mut entries = platform::Slots::new();

        match tables
            .acpi_possible_processors()
            .unwrap_or_else(|error| panic!("AArch64 MADT processor discovery failed: {error}"))
        {
            Some(madt_processors) => {
                let bootstrap = madt_processors
                    .iter()
                    .find(|entry| entry.mpidr == bsp_mpidr)
                    .unwrap_or_else(|| {
                        panic!("MADT GICC table omitted bootstrap processor MPIDR {bsp_mpidr:#x}")
                    });
                assert!(
                    bootstrap.present,
                    "MADT lists bootstrap processor MPIDR {bsp_mpidr:#x} as not enabled"
                );
                let bsp_mp_info = find_limine(bsp_mpidr).unwrap_or_else(|| {
                    panic!("Limine AArch64 MP response omitted bootstrap MPIDR {bsp_mpidr:#x}")
                });
                entries.push(
                    PossibleProcessor {
                        mpidr: bootstrap.mpidr,
                        acpi_uid: Some(bootstrap.processor_uid),
                        mp_info: Some(bsp_mp_info),
                    },
                    "possible processors",
                );
                for entry in madt_processors.iter() {
                    if entry.mpidr == bsp_mpidr {
                        continue;
                    }
                    let mp_info = find_limine(entry.mpidr);
                    if entry.present {
                        assert!(
                            mp_info.is_some(),
                            "MADT enabled processor MPIDR {:#x} (UID {}) was omitted from \
                             Limine's MP response",
                            entry.mpidr,
                            entry.processor_uid
                        );
                    }
                    entries.push(
                        PossibleProcessor {
                            mpidr: entry.mpidr,
                            acpi_uid: Some(entry.processor_uid),
                            mp_info: entry.present.then(|| mp_info.expect("checked above")),
                        },
                        "possible processors",
                    );
                }
            }
            None => {
                for cpu in limine_processors() {
                    entries.push(
                        PossibleProcessor {
                            mpidr: cpu.mpidr & platform::MPIDR_AFFINITY_MASK,
                            acpi_uid: None,
                            mp_info: Some(cpu),
                        },
                        "possible processors",
                    );
                }
            }
        }
        Self { entries }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn get(&self, processor: ProcessorId) -> PossibleProcessor {
        let index = usize::from(processor.id());
        self.entries
            .get(index)
            .unwrap_or_else(|| panic!("AArch64 possible processor {index} is out of range"))
    }
}

/// The processors Limine started, in [`ProcessorId`] order: the bootstrap
/// processor first, then the rest in the order Limine lists them.
fn limine_processors() -> impl Iterator<Item = &'static MpInfo> {
    let response = MP_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide an AArch64 MP response"));
    let cpus = response.cpus();
    assert!(
        !cpus.is_empty(),
        "Limine AArch64 MP response did not describe any CPU"
    );
    let bootstrap_mpidr = response.bsp_mpidr;
    let bootstrap = cpus
        .iter()
        .copied()
        .find(|cpu| cpu.mpidr == bootstrap_mpidr)
        .unwrap_or_else(|| {
            panic!("Limine AArch64 MP response omitted bootstrap MPIDR {bootstrap_mpidr:#x}")
        });
    core::iter::once(bootstrap).chain(
        cpus.iter()
            .copied()
            .filter(move |cpu| cpu.mpidr != bootstrap_mpidr),
    )
}

/// Each possible processor's firmware identity: the affinity bits of its
/// `MPIDR_EL1`, answered in [`PossibleProcessors`] order before the heap
/// exists so NUMA and per-processor pools size to the possible set.
struct PossibleProcessorIdentities<'a>(&'a PossibleProcessors);

impl ProcessorIdentities for PossibleProcessorIdentities<'_> {
    fn processor_count(&self) -> usize {
        self.0.len()
    }

    fn hardware_id(&self, processor: ProcessorId) -> u64 {
        self.0.get(processor).mpidr
    }
}

/// Seeds the kernel's bootstrap allocator with Limine's usable memory,
/// each region on the node the firmware's NUMA description places it.
struct PrimeBootstrapAllocator<'h> {
    handoff: &'h LimineBootHandoff,
    physical_memory_offset: usize,
}

impl platform::NumaConsumer for PrimeBootstrapAllocator<'_> {
    type Output = &'static UserMemoryPool;

    fn consume<Numa: NumaTopology>(self, numa: &Numa) -> &'static UserMemoryPool {
        let reserved_ranges = boot_reserved_ranges(self.handoff);
        let memory_regions = self.handoff.memory_map.regions().flat_map(|region| {
            // SAFETY: Limine's usable entries are RAM nothing else owns,
            // mapped in the higher-half direct map at
            // `physical_memory_offset`, and the kernel image is reserved
            // out.
            unsafe {
                usable_node_regions(region, &reserved_ranges, self.physical_memory_offset, numa)
            }
        });
        // Limine hands control to the bootstrap processor, which the
        // processor table lists first, and `aarch64_kernel_main` seeded
        // `tpidr_el1` with logical id 0 before anything could allocate.
        assert_eq!(
            current_processor(),
            ProcessorId::new(0),
            "AArch64 bootstrap processor identity must be seeded before priming the allocator"
        );
        helios_kernel::prime_bootstrap_allocator(memory_regions, numa)
    }
}

struct Aarch64InterruptOps;

impl helios_hal::critical_section::InterruptOps for Aarch64InterruptOps {
    fn interrupts_enabled() -> bool {
        let daif: u64;
        // SAFETY: reading `DAIF` at EL1 has no side effects.
        unsafe {
            asm!("mrs {daif}, daif", daif = out(reg) daif, options(nomem, nostack, preserves_flags));
        }
        daif & (1 << 7) == 0
    }

    fn disable_interrupts() {
        mask_irq();
    }

    unsafe fn enable_interrupts() {
        // SAFETY: the caller owns the critical section this restores.
        unsafe { unmask_irq() };
    }

    fn current_identity() -> ProcessorIdentity {
        match NonZeroUsize::new(read_tpidr_el1()) {
            Some(word) => ProcessorIdentity::from_raw(word),
            // A secondary processor runs `prepare_current_processor` before
            // it resolves its slot and writes `tpidr_el1`. `MPIDR_EL1` is
            // unique and readable throughout, so it stands in until
            // `tpidr_el1` is seeded.
            None => ProcessorIdentity::bootstrapping(read_mpidr_affinity()),
        }
    }
}

struct Aarch64CriticalSection;

critical_section::set_impl!(Aarch64CriticalSection);

// The processor-local half, for locks that carry their own spin word
// and need only to keep this processor's interrupt handler out.
helios_hal::critical_section::set_local_interrupt_mask_impl!(Aarch64InterruptOps);

// SAFETY: `CRITICAL_SECTION_STATE` coordinates IRQ masking and nesting via
// `Aarch64InterruptOps` per `critical_section::Impl`'s reentrancy contract.
unsafe impl critical_section::Impl for Aarch64CriticalSection {
    unsafe fn acquire() -> usize {
        // SAFETY: `Aarch64InterruptOps` masks IRQs and identifies the current
        // processor via `tpidr_el1` or `MPIDR_EL1` per `acquire`'s contract.
        unsafe { CRITICAL_SECTION_STATE.acquire::<Aarch64InterruptOps>() }
    }

    unsafe fn release(restore_state: usize) {
        // SAFETY: `restore_state` was returned by the matching `acquire` on
        // this processor and the caller owns the critical section token.
        unsafe { CRITICAL_SECTION_STATE.release::<Aarch64InterruptOps>(restore_state) }
    }
}

#[unsafe(no_mangle)]
extern "C" fn aarch64_kernel_main() -> ! {
    // Seed `tpidr_el1` with the bootstrap processor's bootstrapping identity
    // before anything else runs, so `helios_current_processor` answers from
    // the allocator's first call onwards (before `ProcessorRuntime` exists).
    write_processor_identity(ProcessorIdentity::bootstrapping(0));
    let boot_ticks = read_counter();
    assert!(
        BASE_REVISION.is_supported() || BASE_REVISION.actual_revision() == Some(6),
        "Limine bootloader does not support the required base protocol revision"
    );
    install_exception_vectors();
    install_memory_attributes();
    let handoff = limine_boot_handoff();
    // Publish the firmware linear framebuffer for early panic output without
    // writing a pixel during normal bring-up so Limine's splash remains on
    // screen until `virtio-gpu` claims scanout.
    if let Some(framebuffer) = handoff.framebuffer {
        helios_kernel::attach_panic_framebuffer(framebuffer);
    }
    let physical_memory_offset = physical_memory_offset();
    // The firmware description comes up before anything else, because
    // the console is part of it and a panic from here on should reach a
    // serial port. Reading the console out of it allocates nothing, in
    // either description.
    let tables = platform::PlatformTables::discover(&handoff, efi_system_table())
        .unwrap_or_else(|error| panic!("AArch64 platform discovery failed: {error}"));
    let console = tables
        .console()
        .unwrap_or_else(|error| panic!("AArch64 console discovery failed: {error}"));
    let debug_serial = DebugSerial::map(console, physical_memory_offset, &handoff);
    debug_serial.init();
    DEBUG_SERIAL_BASE.store(debug_serial.base, Ordering::Release);
    let possible_processors = PossibleProcessors::discover(&tables);
    let pool = tables
        .with_numa(
            PossibleProcessorIdentities(&possible_processors),
            PrimeBootstrapAllocator {
                handoff: &handoff,
                physical_memory_offset,
            },
        )
        .unwrap_or_else(|error| panic!("AArch64 NUMA discovery failed: {error}"));
    let allocator_primed_ticks = read_counter();
    let payload = helios_kernel::BootPayload::from_boot_modules(&handoff.modules);
    // Install the user/device VMM before evaluating AML so any `SystemMemory`
    // operation region can be mapped on demand through `vmm::ensure_acpi_memory`.
    vmm::install_user_address_space(physical_memory_offset);
    // The rest of the description needs the heap: the ACPI path has to
    // interpret AML to reach a device's `_CRS`, and retains the namespace for
    // runtime Generic Event Device evaluation.
    let (platform, acpi_runtime) = tables
        .describe(console)
        .unwrap_or_else(|error| panic!("AArch64 platform description failed: {error}"));
    // Enable memory tagging before `Aarch64PlatformState` / `Cpu` reach the
    // kernel, before any virtio device allocates rings, and before
    // `cfi::enable_instruction_key_a` sets `EnIA` (because `TBI1` changes the
    // PAC bit field).
    // SAFETY: called once on the bootstrap processor after
    // `install_memory_attributes` and `install_user_address_space`, with
    // `EnIA` still clear and no secondary started.
    let memory_tagging = unsafe { tagging::init_bootstrap(physical_memory_offset, &handoff) };
    let platform_state = Aarch64PlatformState::from_possible(
        &possible_processors,
        timebase(),
        physical_memory_offset,
        pool,
        platform.psci,
        memory_tagging,
    );
    activate_processor_runtime(platform_state.bootstrap_runtime());

    let cpu = Aarch64Cpu {
        state: platform_state,
    };
    let debug_state = debug_state::RuntimeState::new(
        cpu.timebase(),
        cpu.processor_count(),
        boot_ticks,
        payload,
        helios_kernel::GuestIsa::for_build_target(cpu.native_feature_probe()),
    );
    debug_state.record_boot_phase_at(
        helios_kernel::BootPhase::AllocatorPrimed,
        allocator_primed_ticks,
    );
    debug_state.install_executor_group(platform_state.executor_group());
    platform_state.install_debug_state(debug_state.clone());
    let console = helios_kernel::RecordingConsole::new(
        debug_state.clone(),
        read_counter,
        Some(DEBUG_SERIAL_WRITER),
    );
    let pci = platform.pci.map(pci::PciRoot::new);
    let pci_virtio = pci.as_ref().map(pci::PciRoot::virtio_functions);
    let iommu_topology = platform.iommu;

    let mut devices = DeviceInventory::new().with_debug_serial();
    if host_fs::has_9p_device(&platform, pci_virtio.as_ref()) {
        devices = devices.with_host_share();
    }
    if net::has_network_device(&platform, pci_virtio.as_ref()) {
        devices = devices.with_network();
    }
    if entropy::has_entropy_device(&platform, pci_virtio.as_ref()) {
        devices = devices.with_entropy_device();
    }
    if balloon::has_balloon_device(&platform, pci_virtio.as_ref()) {
        devices = devices.with_memory_balloon();
    }
    if vsock::has_vsock_device(&platform, pci_virtio.as_ref()) {
        devices = devices.with_vsock();
    }
    let has_display = gpu::has_display_device(&platform, pci_virtio.as_ref());
    let input_count = input::count_input_devices(&platform, pci_virtio.as_ref());
    let has_sound = snd::has_sound_device(&platform, pci_virtio.as_ref());
    let block_device_count = block::count_block_devices(&platform, pci_virtio.as_ref());
    if block_device_count != 0 {
        devices = devices.with_block_devices(block_device_count);
    }
    // The TPM is checked before the kernel exists, because whether the
    // kernel is handed one is part of the platform it is built from; the
    // outcome is reported once the logger is up.
    let (measured_boot, measured_boot_discovery) =
        tpm::discover(&platform, physical_memory_offset, &handoff, cpu);
    let boot_memory = collect_boot_memory_metadata(
        &handoff,
        physical_memory_offset,
        &debug_state.payload_digest(),
    );
    let kernel = helios_kernel::init(
        Platform::new(console, cpu)
            .with_topology(
                ProcessorTopology::start_all_secondaries(
                    cpu.bootstrap_processor(),
                    cpu.processor_count(),
                )
                .with_startup_policy(ProcessorStartupPolicy::BootstrapOnly),
            )
            .with_timer_frequency_hz(cpu.timebase().frequency())
            .with_dma_model(if iommu_topology.is_some() {
                DmaModel::Iommu
            } else {
                DmaModel::Translated
            })
            .with_devices(devices)
            .with_measured_boot(measured_boot)
            .with_boot_memory(boot_memory),
        platform_state.executor_group(),
    );
    if !has_display {
        tracing::info!("no virtio-gpu device discovered; this machine has no display");
    }
    if input_count == 0 {
        tracing::info!("no virtio-input device discovered; this machine has no input device");
    }
    if !has_sound {
        tracing::info!("no virtio-snd device discovered; this machine has no sound device");
    }
    if measured_boot_discovery.is_refusal() {
        tracing::warn!("{measured_boot_discovery}");
    } else {
        tracing::info!("{measured_boot_discovery}");
    }
    tracing::info!(
        "platform described by {} console={:#x} gicd={:#x} gicr={:#x} gicr-regions={} virtio-slots={} rtc={}",
        platform.source,
        platform.console.region.base,
        platform.gic.distributor.base,
        platform
            .gic
            .redistributor_regions
            .iter()
            .next()
            .map_or(0, |region| region.base),
        platform.gic.redistributor_regions.len(),
        platform.virtio.len(),
        platform.rtc.is_some(),
    );
    // Confine every virtio-PCI function in its own domain before any driver
    // (including PCI virtio-rng) touches its queues.
    let mut confinement = match (pci.as_ref(), pci_virtio.as_ref(), iommu_topology) {
        (Some(pci), Some(pci_virtio), Some(topology)) => {
            let confined = pci_virtio.addresses();
            let confinement =
                iommu::confine_devices(pci, topology, physical_memory_offset, &confined);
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
                "no virtio-iommu in the {} topology; device DMA reaches physical memory directly",
                platform.source
            );
            None
        }
    };
    let mut dma_arenas = iommu::Aarch64DmaArenas::new(helios_kernel::UserPoolChunks::new(pool));
    // The entropy device comes up after IOMMU confinement (so a PCI
    // virtio-rng is never touched unconfined) and before the root DRBG is
    // seeded (so an ACPI-described machine without `FEAT_RNG` still seeds
    // from hardware entropy).
    let entropy_device = entropy::bring_up(&mut PlatformDevices {
        cpu: &cpu,
        platform: &platform,
        pci: pci.as_ref(),
        pci_virtio: pci_virtio.as_ref(),
        arenas: &mut dma_arenas,
        confinement: confinement.as_mut(),
        physical_memory_offset,
        handoff: &handoff,
    });
    // The root DRBG is seeded before any component can ask for random
    // bytes: `RNDR` where the processor implements it, whatever seed
    // the bootloader left behind, and a read of the entropy device.
    // None is a fallback for another. This follows `init` so the source
    // line reaches the log the kernel just installed.
    // No VM generation ID window is discovered on this platform yet, so
    // the machine generation moves only through `advance`.
    let machine_generation = helios_kernel::MachineGeneration::new(None);
    debug_state.install_machine_generation(machine_generation.clone());
    let root_entropy = helios_kernel::seed_root_entropy(
        &cpu,
        platform.boot_entropy_seed,
        entropy_device.as_ref().map(|entropy| &entropy.device),
        machine_generation,
    );
    debug_state.install_root_entropy(root_entropy.clone());
    debug_state.record_boot_phase(helios_kernel::BootPhase::RootEntropySeeded, &cpu);
    // Settle the TPM-sealed machine seed early so `HibernateAuthKey` is
    // available for the early-boot resume probe below without settling twice.
    helios_kernel::settle_boot_signing_keys(&kernel, &debug_state);
    // Replace the bootstrap processor's early MTE tag-generator seed with
    // cryptographic output from the root DRBG, and draw an independent seed
    // for every secondary processor before any secondary starts.
    if memory_tagging.checking.is_some() {
        let mut seed_bytes = [0u8; 2];
        root_entropy.fill(&mut seed_bytes);
        tagging::seed_random_tag_generator(u16::from_le_bytes(seed_bytes));
        for (processor, slot) in platform_state.processors.iter() {
            if processor.id() != 0 {
                root_entropy.fill(&mut seed_bytes);
                slot.mte_seed
                    .store(u16::from_le_bytes(seed_bytes), Ordering::Release);
            }
        }
    }
    // Every function this processor ran up to here has returned, and the
    // one still live, this one, never does, so none holds a return address
    // that the enable would make unauthenticatable. The key is drawn here
    // because this is the earliest point the DRBG is seeded on every
    // supported configuration, and everything after it is signed.
    // SAFETY: `SCTLR_EL1.EnIA` is clear, no secondary has started, and
    // `root_entropy` is seeded.
    unsafe {
        cfi::install_bootstrap_key(&platform_state.instruction_key, &root_entropy);
    }
    // SAFETY: `SCTLR_EL1.EnIA` is clear, the bootstrap key is installed above,
    // no secondary has started, and `aarch64_kernel_main` is `-> !`.
    unsafe {
        cfi::enable_instruction_key_a(
            platform_state
                .control_flow_integrity
                .branch_targets_identified,
        );
    }
    if platform_state
        .control_flow_integrity
        .branch_targets_identified
    {
        vmm::guard_kernel_text(physical_memory_offset);
    }
    platform_state.user_isolation.enable_on_current_processor();
    #[cfg(feature = "native-users")]
    native::enable_user_cache_maintenance();
    // The calendar is read once, here, before any component can ask
    // what time it is. The processor's timer carries wall time forward
    // from that reading; only a machine restore re-reads it, which the
    // reactions task does with the same clock.
    let rtc = platform
        .rtc
        .map(|region| rtc::map(region, physical_memory_offset, &handoff));
    let wall_clock_seeded = match &rtc {
        Some(rtc) => {
            debug_state.seed_wall_clock(cpu.now().ticks(), rtc);
            true
        }
        None if let Some(sample) = DATE_AT_BOOT_REQUEST.response() => {
            // With UEFI the firmware owns the RTC. Limine samples it just
            // before entering the kernel; this is not a runtime RTC handle.
            let seconds =
                u64::try_from(sample.timestamp).expect("firmware RTC predates Unix epoch");
            debug_state.seed_wall_clock_at(
                boot_ticks,
                UnixSeconds::new(seconds),
                "limine-date-at-boot",
            );
            true
        }
        None => {
            tracing::warn!("no RTC or firmware calendar sample; the wall clock reads as uptime");
            false
        }
    };
    let gic = platform_state.install_gic(gic::Gic::new(
        &platform.gic,
        platform_state.processor_mpidrs(),
        platform_state.bootstrap_mpidr(),
        physical_memory_offset,
        &handoff,
    ));
    gic.attach_current_processor(platform_state.bootstrap_mpidr());
    #[cfg(feature = "hv")]
    if let Some(hypervisor) = hv::Hypervisor::discover(platform_state) {
        platform_state.hypervisor.call_once(|| hypervisor);
    }
    // The device path's platform surface comes up with the controller
    // and before any grant is published, which the registry enforces.
    device::install_hooks(gic);

    let mut hibernate_devices =
        hibernate::Aarch64HibernateDevices::new(cpu, debug_state.machine_generation_handle());
    hibernate_devices.iommu = confinement.as_ref().map(iommu::Confinement::device);
    let mut routes = DeviceInterruptRoutes::new();
    // Shared PCI INTx lines bind multiple virtio functions to the same
    // GICv3 SPI; track enabled SPIs so each is configured once before being
    // enabled in GICD_ICFGR/GICD_ISENABLER.
    let mut enabled_spis = alloc::vec::Vec::new();
    let bootstrap_mpidr = platform_state.bootstrap_mpidr();
    let mut enable_spi = |intid: IntId, trigger: arm_gic::Trigger| {
        if !enabled_spis.contains(&intid) {
            gic.enable_device_interrupt(intid, trigger, bootstrap_mpidr);
            enabled_spis.push(intid);
        }
    };
    enable_spi(
        platform.console.interrupt.intid(),
        platform.console.interrupt.trigger,
    );
    routes.set_debug_serial(
        platform.console.interrupt.intid(),
        DebugSerial::console().interrupt_handler::<DebugSerial>(),
    );
    let mut devices = PlatformDevices {
        cpu: &cpu,
        platform: &platform,
        pci: pci.as_ref(),
        pci_virtio: pci_virtio.as_ref(),
        arenas: &mut dma_arenas,
        confinement: confinement.as_mut(),
        physical_memory_offset,
        handoff: &handoff,
    };
    if let Some(host_fs) = host_fs::install(&mut devices, &debug_state) {
        hibernate_devices.host_fs = Some(host_fs.transport.clone());
        enable_spi(host_fs.interrupt, host_fs.trigger);
        routes.set_host_fs(host_fs.interrupt, host_fs.transport);
    }
    if let Some(network) = net::install(&mut devices, &kernel, &debug_state) {
        hibernate_devices.network = Some(network.device.device().clone());
        enable_spi(network.interrupt, network.trigger);
        routes.add_network(network.interrupt, network.device);
    }
    if let Some(console) = console::install(&mut devices) {
        hibernate_devices.console = Some(console);
    }
    if let Some(entropy) = entropy_device {
        hibernate_devices.entropy = Some(entropy.device.device().clone());
        entropy::install(&kernel, &entropy, root_entropy.clone());
        enable_spi(entropy.interrupt, entropy.trigger);
        routes.set_entropy(entropy.interrupt, entropy.device);
    }
    if let Some(balloon) = balloon::install(
        &mut devices,
        &kernel,
        debug_state.machine_generation_handle(),
    ) {
        hibernate_devices.balloon = Some(balloon.handler.device().clone());
        enable_spi(balloon.interrupt, balloon.trigger);
        debug_state.install_memory_balloon(balloon.handle);
        routes.set_balloon(balloon.interrupt, balloon.handler);
    }
    if let Some(vsock) = vsock::install(&mut devices, &kernel, &debug_state) {
        hibernate_devices.vsock = Some(vsock.device.device().clone());
        enable_spi(vsock.interrupt, vsock.trigger);
        routes.set_vsock(vsock.interrupt, vsock.device);
    }
    if let Some(display) = gpu::install(&mut devices, &kernel, &debug_state) {
        hibernate_devices.display = Some(display.device.device().clone());
        enable_spi(display.interrupt, display.trigger);
        routes.set_display(display.interrupt, display.device);
    }
    for device in input::install(&mut devices, &kernel, &debug_state) {
        hibernate_devices
            .inputs
            .push(device.device.device().clone());
        enable_spi(device.interrupt, device.trigger);
        routes.add_input(device.interrupt, device.device);
    }
    if let Some(sound) = snd::install(&mut devices, &kernel, &debug_state) {
        hibernate_devices.sound = Some(sound.device.device().clone());
        enable_spi(sound.interrupt, sound.trigger);
        routes.set_sound(sound.interrupt, sound.device);
    }
    let native_spaces = kernel.native_spaces();
    native_spaces.attach_page_cache(debug_state.root_namespace().page_cache().clone());
    let (swap_handle, swap_disk) = helios_kernel::install_swap::<_, block::SwapBackend>(
        kernel.spawner(),
        kernel.timer(),
        cpu,
        debug_state.uptime_clock(),
        debug_state.instance_registry(),
        native_spaces,
    );
    debug_state.install_swap(swap_handle);
    for block in block::install(
        &mut devices,
        &kernel,
        &debug_state,
        root_entropy.clone(),
        swap_disk,
    ) {
        hibernate_devices.blocks.push(block.device.device().clone());
        enable_spi(block.interrupt, block.trigger);
        routes.add_block(block.interrupt, block.device);
    }
    // Route any ACPI Generic Event Device SPI(s) while IRQs are still masked,
    // after installing the bootstrap processor's GED latch.
    let processor_hotplug =
        acpi_runtime.and_then(|acpi| hotplug::install(&cpu, acpi, &mut enable_spi));
    kernel.spawn_detached(helios_kernel::maintain_dma_arenas(
        dma_arenas,
        kernel.timer(),
    ));

    // Early-boot hibernate resume probe: runs with IRQs still masked, BEFORE
    // starting secondary processors, enabling swap/init, or unmasking IRQs.
    // If a valid authenticated hibernate image is present on the
    // `"helios-hibernate"` block device, this enters the restore trampoline
    // and never returns.
    hibernate::probe_and_resume_if_present(
        &cpu,
        &kernel,
        &debug_state,
        pool,
        &root_entropy,
        wall_clock_seeded,
        &mut hibernate_devices,
        physical_memory_offset,
        &[],
    );
    let hibernate_receiver = debug_state.install_hibernate_service();
    kernel.spawn_local_detached(hibernate::serve_hibernate_requests(
        cpu,
        kernel.hibernate_handle(),
        debug_state.clone(),
        pool,
        hibernate_devices,
        hibernate_receiver,
        DEBUG_SERIAL_WRITER,
    ));
    helios_kernel::install_generation_reactions(&kernel, debug_state.clone(), rtc);

    // Everything the kernel drives itself has claimed its interrupt by
    // now, so what the firmware described and nobody took is exactly
    // what a driver plugin may be handed.
    for (intid, route) in device::publish_grants(
        &platform,
        debug_state.device_grants(),
        platform_state.bootstrap_mpidr(),
    ) {
        routes.add_device(intid, route);
    }

    let runtime = current_processor_runtime();
    runtime.install_device_interrupts(routes);
    runtime.install_timer(kernel.timer());
    debug_state.record_boot_phase(helios_kernel::BootPhase::DevicesInstalled, &cpu);
    if let Some(program_service) = helios_kernel::install_component_host_program_service(
        &kernel,
        &cpu,
        &debug_state,
        read_debug_serial,
        DEBUG_SERIAL_WRITER,
    ) {
        runtime.install_program_service(program_service);
    }
    runtime.processor_barrier().join(current_processor());
    // SAFETY: this processor's CPU interface is initialised, its timer
    // and device routes are published, and every device SPI is routed
    // here, so an arriving interrupt now finds a handler.
    unsafe { unmask_irq() };
    if let Some(firmware) = processor_hotplug {
        kernel.spawn_processor_hotplug(firmware);
    }
    hand_over::verify_trap_hand_over(platform_state.bootstrap_mpidr());
    tagging::verify_on_current_processor(platform_state.bootstrap_mpidr());
    #[cfg(feature = "native-users")]
    native::verify_user_isolation(platform_state.user_isolation);

    for processor in helios_kernel::component_host_processors_to_start(
        cpu.processor_count(),
        cpu.bootstrap_processor(),
    ) {
        // A possible processor not enabled at boot stays offline until
        // firmware hot-adds it and `ProcessorControl::online` starts it.
        if platform_state.present_at_boot(processor) {
            cpu.start_processor(processor);
        }
    }
    // Each secondary read the key before it set `started`, and
    // `start_processor` returned only after that, so nothing reads it again.
    platform_state.instruction_key.wipe();
    #[cfg(helios_cfi_self_test)]
    // SAFETY: `EnIA` was set with the machine's key on this processor above.
    unsafe {
        cfi::self_test()
    };
    #[cfg(helios_bti_self_test)]
    // SAFETY: kernel text has `GP` set and `BT1` is enabled when `FEAT_BTI` is present.
    unsafe {
        cfi::bti_self_test()
    };
    #[cfg(helios_mte_self_test)]
    tagging::self_test();

    #[cfg(helios_hv_self_test)]
    kernel.spawn_local_detached(hv::self_test::run(cpu, kernel.processor_control()));

    helios_kernel::run_component_host_processor_forever(
        cpu,
        kernel,
        debug_state,
        read_debug_serial,
        DEBUG_SERIAL_WRITER,
    );
}

#[derive(Clone, Copy)]
pub struct Aarch64Cpu {
    state: &'static Aarch64PlatformState,
}

// SAFETY: `Aarch64Cpu` holds only `&'static Aarch64PlatformState`, whose
// fields are all `Send + Sync` (enforced by the compile-time assertion below).
// Explicit `Send`/`Sync` impls break the non-coinductive trait-solver cycle
// where `Aarch64PlatformState` embeds `RuntimeState<UserProgramService<Aarch64Cpu, ...>>`,
// whose `UnixSocketRegistry` requires `Net: SocketNetwork` -> `Aarch64Cpu: Cpu`
// -> `Aarch64Cpu: Send + Sync`.
unsafe impl Send for Aarch64Cpu {}
// SAFETY: See the `Send` impl and `assert_send_sync::<Aarch64PlatformState>()`
// compile-time check directly below.
unsafe impl Sync for Aarch64Cpu {}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Aarch64PlatformState>();
};

impl Aarch64Cpu {
    pub(crate) fn platform_state(&self) -> &'static Aarch64PlatformState {
        self.state
    }
}

/// The processor identity `hal` publishes as a linkage contract.
///
/// `tpidr_el1` carries this processor's bootstrapping identity from the boot
/// path onwards, and its runtime address once `activate_processor_runtime`
/// installs it, so this answers wherever the kernel runs, including paths
/// that hold no state before the heap exists.
#[unsafe(no_mangle)]
extern "Rust" fn helios_current_processor() -> ProcessorId {
    match installed_processor_runtime() {
        Some(runtime) => runtime.logical_id(),
        None => {
            let logical_id = read_processor_identity()
                .hardware_id()
                .expect("AArch64 processor identity without a runtime must carry a logical id");
            ProcessorId::new(
                u16::try_from(logical_id)
                    .expect("AArch64 bootstrapping logical id does not fit ProcessorId"),
            )
        }
    }
}

/// The GIC CPU interface's priority mask raised so that only the wake
/// SGI gets through, on the processor that took it, and put back to the
/// value it replaced when dropped. Every other interrupt stays pending in
/// the GIC meanwhile. The mask is the processor's own register, so the
/// value is not `Send`; it leaves PSTATE.I alone.
pub struct Aarch64WakeOnlyMask {
    previous: u8,
    _processor_local: core::marker::PhantomData<*mut ()>,
}

impl Drop for Aarch64WakeOnlyMask {
    fn drop(&mut self) {
        gic::restore_priority_mask(self.previous);
    }
}

impl Cpu for Aarch64Cpu {
    #[cfg(feature = "hv")]
    type Hypervisor = hv::Hypervisor;
    #[cfg(not(feature = "hv"))]
    type Hypervisor = core::convert::Infallible;
    #[cfg(feature = "native-users")]
    type Native = native::Aarch64Native;
    #[cfg(not(feature = "native-users"))]
    type Native = core::convert::Infallible;
    #[cfg(feature = "native-users")]
    fn native(&self) -> Result<&Self::Native, helios_hal::native::NativeUnavailable> {
        self.state.user_isolation.require()?;
        Ok(&native::Aarch64Native)
    }
    #[cfg(feature = "hv")]
    fn hv(&self) -> Option<&Self::Hypervisor> {
        self.state.hypervisor.get()
    }
    // `CNTV_CVAL_EL0` is this processor's one-shot comparator.
    const TIMER_INTERRUPT: TimerInterrupt = TimerInterrupt::Deadline;

    fn processor_count(&self) -> usize {
        self.state.processor_count()
    }

    fn bootstrap_processor(&self) -> ProcessorId {
        ProcessorId::new(0)
    }

    fn park_current(&self, masked: LocalInterruptsMasked) {
        let runtime = current_processor_runtime();
        assert!(
            read_daif() & DAIF_IRQ_MASKED != 0,
            "AArch64 park_current was entered with IRQ unmasked"
        );
        assert!(
            masked.was_enabled(),
            "AArch64 park_current was entered under an outer interrupt mask"
        );
        // The caller masked IRQ before its final ready-work re-test and
        // hands the guard here: no local interrupt handler can run between
        // the re-test and the halt. Any interrupt (device SPI, timer PPI,
        // wake SGI) raised after masking stays pending rather than being
        // taken and forgotten, and WFI completes on a pending interrupt even
        // while PSTATE.I masks it. Dropping `masked` afterwards unmasks IRQ
        // and delivers it. WFE is not an option here: under HVF it returns
        // immediately and the park becomes a spin that burns a whole host
        // core per processor.
        if !runtime.wake_pending.swap(false, Ordering::AcqRel) {
            // SAFETY: `wfi` has no operands and touches no memory.
            unsafe {
                asm!("wfi", options(nomem, nostack, preserves_flags));
            }
        }
        drop(masked);
    }

    type WakeOnlyMask = Aarch64WakeOnlyMask;

    fn mask_to_wake_only(&self) -> Aarch64WakeOnlyMask {
        Aarch64WakeOnlyMask {
            previous: gic::raise_priority_mask_to_wake_only(),
            _processor_local: core::marker::PhantomData,
        }
    }

    fn park_wake_only(&self, word: &AtomicU8, held: u8) {
        let runtime = current_processor_runtime();
        assert!(
            read_daif() & DAIF_IRQ_MASKED != 0,
            "AArch64 park_wake_only was entered with IRQ unmasked, before the priority mask \
             was in place"
        );
        // Only the wake SGI is more urgent than the mask, so every device
        // interrupt and the timer stay pending in the GIC while the
        // processor waits. WFI ends on a pending interrupt the CPU
        // interface signals even while PSTATE.I is set, and the word is
        // tested with IRQ masked first, so a wake raised after the test
        // completes the wait instead of being slept through.
        let mask = self.mask_to_wake_only();
        while word.load(Ordering::Acquire) == held {
            if !runtime.wake_pending.swap(false, Ordering::AcqRel) {
                // SAFETY: `wfi` has no operands and touches no memory.
                unsafe {
                    asm!("wfi", options(nomem, nostack, preserves_flags));
                }
            }
            // The wake SGI the wait ended on is still pending: taking it
            // acknowledges it, and the wait would otherwise end at once
            // forever. The mask above admits nothing else.
            take_pending_irq();
        }
        drop(mask);
        // The wake the loop took, or one that raced it, leaves its latch
        // set; `park_current` would take it as a wake for work it does
        // not have.
        runtime.wake_pending.store(false, Ordering::Release);
    }

    fn start_processor(&self, processor: ProcessorId) {
        self.state.start_processor(processor);
    }

    fn stop_current(&self) {
        let runtime = current_processor_runtime();
        let slot = self.state.processor_slot(runtime.logical_id());
        slot.power.stop(
            self.state.psci(),
            slot.mpidr,
            self.state.gic(),
            &runtime.wake_pending,
            self.state.user_isolation,
            runtime.processor_barrier(),
        );
    }

    fn restart_processor(&self, processor: ProcessorId) {
        let slot = self.state.processor_slot(processor);
        slot.power
            .restart(self.state.psci(), slot.mpidr, self.state.timebase);
    }

    fn wait_processor_stopped(&self, processor: ProcessorId) {
        let slot = self.state.processor_slot(processor);
        slot.power
            .wait_stopped(self.state.psci(), slot.mpidr, self.state.timebase);
    }

    fn restore_bsp_post_resume_state(&self) {
        self.state.user_isolation.enable_on_current_processor();
        #[cfg(feature = "native-users")]
        native::enable_user_cache_maintenance();
        enable_pmu_for_current_processor();
        self.state
            .gic()
            .reinitialize_after_resume(self.state.bootstrap_mpidr());
        // `FrozenMachine` still holds `Aarch64WakeOnlyMask`, so keep the GIC
        // CPU interface priority mask at wake-only until `FrozenMachine` thaws.
        let _ = gic::raise_priority_mask_to_wake_only();
        // The trampoline masked all exceptions. Restore IRQ delivery only
        // after the image's vectors and the wake-only GIC state are live.
        // SAFETY: the BSP has restored its vector base and interrupt routes.
        unsafe { unmask_irq() };
    }

    fn wake_processor(&self, processor: ProcessorId) {
        let slot = self.state.processor_slot(processor);
        // Publish before signalling: `park_current` runs under masked
        // interrupts, so a target that is on its way into `wfi` either
        // sees this store or takes the pending SGI.
        slot.runtime.wake_pending.store(true, Ordering::Release);
        gic::send_wake(slot.mpidr);
    }

    fn now(&self) -> Instant {
        let offset = self.state.timebase_offset.load(Ordering::Acquire);
        Instant::new(read_counter().saturating_add(offset))
    }

    fn continue_timebase(&self, floor: Instant) {
        let raw = read_counter();
        let new_offset = floor.ticks().saturating_add(1).saturating_sub(raw);
        self.state
            .timebase_offset
            .store(new_offset, Ordering::Release);
    }

    fn timebase(&self) -> Timebase {
        self.state.timebase
    }

    fn hardware_perf_counters(&self) -> HardwarePerfCounters {
        HardwarePerfCounters {
            reference_cycles: Some(read_counter()),
            cpu_cycles: aarch64_pmu_supported().then(read_cycle_counter),
            instructions_retired: None,
        }
    }

    fn set_deadline(&self, deadline: Instant) {
        let offset = self.state.timebase_offset.load(Ordering::Acquire);
        let raw_deadline = deadline.ticks().saturating_sub(offset);
        // SAFETY: writing `CNTV_CVAL_EL0` programs only this processor's
        // virtual timer comparator.
        unsafe {
            asm!("msr cntv_cval_el0, {deadline}", deadline = in(reg) raw_deadline, options(nomem, nostack, preserves_flags));
        }
        // SAFETY: writing `1` to `CNTV_CTL_EL0` enables and unmasks this
        // processor's virtual timer.
        unsafe {
            asm!("msr cntv_ctl_el0, {ctl}", ctl = in(reg) 1_u64, options(nomem, nostack, preserves_flags));
        }
    }

    fn publish_executable(&self, ptr: *const u8, len: usize) {
        if len == 0 {
            return;
        }
        make_instructions_coherent(ptr, len);
        helios_kernel::runtime_memory::publish_code_memory(ptr, len);
    }

    fn unpublish_executable(&self, ptr: *const u8, len: usize) {
        helios_kernel::runtime_memory::unpublish_code_memory(ptr, len);
    }

    fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
        Some(detect_aarch64_native_feature)
    }

    fn has_lazy_commit_virtual_memory(&self) -> bool {
        true
    }

    /// Every processor signs and authenticates its return addresses (a
    /// processor without FEAT_PAuth does not boot) and guards executable
    /// pages with BTI wherever the hardware implements FEAT_BTI (`cfi`).
    fn control_flow_integrity(&self) -> ControlFlowIntegrity {
        self.state.control_flow_integrity
    }

    fn memory_tagging(&self) -> MemoryTagging {
        self.state.memory_tagging
    }

    fn snapshot_tag_reader(&self) -> Option<helios_hal::tagging::SnapshotTagReader> {
        self.state
            .memory_tagging
            .checking
            .map(|_| tagging::read_frame_tags as _)
    }

    unsafe fn zero_memory(&self, ptr: NonNull<u8>, size: usize) {
        // SAFETY: caller has guaranteed the buffer is writable; the
        // helper uses `dc zva` for cache-line aligned blocks and
        // `write_bytes` for the unaligned remainder.
        unsafe {
            aarch64_zero_memory(ptr.as_ptr(), size);
        }
    }

    /// The processor's own entropy source. The seed firmware leaves in
    /// the device tree is a separate source that the kernel mixes into
    /// its root DRBG; it is deliberately not laundered through here,
    /// which would make one a fallback for the other.
    fn fill_entropy(&self, buffer: &mut [u8]) -> Result<EntropyQuality, EntropyUnavailable> {
        fill_with_rndr(buffer)?;
        Ok(EntropyQuality::Cryptographic)
    }

    fn capture_bsp_state<T, F>(
        &self,
        on_captured: F,
    ) -> Result<SnapshotPoint<T>, SnapshotUnsupported>
    where
        F: FnOnce(BspSnapshotContext) -> T,
    {
        let (mte_enabled, gcr_el1, rgsr_el1) = tagging::save_registers();
        let mut raw = Aarch64SnapshotContext {
            tpidr_el1: read_aarch64_sysreg!("tpidr_el1"),
            sp_el0: read_aarch64_sysreg!("sp_el0"),
            ttbr0_el1: read_aarch64_sysreg!("ttbr0_el1"),
            ttbr1_el1: read_aarch64_sysreg!("ttbr1_el1"),
            mair_el1: read_aarch64_sysreg!("mair_el1"),
            tcr_el1: read_aarch64_sysreg!("tcr_el1"),
            sctlr_el1: read_aarch64_sysreg!("sctlr_el1"),
            vbar_el1: read_aarch64_sysreg!("vbar_el1"),
            cpacr_el1: read_aarch64_sysreg!("cpacr_el1"),
            daif: read_daif(),
            apia_lo: arm_sysregs::el1::accessors::read_apiakeylo_el1().bits(),
            apia_hi: arm_sysregs::el1::accessors::read_apiakeyhi_el1().bits(),
            mte_enabled: u64::from(mte_enabled),
            gcr_el1,
            rgsr_el1,
            ..Aarch64SnapshotContext::default()
        };
        let mut slot = BspSuspendSlot::new(on_captured);

        // SAFETY: `&raw mut raw` is a valid, aligned `Aarch64SnapshotContext`
        // matching the field offsets pinned for
        // `__helios_aarch64_capture_and_suspend`, and `&raw mut slot` stays
        // live on this frame across the callback.
        let result = unsafe {
            __helios_aarch64_capture_and_suspend(
                &raw mut raw,
                aarch64_suspend_trampoline::<F, T>,
                (&raw mut slot).cast(),
            )
        };
        if result.status == 0 {
            Ok(SnapshotPoint::Captured(slot.take_output()))
        } else {
            let handoff_virt = (result.handoff_phys as usize)
                .checked_add(self.state.physical_memory_offset)
                .expect("AArch64 hibernate resume handoff overflows HHDM");
            // SAFETY: the restore trampoline wrote a valid `ResumeHandoffWire`
            // at `result.handoff_phys` on the safe trampoline page mapped via HHDM.
            let wire = unsafe {
                core::ptr::read(core::ptr::with_exposed_provenance::<ResumeHandoffWire>(
                    handoff_virt,
                ))
            };
            // Wipe the handoff copy (which contains fresh boot entropy) once consumed.
            // SAFETY: `handoff_virt` is exclusively owned by this resuming BSP.
            unsafe {
                core::ptr::write_volatile(
                    core::ptr::with_exposed_provenance_mut::<ResumeHandoffWire>(handoff_virt),
                    ResumeHandoffWire::default(),
                );
            }
            let mut handoff = ResumeHandoff::from_wire(wire);
            // Boot 2 sampled the unadjusted counter. It kept running during
            // the displaced-page copy; the image's old timebase offset does
            // not belong to Boot 2 and has not yet been reestablished.
            if let Some(wall) = &mut handoff.rtc_unix_nanos {
                let elapsed = read_counter() - handoff.boot_monotonic_ticks;
                *wall += self.timebase().ticks_to_nanos(elapsed);
            }
            Ok(SnapshotPoint::Resumed(handoff))
        }
    }

    fn shutdown(&self) -> ! {
        let psci = self.state.psci_optional().unwrap_or_else(|| {
            panic!(
                "AArch64 shutdown failed: the platform describes no PSCI service \
                 (checked device tree /psci node method and ACPI FADT ARM_BOOT_ARCH PSCI_COMPLIANT)"
            )
        });
        console::deactivate();
        mask_irq();
        psci.system_off()
    }

    fn reboot(&self) -> ! {
        let psci = self.state.psci_optional().unwrap_or_else(|| {
            panic!(
                "AArch64 reboot failed: the platform describes no PSCI service \
                 (checked device tree /psci node method and ACPI FADT ARM_BOOT_ARCH PSCI_COMPLIANT)"
            )
        });
        console::deactivate();
        mask_irq();
        psci.system_reset()
    }
}

impl ProcessorRuntime {
    fn logical_id(&self) -> ProcessorId {
        ProcessorId::new(self.logical_id)
    }

    fn install_timer(&self, timer: Timer<Aarch64Cpu>) {
        assert!(
            self.timer.get().is_none(),
            "AArch64 processor timer was installed more than once"
        );
        self.timer.call_once(|| timer);
    }

    fn install_program_service(&self, program_service: debug_state::ProgramService) {
        assert!(
            self.program_service.get().is_none(),
            "AArch64 program service was installed more than once"
        );
        self.program_service.call_once(|| program_service);
    }

    fn install_device_interrupts(&self, routes: DeviceInterruptRoutes) {
        assert!(
            self.device_interrupts.get().is_none(),
            "AArch64 device interrupt routes were installed more than once"
        );
        self.device_interrupts.call_once(|| routes);
    }
}

fn activate_processor_runtime(runtime: &'static ProcessorRuntime) {
    let exception_stack_top = runtime.exception_stack.range().end;
    write_processor_identity(ProcessorIdentity::installed(runtime));
    // The kernel never leaves EL1 and always runs on SP_EL1, so
    // SP_EL0 is free to hold the stack the IRQ entry switches to.
    // SAFETY: `exception_stack_top` is the 16-byte aligned top of this
    // processor's static `ExceptionStack` and EL1 is running on `SP_EL1`.
    unsafe {
        asm!("msr sp_el0, {top}", top = in(reg) exception_stack_top, options(nomem, nostack, preserves_flags));
    }
    cache_dc_zva_block_bytes(runtime);
    runtime.started.store(true, Ordering::Release);
}

/// Reads `DCZID_EL0` once for this PE and stores the byte block size
/// for `DC ZVA` in `runtime.dc_zva_block_bytes`. A zero value means
/// the architecture prohibits DC ZVA on this PE (`DCZID_EL0.DZP == 1`)
/// and callers must fall through to a generic memset.
fn cache_dc_zva_block_bytes(runtime: &ProcessorRuntime) {
    let dczid: u64;
    // SAFETY: reading `DCZID_EL0` at EL1 has no side effects.
    unsafe {
        asm!(
            "mrs {v}, dczid_el0",
            v = out(reg) dczid,
            options(nomem, nostack, preserves_flags),
        );
    }
    let dzp_prohibited = (dczid >> 4) & 1 != 0;
    let block_bytes = if dzp_prohibited {
        0
    } else {
        let bs = (dczid & 0xf) as u32;
        4u32 << bs
    };
    runtime
        .dc_zva_block_bytes
        .store(block_bytes, Ordering::Relaxed);
}

/// Zero `size` bytes starting at `ptr` using `DC ZVA` for the
/// largest aligned middle region. The unaligned head and tail use a
/// scalar `write_bytes` that the compiler lowers to `stp`/`str`
/// pairs.
///
/// # Safety
///
/// `ptr` must point to `size` writable bytes that no other thread
/// observes for the duration of the call. `block_bytes` must be the
/// active processor's `DCZID_EL0` block size in bytes and a power of
/// two.
unsafe fn dc_zva_zero(mut ptr: *mut u8, mut size: usize, block_bytes: usize) {
    debug_assert!(block_bytes.is_power_of_two());
    let block_mask = block_bytes - 1;
    let misalignment = (ptr as usize) & block_mask;
    if misalignment != 0 {
        let prefix = (block_bytes - misalignment).min(size);
        // SAFETY: caller guarantees `ptr..ptr + size` is writable and unshared,
        // and `prefix <= size`.
        unsafe {
            core::ptr::write_bytes(ptr, 0, prefix);
        }
        // SAFETY: `prefix <= size`, so `ptr.add(prefix)` stays within the
        // caller-guaranteed allocation.
        ptr = unsafe { ptr.add(prefix) };
        size -= prefix;
    }
    while size >= block_bytes {
        // SAFETY: `ptr` is aligned to `block_bytes` (the PE's `DCZID_EL0`
        // block size) and at least `block_bytes` writable bytes remain.
        unsafe {
            asm!("dc zva, {p}", p = in(reg) ptr, options(nostack, preserves_flags));
        }
        // SAFETY: `block_bytes <= size`, so `ptr.add(block_bytes)` stays
        // within the caller-guaranteed allocation.
        ptr = unsafe { ptr.add(block_bytes) };
        size -= block_bytes;
    }
    if size > 0 {
        // SAFETY: `ptr` points to the remaining `size` writable, unshared bytes.
        unsafe {
            core::ptr::write_bytes(ptr, 0, size);
        }
    }
}

/// Aarch64-specific zero-fill that consults the per-PE
/// `dc_zva_block_bytes` cache and falls back to generic memset when
/// DC ZVA is not available on the current PE.
///
/// # Safety
///
/// `ptr` must point to `size` writable bytes; the active processor
/// must have completed `activate_processor_runtime` so the cached
/// block size is published.
pub(crate) unsafe fn aarch64_zero_memory(ptr: *mut u8, size: usize) {
    let runtime = current_processor_runtime();
    let block_bytes = runtime.dc_zva_block_bytes.load(Ordering::Relaxed) as usize;
    if block_bytes == 0 {
        // SAFETY: caller guarantees `ptr` points to `size` writable bytes.
        unsafe {
            core::ptr::write_bytes(ptr, 0, size);
        }
        return;
    }
    // SAFETY: caller guarantees `ptr` points to `size` writable bytes and
    // `block_bytes` is the nonzero power-of-two `DCZID_EL0` block size
    // published by `activate_processor_runtime`.
    unsafe {
        dc_zva_zero(ptr, size, block_bytes);
    }
}

/// Entry point Limine jumps to on a secondary processor.
///
/// Limine hands the processor over running on `SP_EL0`, while `_start`
/// put the bootstrap processor on `SP_EL1`. The kernel needs one stack
/// selection on every processor: exception entry always switches to
/// `SP_EL1`, and the IRQ path claims `SP_EL0` for its own stack, which
/// is `UNDEFINED` to access at EL1 while it is the selected one. Move
/// Limine's stack under `SP_EL1` and select it before any Rust code
/// runs.
#[unsafe(naked)]
unsafe extern "C" fn aarch64_secondary_entry(mp_info: &MpInfo) -> ! {
    core::arch::naked_asm!(
        // Limine enters secondaries through an indirect branch after the
        // bootstrap processor has marked kernel text guarded (`GP=1`).
        "hint #38",
        // Clear any stale firmware value before `install_exception_vectors`
        // checks whether this PE has installed a runtime yet.
        "msr tpidr_el1, xzr",
        "mov x9, sp",
        "msr spsel, #1",
        "mov sp, x9",
        "b {main}",
        main = sym aarch64_secondary_main,
    )
}

/// Entry point a hot-added secondary enters after `__helios_aarch64_cpu_resume`
/// establishes the kernel translation regime and restores `x19 = state_ptr`,
/// `x20 = mpidr`, and `sp = stack_top`.
#[unsafe(naked)]
unsafe extern "C" fn aarch64_hotplug_secondary_entry() -> ! {
    core::arch::naked_asm!(
        "hint #34",
        "mov x0, x19",
        "mov x1, x20",
        "mov x29, xzr",
        "b {main}",
        main = sym aarch64_secondary_main_inner,
    )
}

unsafe extern "C" fn aarch64_secondary_main(mp_info: &MpInfo) -> ! {
    let state = mp_info.extra_argument() as *const Aarch64PlatformState;
    // SAFETY: `start_processor` passed `&'static Aarch64PlatformState` in
    // `mp_info.extra_argument()` and this CPU's hardware MPIDR in `mp_info.mpidr`.
    unsafe { aarch64_secondary_main_inner(state, mp_info.mpidr) }
}

unsafe extern "C" fn aarch64_secondary_main_inner(
    state: *const Aarch64PlatformState,
    mpidr: u64,
) -> ! {
    prepare_current_processor();
    assert!(
        !state.is_null(),
        "AArch64 secondary processor started without a platform state pointer"
    );
    // SAFETY: `start_processor` passed `self as *const _ as u64` for the
    // `&'static Aarch64PlatformState` that outlives every secondary processor.
    let state = unsafe { &*state };
    let slot = state.processor_slot_by_mpidr(mpidr);
    // Seed `tpidr_el1` with this secondary's logical id before anything can
    // allocate or ask `helios_current_processor`, and before `started` is
    // published by `activate_processor_runtime`.
    write_processor_identity(ProcessorIdentity::bootstrapping(usize::from(
        slot.runtime.logical_id,
    )));
    assert_eq!(
        current_processor(),
        slot.runtime.logical_id(),
        "AArch64 secondary processor identity must be seeded before its first allocation"
    );
    // Guest code is compiled once for the ISA level the bootstrap processor
    // satisfies and runs on any processor, so every processor must answer
    // every level feature the same way.
    let isa_answers = probe_isa_answers();
    assert_eq!(
        isa_answers, state.isa_answers,
        "AArch64 processor with MPIDR {mpidr:#x} answers the ISA level features differently from \
         the bootstrap processor; Helios requires every processor to offer the same features",
    );
    // Enable memory tagging before `cfi::enable_instruction_key_a` so `TBI1`
    // is already set before any return address on this processor is signed.
    // SAFETY: `prepare_current_processor` ran `install_memory_attributes` and
    // `SCTLR_EL1.EnIA` is still clear on this processor.
    unsafe {
        tagging::enable_on_secondary(
            state.memory_tagging,
            slot.mte_seed.load(Ordering::Acquire),
            mpidr,
        );
    }
    // Everything this processor ran up to here has returned, and the one
    // function still live, this one, never does. The key is installed
    // before `started` is set, so `start_processor` returns for this
    // processor only after its enable, and the bootstrap processor wipes the
    // shared key only after every secondary has read it.
    // SAFETY: `SCTLR_EL1.EnIA` is clear on this processor and the bootstrap
    // processor published the shared key before it started this one.
    unsafe {
        cfi::install_secondary_key(state.control_flow_integrity, &state.instruction_key, mpidr);
    }
    // SAFETY: `SCTLR_EL1.EnIA` is clear, the instruction key is installed
    // above, and `aarch64_secondary_main_inner` is `-> !`.
    unsafe {
        cfi::enable_instruction_key_a(state.control_flow_integrity.branch_targets_identified);
    }
    state.user_isolation.enable_on_current_processor();
    #[cfg(feature = "native-users")]
    native::enable_user_cache_maintenance();
    activate_processor_runtime(&slot.runtime);
    state.gic().attach_current_processor(mpidr);

    let cpu = Aarch64Cpu { state };
    let debug_state = state.debug_state();
    let console = helios_kernel::RecordingConsole::new(
        debug_state.clone(),
        read_counter,
        Some(DEBUG_SERIAL_WRITER),
    );
    let kernel = helios_kernel::init(
        Platform::new(console, cpu)
            .with_timer_frequency_hz(cpu.timebase().frequency())
            .with_dma_model(DmaModel::Translated)
            .with_devices(DeviceInventory::new().with_debug_serial()),
        state.executor_group(),
    );
    let runtime = current_processor_runtime();
    runtime.install_timer(kernel.timer());
    // Every processor's timer preempts the guest running on it, so every
    // processor holds the service the bootstrap processor installed
    // before it started this one.
    let program_service = debug_state.program_service().unwrap_or_else(|| {
        panic!("AArch64 secondary processor started before program service installation")
    });
    runtime.install_program_service(program_service);
    runtime.processor_barrier().join(current_processor());
    // SAFETY: this processor's CPU interface is initialised and its
    // timer is published; device interrupts are routed to the
    // bootstrap processor, so only private interrupts arrive here.
    unsafe { unmask_irq() };
    hand_over::verify_trap_hand_over(mpidr);
    tagging::verify_on_current_processor(mpidr);
    #[cfg(feature = "native-users")]
    native::verify_user_isolation(state.user_isolation);
    #[cfg(helios_hv_self_test)]
    if helios_hal::cpu::current_processor() == ProcessorId::new(1) {
        kernel.spawn_local_detached(state.hv_test.serve());
    }
    helios_kernel::run_component_host_processor_forever(
        cpu,
        kernel,
        debug_state,
        read_debug_serial,
        DEBUG_SERIAL_WRITER,
    );
}

fn prepare_current_processor() {
    // SAFETY: setting all DAIF bits masks debug, SError, IRQ, and FIQ
    // exceptions on this secondary processor during early bring-up.
    unsafe {
        asm!(
            "msr daifset, #0xf",
            options(nomem, nostack, preserves_flags)
        );
    }
    let cpacr: u64;
    // SAFETY: reading `CPACR_EL1` at EL1 has no side effects.
    unsafe {
        asm!("mrs {cpacr}, cpacr_el1", cpacr = out(reg) cpacr, options(nomem, nostack, preserves_flags));
    }
    let cpacr = cpacr | (0x3 << 20);
    // SAFETY: setting `CPACR_EL1.FPEN` (`0b11 << 20`) enables EL0/EL1 FP/SIMD
    // access before any code or exception frame touches `q` registers.
    unsafe {
        asm!("msr cpacr_el1, {cpacr}", cpacr = in(reg) cpacr, options(nomem, nostack, preserves_flags));
    }
    // SAFETY: `isb` synchronizes the `CPACR_EL1` write before any FP/SIMD
    // instruction executes.
    unsafe {
        asm!("isb", options(nostack, preserves_flags));
    }
    install_memory_attributes();
    enable_pmu_for_current_processor();
    install_exception_vectors();
}

fn install_exception_vectors() {
    // Both exception entries switch to SP_EL0, so it has to hold a
    // usable stack from the moment the vectors are live. Until this
    // processor's runtime is activated that is the boot exception
    // stack; `activate_processor_runtime` then swaps in the
    // per-processor one. A processor that faults before activation is
    // on a fatal path anyway, and sharing one stack there is what the
    // previous entry did too.
    if installed_processor_runtime().is_none() {
        let boot_stack_top = &raw const __helios_aarch64_boot_exception_stack_top as usize;
        // SAFETY: `boot_stack_top` is the 16-byte aligned top of the static
        // boot exception stack, and EL1 runs on `SP_EL1`.
        unsafe {
            asm!("msr sp_el0, {top}", top = in(reg) boot_stack_top, options(nomem, nostack, preserves_flags));
        }
    }
    let vectors = &raw const __helios_aarch64_exception_vectors as usize;
    // SAFETY: `__helios_aarch64_exception_vectors` is the aligned EL1 vector
    // table defined in `entry.S` and `SP_EL0` holds a valid stack.
    unsafe {
        asm!("msr vbar_el1, {vectors}", vectors = in(reg) vectors, options(nomem, nostack, preserves_flags));
    }
    // SAFETY: `isb` ensures subsequent instructions observe the new `VBAR_EL1`.
    unsafe {
        asm!("isb", options(nostack, preserves_flags));
    }
}

/// Instruction- and data-abort fault status codes for a translation fault at
/// levels 0 through 3 (ARMv8-A DDI 0487, ESR_EL1 ISS DFSC/IFSC).
const TRANSLATION_FAULT_STATUS: core::ops::RangeInclusive<usize> = 0b000100..=0b000111;
/// Instruction- and data-abort fault status codes for an access-flag
/// fault at translation levels 1 through 3.
const ACCESS_FLAG_FAULT_STATUS: core::ops::RangeInclusive<usize> = 0b001001..=0b001011;
/// Data-abort fault status codes for a permission fault at levels 0 through 3
/// (ARMv8-A DDI 0487, ESR_EL1 ISS DFSC).
const PERMISSION_FAULT_STATUS: core::ops::RangeInclusive<usize> = 0b001100..=0b001111;
/// ESR_EL1 ISS bit 6 (WnR): set on a data abort caused by a write.
const ESR_DATA_ABORT_WNR: usize = 1 << 6;

#[unsafe(no_mangle)]
extern "C" fn aarch64_handle_sync_exception(
    esr_el1: usize,
    far_el1: usize,
    frame: *mut SyncTrapFrame,
) {
    let exception_class = (esr_el1 >> 26) & 0x3f;
    // A tag check fault is decided before every other path: it is never
    // offered to the access-flag, stack-commit, swap or runtime paths, so it
    // cannot be taken for a guest trap or a swap-in. A guest reaches its
    // memory through untagged pointers, so one is a kernel or runtime defect.
    if tagging::is_tag_check_fault(esr_el1) {
        if let Some(runtime) = installed_processor_runtime() {
            // SAFETY: `is_tag_check_fault` holds, so FEAT_MTE2 is active and
            // `far_el1` names a tag-capable granule.
            let claimed = unsafe { runtime.tag_check_probe.claim(esr_el1, far_el1) };
            if claimed {
                // SAFETY: the entry wrote a complete frame at `frame`, and nothing
                // else touches it while this handler runs.
                let frame = unsafe { &mut *frame };
                frame.elr = frame.x[30];
                return;
            }
        }
        // SAFETY: the entry wrote a complete frame at `frame`, and nothing
        // else touches it while this handler runs.
        let elr = unsafe { (*frame).elr };
        // SAFETY: a processor that took a tag check fault implements FEAT_MTE2,
        // and a tag mismatch is only raised on a tag-capable mapping.
        unsafe { tagging::report_tag_check_fault(esr_el1, far_el1, elr) }
    }
    // A failed return-address authentication is never the runtime's: a
    // guest cannot form a native return address, so it is a corrupted host
    // stack or a compiler bug. It is refused before anything below can
    // claim the fault as a page fault.
    // SAFETY: the entry wrote a complete frame at `frame`, and nothing else
    // touches it while this handler runs.
    cfi::refuse_authentication_failure(esr_el1, far_el1, unsafe { (*frame).elr });
    // The isolation check reaches each user page through a branch with
    // link, so the refused access resumes its caller as a return would.
    #[cfg(feature = "native-users")]
    if let Some(runtime) = installed_processor_runtime()
        && runtime.isolation_probe.claim(esr_el1, far_el1)
    {
        // SAFETY: the entry wrote a complete frame at `frame`, and nothing
        // else touches it while this handler runs; its x30 is the return
        // address of the check's branch.
        let frame = unsafe { &mut *frame };
        frame.elr = frame.x[30];
        // The PXN check faulted on the target of `blr x0` before any
        // instruction ran there, capturing BTYPE = 0b10 in SPSR_EL1.
        // Returning to `x30` simulates a `ret`, which clears BTYPE so the
        // instruction after `blr` need not be a BTI landing pad.
        frame.spsr &= !SPSR_BTYPE_MASK;
        return;
    }
    let (cause, faulting_address) = match exception_class {
        0b100000 | 0b100001 => (KernelExceptionCause::InstructionFault, Some(far_el1)),
        // With top-byte-ignore a data abort's FAR carries the pointer's
        // logical tag; every consumer below wants the address the
        // processor translated. `far_el1` stays raw for the fatal report.
        0b100100 | 0b100101 => {
            let tcr_el1: u64;
            // SAFETY: reading TCR_EL1 has no side effect at EL1.
            unsafe {
                asm!("mrs {tcr}, tcr_el1", tcr = out(reg) tcr_el1, options(nomem, nostack, preserves_flags));
            }
            (
                KernelExceptionCause::DataFault,
                Some(tagging::translated_address(far_el1, tcr_el1)),
            )
        }
        0b111100 => (KernelExceptionCause::Breakpoint, None),
        0b001110 => (KernelExceptionCause::IllegalInstruction, None),
        _ => (KernelExceptionCause::IllegalInstruction, None),
    };
    // The trap hand-over self-check's second trap is resolved in place.
    if cause == KernelExceptionCause::Breakpoint
        && let Some(runtime) = installed_processor_runtime()
    {
        // SAFETY: the entry wrote a complete frame at `frame`, and nothing
        // else touches it while this handler runs.
        let frame_ref = unsafe { &mut *frame };
        if runtime.hand_over_probe.resolve_returning_trap(frame_ref) {
            return;
        }
    }

    let mut stack_fault = helios_kernel::StackFault::Elsewhere;
    if let Some(faulting_address) = faulting_address {
        // The swap policy's aging pass clears access flags to measure
        // which pages are still being used. This machine may not set
        // them again in hardware, so the fault is how a page reports
        // that it was touched: set the bit and retry the instruction.
        if ACCESS_FLAG_FAULT_STATUS.contains(&(esr_el1 & 0x3f))
            && vmm::resolve_access_flag_fault(faulting_address)
        {
            return;
        }
        if TRANSLATION_FAULT_STATUS.contains(&(esr_el1 & 0x3f)) {
            let is_exec = cause == KernelExceptionCause::InstructionFault;
            let is_write =
                cause == KernelExceptionCause::DataFault && esr_el1 & ESR_DATA_ABORT_WNR != 0;
            if matches!(
                vmm::resolve_demand_zero_fault(faulting_address, is_write, is_exec),
                Ok(true)
            ) {
                return;
            }
        }
        if cause == KernelExceptionCause::DataFault
            && PERMISSION_FAULT_STATUS.contains(&(esr_el1 & 0x3f))
            && esr_el1 & ESR_DATA_ABORT_WNR != 0
        {
            match vmm::classify_write_fault(faulting_address) {
                helios_kernel::WriteFaultAction::StaleTlb => {
                    vmm::invalidate_local_page(faulting_address);
                    return;
                }
                helios_kernel::WriteFaultAction::CopyOnWrite => {
                    // SAFETY: `frame` is the complete frame the entry above
                    // wrote, and `enter_fault_trampoline` copies it onto the
                    // faulting stack and rewrites it to run `cow_fault_trampoline`.
                    unsafe {
                        enter_fault_trampoline(frame, faulting_address, cow_fault_trampoline);
                    }
                    return;
                }
                helios_kernel::WriteFaultAction::Unhandled => {}
            }
        }
        match helios_kernel::classify_user_page_fault(helios_hal::vmm::VirtAddr::new(
            faulting_address,
        )) {
            // A swapped-out page is ours to resolve, and resolving it
            // means waiting for the swap device. Redirect the faulting
            // context onto a kernel trampoline running on its own stack,
            // which can block the fiber the way a host call does.
            helios_kernel::UserPageFault::Swapped => {
                // SAFETY: `frame` is the frame the entry above wrote, and
                // `enter_fault_trampoline` only rewrites fields in it.
                unsafe {
                    enter_fault_trampoline(frame, faulting_address, swap_fault_trampoline);
                }
                return;
            }
            // Everything else — guard pages included — still belongs to
            // the runtime, except a translation fault whose leaf became valid
            // on another processor (`put_back_page` or `swap_in_page`) before
            // the swap-token check above.
            helios_kernel::UserPageFault::Unclaimed(fault) => {
                if TRANSLATION_FAULT_STATUS.contains(&(esr_el1 & 0x3f))
                    && vmm::is_page_present(faulting_address)
                {
                    vmm::invalidate_local_page(faulting_address);
                    return;
                }
                stack_fault = fault;
            }
        }
    }

    // SAFETY: the entry wrote a complete frame at this address, and
    // nothing else touches it while this handler runs.
    let saved = unsafe { &*frame };
    let elr_el1 = saved.elr as usize;
    let exception = KernelException {
        cause,
        instruction_pointer: elr_el1,
        frame_pointer: saved.x[29] as usize,
        faulting_address,
    };
    // Everything else goes to the runtime from the hand-over stack and
    // never comes back; only an exception that must not leave the
    // exception stack is reported here.
    let refusal = hand_over::hand_over_trap(
        hand_over::TrapHandOver::new(exception, esr_el1, far_el1, stack_fault, saved),
        saved.spsr,
    );
    panic!(
        "unhandled AArch64 synchronous exception ec={exception_class:#x} esr={esr_el1:#x} \
         elr={elr_el1:#x} far={far_el1:#x}{stack_fault}; not handed to the runtime because \
         {refusal}"
    )
}

/// Rewrites a saved context so the exception epilogue returns into
/// [`swap_fault_trampoline`] on the faulting stack instead of retrying
/// the faulting instruction.
///
/// A copy of the context goes one frame below the interrupted SP —
/// AAPCS64 has no red zone, so that space is free — and the trampoline
/// gets its address. `SPSR` is left alone, so the trampoline runs with
/// the interrupt mask the faulting context had.
///
/// # Safety
///
/// `frame` must be the frame the synchronous-exception entry wrote, and
/// the SP it recorded must be a live stack with a frame's worth of room
/// below it.
unsafe fn enter_fault_trampoline(
    frame: *mut SyncTrapFrame,
    faulting_address: usize,
    trampoline: extern "C" fn(*mut SyncTrapFrame, usize) -> !,
) {
    // SAFETY: caller guarantees `frame` is the complete frame written by the
    // synchronous-exception entry and exclusively accessible here.
    let frame_ref = unsafe { &mut *frame };
    let interrupted_sp = frame_ref.sp as usize;
    assert!(
        interrupted_sp.is_multiple_of(16),
        "AArch64 fault took a context whose SP {interrupted_sp:#x} is not 16-byte aligned"
    );
    let landing = interrupted_sp - SYNC_FRAME_BYTES;
    // SAFETY: caller guarantees the interrupted stack has at least
    // `SYNC_FRAME_BYTES` of live space below `interrupted_sp`, which is
    // disjoint from `frame` on the exception stack.
    unsafe {
        core::ptr::copy_nonoverlapping(
            core::ptr::from_ref(frame_ref),
            landing as *mut SyncTrapFrame,
            1,
        );
    }
    frame_ref.x[0] = landing as u64;
    frame_ref.x[1] = faulting_address as u64;
    frame_ref.elr = trampoline as *const () as usize as u64;
    // The interrupted frame copied to `landing` preserves the original
    // BTYPE for `__helios_aarch64_swap_fault_resume`; clear it for the
    // `eret` into the trampoline itself.
    frame_ref.spsr &= !SPSR_BTYPE_MASK;
    frame_ref.sp = landing as u64;
}

/// Resolves a copy-on-write write fault from the faulting context's own stack.
extern "C" fn cow_fault_trampoline(frame: *mut SyncTrapFrame, faulting_address: usize) -> ! {
    match vmm::resolve_cow_fault(faulting_address) {
        Ok(true) => {
            // SAFETY: `frame` is the copy `enter_fault_trampoline` put one
            // frame below this stack's interrupted SP, and this code is
            // running on that stack.
            unsafe { __helios_aarch64_swap_fault_resume(frame) }
        }
        Ok(false) | Err(_) => {
            // SAFETY: the frame is intact; only its saved registers are read.
            let saved = unsafe { &*frame };
            let exception = KernelException {
                cause: KernelExceptionCause::DataFault,
                instruction_pointer: saved.elr as usize,
                frame_pointer: saved.x[29] as usize,
                faulting_address: Some(faulting_address),
            };
            let _ = helios_kernel::dispatch_native_trap(exception);
            panic!(
                "unresolvable AArch64 copy-on-write fault at {faulting_address:#x} \
                 elr={:#x} that the runtime did not claim either",
                saved.elr
            );
        }
    }
}

/// Resolves a swapped-out page from the faulting context's own stack.
///
/// This runs in the fiber the fault interrupted, so it may block that
/// fiber exactly as an async host call does: the executor keeps running,
/// the swap task performs the read, and the fiber is resumed here. On
/// success the saved context is restored and the faulting instruction
/// runs again, having observed nothing.
///
/// A fault the kernel cannot resolve — no fiber to block (kernel code
/// touched user memory without pre-faulting it), the fiber cancelled
/// mid-wait, or the swap device refusing the read — is handed to the
/// runtime's trap handler, which unwinds the guest. Only a fault the
/// runtime does not claim either is fatal.
extern "C" fn swap_fault_trampoline(frame: *mut SyncTrapFrame, faulting_address: usize) -> ! {
    // SAFETY: the frame is intact; only its saved registers are read. The
    // trampoline runs with the interrupt mask the faulting context had
    // (`SPSR` was left alone), so what the runtime's unwind lands in runs
    // on that context's terms without a mask to restore.
    let saved = unsafe { &*frame };
    let (elr_el1, frame_pointer) = (saved.elr as usize, saved.x[29] as usize);
    helios_kernel::run_swap_fault_trampoline(
        helios_hal::vmm::VirtAddr::new(faulting_address),
        KernelException {
            cause: KernelExceptionCause::DataFault,
            instruction_pointer: elr_el1,
            frame_pointer,
            faulting_address: Some(faulting_address),
        },
        // SAFETY: `frame` is the copy `enter_swap_fault_trampoline` put
        // one frame below this stack's interrupted SP, and this code is
        // running on that stack.
        || unsafe { __helios_aarch64_swap_fault_resume(frame) },
    )
}

/// IRQ entry point for every exception level slot, called from
/// `entry.S` on the per-processor exception stack with `PSTATE.I` still
/// set, so the handler never nests. `frame` is the frame the entry built.
///
/// The CPU interface signals one interrupt at a time; the loop drains
/// every pending one before returning so a level-triggered device that
/// re-asserts while its handler runs is picked up in the same entry.
#[unsafe(no_mangle)]
extern "C" fn aarch64_handle_irq(frame: *const IrqTrapFrame) {
    let runtime = current_processor_runtime();
    runtime.hand_over_probe.record_interrupt(frame as usize);
    handle_pending_interrupts();
}

/// Handles every interrupt pending at this processor's CPU interface, with
/// IRQs masked, and reports whether its timer interrupt was among them.
fn handle_pending_interrupts() -> bool {
    let runtime = current_processor_runtime();
    let mut timer = false;
    while let Some(intid) = gic::acknowledge_interrupt() {
        if intid == gic::WAKE_SGI {
            // The wake carries no payload: returning from `wfi` is the
            // whole message, and `park_current` owns the flag.
        } else if intid == gic::BARRIER_SGI {
            runtime.processor_barrier().handle_interrupt();
        } else if intid == runtime.timer_interrupt {
            timer = true;
            // Every processor's timer interrupt ends the slice of every
            // guest on the machine that has run one.
            if let Some(program_service) = runtime.program_service.get() {
                program_service.preempt_overdue_guests();
            }
            runtime
                .timer
                .get()
                .unwrap_or_else(|| {
                    panic!("AArch64 timer interrupt fired before the kernel timer was installed")
                })
                .handle_interrupt();
        } else {
            let mut handled = runtime
                .ged_events
                .get()
                .is_some_and(|ged| ged.on_interrupt(intid));
            if let Some(routes) = runtime.device_interrupts.get() {
                handled |= routes.route(intid);
            } else if !handled {
                panic!("AArch64 device interrupt {intid:?} fired before routes were installed");
            }
            assert!(
                handled,
                "AArch64 device interrupt {intid:?} has no registered handler"
            );
        }
        gic::end_interrupt(intid);
    }
    timer
}

/// Masks IRQ delivery on the calling processor. Debug, SError and FIQ
/// keep the mask the boot path gave them: they are fatal here, and a
/// critical section that unmasked them on exit would enable more than
/// it disabled.
const SPSR_IRQ_MASK: u64 = 1 << 7;

/// CurrentEL uses the same EL bits as SPSR.M; bit zero selects the stack.
fn current_exception_level() -> u64 {
    let level;
    // SAFETY: reading `CurrentEL` at EL1 has no side effects.
    unsafe {
        asm!("mrs {level}, CurrentEL", level = out(reg) level, options(nomem, nostack, preserves_flags));
    }
    level
}

fn mask_irq() {
    // SAFETY: setting `DAIF.I` masks only IRQ delivery on the calling processor.
    unsafe {
        asm!(
            "msr daifset, #0x2",
            options(nomem, nostack, preserves_flags)
        );
    }
}

fn read_daif() -> u64 {
    let daif: u64;
    // SAFETY: reading `DAIF` at EL1 has no side effects.
    unsafe {
        asm!("mrs {daif}, daif", daif = out(reg) daif, options(nomem, nostack, preserves_flags));
    }
    daif
}

/// Restores a previously read `DAIF`.
///
/// # Safety
///
/// `daif` must come from [`read_daif`] on this processor, so the call
/// restores a mask state the caller established rather than inventing
/// one.
unsafe fn write_daif(daif: u64) {
    // SAFETY: caller guarantees `daif` came from `read_daif` on this
    // processor, restoring its previous interrupt mask state.
    unsafe {
        asm!("msr daif, {daif}", daif = in(reg) daif, options(nomem, nostack, preserves_flags));
    }
}

/// `DAIF.I`: set while IRQ is masked.
const DAIF_IRQ_MASKED: u64 = 1 << 7;

/// Opens an interrupt window for exactly the interrupts the priority
/// mask admits, and closes it again: a pending IRQ is taken before the
/// `isb` completes, so the handler has run by the time IRQ is masked
/// once more.
fn take_pending_irq() {
    // SAFETY: the caller's priority mask admits only the wake SGI,
    // whose handler needs nothing the caller holds; the window is
    // closed before the asm ends.
    unsafe {
        asm!(
            "msr daifclr, #0x2",
            "isb",
            "msr daifset, #0x2",
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Unmasks IRQ delivery on the calling processor.
///
/// # Safety
///
/// The calling processor's GIC CPU interface must be initialised and
/// every interrupt routed to it must have a handler installed.
unsafe fn unmask_irq() {
    // SAFETY: caller guarantees this processor's GIC CPU interface is
    // initialised and every interrupt routed to it has a handler installed.
    unsafe {
        asm!(
            "msr daifclr, #0x2",
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// The affinity fields of `MPIDR_EL1`, which name this processor uniquely on
/// every AArch64 implementation.
fn read_mpidr_affinity() -> usize {
    let mpidr: u64;
    // SAFETY: reading `MPIDR_EL1` at EL1 has no side effects.
    unsafe {
        asm!("mrs {mpidr}, mpidr_el1", mpidr = out(reg) mpidr, options(nomem, nostack, preserves_flags));
    }
    const AFFINITY_0_TO_2: u64 = 0x00ff_ffff;
    const AFFINITY_3: u64 = 0xff << 32;
    let affinity = (mpidr & AFFINITY_0_TO_2) | ((mpidr & AFFINITY_3) >> 8);
    usize::try_from(affinity).expect("AArch64 MPIDR affinity does not fit usize")
}

fn read_tpidr_el1() -> usize {
    let word: usize;
    // SAFETY: reading `TPIDR_EL1` at EL1 has no side effects.
    unsafe {
        asm!("mrs {word}, tpidr_el1", word = out(reg) word, options(nomem, nostack, preserves_flags));
    }
    word
}

/// The identity this processor carries in `tpidr_el1`: its bootstrapping form
/// until [`activate_processor_runtime`] replaces it with the runtime address.
fn read_processor_identity() -> ProcessorIdentity {
    let word = NonZeroUsize::new(read_tpidr_el1())
        .expect("tpidr_el1 was read before the AArch64 boot path seeded a processor identity");
    ProcessorIdentity::from_raw(word)
}

fn write_processor_identity(identity: ProcessorIdentity) {
    // SAFETY: `TPIDR_EL1` is reserved by this kernel for the current PE's
    // `ProcessorIdentity` word (either a tagged logical id during bring-up or
    // the `&'static ProcessorRuntime` address once installed).
    unsafe {
        asm!(
            "msr tpidr_el1, {word}",
            word = in(reg) identity.raw(),
            options(nomem, nostack, preserves_flags)
        );
    }
}

fn current_processor_runtime() -> &'static ProcessorRuntime {
    installed_processor_runtime()
        .unwrap_or_else(|| panic!("AArch64 processor runtime was not installed before use"))
}

/// This processor's runtime, or `None` before `activate_processor_runtime`
/// has published its address in `tpidr_el1`.
fn installed_processor_runtime() -> Option<&'static ProcessorRuntime> {
    let word = NonZeroUsize::new(read_tpidr_el1())?;
    let address = ProcessorIdentity::from_raw(word).runtime_address()?;
    // SAFETY: only `activate_processor_runtime` writes an aligned runtime
    // address (low bit clear) into `tpidr_el1`, from a `&'static ProcessorRuntime`.
    Some(unsafe { &*(address.get() as *const ProcessorRuntime) })
}

fn detect_aarch64_native_feature(feature: &str) -> Option<bool> {
    match feature {
        "lse" => Some(read_id_aa64isar0_el1() & 0xf00_000 != 0),
        // Scalar and vector half-precision arithmetic: ID_AA64PFR0_EL1.FP
        // (bits 19:16) and .AdvSIMD (bits 23:20) both 0b0001, Linux's FPHP
        // and ASIMDHP together. Cranelift's `has_fp16` lowers vector ops.
        "fp16" => {
            let pfr0 = read_id_aa64pfr0_el1();
            Some(aarch64_id_field(pfr0, 16) == 1 && aarch64_id_field(pfr0, 20) == 1)
        }
        // ID_AA64ISAR0_EL1.DP (bits 47:44): SDOT and UDOT.
        "dotprod" => Some(aarch64_id_field(read_id_aa64isar0_el1(), 44) >= 1),
        "neon" => Some(true),
        _ => None,
    }
}

fn aarch64_id_field(register: u64, shift: u8) -> u64 {
    (register >> shift) & 0xf
}

fn read_id_aa64isar0_el1() -> u64 {
    let value: u64;
    // SAFETY: reading `ID_AA64ISAR0_EL1` at EL1 has no side effects.
    unsafe {
        asm!("mrs {value}, id_aa64isar0_el1", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn read_id_aa64pfr0_el1() -> u64 {
    let value: u64;
    // SAFETY: reading `ID_AA64PFR0_EL1` at EL1 has no side effects.
    unsafe {
        asm!("mrs {value}, id_aa64pfr0_el1", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn read_id_aa64dfr0_el1() -> u64 {
    let value: u64;
    // SAFETY: reading `ID_AA64DFR0_EL1` at EL1 has no side effects.
    unsafe {
        asm!("mrs {value}, id_aa64dfr0_el1", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn aarch64_pmu_supported() -> bool {
    let pmuver = (read_id_aa64dfr0_el1() >> 8) & 0xf;
    pmuver != 0 && pmuver != 0xf
}

fn enable_pmu_for_current_processor() {
    if !aarch64_pmu_supported() {
        return;
    }
    let enable_reset_and_64bit_cycle_counter = (1_u64 << 0) | (1_u64 << 2) | (1_u64 << 6);
    // SAFETY: `aarch64_pmu_supported()` verified PMUv3 is present; enabling and
    // resetting the 64-bit cycle counter in `PMCR_EL0` affects only this PE.
    unsafe {
        asm!("msr pmcr_el0, {value}", value = in(reg) enable_reset_and_64bit_cycle_counter, options(nomem, nostack, preserves_flags));
    }
    // SAFETY: PMUv3 is present; setting bit 31 in `PMCNTENSET_EL0` enables the
    // cycle counter `PMCCNTR_EL0` on this PE.
    unsafe {
        asm!("msr pmcntenset_el0, {value}", value = in(reg) 1_u64 << 31, options(nomem, nostack, preserves_flags));
    }
    // SAFETY: `isb` synchronizes the PMU register writes before reading the counter.
    unsafe {
        asm!("isb", options(nostack, preserves_flags));
    }
}

fn read_cycle_counter() -> u64 {
    let value: u64;
    // SAFETY: callers check `aarch64_pmu_supported()` and PMU enablement ran
    // during bring-up; reading `PMCCNTR_EL0` at EL1 has no side effects.
    unsafe {
        asm!("mrs {value}, pmccntr_el0", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn rndr_supported() -> bool {
    (read_id_aa64isar0_el1() >> 60) & 0xf != 0
}

fn fill_with_rndr(buffer: &mut [u8]) -> Result<(), EntropyUnavailable> {
    if !rndr_supported() {
        return Err(EntropyUnavailable);
    }

    for chunk in buffer.chunks_mut(core::mem::size_of::<u64>()) {
        let value = read_rndr()?;
        let bytes = value.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    Ok(())
}

fn read_rndr() -> Result<u64, EntropyUnavailable> {
    let value: u64;
    let failed: u64;
    // SAFETY: `fill_with_rndr` verified `rndr_supported()` via
    // `ID_AA64ISAR0_EL1.RNDR`; reading `RNDR` (`S3_3_C2_C4_0`) returns random
    // bits and sets `NZCV.Z` on failure without touching memory.
    unsafe {
        asm!(
            "mrs {value}, S3_3_C2_C4_0",
            "cset {failed}, eq",
            value = out(reg) value,
            failed = out(reg) failed,
            options(nomem, nostack)
        );
    }
    if failed == 0 {
        Ok(value)
    } else {
        Err(EntropyUnavailable)
    }
}

fn read_counter() -> u64 {
    let value: u64;
    // SAFETY: reading `CNTVCT_EL0` at EL1 has no side effects.
    unsafe {
        asm!("mrs {value}, cntvct_el0", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// The generic timer's timebase, from the frequency firmware programmed
/// into `CNTFRQ_EL0`.
fn timebase() -> Timebase {
    let value: u64;
    // SAFETY: reading `CNTFRQ_EL0` at EL1 has no side effects.
    unsafe {
        asm!("mrs {value}, cntfrq_el0", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    assert!(value != 0, "AArch64 CNTFRQ_EL0 reported zero");
    Timebase::new(value)
}

/// Makes bytes written through the data side visible to instruction fetch on
/// every processor: clean the data cache to the point of unification (striding
/// by `CTR_EL0.DminLine`), then invalidate the instruction cache over the range
/// (striding by `CTR_EL0.IminLine`), as the Arm ARM requires before newly
/// written code runs. Shared by code publication and by swap reinstating an
/// executable page.
pub(crate) fn make_instructions_coherent(ptr: *const u8, len: usize) {
    let start = ptr as usize;
    let end = start
        .checked_add(len)
        .unwrap_or_else(|| panic!("AArch64 executable publish range overflow"));
    let ctr_el0 = read_ctr_el0();
    let d_line = dmin_line_bytes(ctr_el0);
    let i_line = imin_line_bytes(ctr_el0);

    let mut address = start & !(d_line - 1);
    while address < end {
        // SAFETY: `address` lies within the caller's `[ptr, ptr + len)`
        // data-cache-line range and `dc cvau` cleans that line to PoU without
        // mutating architectural state.
        unsafe {
            asm!("dc cvau, {addr}", addr = in(reg) address, options(nostack, preserves_flags));
        }
        address = address
            .checked_add(d_line)
            .unwrap_or_else(|| panic!("AArch64 data-cache clean iteration overflow"));
    }
    // SAFETY: `dsb ish` ensures all `dc cvau` operations complete in the inner
    // shareable domain before instruction cache invalidation.
    unsafe {
        asm!("dsb ish", options(nostack, preserves_flags));
    }
    let mut address = start & !(i_line - 1);
    while address < end {
        // SAFETY: `address` lies within the caller's `[ptr, ptr + len)`
        // instruction-cache-line range and `ic ivau` invalidates that line to
        // PoU across the inner shareable domain.
        unsafe {
            asm!("ic ivau, {addr}", addr = in(reg) address, options(nostack, preserves_flags));
        }
        address = address
            .checked_add(i_line)
            .unwrap_or_else(|| panic!("AArch64 instruction-cache invalidate iteration overflow"));
    }
    // SAFETY: `dsb ish` waits for all `ic ivau` invalidations across the inner
    // shareable domain.
    unsafe {
        asm!("dsb ish", options(nostack, preserves_flags));
    }
    // SAFETY: `isb` flushes the local pipeline so subsequent instruction fetches
    // observe the invalidated cache lines.
    unsafe {
        asm!("isb", options(nostack, preserves_flags));
    }
}

fn read_ctr_el0() -> u64 {
    let ctr_el0: u64;
    // SAFETY: reading `CTR_EL0` at EL1 has no side effects.
    unsafe {
        asm!("mrs {ctr_el0}, ctr_el0", ctr_el0 = out(reg) ctr_el0, options(nomem, nostack, preserves_flags));
    }
    ctr_el0
}

/// Decodes `CTR_EL0.DminLine` (bits `[19:16]`, Arm ARM D19.2 `CTR_EL0`):
/// `4 << DminLine` bytes in the smallest data or unified cache line.
const fn dmin_line_bytes(ctr_el0: u64) -> usize {
    4 << (((ctr_el0 >> 16) & 0xf) as usize)
}

/// Decodes `CTR_EL0.IminLine` (bits `[3:0]`, Arm ARM D19.2 `CTR_EL0`):
/// `4 << IminLine` bytes in the smallest instruction cache line.
const fn imin_line_bytes(ctr_el0: u64) -> usize {
    4 << ((ctr_el0 & 0xf) as usize)
}

/// Decodes `CTR_EL0.CWG` (bits `[27:24]`, Arm ARM D19.2 `CTR_EL0`), falling
/// back to the architectural 2048-byte maximum when `CWG` reads zero.
const fn cwg_bytes(ctr_el0: u64) -> usize {
    let cwg = ((ctr_el0 >> 24) & 0xf) as usize;
    let granule = if cwg == 0 { 2048 } else { 4 << cwg };
    let dmin = dmin_line_bytes(ctr_el0);
    if granule > dmin { granule } else { dmin }
}

const _: () = {
    // Asymmetric IminLine (3 -> 32B) vs DminLine (4 -> 64B), CWG = 4 (64B).
    let asymmetric = (4_u64 << 24) | (4_u64 << 16) | 3_u64;
    assert!(imin_line_bytes(asymmetric) == 32);
    assert!(dmin_line_bytes(asymmetric) == 64);
    assert!(cwg_bytes(asymmetric) == 64);

    // Minimum architectural encodings (0 -> 4B), CWG = 0 -> 2048B maximum.
    let minimum = 0_u64;
    assert!(imin_line_bytes(minimum) == 4);
    assert!(dmin_line_bytes(minimum) == 4);
    assert!(cwg_bytes(minimum) == 2048);

    // Independent bitfields: IminLine = 5 (128B), DminLine = 3 (32B), CWG = 4 (64B).
    let wide_icache = (4_u64 << 24) | (3_u64 << 16) | 5_u64;
    assert!(imin_line_bytes(wide_icache) == 128);
    assert!(dmin_line_bytes(wide_icache) == 32);
    assert!(cwg_bytes(wide_icache) == 64);
};

fn cache_line_bytes() -> usize {
    dmin_line_bytes(read_ctr_el0())
}

/// Cache writeback granule from `CTR_EL0.CWG` (Arm ARM D19.2 `CTR_EL0`), or
/// the architectural 2048-byte maximum when `CWG` reads zero.
pub(crate) fn cache_writeback_granule_bytes() -> usize {
    cwg_bytes(read_ctr_el0())
}

fn kernel_virtual_to_physical(virtual_address: usize, handoff: &LimineBootHandoff) -> usize {
    let virtual_base = usize::try_from(handoff.kernel.virtual_base)
        .unwrap_or_else(|_| panic!("AArch64 kernel virtual base does not fit usize"));
    let physical_base = usize::try_from(handoff.kernel.physical_base)
        .unwrap_or_else(|_| panic!("AArch64 kernel physical base does not fit usize"));
    assert!(
        virtual_address >= virtual_base,
        "AArch64 kernel virtual address precedes the kernel virtual base"
    );
    physical_base
        .checked_add(virtual_address - virtual_base)
        .unwrap_or_else(|| panic!("AArch64 kernel virtual to physical translation overflow"))
}

fn read_ttbr1_el1() -> usize {
    let value: usize;
    // SAFETY: reading `TTBR1_EL1` at EL1 has no side effects.
    unsafe {
        asm!("mrs {value}, ttbr1_el1", value = out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value & PAGE_ADDRESS_MASK as usize
}

/// Programs the two MAIR indexes this backend owns on the calling
/// processor: [`PAGE_ATTR_DEVICE_INDEX`] as Device-nGnRnE and
/// [`PAGE_ATTR_NORMAL_NC_INDEX`] as Normal non-cacheable.
///
/// Called on every processor during its bring-up, before it maps
/// anything with either index — the bootstrap processor at the top of
/// its entry point, every secondary in `prepare_current_processor` — so
/// each processor decodes a leaf's attribute index the same way. The
/// other six indexes keep what the loader programmed, index 0 among
/// them, which every ordinary mapping uses.
fn install_memory_attributes() {
    let mair: u64;
    // SAFETY: reading `MAIR_EL1` at EL1 has no side effects.
    unsafe {
        asm!("mrs {mair}, mair_el1", mair = out(reg) mair, options(nomem, nostack, preserves_flags));
    }
    let mut mask =
        (0xff << MAIR_DEVICE_ATTR_INDEX_SHIFT) | (0xff << MAIR_NORMAL_NC_ATTR_INDEX_SHIFT);
    let mut attrs = (MAIR_DEVICE_NGNRNE << MAIR_DEVICE_ATTR_INDEX_SHIFT)
        | (MAIR_NORMAL_NON_CACHEABLE << MAIR_NORMAL_NC_ATTR_INDEX_SHIFT);
    if tagging::supported_on_current_processor() {
        let tagged_shift = tagging::PAGE_ATTR_NORMAL_TAGGED_INDEX * 8;
        mask |= 0xff << tagged_shift;
        attrs |= tagging::MAIR_NORMAL_TAGGED << tagged_shift;
    }
    let mair = (mair & !mask) | attrs;
    // SAFETY: called during early processor bring-up before any mapping on
    // this PE selects these attribute indexes; indexes outside `mask` keep
    // their loader values.
    unsafe {
        asm!("msr mair_el1, {mair}", mair = in(reg) mair, options(nomem, nostack, preserves_flags));
    }
    // SAFETY: `isb` synchronizes the updated `MAIR_EL1` before subsequent
    // memory accesses or mappings rely on it.
    unsafe {
        asm!("isb", options(nostack, preserves_flags));
    }
}

fn map_mmio_page(
    physical_address: usize,
    physical_memory_offset: usize,
    handoff: &LimineBootHandoff,
) {
    let virtual_address = mmio_virtual_base(physical_address, physical_memory_offset);
    let block_virtual = virtual_address & !(MMIO_BLOCK_BYTES - 1);
    let block_physical = physical_address & !(MMIO_BLOCK_BYTES - 1);
    let root = table_from_physical(read_ttbr1_el1(), physical_memory_offset);
    let backing_tables = [&MMIO_PAGE_TABLE_0, &MMIO_PAGE_TABLE_1, &MMIO_PAGE_TABLE_2];
    let mut next_backing_table = 0usize;
    let mut table = root;
    let indexes = [
        (block_virtual >> 39) & PAGE_TABLE_INDEX_MASK,
        (block_virtual >> 30) & PAGE_TABLE_INDEX_MASK,
        (block_virtual >> 21) & PAGE_TABLE_INDEX_MASK,
    ];
    for &index in &indexes[..2] {
        table = ensure_next_page_table(
            table,
            index,
            &backing_tables,
            &mut next_backing_table,
            handoff,
            physical_memory_offset,
        );
    }
    // SAFETY: `table` points to a 512-entry L2 page table mapped via the HHDM
    // and `indexes[2]` is masked to `0..512`.
    let slot = unsafe { table.add(indexes[2]) };
    // SAFETY: `slot` is an aligned, mapped L2 page-table entry.
    let entry = unsafe { slot.read_volatile() };
    if entry & PAGE_VALID != 0 {
        assert!(
            entry & PAGE_TABLE_DESCRIPTOR != PAGE_TABLE_DESCRIPTOR,
            "AArch64 early MMIO mapper found a page table where a block mapping was required"
        );
        assert!(
            (entry & PAGE_ADDRESS_MASK) as usize == block_physical,
            "AArch64 early MMIO mapper found a conflicting block mapping"
        );
        return;
    }
    let descriptor = block_physical as u64
        | (PAGE_ATTR_DEVICE_INDEX << PAGE_ATTR_INDEX_SHIFT)
        | PAGE_AF
        | PAGE_PXN
        | PAGE_UXN
        | BLOCK_DESCRIPTOR;
    // SAFETY: `slot` is the aligned, mapped L2 entry checked invalid above;
    // writing `descriptor` installs a Device-nGnRnE 2 MiB block mapping.
    unsafe {
        slot.write_volatile(descriptor);
    }
    // SAFETY: `dsb ishst` orders the descriptor store before TLB invalidation.
    unsafe {
        asm!("dsb ishst", options(nostack, preserves_flags));
    }
    let va_page = block_virtual >> 12;
    // SAFETY: `tlbi vae1is` invalidates any stale entry for `block_virtual`
    // across the inner shareable domain.
    unsafe {
        asm!("tlbi vae1is, {va_page}", va_page = in(reg) va_page, options(nostack, preserves_flags));
    }
    // SAFETY: `dsb ish` waits for the TLB invalidation to complete.
    unsafe {
        asm!("dsb ish", options(nostack, preserves_flags));
    }
    // SAFETY: `isb` synchronizes instruction execution with the new mapping.
    unsafe {
        asm!("isb", options(nostack, preserves_flags));
    }
}

fn map_mmio_range(
    physical_base: usize,
    size: usize,
    physical_memory_offset: usize,
    handoff: &LimineBootHandoff,
) {
    assert!(size != 0, "AArch64 MMIO range has zero size");
    let end = physical_base
        .checked_add(size)
        .unwrap_or_else(|| panic!("AArch64 MMIO range overflow"));
    let mut block = physical_base & !(MMIO_BLOCK_BYTES - 1);
    while block < end {
        map_mmio_page(block, physical_memory_offset, handoff);
        block = block
            .checked_add(MMIO_BLOCK_BYTES)
            .unwrap_or_else(|| panic!("AArch64 MMIO mapping iteration overflow"));
    }
}

fn ensure_next_page_table(
    table: *mut u64,
    index: usize,
    backing_tables: &[&PageTable],
    next_backing_table: &mut usize,
    handoff: &LimineBootHandoff,
    physical_memory_offset: usize,
) -> *mut u64 {
    // SAFETY: `table` points to a 512-entry page table mapped via the HHDM
    // and `index` is masked to `0..512`.
    let slot = unsafe { table.add(index) };
    // SAFETY: `slot` is an aligned, mapped page-table descriptor word.
    let entry = unsafe { slot.read_volatile() };
    if entry & 0b11 == PAGE_TABLE_DESCRIPTOR {
        return table_from_physical((entry & PAGE_ADDRESS_MASK) as usize, physical_memory_offset);
    }
    assert!(
        entry & PAGE_VALID == 0,
        "AArch64 early MMIO mapper cannot split an existing block descriptor"
    );
    assert!(
        *next_backing_table < backing_tables.len(),
        "AArch64 early MMIO mapper ran out of page-table pages"
    );
    let backing_table = backing_tables[*next_backing_table];
    *next_backing_table += 1;
    backing_table.clear();
    let descriptor = backing_table.physical_address(handoff) as u64 | PAGE_TABLE_DESCRIPTOR;
    // SAFETY: `slot` is the aligned, mapped entry checked invalid above and
    // `backing_table` was zeroed before linking its physical address.
    unsafe {
        slot.write_volatile(descriptor);
    }
    // SAFETY: `dsb ishst` orders the backing-table zeroing and descriptor store
    // before subsequent page-table walks or lookups.
    unsafe {
        asm!("dsb ishst", options(nostack, preserves_flags));
    }
    backing_table.as_mut_ptr()
}

fn table_from_physical(physical_address: usize, physical_memory_offset: usize) -> *mut u64 {
    physical_address
        .checked_add(physical_memory_offset)
        .unwrap_or_else(|| panic!("AArch64 page-table virtual address overflow")) as *mut u64
}

fn fdt_cells_to_usize(bytes: &[u8], name: &str) -> usize {
    fdt_cells(bytes).unwrap_or_else(|| {
        panic!(
            "{name} must contain one or two 32-bit cells, got {} bytes",
            bytes.len()
        )
    })
}

/// The value one or two big-endian cells spell, or `None` when the
/// property is not that shape.
///
/// [`fdt_cells_to_usize`] is for a caller reading a node it chose,
/// where a different shape means a tree this backend cannot boot on. A
/// walk over nodes nobody chose meets `reg` properties written against
/// `#size-cells = <0>` — a processor, a PCI function — and those are
/// simply not devices with a register window.
fn fdt_cells(bytes: &[u8]) -> Option<usize> {
    if bytes.len() != 4 && bytes.len() != 8 {
        return None;
    }
    let mut value = 0usize;
    for &cell in bytes.as_chunks::<4>().0 {
        let cell = u32::from_be_bytes(cell) as usize;
        value = value.checked_shl(32)? | cell;
    }
    Some(value)
}

fn mmio_virtual_base(physical_base: usize, physical_memory_offset: usize) -> usize {
    physical_base
        .checked_add(physical_memory_offset)
        .unwrap_or_else(|| panic!("AArch64 MMIO virtual address overflow"))
}

fn matches_virtio_mmio_device(
    physical_base: usize,
    physical_memory_offset: usize,
    handoff: &LimineBootHandoff,
    expected: helios_virtio::DeviceType,
) -> bool {
    map_mmio_page(physical_base, physical_memory_offset, handoff);
    let virtual_base = mmio_virtual_base(physical_base, physical_memory_offset);
    // SAFETY: `map_mmio_page` mapped the 2 MiB block containing `virtual_base`
    // as Device-nGnRnE memory.
    unsafe { helios_virtio::mmio_device_matches(virtual_base, expected) }
}

/// Every transport slot the platform describes that answers as a
/// device of the expected type.
///
/// The platform describes where transports may be; only the register
/// window itself says what is actually plugged into one, so each slot
/// is mapped and probed here.
fn virtio_slots<'a>(
    platform: &'a platform::PlatformDescription,
    physical_memory_offset: usize,
    handoff: &'a LimineBootHandoff,
    expected: helios_virtio::DeviceType,
) -> impl Iterator<Item = platform::VirtioMmioSlot> + 'a {
    platform.virtio.iter().filter(move |slot| {
        matches_virtio_mmio_device(slot.region.base, physical_memory_offset, handoff, expected)
    })
}

fn count_virtio_mmio_devices(
    platform: &platform::PlatformDescription,
    expected: helios_virtio::DeviceType,
) -> usize {
    let handoff = limine_boot_handoff();
    let physical_memory_offset = physical_memory_offset();
    virtio_slots(platform, physical_memory_offset, &handoff, expected).count()
}

#[derive(Clone, Copy)]
struct DebugSerial {
    base: usize,
}

impl DebugSerial {
    /// Maps the console the platform describes.
    fn map(
        console: platform::ConsoleDescription,
        physical_memory_offset: usize,
        handoff: &LimineBootHandoff,
    ) -> Self {
        assert!(
            console.region.size != 0,
            "AArch64 console UART window has zero size"
        );
        map_mmio_page(console.region.base, physical_memory_offset, handoff);
        Self {
            base: mmio_virtual_base(console.region.base, physical_memory_offset),
        }
    }

    /// Programs the FIFO triggers the receive interrupt fires on, and
    /// retires any condition the firmware left latched.
    ///
    /// The line itself stays masked — the debug console's first waiter
    /// arms it. The receive trigger is the lowest the hardware offers —
    /// one eighth full — so a burst below it still raises the timeout
    /// interrupt once the line goes quiet.
    fn init(self) {
        // SAFETY: `DebugSerial::map` mapped the PL011 MMIO page as
        // Device-nGnRnE; `PL011_IMSC` is a 32-bit aligned control register.
        unsafe {
            ((self.base + PL011_IMSC) as *mut u32).write_volatile(0);
        }
        // SAFETY: `self.base + PL011_ICR` is a mapped, 32-bit aligned PL011
        // interrupt clear register.
        unsafe {
            ((self.base + PL011_ICR) as *mut u32).write_volatile(PL011_INT_RX | PL011_INT_RT);
        }
        // SAFETY: `self.base + PL011_IFLS` is a mapped, 32-bit aligned PL011
        // FIFO level select register.
        unsafe {
            ((self.base + PL011_IFLS) as *mut u32).write_volatile(0);
        }
    }

    fn read_flag(self) -> u32 {
        // SAFETY: `self.base + PL011_FLAG` is a mapped, 32-bit aligned PL011
        // flag register.
        unsafe { ((self.base + PL011_FLAG) as *const u32).read_volatile() }
    }

    fn try_read_byte(self) -> Option<u8> {
        if self.read_flag() & PL011_FLAG_RXFE != 0 {
            return None;
        }
        // SAFETY: `self.base + PL011_DATA` is a mapped, 32-bit aligned PL011
        // data register and `RXFE` is clear.
        Some(unsafe { ((self.base + PL011_DATA) as *const u32).read_volatile() as u8 })
    }

    fn write_byte(self, byte: u8) {
        while self.read_flag() & PL011_FLAG_TXFF != 0 {
            core::hint::spin_loop();
        }
        // SAFETY: `self.base + PL011_DATA` is a mapped, 32-bit aligned PL011
        // data register and `TXFF` was observed clear.
        unsafe {
            ((self.base + PL011_DATA) as *mut u32).write_volatile(u32::from(byte));
        }
    }
}

impl ByteSerial for DebugSerial {
    fn try_read_byte(&self) -> Option<u8> {
        (*self).try_read_byte()
    }

    fn write_bytes(&self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_byte(byte);
        }
    }

    /// Receive and receive-timeout are the only mask bits this port
    /// uses, so a plain write of exactly them rather than a
    /// read-modify-write. Idempotent, and callable from interrupt
    /// context: a register write plus `dsb sy` so the Device-nGnRnE
    /// MMIO store completes before the caller releases its spinlock.
    fn enable_receive_interrupt(&self) {
        // SAFETY: `self.base + PL011_IMSC` is a mapped, 32-bit aligned PL011 interrupt mask register.
        unsafe {
            ((self.base + PL011_IMSC) as *mut u32).write_volatile(PL011_INT_RX | PL011_INT_RT);
        }
        // SAFETY: `dsb sy` orders the Device-nGnRnE MMIO store across PEs.
        unsafe {
            asm!("dsb sy", options(nostack, preserves_flags));
        }
    }

    fn disable_receive_interrupt(&self) {
        // SAFETY: `self.base + PL011_IMSC` is a mapped, 32-bit aligned PL011 interrupt mask register.
        unsafe {
            ((self.base + PL011_IMSC) as *mut u32).write_volatile(0);
        }
        // SAFETY: `dsb sy` orders the Device-nGnRnE MMIO store across PEs.
        unsafe {
            asm!("dsb sy", options(nostack, preserves_flags));
        }
    }
}

fn active_debug_serial() -> DebugSerial {
    let base = DEBUG_SERIAL_BASE.load(Ordering::Acquire);
    assert!(
        base != 0,
        "AArch64 debug serial was used before firmware discovery completed"
    );
    DebugSerial { base }
}

/// The console that owns the right to write to the machine's debug UART.
static DEBUG_CONSOLE: helios_kernel::DebugConsole = helios_kernel::DebugConsole::new();

impl DebugSerialAccess for DebugSerial {
    type Port = Self;

    fn port() -> Self {
        active_debug_serial()
    }

    fn console() -> &'static helios_kernel::DebugConsole {
        &DEBUG_CONSOLE
    }

    fn try_write_fast_console(record: &[u8]) -> bool {
        console::try_write(record)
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

/// The port a panicking processor writes its report to.
///
/// The console UART without the writer lock: a processor that panicked
/// while holding that lock would spin on itself forever, and a report
/// cut in half still says more than a hang. A panic before firmware
/// discovery has no port at all and the bytes go nowhere.
struct PanicConsolePort;

impl helios_kernel::PanicSerial for PanicConsolePort {
    fn write_bytes(bytes: &[u8]) {
        let base = DEBUG_SERIAL_BASE.load(Ordering::Acquire);
        if base != 0 {
            DebugSerial { base }.write_bytes(bytes);
        }
    }
}

fn physical_memory_offset() -> usize {
    HHDM_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide an HHDM response"))
        .offset as usize
}

/// The firmware's UEFI system table, at the direct-map address Limine
/// returns for it from base revision 5 on, or `None` when Limine gave no
/// response.
fn efi_system_table() -> Option<NonNull<SystemTable>> {
    EFI_SYSTEM_TABLE_REQUEST.response().map(|response| {
        NonNull::new(response.address.cast::<SystemTable>().cast_mut())
            .unwrap_or_else(|| panic!("Limine's EFI system table response holds a null address"))
    })
}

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

type LimineBootHandoff = BootHandoff<'static, LimineMemoryMap, LimineModules>;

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
        "AArch64 backend requires Limine UEFI64 boot, got {firmware:?}"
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
            // Both descriptions are published when the firmware offers
            // them. `platform::PlatformTables` decides which one is
            // used; the handoff only reports what exists.
            //
            // Limine hands the RSDP over through its direct map at
            // every base revision this kernel accepts, and the handoff
            // carries the physical address, so the offset comes back
            // off here rather than being subtracted again by every
            // reader.
            acpi_rsdp: RSDP_REQUEST.response().map(|response| {
                (response.address as usize)
                    .checked_sub(physical_memory_offset())
                    .unwrap_or_else(|| {
                        panic!("Limine's RSDP address is below the direct map it was mapped into")
                    })
            }),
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

fn kernel_section_range(
    start_sym: *const u8,
    end_sym: *const u8,
    handoff: &LimineBootHandoff,
) -> KernelSectionRange {
    let vstart = start_sym.addr();
    let vend = end_sym.addr();
    let len = vend.checked_sub(vstart).unwrap_or_else(|| {
        panic!("AArch64 kernel section end {vend:#x} precedes start {vstart:#x}")
    });
    let pstart = kernel_virtual_to_physical(vstart, handoff) as u64;
    KernelSectionRange::new(pstart, vstart as u64, len as u64)
}

fn collect_boot_memory_metadata(
    handoff: &LimineBootHandoff,
    physical_memory_offset: usize,
    payload_sha256: &[u8; 32],
) -> BootMemoryMetadata {
    let text = kernel_section_range(
        &raw const __helios_text_start,
        &raw const __helios_text_end,
        handoff,
    );
    let rodata = kernel_section_range(
        &raw const __helios_rodata_start,
        &raw const __helios_rodata_end,
        handoff,
    );
    let data = kernel_section_range(
        &raw const __helios_data_start,
        &raw const __helios_data_end,
        handoff,
    );
    let bss = kernel_section_range(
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
        // SAFETY: Limine provided a mapped readable device tree blob at `dtb_addr`.
        if let Ok(fdt) = unsafe { fdt::Fdt::from_ptr(dtb_addr as *const u8) } {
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
        panic!("Limine BIOS boot is not supported on AArch64")
    } else {
        panic!("Limine reported an unknown firmware type")
    }
}

fn boot_reserved_ranges(handoff: &LimineBootHandoff) -> BootReservedRanges {
    let executable_bytes = align_up(
        usize::try_from(handoff.kernel.size)
            .unwrap_or_else(|_| panic!("Limine executable file size does not fit usize")),
        PAGE_BYTES,
    );
    let loaded_executable_start = usize::try_from(handoff.kernel.physical_base)
        .unwrap_or_else(|_| panic!("Limine executable physical base does not fit usize"));
    let loaded_executable_end = loaded_executable_start
        .checked_add(executable_bytes)
        .unwrap_or_else(|| panic!("Limine executable loaded range overflow"));
    let file_start = handoff.kernel.file_address;
    let file_end = file_start
        .checked_add(executable_bytes)
        .unwrap_or_else(|| panic!("Limine executable file range overflow"));
    let mut reserved = BootReservedRanges::new();
    reserved.reserve(loaded_executable_start..loaded_executable_end);
    reserved.reserve(file_start..file_end);
    reserved
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    helios_kernel::emit_panic_report::<PanicConsolePort>(info);
    helios_kernel::panic_log(info);
    loop {
        // SAFETY: `wfi` has no operands and touches no memory.
        unsafe {
            asm!("wfi", options(nomem, nostack, preserves_flags));
        }
    }
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
extern "C" fn wasmtime_tls_get(slot: usize) -> *mut u8 {
    let Some(runtime) = installed_processor_runtime() else {
        return core::ptr::null_mut();
    };
    runtime.wasmtime_tls.get(slot)
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
extern "C" fn wasmtime_tls_set(slot: usize, ptr: *mut u8) {
    current_processor_runtime().wasmtime_tls.set(slot, ptr);
}

/// The executing processor's guest stack-limit word, the location the
/// kernel's engines publish stack limits to
/// (`helios_hal::cpu::GUEST_STACK_LIMIT_OFFSET`).
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
extern "C" fn wasmtime_processor_stack_limit() -> *mut usize {
    current_processor_runtime().guest_stack_limit.as_ptr()
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
extern "C" fn wasmtime_init_traps(handler: helios_kernel::KernelNativeTrapHandler) -> i32 {
    helios_kernel::install_native_trap_handler(handler);
    0
}

/// The calling processor's timer, for the Wasmtime parking hooks.
#[cfg(target_os = "none")]
fn wasmtime_parking_timer() -> &'static Timer<Aarch64Cpu> {
    current_processor_runtime()
        .timer
        .get()
        .expect("AArch64 processor timer was read before it was installed")
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
extern "C" fn wasmtime_parking_wait(timeout_nanos: u64) -> bool {
    helios_kernel::park_wasmtime_waiter(wasmtime_parking_timer(), timeout_nanos)
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
extern "C" fn wasmtime_parking_unpark() {
    helios_kernel::unpark_wasmtime_waiters();
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
extern "C" fn wasmtime_monotonic_nanos() -> u64 {
    helios_kernel::wasmtime_monotonic_nanos(wasmtime_parking_timer())
}
