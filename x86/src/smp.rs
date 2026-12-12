extern crate alloc;

use acpi::sdt::madt::{Madt, MadtEntry};
use acpi::{AcpiTables, Handler, PciAddress, RawPhysicalMapping};
use alloc::alloc::{Layout, alloc_zeroed};
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::arch::x86_64::__cpuid;
use core::num::NonZeroUsize;

use core::arch::global_asm;
use core::ops::Range;
use core::ptr::NonNull;
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, compiler_fence,
};
use crossbeam_utils::CachePadded;
use helios_acpi::power::{AcpiResetError, AcpiS5Error, AcpiS5Shutdown};
use helios_artifact::ProbeAnswers;
use helios_hal::DeviceInventory;
use helios_hal::cpu::{GUEST_STACK_LIMIT_OFFSET, ProcessorId, Timebase};
use helios_hal::critical_section::ProcessorIdentity;
use helios_kernel::{
    CrossProcessorBarrier, InstructionSampler, LocalMemory, PerProcessor, SampleCapture, Timer,
    UserMemoryPool, WasmtimeTlsSlots,
};
use helios_x86_vmm::shootdown::{ShootdownHardware, TlbShootdownCoordinator, processor_bit};
use pci_types::ConfigRegionAccess;
use spin::Once;
use x86::apic::x2apic::X2APIC;
use x86::apic::xapic::{
    XAPIC_EOI, XAPIC_ESR, XAPIC_ICR0, XAPIC_ICR1, XAPIC_LVT_ERROR, XAPIC_LVT_TIMER, XAPIC_SVR,
    XAPIC_TIMER_CURRENT_COUNT, XAPIC_TIMER_DIV_CONF, XAPIC_TIMER_INIT_COUNT,
};
use x86::apic::{ApicControl, ApicId};
use x86::msr::{
    IA32_APIC_BASE, IA32_FS_BASE, IA32_X2APIC_CUR_COUNT, IA32_X2APIC_DIV_CONF, IA32_X2APIC_EOI,
    IA32_X2APIC_ESR, IA32_X2APIC_ICR, IA32_X2APIC_INIT_COUNT, IA32_X2APIC_LVT_ERROR,
    IA32_X2APIC_LVT_LINT0, IA32_X2APIC_LVT_TIMER, IA32_X2APIC_SIVR, rdmsr, wrmsr,
};
use x86_64::PhysAddr;
use x86_64::VirtAddr;
use x86_64::instructions::tlb;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::page_table::PageTableEntry;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageSize, PageTable, PageTableFlags, PhysFrame,
    Size2MiB, Size4KiB,
};

use crate::KERNEL_STACK_BYTES;
use crate::debug_state;
use crate::exceptions::{
    DeviceInterruptRoutes, EXCEPTION_STACK_BYTES, ProcessorIdt, ProcessorSegments,
};
use crate::extended_state::Xcr0;
use crate::hotplug::SciEvents;
use crate::ioapic::IoApics;
use crate::isolation::UserIsolation;
use crate::mtrr::Mtrrs;
use crate::pci::LegacyPciConfigAccess;
use crate::read_tsc;
use crate::watchdog::X86Watchdog;

pub(crate) const WAKEUP_PAGE_BYTES: usize = 4096;
pub(crate) const SIPI_MAX_PHYSICAL_ADDRESS: usize = 0x10_0000;
const AP_STARTUP_INIT_ASSERT_MICROS: u64 = 10_000;
const AP_STARTUP_INTER_IPI_MICROS: u64 = 200;
/// The calibration window, which is also the scheduler tick: the count
/// the timer runs down in this window is the periodic initial count.
const APIC_TIMER_CALIBRATION_MICROS: u64 = 10_000;
/// Timer interrupts per scheduler tick while instruction sampling runs.
///
/// The scheduler tick is 10 ms (100 Hz), ten times too coarse to split a
/// workload's time between functions, and raising it would also raise the
/// guest preemption rate and change how often guests yield. Sampling
/// therefore shortens the period by this factor and runs the scheduler's
/// work — guest preemption, kernel timer — on every tenth
/// interrupt only, so a profiled run keeps the scheduling an unprofiled
/// one has and is sampled at 1 kHz per processor.
const SAMPLES_PER_SCHEDULER_TICK: u32 = 10;
const APIC_TIMER_DIVIDE_BY_ONE: u32 = 0b1011;
const APIC_TIMER_MASKED: u64 = 1 << 16;
const APIC_TIMER_PERIODIC: u64 = 1 << 17;
const APIC_TIMER_MODE_MASK: u64 = 0b11 << 17;
const APIC_TIMER_VECTOR_MASK: u64 = 0xff;
/// `IA32_APIC_BASE` bit 10: enable x2APIC mode (Intel SDM Vol. 3A §10.12.5.1).
const APIC_BASE_X2APIC_ENABLE: u64 = 1 << 10;
/// `IA32_APIC_BASE` bit 11: APIC global enable (Intel SDM Vol. 3A §10.4.4).
const APIC_BASE_ENABLE: u64 = 1 << 11;
/// Local-APIC SVR bit 8: APIC software enable (Intel SDM Vol. 3A §10.9).
const APIC_SVR_ENABLE: u32 = 1 << 8;
const PAGE_BYTES: usize = 4096;

/// Hardware adapter binding [`TlbShootdownCoordinator`] to x86-64 `INVLPG`,
/// `CR3` reload, `RFLAGS.IF`, and local-APIC IPI delivery.
struct X86ShootdownHardware<'a> {
    apic_ids: &'a [u32],
}

impl ShootdownHardware for X86ShootdownHardware<'_> {
    fn current_processor(&self) -> ProcessorId {
        current_processor()
    }

    fn interrupts_enabled(&self) -> bool {
        x86_64::instructions::interrupts::are_enabled()
    }

    fn flush_all_local(&self) {
        tlb::flush_all();
    }

    fn flush_range_local(&self, start: usize, byte_len: usize) {
        flush_tlb_range_local(start, byte_len);
    }

    fn send_shootdown_ipi(&self, targets: usize, online_others: usize) {
        send_tlb_shootdown_ipi(targets, online_others, self.apic_ids);
    }
}

/// Platform-owned TLB-shootdown coordination state, owned by
/// [`X86PlatformState`] and reached through each processor's
/// [`ProcessorRuntime`].
///
/// Wraps [`TlbShootdownCoordinator`] (see `helios_x86_vmm::shootdown` for the
/// Dekker active-mask/generation concurrency contract and proofs) together
/// with the immutable MADT logical-id -> local-APIC-id table used to send
/// targeted unicast shootdown IPIs without waking parked idle processors.
pub(crate) struct TlbShootdown {
    coordinator: TlbShootdownCoordinator,
    apic_ids: Box<[u32]>,
}

impl TlbShootdown {
    fn new(apic_ids: Box<[u32]>) -> Self {
        let coordinator = TlbShootdownCoordinator::new(apic_ids.len());
        Self {
            coordinator,
            apic_ids,
        }
    }

    fn hardware(&self) -> X86ShootdownHardware<'_> {
        X86ShootdownHardware {
            apic_ids: &self.apic_ids,
        }
    }

    fn online_mask(&self) -> usize {
        self.coordinator.online_mask()
    }

    fn join(&self, processor: ProcessorId) {
        self.coordinator.join(&self.hardware(), processor);
    }

    fn leave(&self, processor: ProcessorId) {
        self.coordinator.leave(processor);
    }

    fn rejoin(&self, processor: ProcessorId) {
        self.coordinator.rejoin(&self.hardware(), processor);
    }

    fn enter_idle(&self) {
        self.coordinator.enter_idle(&self.hardware());
    }

    fn exit_idle(&self) {
        self.coordinator.exit_idle(&self.hardware());
    }

    fn broadcast(&self, start: usize, byte_len: usize) {
        self.coordinator
            .broadcast(&self.hardware(), start, byte_len);
    }

    fn handle_interrupt(&self) {
        self.coordinator.handle_interrupt(&self.hardware());
        local_apic_eoi();
    }
}

/// Platform-owned targeted cross-processor serializing barrier coordinator,
/// owned by [`X86PlatformState`] and reached through each processor's
/// [`ProcessorRuntime`].
///
/// Sends unicast [`crate::exceptions::SERIALIZE_IPI_INTERRUPT_VECTOR`] IPIs
/// strictly to processors in the caller's target mask, never waking parked
/// idle processors or interrupting unrelated address spaces.
pub(crate) struct ProcessorBarrier {
    coordinator: CrossProcessorBarrier,
    #[cfg(feature = "native-users")]
    apic_ids: Box<[u32]>,
}

impl ProcessorBarrier {
    fn new(apic_ids: &[u32]) -> Self {
        let coordinator = CrossProcessorBarrier::new(apic_ids.len());
        Self {
            coordinator,
            #[cfg(feature = "native-users")]
            apic_ids: apic_ids.into(),
        }
    }

    fn join(&self, processor: ProcessorId) {
        self.coordinator.join(processor);
    }

    fn leave(&self, processor: ProcessorId) {
        self.coordinator.leave(processor);
    }

    #[cfg(feature = "native-users")]
    fn synchronize(&self, target_mask: u64) {
        let current = current_processor();
        let interrupts_enabled = x86_64::instructions::interrupts::are_enabled();
        self.coordinator
            .synchronize(target_mask, current, interrupts_enabled, |target| {
                send_serialize_ipi(self.apic_ids[usize::from(target.id())]);
            });
    }

    fn handle_interrupt(&self) {
        self.coordinator.handle_interrupt(current_processor(), || {
            // Interrupt entry/exit via `iretq` (and `CR3` write on native
            // slice exit) is architecturally core-serializing on x86-64
            // (Intel SDM Vol. 3A §9.3); `SeqCst` fence orders memory accesses
            // prior to the ACK store.
            core::sync::atomic::fence(Ordering::SeqCst);
        });
        local_apic_eoi();
    }
}

/// The anchor the bootstrap processor runs on between its first Rust
/// instruction and [`activate_runtime`].
///
/// The bootstrap processor is singular and is always logical processor 0, so
/// one static anchor can answer both `fs:0` (its bootstrapping critical-section
/// identity) and `fs:8` (logical id `0`) before the heap and ACPI tables exist;
/// every application processor has a real runtime before it is started, and
/// the wakeup trampoline installs that runtime's address in `IA32_FS_BASE`
/// before the first compiler-generated instruction runs on it. This word
/// exists before the allocator that would otherwise own it, which is the whole
/// of why it is a `static`.
static BOOTSTRAP_ANCHOR: ProcessorAnchor = ProcessorAnchor::new(0);

/// The words the executing processor answers `fs`-relative loads with.
///
/// `IA32_FS_BASE` holds the address of the executing processor's anchor from
/// before that processor's first Rust instruction onwards, so the two
/// questions the kernel's hottest paths ask — which processor is this, and
/// which identity does it take critical sections with — are one load off `fs`
/// rather than an `rdmsr`, the way Linux's `this_cpu_*` reads `gs`. The layout
/// is `#[repr(C)]` and the offsets the loads use are asserted below against
/// `offset_of!`, so a field reordered here fails the build instead of
/// silently reading the wrong word.
///
/// # Concurrency
///
/// `identity` and `logical_id` are written once, by the bootstrap processor,
/// before the processor that reads them runs: `logical_id` when the runtime
/// is constructed, `identity` when [`build_boot_context`] has settled the
/// runtimes at their final addresses. Every read of them is the owning
/// processor reading its own anchor through its own `IA32_FS_BASE`.
/// `guest_stack_limit` follows [`GUEST_STACK_LIMIT_OFFSET`]'s contract: the
/// owning processor writes and reads it, any processor may store the
/// interrupt sentinel into it.
#[repr(C)]
pub(crate) struct ProcessorAnchor {
    /// Offset 0: the identity this processor answers a critical-section
    /// acquire with — its own runtime address once that runtime is installed,
    /// or a tagged local-APIC id while it is still bootstrapping. Never zero
    /// once the anchor is reachable through `IA32_FS_BASE`.
    identity: AtomicUsize,
    /// Offset 8: the logical processor index (`0` on [`BOOTSTRAP_ANCHOR`]).
    logical_id: u16,
    _reserved: [u16; 3],
    /// Offset 16: the stack limit of the guest running on this processor,
    /// which compiled guest code compares `rsp` against as
    /// `fs:[GUEST_STACK_LIMIT_OFFSET]`. Wasmtime owns its contents through
    /// `wasmtime_processor_stack_limit`.
    guest_stack_limit: AtomicUsize,
}

/// Byte offset of [`ProcessorAnchor::identity`] from `IA32_FS_BASE`.
const ANCHOR_IDENTITY_OFFSET: usize = 0;
/// Byte offset of [`ProcessorAnchor::logical_id`] from `IA32_FS_BASE`.
const ANCHOR_LOGICAL_ID_OFFSET: usize = 8;

const _: () = assert!(
    core::mem::offset_of!(ProcessorRuntime, anchor) == 0,
    "the processor anchor must sit at IA32_FS_BASE itself"
);
const _: () = assert!(
    core::mem::offset_of!(ProcessorAnchor, identity) == ANCHOR_IDENTITY_OFFSET,
    "the fs-relative identity load would read the wrong word"
);
const _: () = assert!(
    core::mem::offset_of!(ProcessorAnchor, logical_id) == ANCHOR_LOGICAL_ID_OFFSET,
    "the fs-relative logical-id load would read the wrong word"
);
const _: () = assert!(
    core::mem::offset_of!(ProcessorAnchor, guest_stack_limit) == GUEST_STACK_LIMIT_OFFSET as usize,
    "compiled guest code would compare its stack pointer against the wrong word"
);
const _: () = assert!(
    core::mem::offset_of!(ProcessorRuntime, wake_pending)
        / core::mem::align_of::<CachePadded<AtomicBool>>()
        != core::mem::offset_of!(ProcessorRuntime, started)
            / core::mem::align_of::<CachePadded<AtomicBool>>(),
    "wake_pending must not share a cache-padded block with owner-only fields"
);

#[repr(C)]
pub(crate) struct ProcessorRuntime {
    anchor: ProcessorAnchor,
    pub(crate) physical_memory_offset: usize,
    tsc_hz: u64,
    apic_mode: LocalApicMode,
    /// Platform-owned TLB-shootdown coordination state, published once in
    /// [`build_boot_context`] before any processor activates its runtime.
    tlb_shootdown: Once<&'static TlbShootdown>,
    /// Platform-owned cross-processor serializing barrier coordinator,
    /// published once in [`build_boot_context`].
    processor_barrier: Once<&'static ProcessorBarrier>,
    /// Shared Intel VT-x state published on BSP before any secondary starts.
    #[cfg(feature = "hv")]
    hv_hardware: Once<triomphe::Arc<crate::hv::Hardware>>,
    pub(crate) wasmtime_tls: WasmtimeTlsSlots,
    pub(crate) exception_idt: ProcessorIdt,
    /// The GDT and TSS this processor loads beside its IDT, and the
    /// exception and interrupt stacks the TSS names.
    pub(crate) segments: ProcessorSegments,
    /// Whether an external interrupt is being dispatched on this
    /// processor's interrupt stack, which holds exactly one frame at a
    /// time. Written by this processor only, from
    /// `exceptions::helios_x86_interrupt_dispatch`.
    pub(crate) interrupt_in_progress: AtomicBool,
    /// The page the boot-time page-fault probe in
    /// `exceptions::verify_page_fault_returns` expects to fault on; zero
    /// when no probe is running. Written by this processor only.
    pub(crate) probe_fault: AtomicUsize,
    /// The zeroed frame the probe staged for the page-fault dispatcher
    /// to map at `probe_fault`, as its direct-map address; zero when
    /// none is staged. Written by this processor only.
    pub(crate) probe_frame: AtomicUsize,
    /// The record of this processor's boot-time check that ring 0 can
    /// neither fetch from nor access a user page
    /// (`native::verify_user_isolation`).
    #[cfg(feature = "native-users")]
    pub(crate) isolation_probe: crate::native::IsolationProbe,
    timer: Once<Timer<crate::X86Cpu>>,
    program_service: Once<debug_state::ProgramService>,
    device_interrupts: Once<&'static DeviceInterruptRoutes>,
    /// The SCI's latch. Installed on the bootstrap processor only, the
    /// one processor the I/O APIC delivers the SCI to.
    sci_events: Once<&'static SciEvents>,
    local_timer_ready: AtomicBool,
    /// The instruction sampler this processor's timer feeds while
    /// instruction sampling runs.
    instruction_sampler: InstructionSampler,
    /// The periodic count of one scheduler tick, as calibrated when the
    /// timer was armed. Written by this processor only.
    scheduler_tick_count: AtomicU32,
    /// Whether the timer runs at the sampling period. Written by this
    /// processor only, from its timer interrupt.
    timer_sampling: AtomicBool,
    /// Sampling-period interrupts since the last scheduler tick. Written
    /// by this processor only, from its timer interrupt.
    samples_since_scheduler_tick: AtomicU32,
    /// Whether this processor has enabled its local APIC — the base
    /// MSR's enable bits and the spurious vector — which happens once,
    /// in [`attach_local_apic`], before the processor sends an IPI or
    /// ends an interrupt. Written by this processor only.
    local_apic_attached: AtomicBool,
    started: AtomicBool,
    /// Where this processor is in a stop and restart: [`STOP_RUNNING`],
    /// [`STOP_STOPPED`] or [`STOP_RESTARTING`]; see [`stop_current_processor`]
    /// for the handshake and which side writes each transition. Padded onto
    /// its own cache line because both the owning processor and a restarter
    /// write it.
    stop_state: CachePadded<AtomicU8>,
    /// The stack pointer `helios_x86_stop_current` saved the callee-saved
    /// context at. Written by this processor before it publishes
    /// [`STOP_STOPPED`], read by the restarter after it observes that.
    saved_stack: AtomicUsize,
    /// Set by [`X86PlatformState::publish_wake`] on the *target*
    /// processor before the wake IPI goes out, and cleared by
    /// `park_current` under masked interrupts. It closes the window
    /// between the run loop finding its queue empty and the `hlt` that
    /// parks: a wake published in that window is observed instead of
    /// slept through. AArch64 and RISC-V carry the same latch for the same
    /// reason (`aarch64/src/lib.rs`, `riscv/src/lib.rs`).
    ///
    /// Padded onto its own cache line so remote processors writing it never
    /// false-share with the owner-only fields above.
    wake_pending: CachePadded<AtomicBool>,
}

impl ProcessorAnchor {
    /// The anchor of a runtime that has not been placed at its final address
    /// yet; [`publish_anchor_identities`] fills the identity in.
    const fn new(logical_id: u16) -> Self {
        Self {
            identity: AtomicUsize::new(0),
            logical_id,
            _reserved: [0; 3],
            guest_stack_limit: AtomicUsize::new(usize::MAX),
        }
    }
}

impl ProcessorRuntime {
    pub(crate) fn logical_id(&self) -> u16 {
        self.anchor.logical_id
    }

    pub(crate) fn tlb_shootdown(&self) -> &'static TlbShootdown {
        self.tlb_shootdown
            .get()
            .copied()
            .expect("x86 TLB shootdown state was read before build_boot_context published it")
    }

    pub(crate) fn processor_barrier(&self) -> &'static ProcessorBarrier {
        self.processor_barrier.get().copied().expect(
            "x86 cross-processor barrier state was read before build_boot_context published it",
        )
    }

    #[cfg(feature = "hv")]
    pub(crate) fn hv_hardware(&self) -> Option<&triomphe::Arc<crate::hv::Hardware>> {
        self.hv_hardware.get()
    }

    /// Takes the pending wake, if there is one.
    ///
    /// Called by `park_current` with interrupts masked, so a wake
    /// published after this returns `false` arrives as a pending
    /// interrupt that the halt completes on rather than a store this
    /// processor has already stopped looking at.
    pub(crate) fn take_wake_pending(&self) -> bool {
        self.wake_pending.swap(false, Ordering::AcqRel)
    }

    /// Marks an external-interrupt dispatch as running on this
    /// processor's interrupt stack, asserting that none already is. The
    /// stack holds one frame at a time and a second dispatch would
    /// overwrite the first: every external vector arrives through an
    /// interrupt gate, which clears IF on delivery, and no handler
    /// re-enables it, so the flag may only be set once at a time. Only
    /// this processor touches it, which makes `Relaxed` the whole
    /// ordering it needs.
    pub(crate) fn begin_interrupt_dispatch(&self, vector: u64) {
        assert!(
            !self.interrupt_in_progress.swap(true, Ordering::Relaxed),
            "x86 interrupt vector {vector:#x} was delivered while an interrupt was already \
             in progress on this processor's interrupt stack"
        );
    }

    /// Marks the interrupt stack free again; see
    /// [`Self::begin_interrupt_dispatch`].
    pub(crate) fn end_interrupt_dispatch(&self) {
        self.interrupt_in_progress.store(false, Ordering::Relaxed);
    }
}

pub(crate) struct BootContext {
    platform: Arc<X86PlatformState>,
    xcr0: Xcr0,
    /// The bootstrap processor's answer to every ISA level feature, taken
    /// after it programmed XCR0. Immutable; each secondary compares its own.
    isa_answers: ProbeAnswers,
    /// The bootstrap processor's MTRRs, read once from what firmware
    /// programmed; every processor the kernel starts loads them.
    mtrrs: Mtrrs,
}

/// Reset action prepared on the bootstrap processor from the ACPI FADT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum X86ResetAction {
    /// FADT `RESET_REG` in System I/O space (ACPI 6.5 §4.8.3.6).
    SystemIo { port: u16, value: u8 },
    /// FADT `RESET_REG` in System Memory space, mapped into HHDM at boot.
    SystemMemory { virtual_address: usize, value: u8 },
    /// Legacy 8042 keyboard-controller CPU reset pulse (`0x64` <- `0xfe`).
    KeyboardController8042,
}

pub(crate) struct X86PlatformState {
    /// The bootstrap processor's kernel isolation, which every other
    /// processor matches (`isolation`). Immutable.
    user_isolation: UserIsolation,
    /// TSC reading anchored at boot (or re-anchored at hibernate resume).
    tsc_base: AtomicU64,
    /// Monotonic tick offset added to `read_tsc().saturating_sub(tsc_base)` so
    /// [`Cpu::now`] continues strictly forward across hibernate/resume.
    timebase_offset: AtomicU64,
    timebase: Timebase,
    physical_memory_offset: usize,
    debug_state: debug_state::RuntimeState,
    watchdog: X86Watchdog,
    io_apics: IoApics,
    /// Platform-owned TLB-shootdown coordination state, shared by every
    /// processor through [`ProcessorRuntime::tlb_shootdown`].
    tlb_shootdown: TlbShootdown,
    /// Platform-owned targeted serializing barrier state, shared by every
    /// processor through [`ProcessorRuntime::processor_barrier`].
    processor_barrier: ProcessorBarrier,
    /// One slot per possible processor, present or not, in memory of the
    /// processor's node. Index: logical processor id.
    processors: PerProcessor<ProcessorSlot>,
    wakeup_page: Option<WakeupPage>,
    boot_context: AtomicPtr<BootContext>,
    /// Serialises use of the one wakeup page: a start or restart patches
    /// it, sends INIT/SIPI and holds this until the target has read the
    /// patched words, so two launches never overwrite each other's.
    wakeup_lock: spin::Mutex<()>,
    /// ACPI S5 soft-off discovery outcome from the bootstrap processor.
    acpi_s5: Once<Result<AcpiS5Shutdown, AcpiS5Error>>,
    /// ACPI/legacy reset discovery outcome from the bootstrap processor.
    acpi_reset: Once<Result<X86ResetAction, AcpiResetError>>,
    /// Platform device inventory discovered on the bootstrap processor before
    /// any secondary processor starts.
    devices: Once<DeviceInventory>,
    /// Intel VT-x hypervisor factory, populated on BSP when VMX+EPT+preemption
    /// timer are available.
    #[cfg(feature = "hv")]
    hypervisor: Once<crate::hv::Hypervisor>,
    #[cfg(helios_hv_self_test)]
    hv_test: crate::hv::self_test::Remote,
    /// Shared executor group built once on the bootstrap processor and passed
    /// explicitly to every processor's kernel initialization.
    executor_group: helios_kernel::ExecutorGroup,
}

struct ProcessorSlot {
    apic_id: u32,
    /// Whether the MADT listed this processor as enabled when the machine
    /// booted. A slot that is not present is possible and online-capable:
    /// boot builds it and never starts it.
    present_at_boot: bool,
    runtime: ProcessorRuntime,
    stack_top: usize,
}

struct WakeupPage {
    physical_start: usize,
    virtual_start: usize,
}

#[derive(Clone)]
pub(crate) struct PhysicalOffsetAcpiHandler {
    pub(crate) physical_memory_offset: usize,
    pub(crate) tsc_base: u64,
    pub(crate) timebase: Timebase,
}

/// The handler the machine's AML interpreter runs through: this
/// backend's, with every `Notify` queued for processor hotplug.
pub(crate) type NotifyingAcpiHandler = helios_acpi::NotifyRecorder<PhysicalOffsetAcpiHandler>;

/// The machine's one AML namespace, built at bring-up from the DSDT and
/// every SSDT and kept for the processor-hotplug task.
pub(crate) type AcpiNamespace = helios_acpi::Interpreter<NotifyingAcpiHandler>;

/// A processor the MADT describes that the machine can run: a Local APIC
/// or x2APIC entry that is enabled, or that firmware may enable later.
pub(crate) struct PossibleProcessor {
    pub(crate) apic_id: u32,
    /// The entry's enabled flag: the processor exists now. Without it the
    /// processor is possible but not present until firmware hot-adds it.
    pub(crate) present: bool,
}

/// The MADT's possible processors in table order, the first being the
/// bootstrap processor.
///
/// An enabled entry is present. Whether a disabled entry is a processor
/// firmware may hot-add depends on the table's revision: ACPI 6.3
/// (MADT revision 5) added the online-capable flag and made a disabled
/// entry without it unusable, while earlier revisions list every possible
/// processor as a disabled entry with no flag at all — QEMU's MADT is
/// revision 3 and marks each processor beyond `-smp` that way
/// (`hw/i386/acpi-common.c`, `pc_madt_cpu_entry`).
///
/// Iterates the table without allocating, so it can size the bootstrap
/// allocator before the heap exists.
pub(crate) fn possible_processors(
    madt: core::pin::Pin<&Madt>,
) -> impl Iterator<Item = PossibleProcessor> + '_ {
    const LAPIC_ENABLED: u32 = 1 << 0;
    const LAPIC_ONLINE_CAPABLE: u32 = 1 << 1;
    // ACPI 6.3, 5.2.12.2: the revision that defines the online-capable flag.
    const ONLINE_CAPABLE_REVISION: u8 = 5;

    let online_capable_defined = madt.header.revision >= ONLINE_CAPABLE_REVISION;
    madt.entries().filter_map(move |entry| {
        let (apic_id, flags) = match entry {
            MadtEntry::LocalApic(apic) => (u32::from(apic.apic_id), apic.flags),
            MadtEntry::LocalX2Apic(apic) => (apic.x2apic_id, apic.flags),
            _ => return None,
        };
        let present = flags & LAPIC_ENABLED != 0;
        let possible = present || !online_capable_defined || flags & LAPIC_ONLINE_CAPABLE != 0;
        possible.then_some(PossibleProcessor { apic_id, present })
    })
}

pub(crate) fn build_boot_context(
    rsdp_address: usize,
    handler: PhysicalOffsetAcpiHandler,
    wakeup_page: Option<Range<usize>>,
    debug_state: debug_state::RuntimeState,
    xcr0: Xcr0,
    user_isolation: UserIsolation,
    pool: &'static UserMemoryPool,
) -> &'static BootContext {
    let tsc_hz = handler.timebase.frequency();
    // SAFETY: `rsdp_address` is the RSDP physical address from Limine, and
    // `from_rsdp` validates its signature and checksum before reading tables
    // through `PhysicalOffsetAcpiHandler`.
    let tables = unsafe { AcpiTables::from_rsdp(handler.clone(), rsdp_address) }
        .unwrap_or_else(|error| panic!("failed to parse ACPI tables: {error:?}"));
    let watchdog = crate::watchdog::discover(&tables, handler.physical_memory_offset);
    let apic_mode = LocalApicMode::probe(handler.physical_memory_offset);
    let io_apics = crate::ioapic::discover(&tables, handler.physical_memory_offset);
    let madt = tables
        .find_table::<Madt>()
        .unwrap_or_else(|| panic!("ACPI tables did not expose an MADT"));
    // The same possible set, in the same order, the kernel was primed with
    // (`MadtProcessors`), so a logical id names the same processor in
    // every per-processor and per-node structure.
    let possible: alloc::vec::Vec<PossibleProcessor> = possible_processors(madt.get()).collect();
    let boot_processor = possible
        .first()
        .unwrap_or_else(|| panic!("MADT did not list any possible processors"));
    assert!(
        boot_processor.present,
        "MADT lists the bootstrap processor apic_id={} as not enabled",
        boot_processor.apic_id
    );
    assert_eq!(
        pool.locality().processor_count(),
        possible.len(),
        "the kernel was primed for {} processors and the MADT names {} possible",
        pool.locality().processor_count(),
        possible.len()
    );
    // Each processor's slot, its exception stacks and, for a secondary,
    // its kernel stack are carved from the memory of the node the
    // processor is on. A possible processor that is not present still
    // gets its slot, stacks and runtime on the node the SRAT gives it, so
    // that bringing it online later is the start path a never-run
    // processor takes; boot only skips starting it. Processor 0 is the
    // bootstrap processor, which keeps the stack the bootloader gave it.
    let processors = PerProcessor::new(pool, |processor, local| {
        let index = usize::from(processor.id());
        let possible_processor = possible
            .get(index)
            .unwrap_or_else(|| panic!("the MADT names no possible processor {index}"));
        let stack_top = if index == 0 {
            0
        } else {
            carve_aligned_zeroed(local, KERNEL_STACK_BYTES, 16) + KERNEL_STACK_BYTES
        };
        ProcessorSlot {
            apic_id: possible_processor.apic_id,
            present_at_boot: possible_processor.present,
            runtime: ProcessorRuntime {
                anchor: ProcessorAnchor::new(processor.id()),
                physical_memory_offset: handler.physical_memory_offset,
                tsc_hz,
                apic_mode,
                tlb_shootdown: Once::new(),
                processor_barrier: Once::new(),
                #[cfg(feature = "hv")]
                hv_hardware: Once::new(),
                wasmtime_tls: WasmtimeTlsSlots::new(),
                exception_idt: ProcessorIdt::new(),
                segments: ProcessorSegments::new(
                    exception_stack(local),
                    exception_stack(local),
                    exception_stack(local),
                ),
                interrupt_in_progress: AtomicBool::new(false),
                probe_fault: AtomicUsize::new(0),
                probe_frame: AtomicUsize::new(0),
                #[cfg(feature = "native-users")]
                isolation_probe: crate::native::IsolationProbe::new(),
                timer: Once::new(),
                program_service: Once::new(),
                device_interrupts: Once::new(),
                sci_events: Once::new(),
                local_timer_ready: AtomicBool::new(false),
                instruction_sampler: debug_state.instruction_sampler(),
                scheduler_tick_count: AtomicU32::new(0),
                timer_sampling: AtomicBool::new(false),
                samples_since_scheduler_tick: AtomicU32::new(0),
                local_apic_attached: AtomicBool::new(false),
                started: AtomicBool::new(false),
                stop_state: CachePadded::new(AtomicU8::new(STOP_RUNNING)),
                saved_stack: AtomicUsize::new(0),
                wake_pending: CachePadded::new(AtomicBool::new(false)),
            },
            stack_top,
        }
    });
    let wakeup_page = if processors.len() > 1 {
        let wakeup_page =
            wakeup_page.unwrap_or_else(|| panic!("x86 SMP startup requires a wakeup page"));
        Some(WakeupPage {
            physical_start: wakeup_page.start,
            virtual_start: wakeup_page
                .start
                .checked_add(handler.physical_memory_offset)
                .unwrap_or_else(|| panic!("x86 wakeup page virtual address overflow")),
        })
    } else {
        None
    };
    publish_anchor_identities(&processors);
    let apic_ids: Box<[u32]> = possible.iter().map(|processor| processor.apic_id).collect();
    let processor_barrier = ProcessorBarrier::new(&apic_ids);
    let tlb_shootdown = TlbShootdown::new(apic_ids);
    let executor_group = helios_kernel::ExecutorGroup::new(pool);
    debug_state.install_executor_group(executor_group);
    let platform = Arc::new(X86PlatformState {
        user_isolation,
        tsc_base: AtomicU64::new(handler.tsc_base),
        timebase_offset: AtomicU64::new(0),
        timebase: handler.timebase,
        physical_memory_offset: handler.physical_memory_offset,
        debug_state,
        watchdog,
        io_apics,
        tlb_shootdown,
        processor_barrier,
        processors,
        wakeup_page,
        boot_context: AtomicPtr::new(core::ptr::null_mut()),
        wakeup_lock: spin::Mutex::new(()),
        acpi_s5: Once::new(),
        acpi_reset: Once::new(),
        devices: Once::new(),
        #[cfg(feature = "hv")]
        hypervisor: Once::new(),
        #[cfg(helios_hv_self_test)]
        hv_test: crate::hv::self_test::Remote::new(),
        executor_group,
    });
    if let Some(wakeup_page) = platform.wakeup_page.as_ref() {
        prepare_wakeup_page(&platform, wakeup_page);
    }
    let context: &'static BootContext = Box::leak(Box::new(BootContext {
        platform,
        xcr0,
        isa_answers: crate::probe_isa_answers(),
        mtrrs: Mtrrs::capture(),
    }));
    let shootdown = &context.platform.tlb_shootdown;
    let barrier = &context.platform.processor_barrier;
    for (_, slot) in context.platform.processors.iter() {
        slot.runtime.tlb_shootdown.call_once(|| shootdown);
        slot.runtime.processor_barrier.call_once(|| barrier);
    }
    context
        .platform
        .boot_context
        .store(context as *const _ as *mut _, Ordering::Release);
    context
}

/// Records each runtime's own address in its anchor, once the boxed slice has
/// put every runtime where it will stay.
///
/// The identity has to be the runtime's final address — it is what
/// [`current_runtime`] dereferences and what the critical section uses as its
/// owner key — and a runtime that is still being built is one move away from
/// going elsewhere. A [`PerProcessor`] block never moves once it exists, but
/// it is only shared once built, so the identity is stored through the
/// anchor's atomic; no other processor is running yet to read it.
fn publish_anchor_identities(processors: &PerProcessor<ProcessorSlot>) {
    for (_, slot) in processors.iter() {
        let address = core::ptr::from_ref(&slot.runtime) as usize;
        slot.runtime
            .anchor
            .identity
            .store(address, Ordering::Relaxed);
    }
}

/// Points the bootstrap processor's `IA32_FS_BASE` at [`BOOTSTRAP_ANCHOR`].
///
/// Called as the first statement of the kernel's Rust entry point, because
/// every line after it may read `fs:0`. The anchor carries a tagged local-APIC
/// id rather than a runtime address: the ACPI tables that name this processor,
/// and the heap the runtimes live in, do not exist yet, and a bootstrapping
/// identity is exactly what [`ProcessorIdentity`] has for that.
pub(crate) fn install_bootstrap_anchor() {
    let identity = ProcessorIdentity::bootstrapping(current_apic_id() as usize);
    BOOTSTRAP_ANCHOR
        .identity
        .store(identity.raw(), Ordering::Relaxed);
    // SAFETY: `BOOTSTRAP_ANCHOR` is a `'static` `ProcessorAnchor` and
    // `IA32_FS_BASE` is architectural on x86-64.
    unsafe {
        wrmsr(IA32_FS_BASE, core::ptr::from_ref(&BOOTSTRAP_ANCHOR) as u64);
    }
}

pub(crate) fn activate_runtime(runtime: &ProcessorRuntime) {
    // SAFETY: `runtime` points to this processor's `'static` `ProcessorSlot`
    // anchor (`anchor` at offset 0), and `IA32_FS_BASE` is architectural.
    unsafe {
        wrmsr(IA32_FS_BASE, runtime as *const _ as u64);
    }
    runtime.started.store(true, Ordering::Release);
}

/// Adds the calling processor to the set every TLB shootdown waits on.
///
/// Called immediately before the processor enables interrupts, once it
/// can take the shootdown IPI, and never earlier; the contract is on
/// [`TlbShootdown`]. A processor has touched no user page it did not unmap
/// itself before this point, so joining late leaves no translation
/// unflushed.
pub(crate) fn join_shootdown_targets() {
    let runtime = current_runtime();
    let processor = current_processor();
    runtime.tlb_shootdown().join(processor);
    runtime.processor_barrier().join(processor);
}

/// Marks the calling processor as parked idle so subsequent TLB shootdowns
/// skip sending it IPIs. Must be called with local interrupts masked, right
/// before `sti; hlt; cli`.
pub(crate) fn enter_idle_tlb() {
    current_runtime().tlb_shootdown().enter_idle();
}

/// Marks the calling processor as active again after waking from halt and
/// flushes its local TLB if any shootdown generation advanced while it was
/// parked. Must be called with local interrupts masked, right after `cli` and
/// before re-enabling interrupts.
pub(crate) fn exit_idle_tlb() {
    current_runtime().tlb_shootdown().exit_idle();
}

// Stopping and restarting a processor.
//
// A processor's `stop_state` moves through three values, each transition
// written by exactly one side:
//
//   STOP_RUNNING    --(departing, `halt_stopped`)-->  STOP_STOPPED
//   STOP_STOPPED    --(restarter, compare-exchange)-> STOP_RESTARTING
//   STOP_RESTARTING --(restarted, `resume_current_rust`)--> STOP_RUNNING
//
// `stop_current_processor` runs on the departing processor with the
// kernel's teardown done. It masks the local APIC timer, leaves the
// shootdown target set under `TlbShootdown::broadcast_lock` (with interrupts still
// enabled, so a broadcast that already counts it as a target is
// acknowledged while the lock is awaited), masks interrupts, pushes the
// callee-saved registers, records the stack pointer in `saved_stack`, and
// only then publishes `STOP_STOPPED` and halts with interrupts masked.
// Everything the resumed processor needs is therefore in memory before a
// restarter can observe `STOP_STOPPED`, and a restart that arrives
// earlier waits for it (`X86PlatformState::restart_processor`); one that
// arrives between the publication and the `hlt` is harmless, because the
// processor executes nothing but the halt loop by then and INIT resets it
// wherever it is.
//
// The restarter sends INIT/SIPI through the same wakeup page a first
// start uses, entering `resume_current_rust` on the stack just below the
// saved context. That function re-seeds what INIT reset — XCR0, the local
// APIC, GDT, TSS and IDT (`IA32_FS_BASE` was written by the trampoline) —
// and the page-attribute table, which only RESET clears but which a vCPU
// firmware ejected and re-added starts from,
// rejoins the shootdown set after a full local TLB flush, publishes
// `STOP_RUNNING` and restores the saved MXCSR, x87 control word and
// registers, which returns from
// `stop_current_processor` on the original stack. The local APIC timer is
// left disarmed: the kernel's `set_deadline` arms it again, the way it
// armed it the first time.

/// The processor is running kernel code, or has not stopped yet.
const STOP_RUNNING: u8 = 0;
/// The processor saved its context and is, or is about to be, halted.
const STOP_STOPPED: u8 = 1;
/// A restarter claimed the stop and has sent, or is sending, INIT/SIPI.
const STOP_RESTARTING: u8 = 2;

global_asm!(include_str!("stop.S"));

unsafe extern "C" {
    /// Saves the callee-saved context, stores its stack pointer through
    /// the first argument and halts through [`helios_x86_halt_stopped`];
    /// returns when [`helios_x86_resume_current`] resumes it.
    fn helios_x86_stop_current(saved_stack: *mut usize, stop_state: *const AtomicU8);
    /// Pops the context saved at the given stack pointer and returns into
    /// the caller of [`helios_x86_stop_current`].
    fn helios_x86_resume_current(saved_stack: usize) -> !;
}

/// Takes the executing processor out of service until
/// [`X86PlatformState::restart_processor`] restarts it, and returns once
/// it has, on the same stack. Interrupts are enabled again on return.
///
/// # Concurrency
///
/// Runs on the departing processor only, with interrupts enabled and no
/// lock held. The handshake is described above; the shootdown set is the
/// only state shared with other processors besides `stop_state`.
pub(crate) fn stop_current_processor() {
    assert!(
        x86_64::instructions::interrupts::are_enabled(),
        "x86 stop_current was entered with interrupts masked: leaving the shootdown set \
         would not be able to acknowledge a broadcast that already counts this processor"
    );
    let runtime = current_runtime();
    assert_eq!(
        runtime.stop_state.load(Ordering::Relaxed),
        STOP_RUNNING,
        "x86 processor {} stopped while already stopped",
        runtime.logical_id()
    );
    runtime.mask_local_timer();
    leave_shootdown_targets();
    x86_64::instructions::interrupts::disable();
    #[cfg(feature = "hv")]
    let _vmx_quiesced = crate::hv::teardown_current_processor();
    compiler_fence(Ordering::SeqCst);
    // SAFETY: the context saved here is popped by `resume_current_rust` on
    // this same processor, on this same stack, which nothing else touches
    // while the processor is stopped.
    unsafe {
        helios_x86_stop_current(runtime.saved_stack.as_ptr(), &*runtime.stop_state);
    }
    x86_64::instructions::interrupts::enable();
}

/// Publishes the stop and halts, on the stack under the saved context.
/// Never returns: a restart resets the processor and enters
/// [`resume_current_rust`] instead.
#[unsafe(no_mangle)]
extern "C" fn helios_x86_halt_stopped(stop_state: *const AtomicU8) -> ! {
    // SAFETY: `stop_current_processor` passes its own runtime's stop word,
    // which lives as long as the processor table.
    let stop_state = unsafe { &*stop_state };
    stop_state.store(STOP_STOPPED, Ordering::Release);
    loop {
        // SAFETY: interrupts are masked, so only NMI, SMI and INIT end the
        // halt, and INIT is the restart.
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

/// The entry a restarted processor runs, called by the wakeup trampoline
/// on the stack under the saved context, with interrupts masked and
/// `IA32_FS_BASE` already addressing this processor's anchor.
pub(crate) extern "C" fn resume_current_rust(
    boot: *const BootContext,
    runtime: *const ProcessorRuntime,
) -> ! {
    // SAFETY: the wakeup trampoline passes the leaked `'static` `BootContext`
    // pointer patched into the wakeup page.
    let boot = unsafe { &*boot };
    // SAFETY: the wakeup trampoline passes this processor's `'static`
    // `ProcessorRuntime` pointer patched into the wakeup page.
    let runtime = unsafe { &*runtime };
    assert_eq!(
        current_processor(),
        ProcessorId::new(runtime.logical_id()),
        "x86 restarted processor entered Rust without its processor identity seeded"
    );
    crate::extended_state::enable_on_secondary_processor(boot.xcr0());
    boot.user_isolation().enable_on_secondary_processor();
    // INIT keeps the page-attribute table, but a vCPU firmware ejected
    // and added again starts from RESET, whose table maps no type
    // write-combined; this is the table a first start programs.
    crate::memory_type::program_page_attribute_table();
    // The same holds for the MTRRs: RESET clears them, INIT keeps them,
    // and loading them again is idempotent.
    boot.mtrrs().apply();
    // The same holds for what it offers: a re-added vCPU is a new one,
    // and guest code compiled for the bootstrap processor's level runs
    // on it.
    assert_eq!(
        crate::probe_isa_answers(),
        boot.isa_answers(),
        "x86 processor {} came back answering the ISA level features differently from the \
         bootstrap processor",
        runtime.logical_id()
    );
    // The trampoline has read every patched word by now, so the wakeup
    // page is free for the next launch.
    assert_eq!(
        runtime.stop_state.swap(STOP_RUNNING, Ordering::AcqRel),
        STOP_RESTARTING,
        "x86 processor {} resumed without a restart claiming its stop",
        runtime.logical_id()
    );
    runtime.reset_local_apic_state();
    runtime.attach_local_apic();
    crate::exceptions::install_for_current_processor();
    #[cfg(feature = "hv")]
    if let Some(hv) = boot.platform().hypervisor() {
        hv.enable_on_current_processor();
    }
    rejoin_shootdown_targets();
    let saved_stack = runtime.saved_stack.load(Ordering::Acquire);
    // SAFETY: `saved_stack` is where `helios_x86_stop_current` pushed this
    // processor's context; nothing has run on the stack above it since.
    unsafe { helios_x86_resume_current(saved_stack) }
}

/// Removes the calling processor from the set every TLB shootdown waits
/// on, under the lock a broadcast holds from publication to its last
/// acknowledgement. Taking the lock waits out a broadcast that already
/// counted this processor, which is acknowledged meanwhile because the
/// caller's interrupts are enabled; once it is held, no broadcast is in
/// flight and none that starts later targets this processor.
fn leave_shootdown_targets() {
    let runtime = current_runtime();
    let processor = current_processor();
    runtime.tlb_shootdown().leave(processor);
    runtime.processor_barrier().leave(processor);
}

/// Joins the shootdown set again after a stop, with a full local TLB
/// flush done under the lock: translations this processor cached while
/// it was stopped or restarting were not covered by any broadcast, and
/// every broadcast that starts after the lock is released counts it.
/// The processor is not a target while it takes the lock with interrupts
/// masked, so it cannot hold up a broadcaster.
fn rejoin_shootdown_targets() {
    let runtime = current_runtime();
    let processor = current_processor();
    runtime.tlb_shootdown().rejoin(processor);
    runtime.processor_barrier().join(processor);
}

/// The identity word at `fs:0`.
///
/// # Safety of the load
///
/// `IA32_FS_BASE` addresses a [`ProcessorAnchor`] on every processor from
/// before its first Rust instruction: the bootstrap processor installs
/// [`BOOTSTRAP_ANCHOR`] in [`install_bootstrap_anchor`], and an application
/// processor's runtime address is written by the wakeup trampoline
/// (`secondary_wakeup.S`) before it calls into Rust at all.
#[inline(always)]
fn anchor_identity_word() -> usize {
    let word: usize;
    // SAFETY: `IA32_FS_BASE` points to this processor's `ProcessorAnchor`
    // (`BOOTSTRAP_ANCHOR` or its slot's `ProcessorRuntime`) before any Rust
    // instruction calls this, and `ANCHOR_IDENTITY_OFFSET` is verified above.
    unsafe {
        core::arch::asm!(
            "mov {word}, fs:[{offset}]",
            word = out(reg) word,
            offset = const ANCHOR_IDENTITY_OFFSET,
            options(nostack, preserves_flags, readonly),
        );
    }
    word
}

/// The logical processor index at `fs:8`; see [`anchor_identity_word`] for why
/// the load is always addressable.
#[inline(always)]
fn anchor_logical_id() -> u16 {
    let logical_id: u16;
    // SAFETY: `IA32_FS_BASE` points to this processor's `ProcessorAnchor`, and
    // `ANCHOR_LOGICAL_ID_OFFSET` is verified by a compile-time `offset_of!`.
    unsafe {
        core::arch::asm!(
            "mov {logical_id:x}, fs:[{offset}]",
            logical_id = out(reg) logical_id,
            offset = const ANCHOR_LOGICAL_ID_OFFSET,
            options(nostack, preserves_flags, readonly),
        );
    }
    logical_id
}

pub(crate) fn current_runtime() -> &'static ProcessorRuntime {
    let runtime = current_identity()
        .runtime_address()
        .unwrap_or_else(|| panic!("x86 processor runtime was not installed before use"));
    // SAFETY: `ProcessorIdentity::runtime_address` is populated by
    // `publish_anchor_identities` from `&slot.runtime` inside the leaked
    // `'static` `BootContext`.
    unsafe { &*(runtime.get() as *const ProcessorRuntime) }
}

/// The executing processor's guest stack-limit word.
///
/// Read through the runtime rather than `fs` because Wasmtime needs the
/// word's address, which an `fs`-relative load cannot produce. A guest only
/// runs once this processor's runtime is installed.
pub(crate) fn current_guest_stack_limit() -> &'static AtomicUsize {
    &current_runtime().anchor.guest_stack_limit
}

pub(crate) fn current_processor() -> ProcessorId {
    ProcessorId::new(anchor_logical_id())
}

/// The identity this processor answers critical-section acquires with.
///
/// A processor takes critical sections from its first instruction, well before
/// [`activate_runtime`] publishes its runtime address, and several application
/// processors run that prologue concurrently. Every processor therefore carries
/// an anchor from the start: the bootstrap processor's holds a tagged local-APIC
/// id until its runtime exists, and an application processor's is its runtime,
/// installed by the wakeup trampoline. Sharing one value across processors would
/// make a second processor's acquire look like the first processor's nested
/// re-acquire.
pub(crate) fn current_identity() -> ProcessorIdentity {
    let word = NonZeroUsize::new(anchor_identity_word())
        .unwrap_or_else(|| panic!("x86 processor anchor was read before it carried an identity"));
    ProcessorIdentity::from_raw(word)
}

/// The local APIC id of the executing processor, from the topology leaf when
/// the CPU publishes one and the legacy 8-bit initial APIC id otherwise.
fn current_apic_id() -> u32 {
    let max_basic_leaf = __cpuid(0).eax;
    if max_basic_leaf >= 0x0b {
        let topology = __cpuid(0x0b);
        return topology.edx;
    }

    __cpuid(1).ebx >> 24
}

impl ProcessorRuntime {
    pub(crate) fn install_timer(&self, timer: Timer<crate::X86Cpu>) {
        assert!(
            self.timer.get().is_none(),
            "x86 processor timer was installed more than once"
        );
        self.timer.call_once(|| timer);
    }

    pub(crate) fn timer(&self) -> &Timer<crate::X86Cpu> {
        self.timer
            .get()
            .expect("x86 processor timer was read before it was installed")
    }

    pub(crate) fn install_program_service(&self, service: debug_state::ProgramService) {
        assert!(
            self.program_service.get().is_none(),
            "x86 processor program service was installed more than once"
        );
        self.program_service.call_once(|| service);
    }

    pub(crate) fn ensure_local_timer(&self, vector: u8) {
        if self
            .local_timer_ready
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            enable_local_scheduler_timer(vector);
        }
    }

    /// The instruction-sampling half of a timer interrupt. Answers whether
    /// the interrupt is also a scheduler tick.
    ///
    /// Outside sampling every interrupt is a scheduler tick. A scheduler
    /// tick that finds sampling started shortens the period to
    /// [`SAMPLES_PER_SCHEDULER_TICK`] interrupts per tick; from then on
    /// each interrupt records the interrupted address, and every
    /// [`SAMPLES_PER_SCHEDULER_TICK`]th is the scheduler tick, which
    /// restores the period once sampling has stopped. The period changes
    /// only on a scheduler tick, so the scheduler's cadence never shifts.
    fn sample_timer_tick(&self, interrupted: usize) -> bool {
        if !self.timer_sampling.load(Ordering::Relaxed) {
            if self.instruction_sampler.sampling() {
                self.samples_since_scheduler_tick
                    .store(0, Ordering::Relaxed);
                self.timer_sampling.store(true, Ordering::Relaxed);
                self.set_timer_count(
                    self.scheduler_tick_count.load(Ordering::Relaxed) / SAMPLES_PER_SCHEDULER_TICK,
                );
            }
            return true;
        }
        self.instruction_sampler.record(interrupted);
        let samples = self.samples_since_scheduler_tick.load(Ordering::Relaxed) + 1;
        if samples < SAMPLES_PER_SCHEDULER_TICK {
            self.samples_since_scheduler_tick
                .store(samples, Ordering::Relaxed);
            return false;
        }
        self.samples_since_scheduler_tick
            .store(0, Ordering::Relaxed);
        if !self.instruction_sampler.sampling() {
            self.timer_sampling.store(false, Ordering::Relaxed);
            self.set_timer_count(self.scheduler_tick_count.load(Ordering::Relaxed));
        }
        true
    }

    /// Rewrites this processor's periodic initial count, which restarts
    /// the countdown at `count`.
    fn set_timer_count(&self, count: u32) {
        assert!(count != 0, "x86 local APIC timer period would be zero");
        match self.apic_mode {
            LocalApicMode::X2Apic => {
                // SAFETY: `apic_mode` is x2APIC and the local APIC is attached,
                // so `IA32_X2APIC_INIT_COUNT` is valid on this processor.
                unsafe {
                    wrmsr(IA32_X2APIC_INIT_COUNT, u64::from(count));
                }
            }
            LocalApicMode::XApic { mmio_base, .. } => {
                write_xapic_register(mmio_base as *mut u32, XAPIC_TIMER_INIT_COUNT, count);
            }
        }
    }

    /// Masks this processor's timer interrupt and stops its countdown.
    /// The calibrated period survives in `scheduler_tick_count`, so
    /// [`enable_local_scheduler_timer`] re-arms without calibrating again.
    fn mask_local_timer(&self) {
        match self.apic_mode {
            LocalApicMode::X2Apic => {
                // SAFETY: `apic_mode` is x2APIC, so `IA32_X2APIC_LVT_TIMER` is
                // readable on this processor.
                let lvt = unsafe { rdmsr(IA32_X2APIC_LVT_TIMER) };
                // SAFETY: masks the local x2APIC timer interrupt on this
                // processor.
                unsafe {
                    wrmsr(IA32_X2APIC_LVT_TIMER, lvt | APIC_TIMER_MASKED);
                }
                // SAFETY: stops the x2APIC timer countdown on this processor.
                unsafe {
                    wrmsr(IA32_X2APIC_INIT_COUNT, 0);
                }
            }
            LocalApicMode::XApic { mmio_base, .. } => {
                let apic_base = mmio_base as *mut u32;
                let lvt =
                    u64::from(read_xapic_register(apic_base, XAPIC_LVT_TIMER)) | APIC_TIMER_MASKED;
                write_xapic_register(apic_base, XAPIC_LVT_TIMER, lvt as u32);
                write_xapic_register(apic_base, XAPIC_TIMER_INIT_COUNT, 0);
            }
        }
    }

    /// Forgets the local APIC and timer state a stop invalidated, so the
    /// next [`Self::attach_local_apic`] and `set_deadline` bring both up
    /// again. Runs on this processor, after its restart.
    fn reset_local_apic_state(&self) {
        self.local_apic_attached.store(false, Ordering::Relaxed);
        self.local_timer_ready.store(false, Ordering::Relaxed);
        self.timer_sampling.store(false, Ordering::Relaxed);
        self.samples_since_scheduler_tick
            .store(0, Ordering::Relaxed);
        self.wake_pending.store(false, Ordering::Relaxed);
    }

    fn platform_tsc_hz(&self) -> u64 {
        self.tsc_hz
    }

    fn apic_mode(&self) -> LocalApicMode {
        self.apic_mode
    }

    /// Enables this processor's local APIC, once. Every later ICR
    /// write, EOI and timer program assumes it; a processor that sends
    /// a wake before this ran would write an ICR the hardware has not
    /// enabled, which is why the entry paths call it before interrupts
    /// are enabled rather than leaving it to the first timer arm.
    pub(crate) fn attach_local_apic(&self) {
        if self
            .local_apic_attached
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        match self.apic_mode {
            LocalApicMode::X2Apic => attach_x2apic(),
            LocalApicMode::XApic {
                physical_base,
                mmio_base,
            } => attach_xapic(mmio_base as *mut u32, physical_base),
        }
    }
}

impl BootContext {
    pub(crate) fn platform(&self) -> Arc<X86PlatformState> {
        self.platform.clone()
    }

    /// The XCR0 the bootstrap processor programmed; see
    /// [`crate::extended_state::enable_on_secondary_processor`].
    pub(crate) fn xcr0(&self) -> Xcr0 {
        self.xcr0
    }

    /// The bootstrap processor's ISA level feature answers; see
    /// [`crate::probe_isa_answers`].
    pub(crate) fn isa_answers(&self) -> ProbeAnswers {
        self.isa_answers
    }

    /// The bootstrap processor's kernel isolation; see
    /// [`UserIsolation::enable_on_secondary_processor`].
    pub(crate) fn user_isolation(&self) -> UserIsolation {
        self.platform.user_isolation
    }

    /// The bootstrap processor's MTRRs; see [`Mtrrs::apply`].
    pub(crate) fn mtrrs(&self) -> &Mtrrs {
        &self.mtrrs
    }

    pub(crate) fn bootstrap_runtime(&self) -> &ProcessorRuntime {
        &self
            .platform
            .processors
            .get(self.platform.bootstrap_processor())
            .runtime
    }
}

impl X86PlatformState {
    pub(crate) fn tsc_base(&self) -> u64 {
        self.tsc_base.load(Ordering::Acquire)
    }

    pub(crate) fn timebase_offset(&self) -> u64 {
        self.timebase_offset.load(Ordering::Acquire)
    }

    /// Re-anchors the TSC origin and advances the monotonic tick offset on
    /// resume so [`Cpu::now`] continues strictly above `floor_ticks` without
    /// stalling when the new boot's TSC starts below the pre-hibernate base.
    pub(crate) fn continue_timebase(&self, raw_tsc: u64, floor_ticks: u64) {
        self.tsc_base.store(raw_tsc, Ordering::Relaxed);
        self.timebase_offset
            .store(floor_ticks.saturating_add(1), Ordering::Release);
    }

    /// The kernel isolation every processor of the machine runs with.
    #[cfg(feature = "native-users")]
    pub(crate) fn user_isolation(&self) -> UserIsolation {
        self.user_isolation
    }

    pub(crate) fn timebase(&self) -> Timebase {
        self.timebase
    }

    pub(crate) fn debug_state(&self) -> debug_state::RuntimeState {
        self.debug_state.clone()
    }

    pub(crate) fn install_acpi_s5(&self, s5: Result<AcpiS5Shutdown, AcpiS5Error>) {
        self.acpi_s5.call_once(|| s5);
    }

    pub(crate) fn acpi_s5(&self) -> Option<&Result<AcpiS5Shutdown, AcpiS5Error>> {
        self.acpi_s5.get()
    }

    pub(crate) fn install_acpi_reset(&self, reset: Result<X86ResetAction, AcpiResetError>) {
        self.acpi_reset.call_once(|| reset);
    }

    pub(crate) fn acpi_reset(&self) -> Option<&Result<X86ResetAction, AcpiResetError>> {
        self.acpi_reset.get()
    }

    pub(crate) fn install_devices(&self, devices: DeviceInventory) {
        self.devices.call_once(|| devices);
    }

    pub(crate) fn devices(&self) -> DeviceInventory {
        *self
            .devices
            .get()
            .expect("x86 secondary started before bootstrap installed DeviceInventory")
    }

    #[cfg(feature = "hv")]
    pub(crate) fn install_hypervisor(&self, hypervisor: crate::hv::Hypervisor) {
        let hardware = hypervisor.hardware();
        for (_, slot) in self.processors.iter() {
            slot.runtime.hv_hardware.call_once(|| hardware.clone());
        }
        self.hypervisor.call_once(|| hypervisor);
    }

    #[cfg(feature = "hv")]
    pub(crate) fn hypervisor(&self) -> Option<&crate::hv::Hypervisor> {
        self.hypervisor.get()
    }

    #[cfg(feature = "hv")]
    pub(crate) fn processor_apic_ids(&self) -> Box<[u32]> {
        self.processors
            .iter()
            .map(|(_, slot)| slot.apic_id)
            .collect()
    }

    #[cfg(helios_hv_self_test)]
    pub(crate) fn hv_test(&self) -> &crate::hv::self_test::Remote {
        &self.hv_test
    }

    pub(crate) fn watchdog(&self) -> X86Watchdog {
        self.watchdog.clone()
    }

    pub(crate) fn executor_group(&self) -> helios_kernel::ExecutorGroup {
        self.executor_group
    }

    /// The size of the possible set: every slot built, present or not.
    pub(crate) fn processor_count(&self) -> usize {
        self.processors.len()
    }

    /// Whether `processor` was present at boot, and so is started by boot
    /// rather than left offline for a later online.
    pub(crate) fn present_at_boot(&self, processor: ProcessorId) -> bool {
        self.processor_slot(processor).present_at_boot
    }

    /// Publishes the device interrupt routes every processor dispatches
    /// MSI-X vectors through.
    ///
    /// One table, shared: a device's configuration message is addressed
    /// to the bootstrap processor, but a multi-queue network device
    /// steers each queue pair's message to the processor whose shard
    /// drains that pair, so any processor can be the one an MSI-X
    /// vector lands on. Which queue a vector belongs to does not depend
    /// on who fields it, so every processor reads the same table.
    ///
    /// # SMP contract
    ///
    /// The table is built once, while the bootstrap processor is the
    /// only one online and its own interrupts are still masked, and it
    /// is borrowed for the life of the machine. Every processor slot
    /// the ACPI topology described already exists by then, so a
    /// processor started later reads the table its slot was handed
    /// before it ran its first instruction; the interrupt path only
    /// loads a pointer, taking no lock and no allocation.
    pub(crate) fn install_device_interrupts(&self, routes: DeviceInterruptRoutes) {
        let secondaries_online = self.tlb_shootdown.online_mask()
            & !processor_bit(usize::from(self.bootstrap_processor().id()));
        assert!(
            secondaries_online == 0,
            "x86 device interrupt routes must be published before any secondary \
             processor is online; online mask {secondaries_online:#b}"
        );
        let routes: &'static DeviceInterruptRoutes = Box::leak(Box::new(routes));
        for (_, slot) in self.processors.iter() {
            assert!(
                slot.runtime.device_interrupts.get().is_none(),
                "x86 device interrupt routes were installed more than once"
            );
            slot.runtime.device_interrupts.call_once(|| routes);
        }
    }

    /// The I/O APICs carrying COM1's line and the SCI, located from the
    /// MADT at boot.
    pub(crate) fn io_apics(&self) -> &IoApics {
        &self.io_apics
    }

    /// Publishes the SCI's latch to the bootstrap processor, the one the
    /// SCI's redirection entry delivers to. Runs once, before that entry
    /// is programmed.
    pub(crate) fn install_sci_events(&self, events: &'static SciEvents) {
        let runtime = &self.processor_slot(self.bootstrap_processor()).runtime;
        assert!(
            runtime.sci_events.get().is_none(),
            "x86 SCI events were installed more than once"
        );
        runtime.sci_events.call_once(|| events);
    }

    /// The possible processor whose local APIC has `apic_id`, if the MADT
    /// listed one at boot.
    pub(crate) fn processor_with_apic_id(&self, apic_id: u32) -> Option<ProcessorId> {
        self.processors
            .iter()
            .find(|(_, slot)| slot.apic_id == apic_id)
            .map(|(processor, _)| processor)
    }

    /// Whether `processor` executes nothing: it never started, or it has
    /// published [`STOP_STOPPED`] and runs only its halt loop, where
    /// INIT, or firmware destroying the vCPU, can take it at any point.
    pub(crate) fn has_stopped(&self, processor: ProcessorId) -> bool {
        let runtime = &self.processor_slot(processor).runtime;
        !runtime.started.load(Ordering::Acquire)
            || runtime.stop_state.load(Ordering::Acquire) == STOP_STOPPED
    }

    /// The higher-half direct-map offset established by the bootloader.
    pub(crate) fn physical_memory_offset(&self) -> usize {
        self.processor_slot(self.bootstrap_processor())
            .runtime
            .physical_memory_offset
    }

    /// Restores bootstrap-processor architectural state that does not survive
    /// power-off and the restore trampoline transition: XCR0, SMEP/SMAP, PAT,
    /// MTRRs, local APIC, GDT/TSS/IDT, and COM1 I/O APIC redirection.
    ///
    /// Leaves `CR8` raised to [`crate::exceptions::WAKE_ONLY_TASK_PRIORITY`]
    /// and re-enables `IF` so `FrozenMachine`'s wake-only interrupt mask holds
    /// until thaw.
    pub(crate) fn restore_bsp_post_resume_state(&self) {
        // SAFETY: `boot_context_ptr` points to the immutable leaked `'static`
        // `BootContext` created at boot.
        let boot = unsafe { &*(self.boot_context_ptr() as *const BootContext) };
        crate::extended_state::enable_on_secondary_processor(boot.xcr0());
        boot.user_isolation().enable_on_secondary_processor();
        crate::memory_type::program_page_attribute_table();
        boot.mtrrs().apply();
        let runtime = current_runtime();
        runtime.reset_local_apic_state();
        runtime.attach_local_apic();
        crate::exceptions::install_for_current_processor();
        #[cfg(feature = "hv")]
        if let Some(hv) = self.hypervisor() {
            hv.enable_on_current_processor();
        }
        self.io_apics().program_redirection(
            crate::ioapic::COM1,
            crate::exceptions::DEBUG_SERIAL_INTERRUPT_VECTOR,
            self.processor_slot(self.bootstrap_processor()).apic_id,
        );
    }

    /// How long a processor the kernel has published as stopping may take
    /// to reach its halt, in TSC ticks: the stop path masks a timer,
    /// takes the shootdown lock and saves a few registers.
    pub(crate) fn stop_reach_ticks(&self) -> u64 {
        self.timebase.frequency() / 2
    }

    pub(crate) fn bootstrap_processor(&self) -> ProcessorId {
        ProcessorId::new(0)
    }

    /// Look up the local-APIC id of the processor with the given
    /// logical id. Used by the wake / TLB-shootdown IPI dispatch path
    /// to address a remote core through the local APIC ICR.
    pub(crate) fn apic_id_of(&self, processor: ProcessorId) -> Option<u32> {
        self.processors.try_get(processor).map(|slot| slot.apic_id)
    }

    /// Publishes a wake for `processor` and answers with the local-APIC
    /// id to signal, or `None` when no such processor is configured.
    ///
    /// The store lands before the caller sends the IPI. A target on its
    /// way into `park_current` either observes the flag in the masked
    /// test there, or takes an interrupt that is already pending when
    /// its halt begins; either way the wake is not lost.
    pub(crate) fn publish_wake(&self, processor: ProcessorId) -> Option<u32> {
        let slot = self.processors.try_get(processor)?;
        slot.runtime.wake_pending.store(true, Ordering::Release);
        Some(slot.apic_id)
    }

    pub(crate) fn start_processor(&self, processor: ProcessorId, entry: usize) {
        let slot = self.processor_slot(processor);
        assert!(
            processor != self.bootstrap_processor(),
            "bootstrap processor cannot be started twice"
        );
        let _launch = self.wakeup_lock.lock();
        assert!(
            !slot.runtime.started.load(Ordering::Acquire),
            "processor {} was started more than once",
            processor.id()
        );
        self.launch_processor(processor, slot.stack_top, entry, || {
            slot.runtime.started.load(Ordering::Acquire)
        });
    }

    /// Restarts a processor [`stop_current_processor`] took out of
    /// service, so that its `stop_current` returns.
    ///
    /// Waits for the processor to publish [`STOP_STOPPED`], which closes
    /// the window between the kernel's "stopping" and the hardware halt:
    /// until then the processor is still running the stop path, and an
    /// INIT would reset it mid-way. Past that point it only executes
    /// `cli; hlt`, so the INIT/SIPI lands harmlessly whenever it arrives.
    /// The transition to [`STOP_RESTARTING`] is a compare-exchange, so a
    /// second restart for the same stop panics instead of sending a
    /// second SIPI. The wakeup page is entered on the stack just below
    /// the saved context, which is where [`resume_current_rust`] finds it.
    pub(crate) fn restart_processor(&self, processor: ProcessorId, entry: usize) {
        let slot = self.processor_slot(processor);
        assert!(
            processor != self.bootstrap_processor(),
            "bootstrap processor cannot be restarted: it never stops"
        );
        let _launch = self.wakeup_lock.lock();
        let deadline = read_tsc()
            .checked_add(self.stop_reach_ticks())
            .unwrap_or_else(|| panic!("x86 AP restart deadline overflow"));
        while slot.runtime.stop_state.load(Ordering::Acquire) != STOP_STOPPED {
            assert!(
                slot.runtime.stop_state.load(Ordering::Acquire) != STOP_RESTARTING
                    && read_tsc() <= deadline,
                "x86 processor {} was restarted twice for one stop, or never reached its halt",
                processor.id()
            );
            core::hint::spin_loop();
        }
        slot.runtime
            .stop_state
            .compare_exchange(
                STOP_STOPPED,
                STOP_RESTARTING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .unwrap_or_else(|state| {
                panic!(
                    "x86 processor {} was restarted twice for one stop (state {state})",
                    processor.id()
                )
            });
        // The context starts at `saved_stack`, which `stop.S` leaves
        // 16-aligned; the trampoline's stack grows down from there, so
        // its `call` is aligned and every saved word stays untouched.
        let stack_top = slot.runtime.saved_stack.load(Ordering::Acquire);
        assert!(
            stack_top.is_multiple_of(16),
            "x86 processor {} saved its stop context at {stack_top:#x}, not 16-aligned",
            processor.id()
        );
        self.launch_processor(processor, stack_top, entry, || {
            slot.runtime.stop_state.load(Ordering::Acquire) == STOP_RUNNING
        });
    }

    /// Patches the wakeup page and sends INIT/SIPI to `processor`, then
    /// waits until `reached_rust` says it has run its entry point, which
    /// is after the trampoline read every patched word. The caller holds
    /// `wakeup_lock`.
    fn launch_processor(
        &self,
        processor: ProcessorId,
        stack_top: usize,
        entry: usize,
        reached_rust: impl Fn() -> bool,
    ) {
        let slot = self.processor_slot(processor);
        let wakeup_page = self
            .wakeup_page
            .as_ref()
            .unwrap_or_else(|| panic!("x86 startup state is missing the AP wakeup page"));

        patch_wakeup_page(
            wakeup_page.virtual_start,
            current_cr3(),
            stack_top,
            self.boot_context_ptr(),
            &slot.runtime as *const _ as usize,
            entry,
        );

        // SAFETY: `wakeup_lock` serializes access to the identity-mapped wakeup
        // page, and `slot.apic_id` names a valid secondary APIC ID.
        let wake_result = unsafe {
            wake_application_processor(
                slot.apic_id,
                wakeup_page.physical_start,
                self.timebase.frequency(),
            )
        };
        wake_result.unwrap_or_else(|message| {
            panic!(
                "failed to wake x86 processor {} apic_id={}: {message}",
                processor.id(),
                slot.apic_id
            )
        });

        let deadline = read_tsc()
            .checked_add(self.timebase.frequency() / 2)
            .unwrap_or_else(|| panic!("x86 AP startup deadline overflow"));
        while !reached_rust() {
            assert!(
                read_tsc() <= deadline,
                "x86 processor {} did not reach Rust startup",
                processor.id()
            );
            core::hint::spin_loop();
        }
    }

    fn processor_slot(&self, processor: ProcessorId) -> &ProcessorSlot {
        self.processors
            .try_get(processor)
            .unwrap_or_else(|| panic!("x86 processor {} is out of range", processor.id()))
    }

    fn boot_context_ptr(&self) -> usize {
        let pointer = self.boot_context.load(Ordering::Acquire);
        assert!(
            !pointer.is_null(),
            "x86 boot context pointer was not installed before SMP startup"
        );
        pointer as usize
    }
}

/// How this machine's local APICs are addressed.
///
/// Decided once, on the bootstrap processor, from CPUID and the APIC
/// base MSR, and carried in every processor's runtime: both reads are
/// VM exits under KVM, and the answer cannot change after boot. Every
/// interrupt end and every wake IPI used to re-ask — a `cpuid`, an MSR
/// read and, for a send, a full re-attach of the local APIC (two more
/// MSR writes) — so a cross-processor wake cost five exits where the
/// ICR write is the one that does anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalApicMode {
    /// xAPIC MMIO mode. `mmio_base` is mapped uncacheable once on the
    /// bootstrap processor before any secondary runs, so every later EOI, IPI,
    /// and timer update is a volatile register access with no page walk or
    /// `INVLPG`.
    XApic {
        physical_base: usize,
        mmio_base: usize,
    },
    X2Apic,
}

impl LocalApicMode {
    /// Probes the mode of the local APIC this processor runs on, and in xAPIC
    /// mode maps the 4 KiB uncacheable register window once. The mode is a
    /// property of the machine, so the bootstrap processor probes it once and
    /// every runtime carries the answer.
    fn probe(physical_memory_offset: usize) -> Self {
        let cpuid = __cpuid(1);
        if cpuid.ecx & (1 << 21) != 0 {
            return Self::X2Apic;
        }
        // SAFETY: `IA32_APIC_BASE` is architectural on x86-64 CPUs with a
        // local APIC.
        let base = unsafe { rdmsr(IA32_APIC_BASE) };
        if base & APIC_BASE_X2APIC_ENABLE != 0 {
            return Self::X2Apic;
        }
        let physical_base = (base as usize) & 0xffff_f000;
        // The local APIC page is MMIO, not RAM: it is absent from the boot
        // memory map, so the HHDM does not cover it until mapped uncacheable
        // once here on the bootstrap processor.
        let mmio_base = map_mmio_window(physical_memory_offset, physical_base, WAKEUP_PAGE_BYTES);
        Self::XApic {
            physical_base,
            mmio_base,
        }
    }

    /// The xAPIC destination for `apic_id`, which the 8-bit destination
    /// field of an xAPIC ICR has to be able to name.
    pub(crate) fn xapic_target(apic_id: u32) -> u8 {
        u8::try_from(apic_id)
            .unwrap_or_else(|_| panic!("x86 target apic id {apic_id} requires x2APIC support"))
    }
}

pub(crate) fn ensure_local_scheduler_timer(vector: u8) {
    let runtime = current_runtime();
    runtime.ensure_local_timer(vector);
}

/// What a processor's timer captures, for the kernel's instruction
/// sampler: one sample per sampling-period interrupt.
pub(crate) fn instruction_sample_capture(kernel_image_base: u64) -> SampleCapture {
    SampleCapture {
        period_nanos: APIC_TIMER_CALIBRATION_MICROS * 1_000 / u64::from(SAMPLES_PER_SCHEDULER_TICK),
        kernel_image_base,
    }
}

/// Handles this processor's timer interrupt, which interrupted the
/// instruction at `interrupted`.
pub(crate) fn handle_local_timer_interrupt(interrupted: usize) {
    let runtime = current_runtime();
    if !runtime.sample_timer_tick(interrupted) {
        local_apic_eoi();
        return;
    }
    // Every processor's tick ends the slice of every guest on the machine
    // that has run one, so the slice does not need its own interrupt.
    if let Some(service) = runtime.program_service.get() {
        service.preempt_overdue_guests();
    }
    runtime
        .timer
        .get()
        .unwrap_or_else(|| panic!("x86 local timer interrupted before kernel timer installation"))
        .handle_interrupt();
    local_apic_eoi();
}

/// Dispatches an MSI-X device interrupt to the driver bound to `vector`.
///
/// Runs on whichever processor the message was steered to; the routes
/// its runtime holds are the one table every processor was handed
/// during device bring-up.
pub(crate) fn handle_device_interrupt(vector: u8) {
    let runtime = current_runtime();
    let routes = runtime.device_interrupts.get().unwrap_or_else(|| {
        panic!("x86 device interrupt vector {vector:#x} fired before routes were installed")
    });
    assert!(
        routes.route(vector),
        "x86 device interrupt vector {vector:#x} has no registered handler"
    );
    local_apic_eoi();
}

/// The SCI: masks and remembers every GPE that raised it, for the hotplug
/// task to serve, and ends the interrupt. Masking the pending GPEs is
/// what lowers the level-triggered line before the EOI.
pub(crate) fn handle_sci_interrupt() {
    let runtime = current_runtime();
    let events = runtime.sci_events.get().unwrap_or_else(|| {
        panic!(
            "x86 SCI fired on processor {}, which holds no SCI latch; the SCI is routed to the \
             bootstrap processor once its latch is installed",
            runtime.logical_id()
        )
    });
    events.on_interrupt();
    local_apic_eoi();
}

pub(crate) fn handle_wake_interrupt() {
    // The wake carries no payload: returning from HLT is the whole
    // message, and `park_current` owns the flag the sender published in
    // `X86PlatformState::publish_wake`. Just ack and return.
    local_apic_eoi();
}

pub(crate) fn shootdown_tlb_range(start: usize, byte_len: usize) {
    current_runtime().tlb_shootdown().broadcast(start, byte_len);
}

/// Invalidates `byte_len` bytes from `start` on this processor, one
/// `INVLPG` per page.
///
/// Always per page, never a `CR3` reload: an unmap is one task's
/// memory going away while the other processors run other tasks, and a
/// whole-TLB flush on them evicts those tasks' translations too. Under
/// nested paging a refill is a two-dimensional walk, and the paired
/// lane priced it — a reload past a 33-page ceiling (Linux's
/// `tlb_single_page_flush_ceiling`, tuned for native refills on the
/// same address space) cost `fs-smallfiles` its stability and
/// `stdio-pipe` 17 % on run 35384279049, while the per-page loop keeps
/// the cost inside the range being torn down.
pub(crate) fn flush_tlb_range_local(start: usize, byte_len: usize) {
    for offset in (0..byte_len).step_by(PAGE_BYTES) {
        tlb::flush(VirtAddr::new((start + offset) as u64));
    }
}

pub(crate) fn handle_tlb_shootdown_interrupt() {
    current_runtime().tlb_shootdown().handle_interrupt();
}

pub(crate) fn handle_hv_ipi_interrupt() {
    #[cfg(feature = "hv")]
    crate::hv::handle_ipi_on_current_processor();
    local_apic_eoi();
}

pub(crate) fn handle_serialize_ipi_interrupt() {
    current_runtime().processor_barrier().handle_interrupt();
}

/// Issues a synchronous serializing IPI to every online processor whose bit is
/// set in `target_mask` (excluding the calling processor).
#[cfg(feature = "native-users")]
pub(crate) fn serialize_processors(target_mask: u64) {
    current_runtime()
        .processor_barrier()
        .synchronize(target_mask);
}

/// Sends `icr` through the mapped xAPIC ICR registers (`XAPIC_ICR1`
/// followed by `XAPIC_ICR0`, which triggers delivery) and waits for the
/// delivery-status bit to clear (Intel SDM Vol. 3A §10.6.1).
///
/// Uses volatile register writes through the cached MMIO pointer (never
/// forming `&'static mut [u32]` across processors) and skips polling
/// `XAPIC_ESR`, because APIC errors arrive through the LVT error interrupt.
///
/// # Safety
///
/// The calling processor must be running in xAPIC mode with its local APIC
/// enabled, `apic_base` must point to the mapped 4 KiB uncacheable xAPIC
/// page, and `icr` must specify a valid interrupt vector and destination.
unsafe fn send_xapic_ipi(apic_base: *mut u32, icr: &x86::apic::Icr) {
    const ICR_DELIVERY_PENDING: u32 = 1 << 12;
    while read_xapic_register(apic_base, XAPIC_ICR0) & ICR_DELIVERY_PENDING != 0 {
        core::hint::spin_loop();
    }
    compiler_fence(Ordering::SeqCst);
    write_xapic_register(apic_base, XAPIC_ICR1, icr.upper());
    write_xapic_register(apic_base, XAPIC_ICR0, icr.lower());
    while read_xapic_register(apic_base, XAPIC_ICR0) & ICR_DELIVERY_PENDING != 0 {
        core::hint::spin_loop();
    }
}

/// Sends `icr` through the x2APIC ICR, which is the whole of an x2APIC
/// IPI: x2APIC mode has no delivery-status bit to poll, and APIC errors
/// arrive through the LVT error interrupt
/// ([`handle_apic_error_interrupt`]) rather than by polling the ESR.
/// Under a hypervisor every x2APIC MSR write is a VM exit, so the
/// `x86` crate's `X2APIC::send_ipi`, which writes the ESR twice first,
/// would triple the cost of each IPI.
///
/// A WRMSR to an x2APIC register is not serializing, so the fence makes
/// the stores the receiver reads (the shootdown range, a woken task)
/// visible before the interrupt is sent.
/// # Safety
///
/// The calling processor must be running in x2APIC mode with its local APIC
/// enabled, and `icr` must specify a valid interrupt vector and destination.
unsafe fn send_x2apic_ipi(icr: x86::apic::Icr) {
    let value = (u64::from(icr.upper()) << 32) | u64::from(icr.lower());
    // SAFETY: `mfence; lfence` orders prior shared-memory writes before the
    // non-serializing x2APIC ICR `wrmsr` below.
    unsafe {
        core::arch::asm!("mfence", "lfence", options(nostack, preserves_flags));
    }
    // SAFETY: caller guarantees x2APIC is enabled and `icr` carries a valid
    // vector and destination.
    unsafe {
        wrmsr(IA32_X2APIC_ICR, value);
    }
}

enum IpiDestination {
    Processor(u32),
    AllExcludingSelf,
}

fn send_fixed_ipi(vector: u8, destination: IpiDestination) {
    use x86::apic::{
        ApicId, DeliveryMode, DeliveryStatus, DestinationMode, DestinationShorthand, Icr, Level,
        TriggerMode,
    };
    let runtime = current_runtime();
    let (target_apic_id, shorthand) = match destination {
        IpiDestination::Processor(apic_id) => (apic_id, DestinationShorthand::NoShorthand),
        IpiDestination::AllExcludingSelf => (0, DestinationShorthand::AllExcludingSelf),
    };
    match runtime.apic_mode() {
        LocalApicMode::X2Apic => {
            let icr = Icr::for_x2apic(
                vector,
                ApicId::X2Apic(target_apic_id),
                shorthand,
                DeliveryMode::Fixed,
                DestinationMode::Physical,
                DeliveryStatus::Idle,
                Level::Assert,
                TriggerMode::Edge,
            );
            // SAFETY: local APIC is attached in x2APIC mode and `icr` carries a
            // valid fixed interrupt vector and destination.
            unsafe { send_x2apic_ipi(icr) };
        }
        LocalApicMode::XApic { mmio_base, .. } => {
            let xapic_id = match destination {
                IpiDestination::Processor(apic_id) => LocalApicMode::xapic_target(apic_id),
                IpiDestination::AllExcludingSelf => 0,
            };
            let icr = Icr::for_xapic(
                vector,
                ApicId::XApic(xapic_id),
                shorthand,
                DeliveryMode::Fixed,
                DestinationMode::Physical,
                DeliveryStatus::Idle,
                Level::Assert,
                TriggerMode::Edge,
            );
            // SAFETY: local APIC is attached in xAPIC mode at the cached
            // uncacheable `mmio_base`, and `icr` carries a valid fixed vector
            // and destination.
            unsafe { send_xapic_ipi(mmio_base as *mut u32, &icr) };
        }
    }
}

/// Send a wake IPI to the processor with the given local-APIC id.
///
/// The receiver runs the wake interrupt handler (`local_apic_eoi`-only)
/// and falls out of HLT in `Cpu::park_current`, ready to pick up
/// newly runnable kernel tasks. The function picks the appropriate
/// APIC mode (X2APIC / XAPIC) and constructs the corresponding ICR
/// internally.
pub(crate) fn send_wake_ipi(target_apic_id: u32) {
    let runtime = current_runtime();
    debug_assert!(
        runtime.local_apic_attached.load(Ordering::Acquire),
        "x86 wake IPI sent before this processor attached its local APIC"
    );
    send_fixed_ipi(
        crate::exceptions::WAKE_INTERRUPT_VECTOR,
        IpiDestination::Processor(target_apic_id),
    );
}

#[cfg(feature = "hv")]
pub(crate) fn send_hv_ipi(target_apic_id: u32) {
    let runtime = current_runtime();
    debug_assert!(
        runtime.local_apic_attached.load(Ordering::Acquire),
        "x86 HV IPI sent before this processor attached its local APIC"
    );
    send_fixed_ipi(
        crate::exceptions::HV_IPI_INTERRUPT_VECTOR,
        IpiDestination::Processor(target_apic_id),
    );
}

#[cfg(feature = "native-users")]
fn send_serialize_ipi(target_apic_id: u32) {
    let runtime = current_runtime();
    debug_assert!(
        runtime.local_apic_attached.load(Ordering::Acquire),
        "x86 serialize IPI sent before this processor attached its local APIC"
    );
    send_fixed_ipi(
        crate::exceptions::SERIALIZE_IPI_INTERRUPT_VECTOR,
        IpiDestination::Processor(target_apic_id),
    );
}

fn send_tlb_shootdown_ipi(targets: usize, online_others: usize, apic_ids: &[u32]) {
    if targets == online_others && targets.count_ones() > 1 {
        send_fixed_ipi(
            crate::exceptions::TLB_SHOOTDOWN_INTERRUPT_VECTOR,
            IpiDestination::AllExcludingSelf,
        );
        return;
    }
    let mut remaining = targets;
    while remaining != 0 {
        let target = remaining.trailing_zeros() as usize;
        remaining &= remaining - 1;
        send_fixed_ipi(
            crate::exceptions::TLB_SHOOTDOWN_INTERRUPT_VECTOR,
            IpiDestination::Processor(apic_ids[target]),
        );
    }
}

fn enable_local_scheduler_timer(vector: u8) {
    let runtime = current_runtime();
    runtime.attach_local_apic();
    // A processor restarted after a stop knows its period already; the
    // calibration also programs the divide configuration INIT reset.
    let calibrated = runtime.scheduler_tick_count.load(Ordering::Relaxed);
    match runtime.apic_mode() {
        LocalApicMode::X2Apic => {
            let initial_count = if calibrated != 0 {
                // SAFETY: x2APIC is attached above; `IA32_X2APIC_DIV_CONF` sets
                // the timer divide configuration on this processor.
                unsafe {
                    wrmsr(IA32_X2APIC_DIV_CONF, u64::from(APIC_TIMER_DIVIDE_BY_ONE));
                }
                calibrated
            } else {
                calibrate_x2apic_timer(runtime.platform_tsc_hz())
            };
            runtime
                .scheduler_tick_count
                .store(initial_count, Ordering::Relaxed);
            program_x2apic_periodic_timer(vector, initial_count);
        }
        LocalApicMode::XApic { mmio_base, .. } => {
            let apic_base = mmio_base as *mut u32;
            let initial_count = if calibrated != 0 {
                write_xapic_register(apic_base, XAPIC_TIMER_DIV_CONF, APIC_TIMER_DIVIDE_BY_ONE);
                calibrated
            } else {
                calibrate_xapic_timer(apic_base, runtime.platform_tsc_hz())
            };
            runtime
                .scheduler_tick_count
                .store(initial_count, Ordering::Relaxed);
            program_xapic_periodic_timer(apic_base, vector, initial_count);
        }
    }
}

fn attach_x2apic() {
    // SAFETY: `IA32_APIC_BASE` is architectural on x86-64 CPUs with a local
    // APIC.
    let mut base = unsafe { rdmsr(IA32_APIC_BASE) };
    // Intel SDM Vol. 3A §10.12.5.1 forbids transitioning directly from
    // disabled (EN=0, EXTD=0) to x2APIC (EN=1, EXTD=1); enable xAPIC first
    // if global enable is clear.
    if base & APIC_BASE_ENABLE == 0 {
        base |= APIC_BASE_ENABLE;
        // SAFETY: sets bit 11 (APIC global enable) before enabling x2APIC.
        unsafe {
            wrmsr(IA32_APIC_BASE, base);
        }
    }
    if base & APIC_BASE_X2APIC_ENABLE == 0 {
        base |= APIC_BASE_X2APIC_ENABLE;
        // SAFETY: `LocalApicMode::probe` confirmed x2APIC support and xAPIC is
        // globally enabled above.
        unsafe {
            wrmsr(IA32_APIC_BASE, base);
        }
    }
    // SAFETY: x2APIC is enabled above; sets software enable and the dedicated
    // spurious-interrupt vector (`0xff`, whose IDT stub returns without EOI).
    unsafe {
        wrmsr(
            IA32_X2APIC_SIVR,
            u64::from(APIC_SVR_ENABLE | u32::from(crate::exceptions::SPURIOUS_INTERRUPT_VECTOR)),
        );
    }
    // Mask LINT0 (masked, level-triggered, ExtINT) as `X2APIC::attach` did.
    const LINT0_MASKED_EXTINT: u64 = (1 << 16) | (1 << 15) | (0b111 << 8) | 0x20;
    // SAFETY: x2APIC is enabled above; masks LINT0 on this processor.
    unsafe {
        wrmsr(IA32_X2APIC_LVT_LINT0, LINT0_MASKED_EXTINT);
    }
    // SAFETY: x2APIC is enabled above; writing 0 to `IA32_X2APIC_ESR` clears
    // pending APIC error bits on this processor.
    unsafe {
        wrmsr(IA32_X2APIC_ESR, 0);
    }
    // SAFETY: x2APIC is enabled above; programs the LVT error vector to
    // `APIC_ERROR_INTERRUPT_VECTOR`.
    unsafe {
        wrmsr(
            IA32_X2APIC_LVT_ERROR,
            u64::from(crate::exceptions::APIC_ERROR_INTERRUPT_VECTOR),
        );
    }
}

fn attach_xapic(apic_base: *mut u32, expected_physical_base: usize) {
    // SAFETY: `IA32_APIC_BASE` is architectural on x86-64 CPUs with a local
    // APIC.
    let mut base = unsafe { rdmsr(IA32_APIC_BASE) };
    let actual_physical_base = (base as usize) & 0xffff_f000;
    assert_eq!(
        actual_physical_base, expected_physical_base,
        "x86 processor xAPIC physical base {actual_physical_base:#x} differs from mapped base \
         {expected_physical_base:#x}"
    );
    base |= APIC_BASE_ENABLE;
    // SAFETY: sets bit 11 (APIC global enable) in `IA32_APIC_BASE`, preserving
    // the remaining fields.
    unsafe {
        wrmsr(IA32_APIC_BASE, base);
    }
    write_xapic_register(
        apic_base,
        XAPIC_SVR,
        APIC_SVR_ENABLE | u32::from(crate::exceptions::SPURIOUS_INTERRUPT_VECTOR),
    );
    write_xapic_register(apic_base, XAPIC_ESR, 0);
    write_xapic_register(
        apic_base,
        XAPIC_LVT_ERROR,
        u32::from(crate::exceptions::APIC_ERROR_INTERRUPT_VECTOR),
    );
}

fn calibrate_x2apic_timer(tsc_hz: u64) -> u32 {
    // SAFETY: x2APIC is attached; sets timer divide configuration to 1.
    unsafe {
        wrmsr(IA32_X2APIC_DIV_CONF, u64::from(APIC_TIMER_DIVIDE_BY_ONE));
    }
    // SAFETY: masks the x2APIC LVT timer entry during calibration.
    unsafe {
        wrmsr(
            IA32_X2APIC_LVT_TIMER,
            APIC_TIMER_MASKED | u64::from(crate::exceptions::TIMER_INTERRUPT_VECTOR),
        );
    }
    // SAFETY: starts the x2APIC timer countdown from `u32::MAX`.
    unsafe {
        wrmsr(IA32_X2APIC_INIT_COUNT, u64::from(u32::MAX));
    }
    stall_microseconds(tsc_hz, APIC_TIMER_CALIBRATION_MICROS);
    // SAFETY: reads the remaining x2APIC timer count after the stall.
    let current = unsafe { rdmsr(IA32_X2APIC_CUR_COUNT) } as u32;
    // SAFETY: stops the calibration countdown by writing 0 to
    // `IA32_X2APIC_INIT_COUNT`.
    unsafe {
        wrmsr(IA32_X2APIC_INIT_COUNT, 0);
    }
    timer_elapsed_count(current)
}

fn calibrate_xapic_timer(apic_base: *mut u32, tsc_hz: u64) -> u32 {
    write_xapic_register(apic_base, XAPIC_TIMER_DIV_CONF, APIC_TIMER_DIVIDE_BY_ONE);
    write_xapic_register(
        apic_base,
        XAPIC_LVT_TIMER,
        (APIC_TIMER_MASKED | u64::from(crate::exceptions::TIMER_INTERRUPT_VECTOR)) as u32,
    );
    write_xapic_register(apic_base, XAPIC_TIMER_INIT_COUNT, u32::MAX);
    stall_microseconds(tsc_hz, APIC_TIMER_CALIBRATION_MICROS);
    let current = read_xapic_register(apic_base, XAPIC_TIMER_CURRENT_COUNT);
    write_xapic_register(apic_base, XAPIC_TIMER_INIT_COUNT, 0);
    timer_elapsed_count(current)
}

fn timer_elapsed_count(current: u32) -> u32 {
    let elapsed = u32::MAX.saturating_sub(current);
    assert!(
        elapsed != 0,
        "x86 local APIC timer did not tick during calibration"
    );
    elapsed
}

fn program_x2apic_periodic_timer(vector: u8, initial_count: u32) {
    // SAFETY: x2APIC is attached; reads `IA32_X2APIC_LVT_TIMER` on this
    // processor.
    let existing = unsafe { rdmsr(IA32_X2APIC_LVT_TIMER) };
    let lvt = (existing & !(APIC_TIMER_VECTOR_MASK | APIC_TIMER_MASKED | APIC_TIMER_MODE_MASK))
        | u64::from(vector)
        | APIC_TIMER_PERIODIC;
    // SAFETY: arms periodic delivery on `vector` for this processor's x2APIC.
    unsafe {
        wrmsr(IA32_X2APIC_LVT_TIMER, lvt);
    }
    // SAFETY: sets the periodic countdown to `initial_count`.
    unsafe {
        wrmsr(IA32_X2APIC_INIT_COUNT, u64::from(initial_count));
    }
}

fn program_xapic_periodic_timer(apic_base: *mut u32, vector: u8, initial_count: u32) {
    let lvt = (u64::from(read_xapic_register(apic_base, XAPIC_LVT_TIMER))
        & !(APIC_TIMER_VECTOR_MASK | APIC_TIMER_MASKED | APIC_TIMER_MODE_MASK))
        | u64::from(vector)
        | APIC_TIMER_PERIODIC;
    write_xapic_register(apic_base, XAPIC_LVT_TIMER, lvt as u32);
    write_xapic_register(apic_base, XAPIC_TIMER_INIT_COUNT, initial_count);
}

bitflags::bitflags! {
    /// The local APIC error status register.
    #[derive(Debug, Clone, Copy)]
    struct ApicErrors: u32 {
        const SEND_CHECKSUM = 1 << 0;
        const RECEIVE_CHECKSUM = 1 << 1;
        const SEND_ACCEPT = 1 << 2;
        const RECEIVE_ACCEPT = 1 << 3;
        const REDIRECTABLE_IPI = 1 << 4;
        const SEND_ILLEGAL_VECTOR = 1 << 5;
        const RECEIVE_ILLEGAL_VECTOR = 1 << 6;
        const ILLEGAL_REGISTER_ADDRESS = 1 << 7;
    }
}

/// Reports local-APIC errors by latching and reading ESR; IPI sends do not poll it.
pub(crate) fn handle_apic_error_interrupt() -> ! {
    let runtime = current_runtime();
    let esr = match runtime.apic_mode() {
        LocalApicMode::X2Apic => {
            // SAFETY: x2APIC is attached; writing 0 to `IA32_X2APIC_ESR`
            // latches pending errors before reading.
            unsafe {
                wrmsr(IA32_X2APIC_ESR, 0);
            }
            // SAFETY: reads the latched `IA32_X2APIC_ESR` on this processor.
            unsafe { rdmsr(IA32_X2APIC_ESR) as u32 }
        }
        LocalApicMode::XApic { mmio_base, .. } => {
            let apic_base = mmio_base as *mut u32;
            write_xapic_register(apic_base, XAPIC_ESR, 0);
            read_xapic_register(apic_base, XAPIC_ESR)
        }
    };
    let id = current_processor().id();
    panic!(
        "x86 local APIC error interrupt on processor {id}: ESR={esr:#x} {errors:?}",
        errors = ApicErrors::from_bits_retain(esr)
    );
}

fn read_xapic_register(apic_base: *mut u32, offset: u32) -> u32 {
    assert!(
        offset.is_multiple_of(4) && (offset as usize) < WAKEUP_PAGE_BYTES,
        "xAPIC register offset {offset:#x} out of range or unaligned"
    );
    let index = (offset / 4) as usize;
    // SAFETY: `apic_base` points to a mapped 4 KiB uncacheable xAPIC page and
    // `index < WAKEUP_PAGE_BYTES / 4`.
    let slot = unsafe { apic_base.add(index) };
    // SAFETY: `slot` is 4-byte aligned and points to a mapped xAPIC register.
    unsafe { core::ptr::read_volatile(slot) }
}

fn write_xapic_register(apic_base: *mut u32, offset: u32, value: u32) {
    assert!(
        offset.is_multiple_of(4) && (offset as usize) < WAKEUP_PAGE_BYTES,
        "xAPIC register offset {offset:#x} out of range or unaligned"
    );
    let index = (offset / 4) as usize;
    // SAFETY: `apic_base` points to a mapped 4 KiB uncacheable xAPIC page and
    // `index < WAKEUP_PAGE_BYTES / 4`.
    let slot = unsafe { apic_base.add(index) };
    // SAFETY: `slot` is 4-byte aligned and points to a mapped xAPIC register.
    unsafe {
        core::ptr::write_volatile(slot, value);
    }
}

fn local_apic_eoi() {
    let runtime = current_runtime();
    match runtime.apic_mode() {
        LocalApicMode::X2Apic => {
            // SAFETY: `apic_mode` is x2APIC and the local APIC is attached;
            // writing 0 to `IA32_X2APIC_EOI` ends the in-service interrupt.
            unsafe {
                wrmsr(IA32_X2APIC_EOI, 0);
            }
        }
        LocalApicMode::XApic { mmio_base, .. } => {
            write_xapic_register(mmio_base as *mut u32, XAPIC_EOI, 0);
        }
    }
}

/// Sends INIT/SIPI startup IPIs to the processor identified by `apic_id` to
/// begin executing at `wakeup_page_physical`.
///
/// # Safety
///
/// `wakeup_page_physical` must be 4 KiB aligned, below 1 MiB, identity-mapped,
/// and populated with the secondary wakeup image; callers must hold
/// `wakeup_lock` so concurrent startups do not race on the wakeup page.
unsafe fn wake_application_processor(
    apic_id: u32,
    wakeup_page_physical: usize,
    tsc_hz: u64,
) -> Result<(), &'static str> {
    assert_eq!(
        wakeup_page_physical & (WAKEUP_PAGE_BYTES - 1),
        0,
        "x86 wakeup page must stay 4KiB aligned"
    );
    assert!(
        wakeup_page_physical < SIPI_MAX_PHYSICAL_ADDRESS,
        "x86 wakeup page must stay below 1MiB for SIPI"
    );
    let startup_vector = u8::try_from(wakeup_page_physical >> 12)
        .unwrap_or_else(|_| panic!("x86 SIPI vector exceeded 8 bits"));

    let runtime = current_runtime();
    runtime.attach_local_apic();
    match runtime.apic_mode() {
        LocalApicMode::X2Apic => {
            let mut apic = X2APIC::new();
            send_startup_ipis(&mut apic, ApicId::X2Apic(apic_id), startup_vector, tsc_hz);
        }
        LocalApicMode::XApic { mmio_base, .. } => {
            let apic_id = u8::try_from(apic_id).map_err(|_| "xAPIC target id exceeded 8 bits")?;
            // SAFETY: local APIC is attached in xAPIC mode at the cached
            // uncacheable `mmio_base`, `apic_id` names the target AP, and
            // `startup_vector` selects the identity-mapped wakeup page.
            unsafe {
                send_xapic_startup_ipis(mmio_base as *mut u32, apic_id, startup_vector, tsc_hz);
            }
        }
    }

    Ok(())
}

/// Sends INIT, INIT-deassert, and two STARTUP IPIs in xAPIC mode through the
/// cached MMIO window per the Intel MP startup protocol.
///
/// # Safety
///
/// The calling processor's local APIC must be attached in xAPIC mode at
/// `apic_base`, `apic_id` must name a valid target processor, and
/// `startup_vector` must point to the identity-mapped 4 KiB wakeup page.
unsafe fn send_xapic_startup_ipis(
    apic_base: *mut u32,
    apic_id: u8,
    startup_vector: u8,
    tsc_hz: u64,
) {
    use x86::apic::{
        DeliveryMode, DeliveryStatus, DestinationMode, DestinationShorthand, Icr, Level,
        TriggerMode,
    };
    let init = Icr::for_xapic(
        0,
        ApicId::XApic(apic_id),
        DestinationShorthand::NoShorthand,
        DeliveryMode::Init,
        DestinationMode::Physical,
        DeliveryStatus::Idle,
        Level::Assert,
        TriggerMode::Level,
    );
    // SAFETY: caller guarantees local APIC is attached at `apic_base` and
    // `apic_id` is a valid target processor.
    unsafe {
        send_xapic_ipi(apic_base, &init);
    }
    stall_microseconds(tsc_hz, AP_STARTUP_INIT_ASSERT_MICROS);

    let init_deassert = Icr::for_xapic(
        0,
        ApicId::XApic(0),
        DestinationShorthand::AllIncludingSelf,
        DeliveryMode::Init,
        DestinationMode::Physical,
        DeliveryStatus::Idle,
        Level::Deassert,
        TriggerMode::Level,
    );
    // SAFETY: caller guarantees local APIC is attached at `apic_base`.
    unsafe {
        send_xapic_ipi(apic_base, &init_deassert);
    }
    stall_microseconds(tsc_hz, AP_STARTUP_INTER_IPI_MICROS);

    let startup = Icr::for_xapic(
        startup_vector,
        ApicId::XApic(apic_id),
        DestinationShorthand::NoShorthand,
        DeliveryMode::StartUp,
        DestinationMode::Physical,
        DeliveryStatus::Idle,
        Level::Assert,
        TriggerMode::Edge,
    );
    // SAFETY: caller guarantees local APIC is attached and `startup_vector`
    // points to the identity-mapped 4 KiB wakeup page.
    unsafe {
        send_xapic_ipi(apic_base, &startup);
    }
    stall_microseconds(tsc_hz, AP_STARTUP_INTER_IPI_MICROS);
    // SAFETY: second SIPI per Intel MP startup protocol to the same wakeup
    // page.
    unsafe {
        send_xapic_ipi(apic_base, &startup);
    }
}

fn send_startup_ipis(
    apic: &mut impl ApicControl,
    apic_id: ApicId,
    startup_vector: u8,
    tsc_hz: u64,
) {
    // SAFETY: local APIC is attached and `apic_id` is a valid target processor.
    unsafe {
        apic.ipi_init(apic_id);
    }
    stall_microseconds(tsc_hz, AP_STARTUP_INIT_ASSERT_MICROS);
    // SAFETY: local APIC is attached; deasserts the INIT IPI sent above.
    unsafe {
        apic.ipi_init_deassert();
    }
    stall_microseconds(tsc_hz, AP_STARTUP_INTER_IPI_MICROS);
    // SAFETY: local APIC is attached and `startup_vector` points to the
    // identity-mapped 4 KiB wakeup page.
    unsafe {
        apic.ipi_startup(apic_id, startup_vector);
    }
    stall_microseconds(tsc_hz, AP_STARTUP_INTER_IPI_MICROS);
    // SAFETY: second SIPI per Intel MP startup protocol to the same wakeup
    // page.
    unsafe {
        apic.ipi_startup(apic_id, startup_vector);
    }
}

fn stall_microseconds(tsc_hz: u64, microseconds: u64) {
    let ticks = tsc_hz.saturating_mul(microseconds) / 1_000_000;
    let deadline = read_tsc().saturating_add(ticks);
    while read_tsc() < deadline {
        core::hint::spin_loop();
    }
}

impl PhysicalOffsetAcpiHandler {
    fn physical_to_virtual<T>(&self, physical_address: usize) -> NonNull<T> {
        let virtual_address = physical_address
            .checked_add(self.physical_memory_offset)
            .unwrap_or_else(|| panic!("physical mapping overflow at {physical_address:#x}"));
        NonNull::new(virtual_address as *mut T)
            .unwrap_or_else(|| panic!("physical mapping produced a null virtual pointer"))
    }
}

impl Handler for PhysicalOffsetAcpiHandler {
    unsafe fn map_physical_region<T>(
        &self,
        physical_address: usize,
        size: usize,
    ) -> RawPhysicalMapping<T> {
        ensure_hhdm_range_mapped(self.physical_memory_offset, physical_address, size);
        // SAFETY: the virtual address is the direct-map alias of the
        // physical range, which no other mapping of this handler aliases
        // mutably, and `unmap_physical_region` has nothing to undo.
        unsafe {
            RawPhysicalMapping::new(
                physical_address,
                self.physical_to_virtual(physical_address),
                size,
                size,
            )
        }
    }

    unsafe fn unmap_physical_region<T>(&self, _region: RawPhysicalMapping<T>) {}

    fn read_u8(&self, address: usize) -> u8 {
        // SAFETY: requires `address` to be a valid mapped `u8` location for
        // this ACPI `Handler::read_u8` access.
        unsafe { (address as *const u8).read_volatile() }
    }

    fn read_u16(&self, address: usize) -> u16 {
        // SAFETY: requires `address` to be a valid aligned, mapped `u16`
        // location for this ACPI `Handler::read_u16` access.
        unsafe { (address as *const u16).read_volatile() }
    }

    fn read_u32(&self, address: usize) -> u32 {
        // SAFETY: requires `address` to be a valid aligned, mapped `u32`
        // location for this ACPI `Handler::read_u32` access.
        unsafe { (address as *const u32).read_volatile() }
    }

    fn read_u64(&self, address: usize) -> u64 {
        // SAFETY: requires `address` to be a valid aligned, mapped `u64`
        // location for this ACPI `Handler::read_u64` access.
        unsafe { (address as *const u64).read_volatile() }
    }

    fn write_u8(&self, address: usize, value: u8) {
        // SAFETY: requires `address` to be a valid writable, mapped `u8`
        // location for this ACPI `Handler::write_u8` access.
        unsafe { (address as *mut u8).write_volatile(value) }
    }

    fn write_u16(&self, address: usize, value: u16) {
        // SAFETY: requires `address` to be a valid aligned, writable, mapped
        // `u16` location for this ACPI `Handler::write_u16` access.
        unsafe { (address as *mut u16).write_volatile(value) }
    }

    fn write_u32(&self, address: usize, value: u32) {
        // SAFETY: requires `address` to be a valid aligned, writable, mapped
        // `u32` location for this ACPI `Handler::write_u32` access.
        unsafe { (address as *mut u32).write_volatile(value) }
    }

    fn write_u64(&self, address: usize, value: u64) {
        // SAFETY: requires `address` to be a valid aligned, writable, mapped
        // `u64` location for this ACPI `Handler::write_u64` access.
        unsafe { (address as *mut u64).write_volatile(value) }
    }

    fn read_io_u8(&self, port: u16) -> u8 {
        // SAFETY: ACPI AML `SystemIO` read at ring 0 on the requested `port`.
        unsafe { x86_64::instructions::port::PortReadOnly::<u8>::new(port).read() }
    }

    fn read_io_u16(&self, port: u16) -> u16 {
        // SAFETY: ACPI AML `SystemIO` read at ring 0 on the requested `port`.
        unsafe { x86_64::instructions::port::PortReadOnly::<u16>::new(port).read() }
    }

    fn read_io_u32(&self, port: u16) -> u32 {
        // SAFETY: ACPI AML `SystemIO` read at ring 0 on the requested `port`.
        unsafe { x86_64::instructions::port::PortReadOnly::<u32>::new(port).read() }
    }

    fn write_io_u8(&self, port: u16, value: u8) {
        // SAFETY: ACPI AML `SystemIO` write at ring 0 on the requested `port`.
        unsafe { x86_64::instructions::port::PortWriteOnly::<u8>::new(port).write(value) }
    }

    fn write_io_u16(&self, port: u16, value: u16) {
        // SAFETY: ACPI AML `SystemIO` write at ring 0 on the requested `port`.
        unsafe { x86_64::instructions::port::PortWriteOnly::<u16>::new(port).write(value) }
    }

    fn write_io_u32(&self, port: u16, value: u32) {
        // SAFETY: ACPI AML `SystemIO` write at ring 0 on the requested `port`.
        unsafe { x86_64::instructions::port::PortWriteOnly::<u32>::new(port).write(value) }
    }

    fn read_pci_u8(&self, address: PciAddress, offset: u16) -> u8 {
        LegacyPciConfigAccess::new().read_u8(address, offset)
    }

    fn read_pci_u16(&self, address: PciAddress, offset: u16) -> u16 {
        LegacyPciConfigAccess::new().read_u16(address, offset)
    }

    fn read_pci_u32(&self, address: PciAddress, offset: u16) -> u32 {
        // SAFETY: legacy PCI config space read at `address` + `offset`,
        // masked against invalid accesses by `LegacyPciConfigAccess`.
        unsafe { LegacyPciConfigAccess::new().read(address, offset) }
    }

    fn write_pci_u8(&self, address: PciAddress, offset: u16, value: u8) {
        LegacyPciConfigAccess::new().write_u8(address, offset, value)
    }

    fn write_pci_u16(&self, address: PciAddress, offset: u16, value: u16) {
        LegacyPciConfigAccess::new().write_u16(address, offset, value)
    }

    fn write_pci_u32(&self, address: PciAddress, offset: u16, value: u32) {
        // SAFETY: legacy PCI config space write at `address` + `offset`,
        // serialized by `LegacyPciConfigAccess`.
        unsafe { LegacyPciConfigAccess::new().write(address, offset, value) }
    }

    fn nanos_since_boot(&self) -> u64 {
        let ticks = read_tsc().saturating_sub(self.tsc_base);
        self.timebase.ticks_to_nanos(ticks)
    }

    fn stall(&self, microseconds: u64) {
        let ticks = self.timebase.frequency().saturating_mul(microseconds) / 1_000_000;
        let deadline = read_tsc().saturating_add(ticks);
        while read_tsc() < deadline {
            core::hint::spin_loop();
        }
    }

    fn sleep(&self, milliseconds: u64) {
        self.stall(milliseconds.saturating_mul(1_000));
    }

    /// AML mutexes need no state here, and the handle is the same for
    /// every one of them.
    ///
    /// A mutex keeps two threads of control out of the same AML region.
    /// The one AML interpreter this backend builds runs on the bootstrap
    /// processor only: `vmgenid` discovery during bring-up, before any
    /// secondary starts, and then the processor-hotplug task, which is
    /// local to that processor and evaluates each method to completion
    /// without awaiting in between. It therefore has one thread of
    /// control: every acquire succeeds at once, recursive acquires
    /// included, and a release has nothing to hand over.
    /// [`Self::acquire`] asserts that rather than assuming it, so an
    /// interpreter that ever ran elsewhere fails here instead of silently
    /// losing mutual exclusion.
    fn create_mutex(&self) -> acpi::Handle {
        acpi::Handle(0)
    }

    fn acquire(&self, _mutex: acpi::Handle, _timeout: u16) -> Result<(), acpi::aml::AmlError> {
        assert!(
            current_processor() == ProcessorId::new(0),
            "the AML interpreter ran outside the bootstrap processor, where its mutexes would \
             no longer provide mutual exclusion"
        );
        Ok(())
    }

    fn release(&self, _mutex: acpi::Handle) {}
}

fn prepare_wakeup_page(platform: &X86PlatformState, wakeup_page: &WakeupPage) {
    identity_map_wakeup_page(platform.physical_memory_offset, wakeup_page.physical_start);
    let bytes = wakeup_image();
    assert!(
        bytes.len() <= WAKEUP_PAGE_BYTES,
        "x86 wakeup image exceeded one page: {} bytes",
        bytes.len()
    );
    // SAFETY: `wakeup_page.virtual_start` points to the exclusively owned 4 KiB
    // wakeup page mapped in the direct map before any AP starts.
    unsafe {
        core::ptr::write_bytes(wakeup_page.virtual_start as *mut u8, 0, WAKEUP_PAGE_BYTES);
    }
    // SAFETY: `bytes.len() <= WAKEUP_PAGE_BYTES` is asserted above, and the
    // wakeup image in `.text`/`.rodata` does not overlap `wakeup_page`.
    unsafe {
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            wakeup_page.virtual_start as *mut u8,
            bytes.len(),
        );
    }
}

fn patch_wakeup_page(
    wakeup_virtual_start: usize,
    cr3: u64,
    stack_top: usize,
    boot_context: usize,
    runtime: usize,
    entry: usize,
) {
    write_u64_patch(wakeup_virtual_start, wakeup_cr3_offset(), cr3);
    write_u64_patch(
        wakeup_virtual_start,
        wakeup_stack_top_offset(),
        stack_top as u64,
    );
    write_u64_patch(
        wakeup_virtual_start,
        wakeup_context_offset(),
        boot_context as u64,
    );
    write_u64_patch(
        wakeup_virtual_start,
        wakeup_runtime_offset(),
        runtime as u64,
    );
    write_u64_patch(wakeup_virtual_start, wakeup_entry_offset(), entry as u64);
}

fn write_u64_patch(image_start: usize, offset: usize, value: u64) {
    let address = image_start
        .checked_add(offset)
        .unwrap_or_else(|| panic!("x86 wakeup image patch overflow at offset {offset:#x}"));
    // SAFETY: `offset` is an 8-byte aligned patch slot within the 4 KiB wakeup
    // page, and the caller holds `wakeup_lock` while no AP is executing it.
    unsafe {
        (address as *mut u64).write_volatile(value);
    }
}

fn current_cr3() -> u64 {
    let (frame, _) = Cr3::read();
    frame.start_address().as_u64()
}

fn identity_map_wakeup_page(physical_memory_offset: usize, wakeup_physical: usize) {
    let page = Page::<Size4KiB>::from_start_address(VirtAddr::new(wakeup_physical as u64))
        .unwrap_or_else(|error| panic!("invalid x86 wakeup page address: {error:?}"));
    let frame = PhysFrame::<Size4KiB>::from_start_address(PhysAddr::new(wakeup_physical as u64))
        .unwrap_or_else(|error| panic!("invalid x86 wakeup frame address: {error:?}"));
    // SAFETY: called on the BSP during bring-up before any AP starts, with
    // `physical_memory_offset` covering the active page tables.
    let mut mapper = unsafe { current_mapper(physical_memory_offset) };
    if mapper.translate_page(page).is_ok() {
        return;
    }
    let mut frame_allocator = DirectMappedFrameAllocator {
        physical_memory_offset,
    };
    // SAFETY: `page` is verified unmapped above, `frame` is the reserved
    // wakeup page, and `frame_allocator` returns zeroed direct-mapped frames.
    let flush = unsafe {
        mapper.map_to(
            page,
            frame,
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE,
            &mut frame_allocator,
        )
    };
    flush
        .unwrap_or_else(|error| panic!("failed to identity-map x86 wakeup page: {error:?}"))
        .flush();
}

pub(crate) fn map_mmio_window(
    physical_memory_offset: usize,
    physical_start: usize,
    bytes: usize,
) -> usize {
    let virtual_start = physical_memory_offset
        .checked_add(physical_start)
        .unwrap_or_else(|| panic!("x86 MMIO virtual address overflow at {physical_start:#x}"));
    let page_offset = virtual_start & (PAGE_BYTES - 1);
    let map_start = align_down(virtual_start, PAGE_BYTES);
    let map_bytes = align_up(
        page_offset
            .checked_add(bytes)
            .unwrap_or_else(|| panic!("x86 MMIO mapping size overflow")),
        PAGE_BYTES,
    );
    let mut frame_allocator = DirectMappedFrameAllocator {
        physical_memory_offset,
    };
    // SAFETY: `physical_memory_offset` is the active HHDM offset covering the
    // current `CR3` page-table hierarchy.
    let mut mapper = unsafe { current_mapper(physical_memory_offset) };

    for virtual_address in (map_start..map_start + map_bytes).step_by(PAGE_BYTES) {
        let page = Page::<Size4KiB>::from_start_address(VirtAddr::new(virtual_address as u64))
            .unwrap_or_else(|error| panic!("invalid x86 MMIO virtual page: {error:?}"));
        if mapper.translate_page(page).is_ok() {
            let entry =
                ensure_direct_mapped_leaf_entry(physical_memory_offset, page, &mut frame_allocator);
            entry.set_flags(
                entry.flags() | PageTableFlags::NO_CACHE | PageTableFlags::WRITE_THROUGH,
            );
            tlb::flush(VirtAddr::new(virtual_address as u64));
            continue;
        }

        let physical_address = virtual_address
            .checked_sub(physical_memory_offset)
            .unwrap_or_else(|| {
                panic!("x86 MMIO virtual address {virtual_address:#x} was outside the HHDM")
            });
        let frame =
            PhysFrame::<Size4KiB>::from_start_address(PhysAddr::new(physical_address as u64))
                .unwrap_or_else(|error| panic!("invalid x86 MMIO physical frame: {error:?}"));
        // SAFETY: `page` is unmapped in the HHDM, `frame` is the corresponding
        // physical MMIO frame, and `frame_allocator` returns zeroed tables.
        let flush = unsafe {
            mapper.map_to(
                page,
                frame,
                PageTableFlags::PRESENT
                    | PageTableFlags::WRITABLE
                    | PageTableFlags::NO_CACHE
                    | PageTableFlags::WRITE_THROUGH,
                &mut frame_allocator,
            )
        };
        flush
            .unwrap_or_else(|error| panic!("failed to map x86 MMIO page: {error:?}"))
            .flush();
    }

    virtual_start
}

pub(crate) fn ensure_hhdm_range_mapped(
    physical_memory_offset: usize,
    physical_start: usize,
    bytes: usize,
) {
    let page_offset = physical_start & (PAGE_BYTES - 1);
    let map_start = align_down(physical_start, PAGE_BYTES);
    let map_bytes = align_up(
        page_offset
            .checked_add(bytes.max(1))
            .unwrap_or_else(|| panic!("x86 HHDM mapping size overflow")),
        PAGE_BYTES,
    );
    // SAFETY: `physical_memory_offset` is the active HHDM offset covering the
    // current `CR3` page-table hierarchy.
    let mut mapper = unsafe { current_mapper(physical_memory_offset) };
    let mut frame_allocator = DirectMappedFrameAllocator {
        physical_memory_offset,
    };

    for physical_address in (map_start..map_start + map_bytes).step_by(PAGE_BYTES) {
        let virtual_address = physical_memory_offset
            .checked_add(physical_address)
            .unwrap_or_else(|| {
                panic!("x86 HHDM virtual address overflow at {physical_address:#x}")
            });
        let page = Page::<Size4KiB>::from_start_address(VirtAddr::new(virtual_address as u64))
            .unwrap_or_else(|error| panic!("invalid x86 HHDM virtual page: {error:?}"));
        if mapper.translate_page(page).is_ok() {
            continue;
        }
        let frame =
            PhysFrame::<Size4KiB>::from_start_address(PhysAddr::new(physical_address as u64))
                .unwrap_or_else(|error| panic!("invalid x86 HHDM physical frame: {error:?}"));
        // SAFETY: `page` is unmapped in the HHDM, `frame` is its physical
        // backing frame, and `frame_allocator` returns zeroed tables.
        let flush = unsafe {
            mapper.map_to(
                page,
                frame,
                PageTableFlags::PRESENT | PageTableFlags::WRITABLE,
                &mut frame_allocator,
            )
        };
        flush
            .unwrap_or_else(|error| panic!("failed to map x86 HHDM page: {error:?}"))
            .flush();
    }
}

fn ensure_direct_mapped_leaf_entry(
    physical_memory_offset: usize,
    page: Page<Size4KiB>,
    frame_allocator: &mut DirectMappedFrameAllocator,
) -> &mut PageTableEntry {
    let p4 = current_level_4_table(physical_memory_offset);
    let p3 = next_table_mut(
        physical_memory_offset,
        &mut p4[page.p4_index()],
        "x86 MMIO direct-map P4 entry",
    );
    let p2 = next_or_split_p3_table(
        physical_memory_offset,
        &mut p3[page.p3_index()],
        frame_allocator,
    );
    let p1 = next_or_split_p2_table(
        physical_memory_offset,
        &mut p2[page.p2_index()],
        frame_allocator,
    );
    let entry = &mut p1[page.p1_index()];
    assert!(
        !entry.is_unused(),
        "x86 MMIO direct-map leaf entry was unexpectedly unmapped"
    );
    entry
}

fn current_level_4_table(physical_memory_offset: usize) -> &'static mut PageTable {
    let (level_4, _) = Cr3::read();
    let virtual_address = level_4
        .start_address()
        .as_u64()
        .checked_add(physical_memory_offset as u64)
        .unwrap_or_else(|| panic!("x86 level-4 page table virtual address overflow"));
    // SAFETY: `Cr3::read()` yields the active 4 KiB-aligned PML4 frame mapped
    // through `physical_memory_offset`.
    unsafe { &mut *(virtual_address as *mut PageTable) }
}

fn next_table_mut<'a>(
    physical_memory_offset: usize,
    entry: &'a mut PageTableEntry,
    context: &str,
) -> &'a mut PageTable {
    assert!(!entry.is_unused(), "{context} was unexpectedly unmapped");
    assert!(
        !entry.flags().contains(PageTableFlags::HUGE_PAGE),
        "{context} unexpectedly mapped a huge page"
    );
    let virtual_address = entry
        .addr()
        .as_u64()
        .checked_add(physical_memory_offset as u64)
        .unwrap_or_else(|| panic!("{context} virtual address overflow"));
    // SAFETY: `entry` is present and not a huge page, so `entry.addr()` is a
    // 4 KiB-aligned child page-table frame mapped through the HHDM.
    unsafe { &mut *(virtual_address as *mut PageTable) }
}

fn next_or_split_p3_table<'a>(
    physical_memory_offset: usize,
    entry: &'a mut PageTableEntry,
    frame_allocator: &mut DirectMappedFrameAllocator,
) -> &'a mut PageTable {
    if entry.flags().contains(PageTableFlags::HUGE_PAGE) {
        return split_p3_huge_page(physical_memory_offset, entry, frame_allocator);
    }
    next_table_mut(
        physical_memory_offset,
        entry,
        "x86 MMIO direct-map P3 entry",
    )
}

fn next_or_split_p2_table<'a>(
    physical_memory_offset: usize,
    entry: &'a mut PageTableEntry,
    frame_allocator: &mut DirectMappedFrameAllocator,
) -> &'a mut PageTable {
    if entry.flags().contains(PageTableFlags::HUGE_PAGE) {
        return split_p2_huge_page(physical_memory_offset, entry, frame_allocator);
    }
    next_table_mut(
        physical_memory_offset,
        entry,
        "x86 MMIO direct-map P2 entry",
    )
}

fn split_p3_huge_page<'a>(
    physical_memory_offset: usize,
    entry: &'a mut PageTableEntry,
    frame_allocator: &mut DirectMappedFrameAllocator,
) -> &'a mut PageTable {
    let original_flags = entry.flags();
    let base = entry.addr().as_u64();
    let (frame, table) = allocate_page_table(physical_memory_offset, frame_allocator);
    for (index, child_entry) in table.iter_mut().enumerate() {
        let address = base
            .checked_add((index as u64) * Size2MiB::SIZE)
            .unwrap_or_else(|| panic!("x86 split 1GiB direct-map overflow"));
        child_entry.set_addr(
            PhysAddr::new(address),
            original_flags | PageTableFlags::HUGE_PAGE,
        );
    }
    entry.set_frame(frame, parent_table_flags(original_flags));
    table
}

fn split_p2_huge_page<'a>(
    physical_memory_offset: usize,
    entry: &'a mut PageTableEntry,
    frame_allocator: &mut DirectMappedFrameAllocator,
) -> &'a mut PageTable {
    let original_flags = entry.flags();
    let leaf_flags = original_flags & !PageTableFlags::HUGE_PAGE;
    let base = entry.addr().as_u64();
    let (frame, table) = allocate_page_table(physical_memory_offset, frame_allocator);
    for (index, child_entry) in table.iter_mut().enumerate() {
        let address = base
            .checked_add((index as u64) * Size4KiB::SIZE)
            .unwrap_or_else(|| panic!("x86 split 2MiB direct-map overflow"));
        let frame = PhysFrame::<Size4KiB>::from_start_address(PhysAddr::new(address))
            .unwrap_or_else(|error| panic!("invalid x86 split 2MiB frame address: {error:?}"));
        child_entry.set_frame(frame, leaf_flags);
    }
    entry.set_frame(frame, parent_table_flags(original_flags));
    table
}

fn allocate_page_table(
    physical_memory_offset: usize,
    frame_allocator: &mut DirectMappedFrameAllocator,
) -> (PhysFrame<Size4KiB>, &'static mut PageTable) {
    let frame = frame_allocator
        .allocate_frame()
        .unwrap_or_else(|| panic!("failed to allocate x86 page-table frame for MMIO split"));
    let virtual_address = frame
        .start_address()
        .as_u64()
        .checked_add(physical_memory_offset as u64)
        .unwrap_or_else(|| panic!("x86 page-table frame virtual address overflow"));
    // SAFETY: `frame` is a freshly allocated, exclusive 4 KiB frame mapped at
    // `virtual_address` via `physical_memory_offset`.
    let table = unsafe { &mut *(virtual_address as *mut PageTable) };
    table.zero();
    (frame, table)
}

fn parent_table_flags(flags: PageTableFlags) -> PageTableFlags {
    let mut parent = PageTableFlags::PRESENT;
    if flags.contains(PageTableFlags::WRITABLE) {
        parent |= PageTableFlags::WRITABLE;
    }
    if flags.contains(PageTableFlags::USER_ACCESSIBLE) {
        parent |= PageTableFlags::USER_ACCESSIBLE;
    }
    if flags.contains(PageTableFlags::WRITE_THROUGH) {
        parent |= PageTableFlags::WRITE_THROUGH;
    }
    if flags.contains(PageTableFlags::NO_CACHE) {
        parent |= PageTableFlags::NO_CACHE;
    }
    parent
}

/// Returns an `OffsetPageTable` over the active `CR3` level-4 page table.
///
/// # Safety
///
/// `physical_memory_offset` must be the valid HHDM offset covering the active
/// page-table hierarchy, and the caller must ensure exclusive mutable access to
/// the active page tables for the lifetime of the returned mapper.
pub(crate) unsafe fn current_mapper(physical_memory_offset: usize) -> OffsetPageTable<'static> {
    let (level_4, _) = Cr3::read();
    let virtual_address = level_4
        .start_address()
        .as_u64()
        .checked_add(physical_memory_offset as u64)
        .unwrap_or_else(|| panic!("x86 level-4 page table virtual address overflow"));
    // SAFETY: caller guarantees `physical_memory_offset` maps the active PML4
    // frame and no concurrent mutable access aliases it.
    let table = unsafe { &mut *(virtual_address as *mut PageTable) };
    // SAFETY: `table` is the active level-4 page table and
    // `physical_memory_offset` maps all physical page-table frames.
    unsafe { OffsetPageTable::new(table, VirtAddr::new(physical_memory_offset as u64)) }
}

pub(crate) struct DirectMappedFrameAllocator {
    pub(crate) physical_memory_offset: usize,
}

// SAFETY: each allocation returns a fresh, 4 KiB-aligned zeroed frame from the
// kernel heap inside the direct physical map, never allocated twice.
unsafe impl FrameAllocator<Size4KiB> for DirectMappedFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        let layout = Layout::from_size_align(Size4KiB::SIZE as usize, Size4KiB::SIZE as usize)
            .unwrap_or_else(|_| panic!("failed to build x86 page-table frame layout"));
        // SAFETY: `layout` has non-zero size 4096 and power-of-two alignment 4096.
        let pointer = unsafe { alloc_zeroed(layout) };
        let pointer = NonNull::new(pointer)
            .unwrap_or_else(|| panic!("failed to allocate x86 page-table frame"));
        let virtual_address = pointer.as_ptr() as usize;
        assert!(
            virtual_address >= self.physical_memory_offset,
            "page-table frame was allocated outside the physical-memory direct map"
        );
        let physical_address = virtual_address - self.physical_memory_offset;
        Some(
            PhysFrame::from_start_address(PhysAddr::new(physical_address as u64)).unwrap_or_else(
                |error| {
                    panic!("allocated x86 page-table frame had invalid physical address: {error:?}")
                },
            ),
        )
    }
}

/// One exception or interrupt stack for one processor, as the byte
/// range the TSS names the top of, in the memory of the node `local`
/// is on.
fn exception_stack(local: &LocalMemory<'_, UserMemoryPool>) -> Range<usize> {
    let base = carve_aligned_zeroed(local, EXCEPTION_STACK_BYTES, 16);
    base..base + EXCEPTION_STACK_BYTES
}

/// `size` zeroed bytes aligned to `align`, carved from the node `local`
/// is on, as an address. They are never returned.
fn carve_aligned_zeroed(
    local: &LocalMemory<'_, UserMemoryPool>,
    size: usize,
    align: usize,
) -> usize {
    let layout = Layout::from_size_align(size, align).unwrap_or_else(|_| {
        panic!("failed to build aligned allocation layout size={size} align={align}")
    });
    local.carve_zeroed(layout).as_ptr() as usize
}

use helios_hal::{align_down, align_up};

fn wakeup_image() -> &'static [u8] {
    let start = &raw const helios_x86_secondary_wakeup_start as usize;
    let end = &raw const helios_x86_secondary_wakeup_end as usize;
    // SAFETY: `start..end` spans the immutable secondary wakeup image emitted
    // by `global_asm!` into the kernel image.
    unsafe { core::slice::from_raw_parts(start as *const u8, end - start) }
}

fn wakeup_cr3_offset() -> usize {
    let symbol = &raw const helios_x86_secondary_wakeup_cr3;
    wakeup_symbol_offset(symbol)
}

fn wakeup_stack_top_offset() -> usize {
    let symbol = &raw const helios_x86_secondary_wakeup_stack_top;
    wakeup_symbol_offset(symbol)
}

fn wakeup_context_offset() -> usize {
    let symbol = &raw const helios_x86_secondary_wakeup_context;
    wakeup_symbol_offset(symbol)
}

fn wakeup_runtime_offset() -> usize {
    let symbol = &raw const helios_x86_secondary_wakeup_runtime;
    wakeup_symbol_offset(symbol)
}

fn wakeup_entry_offset() -> usize {
    let symbol = &raw const helios_x86_secondary_wakeup_entry;
    wakeup_symbol_offset(symbol)
}

fn wakeup_symbol_offset(symbol: *const u8) -> usize {
    let start = &raw const helios_x86_secondary_wakeup_start as usize;
    (symbol as usize)
        .checked_sub(start)
        .unwrap_or_else(|| panic!("x86 wakeup symbol precedes image start"))
}

unsafe extern "C" {
    static helios_x86_secondary_wakeup_start: u8;
    static helios_x86_secondary_wakeup_end: u8;
    static helios_x86_secondary_wakeup_cr3: u8;
    static helios_x86_secondary_wakeup_stack_top: u8;
    static helios_x86_secondary_wakeup_context: u8;
    static helios_x86_secondary_wakeup_runtime: u8;
    static helios_x86_secondary_wakeup_entry: u8;
}
