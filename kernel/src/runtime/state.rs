extern crate alloc;

use alloc::format;
use core::panic::Location;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use triomphe::Arc;

use crate::hv::HvTelemetryRegistry;
use crate::inspect::{InspectRegistry, KernelTelemetrySnapshot};
use crate::{
    BOOT_DEVICE, BootFs, BootPayload, DEFAULT_PERF_METRIC_CAPACITY, DEFAULT_PROFILE_STACK_CAPACITY,
    DEFAULT_TRACE_HISTORY_CAPACITY, EmbeddedInit, FoldedProfileSample, HEAP_SIZE_CLASS_COUNT,
    HOST_SHARE_GUEST_MOUNT_PATH, HeapStats, HostShare, InstanceId, InstanceRegistry,
    InstructionSampler, MountTable, MountedFs, Namespace, Notify, NotifyWaiter, PerfMetricFilter,
    PerfMetricHistory, PerfMetricSample, PerfSample, ProfileFilter, ProfileScope, ProfileSink,
    Settings, TraceCursorPage, TraceEvent, TraceFilter, TraceLog,
};
use crate::{MachineGeneration, MachineGenerationHandle, RootEntropy, RootEntropyHandle};
use crate::{MountGrant, MountSharing};
use crossbeam_utils::CachePadded;
use helios_hal::cpu::{Cpu, HardwarePerfCounterDelta, Timebase};
use helios_hal::fs::FileSystemRights;
use helios_hal::rtc::{RealTimeClock, UnixSeconds};
use spin::{Mutex, Once};

use crate::memory::BalloonHandle;

use crate::component::{
    ComponentRuntimeState, PerProcessorProvider, ProviderReceiver, ProviderSlot, provider_channel,
};
use crate::device::DeviceGrantRegistry;
use crate::hibernate::{HibernateOutcome, HibernateRequest, HibernateRequestError};
use crate::network::HttpExchange;
use crate::{AttachedStorage, BlockCache, BlockService, HostFileSystem, Storage};

/// Terminal platform action requested by the root supervisor when a
/// `critical = "system"` component fails unrecoverably.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatalEscalationAction {
    Halt,
    Reboot,
}

/// Structured fatal diagnostic record emitted during a controlled root
/// supervisor escalation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FatalEscalationRecord {
    pub component: alloc::string::String,
    pub instance_id: Option<InstanceId>,
    pub reason: alloc::string::String,
    pub restart_count: u32,
    pub action: FatalEscalationAction,
    pub mounts_flushed: bool,
}

#[derive(Clone)]
pub struct RuntimeState<
    ProgramService,
    NetworkService,
    StorageImpl: Storage,
    VsockImpl = crate::NoVsock,
> {
    inner: Arc<RuntimeStateInner<ProgramService, NetworkService, StorageImpl, VsockImpl>>,
}

struct RuntimeStateInner<
    ProgramService,
    NetworkService,
    StorageImpl: Storage,
    VsockImpl = crate::NoVsock,
> {
    boot_ticks: u64,
    timebase: Timebase,
    boot_timeline: crate::BootTimeline,
    processor_count: u32,
    instance_registry: InstanceRegistry,
    program_service: Mutex<Option<ProgramService>>,
    program_service_ready: Notify,
    network_service_installed: AtomicBool,
    network_service: Once<NetworkService>,
    network_service_ready: Notify,
    /// Machine-wide retirement sink for socket handles whose owner drops
    /// after their store has already torn down.
    orphaned_sockets: crate::RuntimeSocketRetirement,
    /// The boot-seeded root DRBG. Installed by the backend before any
    /// component runs; every instance's `EntropyPool` is derived from
    /// it, so a kernel that reaches component start-up without one is a
    /// bring-up bug rather than a degraded mode.
    root_entropy: Once<RootEntropyHandle>,
    /// The machine generation the backend created for this boot, which
    /// the root DRBG rekeys against and the reactions to a restore wait
    /// on. Installed before the root entropy.
    machine_generation: Once<MachineGenerationHandle>,
    /// This boot's Ed25519 machine identity key, settled alongside the
    /// compiler-signing key from the measured-boot or ephemeral seed.
    machine_identity: Once<crate::MachineIdentityKey>,
    /// This boot's hibernate authentication key (present only when the
    /// signing seed came from a TPM-sealed slot) and the seed's provenance.
    hibernate_auth: Once<(Option<crate::HibernateAuthKey>, crate::SeedSource)>,
    /// Compiler-signing key settled early during BSP bring-up so the
    /// hibernate boot probe can read `hibernate_auth` before program service
    /// installation; consumed once by `install_component_host_program_service`.
    settled_cwasm_signing_key: Mutex<Option<crate::CwasmSigningKey>>,
    /// Nonzero token of the active `snapshot-hold` keeping the 9p share quiet
    /// for a VM snapshot, or `0` when no hold is in force.
    snapshot_hold_token: AtomicU64,
    /// Monotonic token generator for `snapshot_hold_token` (starts at `1`;
    /// skips `0` on wrap).
    next_snapshot_hold_token: AtomicU64,
    /// Single-slot static-dispatch hand-off to the BSP-local hibernate service
    /// task installed by bare-metal backends. Empty on backends without
    /// hibernation (such as `hosted`), where `request_hibernate` returns
    /// [`HibernateRequestError::Unsupported`].
    hibernate_service: ProviderSlot<HibernateRequest>,
    /// True while a hibernate request is executing on the BSP, so concurrent
    /// callers fail immediately with [`HibernateRequestError::Busy`].
    hibernate_in_progress: AtomicBool,
    /// Armed on resume when the caller owned the debug serial port, so the
    /// `[KDBG resume:ok]` marker is emitted atomically when `inspector-host`
    /// reclaims `DebugPort` right before starting the next serial handshake.
    deferred_resume_marker: AtomicBool,
    /// Nanoseconds between the monotonic clock and wall time, as the
    /// platform's real-time clock last set them: at bring-up, and again
    /// after each machine restore. Unseeded on a machine that carries no
    /// such clock, where wall time is uptime.
    wall_clock: crate::exec::WallClock,
    /// Per-processor sharded queues into the `http-client` kernel plugin.
    /// Empty on a kernel image that does not provision the plugin, in which
    /// case the runtime adapter answers a configuration error rather than
    /// trapping.
    http_client: PerProcessorProvider<HttpExchange>,
    host_fs_service: Mutex<Option<StorageImpl::HostShare>>,
    /// The block cache over the machine's mount-source disks, once the
    /// kernel identified them. Empty on a machine with none, where a
    /// disk mount is refused as unavailable.
    mount_sources: Once<BlockCache<StorageImpl::Disk>>,
    /// The dedicated hibernate image disk (`helios-hibernate`), once the
    /// kernel identified it. Empty on a machine with none.
    hibernate_disk: Once<StorageImpl::Disk>,
    /// True while the asynchronous block-discovery task is identifying disks
    /// and opening mount sources; cleared once `install_mount_sources` has
    /// published them so early mount requests wait instead of racing boot.
    block_discovery_pending: AtomicBool,
    block_discovery_ready: Notify,
    /// What the kernel publishes about its disks once it identified them
    /// and proved the scratch disk: the scratch disk's counters and the
    /// compressed pool's settings. Empty on a machine with no block
    /// device.
    block_service: Once<BlockService>,
    /// The devices the machine is willing to hand to user-mode drivers,
    /// as discovery published them. Empty on a machine whose backend
    /// found nothing outside the hardware it drives itself.
    device_grants: DeviceGrantRegistry,
    /// User-mode block drivers registered by the root supervisor, mapped
    /// by granted device name and looked up by serial on mount.
    plugin_audio: crate::PluginAudioSlot,
    /// The machine's display, once the backend brought the device up
    /// and the kernel took ownership of it. Empty on a machine with no
    /// display device, where a claim is refused rather than trapping.
    display_service: Once<crate::display::DisplayService>,
    /// The machine's input devices, once the backend brought them up
    /// and the kernel took ownership of them. Empty on a machine with
    /// none, where a claim is refused rather than trapping.
    input_service: Once<crate::input::InputService>,
    /// The display engine's rendering half, once the backend brought
    /// the device up and the kernel took ownership of it. Empty on a
    /// machine with no display device at all, where a claim is refused
    /// `unavailable` rather than trapping; installed even when the
    /// device renders nothing, where a claim answers `no-renderer`.
    gpu3d_service: Once<crate::gpu::Gpu3dService>,
    /// The machine's client windows. Always present — it costs a few
    /// words and a program may ask for a window on any machine — and
    /// empty of surfaces until a compositor is provisioned.
    surface_service: crate::surface::SurfaceService,
    /// Queue into the `compositor` kernel plugin. Empty on a kernel
    /// image that does not provision the plugin, in which case
    /// `helios:system/surface` answers `unavailable` rather than
    /// trapping.
    compositor: ProviderSlot<crate::surface::SurfaceRequest>,
    /// The machine's sound device, once the backend brought it up and
    /// the kernel took ownership of it. Empty on a machine with none,
    /// where a claim is refused rather than trapping.
    audio_service: Once<crate::audio::AudioService>,
    /// What the platform's IOMMU confines, once the backend has built
    /// the domains. Empty on a machine whose devices are not behind one.
    iommu_report: Once<alloc::sync::Arc<crate::IommuReport>>,
    /// The ISA level the program service compiles guest code for, chosen
    /// when the state is built and reported through the statistics.
    guest_isa: crate::isa::GuestIsa,
    /// The memory balloon the host resizes this guest through. Empty on
    /// a machine that gave the kernel none.
    balloon: Once<BalloonHandle>,
    /// Swap, once a backend with a lazy-commit address space and a disk
    /// to write to has brought it up. Empty everywhere else.
    swap: Once<crate::SwapHandle>,
    /// The machine's link to its host, once a backend brought a vsock
    /// device up. Empty on a machine with no vsock device, where the
    /// runtime adapter answers `unavailable` rather than trapping.
    vsock_service: Once<VsockImpl>,
    /// The user payload the backend handed the kernel — root component,
    /// `argv0`, and the boot filesystem it carries — parsed from the
    /// boot module at bring-up.
    payload: BootPayload,
    /// Monotonic counter bumped whenever a hardware service (`display`,
    /// `input`, `gpu3d`, `audio`, `vsock`) comes online, combined with
    /// `device_grants.version()` for `root-supervisor.subscribe-hardware`.
    hardware_version: AtomicU64,
    hardware_changed: Notify,
    /// Last structured fatal escalation recorded before halt/reboot.
    fatal_escalation: Mutex<Option<FatalEscalationRecord>>,
    /// The root namespace: the kernel's own process tree, which every
    /// program's tree descends from. Its root is the payload's boot
    /// filesystem; the host share joins its table once a backend installs
    /// the 9p client.
    namespace: Namespace<StorageImpl>,
    tracing: TraceLog,
    /// The profile and perf histories, held as a handle rather than as
    /// fields so a subsystem this state owns can record into them
    /// without naming the state's own type (see [`ProfileSink`]).
    profiles: ProfileSink,
    /// Instruction-address samples, with their own start and stop. A
    /// backend whose timer captures them installs its capture here during
    /// bring-up.
    instructions: InstructionSampler,
    /// Component-published lock-free inspect spans (`/instances/<id>/<name>/*`).
    inspect: InspectRegistry,
    /// Per-processor sampling windows for `/kernel/processors/{id}/busy-permille`.
    processor_busy_sampler: Mutex<crate::exec::ProcessorBusySampler>,
    /// This machine's explicit executor group, installed on bootstrap so
    /// telemetry and `/proc` observe online counts and processor activity
    /// without a process-wide static.
    executor_group: Once<crate::ExecutorGroup>,
    /// Live virtual-machine telemetry exposed under `/kernel/hv/*`.
    hv_telemetry: HvTelemetryRegistry,
    /// Weak handles to live Linux containers exposed under `/kernel/containers/*`.
    #[cfg(feature = "linux")]
    containers: Mutex<alloc::vec::Vec<alloc::sync::Weak<crate::LinuxContainer<StorageImpl>>>>,
    heap_perf_snapshot: HeapPerfSnapshot,
    /// The operator's machine-wide settings. Padded to its own cache
    /// line: every process creation reads them and the profile counters
    /// above are written constantly. Its words are written by whichever
    /// processor serves a write (see [`crate::Settings`]).
    settings: Arc<CachePadded<Settings>>,
}

struct HeapPerfSnapshot {
    allocation_count: AtomicU64,
    deallocation_count: AtomicU64,
    reallocation_count: AtomicU64,
    total_allocation_bytes: AtomicU64,
    total_deallocation_bytes: AtomicU64,
    total_reallocation_bytes: AtomicU64,
    size_class_allocation_count: [AtomicU64; HEAP_SIZE_CLASS_COUNT],
    size_class_deallocation_count: [AtomicU64; HEAP_SIZE_CLASS_COUNT],
    size_class_reallocation_count: [AtomicU64; HEAP_SIZE_CLASS_COUNT],
    size_class_allocation_bytes: [AtomicU64; HEAP_SIZE_CLASS_COUNT],
    size_class_deallocation_bytes: [AtomicU64; HEAP_SIZE_CLASS_COUNT],
    size_class_reallocation_bytes: [AtomicU64; HEAP_SIZE_CLASS_COUNT],
}

impl HeapPerfSnapshot {
    const fn new() -> Self {
        Self {
            allocation_count: AtomicU64::new(0),
            deallocation_count: AtomicU64::new(0),
            reallocation_count: AtomicU64::new(0),
            total_allocation_bytes: AtomicU64::new(0),
            total_deallocation_bytes: AtomicU64::new(0),
            total_reallocation_bytes: AtomicU64::new(0),
            size_class_allocation_count: [const { AtomicU64::new(0) }; HEAP_SIZE_CLASS_COUNT],
            size_class_deallocation_count: [const { AtomicU64::new(0) }; HEAP_SIZE_CLASS_COUNT],
            size_class_reallocation_count: [const { AtomicU64::new(0) }; HEAP_SIZE_CLASS_COUNT],
            size_class_allocation_bytes: [const { AtomicU64::new(0) }; HEAP_SIZE_CLASS_COUNT],
            size_class_deallocation_bytes: [const { AtomicU64::new(0) }; HEAP_SIZE_CLASS_COUNT],
            size_class_reallocation_bytes: [const { AtomicU64::new(0) }; HEAP_SIZE_CLASS_COUNT],
        }
    }

    fn reset(&self, stats: HeapStats) {
        self.allocation_count
            .store(stats.allocation_count, Ordering::Release);
        self.deallocation_count
            .store(stats.deallocation_count, Ordering::Release);
        self.reallocation_count
            .store(stats.reallocation_count, Ordering::Release);
        self.total_allocation_bytes
            .store(stats.total_allocation_bytes, Ordering::Release);
        self.total_deallocation_bytes
            .store(stats.total_deallocation_bytes, Ordering::Release);
        self.total_reallocation_bytes
            .store(stats.total_reallocation_bytes, Ordering::Release);
        reset_heap_size_class_snapshot(
            &self.size_class_allocation_count,
            stats.size_class_allocation_count,
        );
        reset_heap_size_class_snapshot(
            &self.size_class_deallocation_count,
            stats.size_class_deallocation_count,
        );
        reset_heap_size_class_snapshot(
            &self.size_class_reallocation_count,
            stats.size_class_reallocation_count,
        );
        reset_heap_size_class_snapshot(
            &self.size_class_allocation_bytes,
            stats.size_class_allocation_bytes,
        );
        reset_heap_size_class_snapshot(
            &self.size_class_deallocation_bytes,
            stats.size_class_deallocation_bytes,
        );
        reset_heap_size_class_snapshot(
            &self.size_class_reallocation_bytes,
            stats.size_class_reallocation_bytes,
        );
    }
}

fn swap_delta(value: &AtomicU64, current: u64) -> u64 {
    let previous = value.swap(current, Ordering::AcqRel);
    current.saturating_sub(previous)
}

fn reset_heap_size_class_snapshot(
    snapshot: &[AtomicU64; HEAP_SIZE_CLASS_COUNT],
    current: [u64; HEAP_SIZE_CLASS_COUNT],
) {
    for (slot, value) in snapshot.iter().zip(current) {
        slot.store(value, Ordering::Release);
    }
}

fn heap_size_class_delta(
    snapshot: &[AtomicU64; HEAP_SIZE_CLASS_COUNT],
    current: [u64; HEAP_SIZE_CLASS_COUNT],
) -> [u64; HEAP_SIZE_CLASS_COUNT] {
    core::array::from_fn(|index| swap_delta(&snapshot[index], current[index]))
}

fn record_heap_delta_metric(
    metrics: &Mutex<PerfMetricHistory>,
    name: &'static str,
    events: u64,
    bytes: u64,
) {
    if events == 0 && bytes == 0 {
        return;
    }
    metrics.lock().record_parts(
        ProfileScope::Kernel,
        "kernel;heap;",
        name,
        PerfSample {
            events,
            elapsed_nanos: 0,
            counters: HardwarePerfCounterDelta::default(),
            bytes,
        },
    );
}

#[derive(Clone, Copy)]
enum HeapMetricKind {
    Alloc,
    Dealloc,
    Realloc,
}

fn record_heap_size_class_delta_metrics(
    metrics: &Mutex<PerfMetricHistory>,
    kind: HeapMetricKind,
    events: [u64; HEAP_SIZE_CLASS_COUNT],
    bytes: [u64; HEAP_SIZE_CLASS_COUNT],
) {
    for index in 0..HEAP_SIZE_CLASS_COUNT {
        record_heap_delta_metric(
            metrics,
            heap_size_class_metric_name(kind, index),
            events[index],
            bytes[index],
        );
    }
}

fn heap_size_class_metric_name(kind: HeapMetricKind, index: usize) -> &'static str {
    match (kind, index) {
        (HeapMetricKind::Alloc, 0) => "alloc-size-0008",
        (HeapMetricKind::Alloc, 1) => "alloc-size-0016",
        (HeapMetricKind::Alloc, 2) => "alloc-size-0032",
        (HeapMetricKind::Alloc, 3) => "alloc-size-0064",
        (HeapMetricKind::Alloc, 4) => "alloc-size-0128",
        (HeapMetricKind::Alloc, 5) => "alloc-size-0256",
        (HeapMetricKind::Alloc, 6) => "alloc-size-0512",
        (HeapMetricKind::Alloc, 7) => "alloc-size-1024",
        (HeapMetricKind::Alloc, 8) => "alloc-size-4096",
        (HeapMetricKind::Alloc, 9) => "alloc-size-16k",
        (HeapMetricKind::Alloc, 10) => "alloc-size-64k",
        (HeapMetricKind::Alloc, 11) => "alloc-size-large",
        (HeapMetricKind::Dealloc, 0) => "dealloc-size-0008",
        (HeapMetricKind::Dealloc, 1) => "dealloc-size-0016",
        (HeapMetricKind::Dealloc, 2) => "dealloc-size-0032",
        (HeapMetricKind::Dealloc, 3) => "dealloc-size-0064",
        (HeapMetricKind::Dealloc, 4) => "dealloc-size-0128",
        (HeapMetricKind::Dealloc, 5) => "dealloc-size-0256",
        (HeapMetricKind::Dealloc, 6) => "dealloc-size-0512",
        (HeapMetricKind::Dealloc, 7) => "dealloc-size-1024",
        (HeapMetricKind::Dealloc, 8) => "dealloc-size-4096",
        (HeapMetricKind::Dealloc, 9) => "dealloc-size-16k",
        (HeapMetricKind::Dealloc, 10) => "dealloc-size-64k",
        (HeapMetricKind::Dealloc, 11) => "dealloc-size-large",
        (HeapMetricKind::Realloc, 0) => "realloc-size-0008",
        (HeapMetricKind::Realloc, 1) => "realloc-size-0016",
        (HeapMetricKind::Realloc, 2) => "realloc-size-0032",
        (HeapMetricKind::Realloc, 3) => "realloc-size-0064",
        (HeapMetricKind::Realloc, 4) => "realloc-size-0128",
        (HeapMetricKind::Realloc, 5) => "realloc-size-0256",
        (HeapMetricKind::Realloc, 6) => "realloc-size-0512",
        (HeapMetricKind::Realloc, 7) => "realloc-size-1024",
        (HeapMetricKind::Realloc, 8) => "realloc-size-4096",
        (HeapMetricKind::Realloc, 9) => "realloc-size-16k",
        (HeapMetricKind::Realloc, 10) => "realloc-size-64k",
        (HeapMetricKind::Realloc, 11) => "realloc-size-large",
        _ => panic!("unknown kernel heap size class metric"),
    }
}

impl<ProgramService, NetworkService, StorageImpl, VsockImpl>
    RuntimeState<ProgramService, NetworkService, StorageImpl, VsockImpl>
where
    ProgramService: Clone,
    NetworkService: Clone,
    StorageImpl: Storage,
    VsockImpl: Clone,
{
    pub fn new(
        timebase: Timebase,
        processor_count: usize,
        boot_ticks: u64,
        payload: BootPayload,
        guest_isa: crate::isa::GuestIsa,
    ) -> Self {
        let settings = Arc::new(CachePadded::new(Settings::default()));
        let memory_storage = crate::vfs::MemoryStorageBudget::for_default_pool(settings.clone());
        Self {
            inner: Arc::new(RuntimeStateInner {
                boot_ticks,
                timebase,
                boot_timeline: crate::BootTimeline::new(),
                processor_count: processor_count as u32,
                instance_registry: InstanceRegistry::new(),
                program_service: Mutex::new(None),
                program_service_ready: Notify::new(),
                network_service_installed: AtomicBool::new(false),
                network_service: Once::new(),
                network_service_ready: Notify::new(),
                orphaned_sockets: crate::RuntimeSocketRetirement::new(),
                root_entropy: Once::new(),
                machine_generation: Once::new(),
                machine_identity: Once::new(),
                hibernate_auth: Once::new(),
                settled_cwasm_signing_key: Mutex::new(None),
                snapshot_hold_token: AtomicU64::new(0),
                next_snapshot_hold_token: AtomicU64::new(1),
                hibernate_service: ProviderSlot::new(),
                hibernate_in_progress: AtomicBool::new(false),
                deferred_resume_marker: AtomicBool::new(false),
                wall_clock: crate::exec::WallClock::new(),
                http_client: PerProcessorProvider::new(),
                host_fs_service: Mutex::new(None),
                mount_sources: Once::new(),
                hibernate_disk: Once::new(),
                block_discovery_pending: AtomicBool::new(false),
                block_discovery_ready: Notify::new(),
                block_service: Once::new(),
                device_grants: DeviceGrantRegistry::new(),
                plugin_audio: crate::PluginAudioSlot::new(),
                iommu_report: Once::new(),
                guest_isa,
                balloon: Once::new(),
                swap: Once::new(),
                display_service: Once::new(),
                input_service: Once::new(),
                gpu3d_service: Once::new(),
                surface_service: crate::surface::SurfaceService::new(),
                compositor: ProviderSlot::new(),
                audio_service: Once::new(),
                vsock_service: Once::new(),
                payload,
                hardware_version: AtomicU64::new(0),
                hardware_changed: Notify::new(),
                fatal_escalation: Mutex::new(None),
                namespace: Namespace::new(MountTable::with_storage(
                    BootFs::new(payload.bootfs(), BOOT_DEVICE),
                    processor_count,
                    memory_storage,
                )),
                tracing: TraceLog::new(DEFAULT_TRACE_HISTORY_CAPACITY),
                profiles: ProfileSink::new(
                    DEFAULT_PROFILE_STACK_CAPACITY,
                    DEFAULT_PERF_METRIC_CAPACITY,
                ),
                instructions: InstructionSampler::new(processor_count),
                inspect: InspectRegistry::new(),
                processor_busy_sampler: Mutex::new(crate::exec::ProcessorBusySampler::new(
                    processor_count,
                )),
                executor_group: Once::new(),
                hv_telemetry: HvTelemetryRegistry::new(),
                #[cfg(feature = "linux")]
                containers: Mutex::new(alloc::vec::Vec::new()),
                heap_perf_snapshot: HeapPerfSnapshot::new(),
                settings,
            }),
        }
    }

    /// Records `text` as console events attributed to `origin`: the
    /// instance that wrote it, or `None` for the kernel's own console.
    pub fn record_console_text(&self, current_ticks: u64, origin: Option<InstanceId>, text: &str) {
        let timestamp = self.ticks_to_nanos(current_ticks.saturating_sub(self.inner.boot_ticks));
        self.inner
            .tracing
            .record_console_text(timestamp, origin, text);
    }

    /// The newest `limit` events `scope` admits and `filter` matches; see
    /// [`TraceLog::recent`].
    pub fn recent(
        &self,
        scope: &impl crate::ObservationScope,
        filter: &TraceFilter,
        limit: u32,
    ) -> alloc::vec::Vec<Arc<TraceEvent>> {
        self.inner.tracing.recent(scope, filter, limit)
    }

    /// Reads at most `limit` matching events after `after`, reporting how many
    /// ring entries were evicted past the cursor; see [`TraceLog::after`].
    pub fn events_after(
        &self,
        scope: &impl crate::ObservationScope,
        filter: &TraceFilter,
        after: Option<u64>,
        limit: u32,
    ) -> TraceCursorPage {
        self.inner.tracing.after(scope, filter, after, limit)
    }

    /// The next event after `*cursor` that `scope` admits and `filter`
    /// matches; see [`TraceLog::next_after`].
    pub fn next_after(
        &self,
        scope: &impl crate::ObservationScope,
        cursor: &mut u64,
        filter: &TraceFilter,
    ) -> Option<Arc<TraceEvent>> {
        self.inner.tracing.next_after(scope, cursor, filter)
    }

    /// Arms a reusable wait for newly recorded trace events; see
    /// [`TraceLog::waiter`].
    pub fn trace_waiter(&self) -> NotifyWaiter {
        self.inner.tracing.waiter()
    }

    /// Polls for the next event after `*cursor` that `scope` admits and
    /// `filter` matches, registering `cx.waker()` on `waiter` before parking;
    /// see [`TraceLog::poll_next_after`].
    pub fn poll_next_after(
        &self,
        cx: &mut core::task::Context<'_>,
        waiter: &mut NotifyWaiter,
        scope: &impl crate::ObservationScope,
        cursor: &mut u64,
        filter: &TraceFilter,
    ) -> core::task::Poll<Arc<TraceEvent>> {
        self.inner
            .tracing
            .poll_next_after(cx, waiter, scope, cursor, filter)
    }

    pub fn set_profiling_enabled(&self, enabled: bool) {
        crate::set_kernel_heap_size_class_metrics_enabled(enabled);
        if enabled {
            self.inner.heap_perf_snapshot.reset(crate::heap_stats());
        }
        self.inner.profiles.set_enabled(enabled);
    }

    /// The machine-wide settings. Every consumer reaches them through the
    /// state it already holds.
    pub fn settings(&self) -> &Settings {
        &self.inner.settings
    }

    /// The instruction-address sampler. It has its own start and stop
    /// (`profiling.set-instruction-sampling`), independent of the scoped
    /// profiler, because sampling shortens every processor's timer period.
    pub fn instruction_sampler(&self) -> InstructionSampler {
        self.inner.instructions.clone()
    }

    /// The profile and perf histories this state records into.
    ///
    /// Handed to the subsystems the state itself owns — the network
    /// service above all — so they can record without holding the state
    /// that holds them.
    pub fn profiles(&self) -> ProfileSink {
        self.inner.profiles.clone()
    }

    pub fn profiling_enabled(&self) -> bool {
        self.inner.profiles.enabled()
    }

    pub fn clear_profile(&self) {
        self.inner.profiles.profiling().lock().clear();
        self.inner.profiles.perf_metrics().lock().clear();
        crate::set_kernel_heap_size_class_metrics_enabled(self.inner.profiles.enabled());
        self.inner.heap_perf_snapshot.reset(crate::heap_stats());
    }

    pub fn record_profile_stack(
        &self,
        scope: ProfileScope,
        stack: alloc::string::String,
        weight_ticks: u64,
    ) {
        if !self.inner.profiles.enabled() {
            return;
        }
        let weight = self.ticks_to_nanos(weight_ticks);
        self.inner
            .profiles
            .profiling()
            .lock()
            .record(scope, stack, weight);
    }

    pub fn record_profile_stack_str(&self, scope: ProfileScope, stack: &str, weight_ticks: u64) {
        if !self.inner.profiles.enabled() {
            return;
        }
        let weight = self.ticks_to_nanos(weight_ticks);
        self.inner
            .profiles
            .profiling()
            .lock()
            .record_str(scope, stack, weight);
    }

    pub fn record_profile_stack_parts(
        &self,
        scope: ProfileScope,
        prefix: &str,
        suffix: &str,
        weight_ticks: u64,
    ) {
        if !self.inner.profiles.enabled() {
            return;
        }
        let weight = self.ticks_to_nanos(weight_ticks);
        self.inner
            .profiles
            .profiling()
            .lock()
            .record_parts(scope, prefix, suffix, weight);
    }

    pub fn record_profile_stack_nanos(
        &self,
        scope: ProfileScope,
        stack: alloc::string::String,
        weight_nanos: u64,
    ) {
        if !self.inner.profiles.enabled() {
            return;
        }
        self.inner
            .profiles
            .profiling()
            .lock()
            .record(scope, stack, weight_nanos);
    }

    pub fn record_profile_stack_str_nanos(
        &self,
        scope: ProfileScope,
        stack: &str,
        weight_nanos: u64,
    ) {
        if !self.inner.profiles.enabled() {
            return;
        }
        self.inner
            .profiles
            .profiling()
            .lock()
            .record_str(scope, stack, weight_nanos);
    }

    /// Records `weight_nanos` of time `instance`, running the program
    /// named `program`, spent in user code, as the user-scope stack
    /// `user;<program>` attributed to that instance.
    ///
    /// Concurrency: callable from any processor; it takes the profile
    /// history's lock for one record.
    pub fn record_user_profile(&self, instance: InstanceId, program: &str, weight_nanos: u64) {
        if !self.inner.profiles.enabled() {
            return;
        }
        self.inner.profiles.profiling().lock().record_user_parts(
            instance,
            "user;",
            program,
            weight_nanos,
        );
    }

    pub fn folded_profile(
        &self,
        current_ticks: u64,
        scope: &impl crate::ObservationScope,
        filter: &ProfileFilter,
        limit: u32,
    ) -> alloc::vec::Vec<FoldedProfileSample> {
        let _ = current_ticks;
        self.inner.profiles.folded(scope, filter, limit)
    }

    pub fn record_perf_metric_parts(
        &self,
        scope: ProfileScope,
        prefix: &str,
        suffix: &str,
        sample: PerfSample,
    ) {
        if !self.inner.profiles.enabled() {
            return;
        }
        self.inner
            .profiles
            .perf_metrics()
            .lock()
            .record_parts(scope, prefix, suffix, sample);
    }

    pub fn record_perf_metric_str(&self, scope: ProfileScope, name: &str, sample: PerfSample) {
        if !self.inner.profiles.enabled() {
            return;
        }
        self.inner
            .profiles
            .perf_metrics()
            .lock()
            .record_str(scope, name, sample);
    }

    pub fn record_kernel_heap_metrics(&self, stats: HeapStats) {
        if !self.inner.profiles.enabled() {
            return;
        }

        let metrics = self.inner.profiles.perf_metrics();
        let snapshot = &self.inner.heap_perf_snapshot;

        record_heap_delta_metric(
            metrics,
            "alloc",
            swap_delta(&snapshot.allocation_count, stats.allocation_count),
            swap_delta(
                &snapshot.total_allocation_bytes,
                stats.total_allocation_bytes,
            ),
        );
        record_heap_size_class_delta_metrics(
            metrics,
            HeapMetricKind::Alloc,
            heap_size_class_delta(
                &snapshot.size_class_allocation_count,
                stats.size_class_allocation_count,
            ),
            heap_size_class_delta(
                &snapshot.size_class_allocation_bytes,
                stats.size_class_allocation_bytes,
            ),
        );

        record_heap_delta_metric(
            metrics,
            "dealloc",
            swap_delta(&snapshot.deallocation_count, stats.deallocation_count),
            swap_delta(
                &snapshot.total_deallocation_bytes,
                stats.total_deallocation_bytes,
            ),
        );
        record_heap_size_class_delta_metrics(
            metrics,
            HeapMetricKind::Dealloc,
            heap_size_class_delta(
                &snapshot.size_class_deallocation_count,
                stats.size_class_deallocation_count,
            ),
            heap_size_class_delta(
                &snapshot.size_class_deallocation_bytes,
                stats.size_class_deallocation_bytes,
            ),
        );

        record_heap_delta_metric(
            metrics,
            "realloc",
            swap_delta(&snapshot.reallocation_count, stats.reallocation_count),
            swap_delta(
                &snapshot.total_reallocation_bytes,
                stats.total_reallocation_bytes,
            ),
        );
        record_heap_size_class_delta_metrics(
            metrics,
            HeapMetricKind::Realloc,
            heap_size_class_delta(
                &snapshot.size_class_reallocation_count,
                stats.size_class_reallocation_count,
            ),
            heap_size_class_delta(
                &snapshot.size_class_reallocation_bytes,
                stats.size_class_reallocation_bytes,
            ),
        );
    }

    #[track_caller]
    pub fn record_perf_metric_at_caller(&self, scope: ProfileScope, sample: PerfSample) {
        if !self.inner.profiles.enabled() {
            return;
        }
        let caller = Location::caller();
        let name = format!("kernel;callsite;{}:{}", caller.file(), caller.line());
        self.inner
            .profiles
            .perf_metrics()
            .lock()
            .record_str(scope, &name, sample);
    }

    pub fn perf_metrics(
        &self,
        scope: &impl crate::ObservationScope,
        filter: &PerfMetricFilter,
        limit: u32,
    ) -> alloc::vec::Vec<PerfMetricSample> {
        self.inner.profiles.metrics(scope, filter, limit)
    }

    pub fn ticks_to_nanos(&self, ticks: u64) -> u64 {
        self.inner.timebase.ticks_to_nanos(ticks)
    }

    pub fn uptime_nanos(&self, current_ticks: u64) -> u64 {
        self.uptime_clock().nanos_at(current_ticks)
    }

    /// The fixed-capacity boot-phase timeline owned by this runtime state.
    pub fn boot_timeline(&self) -> &crate::BootTimeline {
        &self.inner.boot_timeline
    }

    /// Records the monotonic uptime of a bring-up phase at `ticks` (in the
    /// same tick frame as [`Self::uptime_nanos`]).
    pub fn record_boot_phase_at(&self, phase: crate::BootPhase, ticks: u64) {
        self.inner
            .boot_timeline
            .record_ns(phase, self.uptime_nanos(ticks));
    }

    /// Records the monotonic uptime of a bring-up phase at the executing
    /// processor's current tick counter.
    pub fn record_boot_phase<CpuImpl: Cpu>(&self, phase: crate::BootPhase, cpu: &CpuImpl) {
        self.record_boot_phase_at(phase, cpu.now().ticks());
    }

    /// The kernel's uptime clock, for a subsystem that reads uptime
    /// without holding the runtime state.
    ///
    /// The network service is one: it timestamps every protocol
    /// deadline and every profile sample, and it no longer carries the
    /// runtime state that used to answer for it. Handing it this keeps
    /// one origin for both.
    pub fn uptime_clock(&self) -> crate::UptimeClock {
        crate::UptimeClock::new(self.inner.boot_ticks, self.inner.timebase)
    }

    /// Places the monotonic clock on the wall, from the platform's
    /// real-time clock.
    ///
    /// The backend calls this once, on the bootstrap processor, after
    /// the kernel's log is installed and before any component runs, so
    /// every store the runtime opens afterwards reads the same calendar.
    /// The monotonic timer carries time forward from here; only a machine
    /// restore moves the calendar again, through
    /// [`Self::reseed_wall_clock`].
    ///
    /// A clock that answers with something no calendar can mean is a
    /// bring-up fault rather than a degraded mode, so it panics instead
    /// of leaving the kernel quietly running at the epoch.
    pub fn seed_wall_clock<Rtc>(&self, current_ticks: u64, rtc: &Rtc) -> UnixSeconds
    where
        Rtc: RealTimeClock,
    {
        let wall = Self::read_rtc(rtc);
        self.seed_wall_clock_at(current_ticks, wall, Rtc::SOURCE);
        wall
    }

    /// Seeds the clock from an RTC sample already taken at `sample_ticks`,
    /// for example by firmware just before it handed control to the kernel.
    pub fn seed_wall_clock_at(&self, sample_ticks: u64, wall: UnixSeconds, source: &'static str) {
        self.inner
            .wall_clock
            .seed(self.offset_for(sample_ticks, wall));
        tracing::info!(
            "wall clock seeded source={} unix_seconds={}",
            source,
            wall.get()
        );
    }

    /// Moves the wall clock to `wall`, a reading the real-time clock
    /// gave at `current_ticks`, after the machine's calendar was
    /// disturbed by a restore.
    ///
    /// Every store reads the machine's offset live, so each of them
    /// follows at its next read. A caller is the machine-generation
    /// reactions task, the only writer after bring-up.
    pub fn reseed_wall_clock(&self, current_ticks: u64, wall: UnixSeconds) {
        self.inner
            .wall_clock
            .reseed(self.offset_for(current_ticks, wall));
    }

    /// Moves the wall clock to `wall_nanos` nanoseconds since the Unix epoch
    /// sampled at `current_ticks` (used immediately on hibernate resume).
    pub fn reseed_wall_clock_nanos(&self, current_ticks: u64, wall_nanos: u64) {
        let offset = i128::from(wall_nanos) - i128::from(self.uptime_nanos(current_ticks));
        let offset = i64::try_from(offset).unwrap_or_else(|_| {
            panic!(
                "hibernate resume wall clock {wall_nanos} ns is beyond what a 64-bit \
                 nanosecond wall-clock offset carries"
            )
        });
        self.inner.wall_clock.reseed(offset);
    }

    /// One reading of `rtc`, fatal when the device cannot answer: the
    /// same fault whether it is the boot read or a read after a restore.
    pub(crate) fn read_rtc<Rtc: RealTimeClock>(rtc: &Rtc) -> UnixSeconds {
        rtc.read().unwrap_or_else(|error| {
            panic!(
                "platform real-time clock {} could not be read: {error}",
                Rtc::SOURCE
            )
        })
    }

    /// The offset that puts the monotonic clock, at `current_ticks`, on
    /// `wall`. A reading beyond what 64 bits of nanoseconds carry, which
    /// is the year 2262, panics naming it.
    fn offset_for(&self, current_ticks: u64, wall: UnixSeconds) -> i64 {
        let offset = crate::exec::wall_clock_offset_nanos(wall, self.uptime_nanos(current_ticks));
        i64::try_from(offset).unwrap_or_else(|_| {
            panic!(
                "real-time clock reported {} seconds, which is beyond the year 2262 that a \
                 64-bit nanosecond wall-clock offset carries",
                wall.get()
            )
        })
    }

    /// Nanoseconds between the monotonic clock and wall time, zero until
    /// a real-time clock has seeded it.
    pub fn wall_clock_offset_nanos(&self) -> i128 {
        i128::from(self.inner.wall_clock.offset_nanos())
    }

    /// Wall time in nanoseconds since the Unix epoch, as the seeded
    /// offset places the monotonic reading at `current_ticks`.
    pub fn wall_clock_nanos(&self, current_ticks: u64) -> u64 {
        let value = i128::from(self.uptime_nanos(current_ticks)) + self.wall_clock_offset_nanos();
        u64::try_from(value).unwrap_or_default()
    }

    pub fn instance_registry(&self) -> InstanceRegistry {
        self.inner.instance_registry.clone()
    }

    pub fn install_program_service(&self, service: ProgramService) {
        let mut slot = self.inner.program_service.lock();
        assert!(
            slot.is_none(),
            "program service was installed more than once"
        );
        *slot = Some(service);
        self.inner.program_service_ready.notify_all();
    }

    pub fn program_service(&self) -> Option<ProgramService> {
        self.inner.program_service.lock().clone()
    }

    pub async fn wait_for_program_service(&self) -> ProgramService {
        loop {
            // Armed before the slot is read: installation broadcasts to
            // every task waiting for the service and banks nothing, so a
            // wait created after an install it just missed would park
            // for a second install that never comes.
            let installed = self.inner.program_service_ready.notified();
            if let Some(service) = self.program_service() {
                return service;
            }

            installed.await;
        }
    }

    pub fn install_network_service(&self, service: NetworkService) {
        assert!(
            !self
                .inner
                .network_service_installed
                .swap(true, Ordering::AcqRel),
            "network service was installed more than once"
        );
        self.inner.network_service.call_once(|| service);
        self.inner.network_service_ready.notify_all();
    }

    pub fn network_service(&self) -> Option<NetworkService> {
        self.inner.network_service.get().cloned()
    }

    /// Borrows the installed network service without cloning its `Arc`,
    /// for tight idle-polling loops that check local device completions on
    /// every spin iteration.
    pub fn network_service_ref(&self) -> Option<&NetworkService> {
        self.inner.network_service.get()
    }

    pub fn orphaned_socket_retirement(&self) -> crate::RuntimeSocketRetirement {
        self.inner.orphaned_sockets.clone()
    }

    /// Resolves once the machine's network service is installed.
    ///
    /// The service arrives late on every backend — device discovery
    /// installs it from a task processors may start their run loops
    /// before — so a caller that needs it waits out the install the
    /// way [`Self::wait_for_program_service`] waits out its own.
    pub async fn wait_for_network_service(&self) -> NetworkService {
        loop {
            // Armed before the slot is read: installation broadcasts to
            // every task waiting for the service and banks nothing, so a
            // wait created after an install it just missed would park
            // for a second install that never comes.
            let installed = self.inner.network_service_ready.notified();
            if let Some(service) = self.network_service() {
                return service;
            }

            installed.await;
        }
    }

    /// The per-processor sharded hand-off slot for the `http-client` kernel
    /// plugin.
    ///
    /// Each online processor sends into its own cache-padded NUMA-local shard;
    /// processor hot-unplug atomically redirects queued and future work to its
    /// successor. The slot stays empty when the plugin is not provisioned,
    /// which the adapter reports to the guest as a configuration error.
    pub fn http_client(&self) -> &PerProcessorProvider<HttpExchange> {
        &self.inner.http_client
    }

    /// The devices discovery is willing to hand to user-mode drivers.
    ///
    /// The registry is the one place a device's ownership is decided, so
    /// a supervisor claims through it and the inspector lists through
    /// it.
    pub fn device_grants(&self) -> &DeviceGrantRegistry {
        &self.inner.device_grants
    }

    /// Publishes the machine's display.
    ///
    /// # Panics
    ///
    /// Panics when a second display is installed. One machine has one
    /// display device the kernel owns, and two would make a claim
    /// ambiguous.
    pub fn install_display_service(&self, service: crate::display::DisplayService) {
        let mut installed = false;
        self.inner.display_service.call_once(|| {
            installed = true;
            service
        });
        assert!(installed, "the display service was installed twice");
        self.notify_hardware_changed();
    }

    pub fn display_service(&self) -> Option<crate::display::DisplayService> {
        self.inner.display_service.get().cloned()
    }

    /// Publishes the machine's input devices.
    ///
    /// # Panics
    ///
    /// Panics when a second set is installed. One machine's devices are
    /// brought up once, together, and a second set would leave two
    /// answers to `available` and two claim words per device.
    pub fn install_input_service(&self, service: crate::input::InputService) {
        let mut installed = false;
        self.inner.input_service.call_once(|| {
            installed = true;
            service
        });
        assert!(installed, "the input service was installed twice");
        self.notify_hardware_changed();
    }

    pub fn input_service(&self) -> Option<crate::input::InputService> {
        self.inner.input_service.get().cloned()
    }

    /// Publishes the display engine's rendering half.
    ///
    /// # Panics
    ///
    /// Panics when a second service is installed. One machine has one
    /// display device the kernel owns, and two would make a claim
    /// ambiguous.
    pub fn install_gpu3d_service(&self, service: crate::gpu::Gpu3dService) {
        let mut installed = false;
        self.inner.gpu3d_service.call_once(|| {
            installed = true;
            service
        });
        assert!(installed, "the 3D service was installed twice");
        self.notify_hardware_changed();
    }

    pub fn gpu3d_service(&self) -> Option<crate::gpu::Gpu3dService> {
        self.inner.gpu3d_service.get().cloned()
    }

    /// The machine's client windows.
    pub fn surface_service(&self) -> crate::surface::SurfaceService {
        self.inner.surface_service.clone()
    }

    /// The hand-off slot for the `compositor` kernel plugin.
    ///
    /// The root supervisor installs or replaces the queue through
    /// `helios:system/root-supervisor`; every `helios:system/surface` call
    /// sends its work through it. The slot stays empty when no compositor is
    /// installed, which that binding reports to the guest as `unavailable`.
    pub fn compositor(&self) -> &ProviderSlot<crate::surface::SurfaceRequest> {
        &self.inner.compositor
    }

    /// Publishes the machine's sound device.
    ///
    /// # Panics
    ///
    /// Panics when a second device is installed. One machine's sound
    /// device is brought up once, and a second would leave two answers
    /// to `available` and two claim words per stream.
    pub fn install_audio_service(&self, service: crate::audio::AudioService) {
        let mut installed = false;
        self.inner.audio_service.call_once(|| {
            installed = true;
            service
        });
        assert!(installed, "the audio service was installed twice");
        self.notify_hardware_changed();
    }

    pub fn audio_service(&self) -> Option<crate::audio::AudioService> {
        self.inner.audio_service.get().cloned()
    }

    /// Publishes the machine generation of this boot. The backend does
    /// this once, before it seeds the root DRBG with the same handle.
    pub fn install_machine_generation(&self, generation: MachineGenerationHandle) {
        let mut installed = false;
        self.inner.machine_generation.call_once(|| {
            installed = true;
            generation
        });
        assert!(
            installed,
            "the machine generation was installed more than once"
        );
    }

    /// The machine generation as a shared handle, for a task that has to
    /// own it.
    pub fn machine_generation_handle(&self) -> MachineGenerationHandle {
        self.inner
            .machine_generation
            .get()
            .cloned()
            .unwrap_or_else(|| {
                panic!("the machine generation was used before the backend installed it")
            })
    }

    /// The machine generation of this boot.
    pub fn machine_generation(&self) -> &MachineGeneration {
        self.inner.machine_generation.get().unwrap_or_else(|| {
            panic!("the machine generation was used before the backend installed it")
        })
    }

    /// Publishes this boot's Ed25519 machine identity key once bring-up
    /// settles the signing seed.
    pub fn install_machine_identity_key(&self, key: crate::MachineIdentityKey) {
        let mut installed = false;
        self.inner.machine_identity.call_once(|| {
            installed = true;
            key
        });
        assert!(
            installed,
            "the machine identity key was installed more than once"
        );
    }

    /// This boot's Ed25519 machine identity key, once installed.
    pub fn machine_identity_key(&self) -> Option<&crate::MachineIdentityKey> {
        self.inner.machine_identity.get()
    }

    /// Publishes this boot's hibernate authentication key (when derived
    /// from a TPM-sealed seed) and the seed's provenance.
    pub fn install_hibernate_auth(
        &self,
        key: Option<crate::HibernateAuthKey>,
        source: crate::SeedSource,
    ) {
        let mut installed = false;
        self.inner.hibernate_auth.call_once(|| {
            installed = true;
            (key, source)
        });
        assert!(
            installed,
            "the hibernate authentication state was installed more than once"
        );
    }

    /// This boot's hibernate image authentication key, when the boot
    /// settled a non-ephemeral TPM-sealed seed.
    pub fn hibernate_auth_key(&self) -> Option<&crate::HibernateAuthKey> {
        self.inner
            .hibernate_auth
            .get()
            .and_then(|(key, _)| key.as_ref())
    }

    /// Where this boot's signing seed came from, once settled.
    pub fn signing_seed_source(&self) -> Option<crate::SeedSource> {
        self.inner.hibernate_auth.get().map(|(_, source)| *source)
    }

    /// Installs all keys derived from one [`crate::SettledSigningKey`] during
    /// early BSP bring-up so [`Self::hibernate_auth_key`] is available before
    /// the early-boot hibernate resume probe and the program service later
    /// consumes the already-settled [`crate::CwasmSigningKey`] without
    /// re-running TPM settlement.
    pub fn install_settled_signing_key(&self, settled: crate::SettledSigningKey) {
        self.install_machine_identity_key(settled.machine_identity);
        self.install_hibernate_auth(settled.hibernate_auth, settled.source);
        let mut slot = self.inner.settled_cwasm_signing_key.lock();
        assert!(
            slot.is_none(),
            "settled compiler-signing key was installed more than once"
        );
        *slot = Some(settled.key);
    }

    /// Consumes the [`crate::CwasmSigningKey`] settled early during bring-up,
    /// if the backend called [`crate::settle_boot_signing_keys`] ahead of
    /// program service installation.
    pub fn take_settled_cwasm_signing_key(&self) -> Option<crate::CwasmSigningKey> {
        self.inner.settled_cwasm_signing_key.lock().take()
    }

    /// Acquires the exclusive snapshot hold and quiets the 9p host share
    /// (when attached). Dropping the returned [`SnapshotHold`] reopens
    /// the share and clears the hold, including if this future is
    /// cancelled mid-drain.
    pub async fn prepare_snapshot_hold(
        &self,
    ) -> Result<
        SnapshotHold<ProgramService, NetworkService, StorageImpl, VsockImpl>,
        SnapshotHoldBusy,
    > {
        let mut token = self
            .inner
            .next_snapshot_hold_token
            .fetch_add(1, Ordering::Relaxed);
        if token == 0 {
            token = self
                .inner
                .next_snapshot_hold_token
                .fetch_add(1, Ordering::Relaxed);
        }
        if self
            .inner
            .snapshot_hold_token
            .compare_exchange(0, token, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(SnapshotHoldBusy);
        }
        let hold = SnapshotHold {
            state: self.clone(),
            token,
            active: true,
        };
        if let Some(host_fs) = self.host_fs_service() {
            host_fs.prepare_snapshot().await;
        }
        Ok(hold)
    }

    /// Installs the BSP-local hibernate service receiver once during backend
    /// bring-up.
    ///
    /// # Panics
    ///
    /// Panics if called more than once on the same runtime state.
    pub fn install_hibernate_service(&self) -> ProviderReceiver<HibernateRequest> {
        let (sender, receiver) = provider_channel(1);
        self.inner
            .hibernate_service
            .install(sender)
            .expect("hibernate service was installed more than once");
        receiver
    }

    /// Sends a hibernate request to the BSP-pinned hibernate service task and
    /// awaits its outcome (`Ok(HibernateOutcome::Resumed)` after a resume on a
    /// subsequent boot, or a typed refusal error before power-off).
    pub async fn request_hibernate(
        &self,
        defer_resume_marker: bool,
    ) -> Result<HibernateOutcome, HibernateRequestError> {
        if !self.inner.hibernate_service.is_installed() {
            return Err(HibernateRequestError::Unsupported);
        }
        if self
            .inner
            .hibernate_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(HibernateRequestError::Busy);
        }
        struct InProgressGuard<'a>(&'a AtomicBool);
        impl Drop for InProgressGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = InProgressGuard(&self.inner.hibernate_in_progress);
        let (tx, rx) = futures::channel::oneshot::channel();
        let request = HibernateRequest::new(defer_resume_marker, tx);
        self.inner
            .hibernate_service
            .send(request)
            .await
            .map_err(|_| HibernateRequestError::Unsupported)?;
        rx.await.unwrap_or(Err(HibernateRequestError::Unsupported))
    }

    /// Arms a deferred `[KDBG resume:ok]` marker so the next `serial.debug-port`
    /// claim by `inspector-host` emits it right before entering `server_handshake`.
    pub fn arm_deferred_resume_marker(&self) {
        self.inner
            .deferred_resume_marker
            .store(true, Ordering::Release);
    }

    /// Consumes an armed deferred `[KDBG resume:ok]` marker, returning `true`
    /// once so only the first post-resume `serial.debug-port` claim emits it.
    pub fn take_deferred_resume_marker(&self) -> bool {
        self.inner
            .deferred_resume_marker
            .swap(false, Ordering::AcqRel)
    }

    /// Publishes the root DRBG the backend seeded at boot.
    pub fn install_root_entropy(&self, root: RootEntropyHandle) {
        let mut installed = false;
        self.inner.root_entropy.call_once(|| {
            installed = true;
            root
        });
        assert!(installed, "root entropy was installed more than once");
    }

    /// The root DRBG every instance pool is derived from.
    pub fn root_entropy(&self) -> &RootEntropy {
        self.root_entropy_handle()
    }

    /// The shared handle to the root DRBG, cloned by a subsystem that
    /// keeps drawing from it after construction.
    pub fn root_entropy_handle(&self) -> &RootEntropyHandle {
        self.inner
            .root_entropy
            .get()
            .unwrap_or_else(|| panic!("root entropy was used before the backend installed it"))
    }

    /// Installs the host share's 9p client and mounts the share at
    /// [`HOST_SHARE_GUEST_MOUNT_PATH`].
    pub fn install_host_fs_service(&self, service: StorageImpl::HostShare) {
        let mut slot = self.inner.host_fs_service.lock();
        assert!(
            slot.is_none(),
            "host-fs service was installed more than once"
        );
        *slot = Some(service.clone());
        self.inner
            .namespace
            .table()
            .mount(
                HOST_SHARE_GUEST_MOUNT_PATH,
                MountedFs::Host(HostShare::new(service)),
                // The host's files, seen by every program the kernel runs.
                MountGrant {
                    rights: FileSystemRights::READ | FileSystemRights::WRITE,
                    sharing: MountSharing::Shared,
                },
            )
            .unwrap_or_else(|error| panic!("host share mount failed at bring-up: {error}"));
    }

    /// The root namespace. A program the kernel launches runs in a tree
    /// that descends from it ([`Namespace::descend`]).
    pub fn root_namespace(&self) -> &Namespace<StorageImpl> {
        &self.inner.namespace
    }

    pub fn host_fs_service(&self) -> Option<StorageImpl::HostShare> {
        self.inner.host_fs_service.lock().clone()
    }

    /// Publishes the block cache over the machine's mount-source disks,
    /// which a disk mount names by serial.
    ///
    /// Called from the task that identified every disk, once.
    pub fn install_mount_sources(&self, cache: BlockCache<StorageImpl::Disk>) {
        let mut installed = false;
        self.inner.mount_sources.call_once(|| {
            installed = true;
            cache
        });
        assert!(installed, "mount sources were installed more than once");
    }

    /// The block cache over the mount-source disks, or `None` on a
    /// machine with none.
    pub fn mount_sources(&self) -> Option<BlockCache<StorageImpl::Disk>> {
        self.inner.mount_sources.get().cloned()
    }

    /// Publishes the dedicated hibernate image disk (`helios-hibernate`),
    /// classified by [`crate::DiskRole::Hibernate`].
    ///
    /// Called from the task that identified every disk, once.
    pub fn install_hibernate_disk(&self, disk: StorageImpl::Disk) {
        let mut installed = false;
        self.inner.hibernate_disk.call_once(|| {
            installed = true;
            disk
        });
        assert!(installed, "hibernate disk was installed more than once");
    }

    /// The dedicated hibernate image disk, or `None` on a machine with none.
    pub fn hibernate_disk(&self) -> Option<&StorageImpl::Disk> {
        self.inner.hibernate_disk.get()
    }

    /// Marks asynchronous block-device discovery as in flight so disk mounts
    /// wait until [`Self::finish_block_discovery`] publishes any mount sources.
    pub fn begin_block_discovery(&self) {
        self.inner
            .block_discovery_pending
            .store(true, Ordering::Release);
    }

    /// Marks asynchronous block-device discovery complete and wakes any
    /// mount request waiting for mount-source disks.
    pub fn finish_block_discovery(&self) {
        self.inner
            .block_discovery_pending
            .store(false, Ordering::Release);
        self.inner.block_discovery_ready.notify_all();
    }

    /// Waits until in-flight block-device discovery completes. Returns
    /// immediately on machines with no pending block discovery.
    pub async fn wait_for_block_discovery(&self) {
        while self.inner.block_discovery_pending.load(Ordering::Acquire) {
            let ready = self.inner.block_discovery_ready.notified();
            if !self.inner.block_discovery_pending.load(Ordering::Acquire) {
                return;
            }
            ready.await;
        }
    }

    /// Persistent provider slot for a user-mode audio driver plugin.
    pub fn plugin_audio(&self) -> &crate::PluginAudioSlot {
        &self.inner.plugin_audio
    }

    /// The storage a mount request builds its source from.
    pub fn attached_storage(&self) -> AttachedStorage<StorageImpl> {
        AttachedStorage {
            host_share: self.host_fs_service(),
            disks: self.mount_sources(),
        }
    }

    /// Publishes what the kernel knows about the machine's disks.
    ///
    /// Called from the task that identified every disk and proved the
    /// scratch disk round trips, so a service that is visible here is one
    /// every consumer may use without checking it first.
    pub fn install_block_service(&self, service: BlockService) {
        let mut installed = false;
        self.inner.block_service.call_once(|| {
            installed = true;
            service
        });
        assert!(installed, "block service was installed more than once");
    }

    pub fn block_service(&self) -> Option<BlockService> {
        self.inner.block_service.get().cloned()
    }

    /// The ISA level the program service compiles guest code for.
    pub(crate) fn guest_isa(&self) -> crate::isa::GuestIsa {
        self.inner.guest_isa
    }

    /// Publishes what the platform's IOMMU confines.
    ///
    /// Called from the backend once every device it protects has been
    /// attached to its domain, so a report that is visible here already
    /// describes the machine's final device topology.
    pub fn install_iommu_report(&self, report: alloc::sync::Arc<crate::IommuReport>) {
        let mut installed = false;
        self.inner.iommu_report.call_once(|| {
            installed = true;
            report
        });
        assert!(installed, "IOMMU report was installed more than once");
    }

    /// Publishes the memory balloon the platform gave this kernel.
    pub fn install_memory_balloon(&self, balloon: BalloonHandle) {
        let mut installed = false;
        self.inner.balloon.call_once(|| {
            installed = true;
            balloon
        });
        assert!(installed, "memory balloon was installed more than once");
    }

    /// The memory balloon, when the platform gave this kernel one.
    pub fn memory_balloon(&self) -> Option<BalloonHandle> {
        self.inner.balloon.get().cloned()
    }

    /// Publishes swap, once a backend has brought it up.
    pub fn install_swap(&self, swap: crate::SwapHandle) {
        let mut installed = false;
        self.inner.swap.call_once(|| {
            installed = true;
            swap
        });
        assert!(installed, "swap was installed more than once");
    }

    /// Publishes the machine's vsock link.
    ///
    /// Called from the backend that brought the device up, before any
    /// component runs, so a service visible here is one every consumer
    /// may use without checking the device first.
    pub fn install_vsock_service(&self, service: VsockImpl) {
        let mut installed = false;
        self.inner.vsock_service.call_once(|| {
            installed = true;
            service
        });
        assert!(installed, "vsock service was installed more than once");
        self.notify_hardware_changed();
    }

    pub fn vsock_service(&self) -> Option<VsockImpl> {
        self.inner.vsock_service.get().cloned()
    }

    fn notify_hardware_changed(&self) {
        self.inner.hardware_version.fetch_add(1, Ordering::AcqRel);
        self.inner.hardware_changed.notify_all();
    }

    /// Monotonic hardware-inventory generation combining platform hardware
    /// services and published user-mode device grants.
    pub fn hardware_generation(&self) -> u64 {
        self.inner
            .hardware_version
            .load(Ordering::Acquire)
            .wrapping_add(self.inner.device_grants.version())
    }

    /// Waiter pair for observing changes to either platform hardware services
    /// or published user-mode device grants.
    pub fn hardware_waiters(&self) -> (NotifyWaiter, NotifyWaiter) {
        (
            self.inner.hardware_changed.waiter(),
            self.inner.device_grants.changed_waiter(),
        )
    }

    /// Polls for any hardware-inventory generation change since the armed
    /// waiters were registered.
    pub fn poll_hardware_changed(
        &self,
        cx: &mut core::task::Context<'_>,
        service_waiter: &mut NotifyWaiter,
        device_waiter: &mut NotifyWaiter,
        seen_generation: u64,
    ) -> core::task::Poll<u64> {
        let current = self.hardware_generation();
        if current != seen_generation {
            return core::task::Poll::Ready(current);
        }
        let _ = self
            .inner
            .hardware_changed
            .poll_notified(cx, service_waiter);
        let _ = self.inner.device_grants.poll_changed(cx, device_waiter);
        let after = self.hardware_generation();
        if after != seen_generation {
            core::task::Poll::Ready(after)
        } else {
            core::task::Poll::Pending
        }
    }

    /// Records the structured fatal escalation emitted by the root supervisor
    /// before halting or rebooting the machine.
    pub fn record_fatal_escalation(&self, record: FatalEscalationRecord) {
        *self.inner.fatal_escalation.lock() = Some(record);
    }

    /// Returns the last structured fatal escalation recorded on this runtime.
    pub fn last_fatal_escalation(&self) -> Option<FatalEscalationRecord> {
        self.inner.fatal_escalation.lock().clone()
    }

    /// The boot-time root component and `argv0` this payload carries.
    pub fn embedded_init(&self) -> EmbeddedInit {
        self.inner.payload.embedded_init()
    }

    /// Verified payload body bytes extended into the measured-boot device
    /// across every active bank before bring-up reads the sealed seed.
    pub fn payload_body(&self) -> &'static [u8] {
        self.inner.payload.body()
    }

    /// SHA-256 of the payload body whose signature the kernel verified.
    pub fn payload_digest(&self) -> helios_artifact::bootfs::Digest256 {
        self.inner.payload.digest()
    }
}

/// The system-wide observation snapshot.
///
/// This sits in its own block because reporting the host share's cache
/// counters needs the filesystem service to actually be a filesystem,
/// which the rest of `RuntimeState` does not care about.
impl<ProgramService, NetworkService, StorageImpl, VsockImpl>
    RuntimeState<ProgramService, NetworkService, StorageImpl, VsockImpl>
where
    ProgramService: Clone,
    NetworkService: crate::NetworkAdminBackend,
    StorageImpl: Storage,
    VsockImpl: Clone,
{
    pub fn inspect_registry(&self) -> &InspectRegistry {
        &self.inner.inspect
    }

    pub fn hv_telemetry(&self) -> &HvTelemetryRegistry {
        &self.inner.hv_telemetry
    }

    /// Binds this runtime state to the machine's explicit [`crate::ExecutorGroup`].
    pub fn install_executor_group(&self, group: crate::ExecutorGroup) {
        self.inner.executor_group.call_once(|| group);
    }

    /// How many processors are currently online in this runtime's executor
    /// group, or zero before an executor group has been installed.
    pub fn online_processor_count(&self) -> usize {
        self.inner
            .executor_group
            .get()
            .map_or(0, crate::ExecutorGroup::online_processor_count)
    }

    #[cfg(feature = "linux")]
    pub fn register_container(
        &self,
        container: &alloc::sync::Arc<crate::LinuxContainer<StorageImpl>>,
    ) {
        container
            .proc_registry()
            .set_cpu_count(self.online_processor_count().max(1) as u32);
        let has_gpu_3d = self
            .gpu3d_service()
            .is_some_and(|service| service.renders());
        container.set_gpu_3d_available(has_gpu_3d);
        let mut list = self.inner.containers.lock();
        list.retain(|weak| weak.strong_count() > 0);
        list.push(alloc::sync::Arc::downgrade(container));
    }

    #[cfg(feature = "linux")]
    pub fn container_snapshots(&self) -> alloc::vec::Vec<crate::LinuxContainerSnapshot> {
        let live: alloc::vec::Vec<alloc::sync::Arc<crate::LinuxContainer<StorageImpl>>> = {
            let mut list = self.inner.containers.lock();
            list.retain(|weak| weak.strong_count() > 0);
            list.iter().filter_map(alloc::sync::Weak::upgrade).collect()
        };
        let mut snapshots: alloc::vec::Vec<_> =
            live.iter().map(|container| container.telemetry()).collect();
        snapshots.sort_unstable_by_key(|snapshot| snapshot.id);
        snapshots
    }

    pub fn kernel_telemetry_snapshot(&self, current_ticks: u64) -> KernelTelemetrySnapshot {
        self.kernel_telemetry_snapshot_scoped(current_ticks, true)
    }

    pub(crate) fn kernel_telemetry_snapshot_for_prefixes(
        &self,
        current_ticks: u64,
        prefixes: &crate::PrefixSet,
    ) -> KernelTelemetrySnapshot {
        self.kernel_telemetry_snapshot_scoped(
            current_ticks,
            prefixes.may_match_subtree("/kernel/processors"),
        )
    }

    fn kernel_telemetry_snapshot_scoped(
        &self,
        current_ticks: u64,
        sample_processors: bool,
    ) -> KernelTelemetrySnapshot {
        let uptime = self.ticks_to_nanos(current_ticks.saturating_sub(self.inner.boot_ticks));
        let guest_isa = self.inner.guest_isa;
        let machine = crate::machine_memory();
        let memory_total_bytes =
            u64::try_from(machine.usable_bytes).expect("machine memory does not fit into u64");
        let memory_available_bytes =
            u64::try_from(machine.free_bytes).expect("free machine memory does not fit into u64");
        let processor_busy_permille = if sample_processors {
            let totals = self
                .inner
                .executor_group
                .get()
                .map(|group| group.processor_activity_totals(current_ticks))
                .unwrap_or_default();
            self.inner.processor_busy_sampler.lock().sample(&totals)
        } else {
            alloc::vec::Vec::new()
        };
        KernelTelemetrySnapshot {
            timestamp: uptime,
            uptime,
            wall_clock: self.wall_clock_nanos(current_ticks),
            machine_generation: self
                .inner
                .machine_generation
                .get()
                .map_or(0, |generation| generation.current().get()),
            machine_reactions_generation: self
                .inner
                .machine_generation
                .get()
                .map_or(0, |generation| generation.reactions_handled().get()),
            configured_processors: self.inner.processor_count,
            online_processors: u32::try_from(self.online_processor_count())
                .unwrap_or_else(|_| panic!("the online processor count does not fit a u32")),
            processor_busy_permille,
            guest_isa_level: guest_isa.processor().base_name(),
            guest_isa_extras: guest_isa.processor().extras().collect(),
            memory_total_bytes,
            memory_available_bytes,
            memory_nodes: crate::memory::try_user_node_stats(),
            block: self.inner.block_service.get().map(BlockService::stats),
            iommu: self
                .inner
                .iommu_report
                .get()
                .map(|report| report.snapshot()),
            balloon: self.inner.balloon.get().map(BalloonHandle::stats),
            swap: self.inner.swap.get().map(crate::SwapHandle::stats),
            host_share: self
                .host_fs_service()
                .and_then(|service| service.cache_stats()),
            network: self
                .network_service()
                .map(|service| service.network_stats()),
            devices: self.inner.device_grants.snapshot(),
            inputs: self
                .inner
                .input_service
                .get()
                .map(crate::input::InputService::snapshot)
                .unwrap_or_default(),
            audio: self
                .inner
                .audio_service
                .get()
                .map(crate::audio::AudioService::snapshot)
                .unwrap_or_default(),
            #[cfg(feature = "linux")]
            containers: self.container_snapshots(),
            hv_vms: self.inner.hv_telemetry.snapshot(),
        }
    }
}

impl<ProgramService, NetworkService, StorageImpl, VsockImpl> ComponentRuntimeState
    for RuntimeState<ProgramService, NetworkService, StorageImpl, VsockImpl>
where
    ProgramService: Clone + Send + 'static,
    NetworkService: crate::ComponentNetworkService,
    StorageImpl: Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn retire_network_handles(&self, retired: &crate::SocketRetirementQueue) {
        if retired.is_empty() && self.inner.orphaned_sockets.is_empty() {
            return;
        }
        let network = self.network_service();
        let vsock = self.vsock_service();
        crate::retire_queued_handles_with_vsock(retired, network.as_ref(), vsock.as_ref());
        if !self.inner.orphaned_sockets.is_empty() {
            self.inner
                .orphaned_sockets
                .retire_into_with_vsock(network.as_ref(), vsock.as_ref());
        }
    }

    fn orphaned_socket_retirement(&self) -> Option<crate::RuntimeSocketRetirement> {
        Some(self.inner.orphaned_sockets.clone())
    }

    fn release_snapshot_hold(&self, token: u64) {
        self.finish_snapshot_hold(token);
    }

    fn uptime_nanos(&self, current_ticks: u64) -> u64 {
        RuntimeState::uptime_nanos(self, current_ticks)
    }

    fn uptime_clock(&self) -> crate::UptimeClock {
        RuntimeState::uptime_clock(self)
    }

    fn wall_clock_offset_nanos(&self) -> i128 {
        RuntimeState::wall_clock_offset_nanos(self)
    }

    fn record_console_text(&self, current_ticks: u64, origin: Option<InstanceId>, text: &str) {
        RuntimeState::record_console_text(self, current_ticks, origin, text);
    }

    fn root_entropy(&self) -> &RootEntropy {
        RuntimeState::root_entropy(self)
    }

    fn memory_balloon(&self) -> Option<BalloonHandle> {
        RuntimeState::memory_balloon(self)
    }

    fn device_grants(&self) -> &DeviceGrantRegistry {
        RuntimeState::device_grants(self)
    }

    fn display_service(&self) -> Option<crate::display::DisplayService> {
        RuntimeState::display_service(self)
    }

    fn input_service(&self) -> Option<crate::input::InputService> {
        RuntimeState::input_service(self)
    }

    fn gpu3d_service(&self) -> Option<crate::gpu::Gpu3dService> {
        RuntimeState::gpu3d_service(self)
    }

    fn surface_service(&self) -> crate::surface::SurfaceService {
        RuntimeState::surface_service(self)
    }

    fn audio_service(&self) -> Option<crate::audio::AudioService> {
        RuntimeState::audio_service(self)
    }

    fn profiling_enabled(&self) -> bool {
        RuntimeState::profiling_enabled(self)
    }

    fn record_profile_stack_nanos(
        &self,
        scope: ProfileScope,
        stack: alloc::string::String,
        weight_nanos: u64,
    ) {
        RuntimeState::record_profile_stack_nanos(self, scope, stack, weight_nanos);
    }

    fn record_user_profile(&self, instance: InstanceId, program: &str, weight_nanos: u64) {
        RuntimeState::record_user_profile(self, instance, program, weight_nanos);
    }

    fn record_perf_metric_parts(
        &self,
        scope: ProfileScope,
        prefix: &str,
        suffix: &str,
        sample: PerfSample,
    ) {
        RuntimeState::record_perf_metric_parts(self, scope, prefix, suffix, sample);
    }
}

impl<ProgramService, NetworkService, StorageImpl: Storage, VsockImpl>
    RuntimeState<ProgramService, NetworkService, StorageImpl, VsockImpl>
{
    /// Releases the snapshot hold identified by `token` and reopens the 9p
    /// host share. Stale tokens (such as a pre-restore hold dropped after a
    /// VM restore cleared the gate) are ignored so they can never cancel a
    /// newer hold.
    pub fn finish_snapshot_hold(&self, token: u64) {
        if token == 0 {
            return;
        }
        if self
            .inner
            .snapshot_hold_token
            .compare_exchange(token, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let host_fs = self.inner.host_fs_service.lock().clone();
            if let Some(host_fs) = host_fs {
                host_fs.snapshot_finished();
            }
        }
    }

    /// Clears any pre-snapshot hold token after a VM restore advances the
    /// machine generation (`reset_host_share` has already re-attached the
    /// host share). Any surviving pre-restore hold carries an older token
    /// and becomes a no-op on drop.
    pub fn clear_snapshot_hold_on_restore(&self) {
        self.inner.snapshot_hold_token.store(0, Ordering::Release);
    }

    pub fn snapshot_hold_active(&self) -> bool {
        self.inner.snapshot_hold_token.load(Ordering::Acquire) != 0
    }
}

/// Another caller already holds an active [`SnapshotHold`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a machine snapshot hold is already active")]
pub struct SnapshotHoldBusy;

/// Exclusive RAII hold over the machine's 9p snapshot gate.
#[must_use = "dropping a SnapshotHold reopens the host-share gate"]
pub struct SnapshotHold<
    ProgramService,
    NetworkService,
    StorageImpl: Storage,
    VsockImpl = crate::NoVsock,
> {
    state: RuntimeState<ProgramService, NetworkService, StorageImpl, VsockImpl>,
    token: u64,
    active: bool,
}

impl<ProgramService, NetworkService, StorageImpl, VsockImpl>
    SnapshotHold<ProgramService, NetworkService, StorageImpl, VsockImpl>
where
    ProgramService: Clone,
    NetworkService: Clone,
    StorageImpl: Storage,
    VsockImpl: Clone,
{
    /// Monotonic hold token identifying this specific lease.
    pub const fn token(&self) -> u64 {
        self.token
    }

    /// Whether this boot exposes a VM generation ID window so a snapshot
    /// restore can tell itself apart from the continuing machine.
    pub fn has_generation_id(&self) -> bool {
        self.state.machine_generation().has_window()
    }

    /// Transfers cleanup responsibility to an external retirement channel
    /// (such as a component store's resource retirement queue) without
    /// releasing the hold now.
    pub(crate) fn disarm(mut self) {
        self.active = false;
    }
}

impl<ProgramService, NetworkService, StorageImpl: Storage, VsockImpl> Drop
    for SnapshotHold<ProgramService, NetworkService, StorageImpl, VsockImpl>
{
    fn drop(&mut self) {
        if self.active {
            self.state.finish_snapshot_hold(self.token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real-time clock whose reading the test moves, as a restore
    /// moves the calendar.
    struct SettableRtc(core::cell::Cell<u64>);

    impl RealTimeClock for SettableRtc {
        const SOURCE: &'static str = "test clock";

        fn read(&self) -> Result<UnixSeconds, helios_hal::rtc::RtcError> {
            Ok(UnixSeconds::new(self.0.get()))
        }
    }

    #[test]
    fn a_reseed_moves_the_wall_clock_to_the_new_reading() {
        let state = RuntimeState::<(), (), crate::test_support::UnsupportedStorage>::new(
            Timebase::new(1_000_000_000),
            1,
            0,
            BootPayload::for_tests(),
            crate::isa::GuestIsa::for_build_target(Some(crate::test_support::floor_only_probe)),
        );
        let rtc = SettableRtc(core::cell::Cell::new(1_000));
        state.seed_wall_clock(2_000_000_000, &rtc);
        assert_eq!(state.wall_clock_nanos(2_000_000_000), 1_000_000_000_000);
        assert_eq!(state.wall_clock_nanos(5_000_000_000), 1_003_000_000_000);

        // The machine was stopped and the calendar moved a day.
        rtc.0.set(1_000 + 86_400);
        let wall = RuntimeState::<(), (), crate::test_support::UnsupportedStorage>::read_rtc(&rtc);
        state.reseed_wall_clock(6_000_000_000, wall);
        assert_eq!(state.wall_clock_nanos(6_000_000_000), 87_400_000_000_000);
    }

    #[test]
    #[should_panic(expected = "seeded more than once")]
    fn seeding_the_wall_clock_twice_is_a_bring_up_fault() {
        let state = RuntimeState::<(), (), crate::test_support::UnsupportedStorage>::new(
            Timebase::new(1_000_000_000),
            1,
            0,
            BootPayload::for_tests(),
            crate::isa::GuestIsa::for_build_target(Some(crate::test_support::floor_only_probe)),
        );
        let rtc = SettableRtc(core::cell::Cell::new(1_000));
        state.seed_wall_clock(0, &rtc);
        state.seed_wall_clock(0, &rtc);
    }

    #[test]
    fn runtime_state_records_kernel_heap_delta_metrics() {
        let state = RuntimeState::<(), (), crate::test_support::UnsupportedStorage>::new(
            Timebase::new(1_000_000_000),
            1,
            0,
            BootPayload::for_tests(),
            crate::isa::GuestIsa::for_build_target(Some(crate::test_support::floor_only_probe)),
        );
        let baseline = crate::heap_stats();
        state.inner.heap_perf_snapshot.reset(baseline);
        state.set_profiling_enabled(true);

        let mut current = baseline;
        current.allocation_count += 3;
        current.total_allocation_bytes += 96;
        current.deallocation_count += 2;
        current.total_deallocation_bytes += 64;
        current.reallocation_count += 1;
        current.total_reallocation_bytes += 128;
        current.size_class_allocation_count[3] += 2;
        current.size_class_allocation_bytes[3] += 96;
        current.size_class_deallocation_count[2] += 1;
        current.size_class_deallocation_bytes[2] += 32;
        current.size_class_reallocation_count[4] += 1;
        current.size_class_reallocation_bytes[4] += 128;
        state.inner.heap_perf_snapshot.reset(baseline);
        state.record_kernel_heap_metrics(current);

        let samples = state.perf_metrics(
            &crate::test_support::test_observe_machine_cap(),
            &PerfMetricFilter {
                name_prefixes: crate::PrefixSet::from_prefixes(["kernel;heap;"])
                    .expect("one short prefix fits the filter bounds"),
            },
            8,
        );

        let alloc = samples
            .iter()
            .find(|sample| &*sample.name == "kernel;heap;alloc")
            .expect("alloc metric should be recorded");
        assert_eq!(alloc.total_events, 3);
        assert_eq!(alloc.total_bytes, 96);

        let dealloc = samples
            .iter()
            .find(|sample| &*sample.name == "kernel;heap;dealloc")
            .expect("dealloc metric should be recorded");
        assert_eq!(dealloc.total_events, 2);
        assert_eq!(dealloc.total_bytes, 64);

        let realloc = samples
            .iter()
            .find(|sample| &*sample.name == "kernel;heap;realloc")
            .expect("realloc metric should be recorded");
        assert_eq!(realloc.total_events, 1);
        assert_eq!(realloc.total_bytes, 128);

        let alloc_size = samples
            .iter()
            .find(|sample| &*sample.name == "kernel;heap;alloc-size-0064")
            .expect("alloc size class metric should be recorded");
        assert_eq!(alloc_size.total_events, 2);
        assert_eq!(alloc_size.total_bytes, 96);

        let dealloc_size = samples
            .iter()
            .find(|sample| &*sample.name == "kernel;heap;dealloc-size-0032")
            .expect("dealloc size class metric should be recorded");
        assert_eq!(dealloc_size.total_events, 1);
        assert_eq!(dealloc_size.total_bytes, 32);

        let realloc_size = samples
            .iter()
            .find(|sample| &*sample.name == "kernel;heap;realloc-size-0128")
            .expect("realloc size class metric should be recorded");
        assert_eq!(realloc_size.total_events, 1);
        assert_eq!(realloc_size.total_bytes, 128);
    }
}
