#![no_std]
#![recursion_limit = "256"]
#![cfg_attr(target_os = "none", feature(alloc_error_handler))]
extern crate alloc;
extern crate self as helios_kernel;
#[cfg(not(target_os = "none"))]
extern crate std;

mod audio;
pub mod audit;
mod boot_phases;
mod bootfs;
mod bring_up;
mod buffer;
mod component;
#[cfg(feature = "wasmtime-runtime")]
mod control_flow;
mod device;
mod display;
#[cfg(feature = "linux")]
mod drm;
mod embedded;
mod exec;
mod gpu;
pub mod hibernate;
mod host_fs;
pub mod hv;
mod input;
pub mod inspect;
mod instance;
mod io;
mod ipc;
#[cfg(feature = "wasmtime-runtime")]
mod isa;
#[cfg(feature = "wasmtime-runtime")]
pub use isa::GuestIsa;
mod kernel_exception;
mod limine_tpm_event_log;
#[cfg(feature = "linux")]
mod linux_container;
#[cfg(feature = "linux")]
mod linux_namespace;
mod log;
mod machine;
mod memory;
#[cfg(feature = "wasmtime-runtime")]
mod memory_tagging;
mod network;
mod process;
mod profiling;
mod runtime;
mod settings;
mod signing_key;
mod surface;
#[cfg(test)]
mod test_support;
mod vfs;
mod vsock;
#[cfg(feature = "wasmtime-runtime")]
pub(crate) mod wasmtime_adapter;
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub use wasmtime_adapter::parking::{
    park_wasmtime_waiter, unpark_wasmtime_waiters, wasmtime_monotonic_nanos,
};
#[cfg(feature = "wasmtime-runtime")]
pub use wasmtime_adapter::swap_fault::{
    UserPageFault, classify_user_page_fault, resolve_swap_fault_blocking, run_swap_fault_trampoline,
};
pub use wasmtime_adapter::tls::WasmtimeTlsSlots;

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub mod runtime_memory {
    //! Re-export of the runtime custom-virtual-memory dispatcher
    //! so bare-metal backends can install their `RuntimeMemoryHooks`
    //! tables without reaching into kernel-private modules.
    pub use crate::wasmtime_adapter::custom_vm::{
        RuntimeMemoryHooks, RuntimeMemoryImage, address_space_memory_image_free,
        address_space_memory_image_map_at, address_space_memory_image_new, default_page_size,
        install_hooks, publish_code_memory, runtime_memory_hooks, unpublish_code_memory,
    };
}
pub use audio::{
    AudioClaim, AudioOwnership, AudioSender, AudioService, AudioServiceError, AudioStreamSnapshot,
    FEEDBACK_QUEUE_DEPTH, Feedback, FeedbackBurst, FeedbackReader, PERIOD_MICROS,
    PERIODS_IN_FLIGHT, PeriodRing, PeriodWriter, PlaybackFormat, install_audio_device,
    install_audio_device_with_spawner,
};
pub use boot_phases::{BOOT_PHASES_TARGET, BootPhase, BootTimeline};
pub use bootfs::{BootFs, BootfsBytes, EmbeddedBootDirectory, EmbeddedBootFile, EmbeddedBootFs};
pub use bring_up::complete_device_future_at_bring_up;
pub use buffer::{
    BYTES_PER_PIXEL, Buffer, BufferError, GuestMemory, MAX_VIEWS, Span, ViewError, ViewGroup,
    ViewId, ViewTable, WASM_PAGE_BYTES,
};
#[cfg(feature = "unix")]
pub use component::ComponentFileOutput;
pub use component::{
    COMPONENT_ASYNC_STACK_SIZE, CompiledComponent, ComponentExecContext, ComponentExecutor,
    ComponentExitStatus, ComponentFsNodeKind, ComponentFsPathError, ComponentFsResourceError,
    ComponentInputRoute, ComponentLaunchSpec, ComponentOutputMode, ComponentOutputRoute,
    ComponentOutputSink, ComponentOutputStreamKind, ComponentRawMutex, ComponentRawMutexGuard,
    ComponentRawRwLock, ComponentRawRwLockReadGuard, ComponentRawRwLockWriteGuard,
    ComponentResourceTableError, ComponentRunResult, ComponentRuntimeEngine,
    ComponentRuntimeFactory, ComponentRuntimeState, ComponentSamplingSession, ComponentSerialPort,
    ComponentSnapshotHold, ComponentStoreData, ComponentStoreServices, ComponentTcpBackend,
    ComponentTcpListener, ComponentTcpStream, ComponentTcpStreamHandle, ComponentUdpBackend,
    ComponentUdpSocket, ComponentWorld, DefaultLinuxCredentials, DefaultLinuxImage,
    FIBER_STACK_COMMIT_STEP, FIBER_STACK_ENTRY_RESERVE, FIBER_STACK_HOST_RESERVE, InheritedSocket,
    InheritedSockets, InstanceKilled, LocalOutputSink, PerProcessorProvider,
    ProviderAlreadyInstalled, ProviderError, ProviderReceiver, ProviderSender, ProviderSlot,
    RawMutexGuardResource, RawMutexResource, RawRwLockReadGuardResource, RawRwLockResource,
    RawRwLockWriteGuardResource, RetiredNetworkHandle, RuntimeSocketRetirement, SerialPortResource,
    SnapshotRetirementSender, SocketRetirementQueue, SocketRetirementSender, StoreFilesystem,
    StoreSocketRetirement, TcpStreamResource, UdpSocketResource, directory_prefix,
    map_resource_table_error, parent_path, path_is_within_directory, provider_channel,
    resolve_absolute_path, resolve_child_path, resolve_guest_path, retire_queued_handles,
    retire_queued_handles_with_vsock, store_kernel_heap_bytes, strip_directory_prefix,
    wait_until_runtime_deadline,
};
pub(crate) use component::{CacheLookup, ComponentCache};
pub use device::{
    AUDIO_DRIVER_QUEUE_DEPTH, AudioDriverRequest, DEFAULT_DMA_BUDGET_BYTES, DeviceDmaHooks,
    DeviceGrant, DeviceGrantRegistry, DeviceInterruptHooks, DeviceInterruptRoute, DeviceName,
    DeviceOwnership, DeviceVmHooks, DmaBudget, DmaBuffer, DmaBufferHandle, GrantError, GrantHandle,
    GrantInterrupt, GrantLease, GrantStats, GrantedDeviceSnapshot, InterruptEvent, InterruptRelay,
    InterruptStats, MAX_DEVICE_NAME, MAX_DMA_BUFFERS, MAX_GRANT_INTERRUPTS, MAX_GRANT_REGIONS,
    MAX_GRANTS, PluginAudioSlot, PluginPlaybackDevice, PublishedDevice, install_device_dma_hooks,
    install_device_interrupt_hooks, install_device_vm_hooks,
};
pub use display::{
    DisplayClaim, DisplayOwnership, DisplaySender, DisplayService, DisplayServiceError, FrameToken,
    MAX_CLAIMED_SCANOUTS, MAX_PINNED_FRAMES, REQUEST_QUEUE_DEPTH, install_display_device,
};
pub use embedded::{BootPayload, EmbeddedComponent, EmbeddedInit};
pub use exec::{
    CompactionBudget, CompactionPolicy, CompactionReport, CompactionTarget, Compactor,
    DEFAULT_PERF_METRIC_CAPACITY, DEFAULT_PROFILE_STACK_CAPACITY, DEFAULT_TRACE_HISTORY_CAPACITY,
    Executor, ExecutorGroup, ExecutorRunStats, FoldedProfileSample, FreezeError, FrozenMachine,
    GUEST_TIME_SLICE, IdleOutcome, IdlePoller, InstanceSpawner, JoinHandle, KernelClock,
    LocalJoinHandle, MAX_FILTER_PREFIX_BYTES, MAX_FILTER_PREFIXES, MachineObservation, Mutex,
    MutexGuard, NoIdlePoller, NoObservation, Notified, Notify, NotifyWaiter, ObservationScope,
    OfflineError, OfflineRefusal, OnlineError, OnlineSet, OwnInstance, OwnedRawMutexLease,
    OwnedRawRwLockReadLease, OwnedRawRwLockWriteLease, PerfMetricFilter, PerfMetricHistory,
    PerfMetricSample, PerfSample, PinnedSpawnError, PinnedTasks, PrefixSet, PrefixSetError,
    PressureLevel, ProcessorControl, ProcessorLifecycle, ProfileFilter, ProfileHistory,
    ProfileScope, ProfileSink, ProgressChanged, ProgressMark, ProgressSignal, RawMutex,
    RawMutexLease, RawRwLock, RawRwLockReadLease, RawRwLockWriteLease, ReadyLink, RwLock,
    RwLockReadGuard, RwLockWriteGuard, SequenceSignal, SharedTimeline, SignalTimeline, Sleep,
    Spawner, SubtreeObservation, TaskCapacityError, TaskFunding, Timeline, TimelineError,
    TimelinePoint, TimelineSource, Timer, TraceCursorPage, TraceEvent, TraceField, TraceFilter,
    TraceHistory, TraceLevel, TraceLog, TraceValue, UptimeClock, YieldNow, elapsed_millis,
    matches_perf_metric_filter, matches_profile_filter, matches_trace_filter, monotonic_nanos,
    parse_console_text, wait_timelines, wall_clock_offset_nanos, yield_now,
};
pub use gpu::{
    BlobCreate, BlobHold, BlobMapping, CompletionSignal, Gpu3dOwnership, Gpu3dService,
    Gpu3dServiceError, GpuBlob, GpuBuffer, GpuClient, GpuContext, GpuFenceReader, GpuImage,
    GpuSession, InlineCommands, MAX_EXECUTE_BYTES, MAX_GPU_BLOBS, MAX_GPU_CONTEXTS, MAX_GPU_VIEWS,
    MAX_MACHINE_GPU_BLOBS, MAX_MACHINE_GPU_CONTEXTS, SessionId, SubmitCommands, SubmitCompletion,
    install_gpu3d_device,
};
pub use helios_hal::Platform;
pub use helios_netstack::{
    ChecksumOffload, DEFAULT_POLL_BUDGET, EventDeliveryCapabilities, InterfaceCapabilities,
    InterfaceEventMark, LinkState, NetworkInterface as NetworkDevice, RxDrain, RxFrame,
    RxFrameOffload, SegmentationOffload, TxFrameRef,
};
pub use host_fs::{
    FilledHostFsWrite, HOST_SHARE_GUEST_MOUNT_PATH, HOST_SHARE_MOUNT_TAG, HostFsCacheStats,
    HostFsClient, HostFsTransport, HostFsWrite, Virtio9pTransport,
};
pub use input::{
    DeviceIndex, EVENT_QUEUE_DEPTH, EventBurst, InputClaim, InputDeviceSnapshot, InputEvents,
    InputLedSender, InputOwnership, InputService, InputServiceError, MAX_CLAIMED_DEVICES,
    MAX_REPORT_EVENTS, install_input_devices,
};
pub use inspect::{
    ComponentPublication, DEFAULT_INSPECT_LIMIT, INSPECT_FORMAT_VERSION, INSPECT_HEADER_BYTES,
    INSPECT_HEADER_MAGIC, InspectEntry, InspectNamespace, InspectPublication, InspectPublishError,
    InspectRegistry, InspectSnapshot, InspectValue, KernelTelemetrySnapshot, MAX_BLOB_VALUE_BYTES,
    MAX_COMPONENT_ENTRIES, MAX_INSPECT_LIMIT, MAX_INSPECT_SPAN_BYTES, MAX_PUBLICATION_NAME_BYTES,
    MAX_PUBLICATIONS_PER_INSTANCE, MAX_RELATIVE_PATH_BYTES, MAX_SEQLOCK_RETRIES,
    MAX_TEXT_VALUE_BYTES, PublicationStatus, emit_kernel_entries, is_valid_publication_name,
    is_valid_relative_path,
};
pub use instance::{
    CondemnedMemory, InspectReadPin, InstanceActivity, InstanceId, InstanceProfileTotal,
    InstanceRegistry, InstanceSnapshot, KernelHeapCharge, KillOutcome, KillReason,
    LinearMemoryCharge, MemoryPool, OOM_RECLAIM_GRACE, OffProcessor, OffProcessorRefused,
    OomKillDecision, OomKillOutcome, OomPolicy, OomVictim, ProcessorTurn, RegisteredInstance,
    StoragePayer, StorageShare, StoreTurns, UserMemoryCharge, allow_instance_resource_growth,
};
pub use io::{
    ArenaBuffer, ArenaStats, BYTE_CHANNEL_CAPACITY_BYTES, BlockCache, BlockCacheError,
    BlockCacheLimits, BlockInstallError, BlockMut, BlockPages, BlockRef, BlockRouteError,
    BlockSelfCheckError, BlockService, BlockStats, ByteReadWait, ByteReader, ByteWriteWait,
    ByteWriter, CACHE_BLOCK_BYTES, CacheLayoutError, CachedDisk, CachedDiskStats, ChunkClass,
    ChunkDomain, ChunkGrowth, ChunkSource, ClosedPeer, DMA_ARENA_RETAINED_CHUNKS,
    DMA_ARENA_RETIRE_INTERVAL, DebugConsole, DebugSerialAccess, DebugSerialInterrupt,
    DebugSerialWriter, DeviceChunkDomain, DeviceForeignMapping, DirectChunkDomain, DiskRefusal,
    DiskRole, DmaArena, DmaArenas, Elastic, ExternalInterruptHandler, ExternalInterruptRoutes,
    Fixed, GrowthDemand, HIBERNATE_DISK_SERIAL, IommuChunkDomain, IommuDomains, IommuEndpointStats,
    IommuForeignMapping, IommuReport, IommuStats, LentChunk, MAX_BLOCK_DEVICES,
    MAX_DEVICE_INTERRUPTS, MAX_INPUT_DEVICES, MAX_IOMMU_ENDPOINTS, MAX_NETWORK_INTERRUPTS,
    PanicSerial, PollKey, PollRegistration, PollRegistry, PollRegistryError, PollSourceKind,
    RecordingConsole, SCRATCH_DISK_SERIAL, ScratchDisk, ScratchDiskStats, SerialReader,
    SharedDmaArena, TryRead, TryReadInto, TryWrite, TryWriteSlice, admit_block_devices,
    attach_panic_framebuffer, attach_scratch_swap, byte_channel, detach_panic_framebuffer,
    emit_panic_report, install_block_devices, maintain_dma_arenas, read_debug_serial, read_serial,
    try_read_serial, wake_queue_owners,
};
pub use ipc::{
    DEFAULT_IPC_LISTENER_BACKLOG, IPC_MAX_CHUNK_BYTES, IpcAttachment, IpcConnectError,
    IpcConnector, IpcEndpoint, IpcEndpointGrants, IpcError, IpcGrantError, IpcListener, IpcMessage,
    IpcReadiness, IpcRecvError, IpcSendError, MAX_CONTAINER_SOCKET_BRIDGES, MAX_IPC_ATTACHMENTS,
    MAX_IPC_GRANT_NAME_BYTES, MAX_IPC_GRANTS, MAX_IPC_INFLIGHT_ATTACHMENTS,
    MAX_IPC_LISTENER_BACKLOG, MAX_IPC_QUEUED_MARKS, MAX_SHARED_BUFFER_BYTES, SharedBuffer,
    SharedBufferError, SharedBufferRights, UnixBridgeTable, ipc_channel, ipc_listener,
};
pub use kernel_exception::{
    KernelException, KernelExceptionCause, KernelExceptionDispatch, KernelNativeTrapHandler,
    dispatch_native_trap, install_native_trap_handler,
};
pub use limine_tpm_event_log::LimineTpmEventLogRequest;
#[cfg(feature = "linux")]
pub use linux_container::{
    ContainerConfig, ContainerError, ContainerFilesystem, ContainerId, ContainerMount,
    ContainerMountSharing, ContainerMountSnapshot, ContainerMountSpec, ContainerNodeInfo,
    ContainerOpenOutcome, ContainerProcessGuard, ContainerResolved, ContainerSocketBridge,
    LinuxContainer, LinuxContainerSnapshot,
};
#[cfg(feature = "linux")]
pub use linux_namespace::{
    ContainerNamespaceRoot, IpcNamespace, LinuxNamespaceSet, MountNamespace, MountPropagation,
    NamespaceRegistry, NetNamespace, UtsNamespace,
};
pub use machine::{
    AdvanceCause, DeviceResets, GENERATION_PROBE_INTERVAL, Generation, MachineGeneration,
    MachineGenerationHandle, ResetDevice, UnhandledAdvances, install_generation_reactions,
    spawn_generation_probe,
};
pub use memory::{
    AGE_BATCH_PAGES, AccessibilityPlan, ActiveSliceGuard, ActiveSliceTracker, AllocationTagHooks,
    BalloonHandle, BalloonStats, BootMemoryPlan, BootRegionSplitter, COMPRESSED_PAGE_BYTES,
    CommittedRegion, CommittedRemoval, CompressRefusal, CompressedPage, CompressedPool,
    CompressedPoolError, CompressedPoolStats, CowImageTable, CowMapReplaced, CrossProcessorBarrier,
    DEFAULT_COMPRESSION_LEVEL, DEFAULT_POOL_PERCENT, Decommitted, DetachedPages,
    ENTROPY_RESEED_INTERVAL, EntropyPool, EntropySources, FIBER_STACK_GUARD_BYTES,
    FREE_PAGE_REPORT_INTERVAL, FiberStack, FiberStackArenaStats, FiberStackError,
    FiberStackVmHooks, FileCacheKey, FilePageCache, FilePageCacheStats, FrameReservation,
    FrameShortage, HardwareEntropySource, HibernateReservation, IDLE_SWAP_AFTER,
    INCOMPRESSIBLE_BYTES, InstalledAddressSpace, KERNEL_HEAP_BOOTSTRAP_BYTES,
    KERNEL_HEAP_GROWTH_CHUNK_BYTES, KERNEL_HEAP_MAX_BOOT_FRACTION, KERNEL_HEAP_MIN_RESERVE_BYTES,
    KERNEL_HEAP_RESERVE_FRACTION, LocalMemory, LocalSlice, Locality, MemoryNodeStats, MemoryOwner,
    NativePage, NativePages, NativeSlice, NativeSpace, NativeSpaceRegistry, NoCryptographicEntropy,
    NoEntropyDevice, NodeLocalArena, NodeMemory, NodeRun, PageCacheError, PageCacheKey, PagedBytes,
    PerProcessor, ROOT_ENTROPY_MATERIAL_BYTES, RandomBytesLimitSetting, ReclaimReport,
    RegionShares, RegisteredNativeSpace, ReleasedReservation, ReservationLookup,
    ReservationTracker, ResidencyVmHooks, RootEntropy, RootEntropyHandle, SWAP_BATCH_BYTES,
    SWAP_TICK, SharedPageObject, StackFault, StackReserveError, Substituted, SwapDisabled,
    SwapDiskPort, SwapDiskStats, SwapEntry, SwapFaultError, SwapFaultIn, SwapFaultSource,
    SwapFaultStats, SwapHandle, SwapLeafFormat, SwapPolicy, SwapPolicyError, SwapSpace, SwapStats,
    SwapStoreStats, SwapVmHooks, SwapZeroStats, TASK_ARENA_FRACTION, TASK_ARENA_MIN_BYTES,
    USER_POOL_MIN_REGION_BYTES, UserHeapStats, UserMemoryOwnerScope, UserMemoryOwners,
    UserMemoryPool, UserPoolChunks, UserResidency, UserTranslation, VaCursor, WeakSharedPageObject,
    WriteFaultAction, allocate_user_frame_uninit_on, allocate_user_frame_uninit_on_node,
    allocate_user_frame_zeroed, allocate_user_frame_zeroed_on, allocate_user_run_zeroed_on,
    claim_fiber_stack, classify_stack_fault, commit_fiber_stack_reserve,
    configure_user_memory_owner_processors, current_user_memory_owner, deallocate_user_frame,
    deallocate_user_frame_on, deallocate_user_run_on, disable_swap, enter_user_memory_owner,
    fiber_stack_arena_stats, fiber_stack_reserve_commits_on, install_entropy_device,
    install_fiber_stack_arena, install_fiber_stack_hooks, install_memory_balloon,
    install_residency_hooks, install_swap, install_swap_hooks, install_user_memory_pool,
    installed_swap_handle, installed_swap_hooks, kernel_reserve_for, largest_servable_user_bytes,
    ranges_outside, residency_vm_hooks, seed_root_entropy, swap_vm_hooks, swapped_token,
    task_arena_bytes_for, user_frame_node, user_heap_stats, user_mapping_kernel_heap_bytes,
    user_node_stats, validate_range, with_unowned_user_memory,
};
pub use network::{
    HTTP_FORBIDDEN_FIELD_NAMES, HTTP_MAX_FIELD_SECTION_BYTES, HTTP_MAX_FIELD_VALUE_BYTES, HttpBody,
    HttpDnsErrorPayload, HttpErrorCode, HttpExchange, HttpFieldName, HttpFieldSizePayload,
    HttpFields, HttpHeaderError, HttpMethod, HttpRequestHead, HttpRequestOptions,
    HttpRequestOptionsError, HttpResponse, HttpResponseHead, HttpScheme, HttpSyntaxError,
    HttpSyntaxKind, HttpTlsAlertReceivedPayload, InetTcpSocket, InetUdpSocket, Ipv4Cidr, Ipv4Route,
    MacAddress, NetworkAdminBackend, NetworkBridgeRequest, NetworkBridgeSecurity, NetworkControl,
    NetworkControlError, NetworkPortId, NetworkQueueStats, NetworkService, NetworkStats,
    QueuePairSteering, SingleLineSteering, TcpListenerId, TcpStreamId, UdpSocketId,
    VirtioNetworkAdapter, validate_http_authority, validate_http_path_with_query,
    validate_http_status_code,
};
pub use process::{
    AudioClaimCap, AuthorityScope, BtrfsDedupeCap, BtrfsDeviceAdminCap, BtrfsMountAdminCap,
    BtrfsReceiveCap, BtrfsReflinkCap, BtrfsSendCap, BtrfsSnapshotCap, BtrfsSubvolCreateCap,
    BtrfsSubvolDeleteCap, BtrfsSubvolReadCap, BtrfsSubvolReadOnlyCap, ClockAuthorityRights,
    CompileAuthority, CompilerMaxInputBytesSetting, ComponentStdioRefusal,
    DEFAULT_COMPILER_MAX_INPUT_BYTES, DeviceClassRights, DeviceGrantClaimCap,
    DiagnosticAuthorityRights, DiagnosticsControlCap, DirectoryAuthorityRights, DirectoryCap,
    DirectoryPreopen, DisplayClaimCap, DnsCap, ExecAuthority, ForkAuthority, FsWatchCap,
    GpuOpenCap, InputClaimCap, InspectReadCap, InstanceControlCap, JoinAuthority,
    LinkAuthorityRights, LinkSourceCap, LinkTargetDirectoryCap, LinuxImageRefusal,
    MachineAuthorityRights, MachineControlCap, MachineIdentityCap, MountAuthorityRights, MountCap,
    MulticastCap, NetworkAdminCap, NetworkAuthorityRights, NetworkCap, PrivilegedBindCap,
    ProcessAuthority, ProcessAuthorityError, ProcessAuthorityRights, ProfileReadCap,
    ProgramExecError, ProgramExecErrorDetail, ProgramExecErrorKind, ProgramOutOfMemory,
    RequestedAuthorityScope, RootSupervisorCap, RuntimeMessage, SetWallClockCap,
    SettingsAuthorityRights, SignalAuthority, SpawnAuthority, SymlinkCreateCap, SymlinkReadCap,
    TcpCap, TerminalAuthorityRights, TerminalInputCap, TerminalOutputCap, TraceReadCap,
    TtyControlCap, UdpCap, UnbindableStdio, UnmountCap, VirtualizeCap, WriteSettingsCap,
};
pub use profiling::{
    CodeAttribution, InstructionProfile, InstructionProfileError, InstructionSampler,
    KernelLlvmProfile, LlvmProfile, LlvmProfileError, MAX_PROFILE_READ, ProfileSection,
    SAMPLE_DRAIN_INTERVAL_MILLIS, SAMPLE_RING_CAPACITY, SampleCapture, SampledCode,
    SamplingSession, WasmFunctionSample,
};
pub use runtime::{
    AuthorityDomain, ComponentHostNetwork, ComponentNetworkService, ComponentNetworkState,
    DnsError, DnsErrorKind, ExecOutput, ExecResult, FatalEscalationAction, FatalEscalationRecord,
    HostCreation, HostDirEntry, HostDirLimit, HostFileSystem, HostFilledWrite, HostFsError,
    HostFsErrorKind, HostMetadata, HostShareRestore, HostWrite, HttpsRecord, IcmpEchoDatagram,
    Ipv4Address, NetworkErrorDetail, NetworkHandle, NetworkIpAddress, NetworkPacketPump,
    ObjectIdentity, PacketFrame, PingError, PingErrorKind, PingReply, RegisteredTcpReadBuffer,
    RuntimeState, SnapshotHold, SnapshotHoldBusy, SocketReadiness, TcpAccepted, TcpBytesPieces,
    TcpConnectPoll, TcpError, TcpErrorKind, TcpListener, TcpPayloadPieces, TcpReadInto,
    TcpReadProgress, TcpWriteProgress, UdpBinding, UdpDatagram, UdpError, UdpErrorKind,
    UdpExtendedErrorRecord,
};
pub use settings::{
    Holds, SETTING_COUNT, Setting, SettingCell, SettingEntry, SettingUnit, SettingValue,
    SettingWriteError, Settings,
};
pub use signing_key::{
    CwasmSigningKey, HIBERNATE_AUTH_INFO, HibernateAuthKey, MACHINE_IDENTITY_INFO,
    MACHINE_IDENTITY_SIGNATURE_PREFIX, MAX_MACHINE_IDENTITY_CHALLENGE_BYTES,
    MAX_MACHINE_IDENTITY_DOMAIN_BYTES, MachineIdentityKey, MachineIdentitySignError,
    MachineIdentityVerifyError, PAYLOAD_REGISTER, ProvisionCause, SeedSource, SettledSigningKey,
    SigningKeyError, machine_identity_signing_message, settle_boot_signing_keys,
    settle_signing_key,
};
pub use surface::{
    MAX_INSTANCE_SURFACES, MAX_LIVE_SURFACES, ReturnedSurface, ReturnedSurfaces,
    SURFACE_EVENT_QUEUE_DEPTH, SURFACE_REQUEST_QUEUE_DEPTH, SurfaceCreate, SurfaceEvents,
    SurfaceGeometry, SurfaceId, SurfaceOwnership, SurfaceRect, SurfaceRequest, SurfaceService,
    SurfaceServiceError, SurfaceShared,
};
pub use vfs::{
    AttachedStorage, BOOT_DEVICE, BtrfsManagementError, BtrfsOpenHandle, BtrfsVolumeRequest,
    CloseWatchGuard, DEFAULT_MAX_INSTANCES, DEFAULT_MAX_QUEUED_EVENTS, DEFAULT_MAX_WATCHES,
    DeviceIdAllocator, DiskImage, ErofsError, ErofsFs, FileContents, Follow, FsDescriptor,
    FsDescriptorFlags, FsEvent, FsEventMask, FsWatchHub, FsWatchService, FsWatcher, HeldPath,
    HostShare, HostShareWrite, MAX_MOUNTS, MAX_SYMLINK_DEPTH, MemoryFs, MemoryStorageBudget,
    MemoryStorageSetting, MemoryUnixMetadata, MemoryWrite, MountError, MountFlags, MountGrant,
    MountHold, MountRequest, MountRequestError, MountSharing, MountSource, MountTable, MountedFs,
    MountedOpenHandle, MountedWrite, Namespace, NoDisks, OverlayFs, OverlayLower, PinnedLower,
    PrivateMountClaim, PrivateMountClaimError, ROOT_GRANT, ROOT_LAYER_DEVICE, ReaderError,
    Resolved, RootFs, RootWrite, SharedOwner, Storage, UnixAttributes, WatchError, WatchHandle,
    WatchId, WatchLimits, WatchOptions, XattrSetMode, object_identity, request_mount,
    request_unmount, symlink_target, within_directory,
};
#[cfg(feature = "linux")]
pub use vfs::{
    ContainerNetSnapshot, DevFs, FifoKey, FifoRegistry, NetIfSnapshot, NetRouteSnapshot,
    ProcCaller, ProcFdEntry, ProcFs, ProcLimitEntry, ProcMapEntry, ProcMountEntry, ProcNsIds,
    ProcProcessRecord, ProcRegistry, ProcThreadRecord, PtyRegistry, SharedUts, SysFs,
    UserNsProcFile,
};
pub use vsock::{
    ComponentVsockService, MAX_VSOCK_BACKLOG, MAX_VSOCK_CONNECTIONS, MAX_VSOCK_LISTENERS, NoVsock,
    VSOCK_RECEIVE_WINDOW_BYTES, VsockError, VsockListenerId, VsockService, VsockStreamId,
    install_vsock_device,
};
#[cfg(feature = "wasmtime-runtime")]
pub use wasmtime_adapter::component_host::{
    ChildExit, ChildHandle, ChildTermination, ComponentBindingSet, ComponentHostProcessorRole,
    ContainerHandle, CwasmCacheScrubReport, CwasmCacheStats, HostRuntimeState,
    PERSISTENT_CWASM_CACHE_DIR, ProviderHandle, RootComponentError, SignalTermination,
    UserProgramService, component_host_processor_role, component_host_processors_to_start,
    component_host_system_processor, component_host_worker_count,
    install_component_host_program_service, install_program_service,
    run_component_host_processor_forever, run_program_workers_forever, run_root_component_forever,
    run_root_component_once, system_component_should_run_on,
};
// Concrete runtime helpers are crate-internal only.
// External consumers use the ComponentRuntimeFactory trait.

use alloc::sync::Arc;
use alloc::task::Wake;
use core::alloc::{GlobalAlloc, Layout};
use core::future::Future;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use arrayvec::ArrayVec;
use helios_hal::cpu::{Cpu, Instant, ProcessorId, current_processor};
use helios_hal::measured_boot::{MeasuredBoot, NoMeasuredBoot};
use helios_hal::memory::MemoryRegion;
use helios_hal::numa::{NodeId, NumaTopology};
use helios_hal::watchdog::{NoWatchdog, ProgressCounter, Watchdog};
use helios_hal::{DeviceInventory, DmaModel, ProcessorStartupPolicy, ProcessorTopology};
use talc::DefaultBinning;
use talc::base::{CHUNK_UNIT, Talc};
use talc::source::Manual;

use crate::memory::IrqSafeMutex;

/// Segregated free lists using the allocator's default size classes.
///
/// [`DefaultBinning`] covers small requests with linear classes and
/// larger requests with subdivisions of exponential classes. Its
/// availability bitmap has a fixed number of words per target, rather
/// than a size dependent on the memory map or the live allocations.
/// The class table is established in the first claimed heap region;
/// the allocator's counters include that permanent metadata in the
/// bytes unavailable to callers.
///
/// The binning configuration is the crate's general-purpose default,
/// not a workload-specific layout derived from one benchmark.
///
/// A selected free block is split around the actual allocation.
///
/// Alignment slack that can form a free block is returned to the
/// allocator immediately. Accounting follows those actual free blocks,
/// not a worst-case padding allowance derived from the request layout.
/// This matters to the reserve that controls kernel heap growth.
///
/// Bitmap updates and the free-list links belong to the allocator;
/// the kernel does not duplicate their representation or size rules.
///
/// The kernel heap's allocator has a bounded coalescing free path.
///
/// What this replaced was a buddy allocator whose free found a block's
/// buddy by walking that size class's free list, and walked the list
/// whole whenever the buddy was absent — the ordinary case in a mass
/// free. Tearing down a hundred instances is about forty thousand
/// frees, and the walk made the teardown quadratic in the blocks a
/// class was holding (#246). Talc uses boundary tags and doubly linked
/// free lists to unlink and coalesce the adjacent free blocks.
type KernelHeap = Talc<Manual, DefaultBinning>;
pub const HEAP_SIZE_CLASS_COUNT: usize = 12;
/// Maximum number of claimed `(start, end)` heap regions tracked without
/// heap allocation inside [`KernelAllocator`]. Covers initial boot regions
/// plus on-demand growth blocks lent from the user pool.
pub const MAX_KERNEL_HEAP_REGIONS: usize = 256;
const BOOT_UNINITIALIZED: u8 = 0;
const BOOT_INITIALIZING: u8 = 1;
const BOOT_READY: u8 = 2;
const WATCHDOG_CHECK_DIVISOR: u32 = 4;
#[cfg(helios_watchdog_self_test)]
const WATCHDOG_SELF_TEST_DELAY_MILLIS_ENV: &str = env!("HELIOS_WATCHDOG_SELF_TEST_DELAY_MS");

#[cfg_attr(target_os = "none", global_allocator)]
static ALLOCATOR: KernelAllocator = KernelAllocator::empty();
static BOOT_STATE: AtomicU8 = AtomicU8::new(BOOT_UNINITIALIZED);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapStats {
    pub total_bytes: usize,
    pub allocated_bytes: usize,
    pub requested_live_bytes: usize,
    pub allocation_count: u64,
    pub deallocation_count: u64,
    pub reallocation_count: u64,
    pub total_allocation_bytes: u64,
    pub total_deallocation_bytes: u64,
    pub total_reallocation_bytes: u64,
    pub size_class_allocation_count: [u64; HEAP_SIZE_CLASS_COUNT],
    pub size_class_deallocation_count: [u64; HEAP_SIZE_CLASS_COUNT],
    pub size_class_reallocation_count: [u64; HEAP_SIZE_CLASS_COUNT],
    pub size_class_allocation_bytes: [u64; HEAP_SIZE_CLASS_COUNT],
    pub size_class_deallocation_bytes: [u64; HEAP_SIZE_CLASS_COUNT],
    pub size_class_reallocation_bytes: [u64; HEAP_SIZE_CLASS_COUNT],
}

impl HeapStats {
    pub fn available_bytes(self) -> usize {
        self.total_bytes.saturating_sub(self.allocated_bytes)
    }
}

/// Heap accounting comes from the allocator's actual free blocks.
///
/// A request's size and alignment do not determine its occupied size:
/// the chosen address determines padding, and a split can return that
/// padding to the free lists. A worst-case search size therefore cannot
/// stand in for the bytes held by live allocations.
///
/// Talc's counters are updated when free blocks are registered and
/// deregistered, including splits and coalesces. Reading those counters
/// is constant time and needs neither a heap walk nor knowledge of
/// private block headers. Permanent heap metadata is unavailable too.
///
/// [`GlobalAlloc`] callers still supply their original layout on free;
/// only the allocator interprets it. The kernel maintains no duplicate
/// allocation charge that could disagree with the allocator's state.
struct KernelHeapState {
    allocator: KernelHeap,
    counters: HeapCounters,
    /// Every `(start, end)` direct-map range claimed by `allocator` (initial
    /// boot regions + every `lend_chunk` growth block), recorded without
    /// allocating so snapshot enumeration can include the entire kernel heap.
    regions: ArrayVec<(usize, usize), MAX_KERNEL_HEAP_REGIONS>,
}

/// The heap and its counters share the same IRQ-safe lock.
///
/// A stats read cannot catch a total that belongs to a different
/// allocation than the free space beside it. The allocator owns the
/// counters; this adapter exposes the quantities the kernel needs.
///
/// `total_bytes` counts claimed heap memory. `allocated_bytes` counts
/// all bytes unavailable to a caller, including live allocations,
/// their alignment and headers, and the allocator's permanent metadata.
/// Requested payload bytes are tracked separately by `HeapCounters`.
impl KernelHeapState {
    const fn new() -> Self {
        Self {
            allocator: Talc::new(Manual),
            counters: HeapCounters::new(),
            regions: ArrayVec::new_const(),
        }
    }

    /// Every byte the allocator incorporated into its claimed heaps.
    /// Alignment slack excluded by `claim` is not advertised as usable
    /// heap memory.
    fn total_bytes(&self) -> usize {
        self.allocator.counters().claimed_bytes
    }

    /// Claimed memory unavailable for another allocation, including
    /// the allocator's own metadata.
    fn allocated_bytes(&self) -> usize {
        self.total_bytes() - self.free_bytes()
    }

    /// Heap not currently held by an allocation or allocator metadata.
    fn free_bytes(&self) -> usize {
        self.allocator.counters().available_bytes
    }

    /// Everything a stats caller wants, from one critical section.
    fn stats(&self) -> HeapStats {
        let counters = &self.counters;
        HeapStats {
            total_bytes: self.total_bytes(),
            allocated_bytes: self.allocated_bytes(),
            requested_live_bytes: counters.requested_live_bytes,
            allocation_count: counters.allocation_count,
            deallocation_count: counters.deallocation_count,
            reallocation_count: counters.reallocation_count,
            total_allocation_bytes: counters.total_allocation_bytes,
            total_deallocation_bytes: counters.total_deallocation_bytes,
            total_reallocation_bytes: counters.total_reallocation_bytes,
            size_class_allocation_count: counters.size_class_allocation_count,
            size_class_deallocation_count: counters.size_class_deallocation_count,
            size_class_reallocation_count: counters.size_class_reallocation_count,
            size_class_allocation_bytes: counters.size_class_allocation_bytes,
            size_class_deallocation_bytes: counters.size_class_deallocation_bytes,
            size_class_reallocation_bytes: counters.size_class_reallocation_bytes,
        }
    }

    /// Gives the heap `start..end`.
    ///
    /// # Safety
    ///
    /// The range must be memory nothing else owns, and it must outlive
    /// the heap — which, this being the kernel's global allocator,
    /// means for as long as the kernel runs.
    unsafe fn insert(&mut self, start: usize, end: usize) {
        let len = end
            .checked_sub(start)
            .expect("kernel heap region ends before it starts");
        let start = ptr::NonNull::new(start as *mut u8)
            .expect("kernel heap region starts at the null address");
        // Safety: the caller gave us the region outright, and it
        // outlives the kernel.
        unsafe { self.allocator.claim(start.as_ptr(), len) }.unwrap_or_else(|| {
            panic!("kernel heap region of {len} bytes is too small to establish allocator metadata")
        });
        self.record_region(start.as_ptr() as usize, end);
    }

    /// Coalesces adjacent growth chunks while keeping disjoint regions in
    /// insertion order so fragmented growth does not waste slots in the
    /// fixed-capacity snapshot table.
    fn record_region(&mut self, start: usize, end: usize) {
        let mut merged_start = start;
        let mut merged_end = end;
        let mut target = None;
        let mut index = 0;
        while index < self.regions.len() {
            let (region_start, region_end) = self.regions[index];
            if region_end == merged_start || merged_end == region_start {
                merged_start = merged_start.min(region_start);
                merged_end = merged_end.max(region_end);
                if target.is_none() {
                    target = Some(index);
                    index += 1;
                } else {
                    self.regions.remove(index);
                }
            } else {
                index += 1;
            }
        }
        if let Some(slot) = target {
            self.regions[slot] = (merged_start, merged_end);
        } else {
            assert!(
                !self.regions.is_full(),
                "kernel heap claimed more than {MAX_KERNEL_HEAP_REGIONS} disjoint regions"
            );
            self.regions.push((merged_start, merged_end));
        }
    }

    /// Smallest power-of-two buddy block guaranteed to serve `layout` (plus
    /// initial allocator metadata if the heap has not claimed its first region).
    fn min_growth_bytes(&self, layout: Layout) -> Option<usize> {
        let metadata = if self.allocator.is_metadata_established() {
            0
        } else {
            talc::min_first_heap_layout::<DefaultBinning>().size()
        };
        let chunk = layout
            .size()
            .checked_add(size_of::<usize>())?
            .checked_next_multiple_of(CHUNK_UNIT)?;
        let align_pad = layout.align().saturating_sub(CHUNK_UNIT);
        chunk
            .checked_add(align_pad)?
            .checked_add(CHUNK_UNIT * 2)?
            .checked_add(metadata)?
            .checked_next_power_of_two()
            .map(|bytes| bytes.max(helios_hal::pmm::PhysFrame::SIZE))
    }

    fn growth_bytes(&self, layout: Layout) -> Option<usize> {
        self.min_growth_bytes(layout)
            .map(|bytes| bytes.max(memory::KERNEL_HEAP_GROWTH_CHUNK_BYTES))
    }

    /// Serves `layout` out of the heap, or answers null.
    fn allocate(&mut self, layout: Layout) -> *mut u8 {
        assert_ne!(layout.size(), 0, "kernel heap allocation has zero size");
        // SAFETY: `layout` has non-zero size (asserted above) and `self` holds
        // exclusive mutable access to `self.allocator`.
        unsafe { self.allocator.try_allocate(layout) }.map_or(ptr::null_mut(), ptr::NonNull::as_ptr)
    }

    /// Returns one allocation to the heap.
    ///
    /// # Safety
    ///
    /// `ptr` must be an allocation this heap served under `layout`.
    unsafe fn deallocate(&mut self, ptr: ptr::NonNull<u8>, layout: Layout) {
        // Safety: the caller's promise is exactly `deallocate`'s, and
        // `layout` is the layout the block was allocated with.
        unsafe { self.allocator.deallocate(ptr.as_ptr(), layout) };
    }
}

struct KernelAllocator {
    /// The kernel heap, behind the mask every allocator in this kernel
    /// takes: an interrupt handler allocates and frees, so a plain spin
    /// lock here deadlocks the processor that was interrupted holding
    /// it, and then every other processor behind it (#206). See
    /// [`memory::IrqSafeMutex`] for the contract.
    heap: IrqSafeMutex<KernelHeapState>,
    /// Every usable byte the boot memory map described, and the free
    /// kernel heap a user grow may not dip into. Both are fixed by
    /// [`memory::BootMemoryPlan`] at boot and never move afterwards:
    /// the heap's own size is demand-driven, so a reserve defined
    /// against it would be a floor that moved with the thing it is
    /// supposed to hold down.
    machine_usable_bytes: AtomicUsize,
    kernel_reserve_bytes: AtomicUsize,
    /// Allocations still to serve before another reserve top-up is
    /// attempted; see [`Self::alloc_growing`].
    top_up_backoff: AtomicUsize,
}

impl KernelAllocator {
    const fn empty() -> Self {
        Self {
            heap: IrqSafeMutex::new(KernelHeapState::new()),
            machine_usable_bytes: AtomicUsize::new(0),
            kernel_reserve_bytes: AtomicUsize::new(0),
            top_up_backoff: AtomicUsize::new(0),
        }
    }

    /// Gives the heap `start..end`.
    ///
    /// # Safety
    ///
    /// The range must be memory nothing else owns and it must outlive
    /// the kernel; see [`KernelHeapState::insert`].
    unsafe fn add_to_heap(&self, start: usize, end: usize) {
        self.heap.with(|heap| {
            // SAFETY: forwarded from the caller's `add_to_heap` contract.
            unsafe {
                heap.insert(start, end);
            }
        });
    }

    /// Returns one allocation to the heap and answers the remaining free bytes.
    ///
    /// # Safety
    ///
    /// `ptr` must be an allocation this heap served under `layout`,
    /// which is what every [`GlobalAlloc`] caller already promises.
    ///
    /// `record` charges the operation to the counters inside the
    /// critical section the free already holds. A `dealloc` records a
    /// deallocation; a `realloc`, whose free is the second half of one
    /// operation, records the reallocation here and nothing at its
    /// allocation.
    unsafe fn free(
        &self,
        ptr: *mut u8,
        layout: Layout,
        record: impl FnOnce(&mut HeapCounters),
    ) -> usize {
        let ptr = ptr::NonNull::new(ptr).expect("the global allocator was handed a null pointer");
        self.heap.with(|heap| {
            // SAFETY: forwarded from the caller's `free` contract (`ptr` was
            // allocated from this heap under `layout`).
            unsafe { heap.deallocate(ptr, layout) };
            record(&mut heap.counters);
            heap.free_bytes()
        })
    }

    /// Records what the boot memory map came to and what the kernel
    /// keeps out of it.
    fn install_plan(&self, plan: memory::BootMemoryPlan) {
        self.machine_usable_bytes
            .store(plan.usable_bytes, Ordering::Release);
        self.kernel_reserve_bytes
            .store(plan.kernel_reserve_bytes, Ordering::Release);
    }

    fn reserve_bytes(&self) -> usize {
        self.kernel_reserve_bytes.load(Ordering::Acquire)
    }

    fn machine_bytes(&self) -> usize {
        self.machine_usable_bytes.load(Ordering::Acquire)
    }

    /// One allocation attempt, plus the free space the heap was left
    /// with.
    ///
    /// The two are read under the same lock the allocation took, so the
    /// growth decision below is made against the state the allocation
    /// actually produced rather than a racing re-read.
    fn try_alloc(
        &self,
        layout: Layout,
        record: impl Fn(&mut HeapCounters) + Copy,
    ) -> (*mut u8, usize) {
        self.heap.with(|heap| {
            let ptr = heap.allocate(layout);
            if !ptr.is_null() {
                record(&mut heap.counters);
            }
            (ptr, heap.free_bytes())
        })
    }

    /// Serves `layout`, taking more memory out of the user pool when
    /// the heap cannot serve it or would be left under its reserve.
    ///
    /// The kernel heap owns only its boot share until this runs: see
    /// [`memory::policy`] for why the machine's memory starts in the
    /// user pool and comes here on demand, and why it never goes back.
    ///
    /// Two things ask for memory here, and they are not the same
    /// request. A failed allocation must be retried after a lend or the
    /// kernel dies, so it is never throttled and accepts any buddy block
    /// large enough to satisfy `layout` (preferring
    /// [`memory::KERNEL_HEAP_GROWTH_CHUNK_BYTES`] when unfragmented).
    /// Topping the heap back up to its reserve is housekeeping: it asks
    /// for chunks down to [`memory::USER_POOL_MIN_REGION_BYTES`] while
    /// the region table has headroom, and backs off when the pool has
    /// nothing to give.
    fn alloc_growing(&self, layout: Layout, record: impl Fn(&mut HeapCounters) + Copy) -> *mut u8 {
        self.alloc_growing_with(layout, record, memory::lend_user_memory_to_kernel_heap_in)
    }

    fn alloc_growing_with(
        &self,
        layout: Layout,
        record: impl Fn(&mut HeapCounters) + Copy,
        lend: impl FnMut(usize, usize) -> Option<(usize, usize)>,
    ) -> *mut u8 {
        let (ptr, free) = self.try_alloc(layout, record);
        if !ptr.is_null() {
            if free < self.reserve_bytes() && self.top_up_is_due() {
                self.top_up_with(layout, lend);
            }
            return ptr;
        }
        self.grow_for_miss_with(layout, record, lend)
    }

    /// Grows the heap to satisfy a missed allocation of `layout`, claiming
    /// the lent block and serving `layout` inside the same heap lock so no
    /// concurrent processor can steal the new block before this miss retries.
    fn grow_for_miss_with(
        &self,
        layout: Layout,
        record: impl Fn(&mut HeapCounters) + Copy,
        mut lend: impl FnMut(usize, usize) -> Option<(usize, usize)>,
    ) -> *mut u8 {
        let Some((min_bytes, preferred_bytes)) = self.heap.with(|heap| {
            let min_bytes = heap.min_growth_bytes(layout)?;
            let preferred = min_bytes.max(memory::KERNEL_HEAP_GROWTH_CHUNK_BYTES);
            Some((min_bytes, preferred))
        }) else {
            return ptr::null_mut();
        };

        match lend(min_bytes, preferred_bytes) {
            Some((start, end)) => {
                self.top_up_backoff.store(0, Ordering::Relaxed);
                self.heap.with(|heap| {
                    // SAFETY: `lend` hands over an unaliased block from the
                    // `'static` user pool for good, so it outlives the kernel
                    // and nothing else owns it.
                    unsafe {
                        heap.insert(start, end);
                    }
                    let allocated = heap.allocate(layout);
                    if !allocated.is_null() {
                        record(&mut heap.counters);
                    }
                    allocated
                })
            }
            None => {
                self.top_up_backoff
                    .store(KERNEL_HEAP_TOP_UP_BACKOFF, Ordering::Relaxed);
                // Another processor may have lent or freed memory while this
                // miss was trying to grow.
                self.try_alloc(layout, record).0
            }
        }
    }

    /// Housekeeping reserve top-up: takes the largest available chunk down
    /// to [`memory::USER_POOL_MIN_REGION_BYTES`] while the region table has
    /// headroom, leaving the upper half of [`MAX_KERNEL_HEAP_REGIONS`]
    /// reserved for actual allocation misses.
    fn top_up_with(
        &self,
        layout: Layout,
        mut lend: impl FnMut(usize, usize) -> Option<(usize, usize)>,
    ) {
        let Some((min_bytes, preferred_bytes)) = self.heap.with(|heap| {
            if heap.regions.len() >= MAX_KERNEL_HEAP_REGIONS / 2 {
                return None;
            }
            let preferred = heap.growth_bytes(layout)?;
            let min_bytes = memory::USER_POOL_MIN_REGION_BYTES.min(preferred);
            Some((min_bytes, preferred))
        }) else {
            return;
        };

        match lend(min_bytes, preferred_bytes) {
            Some((start, end)) => {
                // SAFETY: `lend` hands over an unaliased block from the
                // `'static` user pool for good, so it outlives the kernel and
                // nothing else owns it.
                unsafe {
                    self.add_to_heap(start, end);
                }
                self.top_up_backoff.store(0, Ordering::Relaxed);
            }
            None => self
                .top_up_backoff
                .store(KERNEL_HEAP_TOP_UP_BACKOFF, Ordering::Relaxed),
        }
    }

    /// In-place shrink/grow reallocation with fallback to allocate + copy +
    /// free, injected with `lend` so tests can exercise growth without
    /// mutating the global user pool.
    ///
    /// # Safety
    ///
    /// Same as [`GlobalAlloc::realloc`].
    unsafe fn realloc_with(
        &self,
        ptr: *mut u8,
        layout: Layout,
        new_size: usize,
        mut lend: impl FnMut(usize, usize) -> Option<(usize, usize)>,
    ) -> *mut u8 {
        let old_size = layout.size();
        if new_size <= old_size {
            self.heap.with(|heap| {
                if new_size < old_size {
                    // SAFETY: forwarded from `GlobalAlloc::realloc`; `ptr` was
                    // allocated by this heap with `layout`, and
                    // `0 < new_size < old_size`.
                    unsafe { heap.allocator.shrink(ptr, layout, new_size) };
                }
                heap.counters.record_realloc(old_size, new_size);
            });
            return ptr;
        }

        // SAFETY: `GlobalAlloc::realloc` requires `new_size` to be non-zero
        // and rounded up to `layout.align()` not to exceed `isize::MAX`.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };

        enum GrowAttempt {
            InPlace { free: usize },
            Moved { new_ptr: *mut u8 },
            NeedsGrowth,
        }

        let attempt = self.heap.with(|heap| {
            // SAFETY: forwarded from `GlobalAlloc::realloc`; `ptr` was
            // allocated by this heap with `layout`, and `new_size > old_size`.
            if unsafe { heap.allocator.try_grow_in_place(ptr, layout, new_size) } {
                heap.counters.record_realloc(old_size, new_size);
                return GrowAttempt::InPlace {
                    free: heap.free_bytes(),
                };
            }
            let new_ptr = heap.allocate(new_layout);
            if !new_ptr.is_null() {
                GrowAttempt::Moved { new_ptr }
            } else {
                GrowAttempt::NeedsGrowth
            }
        });

        let new_ptr = match attempt {
            GrowAttempt::InPlace { free } => {
                if free < self.reserve_bytes() && self.top_up_is_due() {
                    self.top_up_with(new_layout, lend);
                }
                return ptr;
            }
            GrowAttempt::Moved { new_ptr } => new_ptr,
            GrowAttempt::NeedsGrowth => {
                let new_ptr = self.grow_for_miss_with(new_layout, |_| {}, &mut lend);
                if new_ptr.is_null() {
                    return ptr::null_mut();
                }
                new_ptr
            }
        };

        // SAFETY: `ptr` and `new_ptr` are distinct live allocations of at least
        // `old_size` and `new_size` bytes respectively, and `old_size < new_size`,
        // so `old_size` bytes are valid to copy without overlap.
        unsafe {
            ptr::copy_nonoverlapping(ptr, new_ptr, old_size);
        }
        // SAFETY: forwarded from `GlobalAlloc::realloc`; `ptr` was allocated by
        // this allocator with `layout` and is no longer used after the copy.
        let free = unsafe {
            self.free(ptr, layout, |counters| {
                counters.record_realloc(old_size, new_size);
            })
        };
        if free < self.reserve_bytes() && self.top_up_is_due() {
            self.top_up_with(new_layout, lend);
        }
        new_ptr
    }

    /// Whether a reserve top-up should be attempted, counting down the
    /// backoff a failed one left behind.
    ///
    /// Relaxed and racy on purpose: this decides how often to retry
    /// housekeeping, and two processors landing on the same count costs
    /// one extra attempt.
    fn top_up_is_due(&self) -> bool {
        let remaining = self.top_up_backoff.load(Ordering::Relaxed);
        if remaining == 0 {
            return true;
        }
        self.top_up_backoff.store(remaining - 1, Ordering::Relaxed);
        false
    }

    fn stats(&self) -> HeapStats {
        self.heap.with(|heap| heap.stats())
    }

    fn claimed_regions(&self) -> ArrayVec<(usize, usize), MAX_KERNEL_HEAP_REGIONS> {
        self.heap.with(|heap| heap.regions.clone())
    }

    fn set_size_class_metrics_enabled(&self, enabled: bool) {
        self.heap
            .with(|heap| heap.counters.size_class_metrics_enabled = enabled);
    }
}

// SAFETY: `KernelAllocator` serialises all heap mutations through
// `IrqSafeMutex`, upholds `GlobalAlloc` alignment/size requirements via
// `talc::Talc`, and never unwinds or frees foreign pointers.
unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let size = layout.size();
        self.alloc_growing(layout, |counters| counters.record_alloc(size))
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let size = layout.size();
        let ptr = self.alloc_growing(layout, |counters| counters.record_alloc(size));
        if !ptr.is_null() {
            // SAFETY: `ptr` is non-null, properly aligned, and points to a
            // newly allocated, exclusively owned block of at least `size` bytes.
            unsafe {
                ptr::write_bytes(ptr, 0, size);
            }
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let size = layout.size();
        // SAFETY: forwarded from `GlobalAlloc::dealloc`; `ptr` was allocated by
        // this allocator with `layout`.
        unsafe { self.free(ptr, layout, |counters| counters.record_dealloc(size)) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded from `GlobalAlloc::realloc`.
        unsafe {
            self.realloc_with(
                ptr,
                layout,
                new_size,
                memory::lend_user_memory_to_kernel_heap_in,
            )
        }
    }
}

/// The kernel heap's own accounting, kept in the state the heap lock
/// already protects.
///
/// These words are written on every allocation and every free from
/// every processor. As atomics beside the lock they were three
/// read-modify-writes on lines no processor owns for long, bouncing
/// between cores on top of the lock the allocation had just taken.
/// Inside the locked state they are plain fields on lines the lock
/// holder owns exclusively, and a stats read gets them from the same
/// critical section that reads the allocator's own counters, so a
/// total can no longer belong to a different allocation than the free
/// space beside it.
struct HeapCounters {
    requested_live_bytes: usize,
    allocation_count: u64,
    deallocation_count: u64,
    reallocation_count: u64,
    total_allocation_bytes: u64,
    total_deallocation_bytes: u64,
    total_reallocation_bytes: u64,
    /// Off by default: the per-class arrays are diagnosis, and the
    /// branch keeps them off the hot path when nothing is asking.
    size_class_metrics_enabled: bool,
    size_class_allocation_count: [u64; HEAP_SIZE_CLASS_COUNT],
    size_class_deallocation_count: [u64; HEAP_SIZE_CLASS_COUNT],
    size_class_reallocation_count: [u64; HEAP_SIZE_CLASS_COUNT],
    size_class_allocation_bytes: [u64; HEAP_SIZE_CLASS_COUNT],
    size_class_deallocation_bytes: [u64; HEAP_SIZE_CLASS_COUNT],
    size_class_reallocation_bytes: [u64; HEAP_SIZE_CLASS_COUNT],
}

impl HeapCounters {
    const fn new() -> Self {
        Self {
            requested_live_bytes: 0,
            allocation_count: 0,
            deallocation_count: 0,
            reallocation_count: 0,
            total_allocation_bytes: 0,
            total_deallocation_bytes: 0,
            total_reallocation_bytes: 0,
            size_class_metrics_enabled: false,
            size_class_allocation_count: [0; HEAP_SIZE_CLASS_COUNT],
            size_class_deallocation_count: [0; HEAP_SIZE_CLASS_COUNT],
            size_class_reallocation_count: [0; HEAP_SIZE_CLASS_COUNT],
            size_class_allocation_bytes: [0; HEAP_SIZE_CLASS_COUNT],
            size_class_deallocation_bytes: [0; HEAP_SIZE_CLASS_COUNT],
            size_class_reallocation_bytes: [0; HEAP_SIZE_CLASS_COUNT],
        }
    }

    fn record_alloc(&mut self, size: usize) {
        let size_u64 = usize_to_u64(size, "kernel allocation size");
        self.allocation_count += 1;
        self.requested_live_bytes += size;
        self.total_allocation_bytes += size_u64;
        if self.size_class_metrics_enabled {
            let class = heap_size_class(size);
            self.size_class_allocation_count[class] += 1;
            self.size_class_allocation_bytes[class] += size_u64;
        }
    }

    fn record_dealloc(&mut self, size: usize) {
        let size_u64 = usize_to_u64(size, "kernel deallocation size");
        self.deallocation_count += 1;
        self.requested_live_bytes -= size;
        self.total_deallocation_bytes += size_u64;
        if self.size_class_metrics_enabled {
            let class = heap_size_class(size);
            self.size_class_deallocation_count[class] += 1;
            self.size_class_deallocation_bytes[class] += size_u64;
        }
    }

    fn record_realloc(&mut self, old_size: usize, new_size: usize) {
        let new_size_u64 = usize_to_u64(new_size, "kernel reallocation size");
        self.reallocation_count += 1;
        if new_size >= old_size {
            self.requested_live_bytes += new_size - old_size;
        } else {
            self.requested_live_bytes -= old_size - new_size;
        }
        self.total_reallocation_bytes += new_size_u64;
        if self.size_class_metrics_enabled {
            let class = heap_size_class(new_size);
            self.size_class_reallocation_count[class] += 1;
            self.size_class_reallocation_bytes[class] += new_size_u64;
        }
    }
}

fn heap_size_class(size: usize) -> usize {
    match size {
        0..=8 => 0,
        9..=16 => 1,
        17..=32 => 2,
        33..=64 => 3,
        65..=128 => 4,
        129..=256 => 5,
        257..=512 => 6,
        513..=1024 => 7,
        1025..=4096 => 8,
        4097..=16_384 => 9,
        16_385..=65_536 => 10,
        _ => 11,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelRunStats {
    pub timer_fired_count: usize,
    pub executor_local_runnable_count: usize,
    pub executor_global_runnable_count: usize,
    pub executor_local_empty_pop_count: usize,
    pub executor_global_empty_pop_count: usize,
}

impl KernelRunStats {
    pub const fn executor_runnable_count(self) -> usize {
        self.executor_local_runnable_count + self.executor_global_runnable_count
    }

    pub const fn progress_count(self) -> usize {
        self.timer_fired_count + self.executor_runnable_count()
    }
}

/// The most usable regions a boot memory map may describe.
///
/// The map is walked twice — once to total it, once to divide it — and
/// the kernel cannot allocate a copy of it before the heap it is about
/// to build exists, so the copy lives on the stack. Limine publishes
/// around a dozen usable segments on the machines helios targets and
/// the riscv device tree fewer, so this is two kilobytes of boot stack
/// against a map an order of magnitude larger than any we have seen; a
/// map that still overruns it is a machine the kernel has not been told
/// about, and it says so rather than silently dropping the memory.
const MAX_BOOT_MEMORY_REGIONS: usize = 128;

/// Kernel allocations to serve before retrying a reserve top-up the
/// user pool has already refused once.
const KERNEL_HEAP_TOP_UP_BACKOFF: usize = 1024;

/// Owned static-dispatch handle derived from [`Kernel::hibernate_handle`] so a
/// BSP-pinned detached task can freeze the machine and capture a hibernate
/// snapshot without borrowing the [`Kernel`] owned by the BSP run loop.
#[derive(Clone)]
pub struct HibernateHandle<CpuImpl: Cpu + Clone, WatchdogImpl: Watchdog + Clone> {
    freeze: exec::FreezeHandle,
    timer: Timer<CpuImpl>,
    watchdog: WatchdogImpl,
    topology: ProcessorTopology,
    dma_model: DmaModel,
    devices: DeviceInventory,
    boot_memory: Option<helios_hal::boot::BootMemoryMetadata>,
}

impl<CpuImpl: Cpu + Clone, WatchdogImpl: Watchdog + Clone> HibernateHandle<CpuImpl, WatchdogImpl> {
    pub fn topology(&self) -> ProcessorTopology {
        self.topology
    }

    pub fn dma_model(&self) -> DmaModel {
        self.dma_model
    }

    pub fn devices(&self) -> DeviceInventory {
        self.devices
    }

    pub fn boot_memory(&self) -> Option<&helios_hal::boot::BootMemoryMetadata> {
        self.boot_memory.as_ref()
    }

    pub async fn freeze_for_hibernate(
        &self,
        arrival_deadline: Duration,
        interrupt_guests: impl FnOnce(),
    ) -> Result<FrozenMachine<CpuImpl, WatchdogImpl>, FreezeError> {
        self.freeze
            .freeze_for_hibernate(
                &self.timer,
                self.watchdog.clone(),
                arrival_deadline,
                interrupt_guests,
            )
            .await
    }
}

pub struct Kernel<
    CpuImpl: Cpu + Clone,
    WatchdogImpl: Watchdog + Clone = NoWatchdog,
    MeasuredBootImpl: MeasuredBoot = NoMeasuredBoot,
> {
    cpu: CpuImpl,
    executor: Executor,
    timer: Timer<CpuImpl>,
    watchdog: WatchdogImpl,
    /// This processor's watchdog pet while it is online and the
    /// watchdog is enabled; its lifecycle step spawns and cancels it.
    watchdog_pet: core::cell::RefCell<Option<LocalJoinHandle<()>>>,
    /// The platform's measured-boot device, on the bootstrap processor
    /// until bring-up settles the compiler-signing key with it
    /// ([`Self::take_measured_boot`]); empty on every other processor
    /// and afterwards. The lock is taken once, by the one bring-up call
    /// on the bootstrap processor, and no interrupt handler reaches it.
    measured_boot: spin::Mutex<Option<MeasuredBootImpl>>,
    topology: ProcessorTopology,
    dma_model: DmaModel,
    devices: DeviceInventory,
    boot_memory: Option<helios_hal::boot::BootMemoryMetadata>,
    logger_up_ticks: Option<u64>,
    native_spaces:
        NativeSpaceRegistry<<CpuImpl::Native as helios_hal::native::NativeExecution>::Space>,
}

impl<CpuImpl: Cpu + Clone, WatchdogImpl: Watchdog + Clone, MeasuredBootImpl: MeasuredBoot>
    Kernel<CpuImpl, WatchdogImpl, MeasuredBootImpl>
{
    /// Hands the measured-boot device to the bring-up step that settles
    /// the compiler-signing key; every later call answers `None`.
    pub(crate) fn take_measured_boot(&self) -> Option<MeasuredBootImpl> {
        self.measured_boot.lock().take()
    }

    pub fn spawner(&self) -> Spawner<CpuImpl> {
        self.executor.spawner(self.cpu.clone())
    }

    /// The shared executor group this processor belongs to.
    pub fn executor_group(&self) -> ExecutorGroup {
        self.executor.group()
    }

    pub fn timer(&self) -> Timer<CpuImpl> {
        self.timer.clone()
    }

    pub fn topology(&self) -> ProcessorTopology {
        self.topology
    }

    pub fn dma_model(&self) -> DmaModel {
        self.dma_model
    }

    pub fn devices(&self) -> DeviceInventory {
        self.devices
    }

    /// Raw CPU tick counter sampled on the bootstrap processor immediately
    /// after `log::init_logger` installed the kernel console subscriber.
    /// `None` on secondary processors.
    pub fn logger_up_ticks(&self) -> Option<u64> {
        self.logger_up_ticks
    }

    pub fn boot_memory(&self) -> Option<&helios_hal::boot::BootMemoryMetadata> {
        self.boot_memory.as_ref()
    }

    pub fn native_spaces(
        &self,
    ) -> NativeSpaceRegistry<<CpuImpl::Native as helios_hal::native::NativeExecution>::Space> {
        self.native_spaces.clone()
    }

    pub fn spawn<Fut>(&self, future: Fut) -> JoinHandle<Fut::Output>
    where
        Fut: core::future::Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        self.spawner().spawn(future)
    }

    pub fn spawn_detached<Fut>(&self, future: Fut)
    where
        Fut: core::future::Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        self.spawner().spawn_detached(future);
    }

    pub fn spawn_local<Fut>(&self, future: Fut) -> LocalJoinHandle<Fut::Output>
    where
        Fut: core::future::Future + 'static,
        Fut::Output: 'static,
    {
        self.spawner().spawn_local(future)
    }

    pub fn spawn_local_detached<Fut>(&self, future: Fut)
    where
        Fut: core::future::Future + 'static,
        Fut::Output: 'static,
    {
        self.spawner().spawn_local_detached(future);
    }

    pub fn sleep_until(&self, deadline: Instant) -> Sleep<CpuImpl> {
        self.timer.sleep_until(deadline)
    }

    pub fn sleep_for(&self, duration: Duration) -> Sleep<CpuImpl> {
        self.timer.sleep_for(duration)
    }

    /// Holds every online processor still at a scheduler boundary, from
    /// this one, until the returned [`FrozenMachine`] is dropped. An
    /// offline or online in flight finishes first, and none runs until
    /// the thaw.
    ///
    /// `arrival_deadline` is how long the caller lets the other
    /// processors take to reach a boundary: its policy for a host that
    /// may deschedule a processor, and for a task that does not yield.
    /// `interrupt_guests` asks the runtime that runs guests to interrupt
    /// each one that is running now (`GuestInterrupts::interrupt_running`),
    /// so a processor inside wasm reaches a boundary at its next check
    /// and not at the end of its slice. The concurrency contract, and
    /// what the caller may do while the machine is held, are in
    /// `exec::freeze`. The answer pets this kernel's hardware watchdog on
    /// request, which a hold longer than the watchdog's timeout needs.
    pub async fn freeze(
        &self,
        arrival_deadline: Duration,
        interrupt_guests: impl FnOnce(),
    ) -> Result<FrozenMachine<CpuImpl, WatchdogImpl>, FreezeError> {
        self.executor
            .freeze(
                &self.timer,
                self.watchdog.clone(),
                arrival_deadline,
                interrupt_guests,
            )
            .await
    }

    /// Freezes the machine for hibernation: stops every online secondary
    /// through [`Cpu::stop_current`] so its architectural context is saved in
    /// RAM before snapshotting, and restarts every stopped secondary through
    /// [`Cpu::restart_processor`] when the returned [`FrozenMachine`] thaws.
    pub async fn freeze_for_hibernate(
        &self,
        arrival_deadline: Duration,
        interrupt_guests: impl FnOnce(),
    ) -> Result<FrozenMachine<CpuImpl, WatchdogImpl>, FreezeError> {
        self.executor
            .freeze_for_hibernate(
                &self.timer,
                self.watchdog.clone(),
                arrival_deadline,
                interrupt_guests,
            )
            .await
    }

    /// Creates an owned [`HibernateHandle`] for a BSP-pinned hibernate service
    /// task spawned with [`Self::spawn_local_detached`].
    pub fn hibernate_handle(&self) -> HibernateHandle<CpuImpl, WatchdogImpl> {
        HibernateHandle {
            freeze: self.executor.freeze_handle(),
            timer: self.timer.clone(),
            watchdog: self.watchdog.clone(),
            topology: self.topology,
            dma_model: self.dma_model,
            devices: self.devices,
            boot_memory: self.boot_memory.clone(),
        }
    }

    pub fn run_until_stalled(&self) -> usize {
        self.run_until_stalled_with_stats().progress_count()
    }

    pub fn run_until_stalled_with_stats(&self) -> KernelRunStats {
        self.run_until_stalled_with_steps(&())
    }

    /// [`Self::run_until_stalled_with_stats`] for a run loop whose layer
    /// owns per-processor state of its own: `steps` goes down first and
    /// comes up last when this processor goes offline and back
    /// (`exec::lifecycle`).
    pub(crate) fn run_until_stalled_with_steps<Steps: exec::ProcessorStep>(
        &self,
        steps: &Steps,
    ) -> KernelRunStats {
        // Every run loop comes through here between tasks, holding
        // nothing, which is where a processor asked to go offline tears
        // itself down and stops.
        self.service_lifecycle(steps);
        let mut progress = 0;
        let mut stats = KernelRunStats::default();

        loop {
            let executor_stats = self.executor.run_until_stalled_with_stats(&self.timer);
            let fired = executor_stats.timer_fired_count();
            let ran = executor_stats.runnable_count();

            stats.timer_fired_count += fired;
            stats.executor_local_runnable_count += executor_stats.local_runnable_count();
            stats.executor_global_runnable_count += executor_stats.global_runnable_count();
            stats.executor_local_empty_pop_count += executor_stats.local_empty_pop_count();
            stats.executor_global_empty_pop_count += executor_stats.global_empty_pop_count();

            if fired == 0 && ran == 0 {
                return stats;
            }

            progress += fired + ran;
            if ran == exec::READY_BATCH_TASKS || progress >= exec::READY_BATCH_TASKS {
                return stats;
            }
        }
    }

    /// Parks this processor until a task or a timer deadline is ready,
    /// spending the adaptive idle-poll window on the ready queues
    /// first. The outcome says whether the wake arrived during the
    /// poll or after the park, for the host-side profile.
    pub fn park_until_work(&self) -> IdleOutcome {
        self.park_until_work_with_poller(&NoIdlePoller)
    }

    /// [`Self::park_until_work`] with a local device completion poller.
    pub fn park_until_work_with_poller<Poller: IdlePoller>(&self, poller: &Poller) -> IdleOutcome {
        self.executor
            .park_until_work_with_poller(&self.timer, || false, poller)
    }

    pub fn run(&self) -> ! {
        self.run_with_steps(&())
    }

    /// [`Self::run`] for a run loop whose layer owns per-processor state
    /// of its own, as [`Self::run_until_stalled_with_steps`] describes.
    pub(crate) fn run_with_steps<Steps: exec::ProcessorStep>(&self, steps: &Steps) -> ! {
        self.run_with_steps_and_poller(steps, &NoIdlePoller)
    }

    /// [`Self::run_with_steps`] with a local device completion poller.
    pub(crate) fn run_with_steps_and_poller<Steps: exec::ProcessorStep, Poller: IdlePoller>(
        &self,
        steps: &Steps,
        poller: &Poller,
    ) -> ! {
        loop {
            if self.run_until_stalled_with_steps(steps).progress_count() == 0 {
                self.park_until_work_with_poller(poller);
            }
        }
    }

    pub fn run_local_future<Fut>(&self, future: Fut) -> Fut::Output
    where
        Fut: Future + 'static,
        Fut::Output: 'static,
    {
        self.run_local_future_with_poller(future, &NoIdlePoller)
    }

    /// [`Self::run_local_future`] with a local device completion poller.
    pub fn run_local_future_with_poller<Fut, Poller>(
        &self,
        future: Fut,
        poller: &Poller,
    ) -> Fut::Output
    where
        Fut: Future + 'static,
        Fut::Output: 'static,
        Poller: IdlePoller,
    {
        let parker = Arc::new(LocalFutureParker::new(self.cpu.clone()));
        let waker = Waker::from(parker.clone());
        let mut context = Context::from_waker(&waker);
        let mut task = core::pin::pin!(self.spawn_local(future));

        loop {
            // The root future is polled outside the ready queues, so it
            // has a scheduler boundary of its own.
            self.executor.freeze_checkpoint(&self.cpu);
            parker.clear();
            match task.as_mut().poll(&mut context) {
                Poll::Ready(output) => return output,
                Poll::Pending => {
                    if self.run_until_stalled() == 0 {
                        // The same idle policy as every other processor:
                        // this loop is the bootstrap processor's run loop
                        // for as long as the root future runs, and a
                        // processor that halts without publishing
                        // `Parked` is one whose cross-processor wakes
                        // arrive on the next scheduler tick.
                        self.executor.park_until_work_with_poller(
                            &self.timer,
                            || parker.is_notified(),
                            poller,
                        );
                    }
                }
            }
        }
    }

    /// Spawns this processor's watchdog pet when the watchdog is
    /// enabled: a silent local task that sleeps for the check interval,
    /// samples the progress counter, and pets the watchdog whenever
    /// progress advanced since the previous sample.
    fn spawn_watchdog_pet(&self) -> Option<LocalJoinHandle<()>> {
        if !self.watchdog.is_enabled() {
            return None;
        }

        let timeout = self.watchdog.timeout();
        assert!(
            timeout > Duration::ZERO,
            "enabled watchdog reported a zero timeout"
        );
        let interval = timeout
            .checked_div(WATCHDOG_CHECK_DIVISOR)
            .unwrap_or_else(|| panic!("watchdog timeout {timeout:?} is too short"));
        assert!(
            interval > Duration::ZERO,
            "watchdog check interval computed as zero for timeout {timeout:?}"
        );
        assert!(
            self.cpu.timebase().duration_to_ticks(interval) != 0,
            "watchdog pet interval {interval:?} converted to zero timer ticks"
        );

        let timer = self.timer();
        let watchdog = self.watchdog.clone();
        let progress = self.spawner().progress_counter();
        Some(self.spawner().spawn_local_silent(async move {
            let mut last_progress = progress.snapshot();
            loop {
                timer.sleep_for(interval).await;
                let current_progress = progress.snapshot();
                if current_progress != last_progress {
                    watchdog.pet();
                    last_progress = current_progress;
                }
            }
        }))
    }

    #[cfg(helios_watchdog_self_test)]
    fn spawn_watchdog_self_test(&self) {
        if !self.watchdog.is_enabled() {
            return;
        }

        let timer = self.timer();
        let processor = current_processor().id();
        let delay = watchdog_self_test_delay();
        self.spawner()
            .spawn_local_silent(async move {
                timer.sleep_for(delay).await;
                tracing::error!(
                    processor,
                    delay_ms = delay.as_millis() as u64,
                    "watchdog self-test hanging processor"
                );
                loop {
                    core::hint::spin_loop();
                }
            })
            .detach();
    }
}

#[cfg(helios_watchdog_self_test)]
fn watchdog_self_test_delay() -> Duration {
    let millis = WATCHDOG_SELF_TEST_DELAY_MILLIS_ENV
        .parse::<u64>()
        .unwrap_or_else(|error| {
            panic!(
                "invalid HELIOS_WATCHDOG_SELF_TEST_DELAY_MS={WATCHDOG_SELF_TEST_DELAY_MILLIS_ENV:?}: {error}"
            )
        });
    assert!(
        millis != 0,
        "HELIOS_WATCHDOG_SELF_TEST_DELAY_MS must be non-zero"
    );
    Duration::from_millis(millis)
}

struct LocalFutureParker<CpuImpl: Cpu + Clone> {
    cpu: CpuImpl,
    owner_processor: ProcessorId,
    notified: AtomicBool,
}

impl<CpuImpl: Cpu + Clone> LocalFutureParker<CpuImpl> {
    fn new(cpu: CpuImpl) -> Self {
        let owner_processor = current_processor();
        Self {
            cpu,
            owner_processor,
            notified: AtomicBool::new(false),
        }
    }

    fn clear(&self) {
        self.notified.store(false, Ordering::Release);
    }

    /// Whether the root future was woken since the last `clear`.
    /// `SeqCst`: the parker half of the idle handshake, read after the
    /// executor has published `Parked`.
    fn is_notified(&self) -> bool {
        self.notified.load(Ordering::SeqCst)
    }
}

impl<CpuImpl: Cpu + Clone> Wake for LocalFutureParker<CpuImpl> {
    fn wake(self: Arc<Self>) {
        // `SeqCst`: the publisher half of the idle handshake; the owner
        // publishes `Parked` and then reads this flag.
        self.notified.store(true, Ordering::SeqCst);
        if current_processor() != self.owner_processor {
            self.cpu.wake_processor(self.owner_processor);
        }
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.notified.store(true, Ordering::Release);
        if current_processor() != self.owner_processor {
            self.cpu.wake_processor(self.owner_processor);
        }
    }
}

/// Brings the kernel up on the executing processor.
///
/// The bootstrap processor must have called
/// [`prime_bootstrap_allocator`] first: memory enters the kernel through
/// that one call, not through the platform.
pub fn init<Console, CpuImpl, MeasuredBootImpl>(
    platform: Platform<Console, CpuImpl, NoWatchdog, MeasuredBootImpl>,
    executor_group: ExecutorGroup,
) -> Kernel<CpuImpl, NoWatchdog, MeasuredBootImpl>
where
    Console: core::fmt::Write + Send + 'static,
    CpuImpl: Cpu + Clone,
    MeasuredBootImpl: MeasuredBoot,
{
    init_with_watchdog(platform, executor_group)
}

pub fn init_with_watchdog<Console, CpuImpl, WatchdogImpl, MeasuredBootImpl>(
    platform: Platform<Console, CpuImpl, WatchdogImpl, MeasuredBootImpl>,
    executor_group: ExecutorGroup,
) -> Kernel<CpuImpl, WatchdogImpl, MeasuredBootImpl>
where
    Console: core::fmt::Write + Send + 'static,
    CpuImpl: Cpu + Clone,
    WatchdogImpl: Watchdog + Clone,
    MeasuredBootImpl: MeasuredBoot,
{
    let Platform {
        console,
        cpu,
        watchdog,
        topology,
        timer_frequency_hz,
        dma_model,
        devices,
        measured_boot,
        boot_memory,
    } = platform;
    let current_processor = current_processor();
    // The device is settled once, by the bootstrap processor's bring-up;
    // a secondary that was handed one would hold a handle nothing uses.
    assert!(
        measured_boot.is_none() || current_processor == topology.bootstrap_processor,
        "processor {} was handed a measured-boot device; only the bootstrap processor {} owns it",
        current_processor.id(),
        topology.bootstrap_processor.id()
    );
    assert!(
        cpu.bootstrap_processor() == topology.bootstrap_processor,
        "platform topology bootstrap processor {} does not match CPU bootstrap processor {}",
        topology.bootstrap_processor.id(),
        cpu.bootstrap_processor().id()
    );
    assert!(
        cpu.processor_count() == topology.configured_processors,
        "platform topology processor count {} does not match CPU processor count {}",
        topology.configured_processors,
        cpu.processor_count()
    );
    assert!(
        executor_group.possible_processors() == topology.configured_processors,
        "executor group has {} processors but platform topology has {}",
        executor_group.possible_processors(),
        topology.configured_processors
    );
    assert!(
        cpu.timebase().frequency() == timer_frequency_hz,
        "platform timer frequency {} does not match CPU timer frequency {}",
        timer_frequency_hz,
        cpu.timebase().frequency()
    );

    let logger_up_ticks = if current_processor == topology.bootstrap_processor {
        match BOOT_STATE.load(Ordering::Acquire) {
            BOOT_INITIALIZING => {
                assert!(
                    memory::locality().processor_count() == topology.configured_processors,
                    "NUMA description names {} processors but the platform topology has {}",
                    memory::locality().processor_count(),
                    topology.configured_processors
                );
                let primed_by = memory::user_memory_pool().bootstrap_processor();
                assert!(
                    primed_by == topology.bootstrap_processor,
                    "the user pool was primed for bootstrap processor {} but the platform \
                     topology names {}",
                    primed_by.id(),
                    topology.bootstrap_processor.id()
                );
                Some(finish_bootstrap(
                    console, &cpu, topology, dma_model, devices,
                ))
            }
            state => panic!("bootstrap processor observed invalid boot state {state}"),
        }
    } else {
        wait_for_bootstrap(&cpu);
        None
    };

    let progress = if watchdog.is_enabled() {
        watchdog.progress()
    } else {
        ProgressCounter::new()
    };
    let executor = Executor::new(executor_group, progress, current_processor);
    if current_processor == topology.bootstrap_processor {
        // Logged here and not with the memory policy: the task arenas,
        // which are nearly all of it, exist only once the executor does.
        // The tables built after this point (fiber-stack counters,
        // network shards) are cache lines per processor.
        tracing::info!(
            "Per-processor memory per_processor_bytes={}",
            memory::user_memory_pool().per_processor_bytes()
        );
    }
    let kernel = Kernel {
        timer: executor.timer_handle(cpu.clone()),
        cpu,
        executor,
        watchdog,
        watchdog_pet: core::cell::RefCell::new(None),
        measured_boot: spin::Mutex::new(measured_boot),
        topology,
        dma_model,
        devices,
        boot_memory,
        logger_up_ticks,
        native_spaces: NativeSpaceRegistry::new(),
    };
    #[cfg(helios_watchdog_self_test)]
    assert!(
        kernel.watchdog.is_enabled(),
        "watchdog self-test requires an enabled hardware watchdog"
    );

    if kernel.watchdog.is_enabled() && current_processor == topology.bootstrap_processor {
        kernel.watchdog.arm();
    }
    kernel.bring_up();
    let processor_id = current_processor.id();
    if current_processor == topology.bootstrap_processor {
        // The possible set, of which the `Processor online` lines name
        // the members that came up: a platform can list processors that
        // are not present until a hot-add starts them.
        let possible = topology.configured_processors;
        kernel.spawn_detached(async move {
            tracing::info!("Processor topology possible={possible}");
        });
    }
    kernel.spawn_detached(async move {
        tracing::info!("Processor online processor={processor_id}");
    });
    #[cfg(helios_watchdog_self_test)]
    kernel.spawn_watchdog_self_test();

    kernel
}

/// Divides the boot memory map between the kernel heap and the user
/// pool, and installs both.
///
/// The map is walked twice, because the policy is stated against the
/// machine and not against whichever region happens to come first: the
/// first pass totals the usable bytes, [`memory::BootMemoryPlan`] turns
/// that into the kernel's boot share and its reserve, and the second
/// pass hands the regions out. See [`memory::policy`] for the policy
/// itself and the evidence behind it.
///
/// The second pass hands out the bootstrap processor's node first, so
/// the kernel heap's boot share, which comes off the front, is local to
/// the processor that runs the boot. Each node's user share then seeds
/// that node's own buddy pool.
fn init_allocator<Regions, Numa>(
    memory_regions: Regions,
    numa: &Numa,
) -> &'static memory::UserMemoryPool
where
    Regions: IntoIterator<Item = MemoryRegion>,
    Numa: NumaTopology,
{
    let bootstrap = current_processor();
    let processor_count = numa.processor_count();
    assert!(
        usize::from(bootstrap.id()) < processor_count,
        "bootstrap processor {} is outside the NUMA description's {processor_count} processors",
        bootstrap.id()
    );
    let bootstrap_node = numa.processor_node(bootstrap);
    let mut regions: ArrayVec<memory::NodeRun, MAX_BOOT_MEMORY_REGIONS> = ArrayVec::new();
    for region in memory_regions {
        regions
            .try_push(memory::NodeRun {
                start: region.start(),
                end: region.end(),
                node: region.node(),
            })
            .unwrap_or_else(|_| {
                panic!(
                    "boot memory map described more than {MAX_BOOT_MEMORY_REGIONS} usable regions"
                )
            });
    }

    let usable_bytes = regions
        .iter()
        .map(|region| region.end.saturating_sub(region.start))
        .sum();
    let plan = memory::BootMemoryPlan::for_usable_bytes(usable_bytes);
    ALLOCATOR.install_plan(plan);
    let mut splitter = plan.splitter();

    // No heap exists yet, so the order is two walks rather than a sort.
    let bootstrap_first = regions
        .iter()
        .filter(|region| region.node == bootstrap_node)
        .chain(
            regions
                .iter()
                .filter(|region| region.node != bootstrap_node),
        );
    let mut user_runs: ArrayVec<memory::NodeRun, MAX_BOOT_MEMORY_REGIONS> = ArrayVec::new();
    for region in bootstrap_first {
        let shares = splitter.split(region.start, region.end);
        if let Some(kernel) = shares.kernel {
            // SAFETY: `shares.kernel` is a disjoint sub-range of a usable boot
            // memory region that outlives the kernel and is not handed to the user pool.
            unsafe {
                ALLOCATOR.add_to_heap(kernel.start, kernel.end);
            }
        }
        if let Some(user) = shares.user {
            user_runs.push(memory::NodeRun {
                start: user.start,
                end: user.end,
                node: region.node,
            });
        }
    }

    assert_eq!(
        splitter.kernel_owed_bytes(),
        0,
        "the boot memory map is smaller than the kernel heap's boot share of {} bytes",
        plan.kernel_boot_bytes
    );
    assert!(
        !user_runs.is_empty(),
        "bootstrap did not provide memory for user pool"
    );
    // The kernel heap now exists, which is what the pool's per-node and
    // per-processor tables are allocated from. Until the pool is
    // installed below the heap grows out of nothing but its boot share.
    let pool =
        memory::install_user_memory_pool(memory::UserMemoryPool::new(numa, bootstrap, &user_runs));
    // The swap policy asks which instance a committed page belongs to,
    // and the answer is per-processor; build that table out of the pool
    // it describes.
    memory::configure_user_memory_owner_processors(pool);
    pool
}

/// Hands the kernel the machine's usable memory and its locality, on the
/// bootstrap processor before anything else runs.
///
/// This is the one way memory enters the kernel. `numa` is read here,
/// once, and the kernel keeps its own copy of the answers. The backend
/// must have already seeded [`helios_hal::cpu::current_processor`], which
/// names the bootstrap processor making this call and which `init` checks
/// against the platform topology.
pub fn prime_bootstrap_allocator<Regions, Numa>(
    memory_regions: Regions,
    numa: &Numa,
) -> &'static memory::UserMemoryPool
where
    Regions: IntoIterator<Item = MemoryRegion>,
    Numa: NumaTopology,
{
    match BOOT_STATE.compare_exchange(
        BOOT_UNINITIALIZED,
        BOOT_INITIALIZING,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => init_allocator(memory_regions, numa),
        Err(state) => panic!("bootstrap allocator observed invalid boot state {state}"),
    }
}

fn finish_bootstrap<Console, CpuImpl>(
    console: Console,
    cpu: &CpuImpl,
    topology: ProcessorTopology,
    dma_model: DmaModel,
    devices: DeviceInventory,
) -> u64
where
    Console: core::fmt::Write + Send + 'static,
    CpuImpl: Cpu,
{
    log::init_logger(console);
    let logger_up_ticks = cpu.now().ticks();
    tracing::info!(
        "Kernel initialized on bootstrap processor={}",
        topology.bootstrap_processor.id()
    );
    tracing::info!(
        "Kernel topology processors={} startup_policy={:?}",
        topology.configured_processors,
        topology.startup_policy
    );
    let locality = memory::locality();
    tracing::info!(
        "NUMA topology nodes={} distances={}",
        locality.node_count(),
        locality.distances_display()
    );
    for node in 0..locality.node_count() {
        let node = NodeId::new(node);
        tracing::info!(
            "NUMA node node={} memory_bytes={} processors={}",
            node.index(),
            locality.memory_bytes(node),
            locality.processors_display(node)
        );
    }
    let user_heap = memory::user_heap_stats();
    let machine = machine_memory();
    tracing::info!(
        "User memory pool total_bytes={} available_bytes={}",
        user_heap.total_bytes,
        user_heap.available_bytes()
    );
    // The pool line above is the pool's own view. This one is the
    // policy: what the machine has, what the kernel heap started with
    // and what it will never give back, and what it takes at a time
    // when it needs more. `memory::policy` states why.
    tracing::info!(
        "Memory policy usable_bytes={} kernel_heap_bytes={} kernel_reserve_bytes={} \
         kernel_growth_chunk_bytes={} task_arena_bytes={}",
        machine.usable_bytes,
        heap_stats().total_bytes,
        kernel_heap_reserve_bytes(),
        memory::KERNEL_HEAP_GROWTH_CHUNK_BYTES,
        exec::task_arena_bytes(machine.usable_bytes)
    );
    tracing::info!(
        "Platform dma_model={dma_model:?} debug_serial={} network={} block_devices={} \
         host_share={} entropy_device={}",
        devices.has_debug_serial,
        devices.has_network,
        devices.block_device_count,
        devices.has_host_share,
        devices.has_entropy_device
    );
    tracing::info!("Kernel is ready\n\n{}", include_str!("welcome.txt"));

    BOOT_STATE.store(BOOT_READY, Ordering::Release);

    if topology.startup_policy == ProcessorStartupPolicy::StartAllSecondaries {
        for processor in 0..topology.configured_processors {
            let processor = ProcessorId::new(processor as u16);
            if processor != topology.bootstrap_processor {
                cpu.start_processor(processor);
            }
        }
    }
    logger_up_ticks
}

fn wait_for_bootstrap<CpuImpl: Cpu>(cpu: &CpuImpl) {
    loop {
        let masked = helios_hal::critical_section::LocalInterruptsMasked::new();
        if BOOT_STATE.load(Ordering::Acquire) == BOOT_READY {
            return;
        }
        cpu.park_current(masked);
    }
}

pub fn panic_log(info: &core::panic::PanicInfo) {
    panic_log_message(info.message(), info.location());
}

pub fn panic_log_message(
    message: impl core::fmt::Display,
    location: Option<&core::panic::Location<'_>>,
) {
    if let Some(location) = location {
        tracing::error!(
            "Kernel panic: {} ({}:{}:{})",
            message,
            location.file(),
            location.line(),
            location.column()
        );
        return;
    }

    tracing::error!("Kernel panic: {}", message);
}

pub fn heap_stats() -> HeapStats {
    ALLOCATOR.stats()
}

/// Every `(start, end)` direct-map range currently claimed by the kernel
/// global allocator (initial boot regions plus every growth block lent from
/// the user pool), returned without allocating on the heap.
pub fn kernel_heap_regions() -> ArrayVec<(usize, usize), MAX_KERNEL_HEAP_REGIONS> {
    ALLOCATOR.claimed_regions()
}

pub fn set_kernel_heap_size_class_metrics_enabled(enabled: bool) {
    ALLOCATOR.set_size_class_metrics_enabled(enabled);
}

fn usize_to_u64(value: usize, label: &'static str) -> u64 {
    u64::try_from(value).unwrap_or_else(|_| panic!("{label} does not fit into u64"))
}

/// Free kernel heap a user-memory grow may not dip into.
///
/// Derived from the boot memory map once and fixed for the life of the
/// kernel — see [`BootMemoryPlan`]. The kernel heap's own total
/// grows on demand, so a reserve expressed as a share of it would rise
/// every time the kernel took more memory, which is the opposite of
/// what a floor is for.
pub fn kernel_heap_reserve_bytes() -> usize {
    ALLOCATOR.reserve_bytes()
}

/// The machine's memory, across both domains.
///
/// The kernel heap and the user pool draw on the same physical memory
/// now, so the honest answer to "how much memory is there" is one
/// number for both: everything the boot memory map described, and
/// everything neither domain has spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachineMemory {
    /// Every usable byte the boot memory map described.
    pub usable_bytes: usize,
    /// Bytes neither the kernel heap nor the user pool has handed out.
    pub free_bytes: usize,
}

/// Every usable byte the boot memory map described, as the installed
/// [`BootMemoryPlan`] recorded it.
///
/// The kernel sizes what has to move with the machine against this: the
/// user pool, the kernel heap's reserve, and every processor's executor
/// task arena.
pub(crate) fn machine_usable_bytes() -> usize {
    ALLOCATOR.machine_bytes()
}

pub fn machine_memory() -> MachineMemory {
    let heap = heap_stats();
    MachineMemory {
        usable_bytes: machine_usable_bytes(),
        free_bytes: heap
            .available_bytes()
            .saturating_add(memory::user_pool_available_bytes()),
    }
}

/// The kernel heap's free space measured against the reserve it keeps
/// for itself, and what a user-memory grow may take out of it.
///
/// Kernel and user memory are separate ownership domains (AGENTS §3).
/// A wasm grow is served from the user pool; what it costs the *kernel*
/// heap is the page tables and reservation records that address the new
/// pages — [`user_mapping_kernel_heap_bytes`] — not the pages
/// themselves. Charging the growth itself here refused grows the kernel
/// heap was never asked to fund, and refused them by an amount two
/// orders of magnitude larger than the real cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelHeapHeadroom {
    /// Kernel heap not currently allocated.
    pub available_bytes: usize,
    /// Kernel heap held back for the kernel's own working set. A user
    /// grow may not dip into it: a kernel OOM is fatal, so the reserve
    /// is what keeps user-mode demand from being able to end the
    /// kernel.
    pub reserve_bytes: usize,
}

impl KernelHeapHeadroom {
    /// The kernel heap's headroom right now.
    ///
    /// `available_bytes` counts the user pool's free memory as well as
    /// the kernel heap's own, because the kernel heap takes what it
    /// needs out of the pool: what bounds a user grow's kernel-side
    /// cost is the machine, not the share the kernel happens to be
    /// holding at the moment it is asked.
    pub fn current() -> Self {
        Self::of(heap_stats(), memory::user_pool_available_bytes())
    }

    pub fn of(heap: HeapStats, user_pool_available_bytes: usize) -> Self {
        Self {
            available_bytes: heap
                .available_bytes()
                .saturating_add(user_pool_available_bytes),
            reserve_bytes: kernel_heap_reserve_bytes(),
        }
    }

    /// The kernel heap a direct kernel-heap allocation of `bytes` cannot
    /// find above the reserve, or `None` when it fits.
    pub const fn allocation_shortfall_bytes(self, bytes: usize) -> Option<usize> {
        if bytes == 0 {
            return None;
        }
        match self
            .reserve_bytes
            .saturating_add(bytes)
            .checked_sub(self.available_bytes)
        {
            None | Some(0) => None,
            Some(shortfall) => Some(shortfall),
        }
    }

    /// The kernel heap a user-memory grow of `growth_bytes` cannot find
    /// above the reserve, or `None` when its kernel-side cost fits.
    ///
    /// The shortfall — not the growth, and not the cost alone — is what
    /// the OOM killer is asked to reclaim: it is the number of
    /// kernel-heap bytes that have to come back before the same grow
    /// can be admitted, which on a heap already under its reserve
    /// includes the breach as well as the cost.
    ///
    /// A grow of nothing needs nothing, even from a heap under its
    /// reserve: this answers a grow request, not a health check.
    pub const fn growth_shortfall_bytes(self, growth_bytes: usize) -> Option<usize> {
        self.allocation_shortfall_bytes(user_mapping_kernel_heap_bytes(growth_bytes))
    }
}

#[cfg(target_os = "none")]
#[alloc_error_handler]
fn kernel_alloc_error(layout: core::alloc::Layout) -> ! {
    panic!(
        "kernel allocator exhausted: requested size={} align={}",
        layout.size(),
        layout.align()
    )
}

/// The processor identity contract for host test builds.
///
/// A test binary links no backend, so it defines the symbol itself and
/// answers from a per-thread slot. A host test binary is one processor
/// unless a test says otherwise, which the SMP test CPUs do when they
/// are built for a particular slot.
#[cfg(test)]
mod test_processor_identity {
    use helios_hal::cpu::ProcessorId;

    std::thread_local! {
        static CURRENT: core::cell::Cell<Option<ProcessorId>> =
            const { core::cell::Cell::new(None) };
    }

    pub(crate) fn set(processor: ProcessorId) {
        CURRENT.with(|slot| slot.set(Some(processor)));
    }

    #[unsafe(no_mangle)]
    extern "Rust" fn helios_current_processor() -> ProcessorId {
        CURRENT.with(|slot| slot.get().unwrap_or(ProcessorId::new(0)))
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::alloc::{GlobalAlloc, Layout};

    use super::*;

    const TEST_HEAP_BYTES: usize = 16 * 1024;

    #[repr(align(4096))]
    struct AlignedHeap([u8; TEST_HEAP_BYTES]);

    /// The heap's counters come back to where they started once
    /// every allocation is freed, whatever sizes and alignments went
    /// through it.
    ///
    /// Permanent allocator metadata remains occupied after the live
    /// allocations are freed. Everything else must return to the free
    /// blocks the allocator counts, because that is the reserve the
    /// growth path in [`KernelAllocator::alloc_growing`] measures
    /// itself against. Drift would leave the heap looking permanently
    /// fuller than it is and make it take chunks from the user pool
    /// unnecessarily.
    #[test]
    fn the_kernel_heaps_free_space_returns_after_every_allocation_is_freed() {
        let mut heap = Box::new(AlignedHeap([0; TEST_HEAP_BYTES]));
        let allocator = KernelAllocator::empty();
        let start = heap.0.as_mut_ptr() as usize;
        // SAFETY: `heap` is an exclusively owned `Box<AlignedHeap>` that
        // outlives `allocator` and is not accessed otherwise.
        unsafe {
            allocator.add_to_heap(start, start + TEST_HEAP_BYTES);
        }

        let empty = allocator.stats();
        assert!(empty.allocated_bytes > 0);
        assert!(empty.available_bytes() > 0);

        // Sizes and alignments that exercise padding and splitting:
        // ordinary small allocations mixed with over-aligned payloads
        // must return their occupied space after every free.
        let layouts = [(1, 1), (17, 8), (64, 16), (100, 32), (7, 64), (512, 256)]
            .map(|(size, align)| Layout::from_size_align(size, align).expect("valid test layout"));

        let mut live = ArrayVec::<*mut u8, 6>::new();
        for layout in layouts {
            // SAFETY: every layout in `layouts` has non-zero size.
            let ptr = unsafe { GlobalAlloc::alloc(&allocator, layout) };
            assert!(!ptr.is_null(), "the test heap refused {layout:?}");
            assert!(
                (ptr as usize).is_multiple_of(layout.align()),
                "the heap returned {ptr:?} for {layout:?}"
            );
            live.push(ptr);
        }

        let held = allocator.stats();
        assert!(
            held.allocated_bytes >= layouts.iter().map(Layout::size).sum::<usize>(),
            "the heap charged {} bytes for allocations asking for {}",
            held.allocated_bytes,
            layouts.iter().map(Layout::size).sum::<usize>()
        );
        assert_eq!(held.total_bytes, empty.total_bytes);

        for (ptr, layout) in live.into_iter().zip(layouts) {
            // SAFETY: `ptr` was allocated by `allocator` with `layout` above
            // and is not used after this deallocation.
            unsafe {
                GlobalAlloc::dealloc(&allocator, ptr, layout);
            }
        }

        let drained = allocator.stats();
        assert_eq!(drained.allocated_bytes, empty.allocated_bytes);
        assert_eq!(drained.total_bytes, empty.total_bytes);
        assert_eq!(drained.available_bytes(), empty.available_bytes());
    }

    #[test]
    fn kernel_heap_reports_actual_free_space_after_aligned_allocations() {
        let mut backing = Box::new(AlignedHeap([0; TEST_HEAP_BYTES]));
        let start = backing.0.as_mut_ptr() as usize;
        let mut heap = KernelHeapState::new();
        // SAFETY: `backing` is an exclusively owned `Box<AlignedHeap>` that
        // outlives `heap` and is not accessed otherwise.
        unsafe { heap.insert(start, start + TEST_HEAP_BYTES) };
        let empty_free = heap.free_bytes();
        let metadata = heap.allocated_bytes();
        assert!(metadata > 0);

        let small = Layout::from_size_align(1, 1).expect("valid small layout");
        let first = ptr::NonNull::new(heap.allocate(small)).expect("first allocation");
        for align in [32, 64, 256, 4096] {
            let layout = Layout::from_size_align(1, align).expect("valid aligned layout");
            let before = heap.free_bytes();
            let allocation = ptr::NonNull::new(heap.allocate(layout)).expect("aligned allocation");
            assert!((allocation.as_ptr() as usize).is_multiple_of(align));
            let counters = heap.allocator.counters();
            assert_eq!(heap.total_bytes(), counters.claimed_bytes);
            assert_eq!(heap.free_bytes(), counters.available_bytes);
            assert_eq!(
                heap.allocated_bytes(),
                counters.allocated_bytes + counters.overhead_bytes()
            );
            assert!(heap.free_bytes() < before);
            // SAFETY: `allocation` was returned by `heap.allocate(layout)`
            // above and is not used after this deallocation.
            unsafe { heap.deallocate(allocation, layout) };
            assert_eq!(heap.free_bytes(), before);
        }
        // SAFETY: `first` was returned by `heap.allocate(small)` above and is
        // not used after this deallocation.
        unsafe { heap.deallocate(first, small) };
        assert_eq!(heap.free_bytes(), empty_free);
        assert_eq!(heap.allocated_bytes(), metadata);
    }

    #[test]
    fn kernel_heap_reclaims_fragmented_allocations_across_regions() {
        let mut first_region = Box::new(AlignedHeap([0; TEST_HEAP_BYTES]));
        let mut second_region = Box::new(AlignedHeap([0; TEST_HEAP_BYTES]));
        let mut heap = KernelHeapState::new();
        for region in [&mut first_region, &mut second_region] {
            let start = region.0.as_mut_ptr() as usize;
            // SAFETY: `region` is an exclusively owned `Box<AlignedHeap>` that
            // outlives `heap` and is not accessed otherwise.
            unsafe { heap.insert(start, start + TEST_HEAP_BYTES) };
        }
        let empty_free = heap.free_bytes();
        let mut live = Vec::new();
        for index in 0..128 {
            let layout = Layout::from_size_align(1 + index * 3, 1 << (index % 9))
                .expect("valid varied layout");
            let Some(ptr) = ptr::NonNull::new(heap.allocate(layout)) else {
                break;
            };
            assert!((ptr.as_ptr() as usize).is_multiple_of(layout.align()));
            // SAFETY: `ptr` is an exclusively owned, aligned, live allocation
            // of `layout.size()` bytes returned by `heap.allocate(layout)`.
            unsafe { ptr.as_ptr().write_bytes(index as u8, layout.size()) };
            live.push((ptr, layout, index as u8));
        }
        assert!(
            live.iter()
                .map(|(_, layout, _)| layout.size())
                .sum::<usize>()
                > TEST_HEAP_BYTES
        );
        for parity in 0..2 {
            for &(ptr, layout, value) in live.iter().skip(parity).step_by(2) {
                // SAFETY: `ptr` points to `layout.size()` initialized bytes of
                // a live allocation still held by `heap`.
                let bytes = unsafe { core::slice::from_raw_parts(ptr.as_ptr(), layout.size()) };
                assert!(bytes.iter().all(|&byte| byte == value));
                // SAFETY: `ptr` was returned by `heap.allocate(layout)` above,
                // the slice borrow has ended, and `ptr` is not used again.
                unsafe { heap.deallocate(ptr, layout) };
            }
        }
        assert_eq!(heap.free_bytes(), empty_free);
    }

    #[test]
    fn kernel_heap_growth_includes_alignment_and_allocator_metadata() {
        for initialized in [false, true] {
            for (size, align) in [
                (memory::KERNEL_HEAP_GROWTH_CHUNK_BYTES, 4096),
                (1, memory::KERNEL_HEAP_GROWTH_CHUNK_BYTES),
            ] {
                let mut boot = Box::new(AlignedHeap([0; TEST_HEAP_BYTES]));
                let mut region;
                let mut heap = KernelHeapState::new();
                if initialized {
                    let start = boot.0.as_mut_ptr() as usize;
                    // SAFETY: `boot` is an exclusively owned `Box<AlignedHeap>`
                    // that outlives `heap` and is not accessed otherwise.
                    unsafe { heap.insert(start, start + TEST_HEAP_BYTES) };
                }
                let layout = Layout::from_size_align(size, align).expect("valid growth layout");
                let bytes = heap.growth_bytes(layout).expect("representable growth");
                assert!(bytes.is_power_of_two());
                region = Box::<[u8]>::new_uninit_slice(bytes);
                let start = region.as_mut_ptr() as usize;
                // SAFETY: `region` is an exclusively owned `bytes`-byte buffer
                // that outlives `heap` and is not accessed otherwise.
                unsafe { heap.insert(start, start + bytes) };
                let available = heap.free_bytes();
                let ptr =
                    ptr::NonNull::new(heap.allocate(layout)).expect("grown heap serves request");
                assert!((ptr.as_ptr() as usize).is_multiple_of(align));
                // SAFETY: `ptr` was returned by `heap.allocate(layout)` above
                // and is not used after this deallocation.
                unsafe { heap.deallocate(ptr, layout) };
                assert_eq!(heap.free_bytes(), available);
            }
        }
    }

    #[test]
    fn kernel_heap_rejects_unrepresentable_growth() {
        let heap = KernelHeapState::new();
        let layout = Layout::from_size_align(isize::MAX as usize, 1).expect("valid maximal layout");
        assert_eq!(heap.growth_bytes(layout), None);
    }

    #[test]
    fn kernel_allocator_tracks_requested_allocation_pressure() {
        let mut heap = Box::new(AlignedHeap([0; TEST_HEAP_BYTES]));
        let allocator = KernelAllocator::empty();
        let start = heap.0.as_mut_ptr() as usize;
        // SAFETY: `heap` is an exclusively owned `Box<AlignedHeap>` that
        // outlives `allocator` and is not accessed otherwise.
        unsafe {
            allocator.add_to_heap(start, start + TEST_HEAP_BYTES);
        }

        let layout = Layout::from_size_align(64, 8).expect("valid allocation layout");
        // SAFETY: `layout` has non-zero size (64 bytes).
        let ptr = unsafe { GlobalAlloc::alloc(&allocator, layout) };
        assert!(!ptr.is_null());

        // SAFETY: `ptr` was allocated by `&allocator` with `layout`, `128` is
        // non-zero, and `128` rounded to align 8 does not overflow `isize::MAX`.
        let reallocated = unsafe { GlobalAlloc::realloc(&allocator, ptr, layout, 128) };
        assert!(!reallocated.is_null());

        let grown_layout = Layout::from_size_align(128, 8).expect("valid grown layout");
        // SAFETY: `reallocated` was returned by `GlobalAlloc::realloc` with
        // `grown_layout` above and is not used after this deallocation.
        unsafe {
            GlobalAlloc::dealloc(&allocator, reallocated, grown_layout);
        }

        let stats = allocator.stats();
        assert_eq!(stats.allocation_count, 1);
        assert_eq!(stats.reallocation_count, 1);
        assert_eq!(stats.deallocation_count, 1);
        assert_eq!(stats.total_allocation_bytes, 64);
        assert_eq!(stats.total_reallocation_bytes, 128);
        assert_eq!(stats.total_deallocation_bytes, 128);
        assert_eq!(stats.requested_live_bytes, 0);
    }

    /// The allocator has to serve a caller that is already inside a
    /// machine-wide critical section.
    ///
    /// The path is real: a virtio interrupt ends in `virtio`'s
    /// `Notify::notify_all`, which is `event_listener::Event::notify`;
    /// `virtio` builds `event-listener` with its `critical-section`
    /// feature, so that notify takes a critical section and allocates its
    /// shared state inside one the first time it runs. If the kernel
    /// heap ever took a lock that could not nest inside the section its
    /// own caller holds, that first notify would hang the processor.
    ///
    /// The heap's own mask is processor-local and takes no owner word,
    /// so this nests trivially now. It did not always: the first version
    /// of the #206 fix took `critical_section::with` itself here, and
    /// depended on that section being re-entrant for the same
    /// processor. The test is kept because the caller's section is real
    /// whatever the heap does underneath.
    #[test]
    fn the_kernel_allocator_serves_a_caller_already_inside_a_critical_section() {
        let mut heap = Box::new(AlignedHeap([0; TEST_HEAP_BYTES]));
        let allocator = KernelAllocator::empty();
        let start = heap.0.as_mut_ptr() as usize;
        // SAFETY: `heap` is an exclusively owned `Box<AlignedHeap>` that
        // outlives `allocator` and is not accessed otherwise.
        unsafe {
            allocator.add_to_heap(start, start + TEST_HEAP_BYTES);
        }

        let layout = Layout::from_size_align(64, 8).expect("valid allocation layout");
        critical_section::with(|_| {
            // SAFETY: `layout` has non-zero size (64 bytes).
            let ptr = unsafe { GlobalAlloc::alloc(&allocator, layout) };
            assert!(
                !ptr.is_null(),
                "the kernel heap refused an allocation issued from inside a critical section"
            );
            // SAFETY: `ptr` was allocated by `&allocator` with `layout`, `128` is
            // non-zero, and `128` rounded to align 8 does not overflow `isize::MAX`.
            let grown = unsafe { GlobalAlloc::realloc(&allocator, ptr, layout, 128) };
            assert!(!grown.is_null());
            let grown_layout = Layout::from_size_align(128, 8).expect("valid grown layout");
            // SAFETY: `grown` was returned by `GlobalAlloc::realloc` with
            // `grown_layout` above and is not used after this deallocation.
            unsafe {
                GlobalAlloc::dealloc(&allocator, grown, grown_layout);
            }
        });

        let stats = allocator.stats();
        assert_eq!(stats.allocation_count, 1);
        assert_eq!(stats.reallocation_count, 1);
        assert_eq!(stats.deallocation_count, 1);
        assert_eq!(stats.requested_live_bytes, 0);
    }
    #[derive(Clone)]
    struct RecordingWatchdog {
        timeout: Duration,
        progress: ProgressCounter,
        pets: Arc<core::sync::atomic::AtomicUsize>,
    }

    impl Watchdog for RecordingWatchdog {
        fn progress(&self) -> ProgressCounter {
            self.progress.clone()
        }

        fn is_enabled(&self) -> bool {
            true
        }

        fn timeout(&self) -> Duration {
            self.timeout
        }

        fn arm(&self) {}

        fn pet(&self) {
            self.pets.fetch_add(1, Ordering::SeqCst);
        }

        fn disarm(&self) {}
    }

    /// Issue #617: scheduling tasks raises zero watchdog notifications; the
    /// watchdog supervisor samples the progress counter at its pet interval,
    /// pets only when progress advanced, does not feed itself when stalled,
    /// and stops immediately when cancelled.
    #[test]
    fn watchdog_supervisor_samples_progress_at_pet_interval_without_per_schedule_notifications() {
        let p0 = ProcessorId::new(0);
        test_processor_identity::set(p0);
        let cpu = test_support::ManualClockCpu::new();
        let pets = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let progress = ProgressCounter::new();
        let watchdog = RecordingWatchdog {
            timeout: Duration::from_millis(40),
            progress: progress.clone(),
            pets: pets.clone(),
        };
        let group = ExecutorGroup::new(test_support::single_node_pool(1));
        let executor = Executor::new(group, progress.clone(), p0);
        let timer = executor.timer(cpu.clone());
        let kernel = Kernel {
            cpu: cpu.clone(),
            executor,
            timer: timer.clone(),
            watchdog,
            watchdog_pet: core::cell::RefCell::new(None),
            measured_boot: spin::Mutex::new(None::<NoMeasuredBoot>),
            topology: ProcessorTopology::start_all_secondaries(p0, 1),
            dma_model: DmaModel::Translated,
            devices: DeviceInventory::new(),
            boot_memory: None,
            logger_up_ticks: None,
            native_spaces: NativeSpaceRegistry::new(),
        };

        let pet_handle = kernel
            .spawn_watchdog_pet()
            .expect("enabled watchdog spawns a supervisor");

        // Initial poll arms the first interval sleep (timeout / 4 = 10 ms).
        let initial = kernel.executor.run_until_stalled_with_stats(&timer);
        assert_eq!(initial.local_runnable_count(), 1);
        assert_eq!(timer.registered_sleeps(), 1);
        assert_eq!(pets.load(Ordering::SeqCst), 0);

        // Scheduling many global and local tasks before the pet interval
        // elapses must not wake the watchdog task or pet the watchdog.
        let spawner = kernel.spawner();
        for _ in 0..100 {
            spawner.spawn_detached(async {});
            spawner.spawn_local_detached(async {});
        }
        let burst = kernel.executor.run_until_stalled_with_stats(&timer);
        assert_eq!(burst.global_runnable_count(), 100);
        assert_eq!(
            burst.local_runnable_count(),
            100,
            "watchdog supervisor must not wake on per-schedule progress"
        );
        assert_eq!(pets.load(Ordering::SeqCst), 0);

        // Advancing one pet interval (10 ms) wakes the supervisor once and
        // pets because progress advanced.
        const INTERVAL_NANOS: u64 = 10_000_000;
        cpu.advance(INTERVAL_NANOS);
        let sampled = kernel.executor.run_until_stalled_with_stats(&timer);
        assert_eq!(sampled.local_runnable_count(), 1);
        assert_eq!(pets.load(Ordering::SeqCst), 1);

        // With progress stalled, subsequent intervals wake the silent
        // supervisor without advancing progress and without petting.
        let stalled_epoch = progress.snapshot();
        for _ in 0..3 {
            cpu.advance(INTERVAL_NANOS);
            let tick = kernel.executor.run_until_stalled_with_stats(&timer);
            assert_eq!(tick.local_runnable_count(), 1);
            assert_eq!(progress.snapshot(), stalled_epoch);
            assert_eq!(pets.load(Ordering::SeqCst), 1);
        }

        // New progress is picked up on the next interval sample.
        progress.record_progress();
        cpu.advance(INTERVAL_NANOS);
        let resumed = kernel.executor.run_until_stalled_with_stats(&timer);
        assert_eq!(resumed.local_runnable_count(), 1);
        assert_eq!(pets.load(Ordering::SeqCst), 2);

        // Cancelling the supervisor stops it immediately and unlinks its sleep.
        drop(pet_handle);
        kernel.executor.run_until_stalled_with_stats(&timer);
        assert_eq!(timer.registered_sleeps(), 0);
        progress.record_progress();
        cpu.advance(INTERVAL_NANOS);
        let after_stop = kernel.executor.run_until_stalled_with_stats(&timer);
        assert_eq!(after_stop.runnable_count(), 0);
        assert_eq!(pets.load(Ordering::SeqCst), 2);
    }

    /// A kernel heap miss must succeed whenever the user pool holds any buddy
    /// block large enough for the allocation, even when the pool is far smaller
    /// than `KERNEL_HEAP_GROWTH_CHUNK_BYTES` and fragmented down to small
    /// buddies, and fail only when no buddy can cover the request.
    #[test]
    fn kernel_allocator_grows_from_fragmented_pool_without_64_mib_buddy() {
        let pool_bytes = 4 * 1024 * 1024;
        let pool_layout =
            Layout::from_size_align(pool_bytes, pool_bytes).expect("aligned pool layout");
        // SAFETY: `pool_bytes` is a non-zero power of two; leaked for the test
        // pool lifetime.
        let pool_base = unsafe { alloc::alloc::alloc(pool_layout) } as usize;
        assert_ne!(pool_base, 0);
        let pool = memory::UserMemoryPool::single_node(1, &[(pool_base, pool_base + pool_bytes)]);

        // Fragment the pool: pin every other 64 KiB block so no buddy >= 128 KiB
        // remains intact, while ~2 MiB is still free in 64 KiB blocks.
        let block_layout = Layout::from_size_align(64 * 1024, helios_hal::pmm::PhysFrame::SIZE)
            .expect("64 KiB layout");
        let mut all_blocks = Vec::new();
        while let Ok((ptr, _)) = pool.allocate_uninit_on(ProcessorId::new(0), block_layout) {
            all_blocks.push(ptr);
        }
        let mut pinned = Vec::new();
        for (idx, ptr) in all_blocks.into_iter().enumerate() {
            if idx % 2 == 0 {
                pinned.push(ptr);
            } else {
                pool.deallocate_bytes_on(ProcessorId::new(0), ptr, block_layout);
            }
        }
        assert_eq!(
            pool.lend_chunk(128 * 1024),
            None,
            "no intact 128 KiB buddy remains in the fragmented pool"
        );

        let mut boot = Box::new(AlignedHeap([0; TEST_HEAP_BYTES]));
        let allocator = KernelAllocator::empty();
        let boot_start = boot.0.as_mut_ptr() as usize;
        // SAFETY: `boot` outlives `allocator` and is exclusively owned.
        unsafe {
            allocator.add_to_heap(boot_start, boot_start + TEST_HEAP_BYTES);
        }

        // Request larger than the 16 KiB boot heap: must grow from the
        // fragmented 64 KiB buddies even though no 64 MiB buddy exists.
        let request = Layout::from_size_align(32 * 1024, 64).expect("32 KiB layout");
        let ptr = allocator.alloc_growing_with(
            request,
            |counters| counters.record_alloc(request.size()),
            |min_bytes, preferred_bytes| pool.lend_chunk_in(min_bytes, preferred_bytes),
        );
        assert!(
            !ptr.is_null(),
            "kernel heap must grow from fragmented 64 KiB buddies"
        );
        // SAFETY: `ptr` was allocated with `request` above.
        unsafe {
            ptr::write_bytes(ptr, 0x7e, request.size());
        }
        // SAFETY: `ptr` was allocated by `allocator` with `request` and is no
        // longer used after this deallocation.
        unsafe {
            GlobalAlloc::dealloc(&allocator, ptr, request);
        }

        // A request needing a 256 KiB buddy cannot be covered by any 64 KiB
        // buddy and must fail cleanly with null.
        let impossible = Layout::from_size_align(200 * 1024, 64).expect("200 KiB layout");
        let null_ptr = allocator.alloc_growing_with(
            impossible,
            |counters| counters.record_alloc(impossible.size()),
            |min_bytes, preferred_bytes| pool.lend_chunk_in(min_bytes, preferred_bytes),
        );
        assert!(null_ptr.is_null());

        for ptr in pinned {
            pool.deallocate_bytes_on(ProcessorId::new(0), ptr, block_layout);
        }
    }

    #[test]
    fn kernel_heap_coalesces_adjacent_claimed_regions() {
        let mut backing = Box::new([0_u8; TEST_HEAP_BYTES * 3]);
        let base = backing.as_mut_ptr() as usize;
        let allocator = KernelAllocator::empty();
        // Insert first, third, then middle: all three should coalesce into one.
        // SAFETY: the first slice is a disjoint part of `backing` and outlives
        // `allocator`.
        unsafe {
            allocator.add_to_heap(base, base + TEST_HEAP_BYTES);
        }
        // SAFETY: the third slice is a disjoint part of `backing` and outlives
        // `allocator`.
        unsafe {
            allocator.add_to_heap(base + 2 * TEST_HEAP_BYTES, base + 3 * TEST_HEAP_BYTES);
        }
        assert_eq!(allocator.claimed_regions().len(), 2);
        // SAFETY: the middle slice is a disjoint part of `backing` and outlives
        // `allocator`.
        unsafe {
            allocator.add_to_heap(base + TEST_HEAP_BYTES, base + 2 * TEST_HEAP_BYTES);
        }
        assert_eq!(
            allocator.claimed_regions().as_slice(),
            &[(base, base + 3 * TEST_HEAP_BYTES)]
        );
    }

    #[test]
    fn kernel_allocator_realloc_shrinks_in_place_even_when_heap_is_full() {
        let mut heap = Box::new(AlignedHeap([0; TEST_HEAP_BYTES]));
        let allocator = KernelAllocator::empty();
        let start = heap.0.as_mut_ptr() as usize;
        // SAFETY: `heap` outlives `allocator` and is exclusively owned.
        unsafe {
            allocator.add_to_heap(start, start + TEST_HEAP_BYTES);
        }

        // Take almost the entire heap so a copy-based shrink of 6 KiB cannot
        // allocate a second block.
        let big = Layout::from_size_align(10 * 1024, 16).expect("10 KiB layout");
        // SAFETY: `big` has non-zero size.
        let ptr = unsafe { GlobalAlloc::alloc(&allocator, big) };
        assert!(!ptr.is_null());
        // SAFETY: `ptr` is a live 10 KiB allocation.
        let bytes = unsafe { core::slice::from_raw_parts_mut(ptr, big.size()) };
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let free_before_shrink = allocator.stats().available_bytes();
        assert!(
            free_before_shrink < 6 * 1024,
            "remaining free space {free_before_shrink} must be smaller than the shrunk size"
        );

        let shrunk_size = 6 * 1024;
        // SAFETY: `ptr` was allocated with `big`, and `shrunk_size` is non-zero.
        let shrunk = unsafe { allocator.realloc_with(ptr, big, shrunk_size, |_, _| None) };
        assert_eq!(shrunk, ptr, "shrink must happen in place without copying");
        assert!(
            allocator.stats().available_bytes() > free_before_shrink,
            "shrinking in place must return the tail to the heap"
        );
        // SAFETY: `shrunk` is a live `shrunk_size`-byte allocation.
        let slice = unsafe { core::slice::from_raw_parts(shrunk, shrunk_size) };
        for (i, &byte) in slice.iter().enumerate() {
            assert_eq!(byte, (i % 251) as u8);
        }
        let shrunk_layout = Layout::from_size_align(shrunk_size, 16).expect("shrunk layout");
        // SAFETY: `shrunk` was reallocated with `shrunk_layout` and the slice
        // borrow above has ended.
        unsafe {
            GlobalAlloc::dealloc(&allocator, shrunk, shrunk_layout);
        }

        let stats = allocator.stats();
        assert_eq!(stats.allocation_count, 1);
        assert_eq!(stats.reallocation_count, 1);
        assert_eq!(stats.deallocation_count, 1);
        assert_eq!(stats.requested_live_bytes, 0);
        assert_eq!(stats.total_reallocation_bytes, shrunk_size as u64);
    }

    #[test]
    fn kernel_allocator_realloc_grows_in_place_and_falls_back_when_blocked() {
        let mut heap = Box::new(AlignedHeap([0; TEST_HEAP_BYTES]));
        let allocator = KernelAllocator::empty();
        let start = heap.0.as_mut_ptr() as usize;
        // SAFETY: `heap` outlives `allocator` and is exclusively owned.
        unsafe {
            allocator.add_to_heap(start, start + TEST_HEAP_BYTES);
        }

        let initial = Layout::from_size_align(128, 16).expect("128 B layout");
        // SAFETY: `initial` has non-zero size.
        let ptr = unsafe { GlobalAlloc::alloc(&allocator, initial) };
        assert!(!ptr.is_null());
        // SAFETY: `ptr` is a live 128-byte allocation.
        let bytes = unsafe { core::slice::from_raw_parts_mut(ptr, initial.size()) };
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(3).wrapping_add(1);
        }

        // Space immediately above `ptr` is free, so growing to 512 bytes
        // succeeds in place without moving.
        // SAFETY: `ptr` was allocated with `initial`.
        let grown_in_place = unsafe { allocator.realloc_with(ptr, initial, 512, |_, _| None) };
        assert_eq!(
            grown_in_place, ptr,
            "grow with free space above must succeed in place"
        );
        // SAFETY: first 128 bytes of `grown_in_place` remain initialized.
        let slice = unsafe { core::slice::from_raw_parts(grown_in_place, initial.size()) };
        for (i, &byte) in slice.iter().enumerate() {
            assert_eq!(byte, (i as u8).wrapping_mul(3).wrapping_add(1));
        }
        assert_eq!(allocator.stats().requested_live_bytes, 512);
        assert_eq!(allocator.stats().reallocation_count, 1);

        // Pin an allocation right above `grown_in_place` so a further grow
        // cannot happen in place and must fall back to allocate + copy + free.
        let blocker_layout = Layout::from_size_align(64, 16).expect("64 B blocker");
        // SAFETY: `blocker_layout` has non-zero size.
        let blocker = unsafe { GlobalAlloc::alloc(&allocator, blocker_layout) };
        assert!(!blocker.is_null());

        let grown_layout = Layout::from_size_align(512, 16).expect("512 B layout");
        // SAFETY: `grown_in_place` was reallocated to 512 bytes with align 16.
        let moved =
            unsafe { allocator.realloc_with(grown_in_place, grown_layout, 2048, |_, _| None) };
        assert!(!moved.is_null());
        assert_ne!(
            moved, grown_in_place,
            "blocked grow must relocate to a fresh block"
        );
        // SAFETY: first 128 bytes were copied to `moved`.
        let slice = unsafe { core::slice::from_raw_parts(moved, initial.size()) };
        for (i, &byte) in slice.iter().enumerate() {
            assert_eq!(byte, (i as u8).wrapping_mul(3).wrapping_add(1));
        }
        // SAFETY: `moved` was reallocated to 2048 bytes with align 16.
        unsafe {
            GlobalAlloc::dealloc(
                &allocator,
                moved,
                Layout::from_size_align(2048, 16).expect("2048 B layout"),
            );
        }
        // SAFETY: `blocker` was allocated with `blocker_layout`.
        unsafe {
            GlobalAlloc::dealloc(&allocator, blocker, blocker_layout);
        }

        let stats = allocator.stats();
        assert_eq!(stats.allocation_count, 2);
        assert_eq!(stats.reallocation_count, 2);
        assert_eq!(stats.deallocation_count, 2);
        assert_eq!(stats.requested_live_bytes, 0);
    }
}

#[cfg(feature = "unix")]
mod unix;
#[cfg(feature = "unix")]
pub use helios_unix::DescriptorLimit;
#[cfg(feature = "unix")]
pub use unix::DescriptorLimitSetting;
#[cfg(feature = "unix")]
pub(crate) use unix::UnixNetwork;
