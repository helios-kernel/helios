use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::fs::File;
use std::io;
use std::num::NonZeroUsize;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::fs::symlink;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use askama::Template;
use clap::{Args as ClapArgs, Subcommand, ValueEnum};
use console::{strip_ansi_codes, style};
use directories::ProjectDirs;
use helios_hal::fs::HOST_SHARE_MOUNT_TAG;
use helios_profdata::{
    KernelProfileStore, KernelProfileStoreError, ProfileDigest, ProfileUseError,
};
use helios_wit_rpc::inspector::helios::system::filters as system_filters;
use helios_wit_rpc::inspector::helios::system::profiling as system_profiling;
use helios_wit_rpc::inspector::helios::system::programs as system_programs;
use helios_wit_rpc::inspector::helios::system::snapshot as system_snapshot;
use helios_wit_rpc::inspector_fs;
use helios_wit_rpc::inspector_snapshot as inspect;
use helios_workspace_root::root_key::{
    INSPECTOR_CLIENT_SECRET_FILE, ROOT_PUBLIC_FILE, ROOT_SECRET_FILE,
};
use helios_workspace_root::{WorkspaceRoot, WorkspaceRootError};
use indicatif::{ProgressBar, ProgressStyle};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

#[cfg(test)]
use crate::connect_client;
use crate::ready::BootExpectation;
use crate::serial::RpcClient;
use crate::stats_tui::format_bytes;
use crate::system::{self, SystemError};
use crate::workload_bench::{
    DEFAULT_WORKLOAD_TIMEOUT_SECONDS, VmProvenance, WorkloadBenchCommand, WorkloadBenchError,
    WorkloadSelectionError, guest_step_under_deadline,
};
use crate::{
    ConnectError, InterruptError, SessionCommand, SessionError, connect_client_with_observation,
    run_connected,
};

mod console_auth;
mod disk;
mod input;
mod instruction_profile;
mod kernel_image;
mod kernel_image_cache;
mod kill;
mod network;
mod numa;
mod prebuilt;
mod qemu;
mod qmp;
mod raw_profile;
mod root_secret_scan;
mod snapshot;
mod tpm;
mod vcpu_state;
mod vnc;
mod x86_image_audit;

use disk::{DiskSpecError, VmDiskSpec, validate_disks};
use input::{InputScript, InputScriptError, InputStatement};
use kernel_image_cache::{KernelImageBuild, KernelImageCache};
use kill::KillAfterLines;
pub(crate) use network::VmNetworkSetupError;
use network::{
    HostPlatform, NetSetupCommand, NetTeardownCommand, QemuNetArgs, VmNetwork, VmNetworkArgs,
    VmNetworkError, VmNetworkFile, VmNetworkProfile,
};
use numa::{NumaError, NumaMachine};
use prebuilt::{
    PrebuiltError, PrebuiltRequest, ResolvedPrebuilt, VmPrebuiltMode, resolve_prebuilt,
    verify_kernel_root_key_compatibility,
};
use qemu::QemuOptions;
use qmp::{QmpClient, QmpError, SizeError};
use raw_profile::{ProfileCommand, RawProfileCollectError};
use snapshot::{
    MIGRATION_TIMEOUT, ResolvedRestore, SNAPSHOT_DATA_DISK_FILE, SNAPSHOT_EXTRA_DISKS_DIR,
    SNAPSHOT_HIBERNATE_DISK_FILE, SNAPSHOT_MANIFEST_VERSION, SNAPSHOT_STATE_FILE, SNAPSHOT_TPM_DIR,
    SnapshotDiskEntry, SnapshotVmManifest,
};
use tpm::{Swtpm, SwtpmError, VmTpm, VmTpmBackend, VmTpmError, VmTpmProfile};
pub(crate) use vcpu_state::VcpuStateCapture;
use vcpu_state::VcpuStateError;
use vnc::VncError;

/// Why a `vm` session did not run.
///
/// The four stages are separate variants because a failure in each is
/// answered somewhere else: the flags and the config file, the guest
/// build, the machine QEMU was asked to construct, and the session that
/// ran on it once it was up.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VmError {
    #[error("{0}")]
    NetworkSetup(#[from] VmNetworkSetupError),
    #[error("{0}")]
    Config(#[from] VmConfigError),
    #[error("{0}")]
    Build(#[from] VmBuildError),
    #[error("{0}")]
    Runtime(#[from] VmRuntimeError),
    #[error("{0}")]
    VcpuState(#[from] VcpuStateCommandError),
    /// A session that failed, with the runtime directory it left behind
    /// and QEMU's own account of the machine.
    ///
    /// QEMU's log is the only record of a machine it refused to build or
    /// a device backend that never started, and the runtime directory is
    /// about to go away, so both travel with the failure.
    #[error("VM runtime directory: {runtime_dir}\n{report}: {source}")]
    Session {
        runtime_dir: String,
        report: String,
        #[source]
        source: Box<VmSessionError>,
    },
}

/// Why `vm vcpu-state` could not reach the guest it was pointed at, or
/// could not capture it.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VcpuStateCommandError {
    #[error(
        "vcpu-state captures a running guest, and names it by the --runtime-dir its session \
         keeps; none was given"
    )]
    NoRuntimeDir,
    #[error(
        "the runtime directory {runtime_dir} has no `{SOCKET_DIR_LINK_NAME}` link to the \
         guest's sockets (is it a kept runtime directory of a running guest?): {source}"
    )]
    NoSocketDir {
        runtime_dir: String,
        #[source]
        source: io::Error,
    },
    #[error("--qmp {endpoint} is not a `unix:<path>` socket the inspector can speak to")]
    QmpNotUnix { endpoint: String },
    #[error("{0}")]
    Capture(#[from] VcpuStateError),
}

/// Why the flags, the config file and this host do not describe a VM
/// that can be booted.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VmConfigError {
    #[error("--release and --kernel-debug cannot be used together")]
    ReleaseWithKernelDebug,
    #[error("--gui asks for a host window and --display none suppresses it")]
    GuiWithDisplayNone,
    #[error(
        "--max-processors {max_processors} is below --smp {smp}: QEMU cannot bring online \
         more processors than it can hold"
    )]
    MaxProcessorsBelowSmp { smp: u16, max_processors: u16 },
    #[error("renderer_hostmem sizes a renderer's aperture, and the VM config names no renderer")]
    RendererHostmemWithoutRenderer,
    #[error(
        "--profile-generate builds its own optimised kernel and cannot be combined with \
         --release, --debug or --kernel-debug"
    )]
    ProfileGenerateWithOtherProfile,
    #[error(
        "--profile-use builds an optimised kernel from a collected profile and cannot be \
         combined with --profile-generate, --debug or --kernel-debug"
    )]
    ProfileUseWithOtherProfile,
    #[error("{0}")]
    ProfileUse(#[from] ProfileUseError),
    #[error(
        "a --release {arch} kernel is built against the fetched kernel profile \
         (docs/pgo.md): {source}"
    )]
    ReleaseKernelProfile {
        arch: &'static str,
        #[source]
        source: KernelProfileStoreError,
    },
    #[error(
        "--without-kernel-profile is the plain control of a target whose release builds read \
         the kernel profile, and a --release {arch} kernel reads none (docs/pgo.md)"
    )]
    WithoutKernelProfileOnPlainTarget { arch: &'static str },
    #[error("{0}")]
    WorkloadSelection(#[from] WorkloadSelectionError),
    #[error("--root-secret-key {path} cannot be made absolute: {source}")]
    RootSecretKeyPath {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("--accounts-policy {path} cannot be made absolute: {source}")]
    AccountsPolicyPath {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to read inspector VM config {path}: {source}")]
    ReadConfig {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to decode inspector VM config {path}: {source}")]
    DecodeConfig {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("{0}")]
    NoNativeAccelerator(#[from] NoNativeAccelerator),
    #[error("--data-disk-size must be greater than zero")]
    ZeroDataDiskSize,
    #[error("--hibernate-disk-size must be greater than zero")]
    ZeroHibernateDiskSize,
    #[error("failed to read hibernate VM manifest {path}: {source}")]
    ReadHibernateManifest {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to decode hibernate VM manifest {path}: {source}")]
    DecodeHibernateManifest {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("unsupported hibernate VM manifest version {version} in {path}")]
    UnsupportedHibernateManifestVersion { path: String, version: u32 },
    #[error(
        "cannot snapshot {arch}: its QEMU machine provides no VM generation ID device \
         (only x86-64 carries vmgenid)"
    )]
    SnapshotNoGenerationId { arch: &'static str },
    #[error("cannot snapshot with {device}: {reason}")]
    SnapshotUnmigratableDevice {
        device: &'static str,
        reason: String,
    },
    #[error("failed to read snapshot VM manifest {path}: {source}")]
    ReadSnapshotManifest {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to decode snapshot VM manifest {path}: {source}")]
    DecodeSnapshotManifest {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("unsupported snapshot VM manifest version {version} in {path}")]
    UnsupportedSnapshotManifestVersion { path: String, version: u32 },
    #[error("snapshot directory is missing required {kind}: {path}")]
    MissingSnapshotArtifact { kind: &'static str, path: String },
    #[error(
        "cannot restore snapshot: checkout {kind} {path} could not be read before starting QEMU: \
         {source}"
    )]
    RestoreCheckoutArtifactMissing {
        kind: &'static str,
        path: String,
        #[source]
        source: io::Error,
    },
    #[error(
        "cannot restore snapshot: checkout {kind} {path} differs from the snapshot manifest \
         (expected sha256 {expected}, found {actual}); refusing before starting QEMU"
    )]
    RestoreArtifactMismatch {
        kind: &'static str,
        path: String,
        expected: String,
        actual: String,
    },
    #[error(
        "cannot restore snapshot with --shared-dir: the snapshot was taken without a host share \
         device and QEMU migration cannot add PCI devices"
    )]
    RestoreHostShareTopologyMismatch,
    #[error("{0}")]
    DiskSpec(#[from] DiskSpecError),
    #[error("--disk image {path} cannot be opened: {source}")]
    DiskImage {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("--gdb-wait requires --gdb or --debug")]
    GdbWaitWithoutGdb,
    #[error("{0}")]
    VsockUnsupported(#[from] crate::vsock::VsockUnsupported),
    #[error(
        "--rpc-transport vsock keeps the guest console on the serial line, \
         which --serial-stdio and --serial-pty take over"
    )]
    VsockWithSerialConsole,
    #[error("--vsock-cid must be 3 or greater; 0, 1 and 2 are reserved")]
    ReservedVsockCid,
    #[error("--serial-stdio cannot share stdio with --monitor stdio")]
    SerialStdioWithMonitorStdio,
    #[error(
        "--acpi is not available on {arch}: its machine publishes one firmware description \
         and the kernel already takes that one"
    )]
    AcpiUnavailable { arch: &'static str },
    #[error(
        "--iommu is not available on {arch}: its virtio devices are memory-mapped, and \
         virtio-iommu can only confine PCI endpoints"
    )]
    IommuUnavailable { arch: &'static str },
    #[error(
        "--mte on is not available on {arch}: only the aarch64 `virt` machine has allocation-tag \
         storage"
    )]
    MteUnavailable { arch: &'static str },
    #[error(
        "--mte on is not available under HVF: QEMU gives no allocation-tag storage to a guest \
         the Hypervisor framework runs; use --accel tcg"
    )]
    MteUnderHvf,
    #[error(
        "--mte on cannot be combined with --memory {memory}: QEMU disables memory hotplug \
         (`slots=`, `maxmem=`) on a machine with allocation-tag storage"
    )]
    MteWithMemoryHotplug { memory: String },
    #[error("{0}")]
    Numa(#[from] NumaError),
    #[error("{0}")]
    Network(#[from] VmNetworkError),
    #[error("{0}")]
    AudioDev(#[from] AudioDevError),
    #[error("{0}")]
    Tpm(#[from] VmTpmError),
    #[error("--shared-dir-writable requires --shared-dir (or `shared_dir` in the config file)")]
    WritableShareWithoutDir,
    #[error("shared directory does not exist: {path}")]
    SharedDirMissing { path: String },
    #[error("aarch64-virt-hvf requires an aarch64 host; pass --accel tcg explicitly for TCG")]
    HvfNeedsAarch64Host,
    #[error(
        "config file specifies multiple accelerators ({accelerators}); Helios requires a single \
         accelerator with no fallback chain",
        accelerators = .accelerators.join(", ")
    )]
    MultipleAccelerators { accelerators: Vec<String> },
    #[error(
        "--guest-ram prealloc populates guest RAM with one thread per host processor, and the \
         host's available parallelism could not be read: {source}"
    )]
    PreallocThreads {
        #[source]
        source: io::Error,
    },
    #[error("{0}")]
    Prebuilt(#[from] PrebuiltError),
    #[error("{0}")]
    WorkspaceRoot(#[from] WorkspaceRootError),
}

/// Why the guest image or the host tools a boot needs could not be
/// built.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VmBuildError {
    #[error("{0}")]
    Step(#[from] BuildStepError),
    #[error("{0}")]
    Tool(#[from] ToolDiscoveryError),
    #[error("{0}")]
    WorkspaceRoot(#[from] WorkspaceRootError),
    #[error("{0}")]
    KernelImageCache(#[from] kernel_image_cache::KernelImageCacheError),
    #[error("{0}")]
    RootSecretScan(#[from] root_secret_scan::RootSecretScanError),
    #[error("{0}")]
    X86ImageAudit(#[from] x86_image_audit::X86ImageAuditError),
    #[error("failed to export host operator accounts: {0}")]
    HostAccounts(#[from] helios_ops::AccountError),
    #[error("failed to encode host operator accounts policy: {0}")]
    EncodeHostAccounts(#[from] helios_inspector_protocol::auth::AuthError),
    #[error("failed to write host operator accounts policy {path}: {source}")]
    WriteHostAccounts {
        path: String,
        #[source]
        source: io::Error,
    },
}

/// One build or provisioning step run as a child process.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BuildStepError {
    #[error("failed to spawn {label}: {source}")]
    Spawn {
        label: String,
        #[source]
        source: io::Error,
    },
    #[error("{label} exited with status {status}")]
    Exited {
        label: String,
        status: std::process::ExitStatus,
    },
    #[error("failed to capture and forward the stderr of {label}: {source}")]
    Captured {
        label: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to read the kernel image {path}: {source}")]
    KernelImageRead {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to read the symbols of the kernel image {path}: {source}")]
    KernelImageSymbols {
        path: String,
        #[source]
        source: object::Error,
    },
    #[error("failed to write the uncovered-function list {path}: {source}")]
    UncoveredList {
        path: String,
        #[source]
        source: io::Error,
    },
}

/// Why a host tool the inspector drives could not be found.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ToolDiscoveryError {
    #[error("HELIOS_CLI_BIN does not point to a file: {path}")]
    CliBinNotAFile { path: String },
    #[error("failed to locate current executable: {source}")]
    CurrentExe {
        #[source]
        source: io::Error,
    },
    #[error("failed to find helios-cli; run `cargo build -p helios-cli` or set HELIOS_CLI_BIN")]
    CliMissing,
}

/// Why the machine itself could not be constructed or started.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VmRuntimeError {
    #[error("failed to create VM runtime directory {path}: {source}")]
    CreateRuntimeDir {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to create temporary QEMU runtime directory: {source}")]
    CreateTempRuntimeDir {
        #[source]
        source: io::Error,
    },
    #[error("system time is earlier than UNIX_EPOCH: {source}")]
    SystemTimeBeforeEpoch {
        #[source]
        source: std::time::SystemTimeError,
    },
    #[error("{0}")]
    WorkspaceRoot(#[from] WorkspaceRootError),
    #[error("{0}")]
    Serial(#[from] crate::serial::SerialError),
    #[error("{0}")]
    Tool(#[from] ToolDiscoveryError),
    #[error("{0}")]
    Step(#[from] BuildStepError),
    #[error("failed to create socket directory {path}: {source}")]
    CreateSocketDir {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to inspect existing socket path {path}: {source}")]
    InspectSocketPath {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("refusing to overwrite existing non-socket path {path}")]
    SocketPathNotASocket { path: String },
    #[error("failed to remove stale socket {path}: {source}")]
    RemoveStaleSocket {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to create log directory {path}: {source}")]
    CreateLogDir {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to canonicalize kernel {path}: {source}")]
    CanonicalizeKernel {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to copy prebuilt Limine UEFI image from {from} to {to}: {source}")]
    CopyPrebuiltUefiImage {
        from: String,
        to: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to create scratch disk image {path}: {source}")]
    CreateDataDisk {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to size scratch disk image {path}: {source}")]
    SizeDataDisk {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to create hibernate disk image {path}: {source}")]
    CreateHibernateDisk {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to size hibernate disk image {path}: {source}")]
    SizeHibernateDisk {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("resume runtime directory is missing required disk image {path}")]
    MissingResumeDisk { path: String },
    #[error("failed to encode hibernate VM manifest {path}: {source}")]
    EncodeHibernateManifest {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to write hibernate VM manifest {path}: {source}")]
    WriteHibernateManifest {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to create snapshot directory {path}: {source}")]
    CreateSnapshotDir {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to canonicalize snapshot directory {path}: {source}")]
    CanonicalizeSnapshotDir {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to copy snapshot {kind} from {from} to {to}: {source}")]
    CopySnapshotArtifact {
        kind: &'static str,
        from: String,
        to: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to encode snapshot VM manifest {path}: {source}")]
    EncodeSnapshotManifest {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to write snapshot VM manifest {path}: {source}")]
    WriteSnapshotManifest {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to rotate previous boot log {from} to {to}: {source}")]
    RotateResumeLog {
        from: String,
        to: String,
        #[source]
        source: io::Error,
    },
    #[error("QEMU option paths must be valid UTF-8: {path}")]
    OptionPathNotUtf8 { path: String },
    #[error("{env_var} does not point to a file: {path}")]
    Edk2EnvNotAFile { env_var: &'static str, path: String },
    #[error("failed to find QEMU EDK2 {arch} firmware; set {env_var}")]
    Edk2CodeMissing {
        arch: &'static str,
        env_var: &'static str,
    },
    #[error("failed to find QEMU EDK2 {arch} variable store next to {code}")]
    Edk2VarsMissing { arch: &'static str, code: String },
    #[error("failed to prepare EDK2 variable store {vars} from {template}: {source}")]
    Edk2VarsCopy {
        vars: String,
        template: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to {step} {path}: {source}")]
    QemuLog {
        /// `create` or `open … for append`, spelled as the message reads
        /// it.
        step: &'static str,
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("{0}")]
    Swtpm(#[from] SwtpmError),
    #[error("failed to start QEMU executable {path}: {source}")]
    SpawnQemu {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to start the parent-death watcher for QEMU: {source}")]
    ArmParentDeathWatcher {
        #[source]
        source: io::Error,
    },
    #[error("QEMU {pipe} pipe was not available for serial stdio")]
    ChildPipeMissing { pipe: &'static str },
    #[error("failed to poll QEMU process state: {source}")]
    PollQemu {
        #[source]
        source: io::Error,
    },
    #[error("failed to read QEMU log {path}: {source}")]
    ReadQemuLog {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("QEMU exited before opening the debug serial socket {socket}\n{log}")]
    QemuExitedBeforeSocket { socket: String, log: String },
    #[error("timed out waiting for QEMU to create debug serial socket {socket}")]
    SocketTimedOut { socket: String },
    #[error("VM transport was already taken")]
    TransportAlreadyTaken,
    #[error("{0}")]
    SocketPathTooLong(#[from] SocketPathTooLong),
    #[error("failed to create the VM socket directory in {path}: {source}")]
    CreateSocketDirectory {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to replace the stale socket link {path}: {source}")]
    ReplaceSocketLink {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to record the socket directory {target} as {link}: {source}")]
    RecordSocketLink {
        target: String,
        link: String,
        #[source]
        source: io::Error,
    },
}

/// Why the session that ran on the booted machine failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VmSessionError {
    #[error("{0}")]
    Runtime(#[from] VmRuntimeError),
    #[error("socket path must be valid UTF-8: {path}")]
    SocketPathNotUtf8 { path: String },
    #[error(
        "missing inspector client identity key ({INSPECTOR_CLIENT_SECRET_FILE}); pass --identity <name|path>, set HELIOS_INSPECTOR_CLIENT_KEY, or place {INSPECTOR_CLIENT_SECRET_FILE} in one of: {}",
        format_checked_paths(checked)
    )]
    MissingInspectorClientIdentity { checked: Vec<PathBuf> },
    #[error("failed to connect inspector RPC client{over}: {source}")]
    Connect {
        /// The transport the connection was attempted over, empty for the
        /// serial socket the plain `--socket` path uses.
        over: &'static str,
        #[source]
        source: ConnectError,
    },
    #[error("failed to connect inspector RPC client over vsock: {source}")]
    ConnectVsock {
        #[source]
        source: crate::vsock::VsockConnectError,
    },
    #[error("the {action} command needs a QMP socket; pass --qmp unix:<path>,server=on,wait=off")]
    NeedsQmp { action: &'static str },
    #[error("failed to enable the session's tracing targets: {source}")]
    EnableTargets {
        #[source]
        source: SystemError,
    },
    #[error("{0}")]
    Qmp(#[from] QmpError),
    #[error("{0}")]
    InputScript(#[from] InputScriptError),
    #[error("the thread taking the captures ended without reporting what it did")]
    CaptureThreadLost,
    #[error("failed to stop the instance {name}: {source}")]
    KillInstance {
        name: String,
        #[source]
        source: SystemError,
    },
    #[error("failed to wake {name} so that it would notice it was stopped: {source}")]
    WakeKilledInstance {
        name: String,
        #[source]
        source: QmpError,
    },
    #[error(
        "the guest program {program} exited before the captures were taken; a program a capture \
         is taken of has to still be drawing when it is"
    )]
    GuestProgramExitedEarly { program: String },
    #[error("failed to prepare the screendump directory {path}: {source}")]
    ScreendumpDirectory {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to resolve the screendump path {path}: {source}")]
    ScreendumpPath {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to capture the guest scanout into {path}: {source}")]
    Screendump {
        path: String,
        #[source]
        source: VncError,
    },
    #[error("failed to send statement {statement} of the input script {path}: {source}")]
    SendInput {
        path: String,
        statement: usize,
        #[source]
        source: QmpError,
    },
    #[error("the guest reports no input devices for an input script to drive")]
    NoInputDevices,
    #[error(
        "timed out after {seconds}s waiting for the guest to claim its input devices; \
         still unclaimed: {devices}"
    )]
    InputClaimTimedOut { seconds: u64, devices: String },
    #[error("failed to read the guest's input devices while waiting for their claims: {source}")]
    InputClaimProbe {
        #[source]
        source: SystemError,
    },
    #[error("the session ended while the input gate was asking the guest about its devices")]
    InputGateSessionEnded,
    #[error("{0}")]
    Size(#[from] SizeError),
    #[error("failed to set the balloon target to {target}: {source}")]
    SetBalloonTarget {
        target: String,
        #[source]
        source: QmpError,
    },
    #[error("{0}")]
    WorkloadBench(#[from] WorkloadBenchError),
    #[error("{0}")]
    AotBench(#[from] AotBenchError),
    #[error("{0}")]
    LinuxSuite(#[from] crate::linux_suite::LinuxSuiteError),
    #[error("{0}")]
    RawProfile(#[from] RawProfileCollectError),
    #[error("{0}")]
    ProfileOutput(#[from] ProfileOutputError),
    #[error("{0}")]
    Session(#[from] SessionError),
    #[error("{0}")]
    Interrupt(#[from] InterruptError),
    #[error("{0}")]
    Profiling(#[from] ProfilingStepError),
    #[error("{0}")]
    InstructionProfile(#[from] instruction_profile::InstructionProfileOutputError),
    #[error("failed to run pre-hibernate guest command: {source}")]
    HibernateBeforeShell {
        #[source]
        source: crate::programs::ProgramError,
    },
    #[error("pre-hibernate guest command exited with status {exit_code}")]
    HibernateBeforeShellExited { exit_code: u32 },
    #[error("failed to write pre-hibernate command output: {source}")]
    HibernateBeforeShellOutput {
        #[source]
        source: io::Error,
    },
    #[error("guest refused hibernate: {error}")]
    HibernateRefused { error: String },
    #[error("timed out waiting {seconds}s for QEMU to power off after hibernate{detail}")]
    HibernatePowerOffTimedOut { seconds: u64, detail: String },
    #[error("QEMU exited abnormally ({status}) while powering off after hibernate{detail}")]
    HibernatePowerOffFailed {
        status: std::process::ExitStatus,
        detail: String,
    },
    #[error("failed to poll QEMU exit state after hibernate: {source}")]
    HibernatePollExit {
        #[source]
        source: io::Error,
    },
    #[error("guest panicked while hibernating (check debug-serial.log)")]
    HibernateGuestPanicked,
    #[error("failed to run pre-snapshot guest command: {source}")]
    SnapshotBeforeShell {
        #[source]
        source: crate::programs::ProgramError,
    },
    #[error("pre-snapshot guest command exited with status {exit_code}")]
    SnapshotBeforeShellExited { exit_code: u32 },
    #[error("failed to write pre-snapshot command output: {source}")]
    SnapshotBeforeShellOutput {
        #[source]
        source: io::Error,
    },
    #[error("failed to read guest generation before snapshot: {source}")]
    SnapshotReadGeneration {
        #[source]
        source: SystemError,
    },
    #[error("failed to invoke helios:system/snapshot.prepare RPC: {source}")]
    SnapshotPrepareRpc {
        #[source]
        source: helios_wit_rpc::RpcError,
    },
    #[error("guest refused snapshot preparation: {error}")]
    SnapshotRefused { error: String },
    #[error("failed to query guest VM generation ID support: {source}")]
    SnapshotHasGenerationIdRpc {
        #[source]
        source: helios_wit_rpc::RpcError,
    },
    #[error(
        "cannot snapshot guest: guest reports no VM generation ID (vmgenid is not active in the \
         guest)"
    )]
    SnapshotGuestMissingGenerationId,
    #[error("failed to hash {kind} {path} for snapshot manifest: {source}")]
    SnapshotHashArtifact {
        kind: &'static str,
        path: String,
        #[source]
        source: io::Error,
    },
    #[error(
        "timed out after {seconds}s waiting for restored guest generation and restore reactions \
         to advance past {previous} (observed generation={observed_generation}, \
         reactions_generation={observed_reactions})"
    )]
    RestoreGenerationTimedOut {
        previous: u64,
        observed_generation: u64,
        observed_reactions: u64,
        seconds: u64,
    },
    #[error("failed to query restored guest generation via inspect RPC: {source}")]
    RestoreReadinessFailed {
        #[source]
        source: SystemError,
    },
    #[error("snapshot restore requires the serial RPC transport (vhost-vsock is unmigratable)")]
    RestoreUnsupportedTransport,
}

/// One profiling RPC around a bench run, named by the step it was for.
///
/// Every one of them fails the same way — the guest refused or never
/// answered — so the step is what tells them apart in the message.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ProfilingStepError {
    #[error("failed to {step}: {source}")]
    Rpc {
        /// The profiling step, spelled the way the message reads it.
        step: &'static str,
        #[source]
        source: helios_wit_rpc::RpcError,
    },
    /// The guest answered a read but refused its filter as too large.
    #[error("the guest refused the filter to {step}: {error:?}")]
    FilterRefused {
        step: &'static str,
        error: system_filters::FilterError,
    },
    /// The guest answered a control but refused it: the session does not
    /// hold the right to observe the machine.
    #[error("the guest refused to {step}: {error:?}")]
    ControlRefused {
        step: &'static str,
        error: system_profiling::ControlError,
    },
}

/// Why an `aot-bench` run did not produce its measurements.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AotBenchError {
    #[error("failed to read {path}: {source}")]
    ReadWasm {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("aot-bench --iterations must be non-zero")]
    ZeroIterations,
    #[error("failed to upload {path}: {source}")]
    Upload {
        path: String,
        #[source]
        source: inspector_fs::FsRpcError,
    },
    #[error("failed to AOT compile uploaded wasm iteration {iteration}: {source}")]
    Compile {
        iteration: u16,
        #[source]
        source: helios_wit_rpc::RpcError,
    },
    #[error(
        "remote AOT iteration {iteration} failed: {}: {detail}",
        crate::programs::exec_error_kind_label(*kind)
    )]
    Refused {
        iteration: u16,
        kind: system_programs::ExecErrorKind,
        detail: String,
    },
    #[error("failed to report an aot-bench iteration: {source}")]
    Report {
        #[source]
        source: io::Error,
    },
    #[error("{0}")]
    ProfileOutput(#[from] ProfileOutputError),
    #[error("{0}")]
    RawProfile(#[from] RawProfileCollectError),
}

/// Why a profile or metric file a run asked for was not written.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ProfileOutputError {
    #[error("failed to write {path}: {source}")]
    Write {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to encode the perf metrics for {path}: {source}")]
    Encode {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to report the written profile outputs: {source}")]
    Report {
        #[source]
        source: io::Error,
    },
}

const DEFAULT_BAUD: u32 = 115_200;
const DEFAULT_AARCH64_QEMU_BIN: &str = "qemu-system-aarch64";
const DEFAULT_RISCV_QEMU_BIN: &str = "qemu-system-riscv64";
const DEFAULT_X86_QEMU_BIN: &str = "qemu-system-x86_64";
const DEFAULT_AARCH64_MEMORY: &str = "2G";
const DEFAULT_RISCV_MEMORY: &str = "2G";
const DEFAULT_X86_MEMORY: &str = "2G";
const DEFAULT_AARCH64_SMP: u16 = 4;
const DEFAULT_RISCV_SMP: u16 = 4;
const DEFAULT_X86_SMP: u16 = 4;
const DEFAULT_SOCKET_WAIT: Duration = Duration::from_secs(10);
const SOCKET_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// How long an orderly QEMU shutdown waits for QMP `quit` or `SIGTERM`
/// before escalating to `SIGKILL`.
///
/// QEMU finalises audiodev WAV headers, packet dumps, and chardev logs in its
/// main-loop teardown; five seconds gives a loaded host headroom without
/// stalling teardown on a wedged process.
const QEMU_GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an orderly shutdown spends attempting QMP `quit` before falling
/// back to `SIGTERM`.
///
/// A QMP socket serves one client at a time, so a lingering monitor session
/// or wedged main loop can accept the connection and never send a greeting;
/// bounding the QMP attempt leaves most of the shutdown window for `SIGTERM`.
const QMP_QUIT_TIMEOUT: Duration = Duration::from_secs(1);
/// Poll interval while waiting for QEMU to exit during orderly shutdown.
const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(20);
/// Size of the scratch disk every profile attaches.
const DEFAULT_DATA_DISK_BYTES: u64 = 256 * 1024 * 1024;
/// The serial the guest kernel identifies its own disk by. Nothing else
/// on the bus carries it, so the boot image is never mistaken for it.
const DATA_DISK_SERIAL: &str = "helios-data";
/// The serial the guest kernel identifies its dedicated hibernate disk by.
const HIBERNATE_DISK_SERIAL: &str = "helios-hibernate";
/// File name of the hibernate disk image inside the runtime directory.
const HIBERNATE_DISK_FILE: &str = "hibernate.img";
/// Typed JSON manifest saved in the runtime directory by `vm hibernate`
/// and loaded by `vm --resume` to reproduce the exact machine identity.
const HIBERNATE_MANIFEST_FILE: &str = "hibernate-vm.json";
const HIBERNATE_MANIFEST_VERSION: u32 = 1;
const DEFAULT_HIBERNATE_POWER_OFF_TIMEOUT_SECS: u64 = 60;
/// Where `vm --debug` puts the gdbstub. QEMU binds `tcp::1234` on every
/// interface, and whoever reaches the stub owns the guest's registers and
/// memory, so the default names the loopback address; a wider bind is
/// something the developer types with `--gdb`.
const DEFAULT_GDB_ENDPOINT: &str = "tcp:127.0.0.1:1234";
/// The QEMU chardev the guest's debug serial line is bound to.
const DEBUG_SERIAL_CHARDEV: &str = "helios-debug-serial";
/// The QEMU chardev the guest's runtime `virtio-console` port is bound to.
const VIRTIO_CONSOLE_CHARDEV: &str = "helios-virtio-console";
/// The runtime-directory file holding a raw copy of the debug serial
/// line, host side. `--debug-serial-log` puts it elsewhere.
const DEBUG_SERIAL_LOG_NAME: &str = "debug-serial.log";
/// Longest unix socket path the inspector will hand to QEMU.
///
/// `sockaddr_un::sun_path` holds 108 bytes on Linux and 104 on macOS,
/// the terminator included, so 103 is what fits on either host the
/// inspector runs on. QEMU refuses a longer path rather than truncating
/// it, and it refuses it after the guest image is built.
const UNIX_SOCKET_PATH_MAX: usize = 103;
/// The runtime directory's link to the socket directory the sockets of
/// that VM actually live in.
const SOCKET_DIR_LINK_NAME: &str = "sockets";
const DEBUG_SOCKET_NAME: &str = "debug.sock";
const VIRTIO_CONSOLE_SOCKET_NAME: &str = "console.sock";
const MONITOR_SOCKET_NAME: &str = "monitor.sock";
const QMP_SOCKET_NAME: &str = "qmp.sock";
const VNC_SOCKET_NAME: &str = "vnc.sock";
/// The QEMU IOThread the memory balloon's free-page hint queue runs on.
const BALLOON_IOTHREAD_ID: &str = "balloon-io";
/// How long the guest's reported balloon size has to hold still before a
/// wait calls it settled short of the target it was given.
const BALLOON_STILL_FOR: Duration = Duration::from_secs(10);
/// How often the input gate re-asks the guest while a device it
/// reported is still unclaimed.
const INPUT_CLAIM_POLL_INTERVAL: Duration = Duration::from_millis(200);
/// How much of QEMU's log a failed session quotes.
///
/// The log holds QEMU's own stdout and stderr and stays small, because
/// the guest console goes to the serial socket instead; the cap is there
/// so a `-d` trace run cannot bury the error that matters.
const QEMU_REPORT_TAIL_BYTES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VmArch {
    Aarch64,
    Riscv64,
    X86_64,
}

impl VmArch {
    fn profile(self) -> &'static VmProfile {
        match self {
            Self::Aarch64 => &AARCH64_VIRT_HVF_PROFILE,
            Self::Riscv64 => &RISCV64_VM_PROFILE,
            Self::X86_64 => &X86_64_VM_PROFILE,
        }
    }

    /// The cargo arguments that rebuild the standard crates (and enable a
    /// custom target spec) this architecture's kernel is compiled against, or
    /// none when the precompiled ones are used.
    ///
    /// The aarch64 kernel is compiled with `-Zbranch-protection=pac-ret`
    /// (`.cargo/config.toml`), which rustc treats as a target modifier: it
    /// refuses to link a crate built with the flag against a `core`,
    /// `alloc` or `compiler_builtins` built without it, and the sysroot
    /// ships only the latter. The x86-64 kernel uses the custom hard-float
    /// legacy-SSE2 target spec `x86/x86_64-helios-none.json`, which likewise
    /// has no precompiled sysroot and requires `-Zjson-target-spec`.
    fn build_std_arguments(self) -> &'static [&'static str] {
        match self {
            Self::Aarch64 => &["-Zbuild-std=core,alloc"],
            Self::X86_64 => &["-Zbuild-std=core,alloc", "-Zjson-target-spec"],
            Self::Riscv64 => &[],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmBootArtifactKind {
    LimineUefiDiskImage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmConsoleProfile {
    SerialUnixSocket,
}

/// How a profile attaches the guest's runtime `virtio-console` device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmVirtioConsoleProfile {
    VirtioSerialMmio,
    VirtioSerialPci,
}

/// How a profile attaches the image the guest firmware boots from.
///
/// Only the profiles whose boot artifact is a disk image have one; the
/// guest kernel never writes to it, and on the arches where it is visible
/// at all it is told apart from the scratch disk by its serial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmBootDiskProfile {
    VirtioPci,
}

/// How a profile attaches the scratch disk the guest kernel owns.
///
/// Every profile has one: the kernel identifies it by the
/// [`DATA_DISK_SERIAL`] serial and proves it round-trips at boot, so a
/// guest booted without it cannot bring its block device up at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmDataDiskProfile {
    VirtioMmio,
    VirtioPci,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmHostShareProfile {
    Virtio9pMmio,
    Virtio9pPci,
}

/// What the guest may do to the directory `--shared-dir` exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum HostShareAccess {
    /// QEMU refuses every write the guest sends.
    ReadOnly,
    /// The guest can create, rewrite and delete files in the host directory.
    ReadWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmWatchdogProfile {
    I6300Esb,
}

/// How a profile exposes the guest's entropy device.
///
/// Every profile has one: the kernel's root DRBG treats it as its
/// continuous source, and a guest booted without it would run the whole
/// session on nothing but its boot seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmEntropyProfile {
    VirtioRngMmio,
    VirtioRngPci,
}

/// How a profile exposes the guest's memory balloon.
///
/// Every profile has one: the balloon is the only way a host resizes a
/// running guest's memory, and free-page reporting is what lets the host
/// reclaim what the guest is not using, so a guest booted without it
/// would hold its whole `-m` allocation resident forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmBalloonProfile {
    VirtioBalloonMmio,
    VirtioBalloonPci,
}

/// How a profile exposes the guest's display adapter.
///
/// Attached only when a session asks for the desktop devices: a guest
/// that draws nothing has no use for a scanout, and every lane that does
/// not ask for one boots the machine it booted before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmDisplayProfile {
    Mmio,
    Pci,
    /// The GL device: the same transport carrying a virglrenderer or
    /// Venus renderer behind it.
    GlMmio,
    GlPci,
    /// The rutabaga-gfx device: gfxstream and Venus capsets without a
    /// host GL context.
    RutabagaMmio,
    RutabagaPci,
}

impl VmDisplayProfile {
    /// Whether the device this profile names sits on the PCI bus.
    const fn is_pci(self) -> bool {
        matches!(self, Self::Pci | Self::GlPci | Self::RutabagaPci)
    }

    /// The same transport carrying the renderer the session asked for.
    const fn with_renderer(self, renderer: VmGpuRenderer) -> Self {
        match (self.is_pci(), renderer) {
            (false, VmGpuRenderer::Gl) => Self::GlMmio,
            (true, VmGpuRenderer::Gl) => Self::GlPci,
            (false, VmGpuRenderer::Rutabaga) => Self::RutabagaMmio,
            (true, VmGpuRenderer::Rutabaga) => Self::RutabagaPci,
        }
    }
}

/// Which renderer a desktop machine's GPU speaks to the guest's 3D
/// contexts, when a session asks for one.
///
/// The values are QEMU's own device families rather than invented
/// names: a renderer this host's QEMU was not built with is refused by
/// QEMU, naming itself, rather than swapped for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VmGpuRenderer {
    /// `virtio-gpu-gl` with `venus=on`: Venus through virglrenderer.
    #[value(name = "virtio-gpu-gl")]
    #[serde(rename = "virtio-gpu-gl")]
    Gl,
    /// `virtio-gpu-rutabaga` with `venus=on` and `gfxstream-vulkan=on`:
    /// both renderer capsets rutabaga-gfx can publish.
    #[value(name = "virtio-gpu-rutabaga")]
    #[serde(rename = "virtio-gpu-rutabaga")]
    Rutabaga,
}

/// A renderer a session asked for, and what the machine around it needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VmRendererConfig {
    kind: VmGpuRenderer,
    /// The size of the host-visible aperture a mappable blob is placed
    /// in, in QEMU's size syntax (`256M`, `4G`): the most renderer
    /// memory the guest can map at once.
    hostmem: String,
}

impl VmRendererConfig {
    /// The aperture a session gets when it names a renderer and no size.
    /// QEMU's own `hostmem` default is zero (`DEFINE_PROP_SIZE("hostmem",
    /// …, 0)` in `hw/display/virtio-gpu.c`), which leaves no aperture at
    /// all, so a renderer session always names one; 256M is the low end
    /// of the range QEMU's `docs/system/devices/virtio/virtio-gpu.rst`
    /// gives for Venus ("typically between 256M and 8G").
    const DEFAULT_HOSTMEM: &'static str = "256M";
}

/// How a profile exposes the guest's keyboard, tablet and mouse.
///
/// The three arrive together because they are one desktop's input: the
/// tablet is what an absolute pointer event moves, the mouse is what a
/// relative one moves, and a guest given only one of them would silently
/// ignore half of an input script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmInputProfile {
    VirtioInputMmio,
    VirtioInputPci,
}

/// How a profile exposes the guest's sound device.
///
/// Attached only when a session names a host audio backend, because the
/// device is created against one: QEMU refuses a virtio-sound device
/// whose `audiodev` names nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmSoundProfile {
    VirtioSoundMmio,
    VirtioSoundPci,
}

/// How a profile exposes the guest's vsock transport.
///
/// Unlike the other devices this one is optional at run time as well as
/// per profile: the backend is `vhost-vsock`, which exists only where
/// the host kernel provides `/dev/vhost-vsock`, so a session asks for it
/// explicitly and the inspector refuses rather than silently omitting
/// the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmVsockProfile {
    VhostVsockMmio,
    VhostVsockPci,
}

/// Which cargo profile the guest wasm programs in bootfs are built or fetched
/// from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum GuestProgramsProfile {
    Debug,
    Release,
}

impl GuestProgramsProfile {
    fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release => "release",
        }
    }
}

/// Which transport carries the inspector RPC to the guest debugger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VmRpcTransport {
    /// The debug serial line, shared with the guest console.
    #[default]
    Serial,
    /// A vsock connection to the guest debugger, leaving the serial line
    /// to the console alone. Requires a host that can provide a vsock
    /// device; the session fails rather than falling back.
    Vsock,
}

/// Which build of the kernel image a session boots.
///
/// The five are exclusive by construction rather than by a rule spread over
/// booleans: each names one cargo profile, one `target/<triple>/` directory,
/// and whether the image carries LLVM instrumentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum KernelBuildProfile {
    /// Cargo's `dev` profile, the default.
    #[default]
    Debug,
    /// `kernel-debug`: debuginfo and unstripped symbols for GDB and LLDB.
    KernelDebug,
    /// `kernel-release`: the optimised image, `release` plus fat LTO and
    /// one codegen unit (`Cargo.toml`). The host tools built beside it
    /// stay on `release`; [`Self::host`] is that distinction.
    Release,
    /// `profile-generate`: `kernel-release` plus `-C profile-generate`,
    /// the image a PGO collection boots (docs/pgo.md).
    ProfileGenerate,
    /// `profile-use`: `kernel-release` plus `-C profile-use`, the image a
    /// collected profile optimises (docs/pgo.md). The profile itself is
    /// named by [`KernelBuildSpec::profile_use`]: a build kind says what
    /// kind of build it is, and two PGO kernels from two profiles are the
    /// same kind of build.
    ProfileUse,
}

impl KernelBuildProfile {
    /// The `target/<triple>/` subdirectory the artifacts land in.
    fn directory(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::KernelDebug => "kernel-debug",
            Self::Release => "kernel-release",
            Self::ProfileGenerate => "profile-generate",
            Self::ProfileUse => "profile-use",
        }
    }

    /// Whether the guest image this profile builds is an optimised one.
    fn optimised(self) -> bool {
        matches!(
            self,
            Self::Release | Self::ProfileGenerate | Self::ProfileUse
        )
    }

    /// Whether the image carries LLVM instrumentation.
    fn instrumented(self) -> bool {
        matches!(self, Self::ProfileGenerate)
    }

    /// Whether [`x86_image_audit`] runs on this profile's x86 image: only the
    /// images the inspector boots for measurement or shipping.
    fn audited_for_legacy_encoding(self) -> bool {
        match self {
            Self::Release | Self::ProfileUse => true,
            Self::Debug | Self::KernelDebug | Self::ProfileGenerate => false,
        }
    }

    /// The profile the guest programs of the bootfs are built with.
    ///
    /// `helios-cli kernel-prebuild` knows two: an optimised one and a
    /// debug one. Nothing instruments the guest programs — the profile
    /// being collected is the kernel's — so an instrumented kernel boots
    /// the same optimised user space a release kernel does.
    fn guest_programs(self) -> &'static str {
        if self.optimised() { "release" } else { "debug" }
    }

    /// The profile the host tools built alongside the guest use. They are
    /// never instrumented — nothing profiles the inspector — and never
    /// whole-program optimised — nothing times it — so they stay in the
    /// two directories a host build ever uses.
    fn host(self) -> HostBuildProfile {
        if self.optimised() {
            HostBuildProfile::Release
        } else {
            HostBuildProfile::Debug
        }
    }
}

/// Which build of the host tools (`helios-cli`, `helios-inspector`) a
/// kernel build compiles beside the image.
///
/// A type of its own rather than two of [`KernelBuildProfile`]'s variants,
/// because the two do not share a cargo profile: the kernel's optimised
/// build is `kernel-release`, and a host tool asked to build under it
/// would pay a fat-LTO link on every check for no measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostBuildProfile {
    /// Cargo's `dev` profile.
    Debug,
    /// Cargo's `release` profile.
    Release,
}

impl HostBuildProfile {
    /// The `target/` subdirectory the tools land in.
    fn directory(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release => "release",
        }
    }

    /// The cargo invocation that builds a host tool under this profile.
    fn cargo_build_command(self, repo_root: &Path) -> Command {
        let mut command = Command::new("cargo");
        command.current_dir(repo_root).arg("build");
        if self == Self::Release {
            command.arg("--release");
        }
        command
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VmProfile {
    arch: VmArch,
    qemu_bin: &'static str,
    cargo_target: &'static str,
    /// Path (relative to the workspace root) to a custom target spec JSON
    /// passed to `cargo --target`, or `None` for a built-in target triple.
    target_spec: Option<&'static str>,
    machine: &'static str,
    kernel_artifact_name: &'static str,
    default_smp: u16,
    default_memory: &'static str,
    default_bios: Option<&'static str>,
    default_accel: &'static [&'static str],
    default_cpu: Option<&'static str>,
    boot_artifact: VmBootArtifactKind,
    console: VmConsoleProfile,
    virtio_console: VmVirtioConsoleProfile,
    network: Option<VmNetworkProfile>,
    boot_disk: Option<VmBootDiskProfile>,
    data_disk: VmDataDiskProfile,
    host_share: Option<VmHostShareProfile>,
    watchdog: Option<VmWatchdogProfile>,
    entropy: VmEntropyProfile,
    /// Whether this machine can carry QEMU's `vmgenid` device, which
    /// publishes the VM Generation ID through an ACPI SSDT. Only the x86
    /// machines build that table; `virt` on aarch64 and riscv64 has none.
    vm_generation_id: bool,
    /// The `-machine` option list that makes this machine publish ACPI
    /// tables instead of a device tree, when it can publish both.
    acpi_machine: Option<&'static str>,
    /// The translation unit this machine can put its virtio devices
    /// behind, if any.
    iommu: Option<VmIommuProfile>,
    balloon: VmBalloonProfile,
    /// How this profile would attach a display adapter, its input
    /// devices and its sound device, when a session asks for the desktop
    /// (`--desktop`) or names an audio backend (`--audiodev`).
    display: VmDisplayProfile,
    input: VmInputProfile,
    sound: VmSoundProfile,
    /// How this profile would attach a vsock device, when a session asks
    /// for the vsock RPC transport.
    vsock: VmVsockProfile,
    /// The TPM front end this profile attaches when a session asks for a
    /// TPM (`--tpm`); `None` where the kernel takes no measured-boot
    /// device.
    tpm: Option<VmTpmProfile>,
    /// Linker script fragment that places this target's LLVM
    /// instrumentation sections, for `--profile-generate` builds.
    ///
    /// `x86_64-helios-none` has none: it links with LLD's own layout,
    /// which places the `__llvm_prf_*` sections as ordinary orphans, keeps
    /// them under `--gc-sections` because their `__start_`/`__stop_`
    /// symbols are referenced, and synthesises those symbols itself. The
    /// two targets that bring their own linker script have to say where
    /// the sections go, or the counters land outside the image the boot
    /// code loads (docs/pgo.md).
    profile_generate_linker_script: Option<&'static str>,
    /// Whether a `--release` kernel for this target is built against the
    /// fetched kernel profile (`docs/pgo.md`, #226, #313).
    ///
    /// Performance is measured on one architecture (AGENTS.md §3.6), and
    /// it is the one whose releases carry a profile: on the others a
    /// release build is a plain release build, because there is no
    /// profile of that target to spend and a `.profdata` carries the
    /// function hashes of the target it was collected on.
    release_kernel_profile: bool,
}

impl VmProfile {
    /// The `--target` argument passed to `cargo`: the custom target spec JSON
    /// path when this profile defines one, otherwise the built-in triple.
    const fn cargo_target_argument(&self) -> &'static str {
        match self.target_spec {
            Some(spec) => spec,
            None => self.cargo_target,
        }
    }

    /// Promotes every memory-mapped virtio device in this profile onto the
    /// PCI bus when `--iommu` is enabled.
    ///
    /// `virtio-iommu-pci` translates PCI endpoints only: default non-IOMMU
    /// boots on aarch64 and riscv64 keep their existing virtio-mmio layout,
    /// while `--iommu` moves every virtio device onto PCI with
    /// `disable-legacy=on,iommu_platform=on`.
    const fn for_iommu(self, iommu: bool) -> Self {
        if !iommu {
            return self;
        }
        Self {
            virtio_console: match self.virtio_console {
                VmVirtioConsoleProfile::VirtioSerialMmio => VmVirtioConsoleProfile::VirtioSerialPci,
                VmVirtioConsoleProfile::VirtioSerialPci => VmVirtioConsoleProfile::VirtioSerialPci,
            },
            network: match self.network {
                Some(VmNetworkProfile::VirtioMmio) => Some(VmNetworkProfile::VirtioPci),
                other => other,
            },
            data_disk: match self.data_disk {
                VmDataDiskProfile::VirtioMmio => VmDataDiskProfile::VirtioPci,
                VmDataDiskProfile::VirtioPci => VmDataDiskProfile::VirtioPci,
            },
            host_share: match self.host_share {
                Some(VmHostShareProfile::Virtio9pMmio) => Some(VmHostShareProfile::Virtio9pPci),
                other => other,
            },
            entropy: match self.entropy {
                VmEntropyProfile::VirtioRngMmio => VmEntropyProfile::VirtioRngPci,
                VmEntropyProfile::VirtioRngPci => VmEntropyProfile::VirtioRngPci,
            },
            balloon: match self.balloon {
                VmBalloonProfile::VirtioBalloonMmio => VmBalloonProfile::VirtioBalloonPci,
                VmBalloonProfile::VirtioBalloonPci => VmBalloonProfile::VirtioBalloonPci,
            },
            display: match self.display {
                VmDisplayProfile::Mmio => VmDisplayProfile::Pci,
                VmDisplayProfile::GlMmio => VmDisplayProfile::GlPci,
                VmDisplayProfile::RutabagaMmio => VmDisplayProfile::RutabagaPci,
                other => other,
            },
            input: match self.input {
                VmInputProfile::VirtioInputMmio => VmInputProfile::VirtioInputPci,
                VmInputProfile::VirtioInputPci => VmInputProfile::VirtioInputPci,
            },
            sound: match self.sound {
                VmSoundProfile::VirtioSoundMmio => VmSoundProfile::VirtioSoundPci,
                VmSoundProfile::VirtioSoundPci => VmSoundProfile::VirtioSoundPci,
            },
            vsock: match self.vsock {
                VmVsockProfile::VhostVsockMmio => VmVsockProfile::VhostVsockPci,
                VmVsockProfile::VhostVsockPci => VmVsockProfile::VhostVsockPci,
            },
            ..self
        }
    }
}

/// The `virt` machine as the aarch64 kernel boots it by default: EDK2
/// installs the FDT configuration table only when it is not also
/// publishing ACPI tables, so the device-tree description needs ACPI
/// turned off.
const AARCH64_VIRT_MACHINE: &str = "virt,gic-version=3,acpi=off";

/// The same machine publishing ACPI tables instead, which is what
/// `--acpi` selects and what every Arm server platform looks like. The
/// kernel then takes its whole description from the MADT, the SPCR and
/// the DSDT.
const AARCH64_VIRT_ACPI_MACHINE: &str = "virt,gic-version=3,acpi=on";

const AARCH64_VIRT_HVF_PROFILE: VmProfile = VmProfile {
    arch: VmArch::Aarch64,
    qemu_bin: DEFAULT_AARCH64_QEMU_BIN,
    cargo_target: "aarch64-unknown-none",
    target_spec: None,
    machine: AARCH64_VIRT_MACHINE,
    kernel_artifact_name: "helios-kernel",
    default_smp: DEFAULT_AARCH64_SMP,
    default_memory: DEFAULT_AARCH64_MEMORY,
    default_bios: None,
    default_accel: &["hvf", "kvm"],
    default_cpu: Some("host"),
    boot_artifact: VmBootArtifactKind::LimineUefiDiskImage,
    console: VmConsoleProfile::SerialUnixSocket,
    virtio_console: VmVirtioConsoleProfile::VirtioSerialMmio,
    network: Some(VmNetworkProfile::VirtioMmio),
    boot_disk: Some(VmBootDiskProfile::VirtioPci),
    data_disk: VmDataDiskProfile::VirtioMmio,
    host_share: Some(VmHostShareProfile::Virtio9pMmio),
    watchdog: Some(VmWatchdogProfile::I6300Esb),
    entropy: VmEntropyProfile::VirtioRngMmio,
    vm_generation_id: false,
    acpi_machine: Some(AARCH64_VIRT_ACPI_MACHINE),
    iommu: Some(VmIommuProfile::VirtioIommuPci),
    balloon: VmBalloonProfile::VirtioBalloonMmio,
    display: VmDisplayProfile::Mmio,
    input: VmInputProfile::VirtioInputMmio,
    sound: VmSoundProfile::VirtioSoundMmio,
    vsock: VmVsockProfile::VhostVsockMmio,
    tpm: Some(VmTpmProfile::TisMmio),
    profile_generate_linker_script: Some("aarch64/profile-generate.ld"),
    release_kernel_profile: false,
};

#[cfg(test)]
const AARCH64_VIRT_TCG_PROFILE: VmProfile = VmProfile {
    arch: VmArch::Aarch64,
    qemu_bin: DEFAULT_AARCH64_QEMU_BIN,
    cargo_target: "aarch64-unknown-none",
    target_spec: None,
    machine: AARCH64_VIRT_MACHINE,
    kernel_artifact_name: "helios-kernel",
    default_smp: DEFAULT_AARCH64_SMP,
    default_memory: DEFAULT_AARCH64_MEMORY,
    default_bios: None,
    default_accel: &["tcg"],
    default_cpu: Some("max"),
    boot_artifact: VmBootArtifactKind::LimineUefiDiskImage,
    console: VmConsoleProfile::SerialUnixSocket,
    virtio_console: VmVirtioConsoleProfile::VirtioSerialMmio,
    network: Some(VmNetworkProfile::VirtioMmio),
    boot_disk: Some(VmBootDiskProfile::VirtioPci),
    data_disk: VmDataDiskProfile::VirtioMmio,
    host_share: Some(VmHostShareProfile::Virtio9pMmio),
    watchdog: Some(VmWatchdogProfile::I6300Esb),
    entropy: VmEntropyProfile::VirtioRngMmio,
    vm_generation_id: false,
    acpi_machine: Some(AARCH64_VIRT_ACPI_MACHINE),
    iommu: Some(VmIommuProfile::VirtioIommuPci),
    balloon: VmBalloonProfile::VirtioBalloonMmio,
    display: VmDisplayProfile::Mmio,
    input: VmInputProfile::VirtioInputMmio,
    sound: VmSoundProfile::VirtioSoundMmio,
    vsock: VmVsockProfile::VhostVsockMmio,
    tpm: Some(VmTpmProfile::TisMmio),
    profile_generate_linker_script: Some("aarch64/profile-generate.ld"),
    release_kernel_profile: false,
};

const RISCV64_VM_PROFILE: VmProfile = VmProfile {
    arch: VmArch::Riscv64,
    qemu_bin: DEFAULT_RISCV_QEMU_BIN,
    cargo_target: "riscv64gc-unknown-none-elf",
    target_spec: None,
    machine: "virt,acpi=off",
    kernel_artifact_name: "helios-kernel",
    default_smp: DEFAULT_RISCV_SMP,
    default_memory: DEFAULT_RISCV_MEMORY,
    default_bios: None,
    default_accel: &[],
    default_cpu: None,
    boot_artifact: VmBootArtifactKind::LimineUefiDiskImage,
    console: VmConsoleProfile::SerialUnixSocket,
    virtio_console: VmVirtioConsoleProfile::VirtioSerialMmio,
    network: Some(VmNetworkProfile::VirtioMmio),
    boot_disk: Some(VmBootDiskProfile::VirtioPci),
    data_disk: VmDataDiskProfile::VirtioMmio,
    host_share: Some(VmHostShareProfile::Virtio9pMmio),
    watchdog: Some(VmWatchdogProfile::I6300Esb),
    entropy: VmEntropyProfile::VirtioRngMmio,
    vm_generation_id: false,
    acpi_machine: None,
    iommu: Some(VmIommuProfile::VirtioIommuPci),
    balloon: VmBalloonProfile::VirtioBalloonMmio,
    display: VmDisplayProfile::Mmio,
    input: VmInputProfile::VirtioInputMmio,
    sound: VmSoundProfile::VirtioSoundMmio,
    vsock: VmVsockProfile::VhostVsockMmio,
    tpm: Some(VmTpmProfile::TisMmio),
    profile_generate_linker_script: Some("riscv/profile-generate.ld"),
    release_kernel_profile: false,
};

const X86_64_VM_PROFILE: VmProfile = VmProfile {
    arch: VmArch::X86_64,
    qemu_bin: DEFAULT_X86_QEMU_BIN,
    cargo_target: "x86_64-helios-none",
    target_spec: Some("x86/x86_64-helios-none.json"),
    machine: "q35",
    kernel_artifact_name: "helios-kernel",
    default_smp: DEFAULT_X86_SMP,
    default_memory: DEFAULT_X86_MEMORY,
    default_bios: None,
    default_accel: &["kvm"],
    default_cpu: Some("host"),
    boot_artifact: VmBootArtifactKind::LimineUefiDiskImage,
    console: VmConsoleProfile::SerialUnixSocket,
    virtio_console: VmVirtioConsoleProfile::VirtioSerialPci,
    network: Some(VmNetworkProfile::VirtioPci),
    boot_disk: Some(VmBootDiskProfile::VirtioPci),
    data_disk: VmDataDiskProfile::VirtioPci,
    host_share: Some(VmHostShareProfile::Virtio9pPci),
    watchdog: Some(VmWatchdogProfile::I6300Esb),
    entropy: VmEntropyProfile::VirtioRngPci,
    vm_generation_id: true,
    acpi_machine: None,
    iommu: Some(VmIommuProfile::VirtioIommuPci),
    balloon: VmBalloonProfile::VirtioBalloonPci,
    display: VmDisplayProfile::Pci,
    input: VmInputProfile::VirtioInputPci,
    sound: VmSoundProfile::VirtioSoundPci,
    vsock: VmVsockProfile::VhostVsockPci,
    tpm: Some(VmTpmProfile::Crb),
    profile_generate_linker_script: None,
    // The one architecture performance is measured on, and the one
    // release.yml collects and publishes a profile for.
    release_kernel_profile: true,
};

/// Virtqueue ring layout the inspector asks every virtio device for.
///
/// QEMU offers the packed ring only when the device is created with
/// `packed=on`, so exercising that layout is a property of how the VM is
/// built rather than something the guest can choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
pub(crate) enum VirtioRingLayout {
    #[default]
    Split,
    Packed,
}

/// Whether the inspector asks every virtio device to use buffers in the
/// order the driver made them available.
///
/// QEMU offers VIRTIO_F_IN_ORDER only when the device is created with
/// `in_order=on`, so like the ring layout this is a property of how the
/// VM is built rather than something the guest can choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
pub(crate) enum VirtioCompletionOrder {
    #[default]
    Unordered,
    InOrder,
}

/// Whether the machine's virtio-PCI devices sit behind its
/// virtio-iommu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VirtioPlatformAccess {
    /// The device issues physical addresses.
    #[default]
    Direct,
    /// The device is an endpoint of the machine's translation unit and
    /// issues addresses that unit translates.
    Confined,
}

/// The behaviour every virtio device the inspector creates is asked for:
/// its virtqueue layout, and whether its DMA goes through the machine's
/// translation unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(crate) struct VirtioDeviceProfile {
    ring: VirtioRingLayout,
    completion: VirtioCompletionOrder,
    access: VirtioPlatformAccess,
}

impl VirtioDeviceProfile {
    /// Adds the device properties that select this profile to a device
    /// option list.
    fn apply(self, options: &mut QemuOptions) {
        if self.ring == VirtioRingLayout::Packed {
            options.set("packed", "on");
        }
        if self.completion == VirtioCompletionOrder::InOrder {
            options.set("in_order", "on");
        }
    }

    /// As [`Self::apply`], for a device on the PCI bus the machine's
    /// translation unit protects.
    ///
    /// Only a PCI endpoint can be confined, and only a
    /// non-transitional function offers VIRTIO_F_ACCESS_PLATFORM at
    /// all, so a confined device is created with the legacy interface
    /// disabled.
    pub(crate) fn apply_pci(self, options: &mut QemuOptions) {
        self.apply(options);
        if self.access == VirtioPlatformAccess::Confined {
            options.set("disable-legacy", "on");
            options.set("iommu_platform", "on");
        }
    }
}

/// How a machine profile attaches its translation unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmIommuProfile {
    /// The virtio-iommu function of a PCI machine. virtio-iommu can
    /// only protect PCI endpoints, so a machine whose virtio devices are
    /// memory-mapped has no profile here at all.
    VirtioIommuPci,
}

/// How the host backs the guest's RAM — `--guest-ram`.
///
/// QEMU maps guest RAM lazily, so the guest's first store to each page
/// takes a host page fault, and only a guest booted that way pays it.
/// The Fedora baseline the benchmarks compare against boots with its RAM
/// preallocated (`guest_ram_backend` in
/// `tools/wasi-apps/fedora_qemu_baseline.py`), and a comparison between a
/// guest that faults its memory in and one that does not measures the
/// host's fault path as much as either kernel (#491).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VmGuestRam {
    /// QEMU's own default: anonymous memory mapped on first touch.
    #[default]
    Lazy,
    /// A `memory-backend-ram` populated before the first guest
    /// instruction, wired as the machine's memory backend.
    Prealloc,
}

/// Whether the aarch64 `virt` machine is given Arm allocation-tag
/// storage (`-machine …,mte=on`).
///
/// QEMU provides tag storage under TCG, refuses it under HVF, and under
/// KVM only on a host whose KVM supports it, so a session that does not
/// say resolves to on for TCG and off for the native accelerators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VmMte {
    On,
    Off,
}

/// The `-object` id of the guest RAM backend, which the machine
/// names as its memory backend. It is the id the Fedora baseline gives
/// its own (`GUEST_RAM_ID` in `tools/wasi-apps/fedora_qemu_baseline.py`),
/// so the two guests' backends render alike.
const GUEST_RAM_ID: &str = "guest-ram";

/// The guest RAM backing a session boots with, resolved against the
/// host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "backing", rename_all = "kebab-case")]
pub(crate) enum ResolvedGuestRam {
    Lazy,
    Prealloc {
        /// The threads QEMU populates the range with: one per host
        /// processor this process may run on, the rule the Fedora
        /// baseline applies with `os.cpu_count()`.
        prealloc_threads: NonZeroUsize,
    },
}

impl ResolvedGuestRam {
    fn resolve(guest_ram: VmGuestRam) -> Result<Self, VmConfigError> {
        match guest_ram {
            VmGuestRam::Lazy => Ok(Self::Lazy),
            VmGuestRam::Prealloc => std::thread::available_parallelism()
                .map(|prealloc_threads| Self::Prealloc { prealloc_threads })
                .map_err(|source| VmConfigError::PreallocThreads { source }),
        }
    }
}

/// What a session's guest RAM is made of: the kind of `-object` and how
/// it is populated. One backend carries it on an ordinary machine, and
/// each node's backend on a NUMA machine.
///
/// A renderer session's RAM is a shared memfd: a guest blob reaches the
/// host as a dmabuf QEMU builds out of the RAM block's file descriptor
/// (`virtio_gpu_create_udmabuf` in `hw/display/virtio-gpu-udmabuf.c`,
/// which gives up on a block with none), and a blob scanout of one needs
/// that dmabuf. `--guest-ram prealloc` populates the backend before the
/// first guest instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GuestRamBacking {
    shared_memfd: bool,
    guest_ram: ResolvedGuestRam,
}

impl GuestRamBacking {
    fn of(command: &ResolvedVmCommand) -> Self {
        Self {
            shared_memfd: command.renderer.is_some(),
            guest_ram: command.guest_ram,
        }
    }

    /// Whether this is what QEMU gives a machine that names no backend:
    /// anonymous memory, mapped lazily.
    fn is_qemu_default(self) -> bool {
        !self.shared_memfd && self.guest_ram == ResolvedGuestRam::Lazy
    }

    /// The `-object` named `id` that backs `size` of guest RAM this way.
    fn backend(self, id: impl std::fmt::Display, size: impl std::fmt::Display) -> QemuOptions {
        let mut backend = QemuOptions::new(if self.shared_memfd {
            "memory-backend-memfd"
        } else {
            "memory-backend-ram"
        });
        backend.set("id", id).set("size", size);
        if self.shared_memfd {
            backend.set("share", "on");
        }
        if let ResolvedGuestRam::Prealloc { prealloc_threads } = self.guest_ram {
            backend
                .set("prealloc", "on")
                .set("prealloc-threads", prealloc_threads);
        }
        backend
    }
}

/// The host display backend QEMU opens for the session.
///
/// `none` is the default and what every existing lane boots: the
/// machine still has whatever display device the session attached, and
/// its scanout is read through QMP rather than shown. A backend this
/// host's QEMU was not built with is refused by QEMU, naming itself;
/// nothing here substitutes another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VmDisplayBackend {
    #[default]
    None,
    Cocoa,
    Gtk,
    Sdl,
    /// A headless EGL surface: how a Linux runner with no window system
    /// gives a virtio-gpu-gl device the GL context Venus renders
    /// through.
    EglHeadless,
}

impl VmDisplayBackend {
    /// The token QEMU's `-display` takes.
    ///
    /// `renderer` is whether the session's GPU carries one: a GL device
    /// has no context to render into on a headless backend unless the
    /// display is asked for one, so `egl-headless` becomes
    /// `egl-headless,gl=on` only then. Every other token is unchanged —
    /// `none` stays `none`, and the windowed backends carry no `gl`
    /// flag because QEMU derives it from the device.
    fn token(self, renderer: Option<VmGpuRenderer>) -> &'static str {
        match self {
            Self::None => "none",
            Self::Cocoa => "cocoa",
            Self::Gtk => "gtk",
            Self::Sdl => "sdl",
            Self::EglHeadless if renderer.is_some() => "egl-headless,gl=on",
            Self::EglHeadless => "egl-headless",
        }
    }

    /// The host window backend `--gui` opens when `--display` is omitted.
    fn native_for_host(host_os: &str) -> Self {
        match host_os {
            "macos" => Self::Cocoa,
            _ => Self::Gtk,
        }
    }
}

/// Resolves the QEMU `-display` backend from `--gui` and `--display`.
fn resolve_display_backend(
    gui: bool,
    explicit: Option<VmDisplayBackend>,
    host_os: &str,
) -> Result<VmDisplayBackend, VmConfigError> {
    match (gui, explicit) {
        (true, Some(VmDisplayBackend::None)) => Err(VmConfigError::GuiWithDisplayNone),
        (true, Some(backend)) => Ok(backend),
        (true, None) => Ok(VmDisplayBackend::native_for_host(host_os)),
        (false, explicit) => Ok(explicit.unwrap_or_default()),
    }
}

/// The host audio backend the guest's sound device plays into.
///
/// `none` attaches no sound device at all, which is what every lane that
/// does not ask for audio boots. `wav` writes the guest's playback to a
/// file and needs no host audio at all, so it is the sink a headless
/// runner records with; anything else names a backend of the host's own
/// and is QEMU's to refuse.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub(crate) enum VmAudioDev {
    #[default]
    None,
    Wav {
        path: PathBuf,
    },
    Host {
        backend: String,
    },
}

/// Why `--audiodev` does not name a backend QEMU could be handed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AudioDevError {
    #[error("--audiodev wav needs the file to write: pass --audiodev wav:<path>")]
    WavWithoutPath,
    #[error(
        "--audiodev {text:?} is not a backend name: QEMU names them in one word, like \
         `coreaudio`, `pa` or `alsa`, and `wav:<path>` writes to a file"
    )]
    NotABackendName { text: String },
}

impl VmAudioDev {
    /// The identifier the sound device names its backend by.
    const ID: &'static str = "snd0";

    fn parse(text: &str) -> Result<Self, AudioDevError> {
        if text == "none" {
            return Ok(Self::None);
        }
        if let Some(path) = text.strip_prefix("wav:") {
            if path.is_empty() {
                return Err(AudioDevError::WavWithoutPath);
            }
            return Ok(Self::Wav {
                path: PathBuf::from(path),
            });
        }
        // A backend whose name carries a comma or an equals sign would
        // smuggle further options into the `-audiodev` list; QEMU's own
        // names never do.
        let named = !text.is_empty()
            && text
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-');
        if !named {
            return Err(AudioDevError::NotABackendName {
                text: text.to_owned(),
            });
        }
        Ok(Self::Host {
            backend: text.to_owned(),
        })
    }

    /// The `-audiodev` option list QEMU creates the backend from, or
    /// `None` when the session asked for no sound at all.
    fn options(&self) -> Option<QemuOptions> {
        let mut options = match self {
            Self::None => return None,
            Self::Wav { path } => {
                let mut options = QemuOptions::new("wav");
                options.set("path", path.display());
                options
            }
            Self::Host { backend } => QemuOptions::new(backend.clone()),
        };
        options.set("id", Self::ID);
        Some(options)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct VmConfigFile {
    #[serde(default)]
    pub(crate) arch: Option<VmArch>,
    #[serde(default)]
    pub(crate) rpc_transport: Option<VmRpcTransport>,
    #[serde(default)]
    pub(crate) vsock_cid: Option<u32>,
    #[serde(default)]
    pub(crate) debug: Option<bool>,
    #[serde(default)]
    pub(crate) release: Option<bool>,
    #[serde(default)]
    pub(crate) profile_generate: Option<bool>,
    #[serde(default)]
    pub(crate) profile_use: Option<PathBuf>,
    #[serde(default)]
    pub(crate) kernel_debug: Option<bool>,
    #[serde(default)]
    pub(crate) qemu_bin: Option<PathBuf>,
    #[serde(default)]
    pub(crate) kernel: Option<PathBuf>,
    #[serde(default)]
    pub(crate) bootfs: Option<PathBuf>,
    #[serde(default)]
    pub(crate) smp: Option<u16>,
    #[serde(default)]
    pub(crate) max_processors: Option<u16>,
    #[serde(default)]
    pub(crate) memory: Option<String>,
    #[serde(default)]
    pub(crate) numa_nodes: Option<u16>,
    #[serde(default)]
    pub(crate) numa_distance: Option<u8>,
    #[serde(default)]
    pub(crate) guest_ram: Option<VmGuestRam>,
    #[serde(default)]
    pub(crate) bios: Option<String>,
    #[serde(default)]
    pub(crate) baud: Option<u32>,
    #[serde(default)]
    pub(crate) cpu: Option<String>,
    #[serde(default)]
    pub(crate) accel: Vec<String>,
    #[serde(default)]
    pub(crate) shared_dir: Option<PathBuf>,
    #[serde(default)]
    pub(crate) gdb: Option<String>,
    #[serde(default)]
    pub(crate) gdb_wait: Option<bool>,
    #[serde(default)]
    pub(crate) monitor: Option<String>,
    #[serde(default)]
    pub(crate) qmp: Option<String>,
    #[serde(default)]
    pub(crate) qemu_log: Option<PathBuf>,
    #[serde(default)]
    pub(crate) debug_serial_log: Option<PathBuf>,
    #[serde(default)]
    pub(crate) qemu_trace: Vec<String>,
    #[serde(default)]
    pub(crate) qemu_trace_log: Option<PathBuf>,
    #[serde(default)]
    pub(crate) qemu_arg: Vec<String>,
    #[serde(default)]
    pub(crate) enable_targets: Vec<String>,
    #[serde(default)]
    pub(crate) boot_programs: Vec<String>,
    #[serde(default)]
    pub(crate) guest_programs_profile: Option<GuestProgramsProfile>,
    #[serde(default)]
    pub(crate) no_compiler_plugin: Option<bool>,
    #[serde(default)]
    pub(crate) runtime_dir: Option<PathBuf>,
    #[serde(default)]
    pub(crate) keep_runtime_dir: Option<bool>,
    #[serde(default)]
    pub(crate) data_disk_size: Option<u64>,
    #[serde(default)]
    pub(crate) hibernate_disk_size: Option<u64>,
    /// `--disk` entries, in the same `<image>,serial=<name>[,readonly]`
    /// form; the command line's are attached after these.
    #[serde(default)]
    pub(crate) disk: Vec<String>,
    #[serde(default)]
    pub(crate) acpi: Option<bool>,
    #[serde(default)]
    pub(crate) iommu: Option<bool>,
    #[serde(default)]
    pub(crate) mte: Option<VmMte>,
    #[serde(default)]
    pub(crate) virtio_packed: Option<bool>,
    #[serde(default)]
    pub(crate) virtio_in_order: Option<bool>,
    #[serde(default)]
    pub(crate) desktop: Option<bool>,
    #[serde(default)]
    pub(crate) gui: Option<bool>,
    #[serde(default)]
    pub(crate) accounts_policy: Option<PathBuf>,
    #[serde(default)]
    pub(crate) no_host_accounts: Option<bool>,
    #[serde(default)]
    pub(crate) console_shell: Option<bool>,
    #[serde(default)]
    pub(crate) display: Option<VmDisplayBackend>,
    #[serde(default)]
    pub(crate) renderer: Option<VmGpuRenderer>,
    #[serde(default)]
    pub(crate) renderer_hostmem: Option<String>,
    #[serde(default)]
    pub(crate) audiodev: Option<String>,
    #[serde(default)]
    pub(crate) tpm: Option<VmTpmBackend>,
    #[serde(default)]
    pub(crate) tpm_state: Option<PathBuf>,
    #[serde(default)]
    pub(crate) network: VmNetworkFile,
}

#[derive(Debug, ClapArgs)]
pub(crate) struct VmCommand {
    #[arg(long, value_enum, default_value_t = VmArch::Riscv64)]
    arch: VmArch,

    /// Enable a practical kernel debugging preset.
    #[arg(long, default_value_t = false, conflicts_with = "release")]
    debug: bool,

    #[arg(long, default_value_t = false)]
    release: bool,

    /// Build an instrumented kernel: release plus `-C profile-generate`,
    /// whose profile the `profile` action collects (docs/pgo.md).
    ///
    /// An instrumented kernel counts every branch it takes, so it is a
    /// collection artifact and never a measurement one.
    #[arg(long, default_value_t = false, conflicts_with_all = ["release", "debug", "kernel_debug"])]
    profile_generate: bool,

    /// Build an optimised kernel from a collected profile: release plus
    /// `-C profile-use=<file>`, where the file is the merged
    /// `.profdata` a `--profile-generate` collection produced
    /// (docs/pgo.md).
    ///
    /// The profile is named, never discovered: a PGO kernel is only as
    /// good as the profile it was built from, so which profile that was
    /// is part of the command that built it.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["debug", "kernel_debug", "profile_generate"])]
    profile_use: Option<PathBuf>,

    /// Build the `--release` kernel of a target whose release builds read
    /// the fetched kernel profile without one: the plain control of a
    /// profile-guided measurement (docs/pgo.md, #322). It lands in the
    /// `kernel-release` directory, where a plain build of any other
    /// target lands. Asking for it on a target that reads no profile is refused,
    /// because there the control and the candidate are one build.
    #[arg(
        long,
        default_value_t = false,
        requires = "release",
        conflicts_with = "profile_use"
    )]
    without_kernel_profile: bool,

    /// Build the kernel with debuginfo and unstripped symbols for GDB/LLDB.
    #[arg(long, default_value_t = false, conflicts_with = "release")]
    kernel_debug: bool,

    #[arg(long)]
    config: Option<PathBuf>,

    #[arg(long)]
    qemu_bin: Option<PathBuf>,

    #[arg(long)]
    kernel: Option<PathBuf>,

    /// The `helios-bootfs` payload the boot protocol hands the kernel —
    /// the file `kernel-prebuild` wrote. Name one explicitly when
    /// `--no-build --kernel` boots an image from outside this checkout.
    #[arg(long)]
    bootfs: Option<PathBuf>,

    /// Sign the boot payload with the Ed25519 secret in this file, and
    /// embed its public half in the kernel, instead of the key a
    /// development build generates in its own build directory. A
    /// release names the key its workflow installed, and CI's boots name
    /// its signing key through the environment; the file is read in
    /// place and never copied into the build directory.
    #[arg(long, value_name = "PATH", env = "HELIOS_ROOT_SECRET_KEY")]
    root_secret_key: Option<PathBuf>,

    #[arg(long)]
    socket: Option<PathBuf>,

    /// Use QEMU stdin/stdout pipes as the debug serial transport.
    #[arg(long, default_value_t = false, conflicts_with_all = ["socket", "serial_pty"])]
    serial_stdio: bool,

    /// Use an inspector-created PTY as the debug serial transport.
    #[arg(long, default_value_t = false, conflicts_with_all = ["socket", "serial_stdio"])]
    serial_pty: bool,

    #[arg(long, default_value_t = false)]
    no_build: bool,

    /// Reuse a prebuilt CI artifact instead of compiling locally (`image`,
    /// `kernel`, or `userspace`). Defaults to `image` when given without a
    /// tier name.
    #[arg(
        long,
        value_enum,
        num_args = 0..=1,
        default_missing_value = "image",
        value_name = "TIER"
    )]
    prebuilt: Option<VmPrebuiltMode>,

    /// Fetch the `--prebuilt` artifact from this specific GitHub Actions run ID.
    #[arg(
        long,
        value_name = "RUN_ID",
        requires = "prebuilt",
        conflicts_with_all = ["prebuilt_ref", "prebuilt_dir"]
    )]
    prebuilt_run: Option<u64>,

    /// Fetch the `--prebuilt` artifact from the latest green CI run matching
    /// this commit SHA or branch name.
    #[arg(
        long,
        value_name = "REF",
        requires = "prebuilt",
        conflicts_with_all = ["prebuilt_run", "prebuilt_dir"]
    )]
    prebuilt_ref: Option<String>,

    /// Load the `--prebuilt` artifact from this local directory (no network
    /// fetch). Must contain the artifact's `manifest.json`.
    #[arg(
        long,
        value_name = "DIR",
        requires = "prebuilt",
        conflicts_with_all = ["prebuilt_run", "prebuilt_ref"]
    )]
    prebuilt_dir: Option<PathBuf>,

    #[arg(long)]
    smp: Option<u16>,

    /// Processors QEMU can bring online beyond `--smp` (`-smp N,maxcpus=M`).
    #[arg(long)]
    max_processors: Option<u16>,

    #[arg(long)]
    memory: Option<String>,

    /// Present a NUMA machine of this many symmetric nodes: `--smp` and
    /// `--memory` are split evenly across them, one socket per node, so
    /// the count must divide both. QEMU then publishes the node layout in
    /// the guest's devicetree or ACPI tables.
    #[arg(long, value_name = "N")]
    numa_nodes: Option<u16>,

    /// The distance between every two different NUMA nodes (11 to 254;
    /// a node is 10 from itself), published as the SLIT or the
    /// devicetree distance map. Requires `--numa-nodes` of at least 2.
    #[arg(long, value_name = "D")]
    numa_distance: Option<u8>,

    /// How the host backs guest RAM: `lazy`, QEMU's default, faults
    /// each page in on the guest's first store to it; `prealloc` makes
    /// it a `memory-backend-ram` populated before the guest runs, the
    /// backing the Fedora benchmark baseline boots with.
    #[arg(long, value_enum)]
    guest_ram: Option<VmGuestRam>,

    #[arg(long)]
    bios: Option<String>,

    #[arg(long)]
    baud: Option<u32>,

    /// QEMU CPU model override.
    #[arg(long)]
    cpu: Option<String>,

    /// QEMU accelerator option.
    ///
    /// Left unset, the profile's native accelerator is required and the
    /// run fails naming the check that refused it; emulation is never a
    /// fallback, so pass `--accel tcg` to ask for it on purpose.
    #[arg(long)]
    accel: Option<String>,

    /// Host directory exported to the guest over 9p, read-only unless
    /// `--shared-dir-writable` is given.
    #[arg(long)]
    shared_dir: Option<PathBuf>,

    /// Let the guest write to `--shared-dir`. Without it the share is
    /// read-only, so a guest program cannot alter the host directory.
    #[arg(long, default_value_t = false)]
    shared_dir_writable: bool,

    /// Size in bytes of the scratch disk every profile attaches.
    #[arg(long)]
    data_disk_size: Option<u64>,

    /// Size of the dedicated hibernate disk (`hibernate.img`, serial `helios-hibernate`),
    /// in bytes or QEMU size syntax (`256M`, `1G`).
    #[arg(long, value_name = "SIZE", value_parser = qmp::parse_size)]
    hibernate_disk_size: Option<u64>,

    /// Resume a previously hibernated guest from its retained runtime directory.
    ///
    /// Loads `hibernate-vm.json` from `DIR`, reuses `data.img`, `hibernate.img`,
    /// firmware NVRAM, and TPM state in place, verifies the guest resumes rather
    /// than cold-booting, and then runs the requested session command.
    #[arg(long, value_name = "DIR", conflicts_with = "restore")]
    resume: Option<PathBuf>,

    /// Restore a previously snapshotted guest from its snapshot directory.
    ///
    /// Validates `snapshot-vm.json` against this checkout's kernel and bootfs
    /// before starting QEMU, copies the snapshot's data disk and firmware
    /// variables into an isolated runtime directory, starts QEMU with
    /// `-incoming defer`, loads `<DIR>/state` over QMP, continues the guest,
    /// and runs the requested session command.
    #[arg(long, value_name = "DIR", conflicts_with = "resume")]
    restore: Option<PathBuf>,

    /// Attach a raw disk image the guest can mount, found by its serial:
    /// `<image>,serial=<name>[,readonly]`. Repeat for more disks.
    #[arg(long = "disk", value_name = "IMAGE,serial=NAME[,readonly]")]
    disks: Vec<VmDiskSpec>,

    #[arg(long)]
    gdb: Option<String>,

    /// Start QEMU with CPUs stopped so GDB/LLDB can attach before kernel entry.
    #[arg(long, default_value_t = false)]
    gdb_wait: bool,

    /// QEMU HMP monitor endpoint, for example `stdio` or `unix:/tmp/hmp.sock,server=on,wait=off`.
    #[arg(long)]
    monitor: Option<String>,

    /// QEMU QMP endpoint, for example `unix:/tmp/qmp.sock,server=on,wait=off`.
    #[arg(long)]
    qmp: Option<String>,

    /// File receiving QEMU stdout/stderr.
    #[arg(long)]
    qemu_log: Option<PathBuf>,

    /// File receiving a raw copy of every byte on the debug serial
    /// line, host side, before the inspector frames it. Defaults to
    /// `debug-serial.log` in the runtime directory.
    #[arg(long)]
    debug_serial_log: Option<PathBuf>,

    /// QEMU `-d` trace flags. Repeat the flag or pass comma-separated groups.
    #[arg(long, value_delimiter = ',')]
    qemu_trace: Vec<String>,

    /// File receiving QEMU `-d` trace output.
    #[arg(long)]
    qemu_trace_log: Option<PathBuf>,

    /// Extra raw QEMU argument. Repeat for multiple arguments.
    #[arg(long, allow_hyphen_values = true)]
    qemu_arg: Vec<String>,

    /// Enable a kernel diagnostic tracing target for the session, for the
    /// rest of this boot; repeat to enable several. The launch phases of
    /// `exec` and `spawn` live at `helios_kernel::exec::phases`
    /// (docs/benchmarks.md).
    #[arg(long = "enable-target", value_name = "TARGET")]
    enable_targets: Vec<String>,

    /// SIGKILL QEMU once `FILE` holds `COUNT` complete lines.
    ///
    /// `FILE` is a file the guest appends a line to after each unit of
    /// work it finished, normally on a writable `--shared-dir`. The guest
    /// is ended with no shutdown, so what its disks hold is what a crash
    /// at that point leaves; the session then fails with the lost
    /// connection.
    #[arg(long, value_name = "FILE:COUNT")]
    kill_after_lines: Option<KillAfterLines>,

    /// Extra Cargo feature for the kernel image. Repeat to select several.
    #[arg(long = "kernel-feature")]
    kernel_features: Vec<String>,

    /// Restrict bootfs program prebuilds to a named program. Repeat for multiple programs.
    #[arg(long = "boot-program")]
    boot_programs: Vec<String>,

    /// Override the cargo profile (`debug` or `release`) used to build or load
    /// guest wasm programs for bootfs, independent of the kernel profile.
    #[arg(long, value_enum)]
    guest_programs_profile: Option<GuestProgramsProfile>,

    /// Omit the compiler kernel plugin from bootfs.
    #[arg(long, default_value_t = false)]
    no_compiler_plugin: bool,

    /// The directory whose files the boot image carries beside the
    /// programs (such as `init.txt` and guest scripts). Defaults to
    /// `programs/init/bootfs`; a relative path is relative to the
    /// repository root.
    #[arg(long, value_name = "DIR")]
    bootfs_root: Option<PathBuf>,

    /// Prebuilt `wasm32-wasip3` root `init` (`component-manager`) wasm
    /// module to package into bootfs instead of the default `helios_init.wasm`.
    #[arg(long, value_name = "PATH", conflicts_with = "components")]
    init_wasm: Option<PathBuf>,

    /// Compile `programs/init` against this `component.toml` directory tree
    /// instead of the default `components/` topology.
    #[arg(long, value_name = "DIR", conflicts_with = "init_wasm")]
    components: Option<PathBuf>,

    /// Directory for VM sockets, logs, and generated boot artifacts.
    #[arg(long)]
    runtime_dir: Option<PathBuf>,

    /// Keep the generated VM runtime directory after QEMU exits.
    #[arg(long, default_value_t = false)]
    keep_runtime_dir: bool,

    /// Boot the guest with ACPI tables instead of a device tree, so the
    /// kernel takes its platform description from the MADT, the SPCR
    /// and the DSDT.
    #[arg(long, default_value_t = false)]
    acpi: bool,

    /// Put every virtio device behind a virtio-iommu, so its DMA only
    /// reaches the memory the kernel maps into its domain.
    #[arg(long, default_value_t = false)]
    iommu: bool,

    /// Give the aarch64 `virt` machine allocation-tag storage
    /// (`-machine …,mte=on`), which Arm memory tagging needs.
    ///
    /// Left unset, it is on for aarch64 under `--accel tcg` and off under
    /// `hvf` and `kvm`. `on` is refused under `hvf`, which QEMU does not
    /// give tag storage, for any other architecture, and with a
    /// `--memory` that carries `slots=` or `maxmem=`, since QEMU
    /// disables memory hotplug with tag storage. Under `kvm` QEMU itself
    /// refuses a host without KVM MTE support.
    #[arg(long, value_enum)]
    mte: Option<VmMte>,

    /// Transport carrying the inspector RPC to the guest debugger.
    ///
    /// `vsock` needs a host that can provide a vsock device; the session
    /// fails with an explanation rather than falling back to serial.
    #[arg(long, value_enum)]
    rpc_transport: Option<VmRpcTransport>,

    /// Context id given to the guest's vsock device.
    #[arg(long)]
    vsock_cid: Option<u32>,

    /// Create every virtio device with the packed virtqueue layout.
    #[arg(long, default_value_t = false)]
    virtio_packed: bool,

    /// Offer VIRTIO_F_IN_ORDER on every virtio device.
    #[arg(long, default_value_t = false)]
    virtio_in_order: bool,

    /// Attach the desktop devices: a virtio-GPU and the keyboard,
    /// tablet and mouse an input script drives.
    ///
    /// The scanout is read over VNC by the `screendump` action, so
    /// this is worth asking for with `--display none` as well as with a
    /// host window.
    #[arg(long, default_value_t = false)]
    desktop: bool,

    /// Open an interactive on-screen QEMU window for the guest desktop.
    ///
    /// Implies `--desktop`, selects the host's native window backend
    /// (`cocoa` on macOS, `gtk` on Linux) unless `--display` names
    /// another (refusing `--display none`), and keeps the VM running
    /// until the window is closed or `Ctrl-C` is pressed when no
    /// session subcommand is given.
    #[arg(long, default_value_t = false)]
    pub(crate) gui: bool,

    /// Pre-encoded postcard `AccountPolicy` staged into bootfs at
    /// `/etc/helios/accounts.postcard` for VT2 login and remote account auth.
    #[arg(
        long,
        value_name = "PATH",
        env = "HELIOS_ACCOUNTS_POLICY",
        conflicts_with = "no_host_accounts"
    )]
    pub(crate) accounts_policy: Option<PathBuf>,

    /// Skip automatically exporting host operator accounts enrolled via
    /// `helios account create` into `/etc/helios/accounts.postcard`.
    #[arg(long, default_value_t = false)]
    pub(crate) no_host_accounts: bool,

    /// Stage `/etc/helios/console-shell` so VT2 boots directly into an
    /// unauthenticated `/bin/nu` shell (for CI desktop smoke tests).
    #[arg(long, default_value_t = false)]
    pub(crate) console_shell: bool,

    /// Host display backend QEMU opens for the guest's scanout.
    ///
    /// The default is `none`: the machine keeps whatever display device
    /// it was given and nothing is shown. A backend this host's QEMU was
    /// not built with is refused by QEMU rather than swapped for
    /// another.
    #[arg(long, value_enum)]
    display: Option<VmDisplayBackend>,

    /// Give the desktop's GPU a renderer: `virtio-gpu-gl` for Venus
    /// through virglrenderer, `virtio-gpu-rutabaga` for Venus and
    /// gfxstream through rutabaga-gfx.
    ///
    /// Implies `--desktop`, because the renderer is a property of the
    /// display device itself. A renderer this host's QEMU was not built
    /// with is refused by QEMU rather than swapped for another.
    #[arg(long, value_enum)]
    renderer: Option<VmGpuRenderer>,

    /// The size of the renderer's host-visible aperture, the device's
    /// `hostmem`, in QEMU's size syntax (`256M`, `4G`); 256M when a
    /// renderer is named without one.
    ///
    /// A renderer session's guest RAM is also a shared memfd backend of
    /// `--memory` bytes, which Venus needs to import guest-memory blobs;
    /// memfd is a Linux host facility.
    #[arg(long, value_name = "SIZE", requires = "renderer")]
    renderer_hostmem: Option<String>,

    /// Host audio backend the guest's sound device plays into:
    /// `none`, `wav:<path>`, or a backend of this host's own.
    ///
    /// Anything but `none` attaches a virtio-sound device to the guest.
    #[arg(long, value_name = "BACKEND")]
    audiodev: Option<String>,

    /// Give the guest a TPM 2.0 for measured boot, emulated on the host:
    /// `swtpm` behind QEMU's `tpm-crb` on x86-64 and `tpm-tis-device` on
    /// aarch64 and riscv64.
    #[arg(long, value_enum, value_name = "BACKEND")]
    tpm: Option<VmTpmBackend>,

    /// Directory the TPM keeps its non-volatile state in, created when
    /// missing and never removed, so what the guest sealed survives the
    /// next boot. Without it the state lives in the runtime directory.
    #[arg(long, value_name = "DIR")]
    tpm_state: Option<PathBuf>,

    #[command(flatten)]
    network: VmNetworkArgs,

    #[command(subcommand)]
    command: Option<VmSessionCommand>,
}

#[derive(Debug, Subcommand)]
enum VmSessionCommand {
    /// Start the interactive host Nushell REPL (with live <Tab> completion), `-c`, or `<script.nu>`.
    #[command(visible_alias = "repl")]
    Nu(crate::ops_cli::NuCommand),
    /// Run the symmetric Python entrypoint against this VM.
    Python(crate::ops_cli::PythonCommand),
    /// Inspect and control configured components (`ls`, `status`, `start`, `stop`, `restart`, `mount-dynamic`, `unmount-dynamic`).
    #[command(subcommand)]
    Component(crate::ops_cli::ComponentCommand),
    /// Manage pulled OCI images in the remote guest store (`pull`, `ls`, `inspect`, `rm`).
    #[command(subcommand)]
    Oci(crate::ops_cli::OciCommand),
    /// Manage Linux containers on the remote guest (`create`, `ls`, `exec`, `spawn`, `rm`).
    #[command(subcommand)]
    Container(crate::ops_cli::ContainerCommand),
    /// Query `/kernel/*` and component inspect state (`--watch`, `--diff`).
    Inspect(crate::ops_cli::InspectCommand),
    /// List running instances / components (`--tree`).
    Ps(crate::ops_cli::PsCommand),
    /// Stop a live instance by ID or name.
    Kill(crate::ops_cli::KillCommand),
    /// Fetch or stream (`--follow`) guest tracing events.
    Trace(crate::ops_cli::TraceCommand),
    /// Execute a remote program to completion.
    Exec(crate::ops_cli::ExecCommand),
    /// Spawn or execute a remote program with streaming stdio.
    Spawn(crate::ops_cli::SpawnCommand),
    /// Collect a `.tar.zst` diagnostic bundle.
    Bundle(crate::ops_cli::BundleCommand),
    /// Export inspect metrics to Prometheus and/or OTLP/HTTP via `zenwave`.
    Bridge(crate::ops_cli::BridgeCommand),
    Shell(crate::ShellCommand),
    Tracing(crate::TracingCommand),
    Stats,
    /// List the live program instances, and optionally stop one.
    Instances(crate::InstancesCommand),
    AotBench(AotBenchCommand),
    WorkloadBench(WorkloadBenchCommand),
    /// Trigger a guest hibernate and wait for QEMU to power off cleanly.
    Hibernate(HibernateCommand),
    /// Prepare the guest, stop QEMU, migrate state to `<DIR>/state`, and copy
    /// disk, firmware variables, and manifest into `<DIR>`.
    Snapshot(SnapshotCommand),
    /// Move the guest's memory balloon and watch the guest follow.
    Balloon(BalloonCommand),
    /// Write the guest's current scanout to a PNG.
    Screendump(ScreendumpCommand),
    /// Drive the guest's keyboard and pointer from an input script.
    Input(InputCommand),
    /// Build the guest image and the inspector, and stop there.
    ///
    /// The boots that follow reuse what this leaves in the target
    /// directory, so whatever is timing them — a per-class budget, a
    /// job step — measures guests rather than a cold cargo cache. With
    /// no `--boot-program` the bootfs carries every program, which is
    /// the superset every workload class boots from.
    Build,
    /// Write the guest kernel's LLVM raw profile and merge it.
    ///
    /// Only an instrumented kernel (`--profile-generate`) carries one; any
    /// other says so rather than handing back an empty profile.
    Profile(ProfileCommand),
    /// Run Linux conformance-suite cases, each in its own guest process
    /// under a bound, and record how each ended.
    ///
    /// Boot it with `--kernel-feature linux` and the binaries exported
    /// through `--shared-dir`; `tools/gvisor-syscalls` drives it in CI.
    LinuxSuite(crate::linux_suite::LinuxSuiteCommand),
    /// Print the guest kernel artifact this checkout would boot, and
    /// stop there.
    ///
    /// The path is resolved exactly as a boot resolves it — the
    /// workspace root, then the architecture and the profile — so a
    /// caller that has to identify the guest an image would boot does
    /// not have to rebuild the mapping from architecture to Cargo target
    /// and artifact name for itself. A paired benchmark run uses it to
    /// refuse two checkouts whose guest images turn out to be the same
    /// build, which the comparison between them could say nothing about.
    KernelPath,
    /// Print the signed `helios-bootfs` payload this checkout would boot
    /// with that kernel, and stop there.
    ///
    /// The payload is the one `kernel-prebuild` wrote for the same
    /// build, resolved as a boot resolves it: `--bootfs` or the config
    /// file's `bootfs` if named, else the build's prebuild directory. A
    /// release uses it to attach the payload its kernel trusts.
    BootfsPath,
    /// Capture what every vCPU of a running guest is doing, and stop
    /// there.
    ///
    /// The guest is the one whose session keeps `--runtime-dir`: the
    /// capture speaks to QEMU over that session's QMP socket (or the
    /// `unix:` endpoint `--qmp` names), appends the register file, each
    /// local APIC and each vCPU's stacks to `vcpu-state.log` there, and
    /// names on stderr the kernel function each vCPU is executing and
    /// the return addresses on its stacks, against the kernel this
    /// checkout's build spec resolves. It is what a session does for
    /// itself when one of its own guest steps times out, offered to a
    /// check whose wait on the guest is its own.
    VcpuState(VcpuStateCommand),
    /// Provision the privileged host state a network backend needs.
    NetSetup(NetSetupCommand),
    /// Remove the host state `net-setup` provisioned.
    NetTeardown(NetTeardownCommand),
}

/// Triggers a guest hibernate (`helios:system/snapshot.hibernate`), optionally
/// running a guest shell command beforehand to establish live RAM state, and
/// waits for QEMU to power off cleanly.
#[derive(Debug, Clone, ClapArgs)]
pub(crate) struct HibernateCommand {
    /// Guest shell binary used to run `--before-command` prior to hibernating.
    #[arg(
        long = "before-shell",
        value_name = "PATH",
        default_value = "/bin/dash"
    )]
    before_shell: String,

    /// Optional command run inside the guest via `--before-shell -c`
    /// immediately before invoking the `hibernate` RPC.
    #[arg(short = 'c', long = "before-command", value_name = "COMMAND")]
    before_command: Option<String>,

    /// Maximum seconds to wait for QEMU to power off cleanly after sending
    /// the `hibernate` RPC.
    #[arg(long, default_value_t = DEFAULT_HIBERNATE_POWER_OFF_TIMEOUT_SECS)]
    power_off_timeout_seconds: u64,
}

/// Snapshots a running guest into a directory (`<dir>/state`, copied disks and
/// firmware variables, and `snapshot-vm.json`) so `vm --restore <dir>` can boot
/// independent copies from it.
#[derive(Debug, Clone, ClapArgs)]
pub(crate) struct SnapshotCommand {
    /// Directory to write `<dir>/state`, copied disks/firmware variables, and
    /// `snapshot-vm.json` into.
    dir: PathBuf,

    /// Guest shell binary used to run `--before-command` prior to snapshotting.
    #[arg(
        long = "before-shell",
        value_name = "PATH",
        default_value = "/bin/dash"
    )]
    before_shell: String,

    /// Optional command run inside the guest via `--before-shell -c`
    /// immediately before preparing and taking the snapshot.
    #[arg(short = 'c', long = "before-command", value_name = "COMMAND")]
    before_command: Option<String>,
}

/// Drives the QMP `balloon` command against the running guest.
///
/// The host names the memory it wants the guest to keep; the guest gives
/// back the difference and reports what it managed. Naming several
/// targets walks the balloon through them in order, which is how the
/// return path — the guest taking its memory back — is exercised without
/// a second boot.
#[derive(Debug, Clone, ClapArgs)]
pub(crate) struct BalloonCommand {
    /// Guest memory size to ask for, QEMU-style (`1536M`, `2G`). Repeat
    /// to move the balloon through several targets. With none, the
    /// current state is printed and nothing is moved.
    targets: Vec<String>,

    /// How long to wait for the guest to reach each target.
    #[arg(long, default_value_t = 30)]
    settle_seconds: u64,

    /// How long to hold each target before moving to the next one.
    #[arg(long, default_value_t = 0)]
    hold_seconds: u64,
}

/// Captures every vCPU of a running guest through its session's QMP
/// socket; see [`VmSessionCommand::VcpuState`].
#[derive(Debug, Clone, ClapArgs)]
pub(crate) struct VcpuStateCommand {
    /// What the capture is taken after, such as the wait that expired.
    /// It heads the capture in `vcpu-state.log`.
    #[arg(long, value_name = "TEXT")]
    after: String,
}

/// Captures the machine's scanout through QMP.
///
/// The capture is QEMU's own view of the display device's surface, so a
/// headless session sees exactly what a host window would have shown and
/// a lane can keep the image as evidence of what the guest drew.
///
/// A capture of a guest that is *doing* something needs the guest to be
/// doing it at the time, and one session runs one action — so the guest
/// program and the input script that would otherwise need two boots are
/// options here. `--run` starts a program in the guest and leaves it
/// running; `--input` drives the desktop once it has started; the
/// captures follow.
#[derive(Debug, Clone, ClapArgs)]
pub(crate) struct ScreendumpCommand {
    /// Where to write the PNG. Repeat to take several captures, one
    /// after the other.
    #[arg(required = true)]
    paths: Vec<PathBuf>,

    /// How long to let the guest draw before each capture.
    #[arg(long, default_value_t = 0)]
    settle_seconds: u64,

    /// Guest path of a program to start before capturing, and leave
    /// running while the captures are taken.
    #[arg(long)]
    run: Option<String>,

    /// One argument for `--run`. Repeat for several, in order.
    ///
    /// Hyphens are allowed through: what follows is the *guest*
    /// program's own flag, and reading `--seconds` as one of this
    /// command's would make every guest program that takes options
    /// unreachable from here.
    #[arg(long = "run-arg", allow_hyphen_values = true)]
    run_args: Vec<String>,

    /// How long to wait, after the last capture, for the `--run`
    /// program to finish, so that whatever it printed reaches this
    /// session's output.
    ///
    /// A program that is still running when the wait ends is left
    /// running and the machine is torn down around it, which is what a
    /// program written to draw until somebody stops it wants.
    #[arg(long, default_value_t = 30)]
    run_wait_seconds: u64,

    /// An input script to run against the guest's keyboard and pointers
    /// once `--run` has started and before the first capture. Same
    /// grammar as the `input` action.
    #[arg(long)]
    input: Option<PathBuf>,

    /// How long to wait between the statements of `--input`.
    #[arg(long, default_value_t = 0)]
    input_interval_ms: u64,

    /// How long `--input` waits for the guest to claim every input
    /// device it reports before the first statement is sent.
    ///
    /// The wait is on the guest's own claim state, not on a delay: a
    /// report sent while nobody holds the device is drained by the
    /// kernel rather than queued for whoever claims it next. When the
    /// wait runs out the session fails, naming the devices still
    /// unclaimed.
    #[arg(long, default_value_t = 30)]
    input_wait_seconds: u64,

    /// Stop the instance registered under this name once the first
    /// capture is taken.
    ///
    /// What the captures that follow show is the machine without it and
    /// whatever its supervisor put back, which is a claim no second boot
    /// can make: a restart is one machine before and after, not two
    /// machines.
    #[arg(long = "kill-instance", value_name = "NAME")]
    kill_instance: Option<String>,

    /// How long after that kill to wait before the capture that follows
    /// it, instead of `--settle-seconds`.
    ///
    /// This is the interval the machine is meant to be caught in — after
    /// the instance is gone and before its supervisor has finished
    /// rebuilding it — so it is spelled in milliseconds and defaults to
    /// something shorter than any restart.
    #[arg(long, default_value_t = 250)]
    kill_settle_ms: u64,
}

/// Runs an input script against the guest's keyboard and pointer.
/// Runs an input script against the guest's keyboard and pointer.
///
/// A script that is evidence of what the *guest* saw needs the guest to
/// be reading at the time, and one session runs one action — so the
/// guest program that would otherwise need a second boot is an option
/// here, exactly as it is on `screendump`. `--run` starts a program in
/// the guest and leaves it running, `--settle-seconds` gives it time to
/// claim what it is going to read, and the script follows.
#[derive(Debug, Clone, ClapArgs)]
pub(crate) struct InputCommand {
    /// The script to run: one statement per line, `key <qcode>`,
    /// `abs <x> <y>`, `rel <dx> <dy>` or `btn <left|right|middle>
    /// <down|up>`, with `#` starting a comment.
    script: PathBuf,

    /// How long to wait between statements, so a guest that redraws
    /// between them has the chance to.
    #[arg(long, default_value_t = 0)]
    interval_ms: u64,

    /// Guest path of a program to start before the script runs, and
    /// leave running while it does.
    #[arg(long)]
    run: Option<String>,

    /// One argument for `--run`. Repeat for several, in order.
    ///
    /// Hyphens are allowed through: what follows is the *guest*
    /// program's own flag, and reading `--seconds` as one of this
    /// command's would make every guest program that takes options
    /// unreachable from here.
    #[arg(long = "run-arg", allow_hyphen_values = true)]
    run_args: Vec<String>,

    /// How long to let the `--run` program start before the first
    /// statement is sent.
    ///
    /// A program that reads input has to have claimed its devices
    /// before the host drives them: events sent while nobody holds a
    /// device are drained by the kernel and are not the guest's to see.
    /// The claim itself is what `--input-wait-seconds` gates on; this is
    /// slack on top of it for a program that needs it.
    #[arg(long, default_value_t = 0)]
    settle_seconds: u64,

    /// How long to wait for the guest to claim every input device it
    /// reports before the first statement is sent.
    ///
    /// The wait is on the guest's own claim state, not on a delay: a
    /// report sent while nobody holds the device is drained by the
    /// kernel rather than queued for whoever claims it next. When the
    /// wait runs out the session fails, naming the devices still
    /// unclaimed.
    #[arg(long, default_value_t = 30)]
    input_wait_seconds: u64,

    /// How long to wait, after the script, for the `--run` program to
    /// finish, so that whatever it printed reaches this session's
    /// output.
    ///
    /// A program still running when the wait ends is left running and
    /// the machine is torn down around it.
    #[arg(long, default_value_t = 30)]
    run_wait_seconds: u64,
}

#[derive(Debug, Clone, ClapArgs)]
struct AotBenchCommand {
    /// Local raw wasm component path to upload and execute inside the guest.
    wasm: PathBuf,

    /// Guest path used for the uploaded wasm sample.
    #[arg(long, default_value = "/aot-bench-input.wasm")]
    remote_path: String,

    /// Guest path used for the generated signed cwasm artifact.
    #[arg(long, default_value = "/aot-bench-output.cwasm")]
    destination_path: String,

    /// Number of AOT+exec iterations to run after upload.
    #[arg(long, default_value_t = 1)]
    iterations: u16,

    /// Deadline for each guest RPC step, including upload and profile collection.
    #[arg(long, default_value_t = DEFAULT_WORKLOAD_TIMEOUT_SECONDS)]
    timeout_seconds: u32,

    /// Ask the guest compiler plugin to emit Wasmtime/Cranelift timing diagnostics.
    #[arg(long, default_value_t = false)]
    compiler_timing: bool,

    /// Write folded kernel/user profile samples collected during the AOT run.
    #[arg(long)]
    profile_output: Option<PathBuf>,

    /// Write folded kernel-only profile samples collected during the AOT run.
    #[arg(long)]
    kernel_profile_output: Option<PathBuf>,

    /// Write the instruction addresses the guest's timers sampled during the
    /// AOT run, as a folded profile of wasm and kernel functions. Sampling
    /// runs only when this is given: it raises every guest processor's
    /// timer rate tenfold, so the run's timings are perturbed.
    #[arg(long)]
    instruction_profile_output: Option<PathBuf>,

    /// Write folded user-only profile samples collected during the AOT run.
    #[arg(long)]
    user_profile_output: Option<PathBuf>,

    /// Write structured kernel/user perf metrics collected during the AOT run.
    #[arg(long)]
    perf_metrics_output: Option<PathBuf>,

    /// Write the guest kernel's LLVM raw profile after the run, and the
    /// `llvm-profdata merge` of it beside the file. Only an instrumented
    /// kernel (`--profile-generate`) carries one (docs/pgo.md).
    #[arg(long)]
    llvm_raw_profile_output: Option<PathBuf>,
}

#[derive(Debug)]
struct ResolvedVmCommand {
    profile: &'static VmProfile,
    build: KernelBuildSpec,
    qemu_bin: PathBuf,
    kernel: PathBuf,
    bootfs: PathBuf,
    explicit_kernel: bool,
    explicit_bootfs: bool,
    /// Prebuilt Limine UEFI disk image from `--prebuilt image`, reused directly
    /// (copied into `runtime_dir`) so Limine does not need to be invoked.
    uefi_image: Option<PathBuf>,
    socket: Option<PathBuf>,
    serial_stdio: bool,
    serial_pty: bool,
    no_build: bool,
    smp: u16,
    max_processors: Option<u16>,
    memory: String,
    /// The NUMA machine `--numa-nodes` asked for, when it did.
    numa: Option<NumaMachine>,
    guest_ram: ResolvedGuestRam,
    bios: Option<String>,
    baud: u32,
    cpu: Option<String>,
    accel: Option<String>,
    shared_dir: Option<PathBuf>,
    shared_dir_access: HostShareAccess,
    data_disk_bytes: u64,
    /// Size of the dedicated `helios-hibernate` disk (`hibernate.img`), when
    /// attached.
    hibernate_disk_bytes: Option<u64>,
    /// Whether this boot is resuming an earlier hibernated VM (`--resume`).
    resume: bool,
    /// Snapshot directory and validated artifacts when restoring via `--restore`.
    restore: Option<ResolvedRestore>,
    /// `--disk` images, their paths canonical, in attach order.
    disks: Vec<VmDiskSpec>,
    gdb: Option<String>,
    gdb_wait: bool,
    monitor: Option<String>,
    qmp: Option<String>,
    qemu_log: Option<PathBuf>,
    debug_serial_log: Option<PathBuf>,
    qemu_trace: Vec<String>,
    qemu_trace_log: Option<PathBuf>,
    qemu_arg: Vec<String>,
    enable_targets: Vec<String>,
    kill_after_lines: Option<KillAfterLines>,
    runtime_dir: Option<PathBuf>,
    keep_runtime_dir: bool,
    acpi: bool,
    iommu: bool,
    /// Whether `-machine` carries `mte=on`, resolved from `--mte`, the
    /// architecture and the accelerator.
    mte: bool,
    desktop: bool,
    gui: bool,
    display: VmDisplayBackend,
    renderer: Option<VmRendererConfig>,
    audiodev: VmAudioDev,
    tpm: Option<VmTpm>,
    virtio_devices: VirtioDeviceProfile,
    rpc_transport: VmRpcTransport,
    vsock_cid: u32,
    network: VmNetwork,
    qemu_net: Option<QemuNetArgs>,
    command: Option<ResolvedVmSessionCommand>,
    /// Whether the session command drives QEMU's machine protocol, or
    /// captures vCPU state through it, and therefore needs a socket even
    /// when the runtime directory is not being kept.
    needs_qmp: bool,
}

#[derive(Debug, Clone)]
enum ResolvedVmSessionCommand {
    Session(SessionCommand),
    Hibernate(HibernateCommand),
    Snapshot(SnapshotCommand),
    AotBench(AotBenchCommand),
    WorkloadBench(WorkloadBenchCommand),
    Balloon(BalloonCommand),
    Screendump(ScreendumpCommand),
    Input(InputCommand),
    Profile(ProfileCommand),
    LinuxSuite(crate::linux_suite::LinuxSuiteCommand),
}

impl ResolvedVmSessionCommand {
    /// Whether this action drives QEMU's machine protocol, and so needs
    /// a QMP socket whether or not the runtime directory is kept.
    ///
    /// The name of the action travels with the answer because it is what
    /// the refusal has to say when the socket is a hand-written endpoint
    /// the inspector cannot talk to.
    fn qmp_action(&self) -> Option<&'static str> {
        match self {
            Self::Balloon(_) => Some("balloon"),
            Self::Screendump(_) => Some("screendump"),
            Self::Input(_) => Some("input"),
            Self::Snapshot(_) => Some("snapshot"),
            Self::Session(_)
            | Self::Hibernate(_)
            | Self::AotBench(_)
            | Self::WorkloadBench(_)
            | Self::Profile(_)
            | Self::LinuxSuite(_) => None,
        }
    }

    /// Whether the session needs an inspector-owned QMP socket.
    ///
    /// The QMP actions drive the machine through it. A bench action does
    /// not, but a bench guest that stops answering is captured through
    /// it before QEMU is torn down (`vcpu_state`), and every lane has to
    /// be able to leave that capture behind.
    fn needs_qmp(&self) -> bool {
        self.qmp_action().is_some()
            || matches!(
                self,
                Self::AotBench(_) | Self::WorkloadBench(_) | Self::LinuxSuite(_)
            )
    }
}

pub(crate) fn run(
    mut command: VmCommand,
    ops: crate::ops_cli::GlobalOpsFlags,
) -> Result<(), VmError> {
    // The privileged network helpers provision the host, they do not boot
    // a guest, so they are dispatched before any build or QEMU work.
    match command.command.take() {
        Some(VmSessionCommand::NetSetup(setup)) => return Ok(network::run_setup(setup)?),
        Some(VmSessionCommand::NetTeardown(teardown)) => {
            return Ok(network::run_teardown(teardown)?);
        }
        // `build` produces artifacts and boots nothing, so it neither
        // preflights the QEMU host state nor spawns a guest.
        Some(VmSessionCommand::Build) => {
            let file = load_config_file(command.config.as_deref())?;
            let build = resolve_build(&command, &file, None)?;
            build_vm(&build)?;
            // A kernel built against a profile named on the command line
            // lands in a directory keyed to that profile (#327), so the
            // build names the image it produced rather than leaving the
            // caller to reconstruct a path.
            let kernel = build.kernel_path().map_err(VmConfigError::from)?;
            println!("{}", kernel.display());
            return Ok(());
        }
        // Answers from the build spec and boots nothing, so like `build`
        // it needs neither an accelerator nor a guest.
        Some(VmSessionCommand::KernelPath) => {
            let file = load_config_file(command.config.as_deref())?;
            let build = resolve_build(&command, &file, None)?;
            let kernel = resolve_kernel_path(command.kernel, file.kernel, &build)
                .map_err(VmConfigError::from)?;
            println!("{}", kernel.display());
            return Ok(());
        }
        Some(VmSessionCommand::BootfsPath) => {
            let file = load_config_file(command.config.as_deref())?;
            let build = resolve_build(&command, &file, None)?;
            let bootfs = resolve_bootfs_path(command.bootfs, file.bootfs, &build)
                .map_err(VmConfigError::from)?;
            println!("{}", bootfs.display());
            return Ok(());
        }
        // Speaks to a guest another session booted, so it boots nothing
        // and needs no accelerator.
        Some(VmSessionCommand::VcpuState(capture)) => {
            let file = load_config_file(command.config.as_deref())?;
            let build = resolve_build(&command, &file, None)?;
            let kernel = resolve_kernel_path(command.kernel, file.kernel, &build)
                .map_err(VmConfigError::from)?;
            let runtime_dir = command
                .runtime_dir
                .or(file.runtime_dir)
                .ok_or(VcpuStateCommandError::NoRuntimeDir)?;
            let qmp_socket = match command.qmp.or(file.qmp) {
                Some(endpoint) => unix_socket_of(&endpoint)
                    .ok_or(VcpuStateCommandError::QmpNotUnix { endpoint })?,
                // The link, resolved: the path through it can be longer
                // than a socket address holds.
                None => fs::read_link(runtime_dir.join(SOCKET_DIR_LINK_NAME))
                    .map_err(|source| VcpuStateCommandError::NoSocketDir {
                        runtime_dir: runtime_dir.display().to_string(),
                        source,
                    })?
                    .join(QMP_SOCKET_NAME),
            };
            let debug_serial_log = command
                .debug_serial_log
                .or(file.debug_serial_log)
                .unwrap_or_else(|| runtime_dir.join(DEBUG_SERIAL_LOG_NAME));
            VcpuStateCapture::new(
                build.profile.arch,
                Some(qmp_socket),
                &runtime_dir,
                Some(debug_serial_log),
                kernel,
            )
            .capture_after(&capture.after)
            .map_err(VcpuStateCommandError::from)?;
            return Ok(());
        }
        session => command.command = session,
    }
    let command = resolve(command)?;
    ensure_qemu_command(&command)?;
    if matches!(command.command, Some(ResolvedVmSessionCommand::Snapshot(_)))
        && command.audiodev.options().is_some()
    {
        snapshot::ensure_virtio_snd_migratable(&command.qemu_bin, command.profile.sound)?;
    }
    if !command.no_build {
        build_vm(&command.build)?;
    }
    let mut runtime = VmRuntime::spawn(&command)?;
    let kill_watch = command
        .kill_after_lines
        .as_ref()
        .map(|kill| kill.watch(runtime.child.id()));
    let result = connect_and_run(&command, &mut runtime, &ops);
    drop(kill_watch);
    let runtime_dir = runtime.runtime_dir_path().display().to_string();
    // QEMU's own log is the only account of a machine it refused to
    // build or a device backend that never started, and the runtime
    // directory is about to go away, so a failed session reads it here.
    let report = result.is_err().then(|| runtime.qemu_report());
    runtime.shutdown();
    result.map_err(|source| VmError::Session {
        runtime_dir,
        report: report.unwrap_or_default(),
        source: Box::new(source),
    })
}

/// Everything a guest build needs, and nothing a boot needs: the build
/// never starts QEMU, so it resolves no accelerator, CPU model, or host
/// state (#179).
#[derive(Clone, Debug, PartialEq, Eq)]
struct KernelBuildSpec {
    kernel_features: Vec<String>,
    profile: &'static VmProfile,
    kind: KernelBuildProfile,
    /// The merged profile a [`KernelBuildProfile::ProfileUse`] build
    /// reads, and how it was asked for. `None` for every other kind.
    profile_use: Option<KernelProfileUse>,
    boot_programs: Vec<String>,
    /// Explicit override for the guest wasm programs profile (`debug` or
    /// `release`), decoupling guest userspace from the kernel build profile;
    /// defaults to [`KernelBuildProfile::guest_programs`] when `None`.
    guest_programs_profile: Option<GuestProgramsProfile>,
    /// Prebuilt userspace wasm directory passed to `kernel-prebuild
    /// --prebuilt-wasm`, skipping `wasm-build`.
    prebuilt_wasm: Option<PathBuf>,
    /// When true (`--prebuilt kernel` with a matching root secret key), build
    /// `helios-bootfs` only and skip compiling the kernel image.
    skip_kernel_build: bool,
    no_compiler_plugin: bool,
    /// The release signing key a build was told to use, absolute. `None`
    /// is a development build, whose key `kernel-prebuild` generates in
    /// the build's own prebuild directory.
    root_secret_key: Option<PathBuf>,
    /// The boot image's file tree, when not the prebuild's default.
    bootfs_root: Option<PathBuf>,
    /// Prebuilt root `init` wasm override passed to `kernel-prebuild --init-wasm`.
    init_wasm: Option<PathBuf>,
    /// Alternate `component.toml` directory passed to `kernel-prebuild --components`.
    components: Option<PathBuf>,
    /// Explicit postcard `AccountPolicy` staged at `/etc/helios/accounts.postcard`.
    accounts_policy: Option<PathBuf>,
    /// When true, do not export host operator accounts from `AccountStore::default_store()`.
    no_host_accounts: bool,
    /// When true, stage `/etc/helios/console-shell` into bootfs.
    console_shell: bool,
}

/// Which profile a `profile-use` kernel reads, and what that makes of
/// where the build lands.
///
/// One cargo profile is one output directory, and since #226 both
/// columns of a profile-guided measurement are `profile-use` builds:
/// the candidate reads the profile a collection just produced, the
/// control the one the last release published. Sharing the target's
/// `profile-use` directory between them meant whichever built second
/// overwrote the first and both columns booted one file, which the
/// paired run's identical-images guard then refused (#327). So the two
/// ways of naming a profile are two variants here, and the one that can
/// occur twice in a checkout carries what tells its build apart.
#[derive(Clone, Debug, PartialEq, Eq)]
enum KernelProfileUse {
    /// The profile a `--release` build of this target reads without
    /// being asked for one (docs/pgo.md, #226, #313). It is the release
    /// kernel of the checkout, so it lands where every other target's
    /// release kernel lands.
    Fetched(PathBuf),
    /// A profile named by `--profile-use`: one profile weighed against
    /// another (docs/pgo.md, #211). Its build is keyed by the profile's
    /// own digest, so that it neither overwrites the release kernel nor
    /// is overwritten by it, and two named profiles are two kernels.
    Named {
        path: PathBuf,
        digest: ProfileDigest,
    },
}

impl KernelProfileUse {
    /// The profile the build reads, however it was named. Absolute, so
    /// that the `--config` override cargo receives does not depend on
    /// the directory the build was issued from.
    fn path(&self) -> &Path {
        match self {
            Self::Fetched(path) | Self::Named { path, .. } => path,
        }
    }
}

/// The directory under `target/` that holds the kernels built against a
/// profile named on the command line, one subdirectory per profile.
const NAMED_PROFILE_KERNELS: &str = "pgo-kernels";

/// Where a kernel build's artifacts land.
///
/// Two variants rather than a path and a rule about it: cargo is told
/// about the second and must not be told about the first, because
/// naming the workspace's own `target/` as a `--target-dir` is a
/// different directory to cargo on a checkout reached through a symlink.
#[derive(Clone, Debug, PartialEq, Eq)]
enum KernelTargetDir {
    /// The checkout's own `target/`, which is cargo's default and where
    /// every build but one lands.
    Workspace(PathBuf),
    /// A directory of this build's own, keyed by the profile it reads.
    Keyed(PathBuf),
}

impl KernelTargetDir {
    fn path(&self) -> &Path {
        match self {
            Self::Workspace(path) | Self::Keyed(path) => path,
        }
    }

    /// The `--target-dir` cargo has to be given, if any.
    fn cargo_argument(&self) -> Option<&Path> {
        match self {
            Self::Workspace(_) => None,
            Self::Keyed(path) => Some(path),
        }
    }
}

impl KernelBuildSpec {
    /// Where this build's guest artifacts land.
    ///
    /// The checkout's own `target/`, except for a kernel built against a
    /// profile named on the command line: that one is keyed by the
    /// profile, because the cargo profile it shares with this target's
    /// release kernel is one directory and the two would otherwise
    /// overwrite each other in it (#327).
    fn target_dir(&self, repo_root: &Path) -> KernelTargetDir {
        let target = repo_root.join("target");
        match &self.profile_use {
            Some(KernelProfileUse::Named { digest, .. }) => {
                KernelTargetDir::Keyed(target.join(NAMED_PROFILE_KERNELS).join(digest.as_str()))
            }
            Some(KernelProfileUse::Fetched(_)) | None => KernelTargetDir::Workspace(target),
        }
    }

    /// The guest image this build produces, which is the image a session
    /// that builds its own kernel boots.
    fn kernel_path(&self) -> Result<PathBuf, WorkspaceRootError> {
        Ok(self
            .target_dir(&repo_root()?)
            .path()
            .join(self.profile.cargo_target)
            .join(self.kind.directory())
            .join(self.profile.kernel_artifact_name))
    }

    /// The root secret key this build's prebuild signs with: the file
    /// `--root-secret-key` names, else the one the prebuild directory holds.
    fn root_secret_key_path(&self) -> Result<PathBuf, WorkspaceRootError> {
        match &self.root_secret_key {
            Some(path) => Ok(path.clone()),
            None => Ok(kernel_prebuild_dir(self)?.join(ROOT_SECRET_FILE)),
        }
    }

    /// The Cargo profile label (`debug` or `release`) passed to
    /// `helios-cli kernel-prebuild --profile`.
    fn guest_programs_profile(&self) -> &'static str {
        self.guest_programs_profile
            .map_or_else(|| self.kind.guest_programs(), GuestProgramsProfile::as_str)
    }
}

fn debug_shortcut(command: &VmCommand, file: &VmConfigFile) -> bool {
    command.debug || file.debug.unwrap_or(false)
}

fn resolve_build(
    command: &VmCommand,
    file: &VmConfigFile,
    session_command: Option<&ResolvedVmSessionCommand>,
) -> Result<KernelBuildSpec, VmConfigError> {
    let arch = file.arch.unwrap_or(command.arch);
    let profile = arch.profile();
    let release = command.release || file.release.unwrap_or(false);
    let profile_generate = command.profile_generate || file.profile_generate.unwrap_or(false);
    let kernel_debug =
        debug_shortcut(command, file) || command.kernel_debug || file.kernel_debug.unwrap_or(false);
    if release && kernel_debug {
        return Err(VmConfigError::ReleaseWithKernelDebug);
    }
    if profile_generate && (release || kernel_debug) {
        return Err(VmConfigError::ProfileGenerateWithOtherProfile);
    }
    let profile_use = command
        .profile_use
        .clone()
        .or_else(|| file.profile_use.clone());
    if profile_use.is_some() && (profile_generate || kernel_debug) {
        return Err(VmConfigError::ProfileUseWithOtherProfile);
    }
    // Before the build kind exists, so that a profile from another
    // toolchain costs a sixteen-byte read rather than a kernel compile
    // that ends in an LLVM error naming no file. The digest comes from
    // the same pass: it is what keys this build's directory, so it is
    // read where the profile is first opened rather than where the
    // directory is assembled.
    let profile_use = profile_use
        .map(|path| {
            helios_profdata::validate(&path)?;
            Ok::<_, ProfileUseError>(KernelProfileUse::Named {
                path: absolute_profile(&path)?,
                digest: helios_profdata::digest(&path)?,
            })
        })
        .transpose()?;
    let prebuilt_replaces_kernel = matches!(
        command.prebuilt,
        Some(VmPrebuiltMode::Image | VmPrebuiltMode::Kernel)
    );
    if prebuilt_replaces_kernel && (profile_generate || profile_use.is_some()) {
        let mode = match command.prebuilt {
            Some(VmPrebuiltMode::Image) => "image",
            Some(VmPrebuiltMode::Kernel) => "kernel",
            _ => unreachable!(),
        };
        return Err(PrebuiltError::ConflictsWithPgo { mode }.into());
    }
    // A release build of the architecture performance is measured on
    // reads the fetched profile, so the kernel a developer boots, the
    // kernel the lanes measure and the kernel a release ships are the
    // same build (#226, #313). An explicit `--profile-use` is still the profile that
    // wins: it is how one profile is measured against another.
    // A session that builds nothing and names the image it boots (or reuses a
    // prebuilt kernel/image bundle) needs no profile: a profile describes a
    // local kernel build, and there is none here.
    let builds_its_own_kernel = !prebuilt_replaces_kernel
        && !(command.no_build && (command.kernel.is_some() || file.kernel.is_some()));
    let profile_use = match profile_use {
        Some(explicit) => Some(explicit),
        None if release && builds_its_own_kernel => release_kernel_profile(
            profile,
            &KernelProfileStore::new(&repo_root()?),
            command.without_kernel_profile,
        )?
        .map(KernelProfileUse::Fetched),
        None => None,
    };
    let kind = if profile_use.is_some() {
        KernelBuildProfile::ProfileUse
    } else if profile_generate {
        KernelBuildProfile::ProfileGenerate
    } else if release {
        KernelBuildProfile::Release
    } else if kernel_debug {
        KernelBuildProfile::KernelDebug
    } else {
        KernelBuildProfile::Debug
    };
    let mut boot_programs = file.boot_programs.clone();
    boot_programs.extend(command.boot_programs.iter().cloned());
    if let Some(ResolvedVmSessionCommand::WorkloadBench(bench)) = session_command {
        for program in crate::workload_bench::required_boot_programs(bench)? {
            if !boot_programs.contains(&program) {
                boot_programs.push(program);
            }
        }
    }
    let gui_enabled = command.gui || file.gui.unwrap_or(false);
    if gui_enabled && !boot_programs.is_empty() {
        for required in ["compositor", "console-session"] {
            if !boot_programs.iter().any(|p| p == required) {
                boot_programs.push(required.to_owned());
            }
        }
    }
    let no_compiler_plugin = command.no_compiler_plugin || file.no_compiler_plugin.unwrap_or(false);
    let guest_programs_profile = command
        .guest_programs_profile
        .or(file.guest_programs_profile);
    // Absolute, because the prebuild and the kernel build each run in the
    // workspace root rather than the directory the inspector was invoked in.
    let root_secret_key = command
        .root_secret_key
        .as_deref()
        .map(|path| {
            std::path::absolute(path).map_err(|source| VmConfigError::RootSecretKeyPath {
                path: path.display().to_string(),
                source,
            })
        })
        .transpose()?;
    let accounts_policy = command
        .accounts_policy
        .as_deref()
        .or(file.accounts_policy.as_deref())
        .map(|path| {
            std::path::absolute(path).map_err(|source| VmConfigError::AccountsPolicyPath {
                path: path.display().to_string(),
                source,
            })
        })
        .transpose()?;
    let no_host_accounts = command.no_host_accounts || file.no_host_accounts.unwrap_or(false);
    let console_shell = command.console_shell || file.console_shell.unwrap_or(false);
    Ok(KernelBuildSpec {
        profile,
        kind,
        profile_use,
        kernel_features: command.kernel_features.clone(),
        boot_programs,
        guest_programs_profile,
        prebuilt_wasm: None,
        skip_kernel_build: false,
        no_compiler_plugin,
        root_secret_key,
        bootfs_root: command.bootfs_root.clone(),
        init_wasm: command.init_wasm.clone(),
        components: command.components.clone(),
        accounts_policy,
        no_host_accounts,
        console_shell,
    })
}

/// The profile a `--release` kernel of this target is built against.
///
/// `None` for a target whose releases carry none: performance is
/// measured on one architecture (AGENTS.md §3.6) and it is the one whose
/// releases publish a profile, so on the others a release build is a
/// plain release build rather than one silently missing its profile.
///
/// For the target that does carry one, an empty store is a refusal and
/// never a plain kernel wearing a PGO label: the error names the fetch
/// command and the release job that publishes the asset.
fn release_kernel_profile(
    profile: &VmProfile,
    store: &KernelProfileStore,
    without_kernel_profile: bool,
) -> Result<Option<PathBuf>, VmConfigError> {
    if !profile.release_kernel_profile {
        if without_kernel_profile {
            return Err(VmConfigError::WithoutKernelProfileOnPlainTarget {
                arch: arch_label(profile.arch),
            });
        }
        return Ok(None);
    }
    // The control of a PGO measurement: the same target, built the way
    // every other target's release kernel is. Asked for by name and
    // never reached by a missing store, which stays a refusal below.
    if without_kernel_profile {
        return Ok(None);
    }
    let (_, path) = store
        .fetched()
        .map_err(|source| VmConfigError::ReleaseKernelProfile {
            arch: arch_label(profile.arch),
            source,
        })?;
    Ok(Some(absolute_profile(&path)?))
}

/// The profile path as cargo will read it.
///
/// `-C profile-use` is resolved by rustc against its own working
/// directory, which is the workspace root rather than the one the
/// inspector was invoked from, so a relative path typed on the command
/// line has to be made absolute here or it names a different file in the
/// build than it did in the shell.
fn absolute_profile(path: &Path) -> Result<PathBuf, ProfileUseError> {
    path.canonicalize().map_err(|source| ProfileUseError::Read {
        path: path.display().to_string(),
        source,
    })
}

/// The kernel image a session boots: an explicit path from the command
/// line or the config file, else the workspace artifact of the resolved
/// build.
fn resolve_kernel_path(
    explicit: Option<PathBuf>,
    configured: Option<PathBuf>,
    build: &KernelBuildSpec,
) -> Result<PathBuf, WorkspaceRootError> {
    match explicit.or(configured) {
        Some(kernel) => Ok(kernel),
        None => build.kernel_path(),
    }
}

/// The `helios-bootfs` payload a session boots: an explicit path from the
/// command line or the config file, else the one `kernel-prebuild` wrote
/// for the resolved build.
fn resolve_bootfs_path(
    explicit: Option<PathBuf>,
    configured: Option<PathBuf>,
    build: &KernelBuildSpec,
) -> Result<PathBuf, WorkspaceRootError> {
    match explicit.or(configured) {
        Some(bootfs) => Ok(bootfs),
        None => bootfs_path(build),
    }
}

/// The value of QEMU's `-smp`: `maxcpus` is named only when the VM holds
/// processors beyond the ones online at boot.
fn smp_argument(smp: u16, max_processors: Option<u16>) -> String {
    match max_processors {
        Some(max_processors) => format!("{smp},maxcpus={max_processors}"),
        None => smp.to_string(),
    }
}

/// Persisted VM hardware and boot-artifact specification saved by `vm hibernate`
/// into `<runtime-dir>/hibernate-vm.json` so `vm --resume <runtime-dir>`
/// reconstructs the exact machine identity (`HibernateIdentity`) and reuses
/// the same disks, firmware NVRAM, and TPM state directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct HibernateVmManifest {
    version: u32,
    arch: VmArch,
    build_kind: KernelBuildProfile,
    qemu_bin: PathBuf,
    kernel: PathBuf,
    bootfs: PathBuf,
    uefi_image: Option<PathBuf>,
    smp: u16,
    max_processors: Option<u16>,
    memory: String,
    numa_nodes: Option<u16>,
    numa_distance: Option<u8>,
    guest_ram: VmGuestRam,
    bios: Option<String>,
    baud: u32,
    cpu: Option<String>,
    accel: Option<String>,
    shared_dir: Option<PathBuf>,
    shared_dir_access: HostShareAccess,
    data_disk_bytes: u64,
    hibernate_disk_bytes: Option<u64>,
    disks: Vec<VmDiskSpec>,
    qemu_arg: Vec<String>,
    acpi: bool,
    iommu: bool,
    mte: bool,
    desktop: bool,
    #[serde(default)]
    gui: bool,
    display: VmDisplayBackend,
    renderer: Option<VmRendererConfig>,
    audiodev: VmAudioDev,
    tpm: Option<VmTpmBackend>,
    tpm_state_dir: Option<PathBuf>,
    virtio_devices: VirtioDeviceProfile,
    rpc_transport: VmRpcTransport,
    vsock_cid: u32,
    network: VmNetworkFile,
}

impl HibernateVmManifest {
    fn from_resolved(command: &ResolvedVmCommand, runtime_dir: &Path, artifact: &Path) -> Self {
        let canonical_or =
            |path: &Path| fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let uefi_image = (command.profile.boot_artifact == VmBootArtifactKind::LimineUefiDiskImage)
            .then(|| canonical_or(artifact));
        let guest_ram = match command.guest_ram {
            ResolvedGuestRam::Lazy => VmGuestRam::Lazy,
            ResolvedGuestRam::Prealloc { .. } => VmGuestRam::Prealloc,
        };
        let (tpm, tpm_state_dir) = match &command.tpm {
            Some(tpm) => (
                Some(tpm.backend()),
                Some(canonical_or(&tpm.state_dir(runtime_dir))),
            ),
            None => (None, None),
        };
        Self {
            version: HIBERNATE_MANIFEST_VERSION,
            arch: command.profile.arch,
            build_kind: command.build.kind,
            qemu_bin: command.qemu_bin.clone(),
            kernel: canonical_or(&command.kernel),
            bootfs: canonical_or(&command.bootfs),
            uefi_image,
            smp: command.smp,
            max_processors: command.max_processors,
            memory: command.memory.clone(),
            numa_nodes: command.numa.as_ref().map(NumaMachine::nodes),
            numa_distance: command.numa.as_ref().and_then(NumaMachine::distance),
            guest_ram,
            bios: command.bios.clone(),
            baud: command.baud,
            cpu: command.cpu.clone(),
            accel: command.accel.clone(),
            shared_dir: command.shared_dir.clone(),
            shared_dir_access: command.shared_dir_access,
            data_disk_bytes: command.data_disk_bytes,
            hibernate_disk_bytes: command.hibernate_disk_bytes,
            disks: command.disks.clone(),
            qemu_arg: command.qemu_arg.clone(),
            acpi: command.acpi,
            iommu: command.iommu,
            mte: command.mte,
            desktop: command.desktop,
            gui: command.gui,
            display: command.display,
            renderer: command.renderer.clone(),
            audiodev: command.audiodev.clone(),
            tpm,
            tpm_state_dir,
            virtio_devices: command.virtio_devices,
            rpc_transport: command.rpc_transport,
            vsock_cid: command.vsock_cid,
            network: command.network.to_file(),
        }
    }
}

fn write_hibernate_manifest(
    command: &ResolvedVmCommand,
    runtime_dir: &Path,
    artifact: &Path,
) -> Result<(), VmRuntimeError> {
    let manifest_path = runtime_dir.join(HIBERNATE_MANIFEST_FILE);
    let manifest = HibernateVmManifest::from_resolved(command, runtime_dir, artifact);
    let bytes = serde_json::to_vec_pretty(&manifest).map_err(|source| {
        VmRuntimeError::EncodeHibernateManifest {
            path: manifest_path.display().to_string(),
            source,
        }
    })?;
    fs::write(&manifest_path, bytes).map_err(|source| VmRuntimeError::WriteHibernateManifest {
        path: manifest_path.display().to_string(),
        source,
    })
}

fn resolve_resume(
    resume_dir: PathBuf,
    mut command: VmCommand,
) -> Result<ResolvedVmCommand, VmConfigError> {
    let manifest_path = resume_dir.join(HIBERNATE_MANIFEST_FILE);
    let bytes =
        fs::read(&manifest_path).map_err(|source| VmConfigError::ReadHibernateManifest {
            path: manifest_path.display().to_string(),
            source,
        })?;
    let manifest: HibernateVmManifest = serde_json::from_slice(&bytes).map_err(|source| {
        VmConfigError::DecodeHibernateManifest {
            path: manifest_path.display().to_string(),
            source,
        }
    })?;
    if manifest.version != HIBERNATE_MANIFEST_VERSION {
        return Err(VmConfigError::UnsupportedHibernateManifestVersion {
            path: manifest_path.display().to_string(),
            version: manifest.version,
        });
    }
    let session_command: Option<ResolvedVmSessionCommand> = command.command.take().map(Into::into);
    let profile = manifest.arch.profile();
    let build = KernelBuildSpec {
        profile,
        kind: manifest.build_kind,
        profile_use: None,
        kernel_features: Vec::new(),
        boot_programs: Vec::new(),
        guest_programs_profile: None,
        prebuilt_wasm: None,
        skip_kernel_build: true,
        no_compiler_plugin: false,
        root_secret_key: None,
        bootfs_root: None,
        init_wasm: None,
        components: None,
        accounts_policy: None,
        no_host_accounts: false,
        console_shell: false,
    };
    let numa = NumaMachine::resolve(
        manifest.numa_nodes,
        manifest.numa_distance,
        manifest.smp,
        manifest.max_processors,
        &manifest.memory,
    )?;
    let guest_ram = ResolvedGuestRam::resolve(manifest.guest_ram)?;
    let tpm = VmTpm::resolve(
        manifest.tpm,
        manifest.tpm_state_dir,
        profile.tpm,
        arch_label(manifest.arch),
    )?;
    if manifest.rpc_transport == VmRpcTransport::Vsock {
        crate::vsock::preflight()?;
        if command.serial_stdio || command.serial_pty {
            return Err(VmConfigError::VsockWithSerialConsole);
        }
        if manifest.vsock_cid < 3 {
            return Err(VmConfigError::ReservedVsockCid);
        }
    }
    let effective_profile = profile.for_iommu(manifest.iommu);
    let network = VmNetwork::resolve(command.network, manifest.network);
    let qemu_net = effective_profile
        .network
        .map(|device| {
            network.render(
                device,
                manifest.virtio_devices,
                manifest.smp,
                HostPlatform::current(),
            )
        })
        .transpose()?;
    if command.gdb_wait && command.gdb.is_none() {
        return Err(VmConfigError::GdbWaitWithoutGdb);
    }
    if command.serial_stdio && matches!(command.monitor.as_deref(), Some("stdio")) {
        return Err(VmConfigError::SerialStdioWithMonitorStdio);
    }

    Ok(ResolvedVmCommand {
        profile,
        build,
        qemu_bin: manifest.qemu_bin,
        kernel: manifest.kernel,
        bootfs: manifest.bootfs,
        explicit_kernel: true,
        explicit_bootfs: true,
        uefi_image: manifest.uefi_image,
        socket: command.socket,
        serial_stdio: command.serial_stdio,
        serial_pty: command.serial_pty,
        no_build: true,
        smp: manifest.smp,
        max_processors: manifest.max_processors,
        memory: manifest.memory,
        numa,
        guest_ram,
        bios: manifest.bios,
        baud: manifest.baud,
        cpu: manifest.cpu,
        accel: manifest.accel,
        shared_dir: manifest.shared_dir,
        shared_dir_access: manifest.shared_dir_access,
        data_disk_bytes: manifest.data_disk_bytes,
        hibernate_disk_bytes: manifest.hibernate_disk_bytes,
        resume: true,
        restore: None,
        disks: manifest.disks,
        gdb: command.gdb,
        gdb_wait: command.gdb_wait,
        monitor: command.monitor,
        qmp: command.qmp,
        qemu_log: command.qemu_log,
        debug_serial_log: command.debug_serial_log,
        qemu_trace: command.qemu_trace,
        qemu_trace_log: command.qemu_trace_log,
        qemu_arg: manifest.qemu_arg,
        enable_targets: command.enable_targets,
        kill_after_lines: command.kill_after_lines,
        runtime_dir: Some(resume_dir),
        keep_runtime_dir: true,
        acpi: manifest.acpi,
        iommu: manifest.iommu,
        mte: manifest.mte,
        desktop: manifest.desktop,
        gui: manifest.gui,
        display: manifest.display,
        renderer: manifest.renderer,
        audiodev: manifest.audiodev,
        tpm,
        virtio_devices: manifest.virtio_devices,
        rpc_transport: manifest.rpc_transport,
        vsock_cid: manifest.vsock_cid,
        network,
        qemu_net,
        needs_qmp: session_command
            .as_ref()
            .is_some_and(ResolvedVmSessionCommand::needs_qmp),
        command: session_command,
    })
}

fn resolve_restore(
    restore_dir: PathBuf,
    mut command: VmCommand,
) -> Result<ResolvedVmCommand, VmConfigError> {
    let manifest = snapshot::read_manifest(&restore_dir)?;
    let profile = manifest.arch.profile();
    snapshot::validate_snapshot_preflight(
        profile,
        manifest.renderer.as_ref(),
        manifest.rpc_transport,
    )?;

    let require_file = |kind: &'static str, path: PathBuf| -> Result<PathBuf, VmConfigError> {
        if !path.is_file() {
            return Err(VmConfigError::MissingSnapshotArtifact {
                kind,
                path: path.display().to_string(),
            });
        }
        Ok(fs::canonicalize(&path).unwrap_or(path))
    };

    let state_path = require_file("migration state", restore_dir.join(SNAPSHOT_STATE_FILE))?;
    let data_disk_source = require_file("data disk", restore_dir.join(&manifest.data_disk_file))?;
    let edk2_vars_source = manifest
        .edk2_vars_file
        .as_ref()
        .map(|name| require_file("firmware variable store", restore_dir.join(name)))
        .transpose()?;
    let hibernate_disk_source = manifest
        .hibernate_disk_file
        .as_ref()
        .map(|name| require_file("hibernate disk", restore_dir.join(name)))
        .transpose()?;
    let tpm_state_source = manifest
        .tpm_state_dir
        .as_ref()
        .map(|name| {
            let path = restore_dir.join(name);
            if !path.is_dir() {
                return Err(VmConfigError::MissingSnapshotArtifact {
                    kind: "TPM state directory",
                    path: path.display().to_string(),
                });
            }
            Ok(fs::canonicalize(&path).unwrap_or(path))
        })
        .transpose()?;

    let mut disks = Vec::with_capacity(manifest.disks.len());
    let mut writable_disk_sources = Vec::new();
    for (index, entry) in manifest.disks.iter().enumerate() {
        if let Some(snapshot_file) = &entry.snapshot_file {
            let source = require_file("extra disk snapshot", restore_dir.join(snapshot_file))?;
            writable_disk_sources.push((index, source));
        }
        disks.push(VmDiskSpec {
            image: entry.source.clone(),
            serial: entry.serial.clone(),
            readonly: entry.readonly,
        });
    }

    let session_command: Option<ResolvedVmSessionCommand> = command.command.take().map(Into::into);
    let build = KernelBuildSpec {
        profile,
        kind: manifest.build_kind,
        profile_use: None,
        kernel_features: manifest.kernel_features.clone(),
        boot_programs: Vec::new(),
        guest_programs_profile: None,
        prebuilt_wasm: None,
        skip_kernel_build: true,
        no_compiler_plugin: false,
        root_secret_key: None,
        bootfs_root: None,
        init_wasm: None,
        components: None,
        accounts_policy: None,
        no_host_accounts: false,
        console_shell: false,
    };

    let explicit_kernel = command.kernel.is_some() || manifest.explicit_kernel;
    let explicit_bootfs = command.bootfs.is_some() || manifest.explicit_bootfs;
    let checkout_kernel = match command.kernel.take() {
        Some(path) => path,
        None if manifest.explicit_kernel => manifest.kernel.clone(),
        None => match &manifest.profile_use_digest {
            Some(digest) => repo_root()?
                .join("target")
                .join(NAMED_PROFILE_KERNELS)
                .join(digest)
                .join(profile.cargo_target)
                .join(manifest.build_kind.directory())
                .join(profile.kernel_artifact_name),
            None => build.kernel_path()?,
        },
    };
    let checkout_bootfs = match command.bootfs.take() {
        Some(path) => path,
        None if manifest.explicit_bootfs => manifest.bootfs.clone(),
        None => bootfs_path(&build)?,
    };

    // Refuse before starting QEMU whenever this checkout's kernel or bootfs
    // differs from the manifest recorded when the snapshot was taken.
    snapshot::verify_checkout_artifact("kernel", &checkout_kernel, &manifest.kernel_sha256)?;
    snapshot::verify_checkout_artifact("bootfs", &checkout_bootfs, &manifest.bootfs_sha256)?;

    let numa = NumaMachine::resolve(
        manifest.numa_nodes,
        manifest.numa_distance,
        manifest.smp,
        manifest.max_processors,
        &manifest.memory,
    )?;
    let guest_ram = ResolvedGuestRam::resolve(manifest.guest_ram)?;
    let tpm = VmTpm::resolve(manifest.tpm, None, profile.tpm, arch_label(manifest.arch))?;
    let shared_dir = match command.shared_dir.take() {
        Some(override_dir) => {
            if manifest.shared_dir.is_none() {
                return Err(VmConfigError::RestoreHostShareTopologyMismatch);
            }
            Some(override_dir)
        }
        None => manifest.shared_dir,
    };
    if let Some(ref dir) = shared_dir
        && !dir.is_dir()
    {
        return Err(VmConfigError::SharedDirMissing {
            path: dir.display().to_string(),
        });
    }
    let effective_profile = profile.for_iommu(manifest.iommu);
    let network = VmNetwork::resolve(command.network, manifest.network);
    let qemu_net = effective_profile
        .network
        .map(|device| {
            network.render(
                device,
                manifest.virtio_devices,
                manifest.smp,
                HostPlatform::current(),
            )
        })
        .transpose()?;
    if command.gdb_wait && command.gdb.is_none() {
        return Err(VmConfigError::GdbWaitWithoutGdb);
    }
    if command.serial_stdio && matches!(command.monitor.as_deref(), Some("stdio")) {
        return Err(VmConfigError::SerialStdioWithMonitorStdio);
    }

    Ok(ResolvedVmCommand {
        profile,
        build,
        qemu_bin: command.qemu_bin.unwrap_or(manifest.qemu_bin),
        kernel: checkout_kernel,
        bootfs: checkout_bootfs,
        explicit_kernel,
        explicit_bootfs,
        uefi_image: manifest.uefi_image,
        socket: command.socket,
        serial_stdio: command.serial_stdio,
        serial_pty: command.serial_pty,
        no_build: true,
        smp: manifest.smp,
        max_processors: manifest.max_processors,
        memory: manifest.memory,
        numa,
        guest_ram,
        bios: manifest.bios,
        baud: manifest.baud,
        cpu: manifest.cpu,
        accel: manifest.accel,
        shared_dir,
        shared_dir_access: manifest.shared_dir_access,
        data_disk_bytes: manifest.data_disk_bytes,
        hibernate_disk_bytes: manifest.hibernate_disk_bytes,
        resume: false,
        restore: Some(ResolvedRestore {
            state_path,
            data_disk_source,
            edk2_vars_source,
            hibernate_disk_source,
            tpm_state_source,
            writable_disk_sources,
            pre_snapshot_generation: manifest.generation,
            machine_public_key: manifest.machine_public_key,
        }),
        disks,
        gdb: command.gdb,
        gdb_wait: command.gdb_wait,
        monitor: command.monitor,
        qmp: command.qmp,
        qemu_log: command.qemu_log,
        debug_serial_log: command.debug_serial_log,
        qemu_trace: command.qemu_trace,
        qemu_trace_log: command.qemu_trace_log,
        qemu_arg: manifest.qemu_arg,
        enable_targets: command.enable_targets,
        kill_after_lines: command.kill_after_lines,
        runtime_dir: command.runtime_dir,
        keep_runtime_dir: command.keep_runtime_dir,
        acpi: manifest.acpi,
        iommu: manifest.iommu,
        mte: manifest.mte,
        desktop: manifest.desktop,
        gui: manifest.gui,
        display: manifest.display,
        renderer: manifest.renderer,
        audiodev: manifest.audiodev,
        tpm,
        virtio_devices: manifest.virtio_devices,
        rpc_transport: manifest.rpc_transport,
        vsock_cid: manifest.vsock_cid,
        network,
        qemu_net,
        needs_qmp: true,
        command: session_command,
    })
}

fn resolve(mut command: VmCommand) -> Result<ResolvedVmCommand, VmConfigError> {
    if let Some(resume_dir) = command.resume.take() {
        return resolve_resume(resume_dir, command);
    }
    if let Some(restore_dir) = command.restore.take() {
        return resolve_restore(restore_dir, command);
    }
    let file = load_config_file(command.config.as_deref())?;
    let session_command: Option<ResolvedVmSessionCommand> = command.command.take().map(Into::into);
    let mut build = resolve_build(&command, &file, session_command.as_ref())?;
    let profile = build.profile;
    let arch = profile.arch;
    let debug = debug_shortcut(&command, &file);
    let qemu_bin = command
        .qemu_bin
        .or(file.qemu_bin)
        .unwrap_or_else(|| PathBuf::from(profile.qemu_bin));
    let baud = command.baud.or(file.baud).unwrap_or(DEFAULT_BAUD);
    let mut no_build = command.no_build;
    let mut uefi_image = None;
    let explicit_kernel = command.kernel.or(file.kernel);
    let explicit_bootfs = command.bootfs.or(file.bootfs);
    let has_explicit_kernel = explicit_kernel.is_some()
        || matches!(
            command.prebuilt,
            Some(VmPrebuiltMode::Image | VmPrebuiltMode::Kernel)
        );
    let has_explicit_bootfs =
        explicit_bootfs.is_some() || matches!(command.prebuilt, Some(VmPrebuiltMode::Image));
    let explicit_release = command.release || file.release.unwrap_or(false);
    let explicit_debug = debug || command.kernel_debug || file.kernel_debug.unwrap_or(false);

    let (kernel, bootfs) = if let Some(mode) = command.prebuilt {
        let explicit_profile = match mode {
            VmPrebuiltMode::Image | VmPrebuiltMode::Kernel => {
                if explicit_release {
                    Some("release")
                } else if explicit_debug {
                    Some("debug")
                } else {
                    None
                }
            }
            VmPrebuiltMode::Userspace => {
                if let Some(guest_profile) = build.guest_programs_profile {
                    Some(guest_profile.as_str())
                } else if explicit_release {
                    Some("release")
                } else if explicit_debug {
                    Some("debug")
                } else {
                    None
                }
            }
        };
        let resolved = resolve_prebuilt(&PrebuiltRequest {
            mode,
            arch,
            explicit_profile,
            kernel_features: &build.kernel_features,
            boot_programs: &build.boot_programs,
            baud,
            run_id: command.prebuilt_run,
            git_ref: command.prebuilt_ref.as_deref(),
            dir: command.prebuilt_dir.as_deref(),
            host_build_kind: build.kind,
        })?;
        match resolved {
            ResolvedPrebuilt::Image {
                kernel,
                bootfs,
                uefi_image: prebuilt_uefi,
            } => {
                if explicit_kernel.is_some() {
                    return Err(PrebuiltError::ConflictsWithExplicitPath {
                        mode: "image",
                        flag: "--kernel",
                    }
                    .into());
                }
                if explicit_bootfs.is_some() {
                    return Err(PrebuiltError::ConflictsWithExplicitPath {
                        mode: "image",
                        flag: "--bootfs",
                    }
                    .into());
                }
                uefi_image = prebuilt_uefi;
                no_build = true;
                (kernel, bootfs)
            }
            ResolvedPrebuilt::Kernel {
                kernel,
                root_public_key,
            } => {
                if explicit_kernel.is_some() {
                    return Err(PrebuiltError::ConflictsWithExplicitPath {
                        mode: "kernel",
                        flag: "--kernel",
                    }
                    .into());
                }
                let default_prebuild_dir = kernel_prebuild_dir(&build).ok();
                let bootfs_matches = verify_kernel_root_key_compatibility(
                    &root_public_key,
                    explicit_bootfs.as_deref(),
                    build.root_secret_key.as_deref(),
                    default_prebuild_dir.as_deref(),
                )?;
                if bootfs_matches {
                    no_build = true;
                } else {
                    build.skip_kernel_build = true;
                }
                let bootfs = resolve_bootfs_path(explicit_bootfs, None, &build)?;
                (kernel, bootfs)
            }
            ResolvedPrebuilt::Userspace { dir, guest_profile } => {
                build.prebuilt_wasm = Some(dir);
                build.guest_programs_profile = Some(guest_profile);
                let kernel = resolve_kernel_path(explicit_kernel, None, &build)?;
                let bootfs = resolve_bootfs_path(explicit_bootfs, None, &build)?;
                (kernel, bootfs)
            }
        }
    } else {
        let kernel = resolve_kernel_path(explicit_kernel, None, &build)?;
        let bootfs = resolve_bootfs_path(explicit_bootfs, None, &build)?;
        (kernel, bootfs)
    };
    let smp = command.smp.or(file.smp).unwrap_or(profile.default_smp);
    let max_processors = command.max_processors.or(file.max_processors);
    if let Some(max_processors) = max_processors
        && max_processors < smp
    {
        return Err(VmConfigError::MaxProcessorsBelowSmp {
            smp,
            max_processors,
        });
    }
    let memory = command
        .memory
        .or(file.memory)
        .unwrap_or_else(|| profile.default_memory.to_owned());
    let numa = NumaMachine::resolve(
        command.numa_nodes.or(file.numa_nodes),
        command.numa_distance.or(file.numa_distance),
        smp,
        max_processors,
        &memory,
    )?;
    let guest_ram =
        ResolvedGuestRam::resolve(command.guest_ram.or(file.guest_ram).unwrap_or_default())?;
    let bios = command
        .bios
        .or(file.bios)
        .or_else(|| profile.default_bios.map(str::to_owned));
    let accel = resolve_accel(command.accel, file.accel, profile)?;
    let cpu = command
        .cpu
        .or(file.cpu)
        .or_else(|| default_cpu(profile, accel.as_deref()).map(str::to_owned));
    let shared_dir = command.shared_dir.or(file.shared_dir);
    let shared_dir_access = match (command.shared_dir_writable, &shared_dir) {
        (false, _) => HostShareAccess::ReadOnly,
        (true, Some(_)) => HostShareAccess::ReadWrite,
        (true, None) => return Err(VmConfigError::WritableShareWithoutDir),
    };
    let data_disk_bytes = command
        .data_disk_size
        .or(file.data_disk_size)
        .unwrap_or(DEFAULT_DATA_DISK_BYTES);
    if data_disk_bytes == 0 {
        return Err(VmConfigError::ZeroDataDiskSize);
    }
    let hibernate_disk_bytes = command.hibernate_disk_size.or(file.hibernate_disk_size);
    if hibernate_disk_bytes == Some(0) {
        return Err(VmConfigError::ZeroHibernateDiskSize);
    }
    let disks = resolve_disks(file.disk, command.disks, hibernate_disk_bytes.is_some())?;
    let gdb = command
        .gdb
        .or(file.gdb)
        .or_else(|| debug.then(|| DEFAULT_GDB_ENDPOINT.to_owned()));
    let gdb_wait = debug || command.gdb_wait || file.gdb_wait.unwrap_or(false);
    if gdb_wait && gdb.is_none() {
        return Err(VmConfigError::GdbWaitWithoutGdb);
    }
    let rpc_transport = command
        .rpc_transport
        .or(file.rpc_transport)
        .unwrap_or_default();
    let vsock_cid = command
        .vsock_cid
        .or(file.vsock_cid)
        .unwrap_or_else(crate::vsock::default_guest_cid);
    if rpc_transport == VmRpcTransport::Vsock {
        // Refuse here, before anything is built or booted: a host that
        // cannot provide the device would otherwise fail deep inside
        // QEMU with a message about a device model that does not exist.
        crate::vsock::preflight()?;
        if command.serial_stdio || command.serial_pty {
            return Err(VmConfigError::VsockWithSerialConsole);
        }
        if vsock_cid < 3 {
            return Err(VmConfigError::ReservedVsockCid);
        }
    }
    let monitor = command.monitor.or(file.monitor);
    if command.serial_stdio && matches!(monitor.as_deref(), Some("stdio")) {
        return Err(VmConfigError::SerialStdioWithMonitorStdio);
    }
    let qmp = command.qmp.or(file.qmp);
    let qemu_log = command.qemu_log.or(file.qemu_log);
    let debug_serial_log = command.debug_serial_log.or(file.debug_serial_log);
    let mut qemu_trace = file.qemu_trace;
    qemu_trace.extend(command.qemu_trace);
    let qemu_trace_log = command.qemu_trace_log.or(file.qemu_trace_log);
    let mut qemu_arg = file.qemu_arg;
    qemu_arg.extend(command.qemu_arg);
    let mut enable_targets = file.enable_targets;
    enable_targets.extend(command.enable_targets);
    let runtime_dir = command.runtime_dir.or(file.runtime_dir);
    let keep_runtime_dir = debug
        || command.keep_runtime_dir
        || file.keep_runtime_dir.unwrap_or(false)
        || matches!(
            session_command,
            Some(ResolvedVmSessionCommand::Hibernate(_))
        );
    let acpi = command.acpi || file.acpi.unwrap_or(false);
    if acpi && profile.acpi_machine.is_none() {
        return Err(VmConfigError::AcpiUnavailable {
            arch: arch_label(arch),
        });
    }
    let iommu = command.iommu || file.iommu.unwrap_or(false);
    if iommu && profile.iommu.is_none() {
        return Err(VmConfigError::IommuUnavailable {
            arch: arch_label(arch),
        });
    }
    let mte = resolve_mte(command.mte.or(file.mte), arch, accel.as_deref(), &memory)?;
    let hostmem = command.renderer_hostmem.or(file.renderer_hostmem);
    let renderer = match (command.renderer.or(file.renderer), hostmem) {
        (Some(kind), hostmem) => Some(VmRendererConfig {
            kind,
            hostmem: hostmem.unwrap_or_else(|| VmRendererConfig::DEFAULT_HOSTMEM.to_owned()),
        }),
        (None, None) => None,
        (None, Some(_)) => return Err(VmConfigError::RendererHostmemWithoutRenderer),
    };
    let gui = command.gui || file.gui.unwrap_or(false);
    // A named renderer is a property of the desktop's display device,
    // so asking for one is asking for the desktop it lives on; `--gui`
    // opens a window onto that desktop, so it implies `--desktop` too.
    let desktop = command.desktop || file.desktop.unwrap_or(false) || renderer.is_some() || gui;
    let display =
        resolve_display_backend(gui, command.display.or(file.display), std::env::consts::OS)?;
    let audiodev = match command.audiodev.or(file.audiodev) {
        Some(text) => VmAudioDev::parse(&text)?,
        None => VmAudioDev::default(),
    };
    let tpm = VmTpm::resolve(
        command.tpm.or(file.tpm),
        command.tpm_state.or(file.tpm_state),
        profile.tpm,
        arch_label(arch),
    )?;
    let virtio_devices = VirtioDeviceProfile {
        ring: if command.virtio_packed || file.virtio_packed.unwrap_or(false) {
            VirtioRingLayout::Packed
        } else {
            VirtioRingLayout::Split
        },
        completion: if command.virtio_in_order || file.virtio_in_order.unwrap_or(false) {
            VirtioCompletionOrder::InOrder
        } else {
            VirtioCompletionOrder::Unordered
        },
        access: if iommu {
            VirtioPlatformAccess::Confined
        } else {
            VirtioPlatformAccess::Direct
        },
    };

    if matches!(session_command, Some(ResolvedVmSessionCommand::Snapshot(_))) {
        snapshot::validate_snapshot_preflight(profile, renderer.as_ref(), rpc_transport)?;
    }

    let effective_profile = profile.for_iommu(iommu);
    let network = VmNetwork::resolve(command.network, file.network);
    let qemu_net = effective_profile
        .network
        .map(|device| network.render(device, virtio_devices, smp, HostPlatform::current()))
        .transpose()?;

    Ok(ResolvedVmCommand {
        profile,
        build,
        qemu_bin,
        kernel,
        bootfs,
        explicit_kernel: has_explicit_kernel,
        explicit_bootfs: has_explicit_bootfs,
        uefi_image,
        socket: command.socket,
        serial_stdio: command.serial_stdio,
        serial_pty: command.serial_pty,
        no_build,
        smp,
        max_processors,
        memory,
        numa,
        guest_ram,
        bios,
        baud,
        cpu,
        accel,
        shared_dir,
        shared_dir_access,
        data_disk_bytes,
        hibernate_disk_bytes,
        resume: false,
        restore: None,
        disks,
        gdb,
        gdb_wait,
        monitor,
        qmp,
        qemu_log,
        debug_serial_log,
        qemu_trace,
        qemu_trace_log,
        qemu_arg,
        enable_targets,
        kill_after_lines: command.kill_after_lines,
        runtime_dir,
        keep_runtime_dir,
        acpi,
        iommu,
        mte,
        desktop,
        gui,
        display,
        renderer,
        audiodev,
        tpm,
        virtio_devices,
        rpc_transport,
        vsock_cid,
        network,
        qemu_net,
        needs_qmp: session_command
            .as_ref()
            .is_some_and(ResolvedVmSessionCommand::needs_qmp),
        command: session_command,
    })
}

/// Resolves the single accelerator a VM boots under.
///
/// The command line overrides the config file, and a config file carrying more
/// than one entry is refused so QEMU is never handed an ordered fallback chain.
fn resolve_accel(
    command: Option<String>,
    file: Vec<String>,
    profile: &VmProfile,
) -> Result<Option<String>, VmConfigError> {
    if file.len() > 1 {
        return Err(VmConfigError::MultipleAccelerators { accelerators: file });
    }
    match command.or_else(|| file.into_iter().next()) {
        Some(accel) => Ok(Some(accel)),
        None => Ok(default_accel(profile)?),
    }
}

/// The accelerator name of one `-accel` value, which may carry options
/// after a comma (`tcg,thread=multi`).
fn accel_name(accel: &str) -> &str {
    accel.split_once(',').map_or(accel, |(name, _)| name)
}

/// Whether a `-m` value carries the hotplug keys QEMU's `virt` machine
/// cannot honour together with allocation-tag storage.
fn memory_has_hotplug(memory: &str) -> bool {
    memory.split(',').skip(1).any(|entry| {
        matches!(
            entry.split_once('=').map(|(key, _)| key),
            Some("slots" | "maxmem")
        )
    })
}

/// Whether the machine gets allocation-tag storage.
///
/// Unset, it is on for aarch64 when the accelerator is TCG (the only
/// one QEMU gives tag storage on the hosts this project uses, and not a
/// session whose `--memory` asks for hotplug, which the storage rules
/// out) and off otherwise. A stated `on` is refused where QEMU cannot
/// honour it, before it starts.
fn resolve_mte(
    requested: Option<VmMte>,
    arch: VmArch,
    accel: Option<&str>,
    memory: &str,
) -> Result<bool, VmConfigError> {
    let aarch64 = arch == VmArch::Aarch64;
    match requested {
        Some(VmMte::Off) => Ok(false),
        Some(VmMte::On) => {
            if !aarch64 {
                return Err(VmConfigError::MteUnavailable {
                    arch: arch_label(arch),
                });
            }
            if accel.map(accel_name) == Some("hvf") {
                return Err(VmConfigError::MteUnderHvf);
            }
            if memory_has_hotplug(memory) {
                return Err(VmConfigError::MteWithMemoryHotplug {
                    memory: memory.to_owned(),
                });
            }
            Ok(true)
        }
        None => Ok(aarch64 && accel.map(accel_name) == Some("tcg") && !memory_has_hotplug(memory)),
    }
}

fn load_config_file(path: Option<&Path>) -> Result<VmConfigFile, VmConfigError> {
    let path = path.map(Path::to_path_buf).or_else(default_config_path);
    let Some(path) = path else {
        return Ok(VmConfigFile::default());
    };
    if !path.is_file() {
        return Ok(VmConfigFile::default());
    }
    let bytes = fs::read(&path).map_err(|source| VmConfigError::ReadConfig {
        path: path.display().to_string(),
        source,
    })?;
    serde_json::from_slice(&bytes).map_err(|source| VmConfigError::DecodeConfig {
        path: path.display().to_string(),
        source,
    })
}

fn default_config_path() -> Option<PathBuf> {
    ProjectDirs::from("cool", "lexo", "helios-inspector")
        .map(|dirs| dirs.config_dir().join("vm.json"))
}

/// Why one of a profile's native accelerators cannot run on this host.
///
/// Each variant names the exact thing that was inspected, because the
/// whole point of refusing to fall back is that the caller learns which
/// check failed instead of silently getting an emulator.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AcceleratorUnavailable {
    #[error("`{accelerator}` needs a {required} host and this one is {host}")]
    HostArchitecture {
        accelerator: &'static str,
        required: &'static str,
        host: &'static str,
    },
    #[error("`hvf` needs a macOS host and this one runs {host_os}")]
    HvfHostOs { host_os: &'static str },
    #[error("`hvf` needs `kern.hv_support=1`; this host reports {reported}")]
    HvfUnsupported { reported: String },
    #[error("`hvf` needs `kern.hv_support`, which `sysctl` could not read: {source}")]
    HvfProbeFailed {
        #[source]
        source: io::Error,
    },
    #[error("`kvm` needs /dev/kvm and this host has no such node")]
    KvmNodeMissing,
    #[error("`kvm` needs read/write access to /dev/kvm: {source}")]
    KvmNodeUnusable {
        #[source]
        source: io::Error,
    },
}

/// No accelerator the profile calls native is available on this host.
///
/// Emulation is a deliberate choice, never a fallback: a lane that
/// quietly dropped to TCG reported HVF numbers that were TCG numbers for
/// weeks (#118), so the inspector refuses to pick the emulator for the
/// caller and says exactly what it inspected.
#[derive(Debug, thiserror::Error)]
#[error(
    "no accelerator the {arch} profile can use is available on this host:\n{}\n\
     pass `--accel tcg` to run under emulation on purpose",
    .checks.iter().map(|check| format!("  - {check}")).collect::<Vec<_>>().join("\n")
)]
pub(crate) struct NoNativeAccelerator {
    arch: &'static str,
    checks: Vec<AcceleratorUnavailable>,
}

/// Picks the profile's accelerator when the caller named none: the first
/// native accelerator this host can actually provide, and an error
/// naming every failed check when it can provide none. Profiles with no
/// native accelerator keep QEMU's own default.
fn default_accel(profile: &VmProfile) -> Result<Option<String>, NoNativeAccelerator> {
    if profile.default_accel.is_empty() {
        return Ok(None);
    }
    let mut checks = Vec::new();
    for accel in profile.default_accel {
        match probe_accel(profile.arch, accel) {
            Ok(()) => return Ok(Some((*accel).to_owned())),
            Err(check) => checks.push(check),
        }
    }
    Err(NoNativeAccelerator {
        arch: arch_label(profile.arch),
        checks,
    })
}

/// Inspects the host state one named accelerator needs.
fn probe_accel(arch: VmArch, accel: &'static str) -> Result<(), AcceleratorUnavailable> {
    let required = match arch {
        VmArch::Aarch64 => "aarch64",
        VmArch::X86_64 => "x86_64",
        // No host this runs on executes riscv64 natively, so no riscv64
        // profile names a native accelerator in the first place.
        VmArch::Riscv64 => "riscv64",
    };
    if std::env::consts::ARCH != required {
        return Err(AcceleratorUnavailable::HostArchitecture {
            accelerator: accel,
            required,
            host: std::env::consts::ARCH,
        });
    }
    match accel {
        // The OS check alone is not enough: virtualized macOS hosts
        // without nested virtualization (e.g. CI runners) ship the
        // Hypervisor framework but report kern.hv_support=0, and QEMU
        // aborts with HV_UNSUPPORTED if HVF is requested anyway.
        "hvf" => {
            if std::env::consts::OS != "macos" {
                return Err(AcceleratorUnavailable::HvfHostOs {
                    host_os: std::env::consts::OS,
                });
            }
            let output = std::process::Command::new("sysctl")
                .args(["-n", "kern.hv_support"])
                .output()
                .map_err(|source| AcceleratorUnavailable::HvfProbeFailed { source })?;
            let reported = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if reported == "1" {
                Ok(())
            } else {
                Err(AcceleratorUnavailable::HvfUnsupported { reported })
            }
        }
        // Existence is not enough either: the node is root:kvm 0660 on a
        // stock udev, and a caller outside that group learns so here
        // rather than from QEMU aborting after the kernel build.
        "kvm" => match File::options().read(true).write(true).open("/dev/kvm") {
            Ok(_) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                Err(AcceleratorUnavailable::KvmNodeMissing)
            }
            Err(source) => Err(AcceleratorUnavailable::KvmNodeUnusable { source }),
        },
        _ => Ok(()),
    }
}

/// `-cpu host` is only valid under a native accelerator; TCG (or QEMU's
/// default accelerator) needs the emulated `max` model instead.
fn default_cpu(profile: &VmProfile, accel: Option<&str>) -> Option<&'static str> {
    let native = accel
        .map(accel_name)
        .is_some_and(|name| name == "hvf" || name == "kvm");
    match profile.default_cpu {
        Some("host") if !native => Some("max"),
        other => other,
    }
}

fn ensure_qemu_command(command: &ResolvedVmCommand) -> Result<(), VmConfigError> {
    if let Some(shared_dir) = &command.shared_dir
        && !shared_dir.is_dir()
    {
        return Err(VmConfigError::SharedDirMissing {
            path: shared_dir.display().to_string(),
        });
    }
    if command.profile.arch == VmArch::Aarch64
        && command.accel.as_deref().map(accel_name) == Some("hvf")
        && std::env::consts::ARCH != "aarch64"
    {
        return Err(VmConfigError::HvfNeedsAarch64Host);
    }
    // Host state the selected backend depends on is checked before the
    // kernel build, so a missing tap costs seconds rather than a rebuild.
    if let Some(qemu_net) = &command.qemu_net {
        command
            .network
            .preflight(&command.qemu_bin, qemu_net.queue_pairs())?;
    }
    if let Some(tpm) = &command.tpm {
        tpm.preflight()?;
    }
    Ok(())
}

fn build_vm(command: &KernelBuildSpec) -> Result<(), VmBuildError> {
    let repo_root = repo_root()?;
    // A `helios-cli` named by `HELIOS_CLI_BIN` is the one the prebuild
    // runs (`discover_helios_cli`), so building the workspace's is waste.
    if std::env::var_os("HELIOS_CLI_BIN").is_none() {
        run_step(
            "building helios-cli",
            command
                .kind
                .host()
                .cargo_build_command(&repo_root)
                .arg("-p")
                .arg("helios-cli"),
        )?;
    }
    run_kernel_prebuild(command)?;
    if command.skip_kernel_build {
        return Ok(());
    }
    let kernel_label = match &command.profile_use {
        // Which profile a PGO kernel was built from is part of what it
        // is, so the build says it rather than leaving a release build
        // and a profile-guided one looking alike.
        Some(profile) => format!(
            "building {} kernel against {}",
            arch_label(command.profile.arch),
            profile.path().display()
        ),
        None => format!("building {} kernel", arch_label(command.profile.arch)),
    };
    let mut kernel_build = kernel_build_command(&repo_root, command);
    export_trusted_root_public_key(&mut kernel_build, command)?
        .arg("--target")
        .arg(command.profile.cargo_target_argument())
        .arg("--bin")
        .arg(command.profile.kernel_artifact_name);
    let kernel = command.kernel_path()?;
    // An image an earlier run linked from the same inputs is taken from
    // the artifact cache instead of linked again (#1023).
    let cache = KernelImageCache::open(KernelImageBuild {
        cli: discover_helios_cli(command.kind)?,
        repo_root: &repo_root,
        cargo: &kernel_build,
        profile: command.profile_use.as_ref().map(KernelProfileUse::path),
        public_key: kernel_prebuild_dir(command)?.join(ROOT_PUBLIC_FILE),
        image: kernel.clone(),
        target: command.profile.cargo_target_argument(),
        target_dir: command.target_dir(&repo_root).path().to_path_buf(),
    })?;
    let restored = match &cache {
        Some(cache) => cache.restore()?,
        None => false,
    };
    if restored {
        eprintln!("{kernel_label}: restored from the artifact cache");
    } else if command.profile_use.is_some() {
        // A profile-use build emits one warning per function the profile
        // covers nothing about, thousands of them; they are captured to a
        // list beside the kernel and the step log gets the count (#329).
        run_pgo_kernel_step(&kernel_label, &mut kernel_build, command, &kernel)?;
    } else {
        run_step(&kernel_label, &mut kernel_build)?;
    }
    // The image carries the public key alone; the secret this build's
    // prebuild signed with must not be anywhere in it.
    root_secret_scan::scan_image(&kernel, &command.root_secret_key_path()?)?;
    if command.profile.arch == VmArch::X86_64 && command.kind.audited_for_legacy_encoding() {
        x86_image_audit::audit(&kernel)?;
    }
    // Stored after the scan and the audit, so the cache holds no image
    // either refused.
    if !restored && let Some(cache) = &cache {
        cache.store()?;
    }
    // An inspector named by `HELIOS_INSPECTOR_BIN`, or the workspace binary
    // currently executing this command, is already built; rebuilding it in
    // place wastes a compile and on macOS overwrites a code-signed `helios`
    // binary with a fresh ad-hoc build.
    let host_profile = command.kind.host();
    if should_build_workspace_inspector(
        &repo_root,
        host_profile,
        std::env::var_os("HELIOS_INSPECTOR_BIN").as_deref(),
        std::env::var_os("CARGO_TARGET_DIR").as_deref(),
        std::env::current_exe().ok().as_deref(),
    ) {
        run_step(
            "building inspector",
            host_profile
                .cargo_build_command(&repo_root)
                .arg("-p")
                .arg("helios-inspector"),
        )?;
    }
    Ok(())
}

fn workspace_inspector_binary_path(
    repo_root: &Path,
    host_profile: HostBuildProfile,
    cargo_target_dir: Option<&OsStr>,
) -> PathBuf {
    let target_root = match cargo_target_dir.filter(|value| !value.is_empty()) {
        Some(dir) => {
            let path = PathBuf::from(dir);
            if path.is_absolute() {
                path
            } else {
                repo_root.join(path)
            }
        }
        None => repo_root.join("target"),
    };
    target_root
        .join(host_profile.directory())
        .join(format!("helios{}", std::env::consts::EXE_SUFFIX))
}

fn should_build_workspace_inspector(
    repo_root: &Path,
    host_profile: HostBuildProfile,
    inspector_bin_env: Option<&OsStr>,
    cargo_target_dir: Option<&OsStr>,
    current_exe: Option<&Path>,
) -> bool {
    if inspector_bin_env.is_some() {
        return false;
    }
    let expected = workspace_inspector_binary_path(repo_root, host_profile, cargo_target_dir);
    match (
        current_exe.and_then(|path| fs::canonicalize(path).ok()),
        fs::canonicalize(&expected).ok(),
    ) {
        (Some(running), Some(target)) => running != target,
        _ => true,
    }
}

fn cargo_build_command(repo_root: &Path, build: KernelBuildProfile) -> Command {
    let mut command = Command::new("cargo");
    command.current_dir(repo_root).arg("build");
    match build {
        KernelBuildProfile::Debug => {}
        KernelBuildProfile::KernelDebug => {
            command.arg("--profile").arg("kernel-debug");
        }
        KernelBuildProfile::Release => {
            command.arg("--profile").arg("kernel-release");
        }
        KernelBuildProfile::ProfileGenerate => {
            command.arg("--profile").arg("profile-generate");
        }
        KernelBuildProfile::ProfileUse => {
            command.arg("--profile").arg("profile-use");
        }
    }
    command
}

/// The cargo invocation that builds the guest image itself.
///
/// An instrumented build differs from every other one by its rustflags, and
/// they arrive as a `--config` override rather than through `RUSTFLAGS`:
/// cargo joins a `--config` array with the one `.cargo/config.toml` sets for
/// the same target, where the environment variable would replace it and cost
/// the target its link arguments and ISA features.
fn kernel_build_command(repo_root: &Path, command: &KernelBuildSpec) -> Command {
    let mut cargo = cargo_build_command(repo_root, command.kind);
    cargo.args(command.profile.arch.build_std_arguments());
    for feature in &command.kernel_features {
        cargo.arg("--features").arg(feature);
    }
    // The guest build alone moves. The host tools compiled beside it
    // read no profile and are looked up beside the running inspector,
    // so they stay in the two directories a host build ever uses
    // (`workspace_helios_cli`).
    if let Some(target_dir) = command.target_dir(repo_root).cargo_argument() {
        cargo.arg("--target-dir").arg(target_dir);
    }
    if command.kind.optimised() {
        cargo
            .arg("--config")
            .arg(kernel_debuginfo_rustflags(command.profile));
    }
    if command.kind.instrumented() {
        cargo
            .arg("--config")
            .arg(profile_generate_rustflags(command.profile));
    }
    if let Some(profile) = &command.profile_use {
        cargo
            .arg("--config")
            .arg(profile_use_rustflags(command.profile, profile.path()));
    }
    cargo
}

/// The `--config` override that gives an optimised kernel its DWARF, for
/// the target this profile boots.
///
/// The inspector expands each address of an instruction profile into the
/// chain of functions inlined at it from the image's DWARF
/// (docs/benchmarks.md). `limited` is the level that gives every inlined
/// function its linkage name, and so its full path; `line-tables-only`
/// names each by its bare identifier. `-C strip=none` overrides the
/// `strip = "debuginfo"` cargo derives from the profile's `debug = 0`.
///
/// The flags are rustflags rather than the cargo profile's `debug` key on
/// purpose. Cargo folds the profile into every crate's `-C metadata`, so a
/// profile change renames every symbol of the image, and under fat LTO the
/// renamed functions merge in another order and some inlining decisions
/// move: built that way the image's code differs from the image without
/// DWARF (#451). Rustflags stay out of `-C metadata`, and with them every
/// function's instructions are what they are without DWARF; only the merge
/// order of same-named upstream crates, which rustc takes from object
/// names carrying cargo's per-flags hash, can move, as it can under any
/// rustflag. The DWARF never reaches the guest: `helios-cli
/// limine-uefi-image` writes the image without it, and QEMU's `-kernel`
/// loads only `PT_LOAD` segments.
fn kernel_debuginfo_rustflags(profile: &VmProfile) -> String {
    let flags = ["-C", "debuginfo=limited", "-C", "strip=none"];
    let flags = toml::Value::try_from(flags)
        .expect("a list of strings is a TOML array")
        .to_string();
    format!("target.\"{}\".rustflags={flags}", profile.cargo_target)
}

/// The `--config` override that turns a kernel build into an instrumented
/// one, for the target this profile boots.
fn profile_generate_rustflags(profile: &VmProfile) -> String {
    let mut flags = vec![
        // rustc would satisfy `__llvm_profile_runtime` by injecting
        // compiler-rt's profile runtime, which assumes a libc; the kernel
        // defines the symbol and writes the profile itself
        // (`kernel/src/profiling`).
        "-C".to_owned(),
        "profile-generate".to_owned(),
        "-Z".to_owned(),
        "no-profiler-runtime".to_owned(),
        // Value profiling calls the runtime on every indirect call and
        // grows the profile as new call targets appear, which the kernel's
        // window-at-a-time export cannot describe (docs/pgo.md).
        "-C".to_owned(),
        "llvm-args=-disable-vp=true".to_owned(),
        // Gates the kernel's profile runtime on the same flags that emit the
        // instrumentation, so the two can never be built apart.
        "--cfg".to_owned(),
        "helios_profile_generate".to_owned(),
    ];
    if let Some(script) = profile.profile_generate_linker_script {
        flags.push("-C".to_owned());
        flags.push(format!("link-arg=-T{script}"));
    }
    // The array is serialised rather than spelled out, so a flag that needs
    // quoting cannot silently produce a config cargo misreads.
    let flags = toml::Value::try_from(flags)
        .expect("a list of strings is a TOML array")
        .to_string();
    format!("target.\"{}\".rustflags={flags}", profile.cargo_target)
}

/// The `--config` override that builds this target's kernel against a
/// collected profile.
///
/// It arrives the same way the instrumented build's flags do, and for the
/// same reason: cargo joins a `--config` array with the one
/// `.cargo/config.toml` sets for the target, where `RUSTFLAGS` would
/// replace it and cost the target its link arguments and its ISA
/// features.
fn profile_use_rustflags(profile: &VmProfile, used: &Path) -> String {
    let flags = vec![
        "-C".to_owned(),
        format!("profile-use={}", used.display()),
        // A profile is a snapshot of one set of workloads on one revision,
        // so a kernel always has functions it says nothing about: a
        // function added since the collection, or one no collected
        // workload ever called. LLVM is silent about those by default,
        // which makes a profile that covers almost nothing look exactly
        // like one that covers everything. This asks it to name them, and
        // they stay warnings: a stale profile costs optimisation, never
        // the build.
        "-C".to_owned(),
        "llvm-args=-pgo-warn-missing-function".to_owned(),
        // The instrumented build collects with value profiling off
        // (`profile_generate_rustflags`), so every function in the
        // profile carries zero value sites while a default use build
        // expects as many as its indirect calls. LLVM reports each of
        // those as "inconsistent number of value sites ... possibly due
        // to the use of a stale profile" — a wrong diagnosis of a
        // correct profile, three hundred times over on the x86-64
        // kernel. The two halves state the same thing about value
        // profiling or they disagree about what the profile contains.
        "-C".to_owned(),
        "llvm-args=-disable-vp=true".to_owned(),
    ];
    let flags = toml::Value::try_from(flags)
        .expect("a list of strings is a TOML array")
        .to_string();
    format!("target.\"{}\".rustflags={flags}", profile.cargo_target)
}

/// Where `kernel-prebuild` writes this build's manifest and
/// `helios-bootfs` payload — the same directory the kernel build reads
/// its trusted keys out of.
fn kernel_prebuild_dir(build: &KernelBuildSpec) -> Result<PathBuf, WorkspaceRootError> {
    Ok(repo_root()?
        .join("target")
        .join("kernel-prebuild")
        .join(build.profile.cargo_target)
        .join(build.kind.directory()))
}

/// The `helios-bootfs` payload a `kernel-prebuild` run wrote for this
/// build — the boot module the Limine image and the riscv64 initrd
/// carry.
fn bootfs_path(build: &KernelBuildSpec) -> Result<PathBuf, WorkspaceRootError> {
    Ok(kernel_prebuild_dir(build)?.join("helios-bootfs"))
}

fn run_kernel_prebuild(command: &KernelBuildSpec) -> Result<(), VmBuildError> {
    let cli = discover_helios_cli(command.kind)?;
    let repo_root = repo_root()?;
    let out_dir = kernel_prebuild_dir(command)?;
    let mut prebuild = Command::new(&cli);
    prebuild
        .current_dir(&repo_root)
        .arg("kernel-prebuild")
        .arg("--out-dir")
        .arg(&out_dir)
        .arg("--target")
        .arg(command.profile.cargo_target)
        .arg("--profile")
        .arg(command.guest_programs_profile())
        .arg("--cargo")
        .arg("cargo");
    if let Some(prebuilt_wasm) = &command.prebuilt_wasm {
        prebuild.arg("--prebuilt-wasm").arg(prebuilt_wasm);
    }
    for program in &command.boot_programs {
        prebuild.arg("--boot-program").arg(program);
    }
    if command.no_compiler_plugin {
        prebuild.arg("--no-compiler-plugin");
    }
    if let Some(secret) = &command.root_secret_key {
        prebuild.arg("--root-secret-key").arg(secret);
    }
    if let Some(root) = &command.bootfs_root {
        prebuild.arg("--bootfs-root").arg(root);
    }
    if let Some(init_wasm) = &command.init_wasm {
        prebuild.arg("--init-wasm").arg(init_wasm);
    }
    if let Some(components) = &command.components {
        prebuild.arg("--components").arg(components);
    }
    if let Some(accounts_policy) = &command.accounts_policy {
        prebuild.arg("--accounts-policy").arg(accounts_policy);
    } else if !command.no_host_accounts {
        let policy = helios_ops::account::AccountStore::default_store().export_account_policy()?;
        if !policy.accounts.is_empty() {
            fs::create_dir_all(&out_dir).map_err(|source| VmBuildError::WriteHostAccounts {
                path: out_dir.display().to_string(),
                source,
            })?;
            let host_accounts_path = out_dir.join("host-accounts.postcard");
            let encoded = policy.encode_postcard()?;
            if fs::read(&host_accounts_path).ok().as_deref() != Some(encoded.as_slice()) {
                fs::write(&host_accounts_path, &encoded).map_err(|source| {
                    VmBuildError::WriteHostAccounts {
                        path: host_accounts_path.display().to_string(),
                        source,
                    }
                })?;
            }
            prebuild.arg("--accounts-policy").arg(&host_accounts_path);
        }
    }
    if command.console_shell {
        prebuild.arg("--console-shell");
    }
    run_step("prebuilding kernel bootfs", &mut prebuild)?;
    Ok(())
}

/// Points a kernel image build at the public half of the root key
/// `kernel-prebuild` wrote for `build`. An image carries the public key
/// alone: the secret never reaches a kernel build, so a release key cannot
/// land under `target/`.
fn export_trusted_root_public_key<'a>(
    kernel_build: &'a mut Command,
    build: &KernelBuildSpec,
) -> Result<&'a mut Command, WorkspaceRootError> {
    Ok(kernel_build.env(
        "HELIOS_KERNEL_ROOT_PUBLIC_KEY",
        kernel_prebuild_dir(build)?.join(ROOT_PUBLIC_FILE),
    ))
}

fn format_checked_paths(paths: &[PathBuf]) -> String {
    if paths.is_empty() {
        return "<none>".to_owned();
    }
    paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn resolve_vm_client_identity(
    command: &ResolvedVmCommand,
    ops: &crate::ops_cli::GlobalOpsFlags,
) -> Result<helios_inspector_protocol::auth::ClientIdentity, VmSessionError> {
    if let Ok(options) = crate::ops_cli::build_session_options(ops)
        && let helios_ops::SecurityMode::Authenticated { identity, .. } = options.security
    {
        return Ok(*identity);
    }
    let fallback_dir = kernel_prebuild_dir(&command.build).ok();
    resolve_vm_client_identity_from_dirs(command.bootfs.parent(), fallback_dir.as_deref())
}

fn resolve_vm_client_identity_from_dirs(
    bootfs_dir: Option<&Path>,
    prebuild_dir: Option<&Path>,
) -> Result<helios_inspector_protocol::auth::ClientIdentity, VmSessionError> {
    let mut checked = Vec::new();
    for dir in [bootfs_dir, prebuild_dir].into_iter().flatten() {
        if checked.iter().any(|existing: &PathBuf| existing == dir) {
            continue;
        }
        let key_path = dir.join(INSPECTOR_CLIENT_SECRET_FILE);
        if key_path.is_file()
            && let Ok(identity) =
                helios_inspector_protocol::auth::ClientIdentity::from_seed_file(&key_path)
        {
            return Ok(identity);
        }
        checked.push(dir.to_path_buf());
    }
    Err(VmSessionError::MissingInspectorClientIdentity { checked })
}

fn connect_and_run(
    command: &ResolvedVmCommand,
    runtime: &mut VmRuntime,
    ops: &crate::ops_cli::GlobalOpsFlags,
) -> Result<(), VmSessionError> {
    let qmp_socket = runtime.qmp_socket.clone();
    let vnc_socket = runtime.vnc_socket.clone();
    let vcpus = VcpuStateCapture::new(
        command.profile.arch,
        qmp_socket.clone(),
        runtime.runtime_dir.path(),
        runtime.debug_serial_log.clone(),
        command.kernel.clone(),
    );
    let client_identity = if command.restore.is_some() {
        None
    } else {
        Some(resolve_vm_client_identity(command, ops)?)
    };
    let qemu_spawned_at = runtime.qemu_spawned_at;
    let (client, target_uri, boot_observation, rpc_ready_at) = if let Some(restore) =
        &command.restore
    {
        let qmp_socket = qmp_socket
            .as_deref()
            .ok_or(VmSessionError::NeedsQmp { action: "restore" })?;
        let (client, target_uri) = connect_restored_guest(command, runtime, restore, qmp_socket)?;
        (client, target_uri, None, Instant::now())
    } else {
        let client_identity = client_identity
            .as_ref()
            .expect("cold boot and hibernate resume always resolve a client identity");
        let boot_expectation = if command.resume {
            BootExpectation::Resume
        } else {
            BootExpectation::ColdBoot
        };
        match runtime.take_transport()? {
            VmTransport::SerialSocket(socket_path) => {
                let socket =
                    socket_path
                        .to_str()
                        .ok_or_else(|| VmSessionError::SocketPathNotUtf8 {
                            path: socket_path.display().to_string(),
                        })?;
                let uri = format!("serial://{socket}?baud={}", command.baud);
                let (client, observation, rpc_ready_at) = connect_client_with_observation(
                    socket,
                    command.baud,
                    Some(boot_expectation),
                    Some(client_identity),
                )
                .map_err(|source| VmSessionError::Connect { over: "", source })?;
                (client, Some(uri), observation, rpc_ready_at)
            }
            VmTransport::SerialIo(io) => {
                let identity = client_identity.clone();
                let (client, observation, rpc_ready_at) = crate::runtime::block_on(async move {
                    crate::ready::connect_after_boot_with_observation(
                        io,
                        Some(&identity),
                        boot_expectation,
                    )
                    .await
                    .map_err(|error| VmSessionError::Connect {
                        over: " over QEMU stdio serial",
                        source: ConnectError::from(error),
                    })
                })?;
                (client, None, Some(observation), rpc_ready_at)
            }
            VmTransport::VsockAfterSerial {
                serial_socket,
                guest_cid,
            } => {
                let socket =
                    serial_socket
                        .to_str()
                        .ok_or_else(|| VmSessionError::SocketPathNotUtf8 {
                            path: serial_socket.display().to_string(),
                        })?;
                let baud = command.baud;
                let uri = format!(
                    "vsock://{guest_cid}:{}",
                    helios_inspector_protocol::VSOCK_RPC_PORT
                );
                let identity = client_identity.clone();
                let (client, observation, rpc_ready_at) = crate::runtime::block_on(async move {
                    let io = crate::serial::open(socket, baud)
                        .await
                        .map_err(ConnectError::from)?;
                    let (read, _write) = io.into_split();
                    let (read, observation) =
                        crate::ready::wait_for_boot_with_observation(read, boot_expectation)
                            .await
                            .map_err(ConnectError::from)?;
                    // The console echo starts before the RPC connection, not
                    // after it: nothing else reads the serial socket once the
                    // RPC has moved off it, and a socket QEMU cannot write
                    // into stops the guest console — but more importantly a
                    // connection that never comes up is exactly when the
                    // guest's own account of why is worth having.
                    crate::ready::echo_serial_console(read);
                    let (vsock_read, vsock_write) =
                        crate::vsock::connect(guest_cid, helios_inspector_protocol::VSOCK_RPC_PORT)
                            .await?;
                    let mut client = RpcClient::connect_authenticated(
                        vsock_read,
                        vsock_write,
                        helios_inspector_protocol::auth::TransportKind::Vsock,
                        &identity,
                        None,
                    )
                    .await
                    .map_err(|err| match err {
                        crate::serial::AuthConnectError::Auth(source) => {
                            ConnectError::Boot(crate::ready::BootError::Auth { source })
                        }
                        crate::serial::AuthConnectError::Driver(source) => {
                            ConnectError::Driver { source }
                        }
                    })?;
                    crate::ready::wait_until_ready(&mut client)
                        .await
                        .map_err(ConnectError::from)?;
                    let rpc_ready_at = Instant::now();
                    Ok::<_, VsockSessionError>((client, observation, rpc_ready_at))
                })
                .map_err(|error| match error {
                    VsockSessionError::Vsock { source } => VmSessionError::ConnectVsock { source },
                    VsockSessionError::Connect { source } => VmSessionError::Connect {
                        over: " over vsock",
                        source,
                    },
                })?;
                (client, Some(uri), Some(observation), rpc_ready_at)
            }
        }
    };
    let boot_timing = boot_observation.map(|observation| {
        let timing =
            crate::ready::BootTiming::from_instants(qemu_spawned_at, observation, rpc_ready_at);
        eprintln!("helios-inspector: {}", timing.format_line());
        timing
    });
    // Diagnostic targets open before the session action so its launches
    // are the ones that get traced; enabling is by name, so a target the
    // kernel does not gate refuses here rather than streaming nothing.
    if !command.enable_targets.is_empty() {
        crate::runtime::block_on(async {
            system::enable_tracing_targets(&client, &command.enable_targets)
                .await
                .map_err(|source| VmSessionError::EnableTargets { source })
        })?;
    }
    match command.command.clone() {
        Some(ResolvedVmSessionCommand::Hibernate(hibernate)) => {
            run_hibernate(client, hibernate, runtime)
        }
        Some(ResolvedVmSessionCommand::Snapshot(snapshot_cmd)) => {
            let socket = qmp_socket.ok_or(VmSessionError::NeedsQmp { action: "snapshot" })?;
            run_snapshot(client, snapshot_cmd, command, runtime, &socket)
        }
        Some(ResolvedVmSessionCommand::AotBench(aot_command)) => {
            run_aot_bench(client, aot_command, vcpus, command.kernel.clone())
        }
        Some(ResolvedVmSessionCommand::WorkloadBench(workload_command)) => run_workload_bench(
            client,
            workload_command,
            VmProvenance {
                arch: arch_label(command.profile.arch),
                release: command.build.kind.optimised(),
                smp: command.smp,
                memory: command.memory.clone(),
                guest_ram: command.guest_ram,
                cpu: command.cpu.clone(),
                accel: command.accel.clone().into_iter().collect(),
                rpc_transport: command.rpc_transport,
            },
            boot_timing,
            vcpus,
            command.kernel.clone(),
            runtime.child.id(),
        ),
        Some(ResolvedVmSessionCommand::Balloon(balloon)) => {
            let socket = qmp_socket.ok_or(VmSessionError::NeedsQmp { action: "balloon" })?;
            run_balloon(client, balloon, &socket)
        }
        Some(ResolvedVmSessionCommand::Screendump(screendump)) => {
            let socket = qmp_socket.ok_or(VmSessionError::NeedsQmp {
                action: "screendump",
            })?;
            let vnc_socket = vnc_socket
                .expect("a screendump session starts QEMU with a VNC socket (vnc_socket_path)");
            run_screendump(client, screendump, &socket, &vnc_socket)
        }
        Some(ResolvedVmSessionCommand::Input(input)) => {
            let socket = qmp_socket.ok_or(VmSessionError::NeedsQmp { action: "input" })?;
            run_input(client, input, &socket)
        }
        Some(ResolvedVmSessionCommand::LinuxSuite(suite)) => crate::run_interruptible(async move {
            Ok::<_, VmSessionError>(crate::linux_suite::run(&client, &suite, &vcpus).await?)
        }),
        Some(ResolvedVmSessionCommand::Profile(profile)) => {
            crate::run_interruptible(async move { Ok(raw_profile::run(&client, &profile).await?) })
        }
        Some(ResolvedVmSessionCommand::Session(command)) => Ok(run_connected(
            client,
            Some(command),
            ops,
            target_uri.as_deref(),
        )?),
        None if command.gui => run_gui_session(client, runtime),
        None => Ok(run_connected(client, None, ops, target_uri.as_deref())?),
    }
}

/// Keeps a `--gui` session running without opening the host terminal REPL.
///
/// `client` stays alive across the wait so its background RPC driver keeps
/// draining the guest transport and brokering VT2 Touch ID / FIDO2 login
/// challenges while the user interacts with the QEMU window. Returns cleanly
/// when QEMU exits (window closed) or on `Ctrl-C`.
#[cfg(test)]
async fn wait_for_child_exit(child: &mut Child) -> Result<(), VmSessionError> {
    loop {
        if child
            .try_wait()
            .map_err(|source| VmRuntimeError::PollQemu { source })?
            .is_some()
        {
            return Ok(());
        }
        async_io::Timer::after(console_auth::GUI_BROKER_POLL_INTERVAL).await;
    }
}

fn run_gui_session(client: RpcClient, runtime: &mut VmRuntime) -> Result<(), VmSessionError> {
    let theme = crate::diagnostics::CliTheme::stderr();
    eprintln!("{} guest display ready", theme.bold_green("gui"));
    eprintln!(
        "  {} / {}  VT2 terminal login",
        theme.bold("Enter"),
        theme.bold("Alt+F2"),
    );
    eprintln!("  {}          VT1 system log", theme.bold("Alt+F1"));
    eprintln!("  {} / close window to stop", theme.bold("Ctrl+C"));
    crate::run_interactive_interruptible(async move {
        let mut broker = console_auth::ConsoleAuthBroker::new();
        loop {
            if runtime
                .child
                .try_wait()
                .map_err(|source| VmRuntimeError::PollQemu { source })?
                .is_some()
            {
                return Ok(());
            }
            broker.poll_and_broker_once(&client).await;
            async_io::Timer::after(console_auth::GUI_BROKER_POLL_INTERVAL).await;
        }
    })
}

/// The two ways the vsock hand-off can fail, kept apart so the message
/// says whether the guest never came up on the serial line or the vsock
/// connection itself was refused.
#[derive(Debug, thiserror::Error)]
enum VsockSessionError {
    #[error("{source}")]
    Vsock {
        #[from]
        source: crate::vsock::VsockConnectError,
    },
    #[error("{source}")]
    Connect {
        #[from]
        source: ConnectError,
    },
}

/// Runs the optional `--before-command` inside the guest, triggers
/// `helios:system/snapshot.hibernate`, and waits for QEMU to power off cleanly.
fn run_hibernate(
    client: RpcClient,
    command: HibernateCommand,
    runtime: &mut VmRuntime,
) -> Result<(), VmSessionError> {
    use std::io::Write as _;

    let rpc_timeout = Duration::from_secs(command.power_off_timeout_seconds.max(600));
    let power_off_timeout = Duration::from_secs(command.power_off_timeout_seconds);

    let rpc_detail: Option<String> = crate::runtime::block_on(async move {
        if let Some(script) = &command.before_command {
            let result = crate::programs::exec(
                &client,
                &command.before_shell,
                &["-c".to_owned(), script.clone()],
            )
            .await
            .map_err(|source| VmSessionError::HibernateBeforeShell { source })?;
            {
                let mut stdout = io::stdout().lock();
                stdout
                    .write_all(&result.output.stdout)
                    .map_err(|source| VmSessionError::HibernateBeforeShellOutput { source })?;
                stdout
                    .flush()
                    .map_err(|source| VmSessionError::HibernateBeforeShellOutput { source })?;
            }
            {
                let mut stderr = io::stderr().lock();
                stderr
                    .write_all(&result.output.stderr)
                    .map_err(|source| VmSessionError::HibernateBeforeShellOutput { source })?;
                stderr
                    .flush()
                    .map_err(|source| VmSessionError::HibernateBeforeShellOutput { source })?;
            }
            if result.exit_code != 0 {
                return Err(VmSessionError::HibernateBeforeShellExited {
                    exit_code: result.exit_code,
                });
            }
        }

        let snapshot_client = system_snapshot::RpcClient::new(client.peer());
        let outcome = crate::runtime::timeout(rpc_timeout, snapshot_client.hibernate()).await;
        drop(client);
        match outcome {
            Some(Ok(Err(error))) => Err(VmSessionError::HibernateRefused {
                error: format!("{error:?}"),
            }),
            Some(Ok(Ok(()))) => Ok(None),
            Some(Err(rpc_error)) => Ok(Some(format!(" (RPC closed with: {rpc_error})"))),
            None => Err(VmSessionError::HibernatePowerOffTimedOut {
                seconds: rpc_timeout.as_secs(),
                detail: " while awaiting hibernate RPC".to_owned(),
            }),
        }
    })?;

    runtime.wait_for_clean_exit(power_off_timeout, rpc_detail.as_deref().unwrap_or(""))
}

const RESTORE_READY_TIMEOUT: Duration = Duration::from_secs(20);
const RESTORE_READY_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Opens the serial transport before driving QMP incoming migration (`-incoming defer`),
/// loads `<dir>/state`, continues the guest, and waits for its VM generation ID and
/// restore reactions to advance past `restore.pre_snapshot_generation`.
fn connect_restored_guest(
    command: &ResolvedVmCommand,
    runtime: &mut VmRuntime,
    restore: &ResolvedRestore,
    qmp_socket: &Path,
) -> Result<(RpcClient, Option<String>), VmSessionError> {
    // Connect the debug serial socket BEFORE speaking QMP: QEMU's `-chardev
    // socket,...,server=on,wait=on` blocks QEMU initialization until a host
    // peer connects, and holding the socket open across `cont` guarantees no
    // post-restore guest bytes are dropped.
    let (io, target_uri) = match runtime.take_transport()? {
        VmTransport::SerialSocket(socket_path) => {
            let socket = socket_path
                .to_str()
                .ok_or_else(|| VmSessionError::SocketPathNotUtf8 {
                    path: socket_path.display().to_string(),
                })?;
            let uri = format!("serial://{socket}?baud={}", command.baud);
            let io = crate::runtime::block_on(crate::serial::open(socket, command.baud)).map_err(
                |source| VmSessionError::Connect {
                    over: "",
                    source: ConnectError::from(source),
                },
            )?;
            (io, Some(uri))
        }
        VmTransport::SerialIo(io) => (io, None),
        VmTransport::VsockAfterSerial { .. } => {
            return Err(VmSessionError::RestoreUnsupportedTransport);
        }
    };

    let state_uri = snapshot::file_migration_uri(&restore.state_path)?;
    let mut qmp = QmpClient::connect(qmp_socket)?;
    qmp.migrate_incoming(&state_uri)?;
    qmp.wait_for_migration("incoming", MIGRATION_TIMEOUT)?;
    qmp.cont()?;
    drop(qmp);

    // Inside the restored guest, the pre-snapshot `inspector-worker` is already
    // past the authentication handshake and actively framing WIT-RPC on the
    // debug serial port, so attach `RpcClient` directly and wait for the guest
    // to observe the new `vmgenid` and complete its restore reactions.
    let (read, write) = io.into_split();
    let mut client = RpcClient::new(read, write)
        .map_err(|source| VmSessionError::Connect {
            over: "",
            source: ConnectError::Driver { source },
        })?
        .with_server_public_key(restore.machine_public_key);
    crate::runtime::block_on(wait_until_restored(
        &mut client,
        restore.pre_snapshot_generation,
    ))?;
    Ok((client, target_uri))
}

/// Polls `/kernel/machine/*` over RPC until both the observed generation and
/// completed restore reactions (wall clock re-read, host share reset, DHCP
/// lease revalidation) have advanced past `previous_generation`.
async fn wait_until_restored(
    client: &mut RpcClient,
    previous_generation: u64,
) -> Result<(), VmSessionError> {
    let deadline = Instant::now() + RESTORE_READY_TIMEOUT;
    let mut observed_generation = previous_generation;
    let mut observed_reactions = previous_generation;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero());
        let Some(remaining) = remaining else {
            return Err(VmSessionError::RestoreGenerationTimedOut {
                previous: previous_generation,
                observed_generation,
                observed_reactions,
                seconds: RESTORE_READY_TIMEOUT.as_secs(),
            });
        };
        let snapshot = crate::runtime::timeout(
            remaining,
            system::fetch_inspect(client, &["/kernel/machine"], 16),
        )
        .await
        .ok_or(VmSessionError::RestoreGenerationTimedOut {
            previous: previous_generation,
            observed_generation,
            observed_reactions,
            seconds: RESTORE_READY_TIMEOUT.as_secs(),
        })?
        .map_err(|source| VmSessionError::RestoreReadinessFailed { source })?;

        for entry in snapshot.entries {
            if let helios_wit_rpc::inspector::helios::system::inspect::Value::Unsigned64(value) =
                entry.value
            {
                match entry.path.as_str() {
                    "/kernel/machine/generation" => observed_generation = value,
                    "/kernel/machine/reactions-generation" => observed_reactions = value,
                    _ => {}
                }
            }
        }
        if observed_generation > previous_generation && observed_reactions > previous_generation {
            return Ok(());
        }
        async_io::Timer::after(RESTORE_READY_POLL_INTERVAL).await;
    }
}

/// Runs the optional `--before-command`, prepares the guest (`helios:system/snapshot.prepare`),
/// verifies the guest reports a VM generation ID, stops and migrates QEMU via QMP
/// `migrate file:<dir>/state`, copies the data disk and firmware variables into `<dir>`,
/// and writes `<dir>/snapshot-vm.json`.
fn run_snapshot(
    client: RpcClient,
    snapshot_cmd: SnapshotCommand,
    command: &ResolvedVmCommand,
    runtime: &mut VmRuntime,
    qmp_socket: &Path,
) -> Result<(), VmSessionError> {
    use std::io::Write as _;

    let machine_public_key = client.server_public_key();
    let (hold, pre_generation) = crate::runtime::block_on(async {
        if let Some(script) = &snapshot_cmd.before_command {
            let result = crate::programs::exec(
                &client,
                &snapshot_cmd.before_shell,
                &["-c".to_owned(), script.clone()],
            )
            .await
            .map_err(|source| VmSessionError::SnapshotBeforeShell { source })?;
            {
                let mut stdout = io::stdout().lock();
                stdout
                    .write_all(&result.output.stdout)
                    .map_err(|source| VmSessionError::SnapshotBeforeShellOutput { source })?;
                stdout
                    .flush()
                    .map_err(|source| VmSessionError::SnapshotBeforeShellOutput { source })?;
            }
            {
                let mut stderr = io::stderr().lock();
                stderr
                    .write_all(&result.output.stderr)
                    .map_err(|source| VmSessionError::SnapshotBeforeShellOutput { source })?;
                stderr
                    .flush()
                    .map_err(|source| VmSessionError::SnapshotBeforeShellOutput { source })?;
            }
            if result.exit_code != 0 {
                return Err(VmSessionError::SnapshotBeforeShellExited {
                    exit_code: result.exit_code,
                });
            }
        }

        let machine_entries = system::fetch_inspect(&client, &["/kernel/machine/generation"], 16)
            .await
            .map_err(|source| VmSessionError::SnapshotReadGeneration { source })?;
        let pre_generation = machine_entries
            .entries
            .into_iter()
            .find_map(|entry| {
                (entry.path == "/kernel/machine/generation")
                    .then_some(entry.value)
                    .and_then(|value| match value {
                        helios_wit_rpc::inspector::helios::system::inspect::Value::Unsigned64(
                            v,
                        ) => Some(v),
                        _ => None,
                    })
            })
            .unwrap_or(0);

        let snapshot_client = system_snapshot::RpcClient::new(client.peer());
        let hold = snapshot_client
            .prepare()
            .await
            .map_err(|source| VmSessionError::SnapshotPrepareRpc { source })?
            .map_err(|error| VmSessionError::SnapshotRefused {
                error: format!("{error:?}"),
            })?;
        let has_generation_id = hold
            .has_generation_id()
            .await
            .map_err(|source| VmSessionError::SnapshotHasGenerationIdRpc { source })?;
        snapshot::check_guest_has_generation_id(has_generation_id)?;
        Ok::<_, VmSessionError>((hold, pre_generation))
    })?;

    fs::create_dir_all(&snapshot_cmd.dir).map_err(|source| VmRuntimeError::CreateSnapshotDir {
        path: snapshot_cmd.dir.display().to_string(),
        source,
    })?;
    let abs_dir = fs::canonicalize(&snapshot_cmd.dir).map_err(|source| {
        VmRuntimeError::CanonicalizeSnapshotDir {
            path: snapshot_cmd.dir.display().to_string(),
            source,
        }
    })?;
    let state_path = abs_dir.join(SNAPSHOT_STATE_FILE);
    let state_uri = snapshot::file_migration_uri(&state_path)?;

    // Keep `hold` and `client` alive across QMP `stop` and `migrate` so the
    // guest's 9p host share stays released (lifting QEMU's 9p migration
    // blocker) inside the migrated state.
    let mut qmp = QmpClient::connect(qmp_socket)?;
    qmp.stop()?;
    qmp.migrate(&state_uri)?;
    qmp.wait_for_migration("outgoing", MIGRATION_TIMEOUT)?;
    qmp.quit()?;
    drop(qmp);

    // Stop QEMU and swtpm cleanly so all disk images, firmware variables, and
    // TPM state are completely flushed and closed before copying them.
    drop(hold);
    drop(client);
    runtime.shutdown();

    let runtime_dir = runtime.runtime_dir_path();
    let src_data_disk = runtime_dir.join("data.img");
    let dst_data_disk = abs_dir.join(SNAPSHOT_DATA_DISK_FILE);
    fs::copy(&src_data_disk, &dst_data_disk).map_err(|source| {
        VmRuntimeError::CopySnapshotArtifact {
            kind: "data disk",
            from: src_data_disk.display().to_string(),
            to: dst_data_disk.display().to_string(),
            source,
        }
    })?;

    let edk2_vars_file = if command.bios.is_none()
        && command.profile.boot_artifact == VmBootArtifactKind::LimineUefiDiskImage
    {
        let filename = format!("edk2-{}-vars.fd", arch_label(command.profile.arch));
        let src_vars = runtime_dir.join(&filename);
        let dst_vars = abs_dir.join(&filename);
        fs::copy(&src_vars, &dst_vars).map_err(|source| VmRuntimeError::CopySnapshotArtifact {
            kind: "firmware variable store",
            from: src_vars.display().to_string(),
            to: dst_vars.display().to_string(),
            source,
        })?;
        Some(filename)
    } else {
        None
    };

    let hibernate_disk_file = if command.hibernate_disk_bytes.is_some() {
        let src_hib = runtime_dir.join(HIBERNATE_DISK_FILE);
        let dst_hib = abs_dir.join(SNAPSHOT_HIBERNATE_DISK_FILE);
        fs::copy(&src_hib, &dst_hib).map_err(|source| VmRuntimeError::CopySnapshotArtifact {
            kind: "hibernate disk",
            from: src_hib.display().to_string(),
            to: dst_hib.display().to_string(),
            source,
        })?;
        Some(SNAPSHOT_HIBERNATE_DISK_FILE.to_owned())
    } else {
        None
    };

    let mut disk_entries = Vec::with_capacity(command.disks.len());
    for (index, disk) in command.disks.iter().enumerate() {
        let snapshot_file = if disk.readonly {
            None
        } else {
            let disks_dir = abs_dir.join(SNAPSHOT_EXTRA_DISKS_DIR);
            fs::create_dir_all(&disks_dir).map_err(|source| VmRuntimeError::CreateSnapshotDir {
                path: disks_dir.display().to_string(),
                source,
            })?;
            let rel = format!("{SNAPSHOT_EXTRA_DISKS_DIR}/disk{index}.img");
            let dst = abs_dir.join(&rel);
            fs::copy(&disk.image, &dst).map_err(|source| VmRuntimeError::CopySnapshotArtifact {
                kind: "extra disk",
                from: disk.image.display().to_string(),
                to: dst.display().to_string(),
                source,
            })?;
            Some(rel)
        };
        disk_entries.push(SnapshotDiskEntry {
            serial: disk.serial.clone(),
            readonly: disk.readonly,
            source: disk.image.clone(),
            snapshot_file,
        });
    }

    let (tpm, tpm_state_dir) = match &command.tpm {
        Some(tpm) => {
            let src_tpm = tpm.state_dir(runtime_dir);
            let dst_tpm = abs_dir.join(SNAPSHOT_TPM_DIR);
            snapshot::copy_dir_recursive(&src_tpm, &dst_tpm).map_err(|source| {
                VmRuntimeError::CopySnapshotArtifact {
                    kind: "TPM state directory",
                    from: src_tpm.display().to_string(),
                    to: dst_tpm.display().to_string(),
                    source,
                }
            })?;
            (Some(tpm.backend()), Some(SNAPSHOT_TPM_DIR.to_owned()))
        }
        None => (None, None),
    };

    let canonical_or = |path: &Path| fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let kernel_sha256 = snapshot::sha256_file(&command.kernel).map_err(|source| {
        VmSessionError::SnapshotHashArtifact {
            kind: "kernel",
            path: command.kernel.display().to_string(),
            source,
        }
    })?;
    let bootfs_sha256 = snapshot::sha256_file(&command.bootfs).map_err(|source| {
        VmSessionError::SnapshotHashArtifact {
            kind: "bootfs",
            path: command.bootfs.display().to_string(),
            source,
        }
    })?;
    let guest_ram = match command.guest_ram {
        ResolvedGuestRam::Lazy => VmGuestRam::Lazy,
        ResolvedGuestRam::Prealloc { .. } => VmGuestRam::Prealloc,
    };
    let profile_use_digest = match &command.build.profile_use {
        Some(KernelProfileUse::Named { digest, .. }) => Some(digest.as_str().to_owned()),
        Some(KernelProfileUse::Fetched(_)) | None => None,
    };
    let manifest = SnapshotVmManifest {
        version: SNAPSHOT_MANIFEST_VERSION,
        arch: command.profile.arch,
        build_kind: command.build.kind,
        kernel_features: command.build.kernel_features.clone(),
        profile_use_digest,
        explicit_kernel: command.explicit_kernel,
        explicit_bootfs: command.explicit_bootfs,
        qemu_bin: command.qemu_bin.clone(),
        kernel: canonical_or(&command.kernel),
        kernel_sha256,
        bootfs: canonical_or(&command.bootfs),
        bootfs_sha256,
        uefi_image: command.uefi_image.as_deref().map(canonical_or),
        data_disk_file: SNAPSHOT_DATA_DISK_FILE.to_owned(),
        edk2_vars_file,
        hibernate_disk_file,
        smp: command.smp,
        max_processors: command.max_processors,
        memory: command.memory.clone(),
        numa_nodes: command.numa.as_ref().map(NumaMachine::nodes),
        numa_distance: command.numa.as_ref().and_then(NumaMachine::distance),
        guest_ram,
        bios: command.bios.clone(),
        baud: command.baud,
        cpu: command.cpu.clone(),
        accel: command.accel.clone(),
        shared_dir: command.shared_dir.as_deref().map(canonical_or),
        shared_dir_access: command.shared_dir_access,
        data_disk_bytes: command.data_disk_bytes,
        hibernate_disk_bytes: command.hibernate_disk_bytes,
        disks: disk_entries,
        qemu_arg: command.qemu_arg.clone(),
        acpi: command.acpi,
        iommu: command.iommu,
        mte: command.mte,
        desktop: command.desktop,
        gui: command.gui,
        display: command.display,
        renderer: command.renderer.clone(),
        audiodev: command.audiodev.clone(),
        tpm,
        tpm_state_dir,
        virtio_devices: command.virtio_devices,
        rpc_transport: command.rpc_transport,
        vsock_cid: command.vsock_cid,
        network: command.network.to_file(),
        generation: pre_generation,
        machine_public_key,
    };
    snapshot::write_manifest(&abs_dir, &manifest)?;
    Ok(())
}

/// Moves the guest's balloon through the targets the caller named,
/// reporting what the host asked for and what the guest gave up after
/// each move.
///
/// Both sides are printed because they answer different questions: QEMU
/// says how much guest memory it is still backing, the guest's own
/// `helios:system/inspect` says how much of its user memory the balloon is
/// holding and how much it has named as free.
fn run_balloon(
    mut client: RpcClient,
    command: BalloonCommand,
    qmp_socket: &Path,
) -> Result<(), VmSessionError> {
    let mut qmp = QmpClient::connect(qmp_socket)?;
    report_balloon(&mut qmp, &mut client, "initial");

    for target in &command.targets {
        let bytes = qmp::parse_size(target)?;
        println!("{} balloon target {target}", style("set").cyan());
        qmp.set_balloon(bytes)
            .map_err(|source| VmSessionError::SetBalloonTarget {
                target: target.clone(),
                source,
            })?;
        settle_balloon(&mut client, bytes, command.settle_seconds);
        report_balloon(&mut qmp, &mut client, target);
        if command.hold_seconds != 0 {
            std::thread::sleep(Duration::from_secs(command.hold_seconds));
            report_balloon(&mut qmp, &mut client, &format!("{target} after hold"));
        }
    }
    Ok(())
}

/// Captures the guest's scanout into each file the caller named.
///
/// The guest is not asked anything: the capture is of the console's
/// surface as QEMU's VNC server holds it, which is the whole point of
/// taking it from the host. A session whose guest never drove the device
/// still produces an image — QEMU's blank scanout — and that is the
/// evidence that the machine had a display at all.
fn run_screendump(
    client: RpcClient,
    command: ScreendumpCommand,
    qmp_socket: &Path,
    vnc_socket: &Path,
) -> Result<(), VmSessionError> {
    let socket = qmp_socket.to_path_buf();
    let vnc_socket = vnc_socket.to_path_buf();
    let capture_command = command.clone();
    // One slot: a request is answered before the next is made, because
    // the thread that makes them is waiting for the answer.
    let (requests, incoming) = async_channel::bounded(1);
    let host_side = move || capture_scanout(&capture_command, &socket, &vnc_socket, &requests);
    match command.run.clone() {
        Some(program) => alongside_guest_program(
            client,
            GuestRun {
                program,
                arguments: command.run_args.clone(),
                wait: Duration::from_secs(command.run_wait_seconds),
            },
            host_side,
            incoming,
        ),
        None => alongside_guest_session(client, host_side, incoming),
    }
}

/// Do `host_side` on a thread while the session's RPC keeps being
/// driven, with no guest program of its own.
///
/// `screendump` with no `--run` still needs the executor: an action that
/// asks something of the guest half-way through — a kill between two
/// captures — has nowhere to ask from otherwise.
fn alongside_guest_session<HostSide>(
    client: RpcClient,
    host_side: HostSide,
    requests: async_channel::Receiver<GuestRequest>,
) -> Result<(), VmSessionError>
where
    HostSide: FnOnce() -> Result<(), VmSessionError> + Send + 'static,
{
    crate::runtime::block_on(async move {
        let (sender, receiver) = async_channel::bounded(1);
        std::thread::spawn(move || {
            let _ = sender.send_blocking(host_side());
        });
        let mut served = core::pin::pin!(serve_guest_requests(&client, requests));
        futures_lite::future::or(async { receiver.recv().await }, async {
            match served.as_mut().await {}
        })
        .await
        .map_err(|_| VmSessionError::CaptureThreadLost)?
    })
}

/// Something the host-side thread needs the *guest* to do while it
/// works.
///
/// Captures and input run on a thread of their own, because QMP is
/// blocking; anything that has to reach the guest goes through the
/// session's RPC client, which lives on the executor. This is the one
/// channel between the two, and it exists so that one session can drive
/// the machine and act on it in the same sequence.
enum GuestRequest {
    /// Stop the instance registered under this name.
    Kill {
        name: String,
        reply: async_channel::Sender<Result<u64, SystemError>>,
    },
    /// The input devices the guest reports right now and who holds each.
    ///
    /// The input gate asks once per poll; the answer is the guest's own
    /// claim state through `helios:system/inspect`, the only account that
    /// cannot be mistaken about whether a report would be read.
    InputDevices {
        reply: async_channel::Sender<Result<Vec<inspect::InputDevice>, SystemError>>,
    },
}

/// Serves the host thread's requests against the guest until the thread
/// drops its sender.
///
/// Never finishes on its own: the session ends when the host side or the
/// guest program does, and a request server that completed would end it
/// early.
async fn serve_guest_requests(
    client: &RpcClient,
    requests: async_channel::Receiver<GuestRequest>,
) -> core::convert::Infallible {
    let serve = async {
        while let Ok(request) = requests.recv().await {
            match request {
                GuestRequest::Kill { name, reply } => {
                    let outcome = system::kill_named_instance(client, &name).await;
                    let _ = reply.send(outcome).await;
                }
                GuestRequest::InputDevices { reply } => {
                    let outcome =
                        system::fetch_kernel_snapshot_prefixes(client, &["/kernel/input"], 256)
                            .await
                            .map(|sample| sample.inputs);
                    let _ = reply.send(outcome).await;
                }
            }
        }
        core::future::pending().await
    };
    serve.await
}

/// The `--run` program one host-side action is performed alongside.
struct GuestRun {
    program: String,
    arguments: Vec<String>,
    /// How long to wait, once the host side is done, for the program to
    /// finish so that what it printed reaches this session's output.
    wait: Duration,
}

/// Start `run`'s program in the guest, do `host_side` while it runs, and
/// report what the program said.
///
/// The host side is blocking work on QEMU's monitor socket, and the
/// guest program has to keep running while it happens. A thread for the
/// blocking half and the executor for the guest half is what lets one
/// session do both: the thread's result arrives on a channel the
/// executor is woken by, so the guest's RPC keeps being driven
/// throughout.
///
/// Shared by `screendump --run` and `input --run`, which differ only in
/// what the host does while the guest runs.
fn alongside_guest_program<HostSide>(
    client: RpcClient,
    run: GuestRun,
    host_side: HostSide,
    requests: async_channel::Receiver<GuestRequest>,
) -> Result<(), VmSessionError>
where
    HostSide: FnOnce() -> Result<(), VmSessionError> + Send + 'static,
{
    let GuestRun {
        program,
        arguments,
        wait,
    } = run;
    crate::runtime::block_on(async move {
        // One slot: the thread sends exactly one result and then ends.
        let (sender, receiver) = async_channel::bounded(1);
        std::thread::spawn(move || {
            let _ = sender.send_blocking(host_side());
        });
        println!(
            "{} {} in the guest",
            style("started").cyan(),
            display_command(&program, &arguments)
        );
        // The requests the host thread makes are served against the same
        // client the guest program runs through, so they are interleaved
        // rather than queued behind it.
        let mut served = core::pin::pin!(serve_guest_requests(&client, requests));
        let guest = crate::programs::exec(&client, &program, &arguments);
        let mut guest = core::pin::pin!(guest);
        let raced = futures_lite::future::or(
            futures_lite::future::or(
                async { GuestRace::HostFinished(receiver.recv().await) },
                async { GuestRace::GuestExited(guest.as_mut().await) },
            ),
            async { match served.as_mut().await {} },
        )
        .await;
        match raced {
            GuestRace::HostFinished(Ok(result)) => {
                result?;
                // Whatever the program printed is the guest's own
                // account of what happened, and it is the half of the
                // evidence the host cannot produce. A program still
                // running when the wait ends is left running. The router
                // stays polled through the wait: it holds the transport's
                // reader, so a wait that polled only the guest future
                // would leave nobody reading the program's exit reply.
                let outcome =
                    futures_lite::future::or(crate::runtime::timeout(wait, guest), async {
                        match served.as_mut().await {}
                    })
                    .await;
                match outcome {
                    Some(outcome) => report_guest_run(&program, outcome),
                    None => println!(
                        "{} {} is still running after {}s",
                        style("running").cyan(),
                        program,
                        wait.as_secs()
                    ),
                }
                Ok(())
            }
            GuestRace::HostFinished(Err(_)) => Err(VmSessionError::CaptureThreadLost),
            GuestRace::GuestExited(outcome) => {
                report_guest_run(&program, outcome);
                Err(VmSessionError::GuestProgramExitedEarly {
                    program: program.clone(),
                })
            }
        }
    })
}

/// Which half of a `--run` session finished first.
enum GuestRace {
    HostFinished(Result<Result<(), VmSessionError>, async_channel::RecvError>),
    GuestExited(GuestRunOutcome),
}

/// How the `--run` program ended, once it did.
type GuestRunOutcome = Result<system_programs::ExecResult, crate::programs::ProgramError>;

fn display_command(program: &str, arguments: &[String]) -> String {
    let mut rendered = String::from(program);
    for argument in arguments {
        rendered.push(' ');
        rendered.push_str(argument);
    }
    rendered
}

/// Print what a `--run` program said and how it ended.
fn report_guest_run(program: &str, outcome: GuestRunOutcome) {
    match outcome {
        Ok(result) => {
            print!("{}", String::from_utf8_lossy(&result.output.stdout));
            eprint!("{}", String::from_utf8_lossy(&result.output.stderr));
            println!(
                "{} {program} exited with {}",
                style("guest").cyan(),
                result.exit_code
            );
        }
        Err(error) => println!("{} {program}: {error}", style("guest").red()),
    }
}

/// Drive the desktop, if asked, and write each capture.
///
/// The desktop is driven and the instance killed over QMP; the frames
/// are read over VNC, one connection and one full-screen request per
/// capture so that each file shows the screen as it is then.
fn capture_scanout(
    command: &ScreendumpCommand,
    qmp_socket: &Path,
    vnc_socket: &Path,
    requests: &async_channel::Sender<GuestRequest>,
) -> Result<(), VmSessionError> {
    let mut qmp = QmpClient::connect(qmp_socket)?;
    if let Some(script) = &command.input {
        // The gate is the guest's own claim state, not the socket being
        // up: a report sent before the claim is one the kernel drains
        // rather than queues for whoever takes the device next.
        await_input_claims(requests, command.input_wait_seconds)?;
        send_input_script(&mut qmp, script, command.input_interval_ms)?;
    }
    // The capture that follows the kill waits for the kill's own
    // interval instead of the settle: what it is meant to catch is the
    // machine between the instance going and its supervisor finishing.
    let mut killed = false;
    for (index, path) in command.paths.iter().enumerate() {
        if index == 1 && killed {
            std::thread::sleep(Duration::from_millis(command.kill_settle_ms));
        } else if command.settle_seconds != 0 {
            std::thread::sleep(Duration::from_secs(command.settle_seconds));
        }
        // The path is reported as written, so it is made absolute: a
        // relative one names a different file to a reader whose working
        // directory is not the inspector's.
        let path = std::path::absolute(path).map_err(|source| VmSessionError::ScreendumpPath {
            path: path.display().to_string(),
            source,
        })?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| VmSessionError::ScreendumpDirectory {
                path: parent.display().to_string(),
                source,
            })?;
        }
        vnc::capture(vnc_socket, &path).map_err(|source| VmSessionError::Screendump {
            path: path.display().to_string(),
            source,
        })?;
        println!("{} {}", style("captured").green(), path.display());
        if index == 0
            && let Some(name) = &command.kill_instance
        {
            kill_instance(&mut qmp, requests, name)?;
            killed = true;
        }
    }
    Ok(())
}

/// Stops one instance, and wakes it so that it notices.
///
/// A kill is a flag the instance observes the next time it runs. An
/// instance parked on a host future — a compositor waiting for input, a
/// server waiting for a connection — is not running, so the kill is
/// followed by one pointer nudge: the desktop's own event source, which
/// gives the instance the turn it needs to see the flag. Nothing else
/// about the machine changes, and an instance that was already running
/// was gone before the nudge arrived.
fn kill_instance(
    qmp: &mut QmpClient,
    requests: &async_channel::Sender<GuestRequest>,
    name: &str,
) -> Result<(), VmSessionError> {
    let (reply, answer) = async_channel::bounded(1);
    requests
        .send_blocking(GuestRequest::Kill {
            name: name.to_owned(),
            reply,
        })
        .map_err(|_| VmSessionError::CaptureThreadLost)?;
    let id = answer
        .recv_blocking()
        .map_err(|_| VmSessionError::CaptureThreadLost)?
        .map_err(|source| VmSessionError::KillInstance {
            name: name.to_owned(),
            source,
        })?;
    println!("{} {name} (instance {id})", style("killed").yellow());
    for batch in (InputStatement::Rel { dx: 1, dy: 0 }).batches() {
        qmp.input_send_event(&batch)
            .map_err(|source| VmSessionError::WakeKilledInstance {
                name: name.to_owned(),
                source,
            })?;
    }
    Ok(())
}

/// Waits until the guest holds every input device it reports.
///
/// A statement sent before the claim lands in the kernel's
/// unclaimed-device drain and never reaches the program that would have
/// read it, so the gate asks the guest — `helios:system/inspect` names
/// each device and whether an instance holds it — rather than waiting
/// out a delay that could only ever be unlucky again.
fn await_input_claims(
    requests: &async_channel::Sender<GuestRequest>,
    wait_seconds: u64,
) -> Result<(), VmSessionError> {
    wait_for_input_claims(
        requests,
        Duration::from_secs(wait_seconds),
        INPUT_CLAIM_POLL_INTERVAL,
    )
}

/// The gate's loop. The poll interval is a parameter so a test drives
/// it without ever sleeping.
fn wait_for_input_claims(
    requests: &async_channel::Sender<GuestRequest>,
    wait: Duration,
    poll: Duration,
) -> Result<(), VmSessionError> {
    let started = Instant::now();
    let deadline = started + wait;
    loop {
        let devices = input_devices(requests)?;
        if devices.is_empty() {
            return Err(VmSessionError::NoInputDevices);
        }
        let unclaimed: Vec<&str> = devices
            .iter()
            .filter(|device| !device.claimed)
            .map(|device| device.name.as_str())
            .collect();
        if unclaimed.is_empty() {
            println!(
                "{} input devices after {:.1}s: {}",
                style("claimed").green(),
                started.elapsed().as_secs_f64(),
                devices
                    .iter()
                    .map(|device| device.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(VmSessionError::InputClaimTimedOut {
                seconds: wait.as_secs(),
                devices: unclaimed.join(", "),
            });
        }
        std::thread::sleep(poll);
    }
}

/// One round of the gate: the input devices the guest reports now.
///
/// The reply channel rides inside the request, so an answer the serving
/// half files between this side's polls still waits to be taken — the
/// request is sent before its answer is awaited, never the other way.
fn input_devices(
    requests: &async_channel::Sender<GuestRequest>,
) -> Result<Vec<inspect::InputDevice>, VmSessionError> {
    let (reply, answer) = async_channel::bounded(1);
    requests
        .send_blocking(GuestRequest::InputDevices { reply })
        .map_err(|_| VmSessionError::InputGateSessionEnded)?;
    answer
        .recv_blocking()
        .map_err(|_| VmSessionError::InputGateSessionEnded)?
        .map_err(|source| VmSessionError::InputClaimProbe { source })
}

/// Runs an input script against the guest's keyboard and pointer.
///
/// The whole script is parsed before the first event is sent: a script
/// with a typo in its last line is a script that would otherwise leave
/// the guest half-driven, in a state no later step could account for.
fn run_input(
    client: RpcClient,
    command: InputCommand,
    qmp_socket: &Path,
) -> Result<(), VmSessionError> {
    let socket = qmp_socket.to_path_buf();
    let script = command.script.clone();
    let interval = command.interval_ms;
    let wait_seconds = command.input_wait_seconds;
    let settle = Duration::from_secs(command.settle_seconds);
    // The gate's questions reach the guest through the session's request
    // channel, which the executor keeps serving for as long as the
    // session runs.
    let (requests, incoming) = async_channel::bounded(1);
    let drive = move || {
        // The settle and the gate both happen on the thread that sends,
        // not before the guest was started: what they are waiting for is
        // the guest claiming the devices this script is about to drive.
        if !settle.is_zero() {
            std::thread::sleep(settle);
        }
        await_input_claims(&requests, wait_seconds)?;
        let mut qmp = QmpClient::connect(&socket)?;
        send_input_script(&mut qmp, &script, interval)
    };
    let Some(program) = command.run.clone() else {
        return alongside_guest_session(client, drive, incoming);
    };
    alongside_guest_program(
        client,
        GuestRun {
            program,
            arguments: command.run_args.clone(),
            wait: Duration::from_secs(command.run_wait_seconds),
        },
        drive,
        incoming,
    )
}

/// Parse `script` and send every statement in it.
///
/// Shared with `screendump --input`, which drives the desktop and then
/// captures it in one session rather than in two boots.
fn send_input_script(
    qmp: &mut QmpClient,
    script_path: &Path,
    interval_ms: u64,
) -> Result<(), VmSessionError> {
    let script = InputScript::read(script_path)?;
    for (index, statement) in script.statements().iter().enumerate() {
        for batch in statement.batches() {
            qmp.input_send_event(&batch)
                .map_err(|source| VmSessionError::SendInput {
                    path: script_path.display().to_string(),
                    statement: index + 1,
                    source,
                })?;
        }
        if interval_ms != 0 {
            std::thread::sleep(Duration::from_millis(interval_ms));
        }
    }
    println!(
        "{} {} statement(s) from {}",
        style("sent").green(),
        script.statements().len(),
        script_path.display()
    );
    Ok(())
}

/// Waits for the guest to settle on the target the host named.
///
/// The guest is asked rather than QEMU: it is the side that decides how
/// much it can spare, it publishes that decision through
/// `helios:system/inspect`, and its answer arrives over the debug serial
/// rather than over the monitor — which the very memory work the guest
/// is doing keeps busy.
///
/// A guest that stops short is not an error. The kernel refuses to
/// inflate past its own pressure floor and reports the truth, so the
/// wait ends when the guest stops moving and the caller sees where it
/// stopped.
fn settle_balloon(client: &mut RpcClient, target: u64, seconds: u64) {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(seconds);
    let mut previous = None;
    let mut still_since = started;
    loop {
        // A guest that is handing memory back may be too busy to answer
        // for a while — a target move on an emulated machine is a lot of
        // work. Not answering is not the same as having stopped, so it
        // does not end the wait or reset the stillness clock.
        let Some(sample) = guest_stats(client) else {
            if Instant::now() >= deadline {
                println!(
                    "{} guest stopped answering before the {seconds}s wait ran out",
                    style("settled").yellow()
                );
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        let actual = sample.balloon.as_ref().map(|balloon| balloon.actual_bytes);
        if actual == Some(target) {
            println!(
                "{} guest reached the target after {:.1}s",
                style("settled").green(),
                started.elapsed().as_secs_f64()
            );
            return;
        }
        if actual != previous {
            previous = actual;
            still_since = Instant::now();
        } else if still_since.elapsed() >= BALLOON_STILL_FOR {
            println!(
                "{} guest stopped at {} after {:.1}s",
                style("settled").yellow(),
                actual.map_or_else(|| "no balloon".to_owned(), format_bytes),
                started.elapsed().as_secs_f64()
            );
            return;
        }
        if Instant::now() >= deadline {
            println!(
                "{} guest was still moving when the {seconds}s wait ran out",
                style("settled").yellow()
            );
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Reads the guest's own view of its memory, or nothing when the guest
/// is too busy to answer right now.
fn guest_stats(client: &mut RpcClient) -> Option<inspect::KernelSnapshot> {
    crate::runtime::block_on(crate::system::fetch_kernel_snapshot_prefixes(
        client,
        &["/kernel/balloon", "/kernel/memory"],
        256,
    ))
    .ok()
}

fn report_balloon(qmp: &mut QmpClient, client: &mut RpcClient, label: &str) {
    let Some(sample) = guest_stats(client) else {
        println!(
            "{} {label}: the guest did not answer",
            style("balloon").yellow()
        );
        return;
    };
    let guest = match &sample.balloon {
        Some(balloon) => format!(
            "guest target={} actual={} reported-free={}",
            format_bytes(balloon.target_bytes),
            format_bytes(balloon.actual_bytes),
            format_bytes(balloon.reported_bytes)
        ),
        None => "guest reports no balloon".to_owned(),
    };
    // QEMU's own view is a cross-check, and the monitor competes for the
    // lock with the memory work the guest is doing, so failing to get it
    // is worth saying rather than worth aborting over.
    let host = match qmp.query_balloon() {
        Ok(info) => format!("qemu-backed={}", format_bytes(info.actual)),
        Err(error) => format!("qemu-backed=unavailable ({error})"),
    };
    println!(
        "{} {label}: {guest} {host} machine-memory-available={}",
        style("balloon").green(),
        format_bytes(sample.memory.available_bytes)
    );
}

fn run_workload_bench(
    mut client: RpcClient,
    command: WorkloadBenchCommand,
    provenance: VmProvenance,
    boot_timing: Option<crate::ready::BootTiming>,
    vcpus: VcpuStateCapture,
    kernel: PathBuf,
    qemu_pid: u32,
) -> Result<(), VmSessionError> {
    crate::run_interruptible(async move {
        let profile_filter = system_profiling::Filter {
            scope: None,
            stack_prefixes: Vec::new(),
        };
        let metric_filter = system_profiling::MetricFilter {
            name_prefixes: Vec::new(),
        };
        let collect_profile = command.profile_output.is_some()
            || command.kernel_profile_output.is_some()
            || command.user_profile_output.is_some()
            || command.perf_metrics_output.is_some();
        let seconds = command.workload_timeout_seconds;
        let profiling_client = system_profiling::RpcClient::new(client.peer());
        let before_profile = if collect_profile {
            guest_step_under_deadline("the profile reset", seconds, &vcpus, async {
                Ok::<_, VmSessionError>(
                    profiling_control_step(
                        "clear remote profile samples",
                        profiling_client.clear(),
                    )
                    .await?,
                )
            })
            .await?;
            guest_step_under_deadline("the profiler hand-off", seconds, &vcpus, async {
                Ok::<_, VmSessionError>(
                    profiling_control_step(
                        "enable remote profiling",
                        profiling_client.set_enabled(true),
                    )
                    .await?,
                )
            })
            .await?;
            guest_step_under_deadline("the initial profile read", seconds, &vcpus, async {
                Ok::<_, VmSessionError>(
                    profiling_read_step(
                        "read initial remote profile samples",
                        profiling_client.folded(profile_filter.clone(), 0),
                    )
                    .await?,
                )
            })
            .await?
        } else {
            Vec::new()
        };
        let instruction_profile_output = command.instruction_profile_output();
        let sampling_session = if instruction_profile_output.is_some() {
            Some(
                guest_step_under_deadline(
                    "the instruction sampling start",
                    seconds,
                    &vcpus,
                    async { Ok::<_, VmSessionError>(instruction_profile::start(&client).await?) },
                )
                .await?,
            )
        } else {
            None
        };

        if let Err(error) = crate::workload_bench::run_inner(
            &mut client,
            &command,
            &provenance,
            boot_timing.as_ref(),
            &vcpus,
            qemu_pid,
        )
        .await
        {
            drop(sampling_session);
            print_recent_guest_errors(&mut client, seconds, &vcpus).await;
            return Err(error.into());
        }

        drop(sampling_session);
        let profiling_client = system_profiling::RpcClient::new(client.peer());
        if collect_profile {
            guest_step_under_deadline("the profiler stop", seconds, &vcpus, async {
                Ok::<_, VmSessionError>(
                    profiling_control_step(
                        "disable remote profiling",
                        profiling_client.set_enabled(false),
                    )
                    .await?,
                )
            })
            .await?;
            let after_profile =
                guest_step_under_deadline("the final profile read", seconds, &vcpus, async {
                    Ok::<_, VmSessionError>(
                        profiling_read_step(
                            "read final remote profile samples",
                            profiling_client.folded(profile_filter.clone(), 0),
                        )
                        .await?,
                    )
                })
                .await?;
            let metrics =
                guest_step_under_deadline("the perf metric read", seconds, &vcpus, async {
                    Ok::<_, VmSessionError>(
                        profiling_read_step(
                            "read final remote perf metrics",
                            profiling_client.metrics(metric_filter.clone(), 0),
                        )
                        .await?,
                    )
                })
                .await?;
            write_requested_profile_outputs(&command, &before_profile, &after_profile, &metrics)?;
        }
        if let Some(output) = instruction_profile_output {
            guest_step_under_deadline("the instruction profile read", seconds, &vcpus, async {
                Ok::<_, VmSessionError>(
                    instruction_profile::collect(&client, &kernel, output).await?,
                )
            })
            .await?;
        }
        if let Some(output) = command.llvm_raw_profile_output() {
            raw_profile::collect_beside(&client, output).await?;
        }
        Ok(())
    })
}

/// Runs one profiling RPC, naming the step it was for.
///
/// Every profiling call around a bench run fails the same way — the
/// guest refused or never answered — so the step it was for is what
/// tells them apart in the message.
async fn profiling_step<T>(
    step: &'static str,
    call: impl std::future::Future<Output = Result<T, helios_wit_rpc::RpcError>>,
) -> Result<T, ProfilingStepError> {
    call.await
        .map_err(|source| ProfilingStepError::Rpc { step, source })
}

/// A profiling control, which the guest refuses to a session that lacks
/// the right to observe the machine.
async fn profiling_control_step(
    step: &'static str,
    call: impl std::future::Future<
        Output = Result<Result<(), system_profiling::ControlError>, helios_wit_rpc::RpcError>,
    >,
) -> Result<(), ProfilingStepError> {
    profiling_step(step, call)
        .await?
        .map_err(|error| ProfilingStepError::ControlRefused { step, error })
}

/// A profiling read, whose filter the guest may refuse as too large.
async fn profiling_read_step<T>(
    step: &'static str,
    call: impl std::future::Future<
        Output = Result<Result<T, system_filters::FilterError>, helios_wit_rpc::RpcError>,
    >,
) -> Result<T, ProfilingStepError> {
    profiling_step(step, call)
        .await?
        .map_err(|error| ProfilingStepError::FilterRefused { step, error })
}

/// Fetches and prints the guest's recent tracing events (info level and
/// up, so boot markers frame the failure) so a failed remote operation
/// is diagnosable from the CLI without a second tracing session.
///
/// It runs under the same deadline as the run's other guest steps: the
/// call that brings us here is often a guest that stopped answering, and
/// a diagnostic that hangs replaces the failure it was fetched to
/// explain.
async fn print_recent_guest_errors(client: &mut RpcClient, seconds: u32, vcpus: &VcpuStateCapture) {
    let mut config = crate::system::TracingConfig::new();
    config.limit = 100;
    config.min_level = Some(helios_wit_rpc::inspector::helios::system::tracing::Level::Info);
    let fetched = guest_step_under_deadline("the tracing fetch", seconds, vcpus, async {
        Ok::<_, WorkloadBenchError>(crate::system::fetch_tracing(client, &config).await?)
    })
    .await;
    match fetched {
        Ok(events) if events.is_empty() => {}
        Ok(events) => {
            eprintln!("recent guest tracing events:");
            for event in events {
                if let Ok(line) = crate::system::render_tracing_event(&event) {
                    eprintln!("  {line}");
                }
            }
        }
        Err(error) => eprintln!("failed to fetch guest tracing events: {error}"),
    }
}

fn run_aot_bench(
    mut client: RpcClient,
    command: AotBenchCommand,
    vcpus: VcpuStateCapture,
    kernel: PathBuf,
) -> Result<(), VmSessionError> {
    crate::run_interruptible(async move {
        let wasm = fs::read(&command.wasm).map_err(|source| AotBenchError::ReadWasm {
            path: command.wasm.display().to_string(),
            source,
        })?;
        if command.iterations == 0 {
            return Err(AotBenchError::ZeroIterations.into());
        }
        let seconds = command.timeout_seconds;
        guest_step_under_deadline("the AOT upload", seconds, &vcpus, async {
            Ok::<_, VmSessionError>(
                inspector_fs::write_file(&client, &command.remote_path, &wasm, false)
                    .await
                    .map_err(|source| AotBenchError::Upload {
                        path: command.wasm.display().to_string(),
                        source,
                    })?,
            )
        })
        .await?;
        let profile_filter = system_profiling::Filter {
            scope: None,
            stack_prefixes: Vec::new(),
        };
        let metric_filter = system_profiling::MetricFilter {
            name_prefixes: Vec::new(),
        };
        let collect_profile = command.profile_output.is_some()
            || command.kernel_profile_output.is_some()
            || command.user_profile_output.is_some()
            || command.perf_metrics_output.is_some();
        let profiling_client = system_profiling::RpcClient::new(client.peer());
        let before_profile = if collect_profile {
            guest_step_under_deadline("the profile reset", seconds, &vcpus, async {
                Ok::<_, VmSessionError>(
                    profiling_control_step(
                        "clear remote profile samples",
                        profiling_client.clear(),
                    )
                    .await?,
                )
            })
            .await?;
            guest_step_under_deadline("the profiler hand-off", seconds, &vcpus, async {
                Ok::<_, VmSessionError>(
                    profiling_control_step(
                        "enable remote profiling",
                        profiling_client.set_enabled(true),
                    )
                    .await?,
                )
            })
            .await?;
            guest_step_under_deadline("the initial profile read", seconds, &vcpus, async {
                Ok::<_, VmSessionError>(
                    profiling_read_step(
                        "read initial remote profile samples",
                        profiling_client.folded(profile_filter.clone(), 0),
                    )
                    .await?,
                )
            })
            .await?
        } else {
            Vec::new()
        };

        use std::io::Write as _;
        {
            let mut stdout = std::io::stdout().lock();
            writeln!(
                stdout,
                "uploaded {} bytes to {}",
                wasm.len(),
                command.remote_path
            )
            .map_err(|source| AotBenchError::Report { source })?;
        }
        let instruction_profile_output = command.instruction_profile_output();
        let sampling_session = if instruction_profile_output.is_some() {
            Some(
                guest_step_under_deadline(
                    "the instruction sampling start",
                    seconds,
                    &vcpus,
                    async { Ok::<_, VmSessionError>(instruction_profile::start(&client).await?) },
                )
                .await?,
            )
        } else {
            None
        };
        let programs_client = system_programs::RpcClient::new(client.peer());
        for iteration in 1..=command.iterations {
            let started = Instant::now();
            let outcome =
                guest_step_under_deadline("the AOT compilation", seconds, &vcpus, async {
                    Ok::<_, VmSessionError>(
                        programs_client
                            .aot(system_programs::AotRequest {
                                source_path: command.remote_path.clone(),
                                destination_path: command.destination_path.clone(),
                                hint: system_programs::AotHint::Performance,
                                profile: command.compiler_timing,
                            })
                            .await
                            .map_err(|source| AotBenchError::Compile { iteration, source })?,
                    )
                })
                .await?;
            let result = match outcome {
                Ok(result) => result,
                Err(error) => {
                    // Surface the guest-side error events before failing:
                    // the RPC error kind alone (e.g. `Internal`) does not
                    // say which runtime operation actually failed.
                    drop(sampling_session);
                    print_recent_guest_errors(&mut client, seconds, &vcpus).await;
                    return Err(AotBenchError::Refused {
                        iteration,
                        kind: error.kind,
                        detail: error.detail,
                    }
                    .into());
                }
            };
            let elapsed = started.elapsed();
            let mut stdout = std::io::stdout().lock();
            writeln!(
                stdout,
                "iteration={iteration} elapsed_ms={:.3} destination_path={}",
                elapsed.as_secs_f64() * 1_000.0,
                result.destination_path
            )
            .map_err(|source| AotBenchError::Report { source })?;
        }
        drop(sampling_session);
        let profiling_client = system_profiling::RpcClient::new(client.peer());
        if collect_profile {
            guest_step_under_deadline("the profiler stop", seconds, &vcpus, async {
                Ok::<_, VmSessionError>(
                    profiling_control_step(
                        "disable remote profiling",
                        profiling_client.set_enabled(false),
                    )
                    .await?,
                )
            })
            .await?;
            let after_profile =
                guest_step_under_deadline("the final profile read", seconds, &vcpus, async {
                    Ok::<_, VmSessionError>(
                        profiling_read_step(
                            "read final remote profile samples",
                            profiling_client.folded(profile_filter.clone(), 0),
                        )
                        .await?,
                    )
                })
                .await?;
            let metrics =
                guest_step_under_deadline("the final metrics read", seconds, &vcpus, async {
                    Ok::<_, VmSessionError>(
                        profiling_read_step(
                            "read final remote perf metrics",
                            profiling_client.metrics(metric_filter.clone(), 0),
                        )
                        .await?,
                    )
                })
                .await?;
            write_requested_profile_outputs(&command, &before_profile, &after_profile, &metrics)?;
        }
        if let Some(output) = instruction_profile_output {
            guest_step_under_deadline(
                "the instruction profile collection",
                seconds,
                &vcpus,
                async {
                    Ok::<_, VmSessionError>(
                        instruction_profile::collect(&client, &kernel, output).await?,
                    )
                },
            )
            .await?;
        }
        if let Some(output) = command.llvm_raw_profile_output() {
            guest_step_under_deadline("the raw profile collection", seconds, &vcpus, async {
                Ok::<_, VmSessionError>(raw_profile::collect_beside(&client, output).await?)
            })
            .await?;
        }
        Ok(())
    })
}

trait ProfileOutputRequest {
    fn profile_output(&self) -> Option<&Path>;
    fn kernel_profile_output(&self) -> Option<&Path>;
    fn user_profile_output(&self) -> Option<&Path>;
    fn perf_metrics_output(&self) -> Option<&Path>;
    /// Where the instruction-address samples are written as a folded
    /// profile, when the run is collecting them.
    fn instruction_profile_output(&self) -> Option<&Path>;
    /// Where the guest kernel's own LLVM raw profile is written, when the
    /// run is collecting one.
    fn llvm_raw_profile_output(&self) -> Option<&Path>;
}

impl ProfileOutputRequest for AotBenchCommand {
    fn llvm_raw_profile_output(&self) -> Option<&Path> {
        self.llvm_raw_profile_output.as_deref()
    }

    fn profile_output(&self) -> Option<&Path> {
        self.profile_output.as_deref()
    }

    fn kernel_profile_output(&self) -> Option<&Path> {
        self.kernel_profile_output.as_deref()
    }

    fn user_profile_output(&self) -> Option<&Path> {
        self.user_profile_output.as_deref()
    }

    fn perf_metrics_output(&self) -> Option<&Path> {
        self.perf_metrics_output.as_deref()
    }

    fn instruction_profile_output(&self) -> Option<&Path> {
        self.instruction_profile_output.as_deref()
    }
}

impl ProfileOutputRequest for WorkloadBenchCommand {
    fn llvm_raw_profile_output(&self) -> Option<&Path> {
        self.llvm_raw_profile_output.as_deref()
    }

    fn profile_output(&self) -> Option<&Path> {
        self.profile_output.as_deref()
    }

    fn kernel_profile_output(&self) -> Option<&Path> {
        self.kernel_profile_output.as_deref()
    }

    fn user_profile_output(&self) -> Option<&Path> {
        self.user_profile_output.as_deref()
    }

    fn perf_metrics_output(&self) -> Option<&Path> {
        self.perf_metrics_output.as_deref()
    }

    fn instruction_profile_output(&self) -> Option<&Path> {
        self.instruction_profile_output.as_deref()
    }
}

fn write_requested_profile_outputs(
    command: &impl ProfileOutputRequest,
    before_profile: &[system_profiling::FoldedSample],
    after_profile: &[system_profiling::FoldedSample],
    metrics: &[system_profiling::MetricSample],
) -> Result<(), ProfileOutputError> {
    use std::io::Write as _;

    for (output, scope, label) in [
        (command.profile_output(), None, "profile_output"),
        (
            command.kernel_profile_output(),
            Some(system_profiling::Scope::Kernel),
            "kernel_profile_output",
        ),
        (
            command.user_profile_output(),
            Some(system_profiling::Scope::User),
            "user_profile_output",
        ),
    ] {
        let Some(output) = output else {
            continue;
        };
        write_profile_output(output, before_profile, after_profile, scope)?;
        let mut stderr = std::io::stderr().lock();
        writeln!(stderr, "{label}={}", output.display())
            .map_err(|source| ProfileOutputError::Report { source })?;
    }
    if let Some(output) = command.perf_metrics_output() {
        write_perf_metrics_output(output, metrics)?;
        let mut stderr = std::io::stderr().lock();
        writeln!(stderr, "perf_metrics_output={}", output.display())
            .map_err(|source| ProfileOutputError::Report { source })?;
    }
    Ok(())
}

fn write_profile_output(
    output: &Path,
    before: &[system_profiling::FoldedSample],
    after: &[system_profiling::FoldedSample],
    scope: Option<system_profiling::Scope>,
) -> Result<(), ProfileOutputError> {
    fs::write(output, diff_folded_profile(before, after, scope)).map_err(|source| {
        ProfileOutputError::Write {
            path: output.display().to_string(),
            source,
        }
    })
}

#[derive(Serialize)]
struct MetricSampleJson<'a> {
    scope: &'static str,
    name: &'a str,
    count: u64,
    total_events: u64,
    total_nanos: u64,
    min_nanos: u64,
    max_nanos: u64,
    total_bytes: u64,
    total_reference_cycles: u64,
    total_cpu_cycles: u64,
    total_instructions_retired: u64,
}

fn write_perf_metrics_output(
    output: &Path,
    metrics: &[system_profiling::MetricSample],
) -> Result<(), ProfileOutputError> {
    let rows: Vec<MetricSampleJson<'_>> = metrics
        .iter()
        .map(|m| MetricSampleJson {
            scope: match m.scope {
                system_profiling::Scope::Kernel => "Kernel",
                system_profiling::Scope::User => "User",
            },
            name: &m.name,
            count: m.count,
            total_events: m.total_events,
            total_nanos: m.total_nanos,
            min_nanos: m.min_nanos,
            max_nanos: m.max_nanos,
            total_bytes: m.total_bytes,
            total_reference_cycles: m.total_reference_cycles,
            total_cpu_cycles: m.total_cpu_cycles,
            total_instructions_retired: m.total_instructions_retired,
        })
        .collect();
    let bytes = serde_json::to_vec_pretty(&rows).map_err(|source| ProfileOutputError::Encode {
        path: output.display().to_string(),
        source,
    })?;
    fs::write(output, bytes).map_err(|source| ProfileOutputError::Write {
        path: output.display().to_string(),
        source,
    })
}

#[derive(Template)]
#[template(path = "folded_profile.txt", escape = "none")]
struct FoldedProfileTemplate {
    lines: Vec<FoldedProfileLine>,
}

struct FoldedProfileLine {
    stack: String,
    weight: u64,
}

fn diff_folded_profile(
    before: &[system_profiling::FoldedSample],
    after: &[system_profiling::FoldedSample],
    scope: Option<system_profiling::Scope>,
) -> String {
    let mut lines: Vec<FoldedProfileLine> = after
        .iter()
        .filter(|sample| scope.is_none_or(|scope| sample.scope == scope))
        .filter_map(|sample| {
            let previous = before
                .iter()
                .find(|before| before.scope == sample.scope && before.stack == sample.stack)
                .map(|before| before.weight)
                .unwrap_or(0);
            let weight = sample.weight.saturating_sub(previous);
            (weight != 0).then_some(FoldedProfileLine {
                stack: sample.stack.clone(),
                weight,
            })
        })
        .collect();
    lines.sort_by(|left, right| left.stack.cmp(&right.stack));
    FoldedProfileTemplate { lines }
        .render()
        .expect("folded profile template rendering is infallible")
}

fn prepare_boot_artifact(
    command: &ResolvedVmCommand,
    runtime_dir: Option<&Path>,
) -> Result<PathBuf, VmRuntimeError> {
    match command.profile.boot_artifact {
        VmBootArtifactKind::LimineUefiDiskImage => prepare_limine_uefi_image(command, runtime_dir),
    }
}

fn prepare_limine_uefi_image(
    command: &ResolvedVmCommand,
    runtime_dir: Option<&Path>,
) -> Result<PathBuf, VmRuntimeError> {
    let kernel =
        fs::canonicalize(&command.kernel).map_err(|source| VmRuntimeError::CanonicalizeKernel {
            path: command.kernel.display().to_string(),
            source,
        })?;
    let bootfs = command.bootfs.as_path();
    let image = match runtime_dir {
        Some(dir) => dir.join("kernel.uefi.img"),
        None => kernel.with_extension("uefi.img"),
    };
    if let Some(prebuilt_uefi) = &command.uefi_image {
        if prebuilt_uefi != &image {
            fs::copy(prebuilt_uefi, &image).map_err(|source| {
                VmRuntimeError::CopyPrebuiltUefiImage {
                    from: prebuilt_uefi.display().to_string(),
                    to: image.display().to_string(),
                    source,
                }
            })?;
        }
        return Ok(image);
    }
    let spinner = spinner(&format!(
        "building {} Limine UEFI disk image",
        arch_label(command.profile.arch)
    ));
    let cli = discover_helios_cli(command.build.kind)?;
    let mut limine_command = Command::new(&cli);
    limine_command
        .arg("limine-uefi-image")
        .arg("--kernel")
        .arg(&kernel)
        .arg("--bootfs")
        .arg(bootfs)
        .arg("--output")
        .arg(&image)
        .arg("--baud")
        .arg(command.baud.to_string())
        .arg("--efi-arch")
        .arg(limine_efi_arch_argument(command.profile.arch));
    let cli_label = format!("{}", cli.display());
    let status = run_command_with_spinner(&cli_label, &mut limine_command, &spinner)?;
    if !status.success() {
        spinner.finish_and_clear();
        return Err(BuildStepError::Exited {
            label: "helios-cli limine-uefi-image".to_owned(),
            status,
        }
        .into());
    }
    spinner.finish_with_message(format!("{} {}", style("built").green(), image.display()));
    Ok(image)
}

fn limine_efi_arch_argument(arch: VmArch) -> &'static str {
    match arch {
        VmArch::Aarch64 => "aarch64",
        VmArch::Riscv64 => "riscv64",
        VmArch::X86_64 => "x86-64",
    }
}

/// The `helios-cli` a build of `kind` drives.
///
/// `HELIOS_CLI_BIN` first: a paired benchmark run pins one harness for two
/// guest checkouts and says so there.
///
/// Then the binary [`build_vm`] builds for this kind. An optimised kernel
/// build compiles `helios-cli` `--release`, and the inspector asking for
/// one need not be a release binary itself — `just build-instrumented` and
/// `just kernel-pgo-use` run it through `cargo run`, out of
/// `target/debug/`. Looking beside the running executable therefore finds
/// nothing on a clean checkout, which is why `profile-generate` had never
/// produced an artifact (#217). The kind names the profile, so the lookup
/// asks for that one rather than for whatever shares a directory with the
/// inspector.
///
/// The directory beside the inspector, and then `PATH`, still answer for
/// an inspector run from somewhere other than a workspace.
fn discover_helios_cli(kind: KernelBuildProfile) -> Result<PathBuf, ToolDiscoveryError> {
    if let Some(path) = std::env::var_os("HELIOS_CLI_BIN").map(PathBuf::from) {
        if path.is_file() {
            return Ok(path);
        }
        return Err(ToolDiscoveryError::CliBinNotAFile {
            path: path.display().to_string(),
        });
    }
    if let Ok(root) = repo_root() {
        let candidate = workspace_helios_cli(&root, kind);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    let current_exe =
        std::env::current_exe().map_err(|source| ToolDiscoveryError::CurrentExe { source })?;
    if let Some(candidate) = current_exe.parent().map(|dir| dir.join("helios-cli"))
        && candidate.is_file()
    {
        return Ok(candidate);
    }
    if let Some(candidate) = find_executable_in_path("helios-cli") {
        return Ok(candidate);
    }
    Err(ToolDiscoveryError::CliMissing)
}

/// Where [`build_vm`] leaves the `helios-cli` a build of `kind` needs.
///
/// One expression, so the build and the lookup cannot disagree about the
/// profile: [`build_vm`] compiles it under `kind.host()`, and
/// this names the directory that profile writes into.
fn workspace_helios_cli(root: &Path, kind: KernelBuildProfile) -> PathBuf {
    root.join("target")
        .join(kind.host().directory())
        .join("helios-cli")
}

fn arch_label(arch: VmArch) -> &'static str {
    match arch {
        VmArch::Aarch64 => "aarch64",
        VmArch::Riscv64 => "riscv64",
        VmArch::X86_64 => "x86_64",
    }
}

fn run_step(label: &str, command: &mut Command) -> Result<(), BuildStepError> {
    let spinner = spinner(label);
    let status = match run_command_with_spinner(label, command, &spinner) {
        Ok(status) => status,
        Err(error) => {
            spinner.finish_and_clear();
            return Err(error);
        }
    };
    if status.success() {
        spinner.finish_with_message(format!("{} {}", style("built").green(), label));
        return Ok(());
    }
    spinner.finish_and_clear();
    Err(BuildStepError::Exited {
        label: label.to_owned(),
        status,
    })
}

/// Runs `command` while `spinner` is active on stderr.
///
/// When `spinner` is drawing to an interactive terminal, inheriting stdio lets
/// child tools (such as `cargo` under `helios-cli kernel-prebuild`) write
/// directly to the same TTY while the 80 ms spinner ticker repaints, scrambling
/// lines with padding spaces and duplicated spinner frames. Piping both streams
/// and routing completed lines through [`ProgressBar::println`] lets
/// `indicatif` clear the spinner line, print the child's line above it, and
/// redraw the spinner cleanly.
fn run_command_with_spinner(
    label: &str,
    command: &mut Command,
    spinner: &ProgressBar,
) -> Result<std::process::ExitStatus, BuildStepError> {
    if spinner.is_hidden() {
        return command.status().map_err(|source| BuildStepError::Spawn {
            label: label.to_owned(),
            source,
        });
    }
    run_command_piped_to_spinner(label, command, spinner)
}

fn run_command_piped_to_spinner(
    label: &str,
    command: &mut Command,
    spinner: &ProgressBar,
) -> Result<std::process::ExitStatus, BuildStepError> {
    configure_piped_cargo_env(command);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|source| BuildStepError::Spawn {
        label: label.to_owned(),
        source,
    })?;
    let stdout = child.stdout.take().expect("child stdout was piped");
    let stderr = child.stderr.take().expect("child stderr was piped");

    let (stdout_result, stderr_result) = std::thread::scope(|scope| {
        let out_handle = scope.spawn(|| forward_stream_to_spinner(stdout, spinner));
        let err_result = forward_stream_to_spinner(stderr, spinner);
        let out_result = out_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stdout reader thread panicked")));
        (out_result, err_result)
    });

    let status = child.wait().map_err(|source| BuildStepError::Spawn {
        label: label.to_owned(),
        source,
    })?;
    stdout_result.map_err(|source| BuildStepError::Captured {
        label: label.to_owned(),
        source,
    })?;
    stderr_result.map_err(|source| BuildStepError::Captured {
        label: label.to_owned(),
        source,
    })?;
    Ok(status)
}

/// Keeps Cargo's ANSI colors when piped to an interactive spinner while
/// suppressing Cargo's own `\r` progress bar so it does not compete with ours.
fn configure_piped_cargo_env(command: &mut Command) {
    if std::env::var_os("CARGO_TERM_PROGRESS_WHEN").is_none() {
        command.env("CARGO_TERM_PROGRESS_WHEN", "never");
    }
    if std::env::var_os("CARGO_TERM_COLOR").is_none() {
        command.env("CARGO_TERM_COLOR", "always");
    }
}

fn forward_stream_to_spinner(stream: impl io::Read, spinner: &ProgressBar) -> io::Result<()> {
    forward_lines(io::BufReader::new(stream), |line| spinner.println(line))
}

fn forward_lines(mut reader: impl io::BufRead, mut emit: impl FnMut(&str)) -> io::Result<()> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        let raw = String::from_utf8_lossy(&buf);
        if let Some(line) = normalize_spinner_line(&raw) {
            emit(line);
        }
    }
    Ok(())
}

/// Normalizes a raw line read from a child process before printing above a
/// spinner.
///
/// Plain `\n` / `\r\n` blank lines are preserved (`Some("")`) so multi-line
/// compiler diagnostics keep their spacing; lines containing carriage-return
/// overwrites keep only the final non-empty segment so progress-bar clears do
/// not emit empty lines.
fn normalize_spinner_line(raw: &str) -> Option<&str> {
    let trimmed = raw.strip_suffix('\n').unwrap_or(raw);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    if !trimmed.contains('\r') {
        return Some(trimmed);
    }
    trimmed
        .rsplit('\r')
        .find(|segment| !segment.trim().is_empty())
}

/// `io::Write` adapter that forwards completed lines through an active
/// `indicatif` spinner so `filter_pgo_stderr` never writes raw bytes over the
/// spinner line on a TTY.
struct SpinnerLineWriter<'a> {
    spinner: &'a ProgressBar,
    pending: Vec<u8>,
}

impl<'a> SpinnerLineWriter<'a> {
    fn new(spinner: &'a ProgressBar) -> Self {
        Self {
            spinner,
            pending: Vec::new(),
        }
    }

    fn flush_complete_lines(&mut self) {
        while let Some(newline) = self.pending.iter().position(|&byte| byte == b'\n') {
            let chunk: Vec<u8> = self.pending.drain(..=newline).collect();
            let raw = String::from_utf8_lossy(&chunk);
            if let Some(line) = normalize_spinner_line(&raw) {
                self.spinner.println(line);
            }
        }
    }
}

impl io::Write for SpinnerLineWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        self.flush_complete_lines();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_complete_lines();
        if !self.pending.is_empty() {
            let raw = String::from_utf8_lossy(&self.pending);
            if let Some(line) = normalize_spinner_line(&raw) {
                self.spinner.println(line);
            }
            self.pending.clear();
        }
        Ok(())
    }
}

/// The missing-function warnings a profile-use kernel build emitted.
///
/// A warning names a function as it was codegen'd in one unit, so the
/// same function warns once per codegen unit it lands in and a function
/// dead-stripped at link warns without ever reaching the image. The
/// symbol-to-crate map is kept so the figures can be stated against the
/// kernel's own symbol table rather than against warning volume.
#[derive(Default)]
struct PgoUncovered {
    /// The warning lines, verbatim (ANSI codes stripped).
    lines: Vec<String>,
    /// Each function a warning named, under the crate of the codegen
    /// unit that first warned it.
    symbols: BTreeMap<String, String>,
}

/// How a profile-use kernel's functions split: the image's `STT_FUNC`
/// symbols (normalized of the `.llvm.<hash>` suffix a link-time rename
/// leaves) against the subset a warning named, per crate.
struct PgoCoverage {
    /// Function symbols the kernel image defines.
    functions: u64,
    /// Of them, how many a warning named.
    uncovered: u64,
    /// That subset, per crate.
    per_crate: BTreeMap<String, u64>,
}

/// The function symbols the kernel image defines: the `STT_FUNC`
/// population `helios-bench symbols` exports, with each name normalized
/// of the `.llvm.<hash>` suffix the linker gives a duplicated internal
/// function so it matches the warning's pre-link name.
struct KernelFunctions {
    total: u64,
    names: Vec<String>,
}

/// The text LLVM puts between the codegen unit and the function a
/// `-pgo-warn-missing-function` build names: `warning: <cgu>: no profile
/// data available for function <symbol> Hash = <h> up to <n> count
/// discarded`.
const PGO_MISSING_FUNCTION: &str = ": no profile data available for function ";

/// A `run_step` for the profile-use kernel build.
///
/// `-pgo-warn-missing-function` turns every uncovered function into a
/// warning, and a kernel build has thousands of them — enough that a
/// paired suite job truncates its own step log and the workload output
/// after the builds is unreadable (#329). The build's stderr is piped
/// instead of inherited: the flood lines are collected for the list file
/// written beside the kernel, and everything else is forwarded
/// unchanged.
fn run_pgo_kernel_step(
    label: &str,
    command: &mut Command,
    spec: &KernelBuildSpec,
    kernel: &Path,
) -> Result<(), BuildStepError> {
    let spinner = spinner(label);
    let pipe_stdout = !spinner.is_hidden();
    if pipe_stdout {
        configure_piped_cargo_env(command);
        command.stdout(Stdio::piped());
    }
    command.stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|source| BuildStepError::Spawn {
        label: label.to_owned(),
        source,
    })?;
    let stdout = pipe_stdout.then(|| {
        child
            .stdout
            .take()
            .expect("the kernel build's stdout was piped")
    });
    let stderr = child
        .stderr
        .take()
        .expect("the kernel build's stderr was piped");
    let (stdout_result, uncovered_result) = std::thread::scope(|scope| {
        let out_handle = stdout.map(|out| scope.spawn(|| forward_stream_to_spinner(out, &spinner)));
        let uncovered_result = if spinner.is_hidden() {
            let mut forward = io::stderr();
            filter_pgo_stderr(label, &mut io::BufReader::new(stderr), &mut forward)
        } else {
            let mut forward = SpinnerLineWriter::new(&spinner);
            let res = filter_pgo_stderr(label, &mut io::BufReader::new(stderr), &mut forward);
            let _ = io::Write::flush(&mut forward);
            res
        };
        let out_result = match out_handle {
            Some(handle) => handle
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("stdout reader thread panicked"))),
            None => Ok(()),
        };
        (out_result, uncovered_result)
    });
    let uncovered = match uncovered_result {
        Ok(uncovered) => uncovered,
        Err(error) => {
            // Reap rather than orphan the build, and leave the spinner
            // the way `run_step` leaves it.
            let _ = child.wait();
            spinner.finish_and_clear();
            return Err(error);
        }
    };
    let status = child.wait().map_err(|source| BuildStepError::Spawn {
        label: label.to_owned(),
        source,
    })?;
    if let Err(source) = stdout_result {
        spinner.finish_and_clear();
        return Err(BuildStepError::Captured {
            label: label.to_owned(),
            source,
        });
    }
    if !status.success() {
        spinner.finish_and_clear();
        return Err(BuildStepError::Exited {
            label: label.to_owned(),
            status,
        });
    }
    let profile = spec
        .profile_use
        .as_ref()
        .expect("a profile-use build has its profile")
        .path();
    let result = kernel_functions(kernel).and_then(|functions| {
        let coverage = uncovered.coverage(&functions);
        write_pgo_uncovered(profile, kernel, &uncovered, &coverage).map(|list| (coverage, list))
    });
    let (coverage, list) = match result {
        Ok(pair) => pair,
        Err(error) => {
            spinner.finish_and_clear();
            return Err(error);
        }
    };
    spinner.finish_with_message(format!("{} {}", style("built").green(), label));
    // The step log's one line: how much of the kernel the profile says
    // nothing about, and where the list landed.
    eprintln!("{}", coverage.summary(&list));
    Ok(())
}

/// Reads the build's stderr, collecting the missing-function warnings and
/// forwarding every other line unchanged.
///
/// `read_line` rather than a chunk filter keeps each forwarded byte
/// intact; the flood lines are cheap to spot and every crate's warning
/// names it in one line.
fn filter_pgo_stderr(
    label: &str,
    mut input: impl io::BufRead,
    forward: &mut impl io::Write,
) -> Result<PgoUncovered, BuildStepError> {
    let captured = |source: io::Error| BuildStepError::Captured {
        label: label.to_owned(),
        source,
    };
    let mut uncovered = PgoUncovered::default();
    let mut drop_blank = false;
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line).map_err(captured)? == 0 {
            break;
        }
        let plain = strip_ansi_codes(line.trim_end());
        if let Some((krate, symbol)) = pgo_uncovered_parts(&plain) {
            uncovered.lines.push(plain.into_owned());
            uncovered.symbols.entry(symbol).or_insert(krate);
            // rustc ends each diagnostic with a blank line; the one that
            // belongs to a redirected warning goes with it.
            drop_blank = true;
            continue;
        }
        if drop_blank && plain.is_empty() {
            drop_blank = false;
            continue;
        }
        drop_blank = false;
        forward.write_all(line.as_bytes()).map_err(captured)?;
    }
    Ok(uncovered)
}

/// The function symbols the kernel image defines: the denominator the
/// uncovered warnings are a share of.
///
/// rustc prints no such figure — the warning names only what the profile
/// missed — so the count is the image's own `STT_FUNC` symbols, the same
/// population `helios-bench symbols` exports.
fn kernel_functions(kernel: &Path) -> Result<KernelFunctions, BuildStepError> {
    let image_read = |source: io::Error| BuildStepError::KernelImageRead {
        path: kernel.display().to_string(),
        source,
    };
    let image_symbols = |source: object::Error| BuildStepError::KernelImageSymbols {
        path: kernel.display().to_string(),
        source,
    };
    let bytes = fs::read(kernel).map_err(image_read)?;
    let image = object::File::parse(&*bytes).map_err(image_symbols)?;
    let mut total = 0;
    let mut names = Vec::new();
    for symbol in kernel_image::function_symbols(&image) {
        total += 1;
        names.push(base_name(symbol.map_err(image_symbols)?.name).to_owned());
    }
    Ok(KernelFunctions { total, names })
}

/// A symbol's name as the warning that precedes the link would know it:
/// the `.llvm.<hash>` suffix a duplicated internal function picks up at
/// link time stripped back off.
fn base_name(symbol: &str) -> &str {
    match symbol.rsplit_once(".llvm.") {
        Some((base, suffix))
            if !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            base
        }
        _ => symbol,
    }
}

/// The crate a missing-function warning belongs to and the function it
/// names, when the line is one.
///
/// The codegen-unit prefix (`<crate>.<hash>-cgu.<n>`) is how the warning
/// itself names its crate, so the attribution stays right however the
/// units of a parallel cargo build interleave. A line whose prefix fits
/// no known shape is counted under the prefix rustc gave it.
fn pgo_uncovered_parts(line: &str) -> Option<(String, String)> {
    let (cgu, rest) = line
        .strip_prefix("warning: ")?
        .split_once(PGO_MISSING_FUNCTION)?;
    let (symbol, _) = rest.split_once(' ').unwrap_or((rest, ""));
    let krate = match cgu.rsplit_once("-cgu.") {
        Some((stem, _)) => match stem.rsplit_once('.') {
            Some((krate, hash))
                if !krate.is_empty()
                    && !hash.is_empty()
                    && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
            {
                krate.to_owned()
            }
            _ => cgu.to_owned(),
        },
        None => cgu.to_owned(),
    };
    Some((krate, symbol.to_owned()))
}

/// The file a profile-use kernel's uncovered-function list is written
/// to: `<kernel>.pgo-uncovered.txt`, beside the image it describes.
fn pgo_uncovered_list_path(kernel: &Path) -> PathBuf {
    let name = kernel
        .file_name()
        .expect("kernel_path names a file")
        .to_string_lossy();
    kernel.with_file_name(format!("{name}.pgo-uncovered.txt"))
}

/// The uncovered-function list of a profile-use kernel build, written
/// beside the kernel image it describes. The header's first lines carry
/// the same figures the step log's summary does — the counts the bench
/// report reads off it.
fn write_pgo_uncovered(
    profile: &Path,
    kernel: &Path,
    uncovered: &PgoUncovered,
    coverage: &PgoCoverage,
) -> Result<PathBuf, BuildStepError> {
    let list = pgo_uncovered_list_path(kernel);
    let mut document = format!(
        "# uncovered: {} of {} functions ({:.1}%)\n# warnings emitted: {} in {} crates\n# profile: {}\n",
        coverage.uncovered,
        coverage.functions,
        coverage.percent(),
        uncovered.lines.len(),
        coverage.per_crate.len(),
        profile.display(),
    );
    for (krate, count) in coverage.crates_by_size() {
        document.push_str(&format!("# {krate}: {count}\n"));
    }
    for line in &uncovered.lines {
        document.push_str(line);
        document.push('\n');
    }
    fs::write(&list, document).map_err(|source| BuildStepError::UncoveredList {
        path: list.display().to_string(),
        source,
    })?;
    Ok(list)
}

impl PgoUncovered {
    /// The warnings split against the kernel image's functions: of the
    /// image's `STT_FUNC` symbols, the ones a warning named, per crate of
    /// the codegen unit that warned. A warning for a function the linker
    /// dead-stripped is listed but not counted — it describes no function
    /// the image contains.
    fn coverage(&self, functions: &KernelFunctions) -> PgoCoverage {
        let mut uncovered = 0;
        let mut per_crate: BTreeMap<String, u64> = BTreeMap::new();
        for name in &functions.names {
            if let Some(krate) = self.symbols.get(name) {
                uncovered += 1;
                *per_crate.entry(krate.clone()).or_default() += 1;
            }
        }
        PgoCoverage {
            functions: functions.total,
            uncovered,
            per_crate,
        }
    }
}

impl PgoCoverage {
    /// The per-crate counts, largest first so the summary and the list
    /// header lead with where the coverage is missing most.
    fn crates_by_size(&self) -> Vec<(&str, u64)> {
        let mut crates: Vec<(&str, u64)> = self
            .per_crate
            .iter()
            .map(|(krate, count)| (krate.as_str(), *count))
            .collect();
        crates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        crates
    }

    /// The share of the kernel's functions the profile covered nothing
    /// about.
    fn percent(&self) -> f64 {
        if self.functions == 0 {
            0.0
        } else {
            self.uncovered as f64 / self.functions as f64 * 100.0
        }
    }

    /// The one line the step log gets for a profile-use kernel: the
    /// uncovered count against the kernel's function count, the per-crate
    /// counts it sums over, and where the full list was written.
    fn summary(&self, list: &Path) -> String {
        let crates = self
            .crates_by_size()
            .into_iter()
            .map(|(krate, count)| format!("{krate} {count}"))
            .collect::<Vec<_>>();
        let crates = if crates.is_empty() {
            String::new()
        } else {
            format!(" ({})", crates.join(", "))
        };
        format!(
            "pgo uncovered functions: {} of {} ({:.1}%) in {} crates{crates}; \
             full list: {}",
            self.uncovered,
            self.functions,
            self.percent(),
            self.per_crate.len(),
            list.display()
        )
    }
}

struct VmRuntime {
    transport: Option<VmTransport>,
    _serial_pty_slave: Option<fs::File>,
    /// The QMP socket the inspector created, when it owns one.
    qmp_socket: Option<PathBuf>,
    /// The VNC socket the inspector created for a `screendump` session.
    vnc_socket: Option<PathBuf>,
    /// The raw copy of the guest's debug serial line, when the console
    /// is a socket the chardev can log.
    debug_serial_log: Option<PathBuf>,
    runtime_dir: VmRuntimeDir,
    /// Held for the life of the VM: dropping it takes the sockets with
    /// it, and QEMU is still bound to them until it exits.
    _socket_dir: VmSocketDir,
    qemu_log: PathBuf,
    /// Host monotonic instant captured immediately before spawning QEMU.
    qemu_spawned_at: Instant,
    child: VmChild,
    /// The TPM emulator, when the session asked for a TPM; ended after
    /// QEMU, which holds its control channel.
    swtpm: Option<Swtpm>,
}

/// Keeps a child process from outliving the inspector on hosts without
/// `PR_SET_PDEATHSIG` (such as macOS).
///
/// The inspector holds the write end of a `CLOEXEC` pipe and spawns a tiny
/// `/bin/sh` watcher in its own process group reading from the read end.
/// During orderly teardown, [`Self::disarm`] writes a line after the child is
/// reaped so `read` succeeds and the watcher exits without signalling
/// anything. If the inspector dies by any signal (including `SIGKILL`) in any
/// phase, the kernel closes the write end, `read` sees EOF, and the watcher
/// sends `SIGKILL` to `child_pid`.
#[cfg(any(not(target_os = "linux"), test))]
struct PipeDeathWatcher {
    disarm_tx: Option<io::PipeWriter>,
    watcher: Child,
}

#[cfg(any(not(target_os = "linux"), test))]
impl PipeDeathWatcher {
    fn arm(child_pid: u32) -> io::Result<Self> {
        let (reader, writer) = io::pipe()?;
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("IFS= read -r _ || kill -s KILL \"$1\" 2>/dev/null")
            .arg("_")
            .arg(child_pid.to_string())
            .stdin(Stdio::from(reader))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let watcher = command.spawn()?;
        Ok(Self {
            disarm_tx: Some(writer),
            watcher,
        })
    }

    fn disarm(&mut self) {
        use std::io::Write as _;

        if let Some(mut tx) = self.disarm_tx.take() {
            let _ = tx.write_all(b"ok\n");
            drop(tx);
            let _ = self.watcher.wait();
        }
    }
}

#[cfg(any(not(target_os = "linux"), test))]
impl Drop for PipeDeathWatcher {
    fn drop(&mut self) {
        self.disarm();
    }
}

/// Ensures a spawned helper child (`QEMU`, `swtpm`) cannot outlive the
/// inspector on any supported Unix host.
///
/// On Linux, `PR_SET_PDEATHSIG` in [`keep_off_the_terminal`] handles parent
/// death inside the kernel with no helper process. On macOS (and other
/// non-Linux Unix hosts), a [`PipeDeathWatcher`] kills the child if the
/// inspector dies before disarming it.
pub(super) struct ParentDeathGuard {
    #[cfg(not(target_os = "linux"))]
    watcher: PipeDeathWatcher,
}

impl ParentDeathGuard {
    pub(super) fn arm(child_pid: u32) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let _ = child_pid;
            Ok(Self {})
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self {
                watcher: PipeDeathWatcher::arm(child_pid)?,
            })
        }
    }

    pub(super) fn disarm(&mut self) {
        #[cfg(not(target_os = "linux"))]
        self.watcher.disarm();
    }
}

/// Owns a spawned QEMU process and guarantees it is ended and reaped on every
/// exit path, including early setup errors inside [`VmRuntime::spawn`].
struct VmChild {
    child: Child,
    qmp_socket: Option<PathBuf>,
    parent_death: ParentDeathGuard,
    reaped: bool,
}

impl VmChild {
    fn spawn(
        command: &mut Command,
        program: &Path,
        qmp_socket: Option<PathBuf>,
    ) -> Result<Self, VmRuntimeError> {
        let mut child = command
            .spawn()
            .map_err(|source| VmRuntimeError::SpawnQemu {
                path: program.display().to_string(),
                source,
            })?;
        let parent_death = match ParentDeathGuard::arm(child.id()) {
            Ok(guard) => guard,
            Err(source) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(VmRuntimeError::ArmParentDeathWatcher { source });
            }
        };
        Ok(Self {
            child,
            qmp_socket,
            parent_death,
            reaped: false,
        })
    }

    fn id(&self) -> u32 {
        self.child.id()
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.stdout.take()
    }

    fn take_stdin(&mut self) -> Option<std::process::ChildStdin> {
        self.child.stdin.take()
    }

    fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        if self.reaped {
            return self.child.try_wait();
        }
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.reaped = true;
            self.parent_death.disarm();
        }
        Ok(status)
    }

    fn shutdown(&mut self) {
        self.shutdown_with_timeouts(QMP_QUIT_TIMEOUT, QEMU_GRACEFUL_SHUTDOWN_TIMEOUT);
    }

    fn shutdown_with_timeouts(&mut self, qmp_timeout: Duration, graceful_timeout: Duration) {
        if self.reaped {
            return;
        }
        match self.child.try_wait() {
            Ok(Some(_)) => {
                self.reaped = true;
                self.parent_death.disarm();
                return;
            }
            Err(_) => {
                self.reaped = true;
                self.parent_death.disarm();
                return;
            }
            Ok(None) => {}
        }

        let pid = self.child.id();
        // A QEMU that crashed is still running while the kernel writes its
        // core, and a signal then cuts the dump short; the core is the only
        // account of where it crashed.
        if qemu_is_dumping_core(pid) {
            let _ = self.child.wait();
            self.reaped = true;
            self.parent_death.disarm();
            return;
        }

        let deadline = Instant::now() + graceful_timeout;
        // Ask QEMU to exit cleanly so it finalises WAV recordings, packet
        // dumps, and chardev logs: try QMP `quit` first when the inspector
        // owns a QMP socket, falling back to `SIGTERM` if QMP is absent or
        // does not answer in time.
        let qmp_quit_sent = self.qmp_socket.as_deref().is_some_and(|socket| {
            let qmp_deadline = deadline.min(Instant::now() + qmp_timeout);
            QmpClient::quit_until(socket, qmp_deadline).is_ok()
        });
        if !qmp_quit_sent {
            send_sigterm(pid);
        }

        if self.wait_until_exited(deadline) {
            self.parent_death.disarm();
            return;
        }

        // Re-check before escalating in case QEMU crashed during teardown and
        // the kernel is now writing its core.
        if !qemu_is_dumping_core(pid) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        self.reaped = true;
        self.parent_death.disarm();
    }

    fn wait_until_exited(&mut self, deadline: Instant) -> bool {
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => {
                    self.reaped = true;
                    return true;
                }
                Ok(None) => {
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        return false;
                    };
                    if remaining.is_zero() {
                        return false;
                    }
                    std::thread::sleep(remaining.min(SHUTDOWN_POLL_INTERVAL));
                }
                Err(_) => {
                    self.reaped = true;
                    return true;
                }
            }
        }
    }
}

impl Drop for VmChild {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn send_sigterm(pid: u32) {
    if let Ok(pid) = libc::pid_t::try_from(pid)
        && pid > 0
    {
        // SAFETY: `kill` takes no pointers. `pid` belongs to the unreaped
        // `Child` owned by `VmChild`, so the kernel cannot recycle the PID
        // until `wait` or `try_wait` reaps it.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
}

enum VmTransport {
    SerialSocket(PathBuf),
    SerialIo(crate::serial::SerialIo),
    /// RPC over vsock, with the guest console left on the serial socket.
    ///
    /// The boot markers are printed before any RPC transport exists, so
    /// the serial socket is still what says when the guest is up; the
    /// vsock connection is opened once it has.
    VsockAfterSerial {
        serial_socket: PathBuf,
        guest_cid: u32,
    },
}

enum VmRuntimeDir {
    Temporary(TempDir),
    Persistent(PathBuf),
}

impl VmRuntimeDir {
    fn create(command: &ResolvedVmCommand) -> Result<Self, VmRuntimeError> {
        let create = |path: &Path| {
            fs::create_dir_all(path).map_err(|source| VmRuntimeError::CreateRuntimeDir {
                path: path.display().to_string(),
                source,
            })
        };
        if let Some(path) = &command.runtime_dir {
            create(path)?;
            return Ok(Self::Persistent(path.clone()));
        }
        if command.keep_runtime_dir {
            let path = default_persistent_runtime_dir()?;
            create(&path)?;
            return Ok(Self::Persistent(path));
        }
        tempfile::Builder::new()
            .prefix("helios-inspector-vm.")
            .tempdir()
            .map(Self::Temporary)
            .map_err(|source| VmRuntimeError::CreateTempRuntimeDir { source })
    }

    fn path(&self) -> &Path {
        match self {
            Self::Temporary(tempdir) => tempdir.path(),
            Self::Persistent(path) => path,
        }
    }

    fn is_persistent(&self) -> bool {
        matches!(self, Self::Persistent(_))
    }
}

/// A unix socket path the kernel will not accept.
///
/// The inspector owns the paths it hands QEMU, so it is the inspector
/// that refuses one that cannot fit, naming the path and the limit.
/// QEMU's own refusal comes after the guest image is built and reads as
/// a QEMU argument error rather than as what it is: run 33993027470 lost
/// a whole benchmark lane to `-monitor unix:…/monitor.sock` at 116
/// bytes.
#[derive(Debug, thiserror::Error)]
#[error("unix socket path {} is {length} bytes, and at most {limit} fit", .path.display())]
pub(crate) struct SocketPathTooLong {
    path: PathBuf,
    length: usize,
    limit: usize,
}

fn check_socket_path(path: &Path) -> Result<(), SocketPathTooLong> {
    let length = path.as_os_str().len();
    if length > UNIX_SOCKET_PATH_MAX {
        return Err(SocketPathTooLong {
            path: path.to_path_buf(),
            length,
            limit: UNIX_SOCKET_PATH_MAX,
        });
    }
    Ok(())
}

/// Where the sockets of one VM live.
///
/// Not in the runtime directory. That path belongs to the caller, names
/// the run for a human, and nests as deeply as the caller likes: a
/// benchmark that boots one guest per workload per image pushed it past
/// `sun_path` and QEMU refused the monitor socket with every guest image
/// already built (#173). The sockets go in a short directory of the
/// inspector's own, and the runtime directory carries a `sockets` link
/// to it so that a monitor, a QMP client or a raw serial reader still
/// finds them from the directory a lane retained.
enum VmSocketDir {
    Temporary(TempDir),
    Persistent(PathBuf),
}

impl VmSocketDir {
    /// `$XDG_RUNTIME_DIR` when the session has one, and the system
    /// temporary directory otherwise. Both are short by construction,
    /// and the first is already the place a session's sockets belong.
    fn base() -> PathBuf {
        match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
            Some(path) if path.is_dir() => path,
            _ => std::env::temp_dir(),
        }
    }

    fn create(runtime_dir: &VmRuntimeDir) -> Result<Self, VmRuntimeError> {
        let base = Self::base();
        let dir = tempfile::Builder::new()
            .prefix("helios-")
            .tempdir_in(&base)
            .map_err(|source| VmRuntimeError::CreateSocketDirectory {
                path: base.display().to_string(),
                source,
            })?;
        // The longest name any of the sockets takes, checked once: the
        // three of them are created at different points of the spawn and
        // the run must fail before the first, not between them.
        check_socket_path(&dir.path().join(MONITOR_SOCKET_NAME))?;
        let link = runtime_dir.path().join(SOCKET_DIR_LINK_NAME);
        if fs::symlink_metadata(&link).is_ok() {
            fs::remove_file(&link).map_err(|source| VmRuntimeError::ReplaceSocketLink {
                path: link.display().to_string(),
                source,
            })?;
        }
        symlink(dir.path(), &link).map_err(|source| VmRuntimeError::RecordSocketLink {
            target: dir.path().display().to_string(),
            link: link.display().to_string(),
            source,
        })?;
        if runtime_dir.is_persistent() {
            // A retained runtime directory is retained to be read later,
            // and a link into a directory that removed itself reads as
            // nothing at all.
            return Ok(Self::Persistent(dir.keep()));
        }
        Ok(Self::Temporary(dir))
    }

    fn path(&self) -> &Path {
        match self {
            Self::Temporary(tempdir) => tempdir.path(),
            Self::Persistent(path) => path,
        }
    }
}

impl VmRuntime {
    fn spawn(command: &ResolvedVmCommand) -> Result<Self, VmRuntimeError> {
        let runtime_dir = VmRuntimeDir::create(command)?;
        let socket_dir = VmSocketDir::create(&runtime_dir)?;
        let socket_path = match &command.socket {
            // A path the caller named is the caller's; it is still
            // checked, because the kernel will refuse it either way and
            // the inspector can say so before QEMU is started.
            Some(path) => {
                check_socket_path(path)?;
                path.clone()
            }
            None => socket_dir.path().join(DEBUG_SOCKET_NAME),
        };
        let qemu_log = command
            .qemu_log
            .clone()
            .unwrap_or_else(|| runtime_dir.path().join("qemu.log"));

        let serial_pty = if command.serial_pty {
            Some(crate::serial::open_pty_transport()?)
        } else {
            None
        };
        let mut debug_serial_log = None;
        let use_virtio_console = !command.serial_stdio
            && serial_pty.is_none()
            && command.profile.console == VmConsoleProfile::SerialUnixSocket;

        if !command.serial_stdio && serial_pty.is_none() {
            prepare_socket_path(&socket_path)?;
        }
        let virtio_console_socket = if use_virtio_console {
            let path = socket_dir.path().join(VIRTIO_CONSOLE_SOCKET_NAME);
            check_socket_path(&path)?;
            prepare_socket_path(&path)?;
            Some(path)
        } else {
            None
        };
        if command.resume {
            rotate_resume_log(&qemu_log)?;
            if !command.serial_stdio && serial_pty.is_none() {
                let serial_log = command
                    .debug_serial_log
                    .clone()
                    .unwrap_or_else(|| runtime_dir.path().join(DEBUG_SERIAL_LOG_NAME));
                rotate_resume_log(&serial_log)?;
            }
        }
        prepare_log_path(&qemu_log)?;
        let artifact = prepare_boot_artifact(command, Some(runtime_dir.path()))?;
        let data_disk = prepare_data_disk(command, runtime_dir.path())?;
        let hibernate_disk = prepare_hibernate_disk(command, runtime_dir.path())?;
        let extra_disks = prepare_extra_disks(command, runtime_dir.path())?;
        if matches!(
            command.command,
            Some(ResolvedVmSessionCommand::Hibernate(_))
        ) {
            write_hibernate_manifest(command, runtime_dir.path(), &artifact)?;
        }
        // QEMU connects to the emulator's control socket while it builds
        // the machine, so the emulator is listening first.
        let swtpm = command
            .tpm
            .as_ref()
            .map(|tpm| {
                if let Some(restore) = &command.restore
                    && let Some(src_tpm) = &restore.tpm_state_source
                {
                    let dst_tpm = tpm.state_dir(runtime_dir.path());
                    snapshot::copy_dir_recursive(src_tpm, &dst_tpm).map_err(|source| {
                        VmRuntimeError::CopySnapshotArtifact {
                            kind: "TPM state directory",
                            from: src_tpm.display().to_string(),
                            to: dst_tpm.display().to_string(),
                            source,
                        }
                    })?;
                }
                tpm.start(
                    runtime_dir.path(),
                    &socket_dir.path().join(tpm::SOCKET_NAME),
                )
                .map_err(VmRuntimeError::from)
            })
            .transpose()?;

        let spinner = spinner(&match &command.qemu_net {
            Some(qemu_net) => format!(
                "starting QEMU for {} with {qemu_net}",
                arch_label(command.profile.arch)
            ),
            None => format!("starting QEMU for {}", arch_label(command.profile.arch)),
        });
        let mut qemu = match &command.qemu_net {
            Some(qemu_net) => qemu_net.command(&command.qemu_bin),
            None => Command::new(&command.qemu_bin),
        };
        qemu.arg("-display").arg(
            command
                .display
                .token(command.renderer.as_ref().map(|renderer| renderer.kind)),
        );
        if let Some(monitor) = monitor_endpoint(command, socket_dir.path())? {
            qemu.arg("-monitor").arg(monitor);
        } else {
            qemu.arg("-monitor").arg("none");
        }
        let qmp_socket = qmp_socket_path(command, socket_dir.path())?;
        if let Some(qmp) = qmp_endpoint(command, socket_dir.path())? {
            qemu.arg("-qmp").arg(qmp);
        }
        let vnc_socket = vnc_socket_path(command, socket_dir.path())?;
        if let Some(vnc) = &vnc_socket {
            qemu.arg("-vnc").arg(vnc_endpoint(vnc));
        }
        qemu.arg("-machine")
            .arg(machine_options(command).to_string());
        if let Some(accel) = &command.accel {
            qemu.arg("-accel").arg(accel);
        }
        qemu.arg("-m").arg(&command.memory);
        configure_cpus_and_memory(&mut qemu, command);
        if command.serial_stdio {
            qemu.arg("-serial").arg("stdio");
        } else if let Some(serial_pty) = &serial_pty {
            qemu.arg("-serial").arg(&serial_pty.slave_path);
        } else if command.profile.console == VmConsoleProfile::SerialUnixSocket {
            // The debug serial is a named chardev rather than the
            // `-serial unix:` shorthand so the host side can keep a raw
            // copy of the line: `logfile=` records every byte the
            // chardev accepts, before anything on the host frames it.
            // That is what tells a byte QEMU's 16550 model discarded
            // into a socket it could not write apart from one the
            // inspector's reader lost, and both are otherwise invisible
            // — the guest sees a successful transmit either way.
            let log = command
                .debug_serial_log
                .clone()
                .unwrap_or_else(|| runtime_dir.path().join(DEBUG_SERIAL_LOG_NAME));
            prepare_log_path(&log)?;
            // Truncate once up front and let both chardevs open `log` with
            // `logappend=on` (`O_APPEND`), so writes from UART (early boot,
            // markers, panics) and `virtio-console` (runtime diagnostics)
            // share one `debug-serial.log` without clobbering each other's
            // file offset.
            fs::File::create(&log).map_err(|source| VmRuntimeError::QemuLog {
                step: "create",
                path: log.display().to_string(),
                source,
            })?;
            let log_opt = qemu_option_path(&log)?;
            if let Some(console_socket) = &virtio_console_socket {
                // Create the `wait=off` chardev BEFORE `helios-debug-serial`
                // (`wait=on`), because QEMU blocks option parsing in
                // `accept()` on `wait=on` before creating later chardevs.
                let mut console_chardev = QemuOptions::new("socket");
                console_chardev
                    .set("id", VIRTIO_CONSOLE_CHARDEV)
                    .set("path", qemu_option_path(console_socket)?)
                    .set("server", "on")
                    .set("wait", "off")
                    .set("logfile", log_opt)
                    .set("logappend", "on");
                qemu.arg("-chardev").arg(console_chardev.to_string());
            }
            let mut chardev = QemuOptions::new("socket");
            chardev
                .set("id", DEBUG_SERIAL_CHARDEV)
                .set("path", qemu_option_path(&socket_path)?)
                .set("server", "on")
                .set("wait", "on")
                .set("logfile", log_opt)
                .set("logappend", "on");
            qemu.arg("-chardev").arg(chardev.to_string());
            debug_serial_log = Some(log);
            qemu.arg("-serial")
                .arg(format!("chardev:{DEBUG_SERIAL_CHARDEV}"));
        }
        if let Some(gdb) = &command.gdb {
            qemu.arg("-gdb").arg(gdb);
            if command.gdb_wait && command.restore.is_none() {
                qemu.arg("-S");
            }
        }
        if command.restore.is_some() {
            qemu.arg("-incoming").arg("defer");
        }
        if !command.qemu_trace.is_empty() {
            let trace_log = command
                .qemu_trace_log
                .clone()
                .unwrap_or_else(|| runtime_dir.path().join("qemu-trace.log"));
            prepare_log_path(&trace_log)?;
            qemu.arg("-d").arg(command.qemu_trace.join(","));
            qemu.arg("-D").arg(trace_log);
        }
        if let Some(cpu) = &command.cpu {
            qemu.arg("-cpu").arg(cpu);
        }
        qemu.args(&command.qemu_arg);
        keep_off_the_terminal(&mut qemu);
        if command.serial_stdio {
            qemu.stdin(Stdio::piped());
            qemu.stdout(Stdio::piped());
        } else {
            qemu.stdin(Stdio::null());
            qemu.stdout(Stdio::from(fs::File::create(&qemu_log).map_err(
                |source| VmRuntimeError::QemuLog {
                    step: "create",
                    path: qemu_log.display().to_string(),
                    source,
                },
            )?));
        }
        qemu.stderr(Stdio::from(
            fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&qemu_log)
                .map_err(|source| VmRuntimeError::QemuLog {
                    step: "open",
                    path: format!("{} for append", qemu_log.display()),
                    source,
                })?,
        ));
        if matches!(command.profile.arch, VmArch::Aarch64 | VmArch::Riscv64) {
            qemu.arg("-global").arg("virtio-mmio.force-legacy=false");
        }
        configure_firmware(&mut qemu, command, runtime_dir.path())?;
        configure_machine_devices_with_disks(
            &mut qemu,
            command,
            &artifact,
            &data_disk,
            hibernate_disk.as_deref(),
            &extra_disks,
        );
        if let (Some(tpm), Some(swtpm)) = (&command.tpm, &swtpm) {
            tpm.apply(&mut qemu, qemu_option_path(swtpm.socket())?);
        }

        let qemu_spawned_at = Instant::now();
        let mut child = VmChild::spawn(&mut qemu, &command.qemu_bin, qmp_socket.clone())?;
        let mut serial_pty_slave = None;
        let transport = if command.serial_stdio {
            let stdout = child
                .take_stdout()
                .ok_or(VmRuntimeError::ChildPipeMissing { pipe: "stdout" })?;
            let stdin = child
                .take_stdin()
                .ok_or(VmRuntimeError::ChildPipeMissing { pipe: "stdin" })?;
            VmTransport::SerialIo(crate::serial::open_child_stdio(stdout, stdin)?)
        } else if let Some(serial_pty) = serial_pty {
            serial_pty_slave = Some(serial_pty.slave);
            VmTransport::SerialIo(serial_pty.io)
        } else {
            wait_for_socket(&socket_path, &qemu_log, &mut child)?;
            if let Some(console_socket) = &virtio_console_socket {
                wait_for_socket(console_socket, &qemu_log, &mut child)?;
                let console_path = qemu_option_path(console_socket)?;
                let io = crate::runtime::block_on(crate::serial::open(console_path, command.baud))?;
                let (read, _write) = io.into_split();
                crate::ready::echo_serial_console(read);
            }
            match command.rpc_transport {
                VmRpcTransport::Serial => VmTransport::SerialSocket(socket_path),
                VmRpcTransport::Vsock => VmTransport::VsockAfterSerial {
                    serial_socket: socket_path,
                    guest_cid: command.vsock_cid,
                },
            }
        };
        spinner.finish_with_message(format!(
            "{} runtime={} log={}",
            style("ready").green(),
            runtime_dir.path().display(),
            qemu_log.display(),
        ));
        Ok(Self {
            transport: Some(transport),
            _serial_pty_slave: serial_pty_slave,
            qmp_socket,
            vnc_socket,
            debug_serial_log,
            qemu_log,
            qemu_spawned_at,
            runtime_dir,
            _socket_dir: socket_dir,
            child,
            swtpm,
        })
    }

    #[cfg(test)]
    fn socket_path(&self) -> &Path {
        match self
            .transport
            .as_ref()
            .expect("VM transport was already taken")
        {
            VmTransport::SerialSocket(socket_path) => socket_path,
            VmTransport::VsockAfterSerial { serial_socket, .. } => serial_socket,
            VmTransport::SerialIo(_) => {
                panic!("QEMU stdio serial transport does not have a socket path")
            }
        }
    }

    fn take_transport(&mut self) -> Result<VmTransport, VmRuntimeError> {
        self.transport
            .take()
            .ok_or(VmRuntimeError::TransportAlreadyTaken)
    }

    fn runtime_dir_path(&self) -> &Path {
        self.runtime_dir.path()
    }

    /// What QEMU has to say about a session that failed.
    ///
    /// QEMU writes its own diagnostics to the runtime directory's log,
    /// and they are the only account of two failures the RPC path
    /// cannot see: a machine QEMU refused to build, and a device whose
    /// host backend never started — a `vhost` backend that gave up
    /// leaves the device in place, answering configuration reads and
    /// carrying no traffic at all. The exit status joins the report when
    /// QEMU is already gone.
    fn qemu_report(&mut self) -> String {
        let log = fs::read(&self.qemu_log).unwrap_or_default();
        let start = log.len().saturating_sub(QEMU_REPORT_TAIL_BYTES);
        let tail = String::from_utf8_lossy(&log[start..]);
        let epitaph = match self.child.try_wait().ok().flatten() {
            Some(status) => format!("QEMU exited with {status}"),
            None => "QEMU was still running".to_owned(),
        };
        format!(
            "{epitaph}; {} says:\n{}",
            self.qemu_log.display(),
            tail.trim()
        )
    }

    fn wait_for_clean_exit(
        &mut self,
        timeout: Duration,
        detail: &str,
    ) -> Result<(), VmSessionError> {
        let deadline = Instant::now() + timeout;
        loop {
            match self
                .child
                .try_wait()
                .map_err(|source| VmSessionError::HibernatePollExit { source })?
            {
                Some(status) => {
                    if !status.success() {
                        return Err(VmSessionError::HibernatePowerOffFailed {
                            status,
                            detail: detail.to_owned(),
                        });
                    }
                    if let Some(log_path) = &self.debug_serial_log
                        && let Ok(bytes) = fs::read(log_path)
                    {
                        let text = String::from_utf8_lossy(&bytes);
                        if text.contains("panicked at") || text.contains("Kernel panic") {
                            return Err(VmSessionError::HibernateGuestPanicked);
                        }
                    }
                    return Ok(());
                }
                None if Instant::now() < deadline => {
                    std::thread::sleep(SOCKET_POLL_INTERVAL);
                }
                None => {
                    return Err(VmSessionError::HibernatePowerOffTimedOut {
                        seconds: timeout.as_secs(),
                        detail: detail.to_owned(),
                    });
                }
            }
        }
    }

    fn shutdown(&mut self) {
        self.child.shutdown();
        if let Some(swtpm) = &mut self.swtpm {
            swtpm.shutdown();
        }
    }
}

/// Whether Linux is writing a core for `pid`, from the `CoreDumping` field
/// of `/proc/<pid>/status` (proc(5)). A host without that file has no
/// dump in progress to protect.
fn qemu_is_dumping_core(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|status| {
        status
            .lines()
            .any(|line| line.strip_prefix("CoreDumping:").map(str::trim) == Some("1"))
    })
}

fn default_persistent_runtime_dir() -> Result<PathBuf, VmRuntimeError> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|source| VmRuntimeError::SystemTimeBeforeEpoch { source })?
        .as_millis();
    Ok(repo_root()?
        .join("target")
        .join("inspector-vm")
        .join(format!("run-{}-{timestamp}", std::process::id())))
}

fn monitor_endpoint(
    command: &ResolvedVmCommand,
    socket_dir: &Path,
) -> Result<Option<String>, SocketPathTooLong> {
    match &command.monitor {
        Some(monitor) => Ok(Some(monitor.clone())),
        None if command.keep_runtime_dir => {
            Ok(Some(unix_endpoint(socket_dir, MONITOR_SOCKET_NAME)?))
        }
        None => Ok(None),
    }
}

fn qmp_endpoint(
    command: &ResolvedVmCommand,
    socket_dir: &Path,
) -> Result<Option<String>, SocketPathTooLong> {
    match &command.qmp {
        Some(qmp) => Ok(Some(qmp.clone())),
        None if command.keep_runtime_dir || command.needs_qmp => {
            Ok(Some(unix_endpoint(socket_dir, QMP_SOCKET_NAME)?))
        }
        None => Ok(None),
    }
}

/// The QMP socket the inspector can talk to, when there is one it owns
/// the path of.
///
/// A hand-written `--qmp` endpoint is passed to QEMU verbatim and may
/// name a TCP port or a socket QEMU connects out to, so only the
/// `unix:<path>` form the inspector understands is offered back to the
/// commands that drive QMP themselves.
fn qmp_socket_path(
    command: &ResolvedVmCommand,
    socket_dir: &Path,
) -> Result<Option<PathBuf>, SocketPathTooLong> {
    Ok(qmp_endpoint(command, socket_dir)?.and_then(|endpoint| unix_socket_of(&endpoint)))
}

/// The VNC socket a `screendump` session reads its frames from.
///
/// It is the inspector's own: no flag names it, because the capture is
/// the only thing that connects to it.
fn vnc_socket_path(
    command: &ResolvedVmCommand,
    socket_dir: &Path,
) -> Result<Option<PathBuf>, SocketPathTooLong> {
    if !matches!(
        command.command,
        Some(ResolvedVmSessionCommand::Screendump(_))
    ) {
        return Ok(None);
    }
    let path = socket_dir.join(VNC_SOCKET_NAME);
    check_socket_path(&path)?;
    Ok(Some(path))
}

/// QEMU's `-vnc` display specification for a unix socket.
fn vnc_endpoint(socket: &Path) -> String {
    format!(
        "unix:{}",
        qemu::escape_option_value(&socket.display().to_string())
    )
}

/// The socket path of a QEMU `unix:<path>[,option…]` endpoint, or `None`
/// for any other form.
fn unix_socket_of(endpoint: &str) -> Option<PathBuf> {
    let rest = endpoint.strip_prefix("unix:")?;
    let mut path = String::with_capacity(rest.len());
    let mut chars = rest.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == ',' {
            if chars.peek() == Some(&',') {
                chars.next();
                path.push(',');
            } else {
                break;
            }
        } else {
            path.push(ch);
        }
    }
    Some(PathBuf::from(path))
}

fn unix_endpoint(socket_dir: &Path, name: &str) -> Result<String, SocketPathTooLong> {
    let path = socket_dir.join(name);
    check_socket_path(&path)?;
    Ok(format!(
        "unix:{},server=on,wait=off",
        qemu::escape_option_value(&path.display().to_string())
    ))
}

impl Drop for VmRuntime {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn prepare_socket_path(socket_path: &Path) -> Result<(), VmRuntimeError> {
    if let Some(parent) = socket_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|source| VmRuntimeError::CreateSocketDir {
            path: parent.display().to_string(),
            source,
        })?;
    }
    if !socket_path.exists() {
        return Ok(());
    }

    let metadata =
        fs::symlink_metadata(socket_path).map_err(|source| VmRuntimeError::InspectSocketPath {
            path: socket_path.display().to_string(),
            source,
        })?;
    if !metadata.file_type().is_socket() {
        return Err(VmRuntimeError::SocketPathNotASocket {
            path: socket_path.display().to_string(),
        });
    }
    fs::remove_file(socket_path).map_err(|source| VmRuntimeError::RemoveStaleSocket {
        path: socket_path.display().to_string(),
        source,
    })?;
    Ok(())
}

fn prepare_log_path(log_path: &Path) -> Result<(), VmRuntimeError> {
    if let Some(parent) = log_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|source| VmRuntimeError::CreateLogDir {
            path: parent.display().to_string(),
            source,
        })?;
    }
    Ok(())
}

/// Validates that a path is UTF-8 before passing it to [`QemuOptions`], which
/// handles QEMU's comma escaping.
fn qemu_option_path(path: &Path) -> Result<&str, VmRuntimeError> {
    path.to_str()
        .ok_or_else(|| VmRuntimeError::OptionPathNotUtf8 {
            path: path.display().to_string(),
        })
}

/// Puts a host process the VM depends on (QEMU, `swtpm`) where only the
/// inspector ends it.
///
/// It sits in its own process group, so a signal aimed at the
/// inspector's group (a terminal's SIGINT, a driver's timeout kill)
/// never reaches it and the shutdown in `VmRuntime::drop` is the one
/// path that ends it. An inspector that dies by a signal runs no `Drop`,
/// so on Linux the kernel ends the child with the thread that spawned it
/// instead (`PR_SET_PDEATHSIG`, with a `getppid` check closing the window
/// between `fork` and `prctl`); `VmRuntime::spawn` runs on the main thread,
/// which lives as long as the process. On hosts without `PR_SET_PDEATHSIG`
/// (macOS), [`ParentDeathGuard`] enforces the same invariant through a
/// pipe-backed watcher. Bench run 34443906698 left nineteen guests running
/// before parent-death tracking was added.
fn keep_off_the_terminal(child: &mut Command) {
    child.process_group(0);
    #[cfg(target_os = "linux")]
    {
        let parent_pid = libc::pid_t::try_from(std::process::id()).expect("pid fits in pid_t");
        let set_pdeathsig = move || {
            // SAFETY: `PR_SET_PDEATHSIG` takes a scalar signal (`SIGKILL`) and
            // no pointers, and `prctl` updates only the calling child task's
            // parent-death signal without allocating or locking.
            if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `getppid` is async-signal-safe and takes no pointers.
            // If the parent already died between `fork` and `prctl`,
            // `PR_SET_PDEATHSIG` will not fire, so exit immediately.
            if unsafe { libc::getppid() } != parent_pid {
                // SAFETY: `_exit` is async-signal-safe, takes no pointers, and
                // terminates only this freshly forked child before `exec`.
                unsafe { libc::_exit(1) };
            }
            Ok(())
        };
        // SAFETY: the closure runs in the child between fork and exec; it
        // calls only `prctl`, `getppid`, `_exit`, and `last_os_error` (reading
        // thread-local `errno`) and allocates nothing, takes no lock, and
        // touches no memory the parent shares.
        unsafe {
            child.pre_exec(set_pdeathsig);
        }
    }
}

/// How the wait for a child's listening socket ended.
enum SocketWait {
    Ready,
    Exited,
    TimedOut,
}

/// Waits up to [`DEFAULT_SOCKET_WAIT`] for a child process to create
/// `socket_path`, and notices when it exits first.
fn poll_for_socket(
    socket_path: &Path,
    try_wait: impl FnMut() -> io::Result<Option<std::process::ExitStatus>>,
) -> io::Result<SocketWait> {
    poll_for_socket_with_timeout(socket_path, DEFAULT_SOCKET_WAIT, try_wait)
}

fn poll_for_socket_with_timeout(
    socket_path: &Path,
    timeout: Duration,
    mut try_wait: impl FnMut() -> io::Result<Option<std::process::ExitStatus>>,
) -> io::Result<SocketWait> {
    let started = Instant::now();
    while started.elapsed() < timeout {
        if socket_path.exists() {
            return Ok(SocketWait::Ready);
        }
        if try_wait()?.is_some() {
            return Ok(SocketWait::Exited);
        }
        std::thread::sleep(SOCKET_POLL_INTERVAL);
    }
    Ok(SocketWait::TimedOut)
}

fn wait_for_socket(
    socket_path: &Path,
    qemu_log: &Path,
    child: &mut VmChild,
) -> Result<(), VmRuntimeError> {
    wait_for_socket_with_timeout(socket_path, qemu_log, child, DEFAULT_SOCKET_WAIT)
}

fn wait_for_socket_with_timeout(
    socket_path: &Path,
    qemu_log: &Path,
    child: &mut VmChild,
    timeout: Duration,
) -> Result<(), VmRuntimeError> {
    match poll_for_socket_with_timeout(socket_path, timeout, || child.try_wait())
        .map_err(|source| VmRuntimeError::PollQemu { source })?
    {
        SocketWait::Ready => Ok(()),
        SocketWait::Exited => {
            let log =
                fs::read_to_string(qemu_log).map_err(|source| VmRuntimeError::ReadQemuLog {
                    path: qemu_log.display().to_string(),
                    source,
                })?;
            Err(VmRuntimeError::QemuExitedBeforeSocket {
                socket: socket_path.display().to_string(),
                log,
            })
        }
        SocketWait::TimedOut => Err(VmRuntimeError::SocketTimedOut {
            socket: socket_path.display().to_string(),
        }),
    }
}

fn spinner(label: &str) -> ProgressBar {
    let bar = ProgressBar::new_spinner();
    bar.set_style(
        ProgressStyle::with_template("{spinner} {msg}")
            .expect("progress style template must stay valid"),
    );
    bar.enable_steady_tick(Duration::from_millis(80));
    bar.set_message(label.to_owned());
    bar
}

/// The checkout this inspector run operates on.
///
/// Resolved from the current directory (or `HELIOS_WORKSPACE_ROOT`) every
/// time, never from the manifest directory the binary was compiled in: an
/// inspector reused from another worktree would otherwise build and boot that
/// worktree's kernel.
fn repo_root() -> Result<PathBuf, WorkspaceRootError> {
    Ok(WorkspaceRoot::resolve(None)?.path().to_path_buf())
}

/// Creates the scratch disk image this VM's guest kernel will own, or reuses
/// the existing image in place when resuming a hibernated VM.
///
/// It lives in the runtime directory, so every VM gets a disk of its own
/// and a retained runtime directory keeps whatever the guest wrote.
fn prepare_data_disk(
    command: &ResolvedVmCommand,
    runtime_dir: &Path,
) -> Result<PathBuf, VmRuntimeError> {
    let image = runtime_dir.join("data.img");
    if let Some(restore) = &command.restore {
        fs::copy(&restore.data_disk_source, &image).map_err(|source| {
            VmRuntimeError::CopySnapshotArtifact {
                kind: "data disk",
                from: restore.data_disk_source.display().to_string(),
                to: image.display().to_string(),
                source,
            }
        })?;
        return Ok(image);
    }
    if command.resume {
        if !image.is_file() {
            return Err(VmRuntimeError::MissingResumeDisk {
                path: image.display().to_string(),
            });
        }
        return Ok(image);
    }
    let file = fs::File::create(&image).map_err(|source| VmRuntimeError::CreateDataDisk {
        path: image.display().to_string(),
        source,
    })?;
    file.set_len(command.data_disk_bytes)
        .map_err(|source| VmRuntimeError::SizeDataDisk {
            path: image.display().to_string(),
            source,
        })?;
    Ok(image)
}

/// Copies any writable `--disk` snapshots into this restore's own runtime
/// directory so repeated `--restore` sessions stay isolated from one another.
fn prepare_extra_disks(
    command: &ResolvedVmCommand,
    runtime_dir: &Path,
) -> Result<Vec<VmDiskSpec>, VmRuntimeError> {
    let mut disks = command.disks.clone();
    if let Some(restore) = &command.restore {
        for (index, source_path) in &restore.writable_disk_sources {
            if let Some(disk) = disks.get_mut(*index) {
                let isolated = runtime_dir.join(format!("disk{index}.img"));
                fs::copy(source_path, &isolated).map_err(|source| {
                    VmRuntimeError::CopySnapshotArtifact {
                        kind: "extra disk",
                        from: source_path.display().to_string(),
                        to: isolated.display().to_string(),
                        source,
                    }
                })?;
                disk.image = isolated;
            }
        }
    }
    Ok(disks)
}

/// Creates the dedicated hibernate disk image (`hibernate.img`, serial
/// `helios-hibernate`) when `--hibernate-disk-size` is configured, or reuses
/// the existing image in place on `--resume`.
fn prepare_hibernate_disk(
    command: &ResolvedVmCommand,
    runtime_dir: &Path,
) -> Result<Option<PathBuf>, VmRuntimeError> {
    let Some(bytes) = command.hibernate_disk_bytes else {
        return Ok(None);
    };
    let image = runtime_dir.join(HIBERNATE_DISK_FILE);
    if let Some(restore) = &command.restore
        && let Some(src) = &restore.hibernate_disk_source
    {
        fs::copy(src, &image).map_err(|source| VmRuntimeError::CopySnapshotArtifact {
            kind: "hibernate disk",
            from: src.display().to_string(),
            to: image.display().to_string(),
            source,
        })?;
        return Ok(Some(image));
    }
    if command.resume {
        if !image.is_file() {
            return Err(VmRuntimeError::MissingResumeDisk {
                path: image.display().to_string(),
            });
        }
        return Ok(Some(image));
    }
    let file = fs::File::create(&image).map_err(|source| VmRuntimeError::CreateHibernateDisk {
        path: image.display().to_string(),
        source,
    })?;
    file.set_len(bytes)
        .map_err(|source| VmRuntimeError::SizeHibernateDisk {
            path: image.display().to_string(),
            source,
        })?;
    Ok(Some(image))
}

fn rotate_resume_log(path: &Path) -> Result<(), VmRuntimeError> {
    if !path.is_file() {
        return Ok(());
    }
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "boot.log".to_owned());
    let rotated_name = match file_name.rsplit_once('.') {
        Some((stem, ext)) => format!("{stem}.pre-resume.{ext}"),
        None => format!("{file_name}.pre-resume"),
    };
    let destination = path.with_file_name(rotated_name);
    fs::rename(path, &destination).map_err(|source| VmRuntimeError::RotateResumeLog {
        from: path.display().to_string(),
        to: destination.display().to_string(),
        source,
    })
}

fn pflash_drive(path: &Path, readonly: bool) -> QemuOptions {
    let mut drive = QemuOptions::keyed();
    drive.set("if", "pflash").set("format", "raw");
    if readonly {
        drive.set("readonly", "on");
    }
    drive.set("file", path.display());
    drive
}

fn configure_firmware(
    qemu: &mut Command,
    command: &ResolvedVmCommand,
    runtime_dir: &Path,
) -> Result<(), VmRuntimeError> {
    if let Some(bios) = &command.bios {
        qemu.arg("-bios").arg(bios);
        return Ok(());
    }
    if command.profile.boot_artifact == VmBootArtifactKind::LimineUefiDiskImage {
        let code = discover_qemu_edk2_code(command.profile.arch, &command.qemu_bin)?;
        let vars = runtime_dir.join(format!("edk2-{}-vars.fd", arch_label(command.profile.arch)));
        if let Some(restore) = &command.restore
            && let Some(src_vars) = &restore.edk2_vars_source
        {
            fs::copy(src_vars, &vars).map_err(|source| VmRuntimeError::CopySnapshotArtifact {
                kind: "firmware variable store",
                from: src_vars.display().to_string(),
                to: vars.display().to_string(),
                source,
            })?;
        } else if !(command.resume && vars.is_file()) {
            let vars_template = discover_qemu_edk2_vars(command.profile.arch, &code)?;
            fs::copy(&vars_template, &vars).map_err(|source| VmRuntimeError::Edk2VarsCopy {
                vars: vars.display().to_string(),
                template: vars_template.display().to_string(),
                source,
            })?;
        }
        qemu.arg("-drive")
            .arg(pflash_drive(&code, true).to_string());
        qemu.arg("-drive")
            .arg(pflash_drive(&vars, false).to_string());
    }
    Ok(())
}

fn discover_qemu_edk2_code(arch: VmArch, qemu_bin: &Path) -> Result<PathBuf, VmRuntimeError> {
    let env_var = match arch {
        VmArch::Aarch64 => "HELIOS_EDK2_AARCH64_CODE",
        VmArch::Riscv64 => "HELIOS_EDK2_RISCV64_CODE",
        VmArch::X86_64 => "HELIOS_EDK2_X86_64_CODE",
    };
    if let Some(path) = std::env::var_os(env_var).map(PathBuf::from) {
        if path.is_file() {
            return Ok(path);
        }
        return Err(VmRuntimeError::Edk2EnvNotAFile {
            env_var,
            path: path.display().to_string(),
        });
    }
    let qemu_bin = if qemu_bin.components().count() == 1 {
        find_executable_in_path(qemu_bin.to_str().unwrap_or("")).unwrap_or_else(|| qemu_bin.into())
    } else {
        qemu_bin.into()
    };
    let mut candidates = Vec::new();
    if arch == VmArch::Riscv64 {
        // Prefer Helios's TPM2-enabled RISC-V EDK2 build when installed (as
        // baked into the CI image) over distro builds that omit TCG2.
        candidates.push(PathBuf::from(
            "/usr/share/helios-edk2-riscv64/RISCV_VIRT_CODE.fd",
        ));
    }
    if let Some(prefix) = qemu_bin.parent().and_then(Path::parent) {
        candidates.push(prefix.join("share/qemu").join(edk2_code_filename(arch)));
    }
    candidates.extend([
        PathBuf::from("/opt/homebrew/share/qemu").join(edk2_code_filename(arch)),
        PathBuf::from("/usr/local/share/qemu").join(edk2_code_filename(arch)),
        PathBuf::from("/usr/share/qemu").join(edk2_code_filename(arch)),
    ]);
    // Debian/Ubuntu package EDK2 as OVMF/AAVMF/qemu-efi-riscv64 under their own names.
    match arch {
        VmArch::X86_64 => candidates.extend([
            PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd"),
            PathBuf::from("/usr/share/OVMF/OVMF_CODE.fd"),
        ]),
        VmArch::Aarch64 => candidates.extend([PathBuf::from("/usr/share/AAVMF/AAVMF_CODE.fd")]),
        VmArch::Riscv64 => candidates.extend([PathBuf::from(
            "/usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd",
        )]),
    }
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or(VmRuntimeError::Edk2CodeMissing {
            arch: arch_label(arch),
            env_var,
        })
}

fn edk2_code_filename(arch: VmArch) -> &'static str {
    match arch {
        VmArch::Aarch64 => "edk2-aarch64-code.fd",
        VmArch::Riscv64 => "edk2-riscv-code.fd",
        VmArch::X86_64 => "edk2-x86_64-code.fd",
    }
}

fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|path| path.join(name))
        .find(|candidate| candidate.is_file())
}

fn discover_qemu_edk2_vars(arch: VmArch, code: &Path) -> Result<PathBuf, VmRuntimeError> {
    for vars in edk2_vars_filenames(arch).map(|name| code.with_file_name(name)) {
        if vars.is_file() {
            return Ok(vars);
        }
    }
    Err(VmRuntimeError::Edk2VarsMissing {
        arch: arch_label(arch),
        code: code.display().to_string(),
    })
}

fn edk2_vars_filenames(arch: VmArch) -> impl Iterator<Item = &'static str> {
    // The OVMF/AAVMF/RISCV_VIRT names cover Debian/Ubuntu and custom EDK2
    // builds, whose variable stores sit next to the code image under their own
    // names.
    let names: &'static [&'static str] = match arch {
        VmArch::Aarch64 => &["edk2-aarch64-vars.fd", "edk2-arm-vars.fd", "AAVMF_VARS.fd"],
        VmArch::Riscv64 => &[
            "edk2-riscv-vars.fd",
            "edk2-riscv64-vars.fd",
            "RISCV_VIRT_VARS.fd",
        ],
        VmArch::X86_64 => &[
            "edk2-x86_64-vars.fd",
            "edk2-i386-vars.fd",
            "OVMF_VARS_4M.fd",
            "OVMF_VARS.fd",
        ],
    };
    names.iter().copied()
}

/// Attaches the image the guest firmware boots from.
///
/// The guest kernel must never write to it, which is why it carries no
/// scratch-disk serial: a kernel that cannot name a disk leaves it alone.
fn configure_boot_disk(
    qemu: &mut Command,
    boot_disk: VmBootDiskProfile,
    boot_artifact: &Path,
    queues: VirtioDeviceProfile,
) {
    let mut drive = QemuOptions::keyed();
    drive.set("if", "none");
    drive.set("format", "raw");
    drive.set("file", boot_artifact.display());
    drive.set("id", "bootdisk");
    qemu.arg("-drive").arg(drive.to_string());
    let mut device = QemuOptions::new(match boot_disk {
        VmBootDiskProfile::VirtioPci => "virtio-blk-pci",
    });
    device.set("drive", "bootdisk");
    device.set("bootindex", 0);
    queues.apply_pci(&mut device);
    qemu.arg("-device").arg(device.to_string());
}

/// Attaches the scratch disk the guest kernel owns.
///
/// The serial is the contract: the guest identifies its disk by name, so
/// the same bus can carry a boot image the kernel must not touch.
fn configure_data_disk(
    qemu: &mut Command,
    data_disk: VmDataDiskProfile,
    image: &Path,
    queues: VirtioDeviceProfile,
) {
    let mut drive = QemuOptions::keyed();
    drive.set("if", "none");
    drive.set("format", "raw");
    drive.set("file", image.display());
    drive.set("id", "data");
    qemu.arg("-drive").arg(drive.to_string());
    let mut device = QemuOptions::new(match data_disk {
        VmDataDiskProfile::VirtioMmio => "virtio-blk-device",
        VmDataDiskProfile::VirtioPci => "virtio-blk-pci",
    });
    device.set("drive", "data");
    device.set("serial", DATA_DISK_SERIAL);
    apply_transport(
        data_disk == VmDataDiskProfile::VirtioPci,
        queues,
        &mut device,
    );
    qemu.arg("-device").arg(device.to_string());
}

/// Attaches the dedicated hibernate disk (`serial=helios-hibernate`) on the
/// profile's block transport.
fn configure_hibernate_disk(
    qemu: &mut Command,
    data_disk: VmDataDiskProfile,
    image: &Path,
    queues: VirtioDeviceProfile,
) {
    let mut drive = QemuOptions::keyed();
    drive.set("if", "none");
    drive.set("format", "raw");
    drive.set("file", image.display());
    drive.set("id", "hibernate");
    qemu.arg("-drive").arg(drive.to_string());
    let mut device = QemuOptions::new(match data_disk {
        VmDataDiskProfile::VirtioMmio => "virtio-blk-device",
        VmDataDiskProfile::VirtioPci => "virtio-blk-pci",
    });
    device.set("drive", "hibernate");
    device.set("serial", HIBERNATE_DISK_SERIAL);
    apply_transport(
        data_disk == VmDataDiskProfile::VirtioPci,
        queues,
        &mut device,
    );
    qemu.arg("-device").arg(device.to_string());
}

/// The `--disk` images to attach: the config file's, then the command
/// line's, each image opened by its canonical path so a relative path
/// means the same disk whatever directory QEMU runs in.
fn resolve_disks(
    file: Vec<String>,
    command: Vec<VmDiskSpec>,
    reserve_hibernate_serial: bool,
) -> Result<Vec<VmDiskSpec>, VmConfigError> {
    let mut disks = file
        .iter()
        .map(|spec| spec.parse::<VmDiskSpec>())
        .collect::<Result<Vec<_>, _>>()?;
    disks.extend(command);
    let reserved: &[&str] = if reserve_hibernate_serial {
        &[DATA_DISK_SERIAL, HIBERNATE_DISK_SERIAL]
    } else {
        &[DATA_DISK_SERIAL]
    };
    validate_disks(&disks, reserved)?;
    for disk in &mut disks {
        disk.image = fs::canonicalize(&disk.image).map_err(|source| VmConfigError::DiskImage {
            path: disk.image.display().to_string(),
            source,
        })?;
    }
    Ok(disks)
}

/// Attaches every `--disk` image on the scratch disk's transport, each
/// with the serial the guest names it by.
fn configure_disks(
    qemu: &mut Command,
    transport: VmDataDiskProfile,
    disks: &[VmDiskSpec],
    queues: VirtioDeviceProfile,
) {
    for (index, disk) in disks.iter().enumerate() {
        let id = format!("disk{index}");
        qemu.arg("-drive").arg(disk.drive(&id).to_string());
        let mut device = QemuOptions::new(match transport {
            VmDataDiskProfile::VirtioMmio => "virtio-blk-device",
            VmDataDiskProfile::VirtioPci => "virtio-blk-pci",
        });
        device.set("drive", &id);
        device.set("serial", &disk.serial);
        apply_transport(
            transport == VmDataDiskProfile::VirtioPci,
            queues,
            &mut device,
        );
        qemu.arg("-device").arg(device.to_string());
    }
}

fn configure_host_share(
    qemu: &mut Command,
    host_share: VmHostShareProfile,
    shared_dir: &Path,
    access: HostShareAccess,
    queues: VirtioDeviceProfile,
) {
    let mut fsdev = QemuOptions::new("local");
    fsdev.set("id", "hostfs");
    fsdev.set("path", shared_dir.display());
    fsdev.set("security_model", "none");
    fsdev.set("multidevs", "remap");
    if access == HostShareAccess::ReadOnly {
        fsdev.set("readonly", "on");
    }
    qemu.arg("-fsdev").arg(fsdev.to_string());
    let mut device = QemuOptions::new(match host_share {
        VmHostShareProfile::Virtio9pMmio => "virtio-9p-device",
        VmHostShareProfile::Virtio9pPci => "virtio-9p-pci",
    });
    device.set("fsdev", "hostfs");
    device.set("mount_tag", HOST_SHARE_MOUNT_TAG);
    apply_transport(
        host_share == VmHostShareProfile::Virtio9pPci,
        queues,
        &mut device,
    );
    qemu.arg("-device").arg(device.to_string());
}

/// Gives the guest a virtio-entropy device backed by the host's own
/// `/dev/urandom`.
///
/// QEMU's default `rng-builtin` backend draws from the QEMU process's
/// RNG; naming `/dev/urandom` explicitly ties guest entropy to the host
/// kernel pool instead, which is what a real deployment's device would
/// do.
fn configure_entropy_device(
    qemu: &mut Command,
    entropy: VmEntropyProfile,
    queues: VirtioDeviceProfile,
) {
    let mut object = QemuOptions::new("rng-random");
    object.set("filename", "/dev/urandom");
    object.set("id", "rng0");
    qemu.arg("-object").arg(object.to_string());
    let mut device = QemuOptions::new(match entropy {
        VmEntropyProfile::VirtioRngMmio => "virtio-rng-device",
        VmEntropyProfile::VirtioRngPci => "virtio-rng-pci",
    });
    device.set("rng", "rng0");
    apply_transport(
        entropy == VmEntropyProfile::VirtioRngPci,
        queues,
        &mut device,
    );
    qemu.arg("-device").arg(device.to_string());
}

/// Gives the guest a single-port `virtio-console` device backed by the
/// runtime console chardev, so runtime kernel diagnostics bypass slow
/// byte-by-byte legacy UART PIO after `[KDBG run:begin]`.
fn configure_virtio_console_device(
    qemu: &mut Command,
    virtio_console: VmVirtioConsoleProfile,
    queues: VirtioDeviceProfile,
) {
    let mut controller = QemuOptions::new(match virtio_console {
        VmVirtioConsoleProfile::VirtioSerialMmio => "virtio-serial-device",
        VmVirtioConsoleProfile::VirtioSerialPci => "virtio-serial-pci",
    });
    controller.set("max_ports", 1);
    apply_transport(
        virtio_console == VmVirtioConsoleProfile::VirtioSerialPci,
        queues,
        &mut controller,
    );
    qemu.arg("-device").arg(controller.to_string());

    let mut port = QemuOptions::new("virtconsole");
    port.set("chardev", VIRTIO_CONSOLE_CHARDEV);
    port.set("nr", 0);
    qemu.arg("-device").arg(port.to_string());
}

/// The `-machine` option list this session boots, which is the ACPI
/// variant only when `--acpi` asked for it and the profile has one, with
/// `mte=on` when the session resolved to allocation-tag storage.
fn machine(command: &ResolvedVmCommand) -> String {
    let base = if command.acpi {
        command.profile.acpi_machine.unwrap_or_else(|| {
            unreachable!("--acpi is refused on a machine profile that publishes no ACPI tables")
        })
    } else {
        command.profile.machine
    };
    let mut options = QemuOptions::new(base);
    if command.mte {
        options.set("mte", "on");
    }
    options.to_string()
}

/// The processor count and the guest RAM backends.
///
/// A NUMA machine gets its sockets, one memory backend per node, backed
/// the way `--guest-ram` asked, and the node table that describes how it
/// is split. Any other machine gets `-smp` and, when `--guest-ram` asked
/// for one, the single backend [`machine_options`] names as its memory.
/// Either names `maxcpus` when `--max-processors` holds processors to
/// hot-add, and a NUMA machine places those on its nodes too.
fn configure_cpus_and_memory(qemu: &mut Command, command: &ResolvedVmCommand) {
    match &command.numa {
        Some(numa) => {
            qemu.arg("-smp").arg(numa.smp());
            qemu.args(numa.arguments(GuestRamBacking::of(command)));
        }
        None => {
            if let Some(backend) = guest_ram_backend(command) {
                qemu.arg("-object").arg(backend.to_string());
            }
            qemu.arg("-smp")
                .arg(smp_argument(command.smp, command.max_processors));
        }
    }
}

/// The `-machine` argument: the profile's machine, naming the guest RAM
/// backend as its memory when the session has one, as the Fedora
/// baseline wires its own.
///
/// A NUMA machine names none: its RAM is its nodes' backends
/// (`-numa node,memdev=`), which QEMU refuses alongside a machine memory
/// backend, so the backing is set on each of them instead.
fn machine_options(command: &ResolvedVmCommand) -> QemuOptions {
    let mut options = QemuOptions::new(machine(command));
    if command.numa.is_none() && guest_ram_backend(command).is_some() {
        options.set("memory-backend", GUEST_RAM_ID);
    }
    options
}

/// The single `-object` an ordinary machine's guest RAM is made of, when
/// it is not QEMU's anonymous default; QEMU requires its size to match
/// `-m`. See [`GuestRamBacking`] for what decides it.
fn guest_ram_backend(command: &ResolvedVmCommand) -> Option<QemuOptions> {
    let backing = GuestRamBacking::of(command);
    (!backing.is_qemu_default()).then(|| backing.backend(GUEST_RAM_ID, &command.memory))
}

/// Attaches the IOMMU (when enabled) followed by all virtio and platform
/// devices for `command`.
#[cfg(test)]
fn configure_machine_devices(
    qemu: &mut Command,
    command: &ResolvedVmCommand,
    artifact: &Path,
    data_disk: &Path,
    hibernate_disk: Option<&Path>,
) {
    configure_machine_devices_with_disks(
        qemu,
        command,
        artifact,
        data_disk,
        hibernate_disk,
        &command.disks,
    );
}

fn configure_machine_devices_with_disks(
    qemu: &mut Command,
    command: &ResolvedVmCommand,
    artifact: &Path,
    data_disk: &Path,
    hibernate_disk: Option<&Path>,
    disks: &[VmDiskSpec],
) {
    let effective = command.profile.for_iommu(command.iommu);
    // The unit has to be realised before the functions it protects:
    // QEMU binds a PCI function to its address space when the
    // function is created, and one created first would keep the
    // untranslated one.
    if command.iommu {
        configure_iommu(qemu, effective.iommu, command.virtio_devices);
    }
    if let Some(qemu_net) = &command.qemu_net {
        qemu_net.apply(qemu);
    }
    if let Some(boot_disk) = effective.boot_disk {
        configure_boot_disk(qemu, boot_disk, artifact, command.virtio_devices);
    }
    configure_data_disk(qemu, effective.data_disk, data_disk, command.virtio_devices);
    if let Some(hibernate_disk) = hibernate_disk {
        configure_hibernate_disk(
            qemu,
            effective.data_disk,
            hibernate_disk,
            command.virtio_devices,
        );
    }
    configure_disks(qemu, effective.data_disk, disks, command.virtio_devices);
    if let Some(host_share) = effective.host_share
        && let Some(shared_dir) = &command.shared_dir
    {
        configure_host_share(
            qemu,
            host_share,
            shared_dir,
            command.shared_dir_access,
            command.virtio_devices,
        );
    }
    if let Some(watchdog) = effective.watchdog {
        configure_watchdog(qemu, watchdog);
    }
    configure_entropy_device(qemu, effective.entropy, command.virtio_devices);
    if command.profile.console == VmConsoleProfile::SerialUnixSocket
        && !command.serial_stdio
        && !command.serial_pty
    {
        configure_virtio_console_device(qemu, effective.virtio_console, command.virtio_devices);
    }
    if effective.vm_generation_id {
        configure_vm_generation_id(qemu);
    }
    configure_balloon(qemu, effective.balloon, command.virtio_devices);
    if command.desktop {
        configure_display(
            qemu,
            effective.display,
            command.renderer.as_ref(),
            command.virtio_devices,
        );
        configure_input(qemu, effective.input, command.virtio_devices);
    }
    configure_sound(
        qemu,
        effective.sound,
        &command.audiodev,
        command.virtio_devices,
    );
    if command.rpc_transport == VmRpcTransport::Vsock {
        configure_vsock_device(
            qemu,
            effective.vsock,
            command.vsock_cid,
            command.virtio_devices,
        );
    }
}

/// Attaches the machine's translation unit.
///
/// The unit is itself a virtio-PCI function, but it is never one of its
/// own endpoints: it publishes its request and event rings at physical
/// addresses, so it is created without the platform-access property its
/// endpoints carry.
fn configure_iommu(
    qemu: &mut Command,
    iommu: Option<VmIommuProfile>,
    devices: VirtioDeviceProfile,
) {
    let Some(iommu) = iommu else {
        unreachable!("--iommu is refused on a machine profile that declares no translation unit")
    };
    let mut device = QemuOptions::new(match iommu {
        VmIommuProfile::VirtioIommuPci => "virtio-iommu-pci",
    });
    devices.apply(&mut device);
    qemu.arg("-device").arg(device.to_string());
}

/// A memory-mapped virtio device cannot be an IOMMU endpoint, so only a
/// PCI function carries the platform-access properties.
fn apply_transport(pci: bool, devices: VirtioDeviceProfile, options: &mut QemuOptions) {
    if pci {
        devices.apply_pci(options);
    } else {
        devices.apply(options);
    }
}

/// Gives the guest a memory balloon with every reclamation path this
/// kernel drives turned on.
///
/// `free-page-reporting` is what makes an idle guest give its host back
/// real pages; `free-page-hint` is the migration-time form of the same
/// information; `deflate-on-oom` lets the guest take its memory back
/// before it starts killing programs. None of them is on by default in
/// QEMU, and a guest that negotiated a feature the device never offered
/// would silently run without it.
fn configure_balloon(qemu: &mut Command, balloon: VmBalloonProfile, devices: VirtioDeviceProfile) {
    // QEMU walks a free-page hint sequence on a thread of its own and
    // refuses to create the device without one, because the hint queue
    // is drained while the guest is still running.
    let mut iothread = QemuOptions::new("iothread");
    iothread.set("id", BALLOON_IOTHREAD_ID);
    qemu.arg("-object").arg(iothread.to_string());

    let mut device = QemuOptions::new(match balloon {
        VmBalloonProfile::VirtioBalloonMmio => "virtio-balloon-device",
        VmBalloonProfile::VirtioBalloonPci => "virtio-balloon-pci",
    });
    device.set("free-page-reporting", "on");
    device.set("free-page-hint", "on");
    device.set("deflate-on-oom", "on");
    device.set("iothread", BALLOON_IOTHREAD_ID);
    apply_transport(
        balloon == VmBalloonProfile::VirtioBalloonPci,
        devices,
        &mut device,
    );
    qemu.arg("-device").arg(device.to_string());
}

/// Gives the guest a vsock device on the host's `vhost-vsock` backend.
///
/// There is no user-space vsock backend in QEMU: the host kernel carries
/// the packets, which is why this is reachable only after
/// [`crate::vsock::preflight`] has confirmed the host can.
fn configure_vsock_device(
    qemu: &mut Command,
    vsock: VmVsockProfile,
    guest_cid: u32,
    queues: VirtioDeviceProfile,
) {
    let mut device = QemuOptions::new(match vsock {
        VmVsockProfile::VhostVsockMmio => "vhost-vsock-device",
        VmVsockProfile::VhostVsockPci => "vhost-vsock-pci",
    });
    device.set("guest-cid", guest_cid);
    apply_transport(vsock == VmVsockProfile::VhostVsockPci, queues, &mut device);
    qemu.arg("-device").arg(device.to_string());
}

/// Gives the guest a virtio-GPU, and makes it the only display adapter
/// the machine has.
///
/// The PCI machine creates a VGA adapter of its own unless it is told
/// not to, and QEMU's console 0 — the one the `screendump` VNC server
/// shows by default — would then be that adapter's rather than the
/// guest's. A capture of a
/// display device the guest never drove is worse than no capture: it
/// looks exactly like one the guest failed to draw into.
///
/// For non-IOMMU 2D PCI displays (`x86-64` without `--iommu` or
/// `--renderer`), QEMU's `virtio-vga` exposes both the linear VGA/GOP
/// framebuffer BAR for firmware boot graphics and the modern
/// `virtio-gpu` PCI device on the same single console 0, while
/// `-vga none` still prevents q35 from creating a separate default VGA
/// adapter. Under `--iommu`, legacy VGA regions cannot sit behind
/// `iommu_platform=on,disable-legacy=on`, so `virtio-gpu-pci` is kept.
fn configure_display(
    qemu: &mut Command,
    display: VmDisplayProfile,
    renderer: Option<&VmRendererConfig>,
    queues: VirtioDeviceProfile,
) {
    let display = match renderer {
        Some(renderer) => display.with_renderer(renderer.kind),
        None => display,
    };
    if display.is_pci() {
        qemu.arg("-vga").arg("none");
    }
    let mut device = QemuOptions::new(match display {
        VmDisplayProfile::Mmio => "virtio-gpu-device",
        VmDisplayProfile::Pci if queues.access == VirtioPlatformAccess::Direct => "virtio-vga",
        VmDisplayProfile::Pci => "virtio-gpu-pci",
        VmDisplayProfile::GlMmio => "virtio-gpu-gl-device",
        VmDisplayProfile::GlPci => "virtio-gpu-gl-pci",
        VmDisplayProfile::RutabagaMmio => "virtio-gpu-rutabaga-device",
        VmDisplayProfile::RutabagaPci => "virtio-gpu-rutabaga-pci",
    });
    if let Some(renderer) = renderer {
        // Venus on either renderer, and gfxstream beside it on
        // rutabaga; blob resources are what the renderer's own memory
        // moves through, and `hostmem` is the aperture a host-visible
        // blob is placed into.
        device.set("venus", "on");
        if renderer.kind == VmGpuRenderer::Rutabaga {
            device.set("gfxstream-vulkan", "on");
        }
        device.set("blob", "on");
        device.set("hostmem", &renderer.hostmem);
    }
    apply_transport(display.is_pci(), queues, &mut device);
    qemu.arg("-device").arg(device.to_string());
}

/// Gives the guest the three input devices a desktop is driven through.
///
/// The tablet carries absolute positions and the mouse relative ones,
/// which are different virtio-input devices rather than two modes of
/// one, so a session that can send both kinds of event needs both.
fn configure_input(qemu: &mut Command, input: VmInputProfile, queues: VirtioDeviceProfile) {
    let pci = input == VmInputProfile::VirtioInputPci;
    let devices: [&str; 3] = match input {
        VmInputProfile::VirtioInputMmio => [
            "virtio-keyboard-device",
            "virtio-tablet-device",
            "virtio-mouse-device",
        ],
        VmInputProfile::VirtioInputPci => [
            "virtio-keyboard-pci",
            "virtio-tablet-pci",
            "virtio-mouse-pci",
        ],
    };
    for name in devices {
        let mut device = QemuOptions::new(name);
        apply_transport(pci, queues, &mut device);
        qemu.arg("-device").arg(device.to_string());
    }
}

/// Gives the guest a virtio-sound device playing into the host backend
/// the session named, and nothing at all when it named none.
///
/// The backend is created first and the device names it: QEMU refuses a
/// virtio-sound device whose `audiodev` points at nothing, which is why
/// the two are one step rather than two.
fn configure_sound(
    qemu: &mut Command,
    sound: VmSoundProfile,
    audiodev: &VmAudioDev,
    queues: VirtioDeviceProfile,
) {
    let Some(backend) = audiodev.options() else {
        return;
    };
    qemu.arg("-audiodev").arg(backend.to_string());
    let mut device = QemuOptions::new(match sound {
        VmSoundProfile::VirtioSoundMmio => "virtio-sound-device",
        VmSoundProfile::VirtioSoundPci => "virtio-sound-pci",
    });
    device.set("audiodev", VmAudioDev::ID);
    apply_transport(sound == VmSoundProfile::VirtioSoundPci, queues, &mut device);
    qemu.arg("-device").arg(device.to_string());
}

/// Attaches the VM Generation ID device. `guid=auto` has QEMU draw a
/// fresh identifier at start and write a new one on every snapshot
/// restore, which is what the guest compares against.
fn configure_vm_generation_id(qemu: &mut Command) {
    qemu.arg("-device").arg("vmgenid,guid=auto");
}

fn configure_watchdog(qemu: &mut Command, watchdog: VmWatchdogProfile) {
    match watchdog {
        VmWatchdogProfile::I6300Esb => {
            qemu.arg("-device").arg("i6300esb");
            qemu.arg("-watchdog-action").arg("reset");
        }
    }
}

impl From<VmSessionCommand> for ResolvedVmSessionCommand {
    fn from(value: VmSessionCommand) -> Self {
        match value {
            VmSessionCommand::Nu(command) => Self::Session(SessionCommand::Nu(command)),
            VmSessionCommand::Python(command) => Self::Session(SessionCommand::Python(command)),
            VmSessionCommand::Component(command) => {
                Self::Session(SessionCommand::Component(command))
            }
            VmSessionCommand::Oci(command) => Self::Session(SessionCommand::Oci(command)),
            VmSessionCommand::Container(command) => {
                Self::Session(SessionCommand::Container(command))
            }
            VmSessionCommand::Inspect(command) => Self::Session(SessionCommand::Inspect(command)),
            VmSessionCommand::Ps(command) => Self::Session(SessionCommand::Ps(command)),
            VmSessionCommand::Kill(command) => Self::Session(SessionCommand::Kill(command)),
            VmSessionCommand::Trace(command) => Self::Session(SessionCommand::Trace(command)),
            VmSessionCommand::Exec(command) => Self::Session(SessionCommand::Exec(command)),
            VmSessionCommand::Spawn(command) => Self::Session(SessionCommand::Spawn(command)),
            VmSessionCommand::Bundle(command) => Self::Session(SessionCommand::Bundle(command)),
            VmSessionCommand::Bridge(command) => Self::Session(SessionCommand::Bridge(command)),
            VmSessionCommand::Shell(command) => Self::Session(SessionCommand::Shell(command)),
            VmSessionCommand::Tracing(command) => Self::Session(SessionCommand::Tracing(command)),
            VmSessionCommand::Stats => Self::Session(SessionCommand::Stats),
            VmSessionCommand::Instances(command) => {
                Self::Session(SessionCommand::Instances(command))
            }
            VmSessionCommand::Hibernate(command) => Self::Hibernate(command),
            VmSessionCommand::Snapshot(command) => Self::Snapshot(command),
            VmSessionCommand::AotBench(command) => Self::AotBench(command),
            VmSessionCommand::WorkloadBench(command) => Self::WorkloadBench(command),
            VmSessionCommand::Balloon(command) => Self::Balloon(command),
            VmSessionCommand::Screendump(command) => Self::Screendump(command),
            VmSessionCommand::Input(command) => Self::Input(command),
            VmSessionCommand::Profile(command) => match command.subcommand {
                Some(ops_profile) => Self::Session(SessionCommand::Profile(ops_profile)),
                None => Self::Profile(command),
            },
            VmSessionCommand::LinuxSuite(command) => Self::LinuxSuite(command),
            VmSessionCommand::Build
            | VmSessionCommand::KernelPath
            | VmSessionCommand::BootfsPath
            | VmSessionCommand::VcpuState(_)
            | VmSessionCommand::NetSetup(_)
            | VmSessionCommand::NetTeardown(_) => {
                unreachable!(
                    "the build, the artifact queries, the vCPU capture and the network helpers \
                     never reach a guest session"
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use super::*;

    /// Why one of the `#[ignore]`d guest integration tests failed.
    ///
    /// The tests drive the whole stack — build, boot, connect, run — so
    /// the failure keeps the typed error of whichever layer stopped,
    /// and adds only what a test can say that production code cannot:
    /// which arch, which program, and how long it waited.
    #[derive(Debug, thiserror::Error)]
    enum GuestTestFailure {
        #[error("{arch} watchdog self-test failed: {source}")]
        Watchdog {
            arch: &'static str,
            #[source]
            source: Box<Self>,
        },
        #[error("{0}")]
        Build(#[from] VmBuildError),
        #[error("{0}")]
        Runtime(#[from] VmRuntimeError),
        #[error("{0}")]
        Session(#[from] VmSessionError),
        #[error("{0}")]
        Step(#[from] BuildStepError),
        #[error("{0}")]
        WorkspaceRoot(#[from] WorkspaceRootError),
        #[error("failed to spawn cargo for the self-test kernel build: {source}")]
        SpawnCargo {
            #[source]
            source: io::Error,
        },
        #[error("self-test kernel build exited with status {status}")]
        CargoExited { status: std::process::ExitStatus },
        #[error("failed to open the guest serial link: {source}")]
        OpenSerial {
            #[source]
            source: crate::serial::SerialError,
        },
        #[error("expected a {CFI_VIOLATION_MESSAGE:?} panic from the guest, got: {outcome}")]
        NotAControlFlowViolation { outcome: String },
        #[error("expected a {MTE_FAULT_MESSAGE:?} panic from the guest, got: {outcome}")]
        NotATagCheckFault { outcome: String },
        #[error("socket path must be valid UTF-8")]
        SocketPathNotUtf8,
        #[error("failed to connect {purpose} RPC client: {source}")]
        Connect {
            purpose: &'static str,
            #[source]
            source: ConnectError,
        },
        #[error("timed out waiting for {what}")]
        TimedOut { what: &'static str },
        #[error("{0}")]
        Program(#[from] crate::programs::ProgramError),
        #[error("failed to configure serial socket read timeout: {source}")]
        SerialReadTimeout {
            #[source]
            source: io::Error,
        },
        #[error("failed to connect to QEMU debug serial socket {path}: {source}")]
        SerialConnect {
            path: String,
            #[source]
            source: io::Error,
        },
        #[error("failed while reading QEMU debug serial socket: {source}")]
        SerialRead {
            #[source]
            source: io::Error,
        },
        #[error(
            "timed out waiting for {expected} debugger run markers; observed {seen}; \
             reconnects: {reconnects}; recent stages: {stages}; recent lines: {lines}"
        )]
        MarkersTimedOut {
            expected: usize,
            seen: usize,
            reconnects: usize,
            stages: String,
            lines: String,
        },
    }

    const WATCHDOG_SELF_TEST_DELAY_MS: &str = "5000";

    /// What the aarch64 kernel's panic carries when a return address fails
    /// authentication (`aarch64/src/cfi.rs`).
    const CFI_VIOLATION_MESSAGE: &str = "control-flow violation:";
    const MTE_FAULT_MESSAGE: &str = "AArch64 synchronous tag check fault:";
    const MTE_FREE_TAG_MESSAGE: &str = "holds tag 0x0";
    const WATCHDOG_TIMEOUT_SECS: &str = "10";
    const WATCHDOG_STAGE_TIMEOUT: Duration = Duration::from_secs(120);
    const DIRECT_EXEC_TIMEOUT: Duration = Duration::from_secs(900);
    const SERIAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    const SERIAL_READ_TIMEOUT: Duration = Duration::from_millis(500);

    /// Renders the `-device` argument `configure_vsock_device` would
    /// pass QEMU, without spawning one.
    fn vsock_device_argument(vsock: VmVsockProfile, guest_cid: u32) -> String {
        let mut qemu = Command::new("true");
        configure_vsock_device(&mut qemu, vsock, guest_cid, VirtioDeviceProfile::default());
        qemu.get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn the_vsock_device_carries_its_context_id_on_each_bus() {
        assert_eq!(
            vsock_device_argument(VmVsockProfile::VhostVsockMmio, 42),
            "-device vhost-vsock-device,guest-cid=42"
        );
        assert_eq!(
            vsock_device_argument(VmVsockProfile::VhostVsockPci, 7),
            "-device vhost-vsock-pci,guest-cid=7"
        );
    }

    #[test]
    fn every_profile_names_the_vsock_bus_its_other_devices_use() {
        // A profile that attached a PCI vsock device to an MMIO-only
        // machine would fail at QEMU startup rather than at review.
        assert_eq!(
            AARCH64_VIRT_HVF_PROFILE.vsock,
            VmVsockProfile::VhostVsockMmio
        );
        assert_eq!(RISCV64_VM_PROFILE.vsock, VmVsockProfile::VhostVsockMmio);
        assert_eq!(X86_64_VM_PROFILE.vsock, VmVsockProfile::VhostVsockPci);
    }

    /// Renders the arguments one `configure_*` call would pass QEMU,
    /// without spawning one.
    fn rendered(configure: impl FnOnce(&mut Command)) -> Vec<String> {
        let mut qemu = Command::new("true");
        configure(&mut qemu);
        qemu.get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    /// Every `--disk` rides the scratch disk's transport, so it reaches
    /// the kernel on the bus the kernel already scans for block devices,
    /// and carries the serial the guest finds it by.
    #[test]
    fn extra_disks_are_attached_with_their_serial_on_the_scratch_disks_bus() {
        let disks: Vec<VmDiskSpec> = [
            "/images/rootfs.erofs,serial=rootfs,readonly",
            "/images/home.btrfs,serial=home",
        ]
        .iter()
        .map(|spec| spec.parse().expect("a valid disk"))
        .collect();

        assert_eq!(
            rendered(|qemu| configure_disks(
                qemu,
                VmDataDiskProfile::VirtioMmio,
                &disks,
                VirtioDeviceProfile::default()
            )),
            [
                "-drive",
                "if=none,format=raw,file=/images/rootfs.erofs,id=disk0,readonly=on",
                "-device",
                "virtio-blk-device,drive=disk0,serial=rootfs",
                "-drive",
                "if=none,format=raw,file=/images/home.btrfs,id=disk1",
                "-device",
                "virtio-blk-device,drive=disk1,serial=home",
            ]
        );
        let pci = rendered(|qemu| {
            configure_disks(
                qemu,
                VmDataDiskProfile::VirtioPci,
                &disks[..1],
                VirtioDeviceProfile::default(),
            )
        });
        assert!(
            pci[3].starts_with("virtio-blk-pci,drive=disk0,serial=rootfs"),
            "{pci:?}"
        );
    }

    /// The share a developer gets without asking for more: QEMU refuses
    /// every write, so a guest program cannot alter the host directory.
    #[test]
    fn the_host_share_is_read_only_by_default() {
        let arguments = rendered(|qemu| {
            configure_host_share(
                qemu,
                VmHostShareProfile::Virtio9pPci,
                Path::new("/scratch"),
                HostShareAccess::ReadOnly,
                VirtioDeviceProfile::default(),
            )
        });
        assert_eq!(
            arguments[..2],
            [
                "-fsdev",
                "local,id=hostfs,path=/scratch,security_model=none,multidevs=remap,readonly=on"
            ]
        );
    }

    #[test]
    fn a_writable_host_share_carries_no_readonly_option() {
        let arguments = rendered(|qemu| {
            configure_host_share(
                qemu,
                VmHostShareProfile::Virtio9pPci,
                Path::new("/scratch"),
                HostShareAccess::ReadWrite,
                VirtioDeviceProfile::default(),
            )
        });
        assert_eq!(
            arguments[..2],
            [
                "-fsdev",
                "local,id=hostfs,path=/scratch,security_model=none,multidevs=remap"
            ]
        );
    }

    /// A capture is only evidence if it is a capture of the guest's own
    /// display, so the PCI machine's default VGA adapter goes away with
    /// the same call that attaches the virtio-GPU.
    ///
    /// Non-IOMMU 2D PCI sessions attach `virtio-vga` so firmware GOP and
    /// `virtio-gpu` share console 0; `--iommu` keeps `virtio-gpu-pci`
    /// because legacy VGA regions cannot sit behind `virtio-iommu`.
    #[test]
    fn the_desktop_display_is_the_only_adapter_the_machine_has() {
        assert_eq!(
            rendered(|qemu| configure_display(
                qemu,
                VmDisplayProfile::Mmio,
                None,
                VirtioDeviceProfile::default()
            )),
            ["-device", "virtio-gpu-device"]
        );
        assert_eq!(
            rendered(|qemu| configure_display(
                qemu,
                VmDisplayProfile::Pci,
                None,
                VirtioDeviceProfile::default()
            )),
            ["-vga", "none", "-device", "virtio-vga"]
        );
        assert_eq!(
            rendered(|qemu| configure_display(
                qemu,
                VmDisplayProfile::Pci,
                None,
                VirtioDeviceProfile {
                    access: VirtioPlatformAccess::Confined,
                    ..VirtioDeviceProfile::default()
                }
            )),
            [
                "-vga",
                "none",
                "-device",
                "virtio-gpu-pci,disable-legacy=on,iommu_platform=on"
            ]
        );
    }

    fn renderer(kind: VmGpuRenderer, hostmem: &str) -> VmRendererConfig {
        VmRendererConfig {
            kind,
            hostmem: hostmem.to_owned(),
        }
    }

    /// A renderer the session asked for changes which device the
    /// machine gets, on the same transport its profile picked: QEMU's
    /// own `venus`/`gfxstream-vulkan`/`blob`/`hostmem` options carry the
    /// 3D device, and a QEMU built without them refuses by name.
    #[test]
    fn a_named_renderer_changes_the_display_device() {
        assert_eq!(
            rendered(|qemu| configure_display(
                qemu,
                VmDisplayProfile::Mmio,
                Some(&renderer(VmGpuRenderer::Gl, "4G")),
                VirtioDeviceProfile::default()
            )),
            [
                "-device",
                "virtio-gpu-gl-device,venus=on,blob=on,hostmem=4G"
            ]
        );
        assert_eq!(
            rendered(|qemu| configure_display(
                qemu,
                VmDisplayProfile::Pci,
                Some(&renderer(
                    VmGpuRenderer::Rutabaga,
                    VmRendererConfig::DEFAULT_HOSTMEM
                )),
                VirtioDeviceProfile::default()
            )),
            [
                "-vga",
                "none",
                "-device",
                "virtio-gpu-rutabaga-pci,venus=on,gfxstream-vulkan=on,blob=on,hostmem=256M"
            ]
        );
    }

    /// The renderer selects the device on whatever transport the
    /// profile's own display adapter uses.
    #[test]
    fn a_named_renderer_keeps_the_profile_transport() {
        assert_eq!(
            AARCH64_VIRT_HVF_PROFILE
                .display
                .with_renderer(VmGpuRenderer::Gl),
            VmDisplayProfile::GlMmio
        );
        assert_eq!(
            X86_64_VM_PROFILE
                .display
                .with_renderer(VmGpuRenderer::Rutabaga),
            VmDisplayProfile::RutabagaPci
        );
    }

    /// Absolute and relative pointer events go to different devices, so
    /// a desktop that can be driven by both carries both.
    #[test]
    fn the_desktop_input_devices_cover_keys_and_both_pointers() {
        assert_eq!(
            rendered(|qemu| configure_input(
                qemu,
                VmInputProfile::VirtioInputMmio,
                VirtioDeviceProfile::default()
            )),
            [
                "-device",
                "virtio-keyboard-device",
                "-device",
                "virtio-tablet-device",
                "-device",
                "virtio-mouse-device"
            ]
        );
        assert_eq!(
            rendered(|qemu| configure_input(
                qemu,
                VmInputProfile::VirtioInputPci,
                VirtioDeviceProfile::default()
            )),
            [
                "-device",
                "virtio-keyboard-pci",
                "-device",
                "virtio-tablet-pci",
                "-device",
                "virtio-mouse-pci"
            ]
        );
    }

    /// The sound device is created against a backend, so it appears
    /// exactly when a session names one.
    #[test]
    fn a_sound_device_arrives_with_the_backend_it_plays_into() {
        assert_eq!(
            rendered(|qemu| configure_sound(
                qemu,
                VmSoundProfile::VirtioSoundPci,
                &VmAudioDev::None,
                VirtioDeviceProfile::default()
            )),
            Vec::<String>::new()
        );
        assert_eq!(
            rendered(|qemu| configure_sound(
                qemu,
                VmSoundProfile::VirtioSoundPci,
                &VmAudioDev::Wav {
                    path: PathBuf::from("/tmp/guest.wav")
                },
                VirtioDeviceProfile::default()
            )),
            [
                "-audiodev",
                "wav,path=/tmp/guest.wav,id=snd0",
                "-device",
                "virtio-sound-pci,audiodev=snd0"
            ]
        );
        assert_eq!(
            rendered(|qemu| configure_sound(
                qemu,
                VmSoundProfile::VirtioSoundMmio,
                &VmAudioDev::Host {
                    backend: "coreaudio".to_owned()
                },
                VirtioDeviceProfile::default()
            )),
            [
                "-audiodev",
                "coreaudio,id=snd0",
                "-device",
                "virtio-sound-device,audiodev=snd0"
            ]
        );
    }

    /// A profile that attached a PCI display to an MMIO-only machine
    /// would fail at QEMU startup rather than at review.
    #[test]
    fn every_profile_names_the_desktop_bus_its_other_devices_use() {
        for profile in [&AARCH64_VIRT_HVF_PROFILE, &RISCV64_VM_PROFILE] {
            assert_eq!(profile.display, VmDisplayProfile::Mmio);
            assert_eq!(profile.input, VmInputProfile::VirtioInputMmio);
            assert_eq!(profile.sound, VmSoundProfile::VirtioSoundMmio);
        }
        assert_eq!(X86_64_VM_PROFILE.display, VmDisplayProfile::Pci);
        assert_eq!(X86_64_VM_PROFILE.input, VmInputProfile::VirtioInputPci);
        assert_eq!(X86_64_VM_PROFILE.sound, VmSoundProfile::VirtioSoundPci);
    }

    /// Every lane that does not ask for a window boots the machine it
    /// booted before, so the default stays the headless one.
    #[test]
    fn the_display_backend_defaults_to_none() {
        assert_eq!(VmDisplayBackend::default(), VmDisplayBackend::None);
        assert_eq!(VmDisplayBackend::None.token(None), "none");
        assert_eq!(VmDisplayBackend::Cocoa.token(None), "cocoa");
        assert_eq!(VmDisplayBackend::Gtk.token(None), "gtk");
        assert_eq!(VmDisplayBackend::Sdl.token(None), "sdl");
        assert_eq!(VmDisplayBackend::EglHeadless.token(None), "egl-headless");
    }

    /// A headless GL context exists only because a renderer needs it:
    /// `egl-headless` gains `gl=on` with one and stays itself without.
    #[test]
    fn egl_headless_carries_gl_only_for_a_renderer() {
        assert_eq!(
            VmDisplayBackend::EglHeadless.token(Some(VmGpuRenderer::Gl)),
            "egl-headless,gl=on"
        );
        assert_eq!(
            VmDisplayBackend::None.token(Some(VmGpuRenderer::Gl)),
            "none"
        );
        assert_eq!(
            VmDisplayBackend::Cocoa.token(Some(VmGpuRenderer::Gl)),
            "cocoa"
        );
    }

    #[test]
    fn an_audio_backend_is_named_as_qemu_names_it() {
        assert_eq!(
            VmAudioDev::parse("none").expect("no sound"),
            VmAudioDev::None
        );
        assert_eq!(
            VmAudioDev::parse("wav:/tmp/guest.wav").expect("the file sink"),
            VmAudioDev::Wav {
                path: PathBuf::from("/tmp/guest.wav")
            }
        );
        assert_eq!(
            VmAudioDev::parse("coreaudio").expect("a host backend"),
            VmAudioDev::Host {
                backend: "coreaudio".to_owned()
            }
        );
        VmAudioDev::parse("wav:").expect_err("the wav sink needs a file to write");
        VmAudioDev::parse("").expect_err("an empty backend names nothing");
        // A name carrying an option separator would smuggle further
        // options into the `-audiodev` list.
        VmAudioDev::parse("coreaudio,id=other").expect_err("a backend name is one word");
    }

    #[test]
    fn the_rpc_transport_defaults_to_the_serial_line() {
        // vsock needs a host that can provide the device, so it is opted
        // into rather than guessed at.
        assert_eq!(VmRpcTransport::default(), VmRpcTransport::Serial);
    }

    const DEBUGGER_RUN_STAGE_MARKER: &[u8] = b"[KDBG run:begin]";

    fn default_network_args() -> VmNetworkArgs {
        VmNetworkArgs {
            backend: None,
            queues: None,
            ifname: None,
            bridge: None,
            socket_vmnet_path: None,
            socket_vmnet_client: None,
            device_props: Vec::new(),
            pcap: None,
        }
    }

    fn default_network() -> VmNetwork {
        VmNetwork::resolve(default_network_args(), VmNetworkFile::default())
    }

    /// Every reclamation path the guest kernel drives has to be on the
    /// device, because QEMU offers none of them by default and a
    /// feature the device never offered is one the guest silently runs
    /// without.
    #[test]
    fn every_profile_attaches_a_balloon_with_every_reclamation_path() {
        for profile in [
            &AARCH64_VIRT_HVF_PROFILE,
            &RISCV64_VM_PROFILE,
            &X86_64_VM_PROFILE,
        ] {
            let mut qemu = Command::new("qemu");
            configure_balloon(&mut qemu, profile.balloon, VirtioDeviceProfile::default());
            let rendered: Vec<String> = qemu
                .get_args()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect();
            let device = rendered.last().expect("the balloon device is rendered");
            assert!(device.contains("free-page-reporting=on"), "{device}");
            assert!(device.contains("free-page-hint=on"), "{device}");
            assert!(device.contains("deflate-on-oom=on"), "{device}");
            assert!(
                device.contains(&format!("iothread={BALLOON_IOTHREAD_ID}")),
                "{device}"
            );
            assert!(
                rendered
                    .iter()
                    .any(|argument| argument == &format!("iothread,id={BALLOON_IOTHREAD_ID}")),
                "the balloon's IOThread has to be created before the device names it: {rendered:?}"
            );
        }
        assert_eq!(
            AARCH64_VIRT_HVF_PROFILE.balloon,
            VmBalloonProfile::VirtioBalloonMmio
        );
        assert_eq!(
            RISCV64_VM_PROFILE.balloon,
            VmBalloonProfile::VirtioBalloonMmio
        );
        assert_eq!(
            X86_64_VM_PROFILE.balloon,
            VmBalloonProfile::VirtioBalloonPci
        );
    }

    /// Every action that speaks to QEMU rather than to the guest has to
    /// say so, or it reaches a session with no socket to speak over.
    #[test]
    fn every_action_that_drives_the_monitor_asks_for_a_socket() {
        assert_eq!(
            ResolvedVmSessionCommand::Balloon(BalloonCommand {
                targets: Vec::new(),
                settle_seconds: 1,
                hold_seconds: 0,
            })
            .qmp_action(),
            Some("balloon")
        );
        assert_eq!(
            ResolvedVmSessionCommand::Screendump(ScreendumpCommand {
                paths: vec![PathBuf::from("desktop.png")],
                settle_seconds: 0,
                run: None,
                run_args: Vec::new(),
                run_wait_seconds: 0,
                input: None,
                input_interval_ms: 0,
                input_wait_seconds: 0,
                kill_instance: None,
                kill_settle_ms: 0,
            })
            .qmp_action(),
            Some("screendump")
        );
        assert_eq!(
            ResolvedVmSessionCommand::Input(InputCommand {
                script: PathBuf::from("desktop.input"),
                interval_ms: 0,
                run: None,
                run_args: Vec::new(),
                settle_seconds: 0,
                input_wait_seconds: 0,
                run_wait_seconds: 0,
            })
            .qmp_action(),
            Some("input")
        );
        assert_eq!(
            ResolvedVmSessionCommand::Session(SessionCommand::Stats).qmp_action(),
            None
        );
    }

    #[test]
    fn aot_bench_deadline_is_configurable() {
        #[derive(clap::Parser)]
        struct AotBenchLine {
            #[command(flatten)]
            command: AotBenchCommand,
        }
        let default = <AotBenchLine as clap::Parser>::try_parse_from(["aot-bench", "sample.wasm"])
            .expect("default deadline");
        assert_eq!(
            default.command.timeout_seconds,
            DEFAULT_WORKLOAD_TIMEOUT_SECONDS
        );
        let configured = <AotBenchLine as clap::Parser>::try_parse_from([
            "aot-bench",
            "sample.wasm",
            "--timeout-seconds",
            "900",
        ])
        .expect("configured deadline");
        assert_eq!(configured.command.timeout_seconds, 900);
    }

    /// A bench guest that stops answering is captured through QMP before
    /// QEMU is torn down, so every bench session asks for the socket
    /// although it drives no QMP action of its own.
    #[test]
    fn every_bench_action_asks_for_a_socket() {
        let aot = ResolvedVmSessionCommand::AotBench(AotBenchCommand {
            wasm: PathBuf::from("artifacts/wasi-tools/curl.wasm"),
            remote_path: "/aot-bench-input.wasm".to_owned(),
            destination_path: "/aot-bench-output.cwasm".to_owned(),
            iterations: 5,
            timeout_seconds: DEFAULT_WORKLOAD_TIMEOUT_SECONDS,
            compiler_timing: false,
            profile_output: None,
            kernel_profile_output: None,
            instruction_profile_output: None,
            user_profile_output: None,
            perf_metrics_output: None,
            llvm_raw_profile_output: None,
        });
        assert_eq!(aot.qmp_action(), None);
        assert!(aot.needs_qmp());
        /// The bench command as its own command line resolves it.
        #[derive(clap::Parser)]
        struct WorkloadBenchLine {
            #[command(flatten)]
            command: WorkloadBenchCommand,
        }
        let line = <WorkloadBenchLine as clap::Parser>::try_parse_from(["workload-bench"])
            .expect("workload-bench takes no required argument");
        let workload = ResolvedVmSessionCommand::WorkloadBench(line.command);
        assert_eq!(workload.qmp_action(), None);
        assert!(workload.needs_qmp());
        assert!(!ResolvedVmSessionCommand::Session(SessionCommand::Stats).needs_qmp());
    }

    /// One input device the way `helios:system/inspect` reports it, for
    /// the gate's scripted answers.
    fn input_device(name: &str, claimed: bool) -> inspect::InputDevice {
        inspect::InputDevice {
            name: name.to_owned(),
            claimed,
            events_delivered: 0,
            lost_reports: 0,
        }
    }

    /// Answers the gate's `InputDevices` requests with the snapshots the
    /// test scripted, from a thread of its own — the same channel the
    /// session's serving half answers through.
    ///
    /// The join is part of the check: a gate that asked one question too
    /// few leaves scripted answers behind, and one that asked too many
    /// meets a `remove` on an empty script, so either fails here.
    fn answer_input_devices(
        incoming: async_channel::Receiver<GuestRequest>,
        mut snapshots: Vec<Vec<inspect::InputDevice>>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            while let Ok(request) = incoming.recv_blocking() {
                let GuestRequest::InputDevices { reply } = request else {
                    panic!("the gate only ever asks about input devices");
                };
                let _ = reply.send_blocking(Ok(snapshots.remove(0)));
            }
            assert!(
                snapshots.is_empty(),
                "the gate stopped asking before the scripted answers ran out"
            );
        })
    }

    /// Devices already held let the script through on the first answer.
    #[test]
    fn the_input_gate_passes_when_every_reported_device_is_claimed() {
        let (requests, incoming) = async_channel::bounded(1);
        let answerer = answer_input_devices(
            incoming,
            vec![vec![
                input_device("QEMU Virtio Keyboard", true),
                input_device("QEMU Virtio Tablet", true),
            ]],
        );
        wait_for_input_claims(&requests, Duration::from_secs(30), Duration::ZERO)
            .expect("claimed devices are the gate's own answer to go");
        drop(requests);
        answerer.join().expect("every scripted answer was served");
    }

    /// A claim that lands between two polls is still met before the
    /// first statement goes out.
    #[test]
    fn the_input_gate_waits_for_a_device_claimed_mid_wait() {
        let (requests, incoming) = async_channel::bounded(1);
        let answerer = answer_input_devices(
            incoming,
            vec![
                vec![
                    input_device("QEMU Virtio Keyboard", true),
                    input_device("QEMU Virtio Tablet", false),
                ],
                vec![
                    input_device("QEMU Virtio Keyboard", true),
                    input_device("QEMU Virtio Tablet", true),
                ],
            ],
        );
        wait_for_input_claims(&requests, Duration::from_secs(30), Duration::ZERO)
            .expect("a device claimed inside the wait still passes the gate");
        drop(requests);
        answerer.join().expect("every scripted answer was served");
    }

    /// A boot with nothing to drive refuses the script by name rather
    /// than passing a gate that can never open.
    #[test]
    fn the_input_gate_refuses_a_guest_that_reports_no_devices() {
        let (requests, incoming) = async_channel::bounded(1);
        let answerer = answer_input_devices(incoming, vec![Vec::new()]);
        let error = wait_for_input_claims(&requests, Duration::from_secs(30), Duration::ZERO)
            .expect_err("a guest with no input devices has nothing to drive");
        assert!(matches!(error, VmSessionError::NoInputDevices), "{error}");
        drop(requests);
        answerer.join().expect("every scripted answer was served");
    }

    /// The deadline running out names the devices that never took their
    /// claims.
    #[test]
    fn the_input_gate_times_out_naming_what_stayed_unclaimed() {
        let (requests, incoming) = async_channel::bounded(1);
        let answerer = answer_input_devices(
            incoming,
            vec![vec![
                input_device("QEMU Virtio Keyboard", true),
                input_device("QEMU Virtio Tablet", false),
            ]],
        );
        let error = wait_for_input_claims(&requests, Duration::ZERO, Duration::ZERO)
            .expect_err("an unclaimed device past the deadline refuses the script");
        let VmSessionError::InputClaimTimedOut { devices, .. } = &error else {
            panic!("the refusal names the devices still unclaimed: {error}");
        };
        assert_eq!(*devices, "QEMU Virtio Tablet");
        drop(requests);
        answerer.join().expect("every scripted answer was served");
    }

    /// A balloon session needs a socket to speak QMP over, whether or
    /// not the runtime directory is being kept.
    #[test]
    fn a_balloon_session_gets_a_qmp_socket_of_its_own() {
        let mut command = watchdog_test_command(VmArch::Aarch64);
        command.needs_qmp = true;
        let socket_dir = Path::new("/tmp/helios-vm");
        assert_eq!(
            qmp_socket_path(&command, socket_dir).unwrap(),
            Some(PathBuf::from("/tmp/helios-vm/qmp.sock"))
        );

        command.needs_qmp = false;
        assert_eq!(qmp_socket_path(&command, socket_dir).unwrap(), None);
    }

    /// The path QEMU is handed is the inspector's to refuse.
    ///
    /// A caller's runtime directory nests as deeply as the caller likes,
    /// and the benchmark suite's paired mode nests it per image and per
    /// workload. QEMU refuses a `sun_path` over the limit after the
    /// guest image is built, so the run has to fail before that, naming
    /// the path and the limit (#173).
    #[test]
    fn a_socket_path_over_the_unix_limit_is_refused_by_name() {
        let short = Path::new("/run/user/1000/helios-ab12cd/monitor.sock");
        check_socket_path(short).expect("a short path is handed to QEMU");

        let long = PathBuf::from("/home/runner/work/helios/helios")
            .join("a".repeat(UNIX_SOCKET_PATH_MAX))
            .join(MONITOR_SOCKET_NAME);
        let error = check_socket_path(&long).expect_err("a path over the limit is refused");
        let message = error.to_string();
        assert!(message.contains(&long.display().to_string()), "{message}");
        assert!(
            message.contains(&UNIX_SOCKET_PATH_MAX.to_string()),
            "{message}"
        );
    }

    /// The sockets never sit under the caller's runtime directory, so a
    /// deep one cannot push them over the limit.
    #[test]
    fn the_socket_directory_is_short_whatever_the_runtime_directory_is() {
        let deep = std::env::temp_dir()
            .join("helios-socket-dir-test")
            .join("bench-runtime/helios-baseline/helios-control-before/helios-control-before");
        fs::create_dir_all(&deep).expect("the deep runtime directory is created");
        let runtime_dir = VmRuntimeDir::Persistent(deep.clone());
        let socket_dir =
            VmSocketDir::create(&runtime_dir).expect("the socket directory is created");

        check_socket_path(&socket_dir.path().join(MONITOR_SOCKET_NAME))
            .expect("the socket path fits");
        let link = deep.join(SOCKET_DIR_LINK_NAME);
        assert_eq!(
            fs::read_link(&link).expect("the runtime directory records the socket directory"),
            socket_dir.path(),
        );
        fs::remove_dir_all(socket_dir.path()).expect("the socket directory is removed");
        fs::remove_dir_all(
            deep.parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
                .unwrap(),
        )
        .expect("the runtime directory is removed");
    }

    #[test]
    fn aarch64_boots_a_device_tree_unless_acpi_is_asked_for() {
        let mut command = watchdog_test_command(VmArch::Aarch64);
        assert_eq!(machine(&command), "virt,gic-version=3,acpi=off");
        command.acpi = true;
        assert_eq!(machine(&command), "virt,gic-version=3,acpi=on");
    }

    /// Resolves an aarch64 session on the given accelerator, with the
    /// given `--mte` and `--memory`, against no config file.
    fn resolve_mte_session(
        arch: VmArch,
        accel: &str,
        mte: Option<VmMte>,
        memory: Option<&str>,
    ) -> Result<ResolvedVmCommand, VmConfigError> {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        resolve(VmCommand {
            arch,
            accel: Some(accel.to_owned()),
            mte,
            memory: memory.map(str::to_owned),
            config: Some(tempdir.path().join("missing-vm.json")),
            ..minimal_command()
        })
    }

    #[test]
    fn aarch64_tcg_boots_carry_mte_on() {
        let mut resolved = resolve_mte_session(VmArch::Aarch64, "tcg", None, None)
            .expect("a default aarch64 TCG session resolves");
        assert!(resolved.mte);
        assert_eq!(machine(&resolved), "virt,gic-version=3,acpi=off,mte=on");
        assert_eq!(
            machine_options(&resolved).to_string(),
            "virt,gic-version=3,acpi=off,mte=on"
        );
        resolved.acpi = true;
        assert_eq!(machine(&resolved), "virt,gic-version=3,acpi=on,mte=on");
    }

    #[test]
    fn aarch64_hvf_default_has_no_mte() {
        for accel in ["hvf", "kvm"] {
            let resolved = resolve_mte_session(VmArch::Aarch64, accel, None, None)
                .expect("a default native aarch64 session resolves");
            assert!(!resolved.mte, "{accel}");
            assert_eq!(machine(&resolved), "virt,gic-version=3,acpi=off", "{accel}");
        }
    }

    #[test]
    fn mte_on_under_hvf_is_refused() {
        let error = resolve_mte_session(VmArch::Aarch64, "hvf", Some(VmMte::On), None)
            .expect_err("QEMU gives HVF guests no allocation-tag storage");
        assert!(matches!(error, VmConfigError::MteUnderHvf), "{error}");
        assert!(error.to_string().contains("HVF"), "{error}");

        let kvm = resolve_mte_session(VmArch::Aarch64, "kvm", Some(VmMte::On), None)
            .expect("KVM passes the request through to QEMU");
        assert_eq!(machine(&kvm), "virt,gic-version=3,acpi=off,mte=on");
    }

    #[test]
    fn mte_off_under_tcg_drops_it() {
        let resolved = resolve_mte_session(VmArch::Aarch64, "tcg", Some(VmMte::Off), None)
            .expect("an aarch64 TCG session without tag storage resolves");
        assert!(!resolved.mte);
        assert_eq!(machine(&resolved), "virt,gic-version=3,acpi=off");
    }

    #[test]
    fn mte_on_for_riscv_is_refused() {
        for arch in [VmArch::Riscv64, VmArch::X86_64] {
            let error = resolve_mte_session(arch, "tcg", Some(VmMte::On), None)
                .expect_err("only the aarch64 machine has allocation-tag storage");
            assert!(
                matches!(error, VmConfigError::MteUnavailable { .. }),
                "unexpected error for {arch:?}: {error}"
            );
            let default =
                resolve_mte_session(arch, "tcg", None, None).expect("a default session resolves");
            assert!(!default.mte, "{arch:?}");
        }
    }

    #[test]
    fn mte_on_with_memory_hotplug_is_refused() {
        for memory in ["2G,slots=4,maxmem=8G", "2G,maxmem=8G"] {
            let error = resolve_mte_session(VmArch::Aarch64, "tcg", Some(VmMte::On), Some(memory))
                .expect_err("QEMU disables memory hotplug with tag storage");
            assert!(
                matches!(error, VmConfigError::MteWithMemoryHotplug { .. }),
                "{memory}: {error}"
            );
            let default = resolve_mte_session(VmArch::Aarch64, "tcg", None, Some(memory))
                .expect("an unstated --mte does not refuse");
            assert!(!default.mte, "{memory}");
        }
    }

    #[test]
    fn only_the_aarch64_machines_can_publish_acpi_tables() {
        assert_eq!(
            AARCH64_VIRT_HVF_PROFILE.acpi_machine,
            Some("virt,gic-version=3,acpi=on")
        );
        assert_eq!(
            AARCH64_VIRT_TCG_PROFILE.acpi_machine,
            AARCH64_VIRT_HVF_PROFILE.acpi_machine
        );
        // The riscv64 `virt` machine describes itself with a device
        // tree only, and q35 with ACPI only; neither has a second
        // description for `--acpi` to select.
        assert_eq!(RISCV64_VM_PROFILE.acpi_machine, None);
        assert_eq!(X86_64_VM_PROFILE.acpi_machine, None);
    }

    #[test]
    fn aarch64_profiles_are_modern_virt_only() {
        assert_eq!(AARCH64_VIRT_HVF_PROFILE.arch, VmArch::Aarch64);
        assert_eq!(
            AARCH64_VIRT_HVF_PROFILE.machine,
            "virt,gic-version=3,acpi=off"
        );
        assert_eq!(AARCH64_VIRT_HVF_PROFILE.default_smp, 4);
        assert_eq!(AARCH64_VIRT_HVF_PROFILE.default_accel, &["hvf", "kvm"]);
        assert_eq!(AARCH64_VIRT_HVF_PROFILE.default_cpu, Some("host"));
        assert_eq!(
            AARCH64_VIRT_HVF_PROFILE.boot_artifact,
            VmBootArtifactKind::LimineUefiDiskImage
        );
        assert_eq!(
            AARCH64_VIRT_HVF_PROFILE.network,
            Some(VmNetworkProfile::VirtioMmio)
        );
        assert_eq!(
            AARCH64_VIRT_HVF_PROFILE.boot_disk,
            Some(VmBootDiskProfile::VirtioPci)
        );
        assert_eq!(
            AARCH64_VIRT_HVF_PROFILE.data_disk,
            VmDataDiskProfile::VirtioMmio
        );
        assert_eq!(
            AARCH64_VIRT_HVF_PROFILE.host_share,
            Some(VmHostShareProfile::Virtio9pMmio)
        );
        assert_eq!(
            AARCH64_VIRT_HVF_PROFILE.entropy,
            VmEntropyProfile::VirtioRngMmio
        );
        assert_eq!(
            AARCH64_VIRT_TCG_PROFILE.entropy,
            VmEntropyProfile::VirtioRngMmio
        );
        assert_eq!(
            AARCH64_VIRT_TCG_PROFILE.machine,
            AARCH64_VIRT_HVF_PROFILE.machine
        );
        assert_eq!(AARCH64_VIRT_TCG_PROFILE.default_accel, &["tcg"]);
        assert_eq!(AARCH64_VIRT_TCG_PROFILE.default_cpu, Some("max"));
        assert_eq!(AARCH64_VIRT_TCG_PROFILE.default_smp, 4);
        assert_ne!(AARCH64_VIRT_HVF_PROFILE.machine, "sbsa-ref");
        assert!(!AARCH64_VIRT_HVF_PROFILE.machine.contains("raspi"));
    }

    /// Emulation is a choice, never a fallback. When the caller names no
    /// accelerator and the host provides none of the profile's, the
    /// error has to name every check that refused and how to ask for the
    /// emulator on purpose — a lane that silently dropped to TCG
    /// reported HVF numbers that were TCG numbers for weeks (#118).
    #[test]
    fn no_native_accelerator_names_every_failed_check() {
        let error = NoNativeAccelerator {
            arch: "aarch64",
            checks: vec![
                AcceleratorUnavailable::HvfHostOs { host_os: "linux" },
                AcceleratorUnavailable::KvmNodeMissing,
            ],
        }
        .to_string();
        assert!(error.contains("aarch64 profile"), "{error}");
        assert!(
            error.contains("needs a macOS host and this one runs linux"),
            "{error}"
        );
        assert!(
            error.contains("needs /dev/kvm and this host has no such node"),
            "{error}"
        );
        assert!(error.contains("pass `--accel tcg`"), "{error}");
    }

    /// A profile that names no native accelerator leaves the choice to
    /// QEMU instead of failing: nothing runs riscv64 natively here, so
    /// that profile never asked for an accelerator in the first place.
    #[test]
    fn a_profile_without_a_native_accelerator_resolves_to_nothing() {
        assert_eq!(
            default_accel(&RISCV64_VM_PROFILE).expect("riscv64 names no native accelerator"),
            None
        );
    }

    /// The host-architecture check runs ahead of any device probe, so an
    /// accelerator asked for on the wrong host says so rather than
    /// blaming a node that could never have helped.
    #[test]
    fn a_foreign_host_architecture_is_named_before_any_device_probe() {
        let error = probe_accel(VmArch::Riscv64, "kvm")
            .expect_err("no host these tests run on executes riscv64 natively");
        assert!(
            matches!(
                error,
                AcceleratorUnavailable::HostArchitecture {
                    accelerator: "kvm",
                    required: "riscv64",
                    ..
                }
            ),
            "unexpected check: {error}"
        );
    }

    #[test]
    fn riscv64_profile_matches_qemu_first_baseline() {
        assert_eq!(RISCV64_VM_PROFILE.arch, VmArch::Riscv64);
        assert_eq!(RISCV64_VM_PROFILE.machine, "virt,acpi=off");
        assert_eq!(RISCV64_VM_PROFILE.default_memory, DEFAULT_RISCV_MEMORY);
        assert_eq!(
            RISCV64_VM_PROFILE.boot_artifact,
            VmBootArtifactKind::LimineUefiDiskImage
        );
        assert_eq!(
            RISCV64_VM_PROFILE.network,
            Some(VmNetworkProfile::VirtioMmio)
        );
        assert_eq!(
            RISCV64_VM_PROFILE.boot_disk,
            Some(VmBootDiskProfile::VirtioPci)
        );
        assert_eq!(RISCV64_VM_PROFILE.data_disk, VmDataDiskProfile::VirtioMmio);
        assert_eq!(
            RISCV64_VM_PROFILE.host_share,
            Some(VmHostShareProfile::Virtio9pMmio)
        );
        assert_eq!(
            RISCV64_VM_PROFILE.watchdog,
            Some(VmWatchdogProfile::I6300Esb)
        );
        assert_eq!(RISCV64_VM_PROFILE.entropy, VmEntropyProfile::VirtioRngMmio);
    }

    #[test]
    fn x86_64_profile_matches_qemu_first_baseline() {
        assert_eq!(X86_64_VM_PROFILE.arch, VmArch::X86_64);
        assert_eq!(X86_64_VM_PROFILE.machine, "q35");
        assert_ne!(X86_64_VM_PROFILE.machine, "pc");
        assert!(!X86_64_VM_PROFILE.machine.contains("i440fx"));
        assert_eq!(
            X86_64_VM_PROFILE.boot_artifact,
            VmBootArtifactKind::LimineUefiDiskImage
        );
        assert_eq!(X86_64_VM_PROFILE.network, Some(VmNetworkProfile::VirtioPci));
        assert_eq!(
            X86_64_VM_PROFILE.boot_disk,
            Some(VmBootDiskProfile::VirtioPci)
        );
        assert_eq!(X86_64_VM_PROFILE.data_disk, VmDataDiskProfile::VirtioPci);
        assert_eq!(
            X86_64_VM_PROFILE.host_share,
            Some(VmHostShareProfile::Virtio9pPci)
        );
        assert_eq!(
            X86_64_VM_PROFILE.watchdog,
            Some(VmWatchdogProfile::I6300Esb)
        );
        assert_eq!(X86_64_VM_PROFILE.entropy, VmEntropyProfile::VirtioRngPci);
    }

    /// Only the x86 machines build the ACPI table the device publishes
    /// through, so only the x86 profile attaches it.
    #[test]
    fn only_the_x86_profile_attaches_the_vm_generation_id() {
        const {
            assert!(X86_64_VM_PROFILE.vm_generation_id);
            assert!(!AARCH64_VIRT_HVF_PROFILE.vm_generation_id);
            assert!(!AARCH64_VIRT_TCG_PROFILE.vm_generation_id);
            assert!(!RISCV64_VM_PROFILE.vm_generation_id);
        }
        assert_eq!(
            rendered(configure_vm_generation_id),
            ["-device", "vmgenid,guid=auto"]
        );
    }

    /// A `vm` invocation with nothing but its defaults, for tests that
    /// only care about one option.
    #[test]
    fn a_build_resolves_without_an_accelerator() {
        // A build boots nothing, so it must resolve on a host that has no
        // accelerator for the target (#179). Pick whichever architecture
        // this host cannot accelerate; a host that accelerates all three
        // has nothing to prove here.
        let Some(arch) = [VmArch::X86_64, VmArch::Aarch64, VmArch::Riscv64]
            .into_iter()
            .find(|arch| default_accel(arch.profile()).is_err())
        else {
            return;
        };
        let mut command = minimal_command();
        command.arch = arch;
        let spec = resolve_build(&command, &VmConfigFile::default(), None)
            .expect("a build needs no accelerator");
        assert_eq!(spec.profile.arch, arch);
        assert_eq!(spec.kind, KernelBuildProfile::Debug);
    }

    /// A merged profile of the pinned toolchain's format, as
    /// `llvm-profdata merge` writes one: the magic, the version word, and
    /// nothing the header check reads past.
    fn pinned_profile(directory: &Path) -> PathBuf {
        let path = directory.join("helios-kernel.profdata");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x8169_666f_7270_6cffu64.to_le_bytes());
        bytes.extend_from_slice(&(14u64 | 1 << 56).to_le_bytes());
        fs::write(&path, bytes).expect("writing the profile header");
        path
    }

    #[test]
    fn a_profile_use_build_is_release_reading_that_profile() {
        let directory = tempfile::tempdir().expect("a temporary directory for the profile");
        let profile = pinned_profile(directory.path());
        let mut command = minimal_command();
        command.profile_use = Some(profile.clone());
        let spec = resolve_build(&command, &VmConfigFile::default(), None)
            .expect("a profile of the pinned format builds");
        assert_eq!(spec.kind, KernelBuildProfile::ProfileUse);
        assert_eq!(spec.kind.directory(), "profile-use");
        assert!(spec.kind.optimised(), "PGO is an optimised build");
        assert!(
            !spec.kind.instrumented(),
            "it consumes counters, it does not emit them"
        );
        assert_eq!(
            spec.profile_use.as_ref().map(KernelProfileUse::path),
            Some(
                profile
                    .canonicalize()
                    .expect("the profile exists")
                    .as_path()
            ),
        );
    }

    #[test]
    fn only_measured_and_shipped_kernel_profiles_are_audited_for_legacy_encoding() {
        assert!(KernelBuildProfile::Release.audited_for_legacy_encoding());
        assert!(KernelBuildProfile::ProfileUse.audited_for_legacy_encoding());
        assert!(!KernelBuildProfile::Debug.audited_for_legacy_encoding());
        assert!(!KernelBuildProfile::KernelDebug.audited_for_legacy_encoding());
        assert!(!KernelBuildProfile::ProfileGenerate.audited_for_legacy_encoding());
    }

    /// The arguments a built cargo invocation carries, as strings.
    fn cargo_arguments(command: &Command) -> Vec<String> {
        command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    /// Every optimised kernel carries the DWARF an instruction profile is
    /// named from, through rustflags so that the build's `-C metadata`,
    /// and with it the image's code, stays what it is without them; a
    /// debug kernel is left to its own profile.
    #[test]
    fn only_optimised_kernels_take_their_debuginfo_from_rustflags() {
        let flags = kernel_debuginfo_rustflags(&X86_64_VM_PROFILE);
        assert_eq!(
            flags,
            "target.\"x86_64-helios-none\".rustflags=\
             [\"-C\", \"debuginfo=limited\", \"-C\", \"strip=none\"]"
        );
        let build = |kind| KernelBuildSpec {
            profile: &X86_64_VM_PROFILE,
            kind,
            profile_use: None,
            kernel_features: Vec::new(),
            boot_programs: Vec::new(),
            guest_programs_profile: None,
            prebuilt_wasm: None,
            skip_kernel_build: false,
            no_compiler_plugin: true,
            root_secret_key: None,
            bootfs_root: None,
            init_wasm: None,
            components: None,
            accounts_policy: None,
            no_host_accounts: false,
            console_shell: false,
        };
        let root = Path::new("/checkout");
        for kind in [
            KernelBuildProfile::Release,
            KernelBuildProfile::ProfileGenerate,
            KernelBuildProfile::ProfileUse,
        ] {
            let arguments = cargo_arguments(&kernel_build_command(root, &build(kind)));
            assert!(
                arguments
                    .windows(2)
                    .any(|pair| pair[0] == "--config" && pair[1] == flags),
                "{kind:?}: {arguments:?}"
            );
        }
        for kind in [KernelBuildProfile::Debug, KernelBuildProfile::KernelDebug] {
            let arguments = cargo_arguments(&kernel_build_command(root, &build(kind)));
            assert!(!arguments.contains(&flags), "{kind:?}: {arguments:?}");
        }
    }

    /// The aarch64 kernel's `-Zbranch-protection` and the x86-64 kernel's
    /// custom target spec both forbid the precompiled `core`, `alloc` and
    /// `compiler_builtins`, so those builds rebuild them while riscv64 uses
    /// the sysroot.
    #[test]
    fn only_aarch64_and_x86_64_kernels_rebuild_the_standard_crates() {
        assert_eq!(
            VmArch::Aarch64.build_std_arguments(),
            ["-Zbuild-std=core,alloc"]
        );
        assert!(VmArch::Riscv64.build_std_arguments().is_empty());
        assert_eq!(
            VmArch::X86_64.build_std_arguments(),
            ["-Zbuild-std=core,alloc", "-Zjson-target-spec"]
        );

        let root = Path::new("/checkout");
        for arch in [VmArch::Aarch64, VmArch::Riscv64, VmArch::X86_64] {
            for kind in [
                KernelBuildProfile::Debug,
                KernelBuildProfile::Release,
                KernelBuildProfile::ProfileGenerate,
            ] {
                let build = KernelBuildSpec {
                    profile: arch.profile(),
                    kind,
                    profile_use: None,
                    kernel_features: Vec::new(),
                    boot_programs: Vec::new(),
                    guest_programs_profile: None,
                    prebuilt_wasm: None,
                    skip_kernel_build: false,
                    no_compiler_plugin: true,
                    root_secret_key: None,
                    bootfs_root: None,
                    init_wasm: None,
                    components: None,
                    accounts_policy: None,
                    no_host_accounts: false,
                    console_shell: false,
                };
                let arguments = cargo_arguments(&kernel_build_command(root, &build));
                assert_eq!(
                    arguments.contains(&"-Zbuild-std=core,alloc".to_owned()),
                    matches!(arch, VmArch::Aarch64 | VmArch::X86_64),
                    "{arch:?} {kind:?}: {arguments:?}"
                );
                assert_eq!(
                    arguments.contains(&"-Zjson-target-spec".to_owned()),
                    arch == VmArch::X86_64,
                    "{arch:?} {kind:?}: {arguments:?}"
                );
            }
        }
    }

    /// A named profile and the release profile are both `profile-use`
    /// builds, and one cargo profile is one output directory: without a
    /// directory of its own the named build overwrites the release
    /// kernel, or is overwritten by it, and a paired run boots one file
    /// twice. That is what run 34437890235 did — `images 'helios' and
    /// 'helios-baseline' are the same guest build … profile-use/helios
    /// and … profile-use/helios` — and #327 is that the two columns get
    /// two locations.
    #[test]
    fn a_named_profile_builds_beside_the_release_kernel_and_not_over_it() {
        let directory = tempfile::tempdir().expect("a temporary directory for the profile");
        let profile = pinned_profile(directory.path());
        let mut command = minimal_command();
        command.profile_use = Some(profile.clone());
        let named = resolve_build(&command, &VmConfigFile::default(), None)
            .expect("a profile of the pinned format builds");
        // The same profile as the release kernel's, so that what tells
        // the two builds apart is how the profile was asked for and
        // nothing about the file.
        let release = KernelBuildSpec {
            profile_use: Some(KernelProfileUse::Fetched(
                profile.canonicalize().expect("the profile exists"),
            )),
            ..named.clone()
        };
        let root = Path::new("/checkout");

        assert_eq!(
            release.target_dir(root),
            KernelTargetDir::Workspace(root.join("target")),
            "the release kernel is the checkout's own"
        );
        let KernelTargetDir::Keyed(keyed) = named.target_dir(root) else {
            panic!("a profile named on the command line builds in a directory of its own");
        };
        assert!(
            keyed.starts_with(root.join("target").join(NAMED_PROFILE_KERNELS)),
            "{}",
            keyed.display()
        );
        assert_ne!(
            named.kernel_path().expect("workspace root must resolve"),
            release.kernel_path().expect("workspace root must resolve"),
            "the two columns of a PGO pairing boot two files"
        );

        let arguments = cargo_arguments(&kernel_build_command(root, &named));
        assert!(
            arguments
                .windows(2)
                .any(|pair| pair[0] == "--target-dir" && Path::new(&pair[1]) == keyed),
            "{arguments:?}"
        );
        assert!(
            !cargo_arguments(&kernel_build_command(root, &release))
                .contains(&"--target-dir".to_owned()),
            "the release kernel is where cargo puts it by default"
        );
    }

    /// One profile weighed against another is the whole point of naming
    /// one, so two of them are two kernels rather than one directory
    /// rebuilt — and a kernel is only as good as the profile behind it,
    /// so a directory that answered for both would hand cargo a
    /// fingerprint it cannot tell apart, the profile's bytes being
    /// nothing cargo reads.
    #[test]
    fn two_named_profiles_are_two_kernels() {
        let directory = tempfile::tempdir().expect("a temporary directory for the profiles");
        let collections = ["older", "newer"].map(|name| {
            let collection = directory.path().join(name);
            fs::create_dir_all(&collection).expect("a directory for the collection");
            collection
        });
        let [older, newer] = collections.map(|collection| pinned_profile(&collection));
        // Past the sixteen bytes the header check reads, so the two are
        // the same kind of profile carrying different counts.
        let mut counts = fs::read(&newer).expect("the profile was just written");
        counts.push(0xa5);
        fs::write(&newer, counts).expect("rewriting the newer profile");
        let build = |profile: PathBuf| {
            let mut command = minimal_command();
            command.profile_use = Some(profile);
            resolve_build(&command, &VmConfigFile::default(), None)
                .expect("a profile of the pinned format builds")
        };
        let root = Path::new("/checkout");

        assert_ne!(
            build(older).target_dir(root),
            build(newer).target_dir(root),
            "two profiles are two kernels"
        );
    }

    #[test]
    fn a_release_build_of_the_measured_target_refuses_an_empty_store() {
        let directory = tempfile::tempdir().expect("a temporary checkout");
        let store = KernelProfileStore::new(directory.path());
        let error = release_kernel_profile(&X86_64_VM_PROFILE, &store, false)
            .expect_err("a release kernel of the measured target is built against a profile");
        assert!(
            matches!(error, VmConfigError::ReleaseKernelProfile { .. }),
            "{error}"
        );
        assert!(
            error.to_string().contains(helios_profdata::FETCH_COMMAND),
            "the refusal says how to fill the store: {error}"
        );
    }

    #[test]
    fn the_plain_control_reads_no_profile_and_needs_no_store() {
        let directory = tempfile::tempdir().expect("a temporary checkout");
        let store = KernelProfileStore::new(directory.path());
        assert_eq!(
            release_kernel_profile(&X86_64_VM_PROFILE, &store, true)
                .expect("the control is built without a profile, whatever the store holds"),
            None,
        );
    }

    #[test]
    fn the_plain_control_is_refused_where_the_release_kernel_is_already_plain() {
        let directory = tempfile::tempdir().expect("a temporary checkout");
        let store = KernelProfileStore::new(directory.path());
        let error = release_kernel_profile(&RISCV64_VM_PROFILE, &store, true)
            .expect_err("a target whose release build reads no profile has no separate control");
        assert!(
            matches!(
                error,
                VmConfigError::WithoutKernelProfileOnPlainTarget { .. }
            ),
            "{error}"
        );
    }

    #[test]
    fn a_release_build_of_another_target_reads_no_profile() {
        let directory = tempfile::tempdir().expect("a temporary checkout");
        let store = KernelProfileStore::new(directory.path());
        for profile in [&RISCV64_VM_PROFILE, &AARCH64_VIRT_HVF_PROFILE] {
            assert_eq!(
                release_kernel_profile(profile, &store, false)
                    .expect("a target whose releases carry no profile needs no store"),
                None,
            );
        }
    }

    #[test]
    fn a_release_build_of_the_measured_target_reads_the_fetched_profile() {
        let directory = tempfile::tempdir().expect("a temporary checkout");
        let store = KernelProfileStore::new(directory.path());
        let tag = "helios-v0.1.0";
        let stored = store
            .profile_path(tag)
            .expect("a tag that keys a directory");
        fs::create_dir_all(stored.parent().expect("the tag's directory"))
            .expect("creating the tag's directory");
        pinned_profile(stored.parent().expect("the tag's directory"));
        store
            .publish(&helios_profdata::FetchedProfile::Release {
                repository: helios_profdata::RELEASE_REPOSITORY.to_owned(),
                tag: tag.to_owned(),
            })
            .expect("recording the profile in force");
        let profile = release_kernel_profile(&X86_64_VM_PROFILE, &store, false)
            .expect("the store holds a profile of the pinned format")
            .expect("the measured target reads it");
        assert_eq!(
            profile,
            stored.canonicalize().expect("the stored profile exists")
        );
    }

    #[test]
    fn the_profile_use_flags_name_the_profile_and_keep_a_gap_a_warning() {
        let directory = tempfile::tempdir().expect("a temporary directory for the profile");
        let profile = pinned_profile(directory.path());
        let flags = profile_use_rustflags(&X86_64_VM_PROFILE, &profile);
        assert!(
            flags.starts_with("target.\"x86_64-helios-none\".rustflags="),
            "{flags}"
        );
        assert!(
            flags.contains(&format!("\"profile-use={}\"", profile.display())),
            "{flags}"
        );
        assert!(flags.contains("-pgo-warn-missing-function"), "{flags}");
        assert!(
            flags.contains("-disable-vp=true"),
            "the collection turns value profiling off and the use side has to agree: {flags}"
        );
    }

    /// A `-pgo-warn-missing-function` line as rustc prints it under
    /// `CARGO_TERM_COLOR=always`, which is how the suite lanes run: the
    /// level and the line's end carry colour the pipe cannot strip.
    const PGO_WARNING: &str = "\u{1b}[1m\u{1b}[33mwarning\u{1b}[0m\u{1b}[1m: helios_kernel.780e493b13e04ad8-cgu.08: no profile data available for function _RNvXNtB5_6kernel4main Hash = 742261418966908927 up to 0 count discarded\u{1b}[0m";

    #[test]
    fn an_uncovered_warning_names_its_crate_in_the_codegen_unit() {
        assert_eq!(
            pgo_uncovered_parts(&strip_ansi_codes(PGO_WARNING)),
            Some((
                "helios_kernel".to_owned(),
                "_RNvXNtB5_6kernel4main".to_owned()
            ))
        );
        // The hash between crate and `-cgu` is not fixed-width; run
        // 34443906698's log carries `cranelift_bforest.ba39053f92a566e`.
        let short_hash = "warning: cranelift_bforest.ba39053f92a566e-cgu.0: no profile data available for function _RNvY Hash = 451 up to 0 count discarded";
        assert_eq!(
            pgo_uncovered_parts(short_hash),
            Some(("cranelift_bforest".to_owned(), "_RNvY".to_owned()))
        );
        // A prefix that fits no CGU shape is counted under itself rather
        // than dropped: it is still one uncovered function.
        let odd = "warning: something-else: no profile data available for function _RNvZ Hash = 1 up to 0 count discarded";
        assert_eq!(
            pgo_uncovered_parts(odd),
            Some(("something-else".to_owned(), "_RNvZ".to_owned()))
        );
        assert!(pgo_uncovered_parts("warning: unused variable `x`").is_none());
        assert!(pgo_uncovered_parts("    Finished `release` profile").is_none());
    }

    #[test]
    fn the_missing_function_flood_leaves_the_log_and_the_rest_stays() {
        let stderr = format!(
            "   Compiling helios-kernel v0.1.0\n{PGO_WARNING}\n\n\
             warning: target feature `soft-float` cannot be disabled\n\n\
             warning: wasmtime.abcdef1234-cgu.0: no profile data available for function _RNvYbar Hash = 9 up to 0 count discarded\n\n\
             warning: `helios-kernel` (lib) generated 2 warnings\n\
             error: something failed elsewhere\n    Finished `profile-use` profile\n"
        );
        let mut forwarded = Vec::new();
        let uncovered = filter_pgo_stderr("building kernel", stderr.as_bytes(), &mut forwarded)
            .expect("the captured stderr drains");
        assert_eq!(uncovered.lines.len(), 2, "{:?}", uncovered.lines);
        assert_eq!(uncovered.symbols["_RNvXNtB5_6kernel4main"], "helios_kernel");
        assert_eq!(uncovered.symbols["_RNvYbar"], "wasmtime");
        let log = String::from_utf8(forwarded).expect("forwarded output is UTF-8");
        assert!(!log.contains("no profile data"), "{log}");
        for kept in [
            "Compiling helios-kernel",
            "soft-float",
            "generated 2 warnings",
            "error: something failed elsewhere",
            "Finished",
        ] {
            assert!(log.contains(kept), "{kept} missing from {log}");
        }
        // The blank line belonging to a redirected warning went with it;
        // the one belonging to the forwarded warning stayed.
        assert_eq!(log.lines().filter(|line| line.is_empty()).count(), 1);
    }

    /// A build's warnings, its kernel image's functions, and the
    /// coverage they add up to, for the list-file and summary tests.
    fn coverage_fixture() -> (PgoUncovered, KernelFunctions, PgoCoverage) {
        let uncovered = PgoUncovered {
            lines: [
                "warning: wasmtime.abcdef-cgu.0: no profile data available for function _RNvA Hash = 1 up to 0 count discarded",
                "warning: helios_kernel.ab-cgu.08: no profile data available for function _RNvB Hash = 2 up to 0 count discarded",
                "warning: wasmtime.abcdef-cgu.0: no profile data available for function _RNvC Hash = 3 up to 0 count discarded",
                "warning: helios_kernel.ab-cgu.08: no profile data available for function _RNvD Hash = 4 up to 0 count discarded",
                // One function warned in two codegen units is still one
                // uncovered function, and a warning for a function the linker
                // dropped is listed without counting against the image.
                "warning: wasmtime.abcdef-cgu.1: no profile data available for function _RNvA Hash = 5 up to 0 count discarded",
                "warning: wasmtime.abcdef-cgu.1: no profile data available for function _RNvStripped Hash = 6 up to 0 count discarded",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            symbols: [
                ("_RNvA", "wasmtime"),
                ("_RNvB", "helios_kernel"),
                ("_RNvC", "wasmtime"),
                ("_RNvD", "helios_kernel"),
                ("_RNvStripped", "wasmtime"),
            ]
            .into_iter()
            .map(|(symbol, krate)| (symbol.to_owned(), krate.to_owned()))
            .collect(),
        };
        let functions = KernelFunctions {
            total: 6,
            names: ["_RNvA", "_RNvB", "_RNvC", "_RNvD", "_RNvE", "_RNvF"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        };
        let coverage = uncovered.coverage(&functions);
        assert_eq!(
            (
                coverage.uncovered,
                coverage.functions,
                coverage.per_crate.len()
            ),
            (4, 6, 2)
        );
        (uncovered, functions, coverage)
    }

    #[test]
    fn the_uncovered_list_lands_beside_the_kernel_and_carries_the_counts() {
        let directory = tempfile::tempdir().expect("a temporary target directory");
        let kernel = directory.path().join("profile-use").join("helios-kernel");
        fs::create_dir_all(kernel.parent().expect("the kernel's directory"))
            .expect("the build directory cargo made");
        let (uncovered, _functions, coverage) = coverage_fixture();
        let profile = Path::new("/checkout/target/profiles/run-1/helios-kernel.profdata");
        let list = write_pgo_uncovered(profile, &kernel, &uncovered, &coverage)
            .expect("a directory that exists takes the list");
        assert_eq!(
            list,
            directory
                .path()
                .join("profile-use/helios-kernel.pgo-uncovered.txt")
        );
        let document = fs::read_to_string(&list).expect("the list was written");
        assert!(
            document.starts_with(
                "# uncovered: 4 of 6 functions (66.7%)\n# warnings emitted: 6 in 2 crates\n"
            ),
            "{document}"
        );
        assert!(document.contains("# wasmtime: 2\n"), "{document}");
        assert!(document.contains("# helios_kernel: 2\n"), "{document}");
        // Every warning is listed, dead-stripped functions included.
        assert_eq!(
            document
                .lines()
                .filter(|line| !line.starts_with('#'))
                .count(),
            6,
            "{document}"
        );
    }

    #[test]
    fn the_summary_line_carries_the_counts_the_total_and_the_list_path() {
        let (_uncovered, _functions, coverage) = coverage_fixture();
        let summary = coverage.summary(Path::new("/t/profile-use/helios.pgo-uncovered.txt"));
        assert_eq!(
            summary,
            "pgo uncovered functions: 4 of 6 (66.7%) in 2 crates (helios_kernel 2, wasmtime 2); \
             full list: /t/profile-use/helios.pgo-uncovered.txt"
        );
        // A fully-covered build reads as zero of a total, with no empty
        // crate list trailing it.
        let summary = PgoCoverage {
            functions: 40000,
            uncovered: 0,
            per_crate: BTreeMap::new(),
        }
        .summary(Path::new("/t/profile-use/helios.pgo-uncovered.txt"));
        assert_eq!(
            summary,
            "pgo uncovered functions: 0 of 40000 (0.0%) in 0 crates; \
             full list: /t/profile-use/helios.pgo-uncovered.txt"
        );
    }

    #[test]
    fn the_function_count_is_the_defined_text_symbols() {
        let mut elf = object::write::Object::new(
            object::BinaryFormat::Elf,
            object::Architecture::X86_64,
            object::Endianness::Little,
        );
        let text = elf.section_id(object::write::StandardSection::Text);
        let data = elf.section_id(object::write::StandardSection::Data);
        for name in ["_a", "_b", "_c"] {
            elf.add_symbol(object::write::Symbol {
                name: name.as_bytes().to_vec(),
                value: 0x1000,
                size: 16,
                kind: object::SymbolKind::Text,
                scope: object::SymbolScope::Linkage,
                weak: false,
                section: object::write::SymbolSection::Section(text),
                flags: object::SymbolFlags::None,
            });
        }
        // A data symbol and an undefined import are not functions the
        // image defines, and never counted.
        elf.add_symbol(object::write::Symbol {
            name: b"_data".to_vec(),
            value: 0x2000,
            size: 8,
            kind: object::SymbolKind::Data,
            scope: object::SymbolScope::Linkage,
            weak: false,
            section: object::write::SymbolSection::Section(data),
            flags: object::SymbolFlags::None,
        });
        elf.add_symbol(object::write::Symbol {
            name: b"_undef".to_vec(),
            value: 0,
            size: 0,
            kind: object::SymbolKind::Text,
            scope: object::SymbolScope::Linkage,
            weak: false,
            section: object::write::SymbolSection::Undefined,
            flags: object::SymbolFlags::None,
        });
        let directory = tempfile::tempdir().expect("a temporary directory for the image");
        let kernel = directory.path().join("helios");
        fs::write(&kernel, elf.write().expect("the synthetic image writes"))
            .expect("writing the image");
        let functions = kernel_functions(&kernel).expect("the image parses");
        assert_eq!(functions.total, 3);
        assert_eq!(functions.names, ["_a", "_b", "_c"]);
    }

    #[test]
    fn a_link_time_llvm_suffix_is_stripped_back_off_the_name() {
        assert_eq!(base_name("_RNvB.llvm.4478483301174982385"), "_RNvB");
        assert_eq!(base_name("_RNvB.llvm.abc"), "_RNvB.llvm.abc");
        assert_eq!(base_name("_RNvB.llvm."), "_RNvB.llvm.");
        assert_eq!(base_name("_RNvB"), "_RNvB");
    }

    #[test]
    fn a_profile_from_another_toolchain_is_refused_before_the_build() {
        let directory = tempfile::tempdir().expect("a temporary directory for the profile");
        let path = directory.path().join("stale.profdata");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x8169_666f_7270_6cffu64.to_le_bytes());
        bytes.extend_from_slice(&(9u64 | 1 << 56).to_le_bytes());
        fs::write(&path, bytes).expect("writing the stale profile header");
        let mut command = minimal_command();
        command.profile_use = Some(path);
        let error = resolve_build(&command, &VmConfigFile::default(), None)
            .expect_err("a profile this toolchain cannot read never reaches cargo");
        assert!(matches!(error, VmConfigError::ProfileUse(_)), "{error}");
        assert!(error.to_string().contains("version 9"), "{error}");
        assert!(error.to_string().contains("version 14"), "{error}");
    }

    #[test]
    fn profile_use_and_profile_generate_are_the_two_halves_and_never_one_build() {
        let directory = tempfile::tempdir().expect("a temporary directory for the profile");
        let mut command = minimal_command();
        command.profile_use = Some(pinned_profile(directory.path()));
        command.profile_generate = true;
        let error = resolve_build(&command, &VmConfigFile::default(), None)
            .expect_err("one build cannot both collect a profile and read one");
        assert!(
            matches!(error, VmConfigError::ProfileUseWithOtherProfile),
            "{error}"
        );
    }

    #[test]
    fn a_config_file_profile_use_is_refused_beside_kernel_debug() {
        let mut command = minimal_command();
        command.kernel_debug = true;
        let directory = tempfile::tempdir().expect("a temporary directory for the profile");
        let file = VmConfigFile {
            profile_use: Some(pinned_profile(directory.path())),
            ..VmConfigFile::default()
        };
        let error = resolve_build(&command, &file, None)
            .expect_err("the config file's profile is refused the way the flag's is");
        assert!(
            matches!(error, VmConfigError::ProfileUseWithOtherProfile),
            "{error}"
        );
    }

    #[test]
    fn the_cli_a_build_needs_is_the_one_that_build_compiles() {
        // An optimised kernel build compiles helios-cli --release, and the
        // inspector driving it can be the debug binary `cargo run`
        // produces, so the lookup asks for the profile rather than for
        // whatever shares a directory with it (#217).
        let root = Path::new("/workspace");
        for kind in [
            KernelBuildProfile::Release,
            KernelBuildProfile::ProfileGenerate,
            KernelBuildProfile::ProfileUse,
        ] {
            assert_eq!(
                workspace_helios_cli(root, kind),
                Path::new("/workspace/target/release/helios-cli"),
                "{kind:?}"
            );
        }
        for kind in [KernelBuildProfile::Debug, KernelBuildProfile::KernelDebug] {
            assert_eq!(
                workspace_helios_cli(root, kind),
                Path::new("/workspace/target/debug/helios-cli"),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn a_kernel_image_build_is_given_the_public_root_key_and_never_the_secret() {
        let mut build = KernelBuildSpec {
            profile: &X86_64_VM_PROFILE,
            kind: KernelBuildProfile::Release,
            profile_use: None,
            kernel_features: Vec::new(),
            boot_programs: Vec::new(),
            guest_programs_profile: None,
            prebuilt_wasm: None,
            skip_kernel_build: false,
            no_compiler_plugin: false,
            root_secret_key: Some(PathBuf::from("/run/release/root.key")),
            bootfs_root: None,
            init_wasm: None,
            components: None,
            accounts_policy: None,
            no_host_accounts: false,
            console_shell: false,
        };
        for root_secret_key in [None, build.root_secret_key.clone()] {
            build.root_secret_key = root_secret_key;
            let mut cargo = Command::new("cargo");
            export_trusted_root_public_key(&mut cargo, &build)
                .expect("workspace root must resolve");
            let public = kernel_prebuild_dir(&build)
                .expect("workspace root must resolve")
                .join("helios-root-public.key");
            let envs: Vec<_> = cargo.get_envs().collect();
            assert_eq!(
                envs,
                [(
                    std::ffi::OsStr::new("HELIOS_KERNEL_ROOT_PUBLIC_KEY"),
                    Some(public.as_os_str())
                )]
            );
        }
    }

    fn minimal_command() -> VmCommand {
        VmCommand {
            rpc_transport: None,
            vsock_cid: None,
            arch: VmArch::X86_64,
            debug: false,
            release: false,
            profile_generate: false,
            profile_use: None,
            without_kernel_profile: false,
            kernel_debug: false,
            config: None,
            qemu_bin: None,
            kernel: None,
            bootfs: None,
            root_secret_key: None,
            socket: None,
            serial_stdio: false,
            serial_pty: false,
            no_build: true,
            prebuilt: None,
            prebuilt_run: None,
            prebuilt_ref: None,
            prebuilt_dir: None,
            smp: None,
            max_processors: None,
            memory: None,
            numa_nodes: None,
            numa_distance: None,
            guest_ram: None,
            bios: None,
            baud: None,
            cpu: None,
            // Every caller states its accelerator; these resolve on any
            // host, so they ask for the emulator on purpose.
            accel: Some("tcg".to_owned()),
            shared_dir: None,
            shared_dir_writable: false,
            data_disk_size: None,
            hibernate_disk_size: None,
            resume: None,
            restore: None,
            disks: Vec::new(),
            gdb: None,
            gdb_wait: false,
            monitor: None,
            qmp: None,
            qemu_log: None,
            debug_serial_log: None,
            qemu_trace: Vec::new(),
            qemu_trace_log: None,
            qemu_arg: Vec::new(),
            enable_targets: Vec::new(),
            kill_after_lines: None,
            kernel_features: Vec::new(),
            boot_programs: Vec::new(),
            guest_programs_profile: None,
            no_compiler_plugin: false,
            bootfs_root: None,
            init_wasm: None,
            components: None,
            runtime_dir: None,
            keep_runtime_dir: false,
            acpi: false,
            iommu: false,
            mte: None,
            virtio_packed: false,
            virtio_in_order: false,
            desktop: false,
            gui: false,
            accounts_policy: None,
            no_host_accounts: false,
            console_shell: false,
            display: None,
            renderer: None,
            renderer_hostmem: None,
            audiodev: None,
            tpm: None,
            tpm_state: None,
            network: default_network_args(),
            command: None,
        }
    }

    #[test]
    fn resolve_uses_profile_defaults_without_local_config() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let missing_config = tempdir.path().join("missing-vm.json");
        let command = VmCommand {
            rpc_transport: None,
            vsock_cid: None,
            arch: VmArch::X86_64,
            debug: false,
            release: false,
            profile_generate: false,
            profile_use: None,
            without_kernel_profile: false,
            kernel_debug: false,
            config: Some(missing_config),
            qemu_bin: None,
            kernel: None,
            bootfs: None,
            root_secret_key: None,
            socket: None,
            serial_stdio: false,
            serial_pty: false,
            no_build: true,
            prebuilt: None,
            prebuilt_run: None,
            prebuilt_ref: None,
            prebuilt_dir: None,
            smp: None,
            max_processors: None,
            memory: None,
            numa_nodes: None,
            numa_distance: None,
            guest_ram: None,
            bios: None,
            baud: None,
            cpu: None,
            // Every caller states its accelerator; these resolve on any
            // host, so they ask for the emulator on purpose.
            accel: Some("tcg".to_owned()),
            shared_dir: None,
            shared_dir_writable: false,
            data_disk_size: None,
            hibernate_disk_size: None,
            resume: None,
            restore: None,
            disks: Vec::new(),
            gdb: None,
            gdb_wait: false,
            monitor: None,
            qmp: None,
            qemu_log: None,
            debug_serial_log: None,
            qemu_trace: Vec::new(),
            qemu_trace_log: None,
            qemu_arg: Vec::new(),
            enable_targets: Vec::new(),
            kill_after_lines: None,
            kernel_features: Vec::new(),
            boot_programs: Vec::new(),
            guest_programs_profile: None,
            no_compiler_plugin: false,
            bootfs_root: None,
            init_wasm: None,
            components: None,
            runtime_dir: None,
            keep_runtime_dir: false,
            acpi: false,
            iommu: false,
            mte: None,
            virtio_packed: false,
            virtio_in_order: false,
            desktop: false,
            gui: false,
            accounts_policy: None,
            no_host_accounts: false,
            console_shell: false,
            display: None,
            renderer: None,
            renderer_hostmem: None,
            audiodev: None,
            tpm: None,
            tpm_state: None,
            network: default_network_args(),
            command: None,
        };

        let resolved = resolve(command).expect("VM command resolution must succeed");
        assert_eq!(resolved.profile, &X86_64_VM_PROFILE);
        assert_eq!(resolved.build.kind, KernelBuildProfile::Debug);
        assert_eq!(resolved.smp, DEFAULT_X86_SMP);
        assert_eq!(resolved.memory, DEFAULT_X86_MEMORY);
        assert_eq!(resolved.bios, None);
        assert!(!resolved.desktop);
        assert!(!resolved.gui);
        assert_eq!(resolved.display, VmDisplayBackend::None);
        assert_eq!(
            resolved.kernel,
            repo_root()
                .expect("workspace root must resolve")
                .join("target")
                .join(X86_64_VM_PROFILE.cargo_target)
                .join("debug")
                .join(X86_64_VM_PROFILE.kernel_artifact_name)
        );
    }

    #[test]
    fn resolve_display_backend_respects_gui_host_defaults_and_rejects_none() {
        assert_eq!(
            resolve_display_backend(false, None, "macos").expect("headless default"),
            VmDisplayBackend::None
        );
        assert_eq!(
            resolve_display_backend(false, Some(VmDisplayBackend::Sdl), "linux")
                .expect("explicit display without --gui"),
            VmDisplayBackend::Sdl
        );
        assert_eq!(
            resolve_display_backend(true, None, "macos").expect("macOS --gui default"),
            VmDisplayBackend::Cocoa
        );
        assert_eq!(
            resolve_display_backend(true, None, "linux").expect("Linux --gui default"),
            VmDisplayBackend::Gtk
        );
        assert_eq!(
            resolve_display_backend(true, Some(VmDisplayBackend::Sdl), "macos")
                .expect("--gui honours explicit --display sdl"),
            VmDisplayBackend::Sdl
        );
        assert_eq!(
            resolve_display_backend(true, Some(VmDisplayBackend::Gtk), "macos")
                .expect("--gui honours explicit --display gtk"),
            VmDisplayBackend::Gtk
        );
        let error = resolve_display_backend(true, Some(VmDisplayBackend::None), "macos")
            .expect_err("--gui must reject --display none");
        assert!(
            matches!(error, VmConfigError::GuiWithDisplayNone),
            "{error}"
        );
    }

    #[test]
    fn gui_flag_and_config_imply_desktop_and_reject_display_none() {
        use clap::Parser as _;

        #[derive(clap::Parser)]
        struct VmLine {
            #[command(flatten)]
            command: VmCommand,
        }

        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let missing_config = tempdir.path().join("missing-vm.json");

        let parsed = VmLine::try_parse_from(["helios", "--accel", "tcg", "--gui"])
            .expect("`vm --gui` must parse");
        let resolved = resolve(VmCommand {
            config: Some(missing_config.clone()),
            ..parsed.command
        })
        .expect("--gui resolves");
        assert!(resolved.gui);
        assert!(resolved.desktop);
        assert!(resolved.command.is_none());
        assert_eq!(
            resolved.display,
            VmDisplayBackend::native_for_host(std::env::consts::OS)
        );

        let parsed_shell =
            VmLine::try_parse_from(["helios", "--accel", "tcg", "--gui", "shell", "-c", "ls"])
                .expect("`vm --gui shell` must parse");
        let resolved_shell = resolve(VmCommand {
            config: Some(missing_config.clone()),
            ..parsed_shell.command
        })
        .expect("--gui shell resolves");
        assert!(resolved_shell.gui);
        assert!(resolved_shell.desktop);
        assert!(matches!(
            resolved_shell.command,
            Some(ResolvedVmSessionCommand::Session(SessionCommand::Shell(_)))
        ));

        let parsed_sdl =
            VmLine::try_parse_from(["helios", "--accel", "tcg", "--gui", "--display", "sdl"])
                .expect("`vm --gui --display sdl` must parse");
        let resolved_sdl = resolve(VmCommand {
            config: Some(missing_config.clone()),
            ..parsed_sdl.command
        })
        .expect("--gui --display sdl resolves");
        assert!(resolved_sdl.gui);

        // `--gui` with explicit `--boot-program` auto-includes `compositor` and `console-session`.
        let parsed_gui_subset = VmLine::try_parse_from([
            "helios",
            "--accel",
            "tcg",
            "--gui",
            "--console-shell",
            "--no-host-accounts",
            "--boot-program",
            "nu",
        ])
        .expect("`vm --gui --console-shell --no-host-accounts --boot-program nu` must parse");
        let resolved_gui_subset = resolve(VmCommand {
            config: Some(missing_config.clone()),
            ..parsed_gui_subset.command
        })
        .expect("gui subset resolves");
        assert!(resolved_gui_subset.build.console_shell);
        assert!(resolved_gui_subset.build.no_host_accounts);
        assert!(
            resolved_gui_subset
                .build
                .boot_programs
                .iter()
                .any(|p| p == "compositor")
        );
        assert!(
            resolved_gui_subset
                .build
                .boot_programs
                .iter()
                .any(|p| p == "console-session")
        );

        // `--accounts-policy` and `--no-host-accounts` conflict.
        assert!(
            VmLine::try_parse_from([
                "helios",
                "--accel",
                "tcg",
                "--accounts-policy",
                "/tmp/accounts.postcard",
                "--no-host-accounts",
            ])
            .is_err()
        );
        assert!(resolved_sdl.desktop);
        assert_eq!(resolved_sdl.display, VmDisplayBackend::Sdl);

        let parsed_none =
            VmLine::try_parse_from(["helios", "--accel", "tcg", "--gui", "--display", "none"])
                .expect("`vm --gui --display none` must parse");
        let error = resolve(VmCommand {
            config: Some(missing_config.clone()),
            ..parsed_none.command
        })
        .expect_err("--gui --display none must fail");
        assert!(
            matches!(error, VmConfigError::GuiWithDisplayNone),
            "{error}"
        );

        // Config file `gui: true` combined with `display: "none"` is rejected too.
        let config_path = tempdir.path().join("vm.json");
        fs::write(&config_path, r#"{"gui": true, "display": "none"}"#).expect("write config file");
        let error = resolve(VmCommand {
            config: Some(config_path),
            ..minimal_command()
        })
        .expect_err("config gui=true with display=none must fail");
        assert!(
            matches!(error, VmConfigError::GuiWithDisplayNone),
            "{error}"
        );

        // Without --gui, --desktop keeps --display none by default.
        let desktop_only = resolve(VmCommand {
            desktop: true,
            config: Some(missing_config),
            ..minimal_command()
        })
        .expect("--desktop resolves");
        assert!(!desktop_only.gui);
        assert!(desktop_only.desktop);
        assert_eq!(desktop_only.display, VmDisplayBackend::None);
    }

    #[test]
    fn configure_machine_devices_selects_virtio_vga_or_gpu_by_arch_iommu_and_renderer() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM device test must exist");
        let missing_config = tempdir.path().join("missing-vm.json");
        let artifact = tempdir.path().join("boot.img");
        let data_disk = tempdir.path().join("data.img");

        let device_args_for = |command: VmCommand| {
            let resolved = resolve(VmCommand {
                config: Some(missing_config.clone()),
                ..command
            })
            .expect("VM command must resolve");
            let mut qemu = Command::new("qemu");
            configure_machine_devices(&mut qemu, &resolved, &artifact, &data_disk, None);
            qemu.get_args()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };

        for (label, command) in [
            (
                "x86-64 --desktop",
                VmCommand {
                    arch: VmArch::X86_64,
                    desktop: true,
                    ..minimal_command()
                },
            ),
            (
                "x86-64 --gui",
                VmCommand {
                    arch: VmArch::X86_64,
                    gui: true,
                    ..minimal_command()
                },
            ),
        ] {
            let args = device_args_for(command);
            assert!(
                args.windows(2).any(|pair| pair == ["-vga", "none"]),
                "{label}: expected -vga none in {args:?}"
            );
            assert!(
                args.windows(2)
                    .any(|pair| pair == ["-device", "virtio-vga"]),
                "{label}: expected -device virtio-vga in {args:?}"
            );
        }

        let x86_iommu_args = device_args_for(VmCommand {
            arch: VmArch::X86_64,
            desktop: true,
            iommu: true,
            ..minimal_command()
        });
        assert!(
            x86_iommu_args
                .windows(2)
                .any(|pair| pair == ["-vga", "none"]),
            "x86-64 --iommu: expected -vga none in {x86_iommu_args:?}"
        );
        assert!(
            x86_iommu_args.windows(2).any(|pair| {
                pair == [
                    "-device",
                    "virtio-gpu-pci,disable-legacy=on,iommu_platform=on",
                ]
            }),
            "x86-64 --iommu: expected virtio-gpu-pci in {x86_iommu_args:?}"
        );

        let x86_gl_args = device_args_for(VmCommand {
            arch: VmArch::X86_64,
            renderer: Some(VmGpuRenderer::Gl),
            ..minimal_command()
        });
        assert!(
            x86_gl_args
                .windows(2)
                .any(|pair| pair == ["-device", "virtio-gpu-gl-pci,venus=on,blob=on,hostmem=256M"]),
            "x86-64 --renderer virtio-gpu-gl: expected virtio-gpu-gl-pci in {x86_gl_args:?}"
        );

        let aarch64_args = device_args_for(VmCommand {
            arch: VmArch::Aarch64,
            desktop: true,
            ..minimal_command()
        });
        assert!(
            aarch64_args
                .windows(2)
                .any(|pair| pair == ["-device", "virtio-gpu-device"]),
            "aarch64 --desktop: expected virtio-gpu-device in {aarch64_args:?}"
        );
    }

    #[test]
    fn wait_for_child_exit_returns_when_child_exits() {
        let mut child = Command::new("true")
            .spawn()
            .expect("`true` must spawn for exit-wait test");
        crate::runtime::block_on(wait_for_child_exit(&mut child))
            .expect("waiting on exiting child must succeed");
    }

    /// virtio-iommu can only confine PCI endpoints, so asking for it on
    /// a machine whose virtio devices are memory-mapped is refused
    /// rather than quietly ignored.
    /// A renderer session's aperture is the size it named, or the
    /// default when it named none; a size with no renderer to give it
    /// to is refused rather than dropped.
    #[test]
    fn a_renderer_s_aperture_is_sized_only_for_a_renderer() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let config = tempdir.path().join("missing-vm.json");

        let error = resolve(VmCommand {
            renderer_hostmem: Some("1G".to_owned()),
            config: Some(config.clone()),
            ..minimal_command()
        })
        .expect_err("an aperture without a renderer sizes nothing");
        assert!(matches!(
            error,
            VmConfigError::RendererHostmemWithoutRenderer
        ));

        let resolved = resolve(VmCommand {
            renderer: Some(VmGpuRenderer::Gl),
            config: Some(config.clone()),
            ..minimal_command()
        })
        .expect("a renderer resolves");
        assert_eq!(
            resolved.renderer,
            Some(VmRendererConfig {
                kind: VmGpuRenderer::Gl,
                hostmem: VmRendererConfig::DEFAULT_HOSTMEM.to_owned(),
            })
        );
        assert!(resolved.desktop, "a renderer lives on the desktop's GPU");

        let resolved = resolve(VmCommand {
            renderer: Some(VmGpuRenderer::Gl),
            renderer_hostmem: Some("4G".to_owned()),
            config: Some(config),
            ..minimal_command()
        })
        .expect("a sized renderer resolves");
        assert_eq!(
            resolved.renderer.map(|renderer| renderer.hostmem),
            Some("4G".to_owned())
        );
    }

    /// A renderer session's RAM is a shared memfd of the session's own
    /// size, named as the machine's memory backend, and preallocated
    /// as well when `--guest-ram prealloc` asked for it.
    #[test]
    fn a_renderer_session_s_ram_is_a_shared_memfd() {
        let mut command = watchdog_test_command(VmArch::X86_64);
        command.renderer = Some(VmRendererConfig {
            kind: VmGpuRenderer::Gl,
            hostmem: VmRendererConfig::DEFAULT_HOSTMEM.to_owned(),
        });
        assert_eq!(
            machine_options(&command).to_string(),
            format!("{},memory-backend=guest-ram", machine(&command))
        );
        assert_eq!(
            guest_ram_backend(&command)
                .expect("a renderer session has a backend")
                .to_string(),
            format!(
                "memory-backend-memfd,id=guest-ram,size={},share=on",
                command.memory
            )
        );

        let prealloc_threads = NonZeroUsize::new(4).expect("four is non-zero");
        command.guest_ram = ResolvedGuestRam::Prealloc { prealloc_threads };
        assert_eq!(
            guest_ram_backend(&command)
                .expect("a renderer session has a backend")
                .to_string(),
            format!(
                "memory-backend-memfd,id=guest-ram,size={},share=on,prealloc=on,prealloc-threads=4",
                command.memory
            )
        );
    }

    /// `--guest-ram prealloc` backs guest RAM exactly as the Fedora
    /// baseline does: a `memory-backend-ram` the size of `-m`,
    /// populated by one thread per host processor, named by the machine
    /// as its memory backend (#491).
    #[test]
    fn preallocated_guest_ram_is_the_machines_memory_backend() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let config = tempdir.path().join("missing-vm.json");

        let lazy = resolve(VmCommand {
            config: Some(config.clone()),
            ..minimal_command()
        })
        .expect("a default session resolves");
        assert_eq!(lazy.guest_ram, ResolvedGuestRam::Lazy);
        assert_eq!(
            machine_options(&lazy).to_string(),
            X86_64_VM_PROFILE.machine
        );
        assert_eq!(guest_ram_backend(&lazy), None);

        let resolved = resolve(VmCommand {
            config: Some(config),
            memory: Some("2G".to_owned()),
            guest_ram: Some(VmGuestRam::Prealloc),
            ..minimal_command()
        })
        .expect("a preallocated session resolves");
        let threads = std::thread::available_parallelism()
            .expect("the test host reports its parallelism")
            .get();
        assert_eq!(
            resolved.guest_ram,
            ResolvedGuestRam::Prealloc {
                prealloc_threads: NonZeroUsize::new(threads).expect("parallelism is non-zero"),
            }
        );
        assert_eq!(
            machine_options(&resolved).to_string(),
            "q35,memory-backend=guest-ram"
        );
        assert_eq!(
            guest_ram_backend(&resolved)
                .expect("a preallocated session has a backend")
                .to_string(),
            format!(
                "memory-backend-ram,id=guest-ram,size=2G,prealloc=on,prealloc-threads={threads}"
            )
        );
        assert_eq!(
            serde_json::to_value(resolved.guest_ram).expect("the backing serialises"),
            serde_json::json!({"backing": "prealloc", "prealloc_threads": threads})
        );
    }

    #[test]
    fn a_writable_share_needs_a_directory_to_export() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let config = tempdir.path().join("missing-vm.json");

        let error = resolve(VmCommand {
            shared_dir_writable: true,
            config: Some(config.clone()),
            ..minimal_command()
        })
        .expect_err("a writable share without a directory names nothing");
        assert!(matches!(error, VmConfigError::WritableShareWithoutDir));

        let resolved = resolve(VmCommand {
            shared_dir: Some(tempdir.path().to_path_buf()),
            config: Some(config.clone()),
            ..minimal_command()
        })
        .expect("a share resolves");
        assert_eq!(resolved.shared_dir_access, HostShareAccess::ReadOnly);

        let resolved = resolve(VmCommand {
            shared_dir: Some(tempdir.path().to_path_buf()),
            shared_dir_writable: true,
            config: Some(config),
            ..minimal_command()
        })
        .expect("an explicit writable share resolves");
        assert_eq!(resolved.shared_dir_access, HostShareAccess::ReadWrite);
    }

    /// The `-smp`, NUMA and guest RAM arguments a command resolves to.
    fn cpu_arguments(command: VmCommand) -> Result<Vec<String>, VmConfigError> {
        let resolved = resolve(command)?;
        let mut qemu = Command::new("qemu");
        configure_cpus_and_memory(&mut qemu, &resolved);
        Ok(qemu
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect())
    }

    #[test]
    fn a_two_node_split_reaches_qemu_on_every_architecture() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let config = tempdir.path().join("missing-vm.json");
        let expected = [
            "-smp",
            "4,sockets=2,cores=2,threads=1",
            "-object",
            "memory-backend-ram,id=helios-node0,size=1G",
            "-object",
            "memory-backend-ram,id=helios-node1,size=1G",
            "-numa",
            "node,nodeid=0,memdev=helios-node0,cpus=0-1",
            "-numa",
            "node,nodeid=1,memdev=helios-node1,cpus=2-3",
            "-numa",
            "dist,src=0,dst=1,val=20",
            "-numa",
            "dist,src=1,dst=0,val=20",
        ];
        for (arch, acpi) in [
            (VmArch::X86_64, false),
            (VmArch::Aarch64, false),
            (VmArch::Aarch64, true),
            (VmArch::Riscv64, false),
        ] {
            let arguments = cpu_arguments(VmCommand {
                arch,
                acpi,
                smp: Some(4),
                memory: Some("2G".to_owned()),
                numa_nodes: Some(2),
                numa_distance: Some(20),
                config: Some(config.clone()),
                ..minimal_command()
            })
            .expect("two nodes divide four processors and 2G");
            assert_eq!(arguments, expected, "{arch:?} acpi={acpi}");
        }
    }

    /// `--max-processors` reaches a NUMA machine's `-smp`, and the nodes
    /// split the possible processors, not only the ones present at boot.
    #[test]
    fn numa_nodes_and_max_processors_compose_into_one_machine() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let config = tempdir.path().join("missing-vm.json");
        let arguments = cpu_arguments(VmCommand {
            smp: Some(2),
            max_processors: Some(4),
            memory: Some("2G".to_owned()),
            numa_nodes: Some(2),
            config: Some(config.clone()),
            ..minimal_command()
        })
        .expect("two nodes divide four possible processors and 2G");
        assert_eq!(
            arguments,
            [
                "-smp",
                "2,maxcpus=4,sockets=2,cores=2,threads=1",
                "-object",
                "memory-backend-ram,id=helios-node0,size=1G",
                "-object",
                "memory-backend-ram,id=helios-node1,size=1G",
                "-numa",
                "node,nodeid=0,memdev=helios-node0,cpus=0-1",
                "-numa",
                "node,nodeid=1,memdev=helios-node1,cpus=2-3",
            ]
        );

        let error = resolve(VmCommand {
            smp: Some(2),
            max_processors: Some(3),
            memory: Some("2G".to_owned()),
            numa_nodes: Some(2),
            config: Some(config),
            ..minimal_command()
        })
        .expect_err("two nodes do not split three possible processors");
        let message = error.to_string();
        assert!(
            message.contains("--numa-nodes 2") && message.contains("--max-processors 3"),
            "{message}"
        );
    }

    #[test]
    fn without_numa_nodes_only_smp_is_passed() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let arguments = cpu_arguments(VmCommand {
            smp: Some(4),
            config: Some(tempdir.path().join("missing-vm.json")),
            ..minimal_command()
        })
        .expect("a plain machine resolves");
        assert_eq!(arguments, ["-smp", "4"]);
    }

    /// QEMU refuses a machine memory backend beside `-numa node,memdev=`,
    /// so a preallocated NUMA machine names none and preallocates each
    /// node's backend instead.
    #[test]
    fn preallocated_guest_ram_on_a_numa_machine_backs_each_node() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let resolved = resolve(VmCommand {
            smp: Some(4),
            memory: Some("2G".to_owned()),
            numa_nodes: Some(2),
            guest_ram: Some(VmGuestRam::Prealloc),
            config: Some(tempdir.path().join("missing-vm.json")),
            ..minimal_command()
        })
        .expect("a preallocated two-node machine resolves");
        assert_eq!(
            machine_options(&resolved).to_string(),
            X86_64_VM_PROFILE.machine,
            "the nodes' backends are the machine's RAM"
        );

        let mut qemu = Command::new("qemu");
        configure_cpus_and_memory(&mut qemu, &resolved);
        let backends: Vec<_> = qemu
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .filter(|argument| argument.starts_with("memory-backend-ram"))
            .collect();
        let threads = std::thread::available_parallelism()
            .expect("the test host reports its parallelism")
            .get();
        assert_eq!(
            backends,
            [
                format!(
                    "memory-backend-ram,id=helios-node0,size=1G,prealloc=on,\
                     prealloc-threads={threads}"
                ),
                format!(
                    "memory-backend-ram,id=helios-node1,size=1G,prealloc=on,\
                     prealloc-threads={threads}"
                ),
            ]
        );
    }

    #[test]
    fn numa_flags_that_do_not_describe_a_machine_are_refused() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let config = tempdir.path().join("missing-vm.json");
        let refusals = [
            (Some(3), None, Some(4), "2G", "does not divide --smp"),
            (Some(3), None, Some(6), "2G", "does not divide --memory"),
            (Some(0), None, Some(4), "2G", "must be at least 1"),
            (None, Some(20), Some(4), "2G", "requires --numa-nodes"),
            (Some(1), Some(20), Some(4), "2G", "no pair to describe"),
            (Some(2), Some(10), Some(4), "2G", "is outside 11..=254"),
        ];
        for (nodes, distance, smp, memory, message) in refusals {
            let error = resolve(VmCommand {
                smp,
                memory: Some(memory.to_owned()),
                numa_nodes: nodes,
                numa_distance: distance,
                config: Some(config.clone()),
                ..minimal_command()
            })
            .expect_err("the flags do not describe a NUMA machine");
            assert!(
                error.to_string().contains(message),
                "expected {message:?}, got: {error}"
            );
        }
    }

    #[test]
    fn iommu_enables_virtio_iommu_and_promotes_virtio_devices_to_pci() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let config = tempdir.path().join("missing-vm.json");
        let shared = tempdir.path().join("share");
        fs::create_dir(&shared).expect("shared dir");
        let artifact = tempdir.path().join("boot.img");
        let data_disk = tempdir.path().join("data.img");

        for (arch, acpi) in [
            (VmArch::Aarch64, false),
            (VmArch::Aarch64, true),
            (VmArch::Riscv64, false),
            (VmArch::X86_64, false),
        ] {
            let resolved = resolve(VmCommand {
                arch,
                acpi,
                iommu: true,
                desktop: true,
                shared_dir: Some(shared.clone()),
                config: Some(config.clone()),
                ..minimal_command()
            })
            .unwrap_or_else(|error| {
                panic!("--iommu must resolve on {arch:?} (acpi={acpi}): {error}")
            });
            assert!(resolved.iommu);
            assert_eq!(
                resolved.virtio_devices.access,
                VirtioPlatformAccess::Confined
            );
            if acpi {
                assert!(
                    machine_options(&resolved).to_string().contains("acpi=on"),
                    "expected acpi=on for {arch:?}"
                );
            }

            let mut qemu = Command::new("qemu");
            configure_machine_devices(&mut qemu, &resolved, &artifact, &data_disk, None);
            let args: Vec<String> = qemu
                .get_args()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect();
            let device_args: Vec<&str> = args
                .windows(2)
                .filter(|pair| pair[0] == "-device")
                .map(|pair| pair[1].as_str())
                .collect();

            assert_eq!(
                device_args.first().copied(),
                Some("virtio-iommu-pci"),
                "virtio-iommu-pci must be realised before any confined PCI device ({arch:?})"
            );
            for device in &device_args[1..] {
                if device.starts_with("virtio-") || device.starts_with("vhost-vsock-") {
                    assert!(
                        device.contains("-pci,"),
                        "expected PCI virtio device under --iommu for {arch:?}, got {device}"
                    );
                    assert!(
                        device.contains("disable-legacy=on")
                            && device.contains("iommu_platform=on"),
                        "expected disable-legacy=on,iommu_platform=on on {device} ({arch:?})"
                    );
                }
            }
            assert!(
                device_args
                    .iter()
                    .any(|device| device.starts_with("virtio-net-pci,")),
                "expected virtio-net-pci for {arch:?}: {device_args:?}"
            );
            assert!(
                device_args
                    .iter()
                    .any(|device| device.starts_with("virtio-blk-pci,")
                        && device.contains("serial=helios-data")),
                "expected PCI scratch disk for {arch:?}: {device_args:?}"
            );
            assert!(
                device_args
                    .iter()
                    .any(|device| device.starts_with("virtio-9p-pci,")),
                "expected virtio-9p-pci for {arch:?}: {device_args:?}"
            );
            assert!(
                device_args
                    .iter()
                    .any(|device| device.starts_with("virtio-rng-pci,")),
                "expected virtio-rng-pci for {arch:?}: {device_args:?}"
            );
            assert!(
                device_args
                    .iter()
                    .any(|device| device.starts_with("virtio-serial-pci,")),
                "expected virtio-serial-pci for {arch:?}: {device_args:?}"
            );
            assert!(
                device_args.iter().any(|device| *device
                    == format!("virtconsole,chardev={VIRTIO_CONSOLE_CHARDEV},nr=0")),
                "expected virtconsole port 0 for {arch:?}: {device_args:?}"
            );
            assert!(
                device_args
                    .iter()
                    .any(|device| device.starts_with("virtio-balloon-pci,")),
                "expected virtio-balloon-pci for {arch:?}: {device_args:?}"
            );
            assert!(
                device_args
                    .iter()
                    .any(|device| device.starts_with("virtio-gpu-pci,")),
                "expected virtio-gpu-pci for {arch:?}: {device_args:?}"
            );
            if arch == VmArch::Aarch64 {
                assert!(
                    device_args
                        .iter()
                        .any(|device| device.starts_with("virtio-blk-pci,")
                            && device.contains("drive=bootdisk")
                            && device.contains("iommu_platform=on")),
                    "expected confined PCI bootdisk on aarch64: {device_args:?}"
                );
            }
        }

        // Default non-IOMMU boots on aarch64 and riscv64 stay on MMIO.
        for arch in [VmArch::Aarch64, VmArch::Riscv64] {
            let resolved = resolve(VmCommand {
                arch,
                iommu: false,
                config: Some(config.clone()),
                ..minimal_command()
            })
            .expect("default non-IOMMU boot resolves");
            let mut qemu = Command::new("qemu");
            configure_machine_devices(&mut qemu, &resolved, &artifact, &data_disk, None);
            let args: Vec<String> = qemu
                .get_args()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect();
            assert!(
                args.iter().any(|arg| arg.starts_with("virtio-net-device")),
                "expected default non-IOMMU {arch:?} to stay on virtio-mmio: {args:?}"
            );
            assert!(
                !args.iter().any(|arg| arg == "virtio-iommu-pci"),
                "non-IOMMU boot must not attach virtio-iommu-pci"
            );
            assert!(
                args.iter()
                    .any(|arg| arg == "virtio-serial-device,max_ports=1"),
                "expected default non-IOMMU {arch:?} to attach virtio-serial-device: {args:?}"
            );
        }
    }

    #[test]
    fn virtio_console_device_omitted_for_stdio_and_pty_consoles() {
        let tempdir = tempfile::tempdir().expect("tempdir for virtio-console test must exist");
        let config = tempdir.path().join("missing-vm.json");
        let artifact = tempdir.path().join("boot.img");
        let data_disk = tempdir.path().join("data.img");

        let default_x86 = resolve(VmCommand {
            arch: VmArch::X86_64,
            accel: Some("tcg".to_owned()),
            config: Some(config.clone()),
            ..minimal_command()
        })
        .expect("default x86-64 command resolves");
        let mut qemu = Command::new("qemu");
        configure_machine_devices(&mut qemu, &default_x86, &artifact, &data_disk, None);
        let args: Vec<String> = qemu
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.iter()
                .any(|arg| arg == "virtio-serial-pci,max_ports=1"),
            "expected virtio-serial-pci on default x86-64 boot: {args:?}"
        );
        assert!(
            args.iter()
                .any(|arg| arg == &format!("virtconsole,chardev={VIRTIO_CONSOLE_CHARDEV},nr=0")),
            "expected virtconsole port 0 on default x86-64 boot: {args:?}"
        );

        for (serial_stdio, serial_pty) in [(true, false), (false, true)] {
            let resolved = resolve(VmCommand {
                arch: VmArch::X86_64,
                accel: Some("tcg".to_owned()),
                serial_stdio,
                serial_pty,
                config: Some(config.clone()),
                ..minimal_command()
            })
            .expect("stdio/pty command resolves");
            let mut qemu = Command::new("qemu");
            configure_machine_devices(&mut qemu, &resolved, &artifact, &data_disk, None);
            let args: Vec<String> = qemu
                .get_args()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect();
            assert!(
                !args
                    .iter()
                    .any(|arg| arg.contains("virtio-serial") || arg.contains("virtconsole")),
                "stdio/pty console must not attach virtio-console: {args:?}"
            );
        }
    }

    /// `--tpm swtpm` and `--tpm-state` as a command line spells them, and
    /// the same two keys in the config file.
    #[test]
    fn tpm_flags_and_config_keys_resolve_to_one_tpm() {
        #[derive(clap::Parser)]
        struct VmLine {
            #[command(flatten)]
            command: VmCommand,
        }
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let missing = tempdir.path().join("missing-vm.json");
        let state = tempdir.path().join("tpm-state");
        let path = |path: &Path| path.to_str().expect("tempdir paths are UTF-8").to_owned();
        let line = <VmLine as clap::Parser>::try_parse_from([
            "vm".to_owned(),
            "--arch".to_owned(),
            "x86-64".to_owned(),
            // Named, as every test names it, so this resolves on any host.
            "--accel".to_owned(),
            "tcg".to_owned(),
            "--no-build".to_owned(),
            "--tpm".to_owned(),
            "swtpm".to_owned(),
            "--tpm-state".to_owned(),
            path(&state),
            "--config".to_owned(),
            path(&missing),
        ])
        .expect("--tpm takes a backend and --tpm-state a directory");
        assert_eq!(line.command.tpm, Some(VmTpmBackend::Swtpm));
        let from_flags = resolve(line.command)
            .expect("q35 attaches a TPM")
            .tpm
            .expect("--tpm asks for a TPM");

        let config = tempdir.path().join("vm.json");
        fs::write(
            &config,
            serde_json::json!({ "tpm": "swtpm", "tpm_state": state }).to_string(),
        )
        .expect("the VM config must be writable");
        let from_file = resolve(VmCommand {
            config: Some(config),
            ..minimal_command()
        })
        .expect("q35 attaches a TPM")
        .tpm
        .expect("`tpm` in the config file asks for a TPM");
        assert_eq!(from_flags, from_file);

        let mut qemu = Command::new("true");
        from_file.apply(&mut qemu, "swtpm.sock");
        let arguments: Vec<_> = qemu
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            arguments.last().map(String::as_str),
            Some("tpm-crb,tpmdev=tpm0")
        );
    }

    #[test]
    fn max_processors_adds_maxcpus_to_smp() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let config = tempdir.path().join("missing-vm.json");
        let rendered = |smp, max_processors| {
            let resolved = resolve(VmCommand {
                smp,
                max_processors,
                config: Some(config.clone()),
                ..minimal_command()
            })
            .expect("a maximum at or above --smp resolves");
            smp_argument(resolved.smp, resolved.max_processors)
        };
        assert_eq!(rendered(Some(2), Some(4)), "2,maxcpus=4");
        assert_eq!(rendered(Some(2), None), "2");

        let error = resolve(VmCommand {
            smp: Some(4),
            max_processors: Some(2),
            config: Some(config.clone()),
            ..minimal_command()
        })
        .expect_err("a maximum below --smp is refused");
        assert!(
            matches!(
                error,
                VmConfigError::MaxProcessorsBelowSmp {
                    smp: 4,
                    max_processors: 2
                }
            ),
            "{error}"
        );

        let file = tempdir.path().join("vm.json");
        std::fs::write(&file, r#"{ "smp": 2, "max_processors": 4 }"#)
            .expect("the VM config must be writable");
        let from_file = resolve(VmCommand {
            config: Some(file),
            ..minimal_command()
        })
        .expect("the profile file sets the maximum");
        assert_eq!(
            smp_argument(from_file.smp, from_file.max_processors),
            "2,maxcpus=4"
        );
    }

    /// aarch64 and riscv64 put their TPM on the platform bus; `--tpm-state`
    /// without `--tpm` is still refused before anything is built.
    #[test]
    fn the_tpm_front_end_follows_the_machine() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let config = tempdir.path().join("missing-vm.json");
        for (arch, acpi) in [
            (VmArch::Aarch64, false),
            (VmArch::Aarch64, true),
            (VmArch::Riscv64, false),
        ] {
            let tpm = resolve(VmCommand {
                arch,
                acpi,
                tpm: Some(VmTpmBackend::Swtpm),
                config: Some(config.clone()),
                ..minimal_command()
            })
            .expect("the virt machine attaches a TPM")
            .tpm
            .expect("--tpm asks for a TPM");
            let mut qemu = Command::new("true");
            tpm.apply(&mut qemu, "swtpm.sock");
            assert!(
                qemu.get_args()
                    .any(|argument| argument == "tpm-tis-device,tpmdev=tpm0"),
                "arch={arch:?} acpi={acpi}"
            );
        }
        let error = resolve(VmCommand {
            tpm_state: Some(tempdir.path().join("tpm-state")),
            config: Some(config),
            ..minimal_command()
        })
        .expect_err("a state directory names no TPM by itself");
        assert!(
            matches!(error, VmConfigError::Tpm(VmTpmError::StateWithoutTpm)),
            "{error}"
        );
    }

    /// Every endpoint the unit protects is told to translate; the unit
    /// itself is not one of its own endpoints.
    #[test]
    fn a_confined_machine_marks_only_its_endpoints() {
        let devices = VirtioDeviceProfile {
            ring: VirtioRingLayout::Split,
            completion: VirtioCompletionOrder::Unordered,
            access: VirtioPlatformAccess::Confined,
        };

        let mut endpoint = QemuOptions::new("virtio-blk-pci");
        devices.apply_pci(&mut endpoint);
        assert_eq!(
            endpoint.to_string(),
            "virtio-blk-pci,disable-legacy=on,iommu_platform=on"
        );

        let mut unit = QemuOptions::new("virtio-iommu-pci");
        devices.apply(&mut unit);
        assert_eq!(unit.to_string(), "virtio-iommu-pci");

        // A memory-mapped device is never an endpoint either.
        let mut mmio = QemuOptions::new("virtio-blk-device");
        apply_transport(false, devices, &mut mmio);
        assert_eq!(mmio.to_string(), "virtio-blk-device");
    }

    #[test]
    fn resolve_debug_preset_enables_kernel_debug_workbench() {
        let tempdir =
            tempfile::tempdir().expect("temporary directory for VM config resolution must exist");
        let command = VmCommand {
            rpc_transport: None,
            vsock_cid: None,
            arch: VmArch::X86_64,
            debug: true,
            release: false,
            profile_generate: false,
            profile_use: None,
            without_kernel_profile: false,
            kernel_debug: false,
            config: Some(tempdir.path().join("missing-vm.json")),
            qemu_bin: None,
            kernel: None,
            bootfs: None,
            root_secret_key: None,
            socket: None,
            serial_stdio: false,
            serial_pty: false,
            no_build: true,
            prebuilt: None,
            prebuilt_run: None,
            prebuilt_ref: None,
            prebuilt_dir: None,
            smp: None,
            max_processors: None,
            memory: None,
            numa_nodes: None,
            numa_distance: None,
            guest_ram: None,
            bios: None,
            baud: None,
            cpu: None,
            // Every caller states its accelerator; these resolve on any
            // host, so they ask for the emulator on purpose.
            accel: Some("tcg".to_owned()),
            shared_dir: None,
            shared_dir_writable: false,
            data_disk_size: None,
            hibernate_disk_size: None,
            resume: None,
            restore: None,
            disks: Vec::new(),
            gdb: None,
            gdb_wait: false,
            monitor: None,
            qmp: None,
            qemu_log: None,
            debug_serial_log: None,
            qemu_trace: Vec::new(),
            qemu_trace_log: None,
            qemu_arg: Vec::new(),
            enable_targets: Vec::new(),
            kill_after_lines: None,
            kernel_features: Vec::new(),
            boot_programs: Vec::new(),
            guest_programs_profile: None,
            no_compiler_plugin: false,
            bootfs_root: None,
            init_wasm: None,
            components: None,
            runtime_dir: None,
            keep_runtime_dir: false,
            acpi: false,
            iommu: false,
            mte: None,
            virtio_packed: false,
            virtio_in_order: false,
            desktop: false,
            gui: false,
            accounts_policy: None,
            no_host_accounts: false,
            console_shell: false,
            display: None,
            renderer: None,
            renderer_hostmem: None,
            audiodev: None,
            tpm: None,
            tpm_state: None,
            network: default_network_args(),
            command: None,
        };

        let resolved = resolve(command).expect("VM debug command resolution must succeed");
        assert_eq!(resolved.build.kind, KernelBuildProfile::KernelDebug);
        assert_eq!(resolved.gdb.as_deref(), Some("tcp:127.0.0.1:1234"));
        assert!(resolved.gdb_wait);
        assert!(resolved.keep_runtime_dir);
        assert_eq!(
            resolved.kernel,
            repo_root()
                .expect("workspace root must resolve")
                .join("target")
                .join(X86_64_VM_PROFILE.cargo_target)
                .join("kernel-debug")
                .join(X86_64_VM_PROFILE.kernel_artifact_name)
        );
    }

    #[test]
    #[ignore = "requires qemu and cross-compiled kernels"]
    fn watchdog_self_test_resets_x86_and_riscv() -> Result<(), GuestTestFailure> {
        for arch in [VmArch::X86_64, VmArch::Riscv64] {
            assert_watchdog_reset(arch).map_err(|source| GuestTestFailure::Watchdog {
                arch: arch_label(arch),
                source: Box::new(source),
            })?;
        }
        Ok(())
    }

    /// The aarch64 kernel built with `HELIOS_CFI_SELF_TEST` corrupts a signed
    /// return address on the bootstrap processor once every processor has
    /// started, so a machine that enforces return-address signing panics with
    /// a control-flow violation before the debugger reports that it runs.
    #[test]
    #[ignore = "requires qemu and a cross-compiled aarch64 kernel"]
    fn cfi_self_test_panics_aarch64() -> Result<(), GuestTestFailure> {
        assert_cfi_self_test_panics(&[("HELIOS_CFI_SELF_TEST", "1")])
    }

    /// The aarch64 kernel built with `HELIOS_BTI_SELF_TEST` performs an
    /// indirect call to a non-landing-pad instruction on a guarded kernel text
    /// page once every processor has started, so a machine enforcing BTI
    /// panics with a control-flow violation before the debugger reports that
    /// it runs.
    #[test]
    #[ignore = "requires qemu and a cross-compiled aarch64 kernel"]
    fn bti_self_test_panics_aarch64() -> Result<(), GuestTestFailure> {
        assert_cfi_self_test_panics(&[("HELIOS_BTI_SELF_TEST", "1")])
    }

    fn assert_cfi_self_test_panics(envs: &[(&str, &str)]) -> Result<(), GuestTestFailure> {
        let command = guest_test_command(&AARCH64_VIRT_TCG_PROFILE);
        build_self_test_kernel(&command, envs)?;
        let mut runtime = VmRuntime::spawn(&command)?;
        let socket = runtime
            .socket_path()
            .to_str()
            .ok_or(GuestTestFailure::SocketPathNotUtf8)?
            .to_owned();
        let baud = command.baud;
        let outcome = crate::runtime::block_on(async move {
            let io = crate::serial::open(&socket, baud)
                .await
                .map_err(|source| GuestTestFailure::OpenSerial { source })?;
            let (read, _write) = io.into_split();
            Ok::<_, GuestTestFailure>(crate::ready::wait_for_boot(read).await.map(drop))
        })?;
        runtime.shutdown();
        match outcome {
            Err(crate::ready::BootError::GuestPanicked { report, trailer })
                if report.contains(CFI_VIOLATION_MESSAGE)
                    || trailer.contains(CFI_VIOLATION_MESSAGE) =>
            {
                Ok(())
            }
            Err(other) => Err(GuestTestFailure::NotAControlFlowViolation {
                outcome: other.to_string(),
            }),
            Ok(()) => Err(GuestTestFailure::NotAControlFlowViolation {
                outcome: "the guest booted to the debugger".to_owned(),
            }),
        }
    }

    /// The aarch64 kernel built with `HELIOS_MTE_SELF_TEST` reads into a
    /// `Tag::FREE` redzone through a live-tagged pointer once every processor
    /// has started, so a machine with FEAT_MTE2 enabled panics with a
    /// synchronous tag check fault naming the faulting granule and `0x0` tag.
    #[test]
    #[ignore = "requires qemu and a cross-compiled aarch64 kernel"]
    fn mte_self_test_panics_aarch64() -> Result<(), GuestTestFailure> {
        let mut command = guest_test_command(&AARCH64_VIRT_TCG_PROFILE);
        command.mte = true;
        build_self_test_kernel(&command, &[("HELIOS_MTE_SELF_TEST", "1")])?;
        let mut runtime = VmRuntime::spawn(&command)?;
        let socket = runtime
            .socket_path()
            .to_str()
            .ok_or(GuestTestFailure::SocketPathNotUtf8)?
            .to_owned();
        let baud = command.baud;
        let outcome = crate::runtime::block_on(async move {
            let io = crate::serial::open(&socket, baud)
                .await
                .map_err(|source| GuestTestFailure::OpenSerial { source })?;
            let (read, _write) = io.into_split();
            Ok::<_, GuestTestFailure>(crate::ready::wait_for_boot(read).await.map(drop))
        })?;
        runtime.shutdown();
        match outcome {
            Err(crate::ready::BootError::GuestPanicked { report, trailer })
                if (report.contains(MTE_FAULT_MESSAGE) || trailer.contains(MTE_FAULT_MESSAGE))
                    && (report.contains(MTE_FREE_TAG_MESSAGE)
                        || trailer.contains(MTE_FREE_TAG_MESSAGE)) =>
            {
                Ok(())
            }
            Err(other) => Err(GuestTestFailure::NotATagCheckFault {
                outcome: other.to_string(),
            }),
            Ok(()) => Err(GuestTestFailure::NotATagCheckFault {
                outcome: "the guest booted to the debugger".to_owned(),
            }),
        }
    }

    fn assert_watchdog_reset(arch: VmArch) -> Result<(), GuestTestFailure> {
        let command = watchdog_test_command(arch);
        build_self_test_kernel(
            &command,
            &[
                ("HELIOS_WATCHDOG_SELF_TEST", "1"),
                ("HELIOS_WATCHDOG_TIMEOUT_SECS", WATCHDOG_TIMEOUT_SECS),
                (
                    "HELIOS_WATCHDOG_SELF_TEST_DELAY_MS",
                    WATCHDOG_SELF_TEST_DELAY_MS,
                ),
            ],
        )?;
        let mut runtime = VmRuntime::spawn(&command)?;
        wait_for_stage_occurrences(runtime.socket_path(), DEBUGGER_RUN_STAGE_MARKER, 2)?;
        runtime.shutdown();
        Ok(())
    }

    /// Builds the kernel `command` boots with the self-test environment
    /// `envs` set, after the host tools and the bootfs it needs.
    fn build_self_test_kernel(
        command: &ResolvedVmCommand,
        envs: &[(&str, &str)],
    ) -> Result<(), GuestTestFailure> {
        let profile = command.profile;
        run_step(
            "building helios-cli",
            command
                .build
                .kind
                .host()
                .cargo_build_command(&repo_root()?)
                .arg("-p")
                .arg("helios-cli"),
        )?;
        run_kernel_prebuild(&command.build)?;
        let mut cargo = kernel_build_command(&repo_root()?, &command.build);
        export_trusted_root_public_key(&mut cargo, &command.build)?;
        let status = cargo
            .current_dir(repo_root()?)
            .arg("--target")
            .arg(profile.cargo_target_argument())
            .arg("--bin")
            .arg(profile.kernel_artifact_name)
            .envs(envs.iter().copied())
            .status()
            .map_err(|source| GuestTestFailure::SpawnCargo { source })?;
        if status.success() {
            return Ok(());
        }
        Err(GuestTestFailure::CargoExited { status })
    }

    fn watchdog_test_command(arch: VmArch) -> ResolvedVmCommand {
        guest_test_command(arch.profile())
    }

    /// The debug kernel with only the debugger in its bootfs, booted on
    /// `profile`'s defaults.
    fn guest_test_command(profile: &'static VmProfile) -> ResolvedVmCommand {
        let build = KernelBuildSpec {
            profile,
            kind: KernelBuildProfile::Debug,
            profile_use: None,
            kernel_features: Vec::new(),
            boot_programs: vec![
                "inspector-host".to_owned(),
                "inspector-tls".to_owned(),
                "inspector-worker".to_owned(),
            ],
            guest_programs_profile: None,
            prebuilt_wasm: None,
            skip_kernel_build: false,
            no_compiler_plugin: true,
            root_secret_key: None,
            bootfs_root: None,
            init_wasm: None,
            components: None,
            accounts_policy: None,
            no_host_accounts: false,
            console_shell: false,
        };
        ResolvedVmCommand {
            profile,
            build: build.clone(),
            qemu_bin: PathBuf::from(profile.qemu_bin),
            kernel: build.kernel_path().expect("workspace root must resolve"),
            bootfs: kernel_prebuild_dir(&build)
                .expect("workspace root must resolve")
                .join("helios-bootfs"),
            explicit_kernel: false,
            explicit_bootfs: false,
            uefi_image: None,
            socket: None,
            serial_stdio: false,
            serial_pty: false,
            no_build: true,
            smp: profile.default_smp,
            max_processors: None,
            memory: profile.default_memory.to_owned(),
            numa: None,
            guest_ram: ResolvedGuestRam::Lazy,
            bios: profile.default_bios.map(str::to_owned),
            baud: DEFAULT_BAUD,
            cpu: profile.default_cpu.map(str::to_owned),
            accel: profile
                .default_accel
                .first()
                .map(|value| (*value).to_owned()),
            shared_dir: None,
            shared_dir_access: HostShareAccess::ReadOnly,
            data_disk_bytes: DEFAULT_DATA_DISK_BYTES,
            hibernate_disk_bytes: None,
            resume: false,
            restore: None,
            disks: Vec::new(),
            gdb: None,
            gdb_wait: false,
            monitor: None,
            qmp: None,
            qemu_log: None,
            debug_serial_log: None,
            qemu_trace: Vec::new(),
            qemu_trace_log: None,
            qemu_arg: Vec::new(),
            enable_targets: Vec::new(),
            kill_after_lines: None,
            runtime_dir: None,
            keep_runtime_dir: false,
            acpi: false,
            iommu: false,
            mte: false,
            desktop: false,
            gui: false,
            display: VmDisplayBackend::None,
            renderer: None,
            audiodev: VmAudioDev::None,
            tpm: None,
            needs_qmp: false,
            virtio_devices: VirtioDeviceProfile::default(),
            rpc_transport: VmRpcTransport::Serial,
            vsock_cid: crate::vsock::default_guest_cid(),
            network: default_network(),
            qemu_net: profile.network.map(|device| {
                default_network()
                    .render(
                        device,
                        VirtioDeviceProfile::default(),
                        profile.default_smp,
                        HostPlatform::current(),
                    )
                    .expect("the default user backend renders on every host")
            }),
            command: None,
        }
    }

    #[test]
    #[ignore = "requires qemu, a release riscv guest build, and staged host artifacts"]
    fn exec_path_runs_host_curl_in_riscv_release_vm() -> Result<(), GuestTestFailure> {
        let command = direct_exec_command(VmArch::Riscv64);
        build_vm(&command.build)?;
        let mut runtime = VmRuntime::spawn(&command)?;
        let socket = runtime
            .socket_path()
            .to_str()
            .ok_or(GuestTestFailure::SocketPathNotUtf8)?;
        let identity =
            resolve_vm_client_identity(&command, &crate::ops_cli::GlobalOpsFlags::default())?;
        let client =
            connect_client(socket, DEFAULT_BAUD, true, Some(&identity)).map_err(|source| {
                GuestTestFailure::Connect {
                    purpose: "direct-exec",
                    source,
                }
            })?;

        let curl = crate::runtime::block_on(async {
            crate::runtime::timeout(
                DIRECT_EXEC_TIMEOUT,
                crate::programs::exec(
                    &client,
                    "/host/artifacts/wasi-tools/curl-stripped.wasm",
                    &["http://neverssl.com/".to_owned()],
                ),
            )
            .await
        })
        .ok_or(GuestTestFailure::TimedOut {
            what: "direct curl exec result",
        })??;
        assert_eq!(curl.exit_code, 0, "curl exited non-zero: {curl:?}");
        let curl_stdout = String::from_utf8_lossy(&curl.output.stdout).to_ascii_lowercase();
        assert!(
            curl_stdout.contains("neverssl"),
            "unexpected curl stdout: {}",
            String::from_utf8_lossy(&curl.output.stdout)
        );

        runtime.shutdown();
        Ok(())
    }

    #[test]
    #[ignore = "requires qemu, a release riscv guest build, and staged host artifacts"]
    fn exec_path_runs_host_cpython_in_riscv_release_vm() -> Result<(), GuestTestFailure> {
        let command = direct_exec_command(VmArch::Riscv64);
        build_vm(&command.build)?;
        let mut runtime = VmRuntime::spawn(&command)?;
        let socket = runtime
            .socket_path()
            .to_str()
            .ok_or(GuestTestFailure::SocketPathNotUtf8)?;
        let identity =
            resolve_vm_client_identity(&command, &crate::ops_cli::GlobalOpsFlags::default())?;
        let client =
            connect_client(socket, DEFAULT_BAUD, true, Some(&identity)).map_err(|source| {
                GuestTestFailure::Connect {
                    purpose: "direct-exec",
                    source,
                }
            })?;

        let python = crate::runtime::block_on(async {
            crate::runtime::timeout(
                DIRECT_EXEC_TIMEOUT,
                crate::programs::exec(
                    &client,
                    "/host/artifacts/python3-root/python3.wasm",
                    &["-c".to_owned(), "print(40+2)".to_owned()],
                ),
            )
            .await
        })
        .ok_or(GuestTestFailure::TimedOut {
            what: "direct CPython exec result",
        })??;
        assert_eq!(python.exit_code, 0, "CPython exited non-zero: {python:?}");
        let python_stdout = String::from_utf8_lossy(&python.output.stdout);
        assert_eq!(python_stdout.trim(), "42", "unexpected CPython stdout");

        runtime.shutdown();
        Ok(())
    }

    #[test]
    #[ignore = "requires qemu, a release riscv guest build, and staged host artifacts"]
    fn shell_runs_host_cpython_in_riscv_release_vm() -> Result<(), GuestTestFailure> {
        let command = direct_exec_command(VmArch::Riscv64);
        build_vm(&command.build)?;
        let mut runtime = VmRuntime::spawn(&command)?;
        let socket = runtime
            .socket_path()
            .to_str()
            .ok_or(GuestTestFailure::SocketPathNotUtf8)?;
        let identity =
            resolve_vm_client_identity(&command, &crate::ops_cli::GlobalOpsFlags::default())?;
        let client =
            connect_client(socket, DEFAULT_BAUD, true, Some(&identity)).map_err(|source| {
                GuestTestFailure::Connect {
                    purpose: "shell",
                    source,
                }
            })?;

        let python = crate::runtime::block_on(async {
            crate::runtime::timeout(
                DIRECT_EXEC_TIMEOUT,
                crate::programs::exec(
                    &client,
                    crate::programs::REMOTE_SHELL_PATH,
                    &[
                        "-c".to_owned(),
                        "/host/artifacts/python3-root/python3.wasm -c \"print(40+2)\"".to_owned(),
                    ],
                ),
            )
            .await
        })
        .ok_or(GuestTestFailure::TimedOut {
            what: "shell CPython result",
        })??;
        assert_eq!(
            python.exit_code, 0,
            "shell CPython exited non-zero: {python:?}"
        );
        let python_stdout = String::from_utf8_lossy(&python.output.stdout);
        assert_eq!(
            python_stdout.trim(),
            "42",
            "unexpected shell CPython stdout"
        );

        runtime.shutdown();
        Ok(())
    }

    fn direct_exec_command(arch: VmArch) -> ResolvedVmCommand {
        let profile = arch.profile();
        let build = KernelBuildSpec {
            profile,
            kind: KernelBuildProfile::Release,
            profile_use: None,
            kernel_features: Vec::new(),
            boot_programs: Vec::new(),
            guest_programs_profile: None,
            prebuilt_wasm: None,
            skip_kernel_build: false,
            no_compiler_plugin: false,
            root_secret_key: None,
            bootfs_root: None,
            init_wasm: None,
            components: None,
            accounts_policy: None,
            no_host_accounts: false,
            console_shell: false,
        };
        ResolvedVmCommand {
            profile,
            build: build.clone(),
            qemu_bin: PathBuf::from(profile.qemu_bin),
            kernel: build.kernel_path().expect("workspace root must resolve"),
            bootfs: kernel_prebuild_dir(&build)
                .expect("workspace root must resolve")
                .join("helios-bootfs"),
            explicit_kernel: false,
            explicit_bootfs: false,
            uefi_image: None,
            socket: None,
            serial_stdio: false,
            serial_pty: false,
            no_build: true,
            smp: profile.default_smp,
            max_processors: None,
            memory: profile.default_memory.to_owned(),
            numa: None,
            guest_ram: ResolvedGuestRam::Lazy,
            bios: profile.default_bios.map(str::to_owned),
            baud: DEFAULT_BAUD,
            cpu: profile.default_cpu.map(str::to_owned),
            accel: profile
                .default_accel
                .first()
                .map(|value| (*value).to_owned()),
            shared_dir: Some(repo_root().expect("workspace root must resolve")),
            shared_dir_access: HostShareAccess::ReadOnly,
            data_disk_bytes: DEFAULT_DATA_DISK_BYTES,
            hibernate_disk_bytes: None,
            resume: false,
            restore: None,
            disks: Vec::new(),
            gdb: None,
            gdb_wait: false,
            monitor: None,
            qmp: None,
            qemu_log: None,
            debug_serial_log: None,
            qemu_trace: Vec::new(),
            qemu_trace_log: None,
            qemu_arg: Vec::new(),
            enable_targets: Vec::new(),
            kill_after_lines: None,
            runtime_dir: None,
            keep_runtime_dir: false,
            acpi: false,
            iommu: false,
            mte: false,
            desktop: false,
            gui: false,
            display: VmDisplayBackend::None,
            renderer: None,
            audiodev: VmAudioDev::None,
            tpm: None,
            needs_qmp: false,
            virtio_devices: VirtioDeviceProfile::default(),
            rpc_transport: VmRpcTransport::Serial,
            vsock_cid: crate::vsock::default_guest_cid(),
            network: default_network(),
            qemu_net: profile.network.map(|device| {
                default_network()
                    .render(
                        device,
                        VirtioDeviceProfile::default(),
                        profile.default_smp,
                        HostPlatform::current(),
                    )
                    .expect("the default user backend renders on every host")
            }),
            command: None,
        }
    }

    fn connect_serial_socket(socket_path: &Path) -> Result<UnixStream, GuestTestFailure> {
        let started = Instant::now();
        loop {
            match UnixStream::connect(socket_path) {
                Ok(stream) => {
                    stream
                        .set_read_timeout(Some(SERIAL_READ_TIMEOUT))
                        .map_err(|source| GuestTestFailure::SerialReadTimeout { source })?;
                    return Ok(stream);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::ConnectionRefused | ErrorKind::NotFound
                    ) && started.elapsed() < SERIAL_CONNECT_TIMEOUT => {}
                Err(source) => {
                    return Err(GuestTestFailure::SerialConnect {
                        path: socket_path.display().to_string(),
                        source,
                    });
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_for_stage_occurrences(
        socket_path: &Path,
        marker: &[u8],
        expected: usize,
    ) -> Result<(), GuestTestFailure> {
        wait_for_console_matches(socket_path, |line| line == marker, expected)
    }

    fn wait_for_console_matches(
        socket_path: &Path,
        matches: impl Fn(&[u8]) -> bool,
        expected: usize,
    ) -> Result<(), GuestTestFailure> {
        let deadline = Instant::now() + WATCHDOG_STAGE_TIMEOUT;
        let mut serial = connect_serial_socket(socket_path)?;
        let mut line = Vec::new();
        let mut seen = 0usize;
        let mut buffer = [0_u8; 256];
        let mut observed_stages = Vec::new();
        let mut recent_lines = Vec::new();
        let mut reconnects = 0usize;

        while Instant::now() < deadline {
            match serial.read(&mut buffer) {
                Ok(0) => {
                    reconnects += 1;
                    serial = connect_serial_socket(socket_path)?;
                }
                Ok(count) => {
                    for &byte in &buffer[..count] {
                        match byte {
                            b'\n' => {
                                if !line.is_empty() {
                                    recent_lines.push(String::from_utf8_lossy(&line).into_owned());
                                    if recent_lines.len() > 32 {
                                        recent_lines.remove(0);
                                    }
                                }
                                if line.starts_with(b"[KDBG ") {
                                    observed_stages
                                        .push(String::from_utf8_lossy(&line).into_owned());
                                    if observed_stages.len() > 32 {
                                        observed_stages.remove(0);
                                    }
                                }
                                if matches(&line) {
                                    seen += 1;
                                    if seen == expected {
                                        return Ok(());
                                    }
                                }
                                line.clear();
                            }
                            b'\r' => {}
                            other => line.push(other),
                        }
                    }
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(source) => {
                    return Err(GuestTestFailure::SerialRead { source });
                }
            }
        }

        Err(GuestTestFailure::MarkersTimedOut {
            expected,
            seen,
            reconnects,
            stages: observed_stages.join(" | "),
            lines: recent_lines.join(" | "),
        })
    }

    #[test]
    fn resolve_prebuilt_image_skips_build_and_pgo_and_reuses_uefi_image() {
        use ed25519_dalek::{SigningKey, VerifyingKey};
        use helios_artifact::bootfs::{EntryKind, WriteEntry, sign_image, write_image};
        use helios_workspace_root::prebuilt_manifest::{
            BOOTFS_IMAGE_FILE, KERNEL_IMAGE_FILE, PREBUILT_SCHEMA_VERSION, PrebuiltArtifactKind,
            PrebuiltManifest, PrebuiltPrograms, UEFI_DISK_IMAGE_FILE, sha256_hex, write_manifest,
        };

        let dir = TempDir::new().expect("temp dir");
        let signing = SigningKey::from_bytes(&[3_u8; 32]);
        let pubkey = VerifyingKey::from(&signing).to_bytes();
        let body = write_image(&[
            WriteEntry {
                kind: EntryKind::InitComponent,
                path: "bin/init",
                data: b"init",
                modified_nanos: 0,
            },
            WriteEntry {
                kind: EntryKind::InitArgv0,
                path: "/bin/init",
                data: &[],
                modified_nanos: 0,
            },
        ]);
        fs::write(dir.path().join(KERNEL_IMAGE_FILE), b"elf").expect("write kernel");
        fs::write(
            dir.path().join(BOOTFS_IMAGE_FILE),
            sign_image(body, &signing),
        )
        .expect("write bootfs");
        fs::write(dir.path().join(ROOT_PUBLIC_FILE), pubkey).expect("write pubkey");
        fs::write(dir.path().join(UEFI_DISK_IMAGE_FILE), b"uefi-disk").expect("write uefi");
        write_manifest(
            dir.path(),
            &PrebuiltManifest {
                schema_version: PREBUILT_SCHEMA_VERSION,
                kind: PrebuiltArtifactKind::Image,
                commit: Some("abcdef1234567890".to_owned()),
                arch: Some("x86-64".to_owned()),
                profile: "release-linux".to_owned(),
                kernel_features: vec!["linux".to_owned()],
                programs: Some(PrebuiltPrograms::Subset(vec![
                    "init".to_owned(),
                    "inspector-host".to_owned(),
                    "inspector-tls".to_owned(),
                    "inspector-worker".to_owned(),
                ])),
                files: vec![
                    KERNEL_IMAGE_FILE.to_owned(),
                    BOOTFS_IMAGE_FILE.to_owned(),
                    ROOT_PUBLIC_FILE.to_owned(),
                    UEFI_DISK_IMAGE_FILE.to_owned(),
                ],
                root_public_key_sha256: Some(sha256_hex(&pubkey)),
                baud: Some(DEFAULT_BAUD),
            },
        )
        .expect("write manifest");

        let resolved = resolve(VmCommand {
            arch: VmArch::X86_64,
            release: true,
            no_build: false,
            kernel_features: vec!["linux".to_owned()],
            boot_programs: vec![
                "inspector-host".to_owned(),
                "inspector-tls".to_owned(),
                "inspector-worker".to_owned(),
            ],
            prebuilt: Some(VmPrebuiltMode::Image),
            prebuilt_dir: Some(dir.path().to_path_buf()),
            ..minimal_command()
        })
        .expect("prebuilt image resolves without needing PGO profile");

        assert!(resolved.no_build);
        assert_eq!(resolved.kernel, dir.path().join(KERNEL_IMAGE_FILE));
        assert_eq!(resolved.bootfs, dir.path().join(BOOTFS_IMAGE_FILE));
        assert_eq!(
            resolved.uefi_image,
            Some(dir.path().join(UEFI_DISK_IMAGE_FILE))
        );

        let runtime_dir = TempDir::new().expect("runtime dir");
        let copied = prepare_limine_uefi_image(&resolved, Some(runtime_dir.path()))
            .expect("prebuilt UEFI image copies directly without Limine");
        assert_eq!(copied, runtime_dir.path().join(UEFI_DISK_IMAGE_FILE));
        assert_eq!(fs::read(&copied).expect("read copied uefi"), b"uefi-disk");
    }

    #[test]
    fn resolve_prebuilt_userspace_wires_prebuilt_wasm_and_profile() {
        use helios_workspace_root::prebuilt_manifest::{
            PREBUILT_SCHEMA_VERSION, PrebuiltArtifactKind, PrebuiltManifest, PrebuiltPrograms,
            write_manifest,
        };

        let dir = TempDir::new().expect("temp dir");
        fs::write(dir.path().join("helios_init.wasm"), b"wasm").expect("write wasm");
        write_manifest(
            dir.path(),
            &PrebuiltManifest {
                schema_version: PREBUILT_SCHEMA_VERSION,
                kind: PrebuiltArtifactKind::Userspace,
                commit: None,
                arch: None,
                profile: "release".to_owned(),
                kernel_features: Vec::new(),
                programs: Some(PrebuiltPrograms::All),
                files: vec!["helios_init.wasm".to_owned()],
                root_public_key_sha256: None,
                baud: None,
            },
        )
        .expect("write manifest");

        let resolved = resolve(VmCommand {
            arch: VmArch::Riscv64,
            no_build: false,
            prebuilt: Some(VmPrebuiltMode::Userspace),
            prebuilt_dir: Some(dir.path().to_path_buf()),
            ..minimal_command()
        })
        .expect("prebuilt userspace resolves cleanly");

        assert!(!resolved.no_build);
        assert_eq!(resolved.build.prebuilt_wasm.as_deref(), Some(dir.path()));
        assert_eq!(resolved.build.guest_programs_profile(), "release");
    }

    #[test]
    fn resolve_guest_programs_profile_decouples_userspace_from_release_kernel() {
        let resolved = resolve(VmCommand {
            arch: VmArch::Aarch64,
            release: true,
            guest_programs_profile: Some(GuestProgramsProfile::Debug),
            ..minimal_command()
        })
        .expect("release kernel with debug guest programs resolves");

        assert_eq!(resolved.build.kind, KernelBuildProfile::Release);
        assert_eq!(resolved.build.guest_programs_profile(), "debug");
    }

    #[test]
    fn resolve_prebuilt_kernel_checks_root_key_compatibility() {
        use ed25519_dalek::{SigningKey, VerifyingKey};
        use helios_workspace_root::prebuilt_manifest::{
            KERNEL_IMAGE_FILE, PREBUILT_SCHEMA_VERSION, PrebuiltArtifactKind, PrebuiltManifest,
            sha256_hex, write_manifest,
        };
        use helios_workspace_root::root_key::SECRET_KEY_MODE;
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().expect("temp dir");
        let seed = [42_u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let pubkey = VerifyingKey::from(&signing).to_bytes();
        fs::write(dir.path().join(KERNEL_IMAGE_FILE), b"elf").expect("write kernel");
        fs::write(dir.path().join(ROOT_PUBLIC_FILE), pubkey).expect("write pubkey");
        write_manifest(
            dir.path(),
            &PrebuiltManifest {
                schema_version: PREBUILT_SCHEMA_VERSION,
                kind: PrebuiltArtifactKind::Kernel,
                commit: None,
                arch: Some("x86-64".to_owned()),
                profile: "release".to_owned(),
                kernel_features: Vec::new(),
                programs: None,
                files: vec![KERNEL_IMAGE_FILE.to_owned(), ROOT_PUBLIC_FILE.to_owned()],
                root_public_key_sha256: Some(sha256_hex(&pubkey)),
                baud: None,
            },
        )
        .expect("write manifest");

        // Without matching --bootfs or --root-secret-key, fails fast!
        let missing = resolve(VmCommand {
            arch: VmArch::X86_64,
            release: true,
            no_build: false,
            prebuilt: Some(VmPrebuiltMode::Kernel),
            prebuilt_dir: Some(dir.path().to_path_buf()),
            ..minimal_command()
        })
        .expect_err("prebuilt kernel without matching key must fail fast");
        assert!(matches!(
            missing,
            VmConfigError::Prebuilt(PrebuiltError::KernelRootKeyUnavailable { .. })
        ));

        // With matching --root-secret-key, resolves with skip_kernel_build = true!
        let secret_dir = TempDir::new().expect("secret dir");
        let secret_path = secret_dir.path().join("root.key");
        fs::write(&secret_path, seed).expect("write secret");
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(SECRET_KEY_MODE))
            .expect("chmod 600");

        let resolved = resolve(VmCommand {
            arch: VmArch::X86_64,
            release: true,
            no_build: false,
            root_secret_key: Some(secret_path),
            prebuilt: Some(VmPrebuiltMode::Kernel),
            prebuilt_dir: Some(dir.path().to_path_buf()),
            ..minimal_command()
        })
        .expect("matching root secret key allows local bootfs build");
        assert!(!resolved.no_build);
        assert!(resolved.build.skip_kernel_build);
        assert_eq!(resolved.kernel, dir.path().join(KERNEL_IMAGE_FILE));
    }

    #[test]
    fn cli_parses_prebuilt_and_guest_programs_profile_flags() {
        use clap::Parser;

        let parsed = crate::Args::try_parse_from([
            "helios-inspector",
            "vm",
            "--arch",
            "x86-64",
            "--release",
            "--guest-programs-profile",
            "debug",
            "--prebuilt",
            "image",
            "--prebuilt-dir",
            "/tmp/prebuilt",
            "shell",
            "-c",
            "echo ok",
        ])
        .expect("vm --prebuilt image parses");
        let Some(crate::Command::Vm(vm)) = parsed.command else {
            panic!("expected Vm command");
        };
        assert_eq!(vm.prebuilt, Some(VmPrebuiltMode::Image));
        assert_eq!(vm.prebuilt_dir, Some(PathBuf::from("/tmp/prebuilt")));
        assert_eq!(vm.guest_programs_profile, Some(GuestProgramsProfile::Debug));

        let bare = crate::Args::try_parse_from([
            "helios-inspector",
            "vm",
            "--prebuilt",
            "--arch",
            "x86-64",
            "shell",
            "-c",
            "echo ok",
        ])
        .expect("bare --prebuilt defaults to image");
        let Some(crate::Command::Vm(vm)) = bare.command else {
            panic!("expected Vm command");
        };
        assert_eq!(vm.prebuilt, Some(VmPrebuiltMode::Image));
    }

    #[test]
    fn guest_programs_profile_override_decouples_bootfs_from_release_kernel() {
        let mut build = KernelBuildSpec {
            profile: &X86_64_VM_PROFILE,
            kind: KernelBuildProfile::Release,
            profile_use: None,
            kernel_features: Vec::new(),
            boot_programs: vec![
                "inspector-host".to_owned(),
                "inspector-tls".to_owned(),
                "inspector-worker".to_owned(),
            ],
            guest_programs_profile: None,
            prebuilt_wasm: None,
            skip_kernel_build: false,
            no_compiler_plugin: true,
            root_secret_key: None,
            bootfs_root: None,
            init_wasm: None,
            components: None,
            accounts_policy: None,
            no_host_accounts: false,
            console_shell: false,
        };
        assert_eq!(build.guest_programs_profile(), "release");
        build.guest_programs_profile = Some(GuestProgramsProfile::Debug);
        assert_eq!(build.guest_programs_profile(), "debug");
        build.kind = KernelBuildProfile::Debug;
        build.guest_programs_profile = Some(GuestProgramsProfile::Release);
        assert_eq!(build.guest_programs_profile(), "release");
    }

    #[test]
    fn normalize_spinner_line_preserves_blank_lines_and_collapses_carriage_returns() {
        assert_eq!(
            normalize_spinner_line("   Compiling syn v3.0.10\n"),
            Some("   Compiling syn v3.0.10")
        );
        assert_eq!(normalize_spinner_line("line\r\n"), Some("line"));
        assert_eq!(normalize_spinner_line("\n"), Some(""));
        assert_eq!(normalize_spinner_line("\r\n"), Some(""));
        assert_eq!(
            normalize_spinner_line(
                "  Building [=> ] 1/10\r  Building [==>] 2/10\r   Compiling foo\n"
            ),
            Some("   Compiling foo")
        );
        assert_eq!(normalize_spinner_line("   \r   \n"), None);
    }

    #[test]
    fn forward_lines_handles_multiline_and_carriage_returns() {
        let input = b"   Compiling a\n\nold\rnew\n   \r   \nlast without newline";
        let mut emitted = Vec::new();
        forward_lines(io::Cursor::new(&input[..]), |line| {
            emitted.push(line.to_owned())
        })
        .expect("cursor read never fails");
        assert_eq!(
            emitted,
            vec!["   Compiling a", "", "new", "last without newline"]
        );
    }

    #[test]
    fn piped_spinner_drains_large_stdout_and_stderr_concurrently_without_deadlock() {
        let bar = ProgressBar::hidden();
        let mut command = Command::new("sh");
        command.arg("-c").arg(
            "i=0; while [ $i -lt 2000 ]; do \
               printf 'stdout-line-%04d-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\n' $i; \
               printf 'stderr-line-%04d-yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy\\n' $i >&2; \
               i=$((i + 1)); \
             done; exit 7",
        );
        let status = run_command_piped_to_spinner("concurrent-streams", &mut command, &bar)
            .expect("sh should spawn and drain cleanly");
        assert_eq!(status.code(), Some(7));
    }

    #[test]
    fn resolve_vm_client_identity_prefers_bootfs_dir_over_prebuild_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bootfs_dir = dir.path().join("custom-image");
        let prebuild_dir = dir.path().join("prebuild");
        fs::create_dir_all(&bootfs_dir).expect("create bootfs_dir");
        fs::create_dir_all(&prebuild_dir).expect("create prebuild_dir");

        let bootfs_seed = [0x11u8; 32];
        let prebuild_seed = [0x22u8; 32];
        fs::write(bootfs_dir.join(INSPECTOR_CLIENT_SECRET_FILE), bootfs_seed)
            .expect("write bootfs key");
        fs::write(
            prebuild_dir.join(INSPECTOR_CLIENT_SECRET_FILE),
            prebuild_seed,
        )
        .expect("write prebuild key");

        let resolved = resolve_vm_client_identity_from_dirs(Some(&bootfs_dir), Some(&prebuild_dir))
            .expect("identity resolved");
        let expected_bootfs =
            helios_inspector_protocol::auth::ClientIdentity::from_static_seed(bootfs_seed);
        assert_eq!(resolved.public_key(), expected_bootfs.public_key());

        // Falls back to prebuild_dir when bootfs_dir has no key.
        fs::remove_file(bootfs_dir.join(INSPECTOR_CLIENT_SECRET_FILE)).expect("remove bootfs key");
        let fallback = resolve_vm_client_identity_from_dirs(Some(&bootfs_dir), Some(&prebuild_dir))
            .expect("fallback identity resolved");
        let expected_prebuild =
            helios_inspector_protocol::auth::ClientIdentity::from_static_seed(prebuild_seed);
        assert_eq!(fallback.public_key(), expected_prebuild.public_key());

        // Fails fast with MissingInspectorClientIdentity naming every checked directory when absent.
        fs::remove_file(prebuild_dir.join(INSPECTOR_CLIENT_SECRET_FILE))
            .expect("remove prebuild key");
        let err = resolve_vm_client_identity_from_dirs(Some(&bootfs_dir), Some(&prebuild_dir))
            .expect_err("missing inspector client key must fail fast");
        let rendered = err.to_string();
        assert!(
            matches!(
                err,
                VmSessionError::MissingInspectorClientIdentity { ref checked }
                    if checked == &[bootfs_dir.clone(), prebuild_dir.clone()]
            ),
            "unexpected error: {err:?}"
        );
        assert!(
            rendered.contains("HELIOS_INSPECTOR_CLIENT_KEY"),
            "{rendered}"
        );
        assert!(rendered.contains("--identity"), "{rendered}");
        assert!(
            rendered.contains(&bootfs_dir.display().to_string()),
            "{rendered}"
        );
        assert!(
            rendered.contains(&prebuild_dir.display().to_string()),
            "{rendered}"
        );
    }

    #[test]
    fn hibernate_disk_flag_and_attachment_work_across_profiles() {
        use clap::Parser;

        let parsed = crate::Args::try_parse_from([
            "helios-inspector",
            "vm",
            "--arch",
            "x86-64",
            "--accel",
            "tcg",
            "--hibernate-disk-size",
            "256M",
            "hibernate",
            "--before-shell",
            "/bin/dash",
            "-c",
            "echo live > /tmp/state",
        ])
        .expect("vm --hibernate-disk-size 256M hibernate parses");
        let Some(crate::Command::Vm(vm)) = parsed.command else {
            panic!("expected Vm command");
        };
        assert_eq!(vm.hibernate_disk_size, Some(256 * 1024 * 1024));
        assert!(matches!(
            vm.command,
            Some(VmSessionCommand::Hibernate(ref h))
                if h.before_shell == "/bin/dash"
                    && h.before_command.as_deref() == Some("echo live > /tmp/state")
        ));

        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = tempdir.path().join("missing-vm.json");
        let zero = resolve(VmCommand {
            hibernate_disk_size: Some(0),
            config: Some(config.clone()),
            ..minimal_command()
        })
        .expect_err("zero hibernate disk size must be refused");
        assert!(matches!(zero, VmConfigError::ZeroHibernateDiskSize));

        let raw_disk = tempdir.path().join("extra.img");
        fs::write(&raw_disk, b"").expect("create dummy disk");
        let spec: VmDiskSpec = format!("{},serial=helios-hibernate", raw_disk.display())
            .parse()
            .expect("valid disk spec");
        // Allowed via --disk when --hibernate-disk-size is not set (e.g. refusal smokes).
        let explicit = resolve(VmCommand {
            disks: vec![spec.clone()],
            config: Some(config.clone()),
            ..minimal_command()
        })
        .expect("explicit --disk serial=helios-hibernate allowed without --hibernate-disk-size");
        assert_eq!(explicit.disks.len(), 1);

        // Refused when --hibernate-disk-size already owns `helios-hibernate`.
        let conflict = resolve(VmCommand {
            hibernate_disk_size: Some(64 * 1024 * 1024),
            disks: vec![spec],
            config: Some(config.clone()),
            ..minimal_command()
        })
        .expect_err("conflicting --disk serial=helios-hibernate must be refused");
        assert!(matches!(conflict, VmConfigError::DiskSpec(_)));

        let artifact = tempdir.path().join("boot.img");
        let data_disk = tempdir.path().join("data.img");
        let hib_disk = tempdir.path().join("hibernate.img");
        for (arch, iommu, expected_dev) in [
            (
                VmArch::X86_64,
                false,
                "virtio-blk-pci,drive=hibernate,serial=helios-hibernate",
            ),
            (
                VmArch::Aarch64,
                false,
                "virtio-blk-device,drive=hibernate,serial=helios-hibernate",
            ),
            (
                VmArch::Aarch64,
                true,
                "virtio-blk-pci,drive=hibernate,serial=helios-hibernate,disable-legacy=on,iommu_platform=on",
            ),
            (
                VmArch::Riscv64,
                false,
                "virtio-blk-device,drive=hibernate,serial=helios-hibernate",
            ),
        ] {
            let resolved = resolve(VmCommand {
                arch,
                iommu,
                hibernate_disk_size: Some(256 * 1024 * 1024),
                config: Some(config.clone()),
                ..minimal_command()
            })
            .expect("resolve with hibernate disk");
            let mut qemu = Command::new("qemu");
            configure_machine_devices(&mut qemu, &resolved, &artifact, &data_disk, Some(&hib_disk));
            let args: Vec<String> = qemu
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            assert!(
                args.iter().any(|arg| arg == expected_dev),
                "arch={arch:?} iommu={iommu}: missing {expected_dev} in {args:?}"
            );
        }
    }

    #[test]
    fn hibernate_manifest_roundtrip_and_resume_preserves_disks_without_truncating() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let runtime_dir = tempdir.path().join("hib-runtime");
        fs::create_dir_all(&runtime_dir).expect("create runtime_dir");
        let config = tempdir.path().join("missing-vm.json");
        let uefi_img = runtime_dir.join("kernel.uefi.img");
        fs::write(&uefi_img, b"uefi-payload").expect("write uefi image");

        let resolved = resolve(VmCommand {
            arch: VmArch::Aarch64,
            acpi: true,
            smp: Some(4),
            memory: Some("2G".to_owned()),
            tpm: Some(VmTpmBackend::Swtpm),
            hibernate_disk_size: Some(128 * 1024 * 1024),
            runtime_dir: Some(runtime_dir.clone()),
            config: Some(config),
            command: Some(VmSessionCommand::Hibernate(HibernateCommand {
                before_shell: "/bin/dash".to_owned(),
                before_command: None,
                power_off_timeout_seconds: 60,
            })),
            ..minimal_command()
        })
        .expect("hibernate command resolves");
        assert!(resolved.keep_runtime_dir);
        assert!(!resolved.resume);

        write_hibernate_manifest(&resolved, &runtime_dir, &uefi_img)
            .expect("write hibernate manifest");

        // Write sentinel bytes into data.img and hibernate.img so we can prove
        // resume reuses them in place without truncating.
        let data_path = runtime_dir.join("data.img");
        let hib_path = runtime_dir.join(HIBERNATE_DISK_FILE);
        fs::write(&data_path, b"existing-data-disk-bytes").expect("write data.img");
        fs::write(&hib_path, b"existing-hibernate-image-bytes").expect("write hibernate.img");

        let resumed = resolve(VmCommand {
            resume: Some(runtime_dir.clone()),
            ..minimal_command()
        })
        .expect("resume resolves from hibernate-vm.json");
        assert!(resumed.resume);
        assert!(resumed.no_build);
        assert!(resumed.keep_runtime_dir);
        assert_eq!(resumed.profile.arch, VmArch::Aarch64);
        assert!(resumed.acpi);
        assert_eq!(resumed.smp, 4);
        assert_eq!(resumed.memory, "2G");
        assert_eq!(resumed.hibernate_disk_bytes, Some(128 * 1024 * 1024));
        assert_eq!(
            resumed.uefi_image,
            Some(fs::canonicalize(&uefi_img).expect("canonical uefi"))
        );
        let tpm = resumed.tpm.as_ref().expect("TPM preserved on resume");
        assert_eq!(tpm.backend(), VmTpmBackend::Swtpm);
        assert_eq!(tpm.state_dir(&runtime_dir), runtime_dir.join("tpm"));

        let prepared_data = prepare_data_disk(&resumed, &runtime_dir).expect("reuse data.img");
        let prepared_hib = prepare_hibernate_disk(&resumed, &runtime_dir)
            .expect("reuse hibernate.img")
            .expect("hibernate disk present");
        assert_eq!(prepared_data, data_path);
        assert_eq!(prepared_hib, hib_path);
        assert_eq!(
            fs::read(&data_path).expect("read data.img"),
            b"existing-data-disk-bytes"
        );
        assert_eq!(
            fs::read(&hib_path).expect("read hibernate.img"),
            b"existing-hibernate-image-bytes"
        );
    }

    #[test]
    fn snapshot_cli_parses_snapshot_subcommand_and_restore_flag() {
        use clap::Parser as _;

        let snap = crate::Args::try_parse_from([
            "helios",
            "vm",
            "--arch",
            "x86-64",
            "--accel",
            "tcg",
            "snapshot",
            "/tmp/my-snap",
            "--before-shell",
            "/bin/nu",
            "-c",
            "print ready",
        ])
        .expect("snapshot CLI parses");
        match snap.command {
            Some(crate::Command::Vm(vm)) => match vm.command {
                Some(VmSessionCommand::Snapshot(cmd)) => {
                    assert_eq!(cmd.dir, PathBuf::from("/tmp/my-snap"));
                    assert_eq!(cmd.before_shell, "/bin/nu");
                    assert_eq!(cmd.before_command.as_deref(), Some("print ready"));
                }
                other => panic!("expected Snapshot subcommand, got {other:?}"),
            },
            other => panic!("expected Vm command, got {other:?}"),
        }

        let restore = crate::Args::try_parse_from([
            "helios",
            "vm",
            "--restore",
            "/tmp/my-snap",
            "shell",
            "-c",
            "echo restored",
        ])
        .expect("--restore CLI parses");
        match restore.command {
            Some(crate::Command::Vm(vm)) => {
                assert_eq!(vm.restore, Some(PathBuf::from("/tmp/my-snap")));
                assert!(matches!(vm.command, Some(VmSessionCommand::Shell(_))));
            }
            other => panic!("expected Vm command, got {other:?}"),
        }

        // --restore and --resume are mutually exclusive.
        crate::Args::try_parse_from(["helios", "vm", "--restore", "/tmp/a", "--resume", "/tmp/b"])
            .expect_err("--restore and --resume must conflict");
    }

    #[test]
    fn snapshot_resolve_refuses_non_x86_and_unmigratable_devices() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = tempdir.path().join("missing-vm.json");
        let snap_cmd = || {
            Some(VmSessionCommand::Snapshot(SnapshotCommand {
                dir: tempdir.path().join("snap"),
                before_shell: "/bin/dash".to_owned(),
                before_command: None,
            }))
        };

        for (arch, expected) in [(VmArch::Aarch64, "aarch64"), (VmArch::Riscv64, "riscv64")] {
            let err = resolve(VmCommand {
                arch,
                config: Some(config.clone()),
                command: snap_cmd(),
                ..minimal_command()
            })
            .expect_err("snapshot must refuse arch without vmgenid");
            assert!(
                matches!(err, VmConfigError::SnapshotNoGenerationId { arch } if arch == expected),
                "unexpected error for {expected}: {err}"
            );
        }

        for (renderer, expected) in [
            (VmGpuRenderer::Gl, "virgl"),
            (VmGpuRenderer::Rutabaga, "rutabaga"),
        ] {
            let err = resolve(VmCommand {
                arch: VmArch::X86_64,
                renderer: Some(renderer),
                config: Some(config.clone()),
                command: snap_cmd(),
                ..minimal_command()
            })
            .expect_err("snapshot must refuse 3D renderer");
            assert!(
                matches!(err, VmConfigError::SnapshotUnmigratableDevice { device, .. } if device.contains(expected)),
                "unexpected error for {expected}: {err}"
            );
        }

        let ok = resolve(VmCommand {
            arch: VmArch::X86_64,
            config: Some(config),
            command: snap_cmd(),
            ..minimal_command()
        })
        .expect("x86-64 snapshot resolves");
        assert!(ok.needs_qmp);
        assert!(ok.restore.is_none());
    }

    #[test]
    fn snapshot_manifest_restore_validates_hashes_and_isolates_repeated_restores() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let snap_dir = tempdir.path().join("snap");
        let share_dir = tempdir.path().join("share");
        let kernel_path = tempdir.path().join("helios-kernel");
        let bootfs_path = tempdir.path().join("helios-bootfs");
        fs::create_dir_all(&snap_dir).unwrap();
        fs::create_dir_all(&share_dir).unwrap();
        fs::write(&kernel_path, b"kernel-image-bytes").unwrap();
        fs::write(&bootfs_path, b"bootfs-payload-bytes").unwrap();
        fs::write(snap_dir.join(SNAPSHOT_STATE_FILE), b"qemu-migration-stream").unwrap();
        fs::write(
            snap_dir.join(SNAPSHOT_DATA_DISK_FILE),
            b"snapshot-data-bytes",
        )
        .unwrap();
        let edk2_vars_name = format!("edk2-{}-vars.fd", arch_label(VmArch::X86_64));
        assert_eq!(edk2_vars_name, "edk2-x86_64-vars.fd");
        fs::write(snap_dir.join(&edk2_vars_name), b"snapshot-ovmf-vars").unwrap();

        let kernel_sha256 = snapshot::sha256_file(&kernel_path).unwrap();
        let bootfs_sha256 = snapshot::sha256_file(&bootfs_path).unwrap();
        let manifest = SnapshotVmManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            arch: VmArch::X86_64,
            build_kind: KernelBuildProfile::Debug,
            kernel_features: Vec::new(),
            profile_use_digest: None,
            explicit_kernel: true,
            explicit_bootfs: true,
            qemu_bin: PathBuf::from("qemu-system-x86_64"),
            kernel: kernel_path.clone(),
            kernel_sha256,
            bootfs: bootfs_path.clone(),
            bootfs_sha256,
            uefi_image: None,
            data_disk_file: SNAPSHOT_DATA_DISK_FILE.to_owned(),
            edk2_vars_file: Some(edk2_vars_name),
            hibernate_disk_file: None,
            smp: 2,
            max_processors: None,
            memory: "2G".to_owned(),
            numa_nodes: None,
            numa_distance: None,
            guest_ram: VmGuestRam::Lazy,
            bios: None,
            baud: DEFAULT_BAUD,
            cpu: Some("max".to_owned()),
            accel: Some("tcg".to_owned()),
            shared_dir: Some(share_dir.clone()),
            shared_dir_access: HostShareAccess::ReadOnly,
            data_disk_bytes: DEFAULT_DATA_DISK_BYTES,
            hibernate_disk_bytes: None,
            disks: Vec::new(),
            qemu_arg: Vec::new(),
            acpi: false,
            iommu: false,
            mte: false,
            desktop: false,
            gui: false,
            display: VmDisplayBackend::None,
            renderer: None,
            audiodev: VmAudioDev::default(),
            tpm: None,
            tpm_state_dir: None,
            virtio_devices: VirtioDeviceProfile::default(),
            rpc_transport: VmRpcTransport::Serial,
            vsock_cid: crate::vsock::default_guest_cid(),
            network: VmNetworkFile::default(),
            generation: 0,
            machine_public_key: Some([0x77; 32]),
        };
        snapshot::write_manifest(&snap_dir, &manifest).expect("write snapshot manifest");

        // Restore resolves cleanly when kernel and bootfs match.
        let restored = resolve(VmCommand {
            restore: Some(snap_dir.clone()),
            ..minimal_command()
        })
        .expect("matching snapshot resolves for restore");
        assert!(restored.no_build);
        assert!(restored.needs_qmp);
        assert_eq!(restored.profile.arch, VmArch::X86_64);
        assert_eq!(restored.smp, 2);
        assert_eq!(restored.memory, "2G");
        assert_eq!(restored.shared_dir, Some(share_dir));
        let restore_info = restored.restore.as_ref().expect("restore metadata set");
        assert_eq!(restore_info.pre_snapshot_generation, 0);
        assert_eq!(restore_info.machine_public_key, Some([0x77; 32]));

        // Two restores copy data.img into separate runtime dirs without mutating the snapshot.
        let rt1 = tempdir.path().join("rt1");
        let rt2 = tempdir.path().join("rt2");
        fs::create_dir_all(&rt1).unwrap();
        fs::create_dir_all(&rt2).unwrap();
        let d1 = prepare_data_disk(&restored, &rt1).expect("copy data.img for restore 1");
        let d2 = prepare_data_disk(&restored, &rt2).expect("copy data.img for restore 2");
        assert_eq!(fs::read(&d1).unwrap(), b"snapshot-data-bytes");
        assert_eq!(fs::read(&d2).unwrap(), b"snapshot-data-bytes");
        fs::write(&d1, b"mutated-in-copy-1").unwrap();
        assert_eq!(
            fs::read(snap_dir.join(SNAPSHOT_DATA_DISK_FILE)).unwrap(),
            b"snapshot-data-bytes",
            "mutating restore copy 1 must not alter the snapshot directory"
        );
        assert_eq!(
            fs::read(&d2).unwrap(),
            b"snapshot-data-bytes",
            "restore copy 2 must stay isolated from copy 1"
        );

        // Changing kernel bytes causes --restore to refuse before starting QEMU.
        fs::write(&kernel_path, b"different-kernel-image").unwrap();
        let err = resolve(VmCommand {
            restore: Some(snap_dir.clone()),
            ..minimal_command()
        })
        .expect_err("changed kernel must be refused before starting QEMU");
        assert!(matches!(
            err,
            VmConfigError::RestoreArtifactMismatch { kind: "kernel", .. }
        ));

        // Restore original kernel, then change bootfs bytes -> refused before starting QEMU.
        fs::write(&kernel_path, b"kernel-image-bytes").unwrap();
        fs::write(&bootfs_path, b"different-bootfs-payload").unwrap();
        let err = resolve(VmCommand {
            restore: Some(snap_dir.clone()),
            ..minimal_command()
        })
        .expect_err("changed bootfs must be refused before starting QEMU");
        assert!(matches!(
            err,
            VmConfigError::RestoreArtifactMismatch { kind: "bootfs", .. }
        ));

        // Restore bootfs, remove state file -> refused before starting QEMU.
        fs::write(&bootfs_path, b"bootfs-payload-bytes").unwrap();
        fs::remove_file(snap_dir.join(SNAPSHOT_STATE_FILE)).unwrap();
        let err = resolve(VmCommand {
            restore: Some(snap_dir),
            ..minimal_command()
        })
        .expect_err("missing state file must be refused");
        assert!(matches!(
            err,
            VmConfigError::MissingSnapshotArtifact {
                kind: "migration state",
                ..
            }
        ));
    }

    #[test]
    fn should_build_workspace_inspector_skips_running_binary_and_env_override() {
        let tempdir = TempDir::new().expect("tempdir");
        let repo = tempdir.path().join("repo");
        let debug_bin = repo
            .join("target")
            .join("debug")
            .join(format!("helios{}", std::env::consts::EXE_SUFFIX));
        let release_bin = repo
            .join("target")
            .join("release")
            .join(format!("helios{}", std::env::consts::EXE_SUFFIX));
        fs::create_dir_all(debug_bin.parent().expect("debug dir")).expect("create debug dir");
        fs::create_dir_all(release_bin.parent().expect("release dir")).expect("create release dir");
        fs::write(&debug_bin, b"debug-bin").expect("write debug bin");
        fs::write(&release_bin, b"release-bin").expect("write release bin");

        // Running `target/release/helios` for a release build must not overwrite itself.
        assert!(!should_build_workspace_inspector(
            &repo,
            HostBuildProfile::Release,
            None,
            None,
            Some(&release_bin),
        ));

        // Symlinked invocation pointing at `target/release/helios` also resolves to itself.
        let alias = tempdir.path().join("helios-link");
        symlink(&release_bin, &alias).expect("symlink release bin");
        assert!(!should_build_workspace_inspector(
            &repo,
            HostBuildProfile::Release,
            None,
            None,
            Some(&alias),
        ));

        // Running `target/debug/helios` while building a release VM still builds release inspector.
        assert!(should_build_workspace_inspector(
            &repo,
            HostBuildProfile::Release,
            None,
            None,
            Some(&debug_bin),
        ));

        // Explicit `HELIOS_INSPECTOR_BIN` still skips the build regardless of current_exe.
        assert!(!should_build_workspace_inspector(
            &repo,
            HostBuildProfile::Release,
            Some(OsStr::new("/staged/helios")),
            None,
            Some(&debug_bin),
        ));

        // `CARGO_TARGET_DIR` override is respected when checking for self-overwrite.
        let custom_target = tempdir.path().join("custom-target");
        let custom_release = custom_target
            .join("release")
            .join(format!("helios{}", std::env::consts::EXE_SUFFIX));
        fs::create_dir_all(custom_release.parent().expect("custom release dir"))
            .expect("create custom release dir");
        fs::write(&custom_release, b"custom-release").expect("write custom release");
        assert!(!should_build_workspace_inspector(
            &repo,
            HostBuildProfile::Release,
            None,
            Some(custom_target.as_os_str()),
            Some(&custom_release),
        ));

        // When the target binary does not exist yet, it must still be built.
        fs::remove_file(&release_bin).expect("remove release bin");
        assert!(should_build_workspace_inspector(
            &repo,
            HostBuildProfile::Release,
            None,
            None,
            Some(&debug_bin),
        ));
    }

    #[test]
    fn accel_overrides_config_file_and_refuses_multiple_accelerators() {
        use clap::Parser as _;

        #[derive(clap::Parser)]
        struct VmLine {
            #[command(flatten)]
            command: VmCommand,
        }

        // Repeating `--accel` on the command line is rejected by clap.
        assert!(
            VmLine::try_parse_from(["helios", "--accel", "kvm", "--accel", "tcg"]).is_err(),
            "repeating --accel must be rejected"
        );

        let tempdir = tempfile::tempdir().expect("tempdir");
        let single_config = tempdir.path().join("single-accel.json");
        fs::write(&single_config, r#"{ "accel": ["kvm"] }"#).expect("write single-accel config");

        // Command line `--accel tcg` replaces the config file's `["kvm"]` rather than appending.
        let overridden = resolve(VmCommand {
            arch: VmArch::X86_64,
            config: Some(single_config.clone()),
            accel: Some("tcg".to_owned()),
            ..minimal_command()
        })
        .expect("--accel tcg overrides vm.json");
        assert_eq!(overridden.accel.as_deref(), Some("tcg"));
        assert_eq!(overridden.cpu.as_deref(), Some("max"));

        // Omitting `--accel` uses the config file's single accelerator.
        let from_file = resolve(VmCommand {
            arch: VmArch::X86_64,
            config: Some(single_config),
            accel: None,
            ..minimal_command()
        })
        .expect("single accelerator in vm.json resolves");
        assert_eq!(from_file.accel.as_deref(), Some("kvm"));
        assert_eq!(from_file.cpu.as_deref(), Some("host"));

        // A config file with multiple accelerators is refused even when `--accel` is given.
        let multi_config = tempdir.path().join("multi-accel.json");
        fs::write(&multi_config, r#"{ "accel": ["kvm", "tcg"] }"#)
            .expect("write multi-accel config");
        for cli_accel in [None, Some("tcg".to_owned())] {
            let error = resolve(VmCommand {
                arch: VmArch::X86_64,
                config: Some(multi_config.clone()),
                accel: cli_accel,
                ..minimal_command()
            })
            .expect_err("multiple accelerators in vm.json must be refused");
            assert!(
                matches!(
                    error,
                    VmConfigError::MultipleAccelerators { ref accelerators }
                        if accelerators == &["kvm", "tcg"]
                ),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn explicit_default_baud_overrides_config_file() {
        use clap::Parser as _;

        #[derive(clap::Parser)]
        struct VmLine {
            #[command(flatten)]
            command: VmCommand,
        }

        let tempdir = tempfile::tempdir().expect("tempdir");
        let config = tempdir.path().join("baud.json");
        fs::write(&config, r#"{ "baud": 9600 }"#).expect("write baud config");

        // Omitting `--baud` takes the config file's baud.
        let parsed_omitted = VmLine::try_parse_from([
            "helios",
            "--no-build",
            "--accel",
            "tcg",
            "--config",
            config.to_str().expect("utf-8 path"),
        ])
        .expect("omitted --baud parses");
        assert_eq!(parsed_omitted.command.baud, None);
        let resolved_omitted = resolve(parsed_omitted.command).expect("resolves with file baud");
        assert_eq!(resolved_omitted.baud, 9600);

        // Passing `--baud 115200` (the default) explicitly wins over the config file's 9600.
        let parsed_default = VmLine::try_parse_from([
            "helios",
            "--no-build",
            "--accel",
            "tcg",
            "--config",
            config.to_str().expect("utf-8 path"),
            "--baud",
            &DEFAULT_BAUD.to_string(),
        ])
        .expect("explicit default --baud parses");
        assert_eq!(parsed_default.command.baud, Some(DEFAULT_BAUD));
        let resolved_default =
            resolve(parsed_default.command).expect("resolves with explicit default baud");
        assert_eq!(resolved_default.baud, DEFAULT_BAUD);

        // Without a config file or `--baud`, resolution falls back to DEFAULT_BAUD.
        let resolved_fallback = resolve(VmCommand {
            config: Some(tempdir.path().join("missing.json")),
            baud: None,
            ..minimal_command()
        })
        .expect("resolves to DEFAULT_BAUD");
        assert_eq!(resolved_fallback.baud, DEFAULT_BAUD);
    }

    #[test]
    fn qemu_options_escape_commas_in_firmware_disk_share_audio_and_endpoint_paths() {
        let comma_path = Path::new("/tmp/dir,with,commas/image,1.raw");

        assert_eq!(
            pflash_drive(comma_path, true).to_string(),
            "if=pflash,format=raw,readonly=on,file=/tmp/dir,,with,,commas/image,,1.raw"
        );
        assert_eq!(
            pflash_drive(comma_path, false).to_string(),
            "if=pflash,format=raw,file=/tmp/dir,,with,,commas/image,,1.raw"
        );

        let mut qemu = Command::new("true");
        configure_boot_disk(
            &mut qemu,
            VmBootDiskProfile::VirtioPci,
            comma_path,
            VirtioDeviceProfile::default(),
        );
        configure_data_disk(
            &mut qemu,
            VmDataDiskProfile::VirtioPci,
            comma_path,
            VirtioDeviceProfile::default(),
        );
        configure_host_share(
            &mut qemu,
            VmHostShareProfile::Virtio9pPci,
            comma_path,
            HostShareAccess::ReadOnly,
            VirtioDeviceProfile::default(),
        );
        let args: Vec<String> = qemu
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.contains(
                &"if=none,format=raw,file=/tmp/dir,,with,,commas/image,,1.raw,id=bootdisk"
                    .to_owned()
            ),
            "boot disk drive must escape commas: {args:?}"
        );
        assert!(
            args.contains(
                &"if=none,format=raw,file=/tmp/dir,,with,,commas/image,,1.raw,id=data".to_owned()
            ),
            "data disk drive must escape commas: {args:?}"
        );
        assert!(
            args.contains(
                &"local,id=hostfs,path=/tmp/dir,,with,,commas/image,,1.raw,security_model=none,multidevs=remap,readonly=on"
                    .to_owned()
            ),
            "9p fsdev must escape commas: {args:?}"
        );

        let audio = VmAudioDev::Wav {
            path: comma_path.to_path_buf(),
        };
        assert_eq!(
            audio.options().expect("wav audiodev").to_string(),
            "wav,path=/tmp/dir,,with,,commas/image,,1.raw,id=snd0"
        );

        let endpoint = unix_endpoint(Path::new("/tmp/a,b"), "qmp.sock").expect("short path");
        assert_eq!(endpoint, "unix:/tmp/a,,b/qmp.sock,server=on,wait=off");
        assert_eq!(
            unix_socket_of(&endpoint),
            Some(PathBuf::from("/tmp/a,b/qmp.sock"))
        );
        assert_eq!(
            vnc_endpoint(Path::new("/tmp/a,b/vnc.sock")),
            "unix:/tmp/a,,b/vnc.sock"
        );
    }

    fn pid_is_alive(pid: u32) -> bool {
        let pid = libc::pid_t::try_from(pid).expect("pid fits in pid_t");
        // SAFETY: `kill(pid, 0)` checks process existence without sending a
        // signal or taking any pointers.
        let rc = unsafe { libc::kill(pid, 0) };
        if rc == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }

    fn wait_for_file(path: &Path, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while !path.exists() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for test sentinel {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn vm_child_drop_guard_kills_and_reaps_child_on_early_setup_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing_socket = dir.path().join("never-created.sock");
        let qemu_log = dir.path().join("qemu.log");
        fs::write(&qemu_log, "").unwrap();

        let mut spawned_pid = None;
        let result: Result<VmChild, VmRuntimeError> = (|| {
            let mut command = Command::new("sleep");
            command
                .arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            keep_off_the_terminal(&mut command);
            let mut child = VmChild::spawn(&mut command, Path::new("sleep"), None)?;
            spawned_pid = Some(child.id());
            wait_for_socket_with_timeout(
                &missing_socket,
                &qemu_log,
                &mut child,
                Duration::from_millis(60),
            )?;
            Ok(child)
        })();

        assert!(
            matches!(result, Err(VmRuntimeError::SocketTimedOut { .. })),
            "expected socket timeout error"
        );
        let pid = spawned_pid.expect("child should have spawned before socket wait");
        assert!(
            !pid_is_alive(pid),
            "early setup error left child pid {pid} running or unreaped"
        );
    }

    #[test]
    fn vm_child_shutdown_sends_sigterm_for_graceful_exit_before_sigkill() {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        let marker = dir.path().join("finalized");

        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(
                "trap 'kill \"$sleeper\" 2>/dev/null; printf finalized > \"$1\"; exit 0' TERM; \
                 sleep 60 & sleeper=$!; printf ready > \"$2\"; wait \"$sleeper\"",
            )
            .arg("_")
            .arg(&marker)
            .arg(&ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        keep_off_the_terminal(&mut command);
        let mut child = VmChild::spawn(&mut command, Path::new("/bin/sh"), None).unwrap();
        let pid = child.id();

        wait_for_file(&ready, Duration::from_secs(2));
        child.shutdown_with_timeouts(Duration::from_millis(100), Duration::from_secs(2));

        assert_eq!(
            fs::read_to_string(&marker).unwrap_or_default(),
            "finalized",
            "graceful shutdown must deliver SIGTERM and wait before SIGKILL"
        );
        assert!(
            !pid_is_alive(pid),
            "child pid {pid} should be reaped after graceful shutdown"
        );
    }

    #[test]
    fn vm_child_shutdown_escalates_to_sigkill_when_child_ignores_sigterm() {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");

        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("trap '' TERM; printf ready > \"$1\"; exec sleep 60")
            .arg("_")
            .arg(&ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        keep_off_the_terminal(&mut command);
        let mut child = VmChild::spawn(&mut command, Path::new("/bin/sh"), None).unwrap();
        let pid = child.id();

        wait_for_file(&ready, Duration::from_secs(2));
        let started = Instant::now();
        child.shutdown_with_timeouts(Duration::from_millis(100), Duration::from_millis(200));
        let elapsed = started.elapsed();

        assert!(
            elapsed >= Duration::from_millis(180),
            "shutdown escalated before the graceful deadline elapsed ({elapsed:?})"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "shutdown did not escalate promptly after deadline ({elapsed:?})"
        );
        assert!(
            !pid_is_alive(pid),
            "child pid {pid} should be killed and reaped after SIGKILL escalation"
        );
    }

    #[test]
    fn vm_child_shutdown_uses_qmp_quit_before_sigterm() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let qmp_socket = dir.path().join("qmp.sock");
        let ready = dir.path().join("ready");
        let quit_flag = dir.path().join("quit-flag");
        let outcome = dir.path().join("outcome");

        let listener = UnixListener::bind(&qmp_socket).unwrap();
        let flag_for_server = quit_flag.clone();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            peer.write_all(b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n")
                .unwrap();
            let mut reader = BufReader::new(peer.try_clone().unwrap());

            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let caps: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(caps["execute"], "qmp_capabilities");
            let reply = serde_json::json!({ "return": {}, "id": caps["id"] });
            serde_json::to_writer(&mut peer, &reply).unwrap();
            peer.write_all(b"\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            let quit: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(quit["execute"], "quit");
            let reply = serde_json::json!({ "return": {}, "id": quit["id"] });
            serde_json::to_writer(&mut peer, &reply).unwrap();
            peer.write_all(b"\n").unwrap();
            fs::write(&flag_for_server, "quit").unwrap();
        });

        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(
                "trap '' TERM; printf ready > \"$1\"; \
                 while [ ! -f \"$2\" ]; do sleep 0.02; done; \
                 printf qmp-clean > \"$3\"",
            )
            .arg("_")
            .arg(&ready)
            .arg(&quit_flag)
            .arg(&outcome)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        keep_off_the_terminal(&mut command);
        let mut child =
            VmChild::spawn(&mut command, Path::new("/bin/sh"), Some(qmp_socket)).unwrap();
        let pid = child.id();

        wait_for_file(&ready, Duration::from_secs(2));
        child.shutdown_with_timeouts(Duration::from_secs(1), Duration::from_secs(2));
        server.join().unwrap();

        assert_eq!(
            fs::read_to_string(&outcome).unwrap_or_default(),
            "qmp-clean",
            "QMP quit must shut the child down cleanly before SIGTERM or SIGKILL"
        );
        assert!(
            !pid_is_alive(pid),
            "child pid {pid} should be reaped after QMP quit"
        );
    }

    #[test]
    fn pipe_death_watcher_disarms_without_killing_child() {
        let mut command = Command::new("sleep");
        command
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let mut child = command.spawn().unwrap();
        let mut watcher = PipeDeathWatcher::arm(child.id()).unwrap();

        watcher.disarm();
        assert!(
            child.try_wait().unwrap().is_none(),
            "disarming the watcher must not kill the watched child"
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn pipe_death_watcher_kills_child_when_pipe_closes_without_disarm() {
        use std::os::unix::process::ExitStatusExt as _;

        let mut command = Command::new("sleep");
        command
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let mut child = command.spawn().unwrap();
        let mut watcher = PipeDeathWatcher::arm(child.id()).unwrap();

        // Dropping the write end without writing the disarm line matches what
        // the kernel does when the inspector dies by SIGKILL.
        drop(watcher.disarm_tx.take());
        let _ = watcher.watcher.wait();

        let deadline = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "watcher did not kill child after pipe EOF"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "watcher must kill the orphaned child with SIGKILL"
        );
    }
}
