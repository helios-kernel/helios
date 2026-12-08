use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::{Args as ClapArgs, ValueEnum};
use helios_wit_rpc::RpcError;
use helios_wit_rpc::inspector::helios::system::programs::{
    self as system_programs, ChildTermination, ExecErrorKind, ExecResult,
};
use helios_wit_rpc::inspector_fs::{self, FsRpcError};
use serde::{Deserialize, Serialize};

use crate::programs::ProgramError;
use crate::system::SystemError;
use crate::vm::VcpuStateCapture;

const HOST_HTTP_LARGE_PAYLOAD_FILE: &str = "payload-64m.bin";
const WORKLOAD_MANIFEST_SCHEMA_VERSION: u16 = 2;
/// Prefix of the stdout lines a workload uses to report a secondary
/// measurement, `bench.<name>=<number>`; the Linux runner parses the same
/// lines so every side of the comparison carries the same metric names.
const METRIC_LINE_PREFIX: &str = "bench.";
/// The metric an AOT iteration records the compiler plugin's worker count
/// under; `helios-compiler-host` reports the Linux side's under the same name.
const COMPILER_WORKERS_METRIC: &str = "compiler_workers";
/// Phase markers printed by a workload with `sample_host_rss: true` so the
/// inspector samples the QEMU process's host-side RSS at exact phase boundaries.
const PHASE_BEFORE_EVICTION: &str = "phase:before-eviction";
const PHASE_AFTER_EVICTION: &str = "phase:after-eviction";
const HOST_RSS_BEFORE_METRIC: &str = "host_rss_before_eviction_bytes";
const HOST_RSS_AFTER_METRIC: &str = "host_rss_after_eviction_bytes";

/// How long one workload iteration may take before the run gives up on
/// it.
///
/// Nothing else bounds it. A workload runs inside the guest and is
/// reported by an RPC that simply never answers if the guest stops
/// making progress, so a hung transfer used to hold the lane until the
/// job's own timeout hours later — and a lane that hangs says less
/// about the failure than a lane that fails, while costing far more.
/// The measured medians on a KVM lane are milliseconds and the largest
/// workload moves 64 MiB, so three minutes is orders of magnitude of
/// headroom over anything healthy and still turns a hang into a named
/// failure inside one step.
pub(crate) const DEFAULT_WORKLOAD_TIMEOUT_SECONDS: u32 = 180;

/// How long the post-failure network-counter read may take.
///
/// Short because it runs after a failure that may itself be a guest that
/// stopped answering: the counters are worth a few seconds of a lane's
/// time and not a minute of it.
const NETWORK_COUNTER_DEADLINE_SECONDS: u32 = 10;

/// How long the read of the guest's ISA level at the start of a run may
/// take. The guest has just answered the boot handshake, so a few seconds
/// is the bound a healthy one needs.
const GUEST_ISA_DEADLINE_SECONDS: u32 = 10;

/// The instruction-set level the guest kernel compiled guest code for, as
/// the guest reports it through `helios:system/inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct GuestIsa {
    /// The level name, such as `x86-64-v4`.
    pub(crate) level: String,
    /// The features used beyond the level; empty when there are none.
    pub(crate) extras: Vec<String>,
}

impl From<&helios_wit_rpc::inspector_snapshot::Processors> for GuestIsa {
    fn from(processors: &helios_wit_rpc::inspector_snapshot::Processors) -> Self {
        Self {
            level: processors.guest_isa_level.clone(),
            extras: processors.guest_isa_extras.clone(),
        }
    }
}

/// A workload that never came back.
///
/// Typed rather than a bare message because the deadline is the one
/// failure the runner reports about a workload it has no output for:
/// the RPC never answered, so there is nothing to validate and nothing
/// to print, and what the lane needs to read is which workload, which
/// iteration, and how long it was given.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WorkloadBenchError {
    #[error(
        "workload {workload} iteration {iteration} did not finish within {seconds}s; \
         the guest never answered, so neither of its streams was captured"
    )]
    WorkloadTimedOut {
        workload: String,
        iteration: u16,
        seconds: u32,
    },
    #[error(
        "the guest did not answer {step} within {seconds}s; the run's workloads are \
         already recorded, so the guest is torn down rather than waited on"
    )]
    GuestStepTimedOut { step: &'static str, seconds: u32 },
    #[error("workload-bench --iterations must be non-zero")]
    ZeroIterations,
    #[error("{source}")]
    Selection {
        #[from]
        source: WorkloadSelectionError,
    },
    #[error("{source}")]
    Input {
        #[from]
        source: WorkloadInputError,
    },
    #[error("failed to run workload {workload}: {source}")]
    RunWorkload {
        workload: String,
        #[source]
        source: ProgramError,
    },
    #[error("workload {workload} exited with code {exit_code}{stderr}")]
    WorkloadExited {
        workload: String,
        exit_code: u32,
        /// The tail of the workload's own stderr, already folded onto one
        /// line by [`quoted_stderr`].
        stderr: String,
    },
    #[error("failed to read AOT workload wasm {path}: {source}")]
    ReadAotWasm {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to upload {path}: {source}")]
    UploadAotWasm {
        path: String,
        #[source]
        source: FsRpcError,
    },
    #[error("failed to AOT compile workload {workload}: {source}")]
    AotCompile {
        workload: String,
        #[source]
        source: RpcError,
    },
    #[error("remote AOT workload {workload} failed: {kind:?}: {detail}")]
    AotRefused {
        workload: String,
        kind: ExecErrorKind,
        detail: String,
    },
    #[error("workload {workload} iteration {iteration} failed validation: {source}")]
    Validation {
        workload: String,
        iteration: u16,
        #[source]
        source: WorkloadOutputError,
    },
    #[error("{source}")]
    Output {
        #[from]
        source: WorkloadOutputError,
    },
    #[error("cannot compute median for empty sample set")]
    EmptyMedianSample,
    #[error("failed to write the workload bench record stream: {source}")]
    WriteRecord {
        #[source]
        source: std::io::Error,
    },
    #[error("failed to encode a workload bench record: {source}")]
    EncodeRecord {
        #[source]
        source: serde_json::Error,
    },
    #[error("{source}")]
    Guest {
        #[from]
        source: SystemError,
    },
    #[error("{source}")]
    HostCpu {
        #[from]
        source: HostCpuError,
    },
    #[error("{source}")]
    GitSha {
        #[from]
        source: GitShaError,
    },
    #[error("failed to read host RSS for QEMU pid {pid}: {source}")]
    HostRss {
        pid: u32,
        #[source]
        source: ProcessRssError,
    },
    #[error("workload {workload} did not emit host RSS phase marker `{phase}`")]
    MissingHostRssPhase {
        workload: String,
        phase: &'static str,
    },
    #[error("workload {workload} stream RPC failed during {step}: {source}")]
    StreamRpc {
        workload: String,
        step: &'static str,
        #[source]
        source: RpcError,
    },
}

impl WorkloadBenchError {
    /// The guest's panic report when this failure is a dead guest.
    ///
    /// A panicked kernel answers no further RPC, so the transport
    /// reports it as a typed fault rather than letting the read block
    /// until the outer deadline; the bench driver has to tell that apart
    /// from a workload that merely failed. The walk is over this enum's
    /// own variants, so a variant that gains an RPC source has to say
    /// here whether it can carry a panic.
    pub(crate) fn guest_panic(&self) -> Option<&str> {
        match self {
            Self::RunWorkload { source, .. } => source.guest_panic(),
            Self::UploadAotWasm { source, .. } => source.guest_panic(),
            Self::AotCompile { source, .. } => source.guest_panic(),
            Self::StreamRpc { source, .. } => source.guest_panic(),
            Self::Guest { source } => source.guest_panic(),
            Self::WorkloadTimedOut { .. }
            | Self::GuestStepTimedOut { .. }
            | Self::ZeroIterations
            | Self::Selection { .. }
            | Self::Input { .. }
            | Self::WorkloadExited { .. }
            | Self::ReadAotWasm { .. }
            | Self::AotRefused { .. }
            | Self::Validation { .. }
            | Self::Output { .. }
            | Self::EmptyMedianSample
            | Self::WriteRecord { .. }
            | Self::EncodeRecord { .. }
            | Self::HostCpu { .. }
            | Self::GitSha { .. }
            | Self::HostRss { .. }
            | Self::MissingHostRssPhase { .. } => None,
        }
    }
}

/// Why the run has no usable set of workloads to measure.
///
/// Every variant is a manifest or a command line the run refuses before
/// it boots anything: the manifest could not be read, its schema is not
/// the one this inspector speaks, the selection matched nothing, or an
/// entry does not carry what its runner needs.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WorkloadSelectionError {
    #[error("failed to read workload manifest {path}: {source}")]
    ReadManifest {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to decode workload manifest {path}: {source}")]
    DecodeManifest {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("unsupported workload manifest schema_version {found}, expected {expected}")]
    ManifestSchema { found: u16, expected: u16 },
    #[error("workload selection matched no manifest entries")]
    NoEntriesSelected,
    #[error("unknown or filtered workload {requested}")]
    UnknownWorkload { requested: String },
    #[error("{runner} workload {workload} is missing {field}")]
    MissingField {
        /// The runner the manifest entry named, spelled as the message
        /// reads it.
        runner: &'static str,
        workload: String,
        /// The manifest key the entry has to carry for that runner.
        field: &'static str,
    },
    #[error("workload {workload} is missing command")]
    MissingCommand { workload: String },
}

/// Why a workload cannot be rendered for this run.
///
/// A workload's script names the host endpoints it needs, and the run
/// carries them as flags. Each variant names the workload and the flag,
/// because the fix is always to pass that flag to that run.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WorkloadInputError {
    #[error("workload {workload} requires {flags} for VM-visible {purpose}")]
    MissingHostEndpoint {
        workload: String,
        /// The flag or flags the workload needs, spelled as the message
        /// reads them.
        flags: &'static str,
        /// What those flags provide.
        purpose: &'static str,
    },
    #[error("host HTTP URL has no path segment: {url}")]
    HostHttpUrlHasNoPath { url: String },
}

/// Why a workload's own output is not the output the manifest describes.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WorkloadOutputError {
    #[error("workload {workload} stdout did not contain expected text {expected:?}")]
    StdoutMissingText { workload: String, expected: String },
    #[error("workload {workload} wrote stderr")]
    WroteStderr { workload: String },
    #[error("metric line {line:?} has no `=`")]
    MetricLineHasNoAssignment { line: String },
    #[error("metric line {line:?} has a non-numeric value: {source}")]
    MetricValueNotNumeric {
        line: String,
        #[source]
        source: core::num::ParseFloatError,
    },
    #[error("metric {name:?} was reported twice")]
    DuplicateMetric { name: String },
    #[error("failed to write the workload output report: {source}")]
    Write {
        #[source]
        source: std::io::Error,
    },
}

/// Why the run could not name the host CPU it measured on.
///
/// The model has no fallback — an architecture in its place would let a
/// cross-run comparison believe two machines were one — so every way of
/// failing to read it names the source it was reading.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HostCpuError {
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "only a Linux host reads the model out of /proc/cpuinfo"
        )
    )]
    #[error("failed to read /proc/cpuinfo for the host CPU model: {source}")]
    ReadCpuinfo {
        #[source]
        source: std::io::Error,
    },
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "only a Linux host reads the model out of /proc/cpuinfo"
        )
    )]
    #[error("/proc/cpuinfo names no non-empty `model name`")]
    CpuinfoHasNoModelName,
    #[cfg_attr(
        not(target_os = "macos"),
        expect(dead_code, reason = "only a macOS host reads the model out of sysctl")
    )]
    #[error("failed to spawn sysctl -n {SYSCTL_CPU_BRAND_KEY}: {source}")]
    SpawnSysctl {
        #[source]
        source: std::io::Error,
    },
    #[cfg_attr(
        not(target_os = "macos"),
        expect(dead_code, reason = "only a macOS host reads the model out of sysctl")
    )]
    #[error("sysctl -n {SYSCTL_CPU_BRAND_KEY} exited with status {status}")]
    SysctlExited { status: std::process::ExitStatus },
    #[cfg_attr(
        not(target_os = "macos"),
        expect(dead_code, reason = "only a macOS host reads the model out of sysctl")
    )]
    #[error("sysctl -n {SYSCTL_CPU_BRAND_KEY} output was not UTF-8: {source}")]
    SysctlNotUtf8 {
        #[source]
        source: std::string::FromUtf8Error,
    },
    #[cfg_attr(
        not(target_os = "macos"),
        expect(dead_code, reason = "only a macOS host reads the model out of sysctl")
    )]
    #[error("sysctl -n {SYSCTL_CPU_BRAND_KEY} printed nothing")]
    SysctlPrintedNothing,
    #[cfg_attr(
        any(target_os = "linux", target_os = "macos"),
        expect(
            dead_code,
            reason = "this host has one of the two sources the run record accepts"
        )
    )]
    #[error(
        "no host CPU model source on this platform: the run record needs /proc/cpuinfo \
         (Linux) or sysctl {SYSCTL_CPU_BRAND_KEY} (macOS)"
    )]
    UnsupportedPlatform,
}

/// The sysctl key naming the CPU model on macOS.
///
/// Named separately so every message renders the same key the reader
/// asks for, on every host.
const SYSCTL_CPU_BRAND_KEY: &str = "machdep.cpu.brand_string";

/// Why the run could not name the revision it measured.
#[derive(Debug, thiserror::Error)]
pub(crate) enum GitShaError {
    #[error("failed to spawn git rev-parse HEAD: {source}")]
    Spawn {
        #[source]
        source: std::io::Error,
    },
    #[error("git rev-parse HEAD exited with status {status}")]
    Exited { status: std::process::ExitStatus },
    #[error("git rev-parse HEAD output was not UTF-8: {source}")]
    NotUtf8 {
        #[source]
        source: std::string::FromUtf8Error,
    },
    #[error("git rev-parse HEAD printed nothing")]
    EmptyOutput,
}

#[derive(Debug, Clone, ClapArgs)]
pub(crate) struct WorkloadBenchCommand {
    /// Workload manifest shared with the Linux runner.
    #[arg(long, default_value = "tools/wasi-apps/workloads.json")]
    manifest: PathBuf,

    /// Number of measured executions per workload.
    #[arg(long, default_value_t = 5)]
    iterations: u16,

    /// Restrict the run to named workloads. Repeat for multiple workloads.
    #[arg(long = "workload")]
    workloads: Vec<String>,

    /// Restrict the run to workload classes. Repeat for multiple classes.
    #[arg(long = "class", value_enum)]
    classes: Vec<WorkloadClass>,

    /// Host HTTP URL visible from inside the VM for workloads requiring host networking.
    #[arg(long)]
    host_http_url: Option<String>,

    /// Host TCP address visible from inside the VM for raw TCP throughput workloads.
    #[arg(long)]
    host_tcp_host: Option<String>,

    /// Host TCP port visible from inside the VM for raw TCP throughput workloads.
    #[arg(long)]
    host_tcp_port: Option<u16>,

    /// Host TCP port of the sink that raw TCP upload workloads write to.
    #[arg(long)]
    host_tcp_upload_port: Option<u16>,

    /// Host TCP echo port visible from inside the VM for round-trip latency workloads.
    #[arg(long)]
    host_tcp_echo_port: Option<u16>,

    /// Record a workload that fails as a `failure` record and go on to the
    /// next one, instead of ending the run at the first failure. The
    /// benchmark suite runs this way so every cell of its report is
    /// accounted for; the exit status stays zero and the JSONL is the record.
    #[arg(long)]
    pub(crate) keep_going: bool,

    /// Write folded kernel/user profile samples collected during the workload run.
    #[arg(long)]
    pub(crate) profile_output: Option<PathBuf>,

    /// Write folded kernel-only profile samples collected during the workload run.
    #[arg(long)]
    pub(crate) kernel_profile_output: Option<PathBuf>,

    /// Write the instruction addresses the guest's timers sampled during the
    /// workload run, as a folded profile of wasm and kernel functions.
    /// Sampling runs only when this is given: it raises every guest
    /// processor's timer rate tenfold, so the run's timings are perturbed.
    #[arg(long)]
    pub(crate) instruction_profile_output: Option<PathBuf>,

    /// Write folded user-only profile samples collected during the workload run.
    #[arg(long)]
    pub(crate) user_profile_output: Option<PathBuf>,

    /// Write structured kernel/user perf metrics collected during the workload run.
    #[arg(long)]
    pub(crate) perf_metrics_output: Option<PathBuf>,

    /// Write the guest kernel's LLVM raw profile after the run, and the
    /// `llvm-profdata merge` of it beside the file. Only an instrumented
    /// kernel (`vm --profile-generate`) carries one (docs/pgo.md).
    #[arg(long)]
    pub(crate) llvm_raw_profile_output: Option<PathBuf>,

    /// Diagnosis: write the guest's network counters to stderr before the
    /// first iteration of each workload, after every iteration and after
    /// the last. The samples are taken outside every iteration's measured interval; the JSONL on
    /// stdout is unchanged.
    #[arg(long)]
    pub(crate) network_counters: bool,

    /// Seconds one workload iteration may take before the run fails it.
    #[arg(long, default_value_t = DEFAULT_WORKLOAD_TIMEOUT_SECONDS)]
    pub(crate) workload_timeout_seconds: u32,
}

/// Why the run could not read the host-side RSS of the QEMU process.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ProcessRssError {
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "only a Linux host reads VmRSS out of /proc/<pid>/status"
        )
    )]
    #[error("failed to read /proc/{pid}/status: {source}")]
    ReadProcStatus {
        pid: u32,
        #[source]
        source: std::io::Error,
    },
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "only a Linux host reads VmRSS out of /proc/<pid>/status"
        )
    )]
    #[error("/proc/pid/status has no valid `VmRSS:` kB line")]
    MissingVmRss,
    #[cfg_attr(
        not(target_os = "macos"),
        expect(dead_code, reason = "only a macOS host reads RSS via ps")
    )]
    #[error("failed to spawn ps for pid {pid}: {source}")]
    SpawnPs {
        pid: u32,
        #[source]
        source: std::io::Error,
    },
    #[cfg_attr(
        not(target_os = "macos"),
        expect(dead_code, reason = "only a macOS host reads RSS via ps")
    )]
    #[error("ps exited with status {status}")]
    PsExited { status: std::process::ExitStatus },
    #[cfg_attr(
        not(target_os = "macos"),
        expect(dead_code, reason = "only a macOS host reads RSS via ps")
    )]
    #[error("ps reported a non-numeric RSS {raw:?}: {source}")]
    InvalidPsRss {
        raw: String,
        #[source]
        source: core::num::ParseIntError,
    },
    #[cfg_attr(
        any(target_os = "linux", target_os = "macos"),
        expect(
            dead_code,
            reason = "this host has one of the two RSS sources this reader supports"
        )
    )]
    #[error("host-side QEMU RSS sampling requires Linux (/proc) or macOS (ps)")]
    UnsupportedPlatform,
}

/// The design claim a workload isolates; `docs/benchmarks.md` describes
/// each class and the Linux counterpart it is compared against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum WorkloadClass {
    Startup,
    Hostcall,
    Ipc,
    Sched,
    Net,
    Fs,
    Compute,
    Memory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum WorkloadRunner {
    Shell,
    Program,
    HeliosAot,
}

#[derive(Debug, Deserialize)]
struct WorkloadManifest {
    schema_version: u16,
    workloads: Vec<Workload>,
}

#[derive(Debug, Clone, Deserialize)]
struct Workload {
    name: String,
    class: WorkloadClass,
    /// Whether the regression gate and the README table carry this workload.
    #[serde(default)]
    headline: bool,
    runner: WorkloadRunner,
    #[serde(rename = "description")]
    _description: String,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    boot_programs: Vec<String>,
    #[serde(default)]
    stdout_contains: Vec<String>,
    #[serde(default)]
    stderr_empty: bool,
    #[serde(default)]
    requires_host_http: bool,
    #[serde(default)]
    requires_host_tcp: bool,
    #[serde(default)]
    requires_host_tcp_echo: bool,
    #[serde(default)]
    wasm_path: Option<PathBuf>,
    #[serde(default)]
    remote_path: Option<String>,
    #[serde(default)]
    destination_path: Option<String>,
    #[serde(default)]
    throughput_bytes: Option<u64>,
    #[serde(default)]
    #[serde(rename = "vm_memory")]
    _vm_memory: Option<String>,
    #[serde(default)]
    #[serde(rename = "iteration_budget_seconds")]
    _iteration_budget_seconds: Option<u64>,
    #[serde(default)]
    sample_host_rss: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct VmProvenance {
    pub(crate) arch: &'static str,
    pub(crate) release: bool,
    pub(crate) smp: u16,
    pub(crate) memory: String,
    /// How the host backed that memory: a guest whose RAM is faulted in
    /// on first touch pays host page faults a preallocated one does not
    /// (#491).
    pub(crate) guest_ram: crate::vm::ResolvedGuestRam,
    pub(crate) cpu: Option<String>,
    pub(crate) accel: Vec<String>,
    /// The transport the inspector RPC that every workload is timed
    /// around rode: the serial line is QEMU's 16550 on x86-64 and
    /// costs an exit per byte, so a number without its transport is
    /// not comparable to one with (#413).
    pub(crate) rpc_transport: crate::vm::VmRpcTransport,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum JsonlRecord<'a> {
    Run {
        schema_version: u16,
        git_sha: String,
        /// The host CPU model this run was taken on.
        ///
        /// A shared CI runner does not pin the model, and two runs of one
        /// lane on two models are two machines rather than one machine
        /// twice: run 33990628290 reported every workload 20-40% faster
        /// than run 33987950977 because it landed on a faster host. A
        /// comparison across runs can only refuse that when each run
        /// record names the host it ran on (#173).
        host_cpu: String,
        vm: &'a VmProvenance,
        /// The ISA level the guest kernel compiled guest code for during
        /// this run, read from the guest over the inspector RPC.
        guest_isa: GuestIsa,
        /// Host-side and kernel-side bring-up timings for this VM boot.
        #[serde(skip_serializing_if = "Option::is_none")]
        boot_timing: Option<&'a crate::ready::BootTiming>,
        manifest: String,
        iterations: u16,
        selected_workloads: Vec<String>,
    },
    Iteration {
        workload: &'a str,
        class: WorkloadClass,
        headline: bool,
        runner: WorkloadRunner,
        iteration: u16,
        /// The host-side round trip: an `Instant` around the RPC, so the
        /// transport the RPC rode is inside it.
        elapsed_ms: f64,
        /// The launch's own duration as the kernel measured it, from the
        /// `exec` reply's `launch-nanos`: no transport is inside it (#491).
        /// Absent for a workload that is not a program launch — an AOT
        /// compile answers no `exec` reply.
        #[serde(skip_serializing_if = "Option::is_none")]
        launch_elapsed_ms: Option<f64>,
        /// Secondary measurements the workload printed as `bench.<name>=<number>`.
        metrics: BTreeMap<String, f64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        throughput_bytes: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        throughput_mib_per_second: Option<f64>,
        stdout: StreamValidation<'a>,
        stderr: StreamValidation<'a>,
        validation: ValidationSummary,
    },
    /// A workload that did not produce a summary: how far it got is in
    /// the iteration records before this one, and `error` says why it
    /// stopped. Written only under `--keep-going`.
    Failure {
        workload: &'a str,
        class: WorkloadClass,
        headline: bool,
        runner: WorkloadRunner,
        error: String,
    },
    Summary {
        workload: &'a str,
        class: WorkloadClass,
        headline: bool,
        runner: WorkloadRunner,
        median_elapsed_ms: f64,
        #[serde(skip_serializing_if = "Option::is_none")]
        throughput_bytes: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        throughput_mib_per_second: Option<f64>,
        iterations: u16,
        elapsed_ms: Vec<f64>,
        validation: ValidationSummary,
    },
}

#[derive(Debug, Serialize)]
struct StreamValidation<'a> {
    bytes: usize,
    contains: &'a [String],
    contains_ok: bool,
    empty_required: bool,
    empty_ok: bool,
}

#[derive(Debug, Clone, Copy, Serialize)]
struct ValidationSummary {
    ok: bool,
}

pub(crate) fn required_boot_programs(
    command: &WorkloadBenchCommand,
) -> Result<Vec<String>, WorkloadSelectionError> {
    let workloads = select_workloads(command)?;
    let mut programs = vec![
        "dash".to_owned(),
        "inspector-host".to_owned(),
        "inspector-tls".to_owned(),
        "inspector-worker".to_owned(),
    ];
    for workload in workloads {
        if matches!(
            workload.runner,
            WorkloadRunner::Shell | WorkloadRunner::Program
        ) {
            extend_unique(&mut programs, &workload.boot_programs);
        }
    }
    Ok(programs)
}

pub(crate) async fn run_inner(
    client: &mut crate::serial::RpcClient,
    command: &WorkloadBenchCommand,
    provenance: &VmProvenance,
    boot_timing: Option<&crate::ready::BootTiming>,
    vcpus: &VcpuStateCapture,
    qemu_pid: u32,
) -> Result<(), WorkloadBenchError> {
    if command.iterations == 0 {
        return Err(WorkloadBenchError::ZeroIterations);
    }
    let manifest_path = command.manifest.clone();
    let workloads = select_workloads(command)?;
    let selected_workloads = workloads
        .iter()
        .map(|workload| workload.name.clone())
        .collect::<Vec<_>>();
    let processors = guest_step_under_deadline(
        "guest ISA level",
        GUEST_ISA_DEADLINE_SECONDS,
        vcpus,
        async {
            Ok::<_, WorkloadBenchError>(
                crate::system::fetch_kernel_snapshot_prefixes(client, &["/kernel/processors"], 256)
                    .await?
                    .processors,
            )
        },
    )
    .await?;
    write_record(&JsonlRecord::Run {
        schema_version: 1,
        git_sha: git_sha()?,
        host_cpu: host_cpu()?,
        vm: provenance,
        guest_isa: GuestIsa::from(&processors),
        boot_timing,
        manifest: manifest_path.display().to_string(),
        iterations: command.iterations,
        selected_workloads,
    })?;

    let mut failed = Vec::new();
    let mut remaining = workloads.into_iter();
    while let Some(workload) = remaining.next() {
        let elapsed_ms = match measure_workload(client, &workload, command, vcpus, qemu_pid).await {
            Ok(elapsed_ms) => elapsed_ms,
            Err(error) if error.guest_panic().is_some() => {
                // The guest kernel is gone: every further workload would
                // measure a corpse. Record what this one and each of the
                // ones behind it never got to measure, so the report
                // carries a failed cell for each instead of silently
                // dropping them, then let the caller see the panic.
                //
                // The cells carry the panic report rather than the error
                // chain: every layer the panic crossed repeats it, and a
                // table cell wants the kernel's sentence once.
                let report = format!(
                    "guest kernel panicked during {}: {}",
                    workload.name,
                    error.guest_panic().unwrap_or_default()
                );
                eprintln!(
                    "helios-inspector: workload {} killed the guest; recording the rest as failed: {error}",
                    workload.name
                );
                for pending in core::iter::once(workload).chain(remaining) {
                    write_record(&JsonlRecord::Failure {
                        workload: &pending.name,
                        class: pending.class,
                        headline: pending.headline,
                        runner: pending.runner,
                        error: report.clone(),
                    })?;
                    failed.push(pending.name);
                }
                report_failed(&failed);
                return Err(error);
            }
            Err(error) if command.keep_going => {
                eprintln!(
                    "helios-inspector: workload {} failed; recorded and continuing: {error}",
                    workload.name
                );
                write_record(&JsonlRecord::Failure {
                    workload: &workload.name,
                    class: workload.class,
                    headline: workload.headline,
                    runner: workload.runner,
                    error: error.to_string(),
                })?;
                failed.push(workload.name.clone());
                continue;
            }
            Err(error) => return Err(error),
        };
        let median = median(&elapsed_ms)?;
        write_record(&JsonlRecord::Summary {
            workload: &workload.name,
            class: workload.class,
            headline: workload.headline,
            runner: workload.runner,
            median_elapsed_ms: median,
            throughput_bytes: workload.throughput_bytes,
            throughput_mib_per_second: throughput_mib_per_second(workload.throughput_bytes, median),
            iterations: command.iterations,
            elapsed_ms,
            validation: ValidationSummary { ok: true },
        })?;
    }
    report_failed(&failed);
    Ok(())
}

fn report_failed(failed: &[String]) {
    if failed.is_empty() {
        return;
    }
    eprintln!(
        "helios-inspector: {} workload(s) recorded as failed: {}",
        failed.len(),
        failed.join(", ")
    );
}

/// Times every iteration of one workload, writing its iteration records.
async fn measure_workload(
    client: &mut crate::serial::RpcClient,
    workload: &Workload,
    command: &WorkloadBenchCommand,
    vcpus: &VcpuStateCapture,
    qemu_pid: u32,
) -> Result<Vec<f64>, WorkloadBenchError> {
    let mut elapsed_ms = Vec::new();
    // Untimed: both samples sit outside every iteration's interval.
    if command.network_counters {
        write_guest_network_counters(client, workload, "before", vcpus).await;
    }
    for iteration in 1..=command.iterations {
        let attempt = match workload.runner {
            WorkloadRunner::Shell => {
                under_deadline(
                    workload,
                    iteration,
                    command,
                    vcpus,
                    run_shell_workload(client, workload, command),
                )
                .await
            }
            WorkloadRunner::Program => {
                under_deadline(
                    workload,
                    iteration,
                    command,
                    vcpus,
                    run_program_workload(client, workload, command, qemu_pid),
                )
                .await
            }
            WorkloadRunner::HeliosAot => {
                under_deadline(
                    workload,
                    iteration,
                    command,
                    vcpus,
                    run_aot_workload(client, workload, iteration),
                )
                .await
            }
        };
        let output = match attempt {
            Ok(output) => output,
            Err(error) => {
                write_guest_network_counters(
                    client,
                    workload,
                    &format!("iteration {iteration}"),
                    vcpus,
                )
                .await;
                return Err(error);
            }
        };
        let validation = match validate_output(workload, &output.stdout, &output.stderr) {
            Ok(validation) => validation,
            Err(source) => {
                write_guest_network_counters(
                    client,
                    workload,
                    &format!("iteration {iteration}"),
                    vcpus,
                )
                .await;
                return Err(WorkloadBenchError::Validation {
                    workload: workload.name.clone(),
                    iteration,
                    source,
                });
            }
        };
        elapsed_ms.push(output.elapsed_ms);
        write_record(&JsonlRecord::Iteration {
            workload: &workload.name,
            class: workload.class,
            headline: workload.headline,
            runner: workload.runner,
            iteration,
            elapsed_ms: output.elapsed_ms,
            launch_elapsed_ms: output.launch_elapsed_ms,
            metrics: workload_metrics(&output)?,
            throughput_bytes: workload.throughput_bytes,
            throughput_mib_per_second: throughput_mib_per_second(
                workload.throughput_bytes,
                output.elapsed_ms,
            ),
            stdout: stream_validation(&output.stdout, &workload.stdout_contains, false),
            stderr: stream_validation(&output.stderr, &[], workload.stderr_empty),
            validation,
        })?;
        // Untimed: the iteration's interval closed when its runner returned
        // (`elapsed_millis(started)`), before this request is sent.
        if command.network_counters {
            write_guest_network_counters(
                client,
                workload,
                &format!("after iteration {iteration}"),
                vcpus,
            )
            .await;
        }
    }
    if command.network_counters {
        write_guest_network_counters(client, workload, "after", vcpus).await;
    }
    Ok(elapsed_ms)
}

#[derive(Debug)]
struct WorkloadOutput {
    elapsed_ms: f64,
    /// The kernel's own duration of the launch, for a workload that is
    /// one; see [`JsonlRecord::Iteration`].
    launch_elapsed_ms: Option<f64>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    /// Measurements the guest returned in its reply rather than printed:
    /// recorded beside the `bench.<name>=` lines the stdout carries.
    reported: BTreeMap<String, f64>,
}

/// Runs one workload iteration under the run's per-iteration deadline.
///
/// The deadline is per iteration rather than per workload because that
/// is the unit the guest actually executes: five iterations of a
/// healthy workload should not buy the sixth a longer hang, and naming
/// the iteration is what says whether a workload failed cold or only
/// after it had already succeeded four times.
///
/// When it elapses the iteration's future is dropped, which abandons
/// the outstanding RPC, `vcpus` records what the guest's processors
/// were doing, and the error propagates out of the run — the caller
/// tears the guest down with it, so nothing is left executing.
async fn under_deadline(
    workload: &Workload,
    iteration: u16,
    command: &WorkloadBenchCommand,
    vcpus: &VcpuStateCapture,
    run: impl Future<Output = Result<WorkloadOutput, WorkloadBenchError>>,
) -> Result<WorkloadOutput, WorkloadBenchError> {
    let seconds = command.workload_timeout_seconds;
    let Some(result) = crate::runtime::timeout(Duration::from_secs(u64::from(seconds)), run).await
    else {
        let timed_out = WorkloadBenchError::WorkloadTimedOut {
            workload: workload.name.clone(),
            iteration,
            seconds,
        };
        vcpus.record(&timed_out).await;
        return Err(timed_out);
    };
    result
}

/// Runs one guest step of the run that is not a workload — the profile
/// hand-off, the tracing fetch, the teardown — under the same deadline a
/// workload iteration gets.
///
/// Every one of those is an RPC to the same guest, and a guest that has
/// stopped answering stops answering all of them. Without a bound here
/// the run's last words are the last workload's, and the process sits on
/// a dead VM until something outside it notices: run 33952047436 spent
/// ninety-five minutes that way, holding QEMU open behind it.
///
/// A step that times out has `vcpus` record what the guest's processors
/// were doing before the error goes back to the caller; the capture
/// reports its own failures and never stands in for the timeout.
pub(crate) async fn guest_step_under_deadline<T, E>(
    step: &'static str,
    seconds: u32,
    vcpus: &VcpuStateCapture,
    run: impl Future<Output = Result<T, E>>,
) -> Result<T, E>
where
    E: From<WorkloadBenchError>,
{
    let Some(result) = crate::runtime::timeout(Duration::from_secs(u64::from(seconds)), run).await
    else {
        let timed_out = WorkloadBenchError::GuestStepTimedOut { step, seconds };
        vcpus.record(&timed_out).await;
        return Err(timed_out.into());
    };
    result
}

async fn run_shell_workload(
    client: &mut crate::serial::RpcClient,
    workload: &Workload,
    command: &WorkloadBenchCommand,
) -> Result<WorkloadOutput, WorkloadBenchError> {
    let script = render_helios_template(
        workload
            .command
            .as_ref()
            .ok_or_else(|| WorkloadSelectionError::MissingCommand {
                workload: workload.name.clone(),
            })?,
        workload,
        command,
    )?;
    let started = Instant::now();
    let output = crate::programs::exec(client, "/bin/dash", &["-c".to_owned(), script])
        .await
        .map_err(|source| WorkloadBenchError::RunWorkload {
            workload: workload.name.clone(),
            source,
        })?;
    let elapsed_ms = elapsed_millis(started);
    launched_output(workload, elapsed_ms, output)
}

/// What one launched workload iteration produced: the host-side round
/// trip the caller timed beside the launch duration the kernel reported,
/// or the failure a non-zero exit is.
fn launched_output(
    workload: &Workload,
    elapsed_ms: f64,
    output: ExecResult,
) -> Result<WorkloadOutput, WorkloadBenchError> {
    if output.exit_code != 0 {
        write_guest_output(workload, &output.output.stdout, &output.output.stderr)?;
        return Err(WorkloadBenchError::WorkloadExited {
            workload: workload.name.clone(),
            exit_code: output.exit_code,
            stderr: quoted_stderr(&output.output.stderr),
        });
    }
    Ok(WorkloadOutput {
        elapsed_ms,
        launch_elapsed_ms: Some(millis_of(Duration::from_nanos(output.launch_nanos))),
        stdout: output.output.stdout,
        stderr: output.output.stderr,
        reported: BTreeMap::new(),
    })
}

async fn run_program_workload(
    client: &mut crate::serial::RpcClient,
    workload: &Workload,
    command: &WorkloadBenchCommand,
    qemu_pid: u32,
) -> Result<WorkloadOutput, WorkloadBenchError> {
    let program = render_helios_template(
        workload
            .program
            .as_ref()
            .ok_or_else(|| WorkloadSelectionError::MissingField {
                runner: "program",
                workload: workload.name.clone(),
                field: "program",
            })?,
        workload,
        command,
    )?;
    let args = workload
        .args
        .iter()
        .map(|arg| render_helios_template(arg, workload, command))
        .collect::<Result<Vec<_>, WorkloadInputError>>()?;
    if workload.sample_host_rss {
        return run_program_with_host_rss(client, workload, &program, &args, qemu_pid).await;
    }
    let started = Instant::now();
    let output = crate::programs::exec(client, &program, &args)
        .await
        .map_err(|source| WorkloadBenchError::RunWorkload {
            workload: workload.name.clone(),
            source,
        })?;
    let elapsed_ms = elapsed_millis(started);
    launched_output(workload, elapsed_ms, output)
}

/// Runs a program with streaming stdio so the inspector can sample the QEMU
/// process's host-side RSS at `phase:before-eviction` and `phase:after-eviction`
/// and acknowledge each phase on stdin.
async fn run_program_with_host_rss(
    client: &crate::serial::RpcClient,
    workload: &Workload,
    program: &str,
    args: &[String],
    qemu_pid: u32,
) -> Result<WorkloadOutput, WorkloadBenchError> {
    let started = Instant::now();
    let child = crate::programs::spawn(client, program, args)
        .await
        .map_err(|source| WorkloadBenchError::RunWorkload {
            workload: workload.name.clone(),
            source,
        })?;
    let (mut stdout_stream, stdout_done) =
        child
            .stdout()
            .await
            .map_err(|source| WorkloadBenchError::StreamRpc {
                workload: workload.name.clone(),
                step: "child.stdout",
                source,
            })?;
    let (mut stderr_stream, stderr_done) =
        child
            .stderr()
            .await
            .map_err(|source| WorkloadBenchError::StreamRpc {
                workload: workload.name.clone(),
                step: "child.stderr",
                source,
            })?;
    let (mut stdin_writer, stdin_reader) = helios_wit_rpc::stream::<u8>();
    let stdin_done =
        child
            .stdin(stdin_reader)
            .await
            .map_err(|source| WorkloadBenchError::StreamRpc {
                workload: workload.name.clone(),
                step: "child.stdin",
                source,
            })?;

    let stdout_fut = async {
        let mut stdout = Vec::new();
        let mut scanned = 0usize;
        let mut rss_before = None;
        let mut rss_after = None;
        loop {
            match stdout_stream.next_batch().await {
                Ok(Some(chunk)) => {
                    stdout.extend_from_slice(&chunk);
                    while let Some(rel) = stdout[scanned..].iter().position(|&b| b == b'\n') {
                        let line_end = scanned + rel;
                        let line = String::from_utf8_lossy(&stdout[scanned..line_end]);
                        let trimmed = line.trim_end_matches('\r');
                        if trimmed == PHASE_BEFORE_EVICTION {
                            let rss = read_process_rss_bytes(qemu_pid).map_err(|source| {
                                WorkloadBenchError::HostRss {
                                    pid: qemu_pid,
                                    source,
                                }
                            })?;
                            rss_before = Some(rss);
                            stdin_writer
                                .send_batch(vec![b'\n'])
                                .await
                                .map_err(|source| WorkloadBenchError::StreamRpc {
                                    workload: workload.name.clone(),
                                    step: "child.stdin.ack(before-eviction)",
                                    source,
                                })?;
                        } else if trimmed == PHASE_AFTER_EVICTION {
                            let rss = read_process_rss_bytes(qemu_pid).map_err(|source| {
                                WorkloadBenchError::HostRss {
                                    pid: qemu_pid,
                                    source,
                                }
                            })?;
                            rss_after = Some(rss);
                            stdin_writer
                                .send_batch(vec![b'\n'])
                                .await
                                .map_err(|source| WorkloadBenchError::StreamRpc {
                                    workload: workload.name.clone(),
                                    step: "child.stdin.ack(after-eviction)",
                                    source,
                                })?;
                        }
                        scanned = line_end + 1;
                    }
                }
                Ok(None) => break,
                Err(source) => {
                    return Err(WorkloadBenchError::StreamRpc {
                        workload: workload.name.clone(),
                        step: "child.stdout.read",
                        source,
                    });
                }
            }
        }
        drop(stdin_writer);
        let _ = stdout_done.await;
        Ok((stdout, rss_before, rss_after))
    };

    let stderr_fut = async {
        let mut stderr = Vec::new();
        loop {
            match stderr_stream.next_batch().await {
                Ok(Some(chunk)) => stderr.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(source) => {
                    return Err(WorkloadBenchError::StreamRpc {
                        workload: workload.name.clone(),
                        step: "child.stderr.read",
                        source,
                    });
                }
            }
        }
        let _ = stderr_done.await;
        Ok(stderr)
    };

    let (stdout_res, stderr_res, _stdin_res) = tokio::join!(stdout_fut, stderr_fut, stdin_done);
    let (stdout, rss_before, rss_after) = stdout_res?;
    let stderr = stderr_res?;

    let status = child
        .wait()
        .await
        .map_err(|source| WorkloadBenchError::StreamRpc {
            workload: workload.name.clone(),
            step: "child.wait",
            source,
        })?
        .map_err(|error| WorkloadBenchError::RunWorkload {
            workload: workload.name.clone(),
            source: ProgramError::from(error),
        })?;
    let elapsed_ms = elapsed_millis(started);
    let exit_code = match status.termination {
        ChildTermination::Exited(code) => code,
        ChildTermination::Signaled(sig) => 128 + u32::from(sig.signal),
        ChildTermination::Trapped => 134,
        ChildTermination::Killed => 137,
    };
    if exit_code != 0 {
        write_guest_output(workload, &stdout, &stderr)?;
        return Err(WorkloadBenchError::WorkloadExited {
            workload: workload.name.clone(),
            exit_code,
            stderr: quoted_stderr(&stderr),
        });
    }
    let rss_before = rss_before.ok_or_else(|| WorkloadBenchError::MissingHostRssPhase {
        workload: workload.name.clone(),
        phase: PHASE_BEFORE_EVICTION,
    })?;
    let rss_after = rss_after.ok_or_else(|| WorkloadBenchError::MissingHostRssPhase {
        workload: workload.name.clone(),
        phase: PHASE_AFTER_EVICTION,
    })?;
    Ok(WorkloadOutput {
        elapsed_ms,
        launch_elapsed_ms: None,
        stdout,
        stderr,
        reported: BTreeMap::from([
            (HOST_RSS_BEFORE_METRIC.to_owned(), rss_before as f64),
            (HOST_RSS_AFTER_METRIC.to_owned(), rss_after as f64),
        ]),
    })
}

async fn run_aot_workload(
    client: &crate::serial::RpcClient,
    workload: &Workload,
    iteration: u16,
) -> Result<WorkloadOutput, WorkloadBenchError> {
    let missing = |field| WorkloadSelectionError::MissingField {
        runner: "AOT",
        workload: workload.name.clone(),
        field,
    };
    let wasm_path = workload
        .wasm_path
        .as_ref()
        .ok_or_else(|| missing("wasm_path"))?;
    let remote_path = workload
        .remote_path
        .as_ref()
        .ok_or_else(|| missing("remote_path"))?;
    let destination_path = workload
        .destination_path
        .as_ref()
        .ok_or_else(|| missing("destination_path"))?;
    let wasm = fs::read(wasm_path).map_err(|source| WorkloadBenchError::ReadAotWasm {
        path: wasm_path.display().to_string(),
        source,
    })?;
    if iteration == 1 {
        inspector_fs::write_file(client, remote_path, &wasm, false)
            .await
            .map_err(|source| WorkloadBenchError::UploadAotWasm {
                path: wasm_path.display().to_string(),
                source,
            })?;
    }

    let started = Instant::now();
    let outcome = system_programs::RpcClient::new(client.peer())
        .aot(system_programs::AotRequest {
            source_path: remote_path.clone(),
            destination_path: destination_path.clone(),
            hint: system_programs::AotHint::Performance,
            profile: false,
        })
        .await
        .map_err(|source| WorkloadBenchError::AotCompile {
            workload: workload.name.clone(),
            source,
        })?;
    let elapsed_ms = elapsed_millis(started);
    let result = outcome.map_err(|error| WorkloadBenchError::AotRefused {
        workload: workload.name.clone(),
        kind: error.kind,
        detail: error.detail,
    })?;
    Ok(WorkloadOutput {
        elapsed_ms,
        // An AOT compile is no program launch: `programs.aot` answers no
        // `exec` reply, so the host clock is the only one it has.
        launch_elapsed_ms: None,
        stdout: Vec::new(),
        stderr: Vec::new(),
        // The worker count the kernel's compiler plugin ran with, which the
        // report holds equal to the Linux + Wasmtime column's.
        reported: BTreeMap::from([(
            COMPILER_WORKERS_METRIC.to_owned(),
            f64::from(result.worker_threads),
        )]),
    })
}

fn select_workloads(
    command: &WorkloadBenchCommand,
) -> Result<Vec<Workload>, WorkloadSelectionError> {
    let manifest = load_manifest(&command.manifest)?;
    let mut selected = Vec::new();
    for workload in manifest.workloads {
        if !command.workloads.is_empty()
            && !command.workloads.iter().any(|name| name == &workload.name)
        {
            continue;
        }
        if !command.classes.is_empty() && !command.classes.contains(&workload.class) {
            continue;
        }
        validate_workload_shape(&workload)?;
        selected.push(workload);
    }

    if selected.is_empty() {
        return Err(WorkloadSelectionError::NoEntriesSelected);
    }
    if !command.workloads.is_empty() {
        for requested in &command.workloads {
            if !selected.iter().any(|workload| &workload.name == requested) {
                return Err(WorkloadSelectionError::UnknownWorkload {
                    requested: requested.clone(),
                });
            }
        }
    }
    Ok(selected)
}

fn load_manifest(path: &Path) -> Result<WorkloadManifest, WorkloadSelectionError> {
    let bytes = fs::read(path).map_err(|source| WorkloadSelectionError::ReadManifest {
        path: path.display().to_string(),
        source,
    })?;
    let manifest: WorkloadManifest = serde_json::from_slice(&bytes).map_err(|source| {
        WorkloadSelectionError::DecodeManifest {
            path: path.display().to_string(),
            source,
        }
    })?;
    if manifest.schema_version != WORKLOAD_MANIFEST_SCHEMA_VERSION {
        return Err(WorkloadSelectionError::ManifestSchema {
            found: manifest.schema_version,
            expected: WORKLOAD_MANIFEST_SCHEMA_VERSION,
        });
    }
    Ok(manifest)
}

fn validate_workload_shape(workload: &Workload) -> Result<(), WorkloadSelectionError> {
    let missing = |runner, field| WorkloadSelectionError::MissingField {
        runner,
        workload: workload.name.clone(),
        field,
    };
    match workload.runner {
        WorkloadRunner::Shell => {
            if workload.command.is_none() {
                return Err(missing("shell", "command"));
            }
        }
        WorkloadRunner::Program => {
            if workload.program.is_none() {
                return Err(missing("program", "program"));
            }
        }
        WorkloadRunner::HeliosAot => {
            if workload.wasm_path.is_none()
                || workload.remote_path.is_none()
                || workload.destination_path.is_none()
            {
                return Err(missing("AOT", "AOT paths"));
            }
        }
    }
    Ok(())
}

fn render_helios_template(
    template: &str,
    workload: &Workload,
    command: &WorkloadBenchCommand,
) -> Result<String, WorkloadInputError> {
    let missing = |flags, purpose| WorkloadInputError::MissingHostEndpoint {
        workload: workload.name.clone(),
        flags,
        purpose,
    };
    let mut rendered = template.to_owned();
    for (placeholder, value) in [
        // Scratch files live at the embedded filesystem root inside the
        // guest; the Linux runner maps the same placeholder to a tmpdir.
        ("{workdir}", ""),
        ("{bash}", "/bin/bash"),
        ("{cat}", "/bin/cat"),
        ("{curl}", "/bin/curl"),
        ("{dash}", "/bin/dash"),
        ("{head}", "/bin/head"),
        ("{mkdir}", "/bin/mkdir"),
        ("{python3}", "/bin/python3"),
        ("{quickjs}", "/bin/qjs"),
        ("{simd_lanes}", "/bin/simd-lanes"),
        ("{tcp_throughput}", "/bin/tcp-throughput"),
        ("{wasi_tcp_throughput}", "/bin/wasi-tcp-throughput"),
        ("{wasix_tcp_throughput}", "/bin/wasix-tcp-throughput"),
    ] {
        rendered = rendered.replace(placeholder, value);
    }
    if workload.requires_host_http && command.host_http_url.is_none() {
        return Err(missing("--host-http-url", "host HTTP"));
    }
    if rendered.contains("{host_http_url}") {
        let url = command
            .host_http_url
            .as_ref()
            .ok_or_else(|| missing("--host-http-url", "host HTTP"))?;
        rendered = rendered.replace("{host_http_url}", url);
    }
    if rendered.contains("{host_http_large_url}") {
        let url = command
            .host_http_url
            .as_ref()
            .ok_or_else(|| missing("--host-http-url", "host HTTP"))?;
        rendered = rendered.replace("{host_http_large_url}", &large_host_http_url(url)?);
    }
    if workload.requires_host_tcp
        && (command.host_tcp_host.is_none() || command.host_tcp_port.is_none())
    {
        return Err(missing("--host-tcp-host and --host-tcp-port", "host TCP"));
    }
    if rendered.contains("{host_tcp_host}") {
        let host = command
            .host_tcp_host
            .as_ref()
            .ok_or_else(|| missing("--host-tcp-host", "host TCP"))?;
        rendered = rendered.replace("{host_tcp_host}", host);
    }
    if rendered.contains("{host_tcp_port}") {
        let port = command
            .host_tcp_port
            .ok_or_else(|| missing("--host-tcp-port", "host TCP"))?;
        rendered = rendered.replace("{host_tcp_port}", &port.to_string());
    }
    if rendered.contains("{host_tcp_upload_port}") {
        let port = command
            .host_tcp_upload_port
            .ok_or_else(|| missing("--host-tcp-upload-port", "host TCP upload"))?;
        rendered = rendered.replace("{host_tcp_upload_port}", &port.to_string());
    }
    if workload.requires_host_tcp_echo
        && (command.host_tcp_host.is_none() || command.host_tcp_echo_port.is_none())
    {
        return Err(missing(
            "--host-tcp-host and --host-tcp-echo-port",
            "host TCP echo",
        ));
    }
    if rendered.contains("{host_tcp_echo_port}") {
        let port = command
            .host_tcp_echo_port
            .ok_or_else(|| missing("--host-tcp-echo-port", "host TCP echo"))?;
        rendered = rendered.replace("{host_tcp_echo_port}", &port.to_string());
    }
    Ok(rendered)
}

/// Collects the `bench.<name>=<number>` lines a workload printed.
///
/// A malformed metric line is a workload bug, not noise to skip: the
/// report would silently lose the measurement the workload exists for.
fn parse_metrics(stdout: &[u8]) -> Result<BTreeMap<String, f64>, WorkloadOutputError> {
    let mut metrics = BTreeMap::new();
    for line in String::from_utf8_lossy(stdout).lines() {
        let Some(assignment) = line.strip_prefix(METRIC_LINE_PREFIX) else {
            continue;
        };
        let (name, value) = assignment.split_once('=').ok_or_else(|| {
            WorkloadOutputError::MetricLineHasNoAssignment {
                line: line.to_owned(),
            }
        })?;
        let value = value.trim().parse::<f64>().map_err(|source| {
            WorkloadOutputError::MetricValueNotNumeric {
                line: line.to_owned(),
                source,
            }
        })?;
        if metrics.insert(name.trim().to_owned(), value).is_some() {
            return Err(WorkloadOutputError::DuplicateMetric {
                name: name.to_owned(),
            });
        }
    }
    Ok(metrics)
}

/// An iteration's metrics: the `bench.` lines its stdout printed and the
/// measurements its reply carried, each name reported once.
fn workload_metrics(output: &WorkloadOutput) -> Result<BTreeMap<String, f64>, WorkloadOutputError> {
    let mut metrics = parse_metrics(&output.stdout)?;
    for (name, value) in &output.reported {
        if metrics.insert(name.clone(), *value).is_some() {
            return Err(WorkloadOutputError::DuplicateMetric { name: name.clone() });
        }
    }
    Ok(metrics)
}

fn large_host_http_url(host_http_url: &str) -> Result<String, WorkloadInputError> {
    let (prefix, _) =
        host_http_url
            .rsplit_once('/')
            .ok_or_else(|| WorkloadInputError::HostHttpUrlHasNoPath {
                url: host_http_url.to_owned(),
            })?;
    Ok(format!("{prefix}/{HOST_HTTP_LARGE_PAYLOAD_FILE}"))
}

fn validate_output(
    workload: &Workload,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<ValidationSummary, WorkloadOutputError> {
    let stdout_text = String::from_utf8_lossy(stdout);
    for expected in &workload.stdout_contains {
        if !stdout_text.contains(expected) {
            write_guest_output(workload, stdout, stderr)?;
            return Err(WorkloadOutputError::StdoutMissingText {
                workload: workload.name.clone(),
                expected: expected.clone(),
            });
        }
    }
    if workload.stderr_empty && !stderr.is_empty() {
        write_guest_output(workload, stdout, stderr)?;
        return Err(WorkloadOutputError::WroteStderr {
            workload: workload.name.clone(),
        });
    }
    Ok(ValidationSummary { ok: true })
}

fn stream_validation<'a>(
    bytes: &[u8],
    contains: &'a [String],
    empty_required: bool,
) -> StreamValidation<'a> {
    let text = String::from_utf8_lossy(bytes);
    let contains_ok = contains.iter().all(|expected| text.contains(expected));
    StreamValidation {
        bytes: bytes.len(),
        contains,
        contains_ok,
        empty_required,
        empty_ok: !empty_required || bytes.is_empty(),
    }
}

/// Wall-clock milliseconds since `started`, with the sub-millisecond
/// digits kept.
///
/// The Linux side of the suite measures with `time.perf_counter_ns()`
/// and writes a float, so a truncating `as_millis()` here would leave
/// the two columns of every comparison measured differently. It would
/// also decide the noise floor on its own: the floor comes from the
/// control workload, and one whole millisecond is 3.3% of a 30 ms
/// control (#278).
fn elapsed_millis(started: Instant) -> f64 {
    millis_of(started.elapsed())
}

fn millis_of(elapsed: Duration) -> f64 {
    elapsed.as_secs_f64() * 1_000.0
}

fn median(values: &[f64]) -> Result<f64, WorkloadBenchError> {
    if values.is_empty() {
        return Err(WorkloadBenchError::EmptyMedianSample);
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let lower = (sorted.len() - 1) / 2;
    let upper = sorted.len() / 2;
    Ok((sorted[lower] + sorted[upper]) / 2.0)
}

fn throughput_mib_per_second(bytes: Option<u64>, elapsed_ms: f64) -> Option<f64> {
    let bytes = bytes?;
    if elapsed_ms <= 0.0 {
        return None;
    }
    Some((bytes as f64 / (1024.0 * 1024.0)) / (elapsed_ms / 1000.0))
}

fn extend_unique(programs: &mut Vec<String>, required: &[String]) {
    for program in required {
        if !programs.iter().any(|existing| existing == program) {
            programs.push(program.clone());
        }
    }
}

fn write_record(record: &JsonlRecord<'_>) -> Result<(), WorkloadBenchError> {
    use std::io::Write as _;
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer(&mut stdout, record)
        .map_err(|source| WorkloadBenchError::EncodeRecord { source })?;
    writeln!(stdout).map_err(|source| WorkloadBenchError::WriteRecord { source })
}

/// The tail of a failing workload's stderr, folded onto one line for the
/// failure record.
///
/// The whole of both streams goes to the run log, but a lane keeps the
/// JSONL, and a cell whose `error` says nothing beyond "exited with code
/// 1" cost run 33959252438 a diagnosis it could have carried itself
/// (#150). An empty stream is said to be empty rather than left out.
fn quoted_stderr(stderr: &[u8]) -> String {
    /// Enough for a usage line, a `perror` line or a Rust `Error:` line;
    /// the run log holds the rest.
    const KEEP_CHARS: usize = 400;
    let text = String::from_utf8_lossy(stderr);
    let folded = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if folded.is_empty() {
        return "; its stderr was empty".to_owned();
    }
    let count = folded.chars().count();
    if count <= KEEP_CHARS {
        return format!("; stderr: {folded}");
    }
    let start = folded
        .char_indices()
        .nth(count - KEEP_CHARS)
        .map(|(index, _)| index)
        .expect("the tail starts inside the folded stderr");
    format!("; stderr (last {KEEP_CHARS} chars): …{}", &folded[start..])
}

/// Prints a failing workload's own output, named and labelled.
///
/// A workload that exits non-zero used to surface as nothing but its
/// exit status, and the bytes it wrote went out unattributed — the
/// guest's stdout into the JSONL record stream a lane parses, its
/// stderr beside it with nothing saying which workload wrote it or
/// which stream it came from. Both streams go to stderr here, which is
/// where a lane log collects them, and each one is named so the log
/// says what the workload saw rather than only that it failed.
fn write_guest_output(
    workload: &Workload,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<(), WorkloadOutputError> {
    use std::io::Write as _;
    let mut sink = std::io::stderr().lock();
    writeln!(sink, "--- workload {} output ---", workload.name)
        .and_then(|()| write_guest_stream(&mut sink, "stdout", stdout))
        .and_then(|()| write_guest_stream(&mut sink, "stderr", stderr))
        .and_then(|()| writeln!(sink, "--- end of workload {} output ---", workload.name))
        .map_err(|source| WorkloadOutputError::Write { source })
}

/// Prints the guest's per-shard network counters after a failed
/// workload iteration.
///
/// The lane keeps no guest tracing during a transfer and the guest logs
/// nothing at INFO mid-stream, so a stalled network workload used to
/// leave the log with the failure and nothing about the stack that
/// produced it: whether the receiver's window had shut, whether the
/// window update that should have reopened it was ever sent, whether
/// frames were being refused and on which shard (#143). One sample of
/// these answers all of that, and it is the last thing worth asking a
/// guest that has just failed.
///
/// Best effort by design. The iteration may have failed *because* the
/// guest stopped answering, and this must not turn a named failure into
/// a hang, so it is bounded like every other guest step and a guest that
/// says nothing is reported as saying nothing.
async fn write_guest_network_counters(
    client: &mut crate::serial::RpcClient,
    workload: &Workload,
    when: &str,
    vcpus: &VcpuStateCapture,
) {
    let sample = guest_step_under_deadline(
        "network counters",
        NETWORK_COUNTER_DEADLINE_SECONDS,
        vcpus,
        async {
            Ok::<_, WorkloadBenchError>(
                crate::system::fetch_kernel_snapshot_prefixes(client, &["/kernel/network"], 0)
                    .await?,
            )
        },
    )
    .await;
    render_network_counters(
        &mut std::io::stderr().lock(),
        &workload.name,
        when,
        sample.map(|sample| sample.network),
    );
}

/// Writes one network-counter block. `when` names the sample's place in
/// the run (`iteration 3`, `before`, `after`) and appears in both marker
/// lines so a log of many blocks stays greppable.
fn render_network_counters(
    sink: &mut impl std::io::Write,
    workload: &str,
    when: &str,
    sample: Result<Option<helios_wit_rpc::inspector_snapshot::Network>, WorkloadBenchError>,
) {
    let _ = writeln!(sink, "--- workload {workload} {when} network counters ---");
    match sample {
        Ok(Some(network)) if !network.queues.is_empty() => {
            for queue in network.queues {
                let _ = writeln!(
                    sink,
                    "shard {} rx={} tx={} irq={} refused={} device-refused={} length-errors={} \
                     sockets={} orphan-sockets={} orphan-fin-wait-1={} orphan-fin-wait-2={} \
                     orphan-closing={} orphan-last-ack={} orphan-time-wait={} \
                     orphan-other-state={} orphan-retransmit-armed={} \
                     orphan-send-queued={} shut-sockets={} \
                     window-bytes={} queued={} ooo={} peer-rexmit={} dup-acks={} \
                     pool-stalls={} pool-free={} acks={} window-updates={} retransmits={}",
                    queue.id,
                    queue.rx_frames,
                    queue.tx_frames,
                    queue.interrupts,
                    queue.rx_refused_frames,
                    queue.rx_device_refusals,
                    queue.rx_length_errors,
                    queue.tcp_sockets,
                    queue.tcp_orphan_sockets,
                    queue.tcp_orphan_fin_wait_1,
                    queue.tcp_orphan_fin_wait_2,
                    queue.tcp_orphan_closing,
                    queue.tcp_orphan_last_ack,
                    queue.tcp_orphan_time_wait,
                    queue.tcp_orphan_other_state,
                    queue.tcp_orphan_retransmit_armed,
                    queue.tcp_orphan_send_queued_bytes,
                    queue.tcp_receive_backpressured_sockets,
                    queue.tcp_receive_window_bytes,
                    queue.receive_queued_bytes,
                    queue.out_of_order_queued_bytes,
                    queue.peer_retransmits_received,
                    queue.duplicate_acks_requested,
                    queue.rx_pool_stalls,
                    queue.rx_pool_free,
                    queue.tcp_acks_sent,
                    queue.tcp_window_updates_sent,
                    queue.tcp_retransmits_sent,
                );
            }
        }
        Ok(Some(_) | None) => {
            let _ = writeln!(sink, "the guest reports no network device");
        }
        Err(error) => {
            let _ = writeln!(sink, "the guest did not answer: {error}");
        }
    }
    let _ = writeln!(
        sink,
        "--- end of workload {workload} {when} network counters ---"
    );
}

/// One named stream of a failing workload's output. An empty stream is
/// said to be empty rather than left out: "the guest printed nothing"
/// and "the runner did not capture this" are different failures.
fn write_guest_stream(
    sink: &mut impl std::io::Write,
    name: &str,
    bytes: &[u8],
) -> std::io::Result<()> {
    if bytes.is_empty() {
        writeln!(sink, "{name}: <empty>")?;
        return Ok(());
    }
    writeln!(sink, "{name} ({} bytes):", bytes.len())?;
    sink.write_all(bytes)?;
    if !bytes.ends_with(b"\n") {
        writeln!(sink)?;
    }
    Ok(())
}

/// The host CPU model, for the run record.
///
/// There is no fallback: a run record that named the architecture instead
/// of the model would let a cross-run comparison believe two machines
/// were one. Where the model cannot be read the run fails and says so.
fn host_cpu() -> Result<String, HostCpuError> {
    #[cfg(target_os = "linux")]
    {
        const CPUINFO: &str = "/proc/cpuinfo";
        let cpuinfo =
            fs::read_to_string(CPUINFO).map_err(|source| HostCpuError::ReadCpuinfo { source })?;
        cpuinfo
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.trim() == "model name")
            .map(|(_, value)| value.trim().to_owned())
            .filter(|model| !model.is_empty())
            .ok_or(HostCpuError::CpuinfoHasNoModelName)
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("sysctl")
            .arg("-n")
            .arg(SYSCTL_CPU_BRAND_KEY)
            .output()
            .map_err(|source| HostCpuError::SpawnSysctl { source })?;
        if !output.status.success() {
            return Err(HostCpuError::SysctlExited {
                status: output.status,
            });
        }
        let model = String::from_utf8(output.stdout)
            .map_err(|source| HostCpuError::SysctlNotUtf8 { source })?
            .trim()
            .to_owned();
        if model.is_empty() {
            return Err(HostCpuError::SysctlPrintedNothing);
        }
        Ok(model)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(HostCpuError::UnsupportedPlatform)
    }
}

/// Reads the host-side resident set size of process `pid`, in bytes.
fn read_process_rss_bytes(pid: u32) -> Result<u64, ProcessRssError> {
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string(format!("/proc/{pid}/status"))
            .map_err(|source| ProcessRssError::ReadProcStatus { pid, source })?;
        parse_proc_status_vm_rss_bytes(&status).ok_or(ProcessRssError::MissingVmRss)
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output()
            .map_err(|source| ProcessRssError::SpawnPs { pid, source })?;
        if !output.status.success() {
            return Err(ProcessRssError::PsExited {
                status: output.status,
            });
        }
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let kib = raw
            .parse::<u64>()
            .map_err(|source| ProcessRssError::InvalidPsRss { raw, source })?;
        Ok(kib.saturating_mul(1024))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        Err(ProcessRssError::UnsupportedPlatform)
    }
}

#[cfg_attr(
    not(target_os = "linux"),
    expect(
        dead_code,
        reason = "only Linux hosts parse /proc/<pid>/status; tested on every platform"
    )
)]
fn parse_proc_status_vm_rss_bytes(status: &str) -> Option<u64> {
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let kib = fields.next()?.parse::<u64>().ok()?;
        let unit = fields.next()?;
        if unit != "kB" {
            return None;
        }
        return Some(kib.saturating_mul(1024));
    }
    None
}

fn git_sha() -> Result<String, GitShaError> {
    git_sha_in(None)
}

fn git_sha_in(dir: Option<&Path>) -> Result<String, GitShaError> {
    let mut command = std::process::Command::new("git");
    if let Some(dir) = dir {
        command.current_dir(dir);
    }
    let output = command
        .arg("rev-parse")
        .arg("HEAD")
        .output()
        .map_err(|source| GitShaError::Spawn { source })?;
    if !output.status.success() {
        return Err(GitShaError::Exited {
            status: output.status,
        });
    }
    let sha = String::from_utf8(output.stdout)
        .map_err(|source| GitShaError::NotUtf8 { source })?
        .trim()
        .to_owned();
    if sha.is_empty() {
        return Err(GitShaError::EmptyOutput);
    }
    Ok(sha)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed cell keeps only its `error` string, so the message has to
    /// carry the guest's own complaint (#150).
    #[test]
    fn a_failed_cell_quotes_the_workload_stderr() {
        assert_eq!(quoted_stderr(b""), "; its stderr was empty");
        assert_eq!(
            quoted_stderr(b"Error: tcp connect failed for 10.77.0.1:5001\n"),
            "; stderr: Error: tcp connect failed for 10.77.0.1:5001"
        );
        let long = "x".repeat(500);
        let quoted = quoted_stderr(long.as_bytes());
        assert!(
            quoted.starts_with("; stderr (last 400 chars): \u{2026}"),
            "the tail must say it is a tail, got {quoted}"
        );
        assert!(quoted.ends_with(&"x".repeat(400)));
    }

    #[test]
    fn manifest_contains_expected_workload_classes() {
        let command = WorkloadBenchCommand {
            manifest: Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("inspector crate must live under repo root")
                .join("tools/wasi-apps/workloads.json"),
            iterations: 5,
            workloads: Vec::new(),
            classes: Vec::new(),
            host_http_url: None,
            host_tcp_host: None,
            host_tcp_port: None,
            host_tcp_upload_port: None,
            host_tcp_echo_port: None,
            keep_going: false,
            profile_output: None,
            kernel_profile_output: None,
            instruction_profile_output: None,
            user_profile_output: None,
            perf_metrics_output: None,
            llvm_raw_profile_output: None,
            network_counters: false,
            workload_timeout_seconds: DEFAULT_WORKLOAD_TIMEOUT_SECONDS,
        };
        let workloads = select_workloads(&command).expect("manifest must parse");
        assert!(
            workloads
                .iter()
                .any(|workload| workload.name == "quickjs-loop")
        );
        assert!(
            workloads
                .iter()
                .any(|workload| workload.name == "curl-local-http")
        );
        assert!(
            workloads
                .iter()
                .any(|workload| workload.runner == WorkloadRunner::HeliosAot)
        );
        let throughput = workloads
            .iter()
            .find(|workload| workload.name == "curl-http-throughput")
            .expect("manifest must contain HTTP throughput workload");
        assert_eq!(throughput.throughput_bytes, Some(67_108_864));
        let tcp_throughput = workloads
            .iter()
            .find(|workload| workload.name == "tcp-throughput")
            .expect("manifest must contain raw TCP throughput workload");
        assert!(tcp_throughput.requires_host_tcp);
        assert_eq!(tcp_throughput.throughput_bytes, Some(67_108_864));
        let wasi_tcp_throughput = workloads
            .iter()
            .find(|workload| workload.name == "wasi-tcp-throughput")
            .expect("manifest must contain WASI TCP throughput workload");
        assert!(wasi_tcp_throughput.requires_host_tcp);
        assert_eq!(wasi_tcp_throughput.throughput_bytes, Some(67_108_864));
        let wasix_tcp_throughput = workloads
            .iter()
            .find(|workload| workload.name == "wasix-tcp-throughput")
            .expect("manifest must contain WASIX TCP throughput workload");
        assert!(wasix_tcp_throughput.requires_host_tcp);
        assert_eq!(wasix_tcp_throughput.throughput_bytes, Some(67_108_864));
    }

    #[test]
    fn net_class_filter_excludes_compute_workloads() {
        let command = WorkloadBenchCommand {
            manifest: Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("inspector crate must live under repo root")
                .join("tools/wasi-apps/workloads.json"),
            iterations: 5,
            workloads: Vec::new(),
            classes: vec![WorkloadClass::Net],
            host_http_url: None,
            host_tcp_host: None,
            host_tcp_port: None,
            host_tcp_upload_port: None,
            host_tcp_echo_port: None,
            keep_going: false,
            profile_output: None,
            kernel_profile_output: None,
            instruction_profile_output: None,
            user_profile_output: None,
            perf_metrics_output: None,
            llvm_raw_profile_output: None,
            network_counters: false,
            workload_timeout_seconds: DEFAULT_WORKLOAD_TIMEOUT_SECONDS,
        };
        let workloads = select_workloads(&command).expect("manifest must parse");
        assert!(
            workloads
                .iter()
                .all(|workload| workload.class == WorkloadClass::Net)
        );
    }

    #[derive(clap::Parser)]
    struct ParseWorkloadBench {
        #[command(flatten)]
        command: WorkloadBenchCommand,
    }

    #[test]
    fn network_counters_flag_is_off_unless_given() {
        use clap::Parser as _;
        let off = ParseWorkloadBench::try_parse_from(["workload-bench"]).expect("defaults parse");
        assert!(!off.command.network_counters);
        let on = ParseWorkloadBench::try_parse_from(["workload-bench", "--network-counters"])
            .expect("the flag parses");
        assert!(on.command.network_counters);
    }

    #[test]
    fn network_counter_block_names_workload_and_moment_and_carries_orphans() {
        use helios_wit_rpc::inspector_snapshot::{Network, NetworkQueue};
        let queue = NetworkQueue {
            id: 3,
            rx_frames: 0,
            tx_frames: 0,
            interrupts: 0,
            rx_refused_frames: 0,
            rx_device_refusals: 0,
            rx_length_errors: 0,
            tcp_acks_sent: 0,
            tcp_window_updates_sent: 0,
            tcp_retransmits_sent: 0,
            tcp_sockets: 9,
            tcp_orphan_sockets: 7,
            tcp_orphan_send_queued_bytes: 123_456,
            tcp_orphan_fin_wait_1: 1,
            tcp_orphan_fin_wait_2: 2,
            tcp_orphan_closing: 3,
            tcp_orphan_last_ack: 4,
            tcp_orphan_time_wait: 5,
            tcp_orphan_other_state: 6,
            tcp_orphan_retransmit_armed: 8,
            tcp_receive_backpressured_sockets: 0,
            tcp_receive_window_bytes: 0,
            receive_queued_bytes: 0,
            out_of_order_queued_bytes: 0,
            peer_retransmits_received: 0,
            duplicate_acks_requested: 0,
            rx_pool_stalls: 0,
            rx_pool_free: 0,
        };
        let mut block = Vec::new();
        render_network_counters(
            &mut block,
            "tcp-upload",
            "before",
            Ok(Some(Network {
                queues: vec![queue],
            })),
        );
        let block = String::from_utf8(block).expect("the block is text");
        assert!(block.starts_with("--- workload tcp-upload before network counters ---\n"));
        assert!(block.contains(
            "sockets=9 orphan-sockets=7 orphan-fin-wait-1=1 orphan-fin-wait-2=2 \
             orphan-closing=3 orphan-last-ack=4 orphan-time-wait=5 orphan-other-state=6 \
             orphan-retransmit-armed=8 orphan-send-queued=123456 "
        ));
        assert!(block.ends_with("--- end of workload tcp-upload before network counters ---\n"));
    }

    #[test]
    fn headline_workloads_cover_every_design_claim() {
        let command = WorkloadBenchCommand {
            manifest: Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("inspector crate must live under repo root")
                .join("tools/wasi-apps/workloads.json"),
            iterations: 5,
            workloads: Vec::new(),
            classes: Vec::new(),
            host_http_url: None,
            host_tcp_host: None,
            host_tcp_port: None,
            host_tcp_upload_port: None,
            host_tcp_echo_port: None,
            keep_going: false,
            profile_output: None,
            kernel_profile_output: None,
            instruction_profile_output: None,
            user_profile_output: None,
            perf_metrics_output: None,
            llvm_raw_profile_output: None,
            network_counters: false,
            workload_timeout_seconds: DEFAULT_WORKLOAD_TIMEOUT_SECONDS,
        };
        let workloads = select_workloads(&command).expect("manifest must parse");
        for class in [
            WorkloadClass::Startup,
            WorkloadClass::Hostcall,
            WorkloadClass::Ipc,
            WorkloadClass::Sched,
            WorkloadClass::Net,
            WorkloadClass::Fs,
            WorkloadClass::Compute,
            WorkloadClass::Memory,
        ] {
            assert!(
                workloads
                    .iter()
                    .any(|workload| workload.class == class && workload.headline),
                "class {class:?} has no headline workload"
            );
        }
        let latency = workloads
            .iter()
            .find(|workload| workload.name == "tcp-latency")
            .expect("manifest must contain the TCP latency workload");
        assert!(latency.requires_host_tcp_echo);
    }

    #[test]
    fn metric_lines_are_collected_and_validated() {
        let metrics =
            parse_metrics(b"pipe-pingpong:20000\nbench.rtt_p50_us=12.5\nbench.rtt_p99_us=40\n")
                .expect("well-formed metrics parse");
        assert_eq!(metrics.get("rtt_p50_us"), Some(&12.5));
        assert_eq!(metrics.get("rtt_p99_us"), Some(&40.0));
        assert!(parse_metrics(b"bench.broken\n").is_err());
        assert!(parse_metrics(b"bench.x=1\nbench.x=2\n").is_err());
    }

    #[test]
    fn reported_metrics_join_the_printed_ones_and_never_replace_them() {
        let output = |stdout: &[u8]| WorkloadOutput {
            elapsed_ms: 1.0,
            launch_elapsed_ms: None,
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
            reported: BTreeMap::from([(COMPILER_WORKERS_METRIC.to_owned(), 3.0)]),
        };
        let metrics = workload_metrics(&output(b"bench.rtt_p50_us=12.5\n"))
            .expect("distinct printed and reported metrics merge");
        assert_eq!(metrics.get("rtt_p50_us"), Some(&12.5));
        assert_eq!(metrics.get(COMPILER_WORKERS_METRIC), Some(&3.0));
        assert!(matches!(
            workload_metrics(&output(b"bench.compiler_workers=4\n")),
            Err(WorkloadOutputError::DuplicateMetric { name }) if name == COMPILER_WORKERS_METRIC
        ));
    }

    #[test]
    fn throughput_rate_uses_manifest_payload_bytes() {
        assert_eq!(
            throughput_mib_per_second(Some(64 * 1024 * 1024), 64.0),
            Some(1000.0)
        );
        assert_eq!(throughput_mib_per_second(None, 64.0), None);
        assert_eq!(throughput_mib_per_second(Some(64 * 1024 * 1024), 0.0), None);
    }

    fn timeout_test_command(workload_timeout_seconds: u32) -> WorkloadBenchCommand {
        WorkloadBenchCommand {
            manifest: PathBuf::from("tools/wasi-apps/workloads.json"),
            iterations: 5,
            workloads: Vec::new(),
            classes: Vec::new(),
            host_http_url: None,
            host_tcp_host: None,
            host_tcp_port: None,
            host_tcp_upload_port: None,
            host_tcp_echo_port: None,
            keep_going: false,
            profile_output: None,
            kernel_profile_output: None,
            instruction_profile_output: None,
            user_profile_output: None,
            perf_metrics_output: None,
            llvm_raw_profile_output: None,
            network_counters: false,
            workload_timeout_seconds,
        }
    }

    /// A capture with a QMP socket nobody is listening on: every
    /// attempt fails to connect, which is the failure that must not
    /// replace the timeout it was taken for.
    fn unreachable_vcpu_capture(runtime: &Path) -> VcpuStateCapture {
        VcpuStateCapture::new(
            crate::vm::VmArch::X86_64,
            Some(runtime.join("no-qemu-is-listening.sock")),
            runtime,
            None,
            runtime.join("kernel"),
        )
    }

    fn timeout_test_workload(name: &str) -> Workload {
        Workload {
            name: name.to_owned(),
            class: WorkloadClass::Net,
            headline: false,
            runner: WorkloadRunner::Program,
            _description: String::new(),
            command: None,
            program: None,
            args: Vec::new(),
            boot_programs: Vec::new(),
            stdout_contains: Vec::new(),
            stderr_empty: false,
            requires_host_http: false,
            requires_host_tcp: false,
            requires_host_tcp_echo: false,
            wasm_path: None,
            remote_path: None,
            destination_path: None,
            throughput_bytes: None,
            _vm_memory: None,
            _iteration_budget_seconds: None,
            sample_host_rss: false,
        }
    }

    /// A workload that never answers is failed by name, not waited on.
    /// The RPC that reports a workload simply never returns when the
    /// guest stops making progress, so without this the lane held its
    /// runner until the job's own timeout hours later.
    #[test]
    fn a_workload_that_never_answers_is_failed_by_name_and_iteration() {
        let command = timeout_test_command(1);
        let workload = timeout_test_workload("tcp-throughput");

        let runtime = tempfile::tempdir().expect("a scratch runtime directory");
        let vcpus = unreachable_vcpu_capture(runtime.path());

        let timed_out = crate::runtime::block_on(under_deadline(
            &workload,
            3,
            &command,
            &vcpus,
            std::future::pending(),
        ))
        .expect_err("a workload that never answers must fail rather than hang");

        assert!(
            matches!(
                &timed_out,
                WorkloadBenchError::WorkloadTimedOut {
                    workload,
                    iteration: 3,
                    seconds: 1,
                } if workload == "tcp-throughput"
            ),
            "the failure must name the workload, the iteration and the deadline, got {timed_out}"
        );
    }

    /// A workload that answers inside the deadline is untouched by it.
    #[test]
    fn a_workload_that_answers_in_time_keeps_its_measurement() {
        let command = timeout_test_command(DEFAULT_WORKLOAD_TIMEOUT_SECONDS);
        let workload = timeout_test_workload("process-startup");

        let runtime = tempfile::tempdir().expect("a scratch runtime directory");
        let vcpus = unreachable_vcpu_capture(runtime.path());

        let output = crate::runtime::block_on(under_deadline(
            &workload,
            1,
            &command,
            &vcpus,
            std::future::ready(Ok(WorkloadOutput {
                elapsed_ms: 24.375,
                launch_elapsed_ms: Some(21.5),
                stdout: b"process-startup:ok\n".to_vec(),
                stderr: Vec::new(),
                reported: BTreeMap::new(),
            })),
        ))
        .expect("a workload that answers in time must not be failed");

        assert_eq!(output.elapsed_ms, 24.375);
    }

    /// The run record names the ISA level the guest reported, and its extras
    /// as a list.
    #[test]
    fn the_run_record_carries_the_guest_isa() {
        let processors = helios_wit_rpc::inspector_snapshot::Processors {
            configured: 2,
            online: 2,
            utilization: Vec::new(),
            guest_isa_level: "x86-64-v4".to_owned(),
            guest_isa_extras: vec!["vbmi".to_owned(), "bitalg".to_owned()],
        };
        let guest_isa = GuestIsa::from(&processors);
        let encoded = serde_json::to_value(&guest_isa).expect("the ISA must serialise");
        assert_eq!(
            encoded,
            serde_json::json!({"level": "x86-64-v4", "extras": ["vbmi", "bitalg"]})
        );
    }

    /// An iteration keeps its sub-millisecond digits all the way into the
    /// JSONL record.
    ///
    /// The control workload of the paired suite runs in about thirty
    /// milliseconds, and the noise floor is that control's drift between
    /// the run before the workloads and the run after. Truncating each
    /// measurement to a whole millisecond put a floor of its own under
    /// that number: one tick is 3.3% of a 30 ms control, and run
    /// 34199216398 reported an 8.33% floor from a machine that was not
    /// moving by anything like that much (#278).
    #[test]
    fn an_iteration_keeps_its_sub_millisecond_digits() {
        assert_eq!(millis_of(Duration::from_nanos(1_500_250)), 1.50025);

        let record = JsonlRecord::Iteration {
            workload: "quickjs-loop",
            class: WorkloadClass::Compute,
            headline: true,
            runner: WorkloadRunner::Shell,
            iteration: 2,
            elapsed_ms: 30.125_5,
            launch_elapsed_ms: None,
            metrics: BTreeMap::new(),
            throughput_bytes: None,
            throughput_mib_per_second: None,
            stdout: StreamValidation {
                bytes: 0,
                contains: &[],
                contains_ok: true,
                empty_required: false,
                empty_ok: true,
            },
            stderr: StreamValidation {
                bytes: 0,
                contains: &[],
                contains_ok: true,
                empty_required: true,
                empty_ok: true,
            },
            validation: ValidationSummary { ok: true },
        };
        let encoded = serde_json::to_string(&record).expect("the record must serialise");
        assert!(
            encoded.contains("\"elapsed_ms\":30.1255"),
            "the record must carry the fractional milliseconds, got {encoded}"
        );
    }

    /// A launched iteration carries both clocks: the host-side round
    /// trip it timed, and the kernel's own launch duration from the
    /// `exec` reply, in milliseconds (#491).
    #[test]
    fn a_launched_iteration_records_the_kernels_launch_duration() {
        let workload = timeout_test_workload("process-startup");
        let output = launched_output(
            &workload,
            31.25,
            ExecResult {
                instance_id: 7,
                exit_code: 0,
                output: system_programs::ExecOutput {
                    stdout: b"process-startup:ok\n".to_vec(),
                    stderr: Vec::new(),
                },
                launch_nanos: 8_312_500,
            },
        )
        .expect("a zero exit is an iteration");
        assert_eq!(output.elapsed_ms, 31.25);
        assert_eq!(output.launch_elapsed_ms, Some(8.3125));

        let record = JsonlRecord::Iteration {
            workload: "process-startup",
            class: WorkloadClass::Startup,
            headline: true,
            runner: WorkloadRunner::Program,
            iteration: 2,
            elapsed_ms: output.elapsed_ms,
            launch_elapsed_ms: output.launch_elapsed_ms,
            metrics: BTreeMap::new(),
            throughput_bytes: None,
            throughput_mib_per_second: None,
            stdout: stream_validation(&output.stdout, &workload.stdout_contains, false),
            stderr: stream_validation(&output.stderr, &[], workload.stderr_empty),
            validation: ValidationSummary { ok: true },
        };
        let encoded: serde_json::Value =
            serde_json::to_value(&record).expect("the record must serialise");
        assert_eq!(encoded["elapsed_ms"], 31.25);
        assert_eq!(encoded["launch_elapsed_ms"], 8.3125);
    }

    /// An iteration that is no program launch keeps only the host clock:
    /// the record leaves the launch field out rather than inventing one.
    #[test]
    fn an_iteration_without_a_launch_omits_the_launch_clock() {
        let workload = timeout_test_workload("aot-curl");
        let record = JsonlRecord::Iteration {
            workload: "aot-curl",
            class: WorkloadClass::Compute,
            headline: false,
            runner: WorkloadRunner::HeliosAot,
            iteration: 1,
            elapsed_ms: 90.5,
            launch_elapsed_ms: None,
            metrics: BTreeMap::new(),
            throughput_bytes: None,
            throughput_mib_per_second: None,
            stdout: stream_validation(&[], &workload.stdout_contains, false),
            stderr: stream_validation(&[], &[], workload.stderr_empty),
            validation: ValidationSummary { ok: true },
        };
        let encoded: serde_json::Value =
            serde_json::to_value(&record).expect("the record must serialise");
        assert_eq!(encoded["elapsed_ms"], 90.5);
        assert!(encoded.get("launch_elapsed_ms").is_none(), "got {encoded}");
    }

    #[test]
    fn run_record_serializes_boot_timing_when_present_and_omits_when_absent() {
        let vm = VmProvenance {
            arch: "x86-64",
            release: true,
            smp: 4,
            memory: "6G".to_owned(),
            guest_ram: crate::vm::ResolvedGuestRam::Lazy,
            cpu: Some("host".to_owned()),
            accel: vec!["kvm".to_owned()],
            rpc_transport: crate::vm::VmRpcTransport::Vsock,
        };
        let timing = crate::ready::BootTiming {
            first_kernel_byte_ms: Some(120.5),
            rpc_ready_ms: 480.25,
            kernel_phases: Some(crate::ready::KernelBootPhases {
                phase_count: Some(8),
                allocator_primed_ns: Some(1_000_000),
                logger_up_ns: Some(2_000_000),
                root_entropy_seeded_ns: Some(3_000_000),
                devices_installed_ns: Some(4_000_000),
                engine_built_ns: Some(5_000_000),
                program_service_ready_ns: Some(6_000_000),
                secondaries_online_ns: Some(7_000_000),
                init_spawned_ns: Some(8_000_000),
            }),
        };
        let with_timing = JsonlRecord::Run {
            schema_version: 1,
            git_sha: "abc123".to_owned(),
            host_cpu: "Test CPU".to_owned(),
            vm: &vm,
            guest_isa: GuestIsa {
                level: "x86-64-v4".to_owned(),
                extras: Vec::new(),
            },
            boot_timing: Some(&timing),
            manifest: "workloads.json".to_owned(),
            iterations: 11,
            selected_workloads: vec!["quickjs-loop".to_owned()],
        };
        let encoded = serde_json::to_value(&with_timing).expect("run record serializes");
        assert_eq!(encoded["boot_timing"]["first_kernel_byte_ms"], 120.5);
        assert_eq!(encoded["boot_timing"]["rpc_ready_ms"], 480.25);
        assert_eq!(
            encoded["boot_timing"]["kernel_phases"]["init_spawned_ns"],
            8_000_000
        );

        let without_timing = JsonlRecord::Run {
            schema_version: 1,
            git_sha: "abc123".to_owned(),
            host_cpu: "Test CPU".to_owned(),
            vm: &vm,
            guest_isa: GuestIsa {
                level: "x86-64-v4".to_owned(),
                extras: Vec::new(),
            },
            boot_timing: None,
            manifest: "workloads.json".to_owned(),
            iterations: 11,
            selected_workloads: vec!["quickjs-loop".to_owned()],
        };
        let encoded_without =
            serde_json::to_value(&without_timing).expect("run record without timing serializes");
        assert!(
            encoded_without.get("boot_timing").is_none(),
            "got {encoded_without}"
        );
    }

    /// The median of an even sample is the mean of the two middle values,
    /// and it is no longer rounded to a whole millisecond.
    #[test]
    fn the_median_averages_the_two_middle_measurements() {
        let median = median(&[3.5, 1.25, 2.0, 4.0]).expect("a non-empty sample has a median");
        assert_eq!(median, 2.75);
    }

    /// The steps around the workloads are bounded too.
    ///
    /// The profile hand-off, the tracing fetch and the teardown all talk
    /// to the same guest as a workload does, and a guest that stops
    /// answering stops answering those as well. Run 33952047436 hung
    /// there for ninety-five minutes after its last workload was
    /// recorded, holding QEMU open behind it.
    #[test]
    fn a_guest_step_that_never_answers_is_failed_by_name() {
        let runtime = tempfile::tempdir().expect("a scratch runtime directory");
        let vcpus = unreachable_vcpu_capture(runtime.path());

        let timed_out = crate::runtime::block_on(guest_step_under_deadline(
            "the final profile read",
            1,
            &vcpus,
            std::future::pending::<Result<(), WorkloadBenchError>>(),
        ))
        .expect_err("a guest step that never answers must fail rather than hang");

        assert!(
            matches!(
                &timed_out,
                WorkloadBenchError::GuestStepTimedOut {
                    step: "the final profile read",
                    seconds: 1,
                }
            ),
            "the failure must name the step and the deadline, got {timed_out}"
        );
    }

    #[test]
    fn git_sha_fails_outside_a_git_repository_instead_of_returning_unknown() {
        let non_repo = tempfile::tempdir().expect("scratch directory");
        let err = git_sha_in(Some(non_repo.path()))
            .expect_err("git rev-parse HEAD must fail outside a git repository");
        let bench_err = WorkloadBenchError::from(err);
        assert!(
            matches!(bench_err, WorkloadBenchError::GitSha { .. }),
            "expected typed GitSha error, got {bench_err}"
        );
        assert!(bench_err.guest_panic().is_none());

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("inspector crate lives under repo root");
        let sha = git_sha_in(Some(repo_root)).expect("git_sha must resolve inside the repo");
        assert!(!sha.is_empty() && sha != "unknown");
    }

    #[test]
    fn stream_validation_checks_each_stream_against_its_own_expectations() {
        let mut workload = timeout_test_workload("curl-local-http");
        workload.stdout_contains = vec!["HTTP/1.1 200 OK".to_owned()];
        workload.stderr_empty = false;

        let stdout_val =
            stream_validation(b"HTTP/1.1 200 OK\nbody\n", &workload.stdout_contains, false);
        assert_eq!(stdout_val.contains, workload.stdout_contains.as_slice());
        assert!(stdout_val.contains_ok);
        assert!(!stdout_val.empty_required);
        assert!(stdout_val.empty_ok);

        // When stderr_empty is false, stderr is not checked against stdout_contains.
        let stderr_val = stream_validation(b"progress: 100%\n", &[], workload.stderr_empty);
        assert!(stderr_val.contains.is_empty());
        assert!(stderr_val.contains_ok);
        assert!(!stderr_val.empty_required);
        assert!(stderr_val.empty_ok);

        // When stderr_empty is true, non-empty stderr fails empty_ok while keeping its own empty contains list.
        let stderr_strict = stream_validation(b"unexpected warning\n", &[], true);
        assert!(stderr_strict.contains.is_empty());
        assert!(stderr_strict.contains_ok);
        assert!(stderr_strict.empty_required);
        assert!(!stderr_strict.empty_ok);

        // Missing expected stdout substring fails stdout contains_ok.
        let stdout_missing = stream_validation(b"other output", &workload.stdout_contains, false);
        assert!(!stdout_missing.contains_ok);
    }

    #[test]
    fn proc_status_vm_rss_parses_kib_to_bytes() {
        let status = "Name:\tqemu-system-x86\nVmSize:\t1048576 kB\nVmRSS:\t  262144 kB\n";
        assert_eq!(parse_proc_status_vm_rss_bytes(status), Some(262_144 * 1024));
        assert_eq!(parse_proc_status_vm_rss_bytes("Name:\tqemu\n"), None);
        assert_eq!(parse_proc_status_vm_rss_bytes("VmRSS:\t128 MB\n"), None);
    }
}
