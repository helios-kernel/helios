//! `helios-cli bench`: typed benchmark orchestration subcommands (`workload`,
//! `aot`, and `native`) replacing `tools/wasi-apps/workload-bench.sh`,
//! `tools/wasi-apps/aot-bench.sh`, and `tools/bench/native/build.sh`.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::num::NonZeroUsize;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use clap::{ArgGroup, Parser, Subcommand, ValueEnum};
use helios_workspace_root::WorkspaceRoot;

/// Suffixes of per-boot disk and firmware images dropped once a workload-bench
/// guest exits so multi-boot suites keep logs and pcaps without exhausting disk.
const RUNTIME_DIR_IMAGE_EXTENSIONS: &[&str] = &["img", "fd", "qcow2", "iso"];

/// One Linux-native C benchmark counterpart built as a static musl binary via
/// `zig cc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NativeCTool {
    pub(crate) name: &'static str,
    pub(crate) source: &'static str,
}

/// One Linux-native Rust benchmark counterpart built via `cargo zigbuild`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NativeRustTool {
    pub(crate) package: &'static str,
    pub(crate) binary: &'static str,
}

/// Static musl C benchmark counterparts compiled for the pinned Fedora guest.
pub(crate) const NATIVE_C_TOOLS: &[NativeCTool] = &[
    NativeCTool {
        name: "hello",
        source: "tools/bench/native/hello.c",
    },
    NativeCTool {
        name: "pipe-echo",
        source: "tools/bench/native/pipe-echo.c",
    },
    NativeCTool {
        name: "hostcall-loop",
        source: "tools/bench/native/hostcall-loop.c",
    },
    NativeCTool {
        name: "tcp-latency",
        source: "tools/bench/native/tcp-latency.c",
    },
    NativeCTool {
        name: "sched-tasks",
        source: "tools/bench/native/sched-tasks.c",
    },
    NativeCTool {
        name: "procbench",
        source: "tools/bench/native/procbench.c",
    },
];

/// Glibc Rust benchmark counterparts cross-compiled for the pinned Fedora guest.
pub(crate) const NATIVE_RUST_TOOLS: &[NativeRustTool] = &[NativeRustTool {
    package: "helios-compiler-host",
    binary: "helios-compiler-host",
}];

/// Guest architecture for Helios VM benchmark subcommands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum BenchArch {
    #[value(name = "aarch64")]
    Aarch64,
    #[value(name = "x86-64")]
    X86_64,
    #[value(name = "riscv64")]
    Riscv64,
}

impl BenchArch {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86-64",
            Self::Riscv64 => "riscv64",
        }
    }
}

/// Linux guest architecture for `helios-cli bench native`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum NativeArch {
    #[value(name = "aarch64")]
    Aarch64,
    #[value(name = "x86_64")]
    X86_64,
}

impl NativeArch {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86_64",
        }
    }

    pub(crate) const fn musl_target(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64-linux-musl",
            Self::X86_64 => "x86_64-linux-musl",
        }
    }

    pub(crate) const fn gnu_target(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64-unknown-linux-gnu",
            Self::X86_64 => "x86_64-unknown-linux-gnu",
        }
    }
}

/// Top-level `helios-cli bench` subcommand container.
#[derive(Parser)]
pub(crate) struct BenchCommand {
    #[command(subcommand)]
    pub(crate) command: BenchSubcommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum BenchSubcommand {
    /// Build and/or run the Helios WASI workload benchmark suite.
    Workload(Box<WorkloadBenchArgs>),
    /// Run the in-kernel compiler AOT benchmark and report steady-state median.
    Aot(AotBenchArgs),
    /// Cross-build Linux-native benchmark counterparts for a guest architecture.
    Native(NativeBenchArgs),
}

/// Options for `helios-cli bench workload`.
#[derive(Debug, Parser)]
#[command(group(
    ArgGroup::new("build_mode")
        .args(["build_only", "no_build"])
        .multiple(false)
))]
pub(crate) struct WorkloadBenchArgs {
    /// Guest target architecture.
    #[arg(
        long,
        value_enum,
        default_value_t = BenchArch::Aarch64,
        env = "HELIOS_WORKLOAD_BENCH_ARCH"
    )]
    pub(crate) arch: BenchArch,
    /// Label prefix for the default JSONL baseline filename (defaults to `<arch>-hvf`).
    #[arg(long, env = "HELIOS_WORKLOAD_BENCH_TARGET_LABEL")]
    pub(crate) target_label: Option<String>,
    /// Number of iterations per workload (must be >= 1).
    #[arg(long, default_value = "5", env = "HELIOS_WORKLOAD_BENCH_ITERATIONS")]
    pub(crate) iterations: NonZeroUsize,
    /// Path to the `helios` inspector executable (defaults to `target/release/helios`).
    #[arg(long, value_name = "PATH", env = "HELIOS_INSPECTOR_BIN")]
    pub(crate) inspector_bin: Option<PathBuf>,
    /// Path to `workloads.json` manifest.
    #[arg(
        long,
        value_name = "PATH",
        default_value = "tools/wasi-apps/workloads.json",
        env = "HELIOS_WORKLOAD_BENCH_MANIFEST"
    )]
    pub(crate) manifest: PathBuf,
    /// Cargo executable used when building `helios-inspector` and `helios-cli`.
    #[arg(long, value_name = "PATH", default_value = "cargo", env = "CARGO")]
    pub(crate) cargo: PathBuf,
    /// Output JSONL baseline log path.
    #[arg(long, value_name = "PATH", env = "HELIOS_WORKLOAD_BENCH_LOG")]
    pub(crate) log: Option<PathBuf>,
    /// Build the guest image and inspector and exit without booting.
    #[arg(long, default_value_t = false)]
    pub(crate) build_only: bool,
    /// Reuse existing guest image and inspector without invoking cargo build.
    #[arg(long, default_value_t = false)]
    pub(crate) no_build: bool,
    /// Merged `.profdata` profile passed to `helios vm --profile-use`.
    #[arg(long, value_name = "PATH")]
    pub(crate) profile_use: Option<PathBuf>,
    /// Build/boot a plain release kernel without the fetched PGO profile.
    #[arg(long, default_value_t = false)]
    pub(crate) without_kernel_profile: bool,
    /// Guest memory size passed to `helios vm --memory`.
    #[arg(long)]
    pub(crate) memory: Option<String>,
    /// Guest RAM backing policy passed to `helios vm --guest-ram`.
    #[arg(long)]
    pub(crate) guest_ram: Option<String>,
    /// Hypervisor accelerator passed to `helios vm --accel`.
    #[arg(long)]
    pub(crate) accel: Option<String>,
    /// Inspector RPC transport passed to `helios vm --rpc-transport`.
    #[arg(long)]
    pub(crate) rpc_transport: Option<String>,
    /// Guest vCPU count passed to `helios vm --smp`.
    #[arg(long)]
    pub(crate) smp: Option<NonZeroUsize>,
    /// Base runtime directory where per-boot logs and pcaps are retained.
    #[arg(long, value_name = "DIR")]
    pub(crate) runtime_dir: Option<PathBuf>,
    /// Capture guest network traffic into `<boot-runtime-dir>/net.pcap`.
    #[arg(long, default_value_t = false)]
    pub(crate) net_pcap: bool,
    /// Host network backend passed to `helios vm --net-backend`.
    #[arg(long)]
    pub(crate) net_backend: Option<String>,
    /// Virtio-net queue pair count passed to `helios vm --net-queues`.
    #[arg(long)]
    pub(crate) net_queues: Option<NonZeroUsize>,
    /// Tap interface name passed to `helios vm --net-ifname`.
    #[arg(long)]
    pub(crate) net_ifname: Option<String>,
    /// Host bridge name passed to `helios vm --net-bridge`.
    #[arg(long)]
    pub(crate) net_bridge: Option<String>,
    /// Restrict run to named workload class(es) (comma-separated or repeatable).
    #[arg(long = "class", value_delimiter = ',')]
    pub(crate) classes: Vec<String>,
    /// Restrict run to named workload(s) (comma-separated or repeatable).
    #[arg(long = "workload", value_delimiter = ',')]
    pub(crate) workloads: Vec<String>,
    /// Host HTTP server URL passed to `workload-bench --host-http-url`.
    #[arg(long)]
    pub(crate) host_http_url: Option<String>,
    /// Host TCP server address passed to `workload-bench --host-tcp-host`.
    #[arg(long)]
    pub(crate) host_tcp_host: Option<String>,
    /// Host TCP download port passed to `workload-bench --host-tcp-port`.
    #[arg(long)]
    pub(crate) host_tcp_port: Option<u16>,
    /// Host TCP upload port passed to `workload-bench --host-tcp-upload-port`.
    #[arg(long)]
    pub(crate) host_tcp_upload_port: Option<u16>,
    /// Host TCP echo port passed to `workload-bench --host-tcp-echo-port`.
    #[arg(long)]
    pub(crate) host_tcp_echo_port: Option<u16>,
    /// Per-workload iteration timeout in seconds.
    #[arg(long)]
    pub(crate) workload_timeout_seconds: Option<NonZeroUsize>,
    /// Continue running remaining workloads after a failure.
    #[arg(long, default_value_t = false)]
    pub(crate) keep_going: bool,
    /// Emit guest network counters before and after each workload.
    #[arg(long, default_value_t = false)]
    pub(crate) network_counters: bool,
    /// Scoped profile output path (`--profile-output`).
    #[arg(long, value_name = "PATH")]
    pub(crate) profile_output: Option<PathBuf>,
    /// Kernel folded profile output path (`--kernel-profile-output`).
    #[arg(long, value_name = "PATH")]
    pub(crate) kernel_profile_output: Option<PathBuf>,
    /// Instruction-level folded profile output path (`--instruction-profile-output`).
    #[arg(long, value_name = "PATH")]
    pub(crate) instruction_profile_output: Option<PathBuf>,
    /// User folded profile output path (`--user-profile-output`).
    #[arg(long, value_name = "PATH")]
    pub(crate) user_profile_output: Option<PathBuf>,
    /// Perf metrics JSON output path (`--perf-metrics-output`).
    #[arg(long, value_name = "PATH")]
    pub(crate) perf_metrics_output: Option<PathBuf>,
}

/// Options for `helios-cli bench aot`.
#[derive(Debug, Parser)]
pub(crate) struct AotBenchArgs {
    /// Path to the input wasm module to compile inside the guest.
    #[arg(
        long,
        value_name = "PATH",
        default_value = "artifacts/wasi-tools/curl.wasm",
        env = "HELIOS_AOT_BENCH_INPUT"
    )]
    pub(crate) input: PathBuf,
    /// Number of compilation iterations (must be >= 2; iteration 1 is cold).
    #[arg(
        long,
        default_value_t = 5,
        value_parser = clap::value_parser!(u64).range(2..),
        env = "HELIOS_AOT_BENCH_ITERATIONS"
    )]
    pub(crate) iterations: u64,
    /// Guest target architecture.
    #[arg(
        long,
        value_enum,
        default_value_t = BenchArch::Aarch64,
        env = "HELIOS_AOT_BENCH_ARCH"
    )]
    pub(crate) arch: BenchArch,
    /// Label prefix for the default log filename (defaults to `<arch>-hvf`).
    #[arg(long, env = "HELIOS_AOT_BENCH_TARGET_LABEL")]
    pub(crate) target_label: Option<String>,
    /// Path to the `helios` inspector executable (defaults to `target/release/helios`).
    #[arg(long, value_name = "PATH", env = "HELIOS_INSPECTOR_BIN")]
    pub(crate) inspector_bin: Option<PathBuf>,
    /// Cargo executable used to build `helios-inspector`.
    #[arg(long, value_name = "PATH", default_value = "cargo", env = "CARGO")]
    pub(crate) cargo: PathBuf,
    /// Output AOT benchmark log path.
    #[arg(long, value_name = "PATH", env = "HELIOS_AOT_BENCH_LOG")]
    pub(crate) log: Option<PathBuf>,
    /// Include Cranelift pass breakdown (`--compiler-timing`).
    #[arg(long, default_value_t = false)]
    pub(crate) compiler_timing: bool,
    /// Skip rebuilding `helios-inspector` before running.
    #[arg(long, default_value_t = false)]
    pub(crate) no_build: bool,
}

/// Options for `helios-cli bench native`.
#[derive(Debug, Parser)]
pub(crate) struct NativeBenchArgs {
    /// Linux guest architecture (`aarch64` or `x86_64`).
    #[arg(long, value_enum)]
    pub(crate) arch: NativeArch,
    /// Output root directory; binaries land under `<out-dir>/<arch>/`.
    /// Defaults to `<workspace-root>/artifacts/bench-native`.
    #[arg(long, value_name = "DIR")]
    pub(crate) out_dir: Option<PathBuf>,
    /// Cargo executable used to invoke `cargo zigbuild`.
    #[arg(long, value_name = "PATH", default_value = "cargo", env = "CARGO")]
    pub(crate) cargo: PathBuf,
}

/// Why a `helios-cli bench` subcommand failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BenchError {
    #[error("{0}")]
    WorkspaceRoot(#[from] helios_workspace_root::WorkspaceRootError),
    #[error("`--build-only` and `--no-build` contradict each other")]
    ContradictoryBuildMode,
    #[error("invalid environment value for {variable}: `{value}` ({reason})")]
    InvalidEnvValue {
        variable: &'static str,
        value: String,
        reason: &'static str,
    },
    #[error(
        "inspector executable {path} does not exist or is not executable; run `helios-cli bench workload --build-only` first"
    )]
    InspectorMissing { path: PathBuf },
    #[error("AOT bench input does not exist: {path}")]
    AotInputMissing { path: PathBuf },
    #[error("AOT benchmark log {path} contained no steady-state iterations (iteration > 1)")]
    NoSteadyStateSamples { path: PathBuf },
    #[error("required host tool missing on PATH: {tool}")]
    MissingTool { tool: &'static str },
    #[error("native C tool source for `{name}` is missing: {path}")]
    NativeSourceMissing { name: &'static str, path: PathBuf },
    #[error("built native Rust binary for `{package}` is missing: {path}")]
    NativeBinaryMissing {
        package: &'static str,
        path: PathBuf,
    },
    #[error("failed to spawn `{program}` while {step}: {source}")]
    CommandSpawn {
        program: String,
        step: String,
        #[source]
        source: io::Error,
    },
    #[error("`{program}` failed while {step} ({status})")]
    CommandFailed {
        program: String,
        step: String,
        status: String,
    },
    #[error("failed to determine git short SHA: {detail}")]
    GitShortSha { detail: String },
    #[error("failed to {action} {path}: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Entry point for `helios-cli bench`.
pub(crate) fn run(
    command: BenchCommand,
    explicit_workspace_root: Option<&Path>,
) -> Result<(), BenchError> {
    match command.command {
        BenchSubcommand::Workload(args) => run_workload(&args, explicit_workspace_root),
        BenchSubcommand::Aot(args) => {
            let workspace_root = WorkspaceRoot::resolve(explicit_workspace_root)?;
            run_aot(&args, &workspace_root)
        }
        BenchSubcommand::Native(args) => {
            let workspace_root = WorkspaceRoot::resolve(explicit_workspace_root)?;
            run_native(&args, &workspace_root)
        }
    }
}

/// Resolved workload-bench configuration combining explicit CLI flags and
/// optional `HELIOS_WORKLOAD_BENCH_*` environment overrides (treating empty
/// strings as unset to preserve `linux-gap-bench.py`'s env-clearing behavior).
#[derive(Debug)]
struct ResolvedWorkloadConfig {
    arch: BenchArch,
    target_label: String,
    iterations: NonZeroUsize,
    inspector: PathBuf,
    manifest: PathBuf,
    cargo: PathBuf,
    log: Option<PathBuf>,
    build_only: bool,
    no_build: bool,
    profile_use: Option<PathBuf>,
    without_kernel_profile: bool,
    memory: Option<String>,
    guest_ram: Option<String>,
    accel: Option<String>,
    rpc_transport: Option<String>,
    smp: Option<NonZeroUsize>,
    runtime_dir: Option<PathBuf>,
    net_pcap: bool,
    net_backend: Option<String>,
    net_queues: Option<NonZeroUsize>,
    net_ifname: Option<String>,
    net_bridge: Option<String>,
    classes: Vec<String>,
    workloads: Vec<String>,
    host_http_url: Option<String>,
    host_tcp_host: Option<String>,
    host_tcp_port: Option<u16>,
    host_tcp_upload_port: Option<u16>,
    host_tcp_echo_port: Option<u16>,
    workload_timeout_seconds: Option<NonZeroUsize>,
    keep_going: bool,
    network_counters: bool,
    profile_output: Option<PathBuf>,
    kernel_profile_output: Option<PathBuf>,
    instruction_profile_output: Option<PathBuf>,
    user_profile_output: Option<PathBuf>,
    perf_metrics_output: Option<PathBuf>,
}

impl ResolvedWorkloadConfig {
    fn from_args_and_env<F>(
        args: &WorkloadBenchArgs,
        repo_root: &Path,
        get_env: F,
    ) -> Result<Self, BenchError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty =
            |key: &str| -> Option<String> { get_env(key).filter(|value| !value.is_empty()) };
        let env_truthy_non_empty = |key: &str| -> bool { non_empty(key).is_some() };
        let env_flag_one = |key: &str| -> bool { non_empty(key).as_deref() == Some("1") };

        let build_only =
            args.build_only || env_truthy_non_empty("HELIOS_WORKLOAD_BENCH_BUILD_ONLY");
        let no_build = args.no_build || env_truthy_non_empty("HELIOS_WORKLOAD_BENCH_NO_BUILD");
        if build_only && no_build {
            return Err(BenchError::ContradictoryBuildMode);
        }

        let target_label = args
            .target_label
            .clone()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| format!("{}-hvf", args.arch.as_str()));
        let inspector = args
            .inspector_bin
            .clone()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| repo_root.join("target/release/helios"));

        let opt_path = |cli: &Option<PathBuf>, key: &str| -> Option<PathBuf> {
            cli.clone()
                .filter(|path| !path.as_os_str().is_empty())
                .or_else(|| non_empty(key).map(PathBuf::from))
        };
        let opt_str = |cli: &Option<String>, key: &str| -> Option<String> {
            cli.clone()
                .filter(|value| !value.is_empty())
                .or_else(|| non_empty(key))
        };
        let opt_nonzero =
            |cli: Option<NonZeroUsize>,
             key: &'static str|
             -> Result<Option<NonZeroUsize>, BenchError> {
                if let Some(value) = cli {
                    return Ok(Some(value));
                }
                match non_empty(key) {
                    None => Ok(None),
                    Some(raw) => raw.parse::<NonZeroUsize>().map(Some).map_err(|_| {
                        BenchError::InvalidEnvValue {
                            variable: key,
                            value: raw,
                            reason: "expected a positive integer",
                        }
                    }),
                }
            };
        let opt_u16 = |cli: Option<u16>, key: &'static str| -> Result<Option<u16>, BenchError> {
            if let Some(value) = cli {
                return Ok(Some(value));
            }
            match non_empty(key) {
                None => Ok(None),
                Some(raw) => {
                    raw.parse::<u16>()
                        .map(Some)
                        .map_err(|_| BenchError::InvalidEnvValue {
                            variable: key,
                            value: raw,
                            reason: "expected a TCP port number (0..=65535)",
                        })
                }
            }
        };
        let opt_csv = |cli: &[String], key: &str| -> Vec<String> {
            if !cli.is_empty() {
                return cli.to_vec();
            }
            match non_empty(key) {
                None => Vec::new(),
                Some(raw) => raw
                    .split(',')
                    .filter(|item| !item.is_empty())
                    .map(str::to_owned)
                    .collect(),
            }
        };

        Ok(Self {
            arch: args.arch,
            target_label,
            iterations: args.iterations,
            inspector,
            manifest: args.manifest.clone(),
            cargo: args.cargo.clone(),
            log: args.log.clone().filter(|path| !path.as_os_str().is_empty()),
            build_only,
            no_build,
            profile_use: opt_path(&args.profile_use, "HELIOS_WORKLOAD_BENCH_PROFILE_USE"),
            without_kernel_profile: args.without_kernel_profile
                || env_truthy_non_empty("HELIOS_WORKLOAD_BENCH_WITHOUT_KERNEL_PROFILE"),
            memory: opt_str(&args.memory, "HELIOS_WORKLOAD_BENCH_VM_MEMORY"),
            guest_ram: opt_str(&args.guest_ram, "HELIOS_WORKLOAD_BENCH_GUEST_RAM"),
            accel: opt_str(&args.accel, "HELIOS_WORKLOAD_BENCH_ACCEL"),
            rpc_transport: opt_str(&args.rpc_transport, "HELIOS_WORKLOAD_BENCH_RPC_TRANSPORT"),
            smp: opt_nonzero(args.smp, "HELIOS_WORKLOAD_BENCH_VM_SMP")?,
            runtime_dir: opt_path(&args.runtime_dir, "HELIOS_WORKLOAD_BENCH_RUNTIME_DIR"),
            net_pcap: args.net_pcap || env_truthy_non_empty("HELIOS_WORKLOAD_BENCH_NET_PCAP"),
            net_backend: opt_str(&args.net_backend, "HELIOS_WORKLOAD_BENCH_NET_BACKEND"),
            net_queues: opt_nonzero(args.net_queues, "HELIOS_WORKLOAD_BENCH_NET_QUEUES")?,
            net_ifname: opt_str(&args.net_ifname, "HELIOS_WORKLOAD_BENCH_NET_IFNAME"),
            net_bridge: opt_str(&args.net_bridge, "HELIOS_WORKLOAD_BENCH_NET_BRIDGE"),
            classes: opt_csv(&args.classes, "HELIOS_WORKLOAD_BENCH_CLASSES"),
            workloads: opt_csv(&args.workloads, "HELIOS_WORKLOAD_BENCH_WORKLOADS"),
            host_http_url: opt_str(&args.host_http_url, "HELIOS_WORKLOAD_BENCH_HOST_HTTP_URL"),
            host_tcp_host: opt_str(&args.host_tcp_host, "HELIOS_WORKLOAD_BENCH_HOST_TCP_HOST"),
            host_tcp_port: opt_u16(args.host_tcp_port, "HELIOS_WORKLOAD_BENCH_HOST_TCP_PORT")?,
            host_tcp_upload_port: opt_u16(
                args.host_tcp_upload_port,
                "HELIOS_WORKLOAD_BENCH_HOST_TCP_UPLOAD_PORT",
            )?,
            host_tcp_echo_port: opt_u16(
                args.host_tcp_echo_port,
                "HELIOS_WORKLOAD_BENCH_HOST_TCP_ECHO_PORT",
            )?,
            workload_timeout_seconds: opt_nonzero(
                args.workload_timeout_seconds,
                "HELIOS_WORKLOAD_BENCH_WORKLOAD_TIMEOUT_SECONDS",
            )?,
            keep_going: args.keep_going || env_flag_one("HELIOS_WORKLOAD_BENCH_KEEP_GOING"),
            network_counters: args.network_counters
                || env_flag_one("HELIOS_WORKLOAD_BENCH_NETWORK_COUNTERS"),
            profile_output: opt_path(&args.profile_output, "HELIOS_WORKLOAD_BENCH_PROFILE_OUTPUT"),
            kernel_profile_output: opt_path(
                &args.kernel_profile_output,
                "HELIOS_WORKLOAD_BENCH_KERNEL_PROFILE_OUTPUT",
            ),
            instruction_profile_output: opt_path(
                &args.instruction_profile_output,
                "HELIOS_WORKLOAD_BENCH_INSTRUCTION_PROFILE_OUTPUT",
            ),
            user_profile_output: opt_path(
                &args.user_profile_output,
                "HELIOS_WORKLOAD_BENCH_USER_PROFILE_OUTPUT",
            ),
            perf_metrics_output: opt_path(
                &args.perf_metrics_output,
                "HELIOS_WORKLOAD_BENCH_PERF_METRICS_OUTPUT",
            ),
        })
    }

    fn build_inspector_argv(&self, boot_runtime_dir: Option<&Path>) -> Vec<String> {
        let mut argv = vec![
            "vm".to_owned(),
            "--arch".to_owned(),
            self.arch.as_str().to_owned(),
            "--release".to_owned(),
        ];
        if let Some(profile) = self.profile_use.as_deref() {
            argv.push("--profile-use".to_owned());
            argv.push(profile.display().to_string());
        }
        if self.without_kernel_profile {
            argv.push("--without-kernel-profile".to_owned());
        }
        if self.build_only {
            argv.push("build".to_owned());
            return argv;
        }
        if let Some(memory) = self.memory.as_deref() {
            argv.push("--memory".to_owned());
            argv.push(memory.to_owned());
        }
        if let Some(guest_ram) = self.guest_ram.as_deref() {
            argv.push("--guest-ram".to_owned());
            argv.push(guest_ram.to_owned());
        }
        if let Some(accel) = self.accel.as_deref() {
            argv.push("--accel".to_owned());
            argv.push(accel.to_owned());
        }
        if let Some(transport) = self.rpc_transport.as_deref() {
            argv.push("--rpc-transport".to_owned());
            argv.push(transport.to_owned());
        }
        if let Some(smp) = self.smp {
            argv.push("--smp".to_owned());
            argv.push(smp.to_string());
        }
        if let Some(runtime_dir) = boot_runtime_dir {
            argv.push("--runtime-dir".to_owned());
            argv.push(runtime_dir.display().to_string());
            argv.push("--keep-runtime-dir".to_owned());
            if self.net_pcap {
                argv.push("--net-pcap".to_owned());
                argv.push(runtime_dir.join("net.pcap").display().to_string());
            }
        }
        if let Some(backend) = self.net_backend.as_deref() {
            argv.push("--net-backend".to_owned());
            argv.push(backend.to_owned());
        }
        if let Some(queues) = self.net_queues {
            argv.push("--net-queues".to_owned());
            argv.push(queues.to_string());
        }
        if let Some(ifname) = self.net_ifname.as_deref() {
            argv.push("--net-ifname".to_owned());
            argv.push(ifname.to_owned());
        }
        if let Some(bridge) = self.net_bridge.as_deref() {
            argv.push("--net-bridge".to_owned());
            argv.push(bridge.to_owned());
        }
        if self.no_build {
            argv.push("--no-build".to_owned());
        }
        argv.push("workload-bench".to_owned());
        argv.push("--manifest".to_owned());
        argv.push(self.manifest.display().to_string());
        argv.push("--iterations".to_owned());
        argv.push(self.iterations.to_string());
        for class in &self.classes {
            argv.push("--class".to_owned());
            argv.push(class.clone());
        }
        for workload in &self.workloads {
            argv.push("--workload".to_owned());
            argv.push(workload.clone());
        }
        if let Some(url) = self.host_http_url.as_deref() {
            argv.push("--host-http-url".to_owned());
            argv.push(url.to_owned());
        }
        if let Some(host) = self.host_tcp_host.as_deref() {
            argv.push("--host-tcp-host".to_owned());
            argv.push(host.to_owned());
        }
        if let Some(port) = self.host_tcp_port {
            argv.push("--host-tcp-port".to_owned());
            argv.push(port.to_string());
        }
        if let Some(port) = self.host_tcp_upload_port {
            argv.push("--host-tcp-upload-port".to_owned());
            argv.push(port.to_string());
        }
        if let Some(timeout) = self.workload_timeout_seconds {
            argv.push("--workload-timeout-seconds".to_owned());
            argv.push(timeout.to_string());
        }
        if let Some(port) = self.host_tcp_echo_port {
            argv.push("--host-tcp-echo-port".to_owned());
            argv.push(port.to_string());
        }
        if self.keep_going {
            argv.push("--keep-going".to_owned());
        }
        if self.network_counters {
            argv.push("--network-counters".to_owned());
        }
        if let Some(path) = self.profile_output.as_deref() {
            argv.push("--profile-output".to_owned());
            argv.push(path.display().to_string());
        }
        if let Some(path) = self.kernel_profile_output.as_deref() {
            argv.push("--kernel-profile-output".to_owned());
            argv.push(path.display().to_string());
        }
        if let Some(path) = self.instruction_profile_output.as_deref() {
            argv.push("--instruction-profile-output".to_owned());
            argv.push(path.display().to_string());
        }
        if let Some(path) = self.user_profile_output.as_deref() {
            argv.push("--user-profile-output".to_owned());
            argv.push(path.display().to_string());
        }
        if let Some(path) = self.perf_metrics_output.as_deref() {
            argv.push("--perf-metrics-output".to_owned());
            argv.push(path.display().to_string());
        }
        argv
    }
}

struct RuntimeDirImagePruner {
    dir: PathBuf,
}

impl Drop for RuntimeDirImagePruner {
    fn drop(&mut self) {
        prune_runtime_dir_images(&self.dir);
    }
}

/// Drops per-boot VM disk and firmware images inside `runtime_dir` while
/// leaving logs and packet captures intact.
pub(crate) fn prune_runtime_dir_images(runtime_dir: &Path) {
    let Ok(entries) = fs::read_dir(runtime_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_image = path.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| RUNTIME_DIR_IMAGE_EXTENSIONS.contains(&ext));
        if is_image {
            let _ = fs::remove_file(path);
        }
    }
}

fn run_workload(
    args: &WorkloadBenchArgs,
    explicit_workspace_root: Option<&Path>,
) -> Result<(), BenchError> {
    // In paired runs, `HELIOS_WORKSPACE_ROOT` points to the image checkout
    // (which may be a minimal test directory under `--no-build`), while the
    // harness itself runs in the candidate repository working directory.
    let cwd = std::env::current_dir().map_err(|source| BenchError::Io {
        action: "read current directory",
        path: PathBuf::from("."),
        source,
    })?;
    let repo_root = WorkspaceRoot::resolve(None)
        .map(|root| root.path().to_owned())
        .unwrap_or_else(|_| cwd.clone());
    let build_root = explicit_workspace_root
        .map(Path::to_owned)
        .or_else(|| {
            std::env::var_os("HELIOS_WORKSPACE_ROOT")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| repo_root.clone());

    let config =
        ResolvedWorkloadConfig::from_args_and_env(args, &repo_root, |key| std::env::var(key).ok())?;

    if !config.no_build {
        run_status(
            &config.cargo,
            &[
                "build",
                "--release",
                "-p",
                "helios-inspector",
                "-p",
                "helios-cli",
            ],
            &build_root,
            "building helios-inspector and helios-cli",
        )?;
    } else if !is_executable_file(&config.inspector) {
        return Err(BenchError::InspectorMissing {
            path: config.inspector,
        });
    }

    if config.build_only {
        eprintln!("building the Helios guest and the inspector");
        let argv = config.build_inspector_argv(None);
        return run_status_strings(
            &config.inspector,
            &argv,
            &repo_root,
            "building Helios guest image",
        );
    }

    let baselines_dir = repo_root.join("target/perf-baselines");
    create_dir_all(&baselines_dir)?;

    let log = match config.log.clone() {
        Some(path) => path,
        None => {
            let short_sha = git_short_sha(&repo_root)?;
            baselines_dir.join(format!(
                "{}-wasi-workloads-{short_sha}.jsonl",
                config.target_label
            ))
        }
    };
    if let Some(parent) = log.parent()
        && !parent.as_os_str().is_empty()
    {
        create_dir_all(parent)?;
    }

    let boot_runtime_dir = config.runtime_dir.as_deref().map(|base| {
        let log_name = log
            .file_name()
            .map(|name| name.to_string_lossy())
            .unwrap_or_default();
        let stem = log_name.strip_suffix(".jsonl").unwrap_or(&log_name);
        base.join(stem)
    });
    let _pruner = if let Some(ref dir) = boot_runtime_dir {
        create_dir_all(dir)?;
        Some(RuntimeDirImagePruner { dir: dir.clone() })
    } else {
        None
    };

    let argv = config.build_inspector_argv(boot_runtime_dir.as_deref());
    eprintln!("writing WASI workload benchmark JSONL to {}", log.display());
    run_and_tee_stdout(
        &config.inspector,
        &argv,
        &repo_root,
        &log,
        "running workload benchmark",
    )?;
    Ok(())
}

fn run_aot(args: &AotBenchArgs, workspace_root: &WorkspaceRoot) -> Result<(), BenchError> {
    let repo_root = workspace_root.path();
    let input = if args.input.is_absolute() {
        args.input.clone()
    } else {
        repo_root.join(&args.input)
    };
    if !input.is_file() {
        return Err(BenchError::AotInputMissing { path: input });
    }

    let inspector = args
        .inspector_bin
        .clone()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| repo_root.join("target/release/helios"));
    if !args.no_build {
        run_status(
            &args.cargo,
            &["build", "--release", "-p", "helios-inspector"],
            repo_root,
            "building helios-inspector",
        )?;
    } else if !is_executable_file(&inspector) {
        return Err(BenchError::InspectorMissing { path: inspector });
    }

    let baselines_dir = repo_root.join("target/perf-baselines");
    create_dir_all(&baselines_dir)?;
    let target_label = args
        .target_label
        .clone()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("{}-hvf", args.arch.as_str()));
    let log = match args.log.clone().filter(|path| !path.as_os_str().is_empty()) {
        Some(path) => path,
        None => {
            let short_sha = git_short_sha(repo_root)?;
            baselines_dir.join(format!("{target_label}-curl-{short_sha}.log"))
        }
    };
    if let Some(parent) = log.parent()
        && !parent.as_os_str().is_empty()
    {
        create_dir_all(parent)?;
    }

    let compiler_timing = args.compiler_timing
        || std::env::var("HELIOS_AOT_BENCH_COMPILER_TIMING")
            .ok()
            .as_deref()
            == Some("1");
    let mut argv = vec![
        "vm".to_owned(),
        "--arch".to_owned(),
        args.arch.as_str().to_owned(),
        "--release".to_owned(),
        "aot-bench".to_owned(),
        input.display().to_string(),
        "--iterations".to_owned(),
        args.iterations.to_string(),
    ];
    if compiler_timing {
        argv.push("--compiler-timing".to_owned());
    }

    eprintln!("writing AOT benchmark log to {}", log.display());
    let captured = run_and_tee_stdout(&inspector, &argv, repo_root, &log, "running AOT benchmark")?;
    let median = compute_aot_steady_state_median(&captured)
        .ok_or_else(|| BenchError::NoSteadyStateSamples { path: log.clone() })?;
    println!(
        "steady_state_median_elapsed_ms={median:.3} log={}",
        log.display()
    );
    Ok(())
}

/// Computes the steady-state median `elapsed_ms` across iterations 2..N from
/// `aot-bench` output (excluding cold iteration 1).
pub(crate) fn compute_aot_steady_state_median(log_text: &str) -> Option<f64> {
    let mut values: Vec<f64> = log_text
        .lines()
        .filter_map(|line| {
            let mut iteration = None;
            let mut elapsed_ms = None;
            for token in line.split_whitespace() {
                if let Some(raw) = token.strip_prefix("iteration=") {
                    iteration = raw.parse::<u64>().ok();
                } else if let Some(raw) = token.strip_prefix("elapsed_ms=") {
                    elapsed_ms = raw.parse::<f64>().ok();
                }
            }
            match (iteration, elapsed_ms) {
                (Some(iter), Some(ms)) if iter > 1 && ms.is_finite() => Some(ms),
                _ => None,
            }
        })
        .collect();
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let len = values.len();
    let mid = len / 2;
    if len % 2 == 1 {
        Some(values[mid])
    } else {
        Some((values[mid - 1] + values[mid]) / 2.0)
    }
}

fn run_native(args: &NativeBenchArgs, workspace_root: &WorkspaceRoot) -> Result<(), BenchError> {
    let repo_root = workspace_root.path();
    let out_root = args
        .out_dir
        .clone()
        .unwrap_or_else(|| repo_root.join("artifacts/bench-native"));
    let out_dir = out_root.join(args.arch.as_str());
    create_dir_all(&out_dir)?;

    require_host_tool("zig")?;
    require_host_tool("cargo-zigbuild")?;

    for tool in NATIVE_C_TOOLS {
        let source = repo_root.join(tool.source);
        if !source.is_file() {
            return Err(BenchError::NativeSourceMissing {
                name: tool.name,
                path: source,
            });
        }
        let output = out_dir.join(tool.name);
        let argv = vec![
            "cc".to_owned(),
            "-target".to_owned(),
            args.arch.musl_target().to_owned(),
            "-O2".to_owned(),
            "-static".to_owned(),
            "-std=c11".to_owned(),
            "-Wall".to_owned(),
            "-Wextra".to_owned(),
            "-Werror".to_owned(),
            "-D_GNU_SOURCE".to_owned(),
            "-o".to_owned(),
            output.display().to_string(),
            source.display().to_string(),
        ];
        run_status_strings(
            Path::new("zig"),
            &argv,
            repo_root,
            &format!("compiling native counterpart `{}`", tool.name),
        )?;
    }

    let rust_target = args.arch.gnu_target();
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("target"));

    for tool in NATIVE_RUST_TOOLS {
        run_status(
            &args.cargo,
            &[
                "zigbuild",
                "--release",
                "--locked",
                "-p",
                tool.package,
                "--target",
                rust_target,
            ],
            repo_root,
            &format!("cross-building native counterpart `{}`", tool.package),
        )?;
        let built = target_dir
            .join(rust_target)
            .join("release")
            .join(tool.binary);
        if !built.is_file() {
            return Err(BenchError::NativeBinaryMissing {
                package: tool.package,
                path: built,
            });
        }
        let dest = out_dir.join(tool.binary);
        fs::copy(&built, &dest).map_err(|source| BenchError::Io {
            action: "copy into",
            path: dest,
            source,
        })?;
    }

    println!(
        "native benchmark counterparts written to {}",
        out_dir.display()
    );
    Ok(())
}

fn run_status(program: &Path, args: &[&str], cwd: &Path, step: &str) -> Result<(), BenchError> {
    let status = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .status()
        .map_err(|source| BenchError::CommandSpawn {
            program: program.display().to_string(),
            step: step.to_owned(),
            source,
        })?;
    if !status.success() {
        return Err(BenchError::CommandFailed {
            program: program.display().to_string(),
            step: step.to_owned(),
            status: status.to_string(),
        });
    }
    Ok(())
}

fn run_status_strings(
    program: &Path,
    args: &[String],
    cwd: &Path,
    step: &str,
) -> Result<(), BenchError> {
    let status = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .status()
        .map_err(|source| BenchError::CommandSpawn {
            program: program.display().to_string(),
            step: step.to_owned(),
            source,
        })?;
    if !status.success() {
        return Err(BenchError::CommandFailed {
            program: program.display().to_string(),
            step: step.to_owned(),
            status: status.to_string(),
        });
    }
    Ok(())
}

fn run_and_tee_stdout(
    program: &Path,
    args: &[String],
    cwd: &Path,
    log_path: &Path,
    step: &str,
) -> Result<String, BenchError> {
    let mut log_file = File::create(log_path).map_err(|source| BenchError::Io {
        action: "create",
        path: log_path.to_owned(),
        source,
    })?;
    let mut child = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|source| BenchError::CommandSpawn {
            program: program.display().to_string(),
            step: step.to_owned(),
            source,
        })?;

    let mut captured = Vec::new();
    let mut stdout_handle = io::stdout();
    if let Some(mut child_stdout) = child.stdout.take() {
        let mut buf = [0u8; 8192];
        loop {
            let read = child_stdout
                .read(&mut buf)
                .map_err(|source| BenchError::Io {
                    action: "read stdout for",
                    path: log_path.to_owned(),
                    source,
                })?;
            if read == 0 {
                break;
            }
            let chunk = &buf[..read];
            stdout_handle
                .write_all(chunk)
                .map_err(|source| BenchError::Io {
                    action: "write stdout while logging",
                    path: log_path.to_owned(),
                    source,
                })?;
            let _ = stdout_handle.flush();
            log_file.write_all(chunk).map_err(|source| BenchError::Io {
                action: "write",
                path: log_path.to_owned(),
                source,
            })?;
            captured.extend_from_slice(chunk);
        }
    }

    let status = child.wait().map_err(|source| BenchError::CommandSpawn {
        program: program.display().to_string(),
        step: step.to_owned(),
        source,
    })?;
    if !status.success() {
        return Err(BenchError::CommandFailed {
            program: program.display().to_string(),
            step: step.to_owned(),
            status: status.to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&captured).into_owned())
}

fn git_short_sha(repo_root: &Path) -> Result<String, BenchError> {
    let output = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(repo_root)
        .output()
        .map_err(|source| BenchError::CommandSpawn {
            program: "git".to_owned(),
            step: "reading short commit SHA".to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(BenchError::GitShortSha {
            detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if sha.is_empty() {
        return Err(BenchError::GitShortSha {
            detail: "git rev-parse returned empty output".to_owned(),
        });
    }
    Ok(sha)
}

fn require_host_tool(tool: &'static str) -> Result<PathBuf, BenchError> {
    let Some(path_var) = std::env::var_os("PATH") else {
        return Err(BenchError::MissingTool { tool });
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(tool);
        if is_executable_file(&candidate) {
            return Ok(candidate);
        }
    }
    Err(BenchError::MissingTool { tool })
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn create_dir_all(path: &Path) -> Result<(), BenchError> {
    fs::create_dir_all(path).map_err(|source| BenchError::Io {
        action: "create",
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{Cli, Commands};

    fn parse_bench(argv: &[&str]) -> Result<BenchSubcommand, clap::Error> {
        let mut full = vec!["helios-cli", "bench"];
        full.extend_from_slice(argv);
        let cli = Cli::try_parse_from(full)?;
        match cli.command {
            Commands::Bench(BenchCommand { command }) => Ok(command),
            _ => panic!("expected bench subcommand"),
        }
    }

    #[test]
    fn workload_flag_parsing_enforces_build_mode_arg_group_and_nonzero_iterations() {
        let err = parse_bench(&["workload", "--build-only", "--no-build"])
            .expect_err("contradictory build mode flags must conflict");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);

        let zero_iter = parse_bench(&["workload", "--iterations", "0"])
            .expect_err("zero iterations must be rejected");
        assert_eq!(zero_iter.kind(), clap::error::ErrorKind::ValueValidation);

        let BenchSubcommand::Workload(args) = parse_bench(&[
            "workload",
            "--arch",
            "x86-64",
            "--iterations",
            "7",
            "--no-build",
            "--class",
            "compute,net",
            "--workload",
            "quickjs-loop",
            "--net-pcap",
            "--keep-going",
        ])
        .expect("valid workload flags parse") else {
            panic!("expected workload subcommand");
        };
        assert_eq!(args.arch, BenchArch::X86_64);
        assert_eq!(args.iterations.get(), 7);
        assert!(args.no_build);
        assert_eq!(args.classes, vec!["compute", "net"]);
        assert_eq!(args.workloads, vec!["quickjs-loop"]);
        assert!(args.net_pcap);
        assert!(args.keep_going);
    }

    #[test]
    fn workload_env_resolution_ignores_empty_strings_and_rejects_contradictory_env() {
        let BenchSubcommand::Workload(args) = parse_bench(&["workload"]).expect("defaults parse")
        else {
            panic!("expected workload subcommand");
        };
        let mut env = BTreeMap::new();
        env.insert("HELIOS_WORKLOAD_BENCH_PROFILE_USE", "");
        env.insert("HELIOS_WORKLOAD_BENCH_WITHOUT_KERNEL_PROFILE", "");
        env.insert("HELIOS_WORKLOAD_BENCH_KERNEL_PROFILE_OUTPUT", "");
        env.insert("HELIOS_WORKLOAD_BENCH_ACCEL", "kvm");
        env.insert("HELIOS_WORKLOAD_BENCH_CLASSES", "compute,net");
        env.insert("HELIOS_WORKLOAD_BENCH_NO_BUILD", "1");

        let resolved = ResolvedWorkloadConfig::from_args_and_env(&args, Path::new("/repo"), |k| {
            env.get(k).map(|v| (*v).to_owned())
        })
        .expect("empty env values treated as unset");
        assert!(resolved.profile_use.is_none());
        assert!(!resolved.without_kernel_profile);
        assert!(resolved.kernel_profile_output.is_none());
        assert_eq!(resolved.accel.as_deref(), Some("kvm"));
        assert_eq!(resolved.classes, vec!["compute", "net"]);
        assert!(resolved.no_build);

        let argv = resolved.build_inspector_argv(Some(Path::new("/tmp/rt/run-1")));
        assert!(argv.windows(2).any(|w| w == ["--accel", "kvm"]));
        assert!(
            argv.windows(2)
                .any(|w| w == ["--runtime-dir", "/tmp/rt/run-1"])
        );
        assert!(argv.contains(&"--keep-runtime-dir".to_owned()));
        assert!(argv.contains(&"--no-build".to_owned()));
        assert!(argv.windows(2).any(|w| w == ["--class", "compute"]));
        assert!(argv.windows(2).any(|w| w == ["--class", "net"]));

        // Both BUILD_ONLY and NO_BUILD via env fails fast.
        env.insert("HELIOS_WORKLOAD_BENCH_BUILD_ONLY", "1");
        let conflict = ResolvedWorkloadConfig::from_args_and_env(&args, Path::new("/repo"), |k| {
            env.get(k).map(|v| (*v).to_owned())
        })
        .expect_err("contradictory env vars fail");
        assert!(matches!(conflict, BenchError::ContradictoryBuildMode));
    }

    #[test]
    fn workload_build_only_argv_stops_before_boot_flags() {
        let BenchSubcommand::Workload(args) = parse_bench(&[
            "workload",
            "--arch",
            "x86-64",
            "--build-only",
            "--profile-use",
            "/tmp/p.profdata",
            "--accel",
            "kvm",
            "--net-backend",
            "tap",
        ])
        .expect("build-only flags parse") else {
            panic!("expected workload subcommand");
        };
        let resolved =
            ResolvedWorkloadConfig::from_args_and_env(&args, Path::new("/repo"), |_| None)
                .expect("resolve build-only");
        let argv = resolved.build_inspector_argv(None);
        assert_eq!(
            argv,
            vec![
                "vm",
                "--arch",
                "x86-64",
                "--release",
                "--profile-use",
                "/tmp/p.profdata",
                "build",
            ]
        );
    }

    #[test]
    fn aot_flag_parsing_enforces_minimum_two_iterations_and_computes_steady_state_median() {
        let too_few = parse_bench(&["aot", "--iterations", "1"])
            .expect_err("iterations < 2 must be rejected");
        assert_eq!(too_few.kind(), clap::error::ErrorKind::ValueValidation);

        let BenchSubcommand::Aot(args) = parse_bench(&[
            "aot",
            "--arch",
            "x86-64",
            "--iterations",
            "5",
            "--compiler-timing",
        ])
        .expect("valid aot flags parse") else {
            panic!("expected aot subcommand");
        };
        assert_eq!(args.arch, BenchArch::X86_64);
        assert_eq!(args.iterations, 5);
        assert!(args.compiler_timing);

        // Odd steady-state count (iterations 2, 3, 4): ignores cold iteration 1.
        let log_odd = "\
iteration=1 elapsed_ms=999.000
iteration=2 elapsed_ms=120.500
iteration=3 elapsed_ms=110.000
iteration=4 elapsed_ms=115.250
";
        assert_eq!(compute_aot_steady_state_median(log_odd), Some(115.25));

        // Even steady-state count (iterations 2, 3, 4, 5): averages middle two.
        let log_even = "\
iteration=1 elapsed_ms=800.0
iteration=2 elapsed_ms=100.0
iteration=3 elapsed_ms=104.0
iteration=4 elapsed_ms=110.0
iteration=5 elapsed_ms=120.0
";
        assert_eq!(compute_aot_steady_state_median(log_even), Some(107.0));

        // Only cold iteration 1 yields None.
        assert_eq!(
            compute_aot_steady_state_median("iteration=1 elapsed_ms=500.0\n"),
            None
        );
    }

    #[test]
    fn native_flag_parsing_and_counterpart_table_match_repository_sources() {
        let BenchSubcommand::Native(args) =
            parse_bench(&["native", "--arch", "x86_64", "--out-dir", "/tmp/native"])
                .expect("native flags parse")
        else {
            panic!("expected native subcommand");
        };
        assert_eq!(args.arch, NativeArch::X86_64);
        assert_eq!(args.arch.musl_target(), "x86_64-linux-musl");
        assert_eq!(args.arch.gnu_target(), "x86_64-unknown-linux-gnu");
        assert_eq!(args.out_dir, Some(PathBuf::from("/tmp/native")));

        assert_eq!(NativeArch::Aarch64.musl_target(), "aarch64-linux-musl");
        assert_eq!(
            NativeArch::Aarch64.gnu_target(),
            "aarch64-unknown-linux-gnu"
        );

        let bad_arch = parse_bench(&["native", "--arch", "riscv64"])
            .expect_err("unsupported native arch rejected");
        assert_eq!(bad_arch.kind(), clap::error::ErrorKind::InvalidValue);

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("cli crate lives under workspace root");
        for tool in NATIVE_C_TOOLS {
            let source = repo_root.join(tool.source);
            assert!(
                source.is_file(),
                "missing native C source {}",
                source.display()
            );
        }
        assert!(
            NATIVE_RUST_TOOLS
                .iter()
                .any(|tool| tool.package == "helios-compiler-host")
        );
    }

    #[test]
    fn prune_runtime_dir_images_drops_images_and_keeps_logs_and_pcaps() {
        let dir = tempfile::tempdir().expect("tempdir");
        for keep in ["debug-serial.log", "qemu.log", "net.pcap"] {
            fs::write(dir.path().join(keep), b"keep").expect("write keep");
        }
        for drop in [
            "kernel.uefi.img",
            "data.img",
            "edk2-x86_64-vars.fd",
            "disk.qcow2",
            "seed.iso",
        ] {
            fs::write(dir.path().join(drop), b"drop").expect("write drop");
        }

        {
            let _guard = RuntimeDirImagePruner {
                dir: dir.path().to_owned(),
            };
        }

        let mut remaining: Vec<String> = fs::read_dir(dir.path())
            .expect("read dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        remaining.sort();
        assert_eq!(remaining, vec!["debug-serial.log", "net.pcap", "qemu.log"]);
    }
}
