//! `helios-cli wasi-tools smoke`: builds and validates the Helios WASIX
//! conformance artifacts in pure Rust (`wat` + `wasmparser`), verifies the
//! staged WASIX shell imports/exports, and runs the full local WASI/WASIX
//! smoke matrix through `helios-inspector vm`.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use askama::Template;
use clap::{Parser, Subcommand, ValueEnum};
use helios_workspace_root::WorkspaceRoot;
use sha2::{Digest, Sha256};
use wasmparser::{Parser as WasmParser, Payload, Validator};

/// A guest boots, compiles and runs inside this window, so the RTC-seeded
/// wall clock may legitimately trail the host by the length of the boot.
pub(crate) const DEFAULT_WALL_CLOCK_TOLERANCE_SECS: u64 = 60;

const CONFORMANCE_PACKAGE: &str = "helios-wasix-conformance";
const CONFORMANCE_VERSION: &str = "0.1.0";
const CONFORMANCE_SOURCE: &str = "tools/wasi-apps/wasix-tests";

/// Conformance WAT fixtures assembled and stamped before running the smoke
/// matrix.
pub(crate) const WASIX_CONFORMANCE_ARTIFACTS: &[&str] = &[
    "thread-futex",
    "continuation",
    "atomic-wait-timeout",
    "atomic-wait-kill",
    "orphan-threads",
    "thread-proc-exit",
    "thread-exec",
    "thread-trap",
];

/// An import or export that a staged WASIX artifact must carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WasmSymbol {
    Import {
        module: &'static str,
        name: &'static str,
    },
    Export {
        name: &'static str,
    },
}

const DASH_REQUIRED_SYMBOLS: &[WasmSymbol] = &[
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "callback_signal",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "thread_id",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "thread_signal",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "futex_wait",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "futex_wake",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "futex_wake_all",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "thread_exit",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "stack_checkpoint",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "stack_restore",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "proc_fork",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "proc_exec",
    },
    WasmSymbol::Export {
        name: "wasi_thread_start",
    },
];

const BASH_REQUIRED_SYMBOLS: &[WasmSymbol] = &[
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "callback_signal",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "thread_id",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "thread_signal",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "futex_wait",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "futex_wake",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "futex_wake_all",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "thread_exit",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "stack_checkpoint",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "stack_restore",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "proc_fork",
    },
    WasmSymbol::Import {
        module: "wasix_32v1",
        name: "proc_exec3",
    },
    WasmSymbol::Export {
        name: "wasi_thread_start",
    },
];

/// What check a smoke case applies to the captured guest output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SmokeExpectation {
    /// Every substring must appear in the combined output.
    Substrings(&'static [&'static str]),
    /// `unix_seconds=<epoch>` must appear and lie within the wall-clock
    /// tolerance of the host clock.
    WallClock,
}

/// One VM boot and assertion in the WASI/WASIX smoke suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SmokeCase {
    pub(crate) name: &'static str,
    pub(crate) boot_programs: &'static [&'static str],
    pub(crate) shell: Option<&'static str>,
    pub(crate) command: &'static str,
    pub(crate) expectation: SmokeExpectation,
    pub(crate) requires_curl: bool,
}

/// Full local smoke suite matrix, in execution order.
pub(crate) const SMOKE_CASES: &[SmokeCase] = &[
    SmokeCase {
        name: "dash",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
        ],
        shell: None,
        command: "echo dash:42",
        expectation: SmokeExpectation::Substrings(&["dash:42"]),
        requires_curl: false,
    },
    SmokeCase {
        name: "wall-clock",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "date",
        ],
        shell: Some("/bin/dash"),
        command: "/bin/date",
        expectation: SmokeExpectation::WallClock,
        requires_curl: false,
    },
    SmokeCase {
        name: "dash-process",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "cat",
            "mkdir",
        ],
        shell: None,
        command: "/bin/mkdir /dp; echo pipe:ok > /dp/in; /bin/dash -c \"echo bg:ok & wait; echo done:ok; (echo sub:ok); /bin/cat /dp/in | /bin/cat\"",
        expectation: SmokeExpectation::Substrings(&["bg:ok", "done:ok", "sub:ok", "pipe:ok"]),
        requires_curl: false,
    },
    SmokeCase {
        name: "bash-coreutils",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "bash",
            "mkdir",
            "cat",
            "env",
        ],
        shell: None,
        command: "/bin/bash -c \"cd /; /bin/mkdir d; echo ok > /d/f; /bin/cat /d/f | /bin/cat; echo \\\"echo script:ok\\\" > /d/s; /bin/bash /d/s; /bin/env HELIOS_SMOKE=pass; echo cwd:$PWD\"",
        expectation: SmokeExpectation::Substrings(&[
            "ok",
            "HELIOS_SMOKE=pass",
            "script:ok",
            "cwd:/",
        ]),
        requires_curl: false,
    },
    SmokeCase {
        name: "bash-exit-status",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "bash",
        ],
        shell: None,
        command: "/bin/bash -c \"exit 7\"; echo status:$?",
        expectation: SmokeExpectation::Substrings(&["status:7"]),
        requires_curl: false,
    },
    SmokeCase {
        name: "quickjs",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "quickjs",
        ],
        shell: None,
        command: "/bin/qjs -e \"console.log(40+2)\"",
        expectation: SmokeExpectation::Substrings(&["42"]),
        requires_curl: false,
    },
    SmokeCase {
        name: "wasix-thread-futex",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "wasix-thread-futex",
        ],
        shell: None,
        command: "/bin/wasix-thread-futex",
        expectation: SmokeExpectation::Substrings(&["thread-futex:ok"]),
        requires_curl: false,
    },
    SmokeCase {
        name: "wasix-continuation",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "wasix-continuation",
        ],
        shell: None,
        command: "/bin/wasix-continuation",
        expectation: SmokeExpectation::Substrings(&["continuation:ok"]),
        requires_curl: false,
    },
    SmokeCase {
        name: "wasix-atomic-wait-timeout",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "wasix-atomic-wait-timeout",
        ],
        shell: None,
        command: "/bin/wasix-atomic-wait-timeout",
        expectation: SmokeExpectation::Substrings(&["atomic-wait-timeout:ok"]),
        requires_curl: false,
    },
    SmokeCase {
        name: "wasix-atomic-wait-kill",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "wasix-atomic-wait-kill",
        ],
        shell: None,
        command: "/bin/wasix-atomic-wait-kill",
        expectation: SmokeExpectation::Substrings(&["atomic-wait-kill:ok"]),
        requires_curl: false,
    },
    SmokeCase {
        name: "wasix-orphan-threads",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "wasix-orphan-threads",
        ],
        shell: None,
        command: "/bin/wasix-orphan-threads; echo orphan-threads:exit=$?",
        expectation: SmokeExpectation::Substrings(&["orphan-threads:ok", "orphan-threads:exit=0"]),
        requires_curl: false,
    },
    SmokeCase {
        name: "wasix-thread-proc-exit",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "wasix-thread-proc-exit",
        ],
        shell: None,
        command: "/bin/wasix-thread-proc-exit; echo thread-proc-exit:exit=$?",
        expectation: SmokeExpectation::Substrings(&[
            "thread-proc-exit:exiting",
            "thread-proc-exit:exit=7",
        ]),
        requires_curl: false,
    },
    SmokeCase {
        name: "wasix-thread-exec",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "wasix-thread-exec",
        ],
        shell: None,
        command: "/bin/wasix-thread-exec; echo thread-exec:exit=$?",
        expectation: SmokeExpectation::Substrings(&[
            "thread-exec:exec",
            "thread-exec:replaced",
            "thread-exec:exit=0",
        ]),
        requires_curl: false,
    },
    // A trap on main fails the process with `IO` (29); the same trap on a
    // spawned thread must end the process with the same status.
    SmokeCase {
        name: "wasix-thread-trap",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "wasix-thread-trap",
        ],
        shell: None,
        command: "/bin/wasix-thread-trap main; echo main-trap:exit=$?; /bin/wasix-thread-trap; echo thread-trap:exit=$?",
        expectation: SmokeExpectation::Substrings(&[
            "thread-trap:main-trapping",
            "main-trap:exit=29",
            "thread-trap:trapping",
            "thread-trap:exit=29",
        ]),
        requires_curl: false,
    },
    // Only bytes from the boot payload load without a signature check; a
    // cwasm a guest writes must verify (#483). CPython copies a bootfs cwasm
    // unchanged to /copy, which still verifies and runs, and with one
    // signature byte flipped to /forged, which must be refused.
    SmokeCase {
        name: "unsigned-cwasm",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "python3",
            "wasix-atomic-wait-timeout",
        ],
        shell: None,
        command: "python3 -c \"import pathlib; b = pathlib.Path(\\\"/bin/wasix-atomic-wait-timeout\\\").read_bytes(); pathlib.Path(\\\"/copy\\\").write_bytes(b); f = bytearray(b); f[-13] ^= 1; pathlib.Path(\\\"/forged\\\").write_bytes(bytes(f))\" && echo cwasm:written; /copy && echo copy:ran; /forged && echo forged:ran || echo forged:refused",
        expectation: SmokeExpectation::Substrings(&["cwasm:written", "copy:ran", "forged:refused"]),
        requires_curl: false,
    },
    SmokeCase {
        name: "cpython",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "python3",
        ],
        shell: None,
        command: "/bin/python3 -c \"import json, pathlib; print(json.dumps({\\\"ok\\\": pathlib.PurePosixPath(\\\"/a\\\").name}, separators=(\\\",\\\",\\\":\\\")))\"",
        expectation: SmokeExpectation::Substrings(&["{\"ok\":\"a\"}"]),
        requires_curl: false,
    },
    // The slirp gateway answers ICMP echo without leaving the host, so the
    // ping path is covered even when the runner has no outbound network.
    SmokeCase {
        name: "ping-gateway",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "ping",
        ],
        shell: None,
        command: "/bin/ping 10.0.2.2",
        expectation: SmokeExpectation::Substrings(&["bytes from 10.0.2.2"]),
        requires_curl: false,
    },
    SmokeCase {
        name: "ping-by-name",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "ping",
        ],
        shell: None,
        command: "/bin/ping detectportal.firefox.com",
        expectation: SmokeExpectation::Substrings(&["bytes from "]),
        requires_curl: true,
    },
    // Launch by bootfs path: dash execs "/bin/curl" and the guest must see
    // argv[0] == "/bin/curl".
    SmokeCase {
        name: "curl-by-path",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "curl",
            "http-client",
        ],
        shell: None,
        command: "/bin/curl http://detectportal.firefox.com/success.txt",
        expectation: SmokeExpectation::Substrings(&["success"]),
        requires_curl: true,
    },
    // Launch by bare name: dash resolves PATH itself and execs "/bin/curl"
    // while naming the child "curl" (issue #35).
    SmokeCase {
        name: "curl-by-name",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "curl",
            "http-client",
        ],
        shell: None,
        command: "curl http://detectportal.firefox.com/success.txt",
        expectation: SmokeExpectation::Substrings(&["success"]),
        requires_curl: true,
    },
    SmokeCase {
        name: "curl-https",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "curl",
            "http-client",
        ],
        shell: None,
        command: "curl https://detectportal.firefox.com/success.txt",
        expectation: SmokeExpectation::Substrings(&["success"]),
        requires_curl: true,
    },
    SmokeCase {
        name: "curl-https-expired",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "curl",
            "http-client",
        ],
        shell: None,
        command: "curl https://expired.badssl.com/ 2>&1 || true",
        expectation: SmokeExpectation::Substrings(&["TlsCertificateError"]),
        requires_curl: true,
    },
    SmokeCase {
        name: "curl-https-wrong.host",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "curl",
            "http-client",
        ],
        shell: None,
        command: "curl https://wrong.host.badssl.com/ 2>&1 || true",
        expectation: SmokeExpectation::Substrings(&["TlsCertificateError"]),
        requires_curl: true,
    },
    SmokeCase {
        name: "curl-https-self-signed",
        boot_programs: &[
            "dash",
            "inspector-host",
            "inspector-tls",
            "inspector-worker",
            "curl",
            "http-client",
        ],
        shell: None,
        command: "curl https://self-signed.badssl.com/ 2>&1 || true",
        expectation: SmokeExpectation::Substrings(&["TlsCertificateError"]),
        requires_curl: true,
    },
];

/// Compile-time template for `artifacts/wasix/<name>/SOURCE.txt`.
#[derive(Template)]
#[template(path = "wasix_source.txt.askama", escape = "none")]
struct WasixSourceTemplate<'a> {
    package: &'a str,
    version: &'a str,
    source: &'a str,
    sha256: &'a str,
}

/// Target guest architecture for `helios-cli wasi-tools smoke`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum SmokeArch {
    #[value(name = "aarch64")]
    Aarch64,
    #[value(name = "x86-64")]
    X86_64,
    #[value(name = "riscv64")]
    Riscv64,
}

impl SmokeArch {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86-64",
            Self::Riscv64 => "riscv64",
        }
    }
}

/// Top-level `helios-cli wasi-tools` subcommand container.
#[derive(Parser)]
pub(crate) struct WasiToolsCommand {
    #[command(subcommand)]
    pub(crate) command: WasiToolsSubcommand,
}

#[derive(Subcommand)]
pub(crate) enum WasiToolsSubcommand {
    /// Assemble WASIX conformance fixtures, validate shell WASIX imports,
    /// and boot the local WASI/WASIX smoke matrix through `helios-inspector`.
    Smoke(WasiToolsSmokeArgs),
}

/// Options for `helios-cli wasi-tools smoke`.
#[derive(Debug, Parser)]
pub(crate) struct WasiToolsSmokeArgs {
    /// Guest target architecture passed to `helios-inspector vm --arch`.
    #[arg(long, value_enum, default_value_t = SmokeArch::Aarch64)]
    pub(crate) arch: SmokeArch,
    /// Guest CPU model passed to `helios-inspector vm --cpu`.
    #[arg(long, default_value = "max")]
    pub(crate) cpu: String,
    /// Guest vCPU count passed to `helios-inspector vm --smp`.
    #[arg(long, default_value_t = 1)]
    pub(crate) smp: usize,
    /// Build and boot release artifacts (`helios-inspector vm --release`).
    #[arg(long, default_value_t = false)]
    pub(crate) release: bool,
    /// Include outbound networked DNS/ping and HTTP/HTTPS curl smoke cases.
    #[arg(long, default_value_t = false)]
    pub(crate) curl: bool,
    /// Cargo executable used to launch `helios-inspector`.
    #[arg(long, value_name = "PATH", default_value = "cargo")]
    pub(crate) cargo: PathBuf,
    /// Maximum allowed skew in seconds between guest `wasi:clocks/wall-clock`
    /// and host clock.
    #[arg(long, default_value_t = DEFAULT_WALL_CLOCK_TOLERANCE_SECS)]
    pub(crate) wall_clock_tolerance_secs: u64,
    /// Root directory containing staged WASI/WASIX artifacts.
    /// Defaults to `<workspace-root>/artifacts`.
    #[arg(long, value_name = "DIR")]
    pub(crate) artifacts_root: Option<PathBuf>,
    /// Restrict execution to the named smoke case(s). Repeatable.
    #[arg(long = "case", value_name = "NAME")]
    pub(crate) cases: Vec<String>,
}

/// Why `helios-cli wasi-tools smoke` failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WasiToolsSmokeError {
    #[error("--smp must be at least 1, got {count}")]
    InvalidSmp { count: usize },
    #[error("unknown smoke case(s): {unknown} (available: {available})")]
    UnknownCases { unknown: String, available: String },
    #[error("WASIX artifact for {name} is missing: {path}")]
    ArtifactMissing { name: String, path: PathBuf },
    #[error("WASIX conformance source for {name} is missing: {path}")]
    WatSourceMissing { name: String, path: PathBuf },
    #[error("failed to parse WAT source for {name} ({path}): {source}")]
    WatParse {
        name: String,
        path: PathBuf,
        #[source]
        source: wat::Error,
    },
    #[error("wasm validation failed for {name} ({path}): {source}")]
    InvalidWasm {
        name: String,
        path: PathBuf,
        #[source]
        source: wasmparser::BinaryReaderError,
    },
    #[error(
        "WASIX artifact {artifact} ({path}) is missing expected import \"{module}\" \"{name}\""
    )]
    MissingWasmImport {
        artifact: String,
        path: PathBuf,
        module: String,
        name: String,
    },
    #[error("WASIX artifact {artifact} ({path}) is missing expected export \"{name}\"")]
    MissingWasmExport {
        artifact: String,
        path: PathBuf,
        name: String,
    },
    #[error("failed to render SOURCE.txt manifest for {name}: {source}")]
    RenderManifest {
        name: String,
        #[source]
        source: askama::Error,
    },
    #[error("failed to spawn `{program}` for smoke case `{case}`: {source}")]
    InspectorSpawn {
        case: String,
        program: String,
        #[source]
        source: io::Error,
    },
    #[error("smoke `{case}` failed ({status}) before expected output check:\n{output}")]
    InspectorFailed {
        case: String,
        status: String,
        output: String,
    },
    #[error("smoke `{case}` did not produce expected output `{expected}`:\n{output}")]
    MissingExpectedOutput {
        case: String,
        expected: String,
        output: String,
    },
    #[error("smoke `wall-clock`: the guest printed no `unix_seconds=` line:\n{output}")]
    WallClockMissing { output: String },
    #[error(
        "smoke `wall-clock`: guest epoch {guest_epoch} is {skew_secs}s from host epoch \
         {host_epoch} (tolerance {tolerance_secs}s):\n{output}"
    )]
    WallClockSkew {
        guest_epoch: u64,
        host_epoch: u64,
        skew_secs: u64,
        tolerance_secs: u64,
        output: String,
    },
    #[error("host system clock is before the UNIX epoch")]
    HostClockBeforeEpoch,
    #[error("failed to {action} {path}: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Entry point for `helios-cli wasi-tools`.
pub(crate) fn run(
    command: WasiToolsCommand,
    workspace_root: &WorkspaceRoot,
) -> Result<(), WasiToolsSmokeError> {
    match command.command {
        WasiToolsSubcommand::Smoke(args) => run_smoke_suite(&args, workspace_root),
    }
}

fn run_smoke_suite(
    args: &WasiToolsSmokeArgs,
    workspace_root: &WorkspaceRoot,
) -> Result<(), WasiToolsSmokeError> {
    if args.smp == 0 {
        return Err(WasiToolsSmokeError::InvalidSmp { count: args.smp });
    }
    let selected_cases = select_cases(args)?;

    let repo_root = workspace_root.path();
    let artifacts_root = args
        .artifacts_root
        .clone()
        .unwrap_or_else(|| repo_root.join("artifacts"));

    check_wasm_symbols(
        "dash",
        &artifacts_root.join("wasix/dash/dash.wasm"),
        DASH_REQUIRED_SYMBOLS,
    )?;
    check_wasm_symbols(
        "bash",
        &artifacts_root.join("wasix/bash/bash.wasm"),
        BASH_REQUIRED_SYMBOLS,
    )?;

    for name in WASIX_CONFORMANCE_ARTIFACTS {
        build_wasix_conformance_artifact(repo_root, &artifacts_root, name)?;
    }

    for case in selected_cases {
        eprintln!("==> {}", case.name);
        let argv = build_inspector_args(args, case);
        let output = Command::new(&args.cargo)
            .args(&argv)
            .current_dir(repo_root)
            .output()
            .map_err(|source| WasiToolsSmokeError::InspectorSpawn {
                case: case.name.to_owned(),
                program: args.cargo.display().to_string(),
                source,
            })?;
        let combined = combine_output(&output.stdout, &output.stderr);
        if !output.status.success() {
            return Err(WasiToolsSmokeError::InspectorFailed {
                case: case.name.to_owned(),
                status: output.status.to_string(),
                output: combined,
            });
        }

        match case.expectation {
            SmokeExpectation::Substrings(expected) => {
                check_expected_output(case.name, &combined, expected)?;
            }
            SmokeExpectation::WallClock => {
                if let Some(seed_line) = extract_wall_clock_seed_line(&combined) {
                    eprintln!("{seed_line}");
                }
                let host_epoch = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| WasiToolsSmokeError::HostClockBeforeEpoch)?
                    .as_secs();
                let (guest_epoch, skew) = verify_wall_clock_output(
                    &combined,
                    host_epoch,
                    args.wall_clock_tolerance_secs,
                )?;
                eprintln!(
                    "wall clock within {skew}s of the host (guest {guest_epoch}, host {host_epoch})"
                );
            }
        }
    }

    Ok(())
}

/// Selects the ordered slice of smoke cases to execute.
pub(crate) fn select_cases(
    args: &WasiToolsSmokeArgs,
) -> Result<Vec<&'static SmokeCase>, WasiToolsSmokeError> {
    if args.cases.is_empty() {
        return Ok(SMOKE_CASES
            .iter()
            .filter(|case| args.curl || !case.requires_curl)
            .collect());
    }

    let known: BTreeSet<&str> = SMOKE_CASES.iter().map(|case| case.name).collect();
    let unknown: Vec<&str> = args
        .cases
        .iter()
        .map(String::as_str)
        .filter(|name| !known.contains(name))
        .collect();
    if !unknown.is_empty() {
        let available: Vec<&str> = SMOKE_CASES.iter().map(|case| case.name).collect();
        return Err(WasiToolsSmokeError::UnknownCases {
            unknown: unknown.join(", "),
            available: available.join(", "),
        });
    }

    let wanted: BTreeSet<&str> = args.cases.iter().map(String::as_str).collect();
    Ok(SMOKE_CASES
        .iter()
        .filter(|case| wanted.contains(case.name))
        .collect())
}

/// Builds the `cargo run -p helios-inspector -- vm ...` argument vector for
/// `case`.
pub(crate) fn build_inspector_args(args: &WasiToolsSmokeArgs, case: &SmokeCase) -> Vec<String> {
    let mut argv = vec![
        "run".to_owned(),
        "-p".to_owned(),
        "helios-inspector".to_owned(),
        "--".to_owned(),
        "vm".to_owned(),
        "--arch".to_owned(),
        args.arch.as_str().to_owned(),
        "--cpu".to_owned(),
        args.cpu.clone(),
        "--smp".to_owned(),
        args.smp.to_string(),
    ];
    if args.release {
        argv.push("--release".to_owned());
    }
    for program in case.boot_programs {
        argv.push("--boot-program".to_owned());
        argv.push((*program).to_owned());
    }
    argv.push("--no-compiler-plugin".to_owned());
    argv.push("shell".to_owned());
    if let Some(shell) = case.shell {
        argv.push("--shell".to_owned());
        argv.push(shell.to_owned());
    }
    argv.push("-c".to_owned());
    argv.push(case.command.to_owned());
    argv
}

/// Compiles `tools/wasi-apps/wasix-tests/<name>.wat` in pure Rust using `wat`,
/// validates the emitted binary with `wasmparser`, and writes `<name>.wasm`,
/// `<name>.wasm.sha256`, and `SOURCE.txt` (via `askama`) under
/// `<artifacts_root>/wasix/<name>/`.
pub(crate) fn build_wasix_conformance_artifact(
    repo_root: &Path,
    artifacts_root: &Path,
    name: &str,
) -> Result<String, WasiToolsSmokeError> {
    let wat_path = repo_root
        .join(CONFORMANCE_SOURCE)
        .join(format!("{name}.wat"));
    if !wat_path.is_file() {
        return Err(WasiToolsSmokeError::WatSourceMissing {
            name: name.to_owned(),
            path: wat_path,
        });
    }
    let wat_source = fs::read_to_string(&wat_path).map_err(|source| WasiToolsSmokeError::Io {
        action: "read",
        path: wat_path.clone(),
        source,
    })?;
    let wasm_bytes =
        wat::parse_str(&wat_source).map_err(|source| WasiToolsSmokeError::WatParse {
            name: name.to_owned(),
            path: wat_path.clone(),
            source,
        })?;

    let artifact_dir = artifacts_root.join("wasix").join(name);
    let wasm_path = artifact_dir.join(format!("{name}.wasm"));
    Validator::new()
        .validate_all(&wasm_bytes)
        .map_err(|source| WasiToolsSmokeError::InvalidWasm {
            name: name.to_owned(),
            path: wasm_path.clone(),
            source,
        })?;

    fs::create_dir_all(&artifact_dir).map_err(|source| WasiToolsSmokeError::Io {
        action: "create",
        path: artifact_dir.clone(),
        source,
    })?;
    fs::write(&wasm_path, &wasm_bytes).map_err(|source| WasiToolsSmokeError::Io {
        action: "write",
        path: wasm_path.clone(),
        source,
    })?;

    let digest = format!("{:x}", Sha256::digest(&wasm_bytes));
    let rel_wasm_label = format!("artifacts/wasix/{name}/{name}.wasm");
    let sha_path = artifact_dir.join(format!("{name}.wasm.sha256"));
    fs::write(&sha_path, format!("{digest}  {rel_wasm_label}\n")).map_err(|source| {
        WasiToolsSmokeError::Io {
            action: "write",
            path: sha_path,
            source,
        }
    })?;

    let rendered = WasixSourceTemplate {
        package: CONFORMANCE_PACKAGE,
        version: CONFORMANCE_VERSION,
        source: CONFORMANCE_SOURCE,
        sha256: &digest,
    }
    .render()
    .map_err(|source| WasiToolsSmokeError::RenderManifest {
        name: name.to_owned(),
        source,
    })?;
    let manifest_text = if rendered.ends_with('\n') {
        rendered
    } else {
        format!("{rendered}\n")
    };
    let source_txt = artifact_dir.join("SOURCE.txt");
    fs::write(&source_txt, manifest_text).map_err(|source| WasiToolsSmokeError::Io {
        action: "write",
        path: source_txt,
        source,
    })?;
    Ok(digest)
}

/// Parses `path` directly with `wasmparser` and verifies that every expected
/// import and export is declared.
pub(crate) fn check_wasm_symbols(
    artifact: &str,
    path: &Path,
    expected: &[WasmSymbol],
) -> Result<(), WasiToolsSmokeError> {
    if !path.is_file() {
        return Err(WasiToolsSmokeError::ArtifactMissing {
            name: artifact.to_owned(),
            path: path.to_owned(),
        });
    }
    let bytes = fs::read(path).map_err(|source| WasiToolsSmokeError::Io {
        action: "read",
        path: path.to_owned(),
        source,
    })?;
    check_wasm_symbols_bytes(artifact, path, &bytes, expected)
}

/// Parses in-memory wasm bytes and verifies every expected import and export.
pub(crate) fn check_wasm_symbols_bytes(
    artifact: &str,
    path: &Path,
    bytes: &[u8],
    expected: &[WasmSymbol],
) -> Result<(), WasiToolsSmokeError> {
    let mut imports: BTreeSet<(String, String)> = BTreeSet::new();
    let mut exports: BTreeSet<String> = BTreeSet::new();

    for payload in WasmParser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|source| WasiToolsSmokeError::InvalidWasm {
            name: artifact.to_owned(),
            path: path.to_owned(),
            source,
        })?;
        match payload {
            Payload::ImportSection(reader) => {
                for import in reader.into_imports() {
                    let import = import.map_err(|source| WasiToolsSmokeError::InvalidWasm {
                        name: artifact.to_owned(),
                        path: path.to_owned(),
                        source,
                    })?;
                    imports.insert((import.module.to_owned(), import.name.to_owned()));
                }
            }
            Payload::ExportSection(reader) => {
                for export in reader {
                    let export = export.map_err(|source| WasiToolsSmokeError::InvalidWasm {
                        name: artifact.to_owned(),
                        path: path.to_owned(),
                        source,
                    })?;
                    exports.insert(export.name.to_owned());
                }
            }
            _ => {}
        }
    }

    for symbol in expected {
        match *symbol {
            WasmSymbol::Import { module, name } => {
                if !imports.contains(&(module.to_owned(), name.to_owned())) {
                    return Err(WasiToolsSmokeError::MissingWasmImport {
                        artifact: artifact.to_owned(),
                        path: path.to_owned(),
                        module: module.to_owned(),
                        name: name.to_owned(),
                    });
                }
            }
            WasmSymbol::Export { name } => {
                if !exports.contains(name) {
                    return Err(WasiToolsSmokeError::MissingWasmExport {
                        artifact: artifact.to_owned(),
                        path: path.to_owned(),
                        name: name.to_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Verifies every required substring appears in `output`.
pub(crate) fn check_expected_output(
    case: &str,
    output: &str,
    expected: &[&str],
) -> Result<(), WasiToolsSmokeError> {
    for needle in expected {
        if !output.contains(needle) {
            return Err(WasiToolsSmokeError::MissingExpectedOutput {
                case: case.to_owned(),
                expected: (*needle).to_owned(),
                output: output.to_owned(),
            });
        }
    }
    Ok(())
}

/// Extracts the last `wall clock seeded source=...` line from `output`, when
/// present.
pub(crate) fn extract_wall_clock_seed_line(output: &str) -> Option<&str> {
    output
        .lines()
        .filter_map(|line| {
            line.find("wall clock seeded source=")
                .map(|idx| &line[idx..])
        })
        .next_back()
}

/// Parses the last `unix_seconds=<digits>` line from `output`.
pub(crate) fn parse_wall_clock_epoch(output: &str) -> Option<u64> {
    output
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("unix_seconds=")?;
            let digits_end = rest
                .find(|ch: char| !ch.is_ascii_digit())
                .unwrap_or(rest.len());
            if digits_end == 0 {
                return None;
            }
            rest[..digits_end].parse::<u64>().ok()
        })
        .next_back()
}

/// Verifies `output` carries a `unix_seconds=<epoch>` line within
/// `tolerance_secs` of `host_epoch`, returning `(guest_epoch, skew_secs)`.
pub(crate) fn verify_wall_clock_output(
    output: &str,
    host_epoch: u64,
    tolerance_secs: u64,
) -> Result<(u64, u64), WasiToolsSmokeError> {
    let Some(guest_epoch) = parse_wall_clock_epoch(output) else {
        return Err(WasiToolsSmokeError::WallClockMissing {
            output: output.to_owned(),
        });
    };
    let skew_secs = guest_epoch.abs_diff(host_epoch);
    if skew_secs > tolerance_secs {
        return Err(WasiToolsSmokeError::WallClockSkew {
            guest_epoch,
            host_epoch,
            skew_secs,
            tolerance_secs,
            output: output.to_owned(),
        });
    }
    Ok((guest_epoch, skew_secs))
}

fn combine_output(stdout: &[u8], stderr: &[u8]) -> String {
    let mut combined = String::from_utf8_lossy(stdout).into_owned();
    if !stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&String::from_utf8_lossy(stderr));
    }
    combined
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Commands};

    fn parse_smoke_args(argv: &[&str]) -> Result<WasiToolsSmokeArgs, clap::Error> {
        let mut full = vec!["helios-cli", "wasi-tools", "smoke"];
        full.extend_from_slice(argv);
        let cli = Cli::try_parse_from(full)?;
        match cli.command {
            Commands::WasiTools(WasiToolsCommand {
                command: WasiToolsSubcommand::Smoke(args),
            }) => Ok(args),
            _ => panic!("expected wasi-tools smoke subcommand"),
        }
    }

    #[test]
    fn flag_parsing_uses_expected_defaults_and_accepts_overrides() {
        let defaults = parse_smoke_args(&[]).expect("defaults parse");
        assert_eq!(defaults.arch, SmokeArch::Aarch64);
        assert_eq!(defaults.cpu, "max");
        assert_eq!(defaults.smp, 1);
        assert!(!defaults.release);
        assert!(!defaults.curl);
        assert_eq!(defaults.cargo, PathBuf::from("cargo"));
        assert_eq!(
            defaults.wall_clock_tolerance_secs,
            DEFAULT_WALL_CLOCK_TOLERANCE_SECS
        );
        assert!(defaults.cases.is_empty());

        let custom = parse_smoke_args(&[
            "--arch",
            "x86-64",
            "--cpu",
            "host",
            "--smp",
            "4",
            "--release",
            "--curl",
            "--cargo",
            "/usr/bin/cargo",
            "--wall-clock-tolerance-secs",
            "90",
            "--artifacts-root",
            "/tmp/artifacts",
            "--case",
            "dash",
            "--case",
            "cpython",
        ])
        .expect("custom flags parse");
        assert_eq!(custom.arch, SmokeArch::X86_64);
        assert_eq!(custom.cpu, "host");
        assert_eq!(custom.smp, 4);
        assert!(custom.release);
        assert!(custom.curl);
        assert_eq!(custom.cargo, PathBuf::from("/usr/bin/cargo"));
        assert_eq!(custom.wall_clock_tolerance_secs, 90);
        assert_eq!(custom.artifacts_root, Some(PathBuf::from("/tmp/artifacts")));
        assert_eq!(custom.cases, vec!["dash", "cpython"]);

        let bad_arch = parse_smoke_args(&["--arch", "sparc64"]).expect_err("invalid arch fails");
        assert_eq!(bad_arch.kind(), clap::error::ErrorKind::InvalidValue);
    }

    #[test]
    fn case_selection_filters_curl_and_rejects_unknown_cases() {
        let default_args = parse_smoke_args(&[]).expect("defaults");
        let default_cases = select_cases(&default_args).expect("default selection");
        assert_eq!(default_cases.len(), 17);
        assert!(default_cases.iter().all(|case| !case.requires_curl));

        let curl_args = parse_smoke_args(&["--curl"]).expect("curl args");
        let all_cases = select_cases(&curl_args).expect("curl selection");
        assert_eq!(all_cases.len(), 24);
        assert!(all_cases.iter().any(|case| case.name == "curl-https"));

        let subset_args =
            parse_smoke_args(&["--case", "wall-clock", "--case", "cpython"]).expect("subset");
        let subset = select_cases(&subset_args).expect("subset selection");
        let names: Vec<&str> = subset.iter().map(|c| c.name).collect();
        assert_eq!(names, vec!["wall-clock", "cpython"]);

        let bogus_args = parse_smoke_args(&["--case", "does-not-exist"]).expect("bogus args");
        let err = select_cases(&bogus_args).expect_err("unknown case rejected");
        assert!(matches!(
            err,
            WasiToolsSmokeError::UnknownCases { ref unknown, .. } if unknown == "does-not-exist"
        ));
    }

    #[test]
    fn smoke_matrix_has_unique_names_and_valid_inspector_argv() {
        let mut names = BTreeSet::new();
        for case in SMOKE_CASES {
            assert!(!case.name.is_empty());
            assert!(
                names.insert(case.name),
                "duplicate smoke case {}",
                case.name
            );
            assert!(!case.boot_programs.is_empty());
            assert!(!case.command.is_empty());
        }

        let args = parse_smoke_args(&["--arch", "riscv64", "--smp", "2", "--release"])
            .expect("riscv64 release args");
        let wall_clock = SMOKE_CASES
            .iter()
            .find(|case| case.name == "wall-clock")
            .expect("wall-clock case");
        let argv = build_inspector_args(&args, wall_clock);
        assert!(argv.windows(2).any(|w| w == ["--arch", "riscv64"]));
        assert!(argv.windows(2).any(|w| w == ["--cpu", "max"]));
        assert!(argv.windows(2).any(|w| w == ["--smp", "2"]));
        assert!(argv.contains(&"--release".to_owned()));
        assert!(argv.windows(2).any(|w| w == ["--boot-program", "date"]));
        assert!(argv.contains(&"--no-compiler-plugin".to_owned()));
        assert!(argv.windows(2).any(|w| w == ["--shell", "/bin/dash"]));
        assert!(argv.windows(2).any(|w| w == ["-c", "/bin/date"]));
    }

    #[test]
    fn builds_and_stamps_all_real_wasix_conformance_wats_in_pure_rust() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("cli crate lives under workspace root");
        let temp = tempfile::tempdir().expect("tempdir");

        for name in WASIX_CONFORMANCE_ARTIFACTS {
            let digest = build_wasix_conformance_artifact(repo_root, temp.path(), name)
                .unwrap_or_else(|err| panic!("failed to build {name}: {err}"));
            assert_eq!(digest.len(), 64);

            let dir = temp.path().join("wasix").join(name);
            let wasm_path = dir.join(format!("{name}.wasm"));
            let sha_path = dir.join(format!("{name}.wasm.sha256"));
            let source_path = dir.join("SOURCE.txt");

            assert!(wasm_path.is_file());
            let sha_text = fs::read_to_string(&sha_path).expect("read .sha256");
            assert_eq!(
                sha_text,
                format!("{digest}  artifacts/wasix/{name}/{name}.wasm\n")
            );
            let source_text = fs::read_to_string(&source_path).expect("read SOURCE.txt");
            assert_eq!(
                source_text,
                format!(
                    "package={CONFORMANCE_PACKAGE}\nversion={CONFORMANCE_VERSION}\nsource={CONFORMANCE_SOURCE}\nsha256={digest}\n"
                )
            );
        }

        let missing = build_wasix_conformance_artifact(repo_root, temp.path(), "no-such-fixture")
            .expect_err("missing wat fails");
        assert!(matches!(
            missing,
            WasiToolsSmokeError::WatSourceMissing { ref name, .. } if name == "no-such-fixture"
        ));
    }

    #[test]
    fn wasm_symbol_checker_verifies_imports_and_exports_in_pure_rust() {
        let wat = r#"
            (module
              (import "wasix_32v1" "proc_fork" (func))
              (import "wasix_32v1" "proc_exec" (func))
              (func (export "wasi_thread_start"))
            )
        "#;
        let bytes = wat::parse_str(wat).expect("parse synthetic wat");
        let path = Path::new("dash.wasm");

        check_wasm_symbols_bytes(
            "dash",
            path,
            &bytes,
            &[
                WasmSymbol::Import {
                    module: "wasix_32v1",
                    name: "proc_fork",
                },
                WasmSymbol::Import {
                    module: "wasix_32v1",
                    name: "proc_exec",
                },
                WasmSymbol::Export {
                    name: "wasi_thread_start",
                },
            ],
        )
        .expect("matching symbols pass");

        let missing_import = check_wasm_symbols_bytes(
            "dash",
            path,
            &bytes,
            &[WasmSymbol::Import {
                module: "wasix_32v1",
                name: "proc_exec3",
            }],
        )
        .expect_err("missing import fails");
        assert!(matches!(
            missing_import,
            WasiToolsSmokeError::MissingWasmImport {
                ref artifact,
                ref module,
                ref name,
                ..
            } if artifact == "dash" && module == "wasix_32v1" && name == "proc_exec3"
        ));

        let missing_export = check_wasm_symbols_bytes(
            "dash",
            path,
            &bytes,
            &[WasmSymbol::Export {
                name: "missing_export",
            }],
        )
        .expect_err("missing export fails");
        assert!(matches!(
            missing_export,
            WasiToolsSmokeError::MissingWasmExport { ref name, .. } if name == "missing_export"
        ));

        let corrupt = check_wasm_symbols_bytes("dash", path, b"not-wasm", &[])
            .expect_err("corrupt wasm fails");
        assert!(matches!(corrupt, WasiToolsSmokeError::InvalidWasm { .. }));

        let dir = tempfile::tempdir().expect("tempdir");
        let absent = dir.path().join("absent.wasm");
        let absent_err = check_wasm_symbols("dash", &absent, &[]).expect_err("absent file fails");
        assert!(matches!(
            absent_err,
            WasiToolsSmokeError::ArtifactMissing { ref name, .. } if name == "dash"
        ));
    }

    #[test]
    fn wall_clock_and_output_assertions_report_named_failures() {
        let output = "boot log\n[kernel] wall clock seeded source=pl031 unix_seconds=1788381063\nunix_seconds=1788381065\n";
        assert_eq!(
            extract_wall_clock_seed_line(output),
            Some("wall clock seeded source=pl031 unix_seconds=1788381063")
        );
        let (guest, skew) =
            verify_wall_clock_output(output, 1_788_381_080, 60).expect("within tolerance");
        assert_eq!(guest, 1_788_381_065);
        assert_eq!(skew, 15);

        let skewed = verify_wall_clock_output(output, 1_788_381_200, 60).expect_err("skew fails");
        assert!(matches!(
            skewed,
            WasiToolsSmokeError::WallClockSkew {
                guest_epoch: 1_788_381_065,
                host_epoch: 1_788_381_200,
                skew_secs: 135,
                tolerance_secs: 60,
                ..
            }
        ));

        let missing = verify_wall_clock_output("no timestamp here", 1_788_381_080, 60)
            .expect_err("missing unix_seconds fails");
        assert!(matches!(
            missing,
            WasiToolsSmokeError::WallClockMissing { .. }
        ));

        check_expected_output("dash", "hello\ndash:42\n", &["dash:42"]).expect("output passes");
        let missing_needle = check_expected_output("dash", "hello\n", &["dash:42"])
            .expect_err("missing needle fails");
        assert!(matches!(
            missing_needle,
            WasiToolsSmokeError::MissingExpectedOutput {
                ref case,
                ref expected,
                ..
            } if case == "dash" && expected == "dash:42"
        ));
    }
}
