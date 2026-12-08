//! `helios-cli wasi-tools build`: stages and verifies the WASI/WASIX tooling
//! artifacts under `artifacts/` (`python3-root`, `wasix`, and `wasi-tools`).
//!
//! Replaces the legacy `tools/wasi-apps/build.sh` shell script with a typed
//! pin table, explicit `clap` override flags, retry-backed HTTPS downloads,
//! SHA-256 verification, pure-Rust WEBc v3 extraction, and `wasmparser`
//! module/SIMD validation.

#[cfg(test)]
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Parser, Subcommand};
use helios_workspace_root::WorkspaceRoot;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;
use wasmparser::{Parser as WasmParser, Payload, Validator, VisitOperator, VisitSimdOperator};
use zip::ZipArchive;

/// Default retry and timeout policy for pinned HTTPS artifact downloads (#282).
const DEFAULT_DOWNLOAD_POLICY: DownloadPolicy = DownloadPolicy {
    retries: 5,
    retry_delay_secs: 2,
    connect_timeout_secs: 30,
};

/// Pinned Wasmtime CLI release used to compile the CPython stdlib to
/// unchecked-hash bytecode on the host.
pub(crate) const WASMTIME_CLI_VERSION: &str = "43.0.1";

const WASMTIME_RELEASE_BASE_URL: &str =
    "https://github.com/bytecodealliance/wasmtime/releases/download/v43.0.1";

/// Pinned official CPython WASI release archive.
pub(crate) const CPYTHON_PIN: PinnedDownload = PinnedDownload {
    name: "cpython",
    package: "brettcannon/cpython-wasi-build",
    version: "3.14.4",
    url: "https://github.com/brettcannon/cpython-wasi-build/releases/download/v3.14.4/python-3.14.4-wasi_sdk-24.zip",
    sha256: "c2692ac10a380d4545d990b05bb30ae590c98b4642340452179800d18a6849ab",
};

/// Pinned QuickJS-NG source release tarball built with wasm SIMD enabled.
pub(crate) const QUICKJS_PIN: PinnedDownload = PinnedDownload {
    name: "quickjs",
    package: "quickjs-ng/quickjs",
    version: "v0.14.0",
    url: "https://github.com/quickjs-ng/quickjs/archive/refs/tags/v0.14.0.tar.gz",
    sha256: "928e9406addd99eb8623348f2cfcd916eade9a263c60d42be79bc7aee4ee8453",
};

/// Pinned Wasmer WEBc v3 packages whose single raw wasm atoms are staged into
/// `artifacts/wasix/`.
pub(crate) const WASMER_WEBC_PINS: &[WasmerWebcPin] = &[
    WasmerWebcPin {
        key: WasmerArtifactKey::Dash,
        name: "dash",
        package: "sharrattj/dash",
        version: "1.0.19",
        webc_url: "https://cdn.wasmer.io/webcimages/05e14719a38cc0cc84823ecabec48ca2b76f82187a7c4833bee82e5dbcbf4c30.webc",
        webc_sha256: "05e14719a38cc0cc84823ecabec48ca2b76f82187a7c4833bee82e5dbcbf4c30",
        wasm_sha256: "ce4d85249665844ea9d882bda5efed67d127605735c7f5b674157804e624c9cc",
        rel_output: "wasix/dash/dash.wasm",
    },
    WasmerWebcPin {
        key: WasmerArtifactKey::Bash,
        name: "bash",
        package: "wasmer/bash",
        version: "1.0.25",
        webc_url: "https://cdn.wasmer.io/webcimages/059606d132e2e6bc1afe3b432ee64dcb1b1b059815c8bb213cf3b24798ef21e1.webc",
        webc_sha256: "059606d132e2e6bc1afe3b432ee64dcb1b1b059815c8bb213cf3b24798ef21e1",
        wasm_sha256: "5b37a9f95fca50f55024b7fc37b786fa80024e55320266cb19936729d24c70ce",
        rel_output: "wasix/bash/bash.wasm",
    },
    WasmerWebcPin {
        key: WasmerArtifactKey::Coreutils,
        name: "coreutils",
        package: "wasmer/coreutils",
        version: "1.0.19",
        webc_url: "https://cdn.wasmer.io/webcimages/6b2fd4494bd198f60859987608a7633f807a05147e4d8398ec061639d047ce75.webc",
        webc_sha256: "6b2fd4494bd198f60859987608a7633f807a05147e4d8398ec061639d047ce75",
        wasm_sha256: "586489a3aca13cb69855f9f92e655acdb1598934b24ceb9450628d0ab34d0b95",
        rel_output: "wasix/coreutils/coreutils.wasm",
    },
];

/// Helios-owned WASIX conformance WAT modules assembled into
/// `artifacts/wasix/<name>/<name>.wasm`.
pub(crate) const WASIX_CONFORMANCE_TESTS: &[WasixConformanceTest] = &[
    WasixConformanceTest {
        name: "thread-futex",
        requires_simd: false,
    },
    WasixConformanceTest {
        name: "continuation",
        requires_simd: false,
    },
    WasixConformanceTest {
        name: "atomic-wait-timeout",
        requires_simd: false,
    },
    WasixConformanceTest {
        name: "atomic-wait-kill",
        requires_simd: false,
    },
    WasixConformanceTest {
        name: "orphan-threads",
        requires_simd: false,
    },
    WasixConformanceTest {
        name: "thread-proc-exit",
        requires_simd: false,
    },
    WasixConformanceTest {
        name: "thread-exec",
        requires_simd: false,
    },
    WasixConformanceTest {
        name: "thread-trap",
        requires_simd: false,
    },
    WasixConformanceTest {
        name: "simd-lanes",
        requires_simd: true,
    },
    WasixConformanceTest {
        name: "port-list",
        requires_simd: false,
    },
];

/// Standalone Rust WASI tools under `tools/wasi-apps/<crate>` staged as raw
/// and stripped modules under `artifacts/wasi-tools/`.
pub(crate) const RUST_WASI_TOOLS: &[RustWasiTool] = &[
    RustWasiTool {
        crate_dir: "curl",
        artifact: "helios_curl_wasi",
        target: "wasm32-wasip3",
        name: "curl",
    },
    RustWasiTool {
        crate_dir: "tcp-throughput",
        artifact: "helios_tcp_throughput_wasi",
        target: "wasm32-wasip3",
        name: "tcp-throughput",
    },
    RustWasiTool {
        crate_dir: "wasi-tcp-throughput",
        artifact: "helios_wasi_tcp_throughput",
        target: "wasm32-wasip3",
        name: "wasi-tcp-throughput",
    },
    RustWasiTool {
        crate_dir: "wasix-tcp-throughput",
        artifact: "wasix-tcp-throughput",
        target: "wasm32-wasip1",
        name: "wasix-tcp-throughput",
    },
    // The Helios curl imports helios:system/programs and wasi:http@0.3.0,
    // which upstream Wasmtime cannot instantiate; the Linux + Wasmtime side
    // runs this plain-WASI HTTP/1.1 client instead.
    RustWasiTool {
        crate_dir: "wasi-curl",
        artifact: "helios_wasi_curl",
        target: "wasm32-wasip3",
        name: "wasi-curl",
    },
    // Benchmark-suite workloads that run unchanged on Helios and under
    // Wasmtime on Linux; docs/benchmarks.md lists what each one measures.
    RustWasiTool {
        crate_dir: "hello",
        artifact: "helios_hello_wasi",
        target: "wasm32-wasip3",
        name: "hello",
    },
    RustWasiTool {
        crate_dir: "pipe-echo",
        artifact: "helios_pipe_echo_wasi",
        target: "wasm32-wasip3",
        name: "pipe-echo",
    },
    RustWasiTool {
        crate_dir: "hostcall-loop",
        artifact: "helios_hostcall_loop_wasi",
        target: "wasm32-wasip3",
        name: "hostcall-loop",
    },
    RustWasiTool {
        crate_dir: "tcp-latency",
        artifact: "helios_tcp_latency_wasi",
        target: "wasm32-wasip3",
        name: "tcp-latency",
    },
    RustWasiTool {
        crate_dir: "swap-child",
        artifact: "helios_swap_child_wasi",
        target: "wasm32-wasip3",
        name: "swap-child",
    },
];

/// WEBc v3 image header magic (`\0webc003`).
const WEBC_V3_MAGIC: &[u8; 8] = b"\0webc003";
/// WebAssembly binary magic (`\0asm`).
const WASM_MAGIC: &[u8; 4] = b"\0asm";

const ZIG_AR_WRAPPER: &str = "#!/bin/sh\nexec zig ar \"$@\"\n";
const ZIG_RANLIB_WRAPPER: &str = "#!/bin/sh\nexec zig ranlib \"$@\"\n";

/// Retry and timeout policy for pinned HTTPS downloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DownloadPolicy {
    pub(crate) retries: u32,
    pub(crate) retry_delay_secs: u32,
    pub(crate) connect_timeout_secs: u32,
}

impl DownloadPolicy {
    /// Builds the `curl` arguments enforcing HTTPS, TLS 1.2+, redirects,
    /// retries on all transient errors, and bounded connect timeout.
    pub(crate) fn curl_args(self, url: &str, output: &Path) -> Vec<String> {
        vec![
            "--fail".to_owned(),
            "--location".to_owned(),
            "--silent".to_owned(),
            "--show-error".to_owned(),
            "--proto".to_owned(),
            "=https".to_owned(),
            "--tlsv1.2".to_owned(),
            "--retry".to_owned(),
            self.retries.to_string(),
            "--retry-all-errors".to_owned(),
            "--retry-delay".to_owned(),
            self.retry_delay_secs.to_string(),
            "--connect-timeout".to_owned(),
            self.connect_timeout_secs.to_string(),
            "--output".to_owned(),
            output.display().to_string(),
            url.to_owned(),
        ]
    }
}

/// One pinned upstream archive (CPython WASI zip or QuickJS source tarball).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PinnedDownload {
    pub(crate) name: &'static str,
    pub(crate) package: &'static str,
    pub(crate) version: &'static str,
    pub(crate) url: &'static str,
    pub(crate) sha256: &'static str,
}

/// Identifies one of the pinned Wasmer WEBc artifacts for CLI override lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WasmerArtifactKey {
    Dash,
    Bash,
    Coreutils,
}

/// One pinned Wasmer WEBc v3 package and its extracted wasm atom digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WasmerWebcPin {
    pub(crate) key: WasmerArtifactKey,
    pub(crate) name: &'static str,
    pub(crate) package: &'static str,
    pub(crate) version: &'static str,
    pub(crate) webc_url: &'static str,
    pub(crate) webc_sha256: &'static str,
    pub(crate) wasm_sha256: &'static str,
    pub(crate) rel_output: &'static str,
}

/// One pinned host Wasmtime CLI release tarball.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WasmtimeCliPin {
    pub(crate) asset: &'static str,
    pub(crate) sha256: &'static str,
}

impl WasmtimeCliPin {
    pub(crate) fn url(self) -> String {
        format!("{WASMTIME_RELEASE_BASE_URL}/{}.tar.xz", self.asset)
    }

    pub(crate) fn archive_filename(self) -> String {
        format!("{}.tar.xz", self.asset)
    }
}

/// Selects the pinned Wasmtime CLI archive for `(os, arch)`.
///
/// Intel macOS (`macos/x86_64`) is explicitly unsupported.
pub(crate) fn wasmtime_cli_pin(os: &str, arch: &str) -> Result<WasmtimeCliPin, WasiToolsError> {
    match (os, arch) {
        ("linux", "x86_64") => Ok(WasmtimeCliPin {
            asset: "wasmtime-v43.0.1-x86_64-linux",
            sha256: "9f3cf977fc29e2ccab2d198435265b066dce3d608fc6692d700ed1b9b74c35a1",
        }),
        ("linux", "aarch64") => Ok(WasmtimeCliPin {
            asset: "wasmtime-v43.0.1-aarch64-linux",
            sha256: "dbf36d4e9108df377ddfb88f2d8db4e07efce9726b68da53ae78ed5579293923",
        }),
        ("macos", "aarch64") => Ok(WasmtimeCliPin {
            asset: "wasmtime-v43.0.1-aarch64-macos",
            sha256: "c93751ee2f0ecd34c0e799c6261b06c6efeb3c35f2bdb884569ba37931144980",
        }),
        _ => Err(WasiToolsError::UnsupportedWasmtimeHost {
            os: os.to_owned(),
            arch: arch.to_owned(),
        }),
    }
}

/// One Helios-owned WASIX conformance WAT fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WasixConformanceTest {
    pub(crate) name: &'static str,
    pub(crate) requires_simd: bool,
}

/// One standalone Rust WASI tool crate under `tools/wasi-apps/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RustWasiTool {
    pub(crate) crate_dir: &'static str,
    pub(crate) artifact: &'static str,
    pub(crate) target: &'static str,
    pub(crate) name: &'static str,
}

/// Top-level `helios-cli wasi-tools` subcommand container.
#[derive(Parser)]
pub(crate) struct WasiToolsCommand {
    #[command(subcommand)]
    pub(crate) command: WasiToolsSubcommand,
}

#[derive(Subcommand)]
pub(crate) enum WasiToolsSubcommand {
    /// Stage CPython, WASIX shells/coreutils, QuickJS (with wasm SIMD),
    /// WASIX conformance modules, and Rust WASI tools under `artifacts/`.
    Build(Box<WasiToolsBuildArgs>),
    /// Assemble WASIX conformance fixtures, validate shell WASIX imports,
    /// and boot the local WASI/WASIX smoke matrix through `helios-inspector`.
    Smoke(crate::wasi_tools_smoke::WasiToolsSmokeArgs),
}

/// Options for `helios-cli wasi-tools build`.
#[derive(Debug, Parser)]
pub(crate) struct WasiToolsBuildArgs {
    /// Root directory for staged artifacts (`python3-root/`, `wasix/`, and
    /// default `wasi-tools/`). Defaults to `<workspace-root>/artifacts`.
    #[arg(long, value_name = "DIR")]
    pub(crate) artifacts_root: Option<PathBuf>,
    /// Output directory for built Rust WASI tools (`curl.wasm`, etc.).
    /// Defaults to `<artifacts-root>/wasi-tools`.
    #[arg(long, value_name = "DIR")]
    pub(crate) out_dir: Option<PathBuf>,
    /// Directory containing recorded branch-hint JSON profiles applied after
    /// stripping. Defaults to `<workspace-root>/tools/wasi-apps/branch-profiles`.
    #[arg(long, value_name = "DIR")]
    pub(crate) branch_profile_dir: Option<PathBuf>,
    /// Cargo executable used to build Rust WASI tools and `helios-branch-hints`.
    #[arg(long, value_name = "PATH", default_value = "cargo")]
    pub(crate) cargo: PathBuf,
    /// Pre-staged CPython WASI release zip (`python-3.14.4-wasi_sdk-24.zip`),
    /// skipping the network download.
    #[arg(long, value_name = "PATH")]
    pub(crate) cpython_wasi_zip: Option<PathBuf>,
    /// Pre-staged `wasmtime` CLI executable for compiling the CPython stdlib
    /// to bytecode, skipping the network download.
    #[arg(long, value_name = "PATH")]
    pub(crate) wasmtime_bin: Option<PathBuf>,
    /// Pre-staged raw `dash.wasm` module (`sharrattj/dash@1.0.19`).
    #[arg(long, value_name = "PATH", conflicts_with = "wasix_dash_webc")]
    pub(crate) wasix_dash_wasm: Option<PathBuf>,
    /// Pre-staged `sharrattj/dash@1.0.19` WEBc v3 image.
    #[arg(long, value_name = "PATH", conflicts_with = "wasix_dash_wasm")]
    pub(crate) wasix_dash_webc: Option<PathBuf>,
    /// Pre-staged raw `bash.wasm` module (`wasmer/bash@1.0.25`).
    #[arg(long, value_name = "PATH", conflicts_with = "wasix_bash_webc")]
    pub(crate) wasix_bash_wasm: Option<PathBuf>,
    /// Pre-staged `wasmer/bash@1.0.25` WEBc v3 image.
    #[arg(long, value_name = "PATH", conflicts_with = "wasix_bash_wasm")]
    pub(crate) wasix_bash_webc: Option<PathBuf>,
    /// Pre-staged raw `coreutils.wasm` module (`wasmer/coreutils@1.0.19`).
    #[arg(long, value_name = "PATH", conflicts_with = "coreutils_webc")]
    pub(crate) coreutils_wasm: Option<PathBuf>,
    /// Pre-staged `wasmer/coreutils@1.0.19` WEBc v3 image.
    #[arg(long, value_name = "PATH", conflicts_with = "coreutils_wasm")]
    pub(crate) coreutils_webc: Option<PathBuf>,
    /// Pre-staged QuickJS `qjs.wasm` module (must contain wasm SIMD
    /// instructions), skipping the local Zig/CMake build.
    #[arg(long, value_name = "PATH", conflicts_with = "quickjs_source_archive")]
    pub(crate) quickjs_wasm: Option<PathBuf>,
    /// Pre-staged QuickJS-NG source tarball (`v0.14.0.tar.gz`), skipping the
    /// network download while still building QuickJS locally.
    #[arg(long, value_name = "PATH", conflicts_with = "quickjs_wasm")]
    pub(crate) quickjs_source_archive: Option<PathBuf>,
    /// Explicit `llvm-ar` executable used when building QuickJS from source.
    #[arg(long, value_name = "PATH")]
    pub(crate) llvm_ar: Option<PathBuf>,
    /// Explicit `llvm-ranlib` executable used when building QuickJS from source.
    #[arg(long, value_name = "PATH")]
    pub(crate) llvm_ranlib: Option<PathBuf>,
}

/// Why `helios-cli wasi-tools` failed to stage or verify an artifact.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WasiToolsError {
    #[error(
        "no pinned wasmtime v{WASMTIME_CLI_VERSION} CLI release asset for host {os}/{arch}; \
         pass `--wasmtime-bin <PATH>`"
    )]
    UnsupportedWasmtimeHost { os: String, arch: String },
    #[error("required host tool missing on PATH: {tool}")]
    MissingTool { tool: &'static str },
    #[error("required input file for {artifact} is missing: {path}")]
    InputMissing { artifact: String, path: PathBuf },
    #[error("required LLVM archive tool `{tool}` is missing or not executable: {path}")]
    ArchiveToolMissing { tool: &'static str, path: PathBuf },
    #[error("failed to download {artifact} from {url} via curl: {source}")]
    DownloadSpawn {
        artifact: String,
        url: String,
        #[source]
        source: io::Error,
    },
    #[error("curl failed downloading {artifact} from {url} ({status}): {stderr}")]
    DownloadFailed {
        artifact: String,
        url: String,
        status: String,
        stderr: String,
    },
    #[error("SHA-256 mismatch for {artifact} ({path}): expected {expected}, got {actual}")]
    HashMismatch {
        artifact: String,
        path: PathBuf,
        expected: String,
        actual: String,
    },
    #[error("{label} is not a WEBc v3 image (expected `\\0webc003` magic header)")]
    WebcBadMagic { label: String },
    #[error("{label} WEBc image does not contain a wasm atom")]
    WebcMissingAtom { label: String },
    #[error("{label} WEBc image declares invalid wasm atom size {size} (image is {total} bytes)")]
    WebcInvalidAtomSize {
        label: String,
        size: u64,
        total: usize,
    },
    #[error("failed to open zip archive {path}: {source}")]
    ZipOpen {
        path: PathBuf,
        #[source]
        source: zip::result::ZipError,
    },
    #[error("zip archive {path} entry #{index} failed to read: {source}")]
    ZipEntry {
        path: PathBuf,
        index: usize,
        #[source]
        source: zip::result::ZipError,
    },
    #[error("zip archive {path} contains unsafe path `{entry}`")]
    ZipPathTraversal { path: PathBuf, entry: String },
    #[error("wasm validation failed for {artifact} ({path}): {source}")]
    InvalidWasm {
        artifact: String,
        path: PathBuf,
        #[source]
        source: wasmparser::BinaryReaderError,
    },
    #[error("wasm SIMD instructions missing from {artifact} ({path})")]
    MissingSimd { artifact: String, path: PathBuf },
    #[error("failed to spawn `{program}` while {step}: {source}")]
    CommandSpawn {
        program: String,
        step: String,
        #[source]
        source: io::Error,
    },
    #[error("`{program}` failed while {step} ({status}): {stderr}")]
    CommandFailed {
        program: String,
        step: String,
        status: String,
        stderr: String,
    },
    #[error("the host does not report its available parallelism: {source}")]
    Parallelism {
        #[source]
        source: io::Error,
    },
    #[error("failed to walk {path}: {source}")]
    WalkDir {
        path: PathBuf,
        #[source]
        source: walkdir::Error,
    },
    #[error("failed to strip prefix {root} from {path}: {source}")]
    StripPrefix {
        root: PathBuf,
        path: PathBuf,
        #[source]
        source: std::path::StripPrefixError,
    },
    #[error("failed to {action} {path}: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Runs the full WASI/WASIX staging pipeline.
pub(crate) fn run_build(
    args: &WasiToolsBuildArgs,
    workspace_root: &WorkspaceRoot,
) -> Result<(), WasiToolsError> {
    let repo_root = workspace_root.path();
    let artifacts_root = args
        .artifacts_root
        .clone()
        .unwrap_or_else(|| repo_root.join("artifacts"));
    let out_dir = args
        .out_dir
        .clone()
        .unwrap_or_else(|| artifacts_root.join("wasi-tools"));
    let branch_profiles = args
        .branch_profile_dir
        .clone()
        .unwrap_or_else(|| repo_root.join("tools/wasi-apps/branch-profiles"));

    let python_root = artifacts_root.join("python3-root");
    let dash_root = artifacts_root.join("wasix/dash");
    let bash_root = artifacts_root.join("wasix/bash");
    let quickjs_root = artifacts_root.join("wasix/quickjs");
    let coreutils_root = artifacts_root.join("wasix/coreutils");

    for dir in [
        &out_dir,
        &python_root,
        &dash_root,
        &bash_root,
        &quickjs_root,
        &coreutils_root,
    ] {
        create_dir_all(dir)?;
    }

    let staging = tempfile::Builder::new()
        .prefix("helios-wasi-tools-")
        .tempdir()
        .map_err(|source| WasiToolsError::Io {
            action: "create temporary staging directory",
            path: std::env::temp_dir(),
            source,
        })?;

    let mut branch_hints_bin: Option<PathBuf> = None;

    // 1. CPython WASI preview1 core module + bytecode-compiled stdlib.
    stage_cpython(
        args,
        repo_root,
        staging.path(),
        &python_root,
        &branch_profiles,
        &mut branch_hints_bin,
    )?;

    // 2. Wasmer WEBc WASIX shells (`dash`, `bash`) and `coreutils`.
    for pin in WASMER_WEBC_PINS {
        let (raw_override, webc_override) = match pin.key {
            WasmerArtifactKey::Dash => (
                args.wasix_dash_wasm.as_deref(),
                args.wasix_dash_webc.as_deref(),
            ),
            WasmerArtifactKey::Bash => (
                args.wasix_bash_wasm.as_deref(),
                args.wasix_bash_webc.as_deref(),
            ),
            WasmerArtifactKey::Coreutils => (
                args.coreutils_wasm.as_deref(),
                args.coreutils_webc.as_deref(),
            ),
        };
        let output = artifacts_root.join(pin.rel_output);
        eprintln!("Staging {} {}@{}...", pin.name, pin.package, pin.version);
        stage_wasmer_webc_atom(pin, raw_override, webc_override, staging.path(), &output)?;
    }

    // 3. QuickJS (built from source with wasm SIMD or pre-staged SIMD wasm).
    let quickjs_output = quickjs_root.join("qjs.wasm");
    eprintln!(
        "Staging QuickJS {}@{}...",
        QUICKJS_PIN.package, QUICKJS_PIN.version
    );
    if let Some(prebuilt) = args.quickjs_wasm.as_deref() {
        require_file("quickjs-wasm", prebuilt)?;
        copy_file(prebuilt, &quickjs_output)?;
    } else {
        build_quickjs_wasm(args, staging.path(), &quickjs_output)?;
    }
    validate_wasm_file(&quickjs_output, "quickjs")?;
    verify_wasm_uses_simd_file(&quickjs_output, "quickjs")?;
    apply_branch_hints(
        "quickjs",
        &quickjs_output,
        &branch_profiles,
        repo_root,
        &args.cargo,
        &mut branch_hints_bin,
    )?;

    // 4. Derive WASI-loadable `coreutils-wasi.wasm` for Linux + Wasmtime.
    let coreutils_wasm = coreutils_root.join("coreutils.wasm");
    let coreutils_wasi_wasm = coreutils_root.join("coreutils-wasi.wasm");
    let stub_script = repo_root.join("tools/wasi-apps/stub-wasix-imports.py");
    require_file("stub-wasix-imports.py", &stub_script)?;
    eprintln!("Deriving WASI-loadable coreutils for Linux + Wasmtime...");
    run_tool(
        "python3",
        &[
            stub_script.as_os_str(),
            coreutils_wasm.as_os_str(),
            coreutils_wasi_wasm.as_os_str(),
        ],
        "deriving coreutils-wasi.wasm",
    )?;
    validate_wasm_file(&coreutils_wasi_wasm, "coreutils-wasi")?;

    // 5. Helios WASIX conformance WAT modules.
    eprintln!("Building Helios WASIX conformance artifacts...");
    for test in WASIX_CONFORMANCE_TESTS {
        let test_root = artifacts_root.join("wasix").join(test.name);
        create_dir_all(&test_root)?;
        let wat_path = repo_root
            .join("tools/wasi-apps/wasix-tests")
            .join(format!("{}.wat", test.name));
        require_file(test.name, &wat_path)?;
        let wasm_path = test_root.join(format!("{}.wasm", test.name));
        run_tool(
            "wasm-tools",
            &[
                "parse".as_ref(),
                wat_path.as_os_str(),
                "-o".as_ref(),
                wasm_path.as_os_str(),
            ],
            &format!("assembling WASIX conformance module {}", test.name),
        )?;
        validate_wasm_file(&wasm_path, test.name)?;
        if test.requires_simd {
            verify_wasm_uses_simd_file(&wasm_path, test.name)?;
        }
    }

    // 6. Standalone Rust WASI tools under `tools/wasi-apps/*`.
    eprintln!("Building Rust WASI tool programs...");
    for tool in RUST_WASI_TOOLS {
        build_rust_wasi_tool(
            tool,
            repo_root,
            &out_dir,
            &branch_profiles,
            &args.cargo,
            &mut branch_hints_bin,
        )?;
    }

    eprintln!(
        "wasi artifacts written to: {} and {}",
        out_dir.display(),
        python_root.display()
    );
    Ok(())
}

fn stage_cpython(
    args: &WasiToolsBuildArgs,
    repo_root: &Path,
    staging: &Path,
    python_root: &Path,
    branch_profiles: &Path,
    branch_hints_bin: &mut Option<PathBuf>,
) -> Result<(), WasiToolsError> {
    let zip_path = if let Some(supplied) = args.cpython_wasi_zip.as_deref() {
        require_file(CPYTHON_PIN.name, supplied)?;
        verify_file_sha256(supplied, CPYTHON_PIN.name, CPYTHON_PIN.sha256)?;
        supplied.to_owned()
    } else {
        let dest = staging.join("cpython.zip");
        eprintln!("Downloading CPython {} WASI build...", CPYTHON_PIN.version);
        download_and_verify(
            CPYTHON_PIN.name,
            CPYTHON_PIN.url,
            CPYTHON_PIN.sha256,
            &dest,
            DEFAULT_DOWNLOAD_POLICY,
        )?;
        dest
    };

    eprintln!("Extracting CPython...");
    let installed_lib = python_root.join("lib");
    if installed_lib.exists() {
        fs::remove_dir_all(&installed_lib).map_err(|source| WasiToolsError::Io {
            action: "remove stale",
            path: installed_lib.clone(),
            source,
        })?;
    }
    let installed_wasm = python_root.join("python3.wasm");
    if installed_wasm.exists() {
        fs::remove_file(&installed_wasm).map_err(|source| WasiToolsError::Io {
            action: "remove stale",
            path: installed_wasm.clone(),
            source,
        })?;
    }
    create_dir_all(python_root)?;

    let extract_dir = staging.join("cpython");
    extract_zip(&zip_path, &extract_dir)?;

    let raw_python_wasm = extract_dir.join("python.wasm");
    require_file("cpython python.wasm", &raw_python_wasm)?;

    // CPython is a WASI Preview 1 core module, which the kernel runs as it is.
    eprintln!("Staging python3.wasm...");
    run_tool(
        "wasm-tools",
        &[
            "strip".as_ref(),
            raw_python_wasm.as_os_str(),
            "-o".as_ref(),
            installed_wasm.as_os_str(),
        ],
        "stripping CPython python.wasm",
    )?;
    validate_wasm_file(&installed_wasm, "python3")?;
    apply_branch_hints(
        "python3",
        &installed_wasm,
        branch_profiles,
        repo_root,
        &args.cargo,
        branch_hints_bin,
    )?;

    // Compile the stdlib to unchecked-hash bytecode with the staged
    // interpreter itself so the read-only guest bootfs loads bytecode without
    // source mtime checks (#374).
    eprintln!("Compiling CPython stdlib to bytecode...");
    let wasmtime_bin = stage_wasmtime_cli(args.wasmtime_bin.as_deref(), staging)?;
    let dir_mount = format!("{}::/", extract_dir.display());
    let output = Command::new(&wasmtime_bin)
        .args([
            "run",
            "--dir",
            &dir_mount,
            &raw_python_wasm.display().to_string(),
            "-B",
            "-m",
            "compileall",
            "-f",
            "--invalidation-mode",
            "unchecked-hash",
            "-q",
            "/lib",
        ])
        .output()
        .map_err(|source| WasiToolsError::CommandSpawn {
            program: wasmtime_bin.display().to_string(),
            step: "compiling CPython stdlib bytecode".to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(WasiToolsError::CommandFailed {
            program: wasmtime_bin.display().to_string(),
            step: "compiling CPython stdlib bytecode".to_owned(),
            status: output.status.to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }

    copy_dir_recursive(&extract_dir.join("lib"), &installed_lib)?;
    Ok(())
}

fn stage_wasmtime_cli(supplied: Option<&Path>, staging: &Path) -> Result<PathBuf, WasiToolsError> {
    if let Some(bin) = supplied {
        require_file("wasmtime-bin", bin)?;
        return Ok(bin.to_owned());
    }
    let pin = wasmtime_cli_pin(std::env::consts::OS, std::env::consts::ARCH)?;
    let archive = staging.join(pin.archive_filename());
    let url = pin.url();
    eprintln!(
        "Downloading wasmtime {} CLI ({})...",
        WASMTIME_CLI_VERSION, pin.asset
    );
    download_and_verify(
        pin.asset,
        &url,
        pin.sha256,
        &archive,
        DEFAULT_DOWNLOAD_POLICY,
    )?;
    run_tool(
        "tar",
        &[
            "-C".as_ref(),
            staging.as_os_str(),
            "-xf".as_ref(),
            archive.as_os_str(),
        ],
        &format!("extracting {}", pin.asset),
    )?;
    let bin = staging.join(pin.asset).join("wasmtime");
    require_file("extracted wasmtime CLI", &bin)?;
    Ok(bin)
}

fn stage_wasmer_webc_atom(
    pin: &WasmerWebcPin,
    raw_wasm_override: Option<&Path>,
    webc_override: Option<&Path>,
    staging: &Path,
    output: &Path,
) -> Result<(), WasiToolsError> {
    if let Some(parent) = output.parent() {
        create_dir_all(parent)?;
    }
    if let Some(raw) = raw_wasm_override {
        require_file(pin.name, raw)?;
        verify_file_sha256(raw, pin.name, pin.wasm_sha256)?;
        copy_file(raw, output)?;
    } else {
        let label = format!("{}-{}", pin.name, pin.version);
        let webc_path = if let Some(supplied) = webc_override {
            require_file(&label, supplied)?;
            verify_file_sha256(supplied, &label, pin.webc_sha256)?;
            supplied.to_owned()
        } else {
            let dest = staging.join(format!("{label}.webc"));
            eprintln!("Downloading {label} WEBc image...");
            download_and_verify(
                &label,
                pin.webc_url,
                pin.webc_sha256,
                &dest,
                DEFAULT_DOWNLOAD_POLICY,
            )?;
            dest
        };
        let webc_bytes = fs::read(&webc_path).map_err(|source| WasiToolsError::Io {
            action: "read",
            path: webc_path.clone(),
            source,
        })?;
        let wasm_bytes = extract_webc_v3_wasm(&webc_bytes, &label)?;
        verify_bytes_sha256(wasm_bytes, pin.name, output, pin.wasm_sha256)?;
        fs::write(output, wasm_bytes).map_err(|source| WasiToolsError::Io {
            action: "write",
            path: output.to_owned(),
            source,
        })?;
    }
    validate_wasm_file(output, pin.name)?;
    Ok(())
}

fn build_quickjs_wasm(
    args: &WasiToolsBuildArgs,
    staging: &Path,
    output: &Path,
) -> Result<(), WasiToolsError> {
    let archive = if let Some(supplied) = args.quickjs_source_archive.as_deref() {
        require_file(QUICKJS_PIN.name, supplied)?;
        verify_file_sha256(supplied, QUICKJS_PIN.name, QUICKJS_PIN.sha256)?;
        supplied.to_owned()
    } else {
        let dest = staging.join(format!("quickjs-{}.tar.gz", QUICKJS_PIN.version));
        eprintln!(
            "Downloading QuickJS {}@{} source...",
            QUICKJS_PIN.package, QUICKJS_PIN.version
        );
        download_and_verify(
            QUICKJS_PIN.name,
            QUICKJS_PIN.url,
            QUICKJS_PIN.sha256,
            &dest,
            DEFAULT_DOWNLOAD_POLICY,
        )?;
        dest
    };

    require_host_tool("zig")?;
    require_host_tool("cmake")?;
    require_host_tool("ninja")?;

    let (llvm_ar, llvm_ranlib) = resolve_llvm_archive_tools(
        staging,
        args.llvm_ar.as_deref(),
        args.llvm_ranlib.as_deref(),
    )?;

    let source_dir = staging.join("quickjs-src");
    let build_dir = staging.join("quickjs-build");
    create_dir_all(&source_dir)?;

    run_tool(
        "tar",
        &[
            "-C".as_ref(),
            source_dir.as_os_str(),
            "--strip-components=1".as_ref(),
            "-xf".as_ref(),
            archive.as_os_str(),
        ],
        "extracting QuickJS source archive",
    )?;

    let cmake_configure = Command::new("cmake")
        .env("CC", "zig cc -target wasm32-wasi -msimd128")
        .args([
            "-S",
            &source_dir.display().to_string(),
            "-B",
            &build_dir.display().to_string(),
            "-G",
            "Ninja",
            "-DCMAKE_SYSTEM_NAME=WASI",
            "-DCMAKE_BUILD_TYPE=Release",
            &format!("-DCMAKE_AR={}", llvm_ar.display()),
            &format!("-DCMAKE_RANLIB={}", llvm_ranlib.display()),
            "-DCMAKE_C_FLAGS_RELEASE=-O3 -DNDEBUG -msimd128",
            "-DQJS_BUILD_EXAMPLES=OFF",
            "-DQJS_BUILD_CLI_WITH_MIMALLOC=OFF",
        ])
        .output()
        .map_err(|source| WasiToolsError::CommandSpawn {
            program: "cmake".to_owned(),
            step: "configuring QuickJS".to_owned(),
            source,
        })?;
    if !cmake_configure.status.success() {
        return Err(WasiToolsError::CommandFailed {
            program: "cmake".to_owned(),
            step: "configuring QuickJS".to_owned(),
            status: cmake_configure.status.to_string(),
            stderr: String::from_utf8_lossy(&cmake_configure.stderr)
                .trim()
                .to_owned(),
        });
    }

    let jobs = std::thread::available_parallelism()
        .map_err(|source| WasiToolsError::Parallelism { source })?
        .get();
    let jobs_flag = format!("-j{jobs}");
    run_tool(
        "cmake",
        &[
            "--build".as_ref(),
            build_dir.as_os_str(),
            "--target".as_ref(),
            "qjs_exe".as_ref(),
            jobs_flag.as_ref(),
        ],
        "building QuickJS qjs_exe",
    )?;

    let built_qjs = build_dir.join("qjs");
    require_file("built QuickJS binary", &built_qjs)?;
    run_tool(
        "wasm-tools",
        &[
            "strip".as_ref(),
            built_qjs.as_os_str(),
            "-o".as_ref(),
            output.as_os_str(),
        ],
        "stripping QuickJS qjs.wasm",
    )?;
    Ok(())
}

fn build_rust_wasi_tool(
    tool: &RustWasiTool,
    repo_root: &Path,
    out_dir: &Path,
    branch_profiles: &Path,
    cargo: &Path,
    branch_hints_bin: &mut Option<PathBuf>,
) -> Result<(), WasiToolsError> {
    let crate_root = repo_root.join("tools/wasi-apps").join(tool.crate_dir);
    let manifest = crate_root.join("Cargo.toml");
    require_file(tool.name, &manifest)?;

    let status = Command::new(cargo)
        .args([
            "build",
            "--manifest-path",
            &manifest.display().to_string(),
            "--target",
            tool.target,
            "--release",
        ])
        .env("CARGO_PROFILE_RELEASE_OPT_LEVEL", "3")
        .env("CARGO_PROFILE_RELEASE_DEBUG", "0")
        .env("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "1")
        .env("CARGO_PROFILE_RELEASE_LTO", "fat")
        .env("RUSTFLAGS", "-C debuginfo=0 -C strip=debuginfo")
        .status()
        .map_err(|source| WasiToolsError::CommandSpawn {
            program: cargo.display().to_string(),
            step: format!("building Rust WASI tool {}", tool.name),
            source,
        })?;
    if !status.success() {
        return Err(WasiToolsError::CommandFailed {
            program: cargo.display().to_string(),
            step: format!("building Rust WASI tool {}", tool.name),
            status: status.to_string(),
            stderr: "see cargo output above".to_owned(),
        });
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| crate_root.join("target"));
    let built_wasm = target_dir
        .join(tool.target)
        .join("release")
        .join(format!("{}.wasm", tool.artifact));
    require_file(tool.name, &built_wasm)?;

    let staged_raw = out_dir.join(format!("{}.wasm", tool.name));
    let staged_stripped = out_dir.join(format!("{}-stripped.wasm", tool.name));
    copy_file(&built_wasm, &staged_raw)?;
    validate_wasm_file(&staged_raw, tool.name)?;

    run_tool(
        "wasm-tools",
        &[
            "strip".as_ref(),
            staged_raw.as_os_str(),
            "-o".as_ref(),
            staged_stripped.as_os_str(),
        ],
        &format!("stripping {}", tool.name),
    )?;
    validate_wasm_file(&staged_stripped, &format!("{}-stripped", tool.name))?;

    // Apply branch hints after stripping, because `wasm-tools strip` drops
    // every custom section the hints ride in.
    apply_branch_hints(
        tool.name,
        &staged_raw,
        branch_profiles,
        repo_root,
        cargo,
        branch_hints_bin,
    )?;
    apply_branch_hints(
        tool.name,
        &staged_stripped,
        branch_profiles,
        repo_root,
        cargo,
        branch_hints_bin,
    )?;
    Ok(())
}

fn apply_branch_hints(
    name: &str,
    module_path: &Path,
    branch_profiles: &Path,
    repo_root: &Path,
    cargo: &Path,
    branch_hints_bin: &mut Option<PathBuf>,
) -> Result<(), WasiToolsError> {
    let profile = branch_profiles.join(format!("{name}.json"));
    if !profile.is_file() {
        return Ok(());
    }
    let bin = match branch_hints_bin {
        Some(existing) => existing.clone(),
        None => {
            let manifest = repo_root.join("Cargo.toml");
            let status = Command::new(cargo)
                .args([
                    "build",
                    "--release",
                    "--manifest-path",
                    &manifest.display().to_string(),
                    "-p",
                    "helios-branch-hints",
                ])
                .status()
                .map_err(|source| WasiToolsError::CommandSpawn {
                    program: cargo.display().to_string(),
                    step: "building helios-branch-hints".to_owned(),
                    source,
                })?;
            if !status.success() {
                return Err(WasiToolsError::CommandFailed {
                    program: cargo.display().to_string(),
                    step: "building helios-branch-hints".to_owned(),
                    status: status.to_string(),
                    stderr: "see cargo output above".to_owned(),
                });
            }
            let target_dir = std::env::var_os("CARGO_TARGET_DIR")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| repo_root.join("target"));
            let built = target_dir.join("release/helios-branch-hints");
            require_file("helios-branch-hints", &built)?;
            *branch_hints_bin = Some(built.clone());
            built
        }
    };

    let hinted = module_path.with_extension("wasm.hinted");
    let output = Command::new(&bin)
        .args([
            "hint",
            "--input",
            &module_path.display().to_string(),
            "--profile",
            &profile.display().to_string(),
            "--output",
            &hinted.display().to_string(),
        ])
        .output()
        .map_err(|source| WasiToolsError::CommandSpawn {
            program: bin.display().to_string(),
            step: format!("applying branch hints to {name}"),
            source,
        })?;
    if !output.status.success() {
        return Err(WasiToolsError::CommandFailed {
            program: bin.display().to_string(),
            step: format!("applying branch hints to {name}"),
            status: output.status.to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    fs::rename(&hinted, module_path).map_err(|source| WasiToolsError::Io {
        action: "move hinted module into place",
        path: module_path.to_owned(),
        source,
    })?;
    validate_wasm_file(module_path, name)?;
    Ok(())
}

/// Downloads `url` to `destination` via `curl` under `policy` and verifies
/// its SHA-256 digest before returning.
fn download_and_verify(
    artifact: &str,
    url: &str,
    expected_sha256: &str,
    destination: &Path,
    policy: DownloadPolicy,
) -> Result<(), WasiToolsError> {
    if let Some(parent) = destination.parent() {
        create_dir_all(parent)?;
    }
    let output = Command::new("curl")
        .args(policy.curl_args(url, destination))
        .output()
        .map_err(|source| WasiToolsError::DownloadSpawn {
            artifact: artifact.to_owned(),
            url: url.to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(WasiToolsError::DownloadFailed {
            artifact: artifact.to_owned(),
            url: url.to_owned(),
            status: output.status.to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    verify_file_sha256(destination, artifact, expected_sha256)
}

/// Extracts the single raw WebAssembly atom from a WEBc v3 image.
pub(crate) fn extract_webc_v3_wasm<'a>(
    webc: &'a [u8],
    label: &str,
) -> Result<&'a [u8], WasiToolsError> {
    if !webc.starts_with(WEBC_V3_MAGIC) {
        return Err(WasiToolsError::WebcBadMagic {
            label: label.to_owned(),
        });
    }
    let magic = webc
        .windows(WASM_MAGIC.len())
        .position(|window| window == WASM_MAGIC)
        .filter(|&offset| offset >= 8)
        .ok_or_else(|| WasiToolsError::WebcMissingAtom {
            label: label.to_owned(),
        })?;
    let size_bytes: [u8; 8] = webc[magic - 8..magic]
        .try_into()
        .expect("8-byte length prefix precedes wasm magic");
    let size = u64::from_le_bytes(size_bytes);
    let size_usize = usize::try_from(size).ok();
    let end = size_usize.and_then(|len| magic.checked_add(len));
    if size < 8 || end.is_none_or(|end| end > webc.len()) {
        return Err(WasiToolsError::WebcInvalidAtomSize {
            label: label.to_owned(),
            size,
            total: webc.len(),
        });
    }
    let wasm = &webc[magic..end.expect("bounds checked above")];
    if !wasm.starts_with(WASM_MAGIC) {
        return Err(WasiToolsError::WebcMissingAtom {
            label: label.to_owned(),
        });
    }
    Ok(wasm)
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    crate::artifact_cache::sha256_hex(bytes)
}

/// Computes the lowercase hex SHA-256 digest of the file at `path`.
pub(crate) fn sha256_file(path: &Path) -> Result<String, WasiToolsError> {
    let mut file = File::open(path).map_err(|source| WasiToolsError::Io {
        action: "open",
        path: path.to_owned(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|source| WasiToolsError::Io {
                action: "read",
                path: path.to_owned(),
                source,
            })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(crate::artifact_cache::encode_hex(&hasher.finalize()))
}

/// Verifies that the file at `path` hashes to `expected`.
pub(crate) fn verify_file_sha256(
    path: &Path,
    artifact: &str,
    expected: &str,
) -> Result<(), WasiToolsError> {
    let actual = sha256_file(path)?;
    if actual != expected {
        return Err(WasiToolsError::HashMismatch {
            artifact: artifact.to_owned(),
            path: path.to_owned(),
            expected: expected.to_owned(),
            actual,
        });
    }
    Ok(())
}

/// Verifies that in-memory `bytes` hash to `expected`.
pub(crate) fn verify_bytes_sha256(
    bytes: &[u8],
    artifact: &str,
    path: &Path,
    expected: &str,
) -> Result<(), WasiToolsError> {
    let actual = sha256_hex(bytes);
    if actual != expected {
        return Err(WasiToolsError::HashMismatch {
            artifact: artifact.to_owned(),
            path: path.to_owned(),
            expected: expected.to_owned(),
            actual,
        });
    }
    Ok(())
}

/// Validates a WebAssembly module or component file using `wasmparser`.
pub(crate) fn validate_wasm_file(path: &Path, artifact: &str) -> Result<(), WasiToolsError> {
    let bytes = fs::read(path).map_err(|source| WasiToolsError::Io {
        action: "read",
        path: path.to_owned(),
        source,
    })?;
    validate_wasm_bytes(&bytes, path, artifact)
}

/// Validates in-memory WebAssembly module or component bytes.
pub(crate) fn validate_wasm_bytes(
    bytes: &[u8],
    path: &Path,
    artifact: &str,
) -> Result<(), WasiToolsError> {
    Validator::new()
        .validate_all(bytes)
        .map_err(|source| WasiToolsError::InvalidWasm {
            artifact: artifact.to_owned(),
            path: path.to_owned(),
            source,
        })?;
    Ok(())
}

/// Verifies that the WebAssembly module at `path` contains at least one wasm
/// SIMD instruction.
pub(crate) fn verify_wasm_uses_simd_file(
    path: &Path,
    artifact: &str,
) -> Result<(), WasiToolsError> {
    let bytes = fs::read(path).map_err(|source| WasiToolsError::Io {
        action: "read",
        path: path.to_owned(),
        source,
    })?;
    verify_wasm_uses_simd_bytes(&bytes, path, artifact)
}

/// Verifies that in-memory WebAssembly bytes contain at least one wasm SIMD
/// instruction.
pub(crate) fn verify_wasm_uses_simd_bytes(
    bytes: &[u8],
    path: &Path,
    artifact: &str,
) -> Result<(), WasiToolsError> {
    let mut detector = SimdDetector;
    for payload in WasmParser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|source| WasiToolsError::InvalidWasm {
            artifact: artifact.to_owned(),
            path: path.to_owned(),
            source,
        })?;
        if let Payload::CodeSectionEntry(body) = payload {
            let mut reader =
                body.get_operators_reader()
                    .map_err(|source| WasiToolsError::InvalidWasm {
                        artifact: artifact.to_owned(),
                        path: path.to_owned(),
                        source,
                    })?;
            while !reader.eof() {
                let is_simd = reader.visit_operator(&mut detector).map_err(|source| {
                    WasiToolsError::InvalidWasm {
                        artifact: artifact.to_owned(),
                        path: path.to_owned(),
                        source,
                    }
                })?;
                if is_simd {
                    return Ok(());
                }
            }
        }
    }
    Err(WasiToolsError::MissingSimd {
        artifact: artifact.to_owned(),
        path: path.to_owned(),
    })
}

struct SimdDetector;

macro_rules! ignore_non_simd_operator {
    ($(@$proposal:ident $op:ident $({ $($arg:ident: $argty:ty),* })? => $visit:ident ($($ann:tt)*))*) => {
        $(
            fn $visit(&mut self $($(, _: $argty)*)?) -> Self::Output {
                false
            }
        )*
    };
}

macro_rules! detect_simd_operator {
    ($(@$proposal:ident $op:ident $({ $($arg:ident: $argty:ty),* })? => $visit:ident ($($ann:tt)*))*) => {
        $(
            fn $visit(&mut self $($(, _: $argty)*)?) -> Self::Output {
                true
            }
        )*
    };
}

impl<'a> VisitOperator<'a> for SimdDetector {
    type Output = bool;

    fn simd_visitor(&mut self) -> Option<&mut dyn VisitSimdOperator<'a, Output = Self::Output>> {
        Some(self)
    }

    wasmparser::for_each_visit_operator!(ignore_non_simd_operator);
}

impl<'a> VisitSimdOperator<'a> for SimdDetector {
    wasmparser::for_each_visit_simd_operator!(detect_simd_operator);
}

/// Extracts `archive_path` into `dest_dir`, refusing any path-traversal entry.
pub(crate) fn extract_zip(archive_path: &Path, dest_dir: &Path) -> Result<(), WasiToolsError> {
    create_dir_all(dest_dir)?;
    let file = File::open(archive_path).map_err(|source| WasiToolsError::Io {
        action: "open",
        path: archive_path.to_owned(),
        source,
    })?;
    let mut archive = ZipArchive::new(file).map_err(|source| WasiToolsError::ZipOpen {
        path: archive_path.to_owned(),
        source,
    })?;
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|source| WasiToolsError::ZipEntry {
                path: archive_path.to_owned(),
                index,
                source,
            })?;
        let Some(rel_path) = entry.enclosed_name() else {
            let name = entry
                .name()
                .map_err(|source| WasiToolsError::ZipEntry {
                    path: archive_path.to_owned(),
                    index,
                    source,
                })?
                .into_owned();
            return Err(WasiToolsError::ZipPathTraversal {
                path: archive_path.to_owned(),
                entry: name,
            });
        };
        let target = dest_dir.join(rel_path);
        if entry.is_dir() {
            create_dir_all(&target)?;
            continue;
        }
        if let Some(parent) = target.parent() {
            create_dir_all(parent)?;
        }
        let mut out = File::create(&target).map_err(|source| WasiToolsError::Io {
            action: "create",
            path: target.clone(),
            source,
        })?;
        io::copy(&mut entry, &mut out).map_err(|source| WasiToolsError::Io {
            action: "extract",
            path: target.clone(),
            source,
        })?;
        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            fs::set_permissions(&target, fs::Permissions::from_mode(mode)).map_err(|source| {
                WasiToolsError::Io {
                    action: "set permissions on",
                    path: target,
                    source,
                }
            })?;
        }
    }
    Ok(())
}

fn resolve_llvm_archive_tools(
    staging: &Path,
    llvm_ar_override: Option<&Path>,
    llvm_ranlib_override: Option<&Path>,
) -> Result<(PathBuf, PathBuf), WasiToolsError> {
    let mut llvm_ar = llvm_ar_override.map(Path::to_owned);
    let mut llvm_ranlib = llvm_ranlib_override.map(Path::to_owned);

    if let Some(path) = llvm_ar.as_deref()
        && !is_executable_file(path)
    {
        return Err(WasiToolsError::ArchiveToolMissing {
            tool: "llvm-ar",
            path: path.to_owned(),
        });
    }
    if let Some(path) = llvm_ranlib.as_deref()
        && !is_executable_file(path)
    {
        return Err(WasiToolsError::ArchiveToolMissing {
            tool: "llvm-ranlib",
            path: path.to_owned(),
        });
    }

    if llvm_ar.is_none() {
        llvm_ar = find_executable_on_path("llvm-ar");
    }
    if llvm_ranlib.is_none() {
        llvm_ranlib = find_executable_on_path("llvm-ranlib");
    }

    if llvm_ar.is_none() || llvm_ranlib.is_none() {
        let brew_ar = Path::new("/opt/homebrew/opt/llvm/bin/llvm-ar");
        let brew_ranlib = Path::new("/opt/homebrew/opt/llvm/bin/llvm-ranlib");
        if is_executable_file(brew_ar) && is_executable_file(brew_ranlib) {
            llvm_ar.get_or_insert_with(|| brew_ar.to_owned());
            llvm_ranlib.get_or_insert_with(|| brew_ranlib.to_owned());
        } else {
            // No LLVM binutils on this host; zig ships them as subcommands.
            // CMake needs plain executables, so wrap the subcommands.
            let zig_ar = staging.join("zig-ar");
            let zig_ranlib = staging.join("zig-ranlib");
            write_executable_script(&zig_ar, ZIG_AR_WRAPPER)?;
            write_executable_script(&zig_ranlib, ZIG_RANLIB_WRAPPER)?;
            llvm_ar.get_or_insert(zig_ar);
            llvm_ranlib.get_or_insert(zig_ranlib);
        }
    }

    let ar = llvm_ar.expect("resolved or wrapped above");
    let ranlib = llvm_ranlib.expect("resolved or wrapped above");
    if !is_executable_file(&ar) {
        return Err(WasiToolsError::ArchiveToolMissing {
            tool: "llvm-ar",
            path: ar,
        });
    }
    if !is_executable_file(&ranlib) {
        return Err(WasiToolsError::ArchiveToolMissing {
            tool: "llvm-ranlib",
            path: ranlib,
        });
    }
    Ok((ar, ranlib))
}

fn write_executable_script(path: &Path, body: &str) -> Result<(), WasiToolsError> {
    fs::write(path, body).map_err(|source| WasiToolsError::Io {
        action: "write",
        path: path.to_owned(),
        source,
    })?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|source| {
        WasiToolsError::Io {
            action: "chmod",
            path: path.to_owned(),
            source,
        }
    })?;
    Ok(())
}

fn require_host_tool(tool: &'static str) -> Result<PathBuf, WasiToolsError> {
    find_executable_on_path(tool).ok_or(WasiToolsError::MissingTool { tool })
}

fn find_executable_on_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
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

fn require_file(artifact: &str, path: &Path) -> Result<(), WasiToolsError> {
    if !path.is_file() {
        return Err(WasiToolsError::InputMissing {
            artifact: artifact.to_owned(),
            path: path.to_owned(),
        });
    }
    Ok(())
}

fn create_dir_all(path: &Path) -> Result<(), WasiToolsError> {
    fs::create_dir_all(path).map_err(|source| WasiToolsError::Io {
        action: "create",
        path: path.to_owned(),
        source,
    })
}

fn copy_file(from: &Path, to: &Path) -> Result<(), WasiToolsError> {
    if let Some(parent) = to.parent() {
        create_dir_all(parent)?;
    }
    fs::copy(from, to).map_err(|source| WasiToolsError::Io {
        action: "copy into",
        path: to.to_owned(),
        source,
    })?;
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), WasiToolsError> {
    for entry in WalkDir::new(src) {
        let entry = entry.map_err(|source| WasiToolsError::WalkDir {
            path: src.to_owned(),
            source,
        })?;
        let rel = entry
            .path()
            .strip_prefix(src)
            .map_err(|source| WasiToolsError::StripPrefix {
                root: src.to_owned(),
                path: entry.path().to_owned(),
                source,
            })?;
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            copy_file(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn run_tool(program: &str, args: &[&std::ffi::OsStr], step: &str) -> Result<(), WasiToolsError> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|source| WasiToolsError::CommandSpawn {
            program: program.to_owned(),
            step: step.to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(WasiToolsError::CommandFailed {
            program: program.to_owned(),
            step: step.to_owned(),
            status: output.status.to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(())
}

/// Validates structural invariants of the static pin table (URLs, SHA-256
/// digest formatting, uniqueness).
#[cfg(test)]
fn validate_pin_table() -> Result<(), String> {
    let check_sha = |label: &str, digest: &str| -> Result<(), String> {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(format!("{label} has invalid lowercase SHA-256 `{digest}`"));
        }
        Ok(())
    };
    let check_https = |label: &str, url: &str| -> Result<(), String> {
        if !url.starts_with("https://") {
            return Err(format!("{label} URL must use https://, got `{url}`"));
        }
        Ok(())
    };

    for download in [CPYTHON_PIN, QUICKJS_PIN] {
        if download.name.is_empty() || download.package.is_empty() || download.version.is_empty() {
            return Err(format!("empty metadata in pin {:?}", download));
        }
        check_https(download.name, download.url)?;
        check_sha(download.name, download.sha256)?;
    }

    for (os, arch) in [
        ("linux", "x86_64"),
        ("linux", "aarch64"),
        ("macos", "aarch64"),
    ] {
        let pin = wasmtime_cli_pin(os, arch).map_err(|err| err.to_string())?;
        check_https(pin.asset, &pin.url())?;
        check_sha(pin.asset, pin.sha256)?;
    }

    let mut seen_outputs = BTreeSet::new();
    for pin in WASMER_WEBC_PINS {
        if pin.name.is_empty() || pin.package.is_empty() || pin.version.is_empty() {
            return Err(format!("empty metadata in WEBc pin {:?}", pin));
        }
        check_https(pin.name, pin.webc_url)?;
        check_sha(&format!("{}.webc", pin.name), pin.webc_sha256)?;
        check_sha(&format!("{}.wasm", pin.name), pin.wasm_sha256)?;
        if !seen_outputs.insert(pin.rel_output) {
            return Err(format!("duplicate WEBc output {}", pin.rel_output));
        }
    }

    let mut seen_tests = BTreeSet::new();
    for test in WASIX_CONFORMANCE_TESTS {
        if test.name.is_empty() || !seen_tests.insert(test.name) {
            return Err(format!("invalid or duplicate WASIX test `{}`", test.name));
        }
    }

    let mut seen_tools = BTreeSet::new();
    for tool in RUST_WASI_TOOLS {
        if tool.crate_dir.is_empty()
            || tool.artifact.is_empty()
            || tool.target.is_empty()
            || tool.name.is_empty()
            || !seen_tools.insert(tool.name)
        {
            return Err(format!("invalid or duplicate Rust WASI tool {:?}", tool));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;
    use crate::{Cli, Commands};

    /// Minimal valid scalar WebAssembly module: `(module (func (result i32) i32.const 42))`.
    const MINIMAL_SCALAR_WASM: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type section: () -> i32
        0x03, 0x02, 0x01, 0x00, // function section: func 0 -> type 0
        0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b, // code: i32.const 42; end
    ];

    /// Minimal valid SIMD WebAssembly module: `(module (func (result v128) v128.const i32x4 0 0 0 0))`.
    const MINIMAL_SIMD_WASM: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7b, // type section: () -> v128
        0x03, 0x02, 0x01, 0x00, // function section: func 0 -> type 0
        0x0a, 0x16, 0x01, 0x14, 0x00, // code section: 1 body, 20 bytes, 0 locals
        0xfd, 0x0c, // v128.const
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,    // 16-byte immediate
        0x0b, // end
    ];

    fn parse_build_args(argv: &[&str]) -> Result<WasiToolsBuildArgs, clap::Error> {
        let mut full = vec!["helios-cli", "wasi-tools", "build"];
        full.extend_from_slice(argv);
        let cli = Cli::try_parse_from(full)?;
        match cli.command {
            Commands::WasiTools(WasiToolsCommand {
                command: WasiToolsSubcommand::Build(args),
            }) => Ok(*args),
            _ => panic!("expected wasi-tools build subcommand"),
        }
    }

    #[test]
    fn flag_parsing_accepts_defaults_and_all_override_knobs() {
        let defaults = parse_build_args(&[]).expect("default flags parse");
        assert_eq!(defaults.cargo, PathBuf::from("cargo"));
        assert!(defaults.artifacts_root.is_none());
        assert!(defaults.out_dir.is_none());
        assert!(defaults.cpython_wasi_zip.is_none());
        assert!(defaults.wasmtime_bin.is_none());

        let overrides = parse_build_args(&[
            "--artifacts-root",
            "/tmp/artifacts",
            "--out-dir",
            "/tmp/out",
            "--branch-profile-dir",
            "/tmp/profiles",
            "--cargo",
            "/usr/bin/cargo",
            "--cpython-wasi-zip",
            "/tmp/cpython.zip",
            "--wasmtime-bin",
            "/tmp/wasmtime",
            "--wasix-dash-wasm",
            "/tmp/dash.wasm",
            "--wasix-bash-webc",
            "/tmp/bash.webc",
            "--coreutils-wasm",
            "/tmp/coreutils.wasm",
            "--quickjs-source-archive",
            "/tmp/qjs.tar.gz",
            "--llvm-ar",
            "/usr/bin/llvm-ar",
            "--llvm-ranlib",
            "/usr/bin/llvm-ranlib",
        ])
        .expect("override flags parse");
        assert_eq!(
            overrides.artifacts_root,
            Some(PathBuf::from("/tmp/artifacts"))
        );
        assert_eq!(overrides.out_dir, Some(PathBuf::from("/tmp/out")));
        assert_eq!(
            overrides.branch_profile_dir,
            Some(PathBuf::from("/tmp/profiles"))
        );
        assert_eq!(overrides.cargo, PathBuf::from("/usr/bin/cargo"));
        assert_eq!(
            overrides.cpython_wasi_zip,
            Some(PathBuf::from("/tmp/cpython.zip"))
        );
        assert_eq!(overrides.wasmtime_bin, Some(PathBuf::from("/tmp/wasmtime")));
        assert_eq!(
            overrides.wasix_dash_wasm,
            Some(PathBuf::from("/tmp/dash.wasm"))
        );
        assert_eq!(
            overrides.wasix_bash_webc,
            Some(PathBuf::from("/tmp/bash.webc"))
        );
        assert_eq!(
            overrides.coreutils_wasm,
            Some(PathBuf::from("/tmp/coreutils.wasm"))
        );
        assert_eq!(
            overrides.quickjs_source_archive,
            Some(PathBuf::from("/tmp/qjs.tar.gz"))
        );
        assert_eq!(overrides.llvm_ar, Some(PathBuf::from("/usr/bin/llvm-ar")));
        assert_eq!(
            overrides.llvm_ranlib,
            Some(PathBuf::from("/usr/bin/llvm-ranlib"))
        );
    }

    #[test]
    fn conflicting_override_flags_are_rejected_by_clap() {
        for pair in [
            ["--wasix-dash-wasm", "a", "--wasix-dash-webc", "b"],
            ["--wasix-bash-wasm", "a", "--wasix-bash-webc", "b"],
            ["--coreutils-wasm", "a", "--coreutils-webc", "b"],
            ["--quickjs-wasm", "a", "--quickjs-source-archive", "b"],
        ] {
            let err = parse_build_args(&pair).expect_err("conflicting pair must fail");
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn pin_table_is_valid_and_matches_repository_sources() {
        validate_pin_table().expect("pin table invariants hold");

        // Intel Macs are retired and explicitly refused.
        assert!(matches!(
            wasmtime_cli_pin("macos", "x86_64"),
            Err(WasiToolsError::UnsupportedWasmtimeHost { os, arch })
                if os == "macos" && arch == "x86_64"
        ));

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("cli crate lives under workspace root");

        for test in WASIX_CONFORMANCE_TESTS {
            let wat = repo_root
                .join("tools/wasi-apps/wasix-tests")
                .join(format!("{}.wat", test.name));
            assert!(
                wat.is_file(),
                "missing WASIX conformance WAT {}",
                wat.display()
            );
        }

        for tool in RUST_WASI_TOOLS {
            let manifest = repo_root
                .join("tools/wasi-apps")
                .join(tool.crate_dir)
                .join("Cargo.toml");
            assert!(
                manifest.is_file(),
                "missing Rust WASI tool manifest {}",
                manifest.display()
            );
        }

        // Cross-check boot-artifacts.toml versions against the pin table.
        let boot_manifest =
            fs::read_to_string(repo_root.join("tools/wasi-apps/boot-artifacts.toml"))
                .expect("read boot-artifacts.toml");
        assert!(boot_manifest.contains(CPYTHON_PIN.version));
        assert!(boot_manifest.contains(QUICKJS_PIN.version));
        for pin in WASMER_WEBC_PINS {
            assert!(
                boot_manifest.contains(pin.package),
                "boot-artifacts.toml missing package {}",
                pin.package
            );
            assert!(
                boot_manifest.contains(pin.version),
                "boot-artifacts.toml missing version {}",
                pin.version
            );
        }
    }

    #[test]
    fn download_policy_builds_retry_and_tls_curl_args() {
        let args = DEFAULT_DOWNLOAD_POLICY
            .curl_args("https://example.invalid/a.zip", Path::new("/tmp/a.zip"));
        assert!(args.contains(&"--fail".to_owned()));
        assert!(args.contains(&"--retry-all-errors".to_owned()));
        assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
        assert!(args.windows(2).any(|w| w == ["--retry", "5"]));
        assert!(args.windows(2).any(|w| w == ["--retry-delay", "2"]));
        assert!(args.windows(2).any(|w| w == ["--connect-timeout", "30"]));
        assert!(args.windows(2).any(|w| w == ["--output", "/tmp/a.zip"]));
        assert_eq!(
            args.last().map(String::as_str),
            Some("https://example.invalid/a.zip")
        );
    }

    #[test]
    fn sha256_and_presence_verification_catch_missing_and_corrupted_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("absent.wasm");
        let missing_err = require_file("dash", &missing).expect_err("missing file fails");
        assert!(matches!(
            missing_err,
            WasiToolsError::InputMissing { ref artifact, ref path }
                if artifact == "dash" && path == &missing
        ));

        let payload = b"helios pinned artifact payload";
        let expected = sha256_hex(payload);
        let file = dir.path().join("present.wasm");
        fs::write(&file, payload).expect("write payload");
        verify_file_sha256(&file, "dash", &expected).expect("matching digest passes");

        let wrong_digest = "0".repeat(64);
        let mismatch =
            verify_file_sha256(&file, "dash", &wrong_digest).expect_err("wrong digest fails");
        assert!(matches!(
            mismatch,
            WasiToolsError::HashMismatch {
                ref artifact,
                expected: ref exp,
                actual: ref act,
                ..
            } if artifact == "dash" && exp == &wrong_digest && act == &expected
        ));
    }

    #[test]
    fn webc_v3_extraction_handles_valid_and_malformed_images() {
        let mut image = Vec::new();
        image.extend_from_slice(WEBC_V3_MAGIC);
        image.extend_from_slice(b"hdr!");
        image.extend_from_slice(&(MINIMAL_SCALAR_WASM.len() as u64).to_le_bytes());
        image.extend_from_slice(MINIMAL_SCALAR_WASM);
        image.extend_from_slice(b"trailing");

        let extracted = extract_webc_v3_wasm(&image, "dash-1.0.19").expect("valid webc extracts");
        assert_eq!(extracted, MINIMAL_SCALAR_WASM);

        let bad_magic = extract_webc_v3_wasm(b"not-webc", "bad").expect_err("bad magic fails");
        assert!(matches!(bad_magic, WasiToolsError::WebcBadMagic { ref label } if label == "bad"));

        let mut no_atom = WEBC_V3_MAGIC.to_vec();
        no_atom.extend_from_slice(b"no wasm here");
        let missing_atom = extract_webc_v3_wasm(&no_atom, "empty").expect_err("missing atom fails");
        assert!(matches!(
            missing_atom,
            WasiToolsError::WebcMissingAtom { .. }
        ));

        let mut truncated = Vec::new();
        truncated.extend_from_slice(WEBC_V3_MAGIC);
        truncated.extend_from_slice(&(9999u64).to_le_bytes());
        truncated.extend_from_slice(MINIMAL_SCALAR_WASM);
        let bad_size = extract_webc_v3_wasm(&truncated, "trunc").expect_err("truncated atom fails");
        assert!(matches!(
            bad_size,
            WasiToolsError::WebcInvalidAtomSize { size: 9999, .. }
        ));
    }

    #[test]
    fn wasm_validation_and_simd_verification_distinguish_scalar_simd_and_corrupt_modules() {
        let scalar_path = Path::new("scalar.wasm");
        validate_wasm_bytes(MINIMAL_SCALAR_WASM, scalar_path, "scalar")
            .expect("scalar wasm validates");
        let no_simd = verify_wasm_uses_simd_bytes(MINIMAL_SCALAR_WASM, scalar_path, "quickjs")
            .expect_err("scalar wasm fails SIMD check");
        assert!(matches!(
            no_simd,
            WasiToolsError::MissingSimd { ref artifact, .. } if artifact == "quickjs"
        ));

        let simd_path = Path::new("simd.wasm");
        validate_wasm_bytes(MINIMAL_SIMD_WASM, simd_path, "quickjs").expect("SIMD wasm validates");
        verify_wasm_uses_simd_bytes(MINIMAL_SIMD_WASM, simd_path, "quickjs")
            .expect("SIMD wasm passes SIMD check");

        let corrupt =
            validate_wasm_bytes(b"\0asm\x01\x00\x00\x00\xff", Path::new("bad.wasm"), "bad")
                .expect_err("corrupt wasm fails validation");
        assert!(matches!(
            corrupt,
            WasiToolsError::InvalidWasm { ref artifact, .. } if artifact == "bad"
        ));
    }

    #[test]
    fn zip_extraction_unpacks_valid_entries_and_rejects_traversal() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Valid archive.
        let good_zip = dir.path().join("good.zip");
        {
            let file = File::create(&good_zip).expect("create good zip");
            let mut writer = zip::ZipWriter::new(file);
            writer
                .start_file("lib/hello.py", zip::write::SimpleFileOptions::default())
                .expect("start entry");
            writer.write_all(b"print(42)\n").expect("write entry");
            writer.finish().expect("finish zip");
        }
        let dest = dir.path().join("out");
        extract_zip(&good_zip, &dest).expect("valid zip extracts");
        assert_eq!(
            fs::read_to_string(dest.join("lib/hello.py")).expect("read extracted"),
            "print(42)\n"
        );

        // Path traversal archive.
        let evil_zip = dir.path().join("evil.zip");
        {
            let file = File::create(&evil_zip).expect("create evil zip");
            let mut writer = zip::ZipWriter::new(file);
            writer
                .start_file("../escape.txt", zip::write::SimpleFileOptions::default())
                .expect("start evil entry");
            writer.write_all(b"nope").expect("write evil entry");
            writer.finish().expect("finish evil zip");
        }
        let evil_dest = dir.path().join("evil-out");
        let err = extract_zip(&evil_zip, &evil_dest).expect_err("traversal must fail");
        assert!(matches!(err, WasiToolsError::ZipPathTraversal { .. }));
    }

    #[test]
    fn llvm_archive_tool_override_rejects_missing_executable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("no-such-llvm-ar");
        let err = resolve_llvm_archive_tools(dir.path(), Some(&missing), None)
            .expect_err("missing override fails fast");
        assert!(matches!(
            err,
            WasiToolsError::ArchiveToolMissing {
                tool: "llvm-ar",
                ..
            }
        ));
    }
}
