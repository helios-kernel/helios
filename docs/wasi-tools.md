# WASI/WASIX Python, Curl, Shells, And QuickJS On Helios

This document captures the exact workflow to stage and run `python`,
`curl`, the shell artifacts, QuickJS, and the shared coreutils binary.
`dash`, `bash`, CPython, QuickJS, coreutils commands, `curl`, and the
Helios WASIX conformance modules are boot filesystem artifacts recorded in
`tools/wasi-apps/boot-artifacts.toml`.

## Build Artifacts

From repository root:

```bash
cargo run -p helios-cli -- wasi-tools build
```

This command (`just wasi-tools-build`):

1. Downloads the official CPython 3.14.4 WASI build
   (`brettcannon/cpython-wasi-build`).
2. Stages its `python.wasm`, a WASI Preview 1 core module the kernel runs
   as it is, with `wasm-tools strip`.
3. Compiles the stdlib to bytecode with the interpreter it just staged
   (`python.wasm -m compileall --invalidation-mode unchecked-hash`,
   run under the wasmtime CLI of the same pinned release), so every
   module carries a `__pycache__` entry that a read-only bootfs can
   load without validating a source mtime.
4. Installs `python3.wasm` and `lib/python3.14/` (the CPython stdlib
   with its bytecode) under `artifacts/python3-root/`.
5. Downloads and extracts the pinned official Wasmer WEBc images for
   `sharrattj/dash` `1.0.19`, `wasmer/bash` `1.0.25`, and
   `wasmer/coreutils` `1.0.19`; validates their raw wasm atoms with
   `wasm-tools`.
6. Builds `quickjs-ng/quickjs` `v0.14.0` from source with Zig's
   `wasm32-wasi` C toolchain, `-O3`, and `-msimd128`; the script fails if
   the resulting `qjs.wasm` has no wasm SIMD instructions.
7. Builds the helios `curl-wasi` program from source with the optimized
   release profile into `artifacts/wasi-tools/`, along with
   `wasi-curl.wasm`, the plain-WASI HTTP/1.1 client the curl workloads'
   Linux + Wasmtime cells run under `wasmtime run -S inherit-network`
   (the Helios `curl.wasm` imports `helios:system/programs`, which
   upstream Wasmtime cannot instantiate).
8. Derives `artifacts/wasix/coreutils/coreutils-wasi.wasm` from the
   coreutils atom with `tools/wasi-apps/stub-wasix-imports.py`, which
   defines the imported shared `env.memory` locally and replaces every
   `wasix_32v1` import with a stub so upstream Wasmtime loads the same
   module; it is what the `stdio-pipe` and `fs-*` workloads' Linux +
   Wasmtime cells run under `wasmtime run --dir`.
9. Builds the Helios WASIX conformance WAT modules for thread/futex and
   stack continuation execution into `artifacts/wasix/`.

Artifacts produced:

- `artifacts/python3-root/python3.wasm` — real CPython 3.14 Preview 1 core module.
- `artifacts/python3-root/lib/python3.14/` — CPython standard library,
  with unchecked-hash bytecode under every `__pycache__/`.
- `artifacts/wasix/dash/dash.wasm` — standard WASIX dash raw module.
- `artifacts/wasix/bash/bash.wasm` — standard Wasmer WASIX Bash raw module.
- `artifacts/wasix/quickjs/qjs.wasm` — QuickJS-NG WASI raw module built
  from source with wasm SIMD enabled.
- `artifacts/wasix/coreutils/coreutils.wasm` — standard Wasmer
  coreutils WASIX raw module. `boot-artifacts.toml` exposes the same
  module as `/bin/cat`, `/bin/env`, `/bin/head`, `/bin/ls`,
  `/bin/mkdir`, and `/bin/pwd`.
- `artifacts/wasix/coreutils/coreutils-wasi.wasm` — the same module with
  its shared `env.memory` defined and its `wasix_32v1` imports stubbed,
  so upstream Wasmtime instantiates it for the Linux + Wasmtime side of
  the fs and ipc workloads.
- `artifacts/wasix/thread-futex/thread-futex.wasm` — Helios WASIX
  conformance module covering `thread_spawn_v2`, `thread_join`,
  `futex_wait`, `futex_wake`, and `thread_exit`.
- `artifacts/wasix/continuation/continuation.wasm` — Helios WASIX
  conformance module covering `stack_checkpoint`, `stack_restore`, and
  the asyncify unwind/rewind exports expected by the adapter.
- `artifacts/wasix/atomic-wait-timeout/atomic-wait-timeout.wasm` — Helios
  conformance module covering a timed `memory.atomic.wait32` with no
  notifier: it must return 2 (timed out) once its timeout has elapsed on
  the monotonic clock.
- `artifacts/wasix/atomic-wait-kill/atomic-wait-kill.wasm` — Helios
  conformance module covering a thread parked forever in
  `memory.atomic.wait32`: signalling it must cancel the wait and unwind the
  thread, so joining it returns.
- `artifacts/wasix/orphan-threads/orphan-threads.wasm` — Helios
  conformance module covering a process whose main returns while one
  thread is parked forever in `memory.atomic.wait32` and another spins:
  the process must end with main's status and its output must close.
- `artifacts/wasix/thread-proc-exit/thread-proc-exit.wasm` — Helios
  conformance module covering `proc_exit` on a spawned thread while main
  is parked forever in `memory.atomic.wait32`: the whole process must end
  with the thread's status (7) and its output must close.
- `artifacts/wasix/thread-exec/thread-exec.wasm` — Helios conformance
  module covering `proc_exec` on a spawned thread while main is parked
  forever in `memory.atomic.wait32`: every thread of the process must
  end and the replacement (`/bin/dash -c 'echo thread-exec:replaced'`)
  must run in the process, print its line and exit 0.
- `artifacts/wasix/thread-trap/thread-trap.wasm` — Helios conformance
  module covering a trap on a spawned thread while main is parked forever
  in `memory.atomic.wait32`: the whole process must end with the status a
  trap on main reports, which the same module run with an argument
  (main traps on its own) provides.
- `artifacts/wasi-tools/curl.wasm`
- `artifacts/wasi-tools/curl-stripped.wasm`
- `artifacts/wasi-tools/wasi-curl.wasm` — plain-WASI HTTP/1.1 client,
  Linux + Wasmtime side of `curl-local-http` and `curl-http-throughput`.

The CPython download requires network. To re-stage in an offline
environment, place a pre-downloaded
`python-${VERSION}-wasi_sdk-24.zip` somewhere and pass its path via
`cargo run -p helios-cli -- wasi-tools build --cpython-wasi-zip /path/to/zip`.
The bytecode step downloads the pinned wasmtime CLI the same way; pass a local
binary via `--wasmtime-bin /path/to/wasmtime` to skip that download.

The shell and coreutils artifacts must be official Wasmer package payloads.
QuickJS is built locally from the matching QuickJS-NG source archive so the
Helios wasm artifact uses SIMD instead of forcing Linux down to scalar code.
Because the artifact contains wasm SIMD instructions, `boot-artifacts.toml`
marks it with `requires_wasm_simd = true`; kernel prebuilds exclude QuickJS on
targets without wasm SIMD support (riscv64gc has no V extension), and
selecting it explicitly there fails fast with a target-mismatch error.
The Fedora/QEMU native QuickJS benchmark inspects
`artifacts/wasix/quickjs/qjs.wasm` before provisioning: if that wasm does not
contain SIMD instructions, the benchmark fails and asks for a rebuilt QuickJS
artifact. When QuickJS is present, native QuickJS is built from the same
QuickJS-NG source with native SIMD enabled.
In an offline environment, pass the raw modules:

```bash
cargo run -p helios-cli -- wasi-tools build \
  --wasix-dash-wasm /path/to/official/dash.wasm \
  --wasix-bash-wasm /path/to/official/bash.wasm \
  --quickjs-wasm /path/to/official/qjs.wasm \
  --coreutils-wasm /path/to/official/coreutils.wasm
```

`--quickjs-wasm` must already contain wasm SIMD instructions. To avoid a network
fetch while still building QuickJS locally, pass the source archive:

```bash
cargo run -p helios-cli -- wasi-tools build \
  --quickjs-source-archive /path/to/quickjs-ng-0.14.0.tar.gz
```

For the Wasmer-provided shell/coreutils artifacts, a pinned WEBc image can
also be supplied:

```bash
cargo run -p helios-cli -- wasi-tools build \
  --wasix-dash-webc /path/to/dash.webc \
  --wasix-bash-webc /path/to/bash.webc \
  --coreutils-webc /path/to/coreutils.webc
```

`helios-cli kernel-prebuild` compiles declared boot artifacts into signed
`cwasm` payloads before adding them to bootfs. A missing artifact is a hard
error; there is no repo-local fallback.

Workspace-relative paths in that manifest — program manifests, the bootfs
root, boot artifact sources — resolve against the checkout the CLI is *run*
in: the nearest directory at or above the current one whose `Cargo.toml`
declares `[workspace]`. Running outside a checkout is a hard error naming the
directory that was searched; pass `--workspace-root <path>` or set
`HELIOS_WORKSPACE_ROOT` to name the checkout explicitly. `helios`
resolves its own repository paths the same way, so a binary built in one
worktree and reused from another operates on the tree it is run in.

## Run In Helios (AArch64 HVF VM)

The fastest local VM path on Apple Silicon is AArch64 with HVF. Inspector
injects a host entropy seed through QEMU `fw_cfg`; the AArch64 backend
turns that platform seed into the kernel entropy source before WASI
`random_get` is exposed to CPython.

```bash
cargo run -p helios-inspector -- vm --arch aarch64 --cpu max --smp 1 \
  --boot-program dash --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
  --boot-program python3 --no-compiler-plugin \
  shell -c '/bin/python3 -c "print(40+2)"'
```

Expected output includes:

```text
42
```

The same AArch64/HVF path is the preferred smoke test for the bootfs
`curl` artifact and kernel socket stack:

```bash
cargo run -p helios-inspector -- vm --arch aarch64 --release \
  --boot-program dash --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
  --boot-program curl --boot-program http-client \
  --no-compiler-plugin \
  shell -c '/bin/curl http://neverssl.com/'
```

Expected output contains:

- `NeverSSL`

The same path runs the standard Bash artifact:

```bash
cargo run -p helios-inspector -- vm --arch aarch64 --release \
  --boot-program dash --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
  --boot-program bash --no-compiler-plugin \
  shell -c '/bin/bash -c "echo bash:$((20+22))"'
```

Expected output includes:

```text
bash:42
```

QuickJS can execute JavaScript from the boot filesystem:

```bash
cargo run -p helios-inspector -- vm --arch aarch64 --release \
  --boot-program dash --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
  --boot-program quickjs --no-compiler-plugin \
  shell -c '/bin/qjs -e "console.log(40+2)"'
```

Expected output includes:

```text
42
```

The kernel seeds its wall clock from the platform real-time clock — a
PL031 on AArch64, the goldfish RTC on RISC-V, the CMOS bank on x86 —
before any program runs, so a guest sees the calendar rather than its
own uptime. The `date` boot program prints what
`wasi:clocks/wall-clock` answers:

```bash
cargo run -p helios-inspector -- vm --arch aarch64 --smp 1 \
  --boot-program dash --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
  --boot-program date --no-compiler-plugin \
  shell -c '/bin/date'
```

Expected output is the host's own epoch, within the length of the boot:

```text
unix_seconds=1788381063
```

The kernel logs `wall clock seeded source=<device> unix_seconds=<n>` as
it reads the device; that line reaches the serial on backends that
mirror kernel logs there (AArch64) and stays in the trace history on the
others. `helios:system/inspect` carries the same wall clock under
`/kernel/clock/wall-clock-nanos`.

The staged coreutils module provides ordinary shell helpers used by the
WASIX shell smoke tests:

```bash
cargo run -p helios-inspector -- vm --arch aarch64 --release \
  --boot-program dash --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
  --boot-program bash --boot-program mkdir --boot-program cat \
  --no-compiler-plugin \
  shell -c '/bin/bash -c "cd /; /bin/mkdir d; echo ok > /d/f; /bin/cat /d/f"'
```

Expected output includes:

```text
ok
```

The complete local smoke gate for the staged real artifacts is:

```bash
cargo run -p helios-cli -- wasi-tools smoke
```

It runs the AArch64/HVF VM path (`just wasi-tools-smoke`) for standard dash,
the wall clock the kernel seeded from the platform RTC, Bash plus coreutils
pipeline/redirection/script/cwd/env/exit-status behavior, QuickJS,
CPython stdlib imports, the refusal of a guest-written cwasm whose
signature does not verify (an unchanged copy of a bootfs cwasm still
verifies and runs; only boot-payload bytes skip the check), and an ICMP
echo against the slirp gateway. The `smoke-x86-64` CI lane runs the same
cwasm refusal step under KVM. Pass `--release` when the smoke should rebuild
and boot release artifacts, `--curl` to include the networked curl smoke (run
twice, once by bootfs path and once by bare name, so both `argv[0]` shapes
stay covered) and a ping resolved through DNS, and `--arch` / `--cpu` /
`--smp` to override the guest configuration.

The compiler-plugin performance gate for the staged curl artifact is:

```bash
cargo run -p helios-cli -- bench aot
```

It runs the release AArch64/HVF `aot-bench` workload (`just bench-aot`) for
`artifacts/wasi-tools/curl.wasm`, writes the full log under
`target/perf-baselines/`, and prints the median `elapsed_ms` across
iterations 2..N. Pass `--compiler-timing` (or set
`HELIOS_AOT_BENCH_COMPILER_TIMING=1`) to include the compiler pass breakdown
when diagnosing a regression.

The real-software workload performance gate is:

```bash
cargo run -p helios-cli -- bench workload
```

It boots one release AArch64/HVF VM (`just bench-workload`) and measures
repeated guest executions for process startup, stdio pipe throughput,
filesystem-heavy shell work, CPython, QuickJS, and local TCP throughput.
Logs are written under `target/perf-baselines/`. Pass `--workload <name>`
(or set `HELIOS_WORKLOAD_BENCH_WORKLOADS` to a comma-separated workload list)
when narrowing a run.

The Helios/Linux gap report has three timing lines: Helios, native Fedora
under QEMU, and Wasmtime running the same wasm artifact inside that Fedora
guest. Wasmtime-on-Linux is the floor: every workload with a
`counterparts.linux_wasmtime` entry in `tools/wasi-apps/workloads.json` must be
beaten by Helios before the result is acceptable.

```bash
tools/wasi-apps/linux-gap-bench.sh --workload quickjs-loop
```

Both Linux lanes run in one Fedora Cloud guest whose architecture matches the
host: aarch64 on an Apple Silicon or arm64 Linux machine, x86_64 on an x86
machine. A guest of the other architecture only runs under cross-architecture
TCG, where the cloud image's own systemd device and service timeouts expire
before it finishes booting, so the tool refuses that combination and asks for
the two lanes to be split with `--skip-helios` / `--skip-linux` — which is
also how CI compares a Helios lane and a Linux lane running on identical
hardware. `--linux-guest-arch` forces the guest architecture when a host
really can emulate the other one. The accelerator follows the host as well:
HVF on macOS, KVM where `/dev/kvm` is available, otherwise TCG, and a TCG
guest additionally receives generous systemd unit, device, and udev event
timeouts through cloud-init because every guest instruction is translated.

Guest RAM is populated before the guest starts
(`memory-backend-ram,prealloc=on`). QEMU otherwise backs guest memory
lazily, so the first store to every guest page takes a host page fault, and
on a busy runner that fault can run direct compaction or wait for the
hypervisor for tens of seconds. The Fedora kernel zeroes each page it
allocates, so those host stalls showed up as `clear_page` soft lockups
during the SELinux policy load, the BPF verifier, and the systemd
generators; one landing inside systemd's 45 s generator alarm (Fedora
builds systemd with `default-timeout-sec=45`) ends in "Failed to fork off
sandboxing environment for executing generators: Protocol error" and a
frozen PID 1. Preallocation moves that cost ahead of the first guest
instruction, where it counts against the harness's SSH budget instead of
the guest's own timers, and keeps first-touch faults out of the measured
workloads.

Each first-boot attempt writes its own `serial.boot-attempt-N.log` and a
`host-memory.boot-attempt-N.json` with the host's compaction, THP, and swap
counters sampled before and after the attempt. A boot whose console reports
`Freezing execution.` or a kernel panic is stopped immediately rather than
waiting out the SSH budget; the overlay disk is recreated and the first boot
is retried up to three times before the run fails.

Host-side assets are pinned: the per-architecture Fedora Cloud image is
verified against the SHA256 published in the compose's signed `CHECKSUM` file
on every run, and the Wasmtime Linux release matching the guest architecture
is downloaded and unpacked beside it. Both are cached in the VM asset
directory, and the guest itself still needs no internet access for the
measured run. `--fedora-image-url` requires a matching
`--fedora-image-sha256`; `--wasmtime-linux-bin` and `--wasmtime-linux-archive`
override the staged Wasmtime with a local executable or tar archive for the
guest architecture. Workloads whose `counterparts.linux_wasmtime` is `null` are
reported as uncovered by the floor rather than silently approximated through a different
program or ABI. `wasi-tcp-throughput` is the standard WASI sockets network
floor workload: Helios, Fedora native, and Wasmtime-on-Linux all receive the
same deterministic 64 MiB local TCP stream, and Helios and Wasmtime execute
the same wasm component.

To collect Wasmtime's native Linux profiling artifacts for the same wasm
workloads, pass `--wasmtime-profile-workload <name>` to
`tools/wasi-apps/linux-gap-bench.sh`. The default mode is `jitdump`, which
runs Wasmtime under Linux `perf`, injects Wasmtime's JIT code-load records
with `perf inject --jit`, and writes `perf.data`, `perf.jit.data`, folded
stacks, and an SVG flamegraph. Use `--wasmtime-profile-mode perfmap` for the
lighter perf-map symbol path or `--wasmtime-profile-mode guest` for
Wasmtime's cross-platform Firefox-profiler JSON.

## Run In Helios (RISC-V VM)

Use inspector `vm` mode when checking RISC-V-specific behavior. Use
`--release` when the VM command should rebuild the guest kernel and the
`helios-bootfs` payload's user-space programs (`init`, `inspector-host`,
`inspector-tls`, `inspector-worker`) in release mode before boot. CPython
needs substantial guest memory; pass `--memory 2G`.

```bash
cargo run -p helios-inspector -- vm --arch riscv64 --memory 2G \
  --boot-program dash --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
  --boot-program python3 --no-compiler-plugin \
  shell -c '/bin/python3 -c "print(40+2)"'
```

Expected output includes:

```text
42
```

```bash
cargo run -p helios-inspector -- vm --arch riscv64 --memory 2G \
  --boot-program dash --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
  --boot-program curl --boot-program http-client \
  --no-compiler-plugin \
  shell -c '/bin/curl http://neverssl.com/'
```

Expected output contains:

- `NeverSSL`

## Implementation Notes

- `artifacts/python3-root/python3.wasm` is the real CPython interpreter
  as a WASI preview1 core module. In bootfs
  the stdlib is mounted under `usr/local/lib/python3.14/`, matching the
  upstream CPython build prefix. The tree is read-only in the guest, so
  the bytecode `helios-cli wasi-tools build` compiles is the only bytecode CPython will
  ever have there: without it every run recompiles its import closure
  from source (#374).
- `tools/wasi-apps/curl` uses `helios_api::http` (the re-exported `zenwave`
  HTTP client backed by `WasiBackend` over `wasi:http/client`) instead of
  host libc sockets, so it runs correctly inside helios. The kernel forwards
  each request to the `http-client` kernel plugin (`programs/http-client`),
  which hosts zenwave's native backend over `helios_api::http_kit`
  (`wasi:sockets` and the monotonic clock); the plugin must be provisioned
  (`--boot-program http-client`) or `wasi:http/client` reports
  `configuration-error`. `https://` runs rustls against the Mozilla roots
  compiled in (`webpki-roots`) plus the optional PEM bundle at
  `/etc/ssl/certs/ca-certificates.crt`, checking validity against
  `wasi:clocks/wall-clock`; an untrusted, expired or mismatched certificate
  surfaces as a TLS certificate error. CI supplies its own CA through bootfs
  and serves valid, expired, wrong-host and self-signed certificates on the
  runner with `tools/wasi-apps/tls-smoke.py`.
- `helios-cli wasi-tools build` extracts the single raw wasm atom from the
  pinned Wasmer WEBc v3 images and validates both WEBc and raw wasm SHA-256
  digests before staging.
- `wasmer/coreutils` is a multi-call WASIX module. Helios records each
  exposed command as its own bootfs path while preserving one source
  artifact and one provenance record.
- `tools/wasi-apps/wasix-tests/*.wat` are intentionally small Helios-owned
  conformance modules. They do not replace the real dash/bash/QuickJS/CPython
  smoke tests; they pin adapter execution behavior for WASIX threads,
  futexes, timed and cancelled atomic waits, a process outliving none of
  its threads, and stack continuations.

## Artifact invariants

- Keep `helios-cli wasi-tools build` output paths (`artifacts/python3-root/…`,
  `artifacts/wasix/…`, `artifacts/wasi-tools/…`) in sync with
  `tools/wasi-apps/boot-artifacts.toml` and `README.md`.
- Boot shells, coreutils, QuickJS, and CPython are real upstream WASI/WASIX
  artifacts declared in `tools/wasi-apps/boot-artifacts.toml`, never repo-local
  stubs.