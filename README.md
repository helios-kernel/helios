<p align="center"><img src="docs/logo.svg" alt="Helios" width="160"></p>

# Helios

An experimental Rust operating system kernel that runs user programs as
WebAssembly components.

Helios boots on bare metal (or hosted on a desktop OS), exposes system
capabilities through WIT interfaces, and executes user-space code inside
Wasmtime. WASI Preview 3 components are the primary ABI, alongside WASIX POSIX
compatibility (`unix/`) and an optional native Linux ELF compatibility layer
(`linux/`, behind `--features linux` on x86-64 and aarch64). The core kernel
is `#![no_std]` and architecture-neutral; hardware support lives in thin
backend crates.

## Highlights

- **WIT-first capability ABI.** System services (`helios:system/programs`,
  `net`, `inspect`, `tracing`, `sync`, `serial`, `instances`, `display`,
  `input`, `audio`, `gpu`, `device`, `vsock`) are defined in WIT and backed by
  typed Rust traits in the kernel. Every Phase 3 WASI interface is implemented
  (`wasi:cli`, `clocks`, `filesystem`, `random`, `sockets` in the kernel;
  `wasi:http` via the `http-client` kernel plugin), alongside WASIX (`unix/`)
  for POSIX tools such as `dash`, `curl`, and CPython.
- **Architecture-neutral `#![no_std]` kernel.** `helios-kernel` is generic over
  hardware traits in `helios-hal` (`Cpu`, `AddressSpace`, `FileSystem`,
  `NetDriver`, `MemoryBalloon`, …). No `#[cfg(target_arch)]` branches leak into
  core logic.
- **Trusted AOT loading and signed boot payloads.** Offline builds AOT-compile
  boot programs and kernel plugins into a single Ed25519-signed `helios-bootfs`
  payload (`docs/boot.md`). Outside `bootfs`, `cwasm` artifacts carry a Helios
  signature trailer verified against the kernel's compiler signing key.
- **Async-first multicore runtime.** A lock-free work-stealing cooperative
  executor drives kernel tasks and Wasm fibers across processors, backed by
  per-NUMA-node physical memory pools, demand-zero anonymous Wasm linear memory,
  three-tier swap (zero dedup, LZ4 compressed RAM slabs, `virtio-blk` spill),
  `virtio-balloon` free-page reporting, and VM snapshot / hibernate-resume.
- **User-mode kernel plugins and device grants.** Non-core services run as
  ordinary sandboxed Wasm components whose lifecycle the kernel manages: the
  AOT `compiler-plugin`, `http-client`, GUI `compositor`, and PCI device driver
  plugins (`hda-driver`) bound through capability-gated `device-grants`.
- **Capability-based authority.** `KernelResource<T, Rights>` and
  `ProcessAuthority` enforce least-privilege access across processes, devices,
  network interfaces, and inspector sessions; derived handles can only narrow
  rights, never widen them.
- **Four backends.**
  - `helios-x86` — x86-64 (`x86_64-unknown-none`), Limine UEFI boot, x2APIC +
    TSC timers, ACPI, TPM 2.0, `virtio-pci` (net, blk, rng, 9p, balloon, gpu,
    input, snd, vsock, console, iommu), PCI device grants, VT-x (`x86-vmm`).
  - `helios-aarch64` — ARM64 (`aarch64-unknown-none`), Limine UEFI boot, GIC,
    PL011 UART, Devicetree and ACPI, `virtio-mmio` and `virtio-pci` (`--iommu`),
    HVF-friendly on Apple Silicon.
  - `helios-riscv` — RISC-V 64 (`riscv64gc-unknown-none-elf`), Limine UEFI
    boot, PLIC, NS16550A UART, `virtio-mmio` and `virtio-pci` (`--iommu`).
  - `helios-hosted` — runs the kernel directly on a host OS for fast unit and
    integration testing.
- **Privilege-separated inspector.** The host `helios` CLI connects over
  `helios://` (TLS 1.3 + Ed25519), `vsock://`, or `serial://` to a
  three-component guest control plane (`inspector-host`, zero-authority
  `inspector-tls`, and per-session attenuated `inspector-worker`) over the same
  WIT surface guest programs use.

## Workspace layout

### Core, HAL & ABIs

| Crate | Role |
| --- | --- |
| `hal/` | Architecture-neutral hardware traits (`Cpu`, `AddressSpace`, `FileSystem`, `NetDriver`, `DeviceGrant`, …) |
| `kernel/` | Core runtime: executor, scheduler, memory/swap/balloon, component host, capabilities, VFS, tracing |
| `sync/` | Kernel-safe synchronization primitives (`IrqSafeMutex`, wait queues, atomics) |
| `artifact/` | Signed `helios-bootfs` format and `cwasm` signature trailer verification |
| `unix/` | WASIX / POSIX compatibility layer (process table, pipes, signals, sockets, tty) |
| `linux/` | Optional native Linux ELF ABI (`--features linux`, x86-64 & aarch64) |
| `wit/` | Helios WIT worlds and WASI dependency snapshots |
| `wit-rpc/`, `wit-rpc-macro/` | Typed RPC framing and code generation shared by kernel, plugins, and inspector |

### Hardware backends, buses & storage

| Crate | Role |
| --- | --- |
| `x86/`, `aarch64/`, `riscv/`, `hosted/` | Architecture and hosted kernel backends |
| `x86-vmm/`, `vmm/` | VT-x hypervisor backend and guest VMM support |
| `virtio/` | Shared virtio 1.2 split/packed queue engine and device drivers (net, blk, rng, 9p, balloon, gpu, input, snd, vsock, console, iommu) |
| `acpi/`, `firmware/`, `tpm/`, `i6300esb/` | ACPI tables, UEFI/SMBIOS firmware handoff, TPM 2.0, i6300esb watchdog |
| `netstack/` | In-kernel TCP/UDP/ICMP/DHCP/TLS-ready network stack with BBRv3 congestion control |
| `btrfs/` | Btrfs filesystem implementation |
| `venus/`, `venus-gen/`, `webgpu/` | Virtio-GPU Venus (Vulkan) protocol bindings and WebGPU host integration |

### Userland, plugins & guest runtime

| Crate | Role |
| --- | --- |
| `api/`, `api-macro/` | Async userland SDK and `#[helios_api::main]` proc macro |
| `compiler-plugin/`, `compiler-support/`, `compiler-abi/` | In-kernel Wasmtime AOT compiler plugin and shared compilation settings |
| `component-manager/` | Service supervision, capability routing, and hardware `device_match` activation |
| `oci/` | OCI image pull, layer unpacking, and container lifecycle management |
| `programs/init/` | Embedded init component and root supervisor |
| `programs/inspector-host/`, `inspector-tls/`, `inspector-worker/` | Privilege-separated guest inspector control plane |
| `programs/http-client/` | `wasi:http` kernel plugin |
| `programs/compositor/`, `console-session/` | Display compositor and graphical console session |
| `programs/hda-driver/` | User-mode Intel HD Audio PCI driver plugin over `helios:system/device` |
| `programs/vmm/`, `programs/webgpu/` | User-mode VMM and WebGPU guest programs |

### Host tooling & build pipeline

| Crate | Role |
| --- | --- |
| `inspector/`, `inspector-shell/`, `inspector-protocol/` | Host `helios` CLI, interactive Nushell/REPL integration, and auth/TLS wire protocol |
| `cli/` | `helios-cli` offline AOT compiler, `helios-bootfs` signer, Limine UEFI image builder, CI artifact fetcher |
| `nu-shell/` | Embedded Nushell guest shell (`/bin/nu`) |
| `ops/`, `profdata/`, `workspace-root/` | Operational helpers, PGO profile tooling, and workspace path discovery |
| `tools/` | Benchmark harness (`tools/bench`), WASI app staging (`tools/wasi-apps`), branch-hint PGO (`tools/branch-hints`), debug log readers |

## Building

Helios uses Rust edition 2024 and the nightly toolchain pinned in
`rust-toolchain.toml`. From the workspace root:

```bash
# Hosted backend and host crates (fastest iteration)
just check-host

# Bare-metal kernel backends
just check-target x86_64-unknown-none helios-x86
just check-target aarch64-unknown-none helios-aarch64
just check-target riscv64gc-unknown-none-elf helios-riscv

# Full local verification sweep
just check-all
```

Helios depends on the `helios-kernel/wasmtime` fork through Cargo git
dependencies in `Cargo.toml` (branch `helios/sync-main-52-2026-11`, pinned in
`Cargo.lock`), so no sibling checkout is required. See
[docs/wasmtime.md](docs/wasmtime.md) for local fork development with `[patch]`.

`helios-cli kernel-prebuild` AOT-compiles the selected boot programs and kernel
plugins into a signed `helios-bootfs` payload, which `helios-cli limine-uefi-image`
packages alongside the kernel ELF into a bootable UEFI image (or passes
directly via `--bootfs` under `helios-hosted`).

## Running

The `inspector` crate builds the `helios` binary (`cargo run -p helios-inspector --`
or `helios` once installed). It boots a guest under QEMU and attaches to the
guest inspector stack:

```bash
# Boot the latest green CI-built image directly with zero local kernel build
cargo run -p helios-inspector -- vm --arch x86-64 --prebuilt shell -c 'echo ok'

# Build and boot locally (x86-64, aarch64 with HVF on Apple Silicon, or riscv64)
cargo run -p helios-inspector -- vm --arch x86-64
cargo run -p helios-inspector -- vm --arch aarch64
cargo run -p helios-inspector -- vm --arch riscv64

# Boot with virtio-gpu display, input, and audio
cargo run -p helios-inspector -- vm --arch x86-64 --gui
```

Common subcommands:

- `vm` — build (or fetch `--prebuilt`), boot a QEMU guest, and drop into an
  interactive session or run a single subcommand (`shell`, `exec`, `nu`, `stats`,
  `snapshot`, `workload-bench`, …).
- `nu` (alias `repl`) — interactive Nushell control session with live `fleet`
  inspection commands.
- `shell` / `exec` / `spawn` / `ps` / `kill` — run commands in `/bin/nu` (or
  `--shell /bin/dash`) and manage guest instances.
- `stats` / `inspect` / `tracing` / `trace` / `profile` — live TUI telemetry,
  `/kernel/*` tree queries, filtered trace streaming, and guest profiling.
- `oci` / `container` / `component` / `bundle` / `image` — pull OCI images,
  manage containers and Wasm components, and build bootable disk images.
- `login` / `whoami` / `account` / `target` — manage remote `helios://`
  targets and Ed25519 credentials.

## Documentation

| Document | Topic |
| --- | --- |
| [docs/boot.md](docs/boot.md) | `helios-bootfs` signing, Limine UEFI handoff, splash/panic framebuffer, and `--prebuilt` CI artifacts |
| [docs/memory.md](docs/memory.md) | Two-domain memory policy, NUMA pools, demand-zero Wasm memory, three-tier swap, and `virtio-balloon` |
| [docs/virtio.md](docs/virtio.md) | Split/packed virtqueues, virtio device inventory, `virtio-iommu`, and hibernate/resume |
| [docs/virtio-evaluations.md](docs/virtio-evaluations.md) | Evaluation records for unclaimed virtio devices (`rtc`, `mem`, `fs`, `pmem`) |
| [docs/device-grants.md](docs/device-grants.md) | Capability-gated user-mode PCI/DT device drivers (`helios:system/device`, `hda-driver`) |
| [docs/networking.md](docs/networking.md) | In-kernel `netstack`, BBRv3, `virtio-net` queues/offloads, and QEMU tap setup |
| [docs/desktop.md](docs/desktop.md) | Display, input, audio devices, host GUI backends, and headless screenshot/input capture |
| [docs/display.md](docs/display.md) | `helios:system/display` protocol and framebuffer ownership |
| [docs/debug-serial.md](docs/debug-serial.md) | Platform UART vs `virtio-console` runtime debug output, raw captures, and symbol maps |
| [docs/inspector-vsock.md](docs/inspector-vsock.md) | Running inspector RPC over `vhost-vsock` instead of the serial line |
| [docs/wasi-tools.md](docs/wasi-tools.md) | Staging and running WASIX `/bin/dash`, CPython, curl, and upstream WASI workloads |
| [docs/benchmarks.md](docs/benchmarks.md) | Benchmark methodology, pins, statistical gates, and full comparison tables |
| [docs/pgo.md](docs/pgo.md) | Kernel LLVM PGO (`profile-generate`/`profile-use`) and Wasmtime branch-hint PGO |
| [docs/wasmtime.md](docs/wasmtime.md) | Vendored Wasmtime fork revision, patch inventory, Cranelift invariants, and memory profile |

## Performance

Helios is measured against Linux + Wasmtime and native Linux on the same
machine, accelerator, and virtio devices, with the same wasm precompiled by the
same Wasmtime revision. Methodology, pins, and full tables live in
[docs/benchmarks.md](docs/benchmarks.md).

<!-- helios-bench:begin run=48218983615 -->
Numbers below are from CI run [48218983615](https://github.com/helios-kernel/helios/actions/runs/48218983615) on GitHub's shared runners in advisory mode: they show the shape of the comparison, not a publishable result, until the dedicated runners described in [docs/benchmarks.md](docs/benchmarks.md) exist.
Each cell is the median warm wall time in milliseconds with its 95% bootstrap interval; the "vs" columns divide the other side's median by Helios's, so above 1x Helios is faster. Same QEMU, accelerator, vCPUs, memory and virtio devices on every side; Linux + Wasmtime runs the same wasm precompiled by the same Wasmtime revision Helios vendors. Methodology, pins and the full tables: [docs/benchmarks.md](docs/benchmarks.md).

**x86-64-kvm** — AMD EPYC 7763 64-Core Processor, kvm, noise floor +14.6%
| Workload | Helios | Linux + Wasmtime | Native Linux | vs Wasmtime | vs native |
| --- | ---: | ---: | ---: | ---: | ---: |
| `quickjs-loop` (headline) | 18.9 [18.7, 19.1] | 24.9 [24.5, 25.1] | 30.4 [30.3, 30.6] | 1.32x | 1.61x |
| `cpython-json` (headline) | 76.6 [76.2, 78.5] | 90.9 [90.3, 91.4] | 39.9 [39.4, 40.4] | 1.19x | 0.52x |
| `instance-startup-100` (headline) | 9.12 [8.90, 9.31] | 289 [286, 290] | 26.6 [25.7, 26.9] | 31.65x | 2.92x |
| `spawn-wait` (headline) | 14.5 [14.2, 14.7] | 1,123 [1,119, 1,136] | 45.1 [44.0, 46.1] | 77.40x | 3.11x |
| `hostcall-loop` (headline) | 34.8 [34.6, 35.4] | 476 [473, 477] | 67.6 [67.5, 67.8] | 13.65x | 1.94x |
| `pipe-pingpong` (headline) | 124 [123, 125] | 1,001 [974, 1,059] | 484 [482, 486] | 8.09x | 3.91x |
| `sched-tasks` (headline) | 45.7 [45.3, 46.7] | uncompared | 126 [124, 127] | n/a | 2.74x |
| `fs-smallfiles` (headline) | 51.8 [50.2, 53.0] | 451 [450, 453] | 84.0 [83.6, 84.4] | 8.71x | 1.62x |
| `tcp-throughput` (headline) | 24.3 [22.3, 25.2] | 221 [215, 225] | 243 [237, 250] | 9.09x | 10.02x |
| `tcp-latency` (headline) | 355 [343, 366] | 1,091 [1,043, 1,134] | 780 [752, 822] | 3.07x | 2.20x |
| `swap-cycle` (headline) **parity bug** | 543 [522, 556] | 199 [190, 204] | 183 [175, 192] | 0.37x | 0.34x |
- `sched-tasks` is not compared on Linux + Wasmtime: Wasmtime's CLI has no cooperative scheduler for a guest's tasks to run against; the native Linux thread row is the only reference.
<!-- helios-bench:end -->

## Kernel plugins

A *kernel plugin* in Helios is an ordinary user-mode Wasm component isolated by
the normal Wasmtime sandbox, whose provisioning, authority grants, and restart
lifecycle are managed by the kernel:

- `compiler-plugin` — compiles raw Wasm modules into signed `cwasm` artifacts.
- `http-client` — implements outbound `wasi:http` on top of `wasi:sockets`.
- `compositor` — drives the display and routes input events for GUI sessions.
- `hda-driver` — user-mode Intel HD Audio PCI driver backed by `device-grants`.

## Status

Helios is an experimental personal project. Interfaces, WIT worlds, and the
Wasmtime pin move frequently; there is no API stability promise.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
