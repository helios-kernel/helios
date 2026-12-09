# Wasmtime dependency

Helios depends on its Wasmtime fork (`https://github.com/helios-kernel/wasmtime`)
through workspace git dependencies in the root `Cargo.toml` (`wasmtime`,
`cranelift-codegen`, and `cranelift-reader`), pinned by branch. No sibling
checkout is required to build Helios.

## Required revision

The workspace tracks branch `helios/sync-main-52-2026-11`, locked in
`Cargo.lock` to:

```text
effe8f3fdd127abaceb968941c188cf8ecf23770
```

Based on upstream `bytecodealliance/wasmtime` `main` commit
`b738a89287bb78e51c06ac9624014bbda3c1429f` (Wasmtime 52.0.0-dev). Helios pins
`nightly-2026-11-03` in `rust-toolchain.toml` (Rust 1.101) with all host,
bare-metal, and WASI targets installed.

For local fork development against a sibling checkout, add a temporary patch in
an untracked `.cargo/config.toml` (or `--config` flag) rather than editing
`Cargo.toml`:

```toml
[patch."https://github.com/helios-kernel/wasmtime"]
wasmtime = { path = "../wasmtime/crates/wasmtime" }
cranelift-codegen = { path = "../wasmtime/cranelift/codegen" }
cranelift-reader = { path = "../wasmtime/cranelift/reader" }
```

When moving the fork revision, update `Cargo.toml` (if the branch name
changes), `Cargo.lock`, and this document in the same pull request, then run
the full check matrix and recapture the canonical release AOT baseline
(`AGENTS.md` §3.6).

## Active fork patch series

`helios/sync-main-52-2026-11` carries the Helios patches on top of upstream
`main`, grouped by subsystem:

### Preemption, interrupts, and stack reserves

- **Resumable stack-limit interruption (`Config::stack_limit_interruption`).**
  Cranelift checks the stack pointer against the active stack limit at loop
  headers, bulk-memory libcalls, and entries of functions that can call Wasm
  (leaving call-free leaf functions unaffected), calling a `preserve_all`
  `stack_limit_interrupt` builtin instead of trapping. `Store::interrupt_handle`
  raises the limit sentinel lock-free and allocation-free from interrupt
  context, and `Store::interrupt_callback` returns `Continue`, `Yield`, or an
  error. Bulk-memory libcalls re-derive linear memory base pointers after
  resuming from preemption.
- **Per-processor stack-limit location (`Config::stack_limit_location`).**
  Cranelift adds `load_processor_local.i64 +offset` (`fs` on x86-64,
  `tpidr_el1` on AArch64, `tp` on RISC-V 64) so each check lowers to a single
  compare against the executing processor's anchor block
  (`helios_hal::cpu::GUEST_STACK_LIMIT_OFFSET`, exported via
  `wasmtime_processor_stack_limit` under `custom-processor-stack-limit`). On
  `riscv64`, `preserve_all` frames save vector registers only when the V
  extension is enabled.
- **Lazy fiber-stack reserve (`Store::stack_reserve_callback`,
  `Config::stack_limit_large_frame`).** Enables lazily committed fiber stacks
  without faulting in host code: compiled functions declare a resumable prologue
  check for frames above `helios_artifact::CWASM_STACK_LIMIT_LARGE_FRAME`, and
  the kernel's `install_stack_reserve` callback commits host headroom ahead of
  any guest stack touch.

### Component host ABI and fast paths

- **Caller memory resolution (`Access::caller_memory`,
  `Instance::get_default_memory`, `LinkerInstance::func_wrap_access`).**
  Tracks each component instance's core memory handles so device grants,
  display, and GPU host calls resolve spans against the calling subcomponent's
  exact linear memory even in composed components.
- **Immediate, data-only, borrowed, and register-trampoline host paths.**
  Adds `func_wrap_concurrent_immediate` (`immediate`), `func_wrap_data`,
  `func_wrap_data_memory` (`borrowed`), `func_wrap_async_prepare`
  (`borrowed | async`), and native register trampolines for typed synchronous
  scalar/handle imports, skipping `HostTask` allocation and guest copies where
  canonical ABI invariants permit.
- **Guest memory residency hook (`Store::set_guest_memory_residency`).**
  Lets the component event loop verify page residency before copying
  stream/future buffers across swapped-out guest memory, parking on fault-in
  when absent.
- **Resource table accounting (`ResourceTableLimiter`).** Exposes per-entry
  host memory accounting on component resource tables so Helios charges table
  entries against an instance's user-memory budget.

### `no_std`, threading, and pooling

- **`no_std` Wasm threads and timed/cancellable parking.** Adds host-provided
  synchronization primitives plus `wasmtime_monotonic_nanos() -> u64` and
  `wasmtime_parking_wait(timeout_nanos: u64) -> bool` so `memory.atomic.wait32/64`
  supports monotonic deadlines (`WaitResult::TimedOut`) and task cancellation on
  process kill/signal (`WaitResult::Cancelled` / `AtomicWaitCancelled`).
- **`no_std` pooling and custom fiber stack creation.** Provides deterministic
  single-shard pooling without host TLS, honours `Config::with_host_stack` in
  `generic_stack_pool::StackPool` (`PoolingInstanceAllocator::set_stack_creator`),
  and limits custom-VM reset to the accessible linear-memory prefix.
- **Component async ABI compile/runtime split.** Separates Component Model
  Async ABI compilation from Wasmtime's async runtime/fiber support so the
  compiler plugin emits compatible `cwasm` artifacts while the `no_std` kernel
  only loads and executes precompiled code.
- **AArch64 BTI and fiber PAC signing.** Adds `bti c` landing pads to
  `wasmtime_fiber_switch` and `fiber-return-address-signing` (`paciasp`/`autiasp`
  on suspended fiber frames).
- **Compiler parallelism and pass timing.** Uses `with_max_len(1)` in
  `Engine::run_maybe_parallel` so small worker pools steal heavy functions
  cleanly, and aggregates Cranelift pass timings across parallel workers.

### Patches superseded upstream

The following capabilities now live in upstream `bytecodealliance/wasmtime`
and must not be re-patched in the fork:

- Cranelift pass timing duration calculation.
- Component async TLS on slot 1 of `wasmtime_tls_get`/`wasmtime_tls_set`
  (implemented in Helios via `WasmtimeTlsSlots`).
- RISC-V inline copy scalarization without V (`bytecodealliance/wasmtime#14524`)
  and fail-fast SIMD validation without V (`#14897`).
- Explicit bindgen type arguments for the next-generation trait solver (`#14193`).
- Custom-VM `decommit_pages` and `no_std` `decommit_queue` cleanup (`#14774`,
  `#14874`).
- Host-written stream `dropped` event delivery (`#15350`).

### WIT binding source of truth

Helios Preview 3 linker bindings are generated from this repository's `wit/`
tree rather than Wasmtime's `crates/wasi/src/p3/wit` tree, keeping kernel
linker bindings and `helios-api` guests locked to one package identity set
(currently WASI `0.3.0` + `wasi:http@0.3.0`). Refresh `wit/` from Wasmtime's
WIT snapshots when bumping the vendored revision.

## Cranelift x86 vector-state invariants

On x86-64, ordinary interrupts and stack-limit checks preserve x87/SSE via
`FXSAVE64`/`FXRSTOR64` and `xmm0`–`xmm15` (`x86/src/extended_state.rs`). Swap
page faults can preempt arbitrary guest instructions and therefore save all
enabled `XCR0` state via `XSAVE64`/`XRSTOR64`. Keeping `FXSAVE64` on ordinary
interrupts is sound only while Cranelift preserves three invariants (verified
at `effe8f3fdd127abaceb968941c188cf8ecf23770`):

- **128-bit only:** every EVEX/VEX instruction emitted is 128-bit (`evex(L128, …)`);
  no `ymm` or `zmm` operands.
- **No opmask:** EVEX encodes `aaa = 0b000` (`k0`); no `k1`–`k7` operands.
- **`xmm0`–`xmm15` only:** neither Cranelift's x64 register environment nor
  Winch allocates `xmm16`–`xmm31`.

`compiler-support/tests/avx512_lowerings.rs` pins all three against
`compiler-support/tests/data/avx512-lowerings.clif`. Any fork update that
breaks this test requires full XSAVE handling on ordinary interrupts before it
can be adopted.

## Per-target memory profile

Every backend (`x86_64-unknown-none`, `aarch64-unknown-none`,
`riscv64gc-unknown-none-elf`, and `hosted/`) uses one lazy-commit memory
profile asserted at engine construction (`Cpu::has_lazy_commit_virtual_memory`):

| Setting | Value | Purpose |
| --- | --- | --- |
| `memory_reservation` | 4 GiB (`helios_artifact::CWASM_MEMORY_RESERVATION`) | Allows Cranelift to elide wasm32 bounds checks. |
| `memory_guard_size` | 32 MiB (`helios_artifact::CWASM_MEMORY_GUARD_SIZE`) | Folds small static offsets into the access. |
| `memory_init_cow` | `true` | Maps initialized module data copy-on-write; anonymous pages fault in demand-zero on first touch. |
| `memory_may_move` | `false` | Reservation address is fixed for compiled code. |
| `signals_based_traps` | `true` | Unmapped/guard page faults turn into Wasm traps. |

`compiler-support` compiles `cwasm` artifacts against the same constants from
`helios-artifact`, verified by `engine_resolves_the_lazy_commit_memory_profile`
in `kernel/src/wasmtime_adapter/engine.rs`.

Each bare-metal backend serves the `custom-virtual-memory` C ABI
(`kernel/src/wasmtime_adapter/custom_vm.rs`) out of a 32 TiB user-VA window
(sufficient for the ~3.9 TiB reservation per pooling engine; this is why
`riscv64` requires Sv48 and refuses Sv39):

| Backend | Paging | User-VA window |
| --- | --- | --- |
| `aarch64` | 4-level, `TTBR1` | `0xFFFF_C000_0000_0000..0xFFFF_E000_0000_0000` (32 TiB) |
| `riscv64` | Sv48 | `0x0000_2000_0000_0000..0x0000_4000_0000_0000` (32 TiB) |
| `x86_64` | 4-level, Limine `CR3` | `0x0000_2000_0000_0000..0x0000_4000_0000_0000` (32 TiB) |

All three bare-metal backends install demand-zero first-touch allocation and
`SwapVmHooks` backed by the three-tier swap subsystem (`docs/memory.md`):
`x86_64` uses an L1TF-safe inverted-PFN swap PTE encoding with hardware
`ACCESSED` ageing and an `XSAVE64`/`XRSTOR64` fault trampoline; `riscv64`
stores swap tokens in invalid Sv48 leaf PPNs marked by RSW bit 9 with `A`-bit
ageing.

## Fiber stacks

`kernel/src/wasmtime_adapter/fiber_stack.rs` installs a `StackCreator` backed
by `kernel/src/memory/fiber_stack.rs`. Each stack occupies a
`[guard][stack]` slot inside a `total_stacks × (64 KiB + COMPONENT_ASYNC_STACK_SIZE)`
user-VA reservation. Only the top entry window (`FIBER_STACK_ENTRY_RESERVE`) is
committed at creation; pages below are committed ahead of execution by
`commit_fiber_stack_reserve` (`FIBER_STACK_HOST_RESERVE` headroom in
`FIBER_STACK_COMMIT_STEP` increments). An unexpected fault on an uncommitted
fiber-stack page fails fast as a kernel defect.
