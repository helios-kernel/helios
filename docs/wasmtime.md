# Wasmtime Dependency

Helios depends on its Wasmtime fork (`https://github.com/helios-kernel/wasmtime`)
through workspace git dependencies in the root `Cargo.toml` (`wasmtime`,
`cranelift-codegen`, and `cranelift-reader`), pinned by branch. No sibling
checkout is required to build Helios.

## Required revision

The workspace tracks branch `helios/sync-main-52-2026-11`, and `Cargo.lock`
locks the exact commit:

```text
effe8f3fdd127abaceb968941c188cf8ecf23770
```

For local fork development against a sibling checkout, add a temporary patch in
an untracked `.cargo/config.toml` (or `--config` flag) rather than editing
`Cargo.toml`:

```toml
[patch."https://github.com/helios-kernel/wasmtime"]
wasmtime = { path = "../wasmtime/crates/wasmtime" }
cranelift-codegen = { path = "../wasmtime/cranelift/codegen" }
cranelift-reader = { path = "../wasmtime/cranelift/reader" }
```

`helios/sync-main-52-2026-11` replays the 43 surviving Helios fork commits from
`helios/security-52` (`b3d6003675b47b86a089dc7e741a3a25cd8e2061`) onto upstream
`bytecodealliance/wasmtime` `main` at `b738a89287bb78e51c06ac9624014bbda3c1429f`
(Wasmtime 52.0.0-dev, #1334), dropping the cherry-picked `56131f786d` that
landed upstream in bytecodealliance/wasmtime#15350 (`6f943d5b0a`).

`helios/security-52` (`b3d6003675b47b86a089dc7e741a3a25cd8e2061`) is `helios/bti-52` at
`0980d541fce78a40acd2178602c9a8ca5b67620b` plus two additive commits for guest
preemption safety and component resource-table accounting (#720, #708):

- Bulk-memory libcalls re-derive linear memory base pointers after resuming
  from stack-limit interruption so a preempted copy/fill cannot write through
  a stale base (#720).
- `ResourceTableLimiter` exposes per-entry host memory accounting on component
  resource tables so Helios can charge table entries against an instance's
  user-memory budget (#708).

`helios/bti-52` (`0980d541fce78a40acd2178602c9a8ca5b67620b`) is
`helios/stack-reserve-52` at
`e3e02d3d7aaaf3317d6211ae61a942983fea8aa2` plus three additive commits for
AArch64 Branch Target Identification and suspended-fiber return-address
signing (#370):

- `wasmtime_fiber_switch` on AArch64 begins with a `bti c` (`hint #34`)
  landing pad so the final `blr x22` from a finished fiber lands legally on
  guarded pages.
- `wasmtime`'s `fiber-return-address-signing` feature
  (`wasmtime-fiber/return-address-signing`) signs a suspended AArch64 fiber's
  return address with key A and the stack pointer as modifier (`paciasp`/`autiasp`),
  and signs the initial fiber frame's `lr` to match.
- `tests/disas/aarch64-bti.wat` pins Cranelift's AArch64 BTI landing pads on
  function entries, indirect tail calls through `x16`, `br_table` targets,
  and exception handler blocks under `use_bti`.

`helios/stack-reserve-52` (`e3e02d3d7aaaf3317d6211ae61a942983fea8aa2`) is
`helios/sync-main-52` at
`56131f786d90a136fec6e80e143de18e5b38e8de` plus six additive commits, which
let an embedder that commits fiber stacks lazily commit the stack host code
needs before anything touches it (#535):

- A store keeps a reserve limit beside its real stack limit and publishes
  the higher of the two, so the resumable check compiled code already makes
  fails at a stack pointer between them. `Store::stack_reserve_callback`
  installs the embedder's answer: called with the stack pointer, it commits
  what host code needs below it and returns the new limit. It runs from
  `stack_limit_interrupt` before the interrupt callback, and at a wasm entry
  whose stack pointer is already below the limit. The limit is kept per
  fiber. An error from the callback ends the call.
- Cranelift functions can declare `resumable_stack_limit`: a prologue check
  for a frame above a threshold that calls a `preserve_all` function with
  `vmctx` and the frame's lowest address instead of trapping, after the
  frame record is set up and before a byte of the frame is touched. x86-64,
  AArch64 and RISC-V 64 emit it; s390x and Pulley refuse a function that
  declares it.
- `Config::stack_limit_large_frame(Some(threshold))` sets that check on
  every compiled function, reading the limit from the place
  `stack_limit_location` names. It is a tunable compared exactly when a
  module is loaded. `Engine::new` refuses it without stack-limit
  interruption, under Winch, and with a collector other than the null one.

Helios needs it because wasm descends a lazily committed fiber stack
without faulting, and a host call from the bottom, or a frame larger than
what is committed past the limit, then ran on stack nothing had committed.
The kernel's callback is `install_stack_reserve` in
`kernel/src/wasmtime_adapter/store.rs`, and the threshold is
`helios_artifact::CWASM_STACK_LIMIT_LARGE_FRAME`, set by the kernel engine
and by every producer of a cwasm.

`56131f786d90a136fec6e80e143de18e5b38e8de` cherry-picks upstream
`bytecodealliance/wasmtime#15350` (`6f943d5b0a`, "deliver `dropped` events as
appropriate for host-written streams") onto
`83843e3ad9613bf4d9f5a860ef8bb5aa5d9a9de5`, moving `dropped: bool` into
`ProducerState<P, B>` inside `LockedState` so host-produced streams do not lose
their dropped state across buffered reads (#1148).

`helios/sync-main-52` replays the 32 surviving Helios fork commits from
`helios/caller-memory` (`5048e15b9626f0382e9a5df653668a0d44b017ed`) onto
upstream `bytecodealliance/wasmtime` `main` at
`591684039699641a3ec725fbc86fc8c9f7681211` (Wasmtime 52.0.0-dev, #1099, which
already includes bytecodealliance/wasmtime#13949 / `fb8c7616d6` from
`helios/realloc-task-context`), dropping patches and hunks superseded upstream
(`a34ece0e5a` via #14524, `18b428e6be` via #14193, and the `custom/vm.rs`
`decommit_pages` and `decommit_queue.rs` `std::io` hunks via #14774 and #14874).

Commit `83843e3ad9` tells a host function the linear memory of the call it is serving:

- `Access::caller_memory()` returns the memory named by the `canon lower`
  options the guest called through: the calling subcomponent's own memory.
  It is `None` when those options name no memory or a shared one, and for an
  `Access` that serves no guest call (`Access::new`, a spawned task).
- The answer belongs to the call. The runtime captures the calling instance
  and its options index when the host call is entered, on the array, register
  and async-lowered paths alike, and carries them in that call's `Access`, or
  in the `Accessor` its host future owns. A concurrent host that suspends
  answers with its own call's memory after any number of other calls ran.
- `LinkerInstance::func_wrap_access` is `func_wrap` with the store handed over
  as an `Access`; `bindgen!` registers synchronous `store` imports through it.
  `func_wrap_concurrent_immediate` hands its closure an `Access` as well, and
  `Access` gains `data()` beside `data_mut()`.
- Each component instance records the `Memory` handle of every core memory
  its canonical options extract, as instantiation extracts it, so the lookup
  is an index; `get_default_memory` reads the same record.

Helios needs it because every span a guest passes to `gpu`, `surface`,
`display` or `device` names "this instance's linear memory", and a component
composed from several subcomponents has several. `get_default_memory`
returns `None` for those, so the kernel's one recorded memory per store
refused every span the WebGPU provider's Venus driver sent from inside
`pride-flag` (`bad-span`). The kernel now resolves each span against the
calling call's memory and keeps no memory in its store data.

The revision it replaces is `helios/register-component-hosts` at
`e06abcd4ca43e6af7b30d577f53c2e6848c9ac5e`, which combines the register trampoline implementation with
`helios/borrowed-sync-wit-inputs` at `6e4440eff80a35670c7622d4be28d422ab624461`.
Typed synchronous scalar and resource-handle imports select precompiled native
register trampolines; other imports retain the array ABI. Canonical validation,
resource scopes, call hooks and traps remain in the existing runtime helpers.

Borrowed-input preparation extends to synchronous WIT functions
implemented by asynchronous Rust hosts. `func_wrap_async_prepare` and bindgen's
`borrowed | async` option complete input validation and request construction
before the host future starts, retaining only the owned request across suspension.

`helios/borrowed-host-inputs` at
`578de3c7598ded3a324f08cab7fb2d64e7e9401b` adds scoped guest-memory borrowing to
`helios/data-host-task-fast-path` at
`685697120ea7dcf237fb5b7ef6b08fc4456c6fab`. `func_wrap_data_memory` separates
mutable host data from a read-only memory view that cannot reenter guest code.
The `borrowed` bindgen import option uses validated cursors for string and
byte-list inputs, including aggregates. Async WIT imports prepare an owned
request synchronously before starting their host future; guest references cannot
cross that boundary. UTF-16 decoding, resource scopes, traps and owned results
retain their canonical ABI behavior.

`helios/data-host-task-fast-path` adds data-only synchronous host registration to
`helios/immediate-wit-imports` at
`dd02866a754619ca217201a91a32d2a1f0bdb08b`. `func_wrap_data` exposes only
store data to the callback, preventing same-store guest reentry. Synchronous
lowering skips the HostTask lifecycle when parameter and result types do not
access resource/task state and the result does not require guest realloc.
Generated synchronous imports without Store access use this registration;
resource-bearing, reallocating, Store-taking and async calls retain their
existing lifecycle.

`helios/immediate-wit-imports` adds immediate host implementations of async WIT imports to
`helios/guest-memory-residency` at
`d10291f68ec29a00ec0261fb72d42069be198770`. The
`func_wrap_concurrent_immediate` registration and bindgen's `immediate` import
flag retain async WIT typing and canonical lowering while returning directly,
without a host future allocation. Resource scopes and reentry checks use the
existing completed-result path.

`helios/guest-memory-residency` is `helios/next-solver-bindgen` at
`18b428e6becfb6138b877a3fe70afb08bf5724ba` plus one additive commit (#537):
a store may register a `GuestMemoryResidency`
(`Store::set_guest_memory_residency`), which the component event loop asks,
in the poll that copies, whether the guest bytes a `stream` or `future`
transfer is about to touch are present; an absent page makes the copy wait
for the embedder's fault-in and check again. A host consumer whose payload
holds strings or lists is polled on a worker fiber when a hook is
registered, because the bytes its lift follows cannot be named in advance.
A store with no hook pays one branch per copy.

`helios/next-solver-bindgen` is `helios/stack-limit-percpu` at
`1ed7678a8ee4f57cbe4a4e89ade7f7fda6092055` plus upstream
bytecodealliance/wasmtime#14193 (30dddb655), which spells out the type
arguments of `with_getter` and `Access::new` in the code `bindgen!`
generates; nightly's next-generation trait solver no longer infers them.

`helios/stack-limit-percpu` is `helios/parking-wait-cancel` at
`2fb47b20c7ff9a91b6dbc03062d1dd4dddab4969` plus four additive commits,
which make each stack-limit interruption check one compare against the
executing processor's own word (#465):

- The resumable check's cold call goes through a `preserve_all`
  trampoline, so it clobbers no register and a call-free function keeps
  its values in caller-saved registers across its checks.
- Cranelift gains `load_processor_local.i64 +offset`, a load from the
  thread-pointer base (`fs` on x86-64, `tpidr_el1` on AArch64, `tp` on
  RISC-V 64) that is never merged or hoisted. On x86-64 a stack check
  against it lowers to `cmp rsp, fs:[offset]; jb`. To get there, a
  branch may now sink a side-effecting single-use input as any other
  instruction may, and `get_stack_pointer` is rematerialized per block.
- `memory.copy` and `memory.fill` no longer expand into a chunk loop with
  a check between chunks under stack-limit interruption: the libcalls
  chunk the work and deliver a pending interrupt between chunks
  themselves, through the same callback as the builtin.
- `Config::stack_limit_location(StackLimitLocation::PerProcessor { offset })`
  makes every resumable check read the processor's word instead of
  `VMStoreContext::stack_limit`. It is a tunable, so a cwasm compiled for
  one location is refused by an engine set to the other. A `no_std` build
  with the `custom-processor-stack-limit` feature declares
  `wasmtime_processor_stack_limit() -> *mut usize`, which returns the
  executing processor's word; a build without it neither links the hook
  nor runs per-processor code, though it still compiles it. The runtime publishes the store's limit
  there when its wasm enters or resumes on a processor, and when it leaves
  the innermost activation left on the thread publishes its own again. An
  interrupt request stores the pending flag and raises the sentinel in the
  word the store was last published to: no lock, no allocation, no IPI.
- A riscv64 `preserve_all` frame saves the vector registers only when the
  ISA has V. The builtin trampolines are `preserve_all`, and on a hart
  without V (QEMU's `rv64imafdch`) their `vsetivli`/`vse8.v` saves were an
  illegal instruction on the first interrupt.

Helios needs it because the store-context check costs 7-8 instructions
and a register chain per loop iteration (12-31% on compute against no
interruption). Every bare-metal backend keeps the word at
`helios_hal::cpu::GUEST_STACK_LIMIT_OFFSET` in its processor anchor
block and exports `wasmtime_processor_stack_limit`, which the kernel's
`wasmtime-bare-metal` feature links through `custom-processor-stack-limit`;
`hosted` keeps the
store-context location.

The revision it replaces is `helios/parking-wait-cancel` at
`2fb47b20c7ff9a91b6dbc03062d1dd4dddab4969`, which is
`helios/parking-wait-timeout` at
`3741766da8e691dfa9e642ab9f16cfb30c1fc5a3` plus one additive commit
(written on that branch's earlier `62bf033a` and merged forward), which
gives a `no_std` `memory.atomic.wait` a cancellation exit (#445):

- The `no_std` parking hook becomes
  `wasmtime_parking_wait(timeout_nanos: u64) -> bool`. It returns `true`
  when the embedder cancelled the wait, so the waiting thread must unwind
  instead of parking again. `park_current_thread` passes that through, and
  on `std` it is always `false`.
- `ParkingSpot::wait` takes the table lock back after a cancelled park and
  returns a new `WaitResult::Cancelled`, never `Ok`. A waiter that no
  notify reached is removed from its queue, so no later notify counts it;
  one that a notify already dequeued stays counted by that notify. Either
  way every notify count names a waiter that really was queued and woken.
- The `memory_atomic_wait32/64` libcalls turn `Cancelled` into an
  `Err(wasmtime::AtomicWaitCancelled)`, so the instruction traps and the
  fiber unwinds through the normal trap path. The error is not a `Trap`,
  so an embedder can tell it from a guest fault by downcasting. The public
  `SharedMemory::atomic_wait32/64` keep their signature and return
  `WaitResult::Cancelled` as a value.

Helios needs it because a kill or a WASIX signal ends a suspended guest by
dropping its call, and a guest parked in `memory.atomic.wait` is suspended
inside `block_on_current_fiber` with no way out: that drop resumed the
fiber with `Cancelled`, and the kernel's hook could only panic. Each
bare-metal backend's `wasmtime_parking_wait` now returns
`park_wasmtime_waiter`'s result, which is `true` exactly when the turn
dropped the call.

The revision it replaces is `helios/parking-wait-timeout` at
`3741766da8e691dfa9e642ab9f16cfb30c1fc5a3`, which is
`helios/stack-limit-interrupt` at
`9d41e8b3ab259c394c099d62c61600f366ef3017` plus one additive commit
(written on that branch's earlier `913a5426` and merged forward), which
makes a timed `memory.atomic.wait` time out on `no_std` (#455):

- A `no_std` build declares a third parking hook,
  `wasmtime_monotonic_nanos() -> u64`, next to `wasmtime_parking_wait` and
  `wasmtime_parking_unpark` and under the same `threads` condition. It reads
  a monotonic clock that every waiting thread shares.
- `parking_spot::deadline_after` turns a wait's timeout into an absolute
  deadline for both builds (`Instant` on `std`, a `MonotonicDeadline` of
  clock nanoseconds on `no_std`), and `SharedMemory::atomic_wait32/64` use
  it instead of a cfg split. A deadline that does not fit means no timeout,
  as before.
- Every pass of the wait loop parks only for the time left until the
  deadline, and returns `WaitResult::TimedOut` once the clock reaches it.
  Before, the `no_std` loop carried the relative timeout and re-parked for
  all of it after every return, so it never timed out.

Helios needs it because a timed `memory.atomic.wait32/64`, and so every
futex-backed timed wait in a threaded guest (a condvar `wait_timeout`),
only ended when notified. Each bare-metal backend exports
`wasmtime_monotonic_nanos` from its processor timer's `Cpu` timebase.

The revision it replaces is `helios/stack-limit-interrupt` at
`9d41e8b3ab259c394c099d62c61600f366ef3017`, which is
`helios/parallel-compile-steal` at
`f5a2d7baf50962ae777c29ecc792f0eed501c75d` plus two additive commits, which
add resumable stack-limit interruption (#456):

- `Config::stack_limit_interruption(bool)` (a `Tunables` flag that takes part
  in the cwasm compatibility check) makes Cranelift compare the stack pointer
  against `VMStoreContext::stack_limit` at every loop header, every
  bulk-memory chunk and the entry of every function that can call wasm
  (`call`, `call_indirect`, `call_ref` and their tail forms, found by a
  pre-scan of the body), and call the `stack_limit_interrupt` builtin when
  the compare fails instead of trapping. A function that calls no wasm runs
  for bounded time outside its loops, so it keeps only the ordinary ISA
  prologue overflow check, made against `VMStoreContext::real_stack_limit`,
  which never holds the interrupt sentinel; Cranelift omits that check for a
  leaf with no frame, so such a leaf compiles exactly as with no interruption
  at all. `Engine::new` refuses the option together with epoch interruption,
  with stack switching and on Pulley.
- `Store::interrupt_handle()` returns a `Send + Sync` `StoreInterruptHandle`
  whose `interrupt()` sets a pending flag and raises the limit to a sentinel,
  with no lock and no allocation, so an interrupt handler may call it. The
  `VMStoreContext` lives in an `Arc` the handle keeps alive.
- Every writer of the limit (entering and leaving wasm, fiber switches)
  re-raises the sentinel while an interrupt is pending, so an interrupt
  requested in host code or on a suspended fiber is delivered at the next
  check in wasm.
- The builtin clears the flag, restores the real limit, runs the store's
  `Store::interrupt_callback` (`InterruptAction::Continue`, `Yield`, or an
  error), and then traps with a stack overflow if the stack pointer is
  really below the limit.

Helios needs it because the epoch checks it replaces cost 10–29% on every
compute workload (paired run 38745522065): a full check on every function
entry, a cached check at every loop header, and two variables live across
every body. The second commit keeps call-free functions leaf: the first made
every function entry an explicit check whose cold path is a call, which
turned every leaf into a non-leaf and left the guest 6–31% slower than an
interruption-free build (paired run 38821832333), while the loop-header
checks cost nothing measurable (paired run 38834037272).

The revision it replaces is `helios/parallel-compile-steal` at
`f5a2d7baf50962ae777c29ecc792f0eed501c75d`, which is
`helios/pooling-host-stack` at
`7a17b5375af44664392d2a550e9724be0f1946c4` plus one additive commit, which
makes every parallel compile input its own stealable job:

- `Engine::run_maybe_parallel` hands Rayon
  `input.into_par_iter().with_max_len(1)` instead of `into_par_iter()`.
  An indexed parallel iterator splits its input into a few leaves up front
  and re-splits a leaf only when another worker steals it, so a leaf that
  holds one heavy function keeps its worker compiling alone after the
  others have run dry. With one input per job, an idle worker always has
  the remaining functions to steal.
- Results are still collected in input order and the first error is still
  returned deterministically; `run_maybe_parallel_mut` is unchanged.

Helios needs it because the in-kernel compiler plugin compiles every
module through this call on a small worker pool: on `curl.wasm` one worker
held the tail of the compile alone for 53–73 ms of a 245–275 ms compile
(#430).

The revision it replaces is `helios/component-instance-memory` at
`39819b1f81f3912dddfdcb25de6d5924aef15783` plus one additive commit, which
lets the pooling allocator honour `Config::with_host_stack`:

- `generic_stack_pool::StackPool` carries an optional
  `Arc<dyn RuntimeFiberStackCreator>` and, when one is set, allocates through
  `creator.new_stack(size, zeroed)` followed by `FiberStack::from_custom`,
  leaving its live-stack accounting exactly as it was.
- `PoolingInstanceAllocator::set_stack_creator` forwards to it, and
  `Config::build_allocator` calls it for the pooling strategy the way it
  already did for the on-demand one.
- `unix_stack_pool::StackPool::set_stack_creator` *refuses* a creator with an
  error naming the setting, because that pool carves its stacks out of one
  mapping it owns; silently ignoring the creator is what the previous shape
  did.

Helios needs it because the kernel runs the pooling allocator on a
`no_std` target, where the stack pool is the generic one and
`FiberStack::new` has no `mmap` behind it — only the global allocator, fully
committed, with no guard page. The creator is the one route by which the
kernel can place fiber stacks in memory it commits on demand
(`kernel/src/memory/fiber_stack.rs`, #288).

The revision before that added
`wasmtime::component::Instance::get_default_memory`, which returns the core
memory a component instantiated for its own canonical ABI. The kernel's
device grants (#5) place a device mapping inside a plugin's linear memory
and need that memory's base and length; upstream exposes it for core
modules (`wasmtime::Instance::get_memory`) and not for components. The
accessor returns `None` when the component instantiated no memory or more
than one.

The branch lives in the root `Cargo.toml` under `[workspace.dependencies]` and
the exact commit is locked in `Cargo.lock`, so local builds and every CI
workflow resolve the same revision automatically. Update `Cargo.toml` (when
switching branches), `Cargo.lock`, and the revision here in the same change.

This revision is based on upstream Wasmtime commit:

```text
b738a89287bb78e51c06ac9624014bbda3c1429f
```

It corresponds to Wasmtime 52.0.0-dev and requires Rust 1.95 or newer. Helios
pins `nightly-2026-11-03` in `rust-toolchain.toml` for Rust 1.101 and installs all
host, bare-metal, and WASI targets used by the workspace.

## Patch series

The local `helios/sync-main-52-2026-11` branch carries the remaining Helios fork commits
on top of upstream `main`:

1. `no-std-threads` — host-provided synchronization primitives and no-std
   WebAssembly threads support.
2. `no-std-pooling` — no-std pooling allocator, including deterministic
   single-shard selection where host thread-local storage is unavailable.
3. `generic-fiber-pool` — bounded reuse of generic async fiber stacks.
4. `custom-vm-accessible-reset` — reset only the accessible prefix of
   custom-VM linear memories.
5. `global-pass-timing` — aggregate Cranelift pass timings published by
   parallel compiler workers.

It also retains the Helios integration patch that separates Component Model
Async ABI compilation from Wasmtime's async runtime/fiber support so the
compiler plugin can produce compatible artifacts while the no-std kernel only
loads and runs precompiled code. It should remain in the fork unless upstream
agrees on that feature boundary.

Former fork patches and hunks were removed because upstream already provides
their functionality:

- Cranelift pass timing already computes `now.duration_since(start)` correctly.
- Component async TLS already uses slot 1 of the custom-platform
  `wasmtime_tls_get`/`wasmtime_tls_set` ABI. Helios implements both Wasmtime TLS
  slots through `WasmtimeTlsSlots`; the removed standalone component-TLS symbols
  must not be reintroduced.
- Inline copy scalarization without native 128-bit SIMD (`a34ece0e5a`,
  `pr-ready/riscv64-inline-copy`) landed upstream in
  bytecodealliance/wasmtime#14524 (`fc03998641`).
- Configuration validation rejecting SIMD and relaxed-SIMD on riscv64 without
  the V extension (`pr-ready/riscv64-simd-fail-fast`) landed upstream in
  bytecodealliance/wasmtime#14897 (`d706822a76`).
- Explicit type arguments on `with_getter` and `Access::new` for the
  next-generation trait solver (`18b428e6be`, `helios/next-solver-bindgen`)
  landed upstream in bytecodealliance/wasmtime#14193 (`30dddb6556`).
- Custom-VM `decommit_pages` and `no_std` `decommit_queue` cleanup from the
  no-std pooling series landed upstream in bytecodealliance/wasmtime#14774
  (`db82603b51`) and bytecodealliance/wasmtime#14874 (`c16fd4dee9`).
- Host-written stream `dropped` event delivery (`56131f786d`, cherry-picked for
  #1148) is now part of upstream `main` in bytecodealliance/wasmtime#15350
  (`6f943d5b0a`).

Do not submit replacement patches for those upstream implementations.

Helios Preview 3 linker bindings are generated from the repository's own
`wit/` contract, not from Wasmtime's sibling `crates/wasi/src/p3/wit` tree.
This is intentional: the repository's `wit/` tree is the single source of
truth shared by the kernel linker and by every guest (`helios-api` generates
from the same directory), so the two halves can never drift into
incompatible package identities. The files currently track the released
`0.3.0` packages plus `wasi:http@0.3.0`; refresh them from Wasmtime's
`crates/wasi/src/p3/wit/deps` and `crates/wasi-http/src/p3/wit/deps` when the
vendored revision moves, rather than pointing bindgen at the sibling tree.

## Cranelift x86 vector-state properties

The x86 backend preserves legacy x87/SSE via `FXSAVE64`/`FXRSTOR64` at
ordinary interrupts and exceptions and 128-bit `xmm0`–`xmm15` at
stack-limit checks (`x86/src/extended_state.rs`). A page fault on a
swapped-out page interrupts guest code at an arbitrary instruction and
suspends the fiber, so its trampoline saves every enabled `XCR0`
component with `XSAVE64` before entering Rust and restores it with
`XRSTOR64` before `iretq`. Keeping `FXSAVE64` on ordinary interrupts and
stack-limit checks is sound only while the fork's x64
Cranelift backend keeps three properties, which hold at
`effe8f3fdd127abaceb968941c188cf8ecf23770` and which every move of the fork
must keep:

- **A, 128-bit only.** Every EVEX instruction in the assembler is declared
  `evex(L128, …)` (`cranelift/assembler-x64/meta/src/instructions/`), and no
  VEX instruction is declared 256-bit. Compiled code never names a `ymm` or
  `zmm` register.
- **B, no opmask.** The EVEX encoder hard-codes `aaa = 0b000`, mask register
  k0 (`cranelift/assembler-x64/src/evex.rs`). Compiled code never names k1-k7.
- **C, xmm0-xmm15 only.** The x64 register environment holds xmm0-xmm15 and
  leaves the Vector class empty (`create_reg_env_systemv` in
  `cranelift/codegen/src/isa/x64/abi.rs`), and Winch defines only xmm0-xmm15
  (`winch/codegen/src/isa/x64/regs.rs`). Compiled code never names
  xmm16-xmm31.

`compiler-support/tests/avx512_lowerings.rs` pins all three. It compiles
`compiler-support/tests/data/avx512-lowerings.clif` for x86-64 with every flag
of the top level of `helios_artifact::cwasm_target_isa_levels`, requires the
EVEX forms (`vpmullq`, `vpabsq`, `vpsraq`, `vpopcntb`, `vpermi2b`,
`vcvtudq2ps`) so that it notices AVX-512 not being exercised, and fails on any
`ymm`, `zmm`, `k1`-`k7` or `xmm16`-`xmm31` operand. A fork revision that fails
it needs full XSAVE state handling in the x86 backend before it can be taken.

## Per-target memory profile

Every target helios runs on — `aarch64-unknown-none`, `riscv64gc-unknown-none-elf`,
`x86_64-unknown-none` and `hosted/` — uses one memory profile, and there is no
second one to fall back to. The engine asserts the backend provides
lazy-commit virtual memory (`Cpu::has_lazy_commit_virtual_memory`) and then
configures the pooling instance allocator with:

| Setting | Value | Why |
| --- | --- | --- |
| `memory_reservation` | 4 GiB (`helios_artifact::CWASM_MEMORY_RESERVATION`) | A wasm32 guest cannot form an address outside it, so Cranelift emits no bounds check. |
| `memory_guard_size` | 32 MiB (`helios_artifact::CWASM_MEMORY_GUARD_SIZE`) | A static offset smaller than this is folded into the access instead of being checked. |
| `memory_init_cow` | `true` | Instance initialization maps the module image rather than copying it. |
| `memory_may_move` | `false` | The reservation the compiled code assumes never relocates. |
| `signals_based_traps` | `true` | The fault a reserved page raises is what the runtime turns into a wasm trap. |

The same two constants are what the compiler plugin compiles cwasm artifacts
against (`compiler-support`), because a module's elided bounds checks are only
sound against the reservation it was compiled for. Both halves read
`helios-artifact`; `engine_resolves_the_lazy_commit_memory_profile` in
`kernel/src/wasmtime_adapter/engine.rs` asserts the built engine still resolves
to them.

Each backend serves that profile from its own `hal::vmm::AddressSpace` through
the `custom-virtual-memory` C ABI in `kernel/src/wasmtime_adapter/custom_vm.rs`,
out of a user-VA window large enough for the reservations:

| Backend | Paging | User-VA window |
| --- | --- | --- |
| aarch64 | 4-level, `TTBR1` | `0xFFFF_C000_0000_0000..0xFFFF_E000_0000_0000` (32 TiB) |
| riscv64 | Sv48 | `0x0000_2000_0000_0000..0x0000_4000_0000_0000` (32 TiB) |
| x86_64 | 4-level, Limine `CR3` | `0x0000_2000_0000_0000..0x0000_4000_0000_0000` (32 TiB) |

The pool reserves `memory_reservation + memory_guard_size` per slot across
`total_memories` slots — about 3.9 TiB per engine, and the kernel builds one
engine for system components and one for launched programs. That is why riscv64
runs Sv48 rather than Sv39: Sv39's entire 512 GiB address space cannot hold one
engine's worth, and the backend fails at `activate_paging` if a hart refuses
Sv48 rather than falling back to a profile the compiled code does not match.

Swap (#25) rides on the same reservations but needs a second piece from each
backend: a not-present page-table encoding that carries a swap token, installed
as a `SwapVmHooks` table. All three bare-metal backends (`aarch64`, `x86_64`,
and `riscv64`) install swap hooks and back swap on the `helios-data` scratch
disk: `x86_64` uses an L1TF-safe inverted-PFN encoding with hardware `ACCESSED`
ageing and an `XSAVE64`/`XRSTOR64` fault trampoline, while `riscv64` stores the
token in the PPN field of an invalid Sv48 leaf marked by RSW bit 9 with `A`-bit
ageing (Svadu/Svade) and a stack-trampoline fault resume.

## Fiber stacks

The generic stack pool asks the kernel for every async fiber stack, through
the `StackCreator` installed by `kernel/src/wasmtime_adapter/fiber_stack.rs`.
A stack is one slot of the arena in `kernel/src/memory/fiber_stack.rs`:
`[guard][stack]` inside one reservation of
`total_stacks × (64 KiB + COMPONENT_ASYNC_STACK_SIZE)` of user address space,
with its top entry window (`FIBER_STACK_ENTRY_RESERVE`) committed when the
stack is created, through the user pool's fallible path (a typed out-of-memory
when the pool is exhausted). Every page below that window is committed ahead
of the guest by the runtime's stack-reserve callback
(`commit_fiber_stack_reserve`), which keeps `FIBER_STACK_HOST_RESERVE` bytes
committed below every checked guest stack pointer (stepping by
`FIBER_STACK_COMMIT_STEP` and returning a typed out-of-memory error after
notifying the OOM killer when the pool is exhausted). A fault on an
uncommitted fiber-stack page fails fast as a kernel defect; `async_stack_keep_resident`
is not set, because the generic pool retains no stack between instances and
there is nothing to keep resident.

## Runtime-performance context

The generic pooling allocator bounds how many async fiber stacks may be live
at once on non-Unix targets; it keeps none warm, so every store pays for its
own stack, which is what makes where those bytes come from worth changing. The
custom-VM reset change limits anonymous-memory reset to
the currently accessible linear-memory prefix. On AArch64/HVF, the original
`quickjs-loop` profile showed one 8 MiB async stack allocation per run before
stack reuse; limiting custom-VM reset then moved the profiled median from 57 ms
to 46 ms by avoiding a full static-reservation page-table scan on Store drop.

After changing the required revision, run the full check matrix from the
repository root and recapture the canonical release AOT baseline described in
`AGENTS.md` §3.6.
