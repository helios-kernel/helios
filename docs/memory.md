# Guest memory, swap, and ballooning

Helios separates kernel memory and user memory into two ownership domains: the
kernel heap funds kernel data structures (where exhaustion is fatal), while the
user pool funds Wasm linear memories, native user address spaces, DMA runs, and
swap storage (where exhaustion kills one user instance and reclaims its pages).

The split policy lives in `kernel/src/memory/policy.rs`, and every backend
(`x86/`, `aarch64/`, `riscv/`, `hosted/`) hands
`helios_kernel::prime_bootstrap_allocator` its usable boot memory regions
tagged by NUMA node plus the platform NUMA topology. The kernel boot share comes
from the bootstrap processor's node first. The user pool maintains one buddy
pool per NUMA node: allocations try the executing processor's node first, then
remaining nodes nearest-first, and freed frames always return to their owning
node.

## The two-domain policy

All usable memory starts in the user pool except for a small kernel boot share;
the kernel heap grows out of the user pool on demand:

| Quantity | Value | Meaning |
| --- | --- | --- |
| usable bytes | boot memory map | total usable guest RAM |
| kernel reserve | `max(32 MiB, usable / 16)` | free kernel heap a user allocation may never dip into |
| kernel boot share | `min(kernel reserve + 16 MiB, usable / 2)` | initial kernel heap carved at boot |
| user pool | `usable - kernel boot share` | remaining usable RAM |
| kernel growth chunk | `64 MiB` | chunk lent from the user pool when the kernel heap needs more |
| task arena, per processor | `max(1 MiB, usable / 256)` | executor task arena carved from the kernel heap per processor |

The kernel reserve is computed once from the boot memory map and stays fixed as
the kernel heap grows. Transfers from the user pool to the kernel heap are
one-way: when both domains compete for the last frames, the kernel wins so a
user OOM terminates one instance instead of panicking the machine.

Each processor's executor task arena is rounded down to whole 256 KiB blocks,
holding one 256 KiB block in reserve for kernel tasks. Inside the arena, blocks
buddy-split and coalesce down to 64-byte granules so freed launch tasks serve
smaller spawns without fragmentation.

Guest telemetry exposes one unified view under `/kernel/memory/*` via
`helios:system/inspect`: total usable bytes and total free bytes (kernel heap
free bytes plus user pool free bytes). Because the kernel heap draws from the
user pool on demand, `memory_per_instance_bytes` measures the combined machine
cost of an instance across both domains.

The boot log prints the active policy once during bring-up:

```text
Memory policy usable_bytes=… kernel_heap_bytes=… kernel_reserve_bytes=… kernel_growth_chunk_bytes=…
```

## Allocators

- **Kernel heap (`talc`).** Uses `talc` with boundary tags, segregated free
  lists, and an availability bitmap behind `IrqSafeMutex`
  (`kernel/src/memory/irq_safe.rs`). Frees coalesce in O(1) without walking a
  size class, and `total_bytes` / `allocated_bytes` read Talc's built-in
  counters in constant time. Growth requests include alignment and header
  overhead before rounding up to a power-of-two user-pool run.
- **User pool (`kernel/src/memory/user.rs`).** Uses `frame-alloc`'s bitmap-only
  `SummaryBuddyAllocator` per NUMA node behind an IRQ-safe lock, supporting
  contiguous power-of-two runs up to 2 GiB. Metadata frames are carved once from
  the sorted boot map and never handed out as payload. A per-processor frame
  slab absorbs single-frame churn (draining cached frames before retrying an
  allocation that misses), while multi-frame callers (DMA, swap slabs, balloon
  runs) allocate directly from the buddy allocator.

## Demand-zero Wasm linear memory

Anonymous Wasm linear memory is backed lazily rather than eagerly committed at
instantiation (`kernel/src/memory/reservations.rs`). Instantiating a component
reserves its virtual address window and maps initialized data segments
copy-on-write from the shared module image; untouched anonymous pages remain
unmapped until first access.

On a first-touch page fault across `x86-64`, `aarch64`, and `riscv64`, the
backend fault path allocates a zeroed frame from the executing node's user pool
and installs the leaf mapping directly on the faulting processor. Unused
anonymous regions cost zero physical frames, keeping resident memory per idle
or small Wasm instance on the order of ~130 KiB (including kernel structures)
rather than multi-megabyte upfront commits, so high-density workloads such as
`instance-startup-100` and `instance-startup-500` fit comfortably inside a
2 GiB guest.

## Three-tier swap

Under memory pressure, `kernel/src/memory/swap/` evicts cold user pages through
three tiers in order:

1. **Zero deduplication.** A page containing all zeros occupies no backing
   storage; its swap slot records the zero marker directly.
2. **Compressed RAM store (`kernel/src/memory/swap/store.rs`).** Pages that
   LZ4-compress within the policy granule bound are packed into 4 KiB storage
   frames carved from dedicated **2 MiB contiguous user-pool slabs**
   (`SLAB_FRAMES = 512`). Packing compressed frames into dedicated 2 MiB slabs
   matches `virtio-balloon`'s 2 MiB free-page reporting granularity so evicted
   user blocks coalesce cleanly into 2 MiB runs that the host can reclaim. New
   frames prefer the most-filled partial slab so sparse slabs drain and return
   whole 2 MiB runs to the user pool.
3. **Swap disk (`virtio-blk`).** When a swap device is attached, pages that do
   not fit in the compressed store (or aged store frames drained by writeback)
   spill to disk, still compressed when possible or raw otherwise.

### Fault-in and concurrency

- **RAM-tier faults (zero, compressed store, parked raw page)** resolve
  lock-free on the faulting processor inside `SwapFaultIn::poll` without
  queueing to the swap owner task: the faulting processor claims the atomic
  slot word, decompresses straight into the target frame, and remaps it.
- **Disk faults and native-space faults** route through the single swap owner
  task, which owns all disk I/O, eviction, writeback, and store compaction.
  For sequential ascending Wasm disk faults, the owner ramps an adaptive
  readahead window (`1 → 2 → 4 → 8 → 16` pages, up to 64 KiB, clamped by the
  block device's `max_transfer_bytes` and bounded by available user-pool frame
  headroom), reading contiguous swap extents in a single `virtio-blk` request
  and reinstating prefetched neighbors directly.
- **Off-processor detachment invariant.** Wasm pages are detached only while
  their instance is off-processor (`InstanceRegistry::while_off_processor` ->
  `SwapVmHooks::detach_pages`). Kernel and runtime paths access guest memory
  only during a turn of that instance after verifying residency
  (`GuestResidency::with_present`) with no `.await` across the check and copy.

## Memory ballooning and free-page reporting

`kernel/src/memory/balloon.rs` drives `virtio-balloon` strictly against the
user pool — never the kernel heap:

- **Inflation & deflation.** Inflation draws power-of-two runs from free user
  frames and stops at `PressureLevel::Red` (leaving at least a quarter of the
  pool free) so a host target never OOM-kills a live guest instance. With
  `VIRTIO_BALLOON_F_DEFLATE_ON_OOM`, the balloon deflates before the OOM killer
  condemns an instance.
- **Free-page reporting.** Every `FREE_PAGE_REPORT_INTERVAL` (2 seconds), when
  unreported free memory is available, the reporting task scans free runs of at
  least `MIN_REPORT_RUN_FRAMES = 512` (2 MiB), skips runs already marked
  reported, and names them to the host so the host can discard backing pages
  (`MADV_DONTNEED`). Runs transiently held while a reporting pass is in flight
  are excluded from `allocated_bytes` so reporting does not inflate guest memory
  telemetry or trigger false pressure.
- **Resume resynchronization.** After hibernate/resume or a device reset, the
  balloon service returns previously inflated runs to their owning NUMA nodes
  marked reported, resets `actual` to zero, and re-offers free runs to the fresh
  device before following the host target again.

## Related

- [docs/benchmarks.md](benchmarks.md) — density (`instance-startup-*`) and swap
  (`swap-cycle`) workloads and measurements.
- `AGENTS.md` §3 — memory ownership domains and accounting rules.
