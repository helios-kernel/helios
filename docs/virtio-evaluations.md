# Virtio device evaluations

Helios claims ten virtio device kinds in `virtio/src/transport.rs` — network
(1), block (2), console (3), entropy (4), memory balloon (5), 9P (9), GPU (16),
input (18), vsock (19), IOMMU (23), and sound (25) — and deliberately declines
four others: `virtio-mem` (24), `virtio-pmem` (27), `virtio-fs` (26), and
`virtio-rtc` (17). This page records the virtio 1.4 specification summary,
QEMU availability across the supported host matrix, implementation cost, and
decision for each declined device.

## Summary

| Device | Virtio ID | Decision | Reason |
| --- | ---: | --- | --- |
| `virtio-mem` | 24 | **Defer** | `depends on LINUX` in QEMU (absent on macOS) and absent on `riscv64`; unplugging blocks requires a region-removal contract in the user frame pool. |
| `virtio-pmem` (DAX cwasm cache) | 27 | **Reject** | x86-only in QEMU (`hw/i386/Kconfig`), no HVF on Apple Silicon, and non-bootfs `cwasm` verification reads every byte for Ed25519 anyway. |
| `virtio-fs` (DAX) | 26 | **Reject** | Unavailable on macOS (`VHOST_USER` + Linux `virtiofsd`), DAX is unmerged in upstream QEMU, and CPython stdlib imports are bound by 9P metadata round trips rather than the 1 MiB `msize`. |
| `virtio-rtc` | 17 | **Defer** | Platform RTCs (PL031, Goldfish RTC, x86 CMOS) already seed the wall clock at boot; QEMU's `virtio-rtc` (11.1+) answers `EOPNOTSUPP` to `REQ_READ_CROSS` and offers no alarm queue. |

## QEMU host-matrix availability

Probed on macOS Apple Silicon (Homebrew QEMU 10.2.2) and checked against QEMU
`v10.2.0` (`hw/virtio/Kconfig`) and `v11.1.0` (`hw/virtio/virtio-rtc.c`):

| Device | `qemu-system-aarch64` | `qemu-system-riscv64` | `qemu-system-x86_64` | QEMU Kconfig gate |
| --- | --- | --- | --- | --- |
| `virtio-mem` | Linux only | absent | Linux only | `VIRTIO_MEM` (`depends on LINUX`, `ARM_VIRT`/`i386`/`s390x`) |
| `virtio-pmem` | absent | absent | present | `VIRTIO_PMEM_SUPPORTED` (`hw/i386/Kconfig` only) |
| `vhost-user-fs` | Linux only | Linux only | Linux only | `VHOST_USER` (requires external `virtiofsd`; DAX unmerged upstream) |
| `virtio-rtc` | QEMU ≥ 11.1 | QEMU ≥ 11.1 | QEMU ≥ 11.1 | `VIRTIO_RTC` (no `VIRTIO_RTC_F_ALARM`, no `REQ_READ_CROSS`) |

## 1. `virtio-mem` (ID 24) and `virtio-pmem` (ID 27)

- **Spec (`virtio-v1.4-cs01` §5.15, §5.19).** `virtio-mem` exposes a
  guest-physical region divided into pluggable/unpluggable blocks managed by
  `PLUG`/`UNPLUG`/`UNPLUG_ALL`/`STATE` requests. `virtio-pmem` exposes a
  byte-addressable persistent region (optionally via shared memory region 0)
  with a single `FLUSH` request.
- **Why `virtio-mem` is deferred.** `virtio-mem` cannot run on macOS hosts or
  `riscv64` guests. On Helios, demand-zero Wasm linear memory, three-tier swap,
  and `virtio-balloon` with 2 MiB free-page reporting (`docs/memory.md`)
  already handle dynamic guest memory pressure and host reclamation without
  adding hot-unplug TLB/shootdown complexity to the per-NUMA buddy allocator.
  Adopting `virtio-mem` later requires a true block-removal contract in
  `UserMemoryPool` so `UNPLUG` is implemented rather than stubbed.
- **Why `virtio-pmem` for a `cwasm` cache is rejected.** QEMU gates
  `virtio-pmem` exclusively to x86, and non-bootfs `cwasm` artifacts undergo
  full-payload Ed25519 signature verification before loading — reading every
  byte regardless of whether the backing buffer is copied or mapped. Mapping a
  host-mutable region into the guest also introduces a TOCTOU trust boundary
  around verified code without improving isolation.

## 2. `virtio-fs` with a DAX window (ID 26)

- **Spec (`virtio-v1.4-cs01` §5.11).** Transports FUSE requests over a hiprio
  queue, optional notification queue, and request queues, with an optional DAX
  window (`FUSE_SETUPMAPPING` / `FUSE_REMOVEMAPPING`) over shared memory region
  0.
- **Measured workload check.** Helios mounts host shares over 9P2000.L
  (`virtio-9p`) with a 1 MiB payload `msize` (`P9_REQUESTED_MSIZE`). Measuring
  the staged CPython 3.14.4 stdlib tree (`artifacts/python3-root`: 559 files,
  18.5 MiB total, median 10.2 KiB, p90 46.8 KiB) shows 558 of 559 files fit in
  a single `Tread` — only `python3.wasm` (7.9 MiB) spans multiple chunks.
  Import latency is therefore governed by metadata round trips and caching in
  `kernel/src/host_fs/`, not transfer chunk size.
- **Decision.** Reject. `vhost-user-fs` and `virtiofsd` are Linux-only, DAX is
  absent from upstream QEMU, and implementing a full FUSE client beside 9P
  doubles the host-share surface for a bottleneck that belongs in 9P caching.

## 3. `virtio-rtc` (ID 17)

- **Spec (`virtio-v1.4-cs01` §5.23).** Defines a request queue and optional
  alarm queue (`VIRTIO_RTC_F_ALARM`), supporting UTC/TAI/monotonic reads and
  hardware-counter cross-timestamps (`VIRTIO_RTC_REQ_READ_CROSS` with
  `CNTVCT_EL0` / x86 `TSC`, no RISC-V counter ID).
- **Current Helios state.** Every bare-metal backend already seeds the kernel
  wall clock at boot from its platform RTC — PL031 on `aarch64`, Goldfish RTC
  on `riscv64`, and CMOS (`mc146818`) on `x86-64` (`docs/wasi-tools.md`) —
  via a single MMIO/port read with no virtqueue overhead.
- **QEMU status.** Upstream QEMU `v11.1.0` (`hw/virtio/virtio-rtc.c`) exposes a
  single 64-entry queue with one UTC clock, advertises no `VIRTIO_RTC_F_ALARM`,
  and returns `VIRTIO_RTC_S_EOPNOTSUPP` for `REQ_READ_CROSS` and all alarm
  requests.
- **Decision.** Defer until QEMU ≥ 11.1 is the baseline across supported hosts
  *and* implements `REQ_READ_CROSS` with a real hardware-counter correlation.
  Until then, `virtio-rtc` adds virtqueue overhead for the exact UTC timestamp
  platform RTCs already provide.

## References

- OASIS Virtual I/O Device (VIRTIO) v1.4 CS01 (§5.1, §5.11, §5.15, §5.19,
  §5.23): <https://docs.oasis-open.org/virtio/virtio/v1.4/cs01/virtio-v1.4-cs01.html>
- QEMU `hw/virtio/Kconfig`, `hw/arm/Kconfig`, `hw/i386/Kconfig`,
  `hw/riscv/Kconfig` (`v10.2.0`) and `hw/virtio/virtio-rtc.c` (`v11.1.0`).
