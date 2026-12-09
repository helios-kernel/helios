# Debug console, `virtio-console`, and raw captures

Every Helios guest booted under `helios vm` (without `--serial-stdio` or
`--serial-pty`) exposes two host-connected debug channels backed by one shared
capture file:

1. **Platform UART (`helios-debug-serial`, `debug.sock`).** A 16550 / PL011 /
   NS16550A serial port that carries early boot output, `[KDBG …]` stage
   markers, panic reports, fallback logs, and — under `--rpc-transport serial`
   (the default) — inspector RPC frames (`docs/inspector-vsock.md` covers
   moving RPC onto `vhost-vsock`).
2. **Runtime `virtio-console` (`helios-virtio-console`, `console.sock`).** A
   single-port `virtio-console` device (`virtio/src/console.rs`,
   `virtio-serial-pci` on x86-64 / `--iommu` or `virtio-serial-device` on
   MMIO targets). Once virtio discovery brings it online, `DebugConsole`
   routes runtime kernel console and tracing records over its `transmitq` in up
   to 1 KiB DMA descriptors instead of byte-by-byte UART PIO exits.

Early boot and panics never depend on `virtio-console`: before virtio is up, on
a panic, under `--serial-stdio`/`--serial-pty`, during hibernate/resume
quiesce, or if `try_lock` contends, `DebugConsole` falls straight back to the
platform UART.

## The raw capture

The inspector truncates `<runtime>/debug-serial.log` (or `--debug-serial-log
<PATH>`) once before launching QEMU and opens both chardevs with
`logappend=on` (`O_APPEND`) so UART and `virtio-console` writes share one
capture file without clobbering each other's offsets:

```text
-chardev socket,id=helios-virtio-console,path=<sockets>/console.sock,\
         server=on,wait=off,logfile=<runtime>/debug-serial.log,logappend=on
-chardev socket,id=helios-debug-serial,path=<sockets>/debug.sock,\
         server=on,wait=on,logfile=<runtime>/debug-serial.log,logappend=on
-serial chardev:helios-debug-serial
```

`helios-virtio-console` is passed before `helios-debug-serial` because QEMU
blocks option parsing inside `accept()` on `wait=on`.

`<sockets>` is a short directory under `$XDG_RUNTIME_DIR` (or the system temp
directory), symlinked as `<runtime>/sockets`, keeping `debug.sock`,
`console.sock`, `monitor.sock`, `qmp.sock`, and `vnc.sock` well under the
103-byte `sockaddr_un::sun_path` portability limit across Linux and macOS. A
path that still exceeds that limit is refused before QEMU starts.

`debug-serial.log` records every byte QEMU accepts before host framing runs, so
`--keep-runtime-dir` (and CI lanes) retain ground truth for diagnosing framing
loss:

- **Lost below the host:** QEMU's UART model drops bytes silently when the host
  socket stays unwritable past `MAX_XMIT_RETRY`. A marker already broken in
  `debug-serial.log` was lost below the host.
- **Lost in the reader:** A marker intact in `debug-serial.log` but broken in
  inspector output was lost in host-side framing.

## Reading a capture

```bash
python3 tools/debug-serial-report.py <runtime-dir-or-capture> ...
```

The script prints each capture's `[KDBG <stage>]` markers in order and exits
non-zero if any marker is truncated or interleaved. The kernel emits each
marker as `\n[KDBG <stage>]\n` as a single atomic segment through
`DebugConsole`, so every intact marker occupies its own line. Passing a
directory walks all retained VM captures inside it.

## One owner

Multiple producers share the console path, so the kernel assigns one owner:
`DebugConsole` in `kernel/src/io/debug_serial.rs`. Each backend provides only
port access (`DebugSerialAccess`), plus optional registration of an online
`virtio-console` transmit sink; nothing else writes directly to the console.

The indivisible unit is a **segment**:

- one complete kernel console record (tracing event, `[KDBG …]` marker, or
  diagnostic line);
- one complete guest write (a single RPC frame when inspector RPC uses the
  serial transport);
- one line-sized piece of guest stdout/stderr cut at a newline so kernel logs
  never split a guest output line.

Because segments never interleave, the host reader can scan the serial stream
for RPC frame magic and treat all other bytes as console text.

Waiting for transmit never stalls a processor or an interrupt handler:

- A kernel record that finds the console busy enqueues its bytes on a lock-free
  queue for the current owner and returns immediately.
- Guest writes never buffer unboundedly in kernel memory: their host calls
  yield to the executor and retry until the transport accepts the bytes.
- **Panics** bypass locks and DMA entirely, writing straight to the platform
  UART register (`PanicInfo` body followed by a final `Kernel panic:` line so
  the host session scanner retains the full exception message within its
  look-back window).

## Diagnostic symbol maps

Kernel images carry build signing metadata, so raw ELFs are never uploaded as
diagnostic artifacts. Instead, `helios-bench symbols --root <checkout>
--out-dir <directory>` exports only defined function names, addresses, sizes,
ELF load-segment layout, entry point, and the image SHA-256 — no code, data,
or debug sections.

CI workload lanes upload these JSON symbol maps as
`bench-<lane>-kernel-symbols` (retained alongside paired-suite runtime logs).
To symbolize a crash address, match the boot's image identity, subtract the
Limine load slide from the reported instruction pointer, and look up the
ELF-relative offset in the matching run's exported map.

## Keeping the sockets drained

Because the UART has no hardware flow control, anything unconsumed by the host
is discarded by QEMU. The inspector prevents host-side drops by:

- reading the debug serial socket in whole chunks (`SerialLines` in
  `inspector/src/ready.rs`) and scanning buffered bytes without per-byte
  wakeups;
- draining the runtime `virtio-console` socket concurrently on its own reader
  loop;
- rendering console echo on a dedicated thread so a slow stderr pipe never
  stalls socket reads;
- handing the serial transport to the RPC client immediately upon framing
  `[KDBG run:begin]`, replaying any bytes already buffered past the marker
  without waiting for the line to go quiet.
