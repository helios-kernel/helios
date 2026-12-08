//! The debug UART, and the one owner every byte on it goes through.
//!
//! The machine has a single debug serial line and two byte streams
//! share it: the kernel console — tracing records, the embedded
//! debugger's `[KDBG …]` stage markers, the panic report — and the
//! inspector's RPC, whose frames are `magic || len || payload`. The
//! host reads the line by scanning for the magic and treating
//! everything else as console text, so a console record that lands
//! between a frame's magic and the end of its payload destroys that
//! frame: the reader has already committed to `len` bytes and takes
//! whatever is there (#103).
//!
//! What differs between machines is only how the port is reached. That
//! is [`DebugSerialAccess`], which a backend implements and nothing
//! else. Everything the kernel does with the bytes — who may write,
//! what is indivisible, what happens under contention — is kernel logic
//! and lives here, in [`DebugConsole`].
//!
//! # Concurrency contract
//!
//! - **One owner.** [`DebugConsole`] is the only thing that calls
//!   [`ByteSerial::write_bytes`] on the debug port. A backend supplies
//!   the accessor and no longer has a byte writer of its own, and the
//!   kernel console mirrors through [`DebugSerialWriter`] rather than
//!   through a sink of the backend's choosing, so there is no second
//!   writer to fall out of step with this one (#164). The one
//!   deliberate exception is [`PanicSerial`](super::PanicSerial): a
//!   panicking processor cannot wait for a port another processor may
//!   never release, so the panic report is written straight at the
//!   register, alloc-free and lock-free, and accepts that it may cut
//!   into whatever was on the wire. A panic ends the machine; a torn
//!   line before the report is a better outcome than no report.
//!
//! - **The unit of exclusion is a segment.** A segment is one complete
//!   console record (a tracing event, a stage marker, a kernel
//!   diagnostic), one complete guest write — which for the debugger is
//!   exactly one RPC frame, because its transport puts a frame on the
//!   wire with a single `serial.write` — or one line-sized piece of a
//!   guest byte stream. Two segments never interleave.
//!
//! - **Who may write, from which processor.** Any processor, in any
//!   context: a task, an interrupt handler, a bootstrap path that runs
//!   before the executor exists. The port itself is touched by exactly
//!   one processor at a time, the one holding the transmit role.
//!
//! - **Under contention.** The role is a single atomic flag, taken
//!   lock-free and held with interrupts *enabled* — a segment costs the
//!   device's own transmit time, and disabling interrupts across one is
//!   what #103 rejects. A kernel record that loses the race does not
//!   wait: [`DebugConsole::emit`] copies it into a buffer from a
//!   bounded kernel pool, pushes it on a lock-free queue and returns,
//!   and the processor holding the role writes it before releasing.
//!   That is what makes an interrupt handler safe on the very
//!   processor that is transmitting: it hands its record over and
//!   returns, instead of waiting for a transmit its own interrupt
//!   suspended.
//!
//! - **Guest bytes never queue.** [`DebugConsole::try_write`] takes the
//!   role or reports that the port is busy, and its callers are async
//!   host functions that await the console's transmit signal and try
//!   again — see the wait contract on [`DebugSerialWriter`]. The guest
//!   is therefore throttled by the device exactly as it was before, and
//!   cannot grow a kernel-owned queue by writing faster than the UART
//!   drains: kernel memory and user memory stay separate ownership
//!   domains.
//!
//! - **Waiting is signalled, not polled.** The console owns two
//!   [`Notify`] signals: the receive signal, raised by the UART's
//!   receive interrupt through [`DebugSerialInterrupt`], and the
//!   transmit signal, raised by this console on every transmit-role
//!   release so a writer whose `try_write` lost the race is woken by
//!   the owner letting go. Writes themselves are synchronous — the port
//!   drains the holding register at hardware pace — so no transmit
//!   interrupt is needed. Waiters arm before they test — create the
//!   `notified()` future, try the FIFO, await only when it came back
//!   empty — so a byte or a release that lands between the test and
//!   the park is never lost.
//!
//! - **The receive line is masked between the interrupt and the
//!   drain.** The interrupt handler cannot take the bytes (they belong
//!   to the waiting task), and a level-triggered line would re-raise on
//!   every return from the handler until they were taken. So the
//!   handler disables the UART's receive interrupt
//!   ([`ByteSerial::disable_receive_interrupt`]) and raises the
//!   receive signal atomically under [`DebugConsole`]'s interrupt-safe
//!   receive-mask lock, while every waiter samples the receive
//!   generation *before* re-enabling the UART's receive interrupt
//!   ([`ByteSerial::enable_receive_interrupt`]) under that same lock.
//!   Total ordering between `(sample, enable)` and `(disable, notify)`
//!   guarantees an in-flight interrupt on another processor can never
//!   leave a parked waiter with hardware receive interrupts masked.
//!
//! - **Order.** Segments leave in the order they were submitted: a
//!   segment never overtakes one that was already queued when it was
//!   handed over.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll};

use concurrent_queue::{ConcurrentQueue, PopError, PushError};
use helios_hal::serial::ByteSerial;
use objectpool::{Pool, ReusableObject};
use spin::Once;

use crate::{Notified, Notify, NotifyWaiter};

use super::interrupts::ExternalInterruptHandler;
use super::serial::try_read_serial;

/// Bytes of a guest byte stream one segment carries at most.
///
/// A stream has no record structure of its own, so the console gives it
/// one: it cuts at the last newline inside this bound, and at the bound
/// itself when the piece holds no newline. A console record can then
/// land between two of the guest's lines but never inside one, and the
/// transmit role is never held for longer than this many bytes on the
/// stream path.
const MAX_STREAM_SEGMENT_BYTES: usize = 512;

/// Segments the hand-off queue holds for the processor that owns the
/// port.
///
/// Only kernel records reach it, and the kernel's own producer is the
/// tracing subscriber, whose log queue is a quarter of this deep. A
/// full queue is therefore a kernel invariant violation rather than a
/// load condition, and is reported the way the log queue reports its
/// own.
const HANDOFF_SEGMENTS: usize = 1024;

/// Buffers the hand-off pool keeps for reuse.
const HANDOFF_POOL_SLOTS: usize = 64;

/// Capacity a pooled segment buffer starts with, and the capacity above
/// which it is dropped rather than kept, so one long record does not
/// pin an oversized buffer for the rest of the boot.
const SEGMENT_BUFFER_INITIAL_CAPACITY: usize = 256;
const SEGMENT_BUFFER_RETAINED_CAPACITY: usize = 4096;

/// A backend's access to the machine's debug UART.
///
/// A backend implements this on the port type itself and supplies
/// nothing but the way to reach it, which is why the trait carries no
/// receiver: the port is a machine-wide device, not per-processor
/// state, and the kernel asks for it from wherever it happens to run.
///
/// Reaching a port that the backend has not brought up yet is a
/// programming error, not a condition to report: the transport that
/// would carry the report *is* the port. An implementation panics.
pub trait DebugSerialAccess {
    /// The port the backend reaches its debug UART through.
    type Port: ByteSerial;

    /// The machine's debug UART.
    fn port() -> Self::Port;

    /// The console that owns the right to write to [`Self::port`].
    ///
    /// The transmit role and the hand-off queue behind it are state of
    /// one port, so they live beside that port in the backend that owns
    /// it rather than in a kernel-wide value. A kernel-wide one would
    /// make two ports share a role and a queue, and a record handed
    /// over for one of them could then be written to the other.
    fn console() -> &'static DebugConsole;

    /// Writes one runtime kernel console record over a faster secondary
    /// console transport (such as `virtio-console`) when one is online,
    /// returning `true` if transmitted or `false` to fall back to
    /// [`Self::port`].
    ///
    /// Early boot (until [`DebugSerialWriter::activate_fast_console`]), panic
    /// output, `[KDBG …]` stage/error markers, and guest serial RPC frames
    /// always use [`Self::port`].
    fn try_write_fast_console(_record: &[u8]) -> bool {
        false
    }
}

/// Drains what the debug UART has, up to `max_bytes`, into caller-owned
/// storage; leaves `buffer` empty when no byte is ready.
///
/// Monomorphised for one backend, this coerces to the [`SerialReader`]
/// the component host installs.
///
/// [`SerialReader`]: super::serial::SerialReader
pub fn read_debug_serial<Access: DebugSerialAccess>(buffer: &mut Vec<u8>, max_bytes: u32) {
    try_read_serial(&Access::port(), buffer, max_bytes);
}

/// The kernel's writer for the machine's debug UART, monomorphised for
/// one backend.
///
/// This is what the component host, the guest-facing services, the
/// kernel console and the backends pass around instead of a raw byte
/// writer, so there is no way to reach the port that does not go
/// through the console.
#[derive(Clone, Copy)]
pub struct DebugSerialWriter {
    emit: fn(&[u8]),
    emit_arguments: fn(fmt::Arguments<'_>),
    emit_arguments_uart: fn(fmt::Arguments<'_>),
    try_write: fn(&[u8]) -> bool,
    wait_for_input: fn() -> Notified<'static>,
    input_waiter: fn() -> NotifyWaiter,
    poll_input: fn(&mut Context<'_>, &mut NotifyWaiter) -> Poll<()>,
    transmit_signal: fn() -> &'static Notify,
    activate_fast_console: fn(),
}

impl DebugSerialWriter {
    /// The writer for the backend that reaches the port through
    /// `Access`.
    #[must_use]
    pub const fn of<Access: DebugSerialAccess>() -> Self {
        Self {
            emit: emit_segment::<Access>,
            emit_arguments: emit_arguments_segment::<Access>,
            emit_arguments_uart: emit_arguments_uart_segment::<Access>,
            try_write: try_write_segment::<Access>,
            wait_for_input: wait_for_input::<Access>,
            input_waiter: input_waiter::<Access>,
            poll_input: poll_input::<Access>,
            transmit_signal: transmit_signal::<Access>,
            activate_fast_console: activate_fast_console::<Access>,
        }
    }

    /// Hands one whole kernel record to the console.
    ///
    /// Never waits, so it is callable from an interrupt handler and
    /// from a bootstrap path that runs before the executor exists.
    pub fn emit(&self, record: &[u8]) {
        (self.emit)(record);
    }

    /// Hands one whole formatted kernel record to the console.
    ///
    /// `core::fmt` gives a sink one fragment per format piece, so the
    /// record is built in a pooled buffer first and reaches the port as
    /// a single segment.
    pub fn emit_fmt(&self, arguments: fmt::Arguments<'_>) {
        (self.emit_arguments)(arguments);
    }

    /// Hands one whole formatted kernel record directly to the platform UART
    /// (bypassing any runtime fast console transport), draining queued records
    /// first to preserve causal ordering.
    pub fn emit_fmt_uart(&self, arguments: fmt::Arguments<'_>) {
        (self.emit_arguments_uart)(arguments);
    }

    /// Enables the backend's secondary runtime fast console transport (such as
    /// `virtio-console`) for subsequent [`Self::emit`] and [`Self::emit_fmt`]
    /// calls once boot markers have reached the platform UART.
    pub fn activate_fast_console(&self) {
        (self.activate_fast_console)();
    }

    /// Writes one whole guest segment, reporting `false` when another
    /// processor owns the port.
    ///
    /// The caller is an async host function and waits on
    /// [`Self::wait_for_debug_serial_output_ready`] before trying
    /// again, so guest bytes are throttled by the device rather than
    /// buffered in kernel memory.
    #[must_use]
    pub fn try_write(&self, segment: &[u8]) -> bool {
        (self.try_write)(segment)
    }

    /// Writes as much of a guest byte stream as the console will take
    /// now, and reports how many bytes that was.
    ///
    /// Zero means another processor owns the port and the caller has to
    /// await [`Self::wait_for_debug_serial_output_ready`] and try
    /// again. A short count means the stream was cut at a line
    /// boundary, which is the granularity at which a console record
    /// may reach the wire between the guest's own lines.
    #[must_use]
    pub fn write_stream(&self, bytes: &[u8]) -> usize {
        let segment = stream_segment(bytes);
        if segment.is_empty() || self.try_write(segment) {
            segment.len()
        } else {
            0
        }
    }

    /// Arms a wait on the console's receive signal and returns it as a
    /// future.
    ///
    /// Create the future *before* testing the FIFO — it is armed on
    /// creation, so a byte that lands between the test and the `.await`
    /// still completes the wait. The loop this belongs to is: arm, try
    /// the read, return its bytes when it produced any, `wait.await`
    /// otherwise.
    ///
    /// Arming re-enables the UART's receive interrupt, which the
    /// handler masked when it last fired. A byte already waiting raises
    /// the line at once; whether its interrupt lands before or after the
    /// signal is sampled does not matter, because the FIFO test that
    /// follows the arm finds the byte either way — the handler never
    /// consumes bytes, it only signals. A byte that lands after the test
    /// is the case the sampled signal covers.
    pub fn wait_for_debug_serial_input(&self) -> Notified<'static> {
        (self.wait_for_input)()
    }

    /// Arms a wait on the console's transmit signal and returns it as a
    /// future.
    ///
    /// Same arm-before-test contract as
    /// [`Self::wait_for_debug_serial_input`]: create it before the
    /// `try_write`/`write_stream` that may report the port busy, then
    /// await it only on the busy path.
    pub fn wait_for_debug_serial_output_ready(&self) -> Notified<'static> {
        (self.transmit_signal)().notified()
    }

    /// A reusable waiter on the receive signal, for the poll form.
    ///
    /// Kept across polls by the caller — `poll` contexts such as the
    /// epoll wait targets — so the listener registration survives from
    /// one `poll_debug_serial_input` to the next instead of being
    /// dropped and re-armed each time. Re-enables the receive interrupt
    /// under the console's receive-mask lock after sampling the current
    /// broadcast generation.
    pub fn debug_serial_input_waiter(&self) -> NotifyWaiter {
        (self.input_waiter)()
    }

    /// A reusable waiter on the transmit signal, for the poll form.
    pub fn debug_serial_output_waiter(&self) -> NotifyWaiter {
        (self.transmit_signal)().waiter()
    }

    /// Polls the receive wait `waiter` keeps armed, completing when the
    /// console signals possible input.
    ///
    /// The caller arms before it tests — the waiter is built by
    /// [`Self::debug_serial_input_waiter`] ahead of the FIFO check it
    /// guards — exactly as the async form requires. Polling and
    /// re-enabling the hardware receive interrupt run atomically under
    /// the console's receive-mask lock so a parked waiter can never be
    /// left with hardware receive interrupts disabled.
    pub fn poll_debug_serial_input(
        &self,
        cx: &mut Context<'_>,
        waiter: &mut NotifyWaiter,
    ) -> Poll<()> {
        (self.poll_input)(cx, waiter)
    }

    /// Polls the transmit wait `waiter` keeps armed, completing when
    /// the console signals the port may take a segment.
    pub fn poll_debug_serial_output_ready(
        &self,
        cx: &mut Context<'_>,
        waiter: &mut NotifyWaiter,
    ) -> Poll<()> {
        (self.transmit_signal)().poll_notified(cx, waiter)
    }

    /// Writes one `[KDBG …]` stage marker as a single segment on the platform
    /// UART.
    ///
    /// The marker owns its line — it opens and closes with a newline —
    /// and the inspector's boot reader parses a whole line as one
    /// marker from the platform serial link, so it has to reach the UART
    /// indivisibly.
    pub fn emit_stage_marker(&self, stage: &str) {
        self.emit_fmt_uart(format_args!("\n[KDBG {stage}]\n"));
    }

    /// Writes one `[KDBG <label>: <message>]` error marker as a single
    /// segment on the platform UART, with the characters that would end the
    /// marker early replaced.
    pub fn emit_error_marker(&self, label: &str, message: impl fmt::Display) {
        self.emit_fmt_uart(format_args!(
            "\n[KDBG {label}: {message}]\n",
            message = MarkerText(message)
        ));
    }
}

/// One console message with the characters that would end a marker
/// early replaced: a newline would close its line and a `]` would close
/// the marker itself.
struct MarkerText<Message>(Message);

impl<Message: fmt::Display> fmt::Display for MarkerText<Message> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(MarkerEscape { formatter }, "{}", self.0)
    }
}

/// Escapes as it goes, so the message never has to be gathered into a
/// buffer of its own before it is rendered into the marker's.
struct MarkerEscape<'a, 'b> {
    formatter: &'a mut fmt::Formatter<'b>,
}

impl Write for MarkerEscape<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for character in text.chars() {
            let rendered = match character {
                '\n' | '\r' => ' ',
                ']' => ')',
                other => other,
            };
            self.formatter.write_char(rendered)?;
        }
        Ok(())
    }
}

fn emit_segment<Access: DebugSerialAccess>(record: &[u8]) {
    Access::console().emit_with_fast(&Access::port(), record, Access::try_write_fast_console);
}

fn emit_arguments_segment<Access: DebugSerialAccess>(arguments: fmt::Arguments<'_>) {
    let console = Access::console();
    console.with_segment_buffer(|buffer| {
        let mut record = SegmentWriter { buffer };
        record
            .write_fmt(arguments)
            .expect("a segment buffer never fails to take a formatted record");
        console.emit_with_fast(&Access::port(), buffer, Access::try_write_fast_console);
    });
}

fn emit_arguments_uart_segment<Access: DebugSerialAccess>(arguments: fmt::Arguments<'_>) {
    let console = Access::console();
    console.with_segment_buffer(|buffer| {
        let mut record = SegmentWriter { buffer };
        record
            .write_fmt(arguments)
            .expect("a segment buffer never fails to take a formatted record");
        console.emit_uart(&Access::port(), buffer, Access::try_write_fast_console);
    });
}

fn try_write_segment<Access: DebugSerialAccess>(segment: &[u8]) -> bool {
    Access::console().try_write_with_fast(&Access::port(), segment, Access::try_write_fast_console)
}

fn wait_for_input<Access: DebugSerialAccess>() -> Notified<'static> {
    Access::console().wait_for_input(&Access::port())
}

fn input_waiter<Access: DebugSerialAccess>() -> NotifyWaiter {
    Access::console().input_waiter(&Access::port())
}

fn poll_input<Access: DebugSerialAccess>(
    cx: &mut Context<'_>,
    waiter: &mut NotifyWaiter,
) -> Poll<()> {
    Access::console().poll_input(&Access::port(), cx, waiter)
}

fn transmit_signal<Access: DebugSerialAccess>() -> &'static Notify {
    Access::console().transmit_signal()
}

fn activate_fast_console<Access: DebugSerialAccess>() {
    Access::console().activate_fast_console();
}

/// The piece of a guest byte stream the console takes as one segment.
fn stream_segment(bytes: &[u8]) -> &[u8] {
    if bytes.len() <= MAX_STREAM_SEGMENT_BYTES {
        return bytes;
    }
    let head = &bytes[..MAX_STREAM_SEGMENT_BYTES];
    match head.iter().rposition(|byte| *byte == b'\n') {
        Some(end) => &head[..=end],
        None => head,
    }
}

/// The owner of one debug UART.
///
/// The port is passed in rather than held, because the backend's
/// accessor is receiver-less and because a test drives this over its
/// own recording sink. What the console owns is not the value but the
/// right to write to it: no other code path calls `write_bytes` on the
/// debug port.
pub struct DebugConsole {
    /// Set by the processor that owns the port right now.
    transmitting: AtomicBool,
    /// Enabled once `[KDBG run:begin]` has reached the platform UART so runtime
    /// kernel records may route through a faster secondary console transport.
    fast_console_enabled: AtomicBool,
    /// Built the first time a processor loses the race for the port; a
    /// machine whose console is never contended never allocates it.
    handoff: Once<Handoff>,
    /// Serialises hardware receive-interrupt mask updates (`IMSC` / `IER`)
    /// with `receive` broadcast generation sampling and signalling across
    /// processors.
    rx_irq_lock: crate::memory::IrqSafeMutex<()>,
    /// Raised when the UART's receive path may hold a byte: the
    /// backend's receive interrupt raises it through
    /// [`DebugSerialInterrupt`], and input waiters park on it between
    /// FIFO checks.
    receive: Notify,
    /// Raised when the port may take a segment: the console raises it
    /// on every transmit-role release, which is what wakes a writer
    /// whose `try_write` lost the race.
    transmit: Notify,
}

struct Handoff {
    queue: ConcurrentQueue<ReusableObject<Vec<u8>>>,
    buffers: Pool<Vec<u8>>,
}

impl Handoff {
    fn new() -> Self {
        Self {
            queue: ConcurrentQueue::bounded(HANDOFF_SEGMENTS),
            buffers: Pool::bounded(HANDOFF_POOL_SLOTS, new_segment_buffer, reset_segment_buffer),
        }
    }
}

impl Default for DebugConsole {
    fn default() -> Self {
        Self::new()
    }
}

impl DebugConsole {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            transmitting: AtomicBool::new(false),
            fast_console_enabled: AtomicBool::new(false),
            handoff: Once::new(),
            rx_irq_lock: crate::memory::IrqSafeMutex::new(()),
            receive: Notify::new(),
            transmit: Notify::new(),
        }
    }

    /// Enables routing runtime kernel console records through the backend's
    /// fast console transport once boot markers have reached the platform UART.
    pub fn activate_fast_console(&self) {
        self.fast_console_enabled.store(true, Ordering::Release);
    }

    /// Returns whether runtime fast-console routing has been activated.
    #[must_use]
    pub fn is_fast_console_enabled(&self) -> bool {
        self.fast_console_enabled.load(Ordering::Acquire)
    }

    /// The signal raised when the debug UART's receive path may hold a
    /// byte.
    ///
    /// Async callers reach it through
    /// [`DebugSerialWriter::wait_for_debug_serial_input`], which also
    /// re-enables the receive interrupt; the accessor exists for a host
    /// backend whose reader thread stands in for that interrupt.
    pub fn receive_signal(&self) -> &Notify {
        &self.receive
    }

    /// Arms an async wait on the receive signal before unmasking the
    /// port's hardware receive interrupt under [`Self::rx_irq_lock`].
    pub fn wait_for_input(&'static self, port: &impl ByteSerial) -> Notified<'static> {
        self.rx_irq_lock.with(|()| {
            let wait = self.receive.notified();
            port.enable_receive_interrupt();
            wait
        })
    }

    /// Arms a reusable receive waiter before unmasking the port's
    /// hardware receive interrupt under [`Self::rx_irq_lock`].
    pub fn input_waiter(&self, port: &impl ByteSerial) -> NotifyWaiter {
        self.rx_irq_lock.with(|()| {
            let waiter = self.receive.waiter();
            port.enable_receive_interrupt();
            waiter
        })
    }

    /// Polls `waiter` and re-arms the port's hardware receive interrupt
    /// atomically under [`Self::rx_irq_lock`].
    pub fn poll_input(
        &self,
        port: &impl ByteSerial,
        cx: &mut Context<'_>,
        waiter: &mut NotifyWaiter,
    ) -> Poll<()> {
        self.rx_irq_lock.with(|()| {
            let poll = self.receive.poll_notified(cx, waiter);
            port.enable_receive_interrupt();
            poll
        })
    }

    /// Masks the port's hardware receive interrupt and broadcasts the
    /// receive signal atomically under [`Self::rx_irq_lock`].
    pub fn handle_receive_interrupt(&self, port: &impl ByteSerial) {
        self.rx_irq_lock.with(|()| {
            port.disable_receive_interrupt();
            self.receive.notify_all();
        });
    }

    /// The signal raised when the debug UART may take a segment.
    ///
    /// Raised here on every transmit-role release.
    pub fn transmit_signal(&self) -> &Notify {
        &self.transmit
    }

    /// Builds the interrupt handler a backend registers on the UART's
    /// receive interrupt source through
    /// [`ExternalInterruptRoutes::set_debug_serial`].
    ///
    /// `Access` is the backend's own [`DebugSerialAccess`]: the handler
    /// masks the port's receive interrupt through it and raises this
    /// console's receive signal. It allocates nothing and takes no lock
    /// beyond [`Self::rx_irq_lock`] and the ones [`Notify`] already holds.
    ///
    /// [`ExternalInterruptRoutes::set_debug_serial`]: super::interrupts::ExternalInterruptRoutes::set_debug_serial
    pub fn interrupt_handler<Access: DebugSerialAccess>(
        &'static self,
    ) -> DebugSerialInterrupt<Access> {
        DebugSerialInterrupt::new(self)
    }

    /// Hands one whole kernel record to the port without ever waiting.
    pub fn emit(&self, port: &impl ByteSerial, record: &[u8]) {
        self.emit_with_fast(port, record, |_| false);
    }

    /// Hands one whole kernel record to the active console transport (`fast`
    /// once [`Self::activate_fast_console`] has been called, else `port`)
    /// without ever waiting on another processor.
    pub fn emit_with_fast(&self, port: &impl ByteSerial, record: &[u8], fast: fn(&[u8]) -> bool) {
        if self.take_port() {
            // Anything queued before this record goes first, so a
            // record never overtakes one that was already waiting.
            self.drain_with_fast(port, fast);
            self.write_record(port, record, fast);
            self.drain_with_fast(port, fast);
            self.release_port();
        } else {
            self.hand_over(record);
        }
        self.pump_with_fast(port, fast);
    }

    /// Writes one whole kernel record directly to `port` (bypassing `fast`),
    /// draining any earlier queued records first to preserve causal ordering.
    pub fn emit_uart(&self, port: &impl ByteSerial, record: &[u8], fast: fn(&[u8]) -> bool) {
        if self.take_port() {
            self.drain_with_fast(port, fast);
            port.write_bytes(record);
            self.drain_with_fast(port, fast);
            self.release_port();
            self.pump_with_fast(port, fast);
            return;
        }
        // Another processor owns the console role; spin briefly until it
        // releases so a stage/error marker never gets redirected to `fast` via
        // the hand-off queue.
        loop {
            if self.take_port() {
                self.drain_with_fast(port, fast);
                port.write_bytes(record);
                self.drain_with_fast(port, fast);
                self.release_port();
                self.pump_with_fast(port, fast);
                return;
            }
            core::hint::spin_loop();
        }
    }

    /// Writes one whole guest segment to `port`, or reports that the port is
    /// busy.
    #[must_use]
    pub fn try_write(&self, port: &impl ByteSerial, segment: &[u8]) -> bool {
        self.try_write_with_fast(port, segment, |_| false)
    }

    /// Writes one whole guest segment to `port` while draining queued kernel
    /// records through `fast` when active, or reports that the port is busy.
    #[must_use]
    pub fn try_write_with_fast(
        &self,
        port: &impl ByteSerial,
        segment: &[u8],
        fast: fn(&[u8]) -> bool,
    ) -> bool {
        if !self.take_port() {
            return false;
        }
        self.drain_with_fast(port, fast);
        port.write_bytes(segment);
        self.drain_with_fast(port, fast);
        self.release_port();
        self.pump_with_fast(port, fast);
        true
    }

    /// Runs `build` over a pooled segment buffer.
    fn with_segment_buffer<Built>(&self, build: impl FnOnce(&mut Vec<u8>) -> Built) -> Built {
        let mut buffer = self.handoff().buffers.get_owned();
        build(&mut buffer)
    }

    fn handoff(&self) -> &Handoff {
        self.handoff.call_once(Handoff::new)
    }

    fn take_port(&self) -> bool {
        self.transmitting
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn release_port(&self) {
        self.transmitting.store(false, Ordering::Release);
        // A writer parked on the transmit signal may take the port now.
        self.transmit.notify_all();
    }

    fn hand_over(&self, record: &[u8]) {
        let handoff = self.handoff();
        let mut buffer = handoff.buffers.get_owned();
        buffer.extend_from_slice(record);
        match handoff.queue.push(buffer) {
            Ok(()) => {}
            Err(PushError::Full(_)) => panic!(
                "debug console hand-off capacity {HANDOFF_SEGMENTS} exhausted while another processor owned the port"
            ),
            Err(PushError::Closed(_)) => {
                panic!("the debug console hand-off queue was closed unexpectedly")
            }
        }
    }

    fn write_record(&self, port: &impl ByteSerial, record: &[u8], fast: fn(&[u8]) -> bool) {
        if self.fast_console_enabled.load(Ordering::Acquire) && fast(record) {
            return;
        }
        port.write_bytes(record);
    }

    /// Takes the port and writes whatever is queued, until the queue is
    /// empty or another processor owns the port.
    ///
    /// This is what closes the race between a processor that queued a
    /// segment and one that released the port a moment earlier without
    /// having seen it.
    fn pump_with_fast(&self, port: &impl ByteSerial, fast: fn(&[u8]) -> bool) {
        loop {
            if self.handoff_is_empty() {
                return;
            }
            if !self.take_port() {
                // Whoever owns the port drains what is queued before it
                // releases, and comes back through here afterwards.
                return;
            }
            self.drain_with_fast(port, fast);
            self.release_port();
        }
    }

    fn handoff_is_empty(&self) -> bool {
        self.handoff
            .get()
            .is_none_or(|handoff| handoff.queue.is_empty())
    }

    /// Writes every queued segment. The caller owns the port.
    fn drain_with_fast(&self, port: &impl ByteSerial, fast: fn(&[u8]) -> bool) {
        let Some(handoff) = self.handoff.get() else {
            return;
        };
        loop {
            match handoff.queue.pop() {
                Ok(segment) => self.write_record(port, &segment, fast),
                Err(PopError::Empty | PopError::Closed) => return,
            }
        }
    }
}

/// The debug-UART receive interrupt handler a backend installs through
/// [`ExternalInterruptRoutes::set_debug_serial`].
///
/// Build it with [`DebugConsole::interrupt_handler`]. It runs in
/// interrupt context: it masks the port's receive interrupt through
/// `Access` — the bytes stay in the device for the waiting task, and a
/// level-triggered line must not re-raise until that task has taken
/// them — then raises the console's receive signal. The waiter
/// re-enables the interrupt when it arms. Nothing here allocates or
/// takes a lock beyond the interrupt-safe ones `Notify::notify_all`
/// already touches.
///
/// [`ExternalInterruptRoutes::set_debug_serial`]: super::interrupts::ExternalInterruptRoutes::set_debug_serial
pub struct DebugSerialInterrupt<Access> {
    console: &'static DebugConsole,
    access: core::marker::PhantomData<Access>,
}

impl<Access: DebugSerialAccess> DebugSerialInterrupt<Access> {
    const fn new(console: &'static DebugConsole) -> Self {
        Self {
            console,
            access: core::marker::PhantomData,
        }
    }
}

impl<Access: DebugSerialAccess> ExternalInterruptHandler for DebugSerialInterrupt<Access> {
    fn handle_interrupt(&self) {
        self.console.handle_receive_interrupt(&Access::port());
    }
}

/// A `core::fmt` sink that gathers a whole record before it is emitted.
struct SegmentWriter<'a> {
    buffer: &'a mut Vec<u8>,
}

impl Write for SegmentWriter<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.buffer.extend_from_slice(text.as_bytes());
        Ok(())
    }
}

fn new_segment_buffer() -> Vec<u8> {
    Vec::with_capacity(SEGMENT_BUFFER_INITIAL_CAPACITY)
}

fn reset_segment_buffer(buffer: &mut Vec<u8>) {
    if buffer.capacity() > SEGMENT_BUFFER_RETAINED_CAPACITY {
        *buffer = new_segment_buffer();
    } else {
        buffer.clear();
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, Ordering};
    use core::task::Context;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use helios_hal::serial::ByteSerial;

    use super::{DebugConsole, MAX_STREAM_SEGMENT_BYTES, stream_segment};
    use crate::ExternalInterruptHandler;

    /// The RPC frame header the inspector scans for, byte for byte as
    /// `helios-inspector-protocol` writes it. The point of the test is
    /// that a frame reaches the host whole, so it is built here the way
    /// the wire carries it rather than described.
    const FRAME_MAGIC: [u8; 8] = [0xff, 0x00, b'H', b'R', b'P', b'C', 0xaa, 0x55];
    const FRAME_PAYLOAD_BYTES: usize = 64;
    const FRAMES_PER_WRITER: usize = 64;
    const RECORDS_PER_WRITER: usize = 256;
    const CONSOLE_RECORD: &[u8] = b"INFO [helios_kernel::memory::balloon] reporting started\n";

    /// A sink shaped like the UART the backends write to: one byte at a
    /// time, with a yield between bytes, so a writer that did not own
    /// the port is split by whoever does.
    #[derive(Default)]
    struct RecordingSink {
        bytes: Mutex<Vec<u8>>,
    }

    impl RecordingSink {
        fn taken(&self) -> Vec<u8> {
            self.bytes
                .lock()
                .expect("the recording sink was poisoned")
                .clone()
        }
    }

    impl ByteSerial for RecordingSink {
        fn try_read_byte(&self) -> Option<u8> {
            None
        }

        fn write_bytes(&self, bytes: &[u8]) {
            for &byte in bytes {
                self.bytes
                    .lock()
                    .expect("the recording sink was poisoned")
                    .push(byte);
                thread::yield_now();
            }
        }

        fn enable_receive_interrupt(&self) {}

        fn disable_receive_interrupt(&self) {}
    }

    /// One RPC frame as the guest's transport hands it over: the magic,
    /// the little-endian payload length, then the payload.
    fn frame(writer: u8, index: usize) -> Vec<u8> {
        let payload: Vec<u8> = (0..FRAME_PAYLOAD_BYTES)
            .map(|offset| (offset as u8) ^ writer)
            .collect();
        let mut frame = Vec::from(FRAME_MAGIC);
        frame.extend_from_slice(
            &u32::try_from(payload.len())
                .expect("the test payload fits a u32")
                .to_le_bytes(),
        );
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&index.to_le_bytes());
        frame
    }

    /// Frames the sink's bytes the way the host's `sync_to_frame` does:
    /// scan for the magic, take the length, take that many bytes.
    fn frames_on_the_wire(bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        let mut offset = 0;
        while offset + FRAME_MAGIC.len() + 4 <= bytes.len() {
            if bytes[offset..offset + FRAME_MAGIC.len()] != FRAME_MAGIC {
                offset += 1;
                continue;
            }
            let header = offset + FRAME_MAGIC.len();
            let mut length = [0_u8; 4];
            length.copy_from_slice(&bytes[header..header + 4]);
            let length = u32::from_le_bytes(length) as usize;
            assert_eq!(
                length, FRAME_PAYLOAD_BYTES,
                "a console record landed inside a frame header"
            );
            let end = header + 4 + length + size_of::<usize>();
            assert!(end <= bytes.len(), "a frame was cut short on the wire");
            frames.push(bytes[offset..end].to_vec());
            offset = end;
        }
        frames
    }

    /// Regression for #103: a console record emitted by one processor
    /// must not land inside an RPC frame another is writing.
    ///
    /// The writers are the two real ones — the kernel console, which
    /// hands its record over rather than waiting, and the debugger's
    /// transport, which retries until it owns the port — over a sink
    /// that yields between bytes, so every byte is an interleaving
    /// point.
    #[test]
    fn a_frame_and_a_console_record_never_interleave() {
        let console = Arc::new(DebugConsole::new());
        let sink = Arc::new(RecordingSink::default());

        let writers: Vec<_> = [1_u8, 2]
            .into_iter()
            .map(|writer| {
                let console = console.clone();
                let sink = sink.clone();
                thread::spawn(move || {
                    for index in 0..FRAMES_PER_WRITER {
                        let frame = frame(writer, index);
                        while !console.try_write(&*sink, &frame) {
                            thread::yield_now();
                        }
                    }
                })
            })
            .collect();
        let records = {
            let console = console.clone();
            let sink = sink.clone();
            thread::spawn(move || {
                for _ in 0..RECORDS_PER_WRITER {
                    console.emit(&*sink, CONSOLE_RECORD);
                    thread::yield_now();
                }
            })
        };
        for writer in writers {
            writer.join().expect("a frame writer panicked");
        }
        records.join().expect("the console record writer panicked");
        // Nothing is left behind in the hand-off queue.
        console.emit(&*sink, b"");

        let taken = sink.taken();
        let framed = frames_on_the_wire(&taken);
        assert_eq!(framed.len(), FRAMES_PER_WRITER * 2);
        for writer in [1_u8, 2] {
            for index in 0..FRAMES_PER_WRITER {
                assert!(
                    framed.contains(&frame(writer, index)),
                    "frame {index} from writer {writer} did not reach the wire whole"
                );
            }
        }

        let records = taken
            .windows(CONSOLE_RECORD.len())
            .filter(|window| *window == CONSOLE_RECORD)
            .count();
        assert_eq!(
            records, RECORDS_PER_WRITER,
            "a console record was split by a frame"
        );
    }

    #[test]
    fn a_short_stream_is_one_segment() {
        assert_eq!(stream_segment(b"hello\n"), b"hello\n");
    }

    #[test]
    fn a_long_stream_is_cut_at_its_last_line_within_the_bound() {
        let mut bytes = vec![b'a'; MAX_STREAM_SEGMENT_BYTES - 4];
        bytes.push(b'\n');
        bytes.extend_from_slice(&[b'b'; 16]);
        let segment = stream_segment(&bytes);
        assert_eq!(segment.len(), MAX_STREAM_SEGMENT_BYTES - 3);
        assert_eq!(segment.last(), Some(&b'\n'));
    }

    #[test]
    fn a_long_stream_without_a_line_is_cut_at_the_bound() {
        let bytes = vec![b'a'; MAX_STREAM_SEGMENT_BYTES * 2];
        assert_eq!(stream_segment(&bytes).len(), MAX_STREAM_SEGMENT_BYTES);
    }

    /// A UART stand-in whose receive FIFO the test drives by hand, the
    /// way the interrupt handler's status read would find it.
    struct WaitPort {
        fifo: Mutex<alloc::collections::VecDeque<u8>>,
        /// The receive-interrupt mask bit, as the handler and the
        /// waiters toggle it.
        receive_interrupt_enabled: AtomicBool,
    }

    impl WaitPort {
        const fn new() -> Self {
            Self {
                fifo: Mutex::new(alloc::collections::VecDeque::new()),
                receive_interrupt_enabled: AtomicBool::new(false),
            }
        }

        fn receive_interrupt_enabled(&self) -> bool {
            self.receive_interrupt_enabled.load(Ordering::Acquire)
        }

        /// A byte the UART received: pushed by the test where the
        /// interrupt would land it.
        fn push(&'static self, byte: u8) {
            self.fifo
                .lock()
                .expect("the wait-test FIFO was poisoned")
                .push_back(byte);
        }
    }

    impl ByteSerial for &'static WaitPort {
        fn try_read_byte(&self) -> Option<u8> {
            self.fifo
                .lock()
                .expect("the wait-test FIFO was poisoned")
                .pop_front()
        }

        fn write_bytes(&self, _bytes: &[u8]) {}

        fn enable_receive_interrupt(&self) {
            self.receive_interrupt_enabled
                .store(true, Ordering::Release);
        }

        fn disable_receive_interrupt(&self) {
            self.receive_interrupt_enabled
                .store(false, Ordering::Release);
        }
    }

    /// The read loop every serial-input caller runs: arm the wait, try
    /// the port, return its bytes, park on the signal when it was
    /// empty.
    async fn read_chunk<Access: super::DebugSerialAccess>(
        writer: super::DebugSerialWriter,
    ) -> Vec<u8> {
        loop {
            let wait = writer.wait_for_debug_serial_input();
            let mut bytes = Vec::new();
            super::read_debug_serial::<Access>(&mut bytes, 16);
            if !bytes.is_empty() {
                return bytes;
            }
            wait.await;
        }
    }

    struct WaitAccessA;
    static WAIT_CONSOLE_A: DebugConsole = DebugConsole::new();
    static WAIT_PORT_A: WaitPort = WaitPort::new();

    impl super::DebugSerialAccess for WaitAccessA {
        type Port = &'static WaitPort;

        fn port() -> &'static WaitPort {
            &WAIT_PORT_A
        }

        fn console() -> &'static DebugConsole {
            &WAIT_CONSOLE_A
        }
    }

    /// A byte that lands after the wait was armed but before it was
    /// awaited is not lost: the armed wait samples the broadcast
    /// generation at creation, so the interrupt's `notify_all` between
    /// the empty test and the park still completes it.
    #[test]
    fn a_byte_arriving_between_the_test_and_the_park_is_not_lost() {
        let writer = super::DebugSerialWriter::of::<WaitAccessA>();
        let wait = writer.wait_for_debug_serial_input();
        let mut bytes = Vec::new();
        super::read_debug_serial::<WaitAccessA>(&mut bytes, 16);
        assert!(bytes.is_empty());
        // The UART delivers the byte and its interrupt fires here.
        WAIT_PORT_A.push(b'x');
        WAIT_CONSOLE_A.receive_signal().notify_all();

        futures_lite::future::block_on(wait);

        assert_eq!(
            futures_lite::future::block_on(read_chunk::<WaitAccessA>(writer)),
            b"x"
        );
    }

    struct WaitAccessB;
    static WAIT_CONSOLE_B: DebugConsole = DebugConsole::new();
    static WAIT_PORT_B: WaitPort = WaitPort::new();

    impl super::DebugSerialAccess for WaitAccessB {
        type Port = &'static WaitPort;

        fn port() -> &'static WaitPort {
            &WAIT_PORT_B
        }

        fn console() -> &'static DebugConsole {
            &WAIT_CONSOLE_B
        }
    }

    /// A `notify_all` that finds an empty FIFO wakes the reader into
    /// one more test and a fresh park — never an empty-handed return.
    #[test]
    fn a_spurious_receive_notify_parks_the_reader_again() {
        let writer = super::DebugSerialWriter::of::<WaitAccessB>();
        let mut read = core::pin::pin!(read_chunk::<WaitAccessB>(writer));
        // FIFO empty: the read parks on the receive signal.
        assert!(
            futures_lite::future::block_on(futures_lite::future::poll_once(read.as_mut()))
                .is_none()
        );
        // The stray broadcast: nothing arrived on the UART, so the woken
        // reader re-tests, finds the FIFO still empty, and parks again.
        WAIT_CONSOLE_B.receive_signal().notify_all();
        assert!(
            futures_lite::future::block_on(futures_lite::future::poll_once(read.as_mut()))
                .is_none()
        );

        WAIT_PORT_B.push(b'y');
        WAIT_CONSOLE_B.receive_signal().notify_all();
        assert_eq!(futures_lite::future::block_on(read), b"y");
    }

    struct WaitAccessC;
    static WAIT_CONSOLE_C: DebugConsole = DebugConsole::new();
    static WAIT_PORT_C: WaitPort = WaitPort::new();

    impl super::DebugSerialAccess for WaitAccessC {
        type Port = &'static WaitPort;

        fn port() -> &'static WaitPort {
            &WAIT_PORT_C
        }

        fn console() -> &'static DebugConsole {
            &WAIT_CONSOLE_C
        }
    }

    /// The handler masks the port's receive interrupt before it signals,
    /// and every way of arming a wait — the future, the reusable waiter,
    /// a parking poll — re-enables it, so a level-triggered line is quiet
    /// between the interrupt and the drain and live again before the
    /// reader parks.
    #[test]
    fn the_handler_masks_the_receive_line_and_arming_re_enables_it() {
        let writer = super::DebugSerialWriter::of::<WaitAccessC>();
        let handler = WAIT_CONSOLE_C.interrupt_handler::<WaitAccessC>();

        let wait = writer.wait_for_debug_serial_input();
        assert!(WAIT_PORT_C.receive_interrupt_enabled());

        handler.handle_interrupt();
        assert!(!WAIT_PORT_C.receive_interrupt_enabled());
        // The signal the handler raised completes the wait that was
        // armed before it fired.
        futures_lite::future::block_on(wait);

        let mut waiter = writer.debug_serial_input_waiter();
        assert!(WAIT_PORT_C.receive_interrupt_enabled());

        handler.handle_interrupt();
        assert!(!WAIT_PORT_C.receive_interrupt_enabled());
        // The waiter observes that broadcast, and the poll that parks
        // afterwards re-arms the line.
        let waker = futures_lite::future::block_on(async {
            core::future::poll_fn(|cx| core::task::Poll::Ready(cx.waker().clone())).await
        });
        let mut cx = Context::from_waker(&waker);
        assert!(
            writer
                .poll_debug_serial_input(&mut cx, &mut waiter)
                .is_ready()
        );
        assert!(WAIT_PORT_C.receive_interrupt_enabled());
        (&WAIT_PORT_C).disable_receive_interrupt();
        assert!(
            writer
                .poll_debug_serial_input(&mut cx, &mut waiter)
                .is_pending()
        );
        assert!(WAIT_PORT_C.receive_interrupt_enabled());
    }

    struct WaitAccessD;
    static WAIT_CONSOLE_D: DebugConsole = DebugConsole::new();
    static WAIT_PORT_D: WaitPort = WaitPort::new();

    impl super::DebugSerialAccess for WaitAccessD {
        type Port = &'static WaitPort;

        fn port() -> &'static WaitPort {
            &WAIT_PORT_D
        }

        fn console() -> &'static DebugConsole {
            &WAIT_CONSOLE_D
        }
    }

    /// Regression for #1314: an in-flight receive interrupt on CPU 0 running
    /// concurrently with `wait_for_debug_serial_input` on a worker processor
    /// must never leave a parked waiter (`Poll::Pending`) with hardware
    /// receive interrupts masked (`receive_interrupt_enabled == false`).
    #[test]
    fn concurrent_interrupt_masking_never_leaves_a_parked_waiter_masked() {
        let stop = Arc::new(AtomicBool::new(false));
        let irq_stop = Arc::clone(&stop);
        let irq_thread = thread::spawn(move || {
            let handler = WAIT_CONSOLE_D.interrupt_handler::<WaitAccessD>();
            while !irq_stop.load(Ordering::Relaxed) {
                handler.handle_interrupt();
                thread::yield_now();
            }
        });

        let writer = super::DebugSerialWriter::of::<WaitAccessD>();
        let waker = core::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        for _ in 0..8_000 {
            let mut wait = core::pin::pin!(writer.wait_for_debug_serial_input());
            let mut bytes = Vec::new();
            super::read_debug_serial::<WaitAccessD>(&mut bytes, 16);
            assert!(bytes.is_empty());
            if core::future::Future::poll(wait.as_mut(), &mut cx).is_pending() {
                // Sample under `rx_irq_lock` so we observe the coherent state
                // right after `poll` decided to park unless a *subsequent*
                // interrupt arrived and woke `wait` (making a re-poll Ready).
                let masked = WAIT_CONSOLE_D
                    .rx_irq_lock
                    .with(|()| !WAIT_PORT_D.receive_interrupt_enabled());
                if masked {
                    assert!(
                        core::future::Future::poll(wait.as_mut(), &mut cx).is_ready(),
                        "waiter parked in Poll::Pending with hardware receive interrupt masked \
                         and no wake notification to unpark it",
                    );
                }
            }
        }

        stop.store(true, Ordering::Release);
        irq_thread.join().expect("interrupt thread panicked");
    }

    #[test]
    fn fast_console_routes_runtime_emit_after_activation_and_keeps_markers_and_rpc_on_uart() {
        static FAST_CONSOLE: DebugConsole = DebugConsole::new();
        static UART_SEGMENTS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
        static FAST_SEGMENTS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
        static FAST_ONLINE: AtomicBool = AtomicBool::new(true);

        struct SplitPort;
        impl ByteSerial for SplitPort {
            fn try_read_byte(&self) -> Option<u8> {
                None
            }

            fn write_bytes(&self, bytes: &[u8]) {
                UART_SEGMENTS.lock().unwrap().push(bytes.to_vec());
            }

            fn enable_receive_interrupt(&self) {}

            fn disable_receive_interrupt(&self) {}
        }

        struct SplitAccess;
        impl super::DebugSerialAccess for SplitAccess {
            type Port = SplitPort;

            fn port() -> SplitPort {
                SplitPort
            }

            fn console() -> &'static DebugConsole {
                &FAST_CONSOLE
            }

            fn try_write_fast_console(record: &[u8]) -> bool {
                if !FAST_ONLINE.load(Ordering::Acquire) {
                    return false;
                }
                FAST_SEGMENTS.lock().unwrap().push(record.to_vec());
                true
            }
        }

        let writer = super::DebugSerialWriter::of::<SplitAccess>();

        // Before `activate_fast_console`, everything stays on the platform UART.
        writer.emit(b"early-boot\n");
        writer.emit_stage_marker("run:begin");
        assert!(FAST_SEGMENTS.lock().unwrap().is_empty());
        assert_eq!(
            *UART_SEGMENTS.lock().unwrap(),
            vec![b"early-boot\n".to_vec(), b"\n[KDBG run:begin]\n".to_vec()]
        );

        // After activation, runtime `emit` routes to fast console while stage
        // markers and guest `try_write` RPC frames stay on the platform UART.
        writer.activate_fast_console();
        assert!(FAST_CONSOLE.is_fast_console_enabled());
        writer.emit(b"audit-1\n");
        writer.emit_stage_marker("resume:ok");
        assert!(writer.try_write(b"rpc-frame"));
        assert_eq!(*FAST_SEGMENTS.lock().unwrap(), vec![b"audit-1\n".to_vec()]);
        assert_eq!(
            UART_SEGMENTS.lock().unwrap()[2..],
            [b"\n[KDBG resume:ok]\n".to_vec(), b"rpc-frame".to_vec()]
        );

        // When the fast console goes offline (e.g. hibernate quiesce), `emit`
        // falls back transparently to the platform UART.
        FAST_ONLINE.store(false, Ordering::Release);
        writer.emit(b"hibernate-resume\n");
        assert_eq!(
            UART_SEGMENTS.lock().unwrap().last().map(Vec::as_slice),
            Some(b"hibernate-resume\n".as_slice())
        );
    }
}
