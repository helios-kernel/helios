//! The kernel's console subscriber and its gated diagnostic targets.
//!
//! This file publishes the diagnostics layer's two linkage contracts:
//! the subscriber install in `init_logger`
//! (`tracing::subscriber::set_global_default`), and
//! [`DIAGNOSTIC_TARGETS`] — the file's only mutable global — the
//! registry of session-gated diagnostic targets. A runtime flip under
//! `tracing`'s `enabled(&self)` API needs a globally reachable flag:
//! `set_gated_target` cannot downcast the installed dispatch back to
//! `KernelConsoleSubscriber` because its `Console` parameter is
//! erased at install, so each module that owns a gated target
//! declares one `DiagnosticTarget` static (e.g.
//! `crate::exec::phases::GATE`) and the registry consults those.

extern crate alloc;

use alloc::string::String;
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};

use arrayvec::ArrayString;
use concurrent_queue::{ConcurrentQueue, PopError, PushError};
use nu_ansi_term::{Color, Style};
use objectpool::{Pool, ReusableObject};
use tracing::Subscriber;
use tracing::subscriber::Interest;

const LOG_BUFFER_INITIAL_CAPACITY: usize = 256;
const LOG_BUFFER_RETAINED_CAPACITY: usize = 4096;
const LOG_BUFFER_POOL_SLOTS: usize = 64;
const LOG_QUEUE_CAPACITY: usize = LOG_BUFFER_POOL_SLOTS * 4;
/// Stack buffer capacity for the drop-report notice emitted by the flusher.
/// The formatted notice is at most ~175 bytes even with `u64::MAX` counts.
const DROP_NOTICE_CAPACITY: usize = 256;

pub struct KernelConsoleSubscriber<Console> {
    // The `flushing` flag serializes all writes into this single console value,
    // so we do not need an additional spinlock here.
    console: UnsafeCell<Console>,
    queue: ConcurrentQueue<ReusableObject<String>>,
    buffers: Pool<String>,
    flushing: AtomicBool,
    next_span_id: AtomicU64,
    /// Cumulative number of tracing events dropped because `queue` was full.
    dropped_total: AtomicU64,
    /// Value of `dropped_total` last reported to `console` by the active flusher.
    dropped_reported: AtomicU64,
}

/// A kernel diagnostic target the console filter holds off until a
/// session enables it by name through `helios:system/tracing`.
///
/// Registration is static so the subscriber can consult it without
/// allocation: a module that owns a gated target declares one
/// `DiagnosticTarget` and lists it in [`DIAGNOSTIC_TARGETS`], and a
/// name no module registered is refused rather than silently matching
/// nothing.
pub(crate) struct DiagnosticTarget {
    name: &'static str,
    enabled: AtomicBool,
}

impl DiagnosticTarget {
    pub(crate) const fn new(name: &'static str) -> Self {
        Self {
            name,
            enabled: AtomicBool::new(false),
        }
    }

    /// The `tracing` target string this gate answers to.
    #[cfg(test)]
    pub(crate) fn name(&self) -> &'static str {
        self.name
    }
}

/// Every diagnostic target the kernel gates behind the tracing
/// service. The list is a fixed slice: enabling a name nothing
/// registered is an error, not a silent no-op.
static DIAGNOSTIC_TARGETS: &[&DiagnosticTarget] = &[&crate::exec::phases::GATE];

/// Whether `target` names a diagnostic target a session has enabled.
fn gated_target_enabled(target: &str) -> bool {
    DIAGNOSTIC_TARGETS
        .iter()
        .any(|entry| entry.name == target && entry.enabled.load(Ordering::Relaxed))
}

/// Whether any diagnostic gate is open — while all are shut, every
/// `DEBUG`/`TRACE` callsite can answer `never()`: [`enabled`] returns
/// false for all of them, and the callsite-local interest cache then
/// costs one atomic load per event and no subscriber call.
pub(crate) fn any_diagnostic_gate_open() -> bool {
    DIAGNOSTIC_TARGETS
        .iter()
        .any(|entry| entry.enabled.load(Ordering::Relaxed))
}

/// The tracing service asked for a target nothing registered.
#[derive(Debug, thiserror::Error)]
#[error("the kernel gates no diagnostic target named {0:?}")]
pub(crate) struct UnknownDiagnosticTarget(pub String);

/// Turns one gated diagnostic target on or off for the rest of the
/// boot. Called by the `helios:system/tracing.set-target-enabled` host
/// function.
pub(crate) fn set_gated_target(name: &str, enabled: bool) -> Result<(), UnknownDiagnosticTarget> {
    let target = DIAGNOSTIC_TARGETS
        .iter()
        .find(|entry| entry.name == name)
        .copied()
        .ok_or_else(|| UnknownDiagnosticTarget(String::from(name)))?;
    target.enabled.store(enabled, Ordering::Relaxed);
    // The callsite interest cache is rebuilt so a `DEBUG`/`TRACE`
    // site that answered `never()` while every gate was shut re-asks
    // `enabled` once this gate opens — and a gate that just closed
    // lets its sites settle back to `never()`.
    tracing::callsite::rebuild_interest_cache();
    Ok(())
}

impl<Console: Write + Send + 'static> Subscriber for KernelConsoleSubscriber<Console> {
    /// `helios_kernel::audit` is non-suppressible at every level and
    /// always answers `always()`. `enabled` is also constant-true for
    /// `INFO` and stronger, so those callsites answer `always()` and pay
    /// nothing per event. `DEBUG` and `TRACE` sites on other targets
    /// exist only for gated diagnostic targets: while every gate is shut
    /// they answer `never()` — one callsite-local atomic per event, the
    /// pre-gate off-cost — and while any gate is open they answer
    /// `sometimes()` and re-ask [`enabled`](Self::enabled) per event.
    /// `set_gated_target` rebuilds the interest cache on each flip so
    /// the answers move.
    fn register_callsite(&self, metadata: &'static tracing::Metadata<'static>) -> Interest {
        if metadata.target() == crate::audit::TARGET {
            return Interest::always();
        }
        match *metadata.level() {
            tracing::Level::ERROR | tracing::Level::WARN | tracing::Level::INFO => {
                Interest::always()
            }
            _ if any_diagnostic_gate_open() => Interest::sometimes(),
            _ => Interest::never(),
        }
    }

    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        if metadata.target() == crate::audit::TARGET {
            return true;
        }
        match *metadata.level() {
            tracing::Level::ERROR | tracing::Level::WARN | tracing::Level::INFO => true,
            _ => gated_target_enabled(metadata.target()),
        }
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let span_id = self.next_span_id.fetch_add(1, Ordering::Relaxed);
        assert!(span_id != 0, "kernel tracing span id counter overflowed");
        tracing::span::Id::from_u64(span_id)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if self.queue.is_full() {
            self.record_dropped();
            return;
        }
        let line = format_event(event, &self.buffers);
        match self.queue.push(line) {
            Ok(()) => self.try_flush(),
            Err(PushError::Full(line)) => {
                drop(line);
                self.record_dropped();
            }
            Err(PushError::Closed(_)) => panic!("log queue was closed unexpectedly"),
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

impl<Console> KernelConsoleSubscriber<Console> {
    /// Builds a subscriber that owns `console`.
    ///
    /// The queue and the buffer pool are sized here rather than at every
    /// construction site so the kernel logger and the console-gate tests
    /// exercise one shape.
    pub(crate) fn new(console: Console) -> Self {
        Self {
            console: UnsafeCell::new(console),
            queue: ConcurrentQueue::bounded(LOG_QUEUE_CAPACITY),
            buffers: Pool::bounded(LOG_BUFFER_POOL_SLOTS, new_log_buffer, reset_log_buffer),
            flushing: AtomicBool::new(false),
            next_span_id: AtomicU64::new(1),
            dropped_total: AtomicU64::new(0),
            dropped_reported: AtomicU64::new(0),
        }
    }

    /// Cumulative number of tracing events dropped because the bounded log
    /// queue was full.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn dropped_count(&self) -> u64 {
        self.dropped_total.load(Ordering::Acquire)
    }
}

impl<Console: Write> KernelConsoleSubscriber<Console> {
    fn record_dropped(&self) {
        self.dropped_total.fetch_add(1, Ordering::SeqCst);
        self.try_flush();
    }

    fn has_pending_work(&self) -> bool {
        !self.queue.is_empty()
            || self.dropped_total.load(Ordering::Acquire)
                != self.dropped_reported.load(Ordering::Acquire)
    }

    fn try_flush(&self) {
        if self
            .flushing
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }

        loop {
            self.flush_queue();
            self.flushing.store(false, Ordering::SeqCst);
            // Keep the pending-work loads after the release of `flushing` on
            // weakly ordered architectures so neither queued records nor drop
            // increments can be stranded.
            fence(Ordering::SeqCst);

            if !self.has_pending_work() {
                return;
            }

            if self
                .flushing
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return;
            }
        }
    }

    fn flush_queue(&self) {
        // SAFETY: `try_flush` guarantees exactly one active flusher at a time.
        let console = unsafe { &mut *self.console.get() };

        // Drain at most one queue-worth of records before emitting any pending
        // drop summary so sustained overload still surfaces drops live.
        for _ in 0..LOG_QUEUE_CAPACITY {
            match self.queue.pop() {
                Ok(line) => {
                    let _ = console.write_str(&line);
                }
                Err(PopError::Empty | PopError::Closed) => break,
            }
        }

        let total = self.dropped_total.load(Ordering::Acquire);
        let reported = self.dropped_reported.load(Ordering::Relaxed);
        let dropped = total.saturating_sub(reported);
        if dropped != 0 {
            self.dropped_reported.store(total, Ordering::Release);
            write_dropped_notice(console, dropped, total);
        }
    }
}

struct ConsoleVisitor<'a> {
    line: &'a mut String,
}

impl tracing::field::Visit for ConsoleVisitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn core::fmt::Debug) {
        if is_message_field(field) {
            let _ = write!(self.line, "{value:?} ");
            return;
        }
        let _ = write!(self.line, "{}={:?} ", field.name(), value);
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if is_message_field(field) {
            let _ = write!(self.line, "{value} ");
            return;
        }
        let _ = write!(self.line, "{}={} ", field.name(), value);
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        let _ = write!(self.line, "{}={} ", field.name(), value);
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        let _ = write!(self.line, "{}={} ", field.name(), value);
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        let _ = write!(self.line, "{}={} ", field.name(), value);
    }

    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        let _ = write!(self.line, "{}={} ", field.name(), value);
    }
}

pub fn init_logger(console: impl Write + Send + 'static) {
    tracing::subscriber::set_global_default(KernelConsoleSubscriber::new(console))
        .expect("Failed to set global logger");
}

fn format_event(event: &tracing::Event<'_>, buffers: &Pool<String>) -> ReusableObject<String> {
    let metadata = event.metadata();
    let (style, level) = level_style(metadata.level());
    let mut line = buffers.get_owned();
    let _ = write!(line, "{} [{}] ", style.paint(level), metadata.target());
    let mut visitor = ConsoleVisitor { line: &mut line };
    event.record(&mut visitor);
    line.push('\n');
    line
}

fn write_dropped_notice(console: &mut impl Write, dropped: u64, total_dropped: u64) {
    let (style, level) = level_style(&tracing::Level::WARN);
    let mut line = ArrayString::<DROP_NOTICE_CAPACITY>::new();
    let _ = writeln!(
        line,
        "{} [helios_kernel::log] kernel log queue full; dropped records dropped={dropped} total_dropped={total_dropped} capacity={LOG_QUEUE_CAPACITY}",
        style.paint(level),
    );
    let _ = console.write_str(&line);
}

fn new_log_buffer() -> String {
    String::with_capacity(LOG_BUFFER_INITIAL_CAPACITY)
}

fn reset_log_buffer(buffer: &mut String) {
    if buffer.capacity() > LOG_BUFFER_RETAINED_CAPACITY {
        *buffer = new_log_buffer();
    } else {
        buffer.clear();
    }
}

fn level_style(level: &tracing::Level) -> (Style, &'static str) {
    match *level {
        tracing::Level::ERROR => (Color::Red.bold(), "ERROR"),
        tracing::Level::WARN => (Color::Yellow.bold(), "WARN "),
        tracing::Level::INFO => (Color::Green.bold(), "INFO "),
        tracing::Level::DEBUG => (Color::Blue.bold(), "DEBUG"),
        tracing::Level::TRACE => (Color::LightGray.normal(), "TRACE"),
    }
}

fn is_message_field(field: &tracing::field::Field) -> bool {
    field.name().contains("message")
}

// SAFETY: `console` is only accessed through `&mut *self.console.get()` by the
// single winner of `flushing`, and `queue`, `buffers`, `flushing`,
// `next_span_id`, `dropped_total`, and `dropped_reported` are thread-safe when
// `Console: Send`.
unsafe impl<Console: Send> Send for KernelConsoleSubscriber<Console> {}
// SAFETY: `try_flush` serializes all access to `self.console` using `flushing`
// with `SeqCst` ordering, so `Console` is never accessed concurrently and only
// requires `Console: Send`; the remaining fields are `Sync`.
unsafe impl<Console: Send> Sync for KernelConsoleSubscriber<Console> {}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use super::{
        KernelConsoleSubscriber, LOG_BUFFER_INITIAL_CAPACITY, LOG_BUFFER_RETAINED_CAPACITY,
        LOG_QUEUE_CAPACITY, reset_log_buffer, set_gated_target,
    };

    #[test]
    fn log_buffer_reset_drops_oversized_capacity() {
        let mut buffer = String::with_capacity(LOG_BUFFER_RETAINED_CAPACITY + 1);
        buffer.push('x');

        reset_log_buffer(&mut buffer);

        assert!(buffer.is_empty());
        assert_eq!(buffer.capacity(), LOG_BUFFER_INITIAL_CAPACITY);
    }

    #[test]
    fn log_queue_is_bounded_to_kernel_capacity() {
        let logger = KernelConsoleSubscriber::new(String::new());

        assert_eq!(logger.queue.capacity(), Some(LOG_QUEUE_CAPACITY));
    }

    /// The gate refuses names nothing registered, and an enabled
    /// target is what `enabled` admits at `DEBUG`. The flag is global,
    /// so the test restores it on the way out.
    #[test]
    fn diagnostic_target_gate_opens_and_refuses() {
        let logger = KernelConsoleSubscriber::new(String::new());

        tracing::subscriber::with_default(logger, || {
            assert!(!tracing::enabled!(
                target: crate::exec::phases::TARGET,
                tracing::Level::DEBUG
            ));
            set_gated_target(crate::exec::phases::TARGET, true).unwrap();
            assert!(tracing::enabled!(
                target: crate::exec::phases::TARGET,
                tracing::Level::DEBUG
            ));
            set_gated_target(crate::exec::phases::TARGET, false).unwrap();
            assert!(!tracing::enabled!(
                target: crate::exec::phases::TARGET,
                tracing::Level::DEBUG
            ));
        });

        assert!(set_gated_target("helios_kernel::exec::nope", true).is_err());
    }

    #[test]
    fn audit_target_is_non_suppressible_and_cannot_be_gated_off() {
        use alloc::sync::Arc;
        use core::fmt;
        use spin::Mutex;

        #[derive(Clone, Default)]
        struct SharedBuffer(Arc<Mutex<String>>);

        impl fmt::Write for SharedBuffer {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                self.0.lock().push_str(s);
                Ok(())
            }
        }

        assert!(
            set_gated_target(crate::audit::TARGET, false).is_err(),
            "the audit target must never be registered in the suppressible gate list"
        );

        let sink = SharedBuffer::default();
        let logger = KernelConsoleSubscriber::new(sink.clone());

        tracing::subscriber::with_default(logger, || {
            assert!(tracing::enabled!(
                target: crate::audit::TARGET,
                tracing::Level::INFO
            ));
            assert!(tracing::enabled!(
                target: crate::audit::TARGET,
                tracing::Level::DEBUG
            ));
            assert!(tracing::enabled!(
                target: crate::audit::TARGET,
                tracing::Level::TRACE
            ));

            crate::audit::privileged_spawn(
                Some(crate::InstanceId::from_raw(1)),
                crate::InstanceId::from_raw(2),
                "/bin/worker",
                1,
            );
            crate::audit::instance_kill(
                Some(crate::InstanceId::from_raw(1)),
                crate::InstanceId::from_raw(2),
                crate::KillReason::Operator,
                crate::KillOutcome::Requested,
            );
            crate::audit::processor_transition(crate::InstanceId::from_raw(1), 3, "offline", true);
            crate::audit::diagnostic_gate_change(
                crate::InstanceId::from_raw(1),
                "tracing",
                "helios_kernel::exec::phases",
                true,
            );
            tracing::trace!(target: crate::audit::TARGET, probe = 1_u64, "audit trace probe");
        });

        let captured = sink.0.lock();
        assert!(captured.contains("[helios_kernel::audit]"));
        assert!(captured.contains("action=spawn"));
        assert!(captured.contains("action=kill"));
        assert!(captured.contains("action=processor"));
        assert!(captured.contains("action=diagnostic-gate"));
        assert!(captured.contains("audit trace probe"));
    }

    #[test]
    fn full_log_queue_drops_overflow_without_panicking_and_reports_counts() {
        extern crate std;

        use alloc::format;
        use alloc::sync::Arc;
        use core::fmt;
        use std::sync::{Condvar, Mutex};
        use std::thread;

        #[derive(Default)]
        struct GateState {
            arm_pause: bool,
            paused: bool,
            resume: bool,
        }

        struct FlusherGate {
            state: Mutex<GateState>,
            cvar: Condvar,
        }

        impl FlusherGate {
            fn new() -> Self {
                Self {
                    state: Mutex::new(GateState::default()),
                    cvar: Condvar::new(),
                }
            }

            fn arm(&self) {
                let mut state = self.state.lock().unwrap();
                state.arm_pause = true;
                state.paused = false;
                state.resume = false;
            }

            fn maybe_pause_flusher(&self) {
                let mut state = self.state.lock().unwrap();
                if !state.arm_pause {
                    return;
                }
                state.arm_pause = false;
                state.paused = true;
                self.cvar.notify_all();
                while !state.resume {
                    state = self.cvar.wait(state).unwrap();
                }
            }

            fn wait_until_flusher_paused(&self) {
                let mut state = self.state.lock().unwrap();
                while !state.paused {
                    state = self.cvar.wait(state).unwrap();
                }
            }

            fn release_flusher(&self) {
                let mut state = self.state.lock().unwrap();
                state.resume = true;
                self.cvar.notify_all();
            }
        }

        struct GatedConsole {
            captured: Arc<Mutex<String>>,
            gate: Arc<FlusherGate>,
        }

        impl fmt::Write for GatedConsole {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                self.captured.lock().unwrap().push_str(s);
                self.gate.maybe_pause_flusher();
                Ok(())
            }
        }

        let captured = Arc::new(Mutex::new(String::new()));
        let gate = Arc::new(FlusherGate::new());
        let subscriber = Arc::new(KernelConsoleSubscriber::new(GatedConsole {
            captured: captured.clone(),
            gate: gate.clone(),
        }));
        let dispatch = tracing::Dispatch::new(subscriber.clone());

        let run_overflow_burst = |trigger: &'static str, overflow: usize| {
            gate.arm();
            let producer_dispatch = dispatch.clone();
            let producer_gate = gate.clone();
            let producer = thread::spawn(move || {
                producer_gate.wait_until_flusher_paused();
                tracing::dispatcher::with_default(&producer_dispatch, || {
                    for index in 0..LOG_QUEUE_CAPACITY + overflow {
                        tracing::info!(burst_index = index, "queued burst record");
                    }
                });
                producer_gate.release_flusher();
            });

            tracing::dispatcher::with_default(&dispatch, || {
                tracing::info!("{trigger}");
            });
            producer.join().expect("overflow producer must not panic");
        };

        // Hold the active flusher in `write_str` while another thread fills
        // the queue and overflows by 7 records.
        run_overflow_burst("trigger-1", 7);
        assert_eq!(subscriber.dropped_count(), 7);

        // A second overflow burst advances the cumulative total while
        // reporting only the newly dropped delta.
        run_overflow_burst("trigger-2", 3);
        assert_eq!(subscriber.dropped_count(), 10);

        // Subsequent normal logging flushes cleanly with no extra drop notice.
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::info!("after-burst");
        });

        let output = captured.lock().unwrap();
        assert!(output.contains("trigger-1"));
        assert!(output.contains("trigger-2"));
        assert!(output.contains(&format!("burst_index={}", LOG_QUEUE_CAPACITY - 1)));
        assert!(
            !output.contains(&format!("burst_index={LOG_QUEUE_CAPACITY} ")),
            "records past queue capacity should be dropped rather than queued"
        );
        assert!(output.contains(&format!(
            "dropped=7 total_dropped=7 capacity={LOG_QUEUE_CAPACITY}"
        )));
        assert!(output.contains(&format!(
            "dropped=3 total_dropped=10 capacity={LOG_QUEUE_CAPACITY}"
        )));
        assert!(output.contains("after-burst"));
        assert_eq!(
            output
                .matches("kernel log queue full; dropped records")
                .count(),
            2,
            "drop notice should be emitted once per overflow burst and not repeated on later logs"
        );
    }
}
