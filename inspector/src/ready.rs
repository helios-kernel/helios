use std::io;
use std::pin::Pin;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use futures_io::AsyncRead;
use futures_lite::io::{AsyncReadExt, Cursor};
use helios_inspector_protocol::auth::{
    AuthError, ClientIdentity, TransportKind, client_handshake_with_console,
};
use helios_inspector_protocol::wire::ConsoleLineSink;
use helios_wit_rpc::RpcError;
use helios_wit_rpc::inspector::helios::system::inspect;
use serde::{Deserialize, Serialize};

use crate::runtime;
use crate::serial::{RpcClient, RpcReader, SerialIo};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BootExpectation {
    /// Normal cold boot: wait for `[KDBG run:begin]`.
    ColdBoot,
    /// Hibernate resume: require `"resumed from hibernate image"` and
    /// `[KDBG resume:ok]`, failing immediately if `[KDBG run:begin]` appears.
    Resume,
}

/// Why the inspector never saw the guest reach `wasi:cli/run`.
///
/// The variants separate the three things that can go wrong on the way
/// up, because each names a different place to look: the serial link
/// itself, the guest's own console (a panic report), and the readiness
/// probe that runs once the link is up.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BootError {
    #[error("failed to start the RPC connection driver: {source}")]
    Driver {
        #[from]
        source: io::Error,
    },
    #[error("inspector authentication handshake failed: {source}")]
    Auth {
        #[from]
        source: AuthError,
    },
    #[error("timed out waiting for the inspector cold-start markers")]
    MarkersTimedOut,
    #[error("failed to read kernel boot markers from the debug serial link: {source}")]
    ReadMarkers {
        #[source]
        source: io::Error,
    },
    #[error("debug serial link closed before the inspector entered wasi:cli/run")]
    LinkClosedBeforeRun,
    #[error("guest cold-booted ([KDBG run:begin]) instead of resuming from the hibernate image")]
    ColdBootedInsteadOfResuming,
    #[error("guest emitted [KDBG resume:ok] without logging \"resumed from hibernate image\"")]
    MissingResumeLog,
    #[error("kernel panicked before the inspector entered wasi:cli/run: {report}{trailer}")]
    GuestPanicked { report: String, trailer: String },
    #[error("debug serial preamble contained non-utf8 bytes: {source}")]
    PreambleNotUtf8 {
        #[source]
        source: core::str::Utf8Error,
    },
    #[error("an inspector stage marker shared its serial line with other output: {line:?}")]
    MarkerSharesLine { line: String },
    #[error("multiple inspector stage markers appeared on one serial line: {line:?}")]
    MultipleMarkersOnLine { line: String },
    #[error("timed out waiting for remote inspect readiness probe")]
    ReadinessProbeTimedOut,
    #[error(
        "failed to fetch initial remote inspect snapshot while waiting for inspector readiness: \
         {source}"
    )]
    ReadinessProbeFailed {
        #[source]
        source: RpcError,
    },
    #[error("{var} is not valid UTF-8: {value:?}")]
    BootSyncTimeoutNotUtf8 {
        var: &'static str,
        value: std::ffi::OsString,
    },
    #[error("invalid {var} value {value:?}: {source}")]
    InvalidBootSyncTimeout {
        var: &'static str,
        value: String,
        #[source]
        source: core::num::ParseIntError,
    },
}

const BOOT_SYNC_TIMEOUT_ENV: &str = "HELIOS_BOOT_SYNC_TIMEOUT_SECS";
const BOOT_SYNC_TIMEOUT: Duration = Duration::from_secs(900);
const READY_PROBE_TIMEOUT: Duration = Duration::from_secs(20);
const PANIC_TRAILER_QUIET_PERIOD: Duration = Duration::from_secs(2);
const DEBUGGER_RUN_STAGE: &str = "run:begin";
const DEBUGGER_RESUME_STAGE: &str = "resume:ok";
const RESUMED_LOG_SUBSTRING: &str = "resumed from hibernate image";
const BOOT_PHASES_MARKER: &str = "[helios_kernel::boot::phases]";
const KERNEL_LOG_MARKER: &str = "[helios_kernel";

/// Kernel bring-up phase timestamps parsed from the single
/// `[helios_kernel::boot::phases]` console event, in nanoseconds of kernel
/// monotonic uptime.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KernelBootPhases {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) phase_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) allocator_primed_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) logger_up_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) root_entropy_seeded_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) devices_installed_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) engine_built_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) program_service_ready_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) secondaries_online_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) init_spawned_ns: Option<u64>,
}

/// Host-side observations collected while draining the guest console until
/// the debugger's `[KDBG run:begin]` stage marker arrives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BootConsoleObservation {
    /// Host monotonic instant when the first kernel byte arrived on the debug
    /// serial console.
    pub(crate) first_kernel_byte_at: Option<Instant>,
    /// Parsed `[helios_kernel::boot::phases]` line, if observed before
    /// `[KDBG run:begin]`.
    pub(crate) kernel_phases: Option<KernelBootPhases>,
}

/// Combined host-side and kernel-side timing for one VM boot.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct BootTiming {
    /// Milliseconds from QEMU spawn to the first kernel byte on the console.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) first_kernel_byte_ms: Option<f64>,
    /// Milliseconds from QEMU spawn until the inspector's readiness RPC
    /// returned.
    pub(crate) rpc_ready_ms: f64,
    /// Kernel monotonic uptime of each bring-up boundary in nanoseconds, when
    /// the kernel emitted `[helios_kernel::boot::phases]` before RPC handover.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) kernel_phases: Option<KernelBootPhases>,
}

impl BootTiming {
    pub(crate) fn from_instants(
        qemu_spawned_at: Instant,
        observation: BootConsoleObservation,
        rpc_ready_at: Instant,
    ) -> Self {
        let first_kernel_byte_ms = observation
            .first_kernel_byte_at
            .map(|at| at.saturating_duration_since(qemu_spawned_at).as_secs_f64() * 1_000.0);
        let rpc_ready_ms = rpc_ready_at
            .saturating_duration_since(qemu_spawned_at)
            .as_secs_f64()
            * 1_000.0;
        Self {
            first_kernel_byte_ms,
            rpc_ready_ms,
            kernel_phases: observation.kernel_phases,
        }
    }

    pub(crate) fn format_line(&self) -> String {
        use std::fmt::Write as _;

        let mut line = String::from("boot timing");
        if let Some(first_ms) = self.first_kernel_byte_ms {
            let _ = write!(line, " first_kernel_byte_ms={first_ms:.2}");
        }
        let _ = write!(line, " rpc_ready_ms={:.2}", self.rpc_ready_ms);
        if let Some(phases) = &self.kernel_phases {
            let fields = [
                ("allocator_primed_ns", phases.allocator_primed_ns),
                ("logger_up_ns", phases.logger_up_ns),
                ("root_entropy_seeded_ns", phases.root_entropy_seeded_ns),
                ("devices_installed_ns", phases.devices_installed_ns),
                ("engine_built_ns", phases.engine_built_ns),
                ("program_service_ready_ns", phases.program_service_ready_ns),
                ("secondaries_online_ns", phases.secondaries_online_ns),
                ("init_spawned_ns", phases.init_spawned_ns),
            ];
            for (name, value) in fields {
                if let Some(ns) = value {
                    let _ = write!(line, " {name}={ns}");
                }
            }
        }
        line
    }
}

/// Parses a kernel `[helios_kernel::boot::phases]` log line into structured
/// phase timestamps. Returns `None` for any line that does not carry that
/// target or contains no recognizable phase fields.
pub(crate) fn parse_kernel_boot_phases(line: &str) -> Option<KernelBootPhases> {
    let (_, rest) = line.split_once(BOOT_PHASES_MARKER)?;
    let mut phases = KernelBootPhases::default();
    let mut parsed_any = false;
    for token in rest.split_ascii_whitespace() {
        let Some((key, raw_value)) = token.split_once('=') else {
            continue;
        };
        let Ok(value) = raw_value.parse::<u64>() else {
            continue;
        };
        match key {
            "phase_count" => {
                phases.phase_count = Some(value);
            }
            "allocator_primed_ns" => {
                phases.allocator_primed_ns = Some(value);
                parsed_any = true;
            }
            "logger_up_ns" => {
                phases.logger_up_ns = Some(value);
                parsed_any = true;
            }
            "root_entropy_seeded_ns" => {
                phases.root_entropy_seeded_ns = Some(value);
                parsed_any = true;
            }
            "devices_installed_ns" => {
                phases.devices_installed_ns = Some(value);
                parsed_any = true;
            }
            "engine_built_ns" => {
                phases.engine_built_ns = Some(value);
                parsed_any = true;
            }
            "program_service_ready_ns" => {
                phases.program_service_ready_ns = Some(value);
                parsed_any = true;
            }
            "secondaries_online_ns" => {
                phases.secondaries_online_ns = Some(value);
                parsed_any = true;
            }
            "init_spawned_ns" => {
                phases.init_spawned_ns = Some(value);
                parsed_any = true;
            }
            _ => {}
        }
    }
    parsed_any.then_some(phases)
}
/// Bytes one serial line may gather before it is rendered anyway.
///
/// A guest that stops emitting newlines — a corrupted stream, a binary
/// blob on the console — would otherwise grow a single line for as long
/// as the session runs, and an unbounded line is also what a log viewer
/// refuses to render.
const MAX_GUEST_LINE_BYTES: usize = 8 * 1024;

/// Bytes one read of the debug serial line takes at once.
///
/// The line is drained in whole chunks and never a byte per wakeup.
/// QEMU's 16550 model hands the guest's byte to the chardev, and when
/// the host socket is not writable it re-arms a writability watch a
/// bounded number of times (`MAX_XMIT_RETRY`) before discarding the
/// byte outright, so a host that reads slowly costs guest *output*,
/// not just latency. The chunk covers the largest burst the boot log
/// produces between wakeups in a single syscall.
const SERIAL_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Boot-marker deadline. Firmware loading a release kernel image under
/// pure TCG can legitimately take longer than the default 15 minutes,
/// so slow hosts may widen it via HELIOS_BOOT_SYNC_TIMEOUT_SECS.
fn boot_sync_timeout() -> Result<Duration, BootError> {
    parse_boot_sync_timeout(std::env::var_os(BOOT_SYNC_TIMEOUT_ENV))
}

fn parse_boot_sync_timeout(raw: Option<std::ffi::OsString>) -> Result<Duration, BootError> {
    let Some(raw) = raw else {
        return Ok(BOOT_SYNC_TIMEOUT);
    };
    let value = raw
        .into_string()
        .map_err(|value| BootError::BootSyncTimeoutNotUtf8 {
            var: BOOT_SYNC_TIMEOUT_ENV,
            value,
        })?;
    let seconds = value
        .parse::<u64>()
        .map_err(|source| BootError::InvalidBootSyncTimeout {
            var: BOOT_SYNC_TIMEOUT_ENV,
            value,
            source,
        })?;
    Ok(Duration::from_secs(seconds))
}

#[cfg(test)]
pub(crate) async fn connect_after_boot_with_expectation(
    io: SerialIo,
    identity: Option<&ClientIdentity>,
    expectation: BootExpectation,
) -> Result<RpcClient, BootError> {
    let (client, _, _) = connect_after_boot_with_observation(io, identity, expectation).await?;
    Ok(client)
}

pub(crate) async fn connect_after_boot_with_observation(
    io: SerialIo,
    identity: Option<&ClientIdentity>,
    expectation: BootExpectation,
) -> Result<(RpcClient, BootConsoleObservation, Instant), BootError> {
    let (read, mut write) = io.into_split();
    let (mut read, observation) = wait_for_boot_with_observation(read, expectation).await?;
    let (console, console_sink) = ConsoleEcho::remote_serial();
    let mut server_public_key = None;
    if let Some(identity) = identity {
        let (hello, _, _) = client_handshake_with_console(
            &mut read,
            &mut write,
            TransportKind::Serial,
            identity,
            None,
            None,
            None,
            Some(&console_sink),
        )
        .await?;
        server_public_key = Some(hello.machine_public_key);
    }
    let mut client = RpcClient::with_console(read, write, console, console_sink)?
        .with_server_public_key(server_public_key);
    wait_until_ready(&mut client).await?;
    let rpc_ready_at = Instant::now();
    Ok((client, observation, rpc_ready_at))
}

/// Waits on the guest's serial line until the embedded debugger reports
/// that it entered `wasi:cli/run`, and hands the transport back.
///
/// The boot markers ride the serial line whatever transport the RPC
/// itself uses: they are printed before any RPC transport exists, and a
/// session on vsock still has to know when the guest is up.
///
/// The transport comes back with every byte the guest wrote after the
/// marker still ahead of it. The marker's chunk may already hold what
/// the guest printed next — a plugin's own lines, the first RPC frame —
/// and the caller's next reader, the RPC client or the console echo,
/// starts on the byte after the marker rather than after whatever
/// happened to be read with it. Nothing is drained: a reader that waited
/// for the line to go quiet would throw away every line a guest printing
/// steadily through the handover produced (#343).
#[cfg(test)]
pub(crate) async fn wait_for_boot(read: RpcReader) -> Result<RpcReader, BootError> {
    wait_for_boot_with_expectation(read, BootExpectation::ColdBoot).await
}

#[cfg(test)]
pub(crate) async fn wait_for_boot_with_expectation(
    read: RpcReader,
    expectation: BootExpectation,
) -> Result<RpcReader, BootError> {
    let (read, _) = wait_for_boot_with_observation(read, expectation).await?;
    Ok(read)
}

pub(crate) async fn wait_for_boot_with_observation(
    read: RpcReader,
    expectation: BootExpectation,
) -> Result<(RpcReader, BootConsoleObservation), BootError> {
    let timeout = boot_sync_timeout()?;
    let echo = ConsoleEcho::new();
    let mut lines = SerialLines::new(read);
    let observation = runtime::timeout(
        timeout,
        wait_for_debugger_stage(&mut lines, &echo, expectation),
    )
    .await
    .ok_or(BootError::MarkersTimedOut)??;
    let (read, unframed) = lines.into_transport();
    let transport = if unframed.is_empty() {
        read
    } else {
        Box::new(Cursor::new(unframed).chain(read))
    };
    Ok((transport, observation))
}

/// Keeps draining the guest's serial line for the rest of the session,
/// echoing what it carries.
///
/// With the RPC on vsock nothing else reads the serial socket, and a
/// socket QEMU cannot write into stops the guest console; this also
/// keeps the guest's own diagnostics visible, which is the whole reason
/// the console stays on the serial line.
pub(crate) fn echo_serial_console(read: RpcReader) {
    std::thread::spawn(move || {
        runtime::block_on(async move {
            let echo = ConsoleEcho::new();
            let mut lines = SerialLines::new(read);
            loop {
                match lines.advance().await {
                    Ok(true) => {
                        if let Some(text) = printable_guest_line(lines.line()) {
                            echo.guest_line(&text);
                        }
                    }
                    Ok(false) | Err(_) => return,
                }
            }
        });
    });
}

pub(crate) async fn wait_until_ready(client: &mut RpcClient) -> Result<(), BootError> {
    let inspect_client = inspect::RpcClient::new(client.peer());
    let _ = runtime::timeout(
        READY_PROBE_TIMEOUT,
        inspect_client.snapshot(
            inspect::Query {
                prefixes: vec!["/kernel/clock".to_owned()],
            },
            16,
        ),
    )
    .await
    .ok_or(BootError::ReadinessProbeTimedOut)?
    .map_err(|source| BootError::ReadinessProbeFailed { source })?;
    Ok(())
}

/// The debug serial line, framed into the lines the guest wrote.
///
/// Reading is the only thing that happens between one `poll_read` and
/// the next: framing scans bytes that have already been taken, and
/// rendering a line happens on [`ConsoleEcho`]'s thread. Nothing that
/// can block sits on this path, because a debug serial that stops being
/// drained does not queue — QEMU discards the guest's bytes, which is
/// how x86 stage markers lost characters in the middle of AP bring-up
/// (issue #102).
struct SerialLines<R> {
    read: R,
    /// The bytes of the last read, `taken` of which are already framed.
    chunk: Vec<u8>,
    filled: usize,
    taken: usize,
    line: Vec<u8>,
    /// Host instant of the very first non-empty read on this transport.
    first_byte_at: Option<Instant>,
    /// Host instant when the current buffered chunk arrived.
    chunk_received_at: Option<Instant>,
    /// Host instant when the first byte of `line` arrived.
    line_first_byte_at: Option<Instant>,
}

impl<R: AsyncRead + Unpin> SerialLines<R> {
    fn new(read: R) -> Self {
        Self {
            read,
            chunk: vec![0; SERIAL_READ_CHUNK_BYTES],
            filled: 0,
            taken: 0,
            line: Vec::new(),
            first_byte_at: None,
            chunk_received_at: None,
            line_first_byte_at: None,
        }
    }

    fn first_byte_at(&self) -> Option<Instant> {
        self.first_byte_at
    }

    fn line_first_byte_at(&self) -> Option<Instant> {
        self.line_first_byte_at
    }

    /// The line [`Self::advance`] last framed.
    ///
    /// After `advance` reported end of stream, or after its future was
    /// dropped, this holds whatever of a line the guest had written —
    /// the tail of a console that stopped mid-sentence is evidence too.
    fn line(&self) -> &[u8] {
        &self.line
    }

    /// Gives the transport back, once nothing read from it is still
    /// held here.
    /// Hands the transport on, with the bytes already read but not yet
    /// framed beside it, so that the next reader loses nothing.
    fn into_transport(self) -> (R, Vec<u8>) {
        let unframed = self.chunk[self.taken..self.filled].to_vec();
        (self.read, unframed)
    }

    /// Frames the bytes of the current chunk that are not framed yet,
    /// reporting whether that completed a line.
    fn frame_buffered(&mut self) -> bool {
        while self.taken < self.filled {
            let byte = self.chunk[self.taken];
            self.taken += 1;
            match byte {
                b'\n' => return true,
                b'\r' => {}
                other => {
                    if self.line.is_empty() {
                        self.line_first_byte_at = self.chunk_received_at;
                    }
                    self.line.push(other);
                    if self.line.len() >= MAX_GUEST_LINE_BYTES {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Takes the next chunk the transport holds, reporting its length;
    /// zero is end of stream.
    async fn fill(&mut self) -> io::Result<usize> {
        debug_assert_eq!(
            self.taken, self.filled,
            "a debug serial chunk was refilled over unframed bytes"
        );
        let read = &mut self.read;
        let chunk = &mut self.chunk;
        let count =
            std::future::poll_fn(|cx| Pin::new(&mut *read).poll_read(cx, chunk.as_mut_slice()))
                .await?;
        if count > 0 {
            let now = Instant::now();
            self.first_byte_at.get_or_insert(now);
            self.chunk_received_at = Some(now);
        }
        self.filled = count;
        self.taken = 0;
        Ok(count)
    }

    /// Frames the next line, reading as much as the transport holds
    /// whenever it has to read. `false` is end of stream.
    async fn advance(&mut self) -> io::Result<bool> {
        self.line.clear();
        self.line_first_byte_at = None;
        loop {
            if self.frame_buffered() {
                return Ok(true);
            }
            if self.fill().await? == 0 {
                return Ok(false);
            }
        }
    }
}

async fn wait_for_debugger_stage(
    lines: &mut SerialLines<RpcReader>,
    echo: &ConsoleEcho,
    expectation: BootExpectation,
) -> Result<BootConsoleObservation, BootError> {
    let mut saw_resumed_log = false;
    let mut observation = BootConsoleObservation::default();
    loop {
        let framed = lines
            .advance()
            .await
            .map_err(|source| BootError::ReadMarkers { source })?;
        if !framed {
            return Err(BootError::LinkClosedBeforeRun);
        }

        if let Some(stage) = parse_stage_marker(lines.line())? {
            if observation.first_kernel_byte_at.is_none() {
                observation.first_kernel_byte_at = lines.line_first_byte_at();
            }
            echo.stage(stage);
            match expectation {
                BootExpectation::ColdBoot => {
                    if stage == DEBUGGER_RUN_STAGE {
                        if observation.first_kernel_byte_at.is_none() {
                            observation.first_kernel_byte_at = lines.first_byte_at();
                        }
                        return Ok(observation);
                    }
                }
                BootExpectation::Resume => {
                    if stage == DEBUGGER_RUN_STAGE {
                        return Err(BootError::ColdBootedInsteadOfResuming);
                    }
                    if stage == DEBUGGER_RESUME_STAGE {
                        if !saw_resumed_log {
                            return Err(BootError::MissingResumeLog);
                        }
                        if observation.first_kernel_byte_at.is_none() {
                            observation.first_kernel_byte_at = lines.first_byte_at();
                        }
                        return Ok(observation);
                    }
                }
            }
        } else if let Some(text) = printable_guest_line(lines.line()) {
            if observation.first_kernel_byte_at.is_none() && text.contains(KERNEL_LOG_MARKER) {
                observation.first_kernel_byte_at = lines.line_first_byte_at();
            }
            if let Some(phases) = parse_kernel_boot_phases(&text) {
                observation.kernel_phases = Some(phases);
            }
            if text.contains(RESUMED_LOG_SUBSTRING) {
                saw_resumed_log = true;
            }
            echo.guest_line(&text);
            if text.contains("panicked at") {
                let trailer = collect_panic_trailer(lines).await;
                return Err(BootError::GuestPanicked {
                    report: text,
                    trailer,
                });
            }
        }
    }
}

/// The one control character a rendered line keeps.
///
/// The guest colours its log with ANSI escape sequences, which read
/// correctly in a terminal and in a CI log alike.
const ESCAPE: char = '\u{1b}';

/// Renders a non-marker serial line for diagnostics, or `None` when the
/// line is empty or carries no printable text (RPC framing bytes).
///
/// Control characters are dropped from the middle of the line and not
/// only trimmed off its ends. A serial line that carries RPC framing or
/// a partially written buffer can hold a NUL anywhere in it, and one NUL
/// is enough for a CI log collector to discard the whole step's output —
/// which is exactly the evidence a failing boot exists to leave behind.
fn printable_guest_line(line: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(line);
    let trimmed = text.trim_matches(|c: char| c.is_control() || c == '\u{fffd}');
    let printable = trimmed
        .chars()
        .filter(|c| !c.is_control() && *c != '\u{fffd}')
        .count();
    if printable < 4 || printable * 2 < trimmed.chars().count() {
        return None;
    }
    Some(
        trimmed
            .chars()
            .filter(|character| *character == ESCAPE || !character.is_control())
            .collect(),
    )
}

/// After a panic line appears, the guest usually follows with the panic
/// message and location on separate lines; gather them until the serial
/// link goes quiet so the failure carries the whole report.
async fn collect_panic_trailer(lines: &mut SerialLines<RpcReader>) -> String {
    let mut trailer = String::new();
    while let Some(Ok(true)) = runtime::timeout(PANIC_TRAILER_QUIET_PERIOD, lines.advance()).await {
        if let Some(text) = printable_guest_line(lines.line()) {
            trailer.push_str("\n  ");
            trailer.push_str(&text);
        }
    }
    if let Some(text) = printable_guest_line(lines.line()) {
        trailer.push_str("\n  ");
        trailer.push_str(&text);
    }
    trailer
}

/// How a `[KDBG …]` stage marker opens.
const MARKER_PREFIX: &str = "[KDBG ";

/// The stage a marker line names, or `None` when the line carries none.
///
/// A marker owns its line. The kernel writes it as `\n[KDBG <stage>]\n`
/// in one segment through the single owner of the debug UART, so the
/// leading newline closes whatever preceded it and nothing else reaches
/// the wire before the trailing one (#103). This therefore reads the
/// whole line as one marker instead of hunting for the prefix inside a
/// line that should not have held anything else; a line that carries
/// the prefix and is not a marker is that guarantee breaking, and says
/// so rather than recovering a marker out of it.
fn parse_stage_marker(line: &[u8]) -> Result<Option<&str>, BootError> {
    let text = std::str::from_utf8(line).map_err(|source| BootError::PreambleNotUtf8 { source })?;
    if !text.contains(MARKER_PREFIX) {
        return Ok(None);
    }
    let Some(stage) = text
        .strip_prefix(MARKER_PREFIX)
        .and_then(|stage| stage.strip_suffix(']'))
    else {
        return Err(BootError::MarkerSharesLine {
            line: text.to_owned(),
        });
    };
    if stage.contains(']') {
        return Err(BootError::MultipleMarkersOnLine {
            line: text.to_owned(),
        });
    }
    Ok(Some(stage))
}

fn stage_detail(stage: &str) -> &str {
    match stage {
        "boot" => "embedded debugger hart booted",
        "engine:new" => "creating Wasmtime engine",
        "engine:ok" => "compiling debugger component",
        "component:ok" => "preparing linker",
        "linker:new" => "building linker",
        "linker:ok" => "creating store",
        "store:new" => "allocating store",
        "store:ok" => "instantiating component",
        "pre:begin" => "running instantiate_pre",
        "pre:ok" => "instantiating component",
        "instantiate:begin" => "instantiating component",
        "instantiate:ok" => "entering wasi:cli/run",
        "run:begin" => "embedded debugger is accepting RPC",
        "resume:ok" => "resumed from hibernate image and accepting RPC",
        "run:ok" => "embedded debugger exited",
        "done" => "embedded debugger shut down",
        other => other,
    }
}

/// The inspector's rendering of the guest console, on its own thread.
///
/// Whatever drains the debug serial must not write to stderr itself.
/// The inspector's own output is a pipe in every CI lane, and a write
/// that waits on the far end of that pipe is time the serial socket is
/// not being read — which costs guest bytes, not just ordering. Lines
/// are queued here and rendered in the order they were framed.
pub(crate) struct ConsoleEcho {
    lines: Option<async_channel::Sender<String>>,
    render: Option<JoinHandle<()>>,
}

impl ConsoleEcho {
    pub(crate) fn new() -> Self {
        Self::spawn_with_prefix("")
    }

    /// Creates a console renderer paired with a non-blocking [`ConsoleLineSink`]
    /// for interleaved guest console lines seen between RPC frames.
    pub(crate) fn remote_serial() -> (Self, ConsoleLineSink) {
        let echo = Self::spawn_with_prefix("helios-inspector: remote serial: ");
        let sender = echo
            .lines
            .as_ref()
            .expect("the console echo queue is open on creation")
            .clone();
        (echo, ConsoleLineSink::new(sender))
    }

    fn spawn_with_prefix(prefix: &'static str) -> Self {
        let (lines, queued) = async_channel::unbounded::<String>();
        let render = std::thread::spawn(move || {
            while let Ok(line) = queued.recv_blocking() {
                eprintln!("{prefix}{line}");
            }
        });
        Self {
            lines: Some(lines),
            render: Some(render),
        }
    }

    fn guest_line(&self, text: &str) {
        self.render(format!("guest serial: {text}"));
    }

    fn stage(&self, stage: &str) {
        self.render(format!("helios-inspector: {}", stage_detail(stage)));
    }

    fn render(&self, line: String) {
        let Some(lines) = &self.lines else {
            unreachable!("the console echo queue outlives every line sent through it");
        };
        if lines.try_send(line).is_err() {
            unreachable!("the console echo renderer outlives the queue it drains");
        }
    }
}

impl Drop for ConsoleEcho {
    fn drop(&mut self) {
        // Closing the queue ends the renderer's loop even if a cloned
        // `ConsoleLineSink` outlives this guard, while draining every line
        // already queued before the join returns.
        if let Some(lines) = self.lines.take() {
            lines.close();
        }
        let Some(render) = self.render.take() else {
            unreachable!("the console echo renderer is joined exactly once");
        };
        if render.join().is_err() {
            panic!("the console echo renderer panicked while rendering the guest console");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll};

    /// A transport that hands out a byte stream in a fixed rhythm of
    /// chunk sizes, so a marker is split at a different offset in every
    /// run.
    ///
    /// Every `stall_every`-th poll yields first, which is what a socket
    /// with nothing buffered yet does to the reader.
    struct ChunkedTransport {
        bytes: Vec<u8>,
        position: usize,
        chunks: Vec<usize>,
        polls: usize,
        stall_every: usize,
    }

    impl ChunkedTransport {
        fn new(bytes: &[u8], chunks: &[usize], stall_every: usize) -> Self {
            assert!(chunks.iter().all(|chunk| *chunk > 0));
            Self {
                bytes: bytes.to_vec(),
                position: 0,
                chunks: chunks.to_vec(),
                polls: 0,
                stall_every,
            }
        }
    }

    impl AsyncRead for ChunkedTransport {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            this.polls += 1;
            if this.stall_every != 0 && this.polls.is_multiple_of(this.stall_every) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let chunk = this.chunks[this.polls % this.chunks.len()];
            let count = chunk.min(buf.len()).min(this.bytes.len() - this.position);
            buf[..count].copy_from_slice(&this.bytes[this.position..this.position + count]);
            this.position += count;
            Poll::Ready(Ok(count))
        }
    }

    /// A boot preamble whose markers sit among console output, the way
    /// the x86 console mirror interleaves them.
    const BOOT_LOG: &str = "\
[KDBG boot]
 INFO helios_kernel: processor 1 online
 INFO helios_kernel: processor 2 online
[KDBG engine:new]
 INFO helios_kernel::wasmtime_adapter: creating system component engine
[KDBG engine:ok]
[KDBG component:ok]
 INFO helios_kernel: virtio-net online queues=4
[KDBG run:begin]
";

    fn frame_all(bytes: &[u8], chunks: &[usize], stall_every: usize) -> Vec<String> {
        let transport = ChunkedTransport::new(bytes, chunks, stall_every);
        let mut lines = SerialLines::new(transport);
        runtime::block_on(async move {
            let mut framed = Vec::new();
            while lines
                .advance()
                .await
                .expect("chunked transport never fails")
            {
                framed.push(String::from_utf8(lines.line().to_vec()).expect("utf-8 line"));
            }
            framed
        })
    }

    fn stages(framed: &[String]) -> Vec<String> {
        framed
            .iter()
            .filter_map(|line| {
                parse_stage_marker(line.as_bytes())
                    .expect("a framed line carries at most one whole marker")
                    .map(str::to_owned)
            })
            .collect()
    }

    #[test]
    fn a_line_is_framed_the_same_whatever_chunks_it_arrives_in() {
        let expected: Vec<String> = BOOT_LOG.lines().map(str::to_owned).collect();
        for chunk in 1..=BOOT_LOG.len() {
            let framed = frame_all(BOOT_LOG.as_bytes(), &[chunk], 0);
            assert_eq!(framed, expected, "chunk size {chunk} framed differently");
        }
    }

    #[test]
    fn a_stage_marker_split_across_reads_still_parses_whole() {
        let expected = vec![
            "boot".to_owned(),
            "engine:new".to_owned(),
            "engine:ok".to_owned(),
            "component:ok".to_owned(),
            "run:begin".to_owned(),
        ];
        // An uneven rhythm splits every marker at a different offset,
        // and the stall makes the reader come back to a half-read line.
        for chunks in [
            vec![1_usize],
            vec![2, 3, 5, 7],
            vec![11, 1, 4],
            vec![BOOT_LOG.len()],
        ] {
            for stall_every in [0_usize, 2, 3] {
                let framed = frame_all(BOOT_LOG.as_bytes(), &chunks, stall_every);
                assert_eq!(
                    stages(&framed),
                    expected,
                    "chunks {chunks:?} stalling every {stall_every} lost a marker"
                );
            }
        }
    }

    #[test]
    fn a_marker_owns_its_line() {
        assert_eq!(
            parse_stage_marker(b"[KDBG run:begin]").expect("a whole marker parses"),
            Some("run:begin")
        );
        assert_eq!(
            parse_stage_marker(b" INFO helios_kernel: processor 1 online")
                .expect("an ordinary console line is not a marker"),
            None
        );
    }

    /// A marker that shares its line is the single-owner guarantee
    /// breaking, so it is reported rather than recovered from.
    #[test]
    fn a_marker_that_shares_its_line_is_a_fault() {
        for line in [
            b"INFO helios_kernel: online[KDBG boot]".as_slice(),
            b"[KDBG boot][KDBG engine:new]".as_slice(),
            b"[KDBG boot".as_slice(),
        ] {
            let error = parse_stage_marker(line)
                .expect_err("a marker that does not own its line is a fault");
            assert!(
                error.to_string().contains("serial line"),
                "the fault names the line it read: {error}"
            );
        }
    }

    #[test]
    fn a_carriage_return_never_reaches_a_framed_line() {
        let framed = frame_all(b"[KDBG boot]\r\nplain line\r\n", &[1, 6], 0);
        assert_eq!(framed, vec!["[KDBG boot]", "plain line"]);
    }

    #[test]
    fn a_line_that_never_ends_is_framed_at_the_cap() {
        let mut stream = "x".repeat(MAX_GUEST_LINE_BYTES + 16);
        stream.push('\n');
        let framed = frame_all(stream.as_bytes(), &[7], 0);
        assert_eq!(framed.len(), 2);
        assert_eq!(framed[0].len(), MAX_GUEST_LINE_BYTES);
        assert_eq!(framed[1].len(), 16);
    }

    #[test]
    fn what_was_read_with_the_marker_is_handed_on_unread() {
        let tail = b"compositor:device name=QEMU Virtio Tablet\ncompositor:shell path=/bin/nu\n";
        let mut stream = b"[KDBG run:begin]\n".to_vec();
        stream.extend_from_slice(tail);
        let transport = ChunkedTransport::new(&stream, &[stream.len()], 0);
        let mut lines = SerialLines::new(transport);
        runtime::block_on(async move {
            assert!(lines.advance().await.expect("framing the marker"));
            assert_eq!(lines.line(), b"[KDBG run:begin]");
            let (_, unframed) = lines.into_transport();
            assert_eq!(unframed, tail);
        });
    }

    #[test]
    fn the_next_reader_sees_the_handed_on_bytes_before_the_transport() {
        // One read takes the marker and two bytes of what followed it.
        let transport = ChunkedTransport::new(b"[KDBG run:begin]\ncompos", &[19], 0);
        let mut lines = SerialLines::new(transport);
        runtime::block_on(async move {
            assert!(lines.advance().await.expect("framing the marker"));
            let (read, unframed) = lines.into_transport();
            assert_eq!(unframed, b"co");
            let mut rest = Vec::new();
            Cursor::new(unframed)
                .chain(read)
                .read_to_end(&mut rest)
                .await
                .expect("reading the chained transport");
            assert_eq!(rest, b"compos");
        });
    }

    #[test]
    fn the_tail_the_guest_left_unterminated_stays_readable() {
        let transport = ChunkedTransport::new(b"[KDBG boot]\npanicked at", &[3], 0);
        let mut lines = SerialLines::new(transport);
        runtime::block_on(async move {
            assert!(lines.advance().await.expect("framing the first line"));
            assert_eq!(lines.line(), b"[KDBG boot]");
            assert!(!lines.advance().await.expect("reaching end of stream"));
            assert_eq!(lines.line(), b"panicked at");
        });
    }

    #[test]
    fn resume_expectation_succeeds_after_resume_log_and_marker() {
        let log = b"INFO helios_kernel::hibernate::storage: resumed from hibernate image generation=2\n[KDBG resume:ok]\n";
        let reader: RpcReader = Box::new(ChunkedTransport::new(log, &[7, 13], 0));
        runtime::block_on(wait_for_boot_with_expectation(
            reader,
            BootExpectation::Resume,
        ))
        .expect("resume log followed by [KDBG resume:ok] should satisfy Resume expectation");
    }

    #[test]
    fn resume_expectation_fails_immediately_on_cold_boot_marker() {
        let reader: RpcReader = Box::new(ChunkedTransport::new(BOOT_LOG.as_bytes(), &[11], 0));
        let err = runtime::block_on(wait_for_boot_with_expectation(
            reader,
            BootExpectation::Resume,
        ))
        .err()
        .expect("cold boot must fail Resume expectation");
        assert!(
            matches!(err, BootError::ColdBootedInsteadOfResuming),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resume_expectation_requires_resumed_log_line() {
        let log = b"[KDBG resume:ok]\n";
        let reader: RpcReader = Box::new(ChunkedTransport::new(log, &[8], 0));
        let err = runtime::block_on(wait_for_boot_with_expectation(
            reader,
            BootExpectation::Resume,
        ))
        .err()
        .expect("missing resume log line must fail Resume expectation");
        assert!(
            matches!(err, BootError::MissingResumeLog),
            "unexpected error: {err}"
        );
    }

    struct ReadyInspectDispatcher;

    impl helios_wit_rpc::Dispatcher for ReadyInspectDispatcher {
        type Resource = core::convert::Infallible;

        fn supports(&self, instance: &str, func: &str) -> bool {
            instance.contains("helios:system/inspect") && func == "snapshot"
        }

        async fn dispatch<'a>(
            &'a self,
            ctx: helios_wit_rpc::ServerInvocation<'a, Self::Resource>,
            _instance: &'a str,
            _func: &'a str,
        ) -> Result<(), helios_wit_rpc::WireError> {
            let (_query, _limit): (inspect::Query, u32) = ctx.decode_request().await?;
            ctx.encode_response(Ok::<
                inspect::SnapshotResult,
                helios_wit_rpc::inspector::helios::system::filters::FilterError,
            >(inspect::SnapshotResult {
                timestamp: 1,
                truncated: false,
                publications: Vec::new(),
                entries: Vec::new(),
            }))
            .await
        }
    }

    #[test]
    fn connect_after_boot_retains_authenticated_server_machine_public_key() {
        use async_io::Async;
        use futures_lite::io::AsyncWriteExt as _;
        use helios_inspector_protocol::auth::{
            AuthPolicy, MACHINE_IDENTITY_HANDSHAKE_DOMAIN, SessionGrants, server_handshake,
            sign_machine_identity_seed,
        };
        use std::os::unix::net::UnixStream;

        let (host_sock, guest_sock) = UnixStream::pair().expect("socket pair");
        let identity = ClientIdentity::from_static_seed([0x11; 32]);
        let policy = AuthPolicy::single_static_key("dev", identity.public_key());
        let machine_seed = [0x42; 32];
        let expected_machine_pk = ClientIdentity::from_static_seed(machine_seed).public_key();

        let server = std::thread::spawn(move || {
            runtime::block_on(async move {
                let mut guest_read =
                    Async::new(guest_sock.try_clone().expect("clone guest read")).expect("read");
                let mut guest_write = Async::new(guest_sock).expect("write");
                guest_write
                    .write_all(b"[KDBG boot]\n[KDBG run:begin]\n")
                    .await
                    .expect("write stage markers");
                guest_write.flush().await.expect("flush stage markers");

                server_handshake(
                    &mut guest_read,
                    &mut guest_write,
                    TransportKind::Serial,
                    &policy,
                    &SessionGrants::full_worker_ceiling(),
                    expected_machine_pk,
                    1_700_000_000,
                    1,
                    None,
                    None,
                    |challenge| {
                        Ok(sign_machine_identity_seed(
                            &machine_seed,
                            MACHINE_IDENTITY_HANDSHAKE_DOMAIN,
                            challenge,
                        ))
                    },
                )
                .await
                .expect("server handshake");

                let endpoint =
                    helios_wit_rpc::Endpoint::new(guest_read, guest_write, ReadyInspectDispatcher);
                let _ = endpoint.drive().await;
            });
        });

        let io = SerialIo::from_parts(
            Box::new(Async::new(host_sock.try_clone().expect("clone host read")).expect("read")),
            Box::new(Async::new(host_sock).expect("write")),
        );
        let client = runtime::block_on(connect_after_boot_with_expectation(
            io,
            Some(&identity),
            BootExpectation::ColdBoot,
        ))
        .expect("connect_after_boot must succeed");
        assert_eq!(client.server_public_key(), Some(expected_machine_pk));
        drop(client);
        server.join().expect("server thread");
    }

    #[test]
    fn boot_sync_timeout_uses_default_when_unset_and_parses_valid_seconds() {
        assert_eq!(
            parse_boot_sync_timeout(None).expect("unset env uses default"),
            BOOT_SYNC_TIMEOUT
        );
        assert_eq!(
            parse_boot_sync_timeout(Some(std::ffi::OsString::from("120")))
                .expect("valid integer parses"),
            Duration::from_secs(120)
        );
    }

    #[test]
    fn boot_sync_timeout_rejects_unparseable_and_non_utf8_values() {
        for bad in ["", "abc", "-5", "18446744073709551616"] {
            let err = parse_boot_sync_timeout(Some(std::ffi::OsString::from(bad)))
                .expect_err("unparseable timeout must fail");
            assert!(
                matches!(
                    &err,
                    BootError::InvalidBootSyncTimeout { var, value, .. }
                        if *var == BOOT_SYNC_TIMEOUT_ENV && value == bad
                ),
                "unexpected error for {bad:?}: {err}"
            );
            let rendered = err.to_string();
            assert!(rendered.contains(BOOT_SYNC_TIMEOUT_ENV), "{rendered}");
            assert!(rendered.contains(bad), "{rendered}");
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let non_utf8 = std::ffi::OsString::from_vec(vec![0xff, b'1', b'2']);
            let err =
                parse_boot_sync_timeout(Some(non_utf8)).expect_err("non-UTF-8 timeout must fail");
            assert!(
                matches!(
                    &err,
                    BootError::BootSyncTimeoutNotUtf8 { var, .. }
                        if *var == BOOT_SYNC_TIMEOUT_ENV
                ),
                "unexpected error for non-UTF-8: {err}"
            );
            assert!(err.to_string().contains(BOOT_SYNC_TIMEOUT_ENV));
        }
    }

    #[test]
    fn parses_kernel_boot_phases_line_with_ansi_and_all_fields() {
        let line = "\x1b[1;32mINFO \x1b[0m [helios_kernel::boot::phases] \
            phase_count=8 \
            allocator_primed_ns=1200000 \
            logger_up_ns=5400000 \
            root_entropy_seeded_ns=11200000 \
            devices_installed_ns=48900000 \
            engine_built_ns=62100000 \
            program_service_ready_ns=64300000 \
            secondaries_online_ns=68500000 \
            init_spawned_ns=182400000 ";
        let parsed = parse_kernel_boot_phases(line).expect("boot phases line must parse");
        assert_eq!(
            parsed,
            KernelBootPhases {
                phase_count: Some(8),
                allocator_primed_ns: Some(1_200_000),
                logger_up_ns: Some(5_400_000),
                root_entropy_seeded_ns: Some(11_200_000),
                devices_installed_ns: Some(48_900_000),
                engine_built_ns: Some(62_100_000),
                program_service_ready_ns: Some(64_300_000),
                secondaries_online_ns: Some(68_500_000),
                init_spawned_ns: Some(182_400_000),
            }
        );
    }

    #[test]
    fn parses_partial_kernel_boot_phases_and_ignores_unrelated_lines() {
        assert_eq!(
            parse_kernel_boot_phases("INFO  [helios_kernel] Kernel initialized"),
            None
        );
        let partial = "INFO  [helios_kernel::boot::phases] phase_count=2 \
            secondaries_online_ns=9000 init_spawned_ns=12000 bogus=abc";
        let parsed = parse_kernel_boot_phases(partial).expect("partial boot phases must parse");
        assert_eq!(parsed.phase_count, Some(2));
        assert_eq!(parsed.allocator_primed_ns, None);
        assert_eq!(parsed.secondaries_online_ns, Some(9_000));
        assert_eq!(parsed.init_spawned_ns, Some(12_000));
    }

    #[test]
    fn wait_for_boot_with_observation_captures_kernel_phases_and_first_kernel_byte() {
        let stream = b"OpenSBI v1.3\n\
            \x1b[1;32mINFO \x1b[0m [helios_kernel] Kernel initialized on bootstrap processor=0\n\
            \x1b[1;32mINFO \x1b[0m [helios_kernel::boot::phases] phase_count=8 \
            allocator_primed_ns=100 logger_up_ns=200 root_entropy_seeded_ns=300 \
            devices_installed_ns=400 engine_built_ns=500 program_service_ready_ns=600 \
            secondaries_online_ns=700 init_spawned_ns=800\n\
            [KDBG boot]\n\
            [KDBG run:begin]\n";
        let spawned_at = Instant::now();
        let transport: RpcReader = Box::new(ChunkedTransport::new(stream, &[13, 37, 29, 64], 0));
        let (_, observation) = runtime::block_on(wait_for_boot_with_observation(
            transport,
            BootExpectation::ColdBoot,
        ))
        .expect("boot observation must succeed");
        assert!(
            observation.first_kernel_byte_at.is_some(),
            "first kernel byte timestamp must be captured"
        );
        let phases = observation
            .kernel_phases
            .as_ref()
            .expect("kernel phases must be parsed");
        assert_eq!(phases.allocator_primed_ns, Some(100));
        assert_eq!(phases.init_spawned_ns, Some(800));
        let timing = BootTiming::from_instants(spawned_at, observation, Instant::now());
        assert!(timing.first_kernel_byte_ms.is_some());
        assert!(timing.rpc_ready_ms >= 0.0);
        let formatted = timing.format_line();
        assert!(formatted.contains("first_kernel_byte_ms="), "{formatted}");
        assert!(formatted.contains("rpc_ready_ms="), "{formatted}");
        assert!(formatted.contains("init_spawned_ns=800"), "{formatted}");
    }
}
