use std::io;
use std::pin::Pin;

use futures_io::{AsyncRead, AsyncWrite};

use crate::error::WireError;

/// Non-blocking sink receiving interleaved guest console lines seen between
/// RPC frames.
///
/// Backed by an [`async_channel::Sender`] so the async frame reader hands off
/// each escaped line with `try_send` and never blocks on `stderr` or another
/// slow consumer while draining the serial link.
#[cfg(feature = "host")]
#[derive(Clone, Debug)]
pub struct ConsoleLineSink {
    sender: async_channel::Sender<String>,
}

#[cfg(feature = "host")]
impl ConsoleLineSink {
    /// Wraps an [`async_channel::Sender`] as a non-blocking console sink.
    pub const fn new(sender: async_channel::Sender<String>) -> Self {
        Self { sender }
    }

    /// Hands `line` to the sink without blocking. Lines are dropped if the
    /// receiver has closed or a bounded channel is full, because stalling the
    /// frame reader would lose guest serial bytes.
    pub fn send(&self, line: String) {
        let _ = self.sender.try_send(line);
    }
}

pub const FRAME_MAGIC: [u8; 8] = [0xff, 0x00, b'H', b'R', b'P', b'C', 0xaa, 0x55];

/// Largest frame payload the reader accepts, in bytes.
///
/// The largest legitimate payload is one raw-transfer chunk plus its
/// fixed fields, well under this; the bound exists so the length in a
/// frame header, which the peer controls, never sizes an allocation
/// beyond it.
pub const MAX_FRAME_SIZE: usize = 1 << 20;

/// Longest run of guest console bytes the frame scanner holds while it
/// waits for a newline or a frame header, in bytes.
///
/// Kernel log and panic lines are a few hundred bytes; the bound exists
/// so a guest that never terminates a line cannot grow the host's
/// buffer without limit.
#[cfg(feature = "host")]
pub(crate) const MAX_CONSOLE_LINE_BYTES: usize = 64 * 1024;

/// The line the kernel's panic path always writes to the console,
/// carrying the message and the source location on one line.
///
/// The frame scanner is the only host-side reader of the guest console
/// bytes that share the link with the frames, so it is the only place
/// that can turn a dead guest into an error instead of a wait.
#[cfg(feature = "host")]
const GUEST_PANIC_MARKER: &str = "Kernel panic:";

/// Console lines kept before the panic line so the report is whole.
///
/// A panic message may itself contain newlines, and the raw
/// `panicked at <file>:<line>` line precedes the kernel's own log
/// statement, so the line carrying the marker is the end of the report
/// and not all of it.
#[cfg(feature = "host")]
const GUEST_CONSOLE_LOOKBACK: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Open {
        invocation: u32,
        instance: String,
        func: String,
    },
    Accept {
        invocation: u32,
    },
    Reject {
        invocation: u32,
        message: String,
    },
    Data {
        invocation: u32,
        path: Vec<u32>,
        payload: Vec<u8>,
    },
    Close {
        invocation: u32,
        path: Vec<u32>,
    },
    Credit {
        invocation: u32,
        path: Vec<u32>,
        credits: u32,
    },
    ResourceDrop {
        handle: u32,
    },
    Fault {
        invocation: u32,
        error: WireError,
    },
}

pub async fn write_frame<T>(io: &mut T, frame: &Frame) -> io::Result<()>
where
    T: AsyncWrite + Unpin,
{
    let payload = encode_frame(frame)?;
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame payload is too large"))?;
    let mut frame =
        Vec::with_capacity(FRAME_MAGIC.len() + core::mem::size_of::<u32>() + payload.len());
    frame.extend_from_slice(&FRAME_MAGIC);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&payload);
    write_all(io, &frame).await?;
    flush(io).await
}

pub async fn read_frame<T>(io: &mut T) -> io::Result<Option<Frame>>
where
    T: AsyncRead + Unpin,
{
    #[cfg(feature = "host")]
    let echo = core::sync::atomic::AtomicBool::new(false);
    #[cfg(feature = "host")]
    return read_frame_with_echo(io, &echo, None).await;
    #[cfg(not(feature = "host"))]
    read_frame_inner(io).await
}

/// Reads the next framed RPC message while gating delivery of interleaved guest
/// serial console lines to `console_sink` on `echo_remote_serial`.
///
/// Stray lines are always emitted through `tracing` and checked for guest
/// panics (`GUEST_PANIC_MARKER`), even when `echo_remote_serial` is muted or
/// no sink is attached.
#[cfg(feature = "host")]
pub async fn read_frame_with_echo<T>(
    io: &mut T,
    echo_remote_serial: &core::sync::atomic::AtomicBool,
    console_sink: Option<&ConsoleLineSink>,
) -> io::Result<Option<Frame>>
where
    T: AsyncRead + Unpin,
{
    if !sync_to_frame(io, echo_remote_serial, console_sink).await? {
        return Ok(None);
    }

    let mut len = [0_u8; 4];
    read_exact(io, &mut len).await?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(WireError::FrameTooLarge {
            len,
            max: MAX_FRAME_SIZE,
        }
        .into());
    }

    let mut payload = vec![0_u8; len];
    read_exact(io, &mut payload).await?;
    Ok(Some(decode_frame(&payload)?))
}

#[cfg(not(feature = "host"))]
async fn read_frame_inner<T>(io: &mut T) -> io::Result<Option<Frame>>
where
    T: AsyncRead + Unpin,
{
    if !sync_to_frame(io).await? {
        return Ok(None);
    }

    let mut len = [0_u8; 4];
    read_exact(io, &mut len).await?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(WireError::FrameTooLarge {
            len,
            max: MAX_FRAME_SIZE,
        }
        .into());
    }

    let mut payload = vec![0_u8; len];
    read_exact(io, &mut payload).await?;
    Ok(Some(decode_frame(&payload)?))
}

async fn sync_to_frame<T>(
    io: &mut T,
    #[cfg(feature = "host")] echo_remote_serial: &core::sync::atomic::AtomicBool,
    #[cfg(feature = "host")] console_sink: Option<&ConsoleLineSink>,
) -> io::Result<bool>
where
    T: AsyncRead + Unpin,
{
    let mut matched = 0usize;
    #[cfg(feature = "host")]
    let mut stray = Vec::new();
    #[cfg(feature = "host")]
    let mut console = GuestConsole::default();
    loop {
        let mut byte = [0_u8; 1];
        match std::future::poll_fn(|cx| Pin::new(&mut *io).poll_read(cx, &mut byte)).await {
            Ok(0) if matched == 0 => {
                #[cfg(feature = "host")]
                flush_stray_bytes(
                    &mut stray,
                    &mut console,
                    echo_remote_serial.load(core::sync::atomic::Ordering::Acquire),
                    console_sink,
                )?;
                return Ok(false);
            }
            Ok(0) => {
                #[cfg(feature = "host")]
                flush_stray_bytes(
                    &mut stray,
                    &mut console,
                    echo_remote_serial.load(core::sync::atomic::Ordering::Acquire),
                    console_sink,
                )?;
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated frame header",
                ));
            }
            Ok(_) => {}
            Err(error) => return Err(error),
        }

        if byte[0] == FRAME_MAGIC[matched] {
            matched += 1;
            if matched == FRAME_MAGIC.len() {
                #[cfg(feature = "host")]
                flush_stray_bytes(
                    &mut stray,
                    &mut console,
                    echo_remote_serial.load(core::sync::atomic::Ordering::Acquire),
                    console_sink,
                )?;
                return Ok(true);
            }
        } else {
            #[cfg(feature = "host")]
            {
                if matched != 0 {
                    stray.extend_from_slice(&FRAME_MAGIC[..matched]);
                }
                if byte[0] == FRAME_MAGIC[0] {
                    matched = 1;
                } else {
                    stray.push(byte[0]);
                    matched = 0;
                }
                flush_stray_bytes_on_newline(
                    &mut stray,
                    &mut console,
                    echo_remote_serial.load(core::sync::atomic::Ordering::Acquire),
                    console_sink,
                )?;
                if stray.len() > MAX_CONSOLE_LINE_BYTES {
                    return Err(WireError::ConsoleLineTooLong {
                        max: MAX_CONSOLE_LINE_BYTES,
                    }
                    .into());
                }
            }
            #[cfg(not(feature = "host"))]
            {
                matched = usize::from(byte[0] == FRAME_MAGIC[0]);
            }
        }
    }
}

/// The tail of the guest console this frame scan has seen.
///
/// The scanner is the only host-side reader of the console bytes that
/// share the link with the frames, so the context of a fatal line
/// exists here and nowhere else.
#[cfg(feature = "host")]
#[derive(Default)]
pub(crate) struct GuestConsole {
    recent: std::collections::VecDeque<String>,
}

#[cfg(feature = "host")]
impl GuestConsole {
    /// The panic report ending at `line`, or `None` while the guest is
    /// still alive. Remembers the line either way.
    fn read(&mut self, line: &str) -> Option<String> {
        let report = line.contains(GUEST_PANIC_MARKER).then(|| {
            self.recent
                .iter()
                .map(String::as_str)
                .chain(core::iter::once(line))
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(" / ")
        });
        if self.recent.len() == GUEST_CONSOLE_LOOKBACK {
            self.recent.pop_front();
        }
        self.recent.push_back(line.to_owned());
        report
    }
}

/// One console line with the escape sequences the guest colours its log
/// with removed, which is the form a panic report is quoted in.
///
/// Dropping the escape character alone would leave the rest of each
/// sequence — `[1;31m` — in the middle of a report that ends up in a
/// JSON error field, so the whole sequence goes.
#[cfg(feature = "host")]
fn printable_console_line(line: &[u8]) -> String {
    let stripped = strip_ansi_escapes::strip(line);
    String::from_utf8_lossy(&stripped)
        .chars()
        .filter(|character| !character.is_control())
        .collect::<String>()
        .trim()
        .to_owned()
}

#[cfg(feature = "host")]
fn format_stray_bytes(stray: &[u8]) -> String {
    let mut formatted = String::with_capacity(stray.len());
    for &byte in stray {
        match byte {
            b'\n' => formatted.push_str("\\n"),
            b'\r' => formatted.push_str("\\r"),
            b'\t' => formatted.push_str("\\t"),
            0x20..=0x7e => formatted.push(char::from(byte)),
            other => {
                formatted.push_str("\\x");
                formatted.push(char::from(HEX[(other >> 4) as usize]));
                formatted.push(char::from(HEX[(other & 0x0f) as usize]));
            }
        }
    }
    formatted
}

#[cfg(feature = "host")]
pub(crate) fn flush_stray_bytes_on_newline(
    stray: &mut Vec<u8>,
    console: &mut GuestConsole,
    echo: bool,
    console_sink: Option<&ConsoleLineSink>,
) -> io::Result<()> {
    if stray
        .last()
        .is_some_and(|byte| matches!(*byte, b'\n' | b'\r'))
    {
        flush_stray_bytes(stray, console, echo, console_sink)?;
    }
    Ok(())
}

#[cfg(feature = "host")]
pub(crate) fn flush_stray_bytes(
    stray: &mut Vec<u8>,
    console: &mut GuestConsole,
    echo: bool,
    console_sink: Option<&ConsoleLineSink>,
) -> io::Result<()> {
    if stray.is_empty() {
        return Ok(());
    }

    let report = console.read(&printable_console_line(stray));
    let formatted = format_stray_bytes(stray);
    tracing::debug!(line = %formatted, "remote serial");
    if echo && let Some(sink) = console_sink {
        sink.send(formatted);
    }
    stray.clear();

    // The line is forwarded (when enabled) before it is judged: a panic report
    // is the last thing the guest ever says, and it ends the session either way.
    match report {
        Some(report) => Err(crate::error::TransportError::GuestPanicked { report }.into()),
        None => Ok(()),
    }
}

#[cfg(feature = "host")]
const HEX: &[u8; 16] = b"0123456789abcdef";

async fn write_all<T>(io: &mut T, mut bytes: &[u8]) -> io::Result<()>
where
    T: AsyncWrite + Unpin,
{
    while !bytes.is_empty() {
        let written = std::future::poll_fn(|cx| Pin::new(&mut *io).poll_write(cx, bytes)).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "async writer returned zero bytes",
            ));
        }
        bytes = &bytes[written..];
    }
    Ok(())
}

async fn flush<T>(io: &mut T) -> io::Result<()>
where
    T: AsyncWrite + Unpin,
{
    std::future::poll_fn(|cx| Pin::new(&mut *io).poll_flush(cx)).await
}

async fn read_exact<T>(io: &mut T, mut buffer: &mut [u8]) -> io::Result<()>
where
    T: AsyncRead + Unpin,
{
    while !buffer.is_empty() {
        let read = std::future::poll_fn(|cx| Pin::new(&mut *io).poll_read(cx, buffer)).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated frame payload",
            ));
        }
        let (_, rest) = buffer.split_at_mut(read);
        buffer = rest;
    }
    Ok(())
}

pub fn encode_frame(frame: &Frame) -> io::Result<Vec<u8>> {
    let mut payload = Vec::new();
    match frame {
        Frame::Open {
            invocation,
            instance,
            func,
        } => {
            payload.push(0);
            encode_u32(&mut payload, *invocation);
            encode_string(&mut payload, instance)?;
            encode_string(&mut payload, func)?;
        }
        Frame::Accept { invocation } => {
            payload.push(1);
            encode_u32(&mut payload, *invocation);
        }
        Frame::Reject {
            invocation,
            message,
        } => {
            payload.push(2);
            encode_u32(&mut payload, *invocation);
            encode_string(&mut payload, message)?;
        }
        Frame::Data {
            invocation,
            path,
            payload: bytes,
        } => {
            payload.push(3);
            encode_u32(&mut payload, *invocation);
            encode_u32_vec(&mut payload, path)?;
            encode_bytes(&mut payload, bytes)?;
        }
        Frame::Close { invocation, path } => {
            payload.push(4);
            encode_u32(&mut payload, *invocation);
            encode_u32_vec(&mut payload, path)?;
        }
        Frame::Credit {
            invocation,
            path,
            credits,
        } => {
            payload.push(5);
            encode_u32(&mut payload, *invocation);
            encode_u32_vec(&mut payload, path)?;
            encode_u32(&mut payload, *credits);
        }
        Frame::ResourceDrop { handle } => {
            payload.push(6);
            encode_u32(&mut payload, *handle);
        }
        Frame::Fault { invocation, error } => {
            payload.push(7);
            encode_u32(&mut payload, *invocation);
            encode_wire_error(&mut payload, error)?;
        }
    }
    Ok(payload)
}

pub fn decode_frame(mut payload: &[u8]) -> io::Result<Frame> {
    let Some(tag) = payload.first().copied() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty frame payload",
        ));
    };
    payload = &payload[1..];
    match tag {
        0 => Ok(Frame::Open {
            invocation: decode_u32(&mut payload)?,
            instance: decode_string(&mut payload)?,
            func: decode_string(&mut payload)?,
        }),
        1 => Ok(Frame::Accept {
            invocation: decode_u32(&mut payload)?,
        }),
        2 => Ok(Frame::Reject {
            invocation: decode_u32(&mut payload)?,
            message: decode_string(&mut payload)?,
        }),
        3 => Ok(Frame::Data {
            invocation: decode_u32(&mut payload)?,
            path: decode_u32_vec(&mut payload)?,
            payload: decode_bytes(&mut payload)?,
        }),
        4 => Ok(Frame::Close {
            invocation: decode_u32(&mut payload)?,
            path: decode_u32_vec(&mut payload)?,
        }),
        5 => Ok(Frame::Credit {
            invocation: decode_u32(&mut payload)?,
            path: decode_u32_vec(&mut payload)?,
            credits: decode_u32(&mut payload)?,
        }),
        6 => Ok(Frame::ResourceDrop {
            handle: decode_u32(&mut payload)?,
        }),
        7 => Ok(Frame::Fault {
            invocation: decode_u32(&mut payload)?,
            error: decode_wire_error(&mut payload)?,
        }),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown frame tag {other}"),
        )),
    }
}

fn encode_wire_error(buffer: &mut Vec<u8>, error: &WireError) -> io::Result<()> {
    match error {
        WireError::FrameTooLarge { len, max } => {
            buffer.push(0);
            encode_u64(buffer, *len as u64);
            encode_u64(buffer, *max as u64);
        }
        WireError::LengthExceedsInput {
            field,
            len,
            needed,
            remaining,
        } => {
            buffer.push(1);
            buffer.push(encode_field_kind(field));
            encode_u32(buffer, *len);
            encode_u64(buffer, *needed as u64);
            encode_u64(buffer, *remaining as u64);
        }
        WireError::ConsoleLineTooLong { max } => {
            buffer.push(2);
            encode_u64(buffer, *max as u64);
        }
        WireError::InboundBacklogExceeded {
            invocation,
            held,
            max,
        } => {
            buffer.push(3);
            encode_u32(buffer, *invocation);
            encode_u64(buffer, *held as u64);
            encode_u64(buffer, *max as u64);
        }
        WireError::TooManyInboundPaths { invocation, max } => {
            buffer.push(4);
            encode_u32(buffer, *invocation);
            encode_u64(buffer, *max as u64);
        }
        WireError::StreamCreditExceeded { invocation, path } => {
            buffer.push(5);
            encode_u32(buffer, *invocation);
            encode_u32_vec(buffer, path)?;
        }
        WireError::CreditOverflow {
            invocation,
            path,
            credits,
        } => {
            buffer.push(6);
            encode_u32(buffer, *invocation);
            encode_u32_vec(buffer, path)?;
            encode_u32(buffer, *credits);
        }
        WireError::InvalidResourceHandle { handle } => {
            buffer.push(7);
            encode_u32(buffer, *handle);
        }
        WireError::ResourceTypeMismatch {
            handle,
            expected,
            actual,
        } => {
            buffer.push(8);
            encode_u32(buffer, *handle);
            encode_string(buffer, expected)?;
            encode_string(buffer, actual)?;
        }
        WireError::ResourceBorrowed { handle } => {
            buffer.push(9);
            encode_u32(buffer, *handle);
        }
        WireError::MalformedPayload { context, detail } => {
            buffer.push(10);
            encode_string(buffer, context)?;
            encode_string(buffer, detail)?;
        }
    }
    Ok(())
}

fn decode_wire_error(payload: &mut &[u8]) -> io::Result<WireError> {
    let Some(tag) = payload.first().copied() else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated wire error tag",
        ));
    };
    *payload = &payload[1..];
    match tag {
        0 => Ok(WireError::FrameTooLarge {
            len: decode_usize(payload)?,
            max: decode_usize(payload)?,
        }),
        1 => {
            let Some(kind) = payload.first().copied() else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated field kind",
                ));
            };
            *payload = &payload[1..];
            Ok(WireError::LengthExceedsInput {
                field: decode_field_kind(kind),
                len: decode_u32(payload)?,
                needed: decode_usize(payload)?,
                remaining: decode_usize(payload)?,
            })
        }
        2 => Ok(WireError::ConsoleLineTooLong {
            max: decode_usize(payload)?,
        }),
        3 => Ok(WireError::InboundBacklogExceeded {
            invocation: decode_u32(payload)?,
            held: decode_usize(payload)?,
            max: decode_usize(payload)?,
        }),
        4 => Ok(WireError::TooManyInboundPaths {
            invocation: decode_u32(payload)?,
            max: decode_usize(payload)?,
        }),
        5 => Ok(WireError::StreamCreditExceeded {
            invocation: decode_u32(payload)?,
            path: decode_u32_vec(payload)?,
        }),
        6 => Ok(WireError::CreditOverflow {
            invocation: decode_u32(payload)?,
            path: decode_u32_vec(payload)?,
            credits: decode_u32(payload)?,
        }),
        7 => Ok(WireError::InvalidResourceHandle {
            handle: decode_u32(payload)?,
        }),
        8 => Ok(WireError::ResourceTypeMismatch {
            handle: decode_u32(payload)?,
            expected: decode_string(payload)?,
            actual: decode_string(payload)?,
        }),
        9 => Ok(WireError::ResourceBorrowed {
            handle: decode_u32(payload)?,
        }),
        10 => Ok(WireError::MalformedPayload {
            context: decode_string(payload)?,
            detail: decode_string(payload)?,
        }),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown wire error tag {other}"),
        )),
    }
}

fn encode_field_kind(field: &'static str) -> u8 {
    match field {
        "byte slice" => 0,
        "u32 vector" => 1,
        "list" => 2,
        "string" => 3,
        "stream batch" => 4,
        _ => 255,
    }
}

fn decode_field_kind(tag: u8) -> &'static str {
    match tag {
        0 => "byte slice",
        1 => "u32 vector",
        2 => "list",
        3 => "string",
        4 => "stream batch",
        _ => "payload field",
    }
}

fn encode_u32(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(buffer: &mut Vec<u8>, value: u64) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

fn decode_u32(payload: &mut &[u8]) -> io::Result<u32> {
    if payload.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated u32 field",
        ));
    }
    let (raw, rest) = payload.split_at(4);
    *payload = rest;
    let mut bytes = [0_u8; 4];
    bytes.copy_from_slice(raw);
    Ok(u32::from_le_bytes(bytes))
}

fn decode_u64(payload: &mut &[u8]) -> io::Result<u64> {
    if payload.len() < 8 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated u64 field",
        ));
    }
    let (raw, rest) = payload.split_at(8);
    *payload = rest;
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(raw);
    Ok(u64::from_le_bytes(bytes))
}

fn decode_usize(payload: &mut &[u8]) -> io::Result<usize> {
    let raw = decode_u64(payload)?;
    usize::try_from(raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "usize overflow"))
}

fn encode_string(buffer: &mut Vec<u8>, value: &str) -> io::Result<()> {
    encode_bytes(buffer, value.as_bytes())
}

fn decode_string(payload: &mut &[u8]) -> io::Result<String> {
    String::from_utf8(decode_bytes(payload)?)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn encode_bytes(buffer: &mut Vec<u8>, value: &[u8]) -> io::Result<()> {
    let len = u32::try_from(value.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "byte slice exceeds u32"))?;
    encode_u32(buffer, len);
    buffer.extend_from_slice(value);
    Ok(())
}

fn decode_bytes(payload: &mut &[u8]) -> io::Result<Vec<u8>> {
    let len = checked_len(payload, "byte slice", 1)?;
    let (bytes, rest) = payload.split_at(len);
    *payload = rest;
    Ok(bytes.to_vec())
}

fn encode_u32_vec(buffer: &mut Vec<u8>, values: &[u32]) -> io::Result<()> {
    let len = u32::try_from(values.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path exceeds u32 length"))?;
    encode_u32(buffer, len);
    for value in values {
        encode_u32(buffer, *value);
    }
    Ok(())
}

fn decode_u32_vec(payload: &mut &[u8]) -> io::Result<Vec<u32>> {
    let len = checked_len(payload, "u32 vector", core::mem::size_of::<u32>())?;
    let mut values = Vec::with_capacity(len);
    for _ in 0..len {
        values.push(decode_u32(payload)?);
    }
    Ok(values)
}

/// Reads a `u32` element count and returns it once `payload` is known
/// to hold `count * element_size` more bytes.
///
/// Every length-prefixed field is sized through this, so nothing is
/// allocated from a count the remaining input cannot back.
fn checked_len(payload: &mut &[u8], field: &'static str, element_size: usize) -> io::Result<usize> {
    let count = decode_u32(payload)?;
    let remaining = payload.len();
    // A count that overflows `usize` cannot fit in any input either.
    let needed = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(element_size))
        .unwrap_or(usize::MAX);
    if needed > remaining {
        return Err(WireError::LengthExceedsInput {
            field,
            len: count,
            needed,
            remaining,
        }
        .into());
    }
    // `needed <= remaining` implies `count <= remaining`.
    Ok(count as usize)
}

#[cfg(all(test, feature = "host"))]
mod tests {
    use super::*;
    use crate::error::TransportError;

    /// The four console lines the aarch64 bench lane's guest died on,
    /// colour codes and all, as the frame scanner sees them. The panic
    /// message itself contains a newline, so the kernel's own log
    /// statement is the fourth of them and carries only its first half.
    const PANIC_LINES: [&[u8]; 4] = [
        b"panicked at kernel/src/wasmtime_adapter/component_host/service/mod.rs:484:13:\n",
        b"failed to exec embedded system component:\n",
        b"debugger component trapped: instance terminated: OutOfMemory\n",
        b"\x1b[1;31mERROR\x1b[0m [helios_kernel] Kernel panic: failed to exec embedded system component:\n",
    ];

    fn console_report(lines: &[&[u8]]) -> Option<String> {
        let mut console = GuestConsole::default();
        let mut report = None;
        for line in lines {
            report = console.read(&printable_console_line(line)).or(report);
        }
        report
    }

    #[test]
    fn a_panic_report_carries_the_lines_that_led_to_it() {
        let report = console_report(&PANIC_LINES).expect("the console carries a panic report");
        assert_eq!(
            report,
            "panicked at kernel/src/wasmtime_adapter/component_host/service/mod.rs:484:13: / \
failed to exec embedded system component: / \
debugger component trapped: instance terminated: OutOfMemory / \
ERROR [helios_kernel] Kernel panic: failed to exec embedded system component:"
        );
    }

    #[test]
    fn a_terminal_panic_marker_retains_the_exception_message() {
        let report = console_report(&[
            b"panicked at x86/src/exceptions.rs:210:9:\n",
            b"unhandled x86 kernel exception after Wasmtime dispatch: fault details\n",
            b"Kernel panic:\n",
        ])
        .expect("the terminal marker carries the complete report");
        assert_eq!(
            report,
            "panicked at x86/src/exceptions.rs:210:9: / \
unhandled x86 kernel exception after Wasmtime dispatch: fault details / Kernel panic:"
        );
    }

    #[test]
    fn the_look_back_does_not_reach_past_its_bound() {
        let mut lines = vec![b"INFO [helios_kernel] Kernel is ready\n".as_slice()];
        lines.extend_from_slice(&PANIC_LINES);
        let report = console_report(&lines).expect("the console carries a panic report");
        assert!(
            !report.contains("Kernel is ready"),
            "only the {GUEST_CONSOLE_LOOKBACK} lines before the panic are context: {report}"
        );
    }

    #[test]
    fn an_ordinary_console_line_is_not_a_panic_report() {
        assert!(console_report(&[b"INFO [helios_kernel] Kernel is ready\n"]).is_none());
    }

    #[test]
    fn a_flushed_panic_line_ends_the_session() {
        let mut console = GuestConsole::default();
        let mut error = None;
        for line in PANIC_LINES {
            let mut stray = line.to_vec();
            error = flush_stray_bytes(&mut stray, &mut console, false, None)
                .err()
                .or(error);
        }
        let error = error.expect("a panic must end the read");
        let transport = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<TransportError>())
            .expect("the error carries the typed transport fault");
        assert!(
            transport
                .guest_panic()
                .is_some_and(|report| report.contains("instance terminated: OutOfMemory")),
            "the fault names what the guest died of: {transport}"
        );
    }

    fn wire_error(error: &io::Error) -> &WireError {
        WireError::from_io(error).expect("the error carries the typed wire fault")
    }

    #[test]
    fn a_vector_length_the_input_cannot_back_is_refused_before_allocating() {
        // u32::MAX elements would be a 16 GiB reservation; only 4 bytes follow.
        let mut input = Vec::new();
        encode_u32(&mut input, u32::MAX);
        encode_u32(&mut input, 7);
        let error = decode_u32_vec(&mut input.as_slice()).expect_err("length exceeds input");
        assert_eq!(
            wire_error(&error),
            &WireError::LengthExceedsInput {
                field: "u32 vector",
                len: u32::MAX,
                needed: u32::MAX as usize * 4,
                remaining: 4,
            }
        );
    }

    #[test]
    fn a_vector_exactly_filling_the_input_decodes() {
        let mut input = Vec::new();
        encode_u32_vec(&mut input, &[1, 2, 3]).expect("encodes");
        assert_eq!(
            decode_u32_vec(&mut input.as_slice()).expect("decodes"),
            [1, 2, 3]
        );
    }

    #[test]
    fn a_byte_length_the_input_cannot_back_is_refused() {
        let mut input = Vec::new();
        encode_u32(&mut input, u32::MAX);
        input.extend_from_slice(b"abc");
        let error = decode_bytes(&mut input.as_slice()).expect_err("length exceeds input");
        assert!(matches!(
            wire_error(&error),
            WireError::LengthExceedsInput {
                len: u32::MAX,
                remaining: 3,
                ..
            }
        ));
    }

    #[test]
    fn an_oversized_frame_header_is_refused() {
        let mut input = FRAME_MAGIC.to_vec();
        input.extend_from_slice(&u32::MAX.to_le_bytes());
        let error = futures_lite::future::block_on(read_frame(&mut input.as_slice()))
            .expect_err("frame exceeds maximum");
        assert_eq!(
            wire_error(&error),
            &WireError::FrameTooLarge {
                len: u32::MAX as usize,
                max: MAX_FRAME_SIZE,
            }
        );
    }

    #[test]
    fn an_unterminated_console_line_is_refused() {
        let input = vec![b'x'; MAX_CONSOLE_LINE_BYTES + 1];
        let echo = core::sync::atomic::AtomicBool::new(false);
        let error =
            futures_lite::future::block_on(sync_to_frame(&mut input.as_slice(), &echo, None))
                .expect_err("the line never ends");
        assert_eq!(
            wire_error(&error),
            &WireError::ConsoleLineTooLong {
                max: MAX_CONSOLE_LINE_BYTES
            }
        );
    }

    #[test]
    fn a_console_line_at_the_maximum_is_accepted() {
        let mut input = vec![b'x'; MAX_CONSOLE_LINE_BYTES - 1];
        input.push(b'\n');
        let echo = core::sync::atomic::AtomicBool::new(false);
        let found =
            futures_lite::future::block_on(sync_to_frame(&mut input.as_slice(), &echo, None))
                .expect("a line within the bound is console output");
        assert!(!found, "no frame header was present");
    }

    #[test]
    fn a_flushed_console_line_leaves_the_session_alone() {
        let mut console = GuestConsole::default();
        let mut stray = b"INFO [helios_kernel] Kernel is ready\n".to_vec();
        flush_stray_bytes(&mut stray, &mut console, false, None)
            .expect("an ordinary line is not a fault");
        assert!(stray.is_empty());
    }

    #[test]
    fn stray_bytes_forward_escaped_lines_to_console_sink_when_echo_enabled() {
        let (tx, rx) = async_channel::unbounded();
        let sink = ConsoleLineSink::new(tx);
        let echo = core::sync::atomic::AtomicBool::new(true);

        let expected_frame = Frame::Accept { invocation: 7 };
        let mut stream = futures_lite::io::Cursor::new(Vec::new());
        futures_lite::future::block_on(async {
            let mut input = b"boot\tok\r\n\x1b[1mwarn\xfe\n".to_vec();
            write_frame(&mut stream, &expected_frame)
                .await
                .expect("encode frame");
            input.extend_from_slice(&stream.into_inner());

            let decoded = read_frame_with_echo(&mut input.as_slice(), &echo, Some(&sink))
                .await
                .expect("read frame")
                .expect("frame present");
            assert_eq!(decoded, expected_frame);
        });

        let mut lines = Vec::new();
        while let Ok(line) = rx.try_recv() {
            lines.push(line);
        }
        assert_eq!(lines, vec!["boot\\tok\\r", "\\n", "\\x1b[1mwarn\\xfe\\n"]);
    }

    #[test]
    fn stray_bytes_muted_skip_sink_but_still_detect_panic() {
        let (tx, rx) = async_channel::unbounded();
        let sink = ConsoleLineSink::new(tx);
        let echo = core::sync::atomic::AtomicBool::new(false);

        let mut input = Vec::new();
        for line in PANIC_LINES {
            input.extend_from_slice(line);
        }

        let error = futures_lite::future::block_on(read_frame_with_echo(
            &mut input.as_slice(),
            &echo,
            Some(&sink),
        ))
        .expect_err("panic line must fail the read even when echo is muted");
        assert!(rx.try_recv().is_err(), "muted echo must not enqueue lines");
        let transport = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<TransportError>())
            .expect("error carries TransportError");
        assert!(
            transport
                .guest_panic()
                .is_some_and(|report| report.contains("instance terminated: OutOfMemory")),
            "panic report preserved: {transport}"
        );
    }

    #[test]
    fn full_console_sink_never_blocks_frame_reader() {
        let (tx, rx) = async_channel::bounded(1);
        tx.try_send("already-full".to_owned())
            .expect("fill bounded sink");
        let sink = ConsoleLineSink::new(tx);
        let echo = core::sync::atomic::AtomicBool::new(true);

        let expected_frame = Frame::Accept { invocation: 19 };
        futures_lite::future::block_on(async {
            let mut input = b"line one\nline two\n".to_vec();
            let mut encoded = futures_lite::io::Cursor::new(Vec::new());
            write_frame(&mut encoded, &expected_frame)
                .await
                .expect("encode frame");
            input.extend_from_slice(&encoded.into_inner());

            let decoded = read_frame_with_echo(&mut input.as_slice(), &echo, Some(&sink))
                .await
                .expect("full sink must not stall frame read")
                .expect("frame present");
            assert_eq!(decoded, expected_frame);
        });
        assert_eq!(rx.try_recv().ok().as_deref(), Some("already-full"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn credit_resource_drop_and_fault_frames_round_trip() {
        let frames = [
            Frame::Credit {
                invocation: 9,
                path: vec![1, 3],
                credits: 16,
            },
            Frame::ResourceDrop { handle: 42 },
            Frame::Fault {
                invocation: 9,
                error: WireError::InvalidResourceHandle { handle: 42 },
            },
            Frame::Fault {
                invocation: 11,
                error: WireError::ResourceTypeMismatch {
                    handle: 7,
                    expected: "counter".to_owned(),
                    actual: "session".to_owned(),
                },
            },
            Frame::Fault {
                invocation: 12,
                error: WireError::StreamCreditExceeded {
                    invocation: 12,
                    path: vec![0, 2],
                },
            },
        ];
        futures_lite::future::block_on(async {
            let mut buffer = futures_lite::io::Cursor::new(Vec::new());
            for frame in &frames {
                write_frame(&mut buffer, frame)
                    .await
                    .expect("encode wire frame");
            }
            let raw = buffer.into_inner();
            let mut slice = raw.as_slice();
            for expected in &frames {
                let decoded = read_frame(&mut slice)
                    .await
                    .expect("decode wire frame")
                    .expect("frame present");
                assert_eq!(&decoded, expected);
            }
            assert_eq!(read_frame(&mut slice).await.expect("eof"), None);
        });
    }
}
