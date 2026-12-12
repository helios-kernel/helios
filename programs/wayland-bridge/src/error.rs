#![forbid(unsafe_code)]

//! Typed error hierarchy for `helios-wayland-bridge`.

use helios_api::gpu::GpuError;
use helios_api::ipc::{BufferError, IpcError};
use helios_api::surface::SurfaceError;
use helios_api::sync::TimelineError;
use thiserror::Error;

use crate::protocol::wl_display;

/// Low-level Wayland wire framing or argument decoding failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WireError {
    #[error("message header declared invalid size {size} (must be 8..={max} and 4-byte aligned)")]
    InvalidMessageSize { size: u16, max: u16 },
    #[error("incoming stream buffer exceeded limit ({limit} bytes)")]
    ReceiveBufferOverflow { limit: usize },
    #[error("incoming attachment queue exceeded limit ({limit} attachments)")]
    AttachmentQueueOverflow { limit: usize },
    #[error("truncated argument: needed {needed} bytes, only {remaining} left")]
    Truncated { needed: usize, remaining: usize },
    #[error("string length {len} exceeds maximum {max}")]
    StringTooLong { len: usize, max: usize },
    #[error("array length {len} exceeds maximum {max}")]
    ArrayTooLong { len: usize, max: usize },
    #[error("non-empty wire string missing trailing NUL byte")]
    MissingStringNul,
    #[error("wire string is not valid UTF-8")]
    InvalidUtf8,
    #[error("expected non-null wire string")]
    UnexpectedNullString,
    #[error("missing required fd attachment")]
    MissingFd,
    #[error("message contained {trailing} unconsumed trailing bytes")]
    TrailingBytes { trailing: usize },
    #[error("outbound message size {size} exceeds wire limit {max}")]
    MessageTooLarge { size: usize, max: usize },
}

/// Fatal Wayland protocol error reported back to the client via `wl_display.error`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("wayland protocol error on object {object_id} (code {code}): {message}")]
pub struct ProtocolError {
    pub object_id: u32,
    pub code: u32,
    pub message: String,
}

impl ProtocolError {
    #[must_use]
    pub fn new(object_id: u32, code: u32, message: impl Into<String>) -> Self {
        Self {
            object_id,
            code,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn invalid_object(object_id: u32, message: impl Into<String>) -> Self {
        Self::new(
            wl_display::OBJECT_ID,
            wl_display::ERROR_INVALID_OBJECT,
            format!("object {object_id}: {}", message.into()),
        )
    }

    #[must_use]
    pub fn invalid_method(object_id: u32, message: impl Into<String>) -> Self {
        Self::new(object_id, wl_display::ERROR_INVALID_METHOD, message)
    }

    #[must_use]
    pub fn no_memory(object_id: u32, message: impl Into<String>) -> Self {
        Self::new(object_id, wl_display::ERROR_NO_MEMORY, message)
    }

    #[must_use]
    pub fn implementation(object_id: u32, message: impl Into<String>) -> Self {
        Self::new(object_id, wl_display::ERROR_IMPLEMENTATION, message)
    }
}

/// Backend errors from Helios IPC, shared buffers, GPU images, sync timelines, or desktop surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BackendError {
    #[error("surface error: {0}")]
    Surface(#[from] SurfaceError),
    #[error("gpu error: {0}")]
    Gpu(#[from] GpuError),
    #[error("timeline error: {0:?}")]
    Timeline(TimelineError),
    #[error("shared buffer error: {0:?}")]
    Buffer(BufferError),
    #[error("IPC transport error: {0:?}")]
    Ipc(IpcError),
    #[error("backend operation failed: {0}")]
    Other(String),
}

impl From<TimelineError> for BackendError {
    fn from(error: TimelineError) -> Self {
        Self::Timeline(error)
    }
}

impl From<BufferError> for BackendError {
    fn from(error: BufferError) -> Self {
        Self::Buffer(error)
    }
}

impl From<IpcError> for BackendError {
    fn from(error: IpcError) -> Self {
        Self::Ipc(error)
    }
}

/// Top-level CLI and daemon errors for `wayland-bridge`.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("invalid arguments: {0}")]
    InvalidArgs(String),
    #[error("no granted IPC endpoint `{channel}` and no launch command provided")]
    NoEndpoint { channel: String },
    #[error("container setup failed: {0}")]
    Container(String),
    #[error("backend error: {0}")]
    Backend(#[from] BackendError),
}
