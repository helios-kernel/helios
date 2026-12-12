//! Bounded duplex capability channels, shared-memory buffers, and cross-ABI
//! stream listeners (`helios:system/ipc`).
//!
//! [`channel`] mints a connected `(Endpoint, Endpoint)` pair. [`listen`] mints
//! a `(Listener, Connector)` pair whose `Connector` can connect directly from
//! Wasm or be granted into a Linux container via
//! `ContainerBuilder::socket_bridge`. [`create_shared_buffer`] allocates a
//! capability-scoped `UserMemoryPool`-backed [`SharedBuffer`] that can be
//! monotonically attenuated and attached to IPC messages.

use crate::bindings::helios::system::ipc as raw;
pub use crate::bindings::helios::system::ipc::{
    Attachment, BufferError, BufferRights, Connector, Endpoint, Image, ImageBuffer, IpcError,
    Listener, Message, SharedBuffer, SignalSource, Timeline,
};

/// Allocates a new zero-filled [`SharedBuffer`] of `len` bytes with full
/// `READ | WRITE` rights.
pub fn create_shared_buffer(len: u64) -> Result<SharedBuffer, BufferError> {
    raw::create_shared_buffer(len)
}

/// Creates a connected pair of bounded duplex capability endpoints.
pub fn channel() -> (Endpoint, Endpoint) {
    raw::channel()
}

/// Creates a bounded [`Listener`] and its initial client [`Connector`].
/// Passing `backlog == 0` selects the kernel default.
pub fn listen(backlog: u32) -> (Listener, Connector) {
    raw::listen(backlog)
}

/// Claims the endpoint granted to this instance at launch under `name`, or
/// returns `None` if no unclaimed grant carries that name.
pub fn take(name: &str) -> Option<Endpoint> {
    raw::take(name)
}
