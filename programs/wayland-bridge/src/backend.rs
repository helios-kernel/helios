#![forbid(unsafe_code)]

//! Backend traits abstracting Helios `SharedBuffer`, `Surface`, and `Endpoint`.
//!
//! All protocol parsing, window management, SHM pixel blitting, and evdev input
//! translation are generic over these traits with static dispatch (no `dyn Trait`
//! indirection), so the exact same implementation runs both on Helios Wasm
//! (`wasm32-wasip3`) and in host unit/integration tests without a live compositor.

use core::future::Future;

use helios_api::channel::Sender;

use crate::error::BackendError;
use crate::input::EvdevEvent;
use crate::shm::DamageRect;

/// Logical display output mode advertised via `wl_output`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputMode {
    pub width: u32,
    pub height: u32,
    pub refresh_mhz: i32,
    pub scale: i32,
}

impl Default for OutputMode {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 800,
            refresh_mhz: 60_000,
            scale: 1,
        }
    }
}

/// One batch of surface-routed evdev events forwarded to the client event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceInputBatch {
    pub surface_id: u32,
    pub events: Vec<EvdevEvent>,
}

/// Capability-scoped shared-memory buffer handle (`helios:system/ipc.shared-buffer`).
pub trait SharedBufferHandle: Clone {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read_at(&self, offset: u64, len: u32) -> Result<Vec<u8>, BackendError>;
    fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), BackendError>;
    fn attenuate_read_only(&self) -> Self;
    fn seal_write(&self) -> Result<(), BackendError>;
}

/// One presented desktop window (`helios:system/surface.surface`).
pub trait SurfaceHandle {
    fn width(&self) -> u32;
    fn height(&self) -> u32;
    fn pixels_mut(&mut self) -> &mut [u8];
    fn commit(&self, rect: DamageRect) -> impl Future<Output = Result<(), BackendError>> + '_;
}

/// Display, shared-buffer, and monotonic-clock factory used by [`crate::state::ClientState`].
pub trait DisplayBackend {
    type Buffer: SharedBufferHandle;
    type Surface: SurfaceHandle;

    fn output_mode(&self) -> OutputMode;
    fn now_ms(&self) -> u32;
    fn create_shared_buffer(&self, len: u64) -> Result<Self::Buffer, BackendError>;

    /// Creates a backing Helios desktop surface for `wl_surface_id` and starts
    /// forwarding its evdev input stream to `input_tx` if supplied.
    fn create_surface(
        &self,
        wl_surface_id: u32,
        width: u32,
        height: u32,
        input_tx: Option<Sender<SurfaceInputBatch>>,
    ) -> impl Future<Output = Result<Self::Surface, BackendError>> + '_;
}

/// One IPC payload paired with its attached capability handles.
pub type IpcPayload<B> = (Vec<u8>, Vec<B>);

/// Bidirectional IPC channel carrying Wayland wire bytes and capability attachments.
pub trait IpcChannel<B> {
    fn recv_message(
        &self,
        max_bytes: u32,
    ) -> impl Future<Output = Result<Option<IpcPayload<B>>, BackendError>> + '_;

    fn send_message(
        &self,
        bytes: Vec<u8>,
        attachments: Vec<B>,
    ) -> impl Future<Output = Result<(), BackendError>> + '_;
}
