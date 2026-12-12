#![forbid(unsafe_code)]

//! Backend traits abstracting Helios `SharedBuffer`, `Surface`, `ImageSurface`,
//! `ImageBuffer`, `Image`, `Timeline`, `SignalSource`, and `Endpoint`.
//!
//! All protocol parsing, window management, SHM pixel blitting, zero-copy
//! `dma-buf` presentation, explicit `syncobj` synchronization, and evdev input
//! translation are generic over these traits with static dispatch (no `dyn Trait`
//! indirection), so the exact same implementation runs both on Helios Wasm
//! (`wasm32-wasip3`) and in host unit/integration tests without a live compositor.

use core::future::Future;

use helios_api::channel::Sender;
use helios_api::image::ImageLayout;

use crate::error::BackendError;
use crate::input::EvdevEvent;
use crate::protocol::drm_fourcc::DRM_RENDER_NODE_DEV;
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

/// Validated immutable GPU image handle (`helios:system/gpu.image`).
pub trait GpuImageHandle: Clone {
    fn layout(&self) -> ImageLayout;
}

/// Read-only completion timeline handle (`helios:system/sync.timeline`).
pub trait TimelineHandle: Clone {
    fn value(&self) -> Result<u64, BackendError>;
}

/// Writable timeline producer handle (`helios:system/sync.signal-source`).
pub trait SignalSourceHandle: Clone {
    type Timeline: TimelineHandle;

    fn reader(&self) -> Self::Timeline;
    fn signal(&self, value: u64) -> Result<(), BackendError>;
    fn fail(&self);
}

/// Presentation-only GPU buffer handle (`helios:system/gpu.image-buffer`,
/// imported from a Linux `dma-buf` fd).
pub trait GpuBufferHandle: Clone {
    type Image: GpuImageHandle;
    type Timeline: TimelineHandle;

    fn size(&self) -> u64;
    fn create_image(&self, layout: ImageLayout) -> Result<Self::Image, BackendError>;
    fn ready(&self) -> Self::Timeline;
}

/// One CPU-backed desktop window (`helios:system/surface.surface`).
pub trait SurfaceHandle {
    fn width(&self) -> u32;
    fn height(&self) -> u32;
    fn pixels_mut(&mut self) -> &mut [u8];
    fn commit(&self, rect: DamageRect) -> impl Future<Output = Result<(), BackendError>> + '_;
}

/// One zero-copy GPU-backed desktop window (`helios:system/surface.image-surface`).
pub trait ImageSurfaceHandle {
    type Image: GpuImageHandle;
    type Timeline: TimelineHandle;
    type Presented;

    fn width(&self) -> u32;
    fn height(&self) -> u32;

    /// Awaits `ready` reaching `ready_point`, then presents `image` zero-copy to
    /// the compositor and returns a handle tracking when the compositor retires
    /// (replaces or detaches) the image.
    fn present<'a>(
        &'a self,
        image: &'a Self::Image,
        ready: &'a Self::Timeline,
        ready_point: u64,
    ) -> impl Future<Output = Result<Self::Presented, BackendError>> + 'a;
}

/// One capability attachment received alongside a Wayland wire message.
#[derive(Debug, Clone)]
pub enum WireAttachment<B, G, I, T, S> {
    SharedBuffer(B),
    GpuBuffer(G),
    GpuImage(I),
    Timeline(T),
    SignalSource(S),
}

/// Backend-specialized incoming Wayland capability attachment.
pub type BackendAttachment<D> = WireAttachment<
    <D as DisplayBackend>::Buffer,
    <D as DisplayBackend>::GpuBuffer,
    <D as DisplayBackend>::GpuImage,
    <D as DisplayBackend>::Timeline,
    <D as DisplayBackend>::SignalSource,
>;

/// Display, shared-buffer, GPU image surface, sync timeline, and monotonic-clock
/// factory used by [`crate::state::ClientState`].
pub trait DisplayBackend {
    type Buffer: SharedBufferHandle;
    type Surface: SurfaceHandle;
    type GpuBuffer: GpuBufferHandle<Image = Self::GpuImage, Timeline = Self::Timeline>;
    type GpuImage: GpuImageHandle;
    type Timeline: TimelineHandle;
    type SignalSource: SignalSourceHandle<Timeline = Self::Timeline>;
    type PresentedFrame;
    type ImageSurface: ImageSurfaceHandle<
            Image = Self::GpuImage,
            Timeline = Self::Timeline,
            Presented = Self::PresentedFrame,
        >;

    fn output_mode(&self) -> OutputMode;

    /// Linux `dev_t` advertised in `zwp_linux_dmabuf_feedback_v1` `main_device`
    /// and `tranche_target_device` events (defaults to `/dev/dri/renderD128`).
    fn drm_render_device(&self) -> u64 {
        DRM_RENDER_NODE_DEV
    }

    fn now_ms(&self) -> u32;
    fn create_shared_buffer(&self, len: u64) -> Result<Self::Buffer, BackendError>;

    /// Creates a backing CPU Helios desktop surface for `wl_surface_id` and
    /// starts forwarding its evdev input stream to `input_tx` if supplied.
    fn create_surface(
        &self,
        wl_surface_id: u32,
        width: u32,
        height: u32,
        input_tx: Option<Sender<SurfaceInputBatch>>,
    ) -> impl Future<Output = Result<Self::Surface, BackendError>> + '_;

    /// Creates a zero-copy GPU Helios `image-surface` for `wl_surface_id` and
    /// starts forwarding its evdev input stream to `input_tx` if supplied.
    fn create_image_surface(
        &self,
        wl_surface_id: u32,
        width: u32,
        height: u32,
        input_tx: Option<Sender<SurfaceInputBatch>>,
    ) -> impl Future<Output = Result<Self::ImageSurface, BackendError>> + '_;

    /// Awaits `timeline` reaching `point` directly (used for explicit sync on
    /// non-presented surfaces such as cursors).
    fn wait_timeline<'a>(
        &'a self,
        timeline: &'a Self::Timeline,
        point: u64,
    ) -> impl Future<Output = Result<(), BackendError>> + 'a;

    /// Tracks `frame` until the compositor retires it, then signals
    /// `release_sync` (if set) and notifies `release_tx` with `wl_buffer_id` so
    /// `wl_buffer.release` is emitted if the buffer object is still alive.
    fn watch_presented_frame(
        &self,
        frame: Self::PresentedFrame,
        wl_buffer_id: u32,
        release_sync: Option<(Self::SignalSource, u64)>,
        release_tx: Sender<u32>,
    );
}

/// One IPC payload paired with its attached capability handles.
pub type IpcPayload<A> = (Vec<u8>, Vec<A>);

/// Bidirectional IPC channel carrying Wayland wire bytes and capability attachments.
pub trait IpcChannel<A, Out = A> {
    fn recv_message(
        &self,
        max_bytes: u32,
    ) -> impl Future<Output = Result<Option<IpcPayload<A>>, BackendError>> + '_;

    fn send_message(
        &self,
        bytes: Vec<u8>,
        attachments: Vec<Out>,
    ) -> impl Future<Output = Result<(), BackendError>> + '_;
}
