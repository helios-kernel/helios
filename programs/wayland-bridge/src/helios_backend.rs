#![forbid(unsafe_code)]

//! Helios runtime adapters for `helios:system/surface`, `helios:system/gpu`,
//! `helios:system/sync`, and `helios:system/ipc`.

use std::sync::Arc;
use std::time::Instant;

use helios_api::channel::{Sender, bounded};
use helios_api::gpu::GpuError;
use helios_api::image::{Image as RawImage, ImageBuffer as RawImageBuffer, ImageLayout};
use helios_api::ipc::{
    self, Attachment, BufferRights, Endpoint, Listener, SharedBuffer as RawSharedBuffer,
};
use helios_api::surface::{
    ImageSurface as RawImageSurface, InputEvent, PresentedFrame as RawPresentedFrame, Rect,
    Surface as RawSurface,
};
use helios_api::sync::{SignalSource as RawSignalSource, Timeline as RawTimeline, wait_all};
use helios_api::task::spawn;
use helios_api::wit_bindgen::StreamReader;

use crate::backend::{
    BackendAttachment, DisplayBackend, GpuBufferHandle, GpuImageHandle, ImageSurfaceHandle,
    OutputMode, SharedBufferHandle, SignalSourceHandle, SurfaceHandle, SurfaceInputBatch,
    TimelineHandle, WireAttachment,
};
use crate::error::BackendError;
use crate::input::EvdevEvent;
use crate::shm::DamageRect;
use crate::state::ClientState;

/// Maximum wire bytes pulled per `endpoint.recv_message` call.
const IPC_READ_CHUNK: u32 = 16 * 1024;

/// Bounded per-client event queue depth (wire chunks, surface evdev batches, and releases).
const CLIENT_EVENT_QUEUE_DEPTH: usize = 256;

/// Bounded per-client input forwarding queue depth.
const SURFACE_INPUT_QUEUE_DEPTH: usize = 128;

/// Bounded per-client GPU buffer release notification queue depth.
const SURFACE_RELEASE_QUEUE_DEPTH: usize = 128;

/// Cloneable handle around a Helios `helios:system/ipc.shared-buffer`.
#[derive(Clone)]
pub struct HeliosSharedBuffer {
    inner: Arc<RawSharedBuffer>,
}

impl HeliosSharedBuffer {
    #[must_use]
    pub fn new(raw: RawSharedBuffer) -> Self {
        Self {
            inner: Arc::new(raw),
        }
    }

    /// Produces a fresh owned WIT `SharedBuffer` handle sharing the same backing
    /// frames and effective rights for outbound IPC attachment transfer.
    #[must_use]
    pub fn duplicate_raw(&self) -> RawSharedBuffer {
        let rights = self.inner.rights();
        self.inner.attenuate(rights)
    }
}

impl SharedBufferHandle for HeliosSharedBuffer {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, len: u32) -> Result<Vec<u8>, BackendError> {
        Ok(self.inner.read_at(offset, len)?)
    }

    fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), BackendError> {
        Ok(self.inner.write_at(offset, bytes)?)
    }

    fn attenuate_read_only(&self) -> Self {
        Self::new(self.inner.attenuate(BufferRights::READ))
    }

    fn seal_write(&self) -> Result<(), BackendError> {
        Ok(self.inner.seal_write()?)
    }
}

/// Cloneable handle around a Helios `helios:system/gpu.image`.
#[derive(Clone)]
pub struct HeliosGpuImage {
    inner: Arc<RawImage>,
}

impl HeliosGpuImage {
    #[must_use]
    pub fn new(raw: RawImage) -> Self {
        Self {
            inner: Arc::new(raw),
        }
    }

    #[must_use]
    pub fn raw(&self) -> &RawImage {
        &self.inner
    }
}

impl GpuImageHandle for HeliosGpuImage {
    fn layout(&self) -> ImageLayout {
        self.inner.layout()
    }
}

/// Cloneable handle around a Helios `helios:system/sync.timeline`.
#[derive(Clone)]
pub struct HeliosTimeline {
    inner: Arc<RawTimeline>,
}

impl HeliosTimeline {
    #[must_use]
    pub fn new(raw: RawTimeline) -> Self {
        Self {
            inner: Arc::new(raw),
        }
    }

    #[must_use]
    pub fn raw(&self) -> &RawTimeline {
        &self.inner
    }
}

impl TimelineHandle for HeliosTimeline {
    fn value(&self) -> Result<u64, BackendError> {
        Ok(self.inner.value()?)
    }
}

/// Cloneable handle around a Helios `helios:system/sync.signal-source`.
#[derive(Clone)]
pub struct HeliosSignalSource {
    inner: Arc<RawSignalSource>,
}

impl HeliosSignalSource {
    #[must_use]
    pub fn new(raw: RawSignalSource) -> Self {
        Self {
            inner: Arc::new(raw),
        }
    }
}

impl SignalSourceHandle for HeliosSignalSource {
    type Timeline = HeliosTimeline;

    fn reader(&self) -> Self::Timeline {
        HeliosTimeline::new(self.inner.reader())
    }

    fn signal(&self, value: u64) -> Result<(), BackendError> {
        Ok(self.inner.signal(value)?)
    }

    fn fail(&self) {
        self.inner.fail();
    }
}

/// Cloneable handle around a Helios `helios:system/gpu.image-buffer`
/// (presentation-only reference to an imported Linux `dma-buf`).
#[derive(Clone)]
pub struct HeliosGpuBuffer {
    inner: Arc<RawImageBuffer>,
}

impl HeliosGpuBuffer {
    #[must_use]
    pub fn new(raw: RawImageBuffer) -> Self {
        Self {
            inner: Arc::new(raw),
        }
    }
}

impl GpuBufferHandle for HeliosGpuBuffer {
    type Image = HeliosGpuImage;
    type Timeline = HeliosTimeline;

    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn create_image(&self, layout: ImageLayout) -> Result<Self::Image, BackendError> {
        let raw_image = self
            .inner
            .image(layout)
            .map_err(|err| BackendError::Gpu(GpuError::from(err)))?;
        Ok(HeliosGpuImage::new(raw_image))
    }

    fn ready(&self) -> Self::Timeline {
        HeliosTimeline::new(self.inner.ready())
    }
}

/// Wrapper around `helios_api::surface::Surface` implementing [`SurfaceHandle`].
pub struct HeliosSurface {
    raw: RawSurface,
}

impl SurfaceHandle for HeliosSurface {
    fn width(&self) -> u32 {
        self.raw.size().width
    }

    fn height(&self) -> u32 {
        self.raw.size().height
    }

    fn pixels_mut(&mut self) -> &mut [u8] {
        self.raw.pixels()
    }

    async fn commit(&self, rect: DamageRect) -> Result<(), BackendError> {
        self.raw
            .commit(Rect {
                x: rect.x,
                y: rect.y,
                width: rect.width,
                height: rect.height,
            })
            .await?;
        Ok(())
    }
}

/// Wrapper around `helios_api::surface::ImageSurface` implementing [`ImageSurfaceHandle`].
pub struct HeliosImageSurface {
    raw: RawImageSurface,
}

impl ImageSurfaceHandle for HeliosImageSurface {
    type Image = HeliosGpuImage;
    type Timeline = HeliosTimeline;
    type Presented = RawPresentedFrame;

    fn width(&self) -> u32 {
        self.raw.size().width
    }

    fn height(&self) -> u32 {
        self.raw.size().height
    }

    async fn present(
        &self,
        image: &Self::Image,
        ready: &Self::Timeline,
        ready_point: u64,
    ) -> Result<Self::Presented, BackendError> {
        Ok(self
            .raw
            .present(image.raw(), ready.raw().point(ready_point))
            .await?)
    }
}

/// Live Helios display/IPC backend talking to `programs/compositor` strictly
/// through `helios:system/surface`, `helios:system/gpu`, `helios:system/sync`,
/// and `helios:system/ipc`.
#[derive(Clone)]
pub struct HeliosDisplayBackend {
    mode: OutputMode,
    started_at: Instant,
}

impl HeliosDisplayBackend {
    #[must_use]
    pub fn new(mode: OutputMode) -> Self {
        Self {
            mode,
            started_at: Instant::now(),
        }
    }
}

fn spawn_input_forwarder(
    wl_surface_id: u32,
    mut stream: StreamReader<InputEvent>,
    tx: Sender<SurfaceInputBatch>,
) {
    spawn(async move {
        loop {
            let (result, batch) = stream.read(Vec::with_capacity(64)).await;
            if !batch.is_empty() {
                let events = batch.into_iter().map(EvdevEvent::from).collect();
                if tx
                    .send(SurfaceInputBatch {
                        surface_id: wl_surface_id,
                        events,
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
            if helios_api::stream_closed(result) {
                return;
            }
        }
    });
}

impl DisplayBackend for HeliosDisplayBackend {
    type Buffer = HeliosSharedBuffer;
    type Surface = HeliosSurface;
    type GpuBuffer = HeliosGpuBuffer;
    type GpuImage = HeliosGpuImage;
    type Timeline = HeliosTimeline;
    type SignalSource = HeliosSignalSource;
    type PresentedFrame = RawPresentedFrame;
    type ImageSurface = HeliosImageSurface;

    fn output_mode(&self) -> OutputMode {
        self.mode
    }

    fn now_ms(&self) -> u32 {
        self.started_at.elapsed().as_millis() as u32
    }

    fn create_shared_buffer(&self, len: u64) -> Result<Self::Buffer, BackendError> {
        let raw = ipc::create_shared_buffer(len)?;
        Ok(HeliosSharedBuffer::new(raw))
    }

    async fn create_surface(
        &self,
        wl_surface_id: u32,
        width: u32,
        height: u32,
        input_tx: Option<Sender<SurfaceInputBatch>>,
    ) -> Result<Self::Surface, BackendError> {
        let raw = RawSurface::create(width, height).await?;
        if let Some(tx) = input_tx {
            spawn_input_forwarder(wl_surface_id, raw.events(), tx);
        }
        Ok(HeliosSurface { raw })
    }

    async fn create_image_surface(
        &self,
        wl_surface_id: u32,
        width: u32,
        height: u32,
        input_tx: Option<Sender<SurfaceInputBatch>>,
    ) -> Result<Self::ImageSurface, BackendError> {
        let raw = RawImageSurface::create(width, height).await?;
        if let Some(tx) = input_tx {
            spawn_input_forwarder(wl_surface_id, raw.events(), tx);
        }
        Ok(HeliosImageSurface { raw })
    }

    async fn wait_timeline(
        &self,
        timeline: &Self::Timeline,
        point: u64,
    ) -> Result<(), BackendError> {
        let _ = wait_all(&[timeline.raw().point(point)], None).await?;
        Ok(())
    }

    fn watch_presented_frame(
        &self,
        frame: Self::PresentedFrame,
        wl_buffer_id: u32,
        release_sync: Option<(Self::SignalSource, u64)>,
        release_tx: Sender<u32>,
    ) {
        spawn(async move {
            match frame.retired(None).await {
                Ok(true) => {
                    if let Some((source, point)) = release_sync {
                        let _ = source.signal(point);
                    }
                }
                Ok(false) | Err(_) => {
                    if let Some((source, _)) = release_sync {
                        source.fail();
                    }
                }
            }
            let _ = release_tx.send(wl_buffer_id).await;
        });
    }
}

enum ClientEvent {
    Wire {
        bytes: Vec<u8>,
        attachments: Vec<BackendAttachment<HeliosDisplayBackend>>,
    },
    Input(SurfaceInputBatch),
    BufferReleased(u32),
    Closed,
}

/// Serves a single Wayland client connection over a Helios `ipc.endpoint`.
///
/// Uses dedicated reader tasks feeding a single bounded event channel so
/// neither `endpoint.recv_message` nor surface input/retirement streams are
/// ever cancelled mid-flight.
pub async fn serve_endpoint(endpoint: Endpoint, backend: HeliosDisplayBackend) {
    let endpoint = Arc::new(endpoint);
    let (event_tx, event_rx) = bounded::<ClientEvent>(CLIENT_EVENT_QUEUE_DEPTH);
    let (input_tx, input_rx) = bounded::<SurfaceInputBatch>(SURFACE_INPUT_QUEUE_DEPTH);
    let (release_tx, release_rx) = bounded::<u32>(SURFACE_RELEASE_QUEUE_DEPTH);

    // Forward surface evdev input batches into the unified client event queue.
    let input_event_tx = event_tx.clone();
    spawn(async move {
        while let Ok(batch) = input_rx.recv().await {
            if input_event_tx
                .send(ClientEvent::Input(batch))
                .await
                .is_err()
            {
                return;
            }
        }
    });

    // Forward retired GPU buffer releases into the unified client event queue.
    let release_event_tx = event_tx.clone();
    spawn(async move {
        while let Ok(buffer_id) = release_rx.recv().await {
            if release_event_tx
                .send(ClientEvent::BufferReleased(buffer_id))
                .await
                .is_err()
            {
                return;
            }
        }
    });

    // Dedicated IPC reader task for incoming Wayland requests + capability attachments.
    let reader_ep = Arc::clone(&endpoint);
    let reader_tx = event_tx.clone();
    spawn(async move {
        loop {
            match reader_ep.recv_message(IPC_READ_CHUNK).await {
                Ok(Some(msg)) => {
                    let mut attachments = Vec::with_capacity(msg.attachments.len());
                    for att in msg.attachments {
                        let wrapped = match att {
                            Attachment::SharedBuffer(buf) => {
                                WireAttachment::SharedBuffer(HeliosSharedBuffer::new(buf))
                            }
                            Attachment::GpuBuffer(buf) => {
                                WireAttachment::GpuBuffer(HeliosGpuBuffer::new(buf.into()))
                            }
                            Attachment::GpuImage(img) => {
                                WireAttachment::GpuImage(HeliosGpuImage::new(img.into()))
                            }
                            Attachment::Timeline(tl) => {
                                WireAttachment::Timeline(HeliosTimeline::new(tl.into()))
                            }
                            Attachment::SignalSource(src) => {
                                WireAttachment::SignalSource(HeliosSignalSource::new(src.into()))
                            }
                        };
                        attachments.push(wrapped);
                    }
                    if reader_tx
                        .send(ClientEvent::Wire {
                            bytes: msg.bytes,
                            attachments,
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Ok(None) | Err(_) => {
                    let _ = reader_tx.send(ClientEvent::Closed).await;
                    return;
                }
            }
        }
    });

    let mut state = ClientState::new(backend, Some(input_tx)).with_release_tx(release_tx);

    while let Ok(event) = event_rx.recv().await {
        match event {
            ClientEvent::Wire { bytes, attachments } => {
                let alive = state.process_incoming(&bytes, attachments).await;
                if !flush_outbox(&endpoint, &mut state).await || !alive {
                    break;
                }
            }
            ClientEvent::Input(batch) => {
                state.handle_surface_input(batch.surface_id, &batch.events);
                if !flush_outbox(&endpoint, &mut state).await {
                    break;
                }
            }
            ClientEvent::BufferReleased(buffer_id) => {
                state.handle_buffer_released(buffer_id);
                if !flush_outbox(&endpoint, &mut state).await {
                    break;
                }
            }
            ClientEvent::Closed => break,
        }
        if state.is_terminated() {
            break;
        }
    }

    endpoint.close_write();
}

async fn flush_outbox(endpoint: &Endpoint, state: &mut ClientState<HeliosDisplayBackend>) -> bool {
    for msg in state.drain_outbox() {
        let attachments = msg
            .attachments
            .into_iter()
            .map(|buf| Attachment::SharedBuffer(buf.duplicate_raw()))
            .collect();
        if endpoint.send_message(msg.bytes, attachments).await.is_err() {
            return false;
        }
    }
    true
}

/// Accepts incoming Wayland clients from `listener` and spawns an independent
/// task for each connection so one malformed client can never affect another.
pub async fn serve_listener(listener: Listener, backend: HeliosDisplayBackend) {
    loop {
        match listener.accept().await {
            Ok(Some(endpoint)) => {
                let client_backend = backend.clone();
                spawn(async move {
                    serve_endpoint(endpoint, client_backend).await;
                });
            }
            Ok(None) | Err(_) => return,
        }
    }
}
