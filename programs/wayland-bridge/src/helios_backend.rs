#![forbid(unsafe_code)]

//! Helios runtime adapters for `helios:system/surface` and `helios:system/ipc`.

use std::sync::Arc;
use std::time::Instant;

use helios_api::channel::{Sender, bounded};
use helios_api::ipc::{
    self, Attachment, BufferRights, Endpoint, Listener, SharedBuffer as RawSharedBuffer,
};
use helios_api::surface::{Rect, Surface as RawSurface};
use helios_api::task::spawn;

use crate::backend::{
    DisplayBackend, OutputMode, SharedBufferHandle, SurfaceHandle, SurfaceInputBatch,
};
use crate::error::BackendError;
use crate::input::EvdevEvent;
use crate::shm::DamageRect;
use crate::state::ClientState;

/// Maximum wire bytes pulled per `endpoint.recv_message` call.
const IPC_READ_CHUNK: u32 = 16 * 1024;

/// Bounded per-client event queue depth (wire chunks + surface evdev batches).
const CLIENT_EVENT_QUEUE_DEPTH: usize = 256;

/// Bounded per-client input forwarding queue depth.
const SURFACE_INPUT_QUEUE_DEPTH: usize = 128;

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

/// Live Helios display/IPC backend talking to `programs/compositor` strictly
/// through `helios:system/surface` and `helios:system/ipc`.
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

impl DisplayBackend for HeliosDisplayBackend {
    type Buffer = HeliosSharedBuffer;
    type Surface = HeliosSurface;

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
            let mut stream = raw.events();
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
        Ok(HeliosSurface { raw })
    }
}

enum ClientEvent {
    Wire {
        bytes: Vec<u8>,
        attachments: Vec<HeliosSharedBuffer>,
    },
    Input(SurfaceInputBatch),
    Closed,
}

/// Serves a single Wayland client connection over a Helios `ipc.endpoint`.
///
/// Uses dedicated reader tasks feeding a single bounded event channel so
/// neither `endpoint.recv_message` nor surface input streams are ever cancelled
/// mid-flight.
pub async fn serve_endpoint(endpoint: Endpoint, backend: HeliosDisplayBackend) {
    let endpoint = Arc::new(endpoint);
    let (event_tx, event_rx) = bounded::<ClientEvent>(CLIENT_EVENT_QUEUE_DEPTH);
    let (input_tx, input_rx) = bounded::<SurfaceInputBatch>(SURFACE_INPUT_QUEUE_DEPTH);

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

    // Dedicated IPC reader task for incoming Wayland requests + SharedBuffer attachments.
    let reader_ep = Arc::clone(&endpoint);
    let reader_tx = event_tx.clone();
    spawn(async move {
        loop {
            match reader_ep.recv_message(IPC_READ_CHUNK).await {
                Ok(Some(msg)) => {
                    let mut attachments = Vec::with_capacity(msg.attachments.len());
                    for att in msg.attachments {
                        match att {
                            Attachment::SharedBuffer(buf) => {
                                attachments.push(HeliosSharedBuffer::new(buf));
                            }
                            Attachment::GpuBuffer(_)
                            | Attachment::GpuImage(_)
                            | Attachment::Timeline(_)
                            | Attachment::SignalSource(_) => {
                                eprintln!(
                                    "wayland-bridge: unsupported non-shm IPC attachment on wl_shm-only client; closing connection"
                                );
                                let _ = reader_tx.send(ClientEvent::Closed).await;
                                return;
                            }
                        }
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

    let mut state = ClientState::new(backend, Some(input_tx));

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
