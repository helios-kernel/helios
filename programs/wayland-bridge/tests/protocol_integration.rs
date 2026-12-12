#![forbid(unsafe_code)]

//! End-to-end host protocol integration tests for `helios-wayland-bridge`.
//!
//! Exercises the full Wayland 1.22+, `xdg-shell`, `zwp_linux_dmabuf_v1`, and
//! `wp_linux_drm_syncobj_v1` wire protocol without a live compositor:
//! handshake, `wl_shm` + `SharedBuffer` pixel blitting and damage tracking,
//! `wl_subsurface` alpha compositing, `xdg_toplevel` & `xdg_popup` lifecycle,
//! `evdev` -> `wl_keyboard`/`wl_pointer` translation, clipboard
//! (`wl_data_device`), zero-copy `dma-buf` GPU presentation, explicit timeline
//! synchronization (`wp_linux_drm_syncobj_v1`), and malformed-client error
//! isolation.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use futures_lite::future::block_on;
use helios_api::channel::Sender;
use helios_api::image::{ImageLayout, PixelFormat};
use helios_api::input::codes;
use helios_api::surface::{BYTES_PER_PIXEL, SurfaceError};
use helios_api::sync::TimelineError;
use helios_wayland_bridge::backend::{
    BackendAttachment, DisplayBackend, GpuBufferHandle, GpuImageHandle, ImageSurfaceHandle,
    OutputMode, SharedBufferHandle, SignalSourceHandle, SurfaceHandle, SurfaceInputBatch,
    TimelineHandle, WireAttachment,
};
use helios_wayland_bridge::dmabuf::{FORMAT_TABLE_ENTRY_BYTES, SUPPORTED_DMABUF_FORMATS};
use helios_wayland_bridge::error::{BackendError, WireError};
use helios_wayland_bridge::input::EvdevEvent;
use helios_wayland_bridge::keymap::{MOD_LOCK, MOD_SHIFT, US_QWERTY_XKB};
use helios_wayland_bridge::parse_args;
use helios_wayland_bridge::protocol::{
    ADVERTISED_GLOBALS, FIRST_SERVER_OBJECT_ID, GLOBAL_WL_COMPOSITOR,
    GLOBAL_WL_DATA_DEVICE_MANAGER, GLOBAL_WL_OUTPUT, GLOBAL_WL_SEAT, GLOBAL_WL_SHM,
    GLOBAL_WL_SUBCOMPOSITOR, GLOBAL_WP_LINUX_DRM_SYNCOBJ_MANAGER_V1, GLOBAL_XDG_WM_BASE,
    GLOBAL_ZWP_LINUX_DMABUF_V1, drm_fourcc, wl_buffer, wl_callback, wl_compositor, wl_data_device,
    wl_data_device_manager, wl_data_offer, wl_data_source, wl_display, wl_keyboard, wl_output,
    wl_pointer, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_subcompositor, wl_subsurface,
    wl_surface, wp_linux_drm_syncobj_manager_v1, wp_linux_drm_syncobj_surface_v1,
    wp_linux_drm_syncobj_timeline_v1, xdg_popup, xdg_positioner, xdg_surface, xdg_toplevel,
    xdg_wm_base, zwp_linux_buffer_params_v1, zwp_linux_dmabuf_feedback_v1, zwp_linux_dmabuf_v1,
};
use helios_wayland_bridge::shm::{
    BlitOptions, BlitTarget, DamageRect, ShmBufferSpec, ShmFormat, blit_shm_to_bgrx8888,
};
use helios_wayland_bridge::state::{ClientState, MAX_OBJECTS_PER_CLIENT};
use helios_wayland_bridge::wire::{
    ArgReader, MessageBuilder, OutgoingMessage, RawMessage, WaylandFixed, WireDecoder,
};

#[derive(Debug)]
struct MockBufferInner {
    data: Vec<u8>,
    sealed: bool,
}

#[derive(Debug, Clone)]
struct MockSharedBuffer {
    inner: Arc<Mutex<MockBufferInner>>,
    writable: bool,
}

impl MockSharedBuffer {
    fn new(len: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockBufferInner {
                data: vec![0_u8; len],
                sealed: false,
            })),
            writable: true,
        }
    }

    fn is_sealed(&self) -> bool {
        self.inner.lock().expect("lock").sealed
    }

    fn is_read_only(&self) -> bool {
        !self.writable
    }

    fn snapshot(&self) -> Vec<u8> {
        self.inner.lock().expect("lock").data.clone()
    }
}

impl SharedBufferHandle for MockSharedBuffer {
    fn len(&self) -> u64 {
        self.inner.lock().expect("lock").data.len() as u64
    }

    fn read_at(&self, offset: u64, len: u32) -> Result<Vec<u8>, BackendError> {
        let guard = self.inner.lock().expect("lock");
        let start = offset as usize;
        let end = start
            .checked_add(len as usize)
            .ok_or_else(|| BackendError::Other("overflow".into()))?;
        if end > guard.data.len() {
            return Err(BackendError::Other("out of bounds".into()));
        }
        Ok(guard.data[start..end].to_vec())
    }

    fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), BackendError> {
        if !self.writable {
            return Err(BackendError::Other("read-only".into()));
        }
        let mut guard = self.inner.lock().expect("lock");
        if guard.sealed {
            return Err(BackendError::Other("write-sealed".into()));
        }
        let start = offset as usize;
        let end = start
            .checked_add(bytes.len())
            .ok_or_else(|| BackendError::Other("overflow".into()))?;
        if end > guard.data.len() {
            return Err(BackendError::Other("out of bounds".into()));
        }
        guard.data[start..end].copy_from_slice(bytes);
        Ok(())
    }

    fn attenuate_read_only(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            writable: false,
        }
    }

    fn seal_write(&self) -> Result<(), BackendError> {
        if !self.writable {
            return Err(BackendError::Other("read-only".into()));
        }
        self.inner.lock().expect("lock").sealed = true;
        Ok(())
    }
}

#[derive(Debug, Default)]
struct RecordedSurface {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
    commits: Vec<DamageRect>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MockSyncEvent {
    AcquireWait {
        timeline_id: u64,
        point: u64,
        observed_value: u64,
    },
    PresentImage {
        surface_id: u32,
        buffer_id: u64,
        width: u32,
        height: u32,
        format: PixelFormat,
        offset: u32,
        stride: u32,
    },
    FrameRetired {
        surface_id: u32,
        buffer_id: u64,
    },
    ReleaseSignaled {
        timeline_id: u64,
        point: u64,
    },
}

#[derive(Debug)]
struct MockTimelineInner {
    id: u64,
    value: u64,
    failed: bool,
    event_log: Option<Arc<Mutex<Vec<MockSyncEvent>>>>,
}

#[derive(Debug, Clone)]
struct MockTimeline {
    inner: Arc<Mutex<MockTimelineInner>>,
}

impl MockTimeline {
    fn id(&self) -> u64 {
        self.inner.lock().expect("lock").id
    }

    fn is_failed(&self) -> bool {
        self.inner.lock().expect("lock").failed
    }
}

impl TimelineHandle for MockTimeline {
    fn value(&self) -> Result<u64, BackendError> {
        let guard = self.inner.lock().expect("lock");
        if guard.failed {
            return Err(BackendError::Timeline(TimelineError::Failed));
        }
        Ok(guard.value)
    }
}

#[derive(Debug, Clone)]
struct MockSignalSource {
    inner: Arc<Mutex<MockTimelineInner>>,
}

impl MockSignalSource {
    fn new(id: u64, initial: u64, event_log: Option<Arc<Mutex<Vec<MockSyncEvent>>>>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockTimelineInner {
                id,
                value: initial,
                failed: false,
                event_log,
            })),
        }
    }

    fn value(&self) -> u64 {
        self.inner.lock().expect("lock").value
    }

    fn is_failed(&self) -> bool {
        self.inner.lock().expect("lock").failed
    }
}

impl SignalSourceHandle for MockSignalSource {
    type Timeline = MockTimeline;

    fn reader(&self) -> Self::Timeline {
        MockTimeline {
            inner: Arc::clone(&self.inner),
        }
    }

    fn signal(&self, value: u64) -> Result<(), BackendError> {
        let mut guard = self.inner.lock().expect("lock");
        if guard.failed {
            return Err(BackendError::Timeline(TimelineError::Failed));
        }
        if value > guard.value {
            guard.value = value;
        }
        let id = guard.id;
        if let Some(log) = &guard.event_log {
            log.lock()
                .expect("lock")
                .push(MockSyncEvent::ReleaseSignaled {
                    timeline_id: id,
                    point: value,
                });
        }
        Ok(())
    }

    fn fail(&self) {
        self.inner.lock().expect("lock").failed = true;
    }
}

#[derive(Debug)]
struct MockGpuBufferInner {
    id: u64,
    size: u64,
    fail_create_image: bool,
    ready: MockSignalSource,
}

#[derive(Debug, Clone)]
struct MockGpuBuffer {
    inner: Arc<MockGpuBufferInner>,
}

impl MockGpuBuffer {
    fn new(id: u64, size: u64) -> Self {
        Self {
            inner: Arc::new(MockGpuBufferInner {
                id,
                size,
                fail_create_image: false,
                ready: MockSignalSource::new(10_000 + id, 1, None),
            }),
        }
    }

    fn failing(id: u64, size: u64) -> Self {
        Self {
            inner: Arc::new(MockGpuBufferInner {
                id,
                size,
                fail_create_image: true,
                ready: MockSignalSource::new(10_000 + id, 1, None),
            }),
        }
    }

    fn strong_count(&self) -> usize {
        Arc::strong_count(&self.inner)
    }
}

#[derive(Debug, Clone)]
struct MockGpuImage {
    buffer_id: u64,
    layout: ImageLayout,
    _hold: Arc<MockGpuBufferInner>,
}

impl GpuImageHandle for MockGpuImage {
    fn layout(&self) -> ImageLayout {
        self.layout
    }
}

impl GpuBufferHandle for MockGpuBuffer {
    type Image = MockGpuImage;
    type Timeline = MockTimeline;

    fn size(&self) -> u64 {
        self.inner.size
    }

    fn create_image(&self, layout: ImageLayout) -> Result<Self::Image, BackendError> {
        if self.inner.fail_create_image {
            return Err(BackendError::Other("mock create_image refused".into()));
        }
        Ok(MockGpuImage {
            buffer_id: self.inner.id,
            layout,
            _hold: Arc::clone(&self.inner),
        })
    }

    fn ready(&self) -> Self::Timeline {
        self.inner.ready.reader()
    }
}

struct MockFrameWatcher {
    wl_buffer_id: u32,
    release_sync: Option<(MockSignalSource, u64)>,
    release_tx: Sender<u32>,
}

struct MockPresentedFrameInner {
    surface_id: u32,
    buffer_id: u64,
    retired: bool,
    watcher: Option<MockFrameWatcher>,
    event_log: Arc<Mutex<Vec<MockSyncEvent>>>,
}

#[derive(Clone)]
struct MockPresentedFrame {
    inner: Arc<Mutex<MockPresentedFrameInner>>,
}

impl MockPresentedFrame {
    fn retire(&self) {
        let watcher = {
            let mut guard = self.inner.lock().expect("lock");
            if guard.retired {
                return;
            }
            guard.retired = true;
            guard
                .event_log
                .lock()
                .expect("lock")
                .push(MockSyncEvent::FrameRetired {
                    surface_id: guard.surface_id,
                    buffer_id: guard.buffer_id,
                });
            guard.watcher.take()
        };
        if let Some(w) = watcher {
            if let Some((source, point)) = w.release_sync {
                let _ = source.signal(point);
            }
            let _ = w.release_tx.try_send(w.wl_buffer_id);
        }
    }
}

#[derive(Debug, Clone)]
struct ImageSurfaceSnapshot {
    width: u32,
    height: u32,
    presentations: Vec<(u64, ImageLayout, u64)>,
}

#[derive(Debug, Default)]
struct RecordedImageSurface {
    width: u32,
    height: u32,
    presentations: Vec<(u64, ImageLayout, u64)>,
}

struct MockImageSurface {
    wl_surface_id: u32,
    width: u32,
    height: u32,
    recorded: Arc<Mutex<RecordedImageSurface>>,
    active_frame: Mutex<Option<MockPresentedFrame>>,
    event_log: Arc<Mutex<Vec<MockSyncEvent>>>,
}

impl Drop for MockImageSurface {
    fn drop(&mut self) {
        if let Some(frame) = self.active_frame.lock().expect("lock").take() {
            frame.retire();
        }
    }
}

impl ImageSurfaceHandle for MockImageSurface {
    type Image = MockGpuImage;
    type Timeline = MockTimeline;
    type Presented = MockPresentedFrame;

    fn width(&self) -> u32 {
        self.width
    }

    fn height(&self) -> u32 {
        self.height
    }

    async fn present(
        &self,
        image: &Self::Image,
        ready: &Self::Timeline,
        ready_point: u64,
    ) -> Result<Self::Presented, BackendError> {
        let observed = match ready.value() {
            Ok(v) => v,
            Err(_) => return Err(BackendError::Surface(SurfaceError::RenderFailed)),
        };
        self.event_log
            .lock()
            .expect("lock")
            .push(MockSyncEvent::AcquireWait {
                timeline_id: ready.id(),
                point: ready_point,
                observed_value: observed,
            });
        self.event_log
            .lock()
            .expect("lock")
            .push(MockSyncEvent::PresentImage {
                surface_id: self.wl_surface_id,
                buffer_id: image.buffer_id,
                width: image.layout.width,
                height: image.layout.height,
                format: image.layout.format,
                offset: image.layout.offset,
                stride: image.layout.stride,
            });
        self.recorded.lock().expect("lock").presentations.push((
            image.buffer_id,
            image.layout,
            ready_point,
        ));

        let next = MockPresentedFrame {
            inner: Arc::new(Mutex::new(MockPresentedFrameInner {
                surface_id: self.wl_surface_id,
                buffer_id: image.buffer_id,
                retired: false,
                watcher: None,
                event_log: Arc::clone(&self.event_log),
            })),
        };
        let prev = self
            .active_frame
            .lock()
            .expect("lock")
            .replace(next.clone());
        if let Some(prev_frame) = prev {
            prev_frame.retire();
        }
        Ok(next)
    }
}

#[derive(Debug, Default)]
struct MockBackendState {
    now_ms: u32,
    surfaces: BTreeMap<u32, Arc<Mutex<RecordedSurface>>>,
    image_surfaces: BTreeMap<u32, Vec<Arc<Mutex<RecordedImageSurface>>>>,
    event_log: Arc<Mutex<Vec<MockSyncEvent>>>,
}

#[derive(Debug, Clone)]
struct MockBackend {
    mode: OutputMode,
    state: Arc<Mutex<MockBackendState>>,
}

impl MockBackend {
    fn new(width: u32, height: u32) -> Self {
        Self {
            mode: OutputMode {
                width,
                height,
                refresh_mhz: 60_000,
                scale: 1,
            },
            state: Arc::new(Mutex::new(MockBackendState {
                now_ms: 1000,
                surfaces: BTreeMap::new(),
                image_surfaces: BTreeMap::new(),
                event_log: Arc::new(Mutex::new(Vec::new())),
            })),
        }
    }

    fn set_now_ms(&self, now_ms: u32) {
        self.state.lock().expect("lock").now_ms = now_ms;
    }

    fn surface_snapshot(&self, wl_surface_id: u32) -> Option<(u32, u32, Vec<u8>, Vec<DamageRect>)> {
        let guard = self.state.lock().expect("lock");
        let rec = guard.surfaces.get(&wl_surface_id)?.lock().expect("lock");
        Some((
            rec.width,
            rec.height,
            rec.pixels.clone(),
            rec.commits.clone(),
        ))
    }

    fn image_surface_snapshots(&self, wl_surface_id: u32) -> Vec<ImageSurfaceSnapshot> {
        let guard = self.state.lock().expect("lock");
        guard
            .image_surfaces
            .get(&wl_surface_id)
            .map(|list| {
                list.iter()
                    .map(|rec| {
                        let r = rec.lock().expect("lock");
                        ImageSurfaceSnapshot {
                            width: r.width,
                            height: r.height,
                            presentations: r.presentations.clone(),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn event_log_handle(&self) -> Arc<Mutex<Vec<MockSyncEvent>>> {
        Arc::clone(&self.state.lock().expect("lock").event_log)
    }

    fn sync_events(&self) -> Vec<MockSyncEvent> {
        self.state
            .lock()
            .expect("lock")
            .event_log
            .lock()
            .expect("lock")
            .clone()
    }
}

struct MockSurface {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
    recorded: Arc<Mutex<RecordedSurface>>,
}

impl SurfaceHandle for MockSurface {
    fn width(&self) -> u32 {
        self.width
    }

    fn height(&self) -> u32 {
        self.height
    }

    fn pixels_mut(&mut self) -> &mut [u8] {
        &mut self.pixels
    }

    async fn commit(&self, rect: DamageRect) -> Result<(), BackendError> {
        let mut rec = self.recorded.lock().expect("lock");
        rec.pixels = self.pixels.clone();
        rec.commits.push(rect);
        Ok(())
    }
}

impl DisplayBackend for MockBackend {
    type Buffer = MockSharedBuffer;
    type Surface = MockSurface;
    type GpuBuffer = MockGpuBuffer;
    type GpuImage = MockGpuImage;
    type Timeline = MockTimeline;
    type SignalSource = MockSignalSource;
    type PresentedFrame = MockPresentedFrame;
    type ImageSurface = MockImageSurface;

    fn output_mode(&self) -> OutputMode {
        self.mode
    }

    fn now_ms(&self) -> u32 {
        self.state.lock().expect("lock").now_ms
    }

    fn create_shared_buffer(&self, len: u64) -> Result<Self::Buffer, BackendError> {
        Ok(MockSharedBuffer::new(len as usize))
    }

    async fn create_surface(
        &self,
        wl_surface_id: u32,
        width: u32,
        height: u32,
        _input_tx: Option<Sender<SurfaceInputBatch>>,
    ) -> Result<Self::Surface, BackendError> {
        let len = (width as usize) * (height as usize) * BYTES_PER_PIXEL;
        let recorded = Arc::new(Mutex::new(RecordedSurface {
            width,
            height,
            pixels: vec![0_u8; len],
            commits: Vec::new(),
        }));
        self.state
            .lock()
            .expect("lock")
            .surfaces
            .insert(wl_surface_id, Arc::clone(&recorded));
        Ok(MockSurface {
            width,
            height,
            pixels: vec![0_u8; len],
            recorded,
        })
    }

    async fn create_image_surface(
        &self,
        wl_surface_id: u32,
        width: u32,
        height: u32,
        _input_tx: Option<Sender<SurfaceInputBatch>>,
    ) -> Result<Self::ImageSurface, BackendError> {
        let recorded = Arc::new(Mutex::new(RecordedImageSurface {
            width,
            height,
            presentations: Vec::new(),
        }));
        let event_log = {
            let mut guard = self.state.lock().expect("lock");
            guard
                .image_surfaces
                .entry(wl_surface_id)
                .or_default()
                .push(Arc::clone(&recorded));
            Arc::clone(&guard.event_log)
        };
        Ok(MockImageSurface {
            wl_surface_id,
            width,
            height,
            recorded,
            active_frame: Mutex::new(None),
            event_log,
        })
    }

    async fn wait_timeline(
        &self,
        timeline: &Self::Timeline,
        point: u64,
    ) -> Result<(), BackendError> {
        let observed = timeline.value()?;
        self.state
            .lock()
            .expect("lock")
            .event_log
            .lock()
            .expect("lock")
            .push(MockSyncEvent::AcquireWait {
                timeline_id: timeline.id(),
                point,
                observed_value: observed,
            });
        Ok(())
    }

    fn watch_presented_frame(
        &self,
        frame: Self::PresentedFrame,
        wl_buffer_id: u32,
        release_sync: Option<(Self::SignalSource, u64)>,
        release_tx: Sender<u32>,
    ) {
        let already_retired = {
            let mut guard = frame.inner.lock().expect("lock");
            if guard.retired {
                true
            } else {
                guard.watcher = Some(MockFrameWatcher {
                    wl_buffer_id,
                    release_sync: release_sync.clone(),
                    release_tx: release_tx.clone(),
                });
                false
            }
        };
        if already_retired {
            if let Some((source, point)) = release_sync {
                let _ = source.signal(point);
            }
            let _ = release_tx.try_send(wl_buffer_id);
        }
    }
}

type MockAttachment = BackendAttachment<MockBackend>;

fn send(state: &mut ClientState<MockBackend>, builder: MessageBuilder<MockSharedBuffer>) -> bool {
    let msg = builder.finish().expect("valid test message");
    let atts = msg
        .attachments
        .into_iter()
        .map(WireAttachment::SharedBuffer)
        .collect();
    block_on(state.process_incoming(&msg.bytes, atts))
}

fn send_with(
    state: &mut ClientState<MockBackend>,
    builder: MessageBuilder<MockAttachment>,
) -> bool {
    let msg = builder.finish().expect("valid test message");
    block_on(state.process_incoming(&msg.bytes, msg.attachments))
}

fn decode_events(
    messages: Vec<OutgoingMessage<MockSharedBuffer>>,
) -> (Vec<RawMessage>, VecDeque<MockSharedBuffer>) {
    let mut decoder = WireDecoder::new();
    for msg in messages {
        decoder
            .push(&msg.bytes, msg.attachments)
            .expect("server emitted valid wire frame");
    }
    let mut parsed = Vec::new();
    while let Some(raw) = decoder.next_message().expect("valid frame") {
        parsed.push(raw);
    }
    let atts = core::mem::take(decoder.attachments_mut());
    (parsed, atts)
}

fn bind_global(
    state: &mut ClientState<MockBackend>,
    registry_id: u32,
    name: u32,
    interface: &str,
    version: u32,
    new_id: u32,
) {
    let mut b = MessageBuilder::new(registry_id, wl_registry::REQ_BIND);
    b.put_u32(name)
        .put_string(interface)
        .put_u32(version)
        .put_u32(new_id);
    assert!(send(state, b), "binding {interface} should succeed");
}

#[test]
fn full_wayland_client_handshake_shm_commit_and_resize() {
    let backend = MockBackend::new(1280, 800);
    let mut state = ClientState::new(backend.clone(), None);

    // 1. wl_display.get_registry(2) + wl_display.sync(3)
    let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
    get_reg.put_u32(2);
    assert!(send(&mut state, get_reg));

    let mut sync = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_SYNC);
    sync.put_u32(3);
    assert!(send(&mut state, sync));

    let (events, _) = decode_events(state.drain_outbox());
    let mut globals = Vec::new();
    let mut saw_sync_done = false;
    let mut saw_delete_sync = false;
    let mut empty_atts = VecDeque::<MockSharedBuffer>::new();
    for ev in events {
        let mut r = ArgReader::new(&ev.payload, &mut empty_atts);
        match (ev.object_id, ev.opcode) {
            (2, wl_registry::EVT_GLOBAL) => {
                let name = r.read_u32().unwrap();
                let iface = r.read_non_null_string().unwrap();
                let ver = r.read_u32().unwrap();
                r.finish().unwrap();
                globals.push((name, iface, ver));
            }
            (3, wl_callback::EVT_DONE) => {
                let _serial = r.read_u32().unwrap();
                r.finish().unwrap();
                saw_sync_done = true;
            }
            (1, wl_display::EVT_DELETE_ID) => {
                let deleted = r.read_u32().unwrap();
                r.finish().unwrap();
                if deleted == 3 {
                    saw_delete_sync = true;
                }
            }
            other => panic!("unexpected event {other:?}"),
        }
    }
    assert_eq!(globals.len(), ADVERTISED_GLOBALS.len());
    assert!(saw_sync_done);
    assert!(saw_delete_sync);

    // 2. Bind wl_compositor(4), wl_shm(5), xdg_wm_base(6), wl_output(7).
    bind_global(&mut state, 2, GLOBAL_WL_COMPOSITOR, "wl_compositor", 5, 4);
    bind_global(&mut state, 2, GLOBAL_WL_SHM, "wl_shm", 1, 5);
    bind_global(&mut state, 2, GLOBAL_XDG_WM_BASE, "xdg_wm_base", 5, 6);
    bind_global(&mut state, 2, GLOBAL_WL_OUTPUT, "wl_output", 4, 7);

    let (bind_events, _) = decode_events(state.drain_outbox());
    let mut formats = Vec::new();
    let mut output_mode_seen = None;
    let mut output_done = false;
    for ev in bind_events {
        let mut r = ArgReader::new(&ev.payload, &mut empty_atts);
        match (ev.object_id, ev.opcode) {
            (5, wl_shm::EVT_FORMAT) => formats.push(r.read_u32().unwrap()),
            (7, wl_output::EVT_MODE) => {
                let flags = r.read_u32().unwrap();
                let w = r.read_i32().unwrap();
                let h = r.read_i32().unwrap();
                let refresh = r.read_i32().unwrap();
                output_mode_seen = Some((flags, w, h, refresh));
            }
            (7, wl_output::EVT_DONE) => output_done = true,
            _ => {}
        }
    }
    assert_eq!(
        formats,
        vec![wl_shm::FORMAT_ARGB8888, wl_shm::FORMAT_XRGB8888]
    );
    assert_eq!(
        output_mode_seen,
        Some((
            wl_output::MODE_CURRENT | wl_output::MODE_PREFERRED,
            1280,
            800,
            60_000
        ))
    );
    assert!(output_done);

    // 3. Create wl_surface(10), xdg_surface(11), xdg_toplevel(12) + initial empty commit.
    let mut create_surf = MessageBuilder::new(4, wl_compositor::REQ_CREATE_SURFACE);
    create_surf.put_u32(10);
    assert!(send(&mut state, create_surf));

    let mut get_xdg = MessageBuilder::new(6, xdg_wm_base::REQ_GET_XDG_SURFACE);
    get_xdg.put_u32(11).put_u32(10);
    assert!(send(&mut state, get_xdg));

    let mut get_top = MessageBuilder::new(11, xdg_surface::REQ_GET_TOPLEVEL);
    get_top.put_u32(12);
    assert!(send(&mut state, get_top));

    let mut title = MessageBuilder::new(12, xdg_toplevel::REQ_SET_TITLE);
    title.put_string("Helios Test Window");
    assert!(send(&mut state, title));

    let mut app_id = MessageBuilder::new(12, xdg_toplevel::REQ_SET_APP_ID);
    app_id.put_string("org.chromium.Chromium");
    assert!(send(&mut state, app_id));

    let init_commit = MessageBuilder::new(10, wl_surface::REQ_COMMIT);
    assert!(send(&mut state, init_commit));

    let (cfg_events, _) = decode_events(state.drain_outbox());
    let mut cfg_serial = None;
    let mut saw_activated = false;
    for ev in cfg_events {
        let mut r = ArgReader::new(&ev.payload, &mut empty_atts);
        match (ev.object_id, ev.opcode) {
            (12, xdg_toplevel::EVT_CONFIGURE) => {
                let _w = r.read_i32().unwrap();
                let _h = r.read_i32().unwrap();
                let arr = r.read_array().unwrap();
                for &chunk in arr.as_chunks::<4>().0 {
                    if u32::from_le_bytes(chunk) == xdg_toplevel::STATE_ACTIVATED {
                        saw_activated = true;
                    }
                }
            }
            (11, xdg_surface::EVT_CONFIGURE) => {
                cfg_serial = Some(r.read_u32().unwrap());
            }
            _ => {}
        }
    }
    let serial = cfg_serial.expect("expected initial xdg_surface.configure");
    assert!(saw_activated);

    let mut ack = MessageBuilder::new(11, xdg_surface::REQ_ACK_CONFIGURE);
    ack.put_u32(serial);
    assert!(send(&mut state, ack));

    // 4. Allocate SharedBuffer (padded stride = 20 bytes for 4x2 XRGB8888 at offset 16).
    let shm_buf = MockSharedBuffer::new(256);
    // Fill 4x2 pixels starting at offset 16, stride 20, with XRGB8888 [B=0x11, G=0x22, R=0x33, X=0x00].
    let mut raw_pixels = vec![0_u8; 256];
    for row in 0..2 {
        for col in 0..4 {
            let off = 16 + row * 20 + col * 4;
            raw_pixels[off] = 0x11 + (col as u8);
            raw_pixels[off + 1] = 0x22 + (row as u8);
            raw_pixels[off + 2] = 0x33;
            raw_pixels[off + 3] = 0x00; // X byte ignored in XRGB8888; bridge writes 0xFF
        }
    }
    shm_buf.write_at(0, &raw_pixels).unwrap();

    let mut create_pool = MessageBuilder::new(5, wl_shm::REQ_CREATE_POOL);
    create_pool.put_u32(20).put_i32(128).put_fd(shm_buf.clone());
    assert!(send(&mut state, create_pool));

    // Grow pool via wl_shm_pool.resize(256).
    let mut resize_pool = MessageBuilder::new(20, wl_shm_pool::REQ_RESIZE);
    resize_pool.put_i32(256);
    assert!(send(&mut state, resize_pool));

    let mut create_buf = MessageBuilder::new(20, wl_shm_pool::REQ_CREATE_BUFFER);
    create_buf
        .put_u32(21)
        .put_i32(16) // offset
        .put_i32(4) // width
        .put_i32(2) // height
        .put_i32(20) // stride (padded > 16)
        .put_u32(wl_shm::FORMAT_XRGB8888);
    assert!(send(&mut state, create_buf));

    // Attach + damage + frame callback + commit.
    let mut attach = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
    attach.put_u32(21).put_i32(0).put_i32(0);
    assert!(send(&mut state, attach));

    let mut dmg = MessageBuilder::new(10, wl_surface::REQ_DAMAGE_BUFFER);
    dmg.put_i32(0).put_i32(0).put_i32(4).put_i32(2);
    assert!(send(&mut state, dmg));

    let mut frame_cb = MessageBuilder::new(10, wl_surface::REQ_FRAME);
    frame_cb.put_u32(22);
    assert!(send(&mut state, frame_cb));

    backend.set_now_ms(4242);
    let commit = MessageBuilder::new(10, wl_surface::REQ_COMMIT);
    assert!(send(&mut state, commit));

    // Verify backing Helios Surface received exact bgrx8888 pixels & full commit.
    let (w, h, pixels, commits) = backend
        .surface_snapshot(10)
        .expect("Helios surface should be created");
    assert_eq!((w, h), (4, 2));
    assert_eq!(commits, vec![DamageRect::new(0, 0, 4, 2)]);
    for row in 0..2 {
        for col in 0..4 {
            let off = (row * 4 + col) * 4;
            assert_eq!(
                &pixels[off..off + 4],
                &[0x11 + (col as u8), 0x22 + (row as u8), 0x33, 0xff]
            );
        }
    }

    // Verify wl_surface.enter(7), wl_buffer.release(21), wl_callback.done(22, 4242), delete_id(22).
    let (commit_events, _) = decode_events(state.drain_outbox());
    let mut saw_enter = false;
    let mut saw_release = false;
    let mut frame_time = None;
    let mut saw_delete_cb = false;
    for ev in commit_events {
        let mut r = ArgReader::new(&ev.payload, &mut empty_atts);
        match (ev.object_id, ev.opcode) {
            (10, wl_surface::EVT_ENTER) => {
                assert_eq!(r.read_u32().unwrap(), 7);
                saw_enter = true;
            }
            (21, wl_buffer::EVT_RELEASE) => {
                r.finish().unwrap();
                saw_release = true;
            }
            (22, wl_callback::EVT_DONE) => {
                frame_time = Some(r.read_u32().unwrap());
            }
            (1, wl_display::EVT_DELETE_ID) => {
                if r.read_u32().unwrap() == 22 {
                    saw_delete_cb = true;
                }
            }
            other => panic!("unexpected event after commit: {other:?}"),
        }
    }
    assert!(saw_enter);
    assert!(saw_release);
    assert_eq!(frame_time, Some(4242));
    assert!(saw_delete_cb);

    // 5. Partial damage update at (2, 1, 2, 1) updates only those pixels.
    let updated_px = [0xaa, 0xbb, 0xcc, 0x00];
    shm_buf.write_at(16 + 20 + 2 * 4, &updated_px).unwrap();
    shm_buf.write_at(16 + 20 + 3 * 4, &updated_px).unwrap();

    let mut attach2 = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
    attach2.put_u32(21).put_i32(0).put_i32(0);
    assert!(send(&mut state, attach2));

    let mut dmg2 = MessageBuilder::new(10, wl_surface::REQ_DAMAGE_BUFFER);
    dmg2.put_i32(2).put_i32(1).put_i32(2).put_i32(1);
    assert!(send(&mut state, dmg2));

    let commit2 = MessageBuilder::new(10, wl_surface::REQ_COMMIT);
    assert!(send(&mut state, commit2));

    let (_, _, pixels2, commits2) = backend.surface_snapshot(10).unwrap();
    assert_eq!(commits2.last().copied(), Some(DamageRect::new(2, 1, 2, 1)));
    assert_eq!(
        &pixels2[(4 + 2) * 4..(4 + 3) * 4],
        &[0xaa, 0xbb, 0xcc, 0xff]
    );
    assert_eq!(&pixels2[0..4], &[0x11, 0x22, 0x33, 0xff]);
}

#[test]
fn seat_keymap_and_evdev_keyboard_pointer_translation() {
    let backend = MockBackend::new(800, 600);
    let mut state = ClientState::new(backend.clone(), None);

    let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
    get_reg.put_u32(2);
    assert!(send(&mut state, get_reg));
    let _ = state.drain_outbox();

    bind_global(&mut state, 2, GLOBAL_WL_COMPOSITOR, "wl_compositor", 5, 3);
    bind_global(&mut state, 2, GLOBAL_WL_SEAT, "wl_seat", 7, 4);
    let _ = state.drain_outbox();

    // Create a surface (10) so input events target a valid surface ID.
    let mut create_surf = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
    create_surf.put_u32(10);
    assert!(send(&mut state, create_surf));

    // Request keyboard (20) and pointer (21).
    let mut get_kb = MessageBuilder::new(4, wl_seat::REQ_GET_KEYBOARD);
    get_kb.put_u32(20);
    assert!(send(&mut state, get_kb));

    let mut get_ptr = MessageBuilder::new(4, wl_seat::REQ_GET_POINTER);
    get_ptr.put_u32(21);
    assert!(send(&mut state, get_ptr));

    let (init_ev, mut atts) = decode_events(state.drain_outbox());
    let mut saw_keymap = false;
    let mut saw_repeat = false;
    for ev in init_ev {
        let mut r = ArgReader::new(&ev.payload, &mut atts);
        match (ev.object_id, ev.opcode) {
            (20, wl_keyboard::EVT_KEYMAP) => {
                let format = r.read_u32().unwrap();
                let size = r.read_u32().unwrap();
                let fd = r.read_fd().expect("keymap must attach SharedBuffer fd");
                r.finish().unwrap();
                assert_eq!(format, wl_keyboard::KEYMAP_FORMAT_XKB_V1);
                assert!(fd.is_read_only(), "keymap SharedBuffer must be read-only");
                assert!(fd.is_sealed(), "keymap SharedBuffer must be write-sealed");
                let data = fd.snapshot();
                assert_eq!(data.len(), size as usize);
                assert_eq!(*data.last().unwrap(), 0);
                assert_eq!(&data[..data.len() - 1], US_QWERTY_XKB.as_bytes());
                saw_keymap = true;
            }
            (20, wl_keyboard::EVT_REPEAT_INFO) => {
                let rate = r.read_i32().unwrap();
                let delay = r.read_i32().unwrap();
                assert!(rate > 0 && delay > 0);
                saw_repeat = true;
            }
            other => panic!("unexpected seat event {other:?}"),
        }
    }
    assert!(saw_keymap);
    assert!(saw_repeat);

    // Feed evdev pointer move + button press + wheel scroll + SYN_REPORT.
    backend.set_now_ms(555);
    state.handle_surface_input(
        10,
        &[
            EvdevEvent {
                kind: codes::EV_ABS,
                code: codes::ABS_X,
                value: 100,
            },
            EvdevEvent {
                kind: codes::EV_ABS,
                code: codes::ABS_Y,
                value: 200,
            },
            EvdevEvent {
                kind: codes::EV_KEY,
                code: codes::BTN_LEFT,
                value: 1,
            },
            EvdevEvent {
                kind: codes::EV_REL,
                code: codes::REL_WHEEL,
                value: 1,
            },
            EvdevEvent {
                kind: codes::EV_SYN,
                code: codes::SYN_REPORT,
                value: 0,
            },
        ],
    );

    let (ptr_events, _) = decode_events(state.drain_outbox());
    let mut empty_atts = VecDeque::<MockSharedBuffer>::new();
    let mut opcodes = Vec::new();
    for ev in &ptr_events {
        assert_eq!(ev.object_id, 21);
        opcodes.push(ev.opcode);
        if ev.opcode == wl_pointer::EVT_BUTTON {
            let mut r = ArgReader::new(&ev.payload, &mut empty_atts);
            let _serial = r.read_u32().unwrap();
            let time = r.read_u32().unwrap();
            let btn = r.read_u32().unwrap();
            let st = r.read_u32().unwrap();
            assert_eq!(time, 555);
            assert_eq!(btn, u32::from(codes::BTN_LEFT));
            assert_eq!(st, wl_pointer::BUTTON_STATE_PRESSED);
        }
    }
    assert_eq!(
        opcodes,
        vec![
            wl_pointer::EVT_ENTER,
            wl_pointer::EVT_BUTTON,
            wl_pointer::EVT_AXIS_SOURCE,
            wl_pointer::EVT_AXIS_DISCRETE,
            wl_pointer::EVT_AXIS,
            wl_pointer::EVT_FRAME,
        ]
    );

    // Feed evdev Shift + A + CapsLock keyboard events.
    backend.set_now_ms(777);
    state.handle_surface_input(
        10,
        &[
            EvdevEvent {
                kind: codes::EV_KEY,
                code: codes::KEY_LEFTSHIFT,
                value: 1,
            },
            EvdevEvent {
                kind: codes::EV_KEY,
                code: codes::KEY_A,
                value: 1,
            },
            EvdevEvent {
                kind: codes::EV_KEY,
                code: codes::KEY_CAPSLOCK,
                value: 1,
            },
            EvdevEvent {
                kind: codes::EV_SYN,
                code: codes::SYN_REPORT,
                value: 0,
            },
        ],
    );

    let (kb_events, _) = decode_events(state.drain_outbox());
    let mut saw_kb_enter = false;
    let mut saw_key_a = false;
    let mut last_mods = None;
    for ev in kb_events {
        assert_eq!(ev.object_id, 20);
        let mut r = ArgReader::new(&ev.payload, &mut empty_atts);
        match ev.opcode {
            wl_keyboard::EVT_ENTER => {
                let _serial = r.read_u32().unwrap();
                assert_eq!(r.read_u32().unwrap(), 10);
                saw_kb_enter = true;
            }
            wl_keyboard::EVT_KEY => {
                let _serial = r.read_u32().unwrap();
                let time = r.read_u32().unwrap();
                let key = r.read_u32().unwrap();
                let st = r.read_u32().unwrap();
                if key == u32::from(codes::KEY_A) {
                    assert_eq!(time, 777);
                    assert_eq!(st, wl_keyboard::KEY_STATE_PRESSED);
                    saw_key_a = true;
                }
            }
            wl_keyboard::EVT_MODIFIERS => {
                let _serial = r.read_u32().unwrap();
                let dep = r.read_u32().unwrap();
                let latched = r.read_u32().unwrap();
                let locked = r.read_u32().unwrap();
                let group = r.read_u32().unwrap();
                last_mods = Some((dep, latched, locked, group));
            }
            other => panic!("unexpected kb opcode {other}"),
        }
    }
    assert!(saw_kb_enter);
    assert!(saw_key_a);
    assert_eq!(last_mods, Some((MOD_SHIFT, 0, MOD_LOCK, 0)));
}

#[test]
fn subsurface_alpha_compositing_and_xdg_popup_and_clipboard() {
    let backend = MockBackend::new(640, 480);
    let mut state = ClientState::new(backend.clone(), None);

    let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
    get_reg.put_u32(2);
    assert!(send(&mut state, get_reg));
    let _ = state.drain_outbox();

    bind_global(&mut state, 2, GLOBAL_WL_COMPOSITOR, "wl_compositor", 5, 3);
    bind_global(
        &mut state,
        2,
        GLOBAL_WL_SUBCOMPOSITOR,
        "wl_subcompositor",
        1,
        4,
    );
    bind_global(&mut state, 2, GLOBAL_WL_SHM, "wl_shm", 1, 5);
    bind_global(&mut state, 2, GLOBAL_XDG_WM_BASE, "xdg_wm_base", 5, 6);
    bind_global(&mut state, 2, GLOBAL_WL_SEAT, "wl_seat", 7, 7);
    bind_global(
        &mut state,
        2,
        GLOBAL_WL_DATA_DEVICE_MANAGER,
        "wl_data_device_manager",
        3,
        8,
    );
    let _ = state.drain_outbox();

    // Parent surface (10) + child subsurface (11, sub=12) at offset (1, 1).
    for id in [10_u32, 11] {
        let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
        cs.put_u32(id);
        assert!(send(&mut state, cs));
    }
    let mut gs = MessageBuilder::new(4, wl_subcompositor::REQ_GET_SUBSURFACE);
    gs.put_u32(12).put_u32(11).put_u32(10);
    assert!(send(&mut state, gs));

    let mut pos = MessageBuilder::new(12, wl_subsurface::REQ_SET_POSITION);
    pos.put_i32(1).put_i32(1);
    assert!(send(&mut state, pos));

    // Parent buffer: 2x2 solid blue [200, 0, 0, 0xFF]. Child buffer: 1x1 semi-transparent red premul [0, 0, 128, 128].
    let pool_buf = MockSharedBuffer::new(64);
    let mut data = vec![0_u8; 64];
    for p in 0..4 {
        data[p * 4..p * 4 + 4].copy_from_slice(&[200, 0, 0, 0xff]);
    }
    data[16..20].copy_from_slice(&[0, 0, 128, 128]);
    pool_buf.write_at(0, &data).unwrap();

    let mut cp = MessageBuilder::new(5, wl_shm::REQ_CREATE_POOL);
    cp.put_u32(20).put_i32(64).put_fd(pool_buf);
    assert!(send(&mut state, cp));

    let mut cb_parent = MessageBuilder::new(20, wl_shm_pool::REQ_CREATE_BUFFER);
    cb_parent
        .put_u32(21)
        .put_i32(0)
        .put_i32(2)
        .put_i32(2)
        .put_i32(8)
        .put_u32(wl_shm::FORMAT_XRGB8888);
    assert!(send(&mut state, cb_parent));

    let mut cb_child = MessageBuilder::new(20, wl_shm_pool::REQ_CREATE_BUFFER);
    cb_child
        .put_u32(22)
        .put_i32(16)
        .put_i32(1)
        .put_i32(1)
        .put_i32(4)
        .put_u32(wl_shm::FORMAT_ARGB8888);
    assert!(send(&mut state, cb_child));

    // Commit child first, then parent.
    let mut a_child = MessageBuilder::new(11, wl_surface::REQ_ATTACH);
    a_child.put_u32(22).put_i32(0).put_i32(0);
    assert!(send(&mut state, a_child));
    assert!(send(
        &mut state,
        MessageBuilder::new(11, wl_surface::REQ_COMMIT)
    ));

    let mut a_parent = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
    a_parent.put_u32(21).put_i32(0).put_i32(0);
    assert!(send(&mut state, a_parent));
    assert!(send(
        &mut state,
        MessageBuilder::new(10, wl_surface::REQ_COMMIT)
    ));

    let (_, _, pixels, _) = backend.surface_snapshot(10).unwrap();
    // (0,0) untouched blue.
    assert_eq!(&pixels[0..4], &[200, 0, 0, 0xff]);
    // (1,1) blended: B = (200 * (255 - 128) + 127) / 255 = 100, R = 128.
    assert_eq!(&pixels[12..16], &[100, 0, 128, 0xff]);

    // Test xdg_positioner + xdg_popup lifecycle + ping/pong.
    let mut cs_pop = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
    cs_pop.put_u32(30);
    assert!(send(&mut state, cs_pop));

    let mut cpos = MessageBuilder::new(6, xdg_wm_base::REQ_CREATE_POSITIONER);
    cpos.put_u32(31);
    assert!(send(&mut state, cpos));

    let mut psize = MessageBuilder::new(31, xdg_positioner::REQ_SET_SIZE);
    psize.put_i32(120).put_i32(80);
    assert!(send(&mut state, psize));

    let mut parect = MessageBuilder::new(31, xdg_positioner::REQ_SET_ANCHOR_RECT);
    parect.put_i32(10).put_i32(20).put_i32(30).put_i32(10);
    assert!(send(&mut state, parect));

    let mut get_xs = MessageBuilder::new(6, xdg_wm_base::REQ_GET_XDG_SURFACE);
    get_xs.put_u32(32).put_u32(30);
    assert!(send(&mut state, get_xs));

    let mut get_pop = MessageBuilder::new(32, xdg_surface::REQ_GET_POPUP);
    get_pop.put_u32(33).put_u32(0).put_u32(31);
    assert!(send(&mut state, get_pop));

    let _ = state.drain_outbox();
    assert!(send(
        &mut state,
        MessageBuilder::new(30, wl_surface::REQ_COMMIT)
    ));

    let (pop_events, _) = decode_events(state.drain_outbox());
    let mut empty_atts = VecDeque::<MockSharedBuffer>::new();
    let mut saw_pop_cfg = false;
    for ev in pop_events {
        if ev.object_id == 33 && ev.opcode == xdg_popup::EVT_CONFIGURE {
            let mut r = ArgReader::new(&ev.payload, &mut empty_atts);
            assert_eq!(
                (
                    r.read_i32().unwrap(),
                    r.read_i32().unwrap(),
                    r.read_i32().unwrap(),
                    r.read_i32().unwrap()
                ),
                (10, 20, 120, 80)
            );
            saw_pop_cfg = true;
        }
    }
    assert!(saw_pop_cfg);

    let ping_serial = state.send_ping();
    let mut pong = MessageBuilder::new(6, xdg_wm_base::REQ_PONG);
    pong.put_u32(ping_serial);
    assert!(send(&mut state, pong));

    // Test clipboard (wl_data_device_manager -> wl_data_source -> wl_data_offer -> receive).
    let mut get_dd = MessageBuilder::new(8, wl_data_device_manager::REQ_GET_DATA_DEVICE);
    get_dd.put_u32(40).put_u32(7);
    assert!(send(&mut state, get_dd));

    let mut create_src = MessageBuilder::new(8, wl_data_device_manager::REQ_CREATE_DATA_SOURCE);
    create_src.put_u32(41);
    assert!(send(&mut state, create_src));

    let mut offer_mime = MessageBuilder::new(41, wl_data_source::REQ_OFFER);
    offer_mime.put_string("text/plain;charset=utf-8");
    assert!(send(&mut state, offer_mime));

    let _ = state.drain_outbox();
    let mut set_sel = MessageBuilder::new(40, wl_data_device::REQ_SET_SELECTION);
    set_sel.put_u32(41).put_u32(1);
    assert!(send(&mut state, set_sel));

    let (clip_events, _) = decode_events(state.drain_outbox());
    let mut offer_id = None;
    for ev in clip_events {
        if ev.object_id == 40 && ev.opcode == wl_data_device::EVT_DATA_OFFER {
            let mut r = ArgReader::new(&ev.payload, &mut empty_atts);
            offer_id = Some(r.read_u32().unwrap());
        }
    }
    let offer_id = offer_id.expect("expected server-allocated wl_data_offer");
    assert!(offer_id >= FIRST_SERVER_OBJECT_ID);

    let xfer_fd = MockSharedBuffer::new(32);
    let mut recv_req = MessageBuilder::new(offer_id, wl_data_offer::REQ_RECEIVE);
    recv_req
        .put_string("text/plain;charset=utf-8")
        .put_fd(xfer_fd);
    assert!(send(&mut state, recv_req));

    let (send_events, mut send_atts) = decode_events(state.drain_outbox());
    assert_eq!(send_events.len(), 1);
    assert_eq!(send_events[0].object_id, 41);
    assert_eq!(send_events[0].opcode, wl_data_source::EVT_SEND);
    let mut r = ArgReader::new(&send_events[0].payload, &mut send_atts);
    assert_eq!(
        r.read_non_null_string().unwrap(),
        "text/plain;charset=utf-8"
    );
    let received_fd = r.read_fd().unwrap();
    assert_eq!(received_fd.len(), 32);
}

#[test]
fn malformed_messages_and_shm_overflow_emit_protocol_error_without_panic() {
    // 1. Truncated/invalid header size (< 8 and unaligned).
    for bad_size in [4_u16, 10_u16] {
        let mut state = ClientState::new(MockBackend::new(640, 480), None);
        let mut raw = [0_u8; 8];
        raw[0..4].copy_from_slice(&1_u32.to_le_bytes());
        raw[4..8].copy_from_slice(&(u32::from(bad_size) << 16).to_le_bytes());
        assert!(!block_on(state.process_incoming(&raw, Vec::new())));
        assert!(state.is_terminated());
        let (evs, _) = decode_events(state.drain_outbox());
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].object_id, wl_display::OBJECT_ID);
        assert_eq!(evs[0].opcode, wl_display::EVT_ERROR);
    }

    // 2. wl_shm_pool stride * height overflow & out-of-bounds offset.
    {
        let mut state = ClientState::new(MockBackend::new(640, 480), None);
        let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
        get_reg.put_u32(2);
        assert!(send(&mut state, get_reg));
        bind_global(&mut state, 2, GLOBAL_WL_SHM, "wl_shm", 1, 3);
        let _ = state.drain_outbox();

        let shm_buf = MockSharedBuffer::new(64);
        let mut cp = MessageBuilder::new(3, wl_shm::REQ_CREATE_POOL);
        cp.put_u32(4).put_i32(64).put_fd(shm_buf);
        assert!(send(&mut state, cp));

        // Request buffer exceeding pool size (offset=48, 4x4 => 64 bytes => end=112 > 64).
        let mut bad_buf = MessageBuilder::new(4, wl_shm_pool::REQ_CREATE_BUFFER);
        bad_buf
            .put_u32(5)
            .put_i32(48)
            .put_i32(4)
            .put_i32(4)
            .put_i32(16)
            .put_u32(wl_shm::FORMAT_XRGB8888);
        assert!(!send(&mut state, bad_buf));
        assert!(state.is_terminated());
        let (evs, _) = decode_events(state.drain_outbox());
        let mut empty = VecDeque::<MockSharedBuffer>::new();
        let mut r = ArgReader::new(&evs[0].payload, &mut empty);
        assert_eq!(r.read_u32().unwrap(), 4);
        assert_eq!(r.read_u32().unwrap(), wl_shm::ERROR_INVALID_STRIDE);
    }

    // 3. wl_shm.create_pool without attached SharedBuffer fd.
    {
        let mut state = ClientState::new(MockBackend::new(640, 480), None);
        let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
        get_reg.put_u32(2);
        assert!(send(&mut state, get_reg));
        bind_global(&mut state, 2, GLOBAL_WL_SHM, "wl_shm", 1, 3);
        let _ = state.drain_outbox();

        let mut cp = MessageBuilder::new(3, wl_shm::REQ_CREATE_POOL);
        cp.put_u32(4).put_i32(64); // intentionally omit put_fd!
        assert!(!send(&mut state, cp));
        assert!(state.is_terminated());
        let (evs, _) = decode_events(state.drain_outbox());
        let mut empty = VecDeque::<MockSharedBuffer>::new();
        let mut r = ArgReader::new(&evs[0].payload, &mut empty);
        assert_eq!(r.read_u32().unwrap(), 3);
        assert_eq!(r.read_u32().unwrap(), wl_shm::ERROR_INVALID_FD);
    }

    // 4. Object table cap enforcement.
    {
        let mut state = ClientState::new(MockBackend::new(640, 480), None);
        let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
        get_reg.put_u32(2);
        assert!(send(&mut state, get_reg));
        bind_global(&mut state, 2, GLOBAL_WL_COMPOSITOR, "wl_compositor", 5, 3);
        let _ = state.drain_outbox();

        let mut failed_at = None;
        for id in 4..(MAX_OBJECTS_PER_CLIENT as u32 + 10) {
            let mut cr = MessageBuilder::new(3, wl_compositor::REQ_CREATE_REGION);
            cr.put_u32(id);
            if !send(&mut state, cr) {
                failed_at = Some(id);
                break;
            }
        }
        assert!(failed_at.is_some());
        assert!(state.is_terminated());
        assert!(state.object_count() <= MAX_OBJECTS_PER_CLIENT);
    }
}

#[test]
fn wire_decoder_handles_chunked_frames_and_bounds() {
    let mut b1 = MessageBuilder::<u32>::new(1, 0);
    b1.put_string("hello")
        .put_u32(42)
        .put_fixed(WaylandFixed::from_int(-7));
    let m1 = b1.finish().unwrap();

    // Feed 1 byte at a time.
    let mut dec = WireDecoder::<u32>::new();
    for (idx, &byte) in m1.bytes.iter().enumerate() {
        dec.push(&[byte], Vec::new()).unwrap();
        let next = dec.next_message().unwrap();
        if idx + 1 < m1.bytes.len() {
            assert!(next.is_none());
        } else {
            let raw = next.expect("final byte completes frame");
            let mut atts = VecDeque::<u32>::new();
            let mut r = ArgReader::new(&raw.payload, &mut atts);
            assert_eq!(r.read_non_null_string().unwrap(), "hello");
            assert_eq!(r.read_u32().unwrap(), 42);
            assert_eq!(r.read_fixed().unwrap().to_int_trunc(), -7);
            r.finish().unwrap();
        }
    }

    // Missing NUL in string fails cleanly.
    let bad_payload = [4_u8, 0, 0, 0, b'a', b'b', b'c', b'd'];
    let mut atts = VecDeque::<u32>::new();
    let mut r = ArgReader::new(&bad_payload, &mut atts);
    assert_eq!(r.read_string(), Err(WireError::MissingStringNul));
}

#[test]
fn shm_spec_validation_and_blit_clipping() {
    assert!(ShmBufferSpec::validate(1, 1024, -1, 4, 4, 16, 0).is_err());
    assert!(ShmBufferSpec::validate(1, 1024, 0, 0, 4, 16, 0).is_err());
    assert!(ShmBufferSpec::validate(1, 1024, 0, 4, 4, 12, 0).is_err());
    assert!(ShmBufferSpec::validate(1, 1024, 0, 4, 4, 16, 99).is_err());
    assert!(ShmBufferSpec::validate(1, usize::MAX, 0, 4096, 4096, i32::MAX, 0).is_err());

    let spec = ShmBufferSpec::validate(1, 16, 0, 2, 2, 8, 1).unwrap();
    assert_eq!(spec.format, ShmFormat::Xrgb8888);
    let src = [
        10, 20, 30, 0, 40, 50, 60, 0, 70, 80, 90, 0, 100, 110, 120, 0,
    ];
    let mut dst = vec![0_u8; 16];
    let mut target = BlitTarget {
        pixels: &mut dst,
        width: 2,
        height: 2,
    };
    blit_shm_to_bgrx8888(
        &src,
        &spec,
        &mut target,
        BlitOptions {
            dst_x: -1,
            dst_y: 0,
            clip: DamageRect::full(2, 2),
            blend_alpha: false,
        },
    );
    // Shifted left by 1: src col 1 lands at dst col 0, dst col 1 stays 0.
    assert_eq!(&dst[0..4], &[40, 50, 60, 0xff]);
    assert_eq!(&dst[4..8], &[0, 0, 0, 0]);
    assert_eq!(&dst[8..12], &[100, 110, 120, 0xff]);
}

#[test]
fn cli_arg_parsing() {
    let args: Vec<String> = [
        "--ipc",
        "wl0",
        "--socket",
        "/run/wayland-1",
        "--root",
        "/rootfs",
        "--width",
        "1920",
        "--height",
        "1080",
        "--",
        "/usr/bin/weston-simple-shm",
        "--arg1",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let cfg = parse_args(&args).unwrap();
    assert_eq!(cfg.ipc_channel, "wl0");
    assert_eq!(cfg.socket_path, "/run/wayland-1");
    assert_eq!(cfg.container_root.as_deref(), Some("/rootfs"));
    assert_eq!(cfg.output_mode.width, 1920);
    assert_eq!(cfg.output_mode.height, 1080);
    assert_eq!(cfg.command, vec!["/usr/bin/weston-simple-shm", "--arg1"]);

    assert!(parse_args(&["--socket".into(), "relative".into()]).is_err());
    assert!(parse_args(&["--width".into(), "0".into()]).is_err());
}

#[test]
fn xdg_lifecycle_edge_cases_and_subsurface_cycle_protection() {
    // 1. Attaching a buffer to xdg_surface before initial configure emits ERROR_UNCONFIGURED_BUFFER.
    {
        let mut state = ClientState::new(MockBackend::new(640, 480), None);
        let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
        get_reg.put_u32(2);
        assert!(send(&mut state, get_reg));
        bind_global(&mut state, 2, GLOBAL_WL_COMPOSITOR, "wl_compositor", 5, 3);
        bind_global(&mut state, 2, GLOBAL_WL_SHM, "wl_shm", 1, 4);
        bind_global(&mut state, 2, GLOBAL_XDG_WM_BASE, "xdg_wm_base", 5, 5);

        let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
        cs.put_u32(10);
        assert!(send(&mut state, cs));

        let mut gx = MessageBuilder::new(5, xdg_wm_base::REQ_GET_XDG_SURFACE);
        gx.put_u32(11).put_u32(10);
        assert!(send(&mut state, gx));

        let mut gt = MessageBuilder::new(11, xdg_surface::REQ_GET_TOPLEVEL);
        gt.put_u32(12);
        assert!(send(&mut state, gt));

        let buf = MockSharedBuffer::new(16);
        let mut cp = MessageBuilder::new(4, wl_shm::REQ_CREATE_POOL);
        cp.put_u32(20).put_i32(16).put_fd(buf);
        assert!(send(&mut state, cp));

        let mut cb = MessageBuilder::new(20, wl_shm_pool::REQ_CREATE_BUFFER);
        cb.put_u32(21)
            .put_i32(0)
            .put_i32(2)
            .put_i32(2)
            .put_i32(8)
            .put_u32(wl_shm::FORMAT_XRGB8888);
        assert!(send(&mut state, cb));
        let _ = state.drain_outbox();

        let mut att = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
        att.put_u32(21).put_i32(0).put_i32(0);
        assert!(send(&mut state, att));
        assert!(!send(
            &mut state,
            MessageBuilder::new(10, wl_surface::REQ_COMMIT)
        ));
        assert!(state.is_terminated());

        let (evs, _) = decode_events(state.drain_outbox());
        let mut empty = VecDeque::<MockSharedBuffer>::new();
        let mut r = ArgReader::new(&evs[0].payload, &mut empty);
        assert_eq!(r.read_u32().unwrap(), 11);
        assert_eq!(
            r.read_u32().unwrap(),
            xdg_surface::ERROR_UNCONFIGURED_BUFFER
        );
    }

    // 2. wl_shm_pool.resize cannot shrink an existing pool.
    {
        let mut state = ClientState::new(MockBackend::new(640, 480), None);
        let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
        get_reg.put_u32(2);
        assert!(send(&mut state, get_reg));
        bind_global(&mut state, 2, GLOBAL_WL_SHM, "wl_shm", 1, 3);
        let buf = MockSharedBuffer::new(128);
        let mut cp = MessageBuilder::new(3, wl_shm::REQ_CREATE_POOL);
        cp.put_u32(4).put_i32(128).put_fd(buf);
        assert!(send(&mut state, cp));
        let _ = state.drain_outbox();

        let mut shrink = MessageBuilder::new(4, wl_shm_pool::REQ_RESIZE);
        shrink.put_i32(64);
        assert!(!send(&mut state, shrink));
        assert!(state.is_terminated());
    }

    // 3. wl_subcompositor rejects cycles (A -> B -> A) and self-parenting.
    {
        let mut state = ClientState::new(MockBackend::new(640, 480), None);
        let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
        get_reg.put_u32(2);
        assert!(send(&mut state, get_reg));
        bind_global(&mut state, 2, GLOBAL_WL_COMPOSITOR, "wl_compositor", 5, 3);
        bind_global(
            &mut state,
            2,
            GLOBAL_WL_SUBCOMPOSITOR,
            "wl_subcompositor",
            1,
            4,
        );
        for id in [10_u32, 11] {
            let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
            cs.put_u32(id);
            assert!(send(&mut state, cs));
        }
        let mut gs1 = MessageBuilder::new(4, wl_subcompositor::REQ_GET_SUBSURFACE);
        gs1.put_u32(12).put_u32(11).put_u32(10);
        assert!(send(&mut state, gs1));

        // Attempt to make 10 a subsurface of 11 -> cycle error!
        let mut gs2 = MessageBuilder::new(4, wl_subcompositor::REQ_GET_SUBSURFACE);
        gs2.put_u32(13).put_u32(10).put_u32(11);
        assert!(!send(&mut state, gs2));
        assert!(state.is_terminated());
    }

    // 4. xdg_toplevel maximize/fullscreen/close and focused surface destroy leave events.
    {
        let mut state = ClientState::new(MockBackend::new(1024, 768), None);
        let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
        get_reg.put_u32(2);
        assert!(send(&mut state, get_reg));
        bind_global(&mut state, 2, GLOBAL_WL_COMPOSITOR, "wl_compositor", 5, 3);
        bind_global(&mut state, 2, GLOBAL_XDG_WM_BASE, "xdg_wm_base", 5, 4);
        bind_global(&mut state, 2, GLOBAL_WL_SEAT, "wl_seat", 7, 5);

        let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
        cs.put_u32(10);
        assert!(send(&mut state, cs));
        let mut gx = MessageBuilder::new(4, xdg_wm_base::REQ_GET_XDG_SURFACE);
        gx.put_u32(11).put_u32(10);
        assert!(send(&mut state, gx));
        let mut gt = MessageBuilder::new(11, xdg_surface::REQ_GET_TOPLEVEL);
        gt.put_u32(12);
        assert!(send(&mut state, gt));
        let mut get_kb = MessageBuilder::new(5, wl_seat::REQ_GET_KEYBOARD);
        get_kb.put_u32(13);
        assert!(send(&mut state, get_kb));
        let _ = state.drain_outbox();

        assert!(send(
            &mut state,
            MessageBuilder::new(12, xdg_toplevel::REQ_SET_MAXIMIZED)
        ));
        let (evs, _) = decode_events(state.drain_outbox());
        let mut empty = VecDeque::<MockSharedBuffer>::new();
        let mut saw_max = false;
        for ev in evs {
            if ev.object_id == 12 && ev.opcode == xdg_toplevel::EVT_CONFIGURE {
                let mut r = ArgReader::new(&ev.payload, &mut empty);
                assert_eq!((r.read_i32().unwrap(), r.read_i32().unwrap()), (1024, 768));
                let states = r.read_array().unwrap();
                for &chunk in states.as_chunks::<4>().0 {
                    if u32::from_le_bytes(chunk) == xdg_toplevel::STATE_MAXIMIZED {
                        saw_max = true;
                    }
                }
            }
        }
        assert!(saw_max);

        state.request_toplevel_close(12);
        let (close_evs, _) = decode_events(state.drain_outbox());
        assert_eq!(close_evs.len(), 1);
        assert_eq!(close_evs[0].object_id, 12);
        assert_eq!(close_evs[0].opcode, xdg_toplevel::EVT_CLOSE);

        // Give surface 10 keyboard focus then destroy it -> must emit wl_keyboard.leave.
        state.handle_surface_input(
            10,
            &[
                EvdevEvent {
                    kind: codes::EV_KEY,
                    code: codes::KEY_A,
                    value: 1,
                },
                EvdevEvent {
                    kind: codes::EV_SYN,
                    code: codes::SYN_REPORT,
                    value: 0,
                },
            ],
        );
        let _ = state.drain_outbox();
        assert!(send(
            &mut state,
            MessageBuilder::new(10, wl_surface::REQ_DESTROY)
        ));
        let (destroy_evs, _) = decode_events(state.drain_outbox());
        assert!(
            destroy_evs
                .iter()
                .any(|e| e.object_id == 13 && e.opcode == wl_keyboard::EVT_LEAVE)
        );
    }
}

fn expect_protocol_error(
    state: &mut ClientState<MockBackend>,
    expected_obj: u32,
    expected_code: u32,
) {
    assert!(state.is_terminated(), "expected connection termination");
    let (evs, _) = decode_events(state.drain_outbox());
    let err_ev = evs
        .iter()
        .find(|e| e.object_id == wl_display::OBJECT_ID && e.opcode == wl_display::EVT_ERROR)
        .expect("expected wl_display.error event");
    let mut empty = VecDeque::<MockSharedBuffer>::new();
    let mut r = ArgReader::new(&err_ev.payload, &mut empty);
    let obj = r.read_u32().unwrap();
    let code = r.read_u32().unwrap();
    let _msg = r.read_non_null_string().unwrap();
    r.finish().unwrap();
    assert_eq!(obj, expected_obj, "wrong error target object");
    assert_eq!(code, expected_code, "wrong error code");
}

fn setup_dmabuf_and_syncobj_client(dmabuf_version: u32) -> (MockBackend, ClientState<MockBackend>) {
    let backend = MockBackend::new(1280, 800);
    let mut state = ClientState::new(backend.clone(), None);

    let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
    get_reg.put_u32(2);
    assert!(send(&mut state, get_reg));
    let _ = state.drain_outbox();

    // Global object IDs:
    // 3 = wl_compositor, 4 = wl_shm, 5 = xdg_wm_base, 6 = wl_output,
    // 7 = zwp_linux_dmabuf_v1, 8 = wp_linux_drm_syncobj_manager_v1
    bind_global(&mut state, 2, GLOBAL_WL_COMPOSITOR, "wl_compositor", 5, 3);
    bind_global(&mut state, 2, GLOBAL_WL_SHM, "wl_shm", 1, 4);
    bind_global(&mut state, 2, GLOBAL_XDG_WM_BASE, "xdg_wm_base", 5, 5);
    bind_global(&mut state, 2, GLOBAL_WL_OUTPUT, "wl_output", 4, 6);
    bind_global(
        &mut state,
        2,
        GLOBAL_ZWP_LINUX_DMABUF_V1,
        "zwp_linux_dmabuf_v1",
        dmabuf_version,
        7,
    );
    bind_global(
        &mut state,
        2,
        GLOBAL_WP_LINUX_DRM_SYNCOBJ_MANAGER_V1,
        "wp_linux_drm_syncobj_manager_v1",
        1,
        8,
    );
    let _ = state.drain_outbox();
    (backend, state)
}

struct PlaneParams {
    plane_idx: u32,
    offset: u32,
    stride: u32,
    modifier: u64,
}

fn send_dmabuf_add(
    state: &mut ClientState<MockBackend>,
    params_id: u32,
    gpu_buf: MockGpuBuffer,
    plane: PlaneParams,
) -> bool {
    let mut add =
        MessageBuilder::<MockAttachment>::new(params_id, zwp_linux_buffer_params_v1::REQ_ADD);
    add.put_u32(plane.plane_idx)
        .put_u32(plane.offset)
        .put_u32(plane.stride)
        .put_u32((plane.modifier >> 32) as u32)
        .put_u32(plane.modifier as u32)
        .put_fd(WireAttachment::GpuBuffer(gpu_buf));
    send_with(state, add)
}

fn create_dmabuf_immed(
    state: &mut ClientState<MockBackend>,
    ids: (u32, u32, u32),
    gpu_buf: MockGpuBuffer,
    dims: (i32, i32, u32),
    format: u32,
) {
    let (dmabuf_id, params_id, buffer_id) = ids;
    let (width, height, stride) = dims;
    let mut cp = MessageBuilder::new(dmabuf_id, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
    cp.put_u32(params_id);
    assert!(send(state, cp));

    assert!(send_dmabuf_add(
        state,
        params_id,
        gpu_buf,
        PlaneParams {
            plane_idx: 0,
            offset: 0,
            stride,
            modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
        },
    ));

    let mut ci = MessageBuilder::new(params_id, zwp_linux_buffer_params_v1::REQ_CREATE_IMMED);
    ci.put_u32(buffer_id)
        .put_i32(width)
        .put_i32(height)
        .put_u32(format)
        .put_u32(0);
    assert!(send(state, ci));

    assert!(send(
        state,
        MessageBuilder::new(params_id, zwp_linux_buffer_params_v1::REQ_DESTROY),
    ));
}

#[test]
fn dmabuf_global_discovery_v3_format_modifier_and_v4_feedback() {
    let backend = MockBackend::new(1280, 800);
    let mut state = ClientState::new(backend, None);

    // 1. Registry advertises zwp_linux_dmabuf_v1 (v4) and wp_linux_drm_syncobj_manager_v1 (v1).
    let mut get_reg = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::REQ_GET_REGISTRY);
    get_reg.put_u32(2);
    assert!(send(&mut state, get_reg));

    let (events, _) = decode_events(state.drain_outbox());
    let mut empty = VecDeque::<MockSharedBuffer>::new();
    let mut globals = BTreeMap::new();
    for ev in events {
        if ev.object_id == 2 && ev.opcode == wl_registry::EVT_GLOBAL {
            let mut r = ArgReader::new(&ev.payload, &mut empty);
            let name = r.read_u32().unwrap();
            let iface = r.read_non_null_string().unwrap();
            let ver = r.read_u32().unwrap();
            r.finish().unwrap();
            globals.insert(iface, (name, ver));
        }
    }
    assert_eq!(
        globals.get("zwp_linux_dmabuf_v1"),
        Some(&(GLOBAL_ZWP_LINUX_DMABUF_V1, 4))
    );
    assert_eq!(
        globals.get("wp_linux_drm_syncobj_manager_v1"),
        Some(&(GLOBAL_WP_LINUX_DRM_SYNCOBJ_MANAGER_V1, 1))
    );

    // 2. Bind zwp_linux_dmabuf_v1 v3 -> receives format + modifier events for all 4 DRM formats.
    bind_global(
        &mut state,
        2,
        GLOBAL_ZWP_LINUX_DMABUF_V1,
        "zwp_linux_dmabuf_v1",
        3,
        10,
    );
    let (v3_evs, _) = decode_events(state.drain_outbox());
    let mut v3_formats = Vec::new();
    let mut v3_modifiers = Vec::new();
    for ev in v3_evs {
        assert_eq!(ev.object_id, 10);
        let mut r = ArgReader::new(&ev.payload, &mut empty);
        match ev.opcode {
            zwp_linux_dmabuf_v1::EVT_FORMAT => {
                v3_formats.push(r.read_u32().unwrap());
                r.finish().unwrap();
            }
            zwp_linux_dmabuf_v1::EVT_MODIFIER => {
                let fmt = r.read_u32().unwrap();
                let mod_hi = r.read_u32().unwrap();
                let mod_lo = r.read_u32().unwrap();
                r.finish().unwrap();
                let modifier = (u64::from(mod_hi) << 32) | u64::from(mod_lo);
                v3_modifiers.push((fmt, modifier));
            }
            other => panic!("unexpected v3 dmabuf event {other}"),
        }
    }
    let expected_fourccs: Vec<u32> = SUPPORTED_DMABUF_FORMATS
        .iter()
        .map(|f| f.fourcc())
        .collect();
    assert_eq!(v3_formats, expected_fourccs);
    assert_eq!(
        v3_modifiers,
        expected_fourccs
            .iter()
            .map(|&f| (f, drm_fourcc::DRM_FORMAT_MOD_LINEAR))
            .collect::<Vec<_>>()
    );

    // 3. Bind zwp_linux_dmabuf_v1 v4 -> must NOT emit deprecated format/modifier on bind.
    bind_global(
        &mut state,
        2,
        GLOBAL_ZWP_LINUX_DMABUF_V1,
        "zwp_linux_dmabuf_v1",
        4,
        11,
    );
    assert!(
        state.drain_outbox().is_empty(),
        "v4 bind must not send deprecated format/modifier events"
    );

    // 4. get_default_feedback(12) emits full v4 feedback sequence + sealed RO format_table fd.
    let mut get_def_fb = MessageBuilder::new(11, zwp_linux_dmabuf_v1::REQ_GET_DEFAULT_FEEDBACK);
    get_def_fb.put_u32(12);
    assert!(send(&mut state, get_def_fb));

    let (fb_evs, mut fb_atts) = decode_events(state.drain_outbox());
    let opcodes: Vec<u16> = fb_evs
        .iter()
        .map(|e| {
            assert_eq!(e.object_id, 12);
            e.opcode
        })
        .collect();
    assert_eq!(
        opcodes,
        vec![
            zwp_linux_dmabuf_feedback_v1::EVT_FORMAT_TABLE,
            zwp_linux_dmabuf_feedback_v1::EVT_MAIN_DEVICE,
            zwp_linux_dmabuf_feedback_v1::EVT_TRANCHE_TARGET_DEVICE,
            zwp_linux_dmabuf_feedback_v1::EVT_TRANCHE_FORMATS,
            zwp_linux_dmabuf_feedback_v1::EVT_TRANCHE_FLAGS,
            zwp_linux_dmabuf_feedback_v1::EVT_TRANCHE_DONE,
            zwp_linux_dmabuf_feedback_v1::EVT_DONE,
        ]
    );

    // Validate format_table SharedBuffer contents and attenuation.
    let mut r_ft = ArgReader::new(&fb_evs[0].payload, &mut fb_atts);
    let table_size = r_ft.read_u32().unwrap() as usize;
    let table_fd = r_ft
        .read_fd()
        .expect("format_table must attach SharedBuffer");
    r_ft.finish().unwrap();
    assert!(table_fd.is_read_only());
    assert!(table_fd.is_sealed());
    assert_eq!(
        table_size,
        SUPPORTED_DMABUF_FORMATS.len() * FORMAT_TABLE_ENTRY_BYTES
    );
    let raw_table = table_fd.snapshot();
    assert_eq!(raw_table.len(), table_size);
    for (idx, &fmt) in SUPPORTED_DMABUF_FORMATS.iter().enumerate() {
        let base = idx * FORMAT_TABLE_ENTRY_BYTES;
        let entry_fourcc = u32::from_le_bytes(raw_table[base..base + 4].try_into().unwrap());
        let entry_pad = u32::from_le_bytes(raw_table[base + 4..base + 8].try_into().unwrap());
        let entry_mod = u64::from_le_bytes(raw_table[base + 8..base + 16].try_into().unwrap());
        assert_eq!(entry_fourcc, fmt.fourcc());
        assert_eq!(entry_pad, 0);
        assert_eq!(entry_mod, drm_fourcc::DRM_FORMAT_MOD_LINEAR);
    }

    // Validate main_device & tranche_target_device match /dev/dri/renderD128 dev_t.
    let expected_dev = drm_fourcc::DRM_RENDER_NODE_DEV.to_le_bytes();
    let mut r_main = ArgReader::new(&fb_evs[1].payload, &mut empty);
    assert_eq!(r_main.read_array().unwrap(), expected_dev);
    let mut r_target = ArgReader::new(&fb_evs[2].payload, &mut empty);
    assert_eq!(r_target.read_array().unwrap(), expected_dev);

    // Validate tranche_formats u16 indices 0..4 and flags == 0 for default feedback.
    let mut r_idx = ArgReader::new(&fb_evs[3].payload, &mut empty);
    let idx_bytes = r_idx.read_array().unwrap();
    let indices: Vec<u16> = idx_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    assert_eq!(indices, vec![0, 1, 2, 3]);

    let mut r_flags = ArgReader::new(&fb_evs[4].payload, &mut empty);
    assert_eq!(r_flags.read_u32().unwrap(), 0);

    // 5. get_surface_feedback(14, surf=13) sets TRANCHE_FLAGS_SCANOUT.
    bind_global(&mut state, 2, GLOBAL_WL_COMPOSITOR, "wl_compositor", 5, 3);
    let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
    cs.put_u32(13);
    assert!(send(&mut state, cs));
    let _ = state.drain_outbox();

    let mut get_surf_fb = MessageBuilder::new(11, zwp_linux_dmabuf_v1::REQ_GET_SURFACE_FEEDBACK);
    get_surf_fb.put_u32(14).put_u32(13);
    assert!(send(&mut state, get_surf_fb));
    let (sfb_evs, _) = decode_events(state.drain_outbox());
    let mut r_sflags = ArgReader::new(&sfb_evs[4].payload, &mut empty);
    assert_eq!(
        r_sflags.read_u32().unwrap(),
        zwp_linux_dmabuf_feedback_v1::TRANCHE_FLAGS_SCANOUT
    );

    // Destroy feedback objects cleanly.
    assert!(send(
        &mut state,
        MessageBuilder::new(12, zwp_linux_dmabuf_feedback_v1::REQ_DESTROY),
    ));
    assert!(send(
        &mut state,
        MessageBuilder::new(14, zwp_linux_dmabuf_feedback_v1::REQ_DESTROY),
    ));

    // Calling get_default_feedback on a v3 dmabuf object fails with invalid_method.
    let mut bad_v3_fb = MessageBuilder::new(10, zwp_linux_dmabuf_v1::REQ_GET_DEFAULT_FEEDBACK);
    bad_v3_fb.put_u32(15);
    assert!(!send(&mut state, bad_v3_fb));
    expect_protocol_error(&mut state, 10, wl_display::ERROR_INVALID_METHOD);
}

#[test]
fn dmabuf_buffer_params_create_create_immed_and_error_validation() {
    // 1. Async create() success + all 4 DRM FourCC -> PixelFormat mappings + failed() path.
    {
        let (backend, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
        cs.put_u32(10);
        assert!(send(&mut state, cs));

        let format_cases = [
            (drm_fourcc::DRM_FORMAT_ARGB8888, PixelFormat::Bgra8888),
            (drm_fourcc::DRM_FORMAT_XRGB8888, PixelFormat::Bgrx8888),
            (drm_fourcc::DRM_FORMAT_ABGR8888, PixelFormat::Rgba8888),
            (drm_fourcc::DRM_FORMAT_XBGR8888, PixelFormat::Rgbx8888),
        ];

        for (i, &(fourcc, expected_px)) in format_cases.iter().enumerate() {
            let params_id = 20 + (i as u32);
            let mut cp = MessageBuilder::new(7, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
            cp.put_u32(params_id);
            assert!(send(&mut state, cp));

            let gpu_buf = MockGpuBuffer::new(100 + i as u64, 4096);
            assert!(send_dmabuf_add(
                &mut state,
                params_id,
                gpu_buf,
                PlaneParams {
                    plane_idx: 0,
                    offset: 64,
                    stride: 128,
                    modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
                },
            ));

            let mut create = MessageBuilder::new(params_id, zwp_linux_buffer_params_v1::REQ_CREATE);
            create.put_i32(16).put_i32(8).put_u32(fourcc).put_u32(0);
            assert!(send(&mut state, create));

            let (evs, _) = decode_events(state.drain_outbox());
            assert_eq!(evs.len(), 1);
            assert_eq!(evs[0].object_id, params_id);
            assert_eq!(evs[0].opcode, zwp_linux_buffer_params_v1::EVT_CREATED);
            let mut empty = VecDeque::<MockSharedBuffer>::new();
            let mut r = ArgReader::new(&evs[0].payload, &mut empty);
            let server_buf_id = r.read_u32().unwrap();
            r.finish().unwrap();
            assert!(server_buf_id >= FIRST_SERVER_OBJECT_ID);

            // Present on surface 10 and verify exact Helios ImageLayout mapping.
            let mut att = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
            att.put_u32(server_buf_id).put_i32(0).put_i32(0);
            assert!(send(&mut state, att));
            assert!(send(
                &mut state,
                MessageBuilder::new(10, wl_surface::REQ_COMMIT),
            ));
            let _ = state.drain_outbox();

            let snaps = backend.image_surface_snapshots(10);
            let (bid, layout, _) = snaps[0]
                .presentations
                .last()
                .expect("recorded presentation");
            assert_eq!(*bid, 100 + i as u64);
            assert_eq!(layout.width, 16);
            assert_eq!(layout.height, 8);
            assert_eq!(layout.offset, 64);
            assert_eq!(layout.stride, 128);
            assert_eq!(layout.format, expected_px);
        }

        // Async create() with unsupported modifier -> EVT_FAILED (non-fatal!).
        let mut cp = MessageBuilder::new(7, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
        cp.put_u32(30);
        assert!(send(&mut state, cp));
        assert!(send_dmabuf_add(
            &mut state,
            30,
            MockGpuBuffer::new(200, 4096),
            PlaneParams {
                plane_idx: 0,
                offset: 0,
                stride: 64,
                modifier: 0x0100_0000_0000_0001, // non-linear tiled modifier
            },
        ));
        let mut create_bad_mod = MessageBuilder::new(30, zwp_linux_buffer_params_v1::REQ_CREATE);
        create_bad_mod
            .put_i32(16)
            .put_i32(8)
            .put_u32(drm_fourcc::DRM_FORMAT_ARGB8888)
            .put_u32(0);
        assert!(send(&mut state, create_bad_mod));
        assert!(!state.is_terminated());
        let (evs, _) = decode_events(state.drain_outbox());
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].object_id, 30);
        assert_eq!(evs[0].opcode, zwp_linux_buffer_params_v1::EVT_FAILED);

        // Async create() when backend ImageBuffer::image() refuses -> EVT_FAILED (non-fatal!).
        let mut cp2 = MessageBuilder::new(7, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
        cp2.put_u32(31);
        assert!(send(&mut state, cp2));
        assert!(send_dmabuf_add(
            &mut state,
            31,
            MockGpuBuffer::failing(201, 4096),
            PlaneParams {
                plane_idx: 0,
                offset: 0,
                stride: 64,
                modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
            },
        ));
        let mut create_fail = MessageBuilder::new(31, zwp_linux_buffer_params_v1::REQ_CREATE);
        create_fail
            .put_i32(16)
            .put_i32(8)
            .put_u32(drm_fourcc::DRM_FORMAT_ARGB8888)
            .put_u32(0);
        assert!(send(&mut state, create_fail));
        assert!(!state.is_terminated());
        let (evs2, _) = decode_events(state.drain_outbox());
        assert_eq!(evs2[0].opcode, zwp_linux_buffer_params_v1::EVT_FAILED);

        // Double-use of params 31 raises ERROR_ALREADY_USED.
        let mut reuse = MessageBuilder::new(31, zwp_linux_buffer_params_v1::REQ_CREATE);
        reuse
            .put_i32(16)
            .put_i32(8)
            .put_u32(drm_fourcc::DRM_FORMAT_ARGB8888)
            .put_u32(0);
        assert!(!send(&mut state, reuse));
        expect_protocol_error(
            &mut state,
            31,
            zwp_linux_buffer_params_v1::ERROR_ALREADY_USED,
        );
    }

    // 2. plane_idx out of bounds -> ERROR_PLANE_IDX.
    {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cp = MessageBuilder::new(7, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
        cp.put_u32(20);
        assert!(send(&mut state, cp));
        assert!(!send_dmabuf_add(
            &mut state,
            20,
            MockGpuBuffer::new(1, 4096),
            PlaneParams {
                plane_idx: 4,
                offset: 0,
                stride: 64,
                modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
            },
        ));
        expect_protocol_error(&mut state, 20, zwp_linux_buffer_params_v1::ERROR_PLANE_IDX);
    }

    // 3. Duplicate plane_idx -> ERROR_PLANE_SET.
    {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cp = MessageBuilder::new(7, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
        cp.put_u32(20);
        assert!(send(&mut state, cp));
        assert!(send_dmabuf_add(
            &mut state,
            20,
            MockGpuBuffer::new(1, 4096),
            PlaneParams {
                plane_idx: 0,
                offset: 0,
                stride: 64,
                modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
            },
        ));
        assert!(!send_dmabuf_add(
            &mut state,
            20,
            MockGpuBuffer::new(2, 4096),
            PlaneParams {
                plane_idx: 0,
                offset: 0,
                stride: 64,
                modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
            },
        ));
        expect_protocol_error(&mut state, 20, zwp_linux_buffer_params_v1::ERROR_PLANE_SET);
    }

    // 4. Incomplete planes (0 planes, or 2 planes for single-plane format) -> ERROR_INCOMPLETE.
    for extra_planes in [false, true] {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cp = MessageBuilder::new(7, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
        cp.put_u32(20);
        assert!(send(&mut state, cp));
        if extra_planes {
            assert!(send_dmabuf_add(
                &mut state,
                20,
                MockGpuBuffer::new(1, 4096),
                PlaneParams {
                    plane_idx: 0,
                    offset: 0,
                    stride: 64,
                    modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
                },
            ));
            assert!(send_dmabuf_add(
                &mut state,
                20,
                MockGpuBuffer::new(2, 4096),
                PlaneParams {
                    plane_idx: 1,
                    offset: 0,
                    stride: 64,
                    modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
                },
            ));
        }
        let mut ci = MessageBuilder::new(20, zwp_linux_buffer_params_v1::REQ_CREATE_IMMED);
        ci.put_u32(21)
            .put_i32(16)
            .put_i32(8)
            .put_u32(drm_fourcc::DRM_FORMAT_ARGB8888)
            .put_u32(0);
        assert!(!send(&mut state, ci));
        expect_protocol_error(&mut state, 20, zwp_linux_buffer_params_v1::ERROR_INCOMPLETE);
    }

    // 5. Invalid format -> ERROR_INVALID_FORMAT.
    {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cp = MessageBuilder::new(7, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
        cp.put_u32(20);
        assert!(send(&mut state, cp));
        assert!(send_dmabuf_add(
            &mut state,
            20,
            MockGpuBuffer::new(1, 4096),
            PlaneParams {
                plane_idx: 0,
                offset: 0,
                stride: 64,
                modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
            },
        ));
        let mut ci = MessageBuilder::new(20, zwp_linux_buffer_params_v1::REQ_CREATE_IMMED);
        ci.put_u32(21)
            .put_i32(16)
            .put_i32(8)
            .put_u32(drm_fourcc::fourcc(b'N', b'V', b'1', b'2'))
            .put_u32(0);
        assert!(!send(&mut state, ci));
        expect_protocol_error(
            &mut state,
            20,
            zwp_linux_buffer_params_v1::ERROR_INVALID_FORMAT,
        );
    }

    // 6. Invalid dimensions (<= 0) -> ERROR_INVALID_DIMENSIONS.
    {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cp = MessageBuilder::new(7, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
        cp.put_u32(20);
        assert!(send(&mut state, cp));
        assert!(send_dmabuf_add(
            &mut state,
            20,
            MockGpuBuffer::new(1, 4096),
            PlaneParams {
                plane_idx: 0,
                offset: 0,
                stride: 64,
                modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
            },
        ));
        let mut ci = MessageBuilder::new(20, zwp_linux_buffer_params_v1::REQ_CREATE_IMMED);
        ci.put_u32(21)
            .put_i32(0)
            .put_i32(8)
            .put_u32(drm_fourcc::DRM_FORMAT_ARGB8888)
            .put_u32(0);
        assert!(!send(&mut state, ci));
        expect_protocol_error(
            &mut state,
            20,
            zwp_linux_buffer_params_v1::ERROR_INVALID_DIMENSIONS,
        );
    }

    // 7. Stride too small & offset + stride * height > buffer.size() -> ERROR_OUT_OF_BOUNDS.
    for (offset, stride, buf_size) in [(0_u32, 60_u32, 4096_u64), (256, 64, 512)] {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cp = MessageBuilder::new(7, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
        cp.put_u32(20);
        assert!(send(&mut state, cp));
        assert!(send_dmabuf_add(
            &mut state,
            20,
            MockGpuBuffer::new(1, buf_size),
            PlaneParams {
                plane_idx: 0,
                offset,
                stride,
                modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
            },
        ));
        let mut ci = MessageBuilder::new(20, zwp_linux_buffer_params_v1::REQ_CREATE_IMMED);
        ci.put_u32(21)
            .put_i32(16)
            .put_i32(8)
            .put_u32(drm_fourcc::DRM_FORMAT_ARGB8888)
            .put_u32(0);
        assert!(!send(&mut state, ci));
        expect_protocol_error(
            &mut state,
            20,
            zwp_linux_buffer_params_v1::ERROR_OUT_OF_BOUNDS,
        );
    }

    // 8. create_immed with unsupported modifier or flags -> ERROR_INVALID_WL_BUFFER.
    for (modifier, flags) in [
        (drm_fourcc::DRM_FORMAT_MOD_INVALID, 0_u32),
        (
            drm_fourcc::DRM_FORMAT_MOD_LINEAR,
            zwp_linux_buffer_params_v1::FLAGS_Y_INVERT,
        ),
    ] {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cp = MessageBuilder::new(7, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
        cp.put_u32(20);
        assert!(send(&mut state, cp));
        assert!(send_dmabuf_add(
            &mut state,
            20,
            MockGpuBuffer::new(1, 4096),
            PlaneParams {
                plane_idx: 0,
                offset: 0,
                stride: 64,
                modifier,
            },
        ));
        let mut ci = MessageBuilder::new(20, zwp_linux_buffer_params_v1::REQ_CREATE_IMMED);
        ci.put_u32(21)
            .put_i32(16)
            .put_i32(8)
            .put_u32(drm_fourcc::DRM_FORMAT_ARGB8888)
            .put_u32(flags);
        assert!(!send(&mut state, ci));
        expect_protocol_error(
            &mut state,
            20,
            zwp_linux_buffer_params_v1::ERROR_INVALID_WL_BUFFER,
        );
    }

    // 9. add() after create_immed() -> ERROR_ALREADY_USED.
    {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cp = MessageBuilder::new(7, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS);
        cp.put_u32(20);
        assert!(send(&mut state, cp));
        assert!(send_dmabuf_add(
            &mut state,
            20,
            MockGpuBuffer::new(1, 4096),
            PlaneParams {
                plane_idx: 0,
                offset: 0,
                stride: 64,
                modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
            },
        ));
        let mut ci = MessageBuilder::new(20, zwp_linux_buffer_params_v1::REQ_CREATE_IMMED);
        ci.put_u32(21)
            .put_i32(16)
            .put_i32(8)
            .put_u32(drm_fourcc::DRM_FORMAT_ARGB8888)
            .put_u32(0);
        assert!(send(&mut state, ci));
        assert!(!send_dmabuf_add(
            &mut state,
            20,
            MockGpuBuffer::new(2, 4096),
            PlaneParams {
                plane_idx: 1,
                offset: 0,
                stride: 64,
                modifier: drm_fourcc::DRM_FORMAT_MOD_LINEAR,
            },
        ));
        expect_protocol_error(
            &mut state,
            20,
            zwp_linux_buffer_params_v1::ERROR_ALREADY_USED,
        );
    }
}

#[test]
fn dmabuf_zero_copy_presentation_implicit_sync_resize_and_capability_drop() {
    let (backend, mut state) = setup_dmabuf_and_syncobj_client(4);

    // Create wl_surface(10) + xdg_surface(11) + xdg_toplevel(12) and complete initial configure.
    let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
    cs.put_u32(10);
    assert!(send(&mut state, cs));
    let mut gx = MessageBuilder::new(5, xdg_wm_base::REQ_GET_XDG_SURFACE);
    gx.put_u32(11).put_u32(10);
    assert!(send(&mut state, gx));
    let mut gt = MessageBuilder::new(11, xdg_surface::REQ_GET_TOPLEVEL);
    gt.put_u32(12);
    assert!(send(&mut state, gt));
    assert!(send(
        &mut state,
        MessageBuilder::new(10, wl_surface::REQ_COMMIT),
    ));
    let (cfg_evs, _) = decode_events(state.drain_outbox());
    let mut empty = VecDeque::<MockSharedBuffer>::new();
    let serial = cfg_evs
        .iter()
        .find(|e| e.object_id == 11 && e.opcode == xdg_surface::EVT_CONFIGURE)
        .map(|e| ArgReader::new(&e.payload, &mut empty).read_u32().unwrap())
        .expect("initial configure serial");
    let mut ack = MessageBuilder::new(11, xdg_surface::REQ_ACK_CONFIGURE);
    ack.put_u32(serial);
    assert!(send(&mut state, ack));

    // Create two GPU dma-buf wl_buffers: 32x16 (id=20) and 64x32 (id=21).
    let gpu1 = MockGpuBuffer::new(1, 32 * 16 * 4);
    let gpu2 = MockGpuBuffer::new(2, 64 * 32 * 4);
    create_dmabuf_immed(
        &mut state,
        (7, 30, 20),
        gpu1.clone(),
        (32, 16, 32 * 4),
        drm_fourcc::DRM_FORMAT_XRGB8888,
    );
    create_dmabuf_immed(
        &mut state,
        (7, 31, 21),
        gpu2.clone(),
        (64, 32, 64 * 4),
        drm_fourcc::DRM_FORMAT_ARGB8888,
    );
    let _ = state.drain_outbox();

    // Commit frame 1 (32x16) with implicit sync.
    let mut att1 = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
    att1.put_u32(20).put_i32(0).put_i32(0);
    assert!(send(&mut state, att1));
    assert!(send(
        &mut state,
        MessageBuilder::new(10, wl_surface::REQ_COMMIT),
    ));

    // Must use zero-copy ImageSurface, NEVER a CPU Surface.
    assert!(
        backend.surface_snapshot(10).is_none(),
        "dma-buf surface must never allocate or fall back to CPU Surface"
    );
    let snaps1 = backend.image_surface_snapshots(10);
    assert_eq!(snaps1.len(), 1);
    assert_eq!((snaps1[0].width, snaps1[0].height), (32, 16));
    assert_eq!(snaps1[0].presentations.len(), 1);
    assert_eq!(snaps1[0].presentations[0].0, 1);
    assert_eq!(snaps1[0].presentations[0].1.format, PixelFormat::Bgrx8888);
    assert_eq!(snaps1[0].presentations[0].2, 1); // implicit sync point 1

    // Frame 1 is actively presented: wl_surface.enter sent, wl_buffer.release(20) NOT sent yet.
    let (evs1, _) = decode_events(state.drain_outbox());
    assert!(
        evs1.iter()
            .any(|e| e.object_id == 10 && e.opcode == wl_surface::EVT_ENTER)
    );
    assert!(
        !evs1
            .iter()
            .any(|e| e.object_id == 20 && e.opcode == wl_buffer::EVT_RELEASE),
        "active presented dma-buf must not be released before replacement"
    );

    // Resize to 64x32 by attaching buffer 21 -> old ImageSurface dropped -> buffer 20 released!
    let mut att2 = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
    att2.put_u32(21).put_i32(0).put_i32(0);
    assert!(send(&mut state, att2));
    assert!(send(
        &mut state,
        MessageBuilder::new(10, wl_surface::REQ_COMMIT),
    ));
    let (evs2, _) = decode_events(state.drain_outbox());
    assert!(
        evs2.iter()
            .any(|e| e.object_id == 20 && e.opcode == wl_buffer::EVT_RELEASE),
        "replacing image surface on resize must emit wl_buffer.release for frame 1"
    );
    let snaps2 = backend.image_surface_snapshots(10);
    assert_eq!(snaps2.len(), 2);
    assert_eq!((snaps2[1].width, snaps2[1].height), (64, 32));

    // Unmap via attach(null) + commit -> buffer 21 released.
    let mut att_null = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
    att_null.put_u32(0).put_i32(0).put_i32(0);
    assert!(send(&mut state, att_null));
    assert!(send(
        &mut state,
        MessageBuilder::new(10, wl_surface::REQ_COMMIT),
    ));
    let (evs3, _) = decode_events(state.drain_outbox());
    assert!(
        evs3.iter()
            .any(|e| e.object_id == 21 && e.opcode == wl_buffer::EVT_RELEASE),
        "unmapping surface must retire frame 2 and emit wl_buffer.release"
    );

    // Destroy wl_buffers -> all bridge GPU buffer/image holds drop back to strong_count == 1.
    assert!(send(
        &mut state,
        MessageBuilder::new(20, wl_buffer::REQ_DESTROY),
    ));
    assert!(send(
        &mut state,
        MessageBuilder::new(21, wl_buffer::REQ_DESTROY),
    ));
    assert_eq!(gpu1.strong_count(), 1);
    assert_eq!(gpu2.strong_count(), 1);
}

#[test]
fn syncobj_explicit_sync_ordering_64bit_points_retirement_and_timeline_destroy() {
    let (backend, mut state) = setup_dmabuf_and_syncobj_client(4);
    let log = backend.event_log_handle();

    // Create surface(10) and syncobj_surface(15).
    let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
    cs.put_u32(10);
    assert!(send(&mut state, cs));

    let mut get_sync = MessageBuilder::new(8, wp_linux_drm_syncobj_manager_v1::REQ_GET_SURFACE);
    get_sync.put_u32(15).put_u32(10);
    assert!(send(&mut state, get_sync));

    // Import acquire timeline (SignalSource id=1, signaled to high 64-bit point)
    // and release timeline (SignalSource id=2, starts at 0).
    let acq_pt1: u64 = (1_u64 << 33) | 7;
    let rel_pt1: u64 = (1_u64 << 34) | 11;
    let acq_pt2: u64 = acq_pt1 + 1;
    let rel_pt2: u64 = rel_pt1 + 1;

    let acq_source = MockSignalSource::new(1, acq_pt2, None);
    let rel_source = MockSignalSource::new(2, 0, Some(log));

    let mut imp_acq = MessageBuilder::<MockAttachment>::new(
        8,
        wp_linux_drm_syncobj_manager_v1::REQ_IMPORT_TIMELINE,
    );
    imp_acq
        .put_u32(16)
        .put_fd(WireAttachment::Timeline(acq_source.reader()));
    assert!(send_with(&mut state, imp_acq));

    let mut imp_rel = MessageBuilder::<MockAttachment>::new(
        8,
        wp_linux_drm_syncobj_manager_v1::REQ_IMPORT_TIMELINE,
    );
    imp_rel
        .put_u32(17)
        .put_fd(WireAttachment::SignalSource(rel_source.clone()));
    assert!(send_with(&mut state, imp_rel));

    // Create two 16x16 dma-buf buffers (20, 21).
    let gpu1 = MockGpuBuffer::new(11, 16 * 16 * 4);
    let gpu2 = MockGpuBuffer::new(12, 16 * 16 * 4);
    create_dmabuf_immed(
        &mut state,
        (7, 30, 20),
        gpu1,
        (16, 16, 64),
        drm_fourcc::DRM_FORMAT_ABGR8888,
    );
    create_dmabuf_immed(
        &mut state,
        (7, 31, 21),
        gpu2,
        (16, 16, 64),
        drm_fourcc::DRM_FORMAT_ABGR8888,
    );
    let _ = state.drain_outbox();

    // Commit frame 1 with explicit acquire/release points.
    let mut att1 = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
    att1.put_u32(20).put_i32(0).put_i32(0);
    assert!(send(&mut state, att1));

    let mut set_acq1 =
        MessageBuilder::new(15, wp_linux_drm_syncobj_surface_v1::REQ_SET_ACQUIRE_POINT);
    set_acq1
        .put_u32(16)
        .put_u32((acq_pt1 >> 32) as u32)
        .put_u32(acq_pt1 as u32);
    assert!(send(&mut state, set_acq1));

    let mut set_rel1 =
        MessageBuilder::new(15, wp_linux_drm_syncobj_surface_v1::REQ_SET_RELEASE_POINT);
    set_rel1
        .put_u32(17)
        .put_u32((rel_pt1 >> 32) as u32)
        .put_u32(rel_pt1 as u32);
    assert!(send(&mut state, set_rel1));

    assert!(send(
        &mut state,
        MessageBuilder::new(10, wl_surface::REQ_COMMIT),
    ));
    let _ = state.drain_outbox();

    // Frame 1 is presented: acquire waited BEFORE present, release NOT signaled yet!
    assert_eq!(rel_source.value(), 0);
    assert_eq!(
        backend.sync_events(),
        vec![
            MockSyncEvent::AcquireWait {
                timeline_id: 1,
                point: acq_pt1,
                observed_value: acq_pt2,
            },
            MockSyncEvent::PresentImage {
                surface_id: 10,
                buffer_id: 11,
                width: 16,
                height: 16,
                format: PixelFormat::Rgba8888,
                offset: 0,
                stride: 64,
            },
        ]
    );

    // Stage frame 2, then destroy both Wayland timeline objects BEFORE commit!
    // Per spec, already-set points must still take effect on commit.
    let mut att2 = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
    att2.put_u32(21).put_i32(0).put_i32(0);
    assert!(send(&mut state, att2));

    let mut set_acq2 =
        MessageBuilder::new(15, wp_linux_drm_syncobj_surface_v1::REQ_SET_ACQUIRE_POINT);
    set_acq2
        .put_u32(16)
        .put_u32((acq_pt2 >> 32) as u32)
        .put_u32(acq_pt2 as u32);
    assert!(send(&mut state, set_acq2));

    let mut set_rel2 =
        MessageBuilder::new(15, wp_linux_drm_syncobj_surface_v1::REQ_SET_RELEASE_POINT);
    set_rel2
        .put_u32(17)
        .put_u32((rel_pt2 >> 32) as u32)
        .put_u32(rel_pt2 as u32);
    assert!(send(&mut state, set_rel2));

    assert!(send(
        &mut state,
        MessageBuilder::new(16, wp_linux_drm_syncobj_timeline_v1::REQ_DESTROY),
    ));
    assert!(send(
        &mut state,
        MessageBuilder::new(17, wp_linux_drm_syncobj_timeline_v1::REQ_DESTROY),
    ));
    let _ = state.drain_outbox();

    assert!(send(
        &mut state,
        MessageBuilder::new(10, wl_surface::REQ_COMMIT),
    ));
    let (evs2, _) = decode_events(state.drain_outbox());

    // Presenting frame 2 retired frame 1 -> rel_source signaled to rel_pt1 AND wl_buffer.release(20)!
    assert_eq!(rel_source.value(), rel_pt1);
    assert!(
        evs2.iter()
            .any(|e| e.object_id == 20 && e.opcode == wl_buffer::EVT_RELEASE)
    );
    assert!(
        !evs2
            .iter()
            .any(|e| e.object_id == 21 && e.opcode == wl_buffer::EVT_RELEASE)
    );

    // Destroy buffer 21 while presented, then destroy wl_surface(10):
    // rel_source MUST still be signaled to rel_pt2, while wl_buffer.release(21) must NOT be sent
    // for the destroyed wl_buffer ID!
    assert!(send(
        &mut state,
        MessageBuilder::new(21, wl_buffer::REQ_DESTROY),
    ));
    let _ = state.drain_outbox();

    assert!(send(
        &mut state,
        MessageBuilder::new(10, wl_surface::REQ_DESTROY),
    ));
    let (evs3, _) = decode_events(state.drain_outbox());
    assert_eq!(rel_source.value(), rel_pt2);
    assert!(
        !evs3
            .iter()
            .any(|e| e.object_id == 21 && e.opcode == wl_buffer::EVT_RELEASE),
        "must not emit wl_buffer.release for an already-destroyed wl_buffer"
    );

    // Verify full deterministic ordering: acquire1 -> present1 -> acquire2 -> present2 -> retire1 -> release1 -> retire2 -> release2.
    assert_eq!(
        backend.sync_events(),
        vec![
            MockSyncEvent::AcquireWait {
                timeline_id: 1,
                point: acq_pt1,
                observed_value: acq_pt2,
            },
            MockSyncEvent::PresentImage {
                surface_id: 10,
                buffer_id: 11,
                width: 16,
                height: 16,
                format: PixelFormat::Rgba8888,
                offset: 0,
                stride: 64,
            },
            MockSyncEvent::AcquireWait {
                timeline_id: 1,
                point: acq_pt2,
                observed_value: acq_pt2,
            },
            MockSyncEvent::PresentImage {
                surface_id: 10,
                buffer_id: 12,
                width: 16,
                height: 16,
                format: PixelFormat::Rgba8888,
                offset: 0,
                stride: 64,
            },
            MockSyncEvent::FrameRetired {
                surface_id: 10,
                buffer_id: 11,
            },
            MockSyncEvent::ReleaseSignaled {
                timeline_id: 2,
                point: rel_pt1,
            },
            MockSyncEvent::FrameRetired {
                surface_id: 10,
                buffer_id: 12,
            },
            MockSyncEvent::ReleaseSignaled {
                timeline_id: 2,
                point: rel_pt2,
            },
        ]
    );
}

#[test]
fn syncobj_protocol_error_cases() {
    // 1. surface_exists when calling get_surface twice (and allowed again after destroy).
    {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
        cs.put_u32(10);
        assert!(send(&mut state, cs));

        let mut gs1 = MessageBuilder::new(8, wp_linux_drm_syncobj_manager_v1::REQ_GET_SURFACE);
        gs1.put_u32(11).put_u32(10);
        assert!(send(&mut state, gs1));

        // Destroy and re-create succeeds.
        assert!(send(
            &mut state,
            MessageBuilder::new(11, wp_linux_drm_syncobj_surface_v1::REQ_DESTROY),
        ));
        let mut gs2 = MessageBuilder::new(8, wp_linux_drm_syncobj_manager_v1::REQ_GET_SURFACE);
        gs2.put_u32(12).put_u32(10);
        assert!(send(&mut state, gs2));

        // Second active get_surface fails with ERROR_SURFACE_EXISTS.
        let mut gs3 = MessageBuilder::new(8, wp_linux_drm_syncobj_manager_v1::REQ_GET_SURFACE);
        gs3.put_u32(13).put_u32(10);
        assert!(!send(&mut state, gs3));
        expect_protocol_error(
            &mut state,
            8,
            wp_linux_drm_syncobj_manager_v1::ERROR_SURFACE_EXISTS,
        );
    }

    // 2. import_timeline with wrong fd attachment (SharedBuffer) -> ERROR_INVALID_TIMELINE.
    {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut imp = MessageBuilder::<MockAttachment>::new(
            8,
            wp_linux_drm_syncobj_manager_v1::REQ_IMPORT_TIMELINE,
        );
        imp.put_u32(11)
            .put_fd(WireAttachment::SharedBuffer(MockSharedBuffer::new(16)));
        assert!(!send_with(&mut state, imp));
        expect_protocol_error(
            &mut state,
            8,
            wp_linux_drm_syncobj_manager_v1::ERROR_INVALID_TIMELINE,
        );
    }

    // 3. set_acquire_point after wl_surface.destroy -> ERROR_NO_SURFACE.
    {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
        cs.put_u32(10);
        assert!(send(&mut state, cs));
        let mut gs = MessageBuilder::new(8, wp_linux_drm_syncobj_manager_v1::REQ_GET_SURFACE);
        gs.put_u32(11).put_u32(10);
        assert!(send(&mut state, gs));
        let mut imp = MessageBuilder::<MockAttachment>::new(
            8,
            wp_linux_drm_syncobj_manager_v1::REQ_IMPORT_TIMELINE,
        );
        imp.put_u32(12)
            .put_fd(WireAttachment::SignalSource(MockSignalSource::new(
                1, 0, None,
            )));
        assert!(send_with(&mut state, imp));

        assert!(send(
            &mut state,
            MessageBuilder::new(10, wl_surface::REQ_DESTROY),
        ));
        let mut set_acq =
            MessageBuilder::new(11, wp_linux_drm_syncobj_surface_v1::REQ_SET_ACQUIRE_POINT);
        set_acq.put_u32(12).put_u32(0).put_u32(1);
        assert!(!send(&mut state, set_acq));
        expect_protocol_error(
            &mut state,
            11,
            wp_linux_drm_syncobj_surface_v1::ERROR_NO_SURFACE,
        );
    }

    // 4. Acquire or release point without an attached buffer -> ERROR_NO_BUFFER.
    for attach_null in [false, true] {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
        cs.put_u32(10);
        assert!(send(&mut state, cs));
        let mut gs = MessageBuilder::new(8, wp_linux_drm_syncobj_manager_v1::REQ_GET_SURFACE);
        gs.put_u32(11).put_u32(10);
        assert!(send(&mut state, gs));
        let mut imp = MessageBuilder::<MockAttachment>::new(
            8,
            wp_linux_drm_syncobj_manager_v1::REQ_IMPORT_TIMELINE,
        );
        imp.put_u32(12)
            .put_fd(WireAttachment::SignalSource(MockSignalSource::new(
                1, 1, None,
            )));
        assert!(send_with(&mut state, imp));

        if attach_null {
            let mut att = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
            att.put_u32(0).put_i32(0).put_i32(0);
            assert!(send(&mut state, att));
        }
        let mut set_acq =
            MessageBuilder::new(11, wp_linux_drm_syncobj_surface_v1::REQ_SET_ACQUIRE_POINT);
        set_acq.put_u32(12).put_u32(0).put_u32(1);
        assert!(send(&mut state, set_acq));

        assert!(!send(
            &mut state,
            MessageBuilder::new(10, wl_surface::REQ_COMMIT),
        ));
        expect_protocol_error(
            &mut state,
            11,
            wp_linux_drm_syncobj_surface_v1::ERROR_NO_BUFFER,
        );
    }

    // 5. Explicit sync point on a wl_shm buffer -> ERROR_UNSUPPORTED_BUFFER.
    {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
        cs.put_u32(10);
        assert!(send(&mut state, cs));
        let mut gs = MessageBuilder::new(8, wp_linux_drm_syncobj_manager_v1::REQ_GET_SURFACE);
        gs.put_u32(11).put_u32(10);
        assert!(send(&mut state, gs));
        let mut imp = MessageBuilder::<MockAttachment>::new(
            8,
            wp_linux_drm_syncobj_manager_v1::REQ_IMPORT_TIMELINE,
        );
        imp.put_u32(12)
            .put_fd(WireAttachment::SignalSource(MockSignalSource::new(
                1, 1, None,
            )));
        assert!(send_with(&mut state, imp));

        let shm = MockSharedBuffer::new(64);
        let mut cp = MessageBuilder::new(4, wl_shm::REQ_CREATE_POOL);
        cp.put_u32(20).put_i32(64).put_fd(shm);
        assert!(send(&mut state, cp));
        let mut cb = MessageBuilder::new(20, wl_shm_pool::REQ_CREATE_BUFFER);
        cb.put_u32(21)
            .put_i32(0)
            .put_i32(4)
            .put_i32(4)
            .put_i32(16)
            .put_u32(wl_shm::FORMAT_XRGB8888);
        assert!(send(&mut state, cb));

        let mut att = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
        att.put_u32(21).put_i32(0).put_i32(0);
        assert!(send(&mut state, att));
        let mut set_acq =
            MessageBuilder::new(11, wp_linux_drm_syncobj_surface_v1::REQ_SET_ACQUIRE_POINT);
        set_acq.put_u32(12).put_u32(0).put_u32(1);
        assert!(send(&mut state, set_acq));
        let mut set_rel =
            MessageBuilder::new(11, wp_linux_drm_syncobj_surface_v1::REQ_SET_RELEASE_POINT);
        set_rel.put_u32(12).put_u32(0).put_u32(2);
        assert!(send(&mut state, set_rel));

        assert!(!send(
            &mut state,
            MessageBuilder::new(10, wl_surface::REQ_COMMIT),
        ));
        expect_protocol_error(
            &mut state,
            11,
            wp_linux_drm_syncobj_surface_v1::ERROR_UNSUPPORTED_BUFFER,
        );
    }

    // 6. Acquire without release -> ERROR_NO_RELEASE_POINT; release without acquire -> ERROR_NO_ACQUIRE_POINT.
    for (set_acq, set_rel, expected_err) in [
        (
            true,
            false,
            wp_linux_drm_syncobj_surface_v1::ERROR_NO_RELEASE_POINT,
        ),
        (
            false,
            true,
            wp_linux_drm_syncobj_surface_v1::ERROR_NO_ACQUIRE_POINT,
        ),
    ] {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
        cs.put_u32(10);
        assert!(send(&mut state, cs));
        let mut gs = MessageBuilder::new(8, wp_linux_drm_syncobj_manager_v1::REQ_GET_SURFACE);
        gs.put_u32(11).put_u32(10);
        assert!(send(&mut state, gs));
        let mut imp = MessageBuilder::<MockAttachment>::new(
            8,
            wp_linux_drm_syncobj_manager_v1::REQ_IMPORT_TIMELINE,
        );
        imp.put_u32(12)
            .put_fd(WireAttachment::SignalSource(MockSignalSource::new(
                1, 1, None,
            )));
        assert!(send_with(&mut state, imp));
        create_dmabuf_immed(
            &mut state,
            (7, 30, 20),
            MockGpuBuffer::new(1, 256),
            (4, 4, 16),
            drm_fourcc::DRM_FORMAT_ARGB8888,
        );
        let mut att = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
        att.put_u32(20).put_i32(0).put_i32(0);
        assert!(send(&mut state, att));
        if set_acq {
            let mut req =
                MessageBuilder::new(11, wp_linux_drm_syncobj_surface_v1::REQ_SET_ACQUIRE_POINT);
            req.put_u32(12).put_u32(0).put_u32(1);
            assert!(send(&mut state, req));
        }
        if set_rel {
            let mut req =
                MessageBuilder::new(11, wp_linux_drm_syncobj_surface_v1::REQ_SET_RELEASE_POINT);
            req.put_u32(12).put_u32(0).put_u32(2);
            assert!(send(&mut state, req));
        }
        assert!(!send(
            &mut state,
            MessageBuilder::new(10, wl_surface::REQ_COMMIT),
        ));
        expect_protocol_error(&mut state, 11, expected_err);
    }

    // 7. Same timeline with acquire_point >= release_point -> ERROR_CONFLICTING_POINTS.
    for (acq_pt, rel_pt) in [(5_u32, 5_u32), (6, 5)] {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
        cs.put_u32(10);
        assert!(send(&mut state, cs));
        let mut gs = MessageBuilder::new(8, wp_linux_drm_syncobj_manager_v1::REQ_GET_SURFACE);
        gs.put_u32(11).put_u32(10);
        assert!(send(&mut state, gs));
        let mut imp = MessageBuilder::<MockAttachment>::new(
            8,
            wp_linux_drm_syncobj_manager_v1::REQ_IMPORT_TIMELINE,
        );
        imp.put_u32(12)
            .put_fd(WireAttachment::SignalSource(MockSignalSource::new(
                1, 10, None,
            )));
        assert!(send_with(&mut state, imp));
        create_dmabuf_immed(
            &mut state,
            (7, 30, 20),
            MockGpuBuffer::new(1, 256),
            (4, 4, 16),
            drm_fourcc::DRM_FORMAT_ARGB8888,
        );
        let mut att = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
        att.put_u32(20).put_i32(0).put_i32(0);
        assert!(send(&mut state, att));
        let mut req_acq =
            MessageBuilder::new(11, wp_linux_drm_syncobj_surface_v1::REQ_SET_ACQUIRE_POINT);
        req_acq.put_u32(12).put_u32(0).put_u32(acq_pt);
        assert!(send(&mut state, req_acq));
        let mut req_rel =
            MessageBuilder::new(11, wp_linux_drm_syncobj_surface_v1::REQ_SET_RELEASE_POINT);
        req_rel.put_u32(12).put_u32(0).put_u32(rel_pt);
        assert!(send(&mut state, req_rel));

        assert!(!send(
            &mut state,
            MessageBuilder::new(10, wl_surface::REQ_COMMIT),
        ));
        expect_protocol_error(
            &mut state,
            11,
            wp_linux_drm_syncobj_surface_v1::ERROR_CONFLICTING_POINTS,
        );
    }

    // 8. Failed acquire timeline fails presentation AND fails the release timeline cleanly.
    {
        let (_, mut state) = setup_dmabuf_and_syncobj_client(4);
        let mut cs = MessageBuilder::new(3, wl_compositor::REQ_CREATE_SURFACE);
        cs.put_u32(10);
        assert!(send(&mut state, cs));
        let mut gs = MessageBuilder::new(8, wp_linux_drm_syncobj_manager_v1::REQ_GET_SURFACE);
        gs.put_u32(11).put_u32(10);
        assert!(send(&mut state, gs));

        let acq_src = MockSignalSource::new(1, 0, None);
        acq_src.fail();
        let rel_src = MockSignalSource::new(2, 0, None);
        let acq_reader = acq_src.reader();
        assert!(acq_reader.is_failed());

        let mut imp1 = MessageBuilder::<MockAttachment>::new(
            8,
            wp_linux_drm_syncobj_manager_v1::REQ_IMPORT_TIMELINE,
        );
        imp1.put_u32(12)
            .put_fd(WireAttachment::Timeline(acq_reader));
        assert!(send_with(&mut state, imp1));

        let mut imp2 = MessageBuilder::<MockAttachment>::new(
            8,
            wp_linux_drm_syncobj_manager_v1::REQ_IMPORT_TIMELINE,
        );
        imp2.put_u32(13)
            .put_fd(WireAttachment::SignalSource(rel_src.clone()));
        assert!(send_with(&mut state, imp2));

        create_dmabuf_immed(
            &mut state,
            (7, 30, 20),
            MockGpuBuffer::new(1, 256),
            (4, 4, 16),
            drm_fourcc::DRM_FORMAT_ARGB8888,
        );
        let mut att = MessageBuilder::new(10, wl_surface::REQ_ATTACH);
        att.put_u32(20).put_i32(0).put_i32(0);
        assert!(send(&mut state, att));
        let mut req_acq =
            MessageBuilder::new(11, wp_linux_drm_syncobj_surface_v1::REQ_SET_ACQUIRE_POINT);
        req_acq.put_u32(12).put_u32(0).put_u32(1);
        assert!(send(&mut state, req_acq));
        let mut req_rel =
            MessageBuilder::new(11, wp_linux_drm_syncobj_surface_v1::REQ_SET_RELEASE_POINT);
        req_rel.put_u32(13).put_u32(0).put_u32(1);
        assert!(send(&mut state, req_rel));

        assert!(!send(
            &mut state,
            MessageBuilder::new(10, wl_surface::REQ_COMMIT),
        ));
        assert!(rel_src.is_failed());
        expect_protocol_error(&mut state, 10, wl_display::ERROR_IMPLEMENTATION);
    }
}
