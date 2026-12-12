#![forbid(unsafe_code)]

//! Core Wayland 1.22+, `xdg-shell`, `zwp_linux_dmabuf_v1`, and
//! `wp_linux_drm_syncobj_v1` client connection state machine.
//!
//! Pure safe Rust, fully deterministic and testable on the host against an
//! in-memory [`DisplayBackend`], and identical to the code executed in the
//! standalone Helios Wasm plugin.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use helios_api::channel::{Receiver, Sender, bounded};

use crate::backend::{
    BackendAttachment, DisplayBackend, GpuBufferHandle, ImageSurfaceHandle, SharedBufferHandle,
    SignalSourceHandle, SurfaceHandle, SurfaceInputBatch, WireAttachment,
};
use crate::dmabuf::{
    DmaBufBuffer, DmaBufImportFailure, DmaBufPlane, MAX_DMABUF_PLANES, SUPPORTED_DMABUF_FORMATS,
    encode_format_table, import_dmabuf_buffer,
};
use crate::error::{ProtocolError, WireError};
use crate::input::{EvdevEvent, SeatEvent, SeatInputTranslator};
use crate::keymap::xkb_keymap_bytes;
use crate::protocol::{
    ADVERTISED_GLOBALS, FIRST_SERVER_OBJECT_ID, GLOBAL_WL_COMPOSITOR,
    GLOBAL_WL_DATA_DEVICE_MANAGER, GLOBAL_WL_OUTPUT, GLOBAL_WL_SEAT, GLOBAL_WL_SHM,
    GLOBAL_WL_SUBCOMPOSITOR, GLOBAL_WP_LINUX_DRM_SYNCOBJ_MANAGER_V1, GLOBAL_XDG_WM_BASE,
    GLOBAL_ZWP_LINUX_DMABUF_V1, MAX_CLIENT_OBJECT_ID, drm_fourcc, wl_buffer, wl_callback,
    wl_compositor, wl_data_device, wl_data_device_manager, wl_data_offer, wl_data_source,
    wl_display, wl_keyboard, wl_output, wl_pointer, wl_region, wl_registry, wl_seat, wl_shm,
    wl_shm_pool, wl_subcompositor, wl_subsurface, wl_surface, wl_touch,
    wp_linux_drm_syncobj_manager_v1, wp_linux_drm_syncobj_surface_v1,
    wp_linux_drm_syncobj_timeline_v1, xdg_popup, xdg_positioner, xdg_surface, xdg_toplevel,
    xdg_wm_base, zwp_linux_buffer_params_v1, zwp_linux_dmabuf_feedback_v1, zwp_linux_dmabuf_v1,
};
use crate::shm::{
    BlitOptions, BlitTarget, BufferBacking, DamageRect, RectI32, ShmBuffer, ShmBufferSpec, ShmPool,
    blit_shm_to_bgrx8888,
};
use crate::wire::{ArgReader, MessageBuilder, OutgoingMessage, RawMessage, WireDecoder};

/// Maximum live protocol objects per client connection (DoS protection).
pub const MAX_OBJECTS_PER_CLIENT: usize = 4096;

/// Maximum queued outbound wire events per client connection.
pub const MAX_OUTBOUND_QUEUE: usize = 1024;

/// Maximum pending damage rectangles staged before coalescing.
const MAX_PENDING_DAMAGE_RECTS: usize = 128;

/// Maximum pending frame callbacks staged on one surface.
const MAX_PENDING_FRAME_CALLBACKS: usize = 64;

/// Maximum MIME types advertised on a single `wl_data_source`.
const MAX_MIME_TYPES: usize = 64;

/// Maximum unacknowledged configure serials remembered per `xdg_surface`.
const MAX_PENDING_CONFIGURES: usize = 32;

/// Capacity of the internal buffer-release notification channel.
const DEFAULT_RELEASE_QUEUE_DEPTH: usize = 128;

/// Wayland interface identity stored in the per-client object table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Display,
    Registry,
    Callback,
    Compositor,
    Subcompositor,
    Subsurface,
    Surface,
    Region,
    Shm,
    ShmPool,
    Buffer,
    XdgWmBase,
    XdgPositioner,
    XdgSurface,
    XdgToplevel,
    XdgPopup,
    Seat,
    Keyboard,
    Pointer,
    Touch,
    Output,
    DataDeviceManager,
    DataDevice,
    DataSource,
    DataOffer,
    LinuxDmabuf,
    LinuxBufferParams,
    LinuxDmabufFeedback,
    SyncobjManager,
    SyncobjTimeline,
    SyncobjSurface,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObjectEntry {
    kind: ObjectKind,
    version: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SurfaceRole {
    None,
    XdgToplevel {
        xdg_surface_id: u32,
        toplevel_id: u32,
    },
    XdgPopup {
        xdg_surface_id: u32,
        popup_id: u32,
    },
    Subsurface {
        subsurface_id: u32,
        parent_surface_id: u32,
    },
    Cursor,
}

#[derive(Debug, Default)]
struct PendingSurfaceState {
    attached_buffer: Option<Option<u32>>,
    damage_surface: Vec<RectI32>,
    damage_buffer: Vec<RectI32>,
    frame_callbacks: Vec<u32>,
    buffer_scale: Option<i32>,
    buffer_transform: Option<i32>,
    opaque_region: Option<Option<Vec<RectI32>>>,
    input_region: Option<Option<Vec<RectI32>>>,
}

struct CommittedShmFrame {
    spec: ShmBufferSpec,
    bytes: Vec<u8>,
}

enum CommittedFrame<D: DisplayBackend> {
    Shm(CommittedShmFrame),
    DmaBuf(DmaBufBuffer<D::GpuBuffer, D::GpuImage>),
}

impl<D: DisplayBackend> CommittedFrame<D> {
    const fn dimensions(&self) -> (u32, u32) {
        match self {
            Self::Shm(shm) => (shm.spec.width, shm.spec.height),
            Self::DmaBuf(dmabuf) => (dmabuf.spec.width, dmabuf.spec.height),
        }
    }
}

struct SurfaceState<D: DisplayBackend> {
    role: SurfaceRole,
    xdg_surface_id: Option<u32>,
    syncobj_surface_id: Option<u32>,
    buffer_scale: i32,
    buffer_transform: i32,
    opaque_region: Option<Vec<RectI32>>,
    input_region: Option<Vec<RectI32>>,
    pending: PendingSurfaceState,
    committed: Option<CommittedFrame<D>>,
    helios_surface: Option<D::Surface>,
    helios_image_surface: Option<D::ImageSurface>,
    entered_outputs: Vec<u32>,
    /// Ordered list of child `wl_subsurface` IDs (bottom to top).
    subsurfaces: Vec<u32>,
}

impl<D: DisplayBackend> Default for SurfaceState<D> {
    fn default() -> Self {
        Self {
            role: SurfaceRole::None,
            xdg_surface_id: None,
            syncobj_surface_id: None,
            buffer_scale: 1,
            buffer_transform: 0,
            opaque_region: None,
            input_region: None,
            pending: PendingSurfaceState::default(),
            committed: None,
            helios_surface: None,
            helios_image_surface: None,
            entered_outputs: Vec::new(),
            subsurfaces: Vec::new(),
        }
    }
}

#[derive(Debug, Default)]
struct RegionState {
    rects: Vec<RectI32>,
}

struct BufferState<D: DisplayBackend> {
    backing: BufferBacking<D::Buffer, D::GpuBuffer, D::GpuImage>,
}

struct DmaBufParamsState<G> {
    planes: BTreeMap<u32, DmaBufPlane<G>>,
    used: bool,
}

impl<G> Default for DmaBufParamsState<G> {
    fn default() -> Self {
        Self {
            planes: BTreeMap::new(),
            used: false,
        }
    }
}

#[derive(Clone)]
enum SyncTimelineBacking<T, S> {
    ReadOnly(T),
    SignalSource(S),
}

impl<T, S> SyncTimelineBacking<T, S>
where
    T: Clone,
    S: SignalSourceHandle<Timeline = T>,
{
    fn reader(&self) -> T {
        match self {
            Self::ReadOnly(tl) => tl.clone(),
            Self::SignalSource(src) => src.reader(),
        }
    }

    fn as_signal_source(&self) -> Option<S> {
        match self {
            Self::ReadOnly(_) => None,
            Self::SignalSource(src) => Some(src.clone()),
        }
    }
}

#[derive(Clone)]
struct SyncTimelineState<T, S> {
    uid: u64,
    backing: SyncTimelineBacking<T, S>,
}

struct PendingSyncPoint<T, S> {
    timeline: SyncTimelineState<T, S>,
    point: u64,
}

struct SyncobjSurfaceState<T, S> {
    /// Associated `wl_surface` object ID, or `None` once that `wl_surface` has
    /// been destroyed (inert state raising `ERROR_NO_SURFACE`).
    surface_id: Option<u32>,
    pending_acquire: Option<PendingSyncPoint<T, S>>,
    pending_release: Option<PendingSyncPoint<T, S>>,
}

struct DmaBufCommitPlan<D: DisplayBackend> {
    buffer_id: u32,
    dmabuf: DmaBufBuffer<D::GpuBuffer, D::GpuImage>,
    ready_timeline: D::Timeline,
    ready_point: u64,
    release_sync: Option<(D::SignalSource, u64)>,
}

#[derive(Debug)]
struct SubsurfaceState {
    surface_id: u32,
    parent_surface_id: u32,
    x: i32,
    y: i32,
    pending_x: i32,
    pending_y: i32,
    sync: bool,
}

#[derive(Debug, Default)]
struct XdgWmBaseState {
    last_pong_serial: Option<u32>,
}

#[derive(Debug, Default, Clone)]
struct XdgPositionerState {
    width: i32,
    height: i32,
    anchor_rect: RectI32,
    anchor: u32,
    gravity: u32,
    constraint_adjustment: u32,
    offset_x: i32,
    offset_y: i32,
    reactive: bool,
}

impl XdgPositionerState {
    fn is_complete(&self) -> bool {
        self.width > 0
            && self.height > 0
            && self.anchor_rect.width >= 0
            && self.anchor_rect.height >= 0
    }

    fn resolved_geometry(&self) -> RectI32 {
        RectI32 {
            x: self.anchor_rect.x.saturating_add(self.offset_x),
            y: self.anchor_rect.y.saturating_add(self.offset_y),
            width: self.width,
            height: self.height,
        }
    }
}

#[derive(Debug)]
struct XdgSurfaceState {
    wm_base_id: u32,
    wl_surface_id: u32,
    toplevel_id: Option<u32>,
    popup_id: Option<u32>,
    initial_configure_sent: bool,
    pending_configures: VecDeque<u32>,
    last_acked_configure: Option<u32>,
    window_geometry: Option<RectI32>,
}

#[derive(Debug)]
struct XdgToplevelState {
    xdg_surface_id: u32,
    title: String,
    app_id: String,
    parent: Option<u32>,
    min_size: (i32, i32),
    max_size: (i32, i32),
    maximized: bool,
    fullscreen: bool,
}

#[derive(Debug)]
struct XdgPopupState {
    xdg_surface_id: u32,
    parent_xdg_surface_id: Option<u32>,
    geometry: RectI32,
}

#[derive(Debug, Default)]
struct DataSourceState {
    mime_types: Vec<String>,
    dnd_actions: u32,
}

#[derive(Debug)]
struct DataOfferState {
    source_id: Option<u32>,
    mime_types: Vec<String>,
}

/// Complete per-client Wayland protocol server state machine.
pub struct ClientState<D: DisplayBackend> {
    backend: D,
    input_tx: Option<Sender<SurfaceInputBatch>>,
    release_tx: Sender<u32>,
    internal_release_rx: Option<Receiver<u32>>,
    decoder: WireDecoder<BackendAttachment<D>>,
    objects: BTreeMap<u32, ObjectEntry>,
    next_server_id: u32,
    next_serial: u32,
    next_timeline_uid: u64,
    surfaces: BTreeMap<u32, SurfaceState<D>>,
    regions: BTreeMap<u32, RegionState>,
    shm_pools: BTreeMap<u32, Arc<ShmPool<D::Buffer>>>,
    buffers: BTreeMap<u32, BufferState<D>>,
    dmabuf_params: BTreeMap<u32, DmaBufParamsState<D::GpuBuffer>>,
    syncobj_timelines: BTreeMap<u32, SyncTimelineState<D::Timeline, D::SignalSource>>,
    syncobj_surfaces: BTreeMap<u32, SyncobjSurfaceState<D::Timeline, D::SignalSource>>,
    subsurfaces: BTreeMap<u32, SubsurfaceState>,
    xdg_wm_bases: BTreeMap<u32, XdgWmBaseState>,
    xdg_positioners: BTreeMap<u32, XdgPositionerState>,
    xdg_surfaces: BTreeMap<u32, XdgSurfaceState>,
    xdg_toplevels: BTreeMap<u32, XdgToplevelState>,
    xdg_popups: BTreeMap<u32, XdgPopupState>,
    keyboards: Vec<u32>,
    pointers: Vec<u32>,
    outputs: Vec<u32>,
    data_devices: Vec<u32>,
    data_sources: BTreeMap<u32, DataSourceState>,
    data_offers: BTreeMap<u32, DataOfferState>,
    active_selection_source: Option<u32>,
    input_translator: SeatInputTranslator,
    outbox: VecDeque<OutgoingMessage<D::Buffer>>,
    terminated: bool,
}

impl<D: DisplayBackend> ClientState<D> {
    #[must_use]
    pub fn new(backend: D, input_tx: Option<Sender<SurfaceInputBatch>>) -> Self {
        let mut objects = BTreeMap::new();
        objects.insert(
            wl_display::OBJECT_ID,
            ObjectEntry {
                kind: ObjectKind::Display,
                version: 1,
            },
        );
        let (release_tx, internal_release_rx) = bounded(DEFAULT_RELEASE_QUEUE_DEPTH);
        Self {
            backend,
            input_tx,
            release_tx,
            internal_release_rx: Some(internal_release_rx),
            decoder: WireDecoder::new(),
            objects,
            next_server_id: FIRST_SERVER_OBJECT_ID,
            next_serial: 1,
            next_timeline_uid: 1,
            surfaces: BTreeMap::new(),
            regions: BTreeMap::new(),
            shm_pools: BTreeMap::new(),
            buffers: BTreeMap::new(),
            dmabuf_params: BTreeMap::new(),
            syncobj_timelines: BTreeMap::new(),
            syncobj_surfaces: BTreeMap::new(),
            subsurfaces: BTreeMap::new(),
            xdg_wm_bases: BTreeMap::new(),
            xdg_positioners: BTreeMap::new(),
            xdg_surfaces: BTreeMap::new(),
            xdg_toplevels: BTreeMap::new(),
            xdg_popups: BTreeMap::new(),
            keyboards: Vec::new(),
            pointers: Vec::new(),
            outputs: Vec::new(),
            data_devices: Vec::new(),
            data_sources: BTreeMap::new(),
            data_offers: BTreeMap::new(),
            active_selection_source: None,
            input_translator: SeatInputTranslator::new(),
            outbox: VecDeque::new(),
            terminated: false,
        }
    }

    /// Routes asynchronous GPU buffer release notifications to an external
    /// client event loop (used by `serve_endpoint` so retired frames emit
    /// `wl_buffer.release` immediately without waiting for the next request).
    #[must_use]
    pub fn with_release_tx(mut self, release_tx: Sender<u32>) -> Self {
        self.release_tx = release_tx;
        self.internal_release_rx = None;
        self
    }

    /// Emits `wl_buffer.release` for a retired GPU buffer if still alive.
    pub fn handle_buffer_released(&mut self, buffer_id: u32) {
        if !self.terminated {
            self.emit_buffer_release(buffer_id);
        }
    }

    fn drain_internal_releases(&mut self) {
        let mut released = Vec::new();
        if let Some(rx) = &self.internal_release_rx {
            while let Ok(buf_id) = rx.try_recv() {
                released.push(buf_id);
            }
        }
        for buf_id in released {
            self.handle_buffer_released(buf_id);
        }
    }

    fn next_timeline_uid(&mut self) -> u64 {
        let uid = self.next_timeline_uid;
        self.next_timeline_uid = self.next_timeline_uid.wrapping_add(1).max(1);
        uid
    }

    #[must_use]
    pub const fn is_terminated(&self) -> bool {
        self.terminated
    }

    #[must_use]
    pub const fn backend(&self) -> &D {
        &self.backend
    }

    #[must_use]
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    /// Drains all queued outbound Wayland events for transmission to the client.
    pub fn drain_outbox(&mut self) -> Vec<OutgoingMessage<D::Buffer>> {
        self.outbox.drain(..).collect()
    }

    /// Feeds newly received IPC bytes and capability attachments into the wire
    /// decoder and dispatches all complete Wayland requests.
    ///
    /// Returns `true` while the connection remains healthy, or `false` after a
    /// protocol/wire error has been queued via `wl_display.error`.
    pub async fn process_incoming(
        &mut self,
        bytes: &[u8],
        attachments: Vec<BackendAttachment<D>>,
    ) -> bool {
        if self.terminated {
            return false;
        }
        if let Err(err) = self.decoder.push(bytes, attachments) {
            self.emit_protocol_error(ProtocolError::invalid_method(
                wl_display::OBJECT_ID,
                err.to_string(),
            ));
            return false;
        }
        loop {
            let next = match self.decoder.next_message() {
                Ok(Some(msg)) => msg,
                Ok(None) => {
                    self.drain_internal_releases();
                    return true;
                }
                Err(err) => {
                    self.emit_protocol_error(ProtocolError::invalid_method(
                        wl_display::OBJECT_ID,
                        err.to_string(),
                    ));
                    return false;
                }
            };
            if let Err(err) = self.dispatch_message(next).await {
                self.emit_protocol_error(err);
                return false;
            }
            self.drain_internal_releases();
            if self.terminated {
                return false;
            }
        }
    }

    /// Translates Helios surface evdev events into `wl_keyboard` / `wl_pointer`
    /// wire events queued in the outbox.
    pub fn handle_surface_input(&mut self, surface_id: u32, events: &[EvdevEvent]) {
        if self.terminated {
            return;
        }
        let Some(surface) = self.surfaces.get(&surface_id) else {
            return;
        };
        let (width, height) = match (&surface.helios_image_surface, &surface.helios_surface) {
            (Some(img_s), _) => (img_s.width(), img_s.height()),
            (None, Some(s)) => (s.width(), s.height()),
            (None, None) => match &surface.committed {
                Some(c) => c.dimensions(),
                None => (1, 1),
            },
        };
        let time_ms = self.backend.now_ms();
        let seat_events = self
            .input_translator
            .process_events(surface_id, width, height, time_ms, events);
        self.emit_seat_events(seat_events);
    }

    /// Sends an `xdg_wm_base.ping(serial)` probe to all bound `xdg_wm_base` globals.
    pub fn send_ping(&mut self) -> u32 {
        let serial = self.next_serial();
        let bases: Vec<u32> = self.xdg_wm_bases.keys().copied().collect();
        for base_id in bases {
            let mut b = MessageBuilder::new(base_id, xdg_wm_base::EVT_PING);
            b.put_u32(serial);
            self.enqueue(b);
        }
        serial
    }

    /// Requests graceful close of an `xdg_toplevel` window (`xdg_toplevel.close`).
    pub fn request_toplevel_close(&mut self, toplevel_id: u32) {
        if self.xdg_toplevels.contains_key(&toplevel_id) {
            let b = MessageBuilder::new(toplevel_id, xdg_toplevel::EVT_CLOSE);
            self.enqueue(b);
        }
    }

    fn emit_seat_events(&mut self, seat_events: Vec<SeatEvent>) {
        for event in seat_events {
            match event {
                SeatEvent::KeyboardEnter { surface_id, keys } => {
                    let serial = self.next_serial();
                    let keyboards = self.keyboards.clone();
                    for kb_id in keyboards {
                        let mut b = MessageBuilder::new(kb_id, wl_keyboard::EVT_ENTER);
                        b.put_u32(serial).put_u32(surface_id).put_u32_array(&keys);
                        self.enqueue(b);
                    }
                }
                SeatEvent::KeyboardLeave { surface_id } => {
                    let serial = self.next_serial();
                    let keyboards = self.keyboards.clone();
                    for kb_id in keyboards {
                        let mut b = MessageBuilder::new(kb_id, wl_keyboard::EVT_LEAVE);
                        b.put_u32(serial).put_u32(surface_id);
                        self.enqueue(b);
                    }
                }
                SeatEvent::Key {
                    time_ms,
                    key,
                    pressed,
                } => {
                    let serial = self.next_serial();
                    let state = if pressed {
                        wl_keyboard::KEY_STATE_PRESSED
                    } else {
                        wl_keyboard::KEY_STATE_RELEASED
                    };
                    let keyboards = self.keyboards.clone();
                    for kb_id in keyboards {
                        let mut b = MessageBuilder::new(kb_id, wl_keyboard::EVT_KEY);
                        b.put_u32(serial)
                            .put_u32(time_ms)
                            .put_u32(key)
                            .put_u32(state);
                        self.enqueue(b);
                    }
                }
                SeatEvent::Modifiers {
                    depressed,
                    latched,
                    locked,
                    group,
                } => {
                    let serial = self.next_serial();
                    let keyboards = self.keyboards.clone();
                    for kb_id in keyboards {
                        let mut b = MessageBuilder::new(kb_id, wl_keyboard::EVT_MODIFIERS);
                        b.put_u32(serial)
                            .put_u32(depressed)
                            .put_u32(latched)
                            .put_u32(locked)
                            .put_u32(group);
                        self.enqueue(b);
                    }
                }
                SeatEvent::PointerEnter { surface_id, x, y } => {
                    let serial = self.next_serial();
                    let pointers = self.pointers.clone();
                    for ptr_id in pointers {
                        let mut b = MessageBuilder::new(ptr_id, wl_pointer::EVT_ENTER);
                        b.put_u32(serial)
                            .put_u32(surface_id)
                            .put_fixed(x)
                            .put_fixed(y);
                        self.enqueue(b);
                    }
                }
                SeatEvent::PointerLeave { surface_id } => {
                    let serial = self.next_serial();
                    let pointers = self.pointers.clone();
                    for ptr_id in pointers {
                        let mut b = MessageBuilder::new(ptr_id, wl_pointer::EVT_LEAVE);
                        b.put_u32(serial).put_u32(surface_id);
                        self.enqueue(b);
                    }
                }
                SeatEvent::PointerMotion { time_ms, x, y } => {
                    let pointers = self.pointers.clone();
                    for ptr_id in pointers {
                        let mut b = MessageBuilder::new(ptr_id, wl_pointer::EVT_MOTION);
                        b.put_u32(time_ms).put_fixed(x).put_fixed(y);
                        self.enqueue(b);
                    }
                }
                SeatEvent::PointerButton {
                    time_ms,
                    button,
                    pressed,
                } => {
                    let serial = self.next_serial();
                    let state = if pressed {
                        wl_pointer::BUTTON_STATE_PRESSED
                    } else {
                        wl_pointer::BUTTON_STATE_RELEASED
                    };
                    let pointers = self.pointers.clone();
                    for ptr_id in pointers {
                        let mut b = MessageBuilder::new(ptr_id, wl_pointer::EVT_BUTTON);
                        b.put_u32(serial)
                            .put_u32(time_ms)
                            .put_u32(button)
                            .put_u32(state);
                        self.enqueue(b);
                    }
                }
                SeatEvent::PointerAxis {
                    time_ms,
                    axis,
                    value,
                    discrete,
                } => {
                    let pointers = self.pointers.clone();
                    for ptr_id in pointers {
                        let version = self.object_version(ptr_id);
                        if version >= 5 {
                            let mut src = MessageBuilder::new(ptr_id, wl_pointer::EVT_AXIS_SOURCE);
                            src.put_u32(wl_pointer::AXIS_SOURCE_WHEEL);
                            self.enqueue(src);

                            let mut disc =
                                MessageBuilder::new(ptr_id, wl_pointer::EVT_AXIS_DISCRETE);
                            disc.put_u32(axis).put_i32(discrete);
                            self.enqueue(disc);
                        }
                        let mut b = MessageBuilder::new(ptr_id, wl_pointer::EVT_AXIS);
                        b.put_u32(time_ms).put_u32(axis).put_fixed(value);
                        self.enqueue(b);
                    }
                }
                SeatEvent::PointerFrame => {
                    let pointers = self.pointers.clone();
                    for ptr_id in pointers {
                        if self.object_version(ptr_id) >= 5 {
                            let b = MessageBuilder::new(ptr_id, wl_pointer::EVT_FRAME);
                            self.enqueue(b);
                        }
                    }
                }
            }
        }
    }

    fn next_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn alloc_server_id(&mut self, kind: ObjectKind, version: u32) -> Result<u32, ProtocolError> {
        if self.objects.len() >= MAX_OBJECTS_PER_CLIENT {
            return Err(ProtocolError::no_memory(
                wl_display::OBJECT_ID,
                "object table capacity exceeded",
            ));
        }
        let id = self.next_server_id;
        self.next_server_id = if id == u32::MAX {
            FIRST_SERVER_OBJECT_ID
        } else {
            id + 1
        };
        if self.objects.contains_key(&id) {
            return Err(ProtocolError::no_memory(
                wl_display::OBJECT_ID,
                "server object ID space exhausted",
            ));
        }
        self.objects.insert(id, ObjectEntry { kind, version });
        Ok(id)
    }

    fn register_client_object(
        &mut self,
        id: u32,
        kind: ObjectKind,
        version: u32,
    ) -> Result<(), ProtocolError> {
        if id == 0 || id == wl_display::OBJECT_ID || id > MAX_CLIENT_OBJECT_ID {
            return Err(ProtocolError::invalid_object(
                id,
                "client new_id out of valid range",
            ));
        }
        if self.objects.contains_key(&id) {
            return Err(ProtocolError::invalid_object(
                id,
                "object ID already in use",
            ));
        }
        if self.objects.len() >= MAX_OBJECTS_PER_CLIENT {
            return Err(ProtocolError::no_memory(
                wl_display::OBJECT_ID,
                format!("object table exceeded {MAX_OBJECTS_PER_CLIENT} entries"),
            ));
        }
        self.objects.insert(id, ObjectEntry { kind, version });
        Ok(())
    }

    fn remove_object(&mut self, id: u32) {
        if self.objects.remove(&id).is_some() && id <= MAX_CLIENT_OBJECT_ID {
            let mut b = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::EVT_DELETE_ID);
            b.put_u32(id);
            self.enqueue(b);
        }
    }

    fn expect_object(&self, id: u32, expected: ObjectKind) -> Result<ObjectEntry, ProtocolError> {
        let Some(&entry) = self.objects.get(&id) else {
            return Err(ProtocolError::invalid_object(id, "unknown object"));
        };
        if entry.kind != expected {
            return Err(ProtocolError::invalid_object(
                id,
                format!("expected {expected:?}, found {:?}", entry.kind),
            ));
        }
        Ok(entry)
    }

    fn object_version(&self, id: u32) -> u32 {
        self.objects.get(&id).map_or(1, |entry| entry.version)
    }

    fn enqueue(&mut self, builder: MessageBuilder<D::Buffer>) {
        if self.outbox.len() >= MAX_OUTBOUND_QUEUE {
            // Bounded outbox prevents a stalled client from exhausting bridge memory.
            self.terminated = true;
            return;
        }
        if let Ok(msg) = builder.finish() {
            self.outbox.push_back(msg);
        } else {
            self.terminated = true;
        }
    }

    /// Queues `wl_display.error` and marks the client connection terminated.
    pub fn emit_protocol_error(&mut self, err: ProtocolError) {
        if self.terminated {
            return;
        }
        let mut b = MessageBuilder::new(wl_display::OBJECT_ID, wl_display::EVT_ERROR);
        b.put_u32(err.object_id)
            .put_u32(err.code)
            .put_string(&err.message);
        if let Ok(msg) = b.finish() {
            if self.outbox.len() >= MAX_OUTBOUND_QUEUE {
                self.outbox.pop_front();
            }
            self.outbox.push_back(msg);
        }
        self.terminated = true;
    }

    async fn dispatch_message(&mut self, msg: RawMessage) -> Result<(), ProtocolError> {
        let Some(&entry) = self.objects.get(&msg.object_id) else {
            return Err(ProtocolError::invalid_object(
                msg.object_id,
                "request sent to unknown object",
            ));
        };

        let mut reader = ArgReader::new(&msg.payload, self.decoder.attachments_mut());
        let wire_err =
            |err: WireError| ProtocolError::invalid_method(msg.object_id, err.to_string());

        match entry.kind {
            ObjectKind::Display => match msg.opcode {
                wl_display::REQ_SYNC => {
                    let cb_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(cb_id, ObjectKind::Callback, 1)?;
                    let serial = self.next_serial();
                    let mut b = MessageBuilder::new(cb_id, wl_callback::EVT_DONE);
                    b.put_u32(serial);
                    self.enqueue(b);
                    self.remove_object(cb_id);
                }
                wl_display::REQ_GET_REGISTRY => {
                    let reg_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(reg_id, ObjectKind::Registry, 1)?;
                    for global in ADVERTISED_GLOBALS {
                        let mut b = MessageBuilder::new(reg_id, wl_registry::EVT_GLOBAL);
                        b.put_u32(global.name)
                            .put_string(global.interface)
                            .put_u32(global.version);
                        self.enqueue(b);
                    }
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_display opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Registry => match msg.opcode {
                wl_registry::REQ_BIND => {
                    let name = reader.read_u32().map_err(wire_err)?;
                    let interface = reader.read_non_null_string().map_err(wire_err)?;
                    let version = reader.read_u32().map_err(wire_err)?;
                    let new_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.handle_registry_bind(msg.object_id, name, &interface, version, new_id)?;
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_registry opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Compositor => match msg.opcode {
                wl_compositor::REQ_CREATE_SURFACE => {
                    let id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(id, ObjectKind::Surface, entry.version)?;
                    self.surfaces.insert(id, SurfaceState::default());
                }
                wl_compositor::REQ_CREATE_REGION => {
                    let id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(id, ObjectKind::Region, 1)?;
                    self.regions.insert(id, RegionState::default());
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_compositor opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Subcompositor => match msg.opcode {
                wl_subcompositor::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.remove_object(msg.object_id);
                }
                wl_subcompositor::REQ_GET_SUBSURFACE => {
                    let sub_id = reader.read_new_id().map_err(wire_err)?;
                    let surface_id = reader.read_object().map_err(wire_err)?;
                    let parent_id = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.handle_get_subsurface(msg.object_id, sub_id, surface_id, parent_id)?;
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_subcompositor opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Subsurface => match msg.opcode {
                wl_subsurface::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.destroy_subsurface(msg.object_id);
                }
                wl_subsurface::REQ_SET_POSITION => {
                    let x = reader.read_i32().map_err(wire_err)?;
                    let y = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(sub) = self.subsurfaces.get_mut(&msg.object_id) {
                        sub.pending_x = x;
                        sub.pending_y = y;
                    }
                }
                wl_subsurface::REQ_PLACE_ABOVE => {
                    let sibling = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.place_subsurface(msg.object_id, sibling, true)?;
                }
                wl_subsurface::REQ_PLACE_BELOW => {
                    let sibling = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.place_subsurface(msg.object_id, sibling, false)?;
                }
                wl_subsurface::REQ_SET_SYNC => {
                    reader.finish().map_err(wire_err)?;
                    if let Some(sub) = self.subsurfaces.get_mut(&msg.object_id) {
                        sub.sync = true;
                    }
                }
                wl_subsurface::REQ_SET_DESYNC => {
                    reader.finish().map_err(wire_err)?;
                    if let Some(sub) = self.subsurfaces.get_mut(&msg.object_id) {
                        sub.sync = false;
                    }
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_subsurface opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Surface => match msg.opcode {
                wl_surface::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.destroy_surface(msg.object_id);
                }
                wl_surface::REQ_ATTACH => {
                    let buffer_id = reader.read_object().map_err(wire_err)?;
                    let x = reader.read_i32().map_err(wire_err)?;
                    let y = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if entry.version >= 5 && (x != 0 || y != 0) {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            wl_surface::ERROR_INVALID_OFFSET,
                            "wl_surface.attach non-zero offset disallowed in v5+",
                        ));
                    }
                    let attached = if buffer_id == 0 {
                        None
                    } else {
                        self.expect_object(buffer_id, ObjectKind::Buffer)?;
                        Some(buffer_id)
                    };
                    if let Some(surface) = self.surfaces.get_mut(&msg.object_id) {
                        surface.pending.attached_buffer = Some(attached);
                    }
                }
                wl_surface::REQ_DAMAGE => {
                    let x = reader.read_i32().map_err(wire_err)?;
                    let y = reader.read_i32().map_err(wire_err)?;
                    let width = reader.read_i32().map_err(wire_err)?;
                    let height = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(surface) = self.surfaces.get_mut(&msg.object_id) {
                        push_bounded_rect(
                            &mut surface.pending.damage_surface,
                            RectI32 {
                                x,
                                y,
                                width,
                                height,
                            },
                        );
                    }
                }
                wl_surface::REQ_FRAME => {
                    let cb_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(cb_id, ObjectKind::Callback, 1)?;
                    if let Some(surface) = self.surfaces.get_mut(&msg.object_id) {
                        if surface.pending.frame_callbacks.len() >= MAX_PENDING_FRAME_CALLBACKS {
                            return Err(ProtocolError::no_memory(
                                msg.object_id,
                                "too many pending frame callbacks on surface",
                            ));
                        }
                        surface.pending.frame_callbacks.push(cb_id);
                    }
                }
                wl_surface::REQ_SET_OPAQUE_REGION => {
                    let region_id = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    let rects = self.clone_region(region_id)?;
                    if let Some(surface) = self.surfaces.get_mut(&msg.object_id) {
                        surface.pending.opaque_region = Some(rects);
                    }
                }
                wl_surface::REQ_SET_INPUT_REGION => {
                    let region_id = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    let rects = self.clone_region(region_id)?;
                    if let Some(surface) = self.surfaces.get_mut(&msg.object_id) {
                        surface.pending.input_region = Some(rects);
                    }
                }
                wl_surface::REQ_COMMIT => {
                    reader.finish().map_err(wire_err)?;
                    self.commit_surface(msg.object_id).await?;
                }
                wl_surface::REQ_SET_BUFFER_TRANSFORM => {
                    let transform = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if !(0..=7).contains(&transform) {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            wl_surface::ERROR_INVALID_TRANSFORM,
                            format!("invalid buffer transform {transform}"),
                        ));
                    }
                    if let Some(surface) = self.surfaces.get_mut(&msg.object_id) {
                        surface.pending.buffer_transform = Some(transform);
                    }
                }
                wl_surface::REQ_SET_BUFFER_SCALE => {
                    let scale = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if scale <= 0 {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            wl_surface::ERROR_INVALID_SCALE,
                            format!("non-positive buffer scale {scale}"),
                        ));
                    }
                    if let Some(surface) = self.surfaces.get_mut(&msg.object_id) {
                        surface.pending.buffer_scale = Some(scale);
                    }
                }
                wl_surface::REQ_DAMAGE_BUFFER => {
                    let x = reader.read_i32().map_err(wire_err)?;
                    let y = reader.read_i32().map_err(wire_err)?;
                    let width = reader.read_i32().map_err(wire_err)?;
                    let height = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(surface) = self.surfaces.get_mut(&msg.object_id) {
                        push_bounded_rect(
                            &mut surface.pending.damage_buffer,
                            RectI32 {
                                x,
                                y,
                                width,
                                height,
                            },
                        );
                    }
                }
                wl_surface::REQ_OFFSET => {
                    let _x = reader.read_i32().map_err(wire_err)?;
                    let _y = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_surface opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Region => match msg.opcode {
                wl_region::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.regions.remove(&msg.object_id);
                    self.remove_object(msg.object_id);
                }
                wl_region::REQ_ADD => {
                    let x = reader.read_i32().map_err(wire_err)?;
                    let y = reader.read_i32().map_err(wire_err)?;
                    let width = reader.read_i32().map_err(wire_err)?;
                    let height = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(region) = self.regions.get_mut(&msg.object_id) {
                        push_bounded_rect(
                            &mut region.rects,
                            RectI32 {
                                x,
                                y,
                                width,
                                height,
                            },
                        );
                    }
                }
                wl_region::REQ_SUBTRACT => {
                    let x = reader.read_i32().map_err(wire_err)?;
                    let y = reader.read_i32().map_err(wire_err)?;
                    let width = reader.read_i32().map_err(wire_err)?;
                    let height = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(region) = self.regions.get_mut(&msg.object_id) {
                        let sub = RectI32 {
                            x,
                            y,
                            width,
                            height,
                        };
                        region.rects.retain(|r| *r != sub);
                    }
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_region opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Shm => match msg.opcode {
                wl_shm::REQ_CREATE_POOL => {
                    let pool_id = reader.read_new_id().map_err(wire_err)?;
                    let size = reader.read_i32().map_err(wire_err)?;
                    let fd = match reader.read_fd() {
                        Ok(WireAttachment::SharedBuffer(buf)) => buf,
                        _ => {
                            return Err(ProtocolError::new(
                                msg.object_id,
                                wl_shm::ERROR_INVALID_FD,
                                "wl_shm.create_pool requires a SharedBuffer fd attachment",
                            ));
                        }
                    };
                    reader.finish().map_err(wire_err)?;
                    if size <= 0 {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            wl_shm::ERROR_INVALID_STRIDE,
                            format!("wl_shm.create_pool non-positive size {size}"),
                        ));
                    }
                    let size_usize = size as usize;
                    if (size_usize as u64) > fd.len() {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            wl_shm::ERROR_INVALID_FD,
                            format!(
                                "wl_shm.create_pool size {size_usize} exceeds SharedBuffer len {}",
                                fd.len()
                            ),
                        ));
                    }
                    self.register_client_object(pool_id, ObjectKind::ShmPool, 1)?;
                    self.shm_pools.insert(
                        pool_id,
                        Arc::new(ShmPool {
                            buffer: fd,
                            size: size_usize,
                        }),
                    );
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_shm opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::ShmPool => match msg.opcode {
                wl_shm_pool::REQ_CREATE_BUFFER => {
                    let buf_id = reader.read_new_id().map_err(wire_err)?;
                    let offset = reader.read_i32().map_err(wire_err)?;
                    let width = reader.read_i32().map_err(wire_err)?;
                    let height = reader.read_i32().map_err(wire_err)?;
                    let stride = reader.read_i32().map_err(wire_err)?;
                    let format = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;

                    let pool = self
                        .shm_pools
                        .get(&msg.object_id)
                        .ok_or_else(|| {
                            ProtocolError::invalid_object(msg.object_id, "missing pool")
                        })?
                        .clone();
                    let spec = ShmBufferSpec::validate(
                        msg.object_id,
                        pool.size,
                        offset,
                        width,
                        height,
                        stride,
                        format,
                    )?;
                    self.register_client_object(buf_id, ObjectKind::Buffer, 1)?;
                    self.buffers.insert(
                        buf_id,
                        BufferState {
                            backing: BufferBacking::Shm(ShmBuffer { pool, spec }),
                        },
                    );
                }
                wl_shm_pool::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.shm_pools.remove(&msg.object_id);
                    self.remove_object(msg.object_id);
                }
                wl_shm_pool::REQ_RESIZE => {
                    let new_size = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    let pool = self.shm_pools.get(&msg.object_id).ok_or_else(|| {
                        ProtocolError::invalid_object(msg.object_id, "missing pool")
                    })?;
                    if new_size <= 0 || (new_size as usize) < pool.size {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            wl_shm::ERROR_INVALID_STRIDE,
                            format!(
                                "wl_shm_pool.resize cannot shrink pool from {} to {new_size}",
                                pool.size
                            ),
                        ));
                    }
                    let new_size_usize = new_size as usize;
                    if (new_size_usize as u64) > pool.buffer.len() {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            wl_shm::ERROR_INVALID_FD,
                            format!(
                                "wl_shm_pool.resize {new_size_usize} exceeds SharedBuffer len {}",
                                pool.buffer.len()
                            ),
                        ));
                    }
                    let resized = Arc::new(ShmPool {
                        buffer: pool.buffer.clone(),
                        size: new_size_usize,
                    });
                    self.shm_pools.insert(msg.object_id, resized);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_shm_pool opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Buffer => match msg.opcode {
                wl_buffer::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.buffers.remove(&msg.object_id);
                    self.remove_object(msg.object_id);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_buffer opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::XdgWmBase => match msg.opcode {
                xdg_wm_base::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    if self
                        .xdg_surfaces
                        .values()
                        .any(|s| s.wm_base_id == msg.object_id)
                    {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            xdg_wm_base::ERROR_DEFUNCT_SURFACES,
                            "xdg_wm_base destroyed while xdg_surface children still exist",
                        ));
                    }
                    self.xdg_wm_bases.remove(&msg.object_id);
                    self.remove_object(msg.object_id);
                }
                xdg_wm_base::REQ_CREATE_POSITIONER => {
                    let pos_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(pos_id, ObjectKind::XdgPositioner, entry.version)?;
                    self.xdg_positioners
                        .insert(pos_id, XdgPositionerState::default());
                }
                xdg_wm_base::REQ_GET_XDG_SURFACE => {
                    let xdg_id = reader.read_new_id().map_err(wire_err)?;
                    let surface_id = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.expect_object(surface_id, ObjectKind::Surface)?;
                    let surface = self.surfaces.get(&surface_id).ok_or_else(|| {
                        ProtocolError::invalid_object(surface_id, "missing surface")
                    })?;
                    if surface.role != SurfaceRole::None || surface.xdg_surface_id.is_some() {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            xdg_wm_base::ERROR_ROLE,
                            "wl_surface already has a role",
                        ));
                    }
                    if surface.committed.is_some()
                        || matches!(surface.pending.attached_buffer, Some(Some(_)))
                    {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            xdg_wm_base::ERROR_INVALID_SURFACE_STATE,
                            "wl_surface already has an attached buffer before get_xdg_surface",
                        ));
                    }
                    self.register_client_object(xdg_id, ObjectKind::XdgSurface, entry.version)?;
                    if let Some(surface) = self.surfaces.get_mut(&surface_id) {
                        surface.xdg_surface_id = Some(xdg_id);
                    }
                    self.xdg_surfaces.insert(
                        xdg_id,
                        XdgSurfaceState {
                            wm_base_id: msg.object_id,
                            wl_surface_id: surface_id,
                            toplevel_id: None,
                            popup_id: None,
                            initial_configure_sent: false,
                            pending_configures: VecDeque::new(),
                            last_acked_configure: None,
                            window_geometry: None,
                        },
                    );
                }
                xdg_wm_base::REQ_PONG => {
                    let serial = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(base) = self.xdg_wm_bases.get_mut(&msg.object_id) {
                        base.last_pong_serial = Some(serial);
                    }
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown xdg_wm_base opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::XdgPositioner => match msg.opcode {
                xdg_positioner::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.xdg_positioners.remove(&msg.object_id);
                    self.remove_object(msg.object_id);
                }
                xdg_positioner::REQ_SET_SIZE => {
                    let width = reader.read_i32().map_err(wire_err)?;
                    let height = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if width <= 0 || height <= 0 {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            xdg_positioner::ERROR_INVALID_INPUT,
                            format!("xdg_positioner.set_size non-positive {width}x{height}"),
                        ));
                    }
                    if let Some(pos) = self.xdg_positioners.get_mut(&msg.object_id) {
                        pos.width = width;
                        pos.height = height;
                    }
                }
                xdg_positioner::REQ_SET_ANCHOR_RECT => {
                    let x = reader.read_i32().map_err(wire_err)?;
                    let y = reader.read_i32().map_err(wire_err)?;
                    let width = reader.read_i32().map_err(wire_err)?;
                    let height = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if width < 0 || height < 0 {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            xdg_positioner::ERROR_INVALID_INPUT,
                            "xdg_positioner.set_anchor_rect negative extent",
                        ));
                    }
                    if let Some(pos) = self.xdg_positioners.get_mut(&msg.object_id) {
                        pos.anchor_rect = RectI32 {
                            x,
                            y,
                            width,
                            height,
                        };
                    }
                }
                xdg_positioner::REQ_SET_ANCHOR => {
                    let anchor = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(pos) = self.xdg_positioners.get_mut(&msg.object_id) {
                        pos.anchor = anchor;
                    }
                }
                xdg_positioner::REQ_SET_GRAVITY => {
                    let gravity = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(pos) = self.xdg_positioners.get_mut(&msg.object_id) {
                        pos.gravity = gravity;
                    }
                }
                xdg_positioner::REQ_SET_CONSTRAINT_ADJUSTMENT => {
                    let adj = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(pos) = self.xdg_positioners.get_mut(&msg.object_id) {
                        pos.constraint_adjustment = adj;
                    }
                }
                xdg_positioner::REQ_SET_OFFSET => {
                    let x = reader.read_i32().map_err(wire_err)?;
                    let y = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(pos) = self.xdg_positioners.get_mut(&msg.object_id) {
                        pos.offset_x = x;
                        pos.offset_y = y;
                    }
                }
                xdg_positioner::REQ_SET_REACTIVE => {
                    reader.finish().map_err(wire_err)?;
                    if let Some(pos) = self.xdg_positioners.get_mut(&msg.object_id) {
                        pos.reactive = true;
                    }
                }
                xdg_positioner::REQ_SET_PARENT_SIZE => {
                    let _pw = reader.read_i32().map_err(wire_err)?;
                    let _ph = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                }
                xdg_positioner::REQ_SET_PARENT_CONFIGURE => {
                    let _serial = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown xdg_positioner opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::XdgSurface => match msg.opcode {
                xdg_surface::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    let child_popups: Vec<u32> = self
                        .xdg_popups
                        .iter()
                        .filter(|(_, p)| p.parent_xdg_surface_id == Some(msg.object_id))
                        .map(|(&id, _)| id)
                        .collect();
                    for popup_id in child_popups {
                        let done = MessageBuilder::new(popup_id, xdg_popup::EVT_POPUP_DONE);
                        self.enqueue(done);
                    }
                    if let Some(xdg) = self.xdg_surfaces.remove(&msg.object_id)
                        && let Some(surface) = self.surfaces.get_mut(&xdg.wl_surface_id)
                    {
                        surface.xdg_surface_id = None;
                        surface.role = SurfaceRole::None;
                    }
                    self.remove_object(msg.object_id);
                }
                xdg_surface::REQ_GET_TOPLEVEL => {
                    let top_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    let wl_surface_id = {
                        let xdg = self.xdg_surfaces.get(&msg.object_id).ok_or_else(|| {
                            ProtocolError::invalid_object(msg.object_id, "missing xdg_surface")
                        })?;
                        if xdg.toplevel_id.is_some() || xdg.popup_id.is_some() {
                            return Err(ProtocolError::new(
                                msg.object_id,
                                xdg_surface::ERROR_ALREADY_CONSTRUCTED,
                                "xdg_surface already assigned a role",
                            ));
                        }
                        xdg.wl_surface_id
                    };
                    self.register_client_object(top_id, ObjectKind::XdgToplevel, entry.version)?;
                    if let Some(xdg) = self.xdg_surfaces.get_mut(&msg.object_id) {
                        xdg.toplevel_id = Some(top_id);
                    }
                    if let Some(surface) = self.surfaces.get_mut(&wl_surface_id) {
                        surface.role = SurfaceRole::XdgToplevel {
                            xdg_surface_id: msg.object_id,
                            toplevel_id: top_id,
                        };
                    }
                    self.xdg_toplevels.insert(
                        top_id,
                        XdgToplevelState {
                            xdg_surface_id: msg.object_id,
                            title: String::new(),
                            app_id: String::new(),
                            parent: None,
                            min_size: (0, 0),
                            max_size: (0, 0),
                            maximized: false,
                            fullscreen: false,
                        },
                    );
                }
                xdg_surface::REQ_GET_POPUP => {
                    let popup_id = reader.read_new_id().map_err(wire_err)?;
                    let parent_id = reader.read_object().map_err(wire_err)?;
                    let positioner_id = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    let parent_opt = if parent_id == 0 {
                        None
                    } else {
                        self.expect_object(parent_id, ObjectKind::XdgSurface)?;
                        Some(parent_id)
                    };
                    self.expect_object(positioner_id, ObjectKind::XdgPositioner)?;
                    let pos = self
                        .xdg_positioners
                        .get(&positioner_id)
                        .ok_or_else(|| {
                            ProtocolError::invalid_object(positioner_id, "missing positioner")
                        })?
                        .clone();
                    if !pos.is_complete() {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            xdg_wm_base::ERROR_INVALID_POSITIONER,
                            "incomplete xdg_positioner",
                        ));
                    }
                    let wl_surface_id = {
                        let xdg = self.xdg_surfaces.get(&msg.object_id).ok_or_else(|| {
                            ProtocolError::invalid_object(msg.object_id, "missing xdg_surface")
                        })?;
                        if xdg.toplevel_id.is_some() || xdg.popup_id.is_some() {
                            return Err(ProtocolError::new(
                                msg.object_id,
                                xdg_surface::ERROR_ALREADY_CONSTRUCTED,
                                "xdg_surface already assigned a role",
                            ));
                        }
                        xdg.wl_surface_id
                    };
                    self.register_client_object(popup_id, ObjectKind::XdgPopup, entry.version)?;
                    if let Some(xdg) = self.xdg_surfaces.get_mut(&msg.object_id) {
                        xdg.popup_id = Some(popup_id);
                    }
                    if let Some(surface) = self.surfaces.get_mut(&wl_surface_id) {
                        surface.role = SurfaceRole::XdgPopup {
                            xdg_surface_id: msg.object_id,
                            popup_id,
                        };
                    }
                    self.xdg_popups.insert(
                        popup_id,
                        XdgPopupState {
                            xdg_surface_id: msg.object_id,
                            parent_xdg_surface_id: parent_opt,
                            geometry: pos.resolved_geometry(),
                        },
                    );
                }
                xdg_surface::REQ_SET_WINDOW_GEOMETRY => {
                    let x = reader.read_i32().map_err(wire_err)?;
                    let y = reader.read_i32().map_err(wire_err)?;
                    let width = reader.read_i32().map_err(wire_err)?;
                    let height = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if width <= 0 || height <= 0 {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            xdg_surface::ERROR_INVALID_SIZE,
                            format!("non-positive window geometry {width}x{height}"),
                        ));
                    }
                    if let Some(xdg) = self.xdg_surfaces.get_mut(&msg.object_id) {
                        xdg.window_geometry = Some(RectI32 {
                            x,
                            y,
                            width,
                            height,
                        });
                    }
                }
                xdg_surface::REQ_ACK_CONFIGURE => {
                    let serial = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    let xdg = self.xdg_surfaces.get_mut(&msg.object_id).ok_or_else(|| {
                        ProtocolError::invalid_object(msg.object_id, "missing xdg_surface")
                    })?;
                    let Some(pos) = xdg.pending_configures.iter().position(|&s| s == serial) else {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            xdg_surface::ERROR_INVALID_SERIAL,
                            format!("unknown xdg_surface configure serial {serial}"),
                        ));
                    };
                    xdg.pending_configures.drain(..=pos);
                    xdg.last_acked_configure = Some(serial);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown xdg_surface opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::XdgToplevel => match msg.opcode {
                xdg_toplevel::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    if let Some(top) = self.xdg_toplevels.remove(&msg.object_id)
                        && let Some(xdg) = self.xdg_surfaces.get_mut(&top.xdg_surface_id)
                    {
                        xdg.toplevel_id = None;
                    }
                    self.remove_object(msg.object_id);
                }
                xdg_toplevel::REQ_SET_PARENT => {
                    let parent = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    let parent_opt = if parent == 0 {
                        None
                    } else {
                        self.expect_object(parent, ObjectKind::XdgToplevel)?;
                        Some(parent)
                    };
                    if let Some(top) = self.xdg_toplevels.get_mut(&msg.object_id) {
                        top.parent = parent_opt;
                    }
                }
                xdg_toplevel::REQ_SET_TITLE => {
                    let title = reader.read_non_null_string().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(top) = self.xdg_toplevels.get_mut(&msg.object_id) {
                        top.title = title;
                    }
                }
                xdg_toplevel::REQ_SET_APP_ID => {
                    let app_id = reader.read_non_null_string().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(top) = self.xdg_toplevels.get_mut(&msg.object_id) {
                        top.app_id = app_id;
                    }
                }
                xdg_toplevel::REQ_SHOW_WINDOW_MENU => {
                    let _seat = reader.read_object().map_err(wire_err)?;
                    let _serial = reader.read_u32().map_err(wire_err)?;
                    let _x = reader.read_i32().map_err(wire_err)?;
                    let _y = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                }
                xdg_toplevel::REQ_MOVE => {
                    let _seat = reader.read_object().map_err(wire_err)?;
                    let _serial = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                }
                xdg_toplevel::REQ_RESIZE => {
                    let _seat = reader.read_object().map_err(wire_err)?;
                    let _serial = reader.read_u32().map_err(wire_err)?;
                    let _edges = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                }
                xdg_toplevel::REQ_SET_MAX_SIZE => {
                    let w = reader.read_i32().map_err(wire_err)?;
                    let h = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if w < 0 || h < 0 {
                        return Err(ProtocolError::invalid_method(
                            msg.object_id,
                            "negative xdg_toplevel max size",
                        ));
                    }
                    if let Some(top) = self.xdg_toplevels.get_mut(&msg.object_id) {
                        top.max_size = (w, h);
                    }
                }
                xdg_toplevel::REQ_SET_MIN_SIZE => {
                    let w = reader.read_i32().map_err(wire_err)?;
                    let h = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if w < 0 || h < 0 {
                        return Err(ProtocolError::invalid_method(
                            msg.object_id,
                            "negative xdg_toplevel min size",
                        ));
                    }
                    if let Some(top) = self.xdg_toplevels.get_mut(&msg.object_id) {
                        top.min_size = (w, h);
                    }
                }
                xdg_toplevel::REQ_SET_MAXIMIZED => {
                    reader.finish().map_err(wire_err)?;
                    if let Some(top) = self.xdg_toplevels.get_mut(&msg.object_id) {
                        top.maximized = true;
                        let xdg_id = top.xdg_surface_id;
                        self.send_toplevel_configure(xdg_id, msg.object_id);
                    }
                }
                xdg_toplevel::REQ_UNSET_MAXIMIZED => {
                    reader.finish().map_err(wire_err)?;
                    if let Some(top) = self.xdg_toplevels.get_mut(&msg.object_id) {
                        top.maximized = false;
                        let xdg_id = top.xdg_surface_id;
                        self.send_toplevel_configure(xdg_id, msg.object_id);
                    }
                }
                xdg_toplevel::REQ_SET_FULLSCREEN => {
                    let _output = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(top) = self.xdg_toplevels.get_mut(&msg.object_id) {
                        top.fullscreen = true;
                        let xdg_id = top.xdg_surface_id;
                        self.send_toplevel_configure(xdg_id, msg.object_id);
                    }
                }
                xdg_toplevel::REQ_UNSET_FULLSCREEN => {
                    reader.finish().map_err(wire_err)?;
                    if let Some(top) = self.xdg_toplevels.get_mut(&msg.object_id) {
                        top.fullscreen = false;
                        let xdg_id = top.xdg_surface_id;
                        self.send_toplevel_configure(xdg_id, msg.object_id);
                    }
                }
                xdg_toplevel::REQ_SET_MINIMIZED => {
                    reader.finish().map_err(wire_err)?;
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown xdg_toplevel opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::XdgPopup => match msg.opcode {
                xdg_popup::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    if let Some(popup) = self.xdg_popups.remove(&msg.object_id)
                        && let Some(xdg) = self.xdg_surfaces.get_mut(&popup.xdg_surface_id)
                    {
                        xdg.popup_id = None;
                    }
                    self.remove_object(msg.object_id);
                }
                xdg_popup::REQ_GRAB => {
                    let _seat = reader.read_object().map_err(wire_err)?;
                    let _serial = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                }
                xdg_popup::REQ_REPOSITION => {
                    let positioner_id = reader.read_object().map_err(wire_err)?;
                    let token = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.expect_object(positioner_id, ObjectKind::XdgPositioner)?;
                    let geom = self
                        .xdg_positioners
                        .get(&positioner_id)
                        .ok_or_else(|| {
                            ProtocolError::invalid_object(positioner_id, "missing positioner")
                        })?
                        .resolved_geometry();
                    if let Some(popup) = self.xdg_popups.get_mut(&msg.object_id) {
                        popup.geometry = geom;
                        let xdg_id = popup.xdg_surface_id;
                        if entry.version >= 3 {
                            let mut rep =
                                MessageBuilder::new(msg.object_id, xdg_popup::EVT_REPOSITIONED);
                            rep.put_u32(token);
                            self.enqueue(rep);
                        }
                        self.send_popup_configure(xdg_id, msg.object_id);
                    }
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown xdg_popup opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Seat => match msg.opcode {
                wl_seat::REQ_GET_POINTER => {
                    let ptr_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(ptr_id, ObjectKind::Pointer, entry.version)?;
                    self.pointers.push(ptr_id);
                }
                wl_seat::REQ_GET_KEYBOARD => {
                    let kb_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(kb_id, ObjectKind::Keyboard, entry.version)?;
                    self.keyboards.push(kb_id);
                    self.send_initial_keyboard_state(kb_id, entry.version)?;
                }
                wl_seat::REQ_GET_TOUCH => {
                    let touch_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(touch_id, ObjectKind::Touch, entry.version)?;
                }
                wl_seat::REQ_RELEASE => {
                    reader.finish().map_err(wire_err)?;
                    self.remove_object(msg.object_id);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_seat opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Keyboard => match msg.opcode {
                wl_keyboard::REQ_RELEASE => {
                    reader.finish().map_err(wire_err)?;
                    self.keyboards.retain(|&id| id != msg.object_id);
                    self.remove_object(msg.object_id);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_keyboard opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Pointer => match msg.opcode {
                wl_pointer::REQ_SET_CURSOR => {
                    let _serial = reader.read_u32().map_err(wire_err)?;
                    let surface_id = reader.read_object().map_err(wire_err)?;
                    let _hotspot_x = reader.read_i32().map_err(wire_err)?;
                    let _hotspot_y = reader.read_i32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if surface_id != 0 {
                        self.expect_object(surface_id, ObjectKind::Surface)?;
                        if let Some(surface) = self.surfaces.get_mut(&surface_id)
                            && surface.role == SurfaceRole::None
                        {
                            surface.role = SurfaceRole::Cursor;
                        }
                    }
                }
                wl_pointer::REQ_RELEASE => {
                    reader.finish().map_err(wire_err)?;
                    self.pointers.retain(|&id| id != msg.object_id);
                    self.remove_object(msg.object_id);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_pointer opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Touch => match msg.opcode {
                wl_touch::REQ_RELEASE => {
                    reader.finish().map_err(wire_err)?;
                    self.remove_object(msg.object_id);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_touch opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::Output => match msg.opcode {
                wl_output::REQ_RELEASE => {
                    reader.finish().map_err(wire_err)?;
                    self.outputs.retain(|&id| id != msg.object_id);
                    self.remove_object(msg.object_id);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_output opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::DataDeviceManager => match msg.opcode {
                wl_data_device_manager::REQ_CREATE_DATA_SOURCE => {
                    let src_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(src_id, ObjectKind::DataSource, entry.version)?;
                    self.data_sources.insert(src_id, DataSourceState::default());
                }
                wl_data_device_manager::REQ_GET_DATA_DEVICE => {
                    let dev_id = reader.read_new_id().map_err(wire_err)?;
                    let seat_id = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.expect_object(seat_id, ObjectKind::Seat)?;
                    self.register_client_object(dev_id, ObjectKind::DataDevice, entry.version)?;
                    self.data_devices.push(dev_id);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_data_device_manager opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::DataSource => match msg.opcode {
                wl_data_source::REQ_OFFER => {
                    let mime = reader.read_non_null_string().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(src) = self.data_sources.get_mut(&msg.object_id)
                        && src.mime_types.len() < MAX_MIME_TYPES
                        && !src.mime_types.contains(&mime)
                    {
                        src.mime_types.push(mime);
                    }
                }
                wl_data_source::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    if self.active_selection_source == Some(msg.object_id) {
                        self.active_selection_source = None;
                    }
                    self.data_sources.remove(&msg.object_id);
                    self.remove_object(msg.object_id);
                }
                wl_data_source::REQ_SET_ACTIONS => {
                    let actions = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    if let Some(src) = self.data_sources.get_mut(&msg.object_id) {
                        src.dnd_actions = actions;
                    }
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_data_source opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::DataDevice => match msg.opcode {
                wl_data_device::REQ_START_DRAG => {
                    let _source = reader.read_object().map_err(wire_err)?;
                    let _origin = reader.read_object().map_err(wire_err)?;
                    let _icon = reader.read_object().map_err(wire_err)?;
                    let _serial = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                }
                wl_data_device::REQ_SET_SELECTION => {
                    let source_id = reader.read_object().map_err(wire_err)?;
                    let _serial = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.handle_set_selection(source_id)?;
                }
                wl_data_device::REQ_RELEASE => {
                    reader.finish().map_err(wire_err)?;
                    self.data_devices.retain(|&id| id != msg.object_id);
                    self.remove_object(msg.object_id);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_data_device opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::DataOffer => match msg.opcode {
                wl_data_offer::REQ_ACCEPT => {
                    let _serial = reader.read_u32().map_err(wire_err)?;
                    let _mime = reader.read_string().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                }
                wl_data_offer::REQ_RECEIVE => {
                    let mime = reader.read_non_null_string().map_err(wire_err)?;
                    let fd = match reader.read_fd().map_err(wire_err)? {
                        WireAttachment::SharedBuffer(buf) => buf,
                        _ => {
                            return Err(ProtocolError::invalid_method(
                                msg.object_id,
                                "wl_data_offer.receive requires a SharedBuffer fd attachment",
                            ));
                        }
                    };
                    reader.finish().map_err(wire_err)?;
                    if let Some(offer) = self.data_offers.get(&msg.object_id)
                        && offer.mime_types.iter().any(|m| m == &mime)
                        && let Some(source_id) = offer.source_id
                        && self.data_sources.contains_key(&source_id)
                    {
                        let mut b = MessageBuilder::new(source_id, wl_data_source::EVT_SEND);
                        b.put_string(&mime).put_fd(fd);
                        self.enqueue(b);
                    }
                }
                wl_data_offer::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.data_offers.remove(&msg.object_id);
                    self.remove_object(msg.object_id);
                }
                wl_data_offer::REQ_FINISH => {
                    reader.finish().map_err(wire_err)?;
                }
                wl_data_offer::REQ_SET_ACTIONS => {
                    let _dnd = reader.read_u32().map_err(wire_err)?;
                    let _pref = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown wl_data_offer opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::LinuxDmabuf => match msg.opcode {
                zwp_linux_dmabuf_v1::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.remove_object(msg.object_id);
                }
                zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS => {
                    let params_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(
                        params_id,
                        ObjectKind::LinuxBufferParams,
                        entry.version,
                    )?;
                    self.dmabuf_params
                        .insert(params_id, DmaBufParamsState::default());
                }
                zwp_linux_dmabuf_v1::REQ_GET_DEFAULT_FEEDBACK => {
                    if entry.version < 4 {
                        return Err(ProtocolError::invalid_method(
                            msg.object_id,
                            "zwp_linux_dmabuf_v1.get_default_feedback requires v4",
                        ));
                    }
                    let feedback_id = reader.read_new_id().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(
                        feedback_id,
                        ObjectKind::LinuxDmabufFeedback,
                        entry.version,
                    )?;
                    self.send_dmabuf_feedback(feedback_id, 0)?;
                }
                zwp_linux_dmabuf_v1::REQ_GET_SURFACE_FEEDBACK => {
                    if entry.version < 4 {
                        return Err(ProtocolError::invalid_method(
                            msg.object_id,
                            "zwp_linux_dmabuf_v1.get_surface_feedback requires v4",
                        ));
                    }
                    let feedback_id = reader.read_new_id().map_err(wire_err)?;
                    let surface_id = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.expect_object(surface_id, ObjectKind::Surface)?;
                    self.register_client_object(
                        feedback_id,
                        ObjectKind::LinuxDmabufFeedback,
                        entry.version,
                    )?;
                    self.send_dmabuf_feedback(
                        feedback_id,
                        zwp_linux_dmabuf_feedback_v1::TRANCHE_FLAGS_SCANOUT,
                    )?;
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown zwp_linux_dmabuf_v1 opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::LinuxDmabufFeedback => match msg.opcode {
                zwp_linux_dmabuf_feedback_v1::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.remove_object(msg.object_id);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown zwp_linux_dmabuf_feedback_v1 opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::LinuxBufferParams => match msg.opcode {
                zwp_linux_buffer_params_v1::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.dmabuf_params.remove(&msg.object_id);
                    self.remove_object(msg.object_id);
                }
                zwp_linux_buffer_params_v1::REQ_ADD => {
                    let plane_idx = reader.read_u32().map_err(wire_err)?;
                    let offset = reader.read_u32().map_err(wire_err)?;
                    let stride = reader.read_u32().map_err(wire_err)?;
                    let modifier_hi = reader.read_u32().map_err(wire_err)?;
                    let modifier_lo = reader.read_u32().map_err(wire_err)?;
                    let fd = match reader.read_fd().map_err(wire_err)? {
                        WireAttachment::GpuBuffer(buf) => buf,
                        _ => {
                            return Err(ProtocolError::invalid_method(
                                msg.object_id,
                                "zwp_linux_buffer_params_v1.add requires a GpuBuffer dma-buf fd",
                            ));
                        }
                    };
                    reader.finish().map_err(wire_err)?;

                    let params = self.dmabuf_params.get_mut(&msg.object_id).ok_or_else(|| {
                        ProtocolError::invalid_object(msg.object_id, "missing buffer params")
                    })?;
                    if params.used {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            zwp_linux_buffer_params_v1::ERROR_ALREADY_USED,
                            "zwp_linux_buffer_params_v1 has already been used",
                        ));
                    }
                    if plane_idx >= MAX_DMABUF_PLANES {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            zwp_linux_buffer_params_v1::ERROR_PLANE_IDX,
                            format!("dmabuf plane_idx {plane_idx} out of bounds"),
                        ));
                    }
                    if params.planes.contains_key(&plane_idx) {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            zwp_linux_buffer_params_v1::ERROR_PLANE_SET,
                            format!("dmabuf plane_idx {plane_idx} already set"),
                        ));
                    }
                    let modifier = (u64::from(modifier_hi) << 32) | u64::from(modifier_lo);
                    params.planes.insert(
                        plane_idx,
                        DmaBufPlane {
                            buffer: fd,
                            offset,
                            stride,
                            modifier,
                        },
                    );
                }
                zwp_linux_buffer_params_v1::REQ_CREATE => {
                    let width = reader.read_i32().map_err(wire_err)?;
                    let height = reader.read_i32().map_err(wire_err)?;
                    let format = reader.read_u32().map_err(wire_err)?;
                    let flags = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;

                    let planes = {
                        let params =
                            self.dmabuf_params.get_mut(&msg.object_id).ok_or_else(|| {
                                ProtocolError::invalid_object(
                                    msg.object_id,
                                    "missing buffer params",
                                )
                            })?;
                        if params.used {
                            return Err(ProtocolError::new(
                                msg.object_id,
                                zwp_linux_buffer_params_v1::ERROR_ALREADY_USED,
                                "zwp_linux_buffer_params_v1 has already been used",
                            ));
                        }
                        params.used = true;
                        core::mem::take(&mut params.planes)
                    };

                    match import_dmabuf_buffer(msg.object_id, planes, width, height, format, flags)
                    {
                        Ok(dmabuf) => {
                            let buf_id = self.alloc_server_id(ObjectKind::Buffer, 1)?;
                            self.buffers.insert(
                                buf_id,
                                BufferState {
                                    backing: BufferBacking::DmaBuf(dmabuf),
                                },
                            );
                            let mut created = MessageBuilder::new(
                                msg.object_id,
                                zwp_linux_buffer_params_v1::EVT_CREATED,
                            );
                            created.put_u32(buf_id);
                            self.enqueue(created);
                        }
                        Err(DmaBufImportFailure::ImportRejected(_)) => {
                            let failed = MessageBuilder::new(
                                msg.object_id,
                                zwp_linux_buffer_params_v1::EVT_FAILED,
                            );
                            self.enqueue(failed);
                        }
                        Err(DmaBufImportFailure::Protocol(err)) => return Err(err),
                    }
                }
                zwp_linux_buffer_params_v1::REQ_CREATE_IMMED => {
                    if entry.version < 2 {
                        return Err(ProtocolError::invalid_method(
                            msg.object_id,
                            "zwp_linux_buffer_params_v1.create_immed requires v2+",
                        ));
                    }
                    let buf_id = reader.read_new_id().map_err(wire_err)?;
                    let width = reader.read_i32().map_err(wire_err)?;
                    let height = reader.read_i32().map_err(wire_err)?;
                    let format = reader.read_u32().map_err(wire_err)?;
                    let flags = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;

                    let planes = {
                        let params =
                            self.dmabuf_params.get_mut(&msg.object_id).ok_or_else(|| {
                                ProtocolError::invalid_object(
                                    msg.object_id,
                                    "missing buffer params",
                                )
                            })?;
                        if params.used {
                            return Err(ProtocolError::new(
                                msg.object_id,
                                zwp_linux_buffer_params_v1::ERROR_ALREADY_USED,
                                "zwp_linux_buffer_params_v1 has already been used",
                            ));
                        }
                        params.used = true;
                        core::mem::take(&mut params.planes)
                    };

                    match import_dmabuf_buffer(msg.object_id, planes, width, height, format, flags)
                    {
                        Ok(dmabuf) => {
                            self.register_client_object(buf_id, ObjectKind::Buffer, 1)?;
                            self.buffers.insert(
                                buf_id,
                                BufferState {
                                    backing: BufferBacking::DmaBuf(dmabuf),
                                },
                            );
                        }
                        Err(DmaBufImportFailure::ImportRejected(reason)) => {
                            return Err(ProtocolError::new(
                                msg.object_id,
                                zwp_linux_buffer_params_v1::ERROR_INVALID_WL_BUFFER,
                                reason,
                            ));
                        }
                        Err(DmaBufImportFailure::Protocol(err)) => return Err(err),
                    }
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!("unknown zwp_linux_buffer_params_v1 opcode {}", msg.opcode),
                    ));
                }
            },

            ObjectKind::SyncobjManager => match msg.opcode {
                wp_linux_drm_syncobj_manager_v1::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.remove_object(msg.object_id);
                }
                wp_linux_drm_syncobj_manager_v1::REQ_GET_SURFACE => {
                    let sync_surf_id = reader.read_new_id().map_err(wire_err)?;
                    let surface_id = reader.read_object().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.expect_object(surface_id, ObjectKind::Surface)?;
                    let already_exists = self
                        .surfaces
                        .get(&surface_id)
                        .ok_or_else(|| {
                            ProtocolError::invalid_object(surface_id, "missing surface")
                        })?
                        .syncobj_surface_id
                        .is_some();
                    if already_exists {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            wp_linux_drm_syncobj_manager_v1::ERROR_SURFACE_EXISTS,
                            "wl_surface already has a wp_linux_drm_syncobj_surface_v1",
                        ));
                    }
                    self.register_client_object(
                        sync_surf_id,
                        ObjectKind::SyncobjSurface,
                        entry.version,
                    )?;
                    if let Some(surface) = self.surfaces.get_mut(&surface_id) {
                        surface.syncobj_surface_id = Some(sync_surf_id);
                    }
                    self.syncobj_surfaces.insert(
                        sync_surf_id,
                        SyncobjSurfaceState {
                            surface_id: Some(surface_id),
                            pending_acquire: None,
                            pending_release: None,
                        },
                    );
                }
                wp_linux_drm_syncobj_manager_v1::REQ_IMPORT_TIMELINE => {
                    let timeline_id = reader.read_new_id().map_err(wire_err)?;
                    let backing = match reader.read_fd() {
                        Ok(WireAttachment::SignalSource(src)) => {
                            SyncTimelineBacking::SignalSource(src)
                        }
                        Ok(WireAttachment::Timeline(tl)) => SyncTimelineBacking::ReadOnly(tl),
                        _ => {
                            return Err(ProtocolError::new(
                                msg.object_id,
                                wp_linux_drm_syncobj_manager_v1::ERROR_INVALID_TIMELINE,
                                "import_timeline requires a Timeline or SignalSource fd",
                            ));
                        }
                    };
                    reader.finish().map_err(wire_err)?;
                    self.register_client_object(
                        timeline_id,
                        ObjectKind::SyncobjTimeline,
                        entry.version,
                    )?;
                    let uid = self.next_timeline_uid();
                    self.syncobj_timelines
                        .insert(timeline_id, SyncTimelineState { uid, backing });
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!(
                            "unknown wp_linux_drm_syncobj_manager_v1 opcode {}",
                            msg.opcode
                        ),
                    ));
                }
            },

            ObjectKind::SyncobjTimeline => match msg.opcode {
                wp_linux_drm_syncobj_timeline_v1::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    self.syncobj_timelines.remove(&msg.object_id);
                    self.remove_object(msg.object_id);
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!(
                            "unknown wp_linux_drm_syncobj_timeline_v1 opcode {}",
                            msg.opcode
                        ),
                    ));
                }
            },

            ObjectKind::SyncobjSurface => match msg.opcode {
                wp_linux_drm_syncobj_surface_v1::REQ_DESTROY => {
                    reader.finish().map_err(wire_err)?;
                    if let Some(sync_surf) = self.syncobj_surfaces.remove(&msg.object_id)
                        && let Some(wl_surf_id) = sync_surf.surface_id
                        && let Some(surface) = self.surfaces.get_mut(&wl_surf_id)
                        && surface.syncobj_surface_id == Some(msg.object_id)
                    {
                        surface.syncobj_surface_id = None;
                    }
                    self.remove_object(msg.object_id);
                }
                wp_linux_drm_syncobj_surface_v1::REQ_SET_ACQUIRE_POINT => {
                    let timeline_id = reader.read_object().map_err(wire_err)?;
                    let point_hi = reader.read_u32().map_err(wire_err)?;
                    let point_lo = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.expect_object(timeline_id, ObjectKind::SyncobjTimeline)?;
                    let timeline = self
                        .syncobj_timelines
                        .get(&timeline_id)
                        .ok_or_else(|| {
                            ProtocolError::invalid_object(timeline_id, "missing syncobj timeline")
                        })?
                        .clone();
                    let sync_surf =
                        self.syncobj_surfaces
                            .get_mut(&msg.object_id)
                            .ok_or_else(|| {
                                ProtocolError::invalid_object(
                                    msg.object_id,
                                    "missing syncobj surface",
                                )
                            })?;
                    if sync_surf.surface_id.is_none() {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            wp_linux_drm_syncobj_surface_v1::ERROR_NO_SURFACE,
                            "associated wl_surface has been destroyed",
                        ));
                    }
                    let point = (u64::from(point_hi) << 32) | u64::from(point_lo);
                    sync_surf.pending_acquire = Some(PendingSyncPoint { timeline, point });
                }
                wp_linux_drm_syncobj_surface_v1::REQ_SET_RELEASE_POINT => {
                    let timeline_id = reader.read_object().map_err(wire_err)?;
                    let point_hi = reader.read_u32().map_err(wire_err)?;
                    let point_lo = reader.read_u32().map_err(wire_err)?;
                    reader.finish().map_err(wire_err)?;
                    self.expect_object(timeline_id, ObjectKind::SyncobjTimeline)?;
                    let timeline = self
                        .syncobj_timelines
                        .get(&timeline_id)
                        .ok_or_else(|| {
                            ProtocolError::invalid_object(timeline_id, "missing syncobj timeline")
                        })?
                        .clone();
                    let sync_surf =
                        self.syncobj_surfaces
                            .get_mut(&msg.object_id)
                            .ok_or_else(|| {
                                ProtocolError::invalid_object(
                                    msg.object_id,
                                    "missing syncobj surface",
                                )
                            })?;
                    if sync_surf.surface_id.is_none() {
                        return Err(ProtocolError::new(
                            msg.object_id,
                            wp_linux_drm_syncobj_surface_v1::ERROR_NO_SURFACE,
                            "associated wl_surface has been destroyed",
                        ));
                    }
                    let point = (u64::from(point_hi) << 32) | u64::from(point_lo);
                    sync_surf.pending_release = Some(PendingSyncPoint { timeline, point });
                }
                _ => {
                    return Err(ProtocolError::invalid_method(
                        msg.object_id,
                        format!(
                            "unknown wp_linux_drm_syncobj_surface_v1 opcode {}",
                            msg.opcode
                        ),
                    ));
                }
            },

            ObjectKind::Callback => {
                return Err(ProtocolError::invalid_method(
                    msg.object_id,
                    "wl_callback accepts no requests",
                ));
            }
        }

        Ok(())
    }

    fn handle_registry_bind(
        &mut self,
        registry_id: u32,
        name: u32,
        interface: &str,
        version: u32,
        new_id: u32,
    ) -> Result<(), ProtocolError> {
        let Some(spec) = ADVERTISED_GLOBALS.iter().find(|g| g.name == name) else {
            return Err(ProtocolError::invalid_object(
                registry_id,
                format!("unknown global name {name}"),
            ));
        };
        if spec.interface != interface {
            return Err(ProtocolError::invalid_method(
                registry_id,
                format!(
                    "global {name} is {}, client requested {interface}",
                    spec.interface
                ),
            ));
        }
        if version == 0 || version > spec.version {
            return Err(ProtocolError::invalid_method(
                registry_id,
                format!(
                    "global {} version {version} out of range 1..={}",
                    spec.interface, spec.version
                ),
            ));
        }

        let kind = match name {
            GLOBAL_WL_COMPOSITOR => ObjectKind::Compositor,
            GLOBAL_WL_SUBCOMPOSITOR => ObjectKind::Subcompositor,
            GLOBAL_WL_SHM => ObjectKind::Shm,
            GLOBAL_XDG_WM_BASE => ObjectKind::XdgWmBase,
            GLOBAL_WL_SEAT => ObjectKind::Seat,
            GLOBAL_WL_OUTPUT => ObjectKind::Output,
            GLOBAL_WL_DATA_DEVICE_MANAGER => ObjectKind::DataDeviceManager,
            GLOBAL_ZWP_LINUX_DMABUF_V1 => ObjectKind::LinuxDmabuf,
            GLOBAL_WP_LINUX_DRM_SYNCOBJ_MANAGER_V1 => ObjectKind::SyncobjManager,
            _ => {
                return Err(ProtocolError::invalid_object(
                    registry_id,
                    "unhandled global",
                ));
            }
        };

        self.register_client_object(new_id, kind, version)?;

        match kind {
            ObjectKind::Shm => {
                for format in [wl_shm::FORMAT_ARGB8888, wl_shm::FORMAT_XRGB8888] {
                    let mut b = MessageBuilder::new(new_id, wl_shm::EVT_FORMAT);
                    b.put_u32(format);
                    self.enqueue(b);
                }
            }
            ObjectKind::XdgWmBase => {
                self.xdg_wm_bases.insert(new_id, XdgWmBaseState::default());
            }
            ObjectKind::Seat => {
                let mut caps = MessageBuilder::new(new_id, wl_seat::EVT_CAPABILITIES);
                caps.put_u32(wl_seat::CAPABILITY_POINTER | wl_seat::CAPABILITY_KEYBOARD);
                self.enqueue(caps);
                if version >= 2 {
                    let mut name_evt = MessageBuilder::new(new_id, wl_seat::EVT_NAME);
                    name_evt.put_string("seat0");
                    self.enqueue(name_evt);
                }
            }
            ObjectKind::Output => {
                self.outputs.push(new_id);
                let mode = self.backend.output_mode();
                let mut geom = MessageBuilder::new(new_id, wl_output::EVT_GEOMETRY);
                geom.put_i32(0)
                    .put_i32(0)
                    .put_i32(340)
                    .put_i32(210)
                    .put_i32(wl_output::SUBPIXEL_UNKNOWN)
                    .put_string("Helios")
                    .put_string("Virtual Display")
                    .put_i32(wl_output::TRANSFORM_NORMAL);
                self.enqueue(geom);

                let mut mode_evt = MessageBuilder::new(new_id, wl_output::EVT_MODE);
                mode_evt
                    .put_u32(wl_output::MODE_CURRENT | wl_output::MODE_PREFERRED)
                    .put_i32(mode.width as i32)
                    .put_i32(mode.height as i32)
                    .put_i32(mode.refresh_mhz);
                self.enqueue(mode_evt);

                if version >= 2 {
                    let mut scale = MessageBuilder::new(new_id, wl_output::EVT_SCALE);
                    scale.put_i32(mode.scale.max(1));
                    self.enqueue(scale);
                }
                if version >= 4 {
                    let mut name_evt = MessageBuilder::new(new_id, wl_output::EVT_NAME);
                    name_evt.put_string("HELIOS-1");
                    self.enqueue(name_evt);

                    let mut desc_evt = MessageBuilder::new(new_id, wl_output::EVT_DESCRIPTION);
                    desc_evt.put_string("Helios Virtual Display");
                    self.enqueue(desc_evt);
                }
                if version >= 2 {
                    let done = MessageBuilder::new(new_id, wl_output::EVT_DONE);
                    self.enqueue(done);
                }
            }
            ObjectKind::LinuxDmabuf => {
                // Per zwp_linux_dmabuf_v1 spec: v1-v3 send format (and modifier in v3)
                // on bind; v4 deprecates both in favor of dmabuf_feedback objects.
                if version <= 3 {
                    let mod_hi = (drm_fourcc::DRM_FORMAT_MOD_LINEAR >> 32) as u32;
                    let mod_lo = drm_fourcc::DRM_FORMAT_MOD_LINEAR as u32;
                    for &fmt in SUPPORTED_DMABUF_FORMATS {
                        let mut f_evt =
                            MessageBuilder::new(new_id, zwp_linux_dmabuf_v1::EVT_FORMAT);
                        f_evt.put_u32(fmt.fourcc());
                        self.enqueue(f_evt);
                        if version >= 3 {
                            let mut m_evt =
                                MessageBuilder::new(new_id, zwp_linux_dmabuf_v1::EVT_MODIFIER);
                            m_evt.put_u32(fmt.fourcc()).put_u32(mod_hi).put_u32(mod_lo);
                            self.enqueue(m_evt);
                        }
                    }
                }
            }
            _ => {}
        }

        Ok(())
    }

    fn send_dmabuf_feedback(
        &mut self,
        feedback_id: u32,
        tranche_flags: u32,
    ) -> Result<(), ProtocolError> {
        let (table_bytes, indices_bytes) = encode_format_table();
        let buffer = self
            .backend
            .create_shared_buffer(table_bytes.len() as u64)
            .map_err(|err| ProtocolError::no_memory(feedback_id, err.to_string()))?;
        buffer
            .write_at(0, &table_bytes)
            .map_err(|err| ProtocolError::implementation(feedback_id, err.to_string()))?;
        buffer
            .seal_write()
            .map_err(|err| ProtocolError::implementation(feedback_id, err.to_string()))?;
        let ro_buffer = buffer.attenuate_read_only();

        let dev_bytes = self.backend.drm_render_device().to_le_bytes();

        let mut ft =
            MessageBuilder::new(feedback_id, zwp_linux_dmabuf_feedback_v1::EVT_FORMAT_TABLE);
        ft.put_fd(ro_buffer).put_u32(table_bytes.len() as u32);
        self.enqueue(ft);

        let mut main_dev =
            MessageBuilder::new(feedback_id, zwp_linux_dmabuf_feedback_v1::EVT_MAIN_DEVICE);
        main_dev.put_array(&dev_bytes);
        self.enqueue(main_dev);

        let mut target_dev = MessageBuilder::new(
            feedback_id,
            zwp_linux_dmabuf_feedback_v1::EVT_TRANCHE_TARGET_DEVICE,
        );
        target_dev.put_array(&dev_bytes);
        self.enqueue(target_dev);

        let mut formats = MessageBuilder::new(
            feedback_id,
            zwp_linux_dmabuf_feedback_v1::EVT_TRANCHE_FORMATS,
        );
        formats.put_array(&indices_bytes);
        self.enqueue(formats);

        let mut flags =
            MessageBuilder::new(feedback_id, zwp_linux_dmabuf_feedback_v1::EVT_TRANCHE_FLAGS);
        flags.put_u32(tranche_flags);
        self.enqueue(flags);

        let tranche_done =
            MessageBuilder::new(feedback_id, zwp_linux_dmabuf_feedback_v1::EVT_TRANCHE_DONE);
        self.enqueue(tranche_done);

        let done = MessageBuilder::new(feedback_id, zwp_linux_dmabuf_feedback_v1::EVT_DONE);
        self.enqueue(done);
        Ok(())
    }

    fn send_initial_keyboard_state(
        &mut self,
        keyboard_id: u32,
        version: u32,
    ) -> Result<(), ProtocolError> {
        let keymap = xkb_keymap_bytes();
        let buffer = self
            .backend
            .create_shared_buffer(keymap.len() as u64)
            .map_err(|err| ProtocolError::no_memory(keyboard_id, err.to_string()))?;
        buffer
            .write_at(0, &keymap)
            .map_err(|err| ProtocolError::implementation(keyboard_id, err.to_string()))?;
        buffer
            .seal_write()
            .map_err(|err| ProtocolError::implementation(keyboard_id, err.to_string()))?;
        let ro_buffer = buffer.attenuate_read_only();

        let mut km = MessageBuilder::new(keyboard_id, wl_keyboard::EVT_KEYMAP);
        km.put_u32(wl_keyboard::KEYMAP_FORMAT_XKB_V1)
            .put_fd(ro_buffer)
            .put_u32(keymap.len() as u32);
        self.enqueue(km);

        if version >= 4 {
            let mut rep = MessageBuilder::new(keyboard_id, wl_keyboard::EVT_REPEAT_INFO);
            rep.put_i32(25).put_i32(600);
            self.enqueue(rep);
        }
        Ok(())
    }

    fn clone_region(&self, region_id: u32) -> Result<Option<Vec<RectI32>>, ProtocolError> {
        if region_id == 0 {
            return Ok(None);
        }
        self.expect_object(region_id, ObjectKind::Region)?;
        let rects = self
            .regions
            .get(&region_id)
            .map(|r| r.rects.clone())
            .unwrap_or_default();
        Ok(Some(rects))
    }

    fn handle_get_subsurface(
        &mut self,
        subcompositor_id: u32,
        sub_id: u32,
        surface_id: u32,
        parent_id: u32,
    ) -> Result<(), ProtocolError> {
        self.expect_object(surface_id, ObjectKind::Surface)?;
        self.expect_object(parent_id, ObjectKind::Surface)?;
        if surface_id == parent_id {
            return Err(ProtocolError::new(
                subcompositor_id,
                wl_subcompositor::ERROR_BAD_SURFACE,
                "surface cannot be its own subsurface parent",
            ));
        }
        // Prevent cycles by walking parent chain from `parent_id`.
        let mut cursor = parent_id;
        let mut depth = 0;
        while let Some(s) = self.surfaces.get(&cursor) {
            if depth > MAX_OBJECTS_PER_CLIENT {
                break;
            }
            depth += 1;
            match s.role {
                SurfaceRole::Subsurface {
                    parent_surface_id, ..
                } => {
                    if parent_surface_id == surface_id {
                        return Err(ProtocolError::new(
                            subcompositor_id,
                            wl_subcompositor::ERROR_BAD_SURFACE,
                            "subsurface hierarchy cycle detected",
                        ));
                    }
                    cursor = parent_surface_id;
                }
                _ => break,
            }
        }
        let surface = self
            .surfaces
            .get(&surface_id)
            .ok_or_else(|| ProtocolError::invalid_object(surface_id, "missing surface"))?;
        if surface.role != SurfaceRole::None {
            return Err(ProtocolError::new(
                subcompositor_id,
                wl_subcompositor::ERROR_BAD_SURFACE,
                "surface already has a role",
            ));
        }
        self.register_client_object(sub_id, ObjectKind::Subsurface, 1)?;
        if let Some(surface) = self.surfaces.get_mut(&surface_id) {
            surface.role = SurfaceRole::Subsurface {
                subsurface_id: sub_id,
                parent_surface_id: parent_id,
            };
        }
        if let Some(parent) = self.surfaces.get_mut(&parent_id) {
            parent.subsurfaces.push(sub_id);
        }
        self.subsurfaces.insert(
            sub_id,
            SubsurfaceState {
                surface_id,
                parent_surface_id: parent_id,
                x: 0,
                y: 0,
                pending_x: 0,
                pending_y: 0,
                sync: true,
            },
        );
        Ok(())
    }

    fn place_subsurface(
        &mut self,
        sub_id: u32,
        sibling_surface_id: u32,
        above: bool,
    ) -> Result<(), ProtocolError> {
        self.expect_object(sibling_surface_id, ObjectKind::Surface)?;
        let parent_id = self
            .subsurfaces
            .get(&sub_id)
            .ok_or_else(|| ProtocolError::invalid_object(sub_id, "missing subsurface"))?
            .parent_surface_id;
        let sibling_sub_id = if sibling_surface_id == parent_id {
            None
        } else {
            let found = self
                .subsurfaces
                .iter()
                .find(|(_, s)| {
                    s.parent_surface_id == parent_id && s.surface_id == sibling_surface_id
                })
                .map(|(&id, _)| id);
            if found.is_none() {
                return Err(ProtocolError::new(
                    sub_id,
                    wl_subsurface::ERROR_BAD_SURFACE,
                    "sibling is not a child of the same parent",
                ));
            }
            found
        };
        if let Some(parent) = self.surfaces.get_mut(&parent_id) {
            parent.subsurfaces.retain(|&id| id != sub_id);
            match sibling_sub_id {
                None => {
                    if above {
                        parent.subsurfaces.push(sub_id);
                    } else {
                        parent.subsurfaces.insert(0, sub_id);
                    }
                }
                Some(sib_sub) => {
                    if let Some(idx) = parent.subsurfaces.iter().position(|&id| id == sib_sub) {
                        let target = if above { idx + 1 } else { idx };
                        parent.subsurfaces.insert(target, sub_id);
                    } else {
                        parent.subsurfaces.push(sub_id);
                    }
                }
            }
        }
        Ok(())
    }

    fn destroy_subsurface(&mut self, sub_id: u32) {
        if let Some(sub) = self.subsurfaces.remove(&sub_id) {
            if let Some(parent) = self.surfaces.get_mut(&sub.parent_surface_id) {
                parent.subsurfaces.retain(|&id| id != sub_id);
            }
            if let Some(child) = self.surfaces.get_mut(&sub.surface_id)
                && matches!(child.role, SurfaceRole::Subsurface { subsurface_id, .. } if subsurface_id == sub_id)
            {
                child.role = SurfaceRole::None;
            }
        }
        self.remove_object(sub_id);
    }

    fn destroy_surface(&mut self, surface_id: u32) {
        let leave_events = self.input_translator.notify_surface_destroyed(surface_id);
        self.emit_seat_events(leave_events);
        if let Some(surface) = self.surfaces.remove(&surface_id) {
            if let Some(sync_id) = surface.syncobj_surface_id
                && let Some(sync_surf) = self.syncobj_surfaces.get_mut(&sync_id)
            {
                sync_surf.surface_id = None;
                sync_surf.pending_acquire = None;
                sync_surf.pending_release = None;
            }
            if let SurfaceRole::Subsurface {
                subsurface_id,
                parent_surface_id,
            } = surface.role
                && let Some(parent) = self.surfaces.get_mut(&parent_surface_id)
            {
                parent.subsurfaces.retain(|&id| id != subsurface_id);
            }
            for cb_id in surface.pending.frame_callbacks {
                self.remove_object(cb_id);
            }
        }
        self.remove_object(surface_id);
    }

    fn send_toplevel_configure(&mut self, xdg_surface_id: u32, toplevel_id: u32) {
        let mode = self.backend.output_mode();
        let top_ver = self.object_version(toplevel_id);
        let Some(top) = self.xdg_toplevels.get(&toplevel_id) else {
            return;
        };
        let mut states = vec![xdg_toplevel::STATE_ACTIVATED];
        let (cfg_w, cfg_h) = if top.fullscreen {
            states.push(xdg_toplevel::STATE_FULLSCREEN);
            (mode.width as i32, mode.height as i32)
        } else if top.maximized {
            states.push(xdg_toplevel::STATE_MAXIMIZED);
            (mode.width as i32, mode.height as i32)
        } else {
            (0, 0)
        };

        if top_ver >= 5 {
            let mut caps = MessageBuilder::new(toplevel_id, xdg_toplevel::EVT_WM_CAPABILITIES);
            caps.put_u32_array(&[]);
            self.enqueue(caps);
        }
        if top_ver >= 4 {
            let mut bounds = MessageBuilder::new(toplevel_id, xdg_toplevel::EVT_CONFIGURE_BOUNDS);
            bounds
                .put_i32(mode.width as i32)
                .put_i32(mode.height as i32);
            self.enqueue(bounds);
        }

        let mut cfg = MessageBuilder::new(toplevel_id, xdg_toplevel::EVT_CONFIGURE);
        cfg.put_i32(cfg_w).put_i32(cfg_h).put_u32_array(&states);
        self.enqueue(cfg);

        let serial = self.next_serial();
        if let Some(xdg) = self.xdg_surfaces.get_mut(&xdg_surface_id) {
            xdg.initial_configure_sent = true;
            if xdg.pending_configures.len() >= MAX_PENDING_CONFIGURES {
                xdg.pending_configures.pop_front();
            }
            xdg.pending_configures.push_back(serial);
        }
        let mut s_cfg = MessageBuilder::new(xdg_surface_id, xdg_surface::EVT_CONFIGURE);
        s_cfg.put_u32(serial);
        self.enqueue(s_cfg);
    }

    fn send_popup_configure(&mut self, xdg_surface_id: u32, popup_id: u32) {
        let Some(geom) = self.xdg_popups.get(&popup_id).map(|p| p.geometry) else {
            return;
        };
        let mut cfg = MessageBuilder::new(popup_id, xdg_popup::EVT_CONFIGURE);
        cfg.put_i32(geom.x)
            .put_i32(geom.y)
            .put_i32(geom.width)
            .put_i32(geom.height);
        self.enqueue(cfg);

        let serial = self.next_serial();
        if let Some(xdg) = self.xdg_surfaces.get_mut(&xdg_surface_id) {
            xdg.initial_configure_sent = true;
            if xdg.pending_configures.len() >= MAX_PENDING_CONFIGURES {
                xdg.pending_configures.pop_front();
            }
            xdg.pending_configures.push_back(serial);
        }
        let mut s_cfg = MessageBuilder::new(xdg_surface_id, xdg_surface::EVT_CONFIGURE);
        s_cfg.put_u32(serial);
        self.enqueue(s_cfg);
    }

    async fn commit_surface(&mut self, surface_id: u32) -> Result<(), ProtocolError> {
        // Extract staged state cleanly.
        let (pending, role, xdg_surface_id, syncobj_surface_id, child_subsurfaces) = {
            let surface = self
                .surfaces
                .get_mut(&surface_id)
                .ok_or_else(|| ProtocolError::invalid_object(surface_id, "missing surface"))?;
            let pending = core::mem::take(&mut surface.pending);
            (
                pending,
                surface.role,
                surface.xdg_surface_id,
                surface.syncobj_surface_id,
                surface.subsurfaces.clone(),
            )
        };

        // Extract and clear double-buffered explicit sync points on every commit.
        let (pending_acquire, pending_release) = match syncobj_surface_id {
            Some(sync_id) => match self.syncobj_surfaces.get_mut(&sync_id) {
                Some(sync_surf) => (
                    sync_surf.pending_acquire.take(),
                    sync_surf.pending_release.take(),
                ),
                None => (None, None),
            },
            None => (None, None),
        };

        // Apply pending subsurface positions for children of this surface.
        for &sub_id in &child_subsurfaces {
            if let Some(sub) = self.subsurfaces.get_mut(&sub_id) {
                sub.x = sub.pending_x;
                sub.y = sub.pending_y;
            }
        }

        // Handle XDG initial configure lifecycle.
        if let Some(xdg_id) = xdg_surface_id {
            let needs_initial = self
                .xdg_surfaces
                .get(&xdg_id)
                .is_some_and(|x| !x.initial_configure_sent);
            if needs_initial {
                if matches!(pending.attached_buffer, Some(Some(_))) {
                    return Err(ProtocolError::new(
                        xdg_id,
                        xdg_surface::ERROR_UNCONFIGURED_BUFFER,
                        "cannot attach buffer to xdg_surface before initial configure",
                    ));
                }
                if (pending_acquire.is_some() || pending_release.is_some())
                    && let Some(sync_id) = syncobj_surface_id
                {
                    return Err(ProtocolError::new(
                        sync_id,
                        wp_linux_drm_syncobj_surface_v1::ERROR_NO_BUFFER,
                        "syncobj acquire/release point set without an attached buffer",
                    ));
                }
                match role {
                    SurfaceRole::XdgToplevel { toplevel_id, .. } => {
                        self.send_toplevel_configure(xdg_id, toplevel_id);
                    }
                    SurfaceRole::XdgPopup { popup_id, .. } => {
                        self.send_popup_configure(xdg_id, popup_id);
                    }
                    _ => {}
                }
                self.fire_frame_callbacks(pending.frame_callbacks);
                return Ok(());
            }
        }

        // Explicit sync points require a non-null buffer attached in this commit.
        if (pending_acquire.is_some() || pending_release.is_some())
            && !matches!(pending.attached_buffer, Some(Some(_)))
            && let Some(sync_id) = syncobj_surface_id
        {
            return Err(ProtocolError::new(
                sync_id,
                wp_linux_drm_syncobj_surface_v1::ERROR_NO_BUFFER,
                "syncobj acquire/release point set without an attached buffer",
            ));
        }

        // Apply scalar pending surface properties.
        if let Some(surface) = self.surfaces.get_mut(&surface_id) {
            if let Some(scale) = pending.buffer_scale {
                surface.buffer_scale = scale;
            }
            if let Some(transform) = pending.buffer_transform {
                surface.buffer_transform = transform;
            }
            if let Some(opaque) = pending.opaque_region {
                surface.opaque_region = opaque;
            }
            if let Some(input) = pending.input_region {
                surface.input_region = input;
            }
        }

        // Process newly attached buffer (SHM or zero-copy dma-buf).
        let mut released_shm_buffer: Option<u32> = None;
        let mut dmabuf_plan: Option<DmaBufCommitPlan<D>> = None;
        let mut unmapped = false;
        let mut newly_attached = false;

        match pending.attached_buffer {
            Some(Some(buf_id)) => {
                let backing = self
                    .buffers
                    .get(&buf_id)
                    .ok_or_else(|| ProtocolError::invalid_object(buf_id, "buffer destroyed"))?
                    .backing
                    .clone();
                match backing {
                    BufferBacking::Shm(shm) => {
                        if (pending_acquire.is_some() || pending_release.is_some())
                            && let Some(sync_id) = syncobj_surface_id
                        {
                            return Err(ProtocolError::new(
                                sync_id,
                                wp_linux_drm_syncobj_surface_v1::ERROR_UNSUPPORTED_BUFFER,
                                "explicit syncobj synchronization is unsupported for wl_shm buffers",
                            ));
                        }
                        let span = shm.spec.byte_span();
                        let len_u32 = u32::try_from(span).map_err(|_| {
                            ProtocolError::new(
                                buf_id,
                                wl_shm::ERROR_INVALID_STRIDE,
                                "buffer span exceeds 32-bit read size",
                            )
                        })?;
                        let bytes = shm
                            .pool
                            .buffer
                            .read_at(shm.spec.offset as u64, len_u32)
                            .map_err(|err| {
                                ProtocolError::new(
                                    buf_id,
                                    wl_shm::ERROR_INVALID_FD,
                                    format!("failed reading wl_shm SharedBuffer: {err}"),
                                )
                            })?;
                        if bytes.len() < span {
                            return Err(ProtocolError::new(
                                buf_id,
                                wl_shm::ERROR_INVALID_FD,
                                "short read from wl_shm SharedBuffer",
                            ));
                        }
                        if let Some(surface) = self.surfaces.get_mut(&surface_id) {
                            surface.helios_image_surface = None;
                            surface.committed = Some(CommittedFrame::Shm(CommittedShmFrame {
                                spec: shm.spec,
                                bytes,
                            }));
                        }
                        released_shm_buffer = Some(buf_id);
                        newly_attached = true;
                    }
                    BufferBacking::DmaBuf(dmabuf) => {
                        let (ready_timeline, ready_point, release_sync) = match (
                            pending_acquire,
                            pending_release,
                        ) {
                            (Some(acq), Some(rel)) => {
                                let sync_id = syncobj_surface_id.unwrap_or(surface_id);
                                if acq.timeline.uid == rel.timeline.uid && acq.point >= rel.point {
                                    return Err(ProtocolError::new(
                                        sync_id,
                                        wp_linux_drm_syncobj_surface_v1::ERROR_CONFLICTING_POINTS,
                                        format!(
                                            "acquire point {} >= release point {} on same timeline",
                                            acq.point, rel.point
                                        ),
                                    ));
                                }
                                let release_source = rel
                                        .timeline
                                        .backing
                                        .as_signal_source()
                                        .ok_or_else(|| {
                                            ProtocolError::new(
                                                sync_id,
                                                wp_linux_drm_syncobj_surface_v1::ERROR_UNSUPPORTED_BUFFER,
                                                "release timeline is read-only and cannot be signaled",
                                            )
                                        })?;
                                (
                                    acq.timeline.backing.reader(),
                                    acq.point,
                                    Some((release_source, rel.point)),
                                )
                            }
                            (Some(_), None) => {
                                let sync_id = syncobj_surface_id.unwrap_or(surface_id);
                                return Err(ProtocolError::new(
                                    sync_id,
                                    wp_linux_drm_syncobj_surface_v1::ERROR_NO_RELEASE_POINT,
                                    "acquire point set without release point",
                                ));
                            }
                            (None, Some(_)) => {
                                let sync_id = syncobj_surface_id.unwrap_or(surface_id);
                                return Err(ProtocolError::new(
                                    sync_id,
                                    wp_linux_drm_syncobj_surface_v1::ERROR_NO_ACQUIRE_POINT,
                                    "release point set without acquire point",
                                ));
                            }
                            (None, None) => (dmabuf.buffer.ready(), 1, None),
                        };
                        if let Some(surface) = self.surfaces.get_mut(&surface_id) {
                            surface.helios_surface = None;
                            surface.committed = Some(CommittedFrame::DmaBuf(dmabuf.clone()));
                        }
                        dmabuf_plan = Some(DmaBufCommitPlan {
                            buffer_id: buf_id,
                            dmabuf,
                            ready_timeline,
                            ready_point,
                            release_sync,
                        });
                        newly_attached = true;
                    }
                }
            }
            Some(None) => {
                unmapped = true;
                if let Some(surface) = self.surfaces.get_mut(&surface_id) {
                    surface.committed = None;
                    surface.helios_surface = None;
                    surface.helios_image_surface = None;
                }
            }
            None => {}
        }

        // Cursor surfaces don't allocate desktop windows; obey sync fences without CPU readback.
        if matches!(role, SurfaceRole::Cursor) {
            if let Some(plan) = dmabuf_plan {
                self.finish_non_presented_dmabuf(surface_id, plan).await?;
            } else if let Some(buf_id) = released_shm_buffer {
                self.emit_buffer_release(buf_id);
            }
            self.fire_frame_callbacks(pending.frame_callbacks);
            return Ok(());
        }

        // Subsurface commits release their buffer and propagate damage to parent if desync.
        if let SurfaceRole::Subsurface {
            subsurface_id,
            parent_surface_id,
        } = role
        {
            if let Some(plan) = dmabuf_plan {
                self.finish_non_presented_dmabuf(surface_id, plan).await?;
            } else if let Some(buf_id) = released_shm_buffer {
                self.emit_buffer_release(buf_id);
            }
            let is_desync = self
                .subsurfaces
                .get(&subsurface_id)
                .is_some_and(|s| !s.sync);
            if is_desync {
                self.present_root_surface(parent_surface_id, None, false)
                    .await?;
            }
            self.fire_frame_callbacks(pending.frame_callbacks);
            return Ok(());
        }

        // Root surface (toplevel, popup, or role-less standalone surface).
        if !unmapped {
            if let Some(plan) = dmabuf_plan {
                self.present_dmabuf_surface(surface_id, plan).await?;
            } else if matches!(
                self.surfaces
                    .get(&surface_id)
                    .and_then(|s| s.committed.as_ref()),
                Some(CommittedFrame::Shm(_))
            ) {
                let buffer_scale = self
                    .surfaces
                    .get(&surface_id)
                    .map_or(1, |s| s.buffer_scale.max(1));
                let explicit_damage = compute_damage_union(
                    &pending.damage_surface,
                    &pending.damage_buffer,
                    buffer_scale,
                    self.surfaces
                        .get(&surface_id)
                        .and_then(|s| s.committed.as_ref())
                        .map(CommittedFrame::dimensions),
                );
                self.present_root_surface(surface_id, explicit_damage, newly_attached)
                    .await?;
            }
        }

        if let Some(buf_id) = released_shm_buffer {
            self.emit_buffer_release(buf_id);
        }
        self.fire_frame_callbacks(pending.frame_callbacks);
        Ok(())
    }

    async fn finish_non_presented_dmabuf(
        &mut self,
        surface_id: u32,
        plan: DmaBufCommitPlan<D>,
    ) -> Result<(), ProtocolError> {
        if let Err(err) = self
            .backend
            .wait_timeline(&plan.ready_timeline, plan.ready_point)
            .await
        {
            if let Some((source, _)) = plan.release_sync {
                source.fail();
            }
            return Err(ProtocolError::implementation(surface_id, err.to_string()));
        }
        if let Some((source, point)) = plan.release_sync {
            let _ = source.signal(point);
        }
        self.emit_buffer_release(plan.buffer_id);
        Ok(())
    }

    async fn present_dmabuf_surface(
        &mut self,
        surface_id: u32,
        plan: DmaBufCommitPlan<D>,
    ) -> Result<(), ProtocolError> {
        let width = plan.dmabuf.spec.width;
        let height = plan.dmabuf.spec.height;

        let needs_create = self
            .surfaces
            .get(&surface_id)
            .and_then(|s| s.helios_image_surface.as_ref())
            .is_none_or(|hs| hs.width() != width || hs.height() != height);

        if needs_create {
            // Drop any previous image surface first so its active frame retires cleanly.
            if let Some(surface) = self.surfaces.get_mut(&surface_id) {
                surface.helios_image_surface = None;
            }
            let new_surface = self
                .backend
                .create_image_surface(surface_id, width, height, self.input_tx.clone())
                .await
                .map_err(|err| {
                    if let Some((source, _)) = &plan.release_sync {
                        source.fail();
                    }
                    ProtocolError::no_memory(surface_id, err.to_string())
                })?;
            if let Some(surface) = self.surfaces.get_mut(&surface_id) {
                surface.helios_image_surface = Some(new_surface);
            }
            self.emit_surface_output_enters(surface_id);
        }

        let present_result = {
            let Some(image_surface) = self
                .surfaces
                .get(&surface_id)
                .and_then(|s| s.helios_image_surface.as_ref())
            else {
                return Ok(());
            };
            image_surface
                .present(&plan.dmabuf.image, &plan.ready_timeline, plan.ready_point)
                .await
        };

        match present_result {
            Ok(presented) => {
                self.backend.watch_presented_frame(
                    presented,
                    plan.buffer_id,
                    plan.release_sync,
                    self.release_tx.clone(),
                );
                Ok(())
            }
            Err(err) => {
                if let Some((source, _)) = plan.release_sync {
                    source.fail();
                }
                Err(ProtocolError::implementation(surface_id, err.to_string()))
            }
        }
    }

    async fn present_root_surface(
        &mut self,
        surface_id: u32,
        explicit_damage: Option<DamageRect>,
        newly_attached: bool,
    ) -> Result<(), ProtocolError> {
        let Some((width, height)) = self
            .surfaces
            .get(&surface_id)
            .and_then(|s| s.committed.as_ref())
            .and_then(|c| match c {
                CommittedFrame::Shm(shm) => Some((shm.spec.width, shm.spec.height)),
                CommittedFrame::DmaBuf(_) => None,
            })
        else {
            return Ok(());
        };

        let needs_create = self
            .surfaces
            .get(&surface_id)
            .and_then(|s| s.helios_surface.as_ref())
            .is_none_or(|hs| hs.width() != width || hs.height() != height);

        if needs_create {
            let new_surface = self
                .backend
                .create_surface(surface_id, width, height, self.input_tx.clone())
                .await
                .map_err(|err| ProtocolError::no_memory(surface_id, err.to_string()))?;
            if let Some(surface) = self.surfaces.get_mut(&surface_id) {
                surface.helios_surface = Some(new_surface);
            }
            self.emit_surface_output_enters(surface_id);
        }

        let damage = if needs_create {
            DamageRect::full(width, height)
        } else if let Some(d) = explicit_damage {
            d
        } else if newly_attached
            || !self
                .surfaces
                .get(&surface_id)
                .is_none_or(|s| s.subsurfaces.is_empty())
        {
            DamageRect::full(width, height)
        } else {
            return Ok(());
        };

        if damage.is_empty() {
            return Ok(());
        }

        // Gather CPU SHM child subsurfaces to composite over the root surface.
        let sub_layers: Vec<(i32, i32, ShmBufferSpec, Vec<u8>)> = {
            let sub_ids = self
                .surfaces
                .get(&surface_id)
                .map(|s| s.subsurfaces.clone())
                .unwrap_or_default();
            let mut layers = Vec::new();
            for sub_id in sub_ids {
                if let Some(sub) = self.subsurfaces.get(&sub_id)
                    && let Some(child) = self.surfaces.get(&sub.surface_id)
                    && let Some(CommittedFrame::Shm(frame)) = &child.committed
                {
                    layers.push((sub.x, sub.y, frame.spec, frame.bytes.clone()));
                }
            }
            layers
        };

        if let Some(surface) = self.surfaces.get_mut(&surface_id)
            && let (Some(CommittedFrame::Shm(frame)), Some(helios_surf)) =
                (&surface.committed, surface.helios_surface.as_mut())
        {
            let mut target = BlitTarget {
                pixels: helios_surf.pixels_mut(),
                width,
                height,
            };
            blit_shm_to_bgrx8888(
                &frame.bytes,
                &frame.spec,
                &mut target,
                BlitOptions {
                    dst_x: 0,
                    dst_y: 0,
                    clip: damage,
                    blend_alpha: false,
                },
            );
            for (sx, sy, spec, bytes) in &sub_layers {
                blit_shm_to_bgrx8888(
                    bytes,
                    spec,
                    &mut target,
                    BlitOptions {
                        dst_x: *sx,
                        dst_y: *sy,
                        clip: damage,
                        blend_alpha: true,
                    },
                );
            }
            helios_surf
                .commit(damage)
                .await
                .map_err(|err| ProtocolError::implementation(surface_id, err.to_string()))?;
        }

        Ok(())
    }

    fn emit_surface_output_enters(&mut self, surface_id: u32) {
        let outputs = self.outputs.clone();
        let Some(already_entered) = self
            .surfaces
            .get(&surface_id)
            .map(|s| s.entered_outputs.clone())
        else {
            return;
        };
        for out_id in outputs {
            if !already_entered.contains(&out_id) {
                let mut b = MessageBuilder::new(surface_id, wl_surface::EVT_ENTER);
                b.put_u32(out_id);
                self.enqueue(b);
                if let Some(surface) = self.surfaces.get_mut(&surface_id) {
                    surface.entered_outputs.push(out_id);
                }
            }
        }
    }

    fn emit_buffer_release(&mut self, buffer_id: u32) {
        if self.buffers.contains_key(&buffer_id) {
            let b = MessageBuilder::new(buffer_id, wl_buffer::EVT_RELEASE);
            self.enqueue(b);
        }
    }

    fn fire_frame_callbacks(&mut self, callbacks: Vec<u32>) {
        if callbacks.is_empty() {
            return;
        }
        let now_ms = self.backend.now_ms();
        for cb_id in callbacks {
            if self.objects.contains_key(&cb_id) {
                let mut b = MessageBuilder::new(cb_id, wl_callback::EVT_DONE);
                b.put_u32(now_ms);
                self.enqueue(b);
                self.remove_object(cb_id);
            }
        }
    }

    fn handle_set_selection(&mut self, source_id: u32) -> Result<(), ProtocolError> {
        let new_source = if source_id == 0 {
            None
        } else {
            self.expect_object(source_id, ObjectKind::DataSource)?;
            Some(source_id)
        };

        if let Some(prev) = self.active_selection_source
            && Some(prev) != new_source
            && self.data_sources.contains_key(&prev)
        {
            let cancel = MessageBuilder::new(prev, wl_data_source::EVT_CANCELLED);
            self.enqueue(cancel);
        }
        self.active_selection_source = new_source;

        let devices = self.data_devices.clone();
        match new_source {
            None => {
                for dev_id in devices {
                    let mut sel = MessageBuilder::new(dev_id, wl_data_device::EVT_SELECTION);
                    sel.put_u32(0);
                    self.enqueue(sel);
                }
            }
            Some(src_id) => {
                let mimes = self
                    .data_sources
                    .get(&src_id)
                    .map(|s| s.mime_types.clone())
                    .unwrap_or_default();
                for dev_id in devices {
                    let dev_ver = self.object_version(dev_id);
                    let offer_id = self.alloc_server_id(ObjectKind::DataOffer, dev_ver)?;
                    self.data_offers.insert(
                        offer_id,
                        DataOfferState {
                            source_id: Some(src_id),
                            mime_types: mimes.clone(),
                        },
                    );
                    let mut announce = MessageBuilder::new(dev_id, wl_data_device::EVT_DATA_OFFER);
                    announce.put_u32(offer_id);
                    self.enqueue(announce);

                    for mime in &mimes {
                        let mut offer_evt = MessageBuilder::new(offer_id, wl_data_offer::EVT_OFFER);
                        offer_evt.put_string(mime);
                        self.enqueue(offer_evt);
                    }

                    let mut sel = MessageBuilder::new(dev_id, wl_data_device::EVT_SELECTION);
                    sel.put_u32(offer_id);
                    self.enqueue(sel);
                }
            }
        }
        Ok(())
    }
}

fn push_bounded_rect(list: &mut Vec<RectI32>, rect: RectI32) {
    if rect.width <= 0 || rect.height <= 0 {
        return;
    }
    if list.len() < MAX_PENDING_DAMAGE_RECTS {
        list.push(rect);
    } else if let Some(first) = list.first_mut() {
        let x0 = first.x.min(rect.x);
        let y0 = first.y.min(rect.y);
        let x1 = first
            .x
            .saturating_add(first.width)
            .max(rect.x.saturating_add(rect.width));
        let y1 = first
            .y
            .saturating_add(first.height)
            .max(rect.y.saturating_add(rect.height));
        *first = RectI32 {
            x: x0,
            y: y0,
            width: x1.saturating_sub(x0),
            height: y1.saturating_sub(y0),
        };
    }
}

fn compute_damage_union(
    surface_rects: &[RectI32],
    buffer_rects: &[RectI32],
    buffer_scale: i32,
    dims: Option<(u32, u32)>,
) -> Option<DamageRect> {
    let (w, h) = dims?;
    let mut combined: Option<DamageRect> = None;
    for &r in surface_rects {
        let scaled = RectI32 {
            x: r.x.saturating_mul(buffer_scale),
            y: r.y.saturating_mul(buffer_scale),
            width: r.width.saturating_mul(buffer_scale),
            height: r.height.saturating_mul(buffer_scale),
        };
        if let Some(clamped) = DamageRect::clamp_signed(scaled, w, h) {
            combined = Some(match combined {
                Some(prev) => prev.union(clamped),
                None => clamped,
            });
        }
    }
    for &r in buffer_rects {
        if let Some(clamped) = DamageRect::clamp_signed(r, w, h) {
            combined = Some(match combined {
                Some(prev) => prev.union(clamped),
                None => clamped,
            });
        }
    }
    combined
}
