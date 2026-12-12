//! Linux DRM render node (`/dev/dri/renderD128`), timeline `syncobj`,
//! `dma-buf` PRIME, and `sync_file` backend over [`crate::gpu::Gpu3dService`].
//!
//! Each open `/dev/dri/renderD128` file description owns one [`GpuSession`]
//! (shared across `dup`/`fork` clones through [`helios_unix::OpenFile`]), one
//! lazily or explicitly initialized [`GpuContext`], per-fd GEM handle and fake
//! `mmap` offset tables, and per-fd `syncobj` handle tables. Exported PRIME
//! `dma-buf` descriptors retain the underlying [`DrmBlobObject`] (and the
//! creating [`GpuSession`]) until the last GEM handle, `dma-buf` fd, and
//! `MAP_SHARED` virtual memory mapping drops.
//!
//! # Concurrency contract
//!
//! - `gems`, `syncobjs`, `context`, `device_mapping`, `last_fence`, and
//!   `DrmSyncObj`'s inner state use short synchronous `spin::Mutex` locks that
//!   are never held across `.await`.
//! - `context_init_lock`, per-ring `ring_gates`, and `DrmBlobObject::map_lock`
//!   use async [`crate::exec::Mutex`] locks so concurrent multi-threaded
//!   submissions serialize fence admission and aperture mapping without
//!   blocking the cooperative executor.
//! - Every wait path (`timeline_wait`, `wait_bo`, `sync_file` polling) arms
//!   its [`NotifyWaiter`]s before reading fence state so no completion wakeup
//!   can be missed.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::future::{Future, poll_fn};
use core::num::NonZeroU32;
use core::pin::pin;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::Poll;

use helios_btrfs::DeviceNumber;
use helios_hal::device::{DeviceRegion, DeviceRegionAttributes};
use helios_hal::display::{
    BlobMemory, BlobUsage, CapsetId, ContextName, FenceId, MAX_RINGS, RingCount,
};
use helios_hal::fs::NodeKind;
use helios_hal::iommu::PhysicalRange;
use helios_hal::native::SharedDeviceMapping;
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::PageFlags;
use helios_linux::syscall::{
    DRM_CAP_ADDFB2_MODIFIERS, DRM_CAP_ASYNC_PAGE_FLIP, DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP,
    DRM_CAP_CRTC_IN_VBLANK_EVENT, DRM_CAP_CURSOR_HEIGHT, DRM_CAP_CURSOR_WIDTH, DRM_CAP_DUMB_BUFFER,
    DRM_CAP_DUMB_PREFER_SHADOW, DRM_CAP_DUMB_PREFERRED_DEPTH, DRM_CAP_PAGE_FLIP_TARGET,
    DRM_CAP_PRIME, DRM_CAP_SYNCOBJ, DRM_CAP_SYNCOBJ_TIMELINE, DRM_CAP_TIMESTAMP_MONOTONIC,
    DRM_CAP_VBLANK_HIGH_CRTC, DRM_PRIME_CAP_EXPORT, DRM_PRIME_CAP_IMPORT,
    DRM_SYNCOBJ_CREATE_SIGNALED, DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE,
    DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE, DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED,
    DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE,
    DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT, DrmBlobCreateRequest, DrmBlobCreateResponse,
    DrmContextInitParam, DrmDeviceMap, DrmError, DrmExecbufferSyncobj, DrmFdKind, DrmPollState,
    DrmResourceInfo, DrmSyncFenceInfo, DrmSyncFileInfo, DrmVersionInfo, FileStat, READY_IN,
    VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE, VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
    VIRTGPU_BLOB_FLAG_USE_SHAREABLE, VIRTGPU_BLOB_MEM_GUEST, VIRTGPU_BLOB_MEM_HOST3D,
    VIRTGPU_BLOB_MEM_HOST3D_GUEST, VIRTGPU_EXECBUF_RING_IDX, VIRTGPU_EXECBUF_SYNCOBJ_RESET,
    VIRTGPU_PARAM_3D_FEATURES, VIRTGPU_PARAM_BLOB_ALIGNMENT, VIRTGPU_PARAM_CAPSET_QUERY_FIX,
    VIRTGPU_PARAM_CONTEXT_INIT, VIRTGPU_PARAM_CROSS_DEVICE, VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME,
    VIRTGPU_PARAM_HOST_VISIBLE, VIRTGPU_PARAM_RESOURCE_BLOB, VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS,
    VIRTGPU_WAIT_NOWAIT,
};
use helios_unix::{CHAR_MAJOR_DRM, CHAR_MINOR_DRM_RENDER_BASE, EventFd};

use crate::buffer::Buffer;
use crate::exec::{
    Notify, NotifyWaiter, RawMutex, SharedTimeline, SignalTimeline, Timeline, TimelineError,
    TimelinePoint, TimelineSource, wait_timelines,
};
use crate::gpu::{
    BlobCreate, BlobMapping, CompletionSignal, Gpu3dServiceError, GpuBlob, GpuBuffer, GpuContext,
    GpuSession, InlineCommands, MAX_EXECUTE_BYTES, SubmitCommands, SubmitCompletion,
};

/// Base fake `mmap(2)` offset handed out by `DRM_IOCTL_VIRTGPU_MAP` (above
/// small file offsets, aligned to `PAGE_SIZE`, mirroring Linux DRM's VMA
/// offset manager).
const DRM_MMAP_OFFSET_BASE: u64 = 0x1_0000_0000;

/// Monotonic synthetic inode allocator for `dma-buf`, `sync_file`, and
/// `syncobj` anonymous descriptors.
static NEXT_DRM_ANON_INO: AtomicU64 = AtomicU64::new(0x4000_0000);

fn next_anon_ino() -> u64 {
    NEXT_DRM_ANON_INO.fetch_add(1, Ordering::Relaxed)
}

fn map_gpu_error(error: Gpu3dServiceError) -> DrmError {
    match error {
        Gpu3dServiceError::Unavailable | Gpu3dServiceError::NoRenderer => DrmError::NoDevice,
        Gpu3dServiceError::NoSuchCapset
        | Gpu3dServiceError::UnsupportedContext
        | Gpu3dServiceError::InvalidBlob
        | Gpu3dServiceError::OutOfBounds
        | Gpu3dServiceError::BadRing
        | Gpu3dServiceError::StaleFence
        | Gpu3dServiceError::UnsubmittedFence
        | Gpu3dServiceError::BadSpan(_)
        | Gpu3dServiceError::BlobSpanMismatch
        | Gpu3dServiceError::NotMapped => DrmError::Invalid,
        Gpu3dServiceError::TooManyContexts
        | Gpu3dServiceError::ContextsExhausted
        | Gpu3dServiceError::TooManyBlobs
        | Gpu3dServiceError::BlobsExhausted
        | Gpu3dServiceError::TooManyViews
        | Gpu3dServiceError::ApertureExhausted => DrmError::NoSpace,
        Gpu3dServiceError::OutOfMemory => DrmError::OutOfMemory,
        Gpu3dServiceError::AlreadyMapped => DrmError::Busy,
        Gpu3dServiceError::SessionEnded
        | Gpu3dServiceError::DeviceFault
        | Gpu3dServiceError::Closed => DrmError::Io,
    }
}

fn copy_name_32(src: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = src.as_bytes();
    let len = bytes.len().min(31);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

/// A kernel DRM or synchronization file descriptor stored on an open Linux
/// [`crate::FsDescriptor`].
#[derive(Clone)]
pub(crate) enum DrmFd {
    RenderNode(Arc<DrmRenderNode>),
    DmaBuf(Arc<DrmDmaBuf>),
    SyncFile(Arc<DrmSyncFile>),
    SyncObj(Arc<DrmSyncObj>),
}

impl DrmFd {
    pub(crate) fn kind(&self) -> DrmFdKind {
        match self {
            Self::RenderNode(_) => DrmFdKind::RenderNode,
            Self::DmaBuf(buf) => DrmFdKind::DmaBuf {
                size: buf.blob.blob.size(),
            },
            Self::SyncFile(_) => DrmFdKind::SyncFile,
            Self::SyncObj(_) => DrmFdKind::SyncObj,
        }
    }

    pub(crate) fn poll_state(&self) -> DrmPollState {
        match self {
            Self::RenderNode(_) => DrmPollState {
                ready_mask: 0,
                notifies: Vec::new(),
            },
            Self::DmaBuf(buf) => buf.poll_state(),
            Self::SyncFile(file) => file.poll_state(),
            Self::SyncObj(_) => DrmPollState {
                ready_mask: 0,
                notifies: Vec::new(),
            },
        }
    }

    pub(crate) fn stat(&self) -> FileStat {
        match self {
            Self::RenderNode(node) => FileStat {
                dev: node.dev,
                ino: node.ino,
                kind: NodeKind::CharacterDevice,
                permissions: node.mode,
                nlink: 1,
                uid: node.uid,
                gid: node.gid,
                rdev: u64::from(
                    DeviceNumber::new(CHAR_MAJOR_DRM, CHAR_MINOR_DRM_RENDER_BASE)
                        .expect("226:128 fits in a Linux device number")
                        .encode(),
                ),
                size: 0,
                access_nanos: 0,
                modified_nanos: 0,
                status_nanos: 0,
            },
            Self::DmaBuf(buf) => FileStat {
                dev: 0,
                ino: buf.ino,
                kind: NodeKind::File,
                permissions: 0o600,
                nlink: 1,
                uid: 0,
                gid: 0,
                rdev: 0,
                size: buf.blob.blob.size(),
                access_nanos: 0,
                modified_nanos: 0,
                status_nanos: 0,
            },
            Self::SyncFile(file) => FileStat {
                dev: 0,
                ino: file.ino,
                kind: NodeKind::File,
                permissions: 0o600,
                nlink: 1,
                uid: 0,
                gid: 0,
                rdev: 0,
                size: 0,
                access_nanos: 0,
                modified_nanos: 0,
                status_nanos: 0,
            },
            Self::SyncObj(obj) => FileStat {
                dev: 0,
                ino: obj.ino,
                kind: NodeKind::File,
                permissions: 0o600,
                nlink: 1,
                uid: 0,
                gid: 0,
                rdev: 0,
                size: 0,
                access_nanos: 0,
                modified_nanos: 0,
                status_nanos: 0,
            },
        }
    }

    pub(crate) fn as_render_node(&self) -> Result<&Arc<DrmRenderNode>, DrmError> {
        match self {
            Self::RenderNode(node) => Ok(node),
            _ => Err(DrmError::NotTty),
        }
    }

    pub(crate) fn as_dmabuf(&self) -> Result<&Arc<DrmDmaBuf>, DrmError> {
        match self {
            Self::DmaBuf(buf) => Ok(buf),
            _ => Err(DrmError::Invalid),
        }
    }

    pub(crate) fn as_sync_file(&self) -> Result<&Arc<DrmSyncFile>, DrmError> {
        match self {
            Self::SyncFile(file) => Ok(file),
            _ => Err(DrmError::Invalid),
        }
    }
}

/// Immutable, cloneable completion fence backed by kernel [`TimelinePoint`]s.
#[derive(Clone)]
pub(crate) enum SyncFence {
    Signaled,
    Points(Vec<TimelinePoint>),
}

impl SyncFence {
    fn point_status(point: &TimelinePoint) -> i32 {
        match point.timeline().value() {
            Ok(v) if v >= point.value() => 1,
            Ok(_) if point.timeline().is_closed() => -5, // -EIO
            Ok(_) => 0,
            Err(TimelineError::Failed | TimelineError::Closed) => -5, // -EIO
        }
    }

    pub(crate) fn is_signaled(&self) -> bool {
        match self {
            Self::Signaled => true,
            Self::Points(points) => points.iter().all(|p| Self::point_status(p) != 0),
        }
    }

    pub(crate) fn status(&self) -> i32 {
        match self {
            Self::Signaled => 1,
            Self::Points(points) => {
                let mut err = 0;
                for point in points {
                    let st = Self::point_status(point);
                    if st == 0 {
                        return 0;
                    }
                    if st < 0 {
                        err = st;
                    }
                }
                if err < 0 { err } else { 1 }
            }
        }
    }

    fn notifies(&self) -> Vec<Arc<Notify>> {
        match self {
            Self::Signaled => Vec::new(),
            Self::Points(points) => points
                .iter()
                .filter(|p| Self::point_status(p) == 0)
                .map(|p| p.timeline().notify())
                .collect(),
        }
    }

    fn merge(a: &Self, b: &Self) -> Self {
        let mut out = Vec::new();
        for fence in [a, b] {
            if let Self::Points(points) = fence {
                for point in points {
                    if Self::point_status(point) != 1 {
                        out.push(point.clone());
                    }
                }
            }
        }
        if out.is_empty() {
            Self::Signaled
        } else {
            Self::Points(out)
        }
    }

    fn merge_all(fences: impl IntoIterator<Item = Self>) -> Self {
        let mut out = Vec::new();
        for fence in fences {
            if let Self::Points(points) = fence {
                for point in points {
                    if Self::point_status(&point) != 1 {
                        out.push(point);
                    }
                }
            }
        }
        if out.is_empty() {
            Self::Signaled
        } else {
            Self::Points(out)
        }
    }

    async fn wait(&self) {
        if let Self::Points(points) = self {
            for point in points {
                let _ = point.timeline().wait(point.value()).await;
            }
        }
    }

    /// Converts this fence into a binary completion [`SharedTimeline`] (value 1
    /// = signaled, failure = errored/closed). Single-point fences targeting
    /// value 1 and already-settled fences return [`ExportedFence::Direct`] with
    /// zero task allocation; pending multi-point merged fences return
    /// [`ExportedFence::Bridge`] so the caller spawns [`bridge_fence_points`].
    pub(crate) fn prepare_export_timeline(&self) -> ExportedFence {
        match self {
            Self::Signaled => ExportedFence::Direct(TimelineSource::new(1).reader()),
            Self::Points(points) => {
                if points.is_empty() {
                    return ExportedFence::Direct(TimelineSource::new(1).reader());
                }
                if points.len() == 1 && points[0].value() == 1 {
                    return ExportedFence::Direct(points[0].timeline().clone());
                }
                let st = self.status();
                if st > 0 {
                    return ExportedFence::Direct(TimelineSource::new(1).reader());
                }
                if st < 0 {
                    let source = TimelineSource::new(0);
                    source.fail();
                    return ExportedFence::Direct(source.reader());
                }
                let source = TimelineSource::new(0);
                let timeline = source.reader();
                ExportedFence::Bridge {
                    timeline,
                    source,
                    points: points.clone(),
                }
            }
        }
    }
}

/// Prepared conversion of a [`SyncFence`] into a binary completion
/// [`SharedTimeline`] (value 1 = signaled).
pub(crate) enum ExportedFence {
    Direct(SharedTimeline),
    Bridge {
        timeline: SharedTimeline,
        source: TimelineSource,
        points: Vec<TimelinePoint>,
    },
}

impl ExportedFence {
    pub(crate) fn timeline(&self) -> &SharedTimeline {
        match self {
            Self::Direct(timeline) | Self::Bridge { timeline, .. } => timeline,
        }
    }
}

/// Awaits all `points` in a merged [`SyncFence`] and signals `source` to `1`
/// (or fails it if any point fails or closes before signaling).
pub(crate) async fn bridge_fence_points(points: Vec<TimelinePoint>, source: TimelineSource) {
    match wait_timelines(&points, true, core::future::pending()).await {
        Ok(_) => {
            let _ = source.signal(1);
        }
        Err(_) => {
            source.fail();
        }
    }
}

/// Linux `sync_file` object (`include/uapi/linux/sync_file.h`).
pub(crate) struct DrmSyncFile {
    name: [u8; 32],
    fence: SyncFence,
    ino: u64,
}

impl DrmSyncFile {
    pub(crate) fn new(name: &str, fence: SyncFence) -> Arc<Self> {
        Arc::new(Self {
            name: copy_name_32(name),
            fence,
            ino: next_anon_ino(),
        })
    }

    /// Creates a `sync_file` whose readiness tracks `timeline` reaching value 1
    /// (for example a compositor retirement fence exported across IPC).
    pub(crate) fn from_timeline(name: &str, timeline: SharedTimeline) -> Arc<Self> {
        Self::new(name, SyncFence::Points(vec![timeline.point(1)]))
    }

    pub(crate) fn with_raw_name(name: [u8; 32], fence: SyncFence) -> Arc<Self> {
        let mut nul_terminated = name;
        nul_terminated[31] = 0;
        Arc::new(Self {
            name: nul_terminated,
            fence,
            ino: next_anon_ino(),
        })
    }

    pub(crate) fn fence(&self) -> SyncFence {
        self.fence.clone()
    }

    pub(crate) fn prepare_export_timeline(&self) -> ExportedFence {
        self.fence.prepare_export_timeline()
    }

    pub(crate) fn poll_state(&self) -> DrmPollState {
        if self.fence.is_signaled() {
            DrmPollState {
                ready_mask: READY_IN,
                notifies: Vec::new(),
            }
        } else {
            DrmPollState {
                ready_mask: 0,
                notifies: self.fence.notifies(),
            }
        }
    }

    pub(crate) fn file_info(&self) -> DrmSyncFileInfo {
        let driver_name = copy_name_32("virtio_gpu");
        let fences = match &self.fence {
            SyncFence::Signaled => vec![DrmSyncFenceInfo {
                obj_name: self.name,
                driver_name,
                status: 1,
                flags: 0,
                timestamp_ns: 0,
            }],
            SyncFence::Points(points) => points
                .iter()
                .map(|point| DrmSyncFenceInfo {
                    obj_name: self.name,
                    driver_name,
                    status: SyncFence::point_status(point),
                    flags: 0,
                    timestamp_ns: 0,
                })
                .collect(),
        };
        DrmSyncFileInfo {
            name: self.name,
            status: self.fence.status(),
            flags: 0,
            fences,
        }
    }

    pub(crate) fn merge(&self, other: &Self, name: [u8; 32]) -> Arc<Self> {
        Self::with_raw_name(name, SyncFence::merge(&self.fence, &other.fence))
    }
}

struct SyncObjState {
    /// Binary fence (used for `point == 0` / legacy binary syncobj operations).
    binary: Option<SyncFence>,
    /// Highest contiguous completed timeline value (`query` default).
    signaled_floor: u64,
    /// Highest submitted timeline value (`DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED`).
    last_submitted: u64,
    /// Pending timeline points strictly above `signaled_floor`.
    chain: BTreeMap<u64, SyncFence>,
}

impl SyncObjState {
    fn sync_from_timeline(&mut self, timeline_reader: &SharedTimeline) {
        if let Ok(value) = timeline_reader.value()
            && value > self.signaled_floor
        {
            self.signaled_floor = value;
            self.last_submitted = self.last_submitted.max(value);
            self.chain.retain(|&k, _| k > value);
        }
    }

    fn prune_signaled(&mut self) {
        while let Some((&point, fence)) = self.chain.first_key_value() {
            if fence.is_signaled() {
                self.signaled_floor = self.signaled_floor.max(point);
                self.chain.pop_first();
            } else {
                break;
            }
        }
    }

    fn find_fence(&mut self, point: u64, timeline_reader: &SharedTimeline) -> Option<SyncFence> {
        self.sync_from_timeline(timeline_reader);
        self.prune_signaled();
        if matches!(timeline_reader.value(), Err(TimelineError::Failed)) && point > 0 {
            return Some(SyncFence::Points(vec![timeline_reader.point(point)]));
        }
        if point == 0 {
            if let Some(fence) = &self.binary {
                return Some(fence.clone());
            }
            if !self.chain.is_empty() {
                return Some(SyncFence::merge_all(self.chain.values().cloned()));
            }
            if self.signaled_floor > 0 {
                return Some(SyncFence::Signaled);
            }
            return None;
        }
        if point <= self.signaled_floor {
            return Some(SyncFence::Signaled);
        }
        let (&target_key, _) = self.chain.range(point..).next()?;
        let merged = SyncFence::merge_all(
            self.chain
                .range(..=target_key)
                .map(|(_, fence)| fence.clone()),
        );
        Some(merged)
    }
}

/// Linux DRM syncobj supporting both binary (`point == 0`) and timeline
/// (`point > 0`) semantics (`drivers/gpu/drm/drm_syncobj.c`).
pub(crate) struct DrmSyncObj {
    state: spin::Mutex<SyncObjState>,
    notify: Arc<Notify>,
    timeline: TimelineSource,
    timeline_reader: SharedTimeline,
    ino: u64,
}

impl DrmSyncObj {
    pub(crate) fn new(signaled: bool) -> Arc<Self> {
        let timeline = TimelineSource::new(0);
        let timeline_reader = timeline.reader();
        Arc::new(Self {
            state: spin::Mutex::new(SyncObjState {
                binary: signaled.then_some(SyncFence::Signaled),
                signaled_floor: 0,
                last_submitted: 0,
                chain: BTreeMap::new(),
            }),
            notify: Arc::new(Notify::new()),
            timeline,
            timeline_reader,
            ino: next_anon_ino(),
        })
    }

    /// Wraps an existing kernel [`TimelineSource`] as a Linux DRM syncobj so
    /// signals from either side wake waiters on both sides.
    pub(crate) fn from_timeline_source(timeline: TimelineSource) -> Arc<Self> {
        let timeline_reader = timeline.reader();
        let initial = timeline_reader.value().unwrap_or(0);
        Arc::new(Self {
            state: spin::Mutex::new(SyncObjState {
                binary: (initial > 0).then_some(SyncFence::Signaled),
                signaled_floor: initial,
                last_submitted: initial,
                chain: BTreeMap::new(),
            }),
            notify: Arc::new(Notify::new()),
            timeline,
            timeline_reader,
            ino: next_anon_ino(),
        })
    }

    pub(crate) fn timeline_source(&self) -> TimelineSource {
        self.timeline.clone()
    }

    pub(crate) fn timeline_notify(&self) -> Arc<Notify> {
        self.timeline_reader.notify()
    }

    pub(crate) fn reset(&self) {
        let mut state = self.state.lock();
        state.binary = None;
        state.signaled_floor = 0;
        state.last_submitted = 0;
        state.chain.clear();
        drop(state);
        self.notify.notify_all();
    }

    pub(crate) fn signal_binary(&self) {
        let mut state = self.state.lock();
        state.binary = Some(SyncFence::Signaled);
        drop(state);
        self.notify.notify_all();
    }

    pub(crate) fn timeline_signal(&self, point: u64) {
        let mut state = self.state.lock();
        if point == 0 {
            state.binary = Some(SyncFence::Signaled);
        } else {
            state.signaled_floor = state.signaled_floor.max(point);
            state.last_submitted = state.last_submitted.max(point);
            let floor = state.signaled_floor;
            state.chain.retain(|&k, _| k > floor);
        }
        drop(state);
        if point > 0 {
            let _ = self.timeline.signal(point);
        }
        self.notify.notify_all();
    }

    pub(crate) fn attach_point(&self, point: u64, fence: SyncFence) {
        let settled_status = (point > 0 && fence.is_signaled()).then(|| fence.status());
        let mut state = self.state.lock();
        if point == 0 {
            state.binary = Some(fence);
        } else {
            state.last_submitted = state.last_submitted.max(point);
            if point > state.signaled_floor {
                state
                    .chain
                    .entry(point)
                    .and_modify(|existing| *existing = SyncFence::merge(existing, &fence))
                    .or_insert(fence);
                state.prune_signaled();
            }
        }
        drop(state);
        if let Some(status) = settled_status {
            if status < 0 {
                self.timeline.fail();
            } else {
                let _ = self.timeline.signal(point);
            }
        }
        self.notify.notify_all();
    }

    pub(crate) fn find_fence(&self, point: u64) -> Option<SyncFence> {
        self.state.lock().find_fence(point, &self.timeline_reader)
    }

    pub(crate) fn query(&self, flags: u32) -> Result<u64, DrmError> {
        if (flags & !DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED) != 0 {
            return Err(DrmError::Invalid);
        }
        let mut state = self.state.lock();
        state.sync_from_timeline(&self.timeline_reader);
        state.prune_signaled();
        if (flags & DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED) != 0 {
            Ok(state.last_submitted)
        } else {
            Ok(state.signaled_floor)
        }
    }

    /// Evaluates whether `point` is immediately satisfied under `wait_available`,
    /// returning `Ok(true)` if ready, `Ok(false)` if pending, or `Err(Invalid)`
    /// when `require_submitted` is true and no fence exists for `point`.
    fn check_point(
        &self,
        point: u64,
        wait_available: bool,
        allow_unsubmitted: bool,
        fence_notifies: &mut Vec<Arc<Notify>>,
    ) -> Result<bool, DrmError> {
        match self.find_fence(point) {
            Some(fence) => {
                if wait_available || fence.is_signaled() {
                    Ok(true)
                } else {
                    fence_notifies.extend(fence.notifies());
                    Ok(false)
                }
            }
            None => {
                if allow_unsubmitted {
                    Ok(false)
                } else {
                    Err(DrmError::Invalid)
                }
            }
        }
    }

    /// Asynchronously awaits this syncobj reaching `point` (signaled, or
    /// available when `wait_available` is set) and then increments `eventfd`.
    pub(crate) async fn wait_and_signal_eventfd(
        self: Arc<Self>,
        point: u64,
        wait_available: bool,
        eventfd: EventFd,
    ) {
        loop {
            let obj_waiter = self.notify.waiter();
            let tl_notify = self.timeline_notify();
            let tl_waiter = tl_notify.waiter();
            let mut fence_notifies = Vec::new();
            if self
                .check_point(point, wait_available, true, &mut fence_notifies)
                .unwrap_or(false)
            {
                let _ = eventfd.write(1);
                return;
            }
            let mut waiters: Vec<(Arc<Notify>, NotifyWaiter)> =
                Vec::with_capacity(2 + fence_notifies.len());
            waiters.push((self.notify.clone(), obj_waiter));
            waiters.push((tl_notify, tl_waiter));
            for notify in fence_notifies {
                let waiter = notify.waiter();
                waiters.push((notify, waiter));
            }
            // Re-check after arming fence timeline waiters so a retirement
            // between `check_point` and arming cannot be missed.
            let mut scratch = Vec::new();
            if self
                .check_point(point, wait_available, true, &mut scratch)
                .unwrap_or(false)
            {
                let _ = eventfd.write(1);
                return;
            }
            poll_fn(|cx| {
                for (notify, waiter) in &mut waiters {
                    if notify.poll_notified(cx, waiter).is_ready() {
                        return Poll::Ready(());
                    }
                }
                Poll::Pending
            })
            .await;
        }
    }
}

/// Evaluates `DRM_IOCTL_SYNCOBJ_WAIT` / `DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT`
/// asynchronously against kernel timelines, monotonic deadlines, and Linux
/// signal delivery (`drivers/gpu/drm/drm_syncobj.c`).
pub(crate) async fn wait_syncobjs<DeadlineFut, SignalFut>(
    syncobjs: &[Arc<DrmSyncObj>],
    points: &[u64],
    flags: u32,
    mut deadline: DeadlineFut,
    mut signal: SignalFut,
    mut is_interrupted: impl FnMut() -> bool,
) -> Result<u32, DrmError>
where
    DeadlineFut: Future<Output = ()> + Unpin,
    SignalFut: Future<Output = ()> + Unpin,
{
    let allowed = DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL
        | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT
        | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE;
    if (flags & !allowed) != 0 {
        return Err(DrmError::Invalid);
    }
    if syncobjs.is_empty() {
        return Ok(0);
    }
    let wait_all = (flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL) != 0;
    let wait_for_submit = (flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT) != 0;
    let wait_available = (flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE) != 0;
    let allow_unsubmitted = wait_for_submit || wait_available;

    let evaluate = |fence_notifies: &mut Vec<Arc<Notify>>| -> Result<Option<u32>, DrmError> {
        let mut first_signaled = None;
        let mut ready_count = 0usize;
        for (idx, (obj, &point)) in syncobjs.iter().zip(points).enumerate() {
            if obj.check_point(point, wait_available, allow_unsubmitted, fence_notifies)? {
                ready_count += 1;
                if first_signaled.is_none() {
                    first_signaled = Some(idx as u32);
                }
            }
        }
        if wait_all {
            if ready_count == syncobjs.len() {
                return Ok(Some(0));
            }
        } else if let Some(idx) = first_signaled {
            return Ok(Some(idx));
        }
        Ok(None)
    };

    loop {
        // 1. Arm syncobj-level and cross-ABI timeline waiters before inspecting state.
        let mut waiters: Vec<(Arc<Notify>, NotifyWaiter)> = Vec::with_capacity(syncobjs.len() * 3);
        for obj in syncobjs {
            waiters.push((obj.notify.clone(), obj.notify.waiter()));
            let tl_notify = obj.timeline_notify();
            let tl_waiter = tl_notify.waiter();
            waiters.push((tl_notify, tl_waiter));
        }

        // 2. Inspect current state and gather active fence timeline notifies.
        let mut fence_notifies = Vec::new();
        if let Some(first) = evaluate(&mut fence_notifies)? {
            return Ok(first);
        }

        // 3. Arm fence timeline waiters before re-checking readiness.
        for notify in fence_notifies {
            let waiter = notify.waiter();
            waiters.push((notify, waiter));
        }

        // 4. Re-check readiness after all waiters are armed.
        let mut scratch = Vec::new();
        if let Some(first) = evaluate(&mut scratch)? {
            return Ok(first);
        }

        if is_interrupted() {
            return Err(DrmError::Interrupted);
        }

        // 5. Park until any waiter fires, the deadline expires, or a signal arrives.
        let woke = poll_fn(|cx| {
            for (notify, waiter) in &mut waiters {
                if notify.poll_notified(cx, waiter).is_ready() {
                    return Poll::Ready(WaitWake::StateChanged);
                }
            }
            if pin!(&mut signal).poll(cx).is_ready() {
                return Poll::Ready(WaitWake::Interrupted);
            }
            if pin!(&mut deadline).poll(cx).is_ready() {
                return Poll::Ready(WaitWake::TimedOut);
            }
            Poll::Pending
        })
        .await;

        match woke {
            WaitWake::StateChanged => continue,
            WaitWake::Interrupted => {
                // Re-check once: an already-completed fence wins over a racing signal.
                let mut scratch = Vec::new();
                if let Some(first) = evaluate(&mut scratch)? {
                    return Ok(first);
                }
                return Err(DrmError::Interrupted);
            }
            WaitWake::TimedOut => {
                // Already-completed fences win over an expired deadline.
                let mut scratch = Vec::new();
                if let Some(first) = evaluate(&mut scratch)? {
                    return Ok(first);
                }
                return Err(DrmError::TimedOut);
            }
        }
    }
}

enum WaitWake {
    StateChanged,
    TimedOut,
    Interrupted,
}

/// Ownership lease stored inside [`SharedDeviceMapping`] for a host-visible
/// `VIRTGPU_BLOB_MEM_HOST3D` aperture mapping.
struct BlobMappingLease {
    _session: Arc<GpuSession>,
    _blob: GpuBlob,
    _mapping: BlobMapping,
}

fn drop_blob_mapping_lease(ptr: NonNull<()>) {
    // SAFETY: `ptr` was allocated by `Box::into_raw(Box::new(BlobMappingLease { .. }))`
    // in `DrmBlobObject::ensure_device_mapping` and is released exactly once
    // when the final `SharedDeviceMapping` reference drops after TLB shootdown.
    unsafe {
        drop(Box::from_raw(ptr.cast::<BlobMappingLease>().as_ptr()));
    }
}

/// Ownership lease stored inside [`SharedDeviceMapping`] for a guest-RAM
/// (`VIRTGPU_BLOB_MEM_GUEST` / `VIRTGPU_BLOB_MEM_HOST3D_GUEST`) blob.
struct GuestBufferLease {
    _session: Arc<GpuSession>,
    _blob: GpuBlob,
    _buffer: Buffer,
}

fn drop_guest_buffer_lease(ptr: NonNull<()>) {
    // SAFETY: `ptr` was allocated by `Box::into_raw(Box::new(GuestBufferLease { .. }))`
    // in `DrmBlobObject::ensure_device_mapping` and is released exactly once
    // when the final `SharedDeviceMapping` reference drops after TLB shootdown.
    unsafe {
        drop(Box::from_raw(ptr.cast::<GuestBufferLease>().as_ptr()));
    }
}

/// One DRM buffer object shared across GEM handles, exported PRIME `dma-buf`
/// descriptors, and active `MAP_SHARED` mappings.
pub(crate) struct DrmBlobObject {
    session: Arc<GpuSession>,
    blob: GpuBlob,
    blob_mem: u32,
    guest_backing: Option<Buffer>,
    map_lock: RawMutex,
    device_mapping: spin::Mutex<Option<Weak<SharedDeviceMapping>>>,
    last_fence: spin::Mutex<Option<SyncFence>>,
}

impl DrmBlobObject {
    fn aligned_size(&self) -> u64 {
        self.blob.size().next_multiple_of(PhysFrame::SIZE as u64)
    }

    async fn ensure_device_mapping(&self) -> Result<Arc<SharedDeviceMapping>, DrmError> {
        if let Some(existing) = self.device_mapping.lock().as_ref().and_then(Weak::upgrade) {
            return Ok(existing);
        }
        let _guard = self.map_lock.lock().await;
        if let Some(existing) = self.device_mapping.lock().as_ref().and_then(Weak::upgrade) {
            return Ok(existing);
        }

        let shared = if let Some(buffer) = &self.guest_backing {
            let physical = buffer.physical();
            let region = DeviceRegion {
                physical,
                attributes: DeviceRegionAttributes::PREFETCHABLE_MEMORY,
            };
            let alias = NonNull::new(buffer.kernel_alias().raw() as *mut u8);
            let lease = Box::new(GuestBufferLease {
                _session: self.session.clone(),
                _blob: self.blob.clone(),
                _buffer: buffer.clone(),
            });
            let ptr = NonNull::new(Box::into_raw(lease).cast::<()>())
                .expect("Box::into_raw is never null");
            // SAFETY: `region` covers the pinned `Buffer`'s physical frames,
            // `alias` is its valid kernel alias, and `GuestBufferLease` keeps
            // the `Buffer` pinned until the last `SharedDeviceMapping` drops.
            Arc::new(unsafe {
                SharedDeviceMapping::new(region, alias, ptr, drop_guest_buffer_lease)
            })
        } else {
            if !self.blob.usage().contains(BlobUsage::MAPPABLE) {
                return Err(DrmError::Invalid);
            }
            let mapping = self.blob.map().await.map_err(map_gpu_error)?;
            let region = mapping.region();
            let lease = Box::new(BlobMappingLease {
                _session: self.session.clone(),
                _blob: self.blob.clone(),
                _mapping: mapping,
            });
            let ptr = NonNull::new(Box::into_raw(lease).cast::<()>())
                .expect("Box::into_raw is never null");
            // SAFETY: `region` is the host-visible PCI aperture range returned
            // by `virtio-gpu` `RESOURCE_MAP_BLOB`; `BlobMappingLease` keeps the
            // `BlobMapping`, `GpuBlob`, and `GpuSession` alive until the last
            // `SharedDeviceMapping` drops (after TLB shootdown).
            Arc::new(unsafe {
                SharedDeviceMapping::new(region, None, ptr, drop_blob_mapping_lease)
            })
        };

        *self.device_mapping.lock() = Some(Arc::downgrade(&shared));
        Ok(shared)
    }

    fn export_sync_file(&self) -> Arc<DrmSyncFile> {
        let fence = self
            .last_fence
            .lock()
            .clone()
            .unwrap_or(SyncFence::Signaled);
        DrmSyncFile::new("virtio_gpu_dmabuf", fence)
    }

    fn import_sync_file(&self, sync_file: &DrmSyncFile) -> ExportedFence {
        let mut last = self.last_fence.lock();
        let merged = match last.as_ref() {
            Some(existing) => SyncFence::merge(existing, &sync_file.fence),
            None => sync_file.fence.clone(),
        };
        *last = Some(merged.clone());
        drop(last);
        let exported = merged.prepare_export_timeline();
        self.blob.set_implicit_fence(exported.timeline().clone());
        exported
    }

    fn poll_state(&self) -> DrmPollState {
        let fence = self.last_fence.lock().clone();
        match fence {
            Some(fence) if !fence.is_signaled() => DrmPollState {
                ready_mask: 0,
                notifies: fence.notifies(),
            },
            _ => DrmPollState {
                ready_mask: READY_IN,
                notifies: Vec::new(),
            },
        }
    }
}

/// Exported PRIME `dma-buf` file descriptor.
pub(crate) struct DrmDmaBuf {
    blob: Arc<DrmBlobObject>,
    ino: u64,
}

impl DrmDmaBuf {
    pub(crate) fn new(blob: Arc<DrmBlobObject>) -> Arc<Self> {
        Arc::new(Self {
            blob,
            ino: next_anon_ino(),
        })
    }

    pub(crate) fn export_sync_file(&self) -> Arc<DrmSyncFile> {
        self.blob.export_sync_file()
    }

    pub(crate) fn import_sync_file(&self, sync_file: &DrmSyncFile) -> ExportedFence {
        self.blob.import_sync_file(sync_file)
    }

    /// Exports a presentation-only [`GpuBuffer`] retaining this `dma-buf`'s
    /// underlying GPU blob without granting command submission or CPU mapping.
    pub(crate) fn export_gpu_buffer(&self) -> Result<GpuBuffer, DrmError> {
        self.blob.blob.export_buffer().map_err(map_gpu_error)
    }

    pub(crate) fn poll_state(&self) -> DrmPollState {
        self.blob.poll_state()
    }

    pub(crate) async fn prepare_mmap(
        &self,
        offset: u64,
        length: u64,
        access: PageFlags,
        is_shared: bool,
    ) -> Result<DrmDeviceMap, DrmError> {
        if !is_shared || access.contains(PageFlags::EXECUTE) {
            return Err(DrmError::Invalid);
        }
        let end = offset.checked_add(length).ok_or(DrmError::Invalid)?;
        if end > self.blob.aligned_size() {
            return Err(DrmError::Invalid);
        }
        let mapping = self.blob.ensure_device_mapping().await?;
        if end > mapping.region().physical.bytes {
            return Err(DrmError::Invalid);
        }
        Ok(DrmDeviceMap { mapping, offset })
    }
}

struct GemEntry {
    blob: Arc<DrmBlobObject>,
    mmap_offset: u64,
}

struct GemTable {
    next_handle: u32,
    next_mmap_offset: u64,
    handles: BTreeMap<u32, GemEntry>,
}

impl GemTable {
    fn new() -> Self {
        Self {
            next_handle: 1,
            next_mmap_offset: DRM_MMAP_OFFSET_BASE,
            handles: BTreeMap::new(),
        }
    }

    fn insert(&mut self, blob: Arc<DrmBlobObject>) -> Result<u32, DrmError> {
        let aligned = blob.aligned_size();
        let mmap_offset = self.next_mmap_offset;
        let next_offset = mmap_offset.checked_add(aligned).ok_or(DrmError::NoSpace)?;
        let handle = self.next_handle;
        self.next_handle = self.next_handle.checked_add(1).ok_or(DrmError::NoSpace)?;
        self.next_mmap_offset = next_offset;
        self.handles.insert(handle, GemEntry { blob, mmap_offset });
        Ok(handle)
    }

    fn find_by_mmap_offset(&self, offset: u64, length: u64) -> Option<(Arc<DrmBlobObject>, u64)> {
        let req_end = offset.checked_add(length)?;
        for entry in self.handles.values() {
            let start = entry.mmap_offset;
            let end = start.checked_add(entry.blob.aligned_size())?;
            if offset >= start && req_end <= end {
                return Some((entry.blob.clone(), offset - start));
            }
        }
        None
    }
}

struct SyncObjTable {
    next_handle: u32,
    handles: BTreeMap<u32, Arc<DrmSyncObj>>,
}

impl SyncObjTable {
    fn new() -> Self {
        Self {
            next_handle: 1,
            handles: BTreeMap::new(),
        }
    }

    fn insert(&mut self, obj: Arc<DrmSyncObj>) -> Result<u32, DrmError> {
        let handle = self.next_handle;
        self.next_handle = self.next_handle.checked_add(1).ok_or(DrmError::NoSpace)?;
        self.handles.insert(handle, obj);
        Ok(handle)
    }
}

struct RingGate {
    lock: RawMutex,
    next_fence: AtomicU64,
}

impl RingGate {
    const fn new() -> Self {
        Self {
            lock: RawMutex::new(),
            next_fence: AtomicU64::new(0),
        }
    }
}

/// One open `/dev/dri/renderD128` file description.
pub(crate) struct DrmRenderNode {
    session: Arc<GpuSession>,
    context_init_lock: RawMutex,
    context: spin::Mutex<Option<GpuContext>>,
    ring_gates: Box<[RingGate]>,
    gems: spin::Mutex<GemTable>,
    syncobjs: spin::Mutex<SyncObjTable>,
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
}

impl DrmRenderNode {
    pub(crate) fn new(
        session: GpuSession,
        dev: u64,
        ino: u64,
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> Arc<Self> {
        let ring_gates: Vec<RingGate> = (0..MAX_RINGS).map(|_| RingGate::new()).collect();
        Arc::new(Self {
            session: Arc::new(session),
            context_init_lock: RawMutex::new(),
            context: spin::Mutex::new(None),
            ring_gates: ring_gates.into_boxed_slice(),
            gems: spin::Mutex::new(GemTable::new()),
            syncobjs: spin::Mutex::new(SyncObjTable::new()),
            dev,
            ino,
            uid,
            gid,
            mode,
        })
    }

    pub(crate) fn version(&self) -> DrmVersionInfo {
        DrmVersionInfo {
            major: 0,
            minor: 1,
            patchlevel: 0,
            name: "virtio_gpu",
            date: "0",
            desc: "virtio GPU",
        }
    }

    pub(crate) fn get_cap(&self, capability: u64) -> Result<u64, DrmError> {
        match capability {
            DRM_CAP_DUMB_BUFFER => Ok(0),
            DRM_CAP_VBLANK_HIGH_CRTC => Ok(0),
            DRM_CAP_DUMB_PREFERRED_DEPTH => Ok(24),
            DRM_CAP_DUMB_PREFER_SHADOW => Ok(0),
            DRM_CAP_PRIME => Ok(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT),
            DRM_CAP_TIMESTAMP_MONOTONIC => Ok(1),
            DRM_CAP_ASYNC_PAGE_FLIP => Ok(0),
            DRM_CAP_CURSOR_WIDTH => Ok(64),
            DRM_CAP_CURSOR_HEIGHT => Ok(64),
            DRM_CAP_ADDFB2_MODIFIERS => Ok(0),
            DRM_CAP_PAGE_FLIP_TARGET => Ok(0),
            DRM_CAP_CRTC_IN_VBLANK_EVENT => Ok(0),
            DRM_CAP_SYNCOBJ => Ok(1),
            DRM_CAP_SYNCOBJ_TIMELINE => Ok(1),
            DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP => Ok(0),
            _ => Err(DrmError::Invalid),
        }
    }

    pub(crate) async fn getparam(&self, param: u64) -> Result<u32, DrmError> {
        let caps = self.session.capabilities();
        match param {
            VIRTGPU_PARAM_3D_FEATURES => Ok(u32::from(caps.renders)),
            VIRTGPU_PARAM_CAPSET_QUERY_FIX => Ok(1),
            VIRTGPU_PARAM_RESOURCE_BLOB => Ok(u32::from(caps.blobs)),
            VIRTGPU_PARAM_HOST_VISIBLE => Ok(u32::from(caps.host_visible)),
            VIRTGPU_PARAM_CROSS_DEVICE => Ok(u32::from(caps.cross_device)),
            VIRTGPU_PARAM_CONTEXT_INIT => Ok(u32::from(caps.context_init)),
            VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS => {
                let capsets = self.session.capsets().await.map_err(map_gpu_error)?;
                let mut mask = 0u32;
                for info in capsets.iter() {
                    if let Some(bit) = 1u32.checked_shl(info.id.raw()) {
                        mask |= bit;
                    }
                }
                Ok(mask)
            }
            VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME => Ok(1),
            VIRTGPU_PARAM_BLOB_ALIGNMENT => Ok(caps.blob_alignment.map_or(0, NonZeroU32::get)),
            _ => Err(DrmError::Invalid),
        }
    }

    pub(crate) async fn get_caps(
        &self,
        cap_set_id: u32,
        cap_set_ver: u32,
        max_size: usize,
    ) -> Result<Vec<u8>, DrmError> {
        let mut bytes = self
            .session
            .capset(CapsetId::new(cap_set_id), cap_set_ver)
            .await
            .map_err(map_gpu_error)?;
        if bytes.len() > max_size {
            bytes.truncate(max_size);
        }
        Ok(bytes)
    }

    pub(crate) async fn context_init(
        &self,
        params: Vec<DrmContextInitParam>,
    ) -> Result<(), DrmError> {
        let _guard = self.context_init_lock.lock().await;
        if self.context.lock().is_some() {
            return Err(DrmError::Invalid);
        }

        let mut capset_id: Option<u32> = None;
        let mut num_rings: Option<u32> = None;
        let mut debug_name = ContextName::default();

        for param in params {
            match param {
                DrmContextInitParam::CapsetId(id) => {
                    if capset_id.is_some() {
                        return Err(DrmError::Invalid);
                    }
                    capset_id = Some(id);
                }
                DrmContextInitParam::NumRings(rings) => {
                    if num_rings.is_some() {
                        return Err(DrmError::Invalid);
                    }
                    num_rings = Some(rings);
                }
                DrmContextInitParam::PollRingsMask(mask) => {
                    // Explicit fence polling rings are not used when
                    // `POLL_RINGS_MASK == 0`; non-zero masks are accepted as
                    // no-op hints because virtio-gpu retires fences via IRQ.
                    let _ = mask;
                }
                DrmContextInitParam::DebugName(name) => {
                    debug_name.clear();
                    for ch in name.chars() {
                        if debug_name.try_push(ch).is_err() {
                            break;
                        }
                    }
                }
            }
        }

        let capset = match capset_id {
            Some(id) if id != 0 => CapsetId::new(id),
            _ => self.default_capset().await?,
        };
        let rings_raw = num_rings.unwrap_or(1);
        let rings = u8::try_from(rings_raw)
            .ok()
            .and_then(RingCount::new)
            .ok_or(DrmError::Invalid)?;

        let context = self
            .session
            .create_context(capset, rings, debug_name)
            .await
            .map_err(map_gpu_error)?;

        // Attach any blobs that were imported before `CONTEXT_INIT`.
        let pre_imported: Vec<GpuBlob> = self
            .gems
            .lock()
            .handles
            .values()
            .map(|entry| entry.blob.blob.clone())
            .collect();
        for blob in pre_imported {
            let _ = context.attach(&blob).await;
        }

        *self.context.lock() = Some(context);
        Ok(())
    }

    async fn default_capset(&self) -> Result<CapsetId, DrmError> {
        let capsets = self.session.capsets().await.map_err(map_gpu_error)?;
        if let Some(venus) = capsets.iter().find(|c| c.id == CapsetId::VENUS) {
            return Ok(venus.id);
        }
        capsets
            .iter()
            .next()
            .map(|c| c.id)
            .ok_or(DrmError::NoDevice)
    }

    async fn ensure_context(&self) -> Result<GpuContext, DrmError> {
        if let Some(ctx) = self.context.lock().clone() {
            return Ok(ctx);
        }
        let _guard = self.context_init_lock.lock().await;
        if let Some(ctx) = self.context.lock().clone() {
            return Ok(ctx);
        }
        let capset = self.default_capset().await?;
        let context = self
            .session
            .create_context(capset, RingCount::ONE, ContextName::default())
            .await
            .map_err(map_gpu_error)?;
        *self.context.lock() = Some(context.clone());
        Ok(context)
    }

    fn build_submit_commands(command: &[u8]) -> Result<SubmitCommands, DrmError> {
        if command.len() <= MAX_EXECUTE_BYTES {
            let mut inline = InlineCommands::new();
            inline
                .try_extend_from_slice(command)
                .map_err(|_| DrmError::Invalid)?;
            Ok(SubmitCommands::Inline(inline))
        } else {
            let buffer = Buffer::pinned(command.len() as u64).map_err(|_| DrmError::OutOfMemory)?;
            let dst = buffer.kernel_alias().raw() as *mut u8;
            // SAFETY: `buffer` is freshly allocated with at least `command.len()`
            // writable bytes and is exclusively owned here, so `dst` does not
            // overlap `command`.
            unsafe {
                core::ptr::copy_nonoverlapping(command.as_ptr(), dst, command.len());
            }
            let physical = buffer.physical();
            Ok(SubmitCommands::Pages {
                buffer,
                range: PhysicalRange {
                    start: physical.start,
                    bytes: command.len() as u64,
                },
            })
        }
    }

    pub(crate) async fn create_blob(
        &self,
        request: DrmBlobCreateRequest,
    ) -> Result<DrmBlobCreateResponse, DrmError> {
        if request.size == 0 {
            return Err(DrmError::Invalid);
        }
        let memory = match request.blob_mem {
            VIRTGPU_BLOB_MEM_GUEST => BlobMemory::Guest,
            VIRTGPU_BLOB_MEM_HOST3D => BlobMemory::Host3d,
            VIRTGPU_BLOB_MEM_HOST3D_GUEST => BlobMemory::Host3dGuest,
            _ => return Err(DrmError::Invalid),
        };
        let valid_flags = VIRTGPU_BLOB_FLAG_USE_MAPPABLE
            | VIRTGPU_BLOB_FLAG_USE_SHAREABLE
            | VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE;
        if (request.blob_flags & !valid_flags) != 0 {
            return Err(DrmError::Invalid);
        }
        let mut usage = BlobUsage::empty();
        if (request.blob_flags & VIRTGPU_BLOB_FLAG_USE_MAPPABLE) != 0 {
            usage |= BlobUsage::MAPPABLE;
        }
        if (request.blob_flags & VIRTGPU_BLOB_FLAG_USE_SHAREABLE) != 0 {
            usage |= BlobUsage::SHAREABLE;
        }
        if (request.blob_flags & VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE) != 0 {
            usage |= BlobUsage::CROSS_DEVICE;
        }
        if let Some(alignment) = self.session.capabilities().blob_alignment
            && !request.size.is_multiple_of(u64::from(alignment.get()))
        {
            return Err(DrmError::Invalid);
        }

        let context = self.ensure_context().await?;

        // Linux `virtio_gpu_resource_create_blob_ioctl` submits any inline
        // creation command stream on ring 0 before creating the blob resource.
        if !request.cmd.is_empty() {
            let commands = Self::build_submit_commands(&request.cmd)?;
            let _gate = self.ring_gates[0].lock.lock().await;
            context
                .submit(0, commands, None)
                .await
                .map_err(map_gpu_error)?;
        }

        let guest_backing = match memory {
            BlobMemory::Guest | BlobMemory::Host3dGuest => {
                Some(Buffer::pinned(request.size).map_err(|_| DrmError::OutOfMemory)?)
            }
            BlobMemory::Host3d => None,
        };

        let blob = self
            .session
            .create_blob(
                &context,
                BlobCreate {
                    memory,
                    usage,
                    size: request.size,
                    blob_id: request.blob_id,
                    backing: guest_backing.clone(),
                },
            )
            .await
            .map_err(map_gpu_error)?;

        context.attach(&blob).await.map_err(map_gpu_error)?;

        let res_handle = blob.id().raw();
        let object = Arc::new(DrmBlobObject {
            session: self.session.clone(),
            blob,
            blob_mem: request.blob_mem,
            guest_backing,
            map_lock: RawMutex::new(),
            device_mapping: spin::Mutex::new(None),
            last_fence: spin::Mutex::new(None),
        });
        let bo_handle = self.gems.lock().insert(object)?;
        Ok(DrmBlobCreateResponse {
            bo_handle,
            res_handle,
        })
    }

    pub(crate) fn resource_info(&self, bo_handle: u32) -> Result<DrmResourceInfo, DrmError> {
        let gems = self.gems.lock();
        let entry = gems.handles.get(&bo_handle).ok_or(DrmError::NoEntry)?;
        Ok(DrmResourceInfo {
            res_handle: entry.blob.blob.id().raw(),
            size: u32::try_from(entry.blob.blob.size()).unwrap_or(u32::MAX),
            blob_mem: entry.blob.blob_mem,
        })
    }

    pub(crate) fn gem_close(&self, handle: u32) -> Result<(), DrmError> {
        self.gems
            .lock()
            .handles
            .remove(&handle)
            .map(|_| ())
            .ok_or(DrmError::Invalid)
    }

    pub(crate) fn map_offset(&self, handle: u32) -> Result<u64, DrmError> {
        let gems = self.gems.lock();
        let entry = gems.handles.get(&handle).ok_or(DrmError::NoEntry)?;
        Ok(entry.mmap_offset)
    }

    pub(crate) async fn prepare_mmap(
        &self,
        offset: u64,
        length: u64,
        access: PageFlags,
        is_shared: bool,
    ) -> Result<DrmDeviceMap, DrmError> {
        if !is_shared || access.contains(PageFlags::EXECUTE) {
            return Err(DrmError::Invalid);
        }
        let (blob, rel_offset) = self
            .gems
            .lock()
            .find_by_mmap_offset(offset, length)
            .ok_or(DrmError::Invalid)?;
        let mapping = blob.ensure_device_mapping().await?;
        let end = rel_offset.checked_add(length).ok_or(DrmError::Invalid)?;
        if end > mapping.region().physical.bytes {
            return Err(DrmError::Invalid);
        }
        Ok(DrmDeviceMap {
            mapping,
            offset: rel_offset,
        })
    }

    pub(crate) async fn wait_bo(&self, handle: u32, flags: u32) -> Result<(), DrmError> {
        if (flags & !VIRTGPU_WAIT_NOWAIT) != 0 {
            return Err(DrmError::Invalid);
        }
        let blob = {
            let gems = self.gems.lock();
            gems.handles
                .get(&handle)
                .ok_or(DrmError::NoEntry)?
                .blob
                .clone()
        };
        let fence = blob.last_fence.lock().clone();
        if let Some(fence) = fence {
            if (flags & VIRTGPU_WAIT_NOWAIT) != 0 {
                if !fence.is_signaled() {
                    return Err(DrmError::Busy);
                }
            } else {
                fence.wait().await;
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the decoded DRM_IOCTL_VIRTGPU_EXECBUFFER fields directly"
    )]
    pub(crate) async fn execbuffer(
        &self,
        flags: u32,
        ring_idx: u32,
        command: Vec<u8>,
        bo_handles: Vec<u32>,
        in_syncobjs: Vec<DrmExecbufferSyncobj>,
        out_syncobjs: Vec<DrmExecbufferSyncobj>,
        in_fence_file: Option<Arc<DrmSyncFile>>,
        want_out_fence: bool,
    ) -> Result<Option<Arc<DrmSyncFile>>, DrmError> {
        let context = self.ensure_context().await?;
        let ring = if (flags & VIRTGPU_EXECBUF_RING_IDX) != 0 {
            let ring = u8::try_from(ring_idx).map_err(|_| DrmError::Invalid)?;
            if u32::from(ring) >= u32::from(context.rings().get()) {
                return Err(DrmError::Invalid);
            }
            ring
        } else {
            0
        };

        // Resolve all BO handles up front.
        let bos = {
            let gems = self.gems.lock();
            let mut list = Vec::with_capacity(bo_handles.len());
            for handle in bo_handles {
                let entry = gems.handles.get(&handle).ok_or(DrmError::NoEntry)?;
                list.push(entry.blob.clone());
            }
            list
        };

        // Resolve and snapshot all input and output syncobjs up front.
        let (in_fences, out_targets) = {
            let table = self.syncobjs.lock();
            let mut in_fences = Vec::with_capacity(in_syncobjs.len());
            let mut to_reset = Vec::new();
            for entry in &in_syncobjs {
                if (entry.flags & !VIRTGPU_EXECBUF_SYNCOBJ_RESET) != 0 {
                    return Err(DrmError::Invalid);
                }
                let obj = table
                    .handles
                    .get(&entry.handle)
                    .ok_or(DrmError::NoEntry)?
                    .clone();
                if let Some(fence) = obj.find_fence(entry.point) {
                    in_fences.push(fence);
                }
                if (entry.flags & VIRTGPU_EXECBUF_SYNCOBJ_RESET) != 0 {
                    to_reset.push(obj);
                }
            }
            let mut out_targets = Vec::with_capacity(out_syncobjs.len());
            for entry in &out_syncobjs {
                if entry.flags != 0 {
                    return Err(DrmError::Invalid);
                }
                let obj = table
                    .handles
                    .get(&entry.handle)
                    .ok_or(DrmError::NoEntry)?
                    .clone();
                out_targets.push((obj, entry.point));
            }
            drop(table);
            for obj in to_reset {
                obj.reset();
            }
            (in_fences, out_targets)
        };

        // Wait on explicit input dependencies before enqueueing to the renderer.
        for fence in &in_fences {
            fence.wait().await;
        }
        if let Some(in_file) = in_fence_file {
            in_file.fence.wait().await;
        }

        let needs_fence = !out_targets.is_empty() || want_out_fence || !bos.is_empty();
        if command.is_empty() && !needs_fence {
            return Ok(None);
        }

        let commands = Self::build_submit_commands(&command)?;
        let out_fence = {
            let gate = &self.ring_gates[usize::from(ring)];
            let _lease = gate.lock.lock().await;
            if needs_fence {
                let current = gate.next_fence.load(Ordering::Relaxed);
                let fence_val = current.checked_add(1).ok_or(DrmError::NoSpace)?;
                let fence_id = FenceId::new(fence_val);
                let source = TimelineSource::new(0);
                let reader = source.reader();
                let mut signals = Vec::with_capacity(1 + out_targets.len());
                signals.push(CompletionSignal { source, value: 1 });
                for (obj, point) in &out_targets {
                    if *point > 0 {
                        signals.push(CompletionSignal {
                            source: obj.timeline_source(),
                            value: *point,
                        });
                    }
                }
                let completion = SubmitCompletion {
                    fence: fence_id,
                    signals,
                };
                context
                    .submit(ring, commands, Some(completion))
                    .await
                    .map_err(map_gpu_error)?;
                gate.next_fence.store(fence_val, Ordering::Relaxed);
                Some((SyncFence::Points(vec![reader.point(1)]), reader))
            } else {
                context
                    .submit(ring, commands, None)
                    .await
                    .map_err(map_gpu_error)?;
                None
            }
        };

        if let Some((fence, reader)) = out_fence {
            for (obj, point) in out_targets {
                obj.attach_point(point, fence.clone());
            }
            for bo in bos {
                *bo.last_fence.lock() = Some(fence.clone());
                bo.blob.set_implicit_fence(reader.clone());
            }
            if want_out_fence {
                return Ok(Some(DrmSyncFile::new("virtio_gpu", fence)));
            }
        }
        Ok(None)
    }

    pub(crate) fn prime_handle_to_fd(&self, handle: u32) -> Result<Arc<DrmDmaBuf>, DrmError> {
        let gems = self.gems.lock();
        let entry = gems.handles.get(&handle).ok_or(DrmError::NoEntry)?;
        Ok(DrmDmaBuf::new(entry.blob.clone()))
    }

    /// Imports a PRIME `dma-buf` into this DRM render node's GEM handle table.
    ///
    /// Preserves per-DRM-fd GEM handle identity on re-import (matching Linux
    /// `drm_gem_prime_fd_to_handle` / `drm_prime_lookup_buf_handle`): if this
    /// open render node already holds a GEM handle for the same underlying
    /// buffer object, that handle is returned unchanged without creating a
    /// duplicate entry.
    pub(crate) async fn prime_fd_to_handle(&self, dmabuf: &DrmDmaBuf) -> Result<u32, DrmError> {
        {
            let gems = self.gems.lock();
            if let Some((&existing, _)) = gems
                .handles
                .iter()
                .find(|(_, entry)| Arc::ptr_eq(&entry.blob, &dmabuf.blob))
            {
                return Ok(existing);
            }
        }

        // Attach cross-session shareable blobs to this node's context if one
        // is already initialized so commands can reference its resource ID.
        if let Some(context) = self.context.lock().clone()
            && dmabuf.blob.blob.session() != self.session.id()
        {
            context
                .attach(&dmabuf.blob.blob)
                .await
                .map_err(map_gpu_error)?;
        }

        let mut gems = self.gems.lock();
        if let Some((&existing, _)) = gems
            .handles
            .iter()
            .find(|(_, entry)| Arc::ptr_eq(&entry.blob, &dmabuf.blob))
        {
            return Ok(existing);
        }
        gems.insert(dmabuf.blob.clone())
    }

    pub(crate) fn syncobj_create(&self, flags: u32) -> Result<u32, DrmError> {
        if (flags & !DRM_SYNCOBJ_CREATE_SIGNALED) != 0 {
            return Err(DrmError::Invalid);
        }
        let obj = DrmSyncObj::new((flags & DRM_SYNCOBJ_CREATE_SIGNALED) != 0);
        self.syncobjs.lock().insert(obj)
    }

    pub(crate) fn syncobj_destroy(&self, handle: u32) -> Result<(), DrmError> {
        self.syncobjs
            .lock()
            .handles
            .remove(&handle)
            .map(|_| ())
            .ok_or(DrmError::Invalid)
    }

    pub(crate) fn syncobj_get(&self, handle: u32) -> Result<Arc<DrmSyncObj>, DrmError> {
        self.syncobjs
            .lock()
            .handles
            .get(&handle)
            .cloned()
            .ok_or(DrmError::NoEntry)
    }

    pub(crate) fn syncobj_get_many(
        &self,
        handles: &[u32],
    ) -> Result<Vec<Arc<DrmSyncObj>>, DrmError> {
        let table = self.syncobjs.lock();
        let mut out = Vec::with_capacity(handles.len());
        for &handle in handles {
            out.push(
                table
                    .handles
                    .get(&handle)
                    .cloned()
                    .ok_or(DrmError::NoEntry)?,
            );
        }
        Ok(out)
    }

    pub(crate) fn syncobj_handle_to_fd(&self, handle: u32, flags: u32) -> Result<DrmFd, DrmError> {
        if (flags & !DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE) != 0 {
            return Err(DrmError::Invalid);
        }
        let obj = self.syncobj_get(handle)?;
        if (flags & DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE) != 0 {
            let fence = obj.find_fence(0).ok_or(DrmError::Invalid)?;
            Ok(DrmFd::SyncFile(DrmSyncFile::new(
                "virtio_gpu_syncobj",
                fence,
            )))
        } else {
            Ok(DrmFd::SyncObj(obj))
        }
    }

    pub(crate) fn syncobj_fd_to_handle(
        &self,
        handle: u32,
        flags: u32,
        source: &DrmFd,
    ) -> Result<u32, DrmError> {
        if (flags & !DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE) != 0 {
            return Err(DrmError::Invalid);
        }
        if (flags & DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE) != 0 {
            let sync_file = source.as_sync_file()?;
            let obj = self.syncobj_get(handle)?;
            obj.attach_point(0, sync_file.fence());
            Ok(handle)
        } else {
            let DrmFd::SyncObj(obj) = source else {
                return Err(DrmError::Invalid);
            };
            self.syncobjs.lock().insert(obj.clone())
        }
    }

    pub(crate) fn syncobj_reset(&self, handles: &[u32]) -> Result<(), DrmError> {
        let objs = self.syncobj_get_many(handles)?;
        for obj in objs {
            obj.reset();
        }
        Ok(())
    }

    pub(crate) fn syncobj_signal(&self, handles: &[u32]) -> Result<(), DrmError> {
        let objs = self.syncobj_get_many(handles)?;
        for obj in objs {
            obj.signal_binary();
        }
        Ok(())
    }

    pub(crate) fn syncobj_timeline_signal(
        &self,
        handles: &[u32],
        points: &[u64],
    ) -> Result<(), DrmError> {
        let objs = self.syncobj_get_many(handles)?;
        for (obj, &point) in objs.into_iter().zip(points) {
            obj.timeline_signal(point);
        }
        Ok(())
    }

    pub(crate) fn syncobj_query(&self, handles: &[u32], flags: u32) -> Result<Vec<u64>, DrmError> {
        let objs = self.syncobj_get_many(handles)?;
        let mut out = Vec::with_capacity(objs.len());
        for obj in objs {
            out.push(obj.query(flags)?);
        }
        Ok(out)
    }

    pub(crate) fn syncobj_transfer(
        &self,
        src_handle: u32,
        dst_handle: u32,
        src_point: u64,
        dst_point: u64,
        flags: u32,
    ) -> Result<Option<(Arc<DrmSyncObj>, u64, SyncFence)>, DrmError> {
        let allowed =
            DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE;
        if (flags & !allowed) != 0 {
            return Err(DrmError::Invalid);
        }
        let (src, dst) = {
            let table = self.syncobjs.lock();
            let src = table
                .handles
                .get(&src_handle)
                .cloned()
                .ok_or(DrmError::NoEntry)?;
            let dst = table
                .handles
                .get(&dst_handle)
                .cloned()
                .ok_or(DrmError::NoEntry)?;
            (src, dst)
        };
        let fence = src.find_fence(src_point).ok_or(DrmError::Invalid)?;
        let pending = (dst_point > 0 && !fence.is_signaled())
            .then(|| (dst.clone(), dst_point, fence.clone()));
        dst.attach_point(dst_point, fence);
        Ok(pending)
    }
}

/// Forwards a transferred pending `fence` into `dst`'s cross-ABI timeline at
/// `point` once `fence` settles.
pub(crate) async fn forward_fence_to_syncobj(dst: Arc<DrmSyncObj>, point: u64, fence: SyncFence) {
    fence.wait().await;
    if fence.status() < 0 {
        dst.timeline.fail();
    } else {
        let _ = dst.timeline.signal(point);
    }
    dst.notify.notify_all();
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use core::future::{pending, ready};
    use core::num::NonZeroU64;
    use core::pin::pin;
    use futures::channel::oneshot;
    use futures_lite::future::{block_on, poll_once};
    use helios_hal::display::{
        BlobId, BlobRequest, CapsetInfo, CapsetList, CommandStream, ContextId, Gpu3d,
        Gpu3dCapabilities, Gpu3dError, Gpu3dResult, RingIndex, Submission,
    };
    use helios_linux::syscall::{
        Credentials, DRM_CAP_PRIME, DRM_CAP_SYNCOBJ, DRM_CAP_SYNCOBJ_TIMELINE,
        DRM_CAP_TIMESTAMP_MONOTONIC, DRM_PRIME_CAP_EXPORT, DRM_PRIME_CAP_IMPORT,
        DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL,
        DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT, OpenRequest,
        VIRTGPU_BLOB_FLAG_USE_MAPPABLE, VIRTGPU_BLOB_FLAG_USE_SHAREABLE, VIRTGPU_BLOB_MEM_HOST3D,
        VIRTGPU_EXECBUF_RING_IDX, VIRTGPU_EXECBUF_SYNCOBJ_RESET, VIRTGPU_PARAM_3D_FEATURES,
        VIRTGPU_PARAM_BLOB_ALIGNMENT, VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS,
    };
    use std::sync::Mutex as StdMutex;

    use crate::gpu::{Gpu3dService, gpu3d_channels, serve_control, serve_submit};
    use crate::linux_container::{ContainerId, ContainerOpenOutcome, LinuxContainer};
    use crate::process::test_caps;
    use crate::test_support::{TestCpu, UnsupportedStorage};
    use crate::vfs::{BOOT_DEVICE, MountTable, Namespace};
    use crate::{BootFs, DeviceClassRights, EmbeddedBootFs, ProcessAuthority, StoragePayer};

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum FakeCall {
        CreateContext(CapsetId, u8),
        DestroyContext(ContextId),
        CreateBlob(ContextId, u64, u64),
        DestroyBlob(BlobId),
        Attach(ContextId, BlobId),
        MapBlob(BlobId),
        UnmapBlob(BlobId),
        Execute {
            ctx: ContextId,
            ring: u8,
            fence: Option<u64>,
            cmd_len: usize,
        },
    }

    struct FakeState {
        calls: Vec<FakeCall>,
        next_ctx: u32,
        next_blob: u32,
        pending_fences: Vec<oneshot::Sender<Gpu3dResult<()>>>,
        hold_fences: bool,
    }

    #[derive(Clone)]
    struct FakeGpu3d {
        caps: Gpu3dCapabilities,
        state: Arc<StdMutex<FakeState>>,
    }

    impl FakeGpu3d {
        fn new() -> Self {
            Self {
                caps: Gpu3dCapabilities {
                    renders: true,
                    blobs: true,
                    host_visible: true,
                    context_init: true,
                    cross_device: true,
                    blob_alignment: NonZeroU32::new(4096),
                },
                state: Arc::new(StdMutex::new(FakeState {
                    calls: Vec::new(),
                    next_ctx: 1,
                    next_blob: 100,
                    pending_fences: Vec::new(),
                    hold_fences: false,
                })),
            }
        }

        fn calls(&self) -> Vec<FakeCall> {
            self.state.lock().unwrap().calls.clone()
        }

        fn set_hold_fences(&self, hold: bool) {
            self.state.lock().unwrap().hold_fences = hold;
        }

        fn retire_all(&self) {
            let waiters: Vec<_> = core::mem::take(&mut self.state.lock().unwrap().pending_fences);
            for tx in waiters {
                let _ = tx.send(Ok(()));
            }
        }
    }

    impl Gpu3d for FakeGpu3d {
        fn capabilities(&self) -> Gpu3dCapabilities {
            self.caps
        }

        async fn capsets(&self) -> Gpu3dResult<CapsetList> {
            let mut list = CapsetList::new();
            list.push(CapsetInfo {
                id: CapsetId::VENUS,
                max_version: 0,
                max_size: 16,
            });
            Ok(list)
        }

        async fn capset(&self, id: CapsetId, _version: u32, out: &mut [u8]) -> Gpu3dResult<usize> {
            if id == CapsetId::VENUS {
                let len = out.len().min(16);
                out[..len].fill(0x42);
                Ok(len)
            } else {
                Err(Gpu3dError::Unsupported)
            }
        }

        async fn create_context(
            &self,
            capset: CapsetId,
            rings: RingCount,
            _name: ContextName,
        ) -> Gpu3dResult<ContextId> {
            let mut st = self.state.lock().unwrap();
            let id = ContextId::new(st.next_ctx);
            st.next_ctx += 1;
            st.calls.push(FakeCall::CreateContext(capset, rings.get()));
            Ok(id)
        }

        async fn destroy_context(&self, context: ContextId) -> Gpu3dResult<()> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(FakeCall::DestroyContext(context));
            Ok(())
        }

        async fn create_blob(&self, request: BlobRequest<'_>) -> Gpu3dResult<BlobId> {
            let mut st = self.state.lock().unwrap();
            let id = BlobId::new(st.next_blob);
            st.next_blob += 1;
            st.calls.push(FakeCall::CreateBlob(
                request.context,
                request.size,
                request.blob_id,
            ));
            Ok(id)
        }

        async fn destroy_blob(&self, blob: BlobId) -> Gpu3dResult<()> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(FakeCall::DestroyBlob(blob));
            Ok(())
        }

        async fn map_blob(&self, blob: BlobId) -> Gpu3dResult<DeviceRegion> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(FakeCall::MapBlob(blob));
            Ok(DeviceRegion {
                physical: PhysicalRange {
                    start: 0x9000_0000,
                    bytes: 64 * 1024,
                },
                attributes: DeviceRegionAttributes::WRITE_COMBINING_MEMORY,
            })
        }

        async fn unmap_blob(&self, blob: BlobId) -> Gpu3dResult<()> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(FakeCall::UnmapBlob(blob));
            Ok(())
        }

        async fn attach_resource(&self, context: ContextId, blob: BlobId) -> Gpu3dResult<()> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(FakeCall::Attach(context, blob));
            Ok(())
        }

        async fn detach_resource(&self, _context: ContextId, _blob: BlobId) -> Gpu3dResult<()> {
            Ok(())
        }

        async fn submit<'a, Posted>(
            &'a self,
            submission: Submission<'a>,
            posted: &'a mut Posted,
        ) -> Gpu3dResult<()>
        where
            Posted: FnMut() + Send,
        {
            let cmd_len = match submission.commands {
                CommandStream::Inline(slice) => slice.len(),
                CommandStream::Pages(range) => range.bytes as usize,
            };
            let rx = {
                let mut st = self.state.lock().unwrap();
                st.calls.push(FakeCall::Execute {
                    ctx: submission.context,
                    ring: submission.ring.raw(),
                    fence: submission.fence.map(FenceId::raw),
                    cmd_len,
                });
                if st.hold_fences && submission.fence.is_some() {
                    let (tx, rx) = oneshot::channel();
                    st.pending_fences.push(tx);
                    Some(rx)
                } else {
                    None
                }
            };
            posted();
            if let Some(rx) = rx {
                rx.await.unwrap_or(Ok(()))
            } else {
                Ok(())
            }
        }

        async fn fences(
            &self,
            _context: ContextId,
            _ring: RingIndex,
            after: FenceId,
        ) -> Gpu3dResult<FenceId> {
            Ok(after)
        }
    }

    #[test]
    fn devfs_and_sysfs_drm_discovery_and_authority_gating() {
        const EMPTY_BOOT: EmbeddedBootFs = EmbeddedBootFs::new(&[], &[]);
        let ns: Namespace<UnsupportedStorage> =
            Namespace::new(MountTable::new(BootFs::new(EMPTY_BOOT, BOOT_DEVICE), 4));
        let creds = Credentials::root();
        let payer = StoragePayer::for_test();

        // 1. Container WITHOUT DeviceClassRights::GPU hides /dev/dri/renderD128 and /sys/dev/char/226:128.
        let unauth_container = LinuxContainer::ephemeral(
            ContainerId::new(NonZeroU64::new(1).unwrap()),
            ProcessAuthority::root(),
            &ns,
        );
        unauth_container.set_gpu_3d_available(true);
        assert!(
            block_on(unauth_container.filesystem().stat_at(
                "/",
                "/dev/dri/renderD128",
                true,
                &creds
            ))
            .is_err()
        );
        assert!(
            block_on(unauth_container.filesystem().stat_at(
                "/",
                "/sys/dev/char/226:128",
                true,
                &creds
            ))
            .is_err()
        );

        // 2. Container WITH DeviceClassRights::GPU, but no 3D GPU present, also hides them.
        let mut gpu_auth = ProcessAuthority::root();
        gpu_auth.grant_device_classes(DeviceClassRights::GPU);
        let container =
            LinuxContainer::ephemeral(ContainerId::new(NonZeroU64::new(2).unwrap()), gpu_auth, &ns);
        container.set_gpu_3d_available(false);
        assert!(
            block_on(
                container
                    .filesystem()
                    .stat_at("/", "/dev/dri/renderD128", true, &creds)
            )
            .is_err()
        );

        // 3. Once 3D GPU is available, /dev/dri/renderD128 and libdrm sysfs topology appear!
        container.set_gpu_3d_available(true);
        let (dev_info, _) = block_on(container.filesystem().stat_at(
            "/",
            "/dev/dri/renderD128",
            true,
            &creds,
        ))
        .expect("/dev/dri/renderD128 must exist");
        assert_eq!(dev_info.metadata.kind, NodeKind::CharacterDevice);
        let dev_num = DeviceNumber::decode(dev_info.rdev as u32);
        assert_eq!((dev_num.major(), dev_num.minor()), (226, 128));

        let opened = block_on(container.filesystem().open_descriptor_at(
            "/",
            "/dev/dri/renderD128",
            OpenRequest {
                read: true,
                write: true,
                create: false,
                exclusive: false,
                truncate: false,
                directory: false,
                nofollow: false,
                path_only: false,
                append: false,
                nonblock: false,
                noctty: false,
                sync: false,
                dsync: false,
                mode: 0,
                umask: 0,
            },
            &creds,
            None,
            0,
            &payer,
        ))
        .expect("opening /dev/dri/renderD128 succeeds");
        assert!(matches!(opened, ContainerOpenOutcome::DrmRenderNode { .. }));

        // Verify libdrm `drmGetDevices2` sysfs walk:
        // `/sys/dev/char/226:128/device/drm`, `device/subsystem`, `vendor`, `device`, `uevent`.
        let (drm_dir, _) = block_on(container.filesystem().stat_at(
            "/",
            "/sys/dev/char/226:128/device/drm",
            true,
            &creds,
        ))
        .expect("/sys/dev/char/226:128/device/drm must resolve");
        assert_eq!(drm_dir.metadata.kind, NodeKind::Directory);

        let subsys = block_on(container.filesystem().read_link_at(
            "/",
            "/sys/dev/char/226:128/device/subsystem",
            &creds,
        ))
        .expect("device/subsystem readlink");
        assert!(subsys.ends_with("/bus/pci"), "got {subsys}");

        let (_, vendor_path) = block_on(container.filesystem().stat_at(
            "/",
            "/sys/dev/char/226:128/device/vendor",
            true,
            &creds,
        ))
        .expect("resolve vendor");
        let vendor = String::from_utf8(
            block_on(container.filesystem().read_at(&vendor_path, 0, 64))
                .expect("vendor")
                .to_vec(),
        )
        .unwrap();
        assert_eq!(vendor, "0x1af4\n");

        let (_, device_path) = block_on(container.filesystem().stat_at(
            "/",
            "/sys/dev/char/226:128/device/device",
            true,
            &creds,
        ))
        .expect("resolve device");
        let device = String::from_utf8(
            block_on(container.filesystem().read_at(&device_path, 0, 64))
                .expect("device")
                .to_vec(),
        )
        .unwrap();
        assert_eq!(device, "0x1050\n");

        let (_, uevent_path) = block_on(container.filesystem().stat_at(
            "/",
            "/sys/dev/char/226:128/device/uevent",
            true,
            &creds,
        ))
        .expect("resolve uevent");
        let uevent = String::from_utf8(
            block_on(container.filesystem().read_at(&uevent_path, 0, 256))
                .expect("uevent")
                .to_vec(),
        )
        .unwrap();
        assert!(uevent.contains("PCI_SLOT_NAME=0000:00:02.0\n"));
        assert!(uevent.contains("PCI_ID=1AF4:1050\n"));

        // Verify additional PCI/DRM sysfs attributes needed by libdrm / Mesa / Chromium:
        // `config` (64-byte PCI header), `driver`, `boot_vga`, and `modalias`.
        let (_, config_path) = block_on(container.filesystem().stat_at(
            "/",
            "/sys/dev/char/226:128/device/config",
            true,
            &creds,
        ))
        .expect("resolve PCI config");
        let cfg =
            block_on(container.filesystem().read_at(&config_path, 0, 64)).expect("read PCI config");
        assert_eq!(cfg.len(), 64);
        assert_eq!(u16::from_le_bytes([cfg[0], cfg[1]]), 0x1af4);
        assert_eq!(u16::from_le_bytes([cfg[2], cfg[3]]), 0x1050);
        assert_eq!(cfg[8], 0x01);
        assert_eq!([cfg[9], cfg[10], cfg[11]], [0x00, 0x80, 0x03]);
        assert_eq!(u16::from_le_bytes([cfg[0x2c], cfg[0x2d]]), 0x1af4);
        assert_eq!(u16::from_le_bytes([cfg[0x2e], cfg[0x2f]]), 0x1100);

        let driver_link = block_on(container.filesystem().read_link_at(
            "/",
            "/sys/dev/char/226:128/device/driver",
            &creds,
        ))
        .expect("device/driver readlink");
        assert!(driver_link.ends_with("/bus/pci/drivers/virtio-pci"));

        let (_, boot_vga_path) = block_on(container.filesystem().stat_at(
            "/",
            "/sys/dev/char/226:128/device/boot_vga",
            true,
            &creds,
        ))
        .expect("resolve boot_vga");
        assert_eq!(
            &block_on(container.filesystem().read_at(&boot_vga_path, 0, 16)).unwrap()[..],
            b"1\n"
        );

        let (_, modalias_path) = block_on(container.filesystem().stat_at(
            "/",
            "/sys/dev/char/226:128/device/modalias",
            true,
            &creds,
        ))
        .expect("resolve modalias");
        let modalias = String::from_utf8(
            block_on(container.filesystem().read_at(&modalias_path, 0, 128))
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(modalias.starts_with("pci:v00001AF4d00001050"));
    }

    #[test]
    fn drm_render_node_context_blob_mmap_prime_and_syncobjs() {
        let fake = FakeGpu3d::new();
        let (shared, control, submit) = gpu3d_channels(fake.capabilities());
        let service = Gpu3dService::from_shared(shared.clone());
        let session_a = service.open(test_caps::gpu()).expect("open session A");
        let session_b = service.open(test_caps::gpu()).expect("open session B");
        let node_a = DrmRenderNode::new(session_a, 1, 17, 0, 0, 0o666);
        let node_b = DrmRenderNode::new(session_b, 1, 17, 0, 0, 0o666);

        // Version and DRM capabilities.
        let ver = node_a.version();
        assert_eq!((ver.major, ver.minor, ver.name), (0, 1, "virtio_gpu"));
        assert_eq!(
            node_a.get_cap(DRM_CAP_PRIME),
            Ok(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT)
        );
        assert_eq!(node_a.get_cap(DRM_CAP_SYNCOBJ), Ok(1));
        assert_eq!(node_a.get_cap(DRM_CAP_SYNCOBJ_TIMELINE), Ok(1));
        assert_eq!(node_a.get_cap(DRM_CAP_TIMESTAMP_MONOTONIC), Ok(1));
        assert_eq!(node_a.get_cap(DRM_CAP_ADDFB2_MODIFIERS), Ok(0));

        let cpu = TestCpu::without_entropy();
        let work = async {
            // GETPARAM + GET_CAPS + CONTEXT_INIT (64 rings) + duplicate refusal.
            assert_eq!(node_a.getparam(VIRTGPU_PARAM_3D_FEATURES).await.unwrap(), 1);
            assert_eq!(
                node_a
                    .getparam(VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS)
                    .await
                    .unwrap(),
                1 << 4
            );
            assert_eq!(
                node_a.getparam(VIRTGPU_PARAM_BLOB_ALIGNMENT).await.unwrap(),
                4096
            );
            assert_eq!(node_a.get_caps(4, 0, 16).await.unwrap(), vec![0x42u8; 16]);
            node_a
                .context_init(vec![
                    DrmContextInitParam::CapsetId(4),
                    DrmContextInitParam::NumRings(64),
                    DrmContextInitParam::PollRingsMask(0),
                    DrmContextInitParam::DebugName(String::from("venus-test")),
                ])
                .await
                .unwrap();
            assert_eq!(
                node_a.context_init(Vec::new()).await,
                Err(DrmError::Invalid)
            );
            node_b
                .context_init(vec![
                    DrmContextInitParam::CapsetId(4),
                    DrmContextInitParam::NumRings(4),
                ])
                .await
                .unwrap();

            // Blob alignment refusal + create_blob with inline cmd + mmap sharing & drop reclaim.
            assert_eq!(
                node_a
                    .create_blob(DrmBlobCreateRequest {
                        blob_mem: VIRTGPU_BLOB_MEM_HOST3D,
                        blob_flags: VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
                        size: 100, // misaligned vs 4096
                        blob_id: 1,
                        cmd: Vec::new(),
                    })
                    .await,
                Err(DrmError::Invalid)
            );
            let resp = node_a
                .create_blob(DrmBlobCreateRequest {
                    blob_mem: VIRTGPU_BLOB_MEM_HOST3D,
                    blob_flags: VIRTGPU_BLOB_FLAG_USE_MAPPABLE | VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
                    size: 8192,
                    blob_id: 7,
                    cmd: vec![1, 2, 3, 4],
                })
                .await
                .unwrap();
            let created_handle = resp.bo_handle;
            let info = node_a.resource_info(created_handle).unwrap();
            assert_eq!((info.res_handle, info.size), (resp.res_handle, 8192));

            let map_off = node_a.map_offset(created_handle).unwrap();
            let rw = PageFlags::READ | PageFlags::WRITE;
            let map1 = node_a.prepare_mmap(map_off, 8192, rw, true).await.unwrap();
            let map2 = node_a.prepare_mmap(map_off, 8192, rw, true).await.unwrap();
            // Both mmaps share the exact same underlying aperture mapping (only one MapBlob!).
            assert!(Arc::ptr_eq(&map1.mapping, &map2.mapping));
            drop(map1);
            drop(map2);
            // Yield once so control server processes the pending UnmapBlob release.
            for _ in 0..8 {
                crate::yield_now().await;
            }
            let calls = fake.calls();
            assert_eq!(
                calls
                    .iter()
                    .filter(|c| matches!(c, FakeCall::MapBlob(_)))
                    .count(),
                1
            );
            assert_eq!(
                calls
                    .iter()
                    .filter(|c| matches!(c, FakeCall::UnmapBlob(_)))
                    .count(),
                1
            );

            // PRIME export -> self re-import preserves handle identity (no duplicate handle!),
            // and cross-session import into node_b attaches to node_b's context!
            let dmabuf = node_a.prime_handle_to_fd(created_handle).unwrap();
            let reimported = node_a.prime_fd_to_handle(&dmabuf).await.unwrap();
            assert_eq!(reimported, created_handle);
            let other_handle = node_b.prime_fd_to_handle(&dmabuf).await.unwrap();
            assert_eq!(other_handle, 1);
            // Verify single gem_close removes handle on node_a (not refcounted twice!).
            assert_eq!(node_a.gem_close(created_handle), Ok(()));
            assert_eq!(node_a.gem_close(created_handle), Err(DrmError::Invalid));

            // Timeline syncobjs + held execbuffer on ring 1 (empty fenced submit!).
            fake.set_hold_fences(true);
            let s_in = node_a.syncobj_create(DRM_SYNCOBJ_CREATE_SIGNALED).unwrap();
            let s_out = node_a.syncobj_create(0).unwrap();
            let s_bin = node_a.syncobj_create(0).unwrap();
            let out_sf = node_a
                .execbuffer(
                    VIRTGPU_EXECBUF_RING_IDX,
                    1,
                    Vec::new(), // empty fenced submit on ring 1 (Venus ring seqno)
                    Vec::new(),
                    vec![DrmExecbufferSyncobj {
                        handle: s_in,
                        flags: VIRTGPU_EXECBUF_SYNCOBJ_RESET,
                        point: 0,
                    }],
                    vec![DrmExecbufferSyncobj {
                        handle: s_out,
                        flags: 0,
                        point: 5,
                    }],
                    None,
                    true,
                )
                .await
                .unwrap()
                .expect("out sync_file");
            assert_eq!(out_sf.poll_state().ready_mask, 0);
            // `s_in` was reset by VIRTGPU_EXECBUF_SYNCOBJ_RESET.
            assert!(node_a.syncobj_get(s_in).unwrap().find_fence(0).is_none());
            // `s_out` has last_submitted == 5, completed == 0.
            assert_eq!(
                node_a.syncobj_query(&[s_out], DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED),
                Ok(vec![5])
            );
            assert_eq!(node_a.syncobj_query(&[s_out], 0), Ok(vec![0]));

            // WAIT_AVAILABLE succeeds immediately for submitted point 5;
            // full wait with expired deadline returns DrmError::TimedOut (`ETIME`).
            let objs = node_a.syncobj_get_many(&[s_out]).unwrap();
            assert_eq!(
                wait_syncobjs(
                    &objs,
                    &[5],
                    DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE,
                    ready(()),
                    pending(),
                    || false,
                )
                .await,
                Ok(0)
            );
            assert_eq!(
                wait_syncobjs(
                    &objs,
                    &[5],
                    DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT,
                    ready(()),
                    pending(),
                    || false,
                )
                .await,
                Err(DrmError::TimedOut)
            );

            // Transfer pending point 5 into binary syncobj `s_bin` and arm eventfd waiter.
            node_a.syncobj_transfer(s_out, s_bin, 5, 0, 0).unwrap();
            let ev = EventFd::new(0, false);
            let mut ev_fut = pin!(node_a.syncobj_get(s_out).unwrap().wait_and_signal_eventfd(
                5,
                false,
                ev.clone()
            ));
            assert!(poll_once(ev_fut.as_mut()).await.is_none());
            assert!(!ev.is_readable());

            // Retire GPU fence -> sync_file becomes POLLIN, timeline reaches 5, eventfd fires!
            fake.retire_all();
            for _ in 0..8 {
                crate::yield_now().await;
            }
            assert_eq!(out_sf.poll_state().ready_mask, READY_IN);
            assert_eq!(node_a.syncobj_query(&[s_out], 0), Ok(vec![5]));
            assert!(
                node_a
                    .syncobj_get(s_bin)
                    .unwrap()
                    .find_fence(0)
                    .unwrap()
                    .is_signaled()
            );
            assert!(poll_once(ev_fut.as_mut()).await.is_some());
            assert!(ev.is_readable());

            // Timeline CPU signal advances past 5 to 10.
            node_a.syncobj_timeline_signal(&[s_out], &[10]).unwrap();
            assert_eq!(node_a.syncobj_query(&[s_out], 0), Ok(vec![10]));
        };

        block_on(async {
            let servers = pin!(async {
                futures::future::join(
                    serve_control(&fake, &shared, &control),
                    serve_submit(&fake, &submit, &cpu),
                )
                .await;
            });
            futures_lite::future::or(
                async {
                    let _: () = work.await;
                    Some(())
                },
                async {
                    servers.await;
                    None
                },
            )
            .await
            .expect("the 3D servers do not end on their own");
        });
    }

    #[test]
    fn dmabuf_export_pins_blob_across_session_teardown_and_bridges_fences() {
        use helios_hal::display::{DisplayMode, PixelFormat};

        let fake = FakeGpu3d::new();
        let (shared, control, submit) = gpu3d_channels(fake.capabilities());
        let service = Gpu3dService::from_shared(shared.clone());
        let session = service.open(test_caps::gpu()).expect("open session");
        let node = DrmRenderNode::new(session, 1, 19, 0, 0, 0o666);
        let cpu = TestCpu::without_entropy();

        let work = async {
            node.context_init(vec![
                DrmContextInitParam::CapsetId(4),
                DrmContextInitParam::NumRings(2),
            ])
            .await
            .unwrap();
            let resp = node
                .create_blob(DrmBlobCreateRequest {
                    blob_mem: VIRTGPU_BLOB_MEM_HOST3D,
                    blob_flags: VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
                    size: 8192,
                    blob_id: 11,
                    cmd: Vec::new(),
                })
                .await
                .unwrap();

            // Hold GPU fences so we can observe unsignaled -> signaled transitions across ABI.
            fake.set_hold_fences(true);
            let acq_syncobj_handle = node.syncobj_create(0).unwrap();
            let rel_syncobj_handle = node.syncobj_create(0).unwrap();
            let acq_syncobj = node.syncobj_get(acq_syncobj_handle).unwrap();
            let rel_syncobj = node.syncobj_get(rel_syncobj_handle).unwrap();

            let out_sf = node
                .execbuffer(
                    VIRTGPU_EXECBUF_RING_IDX,
                    0,
                    vec![0xaa, 0xbb, 0xcc, 0xdd],
                    vec![resp.bo_handle],
                    Vec::new(),
                    vec![DrmExecbufferSyncobj {
                        handle: acq_syncobj_handle,
                        flags: 0,
                        point: 3,
                    }],
                    None,
                    true,
                )
                .await
                .unwrap()
                .expect("out sync_file");

            // Export PRIME dma-buf, presentation-only GpuBuffer, sync_file timeline,
            // and syncobj timeline sources.
            let dmabuf = node.prime_handle_to_fd(resp.bo_handle).unwrap();
            let gpu_buf = dmabuf.export_gpu_buffer().expect("export GpuBuffer");
            let ExportedFence::Direct(sf_tl) = out_sf.prepare_export_timeline() else {
                panic!("single-point execbuffer sync_file should export directly without task");
            };
            let implicit_tl = gpu_buf.ready_timeline();
            let acq_src = acq_syncobj.timeline_source();
            let rel_src = rel_syncobj.timeline_source();

            // Close GEM handle, drop dma-buf fd, AND drop the render node (ending the Linux
            // GpuSession!) while GpuBuffer is still held.
            node.gem_close(resp.bo_handle).unwrap();
            drop(dmabuf);
            drop(node);
            for _ in 0..8 {
                crate::yield_now().await;
            }

            // While GpuBuffer holds the blob, neither the blob nor its session context may
            // be destroyed on the virtio-gpu device!
            assert!(
                !fake
                    .calls()
                    .iter()
                    .any(|c| matches!(c, FakeCall::DestroyBlob(_) | FakeCall::DestroyContext(_))),
                "blob and context must stay pinned while exported GpuBuffer is alive"
            );

            // Even after the originating Linux GpuSession ended, GpuBuffer can mint a
            // validated GpuImage for presentation!
            let gpu_img = gpu_buf
                .image(
                    DisplayMode {
                        width: 32,
                        height: 32,
                    },
                    PixelFormat::Bgra8888,
                    0,
                    128,
                )
                .expect("valid 32x32 BGRA layout fits in 8192 bytes");
            assert_eq!(gpu_img.layout().blob.raw(), resp.res_handle);

            // All three acquire timelines (sync_file, implicit dma-buf fence, syncobj) are
            // pending until the GPU fence retires, then wake together.
            assert_eq!(sf_tl.value(), Ok(0));
            assert_eq!(implicit_tl.value(), Ok(0));
            assert_eq!(acq_src.reader().value(), Ok(0));
            fake.retire_all();
            for _ in 0..8 {
                crate::yield_now().await;
            }
            assert_eq!(sf_tl.value(), Ok(1));
            assert_eq!(implicit_tl.value(), Ok(1));
            assert_eq!(acq_src.reader().value(), Ok(3));
            assert_eq!(acq_syncobj.query(0), Ok(3));

            // Reverse direction: Wasm signaling the release TimelineSource to point 9 wakes
            // Linux `wait_syncobjs(WAIT_FOR_SUBMIT)` and advances `query(0)` to 9.
            let mut wait_fut = pin!(wait_syncobjs(
                core::slice::from_ref(&rel_syncobj),
                &[9],
                DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT,
                pending(),
                pending(),
                || false,
            ));
            assert!(poll_once(wait_fut.as_mut()).await.is_none());
            rel_src.signal(9).unwrap();
            assert_eq!(poll_once(wait_fut.as_mut()).await, Some(Ok(0)));
            assert_eq!(rel_syncobj.query(0), Ok(9));

            // Merged sync_file (two pending fences) bridges cleanly into one SharedTimeline.
            let s1 = TimelineSource::new(0);
            let s2 = TimelineSource::new(0);
            let f1 = DrmSyncFile::from_timeline("f1", s1.reader());
            let f2 = DrmSyncFile::from_timeline("f2", s2.reader());
            let merged = f1.merge(&f2, copy_name_32("merged"));
            let ExportedFence::Bridge {
                timeline: merged_tl,
                source: merged_src,
                points: merged_pts,
            } = merged.prepare_export_timeline()
            else {
                panic!("two-point merged sync_file must produce Bridge");
            };
            let mut bridge_fut = pin!(bridge_fence_points(merged_pts, merged_src));
            assert!(poll_once(bridge_fut.as_mut()).await.is_none());
            assert_eq!(merged_tl.value(), Ok(0));
            s1.signal(1).unwrap();
            assert!(poll_once(bridge_fut.as_mut()).await.is_none());
            assert_eq!(merged_tl.value(), Ok(0));
            s2.signal(1).unwrap();
            assert!(poll_once(bridge_fut.as_mut()).await.is_some());
            assert_eq!(merged_tl.value(), Ok(1));

            // Dropping GpuBuffer while GpuImage is still presented keeps the blob pinned;
            // dropping GpuImage finally lets owner.rs destroy both the blob and context!
            drop(gpu_buf);
            for _ in 0..8 {
                crate::yield_now().await;
            }
            assert!(
                !fake
                    .calls()
                    .iter()
                    .any(|c| matches!(c, FakeCall::DestroyBlob(_) | FakeCall::DestroyContext(_))),
                "blob must stay pinned while GpuImage is still held"
            );
            drop(gpu_img);
            for _ in 0..16 {
                crate::yield_now().await;
            }
            let calls = fake.calls();
            assert!(
                calls
                    .iter()
                    .any(|c| matches!(c, FakeCall::DestroyBlob(id) if id.raw() == resp.res_handle)),
                "blob must be destroyed after last GpuImage drops: {calls:?}"
            );
            assert!(
                calls
                    .iter()
                    .any(|c| matches!(c, FakeCall::DestroyContext(_))),
                "ended session context must be destroyed after last blob releases: {calls:?}"
            );
        };

        block_on(async {
            let servers = pin!(async {
                futures::future::join(
                    serve_control(&fake, &shared, &control),
                    serve_submit(&fake, &submit, &cpu),
                )
                .await;
            });
            futures_lite::future::or(
                async {
                    let _: () = work.await;
                    Some(())
                },
                async {
                    servers.await;
                    None
                },
            )
            .await
            .expect("the 3D servers do not end on their own");
        });
    }
}
