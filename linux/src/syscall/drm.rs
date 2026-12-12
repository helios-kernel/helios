//! Linux DRM render node (`virtio_gpu`), timeline `syncobj`, `dma-buf`, and
//! `sync_file` UAPI decoding and syscall dispatch.
//!
//! All ioctl command numbers, struct layouts, and flags follow Linux v6.12
//! UAPI headers:
//! - `include/uapi/drm/drm.h`
//! - `include/uapi/drm/virtgpu_drm.h`
//! - `include/uapi/linux/dma-buf.h`
//! - `include/uapi/linux/sync_file.h`

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;

use helios_hal::native::SharedDeviceMapping;
use helios_hal::vmm::PageFlags;
use helios_sync::Notify;
use helios_unix::{EventFd, FDFLAG_PATH, FileDescriptor, OpenFile};

use super::*;

// Linux `include/uapi/asm-generic/errno-base.h` and `errno.h`.
const ENOENT: u64 = 2;
const EBUSY: u64 = 16;
const ENODEV: u64 = 19;
const ENOTTY: u64 = 25;
const ENOSPC: u64 = 28;
const ESPIPE: u64 = 29;
const ETIME: u64 = 62;
const EOPNOTSUPP: u64 = 95;

// Linux `include/uapi/asm-generic/ioctl.h` field layout (identical on x86-64 and aarch64).
const IOC_NRMASK: u32 = 0xff;
const IOC_TYPEMASK: u32 = 0xff;
const IOC_SIZEMASK: u32 = 0x3fff;
const IOC_TYPESHIFT: u32 = 8;
const IOC_SIZESHIFT: u32 = 16;
const IOC_DIRSHIFT: u32 = 30;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

pub const fn ioc(dir: u32, ty: u8, nr: u8, size: u32) -> u32 {
    (dir << IOC_DIRSHIFT) | ((ty as u32) << IOC_TYPESHIFT) | (nr as u32) | (size << IOC_SIZESHIFT)
}

pub const fn iow(ty: u8, nr: u8, size: u32) -> u32 {
    ioc(IOC_WRITE, ty, nr, size)
}

pub const fn iowr(ty: u8, nr: u8, size: u32) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, size)
}

const fn ioc_type(cmd: u32) -> u8 {
    ((cmd >> IOC_TYPESHIFT) & IOC_TYPEMASK) as u8
}

const fn ioc_nr(cmd: u32) -> u8 {
    (cmd & IOC_NRMASK) as u8
}

const fn ioc_size(cmd: u32) -> usize {
    ((cmd >> IOC_SIZESHIFT) & IOC_SIZEMASK) as usize
}

// `include/uapi/drm/drm.h`
pub const DRM_IOCTL_BASE: u8 = b'd';
pub const DRM_COMMAND_BASE: u8 = 0x40;

pub const DRM_NR_VERSION: u8 = 0x00;
pub const DRM_NR_GEM_CLOSE: u8 = 0x09;
pub const DRM_NR_GET_CAP: u8 = 0x0c;
pub const DRM_NR_PRIME_HANDLE_TO_FD: u8 = 0x2d;
pub const DRM_NR_PRIME_FD_TO_HANDLE: u8 = 0x2e;
pub const DRM_NR_SYNCOBJ_CREATE: u8 = 0xbf;
pub const DRM_NR_SYNCOBJ_DESTROY: u8 = 0xc0;
pub const DRM_NR_SYNCOBJ_HANDLE_TO_FD: u8 = 0xc1;
pub const DRM_NR_SYNCOBJ_FD_TO_HANDLE: u8 = 0xc2;
pub const DRM_NR_SYNCOBJ_WAIT: u8 = 0xc3;
pub const DRM_NR_SYNCOBJ_RESET: u8 = 0xc4;
pub const DRM_NR_SYNCOBJ_SIGNAL: u8 = 0xc5;
pub const DRM_NR_SYNCOBJ_TIMELINE_WAIT: u8 = 0xca;
pub const DRM_NR_SYNCOBJ_QUERY: u8 = 0xcb;
pub const DRM_NR_SYNCOBJ_TRANSFER: u8 = 0xcc;
pub const DRM_NR_SYNCOBJ_TIMELINE_SIGNAL: u8 = 0xcd;
pub const DRM_NR_SYNCOBJ_EVENTFD: u8 = 0xcf;

// `include/uapi/drm/virtgpu_drm.h`
pub const DRM_VIRTGPU_MAP: u8 = 0x01;
pub const DRM_VIRTGPU_EXECBUFFER: u8 = 0x02;
pub const DRM_VIRTGPU_GETPARAM: u8 = 0x03;
pub const DRM_VIRTGPU_RESOURCE_INFO: u8 = 0x05;
pub const DRM_VIRTGPU_WAIT: u8 = 0x08;
pub const DRM_VIRTGPU_GET_CAPS: u8 = 0x09;
pub const DRM_VIRTGPU_RESOURCE_CREATE_BLOB: u8 = 0x0a;
pub const DRM_VIRTGPU_CONTEXT_INIT: u8 = 0x0b;

pub const DRM_NR_VIRTGPU_MAP: u8 = DRM_COMMAND_BASE + DRM_VIRTGPU_MAP;
pub const DRM_NR_VIRTGPU_EXECBUFFER: u8 = DRM_COMMAND_BASE + DRM_VIRTGPU_EXECBUFFER;
pub const DRM_NR_VIRTGPU_GETPARAM: u8 = DRM_COMMAND_BASE + DRM_VIRTGPU_GETPARAM;
pub const DRM_NR_VIRTGPU_RESOURCE_INFO: u8 = DRM_COMMAND_BASE + DRM_VIRTGPU_RESOURCE_INFO;
pub const DRM_NR_VIRTGPU_WAIT: u8 = DRM_COMMAND_BASE + DRM_VIRTGPU_WAIT;
pub const DRM_NR_VIRTGPU_GET_CAPS: u8 = DRM_COMMAND_BASE + DRM_VIRTGPU_GET_CAPS;
pub const DRM_NR_VIRTGPU_RESOURCE_CREATE_BLOB: u8 =
    DRM_COMMAND_BASE + DRM_VIRTGPU_RESOURCE_CREATE_BLOB;
pub const DRM_NR_VIRTGPU_CONTEXT_INIT: u8 = DRM_COMMAND_BASE + DRM_VIRTGPU_CONTEXT_INIT;

// Full ioctl request codes for callers and unit tests.
pub const DRM_IOCTL_VERSION: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_VERSION, 64);
pub const DRM_IOCTL_GEM_CLOSE: u32 = iow(DRM_IOCTL_BASE, DRM_NR_GEM_CLOSE, 8);
pub const DRM_IOCTL_GET_CAP: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_GET_CAP, 16);
pub const DRM_IOCTL_PRIME_HANDLE_TO_FD: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_PRIME_HANDLE_TO_FD, 12);
pub const DRM_IOCTL_PRIME_FD_TO_HANDLE: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_PRIME_FD_TO_HANDLE, 12);
pub const DRM_IOCTL_SYNCOBJ_CREATE: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_CREATE, 8);
pub const DRM_IOCTL_SYNCOBJ_DESTROY: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_DESTROY, 8);
pub const DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD: u32 =
    iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_HANDLE_TO_FD, 16);
pub const DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE: u32 =
    iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_FD_TO_HANDLE, 16);
pub const DRM_IOCTL_SYNCOBJ_WAIT: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_WAIT, 32);
pub const DRM_IOCTL_SYNCOBJ_RESET: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_RESET, 16);
pub const DRM_IOCTL_SYNCOBJ_SIGNAL: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_SIGNAL, 16);
pub const DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT: u32 =
    iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_TIMELINE_WAIT, 40);
pub const DRM_IOCTL_SYNCOBJ_QUERY: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_QUERY, 24);
pub const DRM_IOCTL_SYNCOBJ_TRANSFER: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_TRANSFER, 32);
pub const DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL: u32 =
    iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_TIMELINE_SIGNAL, 24);
pub const DRM_IOCTL_SYNCOBJ_EVENTFD: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_SYNCOBJ_EVENTFD, 24);

pub const DRM_IOCTL_VIRTGPU_MAP: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_VIRTGPU_MAP, 16);
pub const DRM_IOCTL_VIRTGPU_EXECBUFFER: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_VIRTGPU_EXECBUFFER, 64);
pub const DRM_IOCTL_VIRTGPU_GETPARAM: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_VIRTGPU_GETPARAM, 16);
pub const DRM_IOCTL_VIRTGPU_RESOURCE_INFO: u32 =
    iowr(DRM_IOCTL_BASE, DRM_NR_VIRTGPU_RESOURCE_INFO, 16);
pub const DRM_IOCTL_VIRTGPU_WAIT: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_VIRTGPU_WAIT, 8);
pub const DRM_IOCTL_VIRTGPU_GET_CAPS: u32 = iowr(DRM_IOCTL_BASE, DRM_NR_VIRTGPU_GET_CAPS, 24);
pub const DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB: u32 =
    iowr(DRM_IOCTL_BASE, DRM_NR_VIRTGPU_RESOURCE_CREATE_BLOB, 48);
pub const DRM_IOCTL_VIRTGPU_CONTEXT_INIT: u32 =
    iowr(DRM_IOCTL_BASE, DRM_NR_VIRTGPU_CONTEXT_INIT, 16);

// `include/uapi/drm/drm.h` capabilities and flags.
pub const DRM_CAP_DUMB_BUFFER: u64 = 0x1;
pub const DRM_CAP_VBLANK_HIGH_CRTC: u64 = 0x2;
pub const DRM_CAP_DUMB_PREFERRED_DEPTH: u64 = 0x3;
pub const DRM_CAP_DUMB_PREFER_SHADOW: u64 = 0x4;
pub const DRM_CAP_PRIME: u64 = 0x5;
pub const DRM_PRIME_CAP_IMPORT: u64 = 0x1;
pub const DRM_PRIME_CAP_EXPORT: u64 = 0x2;
pub const DRM_CAP_TIMESTAMP_MONOTONIC: u64 = 0x6;
pub const DRM_CAP_ASYNC_PAGE_FLIP: u64 = 0x7;
pub const DRM_CAP_CURSOR_WIDTH: u64 = 0x8;
pub const DRM_CAP_CURSOR_HEIGHT: u64 = 0x9;
pub const DRM_CAP_ADDFB2_MODIFIERS: u64 = 0x10;
pub const DRM_CAP_PAGE_FLIP_TARGET: u64 = 0x11;
pub const DRM_CAP_CRTC_IN_VBLANK_EVENT: u64 = 0x12;
pub const DRM_CAP_SYNCOBJ: u64 = 0x13;
pub const DRM_CAP_SYNCOBJ_TIMELINE: u64 = 0x14;
pub const DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP: u64 = 0x15;

pub const DRM_RDWR: u32 = 2; // O_RDWR
pub const DRM_CLOEXEC: u32 = 0x80000; // O_CLOEXEC

pub const DRM_SYNCOBJ_CREATE_SIGNALED: u32 = 1 << 0;
pub const DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE: u32 = 1 << 0;
pub const DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE: u32 = 1 << 0;
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL: u32 = 1 << 0;
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT: u32 = 1 << 1;
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE: u32 = 1 << 2;
pub const DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED: u32 = 1 << 0;

// `include/uapi/drm/virtgpu_drm.h` parameters and flags.
pub const VIRTGPU_PARAM_3D_FEATURES: u64 = 1;
pub const VIRTGPU_PARAM_CAPSET_QUERY_FIX: u64 = 2;
pub const VIRTGPU_PARAM_RESOURCE_BLOB: u64 = 3;
pub const VIRTGPU_PARAM_HOST_VISIBLE: u64 = 4;
pub const VIRTGPU_PARAM_CROSS_DEVICE: u64 = 5;
pub const VIRTGPU_PARAM_CONTEXT_INIT: u64 = 6;
pub const VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS: u64 = 7;
pub const VIRTGPU_PARAM_EXPLICIT_DEBUG_NAME: u64 = 8;
pub const VIRTGPU_PARAM_BLOB_ALIGNMENT: u64 = 9;

pub const VIRTGPU_BLOB_MEM_GUEST: u32 = 0x0001;
pub const VIRTGPU_BLOB_MEM_HOST3D: u32 = 0x0002;
pub const VIRTGPU_BLOB_MEM_HOST3D_GUEST: u32 = 0x0003;

pub const VIRTGPU_BLOB_FLAG_USE_MAPPABLE: u32 = 0x0001;
pub const VIRTGPU_BLOB_FLAG_USE_SHAREABLE: u32 = 0x0002;
pub const VIRTGPU_BLOB_FLAG_USE_CROSS_DEVICE: u32 = 0x0004;

pub const VIRTGPU_CONTEXT_PARAM_CAPSET_ID: u64 = 0x0001;
pub const VIRTGPU_CONTEXT_PARAM_NUM_RINGS: u64 = 0x0002;
pub const VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK: u64 = 0x0003;
pub const VIRTGPU_CONTEXT_PARAM_DEBUG_NAME: u64 = 0x0004;

pub const VIRTGPU_EXECBUF_FENCE_FD_IN: u32 = 0x01;
pub const VIRTGPU_EXECBUF_FENCE_FD_OUT: u32 = 0x02;
pub const VIRTGPU_EXECBUF_RING_IDX: u32 = 0x04;
pub const VIRTGPU_EXECBUF_SYNCOBJ_RESET: u32 = 0x01;

pub const VIRTGPU_WAIT_NOWAIT: u32 = 1;

// `include/uapi/linux/dma-buf.h`
pub const DMA_BUF_BASE: u8 = b'b';
pub const DMA_BUF_NR_SYNC: u8 = 0;
pub const DMA_BUF_NR_SET_NAME: u8 = 1;
pub const DMA_BUF_NR_EXPORT_SYNC_FILE: u8 = 2;
pub const DMA_BUF_NR_IMPORT_SYNC_FILE: u8 = 3;

pub const DMA_BUF_SYNC_READ: u64 = 1;
pub const DMA_BUF_SYNC_WRITE: u64 = 2;
pub const DMA_BUF_SYNC_RW: u64 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;
pub const DMA_BUF_SYNC_END: u64 = 1 << 2;
pub const DMA_BUF_SYNC_VALID_FLAGS_MASK: u64 = DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END;

pub const DMA_BUF_IOCTL_SYNC: u32 = iow(DMA_BUF_BASE, DMA_BUF_NR_SYNC, 8);
pub const DMA_BUF_IOCTL_EXPORT_SYNC_FILE: u32 = iowr(DMA_BUF_BASE, DMA_BUF_NR_EXPORT_SYNC_FILE, 8);
pub const DMA_BUF_IOCTL_IMPORT_SYNC_FILE: u32 = iow(DMA_BUF_BASE, DMA_BUF_NR_IMPORT_SYNC_FILE, 8);

// `include/uapi/linux/sync_file.h`
pub const SYNC_IOC_MAGIC: u8 = b'>';
pub const SYNC_IOC_NR_MERGE: u8 = 3;
pub const SYNC_IOC_NR_FILE_INFO: u8 = 4;

pub const SYNC_IOC_MERGE: u32 = iowr(SYNC_IOC_MAGIC, SYNC_IOC_NR_MERGE, 48);
pub const SYNC_IOC_FILE_INFO: u32 = iowr(SYNC_IOC_MAGIC, SYNC_IOC_NR_FILE_INFO, 56);

const MAX_CONTEXT_INIT_PARAMS: usize = 16;
const MAX_SYNCOBJ_ARRAY: usize = 4096;
const MAX_EXECBUF_BO_HANDLES: usize = 4096;
const MAX_EXECBUF_SYNCOBJS: usize = 4096;
const MAX_COMMAND_BYTES: usize = 4 << 20;
const MAX_CAPSET_BYTES: usize = 1 << 20;

/// Kind of DRM / synchronization file descriptor backed by an [`R::File`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrmFdKind {
    RenderNode,
    DmaBuf { size: u64 },
    SyncFile,
    SyncObj,
}

/// Typed refusal returned by [`Drm`] operations, mapped to Linux errnos.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DrmError {
    #[error("invalid argument")]
    Invalid,
    #[error("no such handle or object")]
    NoEntry,
    #[error("permission denied")]
    Access,
    #[error("out of memory")]
    OutOfMemory,
    #[error("no space left in aperture or table")]
    NoSpace,
    #[error("resource busy")]
    Busy,
    #[error("no such device")]
    NoDevice,
    #[error("i/o or device fault")]
    Io,
    #[error("wait timed out")]
    TimedOut,
    #[error("interrupted by signal")]
    Interrupted,
    #[error("operation not supported")]
    Unsupported,
    #[error("not a supported ioctl on this descriptor")]
    NotTty,
}

pub(super) fn drm_errno(error: DrmError) -> u64 {
    errno(match error {
        DrmError::Invalid => EINVAL,
        DrmError::NoEntry => ENOENT,
        DrmError::Access => EACCES,
        DrmError::OutOfMemory => ENOMEM,
        DrmError::NoSpace => ENOSPC,
        DrmError::Busy => EBUSY,
        DrmError::NoDevice => ENODEV,
        DrmError::Io => EIO,
        DrmError::TimedOut => ETIME,
        DrmError::Interrupted => EINTR,
        DrmError::Unsupported => EOPNOTSUPP,
        DrmError::NotTty => ENOTTY,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmVersionInfo {
    pub major: i32,
    pub minor: i32,
    pub patchlevel: i32,
    pub name: &'static str,
    pub date: &'static str,
    pub desc: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DrmContextInitParam {
    CapsetId(u32),
    NumRings(u32),
    PollRingsMask(u64),
    DebugName(String),
}

#[derive(Clone, Debug)]
pub struct DrmBlobCreateRequest {
    pub blob_mem: u32,
    pub blob_flags: u32,
    pub size: u64,
    pub blob_id: u64,
    pub cmd: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmBlobCreateResponse {
    pub bo_handle: u32,
    pub res_handle: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmResourceInfo {
    pub res_handle: u32,
    pub size: u32,
    pub blob_mem: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmExecbufferSyncobj {
    pub handle: u32,
    pub flags: u32,
    pub point: u64,
}

#[derive(Clone, Debug)]
pub struct DrmExecbufferRequest<F> {
    pub flags: u32,
    pub ring_idx: u32,
    pub command: Vec<u8>,
    pub bo_handles: Vec<u32>,
    pub in_syncobjs: Vec<DrmExecbufferSyncobj>,
    pub out_syncobjs: Vec<DrmExecbufferSyncobj>,
    pub in_fence_file: Option<F>,
    pub want_out_fence: bool,
}

#[derive(Clone, Debug)]
pub struct DrmSyncFenceInfo {
    pub obj_name: [u8; 32],
    pub driver_name: [u8; 32],
    pub status: i32,
    pub flags: u32,
    pub timestamp_ns: u64,
}

#[derive(Clone, Debug)]
pub struct DrmSyncFileInfo {
    pub name: [u8; 32],
    pub status: i32,
    pub flags: u32,
    pub fences: Vec<DrmSyncFenceInfo>,
}

/// Resolved physical device mapping prepared for `mmap(2)` on a DRM render node
/// or `dma-buf` file descriptor.
#[derive(Clone)]
pub struct DrmDeviceMap {
    pub mapping: Arc<SharedDeviceMapping>,
    pub offset: u64,
}

/// Poll readiness mask and async wakeup notifiers for a DRM / `sync_file` /
/// `dma-buf` descriptor.
#[derive(Clone, Default)]
pub struct DrmPollState {
    pub ready_mask: u32,
    pub notifies: Vec<Arc<Notify>>,
}

/// Platform backend for Linux DRM render nodes, timeline `syncobj`s,
/// `dma-buf` PRIME sharing, and `sync_file`s.
pub trait Drm<R: Resources> {
    /// Returns the DRM/sync descriptor kind of `file`, or `None` for ordinary
    /// filesystem descriptors.
    fn drm_fd_kind(&self, _file: &R::File) -> Option<DrmFdKind> {
        None
    }

    /// Returns live poll readiness and wakeup notifiers for DRM / `sync_file` /
    /// `dma-buf` descriptors, or `None` for ordinary filesystem descriptors.
    fn drm_poll_state(&self, _file: &R::File) -> Option<DrmPollState> {
        None
    }

    /// Prepares a `MAP_SHARED` device-memory mapping for `file` at `offset` of
    /// `length` bytes (`Some(...)` when `file` is a DRM render node or dma-buf,
    /// `None` for ordinary files).
    fn drm_prepare_mmap(
        &self,
        _file: &R::File,
        _offset: u64,
        _length: u64,
        _access: PageFlags,
        _is_shared: bool,
    ) -> impl Future<Output = Option<Result<DrmDeviceMap, DrmError>>> + Send {
        async { None }
    }

    fn drm_version(&self, _file: &R::File) -> Result<DrmVersionInfo, DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_get_cap(&self, _file: &R::File, _capability: u64) -> Result<u64, DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_virtgpu_getparam(
        &self,
        _file: &R::File,
        _param: u64,
    ) -> impl Future<Output = Result<u32, DrmError>> + Send {
        async { Err(DrmError::NotTty) }
    }

    fn drm_virtgpu_get_caps(
        &self,
        _file: &R::File,
        _cap_set_id: u32,
        _cap_set_ver: u32,
        _max_size: usize,
    ) -> impl Future<Output = Result<Vec<u8>, DrmError>> + Send {
        async { Err(DrmError::NotTty) }
    }

    fn drm_virtgpu_context_init(
        &self,
        _file: &R::File,
        _params: Vec<DrmContextInitParam>,
    ) -> impl Future<Output = Result<(), DrmError>> + Send {
        async { Err(DrmError::NotTty) }
    }

    fn drm_virtgpu_create_blob(
        &self,
        _file: &R::File,
        _request: DrmBlobCreateRequest,
    ) -> impl Future<Output = Result<DrmBlobCreateResponse, DrmError>> + Send {
        async { Err(DrmError::NotTty) }
    }

    fn drm_virtgpu_resource_info(
        &self,
        _file: &R::File,
        _bo_handle: u32,
    ) -> Result<DrmResourceInfo, DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_gem_close(&self, _file: &R::File, _handle: u32) -> Result<(), DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_virtgpu_map(&self, _file: &R::File, _handle: u32) -> Result<u64, DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_virtgpu_wait(
        &self,
        _file: &R::File,
        _handle: u32,
        _flags: u32,
    ) -> impl Future<Output = Result<(), DrmError>> + Send {
        async { Err(DrmError::NotTty) }
    }

    fn drm_virtgpu_execbuffer(
        &self,
        _file: &R::File,
        _request: DrmExecbufferRequest<R::File>,
    ) -> impl Future<Output = Result<Option<R::File>, DrmError>> + Send {
        async { Err(DrmError::NotTty) }
    }

    fn drm_prime_handle_to_fd(
        &self,
        _file: &R::File,
        _handle: u32,
        _flags: u32,
    ) -> Result<R::File, DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_prime_fd_to_handle(
        &self,
        _file: &R::File,
        _dmabuf: &R::File,
    ) -> impl Future<Output = Result<u32, DrmError>> + Send {
        async { Err(DrmError::NotTty) }
    }

    fn drm_syncobj_create(&self, _file: &R::File, _flags: u32) -> Result<u32, DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_syncobj_destroy(&self, _file: &R::File, _handle: u32) -> Result<(), DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_syncobj_handle_to_fd(
        &self,
        _file: &R::File,
        _handle: u32,
        _flags: u32,
    ) -> Result<R::File, DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_syncobj_fd_to_handle(
        &self,
        _file: &R::File,
        _handle: u32,
        _flags: u32,
        _source: &R::File,
    ) -> Result<u32, DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_syncobj_reset(&self, _file: &R::File, _handles: &[u32]) -> Result<(), DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_syncobj_signal(&self, _file: &R::File, _handles: &[u32]) -> Result<(), DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_syncobj_timeline_signal(
        &self,
        _file: &R::File,
        _handles: &[u32],
        _points: &[u64],
    ) -> Result<(), DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_syncobj_query(
        &self,
        _file: &R::File,
        _handles: &[u32],
        _flags: u32,
    ) -> Result<Vec<u64>, DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_syncobj_transfer(
        &self,
        _file: &R::File,
        _src_handle: u32,
        _dst_handle: u32,
        _src_point: u64,
        _dst_point: u64,
        _flags: u32,
    ) -> Result<(), DrmError> {
        Err(DrmError::NotTty)
    }

    fn drm_syncobj_timeline_wait(
        &self,
        _file: &R::File,
        _handles: &[u32],
        _points: &[u64],
        _timeout_nsec: i64,
        _flags: u32,
    ) -> impl Future<Output = Result<u32, DrmError>> + Send {
        async { Err(DrmError::NotTty) }
    }

    fn drm_syncobj_eventfd(
        &self,
        _file: &R::File,
        _handle: u32,
        _point: u64,
        _flags: u32,
        _eventfd: EventFd,
    ) -> Result<(), DrmError> {
        Err(DrmError::NotTty)
    }

    fn dmabuf_export_sync_file(&self, _file: &R::File, _flags: u32) -> Result<R::File, DrmError> {
        Err(DrmError::NotTty)
    }

    fn dmabuf_import_sync_file(
        &self,
        _file: &R::File,
        _flags: u32,
        _sync_file: &R::File,
    ) -> Result<(), DrmError> {
        Err(DrmError::NotTty)
    }

    fn sync_file_info(&self, _file: &R::File) -> Result<DrmSyncFileInfo, DrmError> {
        Err(DrmError::NotTty)
    }

    fn sync_file_merge(
        &self,
        _file: &R::File,
        _other: &R::File,
        _name: [u8; 32],
    ) -> Result<R::File, DrmError> {
        Err(DrmError::NotTty)
    }
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().expect("4-byte slice"))
}

fn read_i32_le(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().expect("4-byte slice"))
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().expect("8-byte slice"))
}

fn read_i64_le(buf: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(buf[off..off + 8].try_into().expect("8-byte slice"))
}

fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_i32_le(buf: &mut [u8], off: usize, val: i32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

async fn read_ioctl_struct<M: UserMemory, const N: usize>(
    memory: &M,
    arg: u64,
    user_size: usize,
) -> Result<[u8; N], u64> {
    let mut buf = [0u8; N];
    let copy_len = user_size.min(N);
    if copy_len > 0 && memory.read(arg, &mut buf[..copy_len]).await.is_err() {
        return Err(errno(EFAULT));
    }
    Ok(buf)
}

async fn write_ioctl_struct<M: UserMemory, const N: usize>(
    memory: &mut M,
    arg: u64,
    user_size: usize,
    buf: &[u8; N],
) -> Result<(), u64> {
    let copy_len = user_size.min(N);
    if copy_len > 0 && memory.write(arg, &buf[..copy_len]).await.is_err() {
        return Err(errno(EFAULT));
    }
    Ok(())
}

async fn copy_drm_string_field<M: UserMemory>(
    memory: &mut M,
    buf_ptr: u64,
    user_len: u64,
    value: &str,
) -> Result<u64, u64> {
    let bytes = value.as_bytes();
    let copy_len = (user_len as usize).min(bytes.len());
    if buf_ptr != 0 && copy_len > 0 && memory.write(buf_ptr, &bytes[..copy_len]).await.is_err() {
        return Err(errno(EFAULT));
    }
    Ok(bytes.len() as u64)
}

async fn read_u32_array<M: UserMemory>(
    memory: &M,
    ptr: u64,
    count: usize,
    limit: usize,
) -> Result<Vec<u32>, u64> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > limit || ptr == 0 {
        return Err(errno(EINVAL));
    }
    let mut raw = vec![0u8; count * 4];
    if memory.read(ptr, &mut raw).await.is_err() {
        return Err(errno(EFAULT));
    }
    Ok(raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect())
}

async fn read_u64_array<M: UserMemory>(
    memory: &M,
    ptr: u64,
    count: usize,
    limit: usize,
) -> Result<Vec<u64>, u64> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > limit || ptr == 0 {
        return Err(errno(EINVAL));
    }
    let mut raw = vec![0u8; count * 8];
    if memory.read(ptr, &mut raw).await.is_err() {
        return Err(errno(EFAULT));
    }
    Ok(raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
        .collect())
}

async fn read_execbuffer_syncobjs<M: UserMemory>(
    memory: &M,
    ptr: u64,
    count: usize,
    stride: usize,
) -> Result<Vec<DrmExecbufferSyncobj>, u64> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > MAX_EXECBUF_SYNCOBJS || ptr == 0 || !(16..=64).contains(&stride) {
        return Err(errno(EINVAL));
    }
    let mut out = Vec::with_capacity(count);
    let mut item = [0u8; 16];
    for idx in 0..count {
        let Some(addr) = ptr.checked_add((idx * stride) as u64) else {
            return Err(errno(EFAULT));
        };
        if memory.read(addr, &mut item).await.is_err() {
            return Err(errno(EFAULT));
        }
        let flags = read_u32_le(&item, 4);
        if flags & !VIRTGPU_EXECBUF_SYNCOBJ_RESET != 0 {
            return Err(errno(EINVAL));
        }
        out.push(DrmExecbufferSyncobj {
            handle: read_u32_le(&item, 0),
            flags,
            point: read_u64_le(&item, 8),
        });
    }
    Ok(out)
}

fn lookup_file_fd<R: Resources>(process: &Process<R>, fd: i32) -> Result<R::File, u64> {
    let table = process.shared.descriptors.lock();
    let Some(entry) = table.get_entry(fd) else {
        return Err(errno(EBADF));
    };
    if entry.fdflags() & FDFLAG_PATH != 0 {
        return Err(errno(EBADF));
    }
    match &entry.descriptor {
        FileDescriptor::File(open) => Ok(open.node().clone()),
        _ => Err(errno(EINVAL)),
    }
}

fn install_file_fd<R: Resources>(
    process: &Process<R>,
    file: R::File,
    cloexec: bool,
) -> Result<i32, u64> {
    let entry = Entry::<R>::new(FileDescriptor::File(OpenFile::new(file)), cloexec);
    let fd = process
        .shared
        .descriptors
        .lock()
        .insert_entry(entry)
        .map_err(io::descriptor_errno)?;
    Ok(fd as i32)
}

/// Handles `lseek(2)` on DRM / `dma-buf` / `sync_file` / `syncobj` descriptors.
/// Returns `Some(result)` when handled, `None` for regular files.
pub(super) fn lseek<R: Resources, D: Drm<R>>(
    file: &R::File,
    offset: i64,
    whence: u32,
    drm: &D,
) -> Option<u64> {
    match drm.drm_fd_kind(file)? {
        // Linux `drivers/dma-buf/dma-buf.c` `dma_buf_llseek`: only offset 0
        // with `SEEK_SET` (0) or `SEEK_END` (size) is valid.
        DrmFdKind::DmaBuf { size } => {
            if offset != 0 {
                return Some(errno(EINVAL));
            }
            match whence {
                0 => Some(0),
                2 => Some(size),
                _ => Some(errno(EINVAL)),
            }
        }
        DrmFdKind::RenderNode | DrmFdKind::SyncFile | DrmFdKind::SyncObj => Some(errno(ESPIPE)),
    }
}

/// Dispatches DRM, `virtio_gpu`, `dma-buf`, and `sync_file` ioctls on `file`.
/// Returns `Some(result)` when `file` is a DRM / `dma-buf` / `sync_file` /
/// `syncobj` descriptor, or `None` for regular files.
pub(super) async fn ioctl<R: Resources, M: UserMemory, D: Drm<R>>(
    process: &Process<R>,
    file: &R::File,
    request: u32,
    arg: u64,
    memory: &mut M,
    drm: &D,
) -> Option<u64> {
    let kind = drm.drm_fd_kind(file)?;
    let ty = ioc_type(request);
    let nr = ioc_nr(request);
    let size = ioc_size(request);
    let res = match kind {
        DrmFdKind::RenderNode => {
            if ty != DRM_IOCTL_BASE {
                return Some(errno(ENOTTY));
            }
            dispatch_drm_render_ioctl(process, file, nr, size, arg, memory, drm).await
        }
        DrmFdKind::DmaBuf { .. } => {
            if ty != DMA_BUF_BASE {
                return Some(errno(ENOTTY));
            }
            dispatch_dmabuf_ioctl(process, file, nr, size, arg, memory, drm).await
        }
        DrmFdKind::SyncFile => {
            if ty != SYNC_IOC_MAGIC {
                return Some(errno(ENOTTY));
            }
            dispatch_sync_file_ioctl(process, file, nr, size, arg, memory, drm).await
        }
        DrmFdKind::SyncObj => Err(errno(ENOTTY)),
    };
    Some(res.unwrap_or_else(|err| err))
}

async fn dispatch_dmabuf_ioctl<R: Resources, M: UserMemory, D: Drm<R>>(
    process: &Process<R>,
    file: &R::File,
    nr: u8,
    size: usize,
    arg: u64,
    memory: &mut M,
    drm: &D,
) -> Result<u64, u64> {
    match nr {
        DMA_BUF_NR_SYNC => {
            let raw = read_ioctl_struct::<_, 8>(memory, arg, size).await?;
            let flags = read_u64_le(&raw, 0);
            if flags & !DMA_BUF_SYNC_VALID_FLAGS_MASK != 0 {
                return Err(errno(EINVAL));
            }
            Ok(0)
        }
        DMA_BUF_NR_SET_NAME => {
            // Validate user string pointer is readable up to `DMA_BUF_NAME_LEN` (32).
            let mut probe = [0u8; 1];
            if memory.read(arg, &mut probe).await.is_err() {
                return Err(errno(EFAULT));
            }
            Ok(0)
        }
        DMA_BUF_NR_EXPORT_SYNC_FILE => {
            let mut raw = read_ioctl_struct::<_, 8>(memory, arg, size).await?;
            let flags = read_u32_le(&raw, 0);
            if flags == 0 || (u64::from(flags) & !DMA_BUF_SYNC_RW) != 0 {
                return Err(errno(EINVAL));
            }
            let sync_file = drm
                .dmabuf_export_sync_file(file, flags)
                .map_err(drm_errno)?;
            let fd = install_file_fd(process, sync_file, true)?;
            write_i32_le(&mut raw, 4, fd);
            if let Err(err) = write_ioctl_struct(memory, arg, size, &raw).await {
                let _ = process.shared.descriptors.lock().close(fd);
                return Err(err);
            }
            Ok(0)
        }
        DMA_BUF_NR_IMPORT_SYNC_FILE => {
            let raw = read_ioctl_struct::<_, 8>(memory, arg, size).await?;
            let flags = read_u32_le(&raw, 0);
            let fd = read_i32_le(&raw, 4);
            if flags == 0 || (u64::from(flags) & !DMA_BUF_SYNC_RW) != 0 {
                return Err(errno(EINVAL));
            }
            let sync_file = lookup_file_fd(process, fd)?;
            drm.dmabuf_import_sync_file(file, flags, &sync_file)
                .map_err(drm_errno)?;
            Ok(0)
        }
        _ => Err(errno(ENOTTY)),
    }
}

async fn dispatch_sync_file_ioctl<R: Resources, M: UserMemory, D: Drm<R>>(
    process: &Process<R>,
    file: &R::File,
    nr: u8,
    size: usize,
    arg: u64,
    memory: &mut M,
    drm: &D,
) -> Result<u64, u64> {
    match nr {
        SYNC_IOC_NR_MERGE => {
            let mut raw = read_ioctl_struct::<_, 48>(memory, arg, size).await?;
            let flags = read_u32_le(&raw, 40);
            let pad = read_u32_le(&raw, 44);
            if flags != 0 || pad != 0 {
                return Err(errno(EINVAL));
            }
            let mut name = [0u8; 32];
            name.copy_from_slice(&raw[0..32]);
            name[31] = 0;
            let fd2 = read_i32_le(&raw, 32);
            let other = lookup_file_fd(process, fd2)?;
            let merged = drm.sync_file_merge(file, &other, name).map_err(drm_errno)?;
            let new_fd = install_file_fd(process, merged, true)?;
            write_i32_le(&mut raw, 36, new_fd);
            if let Err(err) = write_ioctl_struct(memory, arg, size, &raw).await {
                let _ = process.shared.descriptors.lock().close(new_fd);
                return Err(err);
            }
            Ok(0)
        }
        SYNC_IOC_NR_FILE_INFO => {
            let mut raw = read_ioctl_struct::<_, 56>(memory, arg, size).await?;
            let flags = read_u32_le(&raw, 36);
            let pad = read_u32_le(&raw, 44);
            if flags != 0 || pad != 0 {
                return Err(errno(EINVAL));
            }
            let req_num_fences = read_u32_le(&raw, 40) as usize;
            let fence_info_ptr = read_u64_le(&raw, 48);
            let info = drm.sync_file_info(file).map_err(drm_errno)?;
            let num_fences = info.fences.len();
            if req_num_fences > 0 {
                if req_num_fences < num_fences {
                    return Err(errno(EINVAL));
                }
                if fence_info_ptr == 0 {
                    return Err(errno(EFAULT));
                }
                for (idx, fence) in info.fences.iter().enumerate() {
                    let mut entry = [0u8; 80];
                    entry[0..32].copy_from_slice(&fence.obj_name);
                    entry[32..64].copy_from_slice(&fence.driver_name);
                    write_i32_le(&mut entry, 64, fence.status);
                    write_u32_le(&mut entry, 68, fence.flags);
                    write_u64_le(&mut entry, 72, fence.timestamp_ns);
                    let Some(dst) = fence_info_ptr.checked_add((idx * 80) as u64) else {
                        return Err(errno(EFAULT));
                    };
                    if memory.write(dst, &entry).await.is_err() {
                        return Err(errno(EFAULT));
                    }
                }
            }
            raw[0..32].copy_from_slice(&info.name);
            write_i32_le(&mut raw, 32, info.status);
            write_u32_le(&mut raw, 36, info.flags);
            write_u32_le(&mut raw, 40, num_fences as u32);
            write_ioctl_struct(memory, arg, size, &raw).await?;
            Ok(0)
        }
        _ => Err(errno(ENOTTY)),
    }
}

async fn dispatch_drm_render_ioctl<R: Resources, M: UserMemory, D: Drm<R>>(
    process: &Process<R>,
    file: &R::File,
    nr: u8,
    size: usize,
    arg: u64,
    memory: &mut M,
    drm: &D,
) -> Result<u64, u64> {
    match nr {
        DRM_NR_VERSION => {
            let mut raw = read_ioctl_struct::<_, 64>(memory, arg, size).await?;
            let version = drm.drm_version(file).map_err(drm_errno)?;
            let name_len = read_u64_le(&raw, 16);
            let name_ptr = read_u64_le(&raw, 24);
            let date_len = read_u64_le(&raw, 32);
            let date_ptr = read_u64_le(&raw, 40);
            let desc_len = read_u64_le(&raw, 48);
            let desc_ptr = read_u64_le(&raw, 56);

            let actual_name_len =
                copy_drm_string_field(memory, name_ptr, name_len, version.name).await?;
            let actual_date_len =
                copy_drm_string_field(memory, date_ptr, date_len, version.date).await?;
            let actual_desc_len =
                copy_drm_string_field(memory, desc_ptr, desc_len, version.desc).await?;

            write_i32_le(&mut raw, 0, version.major);
            write_i32_le(&mut raw, 4, version.minor);
            write_i32_le(&mut raw, 8, version.patchlevel);
            write_u64_le(&mut raw, 16, actual_name_len);
            write_u64_le(&mut raw, 32, actual_date_len);
            write_u64_le(&mut raw, 48, actual_desc_len);
            write_ioctl_struct(memory, arg, size, &raw).await?;
            Ok(0)
        }
        DRM_NR_GET_CAP => {
            let mut raw = read_ioctl_struct::<_, 16>(memory, arg, size).await?;
            let cap = read_u64_le(&raw, 0);
            let value = drm.drm_get_cap(file, cap).map_err(drm_errno)?;
            write_u64_le(&mut raw, 8, value);
            write_ioctl_struct(memory, arg, size, &raw).await?;
            Ok(0)
        }
        DRM_NR_GEM_CLOSE => {
            let raw = read_ioctl_struct::<_, 8>(memory, arg, size).await?;
            let handle = read_u32_le(&raw, 0);
            let pad = read_u32_le(&raw, 4);
            if pad != 0 {
                return Err(errno(EINVAL));
            }
            drm.drm_gem_close(file, handle).map_err(drm_errno)?;
            Ok(0)
        }
        DRM_NR_PRIME_HANDLE_TO_FD => {
            let mut raw = read_ioctl_struct::<_, 12>(memory, arg, size).await?;
            let handle = read_u32_le(&raw, 0);
            let flags = read_u32_le(&raw, 4);
            if flags & !(DRM_CLOEXEC | DRM_RDWR) != 0 {
                return Err(errno(EINVAL));
            }
            let dmabuf = drm
                .drm_prime_handle_to_fd(file, handle, flags)
                .map_err(drm_errno)?;
            let fd = install_file_fd(process, dmabuf, flags & DRM_CLOEXEC != 0)?;
            write_i32_le(&mut raw, 8, fd);
            if let Err(err) = write_ioctl_struct(memory, arg, size, &raw).await {
                let _ = process.shared.descriptors.lock().close(fd);
                return Err(err);
            }
            Ok(0)
        }
        DRM_NR_PRIME_FD_TO_HANDLE => {
            let mut raw = read_ioctl_struct::<_, 12>(memory, arg, size).await?;
            let fd = read_i32_le(&raw, 8);
            let dmabuf = lookup_file_fd(process, fd)?;
            let handle = drm
                .drm_prime_fd_to_handle(file, &dmabuf)
                .await
                .map_err(drm_errno)?;
            write_u32_le(&mut raw, 0, handle);
            write_ioctl_struct(memory, arg, size, &raw).await?;
            Ok(0)
        }
        DRM_NR_VIRTGPU_GETPARAM => {
            let raw = read_ioctl_struct::<_, 16>(memory, arg, size).await?;
            let param = read_u64_le(&raw, 0);
            let value_ptr = read_u64_le(&raw, 8);
            let value = drm
                .drm_virtgpu_getparam(file, param)
                .await
                .map_err(drm_errno)?;
            // Linux `drivers/gpu/drm/virtio/virtgpu_ioctl.c` writes a 32-bit
            // `int` to `(int __user *)param->value`.
            if memory.write(value_ptr, &value.to_le_bytes()).await.is_err() {
                return Err(errno(EFAULT));
            }
            Ok(0)
        }
        DRM_NR_VIRTGPU_GET_CAPS => {
            let raw = read_ioctl_struct::<_, 24>(memory, arg, size).await?;
            let cap_set_id = read_u32_le(&raw, 0);
            let cap_set_ver = read_u32_le(&raw, 4);
            let addr = read_u64_le(&raw, 8);
            let req_size = read_u32_le(&raw, 16) as usize;
            if req_size > MAX_CAPSET_BYTES {
                return Err(errno(EINVAL));
            }
            let bytes = drm
                .drm_virtgpu_get_caps(file, cap_set_id, cap_set_ver, req_size)
                .await
                .map_err(drm_errno)?;
            if req_size > 0 {
                let mut out = vec![0u8; req_size];
                let copy_len = req_size.min(bytes.len());
                out[..copy_len].copy_from_slice(&bytes[..copy_len]);
                if memory.write(addr, &out).await.is_err() {
                    return Err(errno(EFAULT));
                }
            }
            Ok(0)
        }
        DRM_NR_VIRTGPU_CONTEXT_INIT => {
            let raw = read_ioctl_struct::<_, 16>(memory, arg, size).await?;
            let num_params = read_u32_le(&raw, 0) as usize;
            let pad = read_u32_le(&raw, 4);
            let params_ptr = read_u64_le(&raw, 8);
            if pad != 0 || num_params > MAX_CONTEXT_INIT_PARAMS {
                return Err(errno(EINVAL));
            }
            let mut params = Vec::with_capacity(num_params);
            let mut entry = [0u8; 16];
            for idx in 0..num_params {
                let Some(ptr) = params_ptr.checked_add((idx * 16) as u64) else {
                    return Err(errno(EFAULT));
                };
                if memory.read(ptr, &mut entry).await.is_err() {
                    return Err(errno(EFAULT));
                }
                let param = read_u64_le(&entry, 0);
                let value = read_u64_le(&entry, 8);
                match param {
                    VIRTGPU_CONTEXT_PARAM_CAPSET_ID => {
                        let id = u32::try_from(value).map_err(|_| errno(EINVAL))?;
                        params.push(DrmContextInitParam::CapsetId(id));
                    }
                    VIRTGPU_CONTEXT_PARAM_NUM_RINGS => {
                        let rings = u32::try_from(value).map_err(|_| errno(EINVAL))?;
                        params.push(DrmContextInitParam::NumRings(rings));
                    }
                    VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK => {
                        params.push(DrmContextInitParam::PollRingsMask(value));
                    }
                    VIRTGPU_CONTEXT_PARAM_DEBUG_NAME => {
                        let name = read_debug_name(memory, value).await?;
                        params.push(DrmContextInitParam::DebugName(name));
                    }
                    _ => return Err(errno(EINVAL)),
                }
            }
            drm.drm_virtgpu_context_init(file, params)
                .await
                .map_err(drm_errno)?;
            Ok(0)
        }
        DRM_NR_VIRTGPU_RESOURCE_CREATE_BLOB => {
            let mut raw = read_ioctl_struct::<_, 48>(memory, arg, size).await?;
            let blob_mem = read_u32_le(&raw, 0);
            let blob_flags = read_u32_le(&raw, 4);
            let blob_size = read_u64_le(&raw, 16);
            let pad = read_u32_le(&raw, 24);
            let cmd_size = read_u32_le(&raw, 28) as usize;
            let cmd_ptr = read_u64_le(&raw, 32);
            let blob_id = read_u64_le(&raw, 40);
            if pad != 0 || cmd_size > MAX_COMMAND_BYTES {
                return Err(errno(EINVAL));
            }
            let cmd = if cmd_size > 0 {
                if cmd_ptr == 0 {
                    return Err(errno(EFAULT));
                }
                let mut buf = vec![0u8; cmd_size];
                if memory.read(cmd_ptr, &mut buf).await.is_err() {
                    return Err(errno(EFAULT));
                }
                buf
            } else {
                Vec::new()
            };
            let resp = drm
                .drm_virtgpu_create_blob(
                    file,
                    DrmBlobCreateRequest {
                        blob_mem,
                        blob_flags,
                        size: blob_size,
                        blob_id,
                        cmd,
                    },
                )
                .await
                .map_err(drm_errno)?;
            write_u32_le(&mut raw, 8, resp.bo_handle);
            write_u32_le(&mut raw, 12, resp.res_handle);
            write_ioctl_struct(memory, arg, size, &raw).await?;
            Ok(0)
        }
        DRM_NR_VIRTGPU_RESOURCE_INFO => {
            let mut raw = read_ioctl_struct::<_, 16>(memory, arg, size).await?;
            let bo_handle = read_u32_le(&raw, 0);
            let info = drm
                .drm_virtgpu_resource_info(file, bo_handle)
                .map_err(drm_errno)?;
            write_u32_le(&mut raw, 4, info.res_handle);
            write_u32_le(&mut raw, 8, info.size);
            write_u32_le(&mut raw, 12, info.blob_mem);
            write_ioctl_struct(memory, arg, size, &raw).await?;
            Ok(0)
        }
        DRM_NR_VIRTGPU_MAP => {
            let mut raw = read_ioctl_struct::<_, 16>(memory, arg, size).await?;
            let handle = read_u32_le(&raw, 8);
            let pad = read_u32_le(&raw, 12);
            if pad != 0 {
                return Err(errno(EINVAL));
            }
            let offset = drm.drm_virtgpu_map(file, handle).map_err(drm_errno)?;
            write_u64_le(&mut raw, 0, offset);
            write_ioctl_struct(memory, arg, size, &raw).await?;
            Ok(0)
        }
        DRM_NR_VIRTGPU_WAIT => {
            let raw = read_ioctl_struct::<_, 8>(memory, arg, size).await?;
            let handle = read_u32_le(&raw, 0);
            let flags = read_u32_le(&raw, 4);
            if handle == 0 || flags & !VIRTGPU_WAIT_NOWAIT != 0 {
                return Err(errno(EINVAL));
            }
            drm.drm_virtgpu_wait(file, handle, flags)
                .await
                .map_err(drm_errno)?;
            Ok(0)
        }
        DRM_NR_VIRTGPU_EXECBUFFER => {
            let mut raw = read_ioctl_struct::<_, 64>(memory, arg, size).await?;
            let flags = read_u32_le(&raw, 0);
            let cmd_size = read_u32_le(&raw, 4) as usize;
            let cmd_ptr = read_u64_le(&raw, 8);
            let bo_handles_ptr = read_u64_le(&raw, 16);
            let num_bo_handles = read_u32_le(&raw, 24) as usize;
            let fence_fd = read_i32_le(&raw, 28);
            let ring_idx = if flags & VIRTGPU_EXECBUF_RING_IDX != 0 {
                read_u32_le(&raw, 32)
            } else {
                0
            };
            let syncobj_stride = read_u32_le(&raw, 36) as usize;
            let num_in_syncobjs = read_u32_le(&raw, 40) as usize;
            let num_out_syncobjs = read_u32_le(&raw, 44) as usize;
            let in_syncobjs_ptr = read_u64_le(&raw, 48);
            let out_syncobjs_ptr = read_u64_le(&raw, 56);

            let valid_flags = VIRTGPU_EXECBUF_FENCE_FD_IN
                | VIRTGPU_EXECBUF_FENCE_FD_OUT
                | VIRTGPU_EXECBUF_RING_IDX;
            if flags & !valid_flags != 0 || cmd_size > MAX_COMMAND_BYTES {
                return Err(errno(EINVAL));
            }
            let command = if cmd_size > 0 {
                if cmd_ptr == 0 {
                    return Err(errno(EFAULT));
                }
                let mut buf = vec![0u8; cmd_size];
                if memory.read(cmd_ptr, &mut buf).await.is_err() {
                    return Err(errno(EFAULT));
                }
                buf
            } else {
                Vec::new()
            };
            let bo_handles = read_u32_array(
                memory,
                bo_handles_ptr,
                num_bo_handles,
                MAX_EXECBUF_BO_HANDLES,
            )
            .await?;
            let in_syncobjs =
                read_execbuffer_syncobjs(memory, in_syncobjs_ptr, num_in_syncobjs, syncobj_stride)
                    .await?;
            let out_syncobjs = read_execbuffer_syncobjs(
                memory,
                out_syncobjs_ptr,
                num_out_syncobjs,
                syncobj_stride,
            )
            .await?;
            let in_fence_file = if flags & VIRTGPU_EXECBUF_FENCE_FD_IN != 0 {
                Some(lookup_file_fd(process, fence_fd)?)
            } else {
                None
            };
            let want_out_fence = flags & VIRTGPU_EXECBUF_FENCE_FD_OUT != 0;
            let out_fence = drm
                .drm_virtgpu_execbuffer(
                    file,
                    DrmExecbufferRequest {
                        flags,
                        ring_idx,
                        command,
                        bo_handles,
                        in_syncobjs,
                        out_syncobjs,
                        in_fence_file,
                        want_out_fence,
                    },
                )
                .await
                .map_err(drm_errno)?;
            if want_out_fence {
                let sync_file = out_fence.ok_or_else(|| errno(EIO))?;
                let out_fd = install_file_fd(process, sync_file, true)?;
                write_i32_le(&mut raw, 28, out_fd);
                if let Err(err) = write_ioctl_struct(memory, arg, size, &raw).await {
                    let _ = process.shared.descriptors.lock().close(out_fd);
                    return Err(err);
                }
            }
            Ok(0)
        }
        DRM_NR_SYNCOBJ_CREATE => {
            let mut raw = read_ioctl_struct::<_, 8>(memory, arg, size).await?;
            let flags = read_u32_le(&raw, 4);
            if flags & !DRM_SYNCOBJ_CREATE_SIGNALED != 0 {
                return Err(errno(EINVAL));
            }
            let handle = drm.drm_syncobj_create(file, flags).map_err(drm_errno)?;
            write_u32_le(&mut raw, 0, handle);
            write_ioctl_struct(memory, arg, size, &raw).await?;
            Ok(0)
        }
        DRM_NR_SYNCOBJ_DESTROY => {
            let raw = read_ioctl_struct::<_, 8>(memory, arg, size).await?;
            let handle = read_u32_le(&raw, 0);
            let pad = read_u32_le(&raw, 4);
            if pad != 0 {
                return Err(errno(EINVAL));
            }
            drm.drm_syncobj_destroy(file, handle).map_err(drm_errno)?;
            Ok(0)
        }
        DRM_NR_SYNCOBJ_HANDLE_TO_FD => {
            let mut raw = read_ioctl_struct::<_, 16>(memory, arg, size).await?;
            let handle = read_u32_le(&raw, 0);
            let flags = read_u32_le(&raw, 4);
            let pad = read_u32_le(&raw, 12);
            if pad != 0 || flags & !DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE != 0 {
                return Err(errno(EINVAL));
            }
            let exported = drm
                .drm_syncobj_handle_to_fd(file, handle, flags)
                .map_err(drm_errno)?;
            let fd = install_file_fd(process, exported, true)?;
            write_i32_le(&mut raw, 8, fd);
            if let Err(err) = write_ioctl_struct(memory, arg, size, &raw).await {
                let _ = process.shared.descriptors.lock().close(fd);
                return Err(err);
            }
            Ok(0)
        }
        DRM_NR_SYNCOBJ_FD_TO_HANDLE => {
            let mut raw = read_ioctl_struct::<_, 16>(memory, arg, size).await?;
            let handle = read_u32_le(&raw, 0);
            let flags = read_u32_le(&raw, 4);
            let fd = read_i32_le(&raw, 8);
            let pad = read_u32_le(&raw, 12);
            if pad != 0 || flags & !DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE != 0 {
                return Err(errno(EINVAL));
            }
            let source = lookup_file_fd(process, fd)?;
            let out_handle = drm
                .drm_syncobj_fd_to_handle(file, handle, flags, &source)
                .map_err(drm_errno)?;
            write_u32_le(&mut raw, 0, out_handle);
            write_ioctl_struct(memory, arg, size, &raw).await?;
            Ok(0)
        }
        DRM_NR_SYNCOBJ_RESET => {
            let raw = read_ioctl_struct::<_, 16>(memory, arg, size).await?;
            let handles_ptr = read_u64_le(&raw, 0);
            let count = read_u32_le(&raw, 8) as usize;
            let pad = read_u32_le(&raw, 12);
            if pad != 0 || count == 0 {
                return Err(errno(EINVAL));
            }
            let handles = read_u32_array(memory, handles_ptr, count, MAX_SYNCOBJ_ARRAY).await?;
            drm.drm_syncobj_reset(file, &handles).map_err(drm_errno)?;
            Ok(0)
        }
        DRM_NR_SYNCOBJ_SIGNAL => {
            let raw = read_ioctl_struct::<_, 16>(memory, arg, size).await?;
            let handles_ptr = read_u64_le(&raw, 0);
            let count = read_u32_le(&raw, 8) as usize;
            let pad = read_u32_le(&raw, 12);
            if pad != 0 || count == 0 {
                return Err(errno(EINVAL));
            }
            let handles = read_u32_array(memory, handles_ptr, count, MAX_SYNCOBJ_ARRAY).await?;
            drm.drm_syncobj_signal(file, &handles).map_err(drm_errno)?;
            Ok(0)
        }
        DRM_NR_SYNCOBJ_WAIT => {
            let mut raw = read_ioctl_struct::<_, 32>(memory, arg, size).await?;
            let handles_ptr = read_u64_le(&raw, 0);
            let timeout_nsec = read_i64_le(&raw, 8);
            let count = read_u32_le(&raw, 16) as usize;
            let flags = read_u32_le(&raw, 20);
            let pad = read_u32_le(&raw, 28);
            let valid_flags = DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL
                | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT
                | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE;
            if pad != 0 || count == 0 || flags & !valid_flags != 0 {
                return Err(errno(EINVAL));
            }
            let handles = read_u32_array(memory, handles_ptr, count, MAX_SYNCOBJ_ARRAY).await?;
            let points = vec![0u64; count];
            let first_signaled = drm
                .drm_syncobj_timeline_wait(file, &handles, &points, timeout_nsec, flags)
                .await
                .map_err(drm_errno)?;
            write_u32_le(&mut raw, 24, first_signaled);
            write_ioctl_struct(memory, arg, size, &raw).await?;
            Ok(0)
        }
        DRM_NR_SYNCOBJ_TIMELINE_WAIT => {
            let mut raw = read_ioctl_struct::<_, 40>(memory, arg, size).await?;
            let handles_ptr = read_u64_le(&raw, 0);
            let points_ptr = read_u64_le(&raw, 8);
            let timeout_nsec = read_i64_le(&raw, 16);
            let count = read_u32_le(&raw, 24) as usize;
            let flags = read_u32_le(&raw, 28);
            let pad = read_u32_le(&raw, 36);
            let valid_flags = DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL
                | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT
                | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE;
            if pad != 0 || count == 0 || flags & !valid_flags != 0 {
                return Err(errno(EINVAL));
            }
            let handles = read_u32_array(memory, handles_ptr, count, MAX_SYNCOBJ_ARRAY).await?;
            let points = if points_ptr == 0 {
                vec![0u64; count]
            } else {
                read_u64_array(memory, points_ptr, count, MAX_SYNCOBJ_ARRAY).await?
            };
            let first_signaled = drm
                .drm_syncobj_timeline_wait(file, &handles, &points, timeout_nsec, flags)
                .await
                .map_err(drm_errno)?;
            write_u32_le(&mut raw, 32, first_signaled);
            write_ioctl_struct(memory, arg, size, &raw).await?;
            Ok(0)
        }
        DRM_NR_SYNCOBJ_QUERY => {
            let raw = read_ioctl_struct::<_, 24>(memory, arg, size).await?;
            let handles_ptr = read_u64_le(&raw, 0);
            let points_ptr = read_u64_le(&raw, 8);
            let count = read_u32_le(&raw, 16) as usize;
            let flags = read_u32_le(&raw, 20);
            if count == 0 || flags & !DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED != 0 {
                return Err(errno(EINVAL));
            }
            let handles = read_u32_array(memory, handles_ptr, count, MAX_SYNCOBJ_ARRAY).await?;
            let values = drm
                .drm_syncobj_query(file, &handles, flags)
                .map_err(drm_errno)?;
            let mut out = Vec::with_capacity(values.len() * 8);
            for v in values {
                out.extend_from_slice(&v.to_le_bytes());
            }
            if memory.write(points_ptr, &out).await.is_err() {
                return Err(errno(EFAULT));
            }
            Ok(0)
        }
        DRM_NR_SYNCOBJ_TIMELINE_SIGNAL => {
            let raw = read_ioctl_struct::<_, 24>(memory, arg, size).await?;
            let handles_ptr = read_u64_le(&raw, 0);
            let points_ptr = read_u64_le(&raw, 8);
            let count = read_u32_le(&raw, 16) as usize;
            let flags = read_u32_le(&raw, 20);
            if count == 0 || flags != 0 {
                return Err(errno(EINVAL));
            }
            let handles = read_u32_array(memory, handles_ptr, count, MAX_SYNCOBJ_ARRAY).await?;
            let points = read_u64_array(memory, points_ptr, count, MAX_SYNCOBJ_ARRAY).await?;
            drm.drm_syncobj_timeline_signal(file, &handles, &points)
                .map_err(drm_errno)?;
            Ok(0)
        }
        DRM_NR_SYNCOBJ_TRANSFER => {
            let raw = read_ioctl_struct::<_, 32>(memory, arg, size).await?;
            let src_handle = read_u32_le(&raw, 0);
            let dst_handle = read_u32_le(&raw, 4);
            let src_point = read_u64_le(&raw, 8);
            let dst_point = read_u64_le(&raw, 16);
            let flags = read_u32_le(&raw, 24);
            let pad = read_u32_le(&raw, 28);
            let valid_flags =
                DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE;
            if pad != 0 || flags & !valid_flags != 0 {
                return Err(errno(EINVAL));
            }
            drm.drm_syncobj_transfer(file, src_handle, dst_handle, src_point, dst_point, flags)
                .map_err(drm_errno)?;
            Ok(0)
        }
        DRM_NR_SYNCOBJ_EVENTFD => {
            let raw = read_ioctl_struct::<_, 24>(memory, arg, size).await?;
            let handle = read_u32_le(&raw, 0);
            let flags = read_u32_le(&raw, 4);
            let point = read_u64_le(&raw, 8);
            let fd = read_i32_le(&raw, 16);
            let pad = read_u32_le(&raw, 20);
            let valid_flags =
                DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE;
            if pad != 0 || flags & !valid_flags != 0 {
                return Err(errno(EINVAL));
            }
            let eventfd = {
                let table = process.shared.descriptors.lock();
                let Some(entry) = table.get_entry(fd) else {
                    return Err(errno(EBADF));
                };
                match &entry.descriptor {
                    FileDescriptor::Event(ev) => ev.clone(),
                    _ => return Err(errno(EINVAL)),
                }
            };
            drm.drm_syncobj_eventfd(file, handle, point, flags, eventfd)
                .map_err(drm_errno)?;
            Ok(0)
        }
        _ => Err(errno(ENOTTY)),
    }
}

async fn read_debug_name<M: UserMemory>(memory: &M, ptr: u64) -> Result<String, u64> {
    if ptr == 0 {
        return Err(errno(EFAULT));
    }
    let mut bytes = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    for offset in 0..64u64 {
        let Some(addr) = ptr.checked_add(offset) else {
            return Err(errno(EFAULT));
        };
        if memory.read(addr, &mut byte).await.is_err() {
            return Err(errno(EFAULT));
        }
        if byte[0] == 0 {
            break;
        }
        bytes.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
