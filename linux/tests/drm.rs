#![cfg(feature = "runtime")]
//! Dual-architecture (`x86-64` and `aarch64`) ABI and UAPI tests for Linux
//! DRM render node (`virtio_gpu`), timeline `syncobj`, `dma-buf` PRIME, and
//! `sync_file` syscalls (`ioctl`, `mmap`, `lseek`, `poll`, `epoll`).

use core::future::Future;
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::ptr::NonNull;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

helios_hal::critical_section::set_local_interrupt_mask_impl!(
    helios_hal::critical_section::NoopInterruptMask
);

use bytes::Bytes;
use helios_hal::device::{DeviceRegion, DeviceRegionAttributes};
use helios_hal::iommu::PhysicalRange;
use helios_hal::native::SharedDeviceMapping;
use helios_hal::vmm::PageFlags;
use helios_linux::abi::Abi;
use helios_linux::syscall::{
    Call, Clock, Credentials, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, DMA_BUF_IOCTL_IMPORT_SYNC_FILE,
    DMA_BUF_IOCTL_SYNC, DMA_BUF_SYNC_END, DMA_BUF_SYNC_RW, DRM_CAP_PRIME, DRM_CAP_SYNCOBJ,
    DRM_CAP_SYNCOBJ_TIMELINE, DRM_CAP_TIMESTAMP_MONOTONIC, DRM_CLOEXEC, DRM_IOCTL_GEM_CLOSE,
    DRM_IOCTL_GET_CAP, DRM_IOCTL_PRIME_FD_TO_HANDLE, DRM_IOCTL_PRIME_HANDLE_TO_FD,
    DRM_IOCTL_SYNCOBJ_CREATE, DRM_IOCTL_SYNCOBJ_DESTROY, DRM_IOCTL_SYNCOBJ_EVENTFD,
    DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, DRM_IOCTL_SYNCOBJ_QUERY,
    DRM_IOCTL_SYNCOBJ_RESET, DRM_IOCTL_SYNCOBJ_SIGNAL, DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL,
    DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT, DRM_IOCTL_SYNCOBJ_TRANSFER, DRM_IOCTL_SYNCOBJ_WAIT,
    DRM_IOCTL_VERSION, DRM_IOCTL_VIRTGPU_CONTEXT_INIT, DRM_IOCTL_VIRTGPU_EXECBUFFER,
    DRM_IOCTL_VIRTGPU_GET_CAPS, DRM_IOCTL_VIRTGPU_GETPARAM, DRM_IOCTL_VIRTGPU_MAP,
    DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, DRM_IOCTL_VIRTGPU_RESOURCE_INFO,
    DRM_IOCTL_VIRTGPU_WAIT, DRM_PRIME_CAP_EXPORT, DRM_PRIME_CAP_IMPORT, DRM_RDWR,
    DRM_SYNCOBJ_CREATE_SIGNALED, DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE,
    DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE, DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED,
    DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE,
    DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT, Denied, Drm, DrmBlobCreateRequest,
    DrmBlobCreateResponse, DrmContextInitParam, DrmDeviceMap, DrmError, DrmExecbufferRequest,
    DrmFdKind, DrmPollState, DrmResourceInfo, DrmSyncFenceInfo, DrmSyncFileInfo, DrmVersionInfo,
    Filesystem, MapError, MemoryFault, MemoryTotals, Network, Process, READY_IN, Region, Resources,
    SYNC_IOC_FILE_INFO, SYNC_IOC_MERGE, SpawnError, SpawnedProcess, SpawnedThread, Start, Stdio,
    Stream, SyscallOutcome, System, Thread, Tty, UserMemory, VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
    VIRTGPU_BLOB_FLAG_USE_SHAREABLE, VIRTGPU_BLOB_MEM_HOST3D, VIRTGPU_CONTEXT_PARAM_CAPSET_ID,
    VIRTGPU_CONTEXT_PARAM_DEBUG_NAME, VIRTGPU_CONTEXT_PARAM_NUM_RINGS,
    VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK, VIRTGPU_EXECBUF_FENCE_FD_IN,
    VIRTGPU_EXECBUF_FENCE_FD_OUT, VIRTGPU_EXECBUF_RING_IDX, VIRTGPU_EXECBUF_SYNCOBJ_RESET,
    VIRTGPU_PARAM_3D_FEATURES, VIRTGPU_PARAM_BLOB_ALIGNMENT, VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS,
    VIRTGPU_WAIT_NOWAIT, VirtualMemory, WriteError, dispatch, standard_streams,
};
use helios_sync::Notify;
use helios_unix::{EventFd, FileDescriptor, FileDescriptorEntry, NoNetwork, OpenFile};

const PAGE: u64 = 4096;
const LOWEST: u64 = PAGE;
const BREAK: u64 = 0x50_0000;

const EINVAL: u64 = 22;
const ESPIPE: u64 = 29;
const ETIME: u64 = 62;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;

const SEEK_END: u64 = 2;
const EPOLL_CTL_ADD: u64 = 1;
const EPOLLIN: u32 = 0x001;
const POLLIN: i16 = 0x001;

#[derive(Clone, Copy)]
struct AbiNums {
    abi: Abi,
    close: u64,
    lseek: u64,
    mmap: u64,
    munmap: u64,
    ioctl: u64,
    ppoll: u64,
    epoll_create1: u64,
    epoll_ctl: u64,
    epoll_pwait: u64,
    eventfd2: u64,
}

const X86_64: AbiNums = AbiNums {
    abi: Abi::X86_64,
    close: 3,
    lseek: 8,
    mmap: 9,
    munmap: 11,
    ioctl: 16,
    ppoll: 271,
    epoll_create1: 291,
    epoll_ctl: 233,
    epoll_pwait: 281,
    eventfd2: 290,
};

const AARCH64: AbiNums = AbiNums {
    abi: Abi::Aarch64,
    close: 57,
    lseek: 62,
    mmap: 222,
    munmap: 215,
    ioctl: 29,
    ppoll: 73,
    epoll_create1: 20,
    epoll_ctl: 21,
    epoll_pwait: 22,
    eventfd2: 19,
};

fn both_abis() -> [AbiNums; 2] {
    [X86_64, AARCH64]
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("mock DRM syscall unexpectedly parked"),
    }
}

fn errno_val(ret: u64) -> u64 {
    0u64.wrapping_sub(ret)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MockFile {
    RenderNode(u32),
    DmaBuf { id: u32, size: u64 },
    SyncFile { id: u32 },
    SyncObj { id: u32 },
}

struct MockResources;

impl Resources for MockResources {
    type File = MockFile;
    type Network = NoNetwork;
    type Data = u64;
    type Inotify = helios_unix::NoInotify;
}

struct MockMemory {
    pages: BTreeMap<u64, [u8; PAGE as usize]>,
    regions: Vec<Region>,
    device_maps: Vec<(u64, u64, u64, u64)>, // (va, len, phys_base, offset)
    next_va: u64,
}

impl MockMemory {
    fn new() -> Self {
        let mut mem = Self {
            pages: BTreeMap::new(),
            regions: Vec::new(),
            device_maps: Vec::new(),
            next_va: 0x2000_0000,
        };
        // Scratch data area for ioctl structs and user buffers.
        let rw = PageFlags::READ | PageFlags::WRITE;
        mem.map_at(0x1000_0000, 64 * PAGE, rw).unwrap();
        mem
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            let a = addr + i as u64;
            let page = a & !(PAGE - 1);
            let off = (a & (PAGE - 1)) as usize;
            self.pages.entry(page).or_insert([0u8; PAGE as usize])[off] = b;
        }
    }

    fn read_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, slot) in out.iter_mut().enumerate() {
            let a = addr + i as u64;
            let page = a & !(PAGE - 1);
            let off = (a & (PAGE - 1)) as usize;
            *slot = self.pages.get(&page).map_or(0, |p| p[off]);
        }
        out
    }

    fn read_u32(&self, addr: u64) -> u32 {
        u32::from_le_bytes(self.read_bytes(addr, 4).try_into().unwrap())
    }

    fn read_i32(&self, addr: u64) -> i32 {
        i32::from_le_bytes(self.read_bytes(addr, 4).try_into().unwrap())
    }

    fn read_u64(&self, addr: u64) -> u64 {
        u64::from_le_bytes(self.read_bytes(addr, 8).try_into().unwrap())
    }

    fn write_u32(&mut self, addr: u64, v: u32) {
        self.write_bytes(addr, &v.to_le_bytes());
    }

    fn write_u64(&mut self, addr: u64, v: u64) {
        self.write_bytes(addr, &v.to_le_bytes());
    }
}

impl UserMemory for MockMemory {
    async fn read(&self, address: u64, into: &mut [u8]) -> Result<(), MemoryFault> {
        if address < LOWEST {
            return Err(MemoryFault);
        }
        let bytes = self.read_bytes(address, into.len());
        into.copy_from_slice(&bytes);
        Ok(())
    }

    async fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryFault> {
        if address < LOWEST {
            return Err(MemoryFault);
        }
        self.write_bytes(address, bytes);
        Ok(())
    }

    async fn check_writable(&self, address: u64, _length: usize) -> Result<(), MemoryFault> {
        if address < LOWEST {
            return Err(MemoryFault);
        }
        Ok(())
    }

    async fn atomic_load_u32(&self, address: u64) -> Result<u32, MemoryFault> {
        if address < LOWEST {
            return Err(MemoryFault);
        }
        Ok(self.read_u32(address))
    }

    fn try_atomic_load_u32(&self, address: u64) -> Result<Option<u32>, MemoryFault> {
        if address < LOWEST {
            return Err(MemoryFault);
        }
        Ok(Some(self.read_u32(address)))
    }

    async fn atomic_store_u32(&mut self, address: u64, value: u32) -> Result<(), MemoryFault> {
        if address < LOWEST {
            return Err(MemoryFault);
        }
        self.write_u32(address, value);
        Ok(())
    }

    async fn atomic_compare_exchange_u32(
        &mut self,
        address: u64,
        expected: u32,
        new: u32,
    ) -> Result<Result<u32, u32>, MemoryFault> {
        if address < LOWEST {
            return Err(MemoryFault);
        }
        let cur = self.read_u32(address);
        if cur == expected {
            self.write_u32(address, new);
            Ok(Ok(cur))
        } else {
            Ok(Err(cur))
        }
    }
}

impl VirtualMemory for MockMemory {
    fn lowest_address(&self) -> u64 {
        LOWEST
    }

    fn map_anywhere(&mut self, hint: u64, length: u64, access: PageFlags) -> Result<u64, MapError> {
        let start = if hint >= LOWEST && self.region(hint, hint + length).is_none() {
            hint
        } else {
            let s = self.next_va;
            self.next_va += length + PAGE;
            s
        };
        self.map_at(start, length, access)?;
        Ok(start)
    }

    fn map_at(&mut self, address: u64, length: u64, access: PageFlags) -> Result<(), MapError> {
        self.unmap(address, length);
        self.regions.push(Region {
            start: address,
            end: address + length,
            access,
        });
        Ok(())
    }

    fn map_device_at(
        &mut self,
        address: u64,
        length: u64,
        access: PageFlags,
        mapping: Arc<SharedDeviceMapping>,
        offset: u64,
    ) -> Result<(), MapError> {
        self.unmap(address, length);
        self.regions.push(Region {
            start: address,
            end: address + length,
            access,
        });
        self.device_maps
            .push((address, length, mapping.region().physical.start, offset));
        Ok(())
    }

    fn map_device_anywhere(
        &mut self,
        hint: u64,
        length: u64,
        access: PageFlags,
        mapping: Arc<SharedDeviceMapping>,
        offset: u64,
    ) -> Result<u64, MapError> {
        let start = if hint >= LOWEST && self.region(hint, hint + length).is_none() {
            hint
        } else {
            let s = self.next_va;
            self.next_va += length + PAGE;
            s
        };
        self.map_device_at(start, length, access, mapping, offset)?;
        Ok(start)
    }

    fn unmap(&mut self, address: u64, length: u64) {
        let end = address + length;
        self.regions.retain(|r| r.end <= address || r.start >= end);
        self.device_maps
            .retain(|&(s, l, _, _)| s + l <= address || s >= end);
    }

    fn protect(&mut self, _address: u64, _length: u64, _access: PageFlags) -> Result<(), MapError> {
        Ok(())
    }

    fn discard(&mut self, _address: u64, _length: u64) {}

    fn remap(
        &mut self,
        _from: u64,
        _length: u64,
        _to: u64,
        _new_length: u64,
    ) -> Result<(), MapError> {
        Err(MapError::Address)
    }

    fn region(&self, start: u64, end: u64) -> Option<Region> {
        self.regions
            .iter()
            .copied()
            .find(|r| r.start < end && r.end > start)
    }

    fn free_range(&self, hint: u64, length: u64) -> Option<u64> {
        if hint >= LOWEST && self.region(hint, hint + length).is_none() {
            Some(hint)
        } else {
            Some(self.next_va)
        }
    }

    async fn populate(&mut self, address: u64, bytes: &[u8]) -> Result<(), MapError> {
        self.write_bytes(address, bytes);
        Ok(())
    }
}

struct MockThread;

impl Thread<MockResources> for MockThread {
    fn thread_pointer(&self) -> u64 {
        0
    }

    fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
        Err(Denied)
    }

    fn spawn_thread(
        &mut self,
        _: Process<MockResources>,
        _: SpawnedThread,
    ) -> Result<(), SpawnError> {
        Err(SpawnError::Busy)
    }

    async fn spawn_process(&mut self, _: SpawnedProcess<MockResources>) -> Result<(), SpawnError> {
        Err(SpawnError::Busy)
    }
}

#[derive(Clone, Debug)]
struct RecordedExec {
    ring_idx: u32,
    command: Vec<u8>,
    bo_handles: Vec<u32>,
    in_count: usize,
    out_count: usize,
    has_in_fence: bool,
    want_out_fence: bool,
}

#[derive(Default)]
struct DrmRecorder {
    context_params: Vec<DrmContextInitParam>,
    last_blob_req: Option<DrmBlobCreateRequest>,
    last_exec: Option<RecordedExec>,
    last_eventfd: Option<(u32, u64, u32)>,
    sync_file_signaled: BTreeMap<u32, bool>,
    sync_file_notify: Arc<Notify>,
    syncobj_points: BTreeMap<u32, u64>,
    closed_gems: Vec<u32>,
    next_id: u32,
}

struct MockHost {
    state: Arc<Mutex<DrmRecorder>>,
}

impl MockHost {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(DrmRecorder {
                next_id: 10,
                ..DrmRecorder::default()
            })),
        }
    }
}

impl Stdio for MockHost {
    async fn write(&mut self, _: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
        Ok(bytes.len())
    }
    async fn read_input(&mut self, _: usize) -> Result<Bytes, Denied> {
        Ok(Bytes::new())
    }
}

impl Clock for MockHost {
    fn now_nanos(&self) -> u64 {
        1_000_000
    }
    async fn sleep_until(&self, _: u64) {}
}

impl System for MockHost {
    fn realtime_nanos(&self) -> u64 {
        1_000_000
    }
    fn set_realtime_nanos(&mut self, _: u64) -> Result<(), Denied> {
        Err(Denied)
    }
    fn cpu_nanos(&self) -> u64 {
        0
    }
    fn fill_random(&mut self, buf: &mut [u8]) {
        buf.fill(0x5a);
    }
    fn memory(&self) -> MemoryTotals {
        MemoryTotals {
            total_bytes: 1 << 30,
            free_bytes: 1 << 29,
        }
    }
    fn process_count(&self) -> u32 {
        1
    }
    fn kernel_version(&self) -> &str {
        "6.12.0-helios"
    }
}

impl Network<NoNetwork> for MockHost {
    fn to_ip(&self, address: core::convert::Infallible) -> helios_linux::syscall::IpAddr {
        match address {}
    }
    fn encode_ip(&self, _: helios_linux::syscall::IpAddr) -> core::convert::Infallible {
        unreachable!()
    }
}

impl Tty for MockHost {}
impl Filesystem<MockResources> for MockHost {}

fn noop_drop(_: NonNull<()>) {}

fn fake_device_mapping(base: u64, bytes: u64) -> Arc<SharedDeviceMapping> {
    let region = DeviceRegion {
        physical: PhysicalRange { start: base, bytes },
        attributes: DeviceRegionAttributes::WRITE_COMBINING_MEMORY,
    };
    // SAFETY: synthetic host-test mapping with no backing allocation and a no-op destructor.
    Arc::new(unsafe { SharedDeviceMapping::new(region, None, NonNull::dangling(), noop_drop) })
}

impl helios_linux::syscall::UnixBridge<MockResources> for MockHost {}

impl Drm<MockResources> for MockHost {
    fn drm_fd_kind(&self, file: &MockFile) -> Option<DrmFdKind> {
        Some(match *file {
            MockFile::RenderNode(_) => DrmFdKind::RenderNode,
            MockFile::DmaBuf { size, .. } => DrmFdKind::DmaBuf { size },
            MockFile::SyncFile { .. } => DrmFdKind::SyncFile,
            MockFile::SyncObj { .. } => DrmFdKind::SyncObj,
        })
    }

    fn drm_poll_state(&self, file: &MockFile) -> Option<DrmPollState> {
        match *file {
            MockFile::SyncFile { id } => {
                let st = self.state.lock().unwrap();
                let signaled = st.sync_file_signaled.get(&id).copied().unwrap_or(false);
                Some(if signaled {
                    DrmPollState {
                        ready_mask: READY_IN,
                        notifies: Vec::new(),
                    }
                } else {
                    DrmPollState {
                        ready_mask: 0,
                        notifies: vec![st.sync_file_notify.clone()],
                    }
                })
            }
            MockFile::RenderNode(_) | MockFile::DmaBuf { .. } | MockFile::SyncObj { .. } => {
                Some(DrmPollState::default())
            }
        }
    }

    async fn drm_prepare_mmap(
        &self,
        file: &MockFile,
        offset: u64,
        length: u64,
        _access: PageFlags,
        is_shared: bool,
    ) -> Option<Result<DrmDeviceMap, DrmError>> {
        if !is_shared {
            return Some(Err(DrmError::Invalid));
        }
        match *file {
            MockFile::RenderNode(_) if offset == 0x1_0000_0000 && length <= 4 * PAGE => {
                Some(Ok(DrmDeviceMap {
                    mapping: fake_device_mapping(0x8000_0000, 4 * PAGE),
                    offset: 0,
                }))
            }
            MockFile::DmaBuf { size, .. } if offset + length <= size => Some(Ok(DrmDeviceMap {
                mapping: fake_device_mapping(0x8000_0000, size),
                offset,
            })),
            _ => Some(Err(DrmError::Invalid)),
        }
    }

    fn drm_version(&self, file: &MockFile) -> Result<DrmVersionInfo, DrmError> {
        match file {
            MockFile::RenderNode(_) => Ok(DrmVersionInfo {
                major: 0,
                minor: 1,
                patchlevel: 0,
                name: "virtio_gpu",
                date: "0",
                desc: "virtio GPU",
            }),
            _ => Err(DrmError::NotTty),
        }
    }

    fn drm_get_cap(&self, file: &MockFile, capability: u64) -> Result<u64, DrmError> {
        if !matches!(file, MockFile::RenderNode(_)) {
            return Err(DrmError::NotTty);
        }
        match capability {
            DRM_CAP_PRIME => Ok(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT),
            DRM_CAP_TIMESTAMP_MONOTONIC | DRM_CAP_SYNCOBJ | DRM_CAP_SYNCOBJ_TIMELINE => Ok(1),
            _ => Err(DrmError::Invalid),
        }
    }

    async fn drm_virtgpu_getparam(&self, file: &MockFile, param: u64) -> Result<u32, DrmError> {
        if !matches!(file, MockFile::RenderNode(_)) {
            return Err(DrmError::NotTty);
        }
        match param {
            VIRTGPU_PARAM_3D_FEATURES => Ok(1),
            VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS => Ok(1 << 4),
            VIRTGPU_PARAM_BLOB_ALIGNMENT => Ok(4096),
            _ => Err(DrmError::Invalid),
        }
    }

    async fn drm_virtgpu_get_caps(
        &self,
        _file: &MockFile,
        cap_set_id: u32,
        _cap_set_ver: u32,
        max_size: usize,
    ) -> Result<Vec<u8>, DrmError> {
        if cap_set_id != 4 {
            return Err(DrmError::Invalid);
        }
        let mut payload = vec![0xABu8; 32];
        payload.truncate(max_size);
        Ok(payload)
    }

    async fn drm_virtgpu_context_init(
        &self,
        _file: &MockFile,
        params: Vec<DrmContextInitParam>,
    ) -> Result<(), DrmError> {
        self.state.lock().unwrap().context_params = params;
        Ok(())
    }

    async fn drm_virtgpu_create_blob(
        &self,
        _file: &MockFile,
        request: DrmBlobCreateRequest,
    ) -> Result<DrmBlobCreateResponse, DrmError> {
        self.state.lock().unwrap().last_blob_req = Some(request);
        Ok(DrmBlobCreateResponse {
            bo_handle: 7,
            res_handle: 42,
        })
    }

    fn drm_virtgpu_resource_info(
        &self,
        _file: &MockFile,
        bo_handle: u32,
    ) -> Result<DrmResourceInfo, DrmError> {
        if bo_handle != 7 {
            return Err(DrmError::NoEntry);
        }
        Ok(DrmResourceInfo {
            res_handle: 42,
            size: (4 * PAGE) as u32,
            blob_mem: VIRTGPU_BLOB_MEM_HOST3D,
        })
    }

    fn drm_gem_close(&self, _file: &MockFile, handle: u32) -> Result<(), DrmError> {
        self.state.lock().unwrap().closed_gems.push(handle);
        Ok(())
    }

    fn drm_virtgpu_map(&self, _file: &MockFile, handle: u32) -> Result<u64, DrmError> {
        if handle != 7 {
            return Err(DrmError::NoEntry);
        }
        Ok(0x1_0000_0000)
    }

    async fn drm_virtgpu_wait(
        &self,
        _file: &MockFile,
        handle: u32,
        flags: u32,
    ) -> Result<(), DrmError> {
        if handle == 7 && flags == VIRTGPU_WAIT_NOWAIT {
            Ok(())
        } else {
            Err(DrmError::Invalid)
        }
    }

    async fn drm_virtgpu_execbuffer(
        &self,
        _file: &MockFile,
        request: DrmExecbufferRequest<MockFile>,
    ) -> Result<Option<MockFile>, DrmError> {
        let mut st = self.state.lock().unwrap();
        st.last_exec = Some(RecordedExec {
            ring_idx: request.ring_idx,
            command: request.command,
            bo_handles: request.bo_handles,
            in_count: request.in_syncobjs.len(),
            out_count: request.out_syncobjs.len(),
            has_in_fence: request.in_fence_file.is_some(),
            want_out_fence: request.want_out_fence,
        });
        if request.want_out_fence {
            st.next_id += 1;
            let id = st.next_id;
            st.sync_file_signaled.insert(id, false);
            Ok(Some(MockFile::SyncFile { id }))
        } else {
            Ok(None)
        }
    }

    fn drm_prime_handle_to_fd(
        &self,
        _file: &MockFile,
        handle: u32,
        _flags: u32,
    ) -> Result<MockFile, DrmError> {
        if handle != 7 {
            return Err(DrmError::NoEntry);
        }
        Ok(MockFile::DmaBuf {
            id: 7,
            size: 4 * PAGE,
        })
    }

    async fn drm_prime_fd_to_handle(
        &self,
        _file: &MockFile,
        dmabuf: &MockFile,
    ) -> Result<u32, DrmError> {
        match *dmabuf {
            MockFile::DmaBuf { id, .. } => Ok(id),
            _ => Err(DrmError::Invalid),
        }
    }

    fn drm_syncobj_create(&self, _file: &MockFile, flags: u32) -> Result<u32, DrmError> {
        let mut st = self.state.lock().unwrap();
        st.next_id += 1;
        let id = st.next_id;
        st.syncobj_points.insert(
            id,
            if (flags & DRM_SYNCOBJ_CREATE_SIGNALED) != 0 {
                1
            } else {
                0
            },
        );
        Ok(id)
    }

    fn drm_syncobj_destroy(&self, _file: &MockFile, handle: u32) -> Result<(), DrmError> {
        self.state
            .lock()
            .unwrap()
            .syncobj_points
            .remove(&handle)
            .map(|_| ())
            .ok_or(DrmError::Invalid)
    }

    fn drm_syncobj_handle_to_fd(
        &self,
        _file: &MockFile,
        handle: u32,
        flags: u32,
    ) -> Result<MockFile, DrmError> {
        if (flags & DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE) != 0 {
            let mut st = self.state.lock().unwrap();
            st.next_id += 1;
            let id = st.next_id;
            st.sync_file_signaled.insert(id, true);
            Ok(MockFile::SyncFile { id })
        } else {
            Ok(MockFile::SyncObj { id: handle })
        }
    }

    fn drm_syncobj_fd_to_handle(
        &self,
        _file: &MockFile,
        handle: u32,
        flags: u32,
        source: &MockFile,
    ) -> Result<u32, DrmError> {
        if (flags & DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE) != 0 {
            match source {
                MockFile::SyncFile { .. } => Ok(handle),
                _ => Err(DrmError::Invalid),
            }
        } else {
            match *source {
                MockFile::SyncObj { id } => Ok(id),
                _ => Err(DrmError::Invalid),
            }
        }
    }

    fn drm_syncobj_reset(&self, _file: &MockFile, handles: &[u32]) -> Result<(), DrmError> {
        let mut st = self.state.lock().unwrap();
        for &h in handles {
            st.syncobj_points.insert(h, 0);
        }
        Ok(())
    }

    fn drm_syncobj_signal(&self, _file: &MockFile, handles: &[u32]) -> Result<(), DrmError> {
        let mut st = self.state.lock().unwrap();
        for &h in handles {
            st.syncobj_points.insert(h, 1);
        }
        Ok(())
    }

    fn drm_syncobj_timeline_signal(
        &self,
        _file: &MockFile,
        handles: &[u32],
        points: &[u64],
    ) -> Result<(), DrmError> {
        let mut st = self.state.lock().unwrap();
        for (&h, &p) in handles.iter().zip(points) {
            st.syncobj_points.insert(h, p);
        }
        Ok(())
    }

    fn drm_syncobj_query(
        &self,
        _file: &MockFile,
        handles: &[u32],
        _flags: u32,
    ) -> Result<Vec<u64>, DrmError> {
        let st = self.state.lock().unwrap();
        Ok(handles
            .iter()
            .map(|h| st.syncobj_points.get(h).copied().unwrap_or(0))
            .collect())
    }

    fn drm_syncobj_transfer(
        &self,
        _file: &MockFile,
        src_handle: u32,
        dst_handle: u32,
        _src_point: u64,
        dst_point: u64,
        _flags: u32,
    ) -> Result<(), DrmError> {
        let mut st = self.state.lock().unwrap();
        let v = st.syncobj_points.get(&src_handle).copied().unwrap_or(0);
        st.syncobj_points.insert(dst_handle, dst_point.max(v));
        Ok(())
    }

    async fn drm_syncobj_timeline_wait(
        &self,
        _file: &MockFile,
        handles: &[u32],
        points: &[u64],
        timeout_nsec: i64,
        _flags: u32,
    ) -> Result<u32, DrmError> {
        let st = self.state.lock().unwrap();
        for (idx, (&h, &p)) in handles.iter().zip(points).enumerate() {
            if st.syncobj_points.get(&h).copied().unwrap_or(0) >= p {
                return Ok(idx as u32);
            }
        }
        let _ = timeout_nsec;
        Err(DrmError::TimedOut)
    }

    fn drm_syncobj_eventfd(
        &self,
        _file: &MockFile,
        handle: u32,
        point: u64,
        flags: u32,
        eventfd: EventFd,
    ) -> Result<(), DrmError> {
        self.state.lock().unwrap().last_eventfd = Some((handle, point, flags));
        let _ = eventfd.write(1);
        Ok(())
    }

    fn dmabuf_export_sync_file(&self, file: &MockFile, _flags: u32) -> Result<MockFile, DrmError> {
        if !matches!(file, MockFile::DmaBuf { .. }) {
            return Err(DrmError::NotTty);
        }
        let mut st = self.state.lock().unwrap();
        st.next_id += 1;
        let id = st.next_id;
        st.sync_file_signaled.insert(id, true);
        Ok(MockFile::SyncFile { id })
    }

    fn dmabuf_import_sync_file(
        &self,
        file: &MockFile,
        _flags: u32,
        sync_file: &MockFile,
    ) -> Result<(), DrmError> {
        if !matches!(file, MockFile::DmaBuf { .. }) {
            return Err(DrmError::NotTty);
        }
        if !matches!(sync_file, MockFile::SyncFile { .. }) {
            return Err(DrmError::Invalid);
        }
        Ok(())
    }

    fn sync_file_info(&self, file: &MockFile) -> Result<DrmSyncFileInfo, DrmError> {
        let MockFile::SyncFile { id } = *file else {
            return Err(DrmError::NotTty);
        };
        let signaled = self
            .state
            .lock()
            .unwrap()
            .sync_file_signaled
            .get(&id)
            .copied()
            .unwrap_or(false);
        let mut name = [0u8; 32];
        name[..10].copy_from_slice(b"virtio_gpu");
        Ok(DrmSyncFileInfo {
            name,
            status: i32::from(signaled),
            flags: 0,
            fences: vec![DrmSyncFenceInfo {
                obj_name: name,
                driver_name: name,
                status: i32::from(signaled),
                flags: 0,
                timestamp_ns: 1234,
            }],
        })
    }

    fn sync_file_merge(
        &self,
        file: &MockFile,
        other: &MockFile,
        _name: [u8; 32],
    ) -> Result<MockFile, DrmError> {
        match (file, other) {
            (MockFile::SyncFile { .. }, MockFile::SyncFile { .. }) => {
                let mut st = self.state.lock().unwrap();
                st.next_id += 1;
                let id = st.next_id;
                st.sync_file_signaled.insert(id, true);
                Ok(MockFile::SyncFile { id })
            }
            _ => Err(DrmError::Invalid),
        }
    }
}

fn make_process(abi: Abi) -> (Process<MockResources>, u64) {
    let mut table = standard_streams::<MockResources>();
    let fd = table
        .insert_entry(FileDescriptorEntry::new(
            FileDescriptor::File(OpenFile::new(MockFile::RenderNode(0))),
            false,
        ))
        .unwrap();
    let proc = Process::with_descriptors(
        abi,
        NonZeroU32::new(1).unwrap(),
        BREAK,
        table,
        Start {
            credentials: Credentials::root(),
            ..Start::default()
        },
    );
    (proc, fd as u64)
}

fn install_mock_fd(proc: &mut Process<MockResources>, file: MockFile) -> u64 {
    proc.descriptors_handle()
        .lock()
        .insert_entry(FileDescriptorEntry::new(
            FileDescriptor::File(OpenFile::new(file)),
            true,
        ))
        .unwrap() as u64
}

fn call(
    proc: &mut Process<MockResources>,
    mem: &mut MockMemory,
    host: &mut MockHost,
    nr: u64,
    args: [u64; 6],
) -> u64 {
    let mut thread = MockThread;
    match block_on(dispatch(
        proc,
        Call {
            number: nr,
            arguments: args,
        },
        mem,
        &mut thread,
        host,
    )) {
        ControlFlow::Continue(SyscallOutcome::Return(v)) => v,
        other => panic!("unexpected syscall outcome: {other:?}"),
    }
}

#[test]
fn drm_version_caps_getparam_and_context_init_both_abis() {
    for a in both_abis() {
        let (mut proc, drm_fd) = make_process(a.abi);
        let mut mem = MockMemory::new();
        let mut host = MockHost::new();

        // 1. DRM_IOCTL_VERSION two-pass: first with null pointers to read lengths.
        let ver_addr = 0x1000_0000;
        mem.write_bytes(ver_addr, &[0u8; 64]);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_VERSION as u64, ver_addr, 0, 0, 0]
            ),
            0
        );
        assert_eq!(mem.read_i32(ver_addr), 0); // major
        assert_eq!(mem.read_i32(ver_addr + 4), 1); // minor
        assert_eq!(mem.read_i32(ver_addr + 8), 0); // patchlevel
        assert_eq!(mem.read_u64(ver_addr + 16), 10); // strlen("virtio_gpu")
        assert_eq!(mem.read_u64(ver_addr + 32), 1); // strlen("0")
        assert_eq!(mem.read_u64(ver_addr + 48), 10); // strlen("virtio GPU")

        // Second pass with buffers allocated.
        let name_buf = 0x1000_1000;
        let date_buf = 0x1000_1100;
        let desc_buf = 0x1000_1200;
        mem.write_u64(ver_addr + 24, name_buf);
        mem.write_u64(ver_addr + 40, date_buf);
        mem.write_u64(ver_addr + 56, desc_buf);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_VERSION as u64, ver_addr, 0, 0, 0]
            ),
            0
        );
        assert_eq!(&mem.read_bytes(name_buf, 10), b"virtio_gpu");
        assert_eq!(&mem.read_bytes(date_buf, 1), b"0");
        assert_eq!(&mem.read_bytes(desc_buf, 10), b"virtio GPU");

        // 2. DRM_IOCTL_GET_CAP.
        let cap_addr = 0x1000_2000;
        for (cap, expected) in [
            (DRM_CAP_PRIME, DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT),
            (DRM_CAP_TIMESTAMP_MONOTONIC, 1),
            (DRM_CAP_SYNCOBJ, 1),
            (DRM_CAP_SYNCOBJ_TIMELINE, 1),
        ] {
            mem.write_u64(cap_addr, cap);
            mem.write_u64(cap_addr + 8, 0);
            assert_eq!(
                call(
                    &mut proc,
                    &mut mem,
                    &mut host,
                    a.ioctl,
                    [drm_fd, DRM_IOCTL_GET_CAP as u64, cap_addr, 0, 0, 0]
                ),
                0
            );
            assert_eq!(mem.read_u64(cap_addr + 8), expected);
        }

        // 3. DRM_IOCTL_VIRTGPU_GETPARAM writes 32 bits to user pointer.
        let gp_addr = 0x1000_2100;
        let val_addr = 0x1000_2200;
        for (param, expected) in [
            (VIRTGPU_PARAM_3D_FEATURES, 1u32),
            (VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS, 1u32 << 4),
            (VIRTGPU_PARAM_BLOB_ALIGNMENT, 4096u32),
        ] {
            // Sentinel in upper 32 bits verifies kernel only writes lower 32 bits.
            mem.write_u64(val_addr, 0xDEAD_BEEF_0000_0000);
            mem.write_u64(gp_addr, param);
            mem.write_u64(gp_addr + 8, val_addr);
            assert_eq!(
                call(
                    &mut proc,
                    &mut mem,
                    &mut host,
                    a.ioctl,
                    [drm_fd, DRM_IOCTL_VIRTGPU_GETPARAM as u64, gp_addr, 0, 0, 0]
                ),
                0
            );
            assert_eq!(mem.read_u32(val_addr), expected);
            assert_eq!(mem.read_u32(val_addr + 4), 0xDEAD_BEEF);
        }

        // 4. DRM_IOCTL_VIRTGPU_GET_CAPS (`cap_set_id`, `cap_set_ver`, `addr`, `size`, `pad`).
        let gc_addr = 0x1000_2300;
        let cap_out = 0x1000_2400;
        mem.write_u32(gc_addr, 4); // VENUS
        mem.write_u32(gc_addr + 4, 0);
        mem.write_u64(gc_addr + 8, cap_out);
        mem.write_u32(gc_addr + 16, 16);
        mem.write_u32(gc_addr + 20, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_VIRTGPU_GET_CAPS as u64, gc_addr, 0, 0, 0]
            ),
            0
        );
        assert_eq!(mem.read_bytes(cap_out, 16), vec![0xABu8; 16]);

        // 5. DRM_IOCTL_VIRTGPU_CONTEXT_INIT.
        let dbg_name = 0x1000_2500;
        mem.write_bytes(dbg_name, b"venus-app\0");
        let params_addr = 0x1000_2600;
        let params = [
            (VIRTGPU_CONTEXT_PARAM_CAPSET_ID, 4u64),
            (VIRTGPU_CONTEXT_PARAM_NUM_RINGS, 64u64),
            (VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK, 0u64),
            (VIRTGPU_CONTEXT_PARAM_DEBUG_NAME, dbg_name),
        ];
        for (i, &(k, v)) in params.iter().enumerate() {
            mem.write_u64(params_addr + (i as u64) * 16, k);
            mem.write_u64(params_addr + (i as u64) * 16 + 8, v);
        }
        let ci_addr = 0x1000_2700;
        mem.write_u32(ci_addr, 4);
        mem.write_u32(ci_addr + 4, 0);
        mem.write_u64(ci_addr + 8, params_addr);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    drm_fd,
                    DRM_IOCTL_VIRTGPU_CONTEXT_INIT as u64,
                    ci_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );
        assert_eq!(
            host.state.lock().unwrap().context_params,
            vec![
                DrmContextInitParam::CapsetId(4),
                DrmContextInitParam::NumRings(64),
                DrmContextInitParam::PollRingsMask(0),
                DrmContextInitParam::DebugName(String::from("venus-app")),
            ]
        );
    }
}

#[test]
fn drm_blob_mmap_prime_dmabuf_and_execbuffer_both_abis() {
    for a in both_abis() {
        let (mut proc, drm_fd) = make_process(a.abi);
        let mut mem = MockMemory::new();
        let mut host = MockHost::new();

        // 1. RESOURCE_CREATE_BLOB with inline cmd.
        let cmd_addr = 0x1000_3000;
        mem.write_bytes(cmd_addr, &[1, 2, 3, 4, 5, 6, 7, 8]);
        let cb_addr = 0x1000_3100;
        mem.write_u32(cb_addr, VIRTGPU_BLOB_MEM_HOST3D);
        mem.write_u32(
            cb_addr + 4,
            VIRTGPU_BLOB_FLAG_USE_MAPPABLE | VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
        );
        mem.write_u32(cb_addr + 8, 0); // bo_handle out
        mem.write_u32(cb_addr + 12, 0); // res_handle out
        mem.write_u64(cb_addr + 16, 4 * PAGE); // size
        mem.write_u32(cb_addr + 24, 0); // pad
        mem.write_u32(cb_addr + 28, 8); // cmd_size
        mem.write_u64(cb_addr + 32, cmd_addr);
        mem.write_u64(cb_addr + 40, 99); // blob_id
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    drm_fd,
                    DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB as u64,
                    cb_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );
        assert_eq!(mem.read_u32(cb_addr + 8), 7);
        assert_eq!(mem.read_u32(cb_addr + 12), 42);
        let recorded = host.state.lock().unwrap().last_blob_req.clone().unwrap();
        assert_eq!(recorded.blob_id, 99);
        assert_eq!(recorded.cmd, vec![1, 2, 3, 4, 5, 6, 7, 8]);

        // 2. RESOURCE_INFO.
        let ri_addr = 0x1000_3200;
        mem.write_u32(ri_addr, 7);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    drm_fd,
                    DRM_IOCTL_VIRTGPU_RESOURCE_INFO as u64,
                    ri_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );
        assert_eq!(mem.read_u32(ri_addr + 4), 42);
        assert_eq!(mem.read_u32(ri_addr + 8), (4 * PAGE) as u32);
        assert_eq!(mem.read_u32(ri_addr + 12), VIRTGPU_BLOB_MEM_HOST3D);

        // 3. VIRTGPU_MAP (`offset`, `handle`, `pad`) + mmap(MAP_SHARED) + MAP_FIXED + MAP_PRIVATE refusal.
        let map_addr = 0x1000_3300;
        mem.write_u64(map_addr, 0);
        mem.write_u32(map_addr + 8, 7);
        mem.write_u32(map_addr + 12, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_VIRTGPU_MAP as u64, map_addr, 0, 0, 0]
            ),
            0
        );
        let fake_off = mem.read_u64(map_addr);
        assert_eq!(fake_off, 0x1_0000_0000);

        let priv_ret = call(
            &mut proc,
            &mut mem,
            &mut host,
            a.mmap,
            [
                0,
                4 * PAGE,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE,
                drm_fd,
                fake_off,
            ],
        );
        assert_eq!(errno_val(priv_ret), EINVAL);

        let va = call(
            &mut proc,
            &mut mem,
            &mut host,
            a.mmap,
            [
                0,
                4 * PAGE,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                drm_fd,
                fake_off,
            ],
        );
        assert!((LOWEST..(1u64 << 47)).contains(&va));
        assert_eq!(
            mem.device_maps.last(),
            Some(&(va, 4 * PAGE, 0x8000_0000, 0))
        );

        let fixed_va = 0x3000_0000;
        let ret_fixed = call(
            &mut proc,
            &mut mem,
            &mut host,
            a.mmap,
            [
                fixed_va,
                4 * PAGE,
                PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_FIXED,
                drm_fd,
                fake_off,
            ],
        );
        assert_eq!(ret_fixed, fixed_va);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.munmap,
                [fixed_va, 4 * PAGE, 0, 0, 0, 0]
            ),
            0
        );

        // 4. PRIME handle -> dma-buf fd -> lseek(SEEK_END) -> PRIME fd -> handle + EXPORT_SYNC_FILE.
        let prime_addr = 0x1000_3400;
        mem.write_u32(prime_addr, 7);
        mem.write_u32(prime_addr + 4, DRM_RDWR | DRM_CLOEXEC);
        mem.write_u32(prime_addr + 8, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    drm_fd,
                    DRM_IOCTL_PRIME_HANDLE_TO_FD as u64,
                    prime_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );
        let dmabuf_fd = mem.read_i32(prime_addr + 8) as u64;
        assert!(dmabuf_fd >= 3);

        // lseek(SEEK_END) on dma-buf returns exact size; on render node returns ESPIPE.
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.lseek,
                [dmabuf_fd, 0, SEEK_END, 0, 0, 0]
            ),
            4 * PAGE
        );
        assert_eq!(
            errno_val(call(
                &mut proc,
                &mut mem,
                &mut host,
                a.lseek,
                [drm_fd, 0, SEEK_END, 0, 0, 0]
            )),
            ESPIPE
        );

        // DMA_BUF_IOCTL_SYNC no-op succeeds; invalid flags rejected.
        let sync_addr = 0x1000_3450;
        mem.write_u64(sync_addr, DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [dmabuf_fd, DMA_BUF_IOCTL_SYNC as u64, sync_addr, 0, 0, 0]
            ),
            0
        );

        // DMA_BUF_IOCTL_EXPORT_SYNC_FILE.
        let exp_addr = 0x1000_3460;
        mem.write_u32(exp_addr, DMA_BUF_SYNC_RW as u32);
        mem.write_u32(exp_addr + 4, 0xFFFF_FFFF);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    dmabuf_fd,
                    DMA_BUF_IOCTL_EXPORT_SYNC_FILE as u64,
                    exp_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );
        let sf_fd = mem.read_i32(exp_addr + 4) as u64;
        assert!(sf_fd >= 3);

        // PRIME_FD_TO_HANDLE re-import returns handle 7.
        mem.write_u32(prime_addr, 0);
        mem.write_u32(prime_addr + 4, 0);
        mem.write_u32(prime_addr + 8, dmabuf_fd as u32);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    drm_fd,
                    DRM_IOCTL_PRIME_FD_TO_HANDLE as u64,
                    prime_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );
        assert_eq!(mem.read_u32(prime_addr), 7);

        // 5. EXECBUFFER (64-byte layout with ring_idx, in/out syncobjs, fence_fd_in/out).
        let bo_list = 0x1000_3500;
        mem.write_u32(bo_list, 7);
        let in_syncs = 0x1000_3520;
        mem.write_u32(in_syncs, 11);
        mem.write_u32(in_syncs + 4, VIRTGPU_EXECBUF_SYNCOBJ_RESET);
        mem.write_u64(in_syncs + 8, 5);
        let out_syncs = 0x1000_3540;
        mem.write_u32(out_syncs, 12);
        mem.write_u32(out_syncs + 4, 0);
        mem.write_u64(out_syncs + 8, 6);

        let eb_addr = 0x1000_3600;
        mem.write_bytes(eb_addr, &[0u8; 64]);
        mem.write_u32(
            eb_addr,
            VIRTGPU_EXECBUF_RING_IDX | VIRTGPU_EXECBUF_FENCE_FD_IN | VIRTGPU_EXECBUF_FENCE_FD_OUT,
        );
        mem.write_u32(eb_addr + 4, 8); // size
        mem.write_u64(eb_addr + 8, cmd_addr);
        mem.write_u64(eb_addr + 16, bo_list);
        mem.write_u32(eb_addr + 24, 1); // num_bo_handles
        mem.write_u32(eb_addr + 28, sf_fd as u32); // fence_fd in
        mem.write_u32(eb_addr + 32, 3); // ring_idx
        mem.write_u32(eb_addr + 36, 16); // syncobj_stride
        mem.write_u32(eb_addr + 40, 1); // num_in_syncobjs
        mem.write_u32(eb_addr + 44, 1); // num_out_syncobjs
        mem.write_u64(eb_addr + 48, in_syncs);
        mem.write_u64(eb_addr + 56, out_syncs);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    drm_fd,
                    DRM_IOCTL_VIRTGPU_EXECBUFFER as u64,
                    eb_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );
        let out_sf_fd = mem.read_i32(eb_addr + 28) as u64;
        assert!(out_sf_fd >= 3 && out_sf_fd != sf_fd);
        let exec_rec = host.state.lock().unwrap().last_exec.clone().unwrap();
        assert_eq!(exec_rec.ring_idx, 3);
        assert_eq!(exec_rec.command, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(exec_rec.bo_handles, vec![7]);
        assert_eq!(
            (
                exec_rec.in_count,
                exec_rec.out_count,
                exec_rec.has_in_fence,
                exec_rec.want_out_fence
            ),
            (1, 1, true, true)
        );

        // 6. VIRTGPU_WAIT + GEM_CLOSE.
        let wait_addr = 0x1000_3700;
        mem.write_u32(wait_addr, 7);
        mem.write_u32(wait_addr + 4, VIRTGPU_WAIT_NOWAIT);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_VIRTGPU_WAIT as u64, wait_addr, 0, 0, 0]
            ),
            0
        );
        let close_addr = 0x1000_3710;
        mem.write_u32(close_addr, 7);
        mem.write_u32(close_addr + 4, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_GEM_CLOSE as u64, close_addr, 0, 0, 0]
            ),
            0
        );
        assert_eq!(host.state.lock().unwrap().closed_gems, vec![7]);
    }
}

#[test]
fn drm_syncobj_sync_file_poll_and_epoll_both_abis() {
    for a in both_abis() {
        let (mut proc, drm_fd) = make_process(a.abi);
        let mut mem = MockMemory::new();
        let mut host = MockHost::new();

        // 1. SYNCOBJ_CREATE (unsignaled & signaled).
        let sc_addr = 0x1000_4000;
        mem.write_u32(sc_addr, 0);
        mem.write_u32(sc_addr + 4, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_SYNCOBJ_CREATE as u64, sc_addr, 0, 0, 0]
            ),
            0
        );
        let h1 = mem.read_u32(sc_addr);

        mem.write_u32(sc_addr, 0);
        mem.write_u32(sc_addr + 4, DRM_SYNCOBJ_CREATE_SIGNALED);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_SYNCOBJ_CREATE as u64, sc_addr, 0, 0, 0]
            ),
            0
        );
        let h2 = mem.read_u32(sc_addr);

        // 2. TIMELINE_WAIT timeout returns ETIME (62), NOT ETIMEDOUT (110).
        let h_arr = 0x1000_4100;
        let p_arr = 0x1000_4110;
        mem.write_u32(h_arr, h1);
        mem.write_u64(p_arr, 5);
        let tw_addr = 0x1000_4200;
        mem.write_u64(tw_addr, h_arr);
        mem.write_u64(tw_addr + 8, p_arr);
        mem.write_u64(tw_addr + 16, 0); // timeout_nsec = 0
        mem.write_u32(tw_addr + 24, 1); // count_handles
        mem.write_u32(
            tw_addr + 28,
            DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT,
        );
        mem.write_u32(tw_addr + 32, 0);
        mem.write_u32(tw_addr + 36, 0);
        let wait_ret = call(
            &mut proc,
            &mut mem,
            &mut host,
            a.ioctl,
            [
                drm_fd,
                DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT as u64,
                tw_addr,
                0,
                0,
                0,
            ],
        );
        assert_eq!(errno_val(wait_ret), ETIME);

        // 3. TIMELINE_SIGNAL -> QUERY -> TIMELINE_WAIT succeeds.
        let ts_addr = 0x1000_4240;
        mem.write_u64(ts_addr, h_arr);
        mem.write_u64(ts_addr + 8, p_arr);
        mem.write_u32(ts_addr + 16, 1);
        mem.write_u32(ts_addr + 20, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    drm_fd,
                    DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL as u64,
                    ts_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );

        let q_out = 0x1000_4260;
        mem.write_u64(q_out, 0);
        let q_addr = 0x1000_4280;
        mem.write_u64(q_addr, h_arr);
        mem.write_u64(q_addr + 8, q_out);
        mem.write_u32(q_addr + 16, 1);
        mem.write_u32(q_addr + 20, DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_SYNCOBJ_QUERY as u64, q_addr, 0, 0, 0]
            ),
            0
        );
        assert_eq!(mem.read_u64(q_out), 5);

        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    drm_fd,
                    DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT as u64,
                    tw_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );

        // 4. TRANSFER, RESET, SIGNAL, binary WAIT.
        let tr_addr = 0x1000_4300;
        mem.write_u32(tr_addr, h1);
        mem.write_u32(tr_addr + 4, h2);
        mem.write_u64(tr_addr + 8, 5);
        mem.write_u64(tr_addr + 16, 9);
        mem.write_u32(tr_addr + 24, 0);
        mem.write_u32(tr_addr + 28, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_SYNCOBJ_TRANSFER as u64, tr_addr, 0, 0, 0]
            ),
            0
        );

        let arr_addr = 0x1000_4340;
        mem.write_u64(arr_addr, h_arr);
        mem.write_u32(arr_addr + 8, 1);
        mem.write_u32(arr_addr + 12, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_SYNCOBJ_RESET as u64, arr_addr, 0, 0, 0]
            ),
            0
        );
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_SYNCOBJ_SIGNAL as u64, arr_addr, 0, 0, 0]
            ),
            0
        );
        let bw_addr = 0x1000_4380;
        mem.write_u64(bw_addr, h_arr);
        mem.write_u64(bw_addr + 8, 0);
        mem.write_u32(bw_addr + 16, 1);
        mem.write_u32(bw_addr + 20, 0);
        mem.write_u32(bw_addr + 24, 0);
        mem.write_u32(bw_addr + 28, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_SYNCOBJ_WAIT as u64, bw_addr, 0, 0, 0]
            ),
            0
        );

        // 5. SYNCOBJ_EVENTFD.
        let efd = call(
            &mut proc,
            &mut mem,
            &mut host,
            a.eventfd2,
            [0, 0, 0, 0, 0, 0],
        );
        let ev_addr = 0x1000_4400;
        mem.write_u32(ev_addr, h1);
        mem.write_u32(ev_addr + 4, 0);
        mem.write_u64(ev_addr + 8, 1);
        mem.write_u32(ev_addr + 16, efd as u32);
        mem.write_u32(ev_addr + 20, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_SYNCOBJ_EVENTFD as u64, ev_addr, 0, 0, 0]
            ),
            0
        );
        assert_eq!(host.state.lock().unwrap().last_eventfd, Some((h1, 1, 0)));

        // 6. SYNCOBJ_HANDLE_TO_FD (EXPORT_SYNC_FILE) -> SYNC_IOC_FILE_INFO, SYNC_IOC_MERGE, poll, epoll.
        let h2f_addr = 0x1000_4440;
        mem.write_u32(h2f_addr, h1);
        mem.write_u32(
            h2f_addr + 4,
            DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE,
        );
        mem.write_u32(h2f_addr + 8, 0);
        mem.write_u32(h2f_addr + 12, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    drm_fd,
                    DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD as u64,
                    h2f_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );
        let sf1 = mem.read_i32(h2f_addr + 8) as u64;

        // Re-import sync_file into h2.
        mem.write_u32(h2f_addr, h2);
        mem.write_u32(
            h2f_addr + 4,
            DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE,
        );
        mem.write_u32(h2f_addr + 8, sf1 as u32);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    drm_fd,
                    DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE as u64,
                    h2f_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );

        // SYNC_IOC_FILE_INFO two-pass.
        let sfi_addr = 0x1000_4500;
        mem.write_bytes(sfi_addr, &[0u8; 56]);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [sf1, SYNC_IOC_FILE_INFO as u64, sfi_addr, 0, 0, 0]
            ),
            0
        );
        assert_eq!(mem.read_i32(sfi_addr + 32), 1); // status = signaled
        assert_eq!(mem.read_u32(sfi_addr + 40), 1); // num_fences = 1

        let fence_buf = 0x1000_4600;
        mem.write_u64(sfi_addr + 48, fence_buf);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [sf1, SYNC_IOC_FILE_INFO as u64, sfi_addr, 0, 0, 0]
            ),
            0
        );
        assert_eq!(mem.read_u64(fence_buf + 72), 1234);

        // SYNC_IOC_MERGE.
        let m_addr = 0x1000_4700;
        mem.write_bytes(m_addr, &[0u8; 48]);
        mem.write_bytes(m_addr, b"merged\0");
        mem.write_u32(m_addr + 32, sf1 as u32);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [sf1, SYNC_IOC_MERGE as u64, m_addr, 0, 0, 0]
            ),
            0
        );
        let merged_sf = mem.read_i32(m_addr + 36) as u64;
        assert!(merged_sf >= 3);

        // ppoll on signaled sync_file returns POLLIN immediately.
        let pfd_addr = 0x1000_4800;
        mem.write_u32(pfd_addr, merged_sf as u32);
        mem.write_bytes(pfd_addr + 4, &POLLIN.to_le_bytes());
        mem.write_bytes(pfd_addr + 6, &0i16.to_le_bytes());
        let ts_zero = 0x1000_4810;
        mem.write_bytes(ts_zero, &[0u8; 16]);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ppoll,
                [pfd_addr, 1, ts_zero, 0, 0, 0]
            ),
            1
        );
        assert_eq!(
            i16::from_le_bytes(mem.read_bytes(pfd_addr + 6, 2).try_into().unwrap()),
            POLLIN
        );

        // epoll on signaled sync_file returns EPOLLIN immediately.
        let epfd = call(&mut proc, &mut mem, &mut host, a.epoll_create1, [0; 6]);
        let ev_in = 0x1000_4830;
        mem.write_u32(ev_in, EPOLLIN);
        if a.abi == Abi::X86_64 {
            mem.write_u64(ev_in + 4, 0xCAFE);
        } else {
            mem.write_u32(ev_in + 4, 0);
            mem.write_u64(ev_in + 8, 0xCAFE);
        }
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.epoll_ctl,
                [epfd, EPOLL_CTL_ADD, merged_sf, ev_in, 0, 0]
            ),
            0
        );
        let ev_out = 0x1000_4850;
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.epoll_pwait,
                [epfd, ev_out, 4, 0, 0, 0]
            ),
            1
        );
        assert_eq!(mem.read_u32(ev_out), EPOLLIN);

        // SYNCOBJ_TRANSFER accepts both WAIT_FOR_SUBMIT and WAIT_AVAILABLE flags.
        let tr_addr = 0x1000_4940;
        mem.write_u32(tr_addr, h1);
        mem.write_u32(tr_addr + 4, h1);
        mem.write_u64(tr_addr + 8, 1);
        mem.write_u64(tr_addr + 16, 2);
        mem.write_u32(
            tr_addr + 24,
            DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE,
        );
        mem.write_u32(tr_addr + 28, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_SYNCOBJ_TRANSFER as u64, tr_addr, 0, 0, 0]
            ),
            0
        );

        // DMA_BUF_IOCTL_IMPORT_SYNC_FILE rejects invalid flags (0 / unknown bits) and
        // imports a valid sync_file on a dma-buf fd.
        let dmabuf_fd = install_mock_fd(&mut proc, MockFile::DmaBuf { id: 9, size: 4096 });
        let imp_addr = 0x1000_4980;
        mem.write_u32(imp_addr, 0);
        mem.write_u32(imp_addr + 4, merged_sf as u32);
        assert_eq!(
            errno_val(call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    dmabuf_fd,
                    DMA_BUF_IOCTL_IMPORT_SYNC_FILE as u64,
                    imp_addr,
                    0,
                    0,
                    0
                ]
            )),
            EINVAL
        );
        mem.write_u32(imp_addr, DMA_BUF_SYNC_RW as u32);
        mem.write_u32(imp_addr + 4, merged_sf as u32);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [
                    dmabuf_fd,
                    DMA_BUF_IOCTL_IMPORT_SYNC_FILE as u64,
                    imp_addr,
                    0,
                    0,
                    0
                ]
            ),
            0
        );

        // SYNCOBJ_DESTROY + close.
        let sd_addr = 0x1000_4900;
        mem.write_u32(sd_addr, h1);
        mem.write_u32(sd_addr + 4, 0);
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.ioctl,
                [drm_fd, DRM_IOCTL_SYNCOBJ_DESTROY as u64, sd_addr, 0, 0, 0]
            ),
            0
        );
        assert_eq!(
            call(
                &mut proc,
                &mut mem,
                &mut host,
                a.close,
                [merged_sf, 0, 0, 0, 0, 0]
            ),
            0
        );
    }
}
