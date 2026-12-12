#![cfg(feature = "runtime")]
//! Dual-architecture (`x86-64` and `aarch64`) ABI and semantics tests for
//! Linux `inotify(7)`: `inotify_init`, `inotify_init1`, `inotify_add_watch`,
//! `inotify_rm_watch`, `read(2)` of `struct inotify_event`, `ioctl(FIONREAD)`,
//! `poll`/`epoll` (level + edge-triggered `EPOLLET`), and `fstatfs`
//! (`ANON_INODE_FS_MAGIC`).

helios_hal::critical_section::set_local_interrupt_mask_impl!(
    helios_hal::critical_section::NoopInterruptMask
);

use core::convert::Infallible;
use core::future::Future;
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use helios_hal::fs::FsError;
use helios_hal::vmm::PageFlags;
use helios_linux::abi::{Abi, Operation};
use helios_linux::syscall::{
    ANON_INODE_FS_MAGIC, Call, Clock, Credentials, Denied, Filesystem, FsOpError, IN_ATTRIB,
    IN_CLOEXEC, IN_CREATE, IN_DELETE, IN_EXCL_UNLINK, IN_IGNORED, IN_MASK_ADD, IN_MASK_CREATE,
    IN_MODIFY, IN_MOVED_FROM, IN_MOVED_TO, IN_NONBLOCK, IN_ONESHOT, IN_ONLYDIR, IN_Q_OVERFLOW,
    IpAddr, MapError, MemoryFault, MemoryTotals, Network, Process, Region, Resources, SpawnError,
    SpawnedThread, Stdio, Stream, SyscallOutcome, System, Thread, Tty, UserMemory, VirtualMemory,
    WriteError, dispatch,
};
use helios_sync::Notify;
use helios_unix::{
    INOTIFY_EVENT_HEADER_LEN, InotifyReadError, InotifyWatcher, NoNetwork, ReadinessEpoch,
    SocketNetwork, encode_inotify_event, inotify_event_encoded_len,
};

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
        std::thread::yield_now();
    }
}

const PAGE: u64 = 4096;
const LOWEST: u64 = PAGE;
const BREAK: u64 = 0x50_0000;

const EBADF: u64 = 9;
const EAGAIN: u64 = 11;
const EFAULT: u64 = 14;
const EEXIST: u64 = 17;
const ENOTDIR: u64 = 20;
const EINVAL: u64 = 22;

const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;
const FIONREAD: u64 = 0x541B;
const O_NONBLOCK: u64 = 0x800;

const EPOLL_CTL_ADD: u64 = 1;
const EPOLLIN: u32 = 0x0001;
const EPOLLET: u32 = 1 << 31;

#[derive(Clone, Copy)]
struct AbiNums {
    abi: Abi,
    read: u64,
    write: u64,
    close: u64,
    ioctl: u64,
    fcntl: u64,
    fstatfs: u64,
    epoll_create1: u64,
    epoll_ctl: u64,
    epoll_pwait: u64,
    inotify_init: Option<u64>,
    inotify_init1: u64,
    inotify_add_watch: u64,
    inotify_rm_watch: u64,
}

const X86_64: AbiNums = AbiNums {
    abi: Abi::X86_64,
    read: 0,
    write: 1,
    close: 3,
    ioctl: 16,
    fcntl: 72,
    fstatfs: 138,
    epoll_create1: 291,
    epoll_ctl: 233,
    epoll_pwait: 281,
    inotify_init: Some(253),
    inotify_init1: 294,
    inotify_add_watch: 254,
    inotify_rm_watch: 255,
};

const AARCH64: AbiNums = AbiNums {
    abi: Abi::Aarch64,
    read: 63,
    write: 64,
    close: 57,
    ioctl: 29,
    fcntl: 25,
    fstatfs: 44,
    epoll_create1: 20,
    epoll_ctl: 21,
    epoll_pwait: 22,
    inotify_init: None,
    inotify_init1: 26,
    inotify_add_watch: 27,
    inotify_rm_watch: 28,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct QueuedEvent {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: String,
}

struct MockWatcherState {
    next_wd: i32,
    watches: BTreeMap<i32, (String, u32)>,
    queue: VecDeque<QueuedEvent>,
    read_epoch: u64,
    max_queued: usize,
}

#[derive(Clone)]
struct MockWatcher {
    state: Arc<Mutex<MockWatcherState>>,
    notify: Arc<Notify>,
}

impl MockWatcher {
    fn new(max_queued: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockWatcherState {
                next_wd: 1,
                watches: BTreeMap::new(),
                queue: VecDeque::new(),
                read_epoch: 0,
                max_queued,
            })),
            notify: Arc::new(Notify::new()),
        }
    }

    fn push(&self, wd: i32, mask: u32, cookie: u32, name: &str) {
        let mut s = self.state.lock().unwrap();
        if s.queue.len() >= s.max_queued {
            let overflow = QueuedEvent {
                wd: -1,
                mask: IN_Q_OVERFLOW,
                cookie: 0,
                name: String::new(),
            };
            if s.queue.back() != Some(&overflow) {
                s.queue.push_back(overflow);
                s.read_epoch = s.read_epoch.wrapping_add(1);
            }
        } else {
            s.queue.push_back(QueuedEvent {
                wd,
                mask,
                cookie,
                name: name.to_string(),
            });
            s.read_epoch = s.read_epoch.wrapping_add(1);
        }
        drop(s);
        self.notify.notify_all();
    }
}

impl InotifyWatcher for MockWatcher {
    fn readiness_epoch(&self) -> ReadinessEpoch {
        ReadinessEpoch {
            read: self.state.lock().unwrap().read_epoch,
            write: 0,
        }
    }
    fn is_readable(&self) -> bool {
        !self.state.lock().unwrap().queue.is_empty()
    }
    fn readable_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .queue
            .iter()
            .map(|e| inotify_event_encoded_len(e.name.len()))
            .sum()
    }
    fn next_event_len(&self) -> Option<usize> {
        self.state
            .lock()
            .unwrap()
            .queue
            .front()
            .map(|e| inotify_event_encoded_len(e.name.len()))
    }
    fn notify(&self) -> Arc<Notify> {
        self.notify.clone()
    }
    fn try_read_events(&self, dst: &mut [u8]) -> Result<usize, InotifyReadError> {
        let mut s = self.state.lock().unwrap();
        let Some(first) = s.queue.front() else {
            return Err(InotifyReadError::WouldBlock);
        };
        if dst.len() < inotify_event_encoded_len(first.name.len()) {
            return Err(InotifyReadError::BufferTooSmall);
        }
        let mut off = 0usize;
        while let Some(front) = s.queue.front() {
            let need = inotify_event_encoded_len(front.name.len());
            if off + need > dst.len() {
                break;
            }
            let ev = s.queue.pop_front().unwrap();
            off += encode_inotify_event(
                ev.wd,
                ev.mask,
                ev.cookie,
                ev.name.as_bytes(),
                &mut dst[off..],
            );
        }
        Ok(off)
    }
}

struct MockRes;
impl Resources for MockRes {
    type File = Infallible;
    type Network = NoNetwork;
    type Data = u64;
    type Inotify = MockWatcher;
}

struct MockMemory {
    pages: BTreeMap<u64, Vec<u8>>,
}

impl MockMemory {
    fn new() -> Self {
        let mut pages = BTreeMap::new();
        for i in 0..8 {
            pages.insert(LOWEST + i * PAGE, vec![0u8; PAGE as usize]);
        }
        Self { pages }
    }
    fn write_bytes(&mut self, addr: u64, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            let a = addr + i as u64;
            let page = a & !(PAGE - 1);
            let off = (a & (PAGE - 1)) as usize;
            self.pages
                .entry(page)
                .or_insert_with(|| vec![0u8; PAGE as usize])[off] = b;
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
}

impl UserMemory for MockMemory {
    async fn read<'a>(&'a self, address: u64, output: &'a mut [u8]) -> Result<(), MemoryFault> {
        for (i, slot) in output.iter_mut().enumerate() {
            let a = address.checked_add(i as u64).ok_or(MemoryFault)?;
            let page = a & !(PAGE - 1);
            let off = (a & (PAGE - 1)) as usize;
            let buf = self.pages.get(&page).ok_or(MemoryFault)?;
            *slot = buf[off];
        }
        Ok(())
    }
    async fn check_writable(&self, address: u64, length: usize) -> Result<(), MemoryFault> {
        for i in 0..length {
            let a = address.checked_add(i as u64).ok_or(MemoryFault)?;
            let page = a & !(PAGE - 1);
            if !self.pages.contains_key(&page) {
                return Err(MemoryFault);
            }
        }
        Ok(())
    }
    async fn write<'a>(&'a mut self, address: u64, bytes: &'a [u8]) -> Result<(), MemoryFault> {
        self.check_writable(address, bytes.len()).await?;
        self.write_bytes(address, bytes);
        Ok(())
    }
    async fn atomic_load_u32(&self, address: u64) -> Result<u32, MemoryFault> {
        let mut buf = [0u8; 4];
        self.read(address, &mut buf).await?;
        Ok(u32::from_le_bytes(buf))
    }
    fn try_atomic_load_u32(&self, address: u64) -> Result<Option<u32>, MemoryFault> {
        let mut buf = [0u8; 4];
        for (i, slot) in buf.iter_mut().enumerate() {
            let a = address.checked_add(i as u64).ok_or(MemoryFault)?;
            let page = a & !(PAGE - 1);
            let off = (a & (PAGE - 1)) as usize;
            *slot = self.pages.get(&page).ok_or(MemoryFault)?[off];
        }
        Ok(Some(u32::from_le_bytes(buf)))
    }
    async fn atomic_store_u32(&mut self, address: u64, value: u32) -> Result<(), MemoryFault> {
        self.write(address, &value.to_le_bytes()).await
    }
    async fn atomic_compare_exchange_u32(
        &mut self,
        address: u64,
        expected: u32,
        desired: u32,
    ) -> Result<Result<u32, u32>, MemoryFault> {
        let current = self.atomic_load_u32(address).await?;
        if current == expected {
            self.atomic_store_u32(address, desired).await?;
            Ok(Ok(current))
        } else {
            Ok(Err(current))
        }
    }
}

impl VirtualMemory for MockMemory {
    fn lowest_address(&self) -> u64 {
        LOWEST
    }
    fn map_anywhere(&mut self, hint: u64, _: u64, _: PageFlags) -> Result<u64, MapError> {
        Ok(hint)
    }
    fn map_at(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
        Ok(())
    }
    fn unmap(&mut self, _: u64, _: u64) {}
    fn protect(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
        Ok(())
    }
    fn discard(&mut self, _: u64, _: u64) {}
    fn remap(&mut self, _: u64, _: u64, _: u64, _: u64) -> Result<(), MapError> {
        Ok(())
    }
    fn region(&self, _: u64, _: u64) -> Option<Region> {
        None
    }
    fn free_range(&self, hint: u64, _: u64) -> Option<u64> {
        Some(hint)
    }
}

struct MockHost {
    watchers: Vec<MockWatcher>,
    max_queued: usize,
}

impl MockHost {
    fn new(max_queued: usize) -> Self {
        Self {
            watchers: Vec::new(),
            max_queued,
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
impl Tty for MockHost {}
impl System for MockHost {
    fn realtime_nanos(&self) -> u64 {
        0
    }
    fn set_realtime_nanos(&mut self, _: u64) -> Result<(), Denied> {
        Err(Denied)
    }
    fn cpu_nanos(&self) -> u64 {
        0
    }
    fn fill_random(&mut self, dst: &mut [u8]) {
        dst.fill(0);
    }
    fn memory(&self) -> MemoryTotals {
        MemoryTotals {
            total_bytes: 64 << 20,
            free_bytes: 32 << 20,
        }
    }
    fn process_count(&self) -> u32 {
        1
    }
    fn kernel_version(&self) -> &str {
        "6.12.0-helios"
    }
}
impl Clock for MockHost {
    fn now_nanos(&self) -> u64 {
        0
    }
    async fn sleep_until(&self, _: u64) {}
}
struct MockThread;
impl Thread<MockRes> for MockThread {
    fn thread_pointer(&self) -> u64 {
        0
    }
    fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
        Err(Denied)
    }
    fn spawn_thread(&mut self, _: Process<MockRes>, _: SpawnedThread) -> Result<(), SpawnError> {
        Err(SpawnError::Busy)
    }
}
impl Network<NoNetwork> for MockHost {
    fn to_ip(&self, addr: <NoNetwork as SocketNetwork>::Address) -> IpAddr {
        match addr {}
    }
    fn encode_ip(&self, _: IpAddr) -> <NoNetwork as SocketNetwork>::Address {
        unreachable!("NoNetwork has no addresses")
    }
}
impl helios_linux::syscall::Drm<MockRes> for MockHost {}
impl helios_linux::syscall::UnixBridge<MockRes> for MockHost {}

impl Filesystem<MockRes> for MockHost {
    fn inotify_init(&mut self) -> Result<MockWatcher, FsOpError> {
        let w = MockWatcher::new(self.max_queued);
        self.watchers.push(w.clone());
        Ok(w)
    }

    async fn inotify_add_watch(
        &mut self,
        watcher: &MockWatcher,
        _cwd: &str,
        path: &str,
        mask: u32,
        _creds: &Credentials,
    ) -> Result<i32, FsOpError> {
        let is_dir = path == "/dir" || path == "/";
        if mask & IN_ONLYDIR != 0 && !is_dir {
            return Err(FsError::NotDirectory.into());
        }
        let mut s = watcher.state.lock().unwrap();
        if let Some((&wd, (_, existing_mask))) = s.watches.iter_mut().find(|(_, (p, _))| p == path)
        {
            if mask & IN_MASK_CREATE != 0 {
                return Err(FsError::Exists.into());
            }
            if mask & IN_MASK_ADD != 0 {
                *existing_mask |= mask;
            } else {
                *existing_mask = mask;
            }
            return Ok(wd);
        }
        let wd = s.next_wd;
        s.next_wd += 1;
        s.watches.insert(wd, (path.to_string(), mask));
        Ok(wd)
    }

    fn inotify_rm_watch(&mut self, watcher: &MockWatcher, wd: i32) -> Result<(), FsOpError> {
        let removed = watcher.state.lock().unwrap().watches.remove(&wd).is_some();
        if !removed {
            return Err(FsError::Invalid.into());
        }
        watcher.push(wd, IN_IGNORED, 0, "");
        Ok(())
    }
}

fn call_ret(
    process: &mut Process<MockRes>,
    num: u64,
    args: [u64; 6],
    mem: &mut MockMemory,
    host: &mut MockHost,
) -> u64 {
    let mut thread = MockThread;
    match block_on(dispatch(
        process,
        Call {
            number: num,
            arguments: args,
        },
        mem,
        &mut thread,
        host,
    )) {
        ControlFlow::Continue(SyscallOutcome::Return(val)) => val,
        other => panic!("unexpected outcome: {other:?}"),
    }
}

fn parse_events(bytes: &[u8]) -> Vec<(i32, u32, u32, String)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        assert!(off + INOTIFY_EVENT_HEADER_LEN <= bytes.len());
        let wd = i32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let mask = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap());
        let cookie = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());
        let len = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap()) as usize;
        assert_eq!(len % 16, 0, "inotify name len must be 16-byte aligned");
        let name_bytes = &bytes[off + 16..off + 16 + len];
        let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(len);
        let name = std::str::from_utf8(&name_bytes[..name_end])
            .unwrap()
            .to_string();
        out.push((wd, mask, cookie, name));
        off += 16 + len;
    }
    out
}

#[test]
fn abi_decoding_matches_x86_64_and_aarch64_tables() {
    assert_eq!(Abi::X86_64.operation(253), Operation::InotifyInit);
    assert_eq!(Abi::X86_64.operation(254), Operation::InotifyAddWatch);
    assert_eq!(Abi::X86_64.operation(255), Operation::InotifyRmWatch);
    assert_eq!(Abi::X86_64.operation(294), Operation::InotifyInit1);

    assert_eq!(Abi::Aarch64.operation(26), Operation::InotifyInit1);
    assert_eq!(Abi::Aarch64.operation(27), Operation::InotifyAddWatch);
    assert_eq!(Abi::Aarch64.operation(28), Operation::InotifyRmWatch);
}

fn run_full_inotify_abi_suite(nums: AbiNums) {
    let mut process = Process::<MockRes>::new(nums.abi, NonZeroU32::new(1).unwrap(), BREAK);
    let mut mem = MockMemory::new();
    let mut host = MockHost::new(3);

    // Invalid flags to inotify_init1 -> EINVAL.
    let bad = call_ret(
        &mut process,
        nums.inotify_init1,
        [0xdead, 0, 0, 0, 0, 0],
        &mut mem,
        &mut host,
    );
    assert_eq!(bad, (-(EINVAL as i64)) as u64);

    // Legacy inotify_init on x86-64.
    if let Some(init_nr) = nums.inotify_init {
        let fd0 = call_ret(&mut process, init_nr, [0; 6], &mut mem, &mut host);
        assert!(fd0 < 64);
        assert_eq!(
            call_ret(
                &mut process,
                nums.fcntl,
                [fd0, F_GETFD, 0, 0, 0, 0],
                &mut mem,
                &mut host
            ),
            0
        );
        assert_eq!(
            call_ret(
                &mut process,
                nums.close,
                [fd0, 0, 0, 0, 0, 0],
                &mut mem,
                &mut host
            ),
            0
        );
    }

    // inotify_init1(IN_NONBLOCK | IN_CLOEXEC) sets CLOEXEC and O_NONBLOCK.
    let fd = call_ret(
        &mut process,
        nums.inotify_init1,
        [u64::from(IN_NONBLOCK | IN_CLOEXEC), 0, 0, 0, 0, 0],
        &mut mem,
        &mut host,
    );
    assert!(fd < 64);
    assert_eq!(
        call_ret(
            &mut process,
            nums.fcntl,
            [fd, F_GETFD, 0, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        1
    );
    let fl = call_ret(
        &mut process,
        nums.fcntl,
        [fd, F_GETFL, 0, 0, 0, 0],
        &mut mem,
        &mut host,
    );
    assert_ne!(fl & O_NONBLOCK, 0);

    // fstatfs returns ANON_INODE_FS_MAGIC.
    let statfs_buf = LOWEST + 0x100;
    assert_eq!(
        call_ret(
            &mut process,
            nums.fstatfs,
            [fd, statfs_buf, 0, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        0
    );
    let magic = i64::from_le_bytes(mem.read_bytes(statfs_buf, 8).try_into().unwrap());
    assert_eq!(magic, ANON_INODE_FS_MAGIC);

    // Non-blocking read on empty queue -> EAGAIN.
    let read_buf = LOWEST + 0x1000;
    assert_eq!(
        call_ret(
            &mut process,
            nums.read,
            [fd, read_buf, 256, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        (-(EAGAIN as i64)) as u64
    );

    // Write on inotify fd -> EBADF.
    assert_eq!(
        call_ret(
            &mut process,
            nums.write,
            [fd, read_buf, 8, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        (-(EBADF as i64)) as u64
    );

    // Path setup in user memory.
    let dir_path = LOWEST + 0x400;
    mem.write_bytes(dir_path, b"/dir\0");
    let file_path = LOWEST + 0x420;
    mem.write_bytes(file_path, b"/file\0");

    // Validation errors on inotify_add_watch.
    assert_eq!(
        call_ret(
            &mut process,
            nums.inotify_add_watch,
            [99, dir_path, u64::from(IN_CREATE), 0, 0, 0],
            &mut mem,
            &mut host
        ),
        (-(EBADF as i64)) as u64
    );
    assert_eq!(
        call_ret(
            &mut process,
            nums.inotify_add_watch,
            [0, dir_path, u64::from(IN_CREATE), 0, 0, 0],
            &mut mem,
            &mut host
        ),
        (-(EINVAL as i64)) as u64
    );
    assert_eq!(
        call_ret(
            &mut process,
            nums.inotify_add_watch,
            [fd, dir_path, 0, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        (-(EINVAL as i64)) as u64
    );
    assert_eq!(
        call_ret(
            &mut process,
            nums.inotify_add_watch,
            [
                fd,
                dir_path,
                u64::from(IN_CREATE | IN_MASK_ADD | IN_MASK_CREATE),
                0,
                0,
                0
            ],
            &mut mem,
            &mut host
        ),
        (-(EINVAL as i64)) as u64
    );
    assert_eq!(
        call_ret(
            &mut process,
            nums.inotify_add_watch,
            [fd, file_path, u64::from(IN_MODIFY | IN_ONLYDIR), 0, 0, 0],
            &mut mem,
            &mut host
        ),
        (-(ENOTDIR as i64)) as u64
    );

    // Add watch on /dir, then test IN_MASK_CREATE -> EEXIST and IN_MASK_ADD.
    let wd = call_ret(
        &mut process,
        nums.inotify_add_watch,
        [
            fd,
            dir_path,
            u64::from(IN_CREATE | IN_EXCL_UNLINK | IN_ONESHOT),
            0,
            0,
            0,
        ],
        &mut mem,
        &mut host,
    );
    assert_eq!(wd, 1);
    assert_eq!(
        call_ret(
            &mut process,
            nums.inotify_add_watch,
            [fd, dir_path, u64::from(IN_DELETE | IN_MASK_CREATE), 0, 0, 0],
            &mut mem,
            &mut host
        ),
        (-(EEXIST as i64)) as u64
    );
    let wd_add = call_ret(
        &mut process,
        nums.inotify_add_watch,
        [fd, dir_path, u64::from(IN_ATTRIB | IN_MASK_ADD), 0, 0, 0],
        &mut mem,
        &mut host,
    );
    assert_eq!(wd_add, wd);

    // Register inotify fd in epoll (edge-triggered) and verify readiness.
    let epfd = call_ret(
        &mut process,
        nums.epoll_create1,
        [0; 6],
        &mut mem,
        &mut host,
    );
    let ev_ptr = LOWEST + 0x500;
    let data_off = nums.abi.epoll_data_offset();
    let mut ep_ev = vec![0u8; data_off + 8];
    ep_ev[0..4].copy_from_slice(&(EPOLLIN | EPOLLET).to_le_bytes());
    ep_ev[data_off..data_off + 8].copy_from_slice(&0x1234_5678u64.to_le_bytes());
    mem.write_bytes(ev_ptr, &ep_ev);
    assert_eq!(
        call_ret(
            &mut process,
            nums.epoll_ctl,
            [epfd, EPOLL_CTL_ADD, fd, ev_ptr, 0, 0],
            &mut mem,
            &mut host
        ),
        0
    );
    let out_ev = LOWEST + 0x540;
    // Empty -> epoll_pwait timeout=0 returns 0.
    assert_eq!(
        call_ret(
            &mut process,
            nums.epoll_pwait,
            [epfd, out_ev, 4, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        0
    );

    // Push paired MOVED_FROM / MOVED_TO + 2 more events to trigger IN_Q_OVERFLOW (max_queued = 3).
    let watcher = host.watchers.last().unwrap().clone();
    watcher.push(1, IN_MOVED_FROM, 77, "old.txt");
    watcher.push(1, IN_MOVED_TO, 77, "new_longer_filename.txt");
    watcher.push(1, IN_CREATE, 0, "c");
    watcher.push(1, IN_DELETE, 0, "dropped");

    // epoll_pwait now reports 1 ready event with user data 0x1234_5678.
    assert_eq!(
        call_ret(
            &mut process,
            nums.epoll_pwait,
            [epfd, out_ev, 4, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        1
    );
    let got_ev = mem.read_bytes(out_ev, data_off + 8);
    assert_eq!(
        u32::from_le_bytes(got_ev[0..4].try_into().unwrap()),
        EPOLLIN
    );
    assert_eq!(
        u64::from_le_bytes(got_ev[data_off..data_off + 8].try_into().unwrap()),
        0x1234_5678
    );

    // FIONREAD returns exact sum of encoded event lengths.
    let expected_bytes = inotify_event_encoded_len("old.txt".len())
        + inotify_event_encoded_len("new_longer_filename.txt".len())
        + inotify_event_encoded_len("c".len())
        + INOTIFY_EVENT_HEADER_LEN;
    let fion_ptr = LOWEST + 0x600;
    assert_eq!(
        call_ret(
            &mut process,
            nums.ioctl,
            [fd, FIONREAD, fion_ptr, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        0
    );
    let avail = i32::from_le_bytes(mem.read_bytes(fion_ptr, 4).try_into().unwrap()) as usize;
    assert_eq!(avail, expected_bytes);

    // Short buffer (< 32 bytes for "old.txt") -> EINVAL without consuming event.
    assert_eq!(
        call_ret(
            &mut process,
            nums.read,
            [fd, read_buf, 16, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        (-(EINVAL as i64)) as u64
    );
    // Unmapped destination -> EFAULT without consuming event.
    assert_eq!(
        call_ret(
            &mut process,
            nums.read,
            [fd, 0x9999_0000, 256, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        (-(EFAULT as i64)) as u64
    );

    // Full read drains all 4 records cleanly.
    let n = call_ret(
        &mut process,
        nums.read,
        [fd, read_buf, 512, 0, 0, 0],
        &mut mem,
        &mut host,
    ) as usize;
    assert_eq!(n, expected_bytes);
    let parsed = parse_events(&mem.read_bytes(read_buf, n));
    assert_eq!(
        parsed,
        vec![
            (1, IN_MOVED_FROM, 77, "old.txt".to_string()),
            (1, IN_MOVED_TO, 77, "new_longer_filename.txt".to_string()),
            (1, IN_CREATE, 0, "c".to_string()),
            (-1, IN_Q_OVERFLOW, 0, String::new()),
        ]
    );

    // inotify_rm_watch removes wd and enqueues IN_IGNORED; second rm returns EINVAL.
    assert_eq!(
        call_ret(
            &mut process,
            nums.inotify_rm_watch,
            [fd, wd, 0, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        0
    );
    assert_eq!(
        call_ret(
            &mut process,
            nums.inotify_rm_watch,
            [fd, wd, 0, 0, 0, 0],
            &mut mem,
            &mut host
        ),
        (-(EINVAL as i64)) as u64
    );
    let n2 = call_ret(
        &mut process,
        nums.read,
        [fd, read_buf, 64, 0, 0, 0],
        &mut mem,
        &mut host,
    ) as usize;
    assert_eq!(
        parse_events(&mem.read_bytes(read_buf, n2)),
        vec![(1, IN_IGNORED, 0, String::new())]
    );
}

#[test]
fn inotify_full_suite_x86_64() {
    run_full_inotify_abi_suite(X86_64);
}

#[test]
fn inotify_full_suite_aarch64() {
    run_full_inotify_abi_suite(AARCH64);
}
