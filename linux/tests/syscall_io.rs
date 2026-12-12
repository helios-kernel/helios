#![cfg(feature = "runtime")]
//! Linux `epoll` (nested epoll, `EPOLLET`, closed-fd cleanup) and `dup`/`dup3`
//! shared open-file-description integration tests.

use core::convert::Infallible;
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::{Arc, Mutex};
use std::task::Wake;

helios_hal::critical_section::set_local_interrupt_mask_impl!(
    helios_hal::critical_section::NoopInterruptMask
);

use helios_hal::vmm::PageFlags;
use helios_linux::abi::{Abi, Operation};
use helios_linux::syscall::{
    Call, Clock, Denied, Filesystem, MapError, MemoryFault, MemoryTotals, NoBacking, Process,
    Region, SpawnError, SpawnedProcess, SpawnedThread, Start, Stdio, Stream, SyscallOutcome,
    System, Thread, Tty, UserMemory, VirtualMemory, WriteError, dispatch, standard_streams,
};

const PROGRAM_BREAK: u64 = 0x40_0000;
const EPOLL_CTL_ADD: u64 = 1;
const EPOLLIN: u32 = 0x0001;
const EPOLLET: u32 = 1 << 31;
const O_CLOEXEC: u64 = 0x80000;
const O_NONBLOCK: u64 = 0x800;
const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const FD_CLOEXEC: u64 = 1;

fn number(abi: Abi, op: Operation) -> u64 {
    for n in 0..=455 {
        if abi.operation(n) == op {
            return n;
        }
    }
    panic!("no syscall number for {op:?} on {abi:?}");
}

#[derive(Clone)]
struct Mem {
    base: u64,
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl Mem {
    fn new(base: u64, size: usize) -> Self {
        Self {
            base,
            bytes: Arc::new(Mutex::new(vec![0; size])),
        }
    }

    fn range(&self, address: u64, len: usize) -> Result<core::ops::Range<usize>, MemoryFault> {
        let offset = address.checked_sub(self.base).ok_or(MemoryFault)? as usize;
        let end = offset.checked_add(len).ok_or(MemoryFault)?;
        if end <= self.bytes.lock().unwrap().len() {
            Ok(offset..end)
        } else {
            Err(MemoryFault)
        }
    }

    fn write_bytes(&self, address: u64, data: &[u8]) {
        let r = self.range(address, data.len()).unwrap();
        self.bytes.lock().unwrap()[r].copy_from_slice(data);
    }

    fn read_bytes(&self, address: u64, len: usize) -> Vec<u8> {
        let r = self.range(address, len).unwrap();
        self.bytes.lock().unwrap()[r].to_vec()
    }

    fn read_u32(&self, address: u64) -> u32 {
        u32::from_le_bytes(self.read_bytes(address, 4).try_into().unwrap())
    }

    fn read_u64(&self, address: u64) -> u64 {
        u64::from_le_bytes(self.read_bytes(address, 8).try_into().unwrap())
    }

    fn write_epoll_event(&self, address: u64, events: u32, data: u64) {
        let mut buf = [0u8; 12];
        buf[0..4].copy_from_slice(&events.to_le_bytes());
        buf[4..12].copy_from_slice(&data.to_le_bytes());
        self.write_bytes(address, &buf);
    }
}

impl UserMemory for Mem {
    async fn check_writable(&self, address: u64, length: usize) -> Result<(), MemoryFault> {
        self.range(address, length).map(|_| ())
    }

    async fn read(&self, address: u64, output: &mut [u8]) -> Result<(), MemoryFault> {
        let r = self.range(address, output.len())?;
        output.copy_from_slice(&self.bytes.lock().unwrap()[r]);
        Ok(())
    }

    async fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryFault> {
        let r = self.range(address, bytes.len())?;
        self.bytes.lock().unwrap()[r].copy_from_slice(bytes);
        Ok(())
    }

    async fn atomic_load_u32(&self, address: u64) -> Result<u32, MemoryFault> {
        let mut b = [0; 4];
        self.read(address, &mut b).await?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_atomic_load_u32(&self, address: u64) -> Result<Option<u32>, MemoryFault> {
        let r = self.range(address, 4)?;
        let bytes = self.bytes.lock().unwrap();
        Ok(Some(u32::from_le_bytes(bytes[r].try_into().unwrap())))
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

impl VirtualMemory for Mem {
    fn lowest_address(&self) -> u64 {
        self.base
    }
    fn map_anywhere(&mut self, _: u64, _: u64, _: PageFlags) -> Result<u64, MapError> {
        Err(MapError::OutOfMemory)
    }
    fn map_at(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
        Err(MapError::OutOfMemory)
    }
    fn unmap(&mut self, _: u64, _: u64) {}
    fn protect(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
        Ok(())
    }
    fn discard(&mut self, _: u64, _: u64) {}
    fn remap(&mut self, _: u64, _: u64, _: u64, _: u64) -> Result<(), MapError> {
        Err(MapError::OutOfMemory)
    }
    fn region(&self, _: u64, _: u64) -> Option<Region> {
        None
    }
    fn free_range(&self, _: u64, _: u64) -> Option<u64> {
        None
    }
}

struct TestPlatform;

impl Filesystem<NoBacking> for TestPlatform {}
impl Tty for TestPlatform {}
impl helios_linux::syscall::Drm<NoBacking> for TestPlatform {}
impl helios_linux::syscall::UnixBridge<NoBacking> for TestPlatform {}

impl Clock for TestPlatform {
    fn now_nanos(&self) -> u64 {
        0
    }
    async fn sleep_until(&self, _: u64) {
        core::future::pending().await
    }
}

impl System for TestPlatform {
    fn realtime_nanos(&self) -> u64 {
        0
    }
    fn set_realtime_nanos(&mut self, _: u64) -> Result<(), Denied> {
        Err(Denied)
    }
    fn cpu_nanos(&self) -> u64 {
        0
    }
    fn fill_random(&mut self, output: &mut [u8]) {
        output.fill(0);
    }
    fn memory(&self) -> MemoryTotals {
        MemoryTotals {
            total_bytes: 0,
            free_bytes: 0,
        }
    }
    fn process_count(&self) -> u32 {
        1
    }
    fn kernel_version(&self) -> &str {
        "6.12.0"
    }
}

impl Stdio for TestPlatform {
    async fn write(&mut self, _: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
        Ok(bytes.len())
    }
    async fn read_input(&mut self, _: usize) -> Result<bytes::Bytes, Denied> {
        Ok(bytes::Bytes::new())
    }
}

impl helios_linux::syscall::Network<helios_unix::NoNetwork> for TestPlatform {
    fn to_ip(&self, address: Infallible) -> helios_linux::syscall::IpAddr {
        match address {}
    }
    fn encode_ip(&self, _: helios_linux::syscall::IpAddr) -> Infallible {
        unreachable!()
    }
}

struct TestThread {
    spawned_children: Vec<Process<NoBacking>>,
}

impl TestThread {
    fn new() -> Self {
        Self {
            spawned_children: Vec::new(),
        }
    }
}

impl Thread<NoBacking> for TestThread {
    fn thread_pointer(&self) -> u64 {
        0
    }
    fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
        Ok(())
    }
    fn spawn_thread(
        &mut self,
        child: Process<NoBacking>,
        _: SpawnedThread,
    ) -> Result<(), SpawnError> {
        self.spawned_children.push(child);
        Ok(())
    }
    async fn spawn_process(&mut self, _: SpawnedProcess<NoBacking>) -> Result<(), SpawnError> {
        unimplemented!()
    }
}

struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn call(
    process: &mut Process<NoBacking>,
    mem: &mut Mem,
    thread: &mut TestThread,
    platform: &mut TestPlatform,
    op: Operation,
    arguments: [u64; 6],
) -> u64 {
    let nr = number(Abi::X86_64, op);
    let mut fut = pin!(dispatch(
        process,
        Call {
            number: nr,
            arguments,
        },
        mem,
        thread,
        platform,
    ));
    match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(ControlFlow::Continue(SyscallOutcome::Return(v))) => v,
        other => panic!("unexpected syscall outcome for {op:?}: {other:?}"),
    }
}

fn new_process() -> Process<NoBacking> {
    Process::<NoBacking>::with_descriptors(
        Abi::X86_64,
        NonZeroU32::new(1).unwrap(),
        PROGRAM_BREAK,
        standard_streams::<NoBacking>(),
        Start::default(),
    )
}

fn spawn_peer_thread(
    process: &mut Process<NoBacking>,
    mem: &mut Mem,
    thread: &mut TestThread,
    platform: &mut TestPlatform,
) -> Process<NoBacking> {
    // CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
    const CLONE_THREAD_FLAGS: u64 = 0x1_0f00;
    let tid = call(
        process,
        mem,
        thread,
        platform,
        Operation::Clone,
        [CLONE_THREAD_FLAGS, 0x1f00, 0, 0, 0, 0],
    );
    assert!(tid > 0);
    thread.spawned_children.pop().unwrap()
}

#[test]
fn nested_epoll_suspends_and_event_write_wakes_its_waiter() {
    let mut process = new_process();
    let mut mem = Mem::new(0x1000, 0x1000);
    let mut thread = TestThread::new();
    let mut platform = TestPlatform;

    let efd = call(
        &mut process,
        &mut mem,
        &mut thread,
        &mut platform,
        Operation::Eventfd2,
        [0, 0, 0, 0, 0, 0],
    );
    let child_ep = call(
        &mut process,
        &mut mem,
        &mut thread,
        &mut platform,
        Operation::EpollCreate1,
        [0; 6],
    );
    let parent_ep = call(
        &mut process,
        &mut mem,
        &mut thread,
        &mut platform,
        Operation::EpollCreate1,
        [0; 6],
    );

    mem.write_epoll_event(0x1000, EPOLLIN, 123);
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::EpollCtl,
            [child_ep, EPOLL_CTL_ADD, efd, 0x1000, 0, 0],
        ),
        0
    );

    mem.write_epoll_event(0x1000, EPOLLIN, 456);
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::EpollCtl,
            [parent_ep, EPOLL_CTL_ADD, child_ep, 0x1000, 0, 0],
        ),
        0
    );

    let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
    let waker = Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let epoll_pwait_nr = number(Abi::X86_64, Operation::EpollPwait);
    let mut wait_proc = spawn_peer_thread(&mut process, &mut mem, &mut thread, &mut platform);
    let mut wait_mem = mem.clone();
    let mut wait_thread = TestThread::new();
    let mut wait_platform = TestPlatform;
    {
        let mut fut = pin!(dispatch(
            &mut wait_proc,
            Call {
                number: epoll_pwait_nr,
                arguments: [parent_ep, 0x1200, 1, u64::MAX, 0, 0],
            },
            &mut wait_mem,
            &mut wait_thread,
            &mut wait_platform,
        ));
        assert!(fut.as_mut().poll(&mut cx).is_pending());

        mem.write_bytes(0x1100, &1u64.to_le_bytes());
        assert_eq!(
            call(
                &mut process,
                &mut mem,
                &mut thread,
                &mut platform,
                Operation::Write,
                [efd, 0x1100, 8, 0, 0, 0],
            ),
            8
        );
        assert!(wakes.0.load(Ordering::Relaxed) > 0);
        assert_eq!(
            fut.as_mut().poll(&mut cx),
            Poll::Ready(ControlFlow::Continue(SyscallOutcome::Return(1)))
        );
    }

    assert_eq!(mem.read_u32(0x1200), EPOLLIN);
    assert_eq!(mem.read_u64(0x1204), 456);
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::Read,
            [efd, 0x1100, 8, 0, 0, 0],
        ),
        8
    );
    assert_eq!(mem.read_u64(0x1100), 1);
}

#[test]
fn epoll_et_suppresses_undrained_pipe_and_wakes_on_new_write() {
    let mut process = new_process();
    let mut mem = Mem::new(0x1000, 0x1000);
    let mut thread = TestThread::new();
    let mut platform = TestPlatform;

    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::Pipe2,
            [0x1000, 0, 0, 0, 0, 0],
        ),
        0
    );
    let rfd = u64::from(mem.read_u32(0x1000));
    let wfd = u64::from(mem.read_u32(0x1004));

    let epfd = call(
        &mut process,
        &mut mem,
        &mut thread,
        &mut platform,
        Operation::EpollCreate1,
        [0; 6],
    );
    mem.write_epoll_event(0x1000, EPOLLIN | EPOLLET, 0xaa);
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::EpollCtl,
            [epfd, EPOLL_CTL_ADD, rfd, 0x1000, 0, 0],
        ),
        0
    );

    mem.write_bytes(0x1100, b"abcdef");
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::Write,
            [wfd, 0x1100, 6, 0, 0, 0],
        ),
        6
    );

    // First wait reports the initial unread data.
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::EpollPwait,
            [epfd, 0x1200, 1, 0, 0, 0],
        ),
        1
    );
    assert_eq!(mem.read_u32(0x1200), EPOLLIN);

    // Partial read leaves 4 bytes buffered: next blocking wait must park
    // rather than re-delivering the undrained level, then wake when new
    // bytes arrive.
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::Read,
            [rfd, 0x1300, 2, 0, 0, 0],
        ),
        2
    );
    assert_eq!(&mem.read_bytes(0x1300, 2), b"ab");

    let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
    let waker = Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let epoll_pwait_nr = number(Abi::X86_64, Operation::EpollPwait);
    let mut wait_proc = spawn_peer_thread(&mut process, &mut mem, &mut thread, &mut platform);
    let mut wait_mem = mem.clone();
    let mut wait_thread = TestThread::new();
    let mut wait_platform = TestPlatform;
    let mut fut = pin!(dispatch(
        &mut wait_proc,
        Call {
            number: epoll_pwait_nr,
            arguments: [epfd, 0x1200, 1, u64::MAX, 0, 0],
        },
        &mut wait_mem,
        &mut wait_thread,
        &mut wait_platform,
    ));
    assert!(fut.as_mut().poll(&mut cx).is_pending());

    let before = wakes.0.load(Ordering::Relaxed);
    mem.write_bytes(0x1100, b"gh");
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::Write,
            [wfd, 0x1100, 2, 0, 0, 0],
        ),
        2
    );
    assert!(wakes.0.load(Ordering::Relaxed) > before);
    assert_eq!(
        fut.as_mut().poll(&mut cx),
        Poll::Ready(ControlFlow::Continue(SyscallOutcome::Return(1)))
    );
}

#[test]
fn epoll_drops_closed_fd_and_does_not_poll_reused_number() {
    let mut process = new_process();
    let mut mem = Mem::new(0x1000, 0x1000);
    let mut thread = TestThread::new();
    let mut platform = TestPlatform;

    let first_fd = call(
        &mut process,
        &mut mem,
        &mut thread,
        &mut platform,
        Operation::Eventfd2,
        [1, 0, 0, 0, 0, 0],
    );
    let epfd = call(
        &mut process,
        &mut mem,
        &mut thread,
        &mut platform,
        Operation::EpollCreate1,
        [0; 6],
    );
    mem.write_epoll_event(0x1000, EPOLLIN, 0x11);
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::EpollCtl,
            [epfd, EPOLL_CTL_ADD, first_fd, 0x1000, 0, 0],
        ),
        0
    );

    // Close `first_fd` and reuse its slot for a brand-new readable eventfd.
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::Close,
            [first_fd, 0, 0, 0, 0, 0],
        ),
        0
    );
    let reused_fd = call(
        &mut process,
        &mut mem,
        &mut thread,
        &mut platform,
        Operation::Eventfd2,
        [1, 0, 0, 0, 0, 0],
    );
    assert_eq!(reused_fd, first_fd);

    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::EpollPwait,
            [epfd, 0x1200, 1, 0, 0, 0],
        ),
        0
    );
}

#[test]
fn duplicated_file_descriptors_share_one_open_file_description() {
    let mut process = new_process();
    let mut mem = Mem::new(0x1000, 0x1000);
    let mut thread = TestThread::new();
    let mut platform = TestPlatform;

    let fd = call(
        &mut process,
        &mut mem,
        &mut thread,
        &mut platform,
        Operation::Eventfd2,
        [0, 0, 0, 0, 0, 0],
    );
    assert!(i64::try_from(fd).unwrap() >= 0);

    let duplicate = call(
        &mut process,
        &mut mem,
        &mut thread,
        &mut platform,
        Operation::Dup,
        [fd, 0, 0, 0, 0, 0],
    );
    let target = call(
        &mut process,
        &mut mem,
        &mut thread,
        &mut platform,
        Operation::Dup3,
        [fd, 9, O_CLOEXEC, 0, 0, 0],
    );
    assert_eq!(target, 9);

    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::Fcntl,
            [fd, F_SETFL, O_NONBLOCK, 0, 0, 0],
        ),
        0
    );
    for copy in [duplicate, 9] {
        let flags = call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::Fcntl,
            [copy, F_GETFL, 0, 0, 0, 0],
        );
        assert_ne!(flags & O_NONBLOCK, 0);
    }

    // Only close-on-exec belongs to the slot.
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::Fcntl,
            [9, F_GETFD, 0, 0, 0, 0],
        ),
        FD_CLOEXEC
    );
    assert_eq!(
        call(
            &mut process,
            &mut mem,
            &mut thread,
            &mut platform,
            Operation::Fcntl,
            [fd, F_GETFD, 0, 0, 0, 0],
        ),
        0
    );
}
