#![cfg(feature = "runtime")]
//! Linux `timerfd`, `signalfd`, and `pidfd` (`timerfd_create`, `timerfd_settime`,
//! `timerfd_gettime`, `signalfd`, `signalfd4`, `pidfd_open`, `pidfd_send_signal`,
//! `CLONE_PIDFD`, `waitid(P_PIDFD)`) integration tests on both x86-64 and AArch64.

use core::convert::Infallible;
use core::future::{Future, poll_fn};
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::{Arc, Mutex};

helios_hal::critical_section::set_local_interrupt_mask_impl!(
    helios_hal::critical_section::NoopInterruptMask
);

use helios_hal::vmm::PageFlags;
use helios_linux::abi::{Abi, Operation};
use helios_linux::syscall::{
    Call, Clock, Credentials, Denied, Filesystem, MapError, MemoryFault, MemoryTotals, NoBacking,
    PidNamespace, Process, Region, SpawnError, SpawnedProcess, SpawnedThread, Start, Stdio, Stream,
    SyscallOutcome, System, Thread, Tty, UserMemory, VirtualMemory, WriteError, dispatch,
    standard_streams,
};
use helios_sync::Notify;
use helios_unix::{ChildTermination, Signal, SignalSet};

const ABIS: [Abi; 2] = [Abi::X86_64, Abi::Aarch64];
const PROGRAM_BREAK: u64 = 0x40_0000;

const EPERM: u64 = 1;
const ESRCH: u64 = 3;
const EBADF: u64 = 9;
const EAGAIN: u64 = 11;
const EFAULT: u64 = 14;
const EINVAL: u64 = 22;

const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const TFD_NONBLOCK: u64 = 0x800;
const TFD_CLOEXEC: u64 = 0x80000;
const TFD_TIMER_ABSTIME: u64 = 1;

const SFD_NONBLOCK: u64 = 0x800;
const SFD_CLOEXEC: u64 = 0x80000;

const PIDFD_NONBLOCK: u64 = 0x800;

const CLONE_PIDFD: u64 = 0x0000_1000;
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
const SIGCHLD: u64 = 17;

const EPOLL_CTL_ADD: u64 = 1;
const EPOLLIN: u32 = 0x0001;
const EPOLLET: u32 = 1 << 31;

const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;

const P_PIDFD: u64 = 3;
const WEXITED: u64 = 4;

fn err(code: u64) -> u64 {
    code.wrapping_neg()
}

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

    fn range(&self, addr: u64, len: usize) -> Result<core::ops::Range<usize>, MemoryFault> {
        let off = addr.checked_sub(self.base).ok_or(MemoryFault)? as usize;
        let end = off.checked_add(len).ok_or(MemoryFault)?;
        let guard = self.bytes.lock().unwrap();
        if end <= guard.len() {
            Ok(off..end)
        } else {
            Err(MemoryFault)
        }
    }

    fn write_bytes(&self, addr: u64, data: &[u8]) {
        let r = self.range(addr, data.len()).unwrap();
        self.bytes.lock().unwrap()[r].copy_from_slice(data);
    }

    fn read_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
        let r = self.range(addr, len).unwrap();
        self.bytes.lock().unwrap()[r].to_vec()
    }

    fn write_u64(&self, addr: u64, val: u64) {
        self.write_bytes(addr, &val.to_le_bytes());
    }

    fn read_u64(&self, addr: u64) -> u64 {
        u64::from_le_bytes(self.read_bytes(addr, 8).try_into().unwrap())
    }

    fn read_u32(&self, addr: u64) -> u32 {
        u32::from_le_bytes(self.read_bytes(addr, 4).try_into().unwrap())
    }

    fn read_i32(&self, addr: u64) -> i32 {
        i32::from_le_bytes(self.read_bytes(addr, 4).try_into().unwrap())
    }

    fn write_itimerspec(
        &self,
        addr: u64,
        int_sec: i64,
        int_nsec: i64,
        val_sec: i64,
        val_nsec: i64,
    ) {
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&int_sec.to_le_bytes());
        raw[8..16].copy_from_slice(&int_nsec.to_le_bytes());
        raw[16..24].copy_from_slice(&val_sec.to_le_bytes());
        raw[24..32].copy_from_slice(&val_nsec.to_le_bytes());
        self.write_bytes(addr, &raw);
    }

    fn read_itimerspec(&self, addr: u64) -> (i64, i64, i64, i64) {
        let raw = self.read_bytes(addr, 32);
        (
            i64::from_le_bytes(raw[0..8].try_into().unwrap()),
            i64::from_le_bytes(raw[8..16].try_into().unwrap()),
            i64::from_le_bytes(raw[16..24].try_into().unwrap()),
            i64::from_le_bytes(raw[24..32].try_into().unwrap()),
        )
    }

    fn write_epoll_event(&self, abi: Abi, addr: u64, events: u32, data: u64) {
        let off = abi.epoll_data_offset();
        let mut raw = [0u8; 16];
        raw[0..4].copy_from_slice(&events.to_le_bytes());
        raw[off..off + 8].copy_from_slice(&data.to_le_bytes());
        self.write_bytes(addr, &raw[..off + 8]);
    }

    fn read_epoll_event(&self, abi: Abi, addr: u64) -> (u32, u64) {
        let off = abi.epoll_data_offset();
        let raw = self.read_bytes(addr, off + 8);
        (
            u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            u64::from_le_bytes(raw[off..off + 8].try_into().unwrap()),
        )
    }
}

impl UserMemory for Mem {
    async fn read(&self, address: u64, output: &mut [u8]) -> Result<(), MemoryFault> {
        let r = self.range(address, output.len())?;
        output.copy_from_slice(&self.bytes.lock().unwrap()[r]);
        Ok(())
    }

    async fn check_writable(&self, address: u64, length: usize) -> Result<(), MemoryFault> {
        self.range(address, length).map(|_| ())
    }

    async fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryFault> {
        let r = self.range(address, bytes.len())?;
        self.bytes.lock().unwrap()[r].copy_from_slice(bytes);
        Ok(())
    }

    async fn atomic_load_u32(&self, address: u64) -> Result<u32, MemoryFault> {
        self.try_atomic_load_u32(address)?.ok_or(MemoryFault)
    }

    fn try_atomic_load_u32(&self, address: u64) -> Result<Option<u32>, MemoryFault> {
        let r = self.range(address, 4)?;
        let b: [u8; 4] = self.bytes.lock().unwrap()[r].try_into().unwrap();
        Ok(Some(u32::from_le_bytes(b)))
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
        let cur = self.atomic_load_u32(address).await?;
        if cur == expected {
            self.atomic_store_u32(address, desired).await?;
            Ok(Ok(cur))
        } else {
            Ok(Err(cur))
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

struct TestPlatform {
    mono_ns: Arc<AtomicU64>,
    real_ns: Arc<AtomicU64>,
    clock_notify: Arc<Notify>,
}

impl TestPlatform {
    fn new(mono_ns: u64, real_ns: u64) -> Self {
        Self {
            mono_ns: Arc::new(AtomicU64::new(mono_ns)),
            real_ns: Arc::new(AtomicU64::new(real_ns)),
            clock_notify: Arc::new(Notify::new()),
        }
    }

    fn advance(&self, delta_ns: u64) {
        self.mono_ns.fetch_add(delta_ns, Ordering::AcqRel);
        self.real_ns.fetch_add(delta_ns, Ordering::AcqRel);
        self.clock_notify.notify_all();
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

impl Stdio for TestPlatform {
    async fn write(&mut self, _: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
        Ok(bytes.len())
    }
    async fn read_input(&mut self, _: usize) -> Result<bytes::Bytes, Denied> {
        Ok(bytes::Bytes::new())
    }
}

impl Clock for TestPlatform {
    fn now_nanos(&self) -> u64 {
        self.mono_ns.load(Ordering::Acquire)
    }

    async fn sleep_until(&self, deadline: u64) {
        loop {
            let mut wait = self.clock_notify.waiter();
            if self.mono_ns.load(Ordering::Acquire) >= deadline {
                return;
            }
            poll_fn(|cx| self.clock_notify.poll_notified(cx, &mut wait)).await;
        }
    }
}

impl System for TestPlatform {
    fn realtime_nanos(&self) -> u64 {
        self.real_ns.load(Ordering::Acquire)
    }
    fn set_realtime_nanos(&mut self, nanos: u64) -> Result<(), Denied> {
        self.real_ns.store(nanos, Ordering::Release);
        self.clock_notify.notify_all();
        Ok(())
    }
    fn cpu_nanos(&self) -> u64 {
        0
    }
    fn fill_random(&mut self, out: &mut [u8]) {
        out.fill(0x5a);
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
        "6.12.0"
    }
}

impl Filesystem<NoBacking> for TestPlatform {}
impl Tty for TestPlatform {}
impl helios_linux::syscall::Drm<NoBacking> for TestPlatform {}
impl helios_linux::syscall::UnixBridge<NoBacking> for TestPlatform {}

impl helios_linux::syscall::Network<helios_unix::NoNetwork> for TestPlatform {
    fn to_ip(&self, address: Infallible) -> helios_linux::syscall::IpAddr {
        match address {}
    }
    fn encode_ip(&self, _: helios_linux::syscall::IpAddr) -> Infallible {
        unreachable!()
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
    async fn spawn_process(
        &mut self,
        spawned: SpawnedProcess<NoBacking>,
    ) -> Result<(), SpawnError> {
        self.spawned_children.push(spawned.child);
        Ok(())
    }
}

fn new_process(abi: Abi, pids: Option<PidNamespace>, creds: Credentials) -> Process<NoBacking> {
    let id = match &pids {
        Some(ns) => ns.allocate_process().unwrap(),
        None => NonZeroU32::new(1).unwrap(),
    };
    Process::with_descriptors(
        abi,
        id,
        PROGRAM_BREAK,
        standard_streams::<NoBacking>(),
        Start {
            credentials: creds,
            pids,
            ..Start::default()
        },
    )
}

fn call(
    abi: Abi,
    proc: &mut Process<NoBacking>,
    mem: &mut Mem,
    thread: &mut TestThread,
    plat: &mut TestPlatform,
    op: Operation,
    args: [u64; 6],
) -> u64 {
    let mut fut = core::pin::pin!(dispatch(
        proc,
        Call {
            number: number(abi, op),
            arguments: args,
        },
        mem,
        thread,
        plat,
    ));
    match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(ControlFlow::Continue(SyscallOutcome::Return(val))) => val,
        other => panic!("unexpected outcome for {op:?}: {other:?}"),
    }
}

#[test]
fn timerfd_oneshot_periodic_abstime_disarm_nonblock_blocking_and_epoll() {
    for abi in ABIS {
        let mut proc = new_process(abi, None, Credentials::root());
        let mut mem = Mem::new(0x1000, 4096);
        let mut plat = TestPlatform::new(1_000_000_000, 10_000_000_000);
        let mut thread = TestThread::new();

        // Validation errors.
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::TimerfdCreate,
                [99, 0, 0, 0, 0, 0]
            ),
            err(EINVAL)
        );
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::TimerfdCreate,
                [CLOCK_MONOTONIC, 1, 0, 0, 0, 0]
            ),
            err(EINVAL)
        );

        // Create non-blocking + CLOEXEC monotonic timerfd.
        let tfd = call(
            abi,
            &mut proc,
            &mut mem,
            &mut thread,
            &mut plat,
            Operation::TimerfdCreate,
            [CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC, 0, 0, 0, 0],
        );
        assert!(tfd < 100);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Fcntl,
                [tfd, F_GETFD, 0, 0, 0, 0]
            ),
            1
        );
        assert_ne!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Fcntl,
                [tfd, F_GETFL, 0, 0, 0, 0]
            ) & TFD_NONBLOCK,
            0
        );

        // Small buffer returns EINVAL, write returns EINVAL, unread nonblock returns EAGAIN.
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Read,
                [tfd, 0x1000, 4, 0, 0, 0]
            ),
            err(EINVAL)
        );
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Write,
                [tfd, 0x1000, 8, 0, 0, 0]
            ),
            err(EINVAL)
        );
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Read,
                [tfd, 0x1000, 8, 0, 0, 0]
            ),
            err(EAGAIN)
        );

        // Arm one-shot relative timer for 50ms.
        mem.write_itimerspec(0x1100, 0, 0, 0, 50_000_000);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::TimerfdSettime,
                [tfd, 0, 0x1100, 0x1140, 0, 0]
            ),
            0
        );
        assert_eq!(mem.read_itimerspec(0x1140), (0, 0, 0, 0));

        // Advance 20ms: gettime reports 30ms remaining, read still EAGAIN.
        plat.advance(20_000_000);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::TimerfdGettime,
                [tfd, 0x1180, 0, 0, 0, 0]
            ),
            0
        );
        assert_eq!(mem.read_itimerspec(0x1180), (0, 0, 0, 30_000_000));
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Read,
                [tfd, 0x1000, 8, 0, 0, 0]
            ),
            err(EAGAIN)
        );

        // Register in epoll with EPOLLET and advance past expiry.
        let epfd = call(
            abi,
            &mut proc,
            &mut mem,
            &mut thread,
            &mut plat,
            Operation::EpollCreate1,
            [0; 6],
        );
        mem.write_epoll_event(abi, 0x1200, EPOLLIN | EPOLLET, 0xdead_beef);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::EpollCtl,
                [epfd, EPOLL_CTL_ADD, tfd, 0x1200, 0, 0]
            ),
            0
        );
        // Not ready yet (timeout = 0).
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::EpollPwait,
                [epfd, 0x1240, 4, 0, 0, 0]
            ),
            0
        );
        // Advance 30ms -> expires!
        plat.advance(30_000_000);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::EpollPwait,
                [epfd, 0x1240, 4, 0, 0, 0]
            ),
            1
        );
        let (ev, data) = mem.read_epoll_event(abi, 0x1240);
        assert_eq!(ev & EPOLLIN, EPOLLIN);
        assert_eq!(data, 0xdead_beef);

        // EPOLLET suppresses duplicate delivery until drained or new tick.
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::EpollPwait,
                [epfd, 0x1240, 4, 0, 0, 0]
            ),
            0
        );

        // Read returns expiration count = 1, then disarmed.
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Read,
                [tfd, 0x1000, 8, 0, 0, 0]
            ),
            8
        );
        assert_eq!(mem.read_u64(0x1000), 1);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Read,
                [tfd, 0x1000, 8, 0, 0, 0]
            ),
            err(EAGAIN)
        );

        // Periodic timer: 10ms initial, 25ms interval; advance 65ms -> 3 ticks.
        mem.write_itimerspec(0x1100, 0, 25_000_000, 0, 10_000_000);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::TimerfdSettime,
                [tfd, 0, 0x1100, 0, 0, 0]
            ),
            0
        );
        plat.advance(65_000_000);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Read,
                [tfd, 0x1000, 8, 0, 0, 0]
            ),
            8
        );
        assert_eq!(mem.read_u64(0x1000), 3);

        // Disarm clears pending expirations.
        plat.advance(50_000_000);
        mem.write_itimerspec(0x1100, 0, 0, 0, 0);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::TimerfdSettime,
                [tfd, 0, 0x1100, 0x1140, 0, 0]
            ),
            0
        );
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Read,
                [tfd, 0x1000, 8, 0, 0, 0]
            ),
            err(EAGAIN)
        );

        // CLOCK_REALTIME with TFD_TIMER_ABSTIME in the past expires immediately.
        let rtfd = call(
            abi,
            &mut proc,
            &mut mem,
            &mut thread,
            &mut plat,
            Operation::TimerfdCreate,
            [CLOCK_REALTIME, TFD_NONBLOCK, 0, 0, 0, 0],
        );
        mem.write_itimerspec(0x1100, 0, 0, 5, 0); // 5s < 10s current realtime
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::TimerfdSettime,
                [rtfd, TFD_TIMER_ABSTIME, 0x1100, 0, 0, 0]
            ),
            0
        );
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Read,
                [rtfd, 0x1000, 8, 0, 0, 0]
            ),
            8
        );
        assert_eq!(mem.read_u64(0x1000), 1);

        // Blocking read wakes when clock advances past deadline.
        let btfd = call(
            abi,
            &mut proc,
            &mut mem,
            &mut thread,
            &mut plat,
            Operation::TimerfdCreate,
            [CLOCK_MONOTONIC, 0, 0, 0, 0, 0],
        );
        mem.write_itimerspec(0x1100, 0, 0, 0, 10_000_000);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::TimerfdSettime,
                [btfd, 0, 0x1100, 0, 0, 0]
            ),
            0
        );
        let mono_clone = plat.mono_ns.clone();
        let real_clone = plat.real_ns.clone();
        let notify_clone = plat.clock_notify.clone();
        {
            let mut read_fut = core::pin::pin!(dispatch(
                &mut proc,
                Call {
                    number: number(abi, Operation::Read),
                    arguments: [btfd, 0x1000, 8, 0, 0, 0],
                },
                &mut mem,
                &mut thread,
                &mut plat,
            ));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(read_fut.as_mut().poll(&mut cx), Poll::Pending));
            mono_clone.fetch_add(10_000_000, Ordering::AcqRel);
            real_clone.fetch_add(10_000_000, Ordering::AcqRel);
            notify_clone.notify_all();
            assert_eq!(
                read_fut.as_mut().poll(&mut cx),
                Poll::Ready(ControlFlow::Continue(SyscallOutcome::Return(8)))
            );
        }
        assert_eq!(mem.read_u64(0x1000), 1);
    }
}

#[test]
fn signalfd_masked_delivery_mask_update_multiple_signals_and_epoll() {
    for abi in ABIS {
        let pids = PidNamespace::new();
        let mut proc = new_process(abi, Some(pids), Credentials::root());
        let mut mem = Mem::new(0x2000, 4096);
        let mut plat = TestPlatform::new(0, 0);
        let mut thread = TestThread::new();

        // Block SIGUSR1 (10) and SIGUSR2 (12).
        let block_mask = SignalSet::EMPTY.with(Signal::SIGUSR1).with(Signal::SIGUSR2);
        mem.write_u64(0x2000, block_mask.bits());
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::RtSigprocmask,
                [0, 0x2000, 0, 8, 0, 0]
            ),
            0
        );

        // Create signalfd4 watching SIGUSR1 only (+ SIGKILL which must be stripped).
        let mask1 = SignalSet::EMPTY.with(Signal::SIGUSR1).with(Signal::SIGKILL);
        mem.write_u64(0x2010, mask1.bits());
        let sfd = call(
            abi,
            &mut proc,
            &mut mem,
            &mut thread,
            &mut plat,
            Operation::Signalfd4,
            [u64::MAX, 0x2010, 8, SFD_NONBLOCK | SFD_CLOEXEC, 0, 0],
        );
        assert!(sfd < 100);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Fcntl,
                [sfd, F_GETFD, 0, 0, 0, 0]
            ),
            1
        );

        // Invalid size and small read buffer return EINVAL; no signal returns EAGAIN.
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Signalfd4,
                [u64::MAX, 0x2010, 4, 0, 0, 0]
            ),
            err(EINVAL)
        );
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Read,
                [sfd, 0x2100, 64, 0, 0, 0]
            ),
            err(EINVAL)
        );
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Read,
                [sfd, 0x2100, 128, 0, 0, 0]
            ),
            err(EAGAIN)
        );

        // Register in epoll.
        let epfd = call(
            abi,
            &mut proc,
            &mut mem,
            &mut thread,
            &mut plat,
            Operation::EpollCreate1,
            [0; 6],
        );
        mem.write_epoll_event(abi, 0x2020, EPOLLIN, 0x5160);
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::EpollCtl,
                [epfd, EPOLL_CTL_ADD, sfd, 0x2020, 0, 0]
            ),
            0
        );
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::EpollPwait,
                [epfd, 0x2040, 4, 0, 0, 0]
            ),
            0
        );

        // Raise SIGUSR2 (not in sfd mask) -> epoll still 0.
        let pid = u64::from(proc.pid().get());
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Kill,
                [pid, u64::from(Signal::SIGUSR2.raw()), 0, 0, 0, 0]
            ),
            0
        );
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::EpollPwait,
                [epfd, 0x2040, 4, 0, 0, 0]
            ),
            0
        );

        // Raise SIGUSR1 -> epoll becomes ready!
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Kill,
                [pid, u64::from(Signal::SIGUSR1.raw()), 0, 0, 0, 0]
            ),
            0
        );
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::EpollPwait,
                [epfd, 0x2040, 4, 0, 0, 0]
            ),
            1
        );
        let (ev, data) = mem.read_epoll_event(abi, 0x2040);
        assert_eq!(ev & EPOLLIN, EPOLLIN);
        assert_eq!(data, 0x5160);

        // Update sfd mask to include both SIGUSR1 and SIGUSR2, then read both in one 256-byte read!
        mem.write_u64(0x2010, block_mask.bits());
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Signalfd4,
                [sfd, 0x2010, 8, 0, 0, 0]
            ),
            sfd
        );
        assert_eq!(
            call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Read,
                [sfd, 0x2100, 256, 0, 0, 0]
            ),
            256
        );
        // First record: SIGUSR1 (10), second record: SIGUSR2 (12).
        assert_eq!(mem.read_u32(0x2100), u32::from(Signal::SIGUSR1.raw()));
        assert_eq!(mem.read_u32(0x2100 + 12), proc.pid().get());
        assert_eq!(mem.read_u32(0x2180), u32::from(Signal::SIGUSR2.raw()));
        assert_eq!(mem.read_u32(0x2180 + 12), proc.pid().get());

        // Legacy x86-64 signalfd(2) also works.
        if abi == Abi::X86_64 {
            let legacy = call(
                abi,
                &mut proc,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Signalfd,
                [u64::MAX, 0x2010, 8, 0, 0, 0],
            );
            assert!(legacy < 100);
        }
    }
}

#[test]
fn pidfd_open_clone_pidfd_send_signal_permissions_isolation_and_epoll_exit() {
    for abi in ABIS {
        let pids = PidNamespace::new();
        let mut parent = new_process(abi, Some(pids.clone()), Credentials::root());
        let mut mem = Mem::new(0x3000, 4096);
        let mut plat = TestPlatform::new(0, 0);
        let mut thread = TestThread::new();

        // pidfd_open validation.
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::PidfdOpen,
                [0, 0, 0, 0, 0, 0]
            ),
            err(EINVAL)
        );
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::PidfdOpen,
                [1, 1, 0, 0, 0, 0]
            ),
            err(EINVAL)
        );
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::PidfdOpen,
                [999, 0, 0, 0, 0, 0]
            ),
            err(ESRCH)
        );

        // Legacy clone rejects CLONE_PIDFD | CLONE_PARENT_SETTID.
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Clone,
                [
                    CLONE_PIDFD | CLONE_PARENT_SETTID | SIGCHLD,
                    0,
                    0x3000,
                    0,
                    0,
                    0
                ]
            ),
            err(EINVAL)
        );

        // Legacy clone with CLONE_PIDFD writes pidfd to parent_tid slot.
        let child1_pid = call(
            abi,
            &mut parent,
            &mut mem,
            &mut thread,
            &mut plat,
            Operation::Clone,
            [CLONE_PIDFD | SIGCHLD, 0, 0x3000, 0, 0, 0],
        );
        assert!(child1_pid > 1 && child1_pid < 100);
        let child1_pidfd = mem.read_i32(0x3000) as u64;
        assert!(child1_pidfd < 100);
        // CLONE_PIDFD always sets O_CLOEXEC.
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Fcntl,
                [child1_pidfd, F_GETFD, 0, 0, 0, 0]
            ),
            1
        );

        // clone3 with CLONE_PIDFD | CLONE_PARENT_SETTID writes to separate fields.
        mem.write_bytes(0x3100, &[0u8; 88]);
        mem.write_u64(0x3100, CLONE_PIDFD | CLONE_PARENT_SETTID); // flags
        mem.write_u64(0x3108, 0x3010); // pidfd
        mem.write_u64(0x3118, 0x3018); // parent_tid
        mem.write_u64(0x3120, SIGCHLD); // exit_signal
        let child2_pid = call(
            abi,
            &mut parent,
            &mut mem,
            &mut thread,
            &mut plat,
            Operation::Clone3,
            [0x3100, 88, 0, 0, 0, 0],
        );
        assert!(child2_pid > 1 && child2_pid != child1_pid);
        let child2_pidfd = mem.read_i32(0x3010) as u64;
        assert_eq!(mem.read_i32(0x3018) as u64, child2_pid);
        assert_ne!(child2_pidfd, child1_pidfd);

        // Register child1_pidfd in epoll: not readable while alive.
        let epfd = call(
            abi,
            &mut parent,
            &mut mem,
            &mut thread,
            &mut plat,
            Operation::EpollCreate1,
            [0; 6],
        );
        mem.write_epoll_event(abi, 0x3200, EPOLLIN, 0x91df);
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::EpollCtl,
                [epfd, EPOLL_CTL_ADD, child1_pidfd, 0x3200, 0, 0]
            ),
            0
        );
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::EpollPwait,
                [epfd, 0x3240, 4, 0, 0, 0]
            ),
            0
        );

        // pidfd_send_signal delivers SIGUSR1 to child1.
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::PidfdSendSignal,
                [child1_pidfd, u64::from(Signal::SIGUSR1.raw()), 0, 0, 0, 0]
            ),
            0
        );
        let mut child1 = thread.spawned_children.remove(0);
        assert_eq!(
            call(
                abi,
                &mut child1,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::RtSigpending,
                [0x3380, 8, 0, 0, 0, 0]
            ),
            0
        );
        assert!(SignalSet::from_bits(mem.read_u64(0x3380)).contains(Signal::SIGUSR1));

        // Non-pidfd fd returns EBADF; non-zero flags returns EINVAL.
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::PidfdSendSignal,
                [epfd, 0, 0, 0, 0, 0]
            ),
            err(EBADF)
        );
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::PidfdSendSignal,
                [child1_pidfd, 0, 0, 1, 0, 0]
            ),
            err(EINVAL)
        );

        // Child1 exits -> epoll immediately reports POLLIN, pidfd_send_signal returns ESRCH,
        // and waitid(P_PIDFD, ...) reaps it!
        pids.mark_exited(
            NonZeroU32::new(child1_pid as u32).unwrap(),
            ChildTermination::Exited(42),
        );
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::EpollPwait,
                [epfd, 0x3240, 4, 0, 0, 0]
            ),
            1
        );
        let (ev, data) = mem.read_epoll_event(abi, 0x3240);
        assert_eq!(ev & EPOLLIN, EPOLLIN);
        assert_eq!(data, 0x91df);
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::PidfdSendSignal,
                [child1_pidfd, 0, 0, 0, 0, 0]
            ),
            err(ESRCH)
        );
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Waitid,
                [P_PIDFD, child1_pidfd, 0x3300, WEXITED, 0, 0]
            ),
            0
        );
        assert_eq!(mem.read_u32(0x3300 + 16), child1_pid as u32);

        // Credential check: unprivileged uid 1000 cannot signal uid 0 process via pidfd_send_signal.
        let mut unpriv = new_process(
            abi,
            Some(pids.clone()),
            Credentials::for_ids(1000, 1000, Vec::new()),
        );
        let root_pidfd = call(
            abi,
            &mut unpriv,
            &mut mem,
            &mut thread,
            &mut plat,
            Operation::PidfdOpen,
            [u64::from(parent.pid().get()), PIDFD_NONBLOCK, 0, 0, 0, 0],
        );
        assert!(root_pidfd < 100);
        assert_eq!(
            call(
                abi,
                &mut unpriv,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::PidfdSendSignal,
                [root_pidfd, u64::from(Signal::SIGUSR1.raw()), 0, 0, 0, 0]
            ),
            err(EPERM)
        );

        // Container isolation: a process in another PidNamespace cannot open PIDs from `pids`.
        let other_pids = PidNamespace::new();
        let mut other = new_process(abi, Some(other_pids), Credentials::root());
        assert_eq!(
            call(
                abi,
                &mut other,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::PidfdOpen,
                [child2_pid, 0, 0, 0, 0, 0]
            ),
            err(ESRCH)
        );

        // EFAULT on null pidfd pointer in clone with CLONE_PIDFD.
        assert_eq!(
            call(
                abi,
                &mut parent,
                &mut mem,
                &mut thread,
                &mut plat,
                Operation::Clone,
                [CLONE_PIDFD | SIGCHLD, 0, 0, 0, 0, 0]
            ),
            err(EFAULT)
        );
    }
}
