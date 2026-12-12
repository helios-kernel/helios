#![cfg(feature = "runtime")]

helios_hal::critical_section::set_local_interrupt_mask_impl!(
    helios_hal::critical_section::NoopInterruptMask
);

use core::future::Future;
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::Arc;

use helios_hal::vmm::PageFlags;
use helios_linux::abi::{Abi, Operation};
use helios_linux::syscall::{
    Call, Clock, Credentials, Denied, Drm, Filesystem, IpAddr, MEMBARRIER_CMD_FLAG_CPU,
    MEMBARRIER_CMD_GET_REGISTRATIONS, MEMBARRIER_CMD_GLOBAL, MEMBARRIER_CMD_GLOBAL_EXPEDITED,
    MEMBARRIER_CMD_PRIVATE_EXPEDITED, MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ,
    MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, MEMBARRIER_CMD_QUERY,
    MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
    MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ,
    MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE, MapError, MemoryFault, MemoryTotals,
    Network, NoBacking, Process, Region, SpawnError, SpawnedProcess, SpawnedThread, Stdio, Stream,
    SyscallOutcome, System, Thread, Tty, UserMemory, VirtualMemory, WriteError,
    dispatch as linux_dispatch,
};

const EPERM: u64 = 1u64.wrapping_neg();
const EINVAL: u64 = 22u64.wrapping_neg();
const NR_MEMBARRIER_X86_64: u64 = 324;
const NR_MEMBARRIER_AARCH64: u64 = 283;
const NR_CLONE_X86_64: u64 = 56;
const NR_FORK_X86_64: u64 = 57;

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("membarrier test future must complete synchronously"),
    }
}

#[derive(Default)]
struct CountingMemory {
    private_barriers: Arc<AtomicUsize>,
}

impl UserMemory for CountingMemory {
    async fn read(&self, _: u64, _: &mut [u8]) -> Result<(), MemoryFault> {
        Err(MemoryFault)
    }
    async fn check_writable(&self, _: u64, _: usize) -> Result<(), MemoryFault> {
        Err(MemoryFault)
    }
    async fn write(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryFault> {
        Err(MemoryFault)
    }
    async fn atomic_load_u32(&self, _: u64) -> Result<u32, MemoryFault> {
        Err(MemoryFault)
    }
    fn try_atomic_load_u32(&self, _: u64) -> Result<Option<u32>, MemoryFault> {
        Err(MemoryFault)
    }
    async fn atomic_store_u32(&mut self, _: u64, _: u32) -> Result<(), MemoryFault> {
        Err(MemoryFault)
    }
    async fn atomic_compare_exchange_u32(
        &mut self,
        _: u64,
        _: u32,
        _: u32,
    ) -> Result<Result<u32, u32>, MemoryFault> {
        Err(MemoryFault)
    }
}

impl VirtualMemory for CountingMemory {
    fn lowest_address(&self) -> u64 {
        0x1000
    }
    fn map_anywhere(&mut self, _: u64, _: u64, _: PageFlags) -> Result<u64, MapError> {
        Err(MapError::Address)
    }
    fn map_at(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
        Err(MapError::Address)
    }
    fn unmap(&mut self, _: u64, _: u64) {}
    fn protect(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
        Err(MapError::Address)
    }
    fn discard(&mut self, _: u64, _: u64) {}
    fn remap(&mut self, _: u64, _: u64, _: u64, _: u64) -> Result<(), MapError> {
        Err(MapError::Address)
    }
    fn region(&self, _: u64, _: u64) -> Option<Region> {
        None
    }
    fn free_range(&self, _: u64, _: u64) -> Option<u64> {
        None
    }
    fn serialize_active_slices(&self) {
        self.private_barriers.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct CountingHost {
    global_barriers: Arc<AtomicUsize>,
}

impl Stdio for CountingHost {
    async fn write(&mut self, _: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
        Ok(bytes.len())
    }
    async fn read_input(&mut self, _: usize) -> Result<bytes::Bytes, Denied> {
        Ok(bytes::Bytes::new())
    }
}
impl Clock for CountingHost {
    fn now_nanos(&self) -> u64 {
        0
    }
    async fn sleep_until(&self, _: u64) {}
}
impl System for CountingHost {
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
            total_bytes: 64 * 1024 * 1024,
            free_bytes: 32 * 1024 * 1024,
        }
    }
    fn process_count(&self) -> u32 {
        1
    }
    fn kernel_version(&self) -> &str {
        "helios-test"
    }
    fn serialize_container_slices(&self) {
        self.global_barriers.fetch_add(1, Ordering::SeqCst);
    }
}
impl Filesystem<NoBacking> for CountingHost {}
impl Tty for CountingHost {}
impl Network<helios_unix::NoNetwork> for CountingHost {
    fn to_ip(&self, address: core::convert::Infallible) -> IpAddr {
        match address {}
    }
    fn encode_ip(&self, _: IpAddr) -> core::convert::Infallible {
        unreachable!("NoNetwork has no addresses")
    }
}
impl Drm<NoBacking> for CountingHost {}
impl helios_linux::syscall::UnixBridge<NoBacking> for CountingHost {}

#[derive(Default)]
struct CapturingThread {
    spawned_threads: Vec<Process<NoBacking>>,
    spawned_processes: Vec<SpawnedProcess<NoBacking>>,
}

impl Thread<NoBacking> for CapturingThread {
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
        self.spawned_threads.push(child);
        Ok(())
    }
    async fn spawn_process(
        &mut self,
        process: SpawnedProcess<NoBacking>,
    ) -> Result<(), SpawnError> {
        self.spawned_processes.push(process);
        Ok(())
    }
}

#[derive(Default)]
struct Harness {
    memory: CountingMemory,
    thread: CapturingThread,
    host: CountingHost,
}

impl Harness {
    fn membarrier(
        &mut self,
        process: &mut Process<NoBacking>,
        nr: u64,
        cmd: i32,
        flags: u32,
    ) -> u64 {
        let call = Call {
            number: nr,
            arguments: [u64::from(cmd as u32), u64::from(flags), 0, 0, 0, 0],
        };
        match block_on(linux_dispatch(
            process,
            call,
            &mut self.memory,
            &mut self.thread,
            &mut self.host,
        )) {
            ControlFlow::Continue(SyscallOutcome::Return(value)) => value,
            other => panic!("unexpected membarrier outcome: {other:?}"),
        }
    }
}

#[test]
fn membarrier_abi_numbers_map_on_x86_64_and_aarch64() {
    assert_eq!(
        Abi::X86_64.operation(NR_MEMBARRIER_X86_64),
        Operation::Membarrier
    );
    assert_eq!(
        Abi::Aarch64.operation(NR_MEMBARRIER_AARCH64),
        Operation::Membarrier
    );
}

#[test]
fn membarrier_query_registration_and_error_semantics() {
    let expected_mask = (MEMBARRIER_CMD_GLOBAL
        | MEMBARRIER_CMD_GLOBAL_EXPEDITED
        | MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED
        | MEMBARRIER_CMD_PRIVATE_EXPEDITED
        | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED
        | MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE
        | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
        | MEMBARRIER_CMD_GET_REGISTRATIONS) as u64;

    for (abi, nr) in [
        (Abi::X86_64, NR_MEMBARRIER_X86_64),
        (Abi::Aarch64, NR_MEMBARRIER_AARCH64),
    ] {
        let mut process = Process::<NoBacking>::new(abi, NonZeroU32::new(1).unwrap(), 0x40_0000);
        let mut harness = Harness::default();

        // QUERY returns the supported command mask and rejects nonzero flags.
        assert_eq!(
            harness.membarrier(&mut process, nr, MEMBARRIER_CMD_QUERY, 0),
            expected_mask
        );
        assert_eq!(
            harness.membarrier(&mut process, nr, MEMBARRIER_CMD_QUERY, 1),
            EINVAL
        );

        // Unregistered private expedited commands fail with EPERM and emit no barriers.
        assert_eq!(
            harness.membarrier(&mut process, nr, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0),
            EPERM
        );
        assert_eq!(
            harness.membarrier(
                &mut process,
                nr,
                MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE,
                0
            ),
            EPERM
        );
        assert_eq!(harness.memory.private_barriers.load(Ordering::SeqCst), 0);
        assert_eq!(harness.host.global_barriers.load(Ordering::SeqCst), 0);

        // Initial GET_REGISTRATIONS is 0.
        assert_eq!(
            harness.membarrier(&mut process, nr, MEMBARRIER_CMD_GET_REGISTRATIONS, 0),
            0
        );

        // GLOBAL and GLOBAL_EXPEDITED succeed without registration and invoke
        // the container-scoped barrier only.
        assert_eq!(
            harness.membarrier(&mut process, nr, MEMBARRIER_CMD_GLOBAL, 0),
            0
        );
        assert_eq!(
            harness.membarrier(&mut process, nr, MEMBARRIER_CMD_GLOBAL_EXPEDITED, 0),
            0
        );
        assert_eq!(harness.host.global_barriers.load(Ordering::SeqCst), 2);
        assert_eq!(harness.memory.private_barriers.load(Ordering::SeqCst), 0);

        // Register PRIVATE_EXPEDITED: enables PRIVATE_EXPEDITED only, NOT SYNC_CORE.
        assert_eq!(
            harness.membarrier(
                &mut process,
                nr,
                MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
                0
            ),
            0
        );
        assert_eq!(harness.memory.private_barriers.load(Ordering::SeqCst), 1);
        // Second registration is an idempotent fast path (no extra barrier).
        assert_eq!(
            harness.membarrier(
                &mut process,
                nr,
                MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
                0
            ),
            0
        );
        assert_eq!(harness.memory.private_barriers.load(Ordering::SeqCst), 1);
        assert_eq!(
            harness.membarrier(&mut process, nr, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0),
            0
        );
        assert_eq!(harness.memory.private_barriers.load(Ordering::SeqCst), 2);
        assert_eq!(harness.host.global_barriers.load(Ordering::SeqCst), 2);
        assert_eq!(
            harness.membarrier(
                &mut process,
                nr,
                MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE,
                0
            ),
            EPERM
        );

        // Register PRIVATE_EXPEDITED_SYNC_CORE and verify execution.
        assert_eq!(
            harness.membarrier(
                &mut process,
                nr,
                MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
                0
            ),
            0
        );
        assert_eq!(
            harness.membarrier(
                &mut process,
                nr,
                MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE,
                0
            ),
            0
        );
        assert_eq!(harness.memory.private_barriers.load(Ordering::SeqCst), 4);
        assert_eq!(
            harness.membarrier(&mut process, nr, MEMBARRIER_CMD_GET_REGISTRATIONS, 0),
            (MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED
                | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE) as u64
        );

        // Invalid commands, combined masks, unsupported RSEQ, and nonzero flags return EINVAL.
        for (bad_cmd, bad_flags) in [
            (-1, 0),
            (1 << 20, 0),
            (MEMBARRIER_CMD_GLOBAL | MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0),
            (MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ, 0),
            (
                MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ,
                MEMBARRIER_CMD_FLAG_CPU,
            ),
            (MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ, 0),
            (MEMBARRIER_CMD_GLOBAL, 1),
            (MEMBARRIER_CMD_PRIVATE_EXPEDITED, MEMBARRIER_CMD_FLAG_CPU),
            (MEMBARRIER_CMD_GET_REGISTRATIONS, 1),
        ] {
            assert_eq!(
                harness.membarrier(&mut process, nr, bad_cmd, bad_flags),
                EINVAL,
                "expected EINVAL for cmd={bad_cmd} flags={bad_flags}"
            );
        }
    }
}

#[test]
fn membarrier_sync_core_registration_does_not_enable_plain_private_expedited() {
    let mut process =
        Process::<NoBacking>::new(Abi::X86_64, NonZeroU32::new(1).unwrap(), 0x40_0000);
    let mut harness = Harness::default();

    // Matches Linux v6.12 `membarrier_register_private_expedited(SYNC_CORE)`:
    // `PRIVATE_EXPEDITED_SYNC_CORE` succeeds, while `PRIVATE_EXPEDITED` still
    // requires `MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED` (`EPERM`).
    assert_eq!(
        harness.membarrier(
            &mut process,
            NR_MEMBARRIER_X86_64,
            MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
            0
        ),
        0
    );
    assert_eq!(
        harness.membarrier(
            &mut process,
            NR_MEMBARRIER_X86_64,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE,
            0
        ),
        0
    );
    assert_eq!(
        harness.membarrier(
            &mut process,
            NR_MEMBARRIER_X86_64,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED,
            0
        ),
        EPERM
    );
}

#[test]
fn membarrier_registrations_share_across_threads_inherit_on_fork_and_reset_on_exec() {
    const CLONE_VM: u64 = 0x0000_0100;
    const CLONE_FS: u64 = 0x0000_0200;
    const CLONE_FILES: u64 = 0x0000_0400;
    const CLONE_SIGHAND: u64 = 0x0000_0800;
    const CLONE_THREAD: u64 = 0x0001_0000;

    let mut parent = Process::<NoBacking>::new(Abi::X86_64, NonZeroU32::new(1).unwrap(), 0x40_0000);
    let mut harness = Harness::default();

    // Spawn a sibling thread (`CLONE_VM | CLONE_THREAD`).
    let clone_res = block_on(linux_dispatch(
        &mut parent,
        Call {
            number: NR_CLONE_X86_64,
            arguments: [
                CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD,
                0x80_0000,
                0,
                0,
                0,
                0,
            ],
        },
        &mut harness.memory,
        &mut harness.thread,
        &mut harness.host,
    ));
    assert!(matches!(
        clone_res,
        ControlFlow::Continue(SyscallOutcome::Return(tid)) if tid > 1
    ));
    let mut sibling = harness
        .thread
        .spawned_threads
        .pop()
        .expect("cloned sibling thread");

    // Registering in parent is immediately visible in the sibling thread.
    assert_eq!(
        harness.membarrier(
            &mut parent,
            NR_MEMBARRIER_X86_64,
            MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
            0
        ),
        0
    );
    assert_eq!(
        harness.membarrier(
            &mut sibling,
            NR_MEMBARRIER_X86_64,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED,
            0
        ),
        0
    );

    // Fork copies registration state into an independent child mm.
    let fork_res = block_on(linux_dispatch(
        &mut parent,
        Call {
            number: NR_FORK_X86_64,
            arguments: [0; 6],
        },
        &mut harness.memory,
        &mut harness.thread,
        &mut harness.host,
    ));
    assert!(matches!(
        fork_res,
        ControlFlow::Continue(SyscallOutcome::Return(pid)) if pid > 1
    ));
    let mut child = harness
        .thread
        .spawned_processes
        .pop()
        .expect("forked child process")
        .child;

    // Child inherits parent's PRIVATE_EXPEDITED registration.
    assert_eq!(
        harness.membarrier(
            &mut child,
            NR_MEMBARRIER_X86_64,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED,
            0
        ),
        0
    );
    // Child registering SYNC_CORE does NOT mutate parent's registration state.
    assert_eq!(
        harness.membarrier(
            &mut child,
            NR_MEMBARRIER_X86_64,
            MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
            0
        ),
        0
    );
    assert_eq!(
        harness.membarrier(
            &mut parent,
            NR_MEMBARRIER_X86_64,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE,
            0
        ),
        EPERM
    );

    // `execve` clears all membarrier registrations (`membarrier_exec_mmap`).
    child.commit_linux_exec(0x50_0000, Credentials::root());
    assert_eq!(
        harness.membarrier(
            &mut child,
            NR_MEMBARRIER_X86_64,
            MEMBARRIER_CMD_GET_REGISTRATIONS,
            0
        ),
        0
    );
    assert_eq!(
        harness.membarrier(
            &mut child,
            NR_MEMBARRIER_X86_64,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED,
            0
        ),
        EPERM
    );
}
