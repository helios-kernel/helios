#![cfg(feature = "runtime")]
//! Unit and integration tests for Linux `seccomp(2)`, `prctl(PR_GET_SECCOMP /
//! PR_SET_SECCOMP)`, classic BPF verification & evaluation, filter stack
//! precedence, `SECCOMP_FILTER_FLAG_TSYNC`, `SIGSYS` `siginfo_t` delivery, and
//! `fork`/`clone`/`execve` inheritance on both x86-64 and AArch64.

helios_hal::critical_section::set_local_interrupt_mask_impl!(
    helios_hal::critical_section::NoopInterruptMask
);

use core::future::Future;
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::task::{Context, Poll, Waker};
use std::sync::{Arc, Mutex};

use helios_hal::hv::RegisterId;
use helios_hal::native::{Aarch64FpSimd, ExtendedState, NativeError, Stop, UserContext};
use helios_hal::vmm::{PageFlags, VirtAddr};
use helios_linux::abi::{Abi, Operation};
use helios_linux::seccomp::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, BPF_A, BPF_ABS, BPF_ADD, BPF_ALU, BPF_AND, BPF_B,
    BPF_DIV, BPF_H, BPF_IMM, BPF_IND, BPF_JA, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_JSET, BPF_K,
    BPF_LD, BPF_LDX, BPF_LEN, BPF_LSH, BPF_MAXINSNS, BPF_MEM, BPF_MISC, BPF_MOD, BPF_MSH, BPF_MUL,
    BPF_NEG, BPF_OR, BPF_RET, BPF_RSH, BPF_ST, BPF_STX, BPF_SUB, BPF_TAX, BPF_TXA, BPF_W, BPF_X,
    BPF_XOR, FILTER_CHAIN_OVERHEAD, MAX_INSNS_PER_PATH, SECCOMP_FILTER_FLAG_LOG,
    SECCOMP_FILTER_FLAG_NEW_LISTENER, SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC,
    SECCOMP_FILTER_FLAG_TSYNC_ESRCH, SECCOMP_GET_ACTION_AVAIL, SECCOMP_MODE_DISABLED,
    SECCOMP_MODE_FILTER, SECCOMP_MODE_STRICT, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG, SECCOMP_RET_TRACE,
    SECCOMP_RET_TRAP, SECCOMP_RET_USER_NOTIF, SECCOMP_SET_MODE_FILTER, SECCOMP_SET_MODE_STRICT,
    SeccompData, SeccompFilter, SeccompMode, SockFilter, VerifiedProgram, VerifyError,
    verify_program,
};
use helios_linux::signal_frame::{SA_RESTORER, SA_SIGINFO, SYS_SECCOMP, SigInfo};
use helios_linux::syscall::{
    CAP_SYS_ADMIN, Call, Clock, Credentials, Denied, Drm, Exit, Filesystem, IpAddr, MapError,
    MemoryFault, MemoryTotals, Network, NoBacking, Process, Region, SignalDelivery, SpawnError,
    SpawnedProcess, SpawnedThread, Start, Stdio, Stream, SyscallOutcome, System, Thread, Tty,
    UserMemory, VirtualMemory, WriteError, dispatch, standard_streams,
};
use helios_unix::{ChildTermination, Signal, SignalTermination};

const EPERM: u64 = 1;
const ESRCH: u64 = 3;
const ENOMEM: u64 = 12;
const EACCES: u64 = 13;
const EFAULT: u64 = 14;
const EINVAL: u64 = 22;
const ENOSYS: u64 = 38;
const EOPNOTSUPP: u64 = 95;

const PR_GET_SECCOMP: u64 = 21;
const PR_SET_SECCOMP: u64 = 22;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;

const NR_SECCOMP_X86_64: u64 = 317;
const NR_SECCOMP_AARCH64: u64 = 277;

const MEM_BASE: u64 = 0x10_0000;
const MEM_SIZE: usize = 0x4_0000;

fn err(code: u64) -> u64 {
    code.wrapping_neg()
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("seccomp test future must complete synchronously"),
    }
}

fn syscall_nr(abi: Abi, op: Operation) -> u64 {
    for nr in 0..=460 {
        if abi.operation(nr) == op {
            return nr;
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
    fn new() -> Self {
        Self {
            base: MEM_BASE,
            bytes: Arc::new(Mutex::new(vec![0u8; MEM_SIZE])),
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

    /// Writes `insns` and a `struct sock_fprog` pointing to them at `addr`,
    /// returning the user pointer to `struct sock_fprog`.
    fn write_fprog(&self, addr: u64, insns: &[SockFilter]) -> u64 {
        let filter_addr = addr + 16;
        let mut fprog = [0u8; 16];
        fprog[0..2].copy_from_slice(&(insns.len() as u16).to_le_bytes());
        // Deliberately write non-zero padding bytes to verify LP64 padding is ignored.
        fprog[2..8].copy_from_slice(&[0xaa; 6]);
        fprog[8..16].copy_from_slice(&filter_addr.to_le_bytes());
        self.write_bytes(addr, &fprog);
        let mut raw = Vec::with_capacity(insns.len() * 8);
        for insn in insns {
            raw.extend_from_slice(&insn.to_le_bytes());
        }
        self.write_bytes(filter_addr, &raw);
        addr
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
        let raw: [u8; 4] = self.bytes.lock().unwrap()[r].try_into().unwrap();
        Ok(Some(u32::from_le_bytes(raw)))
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
        Err(MapError::Address)
    }
    fn map_at(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
        Err(MapError::Address)
    }
    fn unmap(&mut self, _: u64, _: u64) {}
    fn protect(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
        Ok(())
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
}

#[derive(Default)]
struct TestHost;

impl Stdio for TestHost {
    async fn write(&mut self, _: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
        Ok(bytes.len())
    }
    async fn read_input(&mut self, _: usize) -> Result<bytes::Bytes, Denied> {
        Ok(bytes::Bytes::new())
    }
}
impl Clock for TestHost {
    fn now_nanos(&self) -> u64 {
        0
    }
    async fn sleep_until(&self, _: u64) {}
}
impl System for TestHost {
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
            total_bytes: 64 << 20,
            free_bytes: 32 << 20,
        }
    }
    fn process_count(&self) -> u32 {
        1
    }
    fn kernel_version(&self) -> &str {
        "helios-test"
    }
}
impl Filesystem<NoBacking> for TestHost {}
impl Tty for TestHost {}
impl Network<helios_unix::NoNetwork> for TestHost {
    fn to_ip(&self, address: core::convert::Infallible) -> IpAddr {
        match address {}
    }
    fn encode_ip(&self, _: IpAddr) -> core::convert::Infallible {
        unreachable!()
    }
}
impl Drm<NoBacking> for TestHost {}
impl helios_linux::syscall::UnixBridge<NoBacking> for TestHost {}

struct TestThread {
    pc: u64,
    spawned_threads: Vec<Process<NoBacking>>,
    spawned_processes: Vec<SpawnedProcess<NoBacking>>,
}

impl TestThread {
    fn new(pc: u64) -> Self {
        Self {
            pc,
            spawned_threads: Vec::new(),
            spawned_processes: Vec::new(),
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
    fn program_counter(&self) -> u64 {
        self.pc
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

struct FakeContext {
    abi: Abi,
    x86_gprs: [u64; 16],
    x86_rip: u64,
    x86_rflags: u64,
    arm_x: [u64; 31],
    arm_sp: u64,
    arm_pc: u64,
    arm_pstate: u64,
    ext: ExtendedState,
}

impl FakeContext {
    fn new(abi: Abi, sp: u64, pc: u64) -> Self {
        let mut x86_gprs = [0u64; 16];
        x86_gprs[4] = sp;
        let ext = match abi {
            Abi::X86_64 => ExtendedState::X86Xsave(vec![0u8; 576]),
            Abi::Aarch64 => ExtendedState::Aarch64FpSimd(Box::new(Aarch64FpSimd {
                vregs: [0u128; 32],
                fpsr: 0,
                fpcr: 0,
            })),
        };
        Self {
            abi,
            x86_gprs,
            x86_rip: pc,
            x86_rflags: 0x202,
            arm_x: [0u64; 31],
            arm_sp: sp,
            arm_pc: pc,
            arm_pstate: 0,
            ext,
        }
    }
}

// SAFETY: `FakeContext` is an in-memory test context with `Space =
// Infallible`; `resume` can never be called with a `Space`, so it never enters
// hardware user mode or installs processor-local state.
unsafe impl UserContext for FakeContext {
    type Space = core::convert::Infallible;
    fn register(&self, id: RegisterId) -> Result<u64, NativeError> {
        match (self.abi, id) {
            (Abi::X86_64, RegisterId::X86Gpr(n)) if (n as usize) < 16 => {
                Ok(self.x86_gprs[n as usize])
            }
            (Abi::X86_64, RegisterId::X86Rip) => Ok(self.x86_rip),
            (Abi::X86_64, RegisterId::X86Rflags) => Ok(self.x86_rflags),
            (Abi::Aarch64, RegisterId::Aarch64X(n)) if (n as usize) < 31 => {
                Ok(self.arm_x[n as usize])
            }
            (Abi::Aarch64, RegisterId::Aarch64Sp) => Ok(self.arm_sp),
            (Abi::Aarch64, RegisterId::Aarch64Pc) => Ok(self.arm_pc),
            (Abi::Aarch64, RegisterId::Aarch64Pstate) => Ok(self.arm_pstate),
            _ => Err(NativeError::Register),
        }
    }
    fn set_register(&mut self, id: RegisterId, val: u64) -> Result<(), NativeError> {
        match (self.abi, id) {
            (Abi::X86_64, RegisterId::X86Gpr(n)) if (n as usize) < 16 => {
                self.x86_gprs[n as usize] = val;
                Ok(())
            }
            (Abi::X86_64, RegisterId::X86Rip) => {
                self.x86_rip = val;
                Ok(())
            }
            (Abi::X86_64, RegisterId::X86Rflags) => {
                self.x86_rflags = val;
                Ok(())
            }
            (Abi::Aarch64, RegisterId::Aarch64X(n)) if (n as usize) < 31 => {
                self.arm_x[n as usize] = val;
                Ok(())
            }
            (Abi::Aarch64, RegisterId::Aarch64Sp) => {
                self.arm_sp = val;
                Ok(())
            }
            (Abi::Aarch64, RegisterId::Aarch64Pc) => {
                self.arm_pc = val;
                Ok(())
            }
            (Abi::Aarch64, RegisterId::Aarch64Pstate) => {
                self.arm_pstate = val;
                Ok(())
            }
            _ => Err(NativeError::Register),
        }
    }
    fn thread_pointer(&self) -> VirtAddr {
        VirtAddr::new(0)
    }
    fn set_thread_pointer(&mut self, _: VirtAddr) -> Result<(), NativeError> {
        Ok(())
    }
    fn extended_state(&self) -> ExtendedState {
        self.ext.clone()
    }
    fn set_extended_state(&mut self, state: &ExtendedState) -> Result<(), NativeError> {
        self.ext = state.clone();
        Ok(())
    }
    fn try_clone(&self) -> Result<Self, NativeError> {
        Ok(Self {
            abi: self.abi,
            x86_gprs: self.x86_gprs,
            x86_rip: self.x86_rip,
            x86_rflags: self.x86_rflags,
            arm_x: self.arm_x,
            arm_sp: self.arm_sp,
            arm_pc: self.arm_pc,
            arm_pstate: self.arm_pstate,
            ext: self.ext.clone(),
        })
    }
    fn resume(&mut self, space: &Self::Space) -> Stop {
        match *space {}
    }
}

struct Harness {
    mem: Mem,
    thread: TestThread,
    host: TestHost,
}

impl Harness {
    fn new(pc: u64) -> Self {
        Self {
            mem: Mem::new(),
            thread: TestThread::new(pc),
            host: TestHost,
        }
    }

    fn call(
        &mut self,
        process: &mut Process<NoBacking>,
        nr: u64,
        arguments: [u64; 6],
    ) -> ControlFlow<Exit, SyscallOutcome> {
        block_on(dispatch(
            process,
            Call {
                number: nr,
                arguments,
            },
            &mut self.mem,
            &mut self.thread,
            &mut self.host,
        ))
    }

    fn call_ret(&mut self, process: &mut Process<NoBacking>, nr: u64, arguments: [u64; 6]) -> u64 {
        match self.call(process, nr, arguments) {
            ControlFlow::Continue(SyscallOutcome::Return(v)) => v,
            other => panic!("expected SyscallOutcome::Return, got {other:?}"),
        }
    }

    fn set_no_new_privs(&mut self, process: &mut Process<NoBacking>, abi: Abi) {
        let prctl_nr = syscall_nr(abi, Operation::Prctl);
        assert_eq!(
            self.call_ret(process, prctl_nr, [PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0]),
            0
        );
    }

    fn install_filter(
        &mut self,
        process: &mut Process<NoBacking>,
        abi: Abi,
        flags: u32,
        insns: &[SockFilter],
    ) -> u64 {
        let fprog_addr = self.mem.write_fprog(MEM_BASE + 0x1000, insns);
        let nr = syscall_nr(abi, Operation::Seccomp);
        self.call_ret(
            process,
            nr,
            [
                u64::from(SECCOMP_SET_MODE_FILTER),
                u64::from(flags),
                fprog_addr,
                0,
                0,
                0,
            ],
        )
    }
}

fn unprivileged_process(abi: Abi) -> Process<NoBacking> {
    let start = Start {
        credentials: Credentials::for_ids(1000, 1000, Vec::new()),
        ..Start::default()
    };
    Process::<NoBacking>::with_descriptors(
        abi,
        NonZeroU32::new(1).unwrap(),
        0x40_0000,
        standard_streams::<NoBacking>(),
        start,
    )
}

fn allow_all() -> [SockFilter; 1] {
    [SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)]
}

/// Filter that returns `action` when `seccomp_data.nr == target_nr`, else `SECCOMP_RET_ALLOW`.
fn filter_syscall(target_nr: u32, action: u32) -> [SockFilter; 4] {
    [
        SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, 0), // nr
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, target_nr, 0, 1),
        SockFilter::stmt(BPF_RET | BPF_K, action),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ]
}

// ---------------------------------------------------------------------------
// 1. ABI syscall numbers and AUDIT_ARCH_* constants
// ---------------------------------------------------------------------------

#[test]
fn seccomp_abi_numbers_and_audit_arch() {
    assert_eq!(Abi::X86_64.operation(NR_SECCOMP_X86_64), Operation::Seccomp);
    assert_eq!(
        Abi::Aarch64.operation(NR_SECCOMP_AARCH64),
        Operation::Seccomp
    );
    assert_eq!(Abi::X86_64.audit_arch(), AUDIT_ARCH_X86_64);
    assert_eq!(Abi::Aarch64.audit_arch(), AUDIT_ARCH_AARCH64);
    assert_eq!(AUDIT_ARCH_X86_64, 0xc000_003e);
    assert_eq!(AUDIT_ARCH_AARCH64, 0xc000_00b7);
}

// ---------------------------------------------------------------------------
// 2. Classic BPF verifier rejection & boundary tests
// ---------------------------------------------------------------------------

#[test]
fn verifier_rejects_empty_and_oversized_programs() {
    assert_eq!(verify_program(&[]), Err(VerifyError::EmptyProgram));

    // Exactly BPF_MAXINSNS (4096) is accepted.
    let mut exact = vec![SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 0); BPF_MAXINSNS - 1];
    exact.push(SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    assert_eq!(verify_program(&exact), Ok(()));

    // BPF_MAXINSNS + 1 (4097) is rejected.
    let mut too_long = vec![SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 0); BPF_MAXINSNS];
    too_long.push(SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    assert_eq!(
        verify_program(&too_long),
        Err(VerifyError::TooLong {
            len: BPF_MAXINSNS + 1
        })
    );
}

#[test]
fn verifier_rejects_backward_and_oob_jumps() {
    // BPF_JA with wrapping negative u32 (-1, -2) must be rejected as OOB.
    let back_ja = [
        SockFilter::stmt(BPF_JMP | BPF_JA, u32::MAX),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(
        verify_program(&back_ja),
        Err(VerifyError::JumpOutOfBounds { pc: 0 })
    );

    // BPF_JA jumping exactly to len (1 past the end) is OOB.
    let oob_ja = [
        SockFilter::stmt(BPF_JMP | BPF_JA, 1),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(
        verify_program(&oob_ja),
        Err(VerifyError::JumpOutOfBounds { pc: 0 })
    );

    // Conditional jump with jt OOB.
    let oob_jt = [
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(
        verify_program(&oob_jt),
        Err(VerifyError::JumpOutOfBounds { pc: 0 })
    );

    // Conditional jump with jf OOB.
    let oob_jf = [
        SockFilter::jump(BPF_JMP | BPF_JGT | BPF_X, 0, 0, 2),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(
        verify_program(&oob_jf),
        Err(VerifyError::JumpOutOfBounds { pc: 0 })
    );

    // BPF_JMP | BPF_JA | BPF_X is invalid.
    let bad_ja_x = [
        SockFilter::stmt(BPF_JMP | BPF_JA | BPF_X, 0),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(
        verify_program(&bad_ja_x),
        Err(VerifyError::InvalidOpcode {
            pc: 0,
            code: BPF_JMP | BPF_JA | BPF_X
        })
    );
}

#[test]
fn verifier_rejects_bad_abs_offsets_and_disallowed_opcodes() {
    // Unaligned and out-of-range offsets for BPF_LD|BPF_W|BPF_ABS.
    for bad_offset in [1u32, 2, 3, 61, 63, 64, 68, u32::MAX] {
        let prog = [
            SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, bad_offset),
            SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ];
        assert_eq!(
            verify_program(&prog),
            Err(VerifyError::InvalidAbsOffset {
                pc: 0,
                offset: bad_offset
            })
        );
    }

    // All valid 4-byte-aligned offsets in 0..64 are accepted.
    for good_offset in (0u32..64).step_by(4) {
        let prog = [
            SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, good_offset),
            SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ];
        assert_eq!(verify_program(&prog), Ok(()));
    }

    // Disallowed load sizes/modes and BPF_RET|BPF_X / BPF_NEG|BPF_X.
    for bad_op in [
        BPF_LD | BPF_H | BPF_ABS,
        BPF_LD | BPF_B | BPF_ABS,
        BPF_LD | BPF_W | BPF_IND,
        BPF_LDX | BPF_B | BPF_MSH,
        BPF_RET | BPF_X,
        BPF_ALU | BPF_NEG | BPF_X,
        0xffff,
    ] {
        let prog = [
            SockFilter::stmt(bad_op, 0),
            SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ];
        assert_eq!(
            verify_program(&prog),
            Err(VerifyError::InvalidOpcode {
                pc: 0,
                code: bad_op
            })
        );
    }
}

#[test]
fn verifier_rejects_missing_ret_scratch_oob_and_static_div_zero() {
    // Last instruction is not BPF_RET.
    let no_ret = [SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 42)];
    assert_eq!(
        verify_program(&no_ret),
        Err(VerifyError::MissingFinalReturn)
    );

    // Scratch memory M[0..15] valid, M[16] rejected.
    for op in [BPF_LD | BPF_MEM, BPF_LDX | BPF_MEM, BPF_ST, BPF_STX] {
        let ok_prog = [
            SockFilter::stmt(op, 15),
            SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ];
        assert_eq!(verify_program(&ok_prog), Ok(()));

        let bad_prog = [
            SockFilter::stmt(op, 16),
            SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ];
        assert_eq!(
            verify_program(&bad_prog),
            Err(VerifyError::InvalidScratchIndex { pc: 0, index: 16 })
        );
    }

    // Static division / modulo by zero rejected.
    for op in [BPF_ALU | BPF_DIV | BPF_K, BPF_ALU | BPF_MOD | BPF_K] {
        let prog = [
            SockFilter::stmt(op, 0),
            SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ];
        assert_eq!(
            verify_program(&prog),
            Err(VerifyError::DivisionByZero { pc: 0 })
        );
    }
}

#[test]
fn verifier_and_evaluator_handle_dynamic_div_mod_zero_and_all_alu_ops() {
    // Dynamic DIV|X with X == 0 returns SECCOMP_RET_KILL_THREAD (0).
    let div_x_zero = VerifiedProgram::verify(&[
        SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 100),
        SockFilter::stmt(BPF_LDX | BPF_W | BPF_IMM, 0),
        SockFilter::stmt(BPF_ALU | BPF_DIV | BPF_X, 0),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ])
    .unwrap();
    let data = SeccompData::new(Abi::X86_64, 39, [0; 6], 0x401000);
    assert_eq!(div_x_zero.evaluate(&data), SECCOMP_RET_KILL_THREAD);

    // Dynamic MOD|X with X == 0 also returns SECCOMP_RET_KILL_THREAD (0).
    let mod_x_zero = VerifiedProgram::verify(&[
        SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 100),
        SockFilter::stmt(BPF_LDX | BPF_W | BPF_IMM, 0),
        SockFilter::stmt(BPF_ALU | BPF_MOD | BPF_X, 0),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ])
    .unwrap();
    assert_eq!(mod_x_zero.evaluate(&data), SECCOMP_RET_KILL_THREAD);

    // Exercise LD|LEN, LDX|LEN, ALU ops, scratch memory, MISC TAX/TXA, JMP, RET|A.
    let complex = VerifiedProgram::verify(&[
        SockFilter::stmt(BPF_LD | BPF_W | BPF_LEN, 0), // A = 64
        SockFilter::stmt(BPF_ST, 0),                   // M[0] = 64
        SockFilter::stmt(BPF_LDX | BPF_W | BPF_LEN, 0), // X = 64
        SockFilter::stmt(BPF_STX, 1),                  // M[1] = 64
        SockFilter::stmt(BPF_LD | BPF_MEM, 0),         // A = 64
        SockFilter::stmt(BPF_ALU | BPF_ADD | BPF_X, 0), // A = 128
        SockFilter::stmt(BPF_ALU | BPF_SUB | BPF_K, 28), // A = 100
        SockFilter::stmt(BPF_ALU | BPF_MUL | BPF_K, 3), // A = 300
        SockFilter::stmt(BPF_ALU | BPF_DIV | BPF_K, 10), // A = 30
        SockFilter::stmt(BPF_ALU | BPF_MOD | BPF_K, 7), // A = 2
        SockFilter::stmt(BPF_ALU | BPF_LSH | BPF_K, 4), // A = 32
        SockFilter::stmt(BPF_ALU | BPF_RSH | BPF_K, 1), // A = 16
        SockFilter::stmt(BPF_ALU | BPF_OR | BPF_K, 0x05), // A = 21
        SockFilter::stmt(BPF_ALU | BPF_XOR | BPF_K, 0x01), // A = 20
        SockFilter::stmt(BPF_ALU | BPF_AND | BPF_K, 0xff), // A = 20
        SockFilter::stmt(BPF_MISC | BPF_TAX, 0),       // X = 20
        SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 5), // A = 5
        SockFilter::stmt(BPF_ALU | BPF_ADD | BPF_X, 0), // A = 25
        SockFilter::stmt(BPF_ALU | BPF_NEG, 0),        // A = -25
        SockFilter::stmt(BPF_ALU | BPF_NEG, 0),        // A = 25
        SockFilter::stmt(BPF_MISC | BPF_TXA, 0),       // A = 20
        SockFilter::jump(BPF_JMP | BPF_JGE | BPF_K, 20, 0, 2),
        SockFilter::jump(BPF_JMP | BPF_JSET | BPF_K, 4, 0, 1),
        SockFilter::stmt(BPF_ALU | BPF_OR | BPF_K, SECCOMP_RET_ERRNO),
        SockFilter::stmt(BPF_RET | BPF_A, 0),
    ])
    .unwrap();
    assert_eq!(complex.evaluate(&data), SECCOMP_RET_ERRNO | 20);
}

#[test]
fn filter_chain_instruction_budget_cap_enforced_with_enomem() {
    // Unit-level SeccompFilter::try_chain cap test (exact boundary: 32768).
    let prog_4096 = {
        let mut insns = vec![SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 0); BPF_MAXINSNS - 1];
        insns.push(SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        VerifiedProgram::verify(&insns).unwrap()
    };
    // 7 filters of 4096 = 7*4096 + 6*4 = 28696 <= 32768.
    let mut head: Option<Arc<SeccompFilter>> = None;
    for _ in 0..7 {
        head = Some(SeccompFilter::try_chain(prog_4096.clone(), head, false).unwrap());
    }
    assert_eq!(
        head.as_ref().unwrap().total_insns(),
        7 * BPF_MAXINSNS + 6 * FILTER_CHAIN_OVERHEAD
    );
    // Adding an 8th filter of 4096 would be 32768 + 28 > 32768 -> None.
    assert!(SeccompFilter::try_chain(prog_4096.clone(), head.clone(), false).is_none());

    // Exact remaining budget: 32768 - (28696 + 4) = 4068 instructions succeeds.
    let exact_rem =
        MAX_INSNS_PER_PATH - (head.as_ref().unwrap().total_insns() + FILTER_CHAIN_OVERHEAD);
    let mut exact_insns = vec![SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 0); exact_rem - 1];
    exact_insns.push(SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    let exact_prog = VerifiedProgram::verify(&exact_insns).unwrap();
    let full = SeccompFilter::try_chain(exact_prog, head, false).unwrap();
    assert_eq!(full.total_insns(), MAX_INSNS_PER_PATH);

    // Even a 1-instruction filter on top of a full chain returns ENOMEM via seccomp(2).
    let mut process =
        Process::<NoBacking>::new(Abi::X86_64, NonZeroU32::new(1).unwrap(), 0x40_0000);
    let mut harness = Harness::new(0x401000);
    harness.set_no_new_privs(&mut process, Abi::X86_64);
    let mut big = vec![SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 0); BPF_MAXINSNS - 1];
    big.push(SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    for _ in 0..7 {
        assert_eq!(
            harness.install_filter(&mut process, Abi::X86_64, 0, &big),
            0
        );
    }
    assert_eq!(
        harness.install_filter(&mut process, Abi::X86_64, 0, &big),
        err(ENOMEM)
    );
}

// ---------------------------------------------------------------------------
// 3. seccomp_data layout on both x86-64 and AArch64
// ---------------------------------------------------------------------------

#[test]
fn seccomp_data_inspects_nr_arch_ip_and_all_six_args_on_both_abis() {
    for (abi, expected_arch) in [
        (Abi::X86_64, AUDIT_ARCH_X86_64),
        (Abi::Aarch64, AUDIT_ARCH_AARCH64),
    ] {
        let pc = 0x0000_5555_1234_5678;
        let args = [
            0x1111_2222_3333_4444,
            0x2222_3333_4444_5555,
            0x3333_4444_5555_6666,
            0x4444_5555_6666_7777,
            0x5555_6666_7777_8888,
            0x6666_7777_8888_9999,
        ];
        let mut process = Process::<NoBacking>::new(abi, NonZeroU32::new(1).unwrap(), 0x40_0000);
        let mut harness = Harness::new(pc);
        harness.set_no_new_privs(&mut process, abi);

        // Verify arch, IP lo/hi, and arg5 hi in BPF -> return EPERM on match on unknown syscall 999.
        let prog = [
            // Check nr == 999
            SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, 0),
            SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, 999, 0, 8),
            // Check arch == expected_arch
            SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, 4),
            SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 0, 6),
            // Check ip lo == 0x1234_5678, ip hi == 0x0000_5555
            SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, 8),
            SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, 0x1234_5678, 0, 4),
            SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, 12),
            SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, 0x0000_5555, 0, 2),
            // Check args[5] hi (offset 16 + 5*8 + 4 = 60) == 0x6666_7777
            SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, 60),
            SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, 0x6666_7777, 1, 0),
            SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM as u32),
        ];
        assert_eq!(harness.install_filter(&mut process, abi, 0, &prog), 0);

        // Matching unknown syscall 999 is intercepted BEFORE ENOSYS and returns -EPERM.
        assert_eq!(harness.call_ret(&mut process, 999, args), err(EPERM));

        // Mismatched arg5 falls through to ALLOW -> unknown syscall returns -ENOSYS.
        let mut other_args = args;
        other_args[5] = 0;
        assert_eq!(harness.call_ret(&mut process, 999, other_args), err(ENOSYS));
    }
}

// ---------------------------------------------------------------------------
// 4. SECCOMP_GET_ACTION_AVAIL & flags validation
// ---------------------------------------------------------------------------

#[test]
fn seccomp_get_action_avail_and_flag_validation() {
    for abi in [Abi::X86_64, Abi::Aarch64] {
        let mut process = Process::<NoBacking>::new(abi, NonZeroU32::new(1).unwrap(), 0x40_0000);
        let mut harness = Harness::new(0x401000);
        let nr = syscall_nr(abi, Operation::Seccomp);
        let action_ptr = MEM_BASE + 0x200;

        for supported in [
            SECCOMP_RET_KILL_PROCESS,
            SECCOMP_RET_KILL_THREAD,
            SECCOMP_RET_TRAP,
            SECCOMP_RET_ERRNO,
            SECCOMP_RET_TRACE,
            SECCOMP_RET_LOG,
            SECCOMP_RET_ALLOW,
        ] {
            harness
                .mem
                .write_bytes(action_ptr, &supported.to_le_bytes());
            assert_eq!(
                harness.call_ret(
                    &mut process,
                    nr,
                    [u64::from(SECCOMP_GET_ACTION_AVAIL), 0, action_ptr, 0, 0, 0]
                ),
                0
            );
        }

        for unsupported in [
            SECCOMP_RET_USER_NOTIF,
            SECCOMP_RET_ERRNO | 1,
            0x0001_0000,
            0xffff_ffff,
        ] {
            harness
                .mem
                .write_bytes(action_ptr, &unsupported.to_le_bytes());
            assert_eq!(
                harness.call_ret(
                    &mut process,
                    nr,
                    [u64::from(SECCOMP_GET_ACTION_AVAIL), 0, action_ptr, 0, 0, 0]
                ),
                err(EOPNOTSUPP)
            );
        }

        // Non-zero flags -> EINVAL, null pointer -> EFAULT, unknown op -> EINVAL.
        assert_eq!(
            harness.call_ret(
                &mut process,
                nr,
                [u64::from(SECCOMP_GET_ACTION_AVAIL), 1, action_ptr, 0, 0, 0]
            ),
            err(EINVAL)
        );
        assert_eq!(
            harness.call_ret(
                &mut process,
                nr,
                [u64::from(SECCOMP_GET_ACTION_AVAIL), 0, 0, 0, 0, 0]
            ),
            err(EFAULT)
        );
        assert_eq!(
            harness.call_ret(&mut process, nr, [99, 0, 0, 0, 0, 0]),
            err(EINVAL)
        );

        // Unsupported filter flag (SECCOMP_FILTER_FLAG_NEW_LISTENER) -> EINVAL.
        assert_eq!(
            harness.install_filter(
                &mut process,
                abi,
                SECCOMP_FILTER_FLAG_NEW_LISTENER,
                &allow_all()
            ),
            err(EINVAL)
        );

        // LOG and SPEC_ALLOW flags accepted.
        harness.set_no_new_privs(&mut process, abi);
        assert_eq!(
            harness.install_filter(
                &mut process,
                abi,
                SECCOMP_FILTER_FLAG_LOG | SECCOMP_FILTER_FLAG_SPEC_ALLOW,
                &allow_all()
            ),
            0
        );
    }
}

// ---------------------------------------------------------------------------
// 5. PR_SET_NO_NEW_PRIVS and CAP_SYS_ADMIN permission enforcement
// ---------------------------------------------------------------------------

#[test]
fn seccomp_filter_enforces_no_new_privs_or_cap_sys_admin() {
    let mut harness = Harness::new(0x401000);

    // Unprivileged process without no_new_privs -> EACCES.
    let mut unpriv = unprivileged_process(Abi::X86_64);
    assert_eq!(
        harness.install_filter(&mut unpriv, Abi::X86_64, 0, &allow_all()),
        err(EACCES)
    );
    assert_eq!(unpriv.seccomp_mode(), SeccompMode::Disabled);

    // After PR_SET_NO_NEW_PRIVS -> succeeds via both seccomp(2) and prctl(PR_SET_SECCOMP).
    harness.set_no_new_privs(&mut unpriv, Abi::X86_64);
    let prctl_nr = syscall_nr(Abi::X86_64, Operation::Prctl);
    let fprog_addr = harness.mem.write_fprog(MEM_BASE + 0x1000, &allow_all());
    assert_eq!(
        harness.call_ret(
            &mut unpriv,
            prctl_nr,
            [
                PR_SET_SECCOMP,
                u64::from(SECCOMP_MODE_FILTER),
                fprog_addr,
                0,
                0,
                0
            ]
        ),
        0
    );
    assert_eq!(
        harness.install_filter(&mut unpriv, Abi::X86_64, 0, &allow_all()),
        0
    );
    assert_eq!(unpriv.seccomp_mode(), SeccompMode::Filter);

    assert_eq!(
        harness.call_ret(&mut unpriv, prctl_nr, [PR_GET_SECCOMP, 0, 0, 0, 0, 0]),
        u64::from(SECCOMP_MODE_FILTER)
    );

    // Disabling seccomp or transitioning Filter -> Strict is forbidden (EINVAL).
    assert_eq!(
        harness.call_ret(
            &mut unpriv,
            prctl_nr,
            [PR_SET_SECCOMP, u64::from(SECCOMP_MODE_DISABLED), 0, 0, 0, 0]
        ),
        err(EINVAL)
    );
    assert_eq!(
        harness.call_ret(
            &mut unpriv,
            prctl_nr,
            [PR_SET_SECCOMP, u64::from(SECCOMP_MODE_STRICT), 0, 0, 0, 0]
        ),
        err(EINVAL)
    );
    assert_eq!(
        harness.call_ret(
            &mut unpriv,
            NR_SECCOMP_X86_64,
            [u64::from(SECCOMP_SET_MODE_STRICT), 0, 0, 0, 0, 0]
        ),
        err(EINVAL)
    );

    // Root with CAP_SYS_ADMIN succeeds without PR_SET_NO_NEW_PRIVS.
    let mut root = Process::<NoBacking>::new(Abi::X86_64, NonZeroU32::new(2).unwrap(), 0x40_0000);
    assert_eq!(
        harness.install_filter(&mut root, Abi::X86_64, 0, &allow_all()),
        0
    );

    // Root with CAP_SYS_ADMIN cleared and no_new_privs == false -> EACCES.
    let mut capped_creds = Credentials::root();
    capped_creds.capabilities.effective &= !(1u64 << CAP_SYS_ADMIN);
    let mut capped_root = Process::<NoBacking>::with_descriptors(
        Abi::X86_64,
        NonZeroU32::new(3).unwrap(),
        0x40_0000,
        standard_streams::<NoBacking>(),
        Start {
            credentials: capped_creds,
            ..Start::default()
        },
    );
    assert_eq!(
        harness.install_filter(&mut capped_root, Abi::X86_64, 0, &allow_all()),
        err(EACCES)
    );
}

// ---------------------------------------------------------------------------
// 6. SECCOMP_SET_MODE_STRICT on both x86-64 and AArch64
// ---------------------------------------------------------------------------

#[test]
fn seccomp_strict_mode_allows_only_four_syscalls_and_kills_on_others() {
    for abi in [Abi::X86_64, Abi::Aarch64] {
        // Strict mode works for unprivileged processes without no_new_privs.
        let mut process = unprivileged_process(abi);
        let mut harness = Harness::new(0x401000);
        let seccomp_nr = syscall_nr(abi, Operation::Seccomp);
        let prctl_nr = syscall_nr(abi, Operation::Prctl);

        // Non-zero flags/uargs rejected on seccomp(SECCOMP_SET_MODE_STRICT).
        assert_eq!(
            harness.call_ret(
                &mut process,
                seccomp_nr,
                [u64::from(SECCOMP_SET_MODE_STRICT), 1, 0, 0, 0, 0]
            ),
            err(EINVAL)
        );
        assert_eq!(
            harness.call_ret(
                &mut process,
                seccomp_nr,
                [u64::from(SECCOMP_SET_MODE_STRICT), 0, 1, 0, 0, 0]
            ),
            err(EINVAL)
        );
        assert_eq!(
            harness.call_ret(&mut process, prctl_nr, [PR_GET_SECCOMP, 0, 0, 0, 0, 0]),
            u64::from(SECCOMP_MODE_DISABLED)
        );

        // Enter strict mode.
        assert_eq!(
            harness.call_ret(
                &mut process,
                seccomp_nr,
                [u64::from(SECCOMP_SET_MODE_STRICT), 0, 0, 0, 0, 0]
            ),
            0
        );
        assert_eq!(process.seccomp_mode(), SeccompMode::Strict);

        // Allowed: write(1, buf, 0) -> 0, read(0, buf, 0) -> 0, rt_sigreturn -> SigReturn.
        let write_nr = syscall_nr(abi, Operation::Write);
        let read_nr = syscall_nr(abi, Operation::Read);
        let sigret_nr = syscall_nr(abi, Operation::RtSigreturn);
        let exit_nr = syscall_nr(abi, Operation::Exit);
        let getpid_nr = syscall_nr(abi, Operation::Getpid);

        assert_eq!(
            harness.call_ret(&mut process, write_nr, [1, MEM_BASE, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            harness.call_ret(&mut process, read_nr, [0, MEM_BASE, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            harness.call(&mut process, sigret_nr, [0; 6]),
            ControlFlow::Continue(SyscallOutcome::SigReturn)
        );

        // Disallowed syscall (`getpid`) kills thread with SIGKILL.
        let observer = process.observer();
        assert_eq!(
            harness.call(&mut process, getpid_nr, [0; 6]),
            ControlFlow::Break(Exit::KillThread(Signal::SIGKILL))
        );
        assert_eq!(
            observer.termination(),
            ChildTermination::Signaled(SignalTermination {
                signal: Signal::SIGKILL.raw(),
                core_dumped: false,
            })
        );

        // Verify `_exit` is allowed in strict mode (entered via prctl(PR_SET_SECCOMP, STRICT)).
        let mut p2 = unprivileged_process(abi);
        assert_eq!(
            harness.call_ret(
                &mut p2,
                prctl_nr,
                [PR_SET_SECCOMP, u64::from(SECCOMP_MODE_STRICT), 0, 0, 0, 0]
            ),
            0
        );
        assert_eq!(
            harness.call(&mut p2, exit_nr, [7, 0, 0, 0, 0, 0]),
            ControlFlow::Break(Exit::Thread(7))
        );
    }
}

// ---------------------------------------------------------------------------
// 7. All SECCOMP_RET_* actions including SIGSYS siginfo_t for RET_TRAP
// ---------------------------------------------------------------------------

#[test]
fn seccomp_ret_errno_trace_log_and_trap_sigsys_siginfo() {
    for (abi, expected_arch) in [
        (Abi::X86_64, AUDIT_ARCH_X86_64),
        (Abi::Aarch64, AUDIT_ARCH_AARCH64),
    ] {
        let mut process = unprivileged_process(abi);
        let trap_pc = 0x0000_0000_0040_1234;
        let mut harness = Harness::new(trap_pc);
        harness.set_no_new_privs(&mut process, abi);

        let getpid_nr = syscall_nr(abi, Operation::Getpid) as u32;
        let getuid_nr = syscall_nr(abi, Operation::Getuid) as u32;
        let getgid_nr = syscall_nr(abi, Operation::Getgid) as u32;
        let geteuid_nr = syscall_nr(abi, Operation::Geteuid) as u32;
        let getegid_nr = syscall_nr(abi, Operation::Getegid) as u32;
        let gettid_nr = syscall_nr(abi, Operation::Gettid) as u32;

        // 1) ERRNO | EPERM on getpid
        assert_eq!(
            harness.install_filter(
                &mut process,
                abi,
                0,
                &filter_syscall(getpid_nr, SECCOMP_RET_ERRNO | EPERM as u32)
            ),
            0
        );
        // 2) ERRNO | 0 on getuid (skips syscall and returns 0 instead of 1000!)
        assert_eq!(
            harness.install_filter(
                &mut process,
                abi,
                0,
                &filter_syscall(getuid_nr, SECCOMP_RET_ERRNO)
            ),
            0
        );
        // 3) ERRNO | 0xffff on getgid (clamped to MAX_ERRNO = 4095)
        assert_eq!(
            harness.install_filter(
                &mut process,
                abi,
                0,
                &filter_syscall(getgid_nr, SECCOMP_RET_ERRNO | 0xffff)
            ),
            0
        );
        // 4) TRACE on geteuid -> -ENOSYS when untraced
        assert_eq!(
            harness.install_filter(
                &mut process,
                abi,
                0,
                &filter_syscall(geteuid_nr, SECCOMP_RET_TRACE)
            ),
            0
        );
        // 5) LOG on getegid -> allowed and returns real egid (1000)
        assert_eq!(
            harness.install_filter(
                &mut process,
                abi,
                0,
                &filter_syscall(getegid_nr, SECCOMP_RET_LOG)
            ),
            0
        );
        // 6) TRAP | 0x42 on gettid
        assert_eq!(
            harness.install_filter(
                &mut process,
                abi,
                SECCOMP_FILTER_FLAG_LOG,
                &filter_syscall(gettid_nr, SECCOMP_RET_TRAP | 0x42)
            ),
            0
        );

        assert_eq!(
            harness.call_ret(&mut process, u64::from(getpid_nr), [0; 6]),
            err(EPERM)
        );
        assert_eq!(
            harness.call_ret(&mut process, u64::from(getuid_nr), [0; 6]),
            0
        );
        assert_eq!(
            harness.call_ret(&mut process, u64::from(getgid_nr), [0; 6]),
            err(4095)
        );
        assert_eq!(
            harness.call_ret(&mut process, u64::from(geteuid_nr), [0; 6]),
            err(ENOSYS)
        );
        assert_eq!(
            harness.call_ret(&mut process, u64::from(getegid_nr), [0; 6]),
            1000
        );

        // TRAP returns SyscallOutcome::SeccompTrap with exact metadata.
        let trap = match harness.call(&mut process, u64::from(gettid_nr), [0; 6]) {
            ControlFlow::Continue(SyscallOutcome::SeccompTrap(trap)) => trap,
            other => panic!("expected SeccompTrap, got {other:?}"),
        };
        assert_eq!(trap.call_addr, trap_pc);
        assert_eq!(trap.syscall, gettid_nr as i32);
        assert_eq!(trap.arch, expected_arch);
        assert_eq!(trap.data, 0x42);

        // Register a SIGSYS handler via rt_sigaction and deliver the trap signal frame.
        let sigaction_nr = syscall_nr(abi, Operation::RtSigaction);
        let handler_addr = 0x0000_0000_0050_0000u64;
        let restorer_addr = 0x0000_0000_0050_1000u64;
        let act_addr = MEM_BASE + 0x400;
        let mut act = [0u8; 32];
        act[0..8].copy_from_slice(&handler_addr.to_le_bytes());
        act[8..16].copy_from_slice(&(SA_SIGINFO | SA_RESTORER).to_le_bytes());
        act[16..24].copy_from_slice(&restorer_addr.to_le_bytes());
        harness.mem.write_bytes(act_addr, &act);
        assert_eq!(
            harness.call_ret(
                &mut process,
                sigaction_nr,
                [u64::from(Signal::SIGSYS.raw()), act_addr, 0, 8, 0, 0]
            ),
            0
        );

        let stack_top = MEM_BASE + MEM_SIZE as u64 - 0x100;
        let mut ctx = FakeContext::new(abi, stack_top, trap_pc);
        let delivery =
            block_on(process.deliver_seccomp_trap(trap, &mut ctx, &mut harness.mem, restorer_addr));
        assert_eq!(delivery, SignalDelivery::Delivered);

        // Verify handler entry PC and exact siginfo_t fields on the user stack!
        let info_addr = match abi {
            Abi::X86_64 => {
                assert_eq!(ctx.register(RegisterId::X86Rip).unwrap(), handler_addr);
                assert_eq!(
                    ctx.register(RegisterId::X86Gpr(7)).unwrap(),
                    u64::from(Signal::SIGSYS.raw())
                );
                ctx.register(RegisterId::X86Gpr(6)).unwrap() // rsi = &siginfo_t
            }
            Abi::Aarch64 => {
                assert_eq!(ctx.register(RegisterId::Aarch64Pc).unwrap(), handler_addr);
                assert_eq!(
                    ctx.register(RegisterId::Aarch64X(0)).unwrap(),
                    u64::from(Signal::SIGSYS.raw())
                );
                ctx.register(RegisterId::Aarch64X(1)).unwrap() // x1 = &siginfo_t
            }
        };
        let info = harness.mem.read_bytes(info_addr, 128);
        assert_eq!(
            i32::from_le_bytes(info[0..4].try_into().unwrap()),
            i32::from(Signal::SIGSYS.raw())
        ); // si_signo
        assert_eq!(i32::from_le_bytes(info[4..8].try_into().unwrap()), 0x42); // si_errno = data
        assert_eq!(
            i32::from_le_bytes(info[8..12].try_into().unwrap()),
            SYS_SECCOMP
        ); // si_code = SYS_SECCOMP
        assert_eq!(
            u64::from_le_bytes(info[16..24].try_into().unwrap()),
            trap_pc
        ); // si_call_addr
        assert_eq!(
            i32::from_le_bytes(info[24..28].try_into().unwrap()),
            gettid_nr as i32
        ); // si_syscall
        assert_eq!(
            u32::from_le_bytes(info[28..32].try_into().unwrap()),
            expected_arch
        ); // si_arch

        // Also check signalfd_siginfo encoding for SigInfoPayload::Sys.
        let sfd =
            SigInfo::from_seccomp(trap_pc, gettid_nr as i32, expected_arch, 0x42).encode_signalfd();
        assert_eq!(
            u32::from_le_bytes(sfd[0..4].try_into().unwrap()),
            u32::from(Signal::SIGSYS.raw())
        );
        assert_eq!(i32::from_le_bytes(sfd[4..8].try_into().unwrap()), 0x42);
        assert_eq!(
            i32::from_le_bytes(sfd[8..12].try_into().unwrap()),
            SYS_SECCOMP
        );
        assert_eq!(
            i32::from_le_bytes(sfd[84..88].try_into().unwrap()),
            gettid_nr as i32
        );
        assert_eq!(u64::from_le_bytes(sfd[88..96].try_into().unwrap()), trap_pc);
        assert_eq!(
            u32::from_le_bytes(sfd[96..100].try_into().unwrap()),
            expected_arch
        );

        // When SIGSYS is masked (as it now is inside the handler), a second trap forces SIGSYS termination.
        let second =
            block_on(process.deliver_seccomp_trap(trap, &mut ctx, &mut harness.mem, restorer_addr));
        assert_eq!(
            second,
            SignalDelivery::Terminated {
                signal: Signal::SIGSYS,
                core_dumped: true,
            }
        );

        // With SIG_DFL or SIG_IGN on a fresh process, RET_TRAP also terminates with SIGSYS.
        let mut p_dfl = unprivileged_process(abi);
        let mut ctx_dfl = FakeContext::new(abi, stack_top, trap_pc);
        assert_eq!(
            block_on(p_dfl.deliver_seccomp_trap(
                trap,
                &mut ctx_dfl,
                &mut harness.mem,
                restorer_addr,
            )),
            SignalDelivery::Terminated {
                signal: Signal::SIGSYS,
                core_dumped: true,
            }
        );
        // Set SIGSYS to SIG_IGN (handler = 1) -> force_sig_seccomp still terminates!
        let mut ign_act = [0u8; 32];
        ign_act[0..8].copy_from_slice(&1u64.to_le_bytes());
        harness.mem.write_bytes(act_addr, &ign_act);
        assert_eq!(
            harness.call_ret(
                &mut p_dfl,
                sigaction_nr,
                [u64::from(Signal::SIGSYS.raw()), act_addr, 0, 8, 0, 0]
            ),
            0
        );
        assert_eq!(
            block_on(p_dfl.deliver_seccomp_trap(
                trap,
                &mut ctx_dfl,
                &mut harness.mem,
                restorer_addr,
            )),
            SignalDelivery::Terminated {
                signal: Signal::SIGSYS,
                core_dumped: true,
            }
        );
    }
}

#[test]
fn seccomp_unknown_filter_return_action_kills_process_with_sigsys() {
    let abi = Abi::X86_64;
    let getpid_nr = syscall_nr(abi, Operation::Getpid);
    let mut process = unprivileged_process(abi);
    let mut harness = Harness::new(0x401000);
    harness.set_no_new_privs(&mut process, abi);
    assert_eq!(
        harness.install_filter(
            &mut process,
            abi,
            0,
            &filter_syscall(getpid_nr as u32, 0x0001_0000)
        ),
        0
    );
    let observer = process.observer();
    assert_eq!(
        harness.call(&mut process, getpid_nr, [0; 6]),
        ControlFlow::Break(Exit::KillProcess(Signal::SIGSYS))
    );
    assert!(observer.group_ended());
    assert_eq!(
        observer.termination(),
        ChildTermination::Signaled(SignalTermination {
            signal: Signal::SIGSYS.raw(),
            core_dumped: false,
        })
    );
}

#[test]
fn seccomp_ret_kill_thread_vs_kill_process_in_multithreaded_group() {
    let abi = Abi::X86_64;
    let clone_nr = syscall_nr(abi, Operation::Clone);
    let getpid_nr = syscall_nr(abi, Operation::Getpid);
    let gettid_nr = syscall_nr(abi, Operation::Gettid);
    let clone_thread_flags: u64 =
        0x0001_0000 | 0x0000_0100 | 0x0000_0200 | 0x0000_0400 | 0x0000_0800;

    // Case A: SECCOMP_RET_KILL_THREAD kills only the offending thread; sibling survives.
    let mut main_t = Process::<NoBacking>::new(abi, NonZeroU32::new(1).unwrap(), 0x40_0000);
    let mut harness = Harness::new(0x401000);
    harness.set_no_new_privs(&mut main_t, abi);
    let tid2 = harness.call_ret(&mut main_t, clone_nr, [clone_thread_flags, 0, 0, 0, 0, 0]);
    assert!(tid2 > 1);
    let mut worker = harness.thread.spawned_threads.pop().unwrap();

    assert_eq!(
        harness.install_filter(
            &mut worker,
            abi,
            0,
            &filter_syscall(getpid_nr as u32, SECCOMP_RET_KILL_THREAD)
        ),
        0
    );
    let observer = main_t.observer();
    assert_eq!(
        harness.call(&mut worker, getpid_nr, [0; 6]),
        ControlFlow::Break(Exit::KillThread(Signal::SIGSYS))
    );
    // Group was NOT condemned; main thread still runs.
    assert!(!observer.group_ended());
    assert_eq!(harness.call_ret(&mut main_t, gettid_nr, [0; 6]), 1);

    // Case B: SECCOMP_RET_KILL_PROCESS condemns the entire thread group.
    let tid3 = harness.call_ret(&mut main_t, clone_nr, [clone_thread_flags, 0, 0, 0, 0, 0]);
    assert!(tid3 > 1);
    let mut worker2 = harness.thread.spawned_threads.pop().unwrap();
    assert_eq!(
        harness.install_filter(
            &mut worker2,
            abi,
            0,
            &filter_syscall(getpid_nr as u32, SECCOMP_RET_KILL_PROCESS)
        ),
        0
    );
    assert_eq!(
        harness.call(&mut worker2, getpid_nr, [0; 6]),
        ControlFlow::Break(Exit::KillProcess(Signal::SIGSYS))
    );
    assert!(observer.group_ended());
    assert_eq!(
        observer.termination(),
        ChildTermination::Signaled(SignalTermination {
            signal: Signal::SIGSYS.raw(),
            core_dumped: false,
        })
    );
}

// ---------------------------------------------------------------------------
// 8. Multi-filter precedence & monotonicity
// ---------------------------------------------------------------------------

#[test]
fn multi_filter_stack_precedence_and_tie_breaking() {
    let abi = Abi::X86_64;
    let getpid_nr = syscall_nr(abi, Operation::Getpid) as u32;
    let mut process = unprivileged_process(abi);
    let mut harness = Harness::new(0x401000);
    harness.set_no_new_privs(&mut process, abi);

    // Older filter: ERRNO | EPERM.
    assert_eq!(
        harness.install_filter(
            &mut process,
            abi,
            0,
            &filter_syscall(getpid_nr, SECCOMP_RET_ERRNO | EPERM as u32)
        ),
        0
    );
    assert_eq!(
        harness.call_ret(&mut process, u64::from(getpid_nr), [0; 6]),
        err(EPERM)
    );

    // Newer ALLOW filter cannot weaken older ERRNO filter.
    assert_eq!(
        harness.install_filter(&mut process, abi, 0, &allow_all()),
        0
    );
    assert_eq!(
        harness.call_ret(&mut process, u64::from(getpid_nr), [0; 6]),
        err(EPERM)
    );

    // Newer ERRNO | EACCES ties on action with older ERRNO | EPERM -> most recent wins!
    assert_eq!(
        harness.install_filter(
            &mut process,
            abi,
            0,
            &filter_syscall(getpid_nr, SECCOMP_RET_ERRNO | EACCES as u32)
        ),
        0
    );
    assert_eq!(
        harness.call_ret(&mut process, u64::from(getpid_nr), [0; 6]),
        err(EACCES)
    );

    // Newer TRAP beats ERRNO.
    assert_eq!(
        harness.install_filter(
            &mut process,
            abi,
            0,
            &filter_syscall(getpid_nr, SECCOMP_RET_TRAP | 7)
        ),
        0
    );
    assert!(matches!(
        harness.call(&mut process, u64::from(getpid_nr), [0; 6]),
        ControlFlow::Continue(SyscallOutcome::SeccompTrap(t)) if t.data == 7
    ));

    // Verify KILL_PROCESS (0x8000_0000) beats KILL_THREAD (0x0000_0000) in BOTH orders!
    let data = SeccompData::new(abi, u64::from(getpid_nr), [0; 6], 0x401000);
    let kill_proc =
        VerifiedProgram::verify(&filter_syscall(getpid_nr, SECCOMP_RET_KILL_PROCESS)).unwrap();
    let kill_thr =
        VerifiedProgram::verify(&filter_syscall(getpid_nr, SECCOMP_RET_KILL_THREAD)).unwrap();

    // Order 1: KILL_PROCESS older, KILL_THREAD newer -> KILL_PROCESS still wins!
    let f1 = SeccompFilter::try_chain(kill_proc.clone(), None, false).unwrap();
    let f2 = SeccompFilter::try_chain(kill_thr.clone(), Some(f1), false).unwrap();
    assert_eq!(f2.evaluate_stack(&data).0, SECCOMP_RET_KILL_PROCESS);

    // Order 2: KILL_THREAD older, KILL_PROCESS newer -> KILL_PROCESS wins!
    let g1 = SeccompFilter::try_chain(kill_thr, None, false).unwrap();
    let g2 = SeccompFilter::try_chain(kill_proc, Some(g1), false).unwrap();
    assert_eq!(g2.evaluate_stack(&data).0, SECCOMP_RET_KILL_PROCESS);
}

// ---------------------------------------------------------------------------
// 9. SECCOMP_FILTER_FLAG_TSYNC (success, no_new_privs propagation, conflict TID)
// ---------------------------------------------------------------------------

#[test]
fn tsync_synchronizes_compatible_siblings_and_rejects_diverged_or_strict_siblings() {
    let abi = Abi::X86_64;
    let clone_nr = syscall_nr(abi, Operation::Clone);
    let prctl_nr = syscall_nr(abi, Operation::Prctl);
    let getpid_nr = syscall_nr(abi, Operation::Getpid);
    let getuid_nr = syscall_nr(abi, Operation::Getuid);
    let clone_thread_flags: u64 =
        0x0001_0000 | 0x0000_0100 | 0x0000_0200 | 0x0000_0400 | 0x0000_0800;

    let mut t1 = unprivileged_process(abi);
    let mut harness = Harness::new(0x401000);

    // Spawn sibling t2 BEFORE t1 sets no_new_privs or installs any filter.
    let t2_tid = harness.call_ret(&mut t1, clone_nr, [clone_thread_flags, 0, 0, 0, 0, 0]);
    let mut t2 = harness.thread.spawned_threads.pop().unwrap();
    assert_eq!(t2.tid().get() as u64, t2_tid);

    // t1 sets no_new_privs and installs filter F1 with TSYNC -> t2 is synced AND gets no_new_privs!
    harness.set_no_new_privs(&mut t1, abi);
    assert_eq!(
        harness.call_ret(&mut t2, prctl_nr, [PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        harness.install_filter(
            &mut t1,
            abi,
            SECCOMP_FILTER_FLAG_TSYNC,
            &filter_syscall(getpid_nr as u32, SECCOMP_RET_ERRNO | EPERM as u32)
        ),
        0
    );
    // Both t1 and t2 now run F1, and t2 now has no_new_privs == 1.
    assert_eq!(harness.call_ret(&mut t1, getpid_nr, [0; 6]), err(EPERM));
    assert_eq!(harness.call_ret(&mut t2, getpid_nr, [0; 6]), err(EPERM));
    assert_eq!(
        harness.call_ret(&mut t2, prctl_nr, [PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0, 0]),
        1
    );

    // t2 installs its own independent filter F2 without TSYNC -> chains diverge.
    assert_eq!(
        harness.install_filter(
            &mut t2,
            abi,
            0,
            &filter_syscall(getuid_nr as u32, SECCOMP_RET_ERRNO | EACCES as u32)
        ),
        0
    );

    // Now t1 tries TSYNC -> MUST fail atomically returning t2's positive TID (not negative!),
    // leaving t1 unmodified (getuid still succeeds on t1).
    let tsync_ret = harness.install_filter(
        &mut t1,
        abi,
        SECCOMP_FILTER_FLAG_TSYNC,
        &filter_syscall(getuid_nr as u32, SECCOMP_RET_ERRNO | EINVAL as u32),
    );
    assert_eq!(tsync_ret, t2_tid);
    assert_eq!(harness.call_ret(&mut t1, getuid_nr, [0; 6]), 1000);

    // Same conflict with SECCOMP_FILTER_FLAG_TSYNC_ESRCH returns -ESRCH.
    assert_eq!(
        harness.install_filter(
            &mut t1,
            abi,
            SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_TSYNC_ESRCH,
            &filter_syscall(getuid_nr as u32, SECCOMP_RET_ERRNO | EINVAL as u32),
        ),
        err(ESRCH)
    );

    // Conversely, t1's filter (F1) IS an ancestor of t2's filter (F1 -> F2),
    // so t2 calling TSYNC succeeds and pulls t1 forward to F1 -> F2 -> F3!
    assert_eq!(
        harness.install_filter(&mut t2, abi, SECCOMP_FILTER_FLAG_TSYNC, &allow_all()),
        0
    );
    assert_eq!(harness.call_ret(&mut t1, getuid_nr, [0; 6]), err(EACCES));

    // Conflict when a sibling is in SECCOMP_MODE_STRICT.
    let mut p_strict = unprivileged_process(abi);
    let s_tid = harness.call_ret(&mut p_strict, clone_nr, [clone_thread_flags, 0, 0, 0, 0, 0]);
    let mut strict_sibling = harness.thread.spawned_threads.pop().unwrap();
    assert_eq!(
        harness.call_ret(
            &mut strict_sibling,
            NR_SECCOMP_X86_64,
            [u64::from(SECCOMP_SET_MODE_STRICT), 0, 0, 0, 0, 0]
        ),
        0
    );
    harness.set_no_new_privs(&mut p_strict, abi);
    assert_eq!(
        harness.install_filter(&mut p_strict, abi, SECCOMP_FILTER_FLAG_TSYNC, &allow_all()),
        s_tid
    );
    assert_eq!(p_strict.seccomp_mode(), SeccompMode::Disabled);
}

// ---------------------------------------------------------------------------
// 10. fork / clone / execve inheritance & monotonicity
// ---------------------------------------------------------------------------

#[test]
fn seccomp_filters_inherit_across_fork_clone_and_persist_across_execve() {
    let abi = Abi::X86_64;
    let fork_nr = syscall_nr(abi, Operation::Fork);
    let clone_nr = syscall_nr(abi, Operation::Clone);
    let getpid_nr = syscall_nr(abi, Operation::Getpid);
    let getuid_nr = syscall_nr(abi, Operation::Getuid);
    let clone_thread_flags: u64 =
        0x0001_0000 | 0x0000_0100 | 0x0000_0200 | 0x0000_0400 | 0x0000_0800;

    let mut parent = unprivileged_process(abi);
    let mut harness = Harness::new(0x401000);
    harness.set_no_new_privs(&mut parent, abi);

    // Parent installs F1 blocking getpid with EPERM.
    assert_eq!(
        harness.install_filter(
            &mut parent,
            abi,
            0,
            &filter_syscall(getpid_nr as u32, SECCOMP_RET_ERRNO | EPERM as u32)
        ),
        0
    );

    // Fork child inherits F1.
    let child_pid = harness.call_ret(&mut parent, fork_nr, [0; 6]);
    assert!(child_pid > 1);
    let mut child = harness.thread.spawned_processes.pop().unwrap().child;
    assert_eq!(child.seccomp_mode(), SeccompMode::Filter);
    assert_eq!(harness.call_ret(&mut child, getpid_nr, [0; 6]), err(EPERM));

    // Parent adds F2 blocking getuid; fork child is independent and unaffected.
    assert_eq!(
        harness.install_filter(
            &mut parent,
            abi,
            0,
            &filter_syscall(getuid_nr as u32, SECCOMP_RET_ERRNO | EACCES as u32)
        ),
        0
    );
    assert_eq!(
        harness.call_ret(&mut parent, getuid_nr, [0; 6]),
        err(EACCES)
    );
    assert_eq!(harness.call_ret(&mut child, getuid_nr, [0; 6]), 1000);

    // Cloned thread inherits parent's F1 -> F2 stack.
    let tid = harness.call_ret(&mut parent, clone_nr, [clone_thread_flags, 0, 0, 0, 0, 0]);
    assert!(tid > 1);
    let mut cloned = harness.thread.spawned_threads.pop().unwrap();
    assert_eq!(harness.call_ret(&mut cloned, getpid_nr, [0; 6]), err(EPERM));
    assert_eq!(
        harness.call_ret(&mut cloned, getuid_nr, [0; 6]),
        err(EACCES)
    );

    // execve (`commit_linux_exec`) preserves filter stack monotonically and still permits
    // stacking additional filters + TSYNC post-exec.
    let creds = child.credentials_handle().lock().clone();
    child.commit_linux_exec(0x50_0000, creds);
    assert_eq!(child.seccomp_mode(), SeccompMode::Filter);
    assert_eq!(harness.call_ret(&mut child, getpid_nr, [0; 6]), err(EPERM));
    assert_eq!(
        harness.install_filter(
            &mut child,
            abi,
            SECCOMP_FILTER_FLAG_TSYNC,
            &filter_syscall(getuid_nr as u32, SECCOMP_RET_ERRNO | EINVAL as u32)
        ),
        0
    );
    assert_eq!(harness.call_ret(&mut child, getuid_nr, [0; 6]), err(EINVAL));
}

#[test]
fn seccomp_bad_fprog_pointers_and_lengths_return_expected_errnos() {
    let mut process = unprivileged_process(Abi::X86_64);
    let mut harness = Harness::new(0x401000);
    harness.set_no_new_privs(&mut process, Abi::X86_64);

    // Null fprog pointer -> EFAULT.
    assert_eq!(
        harness.call_ret(
            &mut process,
            NR_SECCOMP_X86_64,
            [u64::from(SECCOMP_SET_MODE_FILTER), 0, 0, 0, 0, 0]
        ),
        err(EFAULT)
    );

    // Empty len = 0 -> EINVAL (even with null filter ptr).
    let fprog_addr = MEM_BASE + 0x500;
    harness.mem.write_bytes(fprog_addr, &[0u8; 16]);
    assert_eq!(
        harness.call_ret(
            &mut process,
            NR_SECCOMP_X86_64,
            [u64::from(SECCOMP_SET_MODE_FILTER), 0, fprog_addr, 0, 0, 0]
        ),
        err(EINVAL)
    );

    // len = 4097 (> BPF_MAXINSNS) -> EINVAL.
    let mut over = [0u8; 16];
    over[0..2].copy_from_slice(&4097u16.to_le_bytes());
    over[8..16].copy_from_slice(&(MEM_BASE + 0x600).to_le_bytes());
    harness.mem.write_bytes(fprog_addr, &over);
    assert_eq!(
        harness.call_ret(
            &mut process,
            NR_SECCOMP_X86_64,
            [u64::from(SECCOMP_SET_MODE_FILTER), 0, fprog_addr, 0, 0, 0]
        ),
        err(EINVAL)
    );

    // len = 1 with null filter pointer -> EFAULT.
    let mut null_insns = [0u8; 16];
    null_insns[0..2].copy_from_slice(&1u16.to_le_bytes());
    harness.mem.write_bytes(fprog_addr, &null_insns);
    assert_eq!(
        harness.call_ret(
            &mut process,
            NR_SECCOMP_X86_64,
            [u64::from(SECCOMP_SET_MODE_FILTER), 0, fprog_addr, 0, 0, 0]
        ),
        err(EFAULT)
    );
}
