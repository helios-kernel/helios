//! Thread creation (`clone`, `clone3`), thread-group exit tracking,
//! `sched_yield`, `sched_getaffinity`, `nanosleep` and `clock_nanosleep`.
//!
//! Flag rules and argument layouts follow Linux v6.12 (`kernel/fork.c`,
//! `kernel/sched/syscalls.c` and `kernel/time/posix-timers.c`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU32;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::futex::FUTEX_TID_MASK;
use super::namespace::{MAX_PIDNS_DEPTH, UserNamespace};
use super::process::{
    ChildWaitState, ProcessTreeRecord, TryWaitResult, WaitCloneFilter, WaitEvent, WaitEventKind,
    WaitOptions, WaitTarget,
};
use super::signal::{ProcessSignals, ThreadSignalSlot, WaitOutcome};
use super::system::Credentials;
use super::*;

// include/uapi/linux/sched.h.
pub(super) const CSIGNAL: u64 = 0x0000_00ff;
const CLONE_NEWTIME: u64 = 0x0000_0080;
pub(super) const CLONE_VM: u64 = 0x0000_0100;
pub(super) const CLONE_FS: u64 = 0x0000_0200;
pub(super) const CLONE_FILES: u64 = 0x0000_0400;
pub(super) const CLONE_SIGHAND: u64 = 0x0000_0800;
pub(super) const CLONE_PIDFD: u64 = 0x0000_1000;
const CLONE_PTRACE: u64 = 0x0000_2000;
pub(super) const CLONE_VFORK: u64 = 0x0000_4000;
pub(super) const CLONE_PARENT: u64 = 0x0000_8000;
pub(super) const CLONE_THREAD: u64 = 0x0001_0000;
pub(super) const CLONE_NEWNS: u64 = 0x0002_0000;
pub(super) const CLONE_SYSVSEM: u64 = 0x0004_0000;
pub(super) const CLONE_SETTLS: u64 = 0x0008_0000;
pub(super) const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
pub(super) const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
pub(super) const CLONE_DETACHED: u64 = 0x0040_0000;
pub(super) const CLONE_UNTRACED: u64 = 0x0080_0000;
pub(super) const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
const CLONE_NEWCGROUP: u64 = 0x0200_0000;
pub(super) const CLONE_NEWUTS: u64 = 0x0400_0000;
pub(super) const CLONE_NEWIPC: u64 = 0x0800_0000;
pub(super) const CLONE_NEWUSER: u64 = 0x1000_0000;
pub(super) const CLONE_NEWPID: u64 = 0x2000_0000;
pub(super) const CLONE_NEWNET: u64 = 0x4000_0000;
pub(super) const CLONE_IO: u64 = 0x8000_0000;
pub(super) const CLONE_CLEAR_SIGHAND: u64 = 1 << 32;
const CLONE_INTO_CGROUP: u64 = 1 << 33;

const KNOWN_CLONE3_FLAGS: u64 = CLONE_NEWTIME
    | CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_PIDFD
    | CLONE_PTRACE
    | CLONE_VFORK
    | CLONE_PARENT
    | CLONE_THREAD
    | CLONE_NEWNS
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_UNTRACED
    | CLONE_CHILD_SETTID
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET
    | CLONE_IO
    | CLONE_CLEAR_SIGHAND
    | CLONE_INTO_CGROUP;

const REQUIRED_THREAD_FLAGS: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
const OPTIONAL_THREAD_FLAGS: u64 = CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_CHILD_SETTID
    | CLONE_DETACHED
    | CLONE_UNTRACED
    | CLONE_IO;

const CLONE_ARGS_SIZE_VER0: u64 = 64;
const CLONE_ARGS_SIZE_VER2: usize = 88;
const PAGE_BYTES: u64 = 4096;

// include/uapi/linux/time.h.
const TIMER_ABSTIME: u32 = 1;
const NANOS_PER_SECOND: u64 = 1_000_000_000;

const ESRCH: u64 = 3;
const E2BIG: u64 = 7;
const EAGAIN: u64 = 11;

/// Default Linux timer slack (`include/linux/hrtimer.h` `TIMER_SLACK_NS_DEFAULT`, 50 us).
const TIMER_SLACK_NS_DEFAULT: u64 = 50_000;

/// Per-thread scheduling, CPU affinity, I/O priority, timer slack, and task name
/// (`comm`) state (`include/linux/sched.h`, `block/ioprio.c`).
#[derive(Clone, Debug)]
pub(super) struct ThreadSchedState {
    pub policy: i32,
    pub priority: i32,
    pub reset_on_fork: bool,
    /// Stored CPU affinity bitmask words; empty means all online CPUs.
    pub affinity: Vec<u64>,
    /// Packed `ioprio` (`(class << 13) | data`); `0` = `IOPRIO_CLASS_NONE`.
    pub ioprio: u16,
    /// 16-byte NUL-terminated task name (`PR_SET_NAME` / `PR_GET_NAME`).
    pub comm: [u8; 16],
    /// Current timer slack in nanoseconds (`PR_SET_TIMERSLACK` / `PR_GET_TIMERSLACK`).
    pub timer_slack_ns: u64,
    /// Default timer slack restored when `PR_SET_TIMERSLACK` receives `0`
    /// (`kernel/fork.c` `copy_process` sets child's default to parent's current).
    pub default_timer_slack_ns: u64,
}

impl Default for ThreadSchedState {
    fn default() -> Self {
        Self {
            policy: SCHED_NORMAL,
            priority: 0,
            reset_on_fork: false,
            affinity: Vec::new(),
            ioprio: 0,
            comm: [0u8; 16],
            timer_slack_ns: TIMER_SLACK_NS_DEFAULT,
            default_timer_slack_ns: TIMER_SLACK_NS_DEFAULT,
        }
    }
}

impl ThreadSchedState {
    /// Linux `kernel/fork.c` `sched_fork` + `copy_process`: `SCHED_RESET_ON_FORK`
    /// resets RT/FIFO/RR policies back to `SCHED_NORMAL` with priority 0 in the
    /// child, and `default_timer_slack_ns` is inherited from the parent's current
    /// `timer_slack_ns`.
    pub(super) fn clone_for_fork(&self) -> Self {
        let mut cloned = self.clone();
        if cloned.reset_on_fork {
            cloned.policy = SCHED_NORMAL;
            cloned.priority = 0;
            cloned.reset_on_fork = false;
        }
        cloned.default_timer_slack_ns = self.timer_slack_ns;
        cloned
    }
}

// Linux UAPI `include/uapi/linux/sched.h` scheduling policies.
const SCHED_NORMAL: i32 = 0;
const SCHED_FIFO: i32 = 1;
const SCHED_RR: i32 = 2;
const SCHED_BATCH: i32 = 3;
const SCHED_IDLE: i32 = 5;
const SCHED_RESET_ON_FORK: i32 = 0x4000_0000;

// Linux UAPI `include/uapi/linux/ioprio.h`.
const IOPRIO_WHO_PROCESS: i32 = 1;
const IOPRIO_WHO_PGRP: i32 = 2;
const IOPRIO_WHO_USER: i32 = 3;
const IOPRIO_CLASS_SHIFT: u32 = 13;
const IOPRIO_CLASS_NONE: u16 = 0;
const IOPRIO_CLASS_RT: u16 = 1;
const IOPRIO_CLASS_BE: u16 = 2;
const IOPRIO_CLASS_IDLE: u16 = 3;
const IOPRIO_PRIO_MASK: u16 = (1 << IOPRIO_CLASS_SHIFT) - 1;
const IOPRIO_NR_LEVELS: u16 = 8;

struct RegisteredThread {
    tgid: NonZeroU32,
    slot: Arc<ThreadSignalSlot>,
    credentials: Arc<spin::Mutex<Credentials>>,
    user_ns: Arc<spin::Mutex<UserNamespace>>,
    sched: Arc<spin::Mutex<ThreadSchedState>>,
}

struct PidNamespaceState {
    next_pid: u32,
    allocated: BTreeSet<u32>,
    live_processes: u32,
    processes: BTreeMap<u32, ProcessTreeRecord>,
    threads: BTreeMap<u32, RegisteredThread>,
}

static NEXT_PID_NAMESPACE_ID: AtomicU64 = AtomicU64::new(0xF100_0001);

struct PidNamespaceInner {
    id: u64,
    parent: Option<PidNamespace>,
    level: u32,
    user_ns: UserNamespace,
    /// Set once PID 1 of a child PID namespace exits (`kernel/pid_namespace.c`
    /// `zap_pid_ns_processes`), refusing further process creation with `ENOMEM`.
    dead: AtomicBool,
    state: spin::Mutex<PidNamespaceState>,
    wait_changed: Notify,
    file_locks: helios_unix::FileLockTable,
}

impl PidNamespaceState {
    fn allocate_raw(&mut self) -> Result<NonZeroU32, u64> {
        let mut scanned = 0u32;
        while scanned < FUTEX_TID_MASK {
            let candidate = self.next_pid;
            self.next_pid = if candidate >= FUTEX_TID_MASK {
                1
            } else {
                candidate + 1
            };
            scanned += 1;
            if self.allocated.insert(candidate) {
                return Ok(NonZeroU32::new(candidate).expect("candidate is in 1..=FUTEX_TID_MASK"));
            }
        }
        Err(EAGAIN)
    }
}

/// Container-local PID and TID allocator and process tree (`kernel/pid.c`,
/// `kernel/exit.c`).
///
/// Process and thread IDs start at 1 within each container, never collide
/// across processes or threads inside the container, and are never visible
/// from another container.
///
/// # Concurrency contract
///
/// Synchronized by a short synchronous `spin::Mutex`, never held across an
/// `.await`; child wait state transitions broadcast on lock-free `wait_changed`
/// after releasing the mutex.
/// Signal target tuple for one live process resolved from a [`PidNamespace`].
pub(super) type ProcessSignalTarget = (
    Arc<ProcessSignals>,
    Arc<spin::Mutex<Credentials>>,
    Arc<spin::Mutex<UserNamespace>>,
);

/// PID-tagged signal target tuple for broadcast / group signaling.
pub(super) type PidSignalTarget = (
    NonZeroU32,
    Arc<ProcessSignals>,
    Arc<spin::Mutex<Credentials>>,
    Arc<spin::Mutex<UserNamespace>>,
);

/// TGID-tagged thread signal target tuple for `tkill` / `tgkill`.
pub(super) type ThreadSignalTarget = (
    NonZeroU32,
    Arc<ThreadSignalSlot>,
    Arc<spin::Mutex<Credentials>>,
    Arc<spin::Mutex<UserNamespace>>,
);

#[derive(Clone)]
pub struct PidNamespace {
    inner: Arc<PidNamespaceInner>,
}

impl core::fmt::Debug for PidNamespace {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let state = self.inner.state.lock();
        formatter
            .debug_struct("PidNamespace")
            .field("live_processes", &state.live_processes)
            .field("allocated", &state.allocated.len())
            .finish()
    }
}

impl Default for PidNamespace {
    fn default() -> Self {
        Self::new()
    }
}

/// Point-in-time PID and thread counts for a container's [`PidNamespace`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PidNamespaceTelemetry {
    pub live_processes: u32,
    pub allocated_pids: u32,
    pub live_threads: u32,
}

impl PidNamespace {
    /// Returns a coherent point-in-time snapshot of process and thread counts
    /// inside this PID namespace.
    pub fn telemetry(&self) -> PidNamespaceTelemetry {
        let state = self.inner.state.lock();
        PidNamespaceTelemetry {
            live_processes: state.live_processes,
            allocated_pids: u32::try_from(state.allocated.len()).unwrap_or(u32::MAX),
            live_threads: u32::try_from(state.threads.len()).unwrap_or(u32::MAX),
        }
    }

    /// A fresh root PID namespace whose first process receives PID 1.
    pub fn new() -> Self {
        Self::new_with_user_ns(UserNamespace::default())
    }

    /// A fresh root PID namespace owned by `user_ns`.
    pub fn new_with_user_ns(user_ns: UserNamespace) -> Self {
        Self {
            inner: Arc::new(PidNamespaceInner {
                id: NEXT_PID_NAMESPACE_ID.fetch_add(1, Ordering::Relaxed),
                parent: None,
                level: 0,
                user_ns,
                dead: AtomicBool::new(false),
                state: spin::Mutex::new(PidNamespaceState {
                    next_pid: 1,
                    allocated: BTreeSet::new(),
                    live_processes: 0,
                    processes: BTreeMap::new(),
                    threads: BTreeMap::new(),
                }),
                wait_changed: Notify::new(),
                file_locks: helios_unix::FileLockTable::new(),
            }),
        }
    }

    /// Creates a child PID namespace under `self` (`kernel/pid_namespace.c`
    /// `create_pid_namespace`, Linux v6.12).
    ///
    /// Enforces `MAX_PIDNS_DEPTH` (`EINVAL`), propagates the parent's shared
    /// advisory file-lock table, and starts child PID allocation at 1.
    pub fn create_child(&self, user_ns: UserNamespace) -> Result<Self, u64> {
        if self.inner.level >= MAX_PIDNS_DEPTH {
            return Err(EINVAL);
        }
        Ok(Self {
            inner: Arc::new(PidNamespaceInner {
                id: NEXT_PID_NAMESPACE_ID.fetch_add(1, Ordering::Relaxed),
                parent: Some(self.clone()),
                level: self.inner.level + 1,
                user_ns,
                dead: AtomicBool::new(false),
                state: spin::Mutex::new(PidNamespaceState {
                    next_pid: 1,
                    allocated: BTreeSet::new(),
                    live_processes: 0,
                    processes: BTreeMap::new(),
                    threads: BTreeMap::new(),
                }),
                wait_changed: Notify::new(),
                file_locks: self.inner.file_locks.clone(),
            }),
        })
    }

    /// Unique identifier of this PID namespace, exposed in `/proc/<pid>/ns/pid`
    /// and used to enforce container isolation on `pidfd` handles.
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Immediate parent PID namespace (`None` for the root container PID ns).
    pub fn parent(&self) -> Option<&PidNamespace> {
        self.inner.parent.as_ref()
    }

    /// Nesting level (`0` for root container PID namespace, `1..=32` for children).
    pub fn level(&self) -> u32 {
        self.inner.level
    }

    /// Owning user namespace of this PID namespace.
    pub fn user_ns(&self) -> &UserNamespace {
        &self.inner.user_ns
    }

    /// True if `self` is equal to or an ancestor of `other`.
    pub fn is_ancestor_or_same(&self, other: &PidNamespace) -> bool {
        let mut cursor = Some(other);
        while let Some(ns) = cursor {
            if ns.inner.id == self.inner.id {
                return true;
            }
            cursor = ns.inner.parent.as_ref();
        }
        false
    }

    /// True once PID 1 of this child PID namespace has exited (`PIDNS_ADDING` cleared).
    pub fn is_dead(&self) -> bool {
        self.inner.dead.load(Ordering::Acquire)
    }

    /// Container-wide advisory file lock table (`flock(2)` and POSIX `fcntl(2)`
    /// record locks) shared by every process inside this namespace.
    pub fn file_locks(&self) -> helios_unix::FileLockTable {
        self.inner.file_locks.clone()
    }

    /// A private namespace seeded with one process `leader`, for standalone
    /// tests that construct [`Process`] without a container.
    pub(super) fn standalone(leader: NonZeroU32) -> Self {
        let next_pid = leader
            .get()
            .checked_add(1)
            .filter(|&id| id <= FUTEX_TID_MASK)
            .unwrap_or(1);
        let mut allocated = BTreeSet::new();
        allocated.insert(leader.get());
        Self {
            inner: Arc::new(PidNamespaceInner {
                id: NEXT_PID_NAMESPACE_ID.fetch_add(1, Ordering::Relaxed),
                parent: None,
                level: 0,
                user_ns: UserNamespace::default(),
                dead: AtomicBool::new(false),
                state: spin::Mutex::new(PidNamespaceState {
                    next_pid,
                    allocated,
                    live_processes: 1,
                    processes: BTreeMap::new(),
                    threads: BTreeMap::new(),
                }),
                wait_changed: Notify::new(),
                file_locks: helios_unix::FileLockTable::new(),
            }),
        }
    }

    /// Allocates a new process (thread-group leader) ID starting at 1 and
    /// increments the namespace's live process count.
    pub fn allocate_process(&self) -> Result<NonZeroU32, u64> {
        if self.inner.dead.load(Ordering::Acquire) {
            return Err(ENOMEM);
        }
        let mut state = self.inner.state.lock();
        if self.inner.dead.load(Ordering::Acquire) {
            return Err(ENOMEM);
        }
        let pid = state.allocate_raw()?;
        state.live_processes = state.live_processes.saturating_add(1);
        Ok(pid)
    }

    /// Allocates a process ID in `self` AND in every ancestor PID namespace up
    /// to the root container PID namespace (`kernel/pid.c` `alloc_pid`),
    /// returning the chain ordered `[self, parent, ..., root]`.
    pub fn allocate_process_hierarchy(&self) -> Result<Vec<(PidNamespace, NonZeroU32)>, u64> {
        let mut chain = Vec::new();
        let mut cursor = Some(self.clone());
        while let Some(ns) = cursor {
            match ns.allocate_process() {
                Ok(pid) => {
                    let parent = ns.inner.parent.clone();
                    chain.push((ns, pid));
                    cursor = parent;
                }
                Err(err) => {
                    for (alloc_ns, alloc_pid) in chain {
                        alloc_ns.release_process_local(alloc_pid);
                    }
                    return Err(err);
                }
            }
        }
        Ok(chain)
    }

    /// Unconditionally releases a process ID (used for root/ephemeral
    /// processes with no container parent and for rollback on failed spawn).
    pub fn release_process(&self, pid: NonZeroU32) {
        let ancestor = self.release_process_local(pid);
        if let Some((anc_ns, anc_pid)) = ancestor {
            anc_ns.release_process(anc_pid);
        }
    }

    fn release_process_local(&self, pid: NonZeroU32) -> Option<(PidNamespace, NonZeroU32)> {
        let (exited_pidfd, ancestor) = {
            let mut state = self.inner.state.lock();
            let removed = state.processes.remove(&pid.get());
            let was_live = removed.as_ref().is_none_or(ProcessTreeRecord::is_live);
            state.threads.remove(&pid.get());
            if state.allocated.remove(&pid.get()) && was_live {
                state.live_processes = state.live_processes.saturating_sub(1);
            }
            // If container PID 1 exits, clean up any orphaned zombies.
            if pid.get() == 1 {
                let orphaned: Vec<u32> = state
                    .processes
                    .iter()
                    .filter(|(_, record)| !record.is_live() && record.ppid == 1)
                    .map(|(&child_pid, _)| child_pid)
                    .collect();
                for child_pid in orphaned {
                    state.processes.remove(&child_pid);
                    state.allocated.remove(&child_pid);
                }
            }
            match removed {
                Some(record) => (Some(record.pidfd), record.ancestor),
                None => (None, None),
            }
        };
        if let Some(pidfd) = exited_pidfd {
            pidfd.mark_exited();
        }
        self.inner.wait_changed.notify_all();
        ancestor
    }

    /// Allocates a thread ID inside this namespace for a cloned thread.
    pub fn allocate_tid(&self) -> Result<NonZeroU32, u64> {
        self.inner.state.lock().allocate_raw()
    }

    /// Releases a non-leader thread ID when the thread exits.
    pub fn release_tid(&self, tid: NonZeroU32) {
        let mut state = self.inner.state.lock();
        state.threads.remove(&tid.get());
        state.allocated.remove(&tid.get());
    }

    pub(super) fn register_process(
        &self,
        tgid: NonZeroU32,
        signals: Arc<ProcessSignals>,
        credentials: Arc<spin::Mutex<Credentials>>,
        user_ns: Arc<spin::Mutex<UserNamespace>>,
        sched: Arc<spin::Mutex<ThreadSchedState>>,
    ) {
        let mut state = self.inner.state.lock();
        state.allocated.insert(tgid.get());
        state.processes.insert(
            tgid.get(),
            ProcessTreeRecord::new_root(tgid, self.inner.id, signals, credentials, user_ns, sched),
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal child-process registration mirrors Linux copy_process fields"
    )]
    pub(super) fn register_child_process(
        &self,
        pid: NonZeroU32,
        ppid: u32,
        parent_tid: u32,
        pgid: NonZeroU32,
        sid: NonZeroU32,
        exit_signal: Option<Signal>,
        signals: Arc<ProcessSignals>,
        credentials: Arc<spin::Mutex<Credentials>>,
        user_ns: Arc<spin::Mutex<UserNamespace>>,
        sched: Arc<spin::Mutex<ThreadSchedState>>,
        ancestor: Option<(PidNamespace, NonZeroU32)>,
    ) -> helios_unix::PidFd {
        if self.inner.level > 0 && pid.get() == 1 {
            signals.mark_child_ns_init(self.inner.level);
        }
        let pidfd = helios_unix::PidFd::new(pid, self.inner.id);
        let mut state = self.inner.state.lock();
        state.allocated.insert(pid.get());
        state.processes.insert(
            pid.get(),
            ProcessTreeRecord {
                ppid,
                parent_tid,
                pgid,
                sid,
                exit_signal,
                has_execed: false,
                is_child_subreaper: false,
                pdeathsig: None,
                usage: super::system::CpuUsage::default(),
                state: ChildWaitState::Running,
                pidfd: pidfd.clone(),
                signals,
                credentials,
                user_ns,
                sched,
                ancestor,
            },
        );
        pidfd
    }

    /// Opens a [`helios_unix::PidFd`] for thread-group leader `pid` inside
    /// this container namespace (`pidfd_open(2)` / `kernel/pid.c`).
    ///
    /// Returns `Err(EINVAL)` when `pid` refers to a non-leader thread TID,
    /// and `Err(ESRCH)` when no such process exists in this namespace.
    pub(super) fn open_pidfd(&self, pid: u32) -> Result<helios_unix::PidFd, u64> {
        let state = self.inner.state.lock();
        if let Some(record) = state.processes.get(&pid) {
            return Ok(record.pidfd.clone());
        }
        if state.threads.contains_key(&pid) {
            return Err(EINVAL);
        }
        Err(super::ESRCH)
    }

    /// Resolves a live process by exact `(namespace_id, pid, instance_id)`
    /// match for `pidfd_send_signal(2)`, preventing PID-reuse aliasing and
    /// cross-container visibility.
    pub(super) fn lookup_process_by_pidfd(
        &self,
        pidfd: &helios_unix::PidFd,
    ) -> Option<ProcessSignalTarget> {
        if pidfd.namespace_id() != self.inner.id || pidfd.is_exited() {
            return None;
        }
        let state = self.inner.state.lock();
        let record = state.processes.get(&pidfd.pid().get())?;
        if !record.is_live() || record.pidfd.instance_id() != pidfd.instance_id() {
            return None;
        }
        Some((
            record.signals.clone(),
            record.credentials.clone(),
            record.user_ns.clone(),
        ))
    }

    /// Updates `PR_SET_PDEATHSIG` for `pid`.
    pub(super) fn set_pdeathsig(&self, pid: NonZeroU32, signal: Option<Signal>) {
        if let Some(record) = self.inner.state.lock().processes.get_mut(&pid.get()) {
            record.pdeathsig = signal;
        }
    }

    /// Reads `PR_GET_PDEATHSIG` for `pid`.
    pub(super) fn get_pdeathsig(&self, pid: NonZeroU32) -> Option<Signal> {
        self.inner
            .state
            .lock()
            .processes
            .get(&pid.get())
            .and_then(|record| record.pdeathsig)
    }

    /// Updates `PR_SET_CHILD_SUBREAPER` for `pid`.
    pub(super) fn set_child_subreaper(&self, pid: NonZeroU32, enabled: bool) {
        if let Some(record) = self.inner.state.lock().processes.get_mut(&pid.get()) {
            record.is_child_subreaper = enabled;
        }
    }

    /// Reads `PR_GET_CHILD_SUBREAPER` for `pid`.
    pub(super) fn get_child_subreaper(&self, pid: NonZeroU32) -> bool {
        self.inner
            .state
            .lock()
            .processes
            .get(&pid.get())
            .is_some_and(|record| record.is_child_subreaper)
    }

    /// Records the process's accumulated CPU/RSS usage so its parent observes it
    /// in `wait4`/`waitid` and `getrusage(RUSAGE_CHILDREN)`/`times`.
    pub fn record_usage(&self, pid: NonZeroU32, usage: super::system::CpuUsage) {
        if let Some(record) = self.inner.state.lock().processes.get_mut(&pid.get()) {
            record.usage = usage;
        }
    }

    /// Delivers `PR_SET_PDEATHSIG` to any live child forked by `exiting_tid`
    /// (`kernel/exit.c` `forget_original_parent`).
    pub(super) fn deliver_pdeathsig_for_thread(&self, exiting_tid: NonZeroU32) {
        let targets: Vec<(Arc<ProcessSignals>, Signal)> = {
            let state = self.inner.state.lock();
            state
                .processes
                .values()
                .filter(|child| child.is_live() && child.parent_tid == exiting_tid.get())
                .filter_map(|child| child.pdeathsig.map(|sig| (child.signals.clone(), sig)))
                .collect()
        };
        for (child_signals, sig) in targets {
            let _ = child_signals.raise_process(crate::signal_frame::SigInfo::from_kernel(sig));
        }
    }

    /// Replaces the credential handle recorded for process `pid` (used when a
    /// non-leader thread takes over as leader during `execve`).
    pub(super) fn update_process_credentials(
        &self,
        pid: NonZeroU32,
        credentials: Arc<spin::Mutex<Credentials>>,
    ) {
        if let Some(record) = self.inner.state.lock().processes.get_mut(&pid.get()) {
            record.credentials = credentials;
        }
    }

    /// Marks `pid` as having completed `execve` (so its parent may no longer
    /// change its process group with `setpgid`).
    pub fn mark_execed(&self, pid: NonZeroU32) {
        if let Some(record) = self.inner.state.lock().processes.get_mut(&pid.get()) {
            record.has_execed = true;
        }
    }

    /// Records that `pid` stopped on `signal`, notifying its parent's `wait4` /
    /// `waitid` (`WUNTRACED`/`WSTOPPED`) and raising `SIGCHLD` unless the
    /// parent has `SA_NOCLDSTOP`.
    pub fn mark_stopped(&self, pid: NonZeroU32, signal: Signal) {
        let parent_notify = {
            let mut state = self.inner.state.lock();
            let (ppid, child_uid) = match state.processes.get_mut(&pid.get()) {
                Some(record) if record.is_live() => {
                    record.state = ChildWaitState::Stopped {
                        signal,
                        reported: false,
                    };
                    (record.ppid, record.real_uid())
                }
                _ => return,
            };
            if ppid != 0 {
                state
                    .processes
                    .get(&ppid)
                    .filter(|parent| parent.is_live())
                    .map(|parent| (parent.signals.clone(), child_uid))
            } else {
                None
            }
        };
        if let Some((parent_signals, uid)) = parent_notify
            && !parent_signals.sigchld_nocldstop()
        {
            parent_signals.raise_process(crate::signal_frame::SigInfo {
                signo: Signal::SIGCHLD,
                errno: 0,
                code: crate::signal_frame::CLD_STOPPED,
                payload: crate::signal_frame::SigInfoPayload::Child {
                    pid: pid.get(),
                    uid,
                    status: i32::from(signal.raw()),
                },
            });
        }
        self.inner.wait_changed.notify_all();
    }

    /// Records that stopped process `pid` resumed on `SIGCONT`, waking any
    /// parent waiting with `WCONTINUED`.
    pub fn mark_continued(&self, pid: NonZeroU32) {
        let parent_notify = {
            let mut state = self.inner.state.lock();
            let (ppid, child_uid) = match state.processes.get_mut(&pid.get()) {
                Some(record) if record.is_live() => {
                    record.state = ChildWaitState::Continued { reported: false };
                    (record.ppid, record.real_uid())
                }
                _ => return,
            };
            if ppid != 0 {
                state
                    .processes
                    .get(&ppid)
                    .filter(|parent| parent.is_live())
                    .map(|parent| (parent.signals.clone(), child_uid))
            } else {
                None
            }
        };
        if let Some((parent_signals, uid)) = parent_notify
            && !parent_signals.sigchld_nocldstop()
        {
            parent_signals.raise_process(crate::signal_frame::SigInfo {
                signo: Signal::SIGCHLD,
                errno: 0,
                code: crate::signal_frame::CLD_CONTINUED,
                payload: crate::signal_frame::SigInfoPayload::Child {
                    pid: pid.get(),
                    uid,
                    status: i32::from(Signal::SIGCONT.raw()),
                },
            });
        }
        self.inner.wait_changed.notify_all();
    }

    /// Transitions `pid` to exited/zombie state, delivers `PR_SET_PDEATHSIG` to
    /// children, reparents any surviving children to the nearest live
    /// `PR_SET_CHILD_SUBREAPER` ancestor (or PID 1), auto-reaps if the parent is
    /// gone or ignores `SIGCHLD` / sets `SA_NOCLDWAIT`, notifies parent
    /// (`SIGCHLD` + `wait_changed`), kills all descendants if a child PID
    /// namespace's PID 1 exits (`kernel/pid_namespace.c` `zap_pid_ns_processes`),
    /// and propagates exit up to ancestor PID namespaces.
    pub fn mark_exited(&self, pid: NonZeroU32, termination: ChildTermination) {
        let mut signals_to_send: Vec<(Arc<ProcessSignals>, crate::signal_frame::SigInfo)> =
            Vec::new();
        let mut forced_kills: Vec<Arc<ProcessSignals>> = Vec::new();
        let (exited_pidfd, ancestor) = {
            let mut state = self.inner.state.lock();
            let Some(record) = state.processes.get(&pid.get()) else {
                return;
            };
            if !record.is_live() {
                return;
            }
            let exited_pidfd = record.pidfd.clone();
            let ancestor = record.ancestor.clone();
            let ppid = record.ppid;
            let exit_signal = record.exit_signal;
            let child_uid = record.real_uid();
            let self_usage = record.usage;

            state.threads.remove(&pid.get());
            state.live_processes = state.live_processes.saturating_sub(1);

            // Linux `kernel/pid_namespace.c` `zap_pid_ns_processes`: when PID 1
            // of a child PID namespace exits, mark the namespace dead (refusing
            // further spawns with `ENOMEM`) and send forced `SIGKILL` to every
            // remaining live process in this namespace and its descendants.
            if self.inner.level > 0 && pid.get() == 1 {
                self.inner.dead.store(true, Ordering::Release);
                for (&other_pid, other) in state.processes.iter() {
                    if other_pid != 1 && other.is_live() {
                        forced_kills.push(other.signals.clone());
                    }
                }
            }

            // Walk ancestors for the nearest live child subreaper (`kernel/exit.c`
            // `find_child_reaper`), falling back to container init (PID 1).
            let mut reaper_pid: Option<u32> = None;
            let mut anc_pid = ppid;
            let mut depth = 0usize;
            while anc_pid != 0 && anc_pid != pid.get() && depth < 1024 {
                depth += 1;
                let Some(anc) = state.processes.get(&anc_pid) else {
                    break;
                };
                if anc.is_live() && anc.is_child_subreaper {
                    reaper_pid = Some(anc_pid);
                    break;
                }
                if anc.ppid == anc_pid {
                    break;
                }
                anc_pid = anc.ppid;
            }
            if reaper_pid.is_none()
                && pid.get() != 1
                && state
                    .processes
                    .get(&1)
                    .is_some_and(ProcessTreeRecord::is_live)
            {
                reaper_pid = Some(1);
            }
            let reaper_auto_reap = reaper_pid.is_some_and(|rpid| {
                state
                    .processes
                    .get(&rpid)
                    .is_some_and(|reaper| reaper.signals.sigchld_auto_reap())
            });
            let mut reparented_zombies = Vec::new();
            let mut auto_reap_children = Vec::new();
            for (&child_pid, child) in state.processes.iter_mut() {
                if child.ppid == pid.get() {
                    if child.is_live()
                        && let Some(death_sig) = child.pdeathsig
                    {
                        signals_to_send.push((
                            child.signals.clone(),
                            crate::signal_frame::SigInfo::from_kernel(death_sig),
                        ));
                    }
                    if let Some(new_parent) = reaper_pid {
                        child.ppid = new_parent;
                        child.parent_tid = new_parent;
                        if let ChildWaitState::Exited(term) = child.state {
                            if reaper_auto_reap {
                                auto_reap_children.push(child_pid);
                            } else {
                                reparented_zombies.push((
                                    child_pid,
                                    child.real_uid(),
                                    term,
                                    child.usage,
                                ));
                            }
                        }
                    } else {
                        child.ppid = 0;
                        child.parent_tid = 0;
                        if !child.is_live() {
                            auto_reap_children.push(child_pid);
                        }
                    }
                }
            }
            for child_pid in auto_reap_children {
                state.processes.remove(&child_pid);
                state.allocated.remove(&child_pid);
            }
            if !reparented_zombies.is_empty()
                && let Some(new_parent) = reaper_pid
                && let Some(reaper) = state.processes.get(&new_parent)
            {
                for (zpid, zuid, term, usage) in reparented_zombies {
                    let event = WaitEvent {
                        pid: zpid,
                        uid: zuid,
                        kind: WaitEventKind::Exited(term),
                        usage,
                    };
                    signals_to_send.push((reaper.signals.clone(), event.encode_siginfo()));
                }
            }

            // Decide whether `pid` stays as a zombie for `ppid` or auto-reaps.
            let parent_info = if ppid != 0 {
                state
                    .processes
                    .get(&ppid)
                    .filter(|parent| parent.is_live())
                    .map(|parent| (parent.signals.clone(), parent.signals.sigchld_auto_reap()))
            } else {
                None
            };

            match parent_info {
                Some((parent_signals, auto_reap)) => {
                    if exit_signal == Some(Signal::SIGCHLD) && auto_reap {
                        state.processes.remove(&pid.get());
                        state.allocated.remove(&pid.get());
                    } else {
                        if let Some(entry) = state.processes.get_mut(&pid.get()) {
                            entry.state = ChildWaitState::Exited(termination);
                        }
                        if let Some(sig) = exit_signal {
                            let info = if sig == Signal::SIGCHLD {
                                WaitEvent {
                                    pid: pid.get(),
                                    uid: child_uid,
                                    kind: WaitEventKind::Exited(termination),
                                    usage: self_usage,
                                }
                                .encode_siginfo()
                            } else {
                                crate::signal_frame::SigInfo::from_kill(sig, pid.get(), child_uid)
                            };
                            signals_to_send.push((parent_signals, info));
                        }
                    }
                }
                None => {
                    // No live parent inside this namespace: release PID immediately.
                    state.processes.remove(&pid.get());
                    state.allocated.remove(&pid.get());
                }
            }
            (exited_pidfd, ancestor)
        };
        exited_pidfd.mark_exited();
        for target in forced_kills {
            target.raise_forced_kill();
        }
        for (target_signals, info) in signals_to_send {
            let _ = target_signals.raise_process(info);
        }
        self.inner.wait_changed.notify_all();
        if let Some((anc_ns, anc_pid)) = ancestor {
            anc_ns.mark_exited(anc_pid, termination);
        }
    }

    fn reap_descendant(&self, pid: NonZeroU32) {
        let ancestor = {
            let mut state = self.inner.state.lock();
            if let Some(record) = state.processes.get(&pid.get())
                && !record.is_live()
            {
                let removed = state.processes.remove(&pid.get());
                state.allocated.remove(&pid.get());
                removed.and_then(|r| r.ancestor)
            } else {
                None
            }
        };
        if let Some((anc_ns, anc_pid)) = ancestor {
            anc_ns.reap_descendant(anc_pid);
        }
    }

    pub(super) fn wait_waiter(&self) -> NotifyWaiter {
        self.inner.wait_changed.waiter()
    }

    pub(super) fn poll_wait_changed(
        &self,
        cx: &mut Context<'_>,
        waiter: &mut NotifyWaiter,
    ) -> Poll<()> {
        self.inner.wait_changed.poll_notified(cx, waiter)
    }

    pub(super) fn try_wait(
        &self,
        parent: NonZeroU32,
        target: WaitTarget,
        clone_filter: WaitCloneFilter,
        options: WaitOptions,
    ) -> TryWaitResult {
        let WaitOptions {
            exited: want_exited,
            stopped: want_stopped,
            continued: want_continued,
            nowait,
        } = options;
        let mut state = self.inner.state.lock();
        let mut matched_any_child = false;
        let mut ready_pid: Option<(u32, WaitEvent)> = None;

        for (&pid, record) in state.processes.iter() {
            if record.ppid != parent.get() || !clone_filter.matches(record.exit_signal) {
                continue;
            }
            let matches = match target {
                WaitTarget::Any => true,
                WaitTarget::Pid(want) => pid == want,
                WaitTarget::Pgid(want) => record.pgid.get() == want,
            };
            if !matches {
                continue;
            }
            matched_any_child = true;
            let event_kind = match record.state {
                ChildWaitState::Exited(term) if want_exited => Some(WaitEventKind::Exited(term)),
                ChildWaitState::Stopped {
                    signal,
                    reported: false,
                } if want_stopped => Some(WaitEventKind::Stopped(signal)),
                ChildWaitState::Continued { reported: false } if want_continued => {
                    Some(WaitEventKind::Continued)
                }
                _ => None,
            };
            if let Some(kind) = event_kind {
                ready_pid = Some((
                    pid,
                    WaitEvent {
                        pid,
                        uid: record.real_uid(),
                        kind,
                        usage: record.usage,
                    },
                ));
                break;
            }
        }

        if let Some((pid, event)) = ready_pid {
            let mut reaped_ancestor = None;
            if !nowait {
                match event.kind {
                    WaitEventKind::Exited(_) => {
                        reaped_ancestor = state.processes.remove(&pid).and_then(|r| r.ancestor);
                        state.allocated.remove(&pid);
                    }
                    WaitEventKind::Stopped(_) => {
                        if let Some(record) = state.processes.get_mut(&pid)
                            && let ChildWaitState::Stopped { reported, .. } = &mut record.state
                        {
                            *reported = true;
                        }
                    }
                    WaitEventKind::Continued => {
                        if let Some(record) = state.processes.get_mut(&pid)
                            && let ChildWaitState::Continued { reported } = &mut record.state
                        {
                            *reported = true;
                        }
                    }
                }
            }
            drop(state);
            if let Some((anc_ns, anc_pid)) = reaped_ancestor {
                anc_ns.reap_descendant(anc_pid);
            }
            return TryWaitResult::Event(event);
        }

        if matched_any_child {
            TryWaitResult::Pending
        } else {
            TryWaitResult::NoChildren
        }
    }

    pub(super) fn ppid(&self, pid: u32) -> u32 {
        self.inner
            .state
            .lock()
            .processes
            .get(&pid)
            .map_or(0, |record| record.ppid)
    }

    pub(super) fn pgid(&self, pid: u32) -> Option<NonZeroU32> {
        self.inner
            .state
            .lock()
            .processes
            .get(&pid)
            .filter(|record| record.is_live())
            .map(|record| record.pgid)
    }

    pub(super) fn sid(&self, pid: u32) -> Option<NonZeroU32> {
        self.inner
            .state
            .lock()
            .processes
            .get(&pid)
            .filter(|record| record.is_live())
            .map(|record| record.sid)
    }

    pub(super) fn setpgid(
        &self,
        caller: NonZeroU32,
        raw_pid: u32,
        raw_pgid: u32,
    ) -> Result<(), u64> {
        const EACCES: u64 = 13;
        let target_pid = if raw_pid == 0 { caller.get() } else { raw_pid };
        let new_pgid =
            NonZeroU32::new(if raw_pgid == 0 { target_pid } else { raw_pgid }).ok_or(EINVAL)?;

        let mut state = self.inner.state.lock();
        let caller_sid = state
            .processes
            .get(&caller.get())
            .map(|record| record.sid)
            .unwrap_or(caller);

        let (target_ppid, target_sid, target_has_execed) = {
            let Some(target) = state
                .processes
                .get(&target_pid)
                .filter(|record| record.is_live())
            else {
                return Err(ESRCH);
            };
            (target.ppid, target.sid, target.has_execed)
        };

        let is_self = target_pid == caller.get();
        let is_child = target_ppid == caller.get();
        if !is_self && !is_child {
            return Err(ESRCH);
        }
        if is_child && target_has_execed {
            return Err(EACCES);
        }
        if target_pid == target_sid.get() || target_sid != caller_sid {
            return Err(EPERM);
        }
        if new_pgid.get() != target_pid {
            let group_exists_in_session = state.processes.values().any(|record| {
                record.is_live() && record.sid == caller_sid && record.pgid == new_pgid
            });
            if !group_exists_in_session {
                return Err(EPERM);
            }
        }
        if let Some(target) = state.processes.get_mut(&target_pid) {
            target.pgid = new_pgid;
            target.signals.set_pgid(new_pgid.get());
        }
        Ok(())
    }

    pub(super) fn setsid(&self, caller: NonZeroU32) -> Result<NonZeroU32, u64> {
        let mut state = self.inner.state.lock();
        let conflict = state
            .processes
            .values()
            .any(|record| record.is_live() && record.pgid == caller);
        if conflict {
            return Err(EPERM);
        }
        let target = state
            .processes
            .get_mut(&caller.get())
            .filter(|record| record.is_live())
            .ok_or(EPERM)?;
        target.sid = caller;
        target.pgid = caller;
        target.signals.set_pgid(caller.get());
        Ok(caller)
    }

    pub(super) fn register_thread(
        &self,
        tgid: NonZeroU32,
        slot: Arc<ThreadSignalSlot>,
        credentials: Arc<spin::Mutex<Credentials>>,
        user_ns: Arc<spin::Mutex<UserNamespace>>,
        sched: Arc<spin::Mutex<ThreadSchedState>>,
    ) {
        self.inner.state.lock().threads.insert(
            slot.tid().get(),
            RegisteredThread {
                tgid,
                slot,
                credentials,
                user_ns,
                sched,
            },
        );
    }

    pub(super) fn lookup_sched_target(&self, id: u32) -> Option<SchedTarget> {
        let state = self.inner.state.lock();
        if let Some(thread) = state.threads.get(&id) {
            return Some((thread.sched.clone(), thread.credentials.clone()));
        }
        state
            .processes
            .get(&id)
            .filter(|entry| entry.is_live())
            .map(|entry| (entry.sched.clone(), entry.credentials.clone()))
    }

    pub(super) fn sched_targets_for_pgrp(&self, pgid: u32) -> Vec<SchedTarget> {
        let state = self.inner.state.lock();
        state
            .processes
            .values()
            .filter(|entry| entry.is_live() && entry.pgid.get() == pgid)
            .map(|entry| (entry.sched.clone(), entry.credentials.clone()))
            .collect()
    }

    pub(super) fn sched_targets_for_user(&self, uid: u32) -> Vec<SchedTarget> {
        let state = self.inner.state.lock();
        state
            .processes
            .values()
            .filter(|entry| entry.is_live() && entry.real_uid() == uid)
            .map(|entry| (entry.sched.clone(), entry.credentials.clone()))
            .collect()
    }

    pub(super) fn unregister_thread(&self, tid: NonZeroU32) {
        self.inner.state.lock().threads.remove(&tid.get());
    }

    pub(super) fn lookup_process_with_ns(&self, pid: u32) -> Option<ProcessSignalTarget> {
        let state = self.inner.state.lock();
        state
            .processes
            .get(&pid)
            .filter(|entry| entry.is_live())
            .map(|entry| {
                (
                    entry.signals.clone(),
                    entry.credentials.clone(),
                    entry.user_ns.clone(),
                )
            })
    }

    pub(super) fn processes_in_group_with_ns(&self, pgid: u32) -> alloc::vec::Vec<PidSignalTarget> {
        let state = self.inner.state.lock();
        state
            .processes
            .iter()
            .filter(|(_, entry)| entry.is_live() && entry.pgid.get() == pgid)
            .filter_map(|(&pid, entry)| {
                Some((
                    NonZeroU32::new(pid)?,
                    entry.signals.clone(),
                    entry.credentials.clone(),
                    entry.user_ns.clone(),
                ))
            })
            .collect()
    }

    pub(super) fn all_processes_except_with_ns(
        &self,
        caller_pid: u32,
    ) -> alloc::vec::Vec<PidSignalTarget> {
        let state = self.inner.state.lock();
        state
            .processes
            .iter()
            .filter(|&(&pid, entry)| entry.is_live() && pid != 1 && pid != caller_pid)
            .filter_map(|(&pid, entry)| {
                Some((
                    NonZeroU32::new(pid)?,
                    entry.signals.clone(),
                    entry.credentials.clone(),
                    entry.user_ns.clone(),
                ))
            })
            .collect()
    }

    pub(super) fn lookup_thread_with_ns(&self, tid: u32) -> Option<ThreadSignalTarget> {
        let state = self.inner.state.lock();
        state.threads.get(&tid).map(|entry| {
            (
                entry.tgid,
                entry.slot.clone(),
                entry.credentials.clone(),
                entry.user_ns.clone(),
            )
        })
    }

    /// Whether `pid` is currently allocated (live or unreaped zombie) in this namespace.
    pub fn contains(&self, pid: u32) -> bool {
        self.inner.state.lock().allocated.contains(&pid)
    }

    /// Number of live processes (thread groups) in this namespace, as
    /// `sysinfo().procs` reports.
    pub fn process_count(&self) -> u32 {
        self.inner.state.lock().live_processes
    }
}

struct LiveThread {
    tid: NonZeroU32,
    robust_list: Arc<AtomicU64>,
    seccomp: Arc<crate::seccomp::ThreadSeccomp>,
    credentials: Arc<spin::Mutex<Credentials>>,
}

/// Shared membership and termination state of one Linux thread group.
pub(super) struct ThreadGroup {
    leader: NonZeroU32,
    pids: PidNamespace,
    live: Vec<LiveThread>,
    /// Closed once `exit_group`, a fatal signal, a fault or an owner kill
    /// condemns the thread group; no further threads are admitted.
    closed: bool,
    /// First group-wide termination (`exit_group`, fatal signal, fault or
    /// owner kill).
    group_termination: Option<ChildTermination>,
    /// Termination of the most recent single-thread exit (`exit(2)`,
    /// `SECCOMP_MODE_STRICT`, or `SECCOMP_RET_KILL_THREAD`), reported when the
    /// last thread exits without group-wide termination.
    last_thread_exit: ChildTermination,
}

impl ThreadGroup {
    pub(super) fn new(
        leader: NonZeroU32,
        pids: PidNamespace,
        robust_list: Arc<AtomicU64>,
        seccomp: Arc<crate::seccomp::ThreadSeccomp>,
        credentials: Arc<spin::Mutex<Credentials>>,
    ) -> Self {
        Self {
            leader,
            pids,
            live: vec![LiveThread {
                tid: leader,
                robust_list,
                seccomp,
                credentials,
            }],
            closed: false,
            group_termination: None,
            last_thread_exit: ChildTermination::Exited(0),
        }
    }

    pub(super) fn contains(&self, tid: u32) -> bool {
        self.live.iter().any(|thread| thread.tid.get() == tid)
    }

    pub(super) fn live_count(&self) -> usize {
        self.live.len()
    }

    pub(super) fn robust_list_of(&self, tid: u32) -> Option<u64> {
        self.live
            .iter()
            .find(|thread| thread.tid.get() == tid)
            .map(|thread| thread.robust_list.load(Ordering::Acquire))
    }

    pub(super) fn group_ended(&self) -> bool {
        self.closed
    }

    pub(super) fn all_exited(&self) -> bool {
        self.live.is_empty()
    }

    pub(super) fn termination(&self) -> ChildTermination {
        self.group_termination.unwrap_or(self.last_thread_exit)
    }

    /// Admits a new thread into the group, enforcing `max_threads`
    /// (`RLIMIT_NPROC`), allocating a unique nonzero TID within
    /// `FUTEX_TID_MASK` from the container's PID namespace, and atomically
    /// snapshotting `parent_seccomp` so concurrent `SECCOMP_FILTER_FLAG_TSYNC`
    /// cannot race with `clone(CLONE_THREAD)`.
    pub(super) fn admit(
        &mut self,
        _tgid: NonZeroU32,
        max_threads: u64,
        robust_list: Arc<AtomicU64>,
        parent_seccomp: &crate::seccomp::ThreadSeccomp,
        credentials: Arc<spin::Mutex<Credentials>>,
    ) -> Result<(NonZeroU32, Arc<crate::seccomp::ThreadSeccomp>), u64> {
        if self.closed || self.live.len() as u64 >= max_threads {
            return Err(EAGAIN);
        }
        let tid = self.pids.allocate_tid()?;
        let seccomp = parent_seccomp.clone_for_child();
        self.live.push(LiveThread {
            tid,
            robust_list,
            seccomp: seccomp.clone(),
            credentials,
        });
        Ok((tid, seccomp))
    }

    /// Transitions `caller` into `SECCOMP_MODE_STRICT` while serialized against
    /// concurrent `TSYNC` / `clone(CLONE_THREAD)` in this thread group.
    pub(super) fn set_seccomp_strict(
        &mut self,
        caller: &crate::seccomp::ThreadSeccomp,
    ) -> Result<(), u64> {
        if caller.set_strict_locked() {
            Ok(())
        } else {
            Err(EINVAL)
        }
    }

    /// Attaches a verified seccomp BPF filter to the calling thread and, when
    /// `SECCOMP_FILTER_FLAG_TSYNC` is set, atomically synchronizes every live
    /// sibling thread in this thread group (`kernel/seccomp.c`
    /// `seccomp_attach_filter` + `seccomp_sync_threads`).
    ///
    /// Returns `Ok(0)` on success, `Ok(tid)` (> 0) for the first conflicting
    /// sibling when `TSYNC` fails without `SECCOMP_FILTER_FLAG_TSYNC_ESRCH`,
    /// or `Err(errno)` (`EACCES`, `EINVAL`, `ENOMEM`, `ESRCH`).
    pub(super) fn attach_seccomp_filter(
        &mut self,
        caller_tid: NonZeroU32,
        caller_seccomp: &crate::seccomp::ThreadSeccomp,
        caller_creds: &spin::Mutex<Credentials>,
        prog: crate::seccomp::VerifiedProgram,
        flags: u32,
    ) -> Result<u64, u64> {
        let (no_new_privs, has_sys_admin) = {
            let creds = caller_creds.lock();
            (
                creds.no_new_privs,
                creds.capabilities.has_effective(CAP_SYS_ADMIN),
            )
        };
        if !no_new_privs && !has_sys_admin {
            return Err(EACCES);
        }
        let (caller_mode, caller_prev) = caller_seccomp.snapshot();
        if caller_mode == crate::seccomp::SeccompMode::Strict {
            return Err(EINVAL);
        }
        let log = flags & crate::seccomp::SECCOMP_FILTER_FLAG_LOG != 0;
        let Some(new_filter) =
            crate::seccomp::SeccompFilter::try_chain(prog, caller_prev.clone(), log)
        else {
            return Err(ENOMEM);
        };

        if flags & crate::seccomp::SECCOMP_FILTER_FLAG_TSYNC != 0 {
            for sibling in &self.live {
                if sibling.tid == caller_tid {
                    continue;
                }
                if !sibling.seccomp.can_sync_from(caller_prev.as_ref()) {
                    if flags & crate::seccomp::SECCOMP_FILTER_FLAG_TSYNC_ESRCH != 0 {
                        return Err(ESRCH);
                    }
                    return Ok(u64::from(sibling.tid.get()));
                }
            }
            caller_seccomp.install_filter_locked(new_filter.clone());
            for sibling in &self.live {
                if sibling.tid == caller_tid {
                    continue;
                }
                sibling.seccomp.install_filter_locked(new_filter.clone());
                if no_new_privs {
                    // `kernel/seccomp.c` `seccomp_sync_threads`: propagate
                    // `no_new_privs` so synced siblings cannot gain privileges
                    // across `execve` while running the caller's filter.
                    sibling.credentials.lock().no_new_privs = true;
                }
            }
        } else {
            caller_seccomp.install_filter_locked(new_filter);
        }
        Ok(0)
    }

    pub(super) fn withdraw(&mut self, tid: NonZeroU32) -> bool {
        if let Some(pos) = self.live.iter().position(|thread| thread.tid == tid) {
            self.live.swap_remove(pos);
            self.pids.unregister_thread(tid);
            if tid != self.leader {
                self.pids.deliver_pdeathsig_for_thread(tid);
                self.pids.release_tid(tid);
            }
        }
        self.live.is_empty()
    }

    /// Records a thread's exit and returns `(broadcast_group_stop, all_exited)`.
    pub(super) fn finish(&mut self, tid: NonZeroU32, exit: Exit) -> (bool, bool) {
        let broadcast = match exit {
            Exit::Thread(code) => {
                self.last_thread_exit = ChildTermination::Exited(u32::from(code));
                false
            }
            Exit::Group(code) => {
                let first = !self.closed;
                self.closed = true;
                if self.group_termination.is_none() {
                    self.group_termination = Some(ChildTermination::Exited(u32::from(code)));
                }
                first
            }
            Exit::KillThread(signal) => {
                self.last_thread_exit =
                    ChildTermination::Signaled(helios_unix::SignalTermination {
                        signal: signal.raw(),
                        core_dumped: false,
                    });
                false
            }
            Exit::KillProcess(signal) => {
                let first = !self.closed;
                self.closed = true;
                if self.group_termination.is_none() {
                    self.group_termination =
                        Some(ChildTermination::Signaled(helios_unix::SignalTermination {
                            signal: signal.raw(),
                            core_dumped: false,
                        }));
                }
                first
            }
        };
        let all_exited = self.withdraw(tid);
        (broadcast, all_exited)
    }

    /// Condemns the thread group with `termination` (first group termination
    /// wins) and withdraws `tid` if still present.
    pub(super) fn terminate_group(
        &mut self,
        tid: Option<NonZeroU32>,
        termination: ChildTermination,
    ) -> bool {
        let first = !self.closed;
        self.closed = true;
        if self.group_termination.is_none() {
            self.group_termination = Some(termination);
        }
        if let Some(tid) = tid {
            self.withdraw(tid);
        }
        first || self.live.is_empty()
    }
}

pub(super) struct ParsedClone {
    pub(super) flags: u64,
    pub(super) stack: Option<u64>,
    pub(super) pidfd: u64,
    pub(super) parent_tid: u64,
    pub(super) child_tid: u64,
    pub(super) tls: u64,
}

fn validate_thread_flag_combinations(flags: u64) -> Result<(), u64> {
    // kernel/fork.c `copy_process`.
    if flags & CLONE_THREAD != 0 && flags & CLONE_SIGHAND == 0 {
        return Err(EINVAL);
    }
    if flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0 {
        return Err(EINVAL);
    }
    if flags & CLONE_SIGHAND != 0 && flags & CLONE_CLEAR_SIGHAND != 0 {
        return Err(EINVAL);
    }
    if flags & CLONE_THREAD != 0 && flags & (CLONE_NEWUSER | CLONE_NEWPID | CLONE_PIDFD) != 0 {
        return Err(EINVAL);
    }
    if flags & (CLONE_NEWNS | CLONE_FS) == (CLONE_NEWNS | CLONE_FS) {
        return Err(EINVAL);
    }
    if flags & REQUIRED_THREAD_FLAGS != REQUIRED_THREAD_FLAGS {
        return Err(ENOSYS);
    }
    if flags & !(REQUIRED_THREAD_FLAGS | OPTIONAL_THREAD_FLAGS) != 0 {
        return Err(ENOSYS);
    }
    Ok(())
}

/// `clone` (`kernel/fork.c` `SYSCALL_DEFINE5(clone)`).
pub(super) async fn clone<
    R: Resources,
    M: UserMemory,
    T: Thread<R>,
    F: super::fs::Filesystem<R>,
>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &mut M,
    thread: &mut T,
    fs: &mut F,
) -> u64 {
    let decoded = process.shared.abi.clone_registers(args);
    let raw_flags = u64::from(decoded.flags as u32);
    let exit_signal_raw = raw_flags & CSIGNAL;
    let flags = raw_flags & !CSIGNAL;
    let parsed = ParsedClone {
        flags,
        stack: (decoded.stack != 0).then_some(decoded.stack),
        pidfd: decoded.parent_tid,
        parent_tid: decoded.parent_tid,
        child_tid: decoded.child_tid,
        tls: decoded.tls,
    };
    if flags & CLONE_THREAD != 0 {
        if let Err(err) = validate_thread_flag_combinations(flags) {
            return errno(err);
        }
        spawn_parsed_clone(process, parsed, memory, thread).await
    } else {
        let exit_signal =
            match super::process::validate_process_clone_flags(flags, exit_signal_raw, false) {
                Ok(sig) => sig,
                Err(err) => return errno(err),
            };
        super::process::clone_process(process, parsed, exit_signal, memory, thread, fs).await
    }
}

/// `clone3(uargs, size)` (`kernel/fork.c` `SYSCALL_DEFINE2(clone3)` and
/// `copy_clone_args_from_user`).
pub(super) async fn clone3<
    R: Resources,
    M: UserMemory,
    T: Thread<R>,
    F: super::fs::Filesystem<R>,
>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &mut M,
    thread: &mut T,
    fs: &mut F,
) -> u64 {
    let [uargs, size, ..] = args;
    if size > PAGE_BYTES {
        return errno(E2BIG);
    }
    if size < CLONE_ARGS_SIZE_VER0 {
        return errno(EINVAL);
    }
    if uargs > process.shared.abi.task_size().saturating_sub(size) {
        return errno(EFAULT);
    }
    let known = (size as usize).min(CLONE_ARGS_SIZE_VER2);
    let mut raw = [0u8; CLONE_ARGS_SIZE_VER2];
    if memory.read(uargs, &mut raw[..known]).await.is_err() {
        return errno(EFAULT);
    }
    if size as usize > CLONE_ARGS_SIZE_VER2 {
        let extra = size as usize - CLONE_ARGS_SIZE_VER2;
        let mut tail = vec![0u8; extra];
        if memory
            .read(uargs + CLONE_ARGS_SIZE_VER2 as u64, &mut tail)
            .await
            .is_err()
        {
            return errno(EFAULT);
        }
        if tail.iter().any(|&byte| byte != 0) {
            return errno(E2BIG);
        }
    }
    let word =
        |index: usize| u64::from_le_bytes(raw[index * 8..(index + 1) * 8].try_into().unwrap());
    let flags = word(0);
    let pidfd = word(1);
    let child_tid = word(2);
    let parent_tid = word(3);
    let exit_signal = word(4);
    let stack_base = word(5);
    let stack_size = word(6);
    let tls = word(7);
    let set_tid = word(8);
    let set_tid_size = word(9);

    if flags & (CSIGNAL | CLONE_DETACHED) != 0
        || flags & !KNOWN_CLONE3_FLAGS != 0
        || exit_signal & !CSIGNAL != 0
        || (flags & (CLONE_THREAD | CLONE_PARENT) != 0 && exit_signal != 0)
        || (stack_base == 0) != (stack_size == 0)
        || (set_tid == 0) != (set_tid_size == 0)
    {
        return errno(EINVAL);
    }
    if set_tid_size != 0 {
        return errno(EPERM);
    }
    let stack = match stack_base {
        0 => None,
        base => match base.checked_add(stack_size) {
            Some(top) if top <= process.shared.abi.task_size() => Some(top),
            _ => return errno(EINVAL),
        },
    };
    let parsed = ParsedClone {
        flags,
        stack,
        pidfd,
        parent_tid,
        child_tid,
        tls,
    };
    if flags & CLONE_THREAD != 0 {
        if let Err(err) = validate_thread_flag_combinations(flags) {
            return errno(err);
        }
        spawn_parsed_clone(process, parsed, memory, thread).await
    } else {
        let exit_sig = match super::process::validate_process_clone_flags(flags, exit_signal, true)
        {
            Ok(sig) => sig,
            Err(err) => return errno(err),
        };
        super::process::clone_process(process, parsed, exit_sig, memory, thread, fs).await
    }
}

pub(super) async fn write_tid<M: UserMemory>(
    address: u64,
    tid: u32,
    memory: &mut M,
) -> Result<(), MemoryFault> {
    if address & 3 == 0 {
        memory.atomic_store_u32(address, tid).await
    } else {
        memory.write(address, &tid.to_le_bytes()).await
    }
}

async fn spawn_parsed_clone<R: Resources, M: UserMemory, T: Thread<R>>(
    process: &Process<R>,
    parsed: ParsedClone,
    memory: &mut M,
    thread: &mut T,
) -> u64 {
    let tls = if parsed.flags & CLONE_SETTLS != 0 {
        if parsed.tls >= process.shared.abi.task_size() {
            return errno(EPERM);
        }
        Some(parsed.tls)
    } else {
        None
    };
    let max_threads = process.limit(Resource::Nproc).current;
    let robust_list = Arc::new(AtomicU64::new(0));
    // Child thread inherits a copy of the caller's credentials (`kernel/cred.c`
    // `copy_creds`) and scheduling state so per-thread syscalls do not mutate
    // sibling threads.
    let child_creds = Arc::new(spin::Mutex::new(process.credentials.lock().clone()));
    let (tid, child_seccomp) = match process.shared.threads.lock().admit(
        process.pid(),
        max_threads,
        robust_list.clone(),
        &process.seccomp,
        child_creds.clone(),
    ) {
        Ok(pair) => pair,
        Err(err) => return errno(err),
    };
    if parsed.flags & CLONE_PARENT_SETTID != 0
        && write_tid(parsed.parent_tid, tid.get(), memory)
            .await
            .is_err()
    {
        process.shared.threads.lock().withdraw(tid);
        return errno(EFAULT);
    }
    if parsed.flags & CLONE_CHILD_SETTID != 0 {
        let _ = write_tid(parsed.child_tid, tid.get(), memory).await;
    }
    // Child thread inherits the caller's signal mask and starts with an empty
    // private pending set and disabled alternate stack (`kernel/fork.c`).
    let thread_signals = process
        .shared
        .signals
        .register_thread(tid, process.signals.current_mask());
    let child_user_ns = Arc::new(spin::Mutex::new(process.user_ns()));
    let child_sched = Arc::new(spin::Mutex::new(process.sched.lock().clone()));
    process.shared.pids.register_thread(
        process.pid(),
        thread_signals.clone(),
        child_creds.clone(),
        child_user_ns.clone(),
        child_sched.clone(),
    );
    let child = Process {
        shared: process.shared.clone(),
        tid,
        signals: thread_signals,
        credentials: child_creds,
        user_ns: child_user_ns,
        sched: child_sched,
        seccomp: child_seccomp,
        clear_child_tid: if parsed.flags & CLONE_CHILD_CLEARTID != 0 {
            parsed.child_tid
        } else {
            0
        },
        robust_list,
        exited: false,
    };
    match thread.spawn_thread(
        child,
        SpawnedThread {
            stack: parsed.stack,
            tls,
        },
    ) {
        Ok(()) => u64::from(tid.get()),
        Err(error) => {
            // `child` dropped inside `spawn_thread`, which already withdrew
            // `tid`; withdraw again idempotently in case a custom host dropped
            // after `exited` or before.
            process.shared.signals.unregister_thread(tid);
            process.shared.threads.lock().withdraw(tid);
            errno(match error {
                SpawnError::OutOfMemory => ENOMEM,
                SpawnError::Busy => EAGAIN,
                SpawnError::InvalidTls => EPERM,
            })
        }
    }
}

/// `sched_yield()` (`kernel/sched/syscalls.c`).
pub(super) async fn sched_yield() -> u64 {
    system::yield_now().await;
    0
}

fn can_modify_sched(caller: &Credentials, target: &Credentials) -> bool {
    caller.capabilities.has_effective(CAP_SYS_NICE)
        || caller.user.effective == target.user.effective
        || caller.user.effective == target.user.real
}

type SchedTarget = (
    Arc<spin::Mutex<ThreadSchedState>>,
    Arc<spin::Mutex<Credentials>>,
);
type OptSchedTarget = (
    Arc<spin::Mutex<ThreadSchedState>>,
    Option<Arc<spin::Mutex<Credentials>>>,
);

fn resolve_sched_target<R: Resources>(
    process: &Process<R>,
    pid: i32,
) -> Result<OptSchedTarget, u64> {
    if pid == 0 || pid as u32 == process.tid.get() {
        return Ok((process.sched.clone(), None));
    }
    match process.shared.pids.lookup_sched_target(pid as u32) {
        Some((sched, creds)) => Ok((sched, Some(creds))),
        None => Err(ESRCH),
    }
}

/// `sched_getaffinity(pid, cpusetsize, mask)` (`kernel/sched/syscalls.c`).
///
/// Raw kernel syscall returns the byte length written to `mask` (a multiple
/// of `sizeof(unsigned long)`), which libc uses to zero any trailing bytes.
pub(super) async fn sched_getaffinity<R: Resources, M: UserMemory, O: System>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &mut M,
    output: &O,
) -> u64 {
    let pid = args[0] as u32 as i32;
    let len = args[1] as u32 as usize;
    let cpus = output.processor_count().max(1) as usize;
    let words = cpus.div_ceil(64);
    let required = words * 8;
    if !len.is_multiple_of(8) || len < required {
        return errno(EINVAL);
    }
    if pid < 0 {
        return errno(ESRCH);
    }
    let (sched_arc, _) = match resolve_sched_target(process, pid) {
        Ok(pair) => pair,
        Err(err) => return errno(err),
    };
    let stored = sched_arc.lock().affinity.clone();
    let mut mask = vec![0u8; required];
    if stored.is_empty() {
        for cpu in 0..cpus {
            mask[cpu / 8] |= 1 << (cpu % 8);
        }
    } else {
        for (i, word) in stored.iter().take(words).enumerate() {
            let mut w = *word;
            if i == words - 1 && !cpus.is_multiple_of(64) {
                w &= (1u64 << (cpus % 64)) - 1;
            }
            mask[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }
    }
    if memory.write(args[2], &mask).await.is_err() {
        return errno(EFAULT);
    }
    required as u64
}

/// `sched_setaffinity(pid, cpusetsize, mask)` (`kernel/sched/syscalls.c`).
pub(super) async fn sched_setaffinity<R: Resources, M: UserMemory, O: System>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &M,
    output: &O,
) -> u64 {
    let pid = args[0] as u32 as i32;
    let len = args[1] as u32 as usize;
    let mask_ptr = args[2];
    if len == 0 {
        return errno(EINVAL);
    }
    let cpus = output.processor_count().max(1) as usize;
    let words = cpus.div_ceil(64);
    let read_len = len.min(words * 8);
    let mut raw = vec![0u8; read_len];
    if memory.read(mask_ptr, &mut raw).await.is_err() {
        return errno(EFAULT);
    }
    if pid < 0 {
        return errno(ESRCH);
    }
    let (sched_arc, target_creds) = match resolve_sched_target(process, pid) {
        Ok(pair) => pair,
        Err(err) => return errno(err),
    };
    if let Some(target_creds) = target_creds {
        let caller = process.credentials.lock().clone();
        let target = target_creds.lock().clone();
        if !can_modify_sched(&caller, &target) {
            return errno(EPERM);
        }
    }
    let mut intersected = vec![0u64; words];
    let mut any_online = false;
    for cpu in 0..cpus {
        let byte_idx = cpu / 8;
        if byte_idx < raw.len() && (raw[byte_idx] & (1 << (cpu % 8))) != 0 {
            intersected[cpu / 64] |= 1u64 << (cpu % 64);
            any_online = true;
        }
    }
    if !any_online {
        return errno(EINVAL);
    }
    sched_arc.lock().affinity = intersected;
    0
}

fn valid_sched_policy(policy: i32) -> bool {
    matches!(
        policy,
        SCHED_NORMAL | SCHED_FIFO | SCHED_RR | SCHED_BATCH | SCHED_IDLE
    )
}

fn valid_sched_priority(policy: i32, prio: i32) -> bool {
    match policy {
        SCHED_FIFO | SCHED_RR => (1..=99).contains(&prio),
        SCHED_NORMAL | SCHED_BATCH | SCHED_IDLE => prio == 0,
        _ => false,
    }
}

/// `sched_get_priority_max(policy)` (`kernel/sched/syscalls.c`).
pub(super) fn sched_get_priority_max(args: [u64; 6]) -> u64 {
    match args[0] as u32 as i32 {
        SCHED_FIFO | SCHED_RR => 99,
        SCHED_NORMAL | SCHED_BATCH | SCHED_IDLE => 0,
        _ => errno(EINVAL),
    }
}

/// `sched_get_priority_min(policy)` (`kernel/sched/syscalls.c`).
pub(super) fn sched_get_priority_min(args: [u64; 6]) -> u64 {
    match args[0] as u32 as i32 {
        SCHED_FIFO | SCHED_RR => 1,
        SCHED_NORMAL | SCHED_BATCH | SCHED_IDLE => 0,
        _ => errno(EINVAL),
    }
}

/// `sched_getscheduler(pid)` (`kernel/sched/syscalls.c`).
pub(super) fn sched_getscheduler<R: Resources>(process: &Process<R>, args: [u64; 6]) -> u64 {
    let pid = args[0] as u32 as i32;
    if pid < 0 {
        return errno(EINVAL);
    }
    let (sched_arc, _) = match resolve_sched_target(process, pid) {
        Ok(pair) => pair,
        Err(err) => return errno(err),
    };
    let sched = sched_arc.lock();
    let mut out = sched.policy;
    if sched.reset_on_fork {
        out |= SCHED_RESET_ON_FORK;
    }
    out as u32 as u64
}

/// `sched_setscheduler(pid, policy, param)` (`kernel/sched/syscalls.c`).
pub(super) async fn sched_setscheduler<R: Resources, M: UserMemory>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &M,
) -> u64 {
    let pid = args[0] as u32 as i32;
    let raw_policy = args[1] as u32 as i32;
    let param_ptr = args[2];
    if pid < 0 || param_ptr == 0 {
        return errno(EINVAL);
    }
    let mut raw = [0u8; 4];
    if memory.read(param_ptr, &mut raw).await.is_err() {
        return errno(EFAULT);
    }
    let prio = i32::from_le_bytes(raw);
    let reset_on_fork = raw_policy & SCHED_RESET_ON_FORK != 0;
    let policy = raw_policy & !SCHED_RESET_ON_FORK;
    if !valid_sched_policy(policy) || !valid_sched_priority(policy, prio) {
        return errno(EINVAL);
    }
    let (sched_arc, target_creds) = match resolve_sched_target(process, pid) {
        Ok(pair) => pair,
        Err(err) => return errno(err),
    };
    let caller = process.credentials.lock().clone();
    if let Some(target_creds) = target_creds {
        let target = target_creds.lock().clone();
        if !can_modify_sched(&caller, &target) {
            return errno(EPERM);
        }
    }
    if matches!(policy, SCHED_FIFO | SCHED_RR) && !caller.capabilities.has_effective(CAP_SYS_NICE) {
        let rtprio = process.limit(Resource::Rtprio).current;
        if (prio as u64) > rtprio {
            return errno(EPERM);
        }
    }
    let mut sched = sched_arc.lock();
    sched.policy = policy;
    sched.priority = prio;
    sched.reset_on_fork = reset_on_fork;
    0
}

/// `sched_getparam(pid, param)` (`kernel/sched/syscalls.c`).
pub(super) async fn sched_getparam<R: Resources, M: UserMemory>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &mut M,
) -> u64 {
    let pid = args[0] as u32 as i32;
    let param_ptr = args[1];
    if pid < 0 || param_ptr == 0 {
        return errno(EINVAL);
    }
    let (sched_arc, _) = match resolve_sched_target(process, pid) {
        Ok(pair) => pair,
        Err(err) => return errno(err),
    };
    let prio = sched_arc.lock().priority;
    if memory.write(param_ptr, &prio.to_le_bytes()).await.is_err() {
        return errno(EFAULT);
    }
    0
}

/// `sched_setparam(pid, param)` (`kernel/sched/syscalls.c`).
pub(super) async fn sched_setparam<R: Resources, M: UserMemory>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &M,
) -> u64 {
    let pid = args[0] as u32 as i32;
    let param_ptr = args[1];
    if pid < 0 || param_ptr == 0 {
        return errno(EINVAL);
    }
    let mut raw = [0u8; 4];
    if memory.read(param_ptr, &mut raw).await.is_err() {
        return errno(EFAULT);
    }
    let prio = i32::from_le_bytes(raw);
    let (sched_arc, target_creds) = match resolve_sched_target(process, pid) {
        Ok(pair) => pair,
        Err(err) => return errno(err),
    };
    let caller = process.credentials.lock().clone();
    if let Some(target_creds) = target_creds {
        let target = target_creds.lock().clone();
        if !can_modify_sched(&caller, &target) {
            return errno(EPERM);
        }
    }
    let mut sched = sched_arc.lock();
    if !valid_sched_priority(sched.policy, prio) {
        return errno(EINVAL);
    }
    if matches!(sched.policy, SCHED_FIFO | SCHED_RR)
        && !caller.capabilities.has_effective(CAP_SYS_NICE)
    {
        let rtprio = process.limit(Resource::Rtprio).current;
        if (prio as u64) > rtprio {
            return errno(EPERM);
        }
    }
    sched.priority = prio;
    0
}

/// `ioprio_set(which, who, ioprio)` (`block/ioprio.c`).
pub(super) fn ioprio_set<R: Resources>(process: &Process<R>, args: [u64; 6]) -> u64 {
    let which = args[0] as u32 as i32;
    let who = args[1] as u32 as i32;
    let raw_ioprio = args[2] as u32 as i32;
    if raw_ioprio < 0 || raw_ioprio > i32::from(u16::MAX) {
        return errno(EINVAL);
    }
    let ioprio = raw_ioprio as u16;
    let class = ioprio >> IOPRIO_CLASS_SHIFT;
    let data = ioprio & IOPRIO_PRIO_MASK;
    let caller = process.credentials.lock().clone();
    match class {
        IOPRIO_CLASS_NONE => {
            if data != 0 {
                return errno(EINVAL);
            }
        }
        IOPRIO_CLASS_RT => {
            if data >= IOPRIO_NR_LEVELS {
                return errno(EINVAL);
            }
            if !caller.capabilities.has_effective(CAP_SYS_NICE)
                && !caller.capabilities.has_effective(CAP_SYS_ADMIN)
            {
                return errno(EPERM);
            }
        }
        IOPRIO_CLASS_BE => {
            if data >= IOPRIO_NR_LEVELS {
                return errno(EINVAL);
            }
        }
        IOPRIO_CLASS_IDLE => {
            if data >= IOPRIO_NR_LEVELS {
                return errno(EINVAL);
            }
        }
        _ => return errno(EINVAL),
    }

    let targets: Vec<OptSchedTarget> = match which {
        IOPRIO_WHO_PROCESS => {
            if who < 0 {
                return errno(ESRCH);
            }
            match resolve_sched_target(process, who) {
                Ok(pair) => vec![pair],
                Err(err) => return errno(err),
            }
        }
        IOPRIO_WHO_PGRP => {
            if who < 0 {
                return errno(ESRCH);
            }
            let pgid = if who == 0 {
                process
                    .shared
                    .pids
                    .pgid(process.pid().get())
                    .unwrap_or_else(|| process.pid())
                    .get()
            } else {
                who as u32
            };
            process
                .shared
                .pids
                .sched_targets_for_pgrp(pgid)
                .into_iter()
                .map(|(s, c)| (s, Some(c)))
                .collect()
        }
        IOPRIO_WHO_USER => {
            if who < 0 {
                return errno(ESRCH);
            }
            let uid = if who == 0 {
                caller.user.real
            } else {
                who as u32
            };
            process
                .shared
                .pids
                .sched_targets_for_user(uid)
                .into_iter()
                .map(|(s, c)| (s, Some(c)))
                .collect()
        }
        _ => return errno(EINVAL),
    };

    if targets.is_empty() {
        return errno(ESRCH);
    }
    for (_, target_creds) in &targets {
        if let Some(target_creds) = target_creds {
            let target = target_creds.lock().clone();
            if !can_modify_sched(&caller, &target) {
                return errno(EPERM);
            }
        }
    }
    for (sched, _) in targets {
        sched.lock().ioprio = ioprio;
    }
    0
}

fn effective_ioprio(stored: u16, nice: i32) -> u16 {
    if (stored >> IOPRIO_CLASS_SHIFT) == IOPRIO_CLASS_NONE {
        // Linux `include/linux/ioprio.h` `task_nice_ioprio`: default BE level `(nice + 20) / 5`.
        let level = ((nice + 20) / 5).clamp(0, 7) as u16;
        (IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT) | level
    } else {
        stored
    }
}

/// `ioprio_get(which, who)` (`block/ioprio.c`).
pub(super) fn ioprio_get<R: Resources>(process: &Process<R>, args: [u64; 6]) -> u64 {
    let which = args[0] as u32 as i32;
    let who = args[1] as u32 as i32;
    let nice = process.shared.attributes.lock().nice;
    let targets: Vec<Arc<spin::Mutex<ThreadSchedState>>> = match which {
        IOPRIO_WHO_PROCESS => {
            if who < 0 {
                return errno(ESRCH);
            }
            match resolve_sched_target(process, who) {
                Ok((sched, _)) => vec![sched],
                Err(err) => return errno(err),
            }
        }
        IOPRIO_WHO_PGRP => {
            if who < 0 {
                return errno(ESRCH);
            }
            let pgid = if who == 0 {
                process
                    .shared
                    .pids
                    .pgid(process.pid().get())
                    .unwrap_or_else(|| process.pid())
                    .get()
            } else {
                who as u32
            };
            process
                .shared
                .pids
                .sched_targets_for_pgrp(pgid)
                .into_iter()
                .map(|(s, _)| s)
                .collect()
        }
        IOPRIO_WHO_USER => {
            if who < 0 {
                return errno(ESRCH);
            }
            let uid = if who == 0 {
                process.credentials.lock().user.real
            } else {
                who as u32
            };
            process
                .shared
                .pids
                .sched_targets_for_user(uid)
                .into_iter()
                .map(|(s, _)| s)
                .collect()
        }
        _ => return errno(EINVAL),
    };
    if targets.is_empty() {
        return errno(ESRCH);
    }
    let mut best: Option<u16> = None;
    for sched in targets {
        let val = effective_ioprio(sched.lock().ioprio, nice);
        best = Some(match best {
            Some(prev) => prev.min(val),
            None => val,
        });
    }
    u64::from(best.unwrap_or(0))
}

/// `nanosleep(req, rem)` (`kernel/time/hrtimer.c`).
pub(super) async fn nanosleep<M: UserMemory, O: Clock + System>(
    signals: &ThreadSignalSlot,
    args: [u64; 6],
    memory: &mut M,
    output: &O,
) -> u64 {
    clock_nanosleep(signals, [0, 0, args[0], args[1], 0, 0], memory, output).await
}

/// `clock_nanosleep(clockid, flags, req, rem)` (`kernel/time/posix-timers.c`).
///
/// Interrupted relative sleeps write the remaining time to `rem` (if non-null)
/// and return `-EINTR`; neither `nanosleep` nor `clock_nanosleep` is restarted
/// by `SA_RESTART` (`signal(7)`).
pub(super) async fn clock_nanosleep<M: UserMemory, O: Clock + System>(
    signals: &ThreadSignalSlot,
    args: [u64; 6],
    memory: &mut M,
    output: &O,
) -> u64 {
    enum SleepClock {
        Realtime,
        Monotonic,
    }
    let clock = match args[0] as u32 as i32 {
        0 | 11 => SleepClock::Realtime,
        1 | 2 | 7 => SleepClock::Monotonic,
        // `clock_thread`, `clock_monotonic_raw`, `clock_realtime_coarse`, and
        // `clock_monotonic_coarse` have `.nsleep = NULL` in Linux v6.12
        // (`kernel/time/posix-timers.c`, `kernel/time/posix-cpu-timers.c`), so
        // `clock_nanosleep` answers `EOPNOTSUPP`.
        3..=6 => return errno(EOPNOTSUPP),
        _ => return errno(EINVAL),
    };
    let mut bytes = [0u8; 16];
    if memory.read(args[2], &mut bytes).await.is_err() {
        return errno(EFAULT);
    }
    let sec = i64::from_le_bytes(bytes[..8].try_into().unwrap());
    let nsec = i64::from_le_bytes(bytes[8..].try_into().unwrap());
    if sec < 0 || !(0..NANOS_PER_SECOND as i64).contains(&nsec) {
        return errno(EINVAL);
    }
    let flags = args[1] as u32;
    if flags & !TIMER_ABSTIME != 0 {
        return errno(EINVAL);
    }
    let requested = (sec as u64)
        .saturating_mul(NANOS_PER_SECOND)
        .saturating_add(nsec as u64);
    let rem_ptr = args[3];
    if flags & TIMER_ABSTIME != 0 {
        let now = match clock {
            SleepClock::Realtime => output.realtime_nanos(),
            SleepClock::Monotonic => output.now_nanos(),
        };
        if requested > now {
            let deadline = output.now_nanos().saturating_add(requested - now);
            if matches!(
                signals.interruptible(output.sleep_until(deadline)).await,
                WaitOutcome::Interrupted
            ) {
                return errno(EINTR);
            }
        }
    } else if requested != 0 {
        let deadline = output.now_nanos().saturating_add(requested);
        if matches!(
            signals.interruptible(output.sleep_until(deadline)).await,
            WaitOutcome::Interrupted
        ) {
            if rem_ptr != 0 {
                let remaining = deadline.saturating_sub(output.now_nanos());
                let mut out = [0u8; 16];
                out[..8].copy_from_slice(&(remaining / NANOS_PER_SECOND).to_le_bytes());
                out[8..].copy_from_slice(&(remaining % NANOS_PER_SECOND).to_le_bytes());
                if memory.write(rem_ptr, &out).await.is_err() {
                    return errno(EFAULT);
                }
            }
            return errno(EINTR);
        }
    }
    0
}
