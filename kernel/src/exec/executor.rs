extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::cell::{Cell, UnsafeCell};
use core::future::Future;
use core::marker::PhantomData;
use core::mem::{ManuallyDrop, align_of, size_of};
use core::pin::Pin;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering, fence};
use core::task::{Context, Poll};

use async_task::{Builder, Task};
use crossbeam_utils::CachePadded;
use helios_hal::cpu::{Cpu, ProcessorId, current_processor};
use helios_hal::critical_section::LocalInterruptsMasked;
use helios_hal::numa::NodeId;
use helios_hal::watchdog::ProgressCounter;
use triomphe::Arc as NoWeakArc;

use crate::exec::freeze::FreezeBarrier;
use crate::exec::idle::{
    IDLE_POLL_GROW_START, IDLE_POLL_MAX, IdleOutcome, IdlePoller, IdleState, NoIdlePoller,
    ProcessorIdle,
};
use crate::exec::lifecycle::{OnlineSet, ProcessorControl, ProcessorLifecycles};
use crate::exec::ready::{
    GlobalPop, GlobalReadyQueue, ReadyLink, ReadyRunnable, ReadyShared, RunList,
};
use crate::exec::timer::{GUEST_TIME_SLICE, Timer, TimerBases};
use crate::instance::{InstanceHome, RegisteredInstance};
use crate::memory::{
    LocalMemory, Locality, NodeMemory, PerProcessor, UserMemoryPool, task_arena_bytes_for,
};

pub type JoinHandle<T> = Task<T, ReadyLink>;
pub const READY_BATCH_TASKS: usize = 1024;
/// How many runs the loop may make between two service points: Go's
/// `schedtick%61` global-queue check (`runtime/proc.go`, `findRunnable`),
/// the seed of Tokio's tuned global queue interval and its fixed
/// `event_interval` (tokio `runtime/builder.rs`, `new_multi_thread`).
/// The other bound is time: a service point is also due once one
/// [`GUEST_TIME_SLICE`] has passed since the last, because one run here
/// can be a whole guest slice, and Tokio's own interval is a time budget
/// (`TARGET_GLOBAL_QUEUE_INTERVAL`, tokio `runtime/scheduler/multi_thread/stats.rs`).
///
/// At a service point the loop fires the timer's expired sleeps and pops
/// its node's queue ahead of local work. A local task requeues itself
/// locally and cannot move to a node queue, so without a service
/// point a guest that yields every time slice would hold off both for
/// as long as it lives. A node-queue task queued while the local queue never
/// empties runs at the first service point after its push: within this
/// many runs, and no later than the first run boundary after one
/// [`GUEST_TIME_SLICE`] of clock time, plus one run per global pop that
/// met another processor's consumer lock. An expired sleep is fired at
/// the first service point at or after the moment the wheel counts it
/// due, under the same bound. The bound is measured in runs: the run in
/// progress is not preempted, so a kernel task that never yields is
/// outside this policy, and a guest is preempted by its slice.
const SERVICE_INTERVAL_RUNS: u32 = 61;
const TASK_ARENA_ALIGN: usize = 64;
/// Power-of-two block classes from the alignment granule (64 B) up to
/// the largest future the arena places (256 KiB).
const TASK_ARENA_CLASS_COUNT: usize = 13;
/// The largest block the arena serves, and the unit its two sub-arenas
/// are measured in.
///
/// Buddy merging never leaves the top block a piece was split out of,
/// so a sub-arena that is a whole number of top blocks is a boundary no
/// block can straddle and no merge can cross.
const TASK_ARENA_TOP_BYTES: usize = TASK_ARENA_ALIGN << (TASK_ARENA_CLASS_COUNT - 1);
/// Arena bytes only kernel-funded tasks may occupy.
///
/// Sized as one block of the largest class the arena serves, so the
/// kernel can always place a task of any size it spawns even when
/// instance-funded work has taken every byte it is allowed to take.
/// Without a reserve, user-mode load decides whether the kernel can
/// spawn, which is what made a spawn storm fatal.
const TASK_ARENA_KERNEL_RESERVE_BYTES: usize = TASK_ARENA_TOP_BYTES;
/// Empty-list and end-of-chain sentinel for block offsets.
const TASK_ARENA_BLOCK_NULL: usize = usize::MAX;

/// Which share of a processor's task arena a spawn draws from.
///
/// The distinction is ownership, not size: kernel-funded work is work
/// the kernel decided to do — its own tasks and the components it
/// provisions itself (system components, kernel plugins) — and running
/// out of arena for it is a kernel resource failure, which is fatal.
/// Instance-funded work is work a user-mode program asked for, and
/// running out of arena for it is a typed refusal handed back to that
/// program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskFunding {
    Kernel,
    Instance,
}

/// A task the executor refused to place because the instance share of
/// the arena is full.
///
/// Carries what a refusal has to say for itself: how much of the share
/// the spawn asked for and how many instance-funded tasks are already
/// live on this processor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "executor task arena instance share is full: {requested_bytes} bytes requested, {live_instance_tasks} instance tasks live in {share_bytes} bytes"
)]
pub struct TaskCapacityError {
    pub requested_bytes: usize,
    pub live_instance_tasks: usize,
    pub share_bytes: usize,
}

// A padded counter is one cache line by itself on every target, so a
// wake on one processor's counter can never invalidate another's.
const _: () = assert!(align_of::<CachePadded<AtomicUsize>>() >= 64);
const _: () = assert!(align_of::<CachePadded<ProcessorActivity>>() >= 64);
const _: () = assert!(size_of::<ProcessorActivity>() <= 64);

/// Execution phase recorded in [`ProcessorActivity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum ActivityPhase {
    /// Outside both task polling and `park_until_work` (before bring-up,
    /// between passes, or offline).
    Inactive = 0,
    /// Actively polling ready tasks inside `Executor::run_until_stalled_with_stats`.
    Busy = 1,
    /// Idle (haltpoll spinning or halted) inside `Executor::park_until_work`.
    Idle = 2,
}

impl ActivityPhase {
    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Inactive,
            1 => Self::Busy,
            2 => Self::Idle,
            _ => panic!("processor activity phase {value} was never published"),
        }
    }
}

/// Cumulative busy and idle tick totals read from one processor's
/// [`ProcessorActivity`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProcessorActivityTotals {
    pub(crate) busy_ticks: u64,
    pub(crate) idle_ticks: u64,
}

/// Converts a `(busy_ticks, idle_ticks)` span into permille (`0..=1000`).
pub(crate) fn busy_permille_from_ticks(busy_ticks: u64, idle_ticks: u64) -> u16 {
    let total = u128::from(busy_ticks) + u128::from(idle_ticks);
    if total == 0 {
        return 0;
    }
    ((u128::from(busy_ticks) * 1_000) / total).min(1_000) as u16
}

/// Per-processor busy and idle tick accounting, written only by the owning
/// processor and read lock-free by telemetry snapshots.
///
/// Lives in its own [`CachePadded`] block inside [`ProcessorQueues`] so
/// updates on one processor never invalidate another processor's line or
/// the owning processor's ready-queue and idle-handshake lines.
///
/// # Concurrency contract
///
/// Single writer (the owning processor's executor loop), multiple lock-free
/// readers ([`Self::snapshot`]). The owner updates the counters under an
/// even/odd sequence word (`seq`): odd marks a transition in progress, even
/// marks a consistent state. Readers retry until `seq` is even and unchanged
/// across an `Acquire` fence, then fold any in-flight `Busy` or `Idle` span
/// up to `now_ticks` so a snapshot taken mid-turn or mid-park sees live time.
struct ProcessorActivity {
    seq: AtomicU64,
    busy_ticks: AtomicU64,
    idle_ticks: AtomicU64,
    phase_started_at: AtomicU64,
    phase: AtomicU8,
}

impl ProcessorActivity {
    const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            busy_ticks: AtomicU64::new(0),
            idle_ticks: AtomicU64::new(0),
            phase_started_at: AtomicU64::new(0),
            phase: AtomicU8::new(ActivityPhase::Inactive as u8),
        }
    }

    #[inline]
    fn write_transition(&self, update: impl FnOnce(&Self)) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        update(self);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    #[inline]
    fn enter_busy(&self, now_ticks: u64) {
        self.write_transition(|this| {
            this.phase_started_at.store(now_ticks, Ordering::Relaxed);
            this.phase
                .store(ActivityPhase::Busy as u8, Ordering::Relaxed);
        });
    }

    #[inline]
    fn leave_busy(&self, now_ticks: u64) {
        self.write_transition(|this| {
            let started = this.phase_started_at.load(Ordering::Relaxed);
            let elapsed = now_ticks.saturating_sub(started);
            let total = this
                .busy_ticks
                .load(Ordering::Relaxed)
                .saturating_add(elapsed);
            this.busy_ticks.store(total, Ordering::Relaxed);
            this.phase
                .store(ActivityPhase::Inactive as u8, Ordering::Relaxed);
        });
    }

    #[inline]
    fn enter_idle(&self, now_ticks: u64) {
        self.write_transition(|this| {
            this.phase_started_at.store(now_ticks, Ordering::Relaxed);
            this.phase
                .store(ActivityPhase::Idle as u8, Ordering::Relaxed);
        });
    }

    #[inline]
    fn leave_idle(&self, now_ticks: u64) {
        self.write_transition(|this| {
            let started = this.phase_started_at.load(Ordering::Relaxed);
            let elapsed = now_ticks.saturating_sub(started);
            let total = this
                .idle_ticks
                .load(Ordering::Relaxed)
                .saturating_add(elapsed);
            this.idle_ticks.store(total, Ordering::Relaxed);
            this.phase
                .store(ActivityPhase::Inactive as u8, Ordering::Relaxed);
        });
    }

    /// Reads cumulative `(busy_ticks, idle_ticks)` as of `now_ticks`,
    /// folding in any currently active busy or idle span.
    fn snapshot(&self, now_ticks: u64) -> ProcessorActivityTotals {
        loop {
            let before = self.seq.load(Ordering::Acquire);
            if before & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let busy = self.busy_ticks.load(Ordering::Relaxed);
            let idle = self.idle_ticks.load(Ordering::Relaxed);
            let started = self.phase_started_at.load(Ordering::Relaxed);
            let phase = self.phase.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let after = self.seq.load(Ordering::Relaxed);
            if before == after {
                let in_flight = now_ticks.saturating_sub(started);
                return match ActivityPhase::from_u8(phase) {
                    ActivityPhase::Inactive => ProcessorActivityTotals {
                        busy_ticks: busy,
                        idle_ticks: idle,
                    },
                    ActivityPhase::Busy => ProcessorActivityTotals {
                        busy_ticks: busy.saturating_add(in_flight),
                        idle_ticks: idle,
                    },
                    ActivityPhase::Idle => ProcessorActivityTotals {
                        busy_ticks: busy,
                        idle_ticks: idle.saturating_add(in_flight),
                    },
                };
            }
        }
    }
}

/// RAII scope keeping [`ProcessorActivity`] in [`ActivityPhase::Busy`] for a
/// task-execution pass so unwinds in host tests cannot strand the phase.
struct BusyGuard<'a, CpuImpl: Cpu> {
    activity: &'a ProcessorActivity,
    cpu: &'a CpuImpl,
}

impl<'a, CpuImpl: Cpu> BusyGuard<'a, CpuImpl> {
    #[inline]
    fn enter(activity: &'a ProcessorActivity, cpu: &'a CpuImpl, now_ticks: u64) -> Self {
        activity.enter_busy(now_ticks);
        Self { activity, cpu }
    }

    #[inline]
    fn finish(self, now_ticks: u64) {
        let this = ManuallyDrop::new(self);
        this.activity.leave_busy(now_ticks);
    }
}

impl<CpuImpl: Cpu> Drop for BusyGuard<'_, CpuImpl> {
    fn drop(&mut self) {
        self.activity.leave_busy(self.cpu.now().ticks());
    }
}

/// RAII scope keeping [`ProcessorActivity`] in [`ActivityPhase::Idle`] for a
/// `park_until_work` call so unwinds in host tests cannot strand the phase.
struct IdleGuard<'a, CpuImpl: Cpu> {
    activity: &'a ProcessorActivity,
    cpu: &'a CpuImpl,
}

impl<'a, CpuImpl: Cpu> IdleGuard<'a, CpuImpl> {
    #[inline]
    fn enter(activity: &'a ProcessorActivity, cpu: &'a CpuImpl, now_ticks: u64) -> Self {
        activity.enter_idle(now_ticks);
        Self { activity, cpu }
    }

    #[inline]
    fn finish(self, now_ticks: u64) {
        let this = ManuallyDrop::new(self);
        this.activity.leave_idle(now_ticks);
    }
}

impl<CpuImpl: Cpu> Drop for IdleGuard<'_, CpuImpl> {
    fn drop(&mut self) {
        self.activity.leave_idle(self.cpu.now().ticks());
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ProcessorBusyBaseline {
    busy_ticks: u64,
    idle_ticks: u64,
    initialized: bool,
}

/// Computes per-processor `busy-permille` (`0..=1000`) over consecutive
/// sampling windows from cumulative [`ProcessorActivityTotals`].
///
/// The first sample for a processor uses its cumulative totals so a single
/// one-shot query after work reports real utilization; every subsequent sample
/// reports utilization over the interval since the previous sample.
pub(crate) struct ProcessorBusySampler {
    baselines: Vec<ProcessorBusyBaseline>,
}

impl ProcessorBusySampler {
    pub(crate) fn new(processor_count: usize) -> Self {
        Self {
            baselines: alloc::vec![ProcessorBusyBaseline::default(); processor_count],
        }
    }

    pub(crate) fn sample(&mut self, totals: &[ProcessorActivityTotals]) -> Vec<u16> {
        let mut permille = Vec::with_capacity(self.baselines.len());
        for (id, baseline) in self.baselines.iter_mut().enumerate() {
            let current = totals.get(id).copied().unwrap_or_default();
            let busy = if baseline.initialized {
                let delta_busy = current.busy_ticks.saturating_sub(baseline.busy_ticks);
                let delta_idle = current.idle_ticks.saturating_sub(baseline.idle_ticks);
                busy_permille_from_ticks(delta_busy, delta_idle)
            } else {
                baseline.initialized = true;
                busy_permille_from_ticks(current.busy_ticks, current.idle_ticks)
            };
            baseline.busy_ticks = current.busy_ticks;
            baseline.idle_ticks = current.idle_ticks;
            permille.push(busy);
        }
        permille
    }
}

/// A core-pinned spawn could not be placed because the target processor was
/// offline (or outside the platform's possible processors).
///
/// Carries the rejected future back to the caller so it can re-route onto
/// another online processor without re-allocating or reconstructing state.
#[derive(thiserror::Error)]
#[error("processor {} is offline and cannot accept core-pinned tasks", .processor.id())]
pub struct PinnedSpawnError<Fut> {
    pub processor: ProcessorId,
    pub future: Fut,
}

impl<Fut> core::fmt::Debug for PinnedSpawnError<Fut> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PinnedSpawnError")
            .field("processor", &self.processor)
            .finish_non_exhaustive()
    }
}

/// The queues and counters every processor's executor shares.
///
/// The ready queues are intrusive lists linked through the tasks'
/// own headers, so none has a capacity; their contract is in the
/// `ready` module docs.
///
/// # Concurrency contract
///
/// Every push is lock-free, from any processor and any context. A
/// processor's local queue is pushed by any processor that wakes a
/// local task it owns and popped by the owner alone, which takes the
/// whole inbox into its private [`RunList`] (`Executor::local_run`). A
/// node's queue ([`NodeQueue`]) is pushed by whichever processor
/// schedules a global task whose home is that node, and popped by every
/// processor through its consumer `try_lock`, which never spins: its
/// own node's processors drain it right after their local queue, and
/// every other processor steals from it once its local queue and its
/// own node's queue are both empty, in its node's
/// [`Locality::scheduling_order`]. A pop that loses the `try_lock` moves
/// on to the next queue, and the queue's count stays raised, so the
/// idle handshake re-tests it and never parks on queued work. A wake
/// fans out to at most one other processor per push
/// (`ExecutorGroup::wake_one_processor_for`), and only to a processor
/// in the online set. `locality` is immutable.
///
/// A processor that goes offline leaves its node's queue behind: the
/// node's other online processors drain it as their own, and every
/// other processor steals from it, so a node whose processors are all
/// offline still has its tasks run. Its local queue is empty when it
/// leaves (`Executor::take_offline`).
///
/// Cache-line contract: each processor's [`ReadyShared`] (inbox head
/// and ready count) is written by whichever processor wakes a task it
/// owns and by the owner's take-all and decrement, and the count is
/// polled by the owner on every run-loop pass, so it sits on its own
/// line inside the processor's block. Each node's queue pads its
/// [`ReadyShared`], written by every processor that pushes to the node
/// and read by every processor on every park test, its consumer lock,
/// written by the processor that wins the `try_lock`, and its wake
/// cursor, written by every push to the node that wakes a processor,
/// onto lines of their own. Without that padding a push to one node
/// would invalidate the lines another node's processors poll, and the
/// `Box` pointers every scheduler dereferences.
///
/// A machine with one node has one node queue, which is exactly the
/// single machine-wide queue every processor drained before nodes
/// existed.
///
/// Every per-processor table is sized to the possible set
/// ([`Cpu::processor_count`], which the NUMA description's processor
/// count equals) once and never resized: a processor that goes offline
/// keeps its slot, and one that comes back finds it, on the node the
/// description put it on.
/// Copyable handle to the queues, idle state, lifecycle, freeze barrier,
/// and timer bases every processor's executor shares.
///
/// Constructed once on a machine's bootstrap path with
/// [`ExecutorGroup::new`] and passed explicitly to each processor's
/// [`Executor`]; there is no process-wide static.
#[derive(Clone, Copy)]
pub struct ExecutorGroup {
    inner: &'static ExecutorGroupInner,
}

struct ExecutorGroupInner {
    /// One block per processor, in memory of the processor's node.
    processors: PerProcessor<ProcessorQueues>,
    /// Index: [`NodeId`]. Every field of a [`NodeQueue`] is padded, so
    /// no two nodes' queues share a line.
    nodes: Box<[NodeQueue]>,
    locality: &'static Locality,
    /// The words a freeze shares, read by every processor at every
    /// scheduler boundary. The contract is in `freeze`'s module docs.
    freeze: FreezeBarrier,
    /// The kernel's online set. Written only by a processor joining or
    /// leaving it, read by every cross-processor wake.
    online: CachePadded<OnlineSet>,
    /// Number of processors currently in [`IdleState::Parked`]. Written
    /// when a processor enters or leaves `Parked` and when a sender
    /// claims a wake (`Parked -> Waking`); read lock-free on every global
    /// push so busy machines skip candidate scanning in one load.
    parked_count: CachePadded<AtomicUsize>,
    /// Each processor's lifecycle cell and the lock that serialises
    /// transitions; see `lifecycle`.
    lifecycle: ProcessorLifecycles,
    /// Each processor's timer base; see `timer`.
    timer_bases: TimerBases,
}

/// RAII scope that restores a processor's [`IdleState`] and the group's
/// `parked_count` on every exit from the parked section of
/// `Executor::park_until_work`, including test unwinds.
struct ParkGuard {
    group: ExecutorGroup,
    processor: ProcessorId,
}

impl Drop for ParkGuard {
    fn drop(&mut self) {
        self.group.leave_park(self.processor);
    }
}

/// What belongs to one processor: its local queue's shared half, its
/// idle state, its busy/idle tick accounting, its task arena and its count of
/// live local tasks.
///
/// `shared` (the inbox head and the count of tasks queued locally) is
/// written by whichever processor wakes a local task the owner holds,
/// and by the owner's take-all and decrement; the owner polls the count
/// on every run-loop pass, so it has a line of its own. The list the
/// owner takes the inbox into is the owner's `Executor::local_run`, not
/// shared state. `idle` is written only by the owner on its way into
/// and out of idle and read by every processor that queues work for it;
/// the wake handshake it serves is in `idle`'s module docs. `activity` is
/// written only by the owner on run-loop and park transitions and read
/// lock-free by telemetry snapshots, so it sits on its own cache line away
/// from the hot wake lines. The arena's
/// header is the one shared allocation every future placed in it keeps
/// a reference to; its bytes are in the owner's node's memory.
/// `local_live` counts the local and core-pinned tasks whose future is still
/// alive on this processor. It is incremented by the owner (`spawn_local`) or
/// by a caller pinning work to this processor (`try_spawn_on`, participating
/// in the `SeqCst` handshake with `OnlineSet`), decremented on `Drop`, and read
/// by the owner's offline step, which refuses to stop a processor that still
/// has work pinned to it; it shares the arena pointer's line.
struct ProcessorQueues {
    shared: CachePadded<ReadyShared>,
    idle: CachePadded<ProcessorIdle>,
    activity: CachePadded<ProcessorActivity>,
    task_arena: NoWeakArc<TaskArena>,
    local_live: AtomicUsize,
}

/// One node's queue of global tasks whose home is that node.
///
/// The queue's shared half (inbox head and ready count) and
/// `wake_cursor` are written by every processor that schedules such a
/// task; the queue's consumer half by whichever processor pops it; see
/// [`ExecutorGroup`] for who pops when. The ready count is incremented
/// before the push and decremented once the task is out of the queue,
/// so a zero there means the queue is empty; it is the sender half of
/// the idle handshake for the node's tasks.
struct NodeQueue {
    queue: GlobalReadyQueue,
    /// Which of the node's processors the next push considers waking.
    wake_cursor: CachePadded<AtomicUsize>,
}

/// Where a global task is queued: the node whose [`NodeQueue`] every
/// schedule of it pushes to.
///
/// Variation is through this trait rather than an enum: a kernel task's
/// home is fixed when it is spawned ([`FixedHome`]); an instance's task
/// follows its instance's home (`crate::instance::InstanceHome`). The
/// home is read on every schedule, from whichever processor woke the
/// task, so `node` answers without a lock.
pub(crate) trait TaskHome: Send + Sync + 'static {
    fn node(&self, locality: &Locality) -> NodeId;
}

/// A kernel task's home: the node of the processor that spawned it, for
/// the life of the task. A kernel task stays near where it was created
/// instead of drifting with whichever processor last woke it.
#[derive(Clone, Copy)]
struct FixedHome(NodeId);

impl TaskHome for FixedHome {
    fn node(&self, _: &Locality) -> NodeId {
        self.0
    }
}

/// Per-processor buddy arena for task futures.
///
/// # Concurrency contract
///
/// The arena belongs to one processor. A spawn is served by the arena
/// of the processor it is running on — [`current_processor`] picks
/// it, because a [`Spawner`] travels with the task that holds it — so
/// every allocation, split, merge and free-list mutation happens on the
/// owning processor. The metadata is single-owner and plain: no lock,
/// no atomic and no critical section stands on the spawn path. Nothing
/// re-enters an allocation from underneath one, either: an interrupt
/// handler notifies and queues, and a device handler holds no spawner.
///
/// A task does not end where it started. A global task spawned on one
/// processor is finished and dropped on whichever processor ran it
/// last, so a free cannot touch the metadata; it publishes the block on
/// a lock-free MPSC stack instead, and the owner drains that stack and
/// merges everything on it at the start of its next allocation. Local
/// and remote frees take the same path because the drop site cannot
/// name the processor it runs on — a future would have to carry a
/// `Cpu`, which is a clone and a drop of a refcounted backend handle on
/// every spawn — so "local" here means only that the push happened to
/// be uncontended.
///
/// The push is a CAS on the head with the link written into the freed
/// block itself; the drain is one swap of the whole chain. Neither
/// needs an ABA tag: a stack whose consumer never pops a single node
/// has no pop for ABA to race with.
///
/// The two halves sit on different cache lines, because different
/// processors write them: the buddy trees are the owner's, and the free
/// stack and the live counts belong to whichever processor a task ends
/// on. Without that padding every task ending anywhere in the machine
/// would invalidate the line its owner allocates out of, which is the
/// whole spawn hot path.
///
/// # Fungible bytes
///
/// Blocks are buddy-split and buddy-merged over the arena's 64-byte
/// granules, so freed bytes are fungible across size classes: a
/// returned 8 KiB block serves thirty-two 256-byte spawns, and two free
/// buddies merge back into the block they came from. That is #142.
/// Before it, each power-of-two class had its own free list and a bump
/// pointer that never rewound, so a class whose list was empty could
/// not be served while the rest of the arena sat free.
///
/// # The two sub-arenas
///
/// The kernel reserve is a sub-arena with its own buddy tree, so a
/// block that came from the reserve — and every piece it is split into
/// — stays a reserve block for the life of the kernel, and an instance
/// share that is full can never take from it. Instance-funded spawns
/// are served from the share and refused with a
/// [`TaskCapacityError`] when it is full. Kernel-funded spawns take the
/// share first and fall back to the reserve, so kernel work does not
/// pin reserve bytes while the share can serve it.
struct TaskArena {
    /// Fixed when the arena is built and never written again.
    bytes: ArenaBytes,
    /// Where the kernel reserve starts, which is also how many bytes
    /// instance-funded tasks may hold. Fixed at construction.
    share_bytes: usize,
    /// Written by the owning processor and by nothing else: the buddy
    /// trees and their free lists. On a cache line of its own, so a
    /// task ending on another processor cannot invalidate the line the
    /// owner allocates out of.
    regions: CachePadded<UnsafeCell<[BuddyRegion; BLOCK_REGION_COUNT]>>,
    /// Written by whichever processor a task placed here ends on, which
    /// is any of them. On a cache line of its own for the same reason,
    /// and its three cells share that line because a release writes all
    /// three and so does an allocation.
    shared: CachePadded<SharedCells>,
}

/// The arena cells any processor writes.
struct SharedCells {
    /// Head of the MPSC stack of freed blocks the owner has not merged
    /// yet, or [`TASK_ARENA_BLOCK_NULL`]. Pushed by the processor the
    /// task ended on, drained by the owner.
    remote_free: AtomicUsize,
    active: AtomicUsize,
    instance_active: AtomicUsize,
}

/// Which side of the instance/kernel split a block sits on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockRegion {
    /// Below the kernel reserve: either funding may hold it.
    Instance = 0,
    /// The kernel reserve: kernel-funded tasks only.
    KernelReserve = 1,
}

const BLOCK_REGION_COUNT: usize = 2;

/// The arena's backing bytes, carved at boot from the memory of the node
/// the owning processor is on and never returned: the arena lives as
/// long as the machine, like the group that holds it.
///
/// There is no compile-time array behind an arena any more: how many
/// tasks a processor can hold is a property of the machine's memory,
/// and [`helios_kernel::task_arena_bytes_for`](crate::task_arena_bytes_for)
/// states it.
struct ArenaBytes {
    ptr: NonNull<u8>,
}

/// The header a block carries while it sits on one of its region's free
/// lists, written into the block's own bytes.
///
/// The lists are doubly linked because a merge removes a buddy from the
/// middle of one.
#[derive(Clone, Copy)]
#[repr(C)]
struct FreeNode {
    next: usize,
    prev: usize,
}

/// The header a freed block carries while it waits on the arena's MPSC
/// stack for the owner to drain it.
///
/// The class travels with the block because the owner has no other
/// record of how big it was; the arena keeps no side table of live
/// blocks.
#[derive(Clone, Copy)]
#[repr(C)]
struct RemoteFreeNode {
    next: usize,
    class: usize,
}

/// One buddy tree over a contiguous, top-block-aligned span of the
/// arena.
struct BuddyRegion {
    base: NonNull<u8>,
    start: usize,
    len: usize,
    /// Head of each class's free list, or [`TASK_ARENA_BLOCK_NULL`].
    free_heads: [usize; TASK_ARENA_CLASS_COUNT],
    /// One bit per block per class, set while that block is free and on
    /// its class's list. Whether a buddy is free is the one question a
    /// merge asks that the lists cannot answer in constant time.
    free_bits: Box<[u64]>,
    class_bit_base: [usize; TASK_ARENA_CLASS_COUNT],
}

struct ArenaFuture<Fut> {
    ptr: NonNull<Fut>,
    class: usize,
    funding: TaskFunding,
    arena: NoWeakArc<TaskArena>,
}

// SAFETY: every mutation of the owner-only metadata happens on the
// owning processor, and everything reachable from another processor —
// the remote-free stack and the two counters — is atomic.
unsafe impl Sync for TaskArena {}
// SAFETY: the arena owns its backing bytes and `regions` (mutated only by the
// owner); moving it between threads transfers ownership cleanly.
unsafe impl Send for TaskArena {}
// SAFETY: `ArenaFuture<Fut>` owns a `Fut` in the `TaskArena` (`TaskArena: Send + Sync`
// via `NoWeakArc`), so moving `ArenaFuture<Fut>` when `Fut: Send` is safe.
unsafe impl<Fut: Send> Send for ArenaFuture<Fut> {}

impl ArenaBytes {
    /// `len` bytes carved from the node `local` is on.
    fn carve<Source: NodeMemory>(len: usize, local: &LocalMemory<'_, Source>) -> Self {
        let layout = Layout::from_size_align(len, TASK_ARENA_ALIGN)
            .unwrap_or_else(|error| panic!("a task arena of {len} bytes has no layout: {error}"));
        Self {
            ptr: local.carve(layout),
        }
    }

    fn ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }
}

impl BuddyRegion {
    /// A tree over `start..start + len`, every top block of it free.
    fn new(base: NonNull<u8>, start: usize, len: usize) -> Self {
        assert!(
            len != 0 && len.is_multiple_of(TASK_ARENA_TOP_BYTES),
            "a task arena region of {len} bytes is not a whole number of {TASK_ARENA_TOP_BYTES}-byte top blocks"
        );
        let mut class_bit_base = [0; TASK_ARENA_CLASS_COUNT];
        let mut bits = 0;
        for (class, base_bit) in class_bit_base.iter_mut().enumerate() {
            *base_bit = bits;
            bits += len / TaskArena::class_bytes(class);
        }
        let free_bits = alloc::vec![0_u64; bits.div_ceil(u64::BITS as usize)];
        let mut region = Self {
            base,
            start,
            len,
            free_heads: [TASK_ARENA_BLOCK_NULL; TASK_ARENA_CLASS_COUNT],
            free_bits: free_bits.into_boxed_slice(),
            class_bit_base,
        };
        for offset in (start..start + len).step_by(TASK_ARENA_TOP_BYTES) {
            region.push_free(offset, TASK_ARENA_CLASS_COUNT - 1);
        }
        region
    }

    /// A block of `class`, split out of the smallest free block that
    /// can hold one, or `None` when this region has none.
    fn allocate(&mut self, class: usize) -> Option<usize> {
        let source = (class..TASK_ARENA_CLASS_COUNT)
            .find(|candidate| self.free_heads[*candidate] != TASK_ARENA_BLOCK_NULL)?;
        let offset = self.pop_free(source);
        for split in (class..source).rev() {
            self.push_free(offset + TaskArena::class_bytes(split), split);
        }
        Some(offset)
    }

    /// Returns a block, merging it with its buddy for as long as the
    /// buddy is free. Merging stops at the top class, so a merged block
    /// never leaves the top block it was split out of.
    fn free(&mut self, offset: usize, class: usize) {
        assert!(
            class < TASK_ARENA_CLASS_COUNT,
            "task arena block class {class} does not exist"
        );
        assert!(
            offset >= self.start
                && offset + TaskArena::class_bytes(class) <= self.start + self.len
                && (offset - self.start).is_multiple_of(TaskArena::class_bytes(class)),
            "task arena block at {offset} is not a class-{class} block of this region"
        );
        let mut offset = offset;
        let mut class = class;
        while class + 1 < TASK_ARENA_CLASS_COUNT {
            let buddy = self.buddy_of(offset, class);
            if !self.is_free(buddy, class) {
                break;
            }
            self.remove_free(buddy, class);
            offset = offset.min(buddy);
            class += 1;
        }
        self.push_free(offset, class);
    }

    /// The block `offset` merges with at `class`: its sibling under the
    /// same parent, which is always inside the same top block.
    const fn buddy_of(&self, offset: usize, class: usize) -> usize {
        let size = TaskArena::class_bytes(class);
        self.start + (((offset - self.start) / size) ^ 1) * size
    }

    fn bit_index(&self, offset: usize, class: usize) -> usize {
        self.class_bit_base[class] + (offset - self.start) / TaskArena::class_bytes(class)
    }

    fn is_free(&self, offset: usize, class: usize) -> bool {
        let bit = self.bit_index(offset, class);
        self.free_bits[bit / u64::BITS as usize] & (1 << (bit % u64::BITS as usize)) != 0
    }

    fn set_free(&mut self, offset: usize, class: usize, free: bool) {
        let bit = self.bit_index(offset, class);
        let mask = 1 << (bit % u64::BITS as usize);
        let word = &mut self.free_bits[bit / u64::BITS as usize];
        if free {
            *word |= mask;
        } else {
            *word &= !mask;
        }
    }

    /// The list header inside a free block. Every class is at least one
    /// 64-byte granule, so the header always fits, and every block is
    /// granule-aligned, so it is aligned.
    fn node(&self, offset: usize) -> *mut FreeNode {
        // SAFETY: `offset` is inside the arena, which is one allocation.
        unsafe { self.base.as_ptr().add(offset).cast::<FreeNode>() }
    }

    fn push_free(&mut self, offset: usize, class: usize) {
        let head = self.free_heads[class];
        // SAFETY: `offset` is a free block inside this arena, and the owner is
        // the only writer of its `FreeNode` header.
        unsafe {
            self.node(offset).write(FreeNode {
                next: head,
                prev: TASK_ARENA_BLOCK_NULL,
            });
        }
        if head != TASK_ARENA_BLOCK_NULL {
            // SAFETY: `head` is the current free-list head in this region, so
            // it is free and its `FreeNode` header is the owner's to write.
            unsafe {
                (*self.node(head)).prev = offset;
            }
        }
        self.free_heads[class] = offset;
        self.set_free(offset, class, true);
    }

    fn pop_free(&mut self, class: usize) -> usize {
        let offset = self.free_heads[class];
        assert!(
            offset != TASK_ARENA_BLOCK_NULL,
            "task arena class {class} was popped while empty"
        );
        self.remove_free(offset, class);
        offset
    }

    fn remove_free(&mut self, offset: usize, class: usize) {
        // SAFETY: the block is on this class's list, so its header is
        // the one this region wrote.
        let node = unsafe { self.node(offset).read() };
        if node.prev == TASK_ARENA_BLOCK_NULL {
            self.free_heads[class] = node.next;
        } else {
            // SAFETY: as above, for the block before this one.
            unsafe {
                (*self.node(node.prev)).next = node.next;
            }
        }
        if node.next != TASK_ARENA_BLOCK_NULL {
            // SAFETY: as above, for the block after this one.
            unsafe {
                (*self.node(node.next)).prev = node.prev;
            }
        }
        self.set_free(offset, class, false);
    }
}

/// One processor's task arena on a machine of `usable_bytes`.
///
/// The boot memory plan states the share
/// ([`task_arena_bytes_for`](crate::memory::task_arena_bytes_for)); the
/// executor rounds it down to whole top blocks, because a sub-arena
/// boundary has to be one no block can straddle.
pub(crate) fn task_arena_bytes(usable_bytes: usize) -> usize {
    task_arena_bytes_for(usable_bytes) / TASK_ARENA_TOP_BYTES * TASK_ARENA_TOP_BYTES
}

impl TaskArena {
    /// An arena of `arena_bytes`, rounded down to whole top blocks, in
    /// its shared allocation.
    ///
    /// The size comes from the boot memory plan, so a processor's task
    /// capacity moves with the machine's memory (#159).
    fn new_shared<Source: NodeMemory>(
        arena_bytes: usize,
        local: &LocalMemory<'_, Source>,
    ) -> NoWeakArc<Self> {
        let total_bytes = arena_bytes / TASK_ARENA_TOP_BYTES * TASK_ARENA_TOP_BYTES;
        assert!(
            total_bytes >= TASK_ARENA_KERNEL_RESERVE_BYTES + TASK_ARENA_TOP_BYTES,
            "a task arena of {arena_bytes} bytes cannot hold the kernel reserve and a share"
        );
        let share_bytes = total_bytes - TASK_ARENA_KERNEL_RESERVE_BYTES;
        let bytes = ArenaBytes::carve(total_bytes, local);
        let base = bytes.ptr;
        NoWeakArc::new(Self {
            regions: CachePadded::new(UnsafeCell::new([
                BuddyRegion::new(base, 0, share_bytes),
                BuddyRegion::new(base, share_bytes, TASK_ARENA_KERNEL_RESERVE_BYTES),
            ])),
            bytes,
            share_bytes,
            shared: CachePadded::new(SharedCells {
                remote_free: AtomicUsize::new(TASK_ARENA_BLOCK_NULL),
                active: AtomicUsize::new(0),
                instance_active: AtomicUsize::new(0),
            }),
        })
    }

    /// Bytes a block of `class` occupies: `64 << class`.
    const fn class_bytes(class: usize) -> usize {
        TASK_ARENA_ALIGN << class
    }

    /// Smallest class whose block fits `size` bytes; panics when the
    /// future exceeds the largest class the arena serves.
    fn block_class(size: usize) -> usize {
        let block = size.max(1).next_power_of_two().max(TASK_ARENA_ALIGN);
        let class = block.trailing_zeros() as usize - TASK_ARENA_ALIGN.trailing_zeros() as usize;
        assert!(
            class < TASK_ARENA_CLASS_COUNT,
            "task future of {size} bytes exceeds the largest executor arena block"
        );
        class
    }

    /// Places a kernel-funded task. Exhaustion here is a kernel
    /// resource failure and stays fatal.
    fn allocate_kernel<Fut>(arena: &NoWeakArc<Self>, future: Fut) -> ArenaFuture<Fut> {
        Self::allocate(arena, future, TaskFunding::Kernel).unwrap_or_else(|_| {
            panic!(
                "executor task arena exhausted: {} live tasks",
                arena.shared.active.load(Ordering::Acquire)
            )
        })
    }

    /// Places an instance-funded task, or refuses it when the instance
    /// share of the arena is full. The future is dropped on refusal;
    /// the caller reports the refusal to the instance that asked for
    /// the task.
    fn allocate_instance<Fut>(
        arena: &NoWeakArc<Self>,
        future: Fut,
    ) -> Result<ArenaFuture<Fut>, TaskCapacityError> {
        Self::allocate(arena, future, TaskFunding::Instance)
    }

    fn allocate<Fut>(
        arena: &NoWeakArc<Self>,
        future: Fut,
        funding: TaskFunding,
    ) -> Result<ArenaFuture<Fut>, TaskCapacityError> {
        let size = size_of::<Fut>();
        let align = align_of::<Fut>().max(1);
        assert!(
            align <= TASK_ARENA_ALIGN,
            "future alignment exceeds executor task arena alignment"
        );
        let class = Self::block_class(size);
        let Some(start) = arena.take_block(class, funding) else {
            return Err(TaskCapacityError {
                requested_bytes: Self::class_bytes(class),
                live_instance_tasks: arena.shared.instance_active.load(Ordering::Acquire),
                share_bytes: arena.share_bytes,
            });
        };
        arena.shared.active.fetch_add(1, Ordering::AcqRel);
        if funding == TaskFunding::Instance {
            arena.shared.instance_active.fetch_add(1, Ordering::AcqRel);
        }
        // SAFETY: the block is this task's until it is released, and `start`
        // is inside the arena's single allocation.
        let ptr = unsafe { arena.bytes.ptr().add(start) }.cast::<Fut>();
        // SAFETY: `ptr` is properly aligned (`align <= TASK_ARENA_ALIGN`) and
        // points to `class_bytes(class) >= size_of::<Fut>()` uninitialized,
        // exclusively owned bytes.
        unsafe {
            ptr.write(future);
        }
        Ok(ArenaFuture {
            ptr: NonNull::new(ptr).expect("task arena pointer was null"),
            class,
            funding,
            arena: arena.clone(),
        })
    }

    /// Finds a block of `class` this funding may hold, after merging
    /// back everything freed since the last allocation.
    ///
    /// Kernel-funded work takes the share first and the reserve only
    /// when the share cannot serve it, so the reserve stays whole for
    /// the spawn that has nowhere else to go.
    fn take_block(&self, class: usize, funding: TaskFunding) -> Option<usize> {
        // SAFETY: allocation runs on the processor this arena belongs
        // to, and that processor is the only writer of the metadata.
        let regions = unsafe { &mut *self.regions.get() };
        self.drain_remote_frees(regions);
        let share = &mut regions[BlockRegion::Instance as usize];
        match funding {
            TaskFunding::Instance => share.allocate(class),
            TaskFunding::Kernel => share
                .allocate(class)
                .or_else(|| regions[BlockRegion::KernelReserve as usize].allocate(class)),
        }
    }

    /// Merges every block freed since the last allocation back into the
    /// region it came from.
    fn drain_remote_frees(&self, regions: &mut [BuddyRegion; BLOCK_REGION_COUNT]) {
        let mut cursor = self
            .shared
            .remote_free
            .swap(TASK_ARENA_BLOCK_NULL, Ordering::Acquire);
        while cursor != TASK_ARENA_BLOCK_NULL {
            // SAFETY: `cursor` is a valid block offset within this arena's single allocation.
            let node_ptr = unsafe { self.bytes.ptr().add(cursor) }.cast::<RemoteFreeNode>();
            // SAFETY: the block is free and carries the header its
            // release wrote; the `Acquire` swap published those writes.
            let node = unsafe { node_ptr.read() };
            regions[self.region_of(cursor) as usize].free(cursor, node.class);
            cursor = node.next;
        }
    }

    /// The region a block belongs to, which its address decides. The
    /// two regions are whole numbers of top blocks and merging never
    /// crosses a top block, so no block ever straddles the boundary.
    const fn region_of(&self, offset: usize) -> BlockRegion {
        if offset < self.share_bytes {
            BlockRegion::Instance
        } else {
            BlockRegion::KernelReserve
        }
    }

    /// Publishes a dropped block on the arena's free stack, from
    /// whichever processor the task ended on.
    fn release(&self, block_offset: usize, class: usize, funding: TaskFunding) {
        // SAFETY: the future has been dropped, so the block's bytes are
        // the arena's again and this is their only writer until the CAS
        // below publishes them.
        let node = unsafe { self.bytes.ptr().add(block_offset).cast::<RemoteFreeNode>() };
        let mut head = self.shared.remote_free.load(Ordering::Relaxed);
        loop {
            // SAFETY: as above.
            unsafe {
                node.write(RemoteFreeNode { next: head, class });
            }
            match self.shared.remote_free.compare_exchange_weak(
                head,
                block_offset,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(current) => head = current,
            }
        }
        if funding == TaskFunding::Instance {
            let previous = self.shared.instance_active.fetch_sub(1, Ordering::AcqRel);
            assert!(previous != 0, "task arena instance task count underflowed");
        }
        let previous = self.shared.active.fetch_sub(1, Ordering::AcqRel);
        assert!(previous != 0, "task arena active count underflowed");
    }
}

impl<Fut> Future for ArenaFuture<Fut>
where
    Fut: Future,
{
    type Output = Fut::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `ArenaFuture` is structurally pinned: moving `self` is
        // forbidden once pinned, and `ptr` is never moved out of its block.
        let this = unsafe { self.get_unchecked_mut() };
        // SAFETY: `this.ptr` points to an initialized `Fut` owned exclusively
        // by this `ArenaFuture` until `Drop`.
        let future = unsafe { &mut *this.ptr.as_ptr() };
        // SAFETY: `this.ptr` lives at a stable address in the task arena and
        // is dropped in place before the block is released.
        let pinned = unsafe { Pin::new_unchecked(future) };
        pinned.poll(cx)
    }
}

impl<Fut> Drop for ArenaFuture<Fut> {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` points to a live, initialized `Fut` owned
        // exclusively by this `ArenaFuture`, dropped once here before release.
        unsafe {
            ptr::drop_in_place(self.ptr.as_ptr());
        }
        let offset = self.ptr.as_ptr() as usize - self.arena.bytes.ptr() as usize;
        self.arena.release(offset, self.class, self.funding);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProgressMode {
    Counted,
    Silent,
}

/// Join handle for a task that is constrained to the spawning processor.
///
/// The marker makes the handle `!Send` and `!Sync`, which prevents accidental
/// migration of a local task to a different processor through the type system.
#[must_use = "tasks get canceled when dropped, use `.detach()` to run them in the background"]
pub struct LocalJoinHandle<T> {
    task: Task<T, ReadyLink>,
    _not_send_or_sync: PhantomData<*mut ()>,
}

/// Processor-independent handle for spawning tasks onto an [`ExecutorGroup`].
///
/// `Spawner` is `Clone + Send` and travels freely with global tasks across
/// processors. Local spawns (`spawn_local`, `spawn_local_detached`,
/// `spawn_local_silent`) always target [`current_processor`], so a `!Send`
/// future is guaranteed to be polled and dropped only on the processor that
/// created it.
#[derive(Clone)]
pub struct Spawner<CpuImpl: Cpu + Clone> {
    group: ExecutorGroup,
    cpu: CpuImpl,
    progress: ProgressCounter,
}

/// One processor's run loop.
///
/// `Executor` is `!Send` and `!Sync` (`_not_send_or_sync`) and may only be
/// constructed and driven on `owner_processor`. That invariant, paired with
/// `spawn_local` always targeting [`current_processor`] and [`LocalJoinHandle`]
/// being `!Send + !Sync`, guarantees that `!Send` futures spawned locally are
/// only ever polled and dropped on the processor that created them.
pub struct Executor {
    group: ExecutorGroup,
    owner_processor: ProcessorId,
    /// The owner's node, whose queue this executor drains right after
    /// its local one. Fixed by the NUMA description, so a processor
    /// that goes offline and comes back drains the same node.
    node: NodeId,
    progress: ProgressCounter,
    local_run: RunList,
    service: ServiceClock,
    _not_send_or_sync: PhantomData<*mut ()>,
}

/// When this processor next serves its timer and its node's queue ahead
/// of local work ([`SERVICE_INTERVAL_RUNS`]). Owner only: `Executor` is
/// already `!Sync` (`local_run`). It persists across passes, so the bound
/// does not reset when a pass returns early.
struct ServiceClock {
    /// Runs since the last service point.
    runs: Cell<u32>,
    /// Timer ticks at the last service point.
    served_at: Cell<u64>,
    /// That service point's global pop met [`GlobalPop::Contended`], so
    /// each following run tries global first again until it gets an
    /// answer.
    global_owed: Cell<bool>,
}

impl ServiceClock {
    const fn new() -> Self {
        Self {
            runs: Cell::new(0),
            served_at: Cell::new(0),
            global_owed: Cell::new(false),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecutorRunStats {
    local_runnable_count: usize,
    global_runnable_count: usize,
    local_empty_pop_count: usize,
    global_empty_pop_count: usize,
    timer_fired_count: usize,
}

// `async_task` stores the scheduler closure inside every heap-allocated task.
// Keep global/local schedulers narrow instead of capturing extra state;
// the executor spawn benchmark tracks this directly as bytes per task.
// The online processor count is read from the group rather than
// copied here, which is what makes room for the home.
struct GlobalScheduler<CpuImpl: Cpu + Clone, Home: TaskHome> {
    group: ExecutorGroup,
    cpu: CpuImpl,
    progress: ProgressCounter,
    home: Home,
}

struct LocalScheduler<CpuImpl: Cpu + Clone> {
    group: ExecutorGroup,
    cpu: CpuImpl,
    owner_processor: ProcessorId,
    progress: ProgressCounter,
}

struct LocalSilentScheduler<CpuImpl: Cpu + Clone> {
    group: ExecutorGroup,
    cpu: CpuImpl,
    owner_processor: ProcessorId,
}

impl ExecutorRunStats {
    pub const fn runnable_count(self) -> usize {
        self.local_runnable_count + self.global_runnable_count
    }

    pub const fn local_runnable_count(self) -> usize {
        self.local_runnable_count
    }

    pub const fn global_runnable_count(self) -> usize {
        self.global_runnable_count
    }

    pub const fn local_empty_pop_count(self) -> usize {
        self.local_empty_pop_count
    }

    /// Global pops that found nothing they could take: the queue was
    /// empty, or another processor held its consumer lock.
    pub const fn global_empty_pop_count(self) -> usize {
        self.global_empty_pop_count
    }

    /// Sleeps the pass's timer fired: at its start and at each service
    /// point.
    pub const fn timer_fired_count(self) -> usize {
        self.timer_fired_count
    }
}

impl Executor {
    /// The executor of `owner_processor` on `group`.
    ///
    /// Must be called on `owner_processor` itself; together with `Executor`
    /// being `!Send + !Sync`, this ensures `owner_processor`'s local queue is
    /// only ever polled on `owner_processor`.
    pub fn new(
        group: ExecutorGroup,
        progress: ProgressCounter,
        owner_processor: ProcessorId,
    ) -> Self {
        let possible = group.possible_processors();
        assert!(
            usize::from(owner_processor.id()) < possible,
            "executor owner processor {} is outside the {possible} possible processors",
            owner_processor.id(),
        );
        assert_eq!(
            current_processor(),
            owner_processor,
            "an executor is built on the processor that owns it"
        );
        let node = group.inner.locality.node_of(owner_processor);
        Self {
            group,
            owner_processor,
            node,
            progress,
            local_run: RunList::new(),
            service: ServiceClock::new(),
            _not_send_or_sync: PhantomData,
        }
    }

    pub fn spawner<CpuImpl: Cpu + Clone>(&self, cpu: CpuImpl) -> Spawner<CpuImpl> {
        Spawner {
            group: self.group,
            cpu,
            progress: self.progress.clone(),
        }
    }

    /// A handle on the kernel's timers, with this processor's timer
    /// base brought online: built on first use, re-armed on a
    /// processor coming back.
    ///
    /// Run on the processor that runs this executor, because a timer
    /// base is armed on the processor it belongs to.
    pub fn timer<CpuImpl: Cpu + Clone>(&self, cpu: CpuImpl) -> Timer<CpuImpl> {
        let timer = self.timer_handle(cpu);
        timer.bring_base_online();
        timer
    }

    /// A handle on the kernel's timers that brings no base online:
    /// what the kernel's bring-up holds before its timer step runs.
    pub(crate) fn timer_handle<CpuImpl: Cpu + Clone>(&self, cpu: CpuImpl) -> Timer<CpuImpl> {
        assert_eq!(
            current_processor(),
            self.owner_processor,
            "an executor's timer is taken on the processor that runs the executor"
        );
        Timer::new(cpu, self.group)
    }

    /// The processor this executor runs on.
    pub(crate) fn owner_processor(&self) -> ProcessorId {
        self.owner_processor
    }

    /// The table every processor's executor shares.
    pub fn group(&self) -> ExecutorGroup {
        self.group
    }

    /// Runs ready tasks until the queues are empty or a batch has run.
    ///
    /// Each task is taken from the first queue that has one: the local
    /// queue when its count is non-zero, otherwise the owner's node
    /// queue, then the other of those two; then every other node's
    /// queue, nearest first ([`Locality::scheduling_order`]). Remote
    /// work is stolen as soon as the local and own-node queues are
    /// empty, one task at a time, so the next task is looked for close
    /// to home again. The node queues count as global in the stats.
    ///
    /// That order holds between service points
    /// ([`SERVICE_INTERVAL_RUNS`]). At a service point the timer fires
    /// again and the owner's node queue is popped ahead of local work,
    /// so a processor that always has local work still serves both.
    ///
    /// `timer` is this processor's. The pass begins by firing its expired
    /// sleeps, so the tasks they wake are eligible at once. Before the
    /// first task of a pass runs, its deadline is pulled to within one
    /// scheduler tick ([`Timer::arm_scheduler_tick`]): the task may be a
    /// guest, which is preempted only from a timer interrupt, and a
    /// processor that has just left a park may have its deadline an idle
    /// interval out.
    pub fn run_until_stalled_with_stats<CpuImpl: Cpu + Clone>(
        &self,
        timer: &Timer<CpuImpl>,
    ) -> ExecutorRunStats {
        assert_eq!(
            current_processor(),
            self.owner_processor,
            "an executor is driven only on the processor that owns it"
        );
        let mut stats = ExecutorRunStats::default();
        let queues = self.group.queues(self.owner_processor);
        let local_ready = &queues.shared.ready;
        let activity = &queues.activity;
        let own_node = ReadySource::Node(self.node);
        // The order starts with the owner's node itself.
        let remote_nodes = &self.group.inner.locality.scheduling_order(self.node)[1..];
        let service = &self.service;
        stats.timer_fired_count += timer.fire_expired();
        let slice_ticks = timer.cpu().timebase().duration_to_ticks(GUEST_TIME_SLICE);
        let mut busy_guard: Option<BusyGuard<'_, CpuImpl>> = None;

        while stats.runnable_count() < READY_BATCH_TASKS {
            // A scheduler boundary: between tasks, with nothing polled.
            // One `Relaxed` load unless a freeze holds the machine.
            self.group.inner.freeze.checkpoint(timer.cpu());
            let now = timer.now().ticks();
            if service.runs.get() >= SERVICE_INTERVAL_RUNS
                || now.saturating_sub(service.served_at.get()) >= slice_ticks
            {
                stats.timer_fired_count += timer.fire_expired();
                service.runs.set(0);
                service.served_at.set(now);
                service.global_owed.set(true);
            }

            let near = if service.global_owed.get() {
                self.pop_owed_node(&mut stats)
                    .or_else(|| self.pop_ready_source(ReadySource::Local, &mut stats))
            } else {
                let (first, second) = if local_ready.load(Ordering::Relaxed) != 0 {
                    (ReadySource::Local, own_node)
                } else {
                    (own_node, ReadySource::Local)
                };
                self.pop_ready_source(first, &mut stats)
                    .or_else(|| self.pop_ready_source(second, &mut stats))
            };
            let Some((runnable, source)) = near.or_else(|| {
                remote_nodes
                    .iter()
                    .find_map(|&node| self.pop_ready_source(ReadySource::Node(node), &mut stats))
            }) else {
                if let Some(guard) = busy_guard.take() {
                    guard.finish(now);
                }
                return stats;
            };

            if stats.runnable_count() == 0 {
                timer.arm_scheduler_tick();
                busy_guard = Some(BusyGuard::enter(activity, timer.cpu(), now));
            }
            runnable.run();
            service.runs.set(service.runs.get() + 1);
            match source {
                ReadySource::Local => stats.local_runnable_count += 1,
                ReadySource::Node(_) => stats.global_runnable_count += 1,
            }
        }

        if let Some(guard) = busy_guard.take() {
            guard.finish(timer.now().ticks());
        }
        stats
    }

    /// The pop of the owner's node queue a service point owes: one try
    /// ahead of local work. `Ready` and `Empty` settle it; `Contended`
    /// (another processor holds the consumer lock) leaves it owed, so the
    /// next run tries again.
    fn pop_owed_node(&self, stats: &mut ExecutorRunStats) -> Option<(ReadyRunnable, ReadySource)> {
        match self.group.inner.nodes[self.node.index()].queue.pop() {
            GlobalPop::Ready(runnable) => {
                self.service.global_owed.set(false);
                Some((runnable, ReadySource::Node(self.node)))
            }
            GlobalPop::Empty => {
                self.service.global_owed.set(false);
                stats.global_empty_pop_count += 1;
                None
            }
            GlobalPop::Contended => {
                stats.global_empty_pop_count += 1;
                None
            }
        }
    }

    /// Parks this processor until work arrives, polling its ready
    /// queues and its timer for a bounded, adaptive window first.
    ///
    /// `core::hint::spin_loop` is allowed here and nowhere else:
    /// AGENTS.md §4 reserves it for hardware synchronisation, and the
    /// idle loop of a processor that has no task to run is exactly
    /// that — it waits on another processor's queue push or an
    /// interrupt, not on software state inside an async context.
    ///
    /// `park_current` returns on any interrupt (the scheduler tick
    /// included), so a park that returns with no work simply loops
    /// back through `run_until_stalled` and here again.
    ///
    /// `root_ready` is the readiness of whatever the caller polls
    /// outside the ready queues — the bootstrap processor's root
    /// future in `Kernel::run_local_future` — and is tested in the
    /// same two places as the ready counts, so a wake published for
    /// it takes part in the same handshake: the publisher stores its
    /// flag, then reads this processor's idle state; this processor
    /// publishes `Parked`, then reads the flag.
    pub fn park_until_work<CpuImpl: Cpu + Clone>(
        &self,
        timer: &Timer<CpuImpl>,
        root_ready: impl Fn() -> bool,
    ) -> IdleOutcome {
        self.park_until_work_with_poller(timer, root_ready, &NoIdlePoller)
    }

    /// [`Self::park_until_work`] with a local hardware completion poller
    /// (`poller`).
    ///
    /// While spinning in [`IdleState::Polling`], `poller.poll()` checks the
    /// owning processor's local device rings with interrupts suppressed and
    /// raises any waiter directly. Leaving the poll window, under
    /// [`LocalInterruptsMasked`], `poller.prepare_park()` re-enables device
    /// interrupts, fences, and re-tests before `park_current` so no
    /// completion is missed across the poll-to-halt transition. After
    /// `park_current` returns, `poller.leave_park()` re-suppresses device
    /// interrupts for the active phase.
    pub fn park_until_work_with_poller<CpuImpl: Cpu + Clone, Poller: IdlePoller>(
        &self,
        timer: &Timer<CpuImpl>,
        root_ready: impl Fn() -> bool,
        poller: &Poller,
    ) -> IdleOutcome {
        assert_eq!(
            current_processor(),
            self.owner_processor,
            "an executor parks only on the processor that owns it"
        );
        let cpu = timer.cpu();
        let queues = self.group.queues(self.owner_processor);
        let idle = &queues.idle;
        let activity = &queues.activity;
        let limit = idle.poll_limit_ticks();
        idle.store(IdleState::Polling);
        let started = cpu.now();
        let idle_guard = IdleGuard::enter(activity, cpu, started.ticks());
        if limit != 0 {
            loop {
                let now = cpu.now();
                if poller.poll()
                    || self.has_ready_work()
                    || root_ready()
                    || timer.is_due(now)
                    || self.freeze_requested_of_this_processor()
                {
                    idle.store(IdleState::Running);
                    idle_guard.finish(now.ticks());
                    return IdleOutcome::Polled {
                        polled_ticks: now.ticks() - started.ticks(),
                    };
                }
                if now.ticks() - started.ticks() >= limit {
                    break;
                }
                core::hint::spin_loop();
            }
        } else if poller.poll() {
            let now = cpu.now();
            idle.store(IdleState::Running);
            idle_guard.finish(now.ticks());
            return IdleOutcome::Polled {
                polled_ticks: now.ticks() - started.ticks(),
            };
        }
        // Mask local interrupts before incrementing `parked_count`, publishing
        // `Parked`, running the final re-test, re-arming local device
        // interrupts, arming the timer deadline, and handing the guard to
        // `park_current`. No local interrupt handler can run in that window;
        // any interrupt raised after the mask stays pending in the interrupt
        // controller and ends the halt, and any remote publish after the
        // re-test sees `parked_count > 0` and claims `Parked -> Waking` to
        // send a wake IPI under the `SeqCst` handshake in `idle`'s module doc.
        let masked = LocalInterruptsMasked::new();
        let park_guard = self.group.enter_park(self.owner_processor);
        let now = cpu.now();
        if self.has_ready_work()
            || root_ready()
            || timer.is_due(now)
            || self.freeze_requested_of_this_processor()
            || poller.prepare_park()
        {
            drop(park_guard);
            drop(masked);
            idle_guard.finish(now.ticks());
            return IdleOutcome::Polled {
                polled_ticks: now.ticks() - started.ticks(),
            };
        }
        // A sleep another processor registered on this timer while this
        // one was running or polling lowered its published deadline
        // without a wake; the same handshake covers it (`Timer`'s
        // `publish_deadline`), and this arms it before the park.
        timer.arm_published_deadline();
        let parked_at = cpu.now();
        cpu.park_current(masked);
        drop(park_guard);
        let woke_at = cpu.now();
        poller.leave_park();
        idle_guard.finish(woke_at.ticks());
        let parked_ticks = woke_at.ticks() - parked_at.ticks();
        idle.adapt_poll_limit(
            parked_ticks,
            cpu.timebase().duration_to_ticks(IDLE_POLL_GROW_START),
            cpu.timebase().duration_to_ticks(IDLE_POLL_MAX),
        );
        IdleOutcome::Parked {
            polled_ticks: parked_at.ticks() - started.ticks(),
            parked_ticks,
        }
    }

    /// Whether any queue this processor drains has work waiting — its
    /// local queue and every node's, since it steals from all of them —
    /// or the processor has been asked to go offline. `SeqCst`: the
    /// parker half of the handshake in `idle`'s module docs, and of the
    /// lifecycle request's.
    #[inline]
    fn has_ready_work(&self) -> bool {
        self.group
            .queues(self.owner_processor)
            .shared
            .ready
            .load(Ordering::SeqCst)
            != 0
            || self.group.any_node_ready()
            || self
                .group
                .inner
                .lifecycle
                .departure_requested(self.owner_processor)
    }

    /// The executor's half of this processor going offline, run on it
    /// by its lifecycle step at the top of its run loop, with no task
    /// mid-poll.
    ///
    /// Local tasks are the work that cannot leave: their futures are
    /// `!Send` and run only on their owner. The ready ones are run
    /// first — a cancelled local task is dropped by its owner's
    /// executor, so a step above this one that cancelled its own task
    /// has it gone by the time the count is read — and the departure is
    /// refused while any local task is still alive. Otherwise the
    /// processor leaves the online set, after which no wake addresses
    /// it, and global work already queued is handed to `successor`:
    /// global tasks are on their home nodes' queues already, and every
    /// processor steals from every node, so the handoff is making sure
    /// an online processor is looking at them. The departing
    /// processor's own node queue stays where it is and is served by
    /// the node's other online processors, or stolen by the rest.
    ///
    /// Concurrency: the local queue is drained through its owner
    /// contract only — `pop_local`'s take-all of the inbox into
    /// `local_run` — while wakers on any processor keep pushing onto the
    /// inbox. A push that lands after the pass is the wake of a task
    /// whose future is alive, so it holds `local_live` raised and the
    /// departure is refused; the processor stays online and runs it on
    /// its next pass. With no local task alive no runnable for one can
    /// exist, so the queue is empty when the processor leaves. The node
    /// queues are untouched: `ExecutorGroup::wake_one_processor_for` and
    /// the successor wake read the online set and the node counts in one
    /// `SeqCst` order with this removal, so a global push either sees
    /// the processor gone — and picks another candidate — or is covered
    /// by the successor wake below.
    pub(crate) fn take_offline<CpuImpl: Cpu>(
        &self,
        cpu: &CpuImpl,
        successor: ProcessorId,
    ) -> Result<(), PinnedTasks> {
        let processor = self.owner_processor;
        assert_eq!(
            current_processor(),
            processor,
            "an executor goes offline only on the processor that owns it"
        );
        let queues = self.group.queues(processor);
        // One pass over what is queued now: a task that requeues itself
        // is alive, and the count below refuses on it.
        for _ in 0..queues.shared.ready.load(Ordering::Acquire) {
            match self.pop_local() {
                Some(runnable) => {
                    runnable.run();
                }
                None => break,
            }
        }
        // Fast check before leaving `online`.
        let live = queues.local_live.load(Ordering::SeqCst);
        if live != 0 {
            return Err(PinnedTasks { processor, live });
        }
        // Dekker handshake with cross-processor `Spawner::try_spawn_on`: remove
        // from `online` (`SeqCst`) then re-test `local_live` (`SeqCst`). Any
        // concurrent `try_spawn_on` either incremented `local_live` before
        // seeing `!online` (caught here, rolling back `online`), or saw
        // `!online` and dropped its count without pushing anything.
        self.group.inner.online.remove(processor);
        let live = queues.local_live.load(Ordering::SeqCst);
        if live != 0 {
            self.group.inner.online.insert(processor);
            return Err(PinnedTasks { processor, live });
        }
        assert!(
            self.local_run.is_empty() && queues.shared.ready.load(Ordering::SeqCst) == 0,
            "processor {} has local work queued with no local task alive",
            processor.id()
        );
        if self.group.any_node_ready() && self.group.claim_parked_wake(successor) {
            cpu.wake_processor(successor);
        }
        Ok(())
    }

    /// The oldest local task, if any. Owner only: refills `local_run`
    /// from the inbox when it has run dry. The count stays raised until
    /// the task is out of the queue, so a task in `local_run` still holds
    /// off the park.
    fn pop_local(&self) -> Option<ReadyRunnable> {
        assert_eq!(
            current_processor(),
            self.owner_processor,
            "a processor's local queue is popped only on its owner"
        );
        let local_ready = &self.group.queues(self.owner_processor).shared;
        if self.local_run.is_empty() {
            self.local_run.append_reversed(local_ready.inbox.take_all());
        }
        let runnable = self.local_run.pop_front()?;
        local_ready.release_one();
        Some(runnable)
    }

    /// The oldest task of `source`, if this processor can take one now.
    /// A node queue whose consumer lock another processor holds counts
    /// as empty here; its ready count stays raised, so the caller moves
    /// on to the next queue and the park test still sees the work.
    fn pop_ready_source(
        &self,
        source: ReadySource,
        stats: &mut ExecutorRunStats,
    ) -> Option<(ReadyRunnable, ReadySource)> {
        let popped = match source {
            ReadySource::Local => self.pop_local(),
            ReadySource::Node(node) => match self.group.inner.nodes[node.index()].queue.pop() {
                GlobalPop::Ready(runnable) => Some(runnable),
                GlobalPop::Empty | GlobalPop::Contended => None,
            },
        };
        let Some(runnable) = popped else {
            match source {
                ReadySource::Local => stats.local_empty_pop_count += 1,
                ReadySource::Node(_) => stats.global_empty_pop_count += 1,
            }
            return None;
        };
        Some((runnable, source))
    }
}

impl Drop for Executor {
    /// Hands the tasks still in `local_run` back to this processor's
    /// inbox, so queued work survives the executor as it survives in the
    /// group. The ready count already covers them, so it is not touched.
    fn drop(&mut self) {
        self.local_run
            .drain_into(&self.group.queues(self.owner_processor).shared.inbox);
    }
}

#[derive(Clone, Copy)]
enum ReadySource {
    Local,
    Node(NodeId),
}

impl<CpuImpl: Cpu + Clone> Spawner<CpuImpl> {
    pub(crate) fn progress_counter(&self) -> ProgressCounter {
        self.progress.clone()
    }

    /// The initiator's handle on the lifecycle of the machine this
    /// spawner's executor group runs.
    pub(crate) fn processor_control(&self) -> ProcessorControl<CpuImpl> {
        ProcessorControl::new(self.cpu.clone(), self.group)
    }

    /// The task arena of `processor`, the one this spawn is running on.
    ///
    /// A `Spawner` travels with the task that holds it, so the arena a
    /// spawn draws on is chosen at the spawn rather than bound when the
    /// spawner was made: the arena's metadata is owner-only, and the
    /// owner is the processor doing the allocating.
    fn task_arena(&self, processor: ProcessorId) -> &NoWeakArc<TaskArena> {
        &self.group.queues(processor).task_arena
    }

    /// Places `future` in the task arena of `processor`, the one this
    /// spawn is running on, under `funding`.
    fn allocate<Fut>(
        &self,
        processor: ProcessorId,
        future: Fut,
        funding: TaskFunding,
    ) -> Result<ArenaFuture<Fut>, TaskCapacityError> {
        let arena = self.task_arena(processor);
        match funding {
            TaskFunding::Kernel => Ok(TaskArena::allocate_kernel(arena, future)),
            TaskFunding::Instance => TaskArena::allocate_instance(arena, future),
        }
    }

    fn spawn_with_progress<Fut, Home>(
        &self,
        future: ArenaFuture<Fut>,
        home: Home,
    ) -> JoinHandle<Fut::Output>
    where
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
        Home: TaskHome,
    {
        let scheduler = self.global_scheduler(home);
        let schedule = move |runnable| scheduler.schedule(runnable);
        let (runnable, task) = Builder::new()
            .metadata(ReadyLink::new())
            .spawn(move |_| future, schedule);
        runnable.schedule();
        task
    }

    fn spawn_local_with_progress<Fut>(
        &self,
        processor: ProcessorId,
        future: ArenaFuture<Fut>,
        progress_mode: ProgressMode,
    ) -> LocalJoinHandle<Fut::Output>
    where
        Fut: Future + 'static,
        Fut::Output: 'static,
    {
        debug_assert_eq!(
            current_processor(),
            processor,
            "local tasks must be scheduled onto the processor that created their future"
        );
        if progress_mode == ProgressMode::Silent {
            let scheduler = self.local_silent_scheduler(processor);
            let schedule = move |runnable| scheduler.schedule(runnable);

            // SAFETY: `processor` is `current_processor()` (the processor that
            // created `future`), `scheduler` always re-enqueues onto
            // `processor`'s local queue, `Executor` is `!Send + !Sync` and only
            // drains `processor`'s local queue on `processor`, and
            // `LocalJoinHandle` is `!Send + !Sync`, so neither `future` nor its
            // output can ever be polled or dropped on another processor.
            let (runnable, task) = unsafe {
                Builder::new()
                    .metadata(ReadyLink::new())
                    .spawn_unchecked(move |_| future, schedule)
            };
            runnable.schedule();
            return LocalJoinHandle {
                task,
                _not_send_or_sync: PhantomData,
            };
        }

        let scheduler = self.scheduler_for(processor);
        let schedule = move |runnable| scheduler.schedule(runnable);

        // SAFETY: `processor` is `current_processor()` (the processor that
        // created `future`), `scheduler` always re-enqueues onto `processor`'s
        // local queue, `Executor` is `!Send + !Sync` and only drains
        // `processor`'s local queue on `processor`, and `LocalJoinHandle` is
        // `!Send + !Sync`, so neither `future` nor its output can ever be
        // polled or dropped on another processor.
        let (runnable, task) = unsafe {
            Builder::new()
                .metadata(ReadyLink::new())
                .spawn_unchecked(move |_| future, schedule)
        };
        runnable.schedule();
        LocalJoinHandle {
            task,
            _not_send_or_sync: PhantomData,
        }
    }

    fn global_scheduler<Home: TaskHome>(&self, home: Home) -> GlobalScheduler<CpuImpl, Home> {
        GlobalScheduler {
            group: self.group,
            cpu: self.cpu.clone(),
            progress: self.progress.clone(),
            home,
        }
    }

    fn scheduler_for(&self, processor: ProcessorId) -> LocalScheduler<CpuImpl> {
        LocalScheduler {
            group: self.group,
            cpu: self.cpu.clone(),
            owner_processor: processor,
            progress: self.progress.clone(),
        }
    }

    fn local_silent_scheduler(&self, processor: ProcessorId) -> LocalSilentScheduler<CpuImpl> {
        LocalSilentScheduler {
            group: self.group,
            cpu: self.cpu.clone(),
            owner_processor: processor,
        }
    }

    /// A view of this spawner that places `instance`'s tasks: funded
    /// under `funding`, handing back a typed refusal instead of
    /// panicking when the instance share is full, and queued on the
    /// instance's home node.
    pub fn instance_spawner(
        &self,
        funding: TaskFunding,
        instance: &RegisteredInstance,
    ) -> InstanceSpawner<CpuImpl> {
        InstanceSpawner {
            inner: self.clone(),
            funding,
            home: instance.home(),
        }
    }

    /// Spawns a kernel task whose home is the node of the processor
    /// spawning it ([`FixedHome`]).
    pub fn spawn<Fut>(&self, future: Fut) -> JoinHandle<Fut::Output>
    where
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        let processor = current_processor();
        let future = TaskArena::allocate_kernel(self.task_arena(processor), future);
        self.spawn_with_progress(
            future,
            FixedHome(self.group.inner.locality.node_of(processor)),
        )
    }

    pub fn spawn_detached<Fut>(&self, future: Fut)
    where
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        self.spawn(future).detach();
    }

    /// Spawns a kernel task pinned to `target`'s local queue rather than any
    /// `NodeQueue`: every poll, time-slice yield, and wake runs exclusively on
    /// `target` with zero cross-core stealing.
    ///
    /// Returns [`PinnedSpawnError`] carrying `future` back when `target` is
    /// offline (or outside the platform's possible processors).
    pub fn try_spawn_on<Fut>(
        &self,
        target: ProcessorId,
        future: Fut,
    ) -> Result<JoinHandle<Fut::Output>, PinnedSpawnError<Fut>>
    where
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        if usize::from(target.id()) >= self.group.possible_processors()
            || !self.group.inner.online.contains(target)
        {
            return Err(PinnedSpawnError {
                processor: target,
                future,
            });
        }
        let target_queues = self.group.queues(target);
        target_queues.local_live.fetch_add(1, Ordering::SeqCst);
        if !self.group.inner.online.contains(target) {
            target_queues.local_live.fetch_sub(1, Ordering::SeqCst);
            return Err(PinnedSpawnError {
                processor: target,
                future,
            });
        }
        let future = TaskArena::allocate_kernel(
            self.task_arena(current_processor()),
            LocalTask::from_precounted(future, &target_queues.local_live),
        );
        let scheduler = self.scheduler_for(target);
        let schedule = move |runnable| scheduler.schedule(runnable);
        let (runnable, task) = Builder::new()
            .metadata(ReadyLink::new())
            .spawn(move |_| future, schedule);
        runnable.schedule();
        Ok(task)
    }

    /// Spawns a local task pinned to the currently executing processor.
    pub fn spawn_local<Fut>(&self, future: Fut) -> LocalJoinHandle<Fut::Output>
    where
        Fut: Future + 'static,
        Fut::Output: 'static,
    {
        let processor = current_processor();
        let future = TaskArena::allocate_kernel(
            self.task_arena(processor),
            self.local_task(processor, future),
        );
        self.spawn_local_with_progress(processor, future, ProgressMode::Counted)
    }

    pub fn spawn_local_detached<Fut>(&self, future: Fut)
    where
        Fut: Future + 'static,
        Fut::Output: 'static,
    {
        self.spawn_local(future).detach();
    }

    /// A local task on the currently executing processor whose runs record no
    /// progress, so it cannot keep the watchdog fed by itself.
    pub(crate) fn spawn_local_silent<Fut>(&self, future: Fut) -> LocalJoinHandle<Fut::Output>
    where
        Fut: Future + 'static,
        Fut::Output: 'static,
    {
        let processor = current_processor();
        let future = TaskArena::allocate_kernel(
            self.task_arena(processor),
            self.local_task(processor, future),
        );
        self.spawn_local_with_progress(processor, future, ProgressMode::Silent)
    }

    /// `future`, counted live on `processor`, the processor whose queue it runs from.
    fn local_task<Fut>(&self, processor: ProcessorId, future: Fut) -> LocalTask<Fut> {
        LocalTask::new(future, &self.group.queues(processor).local_live)
    }
}

/// The spawner a wasm instance's store holds.
///
/// Every task it places is attributed to the instance that asked for
/// it, so a program that wants more tasks than the machine can serve is
/// refused instead of walking the arena empty under the kernel. The
/// type is the contract: an instance context cannot reach an
/// infallible spawn, because it never holds a [`Spawner`].
///
/// Its global tasks are queued on the instance's home node, which every
/// spawner of the instance shares with the instance's registry entry
/// (`InstanceHome`). Its local tasks stay on the processor that
/// spawned them, as every local task does.
#[derive(Clone)]
pub struct InstanceSpawner<CpuImpl: Cpu + Clone> {
    inner: Spawner<CpuImpl>,
    funding: TaskFunding,
    home: NoWeakArc<InstanceHome>,
}

impl<CpuImpl: Cpu + Clone> InstanceSpawner<CpuImpl> {
    pub fn funding(&self) -> TaskFunding {
        self.funding
    }

    pub(crate) fn progress_counter(&self) -> ProgressCounter {
        self.inner.progress_counter()
    }

    /// The processor-local spawner a *new* instance's funding is drawn
    /// from.
    ///
    /// The launch path needs it to build the child instance's own
    /// [`InstanceSpawner`] on the arena that will hold the child's
    /// tasks. It is not a way back to an infallible spawn for the
    /// instance that holds this one: nothing outside the launch path
    /// takes it.
    pub(crate) fn launch_spawner(&self) -> &Spawner<CpuImpl> {
        &self.inner
    }

    /// The initiator's handle on the machine's processor lifecycle.
    pub(crate) fn processor_control(&self) -> ProcessorControl<CpuImpl> {
        self.inner.processor_control()
    }

    pub fn try_spawn<Fut>(&self, future: Fut) -> Result<JoinHandle<Fut::Output>, TaskCapacityError>
    where
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        let future = self
            .inner
            .allocate(current_processor(), future, self.funding)?;
        Ok(self.inner.spawn_with_progress(future, self.home.clone()))
    }

    pub fn try_spawn_detached<Fut>(&self, future: Fut) -> Result<(), TaskCapacityError>
    where
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        self.try_spawn(future)?.detach();
        Ok(())
    }

    pub fn try_spawn_local<Fut>(
        &self,
        future: Fut,
    ) -> Result<LocalJoinHandle<Fut::Output>, TaskCapacityError>
    where
        Fut: Future + 'static,
        Fut::Output: 'static,
    {
        let processor = current_processor();
        let future = self.inner.allocate(
            processor,
            self.inner.local_task(processor, future),
            self.funding,
        )?;
        Ok(self
            .inner
            .spawn_local_with_progress(processor, future, ProgressMode::Counted))
    }

    pub fn try_spawn_local_detached<Fut>(&self, future: Fut) -> Result<(), TaskCapacityError>
    where
        Fut: Future + 'static,
        Fut::Output: 'static,
    {
        self.try_spawn_local(future)?.detach();
        Ok(())
    }
}

impl<CpuImpl: Cpu + Clone, Home: TaskHome> GlobalScheduler<CpuImpl, Home> {
    /// Queues the task on its home node, whichever processor woke it.
    #[inline]
    fn schedule(&self, runnable: ReadyRunnable) {
        let node = self.home.node(self.group.inner.locality);
        push_ready(&self.group.inner.nodes[node.index()].queue.shared, runnable);
        self.progress.record_progress();
        if self.group.has_parked_processors() {
            self.group.wake_one_processor_for(&self.cpu, node);
        }
    }
}

impl<CpuImpl: Cpu + Clone> LocalScheduler<CpuImpl> {
    #[inline]
    fn schedule(&self, runnable: ReadyRunnable) {
        let previous_ready = push_ready(&self.group.queues(self.owner_processor).shared, runnable);
        self.progress.record_progress();
        if should_wake_owner_processor(previous_ready)
            && current_processor() != self.owner_processor
            && self.group.claim_parked_wake(self.owner_processor)
        {
            self.cpu.wake_processor(self.owner_processor);
        }
    }
}

impl<CpuImpl: Cpu + Clone> LocalSilentScheduler<CpuImpl> {
    #[inline]
    fn schedule(&self, runnable: ReadyRunnable) {
        let previous_ready = push_ready(&self.group.queues(self.owner_processor).shared, runnable);
        if should_wake_owner_processor(previous_ready)
            && current_processor() != self.owner_processor
            && self.group.claim_parked_wake(self.owner_processor)
        {
            self.cpu.wake_processor(self.owner_processor);
        }
    }
}

impl ExecutorGroup {
    /// One local queue, idle state, activity accounting block, task arena,
    /// lifecycle cell and timer base per possible processor, each in memory of
    /// its processor's node, and one queue per node, for the machine `pool`
    /// describes.
    pub fn new(pool: &'static UserMemoryPool) -> Self {
        let locality = pool.locality();
        let possible_processors = locality.processor_count();
        assert!(
            possible_processors != 0,
            "executor processor count must be non-zero"
        );
        // Every processor's arena is the same share of the same
        // machine; what it holds is the machine's memory divided by
        // what a live instance costs an arena, not a constant.
        let arena_bytes = task_arena_bytes(crate::machine_usable_bytes());
        let processors = PerProcessor::new(pool, |_, local| ProcessorQueues {
            shared: CachePadded::new(ReadyShared::new()),
            idle: CachePadded::new(ProcessorIdle::new()),
            activity: CachePadded::new(ProcessorActivity::new()),
            task_arena: TaskArena::new_shared(arena_bytes, local),
            local_live: AtomicUsize::new(0),
        });
        let nodes = (0..locality.node_count())
            .map(|_| NodeQueue {
                queue: GlobalReadyQueue::new(),
                wake_cursor: CachePadded::new(AtomicUsize::new(0)),
            })
            .collect();
        let inner = Box::leak(Box::new(ExecutorGroupInner {
            processors,
            nodes,
            locality,
            freeze: FreezeBarrier::new(possible_processors),
            online: CachePadded::new(OnlineSet::new(possible_processors)),
            parked_count: CachePadded::new(AtomicUsize::new(0)),
            lifecycle: ProcessorLifecycles::new(pool),
            timer_bases: TimerBases::new(pool),
        }));
        Self { inner }
    }

    /// `processor`'s local queue, idle state, task arena and live local
    /// task count.
    fn queues(&self, processor: ProcessorId) -> &'static ProcessorQueues {
        self.inner.processors.get(processor)
    }

    /// Whether any node's queue has work waiting. `SeqCst`, for the idle
    /// handshake and the offline handoff.
    #[inline]
    fn any_node_ready(&self) -> bool {
        self.inner
            .nodes
            .iter()
            .any(|node| node.queue.shared.ready.load(Ordering::SeqCst) != 0)
    }

    /// Whether at least one processor in this group is currently parked.
    /// `SeqCst`: the sender half of the idle handshake in `idle`'s module docs.
    #[inline]
    pub(crate) fn has_parked_processors(&self) -> bool {
        self.inner.parked_count.load(Ordering::SeqCst) != 0
    }

    /// Whether `processor` is currently published as [`IdleState::Parked`].
    /// Read-only query used by the owner's timer interrupt to pick its
    /// re-arm interval without claiming a wake.
    pub(crate) fn is_parked(&self, processor: ProcessorId) -> bool {
        self.queues(processor).idle.state() == IdleState::Parked
    }

    /// Claims a wake IPI for `processor` if it has published [`IdleState::Parked`],
    /// transitioning it to [`IdleState::Waking`] and decrementing `parked_count`
    /// so at most one sender emits an IPI per park.
    pub(crate) fn claim_parked_wake(&self, processor: ProcessorId) -> bool {
        if self.queues(processor).idle.claim_wake() {
            let previous = self.inner.parked_count.fetch_sub(1, Ordering::SeqCst);
            assert!(previous != 0, "executor parked processor count underflowed");
            true
        } else {
            false
        }
    }

    /// Publishes [`IdleState::Parked`] for `processor` and increments
    /// `parked_count` in the `SeqCst` order required by the idle handshake.
    fn enter_park(&self, processor: ProcessorId) -> ParkGuard {
        self.inner.parked_count.fetch_add(1, Ordering::SeqCst);
        self.queues(processor).idle.store(IdleState::Parked);
        ParkGuard {
            group: *self,
            processor,
        }
    }

    /// Returns `processor` to [`IdleState::Running`] and decrements
    /// `parked_count` if no sender already claimed its wake.
    fn leave_park(&self, processor: ProcessorId) {
        if self.queues(processor).idle.leave_park() {
            let previous = self.inner.parked_count.fetch_sub(1, Ordering::SeqCst);
            assert!(previous != 0, "executor parked processor count underflowed");
        }
    }

    pub fn possible_processors(&self) -> usize {
        self.inner.processors.len()
    }

    /// How many processors in this group are currently online.
    pub fn online_processor_count(&self) -> usize {
        self.inner.online.count()
    }

    /// Reads cumulative busy and idle tick totals for every possible processor
    /// as of `now_ticks`.
    pub(crate) fn processor_activity_totals(&self, now_ticks: u64) -> Vec<ProcessorActivityTotals> {
        (0..self.possible_processors())
            .map(|id| {
                self.queues(ProcessorId::new(
                    u16::try_from(id).expect("processor id fits in u16"),
                ))
                .activity
                .snapshot(now_ticks)
            })
            .collect()
    }

    /// Publishes `Parked` for `processor`, as its idle loop does on its
    /// way into `park_current`, keeping `parked_count` in sync.
    #[cfg(test)]
    pub(crate) fn publish_parked(&self, processor: ProcessorId) {
        self.publish_idle_state(processor, IdleState::Parked);
    }

    /// Sets `processor`'s idle state for unit tests while maintaining
    /// `parked_count`.
    #[cfg(test)]
    pub(crate) fn publish_idle_state(&self, processor: ProcessorId, state: IdleState) {
        let idle = &self.queues(processor).idle;
        let previous = idle.state();
        match (previous == IdleState::Parked, state == IdleState::Parked) {
            (false, true) => {
                self.inner.parked_count.fetch_add(1, Ordering::SeqCst);
                idle.store(state);
            }
            (true, false) => {
                idle.store(state);
                let prev = self.inner.parked_count.fetch_sub(1, Ordering::SeqCst);
                assert!(prev != 0, "executor parked processor count underflowed");
            }
            _ => {
                idle.store(state);
            }
        }
    }

    pub(crate) fn freeze(&self) -> &'static FreezeBarrier {
        &self.inner.freeze
    }

    pub(crate) fn online(&self) -> &'static OnlineSet {
        &self.inner.online
    }

    pub(crate) fn lifecycle(&self) -> &'static ProcessorLifecycles {
        &self.inner.lifecycle
    }

    pub(crate) fn timer_bases(&self) -> &'static TimerBases {
        &self.inner.timer_bases
    }

    /// Wakes one parked online processor other than the caller for a task just
    /// pushed to `node`, whenever any such processor exists.
    ///
    /// Scans `node`'s own processors first, then each other node's in `node`'s
    /// [`Locality::scheduling_order`], starting from each node's round-robin
    /// `wake_cursor`. Running, polling, waking, and offline processors are
    /// passed over until a parked online candidate is claimed via
    /// [`Self::claim_parked_wake`] (`Parked -> Waking`). Only when no remote
    /// online processor is parked does the push return without sending an IPI,
    /// relying on running, polling, or already-waking processors to drain the
    /// queue. The online test is `SeqCst`, after the push's `SeqCst`
    /// increment, which is the pusher half of the offline handoff
    /// (`Executor::take_offline`).
    #[inline]
    fn wake_one_processor_for<CpuImpl: Cpu>(&self, cpu: &CpuImpl, node: NodeId) {
        let current = current_processor();
        for &candidate_node in self.inner.locality.scheduling_order(node) {
            let processors = self.inner.locality.processors_of(candidate_node);
            if processors.is_empty() {
                continue;
            }
            let cursor = &self.inner.nodes[candidate_node.index()].wake_cursor;
            let start = cursor.fetch_add(1, Ordering::Relaxed);
            for offset in 0..processors.len() {
                let processor = processors[(start + offset) % processors.len()];
                if processor != current
                    && self.inner.online.contains(processor)
                    && self.claim_parked_wake(processor)
                {
                    if offset != 0 {
                        cursor.fetch_add(offset, Ordering::Relaxed);
                    }
                    cpu.wake_processor(processor);
                    return;
                }
            }
        }
    }

    /// The executor's half of a processor coming online, run on that
    /// processor: it publishes `Running` and joins the online set, after
    /// which wakes reach it. The node it drains first is the one the
    /// NUMA description put it on (`Executor::node`), and its node's
    /// queue — served by the node's other processors and by stealing
    /// while it was away — is its own again from its next pass.
    pub(crate) fn bring_processor_online(&self, processor: ProcessorId) {
        self.leave_park(processor);
        self.inner.online.insert(processor);
    }
}

/// Local tasks still alive on a processor asked to go offline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("processor {} still runs {live} local tasks pinned to it", processor.id())]
pub struct PinnedTasks {
    pub processor: ProcessorId,
    pub live: usize,
}

/// A local task's future, counted live on its owner for as long as it
/// exists.
///
/// The count is what an offline step reads to learn whether work is
/// pinned to the departing processor. A local future is created,
/// polled and dropped on its owner — a cancel schedules it back there
/// to be dropped — so the counter has one writer.
struct LocalTask<Fut> {
    future: Fut,
    live: &'static AtomicUsize,
}

impl<Fut> LocalTask<Fut> {
    fn new(future: Fut, live: &'static AtomicUsize) -> Self {
        live.fetch_add(1, Ordering::SeqCst);
        Self { future, live }
    }

    /// Adopts a `local_live` count already incremented by the caller's
    /// online-check handshake (`Spawner::try_spawn_on`).
    fn from_precounted(future: Fut, live: &'static AtomicUsize) -> Self {
        Self { future, live }
    }
}

impl<Fut: Future> Future for LocalTask<Fut> {
    type Output = Fut::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `future` is structurally pinned: it is never moved
        // out of `self`, and `LocalTask` has no `Unpin` impl of its own.
        unsafe { self.map_unchecked_mut(|task| &mut task.future) }.poll(cx)
    }
}

impl<Fut> Drop for LocalTask<Fut> {
    fn drop(&mut self) {
        let previous = self.live.fetch_sub(1, Ordering::SeqCst);
        assert!(previous != 0, "local task live count underflowed");
    }
}

/// Queues `runnable` and returns how many were queued before it. It
/// cannot fail: the link it lives on is part of the task.
#[inline]
fn push_ready(shared: &ReadyShared, runnable: ReadyRunnable) -> usize {
    // The counter is the sender half of the idle handshake — a parking
    // processor stores `Parked` then loads it, this increment precedes
    // the load of the parker's idle state, and both are `SeqCst`, so no
    // wake is lost. On x86 `lock xadd` is already a full barrier, so
    // this costs nothing there.
    let previous_ready = shared.ready.fetch_add(1, Ordering::SeqCst);
    shared.inbox.push(runnable);
    previous_ready
}

const fn should_wake_owner_processor(previous_ready: usize) -> bool {
    previous_ready == 0
}

impl<T> LocalJoinHandle<T> {
    pub fn detach(self) {
        self.task.detach();
    }

    pub async fn cancel(self) -> Option<T> {
        self.task.cancel().await
    }
}

impl<T> Future for LocalJoinHandle<T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.task).poll(cx)
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future as _;
    use core::mem::size_of;
    use core::pin::{Pin, pin};
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use core::task::{Context, Waker};

    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use super::{
        Executor, ExecutorGroup, FixedHome, GlobalScheduler, IDLE_POLL_GROW_START, IDLE_POLL_MAX,
        IdleOutcome, IdleState, LocalJoinHandle, LocalScheduler, LocalSilentScheduler, NoWeakArc,
        Spawner, TASK_ARENA_CLASS_COUNT, TASK_ARENA_KERNEL_RESERVE_BYTES, TASK_ARENA_TOP_BYTES,
        TaskArena, should_wake_owner_processor, task_arena_bytes,
    };
    use crate::exec::timer::TIMER_WHEEL_QUANTUM;
    use crate::instance::{InstanceActivity, InstanceHome, InstanceRegistry};
    use crate::memory::{PerProcessor, UserMemoryPool};
    use crate::test_support::{
        RecordingSmpCpu, TEST_POOL_NODE_BYTES, TestMachine, single_node_pool,
    };
    use crate::{TaskFunding, test_processor_identity};
    use helios_hal::cpu::{
        Cpu, HardwarePerfCounters, Instant, ProcessorId, Timebase, TimerInterrupt,
    };
    use helios_hal::critical_section::LocalInterruptsMasked;
    use helios_hal::watchdog::ProgressCounter;

    #[derive(Clone)]
    struct TestCpu {
        timebase: Timebase,
    }

    impl TestCpu {
        fn new() -> Self {
            Self {
                timebase: Timebase::new(1_000_000_000),
            }
        }
    }

    impl Cpu for TestCpu {
        type Hypervisor = core::convert::Infallible;
        type Native = core::convert::Infallible;
        const TIMER_INTERRUPT: TimerInterrupt = TimerInterrupt::Deadline;

        fn processor_count(&self) -> usize {
            1
        }

        fn bootstrap_processor(&self) -> ProcessorId {
            ProcessorId::new(0)
        }

        fn park_current(&self, _masked: LocalInterruptsMasked) {}

        type WakeOnlyMask = ();

        fn mask_to_wake_only(&self) {
            panic!("this test platform never freezes")
        }

        fn park_wake_only(&self, _word: &core::sync::atomic::AtomicU8, _held: u8) {
            panic!("this test platform never freezes")
        }

        fn start_processor(&self, _processor: ProcessorId) {}

        fn wake_processor(&self, _processor: ProcessorId) {}

        fn stop_current(&self) {
            panic!("test CPU never stops a processor")
        }

        fn restart_processor(&self, _processor: ProcessorId) {
            panic!("test CPU never restarts a processor")
        }

        fn now(&self) -> Instant {
            Instant::new(0)
        }

        fn timebase(&self) -> Timebase {
            self.timebase
        }

        fn hardware_perf_counters(&self) -> HardwarePerfCounters {
            HardwarePerfCounters::default()
        }

        fn set_deadline(&self, _deadline: Instant) {}

        fn publish_executable(&self, _ptr: *const u8, _len: usize) {}

        fn unpublish_executable(&self, _ptr: *const u8, _len: usize) {}

        fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
            None
        }

        fn shutdown(&self) -> ! {
            panic!("test CPU cannot shut down")
        }

        fn reboot(&self) -> ! {
            panic!("test CPU cannot reboot")
        }
    }

    /// A CPU that moves its own clock: every `now()` steps the
    /// timebase forward by `step`, and `park_current` sleeps
    /// `park_advance` ticks, so a test drives the idle loop's poll
    /// window and park duration deterministically. `forbid_park`
    /// turns `park_current` into a panic for tests that must prove
    /// the park was never reached.
    #[derive(Clone)]
    struct SteppingClockCpu {
        nanos: Arc<AtomicU64>,
        step: u64,
        park_advance: Arc<AtomicU64>,
        may_park: Arc<AtomicBool>,
        timebase: Timebase,
    }

    impl SteppingClockCpu {
        fn new(step: u64) -> Self {
            crate::test_processor_identity::set(ProcessorId::new(0));
            Self {
                nanos: Arc::new(AtomicU64::new(0)),
                step,
                park_advance: Arc::new(AtomicU64::new(0)),
                may_park: Arc::new(AtomicBool::new(true)),
                timebase: Timebase::new(1_000_000_000),
            }
        }

        fn set_park_advance(&self, ticks: u64) {
            self.park_advance.store(ticks, Ordering::Relaxed);
        }

        fn advance(&self, ticks: u64) {
            self.nanos.fetch_add(ticks, Ordering::Relaxed);
        }

        fn forbid_park(&self) {
            self.may_park.store(false, Ordering::Relaxed);
        }
    }

    impl Cpu for SteppingClockCpu {
        type Hypervisor = core::convert::Infallible;
        type Native = core::convert::Infallible;
        const TIMER_INTERRUPT: TimerInterrupt = TimerInterrupt::Deadline;

        fn processor_count(&self) -> usize {
            2
        }

        fn bootstrap_processor(&self) -> ProcessorId {
            ProcessorId::new(0)
        }

        fn park_current(&self, _masked: LocalInterruptsMasked) {
            assert!(
                self.may_park.load(Ordering::Relaxed),
                "park_current reached while work was already queued"
            );
            self.nanos
                .fetch_add(self.park_advance.load(Ordering::Relaxed), Ordering::Relaxed);
        }

        type WakeOnlyMask = ();

        fn mask_to_wake_only(&self) {
            panic!("this test platform never freezes")
        }

        fn park_wake_only(&self, _word: &core::sync::atomic::AtomicU8, _held: u8) {
            panic!("this test platform never freezes")
        }

        fn start_processor(&self, _processor: ProcessorId) {}

        fn wake_processor(&self, _processor: ProcessorId) {}

        fn stop_current(&self) {
            panic!("test CPU never stops a processor")
        }

        fn restart_processor(&self, _processor: ProcessorId) {
            panic!("test CPU never restarts a processor")
        }

        fn now(&self) -> Instant {
            Instant::new(self.nanos.fetch_add(self.step, Ordering::Relaxed))
        }

        fn timebase(&self) -> Timebase {
            self.timebase
        }

        fn hardware_perf_counters(&self) -> HardwarePerfCounters {
            HardwarePerfCounters::default()
        }

        fn set_deadline(&self, _deadline: Instant) {}

        fn publish_executable(&self, _ptr: *const u8, _len: usize) {}

        fn unpublish_executable(&self, _ptr: *const u8, _len: usize) {}

        fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
            None
        }

        fn shutdown(&self) -> ! {
            panic!("test CPU cannot shut down")
        }

        fn reboot(&self) -> ! {
            panic!("test CPU cannot reboot")
        }
    }

    #[test]
    fn owner_wake_query_only_fires_on_empty_to_nonempty_enqueue() {
        assert!(should_wake_owner_processor(0));
        assert!(!should_wake_owner_processor(1));
    }

    #[test]
    fn scheduler_captures_stay_narrow() {
        let spawner_stride = core::mem::align_of::<Spawner<TestCpu>>();
        assert!(
            size_of::<GlobalScheduler<TestCpu, FixedHome>>()
                <= size_of::<Spawner<TestCpu>>() + spawner_stride
        );
        assert!(
            size_of::<GlobalScheduler<TestCpu, NoWeakArc<InstanceHome>>>()
                <= size_of::<Spawner<TestCpu>>() + spawner_stride
        );
        assert!(
            size_of::<LocalScheduler<TestCpu>>() <= size_of::<Spawner<TestCpu>>() + spawner_stride
        );
        assert!(size_of::<LocalSilentScheduler<TestCpu>>() <= size_of::<Spawner<TestCpu>>());
        assert!(size_of::<LocalSilentScheduler<TestCpu>>() < size_of::<LocalScheduler<TestCpu>>());
    }

    #[test]
    fn global_batch_does_not_probe_empty_local_queue_per_task() {
        test_processor_identity::set(ProcessorId::new(0));
        let group = ExecutorGroup::new(single_node_pool(1));
        let executor = Executor::new(group, ProgressCounter::new(), ProcessorId::new(0));
        let timer = executor.timer(TestCpu::new());
        let spawner = executor.spawner(TestCpu::new());
        for _ in 0..8 {
            spawner.spawn_detached(async {});
        }

        let stats = executor.run_until_stalled_with_stats(&timer);

        assert_eq!(stats.global_runnable_count(), 8);
        assert_eq!(stats.local_runnable_count(), 0);
        assert_eq!(stats.global_empty_pop_count(), 1);
        assert_eq!(stats.local_empty_pop_count(), 1);
    }

    /// The arena a host test gets, which is the floor: nothing installed
    /// a boot memory plan, so `machine_usable_bytes()` is zero and every
    /// arena is [`TASK_ARENA_MIN_BYTES`].
    const TEST_ARENA_BYTES: usize = crate::memory::TASK_ARENA_MIN_BYTES;
    const TEST_SHARE_BYTES: usize = TEST_ARENA_BYTES - TASK_ARENA_KERNEL_RESERVE_BYTES;

    /// A task arena of `bytes` carved from a test pool's memory, as the
    /// executor carves its own.
    fn test_arena(bytes: usize) -> NoWeakArc<TaskArena> {
        let table = PerProcessor::new(single_node_pool(1), |_, local| {
            TaskArena::new_shared(bytes, local)
        });
        table.get(ProcessorId::new(0)).clone()
    }

    #[test]
    fn task_arena_reuses_blocks_released_around_pinned_tasks() {
        let arena = test_arena(TEST_ARENA_BYTES);
        // An eternal task pins the arena non-empty for the whole test,
        // matching the boot-time pump/transport tasks in a real kernel.
        let pinned = TaskArena::allocate_kernel(&arena, [0_u8; 256]);
        // Churn two orders of magnitude more bytes than the arena holds;
        // a bump pointer that never rewound exhausted after 1 MiB of
        // cumulative spawns and panicked on the next allocation.
        for _ in 0..200_000 {
            drop(TaskArena::allocate_kernel(&arena, [0_u8; 512]));
        }
        // Distinct live allocations still coexist with the reused blocks.
        let overlapped: [_; 8] =
            core::array::from_fn(|_| TaskArena::allocate_kernel(&arena, [0_u8; 512]));
        drop(overlapped);
        drop(pinned);
    }

    /// Issue #142: the share is bytes, not a set of per-class budgets.
    /// A share filled with one class and then emptied serves any other
    /// class, because a freed block is split for a smaller request and
    /// merged with its buddy for a larger one. On a bump arena with
    /// per-class free lists this refused every one of the small tasks
    /// with ~96% of the share free.
    #[test]
    fn freed_bytes_of_one_class_serve_a_different_class() {
        let arena = test_arena(TEST_ARENA_BYTES);
        let large_bytes = TaskArena::class_bytes(TaskArena::block_class(size_of::<[u8; 8192]>()));
        let small_bytes = TaskArena::class_bytes(TaskArena::block_class(size_of::<[u8; 256]>()));

        let mut large = Vec::new();
        while let Ok(task) = TaskArena::allocate_instance(&arena, [0_u8; 8192]) {
            large.push(task);
        }
        assert_eq!(large.len(), TEST_SHARE_BYTES / large_bytes);
        drop(large);

        // Every byte the large tasks held is available to the small
        // class, and to the large class again afterwards.
        let mut small = Vec::new();
        while let Ok(task) = TaskArena::allocate_instance(&arena, [0_u8; 256]) {
            small.push(task);
        }
        assert_eq!(small.len(), TEST_SHARE_BYTES / small_bytes);
        drop(small);

        let mut large_again = Vec::new();
        while let Ok(task) = TaskArena::allocate_instance(&arena, [0_u8; 8192]) {
            large_again.push(task);
        }
        assert_eq!(
            large_again.len(),
            TEST_SHARE_BYTES / large_bytes,
            "freed small blocks did not merge back into large ones"
        );
    }

    /// A task does not end where it started: a global task can finish
    /// on any processor. Its block is published on the arena's free
    /// stack from there and merged by the owner at its next allocation,
    /// so the bytes come back with no lock between the two processors.
    #[test]
    fn a_block_freed_off_the_owning_processor_comes_back_at_the_next_allocation() {
        let arena = test_arena(TEST_ARENA_BYTES);
        let mut live = Vec::new();
        while let Ok(task) = TaskArena::allocate_instance(&arena, [0_u8; 4096]) {
            live.push(task);
        }
        let released = live.pop().expect("the share held at least one task");
        let released_ptr = released.ptr.as_ptr().cast::<u8>();

        // The freeing processor is not the owner, and never touches the
        // owner's block metadata.
        let elsewhere = std::thread::spawn(move || drop(released));
        elsewhere.join().expect("the freeing thread panicked");

        let replacement = TaskArena::allocate_instance(&arena, [0_u8; 4096])
            .expect("the block freed elsewhere is the owner's again");
        assert_eq!(
            replacement.ptr.as_ptr().cast::<u8>(),
            released_ptr,
            "the owner served the next spawn from somewhere other than the freed block"
        );
    }

    /// The spawn storm from issue #94: a user program holding instance
    /// after instance until the share is gone. Before the instance
    /// share existed this panicked the kernel; now the storm is refused
    /// and the kernel's own tasks still have somewhere to go.
    #[test]
    fn instance_task_storm_is_refused_and_leaves_the_kernel_reserve_intact() {
        let arena = test_arena(TEST_ARENA_BYTES);
        let block = TaskArena::class_bytes(TaskArena::block_class(size_of::<[u8; 4096]>()));

        let mut live = Vec::new();
        loop {
            match TaskArena::allocate_instance(&arena, [0_u8; 4096]) {
                Ok(task) => live.push(task),
                Err(error) => {
                    assert_eq!(error.requested_bytes, block);
                    assert_eq!(error.share_bytes, TEST_SHARE_BYTES);
                    assert_eq!(error.live_instance_tasks, live.len());
                    break;
                }
            }
        }

        // The storm stops at the share, not at the arena.
        assert_eq!(live.len(), TEST_SHARE_BYTES / block);
        // And the kernel can still place a task of the largest class it
        // spawns — the property whose absence made a user-mode spawn
        // able to kill the machine.
        let kernel_task =
            TaskArena::allocate_kernel(&arena, [0_u8; TASK_ARENA_KERNEL_RESERVE_BYTES]);
        drop(kernel_task);
        drop(live);
    }

    /// However the share is fragmented, and however many instance
    /// spawns are refused, the reserve is untouched: it is a sub-arena
    /// of its own, so nothing splits a reserve block for an instance
    /// and no merge carries share bytes into it.
    #[test]
    fn the_reserve_is_never_consumed_by_instance_allocations() {
        let arena = test_arena(TEST_ARENA_BYTES);
        let mut small = Vec::new();
        let mut large = Vec::new();
        // Interleave two classes, then drop every other small task, so
        // the share ends up holed rather than uniformly full.
        loop {
            let Ok(large_task) = TaskArena::allocate_instance(&arena, [0_u8; 4096]) else {
                break;
            };
            large.push(large_task);
            let Ok(small_task) = TaskArena::allocate_instance(&arena, [0_u8; 128]) else {
                break;
            };
            small.push(small_task);
        }
        small.retain({
            let mut index = 0;
            move |_| {
                index += 1;
                index % 2 == 0
            }
        });
        // Keep asking until the share refuses, in every class.
        for _ in 0..64 {
            drop(TaskArena::allocate_instance(&arena, [0_u8; 64]));
            drop(TaskArena::allocate_instance(&arena, [0_u8; 8192]));
        }
        assert!(TaskArena::allocate_instance(&arena, [0_u8; 8192]).is_err());

        // The reserve is whole: it still serves a block of the largest
        // class the arena has.
        let kernel_task =
            TaskArena::allocate_kernel(&arena, [0_u8; TASK_ARENA_KERNEL_RESERVE_BYTES]);
        drop(kernel_task);
        drop(small);
        drop(large);
    }

    #[test]
    fn instance_tasks_reclaim_the_share_when_their_instances_exit() {
        let arena = test_arena(TEST_ARENA_BYTES);
        let mut live = Vec::new();
        while let Ok(task) = TaskArena::allocate_instance(&arena, [0_u8; 4096]) {
            live.push(task);
        }

        // One instance exiting is one refusal reversed: capacity is a
        // live-task property, not a cumulative-spawn property.
        live.pop();
        let replacement = TaskArena::allocate_instance(&arena, [0_u8; 4096]);

        assert!(replacement.is_ok());
        assert!(TaskArena::allocate_instance(&arena, [0_u8; 4096]).is_err());
    }

    /// A refusal is not a charge. The arena drops the future it could
    /// not place and records nothing, so the share still holds exactly
    /// what was live before the refusal and admits exactly one more
    /// task once one of them ends (#132).
    #[test]
    fn a_refused_instance_task_charges_nothing_to_the_share() {
        let arena = test_arena(TEST_ARENA_BYTES);
        let mut live = Vec::new();
        while let Ok(task) = TaskArena::allocate_instance(&arena, [0_u8; 4096]) {
            live.push(task);
        }

        let Err(refusal) = TaskArena::allocate_instance(&arena, [0_u8; 4096]) else {
            panic!("the share is full");
        };
        assert_eq!(refusal.live_instance_tasks, live.len());
        // Asking again after a refusal reports the same population: the
        // refused allocation took nothing it has to give back.
        let Err(repeated) = TaskArena::allocate_instance(&arena, [0_u8; 4096]) else {
            panic!("the share is full");
        };
        assert_eq!(repeated.live_instance_tasks, live.len());

        live.pop();
        let replacement =
            TaskArena::allocate_instance(&arena, [0_u8; 4096]).expect("one ended, one fits");
        drop(replacement);
        drop(live);
    }

    /// Kernel-funded churn must not hand the reserve to instances: a
    /// block the kernel took out of the reserve and released stays in
    /// the reserve's own buddy tree.
    #[test]
    fn released_kernel_reserve_blocks_never_reach_instance_tasks() {
        let arena = test_arena(TEST_ARENA_BYTES);
        let mut live = Vec::new();
        while let Ok(task) = TaskArena::allocate_instance(&arena, [0_u8; 4096]) {
            live.push(task);
        }
        // Reach into the reserve, then give the block back.
        drop(TaskArena::allocate_kernel(&arena, [0_u8; 4096]));

        assert!(TaskArena::allocate_instance(&arena, [0_u8; 4096]).is_err());
    }

    /// #159: what a processor can hold is the machine's, not a
    /// constant's. A guest with more memory gets a proportionally
    /// larger share and places proportionally more instance tasks.
    #[test]
    fn the_share_scales_with_the_boot_memory_plan() {
        /// What a QEMU `-m 2G` x86-64 guest's memory map came to (run
        /// 33943692491), and the same machine with four times it.
        const TWO_GIB_USABLE: usize = 1_977_962_496;
        let small = test_arena(task_arena_bytes(TWO_GIB_USABLE));
        let large = test_arena(task_arena_bytes(4 * TWO_GIB_USABLE));

        let place_until_refused = |arena: &_| {
            let mut live = Vec::new();
            while let Ok(task) = TaskArena::allocate_instance(arena, [0_u8; 8192]) {
                live.push(task);
            }
            live.len()
        };
        let small_tasks = place_until_refused(&small);
        let large_tasks = place_until_refused(&large);

        // The hundredth instance of #159 was refused at about ninety
        // launch tasks in a 768 KiB share. The same guest's share now
        // holds the launch tasks of hundreds of instances.
        assert!(
            small_tasks >= 500,
            "a 2 GiB guest's share held only {small_tasks} launch tasks"
        );
        assert!(
            large_tasks >= 3 * small_tasks,
            "four times the machine held {large_tasks} against {small_tasks}"
        );
    }

    #[test]
    fn task_arena_block_classes_round_up_and_reject_oversize() {
        assert_eq!(TaskArena::block_class(1), 0);
        assert_eq!(TaskArena::block_class(64), 0);
        assert_eq!(TaskArena::block_class(65), 1);
        assert_eq!(TaskArena::block_class(512), 3);
        assert_eq!(
            TaskArena::class_bytes(TASK_ARENA_CLASS_COUNT - 1),
            256 * 1024
        );
        assert_eq!(TASK_ARENA_TOP_BYTES, 256 * 1024);
    }

    #[test]
    fn a_parked_processor_is_woken_and_a_polling_one_is_not() {
        let group = ExecutorGroup::new(single_node_pool(2));
        group.bring_processor_online(ProcessorId::new(0));
        group.bring_processor_online(ProcessorId::new(1));

        test_processor_identity::set(ProcessorId::new(1));
        let executor1 = Executor::new(group, ProgressCounter::new(), ProcessorId::new(1));

        // Processor 0 pushes core-pinned work to processor 1's local queue.
        let cpu = RecordingSmpCpu::new(0, 2);
        let spawner = executor1.spawner(cpu.clone());
        let drain = || {
            test_processor_identity::set(ProcessorId::new(1));
            executor1
                .pop_local()
                .expect("the runnable pushed for processor 1 is still queued")
                .run();
            test_processor_identity::set(ProcessorId::new(0));
        };

        // Parked: the push claims the wake and sends the IPI.
        group.publish_idle_state(ProcessorId::new(1), IdleState::Parked);
        spawner
            .try_spawn_on(ProcessorId::new(1), async {})
            .expect("online processor accepts pinned task")
            .detach();
        assert_eq!(cpu.woken(), [ProcessorId::new(1)]);

        // Polling: the processor sees its own ready count — no IPI.
        drain();
        group.publish_idle_state(ProcessorId::new(1), IdleState::Polling);
        spawner
            .try_spawn_on(ProcessorId::new(1), async {})
            .expect("online processor accepts pinned task")
            .detach();
        assert_eq!(cpu.woken(), [ProcessorId::new(1)]);

        // Running: the executor drains the queue itself — no IPI.
        drain();
        group.publish_idle_state(ProcessorId::new(1), IdleState::Running);
        spawner
            .try_spawn_on(ProcessorId::new(1), async {})
            .expect("online processor accepts pinned task")
            .detach();
        assert_eq!(cpu.woken(), [ProcessorId::new(1)]);
    }

    /// The instant a timer publishes and arms for a sleep due at
    /// `deadline`: the wheel quantum boundary at or after it, which is
    /// when the wheel counts the sleep due.
    fn wheel_due(cpu: &impl Cpu, deadline: u64) -> u64 {
        let quantum = cpu.timebase().duration_to_ticks(TIMER_WHEEL_QUANTUM);
        deadline.div_ceil(quantum) * quantum
    }

    /// Sleeps a departing processor hands to another processor's timer
    /// base program no comparator on the departing processor —
    /// `set_deadline` reaches the executing processor, not the base's
    /// owner — and reach the owner through the idle handshake: a wake
    /// when it is parked, and its own arm before it parks when it was
    /// running. Every deadline is published and armed at the wheel
    /// quantum boundary that makes its sleep due.
    #[test]
    fn a_foreign_sleep_wakes_the_parked_owner_and_programs_no_other_comparator() {
        let cpu = RecordingSmpCpu::new(0, 2);
        let group = ExecutorGroup::new(single_node_pool(2));
        let executor0 = Executor::new(group, ProgressCounter::new(), ProcessorId::new(0));
        let timer0 = executor0.timer(cpu.clone());
        let now = cpu.now().ticks();
        let mut context = Context::from_waker(Waker::noop());

        // Processor 1 comes online with its own base and registers its
        // sleeps there, which programs its own comparator.
        crate::test_processor_identity::set(ProcessorId::new(1));
        let executor1 = Executor::new(group, ProgressCounter::new(), ProcessorId::new(1));
        let timer1 = executor1.timer(cpu.clone());
        let mut while_parked = pin!(timer1.sleep_until(Instant::new(now + 500)));
        assert!(while_parked.as_mut().poll(&mut context).is_pending());
        let registered = cpu.deadlines();
        assert_eq!(
            registered.last(),
            Some(&(ProcessorId::new(1), wheel_due(&cpu, now + 500))),
            "a sleep programs the comparator of the processor that registers it"
        );

        // Handing the base to processor 0 while it is parked publishes
        // onto processor 0's base: the owner is woken, and processor 1's
        // comparator is not touched.
        group.publish_idle_state(ProcessorId::new(0), IdleState::Parked);
        timer1.migrate_base(ProcessorId::new(0));
        assert_eq!(
            cpu.deadlines(),
            registered,
            "a foreign publish programs no comparator"
        );
        assert_eq!(
            cpu.woken(),
            [ProcessorId::new(0)],
            "the parked owner is woken"
        );

        group.publish_idle_state(ProcessorId::new(0), IdleState::Running);
        let mut while_running = pin!(timer1.sleep_until(Instant::new(now + 400)));
        assert!(while_running.as_mut().poll(&mut context).is_pending());
        let registered = cpu.deadlines();
        timer1.migrate_base(ProcessorId::new(0));
        assert_eq!(
            cpu.deadlines(),
            registered,
            "a foreign publish programs no comparator"
        );
        assert_eq!(
            cpu.woken(),
            [ProcessorId::new(0)],
            "a running owner reads the deadline itself"
        );

        crate::test_processor_identity::set(ProcessorId::new(0));
        timer0.arm_published_deadline();
        assert_eq!(
            cpu.deadlines().last(),
            Some(&(ProcessorId::new(0), wheel_due(&cpu, now + 400))),
            "the owner arms the earliest published deadline before it parks"
        );
    }

    /// A processor's deadline is the earlier of its next sleep and, while
    /// it is running work, the next scheduler tick (10 ms): its timer
    /// interrupt re-arms a tick on unless it is parked, when it stretches
    /// to the idle interval (100 ms), and the first executor pass that
    /// runs work after a park pulls it back within a tick, once, not on
    /// every pass. A sleep's deadline is armed at the wheel quantum
    /// boundary that makes it due.
    #[test]
    fn a_running_processor_is_interrupted_every_tick_and_a_parked_one_keeps_its_long_deadline() {
        let cpu = RecordingSmpCpu::new(0, 1);
        let group = ExecutorGroup::new(single_node_pool(1));
        let executor = Executor::new(group, ProgressCounter::new(), ProcessorId::new(0));
        let timer = executor.timer(cpu.clone());
        let spawner = executor.spawner(cpu.clone());
        let now = cpu.now().ticks();
        let tick = cpu
            .timebase()
            .duration_to_ticks(core::time::Duration::from_millis(10));
        let long = cpu
            .timebase()
            .duration_to_ticks(core::time::Duration::from_millis(100));
        let armed = || cpu.deadlines().last().expect("a deadline was armed").1;
        let programmed = || cpu.deadlines().len();

        assert_eq!(armed(), now + tick, "a processor builds its timer running");

        group.publish_idle_state(ProcessorId::new(0), IdleState::Parked);
        timer.handle_interrupt();
        assert_eq!(
            armed(),
            now + long,
            "a parked processor stretches to the idle interval"
        );

        let parked_programs = programmed();
        assert_eq!(
            executor
                .run_until_stalled_with_stats(&timer)
                .runnable_count(),
            0
        );
        assert_eq!(
            programmed(),
            parked_programs,
            "a pass with no work keeps the long deadline"
        );

        group.publish_idle_state(ProcessorId::new(0), IdleState::Running);
        spawner.spawn_local_detached(async {});
        assert_eq!(
            executor
                .run_until_stalled_with_stats(&timer)
                .runnable_count(),
            1
        );
        assert_eq!(
            armed(),
            now + tick,
            "work after a park is interrupted within a tick"
        );
        let running_programs = programmed();
        for _ in 0..4 {
            spawner.spawn_local_detached(async {});
            executor.run_until_stalled_with_stats(&timer);
        }
        assert_eq!(
            programmed(),
            running_programs,
            "no arm per pass inside a tick"
        );

        timer.handle_interrupt();
        assert_eq!(
            armed(),
            now + tick,
            "a running processor's interrupt re-arms a tick on"
        );

        // The later sleep first: a cancelled sleep leaves its published
        // deadline in place until a fire after it passes, and this clock
        // never moves.
        let mut context = Context::from_waker(Waker::noop());
        let mut late = pin!(timer.sleep_until(Instant::new(now + long / 2)));
        assert!(late.as_mut().poll(&mut context).is_pending());
        group.publish_idle_state(ProcessorId::new(0), IdleState::Parked);
        timer.handle_interrupt();
        assert_eq!(
            armed(),
            wheel_due(&cpu, now + long / 2),
            "a parked processor wakes for its next sleep inside the idle interval"
        );

        group.publish_idle_state(ProcessorId::new(0), IdleState::Running);
        timer.handle_interrupt();
        assert_eq!(
            armed(),
            now + tick,
            "a running processor's interrupt re-arms a tick on, ahead of a later sleep"
        );
        let mut soon = pin!(timer.sleep_until(Instant::new(now + tick / 2)));
        assert!(soon.as_mut().poll(&mut context).is_pending());
        assert_eq!(
            armed(),
            wheel_due(&cpu, now + tick / 2),
            "a sleep sooner than the tick is armed"
        );
    }

    #[test]
    fn the_poll_window_grows_after_a_short_park_and_shrinks_after_a_long_one() {
        // One tick per nanosecond, and `now()` steps a microsecond a
        // read, so a poll window of N ticks costs N/1000 loop passes.
        let cpu = SteppingClockCpu::new(1_000);
        let group = ExecutorGroup::new(single_node_pool(2));
        let executor = Executor::new(group, ProgressCounter::new(), ProcessorId::new(0));
        let timer = executor.timer(cpu.clone());
        let idle = &executor.group.queues(ProcessorId::new(0)).idle;
        let grow_start = cpu.timebase().duration_to_ticks(IDLE_POLL_GROW_START);
        let max = cpu.timebase().duration_to_ticks(IDLE_POLL_MAX);
        assert_eq!(idle.poll_limit_ticks(), 0);

        // A park shorter than the maximum window earns a poll window,
        // which then doubles per short park up to the cap.
        cpu.set_park_advance(max / 20);
        assert!(matches!(
            executor.park_until_work(&timer, || false),
            IdleOutcome::Parked { .. }
        ));
        assert_eq!(idle.poll_limit_ticks(), grow_start);
        for expected in [grow_start * 2, max, max] {
            assert!(matches!(
                executor.park_until_work(&timer, || false),
                IdleOutcome::Parked { .. }
            ));
            assert_eq!(idle.poll_limit_ticks(), expected);
        }

        // A park longer than the maximum window halves it.
        cpu.set_park_advance(max * 50);
        assert!(matches!(
            executor.park_until_work(&timer, || false),
            IdleOutcome::Parked { .. }
        ));
        assert_eq!(idle.poll_limit_ticks(), max / 2);
    }

    /// The root future's readiness is tested where the ready counts
    /// are: a root wake published before the park returns `Polled`
    /// with nothing in any queue. `park_current` panics if reached.
    #[test]
    fn a_ready_root_future_is_seen_before_the_park() {
        let cpu = SteppingClockCpu::new(1_000);
        cpu.forbid_park();
        let group = ExecutorGroup::new(single_node_pool(2));
        let executor = Executor::new(group, ProgressCounter::new(), ProcessorId::new(0));
        let timer = executor.timer(cpu.clone());
        let root_ready = AtomicBool::new(true);

        let outcome = executor.park_until_work(&timer, || root_ready.load(Ordering::SeqCst));

        assert!(matches!(outcome, IdleOutcome::Polled { .. }));
        assert_eq!(
            executor.group.queues(ProcessorId::new(0)).idle.state(),
            IdleState::Running
        );
    }

    /// The push that lands between the `Parked` store and the park is
    /// what the post-store re-test exists for: without it this parks
    /// under queued work. `park_current` panics if it is reached, so
    /// a `Polled` outcome is the re-test firing.
    #[test]
    fn work_pushed_after_parked_is_published_is_seen_before_the_park() {
        let cpu = SteppingClockCpu::new(1_000);
        cpu.forbid_park();
        let group = ExecutorGroup::new(single_node_pool(2));
        let executor = Executor::new(group, ProgressCounter::new(), ProcessorId::new(0));
        let timer = executor.timer(cpu.clone());
        executor.spawner(cpu).spawn_local_detached(async {});

        let outcome = executor.park_until_work(&timer, || false);

        assert!(matches!(outcome, IdleOutcome::Polled { .. }));
        assert_eq!(
            executor.group.queues(ProcessorId::new(0)).idle.state(),
            IdleState::Running
        );
    }

    /// Two nodes, processor 0 on node 0 and processor 1 on node 1, remote
    /// at Linux's default distance.
    fn two_nodes() -> &'static UserMemoryPool {
        TestMachine {
            processor_nodes: alloc::vec![0, 1],
            distances: alloc::vec![10, 20, 20, 10],
        }
        .pool(TEST_POOL_NODE_BYTES)
    }

    /// Three nodes, one processor each, with an asymmetric matrix: from
    /// node 0, node 2 is nearer than node 1, and from node 1, node 2 is
    /// nearer than node 0.
    fn three_nodes() -> &'static UserMemoryPool {
        TestMachine {
            processor_nodes: alloc::vec![0, 1, 2],
            #[rustfmt::skip]
            distances: alloc::vec![
                10, 30, 20,
                30, 10, 20,
                20, 20, 10,
            ],
        }
        .pool(TEST_POOL_NODE_BYTES)
    }

    /// The executor of `owner` over an explicit group for the machine
    /// `pool` describes, with every processor brought online, as a
    /// booted machine's are.
    fn executor_on(pool: &'static UserMemoryPool, owner: ProcessorId) -> Executor {
        test_processor_identity::set(owner);
        let group = ExecutorGroup::new(pool);
        let executor = Executor::new(group, ProgressCounter::new(), owner);
        for processor in 0..pool.locality().processor_count() {
            group.bring_processor_online(ProcessorId::new(processor as u16));
        }
        executor
    }

    /// Spawns, as `processor`, a kernel task that records `label` when it
    /// runs. A kernel task's home is the spawning processor's node.
    fn spawn_recording<CpuImpl: Cpu + Clone>(
        spawner: &Spawner<CpuImpl>,
        processor: u16,
        ran: &Arc<spin::Mutex<Vec<u16>>>,
        label: u16,
    ) {
        test_processor_identity::set(ProcessorId::new(processor));
        let ran = ran.clone();
        spawner.spawn_detached(async move { ran.lock().push(label) });
    }

    fn node_ready(executor: &Executor, node: usize) -> usize {
        executor.group.inner.nodes[node]
            .queue
            .shared
            .ready
            .load(Ordering::SeqCst)
    }

    fn local_ready(executor: &Executor, processor: u16) -> usize {
        executor
            .group
            .queues(ProcessorId::new(processor))
            .shared
            .ready
            .load(Ordering::SeqCst)
    }

    #[test]
    fn a_processor_runs_its_own_nodes_tasks_before_another_nodes() {
        let executor = executor_on(two_nodes(), ProcessorId::new(0));
        let cpu = RecordingSmpCpu::new(0, 2);
        let timer = executor.timer(cpu.clone());
        let spawner = executor.spawner(cpu);
        let ran = Arc::new(spin::Mutex::new(Vec::new()));
        // Node 1's tasks are queued first; queueing order does not
        // decide.
        spawn_recording(&spawner, 1, &ran, 1);
        spawn_recording(&spawner, 1, &ran, 1);
        spawn_recording(&spawner, 0, &ran, 0);
        spawn_recording(&spawner, 0, &ran, 0);
        assert_eq!(node_ready(&executor, 0), 2);
        assert_eq!(node_ready(&executor, 1), 2);

        test_processor_identity::set(ProcessorId::new(0));
        let stats = executor.run_until_stalled_with_stats(&timer);

        assert_eq!(*ran.lock(), [0, 0, 1, 1]);
        assert_eq!(stats.global_runnable_count(), 4);
    }

    #[test]
    fn a_processor_steals_from_the_nearest_node_first() {
        let executor = executor_on(three_nodes(), ProcessorId::new(0));
        let cpu = RecordingSmpCpu::new(0, 3);
        let timer = executor.timer(cpu.clone());
        let spawner = executor.spawner(cpu);
        let ran = Arc::new(spin::Mutex::new(Vec::new()));
        spawn_recording(&spawner, 1, &ran, 1);
        spawn_recording(&spawner, 2, &ran, 2);

        test_processor_identity::set(ProcessorId::new(0));
        executor.run_until_stalled_with_stats(&timer);

        assert_eq!(
            *ran.lock(),
            [2, 1],
            "node 2 is at 20 from node 0, node 1 at 30"
        );
    }

    /// A push to a node whose only processor is the pusher wakes the
    /// nearest node's parked processor first; when that nearer processor
    /// is running, the next push scans past it and wakes the parked
    /// processor further away, and relies on running processors only once
    /// no remote processor is parked.
    #[test]
    fn a_push_to_the_pushers_lone_node_wakes_the_nearest_nodes_parked_processor() {
        let executor = executor_on(three_nodes(), ProcessorId::new(0));
        let cpu = RecordingSmpCpu::new(1, 3);
        let spawner = executor.spawner(cpu.clone());
        executor.group.publish_parked(ProcessorId::new(0));
        executor.group.publish_parked(ProcessorId::new(2));

        spawner.spawn_detached(async {});
        assert_eq!(node_ready(&executor, 1), 1);
        assert_eq!(cpu.woken(), [ProcessorId::new(2)]);

        // Processor 2 is running again, while processor 0 is still parked:
        // the push scans past running processor 2 and wakes parked processor 0.
        executor
            .group
            .publish_idle_state(ProcessorId::new(2), IdleState::Running);
        spawner.spawn_detached(async {});
        assert_eq!(
            cpu.woken(),
            [ProcessorId::new(2), ProcessorId::new(0)],
            "a running nearer processor is passed over for a parked processor"
        );

        // With no remote processor parked, pushes send no wake IPI.
        spawner.spawn_detached(async {});
        assert_eq!(
            cpu.woken(),
            [ProcessorId::new(2), ProcessorId::new(0)],
            "no wake is sent once every remote processor is running or already waking"
        );
    }

    /// A processor about to park re-tests every node's queue, because it
    /// steals from all of them. `park_current` panics if it is reached.
    #[test]
    fn work_on_another_node_keeps_a_processor_from_parking() {
        let cpu = SteppingClockCpu::new(1_000);
        cpu.forbid_park();
        let executor = executor_on(two_nodes(), ProcessorId::new(0));
        let timer = executor.timer(cpu.clone());
        let spawner = executor.spawner(cpu);
        test_processor_identity::set(ProcessorId::new(1));
        spawner.spawn_detached(async {});
        test_processor_identity::set(ProcessorId::new(0));
        assert_eq!(node_ready(&executor, 1), 1);

        let outcome = executor.park_until_work(&timer, || false);

        assert!(matches!(outcome, IdleOutcome::Polled { .. }));
    }

    /// An instance's tasks are queued on its home, whichever processor
    /// spawns them: provisionally the node of the processor that
    /// registered it, then the node its first turn ran on, which later
    /// turns elsewhere do not move.
    #[test]
    fn an_instances_tasks_queue_on_the_node_its_first_turn_ran_on() {
        let executor = executor_on(two_nodes(), ProcessorId::new(0));
        let cpu = RecordingSmpCpu::new(1, 2);
        let registry = InstanceRegistry::new();
        let instance = registry.register("homed", 0);
        let activity = InstanceActivity::new(instance.clone(), 0);
        let turns = activity.turns();
        test_processor_identity::set(ProcessorId::new(0));
        let timer = executor.timer(cpu.clone());
        let spawner = executor
            .spawner(cpu)
            .instance_spawner(TaskFunding::Instance, &instance);

        spawner
            .try_spawn_detached(async {})
            .expect("the instance share has room");
        assert_eq!(
            (node_ready(&executor, 0), node_ready(&executor, 1)),
            (0, 1),
            "before any turn the home is the registering processor's node"
        );

        turns.begin(1).end(2);
        test_processor_identity::set(ProcessorId::new(1));
        turns.begin(3).end(4);
        test_processor_identity::set(ProcessorId::new(0));
        spawner
            .try_spawn_detached(async {})
            .expect("the instance share has room");
        assert_eq!(
            (node_ready(&executor, 0), node_ready(&executor, 1)),
            (1, 1),
            "the first turn, on processor 0, fixed the home on node 0"
        );

        let stats = executor.run_until_stalled_with_stats(&timer);
        assert_eq!(
            stats.global_runnable_count(),
            2,
            "processor 0 steals node 1's task once its own node is empty"
        );
        drop(turns);
        drop(activity);
    }

    /// A processor outside the online set is never a wake candidate: the
    /// walk from the pusher's node passes over the nearer node whose only
    /// processor is offline to the online one behind it.
    #[test]
    fn a_push_passes_over_an_offline_processor_to_the_nearest_online_one() {
        let executor = executor_on(three_nodes(), ProcessorId::new(0));
        let cpu = RecordingSmpCpu::new(0, 3);
        let spawner = executor.spawner(cpu.clone());
        for processor in 0..3 {
            executor.group.publish_parked(ProcessorId::new(processor));
        }
        executor.group.inner.online.remove(ProcessorId::new(2));

        // Node 0's own processor is the pusher; node 2 is at 20 and node 1
        // at 30 from it.
        spawner.spawn_detached(async {});
        assert_eq!(node_ready(&executor, 0), 1);
        assert_eq!(
            cpu.woken(),
            [ProcessorId::new(1)],
            "offline processor 2 is passed over for online processor 1"
        );
    }

    /// A processor going offline leaves its node's queue where it is, and
    /// its successor — parked, on another node — is woken for it and
    /// steals it.
    #[test]
    fn a_departing_processors_node_queue_is_stolen_by_its_successor() {
        let executor0 = executor_on(two_nodes(), ProcessorId::new(0));
        let cpu = RecordingSmpCpu::new(1, 2);
        let executor1 = Executor::new(
            executor0.group(),
            ProgressCounter::new(),
            ProcessorId::new(1),
        );
        let spawner1 = executor1.spawner(cpu.clone());
        let ran = Arc::new(spin::Mutex::new(Vec::new()));
        spawn_recording(&spawner1, 1, &ran, 1);
        assert_eq!(node_ready(&executor0, 1), 1);
        executor0.group.publish_parked(ProcessorId::new(0));
        let woken_before = cpu.woken().len();

        assert_eq!(executor1.take_offline(&cpu, ProcessorId::new(0)), Ok(()));
        assert!(!executor0.group.inner.online.contains(ProcessorId::new(1)));
        assert_eq!(cpu.woken()[woken_before..], [ProcessorId::new(0)]);
        assert_eq!(node_ready(&executor0, 1), 1, "the queue stays on node 1");

        test_processor_identity::set(ProcessorId::new(0));
        let timer = executor0.timer(cpu.clone());
        let stats = executor0.run_until_stalled_with_stats(&timer);
        assert_eq!(*ran.lock(), [1]);
        assert_eq!(stats.global_runnable_count(), 1);
    }

    use core::mem::size_of_val;
    use core::sync::atomic::AtomicUsize;
    use core::task::Poll;

    use super::{READY_BATCH_TASKS, TASK_ARENA_ALIGN, Timer};

    /// Every ready queue held this many tasks before #615, and a push
    /// past it panicked the kernel.
    const OLD_READY_QUEUE_CAPACITY: usize = READY_BATCH_TASKS * 4;

    /// An isolated executor of processor 0 on a one-processor, one-node
    /// machine, whose one node queue is the machine-wide queue.
    fn single_processor_executor() -> Executor {
        test_processor_identity::set(ProcessorId::new(0));
        let group = ExecutorGroup::new(single_node_pool(1));
        Executor::new(group, ProgressCounter::new(), ProcessorId::new(0))
    }

    /// A future that counts its one run and fits the arena's smallest
    /// block, so the arena admits `TEST_SHARE_BYTES / TASK_ARENA_ALIGN`
    /// of them.
    async fn counting_task(ran: Arc<AtomicUsize>) {
        ran.fetch_add(1, Ordering::Relaxed);
    }

    /// Runs passes until one finds nothing to run, and returns how many
    /// local and global tasks ran in all.
    fn run_to_stall<CpuImpl: Cpu + Clone>(
        executor: &Executor,
        timer: &Timer<CpuImpl>,
    ) -> (usize, usize) {
        let (mut local, mut global) = (0, 0);
        loop {
            let stats = executor.run_until_stalled_with_stats(timer);
            if stats.runnable_count() == 0 {
                return (local, global);
            }
            local += stats.local_runnable_count();
            global += stats.global_runnable_count();
        }
    }

    /// #615, global queue: the arena is the only thing that refuses an
    /// instance task, so more tasks than the old queue capacity can be
    /// runnable at once, and every one of them runs.
    #[test]
    fn every_instance_task_the_arena_admits_is_queued_globally_and_runs() {
        let executor = single_processor_executor();
        let timer = executor.timer(TestCpu::new());
        let registry = InstanceRegistry::new();
        let instance = registry.register("global-storm", 0);
        let spawner = executor
            .spawner(TestCpu::new())
            .instance_spawner(TaskFunding::Instance, &instance);
        let ran = Arc::new(AtomicUsize::new(0));
        assert!(size_of_val(&counting_task(ran.clone())) <= TASK_ARENA_ALIGN);

        let mut accepted = 0;
        while spawner
            .try_spawn_detached(counting_task(ran.clone()))
            .is_ok()
        {
            accepted += 1;
        }

        // The arena, and only the arena, refused the spawn that ended the
        // loop; none of the accepted tasks has run, so all are queued.
        assert_eq!(accepted, TEST_SHARE_BYTES / TASK_ARENA_ALIGN);
        assert!(accepted > OLD_READY_QUEUE_CAPACITY);
        assert_eq!(node_ready(&executor, 0), accepted);
        assert_eq!(run_to_stall(&executor, &timer), (0, accepted));
        assert_eq!(ran.load(Ordering::Relaxed), accepted);
    }

    /// #615, local queue: the same for tasks bound to the spawning
    /// processor.
    #[test]
    fn every_local_instance_task_the_arena_admits_is_queued_locally_and_runs() {
        let executor = single_processor_executor();
        let timer = executor.timer(TestCpu::new());
        let registry = InstanceRegistry::new();
        let instance = registry.register("local-storm", 0);
        let spawner = executor
            .spawner(TestCpu::new())
            .instance_spawner(TaskFunding::Instance, &instance);
        let ran = Arc::new(AtomicUsize::new(0));

        let mut accepted = 0;
        while spawner
            .try_spawn_local_detached(counting_task(ran.clone()))
            .is_ok()
        {
            accepted += 1;
        }

        assert_eq!(accepted, TEST_SHARE_BYTES / TASK_ARENA_ALIGN);
        assert!(accepted > OLD_READY_QUEUE_CAPACITY);
        assert_eq!(local_ready(&executor, 0), accepted);
        assert_eq!(run_to_stall(&executor, &timer), (accepted, 0));
        assert_eq!(ran.load(Ordering::Relaxed), accepted);
    }

    /// Tasks that park until a gate opens, and the wakers they leave
    /// behind.
    struct Gate {
        open: bool,
        wakers: Vec<Waker>,
    }

    struct WaitForGate(Arc<std::sync::Mutex<Gate>>);

    impl core::future::Future for WaitForGate {
        type Output = ();

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let mut gate = self.0.lock().expect("the gate lock is never poisoned");
            if gate.open {
                return Poll::Ready(());
            }
            gate.wakers.push(cx.waker().clone());
            Poll::Pending
        }
    }

    /// #615, wake storm: one wake from another processor makes three
    /// times the old capacity runnable on the global queue at once.
    #[test]
    fn a_wake_storm_from_another_processor_runs_every_parked_task() {
        const TASKS: usize = OLD_READY_QUEUE_CAPACITY * 3;

        let executor = single_processor_executor();
        let timer = executor.timer(TestCpu::new());
        let spawner = executor.spawner(TestCpu::new());
        let gate = Arc::new(std::sync::Mutex::new(Gate {
            open: false,
            wakers: Vec::new(),
        }));
        let done = Arc::new(AtomicUsize::new(0));
        for _ in 0..TASKS {
            let gate = WaitForGate(gate.clone());
            let done = done.clone();
            spawner.spawn_detached(async move {
                gate.await;
                done.fetch_add(1, Ordering::Relaxed);
            });
        }

        // Every task runs once and parks on the gate.
        assert_eq!(run_to_stall(&executor, &timer), (0, TASKS));
        assert_eq!(done.load(Ordering::Relaxed), 0);
        assert_eq!(node_ready(&executor, 0), 0);

        let opener = {
            let gate = gate.clone();
            std::thread::spawn(move || {
                crate::test_processor_identity::set(ProcessorId::new(1));
                let wakers = {
                    let mut gate = gate.lock().expect("the gate lock is never poisoned");
                    gate.open = true;
                    core::mem::take(&mut gate.wakers)
                };
                for waker in wakers {
                    waker.wake();
                }
            })
        };
        opener.join().expect("the waking thread panicked");

        assert_eq!(node_ready(&executor, 0), TASKS);
        assert_eq!(run_to_stall(&executor, &timer), (0, TASKS));
        assert_eq!(done.load(Ordering::Relaxed), TASKS);
    }

    /// Dropping an `Executor` between two passes loses nothing: what it
    /// had taken off its inbox and not yet run goes back to the group,
    /// and the next executor for the processor runs it.
    #[test]
    fn work_left_in_a_dropped_executors_run_list_is_run_by_the_next_executor() {
        const LEFT_OVER: usize = 16;

        crate::test_processor_identity::set(ProcessorId::new(0));
        let ran = Arc::new(AtomicUsize::new(0));
        let group = ExecutorGroup::new(single_node_pool(1));
        let executor = Executor::new(group, ProgressCounter::new(), ProcessorId::new(0));
        let timer = executor.timer(TestCpu::new());
        let spawner = executor.spawner(TestCpu::new());
        for _ in 0..READY_BATCH_TASKS + LEFT_OVER {
            spawner.spawn_local_detached(counting_task(ran.clone()));
        }

        // One pass runs a batch and leaves the rest in the run list.
        let stats = executor.run_until_stalled_with_stats(&timer);
        assert_eq!(stats.local_runnable_count(), READY_BATCH_TASKS);
        assert_eq!(ran.load(Ordering::Relaxed), READY_BATCH_TASKS);
        assert_eq!(local_ready(&executor, 0), LEFT_OVER);
        drop(executor);

        let executor = Executor::new(group, ProgressCounter::new(), ProcessorId::new(0));
        let timer = executor.timer(TestCpu::new());
        assert_eq!(local_ready(&executor, 0), LEFT_OVER);
        assert_eq!(run_to_stall(&executor, &timer), (LEFT_OVER, 0));
        assert_eq!(ran.load(Ordering::Relaxed), READY_BATCH_TASKS + LEFT_OVER);
    }

    use super::{GUEST_TIME_SLICE, SERVICE_INTERVAL_RUNS};
    use crate::exec::yield_now;
    use crate::test_support::ManualClockCpu;

    /// A local task that requeues itself every run and counts them, until
    /// `stop` is set. `each_run` runs once per run, after the count.
    async fn self_rewaking_task(
        spins: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        each_run: impl Fn(usize) + 'static,
    ) {
        loop {
            let run = spins.fetch_add(1, Ordering::Relaxed) + 1;
            each_run(run);
            if stop.load(Ordering::Relaxed) {
                break;
            }
            yield_now().await;
        }
    }

    /// #704, count bound: a local task that requeues itself locally on
    /// every run keeps the local queue non-empty for good, and the global
    /// task queued behind it still runs within one service interval.
    /// `TestCpu`'s clock never moves, so only the count rule can fire.
    #[test]
    fn a_global_task_runs_within_the_service_interval_behind_a_self_rewaking_local_task() {
        let executor = single_processor_executor();
        let timer = executor.timer(TestCpu::new());
        let spawner = executor.spawner(TestCpu::new());
        let spins = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        spawner.spawn_local_detached(self_rewaking_task(spins.clone(), stop.clone(), |_| {}));

        // One full pass of spinner runs leaves the interval mid-count.
        let first = executor.run_until_stalled_with_stats(&timer);
        assert_eq!(first.local_runnable_count(), READY_BATCH_TASKS);
        let spins_at_push = spins.load(Ordering::Relaxed);

        let seen_at = Arc::new(AtomicUsize::new(usize::MAX));
        spawner.spawn_detached({
            let spins = spins.clone();
            let stop = stop.clone();
            let seen_at = seen_at.clone();
            async move {
                seen_at.store(spins.load(Ordering::Relaxed), Ordering::Relaxed);
                stop.store(true, Ordering::Relaxed);
            }
        });
        let second = executor.run_until_stalled_with_stats(&timer);

        assert_eq!(second.global_runnable_count(), 1);
        let seen_at = seen_at.load(Ordering::Relaxed);
        assert_ne!(seen_at, usize::MAX, "the global task never ran");
        assert!(
            seen_at - spins_at_push <= SERVICE_INTERVAL_RUNS as usize,
            "the global task waited {} spinner runs",
            seen_at - spins_at_push
        );
    }

    /// #704, time bound: when each run takes a whole guest slice, every
    /// run boundary is a service point, so the global task runs at the
    /// first one rather than up to a count interval later.
    #[test]
    fn a_global_task_runs_within_one_guest_slice_of_runs_that_each_take_a_slice() {
        let cpu = ManualClockCpu::new();
        let executor = single_processor_executor();
        let timer = executor.timer(cpu.clone());
        let spawner = executor.spawner(cpu.clone());
        let slice_nanos = u64::try_from(GUEST_TIME_SLICE.as_nanos())
            .expect("a guest time slice fits in nanoseconds");
        let spins = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        spawner.spawn_local_detached(self_rewaking_task(spins.clone(), stop.clone(), {
            let cpu = cpu.clone();
            move |_| cpu.advance(slice_nanos)
        }));

        let first = executor.run_until_stalled_with_stats(&timer);
        assert_eq!(first.local_runnable_count(), READY_BATCH_TASKS);
        let spins_at_push = spins.load(Ordering::Relaxed);

        let seen_at = Arc::new(AtomicUsize::new(usize::MAX));
        spawner.spawn_detached({
            let spins = spins.clone();
            let stop = stop.clone();
            let seen_at = seen_at.clone();
            async move {
                seen_at.store(spins.load(Ordering::Relaxed), Ordering::Relaxed);
                stop.store(true, Ordering::Relaxed);
            }
        });
        let second = executor.run_until_stalled_with_stats(&timer);

        assert_eq!(second.global_runnable_count(), 1);
        let seen_at = seen_at.load(Ordering::Relaxed);
        assert_ne!(seen_at, usize::MAX, "the global task never ran");
        assert!(
            seen_at - spins_at_push <= 2,
            "the global task waited {} spinner runs",
            seen_at - spins_at_push
        );
    }

    /// Runs a self-rewaking spinner that moves the clock `step_nanos` per
    /// run beside a task sleeping 100 us, and returns how many spinner
    /// runs passed between the first run that took the clock to the
    /// moment the wheel counts the sleep due and the run before the
    /// sleeper woke.
    fn expired_sleep_wake_distance(step_nanos: u64) -> usize {
        /// The timer wheel's quantum (`TIMER_WHEEL_QUANTUM`, 50 us): a
        /// sleep is due at its deadline rounded up to it.
        const WHEEL_QUANTUM_NANOS: u64 = 50_000;
        const SLEEP_NANOS: u64 = 100_000;

        let cpu = ManualClockCpu::new();
        let executor = single_processor_executor();
        let timer = executor.timer(cpu.clone());
        let spawner = executor.spawner(cpu.clone());
        let spins = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let due_nanos = Arc::new(AtomicU64::new(u64::MAX));
        let due_at = Arc::new(AtomicUsize::new(usize::MAX));
        let woke_at = Arc::new(AtomicUsize::new(usize::MAX));

        spawner.spawn_local_detached({
            let cpu = cpu.clone();
            let timer = timer.clone();
            let spins = spins.clone();
            let stop = stop.clone();
            let due_nanos = due_nanos.clone();
            let woke_at = woke_at.clone();
            async move {
                let deadline = cpu.now().ticks() + SLEEP_NANOS;
                due_nanos.store(
                    deadline.div_ceil(WHEEL_QUANTUM_NANOS) * WHEEL_QUANTUM_NANOS,
                    Ordering::Relaxed,
                );
                timer.sleep_until(Instant::new(deadline)).await;
                woke_at.store(spins.load(Ordering::Relaxed), Ordering::Relaxed);
                stop.store(true, Ordering::Relaxed);
            }
        });
        spawner.spawn_local_detached(self_rewaking_task(spins.clone(), stop.clone(), {
            let cpu = cpu.clone();
            let due_nanos = due_nanos.clone();
            let due_at = due_at.clone();
            move |run| {
                cpu.advance(step_nanos);
                if cpu.now().ticks() >= due_nanos.load(Ordering::Relaxed)
                    && due_at.load(Ordering::Relaxed) == usize::MAX
                {
                    due_at.store(run, Ordering::Relaxed);
                }
            }
        }));

        while executor
            .run_until_stalled_with_stats(&timer)
            .runnable_count()
            != 0
        {}

        let woke_at = woke_at.load(Ordering::Relaxed);
        let due_at = due_at.load(Ordering::Relaxed);
        assert_ne!(woke_at, usize::MAX, "the sleeper never woke");
        assert_ne!(due_at, usize::MAX, "the clock never passed the deadline");
        woke_at.saturating_sub(due_at)
    }

    /// #704, timer bound: an expired sleep behind a self-rewaking local
    /// task is fired at the first service point, whether that comes from
    /// the run count (1 us per run, so 61 runs stay inside one slice) or
    /// from the slice (1 ms per run).
    #[test]
    fn an_expired_sleep_fires_within_the_service_interval_behind_a_self_rewaking_local_task() {
        let by_count = expired_sleep_wake_distance(1_000);
        assert!(
            by_count <= SERVICE_INTERVAL_RUNS as usize + 1,
            "the sleep fired {by_count} spinner runs after it was due"
        );

        let by_slice = expired_sleep_wake_distance(1_000_000);
        assert!(
            by_slice <= 3,
            "the sleep fired {by_slice} spinner runs after it was due"
        );
    }

    /// `try_spawn_on` refuses an offline or out-of-range processor without
    /// altering its live task count or ready queue.
    #[test]
    fn try_spawn_on_refuses_offline_and_out_of_range_processors() {
        let executor0 = executor_on(two_nodes(), ProcessorId::new(0));
        let cpu = RecordingSmpCpu::new(0, 2);
        let spawner0 = executor0.spawner(cpu.clone());
        executor0.group.inner.online.remove(ProcessorId::new(1));

        let Err(refused) = spawner0.try_spawn_on(ProcessorId::new(1), async { 7usize }) else {
            panic!("offline processor cannot accept pinned tasks");
        };
        assert_eq!(refused.processor, ProcessorId::new(1));
        assert_eq!(
            executor0
                .group
                .queues(ProcessorId::new(1))
                .local_live
                .load(Ordering::SeqCst),
            0
        );
        assert_eq!(local_ready(&executor0, 1), 0);

        let Err(out_of_range) = spawner0.try_spawn_on(ProcessorId::new(9), async { 11usize })
        else {
            panic!("out-of-range processor is refused");
        };
        assert_eq!(out_of_range.processor, ProcessorId::new(9));
    }

    /// A task placed via `try_spawn_on` runs only on its pinned target across
    /// yields, wakes the target when parked, cannot be stolen by another
    /// processor, and blocks `take_offline` until it completes.
    #[test]
    fn try_spawn_on_pins_to_target_and_blocks_offline_until_done() {
        let executor0 = executor_on(two_nodes(), ProcessorId::new(0));
        let cpu0 = RecordingSmpCpu::new(0, 2);
        let cpu1 = RecordingSmpCpu::new(1, 2);
        let executor1 = Executor::new(
            executor0.group(),
            ProgressCounter::new(),
            ProcessorId::new(1),
        );
        executor0.group.publish_parked(ProcessorId::new(1));
        test_processor_identity::set(ProcessorId::new(0));

        let gate = Arc::new(std::sync::Mutex::new(Gate {
            open: false,
            wakers: Vec::new(),
        }));
        let observed = Arc::new(spin::Mutex::new(Vec::new()));
        let spawner0 = executor0.spawner(cpu0.clone());
        let handle = spawner0
            .try_spawn_on(ProcessorId::new(1), {
                let gate = gate.clone();
                let observed = observed.clone();
                async move {
                    observed
                        .lock()
                        .push(helios_hal::cpu::current_processor().id());
                    WaitForGate(gate).await;
                    observed
                        .lock()
                        .push(helios_hal::cpu::current_processor().id());
                }
            })
            .expect("online target accepts core-pinned task");

        assert_eq!(local_ready(&executor0, 1), 1);
        assert_eq!(cpu0.woken(), [ProcessorId::new(1)]);

        // Processor 0 cannot steal processor 1's core-pinned task.
        test_processor_identity::set(ProcessorId::new(0));
        let timer0 = executor0.timer(cpu0.clone());
        assert_eq!(run_to_stall(&executor0, &timer0), (0, 0));
        assert!(observed.lock().is_empty());

        // Processor 1 runs the first poll and yields at the gate.
        test_processor_identity::set(ProcessorId::new(1));
        let timer1 = executor1.timer(cpu1.clone());
        assert_eq!(run_to_stall(&executor1, &timer1), (1, 0));
        assert_eq!(*observed.lock(), [1]);

        // While the pinned task is still alive on processor 1, offline refuses.
        assert_eq!(
            executor1.take_offline(&cpu1, ProcessorId::new(0)),
            Err(super::PinnedTasks {
                processor: ProcessorId::new(1),
                live: 1,
            })
        );
        assert!(executor0.group.inner.online.contains(ProcessorId::new(1)));

        // Wake from processor 0: the resume goes back to processor 1 only.
        test_processor_identity::set(ProcessorId::new(0));
        let wakers = {
            let mut gate = gate.lock().expect("the gate lock is never poisoned");
            gate.open = true;
            core::mem::take(&mut gate.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
        assert_eq!(run_to_stall(&executor0, &timer0), (0, 0));
        assert_eq!(local_ready(&executor0, 1), 1);

        test_processor_identity::set(ProcessorId::new(1));
        assert_eq!(run_to_stall(&executor1, &timer1), (1, 0));
        assert_eq!(*observed.lock(), [1, 1]);
        drop(handle);

        assert_eq!(executor1.take_offline(&cpu1, ProcessorId::new(0)), Ok(()));
        assert!(!executor0.group.inner.online.contains(ProcessorId::new(1)));
    }

    /// A test CPU that models a hardware interrupt controller over
    /// [`crate::test_support::local_interrupts_masked`]: an interrupt raised
    /// while interrupts are unmasked runs its handler at once, whereas one
    /// raised while interrupts are masked stays pending in `irq_pending`,
    /// ends `park_current` without sleeping, and runs once `masked` drops.
    #[derive(Clone)]
    struct InterruptRaceCpu {
        nanos: Arc<AtomicU64>,
        now_calls: Arc<AtomicU64>,
        trigger_on_now_call: Arc<AtomicU64>,
        trigger_advance_ticks: Arc<AtomicU64>,
        irq_pending: Arc<AtomicBool>,
        wake_pending: Arc<AtomicBool>,
        slept_in_park: Arc<AtomicBool>,
        park_saw_masked: Arc<AtomicBool>,
        pending_waker: Arc<spin::Mutex<Option<Waker>>>,
        timebase: Timebase,
    }

    impl InterruptRaceCpu {
        fn new() -> Self {
            test_processor_identity::set(ProcessorId::new(0));
            Self {
                nanos: Arc::new(AtomicU64::new(0)),
                now_calls: Arc::new(AtomicU64::new(0)),
                trigger_on_now_call: Arc::new(AtomicU64::new(u64::MAX)),
                trigger_advance_ticks: Arc::new(AtomicU64::new(0)),
                irq_pending: Arc::new(AtomicBool::new(false)),
                wake_pending: Arc::new(AtomicBool::new(false)),
                slept_in_park: Arc::new(AtomicBool::new(false)),
                park_saw_masked: Arc::new(AtomicBool::new(false)),
                pending_waker: Arc::new(spin::Mutex::new(None)),
                timebase: Timebase::new(1_000_000_000),
            }
        }

        fn arm_local_irq_on_now_call(&self, call_index: u64, advance_ticks: u64, waker: Waker) {
            *self.pending_waker.lock() = Some(waker);
            self.trigger_advance_ticks
                .store(advance_ticks, Ordering::Relaxed);
            self.trigger_on_now_call
                .store(call_index, Ordering::Relaxed);
        }

        fn deliver_pending_irq(&self) {
            if let Some(waker) = self.pending_waker.lock().take() {
                waker.wake();
            }
        }

        fn raise_local_irq(&self) {
            if crate::test_support::local_interrupts_masked() {
                // Interrupts are masked: the interrupt latches in the
                // controller and stays pending until unmasking.
                self.irq_pending.store(true, Ordering::Release);
            } else {
                // Interrupts are unmasked: the handler runs immediately and
                // clears the interrupt before `park_current` is entered.
                self.deliver_pending_irq();
            }
        }
    }

    impl Cpu for InterruptRaceCpu {
        type Hypervisor = core::convert::Infallible;
        type Native = core::convert::Infallible;
        const TIMER_INTERRUPT: TimerInterrupt = TimerInterrupt::Deadline;

        fn processor_count(&self) -> usize {
            1
        }

        fn bootstrap_processor(&self) -> ProcessorId {
            ProcessorId::new(0)
        }

        fn park_current(&self, masked: LocalInterruptsMasked) {
            let is_masked = crate::test_support::local_interrupts_masked() && masked.was_enabled();
            self.park_saw_masked.store(is_masked, Ordering::Relaxed);
            let woke = self.wake_pending.swap(false, Ordering::AcqRel)
                || self.irq_pending.swap(false, Ordering::AcqRel);
            if !woke {
                self.slept_in_park.store(true, Ordering::Relaxed);
            }
            drop(masked);
            if woke {
                self.deliver_pending_irq();
            }
        }

        type WakeOnlyMask = ();

        fn mask_to_wake_only(&self) {
            panic!("this test platform never freezes")
        }

        fn park_wake_only(&self, _word: &core::sync::atomic::AtomicU8, _held: u8) {
            panic!("this test platform never freezes")
        }

        fn start_processor(&self, _processor: ProcessorId) {}

        fn wake_processor(&self, _processor: ProcessorId) {
            self.wake_pending.store(true, Ordering::Release);
        }

        fn stop_current(&self) {
            panic!("test CPU never stops a processor")
        }

        fn restart_processor(&self, _processor: ProcessorId) {
            panic!("test CPU never restarts a processor")
        }

        fn now(&self) -> Instant {
            let call = self.now_calls.fetch_add(1, Ordering::Relaxed);
            if call == self.trigger_on_now_call.load(Ordering::Relaxed) {
                let delta = self.trigger_advance_ticks.load(Ordering::Relaxed);
                self.nanos.fetch_add(delta, Ordering::Relaxed);
                self.raise_local_irq();
            }
            Instant::new(self.nanos.load(Ordering::Relaxed))
        }

        fn timebase(&self) -> Timebase {
            self.timebase
        }

        fn set_deadline(&self, _deadline: Instant) {}

        fn publish_executable(&self, _ptr: *const u8, _len: usize) {}

        fn unpublish_executable(&self, _ptr: *const u8, _len: usize) {}

        fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
            None
        }

        fn shutdown(&self) -> ! {
            panic!("test CPU cannot shut down")
        }

        fn reboot(&self) -> ! {
            panic!("test CPU cannot reboot")
        }
    }

    /// Regression for #616: an interrupt taken on the parking processor
    /// between the final ready-work re-test and `park_current` must not lose a
    /// local wake even though `LocalScheduler::schedule` skips
    /// `wake_processor` when the owner wakes itself.
    #[test]
    fn local_wake_arriving_between_retest_and_park_is_not_lost() {
        let executor = executor_on(single_node_pool(1), ProcessorId::new(0));
        let cpu = InterruptRaceCpu::new();
        let timer = executor.timer(cpu.clone());
        let spawner = executor.spawner(cpu.clone());

        let gate = Arc::new(std::sync::Mutex::new(Gate {
            open: false,
            wakers: Vec::new(),
        }));
        let completed = Arc::new(AtomicBool::new(false));
        let _handle = spawner.spawn_local({
            let gate = gate.clone();
            let completed = completed.clone();
            async move {
                WaitForGate(gate).await;
                completed.store(true, Ordering::Release);
            }
        });
        assert_eq!(run_to_stall(&executor, &timer), (1, 0));
        assert!(!completed.load(Ordering::Acquire));

        let local_waker = {
            let mut gate = gate.lock().expect("the gate lock is never poisoned");
            gate.open = true;
            gate.wakers
                .pop()
                .expect("suspended local task registered its waker")
        };

        // In `park_until_work` with `poll_limit_ticks == 0`:
        // call 0 = `started = cpu.now()`, call 1 = re-test `now = cpu.now()`,
        // call 2 = `parked_at = cpu.now()` (between the re-test and `park_current`).
        let base_calls = cpu.now_calls.load(Ordering::Relaxed);
        cpu.arm_local_irq_on_now_call(base_calls + 2, 0, local_waker);

        let outcome = executor.park_until_work(&timer, || false);
        assert!(matches!(outcome, IdleOutcome::Parked { .. }));
        assert!(
            cpu.park_saw_masked.load(Ordering::Relaxed),
            "park_current must be entered with local interrupts masked"
        );
        assert!(
            !cpu.slept_in_park.load(Ordering::Relaxed),
            "a local interrupt raised between the re-test and park_current must end the halt"
        );
        assert!(
            !crate::test_support::local_interrupts_masked(),
            "local interrupts must be unmasked after park_until_work returns"
        );
        assert_eq!(
            local_ready(&executor, 0),
            1,
            "the pending local interrupt must have queued the local task upon unmasking"
        );

        assert_eq!(run_to_stall(&executor, &timer), (1, 0));
        assert!(completed.load(Ordering::Acquire));
    }

    /// Regression for #616: a timer deadline that expires between the final
    /// `timer.is_due(now)` re-test and `park_current` stays pending under the
    /// interrupt mask and ends the halt immediately instead of sleeping until
    /// the next idle tick.
    #[test]
    fn local_timer_expiry_between_retest_and_park_is_not_lost() {
        let executor = executor_on(single_node_pool(1), ProcessorId::new(0));
        let cpu = InterruptRaceCpu::new();
        let timer = executor.timer(cpu.clone());

        let due = wheel_due(&cpu, 100);
        let mut cx = Context::from_waker(Waker::noop());
        let mut sleep = pin!(timer.sleep_until(Instant::new(100)));
        assert!(sleep.as_mut().poll(&mut cx).is_pending());

        // Advance the clock to the deadline on the `parked_at = cpu.now()`
        // call right after the final `timer.is_due(now)` re-test returned false.
        let base_calls = cpu.now_calls.load(Ordering::Relaxed);
        cpu.arm_local_irq_on_now_call(base_calls + 2, due, Waker::noop().clone());

        let outcome = executor.park_until_work(&timer, || false);
        assert!(matches!(outcome, IdleOutcome::Parked { .. }));
        assert!(cpu.park_saw_masked.load(Ordering::Relaxed));
        assert!(
            !cpu.slept_in_park.load(Ordering::Relaxed),
            "a timer interrupt raised between the re-test and park_current must end the halt"
        );
        assert!(!crate::test_support::local_interrupts_masked());
        assert_eq!(timer.fire_expired(), 1);
        assert!(sleep.as_mut().poll(&mut cx).is_ready());
    }

    /// The haltpoll loop keeps interrupts unmasked while polling, masks them
    /// before publishing `Parked` and running the final re-test, and unmasks
    /// them again on the `Polled` early return.
    #[test]
    fn park_until_work_masks_only_across_the_final_retest_and_park() {
        let executor = executor_on(single_node_pool(1), ProcessorId::new(0));
        let cpu = SteppingClockCpu::new(1_000);
        let timer = executor.timer(cpu.clone());
        let idle = &executor.group.queues(ProcessorId::new(0)).idle;

        // One short park earns a non-zero poll window.
        let max = cpu.timebase().duration_to_ticks(IDLE_POLL_MAX);
        cpu.set_park_advance(max / 20);
        assert!(matches!(
            executor.park_until_work(&timer, || false),
            IdleOutcome::Parked { .. }
        ));
        assert!(idle.poll_limit_ticks() > 0);
        assert!(!crate::test_support::local_interrupts_masked());

        // Now forbid parking and trigger readiness on the final (Parked) re-test.
        cpu.forbid_park();
        let observed = spin::Mutex::new(Vec::new());
        let outcome = executor.park_until_work(&timer, || {
            let state = idle.state();
            let masked = crate::test_support::local_interrupts_masked();
            observed.lock().push((state, masked));
            state == IdleState::Parked
        });

        assert!(matches!(outcome, IdleOutcome::Polled { .. }));
        assert!(!crate::test_support::local_interrupts_masked());
        assert_eq!(idle.state(), IdleState::Running);

        let observed = observed.into_inner();
        assert!(
            observed.len() >= 2,
            "expected at least one Polling observation followed by the Parked re-test"
        );
        let (final_state, final_masked) = *observed.last().expect("non-empty observations");
        assert_eq!(final_state, IdleState::Parked);
        assert!(
            final_masked,
            "the final re-test after publishing Parked must run with interrupts masked"
        );
        for &(state, masked) in &observed[..observed.len() - 1] {
            assert_eq!(state, IdleState::Polling);
            assert!(
                !masked,
                "interrupts must stay unmasked during the haltpoll spin"
            );
        }
    }

    #[test]
    fn idle_processor_reports_zero_and_busy_processor_reports_bounded_permille() {
        let executor0 = executor_on(two_nodes(), ProcessorId::new(0));
        test_processor_identity::set(ProcessorId::new(1));
        let executor1 = Executor::new(
            executor0.group(),
            ProgressCounter::new(),
            ProcessorId::new(1),
        );
        let cpu0 = SteppingClockCpu::new(0);
        let cpu1 = SteppingClockCpu::new(0);
        let mut sampler = super::ProcessorBusySampler::new(2);

        test_processor_identity::set(ProcessorId::new(0));
        let timer0 = executor0.timer(cpu0.clone());
        let spawner0 = executor0.spawner(cpu0.clone());

        test_processor_identity::set(ProcessorId::new(1));
        let timer1 = executor1.timer(cpu1.clone());
        let spawner1 = executor1.spawner(cpu1.clone());

        // Window 1: processor 0 runs 600 us of work and parks 400 us (> IDLE_POLL_MAX
        // so the haltpoll window stays at 0 on a zero-step manual clock);
        // processor 1 stays completely idle and parks 1 ms.
        test_processor_identity::set(ProcessorId::new(0));
        spawner0.spawn_local_detached({
            let cpu0 = cpu0.clone();
            async move {
                cpu0.advance(600_000);
            }
        });
        assert_eq!(
            executor0
                .run_until_stalled_with_stats(&timer0)
                .local_runnable_count(),
            1
        );
        cpu0.set_park_advance(400_000);
        assert!(matches!(
            executor0.park_until_work(&timer0, || false),
            IdleOutcome::Parked { .. }
        ));

        test_processor_identity::set(ProcessorId::new(1));
        assert_eq!(
            executor1
                .run_until_stalled_with_stats(&timer1)
                .runnable_count(),
            0
        );
        cpu1.set_park_advance(1_000_000);
        assert!(matches!(
            executor1.park_until_work(&timer1, || false),
            IdleOutcome::Parked { .. }
        ));

        let totals = executor0.group.processor_activity_totals(1_000_000);
        assert_eq!(totals[0].busy_ticks, 600_000);
        assert_eq!(totals[0].idle_ticks, 400_000);
        assert_eq!(totals[1].busy_ticks, 0);
        assert_eq!(totals[1].idle_ticks, 1_000_000);

        let window1 = sampler.sample(&totals);
        assert_eq!(window1, [600, 0]);
        assert!(window1.iter().all(|&permille| permille <= 1_000));

        // Window 2: processor 0 is idle (parks 500 us) while processor 1 runs
        // a 500 us compute-bound task with no park.
        test_processor_identity::set(ProcessorId::new(0));
        cpu0.set_park_advance(500_000);
        assert!(matches!(
            executor0.park_until_work(&timer0, || false),
            IdleOutcome::Parked { .. }
        ));

        test_processor_identity::set(ProcessorId::new(1));
        spawner1.spawn_local_detached({
            let cpu1 = cpu1.clone();
            async move {
                cpu1.advance(500_000);
            }
        });
        assert_eq!(
            executor1
                .run_until_stalled_with_stats(&timer1)
                .local_runnable_count(),
            1
        );

        let totals = executor0.group.processor_activity_totals(1_500_000);
        let window2 = sampler.sample(&totals);
        assert_eq!(window2, [0, 1_000]);
        assert!(window2.iter().all(|&permille| permille <= 1_000));

        // Window 3: zero elapsed ticks (e.g., offline processors) reports 0.
        let window3 = sampler.sample(&totals);
        assert_eq!(window3, [0, 0]);
    }

    #[test]
    fn processor_activity_accounts_in_flight_turns_and_clamps_permille() {
        let executor = executor_on(two_nodes(), ProcessorId::new(0));
        let cpu = SteppingClockCpu::new(0);
        test_processor_identity::set(ProcessorId::new(0));
        let timer = executor.timer(cpu.clone());
        let spawner = executor.spawner(cpu.clone());

        // Mid-task snapshot sees in-flight busy ticks before the task returns.
        let group = executor.group;
        let mid_task_totals = Arc::new(spin::Mutex::new(None));
        spawner.spawn_local_detached({
            let cpu = cpu.clone();
            let mid_task_totals = mid_task_totals.clone();
            async move {
                cpu.advance(250);
                let now = cpu.now().ticks();
                *mid_task_totals.lock() = Some(group.processor_activity_totals(now)[0]);
                cpu.advance(250);
            }
        });
        assert_eq!(
            executor
                .run_until_stalled_with_stats(&timer)
                .local_runnable_count(),
            1
        );
        let mid = mid_task_totals
            .lock()
            .expect("task captured mid-turn activity");
        assert_eq!(mid.busy_ticks, 250);
        assert_eq!(mid.idle_ticks, 0);
        assert_eq!(
            super::busy_permille_from_ticks(mid.busy_ticks, mid.idle_ticks),
            1_000
        );

        let after = group.processor_activity_totals(cpu.now().ticks())[0];
        assert_eq!(after.busy_ticks, 500);
        assert_eq!(after.idle_ticks, 0);

        // Edge cases: zero total and u64::MAX saturation stay within 0..=1000.
        assert_eq!(super::busy_permille_from_ticks(0, 0), 0);
        assert_eq!(super::busy_permille_from_ticks(u64::MAX, 0), 1_000);
        assert_eq!(super::busy_permille_from_ticks(u64::MAX, u64::MAX), 500);
        assert_eq!(super::busy_permille_from_ticks(0, u64::MAX), 0);
    }

    #[test]
    fn executor_and_local_join_handle_are_not_send_or_sync() {
        trait Fallback {
            fn is_send(&self) -> bool {
                false
            }
            fn is_sync(&self) -> bool {
                false
            }
        }
        struct Probe<T: ?Sized>(core::marker::PhantomData<T>);
        impl<T: ?Sized> Fallback for &Probe<T> {}
        impl<T: Send + ?Sized> Probe<T> {
            fn is_send(&self) -> bool {
                true
            }
        }
        impl<T: Sync + ?Sized> Probe<T> {
            fn is_sync(&self) -> bool {
                true
            }
        }

        assert!(!(&Probe::<Executor>(core::marker::PhantomData)).is_send());
        assert!(!(&Probe::<Executor>(core::marker::PhantomData)).is_sync());
        assert!(!(&Probe::<LocalJoinHandle<()>>(core::marker::PhantomData)).is_send());
        assert!(!(&Probe::<LocalJoinHandle<()>>(core::marker::PhantomData)).is_sync());
        assert!(Probe::<Spawner<TestCpu>>(core::marker::PhantomData).is_send());
        assert!(Probe::<ExecutorGroup>(core::marker::PhantomData).is_send());
        assert!(Probe::<ExecutorGroup>(core::marker::PhantomData).is_sync());
    }

    /// Issue #617: a `Spawner` created on processor 0 and carried to
    /// processor 1 by a global task must enqueue local spawns (`spawn_local`
    /// and `InstanceSpawner::try_spawn_local`) onto processor 1's own queue,
    /// never processor 0's, so `!Send` futures are only ever polled on the
    /// processor that created them.
    #[test]
    fn spawn_local_on_migrated_spawner_runs_only_on_the_spawning_processor() {
        let executor0 = executor_on(two_nodes(), ProcessorId::new(0));
        let cpu0 = RecordingSmpCpu::new(0, 2);
        let timer0 = executor0.timer(cpu0.clone());
        let spawner_from_0 = executor0.spawner(cpu0.clone());

        test_processor_identity::set(ProcessorId::new(1));
        let cpu1 = RecordingSmpCpu::new(1, 2);
        let executor1 = Executor::new(
            executor0.group(),
            ProgressCounter::new(),
            ProcessorId::new(1),
        );
        let timer1 = executor1.timer(cpu1.clone());

        // On processor 1, use the spawner obtained on processor 0 to spawn
        // `!Send` (`Rc<Cell<_>>`) local futures via both `Spawner::spawn_local`
        // and `InstanceSpawner::try_spawn_local`.
        let local_cell = alloc::rc::Rc::new(core::cell::Cell::new(0_u16));
        let handle_kernel = spawner_from_0.spawn_local({
            let cell = local_cell.clone();
            async move {
                assert_eq!(helios_hal::cpu::current_processor(), ProcessorId::new(1));
                cell.set(cell.get() + 10);
                helios_hal::cpu::current_processor()
            }
        });
        let registry = InstanceRegistry::new();
        let instance = registry.register("local-owner", 0);
        let instance_spawner = spawner_from_0.instance_spawner(TaskFunding::Instance, &instance);
        let handle_instance = instance_spawner
            .try_spawn_local({
                let cell = local_cell.clone();
                async move {
                    assert_eq!(helios_hal::cpu::current_processor(), ProcessorId::new(1));
                    cell.set(cell.get() + 20);
                    helios_hal::cpu::current_processor()
                }
            })
            .expect("instance share has capacity");

        assert_eq!(
            local_ready(&executor0, 0),
            0,
            "processor 0's local queue must stay empty"
        );
        assert_eq!(
            local_ready(&executor0, 1),
            2,
            "both local tasks must land on processor 1's local queue"
        );

        // Processor 0 finds nothing to run.
        test_processor_identity::set(ProcessorId::new(0));
        assert_eq!(run_to_stall(&executor0, &timer0), (0, 0));
        assert_eq!(local_cell.get(), 0);

        // Processor 1 runs both local tasks and updates the `!Send` state.
        test_processor_identity::set(ProcessorId::new(1));
        assert_eq!(run_to_stall(&executor1, &timer1), (2, 0));
        assert_eq!(local_cell.get(), 30);

        let mut cx = Context::from_waker(Waker::noop());
        let mut handle_kernel = pin!(handle_kernel);
        let mut handle_instance = pin!(handle_instance);
        assert_eq!(
            handle_kernel.as_mut().poll(&mut cx),
            Poll::Ready(ProcessorId::new(1))
        );
        assert_eq!(
            handle_instance.as_mut().poll(&mut cx),
            Poll::Ready(ProcessorId::new(1))
        );
    }

    /// Issue #617: two independent `ExecutorGroup` instances with different
    /// processor counts run concurrently without sharing ready queues, online
    /// sets, or timer bases.
    #[test]
    fn independent_executor_groups_run_concurrently_with_distinct_processor_counts() {
        let group_a = ExecutorGroup::new(single_node_pool(1));
        let group_b = ExecutorGroup::new(three_nodes());
        assert_eq!(group_a.possible_processors(), 1);
        assert_eq!(group_b.possible_processors(), 3);

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let a_ran = Arc::new(AtomicUsize::new(0));
        let b_ran = Arc::new(AtomicUsize::new(0));

        let thread_a = {
            let barrier = barrier.clone();
            let a_ran = a_ran.clone();
            std::thread::spawn(move || {
                test_processor_identity::set(ProcessorId::new(0));
                let executor = Executor::new(group_a, ProgressCounter::new(), ProcessorId::new(0));
                group_a.bring_processor_online(ProcessorId::new(0));
                let timer = executor.timer(TestCpu::new());
                let spawner = executor.spawner(TestCpu::new());
                barrier.wait();
                for _ in 0..32 {
                    spawner.spawn_detached(counting_task(a_ran.clone()));
                    spawner.spawn_local_detached(counting_task(a_ran.clone()));
                }
                let (local, global) = run_to_stall(&executor, &timer);
                assert_eq!((local, global), (32, 32));
                assert_eq!(group_a.online_processor_count(), 1);
            })
        };

        let thread_b = {
            let barrier = barrier.clone();
            let b_ran = b_ran.clone();
            std::thread::spawn(move || {
                test_processor_identity::set(ProcessorId::new(0));
                let executor = Executor::new(group_b, ProgressCounter::new(), ProcessorId::new(0));
                for id in 0..3_u16 {
                    group_b.bring_processor_online(ProcessorId::new(id));
                }
                let timer = executor.timer(TestCpu::new());
                let spawner = executor.spawner(TestCpu::new());
                barrier.wait();
                for _ in 0..48 {
                    spawner.spawn_detached(counting_task(b_ran.clone()));
                }
                let (local, global) = run_to_stall(&executor, &timer);
                assert_eq!((local, global), (0, 48));
                assert_eq!(group_b.online_processor_count(), 3);
            })
        };

        thread_a.join().expect("group_a thread panicked");
        thread_b.join().expect("group_b thread panicked");
        assert_eq!(a_ran.load(Ordering::Relaxed), 64);
        assert_eq!(b_ran.load(Ordering::Relaxed), 48);
    }

    /// Issue #617: a global push scans past running and polling processors
    /// to wake a parked processor whenever one exists, even when the global
    /// queue already holds more tasks than processors, and sends no duplicate
    /// IPI once every remote processor is running, polling, or waking.
    #[test]
    fn global_push_scans_past_busy_and_polling_processors_to_wake_parked_ones_even_with_backlog() {
        let executor = executor_on(single_node_pool(4), ProcessorId::new(0));
        let cpu = RecordingSmpCpu::new(0, 4);
        let spawner = executor.spawner(cpu.clone());
        let group = executor.group();

        // Processors 1 and 2 are busy/polling, processor 3 is running too:
        // build a backlog larger than the processor count — zero wakes.
        group.publish_idle_state(ProcessorId::new(1), IdleState::Running);
        group.publish_idle_state(ProcessorId::new(2), IdleState::Polling);
        group.publish_idle_state(ProcessorId::new(3), IdleState::Running);
        for _ in 0..8 {
            spawner.spawn_detached(async {});
        }
        assert_eq!(node_ready(&executor, 0), 8);
        assert!(cpu.woken().is_empty());

        // Processor 3 parks while the backlog is already >= processor count.
        // The next global push must scan past P1 (Running) and P2 (Polling)
        // and wake P3.
        group.publish_parked(ProcessorId::new(3));
        spawner.spawn_detached(async {});
        assert_eq!(cpu.woken(), [ProcessorId::new(3)]);

        // P3 is now `Waking` and no processor is `Parked`: another push sends
        // no duplicate IPI.
        spawner.spawn_detached(async {});
        assert_eq!(cpu.woken(), [ProcessorId::new(3)]);

        // Park P1 and P2: two pushes wake both distinct processors (one IPI
        // each), and a third push sends no further IPI.
        group.publish_parked(ProcessorId::new(1));
        group.publish_parked(ProcessorId::new(2));
        spawner.spawn_detached(async {});
        spawner.spawn_detached(async {});
        spawner.spawn_detached(async {});
        let extra = &cpu.woken()[1..];
        assert_eq!(extra.len(), 2);
        assert!(extra.contains(&ProcessorId::new(1)));
        assert!(extra.contains(&ProcessorId::new(2)));
    }

    #[test]
    fn park_until_work_with_poller_wakes_in_poll_and_rearms_under_irq_mask_before_park() {
        struct RecordingPoller {
            poll_ready: AtomicBool,
            prepare_abort: AtomicBool,
            poll_calls: AtomicUsize,
            prepare_saw_masked: AtomicBool,
            prepare_calls: AtomicUsize,
            leave_saw_unmasked: AtomicBool,
            leave_calls: AtomicUsize,
        }

        impl crate::IdlePoller for RecordingPoller {
            fn poll(&self) -> bool {
                self.poll_calls.fetch_add(1, Ordering::Relaxed);
                self.poll_ready.load(Ordering::Relaxed)
            }

            fn prepare_park(&self) -> bool {
                self.prepare_calls.fetch_add(1, Ordering::Relaxed);
                self.prepare_saw_masked.store(
                    crate::test_support::local_interrupts_masked(),
                    Ordering::Relaxed,
                );
                self.prepare_abort.load(Ordering::Relaxed)
            }

            fn leave_park(&self) {
                self.leave_calls.fetch_add(1, Ordering::Relaxed);
                self.leave_saw_unmasked.store(
                    !crate::test_support::local_interrupts_masked(),
                    Ordering::Relaxed,
                );
            }
        }

        let executor = executor_on(single_node_pool(1), ProcessorId::new(0));
        let cpu = SteppingClockCpu::new(1_000);
        let timer = executor.timer(cpu.clone());
        let max = cpu.timebase().duration_to_ticks(IDLE_POLL_MAX);
        cpu.set_park_advance(max / 20);

        let poller = RecordingPoller {
            poll_ready: AtomicBool::new(false),
            prepare_abort: AtomicBool::new(false),
            poll_calls: AtomicUsize::new(0),
            prepare_saw_masked: AtomicBool::new(false),
            prepare_calls: AtomicUsize::new(0),
            leave_saw_unmasked: AtomicBool::new(false),
            leave_calls: AtomicUsize::new(0),
        };

        // 1. Clean park: prepare_park runs under LocalInterruptsMasked,
        //    park_current runs, and leave_park runs after unmasking.
        let outcome = executor.park_until_work_with_poller(&timer, || false, &poller);
        assert!(matches!(outcome, IdleOutcome::Parked { .. }));
        assert_eq!(poller.prepare_calls.load(Ordering::Relaxed), 1);
        assert!(poller.prepare_saw_masked.load(Ordering::Relaxed));
        assert_eq!(poller.leave_calls.load(Ordering::Relaxed), 1);
        assert!(poller.leave_saw_unmasked.load(Ordering::Relaxed));

        // 2. Poll window is now active; poll() returning true wakes without
        //    calling prepare_park or park_current.
        cpu.forbid_park();
        poller.poll_ready.store(true, Ordering::Relaxed);
        let outcome = executor.park_until_work_with_poller(&timer, || false, &poller);
        assert!(matches!(outcome, IdleOutcome::Polled { .. }));
        assert_eq!(poller.prepare_calls.load(Ordering::Relaxed), 1);
        assert_eq!(poller.leave_calls.load(Ordering::Relaxed), 1);

        // 3. If poll() stays false until the window expires, prepare_park()
        //    returning true under LocalInterruptsMasked aborts park_current.
        poller.poll_ready.store(false, Ordering::Relaxed);
        poller.prepare_abort.store(true, Ordering::Relaxed);
        let outcome = executor.park_until_work_with_poller(&timer, || false, &poller);
        assert!(matches!(outcome, IdleOutcome::Polled { .. }));
        assert_eq!(poller.prepare_calls.load(Ordering::Relaxed), 2);
        assert!(poller.prepare_saw_masked.load(Ordering::Relaxed));
        assert_eq!(poller.leave_calls.load(Ordering::Relaxed), 1);
        assert!(!crate::test_support::local_interrupts_masked());
    }
}
