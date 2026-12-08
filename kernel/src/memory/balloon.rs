//! The memory balloon: giving guest memory back to the host, and
//! telling the host which of it is idle.
//!
//! A balloon is a negotiation about how much memory the guest keeps.
//! The host publishes a target; the guest takes that many pages out of
//! its own pool, hands them over, and reports how many it actually
//! managed. Lowering the target hands them back.
//!
//! # Which memory
//!
//! Only user memory. The kernel heap running dry is fatal — there is
//! nothing to kill and nothing to reclaim — so it is not memory a host
//! may ask for. User memory is the pool wasm linear memories come from:
//! it is the bulk of the machine, it is page-granular, and its
//! exhaustion costs an instance rather than the kernel. The balloon
//! therefore draws from the frames the user pool has free, never from
//! frames an instance is using.
//!
//! # How far
//!
//! Inflation stops at the pressure floor
//! ([`PressureLevel::Red`](crate::PressureLevel)): the balloon never
//! takes the pool below a quarter free, so a host that asks for more
//! memory than the guest can spare gets what the guest can spare and an
//! `actual` that says so, rather than an OOM-killed instance. With
//! VIRTIO_BALLOON_F_DEFLATE_ON_OOM the reverse also holds: when the
//! runtime is about to condemn an instance for want of memory, the
//! balloon gives everything back first and stays down until the host
//! moves the target again.
//!
//! # Free-page reporting
//!
//! Reporting gives nothing up. It names runs of memory the guest is not
//! using so the host can drop the physical pages behind them; the guest
//! reads them back as zeroes and may allocate them at any time. The
//! frame allocator marks a reported run so the next allocation of it is
//! zeroed, and the reporting pass only runs when free memory has
//! actually grown since the last one — re-reporting an idle pool every
//! two seconds would cost the host a page walk for nothing.
//!
//! # Addressing
//!
//! Frames are named in the kernel's direct map, as everywhere else in
//! [`helios_hal::pmm`]. The driver turns them into bus addresses through
//! the same DMA pool it translates every other buffer with, so a backend
//! whose direct map is offset needs no balloon-specific handling.
//!
//! # A reset device
//!
//! A balloon device that was reset and brought back by its driver holds
//! nothing: the frames the guest inflated into it and the free pages it
//! reported are forgotten. The guest still has those frames out of its
//! pool, and the host may have discarded what was in them. Resynchronising
//! returns every inflated run to the node it came from marked reported
//! ([`PhysFrameAllocator::deallocate_reported`]), so whoever allocates it
//! next gets zeroes; publishes an `actual` and a reported total of zero,
//! which is what the device holds; and has the next reporting pass offer
//! every free frame on every node again, marked or not, because the
//! device remembers none of them. The host's target is then followed
//! afresh.
//!
//! Concurrency contract: the inflated-run list is owned by the single
//! task that services the target, so it needs no lock. Every other
//! participant — the configuration-change forwarder, the reporting task,
//! the statistics task, the runtime's out-of-memory path, and the
//! machine reactions task asking for a resynchronisation — reaches that
//! task through [`BalloonHandle`], which is atomics and a notification.
//! A device reset is recorded on the machine generation before the
//! machine thaws, and the service reads that count (one `Acquire` load)
//! before every inflate, deflate or `actual` it puts to the device: from
//! the moment a reset is recorded until the reactions task asks for the
//! resynchronisation and the service has carried it out, the service
//! tells the device nothing about `runs`, so no run is ever handed to,
//! or claimed back from, a device the service has not caught up with. A
//! request that was with the device when the machine froze was completed
//! by the driver's quiesce, before the reset, and its run is one of
//! those returned. Free-page reports and hints are not held back: they
//! give nothing up, and a reset device may be offered a free page at any
//! time.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use core::time::Duration;

use arrayvec::ArrayVec;
use helios_hal::balloon::{MemoryBalloon, MemoryStat, MemoryStatTag};
use helios_hal::cpu::Cpu;
use helios_hal::numa::NodeId;
use helios_hal::pmm::{FrameAllocStats, PhysFrame, PhysFrameAllocator, PhysFrameRange};
use helios_hal::watchdog::Watchdog;
use triomphe::Arc;

use crate::Notify;
use crate::machine::MachineGenerationHandle;
use crate::memory::reported::MAX_FREE_RUN_BATCH;
use crate::memory::user::installed_user_memory_pool;
use crate::{Kernel, Timer};

/// How often the reporting task looks for newly freed memory.
pub const FREE_PAGE_REPORT_INTERVAL: Duration = Duration::from_secs(2);

/// Shortest run worth reporting, in frames.
///
/// The host reclaims a reported run by dropping the physical pages
/// behind it, which it can only do a host page at a time; naming
/// scattered single frames costs it a syscall each and reclaims almost
/// nothing. Two megabytes is the granularity Linux's own page reporting
/// settled on for the same reason.
const MIN_REPORT_RUN_FRAMES: usize = 512;

/// Runs one reporting pass names at most.
///
/// The real bound is how much of the pool sits above the pressure floor
/// — a pass holds every run it names, so it must not be able to squeeze
/// the pool while it works. This is the ceiling on top of that.
const REPORT_RUNS_PER_PASS: usize = MAX_FREE_RUN_BATCH;

/// Frames one inflate request takes out of the pool.
///
/// Asking for a whole target's worth of contiguous memory would fail on
/// any fragmented pool; two megabytes is large enough that the request
/// count stays small and small enough to still be satisfiable.
const INFLATE_RUN_FRAMES: usize = 512;

/// Runs the balloon may hold at once.
///
/// At [`INFLATE_RUN_FRAMES`] each that is a gigabyte of balloon, which
/// is more than a host can ask of any guest this kernel runs on. A host
/// that asks for more gets what fits and an honest `actual`.
const MAX_INFLATED_RUNS: usize = 512;

/// Runs the balloon moves between two publications of `actual`.
///
/// The host watches `actual` to see the guest following its target, and
/// a long move should not look like a stall — but every publication is a
/// device configuration write the host turns into an event, so
/// publishing per run buries the host in them. Every few runs is
/// progress the host can see without a storm.
const ACTUAL_PUBLISH_RUNS: usize = 64;

/// The share of the pool the balloon leaves free when inflating.
///
/// This is [`PressureLevel::Red`](crate::PressureLevel)'s boundary: the
/// point below which the runtime starts killing instances to make room.
/// A balloon that inflated past it would be manufacturing the pressure
/// the OOM killer then acts on.
const PRESSURE_FLOOR_DIVISOR: usize = 4;

/// Free-page reporting and hinting only run while the node is Green
/// (at least half free, [`PressureLevel::Yellow`](crate::PressureLevel)'s
/// boundary).
const REPORT_FLOOR_DIVISOR: usize = 2;

/// Maximum free memory left un-held in the buddy allocator for concurrent
/// allocations during a free-page reporting pass (16 MiB). Smaller pools cap
/// this at `total_frames / PRESSURE_FLOOR_DIVISOR` (25 %).
const REPORT_HEADROOM_FRAMES: usize = 4096;

/// Every node's bit in a per-node word such as
/// `BalloonShared::reports_forgotten`.
const EVERY_NODE: u64 = u64::MAX;

/// What the balloon holds, as observers see it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BalloonStats {
    /// Bytes the host has asked the guest to give up.
    pub target_bytes: u64,
    /// Bytes the guest has actually given up.
    pub actual_bytes: u64,
    /// Bytes named to the host as free in the last reporting pass.
    pub reported_bytes: u64,
    /// Cumulative bytes named to the host as free across every reporting pass.
    pub reported_bytes_total: u64,
}

/// A shared view of the balloon for observers and the OOM path.
#[derive(Clone)]
pub struct BalloonHandle {
    shared: Arc<BalloonShared>,
}

struct BalloonShared {
    target_pages: AtomicU32,
    actual_pages: AtomicU32,
    reported_bytes: AtomicU64,
    reported_bytes_total: AtomicU64,
    /// Set by the runtime's out-of-memory path.
    deflate_requested: AtomicBool,
    /// Set by the machine reactions task when the device was reset.
    resync_requested: AtomicBool,
    /// One bit per node ([`NodeId::index`]), set for every node by a
    /// resynchronisation and taken by the reporting task: the device
    /// remembers no report, so the next pass over a node offers every
    /// free frame on it, whether the pool has it marked reported or not.
    /// A node's bit stays set until a pass names something on it.
    /// `MAX_NODES` is 64, so one word holds every node.
    reports_forgotten: AtomicU64,
    /// Wakes the task that owns the inflated runs.
    ///
    /// One consumer, level-triggered: every raise means "the target or
    /// the pressure state moved, look again", so a single pending wake
    /// covers however many raises landed while the service was busy.
    /// Signalling it with `notify_all` would be a bug rather than an
    /// over-approximation — that call banks permits for waits that have
    /// not happened yet, so the service's next park would return
    /// immediately and its loop would stop yielding to the executor.
    work: Notify,
    /// Seqlock generation counter guarding `inflated_len`,
    /// `inflated_starts`, and `inflated_counts`. Odd while the single
    /// writer (`BalloonService`) updates the mirror, even when quiescent.
    inflated_seq: AtomicU64,
    inflated_len: AtomicUsize,
    inflated_starts: Box<[AtomicUsize; MAX_INFLATED_RUNS]>,
    inflated_counts: Box<[AtomicUsize; MAX_INFLATED_RUNS]>,
}

impl BalloonHandle {
    fn new() -> Self {
        Self {
            shared: Arc::new(BalloonShared {
                target_pages: AtomicU32::new(0),
                actual_pages: AtomicU32::new(0),
                reported_bytes: AtomicU64::new(0),
                reported_bytes_total: AtomicU64::new(0),
                deflate_requested: AtomicBool::new(false),
                resync_requested: AtomicBool::new(false),
                reports_forgotten: AtomicU64::new(0),
                work: Notify::new(),
                inflated_seq: AtomicU64::new(0),
                inflated_len: AtomicUsize::new(0),
                inflated_starts: Box::new(core::array::from_fn(|_| AtomicUsize::new(0))),
                inflated_counts: Box::new(core::array::from_fn(|_| AtomicUsize::new(0))),
            }),
        }
    }

    /// Lock-free read-only snapshot of every inflated [`PhysFrameRange`]
    /// currently held by the balloon service.
    ///
    /// Uses a seqlock mirrored by the single owning task (`BalloonService`),
    /// avoiding any `Mutex` behind the async balloon API. When called under
    /// `FrozenMachine`, the writer is parked and the first pass always
    /// succeeds without retrying.
    pub fn inflated_runs(&self) -> Vec<PhysFrameRange> {
        let mut out = Vec::new();
        loop {
            let seq1 = self.shared.inflated_seq.load(Ordering::Acquire);
            if seq1 & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let len = self
                .shared
                .inflated_len
                .load(Ordering::Acquire)
                .min(MAX_INFLATED_RUNS);
            out.clear();
            out.reserve(len);
            for i in 0..len {
                let start = self.shared.inflated_starts[i].load(Ordering::Relaxed);
                let frame_count = self.shared.inflated_counts[i].load(Ordering::Relaxed);
                out.push(PhysFrameRange {
                    start: PhysFrame::from_phys_addr(start),
                    frame_count,
                });
            }
            core::sync::atomic::fence(Ordering::Acquire);
            let seq2 = self.shared.inflated_seq.load(Ordering::Acquire);
            if seq1 == seq2 {
                return out;
            }
        }
    }

    /// What the balloon holds right now.
    pub fn stats(&self) -> BalloonStats {
        BalloonStats {
            target_bytes: pages_to_bytes(self.shared.target_pages.load(Ordering::Acquire)),
            actual_bytes: pages_to_bytes(self.shared.actual_pages.load(Ordering::Acquire)),
            reported_bytes: self.shared.reported_bytes.load(Ordering::Acquire),
            reported_bytes_total: self.shared.reported_bytes_total.load(Ordering::Acquire),
        }
    }

    /// Asks the balloon to give its memory back.
    ///
    /// This is the VIRTIO_BALLOON_F_DEFLATE_ON_OOM path: the runtime
    /// calls it before it condemns an instance, so memory the host is
    /// holding is reclaimed ahead of memory a program is using. It never
    /// blocks — the balloon task does the work — because the caller is
    /// a synchronous allocation failure, not a task that can wait.
    pub fn request_deflate(&self) {
        self.shared.deflate_requested.store(true, Ordering::Release);
        self.shared.work.notify_one_coalesced();
    }

    /// Asks the balloon to bring its view in line with a device that was
    /// reset: every inflated frame back in the pool, nothing held,
    /// nothing reported.
    ///
    /// The machine reactions task calls it, after the reset was recorded
    /// on the machine generation. It never blocks: the task that owns
    /// the inflated runs does the work at its next turn. A request with
    /// no reset left to catch up with does nothing.
    pub fn resynchronise(&self) {
        self.shared.resync_requested.store(true, Ordering::Release);
        self.shared.work.notify_one_coalesced();
    }
}

/// Spawns the tasks that service a memory balloon.
///
/// The balloon draws from the installed user-memory pool, so this runs
/// after `prime_bootstrap_allocator` and before any component starts.
/// The tasks are local to the calling processor because the device's
/// completions are: a backend routes the balloon interrupt to the
/// processor that brought the device up.
///
/// `generation` is the machine generation the device's resets are
/// recorded on, which the service consults before every inflate, deflate
/// or `actual` it puts to the device.
pub fn install_memory_balloon<CpuImpl, WatchdogImpl, MeasuredBootImpl, Device>(
    kernel: &Kernel<CpuImpl, WatchdogImpl, MeasuredBootImpl>,
    device: Device,
    generation: MachineGenerationHandle,
) -> BalloonHandle
where
    CpuImpl: Cpu + Clone + Send + Sync + 'static,
    WatchdogImpl: Watchdog + Clone,
    MeasuredBootImpl: helios_hal::measured_boot::MeasuredBoot,
    Device: MemoryBalloon + Clone,
{
    let pool = installed_user_memory_pool()
        .unwrap_or_else(|| panic!("memory balloon installed before the user memory pool"));
    let handle = BalloonHandle::new();

    // The device's configuration-change notification belongs to the
    // driver, and the out-of-memory path has no device at all. Both are
    // forwarded onto one notification so the task that owns the
    // inflated runs waits on a single thing and needs no lock.
    let forwarder = device.clone();
    let forwarded = handle.clone();
    kernel.spawn_local_detached(async move {
        loop {
            forwarder.config_changed().await;
            forwarded.shared.work.notify_one_coalesced();
        }
    });

    if device.publishes_stats() {
        let stats_device = device.clone();
        kernel.spawn_local_detached(async move {
            publish_stats_forever(pool, stats_device).await;
        });
    }

    if device.reports_free_pages() {
        let report_device = device.clone();
        let report_handle = handle.clone();
        let timer = kernel.timer();
        kernel.spawn_local_detached(async move {
            report_free_memory_forever(pool, report_device, report_handle, timer).await;
        });
    }

    let service = BalloonService::new(pool, device, handle.clone(), generation);
    kernel.spawn_local_detached(async move {
        service.run().await;
    });
    handle
}

/// The task that owns the frames the balloon holds.
///
/// Generic over the pool so the policy — the pressure floor, the
/// out-of-memory suppression, the run bookkeeping — is exercised against
/// a real allocator in tests rather than against the one the kernel
/// happens to have installed.
struct BalloonService<Pool: PhysFrameAllocator, Device> {
    pool: &'static Pool,
    device: Device,
    handle: BalloonHandle,
    /// The runs handed to the host, most recent last. Each is exactly
    /// the range the pool allocated, because a buddy allocator only
    /// takes back what it gave out.
    runs: ArrayVec<PhysFrameRange, MAX_INFLATED_RUNS>,
    /// The target in force when the out-of-memory path last emptied the
    /// balloon. Inflation stays off until the host names a different
    /// one.
    suppressed_target: Option<u32>,
    /// The target and holding the balloon last said it could not grow
    /// past, so the same conclusion is not logged on every wake.
    floor_notice: Option<(usize, usize)>,
    /// Where the device's resets are recorded.
    generation: MachineGenerationHandle,
    /// The device's reset count `runs` was last brought in line with.
    synced_resets: u64,
}

impl<Pool: PhysFrameAllocator, Device: MemoryBalloon + Clone> BalloonService<Pool, Device> {
    fn new(
        pool: &'static Pool,
        device: Device,
        handle: BalloonHandle,
        generation: MachineGenerationHandle,
    ) -> Self {
        // Resets recorded before the service existed concern frames it
        // never had.
        let synced_resets = generation.device_resets().memory_balloon;
        Self {
            pool,
            device,
            handle,
            runs: ArrayVec::new(),
            suppressed_target: None,
            floor_notice: None,
            generation,
            synced_resets,
        }
    }

    async fn run(mut self) {
        tracing::info!(
            must_tell_host = self.device.must_tell_host(),
            deflate_on_oom = self.device.deflates_on_oom(),
            "memory balloon service started"
        );
        loop {
            self.adjust().await;
            self.handle.shared.work.notified().await;
        }
    }

    /// Brings the balloon to whatever the host and the runtime are
    /// asking for.
    async fn adjust(&mut self) {
        if self
            .handle
            .shared
            .resync_requested
            .swap(false, Ordering::AcqRel)
        {
            self.resynchronise();
        }
        if self.device_reset_unsynced() {
            // The device was reset and the reactions task has not asked
            // for the resynchronisation yet. Whatever the target or the
            // runtime wants waits for it: a request now would go to a
            // device that does not hold what `runs` says it does.
            return;
        }

        if self
            .handle
            .shared
            .deflate_requested
            .swap(false, Ordering::AcqRel)
            && self.device.deflates_on_oom()
            && !self.runs.is_empty()
        {
            // A reset that cuts this short leaves the rest to the
            // resynchronisation, which returns every run; the balloon
            // stays down either way.
            let released = self.deflate_to(0).await;
            self.suppressed_target = Some(self.device.target_pages());
            tracing::warn!(
                released_frames = released,
                "memory balloon deflated on memory pressure"
            );
            if self.device_reset_unsynced() {
                return;
            }
        }

        let target = self.device.target_pages();
        self.handle
            .shared
            .target_pages
            .store(target, Ordering::Release);
        if self.suppressed_target == Some(target) {
            // The host has not moved since the balloon was emptied for
            // an out-of-memory event; re-inflating now would walk the
            // guest straight back into it.
            self.publish_actual();
            return;
        }
        self.suppressed_target = None;

        let target = target as usize;
        let held = self.held_frames();
        if target > held {
            self.inflate_to(target).await;
        } else if target < held {
            self.deflate_to(target).await;
        }
        if self.device_reset_unsynced() {
            // The move was cut short by a reset: `actual` and a hint
            // would describe `runs` to a device that holds none of them.
            return;
        }
        self.publish_actual();

        if let Some(cmd_id) = self.device.free_page_hint_cmd_id() {
            self.hint_free_pages(cmd_id).await;
        }
    }

    fn held_frames(&self) -> usize {
        self.runs.iter().map(|run| run.frame_count).sum()
    }

    /// Whether a device reset has been recorded that `runs` has not been
    /// brought in line with. Asked before every inflate, deflate or
    /// `actual` the service puts to the device.
    fn device_reset_unsynced(&self) -> bool {
        self.generation.device_resets().memory_balloon != self.synced_resets
    }

    /// Brings the service's view in line with a device that was reset
    /// and holds nothing.
    ///
    /// Every run goes back to the pool without a deflate request, since
    /// the device has nothing to give back, and goes back marked
    /// reported, since the host held it and may have discarded what was
    /// in it. `actual` and the reported total become zero, and the
    /// reporting task is told to offer everything again.
    fn resynchronise(&mut self) {
        let resets = self.generation.device_resets().memory_balloon;
        if resets == self.synced_resets {
            return;
        }
        let returned = self.held_frames();
        for run in self.runs.drain(..) {
            // SAFETY: every run in `self.runs` was allocated from `self.pool`,
            // was held exclusively by the balloon with no guest mappings or
            // references, and is drained here so it is returned once.
            unsafe { PhysFrameAllocator::deallocate_reported(self.pool, run) };
        }
        self.publish_inflated_clear();
        self.synced_resets = resets;
        self.floor_notice = None;
        self.handle
            .shared
            .reported_bytes
            .store(0, Ordering::Release);
        self.handle
            .shared
            .reported_bytes_total
            .store(0, Ordering::Release);
        self.handle
            .shared
            .reports_forgotten
            .store(EVERY_NODE, Ordering::Release);
        self.publish_actual();
        tracing::info!(
            returned_frames = returned,
            "memory balloon resynchronised with its reset device"
        );
    }

    fn publish_inflated_push(&self, index: usize, run: PhysFrameRange) {
        let seq = self.handle.shared.inflated_seq.load(Ordering::Relaxed);
        self.handle
            .shared
            .inflated_seq
            .store(seq + 1, Ordering::Release);
        self.handle.shared.inflated_starts[index].store(run.start.phys_addr(), Ordering::Relaxed);
        self.handle.shared.inflated_counts[index].store(run.frame_count, Ordering::Relaxed);
        self.handle
            .shared
            .inflated_len
            .store(index + 1, Ordering::Release);
        self.handle
            .shared
            .inflated_seq
            .store(seq + 2, Ordering::Release);
    }

    fn publish_inflated_pop(&self, new_len: usize) {
        let seq = self.handle.shared.inflated_seq.load(Ordering::Relaxed);
        self.handle
            .shared
            .inflated_seq
            .store(seq + 1, Ordering::Release);
        self.handle
            .shared
            .inflated_len
            .store(new_len, Ordering::Release);
        self.handle
            .shared
            .inflated_seq
            .store(seq + 2, Ordering::Release);
    }

    fn publish_inflated_clear(&self) {
        self.publish_inflated_pop(0);
    }

    fn publish_actual(&self) {
        let held = self.held_frames();
        let pages = u32::try_from(held).unwrap_or(u32::MAX);
        self.handle
            .shared
            .actual_pages
            .store(pages, Ordering::Release);
        self.device.set_actual(pages);
    }

    /// The node with the most room above its pressure floor, and how many
    /// frames the balloon may still take from it. The floor is held on
    /// every node, not only in sum: taking from one node would push that
    /// node's instances off-node while the machine-wide number still
    /// looked healthy.
    fn richest_node(&self) -> (NodeId, usize) {
        node_ids(self.pool)
            .map(|node| (node, node_budget(self.pool.stats(node))))
            .max_by_key(|&(_, budget)| budget)
            .unwrap_or_else(|| panic!("a frame allocator pools at least one node"))
    }

    /// How many more frames the balloon may take without pushing any
    /// node into the pressure band the OOM killer acts on.
    fn inflation_budget(&self) -> usize {
        node_ids(self.pool)
            .map(|node| node_budget(self.pool.stats(node)))
            .sum()
    }

    async fn inflate_to(&mut self, target: usize) {
        let held = self.held_frames();
        let mut wanted = (target - held).min(self.inflation_budget());
        if wanted == 0 {
            // A host that keeps asking for more than the guest can spare
            // leaves the balloon in this state, and the service is woken
            // for every device configuration change while it lasts. The
            // conclusion is worth saying once, not on every wake.
            if self.floor_notice != Some((target, held)) {
                self.floor_notice = Some((target, held));
                tracing::info!(
                    target_frames = target,
                    held_frames = held,
                    "memory balloon target is past the pressure floor; holding what it has"
                );
            }
            return;
        }
        self.floor_notice = None;
        let mut run_frames = INFLATE_RUN_FRAMES.min(wanted);
        while wanted > 0 && !self.runs.is_full() {
            if self.device_reset_unsynced() {
                // Reset while the last request was with it; see
                // `adjust`.
                break;
            }
            let (node, budget) = self.richest_node();
            let available = run_frames.min(wanted).min(budget);
            if available == 0 {
                break;
            }
            run_frames = 1 << available.ilog2();
            let Ok(range) = self.pool.allocate(node, run_frames, false) else {
                // A pool with nothing that contiguous left may still
                // have smaller runs; halving is what turns a
                // fragmentation failure into progress instead of a
                // stall.
                if run_frames == 1 {
                    break;
                }
                run_frames /= 2;
                continue;
            };
            // SAFETY: `range` was just allocated exclusively to this service by
            // `self.pool.allocate` and has not been handed back yet.
            let bytes = unsafe { range_bytes(range) };
            let mut ranges = [bytes];
            if let Err(error) = self.device.inflate(&mut ranges).await {
                // The host refused or partially processed the request; return
                // the frames marked reported because `allocate(..., false)`
                // cleared any earlier marks without zeroing, so the next user
                // allocation will zero them before use.
                // SAFETY: `range` was just allocated from `self.pool`, was not
                // retained in `self.runs`, and has no live mappings or
                // references once `ranges` is no longer used.
                unsafe { PhysFrameAllocator::deallocate_reported(self.pool, range) };
                tracing::warn!(?error, "memory balloon inflate request failed");
                break;
            }
            wanted -= range.frame_count;
            let idx = self.runs.len();
            self.runs.push(range);
            self.publish_inflated_push(idx, range);
            if self.runs.len().is_multiple_of(ACTUAL_PUBLISH_RUNS) && !self.device_reset_unsynced()
            {
                self.publish_actual();
            }
        }
        tracing::info!(
            held_frames = self.held_frames(),
            target_frames = target,
            "memory balloon inflated"
        );
    }

    /// Gives runs back until the balloon holds no more than `target`
    /// frames, returning how many frames were released.
    ///
    /// Whole runs only: the pool takes back exactly what it handed out,
    /// so a run is never split. That can leave the balloon marginally
    /// above the target, which `actual` then reports truthfully.
    async fn deflate_to(&mut self, target: usize) -> usize {
        let mut released = 0;
        while let Some(run) = self.runs.last().copied() {
            if self.held_frames() - run.frame_count < target || self.device_reset_unsynced() {
                break;
            }
            // SAFETY: `run` is held exclusively in `self.runs` and has not been
            // returned to the pool yet.
            let bytes = unsafe { range_bytes(run) };
            let mut ranges = [bytes];
            if let Err(error) = self.device.deflate(&mut ranges).await {
                tracing::warn!(?error, "memory balloon deflate request failed");
                break;
            }
            // VIRTIO_BALLOON_F_MUST_TELL_HOST: the frames go back into
            // the pool only after the host has been told, never before.
            // The host held them and may have discarded their contents,
            // so they return marked reported and are zeroed before the
            // pool serves them to user memory again.
            self.runs.pop();
            self.publish_inflated_pop(self.runs.len());
            // SAFETY: `run` was allocated from `self.pool`, popped from
            // `self.runs` so it is returned once, and has no live mappings or
            // references.
            unsafe { PhysFrameAllocator::deallocate_reported(self.pool, run) };
            released += run.frame_count;
            if self.runs.len().is_multiple_of(ACTUAL_PUBLISH_RUNS) && !self.device_reset_unsynced()
            {
                self.publish_actual();
            }
        }
        if released != 0 {
            tracing::info!(
                released_frames = released,
                held_frames = self.held_frames(),
                "memory balloon deflated"
            );
        }
        released
    }

    /// Answers a free-page hint command from the host.
    async fn hint_free_pages(&self, cmd_id: u32) {
        if let Err(error) = self.device.begin_free_page_hint(cmd_id).await {
            tracing::warn!(
                ?error,
                cmd_id,
                "memory balloon free-page hint could not start"
            );
            return;
        }
        // A hint covers the machine, so every node is walked, each bounded
        // by its reporting headroom above Yellow pressure.
        let mut named = 0usize;
        for node in node_ids(self.pool) {
            let runs = (report_node_budget(self.pool.stats(node)) / MIN_REPORT_RUN_FRAMES)
                .min(REPORT_RUNS_PER_PASS);
            if runs == 0 {
                continue;
            }
            let device = self.device.clone();
            named += self
                .pool
                .free_runs(node, MIN_REPORT_RUN_FRAMES, runs, move |run| {
                    let device = device.clone();
                    async move {
                        // SAFETY: `free_runs` holds `run` reserved exclusively
                        // for the duration of this async visit.
                        let bytes = unsafe { range_bytes(run) };
                        let mut ranges = [bytes];
                        if let Err(error) = device.hint_free_pages(&mut ranges).await {
                            tracing::warn!(?error, "memory balloon free-page hint failed");
                        }
                    }
                })
                .await;
        }
        if let Err(error) = self.device.end_free_page_hint().await {
            tracing::warn!(
                ?error,
                cmd_id,
                "memory balloon free-page hint could not finish"
            );
            return;
        }
        tracing::info!(
            cmd_id,
            runs = named,
            "memory balloon answered a free-page hint"
        );
    }
}

/// Names newly freed memory to the host until the kernel stops.
async fn report_free_memory_forever<CpuImpl, Pool, Device>(
    pool: &'static Pool,
    device: Device,
    handle: BalloonHandle,
    timer: Timer<CpuImpl>,
) where
    CpuImpl: Cpu + Clone + Send + Sync + 'static,
    Pool: PhysFrameAllocator,
    Device: MemoryBalloon + Clone,
{
    tracing::info!(
        interval_secs = FREE_PAGE_REPORT_INTERVAL.as_secs(),
        min_run_bytes = MIN_REPORT_RUN_FRAMES * PhysFrame::SIZE,
        "memory balloon free-page reporting started"
    );
    loop {
        report_free_memory_once(pool, &device, &handle).await;
        timer.sleep_for(FREE_PAGE_REPORT_INTERVAL).await;
    }
}

/// One reporting pass: names free memory the host has not been told
/// about, one pass per node, and answers how many frames it named.
async fn report_free_memory_once<Pool, Device>(
    pool: &Pool,
    device: &Device,
    handle: &BalloonHandle,
) -> usize
where
    Pool: PhysFrameAllocator,
    Device: MemoryBalloon + Clone,
{
    // A device that was reset remembers no report, so every free frame
    // on a node it is owed is news to it, whatever the pool has marked.
    let forgotten = handle.shared.reports_forgotten.swap(0, Ordering::AcqRel);
    let mut still_owed = 0u64;
    let mut reported_frames = 0usize;
    // One pass per node, each bounded by that node's own spare.
    for node in node_ids(pool) {
        let node_bit = 1u64 << node.index();
        let node_forgotten = forgotten & node_bit != 0;
        let stats = pool.stats(node);
        // Free memory the host has not been told about. It shrinks as a
        // pass names runs and grows again when memory that was named is
        // allocated and released, which is exactly when the host needs to
        // hear about it a second time.
        let unreported = if node_forgotten {
            stats.free_frames()
        } else {
            stats.free_frames().saturating_sub(stats.reported_frames)
        };
        // Reporting only runs while the node is Green, and transiently held
        // runs do not count against `allocated_bytes`. Pass the full scan
        // budget when any unreported run exists so `unreported_free_runs` can
        // walk past already-reported blocks at the head of the buddy list to
        // reach deeper unreported 2 MiB runs.
        let spare = report_node_budget(stats);
        let runs = if node_forgotten || unreported >= MIN_REPORT_RUN_FRAMES {
            (spare / MIN_REPORT_RUN_FRAMES).min(REPORT_RUNS_PER_PASS)
        } else {
            0
        };

        let mut named = 0usize;
        if runs != 0 {
            let reporter = device.clone();
            let visit = |run: PhysFrameRange| {
                named += run.frame_count;
                let device = reporter.clone();
                async move {
                    // SAFETY: `free_runs` / `unreported_free_runs` holds `run`
                    // reserved exclusively for the duration of this async visit.
                    let bytes = unsafe { range_bytes(run) };
                    let mut ranges = [bytes];
                    if let Err(error) = device.report_free(&mut ranges).await {
                        tracing::warn!(?error, "memory balloon free-page report failed");
                    }
                }
            };
            if node_forgotten {
                pool.free_runs(node, MIN_REPORT_RUN_FRAMES, runs, visit)
                    .await;
            } else {
                pool.unreported_free_runs(node, MIN_REPORT_RUN_FRAMES, runs, visit)
                    .await;
            }
        }
        if named == 0 && node_forgotten {
            // Nothing could be named on this node this time; the device
            // is still owed everything on it.
            still_owed |= node_bit;
        }
        reported_frames += named;
    }
    if still_owed != 0 {
        // Or-ed rather than stored, so a resynchronisation that landed
        // during the pass keeps every bit it set.
        handle
            .shared
            .reports_forgotten
            .fetch_or(still_owed, Ordering::Release);
    }
    if reported_frames == 0 {
        return 0;
    }
    let named_bytes = (reported_frames * PhysFrame::SIZE) as u64;
    let bytes = (machine_stats(pool).reported_frames * PhysFrame::SIZE) as u64;
    handle.shared.reported_bytes.store(bytes, Ordering::Release);
    handle
        .shared
        .reported_bytes_total
        .fetch_add(named_bytes, Ordering::AcqRel);
    tracing::info!(
        named_bytes,
        reported_bytes = bytes,
        "memory balloon reported free memory"
    );
    reported_frames
}

/// Answers the host's statistics requests until the kernel stops.
///
/// The device asks by consuming the buffer the driver posted, so a
/// completed submission is the request for the next one.
async fn publish_stats_forever<Pool, Device>(pool: &'static Pool, device: Device)
where
    Pool: PhysFrameAllocator,
    Device: MemoryBalloon + Clone,
{
    loop {
        // The host's statistics carry no node, so they are machine-wide.
        let stats = machine_stats(pool);
        let total = (stats.total_frames * PhysFrame::SIZE) as u64;
        let free = (stats.free_frames() * PhysFrame::SIZE) as u64;
        let floor = ((stats.total_frames / PRESSURE_FLOOR_DIVISOR) * PhysFrame::SIZE) as u64;
        let published = [
            MemoryStat {
                tag: MemoryStatTag::Total,
                value: total,
            },
            MemoryStat {
                tag: MemoryStatTag::Free,
                value: free,
            },
            MemoryStat {
                // What new work could actually be given: the free memory
                // above the floor the OOM killer defends.
                tag: MemoryStatTag::Available,
                value: free.saturating_sub(floor),
            },
        ];
        if let Err(error) = device.submit_stats(&published).await {
            tracing::warn!(?error, "memory balloon statistics queue failed");
            return;
        }
    }
}

/// The nodes `pool` pools memory for.
fn node_ids<Pool: PhysFrameAllocator>(pool: &Pool) -> impl Iterator<Item = NodeId> + use<Pool> {
    (0..pool.node_count()).map(NodeId::new)
}

/// How many frames of a node the balloon may inflate without pushing
/// the node into the Red pressure band the OOM killer acts on.
fn node_budget(stats: FrameAllocStats) -> usize {
    stats
        .free_frames()
        .saturating_sub(stats.total_frames / PRESSURE_FLOOR_DIVISOR)
}

/// How many frames of a node a free-page reporting or hinting pass may
/// temporarily hold out of the buddy allocator at once.
///
/// Reporting only runs while the node is Green (at least half free). Because
/// transiently held reporting runs are excluded from `allocated_bytes`, a pass
/// never pushes a Green node into Yellow pressure; it only leaves a bounded
/// headroom (`min(16 MiB, 25 % of total)`) free in the buddy for concurrent
/// allocations during the pass.
fn report_node_budget(stats: FrameAllocStats) -> usize {
    let free = stats.free_frames();
    if free < stats.total_frames.div_ceil(REPORT_FLOOR_DIVISOR) {
        return 0;
    }
    let headroom = REPORT_HEADROOM_FRAMES.min(stats.total_frames / PRESSURE_FLOOR_DIVISOR);
    free.saturating_sub(headroom)
}

/// Every node's statistics added up.
fn machine_stats<Pool: PhysFrameAllocator>(pool: &Pool) -> FrameAllocStats {
    node_ids(pool).map(|node| pool.stats(node)).fold(
        FrameAllocStats {
            total_frames: 0,
            allocated_frames: 0,
            largest_free_run: 0,
            reported_frames: 0,
        },
        |sum, node| FrameAllocStats {
            total_frames: sum.total_frames + node.total_frames,
            allocated_frames: sum.allocated_frames + node.allocated_frames,
            largest_free_run: sum.largest_free_run.max(node.largest_free_run),
            reported_frames: sum.reported_frames + node.reported_frames,
        },
    )
}

const fn pages_to_bytes(pages: u32) -> u64 {
    pages as u64 * PhysFrame::SIZE as u64
}

/// Views a frame run the caller owns as bytes.
///
/// # Safety
///
/// `range` must be a run the caller holds exclusively — one the pool
/// allocated to it, or one reserved for the length of a
/// [`PhysFrameAllocator::free_runs`] visit — and the returned `'a` slice
/// must neither outlive that exclusive hold nor alias another reference.
unsafe fn range_bytes<'a>(range: PhysFrameRange) -> &'a mut [u8] {
    // SAFETY: `range` spans `range.byte_size()` valid, exclusively held
    // direct-map bytes starting at `range.start.phys_addr()` for `'a`.
    unsafe {
        core::slice::from_raw_parts_mut(range.start.phys_addr() as *mut u8, range.byte_size())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BalloonHandle, BalloonService, BalloonStats, INFLATE_RUN_FRAMES, MIN_REPORT_RUN_FRAMES,
        MemoryBalloon, MemoryStat, MemoryStatTag, NodeId, PRESSURE_FLOOR_DIVISOR, PhysFrame,
        PhysFrameAllocator, REPORT_FLOOR_DIVISOR, node_budget, publish_stats_forever,
        report_free_memory_once, report_node_budget,
    };
    use crate::machine::{MachineGeneration, MachineGenerationHandle, ResetDevice};
    use crate::memory::user::UserMemoryPool;
    use crate::test_support::TestMachine;
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::alloc::Layout;
    use core::future::pending;
    use core::sync::atomic::{AtomicU32, Ordering};
    use futures_lite::future::block_on;
    use helios_hal::io::IoError;
    use spin::Mutex;
    use triomphe::Arc;

    /// A pool over a leaked, page-aligned block of host memory.
    fn pool(bytes: usize) -> &'static UserMemoryPool {
        let layout = Layout::from_size_align(bytes, PhysFrame::SIZE).expect("pool layout");
        // SAFETY: `bytes` is a non-zero test pool size and the allocation is
        // intentionally leaked for the `'static` test pool lifetime.
        let start = unsafe { alloc::alloc::alloc(layout) } as usize;
        assert!(start != 0, "host allocation for the user pool failed");
        Box::leak(Box::new(UserMemoryPool::single_node(
            1,
            &[(start, start + bytes)],
        )))
    }

    /// A balloon device that records what the guest handed it.
    #[derive(Clone, Default)]
    struct FakeBalloon {
        inner: Arc<FakeBalloonState>,
    }

    #[derive(Default)]
    struct FakeBalloonState {
        target: AtomicU32,
        actual: AtomicU32,
        deflate_on_oom: bool,
        inflated_frames: Mutex<Vec<usize>>,
        deflated_frames: Mutex<Vec<usize>>,
        reported_frames: Mutex<Vec<usize>>,
        /// Records a reset of the device on the generation once this many
        /// inflate requests have been taken, as a machine frozen and
        /// resumed under the last one would.
        reset_after_inflates: Mutex<Option<(usize, MachineGenerationHandle)>>,
        published: Mutex<Vec<MemoryStat>>,
        /// Requests answered before the queue starts failing, so a test
        /// can drive a stats loop that would otherwise never end.
        stats_budget: Mutex<usize>,
        /// When set, `report_free` fills reported ranges with this sentinel
        /// byte so tests can detect whether a subsequent inflate writes to them.
        report_fill: Mutex<Option<u8>>,
        /// First byte of each range handed to `inflate`, in order.
        inflate_first_bytes: Mutex<Vec<u8>>,
        /// Optional pool observer sampled on every `report_free` call to
        /// verify that reporting never inflates `allocated_bytes`.
        observe_pool_free: Mutex<Option<(&'static UserMemoryPool, Vec<usize>)>>,
    }

    impl FakeBalloon {
        fn new(deflate_on_oom: bool) -> Self {
            Self {
                inner: Arc::new(FakeBalloonState {
                    deflate_on_oom,
                    ..FakeBalloonState::default()
                }),
            }
        }

        fn set_target_pages(&self, pages: u32) {
            self.inner.target.store(pages, Ordering::Release);
        }

        fn inflated(&self) -> usize {
            self.inner.inflated_frames.lock().iter().sum()
        }

        fn deflated(&self) -> usize {
            self.inner.deflated_frames.lock().iter().sum()
        }

        fn reported(&self) -> usize {
            self.inner.reported_frames.lock().iter().sum()
        }

        fn actual(&self) -> u32 {
            self.inner.actual.load(Ordering::Acquire)
        }

        /// What the driver leaves behind after a reset: a device that
        /// holds nothing, whose host has set no target yet.
        fn reset(&self) {
            self.inner.target.store(0, Ordering::Release);
            self.inner.actual.store(0, Ordering::Release);
        }
    }

    fn frames_of(ranges: &[&mut [u8]]) -> usize {
        ranges
            .iter()
            .map(|range| range.len() / PhysFrame::SIZE)
            .sum()
    }

    impl MemoryBalloon for FakeBalloon {
        fn target_pages(&self) -> u32 {
            self.inner.target.load(Ordering::Acquire)
        }

        fn set_actual(&self, pages: u32) {
            self.inner.actual.store(pages, Ordering::Release);
        }

        fn must_tell_host(&self) -> bool {
            true
        }

        fn deflates_on_oom(&self) -> bool {
            self.inner.deflate_on_oom
        }

        fn reports_free_pages(&self) -> bool {
            true
        }

        fn publishes_stats(&self) -> bool {
            true
        }

        fn free_page_hint_cmd_id(&self) -> Option<u32> {
            None
        }

        async fn config_changed(&self) {
            pending::<()>().await
        }

        async fn inflate(&self, ranges: &mut [&mut [u8]]) -> Result<(), IoError> {
            {
                let mut first_bytes = self.inner.inflate_first_bytes.lock();
                for range in ranges.iter() {
                    if let Some(&first) = range.first() {
                        first_bytes.push(first);
                    }
                }
            }
            let taken = {
                let mut inflated = self.inner.inflated_frames.lock();
                inflated.push(frames_of(ranges));
                inflated.len()
            };
            if let Some((_, generation)) = self
                .inner
                .reset_after_inflates
                .lock()
                .take_if(|(after, _)| *after == taken)
            {
                generation.record_device_reset(ResetDevice::MemoryBalloon);
            }
            Ok(())
        }

        async fn deflate(&self, ranges: &mut [&mut [u8]]) -> Result<(), IoError> {
            self.inner.deflated_frames.lock().push(frames_of(ranges));
            Ok(())
        }

        async fn report_free(&self, ranges: &mut [&mut [u8]]) -> Result<(), IoError> {
            if let Some(fill) = *self.inner.report_fill.lock() {
                for range in ranges.iter_mut() {
                    range.fill(fill);
                }
            }
            if let Some((pool, observed)) = self.inner.observe_pool_free.lock().as_mut() {
                observed.push(PhysFrameAllocator::stats(*pool, NodeId::FIRST).free_frames());
            }
            self.inner.reported_frames.lock().push(frames_of(ranges));
            Ok(())
        }

        async fn begin_free_page_hint(&self, _cmd_id: u32) -> Result<(), IoError> {
            Ok(())
        }

        async fn hint_free_pages(&self, _ranges: &mut [&mut [u8]]) -> Result<(), IoError> {
            Ok(())
        }

        async fn end_free_page_hint(&self) -> Result<(), IoError> {
            Ok(())
        }

        async fn submit_stats(&self, stats: &[MemoryStat]) -> Result<(), IoError> {
            let mut budget = self.inner.stats_budget.lock();
            if *budget == 0 {
                return Err(IoError::Unsupported);
            }
            *budget -= 1;
            self.inner.published.lock().extend_from_slice(stats);
            Ok(())
        }
    }

    fn service(
        pool: &'static UserMemoryPool,
        device: FakeBalloon,
    ) -> (BalloonService<UserMemoryPool, FakeBalloon>, BalloonHandle) {
        service_on(pool, device, MachineGeneration::new(None))
    }

    fn service_on(
        pool: &'static UserMemoryPool,
        device: FakeBalloon,
        generation: MachineGenerationHandle,
    ) -> (BalloonService<UserMemoryPool, FakeBalloon>, BalloonHandle) {
        let handle = BalloonHandle::new();
        (
            BalloonService::new(pool, device, handle.clone(), generation),
            handle,
        )
    }

    fn free_frames(pool: &UserMemoryPool) -> usize {
        PhysFrameAllocator::stats(pool, NodeId::FIRST).free_frames()
    }

    /// A host may ask for more than the guest can spare. Handing it over
    /// would manufacture exactly the pressure the OOM killer acts on, so
    /// the balloon stops at the floor and says so through `actual`.
    #[test]
    fn inflation_stops_at_the_pressure_floor() {
        let pool = pool(64 * 1024 * 1024);
        let total = PhysFrameAllocator::stats(pool, NodeId::FIRST).total_frames;
        let floor = total / PRESSURE_FLOOR_DIVISOR;
        let device = FakeBalloon::new(false);
        let (mut service, handle) = service(pool, device.clone());

        // Ask for the whole machine.
        device.set_target_pages(u32::try_from(total).expect("frame count fits a u32"));
        block_on(service.adjust());

        let held = service.held_frames();
        assert!(held > 0, "a balloon that can spare memory has to inflate");
        assert!(
            held <= total - floor,
            "the balloon took {held} of {total} frames, past the {floor}-frame floor"
        );
        assert!(
            free_frames(pool) >= floor,
            "the pool must stay above the pressure floor"
        );
        assert_eq!(device.inflated(), held, "every held frame was handed over");
        assert_eq!(
            handle.stats().actual_bytes,
            (held * PhysFrame::SIZE) as u64,
            "`actual` reports what the guest could give, not what was asked"
        );
        assert_eq!(device.inner.actual.load(Ordering::Acquire) as usize, held);
    }

    #[test]
    fn non_power_of_two_targets_and_budgets_use_exact_frame_occupancy() {
        let pool = pool(4 * 1024 * 1024);
        let outside = pool
            .allocate(NodeId::FIRST, 1, false)
            .expect("non-balloon frame");
        let total = PhysFrameAllocator::stats(pool, NodeId::FIRST).total_frames;
        let floor = total / PRESSURE_FLOOR_DIVISOR;
        let before = free_frames(pool);
        let device = FakeBalloon::new(false);
        let (mut service, _) = service(pool, device.clone());
        for target in [3, 17, total] {
            device.set_target_pages(u32::try_from(target).expect("target fits"));
            block_on(service.adjust());
            let held = service.held_frames();
            assert!(held <= target);
            assert_eq!(before - free_frames(pool), held);
            assert!(free_frames(pool) >= floor);
        }
        device.set_target_pages(0);
        block_on(service.adjust());
        assert_eq!(free_frames(pool), before);
        // SAFETY: `outside` was allocated from `pool` above, never mapped or
        // referenced, and is returned once here.
        unsafe { PhysFrameAllocator::deallocate(pool, outside) };
    }

    /// Lowering the target is how the host gives memory back, and the
    /// frames have to reach the pool again — after the host is told, not
    /// before.
    #[test]
    fn lowering_the_target_returns_frames_to_the_pool() {
        let pool = pool(32 * 1024 * 1024);
        let device = FakeBalloon::new(false);
        let (mut service, _handle) = service(pool, device.clone());
        let free_before = free_frames(pool);

        device.set_target_pages(u32::try_from(2 * INFLATE_RUN_FRAMES).expect("target fits"));
        block_on(service.adjust());
        let held = service.held_frames();
        assert_eq!(held, 2 * INFLATE_RUN_FRAMES);
        assert_eq!(free_frames(pool), free_before - held);

        device.set_target_pages(0);
        block_on(service.adjust());
        assert_eq!(service.held_frames(), 0);
        assert_eq!(
            device.deflated(),
            held,
            "the host was told about every frame"
        );
        assert_eq!(
            free_frames(pool),
            free_before,
            "deflated frames belong to the pool again"
        );
    }

    /// A target that is not a whole number of runs leaves the balloon
    /// marginally above it: the pool takes back exactly what it gave
    /// out, so a run is never split.
    #[test]
    fn deflation_returns_whole_runs_only() {
        let pool = pool(32 * 1024 * 1024);
        let device = FakeBalloon::new(false);
        let (mut service, _handle) = service(pool, device.clone());

        device.set_target_pages(u32::try_from(2 * INFLATE_RUN_FRAMES).expect("target fits"));
        block_on(service.adjust());

        device.set_target_pages(u32::try_from(INFLATE_RUN_FRAMES + 1).expect("target fits"));
        block_on(service.adjust());
        assert_eq!(
            service.held_frames(),
            2 * INFLATE_RUN_FRAMES,
            "releasing a whole run would drop below the target"
        );
    }

    /// VIRTIO_BALLOON_F_DEFLATE_ON_OOM: memory the host is holding is
    /// reclaimed before an instance is condemned, and the balloon stays
    /// down until the host moves the target itself.
    #[test]
    fn an_out_of_memory_request_empties_the_balloon_and_keeps_it_down() {
        let pool = pool(32 * 1024 * 1024);
        let device = FakeBalloon::new(true);
        let (mut service, handle) = service(pool, device.clone());
        let free_before = free_frames(pool);

        let target = u32::try_from(2 * INFLATE_RUN_FRAMES).expect("target fits");
        device.set_target_pages(target);
        block_on(service.adjust());
        assert!(service.held_frames() > 0);

        handle.request_deflate();
        block_on(service.adjust());
        assert_eq!(service.held_frames(), 0);
        assert_eq!(free_frames(pool), free_before);

        // The host has not moved, so the balloon does not walk the guest
        // back into the pressure it just escaped.
        block_on(service.adjust());
        assert_eq!(service.held_frames(), 0);

        // A new target is a new instruction.
        device.set_target_pages(target - 1);
        block_on(service.adjust());
        assert!(service.held_frames() > 0);
    }

    /// A device without VIRTIO_BALLOON_F_DEFLATE_ON_OOM has not agreed
    /// to the guest deflating on its own, so the request is dropped.
    #[test]
    fn a_device_without_deflate_on_oom_keeps_its_memory() {
        let pool = pool(32 * 1024 * 1024);
        let device = FakeBalloon::new(false);
        let (mut service, handle) = service(pool, device.clone());

        device.set_target_pages(u32::try_from(INFLATE_RUN_FRAMES).expect("target fits"));
        block_on(service.adjust());
        let held = service.held_frames();
        assert!(held > 0);

        handle.request_deflate();
        block_on(service.adjust());
        assert_eq!(service.held_frames(), held);
    }

    /// The statistics the host reads are the guest's own view of its
    /// user memory, and `available` is what new work could actually be
    /// given rather than everything that happens to be free.
    #[test]
    fn published_statistics_describe_the_pool() {
        let pool = pool(16 * 1024 * 1024);
        let device = FakeBalloon::new(false);
        *device.inner.stats_budget.lock() = 1;

        block_on(publish_stats_forever(pool, device.clone()));

        let published = device.inner.published.lock().clone();
        let stats = PhysFrameAllocator::stats(pool, NodeId::FIRST);
        let total = (stats.total_frames * PhysFrame::SIZE) as u64;
        let free = (stats.free_frames() * PhysFrame::SIZE) as u64;
        let floor = ((stats.total_frames / PRESSURE_FLOOR_DIVISOR) * PhysFrame::SIZE) as u64;
        assert_eq!(
            published,
            [
                MemoryStat {
                    tag: MemoryStatTag::Total,
                    value: total
                },
                MemoryStat {
                    tag: MemoryStatTag::Free,
                    value: free
                },
                MemoryStat {
                    tag: MemoryStatTag::Available,
                    value: free - floor
                },
            ]
        );
    }

    /// A reset device holds none of the frames the guest inflated into it
    /// and remembers none of the free pages it was told about. Once the
    /// reactions task asks, the pool has every inflated frame again, the
    /// counters describe an empty device, and the next reporting pass
    /// offers memory the pool had already marked as reported.
    #[test]
    fn a_reset_device_gets_its_frames_back_and_hears_every_free_page_again() {
        let pool = pool(64 * 1024 * 1024);
        let generation = MachineGeneration::new(None);
        let device = FakeBalloon::new(false);
        let (mut service, handle) = service_on(pool, device.clone(), generation.clone());
        let free_before = free_frames(pool);

        // Inflate more than half the pool (allowed down to Red's 25 % floor)
        // so that after the reset returns those runs marked reported,
        // `unreported < report_node_budget` and the post-reset pass proves
        // `reports_forgotten` overrides the reported bitmap.
        let target = 20 * INFLATE_RUN_FRAMES;
        device.set_target_pages(u32::try_from(target).expect("target fits"));
        block_on(service.adjust());
        assert_eq!(service.held_frames(), target);

        device.reset();
        generation.record_device_reset(ResetDevice::MemoryBalloon);
        handle.resynchronise();
        block_on(service.adjust());

        assert_eq!(service.held_frames(), 0);
        assert_eq!(
            free_frames(pool),
            free_before,
            "the pool holds the inflated frames again"
        );
        assert_eq!(
            device.deflated(),
            0,
            "a reset device has nothing to deflate"
        );
        assert_eq!(
            handle.stats(),
            BalloonStats::default(),
            "the counters describe an empty device"
        );
        assert_eq!(device.actual(), 0);
        let stats = PhysFrameAllocator::stats(pool, NodeId::FIRST);
        assert!(
            stats.reported_frames >= target,
            "the returned frames are marked, so whoever allocates them next gets zeroes"
        );

        let unreported = stats.free_frames() - stats.reported_frames;
        let offered_before = device.reported();
        let named = block_on(report_free_memory_once(pool, &device, &handle));
        assert!(
            named > unreported,
            "reporting resumes with memory marked before the reset: {named} named, \
             {unreported} unmarked"
        );
        assert_eq!(device.reported() - offered_before, named);
        assert!(handle.stats().reported_bytes > 0);

        // The host's next target is followed on the new device.
        device.set_target_pages(u32::try_from(INFLATE_RUN_FRAMES).expect("target fits"));
        block_on(service.adjust());
        assert_eq!(service.held_frames(), INFLATE_RUN_FRAMES);
        assert_eq!(device.inflated(), target + INFLATE_RUN_FRAMES);
        assert_eq!(free_frames(pool), free_before - INFLATE_RUN_FRAMES);
    }

    /// From the moment a reset is recorded until the reactions task asks
    /// for the resynchronisation, nothing about the runs reaches the
    /// device: it would be handing frames to, or describing them to, a
    /// device that does not hold what the service thinks it does.
    #[test]
    fn nothing_about_the_runs_reaches_a_reset_device_before_the_resynchronisation() {
        let pool = pool(32 * 1024 * 1024);
        let generation = MachineGeneration::new(None);
        let device = FakeBalloon::new(false);
        let (mut service, handle) = service_on(pool, device.clone(), generation.clone());
        let free_before = free_frames(pool);

        device.set_target_pages(u32::try_from(INFLATE_RUN_FRAMES).expect("target fits"));
        block_on(service.adjust());

        device.reset();
        generation.record_device_reset(ResetDevice::MemoryBalloon);
        device.set_target_pages(u32::try_from(3 * INFLATE_RUN_FRAMES).expect("target fits"));
        block_on(service.adjust());
        assert_eq!(
            device.inflated(),
            INFLATE_RUN_FRAMES,
            "no inflate reached the reset device"
        );
        assert_eq!(
            device.actual(),
            0,
            "nor an `actual` describing the old runs"
        );

        handle.resynchronise();
        block_on(service.adjust());
        assert_eq!(service.held_frames(), 3 * INFLATE_RUN_FRAMES);
        assert_eq!(device.inflated(), 4 * INFLATE_RUN_FRAMES);
        assert_eq!(device.deflated(), 0);
        assert_eq!(free_frames(pool), free_before - 3 * INFLATE_RUN_FRAMES);
    }

    /// The machine froze with an inflate request with the device, and the
    /// device was reset before it thawed. The driver's quiesce completed
    /// that request, so its run was the reset device's to forget, and the
    /// pass stops there instead of handing the next run to the new device.
    #[test]
    fn a_reset_under_an_inflate_request_stops_the_pass_at_that_request() {
        let pool = pool(64 * 1024 * 1024);
        let generation = MachineGeneration::new(None);
        let device = FakeBalloon::new(false);
        *device.inner.reset_after_inflates.lock() = Some((2, generation.clone()));
        let (mut service, handle) = service_on(pool, device.clone(), generation.clone());
        let free_before = free_frames(pool);

        let target = 4 * INFLATE_RUN_FRAMES;
        device.set_target_pages(u32::try_from(target).expect("target fits"));
        block_on(service.adjust());
        assert_eq!(device.inner.inflated_frames.lock().len(), 2);
        assert_eq!(service.held_frames(), 2 * INFLATE_RUN_FRAMES);
        assert_eq!(device.actual(), 0, "no `actual` went to the reset device");

        handle.resynchronise();
        block_on(service.adjust());
        assert_eq!(
            device.inner.inflated_frames.lock().len(),
            6,
            "the whole target is inflated again into the new device"
        );
        assert_eq!(service.held_frames(), target);
        assert_eq!(free_frames(pool), free_before - target);
    }

    /// On a machine of several nodes a resynchronisation returns every
    /// run to the node it came from, and the device is owed every node's
    /// free memory: a node that could name nothing in the next pass,
    /// because it sat at its floor, is still owed after it while a node
    /// that named something is not.
    #[test]
    fn a_reset_device_is_owed_every_node_until_each_names_something() {
        const NODE_BYTES: usize = 16 * 1024 * 1024;
        let pool = TestMachine::round_robin(2, 2).pool(NODE_BYTES);
        let (node_0, node_1) = (NodeId::new(0), NodeId::new(1));
        let generation = MachineGeneration::new(None);
        let device = FakeBalloon::new(false);
        let (mut service, handle) = service_on(pool, device.clone(), generation.clone());
        let free_on = |node| PhysFrameAllocator::stats(pool, node).free_frames();
        let free_before = [free_on(node_0), free_on(node_1)];

        let target = 4 * INFLATE_RUN_FRAMES;
        device.set_target_pages(u32::try_from(target).expect("target fits"));
        block_on(service.adjust());
        assert_eq!(service.held_frames(), target);
        assert!(
            free_on(node_0) < free_before[0] && free_on(node_1) < free_before[1],
            "the balloon drew from both nodes"
        );

        device.reset();
        generation.record_device_reset(ResetDevice::MemoryBalloon);
        handle.resynchronise();
        block_on(service.adjust());
        assert_eq!(service.held_frames(), 0);
        assert_eq!(
            [free_on(node_0), free_on(node_1)],
            free_before,
            "every run went back to the node it came from"
        );
        for node in [node_0, node_1] {
            assert!(
                PhysFrameAllocator::stats(pool, node).reported_frames > 0,
                "node {} keeps the marks of the runs returned to it",
                node.index()
            );
        }

        // Node 1 at its reporting floor: a pass can name nothing on it.
        let mut held = Vec::new();
        while report_node_budget(PhysFrameAllocator::stats(pool, node_1)) >= MIN_REPORT_RUN_FRAMES {
            held.push(
                PhysFrameAllocator::allocate(pool, node_1, 64, false).expect("node 1 has frames"),
            );
        }
        assert!(block_on(report_free_memory_once(pool, &device, &handle)) > 0);
        let owed = handle.shared.reports_forgotten.load(Ordering::Acquire);
        assert_eq!(
            owed & (1 << node_0.index()),
            0,
            "node 0 named memory, so it is owed nothing more"
        );
        assert_ne!(
            owed & (1 << node_1.index()),
            0,
            "node 1 named nothing, so the device is still owed all of it"
        );

        for range in held {
            // SAFETY: every range in `held` was allocated from `pool` above,
            // never mapped or referenced, and is consumed once here.
            unsafe { PhysFrameAllocator::deallocate(pool, range) };
        }
        assert!(block_on(report_free_memory_once(pool, &device, &handle)) > 0);
        assert_eq!(
            handle.shared.reports_forgotten.load(Ordering::Acquire),
            0,
            "node 1 named memory once it had room"
        );
    }

    /// Polls `future` once, reporting whether it finished.
    fn poll_once(future: core::pin::Pin<&mut impl core::future::Future<Output = ()>>) -> bool {
        let waker = core::task::Waker::noop();
        let mut context = core::task::Context::from_waker(waker);
        matches!(future.poll(&mut context), core::task::Poll::Ready(()))
    }

    /// The work signal is the only thing that makes the balloon service
    /// yield: it runs one adjustment pass, parks on the next raise, and
    /// the executor gets the processor back in between.
    ///
    /// A signal that banks permits for waits that have not happened yet
    /// turns that park into a no-op, and the service's `loop` then never
    /// reaches an await — one `poll` that never returns, on a task
    /// pinned to the processor that brought the device up. Everything
    /// else on that processor's local queue stops being polled, which is
    /// how a guest ends up alive with a kernel plugin that never gets
    /// its first request.
    #[test]
    fn a_work_raise_releases_one_wait_and_the_next_one_parks() {
        let handle = BalloonHandle::new();

        handle.request_deflate();
        assert!(
            poll_once(core::pin::pin!(handle.shared.work.notified())),
            "the raise has to release the wait the service is parked on"
        );
        assert!(
            !poll_once(core::pin::pin!(handle.shared.work.notified())),
            "the service's next wait has to park, or its loop stops yielding"
        );
    }

    /// Raises that land while the service is mid-pass describe the same
    /// thing — look at the target again — so they coalesce into the one
    /// wake that pass owes, rather than queueing a pass each.
    #[test]
    fn repeated_work_raises_coalesce_into_one_wake() {
        let handle = BalloonHandle::new();

        handle.request_deflate();
        handle.request_deflate();
        handle.request_deflate();

        assert!(poll_once(core::pin::pin!(handle.shared.work.notified())));
        assert!(
            !poll_once(core::pin::pin!(handle.shared.work.notified())),
            "three raises of the same level-triggered signal owe one wake"
        );
    }

    /// The configuration-change future is what the service parks on, so
    /// it has to be a future the task can hold rather than one that
    /// resolves immediately and spins.
    #[test]
    fn the_service_parks_on_a_configuration_change() {
        let device = FakeBalloon::new(false);
        let mut changed = core::pin::pin!(device.config_changed());
        assert!(
            block_on(futures_lite::future::poll_once(changed.as_mut())).is_none(),
            "nothing has changed yet"
        );
    }

    /// Inflating the balloon must not write zeroes into frames that free-page
    /// reporting already handed to the host, and deflating must return those
    /// frames marked reported so the next user-memory allocation zeroes them.
    #[test]
    fn inflation_does_not_zero_reported_frames_and_deflation_marks_them_reported() {
        let pool = pool(32 * 1024 * 1024);
        let device = FakeBalloon::new(false);
        *device.inner.report_fill.lock() = Some(0xa5);
        let (mut service, handle) = service(pool, device.clone());

        let reported = block_on(report_free_memory_once(pool, &device, &handle));
        assert!(reported >= INFLATE_RUN_FRAMES);

        // Inflate one run; it comes from the reported free memory and must
        // arrive at `inflate` with its sentinel untouched (not zeroed).
        device.set_target_pages(u32::try_from(INFLATE_RUN_FRAMES).expect("target fits"));
        block_on(service.adjust());
        assert_eq!(service.held_frames(), INFLATE_RUN_FRAMES);
        let first_bytes = device.inner.inflate_first_bytes.lock().clone();
        assert_eq!(first_bytes, [0xa5]);

        // Deflate back to 0: the returned run must carry reported marks so
        // the next user-memory allocation zeroes it.
        device.set_target_pages(0);
        block_on(service.adjust());
        assert_eq!(service.held_frames(), 0);
        let stats = PhysFrameAllocator::stats(pool, NodeId::FIRST);
        assert!(
            stats.reported_frames >= INFLATE_RUN_FRAMES,
            "deflated frames return marked reported"
        );

        let layout = Layout::from_size_align(INFLATE_RUN_FRAMES * PhysFrame::SIZE, PhysFrame::SIZE)
            .expect("run layout");
        let (ptr, size) = pool
            .allocate_uninit_on(helios_hal::cpu::ProcessorId::new(0), layout)
            .expect("reallocate deflated run");
        // SAFETY: `ptr` is an exclusively owned `size`-byte allocation just
        // returned by `pool.allocate_uninit_on`.
        let first = unsafe { core::ptr::read_volatile(ptr.as_ptr()) };
        assert_eq!(first, 0, "user allocation zeroes deflated frames");
        assert_eq!(size, INFLATE_RUN_FRAMES * PhysFrame::SIZE);
        pool.deallocate_bytes_on(helios_hal::cpu::ProcessorId::new(0), ptr, layout);
    }

    /// Free-page reporting excludes transiently held runs from `allocated_bytes`
    /// so reporting more than half of a Green node never inflates reported
    /// allocation or triggers Yellow pressure, and still stops immediately once
    /// real allocations push the node into Yellow (< 50 % free).
    #[test]
    fn free_page_reporting_never_pushes_node_into_yellow_pressure() {
        let pool = pool(32 * 1024 * 1024);
        let device = FakeBalloon::new(false);
        *device.inner.observe_pool_free.lock() = Some((pool, Vec::new()));
        let handle = BalloonHandle::new();

        let before = PhysFrameAllocator::stats(pool, NodeId::FIRST);
        let expected_max =
            (report_node_budget(before) / MIN_REPORT_RUN_FRAMES) * MIN_REPORT_RUN_FRAMES;
        let named = block_on(report_free_memory_once(pool, &device, &handle));
        assert!(
            named > before.total_frames / REPORT_FLOOR_DIVISOR,
            "a Green 32 MiB pool reports past the 50 % mark ({named} of {} frames)",
            before.total_frames
        );
        assert!(
            named <= expected_max,
            "reporting named {named} frames, exceeding headroom budget {expected_max}"
        );
        let observed = device
            .inner
            .observe_pool_free
            .lock()
            .as_ref()
            .expect("observer attached")
            .1
            .clone();
        assert!(!observed.is_empty());
        assert!(
            observed.iter().all(|&free| free == before.free_frames()),
            "transiently held reporting runs must not reduce reported free frames (before={}, observed={observed:?})",
            before.free_frames()
        );
        assert_eq!(
            PhysFrameAllocator::stats(pool, NodeId::FIRST).free_frames(),
            before.free_frames()
        );

        // Drain the pool into Yellow (< 50 % free, still above 25 % Red):
        // reporting must stop immediately while inflation still has headroom.
        let mut held = Vec::new();
        while PhysFrameAllocator::stats(pool, NodeId::FIRST).free_frames() * REPORT_FLOOR_DIVISOR
            >= before.total_frames
        {
            held.push(
                PhysFrameAllocator::allocate(pool, NodeId::FIRST, 128, false)
                    .expect("pool has frames above Red"),
            );
        }
        assert!(
            node_budget(PhysFrameAllocator::stats(pool, NodeId::FIRST)) >= MIN_REPORT_RUN_FRAMES,
            "inflation still has headroom above the Red floor"
        );
        assert_eq!(
            block_on(report_free_memory_once(pool, &device, &handle)),
            0,
            "free-page reporting must not hold runs once the node is in Yellow pressure"
        );

        for range in held {
            // SAFETY: every range in `held` was allocated from `pool` above,
            // never mapped or referenced, and is released once here.
            unsafe { PhysFrameAllocator::deallocate(pool, range) };
        }
    }

    /// Once every reachable free 2 MiB run is reported, subsequent idle passes
    /// perform zero `report_free` calls instead of spinning on head-of-list
    /// blocks, and newly freed runs behind already-reported blocks are reached
    /// and reported without re-reporting the head blocks.
    #[test]
    fn free_page_reporting_skips_already_reported_runs_and_idles_cleanly() {
        let pool = pool(32 * 1024 * 1024);
        let device = FakeBalloon::new(false);
        let handle = BalloonHandle::new();

        // First pass reports all reachable free 2 MiB runs.
        let first = block_on(report_free_memory_once(pool, &device, &handle));
        assert!(first >= 8 * MIN_REPORT_RUN_FRAMES);
        let calls_after_first = device.inner.reported_frames.lock().len();

        // Idle second pass must send zero `report_free` requests even though
        // un-held headroom frames remain unreported.
        let second = block_on(report_free_memory_once(pool, &device, &handle));
        assert_eq!(
            second, 0,
            "idle pass must not re-report already-reported runs"
        );
        assert_eq!(device.inner.reported_frames.lock().len(), calls_after_first);

        // Allocate 3 runs (clearing their reported marks), keep 1 allocated to
        // perturb buddy ordering, and release 2 back to the pool: the next
        // pass must report only the 2 newly dirty runs and skip the rest.
        let r0 = PhysFrameAllocator::allocate(pool, NodeId::FIRST, MIN_REPORT_RUN_FRAMES, false)
            .expect("run 0");
        let r1 = PhysFrameAllocator::allocate(pool, NodeId::FIRST, MIN_REPORT_RUN_FRAMES, false)
            .expect("run 1");
        let r2 = PhysFrameAllocator::allocate(pool, NodeId::FIRST, MIN_REPORT_RUN_FRAMES, false)
            .expect("run 2");
        // SAFETY: `r0` was allocated above and is released once here.
        unsafe { PhysFrameAllocator::deallocate(pool, r0) };
        // SAFETY: `r2` was allocated above and is released once here.
        unsafe { PhysFrameAllocator::deallocate(pool, r2) };

        let third = block_on(report_free_memory_once(pool, &device, &handle));
        assert_eq!(
            third,
            2 * MIN_REPORT_RUN_FRAMES,
            "only the 2 newly freed runs should be reported"
        );
        assert_eq!(
            device.inner.reported_frames.lock().len(),
            calls_after_first + 2
        );

        // SAFETY: `r1` was allocated above and is released once here.
        unsafe { PhysFrameAllocator::deallocate(pool, r1) };
        let fourth = block_on(report_free_memory_once(pool, &device, &handle));
        assert_eq!(fourth, MIN_REPORT_RUN_FRAMES);

        // Idle again: zero calls.
        assert_eq!(block_on(report_free_memory_once(pool, &device, &handle)), 0);
    }
}
