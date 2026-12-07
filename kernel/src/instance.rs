extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::hint::spin_loop;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll};
use core::time::Duration;

use crossbeam_utils::CachePadded;
use helios_hal::cpu::{ProcessorId, current_processor};
use helios_hal::numa::NodeId;
use slab::Slab;
use spin::Mutex;
use thiserror::Error;
use triomphe::Arc;

use crate::exec::TaskHome;
use crate::memory::{
    Locality, MemoryOwner, UserMemoryOwnerScope, UserResidency, enter_user_memory_owner,
};
use crate::user_mapping_kernel_heap_bytes;
use crate::{Notify, NotifyWaiter};

/// What the OOM killer is allowed to do with an instance.
///
/// The kernel's own components are not on the menu. A cost score, however
/// high, only postpones the moment a user program's demand for memory
/// condemns the debugger or the compiler — and losing one of those is
/// fatal, so the ranking is between user-mode instances and the kernel's
/// infrastructure is outside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OomPolicy {
    /// An ordinary user-mode program: the OOM killer's first choice,
    /// ranked by the memory it holds.
    UserProgram,
    /// A kernel plugin (compiler, http client). Restartable, but
    /// restarting costs a runtime cache rebuild and every in-flight
    /// request, so it is picked only when it dominates memory.
    KernelPlugin,
    /// A component the kernel provisions and depends on. Never a
    /// victim: user memory pressure must not be able to take down the
    /// kernel's own services.
    SystemComponent,
}

impl OomPolicy {
    /// The weight a victim's memory is divided by when ranking, or
    /// `None` when the instance is not a candidate at all.
    pub const fn restart_cost(self) -> Option<u32> {
        match self {
            Self::UserProgram => Some(1),
            Self::KernelPlugin => Some(100),
            Self::SystemComponent => None,
        }
    }

    /// Whether the OOM killer may condemn an instance under this policy.
    pub const fn is_victim_candidate(self) -> bool {
        self.restart_cost().is_some()
    }

    /// Monotonic privilege rank used to enforce caller `OomPolicy` ceilings.
    pub const fn privilege_rank(self) -> u8 {
        match self {
            Self::UserProgram => 0,
            Self::KernelPlugin => 1,
            Self::SystemComponent => 2,
        }
    }

    /// Whether a caller running under `self` may assign `requested` to a
    /// managed child instance (`requested <= self`).
    pub const fn admits(self, requested: Self) -> bool {
        requested.privilege_rank() <= self.privilege_rank()
    }

    /// Executor task-arena funding class for instances under this policy.
    pub const fn task_funding(self) -> crate::TaskFunding {
        match self {
            Self::UserProgram => crate::TaskFunding::Instance,
            Self::KernelPlugin | Self::SystemComponent => crate::TaskFunding::Kernel,
        }
    }
}

/// One of the kernel's two memory ownership domains.
///
/// They are separate pools with separate accounting (AGENTS §3): a wasm
/// instance's pages come from the user pool, while the page tables,
/// reservation records and store state that describe them come from the
/// kernel heap. Killing an instance returns bytes to both, but *how
/// many* it returns to each is a different number, and an instance that
/// dominates one pool need not dominate the other — a program holding
/// one large linear memory is the biggest user-pool consumer in the
/// system while a program holding forty guest threads over a small
/// memory is the biggest kernel-heap consumer. So the ranking has to be
/// told which pool ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryPool {
    /// The user-memory pool wasm linear memories are served from.
    User,
    /// The kernel heap.
    Kernel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstanceId(u64);

impl InstanceId {
    /// The identifier an inspector or a guest names an instance by.
    ///
    /// Nothing about the number is meaningful outside the registry that
    /// issued it: an identifier that names no live instance is answered
    /// with a "no such instance", never with a different one.
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Reason an instance was marked for termination by the OOM killer
/// or the kernel-plugin supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillReason {
    /// Picked by the OOM killer to free user memory for the system.
    OutOfMemory,
    /// Supervisor restart after a fault or quarantine breach.
    SupervisorRestart,
    /// Asked for by an operator, through the inspector.
    Operator,
    /// The request the instance exists to serve was abandoned by its
    /// requester, so nothing is waiting for what it computes.
    RequesterGone,
    /// A store of the instance failed, and the instance's other stores
    /// cannot go on without it: the instance is one computation spread over
    /// several stores, and a trap on one tells the others nothing.
    StoreFailed,
}

/// What came of a request to stop an instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillOutcome {
    /// The instance is flagged and unwinds at its next yield point.
    Requested,
    /// It was already condemned, by the OOM killer or an earlier
    /// request, and the reason it is going stays the first one.
    AlreadyStopping,
    /// No live instance carries that identifier.
    NoSuchInstance,
}

const KILL_FLAG_NONE: u8 = 0;
const KILL_FLAG_OOM: u8 = 1;
const KILL_FLAG_SUPERVISOR: u8 = 2;
const KILL_FLAG_OPERATOR: u8 = 3;
const KILL_FLAG_REQUESTER_GONE: u8 = 4;
const KILL_FLAG_STORE_FAILED: u8 = 5;

const fn encode_kill_reason(reason: KillReason) -> u8 {
    match reason {
        KillReason::OutOfMemory => KILL_FLAG_OOM,
        KillReason::SupervisorRestart => KILL_FLAG_SUPERVISOR,
        KillReason::Operator => KILL_FLAG_OPERATOR,
        KillReason::RequesterGone => KILL_FLAG_REQUESTER_GONE,
        KillReason::StoreFailed => KILL_FLAG_STORE_FAILED,
    }
}

const fn decode_kill_flag(value: u8) -> Option<KillReason> {
    match value {
        KILL_FLAG_OOM => Some(KillReason::OutOfMemory),
        KILL_FLAG_SUPERVISOR => Some(KillReason::SupervisorRestart),
        KILL_FLAG_OPERATOR => Some(KillReason::Operator),
        KILL_FLAG_REQUESTER_GONE => Some(KillReason::RequesterGone),
        KILL_FLAG_STORE_FAILED => Some(KillReason::StoreFailed),
        _ => None,
    }
}

/// How long the OOM killer waits for a condemned instance's memory
/// before it will condemn another one to serve the same shortfall.
///
/// Condemning an instance does not free anything by itself: the kill
/// flag is observed at the victim's next interrupt check, or by the
/// turn of a victim suspended in a host future, and the memory returns
/// when its store is torn down and its registry entry drops.
/// Whoever condemns the instance also interrupts its stores, so a victim
/// executing wasm traps at its next function entry or loop header, and
/// the condemnation wakes the turn of a victim that is suspended, which
/// drops the call at the executor's next poll of it; five idle interrupt
/// intervals (`IDLE_INTERRUPT_INTERVAL`) leave room for the call to
/// unwind and the store to drop.
///
/// The grace period is still bounded, because reclaim is the victim's
/// owner dropping its store after the call ends, and nothing here can
/// make an owner do that sooner.
/// When the window expires the condemnation goes stale: it stops
/// counting as coverage, so the next request condemns a fresh victim,
/// while the stale condemnation stays on the books and stays out of
/// victim selection until the instance is actually torn down.
pub const OOM_RECLAIM_GRACE: Duration = Duration::from_millis(500);

/// Memory the OOM killer has condemned and not yet seen returned,
/// counted in one [`MemoryPool`].
///
/// Reclaim is recorded by the victim's registry entry disappearing when
/// its last handle drops, so this ledger is derived from the live
/// instances rather than kept as a counter that could drift away from
/// them. A condemnation records what the victim held in *both* pools,
/// so a shortfall on either one is answered against the bytes that
/// shortfall is actually waiting for. In the user pool that is what the
/// victim held there ([`UserResidency`]), not its linear-memory size: a
/// mostly swapped-out instance gives back only its resident pages, and
/// counting the rest would report a shortfall covered that its death
/// leaves open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CondemnedMemory {
    /// Condemned within [`OOM_RECLAIM_GRACE`]: memory the killer still
    /// expects back, and the amount that covers a pending grow request.
    pub pending_bytes: u64,
    /// Condemned longer ago than [`OOM_RECLAIM_GRACE`]. Still condemned
    /// and still not a candidate for a second condemnation, but no
    /// longer counted as coverage: the instance may never return to
    /// wasm, and a shortfall cannot wait on it forever.
    pub stale_bytes: u64,
}

impl CondemnedMemory {
    /// Whether the memory already condemned and still expected back
    /// covers a request for `requested_bytes`.
    pub const fn covers(&self, requested_bytes: u64) -> bool {
        self.pending_bytes >= requested_bytes
    }
}

/// What [`InstanceRegistry::condemn_for_oom`] did with a grow request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OomKillOutcome {
    /// This request condemned `victim`; its memory is expected back
    /// within [`OOM_RECLAIM_GRACE`].
    Condemned(OomVictim),
    /// Memory already condemned covers the request. The requester takes
    /// the typed grow failure and retries once the reclaim lands, rather
    /// than condemning another live instance for memory that is already
    /// on its way back.
    AwaitingReclaim,
    /// Nothing eligible is left to condemn: the requester takes the grow
    /// failure with no victim.
    NoVictim,
}

/// The outcome of a grow request together with the ledger it was
/// decided against, as it stands after the decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OomKillDecision {
    pub outcome: OomKillOutcome,
    pub condemned: CondemnedMemory,
}

/// Snapshot of an OOM victim selected by [`InstanceRegistry::pick_oom_victim`].
///
/// `score` is the ranking metric (the bytes this victim holds in `pool`
/// divided by its restart cost) — the higher the score, the more
/// attractive the victim. Callers do not need to interpret it; it is
/// exposed so the kernel can log victim selection decisions. Both pools
/// travel with the victim so a log line says what the kill actually
/// returns, not only the pool it was ranked on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OomVictim {
    pub id: InstanceId,
    pub name: String,
    /// The pool that ran out, and therefore the one `score` ranks.
    pub pool: MemoryPool,
    /// The instance's wasm linear-memory size plus store-held user-pool
    /// buffers ([`UserMemoryCharge`]). Reported beside `user_bytes` so a
    /// log line shows how much of the memory was out of the pool.
    pub memory_bytes: u64,
    /// User-pool bytes the instance holds, and so what killing it gives
    /// back to the pool: see [`UserResidency`].
    pub user_bytes: u64,
    /// Kernel-heap bytes attributed to the instance.
    pub kernel_bytes: u64,
    pub policy: OomPolicy,
    pub score: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceSnapshot {
    pub id: InstanceId,
    pub name: String,
    pub started_at: u64,
    pub uptime: u64,
    /// User-pool bytes the instance holds: linear memory plus the
    /// memory its stores hold through [`UserMemoryCharge`]s.
    pub memory_bytes: u64,
    /// User-pool bytes held by in-memory filesystems for files this instance
    /// created (reported separately from `memory_bytes` because killing an
    /// instance does not unlink its files).
    pub storage_bytes: u64,
    pub cpu_busy: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceProfileTotal {
    pub name: String,
    pub active_nanos: u64,
}

#[derive(Clone)]
pub struct InstanceRegistry {
    inner: Arc<InstanceRegistryInner>,
}

pub struct RegisteredInstance {
    registry: InstanceRegistry,
    entry_slot: usize,
    entry: NonNull<InstanceEntry>,
}

/// Non-blocking guard pinning a live instance against concurrent
/// [`InstanceRegistry::while_off_processor`] holds (swap eviction) during a
/// bounded cross-instance inspect copy.
pub struct InspectReadPin {
    instance: RegisteredInstance,
}

impl Drop for InspectReadPin {
    fn drop(&mut self) {
        self.instance
            .entry()
            .inspect_readers
            .fetch_sub(1, Ordering::Release);
    }
}

/// Bounded history of retired instances' immutable ancestor chains so
/// trace events and profile samples emitted by short-lived descendants
/// remain attributable to an ancestor's subtree after those descendants
/// exit.
const RETIRED_ANCESTOR_CAPACITY: usize = 1024;

struct InstanceRegistryInner {
    next_id: AtomicU64,
    entries: Mutex<Slab<Box<InstanceEntry>>>,
    retired_ancestors: Mutex<VecDeque<(InstanceId, Arc<[InstanceId]>)>>,
    sampling: Mutex<SamplingState>,
}

struct InstanceEntry {
    id: InstanceId,
    /// Immutable root-to-parent ancestor chain fixed when this instance
    /// was registered. Empty for a top-level instance.
    ancestors: Arc<[InstanceId]>,
    name: String,
    started_at: u64,
    memory_bytes: AtomicU64,
    /// Kernel heap charged to this instance by its owners: one charge
    /// per store it holds, released when that store drops. The
    /// page-table and reservation-record cost of its user memory is
    /// derived from `memory_bytes` instead of charged, so the two can
    /// never drift apart — see [`InstanceEntry::kernel_heap_bytes`].
    kernel_bytes: AtomicU64,
    /// User-pool memory the instance's stores hold beyond its linear
    /// memory: stack checkpoints, process snapshots and fork stacks.
    /// One [`UserMemoryCharge`] per buffer, released when the buffer's
    /// owning store drops, which is also when the frames go back, so
    /// killing the instance returns exactly these bytes.
    ///
    /// `AcqRel` add and subtract from any processor; read under the
    /// registry's `entries` lock by victim ranking and condemnation,
    /// and by [`InstanceRegistry::snapshot`].
    held_user_bytes: AtomicU64,
    /// The in-memory file storage this instance created. Inodes it
    /// creates hold clones; the entry holds one for the instance's life
    /// and hands it out through [`RegisteredInstance::storage_payer`].
    /// See [`StorageShare`] for who writes it.
    storage: Arc<StorageShare>,
    /// The processor time of every store this instance holds. The swap
    /// policy reads it to decide whether an instance has been idle long
    /// enough to evict; stats and profiles read the total.
    stores: Mutex<StoreClocks>,
    /// What the OOM killer may do with this instance.
    policy: OomPolicy,
    /// Set by the OOM killer / supervisor. The runtime's interrupt
    /// callback reads it and traps the guest with `InstanceKilled { reason }`,
    /// and a guest call that completes while it is set reports the
    /// kill instead of its result.
    kill_flag: AtomicU8,
    /// Broadcast once, when `kill_flag` leaves [`KILL_FLAG_NONE`]. Every
    /// turn of this instance whose guest is suspended in a host future
    /// waits on it, armed before it tests the flag, so a condemnation
    /// ends the call at once rather than when the host future resolves,
    /// which for a parked or idle guest may be never.
    condemned: Notify,
    /// Monotonic nanoseconds at which the kill flag was set, and what
    /// the instance held in each pool at that moment, the user pool as
    /// the condemning caller's [`UserResidency`] saw it. Together they are
    /// this instance's entry in the condemned-memory ledger: what the
    /// killer expects back, and when it started expecting it. Both
    /// pools are recorded because either one can be the pool a later
    /// shortfall is waiting on.
    ///
    /// All three are written and read under the registry's `entries`
    /// lock, alongside the flag flip itself, so no reader can see a
    /// condemnation whose bytes have not been recorded yet.
    condemned_at: AtomicU64,
    condemned_user_bytes: AtomicU64,
    condemned_kernel_bytes: AtomicU64,
    handle_count: AtomicUsize,
    /// How many [`InstanceRegistry::while_off_processor`] holds are in
    /// force on this instance. While it is non-zero no store of the
    /// instance gets past [`StoreTurns::begin`]. The holders write it and
    /// every turn begin of every store reads it, so it has a line of its
    /// own: the other words of the entry are written by grows, store
    /// creation and the OOM killer, and none of that should cost a turn
    /// begin a miss.
    off_processor_holds: CachePadded<AtomicUsize>,
    /// Active cross-instance inspect readers pinning this instance's resident
    /// user pages against concurrent swap eviction (`while_off_processor`).
    inspect_readers: CachePadded<AtomicUsize>,
    /// Where the instance's global tasks are queued. Shared with every
    /// [`crate::InstanceSpawner`] of the instance, whose tasks may
    /// outlive this entry.
    home: Arc<InstanceHome>,
}

/// The home of an instance: the node its global tasks are queued on,
/// named by the processor whose node it is.
///
/// #516 defines the home as the node the instance's memory was committed
/// on. Wasmtime commits an instance's linear memory during instantiation,
/// on the processor running the instance's first turn, under the owner
/// scope [`StoreTurns::begin`] opens, so that first turn fixes the home.
/// Until then the home is provisional: the processor that registered
/// the instance, which is where the launch path runs.
///
/// The home does not move afterwards. A stolen turn runs on the thief
/// and commits from the thief's node, but the next wake still queues the
/// task at home: placement follows where the memory is, not where load
/// last spiked.
///
/// The word holds the processor rather than its node because the
/// processor is what the executing hardware answers, and its node is
/// read through the machine's immutable [`Locality`] by the scheduler
/// that queues the task.
///
/// # Concurrency contract
///
/// One lock-free word, not cache-padded: it is written at most twice in
/// the instance's life. Registration writes the provisional value; the
/// first [`StoreTurns::begin`] of any of the instance's stores, on any
/// processor, settles it with one CAS that only a provisional value
/// passes, so the first turn wins and every later one only loads.
/// Every scheduler of the instance's tasks reads it on every schedule,
/// from any processor. `Relaxed` throughout: the word publishes no other
/// memory, and a scheduler that reads the provisional value just after
/// it settled queues that one task where it would have gone a moment
/// earlier.
pub(crate) struct InstanceHome {
    word: AtomicU32,
}

/// The bit of [`InstanceHome::word`] that says the home is provisional.
/// The processor occupies the low 16 bits ([`ProcessorId`] is a `u16`).
const HOME_PROVISIONAL: u32 = 1 << 31;

impl InstanceHome {
    fn provisional(processor: ProcessorId) -> Self {
        Self {
            word: AtomicU32::new(HOME_PROVISIONAL | u32::from(processor.id())),
        }
    }

    /// Fixes the home at `processor` unless a turn already has.
    fn settle(&self, processor: ProcessorId) {
        let word = self.word.load(Ordering::Relaxed);
        if word & HOME_PROVISIONAL == 0 {
            return;
        }
        // A failed exchange means another store's first turn settled it
        // first, and that turn's processor is the home.
        let _ = self.word.compare_exchange(
            word,
            u32::from(processor.id()),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    /// The processor whose node is the home.
    pub(crate) fn processor(&self) -> ProcessorId {
        // The low 16 bits are a processor id by construction.
        ProcessorId::new(self.word.load(Ordering::Relaxed) as u16)
    }
}

impl TaskHome for Arc<InstanceHome> {
    fn node(&self, locality: &Locality) -> NodeId {
        locality.node_of(self.processor())
    }
}

#[derive(Default)]
struct SamplingState {
    totals: Vec<SampleTotal>,
}

struct SampleTotal {
    id: InstanceId,
    last_at: u64,
    active_nanos: u64,
}

impl InstanceRegistry {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(InstanceRegistryInner {
                next_id: AtomicU64::new(1),
                entries: Mutex::new(Slab::new()),
                retired_ancestors: Mutex::new(VecDeque::with_capacity(RETIRED_ANCESTOR_CAPACITY)),
                sampling: Mutex::new(SamplingState::default()),
            }),
        }
    }

    pub fn register(&self, name: impl Into<String>, started_at: u64) -> RegisteredInstance {
        self.register_child_with_policy(None, name, started_at, OomPolicy::UserProgram)
    }

    /// Register under an explicit OOM policy. Kernel plugins and system
    /// components say so here; everything else is a user program.
    pub fn register_with_policy(
        &self,
        name: impl Into<String>,
        started_at: u64,
        policy: OomPolicy,
    ) -> RegisteredInstance {
        self.register_child_with_policy(None, name, started_at, policy)
    }

    /// Register a child user program under `parent`, recording an
    /// immutable root-to-parent ancestor chain derived from `parent`'s
    /// own chain.
    pub fn register_child(
        &self,
        parent: Option<InstanceId>,
        name: impl Into<String>,
        started_at: u64,
    ) -> RegisteredInstance {
        self.register_child_with_policy(parent, name, started_at, OomPolicy::UserProgram)
    }

    /// Register under `parent` and an explicit OOM policy.
    pub fn register_child_with_policy(
        &self,
        parent: Option<InstanceId>,
        name: impl Into<String>,
        started_at: u64,
        policy: OomPolicy,
    ) -> RegisteredInstance {
        let id = InstanceId(self.inner.next_id.fetch_add(1, Ordering::AcqRel));
        let name = name.into();
        let home = Arc::new(InstanceHome::provisional(current_processor()));
        let mut entries = self.inner.entries.lock();
        let ancestors: Arc<[InstanceId]> = match parent {
            None => Arc::from(&[][..]),
            Some(parent_id) => {
                let parent_chain = entries
                    .iter()
                    .find_map(|(_, entry)| (entry.id == parent_id).then(|| entry.ancestors.clone()))
                    .or_else(|| {
                        self.inner.retired_ancestors.lock().iter().rev().find_map(
                            |(retired_id, chain)| (*retired_id == parent_id).then(|| chain.clone()),
                        )
                    });
                match parent_chain {
                    Some(prefix) => {
                        let mut chain = Vec::with_capacity(prefix.len() + 1);
                        chain.extend_from_slice(&prefix);
                        chain.push(parent_id);
                        Arc::from(chain)
                    }
                    None => Arc::from([parent_id].as_slice()),
                }
            }
        };
        let entry = Box::new(InstanceEntry {
            id,
            ancestors,
            name,
            started_at,
            memory_bytes: AtomicU64::new(0),
            kernel_bytes: AtomicU64::new(0),
            held_user_bytes: AtomicU64::new(0),
            storage: Arc::new(StorageShare::default()),
            stores: Mutex::new(StoreClocks::new(started_at)),
            policy,
            kill_flag: AtomicU8::new(KILL_FLAG_NONE),
            condemned: Notify::new(),
            condemned_at: AtomicU64::new(0),
            condemned_user_bytes: AtomicU64::new(0),
            condemned_kernel_bytes: AtomicU64::new(0),
            handle_count: AtomicUsize::new(1),
            off_processor_holds: CachePadded::new(AtomicUsize::new(0)),
            inspect_readers: CachePadded::new(AtomicUsize::new(0)),
            home,
        });
        let entry_ptr = NonNull::from(entry.as_ref());
        let entry_slot = entries.insert(entry);
        drop(entries);
        RegisteredInstance {
            registry: self.clone(),
            entry_slot,
            entry: entry_ptr,
        }
    }

    /// Returns the immutable root-to-parent ancestor chain of `id` when
    /// `id` is live or retained in the retired-ancestor ring.
    pub fn ancestors(&self, id: InstanceId) -> Option<Arc<[InstanceId]>> {
        if let Some(chain) = self
            .inner
            .entries
            .lock()
            .iter()
            .find_map(|(_, entry)| (entry.id == id).then(|| entry.ancestors.clone()))
        {
            return Some(chain);
        }
        self.inner
            .retired_ancestors
            .lock()
            .iter()
            .rev()
            .find_map(|(retired_id, chain)| (*retired_id == id).then(|| chain.clone()))
    }

    /// Whether `id` names a live or retained retired instance issued by
    /// this registry.
    pub fn is_known(&self, id: InstanceId) -> bool {
        self.ancestors(id).is_some()
    }

    /// Whether `target` lies inside the subtree rooted at `root` (`root`
    /// itself or a descendant whose immutable ancestor chain contains
    /// `root`), even if intermediate ancestors have already exited.
    pub fn is_in_subtree(&self, root: InstanceId, target: InstanceId) -> bool {
        let Some(ancestors) = self.ancestors(target) else {
            return false;
        };
        target == root || ancestors.contains(&root)
    }

    /// Pick a victim instance using the standard `memory / restart cost`
    /// heuristic against the pool that ran out: large consumers *of
    /// that pool* with low restart cost are chosen first, and system
    /// components never. Returns `None` when no candidate instance
    /// holds anything in `pool`.
    ///
    /// `pool` is what makes the ranking measure the shortfall it is
    /// answering. Ranking a kernel-heap shortfall by wasm linear-memory
    /// size picks the instance holding the most of the pool that is not
    /// full; killing it does return kernel-side state, but only
    /// incidentally, and the instance that would have returned the most
    /// keeps running.
    ///
    /// Instances that are already condemned are not candidates: their
    /// memory is on the condemned ledger ([`Self::condemned_memory`])
    /// rather than available to condemn again.
    ///
    /// A user-pool candidate is ranked by what it holds in the pool,
    /// read from `residency`: what killing it gives back. Its
    /// linear-memory size would rank an instance the swap policy has
    /// mostly written out as if killing it freed all of it.
    ///
    /// The residency is taken by the caller before this call, and the
    /// registry never reaches the address space itself: its `entries`
    /// lock and the address space's reservation lock are never held
    /// together (see [`UserResidency`]'s concurrency contract).
    ///
    /// This is victim selection on its own. The OOM killer's entry point
    /// is [`Self::condemn_for_oom`], which weighs the ledger against the
    /// request before it selects anything.
    pub fn pick_oom_victim(
        &self,
        pool: MemoryPool,
        residency: &UserResidency,
    ) -> Option<OomVictim> {
        best_victim(&self.inner.entries.lock(), pool, residency)
    }

    /// Memory condemned out of `pool` and not yet reclaimed, as of
    /// `now_nanos`.
    ///
    /// Reclaim is the victim's registry entry dropping with its last
    /// handle, so an instance stops contributing here exactly when its
    /// memory is back.
    pub fn condemned_memory(&self, pool: MemoryPool, now_nanos: u64) -> CondemnedMemory {
        condemned_ledger(&self.inner.entries.lock(), pool, now_nanos)
    }

    /// The OOM killer's decision for one refused grow by `requester`,
    /// where `requested_bytes` is what has to come back to `pool`
    /// before the same request can be admitted.
    ///
    /// Condemning a victim only sets its kill flag; the memory returns
    /// when that instance traps at its next interrupt check and is torn
    /// down. Until it does, those bytes are already spoken for, so
    /// a second refused grow that they would satisfy must not condemn a
    /// second live instance — otherwise one 1MiB shortfall walks the
    /// whole workload, condemning an instance per attempt while the
    /// first reclaim is still in flight.
    ///
    /// So: while the memory condemned within [`OOM_RECLAIM_GRACE`]
    /// covers the request, the answer is [`OomKillOutcome::AwaitingReclaim`]
    /// and the requester takes its typed grow failure and retries.
    /// Once that window expires on a victim that never reached a call
    /// hook, its bytes stop counting as coverage and the next request
    /// condemns a fresh victim; the stale condemnation stays on the
    /// ledger as [`CondemnedMemory::stale_bytes`], and stays out of
    /// victim selection, until the instance is torn down.
    ///
    /// The requester is never its own victim: when it is the
    /// highest-scoring candidate the answer is
    /// [`OomKillOutcome::NoVictim`] and it takes the failure itself,
    /// rather than a smaller instance dying to feed it.
    ///
    /// Selection and condemnation happen under one lock, so two
    /// processors refusing a grow at the same moment cannot both
    /// condemn against the same empty ledger. `residency` is what ranks
    /// a user-pool candidate and what its condemnation puts on the
    /// user-pool ledger, whichever pool ran out; see
    /// [`Self::pick_oom_victim`] for why it is taken before the lock.
    pub fn condemn_for_oom(
        &self,
        requester: InstanceId,
        pool: MemoryPool,
        requested_bytes: u64,
        now_nanos: u64,
        residency: &UserResidency,
    ) -> OomKillDecision {
        let entries = self.inner.entries.lock();
        let mut condemned = condemned_ledger(&entries, pool, now_nanos);
        if condemned.covers(requested_bytes) {
            return OomKillDecision {
                outcome: OomKillOutcome::AwaitingReclaim,
                condemned,
            };
        }
        // Avoid suiciding: when the highest-scoring victim is the
        // requester itself, the killer hands the grow failure back to it
        // rather than marking it for termination — and does not fall
        // through to a smaller instance, which would condemn a modest
        // program to feed the one already holding the most memory.
        // Other instances become the pick on later attempts as they
        // accumulate memory.
        let victim = best_victim(&entries, pool, residency).filter(|victim| victim.id != requester);
        let Some(victim) = victim else {
            return OomKillDecision {
                outcome: OomKillOutcome::NoVictim,
                condemned,
            };
        };
        let condemned_bytes = condemn_entry(
            &entries,
            victim.id,
            KillReason::OutOfMemory,
            now_nanos,
            residency,
        )
        .expect("victim selected under the registry lock must still be condemnable");
        condemned.pending_bytes = condemned
            .pending_bytes
            .saturating_add(condemned_bytes.of(pool));
        drop(entries);
        crate::audit::instance_kill(
            None,
            victim.id,
            KillReason::OutOfMemory,
            KillOutcome::Requested,
        );
        OomKillDecision {
            outcome: OomKillOutcome::Condemned(victim),
            condemned,
        }
    }

    /// Mark `id` for termination as of `now_nanos`. The instance's next
    /// interrupt check traps with the recorded `KillReason`, a guest call
    /// of it that is suspended in a host call ends with the kill at once,
    /// and one that completes first reports the kill instead of its
    /// result.
    ///
    /// A successful flip puts the instance's memory on the condemned
    /// ledger, timestamped with `now_nanos`: whatever the reason for the
    /// kill, those bytes are on their way back and the OOM killer must
    /// not condemn a second instance for memory it is already getting.
    /// Its user-pool bytes are what `residency` says it holds, taken
    /// before the call as for [`Self::condemn_for_oom`].
    ///
    /// The registry records the condemnation and wakes every turn of the
    /// instance, and a turn whose call is suspended drops it (see
    /// [`StoreTurns::arm_kill_wait`]). The runtime adapter that asked
    /// for the kill then interrupts every store of the instance, so a
    /// CPU-bound victim traps at its next function entry or loop header
    /// instead of running on. The same holds for
    /// [`Self::condemn_for_oom`], and together they are what bounds the
    /// ledger's grace period: see [`OOM_RECLAIM_GRACE`].
    pub fn request_kill(
        &self,
        id: InstanceId,
        reason: KillReason,
        now_nanos: u64,
        residency: &UserResidency,
    ) -> KillOutcome {
        let entries = self.inner.entries.lock();
        let outcome = if entries.iter().any(|(_, entry)| entry.id == id) {
            match condemn_entry(&entries, id, reason, now_nanos, residency) {
                Some(_) => KillOutcome::Requested,
                None => KillOutcome::AlreadyStopping,
            }
        } else {
            KillOutcome::NoSuchInstance
        };
        drop(entries);
        outcome
    }

    /// Instances that have not run on any processor for at least
    /// `idle_after_nanos`, newest activity last.
    ///
    /// An instance that is on a processor right now is never idle no
    /// matter how long its previous stretch was, and an instance
    /// condemned by the OOM killer is skipped: its memory is about to
    /// come back for free, and writing it to disk first would be work
    /// thrown away.
    ///
    /// The answer is a snapshot, true when the lock is released and no
    /// later: any instance in it may begin a turn the next moment. It
    /// picks candidates; an action that needs the instance to stay off
    /// every processor takes [`Self::while_off_processor`] for it.
    pub fn idle_instances(&self, now_nanos: u64, idle_after_nanos: u64) -> Vec<InstanceId> {
        let entries = self.inner.entries.lock();
        let mut idle: Vec<(u64, InstanceId)> = entries
            .iter()
            .filter_map(|(_, entry)| {
                if entry.kill_flag.load(Ordering::Acquire) != KILL_FLAG_NONE {
                    return None;
                }
                let time = entry.stores.lock().processor_time(now_nanos);
                if time.on_processor {
                    return None;
                }
                let last_active = time.last_active_at;
                let idle_for = now_nanos.saturating_sub(last_active);
                (idle_for >= idle_after_nanos).then_some((last_active, entry.id))
            })
            .collect();
        idle.sort_unstable();
        idle.into_iter().map(|(_, id)| id).collect()
    }

    /// Run `work` while no store of `id` is on any processor, and none
    /// can begin a turn until `work` returns.
    ///
    /// # Concurrency
    ///
    /// Taking a hold is lock-free against turns. The holder raises the
    /// instance's hold count and then reads every live store's clock; a
    /// turn begin marks its store's clock on a processor and then reads
    /// the hold count. All four accesses are sequentially consistent, so
    /// in their single order one of the two sees the other: either the
    /// holder sees the store on a processor and the hold is refused, or
    /// the turn sees the hold and waits in [`StoreTurns::begin`] until it
    /// is released. A store created after the clocks were read reaches
    /// its first turn begin only after the hold was raised, so it waits
    /// too.
    ///
    /// The waiting turn keeps its clock marked, so a second hold taken
    /// while it waits is refused: a turn waits for at most the holds
    /// that were already granted when it began. That wait spins on
    /// another processor's critical section, so `work` is synchronous —
    /// a closure, which cannot await — and bounded: the swap service
    /// detaching one page, its address-space lock and TLB shootdown
    /// included. The processor that spins keeps taking interrupts, which
    /// is what lets that shootdown complete; [`StoreTurns::begin`] is
    /// never called with interrupts masked or the address-space lock
    /// held. The holder takes the registry lock and the instance's store
    /// lock only to look up and read, and holds neither while `work`
    /// runs.
    ///
    /// Holds do not exclude each other: several may be in force at
    /// once, and what serialises the work they guard is that work's own
    /// lock.
    pub fn while_off_processor<Output>(
        &self,
        id: InstanceId,
        work: impl FnOnce(&OffProcessor<'_>) -> Output,
    ) -> Result<Output, OffProcessorRefused> {
        let instance = self.handle(id).ok_or(OffProcessorRefused::NoSuchInstance)?;
        let entry = instance.entry();
        let hold = OffProcessorHold::raise(entry);
        if entry.stores.lock().any_on_processor()
            || entry.inspect_readers.load(Ordering::SeqCst) != 0
        {
            return Err(OffProcessorRefused::OnProcessor);
        }
        let output = work(&OffProcessor {
            instance: id,
            _hold: &hold,
        });
        drop(hold);
        Ok(output)
    }

    /// Non-blocking pin that prevents [`Self::while_off_processor`] (swap
    /// eviction) from detaching pages of `id` while a cross-instance inspect
    /// reader validates residency and copies out of `id`'s linear memory.
    ///
    /// Returns `None` immediately when `id` is gone or an off-processor hold
    /// is already in flight.
    pub fn try_pin_for_read(&self, id: InstanceId) -> Option<InspectReadPin> {
        let instance = self.handle(id)?;
        let entry = instance.entry();
        entry.inspect_readers.fetch_add(1, Ordering::SeqCst);
        if entry.off_processor_holds.load(Ordering::SeqCst) != 0 {
            entry.inspect_readers.fetch_sub(1, Ordering::Release);
            return None;
        }
        Some(InspectReadPin { instance })
    }

    /// A new handle on the live instance `id`.
    fn handle(&self, id: InstanceId) -> Option<RegisteredInstance> {
        let entries = self.inner.entries.lock();
        let (entry_slot, entry) = entries.iter().find(|(_, entry)| entry.id == id)?;
        // The last handle's drop takes the count to zero before it takes
        // this lock to remove the entry, so an entry found at zero is on
        // its way out and must not be revived.
        entry
            .handle_count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count != 0).then(|| count + 1)
            })
            .ok()?;
        Some(RegisteredInstance {
            registry: self.clone(),
            entry_slot,
            entry: NonNull::from(entry.as_ref()),
        })
    }

    /// How many instances are registered. Unlike [`Self::snapshot`] it
    /// leaves the sampling window of the processor-time statistics alone,
    /// so any caller may ask.
    pub fn count(&self) -> usize {
        self.inner.entries.lock().len()
    }

    pub fn snapshot(&self, now_nanos: u64) -> Vec<InstanceSnapshot> {
        self.snapshot_scoped(
            now_nanos,
            InstanceId::from_raw(0),
            crate::AuthorityScope::Machine,
        )
    }

    /// Snapshots every live instance visible to `caller` under `scope`,
    /// updating per-instance CPU sampling windows only for the instances
    /// included in the returned snapshot.
    pub fn snapshot_scoped(
        &self,
        now_nanos: u64,
        caller: InstanceId,
        scope: crate::AuthorityScope,
    ) -> Vec<InstanceSnapshot> {
        let entries = self.inner.entries.lock();
        let mut sampling = self.inner.sampling.lock();
        let mut snapshots = Vec::with_capacity(entries.len());

        for (_, entry) in entries.iter() {
            let visible = match scope {
                crate::AuthorityScope::Machine => true,
                crate::AuthorityScope::Own => entry.id == caller,
                crate::AuthorityScope::Subtree(root) => {
                    entry.id == root || entry.ancestors.contains(&root)
                }
            };
            if !visible {
                continue;
            }

            let total_active_nanos = entry.stores.lock().processor_time(now_nanos).active_nanos;
            let cpu_busy = match sampling
                .totals
                .iter_mut()
                .find(|sample| sample.id == entry.id)
            {
                Some(sample) => {
                    let elapsed_nanos = now_nanos.saturating_sub(sample.last_at);
                    let delta_active_nanos = total_active_nanos.saturating_sub(sample.active_nanos);
                    sample.last_at = now_nanos;
                    sample.active_nanos = total_active_nanos;
                    delta_active_nanos
                        .saturating_mul(1_000)
                        .checked_div(elapsed_nanos)
                        .unwrap_or(0)
                        .min(1_000) as u16
                }
                None => {
                    sampling.totals.push(SampleTotal {
                        id: entry.id,
                        last_at: now_nanos,
                        active_nanos: total_active_nanos,
                    });
                    0
                }
            };

            snapshots.push(InstanceSnapshot {
                id: entry.id,
                name: entry.name.clone(),
                started_at: entry.started_at,
                uptime: now_nanos.saturating_sub(entry.started_at),
                memory_bytes: entry.user_pool_bytes(),
                storage_bytes: entry.storage.bytes(),
                cpu_busy,
            });
        }

        snapshots.sort_by_key(|snapshot| snapshot.id);
        snapshots
    }

    pub fn active_totals(&self, now_nanos: u64) -> Vec<InstanceProfileTotal> {
        let mut totals = self
            .inner
            .entries
            .lock()
            .iter()
            .map(|(_, entry)| InstanceProfileTotal {
                name: entry.name.clone(),
                active_nanos: entry.stores.lock().processor_time(now_nanos).active_nanos,
            })
            .collect::<Vec<_>>();
        totals.sort_by(|left, right| left.name.cmp(&right.name));
        totals
    }
}

impl Default for InstanceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Highest-scoring OOM candidate in `entries` for the pool that ran
/// out.
///
/// Called with the registry's `entries` lock held; `residency` was
/// taken before it.
fn best_victim(
    entries: &Slab<Box<InstanceEntry>>,
    pool: MemoryPool,
    residency: &UserResidency,
) -> Option<OomVictim> {
    let mut best: Option<OomVictim> = None;
    for (_, entry) in entries.iter() {
        let user_bytes = entry.user_bytes(residency);
        let kernel_bytes = entry.kernel_heap_bytes();
        let pool_bytes = match pool {
            MemoryPool::User => user_bytes,
            MemoryPool::Kernel => kernel_bytes,
        };
        if pool_bytes == 0 {
            continue;
        }
        if entry.kill_flag.load(Ordering::Acquire) != KILL_FLAG_NONE {
            // Already condemned: its memory is on the ledger, not on the menu.
            continue;
        }
        // Kernel infrastructure is not a candidate at any score.
        let Some(cost) = entry.policy.restart_cost() else {
            continue;
        };
        let score = pool_bytes / u64::from(cost.max(1));
        match &best {
            Some(current) if current.score >= score => {}
            _ => {
                best = Some(OomVictim {
                    id: entry.id,
                    name: entry.name.clone(),
                    pool,
                    memory_bytes: entry.user_pool_bytes(),
                    user_bytes,
                    kernel_bytes,
                    policy: entry.policy,
                    score,
                });
            }
        }
    }
    best
}

/// Sum the `pool` memory of every condemned instance in `entries`,
/// split at the [`OOM_RECLAIM_GRACE`] deadline.
///
/// Called with the registry's `entries` lock held.
fn condemned_ledger(
    entries: &Slab<Box<InstanceEntry>>,
    pool: MemoryPool,
    now_nanos: u64,
) -> CondemnedMemory {
    let grace_nanos = OOM_RECLAIM_GRACE.as_nanos() as u64;
    let mut ledger = CondemnedMemory::default();
    for (_, entry) in entries.iter() {
        if entry.kill_flag.load(Ordering::Acquire) == KILL_FLAG_NONE {
            continue;
        }
        let bytes = match pool {
            MemoryPool::User => entry.condemned_user_bytes.load(Ordering::Acquire),
            MemoryPool::Kernel => entry.condemned_kernel_bytes.load(Ordering::Acquire),
        };
        let waited = now_nanos.saturating_sub(entry.condemned_at.load(Ordering::Acquire));
        if waited < grace_nanos {
            ledger.pending_bytes = ledger.pending_bytes.saturating_add(bytes);
        } else {
            ledger.stale_bytes = ledger.stale_bytes.saturating_add(bytes);
        }
    }
    ledger
}

/// What one condemnation put on the ledger, in both pools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CondemnedBytes {
    user: u64,
    kernel: u64,
}

impl CondemnedBytes {
    const fn of(self, pool: MemoryPool) -> u64 {
        match pool {
            MemoryPool::User => self.user,
            MemoryPool::Kernel => self.kernel,
        }
    }
}

/// Flip `id`'s kill flag and record its ledger entry, returning the
/// bytes now condemned in each pool, or `None` when the instance is
/// gone or was already condemned.
///
/// Called with the registry's `entries` lock held, which is what keeps
/// the flag and its ledger entry from being observed out of step;
/// `residency` was taken before it.
fn condemn_entry(
    entries: &Slab<Box<InstanceEntry>>,
    id: InstanceId,
    reason: KillReason,
    now_nanos: u64,
    residency: &UserResidency,
) -> Option<CondemnedBytes> {
    let entry = entries
        .iter()
        .find_map(|(_, entry)| (entry.id == id).then_some(entry))?;
    let encoded = encode_kill_reason(reason);
    entry
        .kill_flag
        .compare_exchange(KILL_FLAG_NONE, encoded, Ordering::AcqRel, Ordering::Acquire)
        .ok()?;
    let condemned = CondemnedBytes {
        user: entry.user_bytes(residency),
        kernel: entry.kernel_heap_bytes(),
    };
    entry.condemned_at.store(now_nanos, Ordering::Release);
    entry
        .condemned_user_bytes
        .store(condemned.user, Ordering::Release);
    entry
        .condemned_kernel_bytes
        .store(condemned.kernel, Ordering::Release);
    // After the flag, so a turn woken here reads it set. Broadcasting
    // under the registry lock is what keeps the entry alive for the
    // call: once the lock drops, the victim's last handle may take the
    // entry with it. `notify_all` is lock-free and allocation-free, and
    // a waker it runs only queues a task.
    entry.condemned.notify_all();
    Some(condemned)
}

pub fn allow_instance_resource_growth(
    instance: &RegisteredInstance,
    current: usize,
    desired: usize,
    maximum: Option<usize>,
) -> bool {
    let allow = maximum.is_none_or(|maximum| desired <= maximum);
    if allow {
        let delta = u64::try_from(desired.saturating_sub(current))
            .expect("memory growth delta exceeds u64");
        instance.add_memory_bytes(delta);
    }
    allow
}

impl RegisteredInstance {
    fn entry(&self) -> &InstanceEntry {
        // SAFETY: each live handle increments `handle_count`; the registry
        // removes the boxed entry only when the final handle drops.
        unsafe { self.entry.as_ref() }
    }

    pub fn id(&self) -> InstanceId {
        self.entry().id
    }

    /// Immutable root-to-parent ancestor chain recorded when this
    /// instance was registered.
    pub fn ancestors(&self) -> &[InstanceId] {
        &self.entry().ancestors
    }

    /// Direct parent of this instance at registration time, if any.
    pub fn parent_id(&self) -> Option<InstanceId> {
        self.entry().ancestors.last().copied()
    }

    /// Whether this instance is `root` or descends from `root`.
    pub fn in_subtree_of(&self, root: InstanceId) -> bool {
        self.id() == root || self.ancestors().contains(&root)
    }

    pub fn name(&self) -> &str {
        &self.entry().name
    }

    pub fn started_at(&self) -> u64 {
        self.entry().started_at
    }

    pub fn oom_policy(&self) -> OomPolicy {
        self.entry().policy
    }

    /// The instance's home, for a spawner that queues its tasks.
    pub(crate) fn home(&self) -> Arc<InstanceHome> {
        self.entry().home.clone()
    }

    pub fn memory_bytes(&self) -> u64 {
        self.entry().memory_bytes.load(Ordering::Acquire)
    }

    pub fn set_memory_bytes(&self, memory_bytes: u64) {
        self.entry()
            .memory_bytes
            .store(memory_bytes, Ordering::Release);
    }

    /// Add `bytes` to this instance's linear-memory total.
    pub fn add_memory_bytes(&self, bytes: u64) {
        if bytes != 0 {
            self.entry().memory_bytes.fetch_add(bytes, Ordering::AcqRel);
        }
    }

    /// Subtract `bytes` previously attributed via [`Self::add_memory_bytes`].
    pub fn sub_memory_bytes(&self, bytes: u64) {
        if bytes != 0 {
            self.entry()
                .memory_bytes
                .update(Ordering::AcqRel, Ordering::Acquire, |charged| {
                    charged.saturating_sub(bytes)
                });
        }
    }

    /// Charge `bytes` of linear memory to this instance for as long as the
    /// returned charge is alive.
    pub fn charge_linear_memory(&self, bytes: u64) -> LinearMemoryCharge {
        self.add_memory_bytes(bytes);
        LinearMemoryCharge {
            instance: self.clone(),
            bytes,
        }
    }

    /// Kernel heap attributed to this instance: every live
    /// [`KernelHeapCharge`] against it, plus the page tables and
    /// reservation records its user memory needs.
    pub fn kernel_heap_bytes(&self) -> u64 {
        self.entry().kernel_heap_bytes()
    }

    /// Charge `bytes` of kernel heap to this instance for as long as
    /// the returned charge is alive.
    pub fn charge_kernel_heap(&self, bytes: u64) -> KernelHeapCharge {
        self.add_kernel_heap_bytes(bytes);
        KernelHeapCharge {
            instance: self.clone(),
            bytes,
        }
    }

    /// Add `bytes` to this instance's attributed kernel-heap footprint.
    ///
    /// Callers that maintain a running ledger (such as a store's
    /// resource-table limiter) pair every addition with a matching
    /// [`Self::sub_kernel_heap_bytes`].
    pub fn add_kernel_heap_bytes(&self, bytes: u64) {
        self.entry().kernel_bytes.fetch_add(bytes, Ordering::AcqRel);
    }

    /// Subtract `bytes` previously attributed via
    /// [`Self::add_kernel_heap_bytes`].
    pub fn sub_kernel_heap_bytes(&self, bytes: u64) {
        self.entry()
            .kernel_bytes
            .update(Ordering::AcqRel, Ordering::Acquire, |charged| {
                charged.saturating_sub(bytes)
            });
    }

    /// User-pool bytes a kill of this instance returns: its linear
    /// memory plus every live [`UserMemoryCharge`] against it.
    pub fn user_pool_bytes(&self) -> u64 {
        self.entry().user_pool_bytes()
    }

    /// Charge `bytes` of user-pool memory to this instance for as long
    /// as the returned charge is alive.
    ///
    /// Infallible: the frame allocation that precedes the charge is the
    /// admission, so there is nothing for the charge to refuse.
    pub fn charge_user_memory(&self, bytes: u64) -> UserMemoryCharge {
        self.entry()
            .held_user_bytes
            .fetch_add(bytes, Ordering::AcqRel);
        UserMemoryCharge {
            instance: self.clone(),
            bytes,
        }
    }

    /// The payer a filesystem mutation this instance requests carries.
    pub fn storage_payer(&self) -> StoragePayer {
        let entry = self.entry();
        StoragePayer {
            share: entry.storage.clone(),
            requester: entry.id,
        }
    }

    /// Bytes of in-memory file storage attributed to this instance.
    pub fn storage_bytes(&self) -> u64 {
        self.entry().storage.bytes()
    }

    /// Returns `Some(reason)` when the instance has been condemned by
    /// the OOM killer or a supervisor and the runtime should trap at
    /// the guest's next interrupt check.
    pub fn pending_kill(&self) -> Option<KillReason> {
        decode_kill_flag(self.entry().kill_flag.load(Ordering::Acquire))
    }

    /// Arm a wait for this instance's condemnation.
    ///
    /// The wait completes on a condemnation raised from this point on,
    /// so a caller arms it before it reads [`Self::pending_kill`] and
    /// cannot lose a kill that lands between the read and the park.
    pub fn arm_kill_wait(&self) -> NotifyWaiter {
        self.entry().condemned.waiter()
    }

    /// Poll a wait armed by [`Self::arm_kill_wait`]. `Ready` means the
    /// instance may have been condemned since the wait was armed, and
    /// re-arms the wait; the caller reads [`Self::pending_kill`] again.
    pub fn poll_kill_wait(&self, cx: &mut Context<'_>, wait: &mut NotifyWaiter) -> Poll<()> {
        self.entry().condemned.poll_notified(cx, wait)
    }
}

/// The in-memory file storage one instance created, as a byte count.
///
/// Concurrency contract: lock-free. The count has no single writer: every
/// filesystem mutation that commits or frees frames for an inode this
/// instance created adds or subtracts them, relaxed, from any processor
/// that holds that inode's tree lock. Commits are per write call, not per
/// page, so the word is not cache-padded. A reader (the instance's
/// registry entry, for stats) loads it relaxed and may see a value that
/// is mid-update; nothing orders it against another word.
///
/// Inodes hold clones of the share, so it outlives the registry entry: a
/// file whose creator has exited keeps its share balanced and nobody
/// reads it. The filesystem's own budget never depended on the share, so
/// no exit hook is needed.
#[derive(Debug, Default)]
pub struct StorageShare {
    bytes: AtomicU64,
}

impl StorageShare {
    /// Bytes of file storage attributed to the instance this share
    /// belongs to.
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// Attributes `bytes` more storage to the share's instance.
    pub fn add(&self, bytes: u64) {
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Returns `bytes` of storage the share's instance no longer holds.
    pub fn sub(&self, bytes: u64) {
        self.bytes.fetch_sub(bytes, Ordering::Relaxed);
    }
}

/// Who pays for the storage a filesystem mutation commits: the
/// [`hal::fs::FileSystem::Payer`] of every kernel filesystem kind.
///
/// It names the requester and carries the share of the instance a new
/// inode is attributed to, so a filesystem that creates an object on this
/// request (a create, a copy-up) records who created it.
///
/// Concurrency contract: immutable once built, `Send + Sync`, and cheap to
/// clone (one `Arc` count). It is built per call from the store's data, or
/// captured by a stream at its creation; it takes no lock and writes
/// nothing itself. The share it holds is written by whoever commits frames
/// (see [`StorageShare`]).
///
/// [`hal::fs::FileSystem::Payer`]: helios_hal::fs::FileSystem::Payer
#[derive(Clone, Debug)]
pub struct StoragePayer {
    share: Arc<StorageShare>,
    requester: InstanceId,
}

impl StoragePayer {
    /// The instance on whose behalf the mutation runs.
    pub const fn requester(&self) -> InstanceId {
        self.requester
    }

    /// The share an inode this request creates is attributed to.
    pub fn share(&self) -> &Arc<StorageShare> {
        &self.share
    }

    /// A payer for kernel-owned persistent filesystem maintenance (such as
    /// storing or scrubbing compiled `cwasm` cache entries on btrfs) that is
    /// not charged to any user instance's memory-storage share.
    pub(crate) fn kernel() -> Self {
        Self {
            share: Arc::new(StorageShare::default()),
            requester: InstanceId::from_raw(0),
        }
    }

    /// A payer that belongs to no registry entry, for tests of code that
    /// takes one and does not read it.
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self::kernel()
    }
}

/// Kernel heap charged to an instance for as long as the structure that
/// allocated it is alive.
///
/// The kernel allocator cannot be asked who an allocation was for, so
/// attribution travels with ownership instead: whoever allocates kernel
/// heap on an instance's behalf holds one of these, and the bytes leave
/// that instance's footprint exactly when the owner drops — which is
/// also when the allocation itself goes back. One charge per store is
/// what makes an instance's kernel-heap footprint track the stores it
/// holds rather than the linear memory it grew.
pub struct KernelHeapCharge {
    instance: RegisteredInstance,
    bytes: u64,
}

impl KernelHeapCharge {
    /// The bytes this charge holds against its instance.
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Drop for KernelHeapCharge {
    fn drop(&mut self) {
        self.instance.sub_kernel_heap_bytes(self.bytes);
    }
}

/// User-pool memory held for an instance by a store-owned buffer, charged
/// for as long as the buffer is alive.
///
/// Sibling of [`KernelHeapCharge`] for the other pool. What it counts is
/// memory a kill gives back: the buffer dies with the store that owns it
/// and the store with the instance, so the OOM killer ranks and
/// condemns by it. Memory that outlives its writer (file pages) holds no
/// charge. The charge holds a handle on the instance, so it never
/// outlives the registry entry it counts against.
pub struct UserMemoryCharge {
    instance: RegisteredInstance,
    bytes: u64,
}

impl UserMemoryCharge {
    /// The bytes this charge holds against its instance.
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Drop for UserMemoryCharge {
    fn drop(&mut self) {
        let bytes = self.bytes;
        self.instance.entry().held_user_bytes.update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |charged| charged.saturating_sub(bytes),
        );
    }
}

/// Linear memory attributed to an instance for as long as the store or
/// shared-memory lease that holds it is alive.
///
/// Accumulates growth deltas across every linear memory owned by a store
/// (and counts an imported shared memory once for the process rather than
/// once per worker thread), releasing the exact total on drop.
pub struct LinearMemoryCharge {
    instance: RegisteredInstance,
    bytes: u64,
}

impl LinearMemoryCharge {
    /// The bytes this charge currently holds against its instance.
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Adds `delta` bytes of linear memory to this charge and its instance.
    pub fn add_bytes(&mut self, delta: u64) {
        if delta != 0 {
            self.bytes = self.bytes.saturating_add(delta);
            self.instance.add_memory_bytes(delta);
        }
    }

    /// Subtracts `delta` bytes from this charge and its instance.
    pub fn sub_bytes(&mut self, delta: u64) {
        let release = delta.min(self.bytes);
        if release != 0 {
            self.bytes -= release;
            self.instance.sub_memory_bytes(release);
        }
    }
}

impl Drop for LinearMemoryCharge {
    fn drop(&mut self) {
        self.instance.sub_memory_bytes(self.bytes);
    }
}

impl Clone for RegisteredInstance {
    fn clone(&self) -> Self {
        self.entry().handle_count.fetch_add(1, Ordering::AcqRel);
        Self {
            registry: self.registry.clone(),
            entry_slot: self.entry_slot,
            entry: self.entry,
        }
    }
}

// SAFETY: `entry` points to a `Box<InstanceEntry>` kept alive and immobile on the heap until
// the last `RegisteredInstance` drops its `handle_count`, and `InstanceEntry` is `Sync`.
unsafe impl Send for RegisteredInstance {}
// SAFETY: `RegisteredInstance` only exposes shared `&InstanceEntry` access across handles,
// and every field of `InstanceEntry` is safe to share across threads (`Sync`).
unsafe impl Sync for RegisteredInstance {}

impl Drop for RegisteredInstance {
    fn drop(&mut self) {
        let entry = self.entry();
        let previous_handles = entry.handle_count.fetch_sub(1, Ordering::AcqRel);
        assert!(
            previous_handles != 0,
            "registered instance handle count underflow"
        );
        if previous_handles != 1 {
            return;
        }
        let id = entry.id;
        let ancestors = entry.ancestors.clone();
        let mut entries = self.registry.inner.entries.lock();
        if entries
            .get(self.entry_slot)
            .is_some_and(|entry| entry.id == id)
        {
            let _ = entries.remove(self.entry_slot);
        } else {
            panic!("registered instance entry disappeared before final handle drop");
        }
        drop(entries);
        {
            let mut retired = self.registry.inner.retired_ancestors.lock();
            if retired.len() == RETIRED_ANCESTOR_CAPACITY {
                let _ = retired.pop_front();
            }
            retired.push_back((id, ancestors));
        }
        self.registry
            .inner
            .sampling
            .lock()
            .totals
            .retain(|sample| sample.id != id);
    }
}

/// A store's processor time, in the one word its driver writes.
///
/// While the store is on a processor the word holds [`ON_PROCESSOR`]
/// over `resumed_at - accumulated`, so the total at any later `now` is
/// `now - base` with no second field to keep consistent with the
/// first; off a processor it holds the accumulated nanoseconds.
///
/// # Concurrency
///
/// One writer: the turn that holds the store, which is one task on one
/// processor at a time, because a store is driven through `&mut`. It
/// writes with plain stores, never a read-modify-write; the store that
/// marks a turn's start is sequentially consistent, because it is half
/// of the exchange with [`InstanceRegistry::while_off_processor`].
/// Readers are the registry's stats, profile and swap passes and its
/// holds, on any processor, under the owning entry's [`StoreClocks`]
/// lock; the word is a single atomic, so they need no retry loop. The clock is cache-padded, so the line a
/// store's turns write is that store's alone: guest threads of one
/// instance, each on its own store and processor, never share it.
struct StoreClock {
    word: AtomicU64,
    /// When the store last left a processor. Stored before the word
    /// that marks it off-processor, so a reader that sees it off sees
    /// this stretch's end too.
    last_active_at: AtomicU64,
}

/// The bit of [`StoreClock::word`] that says the store is on a
/// processor.
const ON_PROCESSOR: u64 = 1 << 63;

impl StoreClock {
    const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
            last_active_at: AtomicU64::new(0),
        }
    }

    /// Processor nanoseconds this store has used as of `now_nanos`, and
    /// whether it is on a processor right now.
    fn read(&self, now_nanos: u64) -> (u64, bool) {
        let word = self.word.load(Ordering::Acquire);
        if word & ON_PROCESSOR == 0 {
            (word, false)
        } else {
            (now_nanos.saturating_sub(word & !ON_PROCESSOR), true)
        }
    }
}

/// The processor time of one instance, summed over its stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProcessorTime {
    active_nanos: u64,
    on_processor: bool,
    last_active_at: u64,
}

/// The clocks of an instance's live stores, and what its dropped ones
/// left behind.
///
/// Locked when a store is opened or dropped and when the registry reads
/// an instance's time, never on a turn: a turn writes only its own
/// [`StoreClock`].
struct StoreClocks {
    live: Vec<Arc<CachePadded<StoreClock>>>,
    retired_active_nanos: u64,
    retired_last_active_at: u64,
}

impl StoreClocks {
    const fn new(started_at: u64) -> Self {
        Self {
            live: Vec::new(),
            retired_active_nanos: 0,
            retired_last_active_at: started_at,
        }
    }

    fn processor_time(&self, now_nanos: u64) -> ProcessorTime {
        let mut time = ProcessorTime {
            active_nanos: self.retired_active_nanos,
            on_processor: false,
            last_active_at: self.retired_last_active_at,
        };
        for clock in &self.live {
            let (active_nanos, on_processor) = clock.read(now_nanos);
            time.active_nanos = time.active_nanos.saturating_add(active_nanos);
            time.on_processor |= on_processor;
            time.last_active_at = time
                .last_active_at
                .max(clock.last_active_at.load(Ordering::Acquire));
        }
        time
    }

    /// Whether any live store is on a processor, read in the order
    /// [`InstanceRegistry::while_off_processor`] states.
    fn any_on_processor(&self) -> bool {
        self.live
            .iter()
            .any(|clock| clock.word.load(Ordering::SeqCst) & ON_PROCESSOR != 0)
    }
}

/// Proof that no store of [`Self::instance`] is on a processor or can
/// begin a turn, for as long as it is borrowed.
///
/// Only [`InstanceRegistry::while_off_processor`] makes one, and it lends
/// it to synchronous work only, so the proof cannot be held across an
/// await. An operation that is unsound on a running instance takes it as
/// a parameter.
pub struct OffProcessor<'a> {
    instance: InstanceId,
    _hold: &'a OffProcessorHold<'a>,
}

impl OffProcessor<'_> {
    /// The instance held off every processor.
    pub const fn instance(&self) -> InstanceId {
        self.instance
    }
}

/// Why [`InstanceRegistry::while_off_processor`] did not run its work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum OffProcessorRefused {
    #[error("a store of the instance is on a processor")]
    OnProcessor,
    #[error("no live instance carries that identifier")]
    NoSuchInstance,
}

/// One raised hold on an instance's turn begins, released when it drops.
struct OffProcessorHold<'a> {
    holds: &'a AtomicUsize,
}

impl<'a> OffProcessorHold<'a> {
    fn raise(entry: &'a InstanceEntry) -> Self {
        let holds = &*entry.off_processor_holds;
        holds.fetch_add(1, Ordering::SeqCst);
        Self { holds }
    }
}

impl Drop for OffProcessorHold<'_> {
    fn drop(&mut self) {
        // Release: a turn that reads the count at zero sees everything
        // the work did under the hold.
        self.holds.fetch_sub(1, Ordering::Release);
    }
}

/// One store's accounting for the instance it runs: the kernel heap
/// the store costs, and the processor time its turns use.
///
/// [`RegisteredInstance`] is a handle: cloneable, shared, readable by
/// anyone. A store's clock is not. `InstanceActivity` is created with
/// the store, registers the store's clock on the instance, and folds
/// that clock into the instance's retired total when the store drops.
/// The turns themselves are taken through [`StoreTurns`], the handle
/// the code driving the store holds while the store is mutably
/// borrowed.
pub struct InstanceActivity {
    turns: StoreTurns,
    /// The kernel heap this store costs, charged to the instance for
    /// exactly as long as the store exists. The activity owner is the
    /// one thing there is precisely one of per store (that is what
    /// makes it the owner), so it is where the per-store charge
    /// belongs.
    _store_charge: KernelHeapCharge,
}

impl InstanceActivity {
    /// Open a store's accounting over `instance`, charging it
    /// `store_kernel_heap_bytes` of kernel heap until this owner drops.
    ///
    /// The store's turns name `instance` as the owner of the user memory
    /// committed during them.
    pub fn new(instance: RegisteredInstance, store_kernel_heap_bytes: u64) -> Self {
        let memory_owner = MemoryOwner::new(instance.id().raw());
        Self::with_memory_owner(instance, store_kernel_heap_bytes, memory_owner)
    }

    /// As [`Self::new`], for a store whose turns name no owner for the
    /// user memory committed during them: it is accounted to `instance`
    /// for time and kernel heap, and its pages are never the swap
    /// policy's to evict ([`MemoryOwner::NONE`]). The compiler
    /// plugin's stores are such: they run over memory that belongs to the
    /// cached plugin runtime, which the kernel reads without a
    /// pre-fault.
    pub fn without_memory_owner(
        instance: RegisteredInstance,
        store_kernel_heap_bytes: u64,
    ) -> Self {
        Self::with_memory_owner(instance, store_kernel_heap_bytes, MemoryOwner::NONE)
    }

    fn with_memory_owner(
        instance: RegisteredInstance,
        store_kernel_heap_bytes: u64,
        memory_owner: MemoryOwner,
    ) -> Self {
        let store_charge = instance.charge_kernel_heap(store_kernel_heap_bytes);
        let clock = Arc::new(CachePadded::new(StoreClock::new()));
        instance.entry().stores.lock().live.push(clock.clone());
        Self {
            turns: StoreTurns {
                instance,
                clock,
                memory_owner,
            },
            _store_charge: store_charge,
        }
    }

    pub fn instance(&self) -> &RegisteredInstance {
        &self.turns.instance
    }

    /// The condemnation recorded for this instance, if any.
    pub fn pending_kill(&self) -> Option<KillReason> {
        self.turns.instance.pending_kill()
    }

    /// A handle for the code about to drive this store.
    pub fn turns(&self) -> StoreTurns {
        self.turns.clone()
    }
}

impl Drop for InstanceActivity {
    fn drop(&mut self) {
        let clock = &self.turns.clock;
        let mut stores = self.turns.instance.entry().stores.lock();
        let position = stores
            .live
            .iter()
            .position(|live| Arc::ptr_eq(live, clock))
            .expect("a store's clock is registered on its instance until the store drops");
        stores.live.swap_remove(position);
        let word = clock.word.load(Ordering::Acquire);
        // A turn borrows the store, so none can be open while the store
        // drops. Kernel-owned invariant.
        assert!(
            word & ON_PROCESSOR == 0,
            "store of instance {} dropped during a processor turn",
            self.turns.instance.name()
        );
        stores.retired_active_nanos = stores.retired_active_nanos.saturating_add(word);
        stores.retired_last_active_at = stores
            .retired_last_active_at
            .max(clock.last_active_at.load(Ordering::Acquire));
    }
}

/// What the code driving a store needs to account the processor turns
/// it gives that store.
///
/// A turn is one stretch in which the store holds a processor: one poll
/// of the future that drives its guest code. It begins when the
/// executor polls that future, inside which the Wasmtime fiber resumes,
/// and ends when the poll returns, which is when the fiber has
/// suspended or finished. A synchronous host call that never suspends
/// happens inside one turn and costs nothing of its own.
#[derive(Clone)]
pub struct StoreTurns {
    instance: RegisteredInstance,
    clock: Arc<CachePadded<StoreClock>>,
    /// Who owns the user memory committed while a turn of this store is
    /// open. Set when the activity is opened: an ordinary store names its
    /// instance, a compiler store names none.
    memory_owner: MemoryOwner,
}

impl StoreTurns {
    pub fn instance(&self) -> &RegisteredInstance {
        &self.instance
    }

    /// The condemnation recorded for this instance, if any.
    pub fn pending_kill(&self) -> Option<KillReason> {
        self.instance.pending_kill()
    }

    /// See [`RegisteredInstance::arm_kill_wait`].
    pub fn arm_kill_wait(&self) -> NotifyWaiter {
        self.instance.arm_kill_wait()
    }

    /// See [`RegisteredInstance::poll_kill_wait`].
    pub fn poll_kill_wait(&self, cx: &mut Context<'_>, wait: &mut NotifyWaiter) -> Poll<()> {
        self.instance.poll_kill_wait(cx, wait)
    }

    /// Put the store on the executing processor as of `now_nanos`.
    ///
    /// Until the turn ends, user memory this processor commits belongs to
    /// the owner this store's activity was opened with: see
    /// [`ProcessorTurn`]. The instance's first turn, of any of its stores,
    /// fixes its home here (`InstanceHome`), whichever owner the store
    /// names.
    ///
    /// A hold of [`InstanceRegistry::while_off_processor`] granted on the
    /// instance before this turn was marked is waited out here, spinning:
    /// it is another processor's bounded synchronous critical section,
    /// and the turn cannot start until it ends. With no hold in force the
    /// cost over an unheld turn is one sequentially consistent store and
    /// one load of a line only holders write. Callers keep interrupts
    /// unmasked and hold no address-space lock, which the holder's work
    /// may need from this processor to finish.
    pub fn begin(&self, now_nanos: u64) -> ProcessorTurn<'_> {
        let word = self.clock.word.load(Ordering::Relaxed);
        // Turns of one store cannot nest: the driver holds the store by
        // `&mut` for the length of the poll. A nested begin means a
        // second driver was wrapped around a call already inside one.
        assert!(
            word & ON_PROCESSOR == 0,
            "store of instance {} began a processor turn inside another",
            self.instance.name()
        );
        // The owner scope is entered before the clock is marked, so a
        // processor without identity fails before the store is on it.
        let processor = current_processor();
        let owner = enter_user_memory_owner(processor, self.memory_owner);
        self.instance.entry().home.settle(processor);
        // Marked first and then the holds read, both sequentially
        // consistent: the half of the exchange the holder's raise-then-
        // read pairs with (`InstanceRegistry::while_off_processor`).
        self.clock.word.store(
            ON_PROCESSOR | now_nanos.saturating_sub(word),
            Ordering::SeqCst,
        );
        let holds = &*self.instance.entry().off_processor_holds;
        while holds.load(Ordering::SeqCst) != 0 {
            spin_loop();
        }
        ProcessorTurn {
            turns: self,
            resumed_at: now_nanos,
            _owner: owner,
        }
    }
}

/// One open turn of a store on the executing processor.
///
/// It names the store's memory owner (its instance, unless the activity
/// was opened [`InstanceActivity::without_memory_owner`]) as the owner of
/// the user memory the processor
/// commits for as long as it is open, and restores whatever owner was
/// named before when it ends. That covers the guest's synchronous host
/// calls too: what such a call commits in the user address space is the
/// guest's, while what it allocates from the kernel heap is attributed
/// by [`KernelHeapCharge`] ownership and never by this name. A host
/// call that commits memory for a different instance — a spawn
/// instantiating its child — names that owner in its own nested turn.
#[must_use = "a processor turn is ended with the time it ended"]
pub struct ProcessorTurn<'a> {
    turns: &'a StoreTurns,
    resumed_at: u64,
    _owner: UserMemoryOwnerScope<'static>,
}

impl ProcessorTurn<'_> {
    /// Take the store off the processor as of `now_nanos`, answering
    /// how long this turn held it.
    pub fn end(self, now_nanos: u64) -> u64 {
        let clock = &self.turns.clock;
        let base = clock.word.load(Ordering::Relaxed) & !ON_PROCESSOR;
        clock.last_active_at.store(now_nanos, Ordering::Release);
        clock
            .word
            .store(now_nanos.saturating_sub(base), Ordering::Release);
        now_nanos.saturating_sub(self.resumed_at)
    }
}

impl InstanceEntry {
    /// User-pool bytes this instance holds, as `residency` saw them: the
    /// pages its owner scope committed that are still resident, plus the
    /// resident user-pool frames its stores hold through
    /// [`UserMemoryCharge`]s — which is what tearing it down returns to
    /// the pool.
    fn user_bytes(&self, residency: &UserResidency) -> u64 {
        residency
            .bytes_of(MemoryOwner::new(self.id.raw()))
            .saturating_add(self.held_user_bytes.load(Ordering::Acquire))
    }

    /// User-pool bytes attributed to this instance: its linear memory plus
    /// what its stores hold through [`UserMemoryCharge`]s.
    fn user_pool_bytes(&self) -> u64 {
        self.memory_bytes
            .load(Ordering::Acquire)
            .saturating_add(self.held_user_bytes.load(Ordering::Acquire))
    }

    /// Kernel heap attributed to this instance.
    ///
    /// Two terms, because the kernel knows about its own allocations in
    /// two different ways. What its owners charged it explicitly — one
    /// [`KernelHeapCharge`] per store it holds — is accumulated in
    /// `kernel_bytes`. What its *user* memory costs the kernel heap is
    /// derived from `memory_bytes` through the same model the grow
    /// admission path uses, rather than charged separately: the two
    /// then cannot drift apart, and an instance is never admitted
    /// against one number and ranked on another.
    fn kernel_heap_bytes(&self) -> u64 {
        let memory_bytes = self.memory_bytes.load(Ordering::Acquire);
        let mapped_bytes = usize::try_from(memory_bytes).unwrap_or(usize::MAX);
        let mapping_bytes =
            u64::try_from(user_mapping_kernel_heap_bytes(mapped_bytes)).unwrap_or(u64::MAX);
        self.kernel_bytes
            .load(Ordering::Acquire)
            .saturating_add(mapping_bytes)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::time::Duration;
    use std::time::Instant as WallClock;

    use super::{
        InstanceActivity, InstanceRegistry, MemoryOwner, MemoryPool, OffProcessorRefused,
        OomKillOutcome, UserResidency,
    };

    /// A user-memory charge is the instance's user-pool footprint beside
    /// its linear memory: the score ranks by it, the stats report it, a
    /// condemnation records it, and dropping the charge returns all
    /// three.
    #[test]
    fn a_user_memory_charge_counts_until_it_drops() {
        let registry = InstanceRegistry::new();
        let instance = registry.register("holder", 0);
        instance.set_memory_bytes(4096);
        let residency: UserResidency = [(MemoryOwner::new(instance.id().raw()), 4096)]
            .into_iter()
            .collect();

        let charge = instance.charge_user_memory(1 << 20);
        assert_eq!(charge.bytes(), 1 << 20);
        assert_eq!(instance.user_pool_bytes(), 4096 + (1 << 20));
        assert_eq!(registry.snapshot(1)[0].memory_bytes, 4096 + (1 << 20));
        let victim = registry
            .pick_oom_victim(MemoryPool::User, &residency)
            .unwrap();
        assert_eq!(victim.score, 4096 + (1 << 20));
        assert_eq!(victim.memory_bytes, 4096 + (1 << 20));

        let requester = registry.register("requester", 0);
        let decision =
            registry.condemn_for_oom(requester.id(), MemoryPool::User, 1, 10, &residency);
        assert!(matches!(decision.outcome, OomKillOutcome::Condemned(_)));
        assert_eq!(decision.condemned.pending_bytes, 4096 + (1 << 20));

        drop(charge);
        assert_eq!(instance.user_pool_bytes(), 4096);
        assert_eq!(registry.snapshot(2)[0].memory_bytes, 4096);
    }

    /// Two charges on one instance add and release independently, and
    /// the kernel heap is not what they count against.
    #[test]
    fn user_memory_charges_stack_and_leave_the_kernel_heap_alone() {
        let registry = InstanceRegistry::new();
        let instance = registry.register("holder", 0);
        let kernel_before = instance.kernel_heap_bytes();
        let residency = UserResidency::default();

        let first = instance.charge_user_memory(100);
        let second = instance.charge_user_memory(30);
        assert_eq!(instance.user_pool_bytes(), 130);
        assert_eq!(instance.kernel_heap_bytes(), kernel_before);
        drop(first);
        assert_eq!(instance.user_pool_bytes(), 30);
        drop(second);
        assert_eq!(instance.user_pool_bytes(), 0);
        assert!(
            registry
                .pick_oom_victim(MemoryPool::User, &residency)
                .is_none()
        );
    }

    #[test]
    fn assigns_stable_ids() {
        let registry = InstanceRegistry::new();
        let first = registry.register("init", 10);
        let second = registry.register("worker", 20);

        assert_eq!(first.id().raw(), 1);
        assert_eq!(second.id().raw(), 2);
    }

    #[test]
    fn snapshot_reports_recent_cpu_and_memory() {
        let registry = InstanceRegistry::new();
        let instance = registry.register("worker", 100);
        instance.set_memory_bytes(4096);

        let first = registry.snapshot(200);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].cpu_busy, 0);
        assert_eq!(first[0].memory_bytes, 4096);

        let activity = InstanceActivity::new(instance.clone(), 0);
        let turns = activity.turns();
        let turn = turns.begin(220);
        let second = registry.snapshot(260);
        assert_eq!(second[0].cpu_busy, 666);

        assert_eq!(turn.end(280), 60);
        let third = registry.snapshot(320);
        assert_eq!(third[0].cpu_busy, 333);
    }

    /// Guest threads each drive their own store. Their turns overlap,
    /// and the instance's time is the sum of the processors it held.
    #[test]
    fn processor_time_sums_the_turns_of_every_store() {
        let registry = InstanceRegistry::new();
        let instance = registry.register("threads", 0);
        let main = InstanceActivity::new(instance.clone(), 0);
        let thread = InstanceActivity::new(instance.clone(), 0);
        let (main_turns, thread_turns) = (main.turns(), thread.turns());

        let main_turn = main_turns.begin(100);
        let thread_turn = thread_turns.begin(150);
        assert_eq!(registry.active_totals(200)[0].active_nanos, 150);
        assert!(registry.idle_instances(200, 0).is_empty());
        assert_eq!(thread_turn.end(200), 50);
        assert_eq!(main_turn.end(300), 200);
        assert_eq!(registry.active_totals(1_000)[0].active_nanos, 250);
        assert_eq!(registry.idle_instances(1_000, 700), vec![instance.id()]);
        assert!(registry.idle_instances(1_000, 701).is_empty());

        // A dropped store's time stays on the instance.
        drop(thread_turns);
        drop(thread);
        assert_eq!(registry.active_totals(1_000)[0].active_nanos, 250);
        let turn = main_turns.begin(2_000);
        assert_eq!(registry.active_totals(2_010)[0].active_nanos, 260);
        assert_eq!(turn.end(2_010), 10);
        drop(main_turns);
        drop(main);
        assert_eq!(registry.active_totals(5_000)[0].active_nanos, 260);
        assert_eq!(registry.idle_instances(5_000, 2_990), vec![instance.id()]);
    }

    /// The home is provisional until the instance's first turn, of any
    /// of its stores, and fixed where that turn ran from then on.
    #[test]
    fn the_first_turn_of_any_store_fixes_the_home() {
        let processor = helios_hal::cpu::ProcessorId::new;
        crate::test_processor_identity::set(processor(2));
        let registry = InstanceRegistry::new();
        let instance = registry.register("homed", 0);
        let main = InstanceActivity::new(instance.clone(), 0);
        let thread = InstanceActivity::new(instance.clone(), 0);
        assert_eq!(
            instance.home().processor(),
            processor(2),
            "provisionally the registering processor"
        );

        crate::test_processor_identity::set(processor(1));
        thread.turns().begin(1).end(2);
        assert_eq!(instance.home().processor(), processor(1));

        crate::test_processor_identity::set(processor(0));
        main.turns().begin(3).end(4);
        thread.turns().begin(5).end(6);
        assert_eq!(
            instance.home().processor(),
            processor(1),
            "a later turn elsewhere does not move it"
        );
    }

    #[test]
    #[should_panic(expected = "began a processor turn inside another")]
    fn a_store_cannot_begin_a_turn_inside_another() {
        let registry = InstanceRegistry::new();
        let instance = registry.register("nested", 0);
        let activity = InstanceActivity::new(instance, 0);
        let turns = activity.turns();
        // The store would refuse to drop mid-turn while this unwinds.
        core::mem::forget(activity);
        let _outer = turns.begin(1);
        let _inner = turns.begin(2);
    }

    /// A hold is refused while a store is on a processor, granted once
    /// it is off, and refused for an instance that is gone.
    #[test]
    fn a_hold_is_granted_only_while_every_store_is_off() {
        let registry = InstanceRegistry::new();
        let instance = registry.register("held", 0);
        let id = instance.id();
        let activity = InstanceActivity::new(instance.clone(), 0);
        let turns = activity.turns();

        let turn = turns.begin(10);
        assert_eq!(
            registry.while_off_processor(id, |_| ()),
            Err(OffProcessorRefused::OnProcessor)
        );
        assert_eq!(turn.end(20), 10);
        assert_eq!(
            registry.while_off_processor(id, |off| off.instance()),
            Ok(id)
        );

        drop(turns);
        drop(activity);
        drop(instance);
        assert_eq!(
            registry.while_off_processor(id, |_| ()),
            Err(OffProcessorRefused::NoSuchInstance)
        );
    }

    /// No turn of a store runs while a hold on its instance is in force,
    /// however a turn begin on one processor and a hold on another race:
    /// either the hold sees the store on and is refused, or the turn
    /// waits until the hold has ended.
    #[test]
    fn a_turn_never_runs_inside_a_hold() {
        const ROUNDS: usize = 100_000;
        // How long the race may go on before both outcomes have been seen:
        // a third of the three 60-second periods `.config/nextest.toml`
        // allows a test before killing it, so this bound fires first.
        const RACE_DEADLINE: Duration = Duration::from_secs(60);
        let registry = InstanceRegistry::new();
        let instance = registry.register("raced", 0);
        let id = instance.id();
        let activity = InstanceActivity::new(instance.clone(), 0);
        let turns = activity.turns();
        let inside_hold = AtomicBool::new(false);
        let (granted, refused, overlaps) = (
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        );
        let done = AtomicBool::new(false);

        let raced = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let held = registry.while_off_processor(id, |_| {
                        inside_hold.store(true, Ordering::SeqCst);
                        for _ in 0..64 {
                            core::hint::spin_loop();
                        }
                        inside_hold.store(false, Ordering::SeqCst);
                    });
                    match held {
                        Ok(()) => granted.fetch_add(1, Ordering::Relaxed),
                        Err(OffProcessorRefused::OnProcessor) => {
                            refused.fetch_add(1, Ordering::Relaxed)
                        }
                        Err(other) => panic!("the instance is alive: {other}"),
                    };
                }
            });
            let started = WallClock::now();
            let mut round = 0_u64;
            // Leaves the loop rather than panicking in it: the scope
            // joins the holding thread, which stops only on `done`.
            let raced = loop {
                let both_seen =
                    granted.load(Ordering::Relaxed) > 0 && refused.load(Ordering::Relaxed) > 0;
                if round >= ROUNDS as u64 && both_seen {
                    break true;
                }
                if started.elapsed() >= RACE_DEADLINE {
                    break false;
                }
                let turn = turns.begin(round);
                for _ in 0..16 {
                    if inside_hold.load(Ordering::SeqCst) {
                        overlaps.fetch_add(1, Ordering::Relaxed);
                    }
                    core::hint::spin_loop();
                }
                let _ = turn.end(round + 1);
                round += 1;
            };
            done.store(true, Ordering::Relaxed);
            raced
        });
        assert_eq!(
            overlaps.load(Ordering::Relaxed),
            0,
            "a turn ran while a hold was in force"
        );
        assert!(
            raced,
            "holds were not both granted and refused within {RACE_DEADLINE:?}, \
             so the race went untested"
        );
    }

    #[test]
    fn dropping_instance_removes_it_from_future_snapshots() {
        let registry = InstanceRegistry::new();
        let instance = registry.register("init", 0);
        assert_eq!(registry.snapshot(1).len(), 1);
        drop(instance);
        assert!(registry.snapshot(2).is_empty());
    }

    #[test]
    fn cloned_instance_handle_keeps_registry_entry_alive() {
        let registry = InstanceRegistry::new();
        let instance = registry.register("worker", 0);
        let clone = instance.clone();
        drop(instance);

        let snapshots = registry.snapshot(1);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].name, "worker");

        drop(clone);
        assert!(registry.snapshot(2).is_empty());
    }

    #[test]
    fn ancestor_chain_persists_across_intermediate_parent_exit_and_child_retirement() {
        use crate::AuthorityScope;

        let registry = InstanceRegistry::new();
        let root = registry.register("init", 0);
        let root_id = root.id();
        assert!(root.ancestors().is_empty());
        assert_eq!(root.parent_id(), None);

        let middle = registry.register_child(Some(root_id), "supervisor", 1);
        let middle_id = middle.id();
        assert_eq!(middle.ancestors(), &[root_id]);
        assert_eq!(middle.parent_id(), Some(root_id));

        let leaf = registry.register_child(Some(middle_id), "worker", 2);
        let leaf_id = leaf.id();
        assert_eq!(leaf.ancestors(), &[root_id, middle_id]);
        assert_eq!(leaf.parent_id(), Some(middle_id));

        let sibling = registry.register("unrelated", 3);
        let sibling_id = sibling.id();

        // Drop the intermediate parent; `leaf` must remain in `Subtree(root)`.
        drop(middle);
        assert!(registry.is_in_subtree(root_id, root_id));
        assert!(registry.is_in_subtree(root_id, middle_id));
        assert!(registry.is_in_subtree(root_id, leaf_id));
        assert!(registry.is_in_subtree(middle_id, leaf_id));
        assert!(!registry.is_in_subtree(middle_id, root_id));
        assert!(!registry.is_in_subtree(root_id, sibling_id));
        assert!(!registry.is_in_subtree(
            super::InstanceId::from_raw(999_999),
            super::InstanceId::from_raw(999_999)
        ));

        let subtree_snap = registry.snapshot_scoped(10, root_id, AuthorityScope::Subtree(root_id));
        let ids: alloc::vec::Vec<_> = subtree_snap.iter().map(|s| s.id).collect();
        assert_eq!(ids, vec![root_id, leaf_id]);

        let own_snap = registry.snapshot_scoped(10, leaf_id, AuthorityScope::Own);
        assert_eq!(own_snap.len(), 1);
        assert_eq!(own_snap[0].id, leaf_id);

        // Once `leaf` also retires, its ancestor chain stays in the retired ring
        // for observation attribution.
        drop(leaf);
        assert!(registry.is_in_subtree(root_id, leaf_id));
    }

    #[test]
    fn snapshot_reports_storage_bytes_separately_from_memory_bytes() {
        let registry = InstanceRegistry::new();
        let instance = registry.register("writer-中文-日本語-한국어", 0);
        let payer = instance.storage_payer();
        payer.share().add(16_384);

        let snapshots = registry.snapshot(1);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].memory_bytes, 0);
        assert_eq!(snapshots[0].storage_bytes, 16_384);

        payer.share().sub(4_096);
        assert_eq!(registry.snapshot(2)[0].storage_bytes, 12_288);
    }
}
