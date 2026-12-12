//! Swap: the map from a page-table entry to its backing store, the
//! policy that decides what leaves memory, and the path a page takes
//! back in.
//!
//! # Shape
//!
//! A swapped-out page lives in one of three tiers, tried in this order when
//! the page leaves memory:
//!
//! 1. **Zero.** A page of zeros takes no storage at all: its slot says so.
//! 2. **The compressed store** ([`store`]): the page, LZ4-compressed, in a
//!    4 KiB frame of the user pool shared with other compressed pages. A page
//!    takes it when it compresses within the policy's granule bound and the
//!    store is under its limit.
//! 3. **The swap device**, when one is attached: the compressed block if
//!    the page compressed well enough but the store was full, or the raw page
//!    otherwise.
//!
//! A page that no tier takes goes back into memory by remapping its still-
//! allocated detached frame with zero allocation
//! ([`SwapVmHooks::put_back_page`]). If putting back is refused while the
//! page-table entry still names the slot, the raw page is parked in the
//! store's pre-allocated spare frame so a detached page always has a
//! placement that needs no allocation and no device.
//!
//! The store drains to the disk, and packs itself, on the same owner task:
//!
//! - **Writeback** works the store's frames oldest first, whole frames at a
//!   time, writing each object to the disk still compressed (a parked page
//!   raw). It runs when the store is over its limit, or refusing objects
//!   under its hysteresis, at any pressure, down to the accept level, and
//!   when pressure is still `Red` after a pass's eviction and compaction,
//!   with what is left of the pass's batch.
//! - **Compaction** runs at `Yellow` and above when the store's frames waste
//!   at least a quarter of their granules, moving objects out of the sparsest
//!   frames into the holes of others so the frames they empty go back to the
//!   user pool.
//!
//! Both are bounded by the batch the eviction pass has left, and both stop
//! at the first fault queued for the owner.
//!
//! What a page-table entry's token names is a slot of the shared [`slot`]
//! table, one atomic word per swapped page saying which tier holds its
//! bytes. The claim protocol and its concurrency contract are in [`slot`].
//!
//! **One task owns eviction.** It holds the optional disk, the table of
//! backend tokens of the pages the disk holds, the store's allocator, and
//! the staging buffers, and it is the only thing that ever talks to the swap
//! device. Callers reach it through [`SwapHandle`].
//!
//! **A fault on a Wasm page held by a RAM tier is resolved where it is
//! taken**, on the faulting processor, with no queue: it claims the slot
//! word, decompresses straight into the frame the address space is about to
//! map, and reinstates it inside [`SwapFaultIn::poll`]. Compression is CPU
//! work with no device behind it, so there is nothing for an owner task to
//! serialise. Disk faults and native-space faults keep the owner-served
//! queue.
//!
//! # Concurrency contract
//!
//! | Operation | Where | Synchronisation |
//! | --- | --- | --- |
//! | Wasm fault on a zero, stored or parked page | Faulting processor | Lock-free claim of the slot word; the address space's reservation lock inside `swap_in_page`. No await between claim and release. |
//! | Fault on a disk page or native space page | Owner task, through the queue | Owner-only state |
//! | Wait on a reserved or claimed slot | Faulting processor | Pure-broadcast [`Notify`] (`notify_all` only): arm waiter before reading slot word |
//! | Eviction, compression, store allocation, orphan release, store drain | Owner task | Owner-only state, plus claims on slot words |
//! | Writeback, compaction | Owner task | Claim on each object's slot word, held across the device write (writeback) or the copy (compaction) |
//! | [`SwapHandle::stats`] | Any | Relaxed sums of per-processor counters |
//! | [`SwapHandle::set_policy`] | Any | Relaxed stores to the settings |
//!
//! Nothing here is reachable from an interrupt handler or from trap
//! context: the fault entry only classifies the address and redirects to
//! the trampoline, and resolution runs on the fiber afterwards.
//!
//! # Who blocks where
//!
//! A guest touching a swapped-out page traps into the backend's fault
//! entry, which redirects the faulting fiber onto a kernel trampoline
//! running on that fiber's own stack. The trampoline blocks the fiber
//! the way an async host call does, so the executor keeps running and
//! the fault completes. When the page is resident again the fiber is
//! resumed and the faulting instruction is retried.
//!
//! Kernel code is not on a fiber and has no trampoline, and neither is a
//! host call that already holds its fiber's blocking context. **A kernel or
//! runtime path may touch a guest page only during a turn of the page's own
//! instance, after seeing the page present in that same poll, with no await
//! between the check and the copy.** [`GuestResidency::with_present`] is
//! that contract as an accessor.
//!
//! The matching half of that contract is enforced here: **a page is only
//! ever detached from an instance that is not on a processor.** The only
//! way to detach Wasm pages is [`SwapVmHooks::detach_pages`], which takes
//! the [`OffProcessor`] proof that [`InstanceRegistry::while_off_processor`]
//! lends.
//!
//! # Order against the balloon
//!
//! Both this and the memory balloon (`super::balloon`) read the same
//! [`PressureLevel`]. Frames the compressed store holds are allocated from
//! the user pool, so the balloon and free-page reporting never see them as
//! free, and compression only ever adds net free frames back to the pool.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU8, Ordering};
use core::task::{Context, Poll, ready};
use core::time::Duration;

use arrayvec::ArrayVec;
use concurrent_queue::ConcurrentQueue;
use helios_hal::cpu::{Cpu, Timebase};
use helios_hal::native::{NativeError, NativeExecution, UserSpace};
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{
    AddressSpaceError, DetachedPage, PageAge, PageFlags, PutBackError, SwapBackend, SwapToken,
    VirtAddr, VirtRange,
};
use lz4_flex::block::{CompressTable, compress_into_with_table, decompress_into};
use slab::Slab;
use spin::Once;
use thiserror::Error;

use crate::exec::Spawner;
use crate::exec::{NotifyWaiter, PressureLevel, UptimeClock, yield_now};
use crate::instance::{InstanceId, InstanceRegistry, OffProcessor};
use crate::{Notify, Timer};

use super::owner::{MemoryOwner, enter_user_memory_owner};
use super::user::user_heap_stats;

mod counters;
mod hooks;
mod leaf;
mod native;
mod policy;
mod slot;
mod space;
mod stack;
mod store;

use counters::{Counters, FaultSource, Held, Placement, Totals};
use policy::PolicyCells;
use slot::{
    Claim, CompressedLen, DiskKey, GRANULE_BYTES, SlotAllocator, SlotIndex, SlotState, SlotTable,
    StoreFrameIndex,
};
use store::{Limits, Store, StoreFrames, StoreFull};

pub use hooks::{InstalledAddressSpace, swap_vm_hooks};
pub use leaf::{AGE_BATCH_PAGES, SwapLeafFormat};
pub use native::{NativeSpaceRegistry, RegisteredNativeSpace};
pub use policy::{IDLE_SWAP_AFTER, SwapPolicy, SwapPolicyError};
pub use space::SwapSpace;

/// Bytes one pass moves before it re-reads the pressure level. A pass
/// holds no lock across its transfers, but it does hold the swap device,
/// so it stops often enough for a fault to overtake it.
pub const SWAP_BATCH_BYTES: usize = 2 * 1024 * 1024;

/// How often the policy re-reads pressure when nothing else wakes it.
pub const SWAP_TICK: Duration = Duration::from_millis(500);

/// How often the task reports what it has moved.
///
/// Swap is a per-page activity and a guest walking a swapped-out range
/// takes thousands of faults in a row, so a line per page — or even per
/// burst — is a flood on the one serial console the machine has. One
/// summary a second keeps the fact that swap is working visible without
/// crowding out everything else; the exact numbers live in the stats
/// record.
const SWAP_REPORT_INTERVAL: Duration = Duration::from_secs(1);

/// Pages one pass will look at before giving up, however few of them it
/// found worth taking.
///
/// Without this a pass over a resident set with nothing cold in it walks
/// every page, clearing access flags and invalidating translations the
/// whole way, every tick — which costs far more than the memory it is
/// trying to reclaim. Four times the take budget leaves room to skip
/// hot pages and still fill a batch.
const SCAN_BUDGET_PAGES: usize = 4 * (SWAP_BATCH_BYTES / PhysFrame::SIZE);

/// Why a platform runs without swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum SwapDisabled {
    #[error(
        "backend installs no swap hooks, so a page has no not-present encoding to carry its \
         swap token"
    )]
    NoSwapHooks,
}

/// Why a swap-in did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum SwapFaultError {
    #[error("no swap backend is configured on this platform")]
    NotConfigured,
    #[error("the swap backend could not read the page back")]
    Backend,
    #[error("the user pool had no frame to bring the page back into")]
    OutOfFrames,
    #[error("the address space refused to reinstate the page")]
    AddressSpace,
    #[error("the page's contents were lost: neither memory nor the swap backend holds them")]
    PageLost,
}

/// What swap is holding, as observers see it.
///
/// Gauges say what is held now; every other count is cumulative since boot.
/// What each quantity of interest is made of: the compression ratio is
/// `store.pages / store.frames`, the layout's efficiency is
/// `store.payload_bytes / (store.frames * 4096)`, and the store's occupancy
/// against its limit is `store.frames * 4096 / store.limit_bytes`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapStats {
    /// The swap device, absent while none is attached.
    pub disk: Option<SwapDiskStats>,
    pub zero: SwapZeroStats,
    pub store: SwapStoreStats,
    pub faults: SwapFaultStats,
    /// Pages detached into a tier. A page put back is not counted. Net
    /// reclaim is this less `store.frames` less the pages faulted back.
    pub frames_released: u64,
    /// The settings in force.
    pub policy: SwapPolicy,
}

impl SwapStats {
    /// Total pages moved into any swap tier since boot.
    pub const fn pages_out(&self) -> u64 {
        self.frames_released
    }

    /// Total pages faulted back from any swap tier since boot.
    pub const fn pages_in(&self) -> u64 {
        self.faults.total_count()
    }

    /// Total guest faults resolved across all swap tiers.
    pub const fn faults_served(&self) -> u64 {
        self.faults.total_count()
    }

    /// Mean fault wait across all swap tiers, in nanoseconds.
    pub const fn mean_fault_latency_nanos(&self) -> u64 {
        let total = self.faults.total_count();
        if total == 0 {
            return 0;
        }
        let weighted = self
            .faults
            .zero
            .count
            .saturating_mul(self.faults.zero.mean_wait_nanos)
            .saturating_add(
                self.faults
                    .store
                    .count
                    .saturating_mul(self.faults.store.mean_wait_nanos),
            )
            .saturating_add(
                self.faults
                    .parked
                    .count
                    .saturating_mul(self.faults.parked.mean_wait_nanos),
            )
            .saturating_add(
                self.faults
                    .disk
                    .count
                    .saturating_mul(self.faults.disk.mean_wait_nanos),
            );
        weighted / total
    }

    /// Total backing capacity in bytes (compressed store limit plus attached
    /// disk capacity).
    pub const fn total_capacity_bytes(&self) -> u64 {
        let disk = match self.disk {
            Some(disk) => disk.capacity_bytes,
            None => 0,
        };
        self.store.limit_bytes.saturating_add(disk)
    }

    /// Total bytes currently used across the compressed store frames and the
    /// attached disk.
    pub const fn total_used_bytes(&self) -> u64 {
        let store_bytes = self.store.frames.saturating_mul(PhysFrame::SIZE as u64);
        let disk_bytes = match self.disk {
            Some(disk) => disk.stored_bytes,
            None => 0,
        };
        store_bytes.saturating_add(disk_bytes)
    }
}

/// What the swap device holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapDiskStats {
    /// Name of the backing store, for the stats panel.
    pub backend: &'static str,
    /// Bytes the backing store can hold in total.
    pub capacity_bytes: u64,
    /// Gauge: bytes handed to the backend and still held.
    pub stored_bytes: u64,
    /// Gauge: pages on the device.
    pub pages: u64,
    /// Pages written out as they were.
    pub pages_out_raw: u64,
    /// Pages written out as LZ4 blocks.
    pub pages_out_compressed: u64,
    /// Objects moved from the store to the device.
    pub written_back: u64,
    /// Gauge: pages whose bytes no tier holds any more.
    pub pages_lost: u64,
}

/// Pages that were all zeros, which take no storage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapZeroStats {
    /// Gauge: zero pages swapped out.
    pub pages: u64,
    pub pages_out: u64,
}

/// The compressed store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapStoreStats {
    /// The most the store may take of the pool now, in bytes.
    pub limit_bytes: u64,
    /// Gauge: user-pool frames the store holds, the spare included.
    pub frames: u64,
    /// Gauge: compressed pages.
    pub pages: u64,
    /// Gauge: bytes of their LZ4 blocks.
    pub payload_bytes: u64,
    /// Gauge: raw pages parked after a placement failed.
    pub parked_pages: u64,
    pub pages_out: u64,
    /// Pages that did not compress to the policy's bound.
    pub rejected_incompressible: u64,
    /// Compressible pages the store refused for its limit.
    pub rejected_full: u64,
    /// Pages no tier took, which stayed in memory.
    pub put_back: u64,
    /// Frames compaction emptied.
    pub compacted_frames: u64,
}

/// Faults by the tier that resolved them. Latency runs from the fault's
/// issue to its resolution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapFaultStats {
    pub zero: SwapFaultSource,
    pub store: SwapFaultSource,
    pub parked: SwapFaultSource,
    pub disk: SwapFaultSource,
    /// Faults that found their slot held by another path and waited.
    pub contended_waits: u64,
}

impl SwapFaultStats {
    /// Total faults resolved across all tiers.
    pub const fn total_count(&self) -> u64 {
        self.zero
            .count
            .saturating_add(self.store.count)
            .saturating_add(self.parked.count)
            .saturating_add(self.disk.count)
    }
}

/// Faults one tier resolved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapFaultSource {
    pub count: u64,
    /// Mean time a faulting guest waited, over `count` faults.
    pub mean_wait_nanos: u64,
}

/// The platform address space's swap surface, as plain function
/// pointers.
///
/// Same shape and reason as `crate::runtime_memory`'s hook table: the
/// kernel is not generic over the address space (there is exactly one
/// per machine, chosen at link time), and a `dyn AddressSpace` would put
/// a vtable on the page-fault path. The backend generates one `&'static`
/// table with [`swap_vm_hooks`] and installs it at boot.
pub struct SwapVmHooks {
    /// Detach a batch of committed pages, issuing one shootdown per
    /// contiguous run and leaving each detached page's frame allocated.
    /// Reached only through [`Self::detach_pages`], which asks for the
    /// proof that the pages' instance is off every processor.
    pub(crate) detach_pages: DetachPagesFn,
    /// Put a detached page back by remapping its still-allocated frame,
    /// allocating nothing.
    pub put_back_page: fn(DetachedPage) -> Result<(), PutBackError>,
    /// Return a detached page's frame to the address space's pool once
    /// its bytes have been written out or discarded.
    pub free_detached_page: fn(DetachedPage),
    /// Reinstate one page, but only while its entry still carries the given
    /// token. The address space allocates the frame and calls `fill` with
    /// the caller's context before taking its lock.
    pub swap_in_page: fn(VirtAddr, SwapToken, *mut (), PageFill) -> Result<(), AddressSpaceError>,
    /// The token the entry at this address carries. Lock-free; the
    /// fault entry calls it from trap context.
    pub swapped_token: fn(VirtAddr) -> Option<SwapToken>,
    /// Visit an owner's committed pages with their age, clearing the
    /// access flag as it goes. `visit` returns `false` to stop.
    pub scan_committed_pages: fn(u64, *mut (), CommittedPageVisitor) -> usize,
    /// Bytes this owner has committed right now.
    pub owned_resident_bytes: fn(u64) -> u64,
    /// Take tokens the address space dropped when a range was released,
    /// decommitted, or committed over.
    pub drain_orphaned_swap_tokens: fn(*mut (), OrphanedTokenVisitor) -> usize,
    /// The platform's monotonic tick counter, the one `Cpu::now` reads.
    pub now_ticks: fn() -> u64,
}

impl SwapVmHooks {
    /// Detach a batch of committed pages belonging to the instance `off`
    /// holds off every processor, issuing one shootdown per contiguous run
    /// and appending one outcome per request to `out`.
    pub fn detach_pages(
        &self,
        _off: &OffProcessor<'_>,
        requests: &[(VirtAddr, SwapToken)],
        out: &mut Vec<Result<DetachedPage, AddressSpaceError>>,
    ) {
        (self.detach_pages)(requests, out);
    }
}

/// Function pointer shape for [`SwapVmHooks::detach_pages`].
pub(crate) type DetachPagesFn =
    fn(&[(VirtAddr, SwapToken)], &mut Vec<Result<DetachedPage, AddressSpaceError>>);

/// What [`SwapVmHooks::scan_committed_pages`] calls for each page it
/// walks: the caller's context, the page, its flags and its age.
/// Returning `false` ends the scan.
pub type CommittedPageVisitor = fn(*mut (), VirtAddr, PageFlags, PageAge) -> bool;

/// What [`SwapVmHooks::swap_in_page`] calls to write the page's bytes into
/// the frame it is about to map: the caller's context and the frame as
/// one page. It must write every byte.
pub type PageFill = fn(*mut (), &mut [u8]);

/// What [`SwapVmHooks::drain_orphaned_swap_tokens`] calls for each token
/// the address space dropped: the caller's context and the token.
pub type OrphanedTokenVisitor = fn(*mut (), SwapToken);

/// A shared view of swap for the fault path, teardown, and observers.
#[derive(Clone)]
pub struct SwapHandle {
    shared: Arc<SwapShared>,
}

struct SwapShared {
    /// Faults waiting for the owner (disk faults and native-space faults).
    /// Bounded, because an unbounded queue here would mean an unbounded
    /// number of blocked fibers.
    faults: ConcurrentQueue<SwapFaultRequest>,
    /// Wakes the swap service. One consumer, level-triggered
    /// (`notify_one_coalesced` only).
    work: Notify,
    /// One word per swapped-out page: where its bytes are. Shared, with
    /// the concurrency contract in [`slot`].
    slots: SlotTable,
    /// The compressed store's frames: shared so a fault on any processor
    /// can read and free an object. The allocator is the owner's.
    store: StoreFrames,
    /// Pure-broadcast signal (`notify_all` only; never `notify_one`) raised
    /// whenever a slot a fault may be waiting on is published, put back, or
    /// freed.
    released: Notify,
    policy: PolicyCells,
    counters: Counters,
    /// The address space's swap surface, which the fault path reaches
    /// without the owner.
    hooks: &'static SwapVmHooks,
    /// The swap device, once the owner has attached one. Set at most once.
    disk: Once<DiskInfo>,
    /// Reads the time a fault is issued and the time it completes, so
    /// both ends of its latency come from one clock.
    clock: SwapClock,
}

/// What observers are told about the attached swap device.
#[derive(Clone, Copy)]
struct DiskInfo {
    backend: &'static str,
    capacity_bytes: u64,
}

/// The clock fault latency is measured on: the platform's tick counter and
/// the timebase that converts it, the same pair `monotonic_nanos` reads
/// through a `Cpu`.
#[derive(Clone, Copy)]
struct SwapClock {
    timebase: Timebase,
    now_ticks: fn() -> u64,
}

impl SwapClock {
    fn now_nanos(&self) -> u64 {
        self.timebase.ticks_to_nanos((self.now_ticks)())
    }
}

#[derive(Clone, Copy, Debug)]
enum SwapTarget {
    Wasm(VirtAddr),
    Native { space_id: u64, base: VirtAddr },
}

impl SwapTarget {
    fn addr(self) -> VirtAddr {
        match self {
            Self::Wasm(addr) | Self::Native { base: addr, .. } => addr,
        }
    }
}

struct SwapFaultRequest {
    target: SwapTarget,
    reply: Arc<SwapFaultReply>,
    /// When the fault was issued, on [`SwapShared::clock`]. Its latency is
    /// measured from here, so time spent queued counts.
    issued_nanos: u64,
}

const FAULT_PENDING: u8 = 0;
const FAULT_RESOLVED: u8 = 1;
const FAULT_OUT_OF_FRAMES: u8 = 2;
const FAULT_BACKEND: u8 = 3;
const FAULT_ADDRESS_SPACE: u8 = 4;
const FAULT_PAGE_LOST: u8 = 5;

struct SwapFaultReply {
    ready: Notify,
    outcome: AtomicU8,
}

impl SwapFaultReply {
    fn new() -> Self {
        Self {
            ready: Notify::new(),
            outcome: AtomicU8::new(FAULT_PENDING),
        }
    }

    /// Publishes the outcome and releases the faulting fiber.
    fn settle(&self, outcome: u8) {
        self.outcome.store(outcome, Ordering::Release);
        self.ready.notify_one_coalesced();
    }

    fn read(&self) -> Option<Result<(), SwapFaultError>> {
        match self.outcome.load(Ordering::Acquire) {
            FAULT_PENDING => None,
            FAULT_RESOLVED => Some(Ok(())),
            FAULT_OUT_OF_FRAMES => Some(Err(SwapFaultError::OutOfFrames)),
            FAULT_BACKEND => Some(Err(SwapFaultError::Backend)),
            FAULT_ADDRESS_SPACE => Some(Err(SwapFaultError::AddressSpace)),
            FAULT_PAGE_LOST => Some(Err(SwapFaultError::PageLost)),
            other => panic!("swap fault reply carried an unknown outcome {other}"),
        }
    }
}

/// How many faults can be in flight on the owner queue before it refuses one.
const MAX_INFLIGHT_FAULTS: usize = 256;

/// What one look at a faulting Wasm page's slot led to.
enum Step {
    /// The page is present, or no entry names a swap slot any more.
    Done,
    /// Something moved under the look: read the entry again.
    Again,
    /// The slot is held by another path. The waiter was armed before the
    /// slot word was read.
    Wait(NotifyWaiter),
    /// The page is on the disk, which only the owner reads.
    Disk(SwapToken, DiskKey),
    Failed(SwapFaultError),
}

/// What the fill of a RAM-tier reinstatement copies or decodes from. Built
/// on the faulting processor around the claim it holds.
struct RamFill<'a> {
    frames: &'a StoreFrames,
    claim: &'a Claim,
    state: SlotState,
}

impl RamFill<'_> {
    /// Writes the page's bytes into `page`, which is one frame.
    ///
    /// # Panics
    ///
    /// If a stored object does not decode to exactly one page. The kernel is
    /// the only writer of the store, so a block that fails to decode, or
    /// decodes short, means the store's bookkeeping or its memory is
    /// corrupt, which is never masked.
    fn write(&self, page: &mut [u8]) {
        match self.state {
            SlotState::Zero => page.fill(0),
            SlotState::Stored(object) => {
                let block = self.frames.payload(object, self.claim);
                match decompress_into(block, page) {
                    Ok(len) if len == PhysFrame::SIZE => {}
                    outcome => panic!(
                        "swap slot {} holds a store object (frame {}, granule {}, {} bytes) that \
                         decodes to {outcome:?} instead of one page",
                        self.claim.index().raw(),
                        object.frame().raw(),
                        object.first().raw(),
                        object.len().get(),
                    ),
                }
            }
            SlotState::Parked(frame) => {
                page.copy_from_slice(self.frames.parked_page(frame, self.claim));
            }
            other => unreachable!("a RAM-tier fill was built for the settled state {other:?}"),
        }
    }
}

impl SwapShared {
    /// Ends a claim by putting a settled word back, and wakes any faults
    /// waiting on the slot.
    fn restore(&self, claim: Claim, state: SlotState) {
        self.slots.publish(claim, state);
        self.released.notify_all();
    }

    /// Ends a claim by giving the slot's index back, and wakes any faults
    /// waiting on it.
    fn release(&self, claim: Claim) {
        self.slots.free(claim);
        self.released.notify_all();
    }

    /// One look at the slot the entry at `addr` names, resolving the page
    /// synchronously on the calling processor if a RAM tier holds it.
    fn step_wasm(&self, addr: VirtAddr, issued_nanos: u64) -> Step {
        let Some(token) = (self.hooks.swapped_token)(addr) else {
            return Step::Done;
        };
        let index = SlotIndex::from_token(token).unwrap_or_else(|| {
            panic!(
                "the entry at {:#x} carries swap token {token:?}, past the slot table",
                addr.raw()
            )
        });
        // Armed before the slot is read: a release published after the read
        // still lands after the waiter's observed generation.
        let waiter = self.released.waiter();
        let state = self.slots.state(index);
        match state {
            SlotState::Zero | SlotState::Stored(_) | SlotState::Parked(_) => {
                self.resolve_in_place(addr, token, index, state, issued_nanos)
            }
            SlotState::Disk(key) => Step::Disk(token, key),
            SlotState::Lost => Step::Failed(SwapFaultError::PageLost),
            SlotState::Reserved | SlotState::Claimed => {
                self.counters.here().contended_wait();
                Step::Wait(waiter)
            }
            SlotState::Free { .. } | SlotState::Vacant => {
                // The slot was freed after the entry was read, which means
                // the entry was consumed: read it again. If it still names
                // the slot, a live entry references a slot with no page
                // behind it.
                assert!(
                    (self.hooks.swapped_token)(addr) != Some(token),
                    "the entry at {:#x} carries swap token {token:?}, whose slot reads {state:?}",
                    addr.raw()
                );
                Step::Again
            }
        }
    }

    /// Reinstates a Wasm page a RAM tier holds: claims the slot, decodes
    /// straight into the frame the address space maps, and releases the
    /// storage. The claim is held across no await.
    fn resolve_in_place(
        &self,
        addr: VirtAddr,
        token: SwapToken,
        index: SlotIndex,
        state: SlotState,
        issued_nanos: u64,
    ) -> Step {
        let Ok(claim) = self.slots.claim(index, state) else {
            return Step::Again;
        };
        let fill = RamFill {
            frames: &self.store,
            claim: &claim,
            state,
        };
        let mut context = &fill;
        let result = (self.hooks.swap_in_page)(
            addr,
            token,
            (&raw mut context).cast::<()>(),
            |context, page| {
                // SAFETY: `context` is the reference above, alive for this
                // call and reached from nowhere else.
                let fill = unsafe { *context.cast::<&RamFill<'_>>() };
                fill.write(page);
            },
        );
        match result {
            Ok(()) => {
                let (source, frame_queued) = match state {
                    SlotState::Zero => (FaultSource::Zero, false),
                    SlotState::Stored(object) => {
                        (FaultSource::Store, self.store.free_object(object))
                    }
                    SlotState::Parked(frame) => {
                        (FaultSource::Parked, self.store.free_parked(frame))
                    }
                    other => unreachable!("a RAM-tier claim was taken from {other:?}"),
                };
                self.release(claim);
                let counters = self.counters.here();
                counters.unhold(Held::of_ram(state));
                counters.fault(source, self.clock.now_nanos().saturating_sub(issued_nanos));
                if frame_queued {
                    // The owner drains the frame and returns it to the pool
                    // if this was its last object.
                    self.work.notify_one_coalesced();
                }
                Step::Done
            }
            Err(AddressSpaceError::NotSwapped | AddressSpaceError::SwapTokenChanged) => {
                // The entry moved under the claim: its storage is intact,
                // and whichever path consumed the entry frees the slot.
                // That may be the orphan drain, which deferred the token
                // because this claim held it.
                self.restore(claim, state);
                self.work.notify_one_coalesced();
                Step::Again
            }
            Err(AddressSpaceError::OutOfFrames) => {
                self.restore(claim, state);
                Step::Failed(SwapFaultError::OutOfFrames)
            }
            Err(error) => {
                tracing::warn!(
                    target: "helios_kernel::swap",
                    addr = addr.raw(),
                    ?error,
                    "the address space refused to reinstate a page from a RAM tier"
                );
                self.restore(claim, state);
                Step::Failed(SwapFaultError::AddressSpace)
            }
        }
    }
}

impl SwapHandle {
    fn new(clock: SwapClock, hooks: &'static SwapVmHooks, processors: usize) -> Self {
        // The store can never hold more frames than the pool has.
        let pool_frames = user_heap_stats().total_bytes / PhysFrame::SIZE;
        Self {
            shared: Arc::new(SwapShared {
                faults: ConcurrentQueue::bounded(MAX_INFLIGHT_FAULTS),
                work: Notify::new(),
                slots: SlotTable::new(),
                store: StoreFrames::new(pool_frames),
                released: Notify::new(),
                policy: PolicyCells::new(SwapPolicy::default())
                    .expect("the default policy is within its ranges"),
                counters: Counters::new(processors),
                hooks,
                disk: Once::new(),
                clock,
            }),
        }
    }

    /// What swap is holding right now.
    pub fn stats(&self) -> SwapStats {
        let shared = &*self.shared;
        let totals = shared.counters.totals();
        let policy = shared.policy.load();
        let source = |source: FaultSource, count: u64| SwapFaultSource {
            count,
            mean_wait_nanos: totals.fault_wait_nanos[source as usize]
                .checked_div(count)
                .unwrap_or(0),
        };
        SwapStats {
            disk: shared.disk.get().map(|disk| SwapDiskStats {
                backend: disk.backend,
                capacity_bytes: disk.capacity_bytes,
                stored_bytes: totals.disk_bytes,
                pages: totals.disk_pages,
                pages_out_raw: totals.pages_out_disk_raw,
                pages_out_compressed: totals.pages_out_disk_compressed,
                written_back: totals.written_back,
                pages_lost: totals.lost_pages,
            }),
            zero: SwapZeroStats {
                pages: totals.zero_pages,
                pages_out: totals.pages_out_zero,
            },
            store: SwapStoreStats {
                limit_bytes: (store_limits(&policy).limit_frames() * PhysFrame::SIZE) as u64,
                frames: shared.store.held_frames() as u64,
                pages: totals.store_pages,
                payload_bytes: totals.store_payload_bytes,
                parked_pages: totals.parked_pages,
                pages_out: totals.pages_out_store,
                rejected_incompressible: totals.rejected_incompressible,
                rejected_full: totals.rejected_full,
                put_back: totals.put_back,
                compacted_frames: totals.compacted_frames,
            },
            faults: SwapFaultStats {
                zero: source(FaultSource::Zero, totals.faults_zero),
                store: source(FaultSource::Store, totals.faults_store),
                parked: source(FaultSource::Parked, totals.faults_parked),
                disk: source(FaultSource::Disk, totals.faults_disk),
                contended_waits: totals.contended_waits,
            },
            frames_released: totals.pages_out(),
            policy,
        }
    }

    /// The settings in force.
    pub fn policy(&self) -> SwapPolicy {
        self.shared.policy.load()
    }

    /// Replaces the settings. The policy reads them once per decision, so a
    /// change takes effect at the next one.
    pub fn set_policy(&self, policy: SwapPolicy) -> Result<(), SwapPolicyError> {
        self.shared.policy.set(policy)?;
        self.poke();
        Ok(())
    }

    /// Brings the Wasm page at `addr` back into memory.
    ///
    /// A page held in a RAM tier (zero, compressed store, or parked) resolves
    /// synchronously on the faulting processor when the returned future is
    /// first polled, without queueing behind the swap owner. A disk page
    /// queues on the owner and awaits its reply.
    pub fn fault_in(&self, addr: VirtAddr) -> SwapFaultIn {
        SwapFaultIn {
            shared: self.shared.clone(),
            // A fault reports the address the instruction touched, not
            // the page it lives in; everything below this point works in
            // pages.
            target: SwapTarget::Wasm(addr.page_floor()),
            state: FaultInState::Init,
        }
    }

    /// Reads a swapped-out page at `base` inside registered native address
    /// space `space_id` back into memory, waiting asynchronously without
    /// blocking the executor.
    pub fn fault_in_native(&self, space_id: u64, base: VirtAddr) -> SwapFaultIn {
        SwapFaultIn {
            shared: self.shared.clone(),
            target: SwapTarget::Native {
                space_id,
                base: base.page_floor(),
            },
            state: FaultInState::Init,
        }
    }

    /// Wakes the policy, for callers that have just changed how much
    /// memory is free.
    pub fn poke(&self) {
        self.shared.work.notify_one_coalesced();
    }
}

/// A page being brought back in for [`SwapHandle::fault_in`] or
/// [`SwapHandle::fault_in_native`].
///
/// For Wasm pages in a RAM tier (`Zero`, `Stored`, `Parked`), the first poll
/// resolves the fault in place on the calling processor with no await and no
/// heap allocation. Contended slots wait on `shared.released`, and disk or
/// native faults queue on the swap owner task.
#[must_use = "a fault-in does nothing until polled"]
pub struct SwapFaultIn {
    shared: Arc<SwapShared>,
    target: SwapTarget,
    state: FaultInState,
}

enum FaultInState {
    Init,
    WaitingSlot {
        issued_nanos: u64,
        waiter: NotifyWaiter,
    },
    Queued(IssuedFault),
}

struct IssuedFault {
    reply: Arc<SwapFaultReply>,
    waiter: NotifyWaiter,
}

impl SwapFaultIn {
    fn enqueue_on_owner(&mut self, issued_nanos: u64) -> Result<&mut IssuedFault, SwapFaultError> {
        let reply = Arc::new(SwapFaultReply::new());
        let request = SwapFaultRequest {
            target: self.target,
            reply: reply.clone(),
            issued_nanos,
        };
        if self.shared.faults.push(request).is_err() {
            // The queue is full or closed. Either way nothing will ever
            // read this page back, and a caller that returns to the
            // faulting instruction would fault forever.
            return Err(SwapFaultError::Backend);
        }
        self.shared.work.notify_one_coalesced();
        let waiter = reply.ready.waiter();
        self.state = FaultInState::Queued(IssuedFault { reply, waiter });
        match &mut self.state {
            FaultInState::Queued(issued) => Ok(issued),
            _ => unreachable!("just set to Queued"),
        }
    }
}

impl Future for SwapFaultIn {
    type Output = Result<(), SwapFaultError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        loop {
            match &mut this.state {
                FaultInState::Init => {
                    let issued_nanos = this.shared.clock.now_nanos();
                    match this.target {
                        SwapTarget::Wasm(addr) => match this.shared.step_wasm(addr, issued_nanos) {
                            Step::Done => return Poll::Ready(Ok(())),
                            Step::Again => {
                                // Keep `issued_nanos` across retries by
                                // looping with a fresh step below.
                                this.state = FaultInState::WaitingSlot {
                                    issued_nanos,
                                    waiter: this.shared.released.waiter(),
                                };
                                // Re-step immediately without parking.
                                continue;
                            }
                            Step::Wait(waiter) => {
                                this.state = FaultInState::WaitingSlot {
                                    issued_nanos,
                                    waiter,
                                };
                            }
                            Step::Disk(..) => {
                                if let Err(error) = this.enqueue_on_owner(issued_nanos) {
                                    return Poll::Ready(Err(error));
                                }
                            }
                            Step::Failed(error) => return Poll::Ready(Err(error)),
                        },
                        SwapTarget::Native { .. } => {
                            if let Err(error) = this.enqueue_on_owner(issued_nanos) {
                                return Poll::Ready(Err(error));
                            }
                        }
                    }
                }
                FaultInState::WaitingSlot {
                    issued_nanos,
                    waiter,
                } => {
                    let issued = *issued_nanos;
                    let SwapTarget::Wasm(addr) = this.target else {
                        unreachable!("only Wasm faults wait directly on a slot");
                    };
                    // Wait for `released` before re-stepping if this waiter
                    // was parked by `Step::Wait`.
                    ready!(this.shared.released.poll_notified(cx, waiter));
                    loop {
                        match this.shared.step_wasm(addr, issued) {
                            Step::Done => return Poll::Ready(Ok(())),
                            Step::Again => {}
                            Step::Wait(next_waiter) => {
                                this.state = FaultInState::WaitingSlot {
                                    issued_nanos: issued,
                                    waiter: next_waiter,
                                };
                                break;
                            }
                            Step::Disk(..) => {
                                if let Err(error) = this.enqueue_on_owner(issued) {
                                    return Poll::Ready(Err(error));
                                }
                                break;
                            }
                            Step::Failed(error) => return Poll::Ready(Err(error)),
                        }
                    }
                }
                FaultInState::Queued(issued) => {
                    if let Some(outcome) = issued.reply.read() {
                        return Poll::Ready(outcome);
                    }
                    ready!(issued.reply.ready.poll_notified(cx, &mut issued.waiter));
                }
            }
        }
    }
}

/// What a kernel or runtime path checks before it copies to or from a
/// guest page swap may have taken.
#[derive(Clone, Copy)]
pub struct GuestResidency {
    hooks: &'static SwapVmHooks,
    handle: &'static Once<SwapHandle>,
}

impl GuestResidency {
    /// The machine's swap, or `None` when the platform cannot swap at all
    /// (its address space installed no swap hooks), in which case no guest
    /// page is ever absent and nothing needs checking.
    pub fn installed() -> Option<Self> {
        Some(Self {
            hooks: installed_swap_hooks()?,
            handle: &HANDLE,
        })
    }

    /// The first page of `range` that is swapped out right now, or `None`
    /// when every page of it is present.
    pub fn first_swapped(&self, range: VirtRange) -> Option<VirtAddr> {
        // Before swap is installed no page has been taken.
        self.handle.get()?;
        let end = range.end().raw();
        let mut page = range.start.page_floor().raw();
        while page < end {
            let addr = VirtAddr::new(page);
            if (self.hooks.swapped_token)(addr).is_some() {
                return Some(addr);
            }
            page += PhysFrame::SIZE;
        }
        None
    }

    /// A fault-in of the first page of `range` that is swapped out right
    /// now, or `None` when every page of it is present.
    pub fn fault_in_first_swapped(&self, range: VirtRange) -> Option<SwapFaultIn> {
        let page = self.first_swapped(range)?;
        let handle = self
            .handle
            .get()
            .expect("a page is swapped out only once the swap handle is published");
        Some(handle.fault_in(page))
    }

    /// Runs `access` once every page of `range` is present, in the same
    /// poll as the check that found them present.
    pub async fn with_present<R>(
        &self,
        range: VirtRange,
        access: impl FnOnce() -> R,
    ) -> Result<R, SwapFaultError> {
        loop {
            match self.fault_in_first_swapped(range) {
                None => return Ok(access()),
                Some(fault) => fault.await?,
            }
        }
    }
}

/// The address-space hooks, installed once by the active backend.
static HOOKS: Once<&'static SwapVmHooks> = Once::new();
/// The live swap handle, so the page-fault entry can find it without
/// threading it through the trap frame.
static HANDLE: Once<SwapHandle> = Once::new();

/// Publishes the platform address space's swap surface. Called once by
/// the backend that owns the address space, before any component runs.
pub fn install_swap_hooks(hooks: &'static SwapVmHooks) {
    let mut installed = false;
    HOOKS.call_once(|| {
        installed = true;
        hooks
    });
    assert!(
        installed,
        "swap address-space hooks installed more than once"
    );
}

pub fn installed_swap_hooks() -> Option<&'static SwapVmHooks> {
    HOOKS.get().copied()
}

/// The live swap handle, if this platform has one.
pub fn installed_swap_handle() -> Option<&'static SwapHandle> {
    HANDLE.get()
}

/// The token the page-table entry at `addr` carries, or `None`.
///
/// Lock-free and safe to call from trap context: this is what a
/// backend's fault entry uses to tell a swapped-out page apart from a
/// guard-page access it must hand to the runtime.
pub fn swapped_token(addr: VirtAddr) -> Option<SwapToken> {
    let hooks = installed_swap_hooks()?;
    (hooks.swapped_token)(addr)
}

/// Records that this platform runs without swap, and why.
pub fn disable_swap(reason: SwapDisabled) {
    tracing::info!(
        target: "helios_kernel::swap",
        %reason,
        "swap is disabled on this platform"
    );
}

/// Spawns the task that owns swap watching both Wasm `registry` and native
/// Linux `native_spaces`, and publishes its handle.
///
/// Swap starts immediately with its RAM tiers (zero-page dedup and the
/// LZ4 compressed store), so a machine with no scratch disk still swaps.
/// When a scratch disk comes up later it attaches through the returned
/// [`SwapDiskPort`].
pub fn install_swap<CpuImpl, Backend>(
    spawner: Spawner<CpuImpl>,
    timer: Timer<CpuImpl>,
    cpu: CpuImpl,
    uptime_clock: UptimeClock,
    registry: InstanceRegistry,
    native_spaces: NativeSpaceRegistry<<CpuImpl::Native as NativeExecution>::Space>,
) -> (SwapHandle, SwapDiskPort<Backend>)
where
    CpuImpl: Cpu + Clone + Send + Sync + 'static,
    Backend: SwapBackend + 'static,
{
    let hooks = installed_swap_hooks().unwrap_or_else(|| {
        panic!("swap installed before the address space published its swap hooks")
    });
    let clock = SwapClock {
        timebase: cpu.timebase(),
        now_ticks: hooks.now_ticks,
    };
    let handle = SwapHandle::new(clock, hooks, cpu.processor_count());
    native_spaces.attach_swap_handle(handle.clone());
    let mut published = false;
    HANDLE.call_once(|| {
        published = true;
        handle.clone()
    });
    assert!(published, "swap installed more than once");

    let attachments = Arc::new(ConcurrentQueue::bounded(1));
    let service = SwapService::new(
        handle.clone(),
        hooks,
        registry,
        native_spaces,
        cpu,
        uptime_clock,
        attachments.clone(),
    );
    spawner.spawn_local_detached(async move {
        service.run(timer).await;
    });
    tracing::info!(target: "helios_kernel::swap", "swap online, RAM tiers only");
    let port = SwapDiskPort {
        attachments,
        handle: handle.clone(),
    };
    (handle, port)
}

/// A swap device on its way to the owner task.
struct DiskAttachment<Backend: SwapBackend> {
    backend: Backend,
    full_page_buffer: Backend::Buffer,
    name: &'static str,
    capacity_bytes: u64,
}

/// The way a swap device reaches the owner once the platform has brought it
/// up. Attaching consumes the port, so a device attaches at most once.
pub struct SwapDiskPort<Backend: SwapBackend> {
    attachments: Arc<ConcurrentQueue<DiskAttachment<Backend>>>,
    handle: SwapHandle,
}

impl<Backend: SwapBackend> SwapDiskPort<Backend> {
    /// Hands `backend`, which holds `capacity_bytes`, to the owner, which
    /// takes it at its next wake-up and starts using it for pages the RAM
    /// tiers do not take. Any task.
    ///
    /// Allocates one full-page staging buffer up front so a backend that
    /// cannot supply one fails here instead of halfway through attaching.
    pub fn attach(
        self,
        backend: Backend,
        name: &'static str,
        capacity_bytes: u64,
    ) -> Result<(), Backend::Error> {
        let full_page_buffer = backend.buffer(PhysFrame::SIZE)?;
        let attachment = DiskAttachment {
            backend,
            full_page_buffer,
            name,
            capacity_bytes,
        };
        assert!(
            self.attachments.push(attachment).is_ok(),
            "a swap device attached twice through one port"
        );
        self.handle.poke();
        Ok(())
    }
}

/// How a page's bytes are laid out in the extent the backend holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiskEncoding {
    /// The whole page.
    Raw,
    /// An LZ4 block of this many bytes.
    Lz4(CompressedLen),
}

impl DiskEncoding {
    /// Logical payload bytes of the extent (4096 for raw, compressed length
    /// for LZ4).
    fn bytes(self) -> usize {
        match self {
            Self::Raw => PhysFrame::SIZE,
            Self::Lz4(len) => len.get(),
        }
    }
}

/// Maximum pages read in one contiguous disk swap-in cluster (64 KiB at 4 KiB
/// pages), clamped at runtime by `SwapBackend::max_cluster_read_bytes`.
///
/// Adaptive sequential detection starts at 1 page for isolated or random faults
/// and doubles (`1 -> 2 -> 4 -> 8 -> 16`) on consecutive contiguous hits,
/// keeping speculative overshoot bounded to at most 60 KiB at stream end.
const MAX_READAHEAD_PAGES: usize = 16;
const MAX_READAHEAD_BYTES: usize = MAX_READAHEAD_PAGES * PhysFrame::SIZE;

/// What the owner knows about a page on the disk: the backend's token for
/// its extent, its encoding, the exact staging-buffer length handed to
/// `swap_out`, its owning slot, its Wasm address (when Wasm-backed), and the
/// next contiguous Wasm disk entry written immediately after it.
#[derive(Clone, Copy)]
struct DiskEntry<Token> {
    token: Token,
    encoding: DiskEncoding,
    buf_len: usize,
    slot: SlotIndex,
    wasm_addr: Option<VirtAddr>,
    next_contiguous: Option<DiskKey>,
}

/// Adaptive sequential readahead state for Wasm disk swap-in faults.
#[derive(Clone, Copy)]
struct DiskReadahead {
    /// Next contiguous disk key expected if the faulting stream continues
    /// ascending through the swap-out order.
    expected_next: Option<DiskKey>,
    /// Current target cluster size in pages (`1..=MAX_READAHEAD_PAGES`).
    window_pages: usize,
}

impl DiskReadahead {
    const fn new() -> Self {
        Self {
            expected_next: None,
            window_pages: 1,
        }
    }

    fn reset(&mut self) {
        self.expected_next = None;
        self.window_pages = 1;
    }

    fn target_pages(&mut self, key: DiskKey, cluster_enabled: bool) -> usize {
        if cluster_enabled && self.expected_next == Some(key) {
            self.window_pages = self
                .window_pages
                .saturating_mul(2)
                .clamp(2, MAX_READAHEAD_PAGES);
        } else {
            self.window_pages = 1;
        }
        self.window_pages
    }
}

/// The attached swap device, its extent table, and its reusable per-size
/// staging buffers.
///
/// Keeping one reusable `Backend::Buffer` per transfer-unit bucket means:
/// - compressed disk spill and writeback allocate only the sectors they
///   need on block-granularity devices (e.g. 512 B sectors on virtio-blk);
/// - disk fault-in reuses the cached buffer for `entry.buf_len` with zero
///   allocations on the fault path;
/// - sequential disk readahead reuses `cluster_buffer` for steady-state
///   multi-page cluster reads.
struct Disk<Backend: SwapBackend> {
    backend: Backend,
    entries: Slab<DiskEntry<Backend::Token>>,
    /// Granularity of cached staging buffers (`>= GRANULE_BYTES`,
    /// `<= PhysFrame::SIZE`).
    step: usize,
    /// Reusable staging buffers indexed by `bucket_for(len)`.
    buffers: Vec<Option<Backend::Buffer>>,
    /// Reusable multi-extent staging buffer for clustered disk swap-in reads.
    cluster_buffer: Option<Backend::Buffer>,
    /// Most recently written Wasm disk entry, used to link `next_contiguous`
    /// in O(1) during sequential eviction.
    last_wasm_written: Option<DiskKey>,
}

impl<Backend: SwapBackend> Disk<Backend> {
    fn new(backend: Backend, full_page_buffer: Backend::Buffer) -> Self {
        let unit = backend
            .buffer(1)
            .ok()
            .map(|buf| buf.as_ref().len())
            .filter(|&len| len > 0)
            .unwrap_or(PhysFrame::SIZE);
        let step = unit.clamp(GRANULE_BYTES, PhysFrame::SIZE);
        let bucket_count = PhysFrame::SIZE.div_ceil(step);
        let mut buffers: Vec<Option<Backend::Buffer>> = (0..bucket_count).map(|_| None).collect();
        let full_bucket = Self::bucket_index(step, bucket_count, full_page_buffer.as_ref().len());
        buffers[full_bucket] = Some(full_page_buffer);
        Self {
            backend,
            entries: Slab::new(),
            step,
            buffers,
            cluster_buffer: None,
            last_wasm_written: None,
        }
    }

    fn max_cluster_bytes(&self) -> usize {
        self.backend
            .max_cluster_read_bytes()
            .min(MAX_READAHEAD_BYTES)
    }

    fn take_cluster_buffer(&mut self, exact_len: usize) -> Result<Backend::Buffer, Backend::Error> {
        if let Some(buf) = self.cluster_buffer.take()
            && buf.as_ref().len() == exact_len
        {
            return Ok(buf);
        }
        self.backend.buffer(exact_len)
    }

    fn return_cluster_buffer(&mut self, buf: Backend::Buffer) {
        self.cluster_buffer = Some(buf);
    }

    fn bucket_index(step: usize, bucket_count: usize, len: usize) -> usize {
        len.max(1)
            .div_ceil(step)
            .saturating_sub(1)
            .min(bucket_count - 1)
    }

    /// Takes a staging buffer able to hold `len` bytes for a write, or exact
    /// length `exact_len` for a read.
    fn take_buffer_for_write(&mut self, len: usize) -> Result<Backend::Buffer, Backend::Error> {
        let bucket = Self::bucket_index(self.step, self.buffers.len(), len);
        if let Some(buf) = self.buffers[bucket].take() {
            return Ok(buf);
        }
        let req_bytes = ((bucket + 1) * self.step).min(PhysFrame::SIZE);
        self.backend.buffer(req_bytes)
    }

    fn take_buffer_for_read(
        &mut self,
        exact_buf_len: usize,
    ) -> Result<Backend::Buffer, Backend::Error> {
        let bucket = Self::bucket_index(self.step, self.buffers.len(), exact_buf_len);
        if let Some(buf) = self.buffers[bucket].take() {
            if buf.as_ref().len() == exact_buf_len {
                return Ok(buf);
            }
            // Put it back if the bucket held a different length (only
            // possible on an unusual backend whose transfer unit changed).
            self.buffers[bucket] = Some(buf);
        }
        self.backend.buffer(exact_buf_len)
    }

    fn return_buffer(&mut self, buf: Backend::Buffer) {
        let bucket = Self::bucket_index(self.step, self.buffers.len(), buf.as_ref().len());
        if self.buffers[bucket].is_none() {
            self.buffers[bucket] = Some(buf);
        }
    }

    /// Writes `bytes` (`encoding`) into a transfer-unit staging buffer and
    /// persists it on `self.backend`, returning its [`DiskKey`].
    async fn write_bytes(
        &mut self,
        addr: VirtAddr,
        slot: SlotIndex,
        wasm_addr: Option<VirtAddr>,
        bytes: &[u8],
        encoding: DiskEncoding,
    ) -> Result<DiskKey, ()> {
        let mut buf = match self.take_buffer_for_write(bytes.len()) {
            Ok(buf) => buf,
            Err(error) => {
                tracing::warn!(
                    target: "helios_kernel::swap",
                    addr = addr.raw(),
                    %error,
                    "swap backend could not supply a staging buffer"
                );
                return Err(());
            }
        };
        let buf_len = buf.as_ref().len();
        buf.as_mut()[..bytes.len()].copy_from_slice(bytes);
        if bytes.len() < buf_len {
            buf.as_mut()[bytes.len()..].fill(0);
        }
        match self.backend.swap_out(buf).await {
            Ok((token, buf)) => {
                self.return_buffer(buf);
                Ok(self.insert(token, encoding, buf_len, slot, wasm_addr))
            }
            Err(failure) => {
                if let Some(buf) = failure.buffers {
                    self.return_buffer(buf);
                }
                tracing::warn!(
                    target: "helios_kernel::swap",
                    addr = addr.raw(),
                    error = %failure.error,
                    "swap backend refused a page"
                );
                Err(())
            }
        }
    }

    fn insert(
        &mut self,
        token: Backend::Token,
        encoding: DiskEncoding,
        buf_len: usize,
        slot: SlotIndex,
        wasm_addr: Option<VirtAddr>,
    ) -> DiskKey {
        let key = DiskKey::new(
            u32::try_from(self.entries.insert(DiskEntry {
                token,
                encoding,
                buf_len,
                slot,
                wasm_addr,
                next_contiguous: None,
            }))
            .expect("more disk-resident pages than a slot word keys"),
        );
        if wasm_addr.is_some() {
            if let Some(prev_key) = self.last_wasm_written
                && let Some(prev) = self.entries.get_mut(prev_key.raw() as usize)
                && prev.wasm_addr.is_some()
                && self.backend.are_contiguous(prev.token, token)
            {
                prev.next_contiguous = Some(key);
            }
            self.last_wasm_written = Some(key);
        } else {
            self.last_wasm_written = None;
        }
        key
    }

    fn get(&self, key: DiskKey) -> DiskEntry<Backend::Token> {
        self.entries[key.raw() as usize]
    }

    fn try_get(&self, key: DiskKey) -> Option<DiskEntry<Backend::Token>> {
        self.entries.get(key.raw() as usize).copied()
    }

    fn remove(&mut self, key: DiskKey) -> DiskEntry<Backend::Token> {
        if self.last_wasm_written == Some(key) {
            self.last_wasm_written = None;
        }
        self.entries.remove(key.raw() as usize)
    }
}

/// What a disk fault did to the page it was asked for.
enum Landed {
    /// The page is resident, or its page-table entry is gone and its slot
    /// is queued to be freed.
    Resolved,
    /// The token the fault read no longer names this page's entry: the
    /// slot belonged to another page, which went back where it was. The
    /// fault reads the entry again.
    Stale,
}

struct SwapService<Backend: SwapBackend, CpuImpl: Cpu> {
    /// The swap device, if one is attached. Without one, a page that no RAM
    /// tier takes stays in memory.
    disk: Option<Disk<Backend>>,
    /// Where a device arrives from [`SwapDiskPort::attach`]; taken at the
    /// top of every loop.
    attachments: Arc<ConcurrentQueue<DiskAttachment<Backend>>>,
    handle: SwapHandle,
    hooks: &'static SwapVmHooks,
    registry: InstanceRegistry,
    native_spaces: NativeSpaceRegistry<<CpuImpl::Native as NativeExecution>::Space>,
    cpu: CpuImpl,
    /// The kernel's shared uptime origin, matching the clock
    /// [`InstanceRegistry`] and [`NativeSpaceRegistry`] timestamp activity on.
    uptime_clock: UptimeClock,
    /// The owner's half of slot allocation. The words are in
    /// [`SwapShared::slots`].
    slots: SlotAllocator,
    /// The owner's half of the compressed store: where every frame is, by
    /// how much room it has. The frames are in [`SwapShared::store`].
    store: Store,
    /// Orphaned tokens whose slot was claimed when the drain met them,
    /// retried at the top of the next pass.
    deferred: Vec<SwapToken>,
    /// Staging page used for native `swap_out_private_page` transfers and
    /// raw disk rehome.
    page: Box<[u8]>,
    /// The LZ4 block of the page being placed, and the buffer a compressed
    /// disk read lands in.
    block: Box<[u8]>,
    /// Where a compressed or zero page is decoded to before reinstating a
    /// disk or native fault.
    decoded: Box<[u8]>,
    /// The compressor's hash table, reused for every page.
    table: Box<CompressTable>,
    /// What the last summary line reported, so the next one can report
    /// the difference. See [`SWAP_REPORT_INTERVAL`].
    report: SwapReport,
    /// Adaptive sequential readahead window for contiguous Wasm disk faults.
    readahead: DiskReadahead,
}

#[cfg(test)]
impl<Backend: SwapBackend, CpuImpl: Cpu> Drop for SwapService<Backend, CpuImpl> {
    fn drop(&mut self) {
        self.store.release_all(&self.handle.shared.store);
    }
}

/// The running total the periodic summary line subtracts from.
#[derive(Clone, Copy, Default)]
struct SwapReport {
    at_nanos: u64,
    totals: Totals,
}

/// What became of a page the pass detached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placed {
    /// The page is out of memory, in a tier.
    Out,
    /// No tier took the page and it is resident again (or discarded).
    Kept,
}

impl<Backend, CpuImpl> SwapService<Backend, CpuImpl>
where
    Backend: SwapBackend,
    CpuImpl: Cpu + Clone,
{
    fn new(
        handle: SwapHandle,
        hooks: &'static SwapVmHooks,
        registry: InstanceRegistry,
        native_spaces: NativeSpaceRegistry<<CpuImpl::Native as NativeExecution>::Space>,
        cpu: CpuImpl,
        uptime_clock: UptimeClock,
        attachments: Arc<ConcurrentQueue<DiskAttachment<Backend>>>,
    ) -> Self {
        Self {
            disk: None,
            attachments,
            handle,
            hooks,
            registry,
            native_spaces,
            cpu,
            uptime_clock,
            slots: SlotAllocator::new(),
            store: Store::new(),
            deferred: Vec::new(),
            page: vec![0_u8; PhysFrame::SIZE].into_boxed_slice(),
            block: vec![0_u8; lz4_flex::block::get_maximum_output_size(PhysFrame::SIZE)]
                .into_boxed_slice(),
            decoded: vec![0_u8; PhysFrame::SIZE].into_boxed_slice(),
            table: Box::default(),
            report: SwapReport::default(),
            readahead: DiskReadahead::new(),
        }
    }

    /// Starts using a device the platform has brought up, and tells
    /// observers about it.
    fn attach(&mut self, attachment: DiskAttachment<Backend>) {
        assert!(
            self.disk.is_none(),
            "a swap device attached while another is in use"
        );
        let mut recorded = false;
        self.handle.shared.disk.call_once(|| {
            recorded = true;
            DiskInfo {
                backend: attachment.name,
                capacity_bytes: attachment.capacity_bytes,
            }
        });
        assert!(recorded, "swap recorded two devices");
        self.disk = Some(Disk::new(attachment.backend, attachment.full_page_buffer));
        tracing::info!(
            target: "helios_kernel::swap",
            backend = attachment.name,
            capacity_bytes = attachment.capacity_bytes,
            "swap device attached"
        );
    }

    /// Takes the device [`SwapDiskPort::attach`] sent, if one came.
    fn take_attachment(&mut self) {
        if let Ok(attachment) = self.attachments.pop() {
            self.attach(attachment);
        }
    }

    async fn run(mut self, timer: Timer<CpuImpl>) -> ! {
        loop {
            self.take_attachment();
            // Frames the faults emptied go back to the pool before anything
            // else asks the pool for one.
            self.store.drain(&self.handle.shared.store);
            // Faults first: a blocked fiber is a guest that has stopped,
            // while a swap-out pass is work that can wait a tick.
            self.serve_faults().await;
            self.release_orphaned_tokens().await;
            self.run_policy_pass().await;
            self.report_activity();
            let notified = self.handle.shared.work.notified();
            futures::future::select(
                core::pin::pin!(notified),
                core::pin::pin!(timer.sleep_for(SWAP_TICK)),
            )
            .await;
        }
    }

    async fn serve_faults(&mut self) {
        self.take_attachment();
        while let Ok(request) = self.handle.shared.faults.pop() {
            let outcome = match request.target {
                SwapTarget::Wasm(addr) => self.swap_in_wasm(addr, request.issued_nanos).await,
                SwapTarget::Native { space_id, base } => {
                    self.swap_in_native(space_id, base, request.issued_nanos)
                        .await
                }
            };
            let elapsed = self
                .handle
                .shared
                .clock
                .now_nanos()
                .saturating_sub(request.issued_nanos);
            let addr = request.target.addr();
            match outcome {
                Ok(()) => {
                    tracing::debug!(
                        target: "helios_kernel::swap",
                        addr = addr.raw(),
                        latency_nanos = elapsed,
                        "swap in"
                    );
                    request.reply.settle(FAULT_RESOLVED);
                }
                Err(error) => {
                    tracing::warn!(
                        target: "helios_kernel::swap",
                        addr = addr.raw(),
                        %error,
                        "swap in failed"
                    );
                    request.reply.settle(match error {
                        SwapFaultError::OutOfFrames => FAULT_OUT_OF_FRAMES,
                        SwapFaultError::AddressSpace => FAULT_ADDRESS_SPACE,
                        SwapFaultError::PageLost => FAULT_PAGE_LOST,
                        SwapFaultError::NotConfigured | SwapFaultError::Backend => FAULT_BACKEND,
                    });
                }
            }
        }
    }

    /// Emits at most one line per [`SWAP_REPORT_INTERVAL`] describing
    /// what moved since the last one.
    fn report_activity(&mut self) {
        let now = self.uptime_clock.now_nanos(&self.cpu);
        if now.saturating_sub(self.report.at_nanos) < SWAP_REPORT_INTERVAL.as_nanos() as u64 {
            return;
        }
        let current = SwapReport {
            at_nanos: now,
            totals: self.handle.shared.counters.totals(),
        };
        let (before, after) = (self.report.totals, current.totals);
        let pages_in = after.faults() - before.faults();
        let pages_out = after.pages_out() - before.pages_out();
        if pages_in == 0 && pages_out == 0 {
            return;
        }
        let latency = after.total_fault_wait_nanos() - before.total_fault_wait_nanos();
        self.report = current;
        tracing::info!(
            target: "helios_kernel::swap",
            pages_in,
            pages_out,
            out_zero = after.pages_out_zero - before.pages_out_zero,
            out_store = after.pages_out_store - before.pages_out_store,
            out_disk_raw = after.pages_out_disk_raw - before.pages_out_disk_raw,
            out_disk_compressed =
                after.pages_out_disk_compressed - before.pages_out_disk_compressed,
            out_parked = after.pages_out_parked - before.pages_out_parked,
            put_back = after.put_back - before.put_back,
            rejected_incompressible =
                after.rejected_incompressible - before.rejected_incompressible,
            rejected_full = after.rejected_full - before.rejected_full,
            in_zero = after.faults_zero - before.faults_zero,
            in_store = after.faults_store - before.faults_store,
            in_parked = after.faults_parked - before.faults_parked,
            in_disk = after.faults_disk - before.faults_disk,
            contended_waits = after.contended_waits - before.contended_waits,
            written_back = after.written_back - before.written_back,
            compacted_frames = after.compacted_frames - before.compacted_frames,
            mean_fault_latency_nanos = latency.checked_div(pages_in).unwrap_or(0),
            disk_pages = after.disk_pages,
            store_frames = self.store.frames(),
            "swap active"
        );
    }

    /// Resolves a Wasm fault handed to the owner: a page on disk, or a page
    /// whose slot changed hands since the fault looked.
    async fn swap_in_wasm(
        &mut self,
        addr: VirtAddr,
        issued_nanos: u64,
    ) -> Result<(), SwapFaultError> {
        loop {
            match self.handle.shared.step_wasm(addr, issued_nanos) {
                Step::Done => return Ok(()),
                Step::Again => {}
                Step::Wait(mut waiter) => {
                    let released = &self.handle.shared.released;
                    core::future::poll_fn(|cx| released.poll_notified(cx, &mut waiter)).await;
                }
                Step::Disk(token, key) => {
                    match self
                        .swap_in_wasm_disk(addr, token, key, issued_nanos)
                        .await?
                    {
                        Landed::Resolved => return Ok(()),
                        Landed::Stale => {}
                    }
                }
                Step::Failed(error) => return Err(error),
            }
        }
    }

    /// Reads the Wasm page at `addr` back from the disk, given the token its
    /// entry carried and the key its slot said. On sequential ascending disk
    /// faults, clusters up to `readahead.window_pages` contiguous extents into
    /// one backend read and reinstates every prefetched neighbor directly.
    async fn swap_in_wasm_disk(
        &mut self,
        addr: VirtAddr,
        token: SwapToken,
        key: DiskKey,
        issued_nanos: u64,
    ) -> Result<Landed, SwapFaultError> {
        let index = SlotIndex::from_token(token).expect("a step only hands out valid tokens");
        let claim = self
            .handle
            .shared
            .slots
            .claim(index, SlotState::Disk(key))
            .unwrap_or_else(|found| {
                panic!(
                    "swap slot {} was {found:?} when the owner claimed its disk page: only the \
                     owner claims one",
                    index.raw()
                )
            });

        let max_cluster_bytes = self
            .disk
            .as_ref()
            .expect("a slot reads Disk only while a disk is attached")
            .max_cluster_bytes();
        let frame_budget = readahead_frame_budget();
        let cluster_enabled = max_cluster_bytes >= 2 * PhysFrame::SIZE && frame_budget > 1;
        let target_pages = self
            .readahead
            .target_pages(key, cluster_enabled)
            .min(frame_budget);

        let claim = if target_pages > 1 {
            match self
                .try_swap_in_wasm_disk_cluster(
                    addr,
                    key,
                    claim,
                    issued_nanos,
                    target_pages,
                    max_cluster_bytes,
                )
                .await
            {
                Ok(outcome) => return outcome,
                Err(claim) => claim,
            }
        } else {
            claim
        };

        self.swap_in_wasm_disk_claimed(addr, token, key, claim, issued_nanos)
            .await
    }

    async fn swap_in_wasm_disk_claimed(
        &mut self,
        addr: VirtAddr,
        token: SwapToken,
        key: DiskKey,
        claim: Claim,
        issued_nanos: u64,
    ) -> Result<Landed, SwapFaultError> {
        let index = claim.index();
        let next_contiguous = self
            .disk
            .as_ref()
            .expect("a slot reads Disk only while a disk is attached")
            .get(key)
            .next_contiguous;
        let encoding = match self.read_disk_entry(addr, key).await {
            Ok(encoding) => encoding,
            Err(error) => {
                self.readahead.reset();
                self.handle.shared.restore(claim, SlotState::Disk(key));
                return Err(error);
            }
        };
        self.readahead.expected_next = next_contiguous;
        if let DiskEncoding::Lz4(len) = encoding {
            // The device is outside the kernel's integrity boundary: a block
            // that does not decode to one page is a device failure for this
            // page, not kernel corruption. Put the block back on disk as it
            // was.
            match decompress_into(&self.block[..len.get()], &mut self.decoded) {
                Ok(PhysFrame::SIZE) => {}
                outcome => {
                    tracing::error!(
                        target: "helios_kernel::swap",
                        addr = addr.raw(),
                        index = index.raw(),
                        ?outcome,
                        "a compressed page read back from the swap backend does not decode to \
                         one page"
                    );
                    let _ = self.rehome(claim, addr, Some(addr), encoding).await;
                    return Err(SwapFaultError::Backend);
                }
            }
        }
        let source = match encoding {
            DiskEncoding::Raw => &self.page[..],
            DiskEncoding::Lz4(_) => &self.decoded[..],
        };
        match reinstate(self.hooks, addr, token, source) {
            Ok(()) => {
                let shared = &self.handle.shared;
                shared.release(claim);
                shared.counters.here().fault(
                    FaultSource::Disk,
                    shared.clock.now_nanos().saturating_sub(issued_nanos),
                );
                Ok(Landed::Resolved)
            }
            Err(AddressSpaceError::NotSwapped) => {
                // The page-table reference went away while the read was in
                // flight: its range was decommitted or released, which
                // queued the token. The extent is already consumed, so the
                // slot has no storage left, and the orphan drain frees it.
                self.handle.shared.restore(claim, SlotState::Vacant);
                Ok(Landed::Resolved)
            }
            Err(AddressSpaceError::SwapTokenChanged) => {
                tracing::debug!(
                    target: "helios_kernel::swap",
                    addr = addr.raw(),
                    index = index.raw(),
                    "the entry at the faulting address changed under the fault; retrying"
                );
                let _ = self.rehome(claim, addr, Some(addr), encoding).await;
                Ok(Landed::Stale)
            }
            Err(error) => {
                self.readahead.reset();
                tracing::warn!(
                    target: "helios_kernel::swap",
                    addr = addr.raw(),
                    ?error,
                    "the address space refused to reinstate a page; returning it to the swap backend"
                );
                let _ = self.rehome(claim, addr, Some(addr), encoding).await;
                Err(match error {
                    AddressSpaceError::OutOfFrames => SwapFaultError::OutOfFrames,
                    _ => SwapFaultError::AddressSpace,
                })
            }
        }
    }

    /// Attempts a multi-extent contiguous cluster read starting at `(addr, key)`.
    ///
    /// Returns `Err(claim)` without releasing the primary claim when fewer than
    /// two contiguous entries can be clustered or no cluster staging buffer is
    /// available, letting the caller run the single-page path directly.
    async fn try_swap_in_wasm_disk_cluster(
        &mut self,
        addr: VirtAddr,
        key: DiskKey,
        claim: Claim,
        issued_nanos: u64,
        target_pages: usize,
        max_cluster_bytes: usize,
    ) -> Result<Result<Landed, SwapFaultError>, Claim> {
        struct ClusterItem<Token> {
            key: DiskKey,
            addr: VirtAddr,
            claim: Claim,
            entry: DiskEntry<Token>,
        }

        let mut items: ArrayVec<ClusterItem<Backend::Token>, MAX_READAHEAD_PAGES> = ArrayVec::new();
        let mut tokens: ArrayVec<Backend::Token, MAX_READAHEAD_PAGES> = ArrayVec::new();

        let (total_bytes, next_after_cluster) = {
            let disk = self
                .disk
                .as_ref()
                .expect("a slot reads Disk only while a disk is attached");
            let first = disk.get(key);
            let mut total_bytes = first.buf_len;
            let mut cursor_entry = first;
            tokens.push(first.token);
            items.push(ClusterItem {
                key,
                addr,
                claim,
                entry: first,
            });

            while items.len() < target_pages {
                let Some(next_key) = cursor_entry.next_contiguous else {
                    break;
                };
                let Some(next_entry) = disk.try_get(next_key) else {
                    break;
                };
                let Some(next_addr) = next_entry.wasm_addr else {
                    break;
                };
                if total_bytes.saturating_add(next_entry.buf_len) > max_cluster_bytes {
                    break;
                }
                if !disk
                    .backend
                    .are_contiguous(cursor_entry.token, next_entry.token)
                {
                    break;
                }
                let Ok(next_claim) = self
                    .handle
                    .shared
                    .slots
                    .claim(next_entry.slot, SlotState::Disk(next_key))
                else {
                    break;
                };
                total_bytes += next_entry.buf_len;
                cursor_entry = next_entry;
                tokens.push(next_entry.token);
                items.push(ClusterItem {
                    key: next_key,
                    addr: next_addr,
                    claim: next_claim,
                    entry: next_entry,
                });
            }

            (total_bytes, cursor_entry.next_contiguous)
        };

        if items.len() < 2 {
            let primary = items.pop().expect("primary item pushed above");
            return Err(primary.claim);
        }

        let buf = {
            let disk = self
                .disk
                .as_mut()
                .expect("a slot reads Disk only while a disk is attached");
            match disk.take_cluster_buffer(total_bytes) {
                Ok(buf) => buf,
                Err(_) => {
                    let mut iter = items.into_iter();
                    let primary = iter.next().expect("primary item pushed above");
                    for neighbor in iter {
                        self.handle
                            .shared
                            .restore(neighbor.claim, SlotState::Disk(neighbor.key));
                    }
                    self.readahead.reset();
                    return Err(primary.claim);
                }
            }
        };

        let read_result = {
            let disk = self
                .disk
                .as_mut()
                .expect("a slot reads Disk only while a disk is attached");
            disk.backend.swap_in_contiguous(&tokens, buf).await
        };

        let cluster_buf = match read_result {
            Ok(((), buf)) => buf,
            Err(failure) => {
                tracing::warn!(
                    target: "helios_kernel::swap",
                    addr = addr.raw(),
                    pages = items.len(),
                    error = %failure.error,
                    "swap backend could not read a contiguous cluster back"
                );
                if let Some(buf) = failure.buffers
                    && let Some(disk) = self.disk.as_mut()
                {
                    disk.return_cluster_buffer(buf);
                }
                for item in items {
                    self.handle
                        .shared
                        .restore(item.claim, SlotState::Disk(item.key));
                }
                self.readahead.reset();
                return Ok(Err(SwapFaultError::Backend));
            }
        };

        self.readahead.expected_next = next_after_cluster;

        {
            let disk = self
                .disk
                .as_mut()
                .expect("a slot reads Disk only while a disk is attached");
            let counters = self.handle.shared.counters.here();
            for item in &items {
                disk.remove(item.key);
                counters.unhold(Held::Disk(item.entry.encoding.bytes()));
            }
        }

        let mut primary_outcome: Result<Landed, SwapFaultError> = Ok(Landed::Resolved);
        let mut out_of_frames = false;
        let mut offset = 0_usize;

        for (position, item) in items.into_iter().enumerate() {
            let is_primary = position == 0;
            let raw_slice = &cluster_buf.as_ref()[offset..offset + item.entry.buf_len];
            offset += item.entry.buf_len;

            if out_of_frames {
                match item.entry.encoding {
                    DiskEncoding::Raw => {
                        self.page.copy_from_slice(&raw_slice[..PhysFrame::SIZE]);
                    }
                    DiskEncoding::Lz4(len) => {
                        self.block[..len.get()].copy_from_slice(&raw_slice[..len.get()]);
                    }
                }
                let _ = self
                    .rehome(item.claim, item.addr, Some(item.addr), item.entry.encoding)
                    .await;
                continue;
            }

            let source = match item.entry.encoding {
                DiskEncoding::Raw => &raw_slice[..PhysFrame::SIZE],
                DiskEncoding::Lz4(len) => {
                    match decompress_into(&raw_slice[..len.get()], &mut self.decoded) {
                        Ok(PhysFrame::SIZE) => &self.decoded[..],
                        outcome => {
                            tracing::error!(
                                target: "helios_kernel::swap",
                                addr = item.addr.raw(),
                                index = item.claim.index().raw(),
                                ?outcome,
                                "a compressed page in a swap cluster did not decode to one page"
                            );
                            self.block[..len.get()].copy_from_slice(&raw_slice[..len.get()]);
                            let _ = self
                                .rehome(item.claim, item.addr, Some(item.addr), item.entry.encoding)
                                .await;
                            if is_primary {
                                primary_outcome = Err(SwapFaultError::Backend);
                            }
                            continue;
                        }
                    }
                }
            };

            match reinstate(self.hooks, item.addr, item.claim.index().token(), source) {
                Ok(()) => {
                    let shared = &self.handle.shared;
                    shared.release(item.claim);
                    let wait = if is_primary {
                        shared.clock.now_nanos().saturating_sub(issued_nanos)
                    } else {
                        0
                    };
                    shared.counters.here().fault(FaultSource::Disk, wait);
                }
                Err(AddressSpaceError::NotSwapped) => {
                    self.handle.shared.restore(item.claim, SlotState::Vacant);
                }
                Err(AddressSpaceError::SwapTokenChanged) => {
                    match item.entry.encoding {
                        DiskEncoding::Raw => {
                            self.page.copy_from_slice(&raw_slice[..PhysFrame::SIZE]);
                        }
                        DiskEncoding::Lz4(len) => {
                            self.block[..len.get()].copy_from_slice(&raw_slice[..len.get()]);
                        }
                    }
                    let _ = self
                        .rehome(item.claim, item.addr, Some(item.addr), item.entry.encoding)
                        .await;
                    if is_primary {
                        primary_outcome = Ok(Landed::Stale);
                    }
                }
                Err(error) => {
                    self.readahead.reset();
                    if matches!(error, AddressSpaceError::OutOfFrames) {
                        out_of_frames = true;
                    }
                    match item.entry.encoding {
                        DiskEncoding::Raw => {
                            self.page.copy_from_slice(&raw_slice[..PhysFrame::SIZE]);
                        }
                        DiskEncoding::Lz4(len) => {
                            self.block[..len.get()].copy_from_slice(&raw_slice[..len.get()]);
                        }
                    }
                    let _ = self
                        .rehome(item.claim, item.addr, Some(item.addr), item.entry.encoding)
                        .await;
                    if is_primary {
                        primary_outcome = Err(match error {
                            AddressSpaceError::OutOfFrames => SwapFaultError::OutOfFrames,
                            _ => SwapFaultError::AddressSpace,
                        });
                    }
                }
            }
        }

        if let Some(disk) = self.disk.as_mut() {
            disk.return_cluster_buffer(cluster_buf);
        }

        Ok(primary_outcome)
    }

    /// Reads disk entry `key` from `self.disk`, copying raw bytes into
    /// `self.page` or compressed bytes into `self.block[..len]`, consuming
    /// the extent and decrementing the disk gauge.
    async fn read_disk_entry(
        &mut self,
        addr: VirtAddr,
        key: DiskKey,
    ) -> Result<DiskEncoding, SwapFaultError> {
        let disk = self
            .disk
            .as_mut()
            .expect("a slot reads Disk only while a disk is attached");
        let entry = disk.get(key);
        let buf = disk.take_buffer_for_read(entry.buf_len).map_err(|error| {
            tracing::warn!(
                target: "helios_kernel::swap",
                addr = addr.raw(),
                %error,
                "swap backend could not supply a staging buffer"
            );
            SwapFaultError::Backend
        })?;
        let buf = match disk.backend.swap_in(entry.token, buf).await {
            Ok(((), buf)) => buf,
            Err(failure) => {
                tracing::warn!(
                    target: "helios_kernel::swap",
                    addr = addr.raw(),
                    error = %failure.error,
                    "swap backend could not read a page back"
                );
                if let Some(buf) = failure.buffers {
                    disk.return_buffer(buf);
                }
                return Err(SwapFaultError::Backend);
            }
        };
        match entry.encoding {
            DiskEncoding::Raw => {
                self.page.copy_from_slice(&buf.as_ref()[..PhysFrame::SIZE]);
            }
            DiskEncoding::Lz4(len) => {
                self.block[..len.get()].copy_from_slice(&buf.as_ref()[..len.get()]);
            }
        }
        disk.return_buffer(buf);
        disk.remove(key);
        self.handle
            .shared
            .counters
            .here()
            .unhold(Held::Disk(entry.encoding.bytes()));
        Ok(entry.encoding)
    }

    /// Resolves a native Linux user-space fault across all tiers.
    async fn swap_in_native(
        &mut self,
        space_id: u64,
        addr: VirtAddr,
        issued_nanos: u64,
    ) -> Result<(), SwapFaultError> {
        let Some((space, owner)) = self.native_spaces.get(space_id) else {
            return Err(SwapFaultError::AddressSpace);
        };
        loop {
            let Some(token) = space.swapped_token(addr) else {
                return Ok(());
            };
            let index = SlotIndex::from_token(token).unwrap_or_else(|| {
                panic!(
                    "native space {space_id} at {:#x} carries swap token {token:?}, past the slot \
                     table",
                    addr.raw()
                )
            });
            let mut waiter = self.handle.shared.released.waiter();
            let state = self.handle.shared.slots.state(index);
            match state {
                SlotState::Lost => return Err(SwapFaultError::PageLost),
                SlotState::Reserved | SlotState::Claimed => {
                    self.handle.shared.counters.here().contended_wait();
                    let released = &self.handle.shared.released;
                    core::future::poll_fn(|cx| released.poll_notified(cx, &mut waiter)).await;
                }
                SlotState::Free { .. } | SlotState::Vacant => {
                    assert!(
                        space.swapped_token(addr) != Some(token),
                        "native space {space_id} at {:#x} carries swap token {token:?}, whose slot \
                         reads {state:?}",
                        addr.raw()
                    );
                }
                SlotState::Zero | SlotState::Stored(_) | SlotState::Parked(_) => {
                    let Ok(claim) = self.handle.shared.slots.claim(index, state) else {
                        continue;
                    };
                    let fill = RamFill {
                        frames: &self.handle.shared.store,
                        claim: &claim,
                        state,
                    };
                    fill.write(&mut self.decoded);
                    let reinstate = {
                        let _owner_scope =
                            enter_user_memory_owner(helios_hal::cpu::current_processor(), owner);
                        space.swap_in_private_page(addr, &self.decoded)
                    };
                    match reinstate {
                        Ok(installed_token) => {
                            debug_assert_eq!(installed_token, token);
                            let shared = &self.handle.shared;
                            let (source, _) = match state {
                                SlotState::Zero => (FaultSource::Zero, false),
                                SlotState::Stored(object) => {
                                    (FaultSource::Store, shared.store.free_object(object))
                                }
                                SlotState::Parked(frame) => {
                                    (FaultSource::Parked, shared.store.free_parked(frame))
                                }
                                _ => unreachable!("matched RAM tier above"),
                            };
                            shared.release(claim);
                            let counters = shared.counters.here();
                            counters.unhold(Held::of_ram(state));
                            counters.fault(
                                source,
                                shared.clock.now_nanos().saturating_sub(issued_nanos),
                            );
                            self.store.drain(&shared.store);
                            return Ok(());
                        }
                        Err(error) => {
                            self.handle.shared.restore(claim, state);
                            if space.swapped_token(addr) != Some(token) {
                                return Ok(());
                            }
                            return Err(match error {
                                NativeError::OutOfMemory => SwapFaultError::OutOfFrames,
                                _ => SwapFaultError::AddressSpace,
                            });
                        }
                    }
                }
                SlotState::Disk(key) => {
                    let claim = self
                        .handle
                        .shared
                        .slots
                        .claim(index, SlotState::Disk(key))
                        .unwrap_or_else(|found| {
                            panic!(
                                "swap slot {} was {found:?} when the owner claimed its native disk \
                                 page",
                                index.raw()
                            )
                        });
                    let encoding = match self.read_disk_entry(addr, key).await {
                        Ok(encoding) => encoding,
                        Err(error) => {
                            self.handle.shared.restore(claim, SlotState::Disk(key));
                            return Err(error);
                        }
                    };
                    if let DiskEncoding::Lz4(len) = encoding {
                        match decompress_into(&self.block[..len.get()], &mut self.decoded) {
                            Ok(PhysFrame::SIZE) => {}
                            outcome => {
                                tracing::error!(
                                    target: "helios_kernel::swap",
                                    space_id,
                                    addr = addr.raw(),
                                    index = index.raw(),
                                    ?outcome,
                                    "a compressed native page read back from the swap backend does \
                                     not decode to one page"
                                );
                                let _ = self.rehome(claim, addr, None, encoding).await;
                                return Err(SwapFaultError::Backend);
                            }
                        }
                    }
                    let source = match encoding {
                        DiskEncoding::Raw => &self.page[..],
                        DiskEncoding::Lz4(_) => &self.decoded[..],
                    };
                    let reinstate = {
                        let _owner_scope =
                            enter_user_memory_owner(helios_hal::cpu::current_processor(), owner);
                        space.swap_in_private_page(addr, source)
                    };
                    match reinstate {
                        Ok(installed_token) => {
                            debug_assert_eq!(installed_token, token);
                            let shared = &self.handle.shared;
                            shared.release(claim);
                            shared.counters.here().fault(
                                FaultSource::Disk,
                                shared.clock.now_nanos().saturating_sub(issued_nanos),
                            );
                            return Ok(());
                        }
                        Err(error) => {
                            if space.swapped_token(addr) != Some(token) {
                                // Unmapped, discarded, or torn down while the
                                // read was in flight; `token` is queued in
                                // orphan tokens.
                                self.handle.shared.restore(claim, SlotState::Vacant);
                                return Ok(());
                            }
                            tracing::warn!(
                                target: "helios_kernel::swap",
                                space_id,
                                addr = addr.raw(),
                                ?error,
                                "native space refused to reinstate a page; returning it to the \
                                 swap backend"
                            );
                            let _ = self.rehome(claim, addr, None, encoding).await;
                            return Err(match error {
                                NativeError::OutOfMemory => SwapFaultError::OutOfFrames,
                                _ => SwapFaultError::AddressSpace,
                            });
                        }
                    }
                }
            }
        }
    }

    /// Writes `bytes` (`encoding`) to the attached swap device, returning
    /// its `DiskKey` or `Err(())` if the device refused or could not supply a
    /// staging buffer.
    #[cfg(test)]
    async fn write_to_disk(
        &mut self,
        addr: VirtAddr,
        slot: SlotIndex,
        bytes: &[u8],
        encoding: DiskEncoding,
    ) -> Result<DiskKey, ()> {
        let disk = self
            .disk
            .as_mut()
            .expect("write_to_disk runs only when a disk is attached");
        disk.write_bytes(addr, slot, Some(addr), bytes, encoding)
            .await
    }

    /// Writes the buffer a disk read left the page in back to the disk under
    /// the same slot and encoding. Marks the slot `Lost` if the disk refuses.
    async fn rehome(
        &mut self,
        claim: Claim,
        addr: VirtAddr,
        wasm_addr: Option<VirtAddr>,
        encoding: DiskEncoding,
    ) -> Result<(), ()> {
        let disk = self
            .disk
            .as_mut()
            .expect("a page is rehomed only after a read from the disk");
        let bytes = match encoding {
            DiskEncoding::Raw => &self.page[..],
            DiskEncoding::Lz4(len) => &self.block[..len.get()],
        };
        let mut buf = match disk.take_buffer_for_write(bytes.len()) {
            Ok(buf) => buf,
            Err(error) => {
                tracing::error!(
                    target: "helios_kernel::swap",
                    addr = addr.raw(),
                    index = claim.index().raw(),
                    %error,
                    "swapped-out page lost: no staging buffer available to rehome it"
                );
                let shared = &self.handle.shared;
                shared.restore(claim, SlotState::Lost);
                shared.counters.here().hold(Held::Lost);
                return Err(());
            }
        };
        let buf_len = buf.as_ref().len();
        buf.as_mut()[..bytes.len()].copy_from_slice(bytes);
        if bytes.len() < buf_len {
            buf.as_mut()[bytes.len()..].fill(0);
        }
        let shared = &self.handle.shared;
        match disk.backend.swap_out(buf).await {
            Ok((token, buf)) => {
                disk.return_buffer(buf);
                let key = disk.insert(token, encoding, buf_len, claim.index(), wasm_addr);
                shared.counters.here().hold(Held::Disk(encoding.bytes()));
                shared.restore(claim, SlotState::Disk(key));
                Ok(())
            }
            Err(failure) => {
                if let Some(buf) = failure.buffers {
                    disk.return_buffer(buf);
                }
                tracing::error!(
                    target: "helios_kernel::swap",
                    addr = addr.raw(),
                    index = claim.index().raw(),
                    error = %failure.error,
                    "swapped-out page lost: the swap backend refused it back and no other copy \
                     exists"
                );
                shared.restore(claim, SlotState::Lost);
                shared.counters.here().hold(Held::Lost);
                Err(())
            }
        }
    }

    async fn release_orphaned_tokens(&mut self) {
        let mut orphans = core::mem::take(&mut self.deferred);
        (self.hooks.drain_orphaned_swap_tokens)(
            (&raw mut orphans).cast::<()>(),
            |context, token| {
                // SAFETY: `context` is the `Vec` above, alive for this
                // call and reached from nowhere else.
                let orphans = unsafe { &mut *context.cast::<Vec<SwapToken>>() };
                orphans.push(token);
            },
        );
        self.native_spaces.drain_all_orphans(&mut orphans);
        for token in orphans {
            self.release_orphan(token).await;
        }
        self.store.drain(&self.handle.shared.store);
    }

    /// Releases the slot a discarded page-table entry named, and the storage
    /// behind it.
    async fn release_orphan(&mut self, token: SwapToken) {
        let Some(index) = SlotIndex::from_token(token) else {
            return;
        };
        let shared = &self.handle.shared;
        let state = shared.slots.state(index);
        match state {
            SlotState::Free { .. } => {}
            SlotState::Reserved => panic!(
                "swap slot {} is reserved but its page-table entry was discarded",
                index.raw()
            ),
            SlotState::Claimed => self.deferred.push(token),
            SlotState::Lost | SlotState::Vacant | SlotState::Zero => {
                match shared.slots.claim(index, state) {
                    Ok(claim) => {
                        match state {
                            SlotState::Lost => shared.counters.here().unhold(Held::Lost),
                            SlotState::Zero => shared.counters.here().unhold(Held::Zero),
                            _ => {}
                        }
                        shared.release(claim);
                    }
                    Err(_) => self.deferred.push(token),
                }
            }
            SlotState::Stored(object) => match shared.slots.claim(index, state) {
                Ok(claim) => {
                    shared.store.free_object(object);
                    shared.counters.here().unhold(Held::of_ram(state));
                    shared.release(claim);
                }
                Err(_) => self.deferred.push(token),
            },
            SlotState::Parked(frame) => match shared.slots.claim(index, state) {
                Ok(claim) => {
                    shared.store.free_parked(frame);
                    shared.counters.here().unhold(Held::of_ram(state));
                    shared.release(claim);
                }
                Err(_) => self.deferred.push(token),
            },
            SlotState::Disk(key) => match shared.slots.claim(index, state) {
                Ok(claim) => {
                    let disk = self
                        .disk
                        .as_mut()
                        .expect("a slot reads Disk only while a disk is attached");
                    let entry = disk.remove(key);
                    disk.backend.release(entry.token).await;
                    shared
                        .counters
                        .here()
                        .unhold(Held::Disk(entry.encoding.bytes()));
                    shared.release(claim);
                }
                Err(_) => self.deferred.push(token),
            },
        }
    }

    async fn run_policy_pass(&mut self) {
        self.take_attachment();
        self.store.drain(&self.handle.shared.store);

        // A store over its limit drains to disk whatever the pressure: the
        // limit bounds what compression may take from the pool, and nothing
        // else brings it back under.
        self.write_back_over_limit().await;

        let pressure = current_pressure();
        if pressure == PressureLevel::Green {
            return;
        }
        if !self.handle.shared.faults.is_empty() {
            return;
        }

        // Reclaim clean cached file pages first under user-memory pressure so
        // warm file caches return physical frames before dirty anonymous pages
        // are compressed or written to swap.
        if let Some(page_cache) = self.native_spaces.page_cache() {
            let batch_pages = (SWAP_BATCH_BYTES / PhysFrame::SIZE).max(1);
            let target_pages = match pressure {
                PressureLevel::Yellow => (batch_pages / 2).max(1),
                PressureLevel::Red => batch_pages,
                PressureLevel::Green => 0,
            };
            let report = page_cache.reclaim_pages(target_pages);
            if report.evicted_entries > 0 {
                tracing::debug!(
                    target: "helios_kernel::swap",
                    evicted_entries = report.evicted_entries,
                    freed_frames = report.freed_frames,
                    "reclaimed clean file page cache entries under memory pressure"
                );
                if report.freed_frames > 0 && current_pressure() == PressureLevel::Green {
                    return;
                }
            }
        }

        let now = self.uptime_clock.now_nanos(&self.cpu);
        let idle_after = u64::try_from(self.handle.shared.policy.load().idle_after.as_nanos())
            .expect("a published policy holds an idle delay that fits the nanosecond clock");
        let moved = self
            .evict_idle_pass(now, idle_after, SWAP_BATCH_BYTES)
            .await;

        if pressure != PressureLevel::Red {
            tracing::debug!(
                target: "helios_kernel::swap",
                bytes = moved,
                "swapped idle instances and native spaces out under yellow pressure"
            );
            self.compact_and_write_back(moved).await;
            return;
        }

        let moved = moved
            + self
                .evict_cold_pass(now, SWAP_BATCH_BYTES.saturating_sub(moved))
                .await;
        tracing::debug!(
            target: "helios_kernel::swap",
            bytes = moved,
            "swap pass under red pressure"
        );
        self.compact_and_write_back(moved).await;
    }

    /// The rest of a pass that has moved `moved` bytes of its batch: compacts
    /// the store if it wastes enough of its frames, then, if pressure is
    /// still `Red`, writes the store's oldest frames to disk with what is
    /// left of the batch.
    async fn compact_and_write_back(&mut self, moved: usize) {
        let mut remaining = SWAP_BATCH_BYTES.saturating_sub(moved);
        if remaining == 0 || !self.handle.shared.faults.is_empty() {
            return;
        }
        let shared = &*self.handle.shared;
        let compacted = self
            .store
            .compact(&shared.store, &shared.slots, remaining, || {
                shared.released.notify_all()
            });
        if compacted.objects != 0 {
            shared.counters.here().compacted(compacted.frames);
            tracing::debug!(
                target: "helios_kernel::swap",
                objects = compacted.objects,
                bytes = compacted.bytes,
                frames = compacted.frames,
                "compacted the swap store"
            );
        }
        remaining = remaining.saturating_sub(compacted.bytes);
        if current_pressure() == PressureLevel::Red {
            let frames = remaining / PhysFrame::SIZE;
            self.write_back(frames).await;
        }
    }

    /// Writes the store down to its accept level if it is over its limit, or
    /// refusing objects under the hysteresis.
    async fn write_back_over_limit(&mut self) {
        let policy = self.handle.shared.policy.load();
        if self.disk.is_none() || !policy.writeback {
            return;
        }
        let Some(over) = self.store.over_limit_by(store_limits(&policy)) else {
            return;
        };
        let freed = self.write_back(over).await;
        tracing::debug!(
            target: "helios_kernel::swap",
            frames = freed,
            "wrote the swap store back to disk, over its limit"
        );
    }

    /// Writes the store's oldest frames to disk, whole frames at a time,
    /// until `frames` of them are back in the pool, or the store has no frame
    /// it can empty, or a fault is queued. Returns the frames freed.
    async fn write_back(&mut self, frames: usize) -> usize {
        if self.disk.is_none() || !self.handle.shared.policy.load().writeback {
            return 0;
        }
        let mut freed = 0;
        for _ in 0..self.store.aged_frames() {
            if freed >= frames || !self.handle.shared.faults.is_empty() {
                break;
            }
            let Some(frame) = self.store.rotate_oldest() else {
                break;
            };
            let proceed = self.write_back_frame(frame).await;
            freed += self.store.drain(&self.handle.shared.store);
            if !proceed {
                break;
            }
            yield_now().await;
        }
        freed
    }

    /// Writes each object of `frame` that no fault holds to the disk, still
    /// compressed, and a parked page raw. Returns `false` when the device
    /// refused a write or a fault is queued.
    async fn write_back_frame(&mut self, frame: StoreFrameIndex) -> bool {
        let mut cursor = 0;
        loop {
            let next = {
                let shared = &*self.handle.shared;
                self.store
                    .claim_next(&shared.store, &shared.slots, frame, &mut cursor)
            };
            let Some((claim, state)) = next else {
                return true;
            };
            if !self.handle.shared.faults.is_empty() {
                self.handle.shared.restore(claim, state);
                return false;
            }
            let encoding = {
                let shared = &*self.handle.shared;
                match state {
                    SlotState::Stored(object) => {
                        let payload = shared.store.payload(object, &claim);
                        self.block[..payload.len()].copy_from_slice(payload);
                        DiskEncoding::Lz4(object.len())
                    }
                    SlotState::Parked(index) => {
                        let raw = shared.store.parked_page(index, &claim);
                        self.page.copy_from_slice(raw);
                        DiskEncoding::Raw
                    }
                    other => unreachable!("a store walk claimed a slot from {other:?}"),
                }
            };
            let key = {
                let disk = self
                    .disk
                    .as_mut()
                    .expect("writeback runs only when a disk is attached");
                let bytes = match encoding {
                    DiskEncoding::Lz4(len) => &self.block[..len.get()],
                    DiskEncoding::Raw => &self.page[..],
                };
                let mut buf = match disk.take_buffer_for_write(bytes.len()) {
                    Ok(buf) => buf,
                    Err(error) => {
                        tracing::warn!(
                            target: "helios_kernel::swap",
                            %error,
                            "swap backend could not supply a staging buffer for writeback"
                        );
                        self.handle.shared.restore(claim, state);
                        return false;
                    }
                };
                let buf_len = buf.as_ref().len();
                buf.as_mut()[..bytes.len()].copy_from_slice(bytes);
                if bytes.len() < buf_len {
                    buf.as_mut()[bytes.len()..].fill(0);
                }
                match disk.backend.swap_out(buf).await {
                    Ok((token, buf)) => {
                        disk.return_buffer(buf);
                        disk.insert(token, encoding, buf_len, claim.index(), None)
                    }
                    Err(failure) => {
                        if let Some(buf) = failure.buffers {
                            disk.return_buffer(buf);
                        }
                        tracing::warn!(
                            target: "helios_kernel::swap",
                            error = %failure.error,
                            "swap backend refused a page written back from the store"
                        );
                        self.handle.shared.restore(claim, state);
                        return false;
                    }
                }
            };
            let shared = &*self.handle.shared;
            match state {
                SlotState::Stored(object) => {
                    shared.store.free_object(object);
                }
                SlotState::Parked(index) => {
                    shared.store.free_parked(index);
                }
                _ => unreachable!("matched above"),
            }
            let counters = shared.counters.here();
            counters.written_back();
            counters.unhold(Held::of_ram(state));
            counters.hold(Held::Disk(encoding.bytes()));
            shared.restore(claim, SlotState::Disk(key));
        }
    }

    async fn evict_idle_pass(&mut self, now: u64, idle_after: u64, budget: usize) -> usize {
        enum IdleCandidate {
            Wasm(InstanceId),
            Native(u64),
        }

        let mut candidates: Vec<(u64, IdleCandidate)> = self
            .registry
            .idle_instances(now, idle_after)
            .into_iter()
            .map(|id| {
                (
                    (self.hooks.owned_resident_bytes)(id.raw()),
                    IdleCandidate::Wasm(id),
                )
            })
            .collect();
        for (space_id, space, _) in self.native_spaces.idle_spaces(now, idle_after) {
            candidates.push((space.resident_bytes(), IdleCandidate::Native(space_id)));
        }
        // Largest resident first: one pass over the biggest idle consumer
        // frees more than several passes over small ones.
        candidates.sort_by_key(|(bytes, _)| core::cmp::Reverse(*bytes));

        let mut moved = 0_usize;
        for (_, candidate) in candidates {
            if moved >= budget || !self.handle.shared.faults.is_empty() {
                break;
            }
            let remaining = budget - moved;
            moved += match candidate {
                IdleCandidate::Wasm(id) => self.evict_owner(id, remaining).await,
                IdleCandidate::Native(space_id) => {
                    self.evict_native_space(space_id, remaining).await
                }
            };
        }
        moved
    }

    async fn evict_cold_pass(&mut self, now: u64, budget: usize) -> usize {
        let mut moved = 0_usize;
        for id in self.registry.idle_instances(now, 0) {
            if moved >= budget || !self.handle.shared.faults.is_empty() {
                break;
            }
            moved += self.evict_owner(id, budget - moved).await;
        }
        for (space_id, _, _) in self.native_spaces.live_spaces() {
            if moved >= budget || !self.handle.shared.faults.is_empty() {
                break;
            }
            moved += self.evict_native_space(space_id, budget - moved).await;
        }
        moved
    }

    async fn evict_native_space(&mut self, space_id: u64, budget: usize) -> usize {
        let max_pages = budget / PhysFrame::SIZE;
        if max_pages == 0 {
            return 0;
        }
        let Some((space, owner)) = self.native_spaces.get(space_id) else {
            return 0;
        };
        let mut plan = Vec::new();
        space.scan_private_pages_for_swap(SCAN_BUDGET_PAGES, true, max_pages, &mut plan);
        let mut moved = 0_usize;
        for addr in plan {
            if !self.handle.shared.faults.is_empty() {
                break;
            }
            match self.swap_out_native(space_id, &space, owner, addr).await {
                Ok(Placed::Out) => moved += PhysFrame::SIZE,
                Ok(Placed::Kept) => {}
                Err(NativeEvictStop::SkipPage) => continue,
                Err(NativeEvictStop::StopSpace) => break,
            }
            yield_now().await;
        }
        if moved != 0 {
            tracing::debug!(
                target: "helios_kernel::swap",
                space_id,
                owner = owner.raw(),
                pages = moved / PhysFrame::SIZE,
                "swap out native space"
            );
        }
        moved
    }

    async fn swap_out_native(
        &mut self,
        space_id: u64,
        space: &<CpuImpl::Native as NativeExecution>::Space,
        owner: MemoryOwner,
        addr: VirtAddr,
    ) -> Result<Placed, NativeEvictStop> {
        if !self.native_spaces.contains(space_id) {
            return Err(NativeEvictStop::StopSpace);
        }
        if self.store.ensure_spare(&self.handle.shared.store).is_err() {
            return Err(NativeEvictStop::StopSpace);
        }
        let Some(claim) = self.slots.reserve(&self.handle.shared.slots) else {
            tracing::warn!(
                target: "helios_kernel::swap",
                space_id,
                addr = addr.raw(),
                "swap slot table is full"
            );
            return Err(NativeEvictStop::StopSpace);
        };
        let token = claim.index().token();
        match space.swap_out_private_page(addr, token, &mut self.page) {
            Ok(()) => {}
            Err(NativeError::Overlap) => {
                self.handle.shared.release(claim);
                return Err(NativeEvictStop::StopSpace);
            }
            Err(_) => {
                self.handle.shared.release(claim);
                if !self.native_spaces.contains(space_id) {
                    return Err(NativeEvictStop::StopSpace);
                }
                return Err(NativeEvictStop::SkipPage);
            }
        }
        Ok(self
            .place_native_page(space_id, space, owner, claim, addr)
            .await)
    }

    async fn place_native_page(
        &mut self,
        space_id: u64,
        space: &<CpuImpl::Native as NativeExecution>::Space,
        owner: MemoryOwner,
        claim: Claim,
        addr: VirtAddr,
    ) -> Placed {
        if is_zero_page(&self.page) {
            let shared = &self.handle.shared;
            shared.restore(claim, SlotState::Zero);
            let counters = shared.counters.here();
            counters.page_out(Placement::Zero);
            counters.hold(Held::Zero);
            return Placed::Out;
        }

        let policy = self.handle.shared.policy.load();
        let block_len = compress_into_with_table(&self.page, &mut self.block, &mut self.table)
            .expect("the block buffer holds the worst-case output of one page");
        let mut encoding = DiskEncoding::Raw;
        match policy.gate().accept(block_len) {
            Some(len) => {
                let shared = &self.handle.shared;
                match self.store.allocate(
                    &shared.store,
                    claim.index(),
                    &self.block[..block_len],
                    len,
                    store_limits(&policy),
                ) {
                    Ok(object) => {
                        shared.restore(claim, SlotState::Stored(object));
                        let counters = shared.counters.here();
                        counters.page_out(Placement::Store);
                        counters.hold(Held::Stored(len.get()));
                        return Placed::Out;
                    }
                    Err(StoreFull) => {
                        shared.counters.here().rejected_full();
                        encoding = DiskEncoding::Lz4(len);
                    }
                }
            }
            None => self.handle.shared.counters.here().rejected_incompressible(),
        }

        let token = claim.index().token();
        if let Some(disk) = self.disk.as_mut() {
            let bytes = match encoding {
                DiskEncoding::Raw => &self.page[..],
                DiskEncoding::Lz4(len) => &self.block[..len.get()],
            };
            if let Ok(key) = disk
                .write_bytes(addr, claim.index(), None, bytes, encoding)
                .await
            {
                let shared = &self.handle.shared;
                shared.restore(claim, SlotState::Disk(key));
                let counters = shared.counters.here();
                counters.hold(Held::Disk(encoding.bytes()));
                counters.page_out(match encoding {
                    DiskEncoding::Raw => Placement::DiskRaw,
                    DiskEncoding::Lz4(_) => Placement::DiskCompressed,
                });
                return Placed::Out;
            }
            tracing::warn!(
                target: "helios_kernel::swap",
                space_id,
                addr = addr.raw(),
                "swap backend refused a native page; putting it back"
            );
        }

        let reinstate = {
            let _owner_scope = enter_user_memory_owner(helios_hal::cpu::current_processor(), owner);
            space.swap_in_private_page(addr, &self.page)
        };
        match reinstate {
            Ok(_) => {
                let shared = &self.handle.shared;
                shared.release(claim);
                shared.counters.here().put_back();
                Placed::Kept
            }
            Err(error) => {
                if space.swapped_token(addr) != Some(token) {
                    self.handle.shared.restore(claim, SlotState::Vacant);
                    return Placed::Kept;
                }
                tracing::warn!(
                    target: "helios_kernel::swap",
                    space_id,
                    addr = addr.raw(),
                    ?error,
                    "native space refused a page that no tier took; parking it"
                );
                let frame = self
                    .store
                    .park(&self.handle.shared.store, &claim, &self.page);
                let shared = &self.handle.shared;
                shared.restore(claim, SlotState::Parked(frame));
                let counters = shared.counters.here();
                counters.page_out(Placement::Parked);
                counters.hold(Held::Parked);
                Placed::Out
            }
        }
    }

    /// Swaps up to `budget` bytes of `instance`'s cold pages out, and reports
    /// how many bytes actually left memory.
    async fn evict_owner(&mut self, instance: InstanceId, budget: usize) -> usize {
        let owner = MemoryOwner::new(instance.raw());
        let mut plan = EvictionPlan {
            pages: Vec::new(),
            remaining: budget,
            visits_left: SCAN_BUDGET_PAGES,
        };
        (self.hooks.scan_committed_pages)(
            owner.raw(),
            (&raw mut plan).cast::<()>(),
            |context, addr, _flags, page_age| {
                // SAFETY: `context` is the plan above, alive for the
                // duration of this scan and reached from nowhere else.
                let plan = unsafe { &mut *context.cast::<EvictionPlan>() };
                plan.consider(addr, page_age)
            },
        );
        if plan.pages.is_empty() || !self.handle.shared.faults.is_empty() {
            return 0;
        }
        plan.pages.sort_unstable();
        plan.pages.dedup();

        let moved = self.swap_out_batch(instance, &plan.pages).await;
        if moved != 0 {
            tracing::debug!(
                target: "helios_kernel::swap",
                instance = owner.raw(),
                pages = moved / PhysFrame::SIZE,
                "swap out instance"
            );
        }
        moved
    }

    /// Detaches `addrs` belonging to `instance` in one batch (issuing one
    /// TLB shootdown per contiguous run) and routes each detached page down
    /// the zero → compressed store → disk → put-back/park ladder.
    async fn swap_out_batch(&mut self, instance: InstanceId, addrs: &[VirtAddr]) -> usize {
        if addrs.is_empty() {
            return 0;
        }
        // Hold a spare frame before detaching: guarantees a placement of last
        // resort if both a backend and put-back refuse.
        if self.store.ensure_spare(&self.handle.shared.store).is_err() {
            tracing::debug!(
                target: "helios_kernel::swap",
                "the user pool has no frame for the store's spare; ending the pass"
            );
            return 0;
        }

        let mut claims = Vec::with_capacity(addrs.len());
        let mut requests = Vec::with_capacity(addrs.len());
        for &addr in addrs {
            let Some(claim) = self.slots.reserve(&self.handle.shared.slots) else {
                tracing::warn!(
                    target: "helios_kernel::swap",
                    addr = addr.raw(),
                    "swap slot table is full"
                );
                break;
            };
            let token = claim.index().token();
            claims.push(claim);
            requests.push((addr, token));
        }
        if requests.is_empty() {
            return 0;
        }

        let hooks = self.hooks;
        let mut outcomes = Vec::with_capacity(requests.len());
        let held = self.registry.while_off_processor(instance, |off| {
            hooks.detach_pages(off, &requests, &mut outcomes);
        });
        if let Err(refused) = held {
            tracing::debug!(
                target: "helios_kernel::swap",
                instance = instance.raw(),
                pages = requests.len(),
                %refused,
                "instance cannot be held off the processors; leaving its pages"
            );
            for claim in claims {
                self.handle.shared.release(claim);
            }
            return 0;
        }

        debug_assert_eq!(outcomes.len(), claims.len());
        let mut detached_pages = Vec::with_capacity(outcomes.len());
        for ((claim, (addr, _)), outcome) in claims.into_iter().zip(requests).zip(outcomes) {
            match outcome {
                Ok(detached) => detached_pages.push((claim, detached)),
                Err(error) => {
                    tracing::debug!(
                        target: "helios_kernel::swap",
                        addr = addr.raw(),
                        ?error,
                        "page could not be detached for swap-out"
                    );
                    self.handle.shared.release(claim);
                }
            }
        }

        let mut moved = 0_usize;
        let mut remaining = detached_pages.into_iter();
        while let Some((claim, detached)) = remaining.next() {
            // Stop at the first queued fault, resumed instance, or inability
            // to replenish the store's spare frame; put back the unwritten
            // tail by remapping their still-allocated frames with zero
            // allocation.
            if !self.handle.shared.faults.is_empty()
                || self.registry.while_off_processor(instance, |_| ()).is_err()
                || self.store.ensure_spare(&self.handle.shared.store).is_err()
            {
                if self.put_back_detached(claim, detached) == Placed::Out {
                    moved += PhysFrame::SIZE;
                }
                for (rest_claim, rest_detached) in remaining {
                    if self.put_back_detached(rest_claim, rest_detached) == Placed::Out {
                        moved += PhysFrame::SIZE;
                    }
                }
                break;
            }
            match self.place_detached(claim, detached).await {
                Ok(Placed::Out) => moved += PhysFrame::SIZE,
                Ok(Placed::Kept) => {}
                Err(()) => {
                    for (rest_claim, rest_detached) in remaining {
                        if self.put_back_detached(rest_claim, rest_detached) == Placed::Out {
                            moved += PhysFrame::SIZE;
                        }
                    }
                    break;
                }
            }
            yield_now().await;
        }
        moved
    }

    /// Swaps out a single page at `addr`, which belongs to `instance`.
    #[cfg(test)]
    async fn swap_out(&mut self, instance: InstanceId, addr: VirtAddr) -> Result<Placed, ()> {
        if self.store.ensure_spare(&self.handle.shared.store).is_err() {
            return Err(());
        }
        let Some(claim) = self.slots.reserve(&self.handle.shared.slots) else {
            return Err(());
        };
        let token = claim.index().token();
        let hooks = self.hooks;
        let mut outcomes = Vec::with_capacity(1);
        let held = self.registry.while_off_processor(instance, |off| {
            hooks.detach_pages(off, &[(addr, token)], &mut outcomes);
        });
        if held.is_err() {
            self.handle.shared.release(claim);
            return Err(());
        }
        let detached = match outcomes.pop().expect("one outcome") {
            Ok(detached) => detached,
            Err(_) => {
                self.handle.shared.release(claim);
                return Err(());
            }
        };
        self.place_detached(claim, detached).await
    }

    /// Places a single page directly on the attached disk backend (bypassing
    /// the zero and compressed RAM tiers) so `GuestSwap` tests can exercise
    /// async owner-queued disk faults and `fail_reads` regardless of page
    /// content.
    #[cfg(test)]
    async fn swap_out_to_disk_for_test(
        &mut self,
        instance: InstanceId,
        addr: VirtAddr,
    ) -> Result<(), ()> {
        let Some(claim) = self.slots.reserve(&self.handle.shared.slots) else {
            return Err(());
        };
        let token = claim.index().token();
        let hooks = self.hooks;
        let mut outcomes = Vec::with_capacity(1);
        let held = self.registry.while_off_processor(instance, |off| {
            hooks.detach_pages(off, &[(addr, token)], &mut outcomes);
        });
        if held.is_err() {
            self.handle.shared.release(claim);
            return Err(());
        }
        let detached = match outcomes.pop().expect("one outcome") {
            Ok(detached) => detached,
            Err(_) => {
                self.handle.shared.release(claim);
                return Err(());
            }
        };
        match self
            .write_to_disk(addr, claim.index(), detached.bytes(), DiskEncoding::Raw)
            .await
        {
            Ok(key) => {
                let shared = &self.handle.shared;
                shared.restore(claim, SlotState::Disk(key));
                (self.hooks.free_detached_page)(detached);
                let counters = shared.counters.here();
                counters.hold(Held::Disk(PhysFrame::SIZE));
                counters.page_out(Placement::DiskRaw);
                Ok(())
            }
            Err(()) => {
                let _ = self.put_back_detached(claim, detached);
                Err(())
            }
        }
    }

    /// Places one already-detached Wasm page down the ladder:
    /// zero → compressed store → disk (compressed or raw) → put-back/park.
    ///
    /// Returns `Err(())` when a disk write failed and the caller should stop
    /// writing the rest of the batch to the failing/full disk.
    async fn place_detached(&mut self, claim: Claim, detached: DetachedPage) -> Result<Placed, ()> {
        let addr = detached.addr();
        let policy = self.handle.shared.policy.load();

        // 1. Zero-page dedup: read in place from the still-allocated detached
        // frame, then free it immediately without touching storage or zpool.
        if is_zero_page(detached.bytes()) {
            let shared = &self.handle.shared;
            shared.restore(claim, SlotState::Zero);
            (self.hooks.free_detached_page)(detached);
            let counters = shared.counters.here();
            counters.page_out(Placement::Zero);
            counters.hold(Held::Zero);
            return Ok(Placed::Out);
        }

        // 2. LZ4 compression directly from the detached frame into `self.block`.
        let block_len =
            compress_into_with_table(detached.bytes(), &mut self.block, &mut self.table)
                .expect("the block buffer holds the worst-case output of one page");
        let mut encoding = DiskEncoding::Raw;
        match policy.gate().accept(block_len) {
            Some(len) => {
                let shared = &self.handle.shared;
                match self.store.allocate(
                    &shared.store,
                    claim.index(),
                    &self.block[..block_len],
                    len,
                    store_limits(&policy),
                ) {
                    Ok(object) => {
                        shared.restore(claim, SlotState::Stored(object));
                        (self.hooks.free_detached_page)(detached);
                        let counters = shared.counters.here();
                        counters.page_out(Placement::Store);
                        counters.hold(Held::Stored(len.get()));
                        return Ok(Placed::Out);
                    }
                    Err(StoreFull) => {
                        shared.counters.here().rejected_full();
                        encoding = DiskEncoding::Lz4(len);
                    }
                }
            }
            None => self.handle.shared.counters.here().rejected_incompressible(),
        }

        // 3. Disk tier, if attached.
        if let Some(disk) = self.disk.as_mut() {
            let bytes = match encoding {
                DiskEncoding::Raw => detached.bytes(),
                DiskEncoding::Lz4(len) => &self.block[..len.get()],
            };
            match disk
                .write_bytes(addr, claim.index(), Some(addr), bytes, encoding)
                .await
            {
                Ok(key) => {
                    let shared = &self.handle.shared;
                    shared.restore(claim, SlotState::Disk(key));
                    (self.hooks.free_detached_page)(detached);
                    let counters = shared.counters.here();
                    counters.hold(Held::Disk(encoding.bytes()));
                    counters.page_out(match encoding {
                        DiskEncoding::Raw => Placement::DiskRaw,
                        DiskEncoding::Lz4(_) => Placement::DiskCompressed,
                    });
                    return Ok(Placed::Out);
                }
                Err(()) => {
                    // Disk refused: put back the detached frame without
                    // allocating (or park if put-back is refused), and end
                    // the batch so we stop hammering a full/failing disk.
                    let _ = self.put_back_detached(claim, detached);
                    return Err(());
                }
            }
        }

        // 4. Diskless: put the detached frame back into memory with zero
        // allocation, or park it in the spare frame if put-back is refused.
        Ok(self.put_back_detached(claim, detached))
    }

    /// Remaps `detached`'s still-allocated frame back into the address space
    /// without allocating. If the address space refuses while still holding
    /// `detached.token()`, parks the raw bytes in the store's spare frame
    /// (ensured before the detach).
    fn put_back_detached(&mut self, claim: Claim, detached: DetachedPage) -> Placed {
        let addr = detached.addr();
        let token = detached.token();
        match (self.hooks.put_back_page)(detached) {
            Ok(()) => {
                let shared = &self.handle.shared;
                shared.release(claim);
                shared.counters.here().put_back();
                Placed::Kept
            }
            Err(PutBackError {
                page: detached,
                error,
            }) => {
                if error == AddressSpaceError::NotSwapped
                    || (self.hooks.swapped_token)(addr) != Some(token)
                {
                    // Unmapped, decommitted, committed over, or substituted
                    // while detached; `token` is queued in orphan tokens.
                    (self.hooks.free_detached_page)(detached);
                    self.handle.shared.restore(claim, SlotState::Vacant);
                    return Placed::Kept;
                }
                tracing::warn!(
                    target: "helios_kernel::swap",
                    addr = addr.raw(),
                    ?error,
                    "the address space refused to put a detached page back; parking it"
                );
                if !self.store.has_spare()
                    && self.store.ensure_spare(&self.handle.shared.store).is_err()
                {
                    // Only reachable if multiple put-backs in the same batch
                    // were refused while the user pool is completely empty.
                    (self.hooks.free_detached_page)(detached);
                    let shared = &self.handle.shared;
                    shared.restore(claim, SlotState::Lost);
                    shared.counters.here().hold(Held::Lost);
                    tracing::error!(
                        target: "helios_kernel::swap",
                        addr = addr.raw(),
                        index = token.raw(),
                        "swapped-out page lost: put-back refused and no spare frame available"
                    );
                    return Placed::Kept;
                }
                let frame = self
                    .store
                    .park(&self.handle.shared.store, &claim, detached.bytes());
                (self.hooks.free_detached_page)(detached);
                let shared = &self.handle.shared;
                shared.restore(claim, SlotState::Parked(frame));
                let counters = shared.counters.here();
                counters.page_out(Placement::Parked);
                counters.hold(Held::Parked);
                Placed::Out
            }
        }
    }
}

/// Returns whether every byte in `page` is zero, scanning whole 64-bit words.
fn is_zero_page(page: &[u8]) -> bool {
    let (chunks, remainder) = page.as_chunks::<8>();
    chunks.iter().all(|word| *word == [0; 8]) && remainder.iter().all(|&byte| byte == 0)
}

/// The store's bounds under `policy`, against the user pool as it stands now.
fn store_limits(policy: &SwapPolicy) -> Limits {
    Limits {
        pool_frames: user_heap_stats().total_bytes / PhysFrame::SIZE,
        limit_percent: policy.store_limit_percent,
        accept_percent: policy.store_accept_percent,
    }
}

/// Reinstates the page in `source` at `addr`, which must still carry `token`
/// in its page-table entry.
fn reinstate(
    hooks: &SwapVmHooks,
    addr: VirtAddr,
    token: SwapToken,
    source: &[u8],
) -> Result<(), AddressSpaceError> {
    let mut source = source;
    (hooks.swap_in_page)(
        addr,
        token,
        (&raw mut source).cast::<()>(),
        |context, page| {
            // SAFETY: `context` is `source` above, alive for this call and
            // reached from nowhere else.
            let source = unsafe { *context.cast::<&[u8]>() };
            page.copy_from_slice(source);
        },
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NativeEvictStop {
    SkipPage,
    StopSpace,
}

struct EvictionPlan {
    pages: Vec<VirtAddr>,
    remaining: usize,
    /// Pages this pass may still look at. A scan that finds nothing
    /// cold must still end.
    visits_left: usize,
}

impl EvictionPlan {
    /// Returns `false` once the plan is full, which stops the scan.
    fn consider(&mut self, addr: VirtAddr, age: PageAge) -> bool {
        if self.remaining < PhysFrame::SIZE || self.visits_left == 0 {
            return false;
        }
        self.visits_left -= 1;
        // Cold only, at every pressure level: a page the hardware has seen
        // since the last scan is in use, and a page that no tier takes is put
        // back hot, so taking hot pages would hand the same ones to every
        // pass on a diskless machine.
        if age == PageAge::Cold {
            self.pages.push(addr);
            self.remaining -= PhysFrame::SIZE;
        }
        true
    }
}

/// Pressure as the user pool sees it, which is the pool swap reclaims
/// from and the one the balloon and the OOM killer read too.
fn current_pressure() -> PressureLevel {
    let heap = user_heap_stats();
    if heap.total_bytes == 0 {
        return PressureLevel::Green;
    }
    let free = heap.available_bytes() as f32 / heap.total_bytes as f32;
    PressureLevel::from_free_fraction(free)
}

/// Maximum pages a disk swap-in cluster may reinstate given current user-pool
/// free frames, keeping [`MAX_READAHEAD_PAGES`] of headroom so speculative
/// prefetch never exhausts frames needed by primary faults.
fn readahead_frame_budget() -> usize {
    let heap = user_heap_stats();
    if heap.total_bytes == 0 {
        return MAX_READAHEAD_PAGES;
    }
    (heap.available_bytes() / PhysFrame::SIZE)
        .saturating_sub(MAX_READAHEAD_PAGES)
        .clamp(1, MAX_READAHEAD_PAGES)
}

#[cfg(test)]
mod lz4_tests;
#[cfg(test)]
mod service_tests;
#[cfg(test)]
pub(crate) use service_tests::{GUEST_SWAP_PAGE, GuestSwap};
#[cfg(test)]
mod slot_tests;
#[cfg(test)]
mod space_tests;
#[cfg(test)]
mod stack_tests;
#[cfg(test)]
mod store_tests;
#[cfg(test)]
pub(crate) mod test_pool;
#[cfg(test)]
mod tier_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Polls `future` once, reporting whether it finished.
    fn poll_once(future: core::pin::Pin<&mut impl core::future::Future<Output = ()>>) -> bool {
        let waker = core::task::Waker::noop();
        let mut context = core::task::Context::from_waker(waker);
        matches!(future.poll(&mut context), core::task::Poll::Ready(()))
    }

    #[test]
    fn a_poke_releases_one_wait_and_the_next_one_parks() {
        let _turn = test_pool::serialise();
        let handle = SwapHandle::new(test_clock(), &service_tests::TEST_HOOKS, 1);

        handle.poke();
        assert!(
            poll_once(core::pin::pin!(handle.shared.work.notified())),
            "the poke has to release the wait the service is parked on"
        );
        assert!(
            !poll_once(core::pin::pin!(handle.shared.work.notified())),
            "the service's next wait has to park, or its loop stops yielding"
        );
    }

    fn test_clock() -> SwapClock {
        SwapClock {
            timebase: Timebase::new(1_000_000_000),
            now_ticks: || 0,
        }
    }

    #[test]
    fn a_plan_stops_the_scan_once_the_budget_is_spent() {
        let mut plan = EvictionPlan {
            pages: Vec::new(),
            remaining: 2 * PhysFrame::SIZE,
            visits_left: SCAN_BUDGET_PAGES,
        };
        assert!(plan.consider(VirtAddr::new(0x1000), PageAge::Cold));
        assert!(plan.consider(VirtAddr::new(0x2000), PageAge::Cold));
        assert!(
            !plan.consider(VirtAddr::new(0x3000), PageAge::Cold),
            "a full plan must stop the scan"
        );
        assert_eq!(plan.pages.len(), 2);
    }

    #[test]
    fn aging_takes_cold_pages_and_passes_over_hot_ones() {
        let mut plan = EvictionPlan {
            pages: Vec::new(),
            remaining: 8 * PhysFrame::SIZE,
            visits_left: SCAN_BUDGET_PAGES,
        };
        plan.consider(VirtAddr::new(0x1000), PageAge::Hot);
        plan.consider(VirtAddr::new(0x2000), PageAge::Cold);
        plan.consider(VirtAddr::new(0x3000), PageAge::Hot);
        plan.consider(VirtAddr::new(0x4000), PageAge::Cold);
        assert_eq!(
            plan.pages,
            [VirtAddr::new(0x2000), VirtAddr::new(0x4000)],
            "only pages the hardware has not seen may be taken"
        );
    }

    #[test]
    fn a_scan_that_finds_nothing_cold_still_ends() {
        let mut plan = EvictionPlan {
            pages: Vec::new(),
            remaining: usize::MAX,
            visits_left: 3,
        };
        assert!(plan.consider(VirtAddr::new(0x1000), PageAge::Hot));
        assert!(plan.consider(VirtAddr::new(0x2000), PageAge::Hot));
        assert!(plan.consider(VirtAddr::new(0x3000), PageAge::Hot));
        assert!(
            !plan.consider(VirtAddr::new(0x4000), PageAge::Hot),
            "a pass must stop looking once its visit budget is spent"
        );
        assert!(plan.pages.is_empty());
    }

    #[test]
    fn a_fault_reply_reads_pending_until_it_is_settled() {
        let reply = SwapFaultReply::new();
        assert!(reply.read().is_none());
        reply.settle(FAULT_RESOLVED);
        assert_eq!(reply.read(), Some(Ok(())));
    }

    #[test]
    fn a_settled_fault_reply_carries_its_error() {
        let reply = SwapFaultReply::new();
        reply.settle(FAULT_BACKEND);
        assert_eq!(reply.read(), Some(Err(SwapFaultError::Backend)));
    }
}

/// Host-only in-memory harness driving `SwapService` over a real
/// `NativeSpace` for Linux-subsystem integration tests.
#[cfg(all(test, feature = "linux"))]
pub(crate) mod native_test_harness {
    extern crate std;

    use alloc::boxed::Box;
    use alloc::collections::BTreeMap;
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::future::Future;
    use core::marker::PhantomData;
    use core::task::{Context, Poll, Waker};
    use std::sync::Mutex;

    use concurrent_queue::ConcurrentQueue;
    use helios_hal::cpu::{Cpu, Instant, ProcessorId, Timebase, TimerInterrupt};
    use helios_hal::dma::{BufError, BufResult};
    use helios_hal::hv::RegisterId;
    use helios_hal::native::{
        ExtendedState, InstructionSet, NativeError, NativeExecution, NativeUnavailable, Stop,
        UserContext, UserSpace,
    };
    use helios_hal::vmm::{AddressSpaceError, SwapBackend, VirtAddr};

    use super::{
        DiskAttachment, InstanceRegistry, NativeSpaceRegistry, PhysFrame, SwapClock, SwapHandle,
        SwapService, SwapStats, SwapVmHooks, UptimeClock,
    };

    const PAGE: usize = PhysFrame::SIZE;

    #[derive(Debug, thiserror::Error)]
    #[error("in-memory test swap backend error")]
    pub(crate) struct TestBackendError;

    #[derive(Default)]
    struct InMemState {
        next_token: u64,
        extents: BTreeMap<u64, Vec<u8>>,
    }

    #[derive(Clone, Default)]
    struct InMemBackend {
        state: Arc<Mutex<InMemState>>,
    }

    impl SwapBackend for InMemBackend {
        type Token = u64;
        type Buffer = Box<[u8]>;
        type Error = TestBackendError;

        fn buffer(&self, bytes: usize) -> Result<Self::Buffer, Self::Error> {
            Ok(vec![0_u8; bytes].into_boxed_slice())
        }

        async fn swap_out(
            &self,
            page: Self::Buffer,
        ) -> BufResult<Self::Token, Self::Buffer, Self::Error> {
            let mut state = self.state.lock().expect("test swap state");
            state.next_token += 1;
            let token = state.next_token;
            state.extents.insert(token, page.to_vec());
            Ok((token, page))
        }

        async fn swap_in(
            &self,
            token: Self::Token,
            mut page: Self::Buffer,
        ) -> BufResult<(), Self::Buffer, Self::Error> {
            let mut state = self.state.lock().expect("test swap state");
            let Some(bytes) = state.extents.remove(&token) else {
                return Err(BufError {
                    buffers: Some(page),
                    error: TestBackendError,
                });
            };
            page.copy_from_slice(&bytes);
            Ok(((), page))
        }

        async fn release(&self, token: Self::Token) {
            self.state
                .lock()
                .expect("test swap state")
                .extents
                .remove(&token);
        }
    }

    struct NeverContext<Space>(PhantomData<fn() -> Space>);

    // SAFETY: never constructed or resumed; only satisfies `NativeExecution::Context` in tests.
    unsafe impl<Space: UserSpace> UserContext for NeverContext<Space> {
        type Space = Space;

        fn register(&self, _: RegisterId) -> Result<u64, NativeError> {
            unreachable!()
        }

        fn set_register(&mut self, _: RegisterId, _: u64) -> Result<(), NativeError> {
            unreachable!()
        }

        fn thread_pointer(&self) -> VirtAddr {
            unreachable!()
        }

        fn set_thread_pointer(&mut self, _: VirtAddr) -> Result<(), NativeError> {
            unreachable!()
        }

        fn extended_state(&self) -> ExtendedState {
            unreachable!()
        }

        fn set_extended_state(&mut self, _: &ExtendedState) -> Result<(), NativeError> {
            unreachable!()
        }

        fn try_clone(&self) -> Result<Self, NativeError> {
            unreachable!()
        }

        fn resume(&mut self, _: &Self::Space) -> Stop {
            unreachable!()
        }
    }

    struct HarnessCpu<Space>(PhantomData<fn() -> Space>);

    impl<Space> Clone for HarnessCpu<Space> {
        fn clone(&self) -> Self {
            Self(PhantomData)
        }
    }

    impl<Space: UserSpace + 'static> NativeExecution for HarnessCpu<Space> {
        type Space = Space;
        type Context = NeverContext<Space>;

        fn instruction_set(&self) -> InstructionSet {
            InstructionSet::X86_64
        }

        fn user_range(&self) -> helios_hal::vmm::VirtRange {
            helios_hal::vmm::VirtRange::new(VirtAddr::new(PAGE), 0x1_0000_0000 - PAGE)
        }

        fn create_space(&self) -> Result<Self::Space, NativeError> {
            unreachable!()
        }

        fn create_context(&self, _: VirtAddr, _: VirtAddr) -> Result<Self::Context, NativeError> {
            unreachable!()
        }
    }

    impl<Space: UserSpace + 'static> Cpu for HarnessCpu<Space> {
        type Hypervisor = core::convert::Infallible;
        type Native = Self;
        const TIMER_INTERRUPT: TimerInterrupt = TimerInterrupt::Deadline;

        fn has_lazy_commit_virtual_memory(&self) -> bool {
            true
        }

        fn processor_count(&self) -> usize {
            1
        }

        fn bootstrap_processor(&self) -> ProcessorId {
            ProcessorId::new(0)
        }

        fn park_current(&self, _masked: helios_hal::critical_section::LocalInterruptsMasked) {}

        type WakeOnlyMask = ();

        fn mask_to_wake_only(&self) {
            panic!("test harness CPU never freezes")
        }

        fn park_wake_only(&self, _: &core::sync::atomic::AtomicU8, _: u8) {
            panic!("test harness CPU never freezes")
        }

        fn start_processor(&self, _: ProcessorId) {}

        fn wake_processor(&self, _: ProcessorId) {}

        fn stop_current(&self) {
            panic!("test harness CPU never stops")
        }

        fn restart_processor(&self, _: ProcessorId) {
            panic!("test harness CPU never restarts")
        }

        fn now(&self) -> Instant {
            Instant::new(0)
        }

        fn timebase(&self) -> Timebase {
            Timebase::new(1_000_000_000)
        }

        fn set_deadline(&self, _: Instant) {}

        fn publish_executable(&self, _: *const u8, _: usize) {}

        fn unpublish_executable(&self, _: *const u8, _: usize) {}

        fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
            None
        }

        fn shutdown(&self) -> ! {
            panic!("test harness CPU never shuts down")
        }

        fn reboot(&self) -> ! {
            panic!("test harness CPU never reboots")
        }

        fn native(&self) -> Result<&Self::Native, NativeUnavailable> {
            Ok(self)
        }
    }

    static NOOP_HOOKS: SwapVmHooks = SwapVmHooks {
        detach_pages: |requests, out| {
            out.extend(
                requests
                    .iter()
                    .map(|_| Err(AddressSpaceError::NotCommitted)),
            );
        },
        put_back_page: |page| {
            Err(super::PutBackError {
                page,
                error: AddressSpaceError::NotSwapped,
            })
        },
        free_detached_page: |_| {},
        swap_in_page: |_, _, _, _| Err(AddressSpaceError::NotSwapped),
        swapped_token: |_| None,
        scan_committed_pages: |_, _, _| 0,
        owned_resident_bytes: |_| 0,
        drain_orphaned_swap_tokens: |_, _| 0,
        now_ticks: || 0,
    };

    fn poll_now<F: Future>(future: F) -> F::Output {
        let mut future = core::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..10_000 {
            if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
                return out;
            }
        }
        panic!("in-memory swap harness future did not settle");
    }

    pub(crate) struct NativeSwapTestHarness<Space: UserSpace + 'static> {
        service: SwapService<InMemBackend, HarnessCpu<Space>>,
        handle: SwapHandle,
        backend: InMemBackend,
        registry: NativeSpaceRegistry<Space>,
        _pool_guard: std::sync::MutexGuard<'static, ()>,
    }

    impl<Space: UserSpace + 'static> NativeSwapTestHarness<Space> {
        pub(crate) fn new() -> Self {
            let pool_guard = super::test_pool::serialise();
            let backend = InMemBackend::default();
            let handle = SwapHandle::new(
                SwapClock {
                    timebase: Timebase::new(1_000_000_000),
                    now_ticks: NOOP_HOOKS.now_ticks,
                },
                &NOOP_HOOKS,
                1,
            );
            let registry = NativeSpaceRegistry::new();
            registry.attach_swap_handle(handle.clone());
            let attachments = Arc::new(ConcurrentQueue::bounded(1));
            let mut service = SwapService::new(
                handle.clone(),
                &NOOP_HOOKS,
                InstanceRegistry::new(),
                registry.clone(),
                HarnessCpu(PhantomData),
                UptimeClock::new(0, Timebase::new(1_000_000_000)),
                attachments,
            );
            let full_page_buffer = backend.buffer(PAGE).expect("in-memory buffer");
            service.attach(DiskAttachment {
                backend: backend.clone(),
                full_page_buffer,
                name: "native-linux-test",
                capacity_bytes: 64 * PAGE as u64,
            });
            Self {
                service,
                handle,
                backend,
                registry,
                _pool_guard: pool_guard,
            }
        }

        pub(crate) fn handle(&self) -> SwapHandle {
            self.handle.clone()
        }

        pub(crate) fn registry(&self) -> NativeSpaceRegistry<Space> {
            self.registry.clone()
        }

        pub(crate) fn evict_idle(
            &mut self,
            now_nanos: u64,
            idle_after: u64,
            budget: usize,
        ) -> usize {
            poll_now(self.service.evict_idle_pass(now_nanos, idle_after, budget))
        }

        pub(crate) fn serve_faults(&mut self) {
            poll_now(self.service.serve_faults());
        }

        pub(crate) fn release_orphans(&mut self) {
            poll_now(self.service.release_orphaned_tokens());
        }

        pub(crate) fn live_extents(&self) -> usize {
            self.backend
                .state
                .lock()
                .expect("test swap state")
                .extents
                .len()
        }

        pub(crate) fn stats(&self) -> SwapStats {
            self.handle.stats()
        }

        pub(crate) fn run_policy_pass(&mut self) {
            poll_now(self.service.run_policy_pass());
        }
    }

    #[test]
    fn swap_service_reclaims_clean_page_cache_under_pressure() {
        use core::ptr::NonNull;
        use helios_hal::fs::DeviceId;
        use helios_hal::vmm::PageFlags;

        use crate::PressureLevel;
        use crate::memory::native_pages::{NativeSpace, UserTranslation};
        use crate::memory::{FileCacheKey, FilePageCache, PageCacheKey, user_heap_stats};

        struct SwapDummyTables;
        // SAFETY: host unit test uses `NativeSpace`'s direct-map operations only
        // and never enters hardware user mode.
        unsafe impl UserTranslation for SwapDummyTables {
            fn install(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), NativeError> {
                Ok(())
            }
            fn uninstall(&mut self, _: u64) {}
            fn protect(&mut self, _: u64, _: PageFlags) {}
            fn invalidate(&self, _: u64, _: u64) {}
            fn physical(&self, frame: NonNull<u8>) -> u64 {
                frame.as_ptr() as u64
            }
            fn new_empty(&self) -> Result<Self, NativeError> {
                Ok(SwapDummyTables)
            }
        }

        let mut harness = NativeSwapTestHarness::<NativeSpace<SwapDummyTables>>::new();
        let cache = FilePageCache::new(64);
        harness.registry().attach_page_cache(cache.clone());

        // Populate 8 unmapped clean file pages in the cache.
        let file = FileCacheKey::new(DeviceId::new(77), 101);
        for page_index in 0..8u64 {
            let key = PageCacheKey::new(file, page_index);
            let _ = poll_now(cache.get_or_load(key, || async {
                Ok::<_, ()>(bytes::Bytes::from(vec![0x5Au8; PAGE]))
            }))
            .expect("cache load succeeds");
        }
        assert_eq!(cache.resident_pages(), 8);

        // Drive user-memory pool into Yellow/Red pressure by allocating anonymous
        // frames in a scratch NativeSpace until `current_pressure()` leaves Green.
        let stats = user_heap_stats();
        let target_used = (stats.total_bytes * 85) / 100;
        let fill_bytes = target_used
            .saturating_sub(stats.allocated_bytes)
            .next_multiple_of(PAGE);
        let fill_space = NativeSpace::new(SwapDummyTables, PAGE as u64, 1u64 << 32);
        if fill_bytes > 0 {
            let range = helios_hal::vmm::VirtRange::new(VirtAddr::new(0x10_0000), fill_bytes);
            fill_space
                .map_region(
                    range,
                    PageFlags::READ | PageFlags::WRITE,
                    helios_hal::native::RegionKind::PrivateAnonymous,
                )
                .expect("map filler");
            for off in (0..fill_bytes).step_by(PAGE) {
                fill_space
                    .resolve_fault(VirtAddr::new(0x10_0000 + off), PageFlags::WRITE)
                    .expect("commit filler frame");
            }
        }
        assert_ne!(
            super::current_pressure(),
            PressureLevel::Green,
            "filler should push user pool into pressure"
        );

        let before_pages = cache.resident_pages();
        harness.run_policy_pass();
        assert!(
            cache.resident_pages() < before_pages,
            "SwapService::run_policy_pass must reclaim clean FilePageCache pages under pressure (before={before_pages}, after={})",
            cache.resident_pages()
        );
        assert!(
            cache.stats().evictions > 0,
            "page cache eviction counter must record pressure reclaim"
        );
        drop(fill_space);
        cache.clear();
    }
}
