//! Kernel-side memory management.
//!
//! `irq_safe` carries the lock every allocator here is built on: an
//! interrupt handler allocates, so the lock that guards an allocator
//! has to mask interrupts while it is held.
//! `compressed` is the compressed page pool, the in-memory tier a page
//! goes to before a disk.
//! `fiber_stack` owns the arena the runtime's async stacks are committed
//! out of ahead of the guest.
//! `per_processor` carves one block per processor out of memory of the
//! node the processor is on. `user` carries the per-program user-memory pool used by Wasmtime
//! linear memories, one buddy pool per NUMA node. `frame_slab` is the
//! per-(processor, node) frame cache that backs it. `entropy` owns the boot-seeded root DRBG and the
//! per-instance pools derived from it. `reservations` is the AddressSpace
//! reservation/committed-region bookkeeping shared by every backend,
//! `residency` reads from it how much of the user pool each instance
//! holds, `mapping_cost` says what mapping user address space costs the kernel
//! heap that describes it, and `policy` states — once, for every
//! backend — how the boot memory map is divided between the two
//! domains.

mod balloon;
mod compressed;
mod cow;
mod entropy;
mod fiber_stack;
mod frame_pool;
mod frame_slab;
mod irq_safe;
mod locality;
mod mapping_cost;
mod native_pages;
mod owner;
mod page_cache;
mod paged;
mod per_processor;
mod policy;
mod reported;
mod reservations;
mod residency;
mod swap;
mod user;

pub use balloon::{BalloonHandle, BalloonStats, FREE_PAGE_REPORT_INTERVAL, install_memory_balloon};
pub use compressed::{
    COMPRESSED_PAGE_BYTES, CompressRefusal, CompressedPage, CompressedPool, CompressedPoolError,
    CompressedPoolStats, DEFAULT_COMPRESSION_LEVEL, DEFAULT_POOL_PERCENT, INCOMPRESSIBLE_BYTES,
};
pub use cow::{CowImageTable, WriteFaultAction};
pub use entropy::{
    ENTROPY_RESEED_INTERVAL, EntropyPool, EntropySources, HardwareEntropySource,
    NoCryptographicEntropy, NoEntropyDevice, ROOT_ENTROPY_MATERIAL_BYTES, RandomBytesLimitSetting,
    RootEntropy, RootEntropyHandle, install_entropy_device, seed_root_entropy,
};
#[cfg(feature = "wasmtime-runtime")]
pub(crate) use fiber_stack::fiber_stack_arena_installed;
pub use fiber_stack::{
    AllocationTagHooks, FIBER_STACK_GUARD_BYTES, FiberStack, FiberStackArenaStats, FiberStackError,
    FiberStackVmHooks, StackFault, StackReserveError, claim_fiber_stack, classify_stack_fault,
    commit_fiber_stack_reserve, fiber_stack_arena_stats, fiber_stack_reserve_commits_on,
    install_fiber_stack_arena, install_fiber_stack_hooks,
};
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub(crate) use fiber_stack::{fiber_parking, parked_fibers};
pub(crate) use irq_safe::IrqSafeMutex;
pub use locality::{Locality, NodeRun};
pub use mapping_cost::user_mapping_kernel_heap_bytes;
pub use native_pages::{
    ActiveSliceGuard, ActiveSliceTracker, CrossProcessorBarrier, NativePage, NativePages,
    NativeSlice, NativeSpace, SharedPageObject, UserTranslation, WeakSharedPageObject,
};
pub use owner::{
    MemoryOwner, UserMemoryOwnerScope, UserMemoryOwners, configure_user_memory_owner_processors,
    current_user_memory_owner, enter_user_memory_owner, with_unowned_user_memory,
};
pub use page_cache::{
    FileCacheKey, FilePageCache, FilePageCacheStats, PageCacheError, PageCacheKey, ReclaimReport,
};
pub use paged::{DetachedPages, FrameReservation, FrameShortage, PagedBytes};
pub use per_processor::{LocalMemory, LocalSlice, NodeLocalArena, NodeMemory, PerProcessor};
pub use policy::{
    BootMemoryPlan, BootRegionSplitter, KERNEL_HEAP_BOOTSTRAP_BYTES,
    KERNEL_HEAP_GROWTH_CHUNK_BYTES, KERNEL_HEAP_MAX_BOOT_FRACTION, KERNEL_HEAP_MIN_RESERVE_BYTES,
    KERNEL_HEAP_RESERVE_FRACTION, RegionShares, TASK_ARENA_FRACTION, TASK_ARENA_MIN_BYTES,
    USER_POOL_MIN_REGION_BYTES, kernel_reserve_for, task_arena_bytes_for,
};
pub use reservations::{
    AccessibilityPlan, CommittedRegion, CommittedRemoval, CowMapReplaced, Decommitted,
    ReleasedReservation, ReservationLookup, ReservationTracker, Substituted, SwapEntry, VaCursor,
    ranges_outside, validate_range,
};
pub use residency::{ResidencyVmHooks, UserResidency, install_residency_hooks, residency_vm_hooks};
#[cfg(all(test, feature = "linux"))]
pub(crate) use swap::native_test_harness::NativeSwapTestHarness;
#[cfg(test)]
pub(crate) use swap::test_pool;
pub use swap::{
    AGE_BATCH_PAGES, GuestResidency, IDLE_SWAP_AFTER, InstalledAddressSpace, NativeSpaceRegistry,
    RegisteredNativeSpace, SWAP_BATCH_BYTES, SWAP_TICK, SwapDisabled, SwapDiskPort, SwapDiskStats,
    SwapFaultError, SwapFaultIn, SwapFaultSource, SwapFaultStats, SwapHandle, SwapLeafFormat,
    SwapPolicy, SwapPolicyError, SwapSpace, SwapStats, SwapStoreStats, SwapVmHooks, SwapZeroStats,
    disable_swap, install_swap, install_swap_hooks, installed_swap_handle, installed_swap_hooks,
    swap_vm_hooks, swapped_token,
};
#[cfg(test)]
pub(crate) use swap::{GUEST_SWAP_PAGE, GuestSwap};
pub use user::{
    HibernateReservation, MemoryNodeStats, UserHeapStats, UserMemoryPool, UserPoolChunks,
    allocate_user_frame_uninit_on, allocate_user_frame_uninit_on_node, allocate_user_frame_zeroed,
    allocate_user_frame_zeroed_on, allocate_user_run_zeroed_on, deallocate_user_frame,
    deallocate_user_frame_on, deallocate_user_run_on, install_user_memory_pool,
    largest_servable_user_bytes, locality, user_frame_node, user_heap_stats, user_node_stats,
};
pub(crate) use user::{
    installed_user_memory_pool, lend_user_memory_to_kernel_heap_in, release_processor_frames,
    try_user_node_stats, user_memory_pool, user_pool_available_bytes,
};
