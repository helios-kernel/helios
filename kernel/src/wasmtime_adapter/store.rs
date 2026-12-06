//! Wasmtime trait implementations for `ComponentStoreData`.
//!
//! These trait impls bridge kernel-owned store state to Wasmtime's runtime
//! requirements. They live in the adapter module so that `component_runtime.rs`
//! stays free of Wasmtime imports.

extern crate alloc;

use helios_hal::cpu::Cpu;
use wasmtime::component::ResourceTableLimiter;
use wasmtime::{ResourceLimiter, Trap};

use crate::process::ComponentHandleLimitSetting;
use crate::wasmtime_adapter::component_host::{HostRuntimeState, StoreData, deliver_kill};
use crate::{
    ComponentHostNetwork, InstanceRegistry, KernelHeapHeadroom, MemoryPool, OomKillOutcome,
    ProgramOutOfMemory, RegisteredInstance, StackReserveError, Storage, UserResidency, heap_stats,
    monotonic_nanos, user_heap_stats,
};

/// What the runtime's stack-reserve callback answers for the kernel's
/// commit of the stack below a guest stack pointer.
///
/// A commit is the runtime asking for memory, so a refusal takes the
/// path a refused grow takes. A pool that cannot back the reserve asks the
/// OOM killer to cover the bytes it could not give (`condemn`, called with
/// that shortfall) and ends the guest's call with the typed
/// [`ProgramOutOfMemory`], which the program service classifies as running
/// out of memory. The guest unwinds from the libcall that asked, in
/// ordinary context, never from a fault. A stack with no room left for the
/// reserve is a stack overflow, the trap a guest that recurses past its
/// stack takes.
pub(crate) fn answer_stack_reserve(
    committed: Result<usize, StackReserveError>,
    condemn: impl FnOnce(usize),
) -> wasmtime::Result<usize> {
    match committed {
        Ok(limit) => Ok(limit),
        Err(StackReserveError::Overflow { .. }) => Err(Trap::StackOverflow.into()),
        Err(StackReserveError::OutOfMemory(shortfall)) => {
            condemn(shortfall.requested_bytes);
            Err(shortfall.into())
        }
    }
}

/// Installs the stack-reserve callback on a store whose guest runs on a
/// fiber stack of the arena.
///
/// A machine with a fiber-stack arena commits each fiber's stack ahead of
/// the guest: the runtime calls back from a guest stack-limit check that
/// falls below the stack's reserve limit and at a guest entry, so host
/// code never meets an uncommitted stack page. Only a backend with the
/// arena has one (the hosted build runs guests on ordinary thread
/// stacks), and a store there gets no callback.
///
/// `condemn` is given the store's data and the bytes the user pool could
/// not back. A store with an OOM-kill route asks the killer to cover
/// them; one without leaves the guest's own typed failure, which ends it
/// and returns its memory to the pool, as the whole answer.
pub(crate) fn install_stack_reserve<T: 'static>(
    store: &mut wasmtime::Store<T>,
    condemn: impl Fn(&T, usize) + Send + Sync + 'static,
) {
    if !crate::memory::fiber_stack_arena_installed() {
        return;
    }
    store.stack_reserve_callback(move |caller, sp| {
        answer_stack_reserve(
            crate::memory::commit_fiber_stack_reserve(sp),
            |requested_bytes| condemn(caller.data(), requested_bytes),
        )
    });
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> ResourceLimiter
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.clear_pending_memory_growth();

        // Exceeding the guest's declared maximum or the engine's static
        // linear-memory reservation must make `memory.grow` return `-1` per
        // the WebAssembly spec, never trap or invoke the OOM killer.
        if maximum.is_some_and(|maximum| desired > maximum)
            || (desired as u64) > helios_artifact::CWASM_MEMORY_RESERVATION
        {
            return Ok(false);
        }

        let growth = desired.saturating_sub(current);

        if let Some(error) = self.try_satisfy_or_kill(desired, growth) {
            return Err(error);
        }

        let delta = u64::try_from(growth).expect("memory growth delta exceeds u64");
        self.record_admitted_memory_growth(delta);
        Ok(true)
    }

    fn memory_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        // Wasmtime invokes `memory_grow_failed` both when `allow_growth_to`
        // rejects a size before calling `memory_growing` (leaving any prior
        // successful grow's `pending_memory_growth` untouched) and when the
        // backing grow fails after `memory_growing` already admitted `delta`.
        // Only the latter should roll back our accumulated accounting.
        let is_precheck_type_limit =
            alloc::format!("{error:#}").contains("memory growth exceeds memory type's limits");
        if !is_precheck_type_limit {
            self.rollback_pending_memory_growth();
        }
        tracing::debug!(
            target: "helios_kernel::wasmtime",
            ?error,
            "linear memory growth failed; returning -1 to guest"
        );
        Ok(())
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(maximum.is_none_or(|maximum| desired <= maximum))
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: Storage,
    VsockImpl: crate::ComponentVsockService,
{
    /// Decide whether `growth` extra bytes of user memory can be granted.
    ///
    /// Two pools have to answer, and they are asked for different
    /// amounts. The user pool is asked for the growth itself: that is
    /// where the guest's pages come from. The kernel heap is asked only
    /// for what the growth costs *it* — the page tables and reservation
    /// records that address the new pages
    /// ([`crate::user_mapping_kernel_heap_bytes`]), around a
    /// five-hundredth of the growth. Charging the growth itself against
    /// the kernel heap, as this did, refused grows the kernel heap was
    /// never asked to fund.
    ///
    /// On insufficient user heap or kernel reserve breach, the OOM
    /// killer is asked to mark the largest non-self victim *of the pool
    /// that ran out* for termination, and its stores are interrupted, so
    /// that instance traps with [`crate::InstanceKilled`] at its next
    /// interrupt check and frees its memory. The growing request itself still returns
    /// `ProgramOutOfMemory` — reclamation happens asynchronously and the
    /// requester retries on the next allocation attempt or surfaces the
    /// error to its caller.
    fn try_satisfy_or_kill(&self, desired: usize, growth: usize) -> Option<wasmtime::Error> {
        let user_heap = user_heap_stats();
        let heap = heap_stats();
        let headroom = KernelHeapHeadroom::of(heap, user_heap.available_bytes());
        self.try_satisfy_or_kill_with_headroom(
            user_heap,
            heap.total_bytes,
            headroom,
            desired,
            growth,
        )
    }

    fn try_satisfy_or_kill_with_headroom(
        &self,
        user_heap: crate::UserHeapStats,
        kernel_total_bytes: usize,
        headroom: KernelHeapHeadroom,
        desired: usize,
        growth: usize,
    ) -> Option<wasmtime::Error> {
        let user_available = user_heap.available_bytes();
        if user_available < growth {
            request_oom_kill(
                &self.runtime_state,
                &self.instance_registry,
                &self.cpu,
                self.instance().id(),
                MemoryPool::User,
                growth,
            );
            return Some(
                ProgramOutOfMemory {
                    requested_bytes: desired,
                    available_bytes: user_available,
                    pool_bytes: user_heap.total_bytes,
                    reserved_bytes: 0,
                }
                .into(),
            );
        }

        if let Some(shortfall) = headroom.growth_shortfall_bytes(growth) {
            request_oom_kill(
                &self.runtime_state,
                &self.instance_registry,
                &self.cpu,
                self.instance().id(),
                MemoryPool::Kernel,
                shortfall,
            );
            // Every number in this refusal describes the kernel side
            // of the grow, including the request: reporting the guest's
            // `desired` here alongside kernel-heap availability is what
            // made a refusal on this branch read as a user-pool
            // refusal. Availability spans both domains because the
            // kernel heap funds itself out of the user pool, so this
            // branch fires only when the machine itself is out.
            return Some(
                ProgramOutOfMemory {
                    requested_bytes: shortfall,
                    available_bytes: headroom.available_bytes,
                    pool_bytes: kernel_total_bytes.saturating_add(user_heap.total_bytes),
                    reserved_bytes: headroom.reserve_bytes,
                }
                .into(),
            );
        }

        None
    }

    /// Configures this store's component [`wasmtime::component::ResourceTable`]
    /// with the operator handle limit (`process.max-component-handles`) and a
    /// per-store [`ResourceTableLimiter`] that attributes table backing storage
    /// and boxed entries to this instance's kernel-heap footprint and refuses
    /// allocations that would breach [`KernelHeapHeadroom`].
    pub(crate) fn configure_resource_table(&mut self) {
        let max_handles = self
            .runtime_state
            .settings()
            .get::<ComponentHandleLimitSetting>();
        self.table.set_max_capacity(max_handles);
        let limiter = StoreResourceTableLimiter {
            runtime_state: self.runtime_state.clone(),
            instance_registry: self.instance_registry.clone(),
            instance: self.instance().clone(),
            cpu: self.cpu.clone(),
        };
        self.table.set_limiter(limiter);
    }

    /// Ask the OOM killer to cover `requested_bytes` of `pool` for this store.
    pub(crate) fn request_oom_kill_for_growth(&self, pool: MemoryPool, requested_bytes: usize) {
        request_oom_kill(
            &self.runtime_state,
            &self.instance_registry,
            &self.cpu,
            self.instance().id(),
            pool,
            requested_bytes,
        );
    }
}

/// Charges every byte owned by a store's [`wasmtime::component::ResourceTable`]
/// (slot array and boxed entries) to the owning [`RegisteredInstance`] and
/// refuses allocations that would breach the kernel-heap reserve.
struct StoreResourceTableLimiter<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: Storage,
    VsockImpl: crate::ComponentVsockService,
{
    runtime_state: HostRuntimeState<CpuImpl, Net, StorageImpl, VsockImpl>,
    instance_registry: InstanceRegistry,
    instance: RegisteredInstance,
    cpu: CpuImpl,
}

impl<CpuImpl, Net, StorageImpl, VsockImpl>
    StoreResourceTableLimiter<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn try_charge_with_headroom(&mut self, bytes: usize, headroom: KernelHeapHeadroom) -> bool {
        if let Some(shortfall) = headroom.allocation_shortfall_bytes(bytes) {
            request_oom_kill(
                &self.runtime_state,
                &self.instance_registry,
                &self.cpu,
                self.instance.id(),
                MemoryPool::Kernel,
                shortfall,
            );
            return false;
        }
        self.instance.add_kernel_heap_bytes(bytes as u64);
        true
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> ResourceTableLimiter
    for StoreResourceTableLimiter<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone + Send + 'static,
    Net: ComponentHostNetwork + 'static,
    StorageImpl: Storage + 'static,
    VsockImpl: crate::ComponentVsockService,
{
    fn try_charge(&mut self, bytes: usize) -> bool {
        let heap = heap_stats();
        let user_available = crate::memory::user_pool_available_bytes();
        if heap.total_bytes > 0 || user_available > 0 {
            let headroom = KernelHeapHeadroom::of(heap, user_available);
            return self.try_charge_with_headroom(bytes, headroom);
        }
        self.instance.add_kernel_heap_bytes(bytes as u64);
        true
    }

    fn release(&mut self, bytes: usize) {
        self.instance.sub_kernel_heap_bytes(bytes as u64);
    }
}

/// Ask the OOM killer to cover `requested_bytes` of `pool` for
/// `requester`.
///
/// The one OOM request: a refused linear-memory grow, a refused kernel
/// heap grow and any later refusal of user-pool frames (a store-held
/// buffer, a file page) all come through here, so the balloon, the
/// condemned-memory ledger and the log line behave the same for every
/// one. It takes the pieces of a store rather than the store, because a
/// stream that outlives the call that made it holds exactly these.
///
/// The killer answers against its condemned-memory ledger, so a
/// shortfall that an in-flight kill already covers condemns nothing
/// further: the requester cannot wait for the reclaim, so it takes its
/// typed failure either way and retries when it next asks for the
/// memory. Logged at warn level so post-mortem analysis can trace which
/// instance was sacrificed for which request, and which requests were
/// absorbed by a kill that had already happened.
pub(crate) fn request_oom_kill<CpuImpl, Net, StorageImpl, VsockImpl>(
    runtime_state: &HostRuntimeState<CpuImpl, Net, StorageImpl, VsockImpl>,
    instance_registry: &InstanceRegistry,
    cpu: &CpuImpl,
    requester: crate::InstanceId,
    pool: MemoryPool,
    requested_bytes: usize,
) where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: Storage,
    VsockImpl: crate::ComponentVsockService,
{
    // VIRTIO_BALLOON_F_DEFLATE_ON_OOM: memory the host is holding is
    // reclaimed before memory a program is using. The balloon task
    // does the deflating, so this only asks; the requester still
    // takes its failure and retries.
    if let Some(balloon) = runtime_state.memory_balloon() {
        balloon.request_deflate();
    }
    // Before the registry's lock, never under it: see `UserResidency`.
    let residency = user_residency();
    let decision = instance_registry.condemn_for_oom(
        requester,
        pool,
        requested_bytes as u64,
        monotonic_nanos(cpu),
        &residency,
    );
    let condemned = decision.condemned;
    match decision.outcome {
        OomKillOutcome::Condemned(victim) => {
            deliver_kill(runtime_state, victim.id);
            tracing::warn!(
                target: "helios_kernel::oom",
                requester = ?requester,
                pool = ?pool,
                requested_bytes,
                victim_id = ?victim.id,
                victim_name = %victim.name,
                victim_memory_bytes = victim.memory_bytes,
                victim_user_bytes = victim.user_bytes,
                victim_kernel_bytes = victim.kernel_bytes,
                victim_policy = ?victim.policy,
                score = victim.score,
                condemned_pending_bytes = condemned.pending_bytes,
                condemned_stale_bytes = condemned.stale_bytes,
                "OOM killer condemned victim to free memory"
            );
        }
        OomKillOutcome::AwaitingReclaim => tracing::debug!(
            target: "helios_kernel::oom",
            requester = ?requester,
            pool = ?pool,
            requested_bytes,
            condemned_pending_bytes = condemned.pending_bytes,
            condemned_stale_bytes = condemned.stale_bytes,
            "memory already condemned covers this request — requester retries instead of \
             condemning another instance"
        ),
        OomKillOutcome::NoVictim => tracing::warn!(
            target: "helios_kernel::oom",
            requester = ?requester,
            pool = ?pool,
            requested_bytes,
            condemned_pending_bytes = condemned.pending_bytes,
            condemned_stale_bytes = condemned.stale_bytes,
            "OOM killer found no eligible victim — requester takes its failure"
        ),
    }
}

/// What each instance holds of the user pool, for an OOM or kill
/// decision about to be made against the instance registry.
///
/// On bare metal every page the runtime commits for an instance comes
/// out of the installed address space, so that is what answers. Under
/// `wasmtime-host` the runtime's memories are host allocations the user
/// pool never served: no instance holds any of the pool, and no kill
/// gives any of it back.
pub(crate) fn user_residency() -> UserResidency {
    #[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
    {
        UserResidency::of_installed_address_space()
    }
    #[cfg(not(all(target_os = "none", feature = "wasmtime-bare-metal")))]
    {
        UserResidency::default()
    }
}

/// What `child` holds of the user pool right now: the same account as
/// [`user_residency`], asked for one owner, with the same answer under
/// `wasmtime-host`.
pub(crate) fn child_resident_bytes(child: &crate::ChildHandle) -> u64 {
    #[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
    {
        child.resident_bytes(crate::ResidencyVmHooks::installed())
    }
    #[cfg(not(all(target_os = "none", feature = "wasmtime-bare-metal")))]
    {
        let _ = child;
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{UserMemoryPool, install_user_memory_pool, installed_user_memory_pool};
    use crate::wasmtime_adapter::component_host::service::test_store;
    use crate::{KillReason, ProcessAuthority, SettingsAuthorityRights};
    use core::alloc::Layout;
    use helios_hal::pmm::PhysFrame;
    use wasmtime::component::ResourceTableError;

    fn ensure_user_pool() {
        const POOL_BYTES: usize = 16 * 1024 * 1024;
        if installed_user_memory_pool().is_some() {
            return;
        }
        let layout = Layout::from_size_align(POOL_BYTES, PhysFrame::SIZE).expect("pool layout");
        // SAFETY: nonzero size, leaked for the lifetime of the test process.
        let base = unsafe { alloc::alloc::alloc_zeroed(layout) } as usize;
        assert!(base != 0, "pool backing");
        install_user_memory_pool(UserMemoryPool::single_node(1, &[(base, base + POOL_BYTES)]));
    }

    #[test]
    fn resource_table_limiter_charges_and_releases_instance_kernel_heap() {
        let mut data = test_store::store_data_authorized(ProcessAuthority::empty(), |_| {});
        data.configure_resource_table();
        let instance = data.instance().clone();
        let baseline = instance.kernel_heap_bytes();

        let first = data.table.push([1u8; 256]).expect("first entry fits");
        let after_first = instance.kernel_heap_bytes();
        assert!(
            after_first >= baseline + 256,
            "boxed entry and backing slots must raise attributed kernel heap: baseline={baseline} after={after_first}"
        );

        let second = data.table.push([2u8; 256]).expect("second entry fits");
        assert_eq!(instance.kernel_heap_bytes(), after_first + 256);

        data.table.delete(second).expect("second entry deletes");
        assert_eq!(instance.kernel_heap_bytes(), after_first);
        data.table.delete(first).expect("first entry deletes");
        assert_eq!(instance.kernel_heap_bytes(), after_first - 256);

        drop(data);
        // The store charge and backing table slots both release on drop.
        assert_eq!(instance.kernel_heap_bytes(), 0);
    }

    #[test]
    fn resource_table_enforces_component_handle_limit_setting() {
        let mut authority = ProcessAuthority::empty();
        authority.grant_settings_rights(SettingsAuthorityRights::WRITE);
        let proof = authority
            .derive_write_settings_cap()
            .expect("settings write cap");

        let mut data = test_store::store_data_authorized(ProcessAuthority::empty(), |state| {
            state
                .settings()
                .set::<ComponentHandleLimitSetting>(&proof, 8);
        });
        data.configure_resource_table();

        let mut handles = alloc::vec::Vec::new();
        for i in 0..8usize {
            handles.push(data.table.push([i as u8; 64]).expect("within handle limit"));
        }
        assert!(matches!(
            data.table.push([0xffu8; 64]),
            Err(ResourceTableError::Full)
        ));
        assert_eq!(data.table.len(), 8);
    }

    #[test]
    fn resource_table_headroom_breach_refuses_and_condemns_heaviest_kernel_heap_victim() {
        let data = test_store::store_data_authorized(ProcessAuthority::empty(), |_| {});
        let victim = data.instance_registry.register("handle-hoarder", 1);
        victim.add_kernel_heap_bytes(16 * 1024 * 1024);

        let mut limiter = StoreResourceTableLimiter {
            runtime_state: data.runtime_state.clone(),
            instance_registry: data.instance_registry.clone(),
            instance: data.instance().clone(),
            cpu: data.cpu,
        };

        let exhausted = KernelHeapHeadroom {
            available_bytes: 4096,
            reserve_bytes: 8192,
        };
        assert!(!limiter.try_charge_with_headroom(1024, exhausted));
        assert_eq!(victim.pending_kill(), Some(KillReason::OutOfMemory));
    }

    #[test]
    fn memory_grow_past_declared_max_or_reservation_returns_false_without_trapping() {
        let mut data = test_store::store_data_authorized(ProcessAuthority::empty(), |_| {});
        let instance = data.instance().clone();

        // Past the guest's declared maximum: must return `Ok(false)` so
        // `memory.grow` evaluates to `-1` rather than trapping.
        let allowed = data
            .memory_growing(65_536, 3 * 65_536, Some(2 * 65_536))
            .expect("exceeding declared maximum must not trap");
        assert!(!allowed);
        assert_eq!(instance.memory_bytes(), 0);
        assert_eq!(instance.pending_kill(), None);

        // Past the engine's static reservation with no declared maximum:
        // must also return `Ok(false)` rather than trapping or invoking OOM.
        let over_reservation =
            usize::try_from(helios_artifact::CWASM_MEMORY_RESERVATION).unwrap() + 65_536;
        let allowed = data
            .memory_growing(65_536, over_reservation, None)
            .expect("exceeding static reservation must not trap");
        assert!(!allowed);
        assert_eq!(instance.memory_bytes(), 0);
        assert_eq!(instance.pending_kill(), None);
    }

    #[test]
    fn memory_grow_failed_returns_ok_and_rolls_back_only_admitted_growth() {
        ensure_user_pool();
        let mut data = test_store::store_data_authorized(ProcessAuthority::empty(), |_| {});
        let instance = data.instance().clone();

        // First growth succeeds and stays accounted.
        assert!(
            data.memory_growing(0, 65_536, None)
                .expect("first grow admitted")
        );
        assert_eq!(instance.memory_bytes(), 65_536);

        // Wasmtime's pre-check type-limit rejection calls `memory_grow_failed`
        // without calling `memory_growing`; it must return `Ok(())` (so
        // `memory.grow` yields `-1`) and must not roll back the earlier grow.
        data.memory_grow_failed(wasmtime::format_err!(
            "memory growth exceeds memory type's limits"
        ))
        .expect("type-limit grow failure must not trap");
        assert_eq!(instance.memory_bytes(), 65_536);

        // A backing grow failure after `memory_growing` admitted `+128 KiB`
        // must return `Ok(())` and roll back only that pending delta.
        assert!(
            data.memory_growing(65_536, 3 * 65_536, None)
                .expect("second grow admitted")
        );
        assert_eq!(instance.memory_bytes(), 3 * 65_536);
        data.memory_grow_failed(wasmtime::format_err!("Memory maximum size exceeded"))
            .expect("reservation grow failure must not trap");
        assert_eq!(instance.memory_bytes(), 65_536);
    }

    #[test]
    fn memory_grow_kills_only_on_user_pool_or_kernel_reserve_exhaustion() {
        let data = test_store::store_data_authorized(ProcessAuthority::empty(), |_| {});
        let victim = data.instance_registry.register("memory-hoarder", 1);
        victim.set_memory_bytes(64 * 1024 * 1024);

        let plenty_user = crate::UserHeapStats {
            total_bytes: 256 * 1024 * 1024,
            allocated_bytes: 16 * 1024 * 1024,
        };
        let plenty_headroom = KernelHeapHeadroom {
            available_bytes: 64 * 1024 * 1024,
            reserve_bytes: 1024 * 1024,
        };
        assert!(
            data.try_satisfy_or_kill_with_headroom(
                plenty_user,
                64 * 1024 * 1024,
                plenty_headroom,
                65_536,
                65_536,
            )
            .is_none()
        );
        assert_eq!(victim.pending_kill(), None);

        // User-pool exhaustion surfaces `ProgramOutOfMemory` (trapping the
        // requester) and condemns the victim.
        let exhausted_user = crate::UserHeapStats {
            total_bytes: 256 * 1024 * 1024,
            allocated_bytes: 256 * 1024 * 1024,
        };
        let user_err = data
            .try_satisfy_or_kill_with_headroom(
                exhausted_user,
                64 * 1024 * 1024,
                plenty_headroom,
                131_072,
                65_536,
            )
            .expect("user pool exhaustion must fail");
        assert!(user_err.downcast_ref::<ProgramOutOfMemory>().is_some());

        // Kernel-reserve breach also surfaces `ProgramOutOfMemory` and condemns
        // a kernel-heap victim.
        let kernel_victim = data.instance_registry.register("kernel-hoarder", 2);
        kernel_victim.add_kernel_heap_bytes(32 * 1024 * 1024);
        let tight_user = crate::UserHeapStats {
            total_bytes: 65_536,
            allocated_bytes: 0,
        };
        let exhausted_headroom = KernelHeapHeadroom {
            available_bytes: 65_536,
            reserve_bytes: 128 * 1024,
        };
        let kernel_err = data
            .try_satisfy_or_kill_with_headroom(
                tight_user,
                65_536,
                exhausted_headroom,
                65_536,
                65_536,
            )
            .expect("kernel reserve breach must fail");
        assert!(kernel_err.downcast_ref::<ProgramOutOfMemory>().is_some());
        assert_eq!(kernel_victim.pending_kill(), Some(KillReason::OutOfMemory));
    }

    #[test]
    fn multi_memory_instance_sums_both_memories_and_counts_shared_memory_once() {
        ensure_user_pool();
        let engine = crate::wasmtime_adapter::engine::build_component_engine_for_platform(
            &crate::test_support::TestCpu::without_entropy(),
        )
        .expect("component engine builds");
        let data = test_store::store_data_authorized(ProcessAuthority::empty(), |_| {});
        let instance = data.instance().clone();
        let mut store = wasmtime::Store::new(&engine, data);
        store.limiter(|state| state);

        // Two independent linear memories in the same instance.
        let mem0 = wasmtime::Memory::new(
            &mut store,
            wasmtime::MemoryType::new(2, Some(8)).expect("valid mem0 type"),
        )
        .expect("first memory allocates");
        let mem1 = wasmtime::Memory::new(
            &mut store,
            wasmtime::MemoryType::new(1, Some(4)).expect("valid mem1 type"),
        )
        .expect("second memory allocates");
        assert_eq!(instance.memory_bytes(), 3 * 65_536);

        // Growing mem0 adds +2 pages; growing the smaller mem1 adds +1 page
        // without overwriting mem0's 4 pages.
        assert_eq!(mem0.grow(&mut store, 2).expect("mem0 grows"), 2);
        assert_eq!(instance.memory_bytes(), 5 * 65_536);
        assert_eq!(mem1.grow(&mut store, 1).expect("mem1 grows"), 1);
        assert_eq!(instance.memory_bytes(), 6 * 65_536);

        // Growing mem1 past its declared max (4 pages) fails without trapping
        // as `ProgramOutOfMemory` and leaves the sum untouched.
        let grow_err = mem1
            .grow(&mut store, 3)
            .expect_err("exceeding mem1 max must fail");
        assert!(
            grow_err.downcast_ref::<ProgramOutOfMemory>().is_none(),
            "declared-maximum refusal must not surface ProgramOutOfMemory: {grow_err:#}"
        );
        assert_eq!(instance.memory_bytes(), 6 * 65_536);

        // A shared memory imported across threads is charged once via
        // `charge_linear_memory`.
        let shared = wasmtime::SharedMemory::new(
            &engine,
            wasmtime::MemoryType::shared(4, 4).expect("valid shared memory type"),
        )
        .expect("shared memory allocates");
        let shared_charge = instance.charge_linear_memory(shared.data_size() as u64);
        assert_eq!(instance.memory_bytes(), 6 * 65_536 + 4 * 65_536);

        drop(shared_charge);
        assert_eq!(instance.memory_bytes(), 6 * 65_536);
        drop(store);
        assert_eq!(instance.memory_bytes(), 0);
    }
}
