//! Which instance the pages committed on a processor belong to.
//!
//! The runtime never tells its virtual-memory hooks who is asking:
//! Wasmtime's pooling allocator reserves one large range for every slot
//! at engine construction and then `mprotect`s a slot's used part when
//! an instance starts, so the reservation says nothing about ownership
//! and the commit call carries no instance either.
//!
//! The component host closes that gap by naming the owner for the
//! stretch of work it is about to do on this processor — instantiating
//! a component, or running a guest call — and every commit recorded
//! while that scope is open is attributed to it. That is enough for the
//! swap policy, which needs to answer "which pages belong to the
//! instance that has been idle longest" and "how much is this instance
//! resident".
//!
//! Concurrency contract: one cell per processor, written only by the
//! processor it belongs to and read by the swap policy from wherever it
//! runs, so the cells are relaxed atomics and never a lock. The cells
//! are a [`PerProcessor`] table, each on its own cache line in memory of
//! its processor's node, built once at boot; before it is built, and on
//! a processor that never entered a scope, the owner reads as
//! [`MemoryOwner::NONE`].

use core::sync::atomic::{AtomicU64, Ordering};

use helios_hal::cpu::ProcessorId;
use spin::Once;

use super::per_processor::PerProcessor;
use super::user::UserMemoryPool;

/// Which instance a committed page belongs to.
///
/// [`MemoryOwner::NONE`] means nothing claimed it: kernel-side
/// reservations, the runtime's own scratch mappings, and anything
/// committed outside a scope. The swap policy never evicts unowned
/// pages — it cannot tell who would take the fault.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemoryOwner(u64);

impl MemoryOwner {
    pub const NONE: Self = Self(0);

    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// Per-processor "who is committing right now" cells.
pub struct UserMemoryOwners {
    processors: Once<PerProcessor<AtomicU64>>,
}

impl UserMemoryOwners {
    pub const fn new() -> Self {
        Self {
            processors: Once::new(),
        }
    }

    /// Builds the table, one cell per processor of `pool`'s machine.
    /// Called once, right after the pool is built.
    pub fn configure_processors(&self, pool: &UserMemoryPool) {
        self.processors
            .call_once(|| PerProcessor::new(pool, |_, _| AtomicU64::new(MemoryOwner::NONE.raw())));
    }

    fn cell(&self, processor: ProcessorId) -> Option<&AtomicU64> {
        self.processors.get()?.try_get(processor)
    }

    /// The owner pages committed on `processor` are attributed to.
    pub fn current(&self, processor: ProcessorId) -> MemoryOwner {
        match self.cell(processor) {
            Some(cell) => MemoryOwner::new(cell.load(Ordering::Relaxed)),
            None => MemoryOwner::NONE,
        }
    }

    /// Names `owner` for the work about to run on `processor`, restoring
    /// the previous owner when the returned scope drops. Scopes nest: a
    /// host call that instantiates a child gets its own instance back as
    /// the owner when the child's turn ends, rather than no owner.
    pub fn enter(&self, processor: ProcessorId, owner: MemoryOwner) -> UserMemoryOwnerScope<'_> {
        let previous = match self.cell(processor) {
            Some(cell) => MemoryOwner::new(cell.swap(owner.raw(), Ordering::Relaxed)),
            None => MemoryOwner::NONE,
        };
        UserMemoryOwnerScope {
            owners: self,
            processor,
            previous,
        }
    }
}

impl Default for UserMemoryOwners {
    fn default() -> Self {
        Self::new()
    }
}

/// Restores the previous owner of a processor when it drops.
pub struct UserMemoryOwnerScope<'a> {
    owners: &'a UserMemoryOwners,
    processor: ProcessorId,
    previous: MemoryOwner,
}

impl Drop for UserMemoryOwnerScope<'_> {
    fn drop(&mut self) {
        if let Some(cell) = self.owners.cell(self.processor) {
            cell.store(self.previous.raw(), Ordering::Relaxed);
        }
    }
}

/// The kernel's owner table. Installed once at boot next to the user
/// memory pool; backends read it from their `commit` path and the
/// component host writes it around the work it runs.
static OWNERS: UserMemoryOwners = UserMemoryOwners::new();

pub fn configure_user_memory_owner_processors(pool: &UserMemoryPool) {
    OWNERS.configure_processors(pool);
}

/// The owner a page committed on `processor` right now belongs to.
pub fn current_user_memory_owner(processor: ProcessorId) -> MemoryOwner {
    OWNERS.current(processor)
}

/// Names `owner` for the work about to run on `processor`.
pub fn enter_user_memory_owner(
    processor: ProcessorId,
    owner: MemoryOwner,
) -> UserMemoryOwnerScope<'static> {
    OWNERS.enter(processor, owner)
}

/// Runs `work` on the executing processor with [`MemoryOwner::NONE`],
/// restoring the caller's owner when `work` returns.
///
/// Used around synchronous runtime allocations that belong to no single
/// guest instance — deserializing compiled Wasm modules and components into
/// shared caches, or backing pooled and plugin shared memories — so swap
/// never attributes shared code, trap tables or recycled memory to whichever
/// guest happened to trigger the allocation. Taking a synchronous closure
/// guarantees the scope cannot be held across an `.await` and migrate
/// processors.
pub fn with_unowned_user_memory<R>(work: impl FnOnce() -> R) -> R {
    let _scope = enter_user_memory_owner(helios_hal::cpu::current_processor(), MemoryOwner::NONE);
    work()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::single_node_pool;

    #[test]
    fn with_unowned_user_memory_clears_and_restores_caller_owner() {
        configure_user_memory_owner_processors(single_node_pool(1));
        let processor = helios_hal::cpu::current_processor();
        let caller = MemoryOwner::new(42);
        let _outer = enter_user_memory_owner(processor, caller);
        assert_eq!(current_user_memory_owner(processor), caller);
        let observed = with_unowned_user_memory(|| current_user_memory_owner(processor));
        assert_eq!(observed, MemoryOwner::NONE);
        assert_eq!(current_user_memory_owner(processor), caller);
    }

    #[test]
    fn scopes_nest_and_restore() {
        let owners = UserMemoryOwners::new();
        owners.configure_processors(single_node_pool(2));
        let processor = ProcessorId::new(0);
        assert_eq!(owners.current(processor), MemoryOwner::NONE);
        {
            let _outer = owners.enter(processor, MemoryOwner::new(7));
            assert_eq!(owners.current(processor), MemoryOwner::new(7));
            {
                let _inner = owners.enter(processor, MemoryOwner::new(9));
                assert_eq!(owners.current(processor), MemoryOwner::new(9));
            }
            assert_eq!(owners.current(processor), MemoryOwner::new(7));
        }
        assert_eq!(owners.current(processor), MemoryOwner::NONE);
    }

    #[test]
    fn processors_do_not_share_an_owner() {
        let owners = UserMemoryOwners::new();
        owners.configure_processors(single_node_pool(2));
        let _first = owners.enter(ProcessorId::new(0), MemoryOwner::new(1));
        assert_eq!(owners.current(ProcessorId::new(1)), MemoryOwner::NONE);
    }

    #[test]
    fn an_unsized_table_reports_no_owner() {
        let owners = UserMemoryOwners::new();
        let _scope = owners.enter(ProcessorId::new(0), MemoryOwner::new(3));
        assert_eq!(owners.current(ProcessorId::new(0)), MemoryOwner::NONE);
    }
}
