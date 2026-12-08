//! The hook table, generated once for every backend.
//!
//! The kernel is not generic over the address space: there is exactly one
//! per machine, chosen at link time, and the consumers that need it (the
//! swap service, [`GuestResidency`](super::GuestResidency), the
//! backend's page-fault entry) hold no value of its type. The table is
//! therefore a `&'static` of plain function items, which puts no vtable on
//! the fault path, and a backend names its address space once instead of
//! writing the forwarding glue.

extern crate alloc;

use alloc::vec::Vec;

use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, DetachedPage, PageFlags, PutBackError, SwapToken, VirtAddr,
    VirtRange,
};

use super::{CommittedPageVisitor, OrphanedTokenVisitor, PageFill, SwapVmHooks};

/// An address space a backend installed at boot and the kernel can reach
/// without holding a value of it.
pub trait InstalledAddressSpace: AddressSpace + 'static {
    /// The machine's one address space.
    ///
    /// Called from trap context for [`AddressSpace::swapped_token`], so it
    /// must be a load of an already-initialised static and nothing more.
    fn installed() -> &'static Self;

    /// Decommits every committed subrange overlapping `range` within a live
    /// reservation, leaving uncommitted pages uncommitted.
    fn decommit_committed_subranges(&self, range: VirtRange) -> Result<(), AddressSpaceError>;

    /// Makes every page in `range` accessible with `flags`, re-protecting
    /// already-committed subranges and committing uncommitted ones.
    fn ensure_accessible_subranges(
        &self,
        range: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError>;

    /// Makes every page in `range` accessible with `flags`, re-protecting
    /// already-committed subranges and populating uncommitted ones with
    /// demand-zero leaf markers that allocate private zeroed frames on first
    /// access.
    fn ensure_demand_zero_subranges(
        &self,
        range: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError>;
}

/// The hook table for `S`, whose forwarders reach it through
/// [`InstalledAddressSpace::installed`].
///
/// `now_ticks` is the platform's monotonic tick counter, the one
/// `Cpu::now` reads: it is not the address space's, but the table is how
/// the fault entry, which holds no `Cpu`, reaches it.
pub const fn swap_vm_hooks<S: InstalledAddressSpace>(now_ticks: fn() -> u64) -> SwapVmHooks {
    SwapVmHooks {
        detach_pages: detach_pages::<S>,
        put_back_page: put_back_page::<S>,
        free_detached_page: free_detached_page::<S>,
        swap_in_page: swap_in_page::<S>,
        swapped_token: swapped_token::<S>,
        scan_committed_pages: scan_committed_pages::<S>,
        owned_resident_bytes: owned_resident_bytes::<S>,
        drain_orphaned_swap_tokens: drain_orphaned_swap_tokens::<S>,
        now_ticks,
    }
}

fn detach_pages<S: InstalledAddressSpace>(
    requests: &[(VirtAddr, SwapToken)],
    out: &mut Vec<Result<DetachedPage, AddressSpaceError>>,
) {
    S::installed().detach_pages(requests, out);
}

fn put_back_page<S: InstalledAddressSpace>(page: DetachedPage) -> Result<(), PutBackError> {
    S::installed().put_back_page(page)
}

fn free_detached_page<S: InstalledAddressSpace>(page: DetachedPage) {
    S::installed().free_detached_page(page);
}

fn swap_in_page<S: InstalledAddressSpace>(
    addr: VirtAddr,
    expected: SwapToken,
    context: *mut (),
    fill: PageFill,
) -> Result<(), AddressSpaceError> {
    S::installed().swap_in_page(addr, expected, |page| fill(context, page))
}

fn swapped_token<S: InstalledAddressSpace>(addr: VirtAddr) -> Option<SwapToken> {
    S::installed().swapped_token(addr)
}

/// The visitor takes the caller's state as an opaque pointer and a plain
/// function, because a function pointer cannot be generic over a closure;
/// the closure is built here, around the pointer, where the address space
/// can take it.
fn scan_committed_pages<S: InstalledAddressSpace>(
    owner: u64,
    context: *mut (),
    visit: CommittedPageVisitor,
) -> usize {
    S::installed().scan_committed_pages(owner, |addr, flags, age| visit(context, addr, flags, age))
}

fn owned_resident_bytes<S: InstalledAddressSpace>(owner: u64) -> u64 {
    S::installed().owned_resident_bytes(owner)
}

fn drain_orphaned_swap_tokens<S: InstalledAddressSpace>(
    context: *mut (),
    visit: OrphanedTokenVisitor,
) -> usize {
    S::installed().drain_orphaned_swap_tokens(|token| visit(context, token))
}
