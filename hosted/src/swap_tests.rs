//! Swap on the hosted backend, end to end against a real address space.
//!
//! These drive `HostedAddressSpace` and `FileSwapBackend` directly:
//! `mmap`/`mprotect` really change, the swap file really holds the
//! bytes, and a page that comes back is checked by reading it. What they
//! deliberately do not do is measure anything — `hosted` sits on the
//! host page cache and is not evidence about swap on a real target.

use std::path::Path;
use std::sync::OnceLock;

use helios_hal::cpu::ProcessorId;
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, PageAge, PageFlags, SwapBackend, SwapToken, Translation,
    VirtAddr, VirtRange,
};
use helios_kernel::{
    MemoryOwner, UserMemoryPool, configure_user_memory_owner_processors, enter_user_memory_owner,
    install_user_memory_pool,
};

use crate::swap::FileSwapBackend;
use crate::vmm::HostedAddressSpace;

const PAGE: usize = 4096;

/// The machine these tests run on: one processor, the owner table that
/// attributes commits to it, and the user pool the shared swap core takes
/// its frames from and the owner table is carved out of.
///
/// The pool is process-global and installed once, so the first test in a
/// process builds it and the rest share it. Any test that swaps a page
/// out, wherever it lives, runs on this machine.
pub(crate) fn machine() {
    static POOL: OnceLock<&'static UserMemoryPool> = OnceLock::new();
    crate::cpu::set_current_processor(ProcessorId::new(0));
    let pool =
        POOL.get_or_init(|| install_user_memory_pool(crate::test_pool::single_node_machine(1)));
    configure_user_memory_owner_processors(pool);
}

fn block_on<F: Future>(future: F) -> F::Output {
    futures_lite::future::block_on(future)
}

fn swap_file(name: &str) -> FileSwapBackend {
    let path = std::env::temp_dir().join(format!(
        "helios-hosted-swap-{}-{name}.bin",
        std::process::id()
    ));
    FileSwapBackend::create(Path::new(&path), 1 << 20).expect("swap file")
}

fn token(raw: u32) -> SwapToken {
    SwapToken::new(raw).expect("non-zero token")
}

fn fill(range: VirtRange, seed: u8) {
    let bytes = range.start.raw() as *mut u8;
    for index in 0..range.byte_len {
        // SAFETY: `index < range.byte_len`, and callers pass a committed
        // read-write range of `range.byte_len` bytes.
        let ptr = unsafe { bytes.add(index) };
        // SAFETY: `ptr` points to a committed, writable byte inside `range`.
        unsafe { ptr.write_volatile(seed.wrapping_add(index as u8)) };
    }
}

fn check(range: VirtRange, seed: u8) {
    let bytes = range.start.raw() as *const u8;
    for index in 0..range.byte_len {
        // SAFETY: `index < range.byte_len`, and callers pass a committed
        // readable range of `range.byte_len` bytes.
        let ptr = unsafe { bytes.add(index) };
        // SAFETY: `ptr` points to a committed, readable byte inside `range`.
        let actual = unsafe { ptr.read_volatile() };
        assert_eq!(
            actual,
            seed.wrapping_add(index as u8),
            "byte {index} of {:#x} came back wrong",
            range.start.raw()
        );
    }
}

/// One processor, one owner scope: the whole point of the scope is that
/// what it commits is attributable afterwards.
fn commit_owned(address_space: &HostedAddressSpace, range: VirtRange, owner: MemoryOwner) {
    let _scope = enter_user_memory_owner(helios_hal::cpu::ProcessorId::new(0), owner);
    address_space
        .commit(range, PageFlags::READ | PageFlags::WRITE)
        .expect("commit");
}

fn swap_out_one(
    address_space: &HostedAddressSpace,
    addr: VirtAddr,
    tok: SwapToken,
) -> Result<(PageFlags, Vec<u8>), AddressSpaceError> {
    let mut out = Vec::new();
    address_space.detach_pages(&[(addr, tok)], &mut out);
    assert_eq!(out.len(), 1);
    let detached = out.pop().unwrap()?;
    let flags = detached.flags();
    let bytes = detached.bytes().to_vec();
    address_space.free_detached_page(detached);
    Ok((flags, bytes))
}

#[test]
fn a_swapped_page_comes_back_with_its_bytes_and_its_flags() {
    machine();
    let address_space = HostedAddressSpace::new();
    let backend = swap_file("round-trip");
    let range = address_space.reserve(PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(1));
    fill(range, 0x40);

    let (flags, page) = swap_out_one(&address_space, range.start, token(1)).expect("swap out");
    assert_eq!(flags, PageFlags::READ | PageFlags::WRITE);
    assert_eq!(
        address_space.translate(range.start),
        Translation::Reserved,
        "a swapped page must no longer read as committed"
    );
    assert_eq!(address_space.swapped_token(range.start), Some(token(1)));

    let mut staged = backend.buffer(PAGE).expect("staging buffer");
    staged.copy_from_slice(&page);
    let (stored, _staged) = block_on(backend.swap_out(staged)).expect("backend swap out");
    let restored = backend.buffer(PAGE).expect("staging buffer");
    let ((), restored) = block_on(backend.swap_in(stored, restored)).expect("backend swap in");

    address_space
        .swap_in_page(range.start, token(1), |dst| dst.copy_from_slice(&restored))
        .expect("swap in");
    check(range, 0x40);
    match address_space.translate(range.start) {
        Translation::Committed { flags, .. } => {
            assert_eq!(flags, PageFlags::READ | PageFlags::WRITE)
        }
        other => panic!("expected the page back committed, got {other:?}"),
    }
    address_space.release(range).expect("release");
}

#[test]
fn protecting_a_range_with_a_swapped_page_keeps_its_bytes_and_applies_the_flags() {
    machine();
    let address_space = HostedAddressSpace::new();
    let backend = swap_file("protect-over-swapped");
    let range = address_space.reserve(3 * PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(6));
    fill(range, 0x70);

    let middle = VirtAddr::new(range.start.raw() + PAGE);
    let (_, page) =
        swap_out_one(&address_space, middle, token(51)).expect("swap out the middle page");
    let mut staged = backend.buffer(PAGE).expect("staging buffer");
    staged.copy_from_slice(&page);
    let (stored, staged) = block_on(backend.swap_out(staged)).expect("backend swap out");

    address_space
        .protect(range, PageFlags::READ)
        .expect("a swapped page is committed, so protect reaches it");
    assert_eq!(
        address_space.swapped_token(middle),
        Some(token(51)),
        "a protect leaves the page swapped out"
    );

    let ((), restored) = block_on(backend.swap_in(stored, staged)).expect("backend swap in");
    assert_eq!(
        address_space.swap_in_page(middle, token(51), |dst| dst.copy_from_slice(&restored)),
        Ok(())
    );
    check(range, 0x70);
    match address_space.translate(middle) {
        Translation::Committed { flags, .. } => assert_eq!(
            flags,
            PageFlags::READ,
            "the page comes back with the flags the protect asked for"
        ),
        other => panic!("expected the page back committed, got {other:?}"),
    }
    address_space.release(range).expect("release");
}

#[test]
fn a_swapped_page_is_still_writable_after_it_comes_back() {
    machine();
    let address_space = HostedAddressSpace::new();
    let range = address_space.reserve(PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(2));
    fill(range, 0x11);

    let (_, page) = swap_out_one(&address_space, range.start, token(2)).expect("swap out");
    address_space
        .swap_in_page(range.start, token(2), |dst| dst.copy_from_slice(&page))
        .expect("swap in");

    fill(range, 0x99);
    check(range, 0x99);
    address_space.release(range).expect("release");
}

#[test]
fn only_the_owner_s_pages_are_offered_to_a_pass() {
    machine();
    let address_space = HostedAddressSpace::new();
    let mine = address_space.reserve(2 * PAGE).expect("reserve");
    let theirs = address_space.reserve(PAGE).expect("reserve");
    commit_owned(&address_space, mine, MemoryOwner::new(7));
    commit_owned(&address_space, theirs, MemoryOwner::new(8));

    assert_eq!(address_space.owned_resident_bytes(7), 2 * PAGE as u64);
    assert_eq!(address_space.owned_resident_bytes(8), PAGE as u64);

    let mut seen = Vec::new();
    address_space.scan_committed_pages(7, |addr, _flags, _age| {
        seen.push(addr);
        true
    });
    assert_eq!(
        seen,
        [mine.start, VirtAddr::new(mine.start.raw() + PAGE)],
        "a pass must be offered exactly the owner's pages"
    );

    address_space.release(mine).expect("release");
    address_space.release(theirs).expect("release");
}

#[test]
fn a_pass_that_says_stop_stops_the_scan() {
    machine();
    let address_space = HostedAddressSpace::new();
    let range = address_space.reserve(4 * PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(9));

    let mut seen = 0_usize;
    address_space.scan_committed_pages(9, |_addr, _flags, _age| {
        seen += 1;
        seen < 2
    });
    assert_eq!(seen, 2, "the scan must stop when the pass says so");
    address_space.release(range).expect("release");
}

/// The host kernel does not show a process its access flags, so hosted
/// reports every page hot and an aging pass frees nothing here. That is
/// the honest answer, and it is what makes the OOM killer the next step
/// on this backend.
#[test]
fn hosted_reports_every_page_hot_because_it_cannot_measure_age() {
    machine();
    let address_space = HostedAddressSpace::new();
    let range = address_space.reserve(2 * PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(11));

    let mut ages = Vec::new();
    address_space.scan_committed_pages(11, |_addr, _flags, age| {
        ages.push(age);
        true
    });
    assert_eq!(ages, [PageAge::Hot, PageAge::Hot]);
    address_space.release(range).expect("release");
}

#[test]
fn releasing_a_reservation_surrenders_the_tokens_it_still_held() {
    machine();
    let address_space = HostedAddressSpace::new();
    let range = address_space.reserve(2 * PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(3));

    let _ = swap_out_one(&address_space, range.start, token(21)).expect("first page out");
    let _ = swap_out_one(
        &address_space,
        VirtAddr::new(range.start.raw() + PAGE),
        token(22),
    )
    .expect("second page out");

    address_space.release(range).expect("release");

    let mut orphaned = Vec::new();
    let count = address_space.drain_orphaned_swap_tokens(|token| orphaned.push(token));
    assert_eq!(count, 2);
    orphaned.sort();
    assert_eq!(
        orphaned,
        [token(21), token(22)],
        "an instance's death must surrender every token it held"
    );
    assert_eq!(
        address_space.drain_orphaned_swap_tokens(|_| {}),
        0,
        "draining twice must not hand the same token out again"
    );
}

#[test]
fn decommitting_a_range_surrenders_the_tokens_inside_it() {
    machine();
    let address_space = HostedAddressSpace::new();
    let range = address_space.reserve(2 * PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(4));
    let _ = swap_out_one(&address_space, range.start, token(31)).expect("page out");

    let live = VirtRange::new(VirtAddr::new(range.start.raw() + PAGE), PAGE);
    address_space
        .decommit(live)
        .expect("decommit the live page");
    assert_eq!(
        address_space.drain_orphaned_swap_tokens(|_| {}),
        0,
        "decommitting elsewhere must not disturb a swapped page"
    );

    address_space.release(range).expect("release");
    let mut orphaned = Vec::new();
    address_space.drain_orphaned_swap_tokens(|token| orphaned.push(token));
    assert_eq!(orphaned, [token(31)]);
}

#[test]
fn decommitting_a_range_with_a_swapped_page_in_the_middle_surrenders_its_token() {
    machine();
    let address_space = HostedAddressSpace::new();
    let range = address_space.reserve(3 * PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(7));
    let _ = swap_out_one(
        &address_space,
        VirtAddr::new(range.start.raw() + PAGE),
        token(61),
    )
    .expect("page out");

    address_space
        .decommit(range)
        .expect("a swapped page is committed, so decommit reaches it");
    let mut orphaned = Vec::new();
    address_space.drain_orphaned_swap_tokens(|token| orphaned.push(token));
    assert_eq!(orphaned, [token(61)]);
    address_space.release(range).expect("release");
}

#[test]
fn committing_over_a_swapped_page_surrenders_its_token() {
    machine();
    let address_space = HostedAddressSpace::new();
    let range = address_space.reserve(PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(5));
    let _ = swap_out_one(&address_space, range.start, token(41)).expect("page out");

    commit_owned(&address_space, range, MemoryOwner::new(5));
    let mut orphaned = Vec::new();
    address_space.drain_orphaned_swap_tokens(|token| orphaned.push(token));
    assert_eq!(
        orphaned,
        [token(41)],
        "fresh anonymous memory over a swapped page must release its extent"
    );
    address_space.release(range).expect("release");
}

#[test]
fn swapping_a_page_that_is_not_committed_is_refused() {
    machine();
    let address_space = HostedAddressSpace::new();
    let range = address_space.reserve(PAGE).expect("reserve");
    assert!(
        swap_out_one(&address_space, range.start, token(51)).is_err(),
        "a reserved-but-uncommitted page has nothing to write out"
    );
    address_space.release(range).expect("release");
}

#[test]
fn a_swap_in_with_a_stale_token_is_refused_without_touching_the_entry() {
    machine();
    let address_space = HostedAddressSpace::new();
    let range = address_space.reserve(PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(6));
    let _ = swap_out_one(&address_space, range.start, token(61)).expect("swap out");
    let before = helios_kernel::user_heap_stats().allocated_bytes;
    assert_eq!(
        address_space.swap_in_page(range.start, token(62), |dst| dst.fill(0xAA)),
        Err(AddressSpaceError::SwapTokenChanged)
    );
    assert_eq!(address_space.swapped_token(range.start), Some(token(61)));
    assert_eq!(helios_kernel::user_heap_stats().allocated_bytes, before);
    address_space.release(range).expect("release");
}

/// The shared core takes its frame from the user pool on the way out (the
/// host page is copied into it, then read) and again on the way back, and
/// gives each back; a page that goes out and returns must leave the pool
/// as it found it, or every cycle would leak a frame.
#[test]
fn a_swap_cycle_leaves_the_user_pool_as_it_found_it() {
    machine();
    let address_space = HostedAddressSpace::new();
    let range = address_space.reserve(PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(12));
    fill(range, 0x21);
    let before = helios_kernel::user_heap_stats().allocated_bytes;

    let (_, page) = swap_out_one(&address_space, range.start, token(71)).expect("swap out");
    address_space
        .swap_in_page(range.start, token(71), |dst| dst.copy_from_slice(&page))
        .expect("swap in");

    assert_eq!(helios_kernel::user_heap_stats().allocated_bytes, before);
    check(range, 0x21);
    address_space.release(range).expect("release");
}

#[test]
fn batch_detach_and_put_back_restores_pages_without_leaking_pool_frames() {
    machine();
    let address_space = HostedAddressSpace::new();
    let range = address_space.reserve(3 * PAGE).expect("reserve");
    commit_owned(&address_space, range, MemoryOwner::new(13));
    fill(range, 0x55);
    let before = helios_kernel::user_heap_stats().allocated_bytes;

    let requests: Vec<(VirtAddr, SwapToken)> = (0..3)
        .map(|i| {
            (
                VirtAddr::new(range.start.raw() + i * PAGE),
                token(80 + i as u32),
            )
        })
        .collect();
    let mut outcomes = Vec::new();
    address_space.detach_pages(&requests, &mut outcomes);
    assert_eq!(
        helios_kernel::user_heap_stats().allocated_bytes,
        before + 3 * PAGE
    );

    for outcome in outcomes {
        let detached = outcome.expect("detach");
        address_space.put_back_page(detached).expect("put back");
    }
    assert_eq!(helios_kernel::user_heap_stats().allocated_bytes, before);
    check(range, 0x55);
    address_space.release(range).expect("release");
}
