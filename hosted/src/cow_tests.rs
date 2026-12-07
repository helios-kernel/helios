//! Copy-on-write memory image lifecycle, signal-fault break, residency
//! accounting, and concurrent fault tests for [`HostedAddressSpace`].

use std::sync::{Arc, Barrier};

use helios_hal::cpu::ProcessorId;
use helios_hal::device::DmaPlacement;
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, PageFlags, SwapToken, Translation, VirtAddr, VirtRange,
};
use helios_kernel::{
    MemoryOwner, WriteFaultAction, configure_user_memory_owner_processors, enter_user_memory_owner,
};

use crate::vmm::HostedAddressSpace;

const PAGE: usize = PhysFrame::SIZE;
const RW: PageFlags = PageFlags::READ.union(PageFlags::WRITE);

fn translated_frame(space: &HostedAddressSpace, addr: VirtAddr) -> usize {
    match space.translate(addr) {
        Translation::Committed { frame, .. } => frame.phys_addr(),
        other => panic!("expected committed translation at {addr:?}, got {other:?}"),
    }
}

fn read_byte(addr: VirtAddr, offset: usize) -> u8 {
    let ptr = (addr.raw() + offset) as *const u8;
    // SAFETY: tests only call `read_byte` on committed readable pages.
    unsafe { ptr.read_volatile() }
}

fn write_byte(addr: VirtAddr, offset: usize, value: u8) {
    let ptr = (addr.raw() + offset) as *mut u8;
    // SAFETY: tests only call `write_byte` on committed writable (or writable
    // CoW) pages owned by the test's `HostedAddressSpace`.
    unsafe { ptr.write_volatile(value) };
}

fn page_slice(addr: VirtAddr) -> &'static [u8] {
    // SAFETY: tests only call `page_slice` on a live committed 4 KiB page.
    unsafe { core::slice::from_raw_parts(addr.raw() as *const u8, PAGE) }
}

#[test]
fn cow_image_shares_read_only_and_breaks_single_page_on_hardware_write_fault() {
    configure_user_memory_owner_processors(crate::test_pool::single_node_pool(1));
    let space = HostedAddressSpace::new();
    let owner = MemoryOwner::new(41);
    let _scope = enter_user_memory_owner(ProcessorId::new(0), owner);

    let mut data = vec![0u8; 2 * PAGE];
    data[0] = 0x11;
    data[PAGE - 1] = 0x22;
    data[PAGE] = 0x33;
    data[2 * PAGE - 1] = 0x44;

    let image = space.create_cow_image(&data).expect("create_cow_image");
    assert_eq!(space.live_cow_image_count(), 1);
    assert_eq!(space.retained_cow_image_count(), 1);

    let slot_a = space.reserve(4 * PAGE).expect("reserve slot A");
    let slot_b = space.reserve(4 * PAGE).expect("reserve slot B");
    let map_a = VirtRange::new(slot_a.start, 2 * PAGE);
    let map_b = VirtRange::new(slot_b.start, 2 * PAGE);

    // Pre-commit slot A with anonymous bytes to verify `map_cow_image`
    // cleanly replaces existing anonymous mappings.
    space.commit(map_a, RW).expect("pre-commit slot A");
    write_byte(slot_a.start, 0, 0xee);
    assert_eq!(space.owned_resident_bytes(41), (2 * PAGE) as u64);

    space
        .map_cow_image(map_a, image, RW)
        .expect("map_cow_image onto committed slot A");
    space
        .map_cow_image(map_b, image, RW)
        .expect("map_cow_image onto uncommitted slot B");

    // Unbroken CoW pages are excluded from private `owned_resident_bytes`.
    assert_eq!(space.owned_resident_bytes(41), 0);

    let a_page0 = slot_a.start;
    let a_page1 = VirtAddr::new(slot_a.start.raw() + PAGE);
    let b_page0 = slot_b.start;
    let b_page1 = VirtAddr::new(slot_b.start.raw() + PAGE);

    // Both slots share the same canonical image frames and read the original bytes.
    let p0_a = translated_frame(&space, a_page0);
    let p0_b = translated_frame(&space, b_page0);
    let p1_a = translated_frame(&space, a_page1);
    let p1_b = translated_frame(&space, b_page1);
    assert_eq!(p0_a, p0_b);
    assert_eq!(p1_a, p1_b);
    assert_eq!(read_byte(a_page0, 0), 0x11);
    assert_eq!(read_byte(a_page0, PAGE - 1), 0x22);
    assert_eq!(read_byte(a_page1, 0), 0x33);
    assert_eq!(read_byte(b_page0, 0), 0x11);
    assert_eq!(read_byte(b_page1, PAGE - 1), 0x44);
    assert_eq!(
        space.classify_write_fault(a_page0),
        WriteFaultAction::CopyOnWrite
    );
    assert_eq!(
        space.classify_write_fault(b_page0),
        WriteFaultAction::CopyOnWrite
    );

    // Real store to page 0 of slot A triggers SIGSEGV/SIGBUS -> CoW break on
    // page 0 only, leaving page 1 of slot A, all of slot B, and the image intact.
    write_byte(a_page0, 0, 0xff);
    assert_eq!(read_byte(a_page0, 0), 0xff);
    assert_eq!(read_byte(a_page0, PAGE - 1), 0x22);
    assert_eq!(
        space.owned_resident_bytes(41),
        PAGE as u64,
        "only the single broken page counts as private resident memory"
    );
    let broken_a0 = translated_frame(&space, a_page0);
    assert_ne!(broken_a0, p0_b, "slot A page 0 now owns a private frame");
    assert_eq!(
        space.classify_write_fault(a_page0),
        WriteFaultAction::StaleTlb
    );
    assert_eq!(
        space.classify_write_fault(a_page1),
        WriteFaultAction::CopyOnWrite,
        "unread sibling page 1 in slot A must stay unbroken CoW"
    );
    assert_eq!(
        translated_frame(&space, a_page1),
        p1_b,
        "slot A page 1 still shares the canonical image frame"
    );
    assert_eq!(
        read_byte(b_page0, 0),
        0x11,
        "second slot must still see the original bytes"
    );
    assert_eq!(
        read_byte(VirtAddr::new(p0_b), 0),
        0x11,
        "canonical image frame must remain unchanged"
    );

    // Release the image handle before unmapping slots: backing stays alive
    // until all mappings break or unmap.
    space
        .release_cow_image(image)
        .expect("release image handle");
    assert_eq!(space.live_cow_image_count(), 0);
    assert_eq!(space.retained_cow_image_count(), 1);
    assert_eq!(
        space.map_cow_image(map_a, image, RW),
        Err(AddressSpaceError::InvalidCowImage)
    );

    // Slot B can still break CoW on page 1 after the handle was dropped.
    write_byte(b_page1, 0, 0x99);
    assert_eq!(read_byte(b_page1, 0), 0x99);
    assert_eq!(read_byte(a_page1, 0), 0x33);
    assert_eq!(space.owned_resident_bytes(41), (2 * PAGE) as u64);

    // Decommitting slot A reclaims its private page and clears its file-backed
    // VMAs so a fresh commit reads zeroes instead of image bytes.
    space.decommit(map_a).expect("decommit slot A");
    assert_eq!(space.owned_resident_bytes(41), PAGE as u64);
    assert_eq!(space.retained_cow_image_count(), 1);
    space.commit(map_a, RW).expect("re-commit slot A");
    assert!(
        page_slice(a_page0).iter().all(|&byte| byte == 0),
        "re-committed page after CoW decommit must read as zero"
    );
    assert!(
        page_slice(a_page1).iter().all(|&byte| byte == 0),
        "re-committed unbroken CoW page after decommit must read as zero"
    );
    assert_eq!(
        read_byte(b_page0, 0),
        0x11,
        "slot B page 0 stays intact after slot A decommit"
    );

    // Releasing both reservations drops the last CoW mapping and frees the image.
    space.release(slot_b).expect("release slot B");
    space.release(slot_a).expect("release slot A");
    assert_eq!(space.owned_resident_bytes(41), 0);
    assert_eq!(space.live_cow_image_count(), 0);
    assert_eq!(space.retained_cow_image_count(), 0);
}

#[test]
fn cow_validation_protect_relocate_swap_substitute_and_remap() {
    crate::swap_tests::machine();
    configure_user_memory_owner_processors(crate::test_pool::single_node_pool(1));
    let space = HostedAddressSpace::new();
    let owner = MemoryOwner::new(42);
    let _scope = enter_user_memory_owner(ProcessorId::new(0), owner);

    // Input validation.
    assert_eq!(
        space.create_cow_image(&[]),
        Err(AddressSpaceError::EmptyRange)
    );
    assert_eq!(
        space.create_cow_image(&[1, 2, 3]),
        Err(AddressSpaceError::Misaligned)
    );

    let data = vec![0x5au8; 2 * PAGE];
    let image = space.create_cow_image(&data).expect("create_cow_image");
    let slot = space.reserve(4 * PAGE).expect("reserve slot");
    let two_pages = VirtRange::new(slot.start, 2 * PAGE);

    assert_eq!(
        space.map_cow_image(VirtRange::new(slot.start, PAGE), image, RW),
        Err(AddressSpaceError::CowImageLengthMismatch)
    );
    assert_eq!(
        space.map_cow_image(two_pages, image, PageFlags::WRITE),
        Err(AddressSpaceError::InvalidFlags)
    );
    assert_eq!(
        space.map_cow_image(two_pages, image, RW | PageFlags::TAGGED),
        Err(AddressSpaceError::InvalidFlags)
    );

    space
        .map_cow_image(two_pages, image, RW)
        .expect("map_cow_image");

    // Re-mapping the same image onto itself must keep refcounts exact.
    space
        .map_cow_image(two_pages, image, RW)
        .expect("remap same image onto itself");
    assert_eq!(space.owned_resident_bytes(42), 0);

    // Protecting to READ-only prevents CoW resolution on writes.
    space
        .protect(two_pages, PageFlags::READ)
        .expect("protect RO");
    assert_eq!(
        space.classify_write_fault(slot.start),
        WriteFaultAction::Unhandled
    );
    assert_eq!(space.resolve_cow_fault(slot.start), Ok(false));

    // Restoring READ|WRITE keeps the pages unbroken CoW until written.
    space.protect(two_pages, RW).expect("protect RW");
    assert_eq!(
        space.classify_write_fault(slot.start),
        WriteFaultAction::CopyOnWrite
    );
    assert_eq!(space.owned_resident_bytes(42), 0);

    // Unbroken CoW page refuses swap-out; broken CoW page swaps out and back in.
    let token = SwapToken::new(7).expect("non-zero token");
    let mut detached = Vec::new();
    space.detach_pages(&[(slot.start, token)], &mut detached);
    assert_eq!(
        detached.pop().unwrap().unwrap_err(),
        AddressSpaceError::Substituted
    );
    assert_eq!(space.resolve_cow_fault(slot.start), Ok(true));
    assert_eq!(space.owned_resident_bytes(42), PAGE as u64);
    write_byte(slot.start, 17, 0xc3);

    // Relocate across a mix of broken page 0 and unbroken CoW page 1:
    // preserves modified page 0 and leaves page 1 unbroken CoW.
    space.relocate(two_pages).expect("relocate mixed range");
    assert_eq!(read_byte(slot.start, 17), 0xc3);
    assert_eq!(
        space.classify_write_fault(VirtAddr::new(slot.start.raw() + PAGE)),
        WriteFaultAction::CopyOnWrite
    );

    space.detach_pages(&[(slot.start, token)], &mut detached);
    let page = detached.pop().unwrap().expect("detach broken CoW page");
    assert_eq!(page.flags(), RW);
    let page_buf = page.bytes().to_vec();
    assert_eq!(page_buf[17], 0xc3);
    assert_eq!(page_buf[0], 0x5a);
    space.free_detached_page(page);
    assert_eq!(
        space.swap_in_page(slot.start, token, |dst| dst.copy_from_slice(&page_buf)),
        Ok(())
    );
    assert_eq!(read_byte(slot.start, 17), 0xc3);

    // Substitute over unbroken CoW pages (host-page aligned span covering page 1
    // or full two_pages when host_page > PAGE).
    let host_unit = crate::vmm::host_mapping_granule() as usize;
    let sub_range = if host_unit == PAGE {
        VirtRange::new(VirtAddr::new(slot.start.raw() + PAGE), PAGE)
    } else {
        space
            .commit(
                VirtRange::new(
                    VirtAddr::new(slot.start.raw() + 2 * PAGE),
                    host_unit - 2 * PAGE,
                ),
                RW,
            )
            .expect("pad to host page");
        VirtRange::new(slot.start, host_unit)
    };
    let run = space
        .allocate_run(
            sub_range.byte_len,
            DmaPlacement {
                align: PAGE as u64,
                limit: u64::MAX,
            },
        )
        .expect("allocate run");
    space
        .substitute_memory(sub_range, run, RW)
        .expect("substitute over unbroken CoW page");
    space.withdraw(sub_range).expect("withdraw substitution");
    space.free_run(run, PAGE as u64).expect("free run");

    space.release(slot).expect("release slot");
    space.release_cow_image(image).expect("release image");
    assert_eq!(space.live_cow_image_count(), 0);
    assert_eq!(space.retained_cow_image_count(), 0);
}

#[test]
fn cow_concurrent_writes_on_same_and_sibling_pages_resolve_without_data_loss() {
    configure_user_memory_owner_processors(crate::test_pool::single_node_pool(1));
    let space = Arc::new(HostedAddressSpace::new());
    let owner = MemoryOwner::new(43);
    let _scope = enter_user_memory_owner(ProcessorId::new(0), owner);

    let mut data = vec![0x2au8; 4 * PAGE];
    for page in 0..4 {
        data[page * PAGE] = (page as u8) + 1;
    }
    let image = space.create_cow_image(&data).expect("create_cow_image");
    let slot_a = space.reserve(4 * PAGE).expect("reserve slot A");
    let slot_b = space.reserve(4 * PAGE).expect("reserve slot B");
    space.map_cow_image(slot_a, image, RW).expect("map slot A");
    space.map_cow_image(slot_b, image, RW).expect("map slot B");

    let threads = 4usize;
    let barrier = Arc::new(Barrier::new(threads));
    std::thread::scope(|scope| {
        for tid in 0..threads {
            let barrier = barrier.clone();
            scope.spawn(move || {
                barrier.wait();
                // All threads race to write disjoint offsets in page 0 of slot A
                // simultaneously, exercising concurrent CoW signal resolution.
                write_byte(slot_a.start, 16 + tid * 64, 0x80 + tid as u8);
                // Each thread also writes its own page in slot A? Only pages 1 and 2
                // so page 3 stays unbroken CoW.
                if tid < 2 {
                    let page_va = VirtAddr::new(slot_a.start.raw() + (tid + 1) * PAGE);
                    write_byte(page_va, 32, 0xa0 + tid as u8);
                }
            });
        }
    });

    for tid in 0..threads {
        assert_eq!(read_byte(slot_a.start, 16 + tid * 64), 0x80 + tid as u8);
    }
    assert_eq!(read_byte(slot_a.start, 0), 1);
    assert_eq!(
        read_byte(VirtAddr::new(slot_a.start.raw() + PAGE), 32),
        0xa0
    );
    assert_eq!(
        read_byte(VirtAddr::new(slot_a.start.raw() + 2 * PAGE), 32),
        0xa1
    );
    assert_eq!(
        space.classify_write_fault(VirtAddr::new(slot_a.start.raw() + 3 * PAGE)),
        WriteFaultAction::CopyOnWrite,
        "page 3 of slot A was never written and stays unbroken CoW"
    );
    // Slot B remains completely untouched across all 4 pages.
    for page in 0..4 {
        let addr = VirtAddr::new(slot_b.start.raw() + page * PAGE);
        assert_eq!(read_byte(addr, 0), (page as u8) + 1);
        assert_eq!(read_byte(addr, 16), 0x2a);
        assert_eq!(
            space.classify_write_fault(addr),
            WriteFaultAction::CopyOnWrite
        );
    }

    space.release(slot_a).expect("release slot A");
    space.release(slot_b).expect("release slot B");
    space.release_cow_image(image).expect("release image");
    assert_eq!(space.retained_cow_image_count(), 0);
}

#[test]
fn cow_signal_handler_chains_non_writable_faults_to_previous_handler() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static CHAINED_COUNT: AtomicUsize = AtomicUsize::new(0);
    static EXPECTED_FAULT_PAGE: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn test_prev_handler(
        _signal: libc::c_int,
        info: *mut libc::siginfo_t,
        _ucontext: *mut libc::c_void,
    ) {
        if info.is_null() {
            return;
        }
        // SAFETY: `info` was checked non-null and was supplied by the OS.
        let info_ref = unsafe { &*info };
        // SAFETY: `si_addr` is valid on a `SIGSEGV`/`SIGBUS` `siginfo_t`.
        let addr = unsafe { info_ref.si_addr() } as usize;
        let expected = EXPECTED_FAULT_PAGE.load(Ordering::Acquire);
        if expected != 0 && (addr & !(PAGE - 1)) == expected {
            CHAINED_COUNT.fetch_add(1, Ordering::AcqRel);
            // Make the test's non-CoW read-only page writable so the store
            // completes and control returns to the test.
            // SAFETY: `expected` is the test's own live read-only mapping.
            let _ = unsafe {
                libc::mprotect(expected as *mut _, PAGE, libc::PROT_READ | libc::PROT_WRITE)
            };
        }
    }

    // Install our probe handler BEFORE `HostedAddressSpace` installs its CoW
    // handler so `HostedAddressSpace` saves it as the previous handler.
    // SAFETY: zero-initializing a plain C `sigaction` struct.
    let mut act: libc::sigaction = unsafe { core::mem::zeroed() };
    act.sa_sigaction = test_prev_handler as *const () as usize;
    act.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
    // SAFETY: `sa_mask` is a valid `sigset_t` inside `act`.
    unsafe { libc::sigemptyset(&mut act.sa_mask) };
    // SAFETY: `test_prev_handler` matches the `SA_SIGINFO` signature.
    let sigsegv_rc = unsafe { libc::sigaction(libc::SIGSEGV, &act, core::ptr::null_mut()) };
    assert_eq!(sigsegv_rc, 0);
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `test_prev_handler` matches the `SA_SIGINFO` signature.
        let sigbus_rc = unsafe { libc::sigaction(libc::SIGBUS, &act, core::ptr::null_mut()) };
        assert_eq!(sigbus_rc, 0);
    }

    let space = HostedAddressSpace::new();
    let data = vec![0x77u8; PAGE];
    let image = space.create_cow_image(&data).expect("create_cow_image");

    let cow_rw_slot = space.reserve(PAGE).expect("reserve writable CoW slot");
    let cow_ro_slot = space.reserve(PAGE).expect("reserve read-only CoW slot");
    space
        .map_cow_image(cow_rw_slot, image, RW)
        .expect("map writable CoW");
    space
        .map_cow_image(cow_ro_slot, image, PageFlags::READ)
        .expect("map read-only CoW");

    // 1. Writable CoW fault is handled internally; previous handler is not called.
    write_byte(cow_rw_slot.start, 0, 0xaa);
    assert_eq!(read_byte(cow_rw_slot.start, 0), 0xaa);
    assert_eq!(CHAINED_COUNT.load(Ordering::Acquire), 0);

    // 2. Write to a read-only CoW page is declined and chained to previous handler.
    EXPECTED_FAULT_PAGE.store(cow_ro_slot.start.raw(), Ordering::Release);
    write_byte(cow_ro_slot.start, 0, 0xbb);
    assert_eq!(CHAINED_COUNT.load(Ordering::Acquire), 1);

    space
        .release(cow_rw_slot)
        .expect("release writable CoW slot");
    space
        .release(cow_ro_slot)
        .expect("release read-only CoW slot");
    space.release_cow_image(image).expect("release image");
    assert_eq!(space.retained_cow_image_count(), 0);
}

#[test]
fn cow_write_fault_does_not_depend_on_small_sigaltstack() {
    configure_user_memory_owner_processors(crate::test_pool::single_node_pool(1));
    let space = HostedAddressSpace::new();
    let owner = MemoryOwner::new(44);
    let _scope = enter_user_memory_owner(ProcessorId::new(0), owner);

    let data = vec![0x3cu8; PAGE];
    let image = space.create_cow_image(&data).expect("create_cow_image");
    let slot = space.reserve(PAGE).expect("reserve slot");
    space.map_cow_image(slot, image, RW).expect("map CoW image");

    // Trigger a hardware CoW write fault on a thread whose `sigaltstack` is
    // sized to `MINSIGSTKSZ` above a `PROT_NONE` guard page: if `SA_ONSTACK`
    // were set, unoptimized debug frames (and large XSAVE states like AVX-512)
    // would overflow that altstack into the guard page and abort with SIGSEGV.
    let target = slot.start;
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                #[cfg(target_os = "linux")]
                let alt_guard = {
                    let host_page = crate::vmm::host_mapping_granule() as usize;
                    // SAFETY: `getauxval` is always safe to call.
                    let dynamic_min = unsafe { libc::getauxval(libc::AT_MINSIGSTKSZ) } as usize;
                    let alt_size = libc::MINSIGSTKSZ.max(dynamic_min);
                    let alloc_len = host_page + ((alt_size + host_page - 1) & !(host_page - 1));
                    // SAFETY: anonymous private mapping owned exclusively by this test thread.
                    let base = unsafe {
                        libc::mmap(
                            core::ptr::null_mut(),
                            alloc_len,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                            -1,
                            0,
                        )
                    };
                    assert_ne!(base, libc::MAP_FAILED);
                    // SAFETY: first host page of the fresh mapping above.
                    let guard_rc = unsafe { libc::mprotect(base, host_page, libc::PROT_NONE) };
                    assert_eq!(guard_rc, 0);
                    // SAFETY: `base + host_page` lies within the `alloc_len`-byte mapping.
                    let stack_base = unsafe { (base as *mut u8).add(host_page) };
                    let new_stack = libc::stack_t {
                        ss_sp: stack_base.cast(),
                        ss_flags: 0,
                        ss_size: alt_size,
                    };
                    // SAFETY: zero-initializing plain C `stack_t`.
                    let mut old_stack: libc::stack_t = unsafe { core::mem::zeroed() };
                    // SAFETY: installing a valid alternate stack and saving the previous one.
                    let install_rc = unsafe { libc::sigaltstack(&new_stack, &mut old_stack) };
                    assert_eq!(install_rc, 0);
                    (base, alloc_len, old_stack)
                };

                write_byte(target, 0, 0xd5);
                assert_eq!(read_byte(target, 0), 0xd5);

                #[cfg(target_os = "linux")]
                {
                    let (base, alloc_len, old_stack) = alt_guard;
                    // SAFETY: restoring the thread's original altstack before unmapping ours.
                    let restore_rc =
                        unsafe { libc::sigaltstack(&old_stack, core::ptr::null_mut()) };
                    assert_eq!(restore_rc, 0);
                    // SAFETY: `base..base + alloc_len` is no longer active as an altstack.
                    let unmap_rc = unsafe { libc::munmap(base, alloc_len) };
                    assert_eq!(unmap_rc, 0);
                }
            })
            .join()
            .expect("worker thread resolved CoW write fault");
    });

    // SAFETY: zero-initializing a plain C `sigaction` struct.
    let mut current: libc::sigaction = unsafe { core::mem::zeroed() };
    // SAFETY: querying the installed `SIGSEGV` action into valid writable storage.
    let rc = unsafe { libc::sigaction(libc::SIGSEGV, core::ptr::null(), &mut current) };
    assert_eq!(rc, 0);
    assert_eq!(
        current.sa_flags & libc::SA_ONSTACK,
        0,
        "CoW signal handler must run on the thread's normal stack rather than libstd's small sigaltstack"
    );

    assert_eq!(read_byte(slot.start, 0), 0xd5);
    assert_eq!(space.owned_resident_bytes(44), PAGE as u64);
    space.release(slot).expect("release slot");
    space.release_cow_image(image).expect("release image");
    assert_eq!(space.retained_cow_image_count(), 0);
}
