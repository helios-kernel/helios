//! End-to-end tests of the compressed-RAM swap tier: zero-page dedup, LZ4
//! store packing, in-place fault resolution on the faulting processor,
//! compressibility gate & store-full spill to disk, writeback, compaction,
//! orphan reclamation across all tiers, diskless mode + late disk attach,
//! and balloon accounting safety.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::future::Future;
use core::pin::Pin;
use core::ptr::NonNull;
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

use concurrent_queue::ConcurrentQueue;
use helios_hal::cpu::{Timebase, current_processor};
use helios_hal::dma::{BufError, BufResult};
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{
    AddressSpaceError, DetachedPage, PageAge, PageFlags, PutBackError, SwapBackend, SwapToken,
    VirtAddr,
};

use super::test_pool::{allocated_bytes, serialise};
use super::{
    InstanceRegistry, NativeSpaceRegistry, Placed, SwapClock, SwapDiskPort, SwapFaultError,
    SwapHandle, SwapPolicy, SwapPolicyError, SwapService, SwapVmHooks, UptimeClock,
};
use crate::RegisteredInstance;
use crate::memory::{
    allocate_user_frame_uninit_on, deallocate_user_frame_on, installed_user_memory_pool,
};
use crate::test_support::TestCpu;

const PAGE: usize = PhysFrame::SIZE;

enum PageSlot {
    Present(Box<[u8; PAGE]>),
    Swapped(SwapToken),
}

#[derive(Default)]
struct TierSpace {
    pages: BTreeMap<usize, PageSlot>,
    orphans: Vec<SwapToken>,
    reinstatements_to_refuse: u32,
}

std::thread_local! {
    static TIER_SPACE: RefCell<TierSpace> = RefCell::new(TierSpace::default());
}

fn with_tier_space<R>(f: impl FnOnce(&mut TierSpace) -> R) -> R {
    TIER_SPACE.with(|s| f(&mut s.borrow_mut()))
}

static TIER_HOOKS: SwapVmHooks = SwapVmHooks {
    detach_pages: |requests, out| {
        with_tier_space(|space| {
            for &(addr, token) in requests {
                let Some(slot) = space.pages.get_mut(&addr.raw()) else {
                    out.push(Err(AddressSpaceError::NotCommitted));
                    continue;
                };
                if !matches!(slot, PageSlot::Present(_)) {
                    out.push(Err(AddressSpaceError::NotCommitted));
                    continue;
                }
                let PageSlot::Present(boxed) = core::mem::replace(slot, PageSlot::Swapped(token))
                else {
                    unreachable!("checked Present");
                };
                let frame = NonNull::new(Box::into_raw(boxed).cast::<u8>()).expect("non-null");
                // SAFETY: `frame` came from `Box::into_raw` of a `[u8; PAGE]` owned
                // exclusively by `DetachedPage` until put back or freed.
                out.push(Ok(unsafe {
                    DetachedPage::new(addr, token, PageFlags::READ | PageFlags::WRITE, frame)
                }));
            }
        });
    },
    put_back_page: |detached| {
        with_tier_space(|space| {
            if space.reinstatements_to_refuse > 0 {
                space.reinstatements_to_refuse -= 1;
                return Err(PutBackError {
                    page: detached,
                    error: AddressSpaceError::OutOfFrames,
                });
            }
            let addr = detached.addr();
            let expected = detached.token();
            let Some(slot) = space.pages.get_mut(&addr.raw()) else {
                return Err(PutBackError {
                    page: detached,
                    error: AddressSpaceError::NotSwapped,
                });
            };
            if !matches!(*slot, PageSlot::Swapped(tok) if tok == expected) {
                return Err(PutBackError {
                    page: detached,
                    error: AddressSpaceError::NotSwapped,
                });
            }
            let ptr = detached.into_frame().as_ptr().cast::<[u8; PAGE]>();
            // SAFETY: `ptr` came from `Box::into_raw` in `detach_pages`.
            let boxed = unsafe { Box::from_raw(ptr) };
            *slot = PageSlot::Present(boxed);
            Ok(())
        })
    },
    free_detached_page: |detached| {
        let ptr = detached.into_frame().as_ptr().cast::<[u8; PAGE]>();
        // SAFETY: `ptr` came from `Box::into_raw` in `detach_pages`.
        drop(unsafe { Box::from_raw(ptr) });
    },
    swap_in_page: |addr, expected, context, fill| {
        with_tier_space(|space| {
            if space.reinstatements_to_refuse > 0 {
                space.reinstatements_to_refuse -= 1;
                return Err(AddressSpaceError::OutOfFrames);
            }
            let slot = space
                .pages
                .get_mut(&addr.raw())
                .ok_or(AddressSpaceError::NotSwapped)?;
            let PageSlot::Swapped(token) = *slot else {
                return Err(AddressSpaceError::NotSwapped);
            };
            if token != expected {
                return Err(AddressSpaceError::SwapTokenChanged);
            }
            let mut buf = Box::new([0_u8; PAGE]);
            fill(context, &mut buf[..]);
            *slot = PageSlot::Present(buf);
            Ok(())
        })
    },
    swapped_token: |addr| {
        with_tier_space(|space| match space.pages.get(&addr.page_floor().raw()) {
            Some(PageSlot::Swapped(token)) => Some(*token),
            _ => None,
        })
    },
    scan_committed_pages: |_, context, visit| {
        let addrs: Vec<VirtAddr> = with_tier_space(|space| {
            space
                .pages
                .iter()
                .filter(|(_, s)| matches!(s, PageSlot::Present(_)))
                .map(|(a, _)| VirtAddr::new(*a))
                .collect()
        });
        let mut visited = 0;
        for addr in addrs {
            visited += 1;
            if !visit(
                context,
                addr,
                PageFlags::READ | PageFlags::WRITE,
                PageAge::Cold,
            ) {
                break;
            }
        }
        visited
    },
    owned_resident_bytes: |_| {
        with_tier_space(|space| {
            (space
                .pages
                .values()
                .filter(|s| matches!(s, PageSlot::Present(_)))
                .count()
                * PAGE) as u64
        })
    },
    drain_orphaned_swap_tokens: |context, visit| {
        let tokens = with_tier_space(|space| core::mem::take(&mut space.orphans));
        let count = tokens.len();
        for tok in tokens {
            visit(context, tok);
        }
        count
    },
    now_ticks: || 1_000,
};

#[derive(Debug, thiserror::Error)]
#[error("injected disk backend error")]
struct DiskErr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MemDiskToken {
    start_byte: usize,
    len: usize,
}

#[derive(Default)]
struct DiskBackendState {
    next_offset: usize,
    extents: BTreeMap<usize, Vec<u8>>,
    released: Vec<MemDiskToken>,
    read_calls: u64,
    corrupt_next_read: bool,
    fail_next_read: bool,
    refuse_writes: u32,
}

#[derive(Clone, Default)]
struct MemDiskBackend {
    state: Arc<Mutex<DiskBackendState>>,
}

impl MemDiskBackend {
    fn extent_count(&self) -> usize {
        self.state.lock().unwrap().extents.len()
    }

    fn extent_lengths(&self) -> Vec<usize> {
        self.state
            .lock()
            .unwrap()
            .extents
            .values()
            .map(Vec::len)
            .collect()
    }

    fn read_calls(&self) -> u64 {
        self.state.lock().unwrap().read_calls
    }

    fn corrupt_next_read(&self) {
        self.state.lock().unwrap().corrupt_next_read = true;
    }

    fn fail_next_read(&self) {
        self.state.lock().unwrap().fail_next_read = true;
    }
}

impl SwapBackend for MemDiskBackend {
    type Token = MemDiskToken;
    type Error = DiskErr;
    type Buffer = Box<[u8]>;

    fn buffer(&self, bytes: usize) -> Result<Self::Buffer, Self::Error> {
        // Model a 512-byte sector virtio-blk device so compressed extents
        // verify sector-rounded buffer reuse!
        let rounded = bytes.next_multiple_of(512);
        Ok(vec![0_u8; rounded].into_boxed_slice())
    }

    fn max_cluster_read_bytes(&self) -> usize {
        64 * 1024
    }

    fn are_contiguous(&self, earlier: Self::Token, later: Self::Token) -> bool {
        earlier.start_byte.checked_add(earlier.len) == Some(later.start_byte)
    }

    async fn swap_out(
        &self,
        page: Self::Buffer,
    ) -> BufResult<Self::Token, Self::Buffer, Self::Error> {
        let mut st = self.state.lock().unwrap();
        if st.refuse_writes > 0 {
            st.refuse_writes -= 1;
            return Err(BufError::returned(DiskErr, page));
        }
        let start_byte = st.next_offset;
        let len = page.len();
        st.next_offset = start_byte + len;
        let tok = MemDiskToken { start_byte, len };
        st.extents.insert(start_byte, page.to_vec());
        Ok((tok, page))
    }

    async fn swap_in(
        &self,
        token: Self::Token,
        mut page: Self::Buffer,
    ) -> BufResult<(), Self::Buffer, Self::Error> {
        let mut st = self.state.lock().unwrap();
        st.read_calls += 1;
        if st.fail_next_read {
            st.fail_next_read = false;
            return Err(BufError::returned(DiskErr, page));
        }
        let bytes = st
            .extents
            .remove(&token.start_byte)
            .expect("live disk extent");
        assert_eq!(page.len(), bytes.len(), "disk buffer length must match");
        page.copy_from_slice(&bytes);
        if st.corrupt_next_read {
            st.corrupt_next_read = false;
            for b in page.iter_mut() {
                *b ^= 0xFF;
            }
        }
        Ok(((), page))
    }

    async fn swap_in_contiguous(
        &self,
        tokens: &[Self::Token],
        mut buf: Self::Buffer,
    ) -> BufResult<(), Self::Buffer, Self::Error> {
        let mut st = self.state.lock().unwrap();
        st.read_calls += 1;
        if st.fail_next_read {
            st.fail_next_read = false;
            return Err(BufError::returned(DiskErr, buf));
        }
        assert!(!tokens.is_empty(), "contiguous cluster cannot be empty");
        let mut expected_offset = tokens[0].start_byte;
        let mut total_len = 0_usize;
        for &token in tokens {
            assert_eq!(
                token.start_byte, expected_offset,
                "cluster must be contiguous"
            );
            expected_offset += token.len;
            total_len += token.len;
        }
        assert_eq!(buf.len(), total_len, "cluster buffer length must match");
        let mut cursor = 0_usize;
        for &token in tokens {
            let bytes = st
                .extents
                .remove(&token.start_byte)
                .expect("live clustered disk extent");
            assert_eq!(bytes.len(), token.len);
            buf[cursor..cursor + token.len].copy_from_slice(&bytes);
            cursor += token.len;
        }
        if st.corrupt_next_read {
            st.corrupt_next_read = false;
            for b in buf.iter_mut() {
                *b ^= 0xFF;
            }
        }
        Ok(((), buf))
    }

    async fn release(&self, token: Self::Token) {
        let mut st = self.state.lock().unwrap();
        st.released.push(token);
        st.extents
            .remove(&token.start_byte)
            .expect("unconsumed disk extent");
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    futures_lite::future::block_on(f)
}

fn poll_once<F: Future>(fut: &mut Pin<Box<F>>) -> Option<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn zero_page() -> [u8; PAGE] {
    [0_u8; PAGE]
}

fn cjk_text_page(tag: usize) -> [u8; PAGE] {
    let header = alloc::format!("slot-{tag:04}: 春眠不覚暁 / 春はあけぼの / 봄날은 간다\n");
    let bytes = header.as_bytes();
    core::array::from_fn(|i| bytes[i % bytes.len()])
}

fn noise_page(seed: u64) -> [u8; PAGE] {
    let mut state = (seed + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    core::array::from_fn(|_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    })
}

struct TierHarness {
    service: SwapService<MemDiskBackend, TestCpu>,
    handle: SwapHandle,
    port: Option<SwapDiskPort<MemDiskBackend>>,
    backend: MemDiskBackend,
    instance: RegisteredInstance,
}

impl TierHarness {
    fn diskless() -> Self {
        with_tier_space(|s| *s = TierSpace::default());
        let handle = SwapHandle::new(
            SwapClock {
                timebase: helios_hal::cpu::Timebase::new(1_000_000_000),
                now_ticks: TIER_HOOKS.now_ticks,
            },
            &TIER_HOOKS,
            1,
        );
        let registry = InstanceRegistry::new();
        let instance = registry.register("tier-test", 0);
        let attachments = Arc::new(ConcurrentQueue::bounded(1));
        let port = SwapDiskPort {
            attachments: attachments.clone(),
            handle: handle.clone(),
        };
        let service = SwapService::new(
            handle.clone(),
            &TIER_HOOKS,
            registry,
            NativeSpaceRegistry::new(),
            TestCpu::with_entropy(0),
            UptimeClock::new(0, Timebase::new(1_000_000_000)),
            attachments,
        );
        Self {
            service,
            handle,
            port: Some(port),
            backend: MemDiskBackend::default(),
            instance,
        }
    }

    fn with_disk() -> Self {
        let mut h = Self::diskless();
        h.attach_disk();
        h
    }

    fn attach_disk(&mut self) {
        let port = self.port.take().expect("disk port still available");
        port.attach(self.backend.clone(), "virtio-blk", 16 * 1024 * 1024)
            .expect("attach disk");
        self.service.take_attachment();
    }

    fn install_page(&self, index: usize, bytes: [u8; PAGE]) -> VirtAddr {
        let addr = VirtAddr::new((index + 1) * PAGE);
        with_tier_space(|s| {
            s.pages
                .insert(addr.raw(), PageSlot::Present(Box::new(bytes)));
        });
        addr
    }

    fn contents(&self, addr: VirtAddr) -> [u8; PAGE] {
        with_tier_space(|s| match &s.pages[&addr.raw()] {
            PageSlot::Present(b) => **b,
            PageSlot::Swapped(_) => panic!("page {:#x} is swapped", addr.raw()),
        })
    }

    fn is_swapped(&self, addr: VirtAddr) -> bool {
        (TIER_HOOKS.swapped_token)(addr).is_some()
    }

    fn evict_all(&mut self, budget: usize) -> usize {
        let id = self.instance.id();
        block_on(self.service.evict_owner(id, budget))
    }

    fn evict_one(&mut self, addr: VirtAddr) -> Result<Placed, ()> {
        let id = self.instance.id();
        block_on(self.service.swap_out(id, addr))
    }

    fn fault_in_place(&self, addr: VirtAddr) -> Result<(), SwapFaultError> {
        let mut fut = Box::pin(self.handle.fault_in(addr));
        poll_once(&mut fut).expect("RAM-tier fault must resolve synchronously on first poll")
    }

    fn fault_via_service(&mut self, addr: VirtAddr) -> Result<(), SwapFaultError> {
        let mut fut = Box::pin(self.handle.fault_in(addr));
        if let Some(res) = poll_once(&mut fut) {
            return res;
        }
        block_on(self.service.serve_faults());
        poll_once(&mut fut).expect("service must settle disk fault")
    }

    fn discard(&mut self, addr: VirtAddr) {
        let tok = with_tier_space(|s| match s.pages.remove(&addr.raw()) {
            Some(PageSlot::Swapped(tok)) => tok,
            _ => panic!("page {:#x} not swapped", addr.raw()),
        });
        with_tier_space(|s| s.orphans.push(tok));
        block_on(self.service.release_orphaned_tokens());
    }
}

#[test]
fn zero_page_dedup_uses_no_store_or_disk_and_resolves_in_place() {
    let _turn = serialise();
    let mut h = TierHarness::with_disk();
    let addr = h.install_page(0, zero_page());

    assert_eq!(h.evict_one(addr), Ok(Placed::Out));
    let stats = h.handle.stats();
    assert_eq!(stats.zero.pages, 1);
    assert_eq!(stats.zero.pages_out, 1);
    assert_eq!(stats.store.pages, 0);
    assert_eq!(h.backend.extent_count(), 0);
    assert_eq!(stats.frames_released, 1);

    // Resolves synchronously on the faulting processor without touching the owner queue.
    h.fault_in_place(addr).expect("zero fault in");
    assert_eq!(h.contents(addr), zero_page());
    let after = h.handle.stats();
    assert_eq!(after.zero.pages, 0);
    assert_eq!(after.faults.zero.count, 1);
    assert_eq!(after.faults.disk.count, 0);
}

#[test]
fn lz4_compressed_store_round_trips_cjk_pages_in_place_and_reclaims_frames() {
    let _turn = serialise();
    let before = allocated_bytes();
    {
        let mut h = TierHarness::diskless();
        let pages: Vec<(VirtAddr, [u8; PAGE])> = (0..16)
            .map(|i| {
                let data = cjk_text_page(i);
                (h.install_page(i, data), data)
            })
            .collect();

        assert_eq!(h.evict_all(16 * PAGE), 16 * PAGE);
        let stats = h.handle.stats();
        assert!(
            stats.disk.is_none(),
            "diskless mode works on RAM tiers alone"
        );
        assert_eq!(stats.store.pages, 16);
        assert_eq!(stats.store.pages_out, 16);
        assert!(
            stats.store.frames < 16,
            "16 compressible CJK pages must pack into far fewer store frames (got {})",
            stats.store.frames
        );
        assert!(stats.store.payload_bytes < 16 * PAGE as u64);

        // Fault every page back synchronously on the faulting processor!
        for (addr, expected) in pages {
            h.fault_in_place(addr).expect("compressed fault in");
            assert_eq!(h.contents(addr), expected);
        }
        h.service.store.drain(&h.handle.shared.store);
        let after = h.handle.stats();
        assert_eq!(after.store.pages, 0);
        assert_eq!(after.store.payload_bytes, 0);
        assert_eq!(after.faults.store.count, 16);
        // Only the 1 pre-allocated spare frame remains until service drops.
        assert_eq!(after.store.frames, 1);
    }
    assert_eq!(allocated_bytes(), before, "zero user-pool frames leaked");
}

#[test]
fn incompressible_pages_spill_raw_to_disk_or_put_back_when_diskless() {
    let _turn = serialise();
    let mut h = TierHarness::diskless();
    let data = noise_page(42);
    let addr = h.install_page(0, data);

    // Without a disk, an incompressible page is put back hot (zero allocation).
    assert_eq!(h.evict_one(addr), Ok(Placed::Kept));
    assert!(!h.is_swapped(addr));
    assert_eq!(h.contents(addr), data);
    assert_eq!(h.handle.stats().store.rejected_incompressible, 1);
    assert_eq!(h.handle.stats().store.put_back, 1);
    assert_eq!(h.handle.stats().frames_released, 0);

    // Attach the scratch disk late: now the same incompressible page spills raw to disk.
    h.attach_disk();
    assert_eq!(h.evict_one(addr), Ok(Placed::Out));
    assert!(h.is_swapped(addr));
    let stats = h.handle.stats();
    let disk = stats.disk.expect("disk attached");
    assert_eq!(disk.pages, 1);
    assert_eq!(disk.pages_out_raw, 1);
    assert_eq!(disk.pages_out_compressed, 0);
    assert_eq!(disk.stored_bytes, PAGE as u64);
    assert_eq!(h.backend.extent_lengths(), vec![PAGE]);

    h.fault_via_service(addr).expect("disk fault in");
    assert_eq!(h.contents(addr), data);
    assert_eq!(h.handle.stats().faults.disk.count, 1);
    assert_eq!(h.handle.stats().disk.unwrap().pages, 0);
}

#[test]
fn store_full_spills_compressible_pages_to_disk_compressed_and_detects_corrupt_disk_block() {
    let _turn = serialise();
    let mut h = TierHarness::with_disk();
    // Set store limit to 0% so every compressible page hits StoreFull and spills
    // to disk as a compressed LZ4 extent (smaller than 4096 B!).
    h.handle
        .set_policy(SwapPolicy {
            store_limit_percent: 0,
            ..SwapPolicy::default()
        })
        .expect("valid policy");

    let data = cjk_text_page(7);
    let addr = h.install_page(0, data);
    assert_eq!(h.evict_one(addr), Ok(Placed::Out));

    let stats = h.handle.stats();
    assert_eq!(stats.store.rejected_full, 1);
    let disk = stats.disk.expect("disk attached");
    assert_eq!(disk.pages, 1);
    assert_eq!(disk.pages_out_compressed, 1);
    assert_eq!(disk.pages_out_raw, 0);
    assert!(disk.stored_bytes < PAGE as u64);
    assert!(
        h.backend.extent_lengths()[0] < PAGE,
        "compressed disk extent allocates fewer 512 B sectors than a raw 4 KiB page"
    );

    // A corrupted compressed disk read is a device error (not a kernel panic)
    // and keeps the entry on disk.
    h.backend.corrupt_next_read();
    assert_eq!(h.fault_via_service(addr), Err(SwapFaultError::Backend));
    assert!(h.is_swapped(addr));
    assert_eq!(h.backend.extent_count(), 1);
}

#[test]
fn writeback_drains_oldest_store_frames_to_disk_compressed_and_preserves_bytes() {
    let _turn = serialise();
    let mut h = TierHarness::with_disk();
    let pages: Vec<(VirtAddr, [u8; PAGE])> = (0..12)
        .map(|i| {
            let data = cjk_text_page(100 + i);
            (h.install_page(i, data), data)
        })
        .collect();

    assert_eq!(h.evict_all(12 * PAGE), 12 * PAGE);
    assert_eq!(h.handle.stats().store.pages, 12);
    assert_eq!(h.handle.stats().disk.unwrap().pages, 0);

    // Lower store limit to 0% so write_back_over_limit drains every store frame to disk.
    h.handle
        .set_policy(SwapPolicy {
            store_limit_percent: 0,
            writeback: true,
            ..SwapPolicy::default()
        })
        .expect("valid policy");
    block_on(h.service.write_back_over_limit());

    let stats = h.handle.stats();
    assert_eq!(stats.store.pages, 0, "all compressed objects written back");
    let disk = stats.disk.unwrap();
    assert_eq!(disk.pages, 12);
    assert_eq!(disk.written_back, 12);

    // Every written-back compressed page faults back byte-exact from disk!
    for (addr, expected) in pages {
        h.fault_via_service(addr).expect("fault written-back page");
        assert_eq!(h.contents(addr), expected);
    }
    assert_eq!(h.handle.stats().faults.disk.count, 12);
    assert_eq!(h.handle.stats().disk.unwrap().pages, 0);
}

#[test]
fn discard_reclaims_orphans_across_zero_store_and_disk_tiers() {
    let _turn = serialise();
    let before = allocated_bytes();
    {
        let mut h = TierHarness::with_disk();
        let z = h.install_page(0, zero_page());
        let c = h.install_page(1, cjk_text_page(1));
        let r = h.install_page(2, noise_page(9));

        assert_eq!(h.evict_all(3 * PAGE), 3 * PAGE);
        let mid = h.handle.stats();
        assert_eq!(mid.zero.pages, 1);
        assert_eq!(mid.store.pages, 1);
        assert_eq!(mid.disk.unwrap().pages, 1);
        assert_eq!(h.backend.extent_count(), 1);

        h.discard(z);
        h.discard(c);
        h.discard(r);

        let after = h.handle.stats();
        assert_eq!(after.zero.pages, 0);
        assert_eq!(after.store.pages, 0);
        assert_eq!(after.store.payload_bytes, 0);
        assert_eq!(after.disk.unwrap().pages, 0);
        assert_eq!(after.disk.unwrap().stored_bytes, 0);
        assert_eq!(h.backend.extent_count(), 0);
        assert_eq!(
            after.store.frames, 1,
            "emptied store frame returned to pool"
        );
    }
    assert_eq!(allocated_bytes(), before);
}

#[test]
fn policy_validation_rejects_out_of_range_settings() {
    let _turn = serialise();
    let h = TierHarness::diskless();
    assert!(matches!(
        h.handle.set_policy(SwapPolicy {
            store_limit_percent: 101,
            ..SwapPolicy::default()
        }),
        Err(SwapPolicyError::StoreLimitPercent(101))
    ));
    assert!(matches!(
        h.handle.set_policy(SwapPolicy {
            store_accept_percent: 101,
            ..SwapPolicy::default()
        }),
        Err(SwapPolicyError::StoreAcceptPercent(101))
    ));
    assert!(matches!(
        h.handle.set_policy(SwapPolicy {
            accept_granules: 0,
            ..SwapPolicy::default()
        }),
        Err(SwapPolicyError::AcceptGranules(0))
    ));
    assert!(matches!(
        h.handle.set_policy(SwapPolicy {
            accept_granules: 64,
            ..SwapPolicy::default()
        }),
        Err(SwapPolicyError::AcceptGranules(64))
    ));
}

#[test]
fn compression_frees_user_pool_frames_for_balloon_while_zpool_frames_stay_protected() {
    let _turn = serialise();
    let before = allocated_bytes();
    {
        let mut h = TierHarness::diskless();
        // Mix of zero pages and compressible CJK pages.
        let mut expected = Vec::new();
        for i in 0..8 {
            let data = if i % 2 == 0 {
                zero_page()
            } else {
                cjk_text_page(i)
            };
            expected.push((h.install_page(i, data), data));
        }

        assert_eq!(h.evict_all(8 * PAGE), 8 * PAGE);
        let stats = h.handle.stats();
        assert_eq!(stats.zero.pages, 4);
        assert_eq!(stats.store.pages, 4);
        let store_frames = stats.store.frames as usize;
        assert!((2..8).contains(&store_frames));

        // User pool accounts for every live 2 MiB store slab as allocated:
        // balloon inflation draining every free frame from the user pool
        // cannot touch any compressed data!
        let pool = installed_user_memory_pool().expect("test pool installed");
        let store_slabs = h.service.store.slab_count();
        assert_eq!(store_slabs, 1);
        assert_eq!(
            pool.stats().allocated_bytes,
            before + store_slabs * super::store::SLAB_BYTES
        );

        let mut balloon_held = Vec::new();
        while let Ok(frame) = allocate_user_frame_uninit_on(current_processor()) {
            // Scribble into every frame the balloon takes (simulating host discard).
            // SAFETY: `frame` is exclusively owned by `balloon_held`.
            unsafe {
                core::ptr::write_bytes(frame.as_ptr(), 0xDE, PAGE);
            }
            balloon_held.push(frame);
        }
        assert_eq!(pool.stats().available_bytes(), 0);

        // Return balloon frames (deflate) and verify EVERY compressed & zero
        // page decompresses byte-exact, proving the balloon never saw any zpool frame!
        for frame in balloon_held {
            deallocate_user_frame_on(current_processor(), frame);
        }
        for (addr, data) in expected {
            h.fault_in_place(addr).expect("fault back intact");
            assert_eq!(h.contents(addr), data);
        }
    }
    assert_eq!(allocated_bytes(), before);
}

#[test]
fn sequential_disk_faults_cluster_readahead_and_preserve_all_bytes() {
    let _turn = serialise();
    let mut h = TierHarness::with_disk();
    let pages: Vec<(VirtAddr, [u8; PAGE])> = (0..32)
        .map(|i| {
            let data = noise_page(1000 + i as u64);
            (h.install_page(i, data), data)
        })
        .collect();

    assert_eq!(h.evict_all(32 * PAGE), 32 * PAGE);
    assert_eq!(h.handle.stats().disk.unwrap().pages, 32);
    assert_eq!(h.backend.extent_count(), 32);

    // Cold first fault reads only 1 page (no speculative prefetch on isolated faults).
    h.fault_via_service(pages[0].0).expect("fault page 0");
    assert_eq!(h.contents(pages[0].0), pages[0].1);
    assert_eq!(h.backend.read_calls(), 1);
    assert!(
        h.is_swapped(pages[1].0),
        "cold fault must not prefetch neighbor"
    );

    // Sequential ascending faults ramp the cluster window 1 -> 2 -> 4 -> 8 -> 16:
    // 1 + 2 + 4 + 8 + 16 + 1 = 32 pages in 6 backend reads total.
    for &(addr, ref expected) in &pages[1..] {
        if h.is_swapped(addr) {
            h.fault_via_service(addr).expect("fault sequential page");
        }
        assert_eq!(h.contents(addr), *expected);
    }
    assert_eq!(h.backend.read_calls(), 6);
    assert_eq!(h.handle.stats().faults.disk.count, 32);
    assert_eq!(h.handle.stats().disk.unwrap().pages, 0);
    assert_eq!(h.backend.extent_count(), 0);

    // Mixed compressed and raw extents cluster cleanly too (different sector lengths).
    let mut h = TierHarness::with_disk();
    h.handle
        .set_policy(SwapPolicy {
            store_limit_percent: 0,
            ..SwapPolicy::default()
        })
        .expect("valid policy");
    let mixed: Vec<(VirtAddr, [u8; PAGE])> = (0..20)
        .map(|i| {
            let data = if i % 2 == 0 {
                cjk_text_page(200 + i)
            } else {
                noise_page(2000 + i as u64)
            };
            (h.install_page(i, data), data)
        })
        .collect();
    assert_eq!(h.evict_all(20 * PAGE), 20 * PAGE);
    let disk_before = h.handle.stats().disk.unwrap();
    assert_eq!(disk_before.pages, 20);
    assert_eq!(disk_before.pages_out_compressed, 10);
    assert_eq!(disk_before.pages_out_raw, 10);

    for &(addr, ref expected) in &mixed {
        if h.is_swapped(addr) {
            h.fault_via_service(addr).expect("fault mixed page");
        }
        assert_eq!(h.contents(addr), *expected);
    }
    let mixed_reads = h.backend.read_calls();
    assert!(
        (2..=6).contains(&mixed_reads),
        "20 contiguous mixed compressed/raw pages should cluster into 2..=6 reads (got {mixed_reads})"
    );
    assert_eq!(h.handle.stats().faults.disk.count, 20);
    assert_eq!(h.handle.stats().disk.unwrap().pages, 0);
    assert_eq!(h.backend.extent_count(), 0);
}

#[test]
fn non_sequential_disk_fault_resets_readahead_window() {
    let _turn = serialise();
    let mut h = TierHarness::with_disk();
    let pages: Vec<(VirtAddr, [u8; PAGE])> = (0..20)
        .map(|i| {
            let data = noise_page(3000 + i as u64);
            (h.install_page(i, data), data)
        })
        .collect();
    assert_eq!(h.evict_all(20 * PAGE), 20 * PAGE);

    // Ramp window: 0 (1 page), 1 (2 pages: 1..=2), 3 (4 pages: 3..=6).
    h.fault_via_service(pages[0].0).expect("fault 0");
    h.fault_via_service(pages[1].0).expect("fault 1");
    assert!(!h.is_swapped(pages[2].0), "page 2 prefetched with page 1");
    h.fault_via_service(pages[3].0).expect("fault 3");
    assert!(
        !h.is_swapped(pages[6].0),
        "pages 4..=6 prefetched with page 3"
    );
    assert_eq!(h.backend.read_calls(), 3);

    // Out-of-order jump to page 15 resets window to 1 (no prefetch of page 16).
    h.fault_via_service(pages[15].0).expect("fault 15");
    assert_eq!(h.contents(pages[15].0), pages[15].1);
    assert_eq!(h.backend.read_calls(), 4);
    assert!(
        h.is_swapped(pages[16].0),
        "non-sequential jump must reset readahead window to 1"
    );
}

#[test]
fn cluster_disk_read_error_restores_every_claimed_slot_for_retry() {
    let _turn = serialise();
    let mut h = TierHarness::with_disk();
    let pages: Vec<(VirtAddr, [u8; PAGE])> = (0..8)
        .map(|i| {
            let data = noise_page(4000 + i as u64);
            (h.install_page(i, data), data)
        })
        .collect();
    assert_eq!(h.evict_all(8 * PAGE), 8 * PAGE);

    // Arm sequential hit so page 1 attempts a 2-page cluster read (pages 1 & 2).
    h.fault_via_service(pages[0].0).expect("fault 0");
    h.backend.fail_next_read();
    assert_eq!(
        h.fault_via_service(pages[1].0),
        Err(SwapFaultError::Backend)
    );
    assert!(h.is_swapped(pages[1].0));
    assert!(h.is_swapped(pages[2].0));
    assert_eq!(h.backend.extent_count(), 7);

    // Every remaining page retries cleanly with zero data loss.
    for &(addr, ref expected) in &pages[1..] {
        if h.is_swapped(addr) {
            h.fault_via_service(addr).expect("retry fault");
        }
        assert_eq!(h.contents(addr), *expected);
    }
    assert_eq!(h.handle.stats().disk.unwrap().pages, 0);
    assert_eq!(h.backend.extent_count(), 0);
}

#[test]
fn cluster_disk_read_skips_unmapped_neighbor_and_serves_primary() {
    let _turn = serialise();
    let mut h = TierHarness::with_disk();
    let pages: Vec<(VirtAddr, [u8; PAGE])> = (0..8)
        .map(|i| {
            let data = noise_page(5000 + i as u64);
            (h.install_page(i, data), data)
        })
        .collect();
    assert_eq!(h.evict_all(8 * PAGE), 8 * PAGE);

    // Arm sequential hit so page 1 clusters pages 1 & 2, then unmap page 2
    // without draining its orphan token yet.
    h.fault_via_service(pages[0].0).expect("fault 0");
    let orphan_tok = with_tier_space(|s| match s.pages.remove(&pages[2].0.raw()) {
        Some(PageSlot::Swapped(tok)) => tok,
        _ => panic!("page 2 must be swapped"),
    });

    h.fault_via_service(pages[1].0)
        .expect("primary fault succeeds despite unmapped neighbor");
    assert_eq!(h.contents(pages[1].0), pages[1].1);
    assert_eq!(h.handle.stats().disk.unwrap().pages, 5);
    assert_eq!(h.backend.extent_count(), 5);

    // Draining page 2's orphan token frees its now-Vacant slot cleanly.
    with_tier_space(|s| s.orphans.push(orphan_tok));
    block_on(h.service.release_orphaned_tokens());
}
