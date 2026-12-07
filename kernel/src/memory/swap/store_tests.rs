use alloc::vec;
use alloc::vec::Vec;

use helios_hal::cpu::current_processor;
use helios_hal::pmm::PhysFrame;

use super::slot::{GRANULE_BYTES, Gate, SlotAllocator, SlotState, SlotTable, object_granules};
use super::store::{
    COMPACT_WASTE_PERCENT, Limits, Store, StoreFrames, StoreFull, first_free_run, largest_free_run,
};
use super::test_pool::{POOL_BYTES, allocated_bytes, serialise};
use crate::memory::{
    allocate_user_frame_uninit_on, deallocate_user_frame_on, installed_user_memory_pool,
};

const PAGE: usize = PhysFrame::SIZE;
const POOL_FRAMES: usize = POOL_BYTES / PAGE;

fn limits(limit_percent: u8, accept_percent: u8) -> Limits {
    Limits {
        pool_frames: POOL_FRAMES,
        limit_percent,
        accept_percent,
    }
}

#[test]
fn bitmap_run_helpers_handle_boundaries() {
    assert_eq!(largest_free_run(0), 64);
    assert_eq!(largest_free_run(u64::MAX), 0);
    assert_eq!(largest_free_run(1), 63);
    assert_eq!(largest_free_run(1 << 63), 63);
    assert_eq!(first_free_run(0, 1), Some(0));
    assert_eq!(first_free_run(0, 64), Some(0));
    assert_eq!(first_free_run(1, 63), Some(1));
    assert_eq!(first_free_run(1, 64), None);
    // Occupied granules 0..4 and 10..64 -> free run at 4..10 (length 6).
    let mask = 0x0000_0000_0000_000F_u64 | (!0_u64 << 10);
    assert_eq!(largest_free_run(mask), 6);
    assert_eq!(first_free_run(mask, 6), Some(4));
    assert_eq!(first_free_run(mask, 7), None);
}

#[test]
fn sub_page_packing_stores_multiple_objects_in_one_frame_and_reclaims_when_empty() {
    let _turn = serialise();
    let before = allocated_bytes();
    let shared = StoreFrames::new(POOL_FRAMES);
    let mut store = Store::new();
    let table = SlotTable::new();
    let mut alloc = SlotAllocator::new();
    let gate = Gate::new(45).expect("valid gate");

    store.ensure_spare(&shared).expect("spare");
    assert_eq!(store.frames(), 1);
    assert_eq!(store.object_frames(), 0);

    // Pack 4 objects of 400 bytes each (~7 granules each = 28 granules <= 64):
    // all 4 must land inside a single store frame.
    let mut stored = Vec::new();
    for i in 0..4u8 {
        store.ensure_spare(&shared).expect("spare");
        let claim = alloc.reserve(&table).expect("slot");
        let payload = vec![0x30 + i; 400];
        let len = gate.accept(payload.len()).expect("passes gate");
        let obj = store
            .allocate(&shared, claim.index(), &payload, len, limits(20, 90))
            .expect("allocate");
        assert_eq!(shared.payload(obj, &claim), payload.as_slice());
        table.publish(claim, SlotState::Stored(obj));
        stored.push((obj, payload));
    }

    // Only 1 object frame was consumed (plus 1 spare frame = 2 total frames).
    assert_eq!(store.object_frames(), 1);
    assert_eq!(store.frames(), 2);
    let frame_idx = stored[0].0.frame();
    assert!(stored.iter().all(|(obj, _)| obj.frame() == frame_idx));

    // Free all 4 objects (as faulting processors do) and drain the dirty stack.
    for (obj, _) in stored {
        shared.free_object(obj);
    }
    let released = store.drain(&shared);
    assert_eq!(released, 1, "emptied object frame returns to user pool");
    assert_eq!(store.object_frames(), 0);
    assert_eq!(store.frames(), 1, "only the spare frame remains");

    store.release_spare(&shared);
    assert_eq!(store.frames(), 0);
    assert_eq!(allocated_bytes(), before, "zero frames leaked");
}

#[test]
fn store_limit_and_accept_hysteresis_bound_object_frames() {
    let _turn = serialise();
    let before = allocated_bytes();
    let shared = StoreFrames::new(POOL_FRAMES);
    let mut store = Store::new();
    let table = SlotTable::new();
    let mut alloc = SlotAllocator::new();
    let gate = Gate::new(45).expect("valid gate");

    // Limit to 2 object frames (using a custom Limits with pool_frames=10, 20% = 2,
    // accept_percent=50 => accept_frames=1).
    let tight = Limits {
        pool_frames: 10,
        limit_percent: 20,
        accept_percent: 50,
    };
    assert_eq!(tight.limit_frames(), 2);
    assert_eq!(tight.accept_frames(), 1);

    // Each 2500-byte payload takes ceil(2504/64) = 40 granules -> 1 object per frame.
    let big = vec![0x5A_u8; 2500];
    let len = gate.accept(big.len()).expect("40 granules <= 45");
    assert_eq!(object_granules(len.get()), 40);

    let mut objs = Vec::new();
    for _ in 0..2 {
        store.ensure_spare(&shared).expect("spare");
        let claim = alloc.reserve(&table).expect("slot");
        let obj = store
            .allocate(&shared, claim.index(), &big, len, tight)
            .expect("under limit");
        table.publish(claim, SlotState::Stored(obj));
        objs.push(obj);
    }
    assert_eq!(store.object_frames(), 2);

    // Third object requires a 3rd frame -> hits limit and trips hysteresis.
    store.ensure_spare(&shared).expect("spare");
    let c3 = alloc.reserve(&table).expect("slot 3");
    assert_eq!(
        store.allocate(&shared, c3.index(), &big, len, tight),
        Err(StoreFull)
    );
    assert_eq!(store.over_limit_by(tight), Some(1));

    // Even a tiny 60-byte object that would fit inside frame 1 is refused while
    // hysteresis is active (object_frames == 2 > accept_frames == 1).
    let tiny = vec![0x11_u8; 60];
    let tiny_len = gate.accept(tiny.len()).expect("1 granule");
    assert_eq!(
        store.allocate(&shared, c3.index(), &tiny, tiny_len, tight),
        Err(StoreFull)
    );

    // Freeing 1 frame brings object_frames down to 1 (== accept_frames): hysteresis clears.
    shared.free_object(objs.remove(0));
    assert_eq!(store.drain(&shared), 1);
    assert_eq!(store.object_frames(), 1);
    assert_eq!(store.over_limit_by(tight), None);

    let obj3 = store
        .allocate(&shared, c3.index(), &big, len, tight)
        .expect("accepts again at accept_frames");
    table.publish(c3, SlotState::Stored(obj3));

    store.release_all(&shared);
    assert_eq!(allocated_bytes(), before);
}

#[test]
fn compaction_packs_sparse_frames_past_waste_threshold_and_returns_frames() {
    let _turn = serialise();
    let before = allocated_bytes();
    let shared = StoreFrames::new(POOL_FRAMES);
    let mut store = Store::new();
    let table = SlotTable::new();
    let mut alloc = SlotAllocator::new();
    let gate = Gate::new(45).expect("valid gate");

    // Fill 4 frames with 3 objects each (~20 granules = 1276 bytes each -> 60/64 used).
    let payload_len = 20 * GRANULE_BYTES - 4;
    let len = gate.accept(payload_len).expect("20 granules");
    let mut slots = Vec::new();
    for i in 0..12u8 {
        store.ensure_spare(&shared).expect("spare");
        let claim = alloc.reserve(&table).expect("slot");
        let idx = claim.index();
        let data = vec![i + 1; payload_len];
        let obj = store
            .allocate(&shared, idx, &data, len, limits(50, 90))
            .expect("allocate");
        table.publish(claim, SlotState::Stored(obj));
        slots.push((idx, obj, data));
    }
    assert_eq!(store.object_frames(), 4);

    // Free 2 of the 3 objects in every frame -> each frame holds 1 object (20/64 granules),
    // waste = (256 - 80) * 100 / 256 = 68% >= COMPACT_WASTE_PERCENT (25%).
    let mut survivors = Vec::new();
    for (i, (idx, obj, data)) in slots.into_iter().enumerate() {
        if i % 3 == 0 {
            survivors.push((idx, data));
        } else {
            let claim = table.claim(idx, SlotState::Stored(obj)).expect("claim");
            shared.free_object(obj);
            table.free(claim);
        }
    }
    assert_eq!(store.drain(&shared), 0);
    assert!(store.waste_percent_now(&shared) >= COMPACT_WASTE_PERCENT);

    let mut signals = 0usize;
    let compacted = store.compact(&shared, &table, 64 * PAGE, || signals += 1);
    assert!(
        compacted.frames >= 2,
        "4 sparse frames pack into <= 2 frames"
    );
    assert_eq!(compacted.objects, signals);
    assert!(store.object_frames() <= 2);

    // Verify every surviving slot points to its exact intact bytes.
    for (idx, expected) in survivors {
        let state = table.state(idx);
        let SlotState::Stored(obj) = state else {
            panic!("surviving slot must remain Stored, got {state:?}");
        };
        let claim = table.claim(idx, state).expect("claim survivor");
        assert_eq!(shared.payload(obj, &claim), expected.as_slice());
        table.publish(claim, state);
    }

    store.release_all(&shared);
    assert_eq!(allocated_bytes(), before);
}

#[test]
fn parked_page_round_trips_and_is_reclaimed_when_freed() {
    let _turn = serialise();
    let before = allocated_bytes();
    let shared = StoreFrames::new(POOL_FRAMES);
    let mut store = Store::new();
    let table = SlotTable::new();
    let mut alloc = SlotAllocator::new();

    store.ensure_spare(&shared).expect("spare");
    let claim = alloc.reserve(&table).expect("slot");
    let raw: Vec<u8> = (0..PAGE)
        .map(|i| (i.wrapping_mul(31) ^ 0xA5) as u8)
        .collect();
    let frame = store.park(&shared, &claim, &raw);
    table.publish(claim, SlotState::Parked(frame));

    assert_eq!(store.object_frames(), 1);
    assert!(!store.has_spare());
    let mut cursor = 0;
    let (walk_claim, walk_state) = store
        .claim_next(&shared, &table, frame, &mut cursor)
        .expect("claim parked page");
    assert_eq!(walk_state, SlotState::Parked(frame));
    assert_eq!(shared.parked_page(frame, &walk_claim), raw.as_slice());
    assert_eq!(store.claim_next(&shared, &table, frame, &mut cursor), None);

    shared.free_parked(frame);
    table.free(walk_claim);
    assert_eq!(store.drain(&shared), 1);
    assert_eq!(store.frames(), 0);
    assert_eq!(allocated_bytes(), before);
}

#[test]
fn balloon_free_frame_runs_never_reclaim_or_overlap_store_frames() {
    let _turn = serialise();
    let before = allocated_bytes();
    let shared = StoreFrames::new(POOL_FRAMES);
    let mut store = Store::new();
    let table = SlotTable::new();
    let mut alloc = SlotAllocator::new();
    let gate = Gate::new(45).expect("valid gate");

    // Allocate 4 store frames holding compressed objects.
    let payload_len = 40 * GRANULE_BYTES - 4;
    let len = gate.accept(payload_len).expect("40 granules");
    let mut store_bases = Vec::new();
    for i in 0..4u8 {
        store.ensure_spare(&shared).expect("spare");
        let claim = alloc.reserve(&table).expect("slot");
        let data = vec![0x70 + i; payload_len];
        let obj = store
            .allocate(&shared, claim.index(), &data, len, limits(50, 90))
            .expect("allocate");
        store_bases.push(shared.frame_bytes(obj.frame()) as usize);
        table.publish(claim, SlotState::Stored(obj));
    }
    store.ensure_spare(&shared).expect("spare");
    let spare_base = shared.frame_bytes(store.spare().expect("spare")) as usize;
    store_bases.push(spare_base);

    // Every store frame (including the spare) is counted as allocated by the
    // user memory pool, so neither balloon inflation nor free-page reporting
    // can ever obtain one of its frames.
    let pool = installed_user_memory_pool().expect("test pool installed");
    assert_eq!(pool.stats().allocated_bytes, before + store.frames() * PAGE);

    let mut inflated = Vec::new();
    while let Ok(frame) = allocate_user_frame_uninit_on(current_processor()) {
        let addr = frame.as_ptr() as usize;
        assert!(
            !store_bases.contains(&addr),
            "user pool handed out a live store frame ({addr:#x}) to balloon inflation"
        );
        inflated.push(frame);
    }
    // Every single remaining free frame was drained, yet all 5 store frames
    // stayed untouched and allocated.
    assert_eq!(pool.stats().available_bytes(), 0);
    assert_eq!(store.frames(), 5);

    for frame in inflated {
        deallocate_user_frame_on(current_processor(), frame);
    }
    store.release_all(&shared);
    assert_eq!(allocated_bytes(), before);
}
