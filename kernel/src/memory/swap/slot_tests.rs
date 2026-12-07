use core::num::NonZeroU32;

use super::slot::{
    DiskKey, GRANULES_PER_FRAME, Gate, Granule, MAX_SLOT_INDEX, SlotAllocator, SlotIndex,
    SlotState, SlotTable, StoreFrameIndex, StoredObject, object_granules,
};

#[test]
fn slot_states_round_trip_through_table() {
    let table = SlotTable::new();
    let mut alloc = SlotAllocator::new();
    let gate = Gate::new(45).expect("valid gate");

    let claim = alloc.reserve(&table).expect("slot 1");
    let idx = claim.index();
    assert_eq!(idx.raw(), 1);
    assert_eq!(table.state(idx), SlotState::Reserved);

    let obj = StoredObject::new(
        StoreFrameIndex::new((1 << 28) - 1).expect("max frame index"),
        Granule::new(GRANULES_PER_FRAME - 1).expect("max granule"),
        gate.accept(2876).expect("at 45-granule boundary"),
    );

    for state in [
        SlotState::Zero,
        SlotState::Stored(obj),
        SlotState::Parked(StoreFrameIndex::new(42).expect("frame 42")),
        SlotState::Disk(DiskKey::new(u32::MAX)),
        SlotState::Vacant,
        SlotState::Lost,
    ] {
        let current = table.state(idx);
        let held = if matches!(current, SlotState::Reserved) {
            // Re-publish via fresh reserve isn't needed; claim only on settled.
            break;
        } else {
            table.claim(idx, current).expect("claim settled")
        };
        table.publish(held, state);
        assert_eq!(table.state(idx), state);
    }

    // Publish each settled state explicitly from a claim.
    table.publish(claim, SlotState::Zero);
    assert_eq!(table.state(idx), SlotState::Zero);

    for next in [
        SlotState::Stored(obj),
        SlotState::Parked(StoreFrameIndex::new(42).expect("frame 42")),
        SlotState::Disk(DiskKey::new(u32::MAX)),
        SlotState::Vacant,
        SlotState::Lost,
        SlotState::Zero,
    ] {
        let prev = table.state(idx);
        let held = table.claim(idx, prev).expect("claim settled");
        assert_eq!(table.state(idx), SlotState::Claimed);
        table.publish(held, next);
        assert_eq!(table.state(idx), next);
    }

    let final_claim = table.claim(idx, SlotState::Zero).expect("claim zero");
    table.free(final_claim);
    assert!(matches!(table.state(idx), SlotState::Free { .. }));
}

#[test]
fn freed_slots_are_reused_before_table_grows() {
    let table = SlotTable::new();
    let mut alloc = SlotAllocator::new();

    let c1 = alloc.reserve(&table).expect("slot 1");
    let c2 = alloc.reserve(&table).expect("slot 2");
    assert_eq!((c1.index().raw(), c2.index().raw()), (1, 2));

    table.free(c1);
    let reused = alloc.reserve(&table).expect("reused slot 1");
    assert_eq!(reused.index().raw(), 1);

    let c3 = alloc.reserve(&table).expect("slot 3");
    assert_eq!(c3.index().raw(), 3);

    table.free(reused);
    table.free(c2);
    table.free(c3);
}

#[test]
fn claim_fails_with_observed_state_on_mismatch() {
    let table = SlotTable::new();
    let mut alloc = SlotAllocator::new();
    let c = alloc.reserve(&table).expect("slot 1");
    let idx = c.index();
    table.publish(c, SlotState::Zero);

    let wrong = SlotState::Disk(DiskKey::new(7));
    assert_eq!(table.claim(idx, wrong), Err(SlotState::Zero));
    assert_eq!(table.state(idx), SlotState::Zero);
}

#[test]
fn gate_enforces_granule_bound_and_bounds() {
    assert!(Gate::new(0).is_none());
    assert!(Gate::new(GRANULES_PER_FRAME as u8).is_none());
    let gate = Gate::new(45).expect("valid gate");

    // 45 granules = 45 * 64 = 2880 bytes; minus 4-byte header = 2876 max block bytes.
    assert_eq!(object_granules(2876), 45);
    assert_eq!(object_granules(2877), 46);
    assert!(gate.accept(0).is_none());
    assert_eq!(gate.accept(2876).map(|l| l.get()), Some(2876));
    assert!(gate.accept(2877).is_none());
}

#[test]
fn slot_index_rejects_zero_and_out_of_range() {
    assert!(SlotIndex::new(0).is_none());
    assert!(SlotIndex::new(MAX_SLOT_INDEX).is_some());
    assert!(SlotIndex::new(MAX_SLOT_INDEX + 1).is_none());
    assert!(StoreFrameIndex::new(0).is_none());
    assert!(StoreFrameIndex::new((1 << 28) - 1).is_some());
    assert!(StoreFrameIndex::new(1 << 28).is_none());
    let _ = NonZeroU32::new(1);
}
