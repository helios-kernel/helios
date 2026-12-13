//! Queue tests driven through the public [`VirtQueue`] surface, with the
//! device side played by writing into the rings the queue programmed.

use super::packed::PackedRing;
use super::split::SplitRing;
use super::{ChainEntry, MAX_CHAIN_BUFFERS, Ring, VirtQueue, VirtqueueError, build_chain};
use helios_hal::dma::DmaBuffer;

use crate::features::NegotiatedFeatures;
use crate::testing::{FakeTransport, FakeTransportConfig, WindowDmaPool};
use crate::transport::VirtioFeatures;
use helios_hal::io::IoError;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
const DESC_F_INDIRECT: u16 = 4;
const PACKED_F_AVAIL: u16 = 1 << 7;
const PACKED_F_USED: u16 = 1 << 15;
const USED_FLAG_NO_NOTIFY: u16 = 1;
const PACKED_EVENT_FLAG_DESC: u16 = 2;
const PACKED_EVENT_FLAG_DISABLE: u16 = 1;

fn transport() -> FakeTransport {
    FakeTransport::new(FakeTransportConfig::default())
}

fn features(extra: VirtioFeatures) -> NegotiatedFeatures {
    NegotiatedFeatures::from_bits(VirtioFeatures::VERSION_1.bits() | extra.bits())
}

fn split(queue: &VirtQueue<FakeTransport>) -> &SplitRing<FakeTransport> {
    match &queue.ring {
        Ring::Split(ring) => ring,
        Ring::Packed(_) => panic!("expected a split ring"),
    }
}

fn packed(queue: &VirtQueue<FakeTransport>) -> &PackedRing<FakeTransport> {
    match &queue.ring {
        Ring::Packed(ring) => ring,
        Ring::Split(_) => panic!("expected a packed ring"),
    }
}

#[test]
fn split_submission_links_a_chain_and_completion_recycles_it() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 2, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    let input = [1_u8; 16];
    let mut output = [0_u8; 16];
    let token = queue
        .submit(&transport, &[&input], &mut [&mut output])
        .expect("submission should succeed");
    assert_eq!(token, 0);

    let head = split(&queue).descriptor(0);
    assert_eq!(head.addr, input.as_ptr() as usize as u64);
    assert_eq!(head.flags & DESC_F_NEXT, DESC_F_NEXT);
    let tail = split(&queue).descriptor(head.next);
    assert_eq!(tail.addr, output.as_mut_ptr() as usize as u64);
    assert_eq!(tail.flags & DESC_F_WRITE, DESC_F_WRITE);
    assert_eq!(tail.flags & DESC_F_NEXT, 0);
    assert_eq!(split(&queue).published_avail_idx(), 1);
    assert_eq!(queue.available_descriptors(), 6);

    split(&queue).device_complete(token, 16);
    assert_eq!(queue.pop_used_with_len(), Ok(Some((token, 16))));
    assert_eq!(
        queue.available_descriptors(),
        8,
        "a completion returns the whole chain"
    );
}

#[test]
fn split_deferred_submissions_become_visible_only_on_publication() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    let first = [1_u8; 16];
    let second = [2_u8; 16];
    queue
        .submit_read_only_deferred(&transport, &first)
        .expect("first deferred submission should succeed");
    queue
        .submit_read_only_deferred(&transport, &second)
        .expect("second deferred submission should succeed");
    assert_eq!(split(&queue).published_avail_idx(), 0);

    queue.publish();
    assert_eq!(split(&queue).published_avail_idx(), 2);
}

#[test]
fn split_indirect_chains_live_in_the_head_table() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        0,
        8,
        2,
        features(VirtioFeatures::RING_INDIRECT_DESC),
    )
    .expect("queue should initialize");

    let input = [7_u8; 24];
    let mut output = [0_u8; 32];
    let token = queue
        .submit(&transport, &[&input], &mut [&mut output])
        .expect("submission should succeed");

    let head = split(&queue).descriptor(token);
    assert_eq!(head.flags, DESC_F_INDIRECT);
    assert_eq!(head.len, 32, "two 16-byte indirect descriptors");
    assert_eq!(
        queue.available_descriptors(),
        7,
        "an indirect chain costs one ring descriptor"
    );

    let first = split(&queue).indirect_descriptor(token, 0);
    assert_eq!(first.addr, input.as_ptr() as usize as u64);
    assert_eq!(first.len, 24);
    assert_eq!(first.flags, DESC_F_NEXT);
    assert_eq!(first.next, 1);
    let second = split(&queue).indirect_descriptor(token, 1);
    assert_eq!(second.addr, output.as_mut_ptr() as usize as u64);
    assert_eq!(second.flags, DESC_F_WRITE);

    split(&queue).device_complete(token, 32);
    assert_eq!(queue.pop_used_with_len(), Ok(Some((token, 32))));
    assert_eq!(queue.available_descriptors(), 8);
}

#[test]
fn split_completions_are_delivered_out_of_order() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    let first = [1_u8; 8];
    let second = [2_u8; 8];
    let first_token = queue
        .submit(&transport, &[&first], &mut [])
        .expect("first submission should succeed");
    let second_token = queue
        .submit(&transport, &[&second], &mut [])
        .expect("second submission should succeed");

    // The device finishes the younger request first.
    split(&queue).device_complete(second_token, 8);
    split(&queue).device_complete(first_token, 4);

    assert_eq!(queue.pop_used_with_len(), Ok(Some((second_token, 8))));
    assert_eq!(queue.pop_used_with_len(), Ok(Some((first_token, 4))));
    assert_eq!(queue.pop_used(), Ok(None));
}

#[test]
fn split_publishes_the_used_event_as_completions_are_consumed() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        0,
        8,
        1,
        features(VirtioFeatures::RING_EVENT_IDX),
    )
    .expect("queue should initialize");

    let buffer = [1_u8; 8];
    let token = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");
    assert_eq!(split(&queue).published_used_event(), 0);

    split(&queue).device_complete(token, 0);
    queue
        .pop_used()
        .expect("the used ring is intact")
        .expect("completion should be visible");
    assert_eq!(
        split(&queue).published_used_event(),
        1,
        "the driver tells the device how far it has consumed"
    );
}

#[test]
fn split_event_index_suppresses_a_kick_outside_the_device_window() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        0,
        8,
        1,
        features(VirtioFeatures::RING_EVENT_IDX),
    )
    .expect("queue should initialize");

    // The device asks for a kick once entry 0 is published.
    split(&queue).device_set_avail_event(0);
    let first = [1_u8; 8];
    queue
        .submit(&transport, &[&first], &mut [])
        .expect("submission should succeed");
    queue.notify(&transport);
    assert_eq!(transport.kick_count(), 1);

    // The device is still working through entry 0, so publishing entry 1
    // must not kick.
    split(&queue).device_set_avail_event(0);
    let second = [2_u8; 8];
    queue
        .submit(&transport, &[&second], &mut [])
        .expect("submission should succeed");
    queue.notify(&transport);
    assert_eq!(transport.kick_count(), 1, "the kick must stay suppressed");
}

#[test]
fn split_no_notify_flag_suppresses_the_kick() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    let buffer = [1_u8; 8];
    queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");
    queue.notify(&transport);
    assert_eq!(transport.kick_count(), 1);

    split(&queue).device_set_used_flags(USED_FLAG_NO_NOTIFY);
    queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");
    queue.notify(&transport);
    assert_eq!(transport.kick_count(), 1);
}

#[test]
fn split_available_index_keeps_working_past_a_u16_wrap() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    #[cfg(miri)]
    let (start, rounds) = {
        let start = u16::MAX - 7;
        match &mut queue.ring {
            Ring::Split(ring) => ring.seed_wrap_indices(start),
            Ring::Packed(_) => panic!("expected a split ring"),
        }
        (start, 16_u32)
    };
    #[cfg(not(miri))]
    let (start, rounds) = (0_u16, u32::from(u16::MAX) + 5);

    let buffer = [3_u8; 8];
    for round in 0..rounds {
        let token = queue
            .submit(&transport, &[&buffer], &mut [])
            .unwrap_or_else(|error| panic!("submission {round} should succeed: {error:?}"));
        split(&queue).device_complete(token, 8);
        assert_eq!(queue.pop_used_with_len(), Ok(Some((token, 8))));
    }

    assert_eq!(
        split(&queue).published_avail_idx(),
        start.wrapping_add(rounds as u16)
    );
    assert_eq!(queue.available_descriptors(), 8);
}

#[test]
fn chains_longer_than_the_queue_limit_are_rejected() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 2, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    let buffer = [1_u8; 8];
    queue
        .submit_read_only_chain_deferred(&transport, &[&buffer, &buffer, &buffer])
        .expect_err("a three-buffer chain exceeds the queue's limit of two");
    assert_eq!(
        queue.available_descriptors(),
        8,
        "a rejected submission must not consume descriptors"
    );
    assert_eq!(queue.next_free_descriptor(), 0);
}

#[test]
fn a_full_ring_rejects_a_chain_without_disturbing_the_pool() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 2, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    let buffer = [1_u8; 8];
    for _ in 0..7 {
        queue
            .submit_read_only_deferred(&transport, &buffer)
            .expect("the ring has room");
    }
    assert_eq!(queue.available_descriptors(), 1);
    let head = queue.next_free_descriptor();

    queue
        .submit_read_only_chain_deferred(&transport, &[&buffer, &buffer])
        .expect_err("a two-descriptor chain does not fit in one free descriptor");

    assert_eq!(queue.available_descriptors(), 1);
    assert_eq!(queue.next_free_descriptor(), head);
    queue
        .submit_read_only_deferred(&transport, &buffer)
        .expect("the last descriptor is still usable");
}

#[test]
fn split_notification_data_carries_the_available_index() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        3,
        8,
        1,
        features(VirtioFeatures::NOTIFICATION_DATA),
    )
    .expect("queue should initialize");

    let buffer = [1_u8; 8];
    queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");
    queue.notify(&transport);

    assert_eq!(
        transport.notification_data(),
        alloc::vec![3 | (1 << 16)],
        "the payload is the queue index plus the next available index"
    );
}

#[test]
fn split_in_order_batch_completion_expands_to_every_chain() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::IN_ORDER))
        .expect("queue should initialize");

    let buffer = [1_u8; 8];
    let mut output = [0_u8; 64];
    let first = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("first submission should succeed");
    let second = queue
        .submit(&transport, &[], &mut [&mut output])
        .expect("second submission should succeed");
    let third = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("third submission should succeed");

    // Poison the skipped ring slots (`1` and `2`, including `used_idx - 1`)
    // before completing the batch: per virtio 1.2 §2.7.9 the device writes
    // only at its current `used.idx` (`0`) and leaves skipped slots untouched.
    split(&queue).device_poison_used_slot(1, 0xdead, 0xbeef);
    split(&queue).device_poison_used_slot(2, 0xcafe, 0xbabe);

    // The device reports all three with the single used entry at `used.idx`
    // naming the last chain of the batch.
    split(&queue).device_complete_batch(third, 8, 3);

    assert_eq!(
        queue.pop_used_with_len(),
        Ok(Some((first, 0))),
        "a read-only chain the device skipped over wrote nothing"
    );
    assert_eq!(
        queue.pop_used_with_len(),
        Ok(Some((second, 64))),
        "a skipped writable chain counts as used completely"
    );
    assert_eq!(
        queue.pop_used_with_len(),
        Ok(Some((third, 8))),
        "the entry the device wrote carries the real length"
    );
    assert_eq!(queue.pop_used(), Ok(None));
    assert_eq!(queue.available_descriptors(), 8);
}

#[test]
fn split_in_order_back_to_back_batches_decode_from_each_batch_start() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::IN_ORDER))
        .expect("queue should initialize");

    let mut out1 = [0_u8; 16];
    let mut out2 = [0_u8; 32];
    let mut out3 = [0_u8; 48];
    let mut out4 = [0_u8; 64];
    let mut out5 = [0_u8; 80];
    let id0 = queue.submit(&transport, &[], &mut [&mut out1]).unwrap();
    let id1 = queue.submit(&transport, &[], &mut [&mut out2]).unwrap();
    let id2 = queue.submit(&transport, &[], &mut [&mut out3]).unwrap();
    let id3 = queue.submit(&transport, &[], &mut [&mut out4]).unwrap();
    let id4 = queue.submit(&transport, &[], &mut [&mut out5]).unwrap();

    // Poison skipped slots of both batches before the device publishes them.
    split(&queue).device_poison_used_slot(1, 0xbad1, 1);
    split(&queue).device_poison_used_slot(2, 0xbad2, 2);
    split(&queue).device_poison_used_slot(4, 0xbad4, 4);

    // Device publishes two consecutive batches before the driver drains either.
    split(&queue).device_complete_batch(id2, 11, 3);
    split(&queue).device_complete_batch(id4, 22, 2);

    assert_eq!(queue.pop_used_with_len(), Ok(Some((id0, 16))));
    assert_eq!(queue.pop_used_with_len(), Ok(Some((id1, 32))));
    assert_eq!(queue.pop_used_with_len(), Ok(Some((id2, 11))));
    assert_eq!(queue.pop_used_with_len(), Ok(Some((id3, 64))));
    assert_eq!(queue.pop_used_with_len(), Ok(Some((id4, 22))));
    assert_eq!(queue.pop_used(), Ok(None));
    assert_eq!(queue.available_descriptors(), 8);
}

#[test]
fn split_in_order_single_completions_use_the_reported_length() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::IN_ORDER))
        .expect("queue should initialize");

    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    let first_token = queue
        .submit(&transport, &[], &mut [&mut first])
        .expect("first submission should succeed");
    let second_token = queue
        .submit(&transport, &[], &mut [&mut second])
        .expect("second submission should succeed");

    split(&queue).device_complete(first_token, 5);
    split(&queue).device_complete(second_token, 9);

    assert_eq!(queue.pop_used_with_len(), Ok(Some((first_token, 5))));
    assert_eq!(queue.pop_used_with_len(), Ok(Some((second_token, 9))));
}

#[test]
fn packed_submission_marks_the_head_available_last() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 2, features(VirtioFeatures::RING_PACKED))
        .expect("queue should initialize");

    let input = [1_u8; 16];
    let mut output = [0_u8; 16];
    let id = queue
        .submit(&transport, &[&input], &mut [&mut output])
        .expect("submission should succeed");
    assert_eq!(id, 0);

    let head = packed(&queue).descriptor(0);
    assert_eq!(head.addr, input.as_ptr() as usize as u64);
    assert_eq!(head.id, id);
    assert_eq!(head.flags & PACKED_F_AVAIL, PACKED_F_AVAIL);
    assert_eq!(head.flags & PACKED_F_USED, 0);
    assert_eq!(head.flags & DESC_F_NEXT, DESC_F_NEXT);
    let tail = packed(&queue).descriptor(1);
    assert_eq!(tail.addr, output.as_mut_ptr() as usize as u64);
    assert_eq!(tail.id, id);
    assert_eq!(tail.flags & DESC_F_WRITE, DESC_F_WRITE);
    assert_eq!(tail.flags & DESC_F_NEXT, 0);
    assert_eq!(packed(&queue).avail_position(), (2, true));
    assert_eq!(queue.available_descriptors(), 6);

    packed(&queue).device_complete(0, true, id, 16);
    assert_eq!(queue.pop_used_with_len(), Ok(Some((id, 16))));
    assert_eq!(
        queue.available_descriptors(),
        8,
        "a completion returns both ring positions"
    );
}

#[test]
fn packed_wrap_counter_flips_when_the_ring_turns_over() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 4, 1, features(VirtioFeatures::RING_PACKED))
        .expect("queue should initialize");

    let buffer = [1_u8; 8];
    let mut ids = alloc::vec::Vec::new();
    for _ in 0..4 {
        ids.push(
            queue
                .submit(&transport, &[&buffer], &mut [])
                .expect("the ring has room"),
        );
    }
    assert_eq!(
        packed(&queue).avail_position(),
        (0, false),
        "a full lap flips the driver's wrap counter"
    );
    for position in 0..4 {
        let descriptor = packed(&queue).descriptor(position);
        assert_eq!(descriptor.flags & PACKED_F_AVAIL, PACKED_F_AVAIL);
        assert_eq!(descriptor.flags & PACKED_F_USED, 0);
    }

    for (position, id) in ids.iter().copied().enumerate() {
        packed(&queue).device_complete(position as u16, true, id, 8);
        assert_eq!(queue.pop_used_with_len(), Ok(Some((id, 8))));
    }

    // The second lap writes the opposite availability pattern.
    let id = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("the ring is empty again");
    let descriptor = packed(&queue).descriptor(0);
    assert_eq!(descriptor.flags & PACKED_F_AVAIL, 0);
    assert_eq!(descriptor.flags & PACKED_F_USED, PACKED_F_USED);
    packed(&queue).device_complete(0, false, id, 8);
    assert_eq!(queue.pop_used_with_len(), Ok(Some((id, 8))));
}

#[test]
fn packed_indirect_chains_live_in_the_head_table() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        0,
        8,
        2,
        features(VirtioFeatures::RING_PACKED | VirtioFeatures::RING_INDIRECT_DESC),
    )
    .expect("queue should initialize");

    let input = [7_u8; 24];
    let mut output = [0_u8; 32];
    let id = queue
        .submit(&transport, &[&input], &mut [&mut output])
        .expect("submission should succeed");

    let head = packed(&queue).descriptor(0);
    assert_eq!(head.flags & DESC_F_INDIRECT, DESC_F_INDIRECT);
    assert_eq!(head.flags & PACKED_F_AVAIL, PACKED_F_AVAIL);
    assert_eq!(head.len, 32);
    assert_eq!(head.id, id);
    assert_eq!(
        packed(&queue).avail_position(),
        (1, true),
        "an indirect chain costs one ring position"
    );

    let first = packed(&queue).indirect_descriptor(id, 0);
    assert_eq!(first.addr, input.as_ptr() as usize as u64);
    assert_eq!(first.len, 24);
    assert_eq!(first.flags, 0, "read-only, and packed tables do not chain");
    let second = packed(&queue).indirect_descriptor(id, 1);
    assert_eq!(second.addr, output.as_mut_ptr() as usize as u64);
    assert_eq!(second.flags, DESC_F_WRITE);
}

#[test]
fn packed_completions_are_delivered_out_of_order() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::RING_PACKED))
        .expect("queue should initialize");

    let buffer = [1_u8; 8];
    let first = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("first submission should succeed");
    let second = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("second submission should succeed");

    // The device writes used descriptors from its own cursor, naming the
    // younger request first.
    packed(&queue).device_complete(0, true, second, 3);
    packed(&queue).device_complete(1, true, first, 5);

    assert_eq!(queue.pop_used_with_len(), Ok(Some((second, 3))));
    assert_eq!(queue.pop_used_with_len(), Ok(Some((first, 5))));
    assert_eq!(queue.pop_used(), Ok(None));
}

#[test]
fn packed_in_order_batch_completion_expands_to_every_chain() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        0,
        8,
        1,
        features(VirtioFeatures::RING_PACKED | VirtioFeatures::IN_ORDER),
    )
    .expect("queue should initialize");

    let buffer = [1_u8; 8];
    let mut output = [0_u8; 48];
    let first = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("first submission should succeed");
    let second = queue
        .submit(&transport, &[], &mut [&mut output])
        .expect("second submission should succeed");
    let third = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("third submission should succeed");

    // One used descriptor at the position of the batch's first
    // descriptor, naming the batch's last buffer id.
    packed(&queue).device_complete(0, true, third, 8);

    assert_eq!(queue.pop_used_with_len(), Ok(Some((first, 0))));
    assert_eq!(queue.pop_used_with_len(), Ok(Some((second, 48))));
    assert_eq!(queue.pop_used_with_len(), Ok(Some((third, 8))));
    assert_eq!(queue.pop_used(), Ok(None));
    assert_eq!(queue.available_descriptors(), 8);
}

#[test]
fn packed_used_descriptor_reads_flags_then_fences_then_reads_id_and_len() {
    use core::cell::RefCell;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        Flags,
        Acquire,
        IdLen,
    }

    // Used descriptor (AVAIL == USED == used_wrap): flags -> acquire -> id/len.
    let steps = RefCell::new(alloc::vec::Vec::new());
    let result = super::packed::read_used_entry(
        || {
            steps.borrow_mut().push(Step::Flags);
            PACKED_F_AVAIL | PACKED_F_USED
        },
        || steps.borrow_mut().push(Step::Acquire),
        || {
            steps.borrow_mut().push(Step::IdLen);
            (7, 512)
        },
        true,
    );
    assert_eq!(result, Some((7, 512)));
    assert_eq!(*steps.borrow(), [Step::Flags, Step::Acquire, Step::IdLen]);

    // Available (not yet used) descriptor: only flags are read.
    let steps = RefCell::new(alloc::vec::Vec::new());
    let result = super::packed::read_used_entry(
        || {
            steps.borrow_mut().push(Step::Flags);
            PACKED_F_AVAIL
        },
        || steps.borrow_mut().push(Step::Acquire),
        || {
            steps.borrow_mut().push(Step::IdLen);
            (7, 512)
        },
        true,
    );
    assert_eq!(result, None);
    assert_eq!(*steps.borrow(), [Step::Flags]);
}

#[test]
fn packed_concurrent_publish_observes_post_barrier_id_and_len() {
    use core::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    struct SendDescPtr(*mut super::packed::PackedDescriptor);
    // SAFETY: the main thread joins the worker before reusing or dropping
    // the descriptor ring, and the worker writes only the slot's body before
    // publishing `flags` via an atomic release store.
    unsafe impl Send for SendDescPtr {}

    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::RING_PACKED))
        .expect("queue should initialize");

    // Verify repeatedly across ring wrap-arounds that a concurrent device
    // updating `id` and `len` before releasing `flags` is never observed
    // with pre-publish values.
    #[cfg(miri)]
    const ROUNDS: usize = 16;
    #[cfg(not(miri))]
    const ROUNDS: usize = 200;

    let mut buffer = [0_u8; 64];
    for round in 0..ROUNDS {
        let id = queue
            .submit(&transport, &[], &mut [&mut buffer])
            .expect("submission should succeed");
        let position = (round % 8) as u16;
        let wrap = (round / 8) % 2 == 0;
        let expected_len = (round as u32 % 64) + 1;
        let desc_ptr = SendDescPtr(packed(&queue).raw_descriptor_ptr(position));
        let started = Arc::new(AtomicBool::new(false));
        let started_dev = Arc::clone(&started);

        let handle = std::thread::spawn(move || {
            let desc_ptr = desc_ptr;
            started_dev.store(true, Ordering::Release);
            // SAFETY: `queue` stays alive and owns its resident descriptor
            // ring until `handle.join()` completes, and only the device
            // writes `len`/`id`/`flags` for this in-flight slot.
            unsafe {
                super::packed::device_complete_raw_ptr(desc_ptr.0, wrap, id, expected_len);
            }
        });

        while !started.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        let completion = loop {
            if let Some(entry) = queue
                .pop_used_with_len()
                .expect("valid completion must not fault")
            {
                break entry;
            }
            core::hint::spin_loop();
        };
        handle.join().expect("device thread should not panic");
        assert_eq!(completion, (id, expected_len));
    }
}

#[test]
fn packed_event_suppression_drives_the_kick_decision() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::RING_PACKED))
        .expect("queue should initialize");

    let buffer = [1_u8; 8];
    queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");
    queue.notify(&transport);
    assert_eq!(transport.kick_count(), 1, "an enabled device is kicked");

    packed(&queue).device_set_event(0, PACKED_EVENT_FLAG_DISABLE);
    queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");
    queue.notify(&transport);
    assert_eq!(transport.kick_count(), 1, "a disabled device is not kicked");

    // Descriptor-granular suppression: the device wants a kick when ring
    // position 2 becomes available, which the next submission publishes.
    packed(&queue).device_set_event(2 | (1 << 15), PACKED_EVENT_FLAG_DESC);
    queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");
    queue.notify(&transport);
    assert_eq!(transport.kick_count(), 2);
}

#[test]
fn packed_publishes_used_event_with_its_wrap_counter() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        0,
        4,
        1,
        features(VirtioFeatures::RING_PACKED | VirtioFeatures::RING_EVENT_IDX),
    )
    .expect("queue should initialize");

    assert_eq!(
        packed(&queue).driver_event(),
        (1 << 15, PACKED_EVENT_FLAG_DESC),
        "the driver starts with wrap counter one and descriptor granularity"
    );

    let buffer = [1_u8; 8];
    let id = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");
    packed(&queue).device_complete(0, true, id, 8);
    queue
        .pop_used()
        .expect("the used ring is intact")
        .expect("completion should be visible");

    assert_eq!(
        packed(&queue).driver_event(),
        (1 | (1 << 15), PACKED_EVENT_FLAG_DESC)
    );
}

#[test]
fn packed_notification_data_carries_the_ring_position_and_wrap() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        5,
        4,
        1,
        features(VirtioFeatures::RING_PACKED | VirtioFeatures::NOTIFICATION_DATA),
    )
    .expect("queue should initialize");

    let buffer = [1_u8; 8];
    for _ in 0..4 {
        queue
            .submit(&transport, &[&buffer], &mut [])
            .expect("the ring has room");
    }
    queue.notify(&transport);

    assert_eq!(
        transport.notification_data(),
        alloc::vec![5],
        "after a full lap the position is zero and the wrap counter cleared"
    );
}

#[test]
fn queue_reset_recycles_in_flight_descriptors_and_reprograms_the_ring() {
    for extra in [VirtioFeatures::empty(), VirtioFeatures::RING_PACKED] {
        let transport = transport();
        let mut queue = VirtQueue::new(
            &transport,
            2,
            8,
            1,
            features(VirtioFeatures::RING_RESET | extra),
        )
        .expect("queue should initialize");

        let buffer = [1_u8; 8];
        for _ in 0..3 {
            queue
                .submit(&transport, &[&buffer], &mut [])
                .expect("the ring has room");
        }
        assert_eq!(queue.available_descriptors(), 5);

        queue.reset(&transport).expect("reset should succeed");

        assert_eq!(transport.queue_resets(), alloc::vec![2]);
        assert_eq!(
            queue.available_descriptors(),
            8,
            "abandoned chains return to the pool"
        );
        assert_eq!(queue.next_free_descriptor(), 0);
        let programmed = transport.programmed_queues();
        assert_eq!(programmed.len(), 2, "the queue is programmed again");
        assert_eq!(programmed[0], programmed[1]);

        let token = queue
            .submit(&transport, &[&buffer], &mut [])
            .expect("the queue works after a reset");
        assert_eq!(token, 0);
    }
}

#[test]
fn a_queue_without_the_reset_feature_refuses_to_reset() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    queue
        .reset(&transport)
        .expect_err("VIRTIO_F_RING_RESET was not negotiated");
    assert!(transport.queue_resets().is_empty());
}

/// A device that completes an identifier the driver does not own must
/// fault the queue without touching the identifier pool, and the queue
/// must then refuse further work until it is reset.
fn assert_faulted_without_touching_the_pool(
    transport: &FakeTransport,
    queue: &mut VirtQueue<FakeTransport>,
    free_before: usize,
) {
    assert_eq!(queue.pop_used_with_len(), Err(IoError::DeviceFault));
    assert!(queue.is_faulted());
    assert_eq!(
        queue.available_descriptors(),
        free_before,
        "a rejected completion must not release anything"
    );
    let buffer = [1_u8; 8];
    assert_eq!(
        queue.submit(transport, &[&buffer], &mut []),
        Err(IoError::DeviceFault),
        "a faulted queue is not driven further"
    );
    assert_eq!(queue.pop_used_with_len(), Err(IoError::DeviceFault));
}

#[test]
fn split_a_repeated_used_id_is_a_device_fault() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 2, features(VirtioFeatures::empty()))
        .expect("queue should initialize");
    let input = [1_u8; 16];
    let mut output = [0_u8; 16];
    let token = queue
        .submit(&transport, &[&input], &mut [&mut output])
        .expect("submission should succeed");

    split(&queue).device_complete(token, 16);
    assert_eq!(queue.pop_used_with_len(), Ok(Some((token, 16))));
    assert_eq!(queue.available_descriptors(), 8);

    split(&queue).device_complete(token, 16);
    assert_faulted_without_touching_the_pool(&transport, &mut queue, 8);
}

#[test]
fn split_an_unsubmitted_used_id_is_a_device_fault() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 2, features(VirtioFeatures::empty()))
        .expect("queue should initialize");
    let input = [1_u8; 16];
    let mut output = [0_u8; 16];
    queue
        .submit(&transport, &[&input], &mut [&mut output])
        .expect("submission should succeed");
    let in_flight = queue.available_descriptors();

    // Descriptor 1 is the tail of the chain in flight, not a chain head.
    split(&queue).device_complete(1, 16);
    assert_faulted_without_touching_the_pool(&transport, &mut queue, in_flight);
}

#[test]
fn split_an_out_of_range_used_id_is_a_device_fault() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::empty()))
        .expect("queue should initialize");
    let buffer = [1_u8; 8];
    queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");
    let in_flight = queue.available_descriptors();

    // 0x1_0000 truncates to descriptor 0, which is in flight: the id
    // is judged at the width the device wrote it.
    split(&queue).device_complete_raw(0x1_0000, 8);
    assert_faulted_without_touching_the_pool(&transport, &mut queue, in_flight);
}

#[test]
fn split_an_id_past_the_ring_is_a_device_fault() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    split(&queue).device_complete_raw(8, 0);
    assert_faulted_without_touching_the_pool(&transport, &mut queue, 8);
}

#[test]
fn split_in_order_a_completion_naming_an_unsubmitted_id_is_a_device_fault() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::IN_ORDER))
        .expect("queue should initialize");
    let buffer = [1_u8; 8];
    for _ in 0..2 {
        queue
            .submit(&transport, &[&buffer], &mut [])
            .expect("the ring has room");
    }
    let in_flight = queue.available_descriptors();

    split(&queue).device_complete(6, 8);
    assert_faulted_without_touching_the_pool(&transport, &mut queue, in_flight);
}

#[test]
fn split_in_order_a_completion_with_nothing_in_flight_is_a_device_fault() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::IN_ORDER))
        .expect("queue should initialize");

    split(&queue).device_complete(0, 8);
    assert_faulted_without_touching_the_pool(&transport, &mut queue, 8);
}

#[test]
fn packed_a_repeated_used_id_is_a_device_fault() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::RING_PACKED))
        .expect("queue should initialize");
    let buffer = [1_u8; 8];
    let id = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");

    packed(&queue).device_complete(0, true, id, 8);
    assert_eq!(queue.pop_used_with_len(), Ok(Some((id, 8))));
    assert_eq!(queue.available_descriptors(), 8);

    packed(&queue).device_complete(1, true, id, 8);
    assert_faulted_without_touching_the_pool(&transport, &mut queue, 8);
}

#[test]
fn packed_an_unsubmitted_or_out_of_range_used_id_is_a_device_fault() {
    for bogus in [5_u16, 8, u16::MAX] {
        let transport = transport();
        let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::RING_PACKED))
            .expect("queue should initialize");
        let buffer = [1_u8; 8];
        queue
            .submit(&transport, &[&buffer], &mut [])
            .expect("submission should succeed");
        let in_flight = queue.available_descriptors();

        packed(&queue).device_complete(0, true, bogus, 8);
        assert_faulted_without_touching_the_pool(&transport, &mut queue, in_flight);
    }
}

#[test]
fn packed_in_order_a_batch_naming_an_unsubmitted_id_is_a_device_fault() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        0,
        8,
        1,
        features(VirtioFeatures::RING_PACKED | VirtioFeatures::IN_ORDER),
    )
    .expect("queue should initialize");
    let buffer = [1_u8; 8];
    queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");
    let in_flight = queue.available_descriptors();

    packed(&queue).device_complete(0, true, 6, 8);
    assert_faulted_without_touching_the_pool(&transport, &mut queue, in_flight);
}

#[test]
fn a_reset_lets_a_faulted_queue_run_again() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::RING_RESET))
        .expect("queue should initialize");
    split(&queue).device_complete_raw(8, 0);
    assert_eq!(queue.pop_used(), Err(IoError::DeviceFault));

    queue.reset(&transport).expect("the queue can be reset");
    assert!(!queue.is_faulted());
    let buffer = [1_u8; 8];
    let token = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("the queue works after a reset");
    split(&queue).device_complete(token, 8);
    assert_eq!(queue.pop_used_with_len(), Ok(Some((token, 8))));
}

/// A transport whose pool translates a 64 KiB window and is followed by
/// a page of real memory the device cannot reach.
fn windowed_transport() -> (WindowDmaPool, FakeTransport<WindowDmaPool>) {
    let pool = WindowDmaPool::with_unmapped_tail(16 * 4096, 4096);
    let transport = FakeTransport::with_dma(FakeTransportConfig::default(), pool.clone());
    (pool, transport)
}

fn empty_chain() -> [ChainEntry; MAX_CHAIN_BUFFERS] {
    [ChainEntry {
        addr: 0,
        len: 0,
        writable: false,
    }; MAX_CHAIN_BUFFERS]
}

#[test]
fn a_buffer_running_past_the_window_is_refused_with_its_address() {
    let (pool, transport) = windowed_transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 2, features(VirtioFeatures::empty()))
        .expect("queue should initialize");
    // Starts inside the window, so a first-byte translation accepts it.
    let straddling = pool.straddling_the_window_end(16, 16);
    let refused = VirtqueueError::Unreachable {
        address: straddling.as_ptr() as usize,
        bytes: 32,
    };

    let mut chain = empty_chain();
    assert_eq!(
        build_chain(&transport, &[straddling], &mut [], &mut chain),
        Err(refused)
    );

    let in_flight = queue.available_descriptors();
    assert_eq!(
        queue.submit(&transport, &[straddling], &mut []),
        Err(IoError::DeviceFault)
    );
    assert_eq!(queue.available_descriptors(), in_flight);
}

#[test]
fn a_buffer_wholly_inside_the_window_translates_as_before() {
    let (pool, transport) = windowed_transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 2, features(VirtioFeatures::empty()))
        .expect("queue should initialize");
    let page = pool.pages(1);
    // SAFETY: `pool.pages(1)` allocates one 4096-byte initialized
    // DMA page that stays alive for the rest of the test.
    let bytes = unsafe { core::slice::from_raw_parts(page.as_ptr(), 4096) };

    let mut chain = empty_chain();
    let used = build_chain(&transport, &[bytes], &mut [], &mut chain)
        .expect("a page inside the window translates");
    assert_eq!(used, 1);
    assert_eq!(chain[0].addr, page.device_address().get());
    assert_eq!(chain[0].len, 4096);
    assert!(!chain[0].writable);

    queue
        .submit(&transport, &[bytes], &mut [])
        .expect("the same page can be submitted");
}

#[test]
fn a_chain_counts_as_in_flight_until_its_completion_is_popped() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 2, features(VirtioFeatures::empty()))
        .expect("queue should initialize");
    assert_eq!(queue.in_flight_chains(), 0);

    let input = [1_u8; 8];
    let mut output = [0_u8; 8];
    let first = queue
        .submit(&transport, &[&input], &mut [&mut output])
        .expect("the ring has room");
    queue
        .submit(&transport, &[&input], &mut [])
        .expect("the ring has room");
    assert_eq!(
        queue.in_flight_chains(),
        2,
        "chains are counted, not descriptors"
    );

    split(&queue).device_complete(first, 8);
    assert_eq!(
        queue.in_flight_chains(),
        2,
        "a completion the driver has not reaped is still the device's"
    );
    assert_eq!(queue.pop_used(), Ok(Some(first)));
    assert_eq!(queue.in_flight_chains(), 1);
}

#[test]
fn a_reset_device_gets_its_queue_back_at_the_same_memory_with_fresh_indices() {
    for extra in [VirtioFeatures::empty(), VirtioFeatures::RING_PACKED] {
        let transport = transport();
        let mut queue =
            VirtQueue::new(&transport, 3, 8, 1, features(extra)).expect("queue should initialize");
        let buffer = [1_u8; 8];
        // Advance the ring past its start so a stale index would show.
        for _ in 0..5 {
            queue
                .submit(&transport, &[&buffer], &mut [])
                .expect("the ring has room");
        }
        // The device answers everything, as a quiesce waits for.
        for token in 0..5_u16 {
            match &queue.ring {
                Ring::Split(ring) => ring.device_complete(token, 0),
                Ring::Packed(ring) => ring.device_complete(token, true, token, 0),
            }
        }
        while queue.pop_used().expect("no fault").is_some() {}
        queue
            .reinitialize(&transport)
            .expect("the device still offers the queue");

        let programmed = transport.programmed_queues();
        assert_eq!(programmed.len(), 2, "the queue is programmed again");
        assert_eq!(
            programmed[0], programmed[1],
            "at the memory it already had, so the driver's records stay valid"
        );
        assert_eq!(queue.available_descriptors(), 8);
        assert_eq!(queue.next_free_descriptor(), 0);
        assert_eq!(queue.in_flight_chains(), 0);

        let token = queue
            .submit(&transport, &[&buffer], &mut [])
            .expect("the queue works after the device was reset");
        assert_eq!(token, 0);
        if extra.is_empty() {
            assert_eq!(
                split(&queue).published_avail_idx(),
                1,
                "the available index starts again from zero"
            );
        }
    }
}

#[test]
#[should_panic(expected = "re-initialised with requests still in flight")]
fn a_queue_with_a_request_in_flight_is_not_reinitialised_as_idle() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::empty()))
        .expect("queue should initialize");
    let buffer = [1_u8; 8];
    queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("the ring has room");
    let _ = queue.reinitialize(&transport);
}

#[test]
fn a_posted_receive_buffer_is_dropped_by_a_discarding_reinitialisation() {
    for extra in [VirtioFeatures::empty(), VirtioFeatures::RING_PACKED] {
        let transport = transport();
        let mut queue =
            VirtQueue::new(&transport, 0, 8, 1, features(extra)).expect("queue should initialize");
        let mut buffer = [0_u8; 8];
        queue
            .submit(&transport, &[], &mut [&mut buffer])
            .expect("the ring has room");
        assert_eq!(queue.in_flight_chains(), 1);

        queue
            .reinitialize_discarding(&transport)
            .expect("the device still offers the queue");

        assert_eq!(queue.in_flight_chains(), 0);
        assert_eq!(queue.available_descriptors(), 8);
    }
}

#[test]
fn a_queue_the_device_now_offers_shallower_is_refused() {
    let transport = FakeTransport::new(FakeTransportConfig {
        queue_size: 8,
        ..FakeTransportConfig::default()
    });
    let mut queue = VirtQueue::new(&transport, 1, 8, 1, features(VirtioFeatures::empty()))
        .expect("queue should initialize");
    let shallower = FakeTransport::new(FakeTransportConfig {
        queue_size: 4,
        ..FakeTransportConfig::default()
    });

    assert_eq!(
        queue.reinitialize(&shallower),
        Err(crate::resume::ReinitError::QueueShrunk {
            device: crate::transport::DeviceType::Block,
            queue: 1,
            size: 8,
            offered: 4,
        })
    );
    assert!(
        shallower.programmed_queues().is_empty(),
        "nothing was programmed at a size the ring does not have"
    );
}

#[test]
fn split_suppress_interrupts_skips_used_event_until_rearmed_with_event_idx() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        0,
        8,
        1,
        features(VirtioFeatures::RING_EVENT_IDX),
    )
    .expect("queue should initialize");

    queue.suppress_interrupts();
    assert!(queue.interrupts_suppressed());
    assert_eq!(
        split(&queue).published_used_event(),
        u16::MAX,
        "suppressing places used_event behind last_used_idx (0 - 1)"
    );

    let first = [1_u8; 8];
    let second = [2_u8; 8];
    let t0 = queue
        .submit(&transport, &[&first], &mut [])
        .expect("first submission should succeed");
    let t1 = queue
        .submit(&transport, &[&second], &mut [])
        .expect("second submission should succeed");

    split(&queue).device_complete(t0, 0);
    assert_eq!(queue.pop_used().expect("ring intact"), Some(t0));
    assert_eq!(
        split(&queue).published_used_event(),
        u16::MAX,
        "popping while suppressed must not republish used_event"
    );

    // Re-arming when no completion is pending publishes last_used_idx (1)
    // and returns false.
    assert!(!queue.enable_interrupts_and_check_used());
    assert!(!queue.interrupts_suppressed());
    assert_eq!(split(&queue).published_used_event(), 1);

    // Suppress again, complete t1, then re-arm: enable_interrupts_and_check_used
    // must observe the pending completion and return true.
    queue.suppress_interrupts();
    split(&queue).device_complete(t1, 0);
    assert!(
        queue.enable_interrupts_and_check_used(),
        "a completion that arrived before re-arming must be detected"
    );
    assert_eq!(split(&queue).published_used_event(), 1);
    assert_eq!(queue.pop_used().expect("ring intact"), Some(t1));
    assert_eq!(split(&queue).published_used_event(), 2);
}

#[test]
fn split_suppress_interrupts_toggles_avail_flags_without_event_idx() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    assert_eq!(split(&queue).published_avail_flags(), 0);
    queue.suppress_interrupts();
    assert_eq!(
        split(&queue).published_avail_flags(),
        1,
        "VRING_AVAIL_F_NO_INTERRUPT must be set when EVENT_IDX is not negotiated"
    );
    assert!(!queue.enable_interrupts_and_check_used());
    assert_eq!(split(&queue).published_avail_flags(), 0);
}

#[test]
fn packed_suppress_interrupts_disables_and_rearms_driver_event() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        0,
        8,
        1,
        features(VirtioFeatures::RING_PACKED | VirtioFeatures::RING_EVENT_IDX),
    )
    .expect("packed queue should initialize");

    queue.suppress_interrupts();
    assert!(queue.interrupts_suppressed());
    assert_eq!(
        packed(&queue).driver_event().1,
        1,
        "EVENT_FLAG_DISABLE must be written on packed suppression"
    );

    let first = [1_u8; 8];
    let second = [2_u8; 8];
    let (pos0, wrap0) = packed(&queue).avail_position();
    let t0 = queue
        .submit(&transport, &[&first], &mut [])
        .expect("first packed submission should succeed");
    let (pos1, wrap1) = packed(&queue).avail_position();
    let t1 = queue
        .submit(&transport, &[&second], &mut [])
        .expect("second packed submission should succeed");

    packed(&queue).device_complete(pos0, wrap0, t0, 0);
    assert_eq!(queue.pop_used().expect("ring intact"), Some(t0));
    assert_eq!(
        packed(&queue).driver_event().1,
        1,
        "popping while suppressed must keep packed interrupts disabled"
    );

    assert!(!queue.enable_interrupts_and_check_used());
    assert!(!queue.interrupts_suppressed());
    assert_eq!(
        packed(&queue).driver_event(),
        (1 | (1 << 15), 2),
        "re-arming packed ring with EVENT_IDX must restore EVENT_FLAG_DESC at next_used"
    );

    queue.suppress_interrupts();
    packed(&queue).device_complete(pos1, wrap1, t1, 0);
    assert!(queue.enable_interrupts_and_check_used());
    assert_eq!(queue.pop_used().expect("ring intact"), Some(t1));
}

#[test]
fn packed_used_ring_view_tracks_idle_and_completion_lock_free() {
    let transport = transport();
    let mut queue = VirtQueue::new(
        &transport,
        0,
        8,
        1,
        features(VirtioFeatures::RING_PACKED | VirtioFeatures::RING_EVENT_IDX),
    )
    .expect("packed queue should initialize");
    let view = queue.used_ring_view();

    // Before suppression, `poll_idle` forces the caller onto the locked path.
    // SAFETY: `queue` is alive for the duration of this test.
    assert!(!unsafe { view.poll_idle(queue.used_cursor_bits()) });

    queue.suppress_interrupts();
    // SAFETY: `queue` is alive for the duration of this test.
    assert!(unsafe { view.poll_idle(queue.used_cursor_bits()) });

    let buf = [7_u8; 8];
    let (pos0, wrap0) = packed(&queue).avail_position();
    let t0 = queue
        .submit(&transport, &[&buf], &mut [])
        .expect("packed submission should succeed");
    // Still idle before device marks the descriptor used.
    // SAFETY: `queue` is alive for the duration of this test.
    assert!(unsafe { view.poll_idle(queue.used_cursor_bits()) });

    packed(&queue).device_complete(pos0, wrap0, t0, 0);
    // Completion observed lock-free immediately.
    // SAFETY: `queue` is alive for the duration of this test.
    assert!(!unsafe { view.poll_idle(queue.used_cursor_bits()) });

    assert_eq!(queue.pop_used().expect("ring intact"), Some(t0));
    // Once popped and cursor synced, ring reports idle again.
    // SAFETY: `queue` is alive for the duration of this test.
    assert!(unsafe { view.poll_idle(queue.used_cursor_bits()) });
}

#[test]
fn split_corrupted_cyclic_dma_descriptor_table_does_not_loop_or_corrupt_pool() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 2, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    let input = [1_u8; 16];
    let mut output = [0_u8; 16];
    let token = queue
        .submit(&transport, &[&input], &mut [&mut output])
        .expect("submission should succeed");
    assert_eq!(queue.available_descriptors(), 6);

    // Malicious device rewrites DMA descriptor slots into a cycle pointing
    // back at `token` and out-of-range indices. Because `release_chain`
    // walks the driver-private shadow table, reclamation stays bounded and
    // returns the exact original descriptors.
    split(&queue).device_corrupt_descriptor(
        token,
        super::split::Descriptor {
            addr: 0,
            len: 0,
            flags: DESC_F_NEXT,
            next: token,
        },
    );
    split(&queue).device_corrupt_descriptor(
        1,
        super::split::Descriptor {
            addr: 0,
            len: 0,
            flags: DESC_F_NEXT,
            next: 99,
        },
    );

    split(&queue).device_complete(token, 16);
    assert_eq!(queue.pop_used_with_len(), Ok(Some((token, 16))));
    assert_eq!(queue.available_descriptors(), 8);
}

#[test]
fn split_used_idx_jumping_past_in_flight_is_a_device_fault() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::empty()))
        .expect("queue should initialize");

    let buffer = [1_u8; 8];
    let token = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("submission should succeed");
    let free_before = queue.available_descriptors();

    // Only one chain is in flight, but the device jumps `used.idx` ahead by 4.
    split(&queue).device_poison_used_slot(0, u32::from(token), 8);
    split(&queue).device_set_used_idx(4);
    assert_faulted_without_touching_the_pool(&transport, &mut queue, free_before);
}

#[test]
fn split_in_order_batch_exceeding_announced_used_idx_is_a_device_fault() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::IN_ORDER))
        .expect("queue should initialize");

    let buffer = [1_u8; 8];
    let _first = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("first submission should succeed");
    let _second = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("second submission should succeed");
    let third = queue
        .submit(&transport, &[&buffer], &mut [])
        .expect("third submission should succeed");
    let free_before = queue.available_descriptors();

    // Device names the 3rd in-flight chain (a batch of 3) but only advances
    // `used.idx` by 1. Accepting it would advance `last_used_idx` past `used.idx`.
    split(&queue).device_complete_batch(third, 8, 1);
    assert_faulted_without_touching_the_pool(&transport, &mut queue, free_before);
}

#[test]
fn packed_unexpected_wrap_and_half_flipped_flags_are_ignored_until_valid() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::RING_PACKED))
        .expect("packed queue should initialize");

    let mut output = [0_u8; 16];
    let id = queue
        .submit(&transport, &[], &mut [&mut output])
        .expect("submission should succeed");

    // Stale wrap (both clear when `used_wrap == true`), half-flipped USED
    // only, and driver-available AVAIL only must all report no completion.
    for non_used_flags in [0_u16, PACKED_F_USED, PACKED_F_AVAIL] {
        packed(&queue).device_set_flags(0, non_used_flags);
        assert!(!queue.has_pending_used());
        assert_eq!(queue.pop_used_with_len(), Ok(None));
        assert!(!queue.is_faulted());
    }

    // Valid completion with both AVAIL and USED matching `used_wrap == true`.
    packed(&queue).device_complete(0, true, id, 16);
    assert!(queue.has_pending_used());
    assert_eq!(queue.pop_used_with_len(), Ok(Some((id, 16))));
    assert_eq!(queue.available_descriptors(), 8);
}

#[test]
fn packed_spurious_used_when_idle_faults_without_mutating_state() {
    let transport = transport();
    let mut queue = VirtQueue::new(&transport, 0, 8, 1, features(VirtioFeatures::RING_PACKED))
        .expect("packed queue should initialize");

    packed(&queue).device_complete(0, true, 0, 0);
    assert_faulted_without_touching_the_pool(&transport, &mut queue, 8);
}

#[test]
fn split_and_packed_oversized_used_len_is_returned_without_ub() {
    for extra in [VirtioFeatures::empty(), VirtioFeatures::RING_PACKED] {
        let transport = transport();
        let mut queue =
            VirtQueue::new(&transport, 0, 8, 1, features(extra)).expect("queue should initialize");
        let mut output = [0_u8; 16];
        let id = queue
            .submit(&transport, &[], &mut [&mut output])
            .expect("submission should succeed");

        match &queue.ring {
            Ring::Split(ring) => ring.device_complete(id, u32::MAX),
            Ring::Packed(ring) => ring.device_complete(0, true, id, u32::MAX),
        }
        assert_eq!(queue.pop_used_with_len(), Ok(Some((id, u32::MAX))));
        assert_eq!(queue.available_descriptors(), 8);
    }
}
