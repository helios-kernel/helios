#![cfg(all(not(loom), feature = "runtime"))]

use std::cell::Cell;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;

use bytes::Bytes;
use futures_lite::future::block_on;
use helios_sync::{
    Mutex, Notify, NotifyWaiter, ProgressSignal, RawMutex, RawMutexLease, RawRwLock,
    RawRwLockReadLease, RawRwLockWriteLease, RwLock, TryRead, TryReadInto, TryWrite, TryWriteSlice,
    byte_channel,
};

thread_local! {
    static MASK_DEPTH: Cell<usize> = const { Cell::new(0) };
}

struct CheckingInterruptMask;

impl helios_hal::critical_section::LocalInterruptMask for CheckingInterruptMask {
    fn mask() -> bool {
        MASK_DEPTH.with(|depth| {
            let prev = depth.get();
            depth.set(prev + 1);
            prev == 0
        })
    }

    unsafe fn restore(was_enabled: bool) {
        MASK_DEPTH.with(|depth| {
            let prev = depth.get();
            assert!(prev > 0, "local interrupt mask depth underflowed");
            let next = prev - 1;
            depth.set(next);
            assert_eq!(
                was_enabled,
                next == 0,
                "local interrupt mask restore token mismatch"
            );
        });
    }
}

helios_hal::critical_section::set_local_interrupt_mask_impl!(CheckingInterruptMask);

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

struct CheckingWaker {
    wakes: AtomicUsize,
}

impl CheckingWaker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            wakes: AtomicUsize::new(0),
        })
    }
}

impl Wake for CheckingWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        MASK_DEPTH.with(|depth| {
            assert_eq!(depth.get(), 0, "Waker::wake called with interrupts masked");
        });
        self.wakes.fetch_add(1, Ordering::AcqRel);
    }
}

#[test]
fn state_machine_notify_and_progress_signal_invariants() {
    let mut rng = SplitMix64::new(0x51a7_e001);
    let steps = if cfg!(miri) { 80 } else { 1500 };

    let notify = Notify::new();
    let signal = ProgressSignal::new();
    let wakers: [Waker; 4] = core::array::from_fn(|_| Waker::from(CheckingWaker::new()));

    let mut inline_slots: [Option<Pin<Box<helios_sync::Notified<'_>>>>; 6] = [const { None }; 6];
    let mut detached_slots: [Option<NotifyWaiter>; 6] = [const { None }; 6];
    let mut progress_slots: [Option<Pin<Box<helios_sync::ProgressChanged<'_>>>>; 6] =
        [const { None }; 6];

    for _ in 0..steps {
        match rng.next_usize(12) {
            0 => {
                let idx = rng.next_usize(inline_slots.len());
                inline_slots[idx] = Some(Box::pin(notify.notified()));
            }
            1 => {
                let idx = rng.next_usize(inline_slots.len());
                if let Some(fut) = inline_slots[idx].as_mut() {
                    let mut cx = Context::from_waker(&wakers[rng.next_usize(wakers.len())]);
                    if fut.as_mut().poll(&mut cx).is_ready() {
                        inline_slots[idx] = None;
                    }
                }
            }
            2 => {
                let idx = rng.next_usize(inline_slots.len());
                inline_slots[idx] = None;
            }
            3 => {
                let idx = rng.next_usize(detached_slots.len());
                detached_slots[idx] = Some(notify.waiter());
            }
            4 => {
                let idx = rng.next_usize(detached_slots.len());
                if let Some(waiter) = detached_slots[idx].as_mut() {
                    let mut cx = Context::from_waker(&wakers[rng.next_usize(wakers.len())]);
                    let _ = notify.poll_notified(&mut cx, waiter);
                }
            }
            5 => {
                let idx = rng.next_usize(detached_slots.len());
                detached_slots[idx] = None;
            }
            6 => notify.notify_one(),
            7 => notify.notify_count(rng.next_usize(5)),
            8 => notify.notify_one_coalesced(),
            9 => notify.notify_all(),
            10 => {
                let idx = rng.next_usize(progress_slots.len());
                match rng.next_usize(3) {
                    0 => progress_slots[idx] = Some(Box::pin(signal.changed(signal.mark()))),
                    1 => {
                        if let Some(fut) = progress_slots[idx].as_mut() {
                            let mut cx = Context::from_waker(&wakers[rng.next_usize(wakers.len())]);
                            if fut.as_mut().poll(&mut cx).is_ready() {
                                progress_slots[idx] = None;
                            }
                        }
                    }
                    _ => progress_slots[idx] = None,
                }
            }
            _ => signal.signal(),
        }
    }

    // Drop every waiter slot and verify both primitives remain reusable.
    for slot in &mut inline_slots {
        *slot = None;
    }
    for slot in &mut detached_slots {
        *slot = None;
    }
    for slot in &mut progress_slots {
        *slot = None;
    }

    let mark = signal.mark();
    signal.signal();
    block_on(signal.changed(mark));

    notify.notify_one();
    block_on(notify.notified());
}

#[test]
fn state_machine_raw_mutex_and_rwlock_invariants() {
    let mut rng = SplitMix64::new(0x51a7_e002);
    let steps = if cfg!(miri) { 100 } else { 2000 };
    let wakers: [Waker; 4] = core::array::from_fn(|_| Waker::from(CheckingWaker::new()));

    // RawMutex state machine: active leases must never exceed 1.
    {
        type MutexFut<'a> = Pin<Box<dyn Future<Output = RawMutexLease<'a>> + 'a>>;
        let mutex = RawMutex::new();
        let mut futs: [Option<MutexFut<'_>>; 6] = [const { None }; 6];
        let mut leases: Vec<RawMutexLease<'_>> = Vec::new();

        for _ in 0..steps {
            assert!(leases.len() <= 1, "RawMutex granted two concurrent leases");
            match rng.next_usize(5) {
                0 => {
                    let idx = rng.next_usize(futs.len());
                    futs[idx] = Some(Box::pin(mutex.lock()));
                }
                1 => {
                    let idx = rng.next_usize(futs.len());
                    if let Some(fut) = futs[idx].as_mut() {
                        let mut cx = Context::from_waker(&wakers[rng.next_usize(wakers.len())]);
                        if let Poll::Ready(lease) = fut.as_mut().poll(&mut cx) {
                            futs[idx] = None;
                            leases.push(lease);
                        }
                    }
                }
                2 => {
                    let idx = rng.next_usize(futs.len());
                    futs[idx] = None;
                }
                3 => {
                    if let Some(lease) = mutex.try_lock() {
                        leases.push(lease);
                    }
                }
                _ => {
                    leases.pop();
                }
            }
            assert!(leases.len() <= 1, "RawMutex granted two concurrent leases");
        }
        drop(leases);
        for slot in &mut futs {
            *slot = None;
        }
        assert!(
            mutex.try_lock().is_some(),
            "RawMutex must be unlocked once all leases and futures are dropped"
        );
    }

    // RawRwLock state machine: never (readers > 0 && writers > 0) and never writers > 1.
    {
        type ReadFut<'a> = Pin<Box<dyn Future<Output = RawRwLockReadLease<'a>> + 'a>>;
        type WriteFut<'a> = Pin<Box<dyn Future<Output = RawRwLockWriteLease<'a>> + 'a>>;
        let rw = RawRwLock::new();
        let mut read_futs: [Option<ReadFut<'_>>; 6] = [const { None }; 6];
        let mut write_futs: [Option<WriteFut<'_>>; 4] = [const { None }; 4];
        let mut read_leases: Vec<RawRwLockReadLease<'_>> = Vec::new();
        let mut write_leases: Vec<RawRwLockWriteLease<'_>> = Vec::new();

        for _ in 0..steps {
            match rng.next_usize(10) {
                0 => {
                    let idx = rng.next_usize(read_futs.len());
                    read_futs[idx] = Some(Box::pin(rw.read()));
                }
                1 => {
                    let idx = rng.next_usize(read_futs.len());
                    if let Some(fut) = read_futs[idx].as_mut() {
                        let mut cx = Context::from_waker(&wakers[rng.next_usize(wakers.len())]);
                        if let Poll::Ready(lease) = fut.as_mut().poll(&mut cx) {
                            read_futs[idx] = None;
                            read_leases.push(lease);
                        }
                    }
                }
                2 => {
                    let idx = rng.next_usize(read_futs.len());
                    read_futs[idx] = None;
                }
                3 => {
                    let idx = rng.next_usize(write_futs.len());
                    write_futs[idx] = Some(Box::pin(rw.write()));
                }
                4 => {
                    let idx = rng.next_usize(write_futs.len());
                    if let Some(fut) = write_futs[idx].as_mut() {
                        let mut cx = Context::from_waker(&wakers[rng.next_usize(wakers.len())]);
                        if let Poll::Ready(lease) = fut.as_mut().poll(&mut cx) {
                            write_futs[idx] = None;
                            write_leases.push(lease);
                        }
                    }
                }
                5 => {
                    let idx = rng.next_usize(write_futs.len());
                    write_futs[idx] = None;
                }
                6 => {
                    if let Some(lease) = rw.try_read() {
                        read_leases.push(lease);
                    }
                }
                7 => {
                    if let Some(lease) = rw.try_write() {
                        write_leases.push(lease);
                    }
                }
                8 => {
                    read_leases.pop();
                }
                _ => {
                    write_leases.pop();
                }
            }
            assert!(
                write_leases.len() <= 1,
                "RawRwLock granted multiple concurrent write leases"
            );
            assert!(
                write_leases.is_empty() || read_leases.is_empty(),
                "RawRwLock granted read and write leases simultaneously"
            );
        }

        drop(read_leases);
        drop(write_leases);
        for slot in &mut read_futs {
            *slot = None;
        }
        for slot in &mut write_futs {
            *slot = None;
        }
        assert!(
            rw.try_write().is_some(),
            "RawRwLock must be completely unlocked after all leases and futures drop"
        );
    }
}

#[test]
fn state_machine_byte_channel_matches_fifo_oracle() {
    let mut rng = SplitMix64::new(0x51a7_e003);
    let steps = if cfg!(miri) { 60 } else { 800 };
    let (writer, reader) = byte_channel();
    let mut oracle = VecDeque::new();
    let mut next_byte: u8 = 0;

    for _ in 0..steps {
        match rng.next_usize(4) {
            0 => {
                let len = 1 + rng.next_usize(if cfg!(miri) { 256 } else { 4096 });
                let mut buf = Vec::with_capacity(len);
                for _ in 0..len {
                    buf.push(next_byte);
                    next_byte = next_byte.wrapping_add(1);
                }
                match writer.try_write_slice(&buf) {
                    TryWriteSlice::Written(n) => oracle.extend(&buf[..n]),
                    TryWriteSlice::Full => {}
                    TryWriteSlice::Closed => panic!("reader is open"),
                }
            }
            1 => {
                let len = 1 + rng.next_usize(if cfg!(miri) { 256 } else { 2048 });
                let mut buf = Vec::with_capacity(len);
                for _ in 0..len {
                    buf.push(next_byte);
                    next_byte = next_byte.wrapping_add(1);
                }
                match writer.try_write(Bytes::from(buf.clone())) {
                    TryWrite::Written => oracle.extend(&buf),
                    TryWrite::Full(_) => {}
                    TryWrite::Closed => panic!("reader is open"),
                }
            }
            2 => {
                let cap = 1 + rng.next_usize(if cfg!(miri) { 256 } else { 4096 });
                let mut out = vec![0u8; cap];
                match reader.try_read_into(&mut out) {
                    TryReadInto::Ready(n) => {
                        assert!(n > 0 && n <= cap);
                        for &byte in &out[..n] {
                            assert_eq!(oracle.pop_front(), Some(byte));
                        }
                    }
                    TryReadInto::Pending => assert!(oracle.is_empty()),
                    TryReadInto::Eof => panic!("writer is open"),
                }
            }
            _ => match reader.try_read_limit(1 + rng.next_usize(512)) {
                TryRead::Ready(chunk) => {
                    for &byte in &chunk {
                        assert_eq!(oracle.pop_front(), Some(byte));
                    }
                }
                TryRead::Pending => assert!(oracle.is_empty()),
                TryRead::Eof => panic!("writer is open"),
            },
        }
    }

    drop(writer);
    let mut drain = [0u8; 512];
    loop {
        match reader.try_read_into(&mut drain) {
            TryReadInto::Ready(n) => {
                for &byte in &drain[..n] {
                    assert_eq!(oracle.pop_front(), Some(byte));
                }
            }
            TryReadInto::Eof => break,
            TryReadInto::Pending => panic!("writer already dropped, must drain or EOF"),
        }
    }
    assert!(oracle.is_empty(), "oracle had unread bytes at EOF");
}

#[test]
fn stress_notify_multi_batch_mixed_cancel_and_broadcast() {
    let rounds = if cfg!(miri) { 3 } else { 80 };
    let waiters_per_round = if cfg!(miri) { 4 } else { 20 };

    for round in 0..rounds {
        let notify = Arc::new(Notify::new());
        let done = Arc::new(AtomicBool::new(false));
        let completed = Arc::new(AtomicUsize::new(0));

        thread::scope(|scope| {
            for i in 0..waiters_per_round {
                let notify = notify.clone();
                let done = done.clone();
                let completed = completed.clone();
                scope.spawn(move || {
                    if i % 5 == 0 {
                        // Cancellation worker: park then drop immediately.
                        let mut fut = pin!(notify.notified());
                        let mut cx = Context::from_waker(Waker::noop());
                        let _ = fut.as_mut().poll(&mut cx);
                        thread::yield_now();
                    } else if i % 3 == 0 {
                        // Detached `NotifyWaiter` worker.
                        let mut w = notify.waiter();
                        block_on(core::future::poll_fn(|cx| {
                            loop {
                                if done.load(Ordering::Acquire) {
                                    return Poll::Ready(());
                                }
                                if notify.poll_notified(cx, &mut w).is_pending() {
                                    return Poll::Pending;
                                }
                            }
                        }));
                        completed.fetch_add(1, Ordering::AcqRel);
                    } else {
                        // Inline `Notified` worker.
                        block_on(async {
                            loop {
                                let wait = notify.notified();
                                if done.load(Ordering::Acquire) {
                                    break;
                                }
                                wait.await;
                            }
                        });
                        completed.fetch_add(1, Ordering::AcqRel);
                    }
                });
            }

            if round % 2 == 0 {
                notify.notify_count(waiters_per_round);
            } else {
                notify.notify_one_coalesced();
            }
            done.store(true, Ordering::Release);
            notify.notify_all();
        });

        let expected = (0..waiters_per_round).filter(|i| i % 5 != 0).count();
        assert_eq!(completed.load(Ordering::Acquire), expected);
    }
}

#[test]
fn stress_mutex_and_rwlock_contention_with_cancellations() {
    let iters = if cfg!(miri) { 6 } else { 200 };

    // Mutex stress with concurrent cancellations.
    {
        let mutex = Arc::new(Mutex::new(0usize));
        let stop = Arc::new(AtomicBool::new(false));
        let workers = if cfg!(miri) { 2 } else { 4 };

        thread::scope(|scope| {
            let m_cancel = mutex.clone();
            let s_cancel = stop.clone();
            scope.spawn(move || {
                let mut cx = Context::from_waker(Waker::noop());
                while !s_cancel.load(Ordering::Acquire) {
                    let mut fut = pin!(m_cancel.lock());
                    let _ = fut.as_mut().poll(&mut cx);
                    thread::yield_now();
                }
            });

            let mut worker_handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let m = mutex.clone();
                worker_handles.push(scope.spawn(move || {
                    block_on(async {
                        for _ in 0..iters {
                            let mut guard = m.lock().await;
                            *guard += 1;
                            drop(guard);
                        }
                    });
                }));
            }

            for handle in worker_handles {
                handle.join().expect("mutex worker panicked");
            }
            stop.store(true, Ordering::Release);
        });

        assert_eq!(*block_on(mutex.lock()), workers * iters);
    }

    // RwLock stress with concurrent readers, writers, and cancellations.
    {
        let rw = Arc::new(RwLock::new(0usize));
        let writers = if cfg!(miri) { 1 } else { 2 };
        let readers = if cfg!(miri) { 2 } else { 4 };
        let cancel_iters = if cfg!(miri) { 6 } else { 200 };

        thread::scope(|scope| {
            for w_idx in 0..writers {
                let rw = rw.clone();
                scope.spawn(move || {
                    block_on(async {
                        for _ in 0..iters {
                            let mut guard = rw.write().await;
                            *guard += 1;
                            drop(guard);
                        }
                    });
                    let _ = w_idx;
                });
            }

            for _ in 0..readers {
                let rw = rw.clone();
                scope.spawn(move || {
                    block_on(async {
                        let mut last = 0usize;
                        for _ in 0..iters {
                            let guard = rw.read().await;
                            assert!(*guard >= last, "RwLock observed non-monotonic value");
                            last = *guard;
                            drop(guard);
                        }
                    });
                });
            }

            let rw_cancel = rw.clone();
            scope.spawn(move || {
                let mut cx = Context::from_waker(Waker::noop());
                for i in 0..cancel_iters {
                    if i % 2 == 0 {
                        let mut fut = pin!(rw_cancel.read());
                        let _ = fut.as_mut().poll(&mut cx);
                    } else {
                        let mut fut = pin!(rw_cancel.write());
                        let _ = fut.as_mut().poll(&mut cx);
                    }
                    thread::yield_now();
                }
            });
        });

        assert_eq!(*block_on(rw.read()), writers * iters);
    }
}

#[test]
fn stress_byte_channel_multi_producer_consumer_stream() {
    let (writer, reader) = byte_channel();
    let producers = 2usize;
    let chunks_per_producer = if cfg!(miri) { 4 } else { 128 };
    let chunk_size = if cfg!(miri) { 64 } else { 1024 };
    let expected_bytes = producers * chunks_per_producer * chunk_size;

    let read_total = Arc::new(AtomicUsize::new(0));
    let read_checksum = Arc::new(AtomicUsize::new(0));

    thread::scope(|scope| {
        for p in 0..producers {
            let w = writer.clone();
            scope.spawn(move || {
                let payload = vec![(p as u8).wrapping_add(1); chunk_size];
                block_on(async {
                    for _ in 0..chunks_per_producer {
                        w.write(Bytes::from(payload.clone()))
                            .await
                            .expect("readers stay open until all producers finish");
                    }
                });
            });
        }
        drop(writer);

        for _ in 0..2 {
            let r = reader.clone();
            let total = read_total.clone();
            let checksum = read_checksum.clone();
            scope.spawn(move || {
                let mut buf = [0u8; 512];
                let mut wait = r.wait_state();
                block_on(async {
                    loop {
                        let n =
                            core::future::poll_fn(|cx| r.poll_read_into(cx, &mut wait, &mut buf))
                                .await;
                        if n == 0 {
                            break;
                        }
                        total.fetch_add(n, Ordering::Relaxed);
                        let sum: usize = buf[..n].iter().map(|&b| b as usize).sum();
                        checksum.fetch_add(sum, Ordering::Relaxed);
                    }
                });
            });
        }
        drop(reader);
    });

    assert_eq!(read_total.load(Ordering::Acquire), expected_bytes);
    let expected_checksum: usize = (0..producers)
        .map(|p| (p + 1) * chunks_per_producer * chunk_size)
        .sum();
    assert_eq!(read_checksum.load(Ordering::Acquire), expected_checksum);
}
