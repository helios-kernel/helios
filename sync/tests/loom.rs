#![cfg(all(loom, feature = "runtime"))]

use core::cell::Cell;
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use helios_sync::{Notify, ProgressSignal, RawMutex, RawRwLock, TryWriteSlice, byte_channel};
use loom::cell::UnsafeCell;
use loom::future::block_on;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use loom::thread;

loom::thread_local! {
    static LOOM_MASK_DEPTH: Cell<usize> = Cell::new(0);
}

struct LoomInterruptMask;

impl helios_hal::critical_section::LocalInterruptMask for LoomInterruptMask {
    fn mask() -> bool {
        LOOM_MASK_DEPTH.with(|depth| {
            let prev = depth.get();
            depth.set(prev + 1);
            prev == 0
        })
    }

    unsafe fn restore(was_enabled: bool) {
        LOOM_MASK_DEPTH.with(|depth| {
            let prev = depth.get();
            assert!(prev > 0, "loom local interrupt mask depth underflowed");
            let next = prev - 1;
            depth.set(next);
            assert_eq!(
                was_enabled,
                next == 0,
                "loom local interrupt mask restore token mismatch"
            );
        });
    }
}

helios_hal::critical_section::set_local_interrupt_mask_impl!(LoomInterruptMask);

fn bounded_model(preemption_bound: usize, f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(preemption_bound);
    builder.check(f);
}

#[test]
fn notify_one_and_notified_no_lost_wake() {
    loom::model(|| {
        let notify = Arc::new(Notify::new());
        let published = Arc::new(AtomicBool::new(false));

        let n2 = notify.clone();
        let p2 = published.clone();
        let producer = thread::spawn(move || {
            p2.store(true, Ordering::Release);
            n2.notify_one();
        });

        block_on(async {
            notify.notified().await;
            assert!(published.load(Ordering::Acquire));
        });

        producer.join().expect("producer thread panicked");
    });
}

#[test]
fn notify_all_arm_before_test_no_lost_wake() {
    loom::model(|| {
        let notify = Arc::new(Notify::new());
        let flag = Arc::new(AtomicBool::new(false));

        let n2 = notify.clone();
        let f2 = flag.clone();
        let producer = thread::spawn(move || {
            f2.store(true, Ordering::Release);
            n2.notify_all();
        });

        block_on(async {
            loop {
                let wait = notify.notified();
                if flag.load(Ordering::Acquire) {
                    break;
                }
                wait.await;
            }
        });

        producer.join().expect("producer thread panicked");
    });
}

#[test]
fn notify_concurrent_cancel_forwards_permit() {
    bounded_model(2, || {
        let notify = Arc::new(Notify::new());

        let n_cancel = notify.clone();
        let canceller = thread::spawn(move || {
            let mut fut = pin!(n_cancel.notified());
            let mut cx = Context::from_waker(Waker::noop());
            let _ = fut.as_mut().poll(&mut cx);
            // Drop `fut` whether it completed, was woken, or remained parked.
        });

        let n_waiter = notify.clone();
        let waiter = thread::spawn(move || {
            block_on(n_waiter.notified());
        });

        // Two permits guarantee `waiter` completes even if `canceller` claims one;
        // if `canceller` drops after being woken without claiming, it must forward.
        notify.notify_one();
        notify.notify_one();

        canceller.join().expect("canceller thread panicked");
        waiter.join().expect("waiter thread panicked");
    });
}

#[test]
fn notify_waiter_detached_queue_lazy_init_and_notify() {
    bounded_model(2, || {
        let notify = Arc::new(Notify::new());
        let flag = Arc::new(AtomicBool::new(false));

        let n1 = notify.clone();
        let f1 = flag.clone();
        let t1 = thread::spawn(move || {
            let mut w = n1.waiter();
            block_on(poll_fn(|cx| {
                if f1.load(Ordering::Acquire) {
                    return Poll::Ready(());
                }
                let _ = n1.poll_notified(cx, &mut w);
                if f1.load(Ordering::Acquire) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));
        });

        let n2 = notify.clone();
        let f2 = flag.clone();
        let t2 = thread::spawn(move || {
            let mut w = n2.waiter();
            block_on(poll_fn(|cx| {
                if f2.load(Ordering::Acquire) {
                    return Poll::Ready(());
                }
                let _ = n2.poll_notified(cx, &mut w);
                if f2.load(Ordering::Acquire) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));
        });

        flag.store(true, Ordering::Release);
        notify.notify_all();

        t1.join().expect("detached waiter 1 panicked");
        t2.join().expect("detached waiter 2 panicked");
    });
}

#[test]
fn notify_waiter_outlives_notify_concurrent_drop() {
    loom::model(|| {
        let notify = Notify::new();
        let mut w1 = notify.waiter();
        let mut w2 = notify.waiter();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(notify.poll_notified(&mut cx, &mut w1).is_pending());
        assert!(notify.poll_notified(&mut cx, &mut w2).is_pending());

        let t1 = thread::spawn(move || drop(w1));
        let t2 = thread::spawn(move || drop(w2));
        drop(notify);

        t1.join().expect("waiter 1 drop panicked");
        t2.join().expect("waiter 2 drop panicked");
    });
}

#[test]
fn progress_signal_dekker_handshake_no_lost_wake() {
    loom::model(|| {
        let signal = Arc::new(ProgressSignal::new());
        let state = Arc::new(AtomicUsize::new(0));

        let s2 = signal.clone();
        let st2 = state.clone();
        let producer = thread::spawn(move || {
            st2.store(1, Ordering::Release);
            s2.signal();
        });

        block_on(async {
            loop {
                let mark = signal.mark();
                if state.load(Ordering::Acquire) == 1 {
                    break;
                }
                signal.changed(mark).await;
            }
        });

        producer.join().expect("producer thread panicked");
    });
}

#[test]
fn progress_signal_concurrent_cancel_and_signal() {
    loom::model(|| {
        let signal = Arc::new(ProgressSignal::new());
        let s2 = signal.clone();

        let producer = thread::spawn(move || {
            s2.signal();
        });

        {
            let mark = signal.mark();
            let mut fut = pin!(signal.changed(mark));
            let mut cx = Context::from_waker(Waker::noop());
            let _ = fut.as_mut().poll(&mut cx);
        }

        producer.join().expect("signal thread panicked");
    });
}

#[test]
fn raw_mutex_mutual_exclusion_under_weak_memory() {
    loom::model(|| {
        let mutex = Arc::new(RawMutex::new());
        let cell = Arc::new(UnsafeCell::new(0usize));

        let m2 = mutex.clone();
        let c2 = cell.clone();
        let t = thread::spawn(move || {
            block_on(async {
                let _lease = m2.lock().await;
                c2.with_mut(|ptr| {
                    // SAFETY: `RawMutex` guarantees exclusive access; Loom verifies no data race.
                    unsafe { *ptr += 1 };
                });
            });
        });

        block_on(async {
            let _lease = mutex.lock().await;
            cell.with_mut(|ptr| {
                // SAFETY: `RawMutex` guarantees exclusive access; Loom verifies no data race.
                unsafe { *ptr += 1 };
            });
        });

        t.join().expect("mutex worker panicked");
        cell.with(|ptr| {
            // SAFETY: both threads have joined.
            assert_eq!(unsafe { *ptr }, 2);
        });
    });
}

#[test]
fn raw_mutex_cancel_after_grant_hands_off() {
    bounded_model(2, || {
        let mutex = Arc::new(RawMutex::new());
        let initial = mutex.try_lock().expect("initial lock");

        let m1 = mutex.clone();
        let canceller = thread::spawn(move || {
            let mut fut = pin!(m1.lock());
            let mut cx = Context::from_waker(Waker::noop());
            let _ = fut.as_mut().poll(&mut cx);
        });

        let m2 = mutex.clone();
        let waiter = thread::spawn(move || {
            block_on(async {
                let _lease = m2.lock().await;
            });
        });

        drop(initial);

        canceller.join().expect("canceller panicked");
        waiter.join().expect("waiter panicked");
        assert!(mutex.try_lock().is_some());
    });
}

#[test]
fn raw_rwlock_reader_writer_exclusion_under_weak_memory() {
    bounded_model(2, || {
        let lock = Arc::new(RawRwLock::new());
        let cell = Arc::new(UnsafeCell::new(0usize));

        let l_r1 = lock.clone();
        let c_r1 = cell.clone();
        let r1 = thread::spawn(move || {
            block_on(async {
                let _lease = l_r1.read().await;
                c_r1.with(|ptr| {
                    // SAFETY: shared read lease prevents concurrent writers; Loom verifies.
                    let v = unsafe { *ptr };
                    assert!(v <= 1);
                });
            });
        });

        let l_w = lock.clone();
        let c_w = cell.clone();
        let w = thread::spawn(move || {
            block_on(async {
                let _lease = l_w.write().await;
                c_w.with_mut(|ptr| {
                    // SAFETY: exclusive write lease prevents concurrent readers/writers; Loom verifies.
                    unsafe { *ptr += 1 };
                });
            });
        });

        block_on(async {
            let _lease = lock.read().await;
            cell.with(|ptr| {
                // SAFETY: shared read lease prevents concurrent writers; Loom verifies.
                let v = unsafe { *ptr };
                assert!(v <= 1);
            });
        });

        r1.join().expect("reader thread panicked");
        w.join().expect("writer thread panicked");
        cell.with(|ptr| {
            // SAFETY: all threads joined.
            assert_eq!(unsafe { *ptr }, 1);
        });
    });
}

#[test]
fn raw_rwlock_cancel_after_write_grant_hands_off() {
    bounded_model(2, || {
        let lock = Arc::new(RawRwLock::new());
        let initial = lock.try_write().expect("initial write");

        let l1 = lock.clone();
        let canceller = thread::spawn(move || {
            let mut fut = pin!(l1.write());
            let mut cx = Context::from_waker(Waker::noop());
            let _ = fut.as_mut().poll(&mut cx);
        });

        let l2 = lock.clone();
        let waiter = thread::spawn(move || {
            block_on(async {
                let _lease = l2.write().await;
            });
        });

        drop(initial);

        canceller.join().expect("canceller panicked");
        waiter.join().expect("waiter panicked");
        assert!(lock.try_write().is_some());
    });
}

#[test]
fn raw_rwlock_cancel_waiting_writer_unblocks_reader() {
    bounded_model(2, || {
        let lock = Arc::new(RawRwLock::new());
        let holder = lock.try_read().expect("initial read");

        let l_writer = lock.clone();
        let writer = thread::spawn(move || {
            let mut fut = pin!(l_writer.write());
            let mut cx = Context::from_waker(Waker::noop());
            let _ = fut.as_mut().poll(&mut cx);
        });

        let l_reader = lock.clone();
        let reader = thread::spawn(move || {
            block_on(async {
                let _lease = l_reader.read().await;
            });
        });

        writer.join().expect("writer canceller panicked");
        // Even while `holder` still holds a shared read lease, dropping the
        // waiting writer must allow `reader` to acquire without deadlocking.
        reader.join().expect("queued reader panicked");
        drop(holder);
        assert!(lock.try_write().is_some());
    });
}

#[test]
fn byte_channel_dekker_write_read_no_lost_wake() {
    bounded_model(2, || {
        let (writer, reader) = byte_channel();

        let producer = thread::spawn(move || {
            assert_eq!(writer.try_write_slice(b"hi"), TryWriteSlice::Written(2));
            drop(writer);
        });

        block_on(async {
            let chunk = reader.read().await.expect("bytes must arrive before EOF");
            assert_eq!(&chunk[..], b"hi");
            assert!(reader.read().await.is_none());
        });

        producer.join().expect("producer panicked");
    });
}

#[test]
fn byte_channel_concurrent_close_reader_and_push() {
    loom::model(|| {
        let (writer, reader) = byte_channel();

        let closer = thread::spawn(move || {
            reader.close();
        });

        let res = writer.try_write_slice(b"abc");
        assert!(matches!(
            res,
            TryWriteSlice::Written(3) | TryWriteSlice::Closed
        ));

        closer.join().expect("closer panicked");
        assert_eq!(writer.try_write_slice(b"x"), TryWriteSlice::Closed);
    });
}

#[test]
fn byte_channel_concurrent_close_writer_and_read() {
    bounded_model(2, || {
        let (writer, reader) = byte_channel();

        let closer = thread::spawn(move || {
            assert_eq!(writer.try_write_slice(b"ok"), TryWriteSlice::Written(2));
            drop(writer);
        });

        block_on(async {
            let mut out = [0u8; 4];
            let mut got = 0usize;
            let mut wait = reader.wait_state();
            loop {
                let n = poll_fn(|cx| reader.poll_read_into(cx, &mut wait, &mut out[got..])).await;
                if n == 0 {
                    break;
                }
                got += n;
            }
            assert_eq!(&out[..got], b"ok");
        });

        closer.join().expect("closer panicked");
    });
}

#[test]
fn notify_one_coalesced_delivers_at_least_one_wake() {
    loom::model(|| {
        let notify = Arc::new(Notify::new());
        let flag = Arc::new(AtomicBool::new(false));

        let n2 = notify.clone();
        let f2 = flag.clone();
        let producer = thread::spawn(move || {
            f2.store(true, Ordering::Release);
            n2.notify_one_coalesced();
            n2.notify_one_coalesced();
        });

        block_on(async {
            while !flag.load(Ordering::Acquire) {
                notify.notified().await;
            }
        });

        producer.join().expect("producer panicked");
    });
}

#[test]
fn raw_rwlock_two_readers_unlock_hand_off_to_writer_without_race() {
    bounded_model(2, || {
        let lock = std::sync::Arc::new(RawRwLock::new());
        let cell = Arc::new(UnsafeCell::new(0usize));

        let r1 = lock.try_read_owned().expect("initial reader 1");
        let r2 = lock.try_read_owned().expect("initial reader 2");

        let l_w = lock.clone();
        let c_w = cell.clone();
        let writer = thread::spawn(move || {
            block_on(async {
                let _lease = l_w.write().await;
                c_w.with_mut(|ptr| {
                    // SAFETY: exclusive write lease after both readers drop; Loom checks release-sequence sync.
                    unsafe { *ptr = 42 };
                });
            });
        });

        let c_r2 = cell.clone();
        let reader2 = thread::spawn(move || {
            c_r2.with(|ptr| {
                // SAFETY: `r2` holds shared read lease.
                assert_eq!(unsafe { *ptr }, 0);
            });
            drop(r2);
        });

        cell.with(|ptr| {
            // SAFETY: `r1` holds shared read lease.
            assert_eq!(unsafe { *ptr }, 0);
        });
        drop(r1);

        reader2.join().expect("reader 2 panicked");
        writer.join().expect("writer panicked");
        cell.with(|ptr| {
            // SAFETY: all threads joined.
            assert_eq!(unsafe { *ptr }, 42);
        });
    });
}

#[test]
fn raw_rwlock_writer_unlock_grants_reader_immediate_drop() {
    loom::model(|| {
        let lock = Arc::new(RawRwLock::new());
        let cell = Arc::new(UnsafeCell::new(7usize));
        let writer_lease = lock.try_write().expect("initial write");

        let l_r = lock.clone();
        let c_r = cell.clone();
        let reader = thread::spawn(move || {
            block_on(async {
                let lease = l_r.read().await;
                c_r.with(|ptr| {
                    // SAFETY: `lease` holds shared read access synchronized with writer release.
                    assert_eq!(unsafe { *ptr }, 99);
                });
                drop(lease);
            });
        });

        cell.with_mut(|ptr| {
            // SAFETY: `writer_lease` holds exclusive write access.
            unsafe { *ptr = 99 };
        });
        drop(writer_lease);

        reader.join().expect("reader panicked");
        assert!(lock.try_write().is_some());
    });
}

#[test]
fn notify_one_coalesced_two_producers_never_loses_state_visibility() {
    bounded_model(2, || {
        let notify = Arc::new(Notify::new());
        let bits = Arc::new(AtomicUsize::new(0));

        let n1 = notify.clone();
        let b1 = bits.clone();
        let p1 = thread::spawn(move || {
            b1.fetch_or(1, Ordering::Release);
            n1.notify_one_coalesced();
        });

        let n2 = notify.clone();
        let b2 = bits.clone();
        let p2 = thread::spawn(move || {
            b2.fetch_or(2, Ordering::Release);
            n2.notify_one_coalesced();
        });

        block_on(async {
            loop {
                if bits.load(Ordering::Acquire) == 3 {
                    break;
                }
                notify.notified().await;
            }
        });

        p1.join().expect("producer 1 panicked");
        p2.join().expect("producer 2 panicked");
        assert_eq!(bits.load(Ordering::Acquire), 3);
    });
}

#[test]
fn raw_rwlock_speculative_try_read_races_writer_unlock_and_queued_writer() {
    bounded_model(2, || {
        let lock = Arc::new(RawRwLock::new());
        let cell = Arc::new(UnsafeCell::new(0usize));
        let w1_lease = lock.try_write().expect("initial write");

        let l_w2 = lock.clone();
        let c_w2 = cell.clone();
        let w2 = thread::spawn(move || {
            block_on(async {
                let lease = l_w2.write().await;
                c_w2.with_mut(|ptr| {
                    // SAFETY: exclusive write lease held.
                    unsafe { *ptr += 10 };
                });
                drop(lease);
            });
        });

        let l_r = lock.clone();
        let c_r = cell.clone();
        let r = thread::spawn(move || {
            if let Some(lease) = l_r.try_read() {
                c_r.with(|ptr| {
                    // SAFETY: shared read lease held; value must be a valid
                    // published snapshot (1 or 11).
                    let v = unsafe { *ptr };
                    assert!(v == 1 || v == 11, "unexpected snapshot {v}");
                });
                drop(lease);
            }
        });

        cell.with_mut(|ptr| {
            // SAFETY: `w1_lease` holds exclusive write access.
            unsafe { *ptr = 1 };
        });
        drop(w1_lease);

        w2.join().expect("writer 2 panicked");
        r.join().expect("reader panicked");
        cell.with(|ptr| {
            // SAFETY: all threads joined.
            assert_eq!(unsafe { *ptr }, 11);
        });
        assert!(lock.try_write().is_some());
    });
}
