//! Microbenchmarks for `helios-sync` hot paths and SMP scaling.
//!
//! Run on the host with:
//! `cargo bench -p helios-sync --features runtime --bench hot_paths`

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::thread;

use divan::counter::{BytesCount, ItemsCount};
use divan::{AllocProfiler, Bencher};
use futures_lite::future::block_on;
use helios_hal::critical_section::LocalInterruptMask;
use helios_sync::{
    BYTE_CHANNEL_CAPACITY_BYTES, Notify, ProgressSignal, RawMutex, RawRwLock, TryRead, TryReadInto,
    TryWriteSlice, byte_channel,
};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

struct NoopInterruptMask;

impl LocalInterruptMask for NoopInterruptMask {
    fn mask() -> bool {
        true
    }

    unsafe fn restore(_was_enabled: bool) {}
}

helios_hal::critical_section::set_local_interrupt_mask_impl!(NoopInterruptMask);

const SPSC_TOTAL_BYTES: usize = 4 * 1024 * 1024;

fn main() {
    divan::main();
}

#[divan::bench_group]
mod progress_signal {
    use super::*;

    #[divan::bench]
    fn signal_uncontended(bencher: Bencher) {
        let signal = ProgressSignal::new();
        bencher.bench_local(|| {
            signal.signal();
        });
    }

    #[divan::bench]
    fn mark(bencher: Bencher) {
        let signal = ProgressSignal::new();
        bencher.bench_local(|| black_box(signal.mark()));
    }

    #[divan::bench(threads = [1, 2, 4, 8])]
    fn signal_contended(bencher: Bencher) {
        let signal = ProgressSignal::new();
        bencher.bench(|| {
            signal.signal();
        });
    }
}

#[divan::bench_group]
mod notify {
    use super::*;

    #[divan::bench]
    fn notify_one_uncontended(bencher: Bencher) {
        let notify = Notify::new();
        bencher.bench_local(|| {
            notify.notify_one();
        });
    }

    #[divan::bench]
    fn notify_one_round_trip(bencher: Bencher) {
        let notify = Notify::new();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        bencher.bench_local(|| {
            notify.notify_one();
            let mut fut = std::pin::pin!(notify.notified());
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(()));
        });
    }

    #[divan::bench]
    fn notify_one_coalesced_transition(bencher: Bencher) {
        let notify = Notify::new();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        bencher.bench_local(|| {
            notify.notify_one_coalesced();
            let mut fut = std::pin::pin!(notify.notified());
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(()));
        });
    }

    #[divan::bench]
    fn notify_one_coalesced_already_set(bencher: Bencher) {
        let notify = Notify::new();
        notify.notify_one_coalesced();
        bencher.bench_local(|| {
            notify.notify_one_coalesced();
        });
    }

    #[divan::bench]
    fn notify_all_uncontended(bencher: Bencher) {
        let notify = Notify::new();
        bencher.bench_local(|| {
            notify.notify_all();
        });
    }

    #[divan::bench]
    fn notify_one_two_thread_ping_pong(bencher: Bencher) {
        const ROUNDS: usize = 2048;
        bencher.counter(ItemsCount::new(ROUNDS)).bench_local(|| {
            let ping = Arc::new(Notify::new());
            let pong = Arc::new(Notify::new());
            let p1 = Arc::clone(&ping);
            let p2 = Arc::clone(&pong);
            let worker = thread::spawn(move || {
                block_on(async {
                    for _ in 0..ROUNDS {
                        p1.notified().await;
                        p2.notify_one();
                    }
                });
            });
            block_on(async {
                for _ in 0..ROUNDS {
                    ping.notify_one();
                    pong.notified().await;
                }
            });
            worker.join().expect("ping-pong worker panicked");
        });
    }
}

#[divan::bench_group]
mod raw_mutex {
    use super::*;

    #[divan::bench]
    fn try_lock_unlock(bencher: Bencher) {
        let mutex = RawMutex::new();
        bencher.bench_local(|| {
            let lease = mutex.try_lock().expect("uncontended mutex");
            black_box(&lease);
            drop(lease);
        });
    }

    #[divan::bench]
    fn async_lock_unlock_uncontended(bencher: Bencher) {
        let mutex = RawMutex::new();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        bencher.bench_local(|| {
            let mut fut = std::pin::pin!(mutex.lock());
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(lease) => {
                    black_box(&lease);
                    drop(lease);
                }
                Poll::Pending => panic!("uncontended async mutex returned Pending"),
            }
        });
    }

    #[divan::bench(threads = [1, 2, 4, 8])]
    fn async_lock_contended(bencher: Bencher) {
        let mutex = RawMutex::new();
        bencher.bench(|| {
            block_on(async {
                let lease = mutex.lock().await;
                black_box(&lease);
                drop(lease);
            });
        });
    }
}

#[divan::bench_group]
mod raw_rwlock {
    use super::*;

    #[divan::bench]
    fn try_read_unlock(bencher: Bencher) {
        let lock = RawRwLock::new();
        bencher.bench_local(|| {
            let lease = lock.try_read().expect("uncontended rwlock read");
            black_box(&lease);
            drop(lease);
        });
    }

    #[divan::bench]
    fn try_write_unlock(bencher: Bencher) {
        let lock = RawRwLock::new();
        bencher.bench_local(|| {
            let lease = lock.try_write().expect("uncontended rwlock write");
            black_box(&lease);
            drop(lease);
        });
    }

    #[divan::bench(threads = [1, 2, 4, 8])]
    fn read_scaling_threads(bencher: Bencher) {
        let lock = RawRwLock::new();
        bencher.bench(|| {
            let lease = lock.try_read().expect("reader-only rwlock");
            black_box(&lease);
            drop(lease);
        });
    }

    #[divan::bench(args = [2usize, 4, 8])]
    fn read_mostly_with_writer(bencher: Bencher, threads: usize) {
        const READER_OPS: usize = 2048;
        let lock = Arc::new(RawRwLock::new());
        bencher
            .counter(ItemsCount::new((threads - 1) * READER_OPS))
            .bench_local(|| {
                let stop = AtomicBool::new(false);
                thread::scope(|scope| {
                    let writer_lock = Arc::clone(&lock);
                    let stop_ref = &stop;
                    let writer = scope.spawn(move || {
                        let mut writes = 0usize;
                        block_on(async {
                            while !stop_ref.load(Ordering::Relaxed) {
                                let lease = writer_lock.write().await;
                                writes += 1;
                                black_box(&lease);
                                drop(lease);
                                thread::yield_now();
                            }
                        });
                        black_box(writes);
                    });

                    let readers: Vec<_> = (1..threads)
                        .map(|_| {
                            let reader_lock = Arc::clone(&lock);
                            scope.spawn(move || {
                                block_on(async {
                                    for _ in 0..READER_OPS {
                                        let lease = reader_lock.read().await;
                                        black_box(&lease);
                                        drop(lease);
                                    }
                                });
                            })
                        })
                        .collect();

                    for reader in readers {
                        reader.join().expect("reader thread panicked");
                    }
                    stop.store(true, Ordering::Relaxed);
                    writer.join().expect("writer thread panicked");
                });
            });
    }
}

#[divan::bench_group]
mod byte_channel_bench {
    use super::*;

    #[divan::bench(args = [64usize, 256])]
    fn inline_ping_pong(bencher: Bencher, chunk_len: usize) {
        let (writer, reader) = byte_channel();
        let src = vec![0xA5u8; chunk_len];
        let mut dst = vec![0u8; chunk_len];
        bencher.counter(BytesCount::new(chunk_len)).bench_local(|| {
            assert_eq!(
                writer.try_write_slice(&src),
                TryWriteSlice::Written(chunk_len)
            );
            assert_eq!(
                reader.try_read_into(&mut dst),
                TryReadInto::Ready(chunk_len)
            );
            black_box(dst[0]);
        });
    }

    #[divan::bench]
    fn try_read_empty(bencher: Bencher) {
        let (_writer, reader) = byte_channel();
        let mut dst = [0u8; 64];
        bencher.bench_local(|| {
            black_box(reader.try_read_into(&mut dst));
        });
    }

    #[divan::bench]
    fn heap_growth_to_256k(bencher: Bencher) {
        let chunk = vec![0x5Au8; 4096];
        let chunks = BYTE_CHANNEL_CAPACITY_BYTES / chunk.len();
        bencher
            .counter(BytesCount::new(BYTE_CHANNEL_CAPACITY_BYTES))
            .bench_local(|| {
                let (writer, reader) = byte_channel();
                for _ in 0..chunks {
                    assert_eq!(
                        writer.try_write_slice(&chunk),
                        TryWriteSlice::Written(chunk.len())
                    );
                }
                black_box(reader.buffered_len());
            });
    }

    #[divan::bench]
    fn steady_state_copy_64k(bencher: Bencher) {
        let (writer, reader) = byte_channel();
        let src = vec![0x3Cu8; 64 * 1024];
        let mut dst = vec![0u8; 64 * 1024];
        // Pre-grow the ring so this measures steady-state copy + wake overhead.
        assert_eq!(
            writer.try_write_slice(&src),
            TryWriteSlice::Written(src.len())
        );
        assert_eq!(
            reader.try_read_into(&mut dst),
            TryReadInto::Ready(dst.len())
        );
        bencher.counter(BytesCount::new(src.len())).bench_local(|| {
            assert_eq!(
                writer.try_write_slice(&src),
                TryWriteSlice::Written(src.len())
            );
            assert_eq!(
                reader.try_read_into(&mut dst),
                TryReadInto::Ready(dst.len())
            );
            black_box(dst[0]);
        });
    }

    #[divan::bench]
    fn steady_state_pop_bytes_64k(bencher: Bencher) {
        let (writer, reader) = byte_channel();
        let src = vec![0x3Cu8; 64 * 1024];
        assert_eq!(
            writer.try_write_slice(&src),
            TryWriteSlice::Written(src.len())
        );
        assert!(matches!(reader.try_read(), TryRead::Ready(_)));
        bencher.counter(BytesCount::new(src.len())).bench_local(|| {
            assert_eq!(
                writer.try_write_slice(&src),
                TryWriteSlice::Written(src.len())
            );
            let TryRead::Ready(popped) = reader.try_read() else {
                panic!("64 KiB chunk buffered");
            };
            black_box(popped.len());
        });
    }

    #[divan::bench(args = [1024usize, 16384, 65536])]
    fn spsc_two_thread_stream(bencher: Bencher, chunk_len: usize) {
        let src = vec![0x55u8; chunk_len];
        bencher
            .counter(BytesCount::new(SPSC_TOTAL_BYTES))
            .bench_local(|| {
                let (writer, reader) = byte_channel();
                let src_ref = src.as_slice();
                thread::scope(|scope| {
                    scope.spawn(move || {
                        block_on(async {
                            let mut sent = 0usize;
                            while sent < SPSC_TOTAL_BYTES {
                                let take = (SPSC_TOTAL_BYTES - sent).min(src_ref.len());
                                writer
                                    .write_slice(&src_ref[..take])
                                    .await
                                    .expect("reader stays open");
                                sent += take;
                            }
                        });
                    });

                    let mut dst = vec![0u8; chunk_len];
                    let mut received = 0usize;
                    let mut wait = reader.wait_state();
                    block_on(async {
                        while received < SPSC_TOTAL_BYTES {
                            let n = std::future::poll_fn(|cx| {
                                reader.poll_read_into(cx, &mut wait, &mut dst)
                            })
                            .await;
                            assert!(n > 0, "unexpected EOF before SPSC_TOTAL_BYTES");
                            received += n;
                        }
                    });
                    black_box(dst[0]);
                });
            });
    }
}
