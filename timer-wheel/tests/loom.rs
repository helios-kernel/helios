#![cfg(loom)]

use core::pin::pin;
use core::task::Waker;
use std::task::Wake;

use helios_timer_wheel::{NodeState, SleepNode, WheelGroup};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

#[derive(Default)]
struct LoomCountingWaker {
    wakes: AtomicUsize,
}

impl LoomCountingWaker {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    fn wakes(&self) -> usize {
        self.wakes.load(Ordering::Acquire)
    }
}

impl Wake for LoomCountingWaker {
    fn wake(self: std::sync::Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::AcqRel);
    }
}

fn bounded_model(preemption_bound: usize, f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(preemption_bound);
    builder.check(f);
}

/// Concurrent fire and drop on the same wheel must never cause use-after-free,
/// double-wake, or leave a node linked on the wheel.
#[test]
fn fire_and_drop_race_no_uaf_or_double_wake() {
    loom::model(|| {
        let group = Arc::new(WheelGroup::new([0]));
        let counter = LoomCountingWaker::new();

        let firer = {
            let node = Box::pin(SleepNode::new());
            node.register_waker(&Waker::from(counter.clone()));
            group.lock(0).register(node.as_ref(), 5);

            let firer_group = group.clone();
            let firer = thread::spawn(move || {
                if let Some(Some(waker)) = firer_group.lock(0).fire_next(5) {
                    waker.wake();
                }
            });

            // `node` is dropped and freed here while `firer` races to unlink
            // and fire it.
            drop(node);
            firer
        };
        firer.join().expect("firer thread panicked");

        assert!(counter.wakes() <= 1, "waker woken more than once");
        assert_eq!(group.lock(0).registered(), 0);
    });
}

/// Exhaustively verifies the `AtomicWaker` + `Firing`-before-`take` protocol:
/// a poller that registers a fresh waker and then tests `is_complete()` while
/// a firer fires the node must either observe `is_complete() == true` or have
/// its fresh waker woken.
#[test]
fn repoll_new_waker_races_fire_never_loses_wake() {
    loom::model(|| {
        let group = Arc::new(WheelGroup::new([0]));
        let w1 = LoomCountingWaker::new();
        let w2 = LoomCountingWaker::new();

        let node = pin!(SleepNode::new());
        node.register_waker(&Waker::from(w1.clone()));
        group.lock(0).register(node.as_ref(), 5);

        let firer_group = group.clone();
        let firer = thread::spawn(move || {
            if let Some(Some(waker)) = firer_group.lock(0).fire_next(5) {
                waker.wake();
            }
        });

        // Re-poll with a fresh waker and re-test completion state.
        node.register_waker(&Waker::from(w2.clone()));
        let observed_complete = node.is_complete();

        firer.join().expect("firer thread panicked");

        assert_eq!(node.state(), NodeState::Done);
        if !observed_complete {
            assert!(
                w2.wakes() >= 1,
                "poller returned Pending with waker2, yet waker2 was never woken"
            );
        }
        assert_eq!(group.lock(0).registered(), 0);
    });
}

/// Exhaustively verifies Linux `lock_hrtimer_base` home-following when a
/// concurrent `move_to` migrates a node from wheel 0 to wheel 1 while its
/// owner deregisters and drops it.
#[test]
fn move_to_races_deregister_follows_home() {
    loom::model(|| {
        let group = Arc::new(WheelGroup::new([0, 0]));

        let node = pin!(SleepNode::new());
        group.lock(0).register(node.as_ref(), 7);

        let migrator_group = group.clone();
        let migrator = thread::spawn(move || {
            let _ = migrator_group.move_to(0, 1, 1);
        });

        node.deregister();
        assert_eq!(node.state(), NodeState::Done);

        migrator.join().expect("migrator thread panicked");
        assert_eq!(group.lock(0).registered(), 0);
        assert_eq!(group.lock(1).registered(), 0);
    });
}

/// Multi-hop migration (`0 -> 1 -> 2`) racing with `deregister`: the
/// deregisterer must follow repeated home updates until it locks the node's
/// actual wheel and unlinks it cleanly.
#[test]
fn double_hop_move_to_races_deregister_follows_home() {
    bounded_model(2, || {
        let group = Arc::new(WheelGroup::new([0, 0, 0]));

        let node = pin!(SleepNode::new());
        group.lock(0).register(node.as_ref(), 9);

        let migrator_group = group.clone();
        let migrator = thread::spawn(move || {
            let _ = migrator_group.move_to(0, 1, 1);
            let _ = migrator_group.move_to(1, 2, 1);
        });

        node.deregister();
        assert_eq!(node.state(), NodeState::Done);

        migrator.join().expect("migrator thread panicked");
        assert_eq!(group.lock(0).registered(), 0);
        assert_eq!(group.lock(1).registered(), 0);
        assert_eq!(group.lock(2).registered(), 0);
    });
}

/// Three-thread race: migrating wheel 0 -> wheel 1 while wheel 1 fires and the
/// node's owner deregisters it. Proves at most one wake, no use-after-free,
/// and both wheels end empty.
#[test]
fn move_to_races_cancel_and_fire_three_threads() {
    bounded_model(2, || {
        let group = Arc::new(WheelGroup::new([0, 0]));
        let counter = LoomCountingWaker::new();

        let (migrator, firer) = {
            let node = Box::pin(SleepNode::new());
            node.register_waker(&Waker::from(counter.clone()));
            group.lock(0).register(node.as_ref(), 3);

            let mig_group = group.clone();
            let migrator = thread::spawn(move || {
                let _ = mig_group.move_to(0, 1, 1);
            });

            let fire_group = group.clone();
            let firer = thread::spawn(move || {
                if let Some(Some(waker)) = fire_group.lock(1).fire_next(3) {
                    waker.wake();
                }
            });

            // Drop and free `node` while racing both migration and firing on
            // the destination wheel.
            drop(node);
            (migrator, firer)
        };

        migrator.join().expect("migrator thread panicked");
        firer.join().expect("firer thread panicked");

        assert!(counter.wakes() <= 1, "waker woken more than once");
        assert_eq!(group.lock(0).registered(), 0);
        assert_eq!(group.lock(1).registered(), 0);
    });
}

/// Concurrent registration on a wheel while the wheel's owner fires at a tick
/// already at or past the node's deadline.
#[test]
fn concurrent_register_and_fire_same_wheel() {
    loom::model(|| {
        let group = Arc::new(WheelGroup::new([10]));
        let counter = LoomCountingWaker::new();

        let firer_group = group.clone();
        let firer = thread::spawn(move || {
            if let Some(Some(waker)) = firer_group.lock(0).fire_next(10) {
                waker.wake();
            }
        });

        let node = pin!(SleepNode::new());
        node.register_waker(&Waker::from(counter.clone()));
        group.lock(0).register(node.as_ref(), 10);

        firer.join().expect("firer thread panicked");

        // If `firer` ran before `register`, the node is still pending and must
        // fire on the next pass; otherwise it already fired and woke once.
        if node.state() == NodeState::Registered {
            let waker = group
                .lock(0)
                .fire_next(10)
                .expect("unfired past-due node must fire on follow-up pass");
            if let Some(w) = waker {
                w.wake();
            }
        }
        assert_eq!(node.state(), NodeState::Done);
        assert_eq!(counter.wakes(), 1);
        assert_eq!(group.lock(0).registered(), 0);
    });
}
