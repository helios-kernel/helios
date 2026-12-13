//! State-machine and multi-threaded Dekker concurrency tests for
//! [`helios_x86_vmm::shootdown::TlbShootdownCoordinator`].

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use helios_hal::cpu::ProcessorId;
use helios_x86_vmm::shootdown::{
    ShootdownHardware, TLB_SHOOTDOWN_CHUNK_PAGES, TlbShootdownCoordinator, processor_bit,
};

const PAGE: usize = 4096;

#[derive(Default)]
struct RecordedProcessor {
    flush_all_count: AtomicUsize,
    flush_ranges: Mutex<Vec<(usize, usize)>>,
    ipi_pending: AtomicBool,
    interrupts_enabled: AtomicBool,
}

struct MockMachine {
    coordinator: TlbShootdownCoordinator,
    cpus: Vec<RecordedProcessor>,
    sent_ipis: Mutex<Vec<(usize, usize)>>,
    auto_deliver: AtomicBool,
}

impl MockMachine {
    fn new(processor_count: usize) -> Arc<Self> {
        let cpus = (0..processor_count)
            .map(|_| RecordedProcessor::default())
            .collect();
        Arc::new(Self {
            coordinator: TlbShootdownCoordinator::new(processor_count),
            cpus,
            sent_ipis: Mutex::new(Vec::new()),
            auto_deliver: AtomicBool::new(false),
        })
    }

    fn cpu_hw(self: &Arc<Self>, id: u16) -> MockCpu {
        MockCpu {
            machine: Arc::clone(self),
            id: ProcessorId::new(id),
        }
    }

    fn take_sent_ipis(&self) -> Vec<(usize, usize)> {
        core::mem::take(&mut *self.sent_ipis.lock().expect("sent_ipis lock"))
    }
}

struct MockCpu {
    machine: Arc<MockMachine>,
    id: ProcessorId,
}

impl MockCpu {
    fn set_interrupts_enabled(&self, enabled: bool) {
        self.machine.cpus[usize::from(self.id.id())]
            .interrupts_enabled
            .store(enabled, Ordering::SeqCst);
    }

    fn flush_all_count(&self) -> usize {
        self.machine.cpus[usize::from(self.id.id())]
            .flush_all_count
            .load(Ordering::SeqCst)
    }

    fn take_flush_ranges(&self) -> Vec<(usize, usize)> {
        core::mem::take(
            &mut *self.machine.cpus[usize::from(self.id.id())]
                .flush_ranges
                .lock()
                .expect("flush_ranges lock"),
        )
    }
}

impl ShootdownHardware for MockCpu {
    fn current_processor(&self) -> ProcessorId {
        self.id
    }

    fn interrupts_enabled(&self) -> bool {
        self.machine.cpus[usize::from(self.id.id())]
            .interrupts_enabled
            .load(Ordering::SeqCst)
    }

    fn flush_all_local(&self) {
        self.machine.cpus[usize::from(self.id.id())]
            .flush_all_count
            .fetch_add(1, Ordering::SeqCst);
    }

    fn flush_range_local(&self, start: usize, byte_len: usize) {
        self.machine.cpus[usize::from(self.id.id())]
            .flush_ranges
            .lock()
            .expect("flush_ranges lock")
            .push((start, byte_len));
    }

    fn send_shootdown_ipi(&self, targets: usize, online_others: usize) {
        self.machine
            .sent_ipis
            .lock()
            .expect("sent_ipis lock")
            .push((targets, online_others));
        let mut remaining = targets;
        while remaining != 0 {
            let target = remaining.trailing_zeros() as usize;
            remaining &= remaining - 1;
            self.machine.cpus[target]
                .ipi_pending
                .store(true, Ordering::Release);
            if self.machine.auto_deliver.load(Ordering::Acquire) {
                let target_hw = self.machine.cpu_hw(target as u16);
                self.machine.coordinator.handle_interrupt(&target_hw);
                self.machine.cpus[target]
                    .ipi_pending
                    .store(false, Ordering::Release);
            }
        }
    }
}

#[test]
fn idle_processors_skip_ipis_and_flush_once_on_wake() {
    let machine = MockMachine::new(4);
    let cpus: Vec<MockCpu> = (0..4).map(|id| machine.cpu_hw(id)).collect();

    for (index, cpu) in cpus.iter().enumerate() {
        cpu.set_interrupts_enabled(false);
        machine
            .coordinator
            .join(cpu, ProcessorId::new(index as u16));
        cpu.set_interrupts_enabled(true);
        // `join` flushes the local TLB once.
        assert_eq!(cpu.flush_all_count(), 1);
    }
    assert_eq!(machine.coordinator.online_mask(), 0b1111);
    assert_eq!(machine.coordinator.active_mask(), 0b1111);

    // Park CPUs 1, 2, 3 idle.
    for cpu in &cpus[1..] {
        cpu.set_interrupts_enabled(false);
        machine.coordinator.enter_idle(cpu);
    }
    assert_eq!(machine.coordinator.active_mask(), 0b0001);

    // CPU 0 broadcasts a multi-chunk range (300 pages > 128-page chunk) and
    // two more single-page ranges: zero IPIs should be sent and the multi-chunk
    // broadcast should finish in a single generation step.
    machine.coordinator.broadcast(
        &cpus[0],
        0x1000_0000,
        (TLB_SHOOTDOWN_CHUNK_PAGES * 2 + 44) * PAGE,
    );
    machine.coordinator.broadcast(&cpus[0], 0x2000_0000, PAGE);
    machine.coordinator.broadcast(&cpus[0], 0x3000_0000, PAGE);

    assert!(
        machine.take_sent_ipis().is_empty(),
        "broadcasts while all other processors are idle must send zero IPIs"
    );
    assert_eq!(machine.coordinator.generation(), 3);

    // Waking CPU 1 performs exactly one full local TLB flush for all 3 skipped
    // shootdowns.
    assert!(machine.coordinator.exit_idle(&cpus[1]));
    assert_eq!(cpus[1].flush_all_count(), 2);
    assert!(cpus[1].take_flush_ranges().is_empty());

    // Parking and waking CPU 1 again with no intervening shootdowns performs
    // zero additional TLB flushes.
    machine.coordinator.enter_idle(&cpus[1]);
    assert!(!machine.coordinator.exit_idle(&cpus[1]));
    assert_eq!(cpus[1].flush_all_count(), 2);
    cpus[1].set_interrupts_enabled(true);
}

#[test]
fn broadcast_targets_only_active_remote_processors() {
    let machine = MockMachine::new(4);
    machine.auto_deliver.store(true, Ordering::Release);
    let cpus: Vec<MockCpu> = (0..4).map(|id| machine.cpu_hw(id)).collect();

    for (index, cpu) in cpus.iter().enumerate() {
        cpu.set_interrupts_enabled(false);
        machine
            .coordinator
            .join(cpu, ProcessorId::new(index as u16));
        cpu.set_interrupts_enabled(true);
    }

    // Park CPUs 2 and 3; leave CPU 0 and CPU 1 active.
    for cpu in &cpus[2..] {
        cpu.set_interrupts_enabled(false);
        machine.coordinator.enter_idle(cpu);
    }

    machine
        .coordinator
        .broadcast(&cpus[0], 0x4000_0000, 4 * PAGE);

    let sent = machine.take_sent_ipis();
    assert_eq!(sent, vec![(processor_bit(1), 0b1110)]);
    // Active CPU 1 received a range flush (no full CR3 reload).
    assert_eq!(cpus[1].take_flush_ranges(), vec![(0x4000_0000, 4 * PAGE)]);
    assert_eq!(cpus[1].flush_all_count(), 1);
    // Idle CPUs 2 and 3 received nothing yet.
    assert!(cpus[2].take_flush_ranges().is_empty());
    assert_eq!(cpus[2].flush_all_count(), 1);

    // Exiting idle on CPU 2 flushes its entire local TLB once.
    assert!(machine.coordinator.exit_idle(&cpus[2]));
    assert_eq!(cpus[2].flush_all_count(), 2);
    cpus[2].set_interrupts_enabled(true);
    assert!(machine.coordinator.exit_idle(&cpus[3]));
    assert_eq!(cpus[3].flush_all_count(), 2);
    cpus[3].set_interrupts_enabled(true);
}

#[test]
fn in_flight_ipi_delivered_after_enter_idle_is_acked_without_redundant_flush() {
    let machine = MockMachine::new(2);
    let cpu0 = machine.cpu_hw(0);
    let cpu1 = machine.cpu_hw(1);

    for (index, cpu) in [&cpu0, &cpu1].into_iter().enumerate() {
        cpu.set_interrupts_enabled(false);
        machine
            .coordinator
            .join(cpu, ProcessorId::new(index as u16));
        cpu.set_interrupts_enabled(true);
    }

    // CPU 0 starts broadcasting while CPU 1 is still in `active_mask`, so it
    // sends an IPI to CPU 1 and spins waiting for `acks[1]`.
    let m0 = Arc::clone(&machine);
    let broadcaster = thread::spawn(move || {
        let hw0 = m0.cpu_hw(0);
        m0.coordinator.broadcast(&hw0, 0x5000_0000, 2 * PAGE);
    });

    // Wait until CPU 0 has raised CPU 1's pending IPI.
    while !machine.cpus[1].ipi_pending.load(Ordering::Acquire) {
        thread::yield_now();
    }

    // CPU 1 now masks interrupts and calls `enter_idle` BEFORE `sti; hlt`
    // delivers the already-pending shootdown IPI.
    cpu1.set_interrupts_enabled(false);
    machine.coordinator.enter_idle(&cpu1);
    assert_eq!(machine.coordinator.active_mask(), processor_bit(0));

    // `sti; hlt` delivers the pending IPI while bit 1 is 0 in `active_mask`.
    machine.coordinator.handle_interrupt(&cpu1);
    machine.cpus[1].ipi_pending.store(false, Ordering::Release);

    // Broadcaster must complete cleanly (no lost ACK).
    broadcaster.join().expect("broadcaster thread panicked");
    assert_eq!(cpu1.take_flush_ranges(), vec![(0x5000_0000, 2 * PAGE)]);

    // On wake (`cli; exit_idle`), no newer shootdown happened, so CPU 1 skips
    // a redundant full flush.
    assert!(!machine.coordinator.exit_idle(&cpu1));
    assert_eq!(cpu1.flush_all_count(), 1);
    cpu1.set_interrupts_enabled(true);
}

#[test]
fn interrupt_handler_flushes_all_on_generation_gap() {
    let machine = MockMachine::new(3);
    machine.auto_deliver.store(true, Ordering::Release);
    let cpu0 = machine.cpu_hw(0);
    let cpu1 = machine.cpu_hw(1);
    let cpu2 = machine.cpu_hw(2);

    for (index, cpu) in [&cpu0, &cpu1, &cpu2].into_iter().enumerate() {
        cpu.set_interrupts_enabled(false);
        machine
            .coordinator
            .join(cpu, ProcessorId::new(index as u16));
        cpu.set_interrupts_enabled(true);
    }

    // Park CPU 1; CPU 0 and CPU 2 stay active.
    cpu1.set_interrupts_enabled(false);
    machine.coordinator.enter_idle(&cpu1);

    // Generation 1 skips CPU 1 (hits CPU 2 only).
    machine.coordinator.broadcast(&cpu0, 0x6000_0000, PAGE);
    // Generation 2 also skips CPU 1 (hits CPU 2 only).
    machine.coordinator.broadcast(&cpu0, 0x6001_0000, PAGE);
    assert_eq!(machine.coordinator.generation(), 2);
    assert_eq!(cpu1.flush_all_count(), 1);

    // Simulate a late/spurious shootdown IPI firing on CPU 1 while its ack is
    // still 0 and published request generation is 2 (gap > 1): the handler
    // must upgrade to a full local TLB flush so generation 1 is not missed.
    machine.coordinator.handle_interrupt(&cpu1);
    assert_eq!(cpu1.flush_all_count(), 2);
    assert!(cpu1.take_flush_ranges().is_empty());

    // Subsequent `exit_idle` sees ack == 2 == generation and needs no second flush.
    assert!(!machine.coordinator.exit_idle(&cpu1));
    assert_eq!(cpu1.flush_all_count(), 2);
}

#[test]
fn leave_and_rejoin_update_active_and_online_masks_and_flush_tlb() {
    let machine = MockMachine::new(2);
    let cpu0 = machine.cpu_hw(0);
    let cpu1 = machine.cpu_hw(1);

    for (index, cpu) in [&cpu0, &cpu1].into_iter().enumerate() {
        cpu.set_interrupts_enabled(false);
        machine
            .coordinator
            .join(cpu, ProcessorId::new(index as u16));
        cpu.set_interrupts_enabled(true);
    }

    // CPU 1 leaves (hot-unplug / stop_current).
    machine.coordinator.leave(ProcessorId::new(1));
    assert_eq!(machine.coordinator.online_mask(), processor_bit(0));
    assert_eq!(machine.coordinator.active_mask(), processor_bit(0));

    // Broadcast with only CPU 0 online sends zero IPIs.
    machine.coordinator.broadcast(&cpu0, 0x7000_0000, PAGE);
    assert!(machine.take_sent_ipis().is_empty());

    // CPU 1 rejoins with interrupts masked: must flush local TLB and restore
    // both online and active bits.
    cpu1.set_interrupts_enabled(false);
    machine.coordinator.rejoin(&cpu1, ProcessorId::new(1));
    cpu1.set_interrupts_enabled(true);
    assert_eq!(cpu1.flush_all_count(), 2);
    assert_eq!(machine.coordinator.online_mask(), 0b11);
    assert_eq!(machine.coordinator.active_mask(), 0b11);
}

/// Multi-threaded Dekker stress test: one broadcaster thread continuously
/// advances a simulated PTE version and issues TLB shootdowns while three
/// worker threads rapidly cycle between active execution (handling incoming
/// shootdown IPIs) and parked idle (`enter_idle` -> service any racing IPI ->
/// `exit_idle`).
///
/// Proves two invariants under real hardware thread interleavings:
/// 1. No deadlock / lost ACK: every broadcast finishes promptly.
/// 2. No stale TLB: whenever any worker is active (after `exit_idle`), its
///    simulated TLB version is never behind the published PTE version of any
///    shootdown that had already completed before `exit_idle` returned.
#[test]
fn multithreaded_dekker_stress_never_loses_ack_or_leaves_stale_tlb() {
    const PROCESSORS: usize = 4;
    #[cfg(miri)]
    const BROADCASTS: u64 = 64;
    #[cfg(not(miri))]
    const BROADCASTS: u64 = 10_000;

    struct StressHardware {
        coordinator: TlbShootdownCoordinator,
        /// Monotonic PTE version written BEFORE `broadcast`, published AFTER
        /// `broadcast` returns as `completed_pte_version`.
        current_pte_version: AtomicU64,
        completed_pte_version: AtomicU64,
        /// Per-CPU pending IPI flag and simulated TLB cleanliness watermark:
        /// the highest PTE version this CPU's TLB is guaranteed to reflect.
        ipi_pending: [AtomicBool; PROCESSORS],
        tlb_clean_version: [AtomicU64; PROCESSORS],
        interrupts_enabled: [AtomicBool; PROCESSORS],
        done: AtomicBool,
    }

    struct WorkerHw {
        state: Arc<StressHardware>,
        id: usize,
    }

    impl ShootdownHardware for WorkerHw {
        fn current_processor(&self) -> ProcessorId {
            ProcessorId::new(self.id as u16)
        }

        fn interrupts_enabled(&self) -> bool {
            self.state.interrupts_enabled[self.id].load(Ordering::SeqCst)
        }

        fn flush_all_local(&self) {
            // A full CR3 reload sees every PTE write visible up to this moment.
            let observed = self.state.current_pte_version.load(Ordering::SeqCst);
            self.state.tlb_clean_version[self.id].fetch_max(observed, Ordering::SeqCst);
        }

        fn flush_range_local(&self, start: usize, _byte_len: usize) {
            // Each broadcast encodes its PTE version in `start / PAGE`.
            let version = (start / PAGE) as u64;
            self.state.tlb_clean_version[self.id].fetch_max(version, Ordering::SeqCst);
        }

        fn send_shootdown_ipi(&self, targets: usize, _online_others: usize) {
            let mut remaining = targets;
            while remaining != 0 {
                let target = remaining.trailing_zeros() as usize;
                remaining &= remaining - 1;
                self.state.ipi_pending[target].store(true, Ordering::Release);
            }
        }
    }

    let state = Arc::new(StressHardware {
        coordinator: TlbShootdownCoordinator::new(PROCESSORS),
        current_pte_version: AtomicU64::new(0),
        completed_pte_version: AtomicU64::new(0),
        ipi_pending: core::array::from_fn(|_| AtomicBool::new(false)),
        tlb_clean_version: core::array::from_fn(|_| AtomicU64::new(0)),
        interrupts_enabled: core::array::from_fn(|_| AtomicBool::new(false)),
        done: AtomicBool::new(false),
    });

    let start_barrier = Arc::new(Barrier::new(PROCESSORS));
    let mut workers = Vec::new();

    for id in 1..PROCESSORS {
        let state = Arc::clone(&state);
        let barrier = Arc::clone(&start_barrier);
        workers.push(thread::spawn(move || {
            let hw = WorkerHw {
                state: Arc::clone(&state),
                id,
            };
            state.coordinator.join(&hw, ProcessorId::new(id as u16));
            state.interrupts_enabled[id].store(true, Ordering::SeqCst);
            barrier.wait();

            let mut iter = 0u64;
            while !state.done.load(Ordering::Acquire) {
                iter += 1;
                // Drain any pending IPI while active (IF = 1).
                if state.ipi_pending[id].swap(false, Ordering::AcqRel) {
                    state.coordinator.handle_interrupt(&hw);
                }

                if iter.is_multiple_of(3) {
                    // Enter idle (IF = 0).
                    state.interrupts_enabled[id].store(false, Ordering::SeqCst);
                    state.coordinator.enter_idle(&hw);

                    // Simulate `sti; hlt; cli`: any IPI pending before or
                    // arriving during halt is delivered and ACKed even while
                    // our bit in `active_mask` is 0.
                    for _ in 0..4 {
                        if state.ipi_pending[id].swap(false, Ordering::AcqRel) {
                            state.coordinator.handle_interrupt(&hw);
                        }
                        if iter.is_multiple_of(9) {
                            thread::yield_now();
                        }
                    }

                    // Exit idle (IF = 0): sets active bit, checks generation,
                    // flushes all if any shootdown skipped us.
                    state.coordinator.exit_idle(&hw);

                    // Snapshot completed PTE version BEFORE re-enabling
                    // interrupts: every shootdown that completed while we were
                    // idle MUST already be reflected in `tlb_clean_version`.
                    let completed = state.completed_pte_version.load(Ordering::SeqCst);
                    let clean = state.tlb_clean_version[id].load(Ordering::SeqCst);
                    assert!(
                        clean >= completed,
                        "CPU {id} exited idle with stale TLB: clean={clean} < completed={completed}"
                    );

                    state.interrupts_enabled[id].store(true, Ordering::SeqCst);
                }
            }
            // Drain any trailing IPI before exit.
            if state.ipi_pending[id].swap(false, Ordering::AcqRel) {
                state.coordinator.handle_interrupt(&hw);
            }
        }));
    }

    // Broadcaster on CPU 0.
    let hw0 = WorkerHw {
        state: Arc::clone(&state),
        id: 0,
    };
    state.coordinator.join(&hw0, ProcessorId::new(0));
    state.interrupts_enabled[0].store(true, Ordering::SeqCst);
    start_barrier.wait();

    for version in 1..=BROADCASTS {
        // Simulate modifying the PTE and invalidating locally before shootdown.
        state.current_pte_version.store(version, Ordering::SeqCst);
        state.tlb_clean_version[0].store(version, Ordering::SeqCst);
        state
            .coordinator
            .broadcast(&hw0, (version as usize) * PAGE, PAGE);
        // Once `broadcast` returns, frames for `version` would be freed.
        state.completed_pte_version.store(version, Ordering::SeqCst);
    }

    state.done.store(true, Ordering::Release);
    for worker in workers {
        worker.join().expect("worker thread panicked");
    }
}
