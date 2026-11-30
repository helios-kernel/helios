//! SMP TLB-shootdown coordination with lazy idle-processor flushing.
//!
//! # Concurrency contract and Dekker proof
//!
//! Processors participate in two bitmasks, both bounded to `usize::BITS`
//! processors:
//!
//! - `online_mask`: processors that have joined the shootdown domain
//!   ([`TlbShootdownCoordinator::join`] / [`TlbShootdownCoordinator::rejoin`])
//!   and have not left via [`TlbShootdownCoordinator::leave`]. Mutated only
//!   while holding `broadcast_lock`.
//! - `active_mask`: subset of `online_mask` that are not currently parked idle
//!   in `hlt`. Each processor clears its own bit in
//!   [`TlbShootdownCoordinator::enter_idle`] (with interrupts masked, right
//!   before `sti; hlt; cli`) and sets its own bit again in
//!   [`TlbShootdownCoordinator::exit_idle`] (with interrupts masked, right
//!   after `cli` following `hlt`).
//!
//! A monotonic `generation` counter is incremented by 1 (`Ordering::SeqCst`)
//! under `broadcast_lock` for every shootdown chunk before reading
//! `active_mask` (`Ordering::SeqCst`). Each processor `i` also owns a
//! cache-padded `acks[i]` slot recording the highest shootdown generation its
//! local TLB is guaranteed to reflect. Only processor `i` ever writes
//! `acks[i]`.
//!
//! ## Safety invariant of `acks[i]`
//!
//! Whenever processor `i` stores `g` into `acks[i]` (`Ordering::Release`),
//! processor `i`'s local TLB contains no stale translation from any page-table
//! modification whose shootdown had generation `<= g`:
//!
//! 1. On `join`/`rejoin` (holding `broadcast_lock`), processor `i` performs a
//!    full local TLB flush (`CR3` reload; Helios marks no dynamically
//!    unmapped or protected page `GLOBAL` and does not enable PCID) and stores
//!    the current `generation` into `acks[i]`.
//! 2. On its own `broadcast_chunk` (holding `broadcast_lock`), the caller has
//!    already invalidated the range locally before calling `broadcast`, and
//!    every earlier generation `<= g - 1` was already reflected in `acks[i]`,
//!    so storing `g` preserves the invariant.
//! 3. In `handle_interrupt` (interrupts masked), processor `i` reads a
//!    consistent `(published_gen, start, byte_len)` from the seqlock
//!    `request`. If `published_gen == prev_ack + 1`, no prior generation was
//!    skipped, so per-page `INVLPG` covers `published_gen`. If
//!    `published_gen > prev_ack + 1`, at least one earlier shootdown skipped
//!    processor `i` while idle, so processor `i` performs a full local TLB
//!    flush before storing `published_gen`.
//! 4. In `exit_idle` (interrupts masked), processor `i` sets its bit in
//!    `active_mask` (`SeqCst`), loads `current_gen = generation.load(SeqCst)`,
//!    and if `acks[i] < current_gen` performs a full local TLB flush before
//!    storing `current_gen` and returning to re-enable interrupts.
//!
//! ## Proof: no stale TLB (Dekker ordering)
//!
//! Let broadcaster `A` perform shootdown generation `g` after modifying PTEs:
//! - `A1`: `generation.fetch_add(1, SeqCst)` produces `g`.
//! - `A2`: `targets = active_mask.load(SeqCst) & !bit_A`.
//!
//! For any other online processor `B`:
//! - If `A2` observes `bit_B == 1`: `A` publishes `(g, start, byte_len)`,
//!   sends a shootdown IPI to `B`, and spins until `acks[B].load(Acquire) >= g`.
//!   By the `acks[B]` invariant, `B`'s TLB is clean for `g` before `A` returns
//!   and frees frames.
//! - If `A2` observes `bit_B == 0`: `B` is either offline (and will execute a
//!   full flush in `join`/`rejoin` under `broadcast_lock` before accessing
//!   user memory) or parked in `enter_idle..exit_idle` (where it executes only
//!   `sti; hlt; cli` and IST kernel interrupt handlers, none of which touch
//!   user address space). When `B` leaves idle in `exit_idle`:
//!   - `B1`: `active_mask.fetch_or(bit_B, SeqCst)`.
//!   - `B2`: `seen_gen = generation.load(SeqCst)`.
//!
//!   In the `SeqCst` total order, `A1 < A2` and `B1 < B2`. Because `A2` read
//!   `bit_B == 0` from before `B1`, `A2 < B1`, so `A1 < A2 < B1 < B2` and
//!   `B2` MUST observe `seen_gen >= g`. `B` therefore either already has
//!   `acks[B] >= seen_gen >= g` or executes a full local TLB flush before
//!   re-enabling interrupts and returning from `park_current`/`park_wake_only`.
//!
//! ## Proof: no lost ACK and no deadlock
//!
//! If `A2` observes `bit_B == 1`, `A` sends a shootdown IPI to `B` and waits
//! for `acks[B] >= g`. Every state `B` can be in acknowledges `g`:
//! - Active with `IF = 1`: `B` takes the IPI and updates `acks[B] = g`.
//! - Entering idle (`IF = 0`, before or after `enter_idle`): `B` proceeds
//!   directly into `sti; hlt; cli`, which delivers the pending IPI immediately;
//!   `handle_interrupt` runs identically regardless of `active_mask`, flushes,
//!   and stores `acks[B] = g`.
//! - Exiting idle (`IF = 0`, after `B1`): either `B2` observes `seen_gen >= g`
//!   and `exit_idle` flushes and stores `acks[B] = seen_gen >= g` directly, or
//!   `B` finishes `exit_idle` and re-enables `IF = 1`, taking the pending IPI
//!   immediately.
//! - Stopping (`leave`): called with `IF = 1`, so `B` takes the IPI while
//!   spinning on `broadcast_lock`.
//! - Parked in `park_wake_only`: `CR8` keeps the shootdown IPI class unmasked,
//!   so `sti; hlt; cli` delivers any in-flight IPI and ACKs it.
//!
//! ## Cache-line separation
//!
//! - `online_mask`: mutated only on processor join/leave/rejoin.
//! - `active_mask`: mutated by processors entering/exiting idle; read by
//!   broadcasters.
//! - `generation`: incremented only under `broadcast_lock`; read on idle exit.
//! - `broadcast_lock`: serializes broadcasts and online-set membership edits.
//! - `request`: written only when `targets != 0`; read-only in IPI handlers.
//! - `acks`: one cache-padded slot per processor, written only by its owner.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};

use crossbeam_utils::CachePadded;
use helios_hal::cpu::ProcessorId;

/// Maximum number of 4 KiB pages invalidated per TLB-shootdown IPI.
///
/// Each target runs per-page `INVLPG` with interrupts masked inside the IPI
/// handler; chunking large ranges bounds the masked window on every remote
/// processor and lets other interrupts and broadcasts interleave between
/// chunks while keeping frames unfreed until the last chunk is acknowledged.
/// Matches `AGE_BATCH_PAGES` and the other backends' 128-page batch.
pub const TLB_SHOOTDOWN_CHUNK_PAGES: usize = 128;
const PAGE_BYTES: usize = 4096;
const TLB_SHOOTDOWN_CHUNK_BYTES: usize = TLB_SHOOTDOWN_CHUNK_PAGES * PAGE_BYTES;

/// Hardware hooks required by [`TlbShootdownCoordinator`].
///
/// Implemented by `helios-x86` over real `INVLPG`/`CR3`/APIC instructions and
/// by host tests over simulated processors.
pub trait ShootdownHardware {
    /// Logical id of the executing processor.
    fn current_processor(&self) -> ProcessorId;

    /// Whether local interrupts are currently enabled on the executing
    /// processor (`RFLAGS.IF`).
    fn interrupts_enabled(&self) -> bool;

    /// Flushes every non-global TLB entry on the executing processor (`CR3`
    /// reload).
    fn flush_all_local(&self);

    /// Flushes `byte_len` bytes starting at `start` on the executing processor
    /// (per-page `INVLPG`).
    fn flush_range_local(&self, start: usize, byte_len: usize);

    /// Sends the TLB-shootdown IPI to the processors whose bits are set in
    /// `targets` (always non-zero). `online_others` is `online_mask & !self`
    /// so the backend may use an all-excluding-self shorthand when every other
    /// online processor is active (and there are at least two), while using
    /// targeted unicast IPIs when any online processor is parked idle.
    fn send_shootdown_ipi(&self, targets: usize, online_others: usize);
}

/// Published range and seqlock counter for the one in-flight TLB-shootdown
/// chunk.
///
/// Written only by the holder of [`TlbShootdownCoordinator::broadcast_lock`]
/// when at least one remote processor is active; read-only to every target
/// processor inside the shootdown IPI handler. `sequence` is even when
/// `(generation, start, byte_len)` are stable and odd while the broadcaster is
/// updating them.
struct ShootdownRequest {
    sequence: AtomicU64,
    generation: AtomicU64,
    start: AtomicUsize,
    byte_len: AtomicUsize,
}

/// Platform-independent x86 TLB-shootdown state machine with lazy idle
/// flushing.
pub struct TlbShootdownCoordinator {
    online_mask: CachePadded<AtomicUsize>,
    active_mask: CachePadded<AtomicUsize>,
    generation: CachePadded<AtomicU64>,
    broadcast_lock: CachePadded<spin::Mutex<()>>,
    request: CachePadded<ShootdownRequest>,
    acks: Box<[CachePadded<AtomicU64>]>,
}

impl TlbShootdownCoordinator {
    /// Builds a coordinator sized for `processor_count` possible processors,
    /// none online yet.
    pub fn new(processor_count: usize) -> Self {
        let acks = (0..processor_count)
            .map(|_| CachePadded::new(AtomicU64::new(0)))
            .collect();
        Self {
            online_mask: CachePadded::new(AtomicUsize::new(0)),
            active_mask: CachePadded::new(AtomicUsize::new(0)),
            generation: CachePadded::new(AtomicU64::new(0)),
            broadcast_lock: CachePadded::new(spin::Mutex::new(())),
            request: CachePadded::new(ShootdownRequest {
                sequence: AtomicU64::new(0),
                generation: AtomicU64::new(0),
                start: AtomicUsize::new(0),
                byte_len: AtomicUsize::new(0),
            }),
            acks,
        }
    }

    /// Bitmask of processors currently in the shootdown set (active or idle).
    pub fn online_mask(&self) -> usize {
        self.online_mask.load(Ordering::Acquire)
    }

    /// Bitmask of online processors currently active (not parked idle).
    pub fn active_mask(&self) -> usize {
        self.active_mask.load(Ordering::Acquire)
    }

    /// Current monotonic shootdown generation.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Adds `processor` to the online and active shootdown sets at bring-up.
    ///
    /// Called on `processor` immediately before it enables interrupts, while
    /// it is not yet a shootdown target, so taking `broadcast_lock` with
    /// interrupts masked cannot deadlock. Performs a full local TLB flush and
    /// aligns `acks[processor]` with the current generation.
    pub fn join<H: ShootdownHardware>(&self, hw: &H, processor: ProcessorId) {
        self.attach_online(hw, processor);
    }

    /// Removes `processor` from the active and online shootdown sets before
    /// stopping.
    ///
    /// Must be called on `processor` with interrupts enabled so any in-flight
    /// broadcast that already counted `processor` is acknowledged while
    /// waiting for `broadcast_lock`.
    pub fn leave(&self, processor: ProcessorId) {
        let bit = processor_bit(usize::from(processor.id()));
        let _broadcast = self.broadcast_lock.lock();
        self.active_mask.fetch_and(!bit, Ordering::SeqCst);
        self.online_mask.fetch_and(!bit, Ordering::AcqRel);
    }

    /// Re-adds `processor` to the online and active shootdown sets after a
    /// stop/restart, flushing any translations cached while stopped.
    ///
    /// Called on `processor` with interrupts masked while it is not yet a
    /// shootdown target, so taking `broadcast_lock` cannot deadlock.
    pub fn rejoin<H: ShootdownHardware>(&self, hw: &H, processor: ProcessorId) {
        self.attach_online(hw, processor);
    }

    fn attach_online<H: ShootdownHardware>(&self, hw: &H, processor: ProcessorId) {
        let index = usize::from(processor.id());
        let bit = processor_bit(index);
        let _broadcast = self.broadcast_lock.lock();
        debug_assert!(
            self.online_mask.load(Ordering::Relaxed) & bit == 0,
            "x86 processor {index} joined shootdown targets while already online"
        );
        hw.flush_all_local();
        let current_gen = self.generation.load(Ordering::Relaxed);
        self.acks[index].store(current_gen, Ordering::Release);
        self.online_mask.fetch_or(bit, Ordering::AcqRel);
        self.active_mask.fetch_or(bit, Ordering::SeqCst);
    }

    /// Marks the executing processor as parked idle so subsequent broadcasts
    /// skip sending it IPIs.
    ///
    /// Must be called with local interrupts masked (`IF = 0`), immediately
    /// before halting (`sti; hlt; cli`).
    pub fn enter_idle<H: ShootdownHardware>(&self, hw: &H) {
        debug_assert!(
            !hw.interrupts_enabled(),
            "x86 enter_idle_tlb requires local interrupts masked"
        );
        let index = usize::from(hw.current_processor().id());
        let bit = processor_bit(index);
        debug_assert!(
            self.online_mask.load(Ordering::Acquire) & bit != 0,
            "offline x86 processor {index} entered idle TLB state"
        );
        let previous = self.active_mask.fetch_and(!bit, Ordering::SeqCst);
        debug_assert!(
            previous & bit != 0,
            "x86 processor {index} entered idle TLB state while already idle"
        );
    }

    /// Marks the executing processor as active again after waking from halt,
    /// flushing its local TLB if any shootdown generation advanced while it
    /// was parked.
    ///
    /// Must be called with local interrupts masked (`IF = 0`), immediately
    /// after `cli` following `hlt` and before re-enabling interrupts. Returns
    /// `true` if a deferred full local TLB flush was executed.
    pub fn exit_idle<H: ShootdownHardware>(&self, hw: &H) -> bool {
        debug_assert!(
            !hw.interrupts_enabled(),
            "x86 exit_idle_tlb requires local interrupts masked"
        );
        let index = usize::from(hw.current_processor().id());
        let bit = processor_bit(index);
        debug_assert!(
            self.online_mask.load(Ordering::Acquire) & bit != 0,
            "offline x86 processor {index} exited idle TLB state"
        );
        // Dekker step 1: publish active status before reading `generation`.
        let previous = self.active_mask.fetch_or(bit, Ordering::SeqCst);
        debug_assert!(
            previous & bit == 0,
            "x86 processor {index} exited idle TLB state while already active"
        );
        // Dekker step 2: any shootdown that observed our bit clear in
        // `active_mask` incremented `generation` before that load, so this
        // `SeqCst` load is guaranteed to observe it.
        let current_gen = self.generation.load(Ordering::SeqCst);
        if self.acks[index].load(Ordering::Relaxed) < current_gen {
            hw.flush_all_local();
            self.acks[index].store(current_gen, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Invalidates `start..start + byte_len` across every other online
    /// processor.
    ///
    /// Active remote processors receive synchronous shootdown IPIs in
    /// [`TLB_SHOOTDOWN_CHUNK_PAGES`]-page chunks; parked idle processors are
    /// skipped and perform a deferred full local TLB flush on wake.
    ///
    /// The caller must already have invalidated `start..start + byte_len` on
    /// the executing processor before calling this.
    pub fn broadcast<H: ShootdownHardware>(&self, hw: &H, start: usize, byte_len: usize) {
        if byte_len == 0 {
            return;
        }
        let current = usize::from(hw.current_processor().id());
        let current_bit = processor_bit(current);
        if self.online_mask.load(Ordering::Acquire) & !current_bit == 0 {
            return;
        }
        assert!(
            self.online_mask.load(Ordering::Acquire) & current_bit == 0 || hw.interrupts_enabled(),
            "x86 TLB shootdown broadcast by processor {current} with interrupts masked while \
             it is itself a shootdown target: it could not acknowledge another processor's \
             broadcast, and the two would wait on each other"
        );

        let mut offset = 0;
        while offset < byte_len {
            let chunk_len = (byte_len - offset).min(TLB_SHOOTDOWN_CHUNK_BYTES);
            if !self.broadcast_chunk(hw, current, current_bit, start + offset, chunk_len) {
                // No remote processor was active: the generation increment
                // already ensures every parked processor performs a full local
                // TLB flush covering the entire range before resuming.
                break;
            }
            offset += chunk_len;
        }
    }

    fn broadcast_chunk<H: ShootdownHardware>(
        &self,
        hw: &H,
        current: usize,
        current_bit: usize,
        start: usize,
        byte_len: usize,
    ) -> bool {
        let _broadcast = self.broadcast_lock.lock();
        let online = self.online_mask.load(Ordering::Relaxed);
        let online_others = online & !current_bit;
        if online_others == 0 {
            return false;
        }
        // Dekker step 1: advance `generation` before reading `active_mask`.
        let prev_gen = self.generation.fetch_add(1, Ordering::SeqCst);
        let new_gen = prev_gen
            .checked_add(1)
            .expect("x86 TLB shootdown generation overflow");
        // Dekker step 2: sample active remote processors after `generation` is
        // globally visible.
        let targets = self.active_mask.load(Ordering::SeqCst) & !current_bit;
        if online & current_bit != 0 {
            debug_assert!(
                self.active_mask.load(Ordering::Relaxed) & current_bit != 0,
                "x86 processor {current} broadcast a TLB shootdown while marked idle"
            );
            debug_assert_eq!(
                self.acks[current].load(Ordering::Relaxed),
                prev_gen,
                "active x86 broadcaster processor {current} had ack behind prior shootdown generation"
            );
            self.acks[current].store(new_gen, Ordering::Release);
        }
        if targets == 0 {
            return false;
        }
        let seq = self.request.sequence.load(Ordering::Relaxed);
        let writing = seq
            .checked_add(1)
            .expect("x86 TLB shootdown sequence overflow");
        let published = writing
            .checked_add(1)
            .expect("x86 TLB shootdown sequence overflow");
        // Mark the request in-flight (odd sequence) while updating
        // `(generation, start, byte_len)`, then publish with the next even
        // sequence number.
        self.request.sequence.store(writing, Ordering::Release);
        fence(Ordering::Release);
        self.request.generation.store(new_gen, Ordering::Relaxed);
        self.request.start.store(start, Ordering::Relaxed);
        self.request.byte_len.store(byte_len, Ordering::Relaxed);
        self.request.sequence.store(published, Ordering::Release);
        hw.send_shootdown_ipi(targets, online_others);
        let mut remaining = targets;
        while remaining != 0 {
            let target = remaining.trailing_zeros() as usize;
            remaining &= remaining - 1;
            while self.acks[target].load(Ordering::Acquire) < new_gen {
                core::hint::spin_loop();
            }
        }
        true
    }

    /// Handles a TLB-shootdown IPI on the executing processor.
    ///
    /// Runs identically whether or not this processor's bit is currently set
    /// in `active_mask` (an in-flight IPI sent just before `enter_idle` cleared
    /// the bit must still be acknowledged). The caller issues the local APIC
    /// EOI after this returns.
    pub fn handle_interrupt<H: ShootdownHardware>(&self, hw: &H) {
        let (published_gen, start, byte_len) = loop {
            let seq1 = self.request.sequence.load(Ordering::Acquire);
            if seq1 & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let published_gen = self.request.generation.load(Ordering::Relaxed);
            let start = self.request.start.load(Ordering::Relaxed);
            let byte_len = self.request.byte_len.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let seq2 = self.request.sequence.load(Ordering::Relaxed);
            if seq1 == seq2 {
                break (published_gen, start, byte_len);
            }
        };
        let index = usize::from(hw.current_processor().id());
        let prev_ack = self.acks[index].load(Ordering::Relaxed);
        if published_gen > prev_ack {
            if published_gen == prev_ack + 1 {
                hw.flush_range_local(start, byte_len);
            } else {
                // One or more earlier shootdowns skipped this processor while
                // it was idle; flush all non-global entries so none of them
                // can leave a stale translation behind.
                hw.flush_all_local();
            }
            self.acks[index].store(published_gen, Ordering::Release);
        }
    }
}

/// Bit mask corresponding to logical processor `processor`.
pub fn processor_bit(processor: usize) -> usize {
    assert!(
        processor < usize::BITS as usize,
        "x86 TLB shootdown supports at most {} online processors; got processor {}",
        usize::BITS,
        processor
    );
    1usize << processor
}
