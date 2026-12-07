use core::ptr::NonNull;
use core::sync::atomic::AtomicU8;
use core::time::Duration;

use crate::entropy::{EntropyQuality, EntropyUnavailable};
use crate::tagging::MemoryTagging;

/// Logical processor identifier.
///
/// This is the architecture-neutral execution slot identifier exposed to the
/// kernel. Backends map it onto their native concept: a RISC-V hart id, an
/// x86 APIC CPU id, an ARM PE index, or a synthetic hosted test CPU slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessorId(u16);

impl ProcessorId {
    pub const fn new(id: u16) -> Self {
        Self(id)
    }

    pub const fn id(&self) -> u16 {
        self.0
    }
}

/// Monotonic platform time expressed in backend-defined timer ticks.
///
/// `Instant` is intentionally opaque at the HAL boundary: the kernel may compare
/// values or add tick deltas, but only the platform knows how those ticks map to
/// real hardware time.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(u64);

impl Instant {
    pub const fn new(ticks: u64) -> Self {
        Self(ticks)
    }

    pub const fn ticks(&self) -> u64 {
        self.0
    }

    pub const fn saturating_add(self, ticks: u64) -> Self {
        Self(self.0.saturating_add(ticks))
    }
}

const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// A platform timebase: the tick frequency of [`Cpu::now`] together with
/// a precomputed exact 128-bit ceiling reciprocal that converts ticks to
/// nanoseconds without hardware or software division.
///
/// The frequency is fixed for the life of the machine, so `Timebase::new`
/// computes `M = ceil(10^9 * 2^(128 - s) / frequency)` once at bring-up,
/// choosing the smallest shift `s` in `0..=30` such that
/// `10^9 < frequency << s` (`s == 0` for every frequency above 1 GHz).
/// Because `M / 2^(128 - s) - 10^9 / frequency < 2^(-(128 - s))` and
/// `(2^64 - 1) * (frequency - 1) < 2^(128 - s)` for every
/// `1 <= frequency <= MAX_FREQUENCY`, `floor(ticks * M / 2^(128 - s))` equals
/// `floor(ticks * 10^9 / frequency)` bit-for-bit across all `u64` tick values
/// while saturating at `u64::MAX`.
///
/// The value is immutable and `Copy`, so any processor reads it without
/// synchronisation.
#[derive(Clone, Copy, Debug)]
pub struct Timebase {
    frequency: u64,
    /// High 64 bits of `ceil(10^9 * 2^(128 - nanos_shift) / frequency)`.
    nanos_mul_hi: u64,
    /// Low 64 bits of `ceil(10^9 * 2^(128 - nanos_shift) / frequency)`.
    nanos_mul_lo: u64,
    /// Smallest `s` in `0..=30` such that `10^9 < frequency << s`.
    nanos_shift: u8,
}

impl Timebase {
    /// The highest frequency whose sub-second products (`r * 1e9` with
    /// `r < f`, and `ns * f` with `ns < 1e9`) fit a `u64`: about 18.4 GHz.
    pub const MAX_FREQUENCY: u64 = u64::MAX / NANOS_PER_SECOND;

    /// Builds the timebase for a timer that ticks `frequency` times a
    /// second.
    ///
    /// # Panics
    ///
    /// Panics when `frequency` is zero or above [`Timebase::MAX_FREQUENCY`]:
    /// either is a platform that misreported its timer, and no conversion
    /// against it could be exact.
    pub fn new(frequency: u64) -> Self {
        assert!(frequency != 0, "platform timer frequency must be non-zero");
        assert!(
            frequency <= Self::MAX_FREQUENCY,
            "platform timer frequency {frequency} Hz exceeds the {} Hz an exact tick conversion supports",
            Self::MAX_FREQUENCY
        );
        let freq = u128::from(frequency);
        let nanos = u128::from(NANOS_PER_SECOND);
        let mut nanos_shift = 0u8;
        while nanos >= (freq << nanos_shift) {
            nanos_shift += 1;
        }
        // Two-step 128-bit long division of `(nanos << (128 - nanos_shift))` by `freq`.
        let num_hi = nanos << (64 - u32::from(nanos_shift));
        let q_hi = num_hi / freq;
        let r_hi = num_hi % freq;
        let num_lo = r_hi << 64;
        let q_lo = num_lo / freq;
        let r_lo = num_lo % freq;
        let (nanos_mul_lo, carry) = (q_lo as u64).overflowing_add(u64::from(r_lo != 0));
        let nanos_mul_hi = (q_hi as u64)
            .checked_add(u64::from(carry))
            .expect("scaled reciprocal strictly below 2^128");
        Self {
            frequency,
            nanos_mul_hi,
            nanos_mul_lo,
            nanos_shift,
        }
    }

    /// The number of timer ticks that elapse per second.
    #[inline]
    pub fn frequency(&self) -> u64 {
        self.frequency
    }

    /// Converts a tick count to nanoseconds, rounding down and saturating
    /// at `u64::MAX`.
    #[inline]
    pub fn ticks_to_nanos(&self, ticks: u64) -> u64 {
        let ticks = u128::from(ticks);
        let lo = (ticks * u128::from(self.nanos_mul_lo)) >> 64;
        let hi = ticks * u128::from(self.nanos_mul_hi) + lo;
        if self.nanos_shift == 0 {
            return (hi >> 64) as u64;
        }
        let scaled = hi >> (64 - u32::from(self.nanos_shift));
        if scaled > u128::from(u64::MAX) {
            u64::MAX
        } else {
            scaled as u64
        }
    }

    /// Converts nanoseconds to ticks, rounding up and saturating at
    /// `u64::MAX`.
    ///
    /// Rounding up keeps a deadline derived from it from firing before the
    /// requested time has passed.
    #[inline]
    pub fn nanos_to_ticks_ceil_saturating(&self, nanos: u64) -> u64 {
        let frequency = self.frequency();
        let seconds = nanos / NANOS_PER_SECOND;
        let subsecond = nanos % NANOS_PER_SECOND;
        // `subsecond < 1e9` and `frequency <= MAX_FREQUENCY`, so the
        // product fits.
        seconds
            .saturating_mul(frequency)
            .saturating_add((subsecond * frequency).div_ceil(NANOS_PER_SECOND))
    }

    /// Converts a duration to ticks, rounding down and saturating at
    /// `u64::MAX`.
    ///
    /// Guests legitimately pass `u64::MAX` nanoseconds as an "infinite"
    /// timeout (futex and poll waits). On timebases at or above 1 GHz that
    /// exceeds `u64` ticks; a deadline centuries out is semantically
    /// "never", so the conversion saturates instead of treating guest input
    /// as a kernel invariant.
    #[inline]
    pub fn duration_to_ticks(&self, duration: Duration) -> u64 {
        let frequency = self.frequency();
        // `subsec_nanos() < 1e9` and `frequency <= MAX_FREQUENCY`, so the
        // product fits.
        let subsecond = u64::from(duration.subsec_nanos()) * frequency / NANOS_PER_SECOND;
        duration
            .as_secs()
            .saturating_mul(frequency)
            .saturating_add(subsecond)
    }
}

impl PartialEq for Timebase {
    fn eq(&self, other: &Self) -> bool {
        // The reductions are a function of the frequency alone.
        self.frequency() == other.frequency()
    }
}

impl Eq for Timebase {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HardwarePerfCounters {
    pub reference_cycles: Option<u64>,
    pub cpu_cycles: Option<u64>,
    pub instructions_retired: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HardwarePerfCounterDelta {
    pub reference_cycles: u64,
    pub cpu_cycles: u64,
    pub instructions_retired: u64,
}

impl HardwarePerfCounters {
    pub fn delta_since(self, start: Self) -> HardwarePerfCounterDelta {
        HardwarePerfCounterDelta {
            reference_cycles: wrapping_option_delta(self.reference_cycles, start.reference_cycles),
            cpu_cycles: wrapping_option_delta(self.cpu_cycles, start.cpu_cycles),
            instructions_retired: wrapping_option_delta(
                self.instructions_retired,
                start.instructions_retired,
            ),
        }
    }
}

const fn wrapping_option_delta(end: Option<u64>, start: Option<u64>) -> u64 {
    match (end, start) {
        (Some(end), Some(start)) => end.wrapping_sub(start),
        _ => 0,
    }
}

unsafe extern "Rust" {
    /// The identity of the processor executing this code path, defined by
    /// the backend the image links.
    ///
    /// This is published as a linkage contract rather than a trait method
    /// because the answer is a property of the executing hardware, not of
    /// any value the kernel holds. Every backend reads it in one
    /// instruction from a register its boot path seeds before the heap
    /// exists — `fs:[8]`, `tpidr_el1`, `tp` — so the identity is available
    /// strictly earlier than a [`Cpu`] handle can be constructed, and code
    /// that holds no state at all can still ask: a task future, a drop
    /// path, the global allocator.
    ///
    /// A backend defines it with `#[unsafe(no_mangle)]` under this exact
    /// name, the way an image supplies its global allocator and its panic
    /// handler. Calling it before the backend has seeded that register is
    /// the backend's own bug to fail on, not a case to answer with a
    /// default.
    fn helios_current_processor() -> ProcessorId;
}

/// The processor executing this code path.
pub fn current_processor() -> ProcessorId {
    // Safety: the image is required to define `helios_current_processor`,
    // and a Rust-ABI call to it carries `ProcessorId` unchanged.
    unsafe { helios_current_processor() }
}

/// Byte offset of the guest stack-limit word in the executing processor's
/// local block: the block the backend's processor anchor addresses
/// (`IA32_FS_BASE` on x86-64, `tpidr_el1` on AArch64, `tp` on RISC-V).
///
/// The capability is a pointer-sized word that code running on a processor
/// reaches in one thread-pointer-relative access (`fs:[16]` on x86-64), with
/// no register holding its address. Guest code compares its stack pointer
/// against it, so every backend keeps the word at this one offset in its
/// block, and the code generator and the kernel agree on the offset through
/// this constant. It is signed because it is a displacement from the
/// thread-pointer base.
///
/// # Concurrency
///
/// The word holds the stack limit of the guest running on its processor, or
/// a sentinel that makes that guest's next check fail when an interruption
/// is pending. The owning processor writes the limit whenever a guest starts
/// or resumes on it, and again for the guest it returns to when one stops;
/// it is the only reader. Any processor may store the sentinel, which is how
/// a timer interrupt or a kill on another processor reaches a running guest
/// without a lock or an IPI. The backend's block keeps the word on the
/// owning processor's own cache lines.
pub const GUEST_STACK_LIMIT_OFFSET: i32 = 16;

/// How a processor's timer interrupt is scheduled, which decides what
/// [`Cpu::set_deadline`] does on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerInterrupt {
    /// A one-shot comparator per processor: the interrupt fires at the
    /// last deadline [`Cpu::set_deadline`] programmed on that processor
    /// and at no other time. The AArch64 generic timer and the RISC-V
    /// supervisor timer work this way.
    Deadline,
    /// A periodic interrupt at a period the backend chose: the
    /// interrupt fires every period whatever deadline is programmed, and
    /// [`Cpu::set_deadline`] only keeps the period running. A local APIC
    /// in periodic mode works this way.
    Periodic,
}

/// The control-flow integrity a backend brought up for code that runs at
/// the kernel's privilege level.
///
/// # Concurrency contract
///
/// The backend computes the value on the bootstrap processor before the
/// `Cpu` reaches the kernel and never changes it. It enables every
/// mechanism the value names on each processor before that processor runs
/// anything the kernel schedules and before [`Cpu::start_processor`]
/// returns for it, and refuses to start a processor that lacks one.
/// Reading the value is a copy, on any processor and in any context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlFlowIntegrity {
    /// The backend's image signs every return address a non-leaf function
    /// saves on the stack and authenticates it before returning, with one
    /// instruction key shared by every processor (Arm FEAT_PAuth, key A).
    /// Other code is authenticated only where it was compiled to sign its
    /// own return addresses; a return address saved without signing (an
    /// exception frame, assembly) is not covered.
    pub return_addresses: Option<ReturnAddressSigning>,
    /// Every executable kernel and runtime code page is guarded so indirect
    /// branches must land on a valid landing pad (Arm FEAT_BTI, PTE `GP`
    /// and `SCTLR_EL1.BT1`).
    pub branch_targets_identified: bool,
}

impl ControlFlowIntegrity {
    /// A backend that enabled no control-flow integrity mechanism.
    pub const NONE: Self = Self {
        return_addresses: None,
        branch_targets_identified: false,
    };
}

/// How a processor reacts to a return address that fails authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReturnAddressSigning {
    /// A failed authentication raises an exception at the authenticating
    /// instruction (Arm FEAT_FPAC); without it the instruction leaves a
    /// pointer that faults where it is used.
    pub faults_at_authentication: bool,
}

/// One 4 KiB physical page copy performed by an architecture restore
/// trampoline when a hibernate image frame collided with boot-kernel memory.
///
/// Layout is fixed `#[repr(C)]` (`src_phys` at offset 0, `dst_phys` at
/// offset 8, size 16 bytes) so assembly restore stubs can index it directly.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisplacedFrameCopy {
    pub src_phys: u64,
    pub dst_phys: u64,
}

/// Fresh per-boot state passed from the boot kernel across the restore
/// trampoline into the resumed image kernel's snapshot continuation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResumeHandoff {
    /// 128-bit image identifier from the authenticated hibernate header.
    pub image_id: [u8; 16],
    /// Fresh 256-bit cryptographic entropy gathered by the boot kernel.
    pub fresh_entropy: [u8; 32],
    /// Wall-clock nanoseconds since the Unix epoch read from the boot kernel's
    /// real-time clock, when available.
    pub rtc_unix_nanos: Option<u64>,
    /// Boot kernel monotonic tick counter when `rtc_unix_nanos` was sampled.
    pub boot_monotonic_ticks: u64,
}

/// Fixed-layout POD wire encoding of [`ResumeHandoff`] placed on the restore
/// trampoline page so assembly stubs can hand its physical address back into
/// [`Cpu::capture_bsp_state`] across the page-table switch.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResumeHandoffWire {
    pub image_id: [u8; 16],
    pub fresh_entropy: [u8; 32],
    pub has_rtc_unix_nanos: u64,
    pub rtc_unix_nanos: u64,
    pub boot_monotonic_ticks: u64,
}

impl ResumeHandoff {
    pub const fn to_wire(self) -> ResumeHandoffWire {
        match self.rtc_unix_nanos {
            Some(nanos) => ResumeHandoffWire {
                image_id: self.image_id,
                fresh_entropy: self.fresh_entropy,
                has_rtc_unix_nanos: 1,
                rtc_unix_nanos: nanos,
                boot_monotonic_ticks: self.boot_monotonic_ticks,
            },
            None => ResumeHandoffWire {
                image_id: self.image_id,
                fresh_entropy: self.fresh_entropy,
                has_rtc_unix_nanos: 0,
                rtc_unix_nanos: 0,
                boot_monotonic_ticks: self.boot_monotonic_ticks,
            },
        }
    }

    pub const fn from_wire(wire: ResumeHandoffWire) -> Self {
        Self {
            image_id: wire.image_id,
            fresh_entropy: wire.fresh_entropy,
            rtc_unix_nanos: if wire.has_rtc_unix_nanos != 0 {
                Some(wire.rtc_unix_nanos)
            } else {
                None
            },
            boot_monotonic_ticks: wire.boot_monotonic_ticks,
        }
    }
}

/// Result of capturing the bootstrap processor's architectural state and
/// running a suspend continuation strictly below the saved stack frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotPoint<T> {
    /// Initial capture path: the suspend continuation ran with the captured
    /// [`BspSnapshotContext`] strictly below the saved stack frame and
    /// returned `T` without powering off (for example, an error aborting
    /// hibernation before shutdown, or a test hook that does not exit).
    Captured(T),
    /// Resume path: control was restored on a later boot by an architecture
    /// restore trampoline jumping back into the saved live capture frame,
    /// carrying the boot kernel's [`ResumeHandoff`] into the restored machine.
    Resumed(ResumeHandoff),
}

/// Stack-allocated continuation slot shared by bare-metal backends whose
/// assembly capture stub keeps its caller's stack frame live while invoking an
/// `extern "C"` trampoline strictly below the saved stack pointer.
///
/// The backend places a `BspSuspendSlot` on `capture_bsp_state`'s live stack
/// frame, passes its raw pointer through the assembly stub's opaque argument
/// to a monomorphized `extern "C"` trampoline, and calls
/// [`BspSuspendSlot::invoke`] from inside that trampoline. Moving the closure
/// out of the slot before calling it (ordered with a compiler fence) ensures
/// that any RAM snapshot encoded inside the callback records an empty slot, so
/// returning through the live frame on a future resume never drops `F` twice
/// or reads an uninitialized `T`.
pub struct BspSuspendSlot<F, T> {
    func: Option<F>,
    output: Option<T>,
}

impl<F, T> BspSuspendSlot<F, T>
where
    F: FnOnce(BspSnapshotContext) -> T,
{
    pub const fn new(func: F) -> Self {
        Self {
            func: Some(func),
            output: None,
        }
    }

    /// Invokes the stored closure from inside a backend's `extern "C"`
    /// suspend trampoline and stores its return value when it returns.
    ///
    /// # Safety
    ///
    /// `slot` must point to a valid, exclusively owned [`BspSuspendSlot`]
    /// created by the enclosing [`Cpu::capture_bsp_state`] call, and must be
    /// invoked at most once.
    pub unsafe fn invoke(slot: *mut core::ffi::c_void, context: BspSnapshotContext) {
        let slot_ptr = slot.cast::<Self>();
        // SAFETY: caller guarantees `slot_ptr` is the unique live
        // `BspSuspendSlot` for this capture invocation. Releasing the
        // temporary reference before calling `func` avoids holding an active
        // `&mut` across the snapshot read of live RAM.
        let func = unsafe { (*slot_ptr).func.take() }
            .expect("BSP suspend trampoline invoked without a closure");
        // Ensure `slot.func = None` is visible in memory before `func` reads
        // live RAM through the direct map to encode a hibernate snapshot.
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let output = func(context);
        // SAFETY: `func` has returned and `slot_ptr` remains exclusively owned
        // by the enclosing `capture_bsp_state` frame.
        unsafe {
            (*slot_ptr).output = Some(output);
        }
    }

    /// Extracts the return value written by [`Self::invoke`] on the
    /// non-resuming return path.
    pub fn take_output(&mut self) -> T {
        self.output
            .take()
            .expect("BSP suspend trampoline returned without producing an output")
    }
}

/// Architecture tag carried inside [`BspSnapshotContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SnapshotArch {
    None = 0,
    X86_64 = 1,
    Aarch64 = 2,
    Riscv64 = 3,
    Hosted = 4,
}

impl SnapshotArch {
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::X86_64),
            2 => Some(Self::Aarch64),
            3 => Some(Self::Riscv64),
            4 => Some(Self::Hosted),
            _ => None,
        }
    }
}

/// Returned by [`Cpu::capture_bsp_state`] when a backend does not support
/// capturing bootstrap processor snapshot state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("this CPU backend does not support bootstrap processor snapshot capture")]
pub struct SnapshotUnsupported;

/// Fixed byte capacity of [`BspSnapshotContext::data`], large enough for
/// any supported architecture's serialized register state.
pub const BSP_SNAPSHOT_CONTEXT_BYTES: usize = 512;

/// x86-64 bootstrap processor architectural state saved at the snapshot
/// point.
///
/// Layout is `#[repr(C)]` and pinned by offset assertions in `helios-x86`
/// so the assembly capture and restore stubs can index fields directly.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct X86_64SnapshotContext {
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rsp: u64,
    pub rip: u64,
    pub rflags: u64,
    pub cr3: u64,
    pub cr0: u64,
    pub cr4: u64,
    pub efer: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub mxcsr: u32,
    pub fcw: u16,
    pub reserved: u16,
}

impl X86_64SnapshotContext {
    pub const SERIALIZED_BYTES: usize = 16 * 8;

    pub fn encode_into(&self, dst: &mut [u8]) -> usize {
        assert!(dst.len() >= Self::SERIALIZED_BYTES);
        let words = [
            self.rbx,
            self.rbp,
            self.r12,
            self.r13,
            self.r14,
            self.r15,
            self.rsp,
            self.rip,
            self.rflags,
            self.cr3,
            self.cr0,
            self.cr4,
            self.efer,
            self.fs_base,
            self.gs_base,
        ];
        for (i, word) in words.iter().enumerate() {
            dst[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        let tail = words.len() * 8;
        dst[tail..tail + 4].copy_from_slice(&self.mxcsr.to_le_bytes());
        dst[tail + 4..tail + 6].copy_from_slice(&self.fcw.to_le_bytes());
        dst[tail + 6..tail + 8].copy_from_slice(&0u16.to_le_bytes());
        Self::SERIALIZED_BYTES
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() != Self::SERIALIZED_BYTES {
            return None;
        }
        let word =
            |i: usize| -> u64 { u64::from_le_bytes(src[i * 8..(i + 1) * 8].try_into().unwrap()) };
        let tail = 15 * 8;
        Some(Self {
            rbx: word(0),
            rbp: word(1),
            r12: word(2),
            r13: word(3),
            r14: word(4),
            r15: word(5),
            rsp: word(6),
            rip: word(7),
            rflags: word(8),
            cr3: word(9),
            cr0: word(10),
            cr4: word(11),
            efer: word(12),
            fs_base: word(13),
            gs_base: word(14),
            mxcsr: u32::from_le_bytes(src[tail..tail + 4].try_into().unwrap()),
            fcw: u16::from_le_bytes(src[tail + 4..tail + 6].try_into().unwrap()),
            reserved: 0,
        })
    }
}

/// AArch64 bootstrap processor architectural state saved at the snapshot
/// point.
///
/// Layout is `#[repr(C)]` and pinned by offset assertions in
/// `helios-aarch64`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Aarch64SnapshotContext {
    /// `x19`-`x30`.
    pub callee_saved: [u64; 12],
    pub sp: u64,
    /// `d8`-`d15`.
    pub fp_callee_saved: [u64; 8],
    pub fpcr: u64,
    pub tpidr_el1: u64,
    pub sp_el0: u64,
    pub ttbr0_el1: u64,
    pub ttbr1_el1: u64,
    pub mair_el1: u64,
    pub tcr_el1: u64,
    pub sctlr_el1: u64,
    pub vbar_el1: u64,
    pub cpacr_el1: u64,
    pub daif: u64,
    pub apia_lo: u64,
    pub apia_hi: u64,
    pub mte_enabled: u64,
    pub gcr_el1: u64,
    pub rgsr_el1: u64,
}

impl Aarch64SnapshotContext {
    pub const WORD_COUNT: usize = 12 + 1 + 8 + 16;
    pub const SERIALIZED_BYTES: usize = Self::WORD_COUNT * 8;

    pub fn encode_into(&self, dst: &mut [u8]) -> usize {
        assert!(dst.len() >= Self::SERIALIZED_BYTES);
        let mut cursor = 0usize;
        let mut push = |value: u64| {
            dst[cursor..cursor + 8].copy_from_slice(&value.to_le_bytes());
            cursor += 8;
        };
        for word in self.callee_saved {
            push(word);
        }
        push(self.sp);
        for word in self.fp_callee_saved {
            push(word);
        }
        for word in [
            self.fpcr,
            self.tpidr_el1,
            self.sp_el0,
            self.ttbr0_el1,
            self.ttbr1_el1,
            self.mair_el1,
            self.tcr_el1,
            self.sctlr_el1,
            self.vbar_el1,
            self.cpacr_el1,
            self.daif,
            self.apia_lo,
            self.apia_hi,
            self.mte_enabled,
            self.gcr_el1,
            self.rgsr_el1,
        ] {
            push(word);
        }
        debug_assert_eq!(cursor, Self::SERIALIZED_BYTES);
        cursor
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() != Self::SERIALIZED_BYTES {
            return None;
        }
        let word =
            |i: usize| -> u64 { u64::from_le_bytes(src[i * 8..(i + 1) * 8].try_into().unwrap()) };
        let callee_saved = core::array::from_fn(&word);
        let sp = word(12);
        let fp_callee_saved = core::array::from_fn(|i| word(13 + i));
        let base = 21;
        Some(Self {
            callee_saved,
            sp,
            fp_callee_saved,
            fpcr: word(base),
            tpidr_el1: word(base + 1),
            sp_el0: word(base + 2),
            ttbr0_el1: word(base + 3),
            ttbr1_el1: word(base + 4),
            mair_el1: word(base + 5),
            tcr_el1: word(base + 6),
            sctlr_el1: word(base + 7),
            vbar_el1: word(base + 8),
            cpacr_el1: word(base + 9),
            daif: word(base + 10),
            apia_lo: word(base + 11),
            apia_hi: word(base + 12),
            mte_enabled: word(base + 13),
            gcr_el1: word(base + 14),
            rgsr_el1: word(base + 15),
        })
    }
}

/// RISC-V 64-bit bootstrap processor architectural state saved at the
/// snapshot point.
///
/// Layout is `#[repr(C)]` and pinned by offset assertions in
/// `helios-riscv`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Riscv64SnapshotContext {
    pub ra: u64,
    pub sp: u64,
    pub gp: u64,
    pub tp: u64,
    /// `s0`-`s11`.
    pub s: [u64; 12],
    /// `fs0`-`fs11`.
    pub fs: [u64; 12],
    pub fcsr: u64,
    pub sscratch: u64,
    pub sie: u64,
    pub satp: u64,
    pub stvec: u64,
    pub sstatus: u64,
}

impl Riscv64SnapshotContext {
    pub const WORD_COUNT: usize = 4 + 12 + 12 + 6;
    pub const SERIALIZED_BYTES: usize = Self::WORD_COUNT * 8;

    pub fn encode_into(&self, dst: &mut [u8]) -> usize {
        assert!(dst.len() >= Self::SERIALIZED_BYTES);
        let mut cursor = 0usize;
        let mut push = |value: u64| {
            dst[cursor..cursor + 8].copy_from_slice(&value.to_le_bytes());
            cursor += 8;
        };
        push(self.ra);
        push(self.sp);
        push(self.gp);
        push(self.tp);
        for word in self.s {
            push(word);
        }
        for word in self.fs {
            push(word);
        }
        for word in [
            self.fcsr,
            self.sscratch,
            self.sie,
            self.satp,
            self.stvec,
            self.sstatus,
        ] {
            push(word);
        }
        debug_assert_eq!(cursor, Self::SERIALIZED_BYTES);
        cursor
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() != Self::SERIALIZED_BYTES {
            return None;
        }
        let word =
            |i: usize| -> u64 { u64::from_le_bytes(src[i * 8..(i + 1) * 8].try_into().unwrap()) };
        Some(Self {
            ra: word(0),
            sp: word(1),
            gp: word(2),
            tp: word(3),
            s: core::array::from_fn(|i| word(4 + i)),
            fs: core::array::from_fn(|i| word(16 + i)),
            fcsr: word(28),
            sscratch: word(29),
            sie: word(30),
            satp: word(31),
            stvec: word(32),
            sstatus: word(33),
        })
    }
}

/// Architecture-neutral container for the bootstrap processor's saved
/// snapshot state, serialized in deterministic little-endian byte order
/// with zero uninitialized padding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BspSnapshotContext {
    pub arch: SnapshotArch,
    pub len: u32,
    pub data: [u8; BSP_SNAPSHOT_CONTEXT_BYTES],
}

impl Default for BspSnapshotContext {
    fn default() -> Self {
        Self::empty()
    }
}

impl BspSnapshotContext {
    pub const fn empty() -> Self {
        Self {
            arch: SnapshotArch::None,
            len: 0,
            data: [0; BSP_SNAPSHOT_CONTEXT_BYTES],
        }
    }

    pub fn from_x86_64(ctx: &X86_64SnapshotContext) -> Self {
        let mut out = Self::empty();
        out.arch = SnapshotArch::X86_64;
        out.len = ctx.encode_into(&mut out.data) as u32;
        out
    }

    pub fn from_aarch64(ctx: &Aarch64SnapshotContext) -> Self {
        let mut out = Self::empty();
        out.arch = SnapshotArch::Aarch64;
        out.len = ctx.encode_into(&mut out.data) as u32;
        out
    }

    pub fn from_riscv64(ctx: &Riscv64SnapshotContext) -> Self {
        let mut out = Self::empty();
        out.arch = SnapshotArch::Riscv64;
        out.len = ctx.encode_into(&mut out.data) as u32;
        out
    }

    pub fn hosted(token: u64) -> Self {
        let mut out = Self::empty();
        out.arch = SnapshotArch::Hosted;
        out.len = 8;
        out.data[..8].copy_from_slice(&token.to_le_bytes());
        out
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.data[..self.len as usize]
    }

    pub fn as_x86_64(&self) -> Option<X86_64SnapshotContext> {
        (self.arch == SnapshotArch::X86_64)
            .then(|| X86_64SnapshotContext::decode(self.as_bytes()))
            .flatten()
    }

    pub fn as_aarch64(&self) -> Option<Aarch64SnapshotContext> {
        (self.arch == SnapshotArch::Aarch64)
            .then(|| Aarch64SnapshotContext::decode(self.as_bytes()))
            .flatten()
    }

    pub fn as_riscv64(&self) -> Option<Riscv64SnapshotContext> {
        (self.arch == SnapshotArch::Riscv64)
            .then(|| Riscv64SnapshotContext::decode(self.as_bytes()))
            .flatten()
    }
}

pub trait Cpu: Send + Sync + 'static {
    type Hypervisor: crate::hv::Hypervisor;

    /// Hardware virtualization is absent unless the backend exposes a usable
    /// factory, including Stage-2 translation and hardware-bounded entry.
    fn hv(&self) -> Option<&Self::Hypervisor> {
        None
    }

    type Native: crate::native::NativeExecution;

    /// Native user execution is absent unless the backend exposes a
    /// capability meeting every property of [`crate::native`]'s contract,
    /// its isolation contract included; the refusal says which part is
    /// missing.
    fn native(&self) -> Result<&Self::Native, crate::native::NativeUnavailable> {
        Err(crate::native::NativeUnavailable::Unsupported)
    }

    /// How this platform's timer interrupt is scheduled.
    ///
    /// A deadline published for another processor has to reach that
    /// processor's comparator, which the publisher cannot program; a
    /// periodic interrupt needs no such hand-off, because no deadline
    /// is ever programmed.
    const TIMER_INTERRUPT: TimerInterrupt;

    /// The size of the possible set: every processor this machine can
    /// ever run, whether or not it is running now.
    ///
    /// Processor identifiers are dense: `ProcessorId::new(0)` up to
    /// `processor_count() - 1` each name a slot the platform can bring
    /// online, and nothing outside that range ever runs. The value is
    /// fixed for the life of the machine — the firmware's maximum (the
    /// MADT's online-capable entries, the device tree's CPU nodes, the
    /// hypervisor's `maxcpus`), not the processors started at boot — so
    /// a per-processor structure sized to it never has to grow when a
    /// processor comes online.
    ///
    /// Which of these processors is running is the kernel's online set,
    /// not a platform fact: a processor joins it when it has brought its
    /// own per-processor state up and leaves it before
    /// [`Cpu::stop_current`].
    fn processor_count(&self) -> usize;

    /// Returns the processor designated as the bootstrap processor.
    ///
    /// Exactly one processor performs one-time global initialization such as heap and
    /// logger setup; all other processors wait until that work is complete.
    fn bootstrap_processor(&self) -> ProcessorId;

    /// Parks the current processor until an interrupt or wake makes forward
    /// progress possible again, consuming the [`LocalInterruptsMasked`] guard
    /// the caller acquired before its final readiness test.
    ///
    /// # Contract
    ///
    /// * The caller masks local interrupts with
    ///   [`crate::critical_section::LocalInterruptsMasked::new`] before testing
    ///   for ready work or arming its timer deadline, then hands that guard
    ///   here. Because interrupts stay masked from before the test until the
    ///   halt, no local interrupt handler (device completion, timer expiry,
    ///   wake IPI) can run in that gap and leave queued work unobserved.
    /// * Any interrupt raised after the mask stays pending in the interrupt
    ///   controller and ends the halt: on x86-64 `sti; hlt` atomically
    ///   re-enables interrupts and halts (returning immediately on a pending
    ///   interrupt); on AArch64 and RISC-V `wfi` completes on any pending
    ///   enabled interrupt even while `PSTATE.I` or `sstatus.SIE` masks it.
    /// * Each bare-metal backend pairs [`Cpu::wake_processor`] with a
    ///   per-processor `wake_pending` latch set before signalling the IPI;
    ///   `park_current` tests and clears that latch while interrupts are still
    ///   masked and skips the halt when set.
    /// * The call consumes `masked` and restores the interrupt state it
    ///   replaced before returning, delivering any interrupt that ended the
    ///   halt. On bare-metal backends, entering under an outer interrupt mask
    ///   (`!masked.was_enabled()`) is a contract violation and panics.
    fn park_current(&self, masked: crate::critical_section::LocalInterruptsMasked);

    /// What [`Cpu::mask_to_wake_only`] answers: the narrowed mask, put
    /// back when the value drops. It is the calling processor's own
    /// register state, so a backend's type is not `Send`.
    type WakeOnlyMask;

    /// Narrows the calling processor's interrupt mask to the wake
    /// [`Cpu::wake_processor`] raises and the cross-processor maintenance
    /// IPIs (a TLB shootdown), and holds it until the answer drops.
    ///
    /// Every other source (a device interrupt, a timer tick, a doorbell)
    /// stays pending in the interrupt controller and is taken when the
    /// answer drops. This is how a processor is held off from code that
    /// runs in a handler while it stays able to take the IPIs another
    /// processor's work depends on: the shootdown a processor broadcasts
    /// is acknowledged by every processor that has run in the space, so a
    /// processor that is held must keep taking it, and a processor that
    /// broadcasts one must have interrupts enabled. The mask is a hardware
    /// property (a priority mask that lets only the wake class through, a
    /// supervisor interrupt-enable set restricted to the software
    /// interrupt), and it names no consumer.
    ///
    /// The mask the answer restores is the one it replaced. It composes
    /// with the interrupt flag and does not touch it: it may be raised
    /// with the flag set or clear. A caller that must not be interrupted
    /// at all in the window between its own announcement and the mask
    /// masks the flag first
    /// ([`crate::critical_section::LocalInterruptsMasked`]).
    fn mask_to_wake_only(&self) -> Self::WakeOnlyMask;

    /// Parks the current processor until `word` no longer reads `held`,
    /// with every interrupt source masked except the ones that carry no
    /// driver or task code: the wake [`Cpu::wake_processor`] raises and
    /// the cross-processor maintenance IPIs (a TLB shootdown).
    ///
    /// This is what lets a machine hold a processor still while another
    /// one works alone: no device interrupt, timer tick or doorbell
    /// reaches the parked processor, so nothing it would run can touch
    /// state the working processor owns. It is a hardware property (a
    /// priority mask that lets only the wake class through, a supervisor
    /// interrupt-enable set restricted to the software interrupt), and it
    /// names no consumer. The mask is [`Cpu::mask_to_wake_only`], held for
    /// the length of the wait.
    ///
    /// # Contract
    ///
    /// * The caller has masked interrupts on this processor
    ///   ([`crate::critical_section::LocalInterruptsMasked`]) before it
    ///   announces to anyone that it is parked, and holds nothing a wake
    ///   handler needs. Because the interrupt flag is already clear, no
    ///   handler can run between the announcement and the finer mask
    ///   this call installs. The call enables interrupts only while the
    ///   finer mask is in place, to take the wake, and leaves the flag
    ///   as it found it.
    /// * `word` is tested with `Acquire` after the finer mask is in place
    ///   and again after every wake, so a store another processor made
    ///   before it called [`Cpu::wake_processor`] is seen by the time
    ///   this returns. The test comes before the wait on every backend,
    ///   and a wake raised between them stays pending and completes the
    ///   wait, so a store made between the test and the wait is not lost.
    /// * A wake that does not change `word` is absorbed and the wait
    ///   resumes; the call returns only when the word has changed.
    /// * The finer mask is lifted before it returns. Interrupts that were
    ///   held off by it then arrive when the caller's own mask drops, as
    ///   ordinary interrupts.
    fn park_wake_only(&self, word: &AtomicU8, held: u8);

    /// Starts execution on a secondary processor.
    ///
    /// The kernel calls this during bootstrap for every processor other than the
    /// bootstrap processor. Implementations may panic if the platform cannot start the
    /// requested processor, because that is a real bring-up failure.
    ///
    /// The call returns only after that processor has enabled every
    /// mechanism [`Cpu::control_flow_integrity`] names, and every mechanism
    /// [`Cpu::memory_tagging`] names.
    fn start_processor(&self, processor: ProcessorId);

    /// Nudges a processor that may currently be parked so it can observe newly
    /// runnable work.
    ///
    /// This is the wakeup primitive used for cross-processor scheduling. On RISC-V
    /// this maps naturally to an IPI; in hosted mode it maps to unparking the
    /// backing thread.
    ///
    /// The kernel addresses only processors in its online set: a stopped
    /// processor is never sent a wake.
    fn wake_processor(&self, processor: ProcessorId);

    /// Takes the executing processor out of service until another
    /// processor restarts it, and returns on this same processor once
    /// it has been restarted.
    ///
    /// # Contract
    ///
    /// - The kernel calls this on the departing processor only, after
    ///   it has removed the processor from its online set and torn down
    ///   every per-processor owner, holding no lock and with no task
    ///   mid-poll. Nothing the kernel does reaches the processor while
    ///   it is stopped: no wake, no timer deadline, no work.
    /// - While stopped the processor executes nothing and answers no
    ///   interrupt. Its hardware thread is released to the firmware or
    ///   hypervisor (`PSCI CPU_OFF`, SBI `hart_stop`, an x86 INIT-wait,
    ///   a parked host thread), which is what makes the processor
    ///   available to be removed.
    /// - On return the processor's backend state — trap vectors, the
    ///   processor identity register, its timer and interrupt
    ///   controller — is re-established, and kernel memory is as the
    ///   processor left it, so the kernel resumes on the stack it
    ///   stopped on and brings its per-processor owners back up.
    fn stop_current(&self);

    /// Restarts a processor that [`Cpu::stop_current`] took out of
    /// service, so that its `stop_current` returns.
    ///
    /// # Contract
    ///
    /// - The kernel calls this from another online processor, at most
    ///   once per stop, and only after the departing processor has
    ///   published that it is stopping. The processor may still be
    ///   between that publication and the hardware stop; the backend
    ///   owns that window (a stop flag, `PSCI AFFINITY_INFO`, a host
    ///   thread's park token) and a restart sent inside it still
    ///   restarts the processor exactly once.
    /// - It returns once the restart has been handed to the platform,
    ///   not when the processor is running kernel code again: the
    ///   kernel learns that from the processor rejoining its online set.
    fn restart_processor(&self, processor: ProcessorId);

    /// Returns the current monotonic time in platform timer ticks.
    fn now(&self) -> Instant;

    /// Returns the timebase of [`Cpu::now`]: its tick frequency and the
    /// conversions between ticks and nanoseconds.
    ///
    /// The async timer layer uses this to translate Rust `Duration` values into
    /// backend timer ticks without hardcoding any platform frequency in kernel
    /// code. A backend builds the value once at bring-up and returns the stored
    /// copy; it never rebuilds it per call.
    fn timebase(&self) -> Timebase;

    /// Snapshots hardware performance counters visible to the current
    /// privilege level on the current processor.
    ///
    /// Backends fill only counters that are genuinely backed by CPU
    /// hardware on that target. Unsupported counters stay `None`;
    /// the kernel records them as absent rather than inventing software
    /// substitutes.
    fn hardware_perf_counters(&self) -> HardwarePerfCounters {
        HardwarePerfCounters::default()
    }

    /// Programs the next wakeup deadline for the current processor.
    ///
    /// The deadline is absolute, in the same tick domain as [`Cpu::now`]. Calling
    /// this again replaces the previous deadline. It reaches the executing
    /// processor's timer only, whichever processor's state the caller is
    /// working on, and under [`TimerInterrupt::Periodic`] it only keeps
    /// the periodic interrupt running.
    fn set_deadline(&self, deadline: Instant);

    /// Publishes freshly loaded executable code so that it becomes visible to
    /// instruction fetches on all processors.
    ///
    /// Architectures that require explicit instruction-cache synchronisation
    /// or page-table permission updates implement the required sequence here.
    fn publish_executable(&self, ptr: *const u8, len: usize);

    /// Reverts executable code back to writable code-memory storage after all
    /// processors have stopped executing from the range.
    fn unpublish_executable(&self, ptr: *const u8, len: usize);

    /// Returns an optional native ISA feature probe for consumers that need
    /// target-feature decisions.
    fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>>;

    /// Fills `buffer` from a platform entropy source.
    ///
    /// Backends that expose a hardware or host operating-system source return
    /// the quality of the provided bytes. Backends without such a source return
    /// `EntropyUnavailable`; higher layers decide whether a caller can proceed
    /// without cryptographic entropy.
    fn fill_entropy(&self, _buffer: &mut [u8]) -> Result<EntropyQuality, EntropyUnavailable> {
        Err(EntropyUnavailable)
    }

    /// Whether this backend's virtual-memory subsystem supports
    /// terabyte-scale lazy-commit reservations: reserving a large
    /// virtual range and only materialising physical backing on access.
    ///
    /// Hosted satisfies this through `mmap(PROT_NONE)`; a bare-metal
    /// backend satisfies it once its `hal::vmm::AddressSpace`
    /// implementation reaches a full reserve/commit/decommit surface and
    /// its user-VA window is large enough to hold the reservations its
    /// runtime asks for. Every backend in this repository does.
    ///
    /// The default `false` is for a backend that has not wired that up
    /// yet: there is no weaker memory strategy for it to run on, so the
    /// consumer that needs the capability refuses to start rather than
    /// substituting one.
    fn has_lazy_commit_virtual_memory(&self) -> bool {
        false
    }

    /// The control-flow integrity this backend enabled on every processor.
    ///
    /// The default [`ControlFlowIntegrity::NONE`] means the backend enabled
    /// nothing. A backend that enables a mechanism reports it here, and the
    /// value is the same on every processor.
    fn control_flow_integrity(&self) -> ControlFlowIntegrity {
        ControlFlowIntegrity::NONE
    }

    /// The memory tagging this backend enabled on every processor.
    ///
    /// The default [`MemoryTagging::NONE`] means the backend enabled
    /// nothing. The value is the same on every processor.
    fn memory_tagging(&self) -> MemoryTagging {
        MemoryTagging::NONE
    }

    /// How to capture allocation tags for usable RAM while the machine is
    /// frozen. An untagged machine has no tag payload in its snapshot.
    fn snapshot_tag_reader(&self) -> Option<crate::tagging::SnapshotTagReader> {
        None
    }

    /// Zero-initializes `size` bytes starting at `ptr`.
    ///
    /// The default implementation falls through to
    /// [`core::ptr::write_bytes`], which lowers to the platform memset.
    /// Architectures with hardware-assisted block clear instructions —
    /// most notably AArch64 `dc zva` — override this to clear at
    /// cache-line granularity without polluting the data caches.
    ///
    /// # Safety
    ///
    /// `ptr` must point to a region of at least `size` writable bytes
    /// that is unaliased for the duration of the call.
    unsafe fn zero_memory(&self, ptr: NonNull<u8>, size: usize) {
        // SAFETY: caller has guaranteed `ptr` is writable for `size`
        // bytes; `write_bytes` performs a typed-memory store of zeros.
        unsafe {
            core::ptr::write_bytes(ptr.as_ptr(), 0, size);
        }
    }

    /// Captures the bootstrap processor's architectural state on a live stack
    /// frame and invokes `on_captured` strictly below that saved frame.
    ///
    /// While `on_captured` executes (for example, to encode RAM into a
    /// hibernate image, flush it to storage, and power the machine off), the
    /// capture frame and every caller frame at or above the saved stack
    /// pointer remain live and untouched on the stack.
    ///
    /// - If `on_captured` returns `T` without powering off (for example, an
    ///   aborting error before shutdown or a returning test hook), this
    ///   returns `Ok(SnapshotPoint::Captured(value))`.
    /// - When a restore trampoline later restores RAM and jumps back into the
    ///   saved context, execution resumes on the intact live frame and returns
    ///   `Ok(SnapshotPoint::Resumed(handoff))`.
    fn capture_bsp_state<T, F>(
        &self,
        _on_captured: F,
    ) -> Result<SnapshotPoint<T>, SnapshotUnsupported>
    where
        F: FnOnce(BspSnapshotContext) -> T,
    {
        Err(SnapshotUnsupported)
    }

    /// Waits until a secondary processor that entered [`Cpu::stop_current`]
    /// has finished saving its state and reached its hardware stopped state.
    ///
    /// Used by hibernate freeze after every online secondary has committed to
    /// stopping, before RAM is snapshotted, so every secondary's saved context
    /// is guaranteed complete in memory.
    fn wait_processor_stopped(&self, _processor: ProcessorId) {}

    /// Restores bootstrap-processor architectural state that does not survive
    /// power-off and a restore-trampoline transition (such as x86 XCR0,
    /// SMEP/SMAP, PAT, MTRRs, APIC and IDT; AArch64 GICv3, PAC/MTE and PAN;
    /// RISC-V PLIC, timer and trap vectors).
    ///
    /// Called on the bootstrap processor inside the
    /// [`SnapshotPoint::Resumed`] continuation while the machine is still
    /// frozen.
    fn restore_bsp_post_resume_state(&self) {}

    /// Advances the platform monotonic tick offset after a hibernate resume so
    /// [`Cpu::now`] continues strictly above `floor` on every processor even
    /// when the underlying hardware counter restarted near zero on the new
    /// boot.
    ///
    /// Backends whose [`Cpu::set_deadline`] programs a hardware comparator
    /// translate deadlines back into raw hardware ticks by subtracting the same
    /// offset.
    ///
    /// Called on the bootstrap processor inside the
    /// [`SnapshotPoint::Resumed`] continuation immediately after
    /// [`Cpu::restore_bsp_post_resume_state`] while the machine is still
    /// frozen.
    fn continue_timebase(&self, _floor: Instant) {}

    /// Powers the machine off and never returns.
    fn shutdown(&self) -> !;

    /// Reboots the machine and never returns.
    fn reboot(&self) -> !;
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::{ControlFlowIntegrity, ReturnAddressSigning, Timebase};

    const GIGAHERTZ: u64 = 1_000_000_000;

    #[test]
    fn no_control_flow_integrity_names_no_mechanism() {
        assert_eq!(ControlFlowIntegrity::NONE.return_addresses, None);
        const { assert!(!ControlFlowIntegrity::NONE.branch_targets_identified) };
        assert_ne!(
            ControlFlowIntegrity::NONE,
            ControlFlowIntegrity {
                return_addresses: Some(ReturnAddressSigning {
                    faults_at_authentication: false,
                }),
                branch_targets_identified: false,
            }
        );
    }

    #[test]
    fn infinite_guest_timeout_saturates_instead_of_panicking() {
        // Guests pass u64::MAX nanoseconds as an "infinite"
        // futex/poll timeout. On a 1 GHz timebase the tick product
        // exceeds u64; the conversion must saturate to a
        // never-expiring deadline rather than panic the kernel on
        // guest-controlled input. Below 1 GHz the product still fits
        // and must stay exact.
        let infinite = Duration::from_nanos(u64::MAX);
        assert_eq!(
            Timebase::new(GIGAHERTZ).duration_to_ticks(infinite),
            u64::MAX
        );
        assert_eq!(
            Timebase::new(3 * GIGAHERTZ).duration_to_ticks(infinite),
            u64::MAX
        );
        let arm_frequency = 62_500_000;
        assert_eq!(
            Timebase::new(arm_frequency).duration_to_ticks(infinite),
            ((u64::MAX as u128 / 1_000_000_000) * arm_frequency as u128) as u64
                + (u64::MAX as u128 % 1_000_000_000 * arm_frequency as u128 / 1_000_000_000) as u64
        );
        assert_eq!(
            Timebase::new(GIGAHERTZ).duration_to_ticks(Duration::from_secs(1)),
            GIGAHERTZ
        );
    }

    #[test]
    fn tick_conversion_keeps_advancing_past_the_u64_nanosecond_product() {
        // A 1 GHz TSC timebase crosses `u64::MAX / 1e9` ticks after
        // roughly 18.4 s of uptime. The naive `ticks * 1e9` product
        // saturates there and pins every derived deadline to a
        // constant, so the conversion has to stay monotonic well past
        // that point.
        let timebase = Timebase::new(GIGAHERTZ);
        let cliff_ticks = u64::MAX / GIGAHERTZ;

        assert_eq!(timebase.ticks_to_nanos(cliff_ticks), cliff_ticks);
        assert_eq!(
            timebase.ticks_to_nanos(cliff_ticks + 1),
            cliff_ticks + 1,
            "conversion must not saturate one tick past the u64 product limit"
        );

        let hour_ticks = 3_600 * GIGAHERTZ;
        assert_eq!(timebase.ticks_to_nanos(hour_ticks), hour_ticks);
        assert!(
            timebase.ticks_to_nanos(hour_ticks + GIGAHERTZ) > timebase.ticks_to_nanos(hour_ticks),
            "conversion must stay strictly monotonic across long uptimes"
        );

        // A slower timebase reaches the same product limit later, which
        // is why only the TSC-backed backend hit this in practice.
        assert_eq!(
            Timebase::new(62_500_000).ticks_to_nanos(cliff_ticks),
            295_147_905_168
        );
    }

    #[test]
    #[should_panic(expected = "platform timer frequency must be non-zero")]
    fn zero_frequency_is_refused() {
        Timebase::new(0);
    }

    #[test]
    #[should_panic(expected = "platform timer frequency 18446744074 Hz exceeds")]
    fn frequency_above_the_exact_bound_is_refused() {
        Timebase::new(Timebase::MAX_FREQUENCY + 1);
    }

    /// The `u128` formulas the conversions replaced, kept here as the
    /// reference they must match bit for bit.
    fn reference_ticks_to_nanos(ticks: u64, frequency: u64) -> u64 {
        let nanos = (ticks as u128 * 1_000_000_000u128) / frequency as u128;
        u64::try_from(nanos).unwrap_or(u64::MAX)
    }

    fn reference_nanos_to_ticks_ceil_saturating(nanos: u64, frequency: u64) -> u64 {
        let numerator = (nanos as u128) * (frequency as u128);
        let ticks = numerator.saturating_add(999_999_999) / 1_000_000_000u128;
        u64::try_from(ticks).unwrap_or(u64::MAX)
    }

    fn reference_duration_to_ticks(duration: Duration, frequency: u64) -> u64 {
        let seconds = (duration.as_secs() as u128) * (frequency as u128);
        let subsec = ((duration.subsec_nanos() as u128) * (frequency as u128)) / 1_000_000_000u128;
        u64::try_from(seconds.saturating_add(subsec)).unwrap_or(u64::MAX)
    }

    const FREQUENCIES: [u64; 6] = [
        1,
        62_500_000,
        GIGAHERTZ,
        2_345_678_901,
        3_000_000_000,
        Timebase::MAX_FREQUENCY,
    ];

    /// SplitMix64: a deterministic stream of well-mixed `u64`s, so a
    /// failure reproduces.
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        /// Draws across magnitudes rather than only near `u64::MAX`.
        fn next_scaled(&mut self) -> u64 {
            let value = self.next();
            value >> (self.next() % 64)
        }
    }

    /// Inputs around every boundary the decomposition splits at, for a
    /// value `unit` that divides the input (`frequency` for ticks, 1e9 for
    /// nanoseconds) and the input `cliff` where the result saturates.
    fn edge_inputs(unit: u64, cliff: u128) -> impl Iterator<Item = u64> {
        let around = |center: u128| {
            (-3i128..=3).filter_map(move |delta| u64::try_from(center as i128 + delta).ok())
        };
        let multiples = [
            1u128,
            2,
            1_000,
            3_600,
            86_400,
            u64::MAX as u128 / unit as u128,
        ]
        .into_iter()
        .flat_map(move |k| around(k * unit as u128));
        [0u64, 1, u64::MAX / GIGAHERTZ, u64::MAX - 1, u64::MAX]
            .into_iter()
            .chain(around(unit as u128))
            .chain(multiples)
            .chain(around(cliff))
            .chain(around(u64::MAX as u128 / GIGAHERTZ as u128))
    }

    #[test]
    fn conversions_match_the_u128_reference() {
        let mut rng = SplitMix64(0x6865_6c69_6f73_0441);
        for frequency in FREQUENCIES {
            let timebase = Timebase::new(frequency);
            assert_eq!(timebase.frequency(), frequency);

            // The tick count at which `ticks * 1e9 / f` first exceeds u64.
            let ticks_cliff = (u64::MAX as u128 + 1) * frequency as u128 / GIGAHERTZ as u128;
            let ticks =
                edge_inputs(frequency, ticks_cliff).chain((0..20_000).map(|_| rng.next_scaled()));
            for ticks in ticks.collect::<alloc::vec::Vec<_>>() {
                assert_eq!(
                    timebase.ticks_to_nanos(ticks),
                    reference_ticks_to_nanos(ticks, frequency),
                    "ticks_to_nanos({ticks}) at {frequency} Hz"
                );
            }

            // The nanosecond count at which `ceil(nanos * f / 1e9)` first
            // exceeds u64.
            let nanos_cliff = u64::MAX as u128 * GIGAHERTZ as u128 / frequency as u128;
            let nanos =
                edge_inputs(GIGAHERTZ, nanos_cliff).chain((0..20_000).map(|_| rng.next_scaled()));
            for nanos in nanos.collect::<alloc::vec::Vec<_>>() {
                assert_eq!(
                    timebase.nanos_to_ticks_ceil_saturating(nanos),
                    reference_nanos_to_ticks_ceil_saturating(nanos, frequency),
                    "nanos_to_ticks_ceil_saturating({nanos}) at {frequency} Hz"
                );
                let duration = Duration::from_nanos(nanos);
                assert_eq!(
                    timebase.duration_to_ticks(duration),
                    reference_duration_to_ticks(duration, frequency),
                    "duration_to_ticks({duration:?}) at {frequency} Hz"
                );
            }

            // Durations whose whole seconds exceed what nanoseconds in a
            // u64 can express, up to `Duration::MAX`.
            let seconds_cliff = u64::MAX / frequency;
            let seconds = [
                0,
                1,
                seconds_cliff,
                seconds_cliff.saturating_add(1),
                u64::MAX,
            ]
            .into_iter()
            .chain((0..20_000).map(|_| rng.next_scaled()))
            .collect::<alloc::vec::Vec<_>>();
            for seconds in seconds {
                let random_subsec =
                    u32::try_from(rng.next() % GIGAHERTZ).expect("a value below 1e9 fits u32");
                for subsec in [0, 1, 999_999_999, random_subsec] {
                    let duration = Duration::new(seconds, subsec);
                    assert_eq!(
                        timebase.duration_to_ticks(duration),
                        reference_duration_to_ticks(duration, frequency),
                        "duration_to_ticks({duration:?}) at {frequency} Hz"
                    );
                }
            }
        }
    }

    fn invoke_slot<F, T>(slot: &mut super::BspSuspendSlot<F, T>, ctx: super::BspSnapshotContext)
    where
        F: FnOnce(super::BspSnapshotContext) -> T,
    {
        // SAFETY: `slot` is exclusively owned by the test and invoked once.
        unsafe {
            super::BspSuspendSlot::<F, T>::invoke((&raw mut *slot).cast(), ctx);
        }
    }

    #[test]
    fn bsp_suspend_slot_clears_closure_before_invoking_and_propagates_result() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        use super::{BspSnapshotContext, BspSuspendSlot};

        struct DropCounter<'a>(&'a AtomicUsize);
        impl Drop for DropCounter<'_> {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let drops = AtomicUsize::new(0);
        let guard = DropCounter(&drops);
        let mut slot = BspSuspendSlot::new(move |ctx: BspSnapshotContext| -> Result<u64, u32> {
            let _keep_guard = &guard;
            assert_eq!(ctx, BspSnapshotContext::hosted(42));
            Err(7)
        });
        assert!(slot.func.is_some());
        assert!(slot.output.is_none());

        invoke_slot(&mut slot, BspSnapshotContext::hosted(42));
        assert!(slot.func.is_none());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(slot.take_output(), Err(7));
        assert!(slot.output.is_none());
        drop(slot);
        assert_eq!(
            drops.load(Ordering::SeqCst),
            1,
            "dropping an already-invoked slot must never double-drop the closure"
        );
    }

    #[test]
    fn bsp_suspend_slot_is_empty_while_callback_runs_for_ram_snapshot() {
        use core::cell::Cell;

        use super::{BspSnapshotContext, BspSuspendSlot};

        fn check_empty<F, T>(ptr: *const ()) -> (bool, bool) {
            // SAFETY: `ptr` points to the live `BspSuspendSlot<F, T>` while
            // `invoke` is executing the moved-out closure and holds no `&mut`.
            let slot = unsafe { &*ptr.cast::<BspSuspendSlot<F, T>>() };
            (slot.func.is_none(), slot.output.is_none())
        }

        type SlotChecker = fn(*const ()) -> (bool, bool);

        let slot_ptr: Cell<*const ()> = Cell::new(core::ptr::null());
        let checker: Cell<Option<SlotChecker>> = Cell::new(None);
        let observed = Cell::new((false, false));

        let closure = |ctx: BspSnapshotContext| -> u64 {
            assert_eq!(ctx, BspSnapshotContext::hosted(9));
            let check = checker.get().expect("checker initialized");
            observed.set(check(slot_ptr.get()));
            99
        };
        fn register_checker<F, T>(
            _slot: &BspSuspendSlot<F, T>,
            checker: &Cell<Option<SlotChecker>>,
        ) {
            checker.set(Some(check_empty::<F, T>));
        }

        let mut slot = BspSuspendSlot::new(closure);
        register_checker(&slot, &checker);
        slot_ptr.set((&raw const slot).cast());
        invoke_slot(&mut slot, BspSnapshotContext::hosted(9));
        assert_eq!(
            observed.get(),
            (true, true),
            "both func and output must be None while the callback runs"
        );
        assert!(slot.func.is_none());
        assert_eq!(slot.take_output(), 99);
    }
}
