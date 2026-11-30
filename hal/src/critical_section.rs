//! Reusable nesting-aware critical-section primitive shared by every backend.
//!
//! Each backend supplies architecture-specific interrupt and identity hooks
//! through [`InterruptOps`]; the bookkeeping (owner CAS, nesting depth, token
//! encoding) lives here so the three backends do not duplicate ~50 lines each.

use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicUsize, Ordering, compiler_fence};

const RESTORE_INTERRUPTS_BIT: usize = 1;
const OUTERMOST_BIT: usize = 1 << 1;

/// Marks a [`ProcessorIdentity`] that still carries a hardware id rather than
/// the address of an installed per-processor runtime.
const BOOTSTRAPPING_TAG: usize = 1;

/// The identity a processor answers with while it competes for a critical
/// section.
///
/// A processor has an identity from its very first instruction, long before it
/// has built the per-processor runtime whose address later serves as that
/// identity. Both forms share one word: a runtime is at least two-byte aligned,
/// so the low bit distinguishes a tagged hardware id from a runtime address.
/// Every value is non-zero and distinct per processor, which is exactly what
/// [`CriticalSectionState`] needs to tell a nested re-acquire from a second
/// processor contending for the same section.
///
/// Backends keep this word in whichever register is processor-local — `tp` on
/// RISC-V, `tpidr_el1` on AArch64, `IA32_FS_BASE` on x86-64 — or rebuild the
/// bootstrapping form on demand from a hardware id register.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProcessorIdentity(NonZeroUsize);

impl ProcessorIdentity {
    /// The identity of a processor that has not installed its runtime yet,
    /// derived from a hardware id that is unique across processors.
    ///
    /// # Panics
    ///
    /// Panics if `hardware_id` uses the top bit, which the tag displaces.
    pub const fn bootstrapping(hardware_id: usize) -> Self {
        assert!(
            hardware_id <= usize::MAX >> 1,
            "processor hardware id does not fit alongside the bootstrapping tag"
        );
        match NonZeroUsize::new((hardware_id << 1) | BOOTSTRAPPING_TAG) {
            Some(word) => Self(word),
            None => unreachable!(),
        }
    }

    /// The identity of a processor whose runtime lives at `runtime`.
    ///
    /// # Panics
    ///
    /// Panics if `Runtime` is not at least two-byte aligned, because the low
    /// bit would then collide with the bootstrapping tag.
    pub fn installed<Runtime>(runtime: &Runtime) -> Self {
        assert!(
            align_of::<Runtime>().is_multiple_of(2),
            "a per-processor runtime must be at least two-byte aligned"
        );
        let address = core::ptr::from_ref(runtime) as usize;
        Self(NonZeroUsize::new(address).expect("a reference is never null"))
    }

    /// Rebuilds an identity from the word a backend keeps in its
    /// processor-local register.
    pub const fn from_raw(word: NonZeroUsize) -> Self {
        Self(word)
    }

    /// The word to store in the processor-local register.
    pub const fn raw(self) -> usize {
        self.0.get()
    }

    /// The hardware id a bootstrapping identity was built from, or `None`
    /// once the processor has installed its runtime.
    ///
    /// The bootstrapping form is the only identity a processor carries
    /// before its runtime exists, and it is what a backend answers
    /// `helios_current_processor` from during boot.
    pub const fn hardware_id(self) -> Option<usize> {
        if self.0.get() & BOOTSTRAPPING_TAG == 0 {
            None
        } else {
            Some(self.0.get() >> 1)
        }
    }

    /// The address of the installed per-processor runtime, or `None` while the
    /// processor still carries its bootstrapping identity.
    pub const fn runtime_address(self) -> Option<NonZeroUsize> {
        if self.0.get() & BOOTSTRAPPING_TAG != 0 {
            return None;
        }

        Some(self.0)
    }
}

/// Backend-specific operations the generic critical section delegates to.
///
/// Implementations must be zero-cost, infallible, and safe for the static
/// lifetime; the [`CriticalSectionState`] uses `I::current_identity` as the CAS
/// key, so two processors must never answer with the same value — a shared
/// value makes one processor's acquire look like the other's nested
/// re-acquire and silently voids mutual exclusion.
pub trait InterruptOps {
    /// Returns `true` if interrupts are currently enabled on this processor.
    fn interrupts_enabled() -> bool;

    /// Disables interrupts on this processor.
    fn disable_interrupts();

    /// Re-enables interrupts on this processor.
    ///
    /// # Safety
    ///
    /// Caller guarantees this only undoes a previous [`disable_interrupts`].
    unsafe fn enable_interrupts();

    /// Identity of the current acquirer.
    ///
    /// Must be distinct on every processor and available from the processor's
    /// first instruction, which is what [`ProcessorIdentity`] guarantees.
    fn current_identity() -> ProcessorIdentity;
}

/// Shared state for a `critical_section::Impl`.
///
/// Holds the current owner (or `0` when free) and recursive depth. A backend
/// owns one `static` instance and threads it through its `acquire`/`release`
/// hooks via [`CriticalSectionState::acquire`] and
/// [`CriticalSectionState::release`].
pub struct CriticalSectionState {
    owner: AtomicUsize,
    depth: AtomicUsize,
}

impl CriticalSectionState {
    /// Creates a fresh, unowned critical section.
    pub const fn new() -> Self {
        Self {
            owner: AtomicUsize::new(0),
            depth: AtomicUsize::new(0),
        }
    }

    /// Acquires the critical section, blocking on contention via
    /// `core::hint::spin_loop`.
    ///
    /// Returns an opaque token that must be passed back to
    /// [`CriticalSectionState::release`].
    ///
    /// # Safety
    ///
    /// Must be paired with exactly one matching `release` call. The caller
    /// must not invoke this from a context where `I::disable_interrupts`
    /// would corrupt invariants (e.g. from inside the interrupt vector).
    #[inline]
    pub unsafe fn acquire<I: InterruptOps>(&self) -> usize {
        let interrupts_were_enabled = I::interrupts_enabled();
        I::disable_interrupts();
        compiler_fence(Ordering::SeqCst);

        let owner = I::current_identity().raw();
        loop {
            match self
                .owner
                .compare_exchange(0, owner, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => {
                    self.depth.store(1, Ordering::Relaxed);
                    return encode_token(interrupts_were_enabled, true);
                }
                Err(current) if current == owner => {
                    let depth = self.depth.fetch_add(1, Ordering::Relaxed);
                    assert!(depth != usize::MAX, "critical section nesting overflowed");
                    return encode_token(interrupts_were_enabled, false);
                }
                Err(_) => core::hint::spin_loop(),
            }
        }
    }

    /// Releases the critical section, paired with a prior [`acquire`].
    ///
    /// # Safety
    ///
    /// `restore_state` must be the token returned by the matching `acquire`
    /// on the same `CriticalSectionState`.
    #[inline]
    pub unsafe fn release<I: InterruptOps>(&self, restore_state: usize) {
        compiler_fence(Ordering::SeqCst);
        let interrupts_were_enabled = decode_restore_interrupts(restore_state);
        let outermost = decode_is_outermost(restore_state);
        let previous_depth = self.depth.fetch_sub(1, Ordering::Relaxed);
        assert!(previous_depth != 0, "critical section depth underflowed");

        if outermost {
            assert!(
                previous_depth == 1,
                "outermost critical section release observed nested depth {previous_depth}"
            );
            self.owner.store(0, Ordering::Release);
        }

        if interrupts_were_enabled {
            // SAFETY: `restore_state` recorded that interrupts were enabled
            // before the matching `acquire` disabled them.
            unsafe { I::enable_interrupts() };
        }
    }
}

impl Default for CriticalSectionState {
    fn default() -> Self {
        Self::new()
    }
}

const fn encode_token(interrupts_were_enabled: bool, outermost: bool) -> usize {
    (interrupts_were_enabled as usize) | ((outermost as usize) << 1)
}

const fn decode_restore_interrupts(token: usize) -> bool {
    token & RESTORE_INTERRUPTS_BIT != 0
}

const fn decode_is_outermost(token: usize) -> bool {
    token & OUTERMOST_BIT != 0
}

/// A mask that stops interrupts on the calling processor only.
///
/// This is the other half of [`CriticalSectionState`], and the one a
/// lock usually wants. A `critical_section` here is machine-wide: it
/// masks local interrupts *and* takes the single `owner` word above, so
/// every holder on every processor serialises against every other. That
/// is right for state one processor at a time may touch — a GIC
/// register, a PCI configuration cycle — and wrong for a lock that
/// already has its own spin word, where the machine-wide word is pure
/// contention.
///
/// A lock reachable from an interrupt handler needs only the local
/// half: the handler that would re-enter the lock runs on the processor
/// that holds it, so masking that processor is what breaks the
/// deadlock. Cross-processor exclusion stays the lock's own job. This
/// trait provides exactly that half and nothing else — it is
/// `spin_lock_irqsave`, not a critical section.
///
/// Nesting is correct by construction and needs no depth counter: an
/// inner [`LocalInterruptMask::mask`] finds interrupts already masked
/// and answers `false`, so its [`LocalInterruptMask::restore`] leaves
/// them masked and only the outermost restore re-enables them.
pub trait LocalInterruptMask {
    /// Masks interrupts on the calling processor and reports whether
    /// they were enabled before.
    ///
    /// The answer is the token [`LocalInterruptMask::restore`] takes; it
    /// is not transferable to another processor.
    fn mask() -> bool;

    /// Restores what [`LocalInterruptMask::mask`] found.
    ///
    /// # Safety
    ///
    /// `was_enabled` must be the value returned by the matching `mask`
    /// on this processor, and no code between the two may have changed
    /// the interrupt state itself.
    unsafe fn restore(was_enabled: bool);
}

/// Every backend's [`InterruptOps`] is a local interrupt mask already.
///
/// The fences match [`CriticalSectionState::acquire`] and
/// [`CriticalSectionState::release`]: a backend's disable and enable are
/// `asm!` with `options(nomem)`, which is not a synchronisation point,
/// so the guarded accesses have to be pinned inside the masked window
/// explicitly.
impl<I: InterruptOps> LocalInterruptMask for I {
    #[inline]
    fn mask() -> bool {
        let was_enabled = I::interrupts_enabled();
        I::disable_interrupts();
        compiler_fence(Ordering::SeqCst);
        was_enabled
    }

    #[inline]
    unsafe fn restore(was_enabled: bool) {
        compiler_fence(Ordering::SeqCst);
        if was_enabled {
            // SAFETY: the caller promises this undoes its own `mask`.
            unsafe { I::enable_interrupts() };
        }
    }
}

unsafe extern "Rust" {
    safe fn _helios_local_interrupt_mask() -> bool;
    fn _helios_local_interrupt_restore(was_enabled: bool);
}

/// Interrupts masked on the calling processor, until the guard drops.
///
/// The same mask as [`with_local_interrupts_masked`], for a span that is
/// not one closure: a processor that holds the machine still while it
/// works alone keeps its own interrupts off from the point it begins
/// until it lets the others go.
///
/// The guard is `!Send`: the token it restores belongs to the processor
/// that took it, so a task that migrates cannot carry it to another one.
/// Dropping restores what the constructor found, so nested guards unwind
/// in order and only the outermost one re-enables interrupts.
///
/// Like the closure form it gives no exclusion against another
/// processor.
#[must_use = "interrupts are unmasked again when the guard drops"]
pub struct LocalInterruptsMasked {
    was_enabled: bool,
    /// Pins the guard to the processor that masked.
    _processor: core::marker::PhantomData<*mut ()>,
}

impl LocalInterruptsMasked {
    /// Masks interrupts on the calling processor.
    #[inline]
    pub fn new() -> Self {
        Self {
            was_enabled: _helios_local_interrupt_mask(),
            _processor: core::marker::PhantomData,
        }
    }

    /// Reports whether interrupts were enabled on this processor when this
    /// guard masked them.
    #[inline]
    pub fn was_enabled(&self) -> bool {
        self.was_enabled
    }

    /// Disarms the guard's drop restore and returns whether interrupts were
    /// enabled before masking.
    ///
    /// For a backend whose halt instruction atomically re-enables interrupts
    /// (`sti; hlt` on x86-64): the caller takes ownership of restoring the
    /// processor's interrupt state itself.
    ///
    /// # Safety
    ///
    /// The caller must restore this processor's interrupt state to match the
    /// returned value before returning.
    #[inline]
    pub unsafe fn into_was_enabled(self) -> bool {
        let was_enabled = self.was_enabled;
        core::mem::forget(self);
        was_enabled
    }
}

impl Default for LocalInterruptsMasked {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LocalInterruptsMasked {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: `was_enabled` came from the `mask` this guard was
        // built from, on this processor (the guard is `!Send`), and
        // nothing between the two touches the interrupt state.
        unsafe { _helios_local_interrupt_restore(self.was_enabled) };
    }
}

/// Runs `act` with interrupts masked on the calling processor.
///
/// The mask is the one a backend installed with
/// [`set_local_interrupt_mask_impl`], reached by linkage because the
/// callers that need it — a global allocator, a physical-frame pool —
/// are statics that hold no `Cpu` and can be entered from any
/// processor.
///
/// This gives **no** exclusion against another processor. It stops the
/// interrupt handler on *this* processor from re-entering whatever the
/// caller is about to touch; the caller's own lock is what keeps other
/// processors out. Using this without such a lock is a data race.
///
/// The restore runs even if `act` panics, so an unwinding host test
/// cannot leave a processor masked.
#[inline]
pub fn with_local_interrupts_masked<R>(act: impl FnOnce() -> R) -> R {
    let _masked = LocalInterruptsMasked::new();
    act()
}

/// A [`LocalInterruptMask`] for platforms and host test binaries that have no
/// hardware interrupts to mask.
///
/// The spin lock inside each per-object IRQ-safe lock remains the whole of the
/// cross-processor exclusion.
pub struct NoopInterruptMask;

impl LocalInterruptMask for NoopInterruptMask {
    #[inline]
    fn mask() -> bool {
        false
    }

    #[inline]
    unsafe fn restore(was_enabled: bool) {
        debug_assert!(
            !was_enabled,
            "NoopInterruptMask::mask never reports interrupts as enabled"
        );
    }
}

/// Installs `$t` as the processor-local interrupt mask for the final
/// binary.
///
/// A backend writes this once, beside its `critical_section::set_impl!`,
/// naming its [`InterruptOps`] type — the blanket impl above turns that
/// into a [`LocalInterruptMask`]. A platform with no interrupts of its
/// own names a type whose mask is a no-op.
///
/// Exactly one crate in a binary may invoke this, exactly as with
/// `critical_section::set_impl!`: it defines the symbols
/// [`with_local_interrupts_masked`] links against, and a second
/// definition is a duplicate-symbol error at link time.
#[macro_export]
macro_rules! set_local_interrupt_mask_impl {
    ($t: ty) => {
        #[unsafe(no_mangle)]
        fn _helios_local_interrupt_mask() -> bool {
            <$t as $crate::critical_section::LocalInterruptMask>::mask()
        }

        #[unsafe(no_mangle)]
        unsafe fn _helios_local_interrupt_restore(was_enabled: bool) {
            // SAFETY: forwarded from `with_local_interrupts_masked`,
            // which pairs every restore with its own mask.
            unsafe { <$t as $crate::critical_section::LocalInterruptMask>::restore(was_enabled) }
        }
    };
}

pub use crate::set_local_interrupt_mask_impl;

#[cfg(test)]
mod tests {
    use super::{CriticalSectionState, InterruptOps, ProcessorIdentity, decode_is_outermost};
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[repr(align(8))]
    struct Runtime(
        #[expect(
            dead_code,
            reason = "gives each static a non-zero size so their addresses stay distinct"
        )]
        usize,
    );

    static FIRST_RUNTIME: Runtime = Runtime(0);
    static SECOND_RUNTIME: Runtime = Runtime(0);

    #[test]
    fn two_bootstrapping_processors_never_share_an_identity() {
        let processors = (0..64).map(ProcessorIdentity::bootstrapping);
        let mut seen = alloc::vec::Vec::new();
        for processor in processors {
            assert!(
                !seen.contains(&processor.raw()),
                "hardware ids collapsed onto one bootstrapping identity"
            );
            seen.push(processor.raw());
        }
    }

    #[test]
    fn a_bootstrapping_identity_never_looks_like_an_installed_runtime() {
        for hardware_id in 0..64 {
            assert_eq!(
                ProcessorIdentity::bootstrapping(hardware_id).runtime_address(),
                None
            );
        }
    }

    #[test]
    fn an_installed_identity_reports_the_runtime_it_was_built_from() {
        let identity = ProcessorIdentity::installed(&FIRST_RUNTIME);
        let address = identity
            .runtime_address()
            .expect("an installed identity carries its runtime address");
        assert_eq!(address.get(), core::ptr::from_ref(&FIRST_RUNTIME) as usize);
        assert_ne!(
            identity,
            ProcessorIdentity::installed(&SECOND_RUNTIME),
            "two runtimes must not share an identity"
        );
    }

    #[test]
    fn a_raw_round_trip_preserves_the_identity() {
        let identity = ProcessorIdentity::bootstrapping(3);
        let word = core::num::NonZeroUsize::new(identity.raw()).expect("identities are non-zero");
        assert_eq!(ProcessorIdentity::from_raw(word), identity);
    }
    /// The identity `TestInterruptOps` answers with, so a test can stand in
    /// for several processors in turn.
    static CURRENT_IDENTITY: AtomicUsize = AtomicUsize::new(0);

    fn run_as(processor: ProcessorIdentity) {
        CURRENT_IDENTITY.store(processor.raw(), Ordering::Relaxed);
    }

    struct TestInterruptOps;

    impl InterruptOps for TestInterruptOps {
        fn interrupts_enabled() -> bool {
            false
        }

        fn disable_interrupts() {}

        unsafe fn enable_interrupts() {}

        fn current_identity() -> ProcessorIdentity {
            let word = core::num::NonZeroUsize::new(CURRENT_IDENTITY.load(Ordering::Relaxed))
                .expect("the test set an identity before acquiring");
            ProcessorIdentity::from_raw(word)
        }
    }

    #[test]
    fn a_processor_re_entering_the_section_is_recognised_as_nested() {
        let state = CriticalSectionState::new();
        run_as(ProcessorIdentity::bootstrapping(0));

        // SAFETY: `outer` is paired with `release` below on this single-threaded test hart.
        let outer = unsafe { state.acquire::<TestInterruptOps>() };
        assert!(decode_is_outermost(outer));
        // SAFETY: nested acquire paired with `release(inner)` below.
        let inner = unsafe { state.acquire::<TestInterruptOps>() };
        assert!(
            !decode_is_outermost(inner),
            "a processor re-entering its own section must nest"
        );

        // SAFETY: `inner` was returned by the inner `acquire` on `state`.
        unsafe { state.release::<TestInterruptOps>(inner) };
        // SAFETY: `outer` was returned by the outer `acquire` on `state`.
        unsafe { state.release::<TestInterruptOps>(outer) };
    }

    /// Regression for #62: every bootstrapping processor must take the section
    /// as an outermost owner.
    ///
    /// Before the fix each backend answered with the constant `1` until it
    /// installed its per-processor runtime, so a second processor acquiring in
    /// that window read a failed CAS whose current value equalled its own
    /// owner, took the nested branch, and entered the section alongside the
    /// first. The release path then panicked with "critical section depth
    /// underflowed" — or, worse, did not, and two processors ran inside one
    /// section.
    #[test]
    fn a_second_bootstrapping_processor_is_never_mistaken_for_a_nested_owner() {
        let state = CriticalSectionState::new();

        for hardware_id in 0..8 {
            run_as(ProcessorIdentity::bootstrapping(hardware_id));
            // SAFETY: paired with `release(token)` at the end of this iteration.
            let token = unsafe { state.acquire::<TestInterruptOps>() };
            assert!(
                decode_is_outermost(token),
                "processor {hardware_id} was mistaken for a nested re-acquire                  by whichever processor held the section before it"
            );
            // SAFETY: `token` came from the matching `acquire` on `state`.
            unsafe { state.release::<TestInterruptOps>(token) };
        }
    }

    /// The corruption #62 was made of, kept as a test so the shape is on
    /// record rather than only in a CI log.
    ///
    /// Two processors answering with one identity is not a benign
    /// mis-accounting: the second acquire is read as the first's nested
    /// re-acquire, so both run inside the section at once. Which assertion
    /// notices depends only on the interleaving — this one trips the outermost
    /// release, and the interleaving where the freed owner lets a third
    /// processor restart the depth at 1 trips "critical section depth
    /// underflowed", which is what the riscv64 smoke guest printed.
    #[test]
    #[should_panic(expected = "outermost critical section release observed nested depth 2")]
    fn a_shared_identity_puts_two_processors_inside_one_section() {
        let state = CriticalSectionState::new();
        let shared = ProcessorIdentity::bootstrapping(0);

        run_as(shared);
        // SAFETY: paired with `release(first)` below (which intentionally panics on nested depth).
        let first = unsafe { state.acquire::<TestInterruptOps>() };
        assert!(decode_is_outermost(first));

        // A different processor, indistinguishable because it answers with the
        // same identity. It enters the section the first one still holds.
        // SAFETY: simulates a second processor erroneously sharing `shared`; `release(first)` panics before unwinding.
        let second = unsafe { state.acquire::<TestInterruptOps>() };
        assert!(!decode_is_outermost(second));

        // SAFETY: `first` came from the outermost `acquire` above and triggers the expected depth check panic.
        unsafe { state.release::<TestInterruptOps>(first) };
    }

    #[test]
    fn a_processor_that_installed_its_runtime_still_owns_the_section_outright() {
        let state = CriticalSectionState::new();

        run_as(ProcessorIdentity::bootstrapping(1));
        // SAFETY: paired with `release(bootstrapping)` on the next line.
        let bootstrapping = unsafe { state.acquire::<TestInterruptOps>() };
        assert!(decode_is_outermost(bootstrapping));
        // SAFETY: `bootstrapping` came from the matching `acquire` on `state`.
        unsafe { state.release::<TestInterruptOps>(bootstrapping) };

        run_as(ProcessorIdentity::installed(&FIRST_RUNTIME));
        // SAFETY: paired with `release(installed)` below.
        let installed = unsafe { state.acquire::<TestInterruptOps>() };
        assert!(
            decode_is_outermost(installed),
            "installing a runtime must not make a processor look like the              bootstrapping owner that came before it"
        );
        // SAFETY: `installed` came from the matching `acquire` on `state`.
        unsafe { state.release::<TestInterruptOps>(installed) };
    }
}
