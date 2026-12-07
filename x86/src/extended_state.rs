//! x86 extended-state bring-up and the state-preservation path.
//!
//! The kernel uses a soft-float ABI with SSE/SSE2 enabled: the
//! `x86_64-unknown-none` target spec says `rustc-abi: softfloat` and
//! `+soft-float`. `.cargo/config.toml`'s `-soft-float` is rejected by rustc
//! ("cannot be disabled"), so `target_feature="soft-float"` stays enabled.
//! LLVM uses XMM only for moves and memcpy; no AVX target feature is enabled.
//! The inspector image audit enforces that the kernel contains no VEX/EVEX
//! instructions. Runtime CPU dispatch in dependencies is why the audit exists
//! and must stay on the release image: `encoding_rs`'s UTF-8 validation selects
//! `simdutf8`'s AVX2 path through `core_detect`, which runs CPUID and XGETBV
//! itself on `no_std`, so once OSXSAVE is on, any kernel path that reached it
//! would run VEX code.
//!
//! `exceptions.S` saves x87/SSE with FXSAVE64 and returns via IRETQ.
//! Legacy SSE/x87 and FXRSTOR leave upper YMM/ZMM and opmask state untouched,
//! and because the kernel contains no VEX/EVEX code, nothing in the kernel
//! writes those components, so they survive interrupt entry/exit without
//! XSAVE.
//! This is deliberate: #410 measured eager AVX-512 XSAVE on every interrupt
//! as +15–38% on interrupt/IPI-heavy rows. Timer, wake, TLB-shootdown and
//! device handlers do not switch context; the timer handler only lowers
//! stack limits. A wasm trap resumes at the host entry's `try_call` landing,
//! where every register is clobbered, so no guest vector value is live
//! there, and the FXSAVE area remains on the IST stack.
//!
//! Guest vector state, which is what AVX-512 code adds, is bounded by three
//! properties of the Cranelift x64 backend (pinned by
//! `compiler-support/tests/avx512_lowerings.rs`, listed in `docs/wasmtime.md`):
//! every EVEX instruction it emits is 128 bits wide, EVEX masking is always
//! k0, and its allocator uses xmm0-xmm15 only. Compiled code therefore never
//! holds a live value in bits 128-511 of a register, in xmm16-xmm31 or in
//! k1-k7; its live vector state is the low 128 bits of xmm0-xmm15 plus MXCSR.
//!
//! Preemption, kill and signal delivery are a stack-limit check at function
//! entry and loop headers whose cold path calls the `stack_limit_interrupt`
//! builtin through a `preserve_all` trampoline. Guest xmm values are live
//! across that call. They survive it because the trampoline treats every
//! register as callee-saved and saves xmm0-xmm15 as 128-bit values, which
//! covers all the guest state the properties above allow.
//!
//! Every other switch happens in Rust host code, where SysV makes vector
//! registers and k-masks caller-saved, inside the stack-limit trampoline, or
//! inside the swap-fault trampoline (`exceptions.rs`, `exceptions.S`). Fiber
//! switches therefore save only the callee-saved GPRs, while MXCSR and the x87
//! control word are callee-saved and unchanged across a switch. A page fault
//! on a swapped-out page interrupts guest code at an arbitrary instruction and
//! suspends the fiber, so its trampoline saves every enabled `XCR0` component
//! on the faulting fiber's stack with `XSAVE64` before entering Rust and
//! restores it with `XRSTOR64` before `iretq`, while ordinary interrupt and
//! exception entry keeps `FXSAVE64`/`FXRSTOR64`.
//!
//! XCR0 is every user state component CPUID.(0DH,0):EDX:EAX reports, not
//! only the vector components guest code uses. Under KVM, which is the
//! production target, entering the guest loads the guest's XCR0 and every
//! exit restores the host's, unless the two are equal. KVM reports only
//! components the host itself enabled, so the reported set is a subset of
//! the host's mask and equals it when the VMM exposes every component
//! (QEMU's `-cpu host` does); a guest that matches it pays no XSETBV on each
//! exit. The components beyond x87/SSE/AVX/AVX-512 (PKRU, AMX tiles) are
//! written by neither the kernel nor Cranelift-compiled guest code, and
//! CR4.PKE stays clear, so they stay in their initial configuration.

use core::arch::x86_64::{__cpuid, __cpuid_count};
use x86_64::registers::control::{Cr4, Cr4Flags};

const X87: u64 = 1 << 0;
const SSE: u64 = 1 << 1;
const AVX: u64 = 1 << 2;
const OPMASK: u64 = 1 << 5;
const ZMM_HI256: u64 = 1 << 6;
const HI16_ZMM: u64 = 1 << 7;
pub(super) const AVX512_STATE: u64 = OPMASK | ZMM_HI256 | HI16_ZMM;

/// The XCR0 mask the bootstrap processor computed and programmed. It reaches
/// each secondary through `smp::BootContext`, and every secondary must
/// program exactly this mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Xcr0(u64);

impl Xcr0 {
    pub(crate) fn bits(self) -> u64 {
        self.0
    }
}

/// Validates CPUID, enables OSXSAVE and programs XCR0 on the bootstrap
/// processor, returning the mask the secondaries must match.
pub(crate) fn enable_on_bootstrap_processor() -> Xcr0 {
    let xcr0 = supported_xcr0();
    program(xcr0);
    Xcr0(xcr0)
}

/// Enables OSXSAVE and programs the bootstrap processor's XCR0 on a
/// secondary, after checking this processor reports the same components.
pub(crate) fn enable_on_secondary_processor(bootstrap: Xcr0) {
    let xcr0 = supported_xcr0();
    let initial_apic_id = __cpuid(1).ebx >> 24;
    assert_eq!(
        xcr0,
        bootstrap.0,
        "x86 processor with initial APIC ID {initial_apic_id} XCR0 {xcr0:#x} differs from \
         bootstrap XCR0 {bootstrap:#x}; Helios requires every processor to run the same XSAVE \
         state components",
        bootstrap = bootstrap.0
    );
    program(xcr0);
}

/// Every user state component this processor's CPUID reports, after the
/// checks the kernel depends on.
fn supported_xcr0() -> u64 {
    let max_basic = __cpuid(0).eax;
    assert!(
        max_basic >= 0xD,
        "x86 processor lacks CPUID basic leaf 0xD; Helios runs AVX-compiled guest code and \
         manages vector state through XSAVE/XCR0"
    );
    let leaf1 = __cpuid(1);
    assert!(
        leaf1.ecx & (1 << 26) != 0,
        "x86 processor lacks XSAVE (CPUID.01H:ECX[26] clear); Helios runs AVX-compiled guest \
         code and manages vector state through XSAVE/XCR0"
    );
    let leaf0 = __cpuid_count(0xD, 0);
    let supported = u64::from(leaf0.eax) | (u64::from(leaf0.edx) << 32);
    assert!(
        supported & (X87 | SSE) == (X87 | SSE),
        "x86 processor CPUID.(0DH,0):EDX:EAX {supported:#x} lacks required XCR0 mask \
         {required:#x} (x87|SSE)",
        required = X87 | SSE
    );
    let mut xcr0 = supported;
    if xcr0 & AVX == 0 || leaf1.ecx & (1 << 28) == 0 {
        xcr0 &= !(AVX | AVX512_STATE);
    }
    if xcr0 & AVX512_STATE != 0 && xcr0 & AVX512_STATE != AVX512_STATE {
        panic!(
            "x86 processor reported incomplete AVX-512 XCR0 state {reported:#x}; \
             XSETBV requires the complete AVX512_STATE mask {required:#x}",
            reported = xcr0 & AVX512_STATE,
            required = AVX512_STATE
        );
    }
    xcr0
}

/// Sets CR4.OSXSAVE and XCR0 on the executing processor and checks the
/// write took.
fn program(xcr0: u64) {
    // SAFETY: `supported_xcr0` verified CPUID leaf 0xD and XSAVE support;
    // enabling `CR4.OSXSAVE` exposes `XGETBV`/`XSETBV` to ring 0.
    unsafe {
        Cr4::update(|flags| flags.insert(Cr4Flags::OSXSAVE));
    }
    let low = xcr0 as u32;
    let high = (xcr0 >> 32) as u32;
    // SAFETY: `CR4.OSXSAVE` is enabled and `xcr0` was masked against CPUID
    // leaf `(0xD, 0)` with complete x87/SSE/AVX/AVX-512 bit combinations.
    unsafe {
        core::arch::asm!(
            "xsetbv",
            in("ecx") 0_u32,
            in("eax") low,
            in("edx") high,
            options(nostack, preserves_flags),
        );
    }
    // SAFETY: `CR4.OSXSAVE` is enabled and `XCR0` (`ecx = 0`) is always valid.
    let read_back = unsafe {
        let eax: u32;
        let edx: u32;
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0_u32,
            lateout("eax") eax,
            lateout("edx") edx,
            options(nomem, nostack, preserves_flags),
        );
        u64::from(eax) | (u64::from(edx) << 32)
    };
    assert_eq!(
        xcr0, read_back,
        "x86 XSETBV/XGETBV mismatch: wrote {xcr0:#x}, read back {read_back:#x}"
    );
}

pub(crate) fn xsave_sizes() -> (u32, u32) {
    let leaf = __cpuid_count(0xD, 0);
    (leaf.ebx, leaf.ecx)
}

/// Active `XCR0` user-state mask programmed on every processor (`XGETBV(0)`).
#[cfg(any(feature = "native-users", feature = "hv"))]
pub(crate) fn current_xcr0() -> u64 {
    // SAFETY: `OSXSAVE` is enabled before any native context is created.
    unsafe {
        let eax: u32;
        let edx: u32;
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0_u32,
            lateout("eax") eax,
            lateout("edx") edx,
            options(nomem, nostack, preserves_flags),
        );
        u64::from(eax) | (u64::from(edx) << 32)
    }
}

/// Hardware-supported `MXCSR` feature mask (Intel SDM vol. 1, §11.6.6).
/// Bits outside this mask raise `#GP` when loaded by `XRSTOR`/`LDMXCSR`.
#[cfg(any(feature = "native-users", feature = "hv"))]
pub(crate) fn mxcsr_mask() -> u32 {
    #[repr(C, align(16))]
    struct FxSave([u8; 512]);
    let mut area = FxSave([0; 512]);
    // SAFETY: `area` is 16-byte aligned and 512 bytes long, matching `FXSAVE64`.
    unsafe {
        core::arch::asm!(
            "fxsave64 [{}]",
            in(reg) area.0.as_mut_ptr(),
            options(nostack, preserves_flags),
        );
    }
    let mask = u32::from_le_bytes(area.0[28..32].try_into().unwrap());
    // Intel SDM vol. 1, §11.6.6: 0 means the default mask 0x0000_ffbf.
    if mask == 0 { 0x0000_ffbf } else { mask }
}

/// What CPUID.(EAX=0DH,ECX=1) reports about supervisor state. Helios
/// enables no supervisor state, so its IA32_XSS stays 0. Under KVM, a
/// guest whose CPUID reports XSAVES makes the host write IA32_XSS on every
/// VM entry and exit whenever the host's own IA32_XSS is non-zero, which is
/// why the boot line records both fields.
pub(crate) struct SupervisorStateSupport {
    /// XSAVES/XRSTORS and IA32_XSS exist (EAX bit 3).
    pub(crate) xsaves: bool,
    /// The IA32_XSS bits the processor lets software set (ECX | EDX << 32).
    pub(crate) xss_mask: u64,
}

pub(crate) fn supervisor_state_support() -> SupervisorStateSupport {
    let leaf = __cpuid_count(0xD, 1);
    SupervisorStateSupport {
        xsaves: leaf.eax & (1 << 3) != 0,
        xss_mask: u64::from(leaf.ecx) | (u64::from(leaf.edx) << 32),
    }
}
