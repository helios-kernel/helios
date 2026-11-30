// BSP live-frame capture-and-suspend snapshot point for AArch64.
//
// Field offsets match `helios_hal::cpu::Aarch64SnapshotContext`, pinned by
// compile-time assertions in `aarch64/src/lib.rs`:
//   0x00..0x60: x19..x30
//   0x60:       sp
//   0x68..0xa8: d8..d15
//   0xa8:       fpcr
.section .text.helios_aarch64_snapshot, "ax"

// extern "C" fn __helios_aarch64_capture_and_suspend(
//     ctx: *mut Aarch64SnapshotContext,
//     callback: extern "C" fn(*const Aarch64SnapshotContext, *mut c_void),
//     opaque: *mut c_void,
// ) -> Aarch64CaptureResult
//
// Saves callee-saved GPRs (`x19`-`x30`), caller's live 16-byte-aligned `sp`,
// `d8`-`d15`, and `fpcr` into `ctx`, then keeps all caller frames at
// `>= ctx.sp` LIVE on the stack while invoking `callback(ctx, opaque)` strictly
// below `ctx.sp`.
//
// - If `callback` returns (abort/error or a returning test hook), restores our
//   frame, authenticates `x30`, and returns `(x0 = 0, x1 = 0)`.
// - On resume (Boot 2), `__helios_aarch64_restore_finish` restores `ctx`
//   (including `APIAKey_EL1` before `SCTLR_EL1.EnIA`), restores `sp == ctx.sp`
//   and unsigned `x30 == ctx.callee_saved[11]`, and returns
//   `(x0 = 1, x1 = handoff_phys)` directly into `Aarch64Cpu::capture_bsp_state`'s
//   intact live stack frame.
.global __helios_aarch64_capture_and_suspend
.type __helios_aarch64_capture_and_suspend, %function
__helios_aarch64_capture_and_suspend:
    hint #34                        // bti c
    stp x19, x20, [x0, #0x00]
    stp x21, x22, [x0, #0x10]
    stp x23, x24, [x0, #0x20]
    stp x25, x26, [x0, #0x30]
    stp x27, x28, [x0, #0x40]
    stp x29, x30, [x0, #0x50]
    mov x3, sp
    str x3, [x0, #0x60]
    stp d8, d9, [x0, #0x68]
    stp d10, d11, [x0, #0x78]
    stp d12, d13, [x0, #0x88]
    stp d14, d15, [x0, #0x98]
    mrs x3, fpcr
    str x3, [x0, #0xa8]

    // Sign `x30` with caller's `sp` (matching `-Zbranch-protection=bti,pac-ret`)
    // and establish a 16-byte-aligned frame strictly below `ctx.sp`
    // (`sp = ctx.sp - 16`) before invoking `callback(ctx, opaque)`.
    hint #25                        // paciasp
    stp x29, x30, [sp, #-16]!
    mov x29, sp

    mov x3, x1
    mov x1, x2
    blr x3

    // `callback` returned without powering off: tear down our frame,
    // authenticate `x30` against the restored `sp`, and return `(0, 0)`.
    ldp x29, x30, [sp], #16
    hint #29                        // autiasp
    mov x0, #0
    mov x1, #0
    ret
.size __helios_aarch64_capture_and_suspend, . - __helios_aarch64_capture_and_suspend
