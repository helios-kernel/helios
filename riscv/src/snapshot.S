// BSP live-frame capture-and-suspend snapshot point for RISC-V 64-bit.
//
// Field offsets match `helios_hal::cpu::Riscv64SnapshotContext`, pinned by
// compile-time assertions in `riscv/src/lib.rs`:
//   0x00: ra        0x08: sp        0x10: gp        0x18: tp
//   0x20..0x80: s0..s11
//   0x80..0xe0: fs0..fs11
//   0xe0: fcsr
.option push
.option arch, +f, +d

.section .text.helios_riscv_snapshot, "ax"
.global __helios_riscv_capture_and_suspend
.balign 4
// extern "C" fn __helios_riscv_capture_and_suspend(
//     ctx: *mut Riscv64SnapshotContext,
//     callback: extern "C" fn(*const Riscv64SnapshotContext, *mut c_void),
//     opaque: *mut c_void,
// ) -> RiscvCaptureResult
//
// Saves ra, sp, gp, tp, s0-s11, fs0-fs11, and fcsr into `ctx`, then keeps all
// caller frames at `>= ctx.sp` LIVE on the stack while invoking
// `callback(ctx, opaque)` strictly below `ctx.sp`.
//
// - If `callback` returns (abort/error or a returning test hook), tears down
//   our frame and returns `(a0 = 0, a1 = 0)`.
// - On resume (Boot 2), `__helios_riscv_restore_finish` restores `ctx`
//   (including `sp == ctx.sp` and `ra == ctx.ra`) and returns
//   `(a0 = 1, a1 = handoff_phys)` directly into `RiscvCpu::capture_bsp_state`'s
//   intact live stack frame.
__helios_riscv_capture_and_suspend:
    sd ra,  0x00(a0)
    sd sp,  0x08(a0)
    sd gp,  0x10(a0)
    sd tp,  0x18(a0)
    sd s0,  0x20(a0)
    sd s1,  0x28(a0)
    sd s2,  0x30(a0)
    sd s3,  0x38(a0)
    sd s4,  0x40(a0)
    sd s5,  0x48(a0)
    sd s6,  0x50(a0)
    sd s7,  0x58(a0)
    sd s8,  0x60(a0)
    sd s9,  0x68(a0)
    sd s10, 0x70(a0)
    sd s11, 0x78(a0)
    fsd fs0,  0x80(a0)
    fsd fs1,  0x88(a0)
    fsd fs2,  0x90(a0)
    fsd fs3,  0x98(a0)
    fsd fs4,  0xa0(a0)
    fsd fs5,  0xa8(a0)
    fsd fs6,  0xb0(a0)
    fsd fs7,  0xb8(a0)
    fsd fs8,  0xc0(a0)
    fsd fs9,  0xc8(a0)
    fsd fs10, 0xd0(a0)
    fsd fs11, 0xd8(a0)
    frcsr t0
    sd t0, 0xe0(a0)

    // Establish a 16-byte-aligned frame strictly below `ctx.sp`
    // (`sp = ctx.sp - 16`) so `callback` runs below `ctx.sp` and never
    // overwrites any caller frame.
    addi sp, sp, -16
    sd ra, 8(sp)
    sd s0, 0(sp)
    addi s0, sp, 16

    // Invoke `callback(ctx: a0, opaque: a1)`.
    mv t0, a1
    mv a1, a2
    jalr ra, t0, 0

    // `callback` returned without powering off: tear down our frame and return
    // `(status = 0, handoff_phys = 0)`.
    ld s0, 0(sp)
    ld ra, 8(sp)
    addi sp, sp, 16
    li a0, 0
    li a1, 0
    ret

.option pop
