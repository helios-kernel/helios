// Supervisor trap entry for the RISC-V backend.
//
// The kernel never leaves supervisor mode: `run_user` is never called
// and `handle_user_exception` exists only to panic if `sstatus.SPP` ever
// comes back clear. The entry does not build its frame on the interrupted
// stack, though: a trap raised by a store below `sp` — a push into a page
// that is not mapped, which is what a stack guard page and a stack
// committed on first touch both are — would re-fault on the entry's own
// first store and recurse down through whatever lies below. So the entry
// switches to the hart's trap stack first, the way the aarch64 entry
// switches to `SP_EL0`.
//
// `sscratch` carries the trap stack top while the hart is outside a
// handler and zero while it is inside one. A trap taken inside a handler
// therefore finds zero, knows it is already on the trap stack, and keeps
// building downward from the interrupted `sp`; the outermost frame
// records the top it has to hand back to `sscratch` on exit, in a slot
// above the `TrapFrame`.
// Before `HartRuntime::install` seeds `sscratch` the hart is on its boot
// stack and every trap takes the nested path, which is the old behaviour.
//
// It saves the floating-point file as well as the integer file.
// `riscv64gc-unknown-none-elf` is `+f,+d` with the `lp64d` ABI and
// `_start` leaves `sstatus.FS` enabled, so compiled kernel code holds
// live values in `f0`-`f31` and passes doubles in them. The handler this
// entry calls is ordinary Rust and clobbers every one of them; an entry
// that restored only the integer file would hand the interrupted code
// silently wrong numbers, which is the aarch64 defect from #93 with the
// registers renamed.
//
// The layout below is the layout of `TrapFrame` in `trap.rs`, and the
// `offset_of!` assertions there fail the build if the two drift apart.

.equ HELIOS_TRAP_SP,          0x010
.equ HELIOS_TRAP_SSTATUS,     0x100
.equ HELIOS_TRAP_SEPC,        0x108
.equ HELIOS_TRAP_FCSR,        0x110
.equ HELIOS_TRAP_F0,          0x118
.equ HELIOS_TRAP_FRAME_BYTES, 0x220
// The word above the `TrapFrame`: what the exit writes back into
// `sscratch` — the trap stack top for the outermost frame, zero for a
// nested one. `HELIOS_TRAP_REGION_BYTES` is what the entry carves.
.equ HELIOS_TRAP_SSCRATCH,    0x220
.equ HELIOS_TRAP_REGION_BYTES, 0x230

// `sstatus.FS`, bits 14:13. `Off` means this hart has no floating-point
// state to preserve — and also that touching `f0`-`f31` here would fault.
.equ SSTATUS_FS_MASK, 0x6000

// `global_asm!` starts from the base ISA regardless of the target's own
// feature set, the same reason `secondary_entry.S` has to ask for
// `zmmul` before it multiplies.
.option push
.option arch, +f, +d

.section .text.helios_trap_entry, "ax"
.global __helios_riscv_trap_entry
.balign 4
__helios_riscv_trap_entry:
    // Swap onto the trap stack: `sp` takes what `sscratch` held (the trap
    // stack top, or zero inside a handler) and `sscratch` keeps the
    // interrupted `sp` until the frame has room for it.
    csrrw sp, sscratch, sp
    bnez sp, 1f
    // Nested: the interrupted `sp` is already on the trap stack.
    csrr sp, sscratch
    addi sp, sp, -HELIOS_TRAP_REGION_BYTES
    sd zero, HELIOS_TRAP_SSCRATCH(sp)
    j 2f
1:
    // Outermost: mark the slot non-zero; the top is filled in once a
    // register is free to compute it.
    addi sp, sp, -HELIOS_TRAP_REGION_BYTES
    sd sp, HELIOS_TRAP_SSCRATCH(sp)
2:
    // `x0` is stored so the frame's `zero` field reads as it should in a
    // panic dump rather than as whatever the stack held.
    sd x0, 0(sp)
    .irp n, 1,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    sd x\n, (\n * 8)(sp)
    .endr
    // `x2` is the interrupted stack pointer, which the swap left in
    // `sscratch`.
    csrr t0, sscratch
    sd t0, HELIOS_TRAP_SP(sp)
    // The outermost frame's slot becomes the trap stack top: this region
    // is the topmost thing on that stack.
    ld t0, HELIOS_TRAP_SSCRATCH(sp)
    beqz t0, 3f
    addi t0, sp, HELIOS_TRAP_REGION_BYTES
    sd t0, HELIOS_TRAP_SSCRATCH(sp)
3:
    // Inside the handler `sscratch` is zero, so a nested trap takes the
    // nested path above.
    csrw sscratch, zero
    csrr t1, sstatus
    csrr t2, sepc
    sd t1, HELIOS_TRAP_SSTATUS(sp)
    sd t2, HELIOS_TRAP_SEPC(sp)

    li t3, SSTATUS_FS_MASK
    and t3, t1, t3
    beqz t3, 1f
    frcsr t4
    sd t4, HELIOS_TRAP_FCSR(sp)
    .irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    fsd f\n, (HELIOS_TRAP_F0 + \n * 8)(sp)
    .endr
1:
    mv a0, sp
    call __helios_riscv_trap_dispatch

    ld t1, HELIOS_TRAP_SSTATUS(sp)
    li t3, SSTATUS_FS_MASK
    and t3, t1, t3
    beqz t3, 2f
    ld t4, HELIOS_TRAP_FCSR(sp)
    fscsr t4
    .irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    fld f\n, (HELIOS_TRAP_F0 + \n * 8)(sp)
    .endr
2:
    // Restore `sstatus` after the floating-point loads (which set `FS` to
    // `Dirty`) so `sret` resumes with the interrupted context's own `FS`
    // and interrupt-enable state.
    csrw sstatus, t1
    ld t2, HELIOS_TRAP_SEPC(sp)
    csrw sepc, t2
    // Hand `sscratch` back: the trap stack top when this was the
    // outermost frame, zero when the hart is returning into an outer
    // handler.
    ld t0, HELIOS_TRAP_SSCRATCH(sp)
    csrw sscratch, t0
    .irp n, 1,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    ld x\n, (\n * 8)(sp)
    .endr
    // The stack pointer last: everything above is addressed through it.
    ld x2, HELIOS_TRAP_SP(sp)
    sret

// Leaves the trap stack for good and calls
// `__helios_riscv_trap_hand_over_main` on this hart's hand-over stack, in
// the state the exit above would have restored for the outermost frame:
// `sscratch` back at the trap stack top and `SIE` as the interrupted
// context had it. The runtime's trap handler, which runs from there,
// ends a trap it claims by writing `sp` and jumping, so nothing on the
// trap stack is live when the next trap carves its region at the top.
//
// a0: the hand-over record, 16-byte aligned at the top of the hand-over
//     stack; it becomes the stack pointer, so the record sits above
//     everything pushed after it.
// a1: the trap stack top to hand back to `sscratch`.
// a2: non-zero when the interrupted context had `SIE` set.
//
// Entered from the dispatcher of an outermost frame, so `sscratch` is
// zero and `SIE` clear until the steps below: the stack switch comes
// first, and only then is the trap stack handed back and `SIE` set.
.equ HELIOS_SSTATUS_SIE, 0x2
.section .text.helios_trap_hand_over, "ax"
.global __helios_riscv_trap_hand_over
.balign 4
__helios_riscv_trap_hand_over:
    mv sp, a0
    csrw sscratch, a1
    // Nothing above the hand-over is a frame anyone returns to.
    mv s0, zero
    beqz a2, 1f
    csrsi sstatus, HELIOS_SSTATUS_SIE
1:
    call __helios_riscv_trap_hand_over_main
    unimp

// Returns to a context the trap entry saved, from kernel code running on
// the stack that context was interrupted on, after the swap-fault
// trampoline has brought the page back. The frame is the copy
// `enter_swap_fault_trampoline` put one frame below the interrupted `sp`.
//
// This is the exit above with three differences. It runs outside any
// handler, so `sscratch` is already the trap stack top of the hart it
// runs on and is left alone. It runs with `SIE` clear until the `sret`,
// which restores it from the frame's `SPIE`. And it does not restore `tp`
// (`x4`): the fiber that took the fault may be resumed on another hart
// than the one it faulted on, `tp` is the hart's identity (the per-hart
// stack limit the guest's entry checks is read through it), and the
// value the frame holds names the hart the fault was taken on.
//
// a0: the saved `TrapFrame`.
.section .text.helios_swap_fault_resume, "ax"
.global __helios_riscv_swap_fault_resume
.balign 4
__helios_riscv_swap_fault_resume:
    csrci sstatus, HELIOS_SSTATUS_SIE
    mv sp, a0
    ld t1, HELIOS_TRAP_SSTATUS(sp)
    li t3, SSTATUS_FS_MASK
    and t3, t1, t3
    // Adopt the frame's `FS` before touching `f0`-`f31`, as the exit does.
    csrw sstatus, t1
    beqz t3, 2f
    ld t4, HELIOS_TRAP_FCSR(sp)
    fscsr t4
    .irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    fld f\n, (HELIOS_TRAP_F0 + \n * 8)(sp)
    .endr
    // Writing the floating-point file set `FS` to `Dirty`; put back the
    // value the frame recorded.
    csrw sstatus, t1
2:
    ld t2, HELIOS_TRAP_SEPC(sp)
    csrw sepc, t2
    .irp n, 1,3,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    ld x\n, (\n * 8)(sp)
    .endr
    // The stack pointer last: everything above is addressed through it.
    ld x2, HELIOS_TRAP_SP(sp)
    sret

.option pop
