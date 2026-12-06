# BSP live-frame capture-and-suspend snapshot point for x86-64.
#
# Field offsets match `helios_hal::cpu::X86_64SnapshotContext`, pinned by
# compile-time assertions in `x86/src/lib.rs`:
#   0x00: rbx     0x08: rbp     0x10: r12     0x18: r13
#   0x20: r14     0x28: r15     0x30: rsp     0x38: rip
#   0x40: rflags  0x48: cr3     0x50: cr0     0x58: cr4
#   0x60: efer    0x68: fs_base 0x70: gs_base
#   0x78: mxcsr (u32)           0x7c: fcw (u16)
.section .text.helios_x86_snapshot, "ax"

# extern "C" fn helios_x86_capture_and_suspend(
#     ctx: *mut X86_64SnapshotContext,
#     callback: extern "C" fn(*const X86_64SnapshotContext, *mut c_void),
#     opaque: *mut c_void,
# ) -> X86CaptureResult
#
# Saves callee-saved GPRs, caller's live RSP (`rsp + 8`, 16-byte aligned),
# caller's return address (`[rsp]`), RFLAGS, CR3/CR0/CR4, MXCSR, and FCW into
# `ctx`, then keeps all caller frames at `>= ctx.rsp` LIVE on the stack while
# invoking `callback(ctx, opaque)` strictly below `ctx.rsp`.
#
# - If `callback` returns (abort/error or a returning test hook), returns
#   `(rax = 0, rdx = 0)` to the caller.
# - On resume (Boot 2), `helios_x86_restore_finish` restores `ctx` and jumps
#   directly to `ctx.rip` with `rsp == ctx.rsp` and `(rax = 1, rdx = handoff_phys)`,
#   resuming on the intact live caller frame.
.global helios_x86_capture_and_suspend
helios_x86_capture_and_suspend:
    mov qword ptr [rdi + 0x00], rbx
    mov qword ptr [rdi + 0x08], rbp
    mov qword ptr [rdi + 0x10], r12
    mov qword ptr [rdi + 0x18], r13
    mov qword ptr [rdi + 0x20], r14
    mov qword ptr [rdi + 0x28], r15
    # Caller's live 16-byte-aligned RSP (right above the pushed return address).
    lea rax, [rsp + 8]
    mov qword ptr [rdi + 0x30], rax
    # Caller's return address (RIP, right after the `call` instruction).
    mov rax, qword ptr [rsp]
    mov qword ptr [rdi + 0x38], rax
    pushfq
    pop rax
    mov qword ptr [rdi + 0x40], rax
    mov rax, cr3
    mov qword ptr [rdi + 0x48], rax
    mov rax, cr0
    mov qword ptr [rdi + 0x50], rax
    mov rax, cr4
    mov qword ptr [rdi + 0x58], rax
    stmxcsr dword ptr [rdi + 0x78]
    fnstcw word ptr [rdi + 0x7c]

    # Establish a 16-byte-aligned frame strictly below `ctx.rsp` (`rsp = ctx.rsp - 16`)
    # so `callback` runs below `ctx.rsp` and never overwrites any caller frame.
    push rbp
    mov rbp, rsp
    mov rax, rsi
    mov rsi, rdx
    call rax

    # `callback` returned without powering off: tear down our frame and return
    # `(status = 0, handoff_phys = 0)`.
    pop rbp
    xor eax, eax
    xor edx, edx
    ret
