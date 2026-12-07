.section .text.helios_x86_vmx, "ax"

// Enters VMX non-root operation on the currently loaded VMCS and returns once
// a VM exit restores host state or VMLAUNCH/VMRESUME fails immediately.
//
// C ABI: extern "C" fn helios_x86_vmx_enter(gprs: *mut GuestGprs, launched: u8) -> u8
//   rdi: pointer to `GuestGprs` ([u64; 16] in Intel encoding order; slot 4 is RSP in VMCS)
//   sil: 0 => VMLAUNCH, non-zero => VMRESUME
// Returns in eax:
//   0 => VM exit occurred (guest GPRs saved back into `gprs`)
//   1 => VMLAUNCH/VMRESUME failed with CF=1 (VMfailInvalid)
//   2 => VMLAUNCH/VMRESUME failed with ZF=1 (VMfailValid)
.global helios_x86_vmx_enter
helios_x86_vmx_enter:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rdi

    // Record exact host stack pointer and exit landing address in the active VMCS.
    mov rax, 0x6c14
    vmwrite rax, rsp
    mov rax, 0x6c16
    lea rdx, [rip + helios_x86_vmx_exit]
    vmwrite rax, rdx

    // Test `launched` AFTER `vmwrite`, which modifies RFLAGS.
    test sil, sil

    // Load guest general-purpose registers (MOV preserves RFLAGS).
    mov rax, [rdi + 0 * 8]
    mov rcx, [rdi + 1 * 8]
    mov rdx, [rdi + 2 * 8]
    mov rbx, [rdi + 3 * 8]
    mov rbp, [rdi + 5 * 8]
    mov rsi, [rdi + 6 * 8]
    mov r8,  [rdi + 8 * 8]
    mov r9,  [rdi + 9 * 8]
    mov r10, [rdi + 10 * 8]
    mov r11, [rdi + 11 * 8]
    mov r12, [rdi + 12 * 8]
    mov r13, [rdi + 13 * 8]
    mov r14, [rdi + 14 * 8]
    mov r15, [rdi + 15 * 8]
    mov rdi, [rdi + 7 * 8]

    jnz 1f
    vmlaunch
    jmp 2f
1:
    vmresume
2:
    // Reached only when VMLAUNCH/VMRESUME fails before entering guest mode.
    setc al
    setz dl
    shl dl, 1
    or al, dl
    movzx eax, al
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

// Hardware VM-exit landing (VMCS HOST_RIP). Hardware restored HOST_RSP,
// HOST_CR0/3/4, segments, IA32_FS_BASE, and RFLAGS (IF=0, DF=0).
helios_x86_vmx_exit:
    push rdi
    mov rdi, [rsp + 8]
    mov [rdi + 0 * 8],  rax
    mov [rdi + 1 * 8],  rcx
    mov [rdi + 2 * 8],  rdx
    mov [rdi + 3 * 8],  rbx
    mov [rdi + 5 * 8],  rbp
    mov [rdi + 6 * 8],  rsi
    mov [rdi + 8 * 8],  r8
    mov [rdi + 9 * 8],  r9
    mov [rdi + 10 * 8], r10
    mov [rdi + 11 * 8], r11
    mov [rdi + 12 * 8], r12
    mov [rdi + 13 * 8], r13
    mov [rdi + 14 * 8], r14
    mov [rdi + 15 * 8], r15
    pop rax
    mov [rdi + 7 * 8],  rax
    add rsp, 8
    xor eax, eax
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
