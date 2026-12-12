.section .text.helios_x86_exceptions, "ax"

.macro HELIOS_X86_EXCEPTION_NO_ERROR name, vector
.global \name
\name:
    push 0
    push \vector
    jmp helios_x86_exception_common
.endm

.macro HELIOS_X86_EXCEPTION_WITH_ERROR name, vector
.global \name
\name:
    push \vector
    jmp helios_x86_exception_common
.endm

.if {native_users}
HELIOS_X86_EXCEPTION_NO_ERROR helios_x86_exception_debug, 1
HELIOS_X86_EXCEPTION_NO_ERROR helios_x86_exception_overflow, 4
HELIOS_X86_EXCEPTION_NO_ERROR helios_x86_exception_bound, 5
HELIOS_X86_EXCEPTION_NO_ERROR helios_x86_exception_device_unavailable, 7
HELIOS_X86_EXCEPTION_WITH_ERROR helios_x86_exception_invalid_tss, 10
HELIOS_X86_EXCEPTION_WITH_ERROR helios_x86_exception_segment_missing, 11
HELIOS_X86_EXCEPTION_WITH_ERROR helios_x86_exception_stack_segment, 12
HELIOS_X86_EXCEPTION_WITH_ERROR helios_x86_exception_alignment, 17
HELIOS_X86_EXCEPTION_WITH_ERROR helios_x86_exception_control_protection, 21
.endif

HELIOS_X86_EXCEPTION_NO_ERROR helios_x86_exception_divide_error, 0
HELIOS_X86_EXCEPTION_NO_ERROR helios_x86_exception_breakpoint, 3
HELIOS_X86_EXCEPTION_NO_ERROR helios_x86_exception_invalid_opcode, 6
HELIOS_X86_EXCEPTION_NO_ERROR helios_x86_exception_x87_floating_point, 16
HELIOS_X86_EXCEPTION_NO_ERROR helios_x86_exception_simd_floating_point, 19
HELIOS_X86_EXCEPTION_WITH_ERROR helios_x86_exception_double_fault, 8
HELIOS_X86_EXCEPTION_WITH_ERROR helios_x86_exception_general_protection, 13
HELIOS_X86_EXCEPTION_WITH_ERROR helios_x86_exception_page_fault, 14

.global helios_x86_interrupt_timer
helios_x86_interrupt_timer:
    push 0
    push 0x20
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_wake
helios_x86_interrupt_wake:
    push 0
    push {wake_vector}
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_apic_error
helios_x86_interrupt_apic_error:
    push 0
    push 0x23
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_tlb_shootdown
helios_x86_interrupt_tlb_shootdown:
    push 0
    push {tlb_shootdown_vector}
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_hv_ipi
helios_x86_interrupt_hv_ipi:
    push 0
    push {hv_ipi_vector}
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_serialize_ipi
helios_x86_interrupt_serialize_ipi:
    push 0
    push {serialize_ipi_vector}
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_network
helios_x86_interrupt_network:
    push 0
    push 0x30
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_network_queue_0
helios_x86_interrupt_network_queue_0:
    push 0
    push 0x40
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_network_queue_1
helios_x86_interrupt_network_queue_1:
    push 0
    push 0x41
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_network_queue_2
helios_x86_interrupt_network_queue_2:
    push 0
    push 0x42
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_network_queue_3
helios_x86_interrupt_network_queue_3:
    push 0
    push 0x43
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_network_queue_4
helios_x86_interrupt_network_queue_4:
    push 0
    push 0x44
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_network_queue_5
helios_x86_interrupt_network_queue_5:
    push 0
    push 0x45
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_network_queue_6
helios_x86_interrupt_network_queue_6:
    push 0
    push 0x46
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_network_queue_7
helios_x86_interrupt_network_queue_7:
    push 0
    push 0x47
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_host_fs
helios_x86_interrupt_host_fs:
    push 0
    push 0x31
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_entropy
helios_x86_interrupt_entropy:
    push 0
    push 0x32
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_vsock
helios_x86_interrupt_vsock:
    push 0
    push 0x37
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_display
helios_x86_interrupt_display:
    push 0
    push 0x38
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_input_0
helios_x86_interrupt_input_0:
    push 0
    push 0x39
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_input_1
helios_x86_interrupt_input_1:
    push 0
    push 0x3a
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_input_2
helios_x86_interrupt_input_2:
    push 0
    push 0x3b
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_input_3
helios_x86_interrupt_input_3:
    push 0
    push 0x3c
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_sound
helios_x86_interrupt_sound:
    push 0
    push 0x3d
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_block_0
helios_x86_interrupt_block_0:
    push 0
    push 0x33
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_block_1
helios_x86_interrupt_block_1:
    push 0
    push 0x34
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_block_2
helios_x86_interrupt_block_2:
    push 0
    push 0x35
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_block_3
helios_x86_interrupt_block_3:
    push 0
    push 0x36
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_debug_serial
helios_x86_interrupt_debug_serial:
    push 0
    push 0x3e
    jmp helios_x86_interrupt_common

.global helios_x86_interrupt_sci
helios_x86_interrupt_sci:
    push 0
    push 0x3f
    jmp helios_x86_interrupt_common

.macro HELIOS_X86_DEVICE_INTERRUPT index, vector
.global helios_x86_interrupt_device_\index
helios_x86_interrupt_device_\index:
    push 0
    push \vector
    jmp helios_x86_interrupt_common
.endm

HELIOS_X86_DEVICE_INTERRUPT 0, 0x50
HELIOS_X86_DEVICE_INTERRUPT 1, 0x51
HELIOS_X86_DEVICE_INTERRUPT 2, 0x52
HELIOS_X86_DEVICE_INTERRUPT 3, 0x53
HELIOS_X86_DEVICE_INTERRUPT 4, 0x54
HELIOS_X86_DEVICE_INTERRUPT 5, 0x55
HELIOS_X86_DEVICE_INTERRUPT 6, 0x56
HELIOS_X86_DEVICE_INTERRUPT 7, 0x57
HELIOS_X86_DEVICE_INTERRUPT 8, 0x58
HELIOS_X86_DEVICE_INTERRUPT 9, 0x59
HELIOS_X86_DEVICE_INTERRUPT 10, 0x5a
HELIOS_X86_DEVICE_INTERRUPT 11, 0x5b
HELIOS_X86_DEVICE_INTERRUPT 12, 0x5c
HELIOS_X86_DEVICE_INTERRUPT 13, 0x5d
HELIOS_X86_DEVICE_INTERRUPT 14, 0x5e
HELIOS_X86_DEVICE_INTERRUPT 15, 0x5f

// Local-APIC spurious interrupt (Intel SDM Vol. 3A §10.9): the APIC does not
// set an ISR bit for a spurious delivery, so the handler returns directly
// without issuing an EOI.
.global helios_x86_interrupt_spurious
helios_x86_interrupt_spurious:
    iretq

helios_x86_exception_common:
    push rax
    push rcx
    push rdx
    push rbx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    .if {native_users}
    // CS is after the 15 saved registers, vector, error and RIP.
    test byte ptr [rsp + 144], 3
    jnz helios_x86_native_trap_exit
    .endif
    mov rdi, rsp
    mov r12, rsp
    // The dispatcher returns when the kernel resolved the fault in
    // place, so the interrupted context's FP/SSE file has to survive it
    // exactly as it survives an interrupt handler.
    sub rsp, 512
    and rsp, -16
    fxsave64 [rsp]
    sub rsp, 16
    mov dword ptr [rsp], 0x1f80
    fninit
    ldmxcsr [rsp]
    // The SysV ABI requires DF clear at every call, and the interrupted
    // code may have been inside a `std; rep movs; cld` window. `iretq`
    // restores the interrupted RFLAGS, so DF comes back as it was.
    cld
    call helios_x86_exception_dispatch
    add rsp, 16
    fxrstor64 [rsp]
    mov rsp, r12
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax
    add rsp, 16
    iretq

// Entered on the faulting fiber's stack via `iretq` from
// `helios_x86_exception_common` with interrupts masked (`IF = 0`) and `DF = 0`.
// `fxrstor64` in the exception epilogue restored the interrupted legacy x87/SSE
// state, and the kernel executes no VEX/EVEX instructions, so every enabled
// `XCR0` extended-state component holds the interrupted context's exact values.
//
// rdi: pointer to the copied `ExceptionFrame` on this stack (16-byte aligned)
// rsi: pointer to the 64-byte-aligned XSAVE area (bytes 512..576 zeroed)
// rdx: faulting virtual address
// rcx: Rust trampoline entry (`helios_x86_swap_fault_trampoline`)
// rsp: equals `rdi` (16-byte aligned, ready for `call`)
.global helios_x86_swap_fault_entry
helios_x86_swap_fault_entry:
    mov r8, rdx
    mov eax, -1
    mov edx, -1
    xsave64 [rsi]
    // Reset x87 and MXCSR to the ABI defaults before entering Rust.
    sub rsp, 16
    mov dword ptr [rsp], 0x1f80
    fninit
    ldmxcsr [rsp]
    add rsp, 16
    // Restore the interrupted context's interrupt flag now that extended state
    // is saved on the fiber stack and we have left the IST stack.
    test qword ptr [rdi + {rflags_offset}], {rflags_if}
    jz 1f
    sti
1:
    mov rdx, r8
    call rcx
    ud2

// Restores the interrupted context saved on the faulting fiber's stack — every
// enabled `XCR0` component via `xrstor64`, every GPR, and the original `RIP`,
// `CS`, `RFLAGS`, `RSP`, and `SS` via `iretq` — retrying the faulting
// instruction.
//
// rdi: pointer to the copied `ExceptionFrame` on this stack
// rsi: pointer to the 64-byte-aligned XSAVE image on this stack
.global helios_x86_swap_fault_resume
helios_x86_swap_fault_resume:
    cli
    mov eax, -1
    mov edx, -1
    xrstor64 [rsi]
    mov rsp, rdi
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax
    add rsp, 16
    iretq

helios_x86_interrupt_common:
    push rax
    push rcx
    push rdx
    push rbx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    .if {native_users}
    // CS is after the 15 saved registers, vector, error and RIP.
    test byte ptr [rsp + 144], 3
    jnz helios_x86_native_trap_exit
    .endif
    mov rdi, rsp
    mov r12, rsp
    sub rsp, 512
    and rsp, -16
    fxsave64 [rsp]
    sub rsp, 16
    mov dword ptr [rsp], 0x1f80
    fninit
    ldmxcsr [rsp]
    // See `helios_x86_exception_common`: DF is clear for every Rust call.
    cld
    call helios_x86_interrupt_dispatch
    add rsp, 16
    fxrstor64 [rsp]
    mov rsp, r12

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax
    add rsp, 16
    iretq
