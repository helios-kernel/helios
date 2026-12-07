# Fast legacy-SSE2 + ERMS implementations of `memcpy`, `memmove`, and `memset`
# for x86-64 bare-metal builds.
#
# Overrides the weak `compiler_builtins` symbols, which execute three separate
# `rep` string instructions even on small transfers and `std; rep movs*; cld`
# on backward overlapping `memmove` (which disables ERMS/FSRM on modern CPUs).
#
# Every vector instruction here is legacy 128-bit SSE2 (`movdqu`, `movdqa`,
# `movq`, `punpcklqdq`): zero VEX/EVEX encodings, zero callee-saved registers,
# zero stack usage, and `DF` is never set.

.section .text.helios_x86_mem, "ax"

# ---------------------------------------------------------------------------
# void *memmove(void *dst, const void *src, size_t len)
# void *memcpy(void *dst, const void *src, size_t len)
#   rdi = dst, rsi = src, rdx = len -> rax = dst
# ---------------------------------------------------------------------------
.p2align 4
.global memmove
.type memmove, @function
.global memcpy
.type memcpy, @function
memmove:
memcpy:
    mov rax, rdi
    cmp rdx, 16
    jb .Lcopy_lt16
    cmp rdx, 32
    jbe .Lcopy_16_32
    cmp rdx, 64
    jbe .Lcopy_33_64
    cmp rdx, 128
    jbe .Lcopy_65_128

    # len >= 129. Check for backward overlap: 0 < (dst - src) < len.
    mov rcx, rdi
    sub rcx, rsi
    jz .Lcopy_done
    cmp rcx, rdx
    jb .Lcopy_backward

    # Non-overlapping or forward overlap (dst < src).
    # For large transfers (> 2048 B) with no close overlap, use a single ERMS
    # `rep movsb` so hardware microcode runs at full internal vector width.
    cmp rdx, 2048
    jbe .Lcopy_forward_sse2
    mov r8, rsi
    sub r8, rdi
    cmp r8, 64
    jb .Lcopy_forward_sse2
    mov rcx, rdx
    rep movsb
    ret

.p2align 4
.Lcopy_lt16:
    cmp rdx, 8
    jae .Lcopy_8_15
    cmp rdx, 4
    jae .Lcopy_4_7
    cmp rdx, 2
    jae .Lcopy_2_3
    test rdx, rdx
    jz .Lcopy_done
    movzx ecx, byte ptr [rsi]
    mov byte ptr [rdi], cl
.Lcopy_done:
    ret

.Lcopy_2_3:
    movzx ecx, word ptr [rsi]
    movzx r8d, word ptr [rsi + rdx - 2]
    mov word ptr [rdi], cx
    mov word ptr [rdi + rdx - 2], r8w
    ret

.Lcopy_4_7:
    mov ecx, dword ptr [rsi]
    mov r8d, dword ptr [rsi + rdx - 4]
    mov dword ptr [rdi], ecx
    mov dword ptr [rdi + rdx - 4], r8d
    ret

.Lcopy_8_15:
    mov rcx, qword ptr [rsi]
    mov r8, qword ptr [rsi + rdx - 8]
    mov qword ptr [rdi], rcx
    mov qword ptr [rdi + rdx - 8], r8
    ret

.p2align 4
.Lcopy_16_32:
    movdqu xmm0, xmmword ptr [rsi]
    movdqu xmm1, xmmword ptr [rsi + rdx - 16]
    movdqu xmmword ptr [rdi], xmm0
    movdqu xmmword ptr [rdi + rdx - 16], xmm1
    ret

.p2align 4
.Lcopy_33_64:
    movdqu xmm0, xmmword ptr [rsi]
    movdqu xmm1, xmmword ptr [rsi + 16]
    movdqu xmm2, xmmword ptr [rsi + rdx - 32]
    movdqu xmm3, xmmword ptr [rsi + rdx - 16]
    movdqu xmmword ptr [rdi], xmm0
    movdqu xmmword ptr [rdi + 16], xmm1
    movdqu xmmword ptr [rdi + rdx - 32], xmm2
    movdqu xmmword ptr [rdi + rdx - 16], xmm3
    ret

.p2align 4
.Lcopy_65_128:
    movdqu xmm0, xmmword ptr [rsi]
    movdqu xmm1, xmmword ptr [rsi + 16]
    movdqu xmm2, xmmword ptr [rsi + 32]
    movdqu xmm3, xmmword ptr [rsi + 48]
    movdqu xmm4, xmmword ptr [rsi + rdx - 64]
    movdqu xmm5, xmmword ptr [rsi + rdx - 48]
    movdqu xmm6, xmmword ptr [rsi + rdx - 32]
    movdqu xmm7, xmmword ptr [rsi + rdx - 16]
    movdqu xmmword ptr [rdi], xmm0
    movdqu xmmword ptr [rdi + 16], xmm1
    movdqu xmmword ptr [rdi + 32], xmm2
    movdqu xmmword ptr [rdi + 48], xmm3
    movdqu xmmword ptr [rdi + rdx - 64], xmm4
    movdqu xmmword ptr [rdi + rdx - 48], xmm5
    movdqu xmmword ptr [rdi + rdx - 32], xmm6
    movdqu xmmword ptr [rdi + rdx - 16], xmm7
    ret

# Forward SSE2 copy (len >= 129, safe for both non-overlapping and dst < src).
# Saves head [rsi..rsi+16] and tail [rsi+len-16..rsi+len] before any store,
# aligns dst up into [dst+1..dst+16], copies 64B then 16B aligned chunks up to
# `dst + len - 16`, then writes the saved head and tail.
.p2align 4
.Lcopy_forward_sse2:
    movdqu xmm4, xmmword ptr [rsi]
    movdqu xmm5, xmmword ptr [rsi + rdx - 16]

    lea r8, [rdi + 16]
    and r8, -16
    mov rcx, r8
    sub rcx, rdi
    lea r9, [rsi + rcx]

    # end = dst + len - 16; loop limit = end - 64
    lea r10, [rdi + rdx - 16]
    lea r11, [r10 - 64]

.p2align 4
.Lcopy_fwd_64:
    movdqu xmm0, xmmword ptr [r9]
    movdqu xmm1, xmmword ptr [r9 + 16]
    movdqu xmm2, xmmword ptr [r9 + 32]
    movdqu xmm3, xmmword ptr [r9 + 48]
    movdqa xmmword ptr [r8], xmm0
    movdqa xmmword ptr [r8 + 16], xmm1
    movdqa xmmword ptr [r8 + 32], xmm2
    movdqa xmmword ptr [r8 + 48], xmm3
    add r8, 64
    add r9, 64
    cmp r8, r11
    jbe .Lcopy_fwd_64

    lea r11, [r10 - 16]
    cmp r8, r11
    ja .Lcopy_fwd_rem
.p2align 4
.Lcopy_fwd_16:
    movdqu xmm0, xmmword ptr [r9]
    movdqa xmmword ptr [r8], xmm0
    add r8, 16
    add r9, 16
    cmp r8, r11
    jbe .Lcopy_fwd_16

.Lcopy_fwd_rem:
    cmp r8, r10
    jae .Lcopy_fwd_finish
    movdqu xmm0, xmmword ptr [r9]
    movdqa xmmword ptr [r8], xmm0

.Lcopy_fwd_finish:
    movdqu xmmword ptr [rax], xmm4
    movdqu xmmword ptr [rax + rdx - 16], xmm5
    ret

# Backward overlapping SSE2 copy (len >= 129, 0 < dst - src < len).
# Never sets DF=1. Saves head and tail before any store, aligns the upper
# boundary down into [dst+len-16..dst+len-1], copies 64B then 16B aligned
# chunks down to `dst + 16`, then writes the saved head and tail.
.p2align 4
.Lcopy_backward:
    movdqu xmm4, xmmword ptr [rsi]
    movdqu xmm5, xmmword ptr [rsi + rdx - 16]

    lea r8, [rdi + rdx - 1]
    and r8, -16
    mov rcx, r8
    sub rcx, rdi
    lea r9, [rsi + rcx]

    # head_end = dst + 16; loop limit = head_end + 64
    lea r10, [rdi + 16]
    lea r11, [r10 + 64]

.p2align 4
.Lcopy_bwd_64:
    sub r8, 64
    sub r9, 64
    movdqu xmm0, xmmword ptr [r9]
    movdqu xmm1, xmmword ptr [r9 + 16]
    movdqu xmm2, xmmword ptr [r9 + 32]
    movdqu xmm3, xmmword ptr [r9 + 48]
    movdqa xmmword ptr [r8], xmm0
    movdqa xmmword ptr [r8 + 16], xmm1
    movdqa xmmword ptr [r8 + 32], xmm2
    movdqa xmmword ptr [r8 + 48], xmm3
    cmp r8, r11
    jae .Lcopy_bwd_64

    lea r11, [r10 + 16]
    cmp r8, r11
    jb .Lcopy_bwd_rem
.p2align 4
.Lcopy_bwd_16:
    sub r8, 16
    sub r9, 16
    movdqu xmm0, xmmword ptr [r9]
    movdqa xmmword ptr [r8], xmm0
    cmp r8, r11
    jae .Lcopy_bwd_16

.Lcopy_bwd_rem:
    cmp r8, r10
    jbe .Lcopy_bwd_finish
    movdqu xmm0, xmmword ptr [r9 - 16]
    movdqa xmmword ptr [r8 - 16], xmm0

.Lcopy_bwd_finish:
    movdqu xmmword ptr [rax], xmm4
    movdqu xmmword ptr [rax + rdx - 16], xmm5
    ret
.size memcpy, . - memcpy
.size memmove, . - memmove

# ---------------------------------------------------------------------------
# void *memset(void *dst, int val, size_t len)
#   rdi = dst, esi = val, rdx = len -> rax = dst
# ---------------------------------------------------------------------------
.p2align 4
.global memset
.type memset, @function
memset:
    mov rax, rdi
    movzx ecx, sil
    mov r8, 0x0101010101010101
    imul rcx, r8

    cmp rdx, 16
    jb .Lset_lt16

    movq xmm0, rcx
    punpcklqdq xmm0, xmm0

    cmp rdx, 32
    jbe .Lset_16_32
    cmp rdx, 64
    jbe .Lset_33_64
    cmp rdx, 128
    jbe .Lset_65_128
    cmp rdx, 2048
    ja .Lset_erms

    # Medium fill (129..=2048 B): unaligned head, 64B aligned SSE2 loop, tail.
    movdqu xmmword ptr [rdi], xmm0
    lea r8, [rdi + 16]
    and r8, -16
    lea r10, [rdi + rdx]
    lea r11, [r10 - 64]

.p2align 4
.Lset_64:
    movdqa xmmword ptr [r8], xmm0
    movdqa xmmword ptr [r8 + 16], xmm0
    movdqa xmmword ptr [r8 + 32], xmm0
    movdqa xmmword ptr [r8 + 48], xmm0
    add r8, 64
    cmp r8, r11
    jbe .Lset_64

    movdqu xmmword ptr [r10 - 64], xmm0
    movdqu xmmword ptr [r10 - 48], xmm0
    movdqu xmmword ptr [r10 - 32], xmm0
    movdqu xmmword ptr [r10 - 16], xmm0
    ret

.p2align 4
.Lset_erms:
    mov r9, rdi
    mov eax, esi
    mov rcx, rdx
    rep stosb
    mov rax, r9
    ret

.p2align 4
.Lset_lt16:
    cmp rdx, 8
    jae .Lset_8_15
    cmp rdx, 4
    jae .Lset_4_7
    cmp rdx, 2
    jae .Lset_2_3
    test rdx, rdx
    jz .Lset_done
    mov byte ptr [rdi], cl
.Lset_done:
    ret

.Lset_2_3:
    mov word ptr [rdi], cx
    mov word ptr [rdi + rdx - 2], cx
    ret

.Lset_4_7:
    mov dword ptr [rdi], ecx
    mov dword ptr [rdi + rdx - 4], ecx
    ret

.Lset_8_15:
    mov qword ptr [rdi], rcx
    mov qword ptr [rdi + rdx - 8], rcx
    ret

.p2align 4
.Lset_16_32:
    movdqu xmmword ptr [rdi], xmm0
    movdqu xmmword ptr [rdi + rdx - 16], xmm0
    ret

.p2align 4
.Lset_33_64:
    movdqu xmmword ptr [rdi], xmm0
    movdqu xmmword ptr [rdi + 16], xmm0
    movdqu xmmword ptr [rdi + rdx - 32], xmm0
    movdqu xmmword ptr [rdi + rdx - 16], xmm0
    ret

.p2align 4
.Lset_65_128:
    movdqu xmmword ptr [rdi], xmm0
    movdqu xmmword ptr [rdi + 16], xmm0
    movdqu xmmword ptr [rdi + 32], xmm0
    movdqu xmmword ptr [rdi + 48], xmm0
    movdqu xmmword ptr [rdi + rdx - 64], xmm0
    movdqu xmmword ptr [rdi + rdx - 48], xmm0
    movdqu xmmword ptr [rdi + rdx - 32], xmm0
    movdqu xmmword ptr [rdi + rdx - 16], xmm0
    ret
.size memset, . - memset
