//! Classic BPF (`struct sock_fprog` / `struct sock_filter`) verifier,
//! evaluator, and immutable filter stack for Linux `seccomp(2)` and
//! `prctl(PR_GET_SECCOMP / PR_SET_SECCOMP)`.
//!
//! Semantics, limits, opcode validation, return-action precedence, and
//! `struct seccomp_data` layout match Linux v6.12 (`kernel/seccomp.c`,
//! `net/core/filter.c`, `include/uapi/linux/seccomp.h`,
//! `include/uapi/linux/filter.h`, `include/uapi/linux/bpf_common.h`,
//! `include/uapi/linux/audit.h`).
//!
//! # Concurrency contract
//!
//! - Verified filter nodes ([`SeccompFilter`]) are immutable and linked via
//!   `Arc`, so inheriting filters across `fork`/`clone`/`execve` and evaluating
//!   a filter stack never mutates or copies instruction arrays.
//! - [`ThreadSeccomp`] stores a lock-free [`AtomicU8`] fast-path mode mirror
//!   so threads with `SECCOMP_MODE_DISABLED` take zero locks on syscall entry.
//! - Mutations to a thread's [`ThreadSeccomp`] are serialized under the owning
//!   thread group's `ThreadGroup` spin lock so concurrent `seccomp(2)` calls,
//!   `SECCOMP_FILTER_FLAG_TSYNC` cross-thread syncs, and `clone(CLONE_THREAD)`
//!   cannot race or leave a sibling thread unsynchronized.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};
use spin::Mutex;
use thiserror::Error;

use crate::abi::Abi;

// ---------------------------------------------------------------------------
// Linux UAPI constants (`include/uapi/linux/seccomp.h`, `audit.h`, `filter.h`,
// `bpf_common.h`, Linux v6.12).
// ---------------------------------------------------------------------------

/// `seccomp` mode values (`include/uapi/linux/seccomp.h`).
pub const SECCOMP_MODE_DISABLED: u32 = 0;
pub const SECCOMP_MODE_STRICT: u32 = 1;
pub const SECCOMP_MODE_FILTER: u32 = 2;

/// `seccomp(2)` operations (`include/uapi/linux/seccomp.h`).
pub const SECCOMP_SET_MODE_STRICT: u32 = 0;
pub const SECCOMP_SET_MODE_FILTER: u32 = 1;
pub const SECCOMP_GET_ACTION_AVAIL: u32 = 2;

/// `seccomp(2)` flags for `SECCOMP_SET_MODE_FILTER` (`include/uapi/linux/seccomp.h`).
pub const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1 << 0;
pub const SECCOMP_FILTER_FLAG_LOG: u32 = 1 << 1;
pub const SECCOMP_FILTER_FLAG_SPEC_ALLOW: u32 = 1 << 2;
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;
pub const SECCOMP_FILTER_FLAG_TSYNC_ESRCH: u32 = 1 << 4;

/// Supported flags for `SECCOMP_SET_MODE_FILTER`.
pub const SECCOMP_FILTER_FLAG_SUPPORTED_MASK: u32 = SECCOMP_FILTER_FLAG_TSYNC
    | SECCOMP_FILTER_FLAG_LOG
    | SECCOMP_FILTER_FLAG_SPEC_ALLOW
    | SECCOMP_FILTER_FLAG_TSYNC_ESRCH;

/// `seccomp` BPF return action values and masks (`include/uapi/linux/seccomp.h`).
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_KILL: u32 = SECCOMP_RET_KILL_THREAD;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
pub const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

pub const SECCOMP_RET_ACTION_FULL: u32 = 0xffff_0000;
pub const SECCOMP_RET_ACTION: u32 = 0x7fff_0000;
pub const SECCOMP_RET_DATA: u32 = 0x0000_ffff;

/// Maximum errno value returned by `SECCOMP_RET_ERRNO` (`include/linux/err.h`).
pub const SECCOMP_MAX_ERRNO: u16 = 4095;

/// `AUDIT_ARCH_*` values (`include/uapi/linux/audit.h`).
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;

/// Size of `struct seccomp_data` in bytes (`include/uapi/linux/seccomp.h`).
pub const SECCOMP_DATA_SIZE: usize = 64;

/// Size of LP64 `struct sock_fprog` in bytes (`include/uapi/linux/filter.h`).
pub const SOCK_FPROG_SIZE: usize = 16;

/// Size of `struct sock_filter` in bytes (`include/uapi/linux/filter.h`).
pub const SOCK_FILTER_SIZE: usize = 8;

/// Maximum instructions in one cBPF filter (`include/uapi/linux/bpf_common.h`).
pub const BPF_MAXINSNS: usize = 4096;

/// Number of 32-bit scratch memory slots `M[0..16]` (`include/uapi/linux/bpf_common.h`).
pub const BPF_MEMWORDS: usize = 16;

/// Per-filter instruction budget cap across a thread's entire filter chain
/// (`kernel/seccomp.c` `MAX_INSNS_PER_PATH = 1 << 15`).
pub const MAX_INSNS_PER_PATH: usize = 32_768;

/// Per-existing-filter chaining overhead charged against [`MAX_INSNS_PER_PATH`]
/// (`kernel/seccomp.c` `seccomp_attach_filter`: `+4` instructions per filter).
pub const FILTER_CHAIN_OVERHEAD: usize = 4;

// Classic BPF instruction encoding constants (`include/uapi/linux/bpf_common.h`).
pub const BPF_LD: u16 = 0x00;
pub const BPF_LDX: u16 = 0x01;
pub const BPF_ST: u16 = 0x02;
pub const BPF_STX: u16 = 0x03;
pub const BPF_ALU: u16 = 0x04;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_RET: u16 = 0x06;
pub const BPF_MISC: u16 = 0x07;

pub const BPF_W: u16 = 0x00;
pub const BPF_H: u16 = 0x08;
pub const BPF_B: u16 = 0x10;

pub const BPF_IMM: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_IND: u16 = 0x40;
pub const BPF_MEM: u16 = 0x60;
pub const BPF_LEN: u16 = 0x80;
pub const BPF_MSH: u16 = 0xa0;

pub const BPF_ADD: u16 = 0x00;
pub const BPF_SUB: u16 = 0x10;
pub const BPF_MUL: u16 = 0x20;
pub const BPF_DIV: u16 = 0x30;
pub const BPF_OR: u16 = 0x40;
pub const BPF_AND: u16 = 0x50;
pub const BPF_LSH: u16 = 0x60;
pub const BPF_RSH: u16 = 0x70;
pub const BPF_NEG: u16 = 0x80;
pub const BPF_MOD: u16 = 0x90;
pub const BPF_XOR: u16 = 0xa0;

pub const BPF_JA: u16 = 0x00;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_JGT: u16 = 0x20;
pub const BPF_JGE: u16 = 0x30;
pub const BPF_JSET: u16 = 0x40;

pub const BPF_K: u16 = 0x00;
pub const BPF_X: u16 = 0x08;
pub const BPF_A: u16 = 0x10;

pub const BPF_TAX: u16 = 0x00;
pub const BPF_TXA: u16 = 0x80;

// Concrete allowed opcodes (`kernel/seccomp.c` `seccomp_check_filter` +
// `net/core/filter.c` `bpf_check_classic`).
const OP_LD_W_ABS: u16 = BPF_LD | BPF_W | BPF_ABS;
const OP_LD_W_LEN: u16 = BPF_LD | BPF_W | BPF_LEN;
const OP_LD_W_IMM: u16 = BPF_LD | BPF_W | BPF_IMM;
const OP_LD_MEM: u16 = BPF_LD | BPF_MEM;
const OP_LDX_W_LEN: u16 = BPF_LDX | BPF_W | BPF_LEN;
const OP_LDX_W_IMM: u16 = BPF_LDX | BPF_W | BPF_IMM;
const OP_LDX_MEM: u16 = BPF_LDX | BPF_MEM;
const OP_ST: u16 = BPF_ST;
const OP_STX: u16 = BPF_STX;

const OP_ALU_ADD_K: u16 = BPF_ALU | BPF_ADD | BPF_K;
const OP_ALU_ADD_X: u16 = BPF_ALU | BPF_ADD | BPF_X;
const OP_ALU_SUB_K: u16 = BPF_ALU | BPF_SUB | BPF_K;
const OP_ALU_SUB_X: u16 = BPF_ALU | BPF_SUB | BPF_X;
const OP_ALU_MUL_K: u16 = BPF_ALU | BPF_MUL | BPF_K;
const OP_ALU_MUL_X: u16 = BPF_ALU | BPF_MUL | BPF_X;
const OP_ALU_DIV_K: u16 = BPF_ALU | BPF_DIV | BPF_K;
const OP_ALU_DIV_X: u16 = BPF_ALU | BPF_DIV | BPF_X;
const OP_ALU_MOD_K: u16 = BPF_ALU | BPF_MOD | BPF_K;
const OP_ALU_MOD_X: u16 = BPF_ALU | BPF_MOD | BPF_X;
const OP_ALU_AND_K: u16 = BPF_ALU | BPF_AND | BPF_K;
const OP_ALU_AND_X: u16 = BPF_ALU | BPF_AND | BPF_X;
const OP_ALU_OR_K: u16 = BPF_ALU | BPF_OR | BPF_K;
const OP_ALU_OR_X: u16 = BPF_ALU | BPF_OR | BPF_X;
const OP_ALU_XOR_K: u16 = BPF_ALU | BPF_XOR | BPF_K;
const OP_ALU_XOR_X: u16 = BPF_ALU | BPF_XOR | BPF_X;
const OP_ALU_LSH_K: u16 = BPF_ALU | BPF_LSH | BPF_K;
const OP_ALU_LSH_X: u16 = BPF_ALU | BPF_LSH | BPF_X;
const OP_ALU_RSH_K: u16 = BPF_ALU | BPF_RSH | BPF_K;
const OP_ALU_RSH_X: u16 = BPF_ALU | BPF_RSH | BPF_X;
const OP_ALU_NEG: u16 = BPF_ALU | BPF_NEG;

const OP_JMP_JA: u16 = BPF_JMP | BPF_JA;
const OP_JMP_JEQ_K: u16 = BPF_JMP | BPF_JEQ | BPF_K;
const OP_JMP_JEQ_X: u16 = BPF_JMP | BPF_JEQ | BPF_X;
const OP_JMP_JGT_K: u16 = BPF_JMP | BPF_JGT | BPF_K;
const OP_JMP_JGT_X: u16 = BPF_JMP | BPF_JGT | BPF_X;
const OP_JMP_JGE_K: u16 = BPF_JMP | BPF_JGE | BPF_K;
const OP_JMP_JGE_X: u16 = BPF_JMP | BPF_JGE | BPF_X;
const OP_JMP_JSET_K: u16 = BPF_JMP | BPF_JSET | BPF_K;
const OP_JMP_JSET_X: u16 = BPF_JMP | BPF_JSET | BPF_X;

const OP_RET_K: u16 = BPF_RET | BPF_K;
const OP_RET_A: u16 = BPF_RET | BPF_A;

const OP_MISC_TAX: u16 = BPF_MISC | BPF_TAX;
const OP_MISC_TXA: u16 = BPF_MISC | BPF_TXA;

/// A single classic BPF instruction (`struct sock_filter`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    /// Constructs a non-jump instruction (`BPF_STMT`).
    pub const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// Constructs a jump instruction (`BPF_JUMP`).
    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }

    /// Decodes an 8-byte little-endian `struct sock_filter`.
    pub fn from_le_bytes(bytes: [u8; SOCK_FILTER_SIZE]) -> Self {
        Self {
            code: u16::from_le_bytes([bytes[0], bytes[1]]),
            jt: bytes[2],
            jf: bytes[3],
            k: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }

    /// Encodes this instruction as an 8-byte little-endian `struct sock_filter`.
    pub fn to_le_bytes(self) -> [u8; SOCK_FILTER_SIZE] {
        let mut out = [0u8; SOCK_FILTER_SIZE];
        out[0..2].copy_from_slice(&self.code.to_le_bytes());
        out[2] = self.jt;
        out[3] = self.jf;
        out[4..8].copy_from_slice(&self.k.to_le_bytes());
        out
    }
}

/// Decoded `struct seccomp_data` passed to classic BPF filters
/// (`include/uapi/linux/seccomp.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    /// Builds `struct seccomp_data` from an ABI, raw syscall number, arguments,
    /// and user instruction pointer.
    pub const fn new(abi: Abi, number: u64, arguments: [u64; 6], instruction_pointer: u64) -> Self {
        Self {
            nr: number as u32 as i32,
            arch: abi.audit_arch(),
            instruction_pointer,
            args: arguments,
        }
    }

    /// Encodes `struct seccomp_data` as 16 host-little-endian 32-bit words
    /// matching Linux LP64 memory layout on both x86-64 and AArch64.
    pub const fn to_words(self) -> [u32; SECCOMP_DATA_SIZE / 4] {
        [
            self.nr as u32,
            self.arch,
            self.instruction_pointer as u32,
            (self.instruction_pointer >> 32) as u32,
            self.args[0] as u32,
            (self.args[0] >> 32) as u32,
            self.args[1] as u32,
            (self.args[1] >> 32) as u32,
            self.args[2] as u32,
            (self.args[2] >> 32) as u32,
            self.args[3] as u32,
            (self.args[3] >> 32) as u32,
            self.args[4] as u32,
            (self.args[4] >> 32) as u32,
            self.args[5] as u32,
            (self.args[5] >> 32) as u32,
        ]
    }
}

/// Why a classic BPF seccomp program was rejected by [`verify_program`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum VerifyError {
    #[error("seccomp BPF program is empty")]
    EmptyProgram,
    #[error("seccomp BPF program length {len} exceeds BPF_MAXINSNS ({BPF_MAXINSNS})")]
    TooLong { len: usize },
    #[error("invalid or disallowed BPF opcode {code:#06x} at instruction {pc}")]
    InvalidOpcode { pc: usize, code: u16 },
    #[error("invalid seccomp_data ABS load offset {offset} at instruction {pc}")]
    InvalidAbsOffset { pc: usize, offset: u32 },
    #[error("scratch memory index {index} out of range (0..{BPF_MEMWORDS}) at instruction {pc}")]
    InvalidScratchIndex { pc: usize, index: u32 },
    #[error("static division or modulo by zero at instruction {pc}")]
    DivisionByZero { pc: usize },
    #[error("jump target out of bounds at instruction {pc}")]
    JumpOutOfBounds { pc: usize },
    #[error("seccomp BPF program does not end with a BPF_RET instruction")]
    MissingFinalReturn,
}

/// Verified, immutable classic BPF program ready for lock-free evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProgram {
    insns: Box<[SockFilter]>,
}

impl VerifiedProgram {
    /// Verifies `insns` against Linux v6.12 `seccomp_check_filter` and
    /// `bpf_check_classic` rules.
    pub fn verify(insns: &[SockFilter]) -> Result<Self, VerifyError> {
        verify_program(insns)?;
        Ok(Self {
            insns: insns.to_vec().into_boxed_slice(),
        })
    }

    pub fn len(&self) -> usize {
        self.insns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.insns.is_empty()
    }

    /// Evaluates this verified program against `data` and returns the raw
    /// 32-bit `SECCOMP_RET_*` value.
    pub fn evaluate(&self, data: &SeccompData) -> u32 {
        let words = data.to_words();
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [0u32; BPF_MEMWORDS];
        let mut pc: usize = 0;

        while let Some(&insn) = self.insns.get(pc) {
            match insn.code {
                OP_LD_W_ABS => {
                    // Verified: `k < 64 && (k & 3) == 0`.
                    a = words[(insn.k / 4) as usize];
                    pc += 1;
                }
                OP_LD_W_LEN => {
                    a = SECCOMP_DATA_SIZE as u32;
                    pc += 1;
                }
                OP_LD_W_IMM => {
                    a = insn.k;
                    pc += 1;
                }
                OP_LD_MEM => {
                    a = mem[insn.k as usize];
                    pc += 1;
                }
                OP_LDX_W_LEN => {
                    x = SECCOMP_DATA_SIZE as u32;
                    pc += 1;
                }
                OP_LDX_W_IMM => {
                    x = insn.k;
                    pc += 1;
                }
                OP_LDX_MEM => {
                    x = mem[insn.k as usize];
                    pc += 1;
                }
                OP_ST => {
                    mem[insn.k as usize] = a;
                    pc += 1;
                }
                OP_STX => {
                    mem[insn.k as usize] = x;
                    pc += 1;
                }
                OP_ALU_ADD_K => {
                    a = a.wrapping_add(insn.k);
                    pc += 1;
                }
                OP_ALU_ADD_X => {
                    a = a.wrapping_add(x);
                    pc += 1;
                }
                OP_ALU_SUB_K => {
                    a = a.wrapping_sub(insn.k);
                    pc += 1;
                }
                OP_ALU_SUB_X => {
                    a = a.wrapping_sub(x);
                    pc += 1;
                }
                OP_ALU_MUL_K => {
                    a = a.wrapping_mul(insn.k);
                    pc += 1;
                }
                OP_ALU_MUL_X => {
                    a = a.wrapping_mul(x);
                    pc += 1;
                }
                OP_ALU_DIV_K => {
                    // Verified: `insn.k != 0`.
                    a /= insn.k;
                    pc += 1;
                }
                OP_ALU_DIV_X => {
                    // Linux `net/core/filter.c` `bpf_convert_filter`: dynamic
                    // division by zero returns 0 (`SECCOMP_RET_KILL_THREAD`).
                    if x == 0 {
                        return SECCOMP_RET_KILL_THREAD;
                    }
                    a /= x;
                    pc += 1;
                }
                OP_ALU_MOD_K => {
                    // Verified: `insn.k != 0`.
                    a %= insn.k;
                    pc += 1;
                }
                OP_ALU_MOD_X => {
                    if x == 0 {
                        return SECCOMP_RET_KILL_THREAD;
                    }
                    a %= x;
                    pc += 1;
                }
                OP_ALU_AND_K => {
                    a &= insn.k;
                    pc += 1;
                }
                OP_ALU_AND_X => {
                    a &= x;
                    pc += 1;
                }
                OP_ALU_OR_K => {
                    a |= insn.k;
                    pc += 1;
                }
                OP_ALU_OR_X => {
                    a |= x;
                    pc += 1;
                }
                OP_ALU_XOR_K => {
                    a ^= insn.k;
                    pc += 1;
                }
                OP_ALU_XOR_X => {
                    a ^= x;
                    pc += 1;
                }
                OP_ALU_LSH_K => {
                    a = a.wrapping_shl(insn.k);
                    pc += 1;
                }
                OP_ALU_LSH_X => {
                    a = a.wrapping_shl(x);
                    pc += 1;
                }
                OP_ALU_RSH_K => {
                    a = a.wrapping_shr(insn.k);
                    pc += 1;
                }
                OP_ALU_RSH_X => {
                    a = a.wrapping_shr(x);
                    pc += 1;
                }
                OP_ALU_NEG => {
                    a = a.wrapping_neg();
                    pc += 1;
                }
                OP_JMP_JA => {
                    pc += 1 + insn.k as usize;
                }
                OP_JMP_JEQ_K => {
                    pc += 1 + usize::from(if a == insn.k { insn.jt } else { insn.jf });
                }
                OP_JMP_JEQ_X => {
                    pc += 1 + usize::from(if a == x { insn.jt } else { insn.jf });
                }
                OP_JMP_JGT_K => {
                    pc += 1 + usize::from(if a > insn.k { insn.jt } else { insn.jf });
                }
                OP_JMP_JGT_X => {
                    pc += 1 + usize::from(if a > x { insn.jt } else { insn.jf });
                }
                OP_JMP_JGE_K => {
                    pc += 1 + usize::from(if a >= insn.k { insn.jt } else { insn.jf });
                }
                OP_JMP_JGE_X => {
                    pc += 1 + usize::from(if a >= x { insn.jt } else { insn.jf });
                }
                OP_JMP_JSET_K => {
                    pc += 1 + usize::from(if (a & insn.k) != 0 { insn.jt } else { insn.jf });
                }
                OP_JMP_JSET_X => {
                    pc += 1 + usize::from(if (a & x) != 0 { insn.jt } else { insn.jf });
                }
                OP_RET_K => return insn.k,
                OP_RET_A => return a,
                OP_MISC_TAX => {
                    x = a;
                    pc += 1;
                }
                OP_MISC_TXA => {
                    a = x;
                    pc += 1;
                }
                _ => unreachable!("VerifiedProgram only contains validated cBPF opcodes"),
            }
        }
        unreachable!("VerifiedProgram terminates on a verified BPF_RET instruction")
    }
}

/// Validates a classic BPF program against Linux v6.12 `seccomp_check_filter`
/// (`kernel/seccomp.c`) and `bpf_check_classic` (`net/core/filter.c`).
pub fn verify_program(insns: &[SockFilter]) -> Result<(), VerifyError> {
    let flen = insns.len();
    if flen == 0 {
        return Err(VerifyError::EmptyProgram);
    }
    if flen > BPF_MAXINSNS {
        return Err(VerifyError::TooLong { len: flen });
    }
    let flen_u64 = flen as u64;

    for (pc, insn) in insns.iter().enumerate() {
        match insn.code {
            OP_LD_W_ABS => {
                if insn.k >= SECCOMP_DATA_SIZE as u32 || (insn.k & 3) != 0 {
                    return Err(VerifyError::InvalidAbsOffset { pc, offset: insn.k });
                }
            }
            OP_LD_W_LEN | OP_LD_W_IMM | OP_LDX_W_LEN | OP_LDX_W_IMM => {}
            OP_LD_MEM | OP_LDX_MEM | OP_ST | OP_STX => {
                if insn.k >= BPF_MEMWORDS as u32 {
                    return Err(VerifyError::InvalidScratchIndex { pc, index: insn.k });
                }
            }
            OP_ALU_DIV_K | OP_ALU_MOD_K => {
                if insn.k == 0 {
                    return Err(VerifyError::DivisionByZero { pc });
                }
            }
            OP_ALU_ADD_K | OP_ALU_ADD_X | OP_ALU_SUB_K | OP_ALU_SUB_X | OP_ALU_MUL_K
            | OP_ALU_MUL_X | OP_ALU_DIV_X | OP_ALU_MOD_X | OP_ALU_AND_K | OP_ALU_AND_X
            | OP_ALU_OR_K | OP_ALU_OR_X | OP_ALU_XOR_K | OP_ALU_XOR_X | OP_ALU_LSH_K
            | OP_ALU_LSH_X | OP_ALU_RSH_K | OP_ALU_RSH_X | OP_ALU_NEG | OP_MISC_TAX
            | OP_MISC_TXA | OP_RET_K | OP_RET_A => {}
            OP_JMP_JA => {
                // `k` is unsigned 32-bit; compute in u64 so large values
                // (e.g. negative-as-u32 backward offsets) never wrap.
                let target = (pc as u64) + 1 + u64::from(insn.k);
                if target >= flen_u64 {
                    return Err(VerifyError::JumpOutOfBounds { pc });
                }
            }
            OP_JMP_JEQ_K | OP_JMP_JEQ_X | OP_JMP_JGT_K | OP_JMP_JGT_X | OP_JMP_JGE_K
            | OP_JMP_JGE_X | OP_JMP_JSET_K | OP_JMP_JSET_X => {
                let target_t = (pc as u64) + 1 + u64::from(insn.jt);
                let target_f = (pc as u64) + 1 + u64::from(insn.jf);
                if target_t >= flen_u64 || target_f >= flen_u64 {
                    return Err(VerifyError::JumpOutOfBounds { pc });
                }
            }
            other => {
                return Err(VerifyError::InvalidOpcode { pc, code: other });
            }
        }
    }

    let last = insns[flen - 1].code;
    if last != OP_RET_K && last != OP_RET_A {
        return Err(VerifyError::MissingFinalReturn);
    }
    Ok(())
}

/// One immutable node in a thread's linked seccomp filter stack
/// (`struct seccomp_filter` in `kernel/seccomp.c`).
#[derive(Debug)]
pub struct SeccompFilter {
    prog: VerifiedProgram,
    prev: Option<Arc<SeccompFilter>>,
    /// Total charged instructions across this filter and every ancestor,
    /// charging [`FILTER_CHAIN_OVERHEAD`] (+4) per previous filter
    /// (`kernel/seccomp.c` `seccomp_attach_filter`).
    total_insns: usize,
    /// `SECCOMP_FILTER_FLAG_LOG`: log non-`ALLOW` actions returned by this filter.
    log: bool,
}

impl SeccompFilter {
    /// Creates a new filter node linked onto `prev`, enforcing
    /// [`MAX_INSNS_PER_PATH`]. Returns `None` when the chain cap is exceeded
    /// (`ENOMEM`).
    pub fn try_chain(
        prog: VerifiedProgram,
        prev: Option<Arc<SeccompFilter>>,
        log: bool,
    ) -> Option<Arc<Self>> {
        let prev_budget = prev
            .as_ref()
            .map_or(0, |parent| parent.total_insns + FILTER_CHAIN_OVERHEAD);
        let total_insns = prev_budget.checked_add(prog.len())?;
        if total_insns > MAX_INSNS_PER_PATH {
            return None;
        }
        Some(Arc::new(Self {
            prog,
            prev,
            total_insns,
            log,
        }))
    }

    pub fn total_insns(&self) -> usize {
        self.total_insns
    }

    /// Evaluates the entire filter stack from most-recently-installed to oldest,
    /// returning `(winning_raw_ret, should_log)` with Linux v6.12 signed action
    /// precedence (`ACTION_ONLY(ret) = (s32)(ret & SECCOMP_RET_ACTION_FULL)`).
    pub fn evaluate_stack(self: &Arc<Self>, data: &SeccompData) -> (u32, bool) {
        let mut winning_ret = SECCOMP_RET_ALLOW;
        let mut winning_log = false;
        let mut cursor: Option<&Arc<SeccompFilter>> = Some(self);
        while let Some(filter) = cursor {
            let cur_ret = filter.prog.evaluate(data);
            if action_precedence(cur_ret) < action_precedence(winning_ret) {
                winning_ret = cur_ret;
                winning_log = filter.log;
            }
            cursor = filter.prev.as_ref();
        }
        (winning_ret, winning_log)
    }

    /// Returns `true` if `candidate` is an ancestor of (or identical to) `self`
    /// (`kernel/seccomp.c` `is_ancestor`).
    pub fn has_ancestor(self: &Arc<Self>, candidate: &Arc<Self>) -> bool {
        let mut cursor: Option<&Arc<SeccompFilter>> = Some(self);
        while let Some(node) = cursor {
            if Arc::ptr_eq(node, candidate) {
                return true;
            }
            cursor = node.prev.as_ref();
        }
        false
    }
}

/// Signed 32-bit action precedence matching Linux v6.12
/// `#define ACTION_ONLY(ret) ((s32)((ret) & SECCOMP_RET_ACTION_FULL))`.
///
/// `SECCOMP_RET_KILL_PROCESS` (`0x8000_0000`) becomes `i32::MIN`, taking
/// highest precedence over `SECCOMP_RET_KILL_THREAD` (`0`), `TRAP`, `ERRNO`,
/// `TRACE`, `LOG`, and `ALLOW`.
pub const fn action_precedence(raw_ret: u32) -> i32 {
    (raw_ret & SECCOMP_RET_ACTION_FULL) as i32
}

/// Active seccomp mode of one thread (`struct seccomp::mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SeccompMode {
    Disabled = 0,
    Strict = 1,
    Filter = 2,
}

impl SeccompMode {
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Metadata carried on `SyscallOutcome::SeccompTrap` for `SECCOMP_RET_TRAP`
/// `SIGSYS` delivery (`siginfo_t` `SYS_SECCOMP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeccompTrap {
    pub call_addr: u64,
    pub syscall: i32,
    pub arch: u32,
    pub data: u16,
}

/// Evaluated action of a thread's seccomp policy for one syscall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompDecision {
    /// Proceed to normal syscall dispatch.
    Allow,
    /// Skip syscall and return `value` directly (either `0` for
    /// `SECCOMP_RET_ERRNO | 0`, or `-errno` for `ERRNO` / untraced `TRACE`).
    Return(u64),
    /// Skip syscall and deliver `SIGSYS` (`SYS_SECCOMP`) with `SeccompTrap`.
    Trap(SeccompTrap),
    /// Kill the calling thread with the given signal (`SIGKILL` for strict
    /// mode, `SIGSYS` for `SECCOMP_RET_KILL_THREAD`).
    KillThread(helios_unix::Signal),
    /// Kill the entire thread group with the given signal (`SIGSYS` for
    /// `SECCOMP_RET_KILL_PROCESS` or unknown filter return action).
    KillProcess(helios_unix::Signal),
}

#[derive(Clone, Debug)]
struct SeccompState {
    mode: SeccompMode,
    filter: Option<Arc<SeccompFilter>>,
}

/// Per-thread seccomp mode and immutable filter stack.
///
/// # Concurrency contract
///
/// - Fast-path queries read the lock-free `mode` atomic (`Acquire`).
/// - All mutations happen while holding the owning thread group's `ThreadGroup`
///   lock, followed by acquiring `state` (leaf lock) and publishing `mode`
///   (`Release`).
pub struct ThreadSeccomp {
    mode: AtomicU8,
    state: Mutex<SeccompState>,
}

impl ThreadSeccomp {
    pub fn disabled() -> Arc<Self> {
        Arc::new(Self {
            mode: AtomicU8::new(SeccompMode::Disabled as u8),
            state: Mutex::new(SeccompState {
                mode: SeccompMode::Disabled,
                filter: None,
            }),
        })
    }

    /// Clones this thread's current mode and `Arc`-shared filter chain for a
    /// `fork`/`clone` child.
    pub fn clone_for_child(&self) -> Arc<Self> {
        let guard = self.state.lock();
        let mode = guard.mode;
        let filter = guard.filter.clone();
        drop(guard);
        Arc::new(Self {
            mode: AtomicU8::new(mode as u8),
            state: Mutex::new(SeccompState { mode, filter }),
        })
    }

    /// Current seccomp mode (`SECCOMP_MODE_DISABLED / STRICT / FILTER`).
    pub fn mode(&self) -> SeccompMode {
        match self.mode.load(Ordering::Acquire) {
            1 => SeccompMode::Strict,
            2 => SeccompMode::Filter,
            _ => SeccompMode::Disabled,
        }
    }

    /// Lock-free check for whether seccomp is disabled on this thread.
    pub fn is_disabled(&self) -> bool {
        self.mode.load(Ordering::Acquire) == SeccompMode::Disabled as u8
    }

    /// Snapshots `(mode, filter)` under the leaf mutex.
    pub fn snapshot(&self) -> (SeccompMode, Option<Arc<SeccompFilter>>) {
        let guard = self.state.lock();
        (guard.mode, guard.filter.clone())
    }

    /// Transitions `Disabled -> Strict`. Returns `false` if already in another
    /// mode (cannot transition `Filter -> Strict`).
    pub(crate) fn set_strict_locked(&self) -> bool {
        let mut guard = self.state.lock();
        if guard.mode != SeccompMode::Disabled {
            return false;
        }
        guard.mode = SeccompMode::Strict;
        self.mode
            .store(SeccompMode::Strict as u8, Ordering::Release);
        true
    }

    /// Installs `new_filter` (setting mode to `Filter`). Caller must hold the
    /// owning `ThreadGroup` lock and have verified monotonicity/ancestry.
    pub(crate) fn install_filter_locked(&self, new_filter: Arc<SeccompFilter>) {
        let mut guard = self.state.lock();
        guard.mode = SeccompMode::Filter;
        guard.filter = Some(new_filter);
        self.mode
            .store(SeccompMode::Filter as u8, Ordering::Release);
    }

    /// Checks whether a sibling thread can be synchronized to a caller whose
    /// pre-attach filter head is `caller_prev` (`kernel/seccomp.c`
    /// `seccomp_can_sync_threads`).
    pub(crate) fn can_sync_from(&self, caller_prev: Option<&Arc<SeccompFilter>>) -> bool {
        let guard = self.state.lock();
        match guard.mode {
            SeccompMode::Disabled => true,
            SeccompMode::Strict => false,
            SeccompMode::Filter => match (&guard.filter, caller_prev) {
                (None, _) => true,
                (Some(sibling_head), Some(caller_head)) => caller_head.has_ancestor(sibling_head),
                (Some(_), None) => false,
            },
        }
    }

    /// Evaluates this thread's seccomp policy for a syscall.
    pub fn evaluate_syscall(
        &self,
        abi: Abi,
        number: u64,
        arguments: [u64; 6],
        instruction_pointer: u64,
        pid: u32,
        tid: u32,
    ) -> SeccompDecision {
        if self.is_disabled() {
            return SeccompDecision::Allow;
        }
        let (mode, filter) = self.snapshot();
        match mode {
            SeccompMode::Disabled => SeccompDecision::Allow,
            SeccompMode::Strict => {
                if is_strict_allowed(abi, number) {
                    SeccompDecision::Allow
                } else {
                    tracing::warn!(
                        target: "helios_linux::seccomp",
                        pid,
                        tid,
                        syscall = number as u32 as i32,
                        arch = abi.audit_arch(),
                        "seccomp strict mode violation"
                    );
                    SeccompDecision::KillThread(helios_unix::Signal::SIGKILL)
                }
            }
            SeccompMode::Filter => {
                let Some(head) = filter else {
                    return SeccompDecision::Allow;
                };
                let data = SeccompData::new(abi, number, arguments, instruction_pointer);
                let (raw_ret, filter_log) = head.evaluate_stack(&data);
                let action = raw_ret & SECCOMP_RET_ACTION_FULL;
                let ret_data = (raw_ret & SECCOMP_RET_DATA) as u16;
                let decision = match action {
                    SECCOMP_RET_ALLOW => SeccompDecision::Allow,
                    SECCOMP_RET_LOG => {
                        tracing::info!(
                            target: "helios_linux::seccomp",
                            pid,
                            tid,
                            syscall = data.nr,
                            arch = data.arch,
                            ip = data.instruction_pointer,
                            action = "log",
                            "seccomp filter logged syscall"
                        );
                        SeccompDecision::Allow
                    }
                    SECCOMP_RET_ERRNO => {
                        let clamped = ret_data.min(SECCOMP_MAX_ERRNO);
                        let value = if clamped == 0 {
                            0
                        } else {
                            u64::from(clamped).wrapping_neg()
                        };
                        SeccompDecision::Return(value)
                    }
                    SECCOMP_RET_TRACE | SECCOMP_RET_USER_NOTIF => {
                        // Without a ptrace tracer or user-notif listener, Linux
                        // v6.12 skips the syscall and returns `-ENOSYS`.
                        SeccompDecision::Return(38u64.wrapping_neg())
                    }
                    SECCOMP_RET_TRAP => SeccompDecision::Trap(SeccompTrap {
                        call_addr: data.instruction_pointer,
                        syscall: data.nr,
                        arch: data.arch,
                        data: ret_data,
                    }),
                    SECCOMP_RET_KILL_THREAD => {
                        SeccompDecision::KillThread(helios_unix::Signal::SIGSYS)
                    }
                    SECCOMP_RET_KILL_PROCESS => {
                        SeccompDecision::KillProcess(helios_unix::Signal::SIGSYS)
                    }
                    _ => {
                        // Unknown action falls through to `SECCOMP_RET_KILL_PROCESS`
                        // (`kernel/seccomp.c` `__seccomp_filter`).
                        SeccompDecision::KillProcess(helios_unix::Signal::SIGSYS)
                    }
                };
                if filter_log && action != SECCOMP_RET_ALLOW && action != SECCOMP_RET_LOG {
                    tracing::info!(
                        target: "helios_linux::seccomp",
                        pid,
                        tid,
                        syscall = data.nr,
                        arch = data.arch,
                        ip = data.instruction_pointer,
                        raw_ret,
                        "seccomp filter action (SECCOMP_FILTER_FLAG_LOG)"
                    );
                }
                decision
            }
        }
    }
}

/// Whether `number` is one of the four syscalls allowed in
/// `SECCOMP_MODE_STRICT` (`kernel/seccomp.c` `mode1_syscalls`): `read`,
/// `write`, `_exit`, and `rt_sigreturn`.
pub const fn is_strict_allowed(abi: Abi, number: u64) -> bool {
    match abi {
        // x86-64: read(0), write(1), rt_sigreturn(15), exit(60).
        Abi::X86_64 => matches!(number, 0 | 1 | 15 | 60),
        // AArch64: read(63), write(64), exit(93), rt_sigreturn(139).
        Abi::Aarch64 => matches!(number, 63 | 64 | 93 | 139),
    }
}

/// Whether `action` is supported by `SECCOMP_GET_ACTION_AVAIL`
/// (`kernel/seccomp.c` `seccomp_get_action_avail`).
pub const fn is_action_available(action: u32) -> bool {
    matches!(
        action,
        SECCOMP_RET_KILL_PROCESS
            | SECCOMP_RET_KILL_THREAD
            | SECCOMP_RET_TRAP
            | SECCOMP_RET_ERRNO
            | SECCOMP_RET_TRACE
            | SECCOMP_RET_LOG
            | SECCOMP_RET_ALLOW
    )
}

/// Decodes a 16-byte LP64 `struct sock_fprog` into `(len, filter_ptr)`.
pub fn decode_sock_fprog(raw: &[u8; SOCK_FPROG_SIZE]) -> (u16, u64) {
    let len = u16::from_le_bytes([raw[0], raw[1]]);
    let ptr = u64::from_le_bytes(raw[8..16].try_into().expect("8-byte slice"));
    (len, ptr)
}

/// Decodes a contiguous slice of `count` 8-byte `struct sock_filter` records.
pub fn decode_sock_filters(bytes: &[u8]) -> Vec<SockFilter> {
    bytes
        .as_chunks::<SOCK_FILTER_SIZE>()
        .0
        .iter()
        .map(|&chunk| SockFilter::from_le_bytes(chunk))
        .collect()
}
