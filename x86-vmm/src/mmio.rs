//! x86 MMIO instruction decoder for EPT-violation exits.
//!
//! Decodes memory-accessing instructions commonly used for MMIO in 16-bit real,
//! 32-bit protected, and 64-bit long mode (`MOV`, `MOVZX`, `MOVSX` including
//! `moffs` and immediate-store forms) without touching live processor state,
//! so the bare-metal `x86` hypervisor and host unit tests run the same decoder.

use helios_hal::hv::{IoAccess, IoWidth};

/// Guest execution operand/address mode for instruction decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeMode {
    /// 16-bit real or protected mode (`CS.L = 0, CS.D = 0`).
    Bits16,
    /// 32-bit protected or compatibility mode (`CS.L = 0, CS.D = 1`).
    Bits32,
    /// 64-bit long mode (`CS.L = 1, CS.D = 0`).
    Bits64,
}

/// Decoded MMIO instruction ready to report as `VmExit::Mmio` and complete via
/// [`DecodedMmio::apply_read`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedMmio {
    /// Instruction length in bytes to advance `RIP` on completion.
    pub instr_len: u8,
    /// Access direction, width, and write payload (for writes).
    pub access: IoAccess,
    /// Destination GPR index (`0..16`, Intel encoding) for reads.
    pub dest_reg: u8,
    /// Whether the destination is a high 8-bit sub-register (`AH/CH/DH/BH`,
    /// encoded as `reg = 4..8` without a REX prefix).
    pub high_byte_reg: bool,
    /// Width of the destination register write (`MOVZX`/`MOVSX` widen to this).
    pub dest_width: IoWidth,
    /// Whether a read sign-extends from `access` width to `dest_width`.
    pub sign_extend: bool,
}

impl DecodedMmio {
    /// Writes a completed MMIO read `value` into the guest general-purpose
    /// register file (`gprs[0..16]` in Intel encoding order).
    pub fn apply_read(&self, gprs: &mut [u64; 16], value: u64) {
        let IoAccess::Read { width } = self.access else {
            return;
        };
        let src_bits = width.bytes() * 8;
        let extended = if self.sign_extend {
            ((value << (64 - src_bits)) as i64 >> (64 - src_bits)) as u64
        } else {
            value & (u64::MAX >> (64 - src_bits))
        };
        if self.high_byte_reg {
            let reg = usize::from(self.dest_reg - 4);
            gprs[reg] = (gprs[reg] & !0xff00) | ((extended & 0xff) << 8);
            return;
        }
        let slot = &mut gprs[usize::from(self.dest_reg)];
        match self.dest_width {
            IoWidth::Byte => *slot = (*slot & !0xff) | (extended & 0xff),
            IoWidth::Word => *slot = (*slot & !0xffff) | (extended & 0xffff),
            // Intel SDM Vol. 1 §3.4.1.1: 32-bit GPR writes zero-extend to 64 bits.
            IoWidth::Dword => *slot = u64::from(extended as u32),
            IoWidth::Qword => *slot = extended,
        }
    }
}

/// Decodes one MMIO instruction from `bytes` (up to 15 instruction bytes fetched
/// at guest `CS:RIP`) using `gprs` to supply register write payloads.
///
/// Returns `None` if `bytes` is truncated or encodes an unsupported opcode.
pub fn decode_mmio(bytes: &[u8], mode: DecodeMode, gprs: &[u64; 16]) -> Option<DecodedMmio> {
    let mut cursor = 0usize;
    let mut op_size_override = false;
    let mut addr_size_override = false;
    let mut rex: Option<u8> = None;

    // 1. Legacy prefixes (Intel SDM Vol. 2A §2.1.1).
    while cursor < bytes.len() {
        match bytes[cursor] {
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0xf0 | 0xf2 | 0xf3 => cursor += 1,
            0x66 => {
                op_size_override = true;
                cursor += 1;
            }
            0x67 => {
                addr_size_override = true;
                cursor += 1;
            }
            _ => break,
        }
    }

    // 2. REX prefix (64-bit mode only, 0x40..=0x4F).
    if mode == DecodeMode::Bits64 && cursor < bytes.len() && (bytes[cursor] & 0xf0) == 0x40 {
        rex = Some(bytes[cursor]);
        cursor += 1;
    }

    let rex_w = rex.is_some_and(|r| r & 0x08 != 0);
    let rex_r = rex.is_some_and(|r| r & 0x04 != 0);
    let has_rex = rex.is_some();

    let op_width = effective_operand_width(mode, op_size_override, rex_w);
    let addr_bytes = effective_address_bytes(mode, addr_size_override);

    let opcode = *bytes.get(cursor)?;
    cursor += 1;

    match opcode {
        // MOV r/m8, r8 (write)
        0x88 => {
            let (reg, end) = parse_modrm(bytes, cursor, addr_bytes)?;
            let value = read_reg_value(gprs, reg, rex_r, has_rex, IoWidth::Byte);
            Some(DecodedMmio {
                instr_len: u8::try_from(end).ok()?,
                access: IoAccess::Write {
                    width: IoWidth::Byte,
                    value,
                },
                dest_reg: 0,
                high_byte_reg: false,
                dest_width: IoWidth::Byte,
                sign_extend: false,
            })
        }
        // MOV r/m{16,32,64}, r{16,32,64} (write)
        0x89 => {
            let (reg, end) = parse_modrm(bytes, cursor, addr_bytes)?;
            let value = read_reg_value(gprs, reg, rex_r, has_rex, op_width);
            Some(DecodedMmio {
                instr_len: u8::try_from(end).ok()?,
                access: IoAccess::Write {
                    width: op_width,
                    value,
                },
                dest_reg: 0,
                high_byte_reg: false,
                dest_width: op_width,
                sign_extend: false,
            })
        }
        // MOV r8, r/m8 (read)
        0x8a => {
            let (reg, end) = parse_modrm(bytes, cursor, addr_bytes)?;
            let (dest_reg, high_byte_reg) = decode_reg_target(reg, rex_r, has_rex, IoWidth::Byte);
            Some(DecodedMmio {
                instr_len: u8::try_from(end).ok()?,
                access: IoAccess::Read {
                    width: IoWidth::Byte,
                },
                dest_reg,
                high_byte_reg,
                dest_width: IoWidth::Byte,
                sign_extend: false,
            })
        }
        // MOV r{16,32,64}, r/m{16,32,64} (read)
        0x8b => {
            let (reg, end) = parse_modrm(bytes, cursor, addr_bytes)?;
            let (dest_reg, high_byte_reg) = decode_reg_target(reg, rex_r, has_rex, op_width);
            Some(DecodedMmio {
                instr_len: u8::try_from(end).ok()?,
                access: IoAccess::Read { width: op_width },
                dest_reg,
                high_byte_reg,
                dest_width: op_width,
                sign_extend: false,
            })
        }
        // MOV AL, moffs8 (read)
        0xa0 => {
            let end = cursor.checked_add(addr_bytes)?;
            if end > bytes.len() {
                return None;
            }
            Some(DecodedMmio {
                instr_len: u8::try_from(end).ok()?,
                access: IoAccess::Read {
                    width: IoWidth::Byte,
                },
                dest_reg: 0,
                high_byte_reg: false,
                dest_width: IoWidth::Byte,
                sign_extend: false,
            })
        }
        // MOV rAX, moffs{16,32,64} (read)
        0xa1 => {
            let end = cursor.checked_add(addr_bytes)?;
            if end > bytes.len() {
                return None;
            }
            Some(DecodedMmio {
                instr_len: u8::try_from(end).ok()?,
                access: IoAccess::Read { width: op_width },
                dest_reg: 0,
                high_byte_reg: false,
                dest_width: op_width,
                sign_extend: false,
            })
        }
        // MOV moffs8, AL (write)
        0xa2 => {
            let end = cursor.checked_add(addr_bytes)?;
            if end > bytes.len() {
                return None;
            }
            Some(DecodedMmio {
                instr_len: u8::try_from(end).ok()?,
                access: IoAccess::Write {
                    width: IoWidth::Byte,
                    value: gprs[0] & 0xff,
                },
                dest_reg: 0,
                high_byte_reg: false,
                dest_width: IoWidth::Byte,
                sign_extend: false,
            })
        }
        // MOV moffs{16,32,64}, rAX (write)
        0xa3 => {
            let end = cursor.checked_add(addr_bytes)?;
            if end > bytes.len() {
                return None;
            }
            let mask = u64::MAX >> (64 - op_width.bytes() * 8);
            Some(DecodedMmio {
                instr_len: u8::try_from(end).ok()?,
                access: IoAccess::Write {
                    width: op_width,
                    value: gprs[0] & mask,
                },
                dest_reg: 0,
                high_byte_reg: false,
                dest_width: op_width,
                sign_extend: false,
            })
        }
        // MOV r/m8, imm8 (write)
        0xc6 => {
            let (reg_ext, imm_pos) = parse_modrm(bytes, cursor, addr_bytes)?;
            if reg_ext != 0 {
                return None;
            }
            let imm = u64::from(*bytes.get(imm_pos)?);
            Some(DecodedMmio {
                instr_len: u8::try_from(imm_pos + 1).ok()?,
                access: IoAccess::Write {
                    width: IoWidth::Byte,
                    value: imm,
                },
                dest_reg: 0,
                high_byte_reg: false,
                dest_width: IoWidth::Byte,
                sign_extend: false,
            })
        }
        // MOV r/m{16,32,64}, imm{16,32} (write; 64-bit sign-extends imm32)
        0xc7 => {
            let (reg_ext, imm_pos) = parse_modrm(bytes, cursor, addr_bytes)?;
            if reg_ext != 0 {
                return None;
            }
            let (imm_len, value) = match op_width {
                IoWidth::Word => {
                    let raw = bytes.get(imm_pos..imm_pos + 2)?;
                    (2, u64::from(u16::from_le_bytes(raw.try_into().ok()?)))
                }
                IoWidth::Dword => {
                    let raw = bytes.get(imm_pos..imm_pos + 4)?;
                    (4, u64::from(u32::from_le_bytes(raw.try_into().ok()?)))
                }
                IoWidth::Qword => {
                    let raw = bytes.get(imm_pos..imm_pos + 4)?;
                    (
                        4,
                        i64::from(i32::from_le_bytes(raw.try_into().ok()?)) as u64,
                    )
                }
                IoWidth::Byte => unreachable!(),
            };
            Some(DecodedMmio {
                instr_len: u8::try_from(imm_pos + imm_len).ok()?,
                access: IoAccess::Write {
                    width: op_width,
                    value,
                },
                dest_reg: 0,
                high_byte_reg: false,
                dest_width: op_width,
                sign_extend: false,
            })
        }
        // Two-byte escape: MOVZX / MOVSX
        0x0f => {
            let op2 = *bytes.get(cursor)?;
            cursor += 1;
            let (src_width, sign_extend) = match op2 {
                0xb6 => (IoWidth::Byte, false),
                0xb7 => (IoWidth::Word, false),
                0xbe => (IoWidth::Byte, true),
                0xbf => (IoWidth::Word, true),
                _ => return None,
            };
            let (reg, end) = parse_modrm(bytes, cursor, addr_bytes)?;
            let (dest_reg, high_byte_reg) = decode_reg_target(reg, rex_r, has_rex, op_width);
            Some(DecodedMmio {
                instr_len: u8::try_from(end).ok()?,
                access: IoAccess::Read { width: src_width },
                dest_reg,
                high_byte_reg,
                dest_width: op_width,
                sign_extend,
            })
        }
        _ => None,
    }
}

fn effective_operand_width(mode: DecodeMode, op_override: bool, rex_w: bool) -> IoWidth {
    match mode {
        DecodeMode::Bits64 => {
            if rex_w {
                IoWidth::Qword
            } else if op_override {
                IoWidth::Word
            } else {
                IoWidth::Dword
            }
        }
        DecodeMode::Bits32 => {
            if op_override {
                IoWidth::Word
            } else {
                IoWidth::Dword
            }
        }
        DecodeMode::Bits16 => {
            if op_override {
                IoWidth::Dword
            } else {
                IoWidth::Word
            }
        }
    }
}

fn effective_address_bytes(mode: DecodeMode, addr_override: bool) -> usize {
    match mode {
        DecodeMode::Bits64 => {
            if addr_override {
                4
            } else {
                8
            }
        }
        DecodeMode::Bits32 => {
            if addr_override {
                2
            } else {
                4
            }
        }
        DecodeMode::Bits16 => {
            if addr_override {
                4
            } else {
                2
            }
        }
    }
}

fn decode_reg_target(reg: u8, rex_r: bool, has_rex: bool, width: IoWidth) -> (u8, bool) {
    if width == IoWidth::Byte && !has_rex && reg >= 4 {
        (reg, true)
    } else {
        (reg | if rex_r { 8 } else { 0 }, false)
    }
}

fn read_reg_value(gprs: &[u64; 16], reg: u8, rex_r: bool, has_rex: bool, width: IoWidth) -> u64 {
    let (index, high_byte) = decode_reg_target(reg, rex_r, has_rex, width);
    if high_byte {
        return (gprs[usize::from(index - 4)] >> 8) & 0xff;
    }
    let raw = gprs[usize::from(index)];
    let mask = u64::MAX >> (64 - width.bytes() * 8);
    raw & mask
}

/// Parses ModR/M (plus optional SIB and displacement) starting at `cursor`.
/// Returns `(reg_field_3bit, next_cursor)` and requires a memory operand
/// (`mod != 3`).
fn parse_modrm(bytes: &[u8], cursor: usize, addr_bytes: usize) -> Option<(u8, usize)> {
    let modrm = *bytes.get(cursor)?;
    let mut pos = cursor + 1;
    let mod_bits = modrm >> 6;
    let reg = (modrm >> 3) & 7;
    let rm = modrm & 7;
    if mod_bits == 3 {
        // Register-to-register instruction cannot fault on MMIO.
        return None;
    }
    if addr_bytes == 2 {
        // 16-bit addressing mode (Intel SDM Vol. 2A Table 2-1).
        let disp = match mod_bits {
            0 if rm == 6 => 2,
            0 => 0,
            1 => 1,
            2 => 2,
            _ => unreachable!(),
        };
        pos = pos.checked_add(disp)?;
    } else {
        // 32-bit or 64-bit addressing mode (Intel SDM Vol. 2A Table 2-2).
        let mut base = rm;
        if rm == 4 {
            let sib = *bytes.get(pos)?;
            pos += 1;
            base = sib & 7;
        }
        let disp = match mod_bits {
            0 if base == 5 => 4,
            0 => 0,
            1 => 1,
            2 => 4,
            _ => unreachable!(),
        };
        pos = pos.checked_add(disp)?;
    }
    if pos > bytes.len() {
        return None;
    }
    Some((reg, pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_64bit_mov_read_and_write_forms() {
        let mut gprs = [0u64; 16];
        gprs[0] = 0x1122_3344_5566_7788;
        gprs[9] = 0xdead_beef_cafe_babe;

        // `48 89 03`: mov [rbx], rax
        let wr64 = decode_mmio(&[0x48, 0x89, 0x03], DecodeMode::Bits64, &gprs).unwrap();
        assert_eq!(wr64.instr_len, 3);
        assert_eq!(
            wr64.access,
            IoAccess::Write {
                width: IoWidth::Qword,
                value: 0x1122_3344_5566_7788
            }
        );

        // `4c 89 4c 24 08`: mov [rsp+8], r9 (SIB + disp8)
        let wr_sib =
            decode_mmio(&[0x4c, 0x89, 0x4c, 0x24, 0x08], DecodeMode::Bits64, &gprs).unwrap();
        assert_eq!(wr_sib.instr_len, 5);
        assert_eq!(
            wr_sib.access,
            IoAccess::Write {
                width: IoWidth::Qword,
                value: 0xdead_beef_cafe_babe
            }
        );

        // `8b 03`: mov eax, [rbx] (32-bit read zero-extends RAX)
        let rd32 = decode_mmio(&[0x8b, 0x03], DecodeMode::Bits64, &gprs).unwrap();
        assert_eq!(rd32.instr_len, 2);
        assert_eq!(
            rd32.access,
            IoAccess::Read {
                width: IoWidth::Dword
            }
        );
        rd32.apply_read(&mut gprs, 0xffff_ffff_1234_5678);
        assert_eq!(gprs[0], 0x0000_0000_1234_5678);

        // `48 c7 03 fe ff ff ff`: mov qword ptr [rbx], -2
        let wr_imm64 = decode_mmio(
            &[0x48, 0xc7, 0x03, 0xfe, 0xff, 0xff, 0xff],
            DecodeMode::Bits64,
            &gprs,
        )
        .unwrap();
        assert_eq!(wr_imm64.instr_len, 7);
        assert_eq!(
            wr_imm64.access,
            IoAccess::Write {
                width: IoWidth::Qword,
                value: (-2i64) as u64
            }
        );
    }

    #[test]
    fn decode_movzx_movsx_high_byte_and_16bit_mode() {
        let mut gprs = [0u64; 16];
        gprs[0] = 0xaaaa_aaaa_aaaa_bbcc;

        // `88 23`: mov [rbx], ah (high byte of RAX = 0xbb)
        let wr_ah = decode_mmio(&[0x88, 0x23], DecodeMode::Bits64, &gprs).unwrap();
        assert_eq!(
            wr_ah.access,
            IoAccess::Write {
                width: IoWidth::Byte,
                value: 0xbb
            }
        );

        // `8a 23`: mov ah, [rbx]
        let rd_ah = decode_mmio(&[0x8a, 0x23], DecodeMode::Bits64, &gprs).unwrap();
        rd_ah.apply_read(&mut gprs, 0x42);
        assert_eq!(gprs[0], 0xaaaa_aaaa_aaaa_42cc);

        // `48 0f be 0b`: movsx rcx, byte ptr [rbx]
        let movsx = decode_mmio(&[0x48, 0x0f, 0xbe, 0x0b], DecodeMode::Bits64, &gprs).unwrap();
        assert_eq!(movsx.instr_len, 4);
        assert_eq!(
            movsx.access,
            IoAccess::Read {
                width: IoWidth::Byte
            }
        );
        movsx.apply_read(&mut gprs, 0x80);
        assert_eq!(gprs[1], (-128i64) as u64);

        // `0f b7 13`: movzx edx, word ptr [rbx]
        gprs[2] = u64::MAX;
        let movzx = decode_mmio(&[0x0f, 0xb7, 0x13], DecodeMode::Bits64, &gprs).unwrap();
        assert_eq!(movzx.instr_len, 3);
        movzx.apply_read(&mut gprs, 0x8001);
        assert_eq!(gprs[2], 0x8001);

        // 16-bit real mode: `89 06 34 12`: mov [0x1234], ax
        gprs[0] = 0x1234_5678;
        let real16 = decode_mmio(&[0x89, 0x06, 0x34, 0x12], DecodeMode::Bits16, &gprs).unwrap();
        assert_eq!(real16.instr_len, 4);
        assert_eq!(
            real16.access,
            IoAccess::Write {
                width: IoWidth::Word,
                value: 0x5678
            }
        );
    }
}
