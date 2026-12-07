//! Intel VT-x VM-exit decoding, guest linear-address translation, and emulated
//! instruction completion.

use core::arch::x86_64::{__cpuid, __cpuid_count};

use helios_hal::hv::{GuestAddress, HvError, IoAccess, IoWidth, VmExit};
use helios_hal::vmm::PageFlags;
use helios_x86_vmm::mmio::{DecodedMmio, decode_mmio};

use super::Space;
use super::registers::Registers;
use super::vmx::{
    CR0_CD, CR0_NW, CR0_PE, CR0_PG, CR4_OSXSAVE, CR4_PAE, CR4_VMXE, EFER_LMA, EFER_LME, EFER_NXE,
    EFER_SCE, IA32_EFER, IA32_PAT, RFLAGS_DF, VmxFeatures,
};

// --- Intel SDM Vol. 3C, Appendix C basic VM-exit reasons ---
pub(super) const EXIT_REASON_EXCEPTION_NMI: u32 = 0;
pub(super) const EXIT_REASON_EXTERNAL_INTERRUPT: u32 = 1;
pub(super) const EXIT_REASON_TRIPLE_FAULT: u32 = 2;
pub(super) const EXIT_REASON_INTERRUPT_WINDOW: u32 = 7;
pub(super) const EXIT_REASON_CPUID: u32 = 10;
pub(super) const EXIT_REASON_HLT: u32 = 12;
pub(super) const EXIT_REASON_INVD: u32 = 13;
pub(super) const EXIT_REASON_VMCALL: u32 = 18;
pub(super) const EXIT_REASON_VMCLEAR: u32 = 19;
pub(super) const EXIT_REASON_VMXON: u32 = 27;
pub(super) const EXIT_REASON_CR_ACCESS: u32 = 28;
pub(super) const EXIT_REASON_IO_INSTRUCTION: u32 = 30;
pub(super) const EXIT_REASON_MSR_READ: u32 = 31;
pub(super) const EXIT_REASON_MSR_WRITE: u32 = 32;
pub(super) const EXIT_REASON_EPT_VIOLATION: u32 = 48;
pub(super) const EXIT_REASON_EPT_MISCONFIG: u32 = 49;
pub(super) const EXIT_REASON_INVEPT: u32 = 50;
pub(super) const EXIT_REASON_PREEMPTION_TIMER: u32 = 52;
pub(super) const EXIT_REASON_INVVPID: u32 = 53;
pub(super) const EXIT_REASON_XSETBV: u32 = 55;

/// Hardware exception to inject into the guest on the next VM entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PendingException {
    pub(super) vector: u8,
    pub(super) error_code: Option<u32>,
}

impl PendingException {
    pub(super) const fn ud() -> Self {
        Self {
            vector: 6,
            error_code: None,
        }
    }

    pub(super) const fn gp(error_code: u32) -> Self {
        Self {
            vector: 13,
            error_code: Some(error_code),
        }
    }

    /// Encodes `VM_ENTRY_INTR_INFO_FIELD` (Intel SDM Vol. 3C, Table 25-17).
    pub(super) const fn entry_intr_info(self) -> u32 {
        let mut info = (1u32 << 31) | (3u32 << 8) | (self.vector as u32);
        if self.error_code.is_some() {
            info |= 1u32 << 11;
        }
        info
    }
}

/// Snapshot of VM-exit read-only VMCS fields captured immediately after VM exit.
#[derive(Clone, Copy, Debug)]
pub(super) struct RawExit {
    pub(super) reason: u32,
    pub(super) qualification: u64,
    pub(super) guest_physical: u64,
    pub(super) guest_linear: u64,
    pub(super) instruction_len: u32,
    pub(super) instruction_info: u32,
}

/// Pending emulated instruction awaiting `GuestVcpu::complete_exit`.
pub(super) enum Completion {
    IoPort {
        read: bool,
        width: IoWidth,
        instr_len: u64,
    },
    StringIoPort {
        is_in: bool,
        width: IoWidth,
        addr_bits: u8,
        is_rep: bool,
        linear: u64,
        instr_len: u64,
    },
    Mmio(DecodedMmio),
    Msr {
        read: bool,
        instr_len: u64,
    },
}

impl Completion {
    pub(super) fn apply(
        self,
        regs: &mut Registers,
        interruptibility: &mut u32,
        space: &Space,
        value: u64,
    ) -> Result<(), HvError> {
        match self {
            Self::IoPort {
                read,
                width,
                instr_len,
            } => {
                if read {
                    write_rax_io(&mut regs.gpr[0], width, value);
                }
                advance_rip(regs, interruptibility, instr_len);
                Ok(())
            }
            Self::StringIoPort {
                is_in,
                width,
                addr_bits,
                is_rep,
                linear,
                instr_len,
            } => {
                if is_in {
                    let bytes = value.to_le_bytes();
                    write_guest_linear_bytes(space, regs, linear, &bytes[..width.bytes()])
                        .ok_or(HvError::InvalidCompletion)?;
                }
                let step = width.bytes() as u64;
                let reg_index = if is_in { 7 } else { 6 }; // RDI for INS, RSI for OUTS
                let backwards = regs.rflags & RFLAGS_DF != 0;
                update_masked_reg(&mut regs.gpr[reg_index], addr_bits, |v| {
                    if backwards {
                        v.wrapping_sub(step)
                    } else {
                        v.wrapping_add(step)
                    }
                });
                let done = if is_rep {
                    let remaining =
                        update_masked_reg(&mut regs.gpr[1], addr_bits, |c| c.wrapping_sub(1));
                    remaining == 0
                } else {
                    true
                };
                if done {
                    advance_rip(regs, interruptibility, instr_len);
                }
                Ok(())
            }
            Self::Mmio(decoded) => {
                decoded.apply_read(&mut regs.gpr, value);
                advance_rip(regs, interruptibility, u64::from(decoded.instr_len));
                Ok(())
            }
            Self::Msr { read, instr_len } => {
                if read {
                    regs.gpr[0] = value & 0xffff_ffff;
                    regs.gpr[2] = value >> 32;
                }
                advance_rip(regs, interruptibility, instr_len);
                Ok(())
            }
        }
    }
}

/// Context passed into [`decode_exit`] from `Vcpu::enter`.
pub(super) struct ExitDecodeContext<'a> {
    pub(super) vcpu_id: u32,
    pub(super) tsc_hz: u64,
    pub(super) features: &'a VmxFeatures,
    pub(super) host_xcr0: u64,
    pub(super) space: &'a Space,
    pub(super) regs: &'a mut Registers,
    pub(super) guest_xcr0: &'a mut u64,
    pub(super) interruptibility: &'a mut u32,
    pub(super) pending_exception: &'a mut Option<PendingException>,
}

/// Decodes one VM exit into a `VmExit` and optional `Completion`.
pub(super) fn decode_exit(
    raw: RawExit,
    ctx: &mut ExitDecodeContext<'_>,
) -> Result<(VmExit, Option<Completion>), HvError> {
    // Bit 31 of VM_EXIT_REASON marks a VM-entry failure after guest-state checks.
    if raw.reason & (1 << 31) != 0 {
        return Err(HvError::EntryFailed {
            status: u64::from(raw.reason) | (raw.qualification << 32),
        });
    }
    let basic = raw.reason & 0xffff;
    match basic {
        EXIT_REASON_EXCEPTION_NMI
        | EXIT_REASON_EXTERNAL_INTERRUPT
        | EXIT_REASON_PREEMPTION_TIMER => Ok((VmExit::Preempted, None)),
        EXIT_REASON_TRIPLE_FAULT => Ok((VmExit::Shutdown, None)),
        EXIT_REASON_INTERRUPT_WINDOW => Ok((VmExit::IrqWindow, None)),
        EXIT_REASON_HLT => {
            advance_rip(
                ctx.regs,
                ctx.interruptibility,
                u64::from(raw.instruction_len),
            );
            Ok((VmExit::Halt, None))
        }
        EXIT_REASON_INVD => {
            advance_rip(
                ctx.regs,
                ctx.interruptibility,
                u64::from(raw.instruction_len),
            );
            Ok((VmExit::Preempted, None))
        }
        EXIT_REASON_VMCALL => {
            let number = ctx.regs.gpr[0];
            advance_rip(
                ctx.regs,
                ctx.interruptibility,
                u64::from(raw.instruction_len),
            );
            Ok((VmExit::Hypercall { number }, None))
        }
        EXIT_REASON_CPUID => {
            emulate_cpuid(ctx);
            advance_rip(
                ctx.regs,
                ctx.interruptibility,
                u64::from(raw.instruction_len),
            );
            Ok((VmExit::Preempted, None))
        }
        EXIT_REASON_XSETBV => {
            emulate_xsetbv(ctx, u64::from(raw.instruction_len));
            Ok((VmExit::Preempted, None))
        }
        EXIT_REASON_CR_ACCESS => {
            emulate_cr_access(ctx, raw.qualification, u64::from(raw.instruction_len));
            Ok((VmExit::Preempted, None))
        }
        EXIT_REASON_IO_INSTRUCTION => decode_io_exit(ctx, raw),
        EXIT_REASON_MSR_READ => decode_msr_read(ctx, u64::from(raw.instruction_len)),
        EXIT_REASON_MSR_WRITE => decode_msr_write(ctx, u64::from(raw.instruction_len)),
        EXIT_REASON_EPT_VIOLATION => decode_ept_violation(ctx, raw),
        EXIT_REASON_EPT_MISCONFIG => Err(HvError::EntryFailed {
            status: raw.guest_physical,
        }),
        EXIT_REASON_VMCLEAR..=EXIT_REASON_VMXON | EXIT_REASON_INVEPT | EXIT_REASON_INVVPID => {
            *ctx.pending_exception = Some(PendingException::ud());
            Ok((VmExit::Preempted, None))
        }
        _ => Err(HvError::EntryFailed {
            status: u64::from(raw.reason) | (raw.qualification << 32),
        }),
    }
}

fn decode_io_exit(
    ctx: &mut ExitDecodeContext<'_>,
    raw: RawExit,
) -> Result<(VmExit, Option<Completion>), HvError> {
    let qual = raw.qualification;
    let width = match qual & 7 {
        0 => IoWidth::Byte,
        1 => IoWidth::Word,
        3 => IoWidth::Dword,
        _ => {
            return Err(HvError::EntryFailed { status: qual });
        }
    };
    let is_in = qual & (1 << 3) != 0;
    let is_string = qual & (1 << 4) != 0;
    let is_rep = qual & (1 << 5) != 0;
    let port = ((qual >> 16) & 0xffff) as u16;
    let instr_len = u64::from(raw.instruction_len);

    if !is_string {
        let access = if is_in {
            IoAccess::Read { width }
        } else {
            let mask = u64::MAX >> (64 - width.bytes() * 8);
            IoAccess::Write {
                width,
                value: ctx.regs.gpr[0] & mask,
            }
        };
        return Ok((
            VmExit::IoPort { port, access },
            Some(Completion::IoPort {
                read: is_in,
                width,
                instr_len,
            }),
        ));
    }

    // String I/O (INS / OUTS): split into individual transfers per `hal::hv`.
    // Intel SDM Vol. 3C, Table 28-14: VM-exit instruction information bits
    // [9:7] report the effective address size (0=16, 1=32, 2=64).
    let addr_bits = match (raw.instruction_info >> 7) & 7 {
        0 => 16,
        1 => 32,
        2 => 64,
        _ => match ctx.regs.decode_mode() {
            helios_x86_vmm::mmio::DecodeMode::Bits16 => 16,
            helios_x86_vmm::mmio::DecodeMode::Bits32 => 32,
            helios_x86_vmm::mmio::DecodeMode::Bits64 => 64,
        },
    };
    if is_rep && read_masked_reg(ctx.regs.gpr[1], addr_bits) == 0 {
        advance_rip(ctx.regs, ctx.interruptibility, instr_len);
        return Ok((VmExit::Preempted, None));
    }

    let linear = raw.guest_linear;
    let access = if is_in {
        IoAccess::Read { width }
    } else {
        let mut buf = [0u8; 8];
        if !read_guest_linear_bytes(ctx.space, ctx.regs, linear, &mut buf[..width.bytes()]) {
            return Ok((
                VmExit::Stage2Fault {
                    address: GuestAddress(linear),
                    access: PageFlags::READ,
                },
                None,
            ));
        }
        IoAccess::Write {
            width,
            value: u64::from_le_bytes(buf),
        }
    };
    Ok((
        VmExit::IoPort { port, access },
        Some(Completion::StringIoPort {
            is_in,
            width,
            addr_bits,
            is_rep,
            linear,
            instr_len,
        }),
    ))
}

fn decode_msr_read(
    ctx: &mut ExitDecodeContext<'_>,
    instr_len: u64,
) -> Result<(VmExit, Option<Completion>), HvError> {
    let msr = ctx.regs.gpr[1] as u32;
    if msr == IA32_EFER {
        ctx.regs.gpr[0] = ctx.regs.efer & 0xffff_ffff;
        ctx.regs.gpr[2] = ctx.regs.efer >> 32;
        advance_rip(ctx.regs, ctx.interruptibility, instr_len);
        return Ok((VmExit::Preempted, None));
    }
    if msr == IA32_PAT {
        ctx.regs.gpr[0] = ctx.regs.pat & 0xffff_ffff;
        ctx.regs.gpr[2] = ctx.regs.pat >> 32;
        advance_rip(ctx.regs, ctx.interruptibility, instr_len);
        return Ok((VmExit::Preempted, None));
    }
    Ok((
        VmExit::Msr {
            register: msr,
            access: IoAccess::Read {
                width: IoWidth::Qword,
            },
        },
        Some(Completion::Msr {
            read: true,
            instr_len,
        }),
    ))
}

fn decode_msr_write(
    ctx: &mut ExitDecodeContext<'_>,
    instr_len: u64,
) -> Result<(VmExit, Option<Completion>), HvError> {
    let msr = ctx.regs.gpr[1] as u32;
    let value = (ctx.regs.gpr[0] & 0xffff_ffff) | ((ctx.regs.gpr[2] & 0xffff_ffff) << 32);
    if msr == IA32_EFER {
        let allowed = EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE;
        if value & !allowed != 0 {
            *ctx.pending_exception = Some(PendingException::gp(0));
            return Ok((VmExit::Preempted, None));
        }
        let mut next = value & !EFER_LMA;
        if (ctx.regs.cr0 & CR0_PG != 0) && (next & EFER_LME != 0) {
            next |= EFER_LMA;
        }
        ctx.regs.efer = next;
        advance_rip(ctx.regs, ctx.interruptibility, instr_len);
        return Ok((VmExit::Preempted, None));
    }
    if msr == IA32_PAT {
        // Validate each 8-bit PAT memory type (0,1,4,5,6,7 are architectural).
        let valid = (0..8).all(|i| matches!((value >> (i * 8)) & 0xff, 0 | 1 | 4 | 5 | 6 | 7));
        if !valid {
            *ctx.pending_exception = Some(PendingException::gp(0));
            return Ok((VmExit::Preempted, None));
        }
        ctx.regs.pat = value;
        advance_rip(ctx.regs, ctx.interruptibility, instr_len);
        return Ok((VmExit::Preempted, None));
    }
    Ok((
        VmExit::Msr {
            register: msr,
            access: IoAccess::Write {
                width: IoWidth::Qword,
                value,
            },
        },
        Some(Completion::Msr {
            read: false,
            instr_len,
        }),
    ))
}

fn decode_ept_violation(
    ctx: &mut ExitDecodeContext<'_>,
    raw: RawExit,
) -> Result<(VmExit, Option<Completion>), HvError> {
    let qual = raw.qualification;
    let address = GuestAddress(raw.guest_physical);
    let is_exec = qual & (1 << 2) != 0;
    let is_write = qual & (1 << 1) != 0;
    let is_final_access = qual & (1 << 8) != 0;
    let fault_access = if is_exec {
        PageFlags::EXECUTE
    } else if is_write {
        PageFlags::WRITE
    } else {
        PageFlags::READ
    };

    if !is_exec && is_final_access && !ctx.space.contains(address) {
        let ip_linear = if ctx.regs.is_ia32e() && (ctx.regs.cs.access_rights & (1 << 13) != 0) {
            ctx.regs.rip
        } else {
            ctx.regs.cs.base.wrapping_add(ctx.regs.rip)
        };
        let mut instr = [0u8; 15];
        let fetched = read_guest_linear_prefix(ctx.space, ctx.regs, ip_linear, &mut instr);
        if fetched > 0
            && let Some(decoded) =
                decode_mmio(&instr[..fetched], ctx.regs.decode_mode(), &ctx.regs.gpr)
        {
            return Ok((
                VmExit::Mmio {
                    address,
                    access: decoded.access,
                },
                Some(Completion::Mmio(decoded)),
            ));
        }
    }

    Ok((
        VmExit::Stage2Fault {
            address,
            access: fault_access,
        },
        None,
    ))
}

fn emulate_cpuid(ctx: &mut ExitDecodeContext<'_>) {
    let leaf = ctx.regs.gpr[0] as u32;
    let subleaf = ctx.regs.gpr[1] as u32;

    if leaf == 0x4000_0000 {
        // Hypervisor leaf: signature "HeliosHV\0\0\0\0"
        ctx.regs.gpr[0] = 0x4000_0000;
        ctx.regs.gpr[3] = u64::from(u32::from_le_bytes(*b"Heli"));
        ctx.regs.gpr[1] = u64::from(u32::from_le_bytes(*b"osHV"));
        ctx.regs.gpr[2] = 0;
        return;
    }

    // Suppress PMU (0x0a) and extended topology (0x0b, 0x1f) so the guest uses
    // the virtual initial APIC ID in leaf 1 EBX[31:24] instead of the host pCPU ID.
    if matches!(leaf, 0x0000_000a | 0x0000_000b | 0x0000_001f) {
        ctx.regs.gpr[0] = 0;
        ctx.regs.gpr[3] = 0;
        ctx.regs.gpr[1] = 0;
        ctx.regs.gpr[2] = 0;
        return;
    }

    // Advertise the host-calibrated TSC frequency via CPUID 0x15 / 0x16.
    if leaf == 0x0000_0015 && ctx.tsc_hz >= 1_000_000 {
        // Crystal clock 1 MHz -> crystal_khz = 1_000; 1_000 * (tsc_hz / 10_000)
        // fits in u32 up to 42 GHz, and tsc_hz = ecx * ebx / eax = 1_000_000 * ebx / 100.
        let tsc_10khz = u32::try_from(ctx.tsc_hz / 10_000).unwrap_or(u32::MAX);
        ctx.regs.gpr[0] = 100;
        ctx.regs.gpr[3] = u64::from(tsc_10khz);
        ctx.regs.gpr[1] = 1_000_000;
        ctx.regs.gpr[2] = 0;
        return;
    }
    if leaf == 0x0000_0016 && ctx.tsc_hz >= 1_000_000 {
        let tsc_mhz = u32::try_from(ctx.tsc_hz / 1_000_000).unwrap_or(u32::MAX);
        ctx.regs.gpr[0] = u64::from(tsc_mhz);
        ctx.regs.gpr[3] = u64::from(tsc_mhz);
        ctx.regs.gpr[1] = 100;
        ctx.regs.gpr[2] = 0;
        return;
    }

    let host_max_basic = __cpuid(0).eax;
    if leaf <= 0x16 && leaf > host_max_basic {
        ctx.regs.gpr[0] = 0;
        ctx.regs.gpr[3] = 0;
        ctx.regs.gpr[1] = 0;
        ctx.regs.gpr[2] = 0;
        return;
    }

    let mut res = __cpuid_count(leaf, subleaf);
    match leaf {
        0x0000_0000 => {
            if ctx.tsc_hz >= 1_000_000 {
                res.eax = res.eax.max(0x16);
            }
        }
        0x0000_0001 => {
            // Virtual initial APIC ID in EBX[31:24].
            res.ebx = (res.ebx & 0x00ff_ffff) | ((ctx.vcpu_id & 0xff) << 24);
            // Hide DTES64(2), MONITOR/MWAIT(3), DS-CPL(4), VMX(5), SMX(6),
            // EST(7), TM2(8), SDBG(11), xTPR(14), PDCM(15), DCA(18),
            // X2APIC(21), TSC-Deadline(24); advertise hypervisor(31) and
            // reflect guest CR4.OSXSAVE(27).
            res.ecx &= !((1 << 2)
                | (1 << 3)
                | (1 << 4)
                | (1 << 5)
                | (1 << 6)
                | (1 << 7)
                | (1 << 8)
                | (1 << 11)
                | (1 << 14)
                | (1 << 15)
                | (1 << 18)
                | (1 << 21)
                | (1 << 24)
                | (1 << 27));
            res.ecx |= 1 << 31;
            if ctx.regs.cr4 & CR4_OSXSAVE != 0 {
                res.ecx |= 1 << 27;
            }
            // Hide MCE(7), MTRR(12), MCA(14), DS(21), ACPI(22), HTT(28), TM(29), PBE(31).
            res.edx &= !((1 << 7)
                | (1 << 12)
                | (1 << 14)
                | (1 << 21)
                | (1 << 22)
                | (1 << 28)
                | (1 << 29)
                | (1 << 31));
        }
        0x0000_0007 if subleaf == 0 => {
            // Hide SGX(2), MPX(14), Intel PT(25), and INVPCID(10) if disabled.
            res.ebx &= !((1 << 2) | (1 << 14) | (1 << 25));
            if !ctx.features.enable_invpcid {
                res.ebx &= !(1 << 10);
            }
            // Hide PKU(3), OSPKE(4), CET_SS(7), and 5-level paging LA57(16).
            res.ecx &= !((1 << 3) | (1 << 4) | (1 << 7) | (1 << 16));
            // Hide CET_IBT(20), ARCH_CAPABILITIES(29), CORE_CAPABILITIES(30).
            res.edx &= !((1 << 20) | (1 << 29) | (1 << 30));
        }
        0x0000_000d if subleaf == 0 => {
            res.eax = ctx.host_xcr0 as u32;
            res.edx = (ctx.host_xcr0 >> 32) as u32;
            res.ebx = xsave_size_for_xcr0(*ctx.guest_xcr0);
            res.ecx = __cpuid_count(0x0d, 0).ecx;
        }
        0x0000_000d if subleaf == 1 => {
            // Clear XSAVES (bit 3) because ENABLE_XSAVES_XRSTORS stays clear.
            res.eax &= !(1 << 3);
            res.ecx = 0;
            res.edx = 0;
        }
        0x8000_0001 => {
            // Clear FFXSR(25), and RDTSCP(27) if disabled.
            res.edx &= !(1 << 25);
            if !ctx.features.enable_rdtscp {
                res.edx &= !(1 << 27);
            }
        }
        0x8000_0008 => {
            let host_phys = (res.eax & 0xff) as u8;
            let guest_phys = host_phys.min(ctx.features.guest_address_bits);
            res.eax = (res.eax & !0xff) | u32::from(guest_phys);
        }
        _ => {}
    }

    ctx.regs.gpr[0] = u64::from(res.eax);
    ctx.regs.gpr[3] = u64::from(res.ebx);
    ctx.regs.gpr[1] = u64::from(res.ecx);
    ctx.regs.gpr[2] = u64::from(res.edx);
}

fn xsave_size_for_xcr0(xcr0: u64) -> u32 {
    let mut size = 576u32;
    let max_basic = __cpuid(0).eax;
    if max_basic < 0x0d {
        return size;
    }
    for component in 2..63u32 {
        if xcr0 & (1u64 << component) != 0 {
            let sub = __cpuid_count(0x0d, component);
            size = size.max(sub.ebx.saturating_add(sub.eax));
        }
    }
    size
}

fn emulate_xsetbv(ctx: &mut ExitDecodeContext<'_>, instr_len: u64) {
    // CPL != 0 or CR4.OSXSAVE == 0
    if ctx.regs.cr4 & CR4_OSXSAVE == 0 {
        *ctx.pending_exception = Some(PendingException::ud());
        return;
    }
    if (ctx.regs.cs.selector & 3) != 0 || (ctx.regs.gpr[1] as u32) != 0 {
        *ctx.pending_exception = Some(PendingException::gp(0));
        return;
    }
    let new_xcr0 = (ctx.regs.gpr[0] & 0xffff_ffff) | ((ctx.regs.gpr[2] & 0xffff_ffff) << 32);
    const X87: u64 = 1 << 0;
    const SSE: u64 = 1 << 1;
    const AVX: u64 = 1 << 2;
    const AVX512: u64 = (1 << 5) | (1 << 6) | (1 << 7);
    let valid = (new_xcr0 & X87 != 0)
        && (new_xcr0 & !ctx.host_xcr0 == 0)
        && (new_xcr0 & AVX == 0 || new_xcr0 & SSE != 0)
        && (new_xcr0 & AVX512 == 0 || (new_xcr0 & AVX != 0 && new_xcr0 & AVX512 == AVX512));
    if !valid {
        *ctx.pending_exception = Some(PendingException::gp(0));
        return;
    }
    *ctx.guest_xcr0 = new_xcr0;
    advance_rip(ctx.regs, ctx.interruptibility, instr_len);
}

fn emulate_cr_access(ctx: &mut ExitDecodeContext<'_>, qual: u64, instr_len: u64) {
    let cr_num = (qual & 0xf) as u8;
    let access_type = ((qual >> 4) & 3) as u8;
    let gpr_index = ((qual >> 8) & 0xf) as usize;
    match (cr_num, access_type) {
        // MOV to CR0
        (0, 0) => {
            let val = ctx.regs.gpr[gpr_index];
            if val & CR0_PG != 0 && val & CR0_PE == 0 {
                *ctx.pending_exception = Some(PendingException::gp(0));
                return;
            }
            // Keep CD/NW cleared in hardware so guest cannot disable host caches.
            ctx.regs.cr0 = val & !(CR0_CD | CR0_NW);
            if ctx.regs.cr0 & CR0_PG != 0 && ctx.regs.efer & EFER_LME != 0 {
                ctx.regs.efer |= EFER_LMA;
            } else if ctx.regs.cr0 & CR0_PG == 0 {
                ctx.regs.efer &= !EFER_LMA;
            }
            advance_rip(ctx.regs, ctx.interruptibility, instr_len);
        }
        // CLTS
        (0, 2) => {
            ctx.regs.cr0 &= !(1 << 3);
            advance_rip(ctx.regs, ctx.interruptibility, instr_len);
        }
        // LMSW
        (0, 3) => {
            let src = (qual >> 16) & 0x0f;
            // LMSW modifies bits 3:0 and cannot clear PE once set.
            let pe = ctx.regs.cr0 & CR0_PE;
            ctx.regs.cr0 = (ctx.regs.cr0 & !0x0f) | src | pe;
            advance_rip(ctx.regs, ctx.interruptibility, instr_len);
        }
        // MOV to CR4
        (4, 0) => {
            let val = ctx.regs.gpr[gpr_index];
            let allowed = ctx.features.cr4_fixed1 & !CR4_VMXE;
            if val & !allowed != 0 {
                *ctx.pending_exception = Some(PendingException::gp(0));
                return;
            }
            ctx.regs.cr4 = val;
            advance_rip(ctx.regs, ctx.interruptibility, instr_len);
        }
        _ => {
            *ctx.pending_exception = Some(PendingException::gp(0));
        }
    }
}

fn advance_rip(regs: &mut Registers, interruptibility: &mut u32, len: u64) {
    regs.rip = regs.rip.wrapping_add(len);
    // Completing an instruction clears STI and MOV-SS shadow blocking (bits 1:0).
    *interruptibility &= !0x3;
}

fn write_rax_io(rax: &mut u64, width: IoWidth, value: u64) {
    match width {
        IoWidth::Byte => *rax = (*rax & !0xff) | (value & 0xff),
        IoWidth::Word => *rax = (*rax & !0xffff) | (value & 0xffff),
        IoWidth::Dword => *rax = u64::from(value as u32),
        IoWidth::Qword => *rax = value,
    }
}

fn read_masked_reg(reg: u64, addr_bits: u8) -> u64 {
    match addr_bits {
        16 => reg & 0xffff,
        32 => reg & 0xffff_ffff,
        _ => reg,
    }
}

fn update_masked_reg(reg: &mut u64, addr_bits: u8, f: impl FnOnce(u64) -> u64) -> u64 {
    match addr_bits {
        16 => {
            let next = f(*reg & 0xffff) & 0xffff;
            *reg = (*reg & !0xffff) | next;
            next
        }
        32 => {
            let next = f(*reg & 0xffff_ffff) & 0xffff_ffff;
            *reg = next;
            next
        }
        _ => {
            let next = f(*reg);
            *reg = next;
            next
        }
    }
}

/// Translates a guest linear address through guest Stage-1 paging (if `CR0.PG`
/// is set) into a guest physical address.
pub(super) fn translate_guest_linear(
    space: &Space,
    regs: &Registers,
    linear: u64,
) -> Option<GuestAddress> {
    if regs.cr0 & CR0_PG == 0 {
        return Some(GuestAddress(linear));
    }
    if regs.efer & EFER_LMA != 0 {
        // 64-bit 4-level paging
        let mut table = regs.cr3 & 0x000f_ffff_ffff_f000;
        for (shift, large_mask) in [
            (39_u32, None),
            (30_u32, Some(0x3fff_ffff_u64)),
            (21_u32, Some(0x001f_ffff_u64)),
        ] {
            let idx = (linear >> shift) & 0x1ff;
            let entry = space.read_guest_u64(GuestAddress(table + idx * 8))?;
            if entry & 1 == 0 {
                return None;
            }
            if let Some(mask) = large_mask
                && entry & (1 << 7) != 0
            {
                let base = entry & 0x000f_ffff_ffff_f000 & !mask;
                return Some(GuestAddress(base | (linear & mask)));
            }
            table = entry & 0x000f_ffff_ffff_f000;
        }
        let idx = (linear >> 12) & 0x1ff;
        let entry = space.read_guest_u64(GuestAddress(table + idx * 8))?;
        if entry & 1 == 0 {
            return None;
        }
        return Some(GuestAddress(
            (entry & 0x000f_ffff_ffff_f000) | (linear & 0xfff),
        ));
    }
    if regs.cr4 & CR4_PAE != 0 {
        // 32-bit PAE paging
        let lin32 = linear & 0xffff_ffff;
        let pdpt_idx = (lin32 >> 30) & 3;
        let pdpte = space.read_guest_u64(GuestAddress((regs.cr3 & 0xffff_ffe0) + pdpt_idx * 8))?;
        if pdpte & 1 == 0 {
            return None;
        }
        let pd_idx = (lin32 >> 21) & 0x1ff;
        let pde =
            space.read_guest_u64(GuestAddress((pdpte & 0x000f_ffff_ffff_f000) + pd_idx * 8))?;
        if pde & 1 == 0 {
            return None;
        }
        if pde & (1 << 7) != 0 {
            return Some(GuestAddress(
                (pde & 0x000f_ffff_ffe0_0000) | (lin32 & 0x001f_ffff),
            ));
        }
        let pt_idx = (lin32 >> 12) & 0x1ff;
        let pte = space.read_guest_u64(GuestAddress((pde & 0x000f_ffff_ffff_f000) + pt_idx * 8))?;
        if pte & 1 == 0 {
            return None;
        }
        return Some(GuestAddress(
            (pte & 0x000f_ffff_ffff_f000) | (lin32 & 0xfff),
        ));
    }
    // 32-bit non-PAE paging
    let lin32 = linear & 0xffff_ffff;
    let pd_idx = (lin32 >> 22) & 0x3ff;
    let pde = u64::from(space.read_guest_u32(GuestAddress((regs.cr3 & 0xffff_f000) + pd_idx * 4))?);
    if pde & 1 == 0 {
        return None;
    }
    if pde & (1 << 7) != 0 {
        return Some(GuestAddress((pde & 0xffc0_0000) | (lin32 & 0x003f_ffff)));
    }
    let pt_idx = (lin32 >> 12) & 0x3ff;
    let pte = u64::from(space.read_guest_u32(GuestAddress((pde & 0xffff_f000) + pt_idx * 4))?);
    if pte & 1 == 0 {
        return None;
    }
    Some(GuestAddress((pte & 0xffff_f000) | (lin32 & 0xfff)))
}

/// Reads up to `out.len()` contiguous guest linear bytes, stopping at the first
/// unmapped page (useful for fetching instructions near a page boundary).
fn read_guest_linear_prefix(space: &Space, regs: &Registers, linear: u64, out: &mut [u8]) -> usize {
    let mut read = 0usize;
    while read < out.len() {
        let addr = linear.wrapping_add(read as u64);
        let Some(gpa) = translate_guest_linear(space, regs, addr) else {
            break;
        };
        let Some(byte) = space.read_guest_u8(gpa) else {
            break;
        };
        out[read] = byte;
        read += 1;
    }
    read
}

fn read_guest_linear_bytes(space: &Space, regs: &Registers, linear: u64, out: &mut [u8]) -> bool {
    read_guest_linear_prefix(space, regs, linear, out) == out.len()
}

fn write_guest_linear_bytes(
    space: &Space,
    regs: &Registers,
    linear: u64,
    bytes: &[u8],
) -> Option<()> {
    for (i, &byte) in bytes.iter().enumerate() {
        let addr = linear.wrapping_add(i as u64);
        let gpa = translate_guest_linear(space, regs, addr)?;
        space.write_guest_u8(gpa, byte)?;
    }
    Some(())
}
