//! Detached x86-64 guest architectural state, register snapshots, and XSAVE
//! isolation buffers.

use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use core::ptr::NonNull;

use helios_hal::hv::{GuestRegisters, HvError, RegisterId};

use super::vmx::{
    CR0_PE, CR0_PG, CR4_PAE, EFER_LMA, EFER_LME, IA32_CSTAR, IA32_EFER, IA32_FS_BASE, IA32_GS_BASE,
    IA32_KERNEL_GS_BASE, IA32_LSTAR, IA32_PAT, IA32_SFMASK, IA32_STAR, IA32_SYSENTER_CS,
    IA32_SYSENTER_EIP, IA32_SYSENTER_ESP, IA32_TSC_AUX, RFLAGS_RESERVED1,
};

/// Architectural `IA32_PAT` reset value (Intel SDM Vol. 3A §12.12.2).
pub(super) const DEFAULT_IA32_PAT: u64 = 0x0007_0406_0007_0406;
/// Architectural `DR7` reset value (bit 10 reserved-1).
pub(super) const DEFAULT_DR7: u64 = 0x0400;
/// Architectural `IA32_APIC_BASE` reset value (BSP | global enable | 0xfee0_0000).
pub(super) const DEFAULT_IA32_APIC_BASE: u64 = 0xfee0_0900;
pub(super) const IA32_APIC_BASE: u32 = 0x0000_001b;

/// General-purpose register save area shared directly with `enter.S`.
///
/// Indexed in Intel instruction-encoding order (Intel SDM Vol. 2, Table 2-2):
/// 0 RAX, 1 RCX, 2 RDX, 3 RBX, 4 RSP (synced via VMCS `GUEST_RSP`), 5 RBP,
/// 6 RSI, 7 RDI, 8..15 R8..R15.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub(super) struct GuestGprs {
    pub(super) regs: [u64; 16],
}

/// One x86 segment descriptor cache entry in VMCS format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub selector: u16,
    pub base: u64,
    pub limit: u32,
    pub access_rights: u32,
}

impl Segment {
    pub const fn unusable() -> Self {
        Self {
            selector: 0,
            base: 0,
            limit: 0,
            access_rights: 1 << 16,
        }
    }

    pub const fn real_code() -> Self {
        // Present, S=1, DPL=0, Code/Read/Accessed (0xb), 16-bit, byte granularity.
        Self {
            selector: 0,
            base: 0,
            limit: 0xffff,
            access_rights: 0x009b,
        }
    }

    pub const fn real_data() -> Self {
        // Present, S=1, DPL=0, Data/Write/Accessed (0x3), 16-bit, byte granularity.
        Self {
            selector: 0,
            base: 0,
            limit: 0xffff,
            access_rights: 0x0093,
        }
    }

    pub const fn flat_code_32() -> Self {
        // Present, S=1, DPL=0, Code/Read/Accessed (0xb), D=1, L=0, G=1.
        Self {
            selector: 0x08,
            base: 0,
            limit: 0xffff_ffff,
            access_rights: 0xc09b,
        }
    }

    pub const fn flat_code_64() -> Self {
        // Present, S=1, DPL=0, Code/Read/Accessed (0xb), D=0, L=1, G=1.
        Self {
            selector: 0x08,
            base: 0,
            limit: 0xffff_ffff,
            access_rights: 0xa09b,
        }
    }

    pub const fn flat_data() -> Self {
        // Present, S=1, DPL=0, Data/Write/Accessed (0x3), D/B=1, G=1.
        Self {
            selector: 0x10,
            base: 0,
            limit: 0xffff_ffff,
            access_rights: 0xc093,
        }
    }

    pub const fn busy_tss() -> Self {
        // Present, S=0, DPL=0, 32/64-bit busy TSS (Type=0xb), byte granularity.
        Self {
            selector: 0x18,
            base: 0,
            limit: 0xffff,
            access_rights: 0x008b,
        }
    }
}

/// GDTR / IDTR descriptor table register.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DescriptorTable {
    pub base: u64,
    pub limit: u32,
}

/// Detached x86-64 architectural register snapshot.
#[derive(Clone, Copy, Debug)]
pub struct Registers {
    pub gpr: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub dr7: u64,
    pub efer: u64,
    pub star: u64,
    pub lstar: u64,
    pub cstar: u64,
    pub sfmask: u64,
    pub kernel_gs_base: u64,
    pub sysenter_cs: u32,
    pub sysenter_esp: u64,
    pub sysenter_eip: u64,
    pub pat: u64,
    pub tsc_aux: u64,
    pub apic_base: u64,
    pub cs: Segment,
    pub ds: Segment,
    pub es: Segment,
    pub fs: Segment,
    pub gs: Segment,
    pub ss: Segment,
    pub tr: Segment,
    pub ldtr: Segment,
    pub gdtr: DescriptorTable,
    pub idtr: DescriptorTable,
    /// True once caller explicitly configures segment descriptors, suppressing
    /// automatic mode-based segment synthesis when `CR0`/`EFER` change through
    /// `GuestRegisters::write`.
    pub explicit_segments: bool,
}

impl Default for Registers {
    fn default() -> Self {
        // Architectural 16-bit real-mode reset baseline (Unrestricted Guest):
        // CR0 has ET (bit 4) + NE (bit 5), RFLAGS has reserved bit 1 set.
        Self {
            gpr: [0; 16],
            rip: 0,
            rflags: RFLAGS_RESERVED1,
            cr0: 0x30,
            cr2: 0,
            cr3: 0,
            cr4: 0,
            cr8: 0,
            dr7: DEFAULT_DR7,
            efer: 0,
            star: 0,
            lstar: 0,
            cstar: 0,
            sfmask: 0,
            kernel_gs_base: 0,
            sysenter_cs: 0,
            sysenter_esp: 0,
            sysenter_eip: 0,
            pat: DEFAULT_IA32_PAT,
            tsc_aux: 0,
            apic_base: DEFAULT_IA32_APIC_BASE,
            cs: Segment::real_code(),
            ds: Segment::real_data(),
            es: Segment::real_data(),
            fs: Segment::real_data(),
            gs: Segment::real_data(),
            ss: Segment::real_data(),
            tr: Segment::busy_tss(),
            ldtr: Segment::unusable(),
            gdtr: DescriptorTable {
                base: 0,
                limit: 0xffff,
            },
            idtr: DescriptorTable {
                base: 0,
                limit: 0xffff,
            },
            explicit_segments: false,
        }
    }
}

impl Registers {
    /// Returns a 64-bit flat long-mode initial snapshot suitable for direct
    /// 64-bit guest entry with `cr3` pointing to a 4-level guest PML4.
    #[cfg(helios_hv_self_test)]
    pub(super) fn long_mode(rip: u64, rsp: u64, cr3: u64) -> Self {
        Self {
            gpr: [0, 0, 0, 0, rsp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            rip,
            rflags: RFLAGS_RESERVED1,
            cr0: CR0_PE | CR0_PG | 0x32,
            cr3,
            cr4: CR4_PAE,
            efer: EFER_LME | EFER_LMA,
            cs: Segment::flat_code_64(),
            ds: Segment::flat_data(),
            es: Segment::flat_data(),
            fs: Segment::flat_data(),
            gs: Segment::flat_data(),
            ss: Segment::flat_data(),
            tr: Segment::busy_tss(),
            ldtr: Segment::unusable(),
            explicit_segments: true,
            ..Self::default()
        }
    }

    /// Normalizes mode-dependent state (`EFER.LMA`, `RFLAGS` bit 1, and default
    /// segments when `explicit_segments == false`) and validates architectural
    /// invariants before publishing into the vCPU.
    pub(super) fn normalize_and_validate(&mut self, host_cr4_allowed: u64) -> Result<(), HvError> {
        // RFLAGS reserved high bits must be zero; bit 1 is architecturally 1.
        if self.rflags & !0x003f_7fd7 != 0 {
            return Err(HvError::InvalidRegister);
        }
        self.rflags |= RFLAGS_RESERVED1;

        if self.cr8 > 0x0f {
            return Err(HvError::InvalidRegister);
        }
        // Reject guest attempts to enable CR4 bits unsupported by this host
        // (ignoring VMXE, which is virtualized as clear for the guest).
        if self.cr4 & !(host_cr4_allowed & !super::vmx::CR4_VMXE) != 0 {
            return Err(HvError::InvalidRegister);
        }
        // Paging with PE=0 is architecturally illegal.
        if self.cr0 & CR0_PG != 0 && self.cr0 & CR0_PE == 0 {
            return Err(HvError::InvalidRegister);
        }

        let ia32e = (self.cr0 & CR0_PG != 0) && (self.efer & EFER_LME != 0);
        if ia32e {
            if self.cr4 & CR4_PAE == 0 {
                return Err(HvError::InvalidRegister);
            }
            self.efer |= EFER_LMA;
        } else {
            self.efer &= !EFER_LMA;
        }

        if !self.explicit_segments {
            let fs_base = self.fs.base;
            let gs_base = self.gs.base;
            if ia32e {
                self.cs = Segment::flat_code_64();
                self.ds = Segment::flat_data();
                self.es = Segment::flat_data();
                self.ss = Segment::flat_data();
                self.fs = Segment {
                    base: fs_base,
                    ..Segment::flat_data()
                };
                self.gs = Segment {
                    base: gs_base,
                    ..Segment::flat_data()
                };
            } else if self.cr0 & CR0_PE != 0 {
                self.cs = Segment::flat_code_32();
                self.ds = Segment::flat_data();
                self.es = Segment::flat_data();
                self.ss = Segment::flat_data();
                self.fs = Segment::flat_data();
                self.gs = Segment::flat_data();
            } else {
                let cs_sel = self.cs.selector;
                self.cs = Segment {
                    selector: cs_sel,
                    base: u64::from(cs_sel) << 4,
                    ..Segment::real_code()
                };
                self.ds = Segment::real_data();
                self.es = Segment::real_data();
                self.ss = Segment::real_data();
                self.fs = Segment::real_data();
                self.gs = Segment::real_data();
            }
            self.tr = Segment::busy_tss();
            self.ldtr = Segment::unusable();
        }
        Ok(())
    }

    pub(super) fn is_ia32e(&self) -> bool {
        (self.cr0 & CR0_PG != 0) && (self.efer & EFER_LME != 0)
    }

    pub(super) fn decode_mode(&self) -> helios_x86_vmm::mmio::DecodeMode {
        if self.is_ia32e() && (self.cs.access_rights & (1 << 13) != 0) {
            helios_x86_vmm::mmio::DecodeMode::Bits64
        } else if self.cs.access_rights & (1 << 14) != 0 {
            helios_x86_vmm::mmio::DecodeMode::Bits32
        } else {
            helios_x86_vmm::mmio::DecodeMode::Bits16
        }
    }
}

impl GuestRegisters for Registers {
    fn read(&self, register: RegisterId) -> Result<u64, HvError> {
        match register {
            RegisterId::X86Gpr(index) => self
                .gpr
                .get(usize::from(index))
                .copied()
                .ok_or(HvError::InvalidRegister),
            RegisterId::X86Rip => Ok(self.rip),
            RegisterId::X86Rflags => Ok(self.rflags),
            RegisterId::X86Cs => Ok(u64::from(self.cs.selector)),
            RegisterId::X86Control(0) => Ok(self.cr0),
            RegisterId::X86Control(2) => Ok(self.cr2),
            RegisterId::X86Control(3) => Ok(self.cr3),
            RegisterId::X86Control(4) => Ok(self.cr4),
            RegisterId::X86Control(8) => Ok(self.cr8),
            RegisterId::X86Msr(IA32_EFER) => Ok(self.efer),
            RegisterId::X86Msr(IA32_STAR) => Ok(self.star),
            RegisterId::X86Msr(IA32_LSTAR) => Ok(self.lstar),
            RegisterId::X86Msr(IA32_CSTAR) => Ok(self.cstar),
            RegisterId::X86Msr(IA32_SFMASK) => Ok(self.sfmask),
            RegisterId::X86Msr(IA32_FS_BASE) => Ok(self.fs.base),
            RegisterId::X86Msr(IA32_GS_BASE) => Ok(self.gs.base),
            RegisterId::X86Msr(IA32_KERNEL_GS_BASE) => Ok(self.kernel_gs_base),
            RegisterId::X86Msr(IA32_SYSENTER_CS) => Ok(u64::from(self.sysenter_cs)),
            RegisterId::X86Msr(IA32_SYSENTER_ESP) => Ok(self.sysenter_esp),
            RegisterId::X86Msr(IA32_SYSENTER_EIP) => Ok(self.sysenter_eip),
            RegisterId::X86Msr(IA32_PAT) => Ok(self.pat),
            RegisterId::X86Msr(IA32_TSC_AUX) => Ok(self.tsc_aux),
            RegisterId::X86Msr(IA32_APIC_BASE) => Ok(self.apic_base),
            RegisterId::X86Control(_)
            | RegisterId::X86Msr(_)
            | RegisterId::Aarch64X(_)
            | RegisterId::Aarch64Sp
            | RegisterId::Aarch64Pc
            | RegisterId::Aarch64Pstate => Err(HvError::InvalidRegister),
        }
    }

    fn write(&mut self, register: RegisterId, value: u64) -> Result<(), HvError> {
        match register {
            RegisterId::X86Gpr(index) => {
                let slot = self
                    .gpr
                    .get_mut(usize::from(index))
                    .ok_or(HvError::InvalidRegister)?;
                *slot = value;
            }
            RegisterId::X86Rip => self.rip = value,
            RegisterId::X86Rflags => self.rflags = value,
            RegisterId::X86Cs => {
                let sel = u16::try_from(value).map_err(|_| HvError::InvalidRegister)?;
                self.cs.selector = sel;
                if self.cr0 & CR0_PE == 0 {
                    self.cs.base = u64::from(sel) << 4;
                }
            }
            RegisterId::X86Control(0) => self.cr0 = value,
            RegisterId::X86Control(2) => self.cr2 = value,
            RegisterId::X86Control(3) => self.cr3 = value,
            RegisterId::X86Control(4) => self.cr4 = value,
            RegisterId::X86Control(8) => self.cr8 = value,
            RegisterId::X86Msr(IA32_EFER) => self.efer = value,
            RegisterId::X86Msr(IA32_STAR) => self.star = value,
            RegisterId::X86Msr(IA32_LSTAR) => self.lstar = value,
            RegisterId::X86Msr(IA32_CSTAR) => self.cstar = value,
            RegisterId::X86Msr(IA32_SFMASK) => self.sfmask = value,
            RegisterId::X86Msr(IA32_FS_BASE) => self.fs.base = value,
            RegisterId::X86Msr(IA32_GS_BASE) => self.gs.base = value,
            RegisterId::X86Msr(IA32_KERNEL_GS_BASE) => self.kernel_gs_base = value,
            RegisterId::X86Msr(IA32_SYSENTER_CS) => self.sysenter_cs = value as u32,
            RegisterId::X86Msr(IA32_SYSENTER_ESP) => self.sysenter_esp = value,
            RegisterId::X86Msr(IA32_SYSENTER_EIP) => self.sysenter_eip = value,
            RegisterId::X86Msr(IA32_PAT) => self.pat = value,
            RegisterId::X86Msr(IA32_TSC_AUX) => self.tsc_aux = value,
            RegisterId::X86Msr(IA32_APIC_BASE) => self.apic_base = value,
            RegisterId::X86Control(_)
            | RegisterId::X86Msr(_)
            | RegisterId::Aarch64X(_)
            | RegisterId::Aarch64Sp
            | RegisterId::Aarch64Pc
            | RegisterId::Aarch64Pstate => return Err(HvError::InvalidRegister),
        }
        Ok(())
    }
}

/// 64-byte-aligned XSAVE/XRSTOR state buffer owned by one vCPU.
pub(super) struct XstateBuffer {
    ptr: NonNull<u8>,
    layout: Layout,
}

// SAFETY: uniquely owned by one vCPU; never shared concurrently.
unsafe impl Send for XstateBuffer {}

impl XstateBuffer {
    const XSAVE_ALIGNMENT: usize = 64;
    const XSAVE_HEADER_OFFSET: usize = 512;
    const XSAVE_HEADER_BYTES: usize = 64;

    pub(super) fn alloc(size: usize) -> Result<Self, HvError> {
        let aligned = (size.max(Self::XSAVE_HEADER_OFFSET + Self::XSAVE_HEADER_BYTES)
            + Self::XSAVE_ALIGNMENT
            - 1)
            & !(Self::XSAVE_ALIGNMENT - 1);
        let layout = Layout::from_size_align(aligned, Self::XSAVE_ALIGNMENT)
            .map_err(|_| HvError::OutOfMemory)?;
        // SAFETY: `layout` has non-zero size and 64-byte alignment.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).ok_or(HvError::OutOfMemory)?;
        Ok(Self { ptr, layout })
    }

    /// Initializes the buffer to architectural x87/SSE reset defaults
    /// (`FCW = 0x037f`, `MXCSR = 0x1f80`, `MXCSR_MASK = mxcsr_mask`).
    pub(super) fn reset_architectural(&mut self, mxcsr_mask: u32) {
        const FCW_OFFSET: usize = 0;
        const MXCSR_OFFSET: usize = 24;
        const MXCSR_MASK_OFFSET: usize = 28;
        const DEFAULT_FCW: u16 = 0x037f;
        const DEFAULT_MXCSR: u32 = 0x1f80;
        let len = self.layout.size();
        // SAFETY: `self.ptr` uniquely owns `len` bytes.
        let bytes = unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), len) };
        bytes.fill(0);
        bytes[FCW_OFFSET..FCW_OFFSET + 2].copy_from_slice(&DEFAULT_FCW.to_le_bytes());
        bytes[MXCSR_OFFSET..MXCSR_OFFSET + 4].copy_from_slice(&DEFAULT_MXCSR.to_le_bytes());
        bytes[MXCSR_MASK_OFFSET..MXCSR_MASK_OFFSET + 4].copy_from_slice(&mxcsr_mask.to_le_bytes());
    }

    pub(super) fn zero_header(&mut self) {
        let header = self.ptr.as_ptr().wrapping_add(Self::XSAVE_HEADER_OFFSET);
        // SAFETY: buffer is at least 576 bytes and uniquely owned by `self`.
        unsafe {
            core::ptr::write_bytes(header, 0, Self::XSAVE_HEADER_BYTES);
        }
    }

    pub(super) fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    pub(super) fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }
}

impl Drop for XstateBuffer {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `self.layout` in `XstateBuffer::alloc`.
        unsafe {
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}
