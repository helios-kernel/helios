//! Intel VT-x (VMX) capability probing, control-field computation, and
//! instruction wrappers (Intel SDM Vol. 3C, Ch. 24–31 & Appendix A).

use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::fmt;
use core::ptr::NonNull;

use helios_hal::hv::HvError;
use helios_hal::pmm::PhysFrame;
use x86::msr::{rdmsr, wrmsr};

// --- Architectural MSRs ---
pub(super) const IA32_FEATURE_CONTROL: u32 = 0x0000_003a;
pub(super) const IA32_SYSENTER_CS: u32 = 0x0000_0174;
pub(super) const IA32_SYSENTER_ESP: u32 = 0x0000_0175;
pub(super) const IA32_SYSENTER_EIP: u32 = 0x0000_0176;
pub(super) const IA32_PAT: u32 = 0x0000_0277;
pub(super) const IA32_VMX_BASIC: u32 = 0x0000_0480;
pub(super) const IA32_VMX_PINBASED_CTLS: u32 = 0x0000_0481;
pub(super) const IA32_VMX_PROCBASED_CTLS: u32 = 0x0000_0482;
pub(super) const IA32_VMX_EXIT_CTLS: u32 = 0x0000_0483;
pub(super) const IA32_VMX_ENTRY_CTLS: u32 = 0x0000_0484;
pub(super) const IA32_VMX_MISC: u32 = 0x0000_0485;
pub(super) const IA32_VMX_CR0_FIXED0: u32 = 0x0000_0486;
pub(super) const IA32_VMX_CR0_FIXED1: u32 = 0x0000_0487;
pub(super) const IA32_VMX_CR4_FIXED0: u32 = 0x0000_0488;
pub(super) const IA32_VMX_CR4_FIXED1: u32 = 0x0000_0489;
pub(super) const IA32_VMX_PROCBASED_CTLS2: u32 = 0x0000_048b;
pub(super) const IA32_VMX_EPT_VPID_CAP: u32 = 0x0000_048c;
pub(super) const IA32_VMX_TRUE_PINBASED_CTLS: u32 = 0x0000_048d;
pub(super) const IA32_VMX_TRUE_PROCBASED_CTLS: u32 = 0x0000_048e;
pub(super) const IA32_VMX_TRUE_EXIT_CTLS: u32 = 0x0000_048f;
pub(super) const IA32_VMX_TRUE_ENTRY_CTLS: u32 = 0x0000_0490;
pub(super) const IA32_EFER: u32 = 0xc000_0080;
pub(super) const IA32_STAR: u32 = 0xc000_0081;
pub(super) const IA32_LSTAR: u32 = 0xc000_0082;
pub(super) const IA32_CSTAR: u32 = 0xc000_0083;
pub(super) const IA32_SFMASK: u32 = 0xc000_0084;
pub(super) const IA32_FS_BASE: u32 = 0xc000_0100;
pub(super) const IA32_GS_BASE: u32 = 0xc000_0101;
pub(super) const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;
pub(super) const IA32_TSC_AUX: u32 = 0xc000_0103;

// --- IA32_FEATURE_CONTROL bits ---
const FEATURE_CONTROL_LOCK: u64 = 1 << 0;
const FEATURE_CONTROL_VMX_OUTSIDE_SMX: u64 = 1 << 2;

// --- Pin-based VM-execution controls (Intel SDM Vol. 3C, Table 25-5) ---
pub(super) const PIN_EXTERNAL_INTERRUPT_EXITING: u32 = 1 << 0;
pub(super) const PIN_NMI_EXITING: u32 = 1 << 3;
pub(super) const PIN_ACTIVATE_PREEMPTION_TIMER: u32 = 1 << 6;

// --- Primary processor-based VM-execution controls (Table 25-6) ---
pub(super) const PROC_INTERRUPT_WINDOW_EXITING: u32 = 1 << 2;
pub(super) const PROC_HLT_EXITING: u32 = 1 << 7;
pub(super) const PROC_CR3_LOAD_EXITING: u32 = 1 << 15;
pub(super) const PROC_CR3_STORE_EXITING: u32 = 1 << 16;
pub(super) const PROC_UNCONDITIONAL_IO_EXITING: u32 = 1 << 24;
pub(super) const PROC_USE_MSR_BITMAPS: u32 = 1 << 28;
pub(super) const PROC_ACTIVATE_SECONDARY_CONTROLS: u32 = 1 << 31;

// --- Secondary processor-based VM-execution controls (Table 25-7) ---
pub(super) const PROC2_ENABLE_EPT: u32 = 1 << 1;
pub(super) const PROC2_ENABLE_RDTSCP: u32 = 1 << 3;
pub(super) const PROC2_ENABLE_VPID: u32 = 1 << 5;
pub(super) const PROC2_UNRESTRICTED_GUEST: u32 = 1 << 7;
pub(super) const PROC2_ENABLE_INVPCID: u32 = 1 << 12;

// --- VM-exit controls (Table 25-11) ---
pub(super) const EXIT_HOST_ADDRESS_SPACE_SIZE: u32 = 1 << 9;
pub(super) const EXIT_ACK_INTERRUPT_ON_EXIT: u32 = 1 << 15;
pub(super) const EXIT_SAVE_IA32_PAT: u32 = 1 << 18;
pub(super) const EXIT_LOAD_IA32_PAT: u32 = 1 << 19;
pub(super) const EXIT_SAVE_IA32_EFER: u32 = 1 << 20;
pub(super) const EXIT_LOAD_IA32_EFER: u32 = 1 << 21;

// --- VM-entry controls (Table 25-13) ---
pub(super) const ENTRY_IA32E_MODE_GUEST: u32 = 1 << 9;
pub(super) const ENTRY_LOAD_IA32_PAT: u32 = 1 << 14;
pub(super) const ENTRY_LOAD_IA32_EFER: u32 = 1 << 15;

// --- IA32_VMX_EPT_VPID_CAP bits (Appendix A.10) ---
const EPT_CAP_EXECUTE_ONLY: u64 = 1 << 0;
const EPT_CAP_PAGE_WALK_4: u64 = 1 << 6;
const EPT_CAP_MEMORY_TYPE_WB: u64 = 1 << 14;
const EPT_CAP_INVEPT: u64 = 1 << 20;
const EPT_CAP_INVEPT_SINGLE_CONTEXT: u64 = 1 << 25;
const EPT_CAP_INVEPT_ALL_CONTEXT: u64 = 1 << 26;
const EPT_CAP_INVVPID: u64 = 1 << 32;
const EPT_CAP_INVVPID_SINGLE_CONTEXT: u64 = 1 << 41;
const EPT_CAP_INVVPID_ALL_CONTEXT: u64 = 1 << 42;

// --- Control register / EFER bits ---
pub(super) const CR0_PE: u64 = 1 << 0;
pub(super) const CR0_NW: u64 = 1 << 29;
pub(super) const CR0_CD: u64 = 1 << 30;
pub(super) const CR0_PG: u64 = 1 << 31;
pub(super) const CR4_PAE: u64 = 1 << 5;
pub(super) const CR4_VMXE: u64 = 1 << 13;
pub(super) const CR4_OSXSAVE: u64 = 1 << 18;
pub(super) const EFER_SCE: u64 = 1 << 0;
pub(super) const EFER_LME: u64 = 1 << 8;
pub(super) const EFER_LMA: u64 = 1 << 10;
pub(super) const EFER_NXE: u64 = 1 << 11;
pub(super) const RFLAGS_RESERVED1: u64 = 1 << 1;
pub(super) const RFLAGS_IF: u64 = 1 << 9;
pub(super) const RFLAGS_DF: u64 = 1 << 10;

// --- VMCS field encodings (Intel SDM Vol. 3C, Appendix B) ---
pub(super) mod field {
    // 16-bit control
    pub(in crate::hv) const VIRTUAL_PROCESSOR_ID: u64 = 0x0000;
    // 16-bit guest-state
    pub(in crate::hv) const GUEST_ES_SELECTOR: u64 = 0x0800;
    pub(in crate::hv) const GUEST_CS_SELECTOR: u64 = 0x0802;
    pub(in crate::hv) const GUEST_SS_SELECTOR: u64 = 0x0804;
    pub(in crate::hv) const GUEST_DS_SELECTOR: u64 = 0x0806;
    pub(in crate::hv) const GUEST_FS_SELECTOR: u64 = 0x0808;
    pub(in crate::hv) const GUEST_GS_SELECTOR: u64 = 0x080a;
    pub(in crate::hv) const GUEST_LDTR_SELECTOR: u64 = 0x080c;
    pub(in crate::hv) const GUEST_TR_SELECTOR: u64 = 0x080e;
    // 16-bit host-state
    pub(in crate::hv) const HOST_ES_SELECTOR: u64 = 0x0c00;
    pub(in crate::hv) const HOST_CS_SELECTOR: u64 = 0x0c02;
    pub(in crate::hv) const HOST_SS_SELECTOR: u64 = 0x0c04;
    pub(in crate::hv) const HOST_DS_SELECTOR: u64 = 0x0c06;
    pub(in crate::hv) const HOST_FS_SELECTOR: u64 = 0x0c08;
    pub(in crate::hv) const HOST_GS_SELECTOR: u64 = 0x0c0a;
    pub(in crate::hv) const HOST_TR_SELECTOR: u64 = 0x0c0c;
    // 64-bit control
    pub(in crate::hv) const MSR_BITMAP: u64 = 0x2004;
    pub(in crate::hv) const EPT_POINTER: u64 = 0x201a;
    // 64-bit read-only data
    pub(in crate::hv) const GUEST_PHYSICAL_ADDRESS: u64 = 0x2400;
    // 64-bit guest-state
    pub(in crate::hv) const VMCS_LINK_POINTER: u64 = 0x2800;
    pub(in crate::hv) const GUEST_IA32_DEBUGCTL: u64 = 0x2802;
    pub(in crate::hv) const GUEST_IA32_PAT: u64 = 0x2804;
    pub(in crate::hv) const GUEST_IA32_EFER: u64 = 0x2806;
    pub(in crate::hv) const GUEST_PDPTR0: u64 = 0x280a;
    pub(in crate::hv) const GUEST_PDPTR1: u64 = 0x280c;
    pub(in crate::hv) const GUEST_PDPTR2: u64 = 0x280e;
    pub(in crate::hv) const GUEST_PDPTR3: u64 = 0x2810;
    // 64-bit host-state
    pub(in crate::hv) const HOST_IA32_PAT: u64 = 0x2c00;
    pub(in crate::hv) const HOST_IA32_EFER: u64 = 0x2c02;
    // 32-bit control
    pub(in crate::hv) const PIN_BASED_VM_EXEC_CONTROL: u64 = 0x4000;
    pub(in crate::hv) const CPU_BASED_VM_EXEC_CONTROL: u64 = 0x4002;
    pub(in crate::hv) const EXCEPTION_BITMAP: u64 = 0x4004;
    pub(in crate::hv) const PAGE_FAULT_ERROR_CODE_MASK: u64 = 0x4006;
    pub(in crate::hv) const PAGE_FAULT_ERROR_CODE_MATCH: u64 = 0x4008;
    pub(in crate::hv) const CR3_TARGET_COUNT: u64 = 0x400a;
    pub(in crate::hv) const VM_EXIT_CONTROLS: u64 = 0x400c;
    pub(in crate::hv) const VM_EXIT_MSR_STORE_COUNT: u64 = 0x400e;
    pub(in crate::hv) const VM_EXIT_MSR_LOAD_COUNT: u64 = 0x4010;
    pub(in crate::hv) const VM_ENTRY_CONTROLS: u64 = 0x4012;
    pub(in crate::hv) const VM_ENTRY_MSR_LOAD_COUNT: u64 = 0x4014;
    pub(in crate::hv) const VM_ENTRY_INTR_INFO_FIELD: u64 = 0x4016;
    pub(in crate::hv) const VM_ENTRY_EXCEPTION_ERROR_CODE: u64 = 0x4018;
    pub(in crate::hv) const VM_ENTRY_INSTRUCTION_LEN: u64 = 0x401a;
    pub(in crate::hv) const SECONDARY_VM_EXEC_CONTROL: u64 = 0x401e;
    // 32-bit read-only data
    pub(in crate::hv) const VM_INSTRUCTION_ERROR: u64 = 0x4400;
    pub(in crate::hv) const VM_EXIT_REASON: u64 = 0x4402;
    pub(in crate::hv) const IDT_VECTORING_INFO_FIELD: u64 = 0x4408;
    pub(in crate::hv) const IDT_VECTORING_ERROR_CODE: u64 = 0x440a;
    pub(in crate::hv) const VM_EXIT_INSTRUCTION_LEN: u64 = 0x440c;
    pub(in crate::hv) const VM_EXIT_INSTRUCTION_INFO: u64 = 0x440e;
    // 32-bit guest-state
    pub(in crate::hv) const GUEST_ES_LIMIT: u64 = 0x4800;
    pub(in crate::hv) const GUEST_CS_LIMIT: u64 = 0x4802;
    pub(in crate::hv) const GUEST_SS_LIMIT: u64 = 0x4804;
    pub(in crate::hv) const GUEST_DS_LIMIT: u64 = 0x4806;
    pub(in crate::hv) const GUEST_FS_LIMIT: u64 = 0x4808;
    pub(in crate::hv) const GUEST_GS_LIMIT: u64 = 0x480a;
    pub(in crate::hv) const GUEST_LDTR_LIMIT: u64 = 0x480c;
    pub(in crate::hv) const GUEST_TR_LIMIT: u64 = 0x480e;
    pub(in crate::hv) const GUEST_GDTR_LIMIT: u64 = 0x4810;
    pub(in crate::hv) const GUEST_IDTR_LIMIT: u64 = 0x4812;
    pub(in crate::hv) const GUEST_ES_AR_BYTES: u64 = 0x4814;
    pub(in crate::hv) const GUEST_CS_AR_BYTES: u64 = 0x4816;
    pub(in crate::hv) const GUEST_SS_AR_BYTES: u64 = 0x4818;
    pub(in crate::hv) const GUEST_DS_AR_BYTES: u64 = 0x481a;
    pub(in crate::hv) const GUEST_FS_AR_BYTES: u64 = 0x481c;
    pub(in crate::hv) const GUEST_GS_AR_BYTES: u64 = 0x481e;
    pub(in crate::hv) const GUEST_LDTR_AR_BYTES: u64 = 0x4820;
    pub(in crate::hv) const GUEST_TR_AR_BYTES: u64 = 0x4822;
    pub(in crate::hv) const GUEST_INTERRUPTIBILITY_INFO: u64 = 0x4824;
    pub(in crate::hv) const GUEST_ACTIVITY_STATE: u64 = 0x4826;
    pub(in crate::hv) const GUEST_SYSENTER_CS: u64 = 0x482a;
    pub(in crate::hv) const VMX_PREEMPTION_TIMER_VALUE: u64 = 0x482e;
    // 32-bit host-state
    pub(in crate::hv) const HOST_IA32_SYSENTER_CS: u64 = 0x4c00;
    // Natural-width control
    pub(in crate::hv) const CR0_GUEST_HOST_MASK: u64 = 0x6000;
    pub(in crate::hv) const CR4_GUEST_HOST_MASK: u64 = 0x6002;
    pub(in crate::hv) const CR0_READ_SHADOW: u64 = 0x6004;
    pub(in crate::hv) const CR4_READ_SHADOW: u64 = 0x6006;
    // Natural-width read-only data
    pub(in crate::hv) const EXIT_QUALIFICATION: u64 = 0x6400;
    pub(in crate::hv) const GUEST_LINEAR_ADDRESS: u64 = 0x640a;
    // Natural-width guest-state
    pub(in crate::hv) const GUEST_CR0: u64 = 0x6800;
    pub(in crate::hv) const GUEST_CR3: u64 = 0x6802;
    pub(in crate::hv) const GUEST_CR4: u64 = 0x6804;
    pub(in crate::hv) const GUEST_ES_BASE: u64 = 0x6806;
    pub(in crate::hv) const GUEST_CS_BASE: u64 = 0x6808;
    pub(in crate::hv) const GUEST_SS_BASE: u64 = 0x680a;
    pub(in crate::hv) const GUEST_DS_BASE: u64 = 0x680c;
    pub(in crate::hv) const GUEST_FS_BASE: u64 = 0x680e;
    pub(in crate::hv) const GUEST_GS_BASE: u64 = 0x6810;
    pub(in crate::hv) const GUEST_LDTR_BASE: u64 = 0x6812;
    pub(in crate::hv) const GUEST_TR_BASE: u64 = 0x6814;
    pub(in crate::hv) const GUEST_GDTR_BASE: u64 = 0x6816;
    pub(in crate::hv) const GUEST_IDTR_BASE: u64 = 0x6818;
    pub(in crate::hv) const GUEST_DR7: u64 = 0x681a;
    pub(in crate::hv) const GUEST_RSP: u64 = 0x681c;
    pub(in crate::hv) const GUEST_RIP: u64 = 0x681e;
    pub(in crate::hv) const GUEST_RFLAGS: u64 = 0x6820;
    pub(in crate::hv) const GUEST_PENDING_DBG_EXCEPTIONS: u64 = 0x6822;
    pub(in crate::hv) const GUEST_SYSENTER_ESP: u64 = 0x6824;
    pub(in crate::hv) const GUEST_SYSENTER_EIP: u64 = 0x6826;
    // Natural-width host-state
    pub(in crate::hv) const HOST_CR0: u64 = 0x6c00;
    pub(in crate::hv) const HOST_CR3: u64 = 0x6c02;
    pub(in crate::hv) const HOST_CR4: u64 = 0x6c04;
    pub(in crate::hv) const HOST_FS_BASE: u64 = 0x6c06;
    pub(in crate::hv) const HOST_GS_BASE: u64 = 0x6c08;
    pub(in crate::hv) const HOST_TR_BASE: u64 = 0x6c0a;
    pub(in crate::hv) const HOST_GDTR_BASE: u64 = 0x6c0c;
    pub(in crate::hv) const HOST_IDTR_BASE: u64 = 0x6c0e;
    pub(in crate::hv) const HOST_IA32_SYSENTER_ESP: u64 = 0x6c10;
    pub(in crate::hv) const HOST_IA32_SYSENTER_EIP: u64 = 0x6c12;
}

/// Reason Intel VT-x discovery refused hardware virtualization on this machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VmxUnavailable {
    NoCpuSupport,
    DisabledByFirmware,
    UnsupportedVmcsFormat,
    IncompatibleControlRegisters,
    MissingPinControls,
    MissingProcControls,
    MissingSecondaryControls,
    MissingExitControls,
    MissingEntryControls,
    MissingEptCapabilities,
}

impl fmt::Display for VmxUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCpuSupport => f.write_str("CPUID.01H:ECX.VMX is not set"),
            Self::DisabledByFirmware => {
                f.write_str("IA32_FEATURE_CONTROL locked with VMX outside SMX disabled")
            }
            Self::UnsupportedVmcsFormat => {
                f.write_str("IA32_VMX_BASIC reports unsupported VMCS size, memory type, or width")
            }
            Self::IncompatibleControlRegisters => {
                f.write_str("host CR0/CR4 conflicts with IA32_VMX_CR{0,4}_FIXED{0,1}")
            }
            Self::MissingPinControls => f.write_str(
                "required pin-based VMX controls (external IRQ/NMI/preemption timer) missing",
            ),
            Self::MissingProcControls => {
                f.write_str("required primary processor-based VMX controls missing")
            }
            Self::MissingSecondaryControls => {
                f.write_str("required secondary VMX controls (EPT, unrestricted guest) missing")
            }
            Self::MissingExitControls => {
                f.write_str("required VM-exit controls (64-bit host, EFER save/load) missing")
            }
            Self::MissingEntryControls => {
                f.write_str("required VM-entry controls (IA-32e guest, EFER load) missing")
            }
            Self::MissingEptCapabilities => f.write_str(
                "required IA32_VMX_EPT_VPID_CAP features (4-level EPT, WB, INVEPT) missing",
            ),
        }
    }
}

/// Probed Intel VT-x hardware capabilities and precomputed VMCS control values.
#[derive(Clone, Copy, Debug)]
pub(super) struct VmxFeatures {
    pub(super) revision_id: u32,
    pub(super) guest_address_bits: u8,
    pub(super) preemption_timer_shift: u8,
    pub(super) cr0_fixed0: u64,
    pub(super) cr0_fixed1: u64,
    pub(super) cr4_fixed0: u64,
    pub(super) cr4_fixed1: u64,
    pub(super) pin_controls: u32,
    pub(super) proc_controls_base: u32,
    pub(super) proc_controls2: u32,
    pub(super) exit_controls: u32,
    pub(super) entry_controls_base: u32,
    pub(super) execute_only_ept: bool,
    pub(super) invept_single_context: bool,
    pub(super) invept_all_context: bool,
    pub(super) enable_vpid: bool,
    pub(super) invvpid_single_context: bool,
    pub(super) invvpid_all_context: bool,
    pub(super) enable_rdtscp: bool,
    pub(super) enable_invpcid: bool,
    pub(super) switch_pat: bool,
}

impl VmxFeatures {
    /// Probes CPUID and VMX capability MSRs on the executing processor without
    /// enabling `CR4.VMXE` or executing `VMXON`.
    pub(super) fn probe() -> Result<Self, VmxUnavailable> {
        let leaf1 = __cpuid(1);
        if leaf1.ecx & (1 << 5) == 0 {
            return Err(VmxUnavailable::NoCpuSupport);
        }

        // SAFETY: CPUID.01H:ECX[5] (VMX) is set, so `IA32_FEATURE_CONTROL`
        // exists on this processor.
        let feat_ctl = unsafe { rdmsr(IA32_FEATURE_CONTROL) };
        if feat_ctl & FEATURE_CONTROL_LOCK != 0 && feat_ctl & FEATURE_CONTROL_VMX_OUTSIDE_SMX == 0 {
            return Err(VmxUnavailable::DisabledByFirmware);
        }

        // SAFETY: VMX is supported; reading `IA32_VMX_BASIC` has no side effects.
        let basic = unsafe { rdmsr(IA32_VMX_BASIC) };
        let revision_id = (basic & 0x7fff_ffff) as u32;
        let vmcs_bytes = ((basic >> 32) & 0x1fff) as usize;
        let addr_width_32bit = (basic & (1 << 48)) != 0;
        let mem_type = (basic >> 50) & 0xf;
        let true_ctls = (basic & (1 << 55)) != 0;
        if vmcs_bytes == 0 || vmcs_bytes > PhysFrame::SIZE || addr_width_32bit || mem_type != 6 {
            return Err(VmxUnavailable::UnsupportedVmcsFormat);
        }

        // SAFETY: VMX is supported; reading `IA32_VMX_CR{0,4}_FIXED{0,1}` has no
        // side effects.
        let cr0_fixed0 = unsafe { rdmsr(IA32_VMX_CR0_FIXED0) };
        // SAFETY: VMX is supported; reading `IA32_VMX_CR0_FIXED1` has no side effects.
        let cr0_fixed1 = unsafe { rdmsr(IA32_VMX_CR0_FIXED1) };
        // SAFETY: VMX is supported; reading `IA32_VMX_CR4_FIXED0` has no side effects.
        let cr4_fixed0 = unsafe { rdmsr(IA32_VMX_CR4_FIXED0) };
        // SAFETY: VMX is supported; reading `IA32_VMX_CR4_FIXED1` has no side effects.
        let cr4_fixed1 = unsafe { rdmsr(IA32_VMX_CR4_FIXED1) };

        let host_cr0 = read_cr0();
        let host_cr4 = read_cr4();
        if (host_cr0 & !cr0_fixed1) != 0 || (host_cr4 & !cr4_fixed1) != 0 {
            return Err(VmxUnavailable::IncompatibleControlRegisters);
        }

        let pin_msr = if true_ctls {
            IA32_VMX_TRUE_PINBASED_CTLS
        } else {
            IA32_VMX_PINBASED_CTLS
        };
        let proc_msr = if true_ctls {
            IA32_VMX_TRUE_PROCBASED_CTLS
        } else {
            IA32_VMX_PROCBASED_CTLS
        };
        let exit_msr = if true_ctls {
            IA32_VMX_TRUE_EXIT_CTLS
        } else {
            IA32_VMX_EXIT_CTLS
        };
        let entry_msr = if true_ctls {
            IA32_VMX_TRUE_ENTRY_CTLS
        } else {
            IA32_VMX_ENTRY_CTLS
        };

        // SAFETY: VMX is supported; reading pin-based controls MSR has no side effects.
        let pin_caps = unsafe { rdmsr(pin_msr) };
        let pin_required =
            PIN_EXTERNAL_INTERRUPT_EXITING | PIN_NMI_EXITING | PIN_ACTIVATE_PREEMPTION_TIMER;
        let pin_controls = adjust_controls(pin_required, pin_required, 0, pin_caps)
            .ok_or(VmxUnavailable::MissingPinControls)?;

        // SAFETY: VMX is supported; reading proc-based controls MSR has no side effects.
        let proc_caps = unsafe { rdmsr(proc_msr) };
        // Verify interrupt-window exiting is allowed to be set dynamically, and
        // CR3 load/store exiting can remain clear.
        let proc_allowed1 = (proc_caps >> 32) as u32;
        if proc_allowed1 & PROC_INTERRUPT_WINDOW_EXITING == 0 {
            return Err(VmxUnavailable::MissingProcControls);
        }
        let proc_required = PROC_HLT_EXITING
            | PROC_UNCONDITIONAL_IO_EXITING
            | PROC_USE_MSR_BITMAPS
            | PROC_ACTIVATE_SECONDARY_CONTROLS;
        let proc_forbid = PROC_CR3_LOAD_EXITING | PROC_CR3_STORE_EXITING;
        let proc_controls_base =
            adjust_controls(proc_required, proc_required, proc_forbid, proc_caps)
                .ok_or(VmxUnavailable::MissingProcControls)?;

        // SAFETY: `PROC_ACTIVATE_SECONDARY_CONTROLS` is allowed above, so
        // `IA32_VMX_PROCBASED_CTLS2` exists on this processor.
        let proc2_caps = unsafe { rdmsr(IA32_VMX_PROCBASED_CTLS2) };
        let proc2_allowed1 = (proc2_caps >> 32) as u32;

        // SAFETY: `PROC2_ENABLE_EPT` is checked next; `IA32_VMX_EPT_VPID_CAP`
        // exists whenever EPT or VPID is advertised in `IA32_VMX_PROCBASED_CTLS2`.
        if proc2_allowed1 & (PROC2_ENABLE_EPT | PROC2_UNRESTRICTED_GUEST)
            != (PROC2_ENABLE_EPT | PROC2_UNRESTRICTED_GUEST)
        {
            return Err(VmxUnavailable::MissingSecondaryControls);
        }
        // SAFETY: EPT is advertised in `IA32_VMX_PROCBASED_CTLS2`, so
        // `IA32_VMX_EPT_VPID_CAP` exists on this processor.
        let ept_vpid_cap = unsafe { rdmsr(IA32_VMX_EPT_VPID_CAP) };
        let invept_single_context = ept_vpid_cap & EPT_CAP_INVEPT_SINGLE_CONTEXT != 0;
        let invept_all_context = ept_vpid_cap & EPT_CAP_INVEPT_ALL_CONTEXT != 0;
        if ept_vpid_cap & (EPT_CAP_PAGE_WALK_4 | EPT_CAP_MEMORY_TYPE_WB | EPT_CAP_INVEPT)
            != (EPT_CAP_PAGE_WALK_4 | EPT_CAP_MEMORY_TYPE_WB | EPT_CAP_INVEPT)
            || (!invept_single_context && !invept_all_context)
        {
            return Err(VmxUnavailable::MissingEptCapabilities);
        }
        let execute_only_ept = ept_vpid_cap & EPT_CAP_EXECUTE_ONLY != 0;

        let invvpid_single_context = ept_vpid_cap & EPT_CAP_INVVPID_SINGLE_CONTEXT != 0;
        let invvpid_all_context = ept_vpid_cap & EPT_CAP_INVVPID_ALL_CONTEXT != 0;
        let enable_vpid = (proc2_allowed1 & PROC2_ENABLE_VPID != 0)
            && (ept_vpid_cap & EPT_CAP_INVVPID != 0)
            && (invvpid_single_context || invvpid_all_context);

        let max_ext = __cpuid(0x8000_0000).eax;
        let host_has_rdtscp = max_ext >= 0x8000_0001 && (__cpuid(0x8000_0001).edx & (1 << 27) != 0);
        let enable_rdtscp = host_has_rdtscp && (proc2_allowed1 & PROC2_ENABLE_RDTSCP != 0);

        let max_basic = __cpuid(0).eax;
        let host_has_invpcid = max_basic >= 7 && (__cpuid_count(7, 0).ebx & (1 << 10) != 0);
        let enable_invpcid = host_has_invpcid && (proc2_allowed1 & PROC2_ENABLE_INVPCID != 0);

        let proc2_required = PROC2_ENABLE_EPT | PROC2_UNRESTRICTED_GUEST;
        let mut proc2_desired = proc2_required;
        if enable_vpid {
            proc2_desired |= PROC2_ENABLE_VPID;
        }
        if enable_rdtscp {
            proc2_desired |= PROC2_ENABLE_RDTSCP;
        }
        if enable_invpcid {
            proc2_desired |= PROC2_ENABLE_INVPCID;
        }
        let proc_controls2 = adjust_controls(proc2_desired, proc2_required, 0, proc2_caps)
            .ok_or(VmxUnavailable::MissingSecondaryControls)?;

        // SAFETY: VMX is supported; reading VM-exit controls MSR has no side effects.
        let exit_caps = unsafe { rdmsr(exit_msr) };
        // SAFETY: VMX is supported; reading VM-entry controls MSR has no side effects.
        let entry_caps = unsafe { rdmsr(entry_msr) };
        let exit_allowed1 = (exit_caps >> 32) as u32;
        let entry_allowed1 = (entry_caps >> 32) as u32;
        let switch_pat = (exit_allowed1 & (EXIT_SAVE_IA32_PAT | EXIT_LOAD_IA32_PAT)
            == (EXIT_SAVE_IA32_PAT | EXIT_LOAD_IA32_PAT))
            && (entry_allowed1 & ENTRY_LOAD_IA32_PAT != 0);

        let exit_required =
            EXIT_HOST_ADDRESS_SPACE_SIZE | EXIT_SAVE_IA32_EFER | EXIT_LOAD_IA32_EFER;
        let exit_desired = exit_required
            | if switch_pat {
                EXIT_SAVE_IA32_PAT | EXIT_LOAD_IA32_PAT
            } else {
                0
            };
        let exit_controls = adjust_controls(
            exit_desired,
            exit_required,
            EXIT_ACK_INTERRUPT_ON_EXIT,
            exit_caps,
        )
        .ok_or(VmxUnavailable::MissingExitControls)?;

        if entry_allowed1 & ENTRY_IA32E_MODE_GUEST == 0 {
            return Err(VmxUnavailable::MissingEntryControls);
        }
        let entry_required = ENTRY_LOAD_IA32_EFER;
        let entry_desired = entry_required | if switch_pat { ENTRY_LOAD_IA32_PAT } else { 0 };
        let entry_controls_base = adjust_controls(entry_desired, entry_required, 0, entry_caps)
            .ok_or(VmxUnavailable::MissingEntryControls)?;

        // SAFETY: VMX is supported; reading `IA32_VMX_MISC` has no side effects.
        let misc = unsafe { rdmsr(IA32_VMX_MISC) };
        let preemption_timer_shift = (misc & 0x1f) as u8;

        let phys_bits = if max_ext >= 0x8000_0008 {
            (__cpuid(0x8000_0008).eax & 0xff) as u8
        } else {
            36
        };
        // 4-level EPT addresses at most 48 guest physical address bits.
        let guest_address_bits = phys_bits.clamp(32, 48);

        Ok(Self {
            revision_id,
            guest_address_bits,
            preemption_timer_shift,
            cr0_fixed0,
            cr0_fixed1,
            cr4_fixed0,
            cr4_fixed1,
            pin_controls,
            proc_controls_base,
            proc_controls2,
            exit_controls,
            entry_controls_base,
            execute_only_ept,
            invept_single_context,
            invept_all_context,
            enable_vpid,
            invvpid_single_context,
            invvpid_all_context,
            enable_rdtscp,
            enable_invpcid,
            switch_pat,
        })
    }

    /// Computes effective `CR0` required for a guest under Unrestricted Guest:
    /// Intel SDM Vol. 3C §26.3.1.1 exempts `CR0.PE` and `CR0.PG` from
    /// `IA32_VMX_CR0_FIXED0`.
    pub(super) fn guest_cr0_fixed0(&self) -> u64 {
        self.cr0_fixed0 & !(CR0_PE | CR0_PG)
    }

    /// Ensures `IA32_FEATURE_CONTROL` allows VMX outside SMX, adjusts `CR0`
    /// and `CR4` to the VMX fixed bits (enabling `CR4.VMXE`), and executes
    /// `VMXON` with `vmxon_phys`.
    ///
    /// # Safety
    ///
    /// `vmxon_phys` must be the physical address of a 4 KiB-aligned, zeroed
    /// VMXON region uniquely owned by the calling processor with
    /// `self.revision_id` written in bytes `0..4`. Local interrupts should be
    /// masked or the caller must prevent migration.
    pub(super) unsafe fn enable_vmx_on_current_cpu(&self, vmxon_phys: u64) {
        // SAFETY: `IA32_FEATURE_CONTROL` exists when VMX is supported.
        let feat_ctl = unsafe { rdmsr(IA32_FEATURE_CONTROL) };
        if feat_ctl & FEATURE_CONTROL_LOCK == 0 {
            let updated = feat_ctl | FEATURE_CONTROL_LOCK | FEATURE_CONTROL_VMX_OUTSIDE_SMX;
            // SAFETY: unlocking is impossible; setting lock + VMX outside SMX
            // enables VMXON on this processor.
            unsafe { wrmsr(IA32_FEATURE_CONTROL, updated) };
        } else {
            assert!(
                feat_ctl & FEATURE_CONTROL_VMX_OUTSIDE_SMX != 0,
                "x86 processor IA32_FEATURE_CONTROL locked without VMX outside SMX ({feat_ctl:#x})"
            );
        }

        let cr0 = (read_cr0() | self.cr0_fixed0) & self.cr0_fixed1;
        // SAFETY: `cr0` preserves all active host CR0 bits and satisfies
        // `IA32_VMX_CR0_FIXED0/1`.
        unsafe { write_cr0(cr0) };

        let cr4 = (read_cr4() | self.cr4_fixed0 | CR4_VMXE) & self.cr4_fixed1;
        // SAFETY: `cr4` preserves all active host CR4 bits, enables `CR4.VMXE`,
        // and satisfies `IA32_VMX_CR4_FIXED0/1`.
        unsafe { write_cr4(cr4) };

        // SAFETY: caller guarantees `vmxon_phys` is a valid per-pCPU 4 KiB
        // VMXON region with `revision_id` installed, and CR0/CR4/MSR are set.
        unsafe { vmxon(vmxon_phys) }
            .unwrap_or_else(|status| panic!("VMXON failed on current processor (status={status})"));
    }
}

fn adjust_controls(desired: u32, required: u32, forbid: u32, msr_value: u64) -> Option<u32> {
    let allowed0 = msr_value as u32;
    let allowed1 = (msr_value >> 32) as u32;
    if (required & !allowed1) != 0 || (forbid & allowed0) != 0 {
        return None;
    }
    let result = ((desired | allowed0) & allowed1) & !forbid;
    if (result & required) != required || (result & forbid) != 0 {
        return None;
    }
    Some(result)
}

/// Owned 4 KiB-aligned zeroed page residing in the kernel direct physical map
/// (HHDM), used for VMXON regions, VMCS regions, and the shared MSR bitmap.
pub(super) struct AlignedPage {
    ptr: NonNull<u8>,
    phys: u64,
}

// SAFETY: an `AlignedPage` uniquely owns its 4 KiB heap allocation; callers
// synchronize any concurrent hardware access.
unsafe impl Send for AlignedPage {}
// SAFETY: shared access is read-only (e.g. shared MSR bitmap) or externally
// synchronized per processor.
unsafe impl Sync for AlignedPage {}

impl AlignedPage {
    pub(super) fn alloc(physical_memory_offset: usize) -> Result<Self, HvError> {
        let layout = Layout::from_size_align(PhysFrame::SIZE, PhysFrame::SIZE)
            .expect("4 KiB page layout is valid");
        // SAFETY: layout has non-zero size 4096 and power-of-two alignment 4096.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).ok_or(HvError::OutOfMemory)?;
        let virt = ptr.as_ptr() as usize;
        let phys = virt
            .checked_sub(physical_memory_offset)
            .expect("VMX control page allocated outside kernel direct physical map")
            as u64;
        Ok(Self { ptr, phys })
    }

    pub(super) fn phys(&self) -> u64 {
        self.phys
    }

    pub(super) fn as_mut_slice(&mut self) -> &mut [u8; PhysFrame::SIZE] {
        // SAFETY: `self.ptr` uniquely owns a 4 KiB initialized allocation.
        unsafe { &mut *self.ptr.as_ptr().cast::<[u8; PhysFrame::SIZE]>() }
    }

    pub(super) fn write_revision_id(&mut self, revision_id: u32) {
        self.as_mut_slice()[0..4].copy_from_slice(&(revision_id & 0x7fff_ffff).to_le_bytes());
    }
}

impl Drop for AlignedPage {
    fn drop(&mut self) {
        let layout = Layout::from_size_align(PhysFrame::SIZE, PhysFrame::SIZE)
            .expect("4 KiB page layout is valid");
        // SAFETY: `self.ptr` was allocated with `layout` in `AlignedPage::alloc`
        // and no hardware VMCS/VMXON reference remains on drop.
        unsafe {
            dealloc(self.ptr.as_ptr(), layout);
        }
    }
}

// --- Low-level VMX & control-register instruction helpers ---

#[inline]
pub(super) fn read_cr0() -> u64 {
    let val: u64;
    // SAFETY: reading CR0 at ring 0 has no side effects.
    unsafe {
        asm!("mov {}, cr0", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub(super) unsafe fn write_cr0(val: u64) {
    // SAFETY: caller guarantees `val` is a valid host CR0 value.
    unsafe {
        asm!("mov cr0, {}", in(reg) val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
pub(super) fn read_cr2() -> u64 {
    let val: u64;
    // SAFETY: reading CR2 at ring 0 has no side effects.
    unsafe {
        asm!("mov {}, cr2", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub(super) unsafe fn write_cr2(val: u64) {
    // SAFETY: writing CR2 at ring 0 updates only the page-fault linear address register.
    unsafe {
        asm!("mov cr2, {}", in(reg) val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
pub(super) fn read_cr3() -> u64 {
    let val: u64;
    // SAFETY: reading CR3 at ring 0 has no side effects.
    unsafe {
        asm!("mov {}, cr3", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub(super) fn read_cr4() -> u64 {
    let val: u64;
    // SAFETY: reading CR4 at ring 0 has no side effects.
    unsafe {
        asm!("mov {}, cr4", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub(super) unsafe fn write_cr4(val: u64) {
    // SAFETY: caller guarantees `val` is a valid host CR4 value.
    unsafe {
        asm!("mov cr4, {}", in(reg) val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
pub(super) fn read_cs() -> u16 {
    let val: u16;
    // SAFETY: reading the CS selector has no side effects.
    unsafe {
        asm!("mov {:x}, cs", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub(super) fn read_ss() -> u16 {
    let val: u16;
    // SAFETY: reading the SS selector has no side effects.
    unsafe {
        asm!("mov {:x}, ss", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub(super) fn read_ds() -> u16 {
    let val: u16;
    // SAFETY: reading the DS selector has no side effects.
    unsafe {
        asm!("mov {:x}, ds", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub(super) fn read_es() -> u16 {
    let val: u16;
    // SAFETY: reading the ES selector has no side effects.
    unsafe {
        asm!("mov {:x}, es", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub(super) fn read_tr() -> u16 {
    let val: u16;
    // SAFETY: `str` reads the task register selector without side effects.
    unsafe {
        asm!("str {:x}", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[repr(C, packed)]
struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

#[inline]
pub(super) fn read_gdtr_base() -> u64 {
    let mut ptr = DescriptorTablePointer { limit: 0, base: 0 };
    // SAFETY: `sgdt` writes 10 bytes into the stack-local `DescriptorTablePointer`.
    unsafe {
        asm!("sgdt [{}]", in(reg) &raw mut ptr, options(nostack, preserves_flags));
    }
    ptr.base
}

#[inline]
pub(super) fn read_idtr_base() -> u64 {
    let mut ptr = DescriptorTablePointer { limit: 0, base: 0 };
    // SAFETY: `sidt` writes 10 bytes into the stack-local `DescriptorTablePointer`.
    unsafe {
        asm!("sidt [{}]", in(reg) &raw mut ptr, options(nostack, preserves_flags));
    }
    ptr.base
}

#[inline]
pub(super) unsafe fn vmxon(phys: u64) -> Result<(), u8> {
    let cf: u8;
    let zf: u8;
    // SAFETY: caller guarantees `phys` is a valid 4 KiB-aligned VMXON region
    // and CR0/CR4/IA32_FEATURE_CONTROL satisfy Intel VMX preconditions.
    unsafe {
        asm!(
            "vmxon [{addr}]",
            "setc {cf}",
            "setz {zf}",
            addr = in(reg) &raw const phys,
            cf = out(reg_byte) cf,
            zf = out(reg_byte) zf,
            options(nostack),
        );
    }
    vmx_status(cf, zf)
}

#[inline]
pub(super) unsafe fn vmxoff() -> Result<(), u8> {
    let cf: u8;
    let zf: u8;
    // SAFETY: caller guarantees this processor is in VMX root operation with
    // no active VMCS left loaded.
    unsafe {
        asm!(
            "vmxoff",
            "setc {cf}",
            "setz {zf}",
            cf = out(reg_byte) cf,
            zf = out(reg_byte) zf,
            options(nomem, nostack),
        );
    }
    vmx_status(cf, zf)
}

#[inline]
pub(super) unsafe fn vmclear(phys: u64) -> Result<(), u8> {
    let cf: u8;
    let zf: u8;
    // SAFETY: caller guarantees this processor is in VMX root operation and
    // `phys` points to a valid 4 KiB-aligned VMCS region.
    unsafe {
        asm!(
            "vmclear [{addr}]",
            "setc {cf}",
            "setz {zf}",
            addr = in(reg) &raw const phys,
            cf = out(reg_byte) cf,
            zf = out(reg_byte) zf,
            options(nostack),
        );
    }
    vmx_status(cf, zf)
}

#[inline]
pub(super) unsafe fn vmptrld(phys: u64) -> Result<(), u8> {
    let cf: u8;
    let zf: u8;
    // SAFETY: caller guarantees this processor is in VMX root operation and
    // `phys` points to a valid 4 KiB-aligned VMCS region.
    unsafe {
        asm!(
            "vmptrld [{addr}]",
            "setc {cf}",
            "setz {zf}",
            addr = in(reg) &raw const phys,
            cf = out(reg_byte) cf,
            zf = out(reg_byte) zf,
            options(nostack),
        );
    }
    vmx_status(cf, zf)
}

#[inline]
pub(super) unsafe fn vmread(field_id: u64) -> Result<u64, u8> {
    let value: u64;
    let cf: u8;
    let zf: u8;
    // SAFETY: caller guarantees this processor is in VMX root operation with a
    // current VMCS loaded via `vmptrld` and `field_id` is a valid encoding.
    unsafe {
        asm!(
            "vmread {val}, {field}",
            "setc {cf}",
            "setz {zf}",
            val = out(reg) value,
            field = in(reg) field_id,
            cf = out(reg_byte) cf,
            zf = out(reg_byte) zf,
            options(nomem, nostack),
        );
    }
    vmx_status(cf, zf).map(|()| value)
}

#[inline]
pub(super) unsafe fn vmwrite(field_id: u64, value: u64) -> Result<(), u8> {
    let cf: u8;
    let zf: u8;
    // SAFETY: caller guarantees this processor is in VMX root operation with a
    // current VMCS loaded via `vmptrld` and `field_id` is a valid writable encoding.
    unsafe {
        asm!(
            "vmwrite {field}, {val}",
            "setc {cf}",
            "setz {zf}",
            field = in(reg) field_id,
            val = in(reg) value,
            cf = out(reg_byte) cf,
            zf = out(reg_byte) zf,
            options(nomem, nostack),
        );
    }
    vmx_status(cf, zf)
}

/// Executes `INVEPT` for a single EPT context (`eptp`, type 1) or all contexts
/// (`eptp = 0`, type 2) depending on hardware support.
///
/// # Safety
///
/// The calling processor must be in VMX root operation.
pub(super) unsafe fn invept_single(features: &VmxFeatures, eptp: u64) {
    if features.invept_single_context {
        // SAFETY: caller guarantees VMX root operation and single-context
        // INVEPT is advertised in `IA32_VMX_EPT_VPID_CAP`.
        unsafe { invept_raw(1, eptp) };
    } else {
        // SAFETY: caller guarantees VMX root operation and all-context INVEPT
        // is advertised in `IA32_VMX_EPT_VPID_CAP`.
        unsafe { invept_raw(2, 0) };
    }
}

/// Executes `INVEPT` for all contexts (type 2), or falls back cleanly when only
/// single-context is supported.
///
/// # Safety
///
/// The calling processor must be in VMX root operation.
pub(super) unsafe fn invept_all(features: &VmxFeatures) {
    if features.invept_all_context {
        // SAFETY: caller guarantees VMX root operation and all-context INVEPT
        // is advertised in `IA32_VMX_EPT_VPID_CAP`.
        unsafe { invept_raw(2, 0) };
    }
}

#[repr(C, align(16))]
struct InveptDescriptor {
    eptp: u64,
    reserved: u64,
}

unsafe fn invept_raw(kind: u64, eptp: u64) {
    let desc = InveptDescriptor { eptp, reserved: 0 };
    let cf: u8;
    let zf: u8;
    // SAFETY: caller guarantees VMX root operation and `desc` is a 16-byte
    // aligned INVEPT descriptor on the stack.
    unsafe {
        asm!(
            "invept {kind}, [{desc}]",
            "setc {cf}",
            "setz {zf}",
            kind = in(reg) kind,
            desc = in(reg) &raw const desc,
            cf = out(reg_byte) cf,
            zf = out(reg_byte) zf,
            options(nostack),
        );
    }
    let _ = vmx_status(cf, zf);
}

#[repr(C, align(16))]
struct InvvpidDescriptor {
    vpid: u16,
    reserved1: u16,
    reserved2: u32,
    linear_address: u64,
}

/// Executes `INVVPID` for a single VPID context (type 1) or all non-zero VPIDs
/// (type 2).
///
/// # Safety
///
/// The calling processor must be in VMX root operation.
pub(super) unsafe fn invvpid_single(features: &VmxFeatures, vpid: u16) {
    if !features.enable_vpid || vpid == 0 {
        return;
    }
    if features.invvpid_single_context {
        // SAFETY: caller guarantees VMX root operation and single-context
        // INVVPID is supported with `vpid != 0`.
        unsafe { invvpid_raw(1, vpid) };
    } else if features.invvpid_all_context {
        // SAFETY: caller guarantees VMX root operation and all-context INVVPID
        // is supported.
        unsafe { invvpid_raw(2, 0) };
    }
}

/// Executes `INVVPID` for all non-zero VPIDs (type 2).
///
/// # Safety
///
/// The calling processor must be in VMX root operation.
pub(super) unsafe fn invvpid_all(features: &VmxFeatures) {
    if !features.enable_vpid {
        return;
    }
    if features.invvpid_all_context {
        // SAFETY: caller guarantees VMX root operation and all-context INVVPID
        // is supported.
        unsafe { invvpid_raw(2, 0) };
    }
}

unsafe fn invvpid_raw(kind: u64, vpid: u16) {
    let desc = InvvpidDescriptor {
        vpid,
        reserved1: 0,
        reserved2: 0,
        linear_address: 0,
    };
    let cf: u8;
    let zf: u8;
    // SAFETY: caller guarantees VMX root operation and `desc` is a 16-byte
    // aligned INVVPID descriptor on the stack.
    unsafe {
        asm!(
            "invvpid {kind}, [{desc}]",
            "setc {cf}",
            "setz {zf}",
            kind = in(reg) kind,
            desc = in(reg) &raw const desc,
            cf = out(reg_byte) cf,
            zf = out(reg_byte) zf,
            options(nostack),
        );
    }
    let _ = vmx_status(cf, zf);
}

#[inline]
pub(super) unsafe fn xsave64(area: *mut u8) {
    // SAFETY: caller guarantees `area` is 64-byte aligned, sized for active
    // XCR0, and its header bytes 512..576 are zeroed.
    unsafe {
        asm!(
            "xsave64 [{area}]",
            area = in(reg) area,
            in("eax") u32::MAX,
            in("edx") u32::MAX,
            options(nostack, preserves_flags),
        );
    }
}

#[inline]
pub(super) unsafe fn xrstor64(area: *const u8) {
    // SAFETY: caller guarantees `area` is a 64-byte aligned valid XSAVE image
    // for the current XCR0 mask.
    unsafe {
        asm!(
            "xrstor64 [{area}]",
            area = in(reg) area,
            in("eax") u32::MAX,
            in("edx") u32::MAX,
            options(nostack, preserves_flags),
        );
    }
}

#[inline]
pub(super) unsafe fn write_xcr0(xcr0: u64) {
    let low = xcr0 as u32;
    let high = (xcr0 >> 32) as u32;
    // SAFETY: caller guarantees `CR4.OSXSAVE` is enabled and `xcr0` is a valid
    // subset of CPUID.(0xD, 0).
    unsafe {
        asm!(
            "xsetbv",
            in("ecx") 0_u32,
            in("eax") low,
            in("edx") high,
            options(nostack, preserves_flags),
        );
    }
}

#[inline]
fn vmx_status(cf: u8, zf: u8) -> Result<(), u8> {
    if cf != 0 {
        Err(1)
    } else if zf != 0 {
        Err(2)
    } else {
        Ok(())
    }
}
