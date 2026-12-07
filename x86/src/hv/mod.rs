//! Intel VT-x (VMX, EPT, VMCS) hardware virtualization backend for `hal::hv`.
//!
//! # Concurrency contract
//!
//! - **Per-pCPU VMX state (`PerCpuVmx`)**: each cache-padded slot belongs to
//!   one logical processor. Its `vmx_on`, `loaded_vmcs`, and `load_epoch` are
//!   written only by the owning processor under masked local interrupts. A
//!   remote processor migrating or dropping a VMCS that is still loaded on
//!   processor `p` acquires `p`'s `remote_lock`, publishes `clear_request`,
//!   and sends `HV_IPI_INTERRUPT_VECTOR`, waiting for `p`'s IPI handler (or
//!   `teardown_current_processor`) to `VMCLEAR` and bump `clear_ack`.
//! - **Stage-2 EPT shootdowns (`InveptCoordinator`)**: EPT mutations serialize
//!   on `Space::ept` under masked local interrupts, perform a local `INVEPT`
//!   (and `INVVPID` when enabled), bump a global `SeqCst` shootdown sequence,
//!   and send `HV_IPI_INTERRUPT_VECTOR` to every remote processor marked
//!   resident in that `Space`. `unmap_pages` and `protect_pages` asynchronously
//!   await every target's acknowledgement via `Notify` without holding any lock
//!   across `.await`, making cancellation and idempotent retry safe.
//! - **vCPU ownership**: a `Vcpu` has one executor owner and detaches all
//!   processor-local host/guest state (XSAVE, XCR0, MSRs, CR2, kick target)
//!   before `run` returns. Only `Kick` is shared across processors.

use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::arch::global_asm;
use core::num::{NonZeroU8, NonZeroUsize};
use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence,
};
use core::time::Duration;

use crossbeam_utils::CachePadded;
use helios_hal::cpu::{ProcessorId, Timebase, current_processor};
use helios_hal::critical_section::with_local_interrupts_masked;
use helios_hal::hv::{
    GuestAddress, GuestRange, GuestVcpu, HvCapabilities, HvError, Hypervisor as HypervisorContract,
    IrqLevel, Stage2Space, VcpuKick, VirtualIrq, VmExit,
};
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::PageFlags;
use helios_x86_vmm::ept::{EPT_ENTRIES, EptMemory, EptTables};
use spin::Mutex;
use triomphe::Arc;
use x86::msr::{rdmsr, wrmsr};

use crate::{extended_state, smp};
use exit::{Completion, ExitDecodeContext, PendingException, RawExit, decode_exit};
use registers::{GuestGprs, Segment, XstateBuffer};
use vmx::{
    AlignedPage, CR0_CD, CR0_NW, CR4_PAE, CR4_VMXE, ENTRY_IA32E_MODE_GUEST, IA32_CSTAR, IA32_EFER,
    IA32_FS_BASE, IA32_GS_BASE, IA32_KERNEL_GS_BASE, IA32_LSTAR, IA32_PAT, IA32_SFMASK, IA32_STAR,
    IA32_SYSENTER_CS, IA32_SYSENTER_EIP, IA32_SYSENTER_ESP, IA32_TSC_AUX,
    PROC_INTERRUPT_WINDOW_EXITING, RFLAGS_IF, VmxFeatures, VmxUnavailable, field, invept_all,
    invept_single, invvpid_all, invvpid_single, read_cr0, read_cr2, read_cr3, read_cr4, read_cs,
    read_ds, read_es, read_gdtr_base, read_idtr_base, read_ss, read_tr, vmclear, vmptrld, vmread,
    vmwrite, vmxoff, write_cr2, write_cr4, write_xcr0, xrstor64, xsave64,
};

mod exit;
mod registers;
#[cfg(helios_hv_self_test)]
pub(super) mod self_test;
mod vmx;

#[cfg(helios_hv_self_test)]
pub(super) use registers::DescriptorTable;
pub use registers::Registers;

global_asm!(include_str!("enter.S"));

unsafe extern "C" {
    /// Enters VMX non-root mode on the current VMCS, returning `0` on VM exit,
    /// `1` on `VMfailInvalid` (`CF=1`), or `2` on `VMfailValid` (`ZF=1`).
    ///
    /// # Safety
    ///
    /// Local interrupts must be masked, a valid VMCS must be current on this
    /// processor with host/guest state programmed, and `gprs` must point to a
    /// live, uniquely owned [`GuestGprs`].
    fn helios_x86_vmx_enter(gprs: *mut GuestGprs, launched: u8) -> u8;
}

/// Per-processor VMX root/VMCS ownership slot, isolated onto its own cache line.
struct PerCpuVmx {
    /// Physical address of this processor's 4 KiB VMXON region (immutable after init).
    vmxon_phys: u64,
    /// Keeps the 4 KiB VMXON region alive for the lifetime of `Hardware`.
    _vmxon_page: AlignedPage,
    /// Whether this processor is currently in VMX root operation.
    /// Written only by the owning processor.
    vmx_on: AtomicBool,
    /// Physical address of the single VMCS currently active/loaded on this
    /// processor, or `0` if none. Written only by the owning processor under
    /// masked local interrupts.
    loaded_vmcs: AtomicU64,
    /// Monotonic counter incremented on every `VMCLEAR`/`VMPTRLD` on this
    /// processor so a vCPU can tell in one load whether its VMCS is still
    /// launched on this processor.
    load_epoch: AtomicU64,
    /// Remote `VMCLEAR` request: physical address of a VMCS to clear, or `0`.
    clear_request: AtomicU64,
    /// Incremented by the owning processor after servicing a `clear_request`
    /// or tearing down VMX in `stop_current`.
    clear_ack: AtomicU64,
    /// Serializes remote requesters sending `clear_request` to this processor.
    remote_lock: Mutex<()>,
}

/// Global lock-free / Notify-backed `INVEPT` + `INVVPID` shootdown coordinator.
struct InveptCoordinator {
    /// Monotonic shootdown sequence; incremented (`SeqCst`) after every EPT
    /// unmap or permission reduction.
    seq: CachePadded<AtomicU64>,
    /// Per-processor highest sequence acknowledged after hardware invalidation.
    acked: Box<[CachePadded<AtomicU64>]>,
    /// Woken from `HV_IPI_INTERRUPT_VECTOR` and `teardown_current_processor`
    /// whenever any processor advances its `acked` slot.
    progress: helios_kernel::Notify,
}

impl InveptCoordinator {
    fn new(processor_count: usize) -> Self {
        Self {
            seq: CachePadded::new(AtomicU64::new(0)),
            acked: (0..processor_count)
                .map(|_| CachePadded::new(AtomicU64::new(0)))
                .collect(),
            progress: helios_kernel::Notify::new(),
        }
    }

    fn acknowledge_local(&self, features: &VmxFeatures, cpu: ProcessorId) {
        let index = usize::from(cpu.id());
        let seq = self.seq.load(Ordering::SeqCst);
        if self.acked[index].load(Ordering::Acquire) < seq {
            // SAFETY: caller verified this processor is in VMX root operation
            // with local interrupts masked.
            unsafe {
                invept_all(features);
            }
            // SAFETY: caller verified this processor is in VMX root operation.
            unsafe {
                invvpid_all(features);
            }
            self.acked[index].fetch_max(seq, Ordering::Release);
            self.progress.notify_all();
        }
    }

    async fn wait_acked(&self, hardware: &Hardware, targets: &[ProcessorId], target_seq: u64) {
        if targets.is_empty() {
            return;
        }
        loop {
            let changed = self.progress.notified();
            let done = targets.iter().all(|&id| {
                let idx = usize::from(id.id());
                self.acked[idx].load(Ordering::Acquire) >= target_seq
                    || !hardware.per_cpu[idx].vmx_on.load(Ordering::Acquire)
            });
            if done {
                return;
            }
            changed.await;
        }
    }
}

/// Shared platform Intel VT-x state, owned by `X86PlatformState` and referenced
/// by each processor runtime and every live `Space` and `Vcpu`.
pub(crate) struct Hardware {
    features: VmxFeatures,
    timebase: Timebase,
    physical_memory_offset: usize,
    apic_ids: Box<[u32]>,
    per_cpu: Box<[CachePadded<PerCpuVmx>]>,
    invept: InveptCoordinator,
    /// Shared 16-bit VPID allocation bitmap (65536 bits = 1024 u64 words;
    /// VPID 0 is reserved by hardware for VMX root operation).
    vpids: Box<[CachePadded<AtomicU64>]>,
    /// Shared read-only 4 KiB MSR bitmap trapping all MSRs except the
    /// per-vCPU context-switched syscall/segment MSRs.
    msr_bitmap: AlignedPage,
    capabilities: HvCapabilities,
    host_xcr0: u64,
    xsave_size: usize,
    mxcsr_mask: u32,
}

impl Hardware {
    /// Ensures `vmcs_phys` is no longer active on remote processor `remote`.
    /// Must be called with local interrupts enabled so two processors
    /// migrating VMCSes concurrently cannot deadlock on IPI delivery.
    fn clear_vmcs_on_remote(&self, remote: ProcessorId, vmcs_phys: u64) {
        let idx = usize::from(remote.id());
        let slot = &self.per_cpu[idx];
        // Fast check without lock: already cleared or processor offline.
        if slot.loaded_vmcs.load(Ordering::Acquire) != vmcs_phys
            || !slot.vmx_on.load(Ordering::Acquire)
        {
            return;
        }
        let _guard = slot.remote_lock.lock();
        if slot.loaded_vmcs.load(Ordering::Acquire) != vmcs_phys
            || !slot.vmx_on.load(Ordering::Acquire)
        {
            return;
        }
        let target_ack = slot.clear_ack.load(Ordering::Acquire).wrapping_add(1);
        slot.clear_request.store(vmcs_phys, Ordering::Release);
        smp::send_hv_ipi(self.apic_ids[idx]);
        while slot.clear_ack.load(Ordering::Acquire) < target_ack
            && slot.loaded_vmcs.load(Ordering::Acquire) == vmcs_phys
            && slot.vmx_on.load(Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
    }

    /// Services any pending `VMCLEAR` or `INVEPT` request on the executing
    /// processor. Runs with local interrupts masked (from `HV_IPI` handler).
    fn handle_ipi_local(&self) {
        let cpu = current_processor();
        let idx = usize::from(cpu.id());
        let slot = &self.per_cpu[idx];
        let vmx_on = slot.vmx_on.load(Ordering::Relaxed);

        let req = slot.clear_request.swap(0, Ordering::AcqRel);
        if req != 0 {
            if vmx_on {
                let current_vmcs = slot.loaded_vmcs.load(Ordering::Relaxed);
                if current_vmcs != 0 && (req == u64::MAX || req == current_vmcs) {
                    // SAFETY: this processor is in VMX root operation under
                    // masked interrupts and `current_vmcs` is its loaded VMCS.
                    unsafe {
                        let _ = vmclear(current_vmcs);
                    }
                    slot.load_epoch.fetch_add(1, Ordering::AcqRel);
                    slot.loaded_vmcs.store(0, Ordering::Release);
                }
            }
            slot.clear_ack.fetch_add(1, Ordering::Release);
        }

        if vmx_on {
            self.invept.acknowledge_local(&self.features, cpu);
        }
    }

    /// Tears down VMX on the executing processor (`VMCLEAR` any loaded VMCS,
    /// `VMXOFF`, clear `CR4.VMXE`, and acknowledge any waiters) before
    /// `stop_current` halts, hibernate suspends, or early-boot hibernate
    /// restore enters its trampoline.
    fn teardown_local(&self) {
        let cpu = current_processor();
        let idx = usize::from(cpu.id());
        let slot = &self.per_cpu[idx];
        with_local_interrupts_masked(|| {
            if !slot.vmx_on.load(Ordering::Relaxed) {
                return;
            }
            let current_vmcs = slot.loaded_vmcs.swap(0, Ordering::AcqRel);
            if current_vmcs != 0 {
                // SAFETY: this processor is in VMX root operation with interrupts
                // masked and `current_vmcs` was its loaded VMCS.
                unsafe { vmclear(current_vmcs) }.unwrap_or_else(|status| {
                    panic!("VMCLEAR failed during VMX teardown (status={status})")
                });
                slot.load_epoch.fetch_add(1, Ordering::AcqRel);
            }
            // SAFETY: all local VMCSes were cleared above; `vmxoff` leaves VMX
            // root operation cleanly before `cli; hlt`, hibernate suspend, or
            // hibernate restore trampoline handoff.
            unsafe { vmxoff() }.unwrap_or_else(|status| {
                panic!("VMXOFF failed during VMX teardown (status={status})")
            });
            slot.vmx_on.store(false, Ordering::SeqCst);
            let cr4 = read_cr4() & !CR4_VMXE;
            // SAFETY: VMX root operation ended via `vmxoff`, so clearing `CR4.VMXE`
            // is valid and restores non-VMX CR4 state.
            unsafe {
                write_cr4(cr4);
            }
            // Wake any concurrent remote `VMCLEAR` or `INVEPT` waiters targeting
            // this departing processor.
            let seq = self.invept.seq.load(Ordering::SeqCst);
            self.invept.acked[idx].fetch_max(seq, Ordering::Release);
            self.invept.progress.notify_all();
            slot.clear_ack.fetch_add(1, Ordering::Release);
        });
    }

    fn enable_local(&self) {
        let cpu = current_processor();
        let idx = usize::from(cpu.id());
        let slot = &self.per_cpu[idx];
        with_local_interrupts_masked(|| {
            if slot.vmx_on.load(Ordering::Relaxed) {
                return;
            }
            // SAFETY: `slot.vmxon_phys` is this processor's uniquely owned
            // 4 KiB VMXON region with `revision_id` installed, and interrupts
            // are masked so this processor cannot migrate.
            unsafe {
                self.features.enable_vmx_on_current_cpu(slot.vmxon_phys);
            }
            slot.loaded_vmcs.store(0, Ordering::Relaxed);
            slot.load_epoch.fetch_add(1, Ordering::AcqRel);
            slot.vmx_on.store(true, Ordering::SeqCst);
            // Flush any stale EPT/VPID context right after entering VMX root.
            // SAFETY: this processor just entered VMX root operation.
            unsafe {
                invept_all(&self.features);
            }
            // SAFETY: this processor just entered VMX root operation.
            unsafe {
                invvpid_all(&self.features);
            }
            let seq = self.invept.seq.load(Ordering::SeqCst);
            self.invept.acked[idx].fetch_max(seq, Ordering::Release);
        });
    }
}

/// Platform Intel VT-x hypervisor factory implementing [`hal::hv::Hypervisor`].
#[derive(Clone)]
pub struct Hypervisor {
    hardware: Arc<Hardware>,
}

impl Hypervisor {
    /// Probes Intel VT-x capabilities on the bootstrap processor and allocates
    /// per-possible-pCPU `VMXON` regions and the shared MSR bitmap.
    pub(crate) fn discover(platform: &smp::X86PlatformState) -> Result<Self, VmxUnavailable> {
        let features = VmxFeatures::probe()?;
        let physical_memory_offset = platform.physical_memory_offset();
        let apic_ids = platform.processor_apic_ids();
        let processor_count = apic_ids.len();

        let mut per_cpu = Vec::with_capacity(processor_count);
        for _ in 0..processor_count {
            let mut page = AlignedPage::alloc(physical_memory_offset)
                .map_err(|_| VmxUnavailable::UnsupportedVmcsFormat)?;
            page.write_revision_id(features.revision_id);
            let vmxon_phys = page.phys();
            per_cpu.push(CachePadded::new(PerCpuVmx {
                vmxon_phys,
                _vmxon_page: page,
                vmx_on: AtomicBool::new(false),
                loaded_vmcs: AtomicU64::new(0),
                load_epoch: AtomicU64::new(0),
                clear_request: AtomicU64::new(0),
                clear_ack: AtomicU64::new(0),
                remote_lock: Mutex::new(()),
            }));
        }

        let msr_bitmap = build_msr_bitmap(physical_memory_offset, features.enable_rdtscp)
            .map_err(|_| VmxUnavailable::UnsupportedVmcsFormat)?;

        let capabilities = HvCapabilities {
            guest_address_bits: NonZeroU8::new(features.guest_address_bits)
                .expect("probed guest address bits are non-zero"),
            // xAPIC/x2APIC vCPU IDs support at least 256+ vCPUs; match AArch64's
            // architectural ceiling for the hypervisor contract.
            max_vcpus: NonZeroUsize::new(1024).expect("max_vcpus is non-zero"),
        };

        // 65536 VPIDs -> 1024 64-bit bitmap words; reserve bit 0 (VPID 0 is VMX root).
        let vpids: Box<[CachePadded<AtomicU64>]> = (0..1024)
            .map(|index| CachePadded::new(AtomicU64::new(u64::from(index == 0))))
            .collect();

        let host_xcr0 = extended_state::current_xcr0();
        let xsave_size =
            usize::try_from(extended_state::xsave_sizes().0).expect("x86 XSAVE size fits in usize");
        let mxcsr_mask = extended_state::mxcsr_mask();

        Ok(Self {
            hardware: Arc::new(Hardware {
                features,
                timebase: platform.timebase(),
                physical_memory_offset,
                apic_ids,
                per_cpu: per_cpu.into_boxed_slice(),
                invept: InveptCoordinator::new(processor_count),
                vpids,
                msr_bitmap,
                capabilities,
                host_xcr0,
                xsave_size,
                mxcsr_mask,
            }),
        })
    }

    pub(crate) fn hardware(&self) -> Arc<Hardware> {
        self.hardware.clone()
    }

    /// Executes `VMXON` on the calling processor (bootstrap, secondary start,
    /// hotplug restart, or hibernate resume).
    pub(crate) fn enable_on_current_processor(&self) {
        self.hardware.enable_local();
    }

    pub(crate) fn log_online(&self) {
        let f = &self.hardware.features;
        tracing::info!(
            guest_address_bits = f.guest_address_bits,
            preemption_timer_shift = f.preemption_timer_shift,
            vpid = f.enable_vpid,
            execute_only_ept = f.execute_only_ept,
            rdtscp = f.enable_rdtscp,
            invpcid = f.enable_invpcid,
            "x86 Intel VT-x hypervisor online"
        );
    }
}

/// Zero-sized witness that the executing processor has left VMX root operation
/// (`VMXOFF`) with no active VMCS and `CR4.VMXE` cleared.
#[must_use]
pub(crate) struct VmxQuiesced(());

/// Called from `smp::stop_current_processor`, hibernate suspend, and early-boot
/// hibernate restore handoff.
pub(crate) fn teardown_current_processor() -> VmxQuiesced {
    if let Some(hardware) = smp::current_runtime().hv_hardware() {
        hardware.teardown_local();
    }
    VmxQuiesced(())
}

/// Called from `HV_IPI_INTERRUPT_VECTOR` handler with local interrupts masked.
pub(crate) fn handle_ipi_on_current_processor() {
    if let Some(hardware) = smp::current_runtime().hv_hardware() {
        hardware.handle_ipi_local();
    }
}

fn build_msr_bitmap(
    physical_memory_offset: usize,
    enable_rdtscp: bool,
) -> Result<AlignedPage, HvError> {
    let mut page = AlignedPage::alloc(physical_memory_offset)?;
    let bitmap = page.as_mut_slice();
    // Trap all MSR reads and writes by default.
    bitmap.fill(0xff);
    // Clear read+write intercept bits for MSRs that `Vcpu::enter` saves and
    // restores across every VM entry/exit.
    let mut passthrough = |msr: u32| {
        if msr <= 0x1fff {
            let byte = (msr / 8) as usize;
            let bit = 1u8 << (msr % 8);
            bitmap[byte] &= !bit; // low read
            bitmap[2048 + byte] &= !bit; // low write
        } else if (0xc000_0000..=0xc000_1fff).contains(&msr) {
            let off = msr - 0xc000_0000;
            let byte = (off / 8) as usize;
            let bit = 1u8 << (off % 8);
            bitmap[1024 + byte] &= !bit; // high read
            bitmap[3072 + byte] &= !bit; // high write
        }
    };
    passthrough(IA32_FS_BASE);
    passthrough(IA32_GS_BASE);
    passthrough(IA32_KERNEL_GS_BASE);
    passthrough(IA32_STAR);
    passthrough(IA32_LSTAR);
    passthrough(IA32_CSTAR);
    passthrough(IA32_SFMASK);
    passthrough(IA32_SYSENTER_CS);
    passthrough(IA32_SYSENTER_ESP);
    passthrough(IA32_SYSENTER_EIP);
    if enable_rdtscp {
        passthrough(IA32_TSC_AUX);
    }
    Ok(page)
}

impl HypervisorContract for Hypervisor {
    type Space = Space;

    fn capabilities(&self) -> HvCapabilities {
        self.hardware.capabilities
    }

    fn create_space(&self) -> Result<Space, HvError> {
        let vpid = self
            .hardware
            .vpids
            .iter()
            .enumerate()
            .find_map(|(word_idx, word)| {
                word.try_update(Ordering::AcqRel, Ordering::Relaxed, |bits| {
                    (bits != u64::MAX).then(|| bits | (1u64 << bits.trailing_ones()))
                })
                .ok()
                .map(|old| (word_idx * 64 + old.trailing_ones() as usize) as u16)
            })
            .ok_or(HvError::OutOfMemory)?;
        let lease = VpidLease {
            id: vpid,
            hardware: self.hardware.clone(),
        };
        let memory = HhdmEptMemory {
            physical_memory_offset: self.hardware.physical_memory_offset,
        };
        let tables = EptTables::new(
            memory,
            self.hardware.features.guest_address_bits,
            self.hardware.features.execute_only_ept,
        )?;
        let eptp = tables.eptp();
        let processor_count = self.hardware.per_cpu.len();
        Ok(Space {
            ept: Mutex::new(tables),
            eptp,
            resident: (0..processor_count)
                .map(|_| CachePadded::new(AtomicBool::new(false)))
                .collect(),
            min_acked_seq: CachePadded::new(AtomicU64::new(0)),
            lease,
        })
    }

    unsafe fn synchronize_memory(&self, _frames: &[PhysFrame]) {
        // x86-64 caches are hardware-coherent across processors and VM entry is
        // serializing; a SeqCst fence publishes all prior host stores.
        fence(Ordering::SeqCst);
    }
}

struct HhdmEptMemory {
    physical_memory_offset: usize,
}

// SAFETY: allocates 4 KiB-aligned zeroed frames from the kernel heap inside the
// direct physical map (HHDM), converts physical addresses by subtracting/adding
// `physical_memory_offset`, and deallocates them on `free_table`.
unsafe impl EptMemory for HhdmEptMemory {
    fn alloc_table(&self) -> Result<u64, HvError> {
        let layout = Layout::from_size_align(PhysFrame::SIZE, PhysFrame::SIZE)
            .expect("4 KiB EPT table layout is valid");
        // SAFETY: layout has non-zero size 4096 and alignment 4096.
        let raw = unsafe { alloc_zeroed(layout) };
        if raw.is_null() {
            return Err(HvError::OutOfMemory);
        }
        let virt = raw as usize;
        let phys = virt
            .checked_sub(self.physical_memory_offset)
            .expect("EPT table frame allocated outside kernel direct physical map");
        Ok(phys as u64)
    }

    unsafe fn free_table(&self, phys: u64) {
        let layout = Layout::from_size_align(PhysFrame::SIZE, PhysFrame::SIZE)
            .expect("4 KiB EPT table layout is valid");
        let virt = (phys as usize)
            .checked_add(self.physical_memory_offset)
            .expect("EPT table physical address overflows HHDM");
        // SAFETY: `virt` came from `alloc_table` with `layout`, and the caller
        // guarantees no EPT walker or Rust reference remains.
        unsafe {
            dealloc(virt as *mut u8, layout);
        }
    }

    fn table_ptr(&self, phys: u64) -> *mut [AtomicU64; EPT_ENTRIES] {
        let virt = (phys as usize)
            .checked_add(self.physical_memory_offset)
            .expect("EPT table physical address overflows HHDM");
        virt as *mut [AtomicU64; EPT_ENTRIES]
    }
}

struct VpidLease {
    id: u16,
    hardware: Arc<Hardware>,
}

impl Drop for VpidLease {
    fn drop(&mut self) {
        let word = usize::from(self.id) / 64;
        let bit = 1u64 << (self.id % 64);
        self.hardware.vpids[word].fetch_and(!bit, Ordering::Release);
    }
}

/// 4-level EPT Stage-2 address space with SMP `INVEPT` shootdown tracking.
pub struct Space {
    // Field order: EPT tables drop BEFORE `lease` releases the VPID.
    ept: Mutex<EptTables<HhdmEptMemory>>,
    eptp: u64,
    /// Per-processor residency latch: set (`SeqCst`) before a processor enters
    /// a vCPU of this space; read by `shootdown_remote` after updating EPT.
    resident: Box<[CachePadded<AtomicBool>]>,
    /// Highest global shootdown sequence issued by this space, preserving
    /// cancellation safety across retried `unmap_pages` calls.
    min_acked_seq: CachePadded<AtomicU64>,
    lease: VpidLease,
}

impl Space {
    pub(super) fn contains(&self, address: GuestAddress) -> bool {
        with_local_interrupts_masked(|| self.ept.lock().contains(address))
    }

    fn translate_hhdm(&self, gpa: GuestAddress) -> Option<usize> {
        let (host_phys, _) = with_local_interrupts_masked(|| self.ept.lock().translate(gpa))?;
        (host_phys as usize).checked_add(self.lease.hardware.physical_memory_offset)
    }

    pub(super) fn read_guest_u8(&self, gpa: GuestAddress) -> Option<u8> {
        let virt = self.translate_hhdm(gpa)?;
        // SAFETY: `gpa` is mapped in EPT to owned guest RAM; atomic 8-bit load
        // does not alias non-atomic Rust references.
        let cell = unsafe { AtomicU8::from_ptr(core::ptr::with_exposed_provenance_mut(virt)) };
        Some(cell.load(Ordering::Acquire))
    }

    pub(super) fn write_guest_u8(&self, gpa: GuestAddress, value: u8) -> Option<()> {
        let virt = self.translate_hhdm(gpa)?;
        // SAFETY: `gpa` is mapped in EPT to owned guest RAM; atomic 8-bit store
        // does not alias non-atomic Rust references.
        let cell = unsafe { AtomicU8::from_ptr(core::ptr::with_exposed_provenance_mut(virt)) };
        cell.store(value, Ordering::Release);
        Some(())
    }

    pub(super) fn read_guest_u32(&self, gpa: GuestAddress) -> Option<u32> {
        if !gpa.0.is_multiple_of(4) {
            return None;
        }
        let virt = self.translate_hhdm(gpa)?;
        // SAFETY: `gpa` is 4-byte aligned and mapped in EPT to owned guest RAM;
        // atomic 32-bit load does not alias non-atomic Rust references.
        let cell = unsafe { AtomicU32::from_ptr(core::ptr::with_exposed_provenance_mut(virt)) };
        Some(cell.load(Ordering::Acquire))
    }

    pub(super) fn read_guest_u64(&self, gpa: GuestAddress) -> Option<u64> {
        if !gpa.0.is_multiple_of(8) {
            return None;
        }
        let virt = self.translate_hhdm(gpa)?;
        // SAFETY: `gpa` is 8-byte aligned and mapped in EPT to owned guest RAM;
        // atomic 64-bit load does not alias non-atomic Rust references.
        let cell = unsafe { AtomicU64::from_ptr(core::ptr::with_exposed_provenance_mut(virt)) };
        Some(cell.load(Ordering::Acquire))
    }

    fn invalidate_local_space(&self) {
        let cpu = current_processor();
        let idx = usize::from(cpu.id());
        if self.lease.hardware.per_cpu[idx]
            .vmx_on
            .load(Ordering::Relaxed)
        {
            // SAFETY: this processor is in VMX root operation with interrupts
            // masked and `self.eptp` is a valid 4-level EPTP.
            unsafe {
                invept_single(&self.lease.hardware.features, self.eptp);
            }
            // SAFETY: this processor is in VMX root operation and `self.lease.id`
            // is a valid non-zero VPID.
            unsafe {
                invvpid_single(&self.lease.hardware.features, self.lease.id);
            }
        }
    }

    fn publish_shootdown(&self, bump_seq: bool) -> (u64, Vec<ProcessorId>) {
        let hw = &self.lease.hardware;
        let current = current_processor();
        let target_seq = if bump_seq {
            let seq = hw.invept.seq.fetch_add(1, Ordering::SeqCst) + 1;
            self.min_acked_seq.fetch_max(seq, Ordering::Release);
            hw.invept.acked[usize::from(current.id())].fetch_max(seq, Ordering::Release);
            seq
        } else {
            self.min_acked_seq.load(Ordering::Acquire)
        };
        if target_seq == 0 {
            return (0, Vec::new());
        }
        let mut targets = Vec::new();
        for (idx, resident) in self.resident.iter().enumerate() {
            let id = ProcessorId::new(idx as u16);
            if id == current {
                continue;
            }
            if resident.load(Ordering::SeqCst) && hw.per_cpu[idx].vmx_on.load(Ordering::SeqCst) {
                if hw.invept.acked[idx].load(Ordering::Acquire) < target_seq {
                    smp::send_hv_ipi(hw.apic_ids[idx]);
                }
                targets.push(id);
            }
        }
        (target_seq, targets)
    }
}

impl Drop for Space {
    fn drop(&mut self) {
        // All vCPUs hold `Arc<Space>`, so none remain live when `Space` drops.
        // Discharge every local and remote EPT/VPID translation before freeing
        // page tables or recycling the VPID.
        with_local_interrupts_masked(|| self.invalidate_local_space());
        let (target_seq, targets) = self.publish_shootdown(true);
        let hw = &self.lease.hardware;
        for target in targets {
            let idx = usize::from(target.id());
            while hw.invept.acked[idx].load(Ordering::Acquire) < target_seq
                && hw.per_cpu[idx].vmx_on.load(Ordering::Acquire)
            {
                core::hint::spin_loop();
            }
        }
    }
}

// SAFETY: `map_pages` validates atomically before publishing; `unmap_pages` and
// `protect_pages` invalidate locally and await remote `INVEPT` acknowledgements
// from all resident processors in a cancellation-safe way; every vCPU retains
// an `Arc<Space>`, and `Drop` flushes all processors before reclaiming tables.
unsafe impl Stage2Space for Space {
    type Vcpu = Vcpu;

    fn capabilities(&self) -> HvCapabilities {
        self.lease.hardware.capabilities
    }

    fn vmid(&self) -> Option<u32> {
        Some(u32::from(self.lease.id))
    }

    fn create_vcpu(space: &Arc<Self>, id: u32) -> Result<Vcpu, HvError> {
        let hw = &space.lease.hardware;
        let mut vmcs = AlignedPage::alloc(hw.physical_memory_offset)?;
        vmcs.write_revision_id(hw.features.revision_id);
        let host_xstate = XstateBuffer::alloc(hw.xsave_size)?;
        let mut guest_xstate = XstateBuffer::alloc(hw.xsave_size)?;
        guest_xstate.reset_architectural(hw.mxcsr_mask);
        Ok(Vcpu {
            space: space.clone(),
            kick: Arc::new(Kick {
                hardware: hw.clone(),
                pending: CachePadded::new(AtomicBool::new(false)),
                target: CachePadded::new(AtomicUsize::new(0)),
            }),
            vmcs,
            host_xstate,
            guest_xstate,
            guest_xcr0: 1, // x87 enabled at architectural reset
            regs: Registers::default(),
            interruptibility: 0,
            pending_dbg_exceptions: 0,
            pending_irq: None,
            pending_exception: None,
            irq_window: false,
            id,
            last_cpu: None,
            launched_epoch: 0,
            vpid_dirty: true,
            prepared: None,
            completion: None,
            failed: false,
        })
    }

    unsafe fn map_pages(
        &self,
        range: GuestRange,
        frames: &[PhysFrame],
        flags: PageFlags,
    ) -> Result<(), HvError> {
        let offset = self.lease.hardware.physical_memory_offset;
        let mut host_phys = Vec::with_capacity(frames.len());
        for frame in frames {
            let phys = frame
                .phys_addr()
                .checked_sub(offset)
                .ok_or(HvError::InvalidRange)?;
            host_phys.push(phys as u64);
        }
        with_local_interrupts_masked(|| self.ept.lock().map(range, &host_phys, flags))
    }

    async fn unmap_pages(&self, range: GuestRange) -> Result<(), HvError> {
        let changed = with_local_interrupts_masked(|| {
            let changed = self.ept.lock().unmap(range)?;
            if changed {
                self.invalidate_local_space();
            }
            Ok::<bool, HvError>(changed)
        })?;
        // Even if `changed == false` (idempotent retry after cancellation),
        // wait for any earlier shootdown sequence on this space to complete.
        let (target_seq, targets) = self.publish_shootdown(changed);
        self.lease
            .hardware
            .invept
            .wait_acked(&self.lease.hardware, &targets, target_seq)
            .await;
        Ok(())
    }

    async fn protect_pages(&self, range: GuestRange, flags: PageFlags) -> Result<(), HvError> {
        with_local_interrupts_masked(|| {
            self.ept.lock().protect(range, flags)?;
            self.invalidate_local_space();
            Ok::<(), HvError>(())
        })?;
        let (target_seq, targets) = self.publish_shootdown(true);
        self.lease
            .hardware
            .invept
            .wait_acked(&self.lease.hardware, &targets, target_seq)
            .await;
        Ok(())
    }
}

/// Interrupt-safe kick handle forcing a running vCPU to exit guest mode.
pub struct Kick {
    hardware: Arc<Hardware>,
    pending: CachePadded<AtomicBool>,
    pub(super) target: CachePadded<AtomicUsize>,
}

impl VcpuKick for Kick {
    fn kick(&self) {
        self.pending.store(true, Ordering::SeqCst);
        let target = self.target.load(Ordering::SeqCst);
        if target != 0 {
            smp::send_wake_ipi(self.hardware.apic_ids[target - 1]);
        }
    }
}

/// Intel VT-x virtual CPU backed by a 4 KiB VMCS region.
pub struct Vcpu {
    space: Arc<Space>,
    kick: Arc<Kick>,
    vmcs: AlignedPage,
    host_xstate: XstateBuffer,
    guest_xstate: XstateBuffer,
    guest_xcr0: u64,
    regs: Registers,
    interruptibility: u32,
    pending_dbg_exceptions: u64,
    pending_irq: Option<u8>,
    pending_exception: Option<PendingException>,
    irq_window: bool,
    id: u32,
    /// Processor that last loaded this VMCS, paired with `launched_epoch` to
    /// detect whether `VMRESUME` can be used or remote `VMCLEAR` is required.
    last_cpu: Option<ProcessorId>,
    launched_epoch: u64,
    /// Set on vCPU creation and reset so the next entry flushes VPID TLB state.
    vpid_dirty: bool,
    prepared: Option<(ProcessorId, Duration)>,
    completion: Option<Completion>,
    failed: bool,
}

impl Vcpu {
    fn can_inject_irq(&self) -> bool {
        self.pending_irq.is_none()
            && self.pending_exception.is_none()
            && (self.regs.rflags & RFLAGS_IF != 0)
            && (self.interruptibility & 0x3 == 0)
    }

    fn can_deliver_pending_irq(&self) -> bool {
        self.pending_exception.is_none()
            && (self.regs.rflags & RFLAGS_IF != 0)
            && (self.interruptibility & 0x3 == 0)
    }

    /// Loads this vCPU's VMCS on `cpu` (clearing any previously loaded VMCS on
    /// `cpu`) and returns `true` if the VMCS is already in the `launched` state.
    /// Must run with local interrupts masked after any remote owner has already
    /// cleared this VMCS.
    fn load_vmcs_local(&mut self, cpu: ProcessorId) -> Result<bool, HvError> {
        let hw = &self.space.lease.hardware;
        let idx = usize::from(cpu.id());
        let slot = &hw.per_cpu[idx];
        if !slot.vmx_on.load(Ordering::Relaxed) {
            return Err(HvError::Unavailable);
        }
        let vmcs_phys = self.vmcs.phys();
        let current_loaded = slot.loaded_vmcs.load(Ordering::Relaxed);
        let current_epoch = slot.load_epoch.load(Ordering::Relaxed);
        if current_loaded == vmcs_phys
            && self.last_cpu == Some(cpu)
            && self.launched_epoch == current_epoch
            && current_epoch != 0
        {
            if self.vpid_dirty {
                // SAFETY: this processor is in VMX root operation with interrupts
                // masked and `self.space.lease.id` is a valid non-zero VPID.
                unsafe {
                    invvpid_single(&hw.features, self.space.lease.id);
                }
                self.vpid_dirty = false;
            }
            return Ok(true);
        }
        if current_loaded != 0 && current_loaded != vmcs_phys {
            // SAFETY: this processor is in VMX root operation with interrupts
            // masked and `current_loaded` is its active VMCS.
            unsafe {
                vmclear(current_loaded).map_err(|status| HvError::EntryFailed {
                    status: u64::from(status),
                })?;
            }
            slot.loaded_vmcs.store(0, Ordering::Release);
            slot.load_epoch.fetch_add(1, Ordering::AcqRel);
        }
        if current_loaded != vmcs_phys {
            // SAFETY: this processor is in VMX root operation with interrupts
            // masked, `vmcs_phys` was cleared on any prior processor, and
            // `self.vmcs` holds a valid revision ID.
            unsafe {
                vmptrld(vmcs_phys).map_err(|status| HvError::EntryFailed {
                    status: u64::from(status),
                })?;
            }
            let epoch = slot.load_epoch.fetch_add(1, Ordering::AcqRel) + 1;
            slot.loaded_vmcs.store(vmcs_phys, Ordering::Release);
            self.last_cpu = Some(cpu);
            self.launched_epoch = 0;
            let _ = epoch;
            self.write_static_vmcs_fields()?;
        }
        // Flush this space's VPID whenever the loaded VMCS changes (vCPU
        // migration or multiple vCPUs sharing a host processor) so stale guest
        // Stage-1 / PCID / global TLB translations are never reused.
        // SAFETY: this processor is in VMX root operation with interrupts
        // masked and `self.space.lease.id` is a valid non-zero VPID.
        unsafe {
            invvpid_single(&hw.features, self.space.lease.id);
        }
        self.vpid_dirty = false;
        Ok(false)
    }

    fn write_static_vmcs_fields(&self) -> Result<(), HvError> {
        let hw = &self.space.lease.hardware;
        let f = &hw.features;
        vmw(field::PIN_BASED_VM_EXEC_CONTROL, u64::from(f.pin_controls))?;
        vmw(
            field::SECONDARY_VM_EXEC_CONTROL,
            u64::from(f.proc_controls2),
        )?;
        vmw(field::EXCEPTION_BITMAP, 0)?;
        vmw(field::PAGE_FAULT_ERROR_CODE_MASK, 0)?;
        vmw(field::PAGE_FAULT_ERROR_CODE_MATCH, 0)?;
        vmw(field::CR3_TARGET_COUNT, 0)?;
        vmw(field::VM_EXIT_CONTROLS, u64::from(f.exit_controls))?;
        vmw(field::VM_EXIT_MSR_STORE_COUNT, 0)?;
        vmw(field::VM_EXIT_MSR_LOAD_COUNT, 0)?;
        vmw(field::VM_ENTRY_MSR_LOAD_COUNT, 0)?;
        vmw(field::MSR_BITMAP, hw.msr_bitmap.phys())?;
        vmw(field::EPT_POINTER, self.space.eptp)?;
        if f.enable_vpid {
            vmw(field::VIRTUAL_PROCESSOR_ID, u64::from(self.space.lease.id))?;
        }
        vmw(field::VMCS_LINK_POINTER, u64::MAX)?;
        vmw(field::GUEST_IA32_DEBUGCTL, 0)?;
        vmw(field::GUEST_ACTIVITY_STATE, 0)?;
        Ok(())
    }

    fn write_host_vmcs_fields(&self) -> Result<(), HvError> {
        let hw = &self.space.lease.hardware;
        let runtime = smp::current_runtime();
        vmw(field::HOST_CR0, read_cr0())?;
        vmw(field::HOST_CR3, read_cr3())?;
        vmw(field::HOST_CR4, read_cr4())?;
        vmw(field::HOST_ES_SELECTOR, u64::from(read_es() & !7))?;
        vmw(field::HOST_CS_SELECTOR, u64::from(read_cs() & !7))?;
        vmw(field::HOST_SS_SELECTOR, u64::from(read_ss() & !7))?;
        vmw(field::HOST_DS_SELECTOR, u64::from(read_ds() & !7))?;
        vmw(field::HOST_FS_SELECTOR, 0)?;
        vmw(field::HOST_GS_SELECTOR, 0)?;
        vmw(field::HOST_TR_SELECTOR, u64::from(read_tr() & !7))?;
        // SAFETY: `IA32_FS_BASE` is architectural in 64-bit mode.
        let host_fs = unsafe { rdmsr(IA32_FS_BASE) };
        // SAFETY: `IA32_GS_BASE` is architectural in 64-bit mode.
        let host_gs = unsafe { rdmsr(IA32_GS_BASE) };
        // SAFETY: `IA32_SYSENTER_CS` is architectural in 64-bit mode.
        let host_sysenter_cs = unsafe { rdmsr(IA32_SYSENTER_CS) };
        // SAFETY: `IA32_SYSENTER_ESP` is architectural in 64-bit mode.
        let host_sysenter_esp = unsafe { rdmsr(IA32_SYSENTER_ESP) };
        // SAFETY: `IA32_SYSENTER_EIP` is architectural in 64-bit mode.
        let host_sysenter_eip = unsafe { rdmsr(IA32_SYSENTER_EIP) };
        // SAFETY: `IA32_EFER` is architectural in 64-bit mode.
        let host_efer = unsafe { rdmsr(IA32_EFER) };
        vmw(field::HOST_FS_BASE, host_fs)?;
        vmw(field::HOST_GS_BASE, host_gs)?;
        vmw(field::HOST_TR_BASE, runtime.segments.tss_base())?;
        vmw(field::HOST_GDTR_BASE, read_gdtr_base())?;
        vmw(field::HOST_IDTR_BASE, read_idtr_base())?;
        vmw(field::HOST_IA32_SYSENTER_CS, host_sysenter_cs)?;
        vmw(field::HOST_IA32_SYSENTER_ESP, host_sysenter_esp)?;
        vmw(field::HOST_IA32_SYSENTER_EIP, host_sysenter_eip)?;
        vmw(field::HOST_IA32_EFER, host_efer)?;
        if hw.features.switch_pat {
            // SAFETY: `IA32_PAT` is architectural on x86-64.
            let host_pat = unsafe { rdmsr(IA32_PAT) };
            vmw(field::HOST_IA32_PAT, host_pat)?;
        }
        Ok(())
    }

    fn write_guest_vmcs_fields(&mut self, slice: Duration) -> Result<(), HvError> {
        let hw = &self.space.lease.hardware;
        let f = &hw.features;
        let r = &self.regs;

        // Control registers + guest/host masks.
        let hw_cr0 = ((r.cr0 & !(CR0_CD | CR0_NW)) | f.guest_cr0_fixed0()) & f.cr0_fixed1;
        let hw_cr4 = (r.cr4 | f.cr4_fixed0 | CR4_VMXE) & f.cr4_fixed1;
        vmw(field::CR0_GUEST_HOST_MASK, CR0_CD | CR0_NW | !f.cr0_fixed1)?;
        vmw(field::CR0_READ_SHADOW, r.cr0)?;
        vmw(field::CR4_GUEST_HOST_MASK, CR4_VMXE | !f.cr4_fixed1)?;
        vmw(field::CR4_READ_SHADOW, r.cr4 & !CR4_VMXE)?;
        vmw(field::GUEST_CR0, hw_cr0)?;
        vmw(field::GUEST_CR3, r.cr3)?;
        vmw(field::GUEST_CR4, hw_cr4)?;
        vmw(field::GUEST_DR7, r.dr7)?;
        vmw(field::GUEST_RSP, r.gpr[4])?;
        vmw(field::GUEST_RIP, r.rip)?;
        vmw(field::GUEST_RFLAGS, r.rflags | vmx::RFLAGS_RESERVED1)?;

        write_segment(
            field::GUEST_ES_SELECTOR,
            field::GUEST_ES_BASE,
            field::GUEST_ES_LIMIT,
            field::GUEST_ES_AR_BYTES,
            r.es,
        )?;
        write_segment(
            field::GUEST_CS_SELECTOR,
            field::GUEST_CS_BASE,
            field::GUEST_CS_LIMIT,
            field::GUEST_CS_AR_BYTES,
            r.cs,
        )?;
        write_segment(
            field::GUEST_SS_SELECTOR,
            field::GUEST_SS_BASE,
            field::GUEST_SS_LIMIT,
            field::GUEST_SS_AR_BYTES,
            r.ss,
        )?;
        write_segment(
            field::GUEST_DS_SELECTOR,
            field::GUEST_DS_BASE,
            field::GUEST_DS_LIMIT,
            field::GUEST_DS_AR_BYTES,
            r.ds,
        )?;
        write_segment(
            field::GUEST_FS_SELECTOR,
            field::GUEST_FS_BASE,
            field::GUEST_FS_LIMIT,
            field::GUEST_FS_AR_BYTES,
            r.fs,
        )?;
        write_segment(
            field::GUEST_GS_SELECTOR,
            field::GUEST_GS_BASE,
            field::GUEST_GS_LIMIT,
            field::GUEST_GS_AR_BYTES,
            r.gs,
        )?;
        write_segment(
            field::GUEST_LDTR_SELECTOR,
            field::GUEST_LDTR_BASE,
            field::GUEST_LDTR_LIMIT,
            field::GUEST_LDTR_AR_BYTES,
            r.ldtr,
        )?;
        write_segment(
            field::GUEST_TR_SELECTOR,
            field::GUEST_TR_BASE,
            field::GUEST_TR_LIMIT,
            field::GUEST_TR_AR_BYTES,
            r.tr,
        )?;

        vmw(field::GUEST_GDTR_BASE, r.gdtr.base)?;
        vmw(field::GUEST_GDTR_LIMIT, u64::from(r.gdtr.limit))?;
        vmw(field::GUEST_IDTR_BASE, r.idtr.base)?;
        vmw(field::GUEST_IDTR_LIMIT, u64::from(r.idtr.limit))?;
        vmw(field::GUEST_SYSENTER_CS, u64::from(r.sysenter_cs))?;
        vmw(field::GUEST_SYSENTER_ESP, r.sysenter_esp)?;
        vmw(field::GUEST_SYSENTER_EIP, r.sysenter_eip)?;
        vmw(field::GUEST_IA32_EFER, r.efer)?;
        if f.switch_pat {
            vmw(field::GUEST_IA32_PAT, r.pat)?;
        }
        vmw(
            field::GUEST_INTERRUPTIBILITY_INFO,
            u64::from(self.interruptibility),
        )?;
        vmw(
            field::GUEST_PENDING_DBG_EXCEPTIONS,
            self.pending_dbg_exceptions,
        )?;

        // Load 32-bit PAE PDPTEs when guest runs 32-bit PAE paging.
        if r.cr0 & vmx::CR0_PG != 0 && r.cr4 & CR4_PAE != 0 && !r.is_ia32e() {
            let base = r.cr3 & 0xffff_ffe0;
            for (i, fld) in [
                field::GUEST_PDPTR0,
                field::GUEST_PDPTR1,
                field::GUEST_PDPTR2,
                field::GUEST_PDPTR3,
            ]
            .into_iter()
            .enumerate()
            {
                let pdpte = self
                    .space
                    .read_guest_u64(GuestAddress(base + (i as u64) * 8))
                    .unwrap_or(0);
                vmw(fld, pdpte)?;
            }
        }

        // Dynamic VM-entry control: IA-32e mode guest.
        let entry_ctls = f.entry_controls_base
            | if r.is_ia32e() {
                ENTRY_IA32E_MODE_GUEST
            } else {
                0
            };
        vmw(field::VM_ENTRY_CONTROLS, u64::from(entry_ctls))?;

        // Event injection + interrupt-window exiting.
        let mut need_irq_window = self.irq_window;
        if let Some(exc) = self.pending_exception.take() {
            vmw(
                field::VM_ENTRY_INTR_INFO_FIELD,
                u64::from(exc.entry_intr_info()),
            )?;
            if let Some(err) = exc.error_code {
                vmw(field::VM_ENTRY_EXCEPTION_ERROR_CODE, u64::from(err))?;
            }
            vmw(field::VM_ENTRY_INSTRUCTION_LEN, 0)?;
        } else if let Some(vector) = self.pending_irq {
            if self.can_deliver_pending_irq() {
                self.pending_irq = None;
                let info = (1u64 << 31) | u64::from(vector);
                vmw(field::VM_ENTRY_INTR_INFO_FIELD, info)?;
                vmw(field::VM_ENTRY_INSTRUCTION_LEN, 0)?;
            } else {
                vmw(field::VM_ENTRY_INTR_INFO_FIELD, 0)?;
                need_irq_window = true;
            }
        } else {
            vmw(field::VM_ENTRY_INTR_INFO_FIELD, 0)?;
        }

        let proc_ctls = f.proc_controls_base
            | if need_irq_window {
                PROC_INTERRUPT_WINDOW_EXITING
            } else {
                0
            };
        vmw(field::CPU_BASED_VM_EXEC_CONTROL, u64::from(proc_ctls))?;

        // Program VMX preemption timer for hardware-bounded slice execution.
        let tsc_ticks = hw.timebase.duration_to_ticks(slice);
        let timer_ticks = (tsc_ticks >> f.preemption_timer_shift).clamp(1, u64::from(u32::MAX));
        vmw(field::VMX_PREEMPTION_TIMER_VALUE, timer_ticks)?;
        Ok(())
    }

    fn read_guest_vmcs_fields(&mut self) -> Result<RawExit, HvError> {
        let hw = &self.space.lease.hardware;
        let r = &mut self.regs;
        let hw_cr0 = vmr(field::GUEST_CR0)?;
        let cr0_mask = CR0_CD | CR0_NW | !hw.features.cr0_fixed1;
        r.cr0 = (hw_cr0 & !cr0_mask) | (r.cr0 & cr0_mask);
        r.cr3 = vmr(field::GUEST_CR3)?;
        let hw_cr4 = vmr(field::GUEST_CR4)?;
        let cr4_mask = CR4_VMXE | !hw.features.cr4_fixed1;
        r.cr4 = (hw_cr4 & !cr4_mask) | (r.cr4 & cr4_mask);
        r.dr7 = vmr(field::GUEST_DR7)?;
        r.gpr[4] = vmr(field::GUEST_RSP)?;
        r.rip = vmr(field::GUEST_RIP)?;
        r.rflags = vmr(field::GUEST_RFLAGS)?;
        r.es = read_segment(
            field::GUEST_ES_SELECTOR,
            field::GUEST_ES_BASE,
            field::GUEST_ES_LIMIT,
            field::GUEST_ES_AR_BYTES,
        )?;
        r.cs = read_segment(
            field::GUEST_CS_SELECTOR,
            field::GUEST_CS_BASE,
            field::GUEST_CS_LIMIT,
            field::GUEST_CS_AR_BYTES,
        )?;
        r.ss = read_segment(
            field::GUEST_SS_SELECTOR,
            field::GUEST_SS_BASE,
            field::GUEST_SS_LIMIT,
            field::GUEST_SS_AR_BYTES,
        )?;
        r.ds = read_segment(
            field::GUEST_DS_SELECTOR,
            field::GUEST_DS_BASE,
            field::GUEST_DS_LIMIT,
            field::GUEST_DS_AR_BYTES,
        )?;
        r.fs = read_segment(
            field::GUEST_FS_SELECTOR,
            field::GUEST_FS_BASE,
            field::GUEST_FS_LIMIT,
            field::GUEST_FS_AR_BYTES,
        )?;
        r.gs = read_segment(
            field::GUEST_GS_SELECTOR,
            field::GUEST_GS_BASE,
            field::GUEST_GS_LIMIT,
            field::GUEST_GS_AR_BYTES,
        )?;
        r.ldtr = read_segment(
            field::GUEST_LDTR_SELECTOR,
            field::GUEST_LDTR_BASE,
            field::GUEST_LDTR_LIMIT,
            field::GUEST_LDTR_AR_BYTES,
        )?;
        r.tr = read_segment(
            field::GUEST_TR_SELECTOR,
            field::GUEST_TR_BASE,
            field::GUEST_TR_LIMIT,
            field::GUEST_TR_AR_BYTES,
        )?;
        r.gdtr.base = vmr(field::GUEST_GDTR_BASE)?;
        r.gdtr.limit = vmr(field::GUEST_GDTR_LIMIT)? as u32;
        r.idtr.base = vmr(field::GUEST_IDTR_BASE)?;
        r.idtr.limit = vmr(field::GUEST_IDTR_LIMIT)? as u32;
        r.sysenter_cs = vmr(field::GUEST_SYSENTER_CS)? as u32;
        r.sysenter_esp = vmr(field::GUEST_SYSENTER_ESP)?;
        r.sysenter_eip = vmr(field::GUEST_SYSENTER_EIP)?;
        r.efer = vmr(field::GUEST_IA32_EFER)?;
        if hw.features.switch_pat {
            r.pat = vmr(field::GUEST_IA32_PAT)?;
        }
        // Preserve guest-loaded segment descriptors across future `set_regs` calls.
        r.explicit_segments = true;
        self.interruptibility = vmr(field::GUEST_INTERRUPTIBILITY_INFO)? as u32;
        self.pending_dbg_exceptions = vmr(field::GUEST_PENDING_DBG_EXCEPTIONS)?;

        // Preserve any external interrupt or hardware exception whose delivery
        // collided with this VM exit (Intel SDM Vol. 3C §28.2.4).
        let idt_vec = vmr(field::IDT_VECTORING_INFO_FIELD)? as u32;
        if idt_vec & (1 << 31) != 0 {
            let vector = (idt_vec & 0xff) as u8;
            match (idt_vec >> 8) & 7 {
                0 if self.pending_irq.is_none() => {
                    self.pending_irq = Some(vector);
                }
                3 if self.pending_exception.is_none() => {
                    let error_code = if idt_vec & (1 << 11) != 0 {
                        Some(vmr(field::IDT_VECTORING_ERROR_CODE)? as u32)
                    } else {
                        None
                    };
                    self.pending_exception = Some(PendingException { vector, error_code });
                }
                _ => {}
            }
        }

        Ok(RawExit {
            reason: vmr(field::VM_EXIT_REASON)? as u32,
            qualification: vmr(field::EXIT_QUALIFICATION)?,
            guest_physical: vmr(field::GUEST_PHYSICAL_ADDRESS)?,
            guest_linear: vmr(field::GUEST_LINEAR_ADDRESS)?,
            instruction_len: vmr(field::VM_EXIT_INSTRUCTION_LEN)? as u32,
            instruction_info: vmr(field::VM_EXIT_INSTRUCTION_INFO)? as u32,
        })
    }

    fn enter(&mut self, cpu: ProcessorId, slice: Duration) -> Result<VmExit, HvError> {
        let hw = self.space.lease.hardware.clone();
        let cpu_idx = usize::from(cpu.id());

        // Register participation for EPT shootdowns and flush any earlier
        // shootdown before entering the guest (Dekker ordering with unmap).
        self.space.resident[cpu_idx].store(true, Ordering::SeqCst);
        hw.invept.acknowledge_local(&hw.features, cpu);

        self.kick.target.store(cpu_idx + 1, Ordering::SeqCst);
        if self.kick.pending.swap(false, Ordering::SeqCst) {
            self.kick.target.store(0, Ordering::SeqCst);
            return Ok(VmExit::Preempted);
        }

        let launched = self.load_vmcs_local(cpu)?;
        self.write_host_vmcs_fields()?;
        self.write_guest_vmcs_fields(slice)?;

        // Save host non-VMCS MSRs, CR2, and XSAVE state, then load guest's.
        let host_cr2 = read_cr2();
        // SAFETY: syscall/GS MSRs are architectural in 64-bit mode.
        let host_star = unsafe { rdmsr(IA32_STAR) };
        // SAFETY: `IA32_LSTAR` is architectural in 64-bit mode.
        let host_lstar = unsafe { rdmsr(IA32_LSTAR) };
        // SAFETY: `IA32_CSTAR` is architectural in 64-bit mode.
        let host_cstar = unsafe { rdmsr(IA32_CSTAR) };
        // SAFETY: `IA32_SFMASK` is architectural in 64-bit mode.
        let host_sfmask = unsafe { rdmsr(IA32_SFMASK) };
        // SAFETY: `IA32_KERNEL_GS_BASE` is architectural in 64-bit mode.
        let host_kernel_gs = unsafe { rdmsr(IA32_KERNEL_GS_BASE) };
        let host_tsc_aux = if hw.features.enable_rdtscp {
            // SAFETY: `enable_rdtscp` verified RDTSCP support.
            unsafe { rdmsr(IA32_TSC_AUX) }
        } else {
            0
        };

        self.host_xstate.zero_header();
        // SAFETY: `host_xstate` is 64-byte aligned, sized for `host_xcr0`, and
        // its header is zeroed.
        unsafe { xsave64(self.host_xstate.as_mut_ptr()) };
        // SAFETY: `guest_xstate` is a valid 64-byte aligned XSAVE buffer while
        // `XCR0 == host_xcr0`, restoring/initializing all host-enabled components.
        unsafe { xrstor64(self.guest_xstate.as_ptr()) };
        if self.guest_xcr0 != hw.host_xcr0 {
            // SAFETY: `self.guest_xcr0` is a validated subset of `host_xcr0`.
            unsafe { write_xcr0(self.guest_xcr0) };
        }

        // SAFETY: loading guest CR2 before VM entry; host CR2 is restored below.
        unsafe { write_cr2(self.regs.cr2) };
        // SAFETY: loading guest `IA32_STAR`; host value is restored on exit.
        unsafe { wrmsr(IA32_STAR, self.regs.star) };
        // SAFETY: loading guest `IA32_LSTAR`; host value is restored on exit.
        unsafe { wrmsr(IA32_LSTAR, self.regs.lstar) };
        // SAFETY: loading guest `IA32_CSTAR`; host value is restored on exit.
        unsafe { wrmsr(IA32_CSTAR, self.regs.cstar) };
        // SAFETY: loading guest `IA32_SFMASK`; host value is restored on exit.
        unsafe { wrmsr(IA32_SFMASK, self.regs.sfmask) };
        // SAFETY: loading guest `IA32_KERNEL_GS_BASE`; host value is restored on exit.
        unsafe { wrmsr(IA32_KERNEL_GS_BASE, self.regs.kernel_gs_base) };
        if hw.features.enable_rdtscp {
            // SAFETY: loading guest `IA32_TSC_AUX`; host value is restored on exit.
            unsafe { wrmsr(IA32_TSC_AUX, self.regs.tsc_aux) };
        }

        let mut gprs = GuestGprs {
            regs: self.regs.gpr,
        };
        // SAFETY: local interrupts are masked, VMCS is loaded and populated,
        // and `gprs` is uniquely owned on the stack.
        let status = unsafe { helios_x86_vmx_enter(&raw mut gprs, u8::from(launched)) };

        // Immediately save guest non-VMCS state and restore host state.
        self.regs.gpr = gprs.regs;
        self.regs.cr2 = read_cr2();
        // SAFETY: reading guest `IA32_STAR` before restoring host value.
        self.regs.star = unsafe { rdmsr(IA32_STAR) };
        // SAFETY: reading guest `IA32_LSTAR` before restoring host value.
        self.regs.lstar = unsafe { rdmsr(IA32_LSTAR) };
        // SAFETY: reading guest `IA32_CSTAR` before restoring host value.
        self.regs.cstar = unsafe { rdmsr(IA32_CSTAR) };
        // SAFETY: reading guest `IA32_SFMASK` before restoring host value.
        self.regs.sfmask = unsafe { rdmsr(IA32_SFMASK) };
        // SAFETY: reading guest `IA32_KERNEL_GS_BASE` before restoring host value.
        self.regs.kernel_gs_base = unsafe { rdmsr(IA32_KERNEL_GS_BASE) };
        if hw.features.enable_rdtscp {
            // SAFETY: reading guest `IA32_TSC_AUX` before restoring host value.
            self.regs.tsc_aux = unsafe { rdmsr(IA32_TSC_AUX) };
        }

        // SAFETY: restoring host CR2 captured before entry.
        unsafe { write_cr2(host_cr2) };
        // SAFETY: restoring host `IA32_STAR` captured before entry.
        unsafe { wrmsr(IA32_STAR, host_star) };
        // SAFETY: restoring host `IA32_LSTAR` captured before entry.
        unsafe { wrmsr(IA32_LSTAR, host_lstar) };
        // SAFETY: restoring host `IA32_CSTAR` captured before entry.
        unsafe { wrmsr(IA32_CSTAR, host_cstar) };
        // SAFETY: restoring host `IA32_SFMASK` captured before entry.
        unsafe { wrmsr(IA32_SFMASK, host_sfmask) };
        // SAFETY: restoring host `IA32_KERNEL_GS_BASE` captured before entry.
        unsafe { wrmsr(IA32_KERNEL_GS_BASE, host_kernel_gs) };
        if hw.features.enable_rdtscp {
            // SAFETY: restoring host `IA32_TSC_AUX` captured before entry.
            unsafe { wrmsr(IA32_TSC_AUX, host_tsc_aux) };
        }

        if self.guest_xcr0 != hw.host_xcr0 {
            // SAFETY: restoring host `XCR0` before XSAVE/XRSTOR.
            unsafe { write_xcr0(hw.host_xcr0) };
        }
        self.guest_xstate.zero_header();
        // SAFETY: `guest_xstate` is 64-byte aligned, sized for `host_xcr0`, and
        // its header is zeroed.
        unsafe { xsave64(self.guest_xstate.as_mut_ptr()) };
        // SAFETY: `host_xstate` holds the host extended state saved above.
        unsafe { xrstor64(self.host_xstate.as_ptr()) };

        self.kick.target.store(0, Ordering::SeqCst);

        if status != 0 {
            let err = if status == 2 {
                vmr(field::VM_INSTRUCTION_ERROR).unwrap_or(0)
            } else {
                0
            };
            return Err(HvError::EntryFailed {
                status: u64::from(status) | (err << 8),
            });
        }

        // Entry succeeded: VMCS is now in the `launched` state on `cpu`.
        self.launched_epoch = hw.per_cpu[cpu_idx].load_epoch.load(Ordering::Relaxed);

        let raw_exit = self.read_guest_vmcs_fields()?;
        let mut ctx = ExitDecodeContext {
            vcpu_id: self.id,
            tsc_hz: hw.timebase.duration_to_ticks(Duration::from_secs(1)),
            features: &hw.features,
            host_xcr0: hw.host_xcr0,
            space: &self.space,
            regs: &mut self.regs,
            guest_xcr0: &mut self.guest_xcr0,
            interruptibility: &mut self.interruptibility,
            pending_exception: &mut self.pending_exception,
        };
        let (exit, completion) = decode_exit(raw_exit, &mut ctx)?;
        self.completion = completion;
        Ok(exit)
    }
}

// SAFETY: one executor owner drives the vCPU; `run` masks local interrupts,
// restores host CR2/MSRs/XSAVE/XCR0 and clears the kick target on every return
// path, and `Drop`/migration clear the VMCS on any previously owning processor
// before freeing or reloading it.
unsafe impl GuestVcpu for Vcpu {
    type Registers = Registers;
    type Kick = Kick;

    fn kick_handle(&self) -> Arc<Kick> {
        self.kick.clone()
    }

    fn prepare_run(
        &mut self,
        current: ProcessorId,
        _previous: Option<ProcessorId>,
        slice: Duration,
    ) -> Result<(), HvError> {
        if slice.is_zero() || current != current_processor() {
            return Err(HvError::InvalidVcpu);
        }
        self.prepared = Some((current, slice));
        Ok(())
    }

    fn run(&mut self) -> Result<VmExit, HvError> {
        if self.failed {
            return Err(HvError::Stopped);
        }
        if self.completion.is_some() {
            return Err(HvError::InvalidCompletion);
        }
        let (processor, slice) = self.prepared.take().ok_or(HvError::InvalidVcpu)?;
        // If this VMCS was last loaded on a different processor, clear it there
        // via IPI BEFORE masking local interrupts so IPIs cannot deadlock.
        if let Some(prev) = self.last_cpu
            && prev != processor
        {
            self.space
                .lease
                .hardware
                .clear_vmcs_on_remote(prev, self.vmcs.phys());
            self.last_cpu = None;
            self.launched_epoch = 0;
        }
        let result = with_local_interrupts_masked(|| self.enter(processor, slice));
        self.failed = result.is_err();
        result
    }

    async fn wait_for_interrupt(&mut self) -> Result<(), HvError> {
        if (self.pending_irq.is_some() && self.can_deliver_pending_irq())
            || (self.irq_window && self.can_inject_irq())
        {
            return Ok(());
        }
        core::future::pending().await
    }

    fn inject_irq(&mut self, irq: VirtualIrq) -> Result<bool, HvError> {
        let vector = u8::try_from(irq.number).map_err(|_| HvError::InvalidInterrupt)?;
        match irq.level {
            IrqLevel::Deassert => {
                if self.pending_irq == Some(vector) {
                    self.pending_irq = None;
                }
                Ok(true)
            }
            IrqLevel::Assert | IrqLevel::Pulse => {
                if !self.can_inject_irq() {
                    return Ok(false);
                }
                self.pending_irq = Some(vector);
                Ok(true)
            }
        }
    }

    fn set_irq_window(&mut self, enabled: bool) {
        self.irq_window = enabled;
    }

    fn reset(&mut self) -> Result<(), HvError> {
        let hw = &self.space.lease.hardware;
        self.regs = Registers::default();
        self.guest_xstate.reset_architectural(hw.mxcsr_mask);
        self.guest_xcr0 = 1;
        self.interruptibility = 0;
        self.pending_dbg_exceptions = 0;
        self.pending_irq = None;
        self.pending_exception = None;
        self.irq_window = false;
        self.vpid_dirty = true;
        self.prepared = None;
        self.completion = None;
        self.failed = false;
        self.kick.pending.store(false, Ordering::Release);
        Ok(())
    }

    fn get_regs(&mut self) -> Result<Registers, HvError> {
        if self.failed {
            return Err(HvError::Stopped);
        }
        Ok(self.regs)
    }

    fn set_regs(&mut self, registers: &Registers) -> Result<(), HvError> {
        if self.failed {
            return Err(HvError::Stopped);
        }
        let mut validated = *registers;
        validated.normalize_and_validate(self.space.lease.hardware.features.cr4_fixed1)?;
        self.regs = validated;
        Ok(())
    }

    fn complete_exit(&mut self, value: u64) -> Result<(), HvError> {
        let completion = self.completion.take().ok_or(HvError::InvalidCompletion)?;
        completion.apply(
            &mut self.regs,
            &mut self.interruptibility,
            &self.space,
            value,
        )
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        self.kick.target.store(0, Ordering::SeqCst);
        let vmcs_phys = self.vmcs.phys();
        if let Some(owner) = self.last_cpu {
            let current = current_processor();
            let hw = &self.space.lease.hardware;
            if owner == current {
                with_local_interrupts_masked(|| {
                    let slot = &hw.per_cpu[usize::from(current.id())];
                    if slot.vmx_on.load(Ordering::Relaxed)
                        && slot.loaded_vmcs.load(Ordering::Relaxed) == vmcs_phys
                    {
                        // SAFETY: this processor is in VMX root operation with
                        // interrupts masked and owns `vmcs_phys`.
                        unsafe {
                            let _ = vmclear(vmcs_phys);
                        }
                        slot.load_epoch.fetch_add(1, Ordering::AcqRel);
                        slot.loaded_vmcs.store(0, Ordering::Release);
                    }
                });
            } else {
                hw.clear_vmcs_on_remote(owner, vmcs_phys);
            }
        }
    }
}

#[inline]
fn vmw(field_id: u64, value: u64) -> Result<(), HvError> {
    // SAFETY: called only while this processor is in VMX root operation with
    // interrupts masked and a current VMCS loaded.
    unsafe { vmwrite(field_id, value) }.map_err(|status| HvError::EntryFailed {
        status: u64::from(status) | (field_id << 16),
    })
}

#[inline]
fn vmr(field_id: u64) -> Result<u64, HvError> {
    // SAFETY: called only while this processor is in VMX root operation with
    // interrupts masked and a current VMCS loaded.
    unsafe { vmread(field_id) }.map_err(|status| HvError::EntryFailed {
        status: u64::from(status) | (field_id << 16),
    })
}

fn write_segment(sel: u64, base: u64, limit: u64, ar: u64, seg: Segment) -> Result<(), HvError> {
    vmw(sel, u64::from(seg.selector))?;
    vmw(base, seg.base)?;
    vmw(limit, u64::from(seg.limit))?;
    vmw(ar, u64::from(seg.access_rights))
}

fn read_segment(sel: u64, base: u64, limit: u64, ar: u64) -> Result<Segment, HvError> {
    Ok(Segment {
        selector: vmr(sel)? as u16,
        base: vmr(base)?,
        limit: vmr(limit)? as u32,
        access_rights: vmr(ar)? as u32,
    })
}
