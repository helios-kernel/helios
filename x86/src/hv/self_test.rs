//! Hardware Intel VT-x self-tests compiled only into `HELIOS_HV_SELF_TEST`
//! images and executed under nested-VMX KVM (`qemu-system-x86_64 --accel kvm -cpu host`).

use alloc::vec::Vec;
use core::alloc::Layout;
use core::ptr::NonNull;
use core::time::Duration;

use helios_hal::cpu::{Cpu, ProcessorId, current_processor};
use helios_hal::hv::{
    GuestAddress, GuestRange, GuestVcpu, HvError, Hypervisor, IoAccess, IoWidth, IrqLevel,
    Stage2Space, VcpuKick, VirtualIrq, VmExit,
};
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::PageFlags;
use helios_kernel::{
    ProcessorControl, ProcessorLifecycle, allocate_user_run_zeroed_on, deallocate_user_run_on,
};
use triomphe::Arc;

use super::vmx::CR4_OSXSAVE;
use super::{DescriptorTable, Registers, Space, Vcpu};

struct TestPage {
    address: usize,
    owner: ProcessorId,
    layout: Layout,
}

impl TestPage {
    fn alloc(owner: ProcessorId) -> Self {
        let layout = Layout::from_size_align(PhysFrame::SIZE, PhysFrame::SIZE).unwrap();
        let address = allocate_user_run_zeroed_on(owner, layout)
            .unwrap()
            .as_ptr()
            .expose_provenance();
        Self {
            address,
            owner,
            layout,
        }
    }

    fn frame(&self) -> PhysFrame {
        PhysFrame::from_phys_addr(self.address)
    }

    fn as_mut_bytes(&mut self) -> &mut [u8; PhysFrame::SIZE] {
        let ptr = core::ptr::with_exposed_provenance_mut::<[u8; PhysFrame::SIZE]>(self.address);
        // SAFETY: `self` uniquely owns this zeroed 4 KiB frame from
        // `allocate_user_run_zeroed_on`.
        unsafe { &mut *ptr }
    }

    fn as_bytes(&self) -> &[u8; PhysFrame::SIZE] {
        let ptr = core::ptr::with_exposed_provenance::<[u8; PhysFrame::SIZE]>(self.address);
        // SAFETY: `self` uniquely owns this 4 KiB frame and callers only read
        // while no guest vCPU is concurrently executing.
        unsafe { &*ptr }
    }
}

impl Drop for TestPage {
    fn drop(&mut self) {
        deallocate_user_run_on(
            self.owner,
            NonNull::new(core::ptr::with_exposed_provenance_mut(self.address)).unwrap(),
            self.layout,
        );
    }
}

/// Cross-processor harness allowing BSP to migrate a live vCPU onto AP 1 and
/// observe remote `VMCLEAR` and `INVEPT` shootdowns.
pub(crate) struct Remote {
    request: helios_kernel::Mutex<Option<(Vcpu, Duration, bool)>>,
    reply: helios_kernel::Mutex<Option<(Vcpu, VmExit)>>,
    requested: helios_kernel::Notify,
    replied: helios_kernel::Notify,
}

impl Remote {
    pub(crate) fn new() -> Self {
        Self {
            request: helios_kernel::Mutex::new(None),
            reply: helios_kernel::Mutex::new(None),
            requested: helios_kernel::Notify::new(),
            replied: helios_kernel::Notify::new(),
        }
    }

    async fn enter(&self, vcpu: Vcpu) -> (Vcpu, VmExit) {
        self.enter_with(vcpu, Duration::from_millis(2), true).await
    }

    async fn enter_and_kick(&self, vcpu: Vcpu, slice: Duration) -> (Vcpu, VmExit) {
        let kick = vcpu.kick_handle();
        let reply = self.replied.notified();
        assert!(
            self.request
                .lock()
                .await
                .replace((vcpu, slice, false))
                .is_none()
        );
        self.requested.notify_one();
        // Wait until the remote processor has published its kick target and is
        // entering guest mode, then deliver the cross-pCPU kick IPI.
        while kick.target.load(core::sync::atomic::Ordering::Acquire) == 0 {
            helios_kernel::yield_now().await;
        }
        kick.kick();
        reply.await;
        self.reply.lock().await.take().unwrap()
    }

    async fn enter_with(&self, vcpu: Vcpu, slice: Duration, retry_preempt: bool) -> (Vcpu, VmExit) {
        let reply = self.replied.notified();
        assert!(
            self.request
                .lock()
                .await
                .replace((vcpu, slice, retry_preempt))
                .is_none()
        );
        self.requested.notify_one();
        reply.await;
        self.reply.lock().await.take().unwrap()
    }

    pub(crate) async fn serve(&self) {
        loop {
            self.requested.notified().await;
            let (mut vcpu, slice, retry_preempt) = self.request.lock().await.take().unwrap();
            let exit = loop {
                vcpu.prepare_run(current_processor(), None, slice).unwrap();
                match vcpu.run().unwrap() {
                    VmExit::Preempted if retry_preempt => helios_kernel::yield_now().await,
                    exit => break exit,
                }
            };
            assert!(self.reply.lock().await.replace((vcpu, exit)).is_none());
            self.replied.notify_all();
        }
    }
}

async fn run_until_exit(vcpu: &mut Vcpu, slice: Duration) -> VmExit {
    loop {
        vcpu.prepare_run(current_processor(), None, slice).unwrap();
        match vcpu.run().unwrap() {
            VmExit::Preempted => helios_kernel::yield_now().await,
            exit => return exit,
        }
    }
}

/// Writes a 64-bit IDT interrupt gate at `offset` in `data_page` targeting
/// `handler_rip` with kernel code selector `0x08`.
fn write_idt64_gate(page: &mut [u8; PhysFrame::SIZE], offset: usize, handler_rip: u64) {
    let mut gate = [0u8; 16];
    gate[0..2].copy_from_slice(&(handler_rip as u16).to_le_bytes());
    gate[2..4].copy_from_slice(&0x0008_u16.to_le_bytes()); // CS selector
    gate[4] = 0; // IST
    gate[5] = 0x8e; // Present, DPL=0, 64-bit Interrupt Gate
    gate[6..8].copy_from_slice(&((handler_rip >> 16) as u16).to_le_bytes());
    gate[8..12].copy_from_slice(&((handler_rip >> 32) as u32).to_le_bytes());
    page[offset..offset + 16].copy_from_slice(&gate);
}

pub(crate) async fn run(cpu: crate::X86Cpu, control: ProcessorControl<crate::X86Cpu>) {
    let owner = current_processor();
    let hv = cpu
        .hv()
        .expect("HV self-test requires nested Intel VT-x (--accel kvm -cpu host)");
    let slice = Duration::from_millis(2);

    // --- 1. Unrestricted Guest 16-bit real mode ---
    let mut real_page = TestPage::alloc(owner);
    // 16-bit real mode: mov ax, 0x1337; vmcall
    let real_code: [u8; 6] = [0xb8, 0x37, 0x13, 0x0f, 0x01, 0xc1];
    real_page.as_mut_bytes()[..real_code.len()].copy_from_slice(&real_code);
    let real_space = Arc::new(hv.create_space().unwrap());
    let real_range = GuestRange::new(GuestAddress(0x1000), PhysFrame::SIZE).unwrap();
    // SAFETY: `real_page` is uniquely owned and outlives `real_space`.
    unsafe {
        real_space
            .map_pages(
                real_range,
                &[real_page.frame()],
                PageFlags::READ | PageFlags::WRITE | PageFlags::EXECUTE,
            )
            .unwrap();
    }
    let mut real_vcpu = Space::create_vcpu(&real_space, 0).unwrap();
    let real_regs = Registers {
        rip: 0x1000,
        ..Registers::default()
    };
    real_vcpu.set_regs(&real_regs).unwrap();
    assert_eq!(
        run_until_exit(&mut real_vcpu, slice).await,
        VmExit::Hypercall { number: 0x1337 }
    );
    drop(real_vcpu);
    drop(real_space);
    drop(real_page);
    tracing::info!("HV self-test: 16-bit unrestricted guest ran and issued VMCALL");

    // --- 2. 64-bit long-mode guest setup (identity-mapped 0..4 GiB via 2 MiB PDs) ---
    let mut pml4_page = TestPage::alloc(owner);
    let mut pdpt_page = TestPage::alloc(owner);
    let mut pd_pages: Vec<TestPage> = (0..4).map(|_| TestPage::alloc(owner)).collect();
    let mut code_page = TestPage::alloc(owner);
    let mut data_page = TestPage::alloc(owner);

    const PML4_GPA: u64 = 0x0001_0000;
    const PDPT_GPA: u64 = 0x0001_1000;
    const PD0_GPA: u64 = 0x0001_2000;
    const CODE_GPA: u64 = 0x4000_0000;
    const DATA_GPA: u64 = 0x4001_0000;
    const GDT_OFFSET: usize = 0x200;
    const GDT_GPA: u64 = DATA_GPA + GDT_OFFSET as u64;
    const IDT_OFFSET: usize = 0x400;
    const IDT_GPA: u64 = DATA_GPA + IDT_OFFSET as u64;

    // PML4[0] -> PDPT_GPA | P | W
    pml4_page.as_mut_bytes()[0..8].copy_from_slice(&(PDPT_GPA | 0x3).to_le_bytes());
    // PDPT[0..4] -> PD0..PD3 | P | W
    for i in 0..4u64 {
        let off = (i as usize) * 8;
        pdpt_page.as_mut_bytes()[off..off + 8]
            .copy_from_slice(&((PD0_GPA + i * 0x1000) | 0x3).to_le_bytes());
    }
    // Each PD maps 512 x 2 MiB = 1 GiB (identity-mapped 0..4 GiB, covers CODE, DATA, and 0x9000_0000 MMIO).
    for (gb, pd) in pd_pages.iter_mut().enumerate() {
        let buf = pd.as_mut_bytes();
        for entry in 0..512u64 {
            let gpa = ((gb as u64) << 30) | (entry << 21);
            let pde = gpa | 0x83; // P | W | PS (2 MiB)
            let off = (entry as usize) * 8;
            buf[off..off + 8].copy_from_slice(&pde.to_le_bytes());
        }
    }

    // Build 64-bit guest code stream at fixed offsets inside `code_page`:
    //   0x00: eb fe                         ; jmp $ (infinite loop for preemption timer)
    //   0x02: f4                            ; hlt
    //   0x03: ee                            ; out dx, al
    //   0x04: 66 ed                         ; in ax, dx
    //   0x06: f3 6e                         ; rep outsb
    //   0x08: f3 6c                         ; rep insb
    //   0x0a: 48 89 03                      ; mov [rbx], rax (64-bit MMIO write)
    //   0x0d: 48 8b 03                      ; mov rax, [rbx] (64-bit MMIO read)
    //   0x10: 0f a2                         ; cpuid
    //   0x12: 0f 01 c1                      ; vmcall
    //   0x15: 0f 32                         ; rdmsr
    //   0x17: 0f 01 c1                      ; vmcall
    //   0x1a: 0f 01 d1                      ; xsetbv
    //   0x1d: 0f 01 c1                      ; vmcall
    //   0x20: fb 90 f4                      ; sti; nop; hlt (for IRQ-window -> delivery)
    //   0x30: b8 40 00 00 00 0f 01 c1 48 cf ; ISR[0x40]: mov eax, 0x40; vmcall; iretq
    let code = code_page.as_mut_bytes();
    code[0x00..0x02].copy_from_slice(&[0xeb, 0xfe]);
    code[0x02] = 0xf4;
    code[0x03] = 0xee;
    code[0x04..0x06].copy_from_slice(&[0x66, 0xed]);
    code[0x06..0x08].copy_from_slice(&[0xf3, 0x6e]);
    code[0x08..0x0a].copy_from_slice(&[0xf3, 0x6c]);
    code[0x0a..0x0d].copy_from_slice(&[0x48, 0x89, 0x03]);
    code[0x0d..0x10].copy_from_slice(&[0x48, 0x8b, 0x03]);
    code[0x10..0x12].copy_from_slice(&[0x0f, 0xa2]);
    code[0x12..0x15].copy_from_slice(&[0x0f, 0x01, 0xc1]);
    code[0x15..0x17].copy_from_slice(&[0x0f, 0x32]);
    code[0x17..0x1a].copy_from_slice(&[0x0f, 0x01, 0xc1]);
    code[0x1a..0x1d].copy_from_slice(&[0x0f, 0x01, 0xd1]);
    code[0x1d..0x20].copy_from_slice(&[0x0f, 0x01, 0xc1]);
    code[0x20..0x23].copy_from_slice(&[0xfb, 0x90, 0xf4]);
    code[0x30..0x3a].copy_from_slice(&[0xb8, 0x40, 0x00, 0x00, 0x00, 0x0f, 0x01, 0xc1, 0x48, 0xcf]);

    // Seed string-PIO source bytes at DATA_GPA + 0x00..0x02, 64-bit GDT at
    // DATA_GPA + GDT_OFFSET (null, 0x08 code64, 0x10 data), and IDT[0x40].
    let data = data_page.as_mut_bytes();
    data[0..2].copy_from_slice(&[0x55, 0xaa]);
    data[GDT_OFFSET + 8..GDT_OFFSET + 16].copy_from_slice(&0x00af_9b00_0000_ffff_u64.to_le_bytes());
    data[GDT_OFFSET + 16..GDT_OFFSET + 24]
        .copy_from_slice(&0x00cf_9300_0000_ffff_u64.to_le_bytes());
    write_idt64_gate(data, IDT_OFFSET + 0x40 * 16, CODE_GPA + 0x30);

    let space = Arc::new(hv.create_space().unwrap());
    let code_range = GuestRange::new(GuestAddress(CODE_GPA), PhysFrame::SIZE).unwrap();
    // SAFETY: empty frame slice fails range validation before mapping.
    let empty_map = unsafe { space.map_pages(code_range, &[], PageFlags::READ) };
    assert_eq!(empty_map, Err(HvError::InvalidRange));
    assert!(!space.contains(code_range.start()));

    let pt_range = GuestRange::new(GuestAddress(PML4_GPA), 6 * PhysFrame::SIZE).unwrap();
    let pt_frames = [
        pml4_page.frame(),
        pdpt_page.frame(),
        pd_pages[0].frame(),
        pd_pages[1].frame(),
        pd_pages[2].frame(),
        pd_pages[3].frame(),
    ];
    let data_range = GuestRange::new(GuestAddress(DATA_GPA), PhysFrame::SIZE).unwrap();
    // SAFETY: all test pages are uniquely owned and outlive `space`.
    unsafe {
        space
            .map_pages(pt_range, &pt_frames, PageFlags::READ | PageFlags::WRITE)
            .unwrap();
    }
    // SAFETY: `code_page` is uniquely owned and outlives `space`.
    unsafe {
        space
            .map_pages(
                code_range,
                &[code_page.frame()],
                PageFlags::READ | PageFlags::EXECUTE,
            )
            .unwrap();
    }
    // SAFETY: `data_page` is uniquely owned and outlives `space`.
    unsafe {
        space
            .map_pages(
                data_range,
                &[data_page.frame()],
                PageFlags::READ | PageFlags::WRITE,
            )
            .unwrap();
    }

    let mut vcpu = Space::create_vcpu(&space, 0).unwrap();
    let mut regs = Registers::long_mode(CODE_GPA, DATA_GPA + 0xfe0, PML4_GPA);
    regs.gdtr = DescriptorTable {
        base: GDT_GPA,
        limit: 0x17,
    };
    regs.idtr = DescriptorTable {
        base: IDT_GPA,
        limit: 0x0fff,
    };
    vcpu.set_regs(&regs).unwrap();

    // --- 3. VMX Preemption Timer ---
    vcpu.prepare_run(current_processor(), None, Duration::from_millis(1))
        .unwrap();
    assert_eq!(vcpu.run().unwrap(), VmExit::Preempted);
    tracing::info!("HV self-test: infinite guest preempted by VMX preemption timer");

    // --- 4. HLT exit ---
    regs.rip = CODE_GPA + 0x02;
    vcpu.set_regs(&regs).unwrap();
    assert_eq!(run_until_exit(&mut vcpu, slice).await, VmExit::Halt);
    assert_eq!(vcpu.get_regs().unwrap().rip, CODE_GPA + 0x03);
    tracing::info!("HV self-test: HLT exited cleanly");

    // --- 5. PIO (OUT, IN, REP OUTSB, REP INSB) ---
    regs.rip = CODE_GPA + 0x03;
    regs.gpr[0] = 0x41; // AL
    regs.gpr[2] = 0x3f8; // DX
    vcpu.set_regs(&regs).unwrap();
    assert_eq!(
        run_until_exit(&mut vcpu, slice).await,
        VmExit::IoPort {
            port: 0x3f8,
            access: IoAccess::Write {
                width: IoWidth::Byte,
                value: 0x41
            }
        }
    );
    vcpu.complete_exit(0).unwrap();
    assert_eq!(vcpu.get_regs().unwrap().rip, CODE_GPA + 0x04);

    // IN AX, DX from port 0x3f9
    let mut regs = vcpu.get_regs().unwrap();
    regs.gpr[0] = 0xaaaa_bbbb_0000_0000;
    regs.gpr[2] = 0x3f9;
    vcpu.set_regs(&regs).unwrap();
    assert_eq!(
        run_until_exit(&mut vcpu, slice).await,
        VmExit::IoPort {
            port: 0x3f9,
            access: IoAccess::Read {
                width: IoWidth::Word
            }
        }
    );
    vcpu.complete_exit(0x1234).unwrap();
    let regs = vcpu.get_regs().unwrap();
    assert_eq!(regs.gpr[0], 0xaaaa_bbbb_0000_1234);
    assert_eq!(regs.rip, CODE_GPA + 0x06);

    // REP OUTSB (2 bytes: 0x55, 0xaa) to port 0x80
    let mut regs = regs;
    regs.gpr[1] = 2; // RCX
    regs.gpr[2] = 0x80; // DX
    regs.gpr[6] = DATA_GPA; // RSI
    vcpu.set_regs(&regs).unwrap();
    for expected in [0x55_u64, 0xaa] {
        assert_eq!(
            run_until_exit(&mut vcpu, slice).await,
            VmExit::IoPort {
                port: 0x80,
                access: IoAccess::Write {
                    width: IoWidth::Byte,
                    value: expected
                }
            }
        );
        vcpu.complete_exit(0).unwrap();
    }
    let regs = vcpu.get_regs().unwrap();
    assert_eq!(regs.gpr[1], 0);
    assert_eq!(regs.gpr[6], DATA_GPA + 2);
    assert_eq!(regs.rip, CODE_GPA + 0x08);

    // REP INSB (2 bytes: 0x77, 0x88) from port 0x81 into DATA_GPA + 0x10
    let mut regs = regs;
    regs.gpr[1] = 2; // RCX
    regs.gpr[2] = 0x81; // DX
    regs.gpr[7] = DATA_GPA + 0x10; // RDI
    vcpu.set_regs(&regs).unwrap();
    for val in [0x77_u64, 0x88] {
        assert_eq!(
            run_until_exit(&mut vcpu, slice).await,
            VmExit::IoPort {
                port: 0x81,
                access: IoAccess::Read {
                    width: IoWidth::Byte
                }
            }
        );
        vcpu.complete_exit(val).unwrap();
    }
    assert_eq!(&data_page.as_bytes()[0x10..0x12], &[0x77, 0x88]);
    tracing::info!("HV self-test: PIO (OUT/IN/REP OUTSB/REP INSB) verified");

    // --- 6. MMIO Write and Read (EPT violation + decoder) ---
    let mut regs = vcpu.get_regs().unwrap();
    regs.rip = CODE_GPA + 0x0a;
    regs.gpr[0] = 0x1234_5678_9abc_def0; // RAX
    regs.gpr[3] = 0x9000_0000; // RBX
    vcpu.set_regs(&regs).unwrap();
    assert_eq!(
        run_until_exit(&mut vcpu, slice).await,
        VmExit::Mmio {
            address: GuestAddress(0x9000_0000),
            access: IoAccess::Write {
                width: IoWidth::Qword,
                value: 0x1234_5678_9abc_def0
            }
        }
    );
    vcpu.complete_exit(0).unwrap();

    let mut regs = vcpu.get_regs().unwrap();
    assert_eq!(regs.rip, CODE_GPA + 0x0d);
    regs.gpr[3] = 0x9000_0008;
    vcpu.set_regs(&regs).unwrap();
    assert_eq!(
        run_until_exit(&mut vcpu, slice).await,
        VmExit::Mmio {
            address: GuestAddress(0x9000_0008),
            access: IoAccess::Read {
                width: IoWidth::Qword
            }
        }
    );
    vcpu.complete_exit(0xdead_beef_cafe_babe).unwrap();
    let regs = vcpu.get_regs().unwrap();
    assert_eq!(regs.gpr[0], 0xdead_beef_cafe_babe);
    assert_eq!(regs.rip, CODE_GPA + 0x10);
    tracing::info!("HV self-test: MMIO write and read decoded and completed");

    // --- 7. CPUID, MSR, and XSETBV ---
    let mut regs = regs;
    regs.gpr[0] = 0x4000_0000;
    regs.gpr[1] = 0;
    vcpu.set_regs(&regs).unwrap();
    assert_eq!(
        run_until_exit(&mut vcpu, slice).await,
        VmExit::Hypercall {
            number: 0x4000_0000
        }
    );
    let regs = vcpu.get_regs().unwrap();
    assert_eq!(regs.gpr[3], u64::from(u32::from_le_bytes(*b"Heli")));
    assert_eq!(regs.gpr[1], u64::from(u32::from_le_bytes(*b"osHV")));

    // RDMSR IA32_APIC_BASE (0x1b)
    let mut regs = regs;
    regs.rip = CODE_GPA + 0x15;
    regs.gpr[1] = 0x1b;
    vcpu.set_regs(&regs).unwrap();
    assert_eq!(
        run_until_exit(&mut vcpu, slice).await,
        VmExit::Msr {
            register: 0x1b,
            access: IoAccess::Read {
                width: IoWidth::Qword
            }
        }
    );
    vcpu.complete_exit(0x0000_0001_fee0_0900).unwrap();
    assert_eq!(
        run_until_exit(&mut vcpu, slice).await,
        VmExit::Hypercall {
            number: 0xfee0_0900
        }
    );
    assert_eq!(vcpu.get_regs().unwrap().gpr[2], 1);

    // XSETBV with CR4.OSXSAVE enabled
    let mut regs = vcpu.get_regs().unwrap();
    regs.rip = CODE_GPA + 0x1a;
    regs.cr4 |= CR4_OSXSAVE;
    regs.gpr[1] = 0; // XCR0
    regs.gpr[0] = 3; // x87 | SSE
    regs.gpr[2] = 0;
    vcpu.set_regs(&regs).unwrap();
    assert_eq!(
        run_until_exit(&mut vcpu, slice).await,
        VmExit::Hypercall { number: 3 }
    );
    tracing::info!("HV self-test: CPUID, MSR, and XSETBV verified");

    // --- 8. Virtual IRQ injection (masked -> interrupt-window -> IDT delivery) ---
    let mut regs = vcpu.get_regs().unwrap();
    regs.rip = CODE_GPA + 0x20; // sti; nop; hlt
    regs.rflags &= !(1 << 9); // IF = 0
    vcpu.set_regs(&regs).unwrap();
    assert!(
        !vcpu
            .inject_irq(VirtualIrq {
                number: 0x40,
                level: IrqLevel::Pulse
            })
            .unwrap(),
        "inject_irq must return false while guest RFLAGS.IF == 0"
    );
    vcpu.set_irq_window(true);
    assert_eq!(run_until_exit(&mut vcpu, slice).await, VmExit::IrqWindow);
    assert!(
        vcpu.inject_irq(VirtualIrq {
            number: 0x40,
            level: IrqLevel::Pulse
        })
        .unwrap(),
        "inject_irq must succeed at interrupt window"
    );
    vcpu.set_irq_window(false);
    assert_eq!(
        run_until_exit(&mut vcpu, slice).await,
        VmExit::Hypercall { number: 0x40 }
    );
    tracing::info!("HV self-test: masked IRQ -> interrupt-window -> IDT delivery verified");

    // --- 9. SMP pCPU migration (VMCLEAR IPI), cross-pCPU VcpuKick, and EPT shootdowns ---
    assert!(
        cpu.processor_count() >= 2,
        "HV SMP self-test requires at least two processors"
    );
    let mut regs = vcpu.get_regs().unwrap();
    regs.rip = CODE_GPA + 0x12; // vmcall
    regs.gpr[0] = 42;
    vcpu.set_regs(&regs).unwrap();
    let (returned, exit) = cpu.platform_state().hv_test().enter(vcpu).await;
    vcpu = returned;
    assert_eq!(exit, VmExit::Hypercall { number: 42 });
    tracing::info!("HV self-test: vCPU migrated from pCPU 0 to pCPU 1 (remote VMCLEAR)");

    // Cross-pCPU VcpuKick: run infinite loop on pCPU 1 with a 5 s slice and
    // kick it from pCPU 0 once pCPU 1 has entered guest mode.
    let mut regs = vcpu.get_regs().unwrap();
    regs.rip = CODE_GPA; // jmp $
    vcpu.set_regs(&regs).unwrap();
    let start_ticks = cpu.now().ticks();
    let (returned, exit) = cpu
        .platform_state()
        .hv_test()
        .enter_and_kick(vcpu, Duration::from_secs(5))
        .await;
    vcpu = returned;
    let elapsed_ms = cpu
        .timebase()
        .ticks_to_nanos(cpu.now().ticks().saturating_sub(start_ticks))
        / 1_000_000;
    assert_eq!(exit, VmExit::Preempted);
    assert!(
        elapsed_ms < 2_000,
        "VcpuKick did not preempt remote vCPU promptly ({elapsed_ms} ms)"
    );
    tracing::info!(
        elapsed_ms,
        "HV self-test: cross-pCPU VcpuKick preempted remote vCPU"
    );

    space
        .protect_pages(code_range, PageFlags::READ)
        .await
        .unwrap();
    let mut regs = vcpu.get_regs().unwrap();
    regs.rip = CODE_GPA + 0x12;
    vcpu.set_regs(&regs).unwrap();
    let (returned, exit) = cpu.platform_state().hv_test().enter(vcpu).await;
    vcpu = returned;
    assert_eq!(
        exit,
        VmExit::Stage2Fault {
            address: GuestAddress(CODE_GPA + 0x12),
            access: PageFlags::EXECUTE
        }
    );
    tracing::info!("HV self-test: remote EPT protect shootdown acknowledged");

    space
        .protect_pages(code_range, PageFlags::READ | PageFlags::EXECUTE)
        .await
        .unwrap();
    let mut regs = vcpu.get_regs().unwrap();
    regs.rip = CODE_GPA + 0x12;
    regs.gpr[0] = 42;
    vcpu.set_regs(&regs).unwrap();
    let (returned, exit) = cpu.platform_state().hv_test().enter(vcpu).await;
    vcpu = returned;
    assert_eq!(exit, VmExit::Hypercall { number: 42 });

    space.unmap_pages(code_range).await.unwrap();
    let mut regs = vcpu.get_regs().unwrap();
    regs.rip = CODE_GPA + 0x12;
    vcpu.set_regs(&regs).unwrap();
    let (returned, exit) = cpu.platform_state().hv_test().enter(vcpu).await;
    vcpu = returned;
    assert_eq!(
        exit,
        VmExit::Stage2Fault {
            address: GuestAddress(CODE_GPA + 0x12),
            access: PageFlags::EXECUTE
        }
    );
    tracing::info!("HV self-test: remote EPT unmap shootdown acknowledged");

    // Drop vcpu on pCPU 0 while its VMCS was last loaded on pCPU 1 (exercises
    // remote VMCLEAR on Drop), then drop Space (exercises remote INVEPT on Drop).
    drop(vcpu);
    drop(space);
    drop(code_page);
    drop(data_page);
    drop(pd_pages);
    drop(pdpt_page);
    drop(pml4_page);

    // --- 10. CPU offline/online lifecycle (VMXOFF -> INIT/SIPI -> VMXON) ---
    if cpu.processor_count() >= 3 {
        let target = ProcessorId::new(2);
        assert!(
            control.is_online(target),
            "HV lifecycle test expects processor 2 online"
        );
        control.offline(target).await.unwrap();
        assert!(!control.is_online(target));
        control.online(target).await.unwrap();
        assert!(control.is_online(target));
        tracing::info!("HV self-test: processor offline/online VMXOFF/VMXON lifecycle completed");
    }

    tracing::info!("HV self-test: complete");
}
