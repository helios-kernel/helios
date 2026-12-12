use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::ops::Range;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;

use helios_hal::vmm::VirtAddr as UserVirtAddr;
use helios_kernel::{
    KernelException, KernelExceptionCause, KernelExceptionDispatch, StackFault, UserPageFault,
    WriteFaultAction,
};
use spin::Once;
use x86_64::VirtAddr;
use x86_64::instructions::segmentation::{CS, DS, ES, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::registers::control::Cr2;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable};
use x86_64::structures::idt::InterruptDescriptorTable;
use x86_64::structures::tss::TaskStateSegment;

use crate::smp;
use crate::vmm;

const PAGE_FAULT_PRESENT: u64 = 1 << 0;
const PAGE_FAULT_WRITE: u64 = 1 << 1;
const PAGE_FAULT_INSTRUCTION_FETCH: u64 = 1 << 4;
const DOUBLE_FAULT_VECTOR: u64 = 8;
const PAGE_FAULT_VECTOR: u64 = 14;
/// System V red zone kept untouched below an interrupted stack pointer when
/// placing a swap-fault frame and XSAVE area on the faulting stack.
const RED_ZONE_BYTES: usize = 128;
/// `XSAVE64` and `XRSTOR64` require a 64-byte-aligned buffer (Intel SDM Vol. 2C).
const XSAVE_ALIGNMENT: usize = 64;
/// Offset and length of the XSAVE header (`XSTATE_BV`, `XCOMP_BV`, reserved);
/// zeroed before `XSAVE64` so `XRSTOR64` never faults on stack garbage.
const XSAVE_HEADER_OFFSET: usize = 512;
const XSAVE_HEADER_BYTES: usize = 64;
/// Active `XCR0` XSAVE area size, rounded up to [`XSAVE_ALIGNMENT`], recorded
/// once at processor bring-up so swap faults avoid a `CPUID` VM exit.
static XSAVE_AREA_BYTES: Once<usize> = Once::new();
/// Interrupt-stack-table slots, as `set_stack_index` counts them.
const PAGE_FAULT_IST_INDEX: u16 = 0;
const DOUBLE_FAULT_IST_INDEX: u16 = 1;
/// The slot every external interrupt is taken on. Delivered with no
/// IST, an interrupt pushes its frame onto the interrupted stack, and
/// when that stack is a fiber stack whose next page is still reserved
/// the push itself faults during delivery: the page fault is delivered
/// instead, the dispatcher commits the page and returns to the
/// interrupted instruction, and the interrupt — which the local APIC
/// already moved from IRR to ISR — never runs and never gets an EOI, so
/// PPR withholds its whole priority class on that processor, timer and
/// wake IPI included (#421).
const INTERRUPT_IST_INDEX: u16 = 2;
/// One exception stack. The runtime's trap handler and a panic's
/// formatting both run on it; AArch64 sizes its exception stack the same.
pub(crate) const EXCEPTION_STACK_BYTES: usize = 64 * 1024;
/// The value `ProcessorRuntime::probe_fault` takes once the boot-time
/// page-fault probe has been resolved, distinct from every page address.
const PROBE_RESOLVED: usize = usize::MAX;
pub(crate) const TIMER_INTERRUPT_VECTOR: u8 = 0x20;
/// The wake IPI and the TLB-shootdown IPI sit in priority class 14
/// (vector bits 7:4), above every device vector, the timer and the APIC
/// error vector, which all sit below class 4. The local APIC delivers a
/// vector only when its class is above the task-priority register's, so
/// a processor can hold off everything but these two by raising the
/// register to [`WAKE_ONLY_TASK_PRIORITY`] (`Cpu::mask_to_wake_only`).
/// The stubs in `exceptions.S` push these constants, passed to the
/// assembler as `const` operands, so the stub and the dispatcher cannot
/// disagree; a const assertion below puts every other vector the IDT
/// installs at or below the mask.
pub(crate) const WAKE_INTERRUPT_VECTOR: u8 = 0xe1;
pub(crate) const TLB_SHOOTDOWN_INTERRUPT_VECTOR: u8 = 0xe2;
pub(crate) const HV_IPI_INTERRUPT_VECTOR: u8 = 0xe3;
pub(crate) const SERIALIZE_IPI_INTERRUPT_VECTOR: u8 = 0xe4;
/// The `CR8` value that passes only priority class 14 and above: `CR8`
/// holds the task-priority class in bits 3:0, and a vector is delivered
/// when its class is greater than it.
pub(crate) const WAKE_ONLY_TASK_PRIORITY: u64 = 0xd;
pub(crate) const APIC_ERROR_INTERRUPT_VECTOR: u8 = 0x23;
/// Local-APIC spurious-interrupt vector, programmed into `XAPIC_SVR` and
/// `IA32_X2APIC_SIVR`.
///
/// The IDT entry points at `helios_x86_interrupt_spurious`, which executes
/// `iretq` directly without issuing an EOI (Intel SDM Vol. 3A §10.9). Bits
/// 3:0 are all set (`0xff`) for compatibility with local APICs that hardwire
/// the low nibble of SVR to `0xf`. Spurious deliveries bypass TPR (`CR8`).
pub(crate) const SPURIOUS_INTERRUPT_VECTOR: u8 = 0xff;
/// Whether the local APIC holds every one of `vectors` pending while
/// `CR8` is [`WAKE_ONLY_TASK_PRIORITY`]: a vector is delivered only when
/// its priority class (bits 7:4) is greater than `CR8`.
const fn held_by_wake_only_mask(vectors: &[u8]) -> bool {
    let mut index = 0;
    while index < vectors.len() {
        if (vectors[index] >> 4) as u64 > WAKE_ONLY_TASK_PRIORITY {
            return false;
        }
        index += 1;
    }
    true
}
const _: () = {
    assert!((WAKE_INTERRUPT_VECTOR >> 4) as u64 > WAKE_ONLY_TASK_PRIORITY);
    assert!((TLB_SHOOTDOWN_INTERRUPT_VECTOR >> 4) as u64 > WAKE_ONLY_TASK_PRIORITY);
    assert!((HV_IPI_INTERRUPT_VECTOR >> 4) as u64 > WAKE_ONLY_TASK_PRIORITY);
    assert!((SERIALIZE_IPI_INTERRUPT_VECTOR >> 4) as u64 > WAKE_ONLY_TASK_PRIORITY);
    assert!(SPURIOUS_INTERRUPT_VECTOR as u16 >= 0x20);
    assert!(SPURIOUS_INTERRUPT_VECTOR & 0x0f == 0x0f);
    assert!(SPURIOUS_INTERRUPT_VECTOR != WAKE_INTERRUPT_VECTOR);
    assert!(SPURIOUS_INTERRUPT_VECTOR != TLB_SHOOTDOWN_INTERRUPT_VECTOR);
    assert!(SPURIOUS_INTERRUPT_VECTOR != HV_IPI_INTERRUPT_VECTOR);
    assert!(SPURIOUS_INTERRUPT_VECTOR != SERIALIZE_IPI_INTERRUPT_VECTOR);
    // Every other external vector the IDT installs below.
    assert!(held_by_wake_only_mask(&[
        TIMER_INTERRUPT_VECTOR,
        APIC_ERROR_INTERRUPT_VECTOR,
        NETWORK_INTERRUPT_VECTOR,
        HOST_FS_INTERRUPT_VECTOR,
        ENTROPY_INTERRUPT_VECTOR,
        VSOCK_INTERRUPT_VECTOR,
        DISPLAY_INTERRUPT_VECTOR,
        SOUND_INTERRUPT_VECTOR,
        DEBUG_SERIAL_INTERRUPT_VECTOR,
        SCI_INTERRUPT_VECTOR,
    ]));
    assert!(held_by_wake_only_mask(&NETWORK_QUEUE_INTERRUPT_VECTORS));
    assert!(held_by_wake_only_mask(&INPUT_INTERRUPT_VECTORS));
    assert!(held_by_wake_only_mask(&BLOCK_INTERRUPT_VECTORS));
    assert!(held_by_wake_only_mask(&DEVICE_INTERRUPT_VECTORS));
};
/// MSI-X vectors for the PCI devices the kernel drives. One vector per
/// device keeps dispatch a direct lookup in [`DeviceInterruptRoutes`]
/// without a shared interrupt-status scan.
/// The network device's configuration-change message. Its queue pairs
/// have vectors of their own, one per processor that drains one.
pub(crate) const NETWORK_INTERRUPT_VECTOR: u8 = 0x30;
/// Queue pairs the backend hands a vector of their own, each delivered
/// to the local APIC of the processor whose shard drains that pair.
/// A machine with more processors than this shares the last vector,
/// which costs a cross-core hand-off for the tail pairs but never drops
/// their completions.
pub(crate) const MAX_NETWORK_QUEUE_VECTORS: usize = 8;
/// One IDT vector per steered queue pair, contiguous so the dispatch is
/// a subtraction rather than a table search.
pub(crate) const NETWORK_QUEUE_INTERRUPT_VECTORS: [u8; MAX_NETWORK_QUEUE_VECTORS] =
    [0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
pub(crate) const HOST_FS_INTERRUPT_VECTOR: u8 = 0x31;
pub(crate) const ENTROPY_INTERRUPT_VECTOR: u8 = 0x32;
pub(crate) const VSOCK_INTERRUPT_VECTOR: u8 = 0x37;
pub(crate) const DISPLAY_INTERRUPT_VECTOR: u8 = 0x38;
/// One vector per input device the routing table can hold: a machine
/// with a desktop presents its keyboard, its pointer and its tablet as
/// separate functions, and each of them reports on its own message.
pub(crate) const INPUT_INTERRUPT_VECTORS: [u8; helios_kernel::MAX_INPUT_DEVICES] =
    [0x39, 0x3a, 0x3b, 0x3c];
/// The sound device's message. One vector: a machine carries one sound
/// card, and its four queues share the interrupt the transport delivers.
pub(crate) const SOUND_INTERRUPT_VECTOR: u8 = 0x3d;
/// COM1's interrupt, the one device vector that is not an MSI-X
/// message: the UART raises ISA IRQ 4 and an I/O APIC redirection entry
/// translates that line into this local-APIC vector.
pub(crate) const DEBUG_SERIAL_INTERRUPT_VECTOR: u8 = 0x3e;
/// The ACPI SCI, the other line an I/O APIC entry translates: firmware
/// raises it for a general-purpose event, which is how a hypervisor
/// announces a hot-added or hot-removed vCPU. It is routed to the
/// bootstrap processor and dispatched beside, not through, the device
/// routes (`smp::handle_sci_interrupt`).
pub(crate) const SCI_INTERRUPT_VECTOR: u8 = 0x3f;
/// One vector per block device the routing table can hold: the platform
/// exposes the boot image and the kernel's own disk as separate
/// functions, and each of them delivers its completions on its own
/// message.
pub(crate) const BLOCK_INTERRUPT_VECTORS: [u8; helios_kernel::MAX_BLOCK_DEVICES] =
    [0x33, 0x34, 0x35, 0x36];
/// MSI-X vectors reserved for non-virtio PCI devices granted to user-mode
/// drivers. One vector per granted interrupt source keeps masking and
/// dispatch O(1) without sharing lines with kernel-driven devices.
pub(crate) const DEVICE_INTERRUPT_VECTORS: [u8; helios_kernel::MAX_DEVICE_INTERRUPTS] = [
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
];

/// Device interrupt routing table for this backend, keyed by IDT vector.
///
/// The memory balloon has no slot to fill: its PCI function carries no
/// MSI-X capability, and `balloon` reads its interrupt status on the
/// kernel timer instead.
pub(crate) type DeviceInterruptRoutes = helios_kernel::ExternalInterruptRoutes<
    u8,
    crate::net::VirtioNetworkInterrupt,
    crate::host_fs::HostFsTransportService,
    crate::entropy::VirtioEntropyDevice,
    core::convert::Infallible,
    crate::vsock::VirtioVsockFunction,
    crate::gpu::VirtioDisplayDevice,
    crate::input::VirtioInputFunction,
    crate::snd::VirtioSoundDevice,
    crate::block::VirtioBlockDevice,
    helios_kernel::DebugSerialInterrupt<crate::DebugSerial>,
>;

global_asm!(
    include_str!("exceptions.S"),
    wake_vector = const WAKE_INTERRUPT_VECTOR,
    tlb_shootdown_vector = const TLB_SHOOTDOWN_INTERRUPT_VECTOR,
    hv_ipi_vector = const HV_IPI_INTERRUPT_VECTOR,
    serialize_ipi_vector = const SERIALIZE_IPI_INTERRUPT_VECTOR,
    rflags_offset = const EXCEPTION_FRAME_RFLAGS_OFFSET,
    rflags_if = const RFLAGS_INTERRUPT_FLAG,
    native_users = const cfg!(feature = "native-users") as u8,
);

// SAFETY: these symbols are defined in `exceptions.S` with the C ABI expected
// by the IDT exception stubs.
#[cfg(feature = "native-users")]
unsafe extern "C" {
    fn helios_x86_exception_debug();
    fn helios_x86_exception_overflow();
    fn helios_x86_exception_bound();
    fn helios_x86_exception_device_unavailable();
    fn helios_x86_exception_invalid_tss();
    fn helios_x86_exception_segment_missing();
    fn helios_x86_exception_stack_segment();
    fn helios_x86_exception_alignment();
    fn helios_x86_exception_control_protection();
}

// SAFETY: these symbols are defined in `exceptions.S` with the C ABI expected
// by the IDT exception and interrupt stubs.
unsafe extern "C" {
    fn helios_x86_exception_divide_error();
    fn helios_x86_exception_breakpoint();
    fn helios_x86_exception_invalid_opcode();
    fn helios_x86_exception_double_fault();
    fn helios_x86_exception_general_protection();
    fn helios_x86_exception_page_fault();
    fn helios_x86_exception_x87_floating_point();
    fn helios_x86_exception_simd_floating_point();
    fn helios_x86_interrupt_timer();
    fn helios_x86_interrupt_wake();
    fn helios_x86_interrupt_apic_error();
    fn helios_x86_interrupt_tlb_shootdown();
    fn helios_x86_interrupt_hv_ipi();
    fn helios_x86_interrupt_serialize_ipi();
    fn helios_x86_interrupt_network();
    fn helios_x86_interrupt_network_queue_0();
    fn helios_x86_interrupt_network_queue_1();
    fn helios_x86_interrupt_network_queue_2();
    fn helios_x86_interrupt_network_queue_3();
    fn helios_x86_interrupt_network_queue_4();
    fn helios_x86_interrupt_network_queue_5();
    fn helios_x86_interrupt_network_queue_6();
    fn helios_x86_interrupt_network_queue_7();
    fn helios_x86_interrupt_host_fs();
    fn helios_x86_interrupt_entropy();
    fn helios_x86_interrupt_vsock();
    fn helios_x86_interrupt_display();
    fn helios_x86_interrupt_input_0();
    fn helios_x86_interrupt_input_1();
    fn helios_x86_interrupt_input_2();
    fn helios_x86_interrupt_input_3();
    fn helios_x86_interrupt_sound();
    fn helios_x86_interrupt_block_0();
    fn helios_x86_interrupt_block_1();
    fn helios_x86_interrupt_block_2();
    fn helios_x86_interrupt_block_3();
    fn helios_x86_interrupt_debug_serial();
    fn helios_x86_interrupt_sci();
    fn helios_x86_interrupt_device_0();
    fn helios_x86_interrupt_device_1();
    fn helios_x86_interrupt_device_2();
    fn helios_x86_interrupt_device_3();
    fn helios_x86_interrupt_device_4();
    fn helios_x86_interrupt_device_5();
    fn helios_x86_interrupt_device_6();
    fn helios_x86_interrupt_device_7();
    fn helios_x86_interrupt_device_8();
    fn helios_x86_interrupt_device_9();
    fn helios_x86_interrupt_device_10();
    fn helios_x86_interrupt_device_11();
    fn helios_x86_interrupt_device_12();
    fn helios_x86_interrupt_device_13();
    fn helios_x86_interrupt_device_14();
    fn helios_x86_interrupt_device_15();
    fn helios_x86_interrupt_spurious();
    fn helios_x86_swap_fault_entry();
    fn helios_x86_swap_fault_resume(frame: *mut ExceptionFrame, xsave_area: *const u8) -> !;
}

pub(crate) struct ProcessorIdt {
    table: UnsafeCell<InterruptDescriptorTable>,
}

// SAFETY: each `ProcessorIdt` belongs to one `ProcessorRuntime` and is
// mutated and loaded only by its owning processor inside
// `install_for_current_processor` with interrupts disabled.
unsafe impl Sync for ProcessorIdt {}

impl ProcessorIdt {
    pub(crate) const fn new() -> Self {
        Self {
            table: UnsafeCell::new(InterruptDescriptorTable::new()),
        }
    }

    pub(crate) fn install(&self) {
        // SAFETY: this runs on the owning processor with interrupts disabled
        // inside `install_for_current_processor`, and nothing else reaches
        // `self.table`.
        let table = unsafe { &mut *self.table.get() };
        *table = InterruptDescriptorTable::new();
        // SAFETY: `helios_x86_exception_divide_error` is a valid IDT entry
        // stub defined in `exceptions.S`.
        unsafe {
            table
                .divide_error
                .set_handler_addr(handler_address(helios_x86_exception_divide_error));
        }
        // SAFETY: `helios_x86_exception_breakpoint` is a valid IDT entry stub
        // defined in `exceptions.S`.
        unsafe {
            table
                .breakpoint
                .set_handler_addr(handler_address(helios_x86_exception_breakpoint));
        }
        // SAFETY: `helios_x86_exception_invalid_opcode` is a valid IDT entry
        // stub defined in `exceptions.S`.
        unsafe {
            table
                .invalid_opcode
                .set_handler_addr(handler_address(helios_x86_exception_invalid_opcode));
        }
        // SAFETY: `helios_x86_exception_general_protection` is a valid IDT
        // entry stub defined in `exceptions.S`.
        unsafe {
            table
                .general_protection_fault
                .set_handler_addr(handler_address(helios_x86_exception_general_protection));
        }
        // A page fault raised by a push below `rsp` cannot be taken
        // on the interrupted stack: the processor's own push of the
        // exception frame lands in the same unmapped page and faults
        // during delivery, which is a double fault, and a double
        // fault without a stack of its own is a triple fault and a
        // reset. Both take a stack the TSS names.
        //
        // SAFETY: `helios_x86_exception_page_fault` is a valid IDT entry stub
        // defined in `exceptions.S`.
        let page_fault = unsafe {
            table
                .page_fault
                .set_handler_addr(handler_address(helios_x86_exception_page_fault))
        };
        // SAFETY: `PAGE_FAULT_IST_INDEX` refers to a valid, 16-byte-aligned
        // exception stack installed in this processor's TSS before this IDT is
        // loaded.
        unsafe {
            page_fault.set_stack_index(PAGE_FAULT_IST_INDEX);
        }
        // SAFETY: `helios_x86_exception_double_fault` is a valid IDT entry stub
        // defined in `exceptions.S`.
        let double_fault = unsafe {
            table
                .double_fault
                .set_handler_addr(handler_address(helios_x86_exception_double_fault))
        };
        // SAFETY: `DOUBLE_FAULT_IST_INDEX` refers to a valid, 16-byte-aligned
        // exception stack installed in this processor's TSS before this IDT is
        // loaded.
        unsafe {
            double_fault.set_stack_index(DOUBLE_FAULT_IST_INDEX);
        }
        // SAFETY: `helios_x86_exception_x87_floating_point` is a valid IDT
        // entry stub defined in `exceptions.S`.
        unsafe {
            table
                .x87_floating_point
                .set_handler_addr(handler_address(helios_x86_exception_x87_floating_point));
        }
        // SAFETY: `helios_x86_exception_simd_floating_point` is a valid IDT
        // entry stub defined in `exceptions.S`.
        unsafe {
            table
                .simd_floating_point
                .set_handler_addr(handler_address(helios_x86_exception_simd_floating_point));
        }
        let fixed_interrupts: [(u8, unsafe extern "C" fn()); 15] = [
            (TIMER_INTERRUPT_VECTOR, helios_x86_interrupt_timer),
            (WAKE_INTERRUPT_VECTOR, helios_x86_interrupt_wake),
            (APIC_ERROR_INTERRUPT_VECTOR, helios_x86_interrupt_apic_error),
            (
                TLB_SHOOTDOWN_INTERRUPT_VECTOR,
                helios_x86_interrupt_tlb_shootdown,
            ),
            (HV_IPI_INTERRUPT_VECTOR, helios_x86_interrupt_hv_ipi),
            (
                SERIALIZE_IPI_INTERRUPT_VECTOR,
                helios_x86_interrupt_serialize_ipi,
            ),
            (NETWORK_INTERRUPT_VECTOR, helios_x86_interrupt_network),
            (HOST_FS_INTERRUPT_VECTOR, helios_x86_interrupt_host_fs),
            (ENTROPY_INTERRUPT_VECTOR, helios_x86_interrupt_entropy),
            (VSOCK_INTERRUPT_VECTOR, helios_x86_interrupt_vsock),
            (DISPLAY_INTERRUPT_VECTOR, helios_x86_interrupt_display),
            (SOUND_INTERRUPT_VECTOR, helios_x86_interrupt_sound),
            (
                DEBUG_SERIAL_INTERRUPT_VECTOR,
                helios_x86_interrupt_debug_serial,
            ),
            (SCI_INTERRUPT_VECTOR, helios_x86_interrupt_sci),
            (SPURIOUS_INTERRUPT_VECTOR, helios_x86_interrupt_spurious),
        ];
        let network_queue_stubs: [unsafe extern "C" fn(); MAX_NETWORK_QUEUE_VECTORS] = [
            helios_x86_interrupt_network_queue_0,
            helios_x86_interrupt_network_queue_1,
            helios_x86_interrupt_network_queue_2,
            helios_x86_interrupt_network_queue_3,
            helios_x86_interrupt_network_queue_4,
            helios_x86_interrupt_network_queue_5,
            helios_x86_interrupt_network_queue_6,
            helios_x86_interrupt_network_queue_7,
        ];
        let input_stubs: [unsafe extern "C" fn(); helios_kernel::MAX_INPUT_DEVICES] = [
            helios_x86_interrupt_input_0,
            helios_x86_interrupt_input_1,
            helios_x86_interrupt_input_2,
            helios_x86_interrupt_input_3,
        ];
        let block_stubs: [unsafe extern "C" fn(); helios_kernel::MAX_BLOCK_DEVICES] = [
            helios_x86_interrupt_block_0,
            helios_x86_interrupt_block_1,
            helios_x86_interrupt_block_2,
            helios_x86_interrupt_block_3,
        ];
        let device_stubs: [unsafe extern "C" fn(); helios_kernel::MAX_DEVICE_INTERRUPTS] = [
            helios_x86_interrupt_device_0,
            helios_x86_interrupt_device_1,
            helios_x86_interrupt_device_2,
            helios_x86_interrupt_device_3,
            helios_x86_interrupt_device_4,
            helios_x86_interrupt_device_5,
            helios_x86_interrupt_device_6,
            helios_x86_interrupt_device_7,
            helios_x86_interrupt_device_8,
            helios_x86_interrupt_device_9,
            helios_x86_interrupt_device_10,
            helios_x86_interrupt_device_11,
            helios_x86_interrupt_device_12,
            helios_x86_interrupt_device_13,
            helios_x86_interrupt_device_14,
            helios_x86_interrupt_device_15,
        ];
        for (vector, stub) in fixed_interrupts
            .into_iter()
            .chain(
                NETWORK_QUEUE_INTERRUPT_VECTORS
                    .into_iter()
                    .zip(network_queue_stubs),
            )
            .chain(INPUT_INTERRUPT_VECTORS.into_iter().zip(input_stubs))
            .chain(BLOCK_INTERRUPT_VECTORS.into_iter().zip(block_stubs))
            .chain(DEVICE_INTERRUPT_VECTORS.into_iter().zip(device_stubs))
        {
            // SAFETY: each `stub` is a valid interrupt entry stub in
            // `exceptions.S` and `INTERRUPT_IST_INDEX` refers to a valid,
            // 16-byte-aligned stack in this processor's TSS.
            unsafe {
                install_interrupt(table, vector, stub);
            }
        }
        #[cfg(feature = "native-users")]
        {
            // Ring-3 `int3` (`0xCC`) checks `CPL <= IDT[3].DPL` before
            // delivering `#BP`, matching Linux `arch/x86/kernel/idt.c`
            // (`SYSG(X86_TRAP_BP, ...)`).
            //
            // SAFETY: `helios_x86_exception_breakpoint` is a valid IDT entry
            // stub defined in `exceptions.S`.
            let breakpoint = unsafe {
                table
                    .breakpoint
                    .set_handler_addr(handler_address(helios_x86_exception_breakpoint))
            };
            breakpoint.set_privilege_level(x86_64::PrivilegeLevel::Ring3);
            // SAFETY: `helios_x86_exception_debug` is a valid IDT entry stub
            // defined in `exceptions.S`.
            unsafe {
                table
                    .debug
                    .set_handler_addr(handler_address(helios_x86_exception_debug));
            }
            // SAFETY: `helios_x86_exception_overflow` is a valid IDT entry stub
            // defined in `exceptions.S`.
            unsafe {
                table
                    .overflow
                    .set_handler_addr(handler_address(helios_x86_exception_overflow));
            }
            // SAFETY: `helios_x86_exception_bound` is a valid IDT entry stub
            // defined in `exceptions.S`.
            unsafe {
                table
                    .bound_range_exceeded
                    .set_handler_addr(handler_address(helios_x86_exception_bound));
            }
            // SAFETY: `helios_x86_exception_device_unavailable` is a valid IDT
            // entry stub defined in `exceptions.S`.
            unsafe {
                table
                    .device_not_available
                    .set_handler_addr(handler_address(helios_x86_exception_device_unavailable));
            }
            // SAFETY: `helios_x86_exception_invalid_tss` is a valid IDT entry
            // stub defined in `exceptions.S`.
            unsafe {
                table
                    .invalid_tss
                    .set_handler_addr(handler_address(helios_x86_exception_invalid_tss));
            }
            // SAFETY: `helios_x86_exception_segment_missing` is a valid IDT
            // entry stub defined in `exceptions.S`.
            unsafe {
                table
                    .segment_not_present
                    .set_handler_addr(handler_address(helios_x86_exception_segment_missing));
            }
            // SAFETY: `helios_x86_exception_stack_segment` is a valid IDT
            // entry stub defined in `exceptions.S`.
            unsafe {
                table
                    .stack_segment_fault
                    .set_handler_addr(handler_address(helios_x86_exception_stack_segment));
            }
            // SAFETY: `helios_x86_exception_alignment` is a valid IDT entry
            // stub defined in `exceptions.S`.
            unsafe {
                table
                    .alignment_check
                    .set_handler_addr(handler_address(helios_x86_exception_alignment));
            }
            // SAFETY: `helios_x86_exception_control_protection` is a valid IDT
            // entry stub defined in `exceptions.S`.
            unsafe {
                table
                    .cp_protection_exception
                    .set_handler_addr(handler_address(helios_x86_exception_control_protection));
            }
        }
        // SAFETY: `table` lives in `ProcessorRuntime` for the lifetime of the
        // processor, every entry installed above points to a valid stub, and
        // interrupts are disabled while loading IDTR.
        unsafe {
            table.load_unsafe();
        }
    }
}

/// The segment state a processor loads beside its IDT: a GDT of its own
/// carrying a TSS whose interrupt stack table names the two exception
/// stacks and the interrupt stack. Limine hands the kernel a GDT with
/// no TSS, so until this is loaded no IDT entry can ask for a stack
/// switch.
///
/// Owned by one [`smp::ProcessorRuntime`] and touched only by the
/// processor it belongs to, during `install_for_current_processor`.
pub(crate) struct ProcessorSegments {
    gdt: UnsafeCell<GlobalDescriptorTable>,
    tss: UnsafeCell<TaskStateSegment>,
    page_fault_stack: Range<usize>,
    double_fault_stack: Range<usize>,
    interrupt_stack: Range<usize>,
}

// SAFETY: the tables are written and loaded by the owning processor only,
// before that processor enables interrupts; the stack ranges are immutable.
unsafe impl Sync for ProcessorSegments {}

impl ProcessorSegments {
    /// `page_fault_stack`, `double_fault_stack` and `interrupt_stack`
    /// are the byte ranges of stacks allocated for this processor
    /// alone; the TSS names their upper ends.
    pub(crate) const fn new(
        page_fault_stack: Range<usize>,
        double_fault_stack: Range<usize>,
        interrupt_stack: Range<usize>,
    ) -> Self {
        Self {
            gdt: UnsafeCell::new(GlobalDescriptorTable::new()),
            tss: UnsafeCell::new(TaskStateSegment::new()),
            page_fault_stack,
            double_fault_stack,
            interrupt_stack,
        }
    }

    /// The stack every page fault on this processor is taken on.
    pub(crate) fn page_fault_stack(&self) -> Range<usize> {
        self.page_fault_stack.clone()
    }

    /// The stack every external interrupt on this processor is taken on.
    pub(crate) fn interrupt_stack(&self) -> Range<usize> {
        self.interrupt_stack.clone()
    }

    /// The virtual address of this processor's TSS, for VMCS `HOST_TR_BASE`.
    #[cfg(feature = "hv")]
    pub(crate) fn tss_base(&self) -> u64 {
        self.tss.get() as usize as u64
    }

    /// Builds the TSS and GDT and makes them the processor's own.
    ///
    /// `FS` and `GS` are deliberately left alone: `IA32_FS_BASE` carries
    /// the processor anchor, and loading a selector into `FS` would reset
    /// that base to the descriptor's.
    fn install(&self) {
        assert!(
            self.page_fault_stack.end.is_multiple_of(16)
                && self.double_fault_stack.end.is_multiple_of(16)
                && self.interrupt_stack.end.is_multiple_of(16),
            "x86 IST stack tops must be 16-byte aligned"
        );
        // SAFETY: this runs once per processor, on that processor, with
        // interrupts disabled, and nothing else reaches this cell.
        let tss = unsafe { &mut *self.tss.get() };
        // SAFETY: this runs once per processor, on that processor, with
        // interrupts disabled, and nothing else reaches this cell.
        let gdt = unsafe { &mut *self.gdt.get() };
        *tss = TaskStateSegment::new();
        tss.interrupt_stack_table[usize::from(PAGE_FAULT_IST_INDEX)] =
            VirtAddr::new(self.page_fault_stack.end as u64);
        tss.interrupt_stack_table[usize::from(DOUBLE_FAULT_IST_INDEX)] =
            VirtAddr::new(self.double_fault_stack.end as u64);
        tss.interrupt_stack_table[usize::from(INTERRUPT_IST_INDEX)] =
            VirtAddr::new(self.interrupt_stack.end as u64);
        *gdt = GlobalDescriptorTable::new();
        let code = gdt.append(Descriptor::kernel_code_segment());
        let data = gdt.append(Descriptor::kernel_data_segment());
        #[cfg(feature = "native-users")]
        {
            let user_data = gdt.append(Descriptor::user_data_segment());
            let user_code = gdt.append(Descriptor::user_code_segment());
            assert_eq!(user_data.0, crate::native::USER_DATA);
            assert_eq!(user_code.0, crate::native::USER_CODE);
            tss.privilege_stack_table[0] = VirtAddr::new(self.interrupt_stack.end as u64);
        }
        // SAFETY: the TSS lives in a `ProcessorRuntime` that
        // `publish_anchor_identities` pinned at its final address before
        // any processor was activated, so the descriptor's base stays
        // valid for as long as the processor runs.
        let tss_descriptor = unsafe { Descriptor::tss_segment_unchecked(tss) };
        let tss_selector = gdt.append(tss_descriptor);
        // SAFETY: `gdt` outlives the processor for the reason above and holds
        // the selectors loaded below.
        unsafe {
            gdt.load_unsafe();
        }
        // SAFETY: `code` is the valid kernel code segment selector from the
        // GDT loaded above.
        unsafe {
            CS::set_reg(code);
        }
        // SAFETY: `data` is the valid kernel data segment selector from the
        // GDT loaded above.
        unsafe {
            SS::set_reg(data);
        }
        // SAFETY: `data` is the valid kernel data segment selector from the
        // GDT loaded above.
        unsafe {
            DS::set_reg(data);
        }
        // SAFETY: `data` is the valid kernel data segment selector from the
        // GDT loaded above.
        unsafe {
            ES::set_reg(data);
        }
        // SAFETY: `tss_selector` selects the valid TSS descriptor in the GDT
        // loaded above, and its IST stacks are initialized and aligned.
        unsafe {
            load_tss(tss_selector);
        }
    }
}

pub(crate) fn install_for_current_processor() {
    let raw_xsave = usize::try_from(crate::extended_state::xsave_sizes().0)
        .expect("x86 XSAVE area size fits in usize");
    assert!(
        raw_xsave >= XSAVE_HEADER_OFFSET + XSAVE_HEADER_BYTES,
        "x86 XSAVE area size {raw_xsave} is smaller than the 576-byte XSAVE header"
    );
    let aligned_xsave = (raw_xsave + XSAVE_ALIGNMENT - 1) & !(XSAVE_ALIGNMENT - 1);
    let recorded = *XSAVE_AREA_BYTES.call_once(|| aligned_xsave);
    assert_eq!(
        recorded, aligned_xsave,
        "x86 processor XSAVE area size {aligned_xsave} differs from bootstrap {recorded}"
    );
    let runtime = smp::current_runtime();
    runtime.segments.install();
    runtime.exception_idt.install();
}

/// Proves, on the calling processor, that a page fault is taken on the
/// exception stack and that a fault the kernel resolves in place returns
/// to the faulting instruction.
///
/// The probe reserves one page of user address space with its leaf table
/// prepared and nothing mapped, stages a zeroed frame for it in
/// `probe_frame`, announces the address in `probe_fault`, and reads the
/// page. The read faults; the dispatcher recognises the announced
/// address, maps the staged frame through the lock-free demand-commit
/// path, marks the probe resolved and returns; the read then completes
/// and sees the fresh frame's zero. Every step that could silently fail
/// is asserted: a probe that did not fault, a fault that was not
/// resolved, a frame the dispatcher did not take, or a read that saw
/// anything but zero is a boot failure with a message, because a kernel
/// whose fault path cannot return would otherwise discover it at the
/// first stack overflow.
///
/// Everything that takes the address-space lock or broadcasts a TLB
/// shootdown happens here, outside the dispatcher. On a secondary the
/// probe runs with interrupts still masked, which is why it runs before
/// `smp::join_shootdown_targets`: nobody waits on a processor that has
/// not joined, so its broadcast (the release's unmap) cannot be part of
/// a cycle, and `smp::shootdown_tlb_range` asserts that rule for every
/// broadcaster (`vmm::reserve_probe_page` has the failure it comes from).
pub(crate) fn verify_page_fault_returns() {
    let runtime = smp::current_runtime();
    let page = crate::vmm::reserve_probe_page();
    let start = page.start.raw();
    let frame = helios_kernel::allocate_user_frame_zeroed_on(smp::current_processor())
        .unwrap_or_else(|error| {
            panic!("x86 page-fault probe could not allocate the frame it commits: {error}")
        });
    let staged = runtime
        .probe_frame
        .swap(frame.as_ptr() as usize, Ordering::AcqRel);
    assert!(
        staged == 0,
        "x86 page-fault probe re-entered with frame {staged:#x} still staged"
    );
    let previous = runtime.probe_fault.swap(start, Ordering::AcqRel);
    assert!(
        previous == 0,
        "x86 page-fault probe re-entered with {previous:#x} outstanding"
    );
    // SAFETY: `page` is a reserved user page this processor owns for the
    // duration of the probe; reading it is the fault under test, and the
    // dispatcher maps the staged frame there before the read completes.
    let value = unsafe { core::ptr::read_volatile(start as *const u64) };
    let outcome = runtime.probe_fault.swap(0, Ordering::AcqRel);
    let left = runtime.probe_frame.swap(0, Ordering::AcqRel);
    assert!(
        outcome == PROBE_RESOLVED,
        "x86 page-fault probe at {start:#x} did not fault: the read completed with \
         the reservation uncommitted (probe word {outcome:#x})"
    );
    assert!(
        left == 0,
        "x86 page-fault probe at {start:#x} was resolved without the staged frame \
         {left:#x}: the dispatcher mapped something else"
    );
    assert!(
        value == 0,
        "x86 page-fault probe at {start:#x} read {value:#x} from a page committed \
         from the exception stack; the frame was not zeroed"
    );
    crate::vmm::release_probe_page(page);
    tracing::info!(
        target: "helios_x86::exceptions",
        processor = runtime.logical_id(),
        page = start,
        "page fault taken on the exception stack and resolved in place"
    );
}

/// Resolves the boot-time probe's fault, if `faulting_address` is the
/// page it announced, by mapping the frame it staged. Runs in the
/// page-fault dispatcher: no lock, no shootdown.
fn resolve_probe_fault(faulting_address: usize) -> bool {
    let runtime = smp::current_runtime();
    let expected = runtime.probe_fault.load(Ordering::Acquire);
    if expected == 0 || expected == PROBE_RESOLVED || faulting_address & !0xfff != expected {
        return false;
    }
    let staged = runtime.probe_frame.swap(0, Ordering::AcqRel);
    let frame = NonNull::new(staged as *mut u8).unwrap_or_else(|| {
        panic!("x86 page-fault probe at {expected:#x} faulted with no frame staged for it")
    });
    crate::vmm::commit_probe_page(expected, frame);
    runtime.probe_fault.store(PROBE_RESOLVED, Ordering::Release);
    true
}

/// A page fault whose frame is not on this processor's exception stack
/// means the TSS is not in effect, and the next fault below `rsp` will
/// reset the machine instead of being reported. Caught here, on the
/// first fault of any kind, rather than there.
fn assert_frame_on_exception_stack(frame: &ExceptionFrame) {
    let stack = smp::current_runtime().segments.page_fault_stack();
    let address = core::ptr::from_ref(frame) as usize;
    assert!(
        stack.contains(&address),
        "x86 page fault frame at {address:#x} is not on this processor's exception stack \
         {:#x}..{:#x}: the IST is not in effect",
        stack.start,
        stack.end
    );
}

/// An external interrupt whose frame is not on this processor's
/// interrupt stack was delivered without the IST, so its frame went
/// onto the interrupted stack — the delivery that loses the interrupt
/// when the next page under `rsp` is still reserved (#421).
fn assert_frame_on_interrupt_stack(frame: &ExceptionFrame) {
    let stack = smp::current_runtime().segments.interrupt_stack();
    let address = core::ptr::from_ref(frame) as usize;
    assert!(
        stack.contains(&address),
        "x86 interrupt frame at {address:#x} is not on this processor's interrupt stack \
         {:#x}..{:#x}: the IST is not in effect",
        stack.start,
        stack.end
    );
}

/// Points `vector` at `stub` with the interrupt stack named as its
/// IST. Every external interrupt installs through here so none can be
/// delivered on the interrupted stack; what that delivery loses is on
/// [`INTERRUPT_IST_INDEX`].
///
/// # Safety
///
/// `stub` must be a valid IDT interrupt entry stub matching the kernel's
/// interrupt dispatch ABI, and [`INTERRUPT_IST_INDEX`] must refer to a valid
/// IST entry in the active processor's TSS before interrupts are enabled.
unsafe fn install_interrupt(
    table: &mut InterruptDescriptorTable,
    vector: u8,
    stub: unsafe extern "C" fn(),
) {
    let entry = &mut table[vector];
    // SAFETY: caller guarantees `stub` is a valid interrupt entry stub.
    let options = unsafe { entry.set_handler_addr(handler_address(stub)) };
    // SAFETY: caller guarantees `INTERRUPT_IST_INDEX` names a valid TSS IST
    // slot before interrupts are enabled.
    unsafe {
        options.set_stack_index(INTERRUPT_IST_INDEX);
    }
}

fn handler_address(handler: unsafe extern "C" fn()) -> VirtAddr {
    VirtAddr::new(handler as usize as u64)
}

#[repr(C)]
pub(crate) struct ExceptionFrame {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rdi: u64,
    rsi: u64,
    rbp: u64,
    rbx: u64,
    rdx: u64,
    rcx: u64,
    rax: u64,
    vector: u64,
    error_code: u64,
    rip: u64,
    cs: u64,
    rflags: u64,
    rsp: u64,
    ss: u64,
}

/// Byte offset of `rflags` within [`ExceptionFrame`], pinned by the const
/// assertion below and kept as a literal for `x86/tests/interrupt_state.py`.
const EXCEPTION_FRAME_RFLAGS_OFFSET: usize = 152;
/// `RFLAGS.IF` (bit 9), kept as a hex literal for `x86/tests/interrupt_state.py`.
const RFLAGS_INTERRUPT_FLAG: u64 = 0x200;
const RFLAGS_DIRECTION_FLAG: u64 = 1 << 10;

const _: () = {
    assert!(core::mem::size_of::<ExceptionFrame>().is_multiple_of(16));
    assert!(core::mem::offset_of!(ExceptionFrame, rflags) == EXCEPTION_FRAME_RFLAGS_OFFSET);
    assert!(RFLAGS_INTERRUPT_FLAG == 1 << 9);
};

/// Puts the interrupted context's interrupt flag back before an
/// exception is handed to the runtime's trap handler.
///
/// The handler never returns for a trap it claims: it unwinds out of
/// this handler onto the interrupted stack, so the `iretq` that would
/// have restored RFLAGS never runs and the flag the entry gate cleared
/// would stay cleared. Everything the unwind lands in — the store's
/// teardown, its fiber stack's release, the TLB shootdown that release
/// broadcasts — is the interrupted code's continuation and runs on that
/// code's terms, so the flag is restored here, before the hand-over.
/// A processor that kept the gate's mask past this point could not
/// acknowledge another processor's shootdown, which
/// `smp::shootdown_tlb_range` refuses. The panic path for a trap the
/// runtime declines runs with the flag restored too.
fn restore_interrupt_flag_for_unwind(rflags: u64) {
    if rflags & RFLAGS_INTERRUPT_FLAG != 0 {
        x86_64::instructions::interrupts::enable();
    }
}

/// The exception entry's dispatcher. Returning means the fault was
/// resolved in place and the stub restores the interrupted context;
/// everything unresolved diverges here, either into the runtime's trap
/// handler (which unwinds the guest and never comes back) or into a
/// panic.
#[unsafe(no_mangle)]
extern "C" fn helios_x86_exception_dispatch(frame: &mut ExceptionFrame) {
    let mut stack_fault = StackFault::Elsewhere;
    if frame.vector == PAGE_FAULT_VECTOR {
        assert_frame_on_exception_stack(frame);
        let faulting_address = Cr2::read_raw() as usize;
        // The isolation check reaches each user page through a `call`, so
        // the refused access resumes its caller as a return would.
        #[cfg(feature = "native-users")]
        if frame.cs & 3 == 0
            && smp::current_runtime()
                .isolation_probe
                .claim(faulting_address, frame.error_code)
        {
            // SAFETY: the faulting code is the check's own, running on a
            // kernel stack whose top word is the return address its `call`
            // pushed.
            frame.rip = unsafe { (frame.rsp as *const u64).read() };
            frame.rsp += 8;
            return;
        }
        if resolve_probe_fault(faulting_address) {
            return;
        }
        // Fiber stacks commit ahead of the guest through the stack-reserve
        // callback; a fault on an uncommitted page inside one fails fast
        // inside `classify_user_page_fault`, and a not-present fault on a
        // swapped-out page redirects onto the faulting fiber's stack.
        if frame.error_code & PAGE_FAULT_PRESENT == 0 {
            let is_write = frame.error_code & PAGE_FAULT_WRITE != 0;
            let is_exec = frame.error_code & PAGE_FAULT_INSTRUCTION_FETCH != 0;
            if matches!(
                vmm::resolve_demand_zero_fault(faulting_address, is_write, is_exec),
                Ok(true)
            ) {
                return;
            }
            match helios_kernel::classify_user_page_fault(UserVirtAddr::new(faulting_address)) {
                UserPageFault::Swapped => {
                    // SAFETY: `frame` is the complete exception frame on this
                    // processor's IST stack, and `enter_fault_trampoline`
                    // copies it onto the faulting stack and rewrites it to land
                    // in `helios_x86_swap_fault_entry`.
                    unsafe {
                        enter_fault_trampoline(
                            frame,
                            faulting_address,
                            helios_x86_swap_fault_trampoline,
                        );
                    }
                    return;
                }
                UserPageFault::Unclaimed(fault) => {
                    if vmm::is_page_present(faulting_address) {
                        // Another processor reinstated this page (`put_back_page`
                        // or `swap_in_page`) between the hardware not-present fault
                        // and the swap-token read above. Retry the instruction; a
                        // permission mismatch re-raises `#PF` with `PRESENT` set.
                        vmm::invalidate_local_page(faulting_address);
                        return;
                    }
                    stack_fault = fault;
                }
            }
        } else {
            if frame.error_code & PAGE_FAULT_WRITE != 0 {
                match vmm::classify_write_fault(faulting_address) {
                    WriteFaultAction::StaleTlb => {
                        vmm::invalidate_local_page(faulting_address);
                        return;
                    }
                    WriteFaultAction::CopyOnWrite => {
                        // SAFETY: `frame` is the complete exception frame on
                        // this processor's IST stack, and `enter_fault_trampoline`
                        // copies it onto the faulting stack with XSAVE preserved
                        // and re-enables `IF` before taking the address-space
                        // lock and issuing a TLB shootdown.
                        unsafe {
                            enter_fault_trampoline(
                                frame,
                                faulting_address,
                                helios_x86_cow_fault_trampoline,
                            );
                        }
                        return;
                    }
                    WriteFaultAction::Unhandled => {}
                }
            }
            stack_fault = helios_kernel::classify_stack_fault(UserVirtAddr::new(faulting_address));
        }
    }
    if frame.vector == DOUBLE_FAULT_VECTOR {
        panic!(
            "x86 double fault rip={:#x} rsp-at-fault-frame={:#x}: an exception could not be \
             delivered on the interrupted stack",
            frame.rip,
            core::ptr::from_ref(frame) as usize
        );
    }
    if let Some(exception) = exception_from_frame(frame) {
        restore_interrupt_flag_for_unwind(frame.rflags);
        match helios_kernel::dispatch_native_trap(exception) {
            KernelExceptionDispatch::Resolved => return,
            KernelExceptionDispatch::Unhandled => {
                panic!(
                    "unhandled x86 kernel exception after Wasmtime dispatch: \
                     {exception:?}{stack_fault}"
                )
            }
        }
    }
    panic!(
        "unhandled x86 kernel exception vector={} rip={:#x} error_code={:#x}",
        frame.vector, frame.rip, frame.error_code
    );
}

/// Rewrites a page-fault frame so the exception epilogue returns into
/// [`helios_x86_swap_fault_entry`] on the faulting stack instead of retrying
/// the faulting instruction.
///
/// Leaves the 128-byte SysV red zone untouched below `frame.rsp`, places a
/// 64-byte-aligned XSAVE area below it (with its 64-byte XSAVE header zeroed
/// so `XRSTOR64` never faults on stack garbage), and copies the complete
/// interrupted [`ExceptionFrame`] immediately below that so `landing` is
/// 16-byte aligned regardless of the interrupted `RSP`. Clears `IF` and `DF`
/// in the return `RFLAGS` so the assembly entry captures every enabled `XCR0`
/// component before restoring the interrupted context's `IF` and calling Rust.
///
/// # Safety
///
/// `frame` must be the complete exception frame written by
/// `helios_x86_exception_common`, and `frame.rsp` must point into a live
/// writable stack with room below it for the red zone, XSAVE area, and copied
/// frame.
unsafe fn enter_fault_trampoline(
    frame: &mut ExceptionFrame,
    faulting_address: usize,
    trampoline: extern "C" fn(*mut ExceptionFrame, *const u8, usize) -> !,
) {
    let xsave_size = *XSAVE_AREA_BYTES
        .get()
        .expect("x86 page fault trampoline taken before XSAVE area size was recorded");
    let interrupted_rsp = frame.rsp as usize;
    let xsave_top = interrupted_rsp
        .checked_sub(RED_ZONE_BYTES)
        .and_then(|top| top.checked_sub(xsave_size))
        .unwrap_or_else(|| {
            panic!(
                "x86 page fault interrupted stack {interrupted_rsp:#x} has no room for \
                 {xsave_size}-byte XSAVE area"
            )
        });
    let xsave_addr = xsave_top & !(XSAVE_ALIGNMENT - 1);
    let landing = xsave_addr
        .checked_sub(core::mem::size_of::<ExceptionFrame>())
        .unwrap_or_else(|| {
            panic!("x86 page fault interrupted stack {interrupted_rsp:#x} underflowed frame")
        });
    // SAFETY: `xsave_addr + 512..xsave_addr + 576` is the XSAVE header inside
    // the faulting stack's live space below `interrupted_rsp`, disjoint from
    // `frame` on the IST stack.
    unsafe {
        core::ptr::write_bytes(
            (xsave_addr + XSAVE_HEADER_OFFSET) as *mut u8,
            0,
            XSAVE_HEADER_BYTES,
        );
    }
    // SAFETY: `landing` is 16-byte aligned inside the faulting stack below
    // `xsave_addr` and disjoint from `frame` on the IST stack.
    unsafe {
        core::ptr::copy_nonoverlapping(
            core::ptr::from_ref(frame),
            landing as *mut ExceptionFrame,
            1,
        );
    }
    frame.rdi = landing as u64;
    frame.rsi = xsave_addr as u64;
    frame.rdx = faulting_address as u64;
    frame.rcx = trampoline as *const () as usize as u64;
    frame.rip = helios_x86_swap_fault_entry as *const () as usize as u64;
    frame.rsp = landing as u64;
    frame.rflags &= !(RFLAGS_INTERRUPT_FLAG | RFLAGS_DIRECTION_FLAG);
}

/// Resolves a copy-on-write write fault from the faulting context's own stack.
///
/// Entered from `helios_x86_swap_fault_entry` after every enabled `XCR0`
/// extended-state component has been saved to `xsave_area` and the
/// interrupted context's `IF` has been restored, so taking the address-space
/// lock and broadcasting a TLB shootdown cannot deadlock against an IPI.
extern "C" fn helios_x86_cow_fault_trampoline(
    frame: *mut ExceptionFrame,
    xsave_area: *const u8,
    faulting_address: usize,
) -> ! {
    match vmm::resolve_cow_fault(faulting_address) {
        Ok(true) => {
            // SAFETY: `frame` and `xsave_area` are the saved context and XSAVE
            // image placed on this stack by `enter_fault_trampoline` and
            // `helios_x86_swap_fault_entry`.
            unsafe { helios_x86_swap_fault_resume(frame, xsave_area) }
        }
        Ok(false) | Err(_) => {
            // SAFETY: `frame` is the complete copy `enter_fault_trampoline`
            // placed on this stack, readable for the lifetime of this trampoline.
            let saved = unsafe { &*frame };
            let interrupted = KernelException {
                cause: KernelExceptionCause::DataFault,
                instruction_pointer: saved.rip as usize,
                frame_pointer: saved.rbp as usize,
                faulting_address: Some(faulting_address),
            };
            let _ = helios_kernel::dispatch_native_trap(interrupted);
            panic!(
                "unresolvable x86 copy-on-write fault at {faulting_address:#x} \
                 rip={:#x} that the runtime did not claim either",
                saved.rip
            );
        }
    }
}

/// Resolves a swapped-out page from the faulting context's own stack.
///
/// Entered from `helios_x86_swap_fault_entry` after every enabled `XCR0`
/// extended-state component has been saved to `xsave_area` and the
/// interrupted context's `IF` has been restored.
extern "C" fn helios_x86_swap_fault_trampoline(
    frame: *mut ExceptionFrame,
    xsave_area: *const u8,
    faulting_address: usize,
) -> ! {
    // SAFETY: `frame` is the complete copy `enter_swap_fault_trampoline`
    // placed on this stack, readable for the lifetime of this trampoline.
    let saved = unsafe { &*frame };
    let cause = if saved.error_code & PAGE_FAULT_INSTRUCTION_FETCH != 0 {
        KernelExceptionCause::InstructionFault
    } else {
        KernelExceptionCause::DataFault
    };
    let interrupted = KernelException {
        cause,
        instruction_pointer: saved.rip as usize,
        frame_pointer: saved.rbp as usize,
        faulting_address: Some(faulting_address),
    };
    helios_kernel::run_swap_fault_trampoline(
        UserVirtAddr::new(faulting_address),
        interrupted,
        // SAFETY: `frame` and `xsave_area` are the saved context and XSAVE
        // image placed on this fiber's stack by `enter_swap_fault_trampoline`
        // and `helios_x86_swap_fault_entry`.
        || unsafe { helios_x86_swap_fault_resume(frame, xsave_area) },
    )
}

#[unsafe(no_mangle)]
pub(crate) extern "C" fn helios_x86_interrupt_dispatch(frame: &mut ExceptionFrame) {
    let runtime = smp::current_runtime();
    assert_frame_on_interrupt_stack(frame);
    runtime.begin_interrupt_dispatch(frame.vector);
    match u8::try_from(frame.vector) {
        Ok(TIMER_INTERRUPT_VECTOR) => {
            smp::handle_local_timer_interrupt(frame.rip as usize);
        }
        Ok(WAKE_INTERRUPT_VECTOR) => {
            // The wake IPI exists solely to drag a HLT-ed processor
            // back into the kernel run loop; receiving it is enough,
            // no work to do beyond ack.
            smp::handle_wake_interrupt();
        }
        Ok(APIC_ERROR_INTERRUPT_VECTOR) => {
            smp::handle_apic_error_interrupt();
        }
        Ok(TLB_SHOOTDOWN_INTERRUPT_VECTOR) => {
            smp::handle_tlb_shootdown_interrupt();
        }
        Ok(HV_IPI_INTERRUPT_VECTOR) => {
            smp::handle_hv_ipi_interrupt();
        }
        Ok(SERIALIZE_IPI_INTERRUPT_VECTOR) => {
            smp::handle_serialize_ipi_interrupt();
        }
        Ok(SCI_INTERRUPT_VECTOR) => {
            smp::handle_sci_interrupt();
        }
        Ok(vector) if is_device_interrupt(vector) => {
            smp::handle_device_interrupt(vector);
        }
        _ => panic!(
            "unhandled x86 interrupt vector={:#x} rip={:#x}; device vectors are \
             network={NETWORK_INTERRUPT_VECTOR:#x} host-fs={HOST_FS_INTERRUPT_VECTOR:#x} \
             entropy={ENTROPY_INTERRUPT_VECTOR:#x} vsock={VSOCK_INTERRUPT_VECTOR:#x} \
             display={DISPLAY_INTERRUPT_VECTOR:#x} input={INPUT_INTERRUPT_VECTORS:#x?} \
             sound={SOUND_INTERRUPT_VECTOR:#x} block={BLOCK_INTERRUPT_VECTORS:#x?} \
             debug-serial={DEBUG_SERIAL_INTERRUPT_VECTOR:#x} sci={SCI_INTERRUPT_VECTOR:#x}",
            frame.vector, frame.rip
        ),
    }
    runtime.end_interrupt_dispatch();
}

/// Whether `vector` belongs to a device route.
///
/// The IDT stub for a device vector pushes nothing but the vector
/// number, so this predicate is what decides between the routing table
/// and a fatal spurious interrupt. Every vector [`ProcessorIdt::install`]
/// points at a device stub has to be listed here, which is why the block
/// devices are tested against the same array the IDT is built from
/// rather than against a second copy of those numbers.
fn is_device_interrupt(vector: u8) -> bool {
    matches!(
        vector,
        NETWORK_INTERRUPT_VECTOR
            | HOST_FS_INTERRUPT_VECTOR
            | ENTROPY_INTERRUPT_VECTOR
            | VSOCK_INTERRUPT_VECTOR
            | DISPLAY_INTERRUPT_VECTOR
            | SOUND_INTERRUPT_VECTOR
            | DEBUG_SERIAL_INTERRUPT_VECTOR
    ) || BLOCK_INTERRUPT_VECTORS.contains(&vector)
        || INPUT_INTERRUPT_VECTORS.contains(&vector)
        || NETWORK_QUEUE_INTERRUPT_VECTORS.contains(&vector)
        || DEVICE_INTERRUPT_VECTORS.contains(&vector)
}

fn exception_from_frame(frame: &ExceptionFrame) -> Option<KernelException> {
    let cause = match frame.vector {
        0 | 16 | 19 => KernelExceptionCause::Arithmetic,
        3 => KernelExceptionCause::Breakpoint,
        6 => KernelExceptionCause::IllegalInstruction,
        13 => KernelExceptionCause::DataFault,
        14 if frame.error_code & PAGE_FAULT_INSTRUCTION_FETCH != 0 => {
            KernelExceptionCause::InstructionFault
        }
        14 => KernelExceptionCause::DataFault,
        _ => return None,
    };
    Some(KernelException {
        cause,
        instruction_pointer: frame.rip as usize,
        frame_pointer: frame.rbp as usize,
        faulting_address: (frame.vector == 14).then(|| Cr2::read_raw() as usize),
    })
}
