#![cfg(feature = "runtime")]
//! Signal frame setup and restoration tests for x86-64 and AArch64.

use core::convert::Infallible;
use core::future::Future;
use core::ops::Range;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

helios_hal::critical_section::set_local_interrupt_mask_impl!(
    helios_hal::critical_section::NoopInterruptMask
);

use helios_hal::hv::RegisterId;
use helios_hal::native::{Aarch64FpSimd, ExtendedState, NativeError, Stop, UserContext};
use helios_hal::vmm::VirtAddr;
use helios_linux::abi::Abi;
use helios_linux::signal_frame::{
    FrameDeliveryInput, SA_ONSTACK, SA_RESTORER, SA_SIGINFO, SS_AUTODISARM, SigAltStack, SigInfo,
    SignalFrameError, restore_signal_frame, setup_signal_frame,
};
use helios_linux::syscall::{MemoryFault, UserMemory};
use helios_unix::{Signal, SignalSet};

const X86_FP_XSTATE_MAGIC2: u32 = 0x4650_5845;
const X86_SW_RESERVED_OFFSET: usize = 464;
const X86_UC_MCONTEXT_OFFSET: usize = 40;
const X86_FRAME_UC_OFFSET: usize = 8;
const X86_RFLAGS_DF: u64 = 1 << 10;

struct FlatMemory {
    base: u64,
    bytes: Vec<u8>,
}

impl FlatMemory {
    fn new(base: u64, size: usize) -> Self {
        Self {
            base,
            bytes: vec![0; size],
        }
    }

    fn range(&self, address: u64, len: usize) -> Result<Range<usize>, MemoryFault> {
        let offset = address.checked_sub(self.base).ok_or(MemoryFault)? as usize;
        let end = offset.checked_add(len).ok_or(MemoryFault)?;
        if end <= self.bytes.len() {
            Ok(offset..end)
        } else {
            Err(MemoryFault)
        }
    }
}

impl UserMemory for FlatMemory {
    async fn check_writable(&self, address: u64, length: usize) -> Result<(), MemoryFault> {
        self.range(address, length).map(|_| ())
    }

    async fn read(&self, address: u64, output: &mut [u8]) -> Result<(), MemoryFault> {
        let r = self.range(address, output.len())?;
        output.copy_from_slice(&self.bytes[r]);
        Ok(())
    }

    async fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryFault> {
        let r = self.range(address, bytes.len())?;
        self.bytes[r].copy_from_slice(bytes);
        Ok(())
    }

    async fn atomic_load_u32(&self, address: u64) -> Result<u32, MemoryFault> {
        let mut b = [0; 4];
        self.read(address, &mut b).await?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_atomic_load_u32(&self, address: u64) -> Result<Option<u32>, MemoryFault> {
        let r = self.range(address, 4)?;
        Ok(Some(u32::from_le_bytes(self.bytes[r].try_into().unwrap())))
    }

    async fn atomic_store_u32(&mut self, address: u64, value: u32) -> Result<(), MemoryFault> {
        self.write(address, &value.to_le_bytes()).await
    }

    async fn atomic_compare_exchange_u32(
        &mut self,
        address: u64,
        expected: u32,
        desired: u32,
    ) -> Result<Result<u32, u32>, MemoryFault> {
        let current = self.atomic_load_u32(address).await?;
        if current == expected {
            self.atomic_store_u32(address, desired).await?;
            Ok(Ok(current))
        } else {
            Ok(Err(current))
        }
    }
}

#[derive(Clone)]
struct FakeContext {
    abi: Abi,
    gprs: [u64; 31],
    sp: u64,
    pc: u64,
    flags: u64,
    ext: ExtendedState,
}

impl FakeContext {
    fn new_x86(sp: u64, rip: u64) -> Self {
        let mut xsave = vec![0u8; 832];
        xsave[24..28].copy_from_slice(&0x1f80_u32.to_le_bytes());
        xsave[160..176]
            .copy_from_slice(&0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00_u128.to_le_bytes());
        xsave[512..520].copy_from_slice(&0x7_u64.to_le_bytes());
        xsave[576..592]
            .copy_from_slice(&0xdead_beef_cafe_babe_0123_4567_89ab_cdef_u128.to_le_bytes());
        let mut gprs = [0u64; 31];
        for (i, slot) in gprs[..16].iter_mut().enumerate() {
            *slot = 0x1000 + i as u64 * 0x11;
        }
        gprs[4] = sp;
        Self {
            abi: Abi::X86_64,
            gprs,
            sp,
            pc: rip,
            flags: 0x246 | X86_RFLAGS_DF,
            ext: ExtendedState::X86Xsave(xsave),
        }
    }

    fn new_aarch64(sp: u64, pc: u64) -> Self {
        let mut gprs = [0u64; 31];
        for (i, slot) in gprs.iter_mut().enumerate() {
            *slot = 0x2000 + i as u64 * 0x13;
        }
        let mut vregs = [0u128; 32];
        for (i, slot) in vregs.iter_mut().enumerate() {
            *slot = ((i as u128 + 1) << 64) | (0xa5a5_0000 + i as u128);
        }
        Self {
            abi: Abi::Aarch64,
            gprs,
            sp,
            pc,
            flags: 0x6000_0000,
            ext: ExtendedState::Aarch64FpSimd(Box::new(Aarch64FpSimd {
                vregs,
                fpsr: 0x1234_5678,
                fpcr: 0x0000_0040,
            })),
        }
    }
}

// SAFETY: `FakeContext` is an in-memory test context with `Space =
// Infallible`; `resume` can never be called with a `Space`, so it never
// enters hardware user mode or installs processor-local state.
unsafe impl UserContext for FakeContext {
    type Space = Infallible;

    fn register(&self, register: RegisterId) -> Result<u64, NativeError> {
        match (self.abi, register) {
            (Abi::X86_64, RegisterId::X86Gpr(i)) if i < 16 => Ok(self.gprs[i as usize]),
            (Abi::X86_64, RegisterId::X86Rip) => Ok(self.pc),
            (Abi::X86_64, RegisterId::X86Rflags) => Ok(self.flags),
            (Abi::Aarch64, RegisterId::Aarch64X(i)) if i < 31 => Ok(self.gprs[i as usize]),
            (Abi::Aarch64, RegisterId::Aarch64Sp) => Ok(self.sp),
            (Abi::Aarch64, RegisterId::Aarch64Pc) => Ok(self.pc),
            (Abi::Aarch64, RegisterId::Aarch64Pstate) => Ok(self.flags),
            _ => Err(NativeError::Register),
        }
    }

    fn set_register(&mut self, register: RegisterId, value: u64) -> Result<(), NativeError> {
        match (self.abi, register) {
            (Abi::X86_64, RegisterId::X86Gpr(i)) if i < 16 => {
                self.gprs[i as usize] = value;
                if i == 4 {
                    self.sp = value;
                }
                Ok(())
            }
            (Abi::X86_64, RegisterId::X86Rip) => {
                self.pc = value;
                Ok(())
            }
            (Abi::X86_64, RegisterId::X86Rflags) => {
                self.flags = value;
                Ok(())
            }
            (Abi::Aarch64, RegisterId::Aarch64X(i)) if i < 31 => {
                self.gprs[i as usize] = value;
                Ok(())
            }
            (Abi::Aarch64, RegisterId::Aarch64Sp) => {
                self.sp = value;
                Ok(())
            }
            (Abi::Aarch64, RegisterId::Aarch64Pc) => {
                self.pc = value;
                Ok(())
            }
            (Abi::Aarch64, RegisterId::Aarch64Pstate) => {
                self.flags = value;
                Ok(())
            }
            _ => Err(NativeError::Register),
        }
    }

    fn thread_pointer(&self) -> VirtAddr {
        VirtAddr::new(0)
    }

    fn set_thread_pointer(&mut self, _: VirtAddr) -> Result<(), NativeError> {
        Ok(())
    }

    fn extended_state(&self) -> ExtendedState {
        self.ext.clone()
    }

    fn set_extended_state(&mut self, state: &ExtendedState) -> Result<(), NativeError> {
        self.ext = state.clone();
        Ok(())
    }

    fn try_clone(&self) -> Result<Self, NativeError> {
        Ok(self.clone())
    }

    fn resume(&mut self, _: &Self::Space) -> Stop {
        unreachable!()
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("signal_frame test future unexpectedly pending"),
    }
}

#[test]
fn x86_64_signal_frame_preserves_gprs_xsave_red_zone_and_roundtrips() {
    block_on(async {
        let mut memory = FlatMemory::new(0x10_0000, 0x1_0000);
        let initial_sp = 0x10_8000;
        let initial_rip = 0x40_1234;
        // Fill the 128-byte red zone with a sentinel to prove delivery never touches it.
        let red_sentinel = [0xabu8; 128];
        memory.write(initial_sp - 128, &red_sentinel).await.unwrap();

        let original = FakeContext::new_x86(initial_sp, initial_rip);
        let mut ctx = original.clone();
        let saved_mask = SignalSet::EMPTY.with(Signal::SIGUSR2);

        let used_alt = setup_signal_frame(
            &mut ctx,
            &mut memory,
            FrameDeliveryInput {
                abi: Abi::X86_64,
                info: SigInfo::from_kill(Signal::SIGUSR1, 42, 1000),
                handler: 0x40_5000,
                restorer: 0x40_6000,
                flags: SA_SIGINFO | SA_RESTORER,
                saved_mask,
                altstack: SigAltStack::disabled(),
                sigreturn_trampoline: 0,
                fault_address: 0,
            },
        )
        .await
        .unwrap();
        assert!(!used_alt);

        // Red zone untouched.
        let mut red_after = [0u8; 128];
        memory.read(initial_sp - 128, &mut red_after).await.unwrap();
        assert_eq!(red_after, red_sentinel);

        // Handler entry ABI: RSP % 16 == 8, RDI = signo, RSI = &info, RDX = &uc, DF cleared.
        let frame_sp = ctx.register(RegisterId::X86Gpr(4)).unwrap();
        assert_eq!(frame_sp % 16, 8);
        assert_eq!(ctx.register(RegisterId::X86Rip).unwrap(), 0x40_5000);
        assert_eq!(ctx.register(RegisterId::X86Gpr(7)).unwrap(), 10);
        assert_eq!(
            ctx.register(RegisterId::X86Rflags).unwrap() & X86_RFLAGS_DF,
            0
        );

        // Pretcode sits at [RSP].
        let mut pretcode = [0u8; 8];
        memory.read(frame_sp, &mut pretcode).await.unwrap();
        assert_eq!(u64::from_le_bytes(pretcode), 0x40_6000);

        // Simulate handler clobbering every GPR and XSAVE, then `ret` popping pretcode.
        for i in 0..16 {
            ctx.set_register(RegisterId::X86Gpr(i), 0xbad0 + u64::from(i))
                .unwrap();
        }
        ctx.set_extended_state(&ExtendedState::X86Xsave(vec![0; 832]))
            .unwrap();
        ctx.set_register(RegisterId::X86Gpr(4), frame_sp + 8)
            .unwrap();

        let restored = restore_signal_frame(Abi::X86_64, &mut ctx, &memory)
            .await
            .unwrap();
        assert_eq!(restored.sigmask, saved_mask);
        assert_eq!(ctx.gprs[..16], original.gprs[..16]);
        assert_eq!(ctx.pc, original.pc);
        assert_eq!(ctx.flags, original.flags);
        assert_eq!(ctx.ext, original.ext);
    });
}

#[test]
fn x86_64_signal_frame_rejects_partial_xsave_header_size() {
    block_on(async {
        let mut memory = FlatMemory::new(0x10_0000, 0x1_0000);
        let mut ctx = FakeContext::new_x86(0x10_8000, 0x40_1234);
        setup_signal_frame(
            &mut ctx,
            &mut memory,
            FrameDeliveryInput {
                abi: Abi::X86_64,
                info: SigInfo::from_kill(Signal::SIGUSR1, 1, 0),
                handler: 0x40_5000,
                restorer: 0x40_6000,
                flags: SA_SIGINFO | SA_RESTORER,
                saved_mask: SignalSet::EMPTY,
                altstack: SigAltStack::disabled(),
                sigreturn_trampoline: 0,
                fault_address: 0,
            },
        )
        .await
        .unwrap();
        let frame_sp = ctx.register(RegisterId::X86Gpr(4)).unwrap();
        let uc_addr = frame_sp + X86_FRAME_UC_OFFSET as u64;
        let mut fp_ptr_bytes = [0u8; 8];
        memory
            .read(
                uc_addr + (X86_UC_MCONTEXT_OFFSET + 23 * 8) as u64,
                &mut fp_ptr_bytes,
            )
            .await
            .unwrap();
        let fpstate_addr = u64::from_le_bytes(fp_ptr_bytes);
        // Tamper `_fpx_sw_bytes.xstate_size` to 540 (strictly between 512 and 576)
        // with matching `extended_size = 544` and `FP_XSTATE_MAGIC2` at +540.
        memory
            .write(
                fpstate_addr + (X86_SW_RESERVED_OFFSET + 4) as u64,
                &544_u32.to_le_bytes(),
            )
            .await
            .unwrap();
        memory
            .write(
                fpstate_addr + (X86_SW_RESERVED_OFFSET + 16) as u64,
                &540_u32.to_le_bytes(),
            )
            .await
            .unwrap();
        memory
            .write(fpstate_addr + 540, &X86_FP_XSTATE_MAGIC2.to_le_bytes())
            .await
            .unwrap();
        ctx.set_register(RegisterId::X86Gpr(4), frame_sp + 8)
            .unwrap();
        assert_eq!(
            restore_signal_frame(Abi::X86_64, &mut ctx, &memory).await,
            Err(SignalFrameError::InvalidExtendedState)
        );
    });
}

#[test]
fn aarch64_signal_frame_preserves_gprs_neon_altstack_and_trampoline() {
    block_on(async {
        let mut memory = FlatMemory::new(0x20_0000, 0x2_0000);
        let initial_sp = 0x20_8000;
        let initial_pc = 0x40_2000;
        let altstack = SigAltStack {
            sp: 0x21_0000,
            size: 0x4000,
            flags: SS_AUTODISARM,
        };
        let original = FakeContext::new_aarch64(initial_sp, initial_pc);
        let mut ctx = original.clone();
        let saved_mask = SignalSet::EMPTY.with(Signal::SIGALRM);

        let used_alt = setup_signal_frame(
            &mut ctx,
            &mut memory,
            FrameDeliveryInput {
                abi: Abi::Aarch64,
                info: SigInfo::from_timer(Signal::SIGALRM),
                handler: 0x40_7000,
                restorer: 0,
                flags: SA_SIGINFO | SA_ONSTACK,
                saved_mask,
                altstack,
                sigreturn_trampoline: 0x70_0000,
                fault_address: 0xdead_0000,
            },
        )
        .await
        .unwrap();
        assert!(used_alt);

        let frame_sp = ctx.register(RegisterId::Aarch64Sp).unwrap();
        assert_eq!(frame_sp % 16, 0);
        assert!(altstack.on_stack(frame_sp));
        assert_eq!(ctx.register(RegisterId::Aarch64Pc).unwrap(), 0x40_7000);
        assert_eq!(ctx.register(RegisterId::Aarch64X(0)).unwrap(), 14);
        assert_eq!(ctx.register(RegisterId::Aarch64X(30)).unwrap(), 0x70_0000);

        // Clobber every register and NEON vector, keeping SP at frame_sp as `ret` does.
        for i in 0..31 {
            ctx.set_register(RegisterId::Aarch64X(i), 0xbad0 + u64::from(i))
                .unwrap();
        }
        ctx.set_extended_state(&ExtendedState::Aarch64FpSimd(Box::new(Aarch64FpSimd {
            vregs: [0; 32],
            fpsr: 0,
            fpcr: 0,
        })))
        .unwrap();

        let restored = restore_signal_frame(Abi::Aarch64, &mut ctx, &memory)
            .await
            .unwrap();
        assert_eq!(restored.sigmask, saved_mask);
        assert_eq!(restored.uc_stack_sp, altstack.sp);
        assert_eq!(restored.uc_stack_size, altstack.size);
        assert_eq!(restored.uc_stack_flags, SS_AUTODISARM);
        assert_eq!(ctx.gprs, original.gprs);
        assert_eq!(ctx.sp, original.sp);
        assert_eq!(ctx.pc, original.pc);
        assert_eq!(ctx.flags, original.flags);
        assert_eq!(ctx.ext, original.ext);
    });
}
