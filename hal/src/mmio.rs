//! What one memory-mapped I/O access is, at the level of the instruction
//! the processor issues.
//!
//! Every accessor here compiles to exactly one single-register load or
//! store, with no writeback, no index register and no offset. That is a
//! stronger promise than a volatile access makes, and a driver running
//! under a hypervisor depends on it.
//!
//! # Why the addressing mode is part of the contract
//!
//! On AArch64 a stage-2 data abort taken on a guest access to an
//! unbacked address carries a decodable instruction syndrome
//! (`ESR_EL2.ISV = 1`) only when the faulting instruction is a
//! single-register load or store without writeback. A hypervisor
//! emulates the device access from that syndrome and from nothing else:
//! it never fetches or decodes the guest instruction. QEMU's HVF
//! accelerator aborts the process when the bit is clear
//! (`Assertion failed: (isv), function hvf_handle_exception`), and
//! Linux KVM on arm64 refuses the same access with "load/store
//! instruction decoding not implemented". Only a full emulator, which
//! decodes the instruction itself, tolerates it, which is why an
//! emulated lane can stay green while every real hypervisor dies.
//!
//! `read_volatile` and `write_volatile` do not give that promise. They
//! fix the width of an access, forbid eliding, merging and duplicating
//! it, and keep it ordered against other volatile accesses — but the
//! addressing mode is left to the code generator, which is free to fold
//! a loop's induction variable into a post-index form. A byte-at-a-time
//! device configuration read compiled as `ldrb w12, [x10], #0x1` is a
//! correct volatile access and an undecodable one.
//!
//! So on AArch64 the bodies below are `asm!` blocks with the addressing
//! form written out. On every other target they are the volatile
//! accesses, because neither the RISC-V nor the x86-64 encodings a
//! compiler emits for a volatile access carry the same hazard.
//!
//! This is the one module in `hal/` that selects on the instruction
//! set, and the selection is a definition rather than a choice: the
//! kernel never asks which processor it is on, but what an MMIO access
//! *is* is a property of the instruction set, exactly as Linux's
//! `readb`/`writeb` family is written per architecture.
//!
//! # Ordering
//!
//! Each accessor is one access and nothing more. None of them implies a
//! barrier: a caller ordering a register write against a descriptor it
//! published in memory, or against another processor, issues the fence
//! it already issues, and gets no help here.
//!
//! The `asm!` blocks are deliberately neither `nomem` nor `readonly`,
//! so the compiler may not move an ordinary memory access across one. A
//! read is not marked `readonly` because a device register read is not
//! generally free of effect — a read-to-clear status register is a write
//! as far as the device is concerned — and a driver that fills a
//! descriptor before reading the register that kicks a queue relies on
//! the store staying where it was written.

use core::mem::size_of;
use core::ptr::NonNull;

macro_rules! mmio_accessors {
    ($(
        $width:literal, $ty:ty, $read:ident, $write:ident, $load:literal, $store:literal, $reg:literal;
    )*) => {$(
        #[doc = concat!("Reads the ", $width, "-bit device register at `ptr`.")]
        ///
        /// One single-register, non-writeback load; see the module
        /// documentation for why the addressing mode is load-bearing.
        ///
        /// # Safety
        ///
        /// `ptr` must address a device register of this width that is
        /// mapped for the duration of the call and naturally aligned,
        /// and the read must be one the device accepts at this point in
        /// its protocol: this is a side-effecting access, not a load
        /// from memory.
        #[inline]
        pub unsafe fn $read(ptr: *const $ty) -> $ty {
            #[cfg(target_arch = "aarch64")]
            let value = {
                let value: $ty;
                // SAFETY: `$read`'s caller guarantees `ptr` is mapped,
                // naturally aligned for `$ty`, and valid to read at this
                // point in the device protocol.
                unsafe {
                    core::arch::asm!(
                        concat!($load, " {value:", $reg, "}, [{ptr}]"),
                        ptr = in(reg) ptr,
                        value = out(reg) value,
                        options(nostack, preserves_flags),
                    );
                }
                value
            };
            #[cfg(not(target_arch = "aarch64"))]
            let value = {
                // SAFETY: `$read`'s caller guarantees `ptr` is mapped,
                // naturally aligned for `$ty`, and valid to read at this
                // point in the device protocol.
                unsafe { ptr.read_volatile() }
            };

            value
        }

        #[doc = concat!("Writes `value` to the ", $width, "-bit device register at `ptr`.")]
        ///
        /// One single-register, non-writeback store; see the module
        /// documentation for why the addressing mode is load-bearing.
        ///
        /// # Safety
        ///
        /// `ptr` must address a device register of this width that is
        /// mapped for the duration of the call and naturally aligned,
        /// and the write must be one the device accepts at this point
        /// in its protocol.
        #[inline]
        pub unsafe fn $write(ptr: *mut $ty, value: $ty) {
            #[cfg(target_arch = "aarch64")]
            {
                // SAFETY: `$write`'s caller guarantees `ptr` is mapped,
                // naturally aligned for `$ty`, and valid to write at this
                // point in the device protocol.
                unsafe {
                    core::arch::asm!(
                        concat!($store, " {value:", $reg, "}, [{ptr}]"),
                        ptr = in(reg) ptr,
                        value = in(reg) value,
                        options(nostack, preserves_flags),
                    );
                }
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                // SAFETY: `$write`'s caller guarantees `ptr` is mapped,
                // naturally aligned for `$ty`, and valid to write at this
                // point in the device protocol.
                unsafe {
                    ptr.write_volatile(value);
                }
            }
        }
    )*};
}

mmio_accessors! {
    "8", u8, read_u8, write_u8, "ldrb", "strb", "w";
    "16", u16, read_u16, write_u16, "ldrh", "strh", "w";
    "32", u32, read_u32, write_u32, "ldr", "str", "w";
    "64", u64, read_u64, write_u64, "ldr", "str", "x";
}

/// A bounds- and alignment-checked view over a mapped memory-mapped I/O
/// register window.
///
/// Construction is `unsafe` because the caller must prove that
/// `[base, base + len)` is a mapped device-memory region valid for the
/// lifetime of the window and every copy or sub-window derived from it.
/// Once constructed, every read, write, and [`Self::subwindow`] call
/// checks bounds (without arithmetic overflow) and natural alignment
/// before issuing a single-register, non-writeback access through
/// [`read_u8`]..[`write_u64`].
///
/// # Concurrency contract
///
/// `MmioWindow` is `Copy`, `Send`, and `Sync`: it holds only an immutable
/// base pointer and byte length with no interior Rust state and never
/// creates Rust references (`&T` / `&mut T`) to the mapped region.
/// Ordering concurrent accesses to overlapping device registers remains
/// the owning driver's responsibility (typically via a lock or per-queue
/// register partitioning).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmioWindow {
    base: NonNull<u8>,
    len: usize,
}

// SAFETY: `MmioWindow` carries only a device-mapping pointer and byte
// length with no thread-local state; moving it moves no Rust-owned memory.
unsafe impl Send for MmioWindow {}

// SAFETY: `MmioWindow` performs side-effecting single-register MMIO
// accesses through raw pointers without creating Rust references;
// coordinating concurrent register accesses is part of the device
// protocol guaranteed by `MmioWindow::new`'s caller.
unsafe impl Sync for MmioWindow {}

impl MmioWindow {
    /// Wraps `len` bytes of mapped device registers starting at `base`.
    ///
    /// # Panics
    ///
    /// Panics if `len > isize::MAX as usize`.
    ///
    /// # Safety
    ///
    /// - `[base, base + len)` must lie within a single mapped device-memory
    ///   MMIO region (without wrapping the address space) that stays mapped
    ///   for the lifetime of this window and any copies or sub-windows
    ///   derived from it.
    /// - All accesses performed through this window must be valid for the
    ///   device's protocol and coordinated with any concurrent accessors to
    ///   the same registers.
    #[inline]
    pub const unsafe fn new(base: NonNull<u8>, len: usize) -> Self {
        assert!(
            len <= isize::MAX as usize,
            "MMIO window length exceeds isize::MAX"
        );
        Self { base, len }
    }

    /// Length of the mapped window in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the window spans zero bytes.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns a checked sub-window covering `offset..offset + len` within
    /// `self`, or `None` if `offset + len` overflows or exceeds `self.len()`.
    #[inline]
    pub fn subwindow(&self, offset: usize, len: usize) -> Option<Self> {
        let end = offset.checked_add(len)?;
        if end > self.len {
            return None;
        }
        // SAFETY: `offset <= end <= self.len <= isize::MAX`, so `offset`
        // stays within (or one past the end of, when `len == 0`) the
        // mapped window `[self.base, self.base + self.len)`.
        let base = unsafe { self.base.add(offset) };
        Some(Self { base, len })
    }

    /// Returns a bounds- and alignment-checked pointer to a `T`-wide
    /// register at `offset`.
    #[inline]
    fn checked_ptr<T>(&self, offset: usize) -> *mut T {
        let width = size_of::<T>();
        let end = offset.checked_add(width).unwrap_or_else(|| {
            panic!("MMIO access of {width} bytes at offset {offset:#x} overflowed")
        });
        assert!(
            end <= self.len,
            "MMIO access of {width} bytes at offset {offset:#x} exceeds {:#x}-byte window",
            self.len
        );
        assert!(
            offset.is_multiple_of(width),
            "MMIO access of {width} bytes at offset {offset:#x} is misaligned"
        );
        // SAFETY: `offset + width <= self.len <= isize::MAX`, so the
        // pointer arithmetic stays inside the mapped window `MmioWindow::new`
        // was given.
        let ptr = unsafe { self.base.as_ptr().add(offset) };
        assert!(
            ptr.addr().is_multiple_of(width),
            "MMIO access of {width} bytes at address {:#x} is misaligned",
            ptr.addr()
        );
        ptr.cast::<T>()
    }

    /// Reads an 8-bit device register at `offset`.
    ///
    /// # Panics
    ///
    /// Panics if `offset >= self.len()`.
    #[inline]
    pub fn read_u8(&self, offset: usize) -> u8 {
        let ptr = self.checked_ptr::<u8>(offset);
        // SAFETY: `checked_ptr` verified `offset + 1 <= self.len` inside the
        // mapped MMIO window guaranteed by `MmioWindow::new`.
        unsafe { read_u8(ptr) }
    }

    /// Reads a naturally aligned 16-bit device register at `offset`.
    ///
    /// # Panics
    ///
    /// Panics if `offset + 2` overflows, exceeds `self.len()`, or is not
    /// 2-byte aligned.
    #[inline]
    pub fn read_u16(&self, offset: usize) -> u16 {
        let ptr = self.checked_ptr::<u16>(offset);
        // SAFETY: `checked_ptr` verified bounds and 2-byte alignment inside
        // the mapped MMIO window guaranteed by `MmioWindow::new`.
        unsafe { read_u16(ptr) }
    }

    /// Reads a naturally aligned 32-bit device register at `offset`.
    ///
    /// # Panics
    ///
    /// Panics if `offset + 4` overflows, exceeds `self.len()`, or is not
    /// 4-byte aligned.
    #[inline]
    pub fn read_u32(&self, offset: usize) -> u32 {
        let ptr = self.checked_ptr::<u32>(offset);
        // SAFETY: `checked_ptr` verified bounds and 4-byte alignment inside
        // the mapped MMIO window guaranteed by `MmioWindow::new`.
        unsafe { read_u32(ptr) }
    }

    /// Reads a naturally aligned 64-bit device register at `offset`.
    ///
    /// # Panics
    ///
    /// Panics if `offset + 8` overflows, exceeds `self.len()`, or is not
    /// 8-byte aligned.
    #[inline]
    pub fn read_u64(&self, offset: usize) -> u64 {
        let ptr = self.checked_ptr::<u64>(offset);
        // SAFETY: `checked_ptr` verified bounds and 8-byte alignment inside
        // the mapped MMIO window guaranteed by `MmioWindow::new`.
        unsafe { read_u64(ptr) }
    }

    /// Writes `value` to an 8-bit device register at `offset`.
    ///
    /// # Panics
    ///
    /// Panics if `offset >= self.len()`.
    #[inline]
    pub fn write_u8(&self, offset: usize, value: u8) {
        let ptr = self.checked_ptr::<u8>(offset);
        // SAFETY: `checked_ptr` verified `offset + 1 <= self.len` inside the
        // mapped MMIO window guaranteed by `MmioWindow::new`.
        unsafe { write_u8(ptr, value) }
    }

    /// Writes `value` to a naturally aligned 16-bit device register at `offset`.
    ///
    /// # Panics
    ///
    /// Panics if `offset + 2` overflows, exceeds `self.len()`, or is not
    /// 2-byte aligned.
    #[inline]
    pub fn write_u16(&self, offset: usize, value: u16) {
        let ptr = self.checked_ptr::<u16>(offset);
        // SAFETY: `checked_ptr` verified bounds and 2-byte alignment inside
        // the mapped MMIO window guaranteed by `MmioWindow::new`.
        unsafe { write_u16(ptr, value) }
    }

    /// Writes `value` to a naturally aligned 32-bit device register at `offset`.
    ///
    /// # Panics
    ///
    /// Panics if `offset + 4` overflows, exceeds `self.len()`, or is not
    /// 4-byte aligned.
    #[inline]
    pub fn write_u32(&self, offset: usize, value: u32) {
        let ptr = self.checked_ptr::<u32>(offset);
        // SAFETY: `checked_ptr` verified bounds and 4-byte alignment inside
        // the mapped MMIO window guaranteed by `MmioWindow::new`.
        unsafe { write_u32(ptr, value) }
    }

    /// Writes `value` to a naturally aligned 64-bit device register at `offset`.
    ///
    /// # Panics
    ///
    /// Panics if `offset + 8` overflows, exceeds `self.len()`, or is not
    /// 8-byte aligned.
    #[inline]
    pub fn write_u64(&self, offset: usize, value: u64) {
        let ptr = self.checked_ptr::<u64>(offset);
        // SAFETY: `checked_ptr` verified bounds and 8-byte alignment inside
        // the mapped MMIO window guaranteed by `MmioWindow::new`.
        unsafe { write_u64(ptr, value) }
    }
}

#[cfg(test)]
mod tests {
    use core::ptr::NonNull;

    use super::MmioWindow;

    #[repr(align(8))]
    struct AlignedRegisters([u8; 32]);

    impl AlignedRegisters {
        fn new() -> Self {
            Self([0; 32])
        }

        fn window(&mut self) -> MmioWindow {
            let base = NonNull::new(self.0.as_mut_ptr()).expect("array pointer is non-null");
            // SAFETY: `self.0` is an owned 32-byte aligned buffer alive for the
            // duration of the test and accessed exclusively through the window.
            unsafe { MmioWindow::new(base, self.0.len()) }
        }
    }

    #[test]
    fn mmio_window_reads_and_writes_all_widths() {
        let mut regs = AlignedRegisters::new();
        let window = regs.window();
        assert_eq!(window.len(), 32);
        assert!(!window.is_empty());

        window.write_u8(0, 0xab);
        window.write_u16(2, 0xcdef);
        window.write_u32(4, 0x1234_5678);
        window.write_u64(8, 0x0102_0304_0506_0708);

        assert_eq!(window.read_u8(0), 0xab);
        assert_eq!(window.read_u16(2), 0xcdef);
        assert_eq!(window.read_u32(4), 0x1234_5678);
        assert_eq!(window.read_u64(8), 0x0102_0304_0506_0708);
    }

    #[test]
    fn mmio_subwindow_bounds_and_accesses_correctly() {
        let mut regs = AlignedRegisters::new();
        let window = regs.window();

        let sub = window.subwindow(8, 16).expect("subwindow fits");
        assert_eq!(sub.len(), 16);
        assert!(!sub.is_empty());
        sub.write_u64(0, 0xdead_beef_cafe_babe);
        sub.write_u32(8, 0x1122_3344);
        assert_eq!(window.read_u64(8), 0xdead_beef_cafe_babe);
        assert_eq!(window.read_u32(16), 0x1122_3344);

        let nested = sub.subwindow(8, 8).expect("nested subwindow fits");
        assert_eq!(nested.read_u32(0), 0x1122_3344);

        let empty_end = window
            .subwindow(32, 0)
            .expect("empty subwindow at end fits");
        assert!(empty_end.is_empty());

        assert!(window.subwindow(33, 0).is_none());
        assert!(window.subwindow(24, 9).is_none());
        assert!(window.subwindow(usize::MAX, 1).is_none());
        assert!(window.subwindow(1, usize::MAX).is_none());
    }

    #[test]
    #[should_panic(expected = "exceeds")]
    fn mmio_window_rejects_out_of_bounds_read() {
        let mut regs = AlignedRegisters::new();
        let window = regs.window();
        let _ = window.read_u32(30);
    }

    #[test]
    #[should_panic(expected = "exceeds")]
    fn mmio_window_rejects_access_past_subwindow() {
        let mut regs = AlignedRegisters::new();
        let window = regs.window();
        let sub = window.subwindow(8, 8).expect("subwindow fits");
        sub.write_u32(8, 0);
    }

    #[test]
    #[should_panic(expected = "overflowed")]
    fn mmio_window_rejects_offset_overflow() {
        let mut regs = AlignedRegisters::new();
        let window = regs.window();
        let _ = window.read_u32(usize::MAX - 1);
    }

    #[test]
    #[should_panic(expected = "misaligned")]
    fn mmio_window_rejects_misaligned_u16() {
        let mut regs = AlignedRegisters::new();
        let window = regs.window();
        let _ = window.read_u16(1);
    }

    #[test]
    #[should_panic(expected = "misaligned")]
    fn mmio_window_rejects_misaligned_u32() {
        let mut regs = AlignedRegisters::new();
        let window = regs.window();
        window.write_u32(2, 0);
    }

    #[test]
    #[should_panic(expected = "misaligned")]
    fn mmio_window_rejects_misaligned_u64() {
        let mut regs = AlignedRegisters::new();
        let window = regs.window();
        let _ = window.read_u64(4);
    }

    #[test]
    #[should_panic(expected = "misaligned")]
    fn mmio_subwindow_rejects_unaligned_base_for_wide_access() {
        let mut regs = AlignedRegisters::new();
        let window = regs.window();
        // Sub-window starts at a 2-byte-aligned, non-4-byte-aligned address.
        let sub = window.subwindow(2, 8).expect("subwindow fits");
        sub.write_u16(0, 0x1234);
        assert_eq!(sub.read_u16(0), 0x1234);
        // Offset 0 is a multiple of 4, but the underlying address is not.
        let _ = sub.read_u32(0);
    }

    #[test]
    #[should_panic(expected = "exceeds isize::MAX")]
    fn mmio_window_rejects_length_over_isize_max() {
        let mut regs = AlignedRegisters::new();
        let base = NonNull::new(regs.0.as_mut_ptr()).expect("array pointer is non-null");
        // SAFETY: this call panics before any pointer arithmetic occurs.
        let _ = unsafe { MmioWindow::new(base, (isize::MAX as usize) + 1) };
    }
}
