//! The register window an interface drives.

pub use helios_hal::mmio::MmioWindow;

/// How many bytes one locality's registers span, for both interfaces.
///
/// The TCG PC Client Platform TPM Profile places the localities 4 KiB
/// apart ("TPM Locality Address Mapping": locality 0 at `FED4_0xxxh`,
/// locality 1 at `FED4_1xxxh`), and QEMU maps exactly that much for its
/// CRB (`TPM_CRB_ADDR_SIZE`) and per locality of its FIFO
/// (`TPM_TIS_LOCALITY_SHIFT`).
pub const LOCALITY_BYTES: usize = 0x1000;

/// The bytes of one TPM locality's register page, addressed by offset.
///
/// Reads take `&mut self` as writes do: a FIFO read consumes the byte it
/// returns, and the handle is exclusively owned anyway. Every access is
/// naturally aligned and exactly as wide as its method says.
pub trait RegisterWindow: Send {
    /// How many bytes the window spans.
    fn span(&self) -> usize;

    fn read_u8(&mut self, offset: usize) -> u8;
    fn read_u32(&mut self, offset: usize) -> u32;
    fn write_u8(&mut self, offset: usize, value: u8);
    fn write_u32(&mut self, offset: usize, value: u32);
}

impl<W: RegisterWindow + ?Sized> RegisterWindow for &mut W {
    fn span(&self) -> usize {
        (**self).span()
    }

    fn read_u8(&mut self, offset: usize) -> u8 {
        (**self).read_u8(offset)
    }

    fn read_u32(&mut self, offset: usize) -> u32 {
        (**self).read_u32(offset)
    }

    fn write_u8(&mut self, offset: usize, value: u8) {
        (**self).write_u8(offset, value)
    }

    fn write_u32(&mut self, offset: usize, value: u32) {
        (**self).write_u32(offset, value)
    }
}

impl RegisterWindow for MmioWindow {
    fn span(&self) -> usize {
        self.len()
    }

    fn read_u8(&mut self, offset: usize) -> u8 {
        MmioWindow::read_u8(self, offset)
    }

    fn read_u32(&mut self, offset: usize) -> u32 {
        MmioWindow::read_u32(self, offset)
    }

    fn write_u8(&mut self, offset: usize, value: u8) {
        MmioWindow::write_u8(self, offset, value)
    }

    fn write_u32(&mut self, offset: usize, value: u32) {
        MmioWindow::write_u32(self, offset, value)
    }
}

#[cfg(test)]
mod tests {
    use core::ptr::NonNull;

    use super::{MmioWindow, RegisterWindow};

    #[repr(align(4))]
    struct RegisterPage([u8; 16]);

    #[test]
    fn register_window_reads_and_writes_through_hal_mmio_window() {
        let mut page = RegisterPage([0; 16]);
        let base = NonNull::new(page.0.as_mut_ptr()).expect("register array pointer is non-null");
        // SAFETY: `page.0` is an owned 16-byte 4-byte-aligned register backing
        // store alive for this test and accessed exclusively through `window`.
        let mut window = unsafe { MmioWindow::new(base, page.0.len()) };
        let regs: &mut dyn RegisterWindow = &mut window;

        assert_eq!(regs.span(), 16);
        regs.write_u8(0, 0x5a);
        regs.write_u32(4, 0x1234_5678);
        assert_eq!(regs.read_u8(0), 0x5a);
        assert_eq!(regs.read_u32(4), 0x1234_5678);
    }

    #[test]
    #[should_panic(expected = "exceeds")]
    fn register_window_rejects_out_of_bounds_register_access() {
        let mut page = RegisterPage([0; 16]);
        let base = NonNull::new(page.0.as_mut_ptr()).expect("register array pointer is non-null");
        // SAFETY: `page.0` is an owned 16-byte buffer alive for this test.
        let mut window = unsafe { MmioWindow::new(base, page.0.len()) };
        let _ = RegisterWindow::read_u32(&mut window, 16);
    }
}
