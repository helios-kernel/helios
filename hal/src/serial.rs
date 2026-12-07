use alloc::vec::Vec;

use crate::io::IoResult;

/// Low-level byte-oriented serial transport.
///
/// This is the HAL contract for machine UART-style devices that the kernel may
/// use during bring-up, debugger transport, or other byte-stream control paths.
/// It intentionally stays synchronous and minimal because the implementation is
/// usually a direct MMIO/PIO hardware access path.
pub trait ByteSerial: Send + Sync {
    fn try_read_byte(&self) -> Option<u8>;

    fn write_bytes(&self, bytes: &[u8]);

    /// Attempts to write a non-empty prefix of `bytes` into the UART's
    /// transmit FIFO without spinning on the line-status register, returning
    /// the number of bytes accepted (`0` if the FIFO is not ready).
    ///
    /// Used by interrupt-driven transmit paths so an interrupt handler never
    /// spins waiting for the line.
    fn try_write_bytes(&self, bytes: &[u8]) -> usize {
        self.write_bytes(bytes);
        bytes.len()
    }

    /// Returns whether the UART's receive FIFO currently holds unread data.
    ///
    /// Shared RX/TX UART interrupt handlers consult this before masking the
    /// receive interrupt and waking input waiters so a transmit-only interrupt
    /// leaves receive interrupts armed.
    fn has_receive_data(&self) -> bool {
        true
    }

    /// Lets the device raise its receive interrupt again.
    ///
    /// A consumer calls this as it arms its wait, before the drain that
    /// decides whether to park: a byte that is already waiting, or that
    /// lands afterwards, raises the line. Idempotent.
    fn enable_receive_interrupt(&self);

    /// Stops the device raising its receive interrupt.
    ///
    /// The interrupt handler calls this before it returns, so a
    /// level-triggered line whose bytes are drained later by a task does
    /// not re-raise on every return from the handler. The bytes stay in
    /// the device until [`Self::try_read_byte`] takes them; only the
    /// line is quiet. Idempotent.
    fn disable_receive_interrupt(&self);

    /// Arms the UART's transmit-holding-register-empty interrupt (`IER.ETBEI`
    /// on a 16550A). Idempotent and safe from interrupt context.
    fn enable_transmit_interrupt(&self) {}

    /// Masks the UART's transmit-holding-register-empty interrupt. Idempotent
    /// and safe from interrupt context.
    fn disable_transmit_interrupt(&self) {}
}

/// Abstract duplex serial transport exposed by the platform.
pub trait SerialPort: Send + Sync {
    fn read(&self, max_bytes: usize) -> impl Future<Output = IoResult<Vec<u8>>> + Send;

    fn write(&self, bytes: &[u8]) -> impl Future<Output = IoResult<()>> + Send;

    fn flush(&self) -> impl Future<Output = IoResult<()>> + Send;
}
