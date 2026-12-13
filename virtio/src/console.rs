//! Virtio 1.2 §5.3 console (`virtio-console`, device ID 3) runtime debug
//! transport.
//!
//! Early boot and panic output remain on the platform UART (COM1 / PL011 /
//! NS16550A) so diagnostics work before virtio discovery and without DMA or
//! locks on the panic path. Once a `virtio-console` device comes online, the
//! kernel routes runtime console records (`DebugConsole::emit`) through its
//! `transmitq` (queue 1), submitting each record in a single DMA descriptor
//! instead of byte-by-byte UART PIO.
//!
//! # Concurrency contract
//!
//! - **Single-port mode.** `VIRTIO_CONSOLE_F_MULTIPORT` is not negotiated; per
//!   Virtio 1.2 §5.3.2, queue 0 is `receiveq` and queue 1 is `transmitq`.
//! - **Interrupts suppressed.** Both queues suppress device interrupts
//!   (`VIRTQ_AVAIL_F_NO_INTERRUPT`). Each [`VirtioConsoleDevice::try_write_bytes`]
//!   submits one descriptor on `transmitq`, rings the doorbell, and reaps its
//!   completion synchronously before returning. [`Self::handle_interrupt`] only
//!   acknowledges the transport and never acquires any queue lock.
//! - **Non-blocking contention fallback.** `DebugConsole` already serializes
//!   console writers under its lock-free transmit role, and
//!   [`Self::try_write_bytes`] uses `try_lock` on the TX queue so an unexpected
//!   concurrent or re-entrant caller falls back cleanly to the platform UART
//!   rather than deadlocking.
//! - **Hibernate / resume.** Callers call [`Self::deactivate`] before
//!   [`Self::quiesce`] so runtime logs fall back to the platform UART while the
//!   virtqueues are quiesced and reset, then [`Self::reinitialize`] and
//!   [`Self::activate`] after resume completes.

use core::sync::atomic::{AtomicBool, Ordering};

use helios_hal::io::{IoError, IoResult};
use spin::Mutex;

use crate::features::{NegotiatedFeatures, RING_FEATURES, negotiate, renegotiate};
use crate::queue::{ControlSlots, Part, TransportBuffer, VirtQueue, control_slots};
use crate::resume::{DeviceReset, QuiesceError, ReinitError, conclude, driver_ok};
use crate::transport::{DeviceStatus, DeviceType, VirtioTransport};

/// Virtio 1.2 §5.3.2 single-port receive queue index.
const RECEIVE_QUEUE_INDEX: u16 = 0;
/// Virtio 1.2 §5.3.2 single-port transmit queue index.
const TRANSMIT_QUEUE_INDEX: u16 = 1;
/// Ring depth requested for each queue (clamped to the device's offered max).
const QUEUE_SIZE: u16 = 8;
/// Every transmit request is a single device-readable descriptor.
const CHAIN_LIMIT: u16 = 1;
/// Maximum bytes submitted in a single `transmitq` DMA descriptor.
///
/// Covers typical kernel tracing and audit records (~145 bytes) in one
/// descriptor while keeping total resident DMA storage small (8 * 1024 = 8 KiB).
const TX_CHUNK_BYTES: usize = 1024;

struct TxState<T: VirtioTransport> {
    queue: VirtQueue<T>,
    in_flight: Option<u16>,
}

/// Virtio 1.2 §5.3 single-port console driver for fast DMA debug output.
pub struct VirtioConsoleDevice<T: VirtioTransport> {
    pub(crate) transport: T,
    rx: Mutex<VirtQueue<T>>,
    tx: Mutex<TxState<T>>,
    tx_slots: ControlSlots<TransportBuffer<T>>,
    features: NegotiatedFeatures,
    active: AtomicBool,
}

impl<T: VirtioTransport> VirtioConsoleDevice<T> {
    /// Initializes a single-port virtio-console device over `transport`.
    pub fn new(transport: T) -> IoResult<Self> {
        if transport.device_type() != DeviceType::Console {
            return Err(IoError::Unsupported);
        }

        // Negotiate ring features only (leaving `VIRTIO_CONSOLE_F_MULTIPORT`
        // disabled so queue 0 is `receiveq` and queue 1 is `transmitq`).
        let features = negotiate(&transport, RING_FEATURES)?;

        let rx_size = transport
            .queue_max_size(RECEIVE_QUEUE_INDEX)
            .min(QUEUE_SIZE);
        let tx_size = transport
            .queue_max_size(TRANSMIT_QUEUE_INDEX)
            .min(QUEUE_SIZE);
        if rx_size == 0 || !rx_size.is_power_of_two() || tx_size == 0 || !tx_size.is_power_of_two()
        {
            return Err(IoError::Unsupported);
        }

        let mut rx_queue = VirtQueue::new(
            &transport,
            RECEIVE_QUEUE_INDEX,
            rx_size,
            CHAIN_LIMIT,
            features,
        )?;
        rx_queue.suppress_interrupts();

        let mut tx_queue = VirtQueue::new(
            &transport,
            TRANSMIT_QUEUE_INDEX,
            tx_size,
            CHAIN_LIMIT,
            features,
        )?;
        tx_queue.suppress_interrupts();

        let tx_slots = control_slots(&transport, &tx_queue, TX_CHUNK_BYTES, 0)?;

        transport.set_status(
            DeviceStatus::ACKNOWLEDGE
                | DeviceStatus::DRIVER
                | DeviceStatus::FEATURES_OK
                | DeviceStatus::DRIVER_OK,
        );

        Ok(Self {
            transport,
            rx: Mutex::new(rx_queue),
            tx: Mutex::new(TxState {
                queue: tx_queue,
                in_flight: None,
            }),
            tx_slots,
            features,
            active: AtomicBool::new(true),
        })
    }

    /// The feature set this device negotiated.
    pub fn features(&self) -> NegotiatedFeatures {
        self.features
    }

    /// Returns whether runtime console writes should currently route through
    /// this device.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Routes runtime console writes back to the platform UART and waits for
    /// any in-flight transmit to finish.
    pub fn deactivate(&self) {
        self.active.store(false, Ordering::SeqCst);
        let _guard = self.tx.lock();
    }

    /// Re-enables runtime console writes after [`Self::reinitialize`].
    pub fn activate(&self) {
        self.active.store(true, Ordering::SeqCst);
    }

    /// Acknowledges any device interrupt without taking queue locks.
    pub fn handle_interrupt(&self) {
        self.transport.ack_interrupt();
    }

    /// Writes `bytes` synchronously over `transmitq` in [`TX_CHUNK_BYTES`] DMA
    /// descriptors, returning `true` if transmitted or `false` if the device
    /// is inactive, busy, or faulted (so the caller falls back to the platform
    /// UART).
    #[must_use]
    pub fn try_write_bytes(&self, bytes: &[u8]) -> bool {
        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        if bytes.is_empty() {
            return true;
        }
        let Some(mut tx) = self.tx.try_lock() else {
            return false;
        };
        if !self.active.load(Ordering::Acquire) || tx.queue.is_faulted() {
            return false;
        }
        for chunk in bytes.chunks(TX_CHUNK_BYTES) {
            // SAFETY: `self.tx` serializes every submission on `transmitq`, and
            // we reap `token` synchronously before submitting the next chunk or
            // dropping the lock, so `next_free_descriptor` is idle and owns its
            // control slot exclusively.
            let submitted = unsafe {
                tx.queue.submit_parts(
                    &self.transport,
                    &self.tx_slots,
                    &[Part::Request(chunk)],
                    &mut (),
                )
            };
            let Ok((token, _)) = submitted else {
                self.active.store(false, Ordering::SeqCst);
                return false;
            };
            tx.in_flight = Some(token);
            tx.queue.notify(&self.transport);
            if tx.queue.reap_blocking(&self.transport, token).is_err() {
                tx.in_flight = None;
                self.active.store(false, Ordering::SeqCst);
                return false;
            }
            tx.in_flight = None;
        }
        true
    }

    /// Deactivates runtime writes and verifies both virtqueues are idle so the
    /// device may be reset for hibernate or handoff.
    pub fn quiesce(&self, mut expired: impl FnMut() -> bool) -> Result<(), QuiesceError> {
        self.active.store(false, Ordering::SeqCst);
        let _rx = self.rx.try_lock().ok_or(QuiesceError::QueueBusy {
            device: DeviceType::Console,
            queue: RECEIVE_QUEUE_INDEX,
        })?;
        let mut tx = self.tx.try_lock().ok_or(QuiesceError::QueueBusy {
            device: DeviceType::Console,
            queue: TRANSMIT_QUEUE_INDEX,
        })?;
        while let Some(token) = tx.in_flight {
            match tx.queue.pop_used_with_len() {
                Ok(Some((completed, _))) => {
                    if completed != token {
                        return Err(QuiesceError::DeviceFault {
                            device: DeviceType::Console,
                            queue: TRANSMIT_QUEUE_INDEX,
                        });
                    }
                    tx.in_flight = None;
                    self.transport.ack_interrupt();
                }
                Ok(None) => {
                    if expired() {
                        return Err(QuiesceError::RequestsStillInFlight {
                            device: DeviceType::Console,
                            queue: TRANSMIT_QUEUE_INDEX,
                            count: 1,
                        });
                    }
                    core::hint::spin_loop();
                }
                Err(_) => {
                    return Err(QuiesceError::DeviceFault {
                        device: DeviceType::Console,
                        queue: TRANSMIT_QUEUE_INDEX,
                    });
                }
            }
        }
        Ok(())
    }

    /// Re-programs the device with its negotiated features and virtqueues
    /// after [`Self::quiesce`]. Leaves [`Self::is_active`] cleared until the
    /// caller calls [`Self::activate`] once resume markers have been emitted
    /// on the platform UART.
    pub fn reinitialize(&self) -> Result<DeviceReset, ReinitError> {
        conclude(&self.transport, self.restore(), |_| {})
    }

    fn restore(&self) -> Result<DeviceReset, ReinitError> {
        renegotiate(&self.transport, self.features)?;
        let mut rx = self.rx.try_lock().ok_or(ReinitError::QueueBusy {
            device: DeviceType::Console,
            queue: RECEIVE_QUEUE_INDEX,
        })?;
        let mut tx = self.tx.try_lock().ok_or(ReinitError::QueueBusy {
            device: DeviceType::Console,
            queue: TRANSMIT_QUEUE_INDEX,
        })?;
        rx.reinitialize(&self.transport)?;
        rx.suppress_interrupts();
        tx.queue.reinitialize(&self.transport)?;
        tx.queue.suppress_interrupts();
        tx.in_flight = None;
        driver_ok(&self.transport);
        Ok(DeviceReset {
            device: DeviceType::Console,
        })
    }
}

impl<T: VirtioTransport> Drop for VirtioConsoleDevice<T> {
    fn drop(&mut self) {
        self.active.store(false, Ordering::SeqCst);
        self.rx.get_mut().shutdown(&self.transport);
        self.tx.get_mut().queue.shutdown(&self.transport);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU16, Ordering, fence};
    use std::sync::Arc;

    use super::{
        DeviceReset, DeviceType, IoError, QuiesceError, ReinitError, TRANSMIT_QUEUE_INDEX,
        TX_CHUNK_BYTES, VirtioConsoleDevice,
    };
    use crate::testing::{ConfinedTransport, FakeTransport, FakeTransportConfig};
    use crate::transport::{DeviceStatus, InterruptStatus, VirtioFeatures, VirtioTransport};
    use helios_hal::io::IoResult;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SplitDesc {
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SplitUsedElem {
        id: u32,
        len: u32,
    }

    struct TxRingView {
        size: u16,
        desc: u64,
        avail: u64,
        used: u64,
        last_avail: u16,
        used_idx: u16,
    }

    /// Wraps `ConfinedTransport` and plays a synchronous QEMU-like virtio-console
    /// device: on every `transmitq` notify, reads the device-readable descriptor
    /// from the split ring into `captured` and publishes the used-ring entry.
    struct SyncConsoleTransport {
        inner: ConfinedTransport,
        tx_ring: spin::Mutex<Option<TxRingView>>,
        captured: Arc<spin::Mutex<Vec<Vec<u8>>>>,
    }

    impl SyncConsoleTransport {
        fn new() -> (Self, Arc<spin::Mutex<Vec<Vec<u8>>>>) {
            let captured = Arc::new(spin::Mutex::new(Vec::new()));
            let inner = FakeTransport::confined(FakeTransportConfig {
                device_type: DeviceType::Console,
                offered_features: VirtioFeatures::VERSION_1.bits(),
                queue_size: 8,
                supports_queue_reset: false,
                absent_queues: &[],
            });
            (
                Self {
                    inner,
                    tx_ring: spin::Mutex::new(None),
                    captured: Arc::clone(&captured),
                },
                captured,
            )
        }

        fn drain_tx_avail(&self) {
            let mut guard = self.tx_ring.lock();
            let Some(ring) = guard.as_mut() else {
                return;
            };
            let ring_len = usize::from(ring.size);
            let avail_base = crate::testing::dma_ptr_for(ring.avail, 4 + ring_len * 2 + 2);
            let desc_base =
                crate::testing::dma_ptr_for(ring.desc, ring_len * size_of::<SplitDesc>());
            let used_base = crate::testing::dma_ptr_for(
                ring.used,
                4 + ring_len * size_of::<SplitUsedElem>() + 2,
            );
            let avail_idx_ptr =
                crate::queue::cast_aligned_mut::<AtomicU16>(avail_base.wrapping_add(2));
            let avail_ring = crate::queue::cast_aligned_mut::<u16>(avail_base.wrapping_add(4));
            let descs = crate::queue::cast_aligned_mut::<SplitDesc>(desc_base);
            let used_idx_ptr =
                crate::queue::cast_aligned_mut::<AtomicU16>(used_base.wrapping_add(2));
            let used_ring =
                crate::queue::cast_aligned_mut::<SplitUsedElem>(used_base.wrapping_add(4));
            let mask = ring.size - 1;

            // SAFETY: `FakeTransport::confined` maps the split avail ring in
            // the test's resident DMA arena; `avail_idx_ptr` points to its
            // aligned `u16` `idx` field.
            let avail_idx = unsafe { &*avail_idx_ptr };
            // SAFETY: `used_idx_ptr` points to the aligned `u16` `idx` field
            // of the split used ring in the test's resident DMA arena.
            let used_idx = unsafe { &*used_idx_ptr };

            while ring.last_avail != avail_idx.load(Ordering::Acquire) {
                let avail_slot = avail_ring.wrapping_add(usize::from(ring.last_avail & mask));
                // SAFETY: `avail_slot` is within the `ring.size` avail ring.
                let head = unsafe { avail_slot.read() };
                let desc_ptr = descs.wrapping_add(usize::from(head));
                // SAFETY: `head` is a valid descriptor index from the driver.
                let desc = unsafe { desc_ptr.read() };
                assert_eq!(desc.flags & 2, 0, "transmitq descriptor must be read-only");
                let buf_ptr = crate::testing::dma_ptr_for(desc.addr, desc.len as usize);
                // SAFETY: `desc.addr..desc.addr + desc.len` is a resident TX
                // slot owned by the driver until we publish the used entry.
                let bytes = unsafe { core::slice::from_raw_parts(buf_ptr, desc.len as usize) };
                self.captured.lock().push(bytes.to_vec());

                let used_slot = used_ring.wrapping_add(usize::from(ring.used_idx & mask));
                // SAFETY: `used_slot` is within the `ring.size` used ring.
                unsafe {
                    used_slot.write(SplitUsedElem {
                        id: u32::from(head),
                        len: 0,
                    });
                }
                fence(Ordering::Release);
                ring.used_idx = ring.used_idx.wrapping_add(1);
                used_idx.store(ring.used_idx, Ordering::Release);
                ring.last_avail = ring.last_avail.wrapping_add(1);
            }
        }
    }

    impl VirtioTransport for SyncConsoleTransport {
        type Bus = <ConfinedTransport as VirtioTransport>::Bus;

        fn bus(&self) -> &Self::Bus {
            self.inner.bus()
        }

        fn device_type(&self) -> DeviceType {
            self.inner.device_type()
        }

        fn reset(&self) {
            self.inner.reset();
        }

        fn status(&self) -> DeviceStatus {
            self.inner.status()
        }

        fn set_status(&self, status: DeviceStatus) {
            self.inner.set_status(status);
        }

        fn device_features(&self) -> u64 {
            self.inner.device_features()
        }

        fn set_driver_features(&self, features: u64) {
            self.inner.set_driver_features(features);
        }

        fn queue_max_size(&self, index: u16) -> u16 {
            self.inner.queue_max_size(index)
        }

        fn set_queue(
            &self,
            index: u16,
            size: u16,
            descriptor_area: u64,
            driver_area: u64,
            device_area: u64,
        ) {
            self.inner
                .set_queue(index, size, descriptor_area, driver_area, device_area);
            if index == TRANSMIT_QUEUE_INDEX {
                *self.tx_ring.lock() = Some(TxRingView {
                    size,
                    desc: descriptor_area,
                    avail: driver_area,
                    used: device_area,
                    last_avail: 0,
                    used_idx: 0,
                });
            }
        }

        fn notify_queue(&self, index: u16) {
            self.inner.notify_queue(index);
            if index == TRANSMIT_QUEUE_INDEX {
                self.drain_tx_avail();
            }
        }

        fn notify_queue_with_data(&self, index: u16, data: u32) {
            self.inner.notify_queue_with_data(index, data);
            if index == TRANSMIT_QUEUE_INDEX {
                self.drain_tx_avail();
            }
        }

        fn supports_queue_reset(&self) -> bool {
            self.inner.supports_queue_reset()
        }

        fn reset_queue(&self, index: u16) -> IoResult<()> {
            self.inner.reset_queue(index)
        }

        fn ack_interrupt(&self) -> InterruptStatus {
            self.inner.ack_interrupt()
        }

        fn config_generation(&self) -> u8 {
            self.inner.config_generation()
        }

        fn read_config_u16(&self, offset: usize) -> u16 {
            self.inner.read_config_u16(offset)
        }

        fn read_config_u32(&self, offset: usize) -> u32 {
            self.inner.read_config_u32(offset)
        }

        fn write_config_u32(&self, offset: usize, value: u32) {
            self.inner.write_config_u32(offset, value);
        }

        fn write_config_u8(&self, offset: usize, value: u8) {
            self.inner.write_config_u8(offset, value);
        }
    }

    fn device() -> VirtioConsoleDevice<ConfinedTransport> {
        VirtioConsoleDevice::new(FakeTransport::confined(FakeTransportConfig {
            device_type: DeviceType::Console,
            offered_features: VirtioFeatures::VERSION_1.bits(),
            queue_size: 8,
            supports_queue_reset: false,
            absent_queues: &[],
        }))
        .expect("console device should initialize")
    }

    #[test]
    fn a_wrong_device_type_is_rejected() {
        let rejected = VirtioConsoleDevice::new(FakeTransport::new(FakeTransportConfig {
            device_type: DeviceType::Block,
            ..FakeTransportConfig::default()
        }))
        .err();
        assert_eq!(rejected, Some(IoError::Unsupported));
    }

    #[test]
    fn write_bytes_transmits_single_and_multi_chunk_records_and_falls_back_when_inactive() {
        let (transport, captured) = SyncConsoleTransport::new();
        let console = VirtioConsoleDevice::new(transport).expect("console should initialize");
        assert!(console.is_active());
        assert!(console.try_write_bytes(b""));

        let short = b"INFO [helios_kernel::audit] privileged spawn program=/bin/dash\n";
        assert!(console.try_write_bytes(short));

        let long = vec![b'x'; TX_CHUNK_BYTES + 250];
        assert!(console.try_write_bytes(&long));

        let chunks = captured.lock();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].as_slice(), short);
        assert_eq!(chunks[1].len(), TX_CHUNK_BYTES);
        assert_eq!(chunks[2].len(), 250);
        drop(chunks);

        // Once deactivated, `try_write_bytes` declines so callers fall back to UART.
        console.deactivate();
        assert!(!console.is_active());
        assert!(!console.try_write_bytes(b"fallback\n"));
    }

    #[test]
    fn quiesce_and_reinitialize_restore_queues_and_leave_device_inactive_until_activated() {
        let (transport, captured) = SyncConsoleTransport::new();
        let console = VirtioConsoleDevice::new(transport).expect("console should initialize");
        assert!(console.try_write_bytes(b"before-hibernate\n"));
        assert_eq!(console.quiesce(|| false), Ok(()));
        assert!(!console.is_active());
        assert_eq!(
            console.reinitialize(),
            Ok(DeviceReset {
                device: DeviceType::Console,
            })
        );
        assert!(!console.is_active());
        console.activate();
        assert!(console.is_active());
        assert!(console.try_write_bytes(b"after-resume\n"));
        let chunks = captured.lock();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].as_slice(), b"before-hibernate\n");
        assert_eq!(chunks[1].as_slice(), b"after-resume\n");
    }

    #[test]
    fn quiesce_reports_queue_busy_when_tx_lock_is_held() {
        let console = device();
        let _guard = console.tx.lock();
        assert_eq!(
            console.quiesce(|| false),
            Err(QuiesceError::QueueBusy {
                device: DeviceType::Console,
                queue: TRANSMIT_QUEUE_INDEX,
            })
        );
    }

    #[test]
    fn reinitialize_reports_queue_busy_when_tx_lock_is_held() {
        let console = device();
        let _guard = console.tx.lock();
        assert!(matches!(
            console.reinitialize(),
            Err(ReinitError::QueueBusy {
                device: DeviceType::Console,
                queue: TRANSMIT_QUEUE_INDEX,
            })
        ));
    }
}
