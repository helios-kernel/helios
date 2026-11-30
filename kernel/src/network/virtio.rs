//! The virtio-net device as a [`NetworkDevice`](crate::NetworkDevice).
//!
//! Every backend that carries networking over virtio adapts the same
//! [`VirtioNetDevice`] onto [`NetworkDevice`](crate::NetworkDevice): the only
//! per-backend differences are how queue-pair steering retargets hardware
//! interrupts ([`QueuePairSteering`]) and how incoming interrupts are routed
//! (single-line SPI/PLIC via [`SingleLineSteering`], or per-vector MSI-X on
//! x86 PCI).
//!
//! # Concurrency contract
//!
//! The underlying [`VirtioNetDevice`] is shared through [`Arc`] and is
//! internally synchronised across processors. Steering is called from a
//! processor lifecycle step under the lifecycle transition lock. For
//! single-line transports, [`ExternalInterruptHandler::handle_interrupt`] runs
//! on the processor that receives the device's interrupt line, acknowledges
//! completions on the driver, and wakes each queue pair's owning processor by
//! IPI.

extern crate alloc;

use alloc::sync::Arc;
use core::future::Future;

use helios_hal::cpu::{Cpu, ProcessorId};
use helios_hal::dma::DmaSpaceMark;
use helios_hal::io::{IoError, IoResult};
use helios_virtio::{RxDrain, RxFrame, TransportBuffer, VirtioNetDevice, VirtioTransport};

use crate::{
    ExternalInterruptHandler, InterfaceCapabilities, InterfaceEventMark, LinkState, NetworkDevice,
    TxFrameRef, wake_queue_owners,
};

/// Backend-specific action taken when the network service moves a queue pair
/// onto another processor.
///
/// [`VirtioNetworkAdapter`] always updates the driver's recorded owner via
/// [`VirtioNetDevice::steer_pair`] first; an MSI-X backend implements this
/// trait to retarget that pair's interrupt entry, while single-line backends
/// use [`SingleLineSteering`].
pub trait QueuePairSteering: Clone + Send + Sync + 'static {
    /// Applies any hardware interrupt steering needed after `pair` moves to
    /// `processor`.
    fn steer_queue_pair(&self, pair: usize, processor: ProcessorId);
}

/// Steering and interrupt-waking handle for a single-line virtio-net transport
/// (SPI on AArch64, PLIC on RISC-V).
///
/// The transport has one interrupt line, so there is no per-pair hardware
/// message to retarget; the interrupt handler wakes each queue pair's owner
/// by IPI through `cpu`.
#[derive(Clone)]
pub struct SingleLineSteering<CpuImpl> {
    cpu: CpuImpl,
}

impl<CpuImpl> SingleLineSteering<CpuImpl> {
    /// Creates a single-line steering handle that wakes queue-pair owners via
    /// `cpu`.
    pub const fn new(cpu: CpuImpl) -> Self {
        Self { cpu }
    }
}

impl<CpuImpl: Cpu + Clone + Send + Sync + 'static> QueuePairSteering
    for SingleLineSteering<CpuImpl>
{
    fn steer_queue_pair(&self, _pair: usize, _processor: ProcessorId) {}
}

/// A [`VirtioNetDevice`] adapted onto [`NetworkDevice`], shared by the network
/// service and the backend's interrupt and hibernate paths.
pub struct VirtioNetworkAdapter<T: VirtioTransport, S: QueuePairSteering> {
    inner: Arc<VirtioNetDevice<T>>,
    steering: S,
}

impl<T: VirtioTransport, S: QueuePairSteering> VirtioNetworkAdapter<T, S> {
    /// Wraps a newly initialized [`VirtioNetDevice`] with the backend's
    /// steering policy.
    pub fn new(device: VirtioNetDevice<T>, steering: S) -> Self {
        Self {
            inner: Arc::new(device),
            steering,
        }
    }

    /// Wraps a shared [`Arc<VirtioNetDevice<T>>`] with the backend's steering
    /// policy, for backends that also hold clones of the driver for per-vector
    /// interrupt routes.
    pub fn from_shared(device: Arc<VirtioNetDevice<T>>, steering: S) -> Self {
        Self {
            inner: device,
            steering,
        }
    }

    /// The underlying virtio-net driver, for hibernate quiesce,
    /// reinitialization, and negotiated-feature inspection.
    pub fn device(&self) -> &Arc<VirtioNetDevice<T>> {
        &self.inner
    }
}

// Not derived: a derive would require `T: Clone`, and the device is shared.
impl<T: VirtioTransport, S: QueuePairSteering> Clone for VirtioNetworkAdapter<T, S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            steering: self.steering.clone(),
        }
    }
}

impl<T: VirtioTransport, CpuImpl: Cpu + Clone + Send + Sync + 'static> ExternalInterruptHandler
    for VirtioNetworkAdapter<T, SingleLineSteering<CpuImpl>>
{
    fn handle_interrupt(&self) {
        let progress = self.inner.handle_interrupt();
        wake_queue_owners(
            &self.steering.cpu,
            progress
                .iter()
                .map(|pair| self.inner.queue_pair_owner(pair)),
        );
    }
}

impl<T: VirtioTransport, S: QueuePairSteering> NetworkDevice for VirtioNetworkAdapter<T, S> {
    type TxPayload = TransportBuffer<T>;

    fn transmit_payload(&self, bytes: usize) -> Result<Self::TxPayload, IoError> {
        self.inner.transmit_payload(bytes)
    }

    fn want_transmit_space(&self) -> DmaSpaceMark {
        self.inner.want_transmit_space()
    }

    fn transmit_space_mark(&self) -> DmaSpaceMark {
        self.inner.transmit_space_mark()
    }

    fn transmit_space_changed(&self, mark: DmaSpaceMark) -> impl Future<Output = ()> + Send + '_ {
        self.inner.transmit_space_changed(mark)
    }

    fn transmit_short_of_space(&self) -> bool {
        self.inner.transmit_short_of_space()
    }

    fn mac_address(&self) -> [u8; 6] {
        self.inner.mac_address()
    }

    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }

    fn queue_pair_count(&self) -> usize {
        self.inner.queue_pair_count()
    }

    fn set_active_queue_pairs(&self, pairs: usize) -> IoResult<()> {
        self.inner.set_active_queue_pairs(pairs)
    }

    fn steer_queue_pair(&self, pair: usize, processor: ProcessorId) {
        self.inner.steer_pair(pair, processor);
        self.steering.steer_queue_pair(pair, processor);
    }

    fn capabilities(&self) -> InterfaceCapabilities {
        self.inner.interface_capabilities()
    }

    fn link_state(&self) -> LinkState {
        self.inner.link_state()
    }

    fn try_receive_frames_immediate_on<Sink>(
        &self,
        queue_idx: usize,
        budget: usize,
        sink: Sink,
    ) -> Option<RxDrain>
    where
        Sink: FnMut(&RxFrame),
    {
        self.inner
            .try_receive_frames_immediate_on_pair(queue_idx, budget, sink)
    }

    fn try_transmit_scatter_immediate_on(
        &self,
        queue_idx: usize,
        frames: &[TxFrameRef<'_>],
    ) -> Result<Option<usize>, IoError> {
        self.inner
            .try_transmit_scatter_immediate_on_pair(queue_idx, frames)
    }

    fn reclaim_transmit_completions_immediate_on(
        &self,
        queue_idx: usize,
        budget: usize,
    ) -> Result<Option<usize>, IoError> {
        self.inner
            .reclaim_transmit_completions_immediate_on_pair(queue_idx, budget)
    }

    fn event_mark(&self, queue_idx: usize) -> InterfaceEventMark {
        self.inner.interrupt_mark(queue_idx)
    }

    fn wait_for_event_since(
        &self,
        queue_idx: usize,
        mark: InterfaceEventMark,
    ) -> impl Future<Output = ()> + Send + '_ {
        // Forwarder, not an `async fn`: the driver arms both listeners
        // against `mark` when this is called, and an `async fn` body would
        // defer that to the first poll, which is the window `mark` closes.
        self.inner.wait_for_interrupt_since(queue_idx, mark)
    }

    fn background_event_mark(&self, queue_idx: usize) -> InterfaceEventMark {
        self.inner.background_interrupt_mark(queue_idx)
    }

    fn wait_for_background_event_since(
        &self,
        queue_idx: usize,
        mark: InterfaceEventMark,
    ) -> impl Future<Output = ()> + Send + '_ {
        self.inner
            .wait_for_background_interrupt_since(queue_idx, mark)
    }

    fn wait_for_direct_event_since(
        &self,
        queue_idx: usize,
        mark: InterfaceEventMark,
    ) -> impl Future<Output = ()> + Send + '_ {
        self.inner.wait_for_direct_interrupt_since(queue_idx, mark)
    }

    fn wake_background_if_pending(&self, queue_idx: usize) {
        self.inner.wake_background_if_pending(queue_idx);
    }

    fn poll_completions_on(&self, queue_idx: usize) -> bool {
        self.inner.poll_pair_completions(queue_idx)
    }

    fn prepare_park_on(&self, queue_idx: usize) -> bool {
        self.inner.prepare_pair_park(queue_idx)
    }

    fn leave_park_on(&self, queue_idx: usize) {
        self.inner.suppress_pair_interrupts(queue_idx);
    }

    fn enable_interrupts_on(&self, queue_idx: usize) {
        self.inner.enable_pair_interrupts(queue_idx);
    }

    fn queue_interrupts(&self, queue_idx: usize) -> u64 {
        self.inner.queue_interrupts(queue_idx)
    }

    fn rx_pool_stalls(&self, queue_idx: usize) -> u64 {
        self.inner.rx_pool_stalls(queue_idx)
    }

    fn rx_pool_free(&self, queue_idx: usize) -> u32 {
        self.inner.rx_pool_free(queue_idx)
    }

    fn rx_length_errors(&self, queue_idx: usize) -> u64 {
        self.inner.rx_length_errors(queue_idx)
    }
}
