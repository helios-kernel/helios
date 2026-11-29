//! The kernel's vsock stream sockets.
//!
//! [`table`] holds the protocol: the connection table, the handshake,
//! the credit arithmetic and the shutdown ordering, all synchronous and
//! device-free. This module is the part that touches the executor — it
//! owns the device, runs the receive pump as its own task, and turns
//! each table decision into a packet on the wire.
//!
//! Concurrency contract: the table lives behind a spin mutex that is
//! never held across an await; every operation takes it, decides, drops
//! it, and only then transmits. Waiters park on one shared
//! [`Notify`](crate::Notify) that the pump signals after each packet:
//! progress on a vsock link is always the arrival of a packet, and a
//! machine holds few enough connections that one broadcast per packet
//! costs less than a notification per connection would.

mod table;

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;

use helios_hal::cpu::{Cpu, Instant};
use helios_hal::vsock::{
    VsockAddress, VsockDelivery, VsockDevice, VsockPacketHeader, VsockShutdown,
};
use spin::Mutex as SpinMutex;
use triomphe::Arc;

use crate::{ProgressMark, ProgressSignal, Timer};

pub use table::{
    MAX_VSOCK_BACKLOG, MAX_VSOCK_CONNECTIONS, MAX_VSOCK_LISTENERS, VSOCK_RECEIVE_WINDOW_BYTES,
    VsockError, VsockListenerId, VsockReadProgress, VsockStreamId, VsockTable, VsockWriteProgress,
};

/// The kernel's vsock service: one device, one connection table.
///
/// Generic over the device so no dynamic dispatch reaches the packet
/// path; the component host erases it once, at its own boundary, the
/// same way it does for the network service.
pub struct VsockService<CpuImpl, Device>
where
    CpuImpl: Cpu + Clone,
    Device: VsockDevice,
{
    inner: Arc<VsockServiceInner<CpuImpl, Device>>,
}

impl<CpuImpl, Device> Clone for VsockService<CpuImpl, Device>
where
    CpuImpl: Cpu + Clone,
    Device: VsockDevice,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

struct VsockServiceInner<CpuImpl, Device>
where
    CpuImpl: Cpu + Clone,
    Device: VsockDevice,
{
    cpu: CpuImpl,
    timer: Timer<CpuImpl>,
    device: Device,
    table: SpinMutex<VsockTable>,
    /// Outgoing `VSOCK_OP_RST` packets queued by synchronous [`VsockService::close_sync`]
    /// drop paths so [`VsockService::run_forever`] transmits them to the peer.
    pending_resets: SpinMutex<VecDeque<VsockPacketHeader>>,
    /// Wakes [`VsockService::run_forever`] when [`VsockService::close_sync`] queues
    /// a reset packet while the pump is parked waiting for inbound frames.
    reset_notify: helios_sync::Notify,
    /// Signalled whenever a packet arrived, so every parked reader,
    /// writer and accepter re-tests what it was waiting for.
    ///
    /// Waiters take their mark *before* they test the table and park on
    /// it afterwards, which is what makes the wait both complete and
    /// quiet: a packet that lands in between falls after the mark and
    /// the park returns at once, and a wait that follows a quiet moment
    /// really parks. A permit-counting notification can do neither —
    /// one arrival would release exactly one of the operations parked on
    /// this link, and permits handed out while nobody was waiting make
    /// the next wait return immediately, turning every one of these
    /// loops into a spin that never yields the cooperative executor it
    /// shares with the receive pump.
    progress: ProgressSignal,
}

impl<CpuImpl, Device> VsockService<CpuImpl, Device>
where
    CpuImpl: Cpu + Clone + Send + Sync + 'static,
    Device: VsockDevice + 'static,
{
    pub fn new(cpu: CpuImpl, timer: Timer<CpuImpl>, device: Device) -> Self {
        let table = VsockTable::new(device.guest_cid(), device.max_payload_bytes());
        Self {
            inner: Arc::new(VsockServiceInner {
                cpu,
                timer,
                device,
                table: SpinMutex::new(table),
                pending_resets: SpinMutex::new(VecDeque::new()),
                reset_notify: helios_sync::Notify::new(),
                progress: ProgressSignal::new(),
            }),
        }
    }

    /// The context id the hypervisor assigned this machine.
    pub fn guest_cid(&self) -> u64 {
        self.inner.table.lock().guest_cid()
    }

    /// Drives the receive path for the lifetime of the machine.
    ///
    /// Every arriving packet is fed through the table and whatever the
    /// table decides to answer goes straight back out; a packet the
    /// device could not decode is dropped with a warning rather than
    /// stopping the pump, because the slot it arrived in has already
    /// gone back to the device and the next packet is unaffected.
    pub async fn run_forever(self) {
        let mut payload = vec![0_u8; self.inner.device.max_payload_bytes()].into_boxed_slice();
        tracing::info!(guest_cid = self.guest_cid(), "vsock receive pump started");
        loop {
            loop {
                let reset = self.inner.pending_resets.lock().pop_front();
                let Some(reset) = reset else {
                    break;
                };
                if let Err(error) = self.transmit(reset, &[]).await {
                    tracing::warn!(?error, "vsock queued reset could not be transmitted");
                }
            }
            let next = {
                // Arm reset_notify before checking pending_resets so a reset
                // queued concurrently cannot be missed.
                let mut reset_wait = self.inner.reset_notify.waiter();
                if !self.inner.pending_resets.lock().is_empty() {
                    None
                } else {
                    let mut recv = pin!(self.inner.device.receive_into(&mut payload));
                    poll_fn(|cx| {
                        if let Poll::Ready(result) = recv.as_mut().poll(cx) {
                            return Poll::Ready(Some(result));
                        }
                        if self
                            .inner
                            .reset_notify
                            .poll_notified(cx, &mut reset_wait)
                            .is_ready()
                            || !self.inner.pending_resets.lock().is_empty()
                        {
                            return Poll::Ready(None);
                        }
                        Poll::Pending
                    })
                    .await
                }
            };
            let Some(delivery) = next else {
                continue;
            };
            match delivery {
                Ok(VsockDelivery::Packet(received)) => {
                    // Connection lifecycle is worth a line each: the
                    // packets that carry it are a handful per session,
                    // and a link that never gets past its handshake is
                    // otherwise indistinguishable from one that is idle.
                    tracing::debug!(
                        op = ?received.header.op,
                        source_cid = received.header.source.cid,
                        source_port = received.header.source.port,
                        destination_port = received.header.destination.port,
                        payload_len = received.payload_len,
                        "vsock packet received"
                    );
                    let reply = self
                        .inner
                        .table
                        .lock()
                        .handle_packet(&received.header, &payload[..received.payload_len]);
                    if let Some(reply) = reply
                        && let Err(error) = self.transmit(reply, &[]).await
                    {
                        tracing::warn!(?error, "vsock reply could not be transmitted");
                    }
                }
                Ok(VsockDelivery::TransportReset) => {
                    tracing::warn!("vsock transport was reset; every connection is gone");
                    self.inner.table.lock().reset_all();
                }
                Err(error) => {
                    tracing::warn!(?error, "vsock device delivered an unusable packet");
                }
            }
            self.inner.progress.signal();
        }
    }

    /// Binds `port`, or an ephemeral port when `port` is zero.
    pub fn listen(&self, port: u32, backlog: usize) -> Result<VsockListenerId, VsockError> {
        let listener = self.inner.table.lock().listen(port, backlog)?;
        tracing::info!(
            port = self
                .inner
                .table
                .lock()
                .listener_port(listener)
                .unwrap_or(port),
            "vsock listener bound"
        );
        Ok(listener)
    }

    /// The port a listener is bound to, which a caller that asked for an
    /// ephemeral port needs in order to name it.
    pub fn listener_port(&self, listener: VsockListenerId) -> Result<u32, VsockError> {
        self.inner.table.lock().listener_port(listener)
    }

    /// Non-destructive probe of whether `listener` has a queued connection.
    pub fn listener_readable(&self, listener: VsockListenerId) -> Result<bool, VsockError> {
        self.inner.table.lock().listener_readable(listener)
    }

    /// Waits until `listener` has a connection queued without accepting it,
    /// returning `Ok(false)` if `timeout_nanos` expires first.
    pub async fn wait_readable(
        &self,
        listener: VsockListenerId,
        timeout_nanos: u64,
    ) -> Result<bool, VsockError> {
        let deadline = self.deadline(timeout_nanos);
        loop {
            let armed = self.arm();
            if self.inner.table.lock().listener_readable(listener)? {
                return Ok(true);
            }
            if self.expired(deadline) {
                return Ok(false);
            }
            self.park(armed, deadline).await;
        }
    }

    /// Non-blocking accept of the next connection queued on `listener`.
    pub fn try_accept(
        &self,
        listener: VsockListenerId,
    ) -> Result<Option<VsockStreamId>, VsockError> {
        self.inner.table.lock().accept(listener)
    }

    pub fn close_listener(&self, listener: VsockListenerId) -> Result<(), VsockError> {
        self.inner.table.lock().close_listener(listener)
    }

    /// Waits for the next connection queued on `listener`.
    pub async fn accept(
        &self,
        listener: VsockListenerId,
        timeout_nanos: u64,
    ) -> Result<VsockStreamId, VsockError> {
        let deadline = self.deadline(timeout_nanos);
        loop {
            let armed = self.arm();
            if let Some(stream) = self.inner.table.lock().accept(listener)? {
                return Ok(stream);
            }
            if self.expired(deadline) {
                return Err(VsockError::Timeout);
            }
            self.park(armed, deadline).await;
        }
    }

    /// Opens a connection to `peer` and waits for the handshake.
    pub async fn connect(
        &self,
        peer: VsockAddress,
        timeout_nanos: u64,
    ) -> Result<VsockStreamId, VsockError> {
        let deadline = self.deadline(timeout_nanos);
        let (stream, request) = self.inner.table.lock().connect(peer)?;
        if let Err(error) = self.transmit(request, &[]).await {
            let _ = self.inner.table.lock().close(stream);
            return Err(error);
        }
        loop {
            let armed = self.arm();
            match self.inner.table.lock().connect_progress(stream) {
                Ok(true) => return Ok(stream),
                Ok(false) => {}
                Err(error) => {
                    let _ = self.inner.table.lock().close(stream);
                    return Err(error);
                }
            }
            if self.expired(deadline) {
                let _ = self.close(stream).await;
                return Err(VsockError::Timeout);
            }
            self.park(armed, deadline).await;
        }
    }

    pub fn peer(&self, stream: VsockStreamId) -> Result<VsockAddress, VsockError> {
        self.inner.table.lock().peer(stream)
    }

    pub fn local(&self, stream: VsockStreamId) -> Result<VsockAddress, VsockError> {
        self.inner.table.lock().local(stream)
    }

    pub fn stream_readiness(
        &self,
        stream: VsockStreamId,
    ) -> Result<crate::SocketReadiness, VsockError> {
        self.inner.table.lock().stream_readiness(stream)
    }

    /// Reads up to `max_bytes` from a connection.
    ///
    /// `None` is an orderly end of file: the peer closed its transmit
    /// side and everything it sent has been handed over.
    pub async fn read(
        &self,
        stream: VsockStreamId,
        max_bytes: usize,
        timeout_nanos: u64,
    ) -> Result<Option<Vec<u8>>, VsockError> {
        if max_bytes == 0 {
            return Ok(Some(Vec::new()));
        }
        let deadline = self.deadline(timeout_nanos);
        // A reader can never take more than the window holds, so the
        // buffer is bounded by it however much the caller asks for.
        let mut buffer = vec![0_u8; max_bytes.min(VSOCK_RECEIVE_WINDOW_BYTES)];
        loop {
            let armed = self.arm();
            let progress = self.inner.table.lock().read(stream, &mut buffer)?;
            match progress {
                VsockReadProgress::Ready { len, credit_update } => {
                    if let Some(update) = credit_update {
                        self.transmit(update, &[]).await?;
                    }
                    buffer.truncate(len);
                    return Ok(Some(buffer));
                }
                VsockReadProgress::Eof => return Ok(None),
                VsockReadProgress::Blocked => {
                    if self.expired(deadline) {
                        return Err(VsockError::Timeout);
                    }
                    self.park(armed, deadline).await;
                }
            }
        }
    }

    /// Writes as much of `bytes` as the deadline allows, returning how
    /// many bytes reached the device.
    ///
    /// A short return is backpressure, not an error: the peer's window
    /// is what bounds it, and the caller decides whether to come back
    /// for the rest.
    pub async fn write(
        &self,
        stream: VsockStreamId,
        bytes: &[u8],
        timeout_nanos: u64,
    ) -> Result<usize, VsockError> {
        let deadline = self.deadline(timeout_nanos);
        let mut sent = 0;
        while sent < bytes.len() {
            let armed = self.arm();
            let progress = self
                .inner
                .table
                .lock()
                .begin_write(stream, bytes.len() - sent)?;
            match progress {
                VsockWriteProgress::Ready(chunk) => {
                    let outcome = self
                        .transmit(chunk.header, &bytes[sent..sent + chunk.len])
                        .await;
                    match outcome {
                        Ok(()) => {
                            self.inner.table.lock().finish_write(stream, chunk.len);
                            sent += chunk.len;
                        }
                        Err(error) => {
                            self.inner.table.lock().finish_write(stream, 0);
                            return Err(error);
                        }
                    }
                }
                VsockWriteProgress::Blocked => {
                    if let Some(request) = self.inner.table.lock().credit_request(stream)? {
                        self.transmit(request, &[]).await?;
                    }
                    if self.expired(deadline) {
                        return if sent == 0 {
                            Err(VsockError::Timeout)
                        } else {
                            Ok(sent)
                        };
                    }
                    self.park(armed, deadline).await;
                }
            }
        }
        Ok(sent)
    }

    /// Announces that this end closes the given directions.
    pub async fn shutdown(
        &self,
        stream: VsockStreamId,
        shutdown: VsockShutdown,
    ) -> Result<(), VsockError> {
        let announcement = self.inner.table.lock().shutdown(stream, shutdown)?;
        if let Some(announcement) = announcement {
            self.transmit(announcement, &[]).await?;
        }
        Ok(())
    }

    /// Drops a connection and tells the peer it is gone.
    pub async fn close(&self, stream: VsockStreamId) -> Result<(), VsockError> {
        let reset = self.inner.table.lock().close(stream)?;
        if let Some(reset) = reset {
            self.transmit(reset, &[]).await?;
        }
        Ok(())
    }

    /// Synchronously retires a connection slot when owned by a `Drop` path and
    /// queues its `VSOCK_OP_RST` packet for [`Self::run_forever`] to transmit.
    pub fn close_sync(&self, stream: VsockStreamId) {
        let reset = self.inner.table.lock().close(stream).ok().flatten();
        if let Some(reset) = reset {
            self.inner.pending_resets.lock().push_back(reset);
            self.inner.reset_notify.notify_all();
            self.inner.progress.signal();
        }
    }

    async fn transmit(&self, header: VsockPacketHeader, payload: &[u8]) -> Result<(), VsockError> {
        tracing::debug!(
            op = ?header.op,
            source_port = header.source.port,
            destination_cid = header.destination.cid,
            destination_port = header.destination.port,
            payload_len = payload.len(),
            "vsock packet transmitted"
        );
        self.inner
            .device
            .send(header, payload)
            .await
            .map_err(VsockError::Device)
    }

    /// Turns a caller's timeout into an absolute deadline on this
    /// processor's clock.
    ///
    /// The conversion saturates rather than wrapping: a caller that asks
    /// for `u64::MAX` nanoseconds means "no deadline", and a truncated
    /// tick count would turn that into an immediate timeout.
    fn deadline(&self, timeout_nanos: u64) -> Instant {
        let ticks = self
            .inner
            .cpu
            .timebase()
            .duration_to_ticks(Duration::from_nanos(timeout_nanos));
        self.inner.cpu.now().saturating_add(ticks)
    }

    fn expired(&self, deadline: Instant) -> bool {
        self.inner.cpu.now() >= deadline
    }

    /// Takes a place in the packet stream, to be parked on once the
    /// caller has tested the table and found nothing to do.
    ///
    /// The mark is taken here, before the test, so a packet that arrives
    /// between the test and the park lands after it rather than slipping
    /// past.
    fn arm(&self) -> ProgressMark {
        self.inner.progress.mark()
    }

    /// Parks on an armed place in the packet stream until a packet
    /// arrives or the deadline passes.
    async fn park(&self, armed: ProgressMark, deadline: Instant) {
        let arrived = self.inner.progress.changed(armed);
        let mut armed = pin!(arrived);
        let sleep = self.inner.timer.sleep_until(deadline);
        let mut sleep = pin!(sleep);
        poll_fn(|context| {
            if armed.as_mut().poll(context).is_ready() {
                return Poll::Ready(());
            }
            if sleep.as_mut().poll(context).is_ready() {
                return Poll::Ready(());
            }
            Poll::Pending
        })
        .await;
    }
}

/// Publishes a vsock device as the kernel's vsock service and starts its
/// receive pump.
pub fn install_vsock_device<CpuImpl, WatchdogImpl, MeasuredBootImpl, Device>(
    kernel: &crate::Kernel<CpuImpl, WatchdogImpl, MeasuredBootImpl>,
    cpu: &CpuImpl,
    device: Device,
) -> VsockService<CpuImpl, Device>
where
    CpuImpl: Cpu + Clone + Send + Sync + 'static,
    WatchdogImpl: helios_hal::watchdog::Watchdog + Clone,
    MeasuredBootImpl: helios_hal::measured_boot::MeasuredBoot,
    Device: VsockDevice + 'static,
{
    let service = VsockService::new(cpu.clone(), kernel.timer(), device);
    let pump = service.clone();
    kernel.spawn_local_detached(async move {
        pump.run_forever().await;
    });
    service
}

/// A boxed-future view of a [`VsockService`].
///
/// The component host's store type names one vsock service for every
/// backend, and the concrete device type differs per platform. This is
/// the same boundary — and the same reason — as the block and network
/// services draw: erase once, here, rather than making every consumer of
/// [`crate::RuntimeState`] generic over a device it never names.
trait DynVsockService: Send + Sync {
    fn guest_cid(&self) -> u64;

    fn listen(&self, port: u32, backlog: usize) -> Result<VsockListenerId, VsockError>;

    fn listener_port(&self, listener: VsockListenerId) -> Result<u32, VsockError>;

    fn listener_readable(&self, listener: VsockListenerId) -> Result<bool, VsockError>;

    fn wait_readable(
        &self,
        listener: VsockListenerId,
        timeout_nanos: u64,
    ) -> BoxFuture<'_, Result<bool, VsockError>>;

    fn try_accept(&self, listener: VsockListenerId) -> Result<Option<VsockStreamId>, VsockError>;

    fn close_listener(&self, listener: VsockListenerId) -> Result<(), VsockError>;

    fn accept(
        &self,
        listener: VsockListenerId,
        timeout_nanos: u64,
    ) -> BoxFuture<'_, Result<VsockStreamId, VsockError>>;

    fn connect(
        &self,
        peer: VsockAddress,
        timeout_nanos: u64,
    ) -> BoxFuture<'_, Result<VsockStreamId, VsockError>>;

    fn peer(&self, stream: VsockStreamId) -> Result<VsockAddress, VsockError>;

    fn local(&self, stream: VsockStreamId) -> Result<VsockAddress, VsockError>;

    fn stream_readiness(&self, stream: VsockStreamId)
    -> Result<crate::SocketReadiness, VsockError>;

    fn read(
        &self,
        stream: VsockStreamId,
        max_bytes: usize,
        timeout_nanos: u64,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, VsockError>>;

    fn write<'a>(
        &'a self,
        stream: VsockStreamId,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> BoxFuture<'a, Result<usize, VsockError>>;

    fn shutdown(
        &self,
        stream: VsockStreamId,
        shutdown: VsockShutdown,
    ) -> BoxFuture<'_, Result<(), VsockError>>;

    fn close(&self, stream: VsockStreamId) -> BoxFuture<'_, Result<(), VsockError>>;

    fn close_sync(&self, stream: VsockStreamId);
}

type BoxFuture<'a, T> = core::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl<CpuImpl, Device> DynVsockService for VsockService<CpuImpl, Device>
where
    CpuImpl: Cpu + Clone + Send + Sync + 'static,
    Device: VsockDevice + 'static,
{
    fn guest_cid(&self) -> u64 {
        VsockService::guest_cid(self)
    }

    fn listen(&self, port: u32, backlog: usize) -> Result<VsockListenerId, VsockError> {
        VsockService::listen(self, port, backlog)
    }

    fn listener_port(&self, listener: VsockListenerId) -> Result<u32, VsockError> {
        VsockService::listener_port(self, listener)
    }

    fn listener_readable(&self, listener: VsockListenerId) -> Result<bool, VsockError> {
        VsockService::listener_readable(self, listener)
    }

    fn wait_readable(
        &self,
        listener: VsockListenerId,
        timeout_nanos: u64,
    ) -> BoxFuture<'_, Result<bool, VsockError>> {
        Box::pin(VsockService::wait_readable(self, listener, timeout_nanos))
    }

    fn try_accept(&self, listener: VsockListenerId) -> Result<Option<VsockStreamId>, VsockError> {
        VsockService::try_accept(self, listener)
    }

    fn close_listener(&self, listener: VsockListenerId) -> Result<(), VsockError> {
        VsockService::close_listener(self, listener)
    }

    fn accept(
        &self,
        listener: VsockListenerId,
        timeout_nanos: u64,
    ) -> BoxFuture<'_, Result<VsockStreamId, VsockError>> {
        Box::pin(VsockService::accept(self, listener, timeout_nanos))
    }

    fn connect(
        &self,
        peer: VsockAddress,
        timeout_nanos: u64,
    ) -> BoxFuture<'_, Result<VsockStreamId, VsockError>> {
        Box::pin(VsockService::connect(self, peer, timeout_nanos))
    }

    fn peer(&self, stream: VsockStreamId) -> Result<VsockAddress, VsockError> {
        VsockService::peer(self, stream)
    }

    fn local(&self, stream: VsockStreamId) -> Result<VsockAddress, VsockError> {
        VsockService::local(self, stream)
    }

    fn stream_readiness(
        &self,
        stream: VsockStreamId,
    ) -> Result<crate::SocketReadiness, VsockError> {
        VsockService::stream_readiness(self, stream)
    }

    fn read(
        &self,
        stream: VsockStreamId,
        max_bytes: usize,
        timeout_nanos: u64,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, VsockError>> {
        Box::pin(VsockService::read(self, stream, max_bytes, timeout_nanos))
    }

    fn write<'a>(
        &'a self,
        stream: VsockStreamId,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> BoxFuture<'a, Result<usize, VsockError>> {
        Box::pin(VsockService::write(self, stream, bytes, timeout_nanos))
    }

    fn shutdown(
        &self,
        stream: VsockStreamId,
        shutdown: VsockShutdown,
    ) -> BoxFuture<'_, Result<(), VsockError>> {
        Box::pin(VsockService::shutdown(self, stream, shutdown))
    }

    fn close(&self, stream: VsockStreamId) -> BoxFuture<'_, Result<(), VsockError>> {
        Box::pin(VsockService::close(self, stream))
    }

    fn close_sync(&self, stream: VsockStreamId) {
        VsockService::close_sync(self, stream);
    }
}

/// The vsock service the component host serves `helios:system/vsock`
/// from, with the platform's device type erased.
#[derive(Clone)]
pub struct ComponentHostVsockService {
    inner: alloc::sync::Arc<dyn DynVsockService>,
}

impl ComponentHostVsockService {
    pub fn from_service<CpuImpl, Device>(service: VsockService<CpuImpl, Device>) -> Self
    where
        CpuImpl: Cpu + Clone + Send + Sync + 'static,
        Device: VsockDevice + 'static,
    {
        Self {
            inner: alloc::sync::Arc::new(service),
        }
    }

    pub fn guest_cid(&self) -> u64 {
        self.inner.guest_cid()
    }

    pub fn listen(&self, port: u32, backlog: usize) -> Result<VsockListenerId, VsockError> {
        self.inner.listen(port, backlog)
    }

    pub fn listener_port(&self, listener: VsockListenerId) -> Result<u32, VsockError> {
        self.inner.listener_port(listener)
    }

    pub fn listener_readable(&self, listener: VsockListenerId) -> Result<bool, VsockError> {
        self.inner.listener_readable(listener)
    }

    pub fn wait_readable(
        &self,
        listener: VsockListenerId,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<bool, VsockError>> + Send + '_ {
        self.inner.wait_readable(listener, timeout_nanos)
    }

    pub fn try_accept(
        &self,
        listener: VsockListenerId,
    ) -> Result<Option<VsockStreamId>, VsockError> {
        self.inner.try_accept(listener)
    }

    pub fn close_listener(&self, listener: VsockListenerId) -> Result<(), VsockError> {
        self.inner.close_listener(listener)
    }

    pub fn accept(
        &self,
        listener: VsockListenerId,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<VsockStreamId, VsockError>> + Send + '_ {
        self.inner.accept(listener, timeout_nanos)
    }

    pub fn connect(
        &self,
        peer: VsockAddress,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<VsockStreamId, VsockError>> + Send + '_ {
        self.inner.connect(peer, timeout_nanos)
    }

    pub fn peer(&self, stream: VsockStreamId) -> Result<VsockAddress, VsockError> {
        self.inner.peer(stream)
    }

    pub fn local(&self, stream: VsockStreamId) -> Result<VsockAddress, VsockError> {
        self.inner.local(stream)
    }

    pub fn stream_readiness(
        &self,
        stream: VsockStreamId,
    ) -> Result<crate::SocketReadiness, VsockError> {
        self.inner.stream_readiness(stream)
    }

    pub fn read(
        &self,
        stream: VsockStreamId,
        max_bytes: usize,
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, VsockError>> + Send + '_ {
        self.inner.read(stream, max_bytes, timeout_nanos)
    }

    pub fn write<'a>(
        &'a self,
        stream: VsockStreamId,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> impl Future<Output = Result<usize, VsockError>> + Send + 'a {
        self.inner.write(stream, bytes, timeout_nanos)
    }

    pub fn shutdown(
        &self,
        stream: VsockStreamId,
        shutdown: VsockShutdown,
    ) -> impl Future<Output = Result<(), VsockError>> + Send + '_ {
        self.inner.shutdown(stream, shutdown)
    }

    pub fn close(
        &self,
        stream: VsockStreamId,
    ) -> impl Future<Output = Result<(), VsockError>> + Send + '_ {
        self.inner.close(stream)
    }

    pub fn close_sync(&self, stream: VsockStreamId) {
        self.inner.close_sync(stream);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use core::task::{Context, Waker};
    use helios_hal::io::IoResult;
    use helios_hal::vsock::{VsockOp, VsockReceived};

    struct RecordingVsockDevice {
        inbound: SpinMutex<VecDeque<VsockDelivery>>,
        sent: Arc<SpinMutex<Vec<VsockPacketHeader>>>,
    }

    impl VsockDevice for RecordingVsockDevice {
        fn guest_cid(&self) -> u64 {
            3
        }

        fn max_payload_bytes(&self) -> usize {
            4096
        }

        async fn receive_into(&self, _payload: &mut [u8]) -> IoResult<VsockDelivery> {
            poll_fn(|_| {
                if let Some(delivery) = self.inbound.lock().pop_front() {
                    Poll::Ready(Ok(delivery))
                } else {
                    Poll::Pending
                }
            })
            .await
        }

        async fn send(&self, header: VsockPacketHeader, _payload: &[u8]) -> IoResult<()> {
            self.sent.lock().push(header);
            Ok(())
        }
    }

    #[test]
    fn close_sync_queues_and_transmits_rst_on_wire() {
        let sent = Arc::new(SpinMutex::new(Vec::new()));
        let inbound = SpinMutex::new(VecDeque::new());
        let device = RecordingVsockDevice {
            inbound,
            sent: sent.clone(),
        };
        let cpu = crate::test_support::TestCpu::without_entropy();
        let group = crate::ExecutorGroup::new(crate::test_support::single_node_pool(1));
        let executor = crate::Executor::new(
            group,
            crate::ProgressCounter::new(),
            helios_hal::cpu::ProcessorId::new(0),
        );
        let timer = executor.timer(cpu);
        let service = VsockService::new(cpu, timer, device);
        let listener = service.listen(5000, 4).expect("listen");

        // Feed an inbound connection request so the pump accepts it into the table.
        let req = VsockPacketHeader {
            source: VsockAddress::new(2, 40000),
            destination: VsockAddress::new(3, 5000),
            op: VsockOp::Request,
            flags: 0,
            payload_len: 0,
            buf_alloc: 65536,
            fwd_cnt: 0,
        };
        service
            .inner
            .device
            .inbound
            .lock()
            .push_back(VsockDelivery::Packet(VsockReceived {
                header: req,
                payload_len: 0,
            }));

        let mut pump = pin!(service.clone().run_forever());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(pump.as_mut().poll(&mut cx).is_pending());
        assert!(
            sent.lock()
                .iter()
                .any(|hdr| hdr.op == VsockOp::Response && hdr.destination.port == 40000),
            "handshake response transmitted"
        );
        sent.lock().clear();

        let stream = service
            .try_accept(listener)
            .expect("try_accept")
            .expect("connected stream");
        // Synchronous close must queue VSOCK_OP_RST and wake run_forever to send it.
        service.close_sync(stream);
        assert!(pump.as_mut().poll(&mut cx).is_pending());
        assert!(
            sent.lock().iter().any(|hdr| hdr.op == VsockOp::Reset
                && hdr.source.port == 5000
                && hdr.destination.port == 40000),
            "close_sync must transmit VSOCK_OP_RST on the wire"
        );
    }
}
