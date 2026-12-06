//! Retirement of network handles whose owner died with no service in
//! hand.
//!
//! Every other owner of a kernel network handle carries the service
//! that minted it and retires the handle in its own `Drop`
//! ([`crate::ComponentTcpBackend`] is the model). One owner cannot: a
//! component's socket resource types are handed to the bindings
//! generator by path, and a path carries no type parameter, so those
//! types stay concrete however generic the host around them is. They
//! name what they own by id, push the ids here when they die, and the
//! store — which is generic over the service — closes them.

use core::sync::atomic::{AtomicBool, Ordering};

use concurrent_queue::{ConcurrentQueue, PopError, PushError};
use triomphe::Arc;

use crate::ProgressSignal;
use crate::component::ComponentRuntimeState;

/// One network handle whose owner has died, named the only way an owner
/// without the service can name it.
///
/// The tag is what tells `tcp_close` from `tcp_listener_close` from
/// `udp_close` on the other side: three id spaces share the numeric
/// form and nothing else distinguishes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetiredNetworkHandle {
    TcpStream(u64),
    TcpListener(u64),
    UdpSocket(u64),
    VsockListener(crate::VsockListenerId),
    VsockStream(crate::VsockStreamId),
}

fn push_unbounded_handle(
    queue: &ConcurrentQueue<RetiredNetworkHandle>,
    handle: RetiredNetworkHandle,
) {
    match queue.push(handle) {
        Ok(()) => {}
        Err(PushError::Full(_)) => {
            unreachable!("the socket retirement queue is unbounded")
        }
        Err(PushError::Closed(_)) => {
            unreachable!("the socket retirement queue is never closed")
        }
    }
}

fn drain_handle_queue(
    queue: &ConcurrentQueue<RetiredNetworkHandle>,
    mut retire: impl FnMut(RetiredNetworkHandle),
) -> usize {
    let mut retired = 0;
    let mut remaining = queue.len();
    while remaining != 0 {
        match queue.pop() {
            Ok(handle) => {
                retire(handle);
                retired += 1;
                remaining -= 1;
            }
            Err(PopError::Empty) => break,
            Err(PopError::Closed) => {
                unreachable!("the socket retirement queue is never closed")
            }
        }
    }
    retired
}

fn close_retired_handle<Service, Vsock>(
    network: Option<&Service>,
    vsock: Option<&Vsock>,
    handle: RetiredNetworkHandle,
) where
    Service: crate::ComponentNetworkService,
    Vsock: crate::ComponentVsockService,
{
    match handle {
        RetiredNetworkHandle::TcpStream(stream) => {
            let service = network.expect(
                "a socket resource retired a network handle on a machine with no network service",
            );
            service.tcp_close(crate::NetworkHandle::from_raw(stream));
        }
        RetiredNetworkHandle::TcpListener(listener) => {
            let service = network.expect(
                "a socket resource retired a network handle on a machine with no network service",
            );
            service.tcp_listener_close(crate::NetworkHandle::from_raw(listener));
        }
        RetiredNetworkHandle::UdpSocket(socket) => {
            let service = network.expect(
                "a socket resource retired a network handle on a machine with no network service",
            );
            service.udp_close(crate::NetworkHandle::from_raw(socket));
        }
        RetiredNetworkHandle::VsockListener(listener) => {
            let service = vsock.expect(
                "a socket resource retired a vsock handle on a machine with no vsock service",
            );
            let _ = service.close_listener(listener);
        }
        RetiredNetworkHandle::VsockStream(stream) => {
            let service = vsock.expect(
                "a socket resource retired a vsock handle on a machine with no vsock service",
            );
            service.close_sync(stream);
        }
    }
}

struct RuntimeSocketRetirementInner {
    handles: ConcurrentQueue<RetiredNetworkHandle>,
    changed: ProgressSignal,
    reaper_started: AtomicBool,
}

/// Machine-wide retirement sink for network handles pushed after their
/// owning store has torn down.
///
/// # Concurrency
///
/// Multi-producer, multi-consumer and lock-free. Any task or `Drop` on
/// any processor may push after a store's [`StoreSocketRetirement`] has
/// run its final drain; pushing raises `changed` so the runtime's
/// retirement reaper wakes and closes the handle without depending on
/// that store ever polling again.
#[derive(Clone)]
pub struct RuntimeSocketRetirement {
    inner: Arc<RuntimeSocketRetirementInner>,
}

impl RuntimeSocketRetirement {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RuntimeSocketRetirementInner {
                handles: ConcurrentQueue::unbounded(),
                changed: ProgressSignal::new(),
                reaper_started: AtomicBool::new(false),
            }),
        }
    }

    /// Queues a handle for runtime retirement and wakes the reaper.
    pub fn push(&self, handle: RetiredNetworkHandle) {
        push_unbounded_handle(&self.inner.handles, handle);
        self.inner.changed.signal();
    }

    /// Whether any orphaned handle is waiting to be retired.
    pub fn is_empty(&self) -> bool {
        self.inner.handles.is_empty()
    }

    /// Hands every queued orphaned handle to `retire`, in push order.
    pub fn drain(&self, retire: impl FnMut(RetiredNetworkHandle)) -> usize {
        drain_handle_queue(&self.inner.handles, retire)
    }

    /// Closes every queued orphaned handle through `network` and `vsock`.
    pub fn retire_into_with_vsock<Service, Vsock>(
        &self,
        network: Option<&Service>,
        vsock: Option<&Vsock>,
    ) -> usize
    where
        Service: crate::ComponentNetworkService,
        Vsock: crate::ComponentVsockService,
    {
        self.drain(|handle| close_retired_handle(network, vsock, handle))
    }

    /// Closes every queued orphaned handle through `service`.
    pub fn retire_into<Service>(&self, service: &Service) -> usize
    where
        Service: crate::ComponentNetworkService,
    {
        self.retire_into_with_vsock(Some(service), Option::<&crate::NoVsock>::None)
    }

    /// Claims the one-time spawn of the background retirement reaper for
    /// this runtime. Returns `true` once and `false` on every subsequent
    /// call.
    pub fn claim_reaper(&self) -> bool {
        !self.inner.reaper_started.swap(true, Ordering::AcqRel)
    }

    /// Drives post-teardown socket retirement indefinitely, parking on
    /// [`ProgressSignal`] when idle.
    pub async fn run_reaper<Service>(&self, service: &Service) -> !
    where
        Service: crate::ComponentNetworkService,
    {
        self.run_reaper_with(|| {
            self.retire_into(service);
        })
        .await
    }

    /// Drives post-teardown socket retirement indefinitely using `retire` to
    /// drain queued handles whenever the sink is non-empty, parking on
    /// [`ProgressSignal`] when idle.
    pub async fn run_reaper_with(&self, mut retire: impl FnMut()) -> ! {
        loop {
            let mark = self.inner.changed.mark();
            if !self.is_empty() {
                retire();
                continue;
            }
            self.inner.changed.changed(mark).await;
        }
    }
}

impl Default for RuntimeSocketRetirement {
    fn default() -> Self {
        Self::new()
    }
}

struct SocketRetirementQueueInner {
    handles: ConcurrentQueue<RetiredNetworkHandle>,
    snapshot_tokens: ConcurrentQueue<u64>,
    torn_down: AtomicBool,
    fallback: Option<RuntimeSocketRetirement>,
}

/// The queue a dying socket pushes its handles to.
///
/// # Concurrency
///
/// Multi-producer, multi-consumer and lock-free in both directions. Any
/// task, any `Drop` and any processor may push through a
/// [`SocketRetirementSender`], which is why a sender is all a socket
/// resource holds and why pushing needs no processor index. While the
/// store lives, draining happens on the store's own turn (in a socket's
/// `drop` host call, at the end of each processor turn through
/// [`StoreSocketRetirement::turn_queue`], and on teardown). Once the
/// store tears down, `torn_down` is published with `SeqCst` ordering
/// before the final drain, and any push that arrives during or after
/// teardown routes to the runtime's [`RuntimeSocketRetirement`] sink so
/// nothing that outlives the store is stranded.
///
/// The queue is unbounded because how many sockets a guest opens is the
/// guest's decision, and a bounded queue with nowhere to put an id
/// would strand a connection in its shard — the #184 failure the
/// ownership rule exists to prevent. Each push is one node from the
/// kernel heap, on a path that runs once per socket death.
pub struct SocketRetirementQueue {
    inner: Arc<SocketRetirementQueueInner>,
}

impl SocketRetirementQueue {
    pub fn new() -> Self {
        Self::build(None)
    }

    /// Creates a store queue backed by `fallback` once the store tears
    /// down.
    pub fn with_fallback(fallback: RuntimeSocketRetirement) -> Self {
        Self::build(Some(fallback))
    }

    fn build(fallback: Option<RuntimeSocketRetirement>) -> Self {
        Self {
            inner: Arc::new(SocketRetirementQueueInner {
                handles: ConcurrentQueue::unbounded(),
                snapshot_tokens: ConcurrentQueue::unbounded(),
                torn_down: AtomicBool::new(false),
                fallback,
            }),
        }
    }

    /// A push handle for one socket resource.
    pub fn sender(&self) -> SocketRetirementSender {
        SocketRetirementSender {
            inner: self.inner.clone(),
        }
    }

    /// A release signal for an open snapshot-hold resource owned by this store.
    pub fn snapshot_sender(&self) -> SnapshotRetirementSender {
        SnapshotRetirementSender {
            inner: self.inner.clone(),
        }
    }

    /// Drains every queued snapshot-hold release token in push order.
    pub fn drain_snapshot_releases(&self, mut release: impl FnMut(u64)) {
        let mut remaining = self.inner.snapshot_tokens.len();
        while remaining != 0 {
            match self.inner.snapshot_tokens.pop() {
                Ok(token) => {
                    release(token);
                    remaining -= 1;
                }
                Err(PopError::Empty) => break,
                Err(PopError::Closed) => {
                    unreachable!("the snapshot retirement queue is never closed")
                }
            }
        }
    }

    /// Whether anything is waiting to be retired.
    ///
    /// The end of every processor turn asks this first, so a turn on a
    /// store where nothing has died pays an atomic load.
    pub fn is_empty(&self) -> bool {
        self.inner.handles.is_empty()
            && self
                .inner
                .fallback
                .as_ref()
                .is_none_or(RuntimeSocketRetirement::is_empty)
    }

    /// Marks the owning store as torn down so subsequent pushes route to
    /// the runtime fallback sink.
    fn mark_torn_down(&self) {
        self.inner.torn_down.store(true, Ordering::SeqCst);
    }

    /// Hands every queued handle to `retire`, in push order, and
    /// answers how many there were.
    ///
    /// Pushes that arrive while this runs are left for the next drain
    /// rather than extending this one, so a socket dying inside
    /// `retire` cannot hold the drain open.
    pub fn drain(&self, mut retire: impl FnMut(RetiredNetworkHandle)) -> usize {
        let mut retired = drain_handle_queue(&self.inner.handles, &mut retire);
        if let Some(fallback) = &self.inner.fallback
            && !fallback.is_empty()
        {
            retired += fallback.drain(&mut retire);
        }
        retired
    }
}

impl Default for SocketRetirementQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// One socket resource's end of the retirement queue.
///
/// Cloning is cheap and unsynchronised, and pushing is safe from any
/// task, any processor and any `Drop`, including after the owning store
/// has already torn down.
#[derive(Clone)]
pub struct SocketRetirementSender {
    inner: Arc<SocketRetirementQueueInner>,
}

impl SocketRetirementSender {
    pub fn push(&self, handle: RetiredNetworkHandle) {
        if self.inner.torn_down.load(Ordering::Acquire)
            && let Some(fallback) = &self.inner.fallback
        {
            fallback.push(handle);
            return;
        }
        push_unbounded_handle(&self.inner.handles, handle);
        // Pair with `StoreSocketRetirement::drop`'s `SeqCst` teardown store:
        // if teardown started concurrently, forward anything remaining in the
        // store queue to the runtime fallback so no handle can land after
        // teardown's final drain.
        if self.inner.torn_down.load(Ordering::SeqCst)
            && let Some(fallback) = &self.inner.fallback
        {
            let mut forwarded = false;
            while let Ok(orphaned) = self.inner.handles.pop() {
                push_unbounded_handle(&fallback.inner.handles, orphaned);
                forwarded = true;
            }
            if forwarded {
                fallback.inner.changed.signal();
            }
        }
    }
}

/// One snapshot-hold resource's end of the store retirement queue, ensuring
/// a hold left open when a store tears down reopens the 9p gate immediately
/// (identified by its monotonic hold token so stale drops are ABA-safe).
#[derive(Clone)]
pub struct SnapshotRetirementSender {
    inner: Arc<SocketRetirementQueueInner>,
}

impl SnapshotRetirementSender {
    pub fn mark_released(&self, token: u64) {
        match self.inner.snapshot_tokens.push(token) {
            Ok(()) => {}
            Err(PushError::Full(_)) => {
                unreachable!("the snapshot retirement queue is unbounded")
            }
            Err(PushError::Closed(_)) => {
                unreachable!("the snapshot retirement queue is never closed")
            }
        }
    }
}

/// Closes everything `retired` holds through `service`.
///
/// The one place a queued id becomes a close. Carrying the FIN or RST
/// a close queues onto the wire is the close's own job and not this
/// batch's: #232 kicked the packet pump here, once per drain, which
/// left every synchronous closer that reaches the service directly —
/// [`crate::ComponentTcpBackend::close`], a preview1 descriptor's
/// `Drop` — waiting on the pump's next park (#231). The kick now ends
/// [`crate::ComponentNetworkService::tcp_close`] itself, so this drain
/// closes and nothing more.
///
/// Answers how many handles it closed.
pub fn retire_queued_handles_with_vsock<Service, Vsock>(
    retired: &SocketRetirementQueue,
    network: Option<&Service>,
    vsock: Option<&Vsock>,
) -> usize
where
    Service: crate::ComponentNetworkService,
    Vsock: crate::ComponentVsockService,
{
    retired.drain(|handle| close_retired_handle(network, vsock, handle))
}

pub fn retire_queued_handles<Service>(retired: &SocketRetirementQueue, service: &Service) -> usize
where
    Service: crate::ComponentNetworkService,
{
    retire_queued_handles_with_vsock(retired, Some(service), Option::<&crate::NoVsock>::None)
}

/// The store's end of the retirement queue.
///
/// This is what holds the queue and the runtime state that can answer
/// for it together, and it is a field of its own rather than a `Drop`
/// on the store so that ordering is a property of the declaration: a
/// store's resource table is declared before this, so it — and every
/// socket still in it — is torn down first, and the ids those sockets
/// push while dying are already queued when this drains them. A `Drop`
/// written on the store itself would run before its fields and find the
/// queue empty.
pub struct StoreSocketRetirement<RuntimeStateImpl>
where
    RuntimeStateImpl: ComponentRuntimeState,
{
    queue: SocketRetirementQueue,
    runtime_state: RuntimeStateImpl,
}

impl<RuntimeStateImpl> StoreSocketRetirement<RuntimeStateImpl>
where
    RuntimeStateImpl: ComponentRuntimeState,
{
    pub fn new(runtime_state: RuntimeStateImpl) -> Self {
        let queue = match runtime_state.orphaned_socket_retirement() {
            Some(fallback) => SocketRetirementQueue::with_fallback(fallback),
            None => SocketRetirementQueue::new(),
        };
        Self {
            queue,
            runtime_state,
        }
    }

    /// A push handle for a socket resource this store is about to
    /// create.
    pub fn sender(&self) -> SocketRetirementSender {
        self.queue.sender()
    }

    /// A release signal for a snapshot-hold resource this store creates.
    pub fn snapshot_sender(&self) -> SnapshotRetirementSender {
        self.queue.snapshot_sender()
    }

    /// Retires everything queued since the last drain.
    pub fn drain(&self) {
        self.runtime_state.retire_network_handles(&self.queue);
        self.queue.drain_snapshot_releases(|token| {
            self.runtime_state.release_snapshot_hold(token);
        });
    }

    /// The queue again, for the code that drives this store's turns.
    ///
    /// It drains at the end of each turn, so the delay between a
    /// socket's death and its connection leaving the netstack is one
    /// turn rather than unbounded.
    pub fn turn_queue(&self) -> SocketRetirementQueue {
        SocketRetirementQueue {
            inner: self.queue.inner.clone(),
        }
    }
}

impl<RuntimeStateImpl> Drop for StoreSocketRetirement<RuntimeStateImpl>
where
    RuntimeStateImpl: ComponentRuntimeState,
{
    fn drop(&mut self) {
        self.queue.mark_torn_down();
        self.drain();
    }
}

#[cfg(all(test, feature = "wasmtime-runtime"))]
mod tests {
    use super::*;
    use crate::test_support::{TestNetworkService, TestRuntimeState};

    /// A store torn down with handles still queued closes every one of
    /// them.
    ///
    /// This is the backstop the whole design rests on. A socket
    /// resource queues what it owns and the store closes it on its next
    /// turn — but a guest that exits holding a socket has no next turn,
    /// which is exactly the case #184 lost. The store's own teardown
    /// drains, so the last host call is never the last chance.
    #[test]
    fn a_store_teardown_retires_everything_still_queued() {
        let service = TestNetworkService::new();
        let streams = service.closed();
        let listeners = service.closed_listeners();
        let sockets = service.closed_udp_sockets();
        let retirement =
            StoreSocketRetirement::new(TestRuntimeState::with_network(service.clone()));

        let sender = retirement.sender();
        sender.push(RetiredNetworkHandle::TcpStream(7));
        sender.push(RetiredNetworkHandle::TcpListener(41));
        sender.push(RetiredNetworkHandle::UdpSocket(9));
        assert_eq!(streams.count(), 0, "nothing closes before the teardown");

        drop(retirement);
        assert_eq!(streams.count(), 1);
        assert_eq!(streams.last(), 7);
        assert_eq!(listeners.count(), 1);
        assert_eq!(listeners.last(), 41);
        assert_eq!(sockets.count(), 1);
        assert_eq!(sockets.last(), 9);
    }

    /// A store torn down with an empty queue closes nothing, which is
    /// every store that never opened a socket.
    #[test]
    fn a_store_teardown_with_nothing_queued_costs_nothing() {
        let service = TestNetworkService::new();
        let streams = service.closed();
        let retirement =
            StoreSocketRetirement::new(TestRuntimeState::with_network(service.clone()));

        drop(retirement);
        assert_eq!(streams.count(), 0);
    }

    /// Handles come back in push order, so a drain closes a socket's
    /// stream before the listener that accepted it.
    #[test]
    fn a_drain_retires_in_the_order_the_sockets_died() {
        let service = TestNetworkService::new();
        let streams = service.closed();
        let queue = SocketRetirementQueue::new();
        let sender = queue.sender();
        sender.push(RetiredNetworkHandle::TcpStream(7));
        sender.push(RetiredNetworkHandle::TcpStream(8));

        assert_eq!(retire_queued_handles(&queue, &service), 2);
        assert_eq!(streams.count(), 2);
        assert_eq!(streams.last(), 8, "the second push is closed second");
        assert!(queue.is_empty(), "a drain empties the queue");
    }

    /// A handle pushed through a dead store's sender after teardown is
    /// forwarded to the runtime's retirement sink and closed by the
    /// runtime reaper without the dead store ever polling again.
    #[test]
    fn post_teardown_push_retires_through_runtime_reaper_without_store() {
        use core::future::Future;
        use core::pin::pin;
        use core::sync::atomic::{AtomicUsize, Ordering};
        use core::task::{Context, Waker};
        use std::sync::Arc as StdArc;

        struct CountingWaker(AtomicUsize);

        impl std::task::Wake for CountingWaker {
            fn wake(self: StdArc<Self>) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }

            fn wake_by_ref(self: &StdArc<Self>) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        let service = TestNetworkService::new();
        let streams = service.closed();
        let listeners = service.closed_listeners();
        let sockets = service.closed_udp_sockets();
        let runtime_state = TestRuntimeState::with_network(service.clone());
        let orphaned = runtime_state.orphaned_socket_retirement();
        let retirement = StoreSocketRetirement::new(runtime_state);
        let sender = retirement.sender();

        // Tear down the store completely before any late drop occurs.
        drop(retirement);

        // Handles pushed after store teardown must route to the runtime
        // sink rather than sitting forever in the dead store's queue.
        sender.push(RetiredNetworkHandle::TcpListener(41));
        sender.push(RetiredNetworkHandle::TcpStream(7));
        sender.push(RetiredNetworkHandle::UdpSocket(9));
        assert!(
            !orphaned.is_empty(),
            "post-teardown pushes must enter the runtime retirement sink"
        );

        let waker_counter = StdArc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(waker_counter.clone());
        let mut cx = Context::from_waker(&waker);
        let mut reaper = pin!(orphaned.run_reaper(&service));

        // First poll drains every already-queued orphaned handle and parks.
        assert!(reaper.as_mut().poll(&mut cx).is_pending());
        assert_eq!(listeners.count(), 1);
        assert_eq!(listeners.last(), 41);
        assert_eq!(streams.count(), 1);
        assert_eq!(streams.last(), 7);
        assert_eq!(sockets.count(), 1);
        assert_eq!(sockets.last(), 9);
        assert!(orphaned.is_empty());

        // A subsequent post-teardown push while the reaper is parked must
        // wake it and be closed on its next poll.
        let wakes_before = waker_counter.0.load(Ordering::Acquire);
        sender.push(RetiredNetworkHandle::TcpListener(42));
        assert!(
            waker_counter.0.load(Ordering::Acquire) > wakes_before,
            "pushing after store teardown must wake the parked runtime reaper"
        );
        assert!(reaper.as_mut().poll(&mut cx).is_pending());
        assert_eq!(listeners.count(), 2);
        assert_eq!(listeners.last(), 42);
    }
}
