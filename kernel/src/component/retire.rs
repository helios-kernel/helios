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

use concurrent_queue::{ConcurrentQueue, PopError, PushError};
use triomphe::Arc;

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

/// The queue a dying socket pushes its handles to.
///
/// # Concurrency
///
/// Multi-producer and lock-free in both directions. Any task, any
/// `Drop` and any processor may push through a
/// [`SocketRetirementSender`], which is why a sender is all a socket
/// resource holds and why pushing needs no processor index. Draining
/// belongs to the store that owns the queue and happens on that store's
/// own turn: in a socket's `drop` host call, at the end of each
/// processor turn (through the handle [`StoreSocketRetirement::turn_queue`]
/// gives the store's driver), and when the store is torn down. Those
/// are all the same task, so drains never overlap.
///
/// The queue is unbounded because how many sockets a guest opens is the
/// guest's decision, and a bounded queue with nowhere to put an id
/// would strand a connection in its shard — the #184 failure the
/// ownership rule exists to prevent. Each push is one node from the
/// kernel heap, on a path that runs once per socket death.
pub struct SocketRetirementQueue {
    handles: Arc<ConcurrentQueue<RetiredNetworkHandle>>,
    snapshot_tokens: Arc<ConcurrentQueue<u64>>,
}

impl SocketRetirementQueue {
    pub fn new() -> Self {
        Self {
            handles: Arc::new(ConcurrentQueue::unbounded()),
            snapshot_tokens: Arc::new(ConcurrentQueue::unbounded()),
        }
    }

    /// A push handle for one socket resource.
    pub fn sender(&self) -> SocketRetirementSender {
        SocketRetirementSender {
            handles: self.handles.clone(),
        }
    }

    /// A release signal for an open snapshot-hold resource owned by this store.
    pub fn snapshot_sender(&self) -> SnapshotRetirementSender {
        SnapshotRetirementSender {
            tokens: self.snapshot_tokens.clone(),
        }
    }

    /// Drains every queued snapshot-hold release token in push order.
    pub fn drain_snapshot_releases(&self, mut release: impl FnMut(u64)) {
        let mut remaining = self.snapshot_tokens.len();
        while remaining != 0 {
            match self.snapshot_tokens.pop() {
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
    /// store where nothing has died pays one atomic load.
    pub fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }

    /// Hands every queued handle to `retire`, in push order, and
    /// answers how many there were.
    ///
    /// Pushes that arrive while this runs are left for the next drain
    /// rather than extending this one, so a socket dying inside
    /// `retire` cannot hold the drain open.
    pub fn drain(&self, mut retire: impl FnMut(RetiredNetworkHandle)) -> usize {
        let mut retired = 0;
        let mut remaining = self.handles.len();
        while remaining != 0 {
            match self.handles.pop() {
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
}

impl Default for SocketRetirementQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// One socket resource's end of the retirement queue.
///
/// Cloning is cheap and unsynchronised, and pushing is safe from any
/// task, any processor and any `Drop`.
#[derive(Clone)]
pub struct SocketRetirementSender {
    handles: Arc<ConcurrentQueue<RetiredNetworkHandle>>,
}

impl SocketRetirementSender {
    pub fn push(&self, handle: RetiredNetworkHandle) {
        match self.handles.push(handle) {
            Ok(()) => {}
            Err(PushError::Full(_)) => {
                unreachable!("the socket retirement queue is unbounded")
            }
            Err(PushError::Closed(_)) => {
                unreachable!("the socket retirement queue is never closed")
            }
        }
    }
}

/// One snapshot-hold resource's end of the store retirement queue, ensuring
/// a hold left open when a store tears down reopens the 9p gate immediately
/// (identified by its monotonic hold token so stale drops are ABA-safe).
#[derive(Clone)]
pub struct SnapshotRetirementSender {
    tokens: Arc<ConcurrentQueue<u64>>,
}

impl SnapshotRetirementSender {
    pub fn mark_released(&self, token: u64) {
        match self.tokens.push(token) {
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
    retired.drain(|handle| match handle {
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
    })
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
        Self {
            queue: SocketRetirementQueue::new(),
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
    /// turn rather than unbounded. The driver runs on the store's own
    /// task, so its drains and this store's never overlap.
    pub fn turn_queue(&self) -> SocketRetirementQueue {
        SocketRetirementQueue {
            handles: self.queue.handles.clone(),
            snapshot_tokens: self.queue.snapshot_tokens.clone(),
        }
    }
}

impl<RuntimeStateImpl> Drop for StoreSocketRetirement<RuntimeStateImpl>
where
    RuntimeStateImpl: ComponentRuntimeState,
{
    fn drop(&mut self) {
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
}
