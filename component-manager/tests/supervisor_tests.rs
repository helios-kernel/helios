use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use async_channel::{Receiver, Sender};
use helios_component_manager::{
    BoundSocket, CapabilityCeiling, ChildProcess, ComponentNode, ComponentStateRecord,
    ComponentStatus, ComponentTopology, Criticality, EscalationAction, ExecRunnerSpec, ExitOutcome,
    ExposeSpec, FatalEscalation, FsRights, HardwareInventorySnapshot, HardwarePredicates,
    IpAddrSpec, IpcChannelEnd, LifecycleKind, MachineRights, MountRights, MountSharingSpec,
    MountSourceSpec, MountSpec, NameCeiling, NetRights, OciRunnerSpec, OomTier, PortCeiling,
    ProviderEndpoint, ProviderOutcome, ProviderSlot, RestartPolicy, RouteSpec, RunnerSpec,
    RuntimeError, SIGKILL, SIGTERM, SocketActivationSpec, SpawnComponentArgs, StartupPolicy,
    Supervisor, SupervisorError, SupervisorRuntime, TcpSocketListener, VmRunnerSpec,
    VsockSocketListener, WasmRunnerSpec, WasmSharding,
};

type LocalTask = Pin<Box<dyn Future<Output = ()> + 'static>>;

/// Deterministic single-threaded async harness driving spawned supervisor tasks
/// without real wall-clock waits.
#[derive(Clone, Default)]
struct LocalTasks {
    queue: Rc<RefCell<VecDeque<LocalTask>>>,
}

impl LocalTasks {
    fn spawn<F: Future<Output = ()> + 'static>(&self, fut: F) {
        self.queue.borrow_mut().push_back(Box::pin(fut));
    }

    /// Polls all ready tasks until quiescence.
    fn pump(&self) {
        let mut cx = Context::from_waker(Waker::noop());
        for _round in 0..128 {
            let count = self.queue.borrow().len();
            if count == 0 {
                break;
            }
            let mut progressed = false;
            for _ in 0..count {
                let Some(mut task) = self.queue.borrow_mut().pop_front() else {
                    break;
                };
                match task.as_mut().poll(&mut cx) {
                    Poll::Ready(()) => progressed = true,
                    Poll::Pending => self.queue.borrow_mut().push_back(task),
                }
            }
            if !progressed {
                break;
            }
        }
    }

    /// Drives `fut` to completion while pumping spawned background tasks.
    fn run_to_completion<T>(&self, fut: impl Future<Output = T>) -> T {
        let mut cx = Context::from_waker(Waker::noop());
        let mut fut = std::pin::pin!(fut);
        for _ in 0..2048 {
            self.pump();
            if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
                self.pump();
                return val;
            }
        }
        panic!("test future did not complete after 2048 deterministic pump rounds");
    }
}

#[derive(Clone)]
struct MockIpcEnd {
    tx: Sender<Vec<u8>>,
    rx: Receiver<Vec<u8>>,
}

impl IpcChannelEnd for MockIpcEnd {
    async fn read(&self, _max_bytes: u32) -> Result<Option<Vec<u8>>, RuntimeError> {
        match self.rx.recv().await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(_) => Ok(None),
        }
    }

    async fn write(&self, bytes: Vec<u8>) -> Result<(), RuntimeError> {
        self.tx.send(bytes).await.map_err(|_| RuntimeError::Other {
            detail: "peer closed".to_owned(),
        })
    }

    fn close_write(&self) {
        self.tx.close();
    }
}

struct PortLease<P: Ord + Copy> {
    port: P,
    active: Rc<RefCell<BTreeSet<P>>>,
}

impl<P: Ord + Copy> Drop for PortLease<P> {
    fn drop(&mut self) {
        self.active.borrow_mut().remove(&self.port);
    }
}

#[derive(Clone)]
struct MockTcpListener {
    port: u16,
    ready_rx: Receiver<()>,
    queued_packets: Rc<RefCell<VecDeque<Vec<u8>>>>,
    lease: Rc<RefCell<Option<PortLease<u16>>>>,
}

impl TcpSocketListener for MockTcpListener {
    async fn wait_readable(&self) -> Result<bool, RuntimeError> {
        match self.ready_rx.recv().await {
            Ok(()) => Ok(true),
            Err(_) => Err(RuntimeError::Other {
                detail: "listener closed".to_owned(),
            }),
        }
    }
}

#[derive(Clone)]
struct MockVsockListener {
    port: u32,
    ready_rx: Receiver<()>,
    queued_packets: Rc<RefCell<VecDeque<Vec<u8>>>>,
    lease: Rc<RefCell<Option<PortLease<u32>>>>,
}

impl VsockSocketListener for MockVsockListener {
    async fn wait_readable(&self) -> Result<bool, RuntimeError> {
        match self.ready_rx.recv().await {
            Ok(()) => Ok(true),
            Err(_) => Err(RuntimeError::Other {
                detail: "vsock listener closed".to_owned(),
            }),
        }
    }
}

struct MockChild {
    id: u64,
    signals: Rc<RefCell<Vec<u8>>>,
    exit_rx: Receiver<ExitOutcome>,
    exit_tx: Sender<ExitOutcome>,
    honors_sigterm: bool,
    tcp_leases: Vec<Rc<RefCell<Option<PortLease<u16>>>>>,
    vsock_leases: Vec<Rc<RefCell<Option<PortLease<u32>>>>>,
}

impl MockChild {
    fn release_sockets(&self) {
        for lease in &self.tcp_leases {
            lease.borrow_mut().take();
        }
        for lease in &self.vsock_leases {
            lease.borrow_mut().take();
        }
    }
}

impl Drop for MockChild {
    fn drop(&mut self) {
        self.release_sockets();
    }
}

impl ChildProcess for MockChild {
    fn instance_id(&self) -> Option<u64> {
        Some(self.id)
    }

    fn signal(&self, signal: u8) -> Result<(), RuntimeError> {
        self.signals.borrow_mut().push(signal);
        if (signal == SIGTERM && self.honors_sigterm) || signal == SIGKILL {
            self.release_sockets();
            let _ = self.exit_tx.try_send(ExitOutcome::Signaled(signal));
        }
        Ok(())
    }

    async fn wait(&self) -> Result<ExitOutcome, RuntimeError> {
        let res = self.exit_rx.recv().await.map_err(|_| RuntimeError::Other {
            detail: "child wait channel closed".to_owned(),
        });
        self.release_sockets();
        res
    }
}

struct MockProvider {
    id: Option<u64>,
    exit_rx: Receiver<ProviderOutcome>,
    stopped: Rc<RefCell<bool>>,
}

impl ProviderEndpoint for MockProvider {
    fn instance_id(&self) -> Option<u64> {
        self.id
    }

    async fn wait_exit(&self) -> ProviderOutcome {
        self.exit_rx
            .recv()
            .await
            .unwrap_or(ProviderOutcome::Stopped)
    }

    fn stop(&self) {
        *self.stopped.borrow_mut() = true;
    }
}

struct SpawnedRecord {
    moniker: String,
    instance_id: u64,
    runner_kind: &'static str,
    exit_tx: Sender<ExitOutcome>,
    signals: Rc<RefCell<Vec<u8>>>,
    sockets: Vec<BoundSocket<MockTcpListener, MockVsockListener>>,
    ipc: BTreeMap<String, MockIpcEnd>,
}

struct ProviderRecord {
    slot: ProviderSlot,
    moniker: String,
    exit_tx: Sender<ProviderOutcome>,
    ipc: BTreeMap<String, MockIpcEnd>,
}

type SocketTrigger = (Sender<()>, Rc<RefCell<VecDeque<Vec<u8>>>>);

struct MockState {
    now_ms: u64,
    next_id: u64,
    hardware: HardwareInventorySnapshot,
    hw_tx: Option<Sender<HardwareInventorySnapshot>>,
    hw_rx: Option<Receiver<HardwareInventorySnapshot>>,
    events_log: Vec<String>,
    sleeps_ms: Vec<u64>,
    ready_signaled: bool,
    fatal_reports: Vec<FatalEscalation>,
    inspect_snapshots: Vec<Vec<ComponentStateRecord>>,
    tcp_triggers: BTreeMap<u16, SocketTrigger>,
    vsock_triggers: BTreeMap<u32, SocketTrigger>,
    bound_tcp_ports: Rc<RefCell<BTreeSet<u16>>>,
    bound_vsock_ports: Rc<RefCell<BTreeSet<u32>>>,
    tcp_bind_count: usize,
    vsock_bind_count: usize,
    spawned: Vec<SpawnedRecord>,
    providers: Vec<ProviderRecord>,
    ignore_sigterm_monikers: Vec<String>,
}

impl Default for MockState {
    fn default() -> Self {
        let (hw_tx, hw_rx) = async_channel::unbounded();
        Self {
            now_ms: 1_000,
            next_id: 1,
            hardware: HardwareInventorySnapshot::default(),
            hw_tx: Some(hw_tx),
            hw_rx: Some(hw_rx),
            events_log: Vec::new(),
            sleeps_ms: Vec::new(),
            ready_signaled: false,
            fatal_reports: Vec::new(),
            inspect_snapshots: Vec::new(),
            tcp_triggers: BTreeMap::new(),
            vsock_triggers: BTreeMap::new(),
            bound_tcp_ports: Rc::new(RefCell::new(BTreeSet::new())),
            bound_vsock_ports: Rc::new(RefCell::new(BTreeSet::new())),
            tcp_bind_count: 0,
            vsock_bind_count: 0,
            spawned: Vec::new(),
            providers: Vec::new(),
            ignore_sigterm_monikers: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct MockRuntime {
    tasks: LocalTasks,
    state: Rc<RefCell<MockState>>,
}

impl MockRuntime {
    fn new(hardware: HardwareInventorySnapshot) -> Self {
        let st = MockState {
            hardware,
            ..Default::default()
        };
        Self {
            tasks: LocalTasks::default(),
            state: Rc::new(RefCell::new(st)),
        }
    }

    fn deliver_tcp_packet(&self, port: u16, payload: &[u8]) {
        let (tx, queue) = self
            .state
            .borrow()
            .tcp_triggers
            .get(&port)
            .expect("TCP port was pre-bound")
            .clone();
        queue.borrow_mut().push_back(payload.to_vec());
        let _ = tx.try_send(());
    }

    fn deliver_vsock_packet(&self, port: u32, payload: &[u8]) {
        let (tx, queue) = self
            .state
            .borrow()
            .vsock_triggers
            .get(&port)
            .expect("vsock port was pre-bound")
            .clone();
        queue.borrow_mut().push_back(payload.to_vec());
        let _ = tx.try_send(());
    }

    fn push_hardware(&self, inv: HardwareInventorySnapshot) {
        self.state.borrow_mut().hardware = inv.clone();
        let tx = self.state.borrow().hw_tx.clone().unwrap();
        let _ = tx.try_send(inv);
    }

    fn last_spawned_for(&self, moniker: &str) -> usize {
        self.state
            .borrow()
            .spawned
            .iter()
            .rposition(|s| s.moniker == moniker)
            .expect("component must have been spawned")
    }

    fn spawn_count(&self, moniker: &str) -> usize {
        self.state
            .borrow()
            .spawned
            .iter()
            .filter(|s| s.moniker == moniker)
            .count()
    }

    fn finish_child(&self, moniker: &str, outcome: ExitOutcome) {
        let idx = self.last_spawned_for(moniker);
        let tx = self.state.borrow().spawned[idx].exit_tx.clone();
        let _ = tx.try_send(outcome);
    }
}

impl SupervisorRuntime for MockRuntime {
    type Child = MockChild;
    type Provider = MockProvider;
    type IpcEnd = MockIpcEnd;
    type TcpListener = MockTcpListener;
    type VsockListener = MockVsockListener;

    fn now_ms(&self) -> u64 {
        self.state.borrow().now_ms
    }

    async fn sleep(&self, duration: Duration) {
        let ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        {
            let mut st = self.state.borrow_mut();
            st.sleeps_ms.push(ms);
            st.now_ms = st.now_ms.saturating_add(ms);
        }
        futures_lite::future::yield_now().await;
    }

    fn spawn_task<F: Future<Output = ()> + 'static>(&self, future: F) {
        self.tasks.spawn(future);
    }

    fn path_exists(&self, _path: &str) -> bool {
        true
    }

    fn hardware_inventory(&self) -> Result<HardwareInventorySnapshot, RuntimeError> {
        Ok(self.state.borrow().hardware.clone())
    }

    fn subscribe_hardware(&self) -> Option<Receiver<HardwareInventorySnapshot>> {
        self.state.borrow_mut().hw_rx.take()
    }

    async fn mount(&self, spec: &MountSpec) -> Result<(), RuntimeError> {
        self.state
            .borrow_mut()
            .events_log
            .push(format!("mount:{}", spec.path));
        Ok(())
    }

    fn ipc_channel(&self) -> (Self::IpcEnd, Self::IpcEnd) {
        let (a_tx, b_rx) = async_channel::unbounded();
        let (b_tx, a_rx) = async_channel::unbounded();
        (
            MockIpcEnd { tx: a_tx, rx: a_rx },
            MockIpcEnd { tx: b_tx, rx: b_rx },
        )
    }

    async fn bind_tcp(
        &self,
        _address: IpAddrSpec,
        port: u16,
        _backlog: u16,
    ) -> Result<Self::TcpListener, RuntimeError> {
        let active_ports = self.state.borrow().bound_tcp_ports.clone();
        if !active_ports.borrow_mut().insert(port) {
            return Err(RuntimeError::Other {
                detail: format!("AddrInUse: TCP port {port} is already bound"),
            });
        }
        let (tx, rx) = async_channel::unbounded();
        let queue = Rc::new(RefCell::new(VecDeque::new()));
        {
            let mut st = self.state.borrow_mut();
            st.tcp_bind_count += 1;
            st.tcp_triggers.insert(port, (tx, queue.clone()));
        }
        Ok(MockTcpListener {
            port,
            ready_rx: rx,
            queued_packets: queue,
            lease: Rc::new(RefCell::new(Some(PortLease {
                port,
                active: active_ports,
            }))),
        })
    }

    async fn bind_vsock(
        &self,
        port: u32,
        _backlog: u32,
    ) -> Result<Self::VsockListener, RuntimeError> {
        let active_ports = self.state.borrow().bound_vsock_ports.clone();
        if !active_ports.borrow_mut().insert(port) {
            return Err(RuntimeError::Other {
                detail: format!("AddrInUse: vsock port {port} is already bound"),
            });
        }
        let (tx, rx) = async_channel::unbounded();
        let queue = Rc::new(RefCell::new(VecDeque::new()));
        {
            let mut st = self.state.borrow_mut();
            st.vsock_bind_count += 1;
            st.vsock_triggers.insert(port, (tx, queue.clone()));
        }
        Ok(MockVsockListener {
            port,
            ready_rx: rx,
            queued_packets: queue,
            lease: Rc::new(RefCell::new(Some(PortLease {
                port,
                active: active_ports,
            }))),
        })
    }

    async fn install_provider(
        &self,
        slot: ProviderSlot,
        node: &ComponentNode,
        ipc_channels: Vec<(String, Self::IpcEnd)>,
    ) -> Result<Self::Provider, RuntimeError> {
        let (tx, rx) = async_channel::unbounded();
        let mut st = self.state.borrow_mut();
        st.events_log
            .push(format!("provider:{}:{}", slot.as_str(), node.moniker));
        let id = if matches!(slot, ProviderSlot::Surface | ProviderSlot::Audio) {
            let id = st.next_id;
            st.next_id += 1;
            Some(id)
        } else {
            None
        };
        let ipc: BTreeMap<String, MockIpcEnd> = ipc_channels.into_iter().collect();
        st.providers.push(ProviderRecord {
            slot,
            moniker: node.moniker.to_string(),
            exit_tx: tx,
            ipc,
        });
        Ok(MockProvider {
            id,
            exit_rx: rx,
            stopped: Rc::new(RefCell::new(false)),
        })
    }

    async fn spawn_component(
        &self,
        args: SpawnComponentArgs<Self::TcpListener, Self::VsockListener, Self::IpcEnd>,
    ) -> Result<Self::Child, RuntimeError> {
        let (exit_tx, exit_rx) = async_channel::unbounded();
        let signals = Rc::new(RefCell::new(Vec::new()));
        let mut st = self.state.borrow_mut();
        let id = st.next_id;
        st.next_id += 1;
        let moniker = args.node.moniker.to_string();
        let honors_sigterm = !st.ignore_sigterm_monikers.contains(&moniker);
        st.events_log.push(format!("spawn:{moniker}"));
        let mut tcp_leases = Vec::new();
        let mut vsock_leases = Vec::new();
        for sock in &args.sockets {
            match sock {
                BoundSocket::Tcp(tcp) => tcp_leases.push(tcp.lease.clone()),
                BoundSocket::Vsock(vsock) => vsock_leases.push(vsock.lease.clone()),
            }
        }
        let ipc: BTreeMap<String, MockIpcEnd> = args.ipc_channels.into_iter().collect();
        st.spawned.push(SpawnedRecord {
            moniker,
            instance_id: id,
            runner_kind: args.node.runner.kind_str(),
            exit_tx: exit_tx.clone(),
            signals: signals.clone(),
            sockets: args.sockets,
            ipc,
        });
        Ok(MockChild {
            id,
            signals,
            exit_rx,
            exit_tx,
            honors_sigterm,
            tcp_leases,
            vsock_leases,
        })
    }

    fn publish_inspect(&self, records: &[ComponentStateRecord]) {
        self.state
            .borrow_mut()
            .inspect_snapshots
            .push(records.to_vec());
    }

    async fn signal_ready(&self) -> Result<(), RuntimeError> {
        let mut st = self.state.borrow_mut();
        st.ready_signaled = true;
        st.events_log.push("signal_ready".to_owned());
        Ok(())
    }

    async fn escalate_fatal(&self, report: FatalEscalation) -> Result<(), RuntimeError> {
        self.state.borrow_mut().fatal_reports.push(report);
        Ok(())
    }
}

fn full_root_ceiling() -> CapabilityCeiling {
    CapabilityCeiling {
        directories: Cow::Owned(vec![helios_component_manager::DirectoryGrantSpec {
            source: Cow::Borrowed("/"),
            guest: Cow::Borrowed("/"),
            rights: FsRights::ALL,
        }]),
        network: NetRights::ALL,
        tcp_ports: PortCeiling::Any,
        vsock_ports: PortCeiling::Any,
        clock: helios_component_manager::ClockRights::ALL,
        terminal: helios_component_manager::TerminalRights::ALL,
        process: helios_component_manager::ProcessRights::ALL,
        link: helios_component_manager::LinkRights::ALL,
        mount: MountRights::ALL,
        devices: helios_component_manager::DeviceClasses::ALL,
        named_devices: NameCeiling::Any,
        inspect_read: helios_component_manager::AuthorityScopeSpec::Machine,
        trace_read: helios_component_manager::AuthorityScopeSpec::Machine,
        profile_read: helios_component_manager::AuthorityScopeSpec::Machine,
        diagnostics_control: true,
        instance_control: helios_component_manager::AuthorityScopeSpec::Machine,
        settings_write: true,
        machine: MachineRights::ALL,
        wit_interfaces: NameCeiling::Any,
    }
}

fn base_node(
    moniker: &'static str,
    parent_index: Option<usize>,
    runner: RunnerSpec,
) -> ComponentNode {
    ComponentNode {
        moniker: Cow::Borrowed(moniker),
        instance_name: Cow::Borrowed(moniker.trim_start_matches('/')),
        parent_index,
        children_indices: Cow::Borrowed(&[]),
        runner,
        startup: StartupPolicy::Lazy,
        lifecycle: LifecycleKind::Service,
        requires: HardwarePredicates::NONE,
        after: Cow::Borrowed(&[]),
        mounts: Cow::Borrowed(&[]),
        restart: RestartPolicy::Never,
        restart_backoff_ms: 100,
        restart_backoff_max_ms: 500,
        burst_limit: 3,
        burst_window_ms: 10_000,
        stop_timeout_ms: 200,
        critical: Criticality::None,
        escalation: EscalationAction::Halt,
        oom_tier: OomTier::User,
        dynamic_mount: false,
        capabilities: CapabilityCeiling::EMPTY,
        exposes: Cow::Borrowed(&[]),
        routes: Cow::Borrowed(&[]),
        sockets: Cow::Borrowed(&[]),
    }
}

#[test]
fn lazy_tcp_and_vsock_socket_activation_preserves_first_packet() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1, 2]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    let mut tcp_svc = base_node(
        "/svc/http",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/http"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    tcp_svc.capabilities.network = NetRights::TCP;
    tcp_svc.capabilities.tcp_ports = PortCeiling::Set(Cow::Borrowed(&[8080]));
    tcp_svc.sockets = Cow::Borrowed(&[SocketActivationSpec::Tcp {
        address: IpAddrSpec::V4([0, 0, 0, 0]),
        port: 8080,
        backlog: 128,
    }]);

    let mut vsock_svc = base_node(
        "/svc/rpc",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/rpc"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    vsock_svc.capabilities.vsock_ports = PortCeiling::Set(Cow::Borrowed(&[5555]));
    vsock_svc.sockets = Cow::Borrowed(&[SocketActivationSpec::Vsock {
        port: 5555,
        backlog: 64,
    }]);

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, tcp_svc, vsock_svc]),
        },
    )
    .expect("topology validates");

    tasks.run_to_completion(sup.boot()).expect("boot");

    // Zero stores allocated at boot for lazy services!
    assert_eq!(rt.spawn_count("/svc/http"), 0);
    assert_eq!(rt.spawn_count("/svc/rpc"), 0);
    assert_eq!(sup.status_of("/svc/http"), Some(ComponentStatus::Unstarted));
    assert_eq!(sup.status_of("/svc/rpc"), Some(ComponentStatus::Unstarted));

    // First inbound TCP packet wakes listener -> instantiates /svc/http with live listener intact.
    rt.deliver_tcp_packet(8080, b"GET / HTTP/1.1\r\n");
    tasks.run_to_completion(sup.step_once()).unwrap();
    assert_eq!(rt.spawn_count("/svc/http"), 1);
    assert_eq!(sup.status_of("/svc/http"), Some(ComponentStatus::Running));
    {
        let st = rt.state.borrow();
        let rec = &st.spawned[0];
        assert_eq!(rec.sockets.len(), 1);
        let BoundSocket::Tcp(listener) = &rec.sockets[0] else {
            panic!("expected TCP listener handoff");
        };
        assert_eq!(listener.port, 8080);
        assert_eq!(
            listener.queued_packets.borrow().front().map(Vec::as_slice),
            Some(&b"GET / HTTP/1.1\r\n"[..]),
            "first TCP packet must survive lazy activation intact"
        );
    }

    // First inbound vsock connection wakes listener -> instantiates /svc/rpc with zero packet loss.
    rt.deliver_vsock_packet(5555, b"RPC-HELLO");
    tasks.run_to_completion(sup.step_once()).unwrap();
    assert_eq!(rt.spawn_count("/svc/rpc"), 1);
    assert_eq!(sup.status_of("/svc/rpc"), Some(ComponentStatus::Running));
    {
        let st = rt.state.borrow();
        let rec = &st.spawned[1];
        let BoundSocket::Vsock(listener) = &rec.sockets[0] else {
            panic!("expected vsock listener handoff");
        };
        assert_eq!(listener.port, 5555);
        assert_eq!(
            listener.queued_packets.borrow().front().map(Vec::as_slice),
            Some(&b"RPC-HELLO"[..]),
            "first vsock packet must survive lazy activation intact"
        );
    }
}

#[test]
fn lazy_wit_ipc_channel_activates_provider_on_first_frame_with_zero_loss() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1, 2]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    let mut provider = base_node(
        "/svc/kv",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/kv"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    provider.startup = StartupPolicy::Lazy;
    provider.exposes = Cow::Borrowed(&[ExposeSpec {
        interface: Cow::Borrowed("helios:demo/kv"),
        channel: Cow::Borrowed("kv-server"),
    }]);

    let mut consumer = base_node(
        "/app/cli",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/cli"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    consumer.startup = StartupPolicy::Eager;
    consumer.capabilities.wit_interfaces =
        NameCeiling::Set(Cow::Borrowed(&[Cow::Borrowed("helios:demo/kv")]));
    consumer.routes = Cow::Borrowed(&[RouteSpec {
        interface: Cow::Borrowed("helios:demo/kv"),
        provider_index: 1,
        provider_moniker: Cow::Borrowed("/svc/kv"),
        provider_channel: Cow::Borrowed("kv-server"),
        consumer_channel: Cow::Borrowed("kv-client"),
    }]);

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, provider, consumer]),
        },
    )
    .expect("valid topology");

    tasks.run_to_completion(sup.boot()).expect("boot");

    // Consumer started eagerly; lazy provider has NOT been instantiated yet!
    assert_eq!(rt.spawn_count("/app/cli"), 1);
    assert_eq!(rt.spawn_count("/svc/kv"), 0);
    assert_eq!(sup.status_of("/svc/kv"), Some(ComponentStatus::Unstarted));

    // Consumer sends the first IPC/WIT frame across its pre-created channel.
    let cli_end = rt.state.borrow().spawned[0]
        .ipc
        .get("kv-client")
        .expect("consumer received pre-created IPC endpoint")
        .clone();
    tasks
        .run_to_completion(cli_end.write(b"SET k=v\n".to_vec()))
        .expect("write first frame");
    tasks.run_to_completion(sup.step_once()).unwrap();

    // First frame activated `/svc/kv` and delivered the exact first packet!
    assert_eq!(rt.spawn_count("/svc/kv"), 1);
    assert_eq!(sup.status_of("/svc/kv"), Some(ComponentStatus::Running));
    let srv_end = rt.state.borrow().spawned[1]
        .ipc
        .get("kv-server")
        .expect("provider received live endpoint")
        .clone();
    let received = tasks
        .run_to_completion(srv_end.read(1024))
        .expect("read first frame");
    assert_eq!(received.as_deref(), Some(&b"SET k=v\n"[..]));

    // Bidirectional reply flows seamlessly back through the live bridge.
    tasks
        .run_to_completion(srv_end.write(b"OK\n".to_vec()))
        .expect("write reply");
    let reply = tasks
        .run_to_completion(cli_end.read(1024))
        .expect("read reply");
    assert_eq!(reply.as_deref(), Some(&b"OK\n"[..]));
}

#[test]
fn eager_hardware_predicates_and_hotplug_plus_oneshot_mount_ordering() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1, 2, 3]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();
    root.mounts = Cow::Borrowed(&[MountSpec {
        source: MountSourceSpec::Memory,
        path: Cow::Borrowed("/var/data"),
        sharing: MountSharingSpec::Shared,
        read_only: false,
        compress: None,
        commit: None,
        max_inline: None,
    }]);

    let mut setup = base_node(
        "/setup",
        Some(0),
        RunnerSpec::Exec(ExecRunnerSpec {
            program: Cow::Borrowed("/bin/migrate"),
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    setup.startup = StartupPolicy::Eager;
    setup.lifecycle = LifecycleKind::Oneshot;

    let mut server = base_node(
        "/server",
        Some(0),
        RunnerSpec::Oci(OciRunnerSpec {
            image: None,
            rootfs: Some(Cow::Borrowed("/oci/app")),
            store: None,
            hostname: Cow::Borrowed("app"),
            uid: 0,
            gid: 0,
            entrypoint: Cow::Borrowed(&[Cow::Borrowed("/bin/app")]),
            cmd: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            mounts: Cow::Borrowed(&[]),
        }),
    );
    server.capabilities.directories =
        Cow::Owned(vec![helios_component_manager::DirectoryGrantSpec {
            source: Cow::Borrowed("/oci/app"),
            guest: Cow::Borrowed("/oci/app"),
            rights: FsRights::READ.union(FsRights::EXECUTE),
        }]);
    server.startup = StartupPolicy::Eager;
    server.after = Cow::Borrowed(&[1]);

    let mut compositor = base_node(
        "/compositor",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/compositor"),
            sharding: WasmSharding::Singleton,
            provider: Some(ProviderSlot::Surface),
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    compositor.startup = StartupPolicy::Eager;
    compositor.requires = HardwarePredicates {
        display: true,
        input: true,
        ..HardwarePredicates::NONE
    };

    // Boot with display=true, input=false -> compositor must wait for hardware hotplug.
    let rt = MockRuntime::new(HardwareInventorySnapshot {
        display: true,
        input: false,
        ..HardwareInventorySnapshot::default()
    });
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, setup, server, compositor]),
        },
    )
    .expect("valid topology");

    // Schedule oneshot `/setup` to complete cleanly once spawned.
    let rt_finish = rt.clone();
    tasks.spawn(async move {
        loop {
            if rt_finish.spawn_count("/setup") == 1 {
                rt_finish.finish_child("/setup", ExitOutcome::Exited(0));
                break;
            }
            futures_lite::future::yield_now().await;
        }
    });

    tasks.run_to_completion(sup.boot()).expect("boot");

    // Verify exact ordering: mount `/var/data` -> oneshot `/setup` -> dependent OCI `/server` -> `signal_ready`.
    assert_eq!(
        rt.state.borrow().events_log,
        vec![
            "mount:/var/data",
            "spawn:/setup",
            "spawn:/server",
            "signal_ready"
        ]
    );
    assert_eq!(rt.state.borrow().spawned[0].runner_kind, "exec");
    assert_eq!(rt.state.borrow().spawned[1].runner_kind, "oci");
    assert!(rt.state.borrow().spawned[1].instance_id > 0);
    assert_eq!(sup.status_of("/setup"), Some(ComponentStatus::Completed));
    assert_eq!(sup.status_of("/server"), Some(ComponentStatus::Running));
    assert_eq!(
        sup.status_of("/compositor"),
        Some(ComponentStatus::Unstarted)
    );

    // Hotplug input device -> compositor activates!
    rt.push_hardware(HardwareInventorySnapshot {
        display: true,
        input: true,
        ..HardwareInventorySnapshot::default()
    });
    tasks.run_to_completion(sup.step_once()).unwrap();
    assert_eq!(sup.status_of("/compositor"), Some(ComponentStatus::Running));
}

#[test]
fn restart_exponential_backoff_burst_circuit_breaker_and_critical_system_escalation() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    let mut drv = base_node(
        "/drivers/blk",
        Some(0),
        RunnerSpec::Vm(VmRunnerSpec {
            kernel: Cow::Borrowed("/boot/Image"),
            initramfs: None,
            disk: None,
            memory_mib: 64,
            cpus: 1,
            cmdline: None,
            rootfs_dir: None,
            share_dirs: Cow::Borrowed(&[]),
        }),
    );
    drv.capabilities.machine = MachineRights::VIRTUALIZE;
    drv.capabilities.directories = Cow::Owned(vec![helios_component_manager::DirectoryGrantSpec {
        source: Cow::Borrowed("/boot"),
        guest: Cow::Borrowed("/boot"),
        rights: FsRights::READ,
    }]);
    drv.startup = StartupPolicy::Eager;
    drv.restart = RestartPolicy::OnFailure;
    drv.restart_backoff_ms = 100;
    drv.restart_backoff_max_ms = 250;
    drv.burst_limit = 3;
    drv.burst_window_ms = 10_000;
    drv.critical = Criticality::System;
    drv.escalation = EscalationAction::Reboot;

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, drv]),
        },
    )
    .expect("valid topology");

    tasks.run_to_completion(sup.boot()).expect("boot");
    assert_eq!(rt.spawn_count("/drivers/blk"), 1);

    // Crash 4 times -> 3 restarts with exponential backoff (100, 200, 250 capped), 4th trips circuit breaker!
    for attempt in 0..3 {
        rt.finish_child("/drivers/blk", ExitOutcome::Exited(1));
        tasks.run_to_completion(sup.step_once()).unwrap(); // ChildExited -> schedules restart
        tasks.run_to_completion(sup.step_once()).unwrap(); // RestartTimerFired -> respawns
        assert_eq!(rt.spawn_count("/drivers/blk"), attempt + 2);
    }
    assert_eq!(rt.state.borrow().sleeps_ms, vec![100, 200, 250]);

    // 4th crash trips burst_limit=3 -> critical="system" triggers escalate_fatal(Reboot).
    let expected_last_id = sup
        .instance_id_of("/drivers/blk")
        .expect("running child must have an instance_id before exiting");
    rt.finish_child("/drivers/blk", ExitOutcome::Exited(2));
    let err = tasks
        .run_to_completion(sup.step_once())
        .expect_err("4th crash must escalate fatally");
    assert!(matches!(err, SupervisorError::FatalEscalated { .. }));
    assert_eq!(sup.status_of("/drivers/blk"), Some(ComponentStatus::Failed));
    assert_eq!(sup.restarts_of("/drivers/blk"), Some(3));
    let reports = &rt.state.borrow().fatal_reports;
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].component, "/drivers/blk");
    assert_eq!(reports[0].instance_id, Some(expected_last_id));
    assert_eq!(reports[0].restart_count, 3);
    assert_eq!(reports[0].action, EscalationAction::Reboot);
}

#[test]
fn critical_parent_tears_down_and_restarts_enclosing_realm_with_graceful_stop_timeout() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    let mut realm = base_node("/apps", Some(0), RunnerSpec::Realm);
    realm.children_indices = Cow::Borrowed(&[2, 3]);
    realm.oom_tier = OomTier::User;

    let mut core = base_node(
        "/apps/core",
        Some(1),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/core"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    core.startup = StartupPolicy::Eager;
    core.restart = RestartPolicy::Never;
    core.critical = Criticality::Parent;

    let mut stubborn = base_node(
        "/apps/stubborn",
        Some(1),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/stubborn"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    stubborn.startup = StartupPolicy::Eager;
    stubborn.stop_timeout_ms = 150;

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    // Make `/apps/stubborn` ignore SIGTERM to prove SIGTERM -> stop_timeout -> SIGKILL escalation!
    rt.state
        .borrow_mut()
        .ignore_sigterm_monikers
        .push("/apps/stubborn".to_owned());

    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, realm, core, stubborn]),
        },
    )
    .expect("valid topology");

    tasks.run_to_completion(sup.boot()).expect("boot");
    assert_eq!(rt.spawn_count("/apps/core"), 1);
    assert_eq!(rt.spawn_count("/apps/stubborn"), 1);

    // `/apps/core` fails unrecoverably -> enclosing `/apps` realm is torn down and restarted!
    rt.finish_child("/apps/core", ExitOutcome::Trapped);
    tasks
        .run_to_completion(sup.step_once())
        .expect("parent realm reset succeeds");

    // Verify `/apps/stubborn` got SIGTERM, waited 150ms stop_timeout, then got SIGKILL!
    let first_stubborn_signals = rt.state.borrow().spawned[1].signals.borrow().clone();
    assert_eq!(first_stubborn_signals, vec![SIGTERM, SIGKILL]);
    assert!(rt.state.borrow().sleeps_ms.contains(&150));

    // Verify enclosing `/apps` realm restarted both children cleanly!
    assert_eq!(sup.restarts_of("/apps"), Some(1));
    assert_eq!(rt.spawn_count("/apps/core"), 2);
    assert_eq!(rt.spawn_count("/apps/stubborn"), 2);
    assert_eq!(sup.status_of("/apps/core"), Some(ComponentStatus::Running));
    assert_eq!(
        sup.status_of("/apps/stubborn"),
        Some(ComponentStatus::Running)
    );

    // Verify live inspect snapshots captured state transitions and instance IDs!
    let snapshots = &rt.state.borrow().inspect_snapshots;
    assert!(!snapshots.is_empty());
    let latest = snapshots.last().unwrap();
    let core_rec = latest.iter().find(|r| r.moniker == "/apps/core").unwrap();
    assert_eq!(core_rec.inspect_prefix, "apps/core");
    assert_eq!(core_rec.status, ComponentStatus::Running);
    assert!(core_rec.instance_id.is_some());
}

#[cfg(feature = "dynamic-components")]
#[test]
fn dynamic_components_mounts_bounded_subtree_rejects_escalation_and_unmounts_cleanly() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1, 2]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    let mut sandbox = base_node("/sandbox", Some(0), RunnerSpec::Realm);
    sandbox.children_indices = Cow::Borrowed(&[3]);
    sandbox.oom_tier = OomTier::User;
    sandbox.dynamic_mount = true;
    sandbox.capabilities.network = NetRights::TCP;
    sandbox.capabilities.tcp_ports = PortCeiling::Set(Cow::Borrowed(&[9000]));

    let mut locked = base_node("/locked", Some(0), RunnerSpec::Realm);
    locked.dynamic_mount = false;

    let mut static_trigger = base_node(
        "/sandbox/static-trigger",
        Some(1),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/trigger"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    static_trigger.startup = StartupPolicy::Lazy;
    static_trigger.restart = RestartPolicy::Never;
    static_trigger.critical = Criticality::Parent;

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, sandbox, locked, static_trigger]),
        },
    )
    .expect("valid topology");

    tasks.run_to_completion(sup.boot()).expect("boot");

    // Refuses dynamic mount on a realm without `dynamic_mount = true`.
    let mut denied_map = BTreeMap::new();
    denied_map.insert(
        "/locked/app".to_owned(),
        r#"
runner = "wasm"
program = "/bin/app"
"#
        .to_owned(),
    );
    let err = tasks
        .run_to_completion(sup.mount_dynamic_map("/locked", denied_map))
        .expect_err("dynamic mount must be rejected when dynamic_mount=false");
    assert!(err.to_string().contains("dynamic_mount = true"));

    // Refuses capability escalation in dynamic subtree (requests UDP & port 9999 outside /sandbox ceiling).
    let mut escalated_map = BTreeMap::new();
    escalated_map.insert(
        "/sandbox/bad".to_owned(),
        r#"
runner = "wasm"
program = "/bin/bad"
[capabilities]
network = ["tcp", "udp"]
tcp_ports = [9999]
"#
        .to_owned(),
    );
    let err = tasks
        .run_to_completion(sup.mount_dynamic_map("/sandbox", escalated_map))
        .expect_err("capability escalation in dynamic subtree must fail");
    assert!(err.to_string().contains("capability escalation"));

    // Accepts valid bounded dynamic subtree, starts eager child, publishes inspect, and unmounts cleanly.
    let mut valid_map = BTreeMap::new();
    valid_map.insert(
        "/sandbox/plugin".to_owned(),
        r#"
runner = "wasm"
program = "/bin/dyn-plugin"
startup = "eager"
[capabilities]
network = ["tcp"]
tcp_ports = [9000]
"#
        .to_owned(),
    );
    let mounted = tasks
        .run_to_completion(sup.mount_dynamic_map("/sandbox", valid_map))
        .expect("valid bounded dynamic subtree mounts");
    assert_eq!(mounted, "/sandbox/plugin");
    assert_eq!(rt.spawn_count("/sandbox/plugin"), 1);
    assert_eq!(
        sup.status_of("/sandbox/plugin"),
        Some(ComponentStatus::Running)
    );
    assert_eq!(sup.dynamic_subtree_monikers(), vec!["/sandbox/plugin"]);

    tasks
        .run_to_completion(sup.unmount_dynamic("/sandbox/plugin"))
        .expect("dynamic subtree unmounts cleanly");
    assert_eq!(sup.status_of("/sandbox/plugin"), None);
    assert!(
        !sup.inspect_records()
            .iter()
            .any(|rec| rec.moniker == "/sandbox/plugin"),
        "unmounted dynamic component must disappear from /components/* inspect"
    );
    assert!(sup.dynamic_subtree_monikers().is_empty());

    // Rejects moniker escape outside the parent realm (`/escape/app` under `/sandbox`).
    let mut escaped_map = BTreeMap::new();
    escaped_map.insert(
        "/escape/app".to_owned(),
        r#"
runner = "wasm"
program = "/bin/escape"
"#
        .to_owned(),
    );
    let err = tasks
        .run_to_completion(sup.mount_dynamic_map("/sandbox", escaped_map))
        .expect_err("moniker outside enclosing realm must be rejected");
    assert!(err.to_string().contains("direct child"));

    // Rejects out-of-bounds `node.after` index in `validate_dynamic_subtree` without panicking.
    let mut bad_after_node = base_node(
        "/sandbox/bad-after",
        None,
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/bad-after"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    bad_after_node.after = Cow::Borrowed(&[99]);
    let bad_after_err = helios_component_manager::validate_dynamic_subtree(
        sup.node_by_moniker("/sandbox").unwrap(),
        &ComponentTopology {
            nodes: Cow::Owned(vec![bad_after_node]),
        },
    )
    .expect_err("out-of-bounds `after` index must return UnknownDependency");
    assert!(matches!(
        bad_after_err,
        helios_component_manager::ValidationError::UnknownDependency {
            dependency_index: 99,
            ..
        }
    ));

    // Remounting the previously unmounted moniker `/sandbox/plugin` succeeds cleanly,
    // and duplicate socket collision against an active dynamic component is rejected!
    let mut remount_map = BTreeMap::new();
    remount_map.insert(
        "/sandbox/plugin".to_owned(),
        r#"
runner = "wasm"
program = "/bin/dyn-plugin"
startup = "eager"
[capabilities]
network = ["tcp"]
tcp_ports = [9000]
[[sockets]]
kind = "tcp"
address = "0.0.0.0"
port = 9000
"#
        .to_owned(),
    );
    let remounted = tasks
        .run_to_completion(sup.mount_dynamic_map("/sandbox", remount_map))
        .expect("remount after unmount must succeed");
    assert_eq!(remounted, "/sandbox/plugin");
    assert_eq!(rt.spawn_count("/sandbox/plugin"), 2);

    let mut duplicate_sock_map = BTreeMap::new();
    duplicate_sock_map.insert(
        "/sandbox/clash".to_owned(),
        r#"
runner = "wasm"
program = "/bin/clash"
[capabilities]
network = ["tcp"]
tcp_ports = [9000]
[[sockets]]
kind = "tcp"
address = "0.0.0.0"
port = 9000
"#
        .to_owned(),
    );
    let clash_err = tasks
        .run_to_completion(sup.mount_dynamic_map("/sandbox", duplicate_sock_map))
        .expect_err("duplicate TCP socket against active component must fail");
    assert!(clash_err.to_string().contains("duplicate socket binding"));

    // Unmount `/sandbox/plugin`, verify dynamic root `critical = "parent"` is REJECTED,
    // then trigger a `critical = "parent"` failure on the static sibling `/sandbox/static-trigger`
    // to prove parent realm reset does NOT revive the unmounted dynamic subtree!
    tasks
        .run_to_completion(sup.unmount_dynamic("/sandbox/plugin"))
        .expect("second unmount succeeds");
    let mut forbidden_parent_crit = BTreeMap::new();
    forbidden_parent_crit.insert(
        "/sandbox/trigger".to_owned(),
        r#"
runner = "wasm"
program = "/bin/trigger"
startup = "eager"
restart = "never"
critical = "parent"
"#
        .to_owned(),
    );
    let err = tasks
        .run_to_completion(sup.mount_dynamic_map("/sandbox", forbidden_parent_crit))
        .expect_err("dynamic subtree root must not declare critical = \"parent\"");
    assert!(err.to_string().contains("critical = \"parent\""));

    // Dynamic subtree child `critical = "parent"` resets ONLY its dynamic realm, never `/sandbox`.
    let mut bounded_realm_map = BTreeMap::new();
    bounded_realm_map.insert(
        "/sandbox/sub".to_owned(),
        r#"
runner = "realm"
"#
        .to_owned(),
    );
    bounded_realm_map.insert(
        "/sandbox/sub/worker".to_owned(),
        r#"
runner = "wasm"
program = "/bin/worker"
startup = "eager"
restart = "never"
critical = "parent"
"#
        .to_owned(),
    );
    tasks
        .run_to_completion(sup.mount_dynamic_map("/sandbox", bounded_realm_map))
        .expect("descendant critical=parent inside dynamic realm mounts");
    rt.finish_child("/sandbox/sub/worker", ExitOutcome::Trapped);
    tasks
        .run_to_completion(sup.step_once())
        .expect("dynamic realm reset succeeds");
    assert_eq!(sup.restarts_of("/sandbox/sub"), Some(1));
    assert_eq!(sup.restarts_of("/sandbox"), Some(0));
    tasks
        .run_to_completion(sup.unmount_dynamic("/sandbox/sub"))
        .expect("unmount dynamic sub realm");

    // Static sibling `/sandbox/static-trigger` resets `/sandbox` without reviving unmounted `/sandbox/plugin`.
    tasks
        .run_to_completion(sup.start_component("/sandbox/static-trigger"))
        .expect("start static trigger");
    rt.finish_child("/sandbox/static-trigger", ExitOutcome::Trapped);
    tasks
        .run_to_completion(sup.step_once())
        .expect("parent realm reset succeeds");
    assert_eq!(
        rt.spawn_count("/sandbox/plugin"),
        2,
        "parent realm reset must never revive an unmounted dynamic subtree"
    );
    assert_eq!(sup.status_of("/sandbox/plugin"), None);
}

#[test]
fn boot_with_pre_ready_hook_installs_providers_before_hook_and_services_after() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1, 2, 3]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    let mut compiler = base_node(
        "/compiler",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/compiler.cwasm"),
            sharding: WasmSharding::Singleton,
            provider: Some(ProviderSlot::Compiler),
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    compiler.startup = StartupPolicy::Lazy;

    let mut compositor = base_node(
        "/compositor",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/compositor"),
            sharding: WasmSharding::Singleton,
            provider: Some(ProviderSlot::Surface),
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    compositor.startup = StartupPolicy::Eager;
    compositor.restart = RestartPolicy::Always;
    compositor.restart_backoff_ms = 50;
    compositor.requires = HardwarePredicates {
        display: true,
        input: true,
        ..Default::default()
    };

    let mut debugger = base_node(
        "/debugger",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/debugger"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    debugger.startup = StartupPolicy::Eager;

    let rt = MockRuntime::new(HardwareInventorySnapshot {
        display: true,
        input: true,
        ..Default::default()
    });
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, compiler, compositor, debugger]),
        },
    )
    .expect("valid topology");

    let rt_hook = rt.clone();
    tasks
        .run_to_completion(sup.boot_with_pre_ready_hook(|| async move {
            rt_hook
                .state
                .borrow_mut()
                .events_log
                .push("rc.nu".to_owned());
            Ok(())
        }))
        .expect("boot_with_pre_ready_hook succeeds");

    let log = rt.state.borrow().events_log.clone();
    let compiler_pos = log
        .iter()
        .position(|e| e == "provider:compiler:/compiler")
        .expect("compiler installed");
    let compositor_pos = log
        .iter()
        .position(|e| e == "provider:surface:/compositor")
        .expect("compositor installed");
    let rc_pos = log
        .iter()
        .position(|e| e == "rc.nu")
        .expect("pre-ready hook ran");
    let debugger_pos = log
        .iter()
        .position(|e| e == "spawn:/debugger")
        .expect("debugger spawned");
    let ready_pos = log
        .iter()
        .position(|e| e == "signal_ready")
        .expect("signal_ready emitted");

    assert!(compiler_pos < rc_pos && compositor_pos < rc_pos);
    assert!(rc_pos < debugger_pos && debugger_pos < ready_pos);

    // Unexpected `ProviderOutcome::Exited` restarts compositor when `restart = "always"`.
    let exit_tx = rt
        .state
        .borrow()
        .providers
        .iter()
        .find(|p| p.slot == ProviderSlot::Surface)
        .unwrap()
        .exit_tx
        .clone();
    exit_tx.try_send(ProviderOutcome::Exited).unwrap();
    tasks.run_to_completion(sup.step_once()).unwrap(); // ProviderExited -> schedules restart
    tasks.run_to_completion(sup.step_once()).unwrap(); // RestartTimerFired -> reinstalls
    assert_eq!(sup.restarts_of("/compositor"), Some(1));
    assert_eq!(
        rt.state
            .borrow()
            .providers
            .iter()
            .filter(|p| p.slot == ProviderSlot::Surface)
            .count(),
        2
    );
}

#[test]
fn lazy_socket_only_topology_stays_active_in_run_until_done() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    let mut svc = base_node(
        "/svc",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/svc"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    svc.startup = StartupPolicy::Lazy;
    svc.capabilities.network = NetRights::TCP;
    svc.capabilities.tcp_ports = PortCeiling::Set(Cow::Borrowed(&[8080]));
    svc.sockets = Cow::Borrowed(&[SocketActivationSpec::Tcp {
        address: IpAddrSpec::V4([0, 0, 0, 0]),
        port: 8080,
        backlog: 16,
    }]);

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, svc]),
        },
    )
    .expect("valid topology");

    tasks.run_to_completion(sup.boot()).expect("boot");
    assert_eq!(rt.spawn_count("/svc"), 0);

    // Drive `run_until_done` by one poll: it must stay Pending (not return Ready(()))
    // while `/svc`'s lazy listening socket is armed!
    {
        let mut cx = Context::from_waker(Waker::noop());
        let mut loop_fut = std::pin::pin!(sup.run_until_done());
        assert!(
            matches!(loop_fut.as_mut().poll(&mut cx), Poll::Pending),
            "lazy-socket-only topology must remain active in run_until_done()"
        );
    }

    // Deliver a TCP packet -> activates `/svc`; then stop `/svc` cleanly -> re-arms socket;
    // `run_until_done()` must STILL stay Pending!
    rt.deliver_tcp_packet(8080, b"PING");
    tasks.run_to_completion(sup.step_once()).unwrap();
    assert_eq!(rt.spawn_count("/svc"), 1);
    rt.finish_child("/svc", ExitOutcome::Exited(0));
    tasks.run_to_completion(sup.step_once()).unwrap();
    {
        let mut cx = Context::from_waker(Waker::noop());
        let mut loop_fut = std::pin::pin!(sup.run_until_done());
        assert!(
            matches!(loop_fut.as_mut().poll(&mut cx), Poll::Pending),
            "re-armed lazy socket must keep run_until_done() active"
        );
    }
}

#[test]
fn cancel_safe_event_loop_handles_control_and_exits_when_inactive() {
    use futures_lite::FutureExt as _;

    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    let mut svc = base_node(
        "/svc",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/svc"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    svc.startup = StartupPolicy::Eager;
    svc.restart = RestartPolicy::Never;

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, svc]),
        },
    )
    .expect("supervisor");
    tasks.run_to_completion(sup.boot()).expect("boot");
    assert!(sup.has_active_work());
    assert_eq!(sup.status_of("/svc"), Some(ComponentStatus::Running));

    let (ctrl_tx, ctrl_rx) = async_channel::unbounded::<&'static str>();
    ctrl_tx.try_send("ping").expect("send control");

    // 1. Control message cancels only `recv_event()` (never mutates supervisor state).
    let mut handled_control = false;
    tasks.run_to_completion(async {
        enum Item<E> {
            Event(Option<E>),
            Control(&'static str),
        }
        let item = async { Item::Event(sup.recv_event().await) }
            .or(async { Item::Control(ctrl_rx.recv().await.expect("ctrl")) })
            .await;
        match item {
            Item::Control("ping") => handled_control = true,
            _ => panic!("expected control command first"),
        }
    });
    assert!(handled_control);
    assert!(sup.has_active_work());

    // 2. Child exits cleanly -> `handle_pending_event` runs to completion and `has_active_work()` becomes false.
    rt.finish_child("/svc", ExitOutcome::Exited(0));
    tasks.run_to_completion(async {
        while sup.has_active_work() {
            let Some(ev) = sup.recv_event().await else {
                break;
            };
            sup.handle_pending_event(ev).await.expect("handle event");
        }
    });
    assert!(!sup.has_active_work());
    assert_eq!(sup.status_of("/svc"), Some(ComponentStatus::Completed));
}

#[test]
fn ipc_routes_deliver_to_already_running_eager_and_lazy_providers_and_concurrent_consumers() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1, 2, 3, 4]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    // 1. Eager provider started BEFORE its consumer.
    let mut eager_provider = base_node(
        "/svc/eager-kv",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/kv"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    eager_provider.startup = StartupPolicy::Eager;
    eager_provider.exposes = Cow::Borrowed(&[ExposeSpec {
        interface: Cow::Borrowed("helios:demo/eager-kv"),
        channel: Cow::Borrowed("kv-srv"),
    }]);

    // 2. Lazy consumer connecting AFTER `/svc/eager-kv` is already Running.
    let mut late_consumer = base_node(
        "/app/late",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/late"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    late_consumer.startup = StartupPolicy::Lazy;
    late_consumer.capabilities.wit_interfaces =
        NameCeiling::Set(Cow::Borrowed(&[Cow::Borrowed("helios:demo/eager-kv")]));
    late_consumer.routes = Cow::Borrowed(&[RouteSpec {
        interface: Cow::Borrowed("helios:demo/eager-kv"),
        provider_index: 1,
        provider_moniker: Cow::Borrowed("/svc/eager-kv"),
        provider_channel: Cow::Borrowed("kv-srv"),
        consumer_channel: Cow::Borrowed("kv-cli"),
    }]);

    // 3. Lazy provider with two concurrent consumers.
    let mut lazy_provider = base_node(
        "/svc/lazy-kv",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/lazy-kv"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    lazy_provider.startup = StartupPolicy::Lazy;
    lazy_provider.exposes = Cow::Borrowed(&[ExposeSpec {
        interface: Cow::Borrowed("helios:demo/lazy-kv"),
        channel: Cow::Borrowed("lazy-srv"),
    }]);

    let mut consumer_a = base_node(
        "/app/c1",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/c1"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    consumer_a.startup = StartupPolicy::Eager;
    consumer_a.capabilities.wit_interfaces =
        NameCeiling::Set(Cow::Borrowed(&[Cow::Borrowed("helios:demo/lazy-kv")]));
    consumer_a.routes = Cow::Borrowed(&[RouteSpec {
        interface: Cow::Borrowed("helios:demo/lazy-kv"),
        provider_index: 3,
        provider_moniker: Cow::Borrowed("/svc/lazy-kv"),
        provider_channel: Cow::Borrowed("lazy-srv"),
        consumer_channel: Cow::Borrowed("c-ep"),
    }]);

    let mut consumer_b = consumer_a.clone();
    consumer_b.moniker = Cow::Borrowed("/app/c2");
    consumer_b.instance_name = Cow::Borrowed("app/c2");
    consumer_b.startup = StartupPolicy::Lazy;
    root.children_indices = Cow::Borrowed(&[1, 2, 3, 4, 5]);

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![
                root,
                eager_provider,
                late_consumer,
                lazy_provider,
                consumer_a,
                consumer_b,
            ]),
        },
    )
    .expect("valid topology");

    tasks.run_to_completion(sup.boot()).expect("boot");

    // Eager provider is already Running; now start `/app/late` and verify zero hang!
    assert_eq!(
        sup.status_of("/svc/eager-kv"),
        Some(ComponentStatus::Running)
    );
    tasks
        .run_to_completion(sup.start_component("/app/late"))
        .expect("start late consumer");
    let late_cli = rt.state.borrow().spawned[rt.last_spawned_for("/app/late")]
        .ipc
        .get("kv-cli")
        .unwrap()
        .clone();
    let eager_srv = rt.state.borrow().spawned[rt.last_spawned_for("/svc/eager-kv")]
        .ipc
        .get("kv-srv")
        .unwrap()
        .clone();
    tasks
        .run_to_completion(late_cli.write(b"HELLO-EAGER\n".to_vec()))
        .unwrap();
    let got = tasks.run_to_completion(eager_srv.read(1024)).unwrap();
    assert_eq!(got.as_deref(), Some(&b"HELLO-EAGER\n"[..]));
    tasks
        .run_to_completion(eager_srv.write(b"ACK-EAGER\n".to_vec()))
        .unwrap();
    let reply = tasks.run_to_completion(late_cli.read(1024)).unwrap();
    assert_eq!(reply.as_deref(), Some(&b"ACK-EAGER\n"[..]));

    // Start `/app/c2` while `/svc/lazy-kv` is still Unstarted; both c1 and c2 write concurrently!
    tasks
        .run_to_completion(sup.start_component("/app/c2"))
        .expect("start c2");
    assert_eq!(rt.spawn_count("/svc/lazy-kv"), 0);
    let c1_ep = rt.state.borrow().spawned[rt.last_spawned_for("/app/c1")]
        .ipc
        .get("c-ep")
        .unwrap()
        .clone();
    let c2_ep = rt.state.borrow().spawned[rt.last_spawned_for("/app/c2")]
        .ipc
        .get("c-ep")
        .unwrap()
        .clone();
    tasks
        .run_to_completion(c1_ep.write(b"FROM-C1\n".to_vec()))
        .unwrap();
    tasks
        .run_to_completion(c2_ep.write(b"FROM-C2\n".to_vec()))
        .unwrap();
    tasks.run_to_completion(sup.step_once()).unwrap();
    assert_eq!(rt.spawn_count("/svc/lazy-kv"), 1);

    let lazy_srv = rt.state.borrow().spawned[rt.last_spawned_for("/svc/lazy-kv")]
        .ipc
        .get("lazy-srv")
        .unwrap()
        .clone();
    let f1 = tasks.run_to_completion(lazy_srv.read(1024)).unwrap();
    let f2 = tasks.run_to_completion(lazy_srv.read(1024)).unwrap();
    assert_eq!(f1.as_deref(), Some(&b"FROM-C1\n"[..]));
    assert_eq!(f2.as_deref(), Some(&b"FROM-C2\n"[..]));

    // Restart `/app/c2` while `/svc/lazy-kv` is ALREADY Running -> new consumer endpoint works!
    tasks
        .run_to_completion(sup.restart_component("/app/c2"))
        .expect("restart c2");
    let c2_ep_new = rt.state.borrow().spawned[rt.last_spawned_for("/app/c2")]
        .ipc
        .get("c-ep")
        .unwrap()
        .clone();
    tasks
        .run_to_completion(c2_ep_new.write(b"LIVE-REQ\n".to_vec()))
        .unwrap();
    let f3 = tasks.run_to_completion(lazy_srv.read(1024)).unwrap();
    assert_eq!(f3.as_deref(), Some(&b"LIVE-REQ\n"[..]));
    tasks
        .run_to_completion(lazy_srv.write(b"LIVE-RESP\n".to_vec()))
        .unwrap();
    let r3 = tasks.run_to_completion(c2_ep_new.read(1024)).unwrap();
    assert_eq!(r3.as_deref(), Some(&b"LIVE-RESP\n"[..]));

    // Clean exit of lazy provider -> subsequent consumer frame re-activates it with zero loss!
    rt.finish_child("/svc/lazy-kv", ExitOutcome::Exited(0));
    tasks.run_to_completion(sup.step_once()).unwrap();
    assert_eq!(
        sup.status_of("/svc/lazy-kv"),
        Some(ComponentStatus::Completed)
    );
    tasks
        .run_to_completion(c2_ep_new.write(b"REACTIVATE\n".to_vec()))
        .unwrap();
    tasks.run_to_completion(sup.step_once()).unwrap();
    assert_eq!(rt.spawn_count("/svc/lazy-kv"), 2);
    let lazy_srv2 = rt.state.borrow().spawned[rt.last_spawned_for("/svc/lazy-kv")]
        .ipc
        .get("lazy-srv")
        .unwrap()
        .clone();
    let f4 = tasks.run_to_completion(lazy_srv2.read(1024)).unwrap();
    assert_eq!(f4.as_deref(), Some(&b"REACTIVATE\n"[..]));
}

#[test]
fn activating_socket_armed_component_via_start_or_ipc_reclaims_sockets_without_addr_in_use() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1, 2, 3]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    // 1. Lazy socket component activated explicitly via `start_component`.
    let mut http_svc = base_node(
        "/svc/http",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/http"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    http_svc.startup = StartupPolicy::Lazy;
    http_svc.capabilities.network = NetRights::TCP;
    http_svc.capabilities.tcp_ports = PortCeiling::Set(Cow::Borrowed(&[8080]));
    http_svc.sockets = Cow::Borrowed(&[SocketActivationSpec::Tcp {
        address: IpAddrSpec::V4([0, 0, 0, 0]),
        port: 8080,
        backlog: 64,
    }]);

    // 2. Lazy component with BOTH a vsock socket AND an exposed IPC channel, activated via IPC!
    let mut dual_svc = base_node(
        "/svc/dual",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/dual"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    dual_svc.startup = StartupPolicy::Lazy;
    dual_svc.capabilities.vsock_ports = PortCeiling::Set(Cow::Borrowed(&[7000]));
    dual_svc.sockets = Cow::Borrowed(&[SocketActivationSpec::Vsock {
        port: 7000,
        backlog: 32,
    }]);
    dual_svc.exposes = Cow::Borrowed(&[ExposeSpec {
        interface: Cow::Borrowed("helios:demo/dual"),
        channel: Cow::Borrowed("dual-srv"),
    }]);

    let mut caller = base_node(
        "/app/caller",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/caller"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    caller.startup = StartupPolicy::Eager;
    caller.capabilities.wit_interfaces =
        NameCeiling::Set(Cow::Borrowed(&[Cow::Borrowed("helios:demo/dual")]));
    caller.routes = Cow::Borrowed(&[RouteSpec {
        interface: Cow::Borrowed("helios:demo/dual"),
        provider_index: 2,
        provider_moniker: Cow::Borrowed("/svc/dual"),
        provider_channel: Cow::Borrowed("dual-srv"),
        consumer_channel: Cow::Borrowed("dual-cli"),
    }]);

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, http_svc, dual_svc, caller]),
        },
    )
    .expect("valid topology");

    tasks.run_to_completion(sup.boot()).expect("boot");
    assert_eq!(rt.state.borrow().tcp_bind_count, 1);
    assert_eq!(rt.state.borrow().vsock_bind_count, 1);

    // Explicit `start_component` on socket-armed `/svc/http` MUST reclaim without rebinding!
    tasks
        .run_to_completion(sup.start_component("/svc/http"))
        .expect("start_component must reclaim armed TCP socket without AddrInUse");
    assert_eq!(rt.state.borrow().tcp_bind_count, 1);
    assert_eq!(sup.status_of("/svc/http"), Some(ComponentStatus::Running));
    assert_eq!(
        rt.state.borrow().spawned[rt.last_spawned_for("/svc/http")]
            .sockets
            .len(),
        1
    );

    // IPC activation on socket-armed `/svc/dual` MUST reclaim vsock socket without AddrInUse!
    let cli = rt.state.borrow().spawned[rt.last_spawned_for("/app/caller")]
        .ipc
        .get("dual-cli")
        .unwrap()
        .clone();
    tasks
        .run_to_completion(cli.write(b"WAKE-BY-IPC".to_vec()))
        .unwrap();
    tasks
        .run_to_completion(sup.step_once())
        .expect("IpcActivated must reclaim armed vsock socket without AddrInUse");
    assert_eq!(rt.state.borrow().vsock_bind_count, 1);
    assert_eq!(sup.status_of("/svc/dual"), Some(ComponentStatus::Running));
    assert_eq!(
        rt.state.borrow().spawned[rt.last_spawned_for("/svc/dual")]
            .sockets
            .len(),
        1
    );
    let srv = rt.state.borrow().spawned[rt.last_spawned_for("/svc/dual")]
        .ipc
        .get("dual-srv")
        .unwrap()
        .clone();
    assert_eq!(
        tasks.run_to_completion(srv.read(1024)).unwrap().as_deref(),
        Some(&b"WAKE-BY-IPC"[..])
    );
}

#[test]
fn consecutive_failures_resets_after_burst_window_uptime() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    let mut svc = base_node(
        "/svc/worker",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/worker"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    svc.startup = StartupPolicy::Eager;
    svc.restart = RestartPolicy::OnFailure;
    svc.restart_backoff_ms = 100;
    svc.restart_backoff_max_ms = 1_000;
    svc.burst_limit = 5;
    svc.burst_window_ms = 10_000;

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, svc]),
        },
    )
    .expect("valid topology");

    tasks.run_to_completion(sup.boot()).expect("boot");

    // Two immediate crashes escalate backoff: 100ms, 200ms.
    for _ in 0..2 {
        rt.finish_child("/svc/worker", ExitOutcome::Exited(1));
        tasks.run_to_completion(sup.step_once()).unwrap();
        tasks.run_to_completion(sup.step_once()).unwrap();
    }
    assert_eq!(rt.state.borrow().sleeps_ms, vec![100, 200]);

    // Simulate healthy uptime >= burst_window_ms (10_000ms) -> backoff MUST reset to 100ms!
    rt.state.borrow_mut().now_ms += 10_000;
    rt.finish_child("/svc/worker", ExitOutcome::Exited(1));
    tasks.run_to_completion(sup.step_once()).unwrap();
    tasks.run_to_completion(sup.step_once()).unwrap();
    assert_eq!(rt.state.borrow().sleeps_ms, vec![100, 200, 100]);
}

#[test]
fn has_active_work_stays_true_for_lazy_providers_and_lazy_ipc_routes() {
    // 1. Topology with ONLY a lazy kernel provider (`compiler`).
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    let mut compiler = base_node(
        "/compiler",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/compiler.cwasm"),
            sharding: WasmSharding::Singleton,
            provider: Some(ProviderSlot::Compiler),
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    compiler.startup = StartupPolicy::Lazy;

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root.clone(), compiler]),
        },
    )
    .expect("valid topology");

    tasks.run_to_completion(sup.boot()).expect("boot");
    assert!(
        sup.has_active_work(),
        "installed lazy provider slot must keep has_active_work() true"
    );
    tasks.run_to_completion(sup.shutdown_all());
    assert!(
        !sup.has_active_work(),
        "shutdown_all() must clear has_active_work()"
    );

    // 2. Topology with lazy IPC provider targeted by an active route (no eager components).
    root.children_indices = Cow::Borrowed(&[1, 2]);
    let mut lazy_srv = base_node(
        "/svc/kv",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/kv"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    lazy_srv.startup = StartupPolicy::Lazy;
    lazy_srv.exposes = Cow::Borrowed(&[ExposeSpec {
        interface: Cow::Borrowed("helios:demo/kv"),
        channel: Cow::Borrowed("kv-srv"),
    }]);

    let mut lazy_cli = base_node(
        "/app/cli",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/cli"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    lazy_cli.startup = StartupPolicy::Lazy;
    lazy_cli.capabilities.wit_interfaces =
        NameCeiling::Set(Cow::Borrowed(&[Cow::Borrowed("helios:demo/kv")]));
    lazy_cli.routes = Cow::Borrowed(&[RouteSpec {
        interface: Cow::Borrowed("helios:demo/kv"),
        provider_index: 1,
        provider_moniker: Cow::Borrowed("/svc/kv"),
        provider_channel: Cow::Borrowed("kv-srv"),
        consumer_channel: Cow::Borrowed("kv-cli"),
    }]);

    let rt2 = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks2 = rt2.tasks.clone();
    let mut sup2 = Supervisor::new(
        rt2,
        ComponentTopology {
            nodes: Cow::Owned(vec![root, lazy_srv, lazy_cli]),
        },
    )
    .expect("valid topology");

    tasks2.run_to_completion(sup2.boot()).expect("boot");
    assert!(
        sup2.has_active_work(),
        "lazy IPC route target must keep has_active_work() true"
    );
    tasks2.run_to_completion(sup2.shutdown_all());
    assert!(!sup2.has_active_work());
}

#[test]
fn surface_provider_ipc_bridges_survive_fault_and_restart_without_stranding_consumers() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1, 2, 3]);
    root.oom_tier = OomTier::Protected;
    root.capabilities = full_root_ceiling();

    // 1. Ordinary helper service exposed to the surface provider via `[[use]]`.
    let mut telemetry = base_node(
        "/svc/telemetry",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/telemetry"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    telemetry.startup = StartupPolicy::Eager;
    telemetry.exposes = Cow::Borrowed(&[ExposeSpec {
        interface: Cow::Borrowed("helios:system/telemetry"),
        channel: Cow::Borrowed("telemetry-srv"),
    }]);

    // 2. Singleton `ProviderSlot::Surface` provider exposing `console-session` AND
    //    consuming `telemetry` over supervisor-routed IPC channels.
    let mut compositor = base_node(
        "/compositor",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/compositor"),
            sharding: WasmSharding::Singleton,
            provider: Some(ProviderSlot::Surface),
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    compositor.startup = StartupPolicy::Eager;
    compositor.restart = RestartPolicy::Always;
    compositor.restart_backoff_ms = 10;
    compositor.exposes = Cow::Borrowed(&[ExposeSpec {
        interface: Cow::Borrowed("helios:system/console-session"),
        channel: Cow::Borrowed("console-srv"),
    }]);
    compositor.capabilities.wit_interfaces =
        NameCeiling::Set(Cow::Borrowed(&[Cow::Borrowed("helios:system/telemetry")]));
    compositor.routes = Cow::Borrowed(&[RouteSpec {
        interface: Cow::Borrowed("helios:system/telemetry"),
        provider_index: 1,
        provider_moniker: Cow::Borrowed("/svc/telemetry"),
        provider_channel: Cow::Borrowed("telemetry-srv"),
        consumer_channel: Cow::Borrowed("telemetry-cli"),
    }]);

    // 3. Ordinary wasm consumer connecting to `/compositor`'s exposed IPC channel.
    let mut console_session = base_node(
        "/console-session",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/console-session"),
            sharding: WasmSharding::Singleton,
            provider: None,
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: false,
        }),
    );
    console_session.startup = StartupPolicy::Eager;
    console_session.capabilities.wit_interfaces =
        NameCeiling::Set(Cow::Borrowed(&[Cow::Borrowed(
            "helios:system/console-session",
        )]));
    console_session.routes = Cow::Borrowed(&[RouteSpec {
        interface: Cow::Borrowed("helios:system/console-session"),
        provider_index: 2,
        provider_moniker: Cow::Borrowed("/compositor"),
        provider_channel: Cow::Borrowed("console-srv"),
        consumer_channel: Cow::Borrowed("console-cli"),
    }]);

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, telemetry, compositor, console_session]),
        },
    )
    .expect("valid topology");

    tasks.run_to_completion(sup.boot()).expect("boot");
    assert_eq!(sup.status_of("/compositor"), Some(ComponentStatus::Running));
    assert_eq!(
        sup.status_of("/console-session"),
        Some(ComponentStatus::Running)
    );
    assert_eq!(
        sup.status_of("/svc/telemetry"),
        Some(ComponentStatus::Running)
    );

    // Verify generation 1 of `/compositor` received both its exposed and consumed IPC ends.
    let (gen1_exit_tx, gen1_console_srv, gen1_telemetry_cli) = {
        let st = rt.state.borrow();
        let rec = st
            .providers
            .iter()
            .find(|p| p.slot == ProviderSlot::Surface && p.moniker == "/compositor")
            .expect("surface provider installed");
        (
            rec.exit_tx.clone(),
            rec.ipc
                .get("console-srv")
                .expect("surface provider received exposed console-srv end")
                .clone(),
            rec.ipc
                .get("telemetry-cli")
                .expect("surface provider received consumer telemetry-cli end")
                .clone(),
        )
    };
    let consumer_ep = {
        let idx = rt.last_spawned_for("/console-session");
        rt.state.borrow().spawned[idx]
            .ipc
            .get("console-cli")
            .expect("consumer received console-cli end")
            .clone()
    };
    let telemetry_srv = {
        let idx = rt.last_spawned_for("/svc/telemetry");
        rt.state.borrow().spawned[idx]
            .ipc
            .get("telemetry-srv")
            .expect("telemetry service received telemetry-srv end")
            .clone()
    };

    // Bidirectional IPC: `/console-session` <-> `/compositor` (gen 1).
    tasks
        .run_to_completion(consumer_ep.write(b"hello-gen1".to_vec()))
        .expect("consumer write gen1");
    let req1 = tasks
        .run_to_completion(gen1_console_srv.read(64))
        .expect("surface read gen1")
        .expect("non-eof");
    assert_eq!(req1, b"hello-gen1");
    tasks
        .run_to_completion(gen1_console_srv.write(b"ack-gen1".to_vec()))
        .expect("surface reply gen1");
    let resp1 = tasks
        .run_to_completion(consumer_ep.read(64))
        .expect("consumer read gen1")
        .expect("non-eof");
    assert_eq!(resp1, b"ack-gen1");

    // Outbound IPC: `/compositor` (gen 1) -> `/svc/telemetry`.
    tasks
        .run_to_completion(gen1_telemetry_cli.write(b"metric-1".to_vec()))
        .expect("surface write telemetry");
    let metric1 = tasks
        .run_to_completion(telemetry_srv.read(64))
        .expect("telemetry read")
        .expect("non-eof");
    assert_eq!(metric1, b"metric-1");

    // Fault generation 1 of `/compositor` and close its old IPC write end (simulating store drop).
    gen1_exit_tx
        .try_send(ProviderOutcome::Faulted("compositor trapped".to_owned()))
        .expect("send fault");
    tasks.run_to_completion(sup.step_once()).unwrap(); // ProviderExited -> detaches bridge + schedules restart

    // Consumer sends a frame while `/compositor` is restarting; bridge must buffer it cleanly.
    tasks
        .run_to_completion(consumer_ep.write(b"queued-during-restart".to_vec()))
        .expect("consumer write during restart");

    // Restart timer fires and installs generation 2 of `/compositor`.
    tasks.run_to_completion(sup.step_once()).unwrap(); // RestartTimerFired -> installs gen 2
    assert_eq!(sup.restarts_of("/compositor"), Some(1));
    assert_eq!(sup.status_of("/compositor"), Some(ComponentStatus::Running));

    // Close dead gen 1 endpoint *after* gen 2 is attached to verify a late
    // `ProviderClosed { generation: 1 }` never clears gen 2's active bridge!
    gen1_console_srv.close_write();
    drop(gen1_console_srv);
    tasks.pump();

    let gen2_console_srv = {
        let st = rt.state.borrow();
        assert_eq!(
            st.providers
                .iter()
                .filter(|p| p.slot == ProviderSlot::Surface)
                .count(),
            2
        );
        st.providers
            .last()
            .expect("gen2 provider record")
            .ipc
            .get("console-srv")
            .expect("gen2 surface provider received console-srv end")
            .clone()
    };

    // Queued frame from before restart arrives on gen 2, and subsequent round-trips work!
    let queued = tasks
        .run_to_completion(gen2_console_srv.read(64))
        .expect("gen2 read queued")
        .expect("non-eof");
    assert_eq!(queued, b"queued-during-restart");
    tasks
        .run_to_completion(gen2_console_srv.write(b"ack-gen2".to_vec()))
        .expect("gen2 reply");
    let resp2 = tasks
        .run_to_completion(consumer_ep.read(64))
        .expect("consumer read gen2")
        .expect("non-eof");
    assert_eq!(resp2, b"ack-gen2");

    // Verify follow-up traffic continues flowing cleanly on gen 2.
    tasks
        .run_to_completion(consumer_ep.write(b"after-late-close".to_vec()))
        .expect("consumer write after late close");
    let req3 = tasks
        .run_to_completion(gen2_console_srv.read(64))
        .expect("gen2 read follow-up")
        .expect("non-eof");
    assert_eq!(req3, b"after-late-close");

    tasks.run_to_completion(sup.shutdown_all());
}

#[test]
fn audio_provider_activates_on_matching_device() {
    let mut root = base_node("/", None, RunnerSpec::Realm);
    root.children_indices = Cow::Borrowed(&[1]);
    root.capabilities = full_root_ceiling();
    root.oom_tier = OomTier::Plugin;

    let mut hda = base_node(
        "/hda-driver",
        Some(0),
        RunnerSpec::Wasm(WasmRunnerSpec {
            program: Cow::Borrowed("/bin/hda-driver"),
            sharding: WasmSharding::Singleton,
            provider: Some(ProviderSlot::Audio),
            args: Cow::Borrowed(&[]),
            env: Cow::Borrowed(&[]),
            cwd: None,
            optional: true,
        }),
    );
    hda.startup = StartupPolicy::Eager;
    hda.restart = RestartPolicy::Always;
    hda.oom_tier = OomTier::Plugin;
    hda.requires = HardwarePredicates {
        device_match: Some(Cow::Borrowed("pci:class=040300,vendor=8086")),
        ..HardwarePredicates::NONE
    };
    hda.capabilities.named_devices = NameCeiling::Any;

    let rt = MockRuntime::new(HardwareInventorySnapshot::default());
    let tasks = rt.tasks.clone();
    let mut sup = Supervisor::new(
        rt.clone(),
        ComponentTopology {
            nodes: Cow::Owned(vec![root, hda]),
        },
    )
    .expect("audio provider topology validates");
    tasks.run_to_completion(sup.boot()).expect("boot succeeds");

    // Driver waits until a matching Intel HDA controller appears.
    assert_eq!(
        sup.status_of("/hda-driver"),
        Some(ComponentStatus::Unstarted)
    );

    // Hot-plug an Intel ICH9 HD Audio controller: `/hda-driver` activates.
    rt.push_hardware(HardwareInventorySnapshot {
        devices: vec![helios_component_manager::DiscoveredDevice {
            name: "pci:0000:00:1b.0".to_owned(),
            hardware_id: "pci:class=040300,vendor=8086,device=293e".to_owned(),
        }],
        ..Default::default()
    });
    tasks.run_to_completion(sup.step_once()).unwrap();

    assert_eq!(sup.status_of("/hda-driver"), Some(ComponentStatus::Running));
    assert_eq!(
        rt.state
            .borrow()
            .providers
            .iter()
            .filter(|p| p.slot == ProviderSlot::Audio)
            .count(),
        1
    );

    tasks.run_to_completion(sup.shutdown_all());
}
