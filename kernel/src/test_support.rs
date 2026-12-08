//! Fixtures the kernel's own unit tests share.
//!
//! A platform value is the first thing most kernel code asks for, and a
//! test that needs one should not have to spell a whole `Cpu`
//! implementation out again.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use helios_hal::cpu::{Cpu, Instant, ProcessorId, Timebase, TimerInterrupt};
use helios_hal::critical_section::LocalInterruptsMasked;
use helios_hal::numa::{MemoryAffinity, NodeDistance, NodeId, NumaTopology};

use crate::memory::{Locality, NodeRun, UserMemoryPool};

/// The processor-local interrupt mask for the kernel's own unit tests.
///
/// `with_local_interrupts_masked` and [`LocalInterruptsMasked`] reach their
/// implementation by linkage, so a binary that links this crate has to install
/// one. Tracking the per-thread nesting depth mirrors a real backend's
/// interrupt flag: `mask` returns `true` on the outermost acquisition and
/// `restore` checks that guards drop in strict LIFO order, allowing tests to
/// observe nesting, unwind restoration, and whether interrupts are masked
/// across the idle re-test and `park_current`.
struct TestInterruptMask;

std::thread_local! {
    static LOCAL_MASK_DEPTH: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Whether the calling test thread currently holds a [`LocalInterruptsMasked`]
/// guard.
pub(crate) fn local_interrupts_masked() -> bool {
    LOCAL_MASK_DEPTH.with(|depth| depth.get() > 0)
}

/// Whether interrupts are currently enabled on the calling test thread.
pub(crate) fn test_interrupts_enabled() -> bool {
    !local_interrupts_masked()
}

impl helios_hal::critical_section::LocalInterruptMask for TestInterruptMask {
    fn mask() -> bool {
        LOCAL_MASK_DEPTH.with(|depth| {
            let previous = depth.get();
            depth.set(previous + 1);
            previous == 0
        })
    }

    unsafe fn restore(was_enabled: bool) {
        LOCAL_MASK_DEPTH.with(|depth| {
            let previous = depth.get();
            assert!(previous > 0, "test local interrupt mask depth underflowed");
            let next = previous - 1;
            depth.set(next);
            assert_eq!(
                was_enabled,
                next == 0,
                "test local interrupt mask restore token did not match nesting depth"
            );
        });
    }
}

helios_hal::critical_section::set_local_interrupt_mask_impl!(TestInterruptMask);
use helios_hal::entropy::{EntropyQuality, EntropyUnavailable};
use triomphe::Arc;

/// The feature probe of every test CPU: it reports exactly the features of
/// the build target's floor ISA level present and every higher level's absent,
/// so the level a test selects is the floor whatever processor the test host
/// has. A name no level of the target uses is unknown.
pub(crate) fn floor_only_probe(feature: &str) -> Option<bool> {
    let levels = helios_artifact::cwasm_target_isa_levels(env!("HELIOS_BUILD_TARGET"));
    let floor = levels.floor();
    levels
        .iter()
        .flat_map(helios_artifact::IsaLevel::features)
        .find(|candidate| candidate.probe_name() == feature)
        .map(|found| floor.features().any(|own| own == found))
}

/// A CPU whose only interesting behaviour is whether it has an
/// entropy source, and what that source produces.
#[derive(Clone, Copy)]
pub(crate) struct TestCpu {
    entropy: Option<u8>,
    timebase: Timebase,
}

impl TestCpu {
    pub(crate) fn with_entropy(fill: u8) -> Self {
        Self {
            entropy: Some(fill),
            timebase: Timebase::new(1_000_000),
        }
    }

    pub(crate) fn without_entropy() -> Self {
        Self {
            entropy: None,
            timebase: Timebase::new(1_000_000),
        }
    }
}

impl Cpu for TestCpu {
    type Hypervisor = core::convert::Infallible;
    type Native = core::convert::Infallible;
    const TIMER_INTERRUPT: TimerInterrupt = TimerInterrupt::Deadline;

    fn has_lazy_commit_virtual_memory(&self) -> bool {
        // The unit tests build on a hosted platform, where the operating
        // system commits a reservation lazily on its own. A test platform
        // that claimed otherwise could not stand in for any real backend:
        // every one of them reserves user memory this way.
        true
    }

    fn processor_count(&self) -> usize {
        1
    }

    fn bootstrap_processor(&self) -> ProcessorId {
        ProcessorId::new(0)
    }

    fn park_current(&self, _masked: LocalInterruptsMasked) {}

    type WakeOnlyMask = ();

    fn mask_to_wake_only(&self) {
        panic!("this test platform never freezes")
    }

    fn park_wake_only(&self, _: &core::sync::atomic::AtomicU8, _: u8) {
        panic!("this test platform never freezes")
    }

    fn start_processor(&self, _: ProcessorId) {}

    fn wake_processor(&self, _: ProcessorId) {}

    fn stop_current(&self) {
        panic!("test CPU never stops a processor")
    }

    fn restart_processor(&self, _: ProcessorId) {
        panic!("test CPU never restarts a processor")
    }

    fn now(&self) -> Instant {
        Instant::new(11)
    }

    fn timebase(&self) -> Timebase {
        self.timebase
    }

    fn set_deadline(&self, _: Instant) {}

    fn publish_executable(&self, _: *const u8, _: usize) {}

    fn unpublish_executable(&self, _: *const u8, _: usize) {}

    fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
        Some(floor_only_probe)
    }

    fn fill_entropy(&self, buffer: &mut [u8]) -> Result<EntropyQuality, EntropyUnavailable> {
        let fill = self.entropy.ok_or(EntropyUnavailable)?;
        buffer.fill(fill);
        Ok(EntropyQuality::Cryptographic)
    }

    fn shutdown(&self) -> ! {
        panic!("test CPU should not shut down")
    }

    fn reboot(&self) -> ! {
        panic!("test CPU should not reboot")
    }
}

/// A root DRBG seeded from the test CPU's entropy source, for a test that
/// builds something which draws from it at construction.
pub(crate) fn test_root_entropy() -> crate::RootEntropyHandle {
    crate::RootEntropyHandle::new(
        crate::RootEntropy::from_platform(
            &TestCpu::with_entropy(0x5a),
            None,
            None,
            crate::MachineGeneration::new(None),
        )
        .expect("the test CPU has an entropy source"),
    )
}

/// A timer whose base belongs to the processor the calling test thread
/// stands for, as [`crate::Executor::timer`] brings one online on every
/// processor, on a group of its own so no other test's sleeps share it.
pub(crate) fn test_timer<CpuImpl: Cpu + Clone>(cpu: CpuImpl) -> crate::Timer<CpuImpl> {
    let group = crate::ExecutorGroup::new(single_node_pool(cpu.processor_count()));
    crate::Executor::new(
        group,
        helios_hal::watchdog::ProgressCounter::new(),
        helios_hal::cpu::current_processor(),
    )
    .timer(cpu)
}

/// More sleeps than a timer held before #705, when its inbox and its
/// sleep-state pool each had 4096 entries and a push past either
/// panicked the kernel: three times that, and one more.
pub(crate) const PAST_THE_OLD_TIMER_CAPACITY: usize = 3 * 4096 + 1;

/// A waker that counts how many times it is woken.
#[derive(Default)]
pub(crate) struct CountingWaker(AtomicUsize);

impl CountingWaker {
    pub(crate) fn wakes(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl std::task::Wake for CountingWaker {
    fn wake(self: std::sync::Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Host memory each node of a test pool owns: enough for the per-processor
/// tables and task arenas of a few processors, and for the largest arena
/// the executor tests size, which is all the kernel's unit tests carve
/// from it.
pub(crate) const TEST_POOL_NODE_BYTES: usize = 256 << 20;

/// A user pool over a machine of `processors` processors on one node.
///
/// One pool per processor count for the whole test process: a test that
/// builds its executor or per-processor tables from it shares the host
/// block with the others that do, instead of leaking one per call.
pub(crate) fn single_node_pool(processors: usize) -> &'static UserMemoryPool {
    static POOLS: std::sync::Mutex<Vec<(usize, &'static UserMemoryPool)>> =
        std::sync::Mutex::new(Vec::new());
    let mut pools = POOLS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, pool)) = pools.iter().find(|(count, _)| *count == processors) {
        return pool;
    }
    let pool = TestMachine::round_robin(processors, 1).pool(TEST_POOL_NODE_BYTES);
    pools.push((processors, pool));
    pool
}

/// Node memory over one leaked, naturally aligned host block per node,
/// lent from the bottom, recording what comes back.
pub(crate) struct HostNodeMemory {
    /// Per node: `(next, end)`.
    nodes: core::cell::RefCell<Vec<(usize, usize)>>,
    /// Every `(start, bytes)` given back.
    returned: core::cell::RefCell<Vec<(usize, usize)>>,
    /// Per node: where its block starts and ends.
    regions: Vec<(usize, usize)>,
}

impl HostNodeMemory {
    pub(crate) fn new(nodes: usize, bytes_per_node: usize) -> Self {
        let regions: Vec<(usize, usize)> = (0..nodes)
            .map(|_| {
                let layout = core::alloc::Layout::from_size_align(bytes_per_node, bytes_per_node)
                    .expect("host node memory layout");
                // SAFETY: `layout` has a non-zero size; the block is
                // leaked, which is the life a test machine's memory has.
                let start = unsafe { alloc::alloc::alloc(layout) } as usize;
                assert!(start != 0, "host allocation for node memory failed");
                (start, start + bytes_per_node)
            })
            .collect();
        Self {
            nodes: core::cell::RefCell::new(regions.clone()),
            returned: core::cell::RefCell::new(Vec::new()),
            regions,
        }
    }

    /// Per node, the block its memory is in.
    pub(crate) fn regions(&self) -> &[(usize, usize)] {
        &self.regions
    }

    pub(crate) fn returned(&self) -> Vec<(usize, usize)> {
        self.returned.borrow().clone()
    }
}

impl crate::memory::NodeMemory for HostNodeMemory {
    fn lend(&self, node: NodeId, bytes: usize) -> Option<usize> {
        let mut nodes = self.nodes.borrow_mut();
        let (next, end) = &mut nodes[node.index()];
        let start = next.next_multiple_of(bytes);
        (start + bytes <= *end).then(|| {
            *next = start + bytes;
            start
        })
    }

    unsafe fn give_back(&self, start: usize, bytes: usize) {
        assert!(bytes.is_power_of_two(), "a piece is a power of two");
        self.returned.borrow_mut().push((start, bytes));
    }
}

/// A machine a test spells out: which node each processor is on and
/// the distance matrix. It names no memory affinity.
pub(crate) struct TestMachine {
    /// Index: processor.
    pub(crate) processor_nodes: Vec<usize>,
    /// Row-major, `node_count²`.
    pub(crate) distances: Vec<u8>,
}

impl TestMachine {
    /// `processors` processors spread round-robin over `nodes` nodes,
    /// every remote distance equal.
    pub(crate) fn round_robin(processors: usize, nodes: usize) -> Self {
        Self {
            processor_nodes: (0..processors).map(|processor| processor % nodes).collect(),
            distances: (0..nodes * nodes)
                .map(|cell| {
                    if cell / nodes == cell % nodes {
                        NodeDistance::LOCAL.get()
                    } else {
                        NodeDistance::UNIFORM_REMOTE.get()
                    }
                })
                .collect(),
        }
    }

    /// A user pool over this machine with `bytes_per_node` of host
    /// memory on every node, leaked because the kernel holds the
    /// machine's pool for the machine's life and a test process is that
    /// life. Per-processor tables and executors carve from it.
    pub(crate) fn pool(&self, bytes_per_node: usize) -> &'static UserMemoryPool {
        let runs: Vec<NodeRun> = (0..self.node_count())
            .map(|node| {
                let layout = core::alloc::Layout::from_size_align(bytes_per_node, bytes_per_node)
                    .expect("host pool layout");
                // SAFETY: a non-zero layout, leaked for the test machine's life.
                let start = unsafe { alloc::alloc::alloc(layout) } as usize;
                assert!(start != 0, "host allocation for the test pool failed");
                NodeRun {
                    start,
                    end: start + bytes_per_node,
                    node: NodeId::new(node),
                }
            })
            .collect();
        Box::leak(Box::new(UserMemoryPool::new(
            self,
            ProcessorId::new(0),
            &runs,
        )))
    }

    /// The machine's locality, leaked like [`Self::pool`]'s pool, with
    /// no user memory.
    pub(crate) fn locality(&self) -> &'static Locality {
        Box::leak(Box::new(Locality::new(self, &[])))
    }
}

impl NumaTopology for TestMachine {
    type MemoryAffinities<'a> = core::iter::Empty<MemoryAffinity>;

    fn node_count(&self) -> usize {
        self.distances.len().isqrt()
    }

    fn processor_count(&self) -> usize {
        self.processor_nodes.len()
    }

    fn processor_node(&self, processor: ProcessorId) -> NodeId {
        NodeId::new(self.processor_nodes[usize::from(processor.id())])
    }

    fn distance(&self, from: NodeId, to: NodeId) -> NodeDistance {
        NodeDistance::new(self.distances[from.index() * self.node_count() + to.index()])
    }

    fn memory_affinity(&self) -> Self::MemoryAffinities<'_> {
        core::iter::empty()
    }
}

/// A CPU whose clock a test moves by hand.
///
/// Its timebase is one tick per nanosecond, so a test that wants to
/// step past a two-second TTL says so in nanoseconds and does not have
/// to reason about a tick conversion at the same time.
#[derive(Clone)]
pub(crate) struct ManualClockCpu {
    nanos: Arc<AtomicU64>,
    timebase: Timebase,
}

impl ManualClockCpu {
    pub(crate) fn new() -> Self {
        Self {
            nanos: Arc::new(AtomicU64::new(0)),
            timebase: Timebase::new(1_000_000_000),
        }
    }

    /// Moves the clock forward by `nanos`.
    pub(crate) fn advance(&self, nanos: u64) {
        self.nanos.fetch_add(nanos, Ordering::Relaxed);
    }
}

impl Cpu for ManualClockCpu {
    type Hypervisor = core::convert::Infallible;
    type Native = core::convert::Infallible;
    const TIMER_INTERRUPT: TimerInterrupt = TimerInterrupt::Deadline;

    fn processor_count(&self) -> usize {
        1
    }

    fn bootstrap_processor(&self) -> ProcessorId {
        ProcessorId::new(0)
    }

    fn park_current(&self, _masked: LocalInterruptsMasked) {}

    type WakeOnlyMask = ();

    fn mask_to_wake_only(&self) {
        panic!("this test platform never freezes")
    }

    fn park_wake_only(&self, _: &core::sync::atomic::AtomicU8, _: u8) {
        panic!("this test platform never freezes")
    }

    fn start_processor(&self, _: ProcessorId) {}

    fn wake_processor(&self, _: ProcessorId) {}

    fn stop_current(&self) {
        panic!("test CPU never stops a processor")
    }

    fn restart_processor(&self, _: ProcessorId) {
        panic!("test CPU never restarts a processor")
    }

    fn now(&self) -> Instant {
        Instant::new(self.nanos.load(Ordering::Relaxed))
    }

    fn timebase(&self) -> Timebase {
        self.timebase
    }

    fn set_deadline(&self, _: Instant) {}

    fn publish_executable(&self, _: *const u8, _: usize) {}

    fn unpublish_executable(&self, _: *const u8, _: usize) {}

    fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
        Some(floor_only_probe)
    }

    fn fill_entropy(&self, _: &mut [u8]) -> Result<EntropyQuality, EntropyUnavailable> {
        Err(EntropyUnavailable)
    }

    fn shutdown(&self) -> ! {
        panic!("test CPU should not shut down")
    }

    fn reboot(&self) -> ! {
        panic!("test CPU should not reboot")
    }
}

/// A CPU that answers for a chosen slot out of a chosen processor count
/// and records every cross-processor wake it is asked to deliver.
///
/// SMP hand-off paths — the network RX demux placing a frame in another
/// processor's shard, above all — are only correct if they actually pull
/// the owning processor out of its idle park. That is invisible to a
/// single-processor fixture, so this one reports the topology the test
/// needs and keeps the IPIs for the test to assert on.
#[derive(Clone)]
pub(crate) struct RecordingSmpCpu {
    base: TestCpu,
    processors: usize,
    /// One machine's wake log: a clone is the same CPU, so it shares
    /// the record rather than starting a new one.
    woken: Arc<spin::Mutex<alloc::vec::Vec<ProcessorId>>>,
    /// Every deadline programmed, with the processor whose comparator
    /// it reached: the one executing `set_deadline`.
    deadlines: Arc<spin::Mutex<alloc::vec::Vec<(ProcessorId, u64)>>>,
}

impl RecordingSmpCpu {
    pub(crate) fn new(current: u16, processors: usize) -> Self {
        assert!(processors != 0, "test CPU needs at least one processor");
        assert!(
            usize::from(current) < processors,
            "test CPU slot {current} out of range for {processors} processors"
        );
        crate::test_processor_identity::set(ProcessorId::new(current));
        Self {
            base: TestCpu::without_entropy(),
            processors,
            woken: Arc::new(spin::Mutex::new(alloc::vec::Vec::new())),
            deadlines: Arc::new(spin::Mutex::new(alloc::vec::Vec::new())),
        }
    }

    /// The processors this CPU was asked to wake, in order.
    pub(crate) fn woken(&self) -> alloc::vec::Vec<ProcessorId> {
        self.woken.lock().clone()
    }

    /// The deadlines programmed so far, in ticks and in order, each
    /// with the processor whose comparator it reached.
    pub(crate) fn deadlines(&self) -> alloc::vec::Vec<(ProcessorId, u64)> {
        self.deadlines.lock().clone()
    }
}

impl Cpu for RecordingSmpCpu {
    type Hypervisor = core::convert::Infallible;
    type Native = core::convert::Infallible;
    const TIMER_INTERRUPT: TimerInterrupt = TimerInterrupt::Deadline;

    fn processor_count(&self) -> usize {
        self.processors
    }

    fn bootstrap_processor(&self) -> ProcessorId {
        ProcessorId::new(0)
    }

    fn park_current(&self, masked: LocalInterruptsMasked) {
        self.base.park_current(masked);
    }

    type WakeOnlyMask = <TestCpu as Cpu>::WakeOnlyMask;

    fn mask_to_wake_only(&self) -> Self::WakeOnlyMask {
        self.base.mask_to_wake_only()
    }

    fn park_wake_only(&self, word: &core::sync::atomic::AtomicU8, held: u8) {
        self.base.park_wake_only(word, held);
    }

    fn start_processor(&self, processor: ProcessorId) {
        self.base.start_processor(processor);
    }

    fn wake_processor(&self, processor: ProcessorId) {
        self.woken.lock().push(processor);
    }

    fn stop_current(&self) {
        self.base.stop_current();
    }

    fn restart_processor(&self, processor: ProcessorId) {
        self.base.restart_processor(processor);
    }

    fn now(&self) -> Instant {
        self.base.now()
    }

    fn timebase(&self) -> Timebase {
        self.base.timebase()
    }

    fn set_deadline(&self, deadline: Instant) {
        self.deadlines
            .lock()
            .push((helios_hal::cpu::current_processor(), deadline.ticks()));
    }

    fn publish_executable(&self, address: *const u8, len: usize) {
        self.base.publish_executable(address, len);
    }

    fn unpublish_executable(&self, address: *const u8, len: usize) {
        self.base.unpublish_executable(address, len);
    }

    fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
        self.base.native_feature_probe()
    }

    fn fill_entropy(&self, buffer: &mut [u8]) -> Result<EntropyQuality, EntropyUnavailable> {
        self.base.fill_entropy(buffer)
    }

    fn shutdown(&self) -> ! {
        self.base.shutdown()
    }

    fn reboot(&self) -> ! {
        self.base.reboot()
    }
}

/// A detached [`crate::ProfileSink`] for a subsystem under test.
///
/// Nothing reads it back; the histories exist so the subsystem's own
/// record calls run the same path they run on a live kernel.
pub(crate) fn test_profile_sink() -> crate::ProfileSink {
    crate::ProfileSink::new(
        crate::DEFAULT_PROFILE_STACK_CAPACITY,
        crate::DEFAULT_PERF_METRIC_CAPACITY,
    )
}

/// Machine-wide observation scope for subsystem tests below the
/// component host boundary.
pub(crate) fn test_observe_machine_cap() -> crate::MachineObservation {
    crate::MachineObservation
}

/// The uptime clock a test service reads, at a 1 GHz timebase whose
/// origin is the boot tick, so a tick is a nanosecond and a test can
/// state deadlines in either.
pub(crate) fn test_uptime_clock() -> crate::UptimeClock {
    crate::UptimeClock::new(0, Timebase::new(1_000_000_000))
}

/// Runtime state that answers the few questions a store asks and
/// records nothing.
///
/// Uptime is the raw tick count, which is what every other kernel test
/// fixture does: the tests that use this assert on ordering between
/// events, never on wall time. The network service is the one a
/// store's socket retirements are closed through, so a test that
/// drives a store's teardown can watch what it closed.
#[cfg(feature = "wasmtime-runtime")]
#[derive(Clone, Default)]
pub(crate) struct TestRuntimeState {
    network: Option<TestNetworkService>,
    orphaned_sockets: crate::RuntimeSocketRetirement,
}

#[cfg(feature = "wasmtime-runtime")]
impl TestRuntimeState {
    pub(crate) fn with_network(network: TestNetworkService) -> Self {
        Self {
            network: Some(network),
            orphaned_sockets: crate::RuntimeSocketRetirement::new(),
        }
    }

    pub(crate) fn orphaned_socket_retirement(&self) -> crate::RuntimeSocketRetirement {
        self.orphaned_sockets.clone()
    }
}

#[cfg(feature = "wasmtime-runtime")]
impl crate::component::ComponentRuntimeState for TestRuntimeState {
    fn uptime_nanos(&self, current_ticks: u64) -> u64 {
        current_ticks
    }

    fn wall_clock_offset_nanos(&self) -> i128 {
        0
    }

    fn record_console_text(&self, _: u64, _: Option<crate::InstanceId>, _: &str) {}

    fn root_entropy(&self) -> &crate::RootEntropy {
        panic!("the network test runtime state has no root entropy")
    }

    fn memory_balloon(&self) -> Option<crate::memory::BalloonHandle> {
        None
    }

    /// A test runtime publishes no devices; the registry is empty
    /// and every claim through it reports the device is not there.
    fn device_grants(&self) -> &crate::device::DeviceGrantRegistry {
        static EMPTY: crate::device::DeviceGrantRegistry =
            crate::device::DeviceGrantRegistry::new();
        &EMPTY
    }

    /// A test machine has no display device, and a claim on one is
    /// refused rather than trapping.
    fn display_service(&self) -> Option<crate::display::DisplayService> {
        None
    }

    fn input_service(&self) -> Option<crate::input::InputService> {
        None
    }

    fn gpu3d_service(&self) -> Option<crate::gpu::Gpu3dService> {
        None
    }

    fn surface_service(&self) -> crate::surface::SurfaceService {
        crate::surface::SurfaceService::new()
    }

    fn audio_service(&self) -> Option<crate::audio::AudioService> {
        None
    }

    fn profiling_enabled(&self) -> bool {
        false
    }

    fn record_profile_stack_nanos(&self, _: crate::ProfileScope, _: alloc::string::String, _: u64) {
    }

    fn record_user_profile(&self, _: crate::InstanceId, _: &str, _: u64) {}

    fn record_perf_metric_parts(
        &self,
        _: crate::ProfileScope,
        _: &str,
        _: &str,
        _: crate::PerfSample,
    ) {
    }

    fn retire_network_handles(&self, retired: &crate::SocketRetirementQueue) {
        match self.network.as_ref() {
            Some(service) => {
                crate::retire_queued_handles(retired, service);
                if !self.orphaned_sockets.is_empty() {
                    self.orphaned_sockets.retire_into(service);
                }
            }
            None => assert!(
                retired.is_empty() && self.orphaned_sockets.is_empty(),
                "a network-less test runtime state was handed a socket to retire"
            ),
        }
    }

    fn orphaned_socket_retirement(&self) -> Option<crate::RuntimeSocketRetirement> {
        Some(self.orphaned_sockets.clone())
    }

    fn release_snapshot_hold(&self, _: u64) {}
}

/// A network interface that moves no frames and does nothing but report
/// events, the way a driver's interrupt handler does.
///
/// Counters, not permits: an interface event is a broadcast fact, and
/// what the tests care about is whether a waiter that sampled the
/// counters *before* looking at its own state observes an event raised
/// in between. [`Self::complete_on`] stands in for the interrupt
/// handler; [`helios_netstack::NetworkInterface::event_mark`] is what a
/// waiter takes beforehand.
#[derive(Clone)]
pub(crate) struct RecordingNetworkInterface {
    inner: Arc<RecordingInterfaceState>,
}

/// A point in one drain's pass where it stops, pair held, until the
/// test that armed it through [`RecordingNetworkInterface::pause_drain`]
/// lets it go.
pub(crate) struct DrainPause {
    pair: usize,
    after: usize,
    reached: std::sync::Barrier,
    resume: std::sync::Barrier,
}

impl DrainPause {
    /// Blocks until the paused drain has reached its pause.
    pub(crate) fn wait_until_reached(&self) {
        self.reached.wait();
    }

    /// Lets the paused drain finish its pass.
    pub(crate) fn resume(&self) {
        self.resume.wait();
    }
}

/// What one queue pair hands the next drain, in the order the device
/// produced it.
enum PendingReceive {
    /// A frame the drain takes off the ring.
    Frame(helios_netstack::RxFrame),
    /// A completion the driver refuses. The drain stops there and
    /// reports the error beside the frames it has already taken, which
    /// is what a virtio-net chain this driver cannot reconstruct does.
    Refusal(helios_hal::io::IoError),
}

struct RecordingInterfaceState {
    /// Events each queue pair has reported on its foreground channel.
    queues: alloc::vec::Vec<AtomicU64>,
    /// Events each queue pair has reported on its background (pump) channel.
    background_queues: alloc::vec::Vec<AtomicU64>,
    /// Number of direct foreground waiters currently parked on each pair.
    direct_waiters: alloc::vec::Vec<AtomicUsize>,
    /// What each queue pair is holding for the next drain, in arrival
    /// order. A test that wants to prove the kernel takes a frame off
    /// the device has to put one there first.
    pending: alloc::vec::Vec<spin::Mutex<alloc::collections::VecDeque<PendingReceive>>>,
    /// Each queue pair's drain hold, the stand-in for the driver's
    /// receive state: taken with `try_lock` for a whole pass, apart from
    /// `pending` so the device side can keep completing into a held
    /// ring.
    holds: alloc::vec::Vec<spin::Mutex<()>>,
    /// Each queue pair's transmit hold, the stand-in for the driver's
    /// transmit state: taken with `try_lock` on submit and reclaim so a
    /// test can script `OutboundBatchStatus::Deferred`.
    tx_holds: alloc::vec::Vec<spin::Mutex<()>>,
    /// A drain a test asked to stop partway through its pass.
    pause: spin::Mutex<Option<Arc<DrainPause>>>,
    /// Wakes whatever is parked on the same pair's counter — a per-queue
    /// interrupt reaches the pair's listeners and nobody else's, the
    /// way the real driver's does.
    queue_signals: alloc::vec::Vec<crate::ProgressSignal>,
    /// Wakes the pair's background packet pump when no direct reader is
    /// parked on the pair.
    background_signals: alloc::vec::Vec<crate::ProgressSignal>,
    /// Pairs on which `enable_interrupts_on` was called, in order.
    enabled_interrupts: spin::Mutex<alloc::vec::Vec<usize>>,
    /// Events reported on the interface-wide channel: the ones that
    /// belong to no queue pair. A pair's own completions stay on the
    /// pair's counter — every pair has a packet pump parked on it, so
    /// the completion has a listener of its own already.
    device: AtomicU64,
    /// Wakes whatever armed the interface-wide leg of its wait.
    device_signal: crate::ProgressSignal,
    /// Whether the transmit ring takes frames. A recording interface
    /// refuses them by default so a test can read what the stack queued;
    /// one built with [`RecordingNetworkInterface::accepting_transmissions`]
    /// takes every frame and counts it instead.
    accept_transmissions: bool,
    /// Every frame the transmit ring took, headers and payload joined,
    /// in the order it took them.
    transmitted: spin::Mutex<alloc::vec::Vec<alloc::vec::Vec<u8>>>,
    /// The refusal [`RecordingNetworkInterface::refuse_transmit_payloads`]
    /// scripted, answered by every payload request until
    /// [`RecordingNetworkInterface::release_transmit_space`] clears it.
    payload_refusal: spin::Mutex<Option<helios_hal::io::IoError>>,
    /// The generation a space waiter marks, which only moves forward.
    /// The counter is what a mark carries; the signal is what parks and
    /// wakes, and is raised after the counter moves.
    space: AtomicU64,
    /// Wakes whatever is parked on the transmit memory.
    space_signal: crate::ProgressSignal,
    /// How many times a stack drive has drained a receive ring: every
    /// interface-scope drive drains each shard's pair once, so this is
    /// the drive count.
    receive_drains: AtomicU64,
    /// The drain count past which the next drain panics, so a test of a
    /// loop that must not spin ends at a message instead of never.
    receive_drain_ceiling: AtomicU64,
    /// The pair each taken frame was submitted on, in the same order.
    transmitted_on: spin::Mutex<alloc::vec::Vec<usize>>,
    /// The live pair count the device was last told.
    live_pairs: AtomicUsize,
    /// Every pair whose interrupt was steered, with its destination, in
    /// order.
    steered: spin::Mutex<alloc::vec::Vec<(usize, helios_hal::cpu::ProcessorId)>>,
}

impl RecordingNetworkInterface {
    pub(crate) fn new(queue_pairs: usize) -> Self {
        Self::with_transmit_policy(queue_pairs, false)
    }

    /// An interface whose transmit ring accepts every frame offered, so a
    /// test can assert that a frame reached the device rather than that
    /// it sat in the stack's outbound queue.
    pub(crate) fn accepting_transmissions(queue_pairs: usize) -> Self {
        Self::with_transmit_policy(queue_pairs, true)
    }

    fn with_transmit_policy(queue_pairs: usize, accept_transmissions: bool) -> Self {
        assert!(queue_pairs != 0, "an interface has at least one queue pair");
        Self {
            inner: Arc::new(RecordingInterfaceState {
                queues: (0..queue_pairs).map(|_| AtomicU64::new(0)).collect(),
                background_queues: (0..queue_pairs).map(|_| AtomicU64::new(0)).collect(),
                direct_waiters: (0..queue_pairs).map(|_| AtomicUsize::new(0)).collect(),
                pending: (0..queue_pairs)
                    .map(|_| spin::Mutex::new(alloc::collections::VecDeque::new()))
                    .collect(),
                holds: (0..queue_pairs).map(|_| spin::Mutex::new(())).collect(),
                tx_holds: (0..queue_pairs).map(|_| spin::Mutex::new(())).collect(),
                pause: spin::Mutex::new(None),
                queue_signals: (0..queue_pairs)
                    .map(|_| crate::ProgressSignal::new())
                    .collect(),
                background_signals: (0..queue_pairs)
                    .map(|_| crate::ProgressSignal::new())
                    .collect(),
                enabled_interrupts: spin::Mutex::new(alloc::vec::Vec::new()),
                device: AtomicU64::new(0),
                device_signal: crate::ProgressSignal::new(),
                accept_transmissions,
                transmitted: spin::Mutex::new(alloc::vec::Vec::new()),
                payload_refusal: spin::Mutex::new(None),
                space: AtomicU64::new(0),
                space_signal: crate::ProgressSignal::new(),
                receive_drains: AtomicU64::new(0),
                receive_drain_ceiling: AtomicU64::new(u64::MAX),
                transmitted_on: spin::Mutex::new(alloc::vec::Vec::new()),
                live_pairs: AtomicUsize::new(queue_pairs),
                steered: spin::Mutex::new(alloc::vec::Vec::new()),
            }),
        }
    }

    /// Makes every transmit payload request answer `error` until
    /// [`Self::release_transmit_space`], the way a transmit arena with
    /// every page held does. The interface then reports itself short of
    /// space, as a refused allocation leaves a pool.
    pub(crate) fn refuse_transmit_payloads(&self, error: helios_hal::io::IoError) {
        *self.inner.payload_refusal.lock() = Some(error);
    }

    /// Gives the transmit memory back, as a free on any processor does:
    /// the scripted refusal is cleared and the space signal raised, with
    /// no shard arrival and no queue event.
    pub(crate) fn release_transmit_space(&self) {
        *self.inner.payload_refusal.lock() = None;
        self.raise_space_signal();
    }

    /// Raises the space signal and leaves the refusal as it is, for a
    /// test that wants a waiter woken into a second refusal.
    pub(crate) fn raise_space_signal(&self) {
        self.inner.space.fetch_add(1, Ordering::AcqRel);
        self.inner.space_signal.signal();
    }

    /// How many times the stack has drained a receive ring since the
    /// interface was built.
    pub(crate) fn receive_drains(&self) -> u64 {
        self.inner.receive_drains.load(Ordering::Acquire)
    }

    /// Makes the drain that would take the count past `ceiling` panic.
    pub(crate) fn panic_past_receive_drains(&self, ceiling: u64) {
        self.inner
            .receive_drain_ceiling
            .store(ceiling, Ordering::Release);
    }

    /// The frames the transmit ring has taken since the interface was
    /// built, each with its scatter payload appended to its headers.
    pub(crate) fn transmitted_frames(&self) -> alloc::vec::Vec<alloc::vec::Vec<u8>> {
        self.inner.transmitted.lock().clone()
    }

    /// The pair each frame in [`Self::transmitted_frames`] was
    /// submitted on.
    pub(crate) fn transmitted_pairs(&self) -> alloc::vec::Vec<usize> {
        self.inner.transmitted_on.lock().clone()
    }

    /// The live pair count the device was last told.
    pub(crate) fn live_pairs(&self) -> usize {
        self.inner.live_pairs.load(Ordering::Acquire)
    }

    /// Every steering the interface was asked for, in order.
    pub(crate) fn steered(&self) -> alloc::vec::Vec<(usize, helios_hal::cpu::ProcessorId)> {
        self.inner.steered.lock().clone()
    }

    /// Puts a frame in one queue pair's receive ring, where the next
    /// drain will find it, and raises the event its arrival raises.
    pub(crate) fn deliver_on(&self, queue_idx: usize, frame: &[u8]) {
        self.inner.pending[queue_idx]
            .lock()
            .push_back(PendingReceive::Frame(helios_netstack::RxFrame::new(
                bytes::Bytes::copy_from_slice(frame),
            )));
        self.complete_on(queue_idx);
    }

    /// Puts a completion the driver refuses behind whatever one queue
    /// pair is already holding, so a test can drain a batch of good
    /// frames into a refusal the way a malformed mergeable chain
    /// arrives behind good ones.
    pub(crate) fn refuse_on(&self, queue_idx: usize, error: helios_hal::io::IoError) {
        self.inner.pending[queue_idx]
            .lock()
            .push_back(PendingReceive::Refusal(error));
        self.complete_on(queue_idx);
    }

    /// Holds `queue_idx`'s transmit ring lock until the returned guard
    /// drops, the way another processor reclaiming completions holds
    /// the pair's TX state while a pump tries to submit egress.
    pub(crate) fn hold_tx(&self, queue_idx: usize) -> spin::MutexGuard<'_, ()> {
        self.inner.tx_holds[self.inner.pair(queue_idx)].lock()
    }

    /// Makes the next drain of `queue_idx` that has lent `frames` frames
    /// stop once it has taken the next one off the ring, still holding
    /// the pair, until the test resumes it.
    ///
    /// This is a processor caught mid-delivery, in the one window where
    /// a frame is off the ring and not yet delivered: the frames in
    /// front of the pause are in their shards, one is in the drainer's
    /// hands, the rest are still on the ring, and the pair is held. A
    /// test drives a second drainer into that window from another
    /// thread.
    pub(crate) fn pause_drain(&self, queue_idx: usize, frames: usize) -> Arc<DrainPause> {
        let pause = Arc::new(DrainPause {
            pair: self.inner.pair(queue_idx),
            after: frames,
            reached: std::sync::Barrier::new(2),
            resume: std::sync::Barrier::new(2),
        });
        let previous = self.inner.pause.lock().replace(pause.clone());
        assert!(previous.is_none(), "a drain pause was already armed");
        pause
    }

    /// One held pass over `pair`'s pending completions: up to `budget`
    /// frames through `sink`, stopping at a refusal.
    fn drain_held_pair<Sink>(
        &self,
        pair: usize,
        budget: usize,
        sink: &mut Sink,
    ) -> helios_netstack::RxDrain
    where
        Sink: FnMut(&helios_netstack::RxFrame),
    {
        let mut received = 0;
        while received < budget {
            let next = self.inner.pending[pair].lock().pop_front();
            match next {
                Some(PendingReceive::Frame(frame)) => {
                    self.pause_if_asked(pair, received);
                    sink(&frame);
                    received += 1;
                }
                Some(PendingReceive::Refusal(error)) => {
                    return helios_netstack::RxDrain::refused(received, error);
                }
                None => break,
            }
        }
        helios_netstack::RxDrain::completed(received)
    }

    /// Blocks this drain, pair held and a popped frame not yet lent,
    /// when a test armed a pause for exactly this point of its pass.
    /// The pause fires once.
    fn pause_if_asked(&self, pair: usize, lent: usize) {
        let pause = {
            let mut armed = self.inner.pause.lock();
            match armed.as_ref() {
                Some(pause) if pause.pair == pair && pause.after == lent => armed.take(),
                _ => None,
            }
        };
        if let Some(pause) = pause {
            pause.reached.wait();
            pause.resume.wait();
        }
    }

    /// Raises the event one queue pair's completions raise, as the
    /// driver's per-queue interrupt handler would: the pair's own
    /// counter and the pair's own signal, and nothing else — a waiter
    /// parked on another pair learns of the frame from the pump that
    /// drains it, through that shard's arrival signal.
    pub(crate) fn complete_on(&self, queue_idx: usize) {
        let pair = self.inner.pair(queue_idx);
        self.inner.queues[pair].fetch_add(1, Ordering::SeqCst);
        self.inner.queue_signals[pair].signal();
        if self.inner.direct_waiters[pair].load(Ordering::SeqCst) == 0 {
            self.inner.background_queues[pair].fetch_add(1, Ordering::SeqCst);
            self.inner.background_signals[pair].signal();
        }
    }

    /// Pairs on which `enable_interrupts_on` was called, in order.
    pub(crate) fn enabled_interrupt_pairs(&self) -> alloc::vec::Vec<usize> {
        self.inner.enabled_interrupts.lock().clone()
    }

    /// Raises an event that belongs to no queue pair — a link or
    /// configuration change, as the driver's configuration interrupt
    /// handler would.
    pub(crate) fn complete_device(&self) {
        self.inner.device.fetch_add(1, Ordering::AcqRel);
        self.inner.device_signal.signal();
    }
}

impl RecordingInterfaceState {
    /// Folds a caller's queue index onto the pairs the interface has,
    /// the way the real driver's `normalize_pair_idx` does: callers
    /// hand the device a shard-scale index and the device answers for
    /// the pair that shard submits on.
    fn pair(&self, queue_idx: usize) -> usize {
        queue_idx % self.queues.len()
    }

    fn mark(&self, queue_idx: usize) -> helios_netstack::InterfaceEventMark {
        helios_netstack::InterfaceEventMark {
            queue: self.queues[self.pair(queue_idx)].load(Ordering::SeqCst),
            device: Some(self.device.load(Ordering::SeqCst)),
        }
    }

    fn background_mark(&self, queue_idx: usize) -> helios_netstack::InterfaceEventMark {
        helios_netstack::InterfaceEventMark {
            queue: self.background_queues[self.pair(queue_idx)].load(Ordering::SeqCst),
            device: Some(self.device.load(Ordering::SeqCst)),
        }
    }
}

struct RecordingDirectGuard<'a> {
    state: &'a RecordingInterfaceState,
    pair: usize,
    resolved: bool,
}

impl RecordingDirectGuard<'_> {
    fn mark_resolved(&mut self) {
        self.resolved = true;
    }
}

impl Drop for RecordingDirectGuard<'_> {
    fn drop(&mut self) {
        let prev = self.state.direct_waiters[self.pair].fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && !self.resolved && !self.state.pending[self.pair].lock().is_empty() {
            self.state.background_queues[self.pair].fetch_add(1, Ordering::SeqCst);
            self.state.background_signals[self.pair].signal();
        }
    }
}

impl helios_netstack::NetworkInterface for RecordingNetworkInterface {
    /// The recording interface reads nothing through a device, so a
    /// payload is plain memory.
    type TxPayload = alloc::vec::Vec<u8>;

    fn transmit_payload(&self, bytes: usize) -> helios_hal::io::IoResult<Self::TxPayload> {
        match *self.inner.payload_refusal.lock() {
            Some(error) => Err(error),
            None => Ok(alloc::vec![0; bytes]),
        }
    }

    fn want_transmit_space(&self) -> helios_hal::dma::DmaSpaceMark {
        self.transmit_space_mark()
    }

    fn transmit_space_mark(&self) -> helios_hal::dma::DmaSpaceMark {
        helios_hal::dma::DmaSpaceMark::new(self.inner.space.load(Ordering::Acquire))
    }

    fn transmit_space_changed(
        &self,
        mark: helios_hal::dma::DmaSpaceMark,
    ) -> impl core::future::Future<Output = ()> + Send + '_ {
        // Armed here, as a driver must. The counter moves before the
        // signal is raised, so a raise that lands after this mark moves
        // the signal and a raise that landed before it moved the counter.
        let armed = self.inner.space_signal.mark();
        async move {
            if self.inner.space.load(Ordering::Acquire) == mark.get() {
                self.inner.space_signal.changed(armed).await;
            }
        }
    }

    fn transmit_short_of_space(&self) -> bool {
        self.inner.payload_refusal.lock().is_some()
    }

    fn mac_address(&self) -> [u8; 6] {
        [0x02, 0, 0, 0, 0, 1]
    }

    fn max_frame_len(&self) -> usize {
        helios_netstack::ETHERNET_FRAME_BYTES
    }

    fn queue_pair_count(&self) -> usize {
        self.inner.queues.len()
    }

    fn capabilities(&self) -> helios_netstack::InterfaceCapabilities {
        helios_netstack::InterfaceCapabilities {
            max_frame_len: helios_netstack::ETHERNET_FRAME_BYTES,
            events: helios_netstack::EventDeliveryCapabilities {
                polling: true,
                interrupts: true,
                rx_poll_budget: helios_netstack::DEFAULT_POLL_BUDGET,
                tx_completion_budget: helios_netstack::DEFAULT_POLL_BUDGET,
                ..helios_netstack::EventDeliveryCapabilities::default()
            },
            ..helios_netstack::InterfaceCapabilities::default()
        }
    }

    fn try_receive_frames_immediate_on<Sink>(
        &self,
        queue_idx: usize,
        budget: usize,
        mut sink: Sink,
    ) -> Option<helios_netstack::RxDrain>
    where
        Sink: FnMut(&helios_netstack::RxFrame),
    {
        let drains = self.inner.receive_drains.fetch_add(1, Ordering::AcqRel) + 1;
        let ceiling = self.inner.receive_drain_ceiling.load(Ordering::Acquire);
        assert!(
            drains <= ceiling,
            "the stack was driven {drains} times, past the {ceiling} the test allows"
        );
        let pair = self.inner.pair(queue_idx);
        let drain = {
            // The pair is held for the whole pass and each frame reaches
            // the sink inside it, as the driver's receive state is: a
            // second drainer that arrives meanwhile is turned away,
            // while the ring itself stays open to the device.
            let _hold = self.inner.holds[pair].try_lock()?;
            self.drain_held_pair(pair, budget, &mut sink)
        };
        // Completions left behind are announced once the pair is let
        // go, the way the driver wakes the drainers it turned away.
        if !self.inner.pending[pair].lock().is_empty() {
            self.complete_on(pair);
        }
        Some(drain)
    }

    fn set_active_queue_pairs(&self, pairs: usize) -> helios_hal::io::IoResult<()> {
        assert!(
            (1..=self.inner.queues.len()).contains(&pairs),
            "{pairs} live pairs out of {}",
            self.inner.queues.len()
        );
        self.inner.live_pairs.store(pairs, Ordering::Release);
        Ok(())
    }

    fn steer_queue_pair(&self, pair: usize, processor: helios_hal::cpu::ProcessorId) {
        assert!(
            pair < self.inner.queues.len(),
            "pair {pair} was never brought up"
        );
        self.inner.steered.lock().push((pair, processor));
    }

    fn try_transmit_scatter_immediate_on(
        &self,
        queue_idx: usize,
        frames: &[helios_netstack::TxFrameRef<'_>],
    ) -> helios_hal::io::IoResult<Option<usize>> {
        let pair = self.inner.pair(queue_idx);
        let Some(_hold) = self.inner.tx_holds[pair].try_lock() else {
            return Ok(None);
        };
        if !self.inner.accept_transmissions {
            return Ok(Some(0));
        }
        assert!(
            pair < self.live_pairs(),
            "a frame was submitted on pair {pair}, which the device does not read: {} pairs are live",
            self.live_pairs()
        );
        let mut transmitted = self.inner.transmitted.lock();
        let mut transmitted_on = self.inner.transmitted_on.lock();
        for frame in frames {
            let mut bytes = frame.bytes.to_vec();
            if let Some(payload) = frame.payload {
                bytes.extend_from_slice(payload);
            }
            transmitted.push(bytes);
            transmitted_on.push(pair);
        }
        Ok(Some(frames.len()))
    }

    fn reclaim_transmit_completions_immediate_on(
        &self,
        queue_idx: usize,
        _: usize,
    ) -> helios_hal::io::IoResult<Option<usize>> {
        let pair = self.inner.pair(queue_idx);
        let Some(_hold) = self.inner.tx_holds[pair].try_lock() else {
            return Ok(None);
        };
        Ok(Some(0))
    }

    fn event_mark(&self, queue_idx: usize) -> helios_netstack::InterfaceEventMark {
        self.inner.mark(queue_idx)
    }

    fn wait_for_event_since(
        &self,
        queue_idx: usize,
        mark: helios_netstack::InterfaceEventMark,
    ) -> impl core::future::Future<Output = ()> + Send + '_ {
        // Armed here, not at the first poll, exactly as a driver must:
        // the wake this races is raised by an interrupt handler that
        // does not wait to be observed. The pair's signal is always
        // armed; the interface-wide one only while the wait asked for
        // it, the way `mark.device` being `None` says it did not.
        let pair_idx = self.inner.pair(queue_idx);
        let queue = self.inner.queue_signals[pair_idx].mark();
        let device_changed = mark.device.map(|_| {
            let sampled = self.inner.device_signal.mark();
            self.inner.device_signal.changed(sampled)
        });
        async move {
            let queue_changed = self.inner.queue_signals[pair_idx].changed(queue);
            let mut queue_changed = core::pin::pin!(queue_changed);
            let mut device_changed = core::pin::pin!(device_changed);
            core::future::poll_fn(|cx| {
                let current = self.inner.mark(queue_idx);
                if current.queue != mark.queue
                    || (mark.device.is_some() && current.device != mark.device)
                {
                    return core::task::Poll::Ready(());
                }
                if core::future::Future::poll(queue_changed.as_mut(), cx).is_ready() {
                    return core::task::Poll::Ready(());
                }
                if let Some(device_changed) = device_changed.as_mut().as_pin_mut()
                    && core::future::Future::poll(device_changed, cx).is_ready()
                {
                    return core::task::Poll::Ready(());
                }
                core::task::Poll::Pending
            })
            .await;
        }
    }

    fn background_event_mark(&self, queue_idx: usize) -> helios_netstack::InterfaceEventMark {
        self.inner.background_mark(queue_idx)
    }

    fn wait_for_background_event_since(
        &self,
        queue_idx: usize,
        mark: helios_netstack::InterfaceEventMark,
    ) -> impl core::future::Future<Output = ()> + Send + '_ {
        let pair_idx = self.inner.pair(queue_idx);
        let queue = self.inner.background_signals[pair_idx].mark();
        let device_changed = mark.device.map(|_| {
            let sampled = self.inner.device_signal.mark();
            self.inner.device_signal.changed(sampled)
        });
        async move {
            let queue_changed = self.inner.background_signals[pair_idx].changed(queue);
            let mut queue_changed = core::pin::pin!(queue_changed);
            let mut device_changed = core::pin::pin!(device_changed);
            core::future::poll_fn(|cx| {
                let current = self.inner.background_mark(queue_idx);
                if current.queue != mark.queue
                    || (mark.device.is_some() && current.device != mark.device)
                {
                    return core::task::Poll::Ready(());
                }
                if core::future::Future::poll(queue_changed.as_mut(), cx).is_ready() {
                    return core::task::Poll::Ready(());
                }
                if let Some(device_changed) = device_changed.as_mut().as_pin_mut()
                    && core::future::Future::poll(device_changed, cx).is_ready()
                {
                    return core::task::Poll::Ready(());
                }
                core::task::Poll::Pending
            })
            .await;
        }
    }

    fn wait_for_direct_event_since(
        &self,
        queue_idx: usize,
        mark: helios_netstack::InterfaceEventMark,
    ) -> impl core::future::Future<Output = ()> + Send + '_ {
        let pair_idx = self.inner.pair(queue_idx);
        self.inner.direct_waiters[pair_idx].fetch_add(1, Ordering::SeqCst);
        let guard = RecordingDirectGuard {
            state: &self.inner,
            pair: pair_idx,
            resolved: false,
        };
        let queue = self.inner.queue_signals[pair_idx].mark();
        let device_changed = mark.device.map(|_| {
            let sampled = self.inner.device_signal.mark();
            self.inner.device_signal.changed(sampled)
        });
        async move {
            let mut guard = guard;
            let queue_changed = self.inner.queue_signals[pair_idx].changed(queue);
            let mut queue_changed = core::pin::pin!(queue_changed);
            let mut device_changed = core::pin::pin!(device_changed);
            core::future::poll_fn(|cx| {
                let current = self.inner.mark(queue_idx);
                if current.queue != mark.queue
                    || (mark.device.is_some() && current.device != mark.device)
                {
                    guard.mark_resolved();
                    return core::task::Poll::Ready(());
                }
                if core::future::Future::poll(queue_changed.as_mut(), cx).is_ready() {
                    guard.mark_resolved();
                    return core::task::Poll::Ready(());
                }
                if let Some(device_changed) = device_changed.as_mut().as_pin_mut()
                    && core::future::Future::poll(device_changed, cx).is_ready()
                {
                    guard.mark_resolved();
                    return core::task::Poll::Ready(());
                }
                core::task::Poll::Pending
            })
            .await;
            drop(guard);
        }
    }

    fn wake_background_if_pending(&self, queue_idx: usize) {
        let pair = self.inner.pair(queue_idx);
        if self.inner.direct_waiters[pair].load(Ordering::SeqCst) == 0
            && !self.inner.pending[pair].lock().is_empty()
        {
            self.inner.background_queues[pair].fetch_add(1, Ordering::SeqCst);
            self.inner.background_signals[pair].signal();
        }
    }

    fn enable_interrupts_on(&self, queue_idx: usize) {
        let pair = self.inner.pair(queue_idx);
        self.inner.enabled_interrupts.lock().push(pair);
    }
}

/// The network service the kernel's own tests drive.
///
/// An in-memory double that models an always-ready loopback peer. It
/// lives here rather than inside one test module because several of
/// them need the same double, and the component host's own tests
/// substitute it for the machine's network service.
#[cfg(feature = "wasmtime-runtime")]
mod network {
    use alloc::vec;
    use alloc::vec::Vec;

    use bytes::Bytes;

    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use triomphe::Arc;

    use crate::{ComponentNetworkService, SocketReadiness};

    /// The handles a [`TestNetworkService`] has been asked to retire.
    ///
    /// TCP streams and UDP sockets get one of these each, because a
    /// socket-lifetime test asserts on a count and the two protocols
    /// number their handles independently.
    #[derive(Default)]
    pub(crate) struct TestClosedStreams {
        count: AtomicUsize,
        last: AtomicU64,
    }

    impl TestClosedStreams {
        fn record(&self, stream: u64) {
            self.last.store(stream, Ordering::Release);
            self.count.fetch_add(1, Ordering::AcqRel);
        }

        pub(crate) fn count(&self) -> usize {
            self.count.load(Ordering::Acquire)
        }

        pub(crate) fn last(&self) -> u64 {
            self.last.load(Ordering::Acquire)
        }
    }

    #[derive(Clone, Default)]
    pub(crate) struct TestNetworkService {
        closed: Arc<TestClosedStreams>,
        closed_udp: Arc<TestClosedStreams>,
        closed_listeners: Arc<TestClosedStreams>,
    }

    impl TestNetworkService {
        pub(crate) fn new() -> Self {
            Self::default()
        }

        /// The TCP retirement log this service writes to, which is
        /// what a stream-lifetime test asserts against.
        pub(crate) fn closed(&self) -> Arc<TestClosedStreams> {
            self.closed.clone()
        }

        /// The UDP retirement log, kept apart from the TCP one so a
        /// datagram-socket test counts only its own protocol.
        pub(crate) fn closed_udp_sockets(&self) -> Arc<TestClosedStreams> {
            self.closed_udp.clone()
        }

        /// The listener retirement log, kept apart from the stream one
        /// because a listener and the connections it accepted are
        /// separate handles with separate lifetimes.
        pub(crate) fn closed_listeners(&self) -> Arc<TestClosedStreams> {
            self.closed_listeners.clone()
        }
    }

    impl ComponentNetworkService for TestNetworkService {
        type TcpStream = u64;
        type TcpListener = u64;
        type UdpSocket = u64;
        type TxPayload = alloc::vec::Vec<u8>;

        // The in-memory doubles model an always-ready loopback peer.
        fn tcp_readiness(
            &self,
            _: Self::TcpStream,
        ) -> impl Future<Output = Result<SocketReadiness, crate::TcpError>> + Send + '_ {
            core::future::ready(Ok(SocketReadiness {
                readable: true,
                writable: true,
                hangup: false,
                error: false,
            }))
        }

        fn tcp_listener_readiness(
            &self,
            _: Self::TcpListener,
        ) -> impl Future<Output = Result<SocketReadiness, crate::TcpError>> + Send + '_ {
            core::future::ready(Ok(SocketReadiness {
                readable: true,
                writable: false,
                hangup: false,
                error: false,
            }))
        }

        fn udp_readiness(
            &self,
            _: Self::UdpSocket,
        ) -> impl Future<Output = Result<SocketReadiness, crate::UdpError>> + Send + '_ {
            core::future::ready(Ok(SocketReadiness {
                readable: true,
                writable: true,
                hangup: false,
                error: false,
            }))
        }

        fn hardware_address(&self) -> [u8; 6] {
            [2, 0, 0, 0, 0, 1]
        }

        fn owns_ip_address(&self, address: crate::NetworkIpAddress) -> bool {
            address == crate::NetworkIpAddress::Ipv4(crate::Ipv4Address::new([127, 0, 0, 1]))
        }

        fn revalidate_lease(&self) -> impl Future<Output = ()> + Send + '_ {
            core::future::ready(())
        }

        fn ipv4_cidr(
            &self,
        ) -> impl core::future::Future<Output = Option<crate::Ipv4Cidr>> + Send + '_ {
            core::future::ready(Some(crate::Ipv4Cidr::new(
                crate::Ipv4Address::new([127, 0, 0, 1]),
                8,
            )))
        }

        fn ping(
            &self,
            _: &str,
            _: u64,
        ) -> impl core::future::Future<Output = Result<crate::PingReply, crate::PingError>> + Send + '_
        {
            core::future::ready(Ok(crate::PingReply {
                address: crate::NetworkIpAddress::Ipv4(crate::Ipv4Address::new([127, 0, 0, 1])),
                round_trip_nanos: 1,
                payload_bytes: 1,
            }))
        }

        fn dns_resolve(
            &self,
            _: &str,
            _: u64,
        ) -> impl core::future::Future<
            Output = Result<Vec<crate::NetworkIpAddress>, crate::DnsError>,
        > + Send
        + '_ {
            core::future::ready(Ok(vec![crate::NetworkIpAddress::Ipv4(
                crate::Ipv4Address::new([127, 0, 0, 1]),
            )]))
        }

        fn dns_resolve_https(
            &self,
            _: &str,
            _: u16,
            _: u64,
        ) -> impl core::future::Future<
            Output = Result<Option<crate::HttpsRecord>, crate::DnsError>,
        > + Send
        + '_ {
            core::future::ready(Ok(None))
        }

        fn dns_servers(&self) -> Vec<crate::NetworkIpAddress> {
            vec![crate::NetworkIpAddress::Ipv4(crate::Ipv4Address::new([
                10, 0, 2, 3,
            ]))]
        }

        fn tcp_connect(
            &self,
            _: &str,
            _: u16,
            _: u64,
        ) -> impl core::future::Future<Output = Result<Self::TcpStream, crate::TcpError>> + Send + '_
        {
            core::future::ready(Ok(7))
        }

        fn tcp_connect_from(
            &self,
            _: &str,
            _: u16,
            local_port: u16,
            _: u8,
            _: u64,
        ) -> impl core::future::Future<Output = Result<Self::TcpStream, crate::TcpError>> + Send + '_
        {
            core::future::ready(Ok(u64::from(local_port)))
        }

        fn tcp_connect_address(
            &self,
            _: crate::NetworkIpAddress,
            _: u16,
            local_port: u16,
            _: u8,
            _: helios_hal::cpu::ProcessorId,
            _: u64,
        ) -> impl core::future::Future<Output = Result<Self::TcpStream, crate::TcpError>> + Send + '_
        {
            core::future::ready(Ok(if local_port == 0 {
                7
            } else {
                u64::from(local_port)
            }))
        }

        fn tcp_connect_start(
            &self,
            _: crate::NetworkIpAddress,
            _: u16,
            local_port: u16,
            _: u8,
        ) -> impl core::future::Future<
            Output = Result<(Self::TcpStream, crate::TcpConnectPoll), crate::TcpError>,
        > + Send
        + '_ {
            let id = if local_port == 0 {
                7
            } else {
                u64::from(local_port)
            };
            core::future::ready(Ok((id, crate::TcpConnectPoll::Connected)))
        }

        fn tcp_connect_poll(
            &self,
            _: Self::TcpStream,
        ) -> impl core::future::Future<Output = Result<crate::TcpConnectPoll, crate::TcpError>> + Send + '_
        {
            core::future::ready(Ok(crate::TcpConnectPoll::Connected))
        }

        fn tcp_local_endpoint(
            &self,
            _: Self::TcpStream,
        ) -> Result<Option<(crate::NetworkIpAddress, u16)>, crate::TcpError> {
            Ok(Some((
                crate::NetworkIpAddress::Ipv4(crate::Ipv4Address::new([127, 0, 0, 1])),
                40000,
            )))
        }

        fn tcp_listen(
            &self,
            _: crate::NetworkIpAddress,
            local_port: u16,
            _: u16,
            _: u8,
        ) -> impl core::future::Future<
            Output = Result<crate::TcpListener<Self::TcpListener>, crate::TcpError>,
        > + Send
        + '_ {
            core::future::ready(Ok(crate::TcpListener {
                listener: 8,
                local_port,
            }))
        }

        fn tcp_set_hop_limit(&self, _: Self::TcpStream, _: u8) -> Result<(), crate::TcpError> {
            Ok(())
        }

        fn tcp_listener_set_hop_limit(
            &self,
            _: Self::TcpListener,
            _: u8,
        ) -> Result<(), crate::TcpError> {
            Ok(())
        }

        fn tcp_accept(
            &self,
            listener: Self::TcpListener,
            _: u64,
        ) -> impl core::future::Future<
            Output = Result<crate::TcpAccepted<Self::TcpStream>, crate::TcpError>,
        > + Send
        + '_ {
            core::future::ready(Ok(crate::TcpAccepted {
                stream: listener + 1,
                address: crate::NetworkIpAddress::Ipv4(crate::Ipv4Address::new([127, 0, 0, 1])),
                port: 4040,
            }))
        }

        fn tcp_transmit_payload(&self, bytes: usize) -> Result<Self::TxPayload, crate::TcpError> {
            Ok(alloc::vec![0; bytes])
        }

        fn tcp_write_all<'a, Pieces>(
            &'a self,
            _: Self::TcpStream,
            mut pieces: Pieces,
            _: u64,
        ) -> impl core::future::Future<Output = Result<(), crate::TcpError>> + Send + 'a
        where
            Pieces: Iterator<Item = Result<Bytes, crate::TcpError>> + Send + 'a,
        {
            core::future::ready(pieces.try_for_each(|piece| piece.map(|_| ())))
        }

        fn tcp_read(
            &self,
            _: Self::TcpStream,
            _: u32,
            _: u64,
        ) -> impl core::future::Future<Output = Result<Option<Bytes>, crate::TcpError>> + Send + '_
        {
            core::future::ready(Ok(Some(Bytes::from_static(&[4, 2]))))
        }

        /// The same reply as [`Self::tcp_read`], as much of it as the
        /// buffer takes: the peer this models always has it to send.
        fn tcp_read_into<'a>(
            &'a self,
            _: Self::TcpStream,
            buffer: &'a mut crate::RegisteredTcpReadBuffer<'_>,
            _: u64,
        ) -> impl core::future::Future<Output = Result<crate::TcpReadInto, crate::TcpError>> + Send + 'a
        {
            core::future::ready(Ok(crate::TcpReadInto::Data(
                helios_netstack::TcpReceiveBuffer::write_from(buffer, &[4, 2]),
            )))
        }

        fn tcp_peek_into<'a>(
            &'a self,
            stream: Self::TcpStream,
            buffer: &'a mut crate::RegisteredTcpReadBuffer<'_>,
            timeout_nanos: u64,
        ) -> impl core::future::Future<Output = Result<crate::TcpReadInto, crate::TcpError>> + Send + 'a
        {
            self.tcp_read_into(stream, buffer, timeout_nanos)
        }

        fn tcp_shutdown_send(
            &self,
            _: Self::TcpStream,
        ) -> impl core::future::Future<Output = Result<(), crate::TcpError>> + Send + '_ {
            core::future::ready(Ok(()))
        }

        fn tcp_close(&self, stream: Self::TcpStream) {
            self.closed.record(stream);
        }

        fn tcp_listener_close(&self, listener: Self::TcpListener) {
            self.closed_listeners.record(listener);
        }

        fn udp_bind(
            &self,
            _: crate::NetworkIpAddress,
            local_port: u16,
        ) -> impl core::future::Future<
            Output = Result<crate::UdpBinding<Self::UdpSocket>, crate::UdpError>,
        > + Send
        + '_ {
            core::future::ready(Ok(crate::UdpBinding {
                socket: 9,
                local_port,
            }))
        }

        fn udp_connect(
            &self,
            _: Self::UdpSocket,
            _: crate::NetworkIpAddress,
            _: u16,
        ) -> Result<(), crate::UdpError> {
            Ok(())
        }

        fn udp_disconnect(&self, _: Self::UdpSocket) -> Result<(), crate::UdpError> {
            Ok(())
        }

        fn udp_set_hop_limit(&self, _: Self::UdpSocket, _: u8) -> Result<(), crate::UdpError> {
            Ok(())
        }

        fn udp_send(
            &self,
            _: Self::UdpSocket,
            _: &str,
            _: u16,
            bytes: &[u8],
            _: u64,
        ) -> impl core::future::Future<Output = Result<u64, crate::UdpError>> + Send + '_ {
            let _ = bytes;
            async { panic!("a UDP send must take the typed address path") }
        }

        fn udp_send_address(
            &self,
            _: Self::UdpSocket,
            _: crate::NetworkIpAddress,
            _: u16,
            bytes: &[u8],
            _: u64,
        ) -> impl core::future::Future<Output = Result<u64, crate::UdpError>> + Send + '_ {
            core::future::ready(Ok(bytes.len() as u64))
        }

        fn udp_receive(
            &self,
            _: Self::UdpSocket,
            _: u32,
            _: u64,
        ) -> impl core::future::Future<
            Output = Result<Option<crate::UdpDatagram>, crate::UdpError>,
        > + Send
        + '_ {
            core::future::ready(Ok(None))
        }

        fn udp_peek(
            &self,
            socket: Self::UdpSocket,
            max_bytes: u32,
            timeout_nanos: u64,
        ) -> impl core::future::Future<
            Output = Result<Option<crate::UdpDatagram>, crate::UdpError>,
        > + Send
        + '_ {
            self.udp_receive(socket, max_bytes, timeout_nanos)
        }

        fn udp_join_multicast_v4(
            &self,
            _: Self::UdpSocket,
            _: crate::Ipv4Address,
            _: crate::Ipv4Address,
        ) -> impl core::future::Future<Output = Result<(), crate::UdpError>> + Send + '_ {
            core::future::ready(Ok(()))
        }

        fn udp_leave_multicast_v4(
            &self,
            _: Self::UdpSocket,
            _: crate::Ipv4Address,
            _: crate::Ipv4Address,
        ) -> impl core::future::Future<Output = Result<(), crate::UdpError>> + Send + '_ {
            core::future::ready(Ok(()))
        }

        fn udp_close(&self, socket: Self::UdpSocket) {
            self.closed_udp.record(socket);
        }
    }

    impl crate::NetworkAdminBackend for TestNetworkService {
        fn network_stats(&self) -> crate::NetworkStats {
            crate::NetworkStats::default()
        }

        fn bridge_port(
            &self,
            _: crate::NetworkPortId,
            _: crate::NetworkBridgeRequest,
        ) -> impl core::future::Future<Output = Result<(), crate::NetworkControlError>> + Send
        {
            core::future::ready(Err(crate::NetworkControlError::BridgeUnavailable))
        }

        fn unbridge_port(
            &self,
            _: crate::NetworkPortId,
        ) -> impl core::future::Future<Output = Result<(), crate::NetworkControlError>> + Send
        {
            core::future::ready(Err(crate::NetworkControlError::BridgeUnavailable))
        }

        fn acquire_dhcp(
            &self,
            _: crate::NetworkPortId,
        ) -> impl core::future::Future<Output = Result<crate::Ipv4Cidr, crate::NetworkControlError>> + Send
        {
            core::future::ready(Ok(crate::Ipv4Cidr::new(
                crate::Ipv4Address::new([127, 0, 0, 1]),
                8,
            )))
        }

        fn add_address(
            &self,
            _: crate::NetworkPortId,
            _: crate::Ipv4Cidr,
        ) -> impl core::future::Future<Output = Result<(), crate::NetworkControlError>> + Send
        {
            core::future::ready(Ok(()))
        }

        fn remove_address(
            &self,
            _: crate::NetworkPortId,
            _: crate::Ipv4Cidr,
        ) -> impl core::future::Future<Output = Result<(), crate::NetworkControlError>> + Send
        {
            core::future::ready(Ok(()))
        }

        fn clear_addresses(
            &self,
            _: crate::NetworkPortId,
        ) -> impl core::future::Future<Output = Result<(), crate::NetworkControlError>> + Send
        {
            core::future::ready(Ok(()))
        }

        fn list_addresses(
            &self,
            _: crate::NetworkPortId,
        ) -> impl core::future::Future<
            Output = Result<Vec<crate::Ipv4Cidr>, crate::NetworkControlError>,
        > + Send {
            core::future::ready(Ok(vec![crate::Ipv4Cidr::new(
                crate::Ipv4Address::new([127, 0, 0, 1]),
                8,
            )]))
        }

        fn mac_address(
            &self,
            _: crate::NetworkPortId,
        ) -> impl core::future::Future<
            Output = Result<crate::MacAddress, crate::NetworkControlError>,
        > + Send {
            core::future::ready(Ok(crate::MacAddress::new([2, 0, 0, 0, 0, 1])))
        }

        fn set_gateway(
            &self,
            _: crate::NetworkPortId,
            _: crate::Ipv4Address,
        ) -> impl core::future::Future<Output = Result<(), crate::NetworkControlError>> + Send
        {
            core::future::ready(Ok(()))
        }

        fn add_route(
            &self,
            _: crate::NetworkPortId,
            _: crate::Ipv4Route,
        ) -> impl core::future::Future<Output = Result<(), crate::NetworkControlError>> + Send
        {
            core::future::ready(Ok(()))
        }

        fn remove_route(
            &self,
            _: crate::NetworkPortId,
            _: crate::Ipv4Route,
        ) -> impl core::future::Future<Output = Result<(), crate::NetworkControlError>> + Send
        {
            core::future::ready(Ok(()))
        }

        fn clear_routes(
            &self,
            _: crate::NetworkPortId,
        ) -> impl core::future::Future<Output = Result<(), crate::NetworkControlError>> + Send
        {
            core::future::ready(Ok(()))
        }

        fn list_routes(
            &self,
            _: crate::NetworkPortId,
        ) -> impl core::future::Future<
            Output = Result<Vec<crate::Ipv4Route>, crate::NetworkControlError>,
        > + Send {
            core::future::ready(Ok(vec![crate::Ipv4Route::new(
                crate::Ipv4Cidr::new(crate::Ipv4Address::new([0, 0, 0, 0]), 0),
                crate::Ipv4Address::new([127, 0, 0, 1]),
            )]))
        }
    }

    impl crate::NetworkPacketPump for TestNetworkService {
        /// The double has no device and therefore no queue pairs for a
        /// pump to own — whichever processor calls, the answer is that
        /// there is nothing to drive.
        async fn run_packet_pump(&self, _: helios_hal::cpu::ProcessorId) {}

        /// No pairs, so a departing processor has none to hand off.
        fn hand_off_queue_pair(&self, _: helios_hal::cpu::ProcessorId, _: &crate::exec::OnlineSet) {
        }

        /// No pairs, so an arriving processor has none to take up.
        fn take_up_queue_pair(&self, _: helios_hal::cpu::ProcessorId) {}
    }
}

#[cfg(feature = "wasmtime-runtime")]
pub(crate) use network::{TestClosedStreams, TestNetworkService};

/// A fresh [`TestNetworkService`], for a test that does not inspect
/// what the service was asked to retire.
#[cfg(feature = "wasmtime-runtime")]
pub(crate) fn test_network_service() -> TestNetworkService {
    TestNetworkService::new()
}

/// The same, paired with the log of the streams it retires.
#[cfg(feature = "wasmtime-runtime")]
pub(crate) fn recording_network_service() -> (TestNetworkService, triomphe::Arc<TestClosedStreams>)
{
    let service = TestNetworkService::new();
    let closed = service.closed();
    (service, closed)
}

/// A store's end of the socket retirement queue, for a test with no
/// store around it.
///
/// A component's socket resource holds no service: it queues what it
/// owns when it dies, and the store closes it on its next turn. A
/// lifetime test therefore asserts on both halves — the drop queued the
/// id, and the drain closed it through this service — and drains
/// through [`crate::retire_queued_handles`], the same function the live
/// kernel's runtime state calls.
#[cfg(feature = "wasmtime-runtime")]
pub(crate) struct TestSocketRetirement {
    queue: crate::SocketRetirementQueue,
    service: TestNetworkService,
}

#[cfg(feature = "wasmtime-runtime")]
impl TestSocketRetirement {
    pub(crate) fn new(service: TestNetworkService) -> Self {
        Self {
            queue: crate::SocketRetirementQueue::new(),
            service,
        }
    }

    /// The sender a socket resource this fixture stands behind holds.
    pub(crate) fn sender(&self) -> crate::SocketRetirementSender {
        self.queue.sender()
    }

    /// Whether a dying socket has queued anything the store has yet to
    /// close.
    pub(crate) fn queued(&self) -> bool {
        !self.queue.is_empty()
    }

    /// Closes everything queued, answering how many handles it closed.
    pub(crate) fn drain(&self) -> usize {
        crate::retire_queued_handles(&self.queue, &self.service)
    }
}

/// The same again, paired with the log of the listeners it retires.
#[cfg(feature = "wasmtime-runtime")]
pub(crate) fn recording_listener_network_service()
-> (TestNetworkService, triomphe::Arc<TestClosedStreams>) {
    let service = TestNetworkService::new();
    let closed = service.closed_listeners();
    (service, closed)
}

/// The same again, paired with the log of the datagram sockets it
/// retires.
#[cfg(feature = "wasmtime-runtime")]
pub(crate) fn recording_udp_network_service()
-> (TestNetworkService, triomphe::Arc<TestClosedStreams>) {
    let service = TestNetworkService::new();
    let closed = service.closed_udp_sockets();
    (service, closed)
}

/// A [`crate::HostFileSystem`] for a test that needs a host share type
/// but never reaches one: every operation answers
/// [`helios_hal::io::IoError::Unsupported`].
#[derive(Clone)]
pub(crate) struct UnsupportedHostFileSystem;

fn unsupported_host_fs<T>() -> core::future::Ready<Result<T, crate::HostFsError>> {
    core::future::ready(Err(crate::HostFsError::Transport(
        helios_hal::io::IoError::Unsupported,
    )))
}

impl crate::HostFileSystem for UnsupportedHostFileSystem {
    type Write = core::convert::Infallible;

    /// There is no share here, so there is nothing to have cached.
    fn cache_stats(&self) -> Option<crate::HostFsCacheStats> {
        None
    }

    /// No session and no cache, so a restore leaves nothing to drop.
    fn after_machine_restore(
        &self,
        _restore: crate::HostShareRestore,
    ) -> impl core::future::Future<Output = ()> + Send + '_ {
        core::future::ready(())
    }

    /// No session, so nothing to release for a snapshot.
    fn prepare_snapshot(&self) -> impl core::future::Future<Output = ()> + Send + '_ {
        core::future::ready(())
    }

    fn snapshot_finished(&self) {}

    fn stat_path(
        &self,
        _path: &str,
    ) -> impl core::future::Future<Output = Result<crate::HostMetadata, crate::HostFsError>> + Send + '_
    {
        unsupported_host_fs()
    }
    fn read_dir(
        &self,
        _path: &str,
        _limit: crate::HostDirLimit,
    ) -> impl core::future::Future<Output = Result<Vec<crate::HostDirEntry>, crate::HostFsError>>
    + Send
    + '_ {
        unsupported_host_fs()
    }
    fn read_file(
        &self,
        _path: &str,
    ) -> impl core::future::Future<Output = Result<Vec<u8>, crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn read_file_range(
        &self,
        _path: &str,
        _offset: u64,
        _max_bytes: u32,
    ) -> impl core::future::Future<Output = Result<Vec<u8>, crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn prepare_write(
        &self,
        _path: &str,
        _position: helios_hal::fs::WritePosition,
        _len: usize,
    ) -> impl core::future::Future<Output = Result<Self::Write, crate::HostFsError>> + Send + '_
    {
        unsupported_host_fs()
    }
    fn sync_file(
        &self,
        _path: &str,
    ) -> impl core::future::Future<Output = Result<(), crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn truncate_file(
        &self,
        _path: &str,
    ) -> impl core::future::Future<Output = Result<(), crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn set_file_size(
        &self,
        _path: &str,
        _size: u64,
    ) -> impl core::future::Future<Output = Result<(), crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn set_times(
        &self,
        _path: &str,
        _access_nanos: Option<u64>,
        _modified_nanos: Option<u64>,
    ) -> impl core::future::Future<Output = Result<(), crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn create_file(
        &self,
        _path: &str,
        _creation: crate::HostCreation,
    ) -> impl core::future::Future<Output = Result<(), crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn create_directory(
        &self,
        _path: &str,
        _creation: crate::HostCreation,
    ) -> impl core::future::Future<Output = Result<(), crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn remove(
        &self,
        _path: &str,
        _directory: bool,
    ) -> impl core::future::Future<Output = Result<(), crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn rename(
        &self,
        _source: &str,
        _destination: &str,
    ) -> impl core::future::Future<Output = Result<(), crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn hard_link(
        &self,
        _source: &str,
        _destination: &str,
    ) -> impl core::future::Future<Output = Result<(), crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn symlink(
        &self,
        _target: &str,
        _link_path: &str,
        _gid: u32,
    ) -> impl core::future::Future<Output = Result<(), crate::HostFsError>> + Send + '_ {
        unsupported_host_fs()
    }
    fn read_link(
        &self,
        _path: &str,
    ) -> impl core::future::Future<Output = Result<alloc::string::String, crate::HostFsError>> + Send + '_
    {
        unsupported_host_fs()
    }
}

/// The storage of a test machine with neither a host share nor a disk.
#[derive(Clone, Copy, Debug)]
pub(crate) struct UnsupportedStorage;

impl crate::Storage for UnsupportedStorage {
    type HostShare = UnsupportedHostFileSystem;
    type Disk = crate::NoDisks;
}

#[test]
fn floor_only_probe_selects_the_floor_level() {
    let levels = helios_artifact::cwasm_target_isa_levels(env!("HELIOS_BUILD_TARGET"));
    let selected = levels
        .select(Some(floor_only_probe))
        .expect("the floor-only probe answers every feature of every level");
    assert_eq!(selected.name(), levels.floor().name());
    assert_eq!(floor_only_probe("no-such-feature"), None);
}
