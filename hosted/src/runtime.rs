use std::collections::VecDeque;
use std::io::{Read, Write};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant as StdInstant};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender};
use helios_hal::cpu::{Cpu, Instant, ProcessorId, Timebase, current_processor};
use helios_hal::memory::MemoryRegion;
use helios_hal::numa::{NodeId, SingleNode};
use helios_hal::{DeviceInventory, DmaModel, Platform, ProcessorStartupPolicy, ProcessorTopology};
use helios_kernel::Timer;

use crate::config::HostedConfig;
use crate::console::HostedConsole;
use crate::cpu::HostedCpu;
use crate::host_fs::HostedFileSystem;
use crate::net::HostedNetworkDevice;
use crate::rtc::HostRtc;

const NANOS_PER_SECOND: u64 = 1_000_000_000;

type HostedNetworkService = helios_kernel::NetworkService<HostedCpu, HostedNetworkDevice>;
type HostedRuntimeState =
    helios_kernel::HostRuntimeState<HostedCpu, HostedNetworkService, HostedStorage>;
pub(crate) type HostedProgramService =
    helios_kernel::UserProgramService<HostedCpu, HostedNetworkService, HostedStorage>;

/// The hosted machine's storage: the host directory it shares, and no
/// disk.
#[derive(Clone, Copy)]
pub(crate) struct HostedStorage;

impl helios_kernel::Storage for HostedStorage {
    type HostShare = HostedFileSystem;
    type Disk = helios_kernel::NoDisks;
}

/// Shared debug state across all hosted processor threads.
static DEBUG_STATE: OnceLock<HostedRuntimeState> = OnceLock::new();

/// Bytes the host's stdin reader thread has pulled and not yet handed
/// to the kernel, and the process's stdout for the write side.
static SERIAL_INCOMING: Mutex<VecDeque<u8>> = Mutex::new(VecDeque::new());
static SERIAL_OUTPUT: Mutex<Option<std::io::Stdout>> = Mutex::new(None);

fn init_serial() {
    let _ = SERIAL_OUTPUT.lock().unwrap().insert(std::io::stdout());
    spawn_serial_reader();
}

/// Hosted's debug transport is the process's own stdin, which is why it
/// does not go through `helios_kernel::DebugSerialAccess` like the
/// bare-metal backends.
///
/// A host stream has no `ByteSerial::try_read_byte` answer — `read`
/// either returns bytes or parks the thread until some arrive — so the
/// blocking call lives on this dedicated reader thread instead of a
/// processor thread. Each chunk the stream hands over is queued for
/// `read_debug_serial` to drain and raises the console's receive
/// signal, which is what the kernel's input waiters park on.
fn spawn_serial_reader() {
    thread::Builder::new()
        .name("helios-serial-reader".to_owned())
        .spawn(|| {
            let mut stdin = std::io::stdin();
            let mut chunk = [0_u8; 4096];
            loop {
                match stdin.read(&mut chunk) {
                    Ok(0) => return,
                    Ok(read) => {
                        SERIAL_INCOMING
                            .lock()
                            .unwrap()
                            .extend(chunk[..read].iter().copied());
                        DEBUG_CONSOLE.receive_signal().notify_all();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => return,
                }
            }
        })
        .unwrap_or_else(|err| panic!("failed to spawn serial reader thread: {err}"));
}

/// Drains up to `max_bytes` of what the reader thread has received.
/// Empty means no byte has arrived: the caller parks on the console's
/// receive signal, which the reader thread raises per chunk.
fn read_debug_serial(buffer: &mut Vec<u8>, max_bytes: u32) {
    buffer.clear();
    let mut incoming = SERIAL_INCOMING.lock().unwrap();
    let take = incoming.len().min(max_bytes as usize);
    buffer.extend(incoming.drain(..take));
}

/// Hosted's write side is the process's own stdout, and it reaches it
/// through the same kernel console every other backend does: the
/// backend supplies the port, the console owns the right to write to
/// it.
#[derive(Clone, Copy)]
struct HostedDebugPort;

impl helios_hal::serial::ByteSerial for HostedDebugPort {
    /// Reads go through [`read_debug_serial`], for the reason given
    /// there, so nothing ever asks this port for a byte.
    fn try_read_byte(&self) -> Option<u8> {
        None
    }

    fn write_bytes(&self, bytes: &[u8]) {
        let mut guard = SERIAL_OUTPUT.lock().unwrap();
        if let Some(stdout) = guard.as_mut() {
            let _ = stdout.write_all(bytes);
            let _ = stdout.flush();
        }
    }

    /// The reader thread raises the receive signal itself and never
    /// masks, so there is no line to re-enable.
    fn enable_receive_interrupt(&self) {}

    fn disable_receive_interrupt(&self) {}
}

/// The console that owns the right to write to the process's stdout.
static DEBUG_CONSOLE: helios_kernel::DebugConsole = helios_kernel::DebugConsole::new();

impl helios_kernel::DebugSerialAccess for HostedDebugPort {
    type Port = Self;

    fn port() -> Self {
        Self
    }

    fn console() -> &'static helios_kernel::DebugConsole {
        &DEBUG_CONSOLE
    }
}

/// The kernel's writer for this machine's debug serial line.
const DEBUG_SERIAL_WRITER: helios_kernel::DebugSerialWriter =
    helios_kernel::DebugSerialWriter::of::<HostedDebugPort>();

pub struct HostedRuntime {
    machine: Arc<HostedMachine>,
    config: HostedConfig,
    /// The user payload `--bootfs` named, parsed once at start-up and
    /// shared by every processor thread — the hosted backend's boot
    /// module.
    payload: helios_kernel::BootPayload,
}

pub(crate) struct HostedMachine {
    processor_count: usize,
    bootstrap_processor: ProcessorId,
    started_at: StdInstant,
    /// The host's monotonic clock in nanoseconds: one tick is one
    /// nanosecond.
    timebase: Timebase,
    /// Monotonic tick offset added to raw elapsed nanoseconds so [`Cpu::now`]
    /// continues strictly forward across hibernate/resume.
    timebase_offset: AtomicU64,
    heap: HeapReservation,
    #[cfg(test)]
    raw_ticks_override: Mutex<Option<u64>>,
    #[cfg(test)]
    next_resume_handoff: Mutex<Option<helios_hal::cpu::ResumeHandoff>>,
    #[cfg(test)]
    bsp_post_resume_restores: std::sync::atomic::AtomicUsize,
    slots: Box<[ProcessorSlot]>,
    executor_group: OnceLock<helios_kernel::ExecutorGroup>,
    program_service: OnceLock<HostedProgramService>,
    timer_tx: Sender<TimerCommand>,
}

struct ProcessorSlot {
    thread: OnceLock<Thread>,
    started: AtomicBool,
    /// Whether the processor is in service. A hosted processor taken out
    /// of service waits on `restarted` rather than parking, so neither a
    /// wake nor its timer thread's deadline can bring it back: only
    /// `restart_processor` does.
    run: Mutex<SlotRun>,
    restarted: Condvar,
    /// This processor's kernel timer, installed once its own
    /// `helios_kernel::init` has run, so the timer interrupt can advance
    /// it. Written once by the processor's own thread and read only by
    /// it: only the owner runs its interrupt step.
    timer: OnceLock<Timer<HostedCpu>>,
    /// The processor's timer interrupt, raised by the timer thread when
    /// the processor's deadline expires, before it unparks the
    /// processor, and taken by the processor in `park_current`. It is a
    /// level, not a count: expiries before the processor takes it are
    /// one interrupt, as with a hardware comparator.
    timer_interrupt: AtomicBool,
}

/// Where a hosted processor's thread stands between a stop and a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotRun {
    Running,
    Stopped,
    /// The restart arrived before the processor reached its stop: the
    /// window between the kernel publishing that it is stopping and the
    /// thread getting here. The stop consumes it and returns at once.
    RestartPending,
}

struct HeapReservation {
    /// Leaked host allocation handed to the kernel's bootstrap allocator.
    /// Kept as a raw pointer with mutable provenance (never a `Box<[u8]>`) so
    /// the kernel holds exclusive mutable access for the life of the process.
    backing: NonNull<[u8]>,
}

// SAFETY: `HeapReservation` never dereferences `backing`; it only passes the
// leaked host allocation's pointer to `MemoryRegion::new` during bring-up.
unsafe impl Send for HeapReservation {}
// SAFETY: `HeapReservation` never dereferences `backing` across threads.
unsafe impl Sync for HeapReservation {}

enum TimerCommand {
    SetDeadline {
        processor: ProcessorId,
        deadline: Option<Instant>,
    },
    EnablePreemption,
}

impl HostedRuntime {
    pub fn new(config: HostedConfig) -> Self {
        Self {
            machine: HostedMachine::new(
                config.processor_count(),
                config.bootstrap_processor(),
                config.heap_bytes(),
            ),
            payload: load_payload(config.bootfs()),
            config,
        }
    }

    pub fn run(self) -> ! {
        let (ready_tx, ready_rx) = crossbeam_channel::bounded(self.machine.processor_count());
        let mut bootstrap_handle = None;

        for processor_index in 0..self.machine.processor_count() {
            let processor = ProcessorId::new(processor_index as u16);
            let handle = spawn_processor_thread(
                self.machine.clone(),
                self.config.clone(),
                self.payload,
                processor,
                ready_tx.clone(),
            );

            if processor == self.machine.bootstrap_processor() {
                bootstrap_handle = Some(handle);
            }
        }

        drop(ready_tx);
        wait_for_processor_registration(&self.machine, &ready_rx);
        self.machine
            .wake_processor(self.machine.bootstrap_processor());

        let bootstrap_handle =
            bootstrap_handle.expect("bootstrap processor thread was not created");
        bootstrap_handle
            .join()
            .unwrap_or_else(|_| panic!("bootstrap processor thread panicked unexpectedly"));

        panic!("bootstrap processor thread returned unexpectedly");
    }
}

impl HostedMachine {
    pub(crate) fn new(
        processor_count: usize,
        bootstrap_processor: ProcessorId,
        heap_bytes: usize,
    ) -> Arc<Self> {
        let (timer_tx, timer_rx) = crossbeam_channel::unbounded();
        let started_at = StdInstant::now();
        let machine = Arc::new(Self {
            processor_count,
            bootstrap_processor,
            started_at,
            timebase: Timebase::new(NANOS_PER_SECOND),
            timebase_offset: AtomicU64::new(0),
            heap: HeapReservation::new(heap_bytes),
            #[cfg(test)]
            raw_ticks_override: Mutex::new(None),
            #[cfg(test)]
            next_resume_handoff: Mutex::new(None),
            #[cfg(test)]
            bsp_post_resume_restores: std::sync::atomic::AtomicUsize::new(0),
            slots: (0..processor_count).map(|_| ProcessorSlot::new()).collect(),
            executor_group: OnceLock::new(),
            program_service: OnceLock::new(),
            timer_tx,
        });
        spawn_timer_thread(machine.clone(), timer_rx);
        machine
    }

    pub(crate) fn processor_count(&self) -> usize {
        self.processor_count
    }

    pub(crate) fn bootstrap_processor(&self) -> ProcessorId {
        self.bootstrap_processor
    }

    pub(crate) fn install_executor_group(&self, group: helios_kernel::ExecutorGroup) {
        self.executor_group
            .set(group)
            .unwrap_or_else(|_| panic!("hosted executor group was installed more than once"));
    }

    pub(crate) fn executor_group(&self) -> helios_kernel::ExecutorGroup {
        *self
            .executor_group
            .get()
            .expect("hosted secondary started before bootstrap installed ExecutorGroup")
    }

    pub(crate) fn now(&self) -> Instant {
        Instant::new(self.now_ticks())
    }

    pub(crate) fn continue_timebase(&self, floor: Instant) {
        let raw = self.raw_now_ticks();
        let new_offset = floor.ticks().saturating_add(1).saturating_sub(raw);
        self.timebase_offset.store(new_offset, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn set_raw_ticks_override(&self, ticks: Option<u64>) {
        *self.raw_ticks_override.lock().unwrap() = ticks;
    }

    #[cfg(test)]
    pub(crate) fn reset_timebase_offset(&self) {
        self.timebase_offset.store(0, Ordering::Release);
    }

    pub(crate) fn timebase(&self) -> Timebase {
        self.timebase
    }

    pub(crate) fn start_processor(&self, processor: ProcessorId) {
        assert!(
            processor != self.bootstrap_processor,
            "bootstrap processor {} cannot be started twice",
            processor.id()
        );

        let slot = self.slot(processor);
        if slot.started.swap(true, Ordering::AcqRel) {
            return;
        }

        slot.thread
            .get()
            .unwrap_or_else(|| {
                panic!(
                    "processor {} thread has not registered before start",
                    processor.id()
                )
            })
            .unpark();
    }

    /// Whether `start_processor` has been called for `processor`; a
    /// test's processor thread parks until it has, and a park can
    /// return spuriously.
    #[cfg(test)]
    pub(crate) fn is_started(&self, processor: ProcessorId) -> bool {
        self.slot(processor).started.load(Ordering::Acquire)
    }

    /// Raises `processor`'s timer interrupt and wakes it to take it.
    ///
    /// The level is published before the unpark: the unpark's token
    /// outlives a processor that is not parked yet, so the park it
    /// reaches returns at once and finds the level.
    fn raise_timer_interrupt(&self, processor: ProcessorId) {
        self.slot(processor)
            .timer_interrupt
            .store(true, Ordering::Release);
        self.wake_processor(processor);
    }

    /// Installs `processor`'s kernel timer. Called once, on the
    /// processor's own thread, after its `helios_kernel::init`.
    pub(crate) fn install_timer(&self, processor: ProcessorId, timer: Timer<HostedCpu>) {
        self.slot(processor).timer.set(timer).unwrap_or_else(|_| {
            panic!(
                "processor {} timer was installed more than once",
                processor.id()
            )
        });
    }

    /// Runs the timer's interrupt step on `processor` if the timer thread
    /// raised its interrupt since it last took one, the way a bare-metal
    /// backend's timer interrupt handler does. Called on that processor's
    /// own thread. Before the timer is installed the level stays raised
    /// and is taken at the first park after the install, as a masked
    /// comparator's interrupt is taken once it is unmasked.
    pub(crate) fn take_timer_interrupt(&self, processor: ProcessorId) {
        let slot = self.slot(processor);
        let Some(timer) = slot.timer.get() else {
            return;
        };
        if slot.timer_interrupt.swap(false, Ordering::AcqRel) {
            timer.handle_interrupt();
        }
    }

    pub(crate) fn wake_processor(&self, processor: ProcessorId) {
        let slot = self.slot(processor);
        if let Some(thread) = slot.thread.get() {
            thread.unpark();
        }
    }

    /// Takes the calling processor's thread out of service until
    /// [`Self::restart_processor`] names it.
    ///
    /// Its timer deadline is withdrawn first, so the timer thread does
    /// not keep firing for a processor that runs nothing; bringing the
    /// timer base back online programs a fresh one.
    pub(crate) fn stop_current(&self, processor: ProcessorId) {
        let _ = self.timer_tx.send(TimerCommand::SetDeadline {
            processor,
            deadline: None,
        });
        let slot = self.slot(processor);
        let mut run = slot.run.lock().unwrap();
        match *run {
            SlotRun::Running => {
                *run = SlotRun::Stopped;
                slot.restarted.notify_all();
            }
            SlotRun::RestartPending => {
                *run = SlotRun::Running;
                return;
            }
            SlotRun::Stopped => {
                panic!("processor {} stopped while already stopped", processor.id())
            }
        }
        while *run == SlotRun::Stopped {
            run = slot.restarted.wait(run).unwrap();
        }
        // A comparator that expired before the withdrawal reached the
        // timer thread fired into a stopped processor, which takes no
        // interrupt: it comes back with a fresh deadline of its own.
        slot.timer_interrupt.store(false, Ordering::Release);
    }

    /// Blocks until `processor` has entered [`SlotRun::Stopped`].
    pub(crate) fn wait_processor_stopped(&self, processor: ProcessorId) {
        let slot = self.slot(processor);
        let mut run = slot.run.lock().unwrap();
        while *run == SlotRun::Running {
            run = slot.restarted.wait(run).unwrap();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_next_resume_handoff(&self, handoff: helios_hal::cpu::ResumeHandoff) {
        *self.next_resume_handoff.lock().unwrap() = Some(handoff);
    }

    #[cfg(test)]
    pub(crate) fn take_next_resume_handoff(&self) -> Option<helios_hal::cpu::ResumeHandoff> {
        self.next_resume_handoff.lock().unwrap().take()
    }

    #[cfg(test)]
    pub(crate) fn record_bsp_post_resume_restore(&self) {
        self.bsp_post_resume_restores.fetch_add(1, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn bsp_post_resume_restores(&self) -> usize {
        self.bsp_post_resume_restores.load(Ordering::SeqCst)
    }

    /// Puts a stopped processor's thread back in service; one that has
    /// not reached its stop yet returns from it at once.
    pub(crate) fn restart_processor(&self, processor: ProcessorId) {
        let slot = self.slot(processor);
        let mut run = slot.run.lock().unwrap();
        match *run {
            SlotRun::Stopped => {
                *run = SlotRun::Running;
                slot.restarted.notify_one();
            }
            SlotRun::Running => *run = SlotRun::RestartPending,
            SlotRun::RestartPending => panic!(
                "processor {} was restarted twice for one stop",
                processor.id()
            ),
        }
    }

    pub(crate) fn set_deadline(&self, processor: ProcessorId, deadline: Instant) {
        let _ = self.timer_tx.send(TimerCommand::SetDeadline {
            processor,
            deadline: Some(deadline),
        });
    }

    /// Publishes the program service so the hosted timer thread preempts
    /// overdue guests at [`helios_kernel::GUEST_TIME_SLICE`], matching the
    /// bare-metal backends' timer ticks.
    pub(crate) fn install_program_service(&self, service: HostedProgramService) {
        self.program_service
            .set(service)
            .unwrap_or_else(|_| panic!("hosted program service was installed more than once"));
        let _ = self.timer_tx.send(TimerCommand::EnablePreemption);
    }

    fn preempt_overdue_guests(&self) {
        if let Some(service) = self.program_service.get() {
            service.preempt_overdue_guests();
        }
    }

    pub(crate) fn register_thread(&self, processor: ProcessorId, thread: Thread) {
        self.slot(processor)
            .thread
            .set(thread)
            .unwrap_or_else(|_| panic!("processor {} thread was registered twice", processor.id()));
    }

    /// The memory the bootstrap processor primes the kernel with: the one
    /// region the host reserved, on the only node the host machine has.
    pub(crate) fn bootstrap_memory_regions(&self) -> core::iter::Once<MemoryRegion> {
        core::iter::once(self.heap.as_memory_region())
    }

    fn raw_now_ticks(&self) -> u64 {
        #[cfg(test)]
        if let Some(override_ticks) = *self.raw_ticks_override.lock().unwrap() {
            return override_ticks;
        }
        u64::try_from(self.started_at.elapsed().as_nanos())
            .unwrap_or_else(|err| panic!("hosted uptime exceeds u64 nanos: {err}"))
    }

    fn now_ticks(&self) -> u64 {
        self.raw_now_ticks()
            .saturating_add(self.timebase_offset.load(Ordering::Acquire))
    }

    fn slot(&self, processor: ProcessorId) -> &ProcessorSlot {
        &self.slots[usize::from(processor.id())]
    }
}

fn spawn_processor_thread(
    machine: Arc<HostedMachine>,
    config: HostedConfig,
    payload: helios_kernel::BootPayload,
    processor: ProcessorId,
    ready_tx: Sender<ProcessorId>,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name(format!("helios-hosted-p{}", processor.id()))
        .spawn(move || {
            machine.register_thread(processor, thread::current());
            ready_tx
                .send(processor)
                .unwrap_or_else(|err| panic!("failed to report processor readiness: {err}"));

            thread::park();

            let cpu = HostedCpu::new(processor, machine.clone());
            assert_eq!(
                current_processor(),
                processor,
                "hosted processor identity must be seeded before priming the allocator or allocating"
            );
            let console = HostedConsole::new();
            let mut allocator_primed_ticks = None;
            if processor == machine.bootstrap_processor() {
                // The host machine reports no NUMA description: one node
                // holds every processor and all of the reserved heap.
                let pool = helios_kernel::prime_bootstrap_allocator(
                    machine.bootstrap_memory_regions(),
                    &SingleNode::new(machine.processor_count()),
                );
                allocator_primed_ticks = Some(cpu.now().ticks());
                machine.install_executor_group(helios_kernel::ExecutorGroup::new(pool));
            }
            let mut devices = DeviceInventory::new().with_debug_serial();
            if config.init_wasi_root().is_some() {
                devices = devices.with_host_share();
            }
            let platform = Platform::new(console, cpu.clone())
                .with_topology(
                    ProcessorTopology::start_all_secondaries(
                        machine.bootstrap_processor(),
                        machine.processor_count(),
                    )
                    .with_startup_policy(ProcessorStartupPolicy::BootstrapOnly),
                )
                .with_dma_model(DmaModel::Translated)
                .with_devices(devices);
            let kernel = helios_kernel::init(platform, machine.executor_group());
            cpu.install_timer(kernel.timer());
            let debug_state = shared_debug_state(&machine, payload);
            if processor == machine.bootstrap_processor() {
                if let Some(ticks) = allocator_primed_ticks {
                    debug_state
                        .record_boot_phase_at(helios_kernel::BootPhase::AllocatorPrimed, ticks);
                }
                init_serial();

                // The hosted backend has no entropy device: the host OS
                // is the only cryptographic source, and it is always
                // there, so the root DRBG never reseeds after boot.
                // `NoEntropyDevice` is uninhabited, which is how that
                // fact is stated to the type system.
                //
                // A hosted run has no VMM generation ID window, so the
                // machine generation moves only through `advance`.
                let machine_generation = helios_kernel::MachineGeneration::new(None);
                debug_state.install_machine_generation(machine_generation.clone());
                debug_state.install_root_entropy(helios_kernel::seed_root_entropy(
                    &cpu,
                    None,
                    None::<&helios_kernel::NoEntropyDevice>,
                    machine_generation,
                ));
                debug_state.record_boot_phase(helios_kernel::BootPhase::RootEntropySeeded, &cpu);

                // The host's clock is this backend's calendar, and it is
                // read once, here, before any component can ask what
                // time it is.
                debug_state.seed_wall_clock(cpu.now().ticks(), &HostRtc);
                helios_kernel::install_generation_reactions(
                    &kernel,
                    debug_state.clone(),
                    Some(HostRtc),
                );

                // Install host filesystem if configured.
                if let Some(root) = config.init_wasi_root() {
                    debug_state.install_host_fs_service(HostedFileSystem::new(root));
                }
                debug_state.record_boot_phase(helios_kernel::BootPhase::DevicesInstalled, &cpu);

                // Install component host program service (same as riscv/x86).
                if let Some(program_service) = helios_kernel::install_component_host_program_service(
                    &kernel,
                    &cpu,
                    &debug_state,
                    read_debug_serial,
                    DEBUG_SERIAL_WRITER,
                ) {
                    machine.install_program_service(program_service);
                }

                // Start non-bootstrap processors for component host topology.
                for p in helios_kernel::component_host_processors_to_start(
                    machine.processor_count(),
                    machine.bootstrap_processor(),
                ) {
                    cpu.start_processor(p);
                }
            }

            helios_kernel::run_component_host_processor_forever(
                cpu,
                kernel,
                debug_state,
                read_debug_serial,
                DEBUG_SERIAL_WRITER,
            );
        })
        .unwrap_or_else(|err| panic!("failed to spawn processor {}: {err}", processor.id()))
}

/// Reads `--bootfs` once, up front: a missing or malformed payload is a
/// start-up failure, not something a booted kernel discovers.
fn load_payload(path: &std::path::Path) -> helios_kernel::BootPayload {
    let bytes = std::fs::read(path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    helios_kernel::BootPayload::parse(Box::leak(bytes.into_boxed_slice())).unwrap_or_else(|error| {
        panic!(
            "{} is not a valid helios-bootfs payload: {error}",
            path.display()
        )
    })
}

fn shared_debug_state(
    machine: &HostedMachine,
    payload: helios_kernel::BootPayload,
) -> HostedRuntimeState {
    DEBUG_STATE
        .get_or_init(|| {
            helios_kernel::RuntimeState::new(
                machine.timebase(),
                machine.processor_count(),
                0,
                payload,
                helios_kernel::GuestIsa::for_build_target(Some(
                    crate::cpu::detect_host_native_feature,
                )),
            )
        })
        .clone()
}

fn wait_for_processor_registration(machine: &HostedMachine, ready_rx: &Receiver<ProcessorId>) {
    for expected in 0..machine.processor_count() {
        let processor = ready_rx.recv().unwrap_or_else(|err| {
            panic!(
                "processor registration channel closed after {} registrations: {err}",
                expected
            )
        });
        tracing::info!("processor {} registered", processor.id());
    }
}

impl ProcessorSlot {
    fn new() -> Self {
        Self {
            thread: OnceLock::new(),
            started: AtomicBool::new(false),
            run: Mutex::new(SlotRun::Running),
            restarted: Condvar::new(),
            timer: OnceLock::new(),
            timer_interrupt: AtomicBool::new(false),
        }
    }
}

impl HeapReservation {
    fn new(bytes: usize) -> Self {
        let raw = Box::into_raw(vec![0u8; bytes].into_boxed_slice());
        let backing = NonNull::new(raw).expect("Box::into_raw returned null");
        Self { backing }
    }

    fn as_memory_region(&self) -> MemoryRegion {
        // SAFETY: `self.backing` is a leaked host allocation with writable
        // provenance that nothing else accesses and that outlives the kernel.
        unsafe { MemoryRegion::new(self.backing, NodeId::FIRST) }
    }
}

fn spawn_timer_thread(machine: Arc<HostedMachine>, rx: Receiver<TimerCommand>) {
    thread::Builder::new()
        .name("helios-timer".to_owned())
        .spawn(move || {
            let mut deadlines = vec![None::<Instant>; machine.processor_count()];
            let slice_ticks = machine
                .timebase()
                .duration_to_ticks(helios_kernel::GUEST_TIME_SLICE);
            assert!(
                slice_ticks != 0,
                "hosted guest time slice {:?} converted to zero ticks",
                helios_kernel::GUEST_TIME_SLICE
            );
            let mut next_preempt: Option<Instant> = None;

            loop {
                let next_deadline = deadlines.iter().filter_map(|&d| d).min();
                let wake_at = match (next_deadline, next_preempt) {
                    (Some(deadline), Some(preempt)) => Some(deadline.min(preempt)),
                    (deadline, preempt) => deadline.or(preempt),
                };

                let command = if let Some(deadline) = wake_at {
                    let now = machine.now();
                    if deadline <= now {
                        fire_expired_deadlines(&machine, &mut deadlines, now);
                        advance_preemption(&machine, &mut next_preempt, slice_ticks, now);
                        continue;
                    }
                    let ticks_remaining = deadline.ticks().saturating_sub(now.ticks());
                    match rx.recv_timeout(Duration::from_nanos(ticks_remaining)) {
                        Ok(cmd) => cmd,
                        Err(RecvTimeoutError::Timeout) => {
                            let now = machine.now();
                            fire_expired_deadlines(&machine, &mut deadlines, now);
                            advance_preemption(&machine, &mut next_preempt, slice_ticks, now);
                            continue;
                        }
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                } else {
                    match rx.recv() {
                        Ok(cmd) => cmd,
                        Err(_) => return,
                    }
                };

                match command {
                    TimerCommand::SetDeadline {
                        processor,
                        deadline,
                    } => {
                        let slot = usize::from(processor.id());
                        deadlines[slot] = deadline;
                    }
                    TimerCommand::EnablePreemption => {
                        let now = machine.now();
                        next_preempt = Some(Instant::new(now.ticks().saturating_add(slice_ticks)));
                    }
                }
            }
        })
        .unwrap_or_else(|err| panic!("failed to spawn timer thread: {err}"));
}

fn fire_expired_deadlines(
    machine: &HostedMachine,
    deadlines: &mut [Option<Instant>],
    now: Instant,
) {
    for (slot, deadline) in deadlines.iter_mut().enumerate() {
        if let Some(d) = *deadline
            && d <= now
        {
            *deadline = None;
            machine.raise_timer_interrupt(ProcessorId::new(slot as u16));
        }
    }
}

fn advance_preemption(
    machine: &HostedMachine,
    next_preempt: &mut Option<Instant>,
    slice_ticks: u64,
    now: Instant,
) {
    if let Some(due) = *next_preempt
        && due <= now
    {
        machine.preempt_overdue_guests();
        *next_preempt = Some(Instant::new(now.ticks().saturating_add(slice_ticks)));
    }
}
