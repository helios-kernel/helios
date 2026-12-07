//! x86-64 micro-VM platform: `bzImage` loader, ACPI tables, per-vCPU xAPIC,
//! I/O APIC, 16550A COM1 serial, 8254 PIT, and cooperative async execution loop.

pub mod acpi;
pub mod boot;
pub mod ioapic;
pub mod lapic;
pub mod pit;
pub mod serial;

use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

use async_channel::{Receiver, Sender};
use futures_lite::future::or;
use helios_api::bindings::wasi::clocks::monotonic_clock;
use helios_api::hv::{
    GuestMemory, GuestPhysAddr, HvError, IoAccess, IoEvent, IoEventBackend, IoWidth, IrqLevel,
    MmioRouter, Permissions, PioRouter, Vcpu, Vm, VmExit, X86Regs,
};
use tracing::{debug, info};

use crate::boot::{MAX_VIRTIO_SLOTS, VIRTIO_MMIO_STRIDE, VirtioSlot};
use crate::error::{Error, Result};
use crate::file::{BlockBackend, WasiFile};
use crate::hv_backend::{IoEventRegistrar, IrqTarget};
use crate::virtio::block::VirtioBlock;
use crate::virtio::console::{ConsoleSink, VirtioConsole};
use crate::virtio::fs::VirtioFs;
use crate::virtio::fs::backend::{FsBackend, WasiFsBackend};
use crate::virtio::net::{NetBackend, VirtioNet};
use crate::virtio::vsock::{VirtioVsock, VsockBackend};
use crate::vm::{ExitReason, KickContext, MicroVmConfig, QueueKickTarget};

use acpi::AcpiPm;
use ioapic::IoApic;
use lapic::{IA32_APIC_BASE_MSR, LAPIC_BASE, LAPIC_SIZE, Lapic, LapicAction};
use pit::{PIT_GSI, PIT_PORT_B, Pit8254};
use serial::{COM1_GSI, Serial16550};

/// First virtio-mmio transport MMIO base in the x86-64 32-bit MMIO hole.
pub const VIRTIO_MMIO_BASE: GuestPhysAddr = GuestPhysAddr::new(0xd000_0000);

/// Maximum xAPIC physical processor count (APIC ID `0xfe` is I/O APIC, `0xff` is broadcast).
pub const MAX_X86_CPUS: u32 = 254;

/// I/O APIC GSI assignments for up to 16 virtio-mmio slots (non-ISA GSIs
/// `16..32` so Linux honors level-triggered ACPI `_CRS` without colliding with
/// preconfigured edge-triggered ISA GSIs `0..15`).
pub const VIRTIO_GSIS: [u32; MAX_VIRTIO_SLOTS] = [
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
];

/// Default x86-64 Linux kernel command line when booting an initramfs.
pub const DEFAULT_INITRAMFS_CMDLINE: &str =
    "console=hvc0 earlycon=uart,io,0x3f8 quiet rdinit=/init panic=-1";

/// Default x86-64 Linux kernel command line when booting a `virtio-fs` rootfs directly.
pub const DEFAULT_ROOTFS_CMDLINE: &str =
    "console=hvc0 earlycon=uart,io,0x3f8 quiet root=rootfs rootfstype=virtiofs rw panic=-1";

/// Allocates the `index`-th x86-64 virtio-mmio MMIO base and I/O APIC GSI.
pub fn virtio_slot(index: usize) -> Result<VirtioSlot> {
    let &irq = VIRTIO_GSIS.get(index).ok_or(Error::Config(
        "too many virtio-mmio devices for x86-64 I/O APIC table (max 16)",
    ))?;
    let base = VIRTIO_MMIO_BASE
        .checked_add((index as u64) * VIRTIO_MMIO_STRIDE)
        .ok_or(Error::Config("x86 virtio MMIO address overflow"))?;
    Ok(VirtioSlot { base, irq })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApState {
    WaitForSipi,
    PendingSipi(u8),
    Running,
}

enum CpuAction {
    Start64 {
        entry: GuestPhysAddr,
        boot_params: GuestPhysAddr,
        cr3: GuestPhysAddr,
        rsp: GuestPhysAddr,
    },
    StartSipi {
        vector: u8,
    },
    Run,
    Park,
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimerKind {
    Lapic(u32),
    Pit,
}

enum Event {
    Exit { cpu: u32, exit: VmExit },
    QueueKick(QueueKickTarget),
    Timer(TimerKind),
    Failed(Error),
    Input(Vec<u8>),
}

/// Non-blocking handle updating an async timer task's next absolute nanosecond deadline.
struct TimerHandle {
    deadline: Rc<Cell<Option<u64>>>,
    wake: Sender<()>,
}

impl TimerHandle {
    fn spawn(kind: TimerKind, events: Sender<Event>, shutdown: Receiver<()>) -> Self {
        let deadline = Rc::new(Cell::new(None));
        let (wake, wake_rx) = async_channel::bounded(1);
        let task_deadline = deadline.clone();
        helios_api::task::spawn(async move {
            run_timer_task(kind, task_deadline, wake_rx, events, shutdown).await;
        });
        Self { deadline, wake }
    }

    fn set(&self, next: Option<u64>) {
        if self.deadline.get() != next {
            self.deadline.set(next);
            let _ = self.wake.try_send(());
        }
    }
}

async fn run_timer_task(
    kind: TimerKind,
    deadline: Rc<Cell<Option<u64>>>,
    wake_rx: Receiver<()>,
    events: Sender<Event>,
    shutdown: Receiver<()>,
) {
    loop {
        while wake_rx.try_recv().is_ok() {}
        let target = deadline.get();
        match target {
            None => {
                let keep_going = or(async { wake_rx.recv().await.is_ok() }, async {
                    let _ = shutdown.recv().await;
                    false
                })
                .await;
                if !keep_going {
                    return;
                }
            }
            Some(when) => {
                let now = monotonic_clock::now();
                if now >= when {
                    deadline.set(None);
                    if events.send(Event::Timer(kind)).await.is_err() {
                        return;
                    }
                    continue;
                }
                let outcome = or(
                    async {
                        monotonic_clock::wait_until(when).await;
                        Some(true)
                    },
                    or(async { wake_rx.recv().await.ok().map(|()| false) }, async {
                        let _ = shutdown.recv().await;
                        None
                    }),
                )
                .await;
                match outcome {
                    None => return,
                    Some(true) => {
                        if deadline.get() == Some(when) {
                            deadline.set(None);
                            if events.send(Event::Timer(kind)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Some(false) => {}
                }
            }
        }
    }
}

/// Complete x86-64 device set owned by the single device task (zero `dyn`).
pub struct X86DeviceSet<F: FsBackend> {
    pub lapics: Vec<Lapic>,
    pub ioapic: IoApic,
    pub serial: Serial16550,
    pub pit: Pit8254,
    pub acpi_pm: AcpiPm,
    cmos_index: u8,
    tsc_adjust: Vec<u64>,
    pub console: Option<VirtioConsole>,
    pub block: Option<VirtioBlock>,
    pub net: Option<VirtioNet>,
    pub vsock: Option<VirtioVsock>,
    pub fs_devices: Vec<VirtioFs<F>>,
}

impl<F: FsBackend> X86DeviceSet<F> {
    pub fn new(
        cpus: u32,
        console: Option<VirtioConsole>,
        block: Option<VirtioBlock>,
        net: Option<VirtioNet>,
        vsock: Option<VirtioVsock>,
        fs_devices: Vec<VirtioFs<F>>,
    ) -> Self {
        Self {
            lapics: (0..cpus).map(Lapic::new).collect(),
            ioapic: IoApic::new(),
            serial: Serial16550::new(),
            pit: Pit8254::new(),
            acpi_pm: AcpiPm::new(),
            cmos_index: 0,
            tsc_adjust: vec![0; cpus as usize],
            console,
            block,
            net,
            vsock,
            fs_devices,
        }
    }

    pub fn dispatch_mmio(
        &mut self,
        cpu: u32,
        address: GuestPhysAddr,
        access: IoAccess,
        now_ns: u64,
        memory: &impl GuestMemory,
        lapic_actions: &mut Vec<LapicAction>,
    ) -> Result<u64> {
        if let Some(offset) = address.offset_from(LAPIC_BASE)
            && offset < LAPIC_SIZE
        {
            let total_cpus = self.lapics.len() as u32;
            let logical_ids: Vec<(u32, u32)> =
                self.lapics.iter().map(|l| (l.ldr(), l.dfr())).collect();
            let lapic = self
                .lapics
                .get_mut(cpu as usize)
                .ok_or(Error::Config("invalid LAPIC vCPU index"))?;
            return lapic.access(
                offset,
                access,
                now_ns,
                total_cpus,
                &logical_ids,
                lapic_actions,
            );
        }
        let mut router = MmioRouter::new()
            .with_bus(self.fs_devices.as_mut_slice())
            .with_bus(self.vsock.as_mut())
            .with_bus(self.net.as_mut())
            .with_bus(self.block.as_mut())
            .with_bus(self.console.as_mut())
            .with_bus(&mut self.ioapic);
        router
            .dispatch(address, access, memory)?
            .ok_or(Error::UnmappedDevice(address))
    }

    pub fn dispatch_pio(&mut self, port: u16, access: IoAccess, now_ns: u64) -> Result<u64> {
        let mut router = PioRouter::new()
            .with_bus(&mut self.acpi_pm)
            .with_bus(&mut self.pit)
            .with_bus(&mut self.serial);
        if let Some(value) = router.dispatch(port, access, &now_ns)? {
            return Ok(value);
        }
        if port == PIT_PORT_B {
            return Ok(self.pit.access_port_b(access, now_ns));
        }
        match (port, access) {
            // i8042 keyboard controller: command 0xfe requests CPU reset.
            (0x0064, IoAccess::Write(write)) => {
                if (write.value as u8) == 0xfe {
                    self.acpi_pm.request_shutdown();
                }
                Ok(0)
            }
            (0x0060 | 0x0064, IoAccess::Read(_)) => Ok(0),
            // Legacy 8259 PICs: IRR/ISR = 0, IMR = 0xff (all masked).
            (0x0020 | 0x00a0, IoAccess::Read(_)) => Ok(0),
            (0x0021 | 0x00a1, IoAccess::Read(_)) => Ok(0xff),
            // CMOS / MC146818 RTC: UIP = 0 and valid BCD date so Linux never spins.
            (0x0070, IoAccess::Write(write)) => {
                self.cmos_index = (write.value as u8) & 0x7f;
                Ok(0)
            }
            (0x0071, IoAccess::Read(_)) => Ok(u64::from(match self.cmos_index {
                0x00 | 0x02 | 0x04 => 0x00u8, // 00:00:00
                0x06..=0x08 => 0x01,          // day 1, month 1
                0x09 => 0x26,                 // year 26 (BCD)
                0x0a => 0x26,                 // UIP=0, 32.768 kHz divider
                0x0b => 0x02,                 // 24-hour mode
                0x0c => 0x00,
                0x0d => 0x80, // VRT valid RAM and time
                0x32 => 0x20, // century 20 (BCD)
                _ => 0x00,
            })),
            // PCI reset control register (0xcf9): bit 2 requests system reset.
            (0x0cf9, IoAccess::Write(write)) => {
                if write.value & 0x04 != 0 {
                    self.acpi_pm.request_shutdown();
                }
                Ok(0)
            }
            // Unpopulated x86 I/O ports float high on reads and ignore writes.
            (_, IoAccess::Read(width)) => Ok(match width {
                IoWidth::Byte => 0xff,
                IoWidth::Word => 0xffff,
                IoWidth::Dword => 0xffff_ffff,
                IoWidth::Qword => u64::MAX,
            }),
            (_, IoAccess::Write(_)) => Ok(0),
        }
    }

    pub fn dispatch_msr(&mut self, cpu: u32, register: u32, access: IoAccess) -> Result<u64> {
        let idx = cpu as usize;
        match (register, access) {
            (IA32_APIC_BASE_MSR, IoAccess::Read(_)) => Ok(self.lapics[idx].apic_base()),
            (IA32_APIC_BASE_MSR, IoAccess::Write(write)) => {
                self.lapics[idx].set_apic_base(write.value);
                Ok(0)
            }
            // IA32_TSC_ADJUST
            (0x0000_003b, IoAccess::Read(_)) => Ok(self.tsc_adjust[idx]),
            (0x0000_003b, IoAccess::Write(write)) => {
                self.tsc_adjust[idx] = write.value;
                Ok(0)
            }
            // IA32_FEATURE_CONTROL: locked, VMX/SMX disabled.
            (0x0000_003a, IoAccess::Read(_)) => Ok(1),
            // IA32_MISC_ENABLE: fast strings enabled.
            (0x0000_01a0, IoAccess::Read(_)) => Ok(1),
            (_, IoAccess::Read(_)) => {
                debug!(
                    cpu,
                    register = format_args!("{register:#x}"),
                    "unhandled guest RDMSR -> 0"
                );
                Ok(0)
            }
            (_, IoAccess::Write(write)) => {
                debug!(
                    cpu,
                    register = format_args!("{register:#x}"),
                    value = format_args!("{:#x}", write.value),
                    "ignoring unhandled guest WRMSR"
                );
                Ok(0)
            }
        }
    }

    pub fn register_all_ioevents<R: IoEventRegistrar>(
        &self,
        registrar: &R,
    ) -> Result<Vec<(QueueKickTarget, IoEvent<R::Backend>)>> {
        let mut out = Vec::new();
        if let Some(console) = &self.console {
            for (q, ev) in console.register_queue_ioevents(registrar)? {
                out.push((QueueKickTarget::Console(q), ev));
            }
        }
        if let Some(block) = &self.block {
            for (q, ev) in block.register_queue_ioevents(registrar)? {
                out.push((QueueKickTarget::Block(q), ev));
            }
        }
        if let Some(net) = &self.net {
            for (q, ev) in net.register_queue_ioevents(registrar)? {
                out.push((QueueKickTarget::Net(q), ev));
            }
        }
        if let Some(vsock) = &self.vsock {
            for (q, ev) in vsock.register_queue_ioevents(registrar)? {
                out.push((QueueKickTarget::Vsock(q), ev));
            }
        }
        for (index, fs) in self.fs_devices.iter().enumerate() {
            for (queue, ev) in fs.register_queue_ioevents(registrar)? {
                out.push((QueueKickTarget::Fs { index, queue }, ev));
            }
        }
        Ok(out)
    }

    pub fn deliver_ioapic_irqs(&mut self, irq_target: &impl IrqTarget) -> Result<()> {
        for delivery in self.ioapic.drain_deliveries() {
            if delivery.logical_dest {
                for (cpu, lapic) in self.lapics.iter_mut().enumerate() {
                    if lapic.matches_logical(delivery.dest)
                        && let Some(vec) =
                            lapic.raise_vector(delivery.vector, delivery.level_triggered)
                    {
                        irq_target.set_irq_line(cpu as u32, u32::from(vec), IrqLevel::Pulse)?;
                    }
                }
            } else if delivery.dest == 0xff {
                for (cpu, lapic) in self.lapics.iter_mut().enumerate() {
                    if let Some(vec) = lapic.raise_vector(delivery.vector, delivery.level_triggered)
                    {
                        irq_target.set_irq_line(cpu as u32, u32::from(vec), IrqLevel::Pulse)?;
                    }
                }
            } else if let Some(lapic) = self.lapics.get_mut(usize::from(delivery.dest))
                && let Some(vec) = lapic.raise_vector(delivery.vector, delivery.level_triggered)
            {
                irq_target.set_irq_line(
                    u32::from(delivery.dest),
                    u32::from(vec),
                    IrqLevel::Pulse,
                )?;
            }
        }
        Ok(())
    }

    pub fn sync_all_irqs(&mut self, irq_target: &impl IrqTarget) -> Result<()> {
        self.ioapic.set_line(COM1_GSI, self.serial.irq_asserted());
        if let Some(console) = &self.console {
            self.ioapic.set_line(console.irq(), console.irq_asserted());
        }
        if let Some(block) = &self.block {
            self.ioapic.set_line(block.irq(), block.irq_asserted());
        }
        if let Some(net) = &self.net {
            self.ioapic.set_line(net.irq(), net.irq_asserted());
        }
        if let Some(vsock) = &self.vsock {
            self.ioapic.set_line(vsock.irq(), vsock.irq_asserted());
        }
        for fs in &self.fs_devices {
            self.ioapic.set_line(fs.irq(), fs.irq_asserted());
        }
        self.deliver_ioapic_irqs(irq_target)
    }

    pub async fn handle_kick<G, B, S, N, V, I>(
        &mut self,
        target: QueueKickTarget,
        ctx: &mut KickContext<'_, G, B, S, N, V, I>,
    ) -> Result<()>
    where
        G: GuestMemory,
        B: BlockBackend,
        S: ConsoleSink,
        N: NetBackend,
        V: VsockBackend,
        I: IrqTarget,
    {
        match target {
            QueueKickTarget::Console(q) => {
                if let Some(console) = &mut self.console {
                    match q {
                        0 => console.process_input(ctx.memory, ctx.console_input)?,
                        1 => console.process_output(ctx.memory, ctx.console_sink).await?,
                        2 | 3 => console.process_control(ctx.memory)?,
                        _ => {}
                    }
                }
            }
            QueueKickTarget::Block(_) => {
                if let (Some(block), Some(backend)) = (&mut self.block, ctx.block_backend) {
                    block.process_requests(ctx.memory, backend).await?;
                }
            }
            QueueKickTarget::Net(q) => {
                if let Some(net) = &mut self.net {
                    if q == 1 {
                        net.process_tx(ctx.memory, ctx.net_backend)?;
                    } else {
                        net.process_rx(ctx.memory, ctx.net_backend)?;
                    }
                }
            }
            QueueKickTarget::Vsock(q) => {
                if let Some(vsock) = &mut self.vsock {
                    if q == 1 {
                        vsock.process_tx(ctx.memory, ctx.vsock_backend)?;
                        vsock.process_rx(ctx.memory, ctx.vsock_backend)?;
                    } else if q == 0 {
                        vsock.process_rx(ctx.memory, ctx.vsock_backend)?;
                    }
                }
            }
            QueueKickTarget::Fs { index, queue } => {
                if let Some(fs) = self.fs_devices.get_mut(index) {
                    fs.process_queue(ctx.memory, usize::from(queue)).await?;
                }
            }
        }
        self.sync_all_irqs(ctx.irq_target)
    }
}

/// Boots and runs an x86-64 Linux guest over `helios:hv` (Intel VT-x VMX/EPT).
pub async fn run_vm<S, N, V>(
    config: &MicroVmConfig,
    cmdline: &str,
    kernel: &WasiFile,
    header_bytes: &[u8],
    mut console_sink: S,
    mut net_backend: N,
    mut vsock_backend: V,
) -> Result<ExitReason>
where
    S: ConsoleSink,
    N: NetBackend,
    V: VsockBackend,
{
    if config.cpus > MAX_X86_CPUS {
        return Err(Error::Config("x86-64 xAPIC supports at most 254 vCPUs"));
    }
    let vm = Vm::create(config.memory_bytes)?;
    let memory = vm.allocate_memory(
        boot::RAM_BASE,
        config.memory_bytes,
        Permissions::READ | Permissions::WRITE | Permissions::EXECUTE,
    )?;

    let mut next_slot = 0usize;
    let mut virtio_slots = Vec::new();
    let mut alloc_slot = || -> Result<VirtioSlot> {
        let slot = virtio_slot(next_slot)?;
        next_slot += 1;
        virtio_slots.push(slot);
        Ok(slot)
    };

    let console = match config.console {
        Some(cfg) => Some(VirtioConsole::console(alloc_slot()?, cfg.cols, cfg.rows)),
        None => None,
    };
    let (block, disk_file) = match &config.block {
        Some(cfg) => {
            let file = WasiFile::open(&cfg.path, !cfg.read_only).await?;
            if !file.size().is_multiple_of(512) {
                return Err(Error::Config("disk size must be a multiple of 512 bytes"));
            }
            let dev = VirtioBlock::block(alloc_slot()?, file.size() / 512, cfg.read_only);
            (Some(dev), Some(file))
        }
        None => (None, None),
    };
    let net = match config.net {
        Some(cfg) => Some(VirtioNet::net(alloc_slot()?, cfg)),
        None => None,
    };
    let vsock = match config.vsock {
        Some(cfg) => Some(VirtioVsock::vsock(alloc_slot()?, cfg)),
        None => None,
    };
    let mut fs_devices = Vec::with_capacity(config.fs_shares.len());
    for share in &config.fs_shares {
        let backend = WasiFsBackend::open_root(&share.host_path, share.read_only).await?;
        fs_devices.push(VirtioFs::fs(alloc_slot()?, &share.tag, backend)?);
    }

    let layout = boot::load(
        kernel,
        header_bytes,
        config.initramfs.as_deref(),
        cmdline,
        config.cpus,
        &virtio_slots,
        &memory,
    )
    .await?;

    let mut devices = X86DeviceSet::new(config.cpus, console, block, net, vsock, fs_devices);

    let ioevents = devices.register_all_ioevents(&vm)?;
    let ioevent_count = ioevents.len();
    info!(
        ioevent_count,
        "registered x86-64 virtio-mmio queue ioevents"
    );

    let (events, receiver) = async_channel::bounded(config.cpus as usize * 2 + ioevent_count + 8);
    let (shutdown_tx, shutdown_rx) = async_channel::bounded::<()>(1);

    for (target, event) in ioevents {
        let events = events.clone();
        let shutdown = shutdown_rx.clone();
        helios_api::task::spawn(async move {
            run_ioevent_watcher(target, event, events, shutdown).await;
        });
    }

    let lapic_timers: Vec<TimerHandle> = (0..config.cpus)
        .map(|id| TimerHandle::spawn(TimerKind::Lapic(id), events.clone(), shutdown_rx.clone()))
        .collect();
    let pit_timer = TimerHandle::spawn(TimerKind::Pit, events.clone(), shutdown_rx.clone());

    let mut cpus = Vec::with_capacity(config.cpus as usize);
    let mut commands = Vec::with_capacity(config.cpus as usize);
    let mut ap_state = vec![ApState::WaitForSipi; config.cpus as usize];
    let mut in_flight = vec![false; config.cpus as usize];

    for id in 0..config.cpus {
        // 256 architectural x86 external interrupt vectors.
        let cpu = Rc::new(vm.create_vcpu(id, 256)?);
        let (tx, rx) = async_channel::bounded(1);
        commands.push(tx);
        cpus.push(cpu.clone());
        let output = events.clone();
        helios_api::task::spawn(async move {
            if let Err(error) = run_cpu(id, cpu, rx, output.clone()).await {
                let _ = output.send(Event::Failed(error)).await;
            }
        });
    }

    let (input_done, input_ack) = async_channel::bounded(1);
    if devices.console.is_some() {
        let output = events.clone();
        helios_api::task::spawn(async move {
            let (mut input, completion) = helios_api::bindings::wasi::cli::stdin::read_via_stream();
            loop {
                let (status, bytes) = input
                    .read(Vec::with_capacity(helios_api::hv::TRANSFER_CHUNK_BYTES))
                    .await;
                let closed = helios_api::stream_closed(status);
                if !bytes.is_empty()
                    && (output.send(Event::Input(bytes)).await.is_err()
                        || input_ack.recv().await.is_err())
                {
                    return;
                }
                if closed {
                    break;
                }
            }
            if let Err(error) = completion.await {
                let _ = output
                    .send(Event::Failed(Error::Io(std::io::Error::other(format!(
                        "stdin: {error:?}"
                    )))))
                    .await;
            }
        });
    }

    ap_state[0] = ApState::Running;
    in_flight[0] = true;
    commands[0]
        .send(CpuAction::Start64 {
            entry: layout.entry,
            boot_params: layout.boot_params,
            cr3: layout.pml4,
            rsp: layout.stack_top,
        })
        .await
        .map_err(|_| Error::ChannelClosed)?;

    let mut input = VecDeque::new();
    let mut input_waiting = false;
    let mut lapic_actions = Vec::new();

    let outcome: Result<ExitReason> = async {
        while let Ok(event) = receiver.recv().await {
            let mut response: Option<(u32, CpuAction)> = None;
            let now_ns = monotonic_clock::now();
            match event {
                Event::Failed(error) => return Err(error),
                Event::Input(bytes) => {
                    input.extend(bytes);
                    input_waiting = true;
                    if let Some(console) = &mut devices.console {
                        console.process_input(&memory, &mut input)?;
                        if input_waiting && input.is_empty() {
                            input_done
                                .send(())
                                .await
                                .map_err(|_| Error::ChannelClosed)?;
                            input_waiting = false;
                        }
                        devices.sync_all_irqs(&vm)?;
                    }
                }
                Event::QueueKick(target) => {
                    let mut ctx = KickContext {
                        memory: &memory,
                        console_sink: &mut console_sink,
                        console_input: &mut input,
                        block_backend: disk_file.as_ref(),
                        net_backend: &mut net_backend,
                        vsock_backend: &mut vsock_backend,
                        irq_target: &vm,
                    };
                    devices.handle_kick(target, &mut ctx).await?;
                    if input_waiting && input.is_empty() {
                        input_done
                            .send(())
                            .await
                            .map_err(|_| Error::ChannelClosed)?;
                        input_waiting = false;
                    }
                }
                Event::Timer(TimerKind::Lapic(cpu)) => {
                    let idx = cpu as usize;
                    if ap_state[idx] == ApState::Running {
                        if let Some(vector) = devices.lapics[idx].poll_timer(now_ns)
                            && let Some(deliver) = devices.lapics[idx].raise_vector(vector, false)
                        {
                            vm.set_irq_line(cpu, u32::from(deliver), IrqLevel::Pulse)?;
                        }
                        lapic_timers[idx].set(devices.lapics[idx].timer_deadline());
                    }
                }
                Event::Timer(TimerKind::Pit) => {
                    if devices.pit.poll_irq0(now_ns) {
                        devices.ioapic.pulse(PIT_GSI);
                        devices.deliver_ioapic_irqs(&vm)?;
                    }
                    pit_timer.set(devices.pit.irq0_deadline());
                }
                Event::Exit { cpu, exit } => {
                    let idx = cpu as usize;
                    match ap_state[idx] {
                        ApState::WaitForSipi => {
                            in_flight[idx] = false;
                            commands[idx]
                                .send(CpuAction::Park)
                                .await
                                .map_err(|_| Error::ChannelClosed)?;
                            continue;
                        }
                        ApState::PendingSipi(vector) => {
                            ap_state[idx] = ApState::Running;
                            commands[idx]
                                .send(CpuAction::StartSipi { vector })
                                .await
                                .map_err(|_| Error::ChannelClosed)?;
                            continue;
                        }
                        ApState::Running => {}
                    }

                    let vcpu = &cpus[idx];
                    match exit {
                        VmExit::Preempted | VmExit::IrqWindow => {}
                        VmExit::Mmio(mmio) => {
                            lapic_actions.clear();
                            let value = devices.dispatch_mmio(
                                cpu,
                                GuestPhysAddr::new(mmio.address),
                                mmio.access,
                                now_ns,
                                &memory,
                                &mut lapic_actions,
                            )?;
                            vcpu.complete_exit(value)?;
                            lapic_timers[idx].set(devices.lapics[idx].timer_deadline());

                            for action in lapic_actions.drain(..) {
                                match action {
                                    LapicAction::DeliverIpi { target_cpu, vector } => {
                                        let t = target_cpu as usize;
                                        if ap_state[t] == ApState::Running
                                            && let Some(deliver) =
                                                devices.lapics[t].raise_vector(vector, false)
                                        {
                                            vm.set_irq_line(
                                                target_cpu,
                                                u32::from(deliver),
                                                IrqLevel::Pulse,
                                            )?;
                                        }
                                    }
                                    LapicAction::Init { target_cpu } => {
                                        let t = target_cpu as usize;
                                        devices.lapics[t].reset();
                                        lapic_timers[t].set(None);
                                        ap_state[t] = ApState::WaitForSipi;
                                        if in_flight[t] {
                                            cpus[t].kick();
                                        }
                                    }
                                    LapicAction::Sipi { target_cpu, vector } => {
                                        let t = target_cpu as usize;
                                        if ap_state[t] == ApState::WaitForSipi {
                                            if !in_flight[t] {
                                                ap_state[t] = ApState::Running;
                                                in_flight[t] = true;
                                                commands[t]
                                                    .send(CpuAction::StartSipi { vector })
                                                    .await
                                                    .map_err(|_| Error::ChannelClosed)?;
                                            } else {
                                                ap_state[t] = ApState::PendingSipi(vector);
                                            }
                                        }
                                    }
                                    LapicAction::Eoi { vector } => {
                                        devices.ioapic.eoi(vector);
                                    }
                                    LapicAction::DeliverLocal { vector } => {
                                        vm.set_irq_line(cpu, u32::from(vector), IrqLevel::Pulse)?;
                                    }
                                }
                            }
                        }
                        VmExit::IoPort(pio) => {
                            let value = devices.dispatch_pio(pio.port, pio.access, now_ns)?;
                            if let Some(bytes) = devices.serial.take_ready() {
                                console_sink.write_all(bytes).await?;
                            }
                            vcpu.complete_exit(value)?;
                            pit_timer.set(devices.pit.irq0_deadline());
                            if devices.acpi_pm.shutdown_requested() {
                                info!("x86-64 guest requested ACPI/reset shutdown");
                                return Ok(ExitReason::GuestShutdown);
                            }
                        }
                        VmExit::Msr(msr) => {
                            let value = devices.dispatch_msr(cpu, msr.register, msr.access)?;
                            vcpu.complete_exit(value)?;
                        }
                        VmExit::Hypercall(_) => {}
                        VmExit::Shutdown => return Ok(ExitReason::VmShutdown),
                        other => return Err(Error::UnexpectedExit { cpu, exit: other }),
                    }
                    response = Some((cpu, CpuAction::Run));
                }
            }

            if let Some(console) = &mut devices.console {
                console.process_control(&memory)?;
                console.process_output(&memory, &mut console_sink).await?;
                console.process_input(&memory, &mut input)?;
                if input_waiting && input.is_empty() {
                    input_done
                        .send(())
                        .await
                        .map_err(|_| Error::ChannelClosed)?;
                    input_waiting = false;
                }
            }
            devices.sync_all_irqs(&vm)?;
            if let Some((cpu, action)) = response {
                commands[cpu as usize]
                    .send(action)
                    .await
                    .map_err(|_| Error::ChannelClosed)?;
            }
        }
        Ok(ExitReason::VmShutdown)
    }
    .await;

    if let Some(console) = &mut devices.console {
        let _ = console.process_output(&memory, &mut console_sink).await;
    }
    if let Some(bytes) = devices.serial.take_all() {
        let _ = console_sink.write_all(bytes).await;
    }
    shutdown_tx.close();
    for (cpu, command) in cpus.iter().zip(commands) {
        cpu.kick();
        let _ = command.try_send(CpuAction::Stop);
    }
    outcome
}

async fn run_ioevent_watcher<B: IoEventBackend>(
    target: QueueKickTarget,
    event: IoEvent<B>,
    events: Sender<Event>,
    shutdown: Receiver<()>,
) {
    loop {
        let wait_result = or(async { Some(event.wait().await) }, async {
            let _ = shutdown.recv().await;
            None
        })
        .await;
        match wait_result {
            None => return,
            Some(Ok(())) => {
                if events.send(Event::QueueKick(target)).await.is_err() {
                    return;
                }
            }
            Some(Err(helios_api::hv::Error::Hv(HvError::Stopped))) => return,
            Some(Err(error)) => {
                debug!(?target, %error, "x86 ioevent watcher stopped on error");
                let _ = events.send(Event::Failed(Error::Hv(error))).await;
                return;
            }
        }
    }
}

async fn run_cpu(
    id: u32,
    vcpu: Rc<Vcpu>,
    commands: Receiver<CpuAction>,
    events: Sender<Event>,
) -> Result<()> {
    let mut running = false;
    loop {
        match commands.recv().await.map_err(|_| Error::ChannelClosed)? {
            CpuAction::Start64 {
                entry,
                boot_params,
                cr3,
                rsp,
            } => {
                vcpu.reset()?;
                vcpu.set_x86_regs(&X86Regs::linux_boot_64(entry, boot_params, cr3, rsp))?;
                running = true;
            }
            CpuAction::StartSipi { vector } => {
                vcpu.reset()?;
                vcpu.set_x86_regs(&X86Regs::sipi(vector))?;
                running = true;
            }
            CpuAction::Run if running => {}
            CpuAction::Park => {
                running = false;
                continue;
            }
            CpuAction::Stop => return Ok(()),
            CpuAction::Run => return Err(Error::Config("running an offline x86-64 CPU")),
        }
        let exit = vcpu.run().await?;
        events
            .send(Event::Exit { cpu: id, exit })
            .await
            .map_err(|_| Error::ChannelClosed)?;
    }
}

#[cfg(test)]
mod tests {
    use super::ioapic::IOAPIC_BASE;
    use super::*;
    use crate::virtio::test_support::test_ram;
    use helios_api::hv::IoWrite;
    use std::cell::RefCell;

    struct RecordingIrqs(RefCell<Vec<(u32, u32, IrqLevel)>>);
    impl IrqTarget for RecordingIrqs {
        fn set_irq_line(&self, vcpu_id: u32, number: u32, level: IrqLevel) -> Result<()> {
            self.0.borrow_mut().push((vcpu_id, number, level));
            Ok(())
        }
    }

    #[test]
    fn x86_device_set_routes_pio_msr_ioapic_and_lapic() {
        let console_slot = virtio_slot(0).unwrap();
        assert_eq!(console_slot.base, VIRTIO_MMIO_BASE);
        assert_eq!(console_slot.irq, 16);
        assert!(virtio_slot(MAX_VIRTIO_SLOTS).is_err());

        let mut devices: X86DeviceSet<crate::virtio::fs::backend::HostFsBackend> =
            X86DeviceSet::new(
                2,
                Some(VirtioConsole::console(console_slot, 80, 25)),
                None,
                None,
                None,
                Vec::new(),
            );
        let ram = test_ram(16 * 1024);
        let mut actions = Vec::new();

        // Read LAPIC IDs for CPU 0 and CPU 1.
        assert_eq!(
            devices
                .dispatch_mmio(
                    0,
                    LAPIC_BASE.checked_add(0x20).unwrap(),
                    IoAccess::Read(IoWidth::Dword),
                    0,
                    &ram,
                    &mut actions,
                )
                .unwrap(),
            0
        );
        assert_eq!(
            devices
                .dispatch_mmio(
                    1,
                    LAPIC_BASE.checked_add(0x20).unwrap(),
                    IoAccess::Read(IoWidth::Dword),
                    0,
                    &ram,
                    &mut actions,
                )
                .unwrap(),
            1 << 24
        );

        // IA32_APIC_BASE reports BSP bit on CPU 0 only.
        let bsp_apic = devices
            .dispatch_msr(0, IA32_APIC_BASE_MSR, IoAccess::Read(IoWidth::Qword))
            .unwrap();
        let ap_apic = devices
            .dispatch_msr(1, IA32_APIC_BASE_MSR, IoAccess::Read(IoWidth::Qword))
            .unwrap();
        assert_ne!(bsp_apic & (1 << 8), 0);
        assert_eq!(ap_apic & (1 << 8), 0);

        // Program I/O APIC pin 4 (COM1) -> vector 0x34 on CPU 0.
        devices
            .dispatch_mmio(
                0,
                IOAPIC_BASE,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 0x10 + COM1_GSI as u64 * 2,
                }),
                0,
                &ram,
                &mut actions,
            )
            .unwrap();
        devices
            .dispatch_mmio(
                0,
                IOAPIC_BASE.checked_add(0x10).unwrap(),
                IoAccess::Write(IoWrite {
                    width: IoWidth::Dword,
                    value: 0x34,
                }),
                0,
                &ram,
                &mut actions,
            )
            .unwrap();

        // Enable COM1 THRE IRQ and write a byte -> asserts COM1_GSI -> delivers vector 0x34.
        devices
            .dispatch_pio(
                serial::COM1_PORT_BASE + 1,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Byte,
                    value: 0x02,
                }),
                0,
            )
            .unwrap();
        devices
            .dispatch_pio(
                serial::COM1_PORT_BASE,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Byte,
                    value: u64::from(b'\n'),
                }),
                0,
            )
            .unwrap();
        let irqs = RecordingIrqs(RefCell::new(Vec::new()));
        devices.sync_all_irqs(&irqs).unwrap();
        assert_eq!(*irqs.0.borrow(), vec![(0, 0x34, IrqLevel::Pulse)]);
        assert_eq!(devices.serial.take_ready(), Some(vec![b'\n']));

        // Unmapped PCI config data reads all-ones.
        assert_eq!(
            devices
                .dispatch_pio(0x0cfc, IoAccess::Read(IoWidth::Dword), 0)
                .unwrap(),
            0xffff_ffff
        );

        // ACPI S5 write requests shutdown.
        assert!(!devices.acpi_pm.shutdown_requested());
        devices
            .dispatch_pio(
                acpi::ACPI_PM_PORT_BASE + 4,
                IoAccess::Write(IoWrite {
                    width: IoWidth::Word,
                    value: 0x3400,
                }),
                0,
            )
            .unwrap();
        assert!(devices.acpi_pm.shutdown_requested());
    }
}
