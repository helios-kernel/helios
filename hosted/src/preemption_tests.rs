//! Guest time-slice preemption on the hosted backend.
//!
//! Runs a tight, CPU-bound WebAssembly guest on a single hosted processor and
//! verifies that the hosted timer thread preempts it at `GUEST_TIME_SLICE` so
//! sibling tasks on the same processor keep making progress.

#![cfg(test)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use helios_artifact::bootfs::{self, EntryKind};
use helios_compiler_support::{AotCompileHint, precompile_artifact};
use helios_hal::cpu::{Cpu, ProcessorId};
use helios_hal::numa::SingleNode;
use helios_hal::serial::ByteSerial;
use helios_hal::{DeviceInventory, DmaModel, Platform, ProcessorStartupPolicy, ProcessorTopology};
use helios_kernel::{
    BootPayload, DebugConsole, DebugSerialAccess, DebugSerialWriter, ExecutorGroup,
    GUEST_TIME_SLICE, GuestIsa, HostRuntimeState, KillReason, MachineGeneration, NetworkService,
    NoEntropyDevice, RootComponentError, RuntimeState, UserResidency,
    install_component_host_program_service, prime_bootstrap_allocator, run_root_component_once,
    seed_root_entropy, yield_now,
};
use wasm_encoder::{
    Alias, BlockType, CanonicalFunctionSection, CodeSection, Component, ComponentAliasSection,
    ComponentExportKind, ComponentExportSection, ComponentInstanceSection, ComponentTypeSection,
    ComponentValType, ExportKind, ExportSection, Function, FunctionSection, InstanceSection,
    Instruction, Module, ModuleSection, TypeSection, ValType,
};

use crate::config::DEFAULT_HEAP_BYTES;
use crate::console::HostedConsole;
use crate::cpu::{HostedCpu, detect_host_native_feature};
use crate::net::HostedNetworkDevice;
use crate::rtc::HostRtc;
use crate::runtime::{HostedMachine, HostedStorage};

type TestNetworkService = NetworkService<HostedCpu, HostedNetworkDevice>;
type TestRuntimeState = HostRuntimeState<HostedCpu, TestNetworkService, HostedStorage>;

static TEST_DEBUG_CONSOLE: DebugConsole = DebugConsole::new();

struct NullDebugPort;

impl ByteSerial for NullDebugPort {
    fn try_read_byte(&self) -> Option<u8> {
        None
    }

    fn write_bytes(&self, _bytes: &[u8]) {}

    fn enable_receive_interrupt(&self) {}

    fn disable_receive_interrupt(&self) {}
}

impl DebugSerialAccess for NullDebugPort {
    type Port = Self;

    fn port() -> Self {
        Self
    }

    fn console() -> &'static DebugConsole {
        &TEST_DEBUG_CONSOLE
    }
}

const NULL_SERIAL_WRITER: DebugSerialWriter = DebugSerialWriter::of::<NullDebugPort>();

fn read_null_serial(buffer: &mut Vec<u8>, _max_bytes: u32) {
    buffer.clear();
}

/// Builds a minimal component exporting `wasi:cli/run` whose `run()` loops
/// forever in Wasm without calling any host import or yielding voluntarily.
fn spin_guest_component_wasm() -> Vec<u8> {
    let mut core = Module::new();

    let mut types = TypeSection::new();
    types.ty().function([], [ValType::I32]);
    core.section(&types);

    let mut functions = FunctionSection::new();
    functions.function(0);
    core.section(&functions);

    let mut exports = ExportSection::new();
    exports.export("run", ExportKind::Func, 0);
    core.section(&exports);

    let mut code = CodeSection::new();
    let mut body = Function::new([]);
    body.instruction(&Instruction::Loop(BlockType::Empty));
    body.instruction(&Instruction::Br(0));
    body.instruction(&Instruction::End);
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::End);
    code.function(&body);
    core.section(&code);

    let mut component = Component::new();
    component.section(&ModuleSection(&core));

    let mut core_instances = InstanceSection::new();
    core_instances.instantiate(0, core::iter::empty::<(&str, wasm_encoder::ModuleArg)>());
    component.section(&core_instances);

    let mut aliases = ComponentAliasSection::new();
    aliases.alias(Alias::CoreInstanceExport {
        instance: 0,
        kind: ExportKind::Func,
        name: "run",
    });
    component.section(&aliases);

    let mut comp_types = ComponentTypeSection::new();
    comp_types.defined_type().result(None, None);
    comp_types
        .function()
        .params(core::iter::empty::<(&str, ComponentValType)>())
        .result(Some(ComponentValType::Type(0)));
    component.section(&comp_types);

    let mut canon = CanonicalFunctionSection::new();
    canon.lift(0, 1, core::iter::empty());
    component.section(&canon);

    let mut comp_instances = ComponentInstanceSection::new();
    comp_instances.export_items([("run", ComponentExportKind::Func, 0)]);
    component.section(&comp_instances);

    let mut comp_exports = ComponentExportSection::new();
    comp_exports.export(
        "wasi:cli/run@0.3.0-rc-2026-03-15",
        ComponentExportKind::Instance,
        0,
        None,
    );
    component.section(&comp_exports);

    component.finish()
}

fn root_secret_key() -> [u8; 32] {
    let path = std::env::var_os("HELIOS_KERNEL_ROOT_SECRET_KEY")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HELIOS_BOOTFS")
                .map(PathBuf::from)
                .and_then(|p| p.parent().map(|dir| dir.join("helios-root-secret.key")))
        })
        .or_else(|| {
            std::env::var_os("HELIOS_KERNEL_ROOT_PUBLIC_KEY")
                .map(PathBuf::from)
                .and_then(|p| p.parent().map(|dir| dir.join("helios-root-secret.key")))
        })
        .expect(
            "HELIOS_KERNEL_ROOT_SECRET_KEY, HELIOS_BOOTFS, or HELIOS_KERNEL_ROOT_PUBLIC_KEY must be set",
        );
    let bytes = std::fs::read(&path).unwrap_or_else(|error| {
        panic!("failed to read root secret key {}: {error}", path.display())
    });
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("root secret key {} must be 32 bytes", path.display()))
}

fn signed_spin_payload(guest_isa: GuestIsa) -> BootPayload {
    let wasm = spin_guest_component_wasm();
    let compiled =
        precompile_artifact(&wasm, &guest_isa.compile_target(), AotCompileHint::Balanced)
            .expect("spin guest component must precompile for the host target");
    let image = bootfs::write_image(&[
        bootfs::WriteEntry {
            kind: EntryKind::InitComponent,
            path: "spin-guest",
            data: &compiled.bytes,
            modified_nanos: 0,
        },
        bootfs::WriteEntry {
            kind: EntryKind::InitArgv0,
            path: "/spin-guest.wasm",
            data: b"",
            modified_nanos: 0,
        },
    ]);
    let signed = bootfs::sign_image_with_secret_key_bytes(image, &root_secret_key());
    BootPayload::parse(Box::leak(signed.into_boxed_slice()))
        .expect("signed spin-guest payload must parse")
}

/// On a single hosted processor, a CPU-bound guest executing an infinite Wasm
/// loop is preempted by the hosted timer thread at `GUEST_TIME_SLICE`, allowing
/// a sibling local task on the same processor to run repeatedly and then stop
/// the guest.
#[test]
fn cpu_bound_guest_is_time_sliced_on_single_processor() {
    let bootstrap = ProcessorId::new(0);
    let machine = HostedMachine::new(1, bootstrap, DEFAULT_HEAP_BYTES);
    machine.register_thread(bootstrap, std::thread::current());
    let cpu = HostedCpu::new(bootstrap, machine.clone());

    let pool = prime_bootstrap_allocator(machine.bootstrap_memory_regions(), &SingleNode::new(1));
    let group = ExecutorGroup::new(pool);
    let platform = Platform::new(HostedConsole::new(), cpu.clone())
        .with_topology(
            ProcessorTopology::start_all_secondaries(bootstrap, 1)
                .with_startup_policy(ProcessorStartupPolicy::BootstrapOnly),
        )
        .with_dma_model(DmaModel::Translated)
        .with_devices(DeviceInventory::new());
    let kernel = helios_kernel::init(platform, group);
    cpu.install_timer(kernel.timer());

    let guest_isa = GuestIsa::for_build_target(Some(detect_host_native_feature));
    let payload = signed_spin_payload(guest_isa);
    let debug_state: TestRuntimeState = RuntimeState::new(
        machine.timebase(),
        1,
        machine.now().ticks(),
        payload,
        guest_isa,
    );
    let generation = MachineGeneration::new(None);
    debug_state.install_machine_generation(generation.clone());
    debug_state.install_root_entropy(seed_root_entropy(
        &cpu,
        None,
        None::<&NoEntropyDevice>,
        generation,
    ));
    debug_state.seed_wall_clock(cpu.now().ticks(), &HostRtc);

    let service = install_component_host_program_service(
        &kernel,
        &cpu,
        &debug_state,
        read_null_serial,
        NULL_SERIAL_WRITER,
    )
    .expect("bootstrap processor installs program service");
    machine.install_program_service(service.clone());

    let sibling_turns = Arc::new(AtomicUsize::new(0));
    let turns = sibling_turns.clone();
    let observer_state = debug_state.clone();
    let observer_cpu = cpu.clone();
    let observer_timer = kernel.timer();
    let observer_service = service.clone();

    // Spawn a sibling task on the same lone processor. Once the guest enters
    // its infinite Wasm loop, this task can only keep running if the hosted
    // timer thread preempts the overdue guest.
    kernel.spawn_local_detached(async move {
        let guest_id = loop {
            let now = observer_state.uptime_nanos(observer_cpu.now().ticks());
            if let Some(inst) = observer_state
                .instance_registry()
                .snapshot(now)
                .into_iter()
                .find(|inst| inst.name == "spin-guest")
            {
                break inst.id;
            }
            yield_now().await;
        };

        // Advance through multiple guest time slices while the guest is
        // spinning, proving repeated time-slicing on this single processor.
        const REQUIRED_TURNS: usize = 3;
        for _ in 0..REQUIRED_TURNS {
            observer_timer
                .sleep_for(GUEST_TIME_SLICE.saturating_mul(2))
                .await;
            turns.fetch_add(1, Ordering::Release);
        }

        let now = observer_state.uptime_nanos(observer_cpu.now().ticks());
        let residency = UserResidency::default();
        let _ = observer_state.instance_registry().request_kill(
            guest_id,
            KillReason::Operator,
            now,
            &residency,
        );
        observer_service.interrupt_instance(guest_id);
    });

    let root_init = debug_state.embedded_init();
    let outcome = run_root_component_once(
        root_init,
        cpu,
        &kernel,
        debug_state,
        read_null_serial,
        NULL_SERIAL_WRITER,
    );

    assert_eq!(
        sibling_turns.load(Ordering::Acquire),
        3,
        "sibling task must run repeatedly while the CPU-bound guest is spinning"
    );
    assert!(
        matches!(outcome, Err(RootComponentError::RunComponent(_))),
        "preempted spinning guest must terminate when killed by the sibling task, got {outcome:?}"
    );
}
