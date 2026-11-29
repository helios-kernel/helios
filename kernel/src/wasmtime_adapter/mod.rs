//! Wasmtime-based implementation of the component runtime traits.
//!
//! This module is the **only** place in the kernel that should directly
//! depend on `wasmtime::*` types. All other kernel code interacts with
//! the runtime through the traits defined in
//! [`crate::component::runtime_backend`].

use crate::ComponentHostNetwork;
pub(crate) mod artifact_profile;
pub mod bindings;
pub(crate) mod code_map;
pub(crate) mod component_host;
pub mod config;
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub mod custom_vm;
pub(crate) mod cwasm;
pub mod engine;
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub(crate) mod fiber_stack;
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub mod parking;
pub(crate) mod preemption;
pub(crate) mod residency;
pub mod store;
pub mod swap_fault;
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
mod sync;
pub mod tls;
pub mod wasi;
pub(crate) mod wasix;

extern crate alloc;

use alloc::sync::Arc;

use bytes::Bytes;
use helios_hal::cpu::Cpu;
use wasmtime::component::Component;
use wasmtime::{Engine, Module, Precompiled};

use self::component_host::{
    ComponentBindingSet, HostRuntimeState, StoreData, component_linker, store_with_state,
};
use self::preemption::{GuestInterrupts, StoreInterrupts};
use crate::{
    CompiledComponent, ComponentExecContext, ComponentExecutor, ComponentExitStatus,
    ComponentRunResult, ComponentRuntimeEngine, ComponentRuntimeFactory, ComponentWorld, Storage,
};

const _: fn() -> bool = wasix::manifest_is_mapped;

/// Wasmtime-backed compiled component artifact.
pub struct WasmtimeCompiledComponent {
    pub(crate) component: Component,
}

impl CompiledComponent for WasmtimeCompiledComponent {}

/// Wasmtime-backed compiled Preview1 core-module artifact.
pub(crate) struct WasmtimeCompiledCoreModule {
    pub(crate) cache_key: Bytes,
    pub(crate) module: Module,
    /// Names the module's code to the instruction sampler while it lives.
    pub(crate) _code: code_map::CodeRegistration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WasmtimePrecompiledKind {
    CoreModule,
    Component,
}

impl WasmtimePrecompiledKind {
    pub fn detect(bytes: &[u8]) -> Option<Self> {
        match Engine::detect_precompiled(bytes)? {
            Precompiled::Module => Some(Self::CoreModule),
            Precompiled::Component => Some(Self::Component),
        }
    }
}

/// Wasmtime component runtime engine, with the interrupt routes into
/// every store created from it.
#[derive(Clone)]
pub struct WasmtimeEngine {
    engine: Engine,
    interrupts: Arc<GuestInterrupts>,
}

impl WasmtimeEngine {
    pub(crate) fn raw(&self) -> &Engine {
        &self.engine
    }

    /// The routes the time-slice walk and the kill path take into this
    /// engine's stores.
    pub(crate) fn interrupts(&self) -> &Arc<GuestInterrupts> {
        &self.interrupts
    }
}

impl ComponentRuntimeEngine for WasmtimeEngine {
    type Compiled = WasmtimeCompiledComponent;
    type Error = wasmtime::Error;

    /// Deserializes a precompiled `.cwasm` component artifact.
    ///
    /// # Safety
    ///
    /// Caller guarantees `bytes` is a trusted precompiled `.cwasm` artifact
    /// produced for `self.engine`'s target and configuration.
    unsafe fn compile(&self, bytes: &[u8]) -> Result<Self::Compiled, Self::Error> {
        // SAFETY: forwarded from caller's `ComponentRuntimeEngine::compile` contract.
        let component = unsafe { Component::deserialize(&self.engine, bytes)? };
        Ok(WasmtimeCompiledComponent { component })
    }
}

/// A running Wasmtime component instance.
pub struct WasmtimeExecutor<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: Storage,
    VsockImpl: crate::ComponentVsockService,
{
    store: wasmtime::Store<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>,
    interrupts: StoreInterrupts<CpuImpl>,
    run_func: wasmtime::component::TypedFunc<(), (core::result::Result<(), ()>,)>,
    signal_state: Option<component_host::WasixSignalState>,
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> ComponentExecutor
    for WasmtimeExecutor<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: Storage,
    VsockImpl: crate::ComponentVsockService,
{
    type Error = wasmtime::Error;

    async fn run(mut self) -> Result<ComponentRunResult, Self::Error> {
        let run = self.run_func;
        let epilogue = component_host::ComponentStoreEpilogue::new(
            self.store.data().retirement.turn_queue(),
            self.signal_state.clone(),
        );
        let turns = self.store.data().guest_turns_with_epilogue(epilogue);
        let raw =
            self.interrupts
                .drive(turns.drive(
                    self.store.run_concurrent(async move |accessor| {
                        run.call_concurrent(accessor, ()).await
                    }),
                ))
                .await;
        let (status, exit_code) = interpret_run_result(raw, self.store.data_mut())?;
        let instance_id = self.store.data().instance().id();
        Ok(ComponentRunResult {
            status,
            exit_code,
            instance_id,
        })
    }
}

/// Turn the raw `wasmtime::Result<wasmtime::Result<(Result<(), ()>,)>>` coming
/// out of `run_concurrent` into a clean `(status, exit_code)` pair.
///
/// Runtime traps that correspond to `wasi:cli/exit` requests are treated as
/// a clean exit with the code the guest supplied; signals, kills and other
/// traps bubble up as `wasmtime::Error`.
fn interpret_run_result<CpuImpl, Net, StorageImpl, VsockImpl>(
    raw: wasmtime::Result<wasmtime::Result<(Result<(), ()>,)>>,
    store_data: &mut StoreData<CpuImpl, Net, StorageImpl, VsockImpl>,
) -> wasmtime::Result<(ComponentExitStatus, u32)>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: Storage,
    VsockImpl: crate::ComponentVsockService,
{
    match raw {
        Ok(Ok((Ok(()),))) => Ok((ComponentExitStatus::Ok, 0)),
        Ok(Ok((Err(()),))) => Ok((ComponentExitStatus::Failed, 1)),
        Ok(Err(trap)) | Err(trap) => {
            if trap
                .downcast_ref::<component_host::Preview1SignalExit>()
                .is_some()
                || trap.downcast_ref::<crate::InstanceKilled>().is_some()
            {
                return Err(trap);
            }
            match store_data.take_requested_exit() {
                Some(code) => {
                    let status = if code == 0 {
                        ComponentExitStatus::Ok
                    } else {
                        ComponentExitStatus::Failed
                    };
                    Ok((status, u32::from(code)))
                }
                None => Err(trap),
            }
        }
    }
}

/// Wasmtime component runtime factory.
///
/// This is the concrete [`ComponentRuntimeFactory`] implementation that
/// the kernel wires in when using Wasmtime as the component runtime.
#[derive(Clone)]
pub struct WasmtimeComponentRuntime<P> {
    platform: P,
}

impl<P: Cpu + Clone> WasmtimeComponentRuntime<P> {
    pub fn new(platform: P) -> Self {
        Self { platform }
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, P>
    ComponentRuntimeFactory<
        CpuImpl,
        HostRuntimeState<CpuImpl, Net, StorageImpl, VsockImpl>,
        StorageImpl,
    > for WasmtimeComponentRuntime<P>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: Storage,
    VsockImpl: crate::ComponentVsockService,
    P: Cpu + Clone,
{
    type Engine = WasmtimeEngine;
    type Executor = WasmtimeExecutor<CpuImpl, Net, StorageImpl, VsockImpl>;
    type CreateEngineError = wasmtime::Error;
    type InstantiateError = wasmtime::Error;

    fn create_engine(&self) -> Result<Self::Engine, Self::CreateEngineError> {
        let engine = engine::build_component_engine_for_platform(&self.platform)?;
        Ok(WasmtimeEngine {
            engine,
            interrupts: Arc::new(GuestInterrupts::new(
                self.platform.processor_count(),
                self.platform.timebase(),
            )),
        })
    }

    async fn instantiate(
        &self,
        engine: &Self::Engine,
        compiled: &WasmtimeCompiledComponent,
        world: ComponentWorld,
        context: ComponentExecContext<
            CpuImpl,
            HostRuntimeState<CpuImpl, Net, StorageImpl, VsockImpl>,
            StorageImpl,
        >,
    ) -> Result<Self::Executor, Self::InstantiateError> {
        let binding_set = match world {
            ComponentWorld::RootSupervisor => ComponentBindingSet::RootSupervisor,
            ComponentWorld::Program => ComponentBindingSet::Program,
        };
        // The root supervisor is kernel infrastructure — the kernel
        // provisions it, depends on it, and cannot carry on without it
        // — so its tasks are funded from the arena's kernel reserve
        // rather than from the share user-mode instances compete for.
        let funding = match world {
            ComponentWorld::RootSupervisor => crate::TaskFunding::Kernel,
            ComponentWorld::Program => crate::TaskFunding::Instance,
        };

        let linker = component_linker(&engine.engine, binding_set, &compiled.component)?;

        // A system component is kernel-launched: its tree descends from
        // the root namespace and sees the kernel's mounts.
        let filesystem = context.host_filesystem_state.root_namespace().descend();

        let (mut store, interrupts) = store_with_state(
            engine,
            StoreData::<CpuImpl, Net, StorageImpl, VsockImpl>::new(
                wasmtime::component::ResourceTable::new(),
                context.cpu,
                context.timer,
                context.spawner.instance_spawner(funding, &context.instance),
                context.runtime_state,
                context.instance_registry,
                context.instance,
                filesystem,
                context.arguments,
                context.environment,
                context.process_authority,
                context.output_mode,
                context.serial_reader,
                context.serial_writer,
            )
            .with_ipc_grants(context.ipc_grants),
        );

        let turns = store.data().guest_turns();
        let instance = interrupts
            .drive(turns.drive(linker.instantiate_async(&mut store, &compiled.component)))
            .await?;

        let run_func = engine::resolve_wasi_cli_run(&compiled.component, &instance, &mut store)?;

        Ok(WasmtimeExecutor {
            store,
            interrupts,
            run_func,
            signal_state: None,
        })
    }
}
