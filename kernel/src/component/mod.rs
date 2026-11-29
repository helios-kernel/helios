//! Wasm component model integration.
//!
//! Submodules carve up the component runtime concerns: `cache`
//! holds compiled-component reuse logic, `fs` and `fs_path` model the
//! component-visible filesystem and its path semantics, `resources`
//! lists kernel-side resource handles surfaced to wasm, `provider` holds
//! the hand-off slots for interfaces served by kernel plugins, `runtime`
//! and `runtime_backend` host the component lifecycle and per-call state,
//! and `types` declares the component resource type aliases,
//! `retire` carries the network handles of a socket resource that died
//! without the service that minted them, and `turn` accounts the
//! processor turns of the code that drives a store.

mod cache;
mod fs;
mod fs_path;
mod provider;
mod resources;
mod retire;
mod runtime;
mod runtime_backend;
mod turn;
mod types;

pub(crate) use cache::{CacheLookup, ComponentCache};
pub use fs::{
    ComponentFsNodeKind, ComponentFsResourceError, ComponentResourceTableError,
    map_resource_table_error,
};
pub use fs_path::{
    ComponentFsPathError, directory_prefix, parent_path, path_is_within_directory,
    resolve_absolute_path, resolve_child_path, resolve_guest_path, strip_directory_prefix,
};
pub use provider::{
    PerProcessorProvider, ProviderAlreadyInstalled, ProviderError, ProviderReceiver,
    ProviderSender, ProviderSlot, provider_channel,
};
pub use resources::{
    ComponentRawMutex, ComponentRawMutexGuard, ComponentRawRwLock, ComponentRawRwLockReadGuard,
    ComponentRawRwLockWriteGuard, ComponentSamplingSession, ComponentSerialPort,
    ComponentSnapshotHold, ComponentTcpBackend, ComponentTcpListener, ComponentTcpStream,
    ComponentTcpStreamHandle, ComponentUdpBackend, ComponentUdpSocket, DefaultLinuxCredentials,
    DefaultLinuxImage, InheritedSocket, InheritedSockets,
};
pub use retire::{
    RetiredNetworkHandle, RuntimeSocketRetirement, SnapshotRetirementSender, SocketRetirementQueue,
    SocketRetirementSender, StoreSocketRetirement, retire_queued_handles,
    retire_queued_handles_with_vsock,
};
#[cfg(feature = "unix")]
pub use runtime::ComponentFileOutput;
pub use runtime::{
    COMPONENT_ASYNC_STACK_SIZE, ComponentInputRoute, ComponentOutputMode, ComponentOutputRoute,
    ComponentOutputSink, ComponentOutputStreamKind, ComponentRuntimeState, ComponentStoreData,
    ComponentStoreServices, FIBER_STACK_COMMIT_STEP, FIBER_STACK_ENTRY_RESERVE,
    FIBER_STACK_HOST_RESERVE, InstanceKilled, LocalOutputSink, MAX_CONCURRENT_INSTANCES,
    MAX_CORE_INSTANCES_PER_COMPONENT, MAX_MEMORIES_PER_COMPONENT, MAX_POOLED_ADDRESS_SPACE,
    MAX_POOLED_USER_MEMORY, MAX_TABLES_PER_COMPONENT, StoreFilesystem, TABLES_PER_INSTANCE,
    store_kernel_heap_bytes, wait_until_runtime_deadline,
};
pub use runtime_backend::{
    CompiledComponent, ComponentExecContext, ComponentExecutor, ComponentExitStatus,
    ComponentLaunchSpec, ComponentRunResult, ComponentRuntimeEngine, ComponentRuntimeFactory,
    ComponentWorld,
};
pub use turn::{GuestTurns, StopWake, TurnEpilogue};
pub use types::{
    RawMutexGuardResource, RawMutexResource, RawRwLockReadGuardResource, RawRwLockResource,
    RawRwLockWriteGuardResource, SerialPortResource, TcpStreamResource, UdpSocketResource,
};
