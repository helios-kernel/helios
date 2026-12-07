//! Kernel-side IO primitives shared between the runtime and the
//! component host: byte channels for child stdio, the serial-port
//! transport used by the inspector debug RPC, the recording console
//! that captures host stderr, and the poll registry that wakes async
//! tasks on external events.

mod block;
use helios_sync as child;

/// The block layer's test disk, for the filesystems mounted over it.
#[cfg(test)]
pub(crate) use block::tests::{MemoryDisk, cache_over, cache_over_many};
mod console;
mod debug_serial;
mod dma;
mod interrupts;
mod iommu;
mod panic_console;
mod poll_registry;
mod serial;

pub use block::{
    BlockCache, BlockCacheError, BlockCacheLimits, BlockInstallError, BlockMut, BlockPages,
    BlockRef, BlockRouteError, BlockSelfCheckError, BlockService, BlockStats, CACHE_BLOCK_BYTES,
    CacheLayoutError, CachedDisk, CachedDiskStats, DiskRefusal, DiskRole, HIBERNATE_DISK_SERIAL,
    SCRATCH_DISK_SERIAL, ScratchDisk, ScratchDiskStats, admit_block_devices, install_block_devices,
    install_scratch_swap,
};
pub use child::{
    BYTE_CHANNEL_CAPACITY_BYTES, ByteReadWait, ByteReader, ByteWriteWait, ByteWriter, ClosedPeer,
    TryRead, TryReadInto, TryWrite, TryWriteSlice, byte_channel,
};
pub use console::RecordingConsole;
pub use debug_serial::{
    DebugConsole, DebugSerialAccess, DebugSerialInterrupt, DebugSerialWriter, read_debug_serial,
};
pub use dma::{
    ArenaBuffer, ArenaStats, ChunkClass, ChunkDomain, ChunkGrowth, ChunkSource,
    DMA_ARENA_RETAINED_CHUNKS, DMA_ARENA_RETIRE_INTERVAL, DmaArena, DmaArenas, Elastic, Fixed,
    GrowthDemand, LentChunk, SharedDmaArena, maintain_dma_arenas,
};
pub use interrupts::{
    ExternalInterruptHandler, ExternalInterruptRoutes, MAX_BLOCK_DEVICES, MAX_DEVICE_INTERRUPTS,
    MAX_INPUT_DEVICES, MAX_NETWORK_INTERRUPTS, wake_queue_owners,
};
pub use iommu::{
    DeviceChunkDomain, DeviceForeignMapping, DirectChunkDomain, IommuChunkDomain, IommuDomains,
    IommuEndpointStats, IommuForeignMapping, IommuReport, IommuStats, MAX_IOMMU_ENDPOINTS,
};
pub use panic_console::{
    PanicSerial, attach_panic_framebuffer, detach_panic_framebuffer, emit_panic_report,
};
pub use poll_registry::{
    PollKey, PollRegistration, PollRegistry, PollRegistryError, PollSourceKind,
};
pub use serial::{SerialReader, read_serial, try_read_serial};
