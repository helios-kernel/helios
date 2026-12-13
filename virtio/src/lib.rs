#![no_std]
#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::missing_safety_doc,
    clippy::borrow_as_ptr,
    clippy::ptr_as_ptr,
    clippy::cast_ptr_alignment,
    clippy::transmute_ptr_to_ptr
)]
extern crate alloc;
#[cfg(test)]
extern crate std;

mod balloon;
mod block;
mod bus;
mod console;
mod discovery;
mod features;
mod gpu;
mod inflight;
mod input;
mod iommu;
mod journal;
mod mmio;
mod net;
mod notify;
mod p9;
mod pci;
mod queue;
mod resume;
mod rng;
mod snd;
#[cfg(test)]
mod testing;
mod transport;
mod vsock;

pub use balloon::{
    BALLOON_PAGE_SIZE, FREE_PAGE_CMD_ID_DONE, FREE_PAGE_CMD_ID_STOP, VirtioBalloonDevice,
};
pub use block::{
    BlockRequestCounts, PolledBlockError, QueueAffinity, SECTOR_SIZE, VirtioBlockDevice,
    VirtioBlockResource, VirtioBlockSwapBackend, VirtioBlockSwapError, VirtioBlockSwapToken,
};
pub use bus::{
    DeviceBus, IdentityDmaBuffer, IdentityDmaPool, MmioBus, OffsetDmaBuffer, OffsetDmaPool,
    PlatformDmaBuffer, PlatformDmaPool,
};
pub use console::VirtioConsoleDevice;
pub use discovery::{
    InterruptController, InterruptTrigger, MmioCandidate, MmioInterrupt, NodeInterrupt,
    PlicDescription, PlicHartContext, mmio_candidates, mmio_device_matches, node_interrupt,
    node_interrupt_kind, plic_descriptions,
};
pub use features::{
    NegotiatedFeatures, RING_FEATURES, RenegotiateError, negotiate, negotiate_with, renegotiate,
};
pub use gpu::{DisplayTopology, VirtioGpuDevice};
pub use input::VirtioInputDevice;
pub use iommu::{MAX_RESERVED_REGIONS, ReservedRegion, VirtioIommuDevice};
pub use mmio::{
    VirtioMmio9pDevice, VirtioMmioBalloonDevice, VirtioMmioBlockDevice, VirtioMmioConsoleDevice,
    VirtioMmioGpuDevice, VirtioMmioInputDevice, VirtioMmioNetDevice, VirtioMmioRngDevice,
    VirtioMmioSndDevice, VirtioMmioVsockDevice, balloon_from_mmio, balloon_from_mmio_with_dma,
    block_from_mmio, block_from_mmio_with_dma, console_from_mmio, console_from_mmio_with_dma,
    gpu_from_mmio, gpu_from_mmio_with_dma, input_from_mmio, input_from_mmio_with_dma,
    net_from_mmio, net_from_mmio_with_dma, p9_from_mmio, p9_from_mmio_with_dma, rng_from_mmio,
    rng_from_mmio_with_dma, snd_from_mmio, snd_from_mmio_with_dma, vsock_from_mmio,
    vsock_from_mmio_with_dma,
};
pub use net::{
    NotificationCoalescing, QueuePairBudget, QueuePairProgress, RxDrain, RxFrame, TxChecksumMeta,
    TxGsoMeta, VirtioNetDevice,
};
pub use p9::Virtio9pDevice;
pub use pci::{
    MsixBinding, PciMmioMapper, VIRTIO_PCI_VENDOR_ID, VirtioBusTransport, VirtioPciBus,
    VirtioPciTransport, balloon_from_pci, block_from_pci, console_from_pci, gpu_from_bus_transport,
    gpu_from_pci, input_from_bus_transport, input_from_pci, iommu_from_pci, net_from_pci,
    p9_from_pci, rng_from_pci, snd_from_bus_transport, snd_from_pci, virtio_pci_device_type,
    vsock_from_pci,
};
pub use queue::{MAX_CHAIN_BUFFERS, TransportBuffer, VirtQueue, VirtqueueError};
pub use resume::{BootDmaDevices, DeviceReset, QuiesceError, ReinitError};
pub use rng::VirtioRngDevice;
pub use snd::VirtioSndDevice;
pub use transport::{
    DeviceStatus, DeviceType, VirtioFeatures, VirtioMmioTransport, VirtioTransport,
};
pub use vsock::{VSOCK_MAX_PAYLOAD_BYTES, VirtioVsockDevice, vsock_shutdown_header};
