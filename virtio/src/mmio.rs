use core::ptr::NonNull;

use helios_hal::fs::{BlockBuffer, BlockDeviceRights};
use helios_hal::io::IoResult;

use crate::balloon::VirtioBalloonDevice;
use crate::block::{QueueAffinity, VirtioBlockDevice, VirtioBlockResource};
use helios_hal::dma::DmaMemory;

use crate::bus::{IdentityDmaPool, MmioBus};
use crate::console::VirtioConsoleDevice;
use crate::gpu::{VirtioGpuDevice, report_gpu_online};
use crate::input::{VirtioInputDevice, report_input_online};
use crate::net::{QueuePairBudget, VirtioNetDevice};
use crate::p9::Virtio9pDevice;
use crate::rng::VirtioRngDevice;
use crate::snd::{VirtioSndDevice, report_snd_online};
use crate::transport::VirtioMmioTransport;
use crate::vsock::VirtioVsockDevice;

pub type VirtioMmioBlockDevice<C, B> = VirtioBlockResource<VirtioMmioTransport<MmioBus>, C, B>;
pub type VirtioMmioNetDevice = VirtioNetDevice<VirtioMmioTransport<MmioBus>>;
pub type VirtioMmio9pDevice = Virtio9pDevice<VirtioMmioTransport<MmioBus>>;
pub type VirtioMmioConsoleDevice = VirtioConsoleDevice<VirtioMmioTransport<MmioBus>>;
pub type VirtioMmioRngDevice = VirtioRngDevice<VirtioMmioTransport<MmioBus>>;
pub type VirtioMmioGpuDevice = VirtioGpuDevice<VirtioMmioTransport<MmioBus>>;
pub type VirtioMmioVsockDevice = VirtioVsockDevice<VirtioMmioTransport<MmioBus>>;
pub type VirtioMmioBalloonDevice = VirtioBalloonDevice<VirtioMmioTransport<MmioBus>>;
pub type VirtioMmioInputDevice = VirtioInputDevice<VirtioMmioTransport<MmioBus>>;
pub type VirtioMmioSndDevice = VirtioSndDevice<VirtioMmioTransport<MmioBus>>;

/// Builds a VirtIO block resource from a permanently mapped MMIO header.
///
/// The current backend assumes identity-mapped DMA addresses, which matches
/// the bare-metal no-MMU configuration Helios uses today. A future bus-backed
/// driver runtime can swap in a different `DmaMemory` without changing the block
/// driver layer.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for a block device, and no other code may violate the
/// transport's register access invariants while the returned driver is alive.
pub unsafe fn block_from_mmio<C: QueueAffinity, B: BlockBuffer>(
    header: NonNull<u8>,
    mmio_size: usize,
    cpu: C,
    rights: BlockDeviceRights,
) -> IoResult<VirtioMmioBlockDevice<C, B>> {
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, IdentityDmaPool) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioBlockDevice::new_resource(transport, cpu, rights)
}

/// Builds a VirtIO block resource on a bus whose DMA addresses are
/// translated, such as a backend running behind a physical-memory offset
/// map.
///
/// # Safety
///
/// Same as [`block_from_mmio`].
pub unsafe fn block_from_mmio_with_dma<C: QueueAffinity, P: DmaMemory, B: BlockBuffer>(
    header: NonNull<u8>,
    mmio_size: usize,
    dma: P,
    cpu: C,
    rights: BlockDeviceRights,
) -> IoResult<VirtioBlockResource<VirtioMmioTransport<MmioBus<P>>, C, B>> {
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, dma) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioBlockDevice::new_resource(transport, cpu, rights)
}

/// Builds a VirtIO network device from a permanently mapped MMIO header.
///
/// `pair_budget` caps the queue pairs the device may activate; it is
/// the machine's processor count, because each pair is drained by the
/// one packet pump its processor runs.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for a network device, and no other code may violate the
/// transport's register access invariants while the returned driver is alive.
pub unsafe fn net_from_mmio(
    header: NonNull<u8>,
    mmio_size: usize,
    pair_budget: QueuePairBudget,
) -> IoResult<VirtioMmioNetDevice> {
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, IdentityDmaPool) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioNetDevice::new(transport, pair_budget)
}

/// Builds a VirtIO network device from a permanently mapped MMIO
/// header, with descriptor memory taken from `dma`.
///
/// `pair_budget` caps the queue pairs the device may activate; it is
/// the machine's processor count, because each pair is drained by the
/// one packet pump its processor runs.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for a network device, and no other code may violate the
/// transport's register access invariants while the returned driver is alive.
pub unsafe fn net_from_mmio_with_dma<P>(
    header: NonNull<u8>,
    mmio_size: usize,
    dma: P,
    pair_budget: QueuePairBudget,
) -> IoResult<VirtioNetDevice<VirtioMmioTransport<MmioBus<P>>>>
where
    P: DmaMemory,
{
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, dma) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioNetDevice::new(transport, pair_budget)
}

/// Builds a VirtIO 9P device from a permanently mapped MMIO header.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for a 9P device, and no other code may violate the
/// transport's register access invariants while the returned driver is alive.
pub unsafe fn p9_from_mmio(header: NonNull<u8>, mmio_size: usize) -> IoResult<VirtioMmio9pDevice> {
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, IdentityDmaPool) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    Virtio9pDevice::new(transport)
}

/// Builds a VirtIO 9P device from a permanently mapped MMIO header,
/// with descriptor memory taken from `dma`.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for a 9P device, and no other code may violate the
/// transport's register access invariants while the returned driver is alive.
pub unsafe fn p9_from_mmio_with_dma<P>(
    header: NonNull<u8>,
    mmio_size: usize,
    dma: P,
) -> IoResult<Virtio9pDevice<VirtioMmioTransport<MmioBus<P>>>>
where
    P: DmaMemory,
{
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, dma) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    Virtio9pDevice::new(transport)
}

/// Builds a VirtIO entropy device from a permanently mapped MMIO header.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for an entropy device, and no other code may violate the
/// transport's register access invariants while the returned driver is alive.
pub unsafe fn rng_from_mmio(
    header: NonNull<u8>,
    mmio_size: usize,
) -> IoResult<VirtioMmioRngDevice> {
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, IdentityDmaPool) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioRngDevice::new(transport)
}

/// Builds a VirtIO entropy device on a bus whose DMA addresses are
/// translated, such as a backend running behind a physical-memory
/// offset map.
///
/// # Safety
///
/// Same as [`rng_from_mmio`].
pub unsafe fn rng_from_mmio_with_dma<P>(
    header: NonNull<u8>,
    mmio_size: usize,
    dma: P,
) -> IoResult<VirtioRngDevice<VirtioMmioTransport<MmioBus<P>>>>
where
    P: DmaMemory,
{
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, dma) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioRngDevice::new(transport)
}

/// Builds a VirtIO memory-balloon driver from a permanently mapped MMIO
/// header.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for a memory-balloon device, and no other code may
/// violate the transport's register access invariants while the returned
/// driver is alive.
pub unsafe fn balloon_from_mmio(
    header: NonNull<u8>,
    mmio_size: usize,
) -> IoResult<VirtioMmioBalloonDevice> {
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, IdentityDmaPool) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioBalloonDevice::new(transport)
}

/// Builds a VirtIO memory-balloon driver on a bus whose DMA addresses
/// are translated, such as a backend running behind a physical-memory
/// offset map.
///
/// # Safety
///
/// Same as [`balloon_from_mmio`].
pub unsafe fn balloon_from_mmio_with_dma<P>(
    header: NonNull<u8>,
    mmio_size: usize,
    dma: P,
) -> IoResult<VirtioBalloonDevice<VirtioMmioTransport<MmioBus<P>>>>
where
    P: DmaMemory,
{
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, dma) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioBalloonDevice::new(transport)
}

/// Builds a virtio-gpu device from a permanently mapped MMIO header.
///
/// The display topology is read here, on the bring-up path, so that the
/// line naming the device also names what it presents.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for a GPU device, and no other code may violate the
/// transport's register access invariants while the returned driver is alive.
pub unsafe fn gpu_from_mmio(
    header: NonNull<u8>,
    mmio_size: usize,
) -> IoResult<VirtioMmioGpuDevice> {
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, IdentityDmaPool) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    let device = VirtioGpuDevice::new(transport)?;
    report_gpu_online(&device, "mmio")?;
    Ok(device)
}

/// Builds a virtio-gpu device on a bus whose DMA addresses are
/// translated, such as a backend running behind a physical-memory
/// offset map.
///
/// # Safety
///
/// Same as [`gpu_from_mmio`].
pub unsafe fn gpu_from_mmio_with_dma<P>(
    header: NonNull<u8>,
    mmio_size: usize,
    dma: P,
) -> IoResult<VirtioGpuDevice<VirtioMmioTransport<MmioBus<P>>>>
where
    P: DmaMemory,
{
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, dma) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    let device = VirtioGpuDevice::new(transport)?;
    report_gpu_online(&device, "mmio")?;
    Ok(device)
}

/// Builds a VirtIO console device from a permanently mapped MMIO header.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for a console device, and no other code may violate the
/// transport's register access invariants while the returned driver is alive.
pub unsafe fn console_from_mmio(
    header: NonNull<u8>,
    mmio_size: usize,
) -> IoResult<VirtioMmioConsoleDevice> {
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, IdentityDmaPool) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioConsoleDevice::new(transport)
}

/// Builds a VirtIO console device on a bus whose DMA addresses are
/// translated, such as a backend running behind a physical-memory
/// offset map.
///
/// # Safety
///
/// Same as [`console_from_mmio`].
pub unsafe fn console_from_mmio_with_dma<P>(
    header: NonNull<u8>,
    mmio_size: usize,
    dma: P,
) -> IoResult<VirtioConsoleDevice<VirtioMmioTransport<MmioBus<P>>>>
where
    P: DmaMemory,
{
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, dma) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioConsoleDevice::new(transport)
}

/// Builds a VirtIO vsock device from a permanently mapped MMIO header.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for a vsock device, and no other code may violate the
/// transport's register access invariants while the returned driver is alive.
pub unsafe fn vsock_from_mmio(
    header: NonNull<u8>,
    mmio_size: usize,
) -> IoResult<VirtioMmioVsockDevice> {
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, IdentityDmaPool) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioVsockDevice::new(transport)
}

/// Builds a VirtIO vsock device on a bus whose DMA addresses are
/// translated, such as a backend running behind a physical-memory
/// offset map.
///
/// # Safety
///
/// Same as [`vsock_from_mmio`].
pub unsafe fn vsock_from_mmio_with_dma<P>(
    header: NonNull<u8>,
    mmio_size: usize,
    dma: P,
) -> IoResult<VirtioVsockDevice<VirtioMmioTransport<MmioBus<P>>>>
where
    P: DmaMemory,
{
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, dma) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    VirtioVsockDevice::new(transport)
}

/// Builds a virtio-input device from a permanently mapped MMIO header.
///
/// The device is asked what it is here, on the bring-up path, so that
/// the line naming it also names what it reports.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for an input device, and no other code may violate the
/// transport's register access invariants while the returned driver is alive.
pub unsafe fn input_from_mmio(
    header: NonNull<u8>,
    mmio_size: usize,
) -> IoResult<VirtioMmioInputDevice> {
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, IdentityDmaPool) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    let device = VirtioInputDevice::new(transport)?;
    report_input_online(&device, "mmio");
    Ok(device)
}

/// Builds a virtio-input device on a bus whose DMA addresses are
/// translated, such as a backend running behind a physical-memory
/// offset map.
///
/// # Safety
///
/// Same as [`input_from_mmio`].
pub unsafe fn input_from_mmio_with_dma<P>(
    header: NonNull<u8>,
    mmio_size: usize,
    dma: P,
) -> IoResult<VirtioInputDevice<VirtioMmioTransport<MmioBus<P>>>>
where
    P: DmaMemory,
{
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, dma) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    let device = VirtioInputDevice::new(transport)?;
    report_input_online(&device, "mmio");
    Ok(device)
}

/// Builds a virtio-snd device from a permanently mapped MMIO header.
///
/// # Safety
///
/// `header..header+mmio_size` must refer to a valid, permanently mapped VirtIO
/// MMIO register block for a sound device, and no other code may violate the
/// transport's register access invariants while the returned driver is alive.
pub unsafe fn snd_from_mmio(
    header: NonNull<u8>,
    mmio_size: usize,
) -> IoResult<VirtioMmioSndDevice> {
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, IdentityDmaPool) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    let device = VirtioSndDevice::new(transport)?;
    report_snd_online(&device, "mmio");
    Ok(device)
}

/// Builds a virtio-snd device on a bus whose DMA addresses are
/// translated, such as a backend running behind a physical-memory
/// offset map.
///
/// # Safety
///
/// Same as [`snd_from_mmio`].
pub unsafe fn snd_from_mmio_with_dma<P>(
    header: NonNull<u8>,
    mmio_size: usize,
    dma: P,
) -> IoResult<VirtioSndDevice<VirtioMmioTransport<MmioBus<P>>>>
where
    P: DmaMemory,
{
    // SAFETY: the caller guarantees `header..header + mmio_size` is a valid,
    // permanently mapped MMIO register block with no aliasing violations.
    let bus = unsafe { MmioBus::new(header, mmio_size, dma) }?;
    let transport = VirtioMmioTransport::new(bus)?;
    let device = VirtioSndDevice::new(transport)?;
    report_snd_online(&device, "mmio");
    Ok(device)
}
