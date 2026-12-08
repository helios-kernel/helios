//! x86-64 hibernate device registry, early-boot resume probe, and restore
//! trampoline handoff.
//!
//! # Ordering contract
//!
//! - [`X86HibernateDevices::quiesce_all`] quiesces every DMA-capable endpoint
//!   device BEFORE quiescing `virtio-iommu`.
//! - [`X86HibernateDevices::reinitialize_all`] MUST reinitialize
//!   `virtio-iommu` FIRST (when present) before any other virtio device calls
//!   `reinitialize()`, so every DMA domain and IOVA mapping is restored before
//!   any endpoint resumes DMA.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::arch::global_asm;
use core::mem::{offset_of, size_of};
use core::ops::Range;
use core::time::Duration;

use helios_hal::boot::BootMemoryMetadata;
use helios_hal::cpu::{
    Cpu, DisplacedFrameCopy, ResumeHandoff, ResumeHandoffWire, X86_64SnapshotContext,
};
use helios_hal::fs::BlockDevice as _;
use helios_hal::pmm::PhysFrame;
use helios_hal::rtc::RealTimeClock;
use helios_hal::watchdog::Watchdog;
use helios_kernel::hibernate::{
    DeviceFeatureRecord, HIBERNATE_FREEZE_DEADLINE, HibernateDeviceController,
    HibernateDeviceError, HibernateOutcome, HibernateRequest, HibernateRequestError,
    LoadedHibernateImage, ResumeProbe, VirtioBlockHibernateStorage, build_machine_identity,
    collect_boot_protected_ranges, compute_hibernate_reservation_bytes, dram_physical_frame_runs,
    hibernate_machine_with_handle, probe_and_load_hibernate_image, usable_physical_frame_runs,
};
use helios_kernel::{
    DebugSerialWriter, HIBERNATE_DISK_SERIAL, HibernateHandle, Kernel, MachineGenerationHandle,
    ProviderReceiver, ResetDevice, RootEntropy, UserMemoryPool,
};
use helios_virtio::{BootDmaDevices, DeviceType};
use x86_64::registers::control::{Cr4, Cr4Flags};

use crate::X86Cpu;
use crate::balloon::X86VirtioBalloonDevice;
use crate::block::X86VirtioBlockDevice;
use crate::console::X86VirtioConsoleDevice;
use crate::entropy::X86VirtioRngDevice;
use crate::gpu::X86VirtioGpuDevice;
use crate::host_fs::HostFsTransportService;
#[cfg(feature = "hv")]
use crate::hv::VmxQuiesced;
use crate::input::X86VirtioInputDevice;
use crate::iommu::X86VirtioIommuDevice;
use crate::net::X86VirtioNetDevice;
use crate::rtc::CmosRtc;
use crate::snd::X86VirtioSndDevice;
use crate::vsock::X86VirtioVsockDevice;

global_asm!(include_str!("restore.S"));

unsafe extern "C" {
    fn helios_x86_restore_trampoline(params: *const X86RestoreParams) -> !;
    static helios_x86_restore_trampoline_enter_end: u8;
    fn helios_x86_restore_finish() -> !;
    static helios_x86_restore_finish_end: u8;
}

/// Polled I/O deadline for early-boot hibernate disk discovery, verification,
/// and device quiesce/reinitialization.
const POLLED_TIMEOUT: Duration = Duration::from_secs(30);

/// Polled I/O deadline for writing the compressed hibernate image and
/// invalidating its header on resume (generous for slow emulated targets).
const HIBERNATE_IO_TIMEOUT: Duration = Duration::from_secs(300);

/// Parameter block written at offset `0x000` of the safe 4 KiB trampoline page
/// (`trampoline_phys + direct_map_offset`) before entering
/// [`helios_x86_restore_trampoline`].
#[repr(C)]
struct X86RestoreParams {
    trampoline_cr3: u64,
    copy_table_virt: u64,
    copy_count: u64,
    direct_map_offset: u64,
    stack_top_virt: u64,
    handoff_phys: u64,
    ctx_virt: u64,
}

const HANDOFF_PAGE_OFFSET: usize = 0x80;
const CTX_PAGE_OFFSET: usize = 0x100;
const STACK_TOP_PAGE_OFFSET: usize = 0xff0;

const _: () = {
    assert!(offset_of!(X86RestoreParams, trampoline_cr3) == 0x00);
    assert!(offset_of!(X86RestoreParams, copy_table_virt) == 0x08);
    assert!(offset_of!(X86RestoreParams, copy_count) == 0x10);
    assert!(offset_of!(X86RestoreParams, direct_map_offset) == 0x18);
    assert!(offset_of!(X86RestoreParams, stack_top_virt) == 0x20);
    assert!(offset_of!(X86RestoreParams, handoff_phys) == 0x28);
    assert!(offset_of!(X86RestoreParams, ctx_virt) == 0x30);
    assert!(size_of::<X86RestoreParams>() <= HANDOFF_PAGE_OFFSET);
    assert!(HANDOFF_PAGE_OFFSET + size_of::<ResumeHandoffWire>() <= CTX_PAGE_OFFSET);
    assert!(CTX_PAGE_OFFSET + size_of::<X86_64SnapshotContext>() <= 0x200);
};

/// Static-dispatch registry of every live x86-64 virtio device brought up at
/// boot, holding `virtio-iommu` first so [`HibernateDeviceController`] enforces
/// the IOMMU-first reinitialization invariant.
#[derive(Clone)]
pub(crate) struct X86HibernateDevices {
    cpu: X86Cpu,
    generation: MachineGenerationHandle,
    pub(crate) iommu: Option<Arc<X86VirtioIommuDevice>>,
    pub(crate) host_fs: Option<HostFsTransportService>,
    pub(crate) network: Option<Arc<X86VirtioNetDevice>>,
    pub(crate) console: Option<Arc<X86VirtioConsoleDevice>>,
    pub(crate) entropy: Option<Arc<X86VirtioRngDevice>>,
    pub(crate) balloon: Option<Arc<X86VirtioBalloonDevice>>,
    pub(crate) vsock: Option<Arc<X86VirtioVsockDevice>>,
    pub(crate) display: Option<Arc<X86VirtioGpuDevice>>,
    pub(crate) inputs: Vec<Arc<X86VirtioInputDevice>>,
    pub(crate) sound: Option<Arc<X86VirtioSndDevice>>,
    pub(crate) blocks: Vec<X86VirtioBlockDevice>,
    pub(crate) hibernate_block: Option<X86VirtioBlockDevice>,
}

impl X86HibernateDevices {
    pub(crate) fn new(cpu: X86Cpu, generation: MachineGenerationHandle) -> Self {
        Self {
            cpu,
            generation,
            iommu: None,
            host_fs: None,
            network: None,
            console: None,
            entropy: None,
            balloon: None,
            vsock: None,
            display: None,
            inputs: Vec::new(),
            sound: None,
            blocks: Vec::new(),
            hibernate_block: None,
        }
    }

    /// Collects canonical sorted [`DeviceFeatureRecord`]s across every live
    /// virtio device for [`helios_kernel::hibernate::HibernateIdentity`].
    pub(crate) fn feature_records(&self) -> Vec<DeviceFeatureRecord> {
        let mut records = Vec::new();
        if let Some(iommu) = &self.iommu {
            records.push(DeviceFeatureRecord {
                device_kind: DeviceType::Iommu as u32,
                instance_index: 0,
                features: iommu.features().bits(),
            });
        }
        if let Some(host_fs) = &self.host_fs {
            records.push(DeviceFeatureRecord {
                device_kind: DeviceType::_9P as u32,
                instance_index: 0,
                features: host_fs.device().features().bits(),
            });
        }
        if let Some(network) = &self.network {
            records.push(DeviceFeatureRecord {
                device_kind: DeviceType::Network as u32,
                instance_index: 0,
                features: network.features().bits(),
            });
        }
        if let Some(console) = &self.console {
            records.push(DeviceFeatureRecord {
                device_kind: DeviceType::Console as u32,
                instance_index: 0,
                features: console.features().bits(),
            });
        }
        if let Some(entropy) = &self.entropy {
            records.push(DeviceFeatureRecord {
                device_kind: DeviceType::Entropy as u32,
                instance_index: 0,
                features: entropy.features().bits(),
            });
        }
        if let Some(balloon) = &self.balloon {
            records.push(DeviceFeatureRecord {
                device_kind: DeviceType::MemoryBalloon as u32,
                instance_index: 0,
                features: balloon.features().bits(),
            });
        }
        if let Some(vsock) = &self.vsock {
            records.push(DeviceFeatureRecord {
                device_kind: DeviceType::Vsock as u32,
                instance_index: 0,
                features: vsock.features().bits(),
            });
        }
        if let Some(display) = &self.display {
            records.push(DeviceFeatureRecord {
                device_kind: DeviceType::Gpu as u32,
                instance_index: 0,
                features: display.features().bits(),
            });
        }
        for (idx, input) in self.inputs.iter().enumerate() {
            records.push(DeviceFeatureRecord {
                device_kind: DeviceType::Input as u32,
                instance_index: idx as u32,
                features: input.features().bits(),
            });
        }
        if let Some(sound) = &self.sound {
            records.push(DeviceFeatureRecord {
                device_kind: DeviceType::Sound as u32,
                instance_index: 0,
                features: sound.features().bits(),
            });
        }
        for (idx, block) in self.blocks.iter().enumerate() {
            records.push(DeviceFeatureRecord {
                device_kind: DeviceType::Block as u32,
                instance_index: idx as u32,
                features: block.features().bits(),
            });
        }
        records.sort_unstable();
        records
    }

    fn deadline(&self) -> u64 {
        self.cpu
            .now()
            .ticks()
            .saturating_add(self.cpu.timebase().duration_to_ticks(POLLED_TIMEOUT))
    }

    fn expired_fn(&self, deadline: u64) -> impl FnMut() -> bool + '_ {
        move || self.cpu.now().ticks() >= deadline
    }
}

impl HibernateDeviceController for X86HibernateDevices {
    fn quiesce_all(&mut self) -> Result<(), HibernateDeviceError> {
        let deadline = self.deadline();
        if let Some(host_fs) = &self.host_fs {
            host_fs
                .device()
                .quiesce(self.expired_fn(deadline))
                .map_err(|_| HibernateDeviceError::Quiesce {
                    device: "virtio-9p",
                    detail: "quiesce failed",
                })?;
        }
        if let Some(network) = &self.network {
            network.quiesce(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Quiesce {
                    device: "virtio-net",
                    detail: "quiesce failed",
                }
            })?;
        }
        if let Some(console) = &self.console {
            console.quiesce(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Quiesce {
                    device: "virtio-console",
                    detail: "quiesce failed",
                }
            })?;
        }
        if let Some(entropy) = &self.entropy {
            entropy.quiesce(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Quiesce {
                    device: "virtio-rng",
                    detail: "quiesce failed",
                }
            })?;
        }
        if let Some(balloon) = &self.balloon {
            balloon.quiesce(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Quiesce {
                    device: "virtio-balloon",
                    detail: "quiesce failed",
                }
            })?;
        }
        if let Some(vsock) = &self.vsock {
            vsock.quiesce(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Quiesce {
                    device: "virtio-vsock",
                    detail: "quiesce failed",
                }
            })?;
        }
        if let Some(display) = &self.display {
            display.quiesce(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Quiesce {
                    device: "virtio-gpu",
                    detail: "quiesce failed",
                }
            })?;
        }
        for input in &self.inputs {
            input.quiesce(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Quiesce {
                    device: "virtio-input",
                    detail: "quiesce failed",
                }
            })?;
        }
        if let Some(sound) = &self.sound {
            sound.quiesce(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Quiesce {
                    device: "virtio-snd",
                    detail: "quiesce failed",
                }
            })?;
        }
        for block in &self.blocks {
            block.quiesce(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Quiesce {
                    device: "virtio-blk",
                    detail: "quiesce failed",
                }
            })?;
        }
        // Quiesce virtio-iommu LAST after every confined endpoint has drained DMA.
        if let Some(iommu) = &self.iommu {
            iommu.quiesce(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Quiesce {
                    device: "virtio-iommu",
                    detail: "quiesce failed",
                }
            })?;
        }
        Ok(())
    }

    fn reinitialize_iommu(&mut self) -> Result<(), HibernateDeviceError> {
        let deadline = self.deadline();
        if let Some(iommu) = &self.iommu {
            let _reset = iommu.reinitialize(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Reinitialize {
                    device: "virtio-iommu",
                    detail: "reinitialize failed",
                }
            })?;
        }
        Ok(())
    }

    fn reinitialize_all(&mut self) -> Result<(), HibernateDeviceError> {
        // STRICT ORDERING CONTRACT: when `virtio-iommu` is present, its
        // `reinitialize()` MUST complete BEFORE any other virtio driver calls
        // `reinitialize()`.
        self.reinitialize_iommu()?;
        let deadline = self.deadline();
        if let Some(host_fs) = &self.host_fs {
            let _reset = host_fs.device().reinitialize().map_err(|_| {
                HibernateDeviceError::Reinitialize {
                    device: "virtio-9p",
                    detail: "reinitialize failed",
                }
            })?;
            self.generation.record_device_reset(ResetDevice::HostShare);
        }
        if let Some(network) = &self.network {
            let _reset = network
                .reinitialize(self.expired_fn(deadline))
                .map_err(|_| HibernateDeviceError::Reinitialize {
                    device: "virtio-net",
                    detail: "reinitialize failed",
                })?;
        }
        if let Some(console) = &self.console {
            let _reset =
                console
                    .reinitialize()
                    .map_err(|_| HibernateDeviceError::Reinitialize {
                        device: "virtio-console",
                        detail: "reinitialize failed",
                    })?;
        }
        if let Some(entropy) = &self.entropy {
            let _reset =
                entropy
                    .reinitialize()
                    .map_err(|_| HibernateDeviceError::Reinitialize {
                        device: "virtio-rng",
                        detail: "reinitialize failed",
                    })?;
        }
        if let Some(balloon) = &self.balloon {
            let _reset =
                balloon
                    .reinitialize()
                    .map_err(|_| HibernateDeviceError::Reinitialize {
                        device: "virtio-balloon",
                        detail: "reinitialize failed",
                    })?;
            self.generation
                .record_device_reset(ResetDevice::MemoryBalloon);
        }
        if let Some(vsock) = &self.vsock {
            let _reset = vsock
                .reinitialize()
                .map_err(|_| HibernateDeviceError::Reinitialize {
                    device: "virtio-vsock",
                    detail: "reinitialize failed",
                })?;
        }
        if let Some(display) = &self.display {
            let _reset = display
                .reinitialize(self.expired_fn(deadline))
                .map_err(|_| HibernateDeviceError::Reinitialize {
                    device: "virtio-gpu",
                    detail: "reinitialize failed",
                })?;
        }
        for input in &self.inputs {
            let _reset = input
                .reinitialize()
                .map_err(|_| HibernateDeviceError::Reinitialize {
                    device: "virtio-input",
                    detail: "reinitialize failed",
                })?;
        }
        if let Some(sound) = &self.sound {
            let _reset = sound.reinitialize(self.expired_fn(deadline)).map_err(|_| {
                HibernateDeviceError::Reinitialize {
                    device: "virtio-snd",
                    detail: "reinitialize failed",
                }
            })?;
        }
        for block in &self.blocks {
            let _reset = block
                .reinitialize()
                .map_err(|_| HibernateDeviceError::Reinitialize {
                    device: "virtio-blk",
                    detail: "reinitialize failed",
                })?;
        }
        Ok(())
    }
}

/// Probes the `"helios-hibernate"` block device during early BSP bring-up
/// (with interrupts still masked, before starting secondary processors or
/// launching `init`).
///
/// If a valid, authenticated hibernate image is loaded, quiesces boot-kernel
/// devices and enters [`helios_x86_restore_trampoline`] (never returning).
/// Otherwise returns normally so cold boot continues.
#[expect(
    clippy::too_many_arguments,
    reason = "early-boot resume probe receives explicit static-dispatch boot dependencies"
)]
pub(crate) fn probe_and_resume_if_present<WatchdogImpl, MeasuredBootImpl>(
    cpu: &X86Cpu,
    kernel: &Kernel<X86Cpu, WatchdogImpl, MeasuredBootImpl>,
    debug_state: &crate::debug_state::RuntimeState,
    pool: &UserMemoryPool,
    root_entropy: &RootEntropy,
    rtc: Option<&CmosRtc>,
    devices: &mut X86HibernateDevices,
    physical_memory_offset: usize,
    extra_protected: &[Range<u64>],
) where
    WatchdogImpl: Watchdog + Clone,
    MeasuredBootImpl: helios_hal::measured_boot::MeasuredBoot,
{
    let Some(boot_memory) = kernel.boot_memory() else {
        return;
    };
    let Some(hibernate_blk) = find_hibernate_block_device(cpu, &devices.blocks) else {
        return;
    };
    devices.hibernate_block = Some(hibernate_blk.clone());

    let feature_records = devices.feature_records();
    // SAFETY: `boot_memory.kernel_sections.text` and `rodata` describe the
    // immutable mapped `.text` and `.rodata` sections of this running kernel.
    let expected_identity = match unsafe {
        build_machine_identity(
            boot_memory,
            cpu.processor_count() as u32,
            kernel.devices(),
            kernel.dma_model(),
            &feature_records,
        )
    } {
        Ok(id) => id,
        Err(error) => {
            tracing::warn!(%error, "unable to build machine identity for hibernate resume probe");
            return;
        }
    };

    let max_phys = boot_memory.max_physical_address();
    let machine_max_frames = max_phys.div_ceil(PhysFrame::SIZE as u64);
    let usable_frames = usable_physical_frame_runs(boot_memory);
    let dram_frames = dram_physical_frame_runs(boot_memory);
    let protected_ranges = collect_boot_protected_ranges(boot_memory, pool, extra_protected);
    let table_pages = required_trampoline_table_pages(max_phys);

    let cpu_for_storage = cpu.clone();
    let deadline = cpu
        .now()
        .ticks()
        .saturating_add(cpu.timebase().duration_to_ticks(POLLED_TIMEOUT));
    let mut storage = VirtioBlockHibernateStorage::new(hibernate_blk, move || {
        cpu_for_storage.now().ticks() >= deadline
    });

    let probe = probe_and_load_hibernate_image(
        &mut storage,
        debug_state.hibernate_auth_key(),
        &expected_identity,
        machine_max_frames,
        &usable_frames,
        &dram_frames,
        boot_memory.kernel_sections.image,
        &protected_ranges,
        table_pages,
        helios_kernel::hibernate::FrameLayout::Bytes,
        |src_phys, frame_bytes| {
            let src_virt = (src_phys as usize)
                .checked_add(physical_memory_offset)
                .expect("hibernate relocation source overflows HHDM");
            // SAFETY: `src_phys` lies in Boot 2's immutable kernel image or
            // boot payload region, mapped readable in the HHDM.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    core::ptr::with_exposed_provenance::<u8>(src_virt),
                    frame_bytes.as_mut_ptr(),
                    PhysFrame::SIZE,
                );
            }
        },
        |dst_phys, frame_bytes, _tags| {
            let dst_virt = (dst_phys as usize)
                .checked_add(physical_memory_offset)
                .expect("hibernate restore destination overflows HHDM");
            // SAFETY: `dst_phys` is either a non-colliding final target frame
            // or a safe displaced frame allocated from `usable_frames` outside
            // every boot-kernel protected range, mapped writable in the HHDM.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    frame_bytes.as_ptr(),
                    core::ptr::with_exposed_provenance_mut::<u8>(dst_virt),
                    PhysFrame::SIZE,
                );
            }
        },
        || cpu.watchdog().pet(),
    );

    let loaded = match probe {
        ResumeProbe::NoImage | ResumeProbe::Refused(_) => return,
        ResumeProbe::Ready(loaded) => loaded,
    };

    // Collect fresh per-boot handoff state BEFORE quiescing devices.
    let mut fresh_entropy = [0_u8; 32];
    root_entropy.fill(&mut fresh_entropy);
    let rtc_unix_nanos = rtc.and_then(|clock| {
        clock
            .read()
            .ok()
            .and_then(|secs| u64::try_from(secs.as_nanos()).ok())
    });
    let handoff = ResumeHandoff {
        image_id: loaded.header.image_id,
        fresh_entropy,
        rtc_unix_nanos,
        boot_monotonic_ticks: cpu.now().ticks(),
    };

    if let Err(error) = devices.quiesce_all() {
        tracing::error!(
            %error,
            "failed to quiesce boot-kernel devices before hibernate restore; continuing cold boot"
        );
        return;
    }
    let boot_dma = BootDmaDevices {
        host_fs: devices.host_fs.as_ref().map(HostFsTransportService::device),
        network: devices.network.as_deref(),
        console: devices.console.as_deref(),
        entropy: devices.entropy.as_deref(),
        balloon: devices.balloon.as_deref(),
        vsock: devices.vsock.as_deref(),
        display: devices.display.as_deref(),
        inputs: &devices.inputs,
        sound: devices.sound.as_deref(),
        blocks: &devices.blocks,
        iommu: devices.iommu.as_deref(),
    };
    // SAFETY: the image is loaded, all request queues drained and IRQs masked.
    // No tasks or secondaries run before the non-returning trampoline.
    unsafe { boot_dma.reset_for_handoff() };
    // Leave VMX root operation and clear `CR4.VMXE` before entering the
    // restore trampoline: the displaced-frame copy loop may overwrite Boot 2's
    // VMXON page, and `helios_x86_restore_finish` loads Boot 1's saved
    // `CR0`/`CR4` (with `CR4.VMXE = 0`), which raises `#GP` and triple-faults
    // while VMX operation is active.
    let vmx_quiesced = quiesce_vmx_for_handoff();

    tracing::info!(
        image_id = format_args!("{:032x}", u128::from_be_bytes(handoff.image_id)),
        direct_frames = loaded.plan.direct_frames,
        displaced_frames = loaded.plan.displaced_copies.len(),
        relocated_frames = loaded.plan.relocated_placements.len(),
        "entering x86-64 hibernate restore trampoline"
    );

    enter_restore_trampoline(
        &loaded,
        handoff,
        boot_memory,
        physical_memory_offset,
        vmx_quiesced,
    )
}

/// BSP-pinned detached task serving guest `helios:system/snapshot.hibernate`
/// requests on x86-64.
pub(crate) async fn serve_hibernate_requests<WatchdogImpl>(
    cpu: X86Cpu,
    handle: HibernateHandle<X86Cpu, WatchdogImpl>,
    debug_state: crate::debug_state::RuntimeState,
    pool: &'static UserMemoryPool,
    mut devices: X86HibernateDevices,
    receiver: ProviderReceiver<HibernateRequest>,
    debug_serial: DebugSerialWriter,
) where
    WatchdogImpl: Watchdog + Clone,
{
    while let Some(request) = receiver.recv().await {
        let Some(hibernate_blk) = devices.hibernate_block.clone() else {
            request.respond(Err(HibernateRequestError::NoHibernateDisk));
            continue;
        };
        let feature_records = devices.feature_records();
        let machine = helios_kernel::machine_memory();
        let disk_bytes = hibernate_blk.geometry().capacity_bytes();
        let reservation_bytes = compute_hibernate_reservation_bytes(
            machine.usable_bytes,
            machine.free_bytes,
            disk_bytes,
        );
        let cpu_for_storage = cpu.clone();
        let deadline = cpu
            .now()
            .ticks()
            .saturating_add(cpu.timebase().duration_to_ticks(HIBERNATE_IO_TIMEOUT));
        let mut storage = VirtioBlockHibernateStorage::new(hibernate_blk, move || {
            cpu_for_storage.now().ticks() >= deadline
        });
        let program_service = debug_state.program_service();
        // SAFETY: `handle.boot_memory()` describes the running kernel's
        // immutable mapped `.text` and `.rodata` sections.
        let outcome = unsafe {
            hibernate_machine_with_handle(
                &handle,
                &cpu,
                &debug_state,
                pool,
                &feature_records,
                reservation_bytes,
                HIBERNATE_FREEZE_DEADLINE,
                &mut storage,
                &mut devices,
                || {
                    if let Some(ref service) = program_service {
                        service.interrupt_running_guests();
                    }
                },
            )
            .await
        };
        match outcome {
            Ok(HibernateOutcome::Resumed) => {
                if request.defer_resume_marker() {
                    debug_state.arm_deferred_resume_marker();
                } else {
                    debug_serial.emit_stage_marker("resume:ok");
                }
                if let Some(console) = &devices.console {
                    console.activate();
                }
                request.respond(Ok(HibernateOutcome::Resumed));
            }
            other => {
                if let Some(console) = &devices.console {
                    console.activate();
                }
                request.respond(other.map_err(HibernateRequestError::from));
            }
        }
    }
}

fn find_hibernate_block_device(
    cpu: &X86Cpu,
    blocks: &[X86VirtioBlockDevice],
) -> Option<X86VirtioBlockDevice> {
    let deadline = cpu
        .now()
        .ticks()
        .saturating_add(cpu.timebase().duration_to_ticks(POLLED_TIMEOUT));
    for block in blocks {
        match block.serial_polled(|| cpu.now().ticks() >= deadline) {
            Ok(serial) if serial.as_bytes() == HIBERNATE_DISK_SERIAL.as_bytes() => {
                return Some(block.clone());
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(
                    ?error,
                    "polled serial probe failed on virtio-blk during early-boot hibernate check"
                );
            }
        }
    }
    None
}

/// Number of 4 KiB page-table frames needed to build a self-contained x86-64
/// 4-level page table mapping all physical RAM (`0..max_phys`) at HHDM with
/// 2 MiB huge pages plus the two `.text` pages holding
/// `helios_x86_restore_trampoline` (`V_enter`) and `helios_x86_restore_finish`
/// (`V_finish`).
fn required_trampoline_table_pages(max_phys: u64) -> usize {
    const GIB: u64 = 1 << 30;
    let gib_count = max_phys.div_ceil(GIB).max(1) as usize;
    // 1 PML4 + 1 PDPT (HHDM) + `gib_count` PDs (2 MiB leaves) + up to 8 tables
    // for mapping `V_enter` and `V_finish` even across a 2 MiB boundary.
    1 + 1 + gib_count + 8
}

#[cfg(not(feature = "hv"))]
struct VmxQuiesced;

#[cfg(feature = "hv")]
fn quiesce_vmx_for_handoff() -> VmxQuiesced {
    crate::hv::teardown_current_processor()
}

#[cfg(not(feature = "hv"))]
fn quiesce_vmx_for_handoff() -> VmxQuiesced {
    VmxQuiesced
}

fn enter_restore_trampoline(
    loaded: &LoadedHibernateImage,
    handoff: ResumeHandoff,
    boot_memory: &BootMemoryMetadata,
    physical_memory_offset: usize,
    _vmx: VmxQuiesced,
) -> ! {
    let ctx = loaded
        .header
        .bsp_context
        .as_x86_64()
        .expect("verified hibernate header carries an x86-64 BSP context");
    assert!(
        !Cr4::read().contains(Cr4Flags::VIRTUAL_MACHINE_EXTENSIONS),
        "x86 hibernate restore trampoline entered with CR4.VMXE still set"
    );
    assert!(
        ctx.cr4 & Cr4Flags::VIRTUAL_MACHINE_EXTENSIONS.bits() == 0,
        "x86 hibernate snapshot captured with CR4.VMXE still set (cr4={:#x})",
        ctx.cr4
    );
    let plan = &loaded.plan;

    // 1. Copy the `DisplacedFrameCopy` array into its contiguous safe pages.
    let copy_table_virt = if plan.displaced_copies.is_empty() {
        0_u64
    } else {
        let virt = (plan.copy_table_phys as usize)
            .checked_add(physical_memory_offset)
            .expect("copy table address overflows HHDM");
        // SAFETY: `plan.copy_table_phys` holds `plan.copy_table_pages` contiguous
        // safe frames outside both boot-kernel memory and image targets.
        unsafe {
            core::ptr::copy_nonoverlapping(
                plan.displaced_copies.as_ptr(),
                core::ptr::with_exposed_provenance_mut::<DisplacedFrameCopy>(virt),
                plan.displaced_copies.len(),
            );
        }
        virt as u64
    };

    // 2. Stage a safe copy of `V_enter` into `plan.trampoline_enter_copy_phys`
    //    and compute Boot 1's physical address for `V_finish`, then build the
    //    self-contained 4-level page table mapping `V_enter -> enter_copy_phys`
    //    and `V_finish -> image_finish_phys`.
    let enter_virt = helios_x86_restore_trampoline as *const () as usize;
    let enter_end = &raw const helios_x86_restore_trampoline_enter_end as usize;
    let finish_virt = helios_x86_restore_finish as *const () as usize;
    let finish_end = &raw const helios_x86_restore_finish_end as usize;
    assert!(
        enter_virt.is_multiple_of(PhysFrame::SIZE),
        "x86 restore trampoline entry is not page-aligned"
    );
    assert!(
        finish_virt.is_multiple_of(PhysFrame::SIZE),
        "x86 restore trampoline finish is not page-aligned"
    );
    assert!(
        enter_end > enter_virt && enter_end - enter_virt <= PhysFrame::SIZE,
        "x86 restore trampoline entry exceeds one 4 KiB page"
    );
    assert!(
        finish_end > finish_virt && finish_end - finish_virt <= PhysFrame::SIZE,
        "x86 restore trampoline finish exceeds one 4 KiB page"
    );
    assert_ne!(
        enter_virt, finish_virt,
        "x86 restore trampoline entry and finish must occupy distinct pages"
    );

    let enter_copy_virt = (plan.trampoline_enter_copy_phys as usize)
        .checked_add(physical_memory_offset)
        .expect("trampoline entry copy address overflows HHDM");
    // SAFETY: `enter_virt` is a mapped readable 4 KiB `.text` page of the
    // running kernel and `enter_copy_virt` is an exclusively owned safe 4 KiB
    // frame mapped writable in HHDM.
    unsafe {
        core::ptr::copy_nonoverlapping(
            core::ptr::with_exposed_provenance::<u8>(enter_virt),
            core::ptr::with_exposed_provenance_mut::<u8>(enter_copy_virt),
            PhysFrame::SIZE,
        );
    }

    let offset_in_text = (finish_virt as u64)
        .checked_sub(loaded.header.identity.kernel_text_virt_start)
        .expect("x86 restore finish lies outside kernel .text");
    let image_finish_phys = loaded.header.identity.kernel_text_phys_start + offset_in_text;
    assert!(
        image_finish_phys.is_multiple_of(PhysFrame::SIZE as u64),
        "image restore finish physical address is not page-aligned"
    );

    let trampoline_cr3 = build_trampoline_page_tables(
        &plan.trampoline_table_frames,
        boot_memory,
        physical_memory_offset,
        enter_virt,
        plan.trampoline_enter_copy_phys,
        finish_virt,
        image_finish_phys,
    );

    // 3. Populate the safe trampoline page with `X86RestoreParams`,
    //    `ResumeHandoffWire`, and `X86_64SnapshotContext`.
    let tramp_virt = (plan.trampoline_phys as usize)
        .checked_add(physical_memory_offset)
        .expect("trampoline page address overflows HHDM");
    // SAFETY: `plan.trampoline_phys` is a dedicated safe 4 KiB frame mapped in HHDM.
    unsafe {
        core::ptr::write_bytes(
            core::ptr::with_exposed_provenance_mut::<u8>(tramp_virt),
            0,
            PhysFrame::SIZE,
        );
    }

    let handoff_phys = plan.trampoline_phys + HANDOFF_PAGE_OFFSET as u64;
    let handoff_virt = tramp_virt + HANDOFF_PAGE_OFFSET;
    let ctx_virt = tramp_virt + CTX_PAGE_OFFSET;
    let stack_top_virt = tramp_virt + STACK_TOP_PAGE_OFFSET;

    let params = X86RestoreParams {
        trampoline_cr3,
        copy_table_virt,
        copy_count: plan.displaced_copies.len() as u64,
        direct_map_offset: physical_memory_offset as u64,
        stack_top_virt: stack_top_virt as u64,
        handoff_phys,
        ctx_virt: ctx_virt as u64,
    };
    let wire = handoff.to_wire();

    // SAFETY: `tramp_virt` is 4 KiB aligned and exclusively owned on the safe
    // trampoline page; offsets are checked by compile-time assertions above.
    unsafe {
        core::ptr::write(
            core::ptr::with_exposed_provenance_mut::<X86RestoreParams>(tramp_virt),
            params,
        );
    }
    // SAFETY: `handoff_virt` lies at `HANDOFF_PAGE_OFFSET` on the safe trampoline page.
    unsafe {
        core::ptr::write(
            core::ptr::with_exposed_provenance_mut::<ResumeHandoffWire>(handoff_virt),
            wire,
        );
    }
    // SAFETY: `ctx_virt` lies at `CTX_PAGE_OFFSET` on the safe trampoline page.
    unsafe {
        core::ptr::write(
            core::ptr::with_exposed_provenance_mut::<X86_64SnapshotContext>(ctx_virt),
            ctx,
        );
    }

    // SAFETY: all displaced frames are staged in disjoint safe frames, the
    // trampoline page tables live in safe frames, `params` sits on the safe
    // trampoline page, and interrupts are masked.
    unsafe {
        helios_x86_restore_trampoline(core::ptr::with_exposed_provenance::<X86RestoreParams>(
            tramp_virt,
        ))
    }
}

/// Builds a self-contained x86-64 4-level page table in `table_frames` that
/// maps:
/// - `0..max_phys` at `physical_memory_offset + phys` using 2 MiB RW pages,
/// - `enter_virt` (`V_enter`) -> `enter_copy_phys` (RX, safe disjoint copy of
///   the copy-loop page), and
/// - `finish_virt` (`V_finish`) -> `image_finish_phys` (RX, Boot 1's restored
///   `.text` page, matching the mapping in Boot 1's `ctx.cr3`).
fn build_trampoline_page_tables(
    table_frames: &[u64],
    boot_memory: &BootMemoryMetadata,
    physical_memory_offset: usize,
    enter_virt: usize,
    enter_copy_phys: u64,
    finish_virt: usize,
    image_finish_phys: u64,
) -> u64 {
    const PRESENT: u64 = 1 << 0;
    const WRITABLE: u64 = 1 << 1;
    const HUGE: u64 = 1 << 7;
    const NO_EXECUTE: u64 = 1 << 63;
    const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
    const MIB_2: u64 = 2 * 1024 * 1024;
    const GIB: u64 = 1 << 30;

    let mut next_frame = 0_usize;
    let mut alloc_table = || -> u64 {
        let phys = table_frames[next_frame];
        next_frame += 1;
        let virt = (phys as usize)
            .checked_add(physical_memory_offset)
            .expect("trampoline table frame overflows HHDM");
        // SAFETY: `phys` is an exclusively owned safe 4 KiB frame mapped in HHDM.
        unsafe {
            core::ptr::write_bytes(
                core::ptr::with_exposed_provenance_mut::<u8>(virt),
                0,
                PhysFrame::SIZE,
            );
        }
        phys
    };
    let table_at = |phys: u64| -> &mut [u64; 512] {
        let virt = (phys as usize)
            .checked_add(physical_memory_offset)
            .expect("trampoline table frame overflows HHDM");
        // SAFETY: `phys` is one of the disjoint, page-aligned 4 KiB frames in
        // `table_frames`, zero-initialized and exclusively owned by this builder.
        unsafe { &mut *core::ptr::with_exposed_provenance_mut::<[u64; 512]>(virt) }
    };

    let pml4_phys = alloc_table();

    // 1. Map all physical RAM at HHDM with 2 MiB pages (RW, NX).
    let max_phys = boot_memory.max_physical_address().max(MIB_2);
    let gib_count = max_phys.div_ceil(GIB).min(512);
    let hhdm_pdpt_phys = alloc_table();
    let hhdm_pml4_idx = (physical_memory_offset >> 39) & 0x1ff;
    table_at(pml4_phys)[hhdm_pml4_idx] = hhdm_pdpt_phys | PRESENT | WRITABLE;

    let hhdm_pdpt_base = (physical_memory_offset >> 30) & 0x1ff;
    for g in 0..gib_count as usize {
        let pd_phys = alloc_table();
        let pdpt_idx = hhdm_pdpt_base + g;
        assert!(pdpt_idx < 512, "HHDM exceeds one PDPT during restore");
        table_at(hhdm_pdpt_phys)[pdpt_idx] = pd_phys | PRESENT | WRITABLE;
        let pd = table_at(pd_phys);
        for (m, slot) in pd.iter_mut().enumerate() {
            let phys = (g as u64) * GIB + (m as u64) * MIB_2;
            *slot = phys | PRESENT | WRITABLE | HUGE | NO_EXECUTE;
        }
    }

    // 2. Map `V_enter` -> `enter_copy_phys` (RX) and `V_finish` ->
    //    `image_finish_phys` (RX).
    for (virt, phys) in [
        (enter_virt, enter_copy_phys),
        (finish_virt, image_finish_phys),
    ] {
        let i4 = (virt >> 39) & 0x1ff;
        let i3 = (virt >> 30) & 0x1ff;
        let i2 = (virt >> 21) & 0x1ff;
        let i1 = (virt >> 12) & 0x1ff;

        let pml4_entry = table_at(pml4_phys)[i4];
        let pdpt_phys = if pml4_entry & PRESENT != 0 {
            pml4_entry & ADDR_MASK
        } else {
            let p = alloc_table();
            table_at(pml4_phys)[i4] = p | PRESENT | WRITABLE;
            p
        };
        let pdpt_entry = table_at(pdpt_phys)[i3];
        let pd_phys = if pdpt_entry & PRESENT != 0 {
            pdpt_entry & ADDR_MASK
        } else {
            let p = alloc_table();
            table_at(pdpt_phys)[i3] = p | PRESENT | WRITABLE;
            p
        };
        let pd_entry = table_at(pd_phys)[i2];
        let pt_phys = if pd_entry & PRESENT != 0 {
            pd_entry & ADDR_MASK
        } else {
            let p = alloc_table();
            table_at(pd_phys)[i2] = p | PRESENT | WRITABLE;
            p
        };
        table_at(pt_phys)[i1] = phys | PRESENT;
    }

    pml4_phys
}
