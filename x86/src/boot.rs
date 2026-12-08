use core::ptr::NonNull;

use helios_hal::boot::{
    BootFirmwareTables, BootFramebuffer, BootHandoff, BootKernelImage, BootMemoryKind,
    BootMemoryMap, BootMemoryRegion, BootModule, BootModules, BootPixelChannel, BootPixelLayout,
    FirmwareKind,
};
use limine::BaseRevision;
use limine::firmware::{
    FIRMWARE_TYPE_EFI32, FIRMWARE_TYPE_EFI64, FIRMWARE_TYPE_SBI, FIRMWARE_TYPE_X86BIOS,
};
use limine::framebuffer::FRAMEBUFFER_RGB;
use limine::memmap::{
    Entry, MEMMAP_ACPI_NVS, MEMMAP_ACPI_RECLAIMABLE, MEMMAP_BOOTLOADER_RECLAIMABLE,
    MEMMAP_EXECUTABLE_AND_MODULES, MEMMAP_RESERVED, MEMMAP_USABLE,
};
use limine::request::{
    DtbRequest, ExecutableAddressRequest, ExecutableCmdlineRequest, ExecutableFileRequest,
    FirmwareTypeRequest, FlantermParamsRequest, FramebufferRequest, HhdmRequest, MemmapRequest,
    ModulesRequest, RsdpRequest, StackSizeRequest,
};

use crate::KERNEL_STACK_BYTES;

// Base revision 3 keeps the RSDP address physical (`BootFirmwareTables::acpi_rsdp`).
#[used]
static BASE_REVISION: BaseRevision = BaseRevision::with_revision(3);
#[used]
static HHDM_REQUEST: HhdmRequest = HhdmRequest::new();
#[used]
static MEMORY_MAP_REQUEST: MemmapRequest = MemmapRequest::new();
#[used]
static EXECUTABLE_ADDRESS_REQUEST: ExecutableAddressRequest = ExecutableAddressRequest::new();
#[used]
static EXECUTABLE_FILE_REQUEST: ExecutableFileRequest = ExecutableFileRequest::new();
#[used]
static EXECUTABLE_CMDLINE_REQUEST: ExecutableCmdlineRequest = ExecutableCmdlineRequest::new();
#[used]
static MODULE_REQUEST: ModulesRequest = ModulesRequest::new();
#[used]
static FIRMWARE_TYPE_REQUEST: FirmwareTypeRequest = FirmwareTypeRequest::new();
#[used]
static RSDP_REQUEST: RsdpRequest = RsdpRequest::new();
#[used]
static DEVICE_TREE_BLOB_REQUEST: DtbRequest = DtbRequest::new();
#[used]
static FRAMEBUFFER_REQUEST: FramebufferRequest = FramebufferRequest::new();
/// Advertising this request causes Limine v12 (`common/protos/limine.c`) to
/// set `preserve_screen = true` before `fb_init`, keeping the bootloader
/// splash wallpaper intact on the linear GOP framebuffer across kernel entry
/// rather than clearing it to black.
#[used]
static FLANTERM_PARAMS_REQUEST: FlantermParamsRequest = FlantermParamsRequest::new();
#[used]
static STACK_SIZE_REQUEST: StackSizeRequest = StackSizeRequest::new(KERNEL_STACK_BYTES as u64);
/// The firmware's TPM event log, which the measured-boot discovery reads
/// to learn whether Limine measured the kernel (`tpm::discover`).
#[used]
static TPM_EVENT_LOG_REQUEST: helios_kernel::LimineTpmEventLogRequest =
    helios_kernel::LimineTpmEventLogRequest::new();

pub(crate) fn base_revision_supported() -> bool {
    BASE_REVISION.is_supported()
}

pub(crate) fn physical_memory_offset() -> usize {
    HHDM_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide an HHDM response"))
        .offset as usize
}

#[derive(Clone, Copy)]
pub(crate) struct LimineMemoryMap {
    entries: &'static [&'static Entry],
}

impl BootMemoryMap for LimineMemoryMap {
    type Iter = core::iter::Map<
        core::iter::Copied<core::slice::Iter<'static, &'static Entry>>,
        fn(&'static Entry) -> BootMemoryRegion,
    >;

    fn regions(&self) -> Self::Iter {
        self.entries.iter().copied().map(convert_memory_region)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct LimineModules {
    files: &'static [&'static limine::file::File],
}

impl BootModules<'static> for LimineModules {
    type Iter = core::iter::Map<
        core::iter::Copied<core::slice::Iter<'static, &'static limine::file::File>>,
        fn(&'static limine::file::File) -> BootModule<'static>,
    >;

    fn modules(&self) -> Self::Iter {
        self.files.iter().copied().map(convert_module)
    }
}

pub(crate) type LimineBootHandoff = BootHandoff<'static, LimineMemoryMap, LimineModules>;

pub(crate) fn limine_boot_handoff() -> LimineBootHandoff {
    let memory_map = LimineMemoryMap {
        entries: MEMORY_MAP_REQUEST
            .response()
            .unwrap_or_else(|| panic!("Limine did not provide a memory map response"))
            .entries(),
    };
    let executable_address = EXECUTABLE_ADDRESS_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide an executable address response"));
    let executable_file = EXECUTABLE_FILE_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide an executable file response"))
        .executable_file();
    let executable_data = executable_file.data();
    let command_line = EXECUTABLE_CMDLINE_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide an executable command-line response"))
        .cmdline()
        .as_bytes();
    let firmware = FIRMWARE_TYPE_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide a firmware type response"))
        .firmware_type;
    let firmware = convert_firmware_kind(firmware);
    assert!(
        firmware == FirmwareKind::Uefi64,
        "x86_64 backend requires Limine UEFI64 boot, got {firmware:?}"
    );
    let acpi_rsdp = RSDP_REQUEST
        .response()
        .unwrap_or_else(|| panic!("Limine did not provide an RSDP response"))
        .address as usize;
    let device_tree_blob = DEVICE_TREE_BLOB_REQUEST
        .response()
        .map(|response| response.dtb_ptr as usize);
    BootHandoff {
        memory_map,
        kernel: BootKernelImage {
            physical_base: executable_address.physical_base,
            virtual_base: executable_address.virtual_base,
            file_address: executable_data.as_ptr() as usize,
            size: executable_data.len() as u64,
        },
        command_line,
        modules: LimineModules {
            files: MODULE_REQUEST
                .response()
                .map(|response| response.modules())
                .unwrap_or(&[]),
        },
        firmware,
        tables: BootFirmwareTables {
            acpi_rsdp: Some(acpi_rsdp),
            device_tree_blob,
            measurement_log: TPM_EVENT_LOG_REQUEST.measurement_log(),
        },
        framebuffer: limine_framebuffer(),
    }
}

fn limine_framebuffer() -> Option<BootFramebuffer> {
    let response = FRAMEBUFFER_REQUEST.response()?;
    response.framebuffers().iter().copied().find_map(|fb| {
        if fb.memory_model != FRAMEBUFFER_RGB {
            return None;
        }
        let base = NonNull::new(fb.address().cast::<u8>())?;
        let width = u32::try_from(fb.width).ok()?;
        let height = u32::try_from(fb.height).ok()?;
        let pitch = u32::try_from(fb.pitch).ok()?;
        let framebuffer = BootFramebuffer {
            base,
            width,
            height,
            pitch,
            bpp: fb.bpp,
            layout: BootPixelLayout::new(
                BootPixelChannel::new(fb.red_mask_size, fb.red_mask_shift),
                BootPixelChannel::new(fb.green_mask_size, fb.green_mask_shift),
                BootPixelChannel::new(fb.blue_mask_size, fb.blue_mask_shift),
            ),
        };
        framebuffer.is_valid().then_some(framebuffer)
    })
}

fn convert_memory_region(entry: &'static Entry) -> BootMemoryRegion {
    BootMemoryRegion {
        start: entry.base,
        end: entry.base + entry.length,
        kind: convert_memory_kind(entry.type_),
    }
}

fn convert_memory_kind(entry_type: u64) -> BootMemoryKind {
    match entry_type {
        MEMMAP_USABLE => BootMemoryKind::Usable,
        MEMMAP_BOOTLOADER_RECLAIMABLE => BootMemoryKind::BootloaderReclaimable,
        MEMMAP_EXECUTABLE_AND_MODULES => BootMemoryKind::KernelAndModules,
        MEMMAP_ACPI_RECLAIMABLE => BootMemoryKind::AcpiReclaimable,
        MEMMAP_ACPI_NVS => BootMemoryKind::AcpiNvs,
        MEMMAP_RESERVED => BootMemoryKind::Reserved,
        _ => BootMemoryKind::Unusable,
    }
}

fn convert_module(file: &'static limine::file::File) -> BootModule<'static> {
    let data = file.data();
    BootModule {
        address: data.as_ptr() as usize,
        size: data.len(),
        path: file.path().as_bytes(),
        command_line: file.cmdline().as_bytes(),
    }
}

fn convert_firmware_kind(firmware: u64) -> FirmwareKind {
    match firmware {
        FIRMWARE_TYPE_EFI32 => FirmwareKind::Uefi32,
        FIRMWARE_TYPE_EFI64 => FirmwareKind::Uefi64,
        FIRMWARE_TYPE_SBI => FirmwareKind::Sbi,
        FIRMWARE_TYPE_X86BIOS => panic!("Limine BIOS boot is not supported"),
        _ => panic!("Limine reported an unknown firmware type"),
    }
}

#[cfg(test)]
mod tests {
    use limine::memmap::{MEMMAP_BAD_MEMORY, MEMMAP_FRAMEBUFFER};

    use super::*;

    #[test]
    fn maps_limine_memory_kinds_to_handoff_kinds() {
        assert_eq!(convert_memory_kind(MEMMAP_USABLE), BootMemoryKind::Usable);
        assert_eq!(
            convert_memory_kind(MEMMAP_BOOTLOADER_RECLAIMABLE),
            BootMemoryKind::BootloaderReclaimable
        );
        assert_eq!(
            convert_memory_kind(MEMMAP_EXECUTABLE_AND_MODULES),
            BootMemoryKind::KernelAndModules
        );
        assert_eq!(
            convert_memory_kind(MEMMAP_ACPI_RECLAIMABLE),
            BootMemoryKind::AcpiReclaimable
        );
        assert_eq!(
            convert_memory_kind(MEMMAP_ACPI_NVS),
            BootMemoryKind::AcpiNvs
        );
        assert_eq!(
            convert_memory_kind(MEMMAP_RESERVED),
            BootMemoryKind::Reserved
        );
        assert_eq!(
            convert_memory_kind(MEMMAP_FRAMEBUFFER),
            BootMemoryKind::Unusable
        );
        assert_eq!(
            convert_memory_kind(MEMMAP_BAD_MEMORY),
            BootMemoryKind::Unusable
        );
    }

    #[test]
    #[should_panic(expected = "Limine BIOS boot is not supported")]
    fn rejects_limine_bios_firmware() {
        let _ = convert_firmware_kind(FIRMWARE_TYPE_X86BIOS);
    }
}
