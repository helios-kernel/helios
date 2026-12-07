//! x86-64 Linux `bzImage` boot protocol loader, E820 memory map, and initial
//! 64-bit identity page tables (`Documentation/arch/x86/boot.rst`).

use helios_api::hv::{GuestMemory, GuestPhysAddr, GuestRegion, MemoryBackend};
use tracing::info;

use crate::boot::VirtioSlot;
use crate::error::{Error, Result};
use crate::file::WasiFile;
use crate::x86::acpi::{self, ACPI_RSDP_ADDR};

/// Start of guest physical RAM on x86-64.
pub const RAM_BASE: GuestPhysAddr = GuestPhysAddr::new(0x0);
/// Maximum contiguous low guest RAM below the 3 GiB MMIO hole.
pub const MAX_LOW_RAM: u64 = 0xc000_0000;
/// Minimum guest RAM required to hold low tables, kernel, and initramfs (16 MiB).
pub const MIN_RAM_BYTES: u64 = 16 * 1024 * 1024;

/// Guest physical address of Linux `struct boot_params` ("zero page", 4 KiB).
pub const BOOT_PARAMS_ADDR: GuestPhysAddr = GuestPhysAddr::new(0x0000_7000);
/// Initial 4-level identity page tables (6 pages: PML4, PDPT, PD0..PD3).
pub const PML4_ADDR: GuestPhysAddr = GuestPhysAddr::new(0x0000_9000);
pub const PDPT_ADDR: GuestPhysAddr = GuestPhysAddr::new(0x0000_a000);
pub const PD0_ADDR: GuestPhysAddr = GuestPhysAddr::new(0x0000_b000);
/// Initial boot stack top (16-byte aligned, below cmdline).
pub const BOOT_STACK_TOP: GuestPhysAddr = GuestPhysAddr::new(0x0001_f000);
/// Null-terminated kernel command line buffer (4 KiB).
pub const CMDLINE_ADDR: GuestPhysAddr = GuestPhysAddr::new(0x0002_0000);
pub const CMDLINE_MAX_BYTES: usize = 4095;
/// End of usable low RAM below the EBDA / BIOS ROM reservation (639 KiB).
pub const LOW_RAM_END: u64 = 0x0009_fc00;
/// Start of high RAM above the 1 MiB BIOS hole.
pub const HIMEM_START: u64 = 0x0010_0000;

/// E820 usable RAM region type.
const E820_RAM: u32 = 1;
/// E820 reserved region type (EBDA + BIOS/ACPI tables).
const E820_RESERVED: u32 = 2;

/// `setup_header` offsets inside the 4 KiB `struct boot_params`.
const HDR_SETUP_SECTS: usize = 0x1f1;
const HDR_BOOT_FLAG: usize = 0x1fe;
const HDR_HEADER_MAGIC: usize = 0x202;
const HDR_VERSION: usize = 0x206;
const HDR_TYPE_OF_LOADER: usize = 0x210;
const HDR_LOADFLAGS: usize = 0x211;
const HDR_CODE32_START: usize = 0x214;
const HDR_RAMDISK_IMAGE: usize = 0x218;
const HDR_RAMDISK_SIZE: usize = 0x21c;
const HDR_HEAP_END_PTR: usize = 0x224;
const HDR_CMD_LINE_PTR: usize = 0x228;
const HDR_INITRD_ADDR_MAX: usize = 0x22c;
const HDR_KERNEL_ALIGNMENT: usize = 0x230;
const HDR_RELOCATABLE_KERNEL: usize = 0x234;
const HDR_XLOADFLAGS: usize = 0x236;
const HDR_INIT_SIZE: usize = 0x260;

/// `boot_params` offsets outside `setup_header`.
const BP_ACPI_RSDP_ADDR: usize = 0x070;
const BP_E820_ENTRIES: usize = 0x1e8;
const BP_E820_TABLE: usize = 0x2d0;

/// `loadflags` bits (`Documentation/arch/x86/boot.rst`).
const LOADED_HIGH: u8 = 1 << 0;
const CAN_USE_HEAP: u8 = 1 << 7;
/// `xloadflags` bit 0: kernel has the 64-bit entry point at `code32_start + 0x200`.
const XLF_KERNEL_64: u16 = 1 << 0;

/// Minimum byte length needed to parse a `bzImage` header.
pub const BZIMAGE_HEADER_BYTES: usize = 0x268;

/// Parsed Linux x86-64 `bzImage` header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BzImageHeader {
    pub setup_bytes: u64,
    pub version: u16,
    pub code32_start: u32,
    pub initrd_addr_max: u32,
    pub kernel_alignment: u32,
    pub relocatable_kernel: bool,
    pub xloadflags: u16,
    pub init_size: u32,
}

impl BzImageHeader {
    /// Returns whether `prefix` carries the x86 `bzImage` boot signature and `"HdrS"` magic.
    pub fn matches_magic(prefix: &[u8]) -> bool {
        prefix.len() >= HDR_HEADER_MAGIC + 4
            && prefix[HDR_BOOT_FLAG..HDR_BOOT_FLAG + 2] == [0x55, 0xaa]
            && &prefix[HDR_HEADER_MAGIC..HDR_HEADER_MAGIC + 4] == b"HdrS"
    }

    pub fn parse(header: &[u8]) -> Result<Self> {
        if header.len() < BZIMAGE_HEADER_BYTES {
            return Err(Error::Image("x86 bzImage shorter than setup header"));
        }
        if !Self::matches_magic(header) {
            return Err(Error::Image("x86 bzImage magic (expected 0xaa55 / HdrS)"));
        }
        let u16_at = |off| u16::from_le_bytes(header[off..off + 2].try_into().unwrap());
        let u32_at = |off| u32::from_le_bytes(header[off..off + 4].try_into().unwrap());

        let version = u16_at(HDR_VERSION);
        if version < 0x020c {
            return Err(Error::Image(
                "x86 bzImage boot protocol >= 2.12 required for 64-bit entry",
            ));
        }
        let xloadflags = u16_at(HDR_XLOADFLAGS);
        if xloadflags & XLF_KERNEL_64 == 0 {
            return Err(Error::Image(
                "x86 bzImage lacks 64-bit entry (XLF_KERNEL_64)",
            ));
        }
        let raw_sects = header[HDR_SETUP_SECTS];
        let setup_sects = if raw_sects == 0 {
            4u64
        } else {
            u64::from(raw_sects)
        };
        let setup_bytes = (setup_sects + 1) * 512;
        let code32_start = u32_at(HDR_CODE32_START);
        let initrd_addr_max = u32_at(HDR_INITRD_ADDR_MAX);
        let kernel_alignment = u32_at(HDR_KERNEL_ALIGNMENT);
        let relocatable_kernel = header[HDR_RELOCATABLE_KERNEL] != 0;
        let init_size = u32_at(HDR_INIT_SIZE);

        Ok(Self {
            setup_bytes,
            version,
            code32_start,
            initrd_addr_max,
            kernel_alignment,
            relocatable_kernel,
            xloadflags,
            init_size,
        })
    }
}

/// Guest physical addresses produced after loading x86-64 kernel, initramfs,
/// `boot_params`, identity page tables, and ACPI tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X86BootLayout {
    pub kernel_load: GuestPhysAddr,
    pub payload_offset: u64,
    pub payload_size: u64,
    pub entry: GuestPhysAddr,
    pub boot_params: GuestPhysAddr,
    pub pml4: GuestPhysAddr,
    pub stack_top: GuestPhysAddr,
    pub initrd: Option<(GuestPhysAddr, u64)>,
}

/// Computes non-overlapping guest physical placement for an x86-64 `bzImage`
/// and optional initramfs.
pub fn plan_layout(
    ram_size: u64,
    header: BzImageHeader,
    kernel_file_size: u64,
    initramfs_size: Option<u64>,
) -> Result<X86BootLayout> {
    if !(MIN_RAM_BYTES..=MAX_LOW_RAM).contains(&ram_size) {
        return Err(Error::Config(
            "x86-64 guest RAM must be between 16 MiB and 3 GiB",
        ));
    }
    let payload_size = kernel_file_size
        .checked_sub(header.setup_bytes)
        .filter(|&size| size > 0x200)
        .ok_or(Error::Image("x86 bzImage has empty protected-mode payload"))?;

    let kernel_load_raw = if header.relocatable_kernel {
        let align = u64::from(header.kernel_alignment).max(HIMEM_START);
        if !align.is_power_of_two() {
            return Err(Error::Image(
                "x86 bzImage kernel_alignment not power of two",
            ));
        }
        (HIMEM_START + align - 1) & !(align - 1)
    } else {
        u64::from(header.code32_start).max(HIMEM_START)
    };
    let kernel_span = payload_size.max(u64::from(header.init_size));
    let kernel_end = kernel_load_raw
        .checked_add(kernel_span)
        .ok_or(Error::Image("x86 kernel span overflow"))?;
    if kernel_end > ram_size {
        return Err(Error::Image("x86 kernel exceeds guest RAM"));
    }

    let initrd = match initramfs_size {
        Some(size) => {
            let max_end = ram_size.min(u64::from(header.initrd_addr_max).saturating_add(1));
            let start = max_end
                .checked_sub(size)
                .ok_or(Error::Image("initramfs size exceeds guest RAM"))?
                & !4095;
            if start < kernel_end {
                return Err(Error::Image("x86 kernel/initramfs overlap"));
            }
            Some((GuestPhysAddr::new(start), size))
        }
        None => None,
    };

    Ok(X86BootLayout {
        kernel_load: GuestPhysAddr::new(kernel_load_raw),
        payload_offset: header.setup_bytes,
        payload_size,
        // Linux 64-bit boot protocol enters at `startup_64 = code32_start + 0x200`.
        entry: GuestPhysAddr::new(kernel_load_raw + 0x200),
        boot_params: BOOT_PARAMS_ADDR,
        pml4: PML4_ADDR,
        stack_top: BOOT_STACK_TOP,
        initrd,
    })
}

/// Builds the 4 KiB `struct boot_params` zero page from the `bzImage` setup header.
pub fn build_boot_params(
    setup_header_page: &[u8],
    ram_size: u64,
    layout: &X86BootLayout,
    acpi_rsdp: GuestPhysAddr,
) -> Result<[u8; 4096]> {
    let mut bp = [0u8; 4096];
    // Copy setup_header starting at 0x1f1 up to the end of the header (`0x202 + jump_offset`).
    let header_end = 0x202usize
        .saturating_add(usize::from(*setup_header_page.get(0x201).unwrap_or(&0)))
        .clamp(BZIMAGE_HEADER_BYTES, setup_header_page.len().min(0x290));
    bp[HDR_SETUP_SECTS..header_end]
        .copy_from_slice(&setup_header_page[HDR_SETUP_SECTS..header_end]);

    bp[HDR_TYPE_OF_LOADER] = 0xff;
    bp[HDR_LOADFLAGS] = (bp[HDR_LOADFLAGS] | LOADED_HIGH | CAN_USE_HEAP) & !(1 << 5);
    bp[HDR_HEAP_END_PTR..HDR_HEAP_END_PTR + 2].copy_from_slice(&0xfe00u16.to_le_bytes());
    bp[HDR_CODE32_START..HDR_CODE32_START + 4]
        .copy_from_slice(&(layout.kernel_load.raw() as u32).to_le_bytes());
    bp[HDR_CMD_LINE_PTR..HDR_CMD_LINE_PTR + 4]
        .copy_from_slice(&(CMDLINE_ADDR.raw() as u32).to_le_bytes());
    if let Some((addr, size)) = layout.initrd {
        bp[HDR_RAMDISK_IMAGE..HDR_RAMDISK_IMAGE + 4]
            .copy_from_slice(&(addr.raw() as u32).to_le_bytes());
        bp[HDR_RAMDISK_SIZE..HDR_RAMDISK_SIZE + 4].copy_from_slice(&(size as u32).to_le_bytes());
    } else {
        bp[HDR_RAMDISK_IMAGE..HDR_RAMDISK_IMAGE + 4].fill(0);
        bp[HDR_RAMDISK_SIZE..HDR_RAMDISK_SIZE + 4].fill(0);
    }
    bp[BP_ACPI_RSDP_ADDR..BP_ACPI_RSDP_ADDR + 8].copy_from_slice(&acpi_rsdp.raw().to_le_bytes());

    let e820: [(u64, u64, u32); 3] = [
        (0, LOW_RAM_END, E820_RAM),
        (LOW_RAM_END, HIMEM_START - LOW_RAM_END, E820_RESERVED),
        (HIMEM_START, ram_size - HIMEM_START, E820_RAM),
    ];
    bp[BP_E820_ENTRIES] = e820.len() as u8;
    for (idx, (addr, size, kind)) in e820.into_iter().enumerate() {
        let off = BP_E820_TABLE + idx * 20;
        bp[off..off + 8].copy_from_slice(&addr.to_le_bytes());
        bp[off + 8..off + 16].copy_from_slice(&size.to_le_bytes());
        bp[off + 16..off + 20].copy_from_slice(&kind.to_le_bytes());
    }
    Ok(bp)
}

/// Writes 64-bit 4-level identity page tables (2 MiB pages covering `0..4 GiB`)
/// at `PML4_ADDR..PML4_ADDR + 6 * 4096`.
pub fn write_identity_page_tables(memory: &impl GuestMemory) -> Result<()> {
    let mut pml4 = [0u8; 4096];
    pml4[0..8].copy_from_slice(&(PDPT_ADDR.raw() | 0x3).to_le_bytes());
    memory.write_slice(PML4_ADDR, &pml4)?;

    let mut pdpt = [0u8; 4096];
    for gb in 0..4u64 {
        let off = (gb as usize) * 8;
        let pd_addr = PD0_ADDR.raw() + gb * 4096;
        pdpt[off..off + 8].copy_from_slice(&(pd_addr | 0x3).to_le_bytes());
    }
    memory.write_slice(PDPT_ADDR, &pdpt)?;

    let mut pd = [0u8; 4096];
    for gb in 0..4u64 {
        for entry in 0..512u64 {
            let gpa = (gb << 30) | (entry << 21);
            let pde = gpa | 0x83; // Present | Writable | 2 MiB Page Size
            let off = (entry as usize) * 8;
            pd[off..off + 8].copy_from_slice(&pde.to_le_bytes());
        }
        memory.write_slice(GuestPhysAddr::new(PD0_ADDR.raw() + gb * 4096), &pd)?;
    }
    memory.publish(PML4_ADDR, 6 * 4096)?;
    Ok(())
}

/// Loads the x86-64 `bzImage`, optional initramfs, `boot_params`, command line,
/// initial 64-bit identity page tables, and ACPI tables into guest RAM.
pub async fn load<B: MemoryBackend>(
    kernel: &WasiFile,
    header_bytes: &[u8],
    initramfs_path: Option<&str>,
    cmdline: &str,
    cpus: u32,
    virtio_slots: &[VirtioSlot],
    memory: &GuestRegion<B>,
) -> Result<X86BootLayout> {
    if cmdline.len() > CMDLINE_MAX_BYTES {
        return Err(Error::Config(
            "x86-64 kernel command line exceeds 4095 bytes",
        ));
    }
    let header = BzImageHeader::parse(header_bytes)?;
    let initramfs = match initramfs_path {
        Some(path) => Some(WasiFile::open(path, false).await?),
        None => None,
    };
    let layout = plan_layout(
        memory.size(),
        header,
        kernel.size(),
        initramfs.as_ref().map(WasiFile::size),
    )?;
    memory.validate_range(
        layout.kernel_load,
        layout.payload_size.max(u64::from(header.init_size)),
    )?;

    info!(
        kernel_bytes = layout.payload_size,
        initramfs_bytes = initramfs.as_ref().map_or(0, WasiFile::size),
        cpus,
        virtio_devices = virtio_slots.len(),
        load_addr = %layout.kernel_load,
        entry = %layout.entry,
        "loading x86-64 guest bzImage and ACPI tables"
    );

    // Stream protected-mode payload from `setup_bytes..file_size` into guest RAM.
    let mut copied = 0u64;
    while copied < layout.payload_size {
        let remaining = (layout.payload_size - copied) as usize;
        let chunk_len = remaining.min(helios_api::hv::TRANSFER_CHUNK_BYTES);
        let bytes = kernel
            .read_range(layout.payload_offset + copied, chunk_len)
            .await?;
        let target = layout
            .kernel_load
            .checked_add(copied)
            .ok_or(Error::Image("x86 kernel load address overflow"))?;
        memory.write_slice(target, &bytes)?;
        copied += chunk_len as u64;
    }
    memory.publish(layout.kernel_load, layout.payload_size)?;

    if let (Some(file), Some((addr, _))) = (initramfs, layout.initrd) {
        file.load_into(memory, addr).await?;
    }

    let mut cmdline_buf = Vec::with_capacity(cmdline.len() + 1);
    cmdline_buf.extend_from_slice(cmdline.as_bytes());
    cmdline_buf.push(0);
    memory.write_slice(CMDLINE_ADDR, &cmdline_buf)?;
    memory.publish(CMDLINE_ADDR, cmdline_buf.len() as u64)?;

    acpi::write_tables(memory, cpus, virtio_slots)?;

    let bp = build_boot_params(header_bytes, memory.size(), &layout, ACPI_RSDP_ADDR)?;
    memory.write_slice(BOOT_PARAMS_ADDR, &bp)?;
    memory.publish(BOOT_PARAMS_ADDR, bp.len() as u64)?;

    write_identity_page_tables(memory)?;
    info!(
        entry = %layout.entry,
        boot_params = %layout.boot_params,
        pml4 = %layout.pml4,
        cpus,
        "x86-64 guest boot images loaded and published"
    );
    Ok(layout)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_bzimage_header(setup_sects: u8, init_size: u32, align: u32) -> [u8; 0x300] {
        let mut h = [0u8; 0x300];
        h[HDR_SETUP_SECTS] = setup_sects;
        h[HDR_BOOT_FLAG..HDR_BOOT_FLAG + 2].copy_from_slice(&[0x55, 0xaa]);
        h[HDR_HEADER_MAGIC..HDR_HEADER_MAGIC + 4].copy_from_slice(b"HdrS");
        h[HDR_VERSION..HDR_VERSION + 2].copy_from_slice(&0x020fu16.to_le_bytes());
        h[HDR_CODE32_START..HDR_CODE32_START + 4].copy_from_slice(&0x0010_0000u32.to_le_bytes());
        h[HDR_INITRD_ADDR_MAX..HDR_INITRD_ADDR_MAX + 4]
            .copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
        h[HDR_KERNEL_ALIGNMENT..HDR_KERNEL_ALIGNMENT + 4].copy_from_slice(&align.to_le_bytes());
        h[HDR_RELOCATABLE_KERNEL] = 1;
        h[HDR_XLOADFLAGS..HDR_XLOADFLAGS + 2].copy_from_slice(&XLF_KERNEL_64.to_le_bytes());
        h[HDR_INIT_SIZE..HDR_INIT_SIZE + 4].copy_from_slice(&init_size.to_le_bytes());
        h
    }

    #[test]
    fn bzimage_header_layout_and_boot_params_validate() {
        let raw = fake_bzimage_header(4, 0x0200_0000, 0x0020_0000);
        assert!(BzImageHeader::matches_magic(&raw));
        let hdr = BzImageHeader::parse(&raw).unwrap();
        assert_eq!(hdr.setup_bytes, 5 * 512);
        assert_eq!(hdr.kernel_alignment, 0x0020_0000);

        let ram = 128 * 1024 * 1024;
        let layout = plan_layout(ram, hdr, 5 * 512 + 0x0080_0000, Some(0x0040_0000)).unwrap();
        assert_eq!(layout.kernel_load, GuestPhysAddr::new(0x0020_0000));
        assert_eq!(layout.entry, GuestPhysAddr::new(0x0020_0200));
        let (rd_addr, rd_size) = layout.initrd.unwrap();
        assert!(rd_addr.is_page_aligned());
        assert_eq!(rd_size, 0x0040_0000);
        assert!(rd_addr.raw() >= 0x0020_0000 + 0x0200_0000);

        let bp = build_boot_params(&raw, ram, &layout, ACPI_RSDP_ADDR).unwrap();
        assert_eq!(bp[HDR_TYPE_OF_LOADER], 0xff);
        assert_eq!(bp[BP_E820_ENTRIES], 3);
        let rsdp = u64::from_le_bytes(
            bp[BP_ACPI_RSDP_ADDR..BP_ACPI_RSDP_ADDR + 8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(rsdp, ACPI_RSDP_ADDR.raw());

        // Reject missing XLF_KERNEL_64 or invalid magic.
        let mut bad = raw;
        bad[HDR_XLOADFLAGS..HDR_XLOADFLAGS + 2].fill(0);
        assert!(BzImageHeader::parse(&bad).is_err());
        assert!(!BzImageHeader::matches_magic(&[0u8; 0x300]));
    }
}
