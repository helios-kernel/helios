//! Wasmtime `custom-virtual-memory` C ABI providers.
//!
//! When the kernel-side wasmtime build is compiled with the
//! `custom-virtual-memory` feature, it expects a set of
//! `extern "C"` symbols that wrap the host's mmap-equivalent
//! primitives. helios-kernel exposes those symbols here and routes
//! every call through a typed `CustomVmHooks` table that the active
//! backend installs at boot via [`install_hooks`].
//!
//! The hooks table is a struct of plain function pointers — no
//! `dyn Trait` (per AGENTS §3) — so call sites compile to a
//! straight indirect call after a single atomic load. The backend
//! creates a `&'static CustomVmHooks` value per the user's
//! "&'static / leak is fine" allowance and installs it once before
//! any guest code triggers the wasmtime allocator.
//!
//! Backends that have not installed hooks abort the kernel with a
//! clear diagnostic the first time wasmtime asks for memory; this is
//! the bare-metal equivalent of "no mmap wired up", and matches
//! AGENTS §3 by failing loudly rather than masking the missing
//! configuration with a fallback path.

use core::ffi::c_int;
use core::ptr;
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
use core::sync::atomic::{AtomicPtr, Ordering};

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, CowImageId, PageFlags, VirtAddr, VirtRange,
};

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
use crate::InstalledAddressSpace;

/// POSIX `ENOMEM` returned through Wasmtime's custom-virtual-memory C ABI.
const ENOMEM: c_int = 12;
/// POSIX `EINVAL` returned through Wasmtime's custom-virtual-memory C ABI.
const EINVAL: c_int = 22;
/// Opaque pointer type wasmtime uses for the COW image handle. The
/// kernel never inspects the inside; bare-metal backends encode a
/// [`CowImageId`] directly as the non-null pointer value.
#[repr(C)]
pub struct WasmtimeMemoryImage {
    _opaque: [u8; 0],
}

/// Function-pointer table installed by the active backend.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub struct CustomVmHooks {
    pub mmap_new: extern "C" fn(size: usize, prot_flags: u32, ret: &mut *mut u8) -> c_int,
    pub mmap_remap: extern "C" fn(addr: *mut u8, size: usize, prot_flags: u32) -> c_int,
    pub munmap: extern "C" fn(ptr: *mut u8, size: usize) -> c_int,
    pub mprotect: extern "C" fn(ptr: *mut u8, size: usize, prot_flags: u32) -> c_int,
    pub page_size: extern "C" fn() -> usize,
    pub memory_image_new: unsafe extern "C" fn(
        ptr: *const u8,
        len: usize,
        ret: &mut *mut WasmtimeMemoryImage,
    ) -> c_int,
    pub memory_image_free: extern "C" fn(image: *mut WasmtimeMemoryImage),
    pub memory_image_map_at:
        extern "C" fn(image: *mut WasmtimeMemoryImage, addr: *mut u8, len: usize) -> c_int,
}

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub type RuntimeMemoryHooks = CustomVmHooks;
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub type RuntimeMemoryImage = WasmtimeMemoryImage;

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
static HOOKS: AtomicPtr<CustomVmHooks> = AtomicPtr::new(ptr::null_mut());

/// Install the active backend's custom-virtual-memory hooks. Must be
/// called once during boot before any guest code reaches the
/// wasmtime allocator. Subsequent calls panic.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub fn install_hooks(hooks: &'static CustomVmHooks) {
    let prev = HOOKS.swap(hooks as *const _ as *mut _, Ordering::AcqRel);
    assert!(
        prev.is_null(),
        "wasmtime custom-virtual-memory hooks installed more than once"
    );
}

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
fn hooks() -> &'static CustomVmHooks {
    let ptr = HOOKS.load(Ordering::Acquire);
    assert!(
        !ptr.is_null(),
        "wasmtime called the custom-virtual-memory ABI before any backend installed hooks"
    );
    // SAFETY: `HOOKS` is only written once by `install_hooks` with a valid
    // `'static` reference, and we verified `ptr` is non-null above.
    unsafe { &*(ptr as *const CustomVmHooks) }
}

fn image_id_to_ptr(id: CowImageId) -> *mut WasmtimeMemoryImage {
    usize::try_from(id.raw()).expect("CowImageId must fit in pointer width")
        as *mut WasmtimeMemoryImage
}

fn ptr_to_image_id(image: *mut WasmtimeMemoryImage) -> Option<CowImageId> {
    CowImageId::new(image as usize as u64)
}

fn cow_error_to_errno(error: AddressSpaceError) -> c_int {
    match error {
        AddressSpaceError::OutOfFrames | AddressSpaceError::PageTableExhausted => ENOMEM,
        _ => EINVAL,
    }
}

/// Creates a copy-on-write memory image backed by `space` from `ptr[..len]`.
///
/// # Safety
///
/// When `len > 0`, `ptr` must be valid for reads of `len` bytes for the
/// duration of this call.
pub unsafe fn memory_image_new_in<A: AddressSpace>(
    space: &A,
    ptr: *const u8,
    len: usize,
    ret: &mut *mut WasmtimeMemoryImage,
) -> c_int {
    if len == 0 {
        *ret = ptr::null_mut();
        return 0;
    }
    if ptr.is_null() {
        return EINVAL;
    }
    // SAFETY: caller guarantees `ptr` is valid for reads of `len` bytes and
    // we checked `len > 0` and `!ptr.is_null()` above.
    let data = unsafe { core::slice::from_raw_parts(ptr, len) };
    match space.create_cow_image(data) {
        Ok(id) => {
            *ret = image_id_to_ptr(id);
            0
        }
        Err(error) => {
            tracing::error!(
                target: "helios_kernel::wasmtime",
                len,
                ?error,
                "failed to create copy-on-write memory image"
            );
            cow_error_to_errno(error)
        }
    }
}

/// Releases the caller handle of a copy-on-write memory image created in
/// `space`.
pub fn memory_image_free_in<A: AddressSpace>(space: &A, image: *mut WasmtimeMemoryImage) {
    let Some(id) = ptr_to_image_id(image) else {
        return;
    };
    if let Err(error) = space.release_cow_image(id) {
        tracing::error!(
            target: "helios_kernel::wasmtime",
            image = id.raw(),
            ?error,
            "failed to release copy-on-write memory image"
        );
    }
}

/// Maps a copy-on-write memory image privately at `[addr, addr + len)` in
/// `space`.
pub fn memory_image_map_at_in<A: AddressSpace>(
    space: &A,
    image: *mut WasmtimeMemoryImage,
    addr: *mut u8,
    len: usize,
) -> c_int {
    if len == 0 {
        return 0;
    }
    let Some(id) = ptr_to_image_id(image) else {
        return EINVAL;
    };
    let range = VirtRange::new(VirtAddr::new(addr as usize), len);
    match space.map_cow_image(range, id, PageFlags::READ | PageFlags::WRITE) {
        Ok(()) => 0,
        Err(error) => {
            tracing::error!(
                target: "helios_kernel::wasmtime",
                image = id.raw(),
                addr = addr as usize,
                len,
                ?error,
                "failed to map copy-on-write memory image"
            );
            cow_error_to_errno(error)
        }
    }
}

/// `memory_image_new` hook backed by `A`'s installed [`AddressSpace`].
///
/// # Safety
///
/// `ptr` must be valid for reads of `len` bytes for the duration of this call.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub unsafe extern "C" fn address_space_memory_image_new<A: InstalledAddressSpace>(
    ptr: *const u8,
    len: usize,
    ret: &mut *mut WasmtimeMemoryImage,
) -> c_int {
    // SAFETY: Caller upholds Wasmtime's `wasmtime_memory_image_new` ABI
    // contract that `ptr` is valid for reads of `len` bytes.
    unsafe { memory_image_new_in(A::installed(), ptr, len, ret) }
}

/// `memory_image_free` hook backed by `A`'s installed [`AddressSpace`].
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub extern "C" fn address_space_memory_image_free<A: InstalledAddressSpace>(
    image: *mut WasmtimeMemoryImage,
) {
    memory_image_free_in(A::installed(), image);
}

/// `memory_image_map_at` hook backed by `A`'s installed [`AddressSpace`].
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub extern "C" fn address_space_memory_image_map_at<A: InstalledAddressSpace>(
    image: *mut WasmtimeMemoryImage,
    addr: *mut u8,
    len: usize,
) -> c_int {
    memory_image_map_at_in(A::installed(), image, addr, len)
}

/// Default `page_size` hook: 4 KiB on every backend helios currently
/// supports.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub extern "C" fn default_page_size() -> usize {
    PhysFrame::SIZE
}

/// `prot_flags` bits, matching the runtime's `WASMTIME_PROT_*` constants.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
const PROT_READ: u32 = 1 << 0;
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
const PROT_WRITE: u32 = 1 << 1;
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
const PROT_EXEC: u32 = 1 << 2;

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
fn prot_to_flags(prot: u32) -> PageFlags {
    let mut flags = PageFlags::empty();
    if prot & PROT_READ != 0 {
        flags |= PageFlags::READ;
    }
    if prot & PROT_WRITE != 0 {
        flags |= PageFlags::WRITE;
    }
    if prot & PROT_EXEC != 0 {
        flags |= PageFlags::EXECUTE;
    }
    flags
}

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
fn round_up_to_page(size: usize) -> Option<usize> {
    size.checked_next_multiple_of(PhysFrame::SIZE)
}

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
extern "C" fn address_space_mmap_new<S: InstalledAddressSpace>(
    size: usize,
    prot_flags: u32,
    ret: &mut *mut u8,
) -> c_int {
    let Some(size) = round_up_to_page(size) else {
        tracing::error!(size, prot_flags, "mmap_new size overflow");
        return ENOMEM;
    };
    let address_space = S::installed();
    let range = match address_space.reserve(size) {
        Ok(range) => range,
        Err(error) => {
            tracing::error!(size, prot_flags, ?error, "mmap_new reserve failed");
            return ENOMEM;
        }
    };
    if prot_flags != 0 {
        let flags = prot_to_flags(prot_flags);
        if let Err(error) = address_space.commit(range, flags) {
            tracing::error!(size, prot_flags, ?error, "mmap_new commit failed");
            let _ = address_space.release(range);
            return ENOMEM;
        }
    }
    *ret = range.start.raw() as *mut u8;
    tracing::trace!(size, prot_flags, addr = range.start.raw(), "mmap_new ok");
    0
}

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
extern "C" fn address_space_mmap_remap<S: InstalledAddressSpace>(
    addr: *mut u8,
    size: usize,
    prot_flags: u32,
) -> c_int {
    // The runtime's `mmap_remap` rebinds an existing mapping to fresh
    // anonymous-zero pages with `prot_flags`. An `AddressSpace` cannot swap
    // to brand-new frames in a single transaction, so the sequence is
    // decommit -> commit: decommit returns the old frames to the user-memory
    // pool, commit takes fresh zeroed ones and maps them over the same range.
    // The uncommitted window is invisible to the runtime, which only remaps a
    // slot between instances with no thread touching it.
    let Some(size) = round_up_to_page(size) else {
        tracing::error!(addr = addr as usize, size, "mmap_remap size overflow");
        return EINVAL;
    };
    let address_space = S::installed();
    let range = VirtRange::new(VirtAddr::new(addr as usize), size);
    if let Err(error) = address_space.decommit_committed_subranges(range) {
        tracing::error!(
            addr = addr as usize,
            size,
            ?error,
            "mmap_remap decommit failed"
        );
        return EINVAL;
    }
    if prot_flags != 0 {
        let flags = prot_to_flags(prot_flags);
        let result = if !flags.contains(PageFlags::EXECUTE) {
            address_space.ensure_demand_zero_subranges(range, flags)
        } else {
            address_space.commit(range, flags)
        };
        if let Err(error) = result {
            tracing::error!(
                addr = addr as usize,
                size,
                prot_flags,
                ?error,
                "mmap_remap commit failed"
            );
            return ENOMEM;
        }
    }
    0
}

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
extern "C" fn address_space_munmap<S: InstalledAddressSpace>(ptr: *mut u8, size: usize) -> c_int {
    let Some(size) = round_up_to_page(size) else {
        tracing::error!(addr = ptr as usize, size, "munmap size overflow");
        return EINVAL;
    };
    let address_space = S::installed();
    let range = VirtRange::new(VirtAddr::new(ptr as usize), size);
    match address_space.release(range) {
        Ok(()) => {
            tracing::trace!(addr = ptr as usize, size, "munmap ok");
            0
        }
        Err(error) => {
            tracing::error!(addr = ptr as usize, size, ?error, "munmap failed");
            EINVAL
        }
    }
}

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
extern "C" fn address_space_mprotect<S: InstalledAddressSpace>(
    ptr: *mut u8,
    size: usize,
    prot_flags: u32,
) -> c_int {
    let Some(size) = round_up_to_page(size) else {
        tracing::error!(addr = ptr as usize, size, "mprotect size overflow");
        return EINVAL;
    };
    let address_space = S::installed();
    let range = VirtRange::new(VirtAddr::new(ptr as usize), size);
    if prot_flags == 0 {
        return match address_space.decommit_committed_subranges(range) {
            Ok(()) => 0,
            Err(error) => {
                tracing::error!(
                    addr = ptr as usize,
                    size,
                    ?error,
                    "mprotect(prot=0) decommit failed"
                );
                EINVAL
            }
        };
    }
    let flags = prot_to_flags(prot_flags);
    let result = if !flags.contains(PageFlags::EXECUTE) {
        address_space.ensure_demand_zero_subranges(range, flags)
    } else {
        address_space.ensure_accessible_subranges(range, flags)
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            tracing::error!(
                addr = ptr as usize,
                size,
                prot_flags,
                ?error,
                "mprotect failed"
            );
            EINVAL
        }
    }
}

/// Builds the custom-virtual-memory hook table for an installed address
/// space `S`.
///
/// Address-space mutations and copy-on-write memory images route through
/// `S::installed()`.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub const fn runtime_memory_hooks<S: InstalledAddressSpace>() -> RuntimeMemoryHooks {
    RuntimeMemoryHooks {
        mmap_new: address_space_mmap_new::<S>,
        mmap_remap: address_space_mmap_remap::<S>,
        munmap: address_space_munmap::<S>,
        mprotect: address_space_mprotect::<S>,
        page_size: default_page_size,
        memory_image_new: address_space_memory_image_new::<S>,
        memory_image_free: address_space_memory_image_free::<S>,
        memory_image_map_at: address_space_memory_image_map_at::<S>,
    }
}

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
const _: () = {
    // Pin the C ABI so a runtime ABI revision that changes the
    // `RuntimeMemoryImage` opaque ptr type fails the build instead of
    // mismatching at link time.
    let _: unsafe extern "C" fn(*const u8, usize, &mut *mut RuntimeMemoryImage) -> c_int =
        wasmtime_memory_image_new;
};

/// Make a just-written code range executable.
///
/// The runtime allocates compiled code through [`wasmtime_mmap_new`] with
/// read/write protection and then hands the text range to the platform's
/// `Cpu::publish_executable` instead of changing the protection itself, so
/// flipping the range to read/execute is the backend's job. Every backend
/// does it the same way — through its own `mprotect` hook — so the walk lives
/// here rather than once per architecture; what stays architecture-specific
/// is the cache and pipeline maintenance the backend does around this call.
///
/// # Panics
///
/// The range must start on a page boundary (the runtime guarantees this for
/// the text section, see `CustomCodeMemory::required_alignment`), and the
/// backend must be able to protect it. A backend that cannot is misconfigured
/// and there is no correct weaker permission to fall back to.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub fn publish_code_memory(ptr: *const u8, len: usize) {
    protect_code_memory(ptr, len, PROT_READ | PROT_EXEC, "publish");
}

/// Return a published code range to read/write so it can be edited again.
///
/// The inverse of [`publish_code_memory`]; the runtime calls it through
/// `Cpu::unpublish_executable` before patching code in place.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
pub fn unpublish_code_memory(ptr: *const u8, len: usize) {
    protect_code_memory(ptr, len, PROT_READ | PROT_WRITE, "unpublish");
}

#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
fn protect_code_memory(ptr: *const u8, len: usize, prot_flags: u32, operation: &str) {
    if len == 0 {
        return;
    }
    let page_size = (hooks().page_size)();
    let start = ptr as usize;
    assert!(
        start.is_multiple_of(page_size),
        "code-memory range start {start:#x} is not page-aligned"
    );
    // The runtime asks for the text section's exact byte length, which the
    // linker does not pad to a page. Protection is a whole-page operation, so
    // the tail page is included; the runtime has finished writing the range
    // before it publishes, and everything past the text section in the same
    // page is read-only data either way.
    let len = len
        .checked_next_multiple_of(page_size)
        .unwrap_or_else(|| panic!("code-memory range length {len:#x} overflows a page boundary"));
    let result = (hooks().mprotect)(ptr.cast_mut(), len, prot_flags);
    assert!(
        result == 0,
        "code-memory {operation} of {len:#x} bytes at {start:#x} failed: errno={result}"
    );
}

/// Allocates a new virtual-memory mapping of `size` bytes with `prot_flags`.
///
/// # Safety
///
/// Must be called through Wasmtime's custom-virtual-memory C ABI after
/// [`install_hooks`], with `ret` pointing to writable storage for `*mut u8`.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn wasmtime_mmap_new(size: usize, prot_flags: u32, ret: &mut *mut u8) -> c_int {
    (hooks().mmap_new)(size, prot_flags, ret)
}

/// Remaps or changes permissions on an existing mapping at `addr`.
///
/// # Safety
///
/// `addr` and `size` must describe a live mapping previously returned by
/// [`wasmtime_mmap_new`] after [`install_hooks`].
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn wasmtime_mmap_remap(addr: *mut u8, size: usize, prot_flags: u32) -> c_int {
    (hooks().mmap_remap)(addr, size, prot_flags)
}

/// Unmaps a previously allocated mapping at `ptr`.
///
/// # Safety
///
/// `ptr` and `size` must describe a live mapping previously returned by
/// [`wasmtime_mmap_new`] with no remaining references to it.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn wasmtime_munmap(ptr: *mut u8, size: usize) -> c_int {
    (hooks().munmap)(ptr, size)
}

/// Updates page protections on `size` bytes starting at `ptr`.
///
/// # Safety
///
/// `ptr` and `size` must describe a live, page-aligned mapping created by
/// [`wasmtime_mmap_new`].
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn wasmtime_mprotect(ptr: *mut u8, size: usize, prot_flags: u32) -> c_int {
    (hooks().mprotect)(ptr, size, prot_flags)
}

/// Returns the platform page size in bytes.
///
/// # Safety
///
/// Must be called after [`install_hooks`].
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn wasmtime_page_size() -> usize {
    (hooks().page_size)()
}

/// Creates a copy-on-write memory image from `ptr[..len]`.
///
/// # Safety
///
/// `ptr` must be valid for reads of `len` bytes, and `ret` must be writable.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn wasmtime_memory_image_new(
    ptr: *const u8,
    len: usize,
    ret: &mut *mut WasmtimeMemoryImage,
) -> c_int {
    // SAFETY: Caller guarantees `ptr` is valid for reads of `len` bytes.
    unsafe { (hooks().memory_image_new)(ptr, len, ret) }
}

/// Frees a memory image created by [`wasmtime_memory_image_new`].
///
/// # Safety
///
/// `image` must be null or a valid image pointer returned by
/// [`wasmtime_memory_image_new`] that is no longer mapped or used.
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn wasmtime_memory_image_free(image: *mut WasmtimeMemoryImage) {
    (hooks().memory_image_free)(image)
}

/// Maps a memory image into `[addr, addr + len)`.
///
/// # Safety
///
/// `image` must be a live image created by [`wasmtime_memory_image_new`], and
/// `[addr, addr + len)` must lie within a live mapping from
/// [`wasmtime_mmap_new`].
#[cfg(all(target_os = "none", feature = "wasmtime-bare-metal"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn wasmtime_memory_image_map_at(
    image: *mut WasmtimeMemoryImage,
    addr: *mut u8,
    len: usize,
) -> c_int {
    (hooks().memory_image_map_at)(image, addr, len)
}
