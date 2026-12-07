//! Hosted virtual address space backed by `mmap`/`mprotect`.
//!
//! On the hosted backend, "physical" frames and virtual addresses share
//! the host process's address space. Each call to
//! [`AddressSpace::reserve`] runs `mmap(NULL, ..., PROT_NONE,
//! MAP_PRIVATE | MAP_ANONYMOUS)` and lets the host kernel pick the
//! virtual address. `commit`/`decommit`/`protect` translate to
//! `mprotect`. Decommit additionally calls `madvise` so the host kernel
//! actually returns the pages to its free pool — without that, RSS
//! grows monotonically across kill/respawn cycles, which would defeat
//! the OOM killer's purpose.
//!
//! The hal contract is 4 KiB-granular while the host page size may be
//! larger (16 KiB on Apple Silicon macOS, 64 KiB on some arm64 Linux
//! kernels). Bookkeeping stays hal-granular in [`ReservationTracker`];
//! hardware protection is applied per *host* page as the union of the
//! flags of every committed hal region overlapping that page, and
//! `madvise` reclaim only happens once a host page has no committed
//! region left. `translate` always answers from the hal-granular
//! bookkeeping.
//!
//! The reservation tracker lives in a `Mutex`; the mutex is held only
//! across bookkeeping and the libc syscall, never across an `await`,
//! so it does not violate AGENTS §4 even though the embedding kernel
//! runs an async executor.

use std::cell::UnsafeCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once, OnceLock, Weak};

use helios_hal::cpu::current_processor;
use helios_hal::device::{DeviceRegion, DmaPlacement};
use helios_hal::iommu::PhysicalRange;
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{
    AddressSpace, AddressSpaceError, CowImageId, DetachedPage, PageAge, PageFlags, PutBackError,
    SwapToken, Translation, VirtAddr, VirtRange,
};
use helios_hal::{align_down, align_up};
use helios_kernel::{
    CommittedRegion, CowImageTable, MemoryOwner, ReservationLookup, ReservationTracker,
    SwapLeafFormat, SwapSpace, WriteFaultAction, allocate_user_frame_uninit_on,
    current_user_memory_owner, deallocate_user_frame_on, validate_range,
};

const PAGE_SIZE: usize = PhysFrame::SIZE;

/// One run [`AddressSpace::allocate_run`] took: host memory that can
/// appear at a second address, because it is shared and file-backed.
struct HostedRun {
    /// Where the backend's own view of the run lives, which is what a
    /// hosted "physical address" is.
    base: usize,
    /// Bytes the run was asked for.
    bytes: usize,
    /// Bytes mapped, which is `bytes` up to the host page.
    mapped_bytes: usize,
    /// The unlinked temporary file the run's pages live in. A
    /// substitution maps this file at the span it shows the run at.
    descriptor: i32,
    /// Who the run is charged to.
    owner: MemoryOwner,
}

/// Non-zero token identifying the calling OS thread, safe to read from
/// synchronous signal context.
fn current_thread_token() -> usize {
    // SAFETY: `pthread_self` takes no arguments and is async-signal-safe.
    let self_id = unsafe { libc::pthread_self() } as usize;
    self_id | 1
}

/// Mutex that records which OS thread holds it so the synchronous CoW
/// signal handler can detect self-reentrancy and decline to deadlock if a
/// genuine fault ever occurs while this lock is held.
struct OwnerTrackedMutex<T> {
    owner: AtomicUsize,
    inner: Mutex<T>,
}

impl<T> OwnerTrackedMutex<T> {
    fn new(value: T) -> Self {
        Self {
            owner: AtomicUsize::new(0),
            inner: Mutex::new(value),
        }
    }

    fn lock(&self) -> OwnerTrackedGuard<'_, T> {
        let guard = self.inner.lock().unwrap();
        self.owner.store(current_thread_token(), Ordering::Release);
        OwnerTrackedGuard {
            owner: &self.owner,
            guard,
        }
    }

    fn is_held_by_current_thread(&self) -> bool {
        self.owner.load(Ordering::Acquire) == current_thread_token()
    }
}

struct OwnerTrackedGuard<'a, T> {
    owner: &'a AtomicUsize,
    guard: MutexGuard<'a, T>,
}

impl<T> Deref for OwnerTrackedGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> DerefMut for OwnerTrackedGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T> Drop for OwnerTrackedGuard<'_, T> {
    fn drop(&mut self) {
        self.owner.store(0, Ordering::Release);
    }
}

/// Host backing for one reference-counted copy-on-write image.
struct HostedCowImageBacking {
    /// Canonical read-only host mapping of the image bytes (`mapped_bytes`
    /// long). Each 4 KiB page `i` has "physical" address `base + i * PAGE_SIZE`
    /// stored in [`CowImageTable`].
    base: usize,
    /// Bytes mapped in the canonical view (`align_up(data.len(), host_page)`).
    mapped_bytes: usize,
    /// Unlinked temporary file backing the image so host-page-aligned CoW
    /// mappings share physical pages via `MAP_PRIVATE`.
    descriptor: i32,
}

struct HostedVmmState {
    reservations: ReservationTracker,
    cow_images: CowImageTable,
    /// Host backing keyed by `frames[0].phys_addr()` (the image's canonical
    /// base address stored in `cow_images`).
    cow_backing: BTreeMap<usize, HostedCowImageBacking>,
    /// Unbroken CoW 4 KiB virtual pages mapped to their shared image frame
    /// address (`backing.base + page_index * PAGE_SIZE`).
    cow_pages: BTreeMap<VirtAddr, PhysFrame>,
}

impl HostedVmmState {
    fn new() -> Self {
        Self {
            reservations: ReservationTracker::new(),
            cow_images: CowImageTable::new(),
            cow_backing: BTreeMap::new(),
            cow_pages: BTreeMap::new(),
        }
    }

    fn take_retired_cow_backings(
        &mut self,
        batches: Vec<Box<[PhysFrame]>>,
    ) -> Vec<HostedCowImageBacking> {
        let mut retired = Vec::with_capacity(batches.len());
        for frames in batches {
            let base = frames[0].phys_addr();
            let backing = self
                .cow_backing
                .remove(&base)
                .expect("every live CowImageTable entry has a HostedCowImageBacking");
            retired.push(backing);
        }
        retired
    }

    fn remove_cow_pages_in(&mut self, virt: VirtRange) {
        let start = virt.start;
        let end = virt.end();
        let keys: Vec<VirtAddr> = self
            .cow_pages
            .range(start..end)
            .map(|(&addr, _)| addr)
            .collect();
        for key in keys {
            self.cow_pages.remove(&key);
        }
    }
}

fn free_cow_backings(backings: Vec<HostedCowImageBacking>) {
    for backing in backings {
        // SAFETY: `backing.base` and `backing.mapped_bytes` belong exclusively
        // to this retired image, whose handle and mappings are all gone.
        unsafe { libc::munmap(backing.base as *mut _, backing.mapped_bytes) };
        // SAFETY: `backing.descriptor` belongs exclusively to this retired
        // image and cannot be closed twice.
        unsafe { libc::close(backing.descriptor) };
    }
}

/// Process-wide registry of [`HostedAddressSpace`] instances that have mapped
/// at least one copy-on-write image, queried by the synchronous write-fault
/// signal handler.
///
/// Lock order across the module is strictly:
/// `COW_REGISTRY` -> `HostedAddressSpaceInner::state` ->
/// `HostedAddressSpaceInner::cow_file_host_pages` (and `runs` is never acquired
/// before `COW_REGISTRY` or `state`).
struct CowRegistry {
    spaces: OwnerTrackedMutex<Vec<Weak<HostedAddressSpaceInner>>>,
}

impl CowRegistry {
    fn global() -> &'static Self {
        static REGISTRY: OnceLock<CowRegistry> = OnceLock::new();
        REGISTRY.get_or_init(|| Self {
            spaces: OwnerTrackedMutex::new(Vec::new()),
        })
    }

    fn register(&self, inner: &Arc<HostedAddressSpaceInner>) {
        ensure_cow_signal_handler();
        let mut spaces = self.spaces.lock();
        spaces.retain(|entry| entry.strong_count() > 0);
        if !spaces
            .iter()
            .any(|entry| entry.ptr_eq(&Arc::downgrade(inner)))
        {
            spaces.push(Arc::downgrade(inner));
        }
    }

    fn unregister(&self, inner: &Arc<HostedAddressSpaceInner>) {
        let target = Arc::downgrade(inner);
        let mut spaces = self.spaces.lock();
        spaces.retain(|entry| entry.strong_count() > 0 && !entry.ptr_eq(&target));
    }

    fn resolve_signal_fault(&self, addr: VirtAddr) -> bool {
        if self.spaces.is_held_by_current_thread() {
            return false;
        }
        let spaces = self.spaces.lock();
        for weak in spaces.iter() {
            let Some(inner) = weak.upgrade() else {
                continue;
            };
            if inner.state.is_held_by_current_thread() {
                continue;
            }
            if matches!(inner.resolve_cow_fault_inner(addr), Ok(true)) {
                return true;
            }
        }
        false
    }
}

struct SavedSigAction {
    installed: AtomicBool,
    action: UnsafeCell<libc::sigaction>,
}

// SAFETY: `action` is written once before `installed` is published with
// `Ordering::Release`, and only read after observing `installed` with
// `Ordering::Acquire`.
unsafe impl Sync for SavedSigAction {}

impl SavedSigAction {
    const fn new() -> Self {
        // SAFETY: `libc::sigaction` is a plain C struct for which all-zero is
        // valid before initialization.
        let zeroed = unsafe { core::mem::zeroed() };
        Self {
            installed: AtomicBool::new(false),
            action: UnsafeCell::new(zeroed),
        }
    }

    fn install(&self, signal: libc::c_int) {
        // SAFETY: zero-initializing plain C `sigaction` structs.
        let mut new_action: libc::sigaction = unsafe { core::mem::zeroed() };
        // SAFETY: zero-initializing plain C `sigaction` structs.
        let mut old_action: libc::sigaction = unsafe { core::mem::zeroed() };
        new_action.sa_sigaction = cow_signal_handler as *const () as usize;
        // Run on the faulting thread's normal stack rather than `SA_ONSTACK`:
        // Rust's libstd installs an 8 KiB (`SIGSTKSZ`) alternate signal stack
        // per thread, which on x86-64 hosts with large XSAVE state (AVX-512)
        // leaves < 5 KiB after the kernel `rt_sigframe` — too small for
        // unoptimized debug frames inside `resolve_cow_fault_inner`, causing an
        // altstack guard-page overflow while `SIGSEGV` is masked.
        new_action.sa_flags = libc::SA_SIGINFO;
        // SAFETY: `sa_mask` is a valid `sigset_t` inside `new_action`.
        unsafe { libc::sigemptyset(&mut new_action.sa_mask) };
        // SAFETY: `cow_signal_handler` matches the `SA_SIGINFO` signature and
        // `old_action` is valid writable storage for the previous handler.
        let rc = unsafe { libc::sigaction(signal, &new_action, &mut old_action) };
        assert_eq!(rc, 0, "sigaction failed for signal {signal}");
        // SAFETY: called once inside `Once::call_once` before `installed` is
        // published.
        unsafe { *self.action.get() = old_action };
        self.installed.store(true, Ordering::Release);
    }

    fn chain(&self, signal: libc::c_int, info: *mut libc::siginfo_t, ucontext: *mut libc::c_void) {
        if !self.installed.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: `installed` Acquire synchronizes with the one-time Release
        // store after writing `action`.
        let previous = unsafe { *self.action.get() };
        let handler = previous.sa_sigaction;
        if handler == libc::SIG_IGN {
            return;
        }
        if handler == libc::SIG_DFL || handler == 0 {
            // Restore default action and return so the faulting instruction
            // re-executes and delivers the original signal with its exact PC.
            // SAFETY: `previous` is the valid `SIG_DFL` `sigaction` saved at
            // installation time.
            unsafe { libc::sigaction(signal, &previous, ptr::null_mut()) };
            return;
        }
        if (previous.sa_flags & libc::SA_SIGINFO) != 0 {
            // SAFETY: `previous.sa_flags` has `SA_SIGINFO`, so `sa_sigaction`
            // holds a valid 3-argument POSIX signal handler pointer.
            let func: unsafe extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) =
                unsafe { core::mem::transmute(handler) };
            // SAFETY: forwarding the exact signal arguments received from the OS.
            unsafe { func(signal, info, ucontext) };
        } else {
            // SAFETY: `SA_SIGINFO` is clear and `handler` is neither `SIG_DFL`
            // nor `SIG_IGN`, so it holds a valid 1-argument signal handler.
            let func: unsafe extern "C" fn(libc::c_int) = unsafe { core::mem::transmute(handler) };
            // SAFETY: forwarding the exact signal number received from the OS.
            unsafe { func(signal) };
        }
    }
}

static PREV_SIGSEGV: SavedSigAction = SavedSigAction::new();
#[cfg(target_os = "macos")]
static PREV_SIGBUS: SavedSigAction = SavedSigAction::new();

fn ensure_cow_signal_handler() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        PREV_SIGSEGV.install(libc::SIGSEGV);
        #[cfg(target_os = "macos")]
        PREV_SIGBUS.install(libc::SIGBUS);
    });
}

/// Linux UAPI `SEGV_ACCERR` (`include/uapi/asm-generic/siginfo.h`): invalid
/// permissions for a mapped object (e.g. a store to a `PROT_READ` CoW page).
#[cfg(target_os = "linux")]
const SEGV_ACCERR: libc::c_int = 2;

/// Extracts the faulting address when the host signal represents a synchronous
/// data-write protection fault; returns `None` for reads, instruction fetches,
/// or non-access faults so they chain directly to the previous handler.
fn write_fault_address(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    ucontext: *mut libc::c_void,
) -> Option<VirtAddr> {
    if info.is_null() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        if signal != libc::SIGSEGV {
            return None;
        }
        // SAFETY: `info` was checked non-null and was supplied by the OS
        // signal delivery path.
        let si_code = unsafe { (*info).si_code };
        if si_code != SEGV_ACCERR {
            return None;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if signal != libc::SIGBUS && signal != libc::SIGSEGV {
            return None;
        }
    }
    // SAFETY: `info` was checked non-null and was supplied by the OS.
    let info_ref = unsafe { &*info };
    // SAFETY: `si_addr` is valid to read on a `SIGSEGV`/`SIGBUS` `siginfo_t`.
    let fault_addr = unsafe { info_ref.si_addr() } as usize;
    if fault_addr == 0 {
        return None;
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if !ucontext.is_null() {
        // SAFETY: `ucontext` is a valid `libc::ucontext_t` supplied by the
        // Linux kernel to an `SA_SIGINFO` handler.
        let uc = unsafe { &*(ucontext as *const libc::ucontext_t) };
        // Intel SDM Vol. 3A §4.7 page-fault error code: bit 1 = W/R (write),
        // bit 4 = I/D (instruction fetch).
        let err = uc.uc_mcontext.gregs[libc::REG_ERR as usize] as u64;
        if (err & 0x2) == 0 || (err & 0x10) != 0 {
            return None;
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if !ucontext.is_null() {
        // SAFETY: `ucontext` is a valid `libc::ucontext_t` supplied by macOS.
        let uc = unsafe { &*(ucontext as *const libc::ucontext_t) };
        if !uc.uc_mcontext.is_null() {
            // SAFETY: `uc_mcontext` was checked non-null.
            let esr = unsafe { (*uc.uc_mcontext).__es.__esr };
            let ec = (esr >> 26) & 0x3f;
            let wnr = (esr >> 6) & 1;
            if (ec != 0x24 && ec != 0x25) || wnr == 0 {
                return None;
            }
        }
    }

    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    )))]
    let _ = ucontext;

    Some(VirtAddr::new(fault_addr))
}

unsafe extern "C" fn cow_signal_handler(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    ucontext: *mut libc::c_void,
) {
    if let Some(addr) = write_fault_address(signal, info, ucontext)
        && CowRegistry::global().resolve_signal_fault(addr)
    {
        return;
    }
    #[cfg(target_os = "macos")]
    if signal == libc::SIGBUS {
        PREV_SIGBUS.chain(signal, info, ucontext);
        return;
    }
    PREV_SIGSEGV.chain(signal, info, ucontext);
}

struct HostedAddressSpaceInner {
    state: OwnerTrackedMutex<HostedVmmState>,
    /// Host-page-aligned virtual addresses whose current OS VMA is a
    /// `MAP_PRIVATE` file mapping from a CoW image rather than anonymous
    /// memory. Lock order: always acquired inside or after `state`, never
    /// before it.
    cow_file_host_pages: Mutex<BTreeSet<VirtAddr>>,
    /// Runs taken and not yet freed. Lock order is `state` then `runs`;
    /// nothing takes `runs` and then `state`.
    runs: Mutex<Vec<HostedRun>>,
    host_page: usize,
    /// The part of swapping a page that is not host protection: the
    /// order of a swap-out, the frame, the bookkeeping rollback, the
    /// orphan queue and the ageing walk. This backend supplies the leaf
    /// through [`SwapLeafFormat`].
    swap: SwapSpace,
    /// The processor commits are attributed to. The hosted backend runs
    /// the kernel on one processor, so there is one.
    processor: helios_hal::cpu::ProcessorId,
    /// Whether this address space has been registered in [`CowRegistry`].
    cow_registered: AtomicBool,
}

impl Drop for HostedAddressSpaceInner {
    fn drop(&mut self) {
        let state = self.state.inner.get_mut().unwrap();
        let backings: Vec<HostedCowImageBacking> = core::mem::take(&mut state.cow_backing)
            .into_values()
            .collect();
        free_cow_backings(backings);
    }
}

pub struct HostedAddressSpace {
    inner: Arc<HostedAddressSpaceInner>,
}

impl Drop for HostedAddressSpace {
    fn drop(&mut self) {
        if self.inner.cow_registered.load(Ordering::Acquire) {
            CowRegistry::global().unregister(&self.inner);
        }
    }
}

impl HostedAddressSpace {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(HostedAddressSpaceInner {
                state: OwnerTrackedMutex::new(HostedVmmState::new()),
                cow_file_host_pages: Mutex::new(BTreeSet::new()),
                runs: Mutex::new(Vec::new()),
                host_page: host_page_size(),
                swap: SwapSpace::new(),
                processor: helios_hal::cpu::ProcessorId::new(0),
                cow_registered: AtomicBool::new(false),
            }),
        }
    }

    fn ensure_cow_registered(&self) {
        if !self.inner.cow_registered.load(Ordering::Acquire) {
            CowRegistry::global().register(&self.inner);
            self.inner.cow_registered.store(true, Ordering::Release);
        }
    }

    /// Classifies a write fault on `addr` against the current reservation and
    /// copy-on-write state, matching bare-metal `classify_write_fault`.
    pub fn classify_write_fault(&self, addr: VirtAddr) -> WriteFaultAction {
        let page_va = addr.page_floor();
        let state = self.inner.state.lock();
        match state.reservations.lookup(page_va) {
            ReservationLookup::Committed(region) if !region.substituted => {
                if region.cow_image.is_some() {
                    if region.flags.contains(PageFlags::WRITE) {
                        WriteFaultAction::CopyOnWrite
                    } else {
                        WriteFaultAction::Unhandled
                    }
                } else if region.flags.contains(PageFlags::WRITE) {
                    WriteFaultAction::StaleTlb
                } else {
                    WriteFaultAction::Unhandled
                }
            }
            _ => WriteFaultAction::Unhandled,
        }
    }

    #[cfg(test)]
    pub(crate) fn live_cow_image_count(&self) -> usize {
        self.inner.state.lock().cow_images.live_image_count()
    }

    #[cfg(test)]
    pub(crate) fn retained_cow_image_count(&self) -> usize {
        self.inner.state.lock().cow_images.retained_image_count()
    }

    /// Show `descriptor` at `offset` over `virt`, replacing the pages
    /// there in one `MAP_FIXED` mapping, then mark the range substituted.
    ///
    /// The reservation lock is held from the check that every page of
    /// `virt` is committed or swapped out, and none substituted, to the
    /// bookkeeping. The host replaces the old pages atomically, so no
    /// thread ever finds the range unmapped, and there is no other
    /// processor to shoot down: the host's `mmap` has published the
    /// change to every thread by the time it returns.
    fn substitute_shared(
        &self,
        virt: VirtRange,
        descriptor: i32,
        offset: libc::off_t,
        flags: PageFlags,
        refused: AddressSpaceError,
    ) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        self.inner.require_host_aligned(virt)?;
        let retired = {
            let mut state = self.inner.state.lock();
            state.reservations.check_substitutable(virt)?;
            // SAFETY: `virt` is a committed or swapped-out range of a
            // reservation this address space made, so the fixed mapping
            // replaces pages that are ours to replace.
            let mapped = unsafe {
                libc::mmap(
                    virt.start.raw() as *mut _,
                    virt.byte_len,
                    page_flags_to_prot(flags),
                    libc::MAP_FIXED | libc::MAP_SHARED,
                    descriptor,
                    offset,
                )
            };
            if mapped == libc::MAP_FAILED {
                return Err(refused);
            }
            // A swapped-out page of the range was replaced with the rest, and
            // its swap extent is no longer wanted; any displaced CoW pages drop
            // their image references after the mapping was replaced.
            let substituted = state.reservations.record_substitute(virt)?;
            state.remove_cow_pages_in(virt);
            self.inner.remove_cow_file_host_pages_in(virt);
            self.inner.swap.discard(self, substituted.swapped);
            let batches = state
                .cow_images
                .release_mapped_pages(&substituted.cow_pages);
            state.take_retired_cow_backings(batches)
        };
        free_cow_backings(retired);
        Ok(())
    }
}

impl HostedAddressSpaceInner {
    /// Whether `virt` starts and ends on host pages: the unit a
    /// substitution changes a mapping at.
    fn require_host_aligned(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        if virt.start.raw().is_multiple_of(self.host_page)
            && virt.byte_len.is_multiple_of(self.host_page)
        {
            Ok(())
        } else {
            Err(AddressSpaceError::Misaligned)
        }
    }

    fn remove_cow_file_host_pages_in(&self, virt: VirtRange) {
        let start = VirtAddr::new(align_down(virt.start.raw(), self.host_page));
        let end = VirtAddr::new(align_up(virt.end().raw(), self.host_page));
        let mut pages = self.cow_file_host_pages.lock().unwrap();
        let keys: Vec<VirtAddr> = pages.range(start..end).copied().collect();
        for key in keys {
            pages.remove(&key);
        }
    }

    /// Give `virt` back to the host as anonymous `PROT_NONE` address
    /// space, which is what an uncommitted part of a reservation is.
    /// Whatever was shown there is untouched, and dropping the mapping
    /// is what makes it provably unreachable.
    fn drop_substituted(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        debug_assert!(
            self.require_host_aligned(virt).is_ok(),
            "a substitution ends at host page granularity: {virt:?}"
        );
        // SAFETY: as in `substitute_shared`.
        let restored = unsafe {
            libc::mmap(
                virt.start.raw() as *mut _,
                virt.byte_len,
                libc::PROT_NONE,
                libc::MAP_FIXED | libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if restored == libc::MAP_FAILED {
            return Err(AddressSpaceError::OutOfFrames);
        }
        Ok(())
    }

    /// Makes the host pages covering `virt` readable and writable so the
    /// kernel can copy a page in or out, whatever the guest's own flags
    /// on that range are.
    fn open_for_transfer(
        &self,
        tracker: &ReservationTracker,
        virt: VirtRange,
    ) -> Result<(), AddressSpaceError> {
        let hull = self.host_hull(tracker, virt)?;
        set_protection(hull, libc::PROT_READ | libc::PROT_WRITE)
    }

    /// Copies the committed page `page` into `frame` and takes its
    /// protection away: read-only first, so a store racing the copy
    /// faults instead of landing after it, then whatever the tracker,
    /// which no longer holds the page committed, leaves it.
    fn copy_out(
        &self,
        tracker: &ReservationTracker,
        page: VirtRange,
        frame: NonNull<u8>,
    ) -> Result<(), AddressSpaceError> {
        set_protection(self.host_hull(tracker, page)?, libc::PROT_READ)?;
        // SAFETY: the host pages covering `page` are readable, the frame
        // is one whole frame the caller owns, and they cannot overlap.
        unsafe {
            ptr::copy_nonoverlapping(page.start.raw() as *const u8, frame.as_ptr(), PAGE_SIZE);
        }
        // This drops the host page to `PROT_NONE` and hands the host the
        // memory back unless a neighbour shares it.
        self.apply_host_protection(tracker, page, true)
    }

    /// Host-page hull of `virt`, clipped to its reservation. `mmap`
    /// bases are host-page aligned, so the clipped hull start is too.
    fn host_hull(
        &self,
        tracker: &ReservationTracker,
        virt: VirtRange,
    ) -> Result<VirtRange, AddressSpaceError> {
        let reservation = tracker.reservation_range(virt)?;
        let start = align_down(virt.start.raw(), self.host_page).max(reservation.start.raw());
        let end = align_up(virt.end().raw(), self.host_page).min(reservation.end().raw());
        Ok(VirtRange::new(VirtAddr::new(start), end - start))
    }

    /// Re-applies hardware protection for every host page in the hull of
    /// `virt`, from the current bookkeeping: each host page gets the
    /// union of the effective flags of the committed hal regions overlapping
    /// it (unbroken CoW regions never contribute `PageFlags::WRITE`), or
    /// `PROT_NONE` when none remain (with reclaim if `reclaim` is set).
    fn apply_host_protection(
        &self,
        tracker: &ReservationTracker,
        virt: VirtRange,
        reclaim: bool,
    ) -> Result<(), AddressSpaceError> {
        let reservation = tracker.reservation_range(virt)?;
        let hull = self.host_hull(tracker, virt)?;
        let mut cursor = hull.start.raw();
        while cursor < hull.end().raw() {
            let page_end = (cursor + self.host_page).min(reservation.end().raw());
            let page_range = VirtRange::new(VirtAddr::new(cursor), page_end - cursor);
            let regions = tracker.committed_intersections(page_range)?;
            if regions.is_empty() {
                if reclaim {
                    let was_cow_file = self
                        .cow_file_host_pages
                        .lock()
                        .unwrap()
                        .remove(&page_range.start);
                    if was_cow_file {
                        // A `MAP_PRIVATE` file-backed VMA cannot be zeroed by
                        // `madvise(MADV_DONTNEED)` (which would revert it to
                        // file bytes); replace it with anonymous `PROT_NONE`.
                        self.drop_substituted(page_range)?;
                        cursor += self.host_page;
                        continue;
                    }
                    // SAFETY: `cursor` is host-page aligned and `page_range`
                    // lies inside a live reservation of this address space
                    // with no remaining committed regions on this host page.
                    unsafe {
                        #[cfg(target_os = "linux")]
                        libc::madvise(cursor as *mut _, page_range.byte_len, libc::MADV_DONTNEED);
                        #[cfg(target_os = "macos")]
                        libc::madvise(cursor as *mut _, page_range.byte_len, libc::MADV_FREE);
                    }
                }
                set_protection(page_range, libc::PROT_NONE)?;
            } else {
                let union = regions.iter().fold(PageFlags::empty(), |acc, region| {
                    acc | effective_hw_flags(region)
                });
                set_protection(page_range, page_flags_to_prot(union))?;
            }
            cursor += self.host_page;
        }
        Ok(())
    }

    fn resolve_cow_fault_inner(&self, addr: VirtAddr) -> Result<bool, AddressSpaceError> {
        let page_va = addr.page_floor();
        let retired = {
            let mut state = self.state.lock();
            let region = match state.reservations.lookup(page_va) {
                ReservationLookup::Committed(region)
                    if !region.substituted && region.flags.contains(PageFlags::WRITE) =>
                {
                    region
                }
                _ => return Ok(false),
            };
            if region.cow_image.is_none() {
                // Another thread already broke CoW on this page (or the page
                // is already backed by private writable memory).
                return Ok(true);
            }
            let page = VirtRange::new(page_va, PAGE_SIZE);
            // Compute the post-break hardware protection for the enclosing host
            // page and apply it before mutating bookkeeping so a failed
            // `mprotect` leaves CoW state unchanged.
            let hull = self.host_hull(&state.reservations, page)?;
            let regions = state.reservations.committed_intersections(hull)?;
            let union = regions.iter().fold(region.flags, |acc, existing| {
                acc | effective_hw_flags(existing)
            });
            set_protection(hull, page_flags_to_prot(union))?;

            let image = state.reservations.record_cow_break(page_va)?;
            let removed_frame = state.cow_pages.remove(&page_va);
            debug_assert!(removed_frame.is_some());
            let batches = state.cow_images.release_mapped_pages(&[(image, 1)]);
            state.take_retired_cow_backings(batches)
        };
        free_cow_backings(retired);
        Ok(true)
    }
}

/// Hardware flags a committed region contributes to its host page.
///
/// Unbroken copy-on-write regions never contribute [`PageFlags::WRITE`] so the
/// first store traps and breaks the single 4 KiB page.
fn effective_hw_flags(region: &CommittedRegion) -> PageFlags {
    if region.cow_image.is_some() {
        region.flags & !PageFlags::WRITE
    } else {
        region.flags
    }
}

/// The page protection a device region has to be mapped with.
///
/// Normal memory and a register file get the same host protection: the
/// host kernel has no uncached mapping to offer a user process, and the
/// distinction only bites on real hardware. `hosted` exists to exercise
/// the kernel's bookkeeping, and it says so rather than pretending the
/// mapping is uncached.
fn device_region_flags(region: DeviceRegion) -> PageFlags {
    let mut flags = PageFlags::READ;
    if region.attributes.writable {
        flags |= PageFlags::WRITE;
    }
    flags
}

/// The smallest unit this address space can change a mapping at.
pub fn host_mapping_granule() -> u64 {
    host_page_size() as u64
}

impl Default for HostedAddressSpace {
    fn default() -> Self {
        Self::new()
    }
}

impl AddressSpace for HostedAddressSpace {
    fn reserve(&self, byte_len: usize) -> Result<VirtRange, AddressSpaceError> {
        if byte_len == 0 {
            return Err(AddressSpaceError::EmptyRange);
        }
        if !byte_len.is_multiple_of(PAGE_SIZE) {
            return Err(AddressSpaceError::Misaligned);
        }
        // SAFETY: `byte_len` is non-zero and page-aligned, and an anonymous
        // `PROT_NONE` `mmap` with a null hint lets the host pick a fresh
        // unmapped virtual range.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                byte_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(AddressSpaceError::OutOfFrames);
        }
        let range = VirtRange::new(VirtAddr::new(ptr as usize), byte_len);
        self.inner.state.lock().reservations.reserve(range);
        Ok(range)
    }

    fn release(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        let retired = {
            let mut state = self.inner.state.lock();
            let released = state.reservations.release(virt)?;
            let cow_pages = released.cow_pages();
            state.remove_cow_pages_in(virt);
            self.inner.remove_cow_file_host_pages_in(virt);
            self.inner.swap.discard(self, released.swapped);
            let batches = state.cow_images.release_mapped_pages(&cow_pages);
            state.take_retired_cow_backings(batches)
        };
        // SAFETY: `reservations.release(virt)` verified `virt` is an exact
        // live reservation owned by this address space and removed it so it
        // cannot be unmapped twice.
        let result = unsafe { libc::munmap(virt.start.raw() as *mut _, virt.byte_len) };
        free_cow_backings(retired);
        if result != 0 {
            return Err(AddressSpaceError::NotReserved);
        }
        Ok(())
    }

    fn commit(&self, virt: VirtRange, flags: PageFlags) -> Result<(), AddressSpaceError> {
        refuse_tagged(flags)?;
        validate_range(virt)?;
        let mut state = self.inner.state.lock();
        state.reservations.precheck_commit(virt)?;
        let owner = current_user_memory_owner(self.inner.processor);
        // Committing over a swapped-out page throws its contents away;
        // the extent behind the token still has to be given back.
        let orphaned = state.reservations.record_commit(virt, flags, owner)?;
        self.inner.swap.discard(self, orphaned);
        if let Err(error) = self
            .inner
            .apply_host_protection(&state.reservations, virt, false)
        {
            let _ = state.reservations.record_decommit(virt)?;
            return Err(error);
        }
        Ok(())
    }

    fn decommit(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let retired = {
            let mut state = self.inner.state.lock();
            state.reservations.ensure_committed(virt)?;
            let removed = state.reservations.record_decommit(virt)?;
            state.remove_cow_pages_in(virt);
            self.inner.swap.discard(self, removed.swapped);
            // A substitution inside the range is dropped, and what it showed
            // is left alone, as a withdraw would.
            for part in &removed.substituted {
                self.inner.drop_substituted(*part)?;
            }
            self.inner
                .apply_host_protection(&state.reservations, virt, true)?;
            let batches = state.cow_images.release_mapped_pages(&removed.cow_pages);
            state.take_retired_cow_backings(batches)
        };
        free_cow_backings(retired);
        Ok(())
    }

    fn protect(&self, virt: VirtRange, flags: PageFlags) -> Result<(), AddressSpaceError> {
        refuse_tagged(flags)?;
        validate_range(virt)?;
        let mut state = self.inner.state.lock();
        state.reservations.ensure_committed(virt)?;
        let previous = state.reservations.committed_intersections(virt)?;
        state.reservations.record_protect(virt, flags)?;
        if let Err(error) = self
            .inner
            .apply_host_protection(&state.reservations, virt, false)
        {
            restore_committed(&mut state.reservations, virt, &previous)?;
            return Err(error);
        }
        Ok(())
    }

    fn relocate(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        let state = self.inner.state.lock();
        state.reservations.ensure_committed(virt)?;
        // A substitution has no pool frames to round-trip.
        state.reservations.ensure_unsubstituted(virt)?;
        // Hosted has no concept of "physical frame allocation" — libc
        // owns the page-level placement under our mmap. Round-trip every
        // private host page in the hull through a temporary buffer, leaving
        // host pages containing unbroken CoW regions in place just like the
        // bare-metal backends do.
        let reservation = state.reservations.reservation_range(virt)?;
        let hull = self.inner.host_hull(&state.reservations, virt)?;
        let mut cursor = hull.start.raw();
        while cursor < hull.end().raw() {
            let page_end = (cursor + self.inner.host_page).min(reservation.end().raw());
            let page_range = VirtRange::new(VirtAddr::new(cursor), page_end - cursor);
            let snapshots: Vec<CommittedRegion> =
                state.reservations.committed_intersections(page_range)?;
            if snapshots.is_empty() || snapshots.iter().any(|region| region.cow_image.is_some()) {
                cursor += self.inner.host_page;
                continue;
            }
            set_protection(page_range, libc::PROT_READ | libc::PROT_WRITE)?;
            let contents: Vec<Vec<u8>> = snapshots
                .iter()
                .map(|region| {
                    // SAFETY: `page_range` was just made `PROT_READ | PROT_WRITE`,
                    // `region.range` is a committed unsubstituted private region
                    // inside `page_range`, and the state lock is held.
                    unsafe {
                        core::slice::from_raw_parts(
                            region.range.start.raw() as *const u8,
                            region.range.byte_len,
                        )
                    }
                    .to_vec()
                })
                .collect();
            let was_cow_file = self
                .inner
                .cow_file_host_pages
                .lock()
                .unwrap()
                .remove(&page_range.start);
            if was_cow_file {
                // SAFETY: `page_range` is host-page aligned inside a live
                // reservation owned by this address space.
                let fresh = unsafe {
                    libc::mmap(
                        page_range.start.raw() as *mut _,
                        page_range.byte_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_FIXED | libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                if fresh == libc::MAP_FAILED {
                    return Err(AddressSpaceError::OutOfFrames);
                }
            } else {
                // SAFETY: `page_range.start` is host-page aligned and lies
                // inside a live anonymous `mmap` reservation whose committed
                // regions in `page_range` were just snapshotted.
                unsafe {
                    #[cfg(target_os = "linux")]
                    libc::madvise(
                        page_range.start.raw() as *mut _,
                        page_range.byte_len,
                        libc::MADV_DONTNEED,
                    );
                    #[cfg(target_os = "macos")]
                    libc::madvise(
                        page_range.start.raw() as *mut _,
                        page_range.byte_len,
                        libc::MADV_FREE,
                    );
                }
            }
            for (region, bytes) in snapshots.iter().zip(&contents) {
                // SAFETY: `page_range` is mapped read-write, `bytes` was cloned
                // from `region.range` so its length equals `region.range.byte_len`,
                // and the heap `Vec` cannot overlap the `mmap` reservation.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        region.range.start.raw() as *mut u8,
                        region.range.byte_len,
                    );
                }
            }
            self.inner
                .apply_host_protection(&state.reservations, page_range, false)?;
            cursor += self.inner.host_page;
        }
        Ok(())
    }

    /// One shared, file-backed mapping the host places, charged to
    /// whoever the processor is committing for in
    /// [`Self::owned_resident_bytes`]. Physical contiguity is free here:
    /// a "physical" address is the host virtual address, so the mapping
    /// is contiguous to a device by construction, and being file-backed
    /// is what lets it appear at a second address. The pages are zero
    /// because the file is fresh. No translation changes, so no
    /// reservation lock.
    fn allocate_run(
        &self,
        bytes: usize,
        placement: DmaPlacement,
    ) -> Result<PhysicalRange, AddressSpaceError> {
        if bytes == 0 {
            return Err(AddressSpaceError::EmptyRange);
        }
        if !bytes.is_multiple_of(PAGE_SIZE) {
            return Err(AddressSpaceError::Misaligned);
        }
        let align = usize::try_from(placement.align)
            .ok()
            .filter(|align| align.is_power_of_two() && *align >= PAGE_SIZE)
            .ok_or(AddressSpaceError::Misaligned)?;
        let mapped_bytes = align_up(bytes, self.inner.host_page);
        let descriptor = shared_backing_file(mapped_bytes)?;
        let Some(base) =
            map_shared_aligned(descriptor, mapped_bytes, align.max(self.inner.host_page))
        else {
            // SAFETY: `descriptor` is the file this call just made.
            unsafe { libc::close(descriptor) };
            return Err(AddressSpaceError::OutOfFrames);
        };
        if !placement.accepts(base as u64, bytes as u64) {
            // SAFETY: `base` and `mapped_bytes` are the shared mapping this
            // call just created and has not published.
            unsafe { libc::munmap(base as *mut _, mapped_bytes) };
            // SAFETY: `descriptor` is the file this call just made.
            unsafe { libc::close(descriptor) };
            return Err(AddressSpaceError::OutOfFrames);
        }
        let owner = current_user_memory_owner(self.inner.processor);
        self.inner.runs.lock().unwrap().push(HostedRun {
            base,
            bytes,
            mapped_bytes,
            descriptor,
            owner,
        });
        Ok(PhysicalRange::new(base as u64, bytes as u64))
    }

    /// The host placed the pages, so the alignment is not owed back to
    /// it.
    fn free_run(&self, run: PhysicalRange, _align: u64) -> Result<(), AddressSpaceError> {
        let mut runs = self.inner.runs.lock().unwrap();
        let index = runs
            .iter()
            .position(|held| held.base as u64 == run.start && held.bytes as u64 == run.bytes)
            .ok_or(AddressSpaceError::NotCommitted)?;
        let held = runs.swap_remove(index);
        drop(runs);
        // SAFETY: `held.base` and `held.mapped_bytes` are the mapping owned by
        // `held`, which was removed from `self.inner.runs` so it cannot be
        // unmapped twice.
        unsafe { libc::munmap(held.base as *mut _, held.mapped_bytes) };
        // SAFETY: `held.descriptor` is the file owned by `held`, which was
        // removed from `self.inner.runs` so it cannot be closed twice.
        unsafe { libc::close(held.descriptor) };
        Ok(())
    }

    fn substitute_memory(
        &self,
        virt: VirtRange,
        physical: PhysicalRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        refuse_tagged(flags)?;
        if physical.bytes as usize != virt.byte_len {
            return Err(AddressSpaceError::Misaligned);
        }
        let (descriptor, offset) = {
            let runs = self.inner.runs.lock().unwrap();
            let held = runs
                .iter()
                .find(|held| {
                    held.base as u64 <= physical.start
                        && physical.start + physical.bytes <= (held.base + held.mapped_bytes) as u64
                })
                .ok_or(AddressSpaceError::Misaligned)?;
            (
                held.descriptor,
                (physical.start - held.base as u64) as libc::off_t,
            )
        };
        self.substitute_shared(
            virt,
            descriptor,
            offset,
            flags,
            AddressSpaceError::OutOfFrames,
        )
    }

    /// The device's pages are file-backed and shared, which is what lets
    /// them appear at a second address. A region no hosted device
    /// published cannot be shown: there is no host memory behind the
    /// address, and showing anonymous pages there would hand the owner a
    /// device that silently is not one.
    ///
    /// There is no other processor to shoot down: the hosted kernel runs
    /// on one, and the host's own `mmap` has published the change to
    /// every thread by the time it returns.
    fn substitute_device(
        &self,
        virt: VirtRange,
        region: DeviceRegion,
    ) -> Result<(), AddressSpaceError> {
        let backing = crate::device::backing_for(&region)
            .ok_or(AddressSpaceError::DeviceMappingUnsupported)?;
        self.substitute_shared(
            virt,
            backing.descriptor,
            backing.offset,
            device_region_flags(region),
            AddressSpaceError::DeviceMappingUnsupported,
        )
    }

    /// Fresh anonymous pages replace the shown ones in one `MAP_FIXED`
    /// mapping, so the range is never unmapped, and they read as zero.
    /// The reservation lock is held from the check to the bookkeeping.
    fn restore(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        self.inner.require_host_aligned(virt)?;
        let mut state = self.inner.state.lock();
        let regions = state.reservations.substituted_regions(virt)?;
        let union = regions
            .iter()
            .fold(PageFlags::empty(), |acc, region| acc | region.flags);
        // SAFETY: as in `substitute_shared`.
        let fresh = unsafe {
            libc::mmap(
                virt.start.raw() as *mut _,
                virt.byte_len,
                page_flags_to_prot(union),
                libc::MAP_FIXED | libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if fresh == libc::MAP_FAILED {
            return Err(AddressSpaceError::OutOfFrames);
        }
        state.reservations.record_restore(virt)?;
        // The mapping carries the union of the flags; each host page is
        // brought to what the bookkeeping says.
        self.inner
            .apply_host_protection(&state.reservations, virt, false)
    }

    fn withdraw(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        validate_range(virt)?;
        self.inner.require_host_aligned(virt)?;
        let mut state = self.inner.state.lock();
        state.reservations.substituted_regions(virt)?;
        self.inner.drop_substituted(virt)?;
        state.reservations.record_withdraw(virt)
    }

    fn translate(&self, addr: VirtAddr) -> Translation {
        let page_va = addr.page_floor();
        let state = self.inner.state.lock();
        match state.reservations.lookup(addr) {
            ReservationLookup::Committed(region) => {
                let frame = if region.cow_image.is_some() {
                    state
                        .cow_pages
                        .get(&page_va)
                        .copied()
                        .unwrap_or_else(|| PhysFrame::from_phys_addr(page_va.raw()))
                } else {
                    PhysFrame::from_phys_addr(page_va.raw())
                };
                Translation::Committed {
                    frame,
                    flags: region.flags,
                }
            }
            ReservationLookup::Reserved => Translation::Reserved,
            ReservationLookup::Unreserved => Translation::Unmapped,
        }
    }

    fn detach_pages(
        &self,
        requests: &[(VirtAddr, SwapToken)],
        out: &mut Vec<Result<DetachedPage, AddressSpaceError>>,
    ) {
        self.inner.swap.detach_pages(
            &mut self.inner.state.lock().reservations,
            self,
            requests,
            out,
        );
    }

    fn put_back_page(&self, page: DetachedPage) -> Result<(), PutBackError> {
        self.inner
            .swap
            .put_back_page(&mut self.inner.state.lock().reservations, self, page)
    }

    fn free_detached_page(&self, page: DetachedPage) {
        self.inner.swap.free_detached_page(page);
    }

    fn swap_in_page<Fill>(
        &self,
        addr: VirtAddr,
        expected: SwapToken,
        fill: Fill,
    ) -> Result<(), AddressSpaceError>
    where
        Fill: FnOnce(&mut [u8]),
    {
        struct ReservationsGuard<'a>(OwnerTrackedGuard<'a, HostedVmmState>);

        impl Deref for ReservationsGuard<'_> {
            type Target = ReservationTracker;

            fn deref(&self) -> &Self::Target {
                &self.0.reservations
            }
        }

        impl DerefMut for ReservationsGuard<'_> {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0.reservations
            }
        }

        self.inner.swap.swap_in_page(
            self,
            || ReservationsGuard(self.inner.state.lock()),
            addr,
            expected,
            fill,
        )
    }

    fn swapped_token(&self, addr: VirtAddr) -> Option<SwapToken> {
        SwapLeafFormat::swapped_token(self, addr)
    }

    fn scan_committed_pages<Visit>(&self, owner: u64, visit: Visit) -> usize
    where
        Visit: FnMut(VirtAddr, PageFlags, PageAge) -> bool,
    {
        self.inner.swap.scan_committed_pages(
            &self.inner.state.lock().reservations,
            self,
            owner,
            visit,
        )
    }

    fn owned_resident_bytes(&self, owner: u64) -> u64 {
        let owner = MemoryOwner::new(owner);
        let committed = self
            .inner
            .state
            .lock()
            .reservations
            .owned_resident_bytes(owner);
        let pinned: u64 = self
            .inner
            .runs
            .lock()
            .unwrap()
            .iter()
            .filter(|run| run.owner == owner)
            .map(|run| run.bytes as u64)
            .sum();
        committed + pinned
    }

    /// The same two parts [`Self::owned_resident_bytes`] adds, for every
    /// owner: committed pages, then the runs charged to each owner.
    fn visit_owned_resident_bytes<Visit>(&self, mut visit: Visit)
    where
        Visit: FnMut(u64, u64),
    {
        self.inner
            .state
            .lock()
            .reservations
            .visit_owned_resident_bytes(|owner, bytes| visit(owner.raw(), bytes));
        self.inner
            .runs
            .lock()
            .unwrap()
            .iter()
            .filter(|run| !run.owner.is_none())
            .for_each(|run| visit(run.owner.raw(), run.bytes as u64));
    }

    fn drain_orphaned_swap_tokens<Visit>(&self, visit: Visit) -> usize
    where
        Visit: FnMut(SwapToken),
    {
        self.inner.swap.drain_orphaned_swap_tokens(visit)
    }

    fn create_cow_image(&self, data: &[u8]) -> Result<CowImageId, AddressSpaceError> {
        if data.is_empty() {
            return Err(AddressSpaceError::EmptyRange);
        }
        if !data.len().is_multiple_of(PAGE_SIZE) {
            return Err(AddressSpaceError::Misaligned);
        }
        let mapped_bytes = align_up(data.len(), self.inner.host_page);
        let descriptor = shared_backing_file(mapped_bytes)?;
        // SAFETY: `descriptor` is a fresh unlinked file sized to `mapped_bytes`,
        // and a null hint lets the host choose an unmapped address for the
        // canonical image view.
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                mapped_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                descriptor,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            // SAFETY: `descriptor` is the file this call just created.
            unsafe { libc::close(descriptor) };
            return Err(AddressSpaceError::OutOfFrames);
        }
        let base = mapped as usize;
        // SAFETY: `base` is a fresh writable `mapped_bytes`-long mapping
        // (`mapped_bytes >= data.len()`) disjoint from `data`.
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), base as *mut u8, data.len());
        }
        if set_protection(
            VirtRange::new(VirtAddr::new(base), mapped_bytes),
            libc::PROT_READ,
        )
        .is_err()
        {
            // SAFETY: `base` and `mapped_bytes` belong exclusively to this call.
            unsafe { libc::munmap(base as *mut _, mapped_bytes) };
            // SAFETY: `descriptor` belongs exclusively to this call.
            unsafe { libc::close(descriptor) };
            return Err(AddressSpaceError::OutOfFrames);
        }
        let page_count = data.len() / PAGE_SIZE;
        let frames: Box<[PhysFrame]> = (0..page_count)
            .map(|page| PhysFrame::from_phys_addr(base + page * PAGE_SIZE))
            .collect();
        let mut state = self.inner.state.lock();
        let id = state.cow_images.insert(frames);
        state.cow_backing.insert(
            base,
            HostedCowImageBacking {
                base,
                mapped_bytes,
                descriptor,
            },
        );
        Ok(id)
    }

    fn release_cow_image(&self, image: CowImageId) -> Result<(), AddressSpaceError> {
        let retired = {
            let mut state = self.inner.state.lock();
            match state.cow_images.release_handle(image)? {
                Some(batch) => state.take_retired_cow_backings(vec![batch]),
                None => Vec::new(),
            }
        };
        free_cow_backings(retired);
        Ok(())
    }

    fn map_cow_image(
        &self,
        virt: VirtRange,
        image: CowImageId,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        refuse_tagged(flags)?;
        validate_range(virt)?;
        if !flags.contains(PageFlags::READ) {
            return Err(AddressSpaceError::InvalidFlags);
        }
        self.ensure_cow_registered();
        let retired = {
            let mut state = self.inner.state.lock();
            let (page_count, image_base, descriptor) = {
                let frames = state.cow_images.frames_if_live(image)?;
                if frames.len() * PAGE_SIZE != virt.byte_len {
                    return Err(AddressSpaceError::CowImageLengthMismatch);
                }
                let base = frames[0].phys_addr();
                let descriptor = state
                    .cow_backing
                    .get(&base)
                    .expect("every live CowImageTable entry has a HostedCowImageBacking")
                    .descriptor;
                (frames.len(), base, descriptor)
            };
            state.reservations.precheck_cow_map(virt)?;

            let host_aligned = self.inner.require_host_aligned(virt).is_ok();
            if host_aligned {
                let cow_prot = page_flags_to_prot(flags & !PageFlags::WRITE);
                // SAFETY: `virt` is a host-page-aligned range inside a live
                // reservation owned by this address space, and `descriptor`
                // backs at least `virt.byte_len` bytes.
                let mapped = unsafe {
                    libc::mmap(
                        virt.start.raw() as *mut _,
                        virt.byte_len,
                        cow_prot,
                        libc::MAP_FIXED | libc::MAP_PRIVATE,
                        descriptor,
                        0,
                    )
                };
                if mapped == libc::MAP_FAILED {
                    return Err(AddressSpaceError::OutOfFrames);
                }
                let mut file_pages = self.inner.cow_file_host_pages.lock().unwrap();
                for offset in (0..virt.byte_len).step_by(self.inner.host_page) {
                    file_pages.insert(VirtAddr::new(virt.start.raw() + offset));
                }
            } else {
                self.inner.open_for_transfer(&state.reservations, virt)?;
                // SAFETY: `image_base` holds `virt.byte_len` readable bytes
                // kept alive under `state`, `virt` was just made writable, and
                // the canonical image mapping is disjoint from reservations.
                unsafe {
                    ptr::copy_nonoverlapping(
                        image_base as *const u8,
                        virt.start.raw() as *mut u8,
                        virt.byte_len,
                    );
                }
            }

            // Increment before releasing displaced pages so re-mapping an image
            // onto itself never drops its mapped-page count to zero.
            state.cow_images.add_mapped_pages(image, page_count);
            let owner = current_user_memory_owner(self.inner.processor);
            let replaced = state
                .reservations
                .record_cow_map(virt, flags, owner, image)?;
            state.remove_cow_pages_in(virt);
            for page in 0..page_count {
                state.cow_pages.insert(
                    VirtAddr::new(virt.start.raw() + page * PAGE_SIZE),
                    PhysFrame::from_phys_addr(image_base + page * PAGE_SIZE),
                );
            }
            if !host_aligned {
                self.inner
                    .apply_host_protection(&state.reservations, virt, false)?;
            }
            self.inner.swap.discard(self, replaced.swapped);
            let batches = state
                .cow_images
                .release_mapped_pages(&replaced.displaced_cow_pages);
            state.take_retired_cow_backings(batches)
        };
        free_cow_backings(retired);
        Ok(())
    }

    fn resolve_cow_fault(&self, addr: VirtAddr) -> Result<bool, AddressSpaceError> {
        self.inner.resolve_cow_fault_inner(addr)
    }
}

/// The host's page protection as a swap leaf.
///
/// There is no page table to hold a swap entry here: the reservation
/// bookkeeping is the leaf, a swapped page is one the tracker holds as a
/// swap entry, and its host page is `PROT_NONE` (and returned to the host
/// with `madvise`) once no committed region shares it. `swapped_token` is a
/// plain tracker lookup and takes the state lock, which is why it must not be
/// called with that lock held.
impl SwapLeafFormat for HostedAddressSpace {
    fn swapped_token(&self, addr: VirtAddr) -> Option<SwapToken> {
        self.inner
            .state
            .lock()
            .reservations
            .swap_entry(addr.page_floor())
            .map(|entry| entry.token)
    }

    /// Copies the host page into a pool frame, with a store racing the
    /// copy faulting rather than landing after it, and removes the page's
    /// protection.
    fn detach(
        &self,
        tracker: &ReservationTracker,
        addr: VirtAddr,
        _token: SwapToken,
    ) -> Result<NonNull<u8>, AddressSpaceError> {
        let frame = allocate_user_frame_uninit_on(current_processor())
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        match self
            .inner
            .copy_out(tracker, VirtRange::new(addr, PAGE_SIZE), frame)
        {
            Ok(()) => Ok(frame),
            Err(error) => {
                deallocate_user_frame_on(current_processor(), frame);
                Err(error)
            }
        }
    }

    fn detached(&self, _start: VirtAddr, _pages: usize) {}

    /// Copies the frame into the page and returns the frame to the pool:
    /// the host's page is the leaf and keeps its own backing.
    fn attach(
        &self,
        tracker: &ReservationTracker,
        addr: VirtAddr,
        _expected: SwapToken,
        frame: NonNull<u8>,
        _flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        let page = VirtRange::new(addr, PAGE_SIZE);
        self.inner.open_for_transfer(tracker, page)?;
        // SAFETY: the host pages covering `page` were just made writable,
        // only this 4 KiB of them is written, the frame is one whole
        // frame, and they cannot overlap.
        unsafe {
            ptr::copy_nonoverlapping(frame.as_ptr(), addr.raw() as *mut u8, PAGE_SIZE);
        }
        // The tracker holds the page committed again, so the protection
        // it is given is the union with its host-page neighbours.
        self.inner.apply_host_protection(tracker, page, false)?;
        deallocate_user_frame_on(current_processor(), frame);
        Ok(())
    }

    /// The bookkeeping no longer holds the entry, and it was the leaf.
    fn clear_swapped(&self, _addr: VirtAddr) {}

    /// The host kernel does not show a process its pages' access flags,
    /// so every committed page reports [`PageAge::Hot`]. Ageing therefore
    /// frees nothing here, which is the honest answer: `hosted` cannot
    /// rank pages it cannot measure, and a pass that frees nothing is
    /// what hands the decision to the OOM killer.
    fn test_and_clear_accessed(&self, _addr: VirtAddr) -> Option<PageAge> {
        Some(PageAge::Hot)
    }

    fn accessed_cleared(&self, _start: VirtAddr, _pages: usize) {}
}

/// Restores the pre-protect committed regions after a failed protect.
fn restore_committed(
    tracker: &mut ReservationTracker,
    virt: VirtRange,
    previous: &[CommittedRegion],
) -> Result<(), AddressSpaceError> {
    tracker.replace_committed(virt, previous)
}

/// An unlinked temporary file of `bytes`, whose pages can appear at
/// more than one address: a mapping of it made anywhere is the same
/// memory as a mapping made anywhere else.
pub(crate) fn shared_backing_file(bytes: usize) -> Result<i32, AddressSpaceError> {
    let template =
        CString::new("/tmp/helios-hosted-XXXXXX").expect("the template holds no interior nul");
    let mut path = template.into_bytes_with_nul();
    // SAFETY: `path` is a nul-terminated, writable buffer holding a
    // template `mkstemp` accepts.
    let descriptor = unsafe { libc::mkstemp(path.as_mut_ptr().cast()) };
    if descriptor < 0 {
        return Err(AddressSpaceError::OutOfFrames);
    }
    // SAFETY: `path` is the NUL-terminated name `mkstemp` filled in.
    let unlinked = unsafe { libc::unlink(path.as_ptr().cast()) } == 0;
    // SAFETY: `descriptor` is the fresh, empty regular file `mkstemp` made.
    let made = unlinked && unsafe { libc::ftruncate(descriptor, bytes as libc::off_t) } == 0;
    if !made {
        // SAFETY: `descriptor` is the file this call just made.
        unsafe { libc::close(descriptor) };
        return Err(AddressSpaceError::OutOfFrames);
    }
    Ok(descriptor)
}

/// Map `bytes` of `descriptor` shared and writable at an address that
/// is a multiple of `align`, a power of two no smaller than the host
/// page, and return it.
fn map_shared_aligned(descriptor: i32, bytes: usize, align: usize) -> Option<usize> {
    let reserved = bytes + align;
    // SAFETY: an anonymous `PROT_NONE` mapping of address space nothing
    // else uses; the host picks the address.
    let region = unsafe {
        libc::mmap(
            ptr::null_mut(),
            reserved,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if region == libc::MAP_FAILED {
        return None;
    }
    let region = region as usize;
    let start = align_up(region, align);
    // SAFETY: `[start, start + bytes)` is inside the reservation above,
    // which this call owns, and `descriptor` names a file of `bytes`.
    let mapped = unsafe {
        libc::mmap(
            start as *mut _,
            bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_FIXED | libc::MAP_SHARED,
            descriptor,
            0,
        )
    };
    if mapped == libc::MAP_FAILED {
        // SAFETY: `region..region + reserved` is the reservation this call
        // owns and failed to populate.
        unsafe { libc::munmap(region as *mut _, reserved) };
        return None;
    }
    if start > region {
        // SAFETY: `region..start` is the unmapped leading portion of the
        // reservation this call owns.
        unsafe { libc::munmap(region as *mut _, start - region) };
    }
    let end = start + bytes;
    if region + reserved > end {
        // SAFETY: `end..region + reserved` is the unmapped trailing portion of
        // the reservation this call owns.
        unsafe { libc::munmap(end as *mut _, region + reserved - end) };
    }
    Some(start)
}

fn host_page_size() -> usize {
    // SAFETY: `_SC_PAGESIZE` is a valid `sysconf` selector taking no pointers.
    let value = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(value > 0, "sysconf(_SC_PAGESIZE) failed");
    value as usize
}

/// `range.start` must be host-page aligned; the kernel rounds the length
/// up to the host page internally.
fn set_protection(range: VirtRange, prot: i32) -> Result<(), AddressSpaceError> {
    // SAFETY: `range.start` is host-page aligned and `range` lies inside a
    // live reservation of this address space.
    let result = unsafe { libc::mprotect(range.start.raw() as *mut _, range.byte_len, prot) };
    if result == 0 {
        Ok(())
    } else {
        Err(AddressSpaceError::InvalidFlags)
    }
}

/// The host's `mmap` has no allocation-tag storage, so no hosted mapping is
/// tag-capable.
fn refuse_tagged(flags: PageFlags) -> Result<(), AddressSpaceError> {
    if flags.contains(PageFlags::TAGGED) {
        return Err(AddressSpaceError::InvalidFlags);
    }
    Ok(())
}

fn page_flags_to_prot(flags: PageFlags) -> i32 {
    let mut prot = 0i32;
    if flags.contains(PageFlags::READ) {
        prot |= libc::PROT_READ;
    }
    if flags.contains(PageFlags::WRITE) {
        prot |= libc::PROT_WRITE;
    }
    if flags.contains(PageFlags::EXECUTE) {
        prot |= libc::PROT_EXEC;
    }
    if prot == 0 {
        prot = libc::PROT_NONE;
    }
    prot
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page_aligned_len(pages: usize) -> usize {
        pages * PAGE_SIZE
    }

    #[test]
    fn reserve_and_release_round_trip() {
        let address_space = HostedAddressSpace::new();
        let range = address_space.reserve(page_aligned_len(4)).unwrap();
        assert_eq!(range.byte_len, page_aligned_len(4));
        assert_eq!(address_space.translate(range.start), Translation::Reserved);
        address_space.release(range).unwrap();
        assert_eq!(address_space.translate(range.start), Translation::Unmapped);
    }

    #[test]
    fn commit_refuses_tagged_pages() {
        let address_space = HostedAddressSpace::new();
        let range = address_space.reserve(page_aligned_len(1)).unwrap();
        let tagged = PageFlags::READ | PageFlags::WRITE | PageFlags::TAGGED;
        assert_eq!(
            address_space.commit(range, tagged),
            Err(AddressSpaceError::InvalidFlags)
        );
        assert_eq!(address_space.translate(range.start), Translation::Reserved);
        address_space
            .commit(range, PageFlags::READ | PageFlags::WRITE)
            .unwrap();
        assert_eq!(
            address_space.protect(range, tagged),
            Err(AddressSpaceError::InvalidFlags)
        );
        address_space.release(range).unwrap();
    }

    #[test]
    fn commit_grants_read_write_then_decommit_removes_backing() {
        let address_space = HostedAddressSpace::new();
        let range = address_space.reserve(page_aligned_len(2)).unwrap();
        address_space
            .commit(range, PageFlags::READ | PageFlags::WRITE)
            .unwrap();

        let value: *mut u32 = range.start.raw() as *mut u32;
        // SAFETY: `range` is committed read-write, page-aligned (thus
        // 4-byte aligned), and at least `PAGE_SIZE` bytes long.
        unsafe { value.write_volatile(0xdead_beef) };
        // SAFETY: `value` points to the same committed, readable `u32` word.
        let read_back = unsafe { value.read_volatile() };
        assert_eq!(read_back, 0xdead_beef);

        match address_space.translate(range.start) {
            Translation::Committed { flags, .. } => {
                assert!(flags.contains(PageFlags::READ));
                assert!(flags.contains(PageFlags::WRITE));
            }
            other => panic!("expected Committed, got {other:?}"),
        }

        address_space.decommit(range).unwrap();
        assert_eq!(address_space.translate(range.start), Translation::Reserved);
        address_space.release(range).unwrap();
    }

    #[test]
    fn adjacent_hal_pages_commit_separately_within_one_host_page() {
        let address_space = HostedAddressSpace::new();
        let range = address_space.reserve(page_aligned_len(2)).unwrap();
        let first = VirtRange::new(range.start, PAGE_SIZE);
        let second = VirtRange::new(VirtAddr::new(range.start.raw() + PAGE_SIZE), PAGE_SIZE);
        address_space
            .commit(first, PageFlags::READ | PageFlags::WRITE)
            .unwrap();
        address_space
            .commit(second, PageFlags::READ | PageFlags::WRITE)
            .unwrap();
        let pointer = second.start.raw() as *mut u8;
        // SAFETY: `second` was just committed read-write and is non-empty.
        unsafe { pointer.write_volatile(0x5a) };
        // SAFETY: `pointer` points to the same committed, readable byte.
        let before_decommit = unsafe { pointer.read_volatile() };
        assert_eq!(before_decommit, 0x5a);
        address_space.decommit(first).unwrap();
        assert_eq!(address_space.translate(first.start), Translation::Reserved);
        // SAFETY: `second` remains committed and readable after `first` was
        // decommitted.
        let after_decommit = unsafe { pointer.read_volatile() };
        assert_eq!(
            after_decommit, 0x5a,
            "partial host-page decommit must not disturb the neighbor region"
        );
        address_space.release(range).unwrap();
    }

    #[test]
    fn reserve_rejects_misaligned_size() {
        let address_space = HostedAddressSpace::new();
        assert_eq!(
            address_space.reserve(123),
            Err(AddressSpaceError::Misaligned)
        );
    }

    #[test]
    fn release_unknown_range_is_an_error() {
        let address_space = HostedAddressSpace::new();
        let bogus = VirtRange::new(VirtAddr::new(0x1000), PAGE_SIZE);
        assert_eq!(
            address_space.release(bogus),
            Err(AddressSpaceError::NotReserved)
        );
    }

    #[test]
    fn passes_hal_conformance_suite() {
        use helios_hal::vmm_test_harness::{AddressSpaceFixture, run_conformance};
        run_conformance(AddressSpaceFixture {
            fresh: HostedAddressSpace::new,
            verify_writes: true,
        });
    }

    #[test]
    fn passes_hal_concurrent_conformance_suite() {
        use helios_hal::vmm_test_harness::{Concurrently, run_concurrent_conformance};

        struct Threads;
        impl Concurrently for Threads {
            fn join<A, B>(&self, first: A, second: B)
            where
                A: FnOnce() + Send,
                B: FnOnce() + Send,
            {
                std::thread::scope(|scope| {
                    let first = scope.spawn(first);
                    let second = scope.spawn(second);
                    first.join().expect("first racer panicked");
                    second.join().expect("second racer panicked");
                });
            }
        }
        run_concurrent_conformance(HostedAddressSpace::new, &Threads);
    }

    #[test]
    fn relocate_preserves_committed_bytes() {
        use helios_hal::vmm::AddressSpace;
        let address_space = HostedAddressSpace::new();
        let range = address_space.reserve(page_aligned_len(2)).unwrap();
        address_space
            .commit(range, PageFlags::READ | PageFlags::WRITE)
            .unwrap();
        let pointer = range.start.raw() as *mut u8;
        for byte in 0..(range.byte_len.min(256)) {
            // SAFETY: `byte < range.byte_len`, and `range` is a committed
            // read-write reservation.
            let target = unsafe { pointer.add(byte) };
            // SAFETY: `target` points to a committed, writable byte in `range`.
            unsafe { target.write_volatile((byte & 0xff) as u8) };
        }
        address_space.relocate(range).expect("relocate succeeds");
        for byte in 0..(range.byte_len.min(256)) {
            // SAFETY: `byte < range.byte_len`, and `range` remains committed.
            let target = unsafe { pointer.add(byte) };
            // SAFETY: `target` points to a committed, readable byte in `range`.
            let actual = unsafe { target.read_volatile() };
            assert_eq!(actual, (byte & 0xff) as u8);
        }
        address_space.release(range).unwrap();
    }

    #[test]
    fn relocate_preserves_readonly_committed_bytes_and_flags() {
        use helios_hal::vmm::AddressSpace;
        let address_space = HostedAddressSpace::new();
        let range = address_space.reserve(page_aligned_len(1)).unwrap();
        address_space
            .commit(range, PageFlags::READ | PageFlags::WRITE)
            .unwrap();
        let pointer = range.start.raw() as *mut u8;
        for byte in 0..128 {
            // SAFETY: `byte < 128 <= PAGE_SIZE == range.byte_len`, and `range`
            // is a committed read-write reservation.
            let target = unsafe { pointer.add(byte) };
            // SAFETY: `target` points to a committed, writable byte in `range`.
            unsafe { target.write_volatile((byte ^ 0xa5) as u8) };
        }
        address_space.protect(range, PageFlags::READ).unwrap();
        address_space.relocate(range).expect("relocate succeeds");
        for byte in 0..128 {
            // SAFETY: `byte < 128 <= PAGE_SIZE == range.byte_len`, and `range`
            // remains committed.
            let target = unsafe { pointer.add(byte) };
            // SAFETY: `target` points to a committed, readable byte in `range`.
            let actual = unsafe { target.read_volatile() };
            assert_eq!(actual, (byte ^ 0xa5) as u8);
        }
        match address_space.translate(range.start) {
            Translation::Committed { flags, .. } => assert_eq!(flags, PageFlags::READ),
            other => panic!("expected committed read-only translation, got {other:?}"),
        }
        address_space.release(range).unwrap();
    }

    const RW: PageFlags = PageFlags::READ.union(PageFlags::WRITE);

    /// Where the pages of a run are visible to the kernel: on this
    /// backend a run's "physical" address is where it is mapped.
    fn alias(run: PhysicalRange) -> *mut u8 {
        run.start as usize as *mut u8
    }

    fn placement() -> DmaPlacement {
        DmaPlacement {
            align: PAGE_SIZE as u64,
            limit: u64::MAX,
        }
    }

    fn fill(pointer: *mut u8, byte: u8, len: usize) {
        // SAFETY: every caller passes a mapped, writable range of `len`
        // bytes.
        unsafe { ptr::write_bytes(pointer, byte, len) };
    }

    fn all(pointer: *const u8, byte: u8, len: usize) -> bool {
        // SAFETY: every caller passes a mapped, readable range of `len`
        // bytes.
        unsafe { core::slice::from_raw_parts(pointer, len) }
            .iter()
            .all(|value| *value == byte)
    }

    /// A reservation of `host_pages` host pages, all committed
    /// read-write, and the number of bytes a host page is.
    fn committed(address_space: &HostedAddressSpace, host_pages: usize) -> (VirtRange, usize) {
        let unit = address_space.inner.host_page;
        let range = address_space.reserve(host_pages * unit).unwrap();
        address_space.commit(range, RW).unwrap();
        (range, unit)
    }

    fn span(range: VirtRange, unit: usize, first: usize, pages: usize) -> VirtRange {
        VirtRange::new(
            VirtAddr::new(range.start.raw() + first * unit),
            pages * unit,
        )
    }

    #[test]
    fn a_substituted_range_and_its_run_are_the_same_bytes() {
        let address_space = HostedAddressSpace::new();
        let (range, unit) = committed(&address_space, 4);
        let view = span(range, unit, 1, 2);
        fill(view.start.raw() as *mut u8, 0xaa, view.byte_len);
        let run = address_space
            .allocate_run(view.byte_len, placement())
            .unwrap();
        assert!(all(alias(run), 0, view.byte_len), "a run is taken zeroed");

        address_space.substitute_memory(view, run, RW).unwrap();

        assert!(
            all(view.start.raw() as *const u8, 0, view.byte_len),
            "the owner sees the run, not the pages it wrote before"
        );
        fill(view.start.raw() as *mut u8, 0x5c, view.byte_len);
        assert!(all(alias(run), 0x5c, view.byte_len), "owner to kernel");
        fill(alias(run), 0x3d, view.byte_len);
        assert!(
            all(view.start.raw() as *const u8, 0x3d, view.byte_len),
            "kernel to owner"
        );
        assert!(
            all(range.start.raw() as *const u8, 0, unit),
            "pages outside the view are untouched"
        );
        match address_space.translate(view.start) {
            Translation::Committed { flags, .. } => assert_eq!(flags, RW),
            other => panic!("a substituted range stays committed, got {other:?}"),
        }
        address_space.withdraw(view).unwrap();
        address_space.free_run(run, PAGE_SIZE as u64).unwrap();
        address_space.release(range).unwrap();
    }

    #[test]
    fn restore_puts_zeroes_back_and_leaves_the_run_alone() {
        let address_space = HostedAddressSpace::new();
        let (range, unit) = committed(&address_space, 2);
        let view = span(range, unit, 0, 2);
        let run = address_space
            .allocate_run(view.byte_len, placement())
            .unwrap();
        address_space.substitute_memory(view, run, RW).unwrap();
        fill(alias(run), 0x77, view.byte_len);

        address_space.restore(view).unwrap();

        assert!(
            all(view.start.raw() as *const u8, 0, view.byte_len),
            "zeroes"
        );
        assert!(
            all(alias(run), 0x77, view.byte_len),
            "the run keeps what it held"
        );
        fill(view.start.raw() as *mut u8, 0x11, view.byte_len);
        assert!(
            all(alias(run), 0x77, view.byte_len),
            "the restored pages are not the run's"
        );
        assert_eq!(
            address_space.restore(view),
            Err(AddressSpaceError::NotSubstituted)
        );
        // A restored range can be substituted again.
        address_space.substitute_memory(view, run, RW).unwrap();
        assert!(all(view.start.raw() as *const u8, 0x77, view.byte_len));
        address_space.restore(view).unwrap();
        address_space.free_run(run, PAGE_SIZE as u64).unwrap();
        address_space.release(range).unwrap();
    }

    #[test]
    fn a_swapped_out_page_is_substituted_with_the_range_and_restored_as_it_was() {
        crate::swap_tests::machine();
        let address_space = HostedAddressSpace::new();
        let (range, unit) = committed(&address_space, 2);
        let view = range;
        // The first host page is swapped out, every hal page of it.
        let swapped_pages = unit / PAGE_SIZE;
        let tokens: Vec<SwapToken> = (1..=swapped_pages as u32)
            .map(|raw| SwapToken::new(raw).unwrap())
            .collect();
        fill(view.start.raw() as *mut u8, 0xc3, view.byte_len);
        let page = vec![0_u8; PAGE_SIZE];
        let requests: Vec<(VirtAddr, SwapToken)> = tokens
            .iter()
            .enumerate()
            .map(|(index, token)| (VirtAddr::new(range.start.raw() + index * PAGE_SIZE), *token))
            .collect();
        let mut outcomes = Vec::new();
        address_space.detach_pages(&requests, &mut outcomes);
        for (index, (outcome, token)) in outcomes.into_iter().zip(tokens.iter()).enumerate() {
            address_space.free_detached_page(outcome.unwrap());
            let addr = VirtAddr::new(range.start.raw() + index * PAGE_SIZE);
            assert_eq!(
                AddressSpace::swapped_token(&address_space, addr),
                Some(*token)
            );
        }
        let run = address_space
            .allocate_run(view.byte_len, placement())
            .unwrap();
        fill(alias(run), 0x5a, view.byte_len);

        address_space.substitute_memory(view, run, RW).unwrap();

        assert!(
            all(view.start.raw() as *const u8, 0x5a, view.byte_len),
            "the swapped part shows the run like the rest"
        );
        for (index, &token) in tokens.iter().enumerate() {
            let addr = VirtAddr::new(range.start.raw() + index * PAGE_SIZE);
            assert_eq!(AddressSpace::swapped_token(&address_space, addr), None);
            assert_eq!(
                address_space.swap_in_page(addr, token, |dst| dst.copy_from_slice(&page)),
                Err(AddressSpaceError::NotSwapped),
                "a substituted page is no longer swapped"
            );
        }
        let mut orphaned = Vec::new();
        let drained = address_space.drain_orphaned_swap_tokens(|token| orphaned.push(token));
        orphaned.sort();
        assert_eq!(drained, swapped_pages);
        assert_eq!(orphaned, tokens, "every swap extent is given back");

        address_space.restore(view).unwrap();

        assert!(
            all(view.start.raw() as *const u8, 0, view.byte_len),
            "zeroes, swapped part included"
        );
        for offset in [0, unit] {
            match address_space.translate(VirtAddr::new(range.start.raw() + offset)) {
                Translation::Committed { flags, .. } => assert_eq!(flags, RW),
                other => panic!("a restored page is committed as it was, got {other:?}"),
            }
        }
        fill(view.start.raw() as *mut u8, 0x11, view.byte_len);
        address_space.free_run(run, PAGE_SIZE as u64).unwrap();
        address_space.release(range).unwrap();
    }

    #[test]
    fn withdraw_leaves_the_range_uncommitted_and_it_commits_again() {
        let address_space = HostedAddressSpace::new();
        let (range, unit) = committed(&address_space, 2);
        let view = span(range, unit, 1, 1);
        let run = address_space
            .allocate_run(view.byte_len, placement())
            .unwrap();
        address_space.substitute_memory(view, run, RW).unwrap();

        address_space.withdraw(view).unwrap();

        assert_eq!(address_space.translate(view.start), Translation::Reserved);
        assert_eq!(
            address_space.withdraw(view),
            Err(AddressSpaceError::NotSubstituted)
        );
        address_space.commit(view, RW).unwrap();
        assert!(all(view.start.raw() as *const u8, 0, view.byte_len));
        address_space.decommit(range).unwrap();
        address_space.commit(range, RW).unwrap();
        fill(range.start.raw() as *mut u8, 0x42, range.byte_len);
        address_space.free_run(run, PAGE_SIZE as u64).unwrap();
        address_space.release(range).unwrap();
    }

    #[test]
    fn substituting_an_uncommitted_or_substituted_range_changes_nothing() {
        let address_space = HostedAddressSpace::new();
        let unit = address_space.inner.host_page;
        let range = address_space.reserve(4 * unit).unwrap();
        let committed_part = span(range, unit, 0, 2);
        address_space.commit(committed_part, RW).unwrap();
        fill(
            committed_part.start.raw() as *mut u8,
            0x66,
            committed_part.byte_len,
        );
        let run = address_space.allocate_run(2 * unit, placement()).unwrap();
        fill(alias(run), 0x21, 2 * unit);

        // Reaches past the committed part.
        let reaching = span(range, unit, 1, 2);
        assert_eq!(
            address_space.substitute_memory(reaching, run, RW),
            Err(AddressSpaceError::NotCommitted)
        );
        // Not committed at all.
        let beyond = span(range, unit, 2, 2);
        assert_eq!(
            address_space.substitute_memory(beyond, run, RW),
            Err(AddressSpaceError::NotCommitted)
        );
        assert!(all(
            committed_part.start.raw() as *const u8,
            0x66,
            committed_part.byte_len
        ));

        let first = span(range, unit, 0, 1);
        let first_run = PhysicalRange::new(run.start, unit as u64);
        address_space
            .substitute_memory(first, first_run, RW)
            .unwrap();
        // Overlaps a live substitution, whole or in part.
        assert_eq!(
            address_space.substitute_memory(first, first_run, RW),
            Err(AddressSpaceError::Substituted)
        );
        assert_eq!(
            address_space.substitute_memory(committed_part, run, RW),
            Err(AddressSpaceError::Substituted)
        );
        // Nothing changed: the first page still shows the run, the second
        // still holds what the owner wrote.
        assert!(all(first.start.raw() as *const u8, 0x21, unit));
        assert!(all(
            (committed_part.start.raw() + unit) as *const u8,
            0x66,
            unit
        ));
        // A range that is not substituted cannot be ended.
        assert_eq!(
            address_space.restore(committed_part),
            Err(AddressSpaceError::NotSubstituted)
        );
        assert_eq!(
            address_space.withdraw(span(range, unit, 1, 1)),
            Err(AddressSpaceError::NotSubstituted)
        );
        address_space.withdraw(first).unwrap();
        address_space.free_run(run, PAGE_SIZE as u64).unwrap();
        address_space.release(range).unwrap();
    }

    #[test]
    fn a_slot_reset_over_a_live_substitution_does_not_free_the_run() {
        let address_space = HostedAddressSpace::new();
        let (range, unit) = committed(&address_space, 4);
        let view = span(range, unit, 1, 2);
        let run = address_space
            .allocate_run(view.byte_len, placement())
            .unwrap();
        address_space.substitute_memory(view, run, RW).unwrap();
        fill(alias(run), 0x9e, view.byte_len);
        fill(range.start.raw() as *mut u8, 0x01, unit);

        // The runtime's reset of a pooled slot: the whole committed
        // extent goes, with the substitution still live inside it.
        address_space.decommit(range).unwrap();

        assert_eq!(address_space.translate(view.start), Translation::Reserved);
        assert!(
            all(alias(run), 0x9e, view.byte_len),
            "the run belongs to its owner, not to the slot"
        );
        // The slot is reusable at once, and the owner of the run can
        // still free it, once.
        address_space.commit(range, RW).unwrap();
        assert!(
            all(view.start.raw() as *const u8, 0, view.byte_len),
            "the span shows fresh memory, not the run"
        );
        address_space.free_run(run, PAGE_SIZE as u64).unwrap();
        assert_eq!(
            address_space.free_run(run, PAGE_SIZE as u64),
            Err(AddressSpaceError::NotCommitted)
        );
        // The pool is consistent: a run of the same size is available
        // again and is zero.
        let again = address_space
            .allocate_run(view.byte_len, placement())
            .unwrap();
        assert!(all(alias(again), 0, view.byte_len));
        address_space.free_run(again, PAGE_SIZE as u64).unwrap();
        address_space.release(range).unwrap();
    }

    #[test]
    fn release_drops_a_live_substitution_without_freeing_the_run() {
        let address_space = HostedAddressSpace::new();
        let (range, unit) = committed(&address_space, 2);
        let run = address_space.allocate_run(unit, placement()).unwrap();
        address_space
            .substitute_memory(span(range, unit, 0, 1), run, RW)
            .unwrap();
        fill(alias(run), 0x2b, unit);

        address_space.release(range).unwrap();

        assert!(all(alias(run), 0x2b, unit));
        address_space.free_run(run, PAGE_SIZE as u64).unwrap();
    }

    #[test]
    fn protect_applies_to_a_substituted_range_like_to_any_committed_one() {
        let address_space = HostedAddressSpace::new();
        let (range, unit) = committed(&address_space, 2);
        let view = span(range, unit, 0, 2);
        let run = address_space
            .allocate_run(view.byte_len, placement())
            .unwrap();
        address_space.substitute_memory(view, run, RW).unwrap();
        fill(alias(run), 0x55, view.byte_len);

        address_space.protect(range, PageFlags::READ).unwrap();

        match address_space.translate(view.start) {
            Translation::Committed { flags, .. } => assert_eq!(flags, PageFlags::READ),
            other => panic!("expected a committed, read-only range, got {other:?}"),
        }
        assert!(all(view.start.raw() as *const u8, 0x55, view.byte_len));
        // Still substituted: it cannot be shown a second thing, and it
        // can still be ended.
        assert_eq!(
            address_space.substitute_memory(view, run, RW),
            Err(AddressSpaceError::Substituted)
        );
        address_space.restore(view).unwrap();
        address_space.free_run(run, PAGE_SIZE as u64).unwrap();
        address_space.release(range).unwrap();
    }

    #[test]
    fn a_run_starts_on_the_alignment_it_was_asked_for() {
        let address_space = HostedAddressSpace::new();
        let align = 16 * address_space.inner.host_page;
        let run = address_space
            .allocate_run(
                address_space.inner.host_page,
                DmaPlacement {
                    align: align as u64,
                    limit: u64::MAX,
                },
            )
            .unwrap();
        assert_eq!(run.start as usize % align, 0);
        address_space.free_run(run, align as u64).unwrap();
        assert_eq!(
            address_space.allocate_run(
                address_space.inner.host_page,
                DmaPlacement {
                    align: 1 << 20,
                    limit: 0
                }
            ),
            Err(AddressSpaceError::OutOfFrames),
            "a placement the host cannot satisfy is refused and given back"
        );
    }

    #[test]
    fn a_run_is_not_resident_memory_of_the_slot_it_is_shown_in() {
        use helios_kernel::{configure_user_memory_owner_processors, enter_user_memory_owner};
        configure_user_memory_owner_processors(crate::test_pool::single_node_pool(1));
        let address_space = HostedAddressSpace::new();
        let owner = MemoryOwner::new(9);
        let _scope = enter_user_memory_owner(address_space.inner.processor, owner);
        let (range, unit) = committed(&address_space, 2);
        assert_eq!(address_space.owned_resident_bytes(9), 2 * unit as u64);
        let run = address_space.allocate_run(unit, placement()).unwrap();
        assert_eq!(
            address_space.owned_resident_bytes(9),
            3 * unit as u64,
            "the run is charged to whoever asked for it"
        );
        address_space
            .substitute_memory(span(range, unit, 0, 1), run, RW)
            .unwrap();
        assert_eq!(
            address_space.owned_resident_bytes(9),
            2 * unit as u64,
            "the page the run replaced left the slot's account; the run's bytes count once"
        );
        address_space.restore(span(range, unit, 0, 1)).unwrap();
        address_space.free_run(run, PAGE_SIZE as u64).unwrap();
        address_space.release(range).unwrap();
    }
}
