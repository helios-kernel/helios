//! Four-level Intel Extended Page Tables (EPT) for Stage-2 address translation.
//!
//! Pure 4 KiB-granule 4-level EPT (PML4 -> PDPT -> PD -> PT) over an abstract
//! [`EptMemory`] backing store so the bare-metal `x86` backend and host unit
//! tests execute the exact same table-management code.
//!
//! # Concurrency contract
//!
//! Mutations (`map`, `unmap`, `protect`) require `&mut self`, serialized by the
//! owning backend under its Stage-2 lock. Hardware EPT walkers on other
//! processors may read live entries concurrently; therefore every entry read
//! uses `Ordering::Acquire` and every publication/revocation write uses
//! `Ordering::Release`. Non-leaf tables are never reclaimed while the `EptTables`
//! instance lives; `Drop` frees all tables only after the owning `Stage2Space`
//! has completed remote `INVEPT` shootdowns and detached every vCPU.

use core::sync::atomic::{AtomicU64, Ordering};

use helios_hal::hv::{GuestAddress, GuestRange, HvError};
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::PageFlags;

/// Number of 64-bit entries in one 4 KiB EPT paging structure.
pub const EPT_ENTRIES: usize = 512;

/// EPT entry permission bits (Intel SDM Vol. 3C, Table 29-7).
const EPT_READ: u64 = 1 << 0;
const EPT_WRITE: u64 = 1 << 1;
const EPT_EXECUTE: u64 = 1 << 2;
const EPT_RWX_MASK: u64 = EPT_READ | EPT_WRITE | EPT_EXECUTE;

/// EPT memory type Write-Back (`6`) in bits `[5:3]` of a 4 KiB leaf entry
/// (Intel SDM Vol. 3C, §29.3.7.1, Table 29-7).
const EPT_MEMTYPE_WB: u64 = 6 << 3;

/// EPTP encoding: Write-Back paging-structure memory type (`6` in bits `[2:0]`)
/// and 4-level walk length minus 1 (`3` in bits `[5:3]`) (Intel SDM Vol. 3C,
/// Table 25-9).
const EPTP_MEMTYPE_WB: u64 = 6;
const EPTP_WALK_LENGTH_4: u64 = 3 << 3;

/// Physical address mask covering bits `[51:12]` of an EPT entry.
const EPT_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

/// Bit 7 on PDPT/PD entries marks a huge page; this implementation maps 4 KiB
/// leaves only.
const EPT_LARGE_PAGE: u64 = 1 << 7;

/// Backing storage contract for EPT page-table frames.
///
/// # Safety
///
/// Implementations must guarantee:
/// - `alloc_table` returns the physical address of a freshly allocated,
///   4 KiB-aligned, zero-initialized 4 KiB frame whose physical address fits
///   in bits `[51:12]` (`phys & !EPT_ADDR_MASK == 0`) and that nothing else
///   aliases;
/// - `table_ptr` returns a non-null, valid, properly aligned pointer with
///   provenance covering all 512 `AtomicU64` entries of any table previously
///   returned by `alloc_table` for as long as it has not been passed to
///   `free_table`, and no concurrent non-atomic `&mut` reference aliases it;
/// - `free_table` releases a frame previously returned by `alloc_table`.
pub unsafe trait EptMemory: Send + Sync {
    /// Allocate a zeroed 4 KiB-aligned EPT page table and return its physical
    /// address.
    fn alloc_table(&self) -> Result<u64, HvError>;

    /// Free an EPT page table previously returned by [`Self::alloc_table`].
    ///
    /// # Safety
    ///
    /// `phys` must have been returned by `alloc_table` on this `EptMemory`,
    /// must not have been freed already, and must no longer be referenced by
    /// any hardware EPT walker or Rust reference.
    unsafe fn free_table(&self, phys: u64);

    /// Map a table physical address to a host pointer to its 512 entries.
    fn table_ptr(&self, phys: u64) -> *mut [AtomicU64; EPT_ENTRIES];
}

/// Owned 4-level EPT hierarchy.
pub struct EptTables<M: EptMemory> {
    memory: M,
    root_phys: u64,
    address_bits: u8,
    execute_only: bool,
}

impl<M: EptMemory> EptTables<M> {
    /// Allocates a new empty 4-level EPT root table.
    ///
    /// `address_bits` is the supported guest physical address width (clamped
    /// to at most 48 for 4-level EPT). `execute_only` reflects
    /// `IA32_VMX_EPT_VPID_CAP[0]`.
    pub fn new(memory: M, address_bits: u8, execute_only: bool) -> Result<Self, HvError> {
        let clamped_bits = address_bits.min(48);
        let root_phys = memory.alloc_table()?;
        assert!(
            root_phys & !EPT_ADDR_MASK == 0,
            "EptMemory::alloc_table returned misaligned or >52-bit root table {root_phys:#x}"
        );
        Ok(Self {
            memory,
            root_phys,
            address_bits: clamped_bits,
            execute_only,
        })
    }

    /// Returns the 64-bit `EPTP` VMCS control value for this space.
    pub fn eptp(&self) -> u64 {
        (self.root_phys & EPT_ADDR_MASK) | EPTP_WALK_LENGTH_4 | EPTP_MEMTYPE_WB
    }

    /// Returns the physical address of the root PML4 table.
    pub fn root_phys(&self) -> u64 {
        self.root_phys
    }

    /// Returns whether `address` lies within a currently mapped 4 KiB EPT leaf.
    pub fn contains(&self, address: GuestAddress) -> bool {
        self.translate(address).is_some()
    }

    /// Translates a guest physical address to its host physical address (with
    /// page offset preserved) and effective [`PageFlags`].
    pub fn translate(&self, address: GuestAddress) -> Option<(u64, PageFlags)> {
        if !self.address_in_bounds(address.0) {
            return None;
        }
        let leaf = self.leaf_entry(address.0 & !0xfff)?;
        let bits = leaf.load(Ordering::Acquire);
        if bits & EPT_RWX_MASK == 0 {
            return None;
        }
        let host_phys = (bits & EPT_ADDR_MASK) | (address.0 & 0xfff);
        let mut flags = PageFlags::empty();
        if bits & EPT_READ != 0 {
            flags |= PageFlags::READ;
        }
        if bits & EPT_WRITE != 0 {
            flags |= PageFlags::WRITE;
        }
        if bits & EPT_EXECUTE != 0 {
            flags |= PageFlags::EXECUTE;
        }
        Some((host_phys, flags))
    }

    /// Maps every 4 KiB page in `range` to the corresponding host physical
    /// address in `host_phys_frames` with `flags`.
    ///
    /// Atomic on error: if validation fails, any page overlaps an existing
    /// mapping, or an intermediate table allocation fails, no new leaf entry
    /// remains published.
    pub fn map(
        &mut self,
        range: GuestRange,
        host_phys_frames: &[u64],
        flags: PageFlags,
    ) -> Result<(), HvError> {
        if host_phys_frames.len() != range.page_count() {
            return Err(HvError::InvalidRange);
        }
        self.check_range_width(range)?;
        let perm_bits = self.encode_permissions(flags)?;
        for &phys in host_phys_frames {
            if phys & !EPT_ADDR_MASK != 0 {
                return Err(HvError::InvalidRange);
            }
        }
        // Pre-check overlap before writing any entry so overlap errors leave
        // the tables completely unchanged.
        for index in 0..range.page_count() {
            let gpa = range.start().0 + (index as u64) * (PhysFrame::SIZE as u64);
            if self.contains(GuestAddress(gpa)) {
                return Err(HvError::Overlap);
            }
        }
        // Ensure all intermediate tables exist before publishing any leaf so
        // an OOM leaves zero partially mapped guest frames.
        for index in 0..range.page_count() {
            let gpa = range.start().0 + (index as u64) * (PhysFrame::SIZE as u64);
            self.ensure_leaf_table(gpa)?;
        }
        for (index, &host_phys) in host_phys_frames.iter().enumerate() {
            let gpa = range.start().0 + (index as u64) * (PhysFrame::SIZE as u64);
            let leaf = self
                .leaf_entry(gpa)
                .expect("leaf table was ensured above before publishing EPT entries");
            let entry = (host_phys & EPT_ADDR_MASK) | EPT_MEMTYPE_WB | perm_bits;
            leaf.store(entry, Ordering::Release);
        }
        Ok(())
    }

    /// Clears every 4 KiB leaf entry covering `range`.
    ///
    /// Idempotent: unmapped pages are skipped without error. Returns `true` if
    /// at least one leaf entry was cleared.
    pub fn unmap(&mut self, range: GuestRange) -> Result<bool, HvError> {
        self.check_range_width(range)?;
        let mut changed = false;
        for index in 0..range.page_count() {
            let gpa = range.start().0 + (index as u64) * (PhysFrame::SIZE as u64);
            if let Some(leaf) = self.leaf_entry(gpa)
                && leaf.load(Ordering::Acquire) & EPT_RWX_MASK != 0
            {
                leaf.store(0, Ordering::Release);
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Updates permissions on every 4 KiB leaf entry covering `range`.
    ///
    /// Atomic on error: fails with [`HvError::NotMapped`] without changing any
    /// entry if any page in `range` is currently unmapped.
    pub fn protect(&mut self, range: GuestRange, flags: PageFlags) -> Result<(), HvError> {
        self.check_range_width(range)?;
        let perm_bits = self.encode_permissions(flags)?;
        for index in 0..range.page_count() {
            let gpa = range.start().0 + (index as u64) * (PhysFrame::SIZE as u64);
            if !self.contains(GuestAddress(gpa)) {
                return Err(HvError::NotMapped);
            }
        }
        for index in 0..range.page_count() {
            let gpa = range.start().0 + (index as u64) * (PhysFrame::SIZE as u64);
            let leaf = self
                .leaf_entry(gpa)
                .expect("mapped EPT page verified above before permission update");
            let old = leaf.load(Ordering::Acquire);
            let updated = (old & !EPT_RWX_MASK) | perm_bits;
            leaf.store(updated, Ordering::Release);
        }
        Ok(())
    }

    fn address_in_bounds(&self, gpa: u64) -> bool {
        if self.address_bits >= 64 {
            true
        } else {
            gpa < (1u64 << self.address_bits)
        }
    }

    fn check_range_width(&self, range: GuestRange) -> Result<(), HvError> {
        let limit = 1u64 << self.address_bits;
        if range.end().0 > limit {
            return Err(HvError::AddressWidth);
        }
        Ok(())
    }

    fn encode_permissions(&self, flags: PageFlags) -> Result<u64, HvError> {
        if flags.is_empty()
            || !(flags - (PageFlags::READ | PageFlags::WRITE | PageFlags::EXECUTE)).is_empty()
        {
            return Err(HvError::InvalidPermissions);
        }
        // Intel SDM Vol. 3C, Table 29-7: an EPT paging-structure entry with
        // Write=1 and Read=0 is always an EPT misconfiguration.
        if flags.contains(PageFlags::WRITE) && !flags.contains(PageFlags::READ) {
            return Err(HvError::InvalidPermissions);
        }
        // Execute-only (`R=0, W=0, X=1`) requires `IA32_VMX_EPT_VPID_CAP[0]`.
        if !self.execute_only && !flags.contains(PageFlags::READ) {
            return Err(HvError::InvalidPermissions);
        }
        let mut bits = 0u64;
        if flags.contains(PageFlags::READ) {
            bits |= EPT_READ;
        }
        if flags.contains(PageFlags::WRITE) {
            bits |= EPT_WRITE;
        }
        if flags.contains(PageFlags::EXECUTE) {
            bits |= EPT_EXECUTE;
        }
        Ok(bits)
    }

    fn table(&self, phys: u64) -> &[AtomicU64; EPT_ENTRIES] {
        let ptr = self.memory.table_ptr(phys);
        assert!(
            !ptr.is_null() && ptr.is_aligned(),
            "EptMemory::table_ptr({phys:#x}) returned a null or misaligned table pointer"
        );
        // SAFETY: `phys` is an EPT table owned by `self` (either `root_phys` or
        // an intermediate table installed under `&mut self`); `ptr` is verified
        // non-null and aligned above, and `EptMemory` guarantees provenance and
        // validity for all 512 `AtomicU64` entries for the lifetime of `&self`.
        unsafe { &*ptr }
    }

    fn leaf_entry(&self, gpa: u64) -> Option<&AtomicU64> {
        let mut table_phys = self.root_phys;
        for shift in [39_u32, 30, 21] {
            let index = ((gpa >> shift) & 0x1ff) as usize;
            let entry = self.table(table_phys)[index].load(Ordering::Acquire);
            if entry & EPT_RWX_MASK == 0 || entry & EPT_LARGE_PAGE != 0 {
                return None;
            }
            table_phys = entry & EPT_ADDR_MASK;
        }
        let pt_index = ((gpa >> 12) & 0x1ff) as usize;
        Some(&self.table(table_phys)[pt_index])
    }

    fn ensure_leaf_table(&mut self, gpa: u64) -> Result<(), HvError> {
        let mut table_phys = self.root_phys;
        for shift in [39_u32, 30, 21] {
            let index = ((gpa >> shift) & 0x1ff) as usize;
            let current = self.table(table_phys)[index].load(Ordering::Acquire);
            if current & EPT_RWX_MASK != 0 {
                assert!(
                    current & EPT_LARGE_PAGE == 0,
                    "EPT walk encountered unexpected large-page entry ({current:#x}) at GPA {gpa:#x}"
                );
                table_phys = current & EPT_ADDR_MASK;
            } else {
                let next_phys = self.memory.alloc_table()?;
                assert!(
                    next_phys & !EPT_ADDR_MASK == 0,
                    "EptMemory::alloc_table returned misaligned or >52-bit table {next_phys:#x}"
                );
                let non_leaf = (next_phys & EPT_ADDR_MASK) | EPT_RWX_MASK;
                self.table(table_phys)[index].store(non_leaf, Ordering::Release);
                table_phys = next_phys;
            }
        }
        Ok(())
    }

    fn free_subtree(&mut self, table_phys: u64, level: u8) {
        if level > 1 {
            for index in 0..EPT_ENTRIES {
                let entry = self.table(table_phys)[index].load(Ordering::Relaxed);
                if entry & EPT_RWX_MASK != 0 && entry & EPT_LARGE_PAGE == 0 {
                    let child = entry & EPT_ADDR_MASK;
                    self.free_subtree(child, level - 1);
                }
            }
        }
        // SAFETY: `table_phys` was allocated by `self.memory.alloc_table`, all
        // child tables were freed above, and `Drop` runs only after every vCPU
        // has detached and every remote `INVEPT` has been acknowledged.
        unsafe {
            self.memory.free_table(table_phys);
        }
    }
}

impl<M: EptMemory> Drop for EptTables<M> {
    fn drop(&mut self) {
        self.free_subtree(self.root_phys, 4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::alloc::{Layout, alloc_zeroed, dealloc};
    use alloc::collections::BTreeMap;
    use core::ptr::NonNull;
    use core::sync::atomic::{AtomicU64, AtomicUsize};
    use spin::Mutex;

    struct HostEptMemory {
        live: AtomicUsize,
        fail_after: Option<usize>,
        allocs: AtomicUsize,
        next_phys: AtomicU64,
        /// Maps synthetic 4 KiB-aligned physical addresses to their original
        /// host allocations so `table_ptr` and `free_table` preserve strict
        /// pointer provenance under Miri (`-Zmiri-strict-provenance`).
        tables: Mutex<BTreeMap<u64, NonNull<u8>>>,
    }

    // SAFETY: each `NonNull<u8>` points to an exclusive heap allocation owned
    // by `HostEptMemory` behind `Mutex<BTreeMap<..>>` and only freed once its
    // `EptTables` drops.
    unsafe impl Send for HostEptMemory {}
    // SAFETY: concurrent accesses serialize on `self.tables` and only expose
    // `&[AtomicU64; EPT_ENTRIES]` while the owning `EptTables` keeps the table
    // live.
    unsafe impl Sync for HostEptMemory {}

    impl HostEptMemory {
        fn new() -> Self {
            Self {
                live: AtomicUsize::new(0),
                fail_after: None,
                allocs: AtomicUsize::new(0),
                next_phys: AtomicU64::new(0x0010_0000),
                tables: Mutex::new(BTreeMap::new()),
            }
        }

        fn failing_after(limit: usize) -> Self {
            Self {
                live: AtomicUsize::new(0),
                fail_after: Some(limit),
                allocs: AtomicUsize::new(0),
                next_phys: AtomicU64::new(0x0010_0000),
                tables: Mutex::new(BTreeMap::new()),
            }
        }
    }

    // SAFETY: allocates 4 KiB-aligned zeroed frames from the host allocator,
    // assigns each a unique synthetic 4 KiB-aligned 52-bit physical address,
    // returns the original allocation's provenance from `table_ptr`, and frees
    // it in `free_table`.
    unsafe impl EptMemory for &HostEptMemory {
        fn alloc_table(&self) -> Result<u64, HvError> {
            let count = self.allocs.fetch_add(1, Ordering::Relaxed);
            if self.fail_after.is_some_and(|limit| count >= limit) {
                return Err(HvError::OutOfMemory);
            }
            let layout = Layout::from_size_align(PhysFrame::SIZE, PhysFrame::SIZE).unwrap();
            // SAFETY: layout has non-zero size 4096 and alignment 4096.
            let Some(ptr) = NonNull::new(unsafe { alloc_zeroed(layout) }) else {
                return Err(HvError::OutOfMemory);
            };
            let phys = self
                .next_phys
                .fetch_add(PhysFrame::SIZE as u64, Ordering::Relaxed);
            self.tables.lock().insert(phys, ptr);
            self.live.fetch_add(1, Ordering::Relaxed);
            Ok(phys)
        }

        unsafe fn free_table(&self, phys: u64) {
            let layout = Layout::from_size_align(PhysFrame::SIZE, PhysFrame::SIZE).unwrap();
            let ptr = self
                .tables
                .lock()
                .remove(&phys)
                .expect("free_table called for unknown or already-freed EPT table");
            self.live.fetch_sub(1, Ordering::Relaxed);
            // SAFETY: `ptr` was allocated with `layout` in `alloc_table`,
            // removed once from `self.tables`, and by caller precondition is no
            // longer referenced.
            unsafe {
                dealloc(ptr.as_ptr(), layout);
            }
        }

        fn table_ptr(&self, phys: u64) -> *mut [AtomicU64; EPT_ENTRIES] {
            let ptr = *self
                .tables
                .lock()
                .get(&phys)
                .expect("table_ptr called for unknown EPT table");
            #[expect(
                clippy::cast_ptr_alignment,
                reason = "alloc_table allocates with 4 KiB alignment >= align_of::<AtomicU64>()"
            )]
            ptr.as_ptr().cast::<[AtomicU64; EPT_ENTRIES]>()
        }
    }

    #[test]
    fn ept_map_translate_protect_unmap_and_free_all_tables() {
        let mem = HostEptMemory::new();
        {
            let mut ept = EptTables::new(&mem, 39, true).unwrap();
            assert_eq!(ept.eptp() & 0x3f, EPTP_WALK_LENGTH_4 | EPTP_MEMTYPE_WB);

            let range = GuestRange::new(GuestAddress(0x4000_0000), 2 * PhysFrame::SIZE).unwrap();
            let frames = [0x0010_0000u64, 0x0020_0000u64];
            ept.map(range, &frames, PageFlags::READ | PageFlags::EXECUTE)
                .unwrap();

            assert_eq!(
                ept.translate(GuestAddress(0x4000_0123)),
                Some((0x0010_0123, PageFlags::READ | PageFlags::EXECUTE))
            );
            assert_eq!(
                ept.translate(GuestAddress(0x4000_1fff)),
                Some((0x0020_0fff, PageFlags::READ | PageFlags::EXECUTE))
            );
            assert_eq!(ept.translate(GuestAddress(0x4000_2000)), None);

            // Overlap is rejected atomically.
            let partial = GuestRange::new(GuestAddress(0x4000_1000), 2 * PhysFrame::SIZE).unwrap();
            assert_eq!(
                ept.map(partial, &[0x0030_0000, 0x0040_0000], PageFlags::READ),
                Err(HvError::Overlap)
            );
            assert!(!ept.contains(GuestAddress(0x4000_2000)));

            // Protect updates permissions in place and rejects unmapped ranges.
            ept.protect(range, PageFlags::READ | PageFlags::WRITE)
                .unwrap();
            assert_eq!(
                ept.translate(GuestAddress(0x4000_0000)),
                Some((0x0010_0000, PageFlags::READ | PageFlags::WRITE))
            );
            assert_eq!(
                ept.protect(partial, PageFlags::READ),
                Err(HvError::NotMapped)
            );

            // Unmap is idempotent.
            assert!(ept.unmap(range).unwrap());
            assert!(!ept.contains(GuestAddress(0x4000_0000)));
            assert!(!ept.contains(GuestAddress(0x4000_1000)));
            assert!(!ept.unmap(range).unwrap());
        }
        assert_eq!(
            mem.live.load(Ordering::Relaxed),
            0,
            "dropping EptTables must free every allocated paging structure"
        );
    }

    #[test]
    fn ept_validates_permissions_address_width_and_oom_atomicity() {
        let mem = HostEptMemory::new();
        let mut ept = EptTables::new(&mem, 36, false).unwrap();
        let range = GuestRange::new(GuestAddress(0x1000), PhysFrame::SIZE).unwrap();

        // Empty, write-without-read, and execute-only (when unsupported) fail.
        assert_eq!(
            ept.map(range, &[0x2000], PageFlags::empty()),
            Err(HvError::InvalidPermissions)
        );
        assert_eq!(
            ept.map(range, &[0x2000], PageFlags::WRITE),
            Err(HvError::InvalidPermissions)
        );
        assert_eq!(
            ept.map(range, &[0x2000], PageFlags::EXECUTE),
            Err(HvError::InvalidPermissions)
        );

        // Beyond 36-bit address width fails.
        let high = GuestRange::new(GuestAddress(1u64 << 36), PhysFrame::SIZE).unwrap();
        assert_eq!(
            ept.map(high, &[0x2000], PageFlags::READ),
            Err(HvError::AddressWidth)
        );

        // OOM during intermediate table allocation leaves no partial leaf.
        let oom_mem = HostEptMemory::failing_after(3);
        let mut oom_ept = EptTables::new(&oom_mem, 48, true).unwrap();
        assert_eq!(
            oom_ept.map(range, &[0x2000], PageFlags::READ),
            Err(HvError::OutOfMemory)
        );
        assert!(!oom_ept.contains(GuestAddress(0x1000)));
        drop(oom_ept);
        assert_eq!(oom_mem.live.load(Ordering::Relaxed), 0);
    }
}
