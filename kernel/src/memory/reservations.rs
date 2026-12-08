//! Reservation and committed-region bookkeeping shared by every
//! [`AddressSpace`](helios_hal::vmm::AddressSpace) backend.
//!
//! Concurrency contract: [`ReservationTracker`] is a plain value with no
//! interior mutability — the owning backend wraps it in its own lock and
//! must not hold that lock across `.await` points or hardware mutation
//! that can fault. [`VaCursor`] is lock-free (a single atomic bump with
//! CAS retry) so fresh carving never contends with the tracker lock.
//!
//! The tracker records intent, not hardware state: backends validate and
//! update bookkeeping through it, and perform page-table or `mprotect`
//! mutation themselves between the precheck and the record step.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::ops::Bound;
use core::sync::atomic::{AtomicUsize, Ordering};

use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{AddressSpaceError, CowImageId, PageFlags, SwapToken, VirtAddr, VirtRange};

use super::owner::MemoryOwner;

/// A committed sub-range of a reservation, the flags it was granted,
/// and the instance it was committed for.
///
/// A region can be *substituted*: its leaf entries were rewritten in
/// place to show a pinned run or a device region instead of the pool
/// frames the runtime committed. It stays part of the committed extent,
/// so a protection change applies to it like any committed page and a
/// commit never lands on it, but its frames are not the reservation's:
/// they belong to the run's owner or to a device, so nothing that frees
/// a reservation's frames may free them, swap and aging skip them, and
/// they are not resident memory of [`Self::owner`]. The owner and flags
/// stay recorded because ending the substitution puts memory back with
/// them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommittedRegion {
    pub range: VirtRange,
    pub flags: PageFlags,
    pub owner: MemoryOwner,
    pub substituted: bool,
    /// When `Some`, every page in `range` is mapped copy-on-write to the
    /// shared image identified by this handle rather than owning private
    /// user-pool frames.
    pub cow_image: Option<CowImageId>,
    /// When `true`, leaves in `range` start as not-present demand-zero
    /// markers and fault in private zeroed user frames lock-free on first
    /// access. Residency queries count only hardware-present leaves rather
    /// than assuming the entire range holds frames.
    pub demand_zero: bool,
}

/// What [`ReservationTracker::record_decommit`] took out of the
/// tracker.
#[derive(Debug, Default)]
pub struct Decommitted {
    /// Swapped pages inside the range, whose tokens the caller must
    /// release.
    pub swapped: Vec<SwapEntry>,
    /// The parts of the range that were substituted, coalesced and
    /// ascending. Their frames are not the pool's: the caller drops
    /// those mappings and shoots them down without freeing a frame,
    /// before it frees the rest of the range.
    pub substituted: Vec<VirtRange>,
    /// Copy-on-write page counts removed from the range, to release in the
    /// backend's [`CowImageTable`](super::CowImageTable) after shootdown.
    pub cow_pages: Vec<(CowImageId, usize)>,
}

/// What [`ReservationTracker::take_committed_intersections`] took out of
/// the tracker.
#[derive(Debug, Default)]
pub struct CommittedRemoval {
    /// Every committed sub-range that was removed, substituted ones
    /// included.
    pub ranges: Vec<VirtRange>,
    /// The substituted parts of those, coalesced and ascending: see
    /// [`Decommitted::substituted`].
    pub substituted: Vec<VirtRange>,
    /// Copy-on-write page counts removed, to release after shootdown.
    pub cow_pages: Vec<(CowImageId, usize)>,
}

/// What [`ReservationTracker::record_substitute`] displaced.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Substituted {
    /// Swapped pages inside the range, whose tokens the caller must release.
    pub swapped: Vec<SwapEntry>,
    /// Copy-on-write page counts displaced by the substitution, to release
    /// after shootdown.
    pub cow_pages: Vec<(CowImageId, usize)>,
}

/// What [`ReservationTracker::record_cow_map`] displaced.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CowMapReplaced {
    /// Swapped pages inside the range, whose tokens the caller must release.
    pub swapped: Vec<SwapEntry>,
    /// Copy-on-write page counts from any earlier image in the range, to
    /// release after shootdown.
    pub displaced_cow_pages: Vec<(CowImageId, usize)>,
}

/// One page whose contents live in a swap backend instead of memory.
///
/// The page-table entry carries the same token on architectures that
/// have spare bits in a not-present descriptor; this record is what
/// teardown and enumeration walk, because a page table cannot be
/// searched by owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapEntry {
    pub addr: VirtAddr,
    pub token: SwapToken,
    /// Flags the page had before it was swapped out, so restoring it
    /// puts it back exactly as the runtime left it.
    pub flags: PageFlags,
    pub owner: MemoryOwner,
}

/// What a released reservation was still holding.
///
/// Committed regions have frames to hand back; swapped pages have swap
/// extents the backend is still holding, and the caller must release
/// every one of those tokens or the swap device leaks one dead instance
/// at a time.
#[derive(Debug, Default)]
pub struct ReleasedReservation {
    pub committed: Vec<CommittedRegion>,
    pub swapped: Vec<SwapEntry>,
}

impl ReleasedReservation {
    /// Copy-on-write page counts held by the released reservation's
    /// committed regions, to release after shootdown.
    pub fn cow_pages(&self) -> Vec<(CowImageId, usize)> {
        let mut counts: Vec<(CowImageId, usize)> = Vec::new();
        for region in &self.committed {
            if let Some(id) = region.cow_image {
                add_cow_page_count(&mut counts, id, region.range.byte_len / PhysFrame::SIZE);
            }
        }
        counts
    }
}

struct Reservation {
    range: VirtRange,
    /// Committed sub-ranges inside this reservation, disjoint and
    /// ascending, keyed by `region.range.start`. Adjacent regions with
    /// matching attributes (`flags`, `owner`, `substituted`, `cow_image`)
    /// are coalesced.
    committed: BTreeMap<VirtAddr, CommittedRegion>,
    /// Pages inside this reservation that are swapped out, keyed by page
    /// address.
    swapped: BTreeMap<VirtAddr, SwapEntry>,
}

/// Secondary index of one owner's private, unsubstituted, non-CoW
/// committed regions, ordered largest-first so eviction scans walk it
/// directly without collecting or sorting.
#[derive(Default)]
struct OwnerRegions {
    /// Regions keyed by `(Reverse(byte_len), start)` — start addresses are
    /// unique across disjoint reservations — storing `(flags, demand_zero)`.
    by_size: BTreeMap<(Reverse<usize>, VirtAddr), (PageFlags, bool)>,
    /// Exact resident bytes across eager (`demand_zero == false`) regions.
    eager_resident_bytes: u64,
    /// Number of `demand_zero == true` regions in `by_size`.
    demand_zero_regions: usize,
}

/// Result of looking up a single address in the tracker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationLookup {
    Unreserved,
    Reserved,
    Committed(CommittedRegion),
}

/// Sub-ranges an accessibility request splits into: already-committed
/// parts that only need a protection change, and uncommitted gaps that
/// need a fresh commit.
pub struct AccessibilityPlan {
    pub protect: Vec<VirtRange>,
    pub commit: Vec<VirtRange>,
}

/// Reservation table plus the free-list of released ranges available for
/// reuse by [`ReservationTracker::reuse_free_range`].
#[derive(Default)]
pub struct ReservationTracker {
    /// Active reservations, disjoint and ascending, keyed by
    /// `reservation.range.start`.
    reservations: BTreeMap<VirtAddr, Reservation>,
    /// Private, unsubstituted, non-CoW committed regions indexed by
    /// [`MemoryOwner`] (`!owner.is_none()`), kept in sync with
    /// [`Self::reservations`].
    owned: BTreeMap<MemoryOwner, OwnerRegions>,
    free_list: Vec<VirtRange>,
}

impl ReservationTracker {
    pub const fn new() -> Self {
        Self {
            reservations: BTreeMap::new(),
            owned: BTreeMap::new(),
            free_list: Vec::new(),
        }
    }

    /// Records a fresh reservation. The caller owns address selection.
    pub fn reserve(&mut self, range: VirtRange) {
        let previous = self.reservations.insert(
            range.start,
            Reservation {
                range,
                committed: BTreeMap::new(),
                swapped: BTreeMap::new(),
            },
        );
        debug_assert!(
            previous.is_none(),
            "overlapping reservation at {:?}",
            range.start
        );
    }

    /// Removes the reservation exactly matching `range` and returns
    /// everything it still held: committed regions to unmap, and
    /// swapped pages whose tokens the caller must release.
    pub fn release(&mut self, range: VirtRange) -> Result<ReleasedReservation, AddressSpaceError> {
        match self.reservations.get(&range.start) {
            Some(reservation) if reservation.range == range => {}
            _ => return Err(AddressSpaceError::NotReserved),
        }
        let reservation = self
            .reservations
            .remove(&range.start)
            .ok_or(AddressSpaceError::NotReserved)?;
        for region in reservation.committed.values() {
            unindex_owned_region(&mut self.owned, *region);
        }
        Ok(ReleasedReservation {
            committed: reservation.committed.into_values().collect(),
            swapped: reservation.swapped.into_values().collect(),
        })
    }

    /// Validates that `virt` lies inside a reservation and does not
    /// overlap an already-committed region.
    pub fn precheck_commit(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        let reservation = self.find(virt)?;
        if overlapping_committed(&reservation.committed, virt)
            .next()
            .is_some()
        {
            return Err(AddressSpaceError::Overlap);
        }
        Ok(())
    }

    /// Records a committed region after the backend mapped it,
    /// attributing it to whoever the processor was committing for.
    ///
    /// Committing over a swapped-out page discards that page's swap
    /// entry — the runtime has decided the old contents are gone — and
    /// the orphaned token is returned so the caller can release its
    /// backing store.
    pub fn record_commit(
        &mut self,
        virt: VirtRange,
        flags: PageFlags,
        owner: MemoryOwner,
    ) -> Result<Vec<SwapEntry>, AddressSpaceError> {
        self.record_commit_inner(virt, flags, owner, false)
    }

    /// Records a demand-zero committed region whose hardware leaves carry a
    /// not-present demand-zero marker until first touch.
    pub fn record_demand_zero_commit(
        &mut self,
        virt: VirtRange,
        flags: PageFlags,
        owner: MemoryOwner,
    ) -> Result<Vec<SwapEntry>, AddressSpaceError> {
        self.record_commit_inner(virt, flags, owner, true)
    }

    fn record_commit_inner(
        &mut self,
        virt: VirtRange,
        flags: PageFlags,
        owner: MemoryOwner,
        demand_zero: bool,
    ) -> Result<Vec<SwapEntry>, AddressSpaceError> {
        let (reservation, owned) = self.find_mut_with_owned(virt)?;
        let orphaned = take_swapped_range(&mut reservation.swapped, virt);
        insert_committed_region(
            &mut reservation.committed,
            owned,
            CommittedRegion {
                range: virt,
                flags,
                owner,
                substituted: false,
                cow_image: None,
                demand_zero,
            },
        );
        Ok(orphaned)
    }

    /// Validates that `virt` lies inside a reservation and is fully
    /// covered by committed regions or swapped-out pages.
    ///
    /// A swapped-out page is committed memory whose frame is on loan to
    /// the swap backend, so it counts here exactly as it does in
    /// [`Self::accessibility_plan`] and [`Self::check_substitutable`]:
    /// a protection change or a decommit reaches it, and the entry keeps
    /// the page's flags and token.
    pub fn ensure_committed(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        let reservation = self.find(virt)?;
        if !committed_or_swapped_cover(&reservation.committed, &reservation.swapped, virt) {
            return Err(AddressSpaceError::NotCommitted);
        }
        Ok(())
    }

    /// Removes `virt` from the committed set after validating coverage,
    /// returning any swapped pages inside it whose tokens the caller
    /// must release and any substituted parts whose frames are not the
    /// pool's to take back.
    pub fn record_decommit(&mut self, virt: VirtRange) -> Result<Decommitted, AddressSpaceError> {
        self.ensure_committed(virt)?;
        let (reservation, owned) = self.find_mut_with_owned(virt)?;
        let substituted = substituted_parts(&reservation.committed, virt);
        let cow_pages = cow_page_counts(&reservation.committed, virt);
        remove_committed_range(&mut reservation.committed, owned, virt);
        Ok(Decommitted {
            swapped: take_swapped_range(&mut reservation.swapped, virt),
            substituted,
            cow_pages,
        })
    }

    /// Replaces the committed flags for `virt` after the backend changed
    /// the hardware protection. Coverage must have been prechecked with
    /// [`Self::ensure_committed`].
    ///
    /// Each region the range touches keeps its own owner and its
    /// substituted mark: a protection change is not a substitution
    /// change.
    pub fn record_protect(
        &mut self,
        virt: VirtRange,
        flags: PageFlags,
    ) -> Result<(), AddressSpaceError> {
        let (reservation, owned) = self.find_mut_with_owned(virt)?;
        let pieces = clipped_regions(&reservation.committed, virt);
        remove_committed_range(&mut reservation.committed, owned, virt);
        for piece in pieces {
            insert_committed_region(
                &mut reservation.committed,
                owned,
                CommittedRegion { flags, ..piece },
            );
        }
        // A protection change applies to the swapped pages too: they go
        // back with the flags the runtime last asked for.
        if virt.byte_len != 0 {
            for (_, entry) in reservation.swapped.range_mut(virt.start..virt.end()) {
                entry.flags = flags;
            }
        }
        Ok(())
    }

    /// Whether `virt` can be substituted: inside a reservation, every
    /// page committed or swapped out, and none of it substituted
    /// already. Changes nothing.
    ///
    /// A swapped-out page counts because a program's buffer is ordinary
    /// memory the swap policy may have evicted; the backend finds such a
    /// page's leaf holding a swap descriptor instead of a frame.
    ///
    /// [`AddressSpaceError::NotCommitted`] when any page is neither,
    /// [`AddressSpaceError::Substituted`] when any page already shows
    /// something else.
    pub fn check_substitutable(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        let reservation = self.find(virt)?;
        if !committed_or_swapped_cover(&reservation.committed, &reservation.swapped, virt) {
            return Err(AddressSpaceError::NotCommitted);
        }
        self.ensure_unsubstituted(virt)
    }

    /// Refuses with [`AddressSpaceError::Substituted`] when any page of
    /// `virt` is substituted: for an operation that moves or copies the
    /// pool frames behind a range, which a substitution does not have.
    pub fn ensure_unsubstituted(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        let reservation = self.find(virt)?;
        if overlapping_committed(&reservation.committed, virt).any(|region| region.substituted) {
            return Err(AddressSpaceError::Substituted);
        }
        Ok(())
    }

    /// Marks `virt` substituted after the backend rewrote its leaves.
    /// The range stays committed, with the flags and owner each of its
    /// regions already carried.
    ///
    /// A swapped-out page inside `virt` leaves the swapped set and joins
    /// the substituted region with the flags and owner its swap entry
    /// carried, so ending the substitution gives it back as it was. Its
    /// entry is returned: the caller releases the token like one a
    /// commit orphaned, and has no pool frame to free for that page.
    pub fn record_substitute(&mut self, virt: VirtRange) -> Result<Substituted, AddressSpaceError> {
        self.check_substitutable(virt)?;
        let (reservation, owned) = self.find_mut_with_owned(virt)?;
        let cow_pages = cow_page_counts(&reservation.committed, virt);
        let pieces = clipped_regions(&reservation.committed, virt);
        remove_committed_range(&mut reservation.committed, owned, virt);
        let swapped = take_swapped_range(&mut reservation.swapped, virt);
        for piece in pieces {
            insert_committed_region(
                &mut reservation.committed,
                owned,
                CommittedRegion {
                    substituted: true,
                    cow_image: None,
                    demand_zero: false,
                    ..piece
                },
            );
        }
        for entry in &swapped {
            insert_committed_region(
                &mut reservation.committed,
                owned,
                CommittedRegion {
                    range: VirtRange::new(entry.addr, PhysFrame::SIZE),
                    flags: entry.flags,
                    owner: entry.owner,
                    substituted: true,
                    cow_image: None,
                    demand_zero: false,
                },
            );
        }
        Ok(Substituted { swapped, cow_pages })
    }

    /// Validates that `virt` lies inside an existing reservation and does
    /// not overlap any substituted region.
    pub fn precheck_cow_map(&self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        self.ensure_unsubstituted(virt)
    }

    /// Replaces any committed or swapped pages inside `virt` with a
    /// copy-on-write mapping backed by `image`.
    pub fn record_cow_map(
        &mut self,
        virt: VirtRange,
        flags: PageFlags,
        owner: MemoryOwner,
        image: CowImageId,
    ) -> Result<CowMapReplaced, AddressSpaceError> {
        self.precheck_cow_map(virt)?;
        let (reservation, owned) = self.find_mut_with_owned(virt)?;
        let displaced_cow_pages = cow_page_counts(&reservation.committed, virt);
        remove_committed_range(&mut reservation.committed, owned, virt);
        let swapped = take_swapped_range(&mut reservation.swapped, virt);
        insert_committed_region(
            &mut reservation.committed,
            owned,
            CommittedRegion {
                range: virt,
                flags,
                owner,
                substituted: false,
                cow_image: Some(image),
                demand_zero: false,
            },
        );
        Ok(CowMapReplaced {
            swapped,
            displaced_cow_pages,
        })
    }

    /// Transitions the single page at `page_addr` from copy-on-write to a
    /// private committed page, returning the image handle whose mapped-page
    /// count should be decremented by one after shootdown.
    pub fn record_cow_break(
        &mut self,
        page_addr: VirtAddr,
    ) -> Result<CowImageId, AddressSpaceError> {
        let page = VirtRange::new(page_addr, PhysFrame::SIZE);
        let (reservation, owned) = self.find_mut_with_owned(page)?;
        let region = committed_containing(&reservation.committed, page_addr)
            .ok_or(AddressSpaceError::NotCommitted)?;
        let Some(image) = region.cow_image else {
            return Err(AddressSpaceError::NotCommitted);
        };
        if !region.flags.contains(PageFlags::WRITE) {
            return Err(AddressSpaceError::InvalidFlags);
        }
        remove_committed_range(&mut reservation.committed, owned, page);
        insert_committed_region(
            &mut reservation.committed,
            owned,
            CommittedRegion {
                range: page,
                flags: region.flags,
                owner: region.owner,
                substituted: false,
                cow_image: None,
                demand_zero: false,
            },
        );
        Ok(image)
    }

    /// The regions that make up `virt`, clipped to it, when every page
    /// of it is substituted: what a backend needs to put memory back
    /// with the flags and owner each page had.
    ///
    /// [`AddressSpaceError::NotSubstituted`] when any page of `virt` is
    /// not.
    pub fn substituted_regions(
        &self,
        virt: VirtRange,
    ) -> Result<Vec<CommittedRegion>, AddressSpaceError> {
        let reservation = self.find(virt)?;
        if !substituted_regions_cover(&reservation.committed, virt) {
            return Err(AddressSpaceError::NotSubstituted);
        }
        Ok(clipped_regions(&reservation.committed, virt))
    }

    /// Clears the substituted mark on `virt` after the backend put
    /// memory back. The range stays committed with its flags and owner.
    pub fn record_restore(&mut self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        let pieces = self.substituted_regions(virt)?;
        let (reservation, owned) = self.find_mut_with_owned(virt)?;
        remove_committed_range(&mut reservation.committed, owned, virt);
        for piece in pieces {
            insert_committed_region(
                &mut reservation.committed,
                owned,
                CommittedRegion {
                    substituted: false,
                    demand_zero: false,
                    ..piece
                },
            );
        }
        Ok(())
    }

    /// Removes the substituted `virt` from the committed set after the
    /// backend dropped its mapping, leaving it reserved and
    /// uncommitted.
    pub fn record_withdraw(&mut self, virt: VirtRange) -> Result<(), AddressSpaceError> {
        self.substituted_regions(virt)?;
        let (reservation, owned) = self.find_mut_with_owned(virt)?;
        remove_committed_range(&mut reservation.committed, owned, virt);
        Ok(())
    }

    /// Puts `regions` back verbatim as the committed set of `virt`,
    /// undoing a change a backend could not finish.
    pub fn replace_committed(
        &mut self,
        virt: VirtRange,
        regions: &[CommittedRegion],
    ) -> Result<(), AddressSpaceError> {
        let (reservation, owned) = self.find_mut_with_owned(virt)?;
        remove_committed_range(&mut reservation.committed, owned, virt);
        for &region in regions {
            insert_committed_region(&mut reservation.committed, owned, region);
        }
        Ok(())
    }

    /// Range of the reservation containing `virt`, for callers that need
    /// to clip hardware operations to the reservation hull.
    pub fn reservation_range(&self, virt: VirtRange) -> Result<VirtRange, AddressSpaceError> {
        Ok(self.find(virt)?.range)
    }

    /// Classifies a single address as unreserved, reserved, or committed.
    pub fn lookup(&self, addr: VirtAddr) -> ReservationLookup {
        let Some((_, reservation)) = self
            .reservations
            .range(..=addr)
            .next_back()
            .filter(|(_, reservation)| reservation.range.contains(addr))
        else {
            return ReservationLookup::Unreserved;
        };
        match committed_containing(&reservation.committed, addr) {
            Some(region) => ReservationLookup::Committed(region),
            None => ReservationLookup::Reserved,
        }
    }

    /// Snapshots every committed region intersecting `virt`, clipped to
    /// the intersection, without modifying the tracker.
    pub fn committed_intersections(
        &self,
        virt: VirtRange,
    ) -> Result<Vec<CommittedRegion>, AddressSpaceError> {
        let reservation = self.find(virt)?;
        Ok(clipped_regions(&reservation.committed, virt))
    }

    /// Removes and returns the swapped pages inside `virt`, for callers
    /// that are about to drop the range's contents. The tokens are the
    /// caller's to release.
    pub fn take_swap_entries_in(&mut self, virt: VirtRange) -> Vec<SwapEntry> {
        match self.find_mut(virt) {
            Ok(reservation) => take_swapped_range(&mut reservation.swapped, virt),
            Err(_) => Vec::new(),
        }
    }

    /// Removes and returns the committed sub-ranges intersecting `virt`,
    /// for callers that decommit hardware state afterwards, and which of
    /// them were substituted.
    pub fn take_committed_intersections(
        &mut self,
        virt: VirtRange,
    ) -> Result<CommittedRemoval, AddressSpaceError> {
        let (reservation, owned) = self.find_mut_with_owned(virt)?;
        let ranges: Vec<VirtRange> = overlapping_committed(&reservation.committed, virt)
            .filter_map(|region| range_intersection(region.range, virt))
            .collect();
        let substituted = substituted_parts(&reservation.committed, virt);
        let cow_pages = cow_page_counts(&reservation.committed, virt);
        remove_committed_range(&mut reservation.committed, owned, virt);
        Ok(CommittedRemoval {
            ranges,
            substituted,
            cow_pages,
        })
    }

    /// Splits `virt` into already-committed sub-ranges (to re-protect)
    /// and uncommitted gaps (to commit).
    ///
    /// A swapped-out page is committed: it is planned for a protection
    /// change, never for a commit, which would replace its contents with
    /// a zero page and orphan its token.
    pub fn accessibility_plan(
        &self,
        virt: VirtRange,
    ) -> Result<AccessibilityPlan, AddressSpaceError> {
        let reservation = self.find(virt)?;
        let mut plan = AccessibilityPlan {
            protect: Vec::new(),
            commit: Vec::new(),
        };
        let mut cursor = virt.start.raw();
        let end = virt.end().raw();
        while cursor < end {
            if let Some(next) =
                committed_extent_end(&reservation.committed, &reservation.swapped, cursor)
            {
                let next = next.min(end);
                plan.protect
                    .push(VirtRange::new(VirtAddr::new(cursor), next - cursor));
                cursor = next;
                continue;
            }
            let next_committed_start =
                next_committed_extent_start(&reservation.committed, &reservation.swapped, cursor)
                    .filter(|start| *start < end)
                    .unwrap_or(end);
            plan.commit.push(VirtRange::new(
                VirtAddr::new(cursor),
                next_committed_start - cursor,
            ));
            cursor = next_committed_start;
        }
        Ok(plan)
    }

    /// Reuses a released range of at least `byte_len` bytes, splitting
    /// off any leftover back into the free-list.
    pub fn reuse_free_range(&mut self, byte_len: usize) -> Option<VirtRange> {
        let index = self
            .free_list
            .iter()
            .position(|range| range.byte_len >= byte_len)?;
        let mut reused = self.free_list.swap_remove(index);
        if reused.byte_len > byte_len {
            let leftover = VirtRange::new(
                VirtAddr::new(reused.start.raw() + byte_len),
                reused.byte_len - byte_len,
            );
            self.free_list.push(leftover);
            reused.byte_len = byte_len;
        }
        Some(reused)
    }

    /// Returns a released reservation range to the reuse pool.
    pub fn push_free_range(&mut self, range: VirtRange) {
        self.free_list.push(range);
    }

    /// Moves the committed page at `addr` into the swapped set.
    ///
    /// The page must be committed; its flags are captured so
    /// [`Self::take_swap_entry`] can put it back unchanged.
    pub fn record_swap_out(
        &mut self,
        addr: VirtAddr,
        token: SwapToken,
    ) -> Result<PageFlags, AddressSpaceError> {
        let page = VirtRange::new(addr, PhysFrame::SIZE);
        let (reservation, owned) = self.find_mut_with_owned(page)?;
        let region = committed_containing(&reservation.committed, addr)
            .ok_or(AddressSpaceError::NotCommitted)?;
        if region.substituted || region.cow_image.is_some() {
            return Err(AddressSpaceError::Substituted);
        }
        remove_committed_range(&mut reservation.committed, owned, page);
        let entry = SwapEntry {
            addr,
            token,
            flags: region.flags,
            owner: region.owner,
        };
        let previous = reservation.swapped.insert(addr, entry);
        debug_assert!(previous.is_none(), "duplicate swap entry at {addr:?}");
        Ok(region.flags)
    }

    /// Moves the page at `addr` back out of the swapped set and into the
    /// committed set, returning the entry it had.
    pub fn take_swap_entry(&mut self, addr: VirtAddr) -> Result<SwapEntry, AddressSpaceError> {
        self.take_swap_entry_with(addr, false)
    }

    /// Undoes a failed swap-out by returning the page at `addr` to the
    /// committed set while preserving its original `demand_zero` state.
    pub fn undo_swap_out(
        &mut self,
        addr: VirtAddr,
        demand_zero: bool,
    ) -> Result<SwapEntry, AddressSpaceError> {
        self.take_swap_entry_with(addr, demand_zero)
    }

    fn take_swap_entry_with(
        &mut self,
        addr: VirtAddr,
        demand_zero: bool,
    ) -> Result<SwapEntry, AddressSpaceError> {
        let page = VirtRange::new(addr, PhysFrame::SIZE);
        let (reservation, owned) = self.find_mut_with_owned(page)?;
        let entry = reservation
            .swapped
            .remove(&addr)
            .ok_or(AddressSpaceError::NotSwapped)?;
        insert_committed_region(
            &mut reservation.committed,
            owned,
            CommittedRegion {
                range: page,
                flags: entry.flags,
                owner: entry.owner,
                substituted: false,
                cow_image: None,
                demand_zero,
            },
        );
        Ok(entry)
    }

    /// The swap entry for `addr`, without disturbing it.
    pub fn swap_entry(&self, addr: VirtAddr) -> Option<SwapEntry> {
        let page = VirtRange::new(addr, PhysFrame::SIZE);
        self.find(page).ok()?.swapped.get(&addr).copied()
    }

    /// Bytes committed for `owner` across every reservation. Substituted,
    /// unbroken copy-on-write, unowned ([`MemoryOwner::NONE`]), and untouched
    /// demand-zero regions are not counted: their frames are not `owner`'s
    /// private resident memory.
    pub fn owned_resident_bytes(&self, owner: MemoryOwner) -> u64 {
        self.owned_resident_bytes_with(owner, |_| 0)
    }

    /// Like [`Self::owned_resident_bytes`], consulting `count_present_bytes`
    /// for each `demand_zero` region belonging to `owner` so residency reflects
    /// the exact private frames currently faulted into hardware page tables.
    pub fn owned_resident_bytes_with<Count>(
        &self,
        owner: MemoryOwner,
        mut count_present_bytes: Count,
    ) -> u64
    where
        Count: FnMut(VirtRange) -> u64,
    {
        let Some(entry) = self.owned.get(&owner) else {
            return 0;
        };
        let mut total = entry.eager_resident_bytes;
        if entry.demand_zero_regions != 0 {
            for (&(Reverse(byte_len), start), &(_flags, demand_zero)) in &entry.by_size {
                if demand_zero {
                    total += count_present_bytes(VirtRange::new(start, byte_len));
                }
            }
        }
        total
    }

    /// Every committed, unsubstituted, private region with a real owner,
    /// as `(owner, bytes)`: [`Self::owned_resident_bytes`] for every owner
    /// in one walk, the caller summing. Allocates nothing.
    pub fn visit_owned_resident_bytes<Visit>(&self, visit: Visit)
    where
        Visit: FnMut(MemoryOwner, u64),
    {
        self.visit_owned_resident_bytes_with(|_| 0, visit);
    }

    /// Like [`Self::visit_owned_resident_bytes`], consulting
    /// `count_present_bytes` for each `demand_zero` region so each owner's
    /// reported total reflects only materialized private frames.
    pub fn visit_owned_resident_bytes_with<Count, Visit>(
        &self,
        mut count_present_bytes: Count,
        mut visit: Visit,
    ) where
        Count: FnMut(VirtRange) -> u64,
        Visit: FnMut(MemoryOwner, u64),
    {
        for (&owner, entry) in &self.owned {
            let mut total = entry.eager_resident_bytes;
            if entry.demand_zero_regions != 0 {
                for (&(Reverse(byte_len), start), &(_flags, demand_zero)) in &entry.by_size {
                    if demand_zero {
                        total += count_present_bytes(VirtRange::new(start, byte_len));
                    }
                }
            }
            if total != 0 {
                visit(owner, total);
            }
        }
    }

    /// Pages `owner` has swapped out across every reservation.
    pub fn owned_swapped_pages(&self, owner: MemoryOwner) -> usize {
        self.reservations
            .values()
            .flat_map(|reservation| reservation.swapped.values())
            .filter(|entry| entry.owner == owner)
            .count()
    }

    /// Pages swapped out across every reservation and owner.
    pub fn swapped_pages(&self) -> usize {
        self.reservations
            .values()
            .map(|reservation| reservation.swapped.len())
            .sum()
    }

    /// Visits `owner`'s committed regions, largest first, until `visit`
    /// returns `false`. Largest first because a swap-out pass wants the
    /// fewest scans for the most reclaimed pages. Substituted, unbroken
    /// copy-on-write, and unowned ([`MemoryOwner::NONE`]) regions are
    /// skipped: their frames are not private user-pool pages to age or
    /// evict.
    pub fn owned_committed_regions<Visit>(&self, owner: MemoryOwner, mut visit: Visit)
    where
        Visit: FnMut(CommittedRegion) -> bool,
    {
        let Some(entry) = self.owned.get(&owner) else {
            return;
        };
        for (&(Reverse(byte_len), start), &(flags, demand_zero)) in &entry.by_size {
            let region = CommittedRegion {
                range: VirtRange::new(start, byte_len),
                flags,
                owner,
                substituted: false,
                cow_image: None,
                demand_zero,
            };
            if !visit(region) {
                return;
            }
        }
    }

    /// Every owner that currently has resident (unsubstituted, private)
    /// committed pages.
    pub fn owners(&self) -> Vec<MemoryOwner> {
        self.owned.keys().copied().collect()
    }

    fn find(&self, virt: VirtRange) -> Result<&Reservation, AddressSpaceError> {
        find_reservation(&self.reservations, virt)
    }

    fn find_mut(&mut self, virt: VirtRange) -> Result<&mut Reservation, AddressSpaceError> {
        find_reservation_mut(&mut self.reservations, virt)
    }

    fn find_mut_with_owned(
        &mut self,
        virt: VirtRange,
    ) -> Result<(&mut Reservation, &mut BTreeMap<MemoryOwner, OwnerRegions>), AddressSpaceError>
    {
        let reservation = find_reservation_mut(&mut self.reservations, virt)?;
        Ok((reservation, &mut self.owned))
    }
}

/// The parts of `range` that lie outside every range of `excluded`,
/// ascending. `excluded` is ascending and non-overlapping, as
/// [`Decommitted::substituted`] and [`CommittedRemoval::substituted`]
/// are.
///
/// A backend whose unmap refuses a page with no leaf unmaps these
/// instead of `range`, once it has dropped the substituted parts.
pub fn ranges_outside(range: VirtRange, excluded: &[VirtRange]) -> Vec<VirtRange> {
    let mut parts = Vec::new();
    let mut cursor = range.start.raw();
    let end = range.end().raw();
    for hole in excluded {
        let Some(hole) = range_intersection(*hole, range) else {
            continue;
        };
        if cursor < hole.start.raw() {
            parts.push(VirtRange::new(
                VirtAddr::new(cursor),
                hole.start.raw() - cursor,
            ));
        }
        cursor = hole.end().raw();
    }
    if cursor < end {
        parts.push(VirtRange::new(VirtAddr::new(cursor), end - cursor));
    }
    parts
}

/// Rejects empty and misaligned ranges before any bookkeeping.
pub fn validate_range(virt: VirtRange) -> Result<(), AddressSpaceError> {
    if virt.byte_len == 0 {
        return Err(AddressSpaceError::EmptyRange);
    }
    if !virt.is_page_aligned() {
        return Err(AddressSpaceError::Misaligned);
    }
    Ok(())
}

/// Lock-free bump allocator over a fixed user VA window, used when the
/// free-list has no reusable range.
pub struct VaCursor {
    next: AtomicUsize,
    end: usize,
}

impl VaCursor {
    pub const fn new(start: usize, end: usize) -> Self {
        Self {
            next: AtomicUsize::new(start),
            end,
        }
    }

    pub fn carve(&self, byte_len: usize) -> Option<VirtRange> {
        let mut current = self.next.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(byte_len)?;
            if next > self.end {
                return None;
            }
            match self
                .next
                .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(VirtRange::new(VirtAddr::new(current), byte_len)),
                Err(observed) => current = observed,
            }
        }
    }
}

fn find_reservation(
    reservations: &BTreeMap<VirtAddr, Reservation>,
    virt: VirtRange,
) -> Result<&Reservation, AddressSpaceError> {
    reservations
        .range(..=virt.start)
        .next_back()
        .map(|(_, reservation)| reservation)
        .filter(|reservation| range_contains(reservation.range, virt))
        .ok_or(AddressSpaceError::NotReserved)
}

fn find_reservation_mut(
    reservations: &mut BTreeMap<VirtAddr, Reservation>,
    virt: VirtRange,
) -> Result<&mut Reservation, AddressSpaceError> {
    reservations
        .range_mut(..=virt.start)
        .next_back()
        .map(|(_, reservation)| reservation)
        .filter(|reservation| range_contains(reservation.range, virt))
        .ok_or(AddressSpaceError::NotReserved)
}

fn is_indexed_owned(region: CommittedRegion) -> bool {
    !region.owner.is_none() && !region.substituted && region.cow_image.is_none()
}

fn index_owned_region(owned: &mut BTreeMap<MemoryOwner, OwnerRegions>, region: CommittedRegion) {
    if !is_indexed_owned(region) {
        return;
    }
    let entry = owned.entry(region.owner).or_default();
    let previous = entry.by_size.insert(
        (Reverse(region.range.byte_len), region.range.start),
        (region.flags, region.demand_zero),
    );
    debug_assert!(
        previous.is_none(),
        "duplicate owned region index entry at {:?}",
        region.range.start
    );
    if region.demand_zero {
        entry.demand_zero_regions += 1;
    } else {
        entry.eager_resident_bytes += region.range.byte_len as u64;
    }
}

fn unindex_owned_region(owned: &mut BTreeMap<MemoryOwner, OwnerRegions>, region: CommittedRegion) {
    if !is_indexed_owned(region) {
        return;
    }
    let removed = if let Some(entry) = owned.get_mut(&region.owner) {
        let attrs = entry
            .by_size
            .remove(&(Reverse(region.range.byte_len), region.range.start));
        debug_assert_eq!(
            attrs,
            Some((region.flags, region.demand_zero)),
            "owned region index mismatch at {:?}",
            region.range.start
        );
        if region.demand_zero {
            entry.demand_zero_regions -= 1;
        } else {
            entry.eager_resident_bytes -= region.range.byte_len as u64;
        }
        if entry.by_size.is_empty() {
            debug_assert_eq!(entry.eager_resident_bytes, 0);
            debug_assert_eq!(entry.demand_zero_regions, 0);
            owned.remove(&region.owner);
        }
        attrs.is_some()
    } else {
        false
    };
    debug_assert!(
        removed,
        "missing owned region index entry at {:?}",
        region.range.start
    );
}

fn can_coalesce(left: CommittedRegion, right: CommittedRegion) -> bool {
    left.range.end() == right.range.start
        && left.flags == right.flags
        && left.owner == right.owner
        && left.substituted == right.substituted
        && left.cow_image == right.cow_image
        && left.demand_zero == right.demand_zero
}

/// Inserts a non-overlapping committed region, coalescing with its left
/// and right neighbours whenever their attributes match, and keeping the
/// owner index in sync.
fn insert_committed_region(
    committed: &mut BTreeMap<VirtAddr, CommittedRegion>,
    owned: &mut BTreeMap<MemoryOwner, OwnerRegions>,
    mut region: CommittedRegion,
) {
    if region.range.byte_len == 0 {
        return;
    }
    if let Some((&left_key, &left)) = committed.range(..region.range.start).next_back()
        && can_coalesce(left, region)
    {
        committed.remove(&left_key);
        unindex_owned_region(owned, left);
        region.range = VirtRange::new(
            left.range.start,
            left.range.byte_len + region.range.byte_len,
        );
    }
    let right_key = region.range.end();
    if let Some(&right) = committed.get(&right_key)
        && can_coalesce(region, right)
    {
        committed.remove(&right_key);
        unindex_owned_region(owned, right);
        region.range.byte_len += right.range.byte_len;
    }
    let previous = committed.insert(region.range.start, region);
    debug_assert!(
        previous.is_none(),
        "overlapping committed region inserted at {:?}",
        region.range.start
    );
    index_owned_region(owned, region);
}

fn committed_containing(
    committed: &BTreeMap<VirtAddr, CommittedRegion>,
    addr: VirtAddr,
) -> Option<CommittedRegion> {
    committed
        .range(..=addr)
        .next_back()
        .map(|(_, &region)| region)
        .filter(|region| region.range.contains(addr))
}

fn overlapping_committed(
    committed: &BTreeMap<VirtAddr, CommittedRegion>,
    range: VirtRange,
) -> impl Iterator<Item = CommittedRegion> + '_ {
    let prefix = if range.byte_len == 0 {
        None
    } else {
        committed
            .range(..range.start)
            .next_back()
            .map(|(_, &region)| region)
            .filter(|region| region.range.end() > range.start)
    };
    let inner =
        (range.byte_len != 0).then(|| committed.range(range.start..range.end()).map(|(_, &r)| r));
    prefix.into_iter().chain(inner.into_iter().flatten())
}

fn range_contains(outer: VirtRange, inner: VirtRange) -> bool {
    outer.start.raw() <= inner.start.raw() && inner.end().raw() <= outer.end().raw()
}

fn range_intersection(a: VirtRange, b: VirtRange) -> Option<VirtRange> {
    let start = a.start.raw().max(b.start.raw());
    let end = a.end().raw().min(b.end().raw());
    (start < end).then(|| VirtRange::new(VirtAddr::new(start), end - start))
}

/// Where the committed extent containing `cursor` ends: the end of the
/// committed region holding it, or the end of its page when it is a
/// swapped-out one. `None` when `cursor` is uncommitted.
///
/// This is the one definition of "committed" the tracker's coverage
/// checks and its accessibility plan share.
fn committed_extent_end(
    committed: &BTreeMap<VirtAddr, CommittedRegion>,
    swapped: &BTreeMap<VirtAddr, SwapEntry>,
    cursor: usize,
) -> Option<usize> {
    let addr = VirtAddr::new(cursor);
    if let Some(region) = committed_containing(committed, addr) {
        Some(region.range.end().raw())
    } else if swapped.contains_key(&addr) {
        Some(cursor + PhysFrame::SIZE)
    } else {
        None
    }
}

/// The start of the nearest committed extent above `cursor`, a region
/// or a swapped-out page, if any.
fn next_committed_extent_start(
    committed: &BTreeMap<VirtAddr, CommittedRegion>,
    swapped: &BTreeMap<VirtAddr, SwapEntry>,
    cursor: usize,
) -> Option<usize> {
    let after = (Bound::Excluded(VirtAddr::new(cursor)), Bound::Unbounded);
    let next_region = committed.range(after).next().map(|(&start, _)| start.raw());
    let next_swapped = swapped.range(after).next().map(|(&addr, _)| addr.raw());
    match (next_region, next_swapped) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Whether every page of `range` is inside a committed region or is a
/// swapped-out page.
fn committed_or_swapped_cover(
    committed: &BTreeMap<VirtAddr, CommittedRegion>,
    swapped: &BTreeMap<VirtAddr, SwapEntry>,
    range: VirtRange,
) -> bool {
    let mut cursor = range.start.raw();
    let end = range.end().raw();
    while cursor < end {
        let Some(next) = committed_extent_end(committed, swapped, cursor) else {
            return false;
        };
        cursor = next.min(end);
    }
    true
}

/// Whether substituted regions cover every page of `range`.
fn substituted_regions_cover(
    committed: &BTreeMap<VirtAddr, CommittedRegion>,
    range: VirtRange,
) -> bool {
    let mut cursor = range.start.raw();
    let end = range.end().raw();
    for region in overlapping_committed(committed, range) {
        if !region.substituted || region.range.start.raw() > cursor {
            return false;
        }
        cursor = region.range.end().raw().min(end);
        if cursor >= end {
            return true;
        }
    }
    cursor >= end
}

/// Every region intersecting `range`, clipped to it, ascending.
fn clipped_regions(
    committed: &BTreeMap<VirtAddr, CommittedRegion>,
    range: VirtRange,
) -> Vec<CommittedRegion> {
    overlapping_committed(committed, range)
        .filter_map(|region| {
            range_intersection(region.range, range).map(|clip| CommittedRegion {
                range: clip,
                ..region
            })
        })
        .collect()
}

/// The substituted parts of `range`, adjacent ones joined, ascending.
fn substituted_parts(
    committed: &BTreeMap<VirtAddr, CommittedRegion>,
    range: VirtRange,
) -> Vec<VirtRange> {
    let mut parts: Vec<VirtRange> = Vec::new();
    for region in overlapping_committed(committed, range).filter(|region| region.substituted) {
        let Some(clip) = range_intersection(region.range, range) else {
            continue;
        };
        match parts.last_mut() {
            Some(last) if last.end().raw() == clip.start.raw() => {
                last.byte_len += clip.byte_len;
            }
            _ => parts.push(clip),
        }
    }
    parts
}

/// Page counts of each copy-on-write image intersecting `range`.
fn cow_page_counts(
    committed: &BTreeMap<VirtAddr, CommittedRegion>,
    range: VirtRange,
) -> Vec<(CowImageId, usize)> {
    let mut counts: Vec<(CowImageId, usize)> = Vec::new();
    for region in overlapping_committed(committed, range) {
        let Some(id) = region.cow_image else {
            continue;
        };
        if let Some(clip) = range_intersection(region.range, range) {
            add_cow_page_count(&mut counts, id, clip.byte_len / PhysFrame::SIZE);
        }
    }
    counts
}

fn add_cow_page_count(counts: &mut Vec<(CowImageId, usize)>, id: CowImageId, pages: usize) {
    if pages == 0 {
        return;
    }
    if let Some((_, total)) = counts.iter_mut().find(|(existing, _)| *existing == id) {
        *total += pages;
    } else {
        counts.push((id, pages));
    }
}

/// Removes and returns every swap entry inside `range`, ascending.
fn take_swapped_range(
    swapped: &mut BTreeMap<VirtAddr, SwapEntry>,
    range: VirtRange,
) -> Vec<SwapEntry> {
    let mut taken = Vec::new();
    if range.byte_len == 0 || swapped.is_empty() {
        return taken;
    }
    while let Some((&addr, _)) = swapped.range(range.start..range.end()).next() {
        if let Some(entry) = swapped.remove(&addr) {
            taken.push(entry);
        }
    }
    taken
}

fn remove_committed_range(
    committed: &mut BTreeMap<VirtAddr, CommittedRegion>,
    owned: &mut BTreeMap<MemoryOwner, OwnerRegions>,
    range: VirtRange,
) {
    if range.byte_len == 0 {
        return;
    }
    let mut left_split: Option<CommittedRegion> = None;
    let mut right_split: Option<CommittedRegion> = None;

    let straddling_left = committed
        .range(..range.start)
        .next_back()
        .and_then(|(&key, &region)| (region.range.end() > range.start).then_some(key));
    if let Some(key) = straddling_left {
        let region = committed.remove(&key).expect("key just located");
        unindex_owned_region(owned, region);
        left_split = Some(CommittedRegion {
            range: VirtRange::new(
                region.range.start,
                range.start.raw() - region.range.start.raw(),
            ),
            ..region
        });
        if range.end().raw() < region.range.end().raw() {
            right_split = Some(CommittedRegion {
                range: VirtRange::new(range.end(), region.range.end().raw() - range.end().raw()),
                ..region
            });
        }
    }

    if right_split.is_none() {
        while let Some((&key, _)) = committed.range(range.start..range.end()).next() {
            let region = committed.remove(&key).expect("key just located");
            unindex_owned_region(owned, region);
            if range.end().raw() < region.range.end().raw() {
                right_split = Some(CommittedRegion {
                    range: VirtRange::new(
                        range.end(),
                        region.range.end().raw() - range.end().raw(),
                    ),
                    ..region
                });
                break;
            }
        }
    }

    if let Some(left) = left_split {
        let previous = committed.insert(left.range.start, left);
        debug_assert!(previous.is_none());
        index_owned_region(owned, left);
    }
    if let Some(right) = right_split {
        let previous = committed.insert(right.range.start, right);
        debug_assert!(previous.is_none());
        index_owned_region(owned, right);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: usize = 4096;

    fn range(start: usize, pages: usize) -> VirtRange {
        VirtRange::new(VirtAddr::new(start), pages * PAGE)
    }

    fn tracker_with_reservation(start: usize, pages: usize) -> ReservationTracker {
        let mut tracker = ReservationTracker::new();
        tracker.reserve(range(start, pages));
        tracker
    }

    #[test]
    fn commit_precheck_rejects_overlap_and_foreign_ranges() {
        let mut tracker = tracker_with_reservation(0x1_0000, 4);
        tracker
            .record_commit(range(0x1_0000, 2), PageFlags::READ, MemoryOwner::NONE)
            .unwrap();
        assert_eq!(
            tracker.precheck_commit(range(0x1_1000, 2)),
            Err(AddressSpaceError::Overlap)
        );
        assert_eq!(
            tracker.precheck_commit(range(0x9_0000, 1)),
            Err(AddressSpaceError::NotReserved)
        );
        tracker.precheck_commit(range(0x1_2000, 2)).unwrap();
    }

    #[test]
    fn decommit_requires_full_coverage_and_splits_regions() {
        let mut tracker = tracker_with_reservation(0x1_0000, 4);
        tracker
            .record_commit(
                range(0x1_0000, 4),
                PageFlags::READ | PageFlags::WRITE,
                MemoryOwner::NONE,
            )
            .unwrap();
        tracker.record_decommit(range(0x1_1000, 1)).unwrap();
        assert_eq!(
            tracker.record_decommit(range(0x1_1000, 1)).err(),
            Some(AddressSpaceError::NotCommitted)
        );
        assert_eq!(
            tracker.lookup(VirtAddr::new(0x1_1000)),
            ReservationLookup::Reserved
        );
        assert!(matches!(
            tracker.lookup(VirtAddr::new(0x1_0000)),
            ReservationLookup::Committed(_)
        ));
        assert!(matches!(
            tracker.lookup(VirtAddr::new(0x1_2000)),
            ReservationLookup::Committed(_)
        ));
    }

    #[test]
    fn protect_replaces_flags_in_place() {
        let mut tracker = tracker_with_reservation(0x1_0000, 2);
        tracker
            .record_commit(
                range(0x1_0000, 2),
                PageFlags::READ | PageFlags::WRITE,
                MemoryOwner::NONE,
            )
            .unwrap();
        tracker.ensure_committed(range(0x1_0000, 1)).unwrap();
        tracker
            .record_protect(range(0x1_0000, 1), PageFlags::READ)
            .unwrap();
        match tracker.lookup(VirtAddr::new(0x1_0000)) {
            ReservationLookup::Committed(region) => assert_eq!(region.flags, PageFlags::READ),
            other => panic!("expected committed lookup, got {other:?}"),
        }
        match tracker.lookup(VirtAddr::new(0x1_1000)) {
            ReservationLookup::Committed(region) => {
                assert_eq!(region.flags, PageFlags::READ | PageFlags::WRITE);
            }
            other => panic!("expected committed lookup, got {other:?}"),
        }
    }

    #[test]
    fn release_returns_committed_regions_and_frees_range() {
        let mut tracker = tracker_with_reservation(0x1_0000, 4);
        tracker
            .record_commit(range(0x1_0000, 1), PageFlags::READ, MemoryOwner::NONE)
            .unwrap();
        assert_eq!(
            tracker.release(range(0x1_0000, 2)).err(),
            Some(AddressSpaceError::NotReserved),
            "release must match the exact reserved range"
        );
        let released = tracker.release(range(0x1_0000, 4)).unwrap();
        assert_eq!(released.committed.len(), 1);
        assert!(released.swapped.is_empty());
        tracker.push_free_range(range(0x1_0000, 4));
        assert_eq!(tracker.reuse_free_range(2 * PAGE), Some(range(0x1_0000, 2)));
        assert_eq!(tracker.reuse_free_range(2 * PAGE), Some(range(0x1_2000, 2)));
        assert_eq!(tracker.reuse_free_range(PAGE), None);
    }

    #[test]
    fn accessibility_plan_splits_protect_and_commit() {
        let mut tracker = tracker_with_reservation(0x1_0000, 4);
        tracker
            .record_commit(range(0x1_1000, 1), PageFlags::READ, MemoryOwner::NONE)
            .unwrap();
        let plan = tracker.accessibility_plan(range(0x1_0000, 4)).unwrap();
        assert_eq!(plan.protect, [range(0x1_1000, 1)]);
        assert_eq!(plan.commit, [range(0x1_0000, 1), range(0x1_2000, 2)]);
    }

    #[test]
    fn a_swapped_page_is_committed_to_the_plan_and_to_protect() {
        let mut tracker = tracker_with_reservation(0x1_0000, 4);
        tracker
            .record_commit(
                range(0x1_0000, 4),
                PageFlags::READ | PageFlags::WRITE,
                MemoryOwner::NONE,
            )
            .unwrap();
        let token = SwapToken::new(7).unwrap();
        tracker
            .record_swap_out(VirtAddr::new(0x1_1000), token)
            .unwrap();

        let plan = tracker.accessibility_plan(range(0x1_0000, 4)).unwrap();
        assert!(
            plan.commit.is_empty(),
            "a commit over the swapped page would replace its contents"
        );
        assert_eq!(
            plan.protect.iter().map(|r| r.byte_len).sum::<usize>(),
            4 * PAGE
        );

        tracker.ensure_committed(range(0x1_0000, 4)).unwrap();
        tracker
            .record_protect(range(0x1_0000, 4), PageFlags::READ)
            .unwrap();
        let entry = tracker.swap_entry(VirtAddr::new(0x1_1000)).unwrap();
        assert_eq!(entry.token, token);
        assert_eq!(entry.flags, PageFlags::READ, "the entry follows a protect");

        tracker.take_swap_entry(VirtAddr::new(0x1_1000)).unwrap();
        let regions = tracker.committed_intersections(range(0x1_0000, 4)).unwrap();
        assert!(regions.iter().all(|region| region.flags == PageFlags::READ));
    }

    #[test]
    fn decommit_reaches_a_swapped_page_and_returns_its_entry() {
        let mut tracker = tracker_with_reservation(0x1_0000, 3);
        tracker
            .record_commit(range(0x1_0000, 3), PageFlags::READ, MemoryOwner::NONE)
            .unwrap();
        let token = SwapToken::new(9).unwrap();
        tracker
            .record_swap_out(VirtAddr::new(0x1_1000), token)
            .unwrap();
        let decommitted = tracker.record_decommit(range(0x1_0000, 3)).unwrap();
        assert_eq!(
            decommitted
                .swapped
                .iter()
                .map(|e| e.token)
                .collect::<Vec<_>>(),
            [token]
        );
        assert_eq!(tracker.swapped_pages(), 0);
        assert_eq!(
            tracker.lookup(VirtAddr::new(0x1_1000)),
            ReservationLookup::Reserved
        );
    }

    #[test]
    fn the_plan_commits_only_the_uncommitted_gaps_around_a_swapped_page() {
        let mut tracker = tracker_with_reservation(0x1_0000, 5);
        tracker
            .record_commit(range(0x1_2000, 1), PageFlags::READ, MemoryOwner::NONE)
            .unwrap();
        tracker
            .record_swap_out(VirtAddr::new(0x1_2000), SwapToken::new(3).unwrap())
            .unwrap();
        let plan = tracker.accessibility_plan(range(0x1_0000, 5)).unwrap();
        assert_eq!(plan.protect, [range(0x1_2000, 1)]);
        assert_eq!(plan.commit, [range(0x1_0000, 2), range(0x1_3000, 2)]);
    }

    #[test]
    fn take_committed_intersections_clips_and_removes() {
        let mut tracker = tracker_with_reservation(0x1_0000, 4);
        tracker
            .record_commit(range(0x1_0000, 2), PageFlags::READ, MemoryOwner::NONE)
            .unwrap();
        let taken = tracker
            .take_committed_intersections(range(0x1_1000, 3))
            .unwrap();
        assert_eq!(taken.ranges, [range(0x1_1000, 1)]);
        assert!(taken.substituted.is_empty());
        assert!(matches!(
            tracker.lookup(VirtAddr::new(0x1_0000)),
            ReservationLookup::Committed(_)
        ));
        assert_eq!(
            tracker.lookup(VirtAddr::new(0x1_1000)),
            ReservationLookup::Reserved
        );
    }

    const RW: PageFlags = PageFlags::READ.union(PageFlags::WRITE);

    fn owner(raw: u64) -> MemoryOwner {
        MemoryOwner::new(raw)
    }

    /// A four-page reservation committed as two regions with different
    /// owners, like a linear memory that grew once.
    fn grown_tracker() -> ReservationTracker {
        let mut tracker = tracker_with_reservation(0x1_0000, 4);
        tracker
            .record_commit(range(0x1_0000, 2), RW, owner(7))
            .unwrap();
        tracker
            .record_commit(range(0x1_2000, 2), PageFlags::READ, owner(8))
            .unwrap();
        tracker
    }

    #[test]
    fn substitution_requires_committed_unsubstituted_pages() {
        let mut tracker = tracker_with_reservation(0x1_0000, 4);
        tracker
            .record_commit(range(0x1_0000, 2), RW, owner(7))
            .unwrap();
        assert_eq!(
            tracker.record_substitute(range(0x1_1000, 2)),
            Err(AddressSpaceError::NotCommitted),
            "a range that reaches an uncommitted page is refused"
        );
        assert_eq!(
            tracker.record_substitute(range(0x9_0000, 1)),
            Err(AddressSpaceError::NotReserved)
        );
        tracker.record_substitute(range(0x1_1000, 1)).unwrap();
        assert_eq!(
            tracker.record_substitute(range(0x1_0000, 2)),
            Err(AddressSpaceError::Substituted),
            "a range that overlaps a live substitution is refused"
        );
        assert!(matches!(
            tracker.lookup(VirtAddr::new(0x1_0000)),
            ReservationLookup::Committed(CommittedRegion {
                substituted: false,
                ..
            })
        ));
        assert!(matches!(
            tracker.lookup(VirtAddr::new(0x1_1000)),
            ReservationLookup::Committed(CommittedRegion {
                substituted: true,
                ..
            })
        ));
    }

    #[test]
    fn substitution_keeps_flags_and_owner_per_region_and_skips_accounting() {
        let mut tracker = grown_tracker();
        assert_eq!(tracker.owned_resident_bytes(owner(7)), 2 * PAGE as u64);
        tracker.record_substitute(range(0x1_1000, 2)).unwrap();
        // The substituted pages are in both regions: one page of each.
        assert_eq!(tracker.owned_resident_bytes(owner(7)), PAGE as u64);
        assert_eq!(tracker.owned_resident_bytes(owner(8)), PAGE as u64);
        let regions = tracker.substituted_regions(range(0x1_1000, 2)).unwrap();
        assert_eq!(
            regions,
            [
                CommittedRegion {
                    range: range(0x1_1000, 1),
                    flags: RW,
                    owner: owner(7),
                    substituted: true,
                    cow_image: None,
                    demand_zero: false,
                },
                CommittedRegion {
                    range: range(0x1_2000, 1),
                    flags: PageFlags::READ,
                    owner: owner(8),
                    substituted: true,
                    cow_image: None,
                    demand_zero: false,
                },
            ]
        );
        let mut visited = Vec::new();
        tracker.owned_committed_regions(owner(7), |region| {
            visited.push(region.range);
            true
        });
        assert_eq!(
            visited,
            [range(0x1_0000, 1)],
            "scans skip substituted pages"
        );
        assert_eq!(tracker.owners(), [owner(7), owner(8)]);
    }

    #[test]
    fn protect_and_accessibility_plan_treat_substituted_pages_as_committed() {
        let mut tracker = grown_tracker();
        tracker.record_substitute(range(0x1_1000, 2)).unwrap();
        let plan = tracker.accessibility_plan(range(0x1_0000, 4)).unwrap();
        assert!(
            plan.commit.is_empty(),
            "nothing commits over a substitution"
        );
        assert_eq!(
            plan.protect.iter().map(|r| r.byte_len).sum::<usize>(),
            4 * PAGE
        );
        tracker.ensure_committed(range(0x1_0000, 4)).unwrap();
        tracker
            .record_protect(range(0x1_0000, 4), PageFlags::READ)
            .unwrap();
        let regions = tracker.committed_intersections(range(0x1_0000, 4)).unwrap();
        assert!(regions.iter().all(|region| region.flags == PageFlags::READ));
        let substituted: usize = regions
            .iter()
            .filter(|region| region.substituted)
            .map(|region| region.range.byte_len)
            .sum();
        assert_eq!(substituted, 2 * PAGE, "a protection change keeps the mark");
        let owners: Vec<MemoryOwner> = regions
            .iter()
            .filter(|region| region.range.start.raw() == 0x1_2000)
            .map(|region| region.owner)
            .collect();
        assert_eq!(owners, [owner(8)], "and the owner of each region");
    }

    #[test]
    fn decommit_reports_the_substituted_parts_and_take_forgets_them() {
        let mut tracker = grown_tracker();
        tracker.record_substitute(range(0x1_1000, 2)).unwrap();
        let removed = tracker.record_decommit(range(0x1_0000, 4)).unwrap();
        assert!(removed.swapped.is_empty());
        assert_eq!(
            removed.substituted,
            [range(0x1_1000, 2)],
            "adjacent substituted pieces of two regions are one part"
        );
        assert_eq!(
            tracker.lookup(VirtAddr::new(0x1_1000)),
            ReservationLookup::Reserved
        );

        let mut tracker = grown_tracker();
        tracker.record_substitute(range(0x1_0000, 1)).unwrap();
        let removal = tracker
            .take_committed_intersections(range(0x1_0000, 4))
            .unwrap();
        assert_eq!(removal.substituted, [range(0x1_0000, 1)]);
        assert_eq!(
            removal.ranges.iter().map(|r| r.byte_len).sum::<usize>(),
            4 * PAGE
        );
        assert_eq!(tracker.owned_resident_bytes(owner(7)), 0);
    }

    #[test]
    fn release_hands_back_substituted_regions_marked() {
        let mut tracker = grown_tracker();
        tracker.record_substitute(range(0x1_2000, 1)).unwrap();
        let released = tracker.release(range(0x1_0000, 4)).unwrap();
        let marked: Vec<VirtRange> = released
            .committed
            .iter()
            .filter(|region| region.substituted)
            .map(|region| region.range)
            .collect();
        assert_eq!(marked, [range(0x1_2000, 1)]);
    }

    #[test]
    fn partial_decommit_leaves_the_rest_of_a_substitution_substituted() {
        let mut tracker = grown_tracker();
        tracker.record_substitute(range(0x1_0000, 4)).unwrap();
        let removed = tracker.record_decommit(range(0x1_1000, 1)).unwrap();
        assert_eq!(removed.substituted, [range(0x1_1000, 1)]);
        // The two remainders are still substituted and can still be
        // withdrawn, each on its own.
        tracker.record_withdraw(range(0x1_0000, 1)).unwrap();
        tracker.record_restore(range(0x1_2000, 2)).unwrap();
        assert_eq!(
            tracker.record_withdraw(range(0x1_2000, 1)),
            Err(AddressSpaceError::NotSubstituted)
        );
    }

    #[test]
    fn restore_clears_the_mark_and_withdraw_uncommits() {
        let mut tracker = grown_tracker();
        tracker.record_substitute(range(0x1_1000, 2)).unwrap();
        assert_eq!(
            tracker.record_restore(range(0x1_0000, 2)),
            Err(AddressSpaceError::NotSubstituted),
            "a range that is only partly substituted is not restorable"
        );
        tracker.record_restore(range(0x1_1000, 2)).unwrap();
        assert_eq!(
            tracker.record_restore(range(0x1_1000, 2)),
            Err(AddressSpaceError::NotSubstituted)
        );
        assert_eq!(tracker.owned_resident_bytes(owner(7)), 2 * PAGE as u64);
        assert_eq!(tracker.owned_resident_bytes(owner(8)), 2 * PAGE as u64);

        tracker.record_substitute(range(0x1_1000, 2)).unwrap();
        tracker.record_withdraw(range(0x1_1000, 2)).unwrap();
        assert_eq!(
            tracker.lookup(VirtAddr::new(0x1_1000)),
            ReservationLookup::Reserved
        );
        assert_eq!(
            tracker.lookup(VirtAddr::new(0x1_2000)),
            ReservationLookup::Reserved
        );
        // Reserved-uncommitted is what a commit expects to find.
        tracker.precheck_commit(range(0x1_1000, 2)).unwrap();
        assert!(matches!(
            tracker.lookup(VirtAddr::new(0x1_0000)),
            ReservationLookup::Committed(_)
        ));
    }

    #[test]
    fn a_substituted_page_is_never_swapped_out() {
        let mut tracker = tracker_with_reservation(0x1_0000, 2);
        tracker
            .record_commit(range(0x1_0000, 2), RW, owner(7))
            .unwrap();
        tracker.record_substitute(range(0x1_0000, 1)).unwrap();
        let token = SwapToken::new(1).unwrap();
        assert_eq!(
            tracker.record_swap_out(VirtAddr::new(0x1_0000), token),
            Err(AddressSpaceError::Substituted)
        );
        tracker
            .record_swap_out(VirtAddr::new(0x1_1000), token)
            .unwrap();
    }

    #[test]
    fn substitution_covers_swapped_pages_and_keeps_their_flags_and_owner() {
        let mut tracker = grown_tracker();
        let token_a = SwapToken::new(1).unwrap();
        let token_b = SwapToken::new(2).unwrap();
        tracker
            .record_swap_out(VirtAddr::new(0x1_1000), token_a)
            .unwrap();
        tracker
            .record_swap_out(VirtAddr::new(0x1_2000), token_b)
            .unwrap();
        tracker.check_substitutable(range(0x1_0000, 4)).unwrap();
        let substituted = tracker.record_substitute(range(0x1_0000, 4)).unwrap();
        assert!(substituted.cow_pages.is_empty());
        assert_eq!(
            substituted.swapped,
            [
                SwapEntry {
                    addr: VirtAddr::new(0x1_1000),
                    token: token_a,
                    flags: RW,
                    owner: owner(7),
                },
                SwapEntry {
                    addr: VirtAddr::new(0x1_2000),
                    token: token_b,
                    flags: PageFlags::READ,
                    owner: owner(8),
                },
            ],
            "the swap entries come back for the caller to release"
        );
        assert!(
            tracker.take_swap_entries_in(range(0x1_0000, 4)).is_empty(),
            "nothing is left swapped"
        );
        let regions = tracker.substituted_regions(range(0x1_0000, 4)).unwrap();
        let flags_and_owner = |addr: usize| {
            regions
                .iter()
                .find(|region| region.range.contains(VirtAddr::new(addr)))
                .map(|region| (region.flags, region.owner))
        };
        assert_eq!(flags_and_owner(0x1_0000), Some((RW, owner(7))));
        assert_eq!(flags_and_owner(0x1_1000), Some((RW, owner(7))));
        assert_eq!(flags_and_owner(0x1_2000), Some((PageFlags::READ, owner(8))));
        assert_eq!(flags_and_owner(0x1_3000), Some((PageFlags::READ, owner(8))));
        assert_eq!(
            regions.iter().map(|r| r.range.byte_len).sum::<usize>(),
            4 * PAGE
        );
        tracker.record_restore(range(0x1_0000, 4)).unwrap();
        assert_eq!(tracker.owned_resident_bytes(owner(7)), 2 * PAGE as u64);
        assert_eq!(tracker.owned_resident_bytes(owner(8)), 2 * PAGE as u64);
    }

    #[test]
    fn substitution_refuses_a_hole_beside_a_swapped_page_and_changes_nothing() {
        let mut tracker = tracker_with_reservation(0x1_0000, 4);
        tracker
            .record_commit(range(0x1_0000, 3), RW, owner(7))
            .unwrap();
        let token = SwapToken::new(1).unwrap();
        tracker
            .record_swap_out(VirtAddr::new(0x1_1000), token)
            .unwrap();
        // The fourth page was never committed.
        assert_eq!(
            tracker.record_substitute(range(0x1_0000, 4)),
            Err(AddressSpaceError::NotCommitted)
        );
        assert_eq!(
            tracker.take_swap_entries_in(range(0x1_0000, 4)).len(),
            1,
            "the swap entry is still filed"
        );
    }

    #[test]
    fn substitution_refuses_a_substituted_page_beside_a_swapped_one() {
        let mut tracker = tracker_with_reservation(0x1_0000, 3);
        tracker
            .record_commit(range(0x1_0000, 3), RW, owner(7))
            .unwrap();
        tracker.record_substitute(range(0x1_2000, 1)).unwrap();
        let token = SwapToken::new(1).unwrap();
        tracker
            .record_swap_out(VirtAddr::new(0x1_0000), token)
            .unwrap();
        assert_eq!(
            tracker.record_substitute(range(0x1_0000, 3)),
            Err(AddressSpaceError::Substituted)
        );
        assert_eq!(tracker.take_swap_entries_in(range(0x1_0000, 3)).len(), 1);
    }

    #[test]
    fn ranges_outside_cuts_the_excluded_parts_out() {
        let whole = range(0x1_0000, 6);
        assert_eq!(ranges_outside(whole, &[]), [whole]);
        assert_eq!(
            ranges_outside(whole, &[range(0x1_1000, 1), range(0x1_3000, 2)]),
            [range(0x1_0000, 1), range(0x1_2000, 1), range(0x1_5000, 1)]
        );
        assert!(ranges_outside(whole, &[whole]).is_empty());
        assert_eq!(
            ranges_outside(
                range(0x1_2000, 2),
                &[range(0x1_0000, 3), range(0x9_0000, 1)]
            ),
            [range(0x1_3000, 1)],
            "holes outside the range are ignored and straddling ones are clipped"
        );
    }

    #[test]
    fn va_cursor_carves_until_window_end() {
        let cursor = VaCursor::new(0x1_0000, 0x1_0000 + 4 * PAGE);
        assert_eq!(cursor.carve(3 * PAGE), Some(range(0x1_0000, 3)));
        assert_eq!(cursor.carve(2 * PAGE), None);
        assert_eq!(cursor.carve(PAGE), Some(range(0x1_3000, 1)));
    }

    #[test]
    fn cow_map_and_break_track_mapped_pages_and_private_residency() {
        let mut tracker = tracker_with_reservation(0x1_0000, 4);
        let img = CowImageId::new(1).unwrap();
        let replaced = tracker
            .record_cow_map(range(0x1_0000, 4), RW, owner(7), img)
            .unwrap();
        assert!(replaced.swapped.is_empty());
        assert!(replaced.displaced_cow_pages.is_empty());
        // Unbroken CoW pages belong to the shared image, not private owner bytes.
        assert_eq!(tracker.owned_resident_bytes(owner(7)), 0);
        assert_eq!(
            tracker.record_swap_out(VirtAddr::new(0x1_1000), SwapToken::new(1).unwrap()),
            Err(AddressSpaceError::Substituted)
        );

        // Breaking page 1 turns that single page into private resident memory.
        assert_eq!(tracker.record_cow_break(VirtAddr::new(0x1_1000)), Ok(img));
        assert_eq!(tracker.owned_resident_bytes(owner(7)), PAGE as u64);
        assert!(matches!(
            tracker.lookup(VirtAddr::new(0x1_1000)),
            ReservationLookup::Committed(CommittedRegion {
                cow_image: None,
                ..
            })
        ));
        assert!(matches!(
            tracker.lookup(VirtAddr::new(0x1_0000)),
            ReservationLookup::Committed(CommittedRegion {
                cow_image: Some(id),
                ..
            }) if id == img
        ));

        // Partial decommit across pages 0..3 reports 2 unbroken CoW pages
        // (pages 0 and 2); page 1 was already broken.
        let removed = tracker.record_decommit(range(0x1_0000, 3)).unwrap();
        assert_eq!(removed.cow_pages, [(img, 2)]);
        assert_eq!(tracker.owned_resident_bytes(owner(7)), 0);

        // Releasing the reservation reports the 1 remaining CoW page (page 3).
        let released = tracker.release(range(0x1_0000, 4)).unwrap();
        assert_eq!(released.cow_pages(), [(img, 1)]);
        tracker.assert_invariants();
    }

    impl ReservationTracker {
        fn committed_count(&self, reservation_start: usize) -> usize {
            self.reservations
                .get(&VirtAddr::new(reservation_start))
                .expect("reservation present")
                .committed
                .len()
        }

        fn assert_invariants(&self) {
            type OwnerSizeIndex = BTreeMap<(Reverse<usize>, VirtAddr), (PageFlags, bool)>;
            let mut prev_res_end: Option<usize> = None;
            let mut expected_owned: BTreeMap<MemoryOwner, OwnerSizeIndex> = BTreeMap::new();
            let mut expected_eager_bytes: BTreeMap<MemoryOwner, u64> = BTreeMap::new();
            let mut expected_dz_regions: BTreeMap<MemoryOwner, usize> = BTreeMap::new();

            for (&res_key, reservation) in &self.reservations {
                assert_eq!(res_key, reservation.range.start);
                assert!(reservation.range.byte_len > 0);
                if let Some(prev_end) = prev_res_end {
                    assert!(
                        prev_end <= reservation.range.start.raw(),
                        "overlapping reservations"
                    );
                }
                prev_res_end = Some(reservation.range.end().raw());

                let mut prev_region: Option<CommittedRegion> = None;
                for (&reg_key, &region) in &reservation.committed {
                    assert_eq!(reg_key, region.range.start);
                    assert!(region.range.byte_len > 0);
                    assert!(range_contains(reservation.range, region.range));
                    if let Some(prev) = prev_region {
                        assert!(
                            prev.range.end().raw() <= region.range.start.raw(),
                            "overlapping committed regions: {prev:?} vs {region:?}"
                        );
                        assert!(
                            !can_coalesce(prev, region),
                            "adjacent committed regions failed to coalesce: {prev:?} and {region:?}"
                        );
                    }
                    prev_region = Some(region);

                    if is_indexed_owned(region) {
                        let prev = expected_owned.entry(region.owner).or_default().insert(
                            (Reverse(region.range.byte_len), region.range.start),
                            (region.flags, region.demand_zero),
                        );
                        assert!(prev.is_none());
                        if region.demand_zero {
                            *expected_dz_regions.entry(region.owner).or_default() += 1;
                        } else {
                            *expected_eager_bytes.entry(region.owner).or_default() +=
                                region.range.byte_len as u64;
                        }
                    }
                }

                for (&swap_key, &entry) in &reservation.swapped {
                    assert_eq!(swap_key, entry.addr);
                    assert!(reservation.range.contains(entry.addr));
                    assert!(
                        committed_containing(&reservation.committed, entry.addr).is_none(),
                        "swapped page {:?} overlaps committed region",
                        entry.addr
                    );
                }
            }

            assert_eq!(self.owned.len(), expected_owned.len());
            for (&owner, actual) in &self.owned {
                assert!(!owner.is_none());
                assert!(!actual.by_size.is_empty());
                assert_eq!(actual.by_size, expected_owned[&owner]);
                assert_eq!(
                    actual.eager_resident_bytes,
                    expected_eager_bytes.get(&owner).copied().unwrap_or(0)
                );
                assert_eq!(
                    actual.demand_zero_regions,
                    expected_dz_regions.get(&owner).copied().unwrap_or(0)
                );
                assert!(actual.eager_resident_bytes > 0 || actual.demand_zero_regions > 0);
            }
        }
    }

    #[test]
    fn swap_round_trips_coalesce_back_to_original_region_count() {
        const PAGES: usize = 64;
        const BASE: usize = 0x10_0000;
        let mut tracker = tracker_with_reservation(BASE, PAGES);
        tracker
            .record_commit(range(BASE, PAGES), RW, owner(7))
            .unwrap();
        assert_eq!(tracker.committed_count(BASE), 1);
        tracker.assert_invariants();

        // Round 1: swap out all odd pages, then all even pages, then reinstate
        // in reverse address order.
        let mut next_token = 1u32;
        for phase in [1usize, 0usize] {
            for page in (phase..PAGES).step_by(2) {
                let addr = VirtAddr::new(BASE + page * PAGE);
                let token = SwapToken::new(next_token).unwrap();
                next_token += 1;
                assert_eq!(tracker.record_swap_out(addr, token), Ok(RW));
            }
            tracker.assert_invariants();
        }
        assert_eq!(tracker.committed_count(BASE), 0);
        assert_eq!(tracker.swapped_pages(), PAGES);
        assert_eq!(tracker.owned_resident_bytes(owner(7)), 0);

        for page in (0..PAGES).rev() {
            let addr = VirtAddr::new(BASE + page * PAGE);
            tracker.take_swap_entry(addr).unwrap();
        }
        assert_eq!(tracker.committed_count(BASE), 1);
        assert_eq!(tracker.swapped_pages(), 0);
        assert_eq!(
            tracker.owned_resident_bytes(owner(7)),
            (PAGES * PAGE) as u64
        );
        tracker.assert_invariants();

        // Round 2: ten interleaved partial/full round trips using scrambled
        // eviction and reinstatement orders that bridge gaps from both sides.
        for round in 0..10usize {
            let mut evicted = Vec::new();
            for step in 0..PAGES {
                let page = (step * 17 + round * 7) % PAGES;
                if step % 3 == 0 && round % 2 == 0 {
                    continue;
                }
                let addr = VirtAddr::new(BASE + page * PAGE);
                let token = SwapToken::new(next_token).unwrap();
                next_token += 1;
                tracker.record_swap_out(addr, token).unwrap();
                evicted.push(addr);
            }
            tracker.assert_invariants();

            // Reinstate from the middle outwards, alternating left and right.
            let mid = evicted.len() / 2;
            let mut reinstated = 0usize;
            for offset in 0..=mid {
                if let Some(&addr) = evicted.get(mid + offset) {
                    tracker.take_swap_entry(addr).unwrap();
                    reinstated += 1;
                }
                if offset > 0
                    && let Some(&addr) = evicted.get(mid - offset)
                {
                    tracker.take_swap_entry(addr).unwrap();
                    reinstated += 1;
                }
            }
            assert_eq!(reinstated, evicted.len());
            assert_eq!(
                tracker.committed_count(BASE),
                1,
                "round {round} must coalesce back to one region"
            );
            assert_eq!(tracker.swapped_pages(), 0);
            assert_eq!(
                tracker.owned_resident_bytes(owner(7)),
                (PAGES * PAGE) as u64
            );
            tracker.assert_invariants();
        }

        // Round 3: partial eviction, protect a subrange spanning resident and
        // swapped pages, reinstate, then restore uniform flags to coalesce.
        for page in [0usize, 15, 16, 31, 32, 63] {
            let addr = VirtAddr::new(BASE + page * PAGE);
            let token = SwapToken::new(next_token).unwrap();
            next_token += 1;
            tracker.record_swap_out(addr, token).unwrap();
        }
        tracker
            .record_protect(range(BASE + 14 * PAGE, 20), PageFlags::READ)
            .unwrap();
        tracker.assert_invariants();
        for page in [16usize, 15, 31, 32, 0, 63] {
            tracker
                .take_swap_entry(VirtAddr::new(BASE + page * PAGE))
                .unwrap();
        }
        // Three regions: [0..14) RW, [14..34) READ, [34..64) RW.
        assert_eq!(tracker.committed_count(BASE), 3);
        tracker.assert_invariants();

        tracker
            .record_protect(range(BASE + 14 * PAGE, 20), RW)
            .unwrap();
        assert_eq!(tracker.committed_count(BASE), 1);
        tracker.assert_invariants();
    }

    #[test]
    fn coalescing_respects_owner_flags_substitution_and_cow_boundaries() {
        const BASE: usize = 0x20_0000;
        let mut tracker = tracker_with_reservation(BASE, 12);

        // Adjacent commits with identical attributes coalesce.
        tracker.record_commit(range(BASE, 2), RW, owner(7)).unwrap();
        tracker
            .record_commit(range(BASE + 2 * PAGE, 2), RW, owner(7))
            .unwrap();
        assert_eq!(tracker.committed_count(BASE), 1);

        // Different owner stays separate; different flags stay separate.
        tracker
            .record_commit(range(BASE + 4 * PAGE, 2), RW, owner(8))
            .unwrap();
        tracker
            .record_commit(range(BASE + 6 * PAGE, 2), PageFlags::READ, owner(8))
            .unwrap();
        assert_eq!(tracker.committed_count(BASE), 3);
        tracker.assert_invariants();

        // Swap round trips on pages straddling owner and flag boundaries
        // restore each side without merging across boundaries.
        for (idx, page) in [3usize, 4, 5, 6].into_iter().enumerate() {
            let addr = VirtAddr::new(BASE + page * PAGE);
            tracker
                .record_swap_out(addr, SwapToken::new((idx + 1) as u32).unwrap())
                .unwrap();
        }
        tracker.assert_invariants();
        for page in [5usize, 3, 6, 4] {
            tracker
                .take_swap_entry(VirtAddr::new(BASE + page * PAGE))
                .unwrap();
        }
        assert_eq!(tracker.committed_count(BASE), 3);
        tracker.assert_invariants();

        // Protecting [6..8) to RW merges it with [4..6) (same owner 8), not
        // with [0..4) (owner 7).
        tracker
            .record_protect(range(BASE + 6 * PAGE, 2), RW)
            .unwrap();
        assert_eq!(tracker.committed_count(BASE), 2);
        tracker.assert_invariants();

        // Substitution splits, and restore coalesces back to 2 regions.
        tracker
            .record_substitute(range(BASE + 2 * PAGE, 4))
            .unwrap();
        assert_eq!(tracker.committed_count(BASE), 4);
        tracker.assert_invariants();
        tracker.record_restore(range(BASE + 2 * PAGE, 4)).unwrap();
        assert_eq!(tracker.committed_count(BASE), 2);
        tracker.assert_invariants();

        // CoW mapping on [8..12) stays separate from private [4..8), even with
        // identical owner and flags.
        let img = CowImageId::new(42).unwrap();
        tracker
            .record_cow_map(range(BASE + 8 * PAGE, 4), RW, owner(8), img)
            .unwrap();
        assert_eq!(tracker.committed_count(BASE), 3);
        tracker.assert_invariants();

        // Breaking page 8 turns it private and merges it into [4..8) -> [4..9)!
        assert_eq!(
            tracker.record_cow_break(VirtAddr::new(BASE + 8 * PAGE)),
            Ok(img)
        );
        assert_eq!(tracker.committed_count(BASE), 3);
        assert_eq!(tracker.owned_resident_bytes(owner(8)), 5 * PAGE as u64);
        tracker.assert_invariants();

        // Breaking pages 10, 9, 11 coalesces all of owner(8) into one region.
        for page in [10usize, 9, 11] {
            assert_eq!(
                tracker.record_cow_break(VirtAddr::new(BASE + page * PAGE)),
                Ok(img)
            );
        }
        assert_eq!(tracker.committed_count(BASE), 2);
        assert_eq!(tracker.owned_resident_bytes(owner(8)), 8 * PAGE as u64);
        tracker.assert_invariants();

        // replace_committed coalesces restored pieces with neighbours.
        let sub = range(BASE + PAGE, 2);
        let saved = tracker.committed_intersections(sub).unwrap();
        tracker.record_protect(sub, PageFlags::READ).unwrap();
        assert_eq!(tracker.committed_count(BASE), 4);
        tracker.replace_committed(sub, &saved).unwrap();
        assert_eq!(tracker.committed_count(BASE), 2);
        tracker.assert_invariants();
    }

    #[test]
    fn owned_committed_regions_orders_largest_first_across_reservations_and_tracks_mutations() {
        let mut tracker = ReservationTracker::new();
        tracker.reserve(range(0x30_0000, 16));
        tracker.reserve(range(0x10_0000, 16));
        tracker.reserve(range(0x20_0000, 16));

        // Unowned, substituted, and CoW regions must stay out of the owner index.
        tracker
            .record_commit(range(0x10_0000, 6), RW, MemoryOwner::NONE)
            .unwrap();
        tracker
            .record_commit(range(0x10_6000, 3), RW, owner(7))
            .unwrap();
        tracker
            .record_commit(range(0x20_0000, 5), PageFlags::READ, owner(7))
            .unwrap();
        tracker
            .record_commit(range(0x30_0000, 3), RW, owner(7))
            .unwrap();
        tracker
            .record_commit(range(0x30_5000, 4), RW, owner(9))
            .unwrap();
        tracker
            .record_cow_map(
                range(0x20_6000, 4),
                RW,
                owner(7),
                CowImageId::new(1).unwrap(),
            )
            .unwrap();
        tracker.record_substitute(range(0x30_5000, 2)).unwrap();
        tracker.assert_invariants();

        assert_eq!(tracker.owners(), [owner(7), owner(9)]);
        assert_eq!(tracker.owned_resident_bytes(MemoryOwner::NONE), 0);
        assert_eq!(tracker.owned_resident_bytes(owner(7)), 11 * PAGE as u64);
        assert_eq!(tracker.owned_resident_bytes(owner(9)), 2 * PAGE as u64);

        let mut visited_bytes = Vec::new();
        tracker.visit_owned_resident_bytes(|o, bytes| visited_bytes.push((o, bytes)));
        assert_eq!(
            visited_bytes,
            [(owner(7), 11 * PAGE as u64), (owner(9), 2 * PAGE as u64)]
        );

        // Largest first, ascending start on ties (5 pages, then 3 at 0x10_6000,
        // then 3 at 0x30_0000).
        let mut regions = Vec::new();
        tracker.owned_committed_regions(owner(7), |region| {
            regions.push((region.range, region.flags));
            true
        });
        assert_eq!(
            regions,
            [
                (range(0x20_0000, 5), PageFlags::READ),
                (range(0x10_6000, 3), RW),
                (range(0x30_0000, 3), RW),
            ]
        );

        // Early stop when callback returns false.
        let mut stopped = Vec::new();
        tracker.owned_committed_regions(owner(7), |region| {
            stopped.push(region.range);
            false
        });
        assert_eq!(stopped, [range(0x20_0000, 5)]);

        // Swap out the middle page of the 5-page region: splits into two
        // 2-page regions, demoting them below the two 3-page regions.
        tracker
            .record_swap_out(VirtAddr::new(0x20_2000), SwapToken::new(1).unwrap())
            .unwrap();
        tracker.assert_invariants();
        let mut after_split = Vec::new();
        tracker.owned_committed_regions(owner(7), |region| {
            after_split.push(region.range);
            true
        });
        assert_eq!(
            after_split,
            [
                range(0x10_6000, 3),
                range(0x30_0000, 3),
                range(0x20_0000, 2),
                range(0x20_3000, 2),
            ]
        );

        // Reinstating promotes it back to #1.
        tracker.take_swap_entry(VirtAddr::new(0x20_2000)).unwrap();
        tracker.assert_invariants();
        let mut after_coalesce = Vec::new();
        tracker.owned_committed_regions(owner(7), |region| {
            after_coalesce.push(region.range);
            true
        });
        assert_eq!(
            after_coalesce,
            [
                range(0x20_0000, 5),
                range(0x10_6000, 3),
                range(0x30_0000, 3),
            ]
        );

        // Releasing a reservation removes its entries from the owner index.
        tracker.release(range(0x30_0000, 16)).unwrap();
        tracker.assert_invariants();
        assert_eq!(tracker.owners(), [owner(7)]);
        assert_eq!(tracker.owned_resident_bytes(owner(9)), 0);
        assert_eq!(tracker.owned_resident_bytes(owner(7)), 8 * PAGE as u64);
    }

    #[test]
    fn reservation_lookup_and_swapped_range_operations_across_many_reservations() {
        let mut tracker = ReservationTracker::new();
        // Reserve 32 non-adjacent windows out of order.
        for i in 0..32usize {
            let slot = (i * 11) % 32;
            let base = 0x100_0000 + slot * 0x1_0000;
            tracker.reserve(range(base, 8));
        }
        tracker.assert_invariants();

        // Verify lookups inside reservations and in the 8-page gaps between them.
        for slot in 0..32usize {
            let base = 0x100_0000 + slot * 0x1_0000;
            assert_eq!(
                tracker.reservation_range(range(base + 2 * PAGE, 4)),
                Ok(range(base, 8))
            );
            assert_eq!(
                tracker.lookup(VirtAddr::new(base)),
                ReservationLookup::Reserved
            );
            assert_eq!(
                tracker.lookup(VirtAddr::new(base + 8 * PAGE)),
                ReservationLookup::Unreserved
            );
            assert_eq!(
                tracker.reservation_range(range(base + 7 * PAGE, 2)),
                Err(AddressSpaceError::NotReserved)
            );
        }

        // Populate swapped pages in one middle reservation and test range extraction.
        let mid_base = 0x100_0000 + 17 * 0x1_0000;
        tracker
            .record_commit(range(mid_base, 8), RW, owner(3))
            .unwrap();
        for (idx, page) in [1usize, 3, 4, 6].into_iter().enumerate() {
            tracker
                .record_swap_out(
                    VirtAddr::new(mid_base + page * PAGE),
                    SwapToken::new((idx + 10) as u32).unwrap(),
                )
                .unwrap();
        }
        assert_eq!(tracker.owned_swapped_pages(owner(3)), 4);
        assert_eq!(tracker.swapped_pages(), 4);
        assert_eq!(
            tracker
                .swap_entry(VirtAddr::new(mid_base + 4 * PAGE))
                .map(|e| e.token),
            Some(SwapToken::new(12).unwrap())
        );
        assert!(
            tracker
                .swap_entry(VirtAddr::new(mid_base + 2 * PAGE))
                .is_none()
        );

        // accessibility_plan covers all committed and swapped extents for
        // protection without scheduling any commits, keeping swapped pages
        // separate from present regions so backends skip shootdowns on them.
        let plan = tracker.accessibility_plan(range(mid_base, 8)).unwrap();
        assert_eq!(
            plan.protect.iter().map(|r| r.byte_len).sum::<usize>(),
            8 * PAGE
        );
        assert!(plan.commit.is_empty());

        let taken = tracker.take_swap_entries_in(range(mid_base + 2 * PAGE, 4));
        assert_eq!(
            taken.iter().map(|e| e.addr).collect::<Vec<_>>(),
            [
                VirtAddr::new(mid_base + 3 * PAGE),
                VirtAddr::new(mid_base + 4 * PAGE),
            ]
        );
        assert_eq!(tracker.swapped_pages(), 2);
        tracker.assert_invariants();
    }

    #[test]
    fn demand_zero_tracking_coalescing_and_residency_callbacks() {
        const BASE: usize = 0x40_0000;
        let mut tracker = tracker_with_reservation(BASE, 16);

        // Adjacent eager and demand-zero regions must not coalesce.
        tracker.record_commit(range(BASE, 4), RW, owner(7)).unwrap();
        tracker
            .record_demand_zero_commit(range(BASE + 4 * PAGE, 8), RW, owner(7))
            .unwrap();
        tracker
            .record_demand_zero_commit(range(BASE + 12 * PAGE, 4), RW, owner(7))
            .unwrap();
        // The two adjacent demand-zero regions coalesce into one 12-page region.
        assert_eq!(tracker.committed_count(BASE), 2);
        tracker.assert_invariants();

        // Residency callback is invoked ONLY for the demand-zero region.
        let mut queried = Vec::new();
        let bytes = tracker.owned_resident_bytes_with(owner(7), |r| {
            queried.push(r);
            2 * PAGE as u64
        });
        assert_eq!(queried, [range(BASE + 4 * PAGE, 12)]);
        assert_eq!(bytes, 6 * PAGE as u64);

        // `record_protect` preserves `demand_zero`.
        tracker
            .record_protect(range(BASE + 6 * PAGE, 4), PageFlags::READ)
            .unwrap();
        assert_eq!(tracker.committed_count(BASE), 4);
        match tracker.lookup(VirtAddr::new(BASE + 7 * PAGE)) {
            ReservationLookup::Committed(region) => {
                assert!(region.demand_zero);
                assert_eq!(region.flags, PageFlags::READ);
            }
            other => panic!("expected committed demand-zero region, got {other:?}"),
        }
        tracker.assert_invariants();

        // `visit_owned_resident_bytes_with` reports exact eager + callback bytes.
        let mut visited = Vec::new();
        tracker.visit_owned_resident_bytes_with(
            |r| {
                if r.start == VirtAddr::new(BASE + 6 * PAGE) {
                    PAGE as u64
                } else {
                    0
                }
            },
            |o, b| visited.push((o, b)),
        );
        assert_eq!(visited, [(owner(7), 5 * PAGE as u64)]);

        // `take_committed_intersections` removes the three demand-zero subranges cleanly.
        let removal = tracker
            .take_committed_intersections(range(BASE + 4 * PAGE, 12))
            .unwrap();
        assert_eq!(
            removal.ranges,
            [
                range(BASE + 4 * PAGE, 2),
                range(BASE + 6 * PAGE, 4),
                range(BASE + 10 * PAGE, 6),
            ]
        );
        assert_eq!(tracker.owned_resident_bytes(owner(7)), 4 * PAGE as u64);
        tracker.assert_invariants();
    }
}
