//! Reference-counted copy-on-write frame images shared by bare-metal
//! [`AddressSpace`](helios_hal::vmm::AddressSpace) backends.
//!
//! Each image owns an immutable slice of physical frames populated from
//! caller bytes. Mapping an image into a reservation increments its
//! `mapped_pages` count; breaking a page on write, unmapping a range, or
//! substituting over a range decrements it. Dropping the caller's handle
//! clears `handle_alive`. The physical frames are returned to the backend
//! for deallocation only once both `handle_alive` is false and
//! `mapped_pages` reaches zero — and always *after* the backend has
//! completed its TLB shootdown for the final unmapped or rewritten leaf.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{AddressSpaceError, CowImageId};

/// Lock-free classification of a present write fault on a user virtual
/// address, returned by a backend's page-table walker from trap context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteFaultAction {
    /// The leaf is a present copy-on-write mapping; resolve it from a
    /// context where the address-space lock and TLB shootdown can run.
    CopyOnWrite,
    /// The leaf is already present and writable (for example another
    /// processor just resolved the same copy-on-write page); flush the
    /// local TLB for this page and retry.
    StaleTlb,
    /// Not a copy-on-write or stale-TLB write fault; hand to the runtime.
    Unhandled,
}

struct CowImageEntry {
    frames: Box<[PhysFrame]>,
    handle_alive: bool,
    mapped_pages: usize,
}

/// Per-address-space registry of copy-on-write frame images.
///
/// Guarded by the owning backend's reservation lock so reservation
/// updates and image reference counts stay consistent without a second
/// lock.
#[derive(Default)]
pub struct CowImageTable {
    next_id: u64,
    entries: BTreeMap<CowImageId, CowImageEntry>,
}

impl CowImageTable {
    pub const fn new() -> Self {
        Self {
            next_id: 0,
            entries: BTreeMap::new(),
        }
    }

    /// Registers a newly populated image with `handle_alive = true` and
    /// zero active mappings.
    pub fn insert(&mut self, frames: Box<[PhysFrame]>) -> CowImageId {
        assert!(!frames.is_empty(), "a copy-on-write image cannot be empty");
        self.next_id = self
            .next_id
            .checked_add(1)
            .expect("copy-on-write image id overflow");
        let id = CowImageId::new(self.next_id).expect("next_id is non-zero");
        let previous = self.entries.insert(
            id,
            CowImageEntry {
                frames,
                handle_alive: true,
                mapped_pages: 0,
            },
        );
        debug_assert!(previous.is_none());
        id
    }

    /// Returns the frames of `id` when its caller handle is still live.
    pub fn frames_if_live(&self, id: CowImageId) -> Result<&[PhysFrame], AddressSpaceError> {
        let entry = self
            .entries
            .get(&id)
            .filter(|entry| entry.handle_alive)
            .ok_or(AddressSpaceError::InvalidCowImage)?;
        Ok(&entry.frames)
    }

    /// Records `pages` newly installed copy-on-write leaves referencing `id`.
    pub fn add_mapped_pages(&mut self, id: CowImageId, pages: usize) {
        let entry = self
            .entries
            .get_mut(&id)
            .expect("copy-on-write image must exist while mapping it");
        entry.mapped_pages = entry
            .mapped_pages
            .checked_add(pages)
            .expect("copy-on-write mapped page count overflow");
    }

    /// Releases `pages` leaves for each `(id, pages)` pair and returns the
    /// backing frames of every image whose handle is already dropped and
    /// whose last mapping just went away.
    pub fn release_mapped_pages(
        &mut self,
        released: &[(CowImageId, usize)],
    ) -> Vec<Box<[PhysFrame]>> {
        let mut to_free = Vec::new();
        for &(id, pages) in released {
            if pages == 0 {
                continue;
            }
            let remove = {
                let entry = self
                    .entries
                    .get_mut(&id)
                    .expect("copy-on-write image entry must outlive every mapping");
                entry.mapped_pages = entry
                    .mapped_pages
                    .checked_sub(pages)
                    .expect("copy-on-write mapped page count underflow");
                !entry.handle_alive && entry.mapped_pages == 0
            };
            if remove && let Some(entry) = self.entries.remove(&id) {
                to_free.push(entry.frames);
            }
        }
        to_free
    }

    /// Drops the caller's handle to `id`. Returns its backing frames
    /// immediately when no mapping still references them.
    pub fn release_handle(
        &mut self,
        id: CowImageId,
    ) -> Result<Option<Box<[PhysFrame]>>, AddressSpaceError> {
        let remove = {
            let entry = self
                .entries
                .get_mut(&id)
                .filter(|entry| entry.handle_alive)
                .ok_or(AddressSpaceError::InvalidCowImage)?;
            entry.handle_alive = false;
            entry.mapped_pages == 0
        };
        if remove {
            Ok(self.entries.remove(&id).map(|entry| entry.frames))
        } else {
            Ok(None)
        }
    }

    /// Number of images whose caller handle is still live.
    pub fn live_image_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.handle_alive)
            .count()
    }

    /// Total number of images still retaining frames (including released
    /// handles that still have active mappings).
    pub fn retained_image_count(&self) -> usize {
        self.entries.len()
    }
}
