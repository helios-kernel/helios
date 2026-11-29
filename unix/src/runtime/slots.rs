use crate::{DescriptorLimit, DescriptorTableError, FreeDescriptorSlots};
use alloc::vec::Vec;

/// Single-owner descriptor-number storage. A cloned table has independent slots;
/// an entry controls which underlying resource a duplicate shares. Mutation is
/// serialized by the process owner and never holds a lock across suspension.
#[derive(Clone)]
pub struct DescriptorSlots<Entry> {
    pub entries: Vec<Option<Entry>>,
    pub free: FreeDescriptorSlots,
    pub limit: DescriptorLimit,
}
impl<Entry> Default for DescriptorSlots<Entry> {
    fn default() -> Self {
        Self::new()
    }
}
impl<Entry> DescriptorSlots<Entry> {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            free: FreeDescriptorSlots::new(),
            limit: DescriptorLimit::DEFAULT,
        }
    }
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            free: FreeDescriptorSlots::with_capacity(capacity),
            limit: DescriptorLimit::DEFAULT,
        }
    }
    pub fn from_entries(entries: Vec<Option<Entry>>) -> Self {
        let mut free = FreeDescriptorSlots::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            if entry.is_none() {
                free.release(index);
            }
        }
        Self {
            entries,
            free,
            limit: DescriptorLimit::DEFAULT,
        }
    }
    pub fn allocate_slot_index(&mut self) -> Result<usize, DescriptorTableError> {
        while let Some(index) = self.free.allocate() {
            if !self.limit.admits(index) {
                self.free.release(index);
                break;
            }
            if self.entries.get(index).is_some_and(Option::is_none) {
                return Ok(index);
            }
        }
        let index = self.entries.len();
        if !self.limit.admits(index) {
            return Err(DescriptorTableError::TooManyDescriptors {
                limit: self.limit.get(),
            });
        }
        self.entries.push(None);
        Ok(index)
    }
    pub fn insert_entry(&mut self, entry: Entry) -> Result<u32, DescriptorTableError> {
        let index = self.allocate_slot_index()?;
        let number = u32::try_from(index).map_err(|_| DescriptorTableError::IndexOverflow)?;
        self.entries[index] = Some(entry);
        Ok(number)
    }
    pub fn target_index(&self, fd: i32) -> Result<usize, DescriptorTableError> {
        usize::try_from(fd)
            .ok()
            .filter(|index| self.limit.admits(*index))
            .ok_or(DescriptorTableError::BadDescriptor(fd as u32))
    }
    pub fn insert_entry_at(&mut self, fd: i32, entry: Entry) -> Result<u32, DescriptorTableError> {
        let to = self.target_index(fd)?;
        if self.entries.len() <= to {
            let previous_len = self.entries.len();
            self.entries.resize_with(to + 1, || None);
            self.free.release_range(previous_len..to);
        }
        self.entries[to] = Some(entry);
        Ok(to as u32)
    }
    /// Allocates the lowest unused descriptor slot at or above `min_fd` within
    /// `self.limit` and inserts `entry` there (POSIX `fcntl(F_DUPFD)` /
    /// `F_DUPFD_CLOEXEC`).
    pub fn insert_entry_from(
        &mut self,
        min_fd: i32,
        entry: Entry,
    ) -> Result<u32, DescriptorTableError> {
        let min_index = usize::try_from(min_fd)
            .map_err(|_| DescriptorTableError::BadDescriptor(min_fd as u32))?;
        if !self.limit.admits(min_index) {
            return Err(DescriptorTableError::TooManyDescriptors {
                limit: self.limit.get(),
            });
        }
        let existing_slot = self
            .entries
            .iter()
            .enumerate()
            .skip(min_index)
            .find_map(|(idx, slot)| (slot.is_none() && self.limit.admits(idx)).then_some(idx));
        let target = if let Some(idx) = existing_slot {
            idx
        } else {
            let idx = self.entries.len().max(min_index);
            if !self.limit.admits(idx) {
                return Err(DescriptorTableError::TooManyDescriptors {
                    limit: self.limit.get(),
                });
            }
            let previous_len = self.entries.len();
            self.entries.resize_with(idx + 1, || None);
            if idx > previous_len {
                self.free.release_range(previous_len..idx);
            }
            idx
        };
        let number = u32::try_from(target).map_err(|_| DescriptorTableError::IndexOverflow)?;
        self.entries[target] = Some(entry);
        Ok(number)
    }

    pub fn get_entry(&self, fd: i32) -> Option<&Entry> {
        usize::try_from(fd)
            .ok()
            .and_then(|index| self.entries.get(index))
            .and_then(Option::as_ref)
    }
    pub fn get_entry_mut(&mut self, fd: i32) -> Option<&mut Entry> {
        usize::try_from(fd)
            .ok()
            .and_then(|index| self.entries.get_mut(index))
            .and_then(Option::as_mut)
    }
    pub fn close(&mut self, fd: i32) -> Result<Entry, DescriptorTableError> {
        let index =
            usize::try_from(fd).map_err(|_| DescriptorTableError::BadDescriptor(fd as u32))?;
        let entry = self
            .entries
            .get_mut(index)
            .and_then(Option::take)
            .ok_or(DescriptorTableError::BadDescriptor(fd as u32))?;
        self.free.release(index);
        Ok(entry)
    }

    /// Moves the open entry at `from` to `to`, closing whatever `to` held and
    /// releasing `from` (plus any sparse gaps below `to`) back to the free set.
    ///
    /// Returns a mutable reference to the moved entry at `to` so callers can
    /// update ABI-specific flags (such as clearing `close_on_exec`).
    pub fn renumber(&mut self, from: i32, to: i32) -> Result<&mut Entry, DescriptorTableError> {
        let to_index = self.target_index(to)?;
        let from_index =
            usize::try_from(from).map_err(|_| DescriptorTableError::BadDescriptor(from as u32))?;
        let entry = self
            .entries
            .get_mut(from_index)
            .and_then(Option::take)
            .ok_or(DescriptorTableError::BadDescriptor(from as u32))?;
        if from_index != to_index {
            if self.entries.len() <= to_index {
                let previous_len = self.entries.len();
                self.entries.resize_with(to_index + 1, || None);
                self.free.release_range(previous_len..to_index);
            }
            self.free.release(from_index);
        }
        self.entries[to_index] = Some(entry);
        Ok(self.entries[to_index]
            .as_mut()
            .expect("renumbered descriptor slot was just populated"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_reuses_lowest_closed_descriptor() {
        let mut slots = DescriptorSlots::new();
        let first = slots.insert_entry("first").unwrap();
        let second = slots.insert_entry("second").unwrap();
        let third = slots.insert_entry("third").unwrap();

        slots.close(third as i32).unwrap();
        slots.close(first as i32).unwrap();

        let reused = slots.insert_entry("reused").unwrap();
        assert_eq!(reused, first);
        assert_eq!(slots.get_entry(second as i32), Some(&"second"));
    }

    #[test]
    fn renumber_moves_descriptor_and_closes_target() {
        let mut slots = DescriptorSlots::new();
        let source = slots.insert_entry("read").unwrap() as i32;
        let target = slots.insert_entry("write").unwrap() as i32;

        slots.renumber(source, target).unwrap();

        assert_eq!(slots.get_entry(source), None);
        assert_eq!(slots.get_entry(target), Some(&"read"));
    }

    #[test]
    fn renumber_to_sparse_target_reuses_lowest_intermediate_slot() {
        let mut slots = DescriptorSlots::new();
        let source = slots.insert_entry("read").unwrap() as i32;

        slots.renumber(source, 9).unwrap();
        let reused = slots.insert_entry("write").unwrap();

        assert_eq!(reused as i32, source);
        assert_eq!(slots.get_entry(9), Some(&"read"));
    }

    #[test]
    fn renumber_past_the_limit_is_bad_descriptor_and_allocates_nothing() {
        let mut slots = DescriptorSlots::new();
        let source = slots.insert_entry("read").unwrap() as i32;

        assert_eq!(
            slots.renumber(source, i32::MAX),
            Err(DescriptorTableError::BadDescriptor(i32::MAX as u32))
        );
        assert_eq!(slots.get_entry(source), Some(&"read"));
        assert_eq!(slots.entries.len(), 1);
    }

    #[test]
    fn renumber_to_the_last_slot_below_the_limit_succeeds() {
        let mut slots = DescriptorSlots::new();
        slots.limit = DescriptorLimit::new(16);
        let source = slots.insert_entry("read").unwrap() as i32;

        slots.renumber(source, 15).unwrap();
        assert_eq!(
            slots.renumber(15, 16),
            Err(DescriptorTableError::BadDescriptor(16))
        );
    }

    #[test]
    fn insert_at_the_limit_is_too_many_descriptors() {
        let mut slots = DescriptorSlots::new();
        slots.limit = DescriptorLimit::new(2);
        let first = slots.insert_entry("first").unwrap();
        slots.insert_entry("second").unwrap();

        assert_eq!(
            slots.insert_entry("third"),
            Err(DescriptorTableError::TooManyDescriptors { limit: 2 })
        );
        assert_eq!(slots.entries.len(), 2);

        slots.close(first as i32).unwrap();
        let reused = slots.insert_entry("reused").unwrap();
        assert_eq!(reused, first);
    }

    #[test]
    fn lowered_limit_keeps_open_descriptors_and_hands_out_no_number_past_it() {
        let mut slots = DescriptorSlots::new();
        for index in 0..4u32 {
            slots.insert_entry(index).unwrap();
        }
        slots.close(3).unwrap();
        slots.limit = DescriptorLimit::new(2);

        assert_eq!(slots.get_entry(2), Some(&2));
        assert_eq!(
            slots.insert_entry(4),
            Err(DescriptorTableError::TooManyDescriptors { limit: 2 })
        );

        slots.limit = DescriptorLimit::new(8);
        assert_eq!(slots.insert_entry(4).unwrap(), 3);
    }

    #[test]
    fn insert_entry_from_respects_floor_gaps_and_limit() {
        let mut slots = DescriptorSlots::<u32>::new();
        slots.limit = DescriptorLimit::new(8);
        assert_eq!(slots.insert_entry(10).unwrap(), 0);
        assert_eq!(slots.insert_entry(11).unwrap(), 1);
        assert_eq!(slots.insert_entry_from(4, 14).unwrap(), 4);
        assert_eq!(slots.insert_entry_from(4, 15).unwrap(), 5);
        // Plain allocation fills the gap below 4 without clobbering 4 or 5.
        assert_eq!(slots.insert_entry(12).unwrap(), 2);
        assert_eq!(slots.insert_entry(13).unwrap(), 3);
        assert_eq!(slots.insert_entry(16).unwrap(), 6);
        assert_eq!(slots.get_entry(4), Some(&14));
        assert_eq!(slots.get_entry(5), Some(&15));
        // Closing 5 lets insert_entry_from(4) reuse 5.
        assert_eq!(slots.close(5).unwrap(), 15);
        assert_eq!(slots.insert_entry_from(4, 25).unwrap(), 5);
        assert_eq!(slots.insert_entry_from(4, 27).unwrap(), 7);
        assert!(matches!(
            slots.insert_entry_from(4, 28),
            Err(DescriptorTableError::TooManyDescriptors { limit: 8 })
        ));
        assert!(matches!(
            slots.insert_entry_from(-1, 29),
            Err(DescriptorTableError::BadDescriptor(_))
        ));
    }
}
