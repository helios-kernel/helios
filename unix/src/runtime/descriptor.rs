extern crate alloc;

use alloc::collections::BinaryHeap;
use core::cmp::Reverse;

use heapless::binary_heap::{BinaryHeap as InlineBinaryHeap, Min};
use thiserror::Error;

const INLINE_FREE_DESCRIPTOR_SLOTS: usize = 32;

/// How many descriptor numbers a table hands out: a descriptor number is
/// valid only below the limit, which is what bounds the table's storage.
/// It is an operator setting; the table's owner sets it, and nothing here
/// caps the value it is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DescriptorLimit(usize);

impl DescriptorLimit {
    /// 1024 is the soft `RLIMIT_NOFILE` a new process starts with on Linux,
    /// the system the POSIX guest programs are ported from.
    pub const DEFAULT: Self = Self(1024);

    pub const fn new(limit: usize) -> Self {
        Self(limit)
    }

    pub const fn get(self) -> usize {
        self.0
    }

    /// Whether the descriptor number `index` lies below the limit.
    pub const fn admits(self, index: usize) -> bool {
        index < self.0
    }
}

impl Default for DescriptorLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum DescriptorTableError {
    /// The descriptor is not open, or its number is at or past the limit
    /// (`EBADF`).
    #[error("bad descriptor {0}")]
    BadDescriptor(u32),
    #[error("descriptor index overflows usize")]
    IndexOverflow,
    /// No descriptor number below the limit is free (`EMFILE`).
    #[error("no free descriptor below the limit of {limit}")]
    TooManyDescriptors { limit: usize },
}

#[derive(Clone)]
pub struct FreeDescriptorSlots {
    inline: InlineBinaryHeap<usize, Min, INLINE_FREE_DESCRIPTOR_SLOTS>,
    overflow: BinaryHeap<Reverse<usize>>,
}

impl FreeDescriptorSlots {
    pub const fn new() -> Self {
        Self {
            inline: InlineBinaryHeap::new(),
            overflow: BinaryHeap::new(),
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let mut slots = Self::new();
        if capacity > INLINE_FREE_DESCRIPTOR_SLOTS {
            slots
                .overflow
                .reserve_exact(capacity - INLINE_FREE_DESCRIPTOR_SLOTS);
        }
        slots
    }

    pub fn release(&mut self, index: usize) {
        if let Err(index) = self.inline.push(index) {
            self.overflow.push(Reverse(index));
        }
    }

    pub fn release_range(&mut self, range: core::ops::Range<usize>) {
        if range.len() > INLINE_FREE_DESCRIPTOR_SLOTS {
            self.overflow.reserve_exact(range.len());
            self.overflow.extend(range.map(Reverse));
            return;
        }
        for index in range {
            self.release(index);
        }
    }

    pub fn allocate(&mut self) -> Option<usize> {
        match (
            self.inline.peek().copied(),
            self.overflow.peek().map(|Reverse(index)| *index),
        ) {
            (Some(inline), Some(overflow)) if inline <= overflow => self.inline.pop(),
            (Some(_), None) => self.inline.pop(),
            (_, Some(_)) => self.overflow.pop().map(|Reverse(index)| index),
            (None, None) => None,
        }
    }
}

impl Default for FreeDescriptorSlots {
    fn default() -> Self {
        Self::new()
    }
}
