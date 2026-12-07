use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU32;
use core::sync::atomic::{AtomicU32, Ordering};

use super::stack::{Links, ReturnStack};

struct VecLinks(Vec<AtomicU32>);

impl VecLinks {
    fn new(count: usize) -> Self {
        Self((0..=count).map(|_| AtomicU32::new(0)).collect())
    }
}

impl Links for VecLinks {
    fn next_of(&self, handle: NonZeroU32) -> Option<NonZeroU32> {
        NonZeroU32::new(self.0[handle.get() as usize].load(Ordering::Acquire))
    }

    fn set_next(&self, handle: NonZeroU32, next: Option<NonZeroU32>) {
        self.0[handle.get() as usize].store(next.map_or(0, NonZeroU32::get), Ordering::Release);
    }
}

fn nz(raw: u32) -> NonZeroU32 {
    NonZeroU32::new(raw).expect("non-zero test handle")
}

#[test]
fn empty_stack_returns_empty_chain() {
    let links = VecLinks::new(4);
    let stack = ReturnStack::new();
    let mut chain = stack.take_all();
    assert!(chain.is_empty());
    assert_eq!(chain.pop(&links), None);
}

#[test]
fn push_and_take_all_yields_lifo_and_empties_stack() {
    let links = VecLinks::new(8);
    let stack = ReturnStack::new();
    for i in 1..=5 {
        stack.push(&links, nz(i));
    }

    let mut chain = stack.take_all();
    let mut popped = Vec::new();
    while let Some(handle) = chain.pop(&links) {
        popped.push(handle.get());
    }
    assert_eq!(popped, vec![5, 4, 3, 2, 1]);
    assert!(stack.take_all().is_empty());
}

#[test]
fn handles_can_be_reused_after_take_all() {
    let links = VecLinks::new(4);
    let stack = ReturnStack::new();
    stack.push(&links, nz(1));
    stack.push(&links, nz(2));
    let mut first = stack.take_all();
    assert_eq!(first.pop(&links), Some(nz(2)));
    assert_eq!(first.pop(&links), Some(nz(1)));
    assert_eq!(first.pop(&links), None);

    stack.push(&links, nz(2));
    stack.push(&links, nz(1));
    let mut second = stack.take_all();
    assert_eq!(second.pop(&links), Some(nz(1)));
    assert_eq!(second.pop(&links), Some(nz(2)));
    assert_eq!(second.pop(&links), None);
}
