#![no_std]
#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::missing_safety_doc,
    clippy::borrow_as_ptr,
    clippy::ptr_as_ptr,
    clippy::cast_ptr_alignment,
    clippy::transmute_ptr_to_ptr
)]
//! Executor-independent async synchronization shared by kernel mechanisms and
//! optional compatibility services. Every primitive states its SMP contract.
#[cfg(feature = "runtime")]
mod runtime;
#[cfg(feature = "runtime")]
pub use runtime::*;

extern crate alloc;
#[cfg(test)]
extern crate std;

#[cfg(feature = "runtime")]
mod byte_channel;
#[cfg(feature = "runtime")]
pub use byte_channel::*;

#[cfg(feature = "runtime")]
mod sync_prim;

#[cfg(feature = "runtime")]
mod wait_list;

#[cfg(all(test, feature = "runtime"))]
mod test_interrupt_mask {
    use core::cell::Cell;

    #[cfg(not(loom))]
    std::thread_local! {
        static LOCAL_DEPTH: Cell<usize> = const { Cell::new(0) };
        static LOCAL_MASK_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    #[cfg(loom)]
    loom::thread_local! {
        static LOCAL_DEPTH: Cell<usize> = Cell::new(0);
        static LOCAL_MASK_CALLS: Cell<usize> = Cell::new(0);
    }

    pub(crate) struct CountingInterruptMask;

    impl helios_hal::critical_section::LocalInterruptMask for CountingInterruptMask {
        fn mask() -> bool {
            LOCAL_MASK_CALLS.with(|calls| calls.set(calls.get() + 1));
            LOCAL_DEPTH.with(|depth| {
                let prev = depth.get();
                depth.set(prev + 1);
                prev == 0
            })
        }

        unsafe fn restore(was_enabled: bool) {
            LOCAL_DEPTH.with(|depth| {
                let prev = depth.get();
                assert!(prev > 0, "local interrupt mask depth underflowed");
                let next = prev - 1;
                depth.set(next);
                assert_eq!(
                    was_enabled,
                    next == 0,
                    "local interrupt mask restore token did not match nesting depth"
                );
            });
        }
    }

    pub(crate) fn current_thread_mask_depth() -> usize {
        LOCAL_DEPTH.with(Cell::get)
    }

    pub(crate) fn current_thread_mask_calls() -> usize {
        LOCAL_MASK_CALLS.with(Cell::get)
    }

    helios_hal::critical_section::set_local_interrupt_mask_impl!(CountingInterruptMask);
}
