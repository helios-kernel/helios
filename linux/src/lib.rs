#![no_std]

//! Linux ABI policy for native execution. The platform owns execution and
//! memory; this crate never dereferences a guest address or selects a backend.
//! Each thread owns its [`syscall::Process`] handle while dispatching a
//! syscall, and threads of one process share their descriptor table, futex
//! queues, program break and process attributes without global state.

#[cfg(feature = "runtime")]
extern crate alloc;

#[cfg(feature = "runtime")]
pub mod abi;
#[cfg(feature = "runtime")]
pub mod elf;
#[cfg(feature = "runtime")]
pub mod seccomp;
#[cfg(feature = "runtime")]
pub mod signal_frame;
#[cfg(feature = "runtime")]
pub mod syscall;

#[cfg(feature = "runtime")]
pub mod stack;

#[cfg(all(test, feature = "runtime"))]
helios_hal::critical_section::set_local_interrupt_mask_impl!(
    helios_hal::critical_section::NoopInterruptMask
);
