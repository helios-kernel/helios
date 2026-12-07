mod compaction_tests;
mod config;
mod console;
#[cfg(test)]
mod cow_tests;
mod cpu;
mod device;
#[cfg(test)]
mod device_tests;
#[cfg(test)]
mod executor_storm_tests;
#[cfg(test)]
mod fiber_stack_tests;
mod freeze_tests;
mod hibernate_tests;
mod host_fs;
#[cfg(test)]
mod init_program;
mod lifecycle_tests;
mod memory_policy_tests;
mod net;
mod oom_killer_tests;
#[cfg(test)]
mod preemption_tests;
mod rtc;
mod runtime;
mod swap;
#[cfg(test)]
mod swap_tests;
mod test_pool;
#[cfg(test)]
mod timer_cross_processor_tests;
mod timer_tests;
mod vmm;

pub use device::{
    HOSTED_DEVICE_INTERRUPT, HOSTED_DEVICE_NAME, device_address_space, device_registers,
    hosted_device_grants, interrupt_controller_counts,
};
pub use swap::{FileSwapBackend, FileSwapError, FileSwapToken};
pub use vmm::HostedAddressSpace;

#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// The processor-local interrupt mask for a hosted kernel.
///
/// A host process has no interrupt handler of its own: nothing preempts
/// a thread here and then allocates on the kernel heap, which is the
/// interleaving the mask exists to break on a real backend. So there is
/// nothing to mask, and the spin lock inside each
/// `IrqSafeMutex` is the whole of the exclusion — which is the same
/// exclusion it provides between processors on bare metal.
///
/// This is a platform fact, not a stub: `mask` reports that interrupts
/// were not enabled because on this platform they never are, and
/// `restore` therefore has nothing to undo.
struct HostedInterruptMask;

impl helios_hal::critical_section::LocalInterruptMask for HostedInterruptMask {
    fn mask() -> bool {
        false
    }

    /// Restores the hosted interrupt state from [`Self::mask`].
    ///
    /// # Safety
    ///
    /// `was_enabled` must be the value returned by the matching
    /// [`Self::mask`] call on this thread (`false` on hosted).
    unsafe fn restore(was_enabled: bool) {
        debug_assert!(
            !was_enabled,
            "the hosted mask never reports interrupts as enabled"
        );
    }
}

helios_hal::critical_section::set_local_interrupt_mask_impl!(HostedInterruptMask);

use std::any::Any;
use std::fmt;

use config::HostedConfig;
use runtime::HostedRuntime;

pub fn main() {
    std::panic::set_hook(Box::new(|info| {
        helios_kernel::panic_log_message(PanicPayload(info.payload()), info.location());
    }));
    HostedRuntime::new(HostedConfig::from_env()).run();
}

struct PanicPayload<'a>(&'a (dyn Any + Send));

impl fmt::Display for PanicPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(message) = self.0.downcast_ref::<&str>() {
            return f.write_str(message);
        }

        if let Some(message) = self.0.downcast_ref::<String>() {
            return f.write_str(message);
        }

        f.write_str("non-string panic payload")
    }
}
