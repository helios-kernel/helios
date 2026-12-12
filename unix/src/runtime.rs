mod descriptor;
mod event;
mod futex;
mod identity;
mod signal;
mod slots;
mod threads;
pub use descriptor::*;
pub use event::*;
pub use futex::*;
pub use identity::*;
pub use signal::*;
pub use slots::*;
pub use threads::*;

/// Adapter-owned execution target. Calls originate in task context, never IRQs.
pub trait InterruptTarget: Clone + Send + Sync {
    fn interrupt(&self);
}

mod readiness;
pub use readiness::*;

mod file_lock;
pub use file_lock::*;

mod memfd;
pub use memfd::*;

mod open_file;
pub use open_file::*;

mod resource;
pub use resource::*;

mod fifo;
pub use fifo::*;

mod pseudo;
pub use pseudo::*;

mod pty;
pub use pty::*;

mod inotify;
pub use inotify::*;

mod socket;
pub use socket::*;

mod timerfd;
pub use timerfd::*;

mod signalfd;
pub use signalfd::*;

mod pidfd;
pub use pidfd::*;

mod nsfd;
pub use nsfd::*;
