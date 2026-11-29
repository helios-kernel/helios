use async_signal::{Signal, Signals};
use std::fmt;
use std::future::Future;
use std::time::Duration;

use async_io::Timer;
use futures_lite::{StreamExt as _, future};

/// The cancellation signal that interrupted a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InterruptSignal {
    SigInt,
    SigTerm,
}

impl InterruptSignal {
    /// Standard POSIX signal exit code (`128 + signal number`).
    pub(crate) const fn exit_code(self) -> u8 {
        match self {
            // SIGINT = 2
            Self::SigInt => 130,
            // SIGTERM = 15
            Self::SigTerm => 143,
        }
    }
}

impl fmt::Display for InterruptSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SigInt => f.write_str("SIGINT"),
            Self::SigTerm => f.write_str("SIGTERM"),
        }
    }
}

pub(crate) enum CommandRun<T> {
    Completed(T),
    Interrupted(InterruptSignal),
}

pub(crate) fn block_on<T>(future: impl Future<Output = T>) -> T {
    async_io::block_on(future)
}

pub(crate) async fn interruptible<T>(
    command: impl Future<Output = T>,
) -> std::io::Result<CommandRun<T>> {
    let mut signals = Signals::new([Signal::Int, Signal::Term])?;
    future::or(
        async move { Ok(CommandRun::Completed(command.await)) },
        async move {
            match signals.next().await {
                Some(Ok(Signal::Int)) => Ok(CommandRun::Interrupted(InterruptSignal::SigInt)),
                Some(Ok(Signal::Term)) => Ok(CommandRun::Interrupted(InterruptSignal::SigTerm)),
                Some(Ok(signal)) => panic!(
                    "unexpected signal while waiting for SIGINT or SIGTERM command \
                     cancellation: {signal:?}"
                ),
                Some(Err(error)) => Err(error),
                None => panic!("signal stream ended while waiting for SIGINT or SIGTERM"),
            }
        },
    )
    .await
}

pub(crate) async fn timeout<T>(duration: Duration, future: impl Future<Output = T>) -> Option<T> {
    future::or(async move { Some(future.await) }, async move {
        Timer::after(duration).await;
        None
    })
    .await
}
