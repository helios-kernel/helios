extern crate alloc;

use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

/// Returns a future that yields execution back to the executor exactly once.
///
/// This is the cooperative scheduling primitive for CPU-bound async work:
/// the current task asks to be polled again soon, but lets other ready tasks
/// run first.
pub fn yield_now() -> YieldNow {
    YieldNow { yielded: false }
}

#[must_use = "futures do nothing unless awaited"]
pub struct YieldNow {
    yielded: bool,
}

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            return Poll::Ready(());
        }

        self.yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// A concrete, heap-pinned future whose construction and [`Future::poll`] are
/// both `#[inline(never)]`.
///
/// Plain `Box::pin(fut)` keeps `F` out of the enclosing future's state machine
/// size, but still evaluates `fut` on the caller's stack and lets fat LTO
/// inline `F::poll` back into the caller across sequential awaits or mutually
/// exclusive `match` arms. Wrapping a large sub-future via [`box_outlined`]
/// isolates both its construction temporary and its poll frame without dynamic
/// dispatch (`dyn Future`), keeping host calls on fiber stacks within
/// [`crate::FIBER_STACK_HOST_RESERVE`].
#[must_use = "futures do nothing unless awaited"]
pub(crate) struct OutlinedFuture<F>(Pin<Box<F>>);

impl<F: Future> Future for OutlinedFuture<F> {
    type Output = F::Output;

    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.as_mut().poll(cx)
    }
}

/// Constructs `build()` inside its own non-inlined stack frame, pins it on the
/// heap, and returns an [`OutlinedFuture`] whose [`Future::poll`] is also
/// non-inlined.
#[inline(never)]
pub(crate) fn box_outlined<F: Future>(build: impl FnOnce() -> F) -> OutlinedFuture<F> {
    OutlinedFuture(Box::pin(build()))
}

#[cfg(test)]
mod tests {
    use core::mem::size_of;

    use super::{OutlinedFuture, box_outlined, yield_now};

    async fn large_state_future(seed: u8) -> u8 {
        let buf = [seed; 16 * 1024];
        yield_now().await;
        buf[0].wrapping_add(buf[buf.len() - 1])
    }

    #[test]
    fn outlined_future_stays_pointer_sized_and_resolves() {
        let future = box_outlined(|| large_state_future(7));
        assert_eq!(size_of_val(&future), size_of::<usize>());
        assert_eq!(
            size_of::<OutlinedFuture<core::future::Ready<()>>>(),
            size_of::<usize>()
        );
        let value = futures_lite::future::block_on(future);
        assert_eq!(value, 14);
    }
}
