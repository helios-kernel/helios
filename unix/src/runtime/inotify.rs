//! Inotify descriptor contract shared between UNIX descriptor tables and
//! platform filesystem watch implementations.
//!
//! # Concurrency contract
//!
//! Implementations synchronize their internal event queue with a short lock
//! never held across an `.await`, advance their monotonic read epoch on every
//! queued event for edge-triggered `epoll`, and broadcast on their [`Notify`]
//! after releasing the lock.

use alloc::sync::Arc;
use core::task::{Context, Poll};
use helios_sync::{Notify, NotifyWaiter};

use crate::ReadinessEpoch;

/// Size in bytes of the fixed header of Linux `struct inotify_event`
/// (`include/uapi/linux/inotify.h`): `wd (i32) + mask (u32) + cookie (u32) + len (u32)`.
pub const INOTIFY_EVENT_HEADER_LEN: usize = 16;

/// Why reading encoded `struct inotify_event` records from a watcher failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InotifyReadError {
    /// No events are currently queued.
    #[error("inotify event queue is empty")]
    WouldBlock,
    /// Caller buffer is smaller than the next queued event record (`EINVAL`).
    #[error("buffer too small for next inotify event")]
    BufferTooSmall,
}

/// Returns the encoded byte length of one `struct inotify_event` carrying a
/// filename of `name_len` bytes (excluding any NUL terminator).
///
/// Matches Linux `fs/notify/inotify/inotify_user.c` `round_event_name_len`:
/// empty names encode with `len = 0` (16 bytes total); non-empty names include
/// at least one trailing NUL byte and are rounded up to a multiple of
/// [`INOTIFY_EVENT_HEADER_LEN`] (16 bytes).
pub const fn inotify_event_encoded_len(name_len: usize) -> usize {
    if name_len == 0 {
        INOTIFY_EVENT_HEADER_LEN
    } else {
        let padded =
            (name_len + 1 + (INOTIFY_EVENT_HEADER_LEN - 1)) & !(INOTIFY_EVENT_HEADER_LEN - 1);
        INOTIFY_EVENT_HEADER_LEN + padded
    }
}

/// Encodes one `struct inotify_event` into `dst` and returns the bytes written.
///
/// Caller must ensure `dst.len() >= inotify_event_encoded_len(name.len())`.
pub fn encode_inotify_event(wd: i32, mask: u32, cookie: u32, name: &[u8], dst: &mut [u8]) -> usize {
    let total = inotify_event_encoded_len(name.len());
    debug_assert!(dst.len() >= total);
    let padded_name_len = (total - INOTIFY_EVENT_HEADER_LEN) as u32;
    dst[0..4].copy_from_slice(&wd.to_le_bytes());
    dst[4..8].copy_from_slice(&mask.to_le_bytes());
    dst[8..12].copy_from_slice(&cookie.to_le_bytes());
    dst[12..16].copy_from_slice(&padded_name_len.to_le_bytes());
    if !name.is_empty() {
        dst[16..16 + name.len()].copy_from_slice(name);
        dst[16 + name.len()..total].fill(0);
    }
    total
}

/// Platform-backed filesystem watcher stored inside `FileDescriptor::Inotify`.
pub trait InotifyWatcher: Clone + Send + Sync + 'static {
    fn readiness_epoch(&self) -> ReadinessEpoch;
    fn is_readable(&self) -> bool;
    /// Total encoded byte size of all currently queued `struct inotify_event`
    /// records (`ioctl(FIONREAD)`).
    fn readable_bytes(&self) -> usize;
    /// Encoded byte size of the next queued `struct inotify_event`, or `None`
    /// if the queue is empty.
    fn next_event_len(&self) -> Option<usize>;
    fn notify(&self) -> Arc<Notify>;
    fn wait_state(&self) -> NotifyWaiter {
        self.notify().waiter()
    }
    fn poll_changed(&self, cx: &mut Context<'_>, wait: &mut NotifyWaiter) -> Poll<()> {
        self.notify().poll_notified(cx, wait)
    }
    fn try_read_events(&self, dst: &mut [u8]) -> Result<usize, InotifyReadError>;
}

/// Inert watcher placeholder for resource sets without filesystem watch backing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoInotify;

impl InotifyWatcher for NoInotify {
    fn readiness_epoch(&self) -> ReadinessEpoch {
        ReadinessEpoch::default()
    }
    fn is_readable(&self) -> bool {
        false
    }
    fn readable_bytes(&self) -> usize {
        0
    }
    fn next_event_len(&self) -> Option<usize> {
        None
    }
    fn notify(&self) -> Arc<Notify> {
        Arc::new(Notify::new())
    }
    fn try_read_events(&self, _dst: &mut [u8]) -> Result<usize, InotifyReadError> {
        Err(InotifyReadError::WouldBlock)
    }
}
