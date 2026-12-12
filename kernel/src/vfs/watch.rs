//! Safe, async-first filesystem mutation watch service (`FsWatchService`,
//! `FsWatcher`, `WatchHandle`, `FsEvent`, `FsWatchHub`).
//!
//! This module implements the shared kernel VFS event notification primitive
//! bridged both to the capability-gated WIT interface (`helios:system/fs-watch`)
//! and to the Linux `inotify(7)` ABI.
//!
//! # Concurrency contract
//!
//! - **Zero-lock fast path for unwatched filesystems.** Every [`FsWatchHub`]
//!   keeps an `AtomicBool` (`active`) tracking whether any live watch is
//!   attached. Mutation paths check [`FsWatchHub::has_watches`] with an
//!   `Acquire` load and skip locking and event allocation completely when no
//!   watcher is subscribed.
//! - **Strict non-nested lock discipline.** [`FsWatchHub`] and [`FsWatcher`]
//!   each guard their internal tables with a short synchronous `spin::Mutex`
//!   that is never held across an `.await` and never reached from an interrupt
//!   handler. Neither lock is ever acquired while holding the other: hub
//!   mutations collect matching watcher references, release the hub lock, and
//!   deliver to each watcher independently; watcher teardown removes its local
//!   entries, releases the watcher lock, and detaches from each hub afterward.
//! - **Signal-before-test async waiting.** [`FsWatcher::next_event`] and
//!   [`FsWatcher::read_events`] arm their [`helios_sync::Notify`] waiter before
//!   probing the queue, and publishers call `notify_all()` after dropping the
//!   watcher lock, so no wakeup can be lost across SMP processors.
//! - **Bounded memory and isolation.** Every watcher enforces a bounded event
//!   queue (`max_queued_events`) with explicit [`FsEventMask::Q_OVERFLOW`]
//!   reporting, and every [`FsWatchService`] bounds active instances
//!   (`max_instances`) and total watches (`max_watches`). Hubs belong to
//!   individual filesystem instances, so isolated containers and separate
//!   mounts never observe each other's events.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc as SharedArc, Weak as SharedWeak};
use alloc::vec::Vec;
use core::num::NonZeroI32;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use bitflags::bitflags;
use hashbrown::{HashMap, HashSet};
use helios_hal::fs::{FsError, NodeId};
use helios_sync::{Notify, NotifyWaiter};
use spin::Mutex;
use thiserror::Error;

/// Default maximum live [`FsWatcher`] instances per [`FsWatchService`]
/// (matches Linux `fs.inotify.max_user_instances`).
pub const DEFAULT_MAX_INSTANCES: usize = 128;

/// Default maximum active watches across all watchers of one [`FsWatchService`]
/// (matches Linux `fs.inotify.max_user_watches`).
pub const DEFAULT_MAX_WATCHES: usize = 8192;

/// Default maximum queued events per [`FsWatcher`] before emitting
/// [`FsEventMask::Q_OVERFLOW`] (matches Linux `fs.inotify.max_queued_events`).
pub const DEFAULT_MAX_QUEUED_EVENTS: usize = 16384;

/// Resource limits enforced by one [`FsWatchService`] (per container or
/// component instance).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchLimits {
    pub max_instances: usize,
    pub max_watches: usize,
    pub max_queued_events: usize,
}

impl Default for WatchLimits {
    fn default() -> Self {
        Self {
            max_instances: DEFAULT_MAX_INSTANCES,
            max_watches: DEFAULT_MAX_WATCHES,
            max_queued_events: DEFAULT_MAX_QUEUED_EVENTS,
        }
    }
}

bitflags! {
    /// Event kinds subscribed to or delivered by [`FsWatcher`].
    ///
    /// Bit assignments match Linux `include/uapi/linux/inotify.h` so translation
    /// between the VFS watch service and Linux `inotify` is lossless.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct FsEventMask: u32 {
        /// File was read or directory was listed.
        const ACCESS        = 0x0000_0001;
        /// File contents were written or truncated.
        const MODIFY        = 0x0000_0002;
        /// Metadata changed (permissions, owner, timestamps, xattrs, link count).
        const ATTRIB        = 0x0000_0004;
        /// File opened for writing was closed.
        const CLOSE_WRITE   = 0x0000_0008;
        /// File or directory not opened for writing was closed.
        const CLOSE_NOWRITE = 0x0000_0010;
        /// File or directory was opened.
        const OPEN          = 0x0000_0020;
        /// Entry was moved out of a watched directory.
        const MOVED_FROM    = 0x0000_0040;
        /// Entry was moved into a watched directory.
        const MOVED_TO      = 0x0000_0080;
        /// Child entry was created in a watched directory.
        const CREATE        = 0x0000_0100;
        /// Child entry was deleted from a watched directory.
        const DELETE        = 0x0000_0200;
        /// Watched object itself was deleted.
        const DELETE_SELF   = 0x0000_0400;
        /// Watched object itself was moved.
        const MOVE_SELF     = 0x0000_0800;

        /// Backing filesystem was unmounted; watch has been removed.
        const UNMOUNT       = 0x0000_2000;
        /// Watcher event queue overflowed and one or more events were dropped.
        const Q_OVERFLOW    = 0x0000_4000;
        /// Watch was removed (explicitly, on delete-self, unmount, or oneshot).
        const IGNORED       = 0x0000_8000;
        /// Subject of this event is a directory.
        const ISDIR         = 0x4000_0000;

        /// All subscribable event bits.
        const ALL_EVENTS = Self::ACCESS.bits()
            | Self::MODIFY.bits()
            | Self::ATTRIB.bits()
            | Self::CLOSE_WRITE.bits()
            | Self::CLOSE_NOWRITE.bits()
            | Self::OPEN.bits()
            | Self::MOVED_FROM.bits()
            | Self::MOVED_TO.bits()
            | Self::CREATE.bits()
            | Self::DELETE.bits()
            | Self::DELETE_SELF.bits()
            | Self::MOVE_SELF.bits();
    }
}

/// Options controlling how a watch is registered on an [`FsWatcher`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WatchOptions {
    /// Fail with [`WatchError::NotDirectory`] if the target is not a directory.
    pub only_dir: bool,
    /// Do not follow a trailing symbolic link when resolving the target path.
    pub dont_follow: bool,
    /// Suppress child events once the child has been unlinked from the directory.
    pub excl_unlink: bool,
    /// OR the new mask into an existing watch on the same node instead of replacing it.
    pub mask_add: bool,
    /// Fail with [`WatchError::WatchExists`] if this watcher already watches the node.
    pub mask_create: bool,
    /// Automatically remove the watch after delivering its first matching event.
    pub oneshot: bool,
}

/// Positive watch descriptor unique within one [`FsWatcher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WatchId(NonZeroI32);

impl WatchId {
    /// Wraps a positive watch descriptor value (`>= 1`).
    pub const fn new(raw: i32) -> Option<Self> {
        if raw > 0 {
            match NonZeroI32::new(raw) {
                Some(nz) => Some(Self(nz)),
                None => None,
            }
        } else {
            None
        }
    }

    /// The positive `i32` watch descriptor (`wd`).
    pub const fn get(self) -> i32 {
        self.0.get()
    }
}

/// One filesystem event delivered to an [`FsWatcher`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsEvent {
    /// Watch descriptor that matched, or `None` for queue-wide events
    /// ([`FsEventMask::Q_OVERFLOW`], encoded as `wd = -1` in Linux `inotify`).
    pub watch: Option<WatchId>,
    /// Event bitmask (including [`FsEventMask::ISDIR`] when applicable).
    pub mask: FsEventMask,
    /// Non-zero correlation cookie pairing [`FsEventMask::MOVED_FROM`] and
    /// [`FsEventMask::MOVED_TO`], zero for all other events.
    pub cookie: u32,
    /// Child filename relative to a watched directory; empty for self/queue events.
    pub name: String,
}

impl FsEvent {
    /// Encoded size of this event as a Linux `struct inotify_event` record.
    pub fn inotify_encoded_len(&self) -> usize {
        inotify_encoded_len(self.name.len())
    }
}

const INOTIFY_HEADER_LEN: usize = 16;

const fn inotify_encoded_len(name_len: usize) -> usize {
    if name_len == 0 {
        INOTIFY_HEADER_LEN
    } else {
        let padded = (name_len + 1 + (INOTIFY_HEADER_LEN - 1)) & !(INOTIFY_HEADER_LEN - 1);
        INOTIFY_HEADER_LEN + padded
    }
}

/// Errors returned by [`FsWatchService`] and [`FsWatcher`].
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum WatchError {
    #[error("invalid watch mask or conflicting watch options")]
    InvalidMask,
    #[error("maximum number of filesystem watch instances reached")]
    TooManyInstances,
    #[error("maximum number of active filesystem watches reached")]
    TooManyWatches,
    #[error("target node is already watched by this watcher")]
    WatchExists,
    #[error("watch descriptor is not active on this watcher")]
    InvalidWatch,
    #[error("watch target is not a directory")]
    NotDirectory,
    #[error("permission denied for filesystem watch")]
    PermissionDenied,
    #[error("watch target does not exist")]
    NotFound,
    #[error("filesystem error while managing watch: {0}")]
    Fs(#[from] FsError),
}

struct ServiceInner {
    limits: WatchLimits,
    active_instances: AtomicUsize,
    active_watches: AtomicUsize,
}

impl ServiceInner {
    fn try_reserve_instance(&self) -> bool {
        let mut current = self.active_instances.load(Ordering::Relaxed);
        loop {
            if current >= self.limits.max_instances {
                return false;
            }
            match self.active_instances.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release_instance(&self) {
        self.active_instances.fetch_sub(1, Ordering::AcqRel);
    }

    fn try_reserve_watch(&self) -> bool {
        let mut current = self.active_watches.load(Ordering::Relaxed);
        loop {
            if current >= self.limits.max_watches {
                return false;
            }
            match self.active_watches.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release_watches(&self, count: usize) {
        if count > 0 {
            self.active_watches.fetch_sub(count, Ordering::AcqRel);
        }
    }
}

/// Resource-bounded factory for [`FsWatcher`] instances owned by one container
/// or component instance. Clones share the same quotas.
#[derive(Clone)]
pub struct FsWatchService {
    inner: SharedArc<ServiceInner>,
}

impl Default for FsWatchService {
    fn default() -> Self {
        Self::new(WatchLimits::default())
    }
}

impl FsWatchService {
    /// Creates a new service enforcing `limits`.
    pub fn new(limits: WatchLimits) -> Self {
        Self {
            inner: SharedArc::new(ServiceInner {
                limits,
                active_instances: AtomicUsize::new(0),
                active_watches: AtomicUsize::new(0),
            }),
        }
    }

    /// Limits configured on this watch service.
    pub fn limits(&self) -> WatchLimits {
        self.inner.limits
    }

    /// Number of live [`FsWatcher`] instances currently owned by this service.
    pub fn active_instances(&self) -> usize {
        self.inner.active_instances.load(Ordering::Acquire)
    }

    /// Total active watches across all live watchers of this service.
    pub fn active_watches(&self) -> usize {
        self.inner.active_watches.load(Ordering::Acquire)
    }

    /// Creates a new bounded [`FsWatcher`], failing with
    /// [`WatchError::TooManyInstances`] once `limits.max_instances` is reached.
    pub fn create_watcher(&self) -> Result<FsWatcher, WatchError> {
        if !self.inner.try_reserve_instance() {
            return Err(WatchError::TooManyInstances);
        }
        Ok(FsWatcher {
            inner: SharedArc::new(WatcherInner {
                service: self.inner.clone(),
                notify: SharedArc::new(Notify::new()),
                state: Mutex::new(WatcherState {
                    next_wd: 1,
                    watches: HashMap::new(),
                    by_target: HashMap::new(),
                    queue: VecDeque::new(),
                    queued_inotify_bytes: 0,
                    overflow_count: 0,
                    read_epoch: 0,
                }),
            }),
        })
    }
}

#[derive(Clone)]
struct WatchEntry {
    hub: SharedWeak<HubInner>,
    hub_id: u64,
    node: NodeId,
    mask: FsEventMask,
    options: WatchOptions,
}

struct WatcherState {
    next_wd: i32,
    watches: HashMap<WatchId, WatchEntry>,
    by_target: HashMap<(u64, NodeId), WatchId>,
    queue: VecDeque<FsEvent>,
    queued_inotify_bytes: usize,
    overflow_count: u64,
    read_epoch: u64,
}

impl WatcherState {
    fn allocate_wd(&mut self) -> Option<WatchId> {
        for _ in 0..i32::MAX {
            let candidate = self.next_wd;
            self.next_wd = if candidate == i32::MAX {
                1
            } else {
                candidate + 1
            };
            if let Some(id) = WatchId::new(candidate)
                && !self.watches.contains_key(&id)
            {
                return Some(id);
            }
        }
        None
    }

    fn push_event(&mut self, event: FsEvent, max_queued: usize) -> bool {
        // Coalesce consecutive identical events (Linux `inotify_merge`).
        if self.queue.back() == Some(&event) {
            return false;
        }
        // `Q_OVERFLOW` itself is allowed to sit at the tail even when the queue
        // has reached `max_queued` normal events (matching Linux `fs/notify/inotify`).
        let is_overflow = event.mask == FsEventMask::Q_OVERFLOW && event.watch.is_none();
        if !is_overflow && self.queue.len() >= max_queued {
            self.overflow_count = self.overflow_count.saturating_add(1);
            let overflow = FsEvent {
                watch: None,
                mask: FsEventMask::Q_OVERFLOW,
                cookie: 0,
                name: String::new(),
            };
            if self.queue.back() != Some(&overflow) {
                self.queued_inotify_bytes += overflow.inotify_encoded_len();
                self.queue.push_back(overflow);
                self.read_epoch = self.read_epoch.wrapping_add(1);
                return true;
            }
            return false;
        }
        self.queued_inotify_bytes += event.inotify_encoded_len();
        self.queue.push_back(event);
        self.read_epoch = self.read_epoch.wrapping_add(1);
        true
    }

    fn pop_event(&mut self) -> Option<FsEvent> {
        let event = self.queue.pop_front()?;
        self.queued_inotify_bytes = self
            .queued_inotify_bytes
            .saturating_sub(event.inotify_encoded_len());
        Some(event)
    }
}

struct WatcherInner {
    service: SharedArc<ServiceInner>,
    notify: SharedArc<Notify>,
    state: Mutex<WatcherState>,
}

impl WatcherInner {
    fn id(&self) -> usize {
        core::ptr::from_ref(self) as usize
    }
}

impl Drop for WatcherInner {
    fn drop(&mut self) {
        let watcher_id = self.id();
        let watches: Vec<(WatchId, WatchEntry)> = self.state.get_mut().watches.drain().collect();
        let count = watches.len();
        self.service.release_watches(count);
        self.service.release_instance();
        for (watch_id, entry) in watches {
            if let Some(hub) = entry.hub.upgrade() {
                hub.detach_registration(entry.node, watcher_id, watch_id);
            }
        }
    }
}

/// An asynchronous filesystem watcher with a bounded event queue.
///
/// Clones share the same underlying open watcher instance, event queue, and
/// watch table (matching duplicated descriptors across `dup`/`fork` and shared
/// resource handles). Dropping the final clone automatically detaches all
/// watches from every hub and releases its quota slots.
#[derive(Clone)]
pub struct FsWatcher {
    inner: SharedArc<WatcherInner>,
}

impl core::fmt::Debug for FsWatcher {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("FsWatcher")
            .field("active_watches", &self.watch_count())
            .field("queued_events", &self.queued_event_count())
            .finish()
    }
}

/// Handle referencing one registered watch on an [`FsWatcher`].
///
/// Dropping a [`WatchHandle`] does not remove the watch from its watcher; call
/// [`WatchHandle::remove`] or [`FsWatcher::remove_watch`] to detach it
/// explicitly.
#[derive(Clone)]
pub struct WatchHandle {
    watcher: FsWatcher,
    id: WatchId,
}

impl WatchHandle {
    /// Positive watch descriptor identifying this watch on its [`FsWatcher`].
    pub const fn id(&self) -> WatchId {
        self.id
    }

    /// Raw `i32` watch descriptor (`>= 1`).
    pub const fn watch_descriptor(&self) -> i32 {
        self.id.get()
    }

    /// Owning watcher.
    pub fn watcher(&self) -> &FsWatcher {
        &self.watcher
    }

    /// Explicitly removes this watch and enqueues [`FsEventMask::IGNORED`].
    pub fn remove(self) -> Result<(), WatchError> {
        self.watcher.remove_watch(self.id)
    }
}

impl FsWatcher {
    /// Adds or updates a watch for `node` on `hub`.
    ///
    /// `mask` must contain at least one bit in [`FsEventMask::ALL_EVENTS`] (or
    /// `allow_empty_mask` may be used for Linux `inotify_add_watch` calls that
    /// pass only option flags such as `IN_ONLYDIR`). Setting both
    /// `options.mask_add` and `options.mask_create` is always rejected with
    /// [`WatchError::InvalidMask`].
    pub fn add_watch(
        &self,
        hub: &FsWatchHub,
        node: NodeId,
        is_dir: bool,
        mask: FsEventMask,
        options: WatchOptions,
    ) -> Result<WatchHandle, WatchError> {
        self.add_watch_inner(hub, node, is_dir, mask, options, false)
    }

    /// Variant of [`Self::add_watch`] for Linux `inotify_add_watch`, where a
    /// mask containing only recognized option bits (such as `IN_ONLYDIR`) is
    /// accepted and subscribes only to kernel-generated events (`IN_UNMOUNT`,
    /// `IN_IGNORED`).
    pub fn add_watch_linux(
        &self,
        hub: &FsWatchHub,
        node: NodeId,
        is_dir: bool,
        mask: FsEventMask,
        options: WatchOptions,
    ) -> Result<WatchHandle, WatchError> {
        self.add_watch_inner(hub, node, is_dir, mask, options, true)
    }

    fn add_watch_inner(
        &self,
        hub: &FsWatchHub,
        node: NodeId,
        is_dir: bool,
        mask: FsEventMask,
        options: WatchOptions,
        allow_empty_events: bool,
    ) -> Result<WatchHandle, WatchError> {
        if options.mask_add && options.mask_create {
            return Err(WatchError::InvalidMask);
        }
        let subscribed = mask & FsEventMask::ALL_EVENTS;
        if !allow_empty_events && subscribed.is_empty() {
            return Err(WatchError::InvalidMask);
        }
        if options.only_dir && !is_dir {
            return Err(WatchError::NotDirectory);
        }

        let hub_id = hub.id();
        let canonical = hub.canonical_node(node)?;
        let watcher_id = self.inner.id();

        let (watch_id, effective_mask, effective_options, is_new) = {
            let mut state = self.inner.state.lock();
            if let Some(&existing_id) = state.by_target.get(&(hub_id, canonical)) {
                if options.mask_create {
                    return Err(WatchError::WatchExists);
                }
                let entry = state
                    .watches
                    .get_mut(&existing_id)
                    .expect("by_target entry must match watches table");
                if options.mask_add {
                    entry.mask |= subscribed;
                    entry.options.excl_unlink |= options.excl_unlink;
                    entry.options.oneshot |= options.oneshot;
                } else {
                    entry.mask = subscribed;
                    entry.options = options;
                }
                (existing_id, entry.mask, entry.options, false)
            } else {
                if !self.inner.service.try_reserve_watch() {
                    return Err(WatchError::TooManyWatches);
                }
                let Some(new_id) = state.allocate_wd() else {
                    self.inner.service.release_watches(1);
                    return Err(WatchError::TooManyWatches);
                };
                state.watches.insert(
                    new_id,
                    WatchEntry {
                        hub: SharedArc::downgrade(&hub.inner),
                        hub_id,
                        node: canonical,
                        mask: subscribed,
                        options,
                    },
                );
                state.by_target.insert((hub_id, canonical), new_id);
                (new_id, subscribed, options, true)
            }
        };

        let attach_result = hub.upsert_registration(
            canonical,
            WatchRegistration {
                watcher_id,
                watcher: SharedArc::downgrade(&self.inner),
                watch_id,
                mask: effective_mask,
                options: effective_options,
            },
        );
        match attach_result {
            Ok(attached_node) => {
                if attached_node != canonical {
                    // Target was copied up / rebound concurrently while we
                    // released the watcher lock; update our reverse index.
                    let mut state = self.inner.state.lock();
                    let updated = if let Some(entry) = state.watches.get_mut(&watch_id)
                        && entry.node == canonical
                    {
                        entry.node = attached_node;
                        true
                    } else {
                        false
                    };
                    if updated {
                        state.by_target.remove(&(hub_id, canonical));
                        state.by_target.insert((hub_id, attached_node), watch_id);
                    }
                }
                Ok(WatchHandle {
                    watcher: self.clone(),
                    id: watch_id,
                })
            }
            Err(error) => {
                if is_new {
                    let mut state = self.inner.state.lock();
                    if let Some(entry) = state.watches.remove(&watch_id) {
                        state.by_target.remove(&(entry.hub_id, entry.node));
                        drop(state);
                        self.inner.service.release_watches(1);
                    }
                }
                Err(error)
            }
        }
    }

    /// Removes `id` from this watcher, detaches it from its [`FsWatchHub`],
    /// and enqueues an [`FsEventMask::IGNORED`] event.
    pub fn remove_watch(&self, id: WatchId) -> Result<(), WatchError> {
        let removed = {
            let mut state = self.inner.state.lock();
            let Some(entry) = state.watches.remove(&id) else {
                return Err(WatchError::InvalidWatch);
            };
            state.by_target.remove(&(entry.hub_id, entry.node));
            let max_queued = self.inner.service.limits.max_queued_events;
            state.push_event(
                FsEvent {
                    watch: Some(id),
                    mask: FsEventMask::IGNORED,
                    cookie: 0,
                    name: String::new(),
                },
                max_queued,
            );
            entry
        };
        self.inner.service.release_watches(1);
        self.inner.notify.notify_all();
        if let Some(hub) = removed.hub.upgrade() {
            hub.detach_registration(removed.node, self.inner.id(), id);
        }
        Ok(())
    }

    /// Number of active watches currently registered on this watcher.
    pub fn watch_count(&self) -> usize {
        self.inner.state.lock().watches.len()
    }

    /// Number of queued events awaiting consumption.
    pub fn queued_event_count(&self) -> usize {
        self.inner.state.lock().queue.len()
    }

    /// Total number of events dropped due to queue overflow on this watcher.
    pub fn overflow_count(&self) -> u64 {
        self.inner.state.lock().overflow_count
    }

    /// Pops the next queued event without blocking, or returns `None`.
    pub fn try_next_event(&self) -> Option<FsEvent> {
        self.inner.state.lock().pop_event()
    }

    /// Drains up to `max_events` queued events without blocking.
    pub fn drain_events(&self, max_events: usize) -> Vec<FsEvent> {
        if max_events == 0 {
            return Vec::new();
        }
        let mut state = self.inner.state.lock();
        let take = state.queue.len().min(max_events);
        let mut out = Vec::with_capacity(take);
        for _ in 0..take {
            if let Some(event) = state.pop_event() {
                out.push(event);
            }
        }
        out
    }

    /// Waits asynchronously until at least one event is available and returns it.
    pub async fn next_event(&self) -> FsEvent {
        loop {
            let notified = self.inner.notify.notified();
            if let Some(event) = self.try_next_event() {
                return event;
            }
            notified.await;
        }
    }

    /// Waits asynchronously until at least one event is available, then drains
    /// up to `max_events` events (at least 1 when `max_events > 0`).
    pub async fn read_events(&self, max_events: usize) -> Vec<FsEvent> {
        if max_events == 0 {
            return Vec::new();
        }
        loop {
            let notified = self.inner.notify.notified();
            let batch = self.drain_events(max_events);
            if !batch.is_empty() {
                return batch;
            }
            notified.await;
        }
    }

    /// Whether at least one event is queued for reading.
    pub fn is_readable(&self) -> bool {
        !self.inner.state.lock().queue.is_empty()
    }

    /// Total encoded `struct inotify_event` byte length of all queued events
    /// (`ioctl(FIONREAD)`).
    pub fn readable_inotify_bytes(&self) -> usize {
        self.inner.state.lock().queued_inotify_bytes
    }

    /// Encoded `struct inotify_event` byte length of the head event, or `None`
    /// when the queue is empty.
    pub fn next_inotify_event_len(&self) -> Option<usize> {
        self.inner
            .state
            .lock()
            .queue
            .front()
            .map(FsEvent::inotify_encoded_len)
    }

    /// Shared readiness notifier for `poll`/`select`/`epoll`.
    pub fn notify_handle(&self) -> SharedArc<Notify> {
        self.inner.notify.clone()
    }

    /// Waiter handle armed on this watcher's readiness notifier.
    pub fn wait_state(&self) -> NotifyWaiter {
        self.inner.notify.waiter()
    }
}

#[cfg(feature = "unix")]
impl helios_unix::InotifyWatcher for FsWatcher {
    fn readiness_epoch(&self) -> helios_unix::ReadinessEpoch {
        let read = self.inner.state.lock().read_epoch;
        helios_unix::ReadinessEpoch { read, write: 0 }
    }

    fn is_readable(&self) -> bool {
        FsWatcher::is_readable(self)
    }

    fn readable_bytes(&self) -> usize {
        self.readable_inotify_bytes()
    }

    fn next_event_len(&self) -> Option<usize> {
        self.next_inotify_event_len()
    }

    fn notify(&self) -> SharedArc<Notify> {
        self.notify_handle()
    }

    fn try_read_events(&self, dst: &mut [u8]) -> Result<usize, helios_unix::InotifyReadError> {
        let mut state = self.inner.state.lock();
        let Some(first) = state.queue.front() else {
            return Err(helios_unix::InotifyReadError::WouldBlock);
        };
        if dst.len() < first.inotify_encoded_len() {
            return Err(helios_unix::InotifyReadError::BufferTooSmall);
        }
        let mut offset = 0usize;
        while let Some(front) = state.queue.front() {
            let needed = front.inotify_encoded_len();
            if offset + needed > dst.len() {
                break;
            }
            let event = state
                .pop_event()
                .expect("front event must exist when popping");
            let wd = event.watch.map_or(-1, WatchId::get);
            let written = helios_unix::encode_inotify_event(
                wd,
                event.mask.bits(),
                event.cookie,
                event.name.as_bytes(),
                &mut dst[offset..],
            );
            offset += written;
        }
        Ok(offset)
    }
}

#[derive(Clone)]
struct WatchRegistration {
    watcher_id: usize,
    watcher: SharedWeak<WatcherInner>,
    watch_id: WatchId,
    mask: FsEventMask,
    options: WatchOptions,
}

struct HubState {
    unmounted: bool,
    nodes: HashMap<NodeId, Vec<WatchRegistration>>,
    /// Overlay copy-up redirects: lower `NodeId` -> upper `NodeId`.
    aliases: HashMap<NodeId, NodeId>,
    /// Nodes that have been unlinked (`nlink == 0`) while watches or open
    /// handles still reference them, used for `IN_EXCL_UNLINK`.
    unlinked: HashSet<NodeId>,
    /// Number of open [`CloseWatchGuard`]s referencing each node.
    open_counts: HashMap<NodeId, usize>,
    /// Unlinked nodes awaiting their final open handle close before firing
    /// `DELETE_SELF` + `IGNORED`.
    pending_delete_self: HashSet<NodeId>,
}

impl HubState {
    fn resolve_alias(&self, mut node: NodeId) -> NodeId {
        for _ in 0..8 {
            let Some(&next) = self.aliases.get(&node) else {
                break;
            };
            if next == node {
                break;
            }
            node = next;
        }
        node
    }
}

struct HubInner {
    active: AtomicBool,
    next_cookie: AtomicU32,
    state: Mutex<HubState>,
}

impl HubInner {
    fn next_rename_cookie(&self) -> u32 {
        loop {
            let cookie = self.next_cookie.fetch_add(1, Ordering::Relaxed);
            if cookie != 0 {
                return cookie;
            }
        }
    }

    fn detach_registration(&self, node: NodeId, watcher_id: usize, watch_id: WatchId) {
        let mut state = self.state.lock();
        let canonical = state.resolve_alias(node);
        let mut removed = false;
        if let Some(regs) = state.nodes.get_mut(&canonical) {
            let before = regs.len();
            regs.retain(|reg| !(reg.watcher_id == watcher_id && reg.watch_id == watch_id));
            removed = regs.len() != before;
            if regs.is_empty() {
                state.nodes.remove(&canonical);
            }
        }
        if !removed {
            // Fallback scan in case of a concurrent copy-up rebind.
            state.nodes.retain(|_, regs| {
                regs.retain(|reg| !(reg.watcher_id == watcher_id && reg.watch_id == watch_id));
                !regs.is_empty()
            });
        }
        if state.nodes.is_empty() {
            self.active.store(false, Ordering::Release);
        }
    }
}

/// Per-filesystem notification hub shared by clones of one mounted filesystem
/// (`MemoryFs`, `RootFs`/`OverlayFs`, `BtrfsFs`, or read-only mounts).
#[derive(Clone)]
pub struct FsWatchHub {
    inner: SharedArc<HubInner>,
}

impl Default for FsWatchHub {
    fn default() -> Self {
        Self::new()
    }
}

impl FsWatchHub {
    /// Creates an empty, unwatched hub.
    pub fn new() -> Self {
        Self {
            inner: SharedArc::new(HubInner {
                active: AtomicBool::new(false),
                next_cookie: AtomicU32::new(1),
                state: Mutex::new(HubState {
                    unmounted: false,
                    nodes: HashMap::new(),
                    aliases: HashMap::new(),
                    unlinked: HashSet::new(),
                    open_counts: HashMap::new(),
                    pending_delete_self: HashSet::new(),
                }),
            }),
        }
    }

    /// Unique identity of this hub allocation (no global counter required).
    pub fn id(&self) -> u64 {
        SharedArc::as_ptr(&self.inner) as usize as u64
    }

    /// Lock-free fast-path check: `true` when at least one live watch is
    /// attached to this filesystem.
    #[inline]
    pub fn has_watches(&self) -> bool {
        self.inner.active.load(Ordering::Acquire)
    }

    fn canonical_node(&self, node: NodeId) -> Result<NodeId, WatchError> {
        let state = self.inner.state.lock();
        if state.unmounted {
            return Err(WatchError::NotFound);
        }
        Ok(state.resolve_alias(node))
    }

    fn upsert_registration(
        &self,
        node: NodeId,
        reg: WatchRegistration,
    ) -> Result<NodeId, WatchError> {
        let mut state = self.inner.state.lock();
        if state.unmounted {
            return Err(WatchError::NotFound);
        }
        let canonical = state.resolve_alias(node);
        let regs = state.nodes.entry(canonical).or_default();
        if let Some(existing) = regs
            .iter_mut()
            .find(|r| r.watcher_id == reg.watcher_id && r.watch_id == reg.watch_id)
        {
            existing.mask = reg.mask;
            existing.options = reg.options;
        } else {
            regs.push(reg);
        }
        self.inner.active.store(true, Ordering::Release);
        Ok(canonical)
    }

    /// Redirects watches, open counts, and unlinked markers from `old_node` to
    /// `new_node` when an overlay copies a lower-layer object into its upper
    /// layer.
    pub fn rebind_node(&self, old_node: NodeId, new_node: NodeId) {
        if old_node == new_node {
            return;
        }
        let hub_id = self.id();
        let moved_watchers: Vec<(SharedArc<WatcherInner>, WatchId)> = {
            let mut state = self.inner.state.lock();
            if state.unmounted {
                return;
            }
            let old_canonical = state.resolve_alias(old_node);
            if old_canonical == new_node {
                return;
            }
            state.aliases.insert(old_node, new_node);
            state.aliases.insert(old_canonical, new_node);
            if let Some(count) = state.open_counts.remove(&old_canonical) {
                *state.open_counts.entry(new_node).or_insert(0) += count;
            }
            if state.unlinked.remove(&old_canonical) {
                state.unlinked.insert(new_node);
            }
            if state.pending_delete_self.remove(&old_canonical) {
                state.pending_delete_self.insert(new_node);
            }
            let Some(regs) = state.nodes.remove(&old_canonical) else {
                return;
            };
            let mut moved = Vec::with_capacity(regs.len());
            let target_regs = state.nodes.entry(new_node).or_default();
            for reg in regs {
                if let Some(watcher) = reg.watcher.upgrade() {
                    moved.push((watcher, reg.watch_id));
                    target_regs.push(reg);
                }
            }
            if target_regs.is_empty() {
                state.nodes.remove(&new_node);
            }
            if state.nodes.is_empty() {
                self.inner.active.store(false, Ordering::Release);
            }
            moved
        };
        for (watcher, watch_id) in moved_watchers {
            let mut wstate = watcher.state.lock();
            let prev = if let Some(entry) = wstate.watches.get_mut(&watch_id)
                && entry.hub_id == hub_id
            {
                let prev = entry.node;
                entry.node = new_node;
                Some(prev)
            } else {
                None
            };
            if let Some(prev) = prev {
                wstate.by_target.remove(&(hub_id, prev));
                wstate.by_target.insert((hub_id, new_node), watch_id);
            }
        }
    }

    /// Records an open descriptor handle for `node` so `DELETE_SELF` is
    /// deferred until the final open handle drops if the node is unlinked
    /// while open.
    pub fn register_open(&self, node: NodeId) {
        let mut state = self.inner.state.lock();
        if state.unmounted {
            return;
        }
        let canonical = state.resolve_alias(node);
        *state.open_counts.entry(canonical).or_insert(0) += 1;
    }

    /// Emits an event on a single watched `target` node.
    pub fn notify_node(
        &self,
        target: NodeId,
        mask: FsEventMask,
        cookie: u32,
        name: &str,
        unlinked_child: bool,
    ) {
        if !self.has_watches() {
            return;
        }
        let deliveries = self.collect_deliveries(target, mask, unlinked_child);
        deliver_events(deliveries, mask, cookie, name);
    }

    /// Emits `event_mask` (with `ISDIR` when `is_dir`) on `node` itself and,
    /// when `parent` is provided, on `parent` with child `name`.
    #[expect(
        clippy::too_many_arguments,
        reason = "VFS watch dispatch takes explicit parent, child name, target node, kind, masks, and unlinked state"
    )]
    pub fn notify_node_and_parent(
        &self,
        parent: Option<(NodeId, &str)>,
        node: NodeId,
        is_dir: bool,
        self_mask: FsEventMask,
        parent_mask: FsEventMask,
        cookie: u32,
        unlinked_child: bool,
    ) {
        if !self.has_watches() {
            return;
        }
        let dir_bit = if is_dir {
            FsEventMask::ISDIR
        } else {
            FsEventMask::empty()
        };
        if let Some((parent_id, child_name)) = parent
            && !parent_mask.is_empty()
        {
            self.notify_node(
                parent_id,
                parent_mask | dir_bit,
                cookie,
                child_name,
                unlinked_child,
            );
        }
        if !self_mask.is_empty() {
            self.notify_node(node, self_mask | dir_bit, cookie, "", false);
        }
    }

    /// Emits `CREATE` (with `ISDIR` when `is_dir`) on `parent` for `name`.
    pub fn notify_create(&self, parent: NodeId, name: &str, is_dir: bool) {
        if !self.has_watches() {
            return;
        }
        let mask = if is_dir {
            FsEventMask::CREATE | FsEventMask::ISDIR
        } else {
            FsEventMask::CREATE
        };
        self.notify_node(parent, mask, 0, name, false);
    }

    /// Emits `MODIFY` on `node` and optionally on `parent` with `name`.
    pub fn notify_modify(&self, parent: Option<(NodeId, &str)>, node: NodeId) {
        if !self.has_watches() {
            return;
        }
        let unlinked = self.is_unlinked(node);
        self.notify_node_and_parent(
            parent,
            node,
            false,
            FsEventMask::MODIFY,
            FsEventMask::MODIFY,
            0,
            unlinked,
        );
    }

    /// Emits `ATTRIB` (with `ISDIR` when `is_dir`) on `node` and optionally on
    /// `parent` with `name`.
    pub fn notify_attrib(&self, parent: Option<(NodeId, &str)>, node: NodeId, is_dir: bool) {
        if !self.has_watches() {
            return;
        }
        let unlinked = self.is_unlinked(node);
        self.notify_node_and_parent(
            parent,
            node,
            is_dir,
            FsEventMask::ATTRIB,
            FsEventMask::ATTRIB,
            0,
            unlinked,
        );
    }

    /// Emits `OPEN` (with `ISDIR` when `is_dir`) on `node` and optionally on
    /// `parent` with `name`.
    pub fn notify_open(&self, parent: Option<(NodeId, &str)>, node: NodeId, is_dir: bool) {
        if !self.has_watches() {
            return;
        }
        let unlinked = self.is_unlinked(node);
        self.notify_node_and_parent(
            parent,
            node,
            is_dir,
            FsEventMask::OPEN,
            FsEventMask::OPEN,
            0,
            unlinked,
        );
    }

    /// Emits `ACCESS` (with `ISDIR` when `is_dir`) on `node` and optionally on
    /// `parent` with `name`.
    pub fn notify_access(&self, parent: Option<(NodeId, &str)>, node: NodeId, is_dir: bool) {
        if !self.has_watches() {
            return;
        }
        let unlinked = self.is_unlinked(node);
        self.notify_node_and_parent(
            parent,
            node,
            is_dir,
            FsEventMask::ACCESS,
            FsEventMask::ACCESS,
            0,
            unlinked,
        );
    }

    /// Tears down or updates self-watches when a node is removed without
    /// emitting a separate parent `DELETE` event (for example, when an overlay
    /// rename overwrites a lower-layer destination).
    pub fn notify_node_deleted(&self, node: NodeId, is_dir: bool, remaining_links: u64) {
        let dir_bit = if is_dir {
            FsEventMask::ISDIR
        } else {
            FsEventMask::empty()
        };
        if remaining_links > 0 {
            if self.has_watches() {
                self.notify_node(node, FsEventMask::ATTRIB | dir_bit, 0, "", false);
            }
            return;
        }
        let has_open_handles = {
            let mut state = self.inner.state.lock();
            let canonical = state.resolve_alias(node);
            let open = state.open_counts.get(&canonical).copied().unwrap_or(0) > 0;
            if open {
                state.unlinked.insert(canonical);
                state.pending_delete_self.insert(canonical);
            }
            open
        };
        if has_open_handles {
            if self.has_watches() {
                self.notify_node(node, FsEventMask::ATTRIB | dir_bit, 0, "", false);
            }
        } else {
            self.teardown_deleted_node(node);
        }
    }

    /// Emits deletion notifications when `name` under `parent` is unlinked or
    /// removed:
    /// - `DELETE` (with `ISDIR` if `is_dir`) on `parent`.
    /// - If `remaining_links > 0`: `ATTRIB` on `node` (link count changed).
    /// - If `remaining_links == 0`: marks `node` unlinked; if open handles
    ///   still reference `node`, emits `ATTRIB` now and defers `DELETE_SELF` +
    ///   `IGNORED` until the final handle drops; otherwise immediately emits
    ///   `DELETE_SELF` + tears down watches on `node` with `IGNORED`.
    pub fn notify_delete(
        &self,
        parent: NodeId,
        name: &str,
        node: NodeId,
        is_dir: bool,
        remaining_links: u64,
    ) {
        let dir_bit = if is_dir {
            FsEventMask::ISDIR
        } else {
            FsEventMask::empty()
        };
        if self.has_watches() {
            self.notify_node(parent, FsEventMask::DELETE | dir_bit, 0, name, false);
        }
        if remaining_links > 0 {
            if self.has_watches() {
                self.notify_node(node, FsEventMask::ATTRIB | dir_bit, 0, "", false);
            }
            return;
        }

        let has_open_handles = {
            let mut state = self.inner.state.lock();
            let canonical = state.resolve_alias(node);
            let open = state.open_counts.get(&canonical).copied().unwrap_or(0) > 0;
            if open {
                state.unlinked.insert(canonical);
                state.pending_delete_self.insert(canonical);
            }
            open
        };

        if has_open_handles {
            if self.has_watches() {
                self.notify_node(node, FsEventMask::ATTRIB | dir_bit, 0, "", false);
            }
        } else {
            self.teardown_deleted_node(node);
        }
    }

    /// Emits rename notifications (`MOVED_FROM` on `old_parent`, `MOVED_TO` on
    /// `new_parent` with a matching non-zero cookie, `MOVE_SELF` on
    /// `moved_node`, and deletion teardown for any `replaced_node` whose link
    /// count dropped to zero).
    #[expect(
        clippy::too_many_arguments,
        reason = "rename connects old/new parents, names, moved node, kind, and optional overwritten node"
    )]
    pub fn notify_rename(
        &self,
        old_parent: NodeId,
        old_name: &str,
        new_parent: NodeId,
        new_name: &str,
        moved_node: NodeId,
        is_dir: bool,
        replaced: Option<(NodeId, bool, u64)>,
    ) {
        let has_watches = self.has_watches();
        let cookie = if has_watches {
            self.inner.next_rename_cookie()
        } else {
            0
        };
        let dir_bit = if is_dir {
            FsEventMask::ISDIR
        } else {
            FsEventMask::empty()
        };
        if has_watches {
            self.notify_node(
                old_parent,
                FsEventMask::MOVED_FROM | dir_bit,
                cookie,
                old_name,
                false,
            );
            self.notify_node(
                new_parent,
                FsEventMask::MOVED_TO | dir_bit,
                cookie,
                new_name,
                false,
            );
            // Linux `fsnotify_move` emits `IN_MOVE_SELF` with cookie=0, empty
            // name, and without `IN_ISDIR`.
            self.notify_node(moved_node, FsEventMask::MOVE_SELF, 0, "", false);
        }
        if let Some((replaced_node, replaced_is_dir, remaining_links)) = replaced {
            if remaining_links > 0 {
                if has_watches {
                    let rbit = if replaced_is_dir {
                        FsEventMask::ISDIR
                    } else {
                        FsEventMask::empty()
                    };
                    self.notify_node(replaced_node, FsEventMask::ATTRIB | rbit, 0, "", false);
                }
            } else {
                let has_open_handles = {
                    let mut state = self.inner.state.lock();
                    let canonical = state.resolve_alias(replaced_node);
                    let open = state.open_counts.get(&canonical).copied().unwrap_or(0) > 0;
                    if open {
                        state.unlinked.insert(canonical);
                        state.pending_delete_self.insert(canonical);
                    }
                    open
                };
                if has_open_handles {
                    if has_watches {
                        let rbit = if replaced_is_dir {
                            FsEventMask::ISDIR
                        } else {
                            FsEventMask::empty()
                        };
                        self.notify_node(replaced_node, FsEventMask::ATTRIB | rbit, 0, "", false);
                    }
                } else {
                    self.teardown_deleted_node(replaced_node);
                }
            }
        }
    }

    /// Emits `CLOSE_WRITE` / `CLOSE_NOWRITE` when an open handle drops, and
    /// finishes deferred `DELETE_SELF` + `IGNORED` teardown if this was the
    /// last open handle to an unlinked node.
    fn notify_close(
        &self,
        parent: Option<(NodeId, &str)>,
        node: NodeId,
        is_dir: bool,
        writable: bool,
    ) {
        let (unlinked, fire_delete_self) = {
            let mut state = self.inner.state.lock();
            let canonical = state.resolve_alias(node);
            let unlinked = state.unlinked.contains(&canonical);
            let mut fire_delete_self = false;
            if let Some(count) = state.open_counts.get_mut(&canonical) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.open_counts.remove(&canonical);
                    state.unlinked.remove(&canonical);
                    fire_delete_self = state.pending_delete_self.remove(&canonical);
                }
            }
            (unlinked, fire_delete_self)
        };

        if self.has_watches() {
            let mask = if writable {
                FsEventMask::CLOSE_WRITE
            } else {
                FsEventMask::CLOSE_NOWRITE
            };
            self.notify_node_and_parent(parent, node, is_dir, mask, mask, 0, unlinked);
        }
        if fire_delete_self {
            self.teardown_deleted_node(node);
        }
    }

    /// Tears down all watches on this mount and delivers [`FsEventMask::UNMOUNT`]
    /// followed by [`FsEventMask::IGNORED`] to each affected watcher.
    pub fn notify_unmount(&self) {
        let drained: Vec<(SharedArc<WatcherInner>, WatchId)> = {
            let mut state = self.inner.state.lock();
            state.unmounted = true;
            self.inner.active.store(false, Ordering::Release);
            let mut out = Vec::new();
            for (_, regs) in state.nodes.drain() {
                for reg in regs {
                    if let Some(watcher) = reg.watcher.upgrade() {
                        out.push((watcher, reg.watch_id));
                    }
                }
            }
            state.aliases.clear();
            state.unlinked.clear();
            state.open_counts.clear();
            state.pending_delete_self.clear();
            out
        };

        for (watcher, watch_id) in drained {
            let mut removed = false;
            {
                let mut wstate = watcher.state.lock();
                if let Some(entry) = wstate.watches.remove(&watch_id) {
                    wstate.by_target.remove(&(entry.hub_id, entry.node));
                    let max_queued = watcher.service.limits.max_queued_events;
                    wstate.push_event(
                        FsEvent {
                            watch: Some(watch_id),
                            mask: FsEventMask::UNMOUNT,
                            cookie: 0,
                            name: String::new(),
                        },
                        max_queued,
                    );
                    wstate.push_event(
                        FsEvent {
                            watch: Some(watch_id),
                            mask: FsEventMask::IGNORED,
                            cookie: 0,
                            name: String::new(),
                        },
                        max_queued,
                    );
                    removed = true;
                }
            }
            if removed {
                watcher.service.release_watches(1);
                watcher.notify.notify_all();
            }
        }
    }

    fn is_unlinked(&self, node: NodeId) -> bool {
        let state = self.inner.state.lock();
        let canonical = state.resolve_alias(node);
        state.unlinked.contains(&canonical)
    }

    fn collect_deliveries(
        &self,
        target: NodeId,
        mask: FsEventMask,
        unlinked_child: bool,
    ) -> Vec<(SharedArc<WatcherInner>, WatchId, bool)> {
        let mut state = self.inner.state.lock();
        let canonical = state.resolve_alias(target);
        let event_bits = mask & FsEventMask::ALL_EVENTS;
        let mut out = Vec::new();
        if let Some(regs) = state.nodes.get_mut(&canonical) {
            regs.retain(|reg| {
                let Some(watcher) = reg.watcher.upgrade() else {
                    return false;
                };
                if unlinked_child && reg.options.excl_unlink {
                    return true;
                }
                if !reg.mask.intersects(event_bits) {
                    return true;
                }
                let oneshot = reg.options.oneshot;
                out.push((watcher, reg.watch_id, oneshot));
                !oneshot
            });
            if regs.is_empty() {
                state.nodes.remove(&canonical);
            }
        }
        if state.nodes.is_empty() {
            self.inner.active.store(false, Ordering::Release);
        }
        out
    }

    fn teardown_deleted_node(&self, node: NodeId) {
        let drained: Vec<(SharedArc<WatcherInner>, WatchId, bool)> = {
            let mut state = self.inner.state.lock();
            let canonical = state.resolve_alias(node);
            state.unlinked.remove(&canonical);
            state.pending_delete_self.remove(&canonical);
            let Some(regs) = state.nodes.remove(&canonical) else {
                return;
            };
            if state.nodes.is_empty() {
                self.inner.active.store(false, Ordering::Release);
            }
            regs.into_iter()
                .filter_map(|reg| {
                    let watcher = reg.watcher.upgrade()?;
                    let wants_delete_self = reg.mask.contains(FsEventMask::DELETE_SELF);
                    Some((watcher, reg.watch_id, wants_delete_self))
                })
                .collect()
        };

        for (watcher, watch_id, wants_delete_self) in drained {
            let mut removed = false;
            {
                let mut wstate = watcher.state.lock();
                if let Some(entry) = wstate.watches.remove(&watch_id) {
                    wstate.by_target.remove(&(entry.hub_id, entry.node));
                    let max_queued = watcher.service.limits.max_queued_events;
                    if wants_delete_self {
                        wstate.push_event(
                            FsEvent {
                                watch: Some(watch_id),
                                mask: FsEventMask::DELETE_SELF,
                                cookie: 0,
                                name: String::new(),
                            },
                            max_queued,
                        );
                    }
                    wstate.push_event(
                        FsEvent {
                            watch: Some(watch_id),
                            mask: FsEventMask::IGNORED,
                            cookie: 0,
                            name: String::new(),
                        },
                        max_queued,
                    );
                    removed = true;
                }
            }
            if removed {
                watcher.service.release_watches(1);
                watcher.notify.notify_all();
            }
        }
    }
}

fn deliver_events(
    deliveries: Vec<(SharedArc<WatcherInner>, WatchId, bool)>,
    mask: FsEventMask,
    cookie: u32,
    name: &str,
) {
    for (watcher, watch_id, oneshot) in deliveries {
        let mut released_watch = false;
        let mut notify = false;
        {
            let mut wstate = watcher.state.lock();
            if !wstate.watches.contains_key(&watch_id) {
                continue;
            }
            let max_queued = watcher.service.limits.max_queued_events;
            notify |= wstate.push_event(
                FsEvent {
                    watch: Some(watch_id),
                    mask,
                    cookie,
                    name: String::from(name),
                },
                max_queued,
            );
            if oneshot && let Some(entry) = wstate.watches.remove(&watch_id) {
                wstate.by_target.remove(&(entry.hub_id, entry.node));
                notify |= wstate.push_event(
                    FsEvent {
                        watch: Some(watch_id),
                        mask: FsEventMask::IGNORED,
                        cookie: 0,
                        name: String::new(),
                    },
                    max_queued,
                );
                released_watch = true;
            }
        }
        if released_watch {
            watcher.service.release_watches(1);
        }
        if notify {
            watcher.notify.notify_all();
        }
    }
}

struct CloseWatchInner {
    hub: FsWatchHub,
    parent: Option<(NodeId, String)>,
    node: NodeId,
    is_dir: bool,
    writable: bool,
}

impl Drop for CloseWatchInner {
    fn drop(&mut self) {
        let parent = self.parent.as_ref().map(|(id, name)| (*id, name.as_str()));
        self.hub
            .notify_close(parent, self.node, self.is_dir, self.writable);
    }
}

/// RAII guard attached to an open filesystem descriptor so closing the final
/// duplicate emits [`FsEventMask::CLOSE_WRITE`] or
/// [`FsEventMask::CLOSE_NOWRITE`] (and completes any deferred
/// [`FsEventMask::DELETE_SELF`] teardown).
#[derive(Clone)]
pub struct CloseWatchGuard(SharedArc<CloseWatchInner>);

impl CloseWatchGuard {
    /// Registers an open handle on `hub` for `node` and returns the guard that
    /// emits the close event when its final clone drops.
    pub fn new(
        hub: FsWatchHub,
        parent: Option<(NodeId, String)>,
        node: NodeId,
        is_dir: bool,
        writable: bool,
    ) -> Self {
        hub.register_open(node);
        Self(SharedArc::new(CloseWatchInner {
            hub,
            parent,
            node,
            is_dir,
            writable,
        }))
    }

    /// Emits [`FsEventMask::ACCESS`] on the open node and its parent directory.
    pub fn notify_access(&self) {
        let parent = self
            .0
            .parent
            .as_ref()
            .map(|(id, name)| (*id, name.as_str()));
        self.0.hub.notify_access(parent, self.0.node, self.0.is_dir);
    }

    /// Hub owning the opened object.
    pub fn hub(&self) -> &FsWatchHub {
        &self.0.hub
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::string::String;
    use alloc::vec::Vec;
    use bytes::Bytes;
    use futures_lite::future::block_on;
    use helios_hal::fs::{
        DeviceId, FileSystem, FileSystemRights, FsPath, OpenFlags, RenameMode, WritePosition,
    };

    use super::*;
    use crate::test_support::UnsupportedStorage;
    use crate::vfs::{
        BOOT_DEVICE, MemoryFs, MountGrant, MountSharing, MountTable, MountedFs, Namespace,
        OverlayFs, PinnedLower, RootFs, XattrSetMode, write_bytes,
    };
    use crate::{BootFs, EmbeddedBootFs};

    fn p(s: &str) -> FsPath<'_> {
        FsPath::new(s).expect("valid test path")
    }

    #[test]
    fn memory_fs_mutations_deliver_expected_events() {
        let fs = MemoryFs::new(DeviceId::new(10));
        let service = FsWatchService::default();
        let watcher = service.create_watcher().expect("create watcher");

        block_on(async {
            let payer = crate::StoragePayer::for_test();
            let root_meta = fs.stat(FsPath::ROOT).await.expect("root stat");
            let dir_watch = watcher
                .add_watch(
                    fs.watch_hub(),
                    root_meta.id,
                    true,
                    FsEventMask::ALL_EVENTS,
                    WatchOptions::default(),
                )
                .expect("watch root");

            // Create file
            let opened = fs
                .open(p("alpha.txt"), OpenFlags::CREATE, 1, &payer)
                .await
                .expect("create file");
            let file_watch = watcher
                .add_watch(
                    fs.watch_hub(),
                    opened.metadata.id,
                    false,
                    FsEventMask::ALL_EVENTS,
                    WatchOptions::default(),
                )
                .expect("watch file");

            // Write & truncate
            write_bytes(&fs, p("alpha.txt"), WritePosition::At(0), b"hello", 2)
                .await
                .expect("write");
            fs.set_size(p("alpha.txt"), 2, 3, &payer)
                .await
                .expect("truncate");

            // Attrib: chmod, chown, times, xattr
            fs.set_permissions(p("alpha.txt"), 0o600, 4).expect("chmod");
            fs.set_owner(p("alpha.txt"), Some(1000), Some(1000), 5)
                .expect("chown");
            fs.set_times(p("alpha.txt"), Some(10), Some(20), 6, &payer)
                .await
                .expect("times");
            fs.set_xattr(
                p("alpha.txt"),
                "user.k",
                Bytes::from_static(b"v"),
                XattrSetMode::Any,
                7,
            )
            .expect("setxattr");
            fs.remove_xattr(p("alpha.txt"), "user.k", 8)
                .expect("removexattr");

            // Rename within directory -> MOVED_FROM + MOVED_TO with same non-zero cookie + MOVE_SELF
            fs.rename(
                p("alpha.txt"),
                p("beta.txt"),
                RenameMode::Replace,
                9,
                &payer,
            )
            .await
            .expect("rename");

            // Create and remove directory (with ISDIR)
            fs.create_directory(p("sub"), 10, &payer)
                .await
                .expect("mkdir");
            fs.remove_directory(p("sub"), 11, &payer)
                .await
                .expect("rmdir");

            // Unlink watched file -> DELETE on parent + DELETE_SELF + IGNORED on file watch
            fs.unlink(p("beta.txt"), 12, &payer).await.expect("unlink");

            let events = watcher.drain_events(64);
            assert!(events.iter().any(|e| {
                e.watch == Some(dir_watch.id())
                    && e.mask == FsEventMask::CREATE
                    && e.name == "alpha.txt"
            }));
            assert!(events.iter().any(|e| {
                e.watch == Some(file_watch.id())
                    && e.mask == FsEventMask::MODIFY
                    && e.name.is_empty()
            }));
            assert!(events.iter().any(|e| {
                e.watch == Some(file_watch.id())
                    && e.mask == FsEventMask::ATTRIB
                    && e.name.is_empty()
            }));
            let moved_from = events
                .iter()
                .find(|e| e.mask == FsEventMask::MOVED_FROM && e.name == "alpha.txt")
                .expect("MOVED_FROM event");
            let moved_to = events
                .iter()
                .find(|e| e.mask == FsEventMask::MOVED_TO && e.name == "beta.txt")
                .expect("MOVED_TO event");
            assert_ne!(moved_from.cookie, 0);
            assert_eq!(moved_from.cookie, moved_to.cookie);
            assert!(events.iter().any(|e| {
                e.watch == Some(file_watch.id())
                    && e.mask == FsEventMask::MOVE_SELF
                    && e.cookie == 0
            }));
            assert!(events.iter().any(|e| {
                e.watch == Some(dir_watch.id())
                    && e.mask == (FsEventMask::CREATE | FsEventMask::ISDIR)
                    && e.name == "sub"
            }));
            assert!(events.iter().any(|e| {
                e.watch == Some(dir_watch.id())
                    && e.mask == (FsEventMask::DELETE | FsEventMask::ISDIR)
                    && e.name == "sub"
            }));
            assert!(events.iter().any(|e| {
                e.watch == Some(dir_watch.id())
                    && e.mask == FsEventMask::DELETE
                    && e.name == "beta.txt"
            }));
            assert!(events.iter().any(|e| {
                e.watch == Some(file_watch.id()) && e.mask == FsEventMask::DELETE_SELF
            }));
            assert!(
                events.iter().any(|e| {
                    e.watch == Some(file_watch.id()) && e.mask == FsEventMask::IGNORED
                })
            );
            assert_eq!(watcher.watch_count(), 1);
            dir_watch.remove().expect("remove dir watch");
            assert_eq!(service.active_watches(), 0);
        });
    }

    #[test]
    fn overlay_copy_up_rebinds_watches_and_whiteout_delivers_delete() {
        let lower_mem = MemoryFs::new(DeviceId::new(20));
        block_on(async {
            let payer = crate::StoragePayer::for_test();
            lower_mem
                .create_directory(p("etc"), 1, &payer)
                .await
                .expect("lower mkdir");
            lower_mem
                .open(p("etc/conf"), OpenFlags::CREATE, 1, &payer)
                .await
                .expect("lower file");
            write_bytes(&lower_mem, p("etc/conf"), WritePosition::At(0), b"old", 1)
                .await
                .expect("lower write");
            lower_mem
                .open(p("etc/remove_me"), OpenFlags::CREATE, 1, &payer)
                .await
                .expect("lower remove_me");

            let held_lower = crate::vfs::HeldPath::<UnsupportedStorage>::from_memory(
                lower_mem.clone(),
                MountGrant {
                    rights: FileSystemRights::READ,
                    sharing: MountSharing::Shared,
                },
            );
            let pinned = PinnedLower::from_held(held_lower).expect("pin lower");
            let upper = MemoryFs::new(DeviceId::new(21));
            let overlay: OverlayFs<UnsupportedStorage> = RootFs::new(upper, pinned);

            let service = FsWatchService::default();
            let watcher = service.create_watcher().expect("watcher");

            // Watch lower directory and lower files BEFORE any copy-up occurs.
            let dir_meta = overlay.stat(p("etc")).await.expect("stat etc");
            let conf_meta = overlay.stat(p("etc/conf")).await.expect("stat conf");
            let rm_meta = overlay
                .stat(p("etc/remove_me"))
                .await
                .expect("stat remove_me");

            let dir_w = watcher
                .add_watch(
                    overlay.watch_hub(),
                    dir_meta.id,
                    true,
                    FsEventMask::CREATE | FsEventMask::MODIFY | FsEventMask::DELETE,
                    WatchOptions::default(),
                )
                .expect("watch lower dir");
            let conf_w = watcher
                .add_watch(
                    overlay.watch_hub(),
                    conf_meta.id,
                    false,
                    FsEventMask::MODIFY | FsEventMask::ATTRIB,
                    WatchOptions::default(),
                )
                .expect("watch lower file");
            let rm_w = watcher
                .add_watch(
                    overlay.watch_hub(),
                    rm_meta.id,
                    false,
                    FsEventMask::DELETE_SELF,
                    WatchOptions::default(),
                )
                .expect("watch lower remove_me");

            // Modify lower file (triggers copy-up of /etc and /etc/conf!).
            write_bytes(&overlay, p("etc/conf"), WritePosition::At(0), b"new!", 2)
                .await
                .expect("overlay write");
            // Create new sibling in copied-up directory.
            overlay
                .open(p("etc/added"), OpenFlags::CREATE, 3, &payer)
                .await
                .expect("create added");
            // Delete lower-only file via whiteout.
            overlay
                .unlink(p("etc/remove_me"), 4, &payer)
                .await
                .expect("unlink lower-only");

            let events = watcher.drain_events(32);
            assert!(
                events
                    .iter()
                    .any(|e| { e.watch == Some(conf_w.id()) && e.mask == FsEventMask::MODIFY })
            );
            assert!(events.iter().any(|e| {
                e.watch == Some(dir_w.id()) && e.mask == FsEventMask::CREATE && e.name == "added"
            }));
            assert!(events.iter().any(|e| {
                e.watch == Some(dir_w.id())
                    && e.mask == FsEventMask::DELETE
                    && e.name == "remove_me"
            }));
            assert!(
                events
                    .iter()
                    .any(|e| { e.watch == Some(rm_w.id()) && e.mask == FsEventMask::DELETE_SELF })
            );
            assert!(
                events
                    .iter()
                    .any(|e| { e.watch == Some(rm_w.id()) && e.mask == FsEventMask::IGNORED })
            );
        });
    }

    #[test]
    fn queue_overflow_and_limits_are_enforced() {
        let fs = MemoryFs::new(DeviceId::new(30));
        let service = FsWatchService::new(WatchLimits {
            max_instances: 1,
            max_watches: 2,
            max_queued_events: 3,
        });
        let watcher = service.create_watcher().expect("first instance");
        assert_eq!(
            service.create_watcher().unwrap_err(),
            WatchError::TooManyInstances
        );

        block_on(async {
            let payer = crate::StoragePayer::for_test();
            let root_id = fs.stat(FsPath::ROOT).await.expect("root").id;
            let _w1 = watcher
                .add_watch(
                    fs.watch_hub(),
                    root_id,
                    true,
                    FsEventMask::CREATE,
                    WatchOptions::default(),
                )
                .expect("watch 1");

            for idx in 0..6 {
                let name = alloc::format!("file-{idx}");
                fs.open(p(&name), OpenFlags::CREATE, idx as u64 + 1, &payer)
                    .await
                    .expect("create");
            }
            assert_eq!(watcher.overflow_count(), 3);
            let events = watcher.drain_events(16);
            assert_eq!(events.len(), 4);
            assert_eq!(events[0].name, "file-0");
            assert_eq!(events[1].name, "file-1");
            assert_eq!(events[2].name, "file-2");
            assert_eq!(events[3].watch, None);
            assert_eq!(events[3].mask, FsEventMask::Q_OVERFLOW);

            // Enforce max_watches = 2.
            let f0 = fs.stat(p("file-0")).await.expect("f0").id;
            let f1 = fs.stat(p("file-1")).await.expect("f1").id;
            let _w2 = watcher
                .add_watch(
                    fs.watch_hub(),
                    f0,
                    false,
                    FsEventMask::MODIFY,
                    WatchOptions::default(),
                )
                .expect("watch 2");
            assert_eq!(
                watcher
                    .add_watch(
                        fs.watch_hub(),
                        f1,
                        false,
                        FsEventMask::MODIFY,
                        WatchOptions::default(),
                    )
                    .err(),
                Some(WatchError::TooManyWatches)
            );
        });
        drop(watcher);
        assert_eq!(service.active_instances(), 0);
        assert_eq!(service.active_watches(), 0);
        assert!(!fs.watch_hub().has_watches());
    }

    #[test]
    fn unmount_tears_down_watches_with_unmount_and_ignored() {
        let boot = BootFs::new(EmbeddedBootFs::empty(), BOOT_DEVICE);
        let table = MountTable::<UnsupportedStorage>::new(boot, 1);
        let ns = Namespace::new(table);

        block_on(async {
            let mem = MemoryFs::new(ns.table().allocate_device());
            let grant = MountGrant {
                rights: FileSystemRights::READ | FileSystemRights::WRITE,
                sharing: MountSharing::Shared,
            };
            ns.table()
                .mount("/data", MountedFs::Memory(mem.clone()), grant)
                .expect("mount /data");

            let service = FsWatchService::default();
            let watcher = service.create_watcher().expect("watcher");
            let root_id = mem.stat(FsPath::ROOT).await.expect("stat").id;
            let handle = watcher
                .add_watch(
                    mem.watch_hub(),
                    root_id,
                    true,
                    FsEventMask::CREATE,
                    WatchOptions::default(),
                )
                .expect("add watch");

            // Unmount must succeed even with an active watch, tearing it down.
            ns.table().unmount("/data").await.expect("unmount /data");

            assert_eq!(watcher.watch_count(), 0);
            assert_eq!(service.active_watches(), 0);
            let events = watcher.drain_events(8);
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].watch, Some(handle.id()));
            assert_eq!(events[0].mask, FsEventMask::UNMOUNT);
            assert_eq!(events[1].watch, Some(handle.id()));
            assert_eq!(events[1].mask, FsEventMask::IGNORED);
        });
    }

    #[test]
    fn close_watch_guard_and_excl_unlink_semantics() {
        let fs = MemoryFs::new(DeviceId::new(40));
        let service = FsWatchService::default();
        let watcher_normal = service.create_watcher().expect("w1");
        let watcher_excl = service.create_watcher().expect("w2");

        block_on(async {
            let payer = crate::StoragePayer::for_test();
            let root_id = fs.stat(FsPath::ROOT).await.expect("root").id;
            let opened = fs
                .open(p("doc"), OpenFlags::CREATE, 1, &payer)
                .await
                .expect("create");
            let file_id = opened.metadata.id;

            let _dw1 = watcher_normal
                .add_watch(
                    fs.watch_hub(),
                    root_id,
                    true,
                    FsEventMask::CLOSE_WRITE | FsEventMask::DELETE,
                    WatchOptions::default(),
                )
                .expect("watch normal");
            let _dw2 = watcher_excl
                .add_watch(
                    fs.watch_hub(),
                    root_id,
                    true,
                    FsEventMask::CLOSE_WRITE | FsEventMask::DELETE,
                    WatchOptions {
                        excl_unlink: true,
                        ..WatchOptions::default()
                    },
                )
                .expect("watch excl_unlink");
            let fw = watcher_normal
                .add_watch(
                    fs.watch_hub(),
                    file_id,
                    false,
                    FsEventMask::CLOSE_WRITE | FsEventMask::DELETE_SELF | FsEventMask::ATTRIB,
                    WatchOptions::default(),
                )
                .expect("watch file");

            // Hold open handle across unlink.
            let guard = CloseWatchGuard::new(
                fs.watch_hub().clone(),
                Some((root_id, String::from("doc"))),
                file_id,
                false,
                true,
            );
            fs.unlink(p("doc"), 2, &payer).await.expect("unlink");
            // While still open, DELETE_SELF is deferred; closing fires CLOSE_WRITE then DELETE_SELF + IGNORED.
            let before_close = watcher_normal.drain_events(16);
            assert!(
                before_close
                    .iter()
                    .any(|e| e.mask == FsEventMask::DELETE && e.name == "doc")
            );
            assert!(
                !before_close
                    .iter()
                    .any(|e| e.mask == FsEventMask::DELETE_SELF)
            );

            drop(guard);

            let after_close = watcher_normal.drain_events(16);
            assert!(
                after_close
                    .iter()
                    .any(|e| { e.mask == FsEventMask::CLOSE_WRITE && e.name == "doc" })
            );
            assert!(
                after_close
                    .iter()
                    .any(|e| { e.watch == Some(fw.id()) && e.mask == FsEventMask::CLOSE_WRITE })
            );
            assert!(
                after_close
                    .iter()
                    .any(|e| { e.watch == Some(fw.id()) && e.mask == FsEventMask::DELETE_SELF })
            );
            assert!(
                after_close
                    .iter()
                    .any(|e| { e.watch == Some(fw.id()) && e.mask == FsEventMask::IGNORED })
            );

            // The IN_EXCL_UNLINK watcher saw DELETE but must NOT receive CLOSE_WRITE after unlink.
            let excl_events = watcher_excl.drain_events(16);
            assert!(excl_events.iter().any(|e| e.mask == FsEventMask::DELETE));
            assert!(
                !excl_events
                    .iter()
                    .any(|e| e.mask == FsEventMask::CLOSE_WRITE)
            );
        });
    }

    #[test]
    fn concurrent_publishers_and_async_consumer_complete_without_deadlock() {
        let fs = MemoryFs::new(DeviceId::new(50));
        let service = FsWatchService::default();
        let watcher = service.create_watcher().expect("watcher");
        let root_id = block_on(fs.stat(FsPath::ROOT)).expect("root").id;
        let _w = watcher
            .add_watch(
                fs.watch_hub(),
                root_id,
                true,
                FsEventMask::CREATE | FsEventMask::DELETE,
                WatchOptions::default(),
            )
            .expect("watch");

        const THREADS: usize = 4;
        const ITERS: usize = 25;
        let expected_events = THREADS * ITERS * 2;

        let consumer_watcher = watcher.clone();
        let consumer = std::thread::spawn(move || {
            block_on(async move {
                let mut seen = 0usize;
                while seen < expected_events {
                    let batch = consumer_watcher.read_events(32).await;
                    seen += batch.len();
                }
                seen
            })
        });

        let mut producers = Vec::new();
        for tid in 0..THREADS {
            let fs_clone = fs.clone();
            producers.push(std::thread::spawn(move || {
                block_on(async move {
                    let payer = crate::StoragePayer::for_test();
                    for i in 0..ITERS {
                        let name = alloc::format!("t{tid}_f{i}");
                        fs_clone
                            .open(p(&name), OpenFlags::CREATE, 1, &payer)
                            .await
                            .expect("create");
                        fs_clone.unlink(p(&name), 2, &payer).await.expect("unlink");
                    }
                });
            }));
        }
        for handle in producers {
            handle.join().expect("producer thread");
        }
        let received = consumer.join().expect("consumer thread");
        assert_eq!(received, expected_events);
    }

    #[test]
    fn watch_options_oneshot_onlydir_mask_add_and_mask_create() {
        let fs = MemoryFs::new(DeviceId::new(60));
        let service = FsWatchService::default();
        let watcher = service.create_watcher().expect("watcher");

        block_on(async {
            let payer = crate::StoragePayer::for_test();
            let opened = fs
                .open(p("regular"), OpenFlags::CREATE, 1, &payer)
                .await
                .expect("create");
            let file_id = opened.metadata.id;

            // ONLY_DIR on regular file fails with NotDirectory.
            assert_eq!(
                watcher
                    .add_watch(
                        fs.watch_hub(),
                        file_id,
                        false,
                        FsEventMask::MODIFY,
                        WatchOptions {
                            only_dir: true,
                            ..WatchOptions::default()
                        },
                    )
                    .err(),
                Some(WatchError::NotDirectory)
            );

            // MASK_ADD | MASK_CREATE fails with InvalidMask.
            assert_eq!(
                watcher
                    .add_watch(
                        fs.watch_hub(),
                        file_id,
                        false,
                        FsEventMask::MODIFY,
                        WatchOptions {
                            mask_add: true,
                            mask_create: true,
                            ..WatchOptions::default()
                        },
                    )
                    .err(),
                Some(WatchError::InvalidMask)
            );

            // Initial watch + MASK_CREATE fails with WatchExists.
            let w1 = watcher
                .add_watch(
                    fs.watch_hub(),
                    file_id,
                    false,
                    FsEventMask::MODIFY,
                    WatchOptions::default(),
                )
                .expect("initial");
            assert_eq!(
                watcher
                    .add_watch(
                        fs.watch_hub(),
                        file_id,
                        false,
                        FsEventMask::ATTRIB,
                        WatchOptions {
                            mask_create: true,
                            ..WatchOptions::default()
                        },
                    )
                    .err(),
                Some(WatchError::WatchExists)
            );

            // MASK_ADD merges ATTRIB into existing MODIFY watch with same wd.
            let w2 = watcher
                .add_watch(
                    fs.watch_hub(),
                    file_id,
                    false,
                    FsEventMask::ATTRIB,
                    WatchOptions {
                        mask_add: true,
                        ..WatchOptions::default()
                    },
                )
                .expect("mask_add");
            assert_eq!(w1.id(), w2.id());
            write_bytes(&fs, p("regular"), WritePosition::At(0), b"x", 2)
                .await
                .expect("write");
            fs.set_permissions(p("regular"), 0o600, 3).expect("chmod");
            let merged = watcher.drain_events(8);
            assert!(merged.iter().any(|e| e.mask == FsEventMask::MODIFY));
            assert!(merged.iter().any(|e| e.mask == FsEventMask::ATTRIB));

            // ONESHOT fires once and removes watch with IGNORED.
            let w3 = watcher
                .add_watch(
                    fs.watch_hub(),
                    file_id,
                    false,
                    FsEventMask::MODIFY,
                    WatchOptions {
                        oneshot: true,
                        ..WatchOptions::default()
                    },
                )
                .expect("oneshot");
            assert_eq!(w3.id(), w1.id());
            write_bytes(&fs, p("regular"), WritePosition::At(0), b"y", 4)
                .await
                .expect("write 1");
            write_bytes(&fs, p("regular"), WritePosition::At(0), b"z", 5)
                .await
                .expect("write 2");
            let oneshot_events = watcher.drain_events(8);
            assert_eq!(oneshot_events.len(), 2);
            assert_eq!(oneshot_events[0].mask, FsEventMask::MODIFY);
            assert_eq!(oneshot_events[1].mask, FsEventMask::IGNORED);
            assert_eq!(watcher.watch_count(), 0);
        });
    }
}
