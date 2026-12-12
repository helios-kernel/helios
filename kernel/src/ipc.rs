//! Bounded duplex capability channels, shared-memory buffers, and cross-ABI
//! stream listeners (`helios:system/ipc`).
//!
//! # Shared memory buffers ([`SharedBuffer`])
//!
//! A [`SharedBuffer`] is a capability-scoped handle over a `UserMemoryPool`-
//! backed [`SharedPageObject`] with an explicit byte length and monotonic
//! [`SharedBufferRights`] (`READ`, `WRITE`). Frames are allocated lazily on
//! demand from the user memory pool (never from kernel heap pools) and are
//! reclaimed automatically once the last buffer handle, in-flight IPC message,
//! and native `MAP_SHARED` mapping drops. Rights can only be narrowed via
//! [`SharedBuffer::attenuate`] and writes can be permanently sealed via
//! [`SharedBuffer::seal_write`].
//!
//! # Capability-carrying duplex channels ([`IpcEndpoint`])
//!
//! A channel is a pair of [`IpcEndpoint`] values backed by two
//! single-direction [`helios_sync::byte_channel`] queues (`A -> B` and
//! `B -> A`) paired with bounded stream-offset-anchored attachment queues.
//! Possession of an endpoint is the sole authority required to read from or
//! write to its half of the connection; endpoints carry no global names and
//! can be transferred to a spawned child only through explicit launch grants
//! ([`IpcEndpointGrants`]).
//!
//! # Cross-ABI listeners and connectors ([`IpcListener`], [`IpcConnector`])
//!
//! [`ipc_listener`] mints a bounded server [`IpcListener`] paired with a
//! cloneable client-connect capability [`IpcConnector`]. Component clients
//! connect directly via [`IpcConnector::connect`], and Linux containers expose
//! only explicitly granted connectors at normalized container socket paths.
//!
//! # Flow control and memory bounds
//!
//! - Byte writes larger than [`IPC_MAX_CHUNK_BYTES`] are sliced into chunks
//!   before entering the bounded [`ByteWriter`] ring, capping buffered payload
//!   while suspending fast writers cooperatively without blocking a processor.
//! - Each message carries at most [`MAX_IPC_ATTACHMENTS`] capability
//!   attachments, and each channel direction caps queued attachment marks at
//!   [`MAX_IPC_QUEUED_MARKS`] and total in-flight attachments at
//!   [`MAX_IPC_INFLIGHT_ATTACHMENTS`].
//! - Each [`IpcListener`] caps unaccepted pending connections at
//!   `1..=MAX_IPC_LISTENER_BACKLOG`.
//!
//! # Concurrency contract
//!
//! - [`SharedBuffer`] is `Send + Sync`: `len` and `object` are immutable;
//!   `sealed` is mirrored in an `AtomicBool` for lock-free reads and gated by
//!   a short non-awaiting `spin::RwLock<bool>` (`write_at` takes a read guard,
//!   `seal_write` takes a write guard) so no concurrent write can race sealing.
//!   Lock order when nested is strictly `SharedBuffer::seal_lock ->
//!   SharedPageObject`. Neither lock is ever held across `.await` or taken in
//!   interrupt context.
//! - [`IpcEndpoint`] is `Send + Sync`:
//!   - `writer` and `reader` sit behind short `spin::Mutex<Option<...>>` locks
//!     held only to clone or take the handle, never across `.await`.
//!   - `recv_lock` (`helios_sync::RawMutex`) serializes concurrent readers on
//!     the same endpoint while updating `carry` and consuming `inbound_marks`.
//!   - `carry` and `inbound_marks` / `outbound_marks` use short non-awaiting
//!     `spin::Mutex` locks; when both `carry` and `inbound_marks` are locked
//!     together, the lock order is strictly `carry -> inbound_marks`.
//!   - `read_notify` and `write_notify` (`helios_sync::Notify`) wake parked
//!     async readers, writers, and `poll`/`epoll` waiters using arm-before-test
//!     sequencing so no wakeup can be lost across processors.
//! - [`IpcListener`] and [`IpcConnector`] are `Send + Sync`: backlog mutations
//!   and connector reference counts sit behind one short non-awaiting
//!   `spin::Mutex`, paired with arm-before-test `Notify` signals.
//! - [`UnixBridgeTable`] is `Send + Sync`: active bridge stream IDs sit
//!   behind one short non-awaiting `spin::Mutex`, never held across `.await`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc as StdArc;
use alloc::vec;
use alloc::vec::Vec;
use arrayvec::{ArrayString, ArrayVec};
use bytes::Bytes;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, Ordering};
use helios_hal::native::NativeError;
use helios_hal::pmm::PhysFrame;
use helios_sync::{Notify, RawMutex, TryRead, TryWriteSlice};
use spin::{Mutex, RwLock};
use thiserror::Error;
use triomphe::Arc;

use crate::SharedPageObject;
use crate::exec::{SharedTimeline, TimelineSource};
use crate::gpu::{GpuBuffer, GpuImage};
use crate::io::{ByteReader, ByteWriter, byte_channel};

/// Largest chunk pushed into one [`ByteWriter`] slot by [`IpcEndpoint::write`].
pub const IPC_MAX_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum number of named IPC endpoints a single spawn may hand a child.
pub const MAX_IPC_GRANTS: usize = 16;

/// Maximum UTF-8 byte length of an IPC endpoint grant name.
pub const MAX_IPC_GRANT_NAME_BYTES: usize = 64;

/// Maximum byte length of a single [`SharedBuffer`] (256 MiB).
pub const MAX_SHARED_BUFFER_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum number of capability attachments accepted on one IPC message.
pub const MAX_IPC_ATTACHMENTS: usize = 32;

/// Maximum number of queued attachment marks per channel direction.
pub const MAX_IPC_QUEUED_MARKS: usize = 256;

/// Maximum total in-flight capability attachments per channel direction.
pub const MAX_IPC_INFLIGHT_ATTACHMENTS: usize = 256;

/// Default backlog depth for [`ipc_listener`] when `0` is requested.
pub const DEFAULT_IPC_LISTENER_BACKLOG: usize = 64;

/// Upper bound on pending unaccepted connections for one [`IpcListener`].
pub const MAX_IPC_LISTENER_BACKLOG: usize = 256;

/// Maximum number of cross-ABI socket bridges granted to one Linux container.
pub const MAX_CONTAINER_SOCKET_BRIDGES: usize = 16;

bitflags::bitflags! {
    /// Capability rights held on a [`SharedBuffer`].
    ///
    /// Rights are monotonically attenuated via [`SharedBuffer::attenuate`]
    /// and can never be widened.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct SharedBufferRights: u8 {
        const READ = 1 << 0;
        const WRITE = 1 << 1;
    }
}

/// Failure on a [`SharedBuffer`] creation, sealing, or access operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum SharedBufferError {
    #[error("shared buffer length {requested} exceeds maximum {max} bytes")]
    SizeExceeded { requested: u64, max: u64 },
    #[error("shared buffer operation requires {required:?} right")]
    PermissionDenied { required: SharedBufferRights },
    #[error("shared buffer is permanently write-sealed")]
    WriteSealed,
    #[error("shared buffer access [{offset}..+{len}) exceeds buffer length {size}")]
    OutOfBounds { offset: u64, len: u64, size: u64 },
    #[error("user memory pool exhausted while allocating shared buffer frames")]
    OutOfMemory,
}

struct SharedBufferInner {
    object: SharedPageObject,
    len: u64,
    /// Lock-free mirror of `*seal_lock`, set to `true` under `seal_lock.write()`.
    sealed: AtomicBool,
    /// Read-locked during `write_at`, write-locked during `seal_write` so no
    /// concurrent write can complete after `seal_write` returns.
    seal_lock: RwLock<bool>,
}

/// Capability-scoped handle to a `UserMemoryPool`-backed shared memory buffer.
///
/// Multiple handles — across component stores and native Linux `memfd`
/// mappings — can share the same backing [`SharedPageObject`] with different
/// monotonically attenuated [`SharedBufferRights`].
#[derive(Clone)]
pub struct SharedBuffer {
    inner: Arc<SharedBufferInner>,
    rights: SharedBufferRights,
}

impl core::fmt::Debug for SharedBuffer {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SharedBuffer")
            .field("len", &self.inner.len)
            .field("rights", &self.rights)
            .field("write_sealed", &self.is_write_sealed())
            .finish()
    }
}

impl SharedBuffer {
    /// Creates a new zero-filled shared memory buffer of `len` bytes with full
    /// `READ | WRITE` rights. Backing 4 KiB frames are allocated lazily on
    /// demand from `UserMemoryPool`.
    pub fn new(len: u64) -> Result<Self, SharedBufferError> {
        if len > MAX_SHARED_BUFFER_BYTES {
            return Err(SharedBufferError::SizeExceeded {
                requested: len,
                max: MAX_SHARED_BUFFER_BYTES,
            });
        }
        Ok(Self {
            inner: Arc::new(SharedBufferInner {
                object: SharedPageObject::new_anonymous(),
                len,
                sealed: AtomicBool::new(false),
                seal_lock: RwLock::new(false),
            }),
            rights: SharedBufferRights::READ | SharedBufferRights::WRITE,
        })
    }

    /// Creates a new shared memory buffer initialized with `bytes`, allocating
    /// backing frames immediately from `UserMemoryPool`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SharedBufferError> {
        let buf = Self::new(bytes.len() as u64)?;
        if !bytes.is_empty() {
            buf.write_at(0, bytes)?;
        }
        Ok(buf)
    }

    /// Wraps an existing `UserMemoryPool`-backed [`SharedPageObject`] with
    /// explicit `len`, attenuated `rights`, and initial `write_sealed` state.
    ///
    /// When `write_sealed` is `true`, [`SharedBufferRights::WRITE`] is stripped
    /// from the returned handle so rights and seal state remain consistent.
    pub fn from_object(
        object: SharedPageObject,
        len: u64,
        rights: SharedBufferRights,
        write_sealed: bool,
    ) -> Result<Self, SharedBufferError> {
        if len > MAX_SHARED_BUFFER_BYTES {
            return Err(SharedBufferError::SizeExceeded {
                requested: len,
                max: MAX_SHARED_BUFFER_BYTES,
            });
        }
        let effective_rights = if write_sealed {
            rights.difference(SharedBufferRights::WRITE)
        } else {
            rights
        };
        Ok(Self {
            inner: Arc::new(SharedBufferInner {
                object,
                len,
                sealed: AtomicBool::new(write_sealed),
                seal_lock: RwLock::new(write_sealed),
            }),
            rights: effective_rights,
        })
    }

    /// Byte length of this buffer.
    pub fn len(&self) -> u64 {
        self.inner.len
    }

    /// True when the buffer has zero byte length.
    pub fn is_empty(&self) -> bool {
        self.inner.len == 0
    }

    /// Effective rights held by this handle.
    ///
    /// Reports [`SharedBufferRights::WRITE`] clear once the underlying buffer
    /// has been write-sealed.
    pub fn rights(&self) -> SharedBufferRights {
        if self.is_write_sealed() {
            self.rights.difference(SharedBufferRights::WRITE)
        } else {
            self.rights
        }
    }

    /// Whether future writes to the underlying buffer are permanently sealed.
    pub fn is_write_sealed(&self) -> bool {
        self.inner.sealed.load(Ordering::Acquire)
    }

    /// Whether this handle can currently write to the buffer.
    pub fn is_writable(&self) -> bool {
        self.rights.contains(SharedBufferRights::WRITE) && !self.is_write_sealed()
    }

    /// Returns a new handle sharing the same backing frames whose rights are
    /// monotonically narrowed to `self.rights() & rights`.
    #[must_use]
    pub fn attenuate(&self, rights: SharedBufferRights) -> Self {
        Self {
            inner: self.inner.clone(),
            rights: self.rights().intersection(rights),
        }
    }

    /// Permanently seals writes to the underlying buffer across all handles.
    ///
    /// Requires the `WRITE` right on this handle; once sealed, subsequent
    /// [`Self::write_at`] calls on any handle sharing this backing fail with
    /// [`SharedBufferError::WriteSealed`].
    pub fn seal_write(&self) -> Result<(), SharedBufferError> {
        if !self.rights.contains(SharedBufferRights::WRITE) {
            return Err(SharedBufferError::PermissionDenied {
                required: SharedBufferRights::WRITE,
            });
        }
        let mut sealed = self.inner.seal_lock.write();
        *sealed = true;
        self.inner.sealed.store(true, Ordering::Release);
        Ok(())
    }

    /// Reads `out.len()` bytes starting at `offset` into `out`.
    ///
    /// Untouched sparse pages read as zeroes. Fails with
    /// [`SharedBufferError::PermissionDenied`] without `READ` or
    /// [`SharedBufferError::OutOfBounds`] when `offset + out.len() > self.len()`.
    pub fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<(), SharedBufferError> {
        if !self.rights.contains(SharedBufferRights::READ) {
            return Err(SharedBufferError::PermissionDenied {
                required: SharedBufferRights::READ,
            });
        }
        let len = out.len() as u64;
        let end = offset
            .checked_add(len)
            .ok_or(SharedBufferError::OutOfBounds {
                offset,
                len,
                size: self.inner.len,
            })?;
        if end > self.inner.len {
            return Err(SharedBufferError::OutOfBounds {
                offset,
                len,
                size: self.inner.len,
            });
        }
        if out.is_empty() {
            return Ok(());
        }
        // Clear `out` before overlaying resident frames so sparse pages never
        // expose caller-buffer leftovers.
        out.fill(0);
        self.inner.object.overlay_file_read(offset, out);
        Ok(())
    }

    /// Allocates and returns a `Vec<u8>` of `len` bytes read at `offset`.
    ///
    /// Validates rights and bounds before allocating the output vector.
    pub fn read_vec(&self, offset: u64, len: usize) -> Result<Vec<u8>, SharedBufferError> {
        if !self.rights.contains(SharedBufferRights::READ) {
            return Err(SharedBufferError::PermissionDenied {
                required: SharedBufferRights::READ,
            });
        }
        let len_u64 = len as u64;
        let end = offset
            .checked_add(len_u64)
            .ok_or(SharedBufferError::OutOfBounds {
                offset,
                len: len_u64,
                size: self.inner.len,
            })?;
        if end > self.inner.len {
            return Err(SharedBufferError::OutOfBounds {
                offset,
                len: len_u64,
                size: self.inner.len,
            });
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0u8; len];
        self.inner.object.overlay_file_read(offset, &mut out);
        Ok(out)
    }

    /// Writes `bytes` starting at `offset`, committing 4 KiB frames from
    /// `UserMemoryPool` on demand.
    pub fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), SharedBufferError> {
        if !self.rights.contains(SharedBufferRights::WRITE) {
            return Err(if self.is_write_sealed() {
                SharedBufferError::WriteSealed
            } else {
                SharedBufferError::PermissionDenied {
                    required: SharedBufferRights::WRITE,
                }
            });
        }
        let len = bytes.len() as u64;
        let end = offset
            .checked_add(len)
            .ok_or(SharedBufferError::OutOfBounds {
                offset,
                len,
                size: self.inner.len,
            })?;
        if end > self.inner.len {
            return Err(SharedBufferError::OutOfBounds {
                offset,
                len,
                size: self.inner.len,
            });
        }
        let sealed = self.inner.seal_lock.read();
        if *sealed {
            return Err(SharedBufferError::WriteSealed);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let page_size = PhysFrame::SIZE as u64;
        let first_page = offset / page_size;
        let last_page = (end - 1) / page_size;
        for page_index in first_page..=last_page {
            self.inner
                .object
                .get_or_alloc_frame(page_index)
                .map_err(|err| match err {
                    NativeError::OutOfMemory => SharedBufferError::OutOfMemory,
                    _ => SharedBufferError::OutOfMemory,
                })?;
        }
        self.inner.object.apply_file_write(offset, bytes);
        Ok(())
    }

    /// Underlying `UserMemoryPool`-backed [`SharedPageObject`], for coherent
    /// zero-copy sharing with native `memfd` mappings.
    pub fn shared_object(&self) -> &SharedPageObject {
        &self.inner.object
    }

    /// Whether `self` and `other` reference the same underlying buffer object.
    pub fn same_backing(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

/// One capability handle carried alongside an IPC message.
///
/// Structured as an enum so every transferable kernel capability rides the same
/// bounded, stream-offset-anchored transport with uniform lifecycle semantics.
#[derive(Clone, Debug)]
pub enum IpcAttachment {
    /// Capability-scoped `UserMemoryPool`-backed shared memory buffer.
    SharedBuffer(SharedBuffer),
    /// Presentation-only GPU buffer handle retaining its backing blob until
    /// dropped, without granting command-submission or CPU-mapping authority.
    GpuBuffer(GpuBuffer),
    /// Immutable validated scanout image capability retaining its GPU blob.
    GpuImage(GpuImage),
    /// Read-only completion timeline capability (value 1 = signaled for binary
    /// presentation/release fences).
    Timeline(SharedTimeline),
    /// Producer/reader synchronization timeline authority (for explicit
    /// timeline sync objects and component-to-component completion signals).
    SignalSource(TimelineSource),
}

/// One received IPC payload chunk paired with any capability attachments
/// anchored at its start offset.
#[derive(Debug)]
pub struct IpcMessage {
    pub bytes: Bytes,
    pub attachments: Vec<IpcAttachment>,
}

/// Failure on a duplex IPC endpoint operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum IpcError {
    /// Either the peer dropped its endpoint/listener or the local write half
    /// was closed.
    #[error("the IPC channel direction is closed")]
    Closed,
    /// A single message attempted to attach more than [`MAX_IPC_ATTACHMENTS`]
    /// capability handles.
    #[error("IPC message exceeds maximum of {max} capability attachments")]
    TooManyAttachments { max: usize },
}

/// Outcome of a non-blocking IPC send.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum IpcSendError {
    #[error("the IPC channel direction is closed")]
    Closed,
    #[error("the IPC channel buffer is full")]
    WouldBlock,
    #[error("IPC message exceeds maximum of {max} capability attachments")]
    TooManyAttachments { max: usize },
}

/// Outcome of a non-blocking IPC receive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum IpcRecvError {
    #[error("no IPC data or attachment is currently buffered")]
    WouldBlock,
}

/// Outcome of a non-blocking [`IpcConnector::try_connect`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum IpcConnectError {
    #[error("the IPC listener has been closed")]
    Refused,
    #[error("the IPC listener backlog is full")]
    WouldBlock,
}

/// Snapshot of an [`IpcEndpoint`]'s readiness for `poll`/`epoll` bridging.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpcReadiness {
    pub readable: bool,
    pub writable: bool,
    pub peer_write_closed: bool,
    pub peer_read_closed: bool,
}

/// Why an IPC grant list on a child spawn could not be assembled.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum IpcGrantError {
    #[error("IPC grant name must not be empty")]
    EmptyName,
    #[error("IPC grant name exceeds {max} bytes")]
    NameTooLong { max: usize },
    #[error("duplicate IPC grant name {0:?}")]
    DuplicateName(String),
    #[error("an instance accepts at most {max} IPC endpoint grants")]
    TooManyGrants { max: usize },
}

struct AttachmentMark {
    offset: u64,
    len: usize,
    attachments: Vec<IpcAttachment>,
}

struct AttachmentQueue {
    marks: VecDeque<AttachmentMark>,
    inflight_attachments: usize,
    receiver_closed: bool,
}

impl AttachmentQueue {
    const fn new() -> Self {
        Self {
            marks: VecDeque::new(),
            inflight_attachments: 0,
            receiver_closed: false,
        }
    }

    fn has_room(&self, new_attachments: usize) -> bool {
        self.marks.len() < MAX_IPC_QUEUED_MARKS
            && self.inflight_attachments.saturating_add(new_attachments)
                <= MAX_IPC_INFLIGHT_ATTACHMENTS
    }

    fn clear_and_close_receiver(&mut self) {
        self.receiver_closed = true;
        self.marks.clear();
        self.inflight_attachments = 0;
    }
}

struct RecvCarry {
    bytes: Bytes,
    offset: u64,
}

impl RecvCarry {
    const fn new() -> Self {
        Self {
            bytes: Bytes::new(),
            offset: 0,
        }
    }
}

fn take_or_peek_carry(carry: &mut RecvCarry, max_bytes: usize, peek: bool) -> Bytes {
    if peek {
        carry.bytes.slice(..carry.bytes.len().min(max_bytes))
    } else if carry.bytes.len() <= max_bytes {
        let len = carry.bytes.len();
        carry.offset = carry.offset.wrapping_add(len as u64);
        core::mem::take(&mut carry.bytes)
    } else {
        carry.offset = carry.offset.wrapping_add(max_bytes as u64);
        carry.bytes.split_to(max_bytes)
    }
}

struct IpcEndpointInner {
    writer: Mutex<Option<ByteWriter>>,
    reader: Mutex<Option<ByteReader>>,
    carry: Mutex<RecvCarry>,
    recv_lock: RawMutex,
    inbound_marks: Arc<Mutex<AttachmentQueue>>,
    outbound_marks: Arc<Mutex<AttachmentQueue>>,
    read_notify: StdArc<Notify>,
    peer_read_notify: StdArc<Notify>,
    write_notify: StdArc<Notify>,
    peer_write_notify: StdArc<Notify>,
}

impl IpcEndpointInner {
    async fn read(&self, max_bytes: u32) -> Result<Option<Bytes>, IpcError> {
        if max_bytes == 0 {
            let Some(reader) = self.reader.lock().clone() else {
                return Ok(None);
            };
            let carry_empty = self.carry.lock().bytes.is_empty();
            if carry_empty && !reader.has_buffered_data() && reader.is_writer_closed() {
                return Ok(None);
            }
            return Ok(Some(Bytes::new()));
        }
        match self
            .recv_message_with_options(max_bytes as usize, false, false, false)
            .await
        {
            Ok(Some(msg)) => Ok(Some(msg.bytes)),
            Ok(None) => Ok(None),
            Err(IpcRecvError::WouldBlock) => unreachable!("blocking recv never returns WouldBlock"),
        }
    }

    async fn write(&self, bytes: &[u8]) -> Result<(), IpcError> {
        let writer = self.writer.lock().clone().ok_or(IpcError::Closed)?;
        if bytes.is_empty() {
            if writer.is_reader_closed() {
                return Err(IpcError::Closed);
            }
            return Ok(());
        }
        writer
            .write_slice(bytes)
            .await
            .map_err(|_| IpcError::Closed)?;
        self.peer_read_notify.notify_all();
        Ok(())
    }

    async fn send_message(
        &self,
        bytes: &[u8],
        attachments: Vec<IpcAttachment>,
    ) -> Result<usize, IpcError> {
        match self
            .send_message_with_options(bytes, attachments, false)
            .await
        {
            Ok(written) => Ok(written),
            Err(IpcSendError::Closed) => Err(IpcError::Closed),
            Err(IpcSendError::TooManyAttachments { max }) => {
                Err(IpcError::TooManyAttachments { max })
            }
            Err(IpcSendError::WouldBlock) => unreachable!("blocking send never returns WouldBlock"),
        }
    }

    async fn send_message_with_options(
        &self,
        bytes: &[u8],
        attachments: Vec<IpcAttachment>,
        nonblocking: bool,
    ) -> Result<usize, IpcSendError> {
        if attachments.len() > MAX_IPC_ATTACHMENTS {
            return Err(IpcSendError::TooManyAttachments {
                max: MAX_IPC_ATTACHMENTS,
            });
        }
        let writer = self.writer.lock().clone().ok_or(IpcSendError::Closed)?;
        if attachments.is_empty() {
            if bytes.is_empty() {
                if writer.is_reader_closed() {
                    return Err(IpcSendError::Closed);
                }
                return Ok(0);
            }
            if nonblocking {
                let outcome = match writer.try_write_slice(bytes) {
                    TryWriteSlice::Written(n) => Ok(n),
                    TryWriteSlice::Full => Err(IpcSendError::WouldBlock),
                    TryWriteSlice::Closed => Err(IpcSendError::Closed),
                };
                if outcome.is_ok() {
                    self.peer_read_notify.notify_all();
                }
                return outcome;
            }
            writer
                .write_slice(bytes)
                .await
                .map_err(|_| IpcSendError::Closed)?;
            self.peer_read_notify.notify_all();
            return Ok(bytes.len());
        }

        let new_count = attachments.len();
        let mut pending_attachments = Some(attachments);

        // Zero-byte message carrying attachments (used by component <-> component
        // capability transfers; Linux `AF_UNIX` stream `sendmsg` rejects or skips
        // 0-byte sends upstream).
        if bytes.is_empty() {
            loop {
                let mut wait = writer.wait_state();
                let outcome = {
                    let mut guard = self.outbound_marks.lock();
                    if writer.is_reader_closed() || guard.receiver_closed {
                        Err(IpcSendError::Closed)
                    } else if !guard.has_room(new_count) {
                        Err(IpcSendError::WouldBlock)
                    } else {
                        let (res, offset) = writer.try_write_slice_with_offset(&[]);
                        match res {
                            TryWriteSlice::Written(0) => {
                                let attached = pending_attachments
                                    .take()
                                    .expect("attachments present once");
                                guard.marks.push_back(AttachmentMark {
                                    offset,
                                    len: 0,
                                    attachments: attached,
                                });
                                guard.inflight_attachments += new_count;
                                Ok(0)
                            }
                            TryWriteSlice::Closed => Err(IpcSendError::Closed),
                            TryWriteSlice::Full | TryWriteSlice::Written(_) => {
                                Err(IpcSendError::WouldBlock)
                            }
                        }
                    }
                };
                match outcome {
                    Ok(n) => {
                        writer.notify_readable();
                        self.peer_read_notify.notify_all();
                        return Ok(n);
                    }
                    Err(IpcSendError::WouldBlock) if !nonblocking => {
                        poll_fn(|cx| writer.poll_changed(cx, &mut wait)).await;
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        // Non-empty bytes + attachments: anchor attachments atomically to the
        // first byte offset written into the ring.
        let first_written = loop {
            let mut wait = writer.wait_state();
            let outcome = {
                let mut guard = self.outbound_marks.lock();
                if writer.is_reader_closed() || guard.receiver_closed {
                    Err(IpcSendError::Closed)
                } else if !guard.has_room(new_count) {
                    Err(IpcSendError::WouldBlock)
                } else {
                    match writer.try_write_slice_with_offset(bytes) {
                        (TryWriteSlice::Written(n), start_offset) if n > 0 => {
                            let attached = pending_attachments
                                .take()
                                .expect("attachments present once");
                            guard.marks.push_back(AttachmentMark {
                                offset: start_offset,
                                len: n,
                                attachments: attached,
                            });
                            guard.inflight_attachments += new_count;
                            Ok(n)
                        }
                        (TryWriteSlice::Closed, _) => Err(IpcSendError::Closed),
                        (TryWriteSlice::Full | TryWriteSlice::Written(_), _) => {
                            Err(IpcSendError::WouldBlock)
                        }
                    }
                }
            };
            match outcome {
                Ok(n) => {
                    self.peer_read_notify.notify_all();
                    break n;
                }
                Err(IpcSendError::WouldBlock) if !nonblocking => {
                    poll_fn(|cx| writer.poll_changed(cx, &mut wait)).await;
                }
                Err(err) => return Err(err),
            }
        };

        if first_written < bytes.len() && !nonblocking {
            match writer.write_slice(&bytes[first_written..]).await {
                Ok(()) => {
                    self.peer_read_notify.notify_all();
                    return Ok(bytes.len());
                }
                Err(_) => return Ok(first_written),
            }
        }
        Ok(first_written)
    }

    async fn recv_message(&self, max_bytes: u32) -> Result<Option<IpcMessage>, IpcError> {
        match self
            .recv_message_with_options(max_bytes as usize, false, false, true)
            .await
        {
            Ok(msg) => Ok(msg),
            Err(IpcRecvError::WouldBlock) => unreachable!("blocking recv never returns WouldBlock"),
        }
    }

    async fn recv_message_with_options(
        &self,
        max_bytes: usize,
        nonblocking: bool,
        peek: bool,
        accept_attachments: bool,
    ) -> Result<Option<IpcMessage>, IpcRecvError> {
        let Some(reader) = self.reader.lock().clone() else {
            return Ok(None);
        };
        let _recv_guard = if nonblocking {
            let Some(guard) = self.recv_lock.try_lock() else {
                return Err(IpcRecvError::WouldBlock);
            };
            guard
        } else {
            self.recv_lock.lock().await
        };

        loop {
            // Check for an already-buffered carry chunk or a zero-length
            // attachment mark anchored right at `carry.offset`.
            let mut notify_writable = false;
            let ready_from_carry_or_zero_mark = {
                let mut carry_guard = self.carry.lock();
                let mut queue_guard = self.inbound_marks.lock();
                let carry_start = carry_guard.offset;
                while queue_guard
                    .marks
                    .front()
                    .is_some_and(|mark| mark.offset < carry_start)
                {
                    if let Some(stale) = queue_guard.marks.pop_front() {
                        queue_guard.inflight_attachments = queue_guard
                            .inflight_attachments
                            .saturating_sub(stale.attachments.len());
                        notify_writable = true;
                    }
                }
                if let Some(front) = queue_guard.marks.front()
                    && front.offset == carry_start
                    && front.len == 0
                {
                    let attachments = if peek {
                        if accept_attachments {
                            front.attachments.clone()
                        } else {
                            Vec::new()
                        }
                    } else {
                        let popped = queue_guard
                            .marks
                            .pop_front()
                            .expect("front zero-length mark present");
                        queue_guard.inflight_attachments = queue_guard
                            .inflight_attachments
                            .saturating_sub(popped.attachments.len());
                        notify_writable = true;
                        if accept_attachments {
                            popped.attachments
                        } else {
                            Vec::new()
                        }
                    };
                    if accept_attachments || !peek {
                        // When a caller drops attachments via plain `read` (`!accept_attachments`),
                        // keep looping so it receives actual bytes rather than a spurious empty read.
                        if accept_attachments {
                            Some(IpcMessage {
                                bytes: Bytes::new(),
                                attachments,
                            })
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else if !carry_guard.bytes.is_empty() {
                    if max_bytes == 0 {
                        Some(IpcMessage {
                            bytes: Bytes::new(),
                            attachments: Vec::new(),
                        })
                    } else {
                        let carry_end = carry_start.wrapping_add(carry_guard.bytes.len() as u64);
                        if let Some(front) = queue_guard.marks.front() {
                            if front.offset == carry_start {
                                let limit = max_bytes.min(front.len).min(carry_guard.bytes.len());
                                let data = take_or_peek_carry(&mut carry_guard, limit, peek);
                                let attachments = if peek {
                                    if accept_attachments {
                                        front.attachments.clone()
                                    } else {
                                        Vec::new()
                                    }
                                } else {
                                    let popped = queue_guard
                                        .marks
                                        .pop_front()
                                        .expect("front stream mark present");
                                    queue_guard.inflight_attachments = queue_guard
                                        .inflight_attachments
                                        .saturating_sub(popped.attachments.len());
                                    notify_writable = true;
                                    if accept_attachments {
                                        popped.attachments
                                    } else {
                                        Vec::new()
                                    }
                                };
                                Some(IpcMessage {
                                    bytes: data,
                                    attachments,
                                })
                            } else if front.offset < carry_end {
                                let prefix_len = (front.offset - carry_start) as usize;
                                let limit = max_bytes.min(prefix_len);
                                let data = take_or_peek_carry(&mut carry_guard, limit, peek);
                                Some(IpcMessage {
                                    bytes: data,
                                    attachments: Vec::new(),
                                })
                            } else {
                                let data = take_or_peek_carry(&mut carry_guard, max_bytes, peek);
                                Some(IpcMessage {
                                    bytes: data,
                                    attachments: Vec::new(),
                                })
                            }
                        } else {
                            let data = take_or_peek_carry(&mut carry_guard, max_bytes, peek);
                            Some(IpcMessage {
                                bytes: data,
                                attachments: Vec::new(),
                            })
                        }
                    }
                } else {
                    None
                }
            };
            if notify_writable {
                reader.notify_writable();
                self.peer_write_notify.notify_all();
            }
            if let Some(msg) = ready_from_carry_or_zero_mark {
                return Ok(Some(msg));
            }
            if notify_writable {
                // We just discarded a zero-length mark for a plain `read`; re-check immediately.
                continue;
            }
            if max_bytes == 0 && !accept_attachments {
                if !reader.has_buffered_data() && reader.is_writer_closed() {
                    return Ok(None);
                }
                return Ok(Some(IpcMessage {
                    bytes: Bytes::new(),
                    attachments: Vec::new(),
                }));
            }

            // Carry is empty and no zero-length mark sits at `carry.offset`:
            // arm reader wait state before probing the ring.
            let mut wait = reader.wait_state();
            match reader.try_read_with_offset() {
                (TryRead::Ready(bytes), offset) => {
                    {
                        let mut carry_guard = self.carry.lock();
                        carry_guard.bytes = bytes;
                        carry_guard.offset = offset;
                    }
                    self.peer_write_notify.notify_all();
                    continue;
                }
                (TryRead::Eof, _) => {
                    // Check one last time whether a zero-length mark landed at EOF
                    // before the writer closed.
                    let has_eof_mark = {
                        let carry_guard = self.carry.lock();
                        let queue_guard = self.inbound_marks.lock();
                        queue_guard
                            .marks
                            .front()
                            .is_some_and(|mark| mark.offset == carry_guard.offset && mark.len == 0)
                    };
                    if has_eof_mark {
                        continue;
                    }
                    return Ok(None);
                }
                (TryRead::Pending, _) => {
                    // A zero-length mark may have arrived concurrently before we
                    // park on `reader.poll_changed`.
                    let has_zero_mark = {
                        let carry_guard = self.carry.lock();
                        let queue_guard = self.inbound_marks.lock();
                        queue_guard
                            .marks
                            .front()
                            .is_some_and(|mark| mark.offset == carry_guard.offset && mark.len == 0)
                    };
                    if has_zero_mark {
                        continue;
                    }
                    if nonblocking {
                        return Err(IpcRecvError::WouldBlock);
                    }
                    poll_fn(|cx| reader.poll_changed(cx, &mut wait)).await;
                }
            }
        }
    }

    fn readiness(&self) -> IpcReadiness {
        let mut ready = IpcReadiness::default();
        if let Some(reader) = self.reader.lock().clone() {
            let carry_guard = self.carry.lock();
            let queue_guard = self.inbound_marks.lock();
            let has_zero_mark = queue_guard
                .marks
                .front()
                .is_some_and(|mark| mark.offset == carry_guard.offset && mark.len == 0);
            let has_data =
                !carry_guard.bytes.is_empty() || reader.has_buffered_data() || has_zero_mark;
            let writer_closed = reader.is_writer_closed();
            ready.readable = has_data || writer_closed;
            ready.peer_write_closed = writer_closed;
        } else {
            ready.readable = true;
            ready.peer_write_closed = true;
        }
        if let Some(writer) = self.writer.lock().clone() {
            let reader_closed = writer.is_reader_closed();
            ready.peer_read_closed = reader_closed;
            if !reader_closed {
                let marks_room = self.outbound_marks.lock().has_room(1);
                ready.writable = writer.is_writable() && marks_room;
            }
        } else {
            ready.peer_read_closed = true;
        }
        ready
    }

    fn close_read(&self) {
        if let Some(reader) = self.reader.lock().take() {
            reader.close();
        }
        self.carry.lock().bytes = Bytes::new();
        self.inbound_marks.lock().clear_and_close_receiver();
        self.read_notify.notify_all();
        self.peer_write_notify.notify_all();
    }

    fn close_write(&self) {
        if let Some(writer) = self.writer.lock().take() {
            writer.close();
        }
        self.peer_read_notify.notify_all();
        self.write_notify.notify_all();
    }

    fn close_both(&self) {
        self.close_write();
        self.close_read();
    }
}

/// Shared borrow handle used by async host methods and the Linux bridge so
/// concurrent tasks may await `read`/`write`/`send_message`/`recv_message`
/// without holding a store or table lock.
#[derive(Clone)]
pub(crate) struct IpcEndpointRef {
    inner: Arc<IpcEndpointInner>,
}

impl IpcEndpointRef {
    #[cfg(feature = "wasmtime-runtime")]
    pub(crate) async fn read(&self, max_bytes: u32) -> Result<Option<Bytes>, IpcError> {
        self.inner.read(max_bytes).await
    }

    #[cfg(feature = "wasmtime-runtime")]
    pub(crate) async fn write(&self, bytes: &[u8]) -> Result<(), IpcError> {
        self.inner.write(bytes).await
    }

    #[cfg(feature = "wasmtime-runtime")]
    pub(crate) async fn send_message(
        &self,
        bytes: &[u8],
        attachments: Vec<IpcAttachment>,
    ) -> Result<usize, IpcError> {
        self.inner.send_message(bytes, attachments).await
    }

    #[cfg(feature = "wasmtime-runtime")]
    pub(crate) async fn recv_message(
        &self,
        max_bytes: u32,
    ) -> Result<Option<IpcMessage>, IpcError> {
        self.inner.recv_message(max_bytes).await
    }

    #[cfg(feature = "linux")]
    pub(crate) async fn send_message_with_options(
        &self,
        bytes: &[u8],
        attachments: Vec<IpcAttachment>,
        nonblocking: bool,
    ) -> Result<usize, IpcSendError> {
        self.inner
            .send_message_with_options(bytes, attachments, nonblocking)
            .await
    }

    #[cfg(feature = "linux")]
    pub(crate) async fn recv_message_with_options(
        &self,
        max_bytes: usize,
        nonblocking: bool,
        peek: bool,
        accept_attachments: bool,
    ) -> Result<Option<IpcMessage>, IpcRecvError> {
        self.inner
            .recv_message_with_options(max_bytes, nonblocking, peek, accept_attachments)
            .await
    }

    #[cfg(feature = "linux")]
    pub(crate) fn readiness(&self) -> IpcReadiness {
        self.inner.readiness()
    }

    #[cfg(feature = "linux")]
    pub(crate) fn close_read(&self) {
        self.inner.close_read();
    }

    #[cfg(feature = "linux")]
    pub(crate) fn close_write(&self) {
        self.inner.close_write();
    }
}

/// One end of a bounded duplex capability channel carrying bytes and
/// stream-anchored [`IpcAttachment`] handles.
pub struct IpcEndpoint {
    inner: Arc<IpcEndpointInner>,
}

impl core::fmt::Debug for IpcEndpoint {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("IpcEndpoint")
            .field("write_open", &self.inner.writer.lock().is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for IpcEndpoint {
    fn drop(&mut self) {
        self.inner.close_both();
    }
}

/// Creates a connected pair of bounded duplex capability endpoints.
pub fn ipc_channel() -> (IpcEndpoint, IpcEndpoint) {
    let (tx_ab, rx_ab) = byte_channel();
    let (tx_ba, rx_ba) = byte_channel();
    let marks_ab = Arc::new(Mutex::new(AttachmentQueue::new()));
    let marks_ba = Arc::new(Mutex::new(AttachmentQueue::new()));
    let read_notify_a = StdArc::new(Notify::new());
    let read_notify_b = StdArc::new(Notify::new());
    let write_notify_a = StdArc::new(Notify::new());
    let write_notify_b = StdArc::new(Notify::new());
    let first = IpcEndpoint {
        inner: Arc::new(IpcEndpointInner {
            writer: Mutex::new(Some(tx_ab)),
            reader: Mutex::new(Some(rx_ba)),
            carry: Mutex::new(RecvCarry::new()),
            recv_lock: RawMutex::new(),
            inbound_marks: marks_ba.clone(),
            outbound_marks: marks_ab.clone(),
            read_notify: read_notify_a.clone(),
            peer_read_notify: read_notify_b.clone(),
            write_notify: write_notify_a.clone(),
            peer_write_notify: write_notify_b.clone(),
        }),
    };
    let second = IpcEndpoint {
        inner: Arc::new(IpcEndpointInner {
            writer: Mutex::new(Some(tx_ba)),
            reader: Mutex::new(Some(rx_ab)),
            carry: Mutex::new(RecvCarry::new()),
            recv_lock: RawMutex::new(),
            inbound_marks: marks_ab,
            outbound_marks: marks_ba,
            read_notify: read_notify_b,
            peer_read_notify: read_notify_a,
            write_notify: write_notify_b,
            peer_write_notify: write_notify_a,
        }),
    };
    (first, second)
}

impl IpcEndpoint {
    #[cfg(any(feature = "wasmtime-runtime", feature = "linux", test))]
    pub(crate) fn shared(&self) -> IpcEndpointRef {
        IpcEndpointRef {
            inner: self.inner.clone(),
        }
    }

    /// Notification handle signaled whenever inbound bytes, attachments, or
    /// peer EOF arrive on this endpoint.
    pub fn read_notify(&self) -> StdArc<Notify> {
        StdArc::clone(&self.inner.read_notify)
    }

    /// Notification handle signaled whenever outbound buffer space opens or
    /// the peer closes its read half.
    pub fn write_notify(&self) -> StdArc<Notify> {
        StdArc::clone(&self.inner.write_notify)
    }

    /// Reads up to `max_bytes` from the peer, discarding any attachments
    /// anchored to those bytes.
    ///
    /// Returns `Ok(None)` once the peer has closed its write half (or
    /// dropped its endpoint) and all buffered bytes have been consumed.
    pub async fn read(&self, max_bytes: u32) -> Result<Option<Bytes>, IpcError> {
        self.inner.read(max_bytes).await
    }

    /// Writes `bytes` to the peer, suspending cooperatively while the
    /// channel's bounded buffer is full.
    pub async fn write(&self, bytes: &[u8]) -> Result<(), IpcError> {
        self.inner.write(bytes).await
    }

    /// Sends `bytes` together with up to [`MAX_IPC_ATTACHMENTS`] capability
    /// attachments anchored at the start of `bytes`.
    pub async fn send_message(
        &self,
        bytes: &[u8],
        attachments: Vec<IpcAttachment>,
    ) -> Result<usize, IpcError> {
        self.inner.send_message(bytes, attachments).await
    }

    /// Non-blocking message send with optional attachments.
    pub async fn send_message_nonblocking(
        &self,
        bytes: &[u8],
        attachments: Vec<IpcAttachment>,
    ) -> Result<usize, IpcSendError> {
        self.inner
            .send_message_with_options(bytes, attachments, true)
            .await
    }

    /// Receives up to `max_bytes` together with any capability attachments
    /// anchored at the current stream offset.
    ///
    /// Returns `Ok(None)` once the peer has closed its write half and all
    /// buffered bytes and attachments have been consumed.
    pub async fn recv_message(&self, max_bytes: u32) -> Result<Option<IpcMessage>, IpcError> {
        self.inner.recv_message(max_bytes).await
    }

    /// Receives with explicit `nonblocking`, `peek`, and `accept_attachments`
    /// controls (used by native Linux `AF_UNIX` bridge sockets).
    pub async fn recv_message_with_options(
        &self,
        max_bytes: usize,
        nonblocking: bool,
        peek: bool,
        accept_attachments: bool,
    ) -> Result<Option<IpcMessage>, IpcRecvError> {
        self.inner
            .recv_message_with_options(max_bytes, nonblocking, peek, accept_attachments)
            .await
    }

    /// Samples non-destructive read/write/hangup readiness.
    pub fn readiness(&self) -> IpcReadiness {
        self.inner.readiness()
    }

    /// Half-closes the inbound direction, discarding buffered attachments and
    /// waking any backpressured peer writer with [`IpcError::Closed`].
    pub fn close_read(&self) {
        self.inner.close_read();
    }

    /// Half-closes the outbound direction, delivering EOF (`Ok(None)`) to
    /// the peer's reader once queued bytes drain while keeping the inbound
    /// direction open.
    pub fn close_write(&self) {
        self.inner.close_write();
    }
}

struct IpcListenerState {
    backlog: VecDeque<IpcEndpoint>,
    max_backlog: usize,
    listener_closed: bool,
    live_connectors: usize,
}

struct IpcListenerInner {
    state: Mutex<IpcListenerState>,
    accept_notify: Notify,
    connect_notify: Notify,
}

impl IpcListenerInner {
    async fn accept(&self) -> Result<Option<IpcEndpoint>, IpcError> {
        loop {
            let waiter = self.accept_notify.notified();
            let outcome = {
                let mut state = self.state.lock();
                if let Some(endpoint) = state.backlog.pop_front() {
                    Some(Ok(Some(endpoint)))
                } else if state.listener_closed || state.live_connectors == 0 {
                    Some(Ok(None))
                } else {
                    None
                }
            };
            if let Some(result) = outcome {
                if matches!(result, Ok(Some(_))) {
                    self.connect_notify.notify_all();
                }
                return result;
            }
            waiter.await;
        }
    }

    fn close_listener(&self) {
        let drained: Vec<IpcEndpoint> = {
            let mut state = self.state.lock();
            state.listener_closed = true;
            state.backlog.drain(..).collect()
        };
        drop(drained);
        self.accept_notify.notify_all();
        self.connect_notify.notify_all();
    }

    async fn connect(&self) -> Result<IpcEndpoint, IpcError> {
        loop {
            let waiter = self.connect_notify.notified();
            let outcome = {
                let mut state = self.state.lock();
                if state.listener_closed {
                    Some(Err(IpcError::Closed))
                } else if state.backlog.len() < state.max_backlog {
                    let (client, server) = ipc_channel();
                    state.backlog.push_back(server);
                    Some(Ok(client))
                } else {
                    None
                }
            };
            if let Some(result) = outcome {
                if result.is_ok() {
                    self.accept_notify.notify_all();
                }
                return result;
            }
            waiter.await;
        }
    }

    fn try_connect(&self) -> Result<IpcEndpoint, IpcConnectError> {
        let client = {
            let mut state = self.state.lock();
            if state.listener_closed {
                return Err(IpcConnectError::Refused);
            }
            if state.backlog.len() >= state.max_backlog {
                return Err(IpcConnectError::WouldBlock);
            }
            let (client, server) = ipc_channel();
            state.backlog.push_back(server);
            client
        };
        self.accept_notify.notify_all();
        Ok(client)
    }
}

/// Shared borrow handle used by async host methods to await
/// [`IpcListener::accept`] without holding a store lock.
#[cfg(feature = "wasmtime-runtime")]
#[derive(Clone)]
pub(crate) struct IpcListenerRef {
    inner: Arc<IpcListenerInner>,
}

#[cfg(feature = "wasmtime-runtime")]
impl IpcListenerRef {
    pub(crate) async fn accept(&self) -> Result<Option<IpcEndpoint>, IpcError> {
        self.inner.accept().await
    }
}

/// Server-side accept endpoint for incoming capability IPC and cross-ABI
/// container connections.
pub struct IpcListener {
    inner: Arc<IpcListenerInner>,
}

impl core::fmt::Debug for IpcListener {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let state = self.inner.state.lock();
        formatter
            .debug_struct("IpcListener")
            .field("backlog_len", &state.backlog.len())
            .field("max_backlog", &state.max_backlog)
            .field("closed", &state.listener_closed)
            .field("live_connectors", &state.live_connectors)
            .finish()
    }
}

impl Drop for IpcListener {
    fn drop(&mut self) {
        self.inner.close_listener();
    }
}

impl IpcListener {
    #[cfg(feature = "wasmtime-runtime")]
    pub(crate) fn shared(&self) -> IpcListenerRef {
        IpcListenerRef {
            inner: self.inner.clone(),
        }
    }

    /// Accepts the next incoming connection, or returns `Ok(None)` once all
    /// [`IpcConnector`] handles have been dropped (or [`Self::close`] was
    /// called) and the backlog is drained.
    pub async fn accept(&self) -> Result<Option<IpcEndpoint>, IpcError> {
        self.inner.accept().await
    }

    /// Closes this listener, refusing future connects and dropping any
    /// unaccepted pending endpoints.
    pub fn close(&self) {
        self.inner.close_listener();
    }
}

/// Cloneable client-connect capability targeting one [`IpcListener`].
///
/// Component callers connect directly with [`Self::connect`], and Linux
/// containers receive explicit connectors via `ContainerConfig::socket_bridges`.
pub struct IpcConnector {
    inner: Arc<IpcListenerInner>,
}

impl Clone for IpcConnector {
    fn clone(&self) -> Self {
        {
            let mut state = self.inner.state.lock();
            state.live_connectors = state
                .live_connectors
                .checked_add(1)
                .expect("IpcConnector reference count overflow");
        }
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl Drop for IpcConnector {
    fn drop(&mut self) {
        let became_zero = {
            let mut state = self.inner.state.lock();
            state.live_connectors = state.live_connectors.saturating_sub(1);
            state.live_connectors == 0
        };
        if became_zero {
            self.inner.accept_notify.notify_all();
        }
    }
}

impl core::fmt::Debug for IpcConnector {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("IpcConnector")
            .field("closed", &self.inner.state.lock().listener_closed)
            .finish()
    }
}

impl IpcConnector {
    /// Opens a new bidirectional [`IpcEndpoint`] connected to this connector's
    /// [`IpcListener`], suspending cooperatively if the backlog is full.
    pub async fn connect(&self) -> Result<IpcEndpoint, IpcError> {
        self.inner.connect().await
    }

    /// Non-blocking connect attempt returning [`IpcConnectError::WouldBlock`]
    /// when the backlog is full or [`IpcConnectError::Refused`] when the
    /// listener has closed.
    pub fn try_connect(&self) -> Result<IpcEndpoint, IpcConnectError> {
        self.inner.try_connect()
    }
}

/// Creates a bounded [`IpcListener`] and its initial [`IpcConnector`].
///
/// Passing `backlog == 0` selects [`DEFAULT_IPC_LISTENER_BACKLOG`]; larger
/// values are clamped to [`MAX_IPC_LISTENER_BACKLOG`].
pub fn ipc_listener(backlog: usize) -> (IpcListener, IpcConnector) {
    let max_backlog = if backlog == 0 {
        DEFAULT_IPC_LISTENER_BACKLOG
    } else {
        backlog.min(MAX_IPC_LISTENER_BACKLOG)
    };
    let inner = Arc::new(IpcListenerInner {
        state: Mutex::new(IpcListenerState {
            backlog: VecDeque::new(),
            max_backlog,
            listener_closed: false,
            live_connectors: 1,
        }),
        accept_notify: Notify::new(),
        connect_notify: Notify::new(),
    });
    (
        IpcListener {
            inner: inner.clone(),
        },
        IpcConnector { inner },
    )
}

struct UnixBridgeTableInner {
    next_id: u64,
    streams: BTreeMap<u64, IpcEndpoint>,
}

/// Per-container table mapping active cross-ABI `AF_UNIX` bridge stream IDs to
/// their client-side [`IpcEndpoint`] handles.
///
/// # Concurrency contract
///
/// All table mutations take one short non-awaiting `spin::Mutex` and return
/// cloned [`IpcEndpointRef`] handles before any async I/O. Dropping the last
/// `OwnedUnixBridge` descriptor calls [`Self::remove`], dropping the
/// [`IpcEndpoint`] and immediately signaling EOF to the peer.
#[derive(Clone)]
pub struct UnixBridgeTable {
    inner: Arc<Mutex<UnixBridgeTableInner>>,
}

impl Default for UnixBridgeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl UnixBridgeTable {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(UnixBridgeTableInner {
                next_id: 1,
                streams: BTreeMap::new(),
            })),
        }
    }

    /// Inserts a newly connected client [`IpcEndpoint`] and returns its unique
    /// stream ID together with its read and write readiness notifications.
    pub fn insert(&self, endpoint: IpcEndpoint) -> (u64, StdArc<Notify>, StdArc<Notify>) {
        let read_notify = endpoint.read_notify();
        let write_notify = endpoint.write_notify();
        let mut guard = self.inner.lock();
        let id = guard.next_id;
        guard.next_id = guard.next_id.wrapping_add(1).max(1);
        guard.streams.insert(id, endpoint);
        (id, read_notify, write_notify)
    }

    /// Clones a shared handle to an active bridge stream without holding the
    /// table lock across `.await`.
    #[cfg(feature = "linux")]
    pub(crate) fn get(&self, id: u64) -> Option<IpcEndpointRef> {
        self.inner.lock().streams.get(&id).map(IpcEndpoint::shared)
    }

    /// Removes and drops an active bridge stream, delivering EOF to its peer.
    pub fn remove(&self, id: u64) {
        let removed = self.inner.lock().streams.remove(&id);
        drop(removed);
    }

    /// Number of currently open cross-ABI bridge connections in this table.
    pub fn len(&self) -> usize {
        self.inner.lock().streams.len()
    }

    /// True when no bridge connections are open.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

type NamedEndpoints =
    ArrayVec<(ArrayString<MAX_IPC_GRANT_NAME_BYTES>, IpcEndpoint), MAX_IPC_GRANTS>;

/// Named [`IpcEndpoint`] capabilities handed to a newly spawned instance.
///
/// Each endpoint can be claimed at most once via [`Self::take`]; any
/// unclaimed endpoints are dropped automatically when the instance's
/// store is torn down, closing both directions cleanly for their peers.
#[derive(Debug, Default)]
pub struct IpcEndpointGrants {
    // Most launches transfer no endpoints. Keep their inline capacity off
    // the spawning fiber; a non-empty grant set allocates its storage once.
    entries: Option<Box<Mutex<NamedEndpoints>>>,
}

impl IpcEndpointGrants {
    pub const fn new() -> Self {
        Self { entries: None }
    }

    pub fn insert(&mut self, name: &str, endpoint: IpcEndpoint) -> Result<(), IpcGrantError> {
        if name.is_empty() {
            return Err(IpcGrantError::EmptyName);
        }
        let key = ArrayString::<MAX_IPC_GRANT_NAME_BYTES>::from(name).map_err(|_| {
            IpcGrantError::NameTooLong {
                max: MAX_IPC_GRANT_NAME_BYTES,
            }
        })?;
        let entries = self.entries.get_or_insert_with(Box::default).get_mut();
        if entries
            .iter()
            .any(|(existing, _)| existing.as_str() == name)
        {
            return Err(IpcGrantError::DuplicateName(String::from(name)));
        }
        entries
            .try_push((key, endpoint))
            .map_err(|_| IpcGrantError::TooManyGrants {
                max: MAX_IPC_GRANTS,
            })
    }

    /// Claims and removes the endpoint granted under `name`, or returns
    /// `None` if no unclaimed grant carries that name.
    pub fn take(&self, name: &str) -> Option<IpcEndpoint> {
        let mut entries = self.entries.as_ref()?.lock();
        let index = entries
            .iter()
            .position(|(existing, _)| existing.as_str() == name)?;
        Some(entries.remove(index).1)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.entries
            .as_ref()
            .map_or(0, |entries| entries.lock().len())
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use helios_hal::pmm::PhysFrame;

    use super::{
        IPC_MAX_CHUNK_BYTES, IpcAttachment, IpcConnectError, IpcEndpointGrants, IpcError,
        IpcGrantError, MAX_IPC_ATTACHMENTS, MAX_IPC_GRANT_NAME_BYTES, MAX_IPC_GRANTS,
        MAX_SHARED_BUFFER_BYTES, SharedBuffer, SharedBufferError, SharedBufferRights,
        UnixBridgeTable, ipc_channel, ipc_listener,
    };
    use crate::test_support::CountingWaker;

    fn ensure_test_user_pool() -> std::sync::MutexGuard<'static, ()> {
        crate::memory::test_pool::serialise()
    }

    #[test]
    fn duplex_channel_transfers_frames_both_ways_and_preserves_read_limits() {
        futures_lite::future::block_on(async {
            let (left, right) = ipc_channel();
            left.write(b"ping-from-left").await.unwrap();
            right.write(b"pong-from-right").await.unwrap();

            let head = right.read(4).await.unwrap().expect("bytes available");
            assert_eq!(&head[..], b"ping");
            let tail = right.read(64).await.unwrap().expect("remainder available");
            assert_eq!(&tail[..], b"-from-left");

            let reply = left.read(64).await.unwrap().expect("reply available");
            assert_eq!(&reply[..], b"pong-from-right");
        });
    }

    #[test]
    fn close_write_delivers_eof_after_buffered_bytes_while_keeping_reverse_open() {
        futures_lite::future::block_on(async {
            let (left, right) = ipc_channel();
            left.write(b"final").await.unwrap();
            left.close_write();

            assert_eq!(left.write(b"more").await, Err(IpcError::Closed));
            assert_eq!(
                right.read(16).await.unwrap().as_deref(),
                Some(b"final".as_slice())
            );
            assert_eq!(right.read(16).await.unwrap(), None);
            assert_eq!(right.read(0).await.unwrap(), None);

            // Reverse direction (`right -> left`) stays open.
            right.write(b"ack").await.unwrap();
            assert_eq!(
                left.read(16).await.unwrap().as_deref(),
                Some(b"ack".as_slice())
            );
        });
    }

    #[test]
    fn dropping_peer_wakes_parked_reader_with_eof_and_parked_writer_with_closed() {
        let (left, right) = ipc_channel();

        // Park a reader on `left` before `right` drops.
        let reader_waker = Arc::new(CountingWaker::default());
        let waker = Waker::from(reader_waker.clone());
        let mut cx = Context::from_waker(&waker);
        let mut read_fut = pin!(left.read(32));
        assert_eq!(read_fut.as_mut().poll(&mut cx), Poll::Pending);

        drop(right);
        assert!(reader_waker.wakes() >= 1);
        assert_eq!(read_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(None)));
        assert_eq!(
            futures_lite::future::block_on(left.write(b"orphan")),
            Err(IpcError::Closed)
        );
    }

    #[test]
    fn dropping_endpoint_wakes_parked_local_reader_clone_and_backpressured_peer_writer() {
        // Case 1: parked local `IpcEndpointRef::read` wakes with EOF when the
        // owning `IpcEndpoint` drops even though the read future cloned `ByteReader`.
        let (left, right) = ipc_channel();
        let left_ref = left.shared();
        let reader_waker = Arc::new(CountingWaker::default());
        let waker = Waker::from(reader_waker.clone());
        let mut cx = Context::from_waker(&waker);
        let mut read_fut = pin!(left_ref.read(64));
        assert_eq!(read_fut.as_mut().poll(&mut cx), Poll::Pending);

        drop(left);
        assert!(
            reader_waker.wakes() >= 1,
            "closing the endpoint must wake its own parked read future"
        );
        assert_eq!(read_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(None)));
        assert_eq!(
            futures_lite::future::block_on(right.write(b"after-drop")),
            Err(IpcError::Closed)
        );
        drop(right);

        // Case 2: a backpressured peer `write` wakes with `IpcError::Closed`
        // when the receiver `IpcEndpoint` drops while a local `IpcEndpointRef::read`
        // holds a live `ByteReader` clone.
        let (rx_end, tx_end) = ipc_channel();
        let rx_ref = rx_end.shared();
        let payload = vec![0x3c_u8; IPC_MAX_CHUNK_BYTES * 260];
        let writer_waker = Arc::new(CountingWaker::default());
        let w_waker = Waker::from(writer_waker.clone());
        let mut w_cx = Context::from_waker(&w_waker);
        let mut write_fut = pin!(tx_end.write(&payload));
        assert_eq!(write_fut.as_mut().poll(&mut w_cx), Poll::Pending);

        let extra_reader_clone = rx_end.inner.reader.lock().clone().expect("reader is open");
        drop(rx_end);
        assert!(
            writer_waker.wakes() >= 1,
            "closing the endpoint must wake a backpressured peer writer even with live reader clones"
        );
        assert_eq!(
            write_fut.as_mut().poll(&mut w_cx),
            Poll::Ready(Err(IpcError::Closed))
        );
        assert_eq!(futures_lite::future::block_on(rx_ref.read(64)), Ok(None));
        drop(extra_reader_clone);
    }

    #[test]
    fn bounded_queue_suspends_fast_writer_and_resumes_on_drain() {
        let (left, right) = ipc_channel();
        let payload = vec![0x5a_u8; IPC_MAX_CHUNK_BYTES * 260];
        let writer_waker = Arc::new(CountingWaker::default());
        let waker = Waker::from(writer_waker.clone());
        let mut cx = Context::from_waker(&waker);
        let mut write_fut = pin!(left.write(&payload));

        assert_eq!(
            write_fut.as_mut().poll(&mut cx),
            Poll::Pending,
            "bounded IPC queue must apply backpressure rather than buffering without bound"
        );

        let mut received = Vec::with_capacity(payload.len());
        let mut write_done = false;
        futures_lite::future::block_on(async {
            while received.len() < payload.len() {
                if !write_done && let Poll::Ready(res) = write_fut.as_mut().poll(&mut cx) {
                    res.expect("peer stays open");
                    write_done = true;
                }
                if let Some(chunk) = right
                    .read((IPC_MAX_CHUNK_BYTES * 8) as u32)
                    .await
                    .expect("read succeeds")
                {
                    received.extend_from_slice(&chunk);
                }
            }
            if !write_done {
                write_fut.await.expect("peer stays open");
                write_done = true;
            }
        });
        assert!(write_done);
        assert!(writer_waker.wakes() >= 1);
        assert_eq!(received.len(), payload.len());
        assert!(received.iter().all(|&b| b == 0x5a));
    }

    #[test]
    fn shared_buffer_rights_attenuation_sealing_bounds_and_pool_reclamation() {
        let _pool_turn = ensure_test_user_pool();

        assert_eq!(
            SharedBuffer::new(MAX_SHARED_BUFFER_BYTES + 1).unwrap_err(),
            SharedBufferError::SizeExceeded {
                requested: MAX_SHARED_BUFFER_BYTES + 1,
                max: MAX_SHARED_BUFFER_BYTES,
            }
        );

        {
            let buf = SharedBuffer::new(8192).expect("allocate 8 KiB buffer");
            assert_eq!(buf.len(), 8192);
            assert_eq!(
                buf.rights(),
                SharedBufferRights::READ | SharedBufferRights::WRITE
            );
            assert!(!buf.is_write_sealed());

            // Untouched sparse pages read as zeroes without exposing prior caller bytes.
            let mut scratch = [0xAA_u8; 32];
            buf.read_at(4096, &mut scratch).unwrap();
            assert!(scratch.iter().all(|&b| b == 0));

            // Cross-page write and read back.
            let payload = b"cross-page-shared-payload";
            buf.write_at(4084, payload).unwrap();
            let got = buf.read_vec(4084, payload.len()).unwrap();
            assert_eq!(got, payload);

            // Bounds enforcement including u64 overflow.
            assert_eq!(
                buf.read_vec(8190, 4).unwrap_err(),
                SharedBufferError::OutOfBounds {
                    offset: 8190,
                    len: 4,
                    size: 8192,
                }
            );
            assert_eq!(
                buf.write_at(u64::MAX, b"x").unwrap_err(),
                SharedBufferError::OutOfBounds {
                    offset: u64::MAX,
                    len: 1,
                    size: 8192,
                }
            );

            // Monotonic attenuation: READ-only handle cannot write, seal, or widen rights.
            let ro = buf.attenuate(SharedBufferRights::READ);
            assert!(ro.same_backing(&buf));
            assert_eq!(ro.rights(), SharedBufferRights::READ);
            assert!(!ro.is_writable());
            assert_eq!(ro.read_vec(4084, payload.len()).unwrap(), payload);
            assert_eq!(
                ro.write_at(0, b"nope").unwrap_err(),
                SharedBufferError::PermissionDenied {
                    required: SharedBufferRights::WRITE,
                }
            );
            assert_eq!(
                ro.seal_write().unwrap_err(),
                SharedBufferError::PermissionDenied {
                    required: SharedBufferRights::WRITE,
                }
            );
            let attempted_widen =
                ro.attenuate(SharedBufferRights::READ | SharedBufferRights::WRITE);
            assert_eq!(attempted_widen.rights(), SharedBufferRights::READ);

            // Write-only handle cannot read.
            let wo = buf.attenuate(SharedBufferRights::WRITE);
            assert_eq!(
                wo.read_vec(0, 4).unwrap_err(),
                SharedBufferError::PermissionDenied {
                    required: SharedBufferRights::READ,
                }
            );
            wo.write_at(0, b"live").unwrap();
            assert_eq!(ro.read_vec(0, 4).unwrap(), b"live");

            // Sealing write affects every handle sharing the backing.
            buf.seal_write().unwrap();
            assert!(buf.is_write_sealed());
            assert!(ro.is_write_sealed());
            assert_eq!(buf.rights(), SharedBufferRights::READ);
            assert_eq!(wo.rights(), SharedBufferRights::empty());
            assert_eq!(
                buf.write_at(0, b"sealed").unwrap_err(),
                SharedBufferError::WriteSealed
            );
            assert_eq!(
                wo.write_at(0, b"sealed").unwrap_err(),
                SharedBufferError::WriteSealed
            );
        }

        // Verify that dropping a freshly allocated buffer returns its frames
        // to the installed user-memory pool (serialized against other pool tests).
        let pool = crate::memory::installed_user_memory_pool().unwrap();
        let avail_before = pool.stats().available_bytes();
        {
            let reclaimed = SharedBuffer::new(2 * PhysFrame::SIZE as u64).unwrap();
            reclaimed.write_at(0, b"page0").unwrap();
            reclaimed
                .write_at(PhysFrame::SIZE as u64, b"page1")
                .unwrap();
            assert!(pool.stats().available_bytes() < avail_before);
        }
        assert_eq!(pool.stats().available_bytes(), avail_before);
    }

    #[test]
    fn shared_buffer_concurrent_writes_reads_and_seal_are_race_free() {
        let _pool_turn = ensure_test_user_pool();
        let buf = SharedBuffer::new(16 * 1024).unwrap();
        let ro = buf.attenuate(SharedBufferRights::READ);
        std::thread::scope(|scope| {
            for slot in 0..4usize {
                let writer = buf.clone();
                let reader = ro.clone();
                scope.spawn(move || {
                    let offset = (slot * 4096) as u64;
                    let byte = (slot as u8).wrapping_add(1);
                    let chunk = [byte; 256];
                    for _ in 0..64 {
                        match writer.write_at(offset, &chunk) {
                            Ok(()) => {
                                let got = reader.read_vec(offset, 256).unwrap();
                                assert!(got.iter().all(|&b| b == byte));
                            }
                            Err(SharedBufferError::WriteSealed) => break,
                            Err(other) => panic!("unexpected write_at error: {other:?}"),
                        }
                    }
                });
            }
            let sealer = buf.clone();
            scope.spawn(move || {
                for _ in 0..16 {
                    std::thread::yield_now();
                }
                sealer.seal_write().unwrap();
                // Snapshot immediately after seal_write returns: no concurrent
                // write may mutate the buffer afterward.
                let snapshot = sealer.read_vec(0, 16 * 1024).unwrap();
                std::thread::yield_now();
                assert_eq!(sealer.read_vec(0, 16 * 1024).unwrap(), snapshot);
            });
        });
        assert!(buf.is_write_sealed());
        assert_eq!(
            buf.write_at(0, b"after-seal").unwrap_err(),
            SharedBufferError::WriteSealed
        );
    }

    #[test]
    fn ipc_endpoint_preserves_stream_attachment_boundaries_and_bounds() {
        let _pool_turn = ensure_test_user_pool();
        futures_lite::future::block_on(async {
            let (tx, rx) = ipc_channel();

            // Exceeding MAX_IPC_ATTACHMENTS fails atomically without writing bytes.
            let too_many: Vec<IpcAttachment> = (0..=MAX_IPC_ATTACHMENTS)
                .map(|_| IpcAttachment::SharedBuffer(SharedBuffer::new(64).unwrap()))
                .collect();
            assert_eq!(
                tx.send_message(b"never", too_many).await,
                Err(IpcError::TooManyAttachments {
                    max: MAX_IPC_ATTACHMENTS,
                })
            );

            let buf_a = SharedBuffer::from_bytes(b"keymap-alpha").unwrap();
            let buf_b = SharedBuffer::from_bytes(b"frame-beta").unwrap();
            let buf_zero = SharedBuffer::from_bytes(b"zero-byte-attach").unwrap();

            tx.write(b"head").await.unwrap();
            tx.send_message(
                b"mid1",
                vec![IpcAttachment::SharedBuffer(
                    buf_a.attenuate(SharedBufferRights::READ),
                )],
            )
            .await
            .unwrap();
            tx.send_message(b"mid2", vec![IpcAttachment::SharedBuffer(buf_b)])
                .await
                .unwrap();
            tx.send_message(b"", vec![IpcAttachment::SharedBuffer(buf_zero)])
                .await
                .unwrap();
            tx.write(b"tail").await.unwrap();
            tx.close_write();

            // Prefix before the first mark must not steal `buf_a`.
            let m0 = rx.recv_message(64).await.unwrap().expect("prefix");
            assert_eq!(&m0.bytes[..], b"head");
            assert!(m0.attachments.is_empty());

            // Short read at mark boundary still delivers `buf_a`, then remaining
            // bytes of `mid1` arrive without attachments before `mid2`'s mark.
            let m1a = rx.recv_message(2).await.unwrap().expect("mid1 head");
            assert_eq!(&m1a.bytes[..], b"mi");
            assert_eq!(m1a.attachments.len(), 1);
            let IpcAttachment::SharedBuffer(got_a) = &m1a.attachments[0] else {
                panic!("expected SharedBuffer attachment");
            };
            assert_eq!(got_a.rights(), SharedBufferRights::READ);
            assert_eq!(got_a.read_vec(0, 12).unwrap(), b"keymap-alpha");

            let m1b = rx.recv_message(64).await.unwrap().expect("mid1 tail");
            assert_eq!(&m1b.bytes[..], b"d1");
            assert!(m1b.attachments.is_empty());

            // Second marked chunk delivers `buf_b`.
            let m2 = rx.recv_message(64).await.unwrap().expect("mid2");
            assert_eq!(&m2.bytes[..], b"mid2");
            assert_eq!(m2.attachments.len(), 1);
            let IpcAttachment::SharedBuffer(got_b) = &m2.attachments[0] else {
                panic!("expected SharedBuffer attachment");
            };
            assert_eq!(got_b.read_vec(0, 10).unwrap(), b"frame-beta");

            // Zero-byte attachment-only message is preserved in stream order.
            let m3 = rx.recv_message(64).await.unwrap().expect("zero-byte mark");
            assert!(m3.bytes.is_empty());
            assert_eq!(m3.attachments.len(), 1);
            let IpcAttachment::SharedBuffer(got_zero) = &m3.attachments[0] else {
                panic!("expected SharedBuffer attachment");
            };
            assert_eq!(got_zero.read_vec(0, 16).unwrap(), b"zero-byte-attach");

            // Trailing plain bytes and EOF.
            let m4 = rx.recv_message(64).await.unwrap().expect("tail");
            assert_eq!(&m4.bytes[..], b"tail");
            assert!(m4.attachments.is_empty());
            assert!(rx.recv_message(64).await.unwrap().is_none());
        });
    }

    #[test]
    fn ipc_endpoint_transfers_gpu_buffers_images_and_timelines_with_retention() {
        use crate::exec::{Notify, SignalTimeline as _, Timeline as _, TimelineSource};
        use crate::gpu::{BlobShared, Gpu3dServiceError, GpuBuffer};
        use helios_hal::display::{BlobId, DisplayMode, PixelFormat};
        use triomphe::Arc as TriArc;

        let release = TriArc::new(Notify::new());
        let blob_a = TriArc::new(BlobShared::for_test(BlobId::new(42), 4096, release.clone()));
        let blob_b = TriArc::new(BlobShared::for_test(BlobId::new(43), 1024, release));

        let gpu_buf = GpuBuffer::new(&blob_a);
        let gpu_img = gpu_buf
            .image(
                DisplayMode {
                    width: 8,
                    height: 8,
                },
                PixelFormat::Bgra8888,
                0,
                32,
            )
            .expect("valid 8x8 BGRA layout fits in 4096 bytes");
        assert!(blob_a.is_retained());

        let acquire_src = TimelineSource::new(0);
        let acquire_tl = acquire_src.reader();
        let release_src = TimelineSource::new(0);
        let release_tl = release_src.reader();

        futures_lite::future::block_on(async {
            let (tx, rx) = ipc_channel();
            tx.send_message(
                b"present",
                vec![
                    IpcAttachment::GpuBuffer(gpu_buf),
                    IpcAttachment::GpuImage(gpu_img),
                    IpcAttachment::Timeline(acquire_tl),
                    IpcAttachment::SignalSource(release_src),
                ],
            )
            .await
            .unwrap();
            // While queued in the channel, the blob remains pinned.
            assert!(blob_a.is_retained());

            let msg = rx.recv_message(64).await.unwrap().expect("message");
            assert_eq!(&msg.bytes[..], b"present");
            assert_eq!(msg.attachments.len(), 4);

            let mut it = msg.attachments.into_iter();
            let IpcAttachment::GpuBuffer(rx_buf) = it.next().unwrap() else {
                panic!("expected GpuBuffer");
            };
            let IpcAttachment::GpuImage(rx_img) = it.next().unwrap() else {
                panic!("expected GpuImage");
            };
            let IpcAttachment::Timeline(rx_tl) = it.next().unwrap() else {
                panic!("expected Timeline");
            };
            let IpcAttachment::SignalSource(rx_src) = it.next().unwrap() else {
                panic!("expected SignalSource");
            };

            assert_eq!(rx_buf.blob_id(), BlobId::new(42));
            assert_eq!(rx_buf.size(), 4096);
            // Out-of-bounds layout is rejected without taking an extra hold.
            assert_eq!(
                rx_buf
                    .image(
                        DisplayMode {
                            width: 64,
                            height: 64,
                        },
                        PixelFormat::Bgra8888,
                        0,
                        256,
                    )
                    .unwrap_err(),
                Gpu3dServiceError::InvalidBlob
            );
            // Valid layout mints a scanout GpuImage.
            let minted = rx_buf
                .image(
                    DisplayMode {
                        width: 16,
                        height: 16,
                    },
                    PixelFormat::Xrgb8888,
                    0,
                    64,
                )
                .expect("16x16 fits in 4096 bytes");
            assert_eq!(minted.layout().blob, BlobId::new(42));
            assert_eq!(
                rx_img.layout().mode,
                DisplayMode {
                    width: 8,
                    height: 8
                }
            );
            assert_eq!(rx_img.layout().format, PixelFormat::Bgra8888);

            // Implicit ready timeline defaults to already signaled (value 1).
            assert_eq!(rx_buf.ready_timeline().value(), Ok(1));

            // Explicit acquire timeline reflects producer advancement.
            assert_eq!(rx_tl.value(), Ok(0));
            acquire_src.signal(1).unwrap();
            assert_eq!(rx_tl.value(), Ok(1));
            rx_tl.wait(1).await.unwrap();

            // Receiver signaling the transferred SignalSource wakes the sender's reader.
            assert_eq!(release_tl.value(), Ok(0));
            rx_src.signal(7).unwrap();
            assert_eq!(release_tl.value(), Ok(7));
            release_tl.wait(7).await.unwrap();

            // Blob stays retained until ALL handles (buffer + images) drop.
            drop(rx_buf);
            assert!(blob_a.is_retained());
            drop(rx_img);
            assert!(blob_a.is_retained());
            drop(minted);
            assert!(!blob_a.is_retained());

            // Dropping the receiver while a GpuBuffer is still queued releases
            // its hold immediately (no leaked DMA retention).
            let (tx2, rx2) = ipc_channel();
            let queued_buf = GpuBuffer::new(&blob_b);
            assert!(blob_b.is_retained());
            tx2.send_message(b"queued", vec![IpcAttachment::GpuBuffer(queued_buf)])
                .await
                .unwrap();
            assert!(blob_b.is_retained());
            drop(rx2);
            assert!(!blob_b.is_retained());
        });
    }

    #[test]
    fn listener_and_connector_enforce_backlog_and_clean_teardown() {
        let (listener, connector) = ipc_listener(1);
        let connector_clone = connector.clone();

        // Fill the 1-slot backlog non-blockingly; second non-blocking connect hits WouldBlock.
        let client_one = connector.try_connect().expect("first connect fits");
        assert_eq!(
            connector_clone.try_connect().unwrap_err(),
            IpcConnectError::WouldBlock
        );

        // Accepting frees the slot and pairs client_one with server_one.
        futures_lite::future::block_on(async {
            let server_one = listener
                .accept()
                .await
                .unwrap()
                .expect("accepted connection");
            client_one.write(b"hello-bridge").await.unwrap();
            assert_eq!(
                server_one.read(32).await.unwrap().as_deref(),
                Some(b"hello-bridge".as_slice())
            );
        });

        // Dropping all connectors wakes parked `accept()` with Ok(None).
        let waker_counter = Arc::new(CountingWaker::default());
        let waker = Waker::from(waker_counter.clone());
        let mut cx = Context::from_waker(&waker);
        let mut accept_fut = pin!(listener.accept());
        assert!(matches!(accept_fut.as_mut().poll(&mut cx), Poll::Pending));
        drop(connector);
        assert!(matches!(accept_fut.as_mut().poll(&mut cx), Poll::Pending));
        drop(connector_clone);
        assert!(waker_counter.wakes() >= 1);
        assert!(matches!(
            accept_fut.as_mut().poll(&mut cx),
            Poll::Ready(Ok(None))
        ));

        // Dropping the listener causes subsequent connects to fail with Refused.
        let (listener2, connector2) = ipc_listener(4);
        let pending_client = connector2.try_connect().expect("queued");
        drop(listener2);
        assert_eq!(
            connector2.try_connect().unwrap_err(),
            IpcConnectError::Refused
        );
        assert_eq!(
            futures_lite::future::block_on(pending_client.read(16)).unwrap(),
            None,
            "dropping listener must close unaccepted pending server endpoints"
        );
    }

    #[test]
    fn unix_bridge_table_tracks_and_closes_streams_on_remove() {
        let table = UnixBridgeTable::new();
        let (client, server) = ipc_channel();
        let (id, _, _) = table.insert(client);
        assert_eq!(table.len(), 1);
        table.remove(id);
        assert!(table.is_empty());
        assert_eq!(
            futures_lite::future::block_on(server.read(16)).unwrap(),
            None
        );
    }

    #[test]
    fn endpoint_grants_enforce_unique_bounded_names_and_drop_unclaimed_peers() {
        let mut grants = IpcEndpointGrants::new();
        let (a1, b1) = ipc_channel();
        assert_eq!(grants.insert("", a1), Err(IpcGrantError::EmptyName));
        drop(b1);

        let (a2, b2) = ipc_channel();
        let oversized = "x".repeat(MAX_IPC_GRANT_NAME_BYTES + 1);
        assert_eq!(
            grants.insert(&oversized, a2),
            Err(IpcGrantError::NameTooLong {
                max: MAX_IPC_GRANT_NAME_BYTES
            })
        );
        drop(b2);

        let (parent_end, child_end) = ipc_channel();
        grants.insert("control", child_end).unwrap();

        let (dup_a, dup_b) = ipc_channel();
        assert_eq!(
            grants.insert("control", dup_a),
            Err(IpcGrantError::DuplicateName("control".into()))
        );
        drop(dup_b);

        // Claiming once returns the endpoint; claiming a second time answers None.
        let claimed = grants.take("control").expect("grant exists");
        assert!(grants.take("control").is_none());
        futures_lite::future::block_on(async {
            parent_end.write(b"hello").await.unwrap();
            assert_eq!(
                claimed.read(16).await.unwrap().as_deref(),
                Some(b"hello".as_slice())
            );
        });
        drop(claimed);
        drop(parent_end);

        // Unclaimed endpoints in `IpcEndpointGrants` close their peers when dropped.
        let mut drop_grants = IpcEndpointGrants::new();
        let mut parent_peers = Vec::new();
        for index in 0..MAX_IPC_GRANTS {
            let (parent, child) = ipc_channel();
            drop_grants
                .insert(&alloc::format!("ch-{index}"), child)
                .unwrap();
            parent_peers.push(parent);
        }
        let (extra_a, extra_b) = ipc_channel();
        assert_eq!(
            drop_grants.insert("overflow", extra_a),
            Err(IpcGrantError::TooManyGrants {
                max: MAX_IPC_GRANTS
            })
        );
        drop(extra_b);

        drop(drop_grants);
        for peer in parent_peers {
            assert_eq!(
                futures_lite::future::block_on(peer.read(8)).unwrap(),
                None,
                "dropping unclaimed child grants must close the peer"
            );
        }
    }
}
