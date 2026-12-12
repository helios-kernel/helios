//! A writable filesystem held in user-pool frames, metadata in kernel memory.
//!
//! The tree is an inode table and a name index ordered by path, so the
//! names below one directory form one contiguous range and a hard link is
//! a second name for the same inode rather than a copy of it. Regular file
//! bytes live in [`PagedBytes`] user-pool frames bounded machine-wide by
//! [`MemoryStorageSetting`] (`fs.memory-storage`) and attributed to the
//! creating instance's [`StorageShare`], so the kernel heap does not grow
//! with file sizes and sparse holes commit no frames.
//!
//! Concurrency contract: one spin mutex guards a tree. Every operation
//! takes it for its own body, which never awaits; frames detached by a
//! truncate, unlink, or overwrite are freed after the tree mutex is
//! released. Frame reservations take the user pool lock inside the tree
//! mutex, and the pool never calls into any filesystem. No interrupt
//! handler reaches a tree, so the tree lock does not mask interrupts.
//!
//! A tree may be the upper layer of an overlay ([`super::RootFs`]). It
//! then also records what the overlay hid of the layer below: whiteouts,
//! names removed from that layer, and opaque directories, which show
//! nothing of it. A tree nothing overlays holds neither, and every
//! operation on it behaves as if they did not exist. Both live under the
//! tree's one lock, so an overlay changes an object and what it hides in
//! one step.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::future::Future;
use core::ops::Bound;
use core::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use bytes::{Bytes, BytesMut};
use crossbeam_utils::CachePadded;
use hashbrown::{HashMap, HashSet};
use helios_btrfs::DeviceNumber;
use helios_btrfs::write::{Attributes, Special};
use helios_hal::fs::{
    DeviceId, DirCookie, DirEntry, DirStream, FileSystem, FsError, FsPath, FsResult, Landed,
    Metadata, NodeId, NodeKind, OpenFlags, Opened, OwnedFsPath, PreparedWrite, RenameMode,
    WritePosition, WriteProgress,
};
use helios_hal::pmm::PhysFrame;
use spin::Mutex;
use triomphe::Arc;

use super::{FsWatchHub, UnixAttributes, UnixFsError, UnixNodeMetadata, cmp_to_children};
use crate::memory::{DetachedPages, FrameReservation, PagedBytes, UserMemoryPool};
use crate::{Setting, SettingUnit, Settings, StorageShare};

const ROOT_INODE: u64 = 1;
const ROOT_UNIX: UnixAttributes = UnixAttributes {
    permissions: 0o755,
    uid: 0,
    gid: 0,
};
/// Every bit `chmod` sets (`S_IALLUGO` in `include/linux/stat.h`).
const S_IALLUGO: u32 = 0o7777;
const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;
/// `XATTR_NAME_MAX` and `XATTR_SIZE_MAX` in `include/uapi/linux/limits.h`.
const XATTR_NAME_MAX: usize = 255;
const XATTR_SIZE_MAX: usize = 65_536;
/// Per-inode kernel-memory charge (`size_of::<Inode>()` plus `HashMap` bucket
/// overhead) accounted against [`MemoryStorageBudget`] so empty files,
/// directories, and special nodes cannot exhaust kernel heap outside the budget.
const INODE_OVERHEAD_BYTES: u64 = core::mem::size_of::<Inode>() as u64 + 32;
/// Per-path-entry kernel-memory charge for a `BTreeMap`/`BTreeSet` entry
/// storing a path string, added to `path.len()`.
const NAME_ENTRY_OVERHEAD_BYTES: u64 = 64;
/// Per-xattr-entry kernel-memory charge for a `BTreeMap` entry storing an
/// extended attribute, added to `name.len() + value.len()`.
const XATTR_ENTRY_OVERHEAD_BYTES: u64 = 64;

fn path_entry_bytes(path: &str) -> u64 {
    NAME_ENTRY_OVERHEAD_BYTES.saturating_add(path.len() as u64)
}

fn xattr_entry_bytes(name: &str, value_len: usize) -> u64 {
    XATTR_ENTRY_OVERHEAD_BYTES
        .saturating_add(name.len() as u64)
        .saturating_add(value_len as u64)
}

fn xattrs_metadata_bytes(xattrs: &BTreeMap<String, Bytes>) -> u64 {
    xattrs.iter().fold(0u64, |acc, (name, value)| {
        acc.saturating_add(xattr_entry_bytes(name, value.len()))
    })
}

fn contents_metadata_bytes(contents: &InodeContents) -> u64 {
    match contents {
        InodeContents::Symlink(target) => target.len() as u64,
        InodeContents::File(_) | InodeContents::Empty => 0,
    }
}

fn inode_metadata_bytes(inode: &Inode) -> u64 {
    INODE_OVERHEAD_BYTES
        .saturating_add(contents_metadata_bytes(&inode.contents))
        .saturating_add(xattrs_metadata_bytes(&inode.xattrs))
}

/// The Unix metadata an inode of a [`MemoryFs`] stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryUnixMetadata {
    pub kind: NodeKind,
    pub attributes: UnixAttributes,
    /// The device number a character or block device names; zero for
    /// every other kind.
    pub rdev: DeviceNumber,
}

/// How [`MemoryFs::set_xattr`] treats an attribute that already exists,
/// matching `XATTR_CREATE` and `XATTR_REPLACE` in
/// `include/uapi/linux/xattr.h`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XattrSetMode {
    /// Create or replace (`flags == 0`).
    #[default]
    Any,
    /// Fail with [`FsError::Exists`] when the attribute exists
    /// (`XATTR_CREATE`).
    Create,
    /// Fail with [`FsError::NoEntry`] when the attribute is absent
    /// (`XATTR_REPLACE`).
    Replace,
}

/// The machine-wide cap on user-pool bytes held by in-memory filesystems
/// (`fs.memory-storage`). Defaults at boot to half of the installed user
/// memory pool, matching Linux tmpfs (`50%` of RAM).
pub struct MemoryStorageSetting;

impl Setting for MemoryStorageSetting {
    const NAME: &'static str = "fs.memory-storage";
    const DESCRIPTION: &'static str = "Total user-pool bytes held by in-memory filesystems.";
    const UNIT: SettingUnit = SettingUnit::Bytes;
    type Value = u64;
    // Initialised at boot from half the user memory pool via `initial()`;
    // an operator who writes `0` genuinely caps in-memory storage at zero.
    const DEFAULT: u64 = 0;

    fn initial() -> u64 {
        (default_memory_storage_pool().stats().total_bytes / 2) as u64
    }

    fn to_raw(value: u64) -> u64 {
        value
    }

    fn from_raw(raw: u64) -> u64 {
        raw
    }
}

/// The user pool backing in-memory filesystems and preview1 state on this machine.
pub(crate) fn default_memory_storage_pool() -> &'static UserMemoryPool {
    #[cfg(not(test))]
    {
        crate::memory::installed_user_memory_pool()
            .expect("the user memory pool is installed before in-memory storage")
    }
    #[cfg(test)]
    {
        crate::memory::installed_user_memory_pool().unwrap_or_else(test_memory_storage_pool)
    }
}

/// A process-wide 16 MiB user pool used only by unit tests that construct a
/// [`MemoryFs`] or [`Settings`] without booting a full machine.
#[cfg(test)]
fn test_memory_storage_pool() -> &'static UserMemoryPool {
    static POOL: std::sync::OnceLock<&'static UserMemoryPool> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        const POOL_BYTES: usize = 16 * 1024 * 1024;
        // Allocate page-aligned backing once for the test binary.
        let backing: &'static mut [u8] = alloc::vec![0u8; POOL_BYTES + PhysFrame::SIZE].leak();
        let raw = backing.as_mut_ptr() as usize;
        let aligned = (raw + PhysFrame::SIZE - 1) & !(PhysFrame::SIZE - 1);
        alloc::boxed::Box::leak(alloc::boxed::Box::new(UserMemoryPool::single_node(
            1,
            &[(aligned, aligned + POOL_BYTES)],
        ))) as &'static UserMemoryPool
    })
}

enum BudgetSource {
    /// Reads live `fs.memory-storage` from the machine's settings.
    Settings(Arc<CachePadded<Settings>>),
    /// Fixed byte cap for isolated filesystem unit tests.
    #[cfg(test)]
    Fixed(u64),
}

struct MemoryStorageBudgetInner {
    pool: &'static UserMemoryPool,
    source: BudgetSource,
    /// Bytes currently committed across every [`MemoryFs`] sharing this budget.
    /// Updated lock-free by whichever processor commits or frees file frames.
    used_bytes: CachePadded<AtomicU64>,
}

/// Machine-wide byte budget shared by every [`MemoryFs`] on one machine
/// (including every namespace's root overlay layer).
///
/// # Concurrency contract
///
/// - **Lock-free accounting.** Reservations use a CAS loop on `used_bytes`
///   against the live [`MemoryStorageSetting`] value; releases use a single
///   atomic subtraction.
/// - **No global state.** Owned by the runtime state's mount table and passed
///   explicitly to every [`MemoryFs`].
#[derive(Clone)]
pub struct MemoryStorageBudget {
    inner: Arc<MemoryStorageBudgetInner>,
}

impl MemoryStorageBudget {
    /// A budget drawing frames from `pool` and reading its byte cap live from
    /// `settings`.
    pub fn new(pool: &'static UserMemoryPool, settings: Arc<CachePadded<Settings>>) -> Self {
        Self {
            inner: Arc::new(MemoryStorageBudgetInner {
                pool,
                source: BudgetSource::Settings(settings),
                used_bytes: CachePadded::new(AtomicU64::new(0)),
            }),
        }
    }

    /// A budget over the machine's installed user memory pool and `settings`.
    pub fn for_default_pool(settings: Arc<CachePadded<Settings>>) -> Self {
        Self::new(default_memory_storage_pool(), settings)
    }

    /// A test budget backed by the default test pool with half-pool capacity.
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        let pool = default_memory_storage_pool();
        Self::with_limit(pool, (pool.stats().total_bytes / 2) as u64)
    }

    /// A test budget backed by an explicit `pool` and fixed `limit_bytes`.
    #[cfg(test)]
    pub(crate) fn with_limit(pool: &'static UserMemoryPool, limit_bytes: u64) -> Self {
        Self {
            inner: Arc::new(MemoryStorageBudgetInner {
                pool,
                source: BudgetSource::Fixed(limit_bytes),
                used_bytes: CachePadded::new(AtomicU64::new(0)),
            }),
        }
    }

    /// The user pool this budget draws file frames from.
    pub fn pool(&self) -> &'static UserMemoryPool {
        self.inner.pool
    }

    /// Bytes currently committed across all trees sharing this budget.
    pub fn used_bytes(&self) -> u64 {
        self.inner.used_bytes.load(AtomicOrdering::Acquire)
    }

    /// Current byte cap enforced by this budget.
    pub fn limit_bytes(&self) -> u64 {
        match &self.inner.source {
            BudgetSource::Settings(settings) => settings.get::<MemoryStorageSetting>(),
            #[cfg(test)]
            BudgetSource::Fixed(limit) => *limit,
        }
    }

    fn try_reserve(&self, bytes: u64) -> FsResult<BudgetReservation<'_>> {
        if bytes == 0 {
            return Ok(BudgetReservation {
                budget: None,
                bytes: 0,
            });
        }
        let limit = self.limit_bytes();
        let mut current = self.inner.used_bytes.load(AtomicOrdering::Acquire);
        loop {
            let next = current.checked_add(bytes).ok_or(FsError::NoSpace)?;
            if next > limit {
                return Err(FsError::NoSpace);
            }
            match self.inner.used_bytes.compare_exchange_weak(
                current,
                next,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(BudgetReservation {
                        budget: Some(self),
                        bytes,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn release(&self, bytes: u64) {
        if bytes > 0 {
            let previous = self
                .inner
                .used_bytes
                .fetch_sub(bytes, AtomicOrdering::AcqRel);
            debug_assert!(
                previous >= bytes,
                "memory storage budget underflowed: {previous} < {bytes}"
            );
        }
    }
}

/// RAII claim against [`MemoryStorageBudget`]: refunded on drop unless
/// committed via [`Self::commit`].
struct BudgetReservation<'a> {
    budget: Option<&'a MemoryStorageBudget>,
    bytes: u64,
}

impl BudgetReservation<'_> {
    fn commit(mut self, actual_bytes: u64) {
        debug_assert!(
            actual_bytes <= self.bytes,
            "committed {actual_bytes} bytes exceeded reserved {}",
            self.bytes
        );
        let surplus = self.bytes - actual_bytes;
        if let Some(budget) = self.budget.take()
            && surplus > 0
        {
            budget.release(surplus);
        }
        self.bytes = 0;
    }
}

impl Drop for BudgetReservation<'_> {
    fn drop(&mut self) {
        if let Some(budget) = self.budget.take()
            && self.bytes > 0
        {
            budget.release(self.bytes);
        }
    }
}

/// A regular file's bytes in user-pool frames, tied to its creator's storage
/// share and the machine's memory-storage budget.
pub(super) struct PagedFile {
    pages: PagedBytes,
    creator: Arc<StorageShare>,
    budget: MemoryStorageBudget,
}

impl PagedFile {
    pub(super) fn new(budget: MemoryStorageBudget, creator: Arc<StorageShare>) -> Self {
        let pages = PagedBytes::new(budget.pool());
        Self {
            pages,
            creator,
            budget,
        }
    }

    pub(super) fn with_base(
        budget: MemoryStorageBudget,
        base: Bytes,
        creator: Arc<StorageShare>,
    ) -> Self {
        let pages = PagedBytes::with_base(budget.pool(), base);
        Self {
            pages,
            creator,
            budget,
        }
    }

    /// Writes `data` at `offset` into user-pool frames bounded by this file's
    /// [`MemoryStorageBudget`] and [`UserMemoryPool`]. Used during overlay
    /// copy-up outside the tree lock so lower file bytes land directly in
    /// user-pool frames instead of the kernel heap.
    pub(super) fn write_chunk(&mut self, offset: u64, data: &[u8]) -> FsResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(FsError::Overflow)?;
        let needed = self.pages.frames_to_commit(offset..end);
        let needed_bytes = needed
            .checked_mul(PhysFrame::SIZE as u64)
            .ok_or(FsError::NoSpace)?;
        let budget_res = self.budget.try_reserve(needed_bytes)?;
        let mut frames =
            FrameReservation::take(self.budget.pool(), needed).map_err(|_| FsError::OutOfMemory)?;
        let before_frames = self.pages.frames();
        let mut done = 0usize;
        self.pages.write(offset, data.len(), &mut frames, |run| {
            run.copy_from_slice(&data[done..done + run.len()]);
            done += run.len();
        });
        debug_assert_eq!(done, data.len(), "page runs cover the whole copy-up chunk");
        let added_bytes = (self.pages.frames() - before_frames) * PhysFrame::SIZE as u64;
        budget_res.commit(added_bytes);
        if added_bytes > 0 {
            self.creator.add(added_bytes);
        }
        Ok(())
    }

    pub(super) fn set_len(&mut self, len: u64) -> DetachedPages {
        let before = self.pages.frames();
        let detached = self.pages.set_len(len);
        let freed_bytes = (before - self.pages.frames()) * PhysFrame::SIZE as u64;
        if freed_bytes > 0 {
            self.creator.sub(freed_bytes);
            self.budget.release(freed_bytes);
        }
        detached
    }
}

/// Payload handed to [`MemoryFs::copy_up`] when promoting a lower-layer object
/// into the upper layer.
pub(super) enum CopyUpContents {
    /// Zero-copy static boot-image bytes held as a copy-on-write base.
    BootBase(Bytes),
    /// Regular file bytes already staged into `UserMemoryPool` frames.
    Paged(PagedFile),
    /// Symbolic link target bytes.
    Symlink(Bytes),
    /// Directories and special nodes carry no payload bytes.
    Empty,
}

impl Drop for PagedFile {
    fn drop(&mut self) {
        let bytes = self.pages.frames() * PhysFrame::SIZE as u64;
        if bytes > 0 {
            self.creator.sub(bytes);
            self.budget.release(bytes);
        }
    }
}

enum InodeContents {
    /// A regular file backed by sparse user-pool frames.
    File(PagedFile),
    /// A symbolic link's target text.
    Symlink(Bytes),
    /// Directories, device nodes, FIFOs and sockets hold no contents.
    Empty,
}

impl InodeContents {
    fn size(&self) -> u64 {
        match self {
            Self::File(file) => file.pages.len(),
            Self::Symlink(target) => target.len() as u64,
            Self::Empty => 0,
        }
    }
}

struct MemoryInner {
    state: Mutex<MemoryState>,
    watch: FsWatchHub,
}

/// A tree whose metadata lives in kernel memory and whose file bytes live in
/// user-pool frames. Clones share the tree.
#[derive(Clone)]
pub struct MemoryFs {
    device: DeviceId,
    budget: MemoryStorageBudget,
    inner: Arc<MemoryInner>,
}

impl core::fmt::Debug for MemoryFs {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MemoryFs")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

struct Inode {
    kind: NodeKind,
    unix: UnixAttributes,
    rdev: DeviceNumber,
    contents: InodeContents,
    xattrs: BTreeMap<String, Bytes>,
    link_count: u64,
    access_nanos: u64,
    modified_nanos: u64,
    status_nanos: u64,
}

struct MemoryState {
    budget: MemoryStorageBudget,
    /// Total kernel-heap metadata bytes (inodes, names, symlink targets,
    /// xattrs, and whiteouts) currently charged against `budget` by this tree.
    metadata_bytes: u64,
    /// Every name but the root's, by path from the root.
    names: BTreeMap<String, u64>,
    inodes: HashMap<u64, Inode>,
    next_inode: u64,
    /// Names an overlay removed from the layer below. Each lies inside a
    /// directory of this tree and names nothing in it.
    whiteouts: BTreeSet<String>,
    /// Directories an overlay shows without the layer below merged in.
    opaque: HashSet<u64>,
}

impl Drop for MemoryState {
    fn drop(&mut self) {
        if self.metadata_bytes > 0 {
            self.budget.release(self.metadata_bytes);
            self.metadata_bytes = 0;
        }
    }
}

/// What a tree that is an overlay's upper layer holds at one path.
pub(super) struct UpperView {
    /// The tree's own object there.
    pub(super) object: Option<Metadata>,
    /// Whether that object is a directory showing nothing of the layer
    /// below.
    pub(super) opaque: bool,
    /// Whether the layer below shows at this path once the tree's own
    /// object is out of the way: no whiteout at it or above it, and every
    /// directory of the tree above it is a merging one.
    pub(super) beneath: bool,
}

/// Point-in-time telemetry for a [`MemoryFs`] tree or overlay upper layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryFsTelemetry {
    pub inodes: u64,
    pub file_bytes: u64,
    pub overlay_pages: u64,
    pub whiteouts: u64,
    pub opaque_dirs: u64,
}

impl MemoryFs {
    /// Returns a point-in-time snapshot of the inodes, bytes, and overlay
    /// page occupancy held by this memory filesystem.
    pub fn telemetry(&self) -> MemoryFsTelemetry {
        let state = self.inner.state.lock();
        let mut file_bytes = 0u64;
        let mut overlay_pages = 0u64;
        for inode in state.inodes.values() {
            file_bytes = file_bytes.saturating_add(inode.contents.size());
            let pages = match &inode.contents {
                InodeContents::File(file) => file.pages.frames(),
                InodeContents::Symlink(target) => target.len().div_ceil(PhysFrame::SIZE) as u64,
                InodeContents::Empty => 0,
            };
            overlay_pages = overlay_pages.saturating_add(pages);
        }
        MemoryFsTelemetry {
            inodes: state.inodes.len() as u64,
            file_bytes,
            overlay_pages,
            whiteouts: state.whiteouts.len() as u64,
            opaque_dirs: state.opaque.len() as u64,
        }
    }

    /// An empty tree with only its root directory (`0755`, owned by
    /// `0:0`, as `RAMFS_DEFAULT_MODE` in `fs/ramfs/inode.c`), drawing file
    /// frames through `budget`.
    pub fn with_budget(device: DeviceId, budget: MemoryStorageBudget) -> Self {
        let mut inodes = HashMap::new();
        inodes.insert(
            ROOT_INODE,
            Inode {
                kind: NodeKind::Directory,
                unix: ROOT_UNIX,
                rdev: DeviceNumber::default(),
                contents: InodeContents::Empty,
                xattrs: BTreeMap::new(),
                link_count: 1,
                access_nanos: 0,
                modified_nanos: 0,
                status_nanos: 0,
            },
        );
        Self {
            device,
            budget: budget.clone(),
            inner: Arc::new(MemoryInner {
                state: Mutex::new(MemoryState {
                    budget,
                    metadata_bytes: 0,
                    names: BTreeMap::new(),
                    inodes,
                    next_inode: ROOT_INODE + 1,
                    whiteouts: BTreeSet::new(),
                    opaque: HashSet::new(),
                }),
                watch: FsWatchHub::new(),
            }),
        }
    }

    /// An empty tree for unit tests that do not construct a full runtime
    /// state, backed by the test memory-storage budget.
    #[cfg(test)]
    pub fn new(device: DeviceId) -> Self {
        Self::with_budget(device, MemoryStorageBudget::for_test())
    }

    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// Filesystem watch hub for this memory tree.
    pub fn watch_hub(&self) -> &FsWatchHub {
        &self.inner.watch
    }

    /// Whether `other` is the same tree, not merely an equal one.
    pub fn same_tree(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// What this tree, as an overlay's upper layer, holds at `path`.
    pub(super) fn view(&self, path: FsPath<'_>) -> FsResult<UpperView> {
        let state = self.inner.state.lock();
        let object = match state.metadata(self.device, path) {
            Ok(metadata) => Some(metadata),
            Err(FsError::NoEntry) => None,
            Err(error) => return Err(error),
        };
        let opaque = object.is_some()
            && state
                .inode_of(path)
                .is_ok_and(|number| state.opaque.contains(&number));
        Ok(UpperView {
            object,
            opaque,
            beneath: state.beneath(path),
        })
    }

    /// Allocates a fresh empty [`PagedFile`] bound to this tree's
    /// [`MemoryStorageBudget`] and `payer`'s storage share, for staging a
    /// lower-layer file into user-pool frames outside the tree lock.
    pub(super) fn new_paged_file(&self, payer: Option<&crate::StoragePayer>) -> PagedFile {
        let share = payer.map_or_else(
            || Arc::new(StorageShare::default()),
            |payer| payer.share().clone(),
        );
        PagedFile::new(self.budget.clone(), share)
    }

    /// Copies an object of the layer below up to `path`, keeping its
    /// times, Unix attributes, device number and extended attributes.
    /// Regular files come either as a zero-copy boot base or as a
    /// [`PagedFile`] already staged in `UserMemoryPool` frames.
    /// When the tree has an object there already, another copy-up won and
    /// this one drops its staged payload outside the tree lock and does
    /// nothing; when the layer below no longer shows there, the object was
    /// removed meanwhile: [`FsError::NoEntry`].
    #[expect(
        clippy::too_many_arguments,
        reason = "copy-up installs kind, Unix attributes, device number, xattrs, staged payload, original timestamps, and storage payer atomically under one tree lock"
    )]
    pub(super) fn copy_up(
        &self,
        path: FsPath<'_>,
        kind: NodeKind,
        unix: UnixAttributes,
        rdev: DeviceNumber,
        xattrs: BTreeMap<String, Bytes>,
        contents: CopyUpContents,
        original: &Metadata,
        payer: Option<&crate::StoragePayer>,
    ) -> FsResult<()> {
        let mut _discarded: Option<CopyUpContents> = None;
        let mut state = self.inner.state.lock();
        if state.inode_of(path).is_ok() {
            _discarded = Some(contents);
            drop(state);
            return Ok(());
        }
        if !state.beneath(path) {
            _discarded = Some(contents);
            drop(state);
            return Err(FsError::NoEntry);
        }
        if let Err(error) = state.require_new_name(path) {
            _discarded = Some(contents);
            drop(state);
            return Err(error);
        }
        let stored = match (kind, contents) {
            (NodeKind::File, CopyUpContents::BootBase(base)) => {
                let share = payer.map_or_else(
                    || Arc::new(StorageShare::default()),
                    |payer| payer.share().clone(),
                );
                InodeContents::File(PagedFile::with_base(self.budget.clone(), base, share))
            }
            (NodeKind::File, CopyUpContents::Paged(file)) => InodeContents::File(file),
            (NodeKind::Symlink, CopyUpContents::Symlink(target)) => InodeContents::Symlink(target),
            (_, CopyUpContents::Empty) => InodeContents::Empty,
            (_, other) => {
                _discarded = Some(other);
                drop(state);
                return Err(FsError::Invalid);
            }
        };
        let number = match state.insert_with_xattrs(
            path,
            kind,
            unix,
            rdev,
            stored,
            xattrs,
            original.modified_nanos,
        ) {
            Ok(number) => number,
            Err((error, returned)) => {
                // Drop staged file frames outside the tree lock.
                drop(state);
                drop(returned);
                return Err(error);
            }
        };
        let inode = state
            .inodes
            .get_mut(&number)
            .expect("the inode was just inserted");
        inode.access_nanos = original.access_nanos;
        inode.status_nanos = original.status_nanos;
        Ok(())
    }

    /// The Unix attributes and device number stored on the inode at
    /// `path`.
    pub fn unix_metadata(&self, path: FsPath<'_>) -> FsResult<MemoryUnixMetadata> {
        let state = self.inner.state.lock();
        let (_, inode) = state.inode(path)?;
        Ok(MemoryUnixMetadata {
            kind: inode.kind,
            attributes: inode.unix,
            rdev: inode.rdev,
        })
    }

    /// Creates a regular file at `path` with explicit Unix attributes,
    /// keeping every bit of `07777` (the set-id and sticky bits included).
    pub fn create_file_with(
        &self,
        path: FsPath<'_>,
        unix: UnixAttributes,
        now: u64,
    ) -> FsResult<Metadata> {
        validate_permissions(unix.permissions)?;
        let mut state = self.inner.state.lock();
        state.require_new_name(path)?;
        state.insert(
            path,
            NodeKind::File,
            unix,
            DeviceNumber::default(),
            InodeContents::File(PagedFile::new(
                self.budget.clone(),
                Arc::new(StorageShare::default()),
            )),
            now,
        )?;
        state.metadata(self.device, path)
    }

    /// Creates a directory at `path` with explicit Unix attributes,
    /// keeping every bit of `07777` (the set-id and sticky bits included).
    pub fn create_directory_with(
        &self,
        path: FsPath<'_>,
        unix: UnixAttributes,
        now: u64,
    ) -> FsResult<()> {
        validate_permissions(unix.permissions)?;
        let parent_id = {
            let mut state = self.inner.state.lock();
            state.require_new_name(path)?;
            state.insert(
                path,
                NodeKind::Directory,
                unix,
                DeviceNumber::default(),
                InodeContents::Empty,
                now,
            )?;
            path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            })
        };
        if let (Some(parent_id), Some((_, name))) = (parent_id, path.split_last()) {
            self.inner.watch.notify_create(parent_id, name, true);
        }
        Ok(())
    }

    /// Creates a symbolic link at `link` to `target` with explicit Unix
    /// attributes.
    pub fn symlink_with(
        &self,
        target: &str,
        link: FsPath<'_>,
        unix: UnixAttributes,
        now: u64,
    ) -> FsResult<()> {
        validate_permissions(unix.permissions)?;
        let parent_id = {
            let mut state = self.inner.state.lock();
            state.require_new_name(link)?;
            state.insert(
                link,
                NodeKind::Symlink,
                unix,
                DeviceNumber::default(),
                InodeContents::Symlink(Bytes::copy_from_slice(target.as_bytes())),
                now,
            )?;
            link.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            })
        };
        if let (Some(parent_id), Some((_, name))) = (parent_id, link.split_last()) {
            self.inner.watch.notify_create(parent_id, name, false);
        }
        Ok(())
    }

    /// Creates a device node, a FIFO or a socket at `path`, as
    /// `shmem_mknod` in `mm/shmem.c`.
    pub fn create_special(
        &self,
        path: FsPath<'_>,
        special: Special,
        unix: UnixAttributes,
        now: u64,
    ) -> FsResult<()> {
        validate_permissions(unix.permissions)?;
        let (kind, rdev) = match special {
            Special::CharDevice(device) => (NodeKind::CharacterDevice, device),
            Special::BlockDevice(device) => (NodeKind::BlockDevice, device),
            Special::Fifo => (NodeKind::Fifo, DeviceNumber::default()),
            Special::Socket => (NodeKind::Socket, DeviceNumber::default()),
        };
        let parent_id = {
            let mut state = self.inner.state.lock();
            state.require_new_name(path)?;
            state.insert(path, kind, unix, rdev, InodeContents::Empty, now)?;
            path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            })
        };
        if let (Some(parent_id), Some((_, name))) = (parent_id, path.split_last()) {
            self.inner.watch.notify_create(parent_id, name, false);
        }
        Ok(())
    }

    /// Replaces the permission, set-id and sticky bits (`07777`) of the
    /// inode at `path`, keeping them on every kind of inode as Linux's
    /// storage does (`chmod_common` in `fs/open.c`).
    pub fn set_permissions(&self, path: FsPath<'_>, permissions: u32, now: u64) -> FsResult<()> {
        validate_permissions(permissions)?;
        let (node_id, is_dir, parent_id) = {
            let mut state = self.inner.state.lock();
            let number = state.inode_of(path)?;
            let parent_id = path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            let inode = state
                .inodes
                .get_mut(&number)
                .expect("inode looked up under lock");
            inode.unix.permissions = permissions;
            inode.status_nanos = now;
            (
                NodeId::new(self.device, number),
                inode.kind == NodeKind::Directory,
                parent_id,
            )
        };
        let parent = parent_id.and_then(|pid| path.split_last().map(|(_, name)| (pid, name)));
        self.inner.watch.notify_attrib(parent, node_id, is_dir);
        Ok(())
    }

    /// Sets the owner and/or the group of the inode at `path`, leaving
    /// either alone when `None`. On a non-directory, the set-id bits and
    /// `security.capability` are dropped (`chown_common` in `fs/open.c`
    /// with `ATTR_KILL_SUID | ATTR_KILL_SGID | ATTR_KILL_PRIV`).
    pub fn set_owner(
        &self,
        path: FsPath<'_>,
        uid: Option<u32>,
        gid: Option<u32>,
        now: u64,
    ) -> FsResult<()> {
        let (node_id, is_dir, parent_id) = {
            let mut state = self.inner.state.lock();
            let number = state.inode_of(path)?;
            let parent_id = path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            let inode = state
                .inodes
                .get_mut(&number)
                .expect("inode looked up under lock");
            if let Some(uid) = uid {
                inode.unix.uid = uid;
            }
            if let Some(gid) = gid {
                inode.unix.gid = gid;
            }
            let is_dir = inode.kind == NodeKind::Directory;
            let mut removed_cap_bytes = 0u64;
            if !is_dir {
                inode.unix.permissions &= !(S_ISUID | S_ISGID);
                if let Some(removed) = inode.xattrs.remove("security.capability") {
                    removed_cap_bytes = xattr_entry_bytes("security.capability", removed.len());
                }
            }
            inode.status_nanos = now;
            if removed_cap_bytes > 0 {
                state.release_metadata(removed_cap_bytes);
            }
            (NodeId::new(self.device, number), is_dir, parent_id)
        };
        let parent = parent_id.and_then(|pid| path.split_last().map(|(_, name)| (pid, name)));
        self.inner.watch.notify_attrib(parent, node_id, is_dir);
        Ok(())
    }

    /// Reads the extended attribute `name` on the inode at `path`, or
    /// `Ok(None)` when that attribute is not set.
    pub fn xattr(&self, path: FsPath<'_>, name: &str) -> FsResult<Option<Bytes>> {
        let state = self.inner.state.lock();
        let (_, inode) = state.inode(path)?;
        match validate_xattr_name(inode.kind, name, XattrOp::Read) {
            Ok(()) => Ok(inode.xattrs.get(name).cloned()),
            Err(FsError::NoEntry) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Lists every extended attribute name stored on the inode at `path`,
    /// in lexicographic order.
    pub fn list_xattrs(&self, path: FsPath<'_>) -> FsResult<Vec<String>> {
        let state = self.inner.state.lock();
        let (_, inode) = state.inode(path)?;
        Ok(inode.xattrs.keys().cloned().collect())
    }

    /// Sets the extended attribute `name` on the inode at `path`, in the
    /// `user.*`, `security.*`, `trusted.*` and `system.posix_acl_*`
    /// namespaces of `shmem_xattr_handlers` in `mm/shmem.c`, with no
    /// policy refusal of what an attribute would mean.
    pub fn set_xattr(
        &self,
        path: FsPath<'_>,
        name: &str,
        value: Bytes,
        mode: XattrSetMode,
        now: u64,
    ) -> FsResult<()> {
        if value.len() > XATTR_SIZE_MAX {
            return Err(FsError::Overflow);
        }
        let (node_id, is_dir, parent_id) = {
            let mut state = self.inner.state.lock();
            let (number, kind, old_bytes) = {
                let (number, inode) = state.inode(path)?;
                validate_xattr_name(inode.kind, name, XattrOp::Set)?;
                let old = inode
                    .xattrs
                    .get(name)
                    .map(|v| xattr_entry_bytes(name, v.len()));
                match (mode, old.is_some()) {
                    (XattrSetMode::Create, true) => return Err(FsError::Exists),
                    (XattrSetMode::Replace, false) => return Err(FsError::NoEntry),
                    _ => {}
                }
                (number, inode.kind, old.unwrap_or(0))
            };
            let new_bytes = xattr_entry_bytes(name, value.len());
            state.adjust_metadata(old_bytes, new_bytes)?;
            let parent_id = path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            let inode = state
                .inodes
                .get_mut(&number)
                .expect("inode looked up under lock");
            inode.xattrs.insert(String::from(name), value);
            inode.status_nanos = now;
            (
                NodeId::new(self.device, number),
                kind == NodeKind::Directory,
                parent_id,
            )
        };
        let parent = parent_id.and_then(|pid| path.split_last().map(|(_, n)| (pid, n)));
        self.inner.watch.notify_attrib(parent, node_id, is_dir);
        Ok(())
    }

    /// Removes the extended attribute `name` from the inode at `path`,
    /// returning whether it was present.
    pub fn remove_xattr(&self, path: FsPath<'_>, name: &str, now: u64) -> FsResult<bool> {
        let removed_info = {
            let mut state = self.inner.state.lock();
            let (number, is_dir) = {
                let (number, inode) = state.inode(path)?;
                validate_xattr_name(inode.kind, name, XattrOp::Remove)?;
                (number, inode.kind == NodeKind::Directory)
            };
            let parent_id = path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            let removed = state
                .inodes
                .get_mut(&number)
                .expect("inode looked up under lock")
                .xattrs
                .remove(name);
            if let Some(old_val) = removed {
                state
                    .inodes
                    .get_mut(&number)
                    .expect("inode looked up under lock")
                    .status_nanos = now;
                state.release_metadata(xattr_entry_bytes(name, old_val.len()));
                Some((NodeId::new(self.device, number), is_dir, parent_id))
            } else {
                None
            }
        };
        if let Some((node_id, is_dir, parent_id)) = removed_info {
            let parent = parent_id.and_then(|pid| path.split_last().map(|(_, n)| (pid, n)));
            self.inner.watch.notify_attrib(parent, node_id, is_dir);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn resolve_create_unix(
        state: &MemoryState,
        path: FsPath<'_>,
        kind: NodeKind,
        attributes: Attributes,
    ) -> FsResult<UnixAttributes> {
        let (parent, _) = path.split_last().ok_or(FsError::Exists)?;
        let (_, parent_inode) = state.inode(parent)?;
        if parent_inode.kind != NodeKind::Directory {
            return Err(FsError::NotDirectory);
        }
        let parent_sgid = (parent_inode.unix.permissions & S_ISGID) != 0;
        let gid = if parent_sgid {
            parent_inode.unix.gid
        } else {
            attributes.gid
        };
        let permissions = match kind {
            NodeKind::Symlink => 0o777,
            NodeKind::Directory => {
                ((attributes.permissions & 0o1777) & !(attributes.umask & 0o777))
                    | if parent_sgid { S_ISGID } else { 0 }
            }
            _ => (attributes.permissions & S_IALLUGO) & !(attributes.umask & 0o777),
        };
        Ok(UnixAttributes {
            permissions,
            uid: attributes.uid,
            gid,
        })
    }

    pub fn open_unix(
        &self,
        path: FsPath<'_>,
        flags: OpenFlags,
        attributes: Attributes,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<Opened<OwnedFsPath>, UnixFsError> {
        let mut _detached: Option<DetachedPages> = None;
        let (metadata, parent_id, created, truncated) = {
            let mut state = self.inner.state.lock();
            let mut created = false;
            let metadata = match state.metadata(self.device, path) {
                Ok(metadata) => {
                    if flags.contains(OpenFlags::CREATE | OpenFlags::EXCLUSIVE) {
                        return Err(FsError::Exists.into());
                    }
                    metadata
                }
                Err(FsError::NoEntry) if flags.contains(OpenFlags::CREATE) => {
                    if flags.contains(OpenFlags::DIRECTORY) {
                        return Err(FsError::NotDirectory.into());
                    }
                    let unix = Self::resolve_create_unix(&state, path, NodeKind::File, attributes)?;
                    state.require_new_name(path)?;
                    state.insert(
                        path,
                        NodeKind::File,
                        unix,
                        DeviceNumber::default(),
                        InodeContents::File(PagedFile::new(
                            self.budget.clone(),
                            payer.share().clone(),
                        )),
                        now,
                    )?;
                    created = true;
                    state.metadata(self.device, path)?
                }
                Err(error) => return Err(error.into()),
            };
            if let Some(refusal) = metadata.kind.open_refusal() {
                return Err(refusal.into());
            }
            if flags.contains(OpenFlags::DIRECTORY) && metadata.kind != NodeKind::Directory {
                return Err(FsError::NotDirectory.into());
            }
            let mut truncated = false;
            if flags.contains(OpenFlags::TRUNCATE) {
                let inode = state.inode_mut(path)?;
                if inode.kind == NodeKind::Directory {
                    return Err(FsError::IsDirectory.into());
                }
                if let InodeContents::File(file) = &mut inode.contents {
                    _detached = Some(file.set_len(0));
                }
                inode.modified_nanos = now;
                inode.status_nanos = now;
                truncated = !created;
            }
            let metadata = state.metadata(self.device, path)?;
            let parent_id = path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            (metadata, parent_id, created, truncated)
        };
        drop(_detached);
        let parent = parent_id.and_then(|pid| path.split_last().map(|(_, n)| (pid, n)));
        if created && let Some((pid, name)) = parent {
            self.inner.watch.notify_create(pid, name, false);
        }
        if truncated {
            self.inner.watch.notify_modify(parent, metadata.id);
        }
        Ok(Opened {
            metadata,
            handle: path.into(),
        })
    }

    pub fn create_directory_unix(
        &self,
        path: FsPath<'_>,
        attributes: Attributes,
        now: u64,
    ) -> Result<(), UnixFsError> {
        let parent_id = {
            let mut state = self.inner.state.lock();
            let unix = Self::resolve_create_unix(&state, path, NodeKind::Directory, attributes)?;
            state.require_new_name(path)?;
            state.insert(
                path,
                NodeKind::Directory,
                unix,
                DeviceNumber::default(),
                InodeContents::Empty,
                now,
            )?;
            path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            })
        };
        if let (Some(pid), Some((_, name))) = (parent_id, path.split_last()) {
            self.inner.watch.notify_create(pid, name, true);
        }
        Ok(())
    }

    pub fn symlink_unix(
        &self,
        target: &str,
        link: FsPath<'_>,
        attributes: Attributes,
        now: u64,
    ) -> Result<(), UnixFsError> {
        let parent_id = {
            let mut state = self.inner.state.lock();
            let unix = Self::resolve_create_unix(&state, link, NodeKind::Symlink, attributes)?;
            state.require_new_name(link)?;
            state.insert(
                link,
                NodeKind::Symlink,
                unix,
                DeviceNumber::default(),
                InodeContents::Symlink(Bytes::copy_from_slice(target.as_bytes())),
                now,
            )?;
            link.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            })
        };
        if let (Some(pid), Some((_, name))) = (parent_id, link.split_last()) {
            self.inner.watch.notify_create(pid, name, false);
        }
        Ok(())
    }

    pub fn create_special_unix(
        &self,
        path: FsPath<'_>,
        special: Special,
        attributes: Attributes,
        now: u64,
    ) -> Result<(), UnixFsError> {
        let (kind, rdev) = match special {
            Special::CharDevice(device) => (NodeKind::CharacterDevice, device),
            Special::BlockDevice(device) => (NodeKind::BlockDevice, device),
            Special::Fifo => (NodeKind::Fifo, DeviceNumber::default()),
            Special::Socket => (NodeKind::Socket, DeviceNumber::default()),
        };
        let parent_id = {
            let mut state = self.inner.state.lock();
            let unix = Self::resolve_create_unix(&state, path, kind, attributes)?;
            state.require_new_name(path)?;
            state.insert(path, kind, unix, rdev, InodeContents::Empty, now)?;
            path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            })
        };
        if let (Some(pid), Some((_, name))) = (parent_id, path.split_last()) {
            self.inner.watch.notify_create(pid, name, false);
        }
        Ok(())
    }

    pub fn unix_node_metadata(&self, path: FsPath<'_>) -> Result<UnixNodeMetadata, UnixFsError> {
        let md = self.unix_metadata(path)?;
        Ok(UnixNodeMetadata {
            kind: md.kind,
            attributes: md.attributes,
            rdev: md.rdev.encode(),
        })
    }

    pub fn set_xattr_unix(
        &self,
        path: FsPath<'_>,
        name: &str,
        value: Bytes,
        mode: XattrSetMode,
        now: u64,
    ) -> Result<(), UnixFsError> {
        if value.len() > XATTR_SIZE_MAX {
            return Err(UnixFsError::ArgTooBig);
        }
        let (node_id, is_dir, parent_id) = {
            let mut state = self.inner.state.lock();
            let (number, is_dir, old_bytes) = {
                let (number, inode) = state.inode(path)?;
                validate_xattr_name(inode.kind, name, XattrOp::Set).map_err(|e| match e {
                    FsError::NameTooLong => UnixFsError::Range,
                    FsError::NotPermitted => UnixFsError::PermissionDenied,
                    other => UnixFsError::Fs(other),
                })?;
                let old = inode
                    .xattrs
                    .get(name)
                    .map(|v| xattr_entry_bytes(name, v.len()));
                match (mode, old.is_some()) {
                    (XattrSetMode::Create, true) => return Err(FsError::Exists.into()),
                    (XattrSetMode::Replace, false) => return Err(UnixFsError::NoData),
                    _ => {}
                }
                (number, inode.kind == NodeKind::Directory, old.unwrap_or(0))
            };
            let new_bytes = xattr_entry_bytes(name, value.len());
            state.adjust_metadata(old_bytes, new_bytes)?;
            let parent_id = path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            let inode = state
                .inodes
                .get_mut(&number)
                .expect("inode looked up under lock");
            inode.xattrs.insert(String::from(name), value);
            inode.status_nanos = now;
            (NodeId::new(self.device, number), is_dir, parent_id)
        };
        let parent = parent_id.and_then(|pid| path.split_last().map(|(_, n)| (pid, n)));
        self.inner.watch.notify_attrib(parent, node_id, is_dir);
        Ok(())
    }

    pub fn remove_xattr_unix(
        &self,
        path: FsPath<'_>,
        name: &str,
        now: u64,
    ) -> Result<(), UnixFsError> {
        let (node_id, is_dir, parent_id) = {
            let mut state = self.inner.state.lock();
            let (number, is_dir) = {
                let (number, inode) = state.inode(path)?;
                validate_xattr_name(inode.kind, name, XattrOp::Remove).map_err(|e| match e {
                    FsError::NameTooLong => UnixFsError::Range,
                    FsError::NotPermitted => UnixFsError::PermissionDenied,
                    other => UnixFsError::Fs(other),
                })?;
                (number, inode.kind == NodeKind::Directory)
            };
            let parent_id = path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            let Some(old_val) = state
                .inodes
                .get_mut(&number)
                .expect("inode looked up under lock")
                .xattrs
                .remove(name)
            else {
                return Err(UnixFsError::NoData);
            };
            state
                .inodes
                .get_mut(&number)
                .expect("inode looked up under lock")
                .status_nanos = now;
            state.release_metadata(xattr_entry_bytes(name, old_val.len()));
            (NodeId::new(self.device, number), is_dir, parent_id)
        };
        let parent = parent_id.and_then(|pid| path.split_last().map(|(_, n)| (pid, n)));
        self.inner.watch.notify_attrib(parent, node_id, is_dir);
        Ok(())
    }

    /// Removes the object at `path` (a directory when `directory`, which
    /// must hold no names) and, when `whiteout`, records a whiteout there
    /// so the layer below stays hidden. With `whiteout`, a path the tree
    /// has no object at is the layer below's alone, and only the whiteout
    /// is recorded. Returns `true` when an upper-layer inode was removed.
    pub(super) fn remove(
        &self,
        path: FsPath<'_>,
        directory: bool,
        whiteout: bool,
        now: u64,
    ) -> FsResult<bool> {
        if path.is_root() {
            return Err(if directory {
                FsError::NotPermitted
            } else {
                FsError::IsDirectory
            });
        }
        let mut _dropped: Option<Inode> = None;
        let removed_info = {
            let mut state = self.inner.state.lock();
            let adding_whiteout = whiteout && !state.whiteouts.contains(path.as_str());
            let info = match state.inode(path) {
                Ok((_, inode)) => {
                    match (directory, inode.kind == NodeKind::Directory) {
                        (true, false) => return Err(FsError::NotDirectory),
                        (false, true) => return Err(FsError::IsDirectory),
                        (true, true) if state.children(path).next().is_some() => {
                            return Err(FsError::NotEmpty);
                        }
                        _ => {}
                    }
                    let number = state.inode_of(path).expect("removed name exists");
                    let (parent, _) = path.split_last().expect("root removal was rejected");
                    let parent_ino = state.inode_of(parent).expect("removed name has a parent");
                    let target_inode = state.inodes.get_mut(&number).expect("removed inode exists");
                    let remaining_links = target_inode.link_count.saturating_sub(1);
                    let is_dir = target_inode.kind == NodeKind::Directory;
                    target_inode.status_nanos = now;
                    let parent_inode = state
                        .inodes
                        .get_mut(&parent_ino)
                        .expect("parent inode exists");
                    parent_inode.modified_nanos = now;
                    parent_inode.status_nanos = now;
                    // Transfer the path entry charge directly to the whiteout when
                    // one is being created in place of the removed upper name.
                    _dropped = state.remove_name_keeping_charge(path, adding_whiteout);
                    if adding_whiteout {
                        state.whiteouts.insert(path.as_str().to_string());
                    }
                    Some((
                        NodeId::new(self.device, parent_ino),
                        NodeId::new(self.device, number),
                        is_dir,
                        remaining_links,
                    ))
                }
                Err(FsError::NoEntry) if whiteout && state.beneath(path) => {
                    if adding_whiteout {
                        state.reserve_metadata(path_entry_bytes(path.as_str()))?;
                        state.whiteouts.insert(path.as_str().to_string());
                    }
                    None
                }
                Err(error) => return Err(error),
            };
            if directory {
                state.drop_whiteouts_below(path);
            }
            info
        };
        drop(_dropped);
        if let Some((parent_id, node_id, is_dir, remaining_links)) = removed_info {
            let (_, name) = path.split_last().expect("root removal was rejected");
            self.inner
                .watch
                .notify_delete(parent_id, name, node_id, is_dir, remaining_links);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Renames as [`FileSystem::rename`] does, then records a whiteout at
    /// `source` when `whiteout`, so the layer below stays hidden there.
    /// An exchange leaves both names in place and so records no whiteout.
    ///
    /// The whole change happens under the tree's lock, so it is atomic to
    /// every reader.
    pub(super) fn rename_over(
        &self,
        source: FsPath<'_>,
        destination: FsPath<'_>,
        mode: RenameMode,
        now: u64,
        whiteout: bool,
    ) -> FsResult<()> {
        if source.is_root() || destination.is_root() {
            return Err(FsError::NotPermitted);
        }
        let mut _dropped: Option<Inode> = None;
        enum RenameEvent {
            None,
            Moved {
                old_parent: NodeId,
                new_parent: NodeId,
                moved_node: NodeId,
                is_dir: bool,
                replaced: Option<(NodeId, bool, u64)>,
            },
            Exchanged {
                first_parent: NodeId,
                second_parent: NodeId,
                first_node: NodeId,
                first_is_dir: bool,
                second_node: NodeId,
                second_is_dir: bool,
            },
        }
        let event = {
            let mut state = self.inner.state.lock();
            let (source_inode, source_kind) = {
                let (number, inode) = state.inode(source)?;
                (number, inode.kind)
            };
            if mode == RenameMode::Exchange {
                debug_assert!(!whiteout, "an exchange hides nothing");
                let (dest_inode, dest_kind) = {
                    let (number, inode) = state.inode(destination)?;
                    (number, inode.kind)
                };
                let (first_p, _) = source.split_last().expect("source is non-root");
                let (second_p, _) = destination.split_last().expect("destination is non-root");
                let first_parent = NodeId::new(self.device, state.inode_of(first_p)?);
                let second_parent = NodeId::new(self.device, state.inode_of(second_p)?);
                state.exchange(source, destination, now)?;
                if source_inode == dest_inode {
                    RenameEvent::None
                } else {
                    RenameEvent::Exchanged {
                        first_parent,
                        second_parent,
                        first_node: NodeId::new(self.device, source_inode),
                        first_is_dir: source_kind == NodeKind::Directory,
                        second_node: NodeId::new(self.device, dest_inode),
                        second_is_dir: dest_kind == NodeKind::Directory,
                    }
                }
            } else {
                if source == destination {
                    return match mode {
                        RenameMode::NoReplace => Err(FsError::Exists),
                        RenameMode::Replace | RenameMode::Exchange => Ok(()),
                    };
                }
                if source_kind == NodeKind::Directory && destination.starts_with(source) {
                    return Err(FsError::NotPermitted);
                }
                let Some((source_parent, _)) = source.split_last() else {
                    return Err(FsError::NotPermitted);
                };
                let Some((dest_parent, _)) = destination.split_last() else {
                    return Err(FsError::NotPermitted);
                };
                let old_parent = NodeId::new(self.device, state.inode_of(source_parent)?);
                let new_parent = NodeId::new(self.device, state.inode_of(dest_parent)?);
                if state.inode(dest_parent)?.1.kind != NodeKind::Directory {
                    return Err(FsError::NotDirectory);
                }
                let dest_replace = if let Ok((dest_inode, dest)) = state.inode(destination) {
                    if mode == RenameMode::NoReplace {
                        return Err(FsError::Exists);
                    }
                    if dest_inode == source_inode {
                        return Ok(());
                    }
                    let dest_is_dir = dest.kind == NodeKind::Directory;
                    match (source_kind == NodeKind::Directory, dest_is_dir) {
                        (true, false) => return Err(FsError::NotDirectory),
                        (false, true) => return Err(FsError::IsDirectory),
                        (true, true) if state.children(destination).next().is_some() => {
                            return Err(FsError::NotEmpty);
                        }
                        _ => {}
                    }
                    Some((dest_inode, dest_is_dir, dest.link_count.saturating_sub(1)))
                } else {
                    None
                };
                let moved: Vec<(String, u64)> =
                    core::iter::once((source.as_str().to_string(), source_inode))
                        .chain(
                            state
                                .descendants(source)
                                .map(|(name, number)| (name.clone(), *number)),
                        )
                        .collect();
                let moved_whiteouts = state.whiteouts_below(source);
                let renamed = |name: &str| rebase(name, source, destination);
                let mut old_bytes = 0u64;
                let mut new_bytes = 0u64;
                for (name, _) in &moved {
                    old_bytes = old_bytes.saturating_add(path_entry_bytes(name));
                    new_bytes = new_bytes.saturating_add(path_entry_bytes(&renamed(name)));
                }
                for name in &moved_whiteouts {
                    old_bytes = old_bytes.saturating_add(path_entry_bytes(name));
                    new_bytes = new_bytes.saturating_add(path_entry_bytes(&renamed(name)));
                }
                if state.whiteouts.contains(destination.as_str()) {
                    old_bytes = old_bytes.saturating_add(path_entry_bytes(destination.as_str()));
                }
                let add_source_whiteout = whiteout && !state.whiteouts.contains(source.as_str());
                if add_source_whiteout {
                    new_bytes = new_bytes.saturating_add(path_entry_bytes(source.as_str()));
                }
                state.adjust_metadata(old_bytes, new_bytes)?;
                let replaced = if let Some((dest_inode, dest_is_dir, remaining)) = dest_replace {
                    state
                        .inodes
                        .get_mut(&dest_inode)
                        .expect("replaced inode exists")
                        .status_nanos = now;
                    _dropped = state.remove_name(destination);
                    if dest_is_dir {
                        state.drop_whiteouts_below(destination);
                    }
                    Some((NodeId::new(self.device, dest_inode), dest_is_dir, remaining))
                } else {
                    None
                };
                for (name, number) in moved {
                    state.names.remove(&name);
                    state.names.insert(renamed(&name), number);
                    state
                        .inodes
                        .get_mut(&number)
                        .expect("every name refers to a live inode")
                        .status_nanos = now;
                }
                for name in moved_whiteouts {
                    state.whiteouts.remove(&name);
                    state.whiteouts.insert(renamed(&name));
                }
                state.take_whiteout_unaccounted(destination, source_inode);
                if add_source_whiteout {
                    state.whiteouts.insert(source.as_str().to_string());
                }
                RenameEvent::Moved {
                    old_parent,
                    new_parent,
                    moved_node: NodeId::new(self.device, source_inode),
                    is_dir: source_kind == NodeKind::Directory,
                    replaced,
                }
            }
        };
        drop(_dropped);
        match event {
            RenameEvent::None => {}
            RenameEvent::Moved {
                old_parent,
                new_parent,
                moved_node,
                is_dir,
                replaced,
            } => {
                let (_, old_name) = source.split_last().expect("source is non-root");
                let (_, new_name) = destination.split_last().expect("destination is non-root");
                self.inner.watch.notify_rename(
                    old_parent, old_name, new_parent, new_name, moved_node, is_dir, replaced,
                );
            }
            RenameEvent::Exchanged {
                first_parent,
                second_parent,
                first_node,
                first_is_dir,
                second_node,
                second_is_dir,
            } => {
                let (_, first_name) = source.split_last().expect("source is non-root");
                let (_, second_name) = destination.split_last().expect("destination is non-root");
                self.inner.watch.notify_rename(
                    first_parent,
                    first_name,
                    second_parent,
                    second_name,
                    first_node,
                    first_is_dir,
                    None,
                );
                self.inner.watch.notify_rename(
                    second_parent,
                    second_name,
                    first_parent,
                    first_name,
                    second_node,
                    second_is_dir,
                    None,
                );
            }
        }
        Ok(())
    }
}

/// Validates `permissions` against `07777` (`S_IALLUGO`).
fn validate_permissions(permissions: u32) -> FsResult<()> {
    if permissions & !S_IALLUGO != 0 {
        return Err(FsError::Invalid);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum XattrOp {
    Read,
    Set,
    Remove,
}

/// Validates an extended attribute name against Linux's tmpfs handlers
/// (`shmem_xattr_handlers` in `mm/shmem.c`, `xattr_permission` and
/// `xattr_resolve_name` in `fs/xattr.c`, and `posix_acl_xattr_set` in
/// `fs/posix_acl.c`). No attribute is refused for what its value means.
fn validate_xattr_name(kind: NodeKind, name: &str, op: XattrOp) -> FsResult<()> {
    if name.len() > XATTR_NAME_MAX {
        return Err(FsError::NameTooLong);
    }
    if let Some(suffix) = name.strip_prefix("user.") {
        // `xattr_permission` in `fs/xattr.c` runs before `xattr_resolve_name`:
        // `user.*` applies to regular files, directories and sockets, and any
        // other kind answers `EPERM` for `MAY_WRITE` and `ENODATA` for `MAY_READ`.
        if !matches!(
            kind,
            NodeKind::File | NodeKind::Directory | NodeKind::Socket
        ) {
            return Err(match op {
                XattrOp::Read => FsError::NoEntry,
                XattrOp::Set | XattrOp::Remove => FsError::NotPermitted,
            });
        }
        if suffix.is_empty() {
            return Err(FsError::Invalid);
        }
        return Ok(());
    }
    if let Some(suffix) = name
        .strip_prefix("security.")
        .or_else(|| name.strip_prefix("trusted."))
    {
        if suffix.is_empty() {
            return Err(FsError::Invalid);
        }
        return Ok(());
    }
    if name == "system.posix_acl_access" {
        if kind == NodeKind::Symlink {
            return Err(FsError::Unsupported);
        }
        return Ok(());
    }
    if name == "system.posix_acl_default" {
        if kind == NodeKind::Symlink {
            return Err(FsError::Unsupported);
        }
        if op == XattrOp::Set && kind != NodeKind::Directory {
            return Err(FsError::NotPermitted);
        }
        return Ok(());
    }
    Err(FsError::Unsupported)
}

/// `name`, which is `from` or lies below it, moved to the same place
/// below `to`.
fn rebase(name: &str, from: FsPath<'_>, to: FsPath<'_>) -> String {
    let mut rebased = String::with_capacity(to.as_str().len() + name.len() - from.as_str().len());
    rebased.push_str(to.as_str());
    rebased.push_str(&name[from.as_str().len()..]);
    rebased
}

impl MemoryState {
    fn reserve_metadata(&mut self, bytes: u64) -> FsResult<()> {
        if bytes == 0 {
            return Ok(());
        }
        let reservation = self.budget.try_reserve(bytes)?;
        reservation.commit(bytes);
        self.metadata_bytes = self.metadata_bytes.saturating_add(bytes);
        Ok(())
    }

    fn release_metadata(&mut self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        debug_assert!(
            self.metadata_bytes >= bytes,
            "MemoryFs metadata accounting underflowed: {} < {bytes}",
            self.metadata_bytes
        );
        self.metadata_bytes = self.metadata_bytes.saturating_sub(bytes);
        self.budget.release(bytes);
    }

    fn adjust_metadata(&mut self, old: u64, new: u64) -> FsResult<()> {
        if new > old {
            self.reserve_metadata(new - old)?;
        } else if old > new {
            self.release_metadata(old - new);
        }
        Ok(())
    }

    /// Swaps the objects at `first` and `second`, each with whatever lies
    /// below it. Two names of one object stay as they are, and a directory
    /// with the other name below it is [`FsError::Invalid`].
    fn exchange(&mut self, first: FsPath<'_>, second: FsPath<'_>, now: u64) -> FsResult<()> {
        let (first_number, first_kind) = {
            let (number, inode) = self.inode(first)?;
            (number, inode.kind)
        };
        let (second_number, second_kind) = {
            let (number, inode) = self.inode(second)?;
            (number, inode.kind)
        };
        if first_number == second_number {
            return Ok(());
        }
        if (first_kind == NodeKind::Directory && second.starts_with(first))
            || (second_kind == NodeKind::Directory && first.starts_with(second))
        {
            return Err(FsError::Invalid);
        }
        let subtree = |state: &Self, path: FsPath<'_>, number: u64| -> Vec<(String, u64)> {
            core::iter::once((path.as_str().to_string(), number))
                .chain(
                    state
                        .descendants(path)
                        .map(|(name, number)| (name.clone(), *number)),
                )
                .collect()
        };
        let first_names = subtree(self, first, first_number);
        let second_names = subtree(self, second, second_number);
        let first_whiteouts = self.whiteouts_below(first);
        let second_whiteouts = self.whiteouts_below(second);
        let mut old_bytes = 0u64;
        let mut new_bytes = 0u64;
        for (name, _) in &first_names {
            old_bytes = old_bytes.saturating_add(path_entry_bytes(name));
            new_bytes = new_bytes.saturating_add(path_entry_bytes(&rebase(name, first, second)));
        }
        for (name, _) in &second_names {
            old_bytes = old_bytes.saturating_add(path_entry_bytes(name));
            new_bytes = new_bytes.saturating_add(path_entry_bytes(&rebase(name, second, first)));
        }
        for name in &first_whiteouts {
            old_bytes = old_bytes.saturating_add(path_entry_bytes(name));
            new_bytes = new_bytes.saturating_add(path_entry_bytes(&rebase(name, first, second)));
        }
        for name in &second_whiteouts {
            old_bytes = old_bytes.saturating_add(path_entry_bytes(name));
            new_bytes = new_bytes.saturating_add(path_entry_bytes(&rebase(name, second, first)));
        }
        self.adjust_metadata(old_bytes, new_bytes)?;
        for (name, _) in first_names.iter().chain(&second_names) {
            self.names.remove(name);
        }
        for name in first_whiteouts.iter().chain(&second_whiteouts) {
            self.whiteouts.remove(name);
        }
        for (name, number) in first_names {
            self.names.insert(rebase(&name, first, second), number);
        }
        for (name, number) in second_names {
            self.names.insert(rebase(&name, second, first), number);
        }
        for name in first_whiteouts {
            self.whiteouts.insert(rebase(&name, first, second));
        }
        for name in second_whiteouts {
            self.whiteouts.insert(rebase(&name, second, first));
        }
        for number in [first_number, second_number] {
            self.inodes
                .get_mut(&number)
                .expect("every name refers to a live inode")
                .status_nanos = now;
        }
        for path in [first, second] {
            let (parent, _) = path.split_last().expect("the root was rejected");
            let parent = self.inode_mut(parent)?;
            parent.modified_nanos = now;
            parent.status_nanos = now;
        }
        Ok(())
    }

    fn inode_of(&self, path: FsPath<'_>) -> FsResult<u64> {
        if path.is_root() {
            return Ok(ROOT_INODE);
        }
        self.names
            .get(path.as_str())
            .copied()
            .ok_or(FsError::NoEntry)
    }

    fn inode(&self, path: FsPath<'_>) -> FsResult<(u64, &Inode)> {
        let number = self.inode_of(path)?;
        Ok((number, &self.inodes[&number]))
    }

    fn inode_mut(&mut self, path: FsPath<'_>) -> FsResult<&mut Inode> {
        let number = self.inode_of(path)?;
        Ok(self
            .inodes
            .get_mut(&number)
            .expect("every name refers to a live inode"))
    }

    fn metadata(&self, device: DeviceId, path: FsPath<'_>) -> FsResult<Metadata> {
        let (number, inode) = self.inode(path)?;
        Ok(Metadata {
            id: NodeId::new(device, number),
            kind: inode.kind,
            link_count: inode.link_count,
            size: match inode.kind {
                NodeKind::File | NodeKind::Symlink => inode.contents.size(),
                // The tree creates only files, directories and symlinks;
                // a report-only node has no contents here.
                NodeKind::Directory
                | NodeKind::CharacterDevice
                | NodeKind::BlockDevice
                | NodeKind::Fifo
                | NodeKind::Socket => 0,
            },
            access_nanos: inode.access_nanos,
            modified_nanos: inode.modified_nanos,
            status_nanos: inode.status_nanos,
        })
    }

    /// Checks that `path` is absent and its parent is a directory.
    fn require_new_name(&self, path: FsPath<'_>) -> FsResult<()> {
        let Some((parent, _)) = path.split_last() else {
            return Err(FsError::Exists);
        };
        if self.inode_of(path).is_ok() {
            return Err(FsError::Exists);
        }
        match self.inode(parent)?.1.kind {
            NodeKind::Directory => Ok(()),
            NodeKind::File
            | NodeKind::Symlink
            | NodeKind::CharacterDevice
            | NodeKind::BlockDevice
            | NodeKind::Fifo
            | NodeKind::Socket => Err(FsError::NotDirectory),
        }
    }

    /// The Unix attributes a node of `kind` at `path` inherits from its
    /// parent directory when created without a caller identity.
    fn inherited_unix(&self, path: FsPath<'_>, kind: NodeKind) -> FsResult<UnixAttributes> {
        let (parent, _) = path.split_last().ok_or(FsError::Exists)?;
        Ok(self.inode(parent)?.1.unix.inherited(kind))
    }

    fn insert(
        &mut self,
        path: FsPath<'_>,
        kind: NodeKind,
        unix: UnixAttributes,
        rdev: DeviceNumber,
        contents: InodeContents,
        now: u64,
    ) -> FsResult<u64> {
        self.insert_with_xattrs(path, kind, unix, rdev, contents, BTreeMap::new(), now)
            .map_err(|(error, _)| error)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "inserts inode, name, symlink/file contents, and xattrs under one atomic metadata budget reservation"
    )]
    fn insert_with_xattrs(
        &mut self,
        path: FsPath<'_>,
        kind: NodeKind,
        unix: UnixAttributes,
        rdev: DeviceNumber,
        contents: InodeContents,
        xattrs: BTreeMap<String, Bytes>,
        now: u64,
    ) -> Result<u64, (FsError, InodeContents)> {
        let replaced_whiteout = if self.whiteouts.contains(path.as_str()) {
            path_entry_bytes(path.as_str())
        } else {
            0
        };
        let added = INODE_OVERHEAD_BYTES
            .saturating_add(contents_metadata_bytes(&contents))
            .saturating_add(xattrs_metadata_bytes(&xattrs))
            .saturating_add(path_entry_bytes(path.as_str()));
        if let Err(error) = self.adjust_metadata(replaced_whiteout, added) {
            return Err((error, contents));
        }
        let number = self.next_inode;
        self.next_inode += 1;
        self.inodes.insert(
            number,
            Inode {
                kind,
                unix,
                rdev,
                contents,
                xattrs,
                link_count: 1,
                access_nanos: now,
                modified_nanos: now,
                status_nanos: now,
            },
        );
        self.names.insert(path.as_str().to_string(), number);
        self.take_whiteout_unaccounted(path, number);
        Ok(number)
    }

    /// A new name at `path` for inode `number` replaces any whiteout
    /// there. A directory that does is opaque: what the layer below had
    /// at that path stays removed, its contents included.
    ///
    /// Callers have already netted the replaced whiteout's metadata charge via
    /// [`Self::adjust_metadata`].
    fn take_whiteout_unaccounted(&mut self, path: FsPath<'_>, number: u64) {
        if self.whiteouts.remove(path.as_str()) && self.inodes[&number].kind == NodeKind::Directory
        {
            self.opaque.insert(number);
        }
    }

    /// Whether the layer below an overlay shows at `path` once this tree's
    /// own object there is out of the way: no whiteout at `path` or above
    /// it, and every name of this tree above it a merging directory.
    fn beneath(&self, path: FsPath<'_>) -> bool {
        let path = path.as_str();
        if self.whiteouts.is_empty() && self.opaque.is_empty() {
            return true;
        }
        let ancestors = path.match_indices('/').map(|(end, _)| &path[..end]);
        for ancestor in ancestors {
            if self.whiteouts.contains(ancestor) {
                return false;
            }
            if let Some(number) = self.names.get(ancestor)
                && (self.inodes[number].kind != NodeKind::Directory || self.opaque.contains(number))
            {
                return false;
            }
        }
        !self.whiteouts.contains(path)
    }

    /// The whiteouts below the directory at `path`.
    fn whiteouts_below(&self, path: FsPath<'_>) -> Vec<String> {
        let directory = path.as_str();
        self.whiteouts
            .range::<str, _>((Bound::Excluded(directory), Bound::Unbounded))
            .skip_while(|name| cmp_to_children(name, directory) == Ordering::Less)
            .take_while(|name| cmp_to_children(name, directory) == Ordering::Equal)
            .cloned()
            .collect()
    }

    /// Forgets the whiteouts below a directory that is gone.
    fn drop_whiteouts_below(&mut self, path: FsPath<'_>) {
        let mut released = 0u64;
        for name in self.whiteouts_below(path) {
            if self.whiteouts.remove(&name) {
                released = released.saturating_add(path_entry_bytes(&name));
            }
        }
        self.release_metadata(released);
    }

    /// Drops the name at `path`, returning the inode when its last name goes
    /// so the caller frees any file frames outside the tree lock.
    fn remove_name(&mut self, path: FsPath<'_>) -> Option<Inode> {
        self.remove_name_keeping_charge(path, false)
    }

    fn remove_name_keeping_charge(
        &mut self,
        path: FsPath<'_>,
        keep_path_charge: bool,
    ) -> Option<Inode> {
        let number = self
            .names
            .remove(path.as_str())
            .expect("a removed name was looked up first");
        let mut released = if keep_path_charge {
            0
        } else {
            path_entry_bytes(path.as_str())
        };
        let inode = self
            .inodes
            .get_mut(&number)
            .expect("every name refers to a live inode");
        inode.link_count -= 1;
        let dropped = if inode.link_count == 0 {
            self.opaque.remove(&number);
            let removed = self.inodes.remove(&number);
            if let Some(ref removed_inode) = removed {
                released = released.saturating_add(inode_metadata_bytes(removed_inode));
            }
            removed
        } else {
            None
        };
        self.release_metadata(released);
        dropped
    }

    /// Every name below the directory at `path`, in order.
    fn descendants<'a>(&'a self, path: FsPath<'a>) -> impl Iterator<Item = (&'a String, &'a u64)> {
        let directory = path.as_str();
        self.names
            .range::<str, _>((Bound::Excluded(directory), Bound::Unbounded))
            .skip_while(move |(name, _)| {
                !path.is_root() && cmp_to_children(name, directory) == Ordering::Less
            })
            .take_while(move |(name, _)| {
                path.is_root() || cmp_to_children(name, directory) == Ordering::Equal
            })
    }

    /// The names directly below the directory at `path`, in order.
    fn children<'a>(&'a self, path: FsPath<'a>) -> impl Iterator<Item = (&'a str, u64)> + 'a {
        let prefix_len = if path.is_root() {
            0
        } else {
            path.as_str().len() + 1
        };
        self.descendants(path).filter_map(move |(name, number)| {
            let child = &name[prefix_len..];
            (!child.contains('/')).then_some((child, *number))
        })
    }

    /// Sets the logical length of the regular file at `path`, returning any
    /// detached subtrees for the caller to free outside the tree lock.
    fn set_file_len(&mut self, path: FsPath<'_>, len: u64, now: u64) -> FsResult<DetachedPages> {
        let inode = self.inode_mut(path)?;
        inode.kind.require_regular()?;
        let InodeContents::File(file) = &mut inode.contents else {
            unreachable!("every regular file carries PagedFile contents");
        };
        let detached = file.set_len(len);
        inode.modified_nanos = now;
        inode.status_nanos = now;
        Ok(detached)
    }
}

/// A write to a [`MemoryFs`], staged at once: its one round is the whole
/// write, and filling writes straight into the file's user-pool frames
/// under the tree's lock.
pub struct MemoryWrite {
    fs: MemoryFs,
    path: OwnedFsPath,
    position: WritePosition,
    len: usize,
    now: u64,
    payer: crate::StoragePayer,
}

impl MemoryWrite {
    /// Stages a write of `len` bytes to the regular file at `path`,
    /// refusing it at once when `path` names none.
    pub(super) fn prepare(
        fs: &MemoryFs,
        path: FsPath<'_>,
        position: WritePosition,
        len: usize,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> FsResult<Self> {
        fs.inner
            .state
            .lock()
            .inode(path)?
            .1
            .kind
            .require_regular()?;
        Ok(Self {
            fs: fs.clone(),
            path: path.into(),
            position,
            len,
            now,
            payer: payer.clone(),
        })
    }

    /// Lands the write and resolves with the offset it began at. The
    /// checks of [`Self::prepare`] are made again under the lock, since
    /// the file may have changed in between.
    pub(super) fn land(self, fill: impl FnMut(usize, &mut [u8])) -> FsResult<Landed> {
        self.fs.write_now(
            self.path.as_path(),
            self.position,
            self.len,
            self.now,
            &self.payer,
            fill,
        )
    }
}

impl PreparedWrite for MemoryWrite {
    type Filled = FsResult<WriteProgress<Self>>;

    fn staged_len(&self) -> usize {
        self.len
    }

    fn fill<F>(self, fill: F) -> Self::Filled
    where
        F: FnMut(usize, &mut [u8]),
    {
        // The result retains neither the filler nor the tree lock.
        self.land(fill).map(WriteProgress::Done)
    }
}

impl MemoryFs {
    /// Writes `len` bytes at `position` at once: `fill` writes straight
    /// into the file's user-pool frames one page run at a time.
    pub(super) fn write_now(
        &self,
        path: FsPath<'_>,
        position: WritePosition,
        len: usize,
        now: u64,
        _payer: &crate::StoragePayer,
        mut fill: impl FnMut(usize, &mut [u8]),
    ) -> FsResult<Landed> {
        let (at, node_id, parent_id) = {
            let mut state = self.inner.state.lock();
            let number = state.inode_of(path)?;
            let parent_id = path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            let inode = state
                .inodes
                .get_mut(&number)
                .expect("inode looked up under lock");
            inode.kind.require_regular()?;
            let InodeContents::File(file) = &mut inode.contents else {
                unreachable!("every regular file carries PagedFile contents");
            };
            let at = match position {
                WritePosition::At(offset) => offset,
                WritePosition::End => file.pages.len(),
            };
            let end = at.checked_add(len as u64).ok_or(FsError::Overflow)?;
            if len > 0 {
                let needed = file.pages.frames_to_commit(at..end);
                let needed_bytes = needed
                    .checked_mul(PhysFrame::SIZE as u64)
                    .ok_or(FsError::NoSpace)?;
                let budget_res = self.budget.try_reserve(needed_bytes)?;
                let mut frames = FrameReservation::take(self.budget.pool(), needed)
                    .map_err(|_| FsError::OutOfMemory)?;
                let before_frames = file.pages.frames();
                let mut done = 0usize;
                file.pages.write(at, len, &mut frames, |run| {
                    fill(done, run);
                    done += run.len();
                });
                debug_assert_eq!(done, len, "page runs cover the whole write");
                let added_bytes = (file.pages.frames() - before_frames) * PhysFrame::SIZE as u64;
                budget_res.commit(added_bytes);
                if added_bytes > 0 {
                    file.creator.add(added_bytes);
                }
            }
            inode.modified_nanos = now;
            inode.status_nanos = now;
            (at, NodeId::new(self.device, number), parent_id)
        };
        if len > 0 {
            let parent = parent_id.and_then(|pid| path.split_last().map(|(_, n)| (pid, n)));
            self.inner.watch.notify_modify(parent, node_id);
        }
        Ok(Landed { offset: at, len })
    }
}

/// An open directory stream over a [`MemoryFs`].
pub struct MemoryDir {
    fs: MemoryFs,
    path: OwnedFsPath,
}

impl DirStream for MemoryDir {
    async fn read(&self, cookie: DirCookie, max_entries: usize) -> FsResult<Vec<DirEntry>> {
        self.fs
            .read_dir_at(self.path.as_path(), cookie, max_entries)
    }

    async fn rewind(&mut self) -> FsResult<()> {
        Ok(())
    }
}

impl MemoryFs {
    pub(super) fn read_dir_at(
        &self,
        path: FsPath<'_>,
        cookie: DirCookie,
        max_entries: usize,
    ) -> FsResult<Vec<DirEntry>> {
        let state = self.inner.state.lock();
        if state.inode(path)?.1.kind != NodeKind::Directory {
            return Err(FsError::NotDirectory);
        }
        let skip = usize::try_from(cookie.raw()).map_err(|_| FsError::Invalid)?;
        Ok(state
            .children(path)
            .enumerate()
            .skip(skip)
            .take(max_entries)
            .map(|(position, (name, number))| DirEntry {
                name: String::from(name),
                kind: state.inodes[&number].kind,
                inode: number,
                next: DirCookie::new(position as u64 + 1),
            })
            .collect())
    }

    /// Synchronously copies up to `dst.len()` bytes from `offset` of `path`
    /// directly into `dst` without heap allocation or pre-zeroing.
    pub(super) fn read_into_sync(
        &self,
        path: FsPath<'_>,
        offset: u64,
        dst: &mut [u8],
    ) -> FsResult<usize> {
        let state = self.inner.state.lock();
        let (_, inode) = state.inode(path)?;
        inode.kind.require_regular()?;
        let InodeContents::File(file) = &inode.contents else {
            unreachable!("every regular file carries PagedFile contents");
        };
        if offset >= file.pages.len() || dst.is_empty() {
            return Ok(0);
        }
        Ok(file.pages.read(offset, dst))
    }
}

impl FileSystem for MemoryFs {
    type Payer = crate::StoragePayer;
    super::delegate_path_handles!();
    type Write = MemoryWrite;
    type Dir = MemoryDir;

    async fn stat(&self, path: FsPath<'_>) -> FsResult<Metadata> {
        self.inner.state.lock().metadata(self.device, path)
    }

    async fn open(
        &self,
        path: FsPath<'_>,
        flags: OpenFlags,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> FsResult<helios_hal::fs::Opened<OwnedFsPath>> {
        let mut _detached: Option<DetachedPages> = None;
        let (metadata, parent_id, created, truncated) = {
            let mut state = self.inner.state.lock();
            let mut created = false;
            let mut truncated = false;
            match state.inode(path) {
                Ok((_, inode)) => {
                    if flags.contains(OpenFlags::CREATE | OpenFlags::EXCLUSIVE) {
                        return Err(FsError::Exists);
                    }
                    if let Some(refusal) = inode.kind.open_refusal() {
                        return Err(refusal);
                    }
                    if flags.contains(OpenFlags::DIRECTORY) && inode.kind != NodeKind::Directory {
                        return Err(FsError::NotDirectory);
                    }
                    if flags.contains(OpenFlags::TRUNCATE) {
                        _detached = Some(state.set_file_len(path, 0, now)?);
                        truncated = true;
                    }
                }
                Err(FsError::NoEntry) if flags.contains(OpenFlags::CREATE) => {
                    if flags.contains(OpenFlags::DIRECTORY) {
                        return Err(FsError::Invalid);
                    }
                    state.require_new_name(path)?;
                    let unix = state.inherited_unix(path, NodeKind::File)?;
                    state.insert(
                        path,
                        NodeKind::File,
                        unix,
                        DeviceNumber::default(),
                        InodeContents::File(PagedFile::new(
                            self.budget.clone(),
                            payer.share().clone(),
                        )),
                        now,
                    )?;
                    created = true;
                }
                Err(error) => return Err(error),
            }
            let metadata = state.metadata(self.device, path)?;
            let parent_id = path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            (metadata, parent_id, created, truncated)
        };
        drop(_detached);
        let parent = parent_id.and_then(|pid| path.split_last().map(|(_, n)| (pid, n)));
        if created && let Some((pid, name)) = parent {
            self.inner.watch.notify_create(pid, name, false);
        }
        if truncated {
            self.inner.watch.notify_modify(parent, metadata.id);
        }
        Ok(helios_hal::fs::Opened {
            metadata,
            handle: OwnedFsPath::from(path),
        })
    }

    async fn read_at(&self, path: FsPath<'_>, offset: u64, max_bytes: usize) -> FsResult<Bytes> {
        let state = self.inner.state.lock();
        let (_, inode) = state.inode(path)?;
        inode.kind.require_regular()?;
        let InodeContents::File(file) = &inode.contents else {
            unreachable!("every regular file carries PagedFile contents");
        };
        if offset >= file.pages.len() || max_bytes == 0 {
            return Ok(Bytes::new());
        }
        let available = usize::try_from(file.pages.len() - offset).unwrap_or(usize::MAX);
        let count = max_bytes.min(available);
        let mut out = BytesMut::zeroed(count);
        let copied = file.pages.read(offset, &mut out);
        out.truncate(copied);
        Ok(out.freeze())
    }

    fn supports_sync_read_into(&self) -> bool {
        true
    }

    fn try_read_into_sync(
        &self,
        path: FsPath<'_>,
        offset: u64,
        dst: &mut [u8],
    ) -> Option<FsResult<usize>> {
        Some(self.read_into_sync(path, offset, dst))
    }

    fn prepare_write<'a>(
        &'a self,
        path: FsPath<'a>,
        position: WritePosition,
        len: usize,
        now: u64,
        payer: &'a crate::StoragePayer,
    ) -> impl Future<Output = FsResult<MemoryWrite>> + Send + 'a {
        core::future::ready(MemoryWrite::prepare(self, path, position, len, now, payer))
    }

    async fn set_size(
        &self,
        path: FsPath<'_>,
        size: u64,
        now: u64,
        _payer: &crate::StoragePayer,
    ) -> FsResult<()> {
        let (detached, node_id, parent_id) = {
            let mut state = self.inner.state.lock();
            let detached = state.set_file_len(path, size, now)?;
            let number = state.inode_of(path)?;
            let parent_id = path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            (detached, NodeId::new(self.device, number), parent_id)
        };
        drop(detached);
        let parent = parent_id.and_then(|pid| path.split_last().map(|(_, n)| (pid, n)));
        self.inner.watch.notify_modify(parent, node_id);
        Ok(())
    }

    async fn set_times(
        &self,
        path: FsPath<'_>,
        access_nanos: Option<u64>,
        modified_nanos: Option<u64>,
        now: u64,
        _payer: &crate::StoragePayer,
    ) -> FsResult<()> {
        let (node_id, is_dir, parent_id, changed) = {
            let mut state = self.inner.state.lock();
            let number = state.inode_of(path)?;
            let parent_id = path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            let inode = state
                .inodes
                .get_mut(&number)
                .expect("inode looked up under lock");
            if let Some(access_nanos) = access_nanos {
                inode.access_nanos = access_nanos;
            }
            if let Some(modified_nanos) = modified_nanos {
                inode.modified_nanos = modified_nanos;
            }
            let changed = access_nanos.is_some() || modified_nanos.is_some();
            if changed {
                inode.status_nanos = now;
            }
            (
                NodeId::new(self.device, number),
                inode.kind == NodeKind::Directory,
                parent_id,
                changed,
            )
        };
        if changed {
            let parent = parent_id.and_then(|pid| path.split_last().map(|(_, n)| (pid, n)));
            self.inner.watch.notify_attrib(parent, node_id, is_dir);
        }
        Ok(())
    }

    async fn open_dir(&self, path: FsPath<'_>) -> FsResult<MemoryDir> {
        let state = self.inner.state.lock();
        if state.inode(path)?.1.kind != NodeKind::Directory {
            return Err(FsError::NotDirectory);
        }
        Ok(MemoryDir {
            fs: self.clone(),
            path: OwnedFsPath::from(path),
        })
    }

    async fn create_directory(
        &self,
        path: FsPath<'_>,
        now: u64,
        _payer: &crate::StoragePayer,
    ) -> FsResult<()> {
        let parent_id = {
            let mut state = self.inner.state.lock();
            state.require_new_name(path)?;
            let unix = state.inherited_unix(path, NodeKind::Directory)?;
            state.insert(
                path,
                NodeKind::Directory,
                unix,
                DeviceNumber::default(),
                InodeContents::Empty,
                now,
            )?;
            path.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            })
        };
        if let (Some(pid), Some((_, name))) = (parent_id, path.split_last()) {
            self.inner.watch.notify_create(pid, name, true);
        }
        Ok(())
    }

    async fn remove_directory(
        &self,
        path: FsPath<'_>,
        now: u64,
        _payer: &crate::StoragePayer,
    ) -> FsResult<()> {
        let _ = self.remove(path, true, false, now)?;
        Ok(())
    }

    async fn unlink(
        &self,
        path: FsPath<'_>,
        now: u64,
        _payer: &crate::StoragePayer,
    ) -> FsResult<()> {
        let _ = self.remove(path, false, false, now)?;
        Ok(())
    }

    async fn rename(
        &self,
        source: FsPath<'_>,
        destination: FsPath<'_>,
        mode: RenameMode,
        now: u64,
        _payer: &crate::StoragePayer,
    ) -> FsResult<()> {
        self.rename_over(source, destination, mode, now, false)
    }

    async fn link(
        &self,
        existing: FsPath<'_>,
        link: FsPath<'_>,
        now: u64,
        _payer: &crate::StoragePayer,
    ) -> FsResult<()> {
        let (target_id, dest_parent_id) = {
            let mut state = self.inner.state.lock();
            let (number, next_links) = {
                let (number, inode) = state.inode(existing)?;
                if inode.kind == NodeKind::Directory {
                    return Err(FsError::NotPermitted);
                }
                let next_links = inode.link_count.checked_add(1).ok_or(FsError::Overflow)?;
                (number, next_links)
            };
            state.require_new_name(link)?;
            let replaced_whiteout = if state.whiteouts.contains(link.as_str()) {
                path_entry_bytes(link.as_str())
            } else {
                0
            };
            state.adjust_metadata(replaced_whiteout, path_entry_bytes(link.as_str()))?;
            state.names.insert(link.as_str().to_string(), number);
            state.take_whiteout_unaccounted(link, number);
            let dest_parent_id = link.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            });
            let inode = state
                .inodes
                .get_mut(&number)
                .expect("every name refers to a live inode");
            inode.link_count = next_links;
            inode.status_nanos = now;
            (NodeId::new(self.device, number), dest_parent_id)
        };
        if let (Some(pid), Some((_, name))) = (dest_parent_id, link.split_last()) {
            self.inner.watch.notify_create(pid, name, false);
        }
        self.inner.watch.notify_attrib(None, target_id, false);
        Ok(())
    }

    async fn symlink(
        &self,
        target: &str,
        link: FsPath<'_>,
        now: u64,
        _payer: &crate::StoragePayer,
    ) -> FsResult<()> {
        let parent_id = {
            let mut state = self.inner.state.lock();
            state.require_new_name(link)?;
            let unix = state.inherited_unix(link, NodeKind::Symlink)?;
            state.insert(
                link,
                NodeKind::Symlink,
                unix,
                DeviceNumber::default(),
                InodeContents::Symlink(Bytes::copy_from_slice(target.as_bytes())),
                now,
            )?;
            link.split_last().and_then(|(p, _)| {
                state
                    .inode_of(p)
                    .ok()
                    .map(|ino| NodeId::new(self.device, ino))
            })
        };
        if let (Some(pid), Some((_, name))) = (parent_id, link.split_last()) {
            self.inner.watch.notify_create(pid, name, false);
        }
        Ok(())
    }

    async fn read_link(&self, path: FsPath<'_>) -> FsResult<String> {
        let state = self.inner.state.lock();
        let (_, inode) = state.inode(path)?;
        let InodeContents::Symlink(target) = &inode.contents else {
            return Err(FsError::Invalid);
        };
        core::str::from_utf8(target)
            .map(String::from)
            .map_err(|_| FsError::IllegalByteSequence)
    }

    async fn sync(&self, path: FsPath<'_>) -> FsResult<()> {
        // Every byte lives here and nowhere else: there is no later stage a
        // sync could push it to.
        self.inner.state.lock().inode_of(path).map(drop)
    }

    async fn sync_data(&self, path: FsPath<'_>) -> FsResult<()> {
        self.inner.state.lock().inode_of(path).map(drop)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use futures_lite::future::block_on;
    use helios_hal::fs::{
        DeviceId, DirCookie, DirStream, FileSystem, FilledWrite, FsError, FsPath, Landed, NodeKind,
        OpenFlags, PreparedWrite, RenameMode, WritePosition, WriteProgress,
    };

    use super::MemoryFs;
    use crate::vfs::write_bytes;

    fn path(path: &str) -> FsPath<'_> {
        FsPath::new(path).expect("test paths are valid")
    }

    fn tree() -> MemoryFs {
        MemoryFs::new(DeviceId::new(9))
    }

    fn names(fs: &MemoryFs, directory: &str) -> Vec<String> {
        let dir = block_on(fs.open_dir(path(directory))).expect("opens directory");
        block_on(dir.read(DirCookie::START, usize::MAX))
            .expect("directory lists")
            .into_iter()
            .map(|entry| entry.name)
            .collect()
    }

    /// Creates of one path that race on several processors: one wins,
    /// every other is told the name exists, and none panics. Each round
    /// races the four ways a name comes into being.
    #[test]
    fn racing_creates_of_one_path_leave_one_winner() {
        use std::sync::Barrier;
        use std::thread;

        const RACERS: usize = 8;
        const ROUNDS: usize = 200;

        let fs = tree();
        let payer = crate::StoragePayer::for_test();
        block_on(fs.open(path("existing"), OpenFlags::CREATE, 0, &payer)).expect("creates");
        for round in 0..ROUNDS {
            let name = alloc::format!("raced-{round}");
            let barrier = Barrier::new(RACERS);
            let outcomes: Vec<Result<(), FsError>> = thread::scope(|scope| {
                let racers: Vec<_> = (0..RACERS)
                    .map(|racer| {
                        let (fs, name, barrier, payer) = (&fs, &name, &barrier, &payer);
                        scope.spawn(move || {
                            let new = path(name);
                            barrier.wait();
                            block_on(async {
                                match racer % 4 {
                                    0 => fs
                                        .open(
                                            new,
                                            OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
                                            1,
                                            payer,
                                        )
                                        .await
                                        .map(drop),
                                    1 => fs.create_directory(new, 1, payer).await,
                                    2 => fs.symlink("existing", new, 1, payer).await,
                                    _ => fs.link(path("existing"), new, 1, payer).await,
                                }
                            })
                        })
                    })
                    .collect();
                racers
                    .into_iter()
                    .map(|racer| racer.join().expect("no create panics"))
                    .collect()
            });
            let winners = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
            assert_eq!(winners, 1, "round {round}: {outcomes:?}");
            assert!(
                outcomes
                    .iter()
                    .all(|outcome| matches!(outcome, Ok(()) | Err(FsError::Exists))),
                "round {round}: {outcomes:?}"
            );
            block_on(fs.stat(path(&name))).expect("the winner's node is there");
        }
    }

    #[test]
    fn a_write_is_refused_while_staging_and_a_dropped_one_changes_nothing() {
        let fs = tree();
        let payer = crate::StoragePayer::for_test();
        block_on(fs.create_directory(path("d"), 1, &payer)).expect("creates the directory");
        block_on(fs.open(path("f"), OpenFlags::CREATE, 1, &payer)).expect("creates the file");
        block_on(write_bytes(
            &fs,
            path("f"),
            WritePosition::At(0),
            b"kept",
            2,
        ))
        .expect("writes");

        assert!(matches!(
            block_on(fs.prepare_write(path("d"), WritePosition::At(0), 1, 3, &payer)),
            Err(FsError::IsDirectory)
        ));
        assert!(matches!(
            block_on(fs.prepare_write(path("missing"), WritePosition::End, 1, 3, &payer)),
            Err(FsError::NoEntry)
        ));
        // Staged, then dropped at the end of the statement.
        assert_eq!(
            block_on(fs.prepare_write(path("f"), WritePosition::At(0), 4, 3, &payer))
                .expect("stages")
                .staged_len(),
            4
        );

        let read = block_on(fs.read_at(path("f"), 0, 64)).expect("reads");
        assert_eq!(read.as_ref(), b"kept");
        assert_eq!(
            block_on(fs.stat(path("f"))).expect("stats").modified_nanos,
            2
        );
    }

    #[test]
    fn creates_writes_and_reads_back_positionally() {
        let fs = tree();
        let payer = crate::StoragePayer::for_test();
        block_on(fs.open(path("f"), OpenFlags::CREATE, 5, &payer)).expect("creates");
        assert_eq!(
            block_on(write_bytes(&fs, path("f"), WritePosition::At(2), b"cd", 6)),
            Ok(2),
            "writes past the end"
        );
        // The filesystem stages the whole write in one round and hands its
        // own storage to the filler.
        let staged = block_on(fs.prepare_write(path("f"), WritePosition::End, 2, 7, &payer))
            .expect("stages");
        assert_eq!(staged.staged_len(), 2);
        assert!(matches!(
            block_on(
                staged
                    .fill(|at, destination| {
                        assert_eq!((at, &*destination), (0, &[0, 0][..]));
                        destination.copy_from_slice(b"ef");
                    })
                    .submit()
            ),
            Ok(WriteProgress::Done(Landed { offset: 4, len: 2 }))
        ));
        let read = block_on(fs.read_at(path("f"), 0, 64)).expect("reads");
        assert_eq!(read.as_ref(), b"\0\0cdef");
        let stat = block_on(fs.stat(path("f"))).expect("stats");
        assert_eq!((stat.size, stat.modified_nanos), (6, 7));
        block_on(fs.open(path("f"), OpenFlags::TRUNCATE, 8, &payer)).expect("truncates");
        assert_eq!(block_on(fs.stat(path("f"))).expect("stats").size, 0);
    }

    #[test]
    fn a_filled_write_outlives_its_source() {
        let fs = tree();
        let payer = crate::StoragePayer::for_test();
        block_on(fs.open(path("f"), OpenFlags::CREATE, 0, &payer)).expect("creates");
        let source = "文件・ファイル・파일".as_bytes().to_vec();
        let staged = {
            let preparing_fs = fs.clone();
            let preparing_path = String::from("f");
            block_on(preparing_fs.prepare_write(
                path(&preparing_path),
                WritePosition::At(0),
                source.len(),
                1,
                &payer,
            ))
            .expect("stages")
        };
        let filled = staged.fill(|at, destination| {
            destination.copy_from_slice(&source[at..at + destination.len()]);
        });
        let len = source.len();
        drop(source);
        assert!(matches!(
            block_on(filled.submit()),
            Ok(WriteProgress::Done(Landed { offset: 0, len: landed })) if landed == len
        ));
        let bytes = block_on(fs.read_at(path("f"), 0, 128)).expect("reads");
        assert_eq!(bytes.as_ref(), "文件・ファイル・파일".as_bytes());
    }

    #[test]
    fn a_hard_link_shares_the_inode_until_the_last_name_goes() {
        let fs = tree();
        let payer = crate::StoragePayer::for_test();
        block_on(fs.open(path("a"), OpenFlags::CREATE, 0, &payer)).expect("creates");
        block_on(fs.link(path("a"), path("b"), 1, &payer)).expect("links");
        block_on(write_bytes(
            &fs,
            path("b"),
            WritePosition::At(0),
            b"shared",
            2,
        ))
        .expect("writes");
        assert_eq!(
            block_on(fs.read_at(path("a"), 0, 64))
                .expect("reads")
                .as_ref(),
            b"shared"
        );
        let a = block_on(fs.stat(path("a"))).expect("stats");
        assert_eq!(
            (a.link_count, a.id),
            (2, block_on(fs.stat(path("b"))).expect("stats").id)
        );
        block_on(fs.unlink(path("a"), 7_000_000_000, &payer)).expect("unlinks");
        assert_eq!(block_on(fs.stat(path("b"))).expect("stats").link_count, 1);
    }

    #[test]
    fn rename_noreplace_refuses_any_destination_and_exchange_needs_both() {
        let fs = tree();
        let payer = crate::StoragePayer::for_test();
        block_on(fs.create_directory(path("d"), 0, &payer)).expect("creates");
        block_on(fs.open(path("f"), OpenFlags::CREATE, 0, &payer)).expect("creates");
        for (source, destination) in [("d", "f"), ("f", "d"), ("f", "f")] {
            assert_eq!(
                block_on(fs.rename(
                    path(source),
                    path(destination),
                    RenameMode::NoReplace,
                    1,
                    &payer,
                )),
                Err(FsError::Exists),
                "{source} over {destination}"
            );
        }
        assert_eq!(
            block_on(fs.rename(path("none"), path("f"), RenameMode::NoReplace, 1, &payer)),
            Err(FsError::NoEntry)
        );
        block_on(fs.rename(path("f"), path("g"), RenameMode::NoReplace, 1, &payer))
            .expect("renames");
        assert_eq!(names(&fs, ""), ["d", "g"]);
        for (source, destination) in [("g", "none"), ("none", "g"), ("none", "never")] {
            assert_eq!(
                block_on(fs.rename(
                    path(source),
                    path(destination),
                    RenameMode::Exchange,
                    1,
                    &payer,
                )),
                Err(FsError::NoEntry),
                "{source} with {destination}"
            );
        }
    }

    #[test]
    fn rename_exchange_swaps_subtrees_and_refuses_an_ancestor() {
        let fs = tree();
        let payer = crate::StoragePayer::for_test();
        block_on(fs.create_directory(path("a"), 0, &payer)).expect("creates");
        block_on(fs.open(path("a/inner"), OpenFlags::CREATE, 0, &payer)).expect("creates");
        block_on(fs.create_directory(path("b"), 0, &payer)).expect("creates");
        block_on(fs.create_directory(path("b/deeper"), 0, &payer)).expect("creates");
        block_on(fs.open(path("b/deeper/leaf"), OpenFlags::CREATE, 0, &payer)).expect("creates");
        block_on(fs.open(path("file"), OpenFlags::CREATE, 0, &payer)).expect("creates");
        let identity = |name: &str| block_on(fs.stat(path(name))).expect("stats").id;
        let (a, b, file) = (identity("a"), identity("b"), identity("file"));
        assert_eq!(
            block_on(fs.rename(path("a"), path("a/inner"), RenameMode::Exchange, 1, &payer)),
            Err(FsError::Invalid)
        );
        assert_eq!(
            block_on(fs.rename(path("b/deeper"), path("b"), RenameMode::Exchange, 1, &payer)),
            Err(FsError::Invalid)
        );
        block_on(fs.rename(path("a"), path("b"), RenameMode::Exchange, 2, &payer))
            .expect("exchanges");
        assert_eq!((identity("a"), identity("b")), (b, a));
        assert_eq!(names(&fs, "a"), ["deeper"]);
        assert_eq!(names(&fs, "a/deeper"), ["leaf"]);
        assert_eq!(names(&fs, "b"), ["inner"]);
        // A file against a directory, and an object against itself.
        block_on(fs.rename(
            path("file"),
            path("a/deeper"),
            RenameMode::Exchange,
            3,
            &payer,
        ))
        .expect("exchanges");
        assert_eq!(names(&fs, "file"), ["leaf"]);
        assert_eq!(
            block_on(fs.stat(path("a/deeper"))).expect("stats").kind,
            NodeKind::File
        );
        assert_eq!(identity("a/deeper"), file);
        block_on(fs.rename(path("b"), path("b"), RenameMode::Exchange, 4, &payer))
            .expect("a no-op");
        assert_eq!(names(&fs, "b"), ["inner"]);
        assert_eq!(names(&fs, ""), ["a", "b", "file"]);
    }

    #[test]
    fn rename_replace_overwrites_existing_file_and_empty_directory() {
        let fs = tree();
        let payer = crate::StoragePayer::for_test();
        block_on(fs.open(path("a"), OpenFlags::CREATE, 0, &payer)).expect("creates a");
        block_on(write_bytes(&fs, path("a"), WritePosition::At(0), b"new", 1)).expect("writes a");
        block_on(fs.open(path("b"), OpenFlags::CREATE, 0, &payer)).expect("creates b");
        block_on(write_bytes(&fs, path("b"), WritePosition::At(0), b"old", 1)).expect("writes b");
        block_on(fs.create_directory(path("d1"), 0, &payer)).expect("creates d1");
        block_on(fs.create_directory(path("d2"), 0, &payer)).expect("creates d2");
        block_on(fs.open(path("d2/child"), OpenFlags::CREATE, 0, &payer))
            .expect("creates d2/child");
        block_on(fs.create_directory(path("empty"), 0, &payer)).expect("creates empty");

        // File over dir -> IsDirectory; dir over file -> NotDirectory; dir over non-empty -> NotEmpty.
        assert_eq!(
            block_on(fs.rename(path("a"), path("d1"), RenameMode::Replace, 2, &payer)),
            Err(FsError::IsDirectory)
        );
        assert_eq!(
            block_on(fs.rename(path("d1"), path("a"), RenameMode::Replace, 2, &payer)),
            Err(FsError::NotDirectory)
        );
        assert_eq!(
            block_on(fs.rename(path("d1"), path("d2"), RenameMode::Replace, 2, &payer)),
            Err(FsError::NotEmpty)
        );

        // File replaces existing file atomically.
        block_on(fs.rename(path("a"), path("b"), RenameMode::Replace, 3, &payer))
            .expect("replaces file");
        assert_eq!(block_on(fs.stat(path("a"))), Err(FsError::NoEntry));
        assert_eq!(
            block_on(fs.read_at(path("b"), 0, 16))
                .expect("reads replaced b")
                .as_ref(),
            b"new"
        );

        // Directory replaces existing empty directory.
        block_on(fs.rename(path("d2"), path("empty"), RenameMode::Replace, 4, &payer))
            .expect("replaces empty dir");
        assert_eq!(block_on(fs.stat(path("d2"))), Err(FsError::NoEntry));
        assert_eq!(names(&fs, "empty"), ["child"]);
    }

    #[test]
    fn rename_moves_a_subtree_and_refuses_moving_into_itself() {
        let fs = tree();
        let payer = crate::StoragePayer::for_test();
        block_on(fs.create_directory(path("d"), 0, &payer)).expect("creates");
        block_on(fs.open(path("d/f"), OpenFlags::CREATE, 0, &payer)).expect("creates");
        block_on(fs.create_directory(path("dx"), 0, &payer)).expect("creates a prefix sibling");
        // Sorts between `d` and `d/f`.
        block_on(fs.open(path("d.x"), OpenFlags::CREATE, 0, &payer)).expect("creates");
        assert_eq!(
            block_on(fs.rename(path("d"), path("d/inner"), RenameMode::Replace, 1, &payer)),
            Err(FsError::NotPermitted)
        );
        block_on(fs.rename(path("d"), path("e"), RenameMode::Replace, 1, &payer)).expect("renames");
        assert_eq!(names(&fs, ""), ["d.x", "dx", "e"]);
        assert_eq!(names(&fs, "e"), ["f"]);
        assert_eq!(
            block_on(fs.remove_directory(path("e"), 7_000_000_000, &payer)),
            Err(FsError::NotEmpty)
        );
    }

    #[test]
    fn listing_skips_grandchildren_and_resumes() {
        let fs = tree();
        let payer = crate::StoragePayer::for_test();
        for directory in ["a", "a/b", "c"] {
            block_on(fs.create_directory(path(directory), 0, &payer)).expect("creates");
        }
        block_on(fs.symlink("a", path("l"), 0, &payer)).expect("links");
        assert_eq!(names(&fs, ""), ["a", "c", "l"]);
        let dir = block_on(fs.open_dir(FsPath::ROOT)).expect("opens");
        let first = block_on(dir.read(DirCookie::START, 1)).expect("lists");
        let rest = block_on(dir.read(first[0].next, 8)).expect("lists");
        assert_eq!(rest.len(), 2);
        assert_eq!(rest[1].kind, NodeKind::Symlink);
        assert_eq!(block_on(fs.read_link(path("l"))).as_deref(), Ok("a"));
    }

    #[test]
    fn a_node_created_without_an_identity_inherits_from_its_parent() {
        use crate::UnixAttributes;

        let fs = tree();
        let payer = crate::StoragePayer::for_test();
        let directories = [
            ("中文目录", 0o2775, 1000, 100),
            ("日本語のディレクトリ", 0o1777, 0, 0),
            ("한국어디렉터리", 0o4750, 7, 8),
        ];
        for (name, permissions, uid, gid) in directories {
            fs.create_directory_with(
                path(name),
                UnixAttributes {
                    permissions,
                    uid,
                    gid,
                },
                10,
            )
            .expect("creates directory");
            let file = alloc::format!("{name}/ファイル");
            block_on(fs.open(path(&file), OpenFlags::CREATE, 20, &payer)).expect("creates file");
            let child = alloc::format!("{name}/하위");
            block_on(fs.create_directory(path(&child), 20, &payer)).expect("creates subdirectory");
            let link = alloc::format!("{name}/链接");
            block_on(fs.symlink("ファイル", path(&link), 20, &payer)).expect("creates symlink");

            assert_eq!(
                fs.unix_metadata(path(&file)).expect("file").attributes,
                UnixAttributes {
                    permissions: permissions & 0o666,
                    uid,
                    gid,
                },
                "{name}"
            );
            assert_eq!(
                fs.unix_metadata(path(&child)).expect("child").attributes,
                UnixAttributes {
                    permissions: permissions & 0o2777,
                    uid,
                    gid,
                },
                "{name}"
            );
            assert_eq!(
                fs.unix_metadata(path(&link)).expect("link").attributes,
                UnixAttributes {
                    permissions: 0o777,
                    uid,
                    gid,
                },
                "{name}"
            );
        }
    }

    #[test]
    fn stores_unix_authority_device_nodes_and_xattrs_as_linux_does() {
        use bytes::Bytes;
        use helios_btrfs::DeviceNumber;
        use helios_btrfs::write::Special;

        use super::XattrSetMode;
        use crate::UnixAttributes;

        let fs = tree();
        let owner = |permissions| UnixAttributes {
            permissions,
            uid: 1000,
            gid: 100,
        };
        assert_eq!(
            fs.create_file_with(path("bad"), owner(0o100_644), 1)
                .map(drop),
            Err(FsError::Invalid)
        );
        fs.create_file_with(path("suid"), owner(0o4755), 1)
            .expect("creates setuid file");
        fs.create_directory_with(path("sgid"), owner(0o3775), 1)
            .expect("creates setgid sticky directory");
        fs.symlink_with("suid", path("link"), owner(0o777), 1)
            .expect("creates symlink");

        let null = DeviceNumber::new(1, 3).unwrap();
        let wide = DeviceNumber::new(259, 0x1_2345).unwrap();
        for (name, special, kind, expected_rdev, open_err) in [
            (
                "chr",
                Special::CharDevice(null),
                NodeKind::CharacterDevice,
                null,
                FsError::NotPermitted,
            ),
            (
                "blk",
                Special::BlockDevice(wide),
                NodeKind::BlockDevice,
                wide,
                FsError::NotPermitted,
            ),
            (
                "fifo",
                Special::Fifo,
                NodeKind::Fifo,
                DeviceNumber::default(),
                FsError::Unsupported,
            ),
            (
                "sock",
                Special::Socket,
                NodeKind::Socket,
                DeviceNumber::default(),
                FsError::Unsupported,
            ),
        ] {
            fs.create_special(path(name), special, owner(0o6640), 2)
                .expect("creates special");
            let meta = fs.unix_metadata(path(name)).expect("special metadata");
            assert_eq!(meta.kind, kind, "{name}");
            assert_eq!(meta.rdev, expected_rdev, "{name}");
            assert_eq!(meta.attributes, owner(0o6640), "{name}");
            assert_eq!(
                block_on(fs.open(
                    path(name),
                    OpenFlags::empty(),
                    3,
                    &crate::StoragePayer::for_test(),
                ))
                .map(drop),
                Err(open_err),
                "{name}"
            );
        }

        // Extended attributes across every handler Linux's tmpfs keeps, with
        // no policy refusal of `security.*`, `trusted.*` or POSIX ACLs.
        for (attr, value) in [
            ("user.comment", &b"hello"[..]),
            ("security.capability", &[1, 0, 0, 2][..]),
            ("trusted.overlay.opaque", b"y"),
            ("system.posix_acl_access", &[2, 0, 0, 0][..]),
        ] {
            fs.set_xattr(
                path("suid"),
                attr,
                Bytes::copy_from_slice(value),
                XattrSetMode::Create,
                4,
            )
            .expect(attr);
            assert_eq!(
                fs.set_xattr(
                    path("suid"),
                    attr,
                    Bytes::from_static(b"dup"),
                    XattrSetMode::Create,
                    5,
                ),
                Err(FsError::Exists)
            );
        }
        fs.set_xattr(
            path("sgid"),
            "system.posix_acl_default",
            Bytes::from_static(&[2, 0, 0, 0]),
            XattrSetMode::Any,
            4,
        )
        .expect("default ACL on directory");
        assert_eq!(
            fs.set_xattr(
                path("suid"),
                "system.posix_acl_default",
                Bytes::from_static(&[2, 0, 0, 0]),
                XattrSetMode::Any,
                4,
            ),
            Err(FsError::NotPermitted)
        );
        // `user.*` applies to regular files, directories and sockets
        // (`xattr_permission` in `fs/xattr.c`), and is refused with `EPERM`
        // for `MAY_WRITE` and `ENODATA` for `MAY_READ` on other kinds;
        // `security.*` and `trusted.*` are kept on every kind.
        fs.set_xattr(
            path("sock"),
            "user.varlink",
            Bytes::from_static(b"1"),
            XattrSetMode::Create,
            4,
        )
        .expect("user xattr on socket");
        assert_eq!(
            fs.xattr(path("sock"), "user.varlink").unwrap().as_deref(),
            Some(&b"1"[..])
        );
        assert_eq!(
            fs.set_xattr(
                path("chr"),
                "user.label",
                Bytes::from_static(b"no"),
                XattrSetMode::Any,
                4,
            ),
            Err(FsError::NotPermitted)
        );
        assert_eq!(fs.xattr(path("chr"), "user.label").unwrap(), None);
        assert_eq!(fs.xattr(path("chr"), "user.").unwrap(), None);
        assert_eq!(
            fs.remove_xattr(path("chr"), "user.label", 4),
            Err(FsError::NotPermitted)
        );
        for bare in ["user.", "security.", "trusted."] {
            assert_eq!(
                fs.xattr(path("suid"), bare),
                Err(FsError::Invalid),
                "{bare}"
            );
        }
        fs.set_xattr(
            path("chr"),
            "security.selinux",
            Bytes::from_static(b"system_u:object_r:null_device_t:s0"),
            XattrSetMode::Any,
            4,
        )
        .expect("security xattr on device node");
        fs.set_xattr(
            path("link"),
            "trusted.tag",
            Bytes::from_static(b"kept"),
            XattrSetMode::Any,
            4,
        )
        .expect("trusted xattr on symlink");
        assert_eq!(
            fs.set_xattr(
                path("suid"),
                "",
                Bytes::from_static(b"no"),
                XattrSetMode::Any,
                4,
            ),
            Err(FsError::Unsupported)
        );
        let overlong = alloc::format!("user.{}", "x".repeat(256));
        assert_eq!(
            fs.set_xattr(
                path("suid"),
                &overlong,
                Bytes::from_static(b"no"),
                XattrSetMode::Any,
                4,
            ),
            Err(FsError::NameTooLong)
        );
        assert_eq!(
            fs.set_xattr(
                path("suid"),
                "other.ns",
                Bytes::from_static(b"no"),
                XattrSetMode::Any,
                4,
            ),
            Err(FsError::Unsupported)
        );
        assert_eq!(
            fs.set_xattr(
                path("suid"),
                "user.missing",
                Bytes::from_static(b"no"),
                XattrSetMode::Replace,
                4,
            ),
            Err(FsError::NoEntry)
        );
        assert_eq!(
            fs.list_xattrs(path("suid")).unwrap(),
            [
                "security.capability",
                "system.posix_acl_access",
                "trusted.overlay.opaque",
                "user.comment",
            ]
        );

        // Unrelated writes, hard links and renames preserve stored metadata.
        block_on(write_bytes(
            &fs,
            path("suid"),
            WritePosition::At(0),
            b"#!/bin/sh\n",
            6,
        ))
        .expect("writes");
        let payer = crate::StoragePayer::for_test();
        block_on(fs.link(path("suid"), path("suid-hard"), 7, &payer)).expect("links");
        block_on(fs.rename(
            path("chr"),
            path("chr-moved"),
            RenameMode::Replace,
            8,
            &payer,
        ))
        .expect("renames device node");
        assert_eq!(
            fs.unix_metadata(path("suid-hard")).unwrap().attributes,
            owner(0o4755)
        );
        assert_eq!(fs.unix_metadata(path("chr-moved")).unwrap().rdev, null);
        assert_eq!(
            fs.xattr(path("suid-hard"), "trusted.overlay.opaque")
                .unwrap()
                .as_deref(),
            Some(&b"y"[..])
        );

        // chmod stores every bit of 07777; chown on a non-directory drops
        // set-id bits and `security.capability`, while a directory keeps them.
        fs.set_permissions(path("suid"), 0o6755, 9).expect("chmod");
        assert_eq!(
            fs.unix_metadata(path("suid")).unwrap().attributes,
            owner(0o6755)
        );
        fs.set_owner(path("suid"), Some(0), Some(0), 10)
            .expect("chown file");
        assert_eq!(
            fs.unix_metadata(path("suid")).unwrap().attributes,
            UnixAttributes {
                permissions: 0o755,
                uid: 0,
                gid: 0,
            }
        );
        assert_eq!(fs.xattr(path("suid"), "security.capability").unwrap(), None);
        assert!(fs.remove_xattr(path("suid"), "user.comment", 11).unwrap());
        assert!(!fs.remove_xattr(path("suid"), "user.comment", 12).unwrap());

        fs.set_owner(path("sgid"), Some(0), Some(200), 13)
            .expect("chown directory");
        assert_eq!(
            fs.unix_metadata(path("sgid")).unwrap().attributes,
            UnixAttributes {
                permissions: 0o3775,
                uid: 0,
                gid: 200,
            }
        );
    }

    pub(in crate::vfs) fn isolated_user_pool(
        frames: usize,
    ) -> &'static crate::memory::UserMemoryPool {
        let bytes = frames * helios_hal::pmm::PhysFrame::SIZE;
        let backing: &'static mut [u8] =
            alloc::vec![0u8; bytes + helios_hal::pmm::PhysFrame::SIZE].leak();
        let raw = backing.as_mut_ptr() as usize;
        let aligned =
            (raw + helios_hal::pmm::PhysFrame::SIZE - 1) & !(helios_hal::pmm::PhysFrame::SIZE - 1);
        alloc::boxed::Box::leak(alloc::boxed::Box::new(
            crate::memory::UserMemoryPool::single_node(1, &[(aligned, aligned + bytes)]),
        ))
    }

    #[test]
    fn sparse_truncate_commits_no_frames_and_budget_bounds_writes() {
        let page = helios_hal::pmm::PhysFrame::SIZE as u64;
        // 64-frame pool, 4-frame machine budget across two trees sharing it.
        let pool = isolated_user_pool(64);
        let baseline = pool.stats().allocated_bytes as u64;
        let budget = super::MemoryStorageBudget::with_limit(pool, 4 * page);
        let first = MemoryFs::with_budget(DeviceId::new(10), budget.clone());
        let second = MemoryFs::with_budget(DeviceId::new(11), budget.clone());

        let registry = crate::InstanceRegistry::new();
        let creator = registry.register("creator-中文-日本語-한국어", 0);
        let writer = registry.register("writer", 0);
        let creator_payer = creator.storage_payer();
        let writer_payer = writer.storage_payer();

        block_on(first.open(path("sparse"), OpenFlags::CREATE, 1, &creator_payer))
            .expect("create sparse file");
        let sparse_meta = budget.used_bytes();
        assert!(sparse_meta > 0, "inode metadata is charged to budget");
        // Extending far past both budget and pool commits zero frames.
        let huge = 16 * 1024 * 1024_u64;
        block_on(first.set_size(path("sparse"), huge, 2, &creator_payer))
            .expect("sparse set_size succeeds");
        assert_eq!(block_on(first.stat(path("sparse"))).unwrap().size, huge);
        assert_eq!(budget.used_bytes(), sparse_meta);
        assert_eq!(creator.storage_bytes(), 0);
        assert_eq!(creator.memory_bytes(), 0);
        assert_eq!(pool.stats().allocated_bytes as u64, baseline);
        assert_eq!(
            block_on(first.read_at(path("sparse"), huge - 16, 16)).unwrap(),
            &[0u8; 16][..]
        );

        // Writing 2 data pages (plus 1 index node = 3 frames) fits inside the
        // 4-frame budget; another instance writing into creator's file charges
        // creator's StorageShare and never counts against creator.memory_bytes().
        let two_pages = alloc::vec![0x5a_u8; 2 * page as usize];
        block_on(helios_hal::fs::write_with(
            &first,
            path("sparse"),
            WritePosition::At(0),
            two_pages.len(),
            3,
            &writer_payer,
            |offset, dst| dst.copy_from_slice(&two_pages[offset..offset + dst.len()]),
        ))
        .expect("write within budget succeeds");
        assert_eq!(budget.used_bytes(), sparse_meta + 3 * page);
        assert_eq!(creator.storage_bytes(), 3 * page);
        assert_eq!(writer.storage_bytes(), 0);
        assert_eq!(creator.memory_bytes(), 0);
        assert_eq!(pool.stats().allocated_bytes as u64, baseline + 3 * page);

        // Writing 2 more pages into a second tree sharing the same budget
        // exceeds the 4-frame cap and returns FsError::NoSpace without
        // leaking budget or frames.
        block_on(second.open(path("other"), OpenFlags::CREATE, 4, &writer_payer))
            .expect("create second file");
        let both_meta = budget.used_bytes() - 3 * page;
        assert!(both_meta > sparse_meta);
        assert_eq!(
            block_on(helios_hal::fs::write_with(
                &second,
                path("other"),
                WritePosition::At(0),
                two_pages.len(),
                5,
                &writer_payer,
                |offset, dst| dst.copy_from_slice(&two_pages[offset..offset + dst.len()]),
            )),
            Err(FsError::NoSpace)
        );
        assert_eq!(budget.used_bytes(), both_meta + 3 * page);
        assert_eq!(writer.storage_bytes(), 0);
        assert_eq!(pool.stats().allocated_bytes as u64, baseline + 3 * page);

        // Hard-linking keeps frames charged until the last name is unlinked.
        block_on(first.link(path("sparse"), path("alias"), 6, &creator_payer)).expect("hard link");
        block_on(first.unlink(path("sparse"), 7, &creator_payer)).expect("unlink original");
        let after_rename_meta = budget.used_bytes() - 3 * page;
        assert_eq!(creator.storage_bytes(), 3 * page);

        // Truncating down to 1 page releases both the dropped page and the
        // collapsed index root back to the pool and budget.
        block_on(first.set_size(path("alias"), page, 8, &creator_payer)).expect("truncate down");
        assert_eq!(budget.used_bytes(), after_rename_meta + page);
        assert_eq!(creator.storage_bytes(), page);
        assert_eq!(pool.stats().allocated_bytes as u64, baseline + page);

        // Unlinking the last name and dropping the second tree return every byte.
        block_on(first.unlink(path("alias"), 9, &creator_payer)).expect("unlink last link");
        drop(second);
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(creator.storage_bytes(), 0);
        assert_eq!(pool.stats().allocated_bytes as u64, baseline);
    }

    #[test]
    fn pool_exhaustion_returns_out_of_memory_and_live_setting_gates_writes() {
        let page = helios_hal::pmm::PhysFrame::SIZE as u64;
        // Drain a 64-frame pool down to 2 free frames, with live settings
        // initially allowing 1 frame, then raised to 8 frames (above free
        // pool capacity).
        let pool = isolated_user_pool(64);
        let free_frames = (pool.stats().total_bytes - pool.stats().allocated_bytes) / page as usize;
        let _drain = crate::memory::FrameReservation::take(pool, (free_frames - 2) as u64)
            .expect("drain leaves 2 free frames");
        let drained_allocated = pool.stats().allocated_bytes as u64;

        let settings =
            triomphe::Arc::new(crossbeam_utils::CachePadded::new(crate::Settings::default()));
        let mut authority = crate::ProcessAuthority::empty();
        authority.grant_settings_rights(crate::SettingsAuthorityRights::WRITE);
        let proof = authority.derive_write_settings_cap().expect("write cap");
        settings.set::<super::MemoryStorageSetting>(&proof, page);

        let budget = super::MemoryStorageBudget::new(pool, settings.clone());
        let fs = MemoryFs::with_budget(DeviceId::new(12), budget.clone());
        let registry = crate::InstanceRegistry::new();
        let owner = registry.register("live-setting", 0);
        let payer = owner.storage_payer();

        block_on(fs.open(path("data"), OpenFlags::CREATE, 1, &payer)).expect("create");
        let data_meta = budget.used_bytes();
        assert!(data_meta > 0);
        let two_pages = alloc::vec![0xaa_u8; 2 * page as usize];
        // Refused by the 1-frame setting cap -> NoSpace.
        assert_eq!(
            block_on(helios_hal::fs::write_with(
                &fs,
                path("data"),
                WritePosition::At(0),
                two_pages.len(),
                2,
                &payer,
                |offset, dst| dst.copy_from_slice(&two_pages[offset..offset + dst.len()]),
            )),
            Err(FsError::NoSpace)
        );
        assert_eq!(budget.used_bytes(), data_meta);

        // Raising fs.memory-storage above the 2 free frames means a 2-page
        // write (which needs 3 frames: 2 data + 1 index) passes the setting
        // check and hits user-pool exhaustion -> OutOfMemory, leaving budget
        // and pool untouched.
        settings.set::<super::MemoryStorageSetting>(&proof, 8 * page);
        assert_eq!(
            block_on(helios_hal::fs::write_with(
                &fs,
                path("data"),
                WritePosition::At(0),
                two_pages.len(),
                3,
                &payer,
                |offset, dst| dst.copy_from_slice(&two_pages[offset..offset + dst.len()]),
            )),
            Err(FsError::OutOfMemory)
        );
        assert_eq!(budget.used_bytes(), data_meta);
        assert_eq!(owner.storage_bytes(), 0);
        assert_eq!(pool.stats().allocated_bytes as u64, drained_allocated);

        // A 1-page write fits in the 2 free frames and drops cleanly with the tree.
        let one_page = alloc::vec![0xbb_u8; page as usize];
        block_on(helios_hal::fs::write_with(
            &fs,
            path("data"),
            WritePosition::At(0),
            one_page.len(),
            4,
            &payer,
            |offset, dst| dst.copy_from_slice(&one_page[offset..offset + dst.len()]),
        ))
        .expect("1-page write succeeds");
        assert_eq!(budget.used_bytes(), data_meta + page);
        assert_eq!(owner.storage_bytes(), page);
        drop(fs);
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(owner.storage_bytes(), 0);
        assert_eq!(pool.stats().allocated_bytes as u64, drained_allocated);
    }

    #[test]
    fn metadata_symlinks_xattrs_and_whiteouts_respect_budget_and_refund_cleanly() {
        let pool = isolated_user_pool(64);
        let budget = super::MemoryStorageBudget::with_limit(pool, 2048);
        let fs = MemoryFs::with_budget(DeviceId::new(13), budget.clone());
        let payer = crate::StoragePayer::for_test();

        // 1. Empty files exhaust the tight budget instead of growing kernel heap unboundedly.
        let mut created = 0usize;
        for i in 0..64 {
            let name = alloc::format!("empty-{i}");
            match block_on(fs.open(path(&name), OpenFlags::CREATE, 1, &payer)) {
                Ok(_) => created += 1,
                Err(FsError::NoSpace) => break,
                Err(other) => panic!("unexpected error creating empty file: {other:?}"),
            }
        }
        assert!(
            created > 0 && created < 64,
            "budget capped empty files at {created}"
        );
        assert!(budget.used_bytes() <= 2048);
        for i in 0..created {
            let name = alloc::format!("empty-{i}");
            block_on(fs.unlink(path(&name), 2, &payer)).expect("unlink");
        }
        assert_eq!(
            budget.used_bytes(),
            0,
            "unlinking refunds all inode/name bytes"
        );

        // 2. Symlink targets (including CJK bytes) are charged and refunded.
        let target = "中文・日本語・한국어-".repeat(20);
        let mut links = 0usize;
        for i in 0..32 {
            let name = alloc::format!("sym-{i}");
            match block_on(fs.symlink(&target, path(&name), 3, &payer)) {
                Ok(()) => links += 1,
                Err(FsError::NoSpace) => break,
                Err(other) => panic!("unexpected error creating symlink: {other:?}"),
            }
        }
        assert!(links > 0 && links < 32, "budget capped symlinks at {links}");
        for i in 0..links {
            let name = alloc::format!("sym-{i}");
            block_on(fs.unlink(path(&name), 4, &payer)).expect("unlink symlink");
        }
        assert_eq!(
            budget.used_bytes(),
            0,
            "unlinking symlinks refunds target bytes"
        );

        // 3. Extended attributes are charged on set and refunded on remove/drop.
        block_on(fs.open(path("attrs"), OpenFlags::CREATE, 5, &payer)).expect("create attrs");
        let val = bytes::Bytes::from(alloc::vec![b'x'; 400]);
        let mut xattrs = 0usize;
        for i in 0..16 {
            let key = alloc::format!("user.k{i}");
            match fs.set_xattr(
                path("attrs"),
                &key,
                val.clone(),
                super::XattrSetMode::Create,
                6,
            ) {
                Ok(()) => xattrs += 1,
                Err(FsError::NoSpace) => break,
                Err(other) => panic!("unexpected xattr error: {other:?}"),
            }
        }
        assert!(
            xattrs > 0 && xattrs < 16,
            "budget capped xattrs at {xattrs}"
        );
        for i in 0..xattrs {
            let key = alloc::format!("user.k{i}");
            assert!(
                fs.remove_xattr(path("attrs"), &key, 7)
                    .expect("remove xattr")
            );
        }
        let after_xattr_remove = budget.used_bytes();
        assert!(after_xattr_remove > 0);
        drop(fs);
        assert_eq!(
            budget.used_bytes(),
            0,
            "dropping MemoryFs refunds remaining metadata"
        );
    }
}
