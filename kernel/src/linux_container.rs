//! Linux containers: the Linux system a native process sees, bounded by the
//! [`ProcessAuthority`] it was created with (AGENTS.md §3.8).
//!
//! Every native Linux process runs inside a [`LinuxContainer`], and any thread
//! or child process it creates stays inside the same container:
//!
//! - **Authority ceiling.** The container holds the attenuated
//!   [`ProcessAuthority`] derived from its creator. Linux's own permission
//!   model (UIDs, GIDs, capabilities, file modes, setuid) only narrows within
//!   that ceiling and never widens it: `uid 0` holds no more than its
//!   container was granted.
//! - **Isolated filesystem.** Each container has its own root and explicit
//!   mounts (`MountSharing::Private` or `MountSharing::Shared`). Paths resolve
//!   strictly within the container's mount table and never escape into the
//!   creator's namespace or another container's mounts. A private mount is
//!   exclusively claimed for the container's lifetime; a shared mount presents
//!   every node owned by the container's [`SharedOwner`] with modes derived
//!   from the mount's rights and `NO_SUID | NO_DEV` flags.
//! - **Isolated PID namespace.** Each container owns a [`PidNamespace`] whose
//!   process IDs start at 1 and whose `sysinfo().procs` counts only live
//!   processes inside that container.
//! - **Isolated UTS names.** Each container owns its own hostname and domain
//!   name (`uname`, `sethostname`, `setdomainname`).
//!
//! # Concurrency contract
//!
//! - `id`, `authority`, `filesystem`, `shared_owner` and `default_credentials`
//!   are immutable after creation and read lock-free across processors.
//! - `uts` is guarded by a short synchronous `spin::Mutex`, never held across
//!   an `.await`.
//! - `pids` and `futex` synchronize internally with short synchronous locks
//!   never held across an `.await`.

#![cfg_attr(not(test), forbid(unsafe_code))]

extern crate alloc;

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use bytes::Bytes;
use core::num::{NonZeroU32, NonZeroU64};
use core::sync::atomic::{AtomicBool, Ordering};

use helios_btrfs::DeviceNumber;
use helios_btrfs::write::{Attributes as BtrfsAttributes, Special};
use helios_hal::fs::{
    DeviceId, DirCookie, DirEntry, DirStream, FileSystem, FileSystemRights, FsError, FsPath,
    FsResult, Landed, Metadata, NodeKind, OpenFlags, RenameMode, WritePosition, write_with,
};
use helios_hal::native::NativeError;
use helios_hal::pmm::PhysFrame;
use helios_linux::syscall::shm::{EEXIST, ENOENT, ENOSPC};
use helios_linux::syscall::{
    AccessCheck, CAP_FSETID, CAP_FULL_SET, CAP_IPC_LOCK, CAP_NET_ADMIN, CAP_NET_BIND_SERVICE,
    CAP_NET_RAW, CAP_SYS_ADMIN, CAP_SYS_TIME, Credentials, FileStat, FsOpError, IPC_CREAT,
    IPC_EXCL, IPC_PRIVATE, MFD_ALLOW_SEALING, MFD_NOEXEC_SEAL, OpenRequest, PidNamespace, SHM_DEST,
    SHM_LOCKED, SHMMAX, SHMMIN, SHMMNI, ShmPerm, ShmStat, ShmUsageInfo, TimeUpdate, UserNamespace,
    UtsField, XattrSetMode as LinuxXattrSetMode, check_ipc_owner_or_admin, check_ipc_perms,
    permissions,
};
use helios_unix::{
    CHAR_MAJOR_DRM, CHAR_MAJOR_MEM, CHAR_MAJOR_TTY, CHAR_MAJOR_UNIX98_PTY_SLAVE,
    CHAR_MINOR_DRM_RENDER_BASE, F_SEAL_EXEC, F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_SEAL,
    F_SEAL_SHRINK, F_SEAL_WRITE, FifoReadWrite, FifoReader, FifoWriter, FutexTable, MemfdHandle,
    MemfdWritableMapHold, NsFd, PseudoDevice, PseudoDeviceKind, PtyError, PtyMaster, PtySlave,
};

const CHAR_MINOR_NULL: u32 = 3;
const CHAR_MINOR_ZERO: u32 = 5;
const CHAR_MINOR_FULL: u32 = 7;
const CHAR_MINOR_RANDOM: u32 = 8;
const CHAR_MINOR_URANDOM: u32 = 9;
const CHAR_MINOR_TTY: u32 = 0;
const CHAR_MINOR_CONSOLE: u32 = 1;
const CHAR_MINOR_PTMX: u32 = 2;
use thiserror::Error;
use triomphe::Arc as TriompheArc;

use crate::linux_namespace::{
    ContainerNamespaceRoot, LinuxNamespaceSet, MountPropagation, refresh_proc_mounts,
};
use crate::vfs::{
    DevFs, FifoKey, FifoRegistry, FileContents, Follow, FsWatchHub, FsWatchService, HeldPath,
    MAX_MOUNTS, MAX_SYMLINK_DEPTH, MemoryFs, MemoryStorageBudget, MountFlags, MountGrant,
    MountHold, MountSharing, MountedFs, Namespace, OverlayFs, PinnedLower, PrivateMountClaim,
    PrivateMountClaimError, ProcCaller, ProcFs, ProcMountEntry, ProcRegistry, PtyRegistry,
    SharedOwner, SharedUts, Storage, SysFs, UnixAttributes, UnixFsError, XattrSetMode,
    join_fs_path, within_directory,
};
use crate::{
    AuthorityDomain, ClockAuthorityRights, DirectoryAuthorityRights, DirectoryPreopen,
    NetworkAuthorityRights, ObjectIdentity, ProcessAuthority, ProcessAuthorityError,
};

fn authority_cap_ceiling_for(authority: &ProcessAuthority) -> u64 {
    let mut mask = CAP_FULL_SET;
    if !authority
        .clock_rights()
        .contains(ClockAuthorityRights::SET_WALL_CLOCK)
    {
        mask &= !(1u64 << CAP_SYS_TIME);
    }
    if !authority
        .network_rights()
        .contains(NetworkAuthorityRights::PRIVILEGED_BIND)
    {
        mask &= !(1u64 << CAP_NET_BIND_SERVICE);
    }
    if !authority
        .network_rights()
        .contains(NetworkAuthorityRights::ADMIN)
    {
        mask &= !((1u64 << CAP_NET_ADMIN) | (1u64 << CAP_NET_RAW));
    }
    mask
}

fn unix_to_op(error: UnixFsError) -> FsOpError {
    match error {
        UnixFsError::Fs(error) => FsOpError::Fs(error),
        UnixFsError::PermissionDenied => FsOpError::PermissionDenied,
        UnixFsError::NoData => FsOpError::NoData,
        UnixFsError::Range => FsOpError::Range,
        UnixFsError::ArgTooBig => FsOpError::ArgTooBig,
    }
}

/// Masks a non-directory creation mode to `S_IALLUGO` (`0o7777`) and clears
/// `S_ISGID` when the new inode inherits a group the caller neither belongs to
/// nor overrides with `CAP_FSETID` (`fs/inode.c` `inode_init_owner`, Linux
/// v6.12).
fn sanitize_create_mode(
    mode: u32,
    parent: Option<permissions::InodeMeta>,
    creds: &Credentials,
) -> u32 {
    let mut perm = mode & permissions::S_IALLUGO;
    if let Some(parent) = parent
        && (parent.mode & permissions::S_ISGID) != 0
        && (perm & (permissions::S_ISGID | permissions::S_IXGRP))
            == (permissions::S_ISGID | permissions::S_IXGRP)
        && !creds.in_group(parent.gid)
        && !creds.capabilities.has_effective(CAP_FSETID)
    {
        perm &= !permissions::S_ISGID;
    }
    perm
}

fn resolve_time_update(update: TimeUpdate, now: u64) -> Option<u64> {
    match update {
        TimeUpdate::Omit => None,
        TimeUpdate::Now => Some(now),
        TimeUpdate::Set(nanos) => Some(nanos),
    }
}

fn to_vfs_xattr_mode(mode: LinuxXattrSetMode) -> XattrSetMode {
    match mode {
        LinuxXattrSetMode::CreateOrReplace => XattrSetMode::Any,
        LinuxXattrSetMode::Create => XattrSetMode::Create,
        LinuxXattrSetMode::Replace => XattrSetMode::Replace,
    }
}

/// Unique identifier of a [`LinuxContainer`] within one kernel instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContainerId(NonZeroU64);

impl ContainerId {
    pub const fn new(raw: NonZeroU64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0.get()
    }
}

/// How a container mount accesses its backing directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainerMountSharing {
    /// Exclusive claim over a [`MountSharing::Private`] backing mount.
    Private,
    /// Shared access to a [`MountSharing::Shared`] backing mount.
    Shared,
    /// Fresh private `UserMemoryPool`-backed [`OverlayFs`] upper tree layered
    /// over a lock-free pinned read-only lower directory (`HeldPath<S>`).
    /// Requires only read (and optional execute) authority on the lower
    /// directory and performs zero disk writes on creation or teardown.
    EphemeralOverlay,
}

impl From<MountSharing> for ContainerMountSharing {
    fn from(sharing: MountSharing) -> Self {
        match sharing {
            MountSharing::Private => Self::Private,
            MountSharing::Shared => Self::Shared,
        }
    }
}

/// Specification of one mount inside a container at creation time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerMountSpec {
    /// Directory path in the creator's namespace and authority.
    pub source_path: String,
    /// Normalized absolute mount point inside the container (`"/"` for root).
    pub target_path: String,
    /// Rights granted on this mount, attenuated from the creator's authority
    /// and bounded by the backing mount's rights.
    pub rights: DirectoryAuthorityRights,
    /// How this mount is shared or overlaid over its backing directory.
    pub sharing: ContainerMountSharing,
}

/// One explicit cross-ABI `AF_UNIX` socket bridge granted to a container.
#[derive(Clone, Debug)]
pub struct ContainerSocketBridge {
    /// Normalized absolute socket path inside the container (e.g. `"/run/wayland-0"`).
    pub path: String,
    /// Client-connect capability targeting the peer listener.
    pub connector: crate::IpcConnector,
}

/// Configuration used to create a [`LinuxContainer`].
#[derive(Clone, Debug)]
pub struct ContainerConfig {
    /// Container root mount (`target_path` must be `"/"`).
    pub root: ContainerMountSpec,
    /// Additional mounts below `"/"`.
    pub mounts: Vec<ContainerMountSpec>,
    /// Owner and group presented on every [`MountSharing::Shared`] mount.
    pub shared_owner: SharedOwner,
    /// Default Linux credentials for processes started in this container.
    pub credentials: Credentials,
    /// Initial UTS hostname (`uname().nodename`).
    pub hostname: UtsField,
    /// Initial UTS domain name (`uname().domainname`).
    pub domainname: UtsField,
    /// Explicit cross-ABI `AF_UNIX` bridge endpoints exposed inside this container.
    pub socket_bridges: Vec<ContainerSocketBridge>,
}

/// Why creating a [`LinuxContainer`] was refused.
#[derive(Debug, Error)]
pub enum ContainerError {
    #[error("container root mount target must be \"/\", got {0:?}")]
    InvalidRootTarget(String),
    #[error("container mount target {0:?} is not a normalized absolute path below \"/\"")]
    InvalidMountTarget(String),
    #[error("container mount target {0:?} was specified more than once")]
    DuplicateMountTarget(String),
    #[error("container exceeds the limit of {MAX_MOUNTS} additional mounts")]
    TooManyMounts,
    #[error(
        "container socket bridge path {0:?} is not a normalized absolute path below \"/\" within 107 bytes"
    )]
    InvalidSocketBridgePath(String),
    #[error("container socket bridge path {0:?} was specified more than once")]
    DuplicateSocketBridgePath(String),
    #[error(
        "container exceeds the limit of {} cross-ABI socket bridges",
        crate::MAX_CONTAINER_SOCKET_BRIDGES
    )]
    TooManySocketBridges,
    #[error("container authority refused mount {path:?}: {source}")]
    Authority {
        path: String,
        #[source]
        source: ProcessAuthorityError,
    },
    #[error("container mount source {path:?} is not a directory")]
    NotADirectory { path: String },
    #[error(
        "container mount source {path:?} has sharing {actual:?}, cannot be granted as {requested:?}"
    )]
    MountSharingMismatch {
        path: String,
        actual: MountSharing,
        requested: MountSharing,
    },
    #[error("private mount {path:?} is already claimed by another container")]
    PrivateMountBusy { path: String },
    #[error("container mount source {path:?} is read-only and cannot grant write rights")]
    ReadOnlyMount { path: String },
    #[error("container mount source {path:?} failed: {error}")]
    Filesystem { path: String, error: FsError },
}

/// One active mount inside a [`ContainerFilesystem`].
pub struct ContainerMount<S: Storage> {
    target: String,
    backing: HeldPath<S>,
    /// Optional subpath within `backing` (populated by `MS_BIND` of a
    /// subdirectory/file so bind mounts stay strictly within the source tree).
    backing_subpath: String,
    grant: MountGrant,
    authority_rights: DirectoryAuthorityRights,
    /// Additional restrictive flags applied via `mount(2)` / `MS_REMOUNT`.
    extra_flags: MountFlags,
    /// Restrictive flags locked on child mount namespace creation (`MNT_LOCK_*`)
    /// so less-privileged user namespaces can never clear them.
    locked_flags: MountFlags,
    propagation: MountPropagation,
    _private_claim: Option<TriompheArc<PrivateMountClaim>>,
    is_pseudo: bool,
    fstype_override: Option<&'static str>,
}

impl<S: Storage> Clone for ContainerMount<S> {
    fn clone(&self) -> Self {
        Self {
            target: self.target.clone(),
            backing: self.backing.clone(),
            backing_subpath: self.backing_subpath.clone(),
            grant: self.grant,
            authority_rights: self.authority_rights,
            extra_flags: self.extra_flags,
            locked_flags: self.locked_flags,
            propagation: self.propagation,
            _private_claim: self._private_claim.clone(),
            is_pseudo: self.is_pseudo,
            fstype_override: self.fstype_override,
        }
    }
}

impl<S: Storage> ContainerMount<S> {
    pub(crate) fn new_virtual(
        target: String,
        backing: HeldPath<S>,
        grant: MountGrant,
        authority_rights: DirectoryAuthorityRights,
        extra_flags: MountFlags,
        locked_flags: MountFlags,
        fstype_override: Option<&'static str>,
    ) -> Self {
        Self {
            target,
            backing,
            backing_subpath: String::new(),
            grant,
            authority_rights,
            extra_flags,
            locked_flags,
            propagation: MountPropagation::Private,
            _private_claim: None,
            is_pseudo: true,
            fstype_override,
        }
    }

    fn new_initial(
        target: String,
        backing: HeldPath<S>,
        grant: MountGrant,
        authority_rights: DirectoryAuthorityRights,
        private_claim: Option<PrivateMountClaim>,
        is_pseudo: bool,
    ) -> Self {
        Self {
            target,
            backing,
            backing_subpath: String::new(),
            grant,
            authority_rights,
            extra_flags: MountFlags::empty(),
            locked_flags: MountFlags::empty(),
            propagation: MountPropagation::Private,
            _private_claim: private_claim.map(TriompheArc::new),
            is_pseudo,
            fstype_override: None,
        }
    }

    /// Normalized absolute mount point inside the container.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Mount rights and sharing kind inside this container.
    pub fn grant(&self) -> MountGrant {
        let mut grant = self.grant;
        if self.extra_flags.contains(MountFlags::READ_ONLY) {
            grant.rights.remove(FileSystemRights::WRITE);
        }
        grant
    }

    /// Full directory authority rights granted to this container on this mount.
    pub fn authority_rights(&self) -> DirectoryAuthorityRights {
        let mut rights = self.authority_rights;
        if self.extra_flags.contains(MountFlags::READ_ONLY) {
            rights.remove(
                DirectoryAuthorityRights::WRITE | DirectoryAuthorityRights::MUTATE_DIRECTORY,
            );
        }
        if self.extra_flags.contains(MountFlags::NO_EXEC) {
            rights.remove(DirectoryAuthorityRights::EXECUTE);
        }
        rights
    }

    /// Mount flags (`READ_ONLY`, `NO_SUID`, `NO_DEV`, `NO_EXEC`) visible inside
    /// this container.
    pub fn flags(&self) -> MountFlags {
        self.grant.flags() | self.extra_flags
    }

    /// Current mount propagation mode (`MS_PRIVATE`/`MS_SHARED`/`MS_SLAVE`/`MS_UNBINDABLE`).
    pub const fn propagation(&self) -> MountPropagation {
        self.propagation
    }

    /// Whether this mount is one of the container-scoped virtual/pseudo
    /// filesystems (`/dev`, `/dev/shm`, `/proc`, `/sys`, `tmpfs`).
    pub const fn is_pseudo(&self) -> bool {
        self.is_pseudo
    }
}

/// A path resolved inside a container's own mount table.
pub struct ContainerResolved<S: Storage> {
    mount: TriompheArc<ContainerMount<S>>,
    container_path: String,
    fs_path: String,
    shared_owner: SharedOwner,
}

impl<S: Storage> ContainerResolved<S> {
    /// Normalized path inside the container.
    pub fn container_path(&self) -> &str {
        &self.container_path
    }

    /// Mount point inside the container that owns this path.
    pub fn mount_point(&self) -> &str {
        self.mount.target()
    }

    /// The underlying mounted filesystem.
    pub fn fs(&self) -> &MountedFs<S> {
        self.mount.backing.resolved().fs()
    }

    /// Path inside the underlying filesystem, strictly within the mount's
    /// source prefix.
    pub fn fs_path(&self) -> FsPath<'_> {
        FsPath::new(&self.fs_path).expect("a container-resolved fs path is normalized")
    }

    /// Mount grant (`rights` and `sharing`).
    pub fn grant(&self) -> MountGrant {
        self.mount.grant()
    }

    /// Directory authority rights granted to the container on this mount.
    pub fn authority_rights(&self) -> DirectoryAuthorityRights {
        self.mount.authority_rights()
    }

    /// Mount flags (`READ_ONLY`, `NO_SUID`, `NO_DEV`, `NO_EXEC`).
    pub fn flags(&self) -> MountFlags {
        self.mount.flags()
    }

    /// Container's view of `stored` Unix attributes on a node of `kind`.
    /// Private mounts show stored attributes; shared mounts show the
    /// container's `SharedOwner` and modes derived from the mount's rights.
    pub fn container_view(&self, kind: NodeKind, stored: UnixAttributes) -> UnixAttributes {
        self.grant().container_view(kind, stored, self.shared_owner)
    }

    /// File capability (`security.capability`) honoured on this mount: `None`
    /// on `NO_SUID` mounts.
    pub fn file_capability<'b>(&self, stored: Option<&'b [u8]>) -> Option<&'b [u8]> {
        if self.flags().honours_exec_privileges() {
            stored
        } else {
            None
        }
    }

    /// Whether `self` and `other` lie on the same container mount.
    pub fn same_mount(&self, other: &ContainerResolved<S>) -> bool {
        TriompheArc::ptr_eq(&self.mount, &other.mount)
    }

    /// Whether this path is the root directory of its container mount.
    pub fn is_mount_root(&self) -> bool {
        self.container_path == self.mount.target()
    }

    /// Clones a hold on the underlying mount so an open descriptor keeps it busy.
    pub fn mount_hold(&self) -> Option<MountHold> {
        self.mount.backing.resolved().hold()
    }

    fn require_read(&self) -> FsResult<()> {
        if !self
            .authority_rights()
            .contains(DirectoryAuthorityRights::READ)
        {
            return Err(FsError::NotPermitted);
        }
        Ok(())
    }

    fn require_write(&self) -> FsResult<()> {
        if self.flags().contains(MountFlags::READ_ONLY) {
            return Err(FsError::ReadOnly);
        }
        if !self
            .authority_rights()
            .contains(DirectoryAuthorityRights::WRITE)
        {
            return Err(FsError::NotPermitted);
        }
        Ok(())
    }

    fn require_mutate_dir(&self) -> FsResult<()> {
        if self.flags().contains(MountFlags::READ_ONLY) {
            return Err(FsError::ReadOnly);
        }
        if !self
            .authority_rights()
            .contains(DirectoryAuthorityRights::MUTATE_DIRECTORY)
        {
            return Err(FsError::NotPermitted);
        }
        Ok(())
    }

    fn is_private(&self) -> bool {
        self.mount.grant.sharing == MountSharing::Private
    }

    async fn inode_meta(&self) -> Result<permissions::InodeMeta, FsOpError> {
        let md = self
            .fs()
            .unix_metadata(self.fs_path())
            .await
            .map_err(unix_to_op)?;
        Ok(permissions::InodeMeta {
            kind: md.kind,
            mode: md.attributes.permissions,
            uid: md.attributes.uid,
            gid: md.attributes.gid,
        })
    }

    async fn access_acl(&self) -> Option<Bytes> {
        self.fs()
            .xattr(self.fs_path(), permissions::XATTR_POSIX_ACL_ACCESS)
            .await
            .ok()
            .flatten()
    }

    /// Checks that `creds` may execute this resolved regular file (enforcing
    /// mount `READ | EXECUTE` authority and private-mount `MAY_EXEC` DAC/ACL
    /// rules) and opens it for demand-paged execution without copying the
    /// entire binary into heap memory.
    ///
    /// Returns `(descriptor, file_size, initial_header_bytes)` where
    /// `initial_header_bytes` holds at most the first 4 KiB of the file for
    /// bounded `#!` / ELF64 header inspection.
    pub async fn check_exec_and_open(
        &self,
        creds: &Credentials,
    ) -> Result<(crate::FsDescriptor, u64, Bytes), FsOpError> {
        let required = DirectoryAuthorityRights::READ | DirectoryAuthorityRights::EXECUTE;
        if !self.authority_rights().contains(required) {
            return Err(FsError::NotPermitted.into());
        }
        let meta = self.inode_meta().await?;
        if meta.kind != NodeKind::File {
            return Err(FsError::NotPermitted.into());
        }
        self.check_permission(creds, permissions::MAY_EXEC).await?;
        let opened = self
            .fs()
            .open(
                self.fs_path(),
                OpenFlags::empty(),
                0,
                &crate::StoragePayer::kernel(),
            )
            .await?;
        let file_size = opened.metadata.size;
        let head_len = (file_size as usize).min(helios_hal::pmm::PhysFrame::SIZE);
        let head = if head_len > 0 {
            self.fs()
                .read_handle_at(&opened.handle, 0, head_len)
                .await?
        } else {
            Bytes::new()
        };
        let descriptor = crate::FsDescriptor {
            path: self.container_path().to_owned(),
            kind: crate::ComponentFsNodeKind::File,
            flags: crate::FsDescriptorFlags::READ,
            identity: Some(crate::vfs::object_identity(&opened.metadata)),
            mount: self.mount_hold(),
            open: Some(opened.handle),
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch: None,
        };
        Ok((descriptor, file_size, head))
    }

    /// Checks that `creds` may execute this resolved regular file (enforcing
    /// mount `READ | EXECUTE` authority and private-mount `MAY_EXEC` DAC/ACL
    /// rules) and reads its entire image (`fs/exec.c` `do_open_execat`).
    pub async fn check_exec_and_read(
        &self,
        creds: &Credentials,
    ) -> Result<FileContents, FsOpError> {
        let required = DirectoryAuthorityRights::READ | DirectoryAuthorityRights::EXECUTE;
        if !self.authority_rights().contains(required) {
            return Err(FsError::NotPermitted.into());
        }
        let meta = self.inode_meta().await?;
        if meta.kind != NodeKind::File {
            return Err(FsError::NotPermitted.into());
        }
        self.check_permission(creds, permissions::MAY_EXEC).await?;
        Ok(self.fs().read_whole(self.fs_path()).await?)
    }

    /// Computes the post-`execve` [`Credentials`] for executing this resolved
    /// regular file (`fs/exec.c` `bprm_fill_uid` + `security/commoncap.c`
    /// `cap_bprm_creds_from_file`), bounded by `authority_cap_ceiling`, the
    /// mount's `NO_SUID` flag, and `creds.no_new_privs`.
    pub async fn exec_credentials(
        &self,
        creds: &Credentials,
        authority_cap_ceiling: u64,
    ) -> Result<Credentials, FsOpError> {
        let required = DirectoryAuthorityRights::READ | DirectoryAuthorityRights::EXECUTE;
        if !self.authority_rights().contains(required) {
            return Err(FsError::NotPermitted.into());
        }
        let meta = self.inode_meta().await?;
        if meta.kind != NodeKind::File {
            return Err(FsError::NotPermitted.into());
        }
        self.check_permission(creds, permissions::MAY_EXEC).await?;
        let honours = self.flags().honours_exec_privileges();
        let cap_bytes = if honours && !creds.no_new_privs && self.is_private() {
            self.fs()
                .xattr(self.fs_path(), permissions::XATTR_SECURITY_CAPABILITY)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let effective_cap = self.file_capability(cap_bytes.as_deref());
        Ok(permissions::apply_exec_credentials(
            creds,
            meta,
            effective_cap,
            honours,
            authority_cap_ceiling,
        ))
    }

    async fn check_permission(&self, creds: &Credentials, want: u32) -> Result<(), FsOpError> {
        if !self.is_private() {
            return Ok(());
        }
        let meta = self.inode_meta().await?;
        let acl = self.access_acl().await;
        permissions::generic_permission(creds, meta, acl.as_deref(), want)
    }

    /// Strips `S_ISUID`/`S_ISGID` (without `CAP_FSETID`) and
    /// `security.capability` on writes and truncates of regular files on a
    /// private mount (`fs/inode.c` `file_remove_privs`, Linux v6.12).
    async fn strip_privs_on_write(
        &self,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        if !self.is_private() {
            return Ok(());
        }
        let meta = self.inode_meta().await?;
        if meta.kind != NodeKind::File {
            return Ok(());
        }
        if let Some(new_mode) = permissions::stripped_mode_on_write(creds, meta) {
            self.fs()
                .set_permissions(self.fs_path(), new_mode, now, payer)
                .await
                .map_err(unix_to_op)?;
        }
        match self
            .fs()
            .remove_xattr(
                self.fs_path(),
                permissions::XATTR_SECURITY_CAPABILITY,
                now,
                payer,
            )
            .await
        {
            Ok(()) | Err(UnixFsError::NoData) | Err(UnixFsError::Fs(FsError::Unsupported)) => {
                Ok(())
            }
            Err(error) => Err(unix_to_op(error)),
        }
    }

    async fn describe(&self) -> FsResult<ContainerNodeInfo> {
        self.describe_for(None).await
    }

    async fn describe_for(&self, caller: Option<ProcCaller>) -> FsResult<ContainerNodeInfo> {
        let mut metadata = self.fs().stat(self.fs_path()).await?;
        if let MountedFs::Proc(proc_fs) = self.fs()
            && metadata.kind == NodeKind::Symlink
            && let Ok(target) = proc_fs.read_link_for(self.fs_path(), caller)
        {
            metadata.size = target.len() as u64;
        }
        let unix_md = match self.fs() {
            MountedFs::Proc(proc_fs) => proc_fs
                .unix_node_metadata(self.fs_path(), caller)
                .map_err(UnixFsError::into_fs_error)?,
            fs => fs
                .unix_metadata(self.fs_path())
                .await
                .map_err(UnixFsError::into_fs_error)?,
        };
        let unix = self.container_view(metadata.kind, unix_md.attributes);
        let rdev = if self.is_private() {
            u64::from(unix_md.rdev)
        } else {
            0
        };
        Ok(ContainerNodeInfo {
            metadata,
            unix,
            rdev,
            flags: self.flags(),
            mount_point: self.mount_point().to_owned(),
            grant: self.grant(),
        })
    }
}

/// Result of opening a path inside a [`LinuxContainer`].
pub enum ContainerOpenOutcome {
    /// Regular file, directory, or `O_PATH` node backed by the container VFS.
    Node {
        info: ContainerNodeInfo,
        container_path: String,
        mount_hold: Option<MountHold>,
    },
    /// Pseudo character device (`1:3` null, `1:5` zero, `1:7` full, `1:8`
    /// random, `1:9` urandom).
    PseudoDevice(PseudoDevice),
    /// Controlling terminal (`/dev/tty` `5:0` or `/dev/console` `5:1`).
    ControllingTty {
        is_console: bool,
        dev: u64,
        ino: u64,
        uid: u32,
        gid: u32,
        mode: u32,
    },
    /// Newly allocated UNIX98 PTY master (`/dev/ptmx` `5:2`).
    PtyMaster(PtyMaster),
    /// Opened UNIX98 PTY slave (`/dev/pts/<n>` `136:n`).
    PtySlave { slave: PtySlave, noctty: bool },
    /// Named FIFO read end (`O_RDONLY`).
    FifoRead(FifoReader),
    /// Named FIFO write end (`O_WRONLY`).
    FifoWrite(FifoWriter),
    /// Named FIFO read-write end (`O_RDWR`).
    FifoReadWrite(FifoReadWrite),
    /// Magic `/proc/<pid>/fd/<n>` descriptor reopen.
    ProcFd {
        pid: u32,
        fd: i32,
        container_path: String,
    },
    /// DRM render node character device (`/dev/dri/renderD128`, `226:128`).
    DrmRenderNode {
        dev: u64,
        ino: u64,
        uid: u32,
        gid: u32,
        mode: u32,
    },
    /// Opened `/proc/<pid>/ns/*` namespace file descriptor (`fs/nsfs.c`).
    NsFd(NsFd),
}

/// Container-visible description of a resolved filesystem node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerNodeInfo {
    pub metadata: Metadata,
    pub unix: UnixAttributes,
    /// Encoded device number (`new_encode_dev`) on private mounts; zero on
    /// shared mounts.
    pub rdev: u64,
    pub flags: MountFlags,
    pub mount_point: String,
    pub grant: MountGrant,
}

/// A container's isolated mount table: its own root `"/"` plus explicitly
/// granted mounts and container-scoped pseudo-filesystems (`/dev`, `/dev/shm`,
/// `/proc`, `/sys`), with no inherited host mounts.
pub struct ContainerFilesystem<S: Storage> {
    /// Mounts visible inside the container; index 0 is always the base `"/"`.
    /// Guarded by a short synchronous `spin::RwLock` never held across `.await`.
    mounts: spin::RwLock<Vec<TriompheArc<ContainerMount<S>>>>,
    shared_owner: SharedOwner,
    ptys: PtyRegistry,
    fifos: FifoRegistry,
    proc_registry: ProcRegistry,
    page_cache: crate::FilePageCache,
    memory_storage: MemoryStorageBudget,
}

impl<S: Storage> ContainerFilesystem<S> {
    /// Shared machine-wide clean file page cache backing this container's
    /// mounts (keyed by stable `(DeviceId, inode)`).
    pub fn page_cache(&self) -> &crate::FilePageCache {
        &self.page_cache
    }

    /// Whether the mount backing `container_path` grants write access.
    pub fn is_writable_path(&self, container_path: &str) -> bool {
        self.resolve(container_path)
            .is_ok_and(|resolved| resolved.grant().rights.contains(FileSystemRights::WRITE))
    }

    /// Stats an open container [`crate::FsDescriptor`], preferring its retained
    /// [`crate::MountedOpenHandle`] when present so unlinked executables and
    /// mapped files remain valid.
    pub async fn stat_descriptor(
        &self,
        file: &crate::FsDescriptor,
    ) -> Result<ContainerNodeInfo, FsOpError> {
        let resolved = self.resolve(&file.path)?;
        if let Some(handle) = file.open.as_ref() {
            let metadata = resolved.fs().stat_handle(handle).await?;
            let unix_md = resolved
                .fs()
                .unix_metadata(resolved.fs_path())
                .await
                .map_err(UnixFsError::into_fs_error)?;
            let unix = resolved.container_view(metadata.kind, unix_md.attributes);
            let rdev = if resolved.is_private() {
                u64::from(unix_md.rdev)
            } else {
                0
            };
            return Ok(ContainerNodeInfo {
                metadata,
                unix,
                rdev,
                flags: resolved.flags(),
                mount_point: resolved.mount_point().to_owned(),
                grant: resolved.grant(),
            });
        }
        Ok(resolved.describe().await?)
    }

    /// Reads up to `max_bytes` at `offset` from an open container
    /// [`crate::FsDescriptor`], using its retained open handle when present.
    pub async fn read_descriptor_at(
        &self,
        file: &crate::FsDescriptor,
        offset: u64,
        max_bytes: usize,
    ) -> Result<Bytes, FsOpError> {
        let resolved = self.resolve(&file.path)?;
        resolved.require_read()?;
        if let Some(handle) = file.open.as_ref() {
            Ok(resolved
                .fs()
                .read_handle_at(handle, offset, max_bytes)
                .await?)
        } else {
            Ok(resolved
                .fs()
                .read_at(resolved.fs_path(), offset, max_bytes)
                .await?)
        }
    }

    /// Loads one 4 KiB clean page at `page_index` for `file` through the
    /// shared [`crate::FilePageCache`], returning an immutable
    /// `Arc<SharedFrame>` allocated from the user memory pool.
    pub async fn read_page_cached(
        &self,
        file: &crate::FsDescriptor,
        page_index: u64,
    ) -> Result<
        Option<alloc::sync::Arc<helios_hal::native::SharedFrame>>,
        crate::PageCacheError<FsOpError>,
    > {
        let Some(id) = file.identity else {
            return Ok(None);
        };
        let resolved = self
            .resolve(&file.path)
            .map_err(|err| crate::PageCacheError::Io(err.into()))?;
        resolved
            .require_read()
            .map_err(|err| crate::PageCacheError::Io(err.into()))?;
        if !resolved.fs().is_page_cacheable() {
            return Ok(None);
        }
        let key = crate::FileCacheKey::new(DeviceId::new(id.domain().raw()), id.local());
        let frame = if let Some(handle) = file.open.as_ref() {
            resolved
                .fs()
                .read_cached_handle_page(&self.page_cache, handle, key, page_index)
                .await
        } else {
            resolved
                .fs()
                .read_cached_page(&self.page_cache, resolved.fs_path(), key, page_index)
                .await
        }
        .map_err(|err| match err {
            crate::PageCacheError::OutOfMemory => crate::PageCacheError::OutOfMemory,
            crate::PageCacheError::Io(fs_err) => crate::PageCacheError::Io(fs_err.into()),
        })?;
        Ok(Some(frame))
    }

    /// Resolves `raw_path` relative to `base_dir` for `creds`, enforcing
    /// directory search (`MAY_EXEC`), mount `READ | EXECUTE` authority, and
    /// private-mount DAC/ACL `MAY_EXEC`, and opens it for demand-paged
    /// execution without copying the entire file into heap memory.
    pub async fn open_executable_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        creds: &Credentials,
    ) -> Result<(String, crate::FsDescriptor, u64, Bytes), FsOpError> {
        let (resolved, trailing_slash) =
            self.walk_path_for(base_dir, raw_path, true, creds).await?;
        let meta = resolved.fs().stat(resolved.fs_path()).await?;
        if meta.kind == NodeKind::Symlink {
            return Err(FsError::Loop.into());
        }
        if meta.kind == NodeKind::Directory {
            return Err(FsError::NotPermitted.into());
        }
        if trailing_slash {
            return Err(FsError::NotDirectory.into());
        }
        if meta.kind != NodeKind::File {
            return Err(FsError::NotPermitted.into());
        }
        let path = resolved.container_path().to_owned();
        let (descriptor, file_size, head) = resolved.check_exec_and_open(creds).await?;
        Ok((path, descriptor, file_size, head))
    }

    /// Every mount visible inside this container (snapshot cloned from the
    /// mount table; zero lock held by the caller).
    pub fn mounts(&self) -> Vec<TriompheArc<ContainerMount<S>>> {
        self.mounts.read().clone()
    }

    /// User-memory storage budget backing dynamic `tmpfs` mounts in this
    /// container.
    pub(crate) fn memory_storage(&self) -> &MemoryStorageBudget {
        &self.memory_storage
    }

    /// Current `/proc/mounts` snapshot for this mount namespace.
    pub(crate) fn proc_mount_entries(&self) -> Vec<ProcMountEntry> {
        let mounts = self.mounts.read();
        build_proc_mount_entries(&mounts)
    }

    /// Clones this mount table into an independent [`ContainerFilesystem`] for
    /// a derived child mount namespace (`CLONE_NEWNS`).
    pub(crate) fn clone_for_mount_ns(&self, lock_existing_flags: bool) -> Self {
        let cloned_mounts: Vec<TriompheArc<ContainerMount<S>>> = {
            let guard = self.mounts.read();
            guard
                .iter()
                .map(|m| {
                    let mut copy = (**m).clone();
                    if lock_existing_flags {
                        copy.locked_flags |= copy.flags();
                    }
                    TriompheArc::new(copy)
                })
                .collect()
        };
        Self {
            mounts: spin::RwLock::new(cloned_mounts),
            shared_owner: self.shared_owner,
            ptys: self.ptys.clone(),
            fifos: self.fifos.clone(),
            proc_registry: self.proc_registry.clone(),
            page_cache: self.page_cache.clone(),
            memory_storage: self.memory_storage.clone(),
        }
    }

    /// Updates mount propagation flags (`MS_PRIVATE`/`MS_SHARED`/`MS_SLAVE`/`MS_UNBINDABLE`).
    pub(crate) fn set_mount_propagation(
        &self,
        target: &str,
        propagation: MountPropagation,
        recursive: bool,
    ) -> Result<(), FsOpError> {
        let mut mounts = self.mounts.write();
        let mut matched = false;
        for slot in mounts.iter_mut() {
            let applies =
                slot.target == target || (recursive && within_directory(target, &slot.target));
            if applies {
                let mut updated = (**slot).clone();
                updated.propagation = propagation;
                *slot = TriompheArc::new(updated);
                matched = true;
            }
        }
        if !matched {
            return Err(FsError::Invalid.into());
        }
        Ok(())
    }

    /// Monotonically attenuates mount flags on `target` (`MS_REMOUNT`).
    ///
    /// Security invariant: NEVER widens a read-only mount to read-write and
    /// NEVER clears `READ_ONLY`, `NO_SUID`, `NO_DEV`, or `NO_EXEC`.
    pub(crate) fn remount_monotonic(
        &self,
        target: &str,
        requested: MountFlags,
    ) -> Result<(), FsOpError> {
        let mut mounts = self.mounts.write();
        let pos = mounts
            .iter()
            .rposition(|m| m.target == target)
            .ok_or(FsError::Invalid)?;
        let current = &mounts[pos];
        let effective = current.flags();

        // Monotonicity & MNT_LOCK_* enforcement: never allow clearing any
        // restrictive flag already active (READ_ONLY, NO_SUID, NO_DEV, NO_EXEC).
        let required_kept = effective | current.locked_flags;
        if !requested.contains(required_kept) {
            return Err(FsOpError::PermissionDenied);
        }

        let mut updated = (**current).clone();
        updated.extra_flags |= requested;
        mounts[pos] = TriompheArc::new(updated);
        refresh_proc_mounts(&self.proc_registry, &mounts);
        Ok(())
    }

    /// Bind-mounts `src` onto `target` (`MS_BIND`, optionally `MS_REC`),
    /// preserving all backing rights and restrictive flags without ever
    /// escaping the container's granted filesystem tree.
    pub(crate) fn bind_mount(
        &self,
        src: &ContainerResolved<S>,
        target: &str,
        extra_flags: MountFlags,
        recursive: bool,
    ) -> Result<(), FsOpError> {
        let mut mounts = self.mounts.write();
        let resolved_backing = src.mount.backing.resolved();
        let base_fs_path = resolved_backing.path().as_str();
        let src_fs_str = src.fs_path.as_str();
        let subpath = if src_fs_str == base_fs_path {
            String::new()
        } else if base_fs_path.is_empty() {
            src_fs_str.to_owned()
        } else {
            src_fs_str
                .strip_prefix(base_fs_path)
                .unwrap_or(src_fs_str)
                .trim_start_matches('/')
                .to_owned()
        };
        drop(resolved_backing);

        let mut bound = (*src.mount).clone();
        bound.target = target.to_owned();
        bound.backing_subpath = subpath;
        bound.extra_flags |= extra_flags;
        bound.locked_flags |= bound.flags() & src.mount.locked_flags;

        let mut to_add = vec![TriompheArc::new(bound)];
        if recursive {
            let src_prefix = src.container_path();
            for existing in mounts.iter() {
                if existing.target != src_prefix && within_directory(src_prefix, &existing.target) {
                    let rel = relative_within_mount(src_prefix, &existing.target);
                    let sub_target = if target == "/" {
                        format!("/{rel}")
                    } else {
                        format!("{target}/{rel}")
                    };
                    let mut sub_copy = (**existing).clone();
                    sub_copy.target = sub_target;
                    sub_copy.extra_flags |= extra_flags;
                    to_add.push(TriompheArc::new(sub_copy));
                }
            }
        }
        mounts.extend(to_add);
        refresh_proc_mounts(&self.proc_registry, &mounts);
        Ok(())
    }

    /// Appends a virtual mount (`tmpfs` / `proc`) onto this mount table.
    pub(crate) fn push_mount(&self, mount: ContainerMount<S>) -> Result<(), FsOpError> {
        let mut mounts = self.mounts.write();
        mounts.push(TriompheArc::new(mount));
        refresh_proc_mounts(&self.proc_registry, &mounts);
        Ok(())
    }

    /// Unmounts the top-most mount at `target` (`umount2(2)`).
    pub(crate) fn unmount_target(&self, target: &str, detach: bool) -> Result<(), FsOpError> {
        let mut mounts = self.mounts.write();
        let pos = mounts
            .iter()
            .rposition(|m| m.target == target)
            .ok_or(FsError::Invalid)?;
        if target == "/" {
            // Allow popping a stacked `"/"` mount (created by `pivot_root(".", ".")`),
            // while always refusing to unmount the sole remaining root mount.
            let root_count = mounts.iter().filter(|m| m.target == "/").count();
            if root_count <= 1 {
                return Err(FsError::Busy.into());
            }
            mounts.remove(pos);
            refresh_proc_mounts(&self.proc_registry, &mounts);
            return Ok(());
        }
        let has_children = mounts.iter().enumerate().any(|(idx, m)| {
            idx != pos && m.target != target && within_directory(target, &m.target)
        });
        if has_children && !detach {
            return Err(FsError::Busy.into());
        }
        if detach {
            mounts.remove(pos);
            mounts.retain(|m| m.target == target || !within_directory(target, &m.target));
        } else {
            mounts.remove(pos);
        }
        refresh_proc_mounts(&self.proc_registry, &mounts);
        Ok(())
    }

    /// Rewrites mount targets for `pivot_root(new_root, put_old)`.
    pub(crate) fn pivot_root_mounts(&self, new_root: &str, put_old: &str) -> Result<(), FsOpError> {
        let mut mounts = self.mounts.write();
        let new_root_idx = mounts
            .iter()
            .rposition(|m| m.target == new_root)
            .ok_or(FsError::Invalid)?;
        if mounts[0].propagation == MountPropagation::Shared {
            return Err(FsError::Invalid.into());
        }
        let put_old_rel = relative_within_mount(new_root, put_old);
        let put_old_in_new = if put_old_rel.is_empty() {
            String::from("/")
        } else {
            format!("/{put_old_rel}")
        };

        let mut new_under_root: Vec<TriompheArc<ContainerMount<S>>> = Vec::new();
        let mut relocated_old: Vec<TriompheArc<ContainerMount<S>>> = Vec::new();

        for (idx, m) in mounts.iter().enumerate() {
            if idx == new_root_idx {
                let mut root_copy = (**m).clone();
                root_copy.target = String::from("/");
                new_under_root.insert(0, TriompheArc::new(root_copy));
            } else if within_directory(new_root, &m.target) && m.target != new_root {
                let rel = relative_within_mount(new_root, &m.target);
                let mut sub = (**m).clone();
                sub.target = format!("/{rel}");
                new_under_root.push(TriompheArc::new(sub));
            } else {
                let mut old = (**m).clone();
                if m.target == "/" {
                    old.target = put_old_in_new.clone();
                } else if put_old_in_new == "/" {
                    old.target = m.target.clone();
                } else {
                    old.target = format!("{put_old_in_new}{}", m.target);
                }
                relocated_old.push(TriompheArc::new(old));
            }
        }

        // New root at index 0; relocated old root & submounts follow so
        // `put_old` (including `pivot_root(".", ".")` where `put_old == "/"`)
        // resolves to the old root until detached via `umount2(..., MNT_DETACH)`.
        let mut next = Vec::with_capacity(new_under_root.len() + relocated_old.len());
        next.extend(new_under_root);
        next.extend(relocated_old);
        *mounts = next;
        refresh_proc_mounts(&self.proc_registry, &mounts);
        Ok(())
    }

    /// Owner and group presented on every shared mount in this container.
    pub fn shared_owner(&self) -> SharedOwner {
        self.shared_owner
    }

    /// Per-container UNIX98 PTY registry (`/dev/ptmx`, `/dev/pts/<n>`).
    pub fn ptys(&self) -> &PtyRegistry {
        &self.ptys
    }

    /// Per-container named FIFO (`S_IFIFO`) rendezvous registry.
    pub fn fifos(&self) -> &FifoRegistry {
        &self.fifos
    }

    /// Per-container `/proc` process/mount/network registry.
    pub fn proc_registry(&self) -> &ProcRegistry {
        &self.proc_registry
    }

    /// Resolves `path` within this container's mount table without following a
    /// final symbolic link. `..` is clamped at the container's `"/"`.
    pub fn resolve(&self, path: &str) -> FsResult<ContainerResolved<S>> {
        let normalized = normalize_container_path(path)?;
        let mount = self.longest_mount(&normalized);
        let relative = relative_within_mount(mount.target(), &normalized);
        let with_subpath = {
            let resolved = mount.backing.resolved();
            let base = resolved.path();
            if mount.backing_subpath.is_empty() {
                base.as_str().to_owned()
            } else {
                join_fs_path(base, &mount.backing_subpath)
            }
        };
        let fs_path = if relative.is_empty() {
            with_subpath
        } else {
            let prefix = FsPath::new(&with_subpath).expect("normalized backing prefix");
            join_fs_path(prefix, relative)
        };
        Ok(ContainerResolved {
            mount,
            container_path: normalized,
            fs_path,
            shared_owner: self.shared_owner,
        })
    }

    /// Resolves `path` within this container, following symbolic links strictly
    /// inside this container's root (never escaping to the host namespace).
    pub async fn resolve_following(&self, path: &str) -> FsResult<ContainerResolved<S>> {
        let mut current = normalize_container_path(path)?;
        for _ in 0..MAX_SYMLINK_DEPTH {
            let resolved = self.resolve(&current)?;
            match resolved.fs().stat(resolved.fs_path()).await {
                Ok(meta) if meta.kind == NodeKind::Symlink => {
                    let target = resolved.fs().read_link(resolved.fs_path()).await?;
                    current = resolve_container_symlink(&current, &target)?;
                }
                Ok(_) | Err(FsError::NoEntry) => return Ok(resolved),
                Err(error) => return Err(error),
            }
        }
        Err(FsError::Loop)
    }

    /// Describes `path` inside this container, applying the mount's sharing
    /// view (`Private` stored metadata vs `Shared` container identity & modes).
    pub async fn stat(&self, path: &str) -> FsResult<ContainerNodeInfo> {
        let resolved = self.resolve_following(path).await?;
        if !resolved
            .authority_rights()
            .contains(DirectoryAuthorityRights::READ)
        {
            return Err(FsError::NotPermitted);
        }
        let metadata = resolved.fs().stat(resolved.fs_path()).await?;
        let unix_md = resolved
            .fs()
            .unix_metadata(resolved.fs_path())
            .await
            .map_err(UnixFsError::into_fs_error)?;
        let unix = resolved.container_view(metadata.kind, unix_md.attributes);
        let rdev = if resolved.is_private() {
            u64::from(unix_md.rdev)
        } else {
            0
        };
        Ok(ContainerNodeInfo {
            metadata,
            unix,
            rdev,
            flags: resolved.flags(),
            mount_point: resolved.mount_point().to_owned(),
            grant: resolved.grant(),
        })
    }

    /// Lists directory entries at `path` inside this container, including any
    /// direct child mount points of this container.
    pub async fn list(&self, path: &str) -> FsResult<Vec<DirEntry>> {
        const BATCH: usize = 256;
        let resolved = self.resolve_following(path).await?;
        if !resolved
            .authority_rights()
            .contains(DirectoryAuthorityRights::READ)
        {
            return Err(FsError::NotPermitted);
        }
        let dir_stream = resolved.fs().open_dir(resolved.fs_path()).await?;
        let mut entries = Vec::new();
        let mut cookie = DirCookie::START;
        loop {
            let batch = dir_stream.read(cookie, BATCH).await?;
            let complete = batch.len() < BATCH;
            if let Some(last) = batch.last() {
                cookie = last.next;
            }
            entries.extend(batch);
            if complete {
                break;
            }
        }
        let dir = resolved.container_path();
        let mounts_snapshot = self.mounts.read().clone();
        for mount in &mounts_snapshot {
            let target = mount.target();
            if target == "/" {
                continue;
            }
            if let Some((parent, name)) = target.rsplit_once('/') {
                let parent = if parent.is_empty() { "/" } else { parent };
                if parent == dir && !entries.iter().any(|entry| entry.name == name) {
                    entries.push(DirEntry {
                        name: name.to_owned(),
                        kind: NodeKind::Directory,
                        inode: 0,
                        next: DirCookie::START,
                    });
                }
            }
        }
        Ok(entries)
    }

    /// Reads an executable image at `path` inside this container, requiring
    /// both `READ` and `EXECUTE` authority on its mount.
    pub async fn read_executable(&self, path: &str) -> FsResult<FileContents> {
        let resolved = self.resolve_following(path).await?;
        let required = DirectoryAuthorityRights::READ | DirectoryAuthorityRights::EXECUTE;
        if !resolved.authority_rights().contains(required) {
            return Err(FsError::NotPermitted);
        }
        resolved.fs().read_whole(resolved.fs_path()).await
    }

    /// Resolves `raw_path` relative to `base_dir` for `creds`, enforcing
    /// directory search (`MAY_EXEC`), mount `READ | EXECUTE` authority, and
    /// private-mount DAC/ACL `MAY_EXEC` on regular files (`fs/exec.c`
    /// `do_open_execat`), and returns `(normalized_container_path, contents)`.
    pub async fn read_executable_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        creds: &Credentials,
    ) -> Result<(String, FileContents), FsOpError> {
        let (resolved, trailing_slash) =
            self.walk_path_for(base_dir, raw_path, true, creds).await?;
        let meta = resolved.fs().stat(resolved.fs_path()).await?;
        if meta.kind == NodeKind::Symlink {
            return Err(FsError::Loop.into());
        }
        if meta.kind == NodeKind::Directory {
            return Err(FsError::NotPermitted.into());
        }
        if trailing_slash {
            return Err(FsError::NotDirectory.into());
        }
        if meta.kind != NodeKind::File {
            return Err(FsError::NotPermitted.into());
        }
        let path = resolved.container_path().to_owned();
        let contents = resolved.check_exec_and_read(creds).await?;
        Ok((path, contents))
    }

    /// Computes post-exec credentials (setuid/sgid/file capabilities clamped
    /// by `authority_cap_ceiling`) for an already-resolved container path.
    pub async fn exec_credentials_resolved(
        &self,
        container_path: &str,
        creds: &Credentials,
        authority_cap_ceiling: u64,
    ) -> Result<Credentials, FsOpError> {
        let resolved = self.resolve(container_path)?;
        resolved
            .exec_credentials(creds, authority_cap_ceiling)
            .await
    }

    /// Whether the container's mount for `container_path` grants execute rights.
    pub fn can_exec(&self, container_path: &str) -> bool {
        self.resolve(container_path).is_ok_and(|resolved| {
            resolved
                .authority_rights()
                .contains(DirectoryAuthorityRights::EXECUTE)
        })
    }

    async fn check_parent_permission(
        &self,
        child_path: &str,
        creds: &Credentials,
        want: u32,
    ) -> Result<Option<permissions::InodeMeta>, FsOpError> {
        let parent_path = crate::parent_path(child_path);
        let parent = self.resolve(parent_path)?;
        if !parent.is_private() {
            return Ok(None);
        }
        let meta = parent.inode_meta().await?;
        let acl = parent.access_acl().await;
        permissions::generic_permission(creds, meta, acl.as_deref(), want)?;
        Ok(Some(meta))
    }

    /// Walks `raw_path` relative to `base_dir` with root credentials.
    pub async fn walk_path(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
    ) -> FsResult<(ContainerResolved<S>, bool)> {
        self.walk_path_for(base_dir, raw_path, follow_final, &Credentials::root())
            .await
            .map_err(|error| match error {
                FsOpError::Fs(fs_err) => fs_err,
                FsOpError::PermissionDenied => FsError::NotPermitted,
                FsOpError::NoData => FsError::NoEntry,
                FsOpError::Range | FsOpError::ArgTooBig => FsError::Overflow,
                FsOpError::NoDevice | FsOpError::TooManyFiles => FsError::Invalid,
            })
    }

    /// Walks `raw_path` component by component relative to `base_dir` (a
    /// normalized absolute container path) strictly within this container's
    /// root, checking `MAY_EXEC` search permission on every traversed
    /// directory that resides on a [`MountSharing::Private`] mount.
    /// Returns `(resolved, trailing_slash)`.
    pub async fn walk_path_for(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        creds: &Credentials,
    ) -> Result<(ContainerResolved<S>, bool), FsOpError> {
        self.walk_path_inner(base_dir, raw_path, follow_final, creds, None, false)
            .await
    }

    /// Caller-aware variant of [`Self::walk_path_for`] that expands `/proc/self`
    /// and `/proc/thread-self` using `caller`.
    pub async fn walk_path_for_caller(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        creds: &Credentials,
        caller: Option<ProcCaller>,
    ) -> Result<(ContainerResolved<S>, bool), FsOpError> {
        self.walk_path_inner(base_dir, raw_path, follow_final, creds, caller, false)
            .await
    }

    async fn walk_path_inner(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        creds: &Credentials,
        caller: Option<ProcCaller>,
        stop_at_proc_fd: bool,
    ) -> Result<(ContainerResolved<S>, bool), FsOpError> {
        if raw_path.is_empty() || raw_path.as_bytes().contains(&0) {
            return Err(FsError::Invalid.into());
        }
        let mut trailing_slash = raw_path.ends_with('/');
        let mut segments: Vec<String> = if raw_path.starts_with('/') {
            Vec::new()
        } else {
            let normalized_base = normalize_container_path(base_dir)?;
            normalized_base
                .split('/')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let mut pending: Vec<String> = raw_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        pending.reverse();

        if pending.is_empty() {
            return Ok((self.resolve("/")?, true));
        }

        let mut symlink_expansions = 0usize;
        while let Some(component) = pending.pop() {
            let is_final = pending.is_empty();
            // Every lookup inside a directory requires search (`MAY_EXEC`)
            // permission on that directory (`fs/namei.c` `may_lookup`).
            let cur_dir_path = build_container_path(&segments);
            let cur_dir = self.resolve(&cur_dir_path)?;
            if cur_dir.is_private() {
                let dir_meta = cur_dir.inode_meta().await?;
                if dir_meta.kind != NodeKind::Directory {
                    return Err(FsError::NotDirectory.into());
                }
                let acl = cur_dir.access_acl().await;
                permissions::generic_permission(
                    creds,
                    dir_meta,
                    acl.as_deref(),
                    permissions::MAY_EXEC,
                )?;
            }
            match component.as_str() {
                "." | ".." => {
                    let meta = cur_dir.fs().stat(cur_dir.fs_path()).await?;
                    if meta.kind != NodeKind::Directory {
                        return Err(FsError::NotDirectory.into());
                    }
                    if component == ".." {
                        segments.pop();
                    }
                }
                name => {
                    if name.len() > 255 {
                        return Err(FsError::NameTooLong.into());
                    }
                    segments.push(component);
                    let cur_path = build_container_path(&segments);
                    let resolved = self.resolve(&cur_path)?;
                    if !is_final {
                        let meta = resolved.fs().stat(resolved.fs_path()).await?;
                        match meta.kind {
                            NodeKind::Directory => {}
                            NodeKind::Symlink => {
                                symlink_expansions += 1;
                                if symlink_expansions > MAX_SYMLINK_DEPTH {
                                    return Err(FsError::Loop.into());
                                }
                                let target = match resolved.fs() {
                                    MountedFs::Proc(proc_fs) => {
                                        proc_fs.read_link_for(resolved.fs_path(), caller)?
                                    }
                                    fs => fs.read_link(resolved.fs_path()).await?,
                                };
                                if target.is_empty() || target.as_bytes().contains(&0) {
                                    return Err(FsError::Invalid.into());
                                }
                                segments.pop();
                                if target.starts_with('/') {
                                    segments.clear();
                                }
                                let mut parts: Vec<String> = target
                                    .split('/')
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned)
                                    .collect();
                                parts.reverse();
                                pending.extend(parts);
                            }
                            _ => return Err(FsError::NotDirectory.into()),
                        }
                    } else if follow_final || trailing_slash {
                        if stop_at_proc_fd
                            && !trailing_slash
                            && matches!(resolved.fs(), MountedFs::Proc(_))
                            && (ProcFs::parse_proc_fd_path(resolved.fs_path()).is_some()
                                || ProcFs::parse_proc_ns_path(resolved.fs_path()).is_some())
                        {
                            // Magic `/proc/<pid>/fd/<n>` or `/proc/<pid>/ns/*`
                            // symlink: stop before following synthetic targets
                            // (`"pipe:[...]"`, `"user:[...]"`) as paths.
                            break;
                        }
                        match resolved.fs().stat(resolved.fs_path()).await {
                            Ok(meta) if meta.kind == NodeKind::Symlink => {
                                symlink_expansions += 1;
                                if symlink_expansions > MAX_SYMLINK_DEPTH {
                                    return Err(FsError::Loop.into());
                                }
                                let target = match resolved.fs() {
                                    MountedFs::Proc(proc_fs) => {
                                        proc_fs.read_link_for(resolved.fs_path(), caller)?
                                    }
                                    fs => fs.read_link(resolved.fs_path()).await?,
                                };
                                if target.is_empty() || target.as_bytes().contains(&0) {
                                    return Err(FsError::Invalid.into());
                                }
                                segments.pop();
                                if target.starts_with('/') {
                                    segments.clear();
                                }
                                if target.ends_with('/') {
                                    trailing_slash = true;
                                }
                                let mut parts: Vec<String> = target
                                    .split('/')
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned)
                                    .collect();
                                parts.reverse();
                                pending.extend(parts);
                            }
                            Ok(meta) if trailing_slash && meta.kind != NodeKind::Directory => {
                                return Err(FsError::NotDirectory.into());
                            }
                            Ok(_) | Err(FsError::NoEntry) => {}
                            Err(error) => return Err(error.into()),
                        }
                    }
                }
            }
        }

        let final_path = build_container_path(&segments);
        Ok((self.resolve(&final_path)?, trailing_slash))
    }

    /// Resolves and stats `raw_path` relative to `base_dir`, returning both
    /// container-visible metadata and the normalized container path. An empty
    /// `raw_path` operates directly on `base_dir` without directory search
    /// (`AT_EMPTY_PATH` on `AT_FDCWD`, `fs/stat.c` `vfs_statx`).
    pub async fn stat_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        creds: &Credentials,
    ) -> Result<(ContainerNodeInfo, String), FsOpError> {
        self.stat_at_for(base_dir, raw_path, follow_final, creds, None)
            .await
    }

    /// Caller-aware variant of [`Self::stat_at`].
    pub async fn stat_at_for(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        creds: &Credentials,
        caller: Option<ProcCaller>,
    ) -> Result<(ContainerNodeInfo, String), FsOpError> {
        let resolved = if raw_path.is_empty() {
            self.resolve(base_dir)?
        } else {
            self.walk_path_for_caller(base_dir, raw_path, follow_final, creds, caller)
                .await?
                .0
        };
        resolved.require_read()?;
        let info = resolved.describe_for(caller).await?;
        Ok((info, resolved.container_path().to_owned()))
    }

    /// Stats an already-resolved container path (used for `fstat` on open
    /// descriptors, including `O_PATH | O_NOFOLLOW` symlink descriptors).
    pub async fn stat_resolved(
        &self,
        container_path: &str,
    ) -> Result<ContainerNodeInfo, FsOpError> {
        let resolved = self.resolve(container_path)?;
        Ok(resolved.describe().await?)
    }

    /// Checks directory search permission (`MAY_EXEC`) for `fchdir(2)`.
    pub async fn can_chdir(
        &self,
        container_path: &str,
        creds: &Credentials,
    ) -> Result<(), FsOpError> {
        let resolved = self.resolve(container_path)?;
        resolved
            .check_permission(creds, permissions::MAY_EXEC)
            .await
    }

    /// Checks access permissions for `raw_path` relative to `base_dir` within
    /// the container's authority ceiling (`fs/open.c` `do_faccessat`).
    pub async fn access_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        check: AccessCheck,
        creds: &Credentials,
    ) -> Result<(), FsOpError> {
        self.access_at_for(base_dir, raw_path, check, creds, None)
            .await
    }

    /// Caller-aware variant of [`Self::access_at`].
    /// Resolves `raw_path` within this container's mount table for attaching an
    /// `inotify` watch, enforcing container `ProcessAuthority` directory `READ`
    /// rights, symlink confinement, and Linux DAC `MAY_READ` permission on
    /// private mounts (`fs/notify/inotify/inotify_user.c` `inotify_find_inode`).
    pub async fn resolve_for_watch(
        &self,
        cwd: &str,
        raw_path: &str,
        follow: bool,
        creds: &Credentials,
        caller: Option<ProcCaller>,
    ) -> Result<(FsWatchHub, helios_hal::fs::NodeId, bool), FsOpError> {
        let (resolved, _) = self
            .walk_path_for_caller(cwd, raw_path, follow, creds, caller)
            .await?;
        resolved.require_read()?;
        if resolved.is_private() {
            resolved
                .check_permission(creds, permissions::MAY_READ)
                .await?;
        }
        let info = resolved.describe_for(caller).await?;
        let hub = resolved.fs().watch_hub().clone();
        Ok((
            hub,
            info.metadata.id,
            info.metadata.kind == NodeKind::Directory,
        ))
    }

    pub async fn access_at_for(
        &self,
        base_dir: &str,
        raw_path: &str,
        check: AccessCheck,
        creds: &Credentials,
        caller: Option<ProcCaller>,
    ) -> Result<(), FsOpError> {
        let eff = if check.use_effective {
            creds.clone()
        } else {
            creds.for_real_access()
        };
        let (resolved, _) = self
            .walk_path_for_caller(base_dir, raw_path, check.follow, &eff, caller)
            .await?;
        let info = resolved.describe_for(caller).await?;
        if check.read {
            resolved.require_read()?;
        }
        if check.write {
            resolved.require_write()?;
        }
        if check.exec
            && info.metadata.kind != NodeKind::Directory
            && !resolved
                .authority_rights()
                .contains(DirectoryAuthorityRights::EXECUTE)
        {
            return Err(FsError::NotPermitted.into());
        }
        if resolved.is_private() {
            let mut want = 0u32;
            if check.read {
                want |= permissions::MAY_READ;
            }
            if check.write {
                want |= permissions::MAY_WRITE;
            }
            if check.exec {
                want |= permissions::MAY_EXEC;
            }
            resolved.check_permission(&eff, want).await?;
        } else if check.exec
            && info.metadata.kind == NodeKind::File
            && (info.unix.permissions & 0o111) == 0
        {
            return Err(FsError::NotPermitted.into());
        }
        Ok(())
    }

    /// Opens or creates a file or directory for Linux `open`/`openat`/`creat`,
    /// returning a VFS node (`ContainerNodeInfo`). Callers supporting pseudo
    /// character devices, PTYs, FIFOs, and `/proc/self/fd/<n>` should use
    /// [`Self::open_descriptor_at`].
    pub async fn open_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        request: OpenRequest,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(ContainerNodeInfo, String, Option<MountHold>), FsOpError> {
        match alloc::boxed::Box::pin(
            self.open_descriptor_at(base_dir, raw_path, request, creds, None, now, payer),
        )
        .await?
        {
            ContainerOpenOutcome::Node {
                info,
                container_path,
                mount_hold,
            } => Ok((info, container_path, mount_hold)),
            _ => Err(FsOpError::NoDevice),
        }
    }

    /// Full Linux `open`/`openat`/`creat` path inside a container, dispatching
    /// `(major, minor)` character devices on non-`MNT_NODEV` mounts, UNIX98
    /// PTY master/slave opens, POSIX named FIFO rendezvous, `/proc/<pid>/fd/<n>`
    /// magic descriptor reopens, and `/proc/sys/kernel/*` `CAP_SYS_ADMIN` gates.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors Linux openat container dispatch (base_dir, path, request, creds, caller, timestamp, storage payer)"
    )]
    pub async fn open_descriptor_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        request: OpenRequest,
        creds: &Credentials,
        caller: Option<ProcCaller>,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<ContainerOpenOutcome, FsOpError> {
        let follow_final = !(request.nofollow || (request.create && request.exclusive));
        let stop_at_proc_fd = !request.path_only && follow_final;
        let (resolved, trailing_slash) = self
            .walk_path_inner(
                base_dir,
                raw_path,
                follow_final,
                creds,
                caller,
                stop_at_proc_fd,
            )
            .await?;

        if stop_at_proc_fd
            && !trailing_slash
            && let MountedFs::Proc(proc_fs) = resolved.fs()
        {
            if let Some((pid, fd)) = ProcFs::parse_proc_fd_path(resolved.fs_path()) {
                // Verify the target `/proc/<pid>/fd/<fd>` entry exists.
                let _ = resolved.fs().stat(resolved.fs_path()).await?;
                return Ok(ContainerOpenOutcome::ProcFd {
                    pid,
                    fd,
                    container_path: resolved.container_path().to_owned(),
                });
            }
            if let Some((pid, kind, for_children)) = ProcFs::parse_proc_ns_path(resolved.fs_path())
            {
                let nsfd = proc_fs.open_proc_ns(pid, kind, for_children)?;
                return Ok(ContainerOpenOutcome::NsFd(nsfd));
            }
        }

        let existing = resolved.fs().stat(resolved.fs_path()).await;

        if request.path_only {
            let meta = existing?;
            if (request.directory || trailing_slash) && meta.kind != NodeKind::Directory {
                return Err(FsError::NotDirectory.into());
            }
            let info = resolved.describe_for(caller).await?;
            return Ok(ContainerOpenOutcome::Node {
                info,
                container_path: resolved.container_path().to_owned(),
                mount_hold: resolved.mount_hold(),
            });
        }

        if request.create && request.exclusive && existing.is_ok() {
            return Err(FsError::Exists.into());
        }

        match existing {
            Ok(meta) => {
                if meta.kind == NodeKind::Symlink {
                    return Err(FsError::Loop.into());
                }
                if matches!(meta.kind, NodeKind::CharacterDevice | NodeKind::BlockDevice) {
                    if request.directory || trailing_slash {
                        return Err(FsError::NotDirectory.into());
                    }
                    if !resolved.flags().opens_devices() {
                        // `fs/namei.c` `may_open_dev`: `MNT_NODEV` returns `EACCES`.
                        return Err(FsError::NotPermitted.into());
                    }
                    if request.read {
                        resolved.require_read()?;
                    }
                    if request.write {
                        resolved.require_write()?;
                    }
                    let mut want = 0u32;
                    if request.read {
                        want |= permissions::MAY_READ;
                    }
                    if request.write {
                        want |= permissions::MAY_WRITE;
                    }
                    resolved.check_permission(creds, want).await?;
                    if meta.kind == NodeKind::BlockDevice {
                        return Err(FsOpError::NoDevice);
                    }
                    let info = resolved.describe_for(caller).await?;
                    let dev_num = DeviceNumber::decode(info.rdev as u32);
                    let dev = info.metadata.id.device.raw();
                    let ino = info.metadata.id.inode;
                    let uid = info.unix.uid;
                    let gid = info.unix.gid;
                    let mode = info.unix.permissions;
                    let make_pseudo = |kind: PseudoDeviceKind| {
                        let mut p = PseudoDevice::new(kind, request.read, request.write);
                        p.dev = dev;
                        p.ino = ino;
                        p.rdev = info.rdev;
                        p.uid = uid;
                        p.gid = gid;
                        p.mode = mode;
                        ContainerOpenOutcome::PseudoDevice(p)
                    };
                    return match (dev_num.major(), dev_num.minor()) {
                        (CHAR_MAJOR_MEM, CHAR_MINOR_NULL) => {
                            Ok(make_pseudo(PseudoDeviceKind::Null))
                        }
                        (CHAR_MAJOR_MEM, CHAR_MINOR_ZERO) => {
                            Ok(make_pseudo(PseudoDeviceKind::Zero))
                        }
                        (CHAR_MAJOR_MEM, CHAR_MINOR_FULL) => {
                            Ok(make_pseudo(PseudoDeviceKind::Full))
                        }
                        (CHAR_MAJOR_MEM, CHAR_MINOR_RANDOM) => {
                            Ok(make_pseudo(PseudoDeviceKind::Random))
                        }
                        (CHAR_MAJOR_MEM, CHAR_MINOR_URANDOM) => {
                            Ok(make_pseudo(PseudoDeviceKind::Urandom))
                        }
                        (CHAR_MAJOR_TTY, CHAR_MINOR_TTY) => {
                            Ok(ContainerOpenOutcome::ControllingTty {
                                is_console: false,
                                dev,
                                ino,
                                uid,
                                gid,
                                mode,
                            })
                        }
                        (CHAR_MAJOR_TTY, CHAR_MINOR_CONSOLE) => {
                            Ok(ContainerOpenOutcome::ControllingTty {
                                is_console: true,
                                dev,
                                ino,
                                uid,
                                gid,
                                mode,
                            })
                        }
                        (CHAR_MAJOR_TTY, CHAR_MINOR_PTMX) => {
                            let master = self
                                .ptys
                                .allocate(creds.user.effective, creds.group.effective)?;
                            Ok(ContainerOpenOutcome::PtyMaster(master))
                        }
                        (CHAR_MAJOR_UNIX98_PTY_SLAVE, minor) => {
                            let Some(pair) = self.ptys.get(minor) else {
                                return Err(FsOpError::NoDevice);
                            };
                            match pair.open_slave() {
                                Ok(slave) => Ok(ContainerOpenOutcome::PtySlave {
                                    slave,
                                    noctty: request.noctty,
                                }),
                                Err(PtyError::Locked | PtyError::Closed | PtyError::WouldBlock) => {
                                    Err(FsError::Io.into())
                                }
                            }
                        }
                        (CHAR_MAJOR_DRM, CHAR_MINOR_DRM_RENDER_BASE) => {
                            Ok(ContainerOpenOutcome::DrmRenderNode {
                                dev,
                                ino,
                                uid,
                                gid,
                                mode,
                            })
                        }
                        _ => Err(FsOpError::NoDevice),
                    };
                }
                if meta.kind == NodeKind::Fifo {
                    if request.directory || trailing_slash {
                        return Err(FsError::NotDirectory.into());
                    }
                    if request.read {
                        resolved.require_read()?;
                    }
                    if request.write {
                        resolved.require_write()?;
                    }
                    let mut want = 0u32;
                    if request.read {
                        want |= permissions::MAY_READ;
                    }
                    if request.write {
                        want |= permissions::MAY_WRITE;
                    }
                    resolved.check_permission(creds, want).await?;
                    let info = resolved.describe_for(caller).await?;
                    let key = FifoKey::new(info.metadata.id.device, info.metadata.id.inode);
                    let pipe = self.fifos.get_or_create(
                        key,
                        info.unix.uid,
                        info.unix.gid,
                        info.unix.permissions,
                    );
                    return match (request.read, request.write, request.nonblock) {
                        (true, true, _) => {
                            Ok(ContainerOpenOutcome::FifoReadWrite(pipe.open_rdwr()))
                        }
                        (true, false, true) => {
                            Ok(ContainerOpenOutcome::FifoRead(pipe.open_read_nonblock()))
                        }
                        (true, false, false) => Ok(ContainerOpenOutcome::FifoRead(
                            pipe.open_read_blocking().await,
                        )),
                        (false, true, true) => pipe
                            .open_write_nonblock()
                            .map(ContainerOpenOutcome::FifoWrite)
                            .map_err(|_| FsOpError::NoDevice),
                        (false, true, false) => Ok(ContainerOpenOutcome::FifoWrite(
                            pipe.open_write_blocking().await,
                        )),
                        (false, false, _) => Err(FsError::Invalid.into()),
                    };
                }
                if meta.kind == NodeKind::Directory {
                    if request.write || request.truncate {
                        return Err(FsError::IsDirectory.into());
                    }
                    resolved.require_read()?;
                    resolved
                        .check_permission(creds, permissions::MAY_READ)
                        .await?;
                } else {
                    if request.directory || trailing_slash {
                        return Err(FsError::NotDirectory.into());
                    }
                    if request.read {
                        resolved.require_read()?;
                    }
                    if request.write || request.truncate {
                        resolved.require_write()?;
                    }
                    let is_proc = matches!(resolved.fs(), MountedFs::Proc(_));
                    if is_proc && (request.write || request.truncate) {
                        if let MountedFs::Proc(proc_fs) = resolved.fs()
                            && let Some(pid) = ProcFs::parse_oom_score_adj_path(resolved.fs_path())
                        {
                            if proc_fs.registry().process(pid).is_none() {
                                return Err(FsError::NoEntry.into());
                            }
                            let mut want = permissions::MAY_WRITE;
                            if request.read {
                                want |= permissions::MAY_READ;
                            }
                            resolved.check_permission(creds, want).await?;
                        } else if let MountedFs::Proc(proc_fs) = resolved.fs()
                            && let Some((pid, _)) =
                                ProcFs::parse_userns_file_path(resolved.fs_path())
                        {
                            if proc_fs.registry().process(pid).is_none() {
                                return Err(FsError::NoEntry.into());
                            }
                        } else if ProcFs::writable_sysctl(resolved.fs_path()).is_none()
                            || !creds.capabilities.has_effective(CAP_SYS_ADMIN)
                        {
                            return Err(FsOpError::PermissionDenied);
                        }
                    } else {
                        let mut want = 0u32;
                        if request.read {
                            want |= permissions::MAY_READ;
                        }
                        if request.write || request.truncate {
                            want |= permissions::MAY_WRITE;
                        }
                        resolved.check_permission(creds, want).await?;
                    }
                    if request.truncate && !is_proc {
                        resolved.strip_privs_on_write(creds, now, payer).await?;
                    }
                    let mut flags = OpenFlags::empty();
                    if request.truncate {
                        flags |= OpenFlags::TRUNCATE;
                    }
                    resolved
                        .fs()
                        .open(resolved.fs_path(), flags, now, payer)
                        .await?;
                    if request.truncate && !is_proc {
                        self.page_cache
                            .truncate(crate::FileCacheKey::new(meta.id.device, meta.id.inode), 0);
                    }
                }
            }
            Err(FsError::NoEntry) => {
                if !request.create {
                    return Err(FsError::NoEntry.into());
                }
                if trailing_slash {
                    return Err(FsError::IsDirectory.into());
                }
                if request.directory {
                    return Err(FsError::NotDirectory.into());
                }
                resolved.require_mutate_dir()?;
                if request.write {
                    resolved.require_write()?;
                }
                let parent_meta = self
                    .check_parent_permission(
                        resolved.container_path(),
                        creds,
                        permissions::MAY_WRITE | permissions::MAY_EXEC,
                    )
                    .await?;
                let mut flags = OpenFlags::CREATE;
                if request.exclusive {
                    flags |= OpenFlags::EXCLUSIVE;
                }
                if request.truncate {
                    flags |= OpenFlags::TRUNCATE;
                }
                if resolved.is_private() {
                    let attrs = BtrfsAttributes {
                        permissions: sanitize_create_mode(request.mode, parent_meta, creds),
                        uid: creds.user.effective,
                        gid: creds.group.effective,
                        umask: request.umask,
                    };
                    resolved
                        .fs()
                        .open_unix(resolved.fs_path(), flags, attrs, now, payer)
                        .await
                        .map_err(unix_to_op)?;
                } else {
                    resolved
                        .fs()
                        .open(resolved.fs_path(), flags, now, payer)
                        .await?;
                    resolved.fs().apply_created_permissions(
                        resolved.fs_path(),
                        (request.mode & 0o777) & !request.umask,
                        now,
                    );
                }
            }
            Err(error) => return Err(error.into()),
        }

        let info = resolved.describe_for(caller).await?;
        Ok(ContainerOpenOutcome::Node {
            info,
            container_path: resolved.container_path().to_owned(),
            mount_hold: resolved.mount_hold(),
        })
    }

    /// Reads up to `max_bytes` from `container_path` at `offset`.
    pub async fn read_at(
        &self,
        container_path: &str,
        offset: u64,
        max_bytes: usize,
    ) -> Result<Bytes, FsOpError> {
        let resolved = self.resolve(container_path)?;
        resolved.require_read()?;
        Ok(resolved
            .fs()
            .read_at(resolved.fs_path(), offset, max_bytes)
            .await?)
    }

    /// Writes `bytes` to `container_path` at `position`, stripping set-id bits
    /// and `security.capability` on private mounts (`fs/inode.c`
    /// `file_remove_privs`).
    pub async fn write_at(
        &self,
        container_path: &str,
        position: WritePosition,
        bytes: &[u8],
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<Landed, FsOpError> {
        self.write_at_with_userns(container_path, position, bytes, creds, None, now, payer)
            .await
    }

    /// Writes `bytes` to `container_path` at `position` with optional
    /// caller [`UserNamespace`] context for `/proc/<pid>/{uid_map,gid_map,setgroups}`.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors ContainerFilesystem::write_at with optional caller UserNamespace for /proc userns map writes"
    )]
    pub async fn write_at_with_userns(
        &self,
        container_path: &str,
        position: WritePosition,
        bytes: &[u8],
        creds: &Credentials,
        caller_user_ns: Option<&UserNamespace>,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<Landed, FsOpError> {
        let resolved = self.resolve(container_path)?;
        resolved.require_write()?;
        let is_proc = matches!(resolved.fs(), MountedFs::Proc(_));
        if is_proc {
            if let MountedFs::Proc(proc_fs) = resolved.fs()
                && let Some(pid) = ProcFs::parse_oom_score_adj_path(resolved.fs_path())
            {
                resolved
                    .check_permission(creds, permissions::MAY_WRITE)
                    .await?;
                proc_fs.write_oom_score_adj(pid, bytes, creds)?;
                return Ok(Landed {
                    offset: 0,
                    len: bytes.len(),
                });
            }
            if let MountedFs::Proc(proc_fs) = resolved.fs()
                && let Some((pid, userns_file)) = ProcFs::parse_userns_file_path(resolved.fs_path())
            {
                let fallback_ns;
                let writer_ns = match caller_user_ns {
                    Some(ns) => ns,
                    None => {
                        fallback_ns = UserNamespace::default();
                        &fallback_ns
                    }
                };
                proc_fs
                    .write_userns_file(pid, userns_file, bytes, creds, writer_ns)
                    .map_err(unix_to_op)?;
                return Ok(Landed {
                    offset: 0,
                    len: bytes.len(),
                });
            }
            if ProcFs::writable_sysctl(resolved.fs_path()).is_none()
                || !creds.capabilities.has_effective(CAP_SYS_ADMIN)
            {
                return Err(FsOpError::PermissionDenied);
            }
        }
        let landed = write_with(
            resolved.fs(),
            resolved.fs_path(),
            position,
            bytes.len(),
            now,
            payer,
            |at, destination| {
                destination.copy_from_slice(&bytes[at..at + destination.len()]);
            },
        )
        .await?;
        if landed.len > 0 && !is_proc {
            if self.page_cache.has_cached_or_in_flight()
                && let Ok(meta) = resolved.fs().stat(resolved.fs_path()).await
            {
                self.page_cache.invalidate_range(
                    crate::FileCacheKey::new(meta.id.device, meta.id.inode),
                    landed.offset,
                    landed.len as u64,
                );
            }
            resolved.strip_privs_on_write(creds, now, payer).await?;
        }
        Ok(landed)
    }

    /// Truncates or zero-extends an open file at `container_path`.
    pub async fn set_size(
        &self,
        container_path: &str,
        size: u64,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let resolved = self.resolve(container_path)?;
        resolved.require_write()?;
        let is_proc = matches!(resolved.fs(), MountedFs::Proc(_));
        if is_proc {
            if ProcFs::parse_oom_score_adj_path(resolved.fs_path()).is_some() {
                resolved
                    .check_permission(creds, permissions::MAY_WRITE)
                    .await?;
            } else if ProcFs::parse_userns_file_path(resolved.fs_path()).is_some() {
                // Allowed for truncation before single-write map update.
            } else if ProcFs::writable_sysctl(resolved.fs_path()).is_none()
                || !creds.capabilities.has_effective(CAP_SYS_ADMIN)
            {
                return Err(FsOpError::PermissionDenied);
            }
        } else {
            resolved.strip_privs_on_write(creds, now, payer).await?;
        }
        resolved
            .fs()
            .set_size(resolved.fs_path(), size, now, payer)
            .await?;
        if !is_proc
            && self.page_cache.has_cached_or_in_flight()
            && let Ok(meta) = resolved.fs().stat(resolved.fs_path()).await
        {
            self.page_cache.truncate(
                crate::FileCacheKey::new(meta.id.device, meta.id.inode),
                size,
            );
        }
        Ok(())
    }

    /// Truncates or zero-extends the file at `raw_path` relative to `base_dir`.
    pub async fn set_size_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        size: u64,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let (resolved, _) = self.walk_path_for(base_dir, raw_path, true, creds).await?;
        resolved.require_write()?;
        let is_proc = matches!(resolved.fs(), MountedFs::Proc(_));
        if is_proc {
            if ProcFs::parse_oom_score_adj_path(resolved.fs_path()).is_some() {
                resolved
                    .check_permission(creds, permissions::MAY_WRITE)
                    .await?;
            } else if ProcFs::parse_userns_file_path(resolved.fs_path()).is_some() {
                // Allowed for truncation before single-write map update.
            } else if ProcFs::writable_sysctl(resolved.fs_path()).is_none()
                || !creds.capabilities.has_effective(CAP_SYS_ADMIN)
            {
                return Err(FsOpError::PermissionDenied);
            }
        } else {
            resolved
                .check_permission(creds, permissions::MAY_WRITE)
                .await?;
            resolved.strip_privs_on_write(creds, now, payer).await?;
        }
        resolved
            .fs()
            .set_size(resolved.fs_path(), size, now, payer)
            .await?;
        if !is_proc
            && self.page_cache.has_cached_or_in_flight()
            && let Ok(meta) = resolved.fs().stat(resolved.fs_path()).await
        {
            self.page_cache.truncate(
                crate::FileCacheKey::new(meta.id.device, meta.id.inode),
                size,
            );
        }
        Ok(())
    }

    /// Updates access/modified timestamps at `raw_path` relative to `base_dir`.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors Linux utimensat container dispatch (base_dir, path, follow, timestamps, creds, now, storage payer)"
    )]
    pub async fn set_times_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        access: TimeUpdate,
        modified: TimeUpdate,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let (resolved, _) = self
            .walk_path_for(base_dir, raw_path, follow_final, creds)
            .await?;
        if access == TimeUpdate::Omit && modified == TimeUpdate::Omit {
            let _ = resolved.fs().stat(resolved.fs_path()).await?;
            return Ok(());
        }
        resolved.require_write()?;
        if resolved.is_private() {
            let meta = resolved.inode_meta().await?;
            let acl = resolved.access_acl().await;
            permissions::check_utimens(creds, meta, acl.as_deref(), access, modified)?;
        }
        Ok(resolved
            .fs()
            .set_times(
                resolved.fs_path(),
                resolve_time_update(access, now),
                resolve_time_update(modified, now),
                now,
                payer,
            )
            .await?)
    }

    /// Updates access/modified timestamps on an already-resolved container path.
    pub async fn set_times_resolved(
        &self,
        container_path: &str,
        access: TimeUpdate,
        modified: TimeUpdate,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let resolved = self.resolve(container_path)?;
        if access == TimeUpdate::Omit && modified == TimeUpdate::Omit {
            return Ok(());
        }
        resolved.require_write()?;
        if resolved.is_private() {
            let meta = resolved.inode_meta().await?;
            let acl = resolved.access_acl().await;
            permissions::check_utimens(creds, meta, acl.as_deref(), access, modified)?;
        }
        Ok(resolved
            .fs()
            .set_times(
                resolved.fs_path(),
                resolve_time_update(access, now),
                resolve_time_update(modified, now),
                now,
                payer,
            )
            .await?)
    }

    /// Syncs data (and metadata if `!data_only`) for `container_path`.
    pub async fn sync(&self, container_path: &str, data_only: bool) -> Result<(), FsOpError> {
        let resolved = self.resolve(container_path)?;
        if data_only {
            Ok(resolved.fs().sync_data(resolved.fs_path()).await?)
        } else {
            Ok(resolved.fs().sync(resolved.fs_path()).await?)
        }
    }

    /// Reads the symbolic link target at `raw_path` relative to `base_dir`.
    pub async fn read_link_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        creds: &Credentials,
    ) -> Result<String, FsOpError> {
        self.read_link_at_for(base_dir, raw_path, creds, None).await
    }

    /// Caller-aware variant of [`Self::read_link_at`].
    pub async fn read_link_at_for(
        &self,
        base_dir: &str,
        raw_path: &str,
        creds: &Credentials,
        caller: Option<ProcCaller>,
    ) -> Result<String, FsOpError> {
        let (resolved, trailing_slash) = self
            .walk_path_for_caller(base_dir, raw_path, false, creds, caller)
            .await?;
        resolved.require_read()?;
        if trailing_slash {
            return Err(FsError::Invalid.into());
        }
        match resolved.fs() {
            MountedFs::Proc(proc_fs) => Ok(proc_fs.read_link_for(resolved.fs_path(), caller)?),
            fs => Ok(fs.read_link(resolved.fs_path()).await?),
        }
    }

    /// Reads the symbolic link target for an already-resolved container path
    /// (used by `readlinkat(fd, "", ...)` on an `O_PATH | O_NOFOLLOW` symlink).
    pub async fn read_link_resolved(&self, container_path: &str) -> Result<String, FsOpError> {
        self.read_link_resolved_for(container_path, None).await
    }

    /// Caller-aware variant of [`Self::read_link_resolved`].
    pub async fn read_link_resolved_for(
        &self,
        container_path: &str,
        caller: Option<ProcCaller>,
    ) -> Result<String, FsOpError> {
        let resolved = self.resolve(container_path)?;
        resolved.require_read()?;
        match resolved.fs() {
            MountedFs::Proc(proc_fs) => Ok(proc_fs.read_link_for(resolved.fs_path(), caller)?),
            fs => Ok(fs.read_link(resolved.fs_path()).await?),
        }
    }

    /// Creates a directory at `raw_path` relative to `base_dir`.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors Linux mkdirat container dispatch (base_dir, path, mode, umask, creds, now, storage payer)"
    )]
    pub async fn mkdir_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        mode: u32,
        umask: u32,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        if matches!(last_raw_component(raw_path), None | Some(".") | Some("..")) {
            return Err(FsError::Exists.into());
        }
        let (resolved, _) = self.walk_path_for(base_dir, raw_path, false, creds).await?;
        resolved.require_mutate_dir()?;
        self.check_parent_permission(
            resolved.container_path(),
            creds,
            permissions::MAY_WRITE | permissions::MAY_EXEC,
        )
        .await?;
        if resolved.is_private() {
            let attrs = BtrfsAttributes {
                permissions: mode & (0o777 | permissions::S_ISVTX),
                uid: creds.user.effective,
                gid: creds.group.effective,
                umask,
            };
            resolved
                .fs()
                .create_directory_unix(resolved.fs_path(), attrs, now, payer)
                .await
                .map_err(unix_to_op)?;
        } else {
            resolved
                .fs()
                .create_directory(resolved.fs_path(), now, payer)
                .await?;
            resolved.fs().apply_created_permissions(
                resolved.fs_path(),
                (mode & 0o777) & !umask,
                now,
            );
        }
        Ok(())
    }

    /// Creates a regular file, FIFO, socket, or device node (`mknod`/`mknodat`).
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors Linux mknodat container dispatch (base_dir, path, kind, mode, umask, rdev, creds, now, storage payer)"
    )]
    pub async fn mknod_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        kind: NodeKind,
        mode: u32,
        umask: u32,
        rdev: u64,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        if matches!(last_raw_component(raw_path), None | Some(".") | Some("..")) {
            return Err(FsError::Exists.into());
        }
        let (resolved, trailing_slash) =
            self.walk_path_for(base_dir, raw_path, false, creds).await?;
        if trailing_slash {
            return Err(FsError::IsDirectory.into());
        }
        resolved.require_mutate_dir()?;
        if !resolved.is_private()
            && matches!(kind, NodeKind::CharacterDevice | NodeKind::BlockDevice)
        {
            return Err(FsOpError::PermissionDenied);
        }
        let parent_meta = self
            .check_parent_permission(
                resolved.container_path(),
                creds,
                permissions::MAY_WRITE | permissions::MAY_EXEC,
            )
            .await?;
        let attrs = BtrfsAttributes {
            permissions: sanitize_create_mode(mode, parent_meta, creds),
            uid: creds.user.effective,
            gid: creds.group.effective,
            umask,
        };
        match kind {
            NodeKind::File => {
                if resolved.is_private() {
                    resolved
                        .fs()
                        .open_unix(
                            resolved.fs_path(),
                            OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
                            attrs,
                            now,
                            payer,
                        )
                        .await
                        .map_err(unix_to_op)?;
                } else {
                    resolved
                        .fs()
                        .open(
                            resolved.fs_path(),
                            OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
                            now,
                            payer,
                        )
                        .await?;
                    resolved.fs().apply_created_permissions(
                        resolved.fs_path(),
                        (mode & 0o777) & !umask,
                        now,
                    );
                }
            }
            NodeKind::Fifo => {
                resolved
                    .fs()
                    .create_special(resolved.fs_path(), Special::Fifo, attrs, now)
                    .await
                    .map_err(unix_to_op)?;
            }
            NodeKind::Socket => {
                resolved
                    .fs()
                    .create_special(resolved.fs_path(), Special::Socket, attrs, now)
                    .await
                    .map_err(unix_to_op)?;
            }
            NodeKind::CharacterDevice => {
                let dev = DeviceNumber::decode(rdev as u32);
                resolved
                    .fs()
                    .create_special(resolved.fs_path(), Special::CharDevice(dev), attrs, now)
                    .await
                    .map_err(unix_to_op)?;
            }
            NodeKind::BlockDevice => {
                let dev = DeviceNumber::decode(rdev as u32);
                resolved
                    .fs()
                    .create_special(resolved.fs_path(), Special::BlockDevice(dev), attrs, now)
                    .await
                    .map_err(unix_to_op)?;
            }
            _ => return Err(FsError::Invalid.into()),
        }
        Ok(())
    }

    /// Creates a pathname `AF_UNIX` socket node (`NodeKind::Socket` / `S_IFSOCK`)
    /// inside this container's VFS with mode `0o777 & !umask`, refusing to
    /// override any explicitly configured cross-ABI `socket_bridges` entry, and
    /// returns the created node's stable `(device, inode)` key.
    pub async fn create_unix_socket_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        umask: u32,
        creds: &Credentials,
        now: u64,
        socket_bridges: &BTreeMap<String, crate::IpcConnector>,
    ) -> Result<(u64, u64), u64> {
        if matches!(last_raw_component(raw_path), None | Some(".") | Some("..")) {
            return Err(helios_linux::syscall::EADDRINUSE);
        }
        let (resolved, trailing_slash) = self
            .walk_path_for(base_dir, raw_path, false, creds)
            .await
            .map_err(helios_linux::syscall::fs_op_errno)?;
        if trailing_slash {
            return if resolved.fs().stat(resolved.fs_path()).await.is_ok() {
                Err(helios_linux::syscall::EADDRINUSE)
            } else {
                Err(helios_linux::syscall::ENOENT)
            };
        }
        if socket_bridges.contains_key(resolved.container_path()) {
            return Err(helios_linux::syscall::EADDRINUSE);
        }
        resolved
            .require_mutate_dir()
            .map_err(|err| helios_linux::syscall::fs_op_errno(err.into()))?;
        let parent_meta = self
            .check_parent_permission(
                resolved.container_path(),
                creds,
                permissions::MAY_WRITE | permissions::MAY_EXEC,
            )
            .await
            .map_err(helios_linux::syscall::fs_op_errno)?;
        let attrs = BtrfsAttributes {
            permissions: sanitize_create_mode(0o777, parent_meta, creds),
            uid: creds.user.effective,
            gid: creds.group.effective,
            umask,
        };
        resolved
            .fs()
            .create_special(resolved.fs_path(), Special::Socket, attrs, now)
            .await
            .map_err(|err| match unix_to_op(err) {
                FsOpError::Fs(FsError::Exists) => helios_linux::syscall::EADDRINUSE,
                other => helios_linux::syscall::fs_op_errno(other),
            })?;
        let md = resolved
            .fs()
            .stat(resolved.fs_path())
            .await
            .map_err(|err| helios_linux::syscall::fs_op_errno(err.into()))?;
        Ok((md.id.device.raw(), md.id.inode))
    }

    /// Resolves a pathname `AF_UNIX` socket inside this container's VFS
    /// (following symlinks strictly within the container rootfs), checks that
    /// the target is `NodeKind::Socket` (returning `ECONNREFUSED` otherwise)
    /// and that `creds` holds write permission on the socket node, and returns
    /// its stable `(device, inode)` key.
    pub async fn lookup_unix_socket_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        creds: &Credentials,
    ) -> Result<(u64, u64), u64> {
        let (resolved, trailing_slash) = self
            .walk_path_for(base_dir, raw_path, true, creds)
            .await
            .map_err(helios_linux::syscall::fs_op_errno)?;
        if trailing_slash {
            return Err(helios_linux::syscall::fs_op_errno(
                FsError::NotDirectory.into(),
            ));
        }
        let md = resolved
            .fs()
            .stat(resolved.fs_path())
            .await
            .map_err(|err| helios_linux::syscall::fs_op_errno(err.into()))?;
        if md.kind != NodeKind::Socket {
            return Err(helios_linux::syscall::ECONNREFUSED);
        }
        resolved
            .check_permission(creds, permissions::MAY_WRITE)
            .await
            .map_err(helios_linux::syscall::fs_op_errno)?;
        Ok((md.id.device.raw(), md.id.inode))
    }

    /// Unlinks a file (`remove_dir == false`) or removes an empty directory
    /// (`remove_dir == true`) at `raw_path` relative to `base_dir`.
    pub async fn unlink_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        remove_dir: bool,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        match last_raw_component(raw_path) {
            None => {
                return Err(if remove_dir {
                    FsError::Busy.into()
                } else {
                    FsError::IsDirectory.into()
                });
            }
            Some(".") => {
                return Err(if remove_dir {
                    FsError::Invalid.into()
                } else {
                    FsError::IsDirectory.into()
                });
            }
            Some("..") => {
                return Err(if remove_dir {
                    FsError::NotEmpty.into()
                } else {
                    FsError::IsDirectory.into()
                });
            }
            Some(_) => {}
        }
        let (resolved, _) = self.walk_path_for(base_dir, raw_path, false, creds).await?;
        if remove_dir {
            if resolved.is_mount_root() {
                return Err(FsError::Busy.into());
            }
            resolved.require_mutate_dir()?;
            let parent_meta = self
                .check_parent_permission(
                    resolved.container_path(),
                    creds,
                    permissions::MAY_WRITE | permissions::MAY_EXEC,
                )
                .await?;
            let meta = resolved.fs().stat(resolved.fs_path()).await?;
            if meta.kind != NodeKind::Directory {
                return Err(FsError::NotDirectory.into());
            }
            if let Some(parent_meta) = parent_meta {
                let child_meta = resolved.inode_meta().await?;
                permissions::check_sticky(creds, parent_meta, child_meta.uid)?;
            }
            Ok(resolved
                .fs()
                .remove_directory(resolved.fs_path(), now, payer)
                .await?)
        } else {
            resolved.require_mutate_dir()?;
            let parent_meta = self
                .check_parent_permission(
                    resolved.container_path(),
                    creds,
                    permissions::MAY_WRITE | permissions::MAY_EXEC,
                )
                .await?;
            let meta = resolved.fs().stat(resolved.fs_path()).await?;
            if meta.kind == NodeKind::Directory {
                return Err(FsError::IsDirectory.into());
            }
            if let Some(parent_meta) = parent_meta {
                let child_meta = resolved.inode_meta().await?;
                permissions::check_sticky(creds, parent_meta, child_meta.uid)?;
            }
            Ok(resolved.fs().unlink(resolved.fs_path(), now, payer).await?)
        }
    }

    /// Renames `old_raw` (relative to `old_base`) to `new_raw` (relative to
    /// `new_base`) within the same container mount.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors Linux renameat2 container dispatch (old/new base and path, mode, creds, now, storage payer)"
    )]
    pub async fn rename_at(
        &self,
        old_base: &str,
        old_raw: &str,
        new_base: &str,
        new_raw: &str,
        mode: RenameMode,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        if matches!(last_raw_component(old_raw), None | Some(".") | Some(".."))
            || matches!(last_raw_component(new_raw), None | Some(".") | Some(".."))
        {
            return Err(FsError::Busy.into());
        }
        let (old_resolved, old_slash) = self.walk_path_for(old_base, old_raw, false, creds).await?;
        let (new_resolved, new_slash) = self.walk_path_for(new_base, new_raw, false, creds).await?;
        let old_meta = old_resolved.fs().stat(old_resolved.fs_path()).await?;
        if (old_slash || new_slash) && old_meta.kind != NodeKind::Directory {
            return Err(FsError::NotDirectory.into());
        }
        if !old_resolved.same_mount(&new_resolved) {
            return Err(FsError::CrossDevice.into());
        }
        if old_resolved.is_mount_root() || new_resolved.is_mount_root() {
            return Err(FsError::Busy.into());
        }
        old_resolved.require_mutate_dir()?;
        new_resolved.require_mutate_dir()?;
        let old_parent_meta = self
            .check_parent_permission(
                old_resolved.container_path(),
                creds,
                permissions::MAY_WRITE | permissions::MAY_EXEC,
            )
            .await?;
        let new_parent_meta = self
            .check_parent_permission(
                new_resolved.container_path(),
                creds,
                permissions::MAY_WRITE | permissions::MAY_EXEC,
            )
            .await?;
        let old_parent = crate::parent_path(old_resolved.container_path());
        let new_parent = crate::parent_path(new_resolved.container_path());
        let dst_exists = new_resolved.fs().stat(new_resolved.fs_path()).await.is_ok();
        if mode == RenameMode::NoReplace && dst_exists {
            // `fs/namei.c` `do_renameat2`: `RENAME_NOREPLACE` fails with
            // `EEXIST` before checking sticky-bit deletion rights on the
            // existing target.
            return Err(FsError::Exists.into());
        }
        if mode == RenameMode::Exchange && !dst_exists {
            return Err(FsError::NoEntry.into());
        }
        if let Some(old_parent_meta) = old_parent_meta {
            let src_unix = old_resolved.inode_meta().await?;
            permissions::check_sticky(creds, old_parent_meta, src_unix.uid)?;
            if src_unix.kind == NodeKind::Directory && old_parent != new_parent {
                old_resolved
                    .check_permission(creds, permissions::MAY_WRITE)
                    .await?;
            }
        }
        if let Some(new_parent_meta) = new_parent_meta
            && dst_exists
        {
            let dst_unix = new_resolved.inode_meta().await?;
            permissions::check_sticky(creds, new_parent_meta, dst_unix.uid)?;
            if mode == RenameMode::Exchange
                && dst_unix.kind == NodeKind::Directory
                && old_parent != new_parent
            {
                // `fs/namei.c` `vfs_rename`: exchanging a directory across
                // parents rewrites its `..` entry, requiring `MAY_WRITE` on it.
                new_resolved
                    .check_permission(creds, permissions::MAY_WRITE)
                    .await?;
            }
        }
        Ok(old_resolved
            .fs()
            .rename(
                old_resolved.fs_path(),
                new_resolved.fs_path(),
                mode,
                now,
                payer,
            )
            .await?)
    }

    /// Creates a hard link from `old_raw` (or `old_base` when `empty_old`) to
    /// `new_raw` within the same container mount.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors Linux linkat container dispatch (old/new base and path, flags, creds, now, storage payer)"
    )]
    pub async fn link_at(
        &self,
        old_base: &str,
        old_raw: &str,
        new_base: &str,
        new_raw: &str,
        follow_old: bool,
        empty_old: bool,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        if matches!(last_raw_component(new_raw), None | Some(".") | Some("..")) {
            return Err(FsError::Exists.into());
        }
        let old_resolved = if empty_old {
            self.resolve(old_base)?
        } else {
            self.walk_path_for(old_base, old_raw, follow_old, creds)
                .await?
                .0
        };
        let (new_resolved, new_slash) = self.walk_path_for(new_base, new_raw, false, creds).await?;
        if new_slash {
            return match new_resolved.fs().stat(new_resolved.fs_path()).await {
                Ok(_) => Err(FsError::Exists.into()),
                Err(_) => Err(FsError::NoEntry.into()),
            };
        }
        if !old_resolved.same_mount(&new_resolved) {
            return Err(FsError::CrossDevice.into());
        }
        old_resolved.require_read()?;
        new_resolved.require_mutate_dir()?;
        self.check_parent_permission(
            new_resolved.container_path(),
            creds,
            permissions::MAY_WRITE | permissions::MAY_EXEC,
        )
        .await?;
        if old_resolved.is_private() {
            let old_meta = old_resolved.inode_meta().await?;
            if old_meta.kind == NodeKind::Directory {
                return Err(FsOpError::PermissionDenied);
            }
        }
        Ok(old_resolved
            .fs()
            .link(old_resolved.fs_path(), new_resolved.fs_path(), now, payer)
            .await?)
    }

    /// Creates a symbolic link at `raw_path` (relative to `base_dir`) pointing
    /// to `target`.
    pub async fn symlink_at(
        &self,
        target: &str,
        base_dir: &str,
        raw_path: &str,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        if target.is_empty() {
            return Err(FsError::NoEntry.into());
        }
        if matches!(last_raw_component(raw_path), None | Some(".") | Some("..")) {
            return Err(FsError::Exists.into());
        }
        let (resolved, trailing_slash) =
            self.walk_path_for(base_dir, raw_path, false, creds).await?;
        if trailing_slash {
            return match resolved.fs().stat(resolved.fs_path()).await {
                Ok(_) => Err(FsError::Exists.into()),
                Err(_) => Err(FsError::NoEntry.into()),
            };
        }
        resolved.require_mutate_dir()?;
        self.check_parent_permission(
            resolved.container_path(),
            creds,
            permissions::MAY_WRITE | permissions::MAY_EXEC,
        )
        .await?;
        if resolved.is_private() {
            let attrs = BtrfsAttributes {
                permissions: 0o777,
                uid: creds.user.effective,
                gid: creds.group.effective,
                umask: 0,
            };
            resolved
                .fs()
                .symlink_unix(target, resolved.fs_path(), attrs, now, payer)
                .await
                .map_err(unix_to_op)
        } else {
            Ok(resolved
                .fs()
                .symlink(target, resolved.fs_path(), now, payer)
                .await?)
        }
    }

    /// Changes permission bits at `raw_path` (`chmod`/`fchmodat`/`fchmodat2`).
    /// An empty `raw_path` operates directly on `base_dir` without directory
    /// search (`AT_EMPTY_PATH` on `AT_FDCWD`).
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors Linux fchmodat2 container dispatch (base_dir, path, follow, mode, creds, now, storage payer)"
    )]
    pub async fn chmod_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        mode: u32,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let resolved = if raw_path.is_empty() {
            self.resolve(base_dir)?
        } else {
            self.walk_path_for(base_dir, raw_path, follow_final, creds)
                .await?
                .0
        };
        self.apply_chmod(&resolved, mode, creds, now, payer).await
    }

    /// Changes permission bits on an already-resolved container path (`fchmod`).
    pub async fn chmod_resolved(
        &self,
        container_path: &str,
        mode: u32,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let resolved = self.resolve(container_path)?;
        self.apply_chmod(&resolved, mode, creds, now, payer).await
    }

    async fn apply_chmod(
        &self,
        resolved: &ContainerResolved<S>,
        mode: u32,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        resolved.require_write()?;
        if !resolved.is_private() {
            let md = resolved.fs().stat(resolved.fs_path()).await?;
            if md.kind == NodeKind::Symlink {
                return Err(FsError::Unsupported.into());
            }
            if !permissions::inode_owner_or_capable(creds, self.shared_owner.uid) {
                return Err(FsOpError::PermissionDenied);
            }
            return Ok(());
        }
        let meta = resolved.inode_meta().await?;
        let effective = permissions::check_chmod(creds, meta, mode)?;
        resolved
            .fs()
            .set_permissions(resolved.fs_path(), effective, now, payer)
            .await
            .map_err(unix_to_op)
    }

    /// Changes owner/group at `raw_path` (`chown`/`lchown`/`fchownat`). An
    /// empty `raw_path` operates directly on `base_dir` without directory
    /// search (`AT_EMPTY_PATH` on `AT_FDCWD`).
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors Linux fchownat container dispatch (base_dir, path, follow, uid, gid, creds, now, storage payer)"
    )]
    pub async fn chown_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        uid: Option<u32>,
        gid: Option<u32>,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let resolved = if raw_path.is_empty() {
            self.resolve(base_dir)?
        } else {
            self.walk_path_for(base_dir, raw_path, follow_final, creds)
                .await?
                .0
        };
        self.apply_chown(&resolved, uid, gid, creds, now, payer)
            .await
    }

    /// Changes owner/group on an already-resolved container path (`fchown`).
    pub async fn chown_resolved(
        &self,
        container_path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let resolved = self.resolve(container_path)?;
        self.apply_chown(&resolved, uid, gid, creds, now, payer)
            .await
    }

    async fn apply_chown(
        &self,
        resolved: &ContainerResolved<S>,
        uid: Option<u32>,
        gid: Option<u32>,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        resolved.require_write()?;
        if !resolved.is_private() {
            let md = resolved.fs().stat(resolved.fs_path()).await?;
            let meta = permissions::InodeMeta {
                kind: md.kind,
                mode: 0o644,
                uid: self.shared_owner.uid,
                gid: self.shared_owner.gid,
            };
            let _ = permissions::check_chown(creds, meta, uid, gid)?;
            return Ok(());
        }
        let meta = resolved.inode_meta().await?;
        let plan = permissions::check_chown(creds, meta, uid, gid)?;
        if plan.uid.is_some() || plan.gid.is_some() {
            resolved
                .fs()
                .set_owner(resolved.fs_path(), plan.uid, plan.gid, now, payer)
                .await
                .map_err(unix_to_op)?;
        }
        Ok(())
    }

    /// Reads extended attribute `name` at `raw_path`.
    pub async fn get_xattr_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        name: &str,
        creds: &Credentials,
    ) -> Result<Vec<u8>, FsOpError> {
        let (resolved, _) = self
            .walk_path_for(base_dir, raw_path, follow_final, creds)
            .await?;
        self.get_xattr_inner(&resolved, name, creds).await
    }

    /// Reads extended attribute `name` on an already-resolved container path.
    pub async fn get_xattr_resolved(
        &self,
        container_path: &str,
        name: &str,
        creds: &Credentials,
    ) -> Result<Vec<u8>, FsOpError> {
        let resolved = self.resolve(container_path)?;
        self.get_xattr_inner(&resolved, name, creds).await
    }

    async fn get_xattr_inner(
        &self,
        resolved: &ContainerResolved<S>,
        name: &str,
        creds: &Credentials,
    ) -> Result<Vec<u8>, FsOpError> {
        resolved.require_read()?;
        if !resolved.is_private() {
            let _ = resolved.fs().stat(resolved.fs_path()).await?;
            return Err(FsError::Unsupported.into());
        }
        let meta = resolved.inode_meta().await?;
        let acl = resolved.access_acl().await;
        permissions::check_xattr_permission(creds, meta, acl.as_deref(), name, false)?;
        let value = resolved
            .fs()
            .xattr(resolved.fs_path(), name)
            .await
            .map_err(unix_to_op)?
            .ok_or(FsOpError::NoData)?;
        Ok(value.to_vec())
    }

    /// Sets extended attribute `name` at `raw_path`.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the container xattr syscall surface (base_dir, path, follow, name, value, mode, creds, now, storage payer)"
    )]
    pub async fn set_xattr_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        name: &str,
        value: &[u8],
        mode: LinuxXattrSetMode,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let (resolved, _) = self
            .walk_path_for(base_dir, raw_path, follow_final, creds)
            .await?;
        self.set_xattr_inner(&resolved, name, value, mode, creds, now, payer)
            .await
    }

    /// Sets extended attribute `name` on an already-resolved container path.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the container fsetxattr surface (path, name, value, mode, creds, now, storage payer)"
    )]
    pub async fn set_xattr_resolved(
        &self,
        container_path: &str,
        name: &str,
        value: &[u8],
        mode: LinuxXattrSetMode,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let resolved = self.resolve(container_path)?;
        self.set_xattr_inner(&resolved, name, value, mode, creds, now, payer)
            .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared setxattr implementation threading resolved node, name, value, mode, creds, now, and storage payer"
    )]
    async fn set_xattr_inner(
        &self,
        resolved: &ContainerResolved<S>,
        name: &str,
        value: &[u8],
        mode: LinuxXattrSetMode,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        resolved.require_write()?;
        if !resolved.is_private() {
            let _ = resolved.fs().stat(resolved.fs_path()).await?;
            return Err(FsError::Unsupported.into());
        }
        let meta = resolved.inode_meta().await?;
        let acl = resolved.access_acl().await;
        let ns = permissions::check_xattr_permission(creds, meta, acl.as_deref(), name, true)?;
        if ns == permissions::XattrNamespace::SecurityCapability {
            permissions::parse_vfs_cap_data(value)?;
        }
        resolved
            .fs()
            .set_xattr(
                resolved.fs_path(),
                name,
                Bytes::copy_from_slice(value),
                to_vfs_xattr_mode(mode),
                now,
                payer,
            )
            .await
            .map_err(unix_to_op)?;
        // `fs/posix_acl.c` `posix_acl_update_mode`: setting an access ACL
        // clears `S_ISGID` when the caller is neither in the file's group nor
        // holds `CAP_FSETID`.
        if ns == permissions::XattrNamespace::PosixAclAccess
            && !creds.in_group(meta.gid)
            && !creds.capabilities.has_effective(CAP_FSETID)
        {
            let refreshed = resolved.inode_meta().await?;
            if (refreshed.mode & permissions::S_ISGID) != 0 {
                resolved
                    .fs()
                    .set_permissions(
                        resolved.fs_path(),
                        refreshed.mode & !permissions::S_ISGID,
                        now,
                        payer,
                    )
                    .await
                    .map_err(unix_to_op)?;
            }
        }
        Ok(())
    }

    /// Lists extended attribute names at `raw_path`, omitting `trusted.*`
    /// unless `creds` holds `CAP_SYS_ADMIN`.
    pub async fn list_xattrs_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        creds: &Credentials,
    ) -> Result<Vec<String>, FsOpError> {
        let (resolved, _) = self
            .walk_path_for(base_dir, raw_path, follow_final, creds)
            .await?;
        self.list_xattrs_inner(&resolved, creds).await
    }

    /// Lists extended attribute names on an already-resolved container path.
    pub async fn list_xattrs_resolved(
        &self,
        container_path: &str,
        creds: &Credentials,
    ) -> Result<Vec<String>, FsOpError> {
        let resolved = self.resolve(container_path)?;
        self.list_xattrs_inner(&resolved, creds).await
    }

    async fn list_xattrs_inner(
        &self,
        resolved: &ContainerResolved<S>,
        creds: &Credentials,
    ) -> Result<Vec<String>, FsOpError> {
        resolved.require_read()?;
        if !resolved.is_private() {
            let _ = resolved.fs().stat(resolved.fs_path()).await?;
            return Ok(Vec::new());
        }
        let mut names = resolved
            .fs()
            .list_xattrs(resolved.fs_path())
            .await
            .map_err(unix_to_op)?;
        names.retain(|name| permissions::xattr_visible_in_list(creds, name));
        Ok(names)
    }

    /// Removes extended attribute `name` at `raw_path`.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the container xattr syscall surface (base_dir, path, follow, name, creds, timestamp, storage payer)"
    )]
    pub async fn remove_xattr_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_final: bool,
        name: &str,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let (resolved, _) = self
            .walk_path_for(base_dir, raw_path, follow_final, creds)
            .await?;
        self.remove_xattr_inner(&resolved, name, creds, now, payer)
            .await
    }

    /// Removes extended attribute `name` on an already-resolved container path.
    pub async fn remove_xattr_resolved(
        &self,
        container_path: &str,
        name: &str,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        let resolved = self.resolve(container_path)?;
        self.remove_xattr_inner(&resolved, name, creds, now, payer)
            .await
    }

    async fn remove_xattr_inner(
        &self,
        resolved: &ContainerResolved<S>,
        name: &str,
        creds: &Credentials,
        now: u64,
        payer: &crate::StoragePayer,
    ) -> Result<(), FsOpError> {
        resolved.require_write()?;
        if !resolved.is_private() {
            let _ = resolved.fs().stat(resolved.fs_path()).await?;
            return Err(FsError::Unsupported.into());
        }
        let meta = resolved.inode_meta().await?;
        let acl = resolved.access_acl().await;
        permissions::check_xattr_permission(creds, meta, acl.as_deref(), name, true)?;
        resolved
            .fs()
            .remove_xattr(resolved.fs_path(), name, now, payer)
            .await
            .map_err(unix_to_op)
    }

    /// Resolves an executable at `raw_path`, checks execute permission (within
    /// mount rights and private-mount DAC/ACL rules), and computes the
    /// post-`execve` [`Credentials`] (`fs/exec.c` `bprm_fill_uid` +
    /// `security/commoncap.c` `cap_bprm_creds_from_file`), bounded by
    /// `authority_cap_ceiling`, the mount's `NO_SUID` flag, and
    /// `creds.no_new_privs`.
    pub async fn exec_credentials_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        creds: &Credentials,
        authority_cap_ceiling: u64,
    ) -> Result<Credentials, FsOpError> {
        let (resolved, _) = self.walk_path_for(base_dir, raw_path, true, creds).await?;
        resolved
            .exec_credentials(creds, authority_cap_ceiling)
            .await
    }

    /// Lists entries in `container_path` along with `(self_inode, parent_inode)`.
    pub async fn list_with_inodes(
        &self,
        container_path: &str,
    ) -> Result<(u64, u64, Vec<DirEntry>), FsOpError> {
        let self_info = self.stat(container_path).await?;
        if self_info.metadata.kind != NodeKind::Directory {
            return Err(FsError::NotDirectory.into());
        }
        let parent_path = crate::parent_path(container_path);
        let parent_ino = if parent_path == container_path {
            self_info.metadata.id.inode
        } else {
            self.stat(parent_path)
                .await
                .map_or(self_info.metadata.id.inode, |info| info.metadata.id.inode)
        };
        let entries = self.list(container_path).await?;
        Ok((self_info.metadata.id.inode, parent_ino, entries))
    }

    fn longest_mount(&self, normalized: &str) -> TriompheArc<ContainerMount<S>> {
        let mounts = self.mounts.read();
        let mut best = &mounts[0];
        for candidate in &mounts[1..] {
            if within_directory(candidate.target(), normalized)
                && candidate.target().len() >= best.target().len()
            {
                best = candidate;
            }
        }
        best.clone()
    }
}

/// RAII guard holding one live process slot in a [`LinuxContainer`]'s
/// [`PidNamespace`]. Dropped once every thread of the process has exited so
/// its PID stays reserved for the full thread-group lifetime.
pub struct ContainerProcessGuard {
    pids: PidNamespace,
    pid: NonZeroU32,
}

impl ContainerProcessGuard {
    /// The container-local process ID (starting at 1).
    pub const fn pid(&self) -> NonZeroU32 {
        self.pid
    }
}

impl Drop for ContainerProcessGuard {
    fn drop(&mut self) {
        self.pids.release_process(self.pid);
    }
}

/// Point-in-time snapshot of one mount inside a [`LinuxContainer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerMountSnapshot {
    pub target: String,
    pub kind: &'static str,
    pub sharing: &'static str,
    pub read_only: bool,
    pub overlay_pages: u64,
}

/// Point-in-time telemetry snapshot of a live [`LinuxContainer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxContainerSnapshot {
    pub id: u64,
    pub hostname: String,
    pub domainname: String,
    pub live_processes: u32,
    pub allocated_pids: u32,
    pub live_threads: u32,
    pub overlay_pages: u64,
    pub mounts: Vec<ContainerMountSnapshot>,
}

struct MemfdMeta {
    size: u64,
    seals: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    atime_nanos: u64,
    mtime_nanos: u64,
    ctime_nanos: u64,
}

struct MemfdInode {
    ino: u64,
    path: String,
    handle: MemfdHandle,
    object: crate::SharedPageObject,
    meta: spin::Mutex<MemfdMeta>,
}

struct MemfdRegistryInner {
    next_ino: u64,
    entries: BTreeMap<u64, TriompheArc<MemfdInode>>,
    proc_fds: BTreeMap<u32, Vec<(i32, u64)>>,
}

/// Container-isolated registry of `memfd_create(2)` anonymous memory files
/// backed by `UserMemoryPool`-accounted [`crate::SharedPageObject`]s.
///
/// # Concurrency contract
///
/// - Registry table lookups/inserts and per-inode metadata updates use short,
///   non-awaiting `spin::Mutex` locks.
/// - Lock order when both locks are taken is strictly `MemfdRegistry ->
///   MemfdInode::meta -> SharedPageObject`; `NativeSpace` never acquires
///   `MemfdRegistry` or `MemfdInode::meta`.
/// - Live reference counts (`MemfdHold`) and writable shared-mapping counts
///   (`MemfdWritableMapHold`) live on lock-free atomics inside [`MemfdHandle`];
///   [`Self::reap_unreferenced`] drops any inode with zero live holds so every
///   physical frame returns immediately to `UserMemoryPool`.
#[derive(Clone)]
pub struct MemfdRegistry {
    device: DeviceId,
    inner: TriompheArc<spin::Mutex<MemfdRegistryInner>>,
}

impl MemfdRegistry {
    pub fn new(device: DeviceId) -> Self {
        Self {
            device,
            inner: TriompheArc::new(spin::Mutex::new(MemfdRegistryInner {
                next_ino: 1,
                entries: BTreeMap::new(),
                proc_fds: BTreeMap::new(),
            })),
        }
    }

    pub const fn device_id(&self) -> u64 {
        self.device.raw()
    }

    pub const fn owns_identity(&self, id: ObjectIdentity) -> bool {
        id.domain().raw() == self.device.raw()
    }

    fn lookup(&self, id: ObjectIdentity) -> Option<TriompheArc<MemfdInode>> {
        if !self.owns_identity(id) {
            return None;
        }
        self.inner.lock().entries.get(&id.local()).cloned()
    }

    /// Creates a fresh `memfd_create(2)` inode owned by `creds`.
    pub fn create(
        &self,
        name: &str,
        flags: u32,
        creds: &Credentials,
        now_nanos: u64,
    ) -> (ObjectIdentity, String, MemfdHandle) {
        self.reap_unreferenced();
        let mode = if flags & MFD_NOEXEC_SEAL != 0 {
            0o666
        } else {
            0o777
        };
        let mut seals = 0u32;
        if flags & MFD_ALLOW_SEALING == 0 {
            seals |= F_SEAL_SEAL;
        }
        if flags & MFD_NOEXEC_SEAL != 0 {
            seals |= F_SEAL_EXEC;
        }
        let path = format!("/memfd:{name} (deleted)");
        let handle = MemfdHandle::new();
        let mut guard = self.inner.lock();
        let ino = guard.next_ino;
        guard.next_ino = guard.next_ino.wrapping_add(1).max(1);
        let inode = TriompheArc::new(MemfdInode {
            ino,
            path: path.clone(),
            handle: handle.clone(),
            object: crate::SharedPageObject::new_anonymous(),
            meta: spin::Mutex::new(MemfdMeta {
                size: 0,
                seals,
                mode,
                uid: creds.user.effective,
                gid: creds.group.effective,
                atime_nanos: now_nanos,
                mtime_nanos: now_nanos,
                ctime_nanos: now_nanos,
            }),
        });
        guard.entries.insert(ino, inode);
        let id = ObjectIdentity::new(AuthorityDomain::new(self.device.raw()), ino);
        (id, path, handle)
    }

    /// Returns the underlying `UserMemoryPool`-backed [`crate::SharedPageObject`]
    /// for `(dev, ino)` if it belongs to this container's memfds.
    pub fn shared_object(&self, dev: u64, ino: u64) -> Option<crate::SharedPageObject> {
        if dev != self.device.raw() {
            return None;
        }
        self.inner
            .lock()
            .entries
            .get(&ino)
            .map(|inode| inode.object.clone())
    }

    /// Exports an existing `memfd` descriptor as an attenuated
    /// [`crate::SharedBuffer`] sharing the same `UserMemoryPool`-backed
    /// [`crate::SharedPageObject`].
    ///
    /// Rights are monotonically bounded by both the open descriptor's access
    /// flags (`desc_readable` / `desc_writable`) and the inode's active write
    /// seals (`F_SEAL_WRITE` / `F_SEAL_FUTURE_WRITE`).
    pub fn export_shared_buffer(
        &self,
        id: ObjectIdentity,
        desc_readable: bool,
        desc_writable: bool,
    ) -> Result<crate::SharedBuffer, FsOpError> {
        let Some(inode) = self.lookup(id) else {
            return Err(FsOpError::Fs(FsError::NoEntry));
        };
        let (size, seals) = {
            let meta = inode.meta.lock();
            (meta.size, meta.seals)
        };
        let write_sealed = (seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0;
        let mut rights = crate::SharedBufferRights::empty();
        if desc_readable {
            rights |= crate::SharedBufferRights::READ;
        }
        if desc_writable && !write_sealed {
            rights |= crate::SharedBufferRights::WRITE;
        }
        crate::SharedBuffer::from_object(inode.object.clone(), size, rights, write_sealed)
            .map_err(|_| FsOpError::Fs(FsError::Invalid))
    }

    /// Materializes a [`crate::SharedBuffer`] as a container-local `memfd`
    /// inode backed by the exact same [`crate::SharedPageObject`].
    ///
    /// - A read-only or write-sealed buffer produces a read-only descriptor
    ///   with `F_SEAL_WRITE | F_SEAL_FUTURE_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`
    ///   so neither direct writes, writable `MAP_SHARED` mappings, nor
    ///   `/proc/self/fd` reopens can mutate it.
    /// - A writable buffer carries `F_SEAL_SHRINK | F_SEAL_GROW` to keep its
    ///   byte length aligned with the peer's [`crate::SharedBuffer::len`].
    pub fn import_shared_buffer(
        &self,
        buffer: &crate::SharedBuffer,
        name: &str,
        creds: &Credentials,
        now_nanos: u64,
    ) -> (
        ObjectIdentity,
        String,
        MemfdHandle,
        crate::FsDescriptorFlags,
    ) {
        self.reap_unreferenced();
        let readable = buffer.rights().contains(crate::SharedBufferRights::READ);
        let writable = buffer.is_writable();
        let seals = if writable {
            F_SEAL_SHRINK | F_SEAL_GROW
        } else {
            F_SEAL_WRITE | F_SEAL_FUTURE_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL
        };
        let mode = match (readable, writable) {
            (true, true) => 0o600,
            (true, false) => 0o400,
            (false, true) => 0o200,
            (false, false) => 0o000,
        };
        let mut flags = crate::FsDescriptorFlags::empty();
        if readable {
            flags |= crate::FsDescriptorFlags::READ;
        }
        if writable {
            flags |= crate::FsDescriptorFlags::WRITE;
        }
        let path = format!("/memfd:{name} (deleted)");
        let handle = MemfdHandle::new();
        let mut guard = self.inner.lock();
        let ino = guard.next_ino;
        guard.next_ino = guard.next_ino.wrapping_add(1).max(1);
        let inode = TriompheArc::new(MemfdInode {
            ino,
            path: path.clone(),
            handle: handle.clone(),
            object: buffer.shared_object().clone(),
            meta: spin::Mutex::new(MemfdMeta {
                size: buffer.len(),
                seals,
                mode,
                uid: creds.user.effective,
                gid: creds.group.effective,
                atime_nanos: now_nanos,
                mtime_nanos: now_nanos,
                ctime_nanos: now_nanos,
            }),
        });
        guard.entries.insert(ino, inode);
        let id = ObjectIdentity::new(AuthorityDomain::new(self.device.raw()), ino);
        (id, path, handle, flags)
    }

    pub fn handle(&self, id: ObjectIdentity) -> Option<MemfdHandle> {
        self.lookup(id).map(|inode| inode.handle.clone())
    }

    pub fn get_seals(&self, id: ObjectIdentity) -> Option<u32> {
        self.lookup(id).map(|inode| inode.meta.lock().seals)
    }

    /// Adds `seals` atomically (`mm/memfd.c` `memfd_add_seals`).
    pub fn add_seals(&self, id: ObjectIdentity, mut new_seals: u32) -> Result<(), FsOpError> {
        let Some(inode) = self.lookup(id) else {
            return Err(FsOpError::Fs(FsError::Invalid));
        };
        let mut meta = inode.meta.lock();
        if meta.seals & F_SEAL_SEAL != 0 {
            return Err(FsOpError::PermissionDenied);
        }
        // Linux v6.12 `mm/memfd.c`: sealing exec on an executable memfd locks
        // down size and content mutation to preserve W^X.
        if (new_seals & F_SEAL_EXEC != 0) && (meta.mode & 0o111 != 0) {
            new_seals |= F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;
        }
        if (new_seals & F_SEAL_WRITE != 0)
            && (meta.seals & F_SEAL_WRITE == 0)
            && inode.handle.writable_shared_maps() > 0
        {
            return Err(FsOpError::Fs(FsError::Busy));
        }
        meta.seals |= new_seals;
        Ok(())
    }

    /// Atomically verifies write seals and acquires a writable `MAP_SHARED`
    /// hold under the inode's seal lock so concurrent `F_ADD_SEALS(F_SEAL_WRITE)`
    /// cannot race `mmap`.
    pub fn acquire_writable_map(
        &self,
        id: ObjectIdentity,
    ) -> Result<Option<MemfdWritableMapHold>, FsOpError> {
        let Some(inode) = self.lookup(id) else {
            return Ok(None);
        };
        let meta = inode.meta.lock();
        if meta.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
            return Err(FsOpError::PermissionDenied);
        }
        Ok(Some(inode.handle.acquire_writable_map()))
    }

    pub fn stat(&self, id: ObjectIdentity) -> Result<FileStat, FsOpError> {
        let Some(inode) = self.lookup(id) else {
            return Err(FsOpError::Fs(FsError::NoEntry));
        };
        let meta = inode.meta.lock();
        Ok(FileStat {
            dev: self.device.raw(),
            ino: inode.ino,
            kind: NodeKind::File,
            permissions: meta.mode,
            nlink: 1,
            uid: meta.uid,
            gid: meta.gid,
            rdev: 0,
            size: meta.size,
            access_nanos: meta.atime_nanos,
            modified_nanos: meta.mtime_nanos,
            status_nanos: meta.ctime_nanos,
        })
    }

    pub fn read_at(
        &self,
        id: ObjectIdentity,
        offset: u64,
        max_bytes: usize,
    ) -> Result<Bytes, FsOpError> {
        let Some(inode) = self.lookup(id) else {
            return Err(FsOpError::Fs(FsError::NoEntry));
        };
        let size = inode.meta.lock().size;
        if offset >= size || max_bytes == 0 {
            return Ok(Bytes::new());
        }
        let to_read = (size - offset).min(max_bytes as u64) as usize;
        let mut buf = vec![0u8; to_read];
        inode.object.overlay_file_read(offset, &mut buf);
        Ok(Bytes::from(buf))
    }

    pub fn write_at(
        &self,
        id: ObjectIdentity,
        position: WritePosition,
        bytes: &[u8],
        now_nanos: u64,
    ) -> Result<Landed, FsOpError> {
        let Some(inode) = self.lookup(id) else {
            return Err(FsOpError::Fs(FsError::NoEntry));
        };
        let mut meta = inode.meta.lock();
        if meta.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
            return Err(FsOpError::PermissionDenied);
        }
        let write_offset = match position {
            WritePosition::At(off) => off,
            WritePosition::End => meta.size,
        };
        let write_end = write_offset
            .checked_add(bytes.len() as u64)
            .ok_or(FsOpError::Fs(FsError::Overflow))?;
        if write_end > meta.size && (meta.seals & F_SEAL_GROW != 0) {
            return Err(FsOpError::PermissionDenied);
        }
        if !bytes.is_empty() {
            let page_size = PhysFrame::SIZE as u64;
            let first_page = write_offset / page_size;
            let last_page = (write_end - 1) / page_size;
            for page_index in first_page..=last_page {
                inode
                    .object
                    .get_or_alloc_frame(page_index)
                    .map_err(|err| match err {
                        NativeError::OutOfMemory => FsOpError::Fs(FsError::OutOfMemory),
                        _ => FsOpError::Fs(FsError::Io),
                    })?;
            }
            inode.object.apply_file_write(write_offset, bytes);
        }
        if write_end > meta.size {
            meta.size = write_end;
        }
        meta.mtime_nanos = now_nanos;
        meta.ctime_nanos = now_nanos;
        Ok(Landed {
            offset: write_offset,
            len: bytes.len(),
        })
    }

    /// Resizes a memfd (`mm/shmem.c` `shmem_setattr`), enforcing `F_SEAL_SHRINK`
    /// and `F_SEAL_GROW` and truncating frames beyond EOF.
    pub fn set_size(
        &self,
        id: ObjectIdentity,
        new_size: u64,
        now_nanos: u64,
    ) -> Result<(), FsOpError> {
        let Some(inode) = self.lookup(id) else {
            return Err(FsOpError::Fs(FsError::NoEntry));
        };
        let mut meta = inode.meta.lock();
        if new_size < meta.size && (meta.seals & F_SEAL_SHRINK != 0) {
            return Err(FsOpError::PermissionDenied);
        }
        if new_size > meta.size && (meta.seals & F_SEAL_GROW != 0) {
            return Err(FsOpError::PermissionDenied);
        }
        if new_size < meta.size {
            inode.object.truncate(new_size);
        }
        meta.size = new_size;
        meta.mtime_nanos = now_nanos;
        meta.ctime_nanos = now_nanos;
        Ok(())
    }

    pub fn chmod(
        &self,
        id: ObjectIdentity,
        mode: u32,
        creds: &Credentials,
        now_nanos: u64,
    ) -> Result<(), FsOpError> {
        let Some(inode) = self.lookup(id) else {
            return Err(FsOpError::Fs(FsError::NoEntry));
        };
        let mut meta = inode.meta.lock();
        let inode_meta = permissions::InodeMeta {
            kind: NodeKind::File,
            mode: meta.mode,
            uid: meta.uid,
            gid: meta.gid,
        };
        let new_mode = permissions::check_chmod(creds, inode_meta, mode)?;
        if (meta.seals & F_SEAL_EXEC != 0) && ((new_mode & 0o111) != (meta.mode & 0o111)) {
            return Err(FsOpError::PermissionDenied);
        }
        meta.mode = new_mode;
        meta.ctime_nanos = now_nanos;
        Ok(())
    }

    pub fn chown(
        &self,
        id: ObjectIdentity,
        uid: Option<u32>,
        gid: Option<u32>,
        creds: &Credentials,
        now_nanos: u64,
    ) -> Result<(), FsOpError> {
        let Some(inode) = self.lookup(id) else {
            return Err(FsOpError::Fs(FsError::NoEntry));
        };
        let mut meta = inode.meta.lock();
        let inode_meta = permissions::InodeMeta {
            kind: NodeKind::File,
            mode: meta.mode,
            uid: meta.uid,
            gid: meta.gid,
        };
        let plan = permissions::check_chown(creds, inode_meta, uid, gid)?;
        if let Some(new_uid) = plan.uid {
            meta.uid = new_uid;
        }
        if let Some(new_gid) = plan.gid {
            meta.gid = new_gid;
        }
        if plan.kill_privs {
            meta.mode &= !(permissions::S_ISUID | permissions::S_ISGID);
        }
        meta.ctime_nanos = now_nanos;
        Ok(())
    }

    pub fn set_times(
        &self,
        id: ObjectIdentity,
        access: TimeUpdate,
        modified: TimeUpdate,
        creds: &Credentials,
        now_nanos: u64,
    ) -> Result<(), FsOpError> {
        let Some(inode) = self.lookup(id) else {
            return Err(FsOpError::Fs(FsError::NoEntry));
        };
        let mut meta = inode.meta.lock();
        let inode_meta = permissions::InodeMeta {
            kind: NodeKind::File,
            mode: meta.mode,
            uid: meta.uid,
            gid: meta.gid,
        };
        permissions::check_utimens(creds, inode_meta, None, access, modified)?;
        if let Some(ts) = resolve_time_update(access, now_nanos) {
            meta.atime_nanos = ts;
        }
        if let Some(ts) = resolve_time_update(modified, now_nanos) {
            meta.mtime_nanos = ts;
        }
        meta.ctime_nanos = now_nanos;
        Ok(())
    }

    /// Reopens an existing memfd inode (e.g. via `/proc/<pid>/fd/<n>`), checking
    /// DAC permissions and `O_TRUNC` seals.
    pub fn reopen(
        &self,
        id: ObjectIdentity,
        request: OpenRequest,
        creds: &Credentials,
        now_nanos: u64,
    ) -> Result<(ObjectIdentity, String, MemfdHandle), FsOpError> {
        let Some(inode) = self.lookup(id) else {
            return Err(FsOpError::Fs(FsError::NoEntry));
        };
        if request.directory {
            return Err(FsOpError::Fs(FsError::NotDirectory));
        }
        let mut meta = inode.meta.lock();
        if !request.path_only {
            let mut want = 0u32;
            if request.read {
                want |= permissions::MAY_READ;
            }
            if request.write {
                want |= permissions::MAY_WRITE;
            }
            let inode_meta = permissions::InodeMeta {
                kind: NodeKind::File,
                mode: meta.mode,
                uid: meta.uid,
                gid: meta.gid,
            };
            permissions::generic_permission(creds, inode_meta, None, want)?;
        }
        if request.truncate {
            if meta.size > 0 && (meta.seals & F_SEAL_SHRINK != 0) {
                return Err(FsOpError::PermissionDenied);
            }
            inode.object.truncate(0);
            meta.size = 0;
            meta.mtime_nanos = now_nanos;
            meta.ctime_nanos = now_nanos;
        }
        Ok((id, inode.path.clone(), inode.handle.clone()))
    }

    /// Drops every memfd inode whose last open file description and mapping
    /// have been released, immediately returning all physical frames to
    /// `UserMemoryPool`.
    pub fn reap_unreferenced(&self) {
        let mut dropped = Vec::new();
        {
            let mut guard = self.inner.lock();
            let dead: Vec<u64> = guard
                .entries
                .iter()
                .filter_map(|(&ino, inode)| (inode.handle.live_holds() == 0).then_some(ino))
                .collect();
            for ino in dead {
                if let Some(inode) = guard.entries.remove(&ino) {
                    dropped.push(inode);
                }
            }
        }
        drop(dropped);
    }

    pub fn set_process_fds(&self, pid: u32, fds: Vec<(i32, u64)>) {
        let mut guard = self.inner.lock();
        if fds.is_empty() {
            guard.proc_fds.remove(&pid);
        } else {
            guard.proc_fds.insert(pid, fds);
        }
    }

    pub fn remove_process_fds(&self, pid: u32) {
        self.inner.lock().proc_fds.remove(&pid);
    }

    pub fn lookup_process_fd(&self, pid: u32, fd: i32) -> Option<ObjectIdentity> {
        let guard = self.inner.lock();
        let ino = guard
            .proc_fds
            .get(&pid)?
            .iter()
            .find_map(|&(slot, ino)| (slot == fd).then_some(ino))?;
        guard
            .entries
            .contains_key(&ino)
            .then(|| ObjectIdentity::new(AuthorityDomain::new(self.device.raw()), ino))
    }

    #[cfg(test)]
    pub fn active_count(&self) -> usize {
        self.inner.lock().entries.len()
    }
}

const SYSV_SHM_SEQ_SHIFT: u32 = 15;
const SYSV_SHM_SEQ_MASK: u16 = (1u16 << SYSV_SHM_SEQ_SHIFT) - 1;
const SYSV_SHM_INDEX_MASK: i32 = (1i32 << SYSV_SHM_SEQ_SHIFT) - 1;

struct SysvShmSegment {
    shmid: i32,
    perm: ShmPerm,
    size: u64,
    atime: i64,
    dtime: i64,
    ctime: i64,
    cpid: u32,
    lpid: u32,
    nattch: u64,
    destroyed: bool,
    object: crate::SharedPageObject,
}

impl SysvShmSegment {
    fn to_stat(&self) -> ShmStat {
        ShmStat {
            perm: self.perm,
            segsz: self.size,
            atime: self.atime,
            dtime: self.dtime,
            ctime: self.ctime,
            cpid: self.cpid,
            lpid: self.lpid,
            nattch: self.nattch,
        }
    }

    fn resident_pages(&self) -> u64 {
        let total_pages = self.size.div_ceil(PhysFrame::SIZE as u64);
        let limit = total_pages.min(16_384);
        let mut count = 0u64;
        for page_idx in 0..limit {
            if self.object.get_frame(page_idx).is_some() {
                count += 1;
            }
        }
        count
    }
}

struct SysvShmRegistryInner {
    slots: Vec<Option<SysvShmSegment>>,
    next_seq: u16,
    key_map: BTreeMap<i32, usize>,
}

/// Container-isolated System V shared memory registry (`shmget`, `shmat`,
/// `shmdt`, `shmctl`, and `/proc/sysvipc/shm`).
///
/// # Concurrency contract
///
/// Segment metadata lives behind a short, non-awaiting `spin::Mutex` that is
/// always released before pushing `/proc/sysvipc/shm` snapshots into
/// [`ProcRegistry`] or dropping removed [`crate::SharedPageObject`]s.
#[derive(Clone)]
pub struct SysvShmRegistry {
    inner: TriompheArc<spin::Mutex<SysvShmRegistryInner>>,
    proc_registry: ProcRegistry,
}

impl SysvShmRegistry {
    pub fn new(proc_registry: ProcRegistry) -> Self {
        Self {
            inner: TriompheArc::new(spin::Mutex::new(SysvShmRegistryInner {
                slots: Vec::new(),
                next_seq: 0,
                key_map: BTreeMap::new(),
            })),
            proc_registry,
        }
    }

    fn find_slot_mut(
        slots: &mut [Option<SysvShmSegment>],
        shmid: i32,
    ) -> Option<(usize, &mut SysvShmSegment)> {
        if shmid < 0 {
            return None;
        }
        let idx = (shmid & SYSV_SHM_INDEX_MASK) as usize;
        let seg = slots.get_mut(idx)?.as_mut()?;
        (seg.shmid == shmid).then_some((idx, seg))
    }

    fn find_slot(slots: &[Option<SysvShmSegment>], shmid: i32) -> Option<(usize, &SysvShmSegment)> {
        if shmid < 0 {
            return None;
        }
        let idx = (shmid & SYSV_SHM_INDEX_MASK) as usize;
        let seg = slots.get(idx)?.as_ref()?;
        (seg.shmid == shmid).then_some((idx, seg))
    }

    fn build_proc_snapshot(inner: &SysvShmRegistryInner) -> Vec<(i32, ShmStat, u64, u64)> {
        inner
            .slots
            .iter()
            .flatten()
            .map(|seg| {
                let rss_bytes = seg.resident_pages().saturating_mul(PhysFrame::SIZE as u64);
                (seg.shmid, seg.to_stat(), rss_bytes, 0)
            })
            .collect()
    }

    pub fn refresh_proc(&self) {
        let snapshot = {
            let guard = self.inner.lock();
            Self::build_proc_snapshot(&guard)
        };
        self.proc_registry.set_sysvipc_shm(snapshot);
    }

    /// `shmget(key, size, shmflg)` (`ipc/shm.c` `ksys_shmget`).
    pub fn shmget(
        &self,
        key: i32,
        size: u64,
        shmflg: u32,
        pid: u32,
        creds: &Credentials,
        now_secs: i64,
    ) -> Result<i32, u64> {
        let (result, snapshot) = {
            let mut guard = self.inner.lock();
            if key != IPC_PRIVATE
                && let Some(&idx) = guard.key_map.get(&key)
                && let Some(existing) = guard.slots.get(idx).and_then(Option::as_ref)
            {
                if (shmflg & (IPC_CREAT | IPC_EXCL)) == (IPC_CREAT | IPC_EXCL) {
                    return Err(EEXIST);
                }
                if size > existing.size {
                    return Err(22); // EINVAL
                }
                check_ipc_perms(creds, existing.perm, shmflg & 0o777)?;
                return Ok(existing.shmid);
            }
            if key != IPC_PRIVATE && (shmflg & IPC_CREAT) == 0 {
                return Err(ENOENT);
            }
            if !(SHMMIN..=SHMMAX).contains(&size) {
                return Err(22); // EINVAL
            }
            let used = guard.slots.iter().filter(|s| s.is_some()).count() as u64;
            if used >= SHMMNI {
                return Err(ENOSPC);
            }
            let idx = if let Some(free_idx) = guard.slots.iter().position(Option::is_none) {
                free_idx
            } else {
                let idx = guard.slots.len();
                guard.slots.push(None);
                idx
            };
            let seq = guard.next_seq & SYSV_SHM_SEQ_MASK;
            guard.next_seq = guard.next_seq.wrapping_add(1) & SYSV_SHM_SEQ_MASK;
            let shmid = (i32::from(seq) << SYSV_SHM_SEQ_SHIFT) | (idx as i32);
            let seg = SysvShmSegment {
                shmid,
                perm: ShmPerm {
                    key,
                    uid: creds.user.effective,
                    gid: creds.group.effective,
                    cuid: creds.user.effective,
                    cgid: creds.group.effective,
                    mode: shmflg & 0o777,
                    seq,
                },
                size,
                atime: 0,
                dtime: 0,
                ctime: now_secs,
                cpid: pid,
                lpid: 0,
                nattch: 0,
                destroyed: false,
                object: crate::SharedPageObject::new_anonymous(),
            };
            guard.slots[idx] = Some(seg);
            if key != IPC_PRIVATE {
                guard.key_map.insert(key, idx);
            }
            let snapshot = Self::build_proc_snapshot(&guard);
            (shmid, snapshot)
        };
        self.proc_registry.set_sysvipc_shm(snapshot);
        Ok(result)
    }

    /// Validates `shmat(2)` permissions and returns segment size in bytes.
    pub fn prepare_attach(
        &self,
        shmid: i32,
        read_only: bool,
        exec: bool,
        creds: &Credentials,
    ) -> Result<u64, u64> {
        let guard = self.inner.lock();
        let Some((_, seg)) = Self::find_slot(&guard.slots, shmid) else {
            return Err(22); // EINVAL
        };
        let mut req = 0o4;
        if !read_only {
            req |= 0o2;
        }
        if exec {
            req |= 0o1;
        }
        check_ipc_perms(creds, seg.perm, req)?;
        Ok(seg.size)
    }

    /// Returns the `UserMemoryPool`-backed [`crate::SharedPageObject`] of `shmid`.
    pub fn shared_object(&self, shmid: i32) -> Option<crate::SharedPageObject> {
        let guard = self.inner.lock();
        Self::find_slot(&guard.slots, shmid).map(|(_, seg)| seg.object.clone())
    }

    /// Records a completed `shmat(2)` attachment (`shm_nattch += 1`, `atime`, `lpid`).
    pub fn commit_attach(&self, shmid: i32, pid: u32, now_secs: i64) {
        let snapshot = {
            let mut guard = self.inner.lock();
            if let Some((_, seg)) = Self::find_slot_mut(&mut guard.slots, shmid) {
                seg.nattch = seg.nattch.saturating_add(1);
                seg.atime = now_secs;
                seg.lpid = pid;
            }
            Self::build_proc_snapshot(&guard)
        };
        self.proc_registry.set_sysvipc_shm(snapshot);
    }

    /// Increments `shm_nattch` on `fork(2)` without altering `atime` or `lpid`.
    pub fn fork_attach(&self, shmid: i32) {
        let snapshot = {
            let mut guard = self.inner.lock();
            if let Some((_, seg)) = Self::find_slot_mut(&mut guard.slots, shmid) {
                seg.nattch = seg.nattch.saturating_add(1);
            }
            Self::build_proc_snapshot(&guard)
        };
        self.proc_registry.set_sysvipc_shm(snapshot);
    }

    /// Rolls back [`Self::fork_attach`] if spawning the forked child fails.
    pub fn fork_rollback(&self, shmid: i32) {
        let (dropped, snapshot) = {
            let mut guard = self.inner.lock();
            let mut dropped = None;
            if let Some((idx, seg)) = Self::find_slot_mut(&mut guard.slots, shmid) {
                seg.nattch = seg.nattch.saturating_sub(1);
                if seg.destroyed && seg.nattch == 0 {
                    dropped = guard.slots[idx].take();
                }
            }
            (dropped, Self::build_proc_snapshot(&guard))
        };
        drop(dropped);
        self.proc_registry.set_sysvipc_shm(snapshot);
    }

    /// Detaches one mapping (`shm_nattch -= 1`, `dtime`, `lpid`), immediately
    /// destroying the segment and reclaiming all frames when `SHM_DEST && nattch == 0`.
    pub fn detach(&self, shmid: i32, pid: u32, now_secs: i64) {
        let (dropped, snapshot) = {
            let mut guard = self.inner.lock();
            let mut dropped = None;
            if let Some((idx, seg)) = Self::find_slot_mut(&mut guard.slots, shmid) {
                seg.nattch = seg.nattch.saturating_sub(1);
                seg.dtime = now_secs;
                seg.lpid = pid;
                if seg.destroyed && seg.nattch == 0 {
                    dropped = guard.slots[idx].take();
                }
            }
            (dropped, Self::build_proc_snapshot(&guard))
        };
        drop(dropped);
        self.proc_registry.set_sysvipc_shm(snapshot);
    }

    /// `shmctl(IPC_STAT | SHM_STAT | SHM_STAT_ANY)`.
    pub fn ctl_stat(
        &self,
        id_or_idx: i32,
        by_index: bool,
        check_perms: bool,
        creds: &Credentials,
    ) -> Result<(i32, ShmStat), u64> {
        let guard = self.inner.lock();
        let seg = if by_index {
            if id_or_idx < 0 {
                return Err(22); // EINVAL
            }
            guard
                .slots
                .get(id_or_idx as usize)
                .and_then(Option::as_ref)
                .ok_or(22u64)?
        } else {
            Self::find_slot(&guard.slots, id_or_idx)
                .map(|(_, seg)| seg)
                .ok_or(22u64)?
        };
        if check_perms {
            check_ipc_perms(creds, seg.perm, 0o4)?;
        }
        Ok((seg.shmid, seg.to_stat()))
    }

    /// `shmctl(IPC_SET)`.
    pub fn ctl_set(
        &self,
        shmid: i32,
        uid: u32,
        gid: u32,
        mode: u32,
        creds: &Credentials,
        now_secs: i64,
    ) -> Result<(), u64> {
        let snapshot = {
            let mut guard = self.inner.lock();
            let Some((_, seg)) = Self::find_slot_mut(&mut guard.slots, shmid) else {
                return Err(22); // EINVAL
            };
            check_ipc_owner_or_admin(creds, seg.perm)?;
            seg.perm.uid = uid;
            seg.perm.gid = gid;
            seg.perm.mode = (seg.perm.mode & !0o777) | (mode & 0o777);
            seg.ctime = now_secs;
            Self::build_proc_snapshot(&guard)
        };
        self.proc_registry.set_sysvipc_shm(snapshot);
        Ok(())
    }

    /// `shmctl(IPC_RMID)`: marks `SHM_DEST`, unlinks the key, and destroys the
    /// segment immediately if `shm_nattch == 0`.
    pub fn ctl_rmid(&self, shmid: i32, creds: &Credentials, now_secs: i64) -> Result<(), u64> {
        let (dropped, snapshot) = {
            let mut guard = self.inner.lock();
            let Some((idx, seg)) = Self::find_slot_mut(&mut guard.slots, shmid) else {
                return Err(22); // EINVAL
            };
            check_ipc_owner_or_admin(creds, seg.perm)?;
            let key = seg.perm.key;
            seg.destroyed = true;
            seg.perm.mode |= SHM_DEST;
            seg.ctime = now_secs;
            let should_drop = seg.nattch == 0;
            if key != IPC_PRIVATE && guard.key_map.get(&key) == Some(&idx) {
                guard.key_map.remove(&key);
            }
            let dropped = if should_drop {
                guard.slots[idx].take()
            } else {
                None
            };
            (dropped, Self::build_proc_snapshot(&guard))
        };
        drop(dropped);
        self.proc_registry.set_sysvipc_shm(snapshot);
        Ok(())
    }

    /// `shmctl(SHM_LOCK | SHM_UNLOCK)`.
    pub fn ctl_lock(&self, shmid: i32, lock: bool, creds: &Credentials) -> Result<(), u64> {
        let snapshot = {
            let mut guard = self.inner.lock();
            let Some((_, seg)) = Self::find_slot_mut(&mut guard.slots, shmid) else {
                return Err(22); // EINVAL
            };
            let euid = creds.user.effective;
            if euid != seg.perm.uid
                && euid != seg.perm.cuid
                && !creds.capabilities.has_effective(CAP_IPC_LOCK)
                && !creds.capabilities.has_effective(CAP_SYS_ADMIN)
            {
                return Err(1); // EPERM
            }
            if lock {
                seg.perm.mode |= SHM_LOCKED;
            } else {
                seg.perm.mode &= !SHM_LOCKED;
            }
            Self::build_proc_snapshot(&guard)
        };
        self.proc_registry.set_sysvipc_shm(snapshot);
        Ok(())
    }

    /// `shmctl(IPC_INFO | SHM_INFO)`: returns `(max_index, ShmUsageInfo)`.
    pub fn ctl_info(&self) -> (i32, ShmUsageInfo) {
        let guard = self.inner.lock();
        let mut max_index = 0i32;
        let mut used_ids = 0i32;
        let mut shm_tot = 0u64;
        let mut shm_rss = 0u64;
        for (idx, slot) in guard.slots.iter().enumerate() {
            if let Some(seg) = slot {
                max_index = idx as i32;
                used_ids += 1;
                shm_tot = shm_tot.saturating_add(seg.size.div_ceil(PhysFrame::SIZE as u64));
                shm_rss = shm_rss.saturating_add(seg.resident_pages());
            }
        }
        (
            max_index,
            ShmUsageInfo {
                used_ids,
                shm_tot,
                shm_rss,
                shm_swp: 0,
                swap_attempts: 0,
                swap_successes: 0,
            },
        )
    }

    #[cfg(test)]
    pub fn active_count(&self) -> usize {
        self.inner.lock().slots.iter().flatten().count()
    }
}

/// Container-wide cache of active `MAP_SHARED` file page objects keyed by
/// `(st_dev, st_ino)`. Entries hold weak references so frames are reclaimed
/// automatically as soon as the last mapping in the container drops.
pub struct SharedFileCache {
    entries: spin::Mutex<alloc::collections::BTreeMap<(u64, u64), crate::WeakSharedPageObject>>,
    memfds: Option<MemfdRegistry>,
    sysv_shm: Option<SysvShmRegistry>,
}

impl SharedFileCache {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self {
            entries: spin::Mutex::new(alloc::collections::BTreeMap::new()),
            memfds: None,
            sysv_shm: None,
        }
    }

    pub(crate) fn with_ipc(memfds: MemfdRegistry, sysv_shm: SysvShmRegistry) -> Self {
        Self {
            entries: spin::Mutex::new(alloc::collections::BTreeMap::new()),
            memfds: Some(memfds),
            sysv_shm: Some(sysv_shm),
        }
    }

    /// Returns the live [`crate::SharedPageObject`] for `(dev, ino)`, returning
    /// the container's `memfd` object directly when `(dev, ino)` names a memfd,
    /// or creating a fresh file-backed object for a regular file.
    pub fn get_or_create(&self, dev: u64, ino: u64) -> crate::SharedPageObject {
        if let Some(memfds) = &self.memfds
            && let Some(obj) = memfds.shared_object(dev, ino)
        {
            return obj;
        }
        let mut guard = self.entries.lock();
        if let Some(weak) = guard.get(&(dev, ino))
            && let Some(live) = weak.upgrade()
        {
            return live;
        }
        guard.retain(|_, weak| weak.upgrade().is_some());
        let obj = crate::SharedPageObject::new_file_backed();
        guard.insert((dev, ino), obj.downgrade());
        obj
    }

    /// Returns the live [`crate::SharedPageObject`] for SysV shared memory
    /// segment `shmid` inside this container, if any.
    pub fn get_sysv_shm(&self, shmid: i32) -> Option<crate::SharedPageObject> {
        self.sysv_shm.as_ref()?.shared_object(shmid)
    }

    /// Returns the live [`crate::SharedPageObject`] for `(dev, ino)` if any
    /// process in the container currently maps it `MAP_SHARED`.
    pub fn get(&self, dev: u64, ino: u64) -> Option<crate::SharedPageObject> {
        if let Some(memfds) = &self.memfds
            && let Some(obj) = memfds.shared_object(dev, ino)
        {
            return Some(obj);
        }
        self.entries
            .lock()
            .get(&(dev, ino))
            .and_then(crate::WeakSharedPageObject::upgrade)
    }

    /// Applies a `write(2)` / `pwrite(2)` update to any active shared page
    /// object for `(dev, ino)`.
    pub fn apply_file_write(&self, dev: u64, ino: u64, offset: u64, bytes: &[u8]) {
        if let Some(obj) = self.get(dev, ino) {
            obj.apply_file_write(offset, bytes);
        }
    }

    /// Overlays resident live `MAP_SHARED` bytes onto a `read(2)` buffer so
    /// cross-process `read(2)` sees unflushed `MAP_SHARED` writes immediately.
    pub fn overlay_file_read(&self, dev: u64, ino: u64, offset: u64, out: &mut [u8]) {
        if let Some(obj) = self.get(dev, ino) {
            obj.overlay_file_read(offset, out);
        }
    }

    /// Reflects file truncation to `new_size` into any active shared page
    /// object for `(dev, ino)`.
    pub fn truncate(&self, dev: u64, ino: u64, new_size: u64) {
        if let Some(obj) = self.get(dev, ino) {
            obj.truncate(new_size);
        }
    }
}

/// A kernel Linux container: the bounded Linux system every native Linux
/// process runs inside.
pub struct LinuxContainer<S: Storage> {
    id: ContainerId,
    authority: ProcessAuthority,
    filesystem: TriompheArc<ContainerFilesystem<S>>,
    shared_owner: SharedOwner,
    default_credentials: Credentials,
    uts: TriompheArc<spin::Mutex<SharedUts>>,
    pids: PidNamespace,
    namespaces: ContainerNamespaceRoot<S>,
    futex: FutexTable,
    memfds: MemfdRegistry,
    sysv_shm: SysvShmRegistry,
    shared_files: SharedFileCache,
    /// Shared with `DevFs` and `SysFs`: true once the kernel reports a 3D GPU
    /// AND this container's `ProcessAuthority` permits `DeviceClassRights::GPU`.
    drm_render_enabled: TriompheArc<AtomicBool>,
    /// Container-scoped bounded filesystem watch service (`inotify(7)`).
    fs_watch: FsWatchService,
    /// Per-processor active-slice tracker covering every native Linux thread
    /// running inside this container (isolated from all other containers).
    active_slices: crate::memory::ActiveSliceTracker,
    /// Explicitly granted cross-ABI `AF_UNIX` bridge connectors keyed by
    /// normalized container socket path. Immutable after creation.
    socket_bridges: BTreeMap<String, crate::IpcConnector>,
    /// Active cross-ABI `AF_UNIX` bridge streams owned by descriptors inside
    /// this container.
    unix_bridges: crate::UnixBridgeTable,
}

fn attach_default_pseudo_mounts<S: Storage>(
    mounts: &mut Vec<TriompheArc<ContainerMount<S>>>,
    namespace: &Namespace<S>,
    authority: &ProcessAuthority,
    ptys: &PtyRegistry,
    proc_registry: &ProcRegistry,
    drm_render_enabled: &TriompheArc<AtomicBool>,
) {
    let has_dev = mounts.iter().any(|m| m.target == "/dev");
    if !has_dev {
        let dev_fs = DevFs::with_drm_render(
            namespace.table().allocate_device(),
            ptys.clone(),
            drm_render_enabled.clone(),
        );
        let grant = MountGrant {
            rights: FileSystemRights::READ | FileSystemRights::WRITE,
            sharing: MountSharing::Private,
        };
        mounts.push(TriompheArc::new(ContainerMount::new_initial(
            String::from("/dev"),
            HeldPath::from_dev(dev_fs, grant),
            grant,
            DirectoryAuthorityRights::READ | DirectoryAuthorityRights::WRITE,
            None,
            true,
        )));
        if !mounts.iter().any(|m| m.target == "/dev/shm") {
            let shm = MemoryFs::with_budget(
                namespace.table().allocate_device(),
                namespace.table().memory_storage(),
            );
            let _ = shm.set_permissions(FsPath::ROOT, 0o1777, 0);
            let shm_grant = MountGrant {
                rights: FileSystemRights::READ | FileSystemRights::WRITE,
                sharing: MountSharing::Private,
            };
            mounts.push(TriompheArc::new(ContainerMount::new_initial(
                String::from("/dev/shm"),
                HeldPath::from_memory(shm, shm_grant),
                shm_grant,
                DirectoryAuthorityRights::READ
                    | DirectoryAuthorityRights::WRITE
                    | DirectoryAuthorityRights::MUTATE_DIRECTORY,
                None,
                true,
            )));
        }
    }
    if !mounts.iter().any(|m| m.target == "/proc") {
        let proc_fs = ProcFs::new(namespace.table().allocate_device(), proc_registry.clone());
        let grant = MountGrant {
            rights: FileSystemRights::READ | FileSystemRights::WRITE,
            sharing: MountSharing::Private,
        };
        mounts.push(TriompheArc::new(ContainerMount::new_initial(
            String::from("/proc"),
            HeldPath::from_proc(proc_fs, grant),
            grant,
            DirectoryAuthorityRights::READ | DirectoryAuthorityRights::WRITE,
            None,
            true,
        )));
    }
    if !mounts.iter().any(|m| m.target == "/sys") {
        let granted_devices = authority
            .granted_devices()
            .iter()
            .map(|name| name.as_str().to_owned())
            .collect();
        let sys_fs = SysFs::with_drm_render(
            namespace.table().allocate_device(),
            proc_registry.clone(),
            ptys.clone(),
            granted_devices,
            drm_render_enabled.clone(),
        );
        let grant = MountGrant {
            rights: FileSystemRights::READ,
            sharing: MountSharing::Private,
        };
        mounts.push(TriompheArc::new(ContainerMount::new_initial(
            String::from("/sys"),
            HeldPath::from_sys(sys_fs, grant),
            grant,
            DirectoryAuthorityRights::READ,
            None,
            true,
        )));
    }
    proc_registry.set_mounts(build_proc_mount_entries(mounts));
}

pub(crate) fn build_proc_mount_entries<S: Storage>(
    mounts: &[TriompheArc<ContainerMount<S>>],
) -> Vec<ProcMountEntry> {
    mounts
        .iter()
        .enumerate()
        .map(|(index, mount)| {
            let fs = mount.backing.resolved().fs();
            let fstype = if let Some(override_name) = mount.fstype_override {
                override_name
            } else {
                match mount.target.as_str() {
                    "/dev/shm" if mount.is_pseudo => "tmpfs",
                    _ => fs.kind_name(),
                }
            };
            let flags = mount.flags();
            let mut opts = Vec::new();
            if flags.contains(MountFlags::READ_ONLY) {
                opts.push("ro");
            } else {
                opts.push("rw");
            }
            if !flags.honours_exec_privileges() {
                opts.push("nosuid");
            }
            if !flags.opens_devices() {
                opts.push("nodev");
            }
            if flags.contains(MountFlags::NO_EXEC) {
                opts.push("noexec");
            }
            let source = if mount.is_pseudo {
                String::from(fstype)
            } else {
                String::from(fs.kind_name())
            };
            let mnt_id = (index + 1) as u32;
            let parent_id = if mount.target == "/" { 0 } else { 1 };
            ProcMountEntry {
                mnt_id,
                parent_id,
                dev_major: 0,
                dev_minor: mnt_id,
                source,
                target: mount.target.clone(),
                fstype: String::from(fstype),
                options: opts.join(","),
            }
        })
        .collect()
}

impl<S: Storage> LinuxContainer<S> {
    /// Creates a new isolated Linux container from `config`, validating and
    /// attenuating every mount against `caller_authority` and
    /// `caller_namespace`, and combining those directory grants with
    /// `non_fs_authority` (which must carry no directory grants of its own).
    pub async fn create(
        id: ContainerId,
        caller_authority: &ProcessAuthority,
        caller_namespace: &Namespace<S>,
        mut authority: ProcessAuthority,
        config: ContainerConfig,
    ) -> Result<Self, ContainerError> {
        if config.root.target_path != "/" {
            return Err(ContainerError::InvalidRootTarget(config.root.target_path));
        }
        if config.mounts.len() > MAX_MOUNTS {
            return Err(ContainerError::TooManyMounts);
        }
        if config.socket_bridges.len() > crate::MAX_CONTAINER_SOCKET_BRIDGES {
            return Err(ContainerError::TooManySocketBridges);
        }
        let mut socket_bridges = BTreeMap::new();
        for bridge in config.socket_bridges {
            if !is_valid_submount_target(&bridge.path)
                || bridge.path.len() >= 108
                || bridge.path.contains('\0')
            {
                return Err(ContainerError::InvalidSocketBridgePath(bridge.path));
            }
            if socket_bridges
                .insert(bridge.path.clone(), bridge.connector)
                .is_some()
            {
                return Err(ContainerError::DuplicateSocketBridgePath(bridge.path));
            }
        }

        let mut seen_targets = vec![String::from("/")];
        for spec in &config.mounts {
            if !is_valid_submount_target(&spec.target_path) {
                return Err(ContainerError::InvalidMountTarget(spec.target_path.clone()));
            }
            if seen_targets
                .iter()
                .any(|existing| existing == &spec.target_path)
            {
                return Err(ContainerError::DuplicateMountTarget(
                    spec.target_path.clone(),
                ));
            }
            seen_targets.push(spec.target_path.clone());
        }

        let mut mounts = Vec::with_capacity(1 + config.mounts.len());
        let root_mount = attach_container_mount(
            id,
            caller_authority,
            caller_namespace,
            &config.root,
            &mut authority,
        )
        .await?;
        mounts.push(TriompheArc::new(root_mount));

        for spec in &config.mounts {
            let mount = attach_container_mount(
                id,
                caller_authority,
                caller_namespace,
                spec,
                &mut authority,
            )
            .await?;
            mounts.push(TriompheArc::new(mount));
        }

        let cap_ceiling = authority_cap_ceiling_for(&authority);
        let mut default_credentials = config.credentials;
        default_credentials.capabilities.clamp(cap_ceiling);

        let uts = TriompheArc::new(spin::Mutex::new(SharedUts {
            hostname: config.hostname,
            domainname: config.domainname,
        }));
        let ptys = PtyRegistry::new();
        let fifos = FifoRegistry::new();
        let proc_registry = ProcRegistry::new(uts.clone(), 1);
        let drm_render_enabled = TriompheArc::new(AtomicBool::new(false));
        attach_default_pseudo_mounts(
            &mut mounts,
            caller_namespace,
            &authority,
            &ptys,
            &proc_registry,
            &drm_render_enabled,
        );

        let memfds = MemfdRegistry::new(caller_namespace.table().allocate_device());
        let sysv_shm = SysvShmRegistry::new(proc_registry.clone());
        let shared_files = SharedFileCache::with_ipc(memfds.clone(), sysv_shm.clone());
        let filesystem = TriompheArc::new(ContainerFilesystem {
            mounts: spin::RwLock::new(mounts),
            shared_owner: config.shared_owner,
            ptys,
            fifos,
            proc_registry: proc_registry.clone(),
            page_cache: caller_namespace.page_cache().clone(),
            memory_storage: caller_namespace.table().memory_storage(),
        });
        let (namespaces, pids) = ContainerNamespaceRoot::new(
            cap_ceiling,
            filesystem.clone(),
            uts.clone(),
            sysv_shm.clone(),
            proc_registry,
        );
        Ok(Self {
            id,
            authority,
            filesystem,
            shared_owner: config.shared_owner,
            default_credentials,
            uts,
            pids,
            namespaces,
            futex: FutexTable::new(),
            memfds,
            sysv_shm,
            shared_files,
            drm_render_enabled,
            fs_watch: FsWatchService::default(),
            active_slices: crate::memory::ActiveSliceTracker::for_machine(),
            socket_bridges,
            unix_bridges: crate::UnixBridgeTable::new(),
        })
    }

    /// Creates a single-process container for a direct Linux ELF launch
    /// (such as through a shell or direct program exec), bounded by
    /// `authority` and rooted at the `guest_name == "/"` preopen's
    /// `source_path` in `namespace` (or `namespace`'s `"/"` with empty rights
    /// when no resolvable `"/"` preopen was granted), attaching any additional
    /// non-`"/"` directory preopens from `authority` that resolve in
    /// `namespace`, all pinned to `MountSharing::Shared`.
    pub fn ephemeral(
        id: ContainerId,
        authority: ProcessAuthority,
        namespace: &Namespace<S>,
    ) -> Self {
        let root_mount = {
            let root_binding = authority
                .directory_preopens()
                .iter()
                .filter(|preopen| preopen.guest_name() == "/")
                .find_map(|preopen| {
                    namespace
                        .resolve(preopen.source_path())
                        .ok()
                        .map(|resolved| (preopen.source_path(), resolved))
                });
            let (root_resolved, root_rights) = match root_binding {
                Some((root_source, resolved)) => {
                    let rights = authority
                        .directory_preopens()
                        .iter()
                        .filter(|preopen| {
                            preopen.guest_name() == "/" && preopen.source_path() == root_source
                        })
                        .fold(DirectoryAuthorityRights::empty(), |acc, preopen| {
                            acc | preopen.rights()
                        });
                    (resolved, rights)
                }
                None => (
                    namespace
                        .resolve("/")
                        .expect("every namespace resolves its root \"/\""),
                    DirectoryAuthorityRights::empty(),
                ),
            };
            let fs_rights = effective_fs_rights(root_rights, root_resolved.grant().rights);
            ContainerMount::new_initial(
                String::from("/"),
                root_resolved.held(),
                MountGrant {
                    rights: fs_rights,
                    sharing: MountSharing::Shared,
                },
                root_rights,
                None,
                false,
            )
        };
        let mut mounts = vec![TriompheArc::new(root_mount)];
        for preopen in authority.directory_preopens() {
            if preopen.guest_name() == "/" {
                continue;
            }
            let Ok(target) = normalize_container_path(preopen.guest_name()) else {
                continue;
            };
            if target == "/" || mounts.iter().any(|existing| existing.target == target) {
                continue;
            }
            if mounts.len() > MAX_MOUNTS {
                break;
            }
            if let Ok(resolved) = namespace.resolve(preopen.source_path()) {
                let rights = effective_fs_rights(preopen.rights(), resolved.grant().rights);
                mounts.push(TriompheArc::new(ContainerMount::new_initial(
                    target,
                    resolved.held(),
                    MountGrant {
                        rights,
                        sharing: MountSharing::Shared,
                    },
                    preopen.rights(),
                    None,
                    false,
                )));
            }
        }
        let shared_owner = SharedOwner { uid: 0, gid: 0 };
        let cap_ceiling = authority_cap_ceiling_for(&authority);
        let mut default_credentials = Credentials::root();
        default_credentials.capabilities.clamp(cap_ceiling);
        let uts = TriompheArc::new(spin::Mutex::new(SharedUts {
            hostname: UtsField::UNSET,
            domainname: UtsField::UNSET,
        }));
        let ptys = PtyRegistry::new();
        let fifos = FifoRegistry::new();
        let proc_registry = ProcRegistry::new(uts.clone(), 1);
        let drm_render_enabled = TriompheArc::new(AtomicBool::new(false));
        attach_default_pseudo_mounts(
            &mut mounts,
            namespace,
            &authority,
            &ptys,
            &proc_registry,
            &drm_render_enabled,
        );
        let memfds = MemfdRegistry::new(namespace.table().allocate_device());
        let sysv_shm = SysvShmRegistry::new(proc_registry.clone());
        let shared_files = SharedFileCache::with_ipc(memfds.clone(), sysv_shm.clone());
        let filesystem = TriompheArc::new(ContainerFilesystem {
            mounts: spin::RwLock::new(mounts),
            shared_owner,
            ptys,
            fifos,
            proc_registry: proc_registry.clone(),
            page_cache: namespace.page_cache().clone(),
            memory_storage: namespace.table().memory_storage(),
        });
        let (namespaces, pids) = ContainerNamespaceRoot::new(
            cap_ceiling,
            filesystem.clone(),
            uts.clone(),
            sysv_shm.clone(),
            proc_registry,
        );
        Self {
            id,
            authority,
            filesystem,
            shared_owner,
            default_credentials,
            uts,
            pids,
            namespaces,
            futex: FutexTable::new(),
            memfds,
            sysv_shm,
            shared_files,
            drm_render_enabled,
            fs_watch: FsWatchService::default(),
            active_slices: crate::memory::ActiveSliceTracker::for_machine(),
            socket_bridges: BTreeMap::new(),
            unix_bridges: crate::UnixBridgeTable::new(),
        }
    }

    /// Creates a single-binary ephemeral Linux container whose `"/"` is a
    /// fresh private `UserMemoryPool`-backed [`OverlayFs`] over a lock-free
    /// pinned read-only `lower` directory (`HeldPath<S>`), with the child's
    /// granted Helios host directories (`guest_name != "/"`) bind-mounted on
    /// top for direct persistent host I/O.
    ///
    /// Performs zero disk writes on creation or teardown and takes no
    /// exclusive claim on `lower`, allowing unrestricted concurrent containers
    /// over the same read-only image tree.
    pub fn ephemeral_with_overlay(
        id: ContainerId,
        authority: ProcessAuthority,
        namespace: &Namespace<S>,
        lower: HeldPath<S>,
        credentials: Option<Credentials>,
    ) -> Result<Self, ContainerError> {
        let pinned = PinnedLower::from_held(lower).map_err(|error| ContainerError::Filesystem {
            path: String::from("/"),
            error,
        })?;
        let upper = MemoryFs::with_budget(
            namespace.table().allocate_device(),
            namespace.table().memory_storage(),
        );
        let overlay = OverlayFs::new(upper, pinned);
        let overlay_grant = MountGrant {
            rights: FileSystemRights::READ | FileSystemRights::WRITE,
            sharing: MountSharing::Private,
        };
        let root_mount = ContainerMount::new_initial(
            String::from("/"),
            HeldPath::from_overlay(overlay, overlay_grant),
            overlay_grant,
            DirectoryAuthorityRights::all(),
            None,
            false,
        );
        let mut mounts = vec![TriompheArc::new(root_mount)];
        for preopen in authority.directory_preopens() {
            if preopen.guest_name() == "/" {
                continue;
            }
            let Ok(target) = normalize_container_path(preopen.guest_name()) else {
                continue;
            };
            if target == "/" || mounts.iter().any(|existing| existing.target == target) {
                continue;
            }
            if mounts.len() > MAX_MOUNTS {
                break;
            }
            if let Ok(resolved) = namespace.resolve(preopen.source_path()) {
                let rights = effective_fs_rights(preopen.rights(), resolved.grant().rights);
                mounts.push(TriompheArc::new(ContainerMount::new_initial(
                    target,
                    resolved.held(),
                    MountGrant {
                        rights,
                        sharing: MountSharing::Shared,
                    },
                    preopen.rights(),
                    None,
                    false,
                )));
            }
        }
        let shared_owner = SharedOwner { uid: 0, gid: 0 };
        let cap_ceiling = authority_cap_ceiling_for(&authority);
        let mut default_credentials = credentials.unwrap_or_else(Credentials::root);
        default_credentials.capabilities.clamp(cap_ceiling);
        let uts = TriompheArc::new(spin::Mutex::new(SharedUts {
            hostname: UtsField::UNSET,
            domainname: UtsField::UNSET,
        }));
        let ptys = PtyRegistry::new();
        let fifos = FifoRegistry::new();
        let proc_registry = ProcRegistry::new(uts.clone(), 1);
        let drm_render_enabled = TriompheArc::new(AtomicBool::new(false));
        attach_default_pseudo_mounts(
            &mut mounts,
            namespace,
            &authority,
            &ptys,
            &proc_registry,
            &drm_render_enabled,
        );
        let memfds = MemfdRegistry::new(namespace.table().allocate_device());
        let sysv_shm = SysvShmRegistry::new(proc_registry.clone());
        let shared_files = SharedFileCache::with_ipc(memfds.clone(), sysv_shm.clone());
        let filesystem = TriompheArc::new(ContainerFilesystem {
            mounts: spin::RwLock::new(mounts),
            shared_owner,
            ptys,
            fifos,
            proc_registry: proc_registry.clone(),
            page_cache: namespace.page_cache().clone(),
            memory_storage: namespace.table().memory_storage(),
        });
        let (namespaces, pids) = ContainerNamespaceRoot::new(
            cap_ceiling,
            filesystem.clone(),
            uts.clone(),
            sysv_shm.clone(),
            proc_registry,
        );
        Ok(Self {
            id,
            authority,
            filesystem,
            shared_owner,
            default_credentials,
            uts,
            pids,
            namespaces,
            futex: FutexTable::new(),
            memfds,
            sysv_shm,
            shared_files,
            drm_render_enabled,
            fs_watch: FsWatchService::default(),
            active_slices: crate::memory::ActiveSliceTracker::for_machine(),
            socket_bridges: BTreeMap::new(),
            unix_bridges: crate::UnixBridgeTable::new(),
        })
    }

    /// Publishes whether the machine has a 3D GPU available to this container.
    ///
    /// `/dev/dri/renderD128` and its `/sys` PCI/DRM topology appear only when
    /// `available` is true AND this container's [`ProcessAuthority`] grants
    /// `DeviceClassRights::GPU`.
    pub fn set_gpu_3d_available(&self, available: bool) {
        let enabled = available && self.authority.derive_gpu_open_cap().is_ok();
        self.drm_render_enabled.store(enabled, Ordering::Release);
    }

    pub const fn id(&self) -> ContainerId {
        self.id
    }

    /// Records that the executing processor is running a native user slice
    /// inside this container until the returned guard is dropped.
    pub fn enter_slice(&self) -> crate::memory::ActiveSliceGuard<'_> {
        self.active_slices.enter()
    }

    /// Bitmask of processors currently executing a native user slice inside
    /// this container.
    pub fn active_slice_mask(&self) -> u64 {
        self.active_slices.active_mask()
    }

    /// Container-wide page cache for coherent file-backed `MAP_SHARED` mappings.
    pub fn shared_files(&self) -> &SharedFileCache {
        &self.shared_files
    }

    /// Machine-wide clean file page cache backing this container's mounts.
    pub fn page_cache(&self) -> &crate::FilePageCache {
        self.filesystem.page_cache()
    }

    /// Container-isolated `memfd_create(2)` registry.
    pub fn memfds(&self) -> &MemfdRegistry {
        &self.memfds
    }

    /// Container-isolated SysV shared memory registry.
    pub fn sysv_shm(&self) -> &SysvShmRegistry {
        &self.sysv_shm
    }

    /// Container-scoped bounded filesystem watch service (`inotify(7)`).
    pub fn fs_watch(&self) -> &FsWatchService {
        &self.fs_watch
    }

    /// Looks up an explicitly granted cross-ABI `AF_UNIX` bridge connector at
    /// normalized container socket path `path`.
    pub fn socket_bridge(&self, path: &str) -> Option<&crate::IpcConnector> {
        self.socket_bridges.get(path)
    }

    /// Creates a pathname `AF_UNIX` socket node (`S_IFSOCK`) in this
    /// container's VFS with `0o777 & !umask` permissions, honoring mount
    /// isolation, `EROFS`, permissions, and refusing to shadow configured
    /// cross-ABI `socket_bridges`.
    pub async fn bind_unix_socket_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        umask: u32,
        creds: &Credentials,
        now: u64,
    ) -> Result<(u64, u64), u64> {
        self.filesystem
            .create_unix_socket_at(base_dir, raw_path, umask, creds, now, &self.socket_bridges)
            .await
    }

    /// Resolves a pathname `AF_UNIX` socket in this container's VFS and returns
    /// its stable `(device, inode)` key.
    pub async fn lookup_unix_socket_at(
        &self,
        base_dir: &str,
        raw_path: &str,
        creds: &Credentials,
    ) -> Result<(u64, u64), u64> {
        self.filesystem
            .lookup_unix_socket_at(base_dir, raw_path, creds)
            .await
    }

    /// Per-container table of active cross-ABI `AF_UNIX` bridge streams.
    pub fn unix_bridges(&self) -> &crate::UnixBridgeTable {
        &self.unix_bridges
    }

    /// The authority ceiling of every process running in this container.
    pub fn authority(&self) -> &ProcessAuthority {
        &self.authority
    }

    /// Linux capability mask bounded by this container's [`ProcessAuthority`].
    /// `uid 0`, setuid binaries, and file capabilities inside this container
    /// never exceed this ceiling.
    pub fn authority_cap_ceiling(&self) -> u64 {
        authority_cap_ceiling_for(&self.authority)
    }

    /// Clamps `creds`' capability sets to this container's
    /// [`Self::authority_cap_ceiling`], ensuring neither initial process
    /// credentials nor overrides exceed the container's [`ProcessAuthority`].
    pub fn clamp_credentials(&self, creds: &mut Credentials) {
        creds.capabilities.clamp(self.authority_cap_ceiling());
    }

    /// This container's isolated filesystem (root and mounts).
    pub fn filesystem(&self) -> &ContainerFilesystem<S> {
        &self.filesystem
    }

    /// Root container namespace bundle and container-scoped namespace registry.
    pub fn namespaces_root(&self) -> &ContainerNamespaceRoot<S> {
        &self.namespaces
    }

    /// Clones a fresh [`LinuxNamespaceSet`] pointing at this container's root
    /// namespaces (used when starting the container's initial process).
    pub fn root_namespace_set(&self) -> LinuxNamespaceSet<S> {
        self.namespaces.root_set()
    }

    /// This container's UNIX98 PTY registry (`/dev/ptmx`, `/dev/pts/<n>`).
    pub fn ptys(&self) -> &PtyRegistry {
        self.filesystem.ptys()
    }

    /// This container's named FIFO (`S_IFIFO`) rendezvous registry.
    pub fn fifos(&self) -> &FifoRegistry {
        self.filesystem.fifos()
    }

    /// This container's `/proc` process, mount, and network snapshot registry.
    pub fn proc_registry(&self) -> &ProcRegistry {
        self.filesystem.proc_registry()
    }

    /// The owner and group presented on every shared mount in this container.
    pub const fn shared_owner(&self) -> SharedOwner {
        self.shared_owner
    }

    /// Default Linux credentials for processes started in this container.
    pub fn default_credentials(&self) -> &Credentials {
        &self.default_credentials
    }

    /// This container's isolated PID namespace (starts at 1).
    pub fn pid_namespace(&self) -> &PidNamespace {
        &self.pids
    }

    /// This container's futex wait table.
    pub fn futex_table(&self) -> &FutexTable {
        &self.futex
    }

    /// Allocates the next container-local PID (starting at 1) and returns an
    /// RAII guard that releases it once all threads of the process have exited.
    pub fn allocate_process(&self) -> Result<ContainerProcessGuard, u64> {
        let pid = self.pids.allocate_process()?;
        Ok(ContainerProcessGuard {
            pids: self.pids.clone(),
            pid,
        })
    }

    /// Live process count inside this container (`sysinfo().procs`).
    pub fn process_count(&self) -> u32 {
        self.pids.process_count()
    }

    /// Returns a point-in-time telemetry snapshot of this container's mounts,
    /// PID namespace counts, UTS names, and overlay page occupancy.
    pub fn telemetry(&self) -> LinuxContainerSnapshot {
        let uts = self.uts.lock();
        let hostname = core::str::from_utf8(uts.hostname.as_bytes())
            .unwrap_or("")
            .to_owned();
        let domainname = core::str::from_utf8(uts.domainname.as_bytes())
            .unwrap_or("")
            .to_owned();
        drop(uts);
        let pids = self.pids.telemetry();
        let mut total_overlay_pages = 0u64;
        let mount_list = self.filesystem.mounts();
        let mut mounts = Vec::with_capacity(mount_list.len());
        for mount in &mount_list {
            let fs = mount.backing.resolved().fs();
            let overlay_pages = fs.overlay_pages();
            total_overlay_pages = total_overlay_pages.saturating_add(overlay_pages);
            mounts.push(ContainerMountSnapshot {
                target: mount.target.clone(),
                kind: fs.kind_name(),
                sharing: match mount.grant.sharing {
                    MountSharing::Private => "private",
                    MountSharing::Shared => "shared",
                },
                read_only: mount.flags().contains(MountFlags::READ_ONLY),
                overlay_pages,
            });
        }
        LinuxContainerSnapshot {
            id: self.id.raw(),
            hostname,
            domainname,
            live_processes: pids.live_processes,
            allocated_pids: pids.allocated_pids,
            live_threads: pids.live_threads,
            overlay_pages: total_overlay_pages,
            mounts,
        }
    }

    /// Container UTS hostname (`uname().nodename`).
    pub fn hostname(&self) -> UtsField {
        self.uts.lock().hostname
    }

    /// Container UTS domain name (`uname().domainname`).
    pub fn domainname(&self) -> UtsField {
        self.uts.lock().domainname
    }

    /// Updates this container's UTS hostname (`sethostname`).
    pub fn set_hostname(&self, name: UtsField) {
        self.uts.lock().hostname = name;
    }

    /// Updates this container's UTS domain name (`setdomainname`).
    pub fn set_domainname(&self, name: UtsField) {
        self.uts.lock().domainname = name;
    }

    /// Renders `/etc/resolv.conf` for this container from `dns_servers`
    /// (the resolver addresses returned by `ComponentNetworkService::dns_servers`).
    ///
    /// Returns an empty document if the container was not granted
    /// [`crate::NetworkAuthorityRights::DNS`].
    pub fn resolv_conf(&self, dns_servers: &[crate::NetworkIpAddress]) -> String {
        if self.authority.derive_dns_cap().is_err() {
            return String::new();
        }
        format_resolv_conf(dns_servers)
    }

    /// Renders `/etc/hosts` for this container, mapping `127.0.0.1` and `::1`
    /// to `localhost` and the container's current UTS hostname.
    pub fn hosts(&self) -> String {
        let hostname = self.hostname();
        let host = core::str::from_utf8(hostname.as_bytes()).unwrap_or("");
        format_hosts(host)
    }

    /// Returns the synthesized bytes for container-managed `/etc` name
    /// resolution files (`/etc/resolv.conf`, `/etc/hosts`), or `None` for any
    /// other path.
    pub fn synthetic_etc_file(
        &self,
        path: &str,
        dns_servers: &[crate::NetworkIpAddress],
    ) -> Option<Vec<u8>> {
        let normalized = normalize_container_path(path).ok()?;
        match normalized.as_str() {
            "/etc/resolv.conf" => Some(self.resolv_conf(dns_servers).into_bytes()),
            "/etc/hosts" => Some(self.hosts().into_bytes()),
            _ => None,
        }
    }
}

/// Formats `/etc/resolv.conf` with one `nameserver <ip>` line per resolver.
pub fn format_resolv_conf(dns_servers: &[crate::NetworkIpAddress]) -> String {
    use core::fmt::Write;
    let mut out = String::new();
    for server in dns_servers {
        match *server {
            crate::NetworkIpAddress::Ipv4(addr) => {
                let ip = core::net::Ipv4Addr::from(addr.octets());
                let _ = writeln!(out, "nameserver {ip}");
            }
            crate::NetworkIpAddress::Ipv6(addr) => {
                let ip = core::net::Ipv6Addr::from(addr.octets());
                let _ = writeln!(out, "nameserver {ip}");
            }
        }
    }
    out
}

/// Formats `/etc/hosts` for loopback IPv4/IPv6 and the container's hostname.
pub fn format_hosts(hostname: &str) -> String {
    use core::fmt::Write;
    let mut out = String::new();
    let trimmed = hostname.trim();
    if trimmed.is_empty() || trimmed == "localhost" || trimmed == "(none)" {
        let _ = writeln!(out, "127.0.0.1 localhost");
        let _ = writeln!(out, "::1 localhost");
    } else {
        let _ = writeln!(out, "127.0.0.1 localhost {trimmed}");
        let _ = writeln!(out, "::1 localhost {trimmed}");
    }
    out
}

async fn attach_container_mount<S: Storage>(
    container_id: ContainerId,
    caller_authority: &ProcessAuthority,
    caller_namespace: &Namespace<S>,
    spec: &ContainerMountSpec,
    container_authority: &mut ProcessAuthority,
) -> Result<ContainerMount<S>, ContainerError> {
    if spec.sharing == ContainerMountSharing::EphemeralOverlay {
        // An ephemeral overlay never mutates its read-only lower directory, so
        // the caller only needs READ (plus EXECUTE when requested) on the lower
        // path; writes stay in the container's private UserMemoryPool upper.
        let lower_rights =
            spec.rights & (DirectoryAuthorityRights::READ | DirectoryAuthorityRights::EXECUTE);
        let preopen = caller_authority
            .derive_directory_preopen(&spec.source_path, &spec.target_path, lower_rights)
            .map_err(|source| ContainerError::Authority {
                path: spec.source_path.clone(),
                source,
            })?;
        let source = preopen.source_path();
        let resolved = caller_namespace
            .resolve_following(source, Follow::Within(source))
            .await
            .map_err(|error| ContainerError::Filesystem {
                path: source.to_owned(),
                error,
            })?;
        let metadata = resolved.fs().stat(resolved.path()).await.map_err(|error| {
            ContainerError::Filesystem {
                path: source.to_owned(),
                error,
            }
        })?;
        if metadata.kind != NodeKind::Directory {
            return Err(ContainerError::NotADirectory {
                path: source.to_owned(),
            });
        }
        let pinned = PinnedLower::from_held(resolved.held()).map_err(|error| {
            ContainerError::Filesystem {
                path: source.to_owned(),
                error,
            }
        })?;
        let upper = MemoryFs::with_budget(
            caller_namespace.table().allocate_device(),
            caller_namespace.table().memory_storage(),
        );
        let overlay = OverlayFs::new(upper, pinned);
        let grant = MountGrant {
            rights: effective_fs_rights(
                spec.rights,
                FileSystemRights::READ | FileSystemRights::WRITE,
            ),
            sharing: MountSharing::Private,
        };
        let container_preopen = DirectoryPreopen::new(
            spec.target_path.clone(),
            spec.target_path.clone(),
            spec.rights,
        )
        .map_err(|source| ContainerError::Authority {
            path: spec.target_path.clone(),
            source,
        })?;
        container_authority.insert_directory_preopen(container_preopen);
        return Ok(ContainerMount::new_initial(
            spec.target_path.clone(),
            HeldPath::from_overlay(overlay, grant),
            grant,
            spec.rights,
            None,
            false,
        ));
    }

    let requested_sharing = match spec.sharing {
        ContainerMountSharing::Private => MountSharing::Private,
        ContainerMountSharing::Shared => MountSharing::Shared,
        ContainerMountSharing::EphemeralOverlay => unreachable!("handled above"),
    };

    let preopen = caller_authority
        .derive_directory_preopen(&spec.source_path, &spec.target_path, spec.rights)
        .map_err(|source| ContainerError::Authority {
            path: spec.source_path.clone(),
            source,
        })?;
    let source = preopen.source_path();
    let resolved = caller_namespace
        .resolve_following(source, Follow::Within(source))
        .await
        .map_err(|error| ContainerError::Filesystem {
            path: source.to_owned(),
            error,
        })?;
    let metadata =
        resolved
            .fs()
            .stat(resolved.path())
            .await
            .map_err(|error| ContainerError::Filesystem {
                path: source.to_owned(),
                error,
            })?;
    if metadata.kind != NodeKind::Directory {
        return Err(ContainerError::NotADirectory {
            path: source.to_owned(),
        });
    }

    let backing_grant = resolved.grant();
    let wants_write = spec.rights.contains(DirectoryAuthorityRights::WRITE)
        || spec
            .rights
            .contains(DirectoryAuthorityRights::MUTATE_DIRECTORY);
    if wants_write && !backing_grant.rights.contains(FileSystemRights::WRITE) {
        return Err(ContainerError::ReadOnlyMount {
            path: source.to_owned(),
        });
    }
    if backing_grant.sharing != requested_sharing {
        return Err(ContainerError::MountSharingMismatch {
            path: source.to_owned(),
            actual: backing_grant.sharing,
            requested: requested_sharing,
        });
    }
    let private_claim = if requested_sharing == MountSharing::Private {
        match resolved.claim_private(container_id.raw()) {
            Ok(claim) => Some(claim),
            Err(PrivateMountClaimError::AlreadyClaimed) => {
                return Err(ContainerError::PrivateMountBusy {
                    path: source.to_owned(),
                });
            }
            Err(PrivateMountClaimError::NotPrivate) => {
                return Err(ContainerError::MountSharingMismatch {
                    path: source.to_owned(),
                    actual: backing_grant.sharing,
                    requested: requested_sharing,
                });
            }
        }
    } else {
        None
    };

    let container_preopen = DirectoryPreopen::new(
        spec.target_path.clone(),
        spec.target_path.clone(),
        spec.rights,
    )
    .map_err(|source| ContainerError::Authority {
        path: spec.target_path.clone(),
        source,
    })?;
    container_authority.insert_directory_preopen(container_preopen);

    let grant = MountGrant {
        rights: effective_fs_rights(spec.rights, backing_grant.rights),
        sharing: requested_sharing,
    };
    Ok(ContainerMount::new_initial(
        spec.target_path.clone(),
        resolved.held(),
        grant,
        spec.rights,
        private_claim,
        false,
    ))
}

fn effective_fs_rights(
    requested: DirectoryAuthorityRights,
    backing: FileSystemRights,
) -> FileSystemRights {
    let mut rights = FileSystemRights::empty();
    if requested.contains(DirectoryAuthorityRights::READ)
        && backing.contains(FileSystemRights::READ)
    {
        rights |= FileSystemRights::READ;
    }
    if (requested.contains(DirectoryAuthorityRights::WRITE)
        || requested.contains(DirectoryAuthorityRights::MUTATE_DIRECTORY))
        && backing.contains(FileSystemRights::WRITE)
    {
        rights |= FileSystemRights::WRITE;
    }
    rights
}

fn is_valid_submount_target(target: &str) -> bool {
    target.len() > 1 && target.strip_prefix('/').and_then(FsPath::new).is_some()
}

fn build_container_path(segments: &[String]) -> String {
    if segments.is_empty() {
        return String::from("/");
    }
    let total_len: usize = segments.iter().map(|s| 1 + s.len()).sum();
    let mut out = String::with_capacity(total_len);
    for seg in segments {
        out.push('/');
        out.push_str(seg);
    }
    out
}

fn last_raw_component(raw_path: &str) -> Option<&str> {
    raw_path.rsplit('/').find(|s| !s.is_empty())
}

/// Normalizes an absolute path strictly within a container's `"/"`, clamping
/// `".."` at `"/"` as Linux does so no path can escape the container's root.
pub(crate) fn normalize_container_path(path: &str) -> FsResult<String> {
    if !path.starts_with('/') || path.as_bytes().contains(&0) {
        return Err(FsError::Invalid);
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            name => segments.push(name),
        }
    }
    if segments.is_empty() {
        return Ok(String::from("/"));
    }
    let mut normalized = String::new();
    for segment in segments {
        normalized.push('/');
        normalized.push_str(segment);
    }
    Ok(normalized)
}

fn resolve_container_symlink(link: &str, target: &str) -> FsResult<String> {
    if target.is_empty() || target.as_bytes().contains(&0) {
        return Err(FsError::Invalid);
    }
    if target.starts_with('/') {
        return normalize_container_path(target);
    }
    let parent = crate::parent_path(link);
    let mut joined = String::with_capacity(parent.len() + 1 + target.len());
    joined.push_str(parent);
    if !parent.ends_with('/') {
        joined.push('/');
    }
    joined.push_str(target);
    normalize_container_path(&joined)
}

fn relative_within_mount<'a>(mount_point: &str, normalized: &'a str) -> &'a str {
    if mount_point == "/" {
        normalized.strip_prefix('/').unwrap_or(normalized)
    } else {
        normalized
            .strip_prefix(mount_point)
            .and_then(|rest| rest.strip_prefix('/').or(Some(rest)))
            .unwrap_or("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::UnsupportedStorage;
    use crate::vfs::{BOOT_DEVICE, MemoryFs, MountTable, write_bytes};
    use crate::{BootFs, ClockAuthorityRights, EmbeddedBootDirectory, EmbeddedBootFs};

    const TEST_BOOT_IMAGE: EmbeddedBootFs = EmbeddedBootFs::new(
        &[
            EmbeddedBootDirectory::new("root-a", 0),
            EmbeddedBootDirectory::new("root-b", 0),
            EmbeddedBootDirectory::new("shared", 0),
            EmbeddedBootDirectory::new("host-secret", 0),
            EmbeddedBootDirectory::new("priv", 0),
            EmbeddedBootDirectory::new("ro", 0),
            EmbeddedBootDirectory::new("noexec", 0),
        ],
        &[],
    );

    pub(super) fn test_namespace() -> Namespace<UnsupportedStorage> {
        Namespace::new(MountTable::new(
            BootFs::new(TEST_BOOT_IMAGE, BOOT_DEVICE),
            4,
        ))
    }

    const RWX: DirectoryAuthorityRights = DirectoryAuthorityRights::READ
        .union(DirectoryAuthorityRights::WRITE)
        .union(DirectoryAuthorityRights::MUTATE_DIRECTORY)
        .union(DirectoryAuthorityRights::EXECUTE);
    const RX: DirectoryAuthorityRights =
        DirectoryAuthorityRights::READ.union(DirectoryAuthorityRights::EXECUTE);

    fn block_on<T>(future: impl core::future::Future<Output = T>) -> T {
        let mut future = core::pin::pin!(future);
        let waker = futures::task::noop_waker_ref();
        let mut cx = core::task::Context::from_waker(waker);
        loop {
            if let core::task::Poll::Ready(value) = future.as_mut().poll(&mut cx) {
                return value;
            }
        }
    }

    pub(super) fn mount_memory(
        ns: &Namespace<UnsupportedStorage>,
        point: &str,
        rights: FileSystemRights,
        sharing: MountSharing,
    ) -> MemoryFs {
        let fs = MemoryFs::new(ns.table().allocate_device());
        let cap = ProcessAuthority::root().derive_mount_cap(point).unwrap();
        block_on(ns.mount(
            &cap,
            MountedFs::Memory(fs.clone()),
            MountGrant { rights, sharing },
        ))
        .expect("mount memory fs");
        fs
    }

    async fn create_file(fs: &MemoryFs, path: &str, data: &[u8]) {
        let path = FsPath::new(path).unwrap();
        let _ = fs
            .open(
                path,
                helios_hal::fs::OpenFlags::CREATE,
                0,
                &crate::StoragePayer::for_test(),
            )
            .await
            .unwrap();
        write_bytes(fs, path, helios_hal::fs::WritePosition::At(0), data, 0)
            .await
            .unwrap();
    }

    #[test]
    fn side_by_side_containers_have_isolated_roots_mounts_pids_and_hostnames() {
        let host_ns = test_namespace();
        let rw = FileSystemRights::READ | FileSystemRights::WRITE;

        let root_a = mount_memory(&host_ns, "/root-a", rw, MountSharing::Private);
        let root_b = mount_memory(&host_ns, "/root-b", rw, MountSharing::Private);
        let shared = mount_memory(&host_ns, "/shared", rw, MountSharing::Shared);
        let host_only = mount_memory(&host_ns, "/host-secret", rw, MountSharing::Shared);

        block_on(async {
            create_file(&root_a, "marker", b"container-a").await;
            create_file(&root_b, "marker", b"container-b").await;
            create_file(&shared, "note", b"shared-data").await;
            create_file(&host_only, "secret", b"host-secret").await;
        });
        root_a
            .set_owner(FsPath::new("marker").unwrap(), Some(500), Some(501), 0)
            .unwrap();
        root_a
            .set_permissions(FsPath::new("marker").unwrap(), 0o4755, 0)
            .unwrap();
        shared
            .set_permissions(FsPath::new("note").unwrap(), 0o4755, 0)
            .unwrap();

        let container_a = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(1).unwrap()),
            &ProcessAuthority::root(),
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/root-a"),
                    target_path: String::from("/"),
                    rights: RWX,
                    sharing: ContainerMountSharing::Private,
                },
                mounts: vec![ContainerMountSpec {
                    source_path: String::from("/shared"),
                    target_path: String::from("/data"),
                    rights: RX,
                    sharing: ContainerMountSharing::Shared,
                }],
                shared_owner: SharedOwner {
                    uid: 1000,
                    gid: 1000,
                },
                credentials: Credentials::for_ids(0, 0, Vec::new()),
                hostname: UtsField::from_configured("alpha").unwrap(),
                domainname: UtsField::from_configured("a.local").unwrap(),
                socket_bridges: Vec::new(),
            },
        ))
        .expect("container A creates");

        let container_b = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(2).unwrap()),
            &ProcessAuthority::root(),
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/root-b"),
                    target_path: String::from("/"),
                    rights: RWX,
                    sharing: ContainerMountSharing::Private,
                },
                mounts: vec![ContainerMountSpec {
                    source_path: String::from("/shared"),
                    target_path: String::from("/shared"),
                    rights: RX,
                    sharing: ContainerMountSharing::Shared,
                }],
                shared_owner: SharedOwner {
                    uid: 2000,
                    gid: 2000,
                },
                credentials: Credentials::for_ids(1001, 1001, vec![10]),
                hostname: UtsField::from_configured("beta").unwrap(),
                domainname: UtsField::from_configured("b.local").unwrap(),
                socket_bridges: Vec::new(),
            },
        ))
        .expect("container B creates");

        // Each container starts its own PID namespace at 1 and counts only its
        // own processes.
        let pid_a1 = container_a.allocate_process().unwrap();
        let pid_b1 = container_b.allocate_process().unwrap();
        assert_eq!(pid_a1.pid().get(), 1);
        assert_eq!(pid_b1.pid().get(), 1);
        assert_eq!(container_a.process_count(), 1);
        assert_eq!(container_b.process_count(), 1);
        let pid_a2 = container_a.allocate_process().unwrap();
        assert_eq!(pid_a2.pid().get(), 2);
        assert_eq!(container_a.process_count(), 2);
        assert_eq!(container_b.process_count(), 1);

        // Isolated hostnames and domain names.
        assert_eq!(container_a.hostname().as_bytes(), b"alpha");
        assert_eq!(container_b.hostname().as_bytes(), b"beta");
        container_a.set_hostname(UtsField::from_configured("alpha-2").unwrap());
        assert_eq!(container_a.hostname().as_bytes(), b"alpha-2");
        assert_eq!(container_b.hostname().as_bytes(), b"beta");

        // Each container sees only its own root and mounts; neither can see the
        // other's root or unmounted host paths, even via `..`.
        block_on(async {
            let a_marker = container_a
                .filesystem()
                .read_executable("/marker")
                .await
                .unwrap();
            let b_marker = container_b
                .filesystem()
                .read_executable("/marker")
                .await
                .unwrap();
            assert!(
                matches!(a_marker, FileContents::Written(bytes) if bytes.as_ref() == b"container-a")
            );
            assert!(
                matches!(b_marker, FileContents::Written(bytes) if bytes.as_ref() == b"container-b")
            );

            // Neither container can see `/host-secret` or the other's mount point.
            assert_eq!(
                container_a.filesystem().stat("/host-secret/secret").await,
                Err(FsError::NoEntry)
            );
            assert_eq!(
                container_a
                    .filesystem()
                    .stat("/../../../root-b/marker")
                    .await,
                Err(FsError::NoEntry)
            );
            assert_eq!(
                container_a.filesystem().stat("/shared/note").await,
                Err(FsError::NoEntry)
            );
            assert_eq!(
                container_b.filesystem().stat("/data/note").await,
                Err(FsError::NoEntry)
            );

            // Private mount preserves stored metadata and honours suid; shared
            // mount presents each container's own `SharedOwner` with NO_SUID | NO_DEV.
            let a_priv = container_a.filesystem().stat("/marker").await.unwrap();
            assert_eq!(
                a_priv.unix,
                UnixAttributes {
                    permissions: 0o4755,
                    uid: 500,
                    gid: 501,
                }
            );
            assert!(a_priv.flags.honours_exec_privileges());

            let a_shared = container_a.filesystem().stat("/data/note").await.unwrap();
            assert_eq!(
                a_shared.unix,
                UnixAttributes {
                    permissions: 0o555,
                    uid: 1000,
                    gid: 1000,
                }
            );
            assert!(
                a_shared
                    .flags
                    .contains(MountFlags::READ_ONLY | MountFlags::NO_SUID | MountFlags::NO_DEV)
            );

            let b_shared = container_b.filesystem().stat("/shared/note").await.unwrap();
            assert_eq!(
                b_shared.unix,
                UnixAttributes {
                    permissions: 0o555,
                    uid: 2000,
                    gid: 2000,
                }
            );
        });

        // A second container cannot claim `/root-a` while container A is alive.
        let conflict = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(3).unwrap()),
            &ProcessAuthority::root(),
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/root-a"),
                    target_path: String::from("/"),
                    rights: RWX,
                    sharing: ContainerMountSharing::Private,
                },
                mounts: Vec::new(),
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::UNSET,
                domainname: UtsField::UNSET,
                socket_bridges: Vec::new(),
            },
        ));
        assert!(matches!(
            conflict,
            Err(ContainerError::PrivateMountBusy { .. })
        ));

        // Dropping container A releases `/root-a` so a new container can claim it.
        drop(pid_a1);
        drop(pid_a2);
        drop(container_a);
        let reclaimed = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(4).unwrap()),
            &ProcessAuthority::root(),
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/root-a"),
                    target_path: String::from("/"),
                    rights: RWX,
                    sharing: ContainerMountSharing::Private,
                },
                mounts: Vec::new(),
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::UNSET,
                domainname: UtsField::UNSET,
                socket_bridges: Vec::new(),
            },
        ));
        assert!(reclaimed.is_ok());
    }

    #[test]
    fn container_refuses_sharing_mismatch_and_widening_beyond_caller_authority() {
        let host_ns = test_namespace();
        let rw = FileSystemRights::READ | FileSystemRights::WRITE;
        let _priv_fs = mount_memory(&host_ns, "/priv", rw, MountSharing::Private);
        let _ro_shared = mount_memory(
            &host_ns,
            "/ro",
            FileSystemRights::READ,
            MountSharing::Shared,
        );

        // Shared backing mount cannot be promoted to Private.
        let promote = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(1).unwrap()),
            &ProcessAuthority::root(),
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/ro"),
                    target_path: String::from("/"),
                    rights: RX,
                    sharing: ContainerMountSharing::Private,
                },
                mounts: Vec::new(),
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::UNSET,
                domainname: UtsField::UNSET,
                socket_bridges: Vec::new(),
            },
        ));
        assert!(matches!(
            promote,
            Err(ContainerError::MountSharingMismatch { .. })
        ));

        // Private backing mount cannot be downgraded to Shared.
        let demote = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(2).unwrap()),
            &ProcessAuthority::root(),
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/priv"),
                    target_path: String::from("/"),
                    rights: RWX,
                    sharing: ContainerMountSharing::Shared,
                },
                mounts: Vec::new(),
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::UNSET,
                domainname: UtsField::UNSET,
                socket_bridges: Vec::new(),
            },
        ));
        assert!(matches!(
            demote,
            Err(ContainerError::MountSharingMismatch { .. })
        ));

        // Read-only backing mount cannot grant WRITE.
        let write_on_ro = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(3).unwrap()),
            &ProcessAuthority::root(),
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/ro"),
                    target_path: String::from("/"),
                    rights: RWX,
                    sharing: ContainerMountSharing::Shared,
                },
                mounts: Vec::new(),
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::UNSET,
                domainname: UtsField::UNSET,
                socket_bridges: Vec::new(),
            },
        ));
        assert!(matches!(
            write_on_ro,
            Err(ContainerError::ReadOnlyMount { .. })
        ));

        // Caller with narrow authority cannot grant a mount outside its authority.
        let mut narrow_caller = ProcessAuthority::empty();
        narrow_caller.insert_directory_preopen(DirectoryPreopen::new("/ro", "/ro", RX).unwrap());
        let widened = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(4).unwrap()),
            &narrow_caller,
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/priv"),
                    target_path: String::from("/"),
                    rights: RX,
                    sharing: ContainerMountSharing::Private,
                },
                mounts: Vec::new(),
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::UNSET,
                domainname: UtsField::UNSET,
                socket_bridges: Vec::new(),
            },
        ));
        assert!(matches!(widened, Err(ContainerError::Authority { .. })));

        // A uid 0 container built with narrow authority lacks clock/network rights
        // and cannot read an executable from a mount without EXECUTE right.
        let read_only_no_exec = mount_memory(
            &host_ns,
            "/noexec",
            FileSystemRights::READ | FileSystemRights::WRITE,
            MountSharing::Shared,
        );
        block_on(create_file(&read_only_no_exec, "bin", b"\x7fELF"));
        let container = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(5).unwrap()),
            &ProcessAuthority::root(),
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/noexec"),
                    target_path: String::from("/"),
                    rights: DirectoryAuthorityRights::READ,
                    sharing: ContainerMountSharing::Shared,
                },
                mounts: Vec::new(),
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::from_configured("narrow").unwrap(),
                domainname: UtsField::UNSET,
                socket_bridges: Vec::new(),
            },
        ))
        .unwrap();
        assert_eq!(container.default_credentials().user.effective, 0);
        assert!(container.authority().derive_set_wall_clock_cap().is_err());
        assert!(container.authority().derive_tcp_cap().is_err());
        assert_eq!(
            container.authority().clock_rights(),
            ClockAuthorityRights::empty()
        );
        assert!(matches!(
            block_on(container.filesystem().read_executable("/bin")),
            Err(FsError::NotPermitted)
        ));
    }

    #[test]
    fn ephemeral_container_pins_shared_and_attaches_additional_preopens() {
        let host_ns = test_namespace();
        let rw = FileSystemRights::READ | FileSystemRights::WRITE;
        let extra = mount_memory(&host_ns, "/shared", rw, MountSharing::Shared);
        block_on(create_file(&extra, "tool", b"\x7fELF-tool"));

        let mut authority = ProcessAuthority::empty();
        authority.insert_directory_preopen(DirectoryPreopen::new("/", "/", RX).unwrap());
        authority.insert_directory_preopen(DirectoryPreopen::new("/shared", "/opt", RX).unwrap());

        let container = LinuxContainer::ephemeral(
            ContainerId::new(NonZeroU64::new(7).unwrap()),
            authority,
            &host_ns,
        );
        for mount in container.filesystem().mounts() {
            if !mount.is_pseudo() {
                assert_eq!(mount.grant().sharing, MountSharing::Shared);
            }
        }
        assert!(block_on(container.filesystem().read_executable("/opt/tool")).is_ok());
        assert!(matches!(
            block_on(container.filesystem().read_executable("/shared/tool")),
            Err(FsError::NoEntry)
        ));

        // A sandboxed `"/"` preopen (`source_path != "/"`) binds `"/"` to that
        // source directory alone and never widens access to the host `"/"`.
        let host_secret = mount_memory(&host_ns, "/host-secret", rw, MountSharing::Shared);
        block_on(create_file(&host_secret, "secret", b"\x7fELF-secret"));
        let mut sandboxed_authority = ProcessAuthority::empty();
        sandboxed_authority
            .insert_directory_preopen(DirectoryPreopen::new("/shared", "/", RX).unwrap());
        let sandboxed = LinuxContainer::ephemeral(
            ContainerId::new(NonZeroU64::new(8).unwrap()),
            sandboxed_authority,
            &host_ns,
        );
        assert!(block_on(sandboxed.filesystem().read_executable("/tool")).is_ok());
        assert!(matches!(
            block_on(
                sandboxed
                    .filesystem()
                    .read_executable("/host-secret/secret")
            ),
            Err(FsError::NoEntry)
        ));
    }

    #[test]
    fn container_path_walker_enforces_symlinks_boundaries_and_errors() {
        let host_ns = test_namespace();
        let rw = FileSystemRights::READ | FileSystemRights::WRITE;
        let ro = FileSystemRights::READ;

        let root_fs = mount_memory(&host_ns, "/root-a", rw, MountSharing::Private);
        let ro_fs = mount_memory(&host_ns, "/ro", ro, MountSharing::Shared);
        block_on(async {
            create_file(&root_fs, "alpha", b"hello").await;
            create_file(&ro_fs, "fixed", b"ro-data").await;
        });

        let container = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(9).unwrap()),
            &ProcessAuthority::root(),
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/root-a"),
                    target_path: String::from("/"),
                    rights: RWX,
                    sharing: ContainerMountSharing::Private,
                },
                mounts: vec![ContainerMountSpec {
                    source_path: String::from("/ro"),
                    target_path: String::from("/ro"),
                    rights: RX,
                    sharing: ContainerMountSharing::Shared,
                }],
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::UNSET,
                domainname: UtsField::UNSET,
                socket_bridges: Vec::new(),
            },
        ))
        .expect("container creates");
        let fs = container.filesystem();

        let root = Credentials::root();
        let payer = crate::StoragePayer::for_test();
        block_on(async {
            // Component walker catches missing and non-directory intermediate components.
            assert!(matches!(
                fs.stat_at("/", "nonexistent/..", true, &root).await,
                Err(FsOpError::Fs(FsError::NoEntry))
            ));
            assert!(matches!(
                fs.stat_at("/", "alpha/..", true, &root).await,
                Err(FsOpError::Fs(FsError::NotDirectory))
            ));
            assert!(matches!(
                fs.stat_at("/", "alpha/", true, &root).await,
                Err(FsOpError::Fs(FsError::NotDirectory))
            ));

            // Intermediate symlink expands before `..`, and symlink loop returns `Loop`.
            fs.mkdir_at("/", "sub", 0o755, 0, &root, 1, &payer)
                .await
                .unwrap();
            fs.symlink_at("sub", "/", "sym_sub", &root, 1, &payer)
                .await
                .unwrap();
            let (_, resolved) = fs
                .stat_at("/", "sym_sub/../alpha", true, &root)
                .await
                .unwrap();
            assert_eq!(resolved, "/alpha");

            // `O_PATH | O_NOFOLLOW` opens the symlink itself, and `read_link_resolved`
            // reads its target without re-walking.
            let path_nofollow = OpenRequest {
                read: false,
                write: false,
                create: false,
                exclusive: false,
                truncate: false,
                directory: false,
                nofollow: true,
                path_only: true,
                append: false,
                sync: false,
                dsync: false,
                nonblock: false,
                noctty: false,
                mode: 0,
                umask: 0,
            };
            let (_, sym_path, _) = fs
                .open_at("/", "sym_sub", path_nofollow, &root, 1, &payer)
                .await
                .unwrap();
            assert_eq!(sym_path, "/sym_sub");
            assert_eq!(fs.read_link_resolved(&sym_path).await.unwrap(), "sub");

            fs.symlink_at("loop_b", "/", "loop_a", &root, 1, &payer)
                .await
                .unwrap();
            fs.symlink_at("loop_a", "/", "loop_b", &root, 1, &payer)
                .await
                .unwrap();
            assert!(matches!(
                fs.stat_at("/", "loop_a", true, &root).await,
                Err(FsOpError::Fs(FsError::Loop))
            ));

            // Dangling symlink with O_CREAT | O_EXCL fails with Exists.
            fs.symlink_at("missing_target", "/", "dangling", &root, 1, &payer)
                .await
                .unwrap();
            let excl = OpenRequest {
                read: true,
                write: true,
                create: true,
                exclusive: true,
                truncate: false,
                directory: false,
                nofollow: false,
                path_only: false,
                append: false,
                sync: false,
                dsync: false,
                nonblock: false,
                noctty: false,
                mode: 0o644,
                umask: 0,
            };
            assert!(matches!(
                fs.open_at("/", "dangling", excl, &root, 1, &payer).await,
                Err(FsOpError::Fs(FsError::Exists))
            ));

            // Cross-mount rename and link fail with CrossDevice, and read-only mount fails with ReadOnly.
            assert!(matches!(
                fs.rename_at(
                    "/",
                    "alpha",
                    "/",
                    "/ro/moved",
                    RenameMode::Replace,
                    &root,
                    1,
                    &payer
                )
                .await,
                Err(FsOpError::Fs(FsError::CrossDevice))
            ));
            assert!(matches!(
                fs.link_at(
                    "/",
                    "alpha",
                    "/",
                    "/ro/linked",
                    false,
                    false,
                    &root,
                    1,
                    &payer
                )
                .await,
                Err(FsOpError::Fs(FsError::CrossDevice))
            ));
            assert!(matches!(
                fs.write_at("/ro/fixed", WritePosition::At(0), b"x", &root, 1, &payer)
                    .await,
                Err(FsOpError::Fs(FsError::ReadOnly))
            ));
            assert!(matches!(
                fs.unlink_at("/", "/ro/fixed", false, &root, 1, &payer)
                    .await,
                Err(FsOpError::Fs(FsError::ReadOnly))
            ));
        });
    }

    #[test]
    fn synthetic_etc_resolv_conf_and_hosts_reflect_authority_and_resolvers() {
        let host_ns = test_namespace();
        let resolvers = [
            crate::NetworkIpAddress::Ipv4(crate::Ipv4Address::new([10, 0, 2, 3])),
            crate::NetworkIpAddress::Ipv6(helios_netstack::Ipv6Address::new([
                0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88,
            ])),
        ];

        // Container without DNS authority sees an empty /etc/resolv.conf.
        let no_dns = LinuxContainer::ephemeral(
            ContainerId::new(NonZeroU64::new(9).unwrap()),
            ProcessAuthority::empty(),
            &host_ns,
        );
        assert_eq!(
            no_dns.synthetic_etc_file("/etc/resolv.conf", &resolvers),
            Some(Vec::new())
        );

        // Container with DNS authority sees both IPv4 and IPv6 resolvers.
        let mut with_dns_auth = ProcessAuthority::empty();
        with_dns_auth.grant_network_rights(crate::NetworkAuthorityRights::DNS);
        let with_dns = LinuxContainer::ephemeral(
            ContainerId::new(NonZeroU64::new(10).unwrap()),
            with_dns_auth,
            &host_ns,
        );
        let resolv = String::from_utf8(
            with_dns
                .synthetic_etc_file("/etc/resolv.conf", &resolvers)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            resolv,
            "nameserver 10.0.2.3\nnameserver 2001:4860:4860::8888\n"
        );

        // Default unset UTS hostname ("(none)") is omitted from /etc/hosts.
        let default_hosts = String::from_utf8(
            with_dns
                .synthetic_etc_file("/etc/hosts", &resolvers)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(default_hosts, "127.0.0.1 localhost\n::1 localhost\n");

        // /etc/hosts reflects the container's current UTS hostname.
        with_dns.set_hostname(UtsField::from_bytes(b"app-box").unwrap());
        let hosts = String::from_utf8(
            with_dns
                .synthetic_etc_file("/etc/hosts", &resolvers)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            hosts,
            "127.0.0.1 localhost app-box\n::1 localhost app-box\n"
        );
        assert!(
            with_dns
                .synthetic_etc_file("/etc/passwd", &resolvers)
                .is_none()
        );
    }

    #[test]
    fn ephemeral_overlay_containers_share_readonly_lower_with_isolated_upper_and_direct_host_mounts()
     {
        let host_ns = test_namespace();
        let ro = FileSystemRights::READ;
        let rw = FileSystemRights::READ | FileSystemRights::WRITE;

        let lower_img = mount_memory(&host_ns, "/root-a", ro, MountSharing::Shared);
        let host_shared = mount_memory(&host_ns, "/shared", rw, MountSharing::Shared);
        let payer = crate::StoragePayer::for_test();
        block_on(async {
            create_file(&lower_img, "conf", b"lower-v1").await;
            create_file(&lower_img, "dropme", b"delete-in-a").await;
            lower_img
                .create_directory(FsPath::new("sub").unwrap(), 1, &payer)
                .await
                .unwrap();
            create_file(&lower_img, "sub/old", b"hidden-by-opaque").await;
            lower_img
                .set_owner(FsPath::new("conf").unwrap(), Some(100), Some(101), 2)
                .unwrap();
            lower_img
                .set_permissions(FsPath::new("conf").unwrap(), 0o4755, 3)
                .unwrap();
            lower_img
                .set_xattr_unix(
                    FsPath::new("conf").unwrap(),
                    "security.capability",
                    Bytes::from_static(b"cap-v2"),
                    crate::vfs::XattrSetMode::Any,
                    4,
                )
                .unwrap();
        });

        // Caller holds ONLY READ | EXECUTE on the read-only lower image (no WRITE!)
        // and READ | WRITE | MUTATE_DIRECTORY on the host share.
        let mut narrow_caller = ProcessAuthority::empty();
        narrow_caller
            .insert_directory_preopen(DirectoryPreopen::new("/root-a", "/root-a", RX).unwrap());
        narrow_caller.insert_directory_preopen(
            DirectoryPreopen::new(
                "/shared",
                "/shared",
                DirectoryAuthorityRights::READ
                    | DirectoryAuthorityRights::WRITE
                    | DirectoryAuthorityRights::MUTATE_DIRECTORY,
            )
            .unwrap(),
        );

        let make_config = |host_name: &str| ContainerConfig {
            root: ContainerMountSpec {
                source_path: String::from("/root-a"),
                target_path: String::from("/"),
                rights: RWX,
                sharing: ContainerMountSharing::EphemeralOverlay,
            },
            mounts: vec![ContainerMountSpec {
                source_path: String::from("/shared"),
                target_path: String::from("/work"),
                rights: DirectoryAuthorityRights::READ
                    | DirectoryAuthorityRights::WRITE
                    | DirectoryAuthorityRights::MUTATE_DIRECTORY,
                sharing: ContainerMountSharing::Shared,
            }],
            shared_owner: SharedOwner {
                uid: 1000,
                gid: 1000,
            },
            credentials: Credentials::root(),
            hostname: UtsField::from_configured(host_name).unwrap(),
            domainname: UtsField::UNSET,
            socket_bridges: Vec::new(),
        };

        // Two containers concurrently mount the exact same read-only lower tree.
        let container_a = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(501).unwrap()),
            &narrow_caller,
            &host_ns,
            ProcessAuthority::empty(),
            make_config("overlay-a"),
        ))
        .expect("container A creates over shared RO lower");
        let container_b = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(502).unwrap()),
            &narrow_caller,
            &host_ns,
            ProcessAuthority::empty(),
            make_config("overlay-b"),
        ))
        .expect("container B creates concurrently over same RO lower");

        let root_creds = Credentials::root();
        block_on(async {
            // 1. Container A sees full Private Unix metadata & honours exec privileges.
            let st_a = container_a.filesystem().stat("/conf").await.unwrap();
            assert_eq!(st_a.unix.permissions, 0o4755);
            assert_eq!(st_a.unix.uid, 100);
            assert_eq!(st_a.unix.gid, 101);
            assert!(st_a.flags.honours_exec_privileges());

            // 2. Container A mutates its upper: modifies /conf, unlinks /dropme,
            //    replaces /sub with an opaque dir, and writes a new suid + xattr file.
            let trunc_open = OpenRequest {
                read: true,
                write: true,
                create: false,
                exclusive: false,
                truncate: true,
                directory: false,
                nofollow: false,
                path_only: false,
                append: false,
                sync: false,
                dsync: false,
                nonblock: false,
                noctty: false,
                mode: 0o644,
                umask: 0,
            };
            container_a
                .filesystem()
                .open_at("/", "/conf", trunc_open, &root_creds, 10, &payer)
                .await
                .unwrap();
            let landed = container_a
                .filesystem()
                .write_at(
                    "/conf",
                    WritePosition::At(0),
                    b"upper-a",
                    &root_creds,
                    11,
                    &payer,
                )
                .await
                .unwrap();
            assert_eq!(landed.len, 7);

            container_a
                .filesystem()
                .unlink_at("/", "/dropme", false, &root_creds, 12, &payer)
                .await
                .unwrap();
            container_a
                .filesystem()
                .unlink_at("/", "/sub/old", false, &root_creds, 13, &payer)
                .await
                .unwrap();
            container_a
                .filesystem()
                .unlink_at("/", "/sub", true, &root_creds, 14, &payer)
                .await
                .unwrap();
            container_a
                .filesystem()
                .mkdir_at("/", "/sub", 0o755, 0, &root_creds, 15, &payer)
                .await
                .unwrap();

            // 3. Container A writes persistent data through direct host bind mount `/work`.
            let create_open = OpenRequest {
                create: true,
                ..trunc_open
            };
            container_a
                .filesystem()
                .open_at(
                    "/",
                    "/work/persisted.txt",
                    create_open,
                    &root_creds,
                    16,
                    &payer,
                )
                .await
                .unwrap();
            let cjk = "日本語 한국어 中文".as_bytes();
            container_a
                .filesystem()
                .write_at(
                    "/work/persisted.txt",
                    WritePosition::At(0),
                    cjk,
                    &root_creds,
                    17,
                    &payer,
                )
                .await
                .unwrap();

            // 4. Container B is completely isolated from A's upper mutations,
            //    yet sees A's direct host write on `/work/persisted.txt` immediately.
            assert!(matches!(
                container_a.filesystem().stat("/dropme").await,
                Err(FsError::NoEntry)
            ));
            assert!(matches!(
                container_a.filesystem().stat("/sub/old").await,
                Err(FsError::NoEntry)
            ));
            assert!(container_b.filesystem().stat("/dropme").await.is_ok());
            assert!(container_b.filesystem().stat("/sub/old").await.is_ok());
            let b_conf = container_b
                .filesystem()
                .read_executable("/conf")
                .await
                .unwrap();
            assert!(
                matches!(b_conf, FileContents::Written(bytes) if bytes.as_ref() == b"lower-v1")
            );
            let b_read = container_b
                .filesystem()
                .read_at("/work/persisted.txt", 0, 64)
                .await
                .unwrap();
            assert_eq!(b_read.as_ref(), cjk);

            // 5. Lower image was never written to.
            let lower_conf = lower_img
                .read_at(FsPath::new("conf").unwrap(), 0, 64)
                .await
                .unwrap();
            assert_eq!(lower_conf.as_ref(), b"lower-v1");
            assert!(lower_img.stat(FsPath::new("dropme").unwrap()).await.is_ok());
            assert!(
                lower_img
                    .stat(FsPath::new("sub/old").unwrap())
                    .await
                    .is_ok()
            );

            // 6. Unmounting `/root-a` is refused while overlays hold it, and succeeds
            //    once both containers drop; `/shared/persisted.txt` persists on host.
            let root_auth = ProcessAuthority::root();
            assert!(
                host_ns
                    .unmount(&root_auth.derive_unmount_cap("/root-a").unwrap())
                    .await
                    .is_err()
            );
            drop(container_a);
            assert!(
                host_ns
                    .unmount(&root_auth.derive_unmount_cap("/root-a").unwrap())
                    .await
                    .is_err()
            );
            drop(container_b);
            host_ns
                .unmount(&root_auth.derive_unmount_cap("/root-a").unwrap())
                .await
                .expect("unmount succeeds once overlays drop");
            let host_persisted = host_shared
                .read_at(FsPath::new("persisted.txt").unwrap(), 0, 64)
                .await
                .unwrap();
            assert_eq!(host_persisted.as_ref(), cjk);
        });
    }
}

#[cfg(test)]
mod private_btrfs_tests {
    extern crate std;

    use super::*;
    use alloc::boxed::Box;
    use alloc::collections::BTreeMap;
    use core::ops::ControlFlow;
    use std::io::{Read, Seek, SeekFrom};

    use ferrosys::btrfs::{FormatOptions, format_to};
    use ferrosys::{Metadata as FerrosysMetadata, Timestamp as FerrosysTimestamp, TreeBuilder};
    use futures_lite::future::block_on;
    use helios_hal::fs::DeviceId;
    use helios_hal::vmm::PageFlags;
    use helios_linux::abi::{Abi, Operation};
    use helios_linux::syscall::{
        CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_FSETID, CAP_MKNOD,
        CAP_NET_ADMIN, CAP_NET_BIND_SERVICE, CAP_SETFCAP, CAP_SYS_ADMIN, CAP_SYS_TIME, Call, Clock,
        Denied, DirListEntry, FileAccess, FileStat, Filesystem, LinkOptions, MapError, MemoryFault,
        MemoryTotals, Process, Region, Resources, SpawnError, SpawnedThread, Start, Stdio, Stream,
        SyscallOutcome, System, Thread, Tty, UserMemory, VirtualMemory, WriteError,
        XattrSetMode as LinuxXattrSetMode, dispatch,
    };
    use helios_unix::NoNetwork;

    use crate::io::{MemoryDisk, cache_over};
    use crate::test_support::{TestCpu, UnsupportedHostFileSystem, test_root_entropy, test_timer};
    use crate::vfs::{
        BOOT_DEVICE, BtrfsFs, BtrfsWriteOptions, CommitPolicy, MemoryFs, MountTable, MountedFs,
    };
    use crate::{BootFs, EmbeddedBootDirectory, EmbeddedBootFs};

    const FORMATTED_BYTES: usize = 128 << 20;

    #[derive(Clone, Copy)]
    struct BtrfsTestStorage;
    impl Storage for BtrfsTestStorage {
        type HostShare = UnsupportedHostFileSystem;
        type Disk = MemoryDisk;
    }

    const BTRFS_TEST_BOOT: EmbeddedBootFs = EmbeddedBootFs::new(
        &[
            EmbeddedBootDirectory::new("priv", 0),
            EmbeddedBootDirectory::new("shared", 0),
            EmbeddedBootDirectory::new("ro_priv", 0),
        ],
        &[],
    );

    const RWX: DirectoryAuthorityRights = DirectoryAuthorityRights::READ
        .union(DirectoryAuthorityRights::WRITE)
        .union(DirectoryAuthorityRights::MUTATE_DIRECTORY)
        .union(DirectoryAuthorityRights::EXECUTE);
    const RX: DirectoryAuthorityRights =
        DirectoryAuthorityRights::READ.union(DirectoryAuthorityRights::EXECUTE);

    fn format_btrfs_disk(seed: u8, read_only: bool) -> crate::BlockCache<MemoryDisk> {
        let time = FerrosysTimestamp::from_secs(1_700_000_000);
        let tree = TreeBuilder::new().root(FerrosysMetadata::new(0o755, time));
        let mut image = tempfile::tempfile().expect("temp btrfs image");
        image.set_len(FORMATTED_BYTES as u64).expect("set_len");
        format_to(
            &mut image,
            tree,
            FORMATTED_BYTES as u64,
            FormatOptions::new([seed; 16], time),
        )
        .expect("format btrfs");
        image.seek(SeekFrom::Start(0)).expect("rewind");
        let mut bytes = Vec::new();
        image.read_to_end(&mut bytes).expect("read image");
        let disk = if read_only {
            MemoryDisk::holding("btrfs-priv-ro", &bytes, false)
        } else {
            MemoryDisk::holding_writable("btrfs-priv-rw", &bytes)
        };
        cache_over(&disk, 256, 1)
    }

    fn write_options() -> BtrfsWriteOptions {
        BtrfsWriteOptions {
            entropy: test_root_entropy(),
            concurrency: core::num::NonZeroUsize::new(2).unwrap(),
            compress: None,
            commit: Some(CommitPolicy::for_machine(1 << 30)),
            max_inline: None,
            now: 1_700_000_000_000_000_000,
        }
    }

    fn encode_acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + entries.len() * 8);
        out.extend_from_slice(&2u32.to_le_bytes());
        for &(tag, perm, id) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&perm.to_le_bytes());
            out.extend_from_slice(&id.to_le_bytes());
        }
        out
    }

    fn encode_vfs_cap_v2(effective: bool, permitted: u64, inheritable: u64) -> [u8; 20] {
        let mut out = [0u8; 20];
        let magic = 0x0200_0000u32 | if effective { 1 } else { 0 };
        out[0..4].copy_from_slice(&magic.to_le_bytes());
        out[4..8].copy_from_slice(&(permitted as u32).to_le_bytes());
        out[8..12].copy_from_slice(&(inheritable as u32).to_le_bytes());
        out[12..16].copy_from_slice(&((permitted >> 32) as u32).to_le_bytes());
        out[16..20].copy_from_slice(&((inheritable >> 32) as u32).to_le_bytes());
        out
    }

    // Minimal Linux syscall harness wired directly to a real LinuxContainer.
    #[derive(Clone)]
    struct TestFile {
        path: String,
        kind: NodeKind,
        access: FileAccess,
    }

    struct TestRes;
    impl Resources for TestRes {
        type File = TestFile;
        type Network = NoNetwork;
        type Data = u64;
        type Inotify = helios_unix::NoInotify;
    }

    #[derive(Default)]
    struct TestMem(BTreeMap<u64, u8>);
    impl TestMem {
        fn write_bytes(&mut self, addr: u64, bytes: &[u8]) {
            for (i, &b) in bytes.iter().enumerate() {
                self.0.insert(addr + i as u64, b);
            }
        }
        fn write_cstr(&mut self, addr: u64, s: &str) {
            self.write_bytes(addr, s.as_bytes());
            self.0.insert(addr + s.len() as u64, 0);
        }
        fn read_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
            (0..len)
                .map(|i| *self.0.get(&(addr + i as u64)).unwrap_or(&0))
                .collect()
        }
    }
    impl UserMemory for TestMem {
        async fn read(&self, address: u64, output: &mut [u8]) -> Result<(), MemoryFault> {
            for (i, slot) in output.iter_mut().enumerate() {
                *slot = *self.0.get(&(address + i as u64)).ok_or(MemoryFault)?;
            }
            Ok(())
        }
        async fn check_writable(&self, address: u64, length: usize) -> Result<(), MemoryFault> {
            if address == 0 && length > 0 {
                return Err(MemoryFault);
            }
            Ok(())
        }
        async fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryFault> {
            if address == 0 {
                return Err(MemoryFault);
            }
            self.write_bytes(address, bytes);
            Ok(())
        }
        async fn atomic_load_u32(&self, address: u64) -> Result<u32, MemoryFault> {
            self.try_atomic_load_u32(address)?.ok_or(MemoryFault)
        }
        fn try_atomic_load_u32(&self, address: u64) -> Result<Option<u32>, MemoryFault> {
            let mut raw = [0u8; 4];
            for (i, slot) in raw.iter_mut().enumerate() {
                *slot = *self.0.get(&(address + i as u64)).ok_or(MemoryFault)?;
            }
            Ok(Some(u32::from_le_bytes(raw)))
        }
        async fn atomic_store_u32(&mut self, address: u64, value: u32) -> Result<(), MemoryFault> {
            self.write(address, &value.to_le_bytes()).await
        }
        async fn atomic_compare_exchange_u32(
            &mut self,
            address: u64,
            expected: u32,
            desired: u32,
        ) -> Result<Result<u32, u32>, MemoryFault> {
            let cur = self.atomic_load_u32(address).await?;
            if cur == expected {
                self.atomic_store_u32(address, desired).await?;
                Ok(Ok(cur))
            } else {
                Ok(Err(cur))
            }
        }
    }
    impl VirtualMemory for TestMem {
        fn lowest_address(&self) -> u64 {
            0x1000
        }
        fn map_anywhere(&mut self, _: u64, _: u64, _: PageFlags) -> Result<u64, MapError> {
            Err(MapError::OutOfMemory)
        }
        fn map_at(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
            Err(MapError::OutOfMemory)
        }
        fn unmap(&mut self, _: u64, _: u64) {}
        fn protect(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
            Ok(())
        }
        fn discard(&mut self, _: u64, _: u64) {}
        fn remap(&mut self, _: u64, _: u64, _: u64, _: u64) -> Result<(), MapError> {
            Err(MapError::OutOfMemory)
        }
        fn region(&self, _: u64, _: u64) -> Option<Region> {
            None
        }
        fn free_range(&self, _: u64, _: u64) -> Option<u64> {
            None
        }
    }

    struct TestThread;
    impl Thread<TestRes> for TestThread {
        fn thread_pointer(&self) -> u64 {
            0
        }
        fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
            Ok(())
        }
        fn spawn_thread(
            &mut self,
            _: Process<TestRes>,
            _: SpawnedThread,
        ) -> Result<(), SpawnError> {
            Err(SpawnError::Busy)
        }
    }

    struct ContainerHost<'a> {
        container: &'a LinuxContainer<BtrfsTestStorage>,
        now: u64,
    }

    fn info_to_stat(info: &ContainerNodeInfo) -> FileStat {
        FileStat {
            dev: info.metadata.id.device.raw(),
            ino: info.metadata.id.inode,
            kind: info.metadata.kind,
            permissions: info.unix.permissions,
            nlink: info.metadata.link_count,
            uid: info.unix.uid,
            gid: info.unix.gid,
            rdev: info.rdev,
            size: info.metadata.size,
            access_nanos: info.metadata.access_nanos,
            modified_nanos: info.metadata.modified_nanos,
            status_nanos: info.metadata.status_nanos,
        }
    }

    impl Stdio for ContainerHost<'_> {
        async fn read_input(&mut self, _: usize) -> Result<Bytes, Denied> {
            Ok(Bytes::new())
        }
        async fn write(&mut self, _: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
            Ok(bytes.len())
        }
    }
    impl Clock for ContainerHost<'_> {
        fn now_nanos(&self) -> u64 {
            self.now
        }
        async fn sleep_until(&self, _: u64) {}
    }
    impl System for ContainerHost<'_> {
        fn realtime_nanos(&self) -> u64 {
            self.now
        }
        fn set_realtime_nanos(&mut self, _: u64) -> Result<(), Denied> {
            Err(Denied)
        }
        fn cpu_nanos(&self) -> u64 {
            0
        }
        fn fill_random(&mut self, out: &mut [u8]) {
            out.fill(0);
        }
        fn memory(&self) -> MemoryTotals {
            MemoryTotals {
                total_bytes: 0,
                free_bytes: 0,
            }
        }
        fn process_count(&self) -> u32 {
            1
        }
        fn kernel_version(&self) -> &str {
            "test"
        }
    }
    impl Tty for ContainerHost<'_> {}
    impl helios_linux::syscall::Drm<TestRes> for ContainerHost<'_> {}
    impl helios_linux::syscall::UnixBridge<TestRes> for ContainerHost<'_> {}
    impl helios_linux::syscall::Network<NoNetwork> for ContainerHost<'_> {
        fn to_ip(&self, a: core::convert::Infallible) -> helios_linux::syscall::IpAddr {
            match a {}
        }
        fn encode_ip(&self, _: helios_linux::syscall::IpAddr) -> core::convert::Infallible {
            unreachable!()
        }
    }
    impl Filesystem<TestRes> for ContainerHost<'_> {
        fn file_access(&self, file: &TestFile) -> FileAccess {
            file.access
        }
        fn file_is_directory(&self, file: &TestFile) -> bool {
            file.kind == NodeKind::Directory
        }
        fn file_path<'b>(&self, file: &'b TestFile) -> Option<&'b str> {
            Some(&file.path)
        }
        fn same_file(&self, a: &TestFile, b: &TestFile) -> bool {
            a.path == b.path
        }
        async fn open(
            &mut self,
            base: Option<&TestFile>,
            cwd: &str,
            path: &str,
            request: OpenRequest,
            creds: &Credentials,
        ) -> Result<TestFile, FsOpError> {
            let base_dir = base.map_or(cwd, |f| f.path.as_str());
            let (info, container_path, _) = self
                .container
                .filesystem()
                .open_at(
                    base_dir,
                    path,
                    request,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await?;
            let access = match (request.read, request.write) {
                (true, true) => FileAccess::ReadWrite,
                (true, false) => FileAccess::ReadOnly,
                (false, true) => FileAccess::WriteOnly,
                (false, false) => FileAccess::PathOnly,
            };
            Ok(TestFile {
                path: container_path,
                kind: info.metadata.kind,
                access,
            })
        }
        async fn stat_path(
            &self,
            base: Option<&TestFile>,
            cwd: &str,
            path: &str,
            follow: bool,
            creds: &Credentials,
        ) -> Result<(FileStat, String), FsOpError> {
            let base_dir = base.map_or(cwd, |f| f.path.as_str());
            let (info, resolved) = self
                .container
                .filesystem()
                .stat_at(base_dir, path, follow, creds)
                .await?;
            Ok((info_to_stat(&info), resolved))
        }
        async fn stat_file(&self, file: &TestFile) -> Result<FileStat, FsOpError> {
            let info = self
                .container
                .filesystem()
                .stat_resolved(&file.path)
                .await?;
            Ok(info_to_stat(&info))
        }
        async fn access_path(
            &self,
            base: Option<&TestFile>,
            cwd: &str,
            path: &str,
            check: AccessCheck,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            let base_dir = base.map_or(cwd, |f| f.path.as_str());
            self.container
                .filesystem()
                .access_at(base_dir, path, check, creds)
                .await
        }
        async fn can_chdir_file(
            &self,
            file: &TestFile,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            self.container
                .filesystem()
                .can_chdir(&file.path, creds)
                .await
        }
        async fn read_at(
            &self,
            file: &TestFile,
            offset: u64,
            max_bytes: usize,
        ) -> Result<Bytes, FsOpError> {
            self.container
                .filesystem()
                .read_at(&file.path, offset, max_bytes)
                .await
        }
        async fn write_at(
            &mut self,
            file: &TestFile,
            position: WritePosition,
            bytes: &[u8],
            creds: &Credentials,
        ) -> Result<Landed, FsOpError> {
            self.container
                .filesystem()
                .write_at(
                    &file.path,
                    position,
                    bytes,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn list_dir(
            &self,
            file: &TestFile,
        ) -> Result<(u64, u64, Vec<DirListEntry>), FsOpError> {
            let (a, b, entries) = self
                .container
                .filesystem()
                .list_with_inodes(&file.path)
                .await?;
            Ok((
                a,
                b,
                entries
                    .into_iter()
                    .map(|e| DirListEntry {
                        name: e.name,
                        kind: e.kind,
                        inode: e.inode,
                    })
                    .collect(),
            ))
        }
        async fn set_size_file(
            &mut self,
            file: &TestFile,
            size: u64,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            self.container
                .filesystem()
                .set_size(
                    &file.path,
                    size,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn set_size_path(
            &mut self,
            cwd: &str,
            path: &str,
            size: u64,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            self.container
                .filesystem()
                .set_size_at(
                    cwd,
                    path,
                    size,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn sync(&self, file: &TestFile, data_only: bool) -> Result<(), FsOpError> {
            self.container
                .filesystem()
                .sync(&file.path, data_only)
                .await
        }
        async fn read_link(
            &self,
            base: Option<&TestFile>,
            cwd: &str,
            path: &str,
            creds: &Credentials,
        ) -> Result<String, FsOpError> {
            let base_dir = base.map_or(cwd, |f| f.path.as_str());
            self.container
                .filesystem()
                .read_link_at(base_dir, path, creds)
                .await
        }
        async fn mkdir(
            &mut self,
            base: Option<&TestFile>,
            cwd: &str,
            path: &str,
            mode: u32,
            umask: u32,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            let base_dir = base.map_or(cwd, |f| f.path.as_str());
            self.container
                .filesystem()
                .mkdir_at(
                    base_dir,
                    path,
                    mode,
                    umask,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn mknod(
            &mut self,
            base: Option<&TestFile>,
            cwd: &str,
            path: &str,
            kind: NodeKind,
            mode: u32,
            umask: u32,
            rdev: u64,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            let base_dir = base.map_or(cwd, |f| f.path.as_str());
            self.container
                .filesystem()
                .mknod_at(
                    base_dir,
                    path,
                    kind,
                    mode,
                    umask,
                    rdev,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn unlink(
            &mut self,
            base: Option<&TestFile>,
            cwd: &str,
            path: &str,
            remove_dir: bool,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            let base_dir = base.map_or(cwd, |f| f.path.as_str());
            self.container
                .filesystem()
                .unlink_at(
                    base_dir,
                    path,
                    remove_dir,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn rename(
            &mut self,
            old_base: Option<&TestFile>,
            old_path: &str,
            new_base: Option<&TestFile>,
            new_path: &str,
            cwd: &str,
            mode: RenameMode,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            let old_dir = old_base.map_or(cwd, |f| f.path.as_str());
            let new_dir = new_base.map_or(cwd, |f| f.path.as_str());
            self.container
                .filesystem()
                .rename_at(
                    old_dir,
                    old_path,
                    new_dir,
                    new_path,
                    mode,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn link(
            &mut self,
            old_base: Option<&TestFile>,
            old_path: &str,
            new_base: Option<&TestFile>,
            new_path: &str,
            cwd: &str,
            options: LinkOptions,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            let old_dir = old_base.map_or(cwd, |f| f.path.as_str());
            let new_dir = new_base.map_or(cwd, |f| f.path.as_str());
            self.container
                .filesystem()
                .link_at(
                    old_dir,
                    old_path,
                    new_dir,
                    new_path,
                    options.follow,
                    options.empty_path,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn symlink(
            &mut self,
            target: &str,
            base: Option<&TestFile>,
            cwd: &str,
            link_path: &str,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            let base_dir = base.map_or(cwd, |f| f.path.as_str());
            self.container
                .filesystem()
                .symlink_at(
                    target,
                    base_dir,
                    link_path,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn set_times_path(
            &mut self,
            base: Option<&TestFile>,
            cwd: &str,
            path: &str,
            follow: bool,
            access: TimeUpdate,
            modified: TimeUpdate,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            let base_dir = base.map_or(cwd, |f| f.path.as_str());
            self.container
                .filesystem()
                .set_times_at(
                    base_dir,
                    path,
                    follow,
                    access,
                    modified,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn set_times_file(
            &mut self,
            file: &TestFile,
            access: TimeUpdate,
            modified: TimeUpdate,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            self.container
                .filesystem()
                .set_times_resolved(
                    &file.path,
                    access,
                    modified,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn chmod_path(
            &mut self,
            base: Option<&TestFile>,
            cwd: &str,
            path: &str,
            follow: bool,
            mode: u32,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            let base_dir = base.map_or(cwd, |f| f.path.as_str());
            self.container
                .filesystem()
                .chmod_at(
                    base_dir,
                    path,
                    follow,
                    mode,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn chmod_file(
            &mut self,
            file: &TestFile,
            mode: u32,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            self.container
                .filesystem()
                .chmod_resolved(
                    &file.path,
                    mode,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn chown_path(
            &mut self,
            base: Option<&TestFile>,
            cwd: &str,
            path: &str,
            follow: bool,
            uid: Option<u32>,
            gid: Option<u32>,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            let base_dir = base.map_or(cwd, |f| f.path.as_str());
            self.container
                .filesystem()
                .chown_at(
                    base_dir,
                    path,
                    follow,
                    uid,
                    gid,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn chown_file(
            &mut self,
            file: &TestFile,
            uid: Option<u32>,
            gid: Option<u32>,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            self.container
                .filesystem()
                .chown_resolved(
                    &file.path,
                    uid,
                    gid,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn get_xattr_path(
            &self,
            cwd: &str,
            path: &str,
            follow: bool,
            name: &str,
            creds: &Credentials,
        ) -> Result<Vec<u8>, FsOpError> {
            self.container
                .filesystem()
                .get_xattr_at(cwd, path, follow, name, creds)
                .await
        }
        async fn get_xattr_file(
            &self,
            file: &TestFile,
            name: &str,
            creds: &Credentials,
        ) -> Result<Vec<u8>, FsOpError> {
            self.container
                .filesystem()
                .get_xattr_resolved(&file.path, name, creds)
                .await
        }
        async fn set_xattr_path(
            &mut self,
            cwd: &str,
            path: &str,
            follow: bool,
            name: &str,
            value: &[u8],
            mode: LinuxXattrSetMode,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            self.container
                .filesystem()
                .set_xattr_at(
                    cwd,
                    path,
                    follow,
                    name,
                    value,
                    mode,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn set_xattr_file(
            &mut self,
            file: &TestFile,
            name: &str,
            value: &[u8],
            mode: LinuxXattrSetMode,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            self.container
                .filesystem()
                .set_xattr_resolved(
                    &file.path,
                    name,
                    value,
                    mode,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn list_xattrs_path(
            &self,
            cwd: &str,
            path: &str,
            follow: bool,
            creds: &Credentials,
        ) -> Result<Vec<String>, FsOpError> {
            self.container
                .filesystem()
                .list_xattrs_at(cwd, path, follow, creds)
                .await
        }
        async fn list_xattrs_file(
            &self,
            file: &TestFile,
            creds: &Credentials,
        ) -> Result<Vec<String>, FsOpError> {
            self.container
                .filesystem()
                .list_xattrs_resolved(&file.path, creds)
                .await
        }
        async fn remove_xattr_path(
            &mut self,
            cwd: &str,
            path: &str,
            follow: bool,
            name: &str,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            self.container
                .filesystem()
                .remove_xattr_at(
                    cwd,
                    path,
                    follow,
                    name,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
        async fn remove_xattr_file(
            &mut self,
            file: &TestFile,
            name: &str,
            creds: &Credentials,
        ) -> Result<(), FsOpError> {
            self.container
                .filesystem()
                .remove_xattr_resolved(
                    &file.path,
                    name,
                    creds,
                    self.now,
                    &crate::StoragePayer::for_test(),
                )
                .await
        }
    }

    fn syscall_num(abi: Abi, op: Operation) -> u64 {
        (0..500)
            .find(|&n| abi.operation(n) == op)
            .unwrap_or_else(|| panic!("missing {op:?} on {abi:?}"))
    }

    async fn call(
        proc: &mut Process<TestRes>,
        op: Operation,
        args: [u64; 6],
        mem: &mut TestMem,
        host: &mut ContainerHost<'_>,
    ) -> u64 {
        let mut thread = TestThread;
        let call = Call {
            number: syscall_num(Abi::X86_64, op),
            arguments: args,
        };
        match Box::pin(dispatch(proc, call, mem, &mut thread, host)).await {
            ControlFlow::Continue(SyscallOutcome::Return(v)) => v,
            other => panic!("unexpected outcome for {op:?}: {other:?}"),
        }
    }

    fn err(code: u64) -> u64 {
        code.wrapping_neg()
    }

    const EPERM: u64 = 1;
    const ENXIO: u64 = 6;
    const EACCES: u64 = 13;
    const EEXIST: u64 = 17;
    const ENOTDIR: u64 = 20;
    const EINVAL: u64 = 22;
    const EROFS: u64 = 30;
    const ENODATA: u64 = 61;
    const EOPNOTSUPP: u64 = 95;
    const AT_FDCWD: u64 = (-100i32) as u32 as u64;
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EACCESS: u64 = 0x200;
    const AT_EMPTY_PATH: u64 = 0x1000;
    const RENAME_NOREPLACE: u64 = 1;
    const RENAME_EXCHANGE: u64 = 2;

    fn make_proc(id: u32, creds: Credentials) -> Process<TestRes> {
        let start = Start {
            credentials: creds,
            ..Start::default()
        };
        Process::<TestRes>::with_descriptors(
            Abi::X86_64,
            NonZeroU32::new(id).unwrap(),
            0x40_0000,
            helios_linux::syscall::standard_streams::<TestRes>(),
            start,
        )
    }

    /// End-to-end integration test exercising every Unix permission, POSIX ACL,
    /// sticky bit, S_ISGID inheritance, chmod/chown/write/truncate privilege
    /// stripping, exec setuid/file-cap authority ceiling, privileged xattr
    /// namespace, mknod/rdev/NO_DEV, and capget/capset rule on a REAL writable
    /// Btrfs filesystem mounted as `MountSharing::Private` inside a container.
    #[test]
    fn private_btrfs_mount_enforces_full_linux_permission_model() {
        let rw_cache = format_btrfs_disk(0x61, false);
        let ro_cache = format_btrfs_disk(0x62, true);
        let timer = test_timer(TestCpu::without_entropy());

        block_on(async {
            let (btrfs_rw, service) =
                BtrfsFs::mount_writable(rw_cache.disk(0), || DeviceId::new(200), write_options())
                    .await
                    .expect("writable btrfs mount");
            let btrfs_ro = BtrfsFs::mount(ro_cache.disk(0), || DeviceId::new(201))
                .await
                .expect("read-only btrfs mount");

            let client = async move {
                let host_ns = Namespace::<BtrfsTestStorage>::new(MountTable::new(
                    BootFs::new(BTRFS_TEST_BOOT, BOOT_DEVICE),
                    4,
                ));
                let root_auth = ProcessAuthority::root();
                let rw = FileSystemRights::READ | FileSystemRights::WRITE;
                let cap_priv = root_auth.derive_mount_cap("/priv").unwrap();
                let cap_ro_priv = root_auth.derive_mount_cap("/ro_priv").unwrap();
                let cap_shared = root_auth.derive_mount_cap("/shared").unwrap();
                host_ns
                    .mount(
                        &cap_priv,
                        MountedFs::Btrfs(btrfs_rw),
                        MountGrant {
                            rights: rw,
                            sharing: MountSharing::Private,
                        },
                    )
                    .await
                    .expect("mount private btrfs");
                host_ns
                    .mount(
                        &cap_ro_priv,
                        MountedFs::Btrfs(btrfs_ro),
                        MountGrant {
                            rights: FileSystemRights::READ,
                            sharing: MountSharing::Private,
                        },
                    )
                    .await
                    .expect("mount ro private btrfs");
                let shared_mem = MemoryFs::new(DeviceId::new(202));
                host_ns
                    .mount(
                        &cap_shared,
                        MountedFs::Memory(shared_mem),
                        MountGrant {
                            rights: rw,
                            sharing: MountSharing::Shared,
                        },
                    )
                    .await
                    .expect("mount shared memory");

                // Container authority: grants PRIVILEGED_BIND, omits SET_WALL_CLOCK & ADMIN.
                let mut container_auth = ProcessAuthority::empty();
                container_auth.grant_network_rights(NetworkAuthorityRights::PRIVILEGED_BIND);
                let container = LinuxContainer::create(
                    ContainerId::new(NonZeroU64::new(42).unwrap()),
                    &ProcessAuthority::root(),
                    &host_ns,
                    container_auth,
                    ContainerConfig {
                        root: ContainerMountSpec {
                            source_path: String::from("/priv"),
                            target_path: String::from("/"),
                            rights: RWX,
                            sharing: ContainerMountSharing::Private,
                        },
                        mounts: vec![
                            ContainerMountSpec {
                                source_path: String::from("/ro_priv"),
                                target_path: String::from("/ro"),
                                rights: RX,
                                sharing: ContainerMountSharing::Private,
                            },
                            ContainerMountSpec {
                                source_path: String::from("/shared"),
                                target_path: String::from("/shared"),
                                rights: RWX,
                                sharing: ContainerMountSharing::Shared,
                            },
                        ],
                        shared_owner: SharedOwner { uid: 0, gid: 0 },
                        credentials: Credentials::root(),
                        hostname: UtsField::UNSET,
                        domainname: UtsField::UNSET,
                        socket_bridges: Vec::new(),
                    },
                )
                .await
                .expect("create container");

                let mut host = ContainerHost {
                    container: &container,
                    now: 1_700_000_000_000_000_000,
                };
                let mut mem = TestMem::default();
                let mut root_p = make_proc(1, Credentials::root());
                let mut u1000 = make_proc(2, Credentials::for_ids(1000, 100, vec![300]));
                let mut u1001 = make_proc(3, Credentials::for_ids(1001, 200, vec![]));
                let mut u2000 = make_proc(4, Credentials::for_ids(2000, 200, vec![300]));

                // --- 1. DAC, owner non-fallthrough, dir search, CAP_DAC_OVERRIDE exec rule ---
                mem.write_cstr(0x1000, "/secret_dir");
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Mkdirat,
                        [AT_FDCWD, 0x1000, 0o700, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Fchownat,
                        [AT_FDCWD, 0x1000, 1000, 100, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );

                mem.write_cstr(0x1100, "/secret_dir/note");
                let fd = call(
                    &mut u1000,
                    Operation::Openat,
                    [AT_FDCWD, 0x1100, 0x42, 0o644, 0, 0], // O_CREAT | O_RDWR
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(fd < 1024);
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Close,
                        [fd, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );

                // u1001 cannot traverse /secret_dir (0o700 owned by 1000) for stat, open, or chdir.
                assert_eq!(
                    call(
                        &mut u1001,
                        Operation::Newfstatat,
                        [AT_FDCWD, 0x1100, 0x5000, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );
                assert_eq!(
                    call(
                        &mut u1001,
                        Operation::Chdir,
                        [0x1000, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );

                // Owner mode 0o077 denies owner read (no fallthrough to group/other).
                mem.write_cstr(0x1200, "/owner_locked");
                let fd = call(
                    &mut root_p,
                    Operation::Openat,
                    [AT_FDCWD, 0x1200, 0x42, 0o644, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(fd < 1024);
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Fchown,
                        [fd, 1000, 300, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Fchmod,
                        [fd, 0o077, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Close,
                        [fd, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Openat,
                        [AT_FDCWD, 0x1200, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );
                // u2000 in supplementary group 300 CAN read/write /owner_locked.
                let fd2 = call(
                    &mut u2000,
                    Operation::Openat,
                    [AT_FDCWD, 0x1200, 2, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(fd2 < 1024);
                assert_eq!(
                    call(
                        &mut u2000,
                        Operation::Close,
                        [fd2, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );

                // Root with CAP_DAC_OVERRIDE cannot execute a 0o644 file (zero 0o111 bits),
                // but CAN execute a 0o001 file.
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Faccessat2,
                        [AT_FDCWD, 0x1100, 1, AT_EACCESS, 0, 0], // X_OK on 0o644
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Fchmodat2,
                        [AT_FDCWD, 0x1100, 0o001, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Faccessat2,
                        [AT_FDCWD, 0x1100, 1, AT_EACCESS, 0, 0], // X_OK on 0o001
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );

                // faccessat (real UID 1001) vs faccessat2(AT_EACCESS) (effective UID 0).
                let mut mixed_creds = Credentials::root();
                mixed_creds.user.real = 1001;
                mixed_creds.group.real = 200;
                let mut mixed_p = make_proc(5, mixed_creds);
                assert_eq!(
                    call(
                        &mut mixed_p,
                        Operation::Faccessat,
                        [AT_FDCWD, 0x1100, 4, 0, 0, 0], // R_OK as real uid 1001 -> denied
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );
                assert_eq!(
                    call(
                        &mut mixed_p,
                        Operation::Faccessat2,
                        [AT_FDCWD, 0x1100, 4, AT_EACCESS, 0, 0], // R_OK as euid 0 -> allowed
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );

                // --- 2. POSIX access & default ACLs on real Btrfs ---
                mem.write_cstr(0x1300, "/acl_dir");
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Mkdirat,
                        [AT_FDCWD, 0x1300, 0o755, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // Set default ACL granting named user 1001 rw- (masked by mask rwx).
                let default_acl = encode_acl(&[
                    (0x01, 7, u32::MAX), // USER_OBJ rwx
                    (0x02, 6, 1001),     // USER 1001 rw-
                    (0x04, 5, u32::MAX), // GROUP_OBJ r-x
                    (0x10, 7, u32::MAX), // MASK rwx
                    (0x20, 0, u32::MAX), // OTHER ---
                ]);
                mem.write_cstr(0x2000, "system.posix_acl_default");
                mem.write_bytes(0x2100, &default_acl);
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Setxattr,
                        [0x1300, 0x2000, 0x2100, default_acl.len() as u64, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // Create file inside /acl_dir with umask 0o077: default ACL bypasses umask!
                call(
                    &mut root_p,
                    Operation::Umask,
                    [0o077, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                mem.write_cstr(0x1320, "/acl_dir/inherited");
                let fd = call(
                    &mut root_p,
                    Operation::Openat,
                    [AT_FDCWD, 0x1320, 0x42, 0o660, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(fd < 1024);
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Close,
                        [fd, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                call(
                    &mut root_p,
                    Operation::Umask,
                    [0o022, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                // u1001 can read+write /acl_dir/inherited via inherited ACL_USER(1001)!
                let fd_acl = call(
                    &mut u1001,
                    Operation::Openat,
                    [AT_FDCWD, 0x1320, 2, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(fd_acl < 1024);
                assert_eq!(
                    call(
                        &mut u1001,
                        Operation::Close,
                        [fd_acl, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // u2000 is denied by ACL_OTHER (0).
                assert_eq!(
                    call(
                        &mut u2000,
                        Operation::Openat,
                        [AT_FDCWD, 0x1320, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );
                // chmod(0o640) narrows ACL_MASK to r-- (`posix_acl_chmod`): u1001 can still read
                // but can no longer write!
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Chmod,
                        [0x1320, 0o640, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                let fd_ro = call(
                    &mut u1001,
                    Operation::Openat,
                    [AT_FDCWD, 0x1320, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(fd_ro < 1024);
                assert_eq!(
                    call(
                        &mut u1001,
                        Operation::Close,
                        [fd_ro, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut u1001,
                        Operation::Openat,
                        [AT_FDCWD, 0x1320, 1, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );

                // --- 3. Sticky bit (S_ISVTX) & S_ISGID directory inheritance ---
                mem.write_cstr(0x1400, "/sticky");
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Mkdirat,
                        [AT_FDCWD, 0x1400, 0o777, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Chmod,
                        [0x1400, 0o1777, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                mem.write_cstr(0x1420, "/sticky/a");
                mem.write_cstr(0x1440, "/sticky/b");
                let fd = call(
                    &mut u1000,
                    Operation::Openat,
                    [AT_FDCWD, 0x1420, 0x42, 0o644, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(fd < 1024);
                call(
                    &mut u1000,
                    Operation::Close,
                    [fd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                // u2000 cannot unlink or rename u1000's file in sticky directory -> EPERM.
                assert_eq!(
                    call(
                        &mut u2000,
                        Operation::Unlinkat,
                        [AT_FDCWD, 0x1420, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EPERM)
                );
                assert_eq!(
                    call(
                        &mut u2000,
                        Operation::Renameat,
                        [AT_FDCWD, 0x1420, AT_FDCWD, 0x1440, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EPERM)
                );
                // u1000 (file owner) CAN unlink it.
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Unlinkat,
                        [AT_FDCWD, 0x1420, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );

                // S_ISGID directory inheritance (group 500 + S_ISGID bit on subdir).
                mem.write_cstr(0x1500, "/sgid_dir");
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Mkdirat,
                        [AT_FDCWD, 0x1500, 0o777, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Chown,
                        [0x1500, 0, 500, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Chmod,
                        [0x1500, 0o2777, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                mem.write_cstr(0x1520, "/sgid_dir/child_file");
                mem.write_cstr(0x1540, "/sgid_dir/child_sub");
                let fd = call(
                    &mut u1000,
                    Operation::Openat,
                    [AT_FDCWD, 0x1520, 0x42, 0o644, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(fd < 1024);
                call(
                    &mut u1000,
                    Operation::Close,
                    [fd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Mkdirat,
                        [AT_FDCWD, 0x1540, 0o755, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                let (file_info, _) = container
                    .filesystem()
                    .stat_at("/", "/sgid_dir/child_file", true, &Credentials::root())
                    .await
                    .unwrap();
                assert_eq!(file_info.unix.uid, 1000);
                assert_eq!(file_info.unix.gid, 500);
                assert_eq!(file_info.unix.permissions & 0o2000, 0);
                let (sub_info, _) = container
                    .filesystem()
                    .stat_at("/", "/sgid_dir/child_sub", true, &Credentials::root())
                    .await
                    .unwrap();
                assert_eq!(sub_info.unix.uid, 1000);
                assert_eq!(sub_info.unix.gid, 500);
                assert_ne!(sub_info.unix.permissions & 0o2000, 0);

                // --- 4. chmod/chown/write/truncate privilege stripping + exec creds + authority ceiling ---
                mem.write_cstr(0x1600, "/priv_bin");
                let fd = call(
                    &mut root_p,
                    Operation::Openat,
                    [AT_FDCWD, 0x1600, 0x42, 0o755, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(fd < 1024);
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Fchmod,
                        [fd, 0o6777, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                let fcap = encode_vfs_cap_v2(
                    true,
                    (1u64 << CAP_NET_BIND_SERVICE)
                        | (1u64 << CAP_SYS_ADMIN)
                        | (1u64 << CAP_SYS_TIME),
                    0,
                );
                mem.write_cstr(0x2200, "security.capability");
                mem.write_bytes(0x2240, &fcap);
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Fsetxattr,
                        [fd, 0x2200, 0x2240, fcap.len() as u64, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                call(
                    &mut root_p,
                    Operation::Close,
                    [fd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;

                // Exec calculation on private btrfs mount honours setuid + file caps, bounded by
                // container.authority_cap_ceiling() (has PRIVILEGED_BIND, lacks SET_WALL_CLOCK & ADMIN).
                let exec_creds = container
                    .filesystem()
                    .exec_credentials_at(
                        "/",
                        "/priv_bin",
                        &Credentials::for_ids(1000, 100, vec![]),
                        container.authority_cap_ceiling(),
                    )
                    .await
                    .unwrap();
                assert_eq!(exec_creds.user.effective, 0);
                assert_eq!(exec_creds.group.effective, 0);
                assert!(exec_creds.capabilities.has_effective(CAP_NET_BIND_SERVICE));
                assert!(!exec_creds.capabilities.has_effective(CAP_SYS_TIME));
                assert!(!exec_creds.capabilities.has_effective(CAP_NET_ADMIN));

                // Same setuid binary on /shared (MountSharing::Shared -> NO_SUID) confers nothing!
                mem.write_cstr(0x1680, "/shared/bin");
                let sfd = call(
                    &mut root_p,
                    Operation::Openat,
                    [AT_FDCWD, 0x1680, 0x42, 0o755, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                call(
                    &mut root_p,
                    Operation::Close,
                    [sfd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                let shared_exec = container
                    .filesystem()
                    .exec_credentials_at(
                        "/",
                        "/shared/bin",
                        &Credentials::for_ids(1000, 100, vec![]),
                        container.authority_cap_ceiling(),
                    )
                    .await
                    .unwrap();
                assert_eq!(shared_exec.user.effective, 1000);
                assert_eq!(shared_exec.capabilities.effective, 0);

                // Non-CAP_FSETID write strips S_ISUID, S_ISGID (with S_IXGRP) AND security.capability.
                let ufd = call(
                    &mut u1000,
                    Operation::Openat,
                    [AT_FDCWD, 0x1600, 2, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(ufd < 1024);
                mem.write_bytes(0x2300, b"data");
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Write,
                        [ufd, 0x2300, 4, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    4
                );
                call(
                    &mut u1000,
                    Operation::Close,
                    [ufd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                let after_write = container
                    .filesystem()
                    .stat_resolved("/priv_bin")
                    .await
                    .unwrap();
                assert_eq!(after_write.unix.permissions & (0o4000 | 0o2000), 0);
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Getxattr,
                        [0x1600, 0x2200, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(ENODATA)
                );

                // Re-arm S_ISUID + security.capability, then chown(-1, -1) preserves both,
                // while chown(0, 0) clears both!
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Chmod,
                        [0x1600, 0o4755, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Setxattr,
                        [0x1600, 0x2200, 0x2240, fcap.len() as u64, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Chown,
                        [0x1600, u32::MAX as u64, u32::MAX as u64, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_ne!(
                    container
                        .filesystem()
                        .stat_resolved("/priv_bin")
                        .await
                        .unwrap()
                        .unix
                        .permissions
                        & 0o4000,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Chown,
                        [0x1600, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    container
                        .filesystem()
                        .stat_resolved("/priv_bin")
                        .await
                        .unwrap()
                        .unix
                        .permissions
                        & 0o4000,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Getxattr,
                        [0x1600, 0x2200, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(ENODATA)
                );

                // --- 5. Privileged xattr namespaces (trusted.*, security.*, user.*) ---
                mem.write_cstr(0x2400, "trusted.secret");
                mem.write_cstr(0x2420, "user.cjk");
                mem.write_cstr(0x2440, "security.selinux");
                let cjk = "中文 日本語 한국어".as_bytes();
                mem.write_bytes(0x2500, cjk);

                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Setxattr,
                        [0x1600, 0x2400, 0x2500, cjk.len() as u64, 1, 0], // XATTR_CREATE
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // Duplicate XATTR_CREATE -> EEXIST.
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Setxattr,
                        [0x1600, 0x2400, 0x2500, cjk.len() as u64, 1, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EEXIST)
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Setxattr,
                        [0x1600, 0x2420, 0x2500, cjk.len() as u64, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // Unprivileged user: trusted.* write -> EPERM, read -> ENODATA, omitted from listxattr!
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Setxattr,
                        [0x1600, 0x2400, 0x2500, 3, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EPERM)
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Getxattr,
                        [0x1600, 0x2400, 0x3000, 64, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(ENODATA)
                );
                // Unprivileged user: security.capability & security.selinux write -> EPERM; malformed -> EINVAL for root.
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Setxattr,
                        [0x1600, 0x2200, 0x2240, fcap.len() as u64, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EPERM)
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Setxattr,
                        [0x1600, 0x2440, 0x2500, 4, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EPERM)
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Setxattr,
                        [0x1600, 0x2200, 0x2500, 4, 0, 0], // malformed vfs_cap_data
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EINVAL)
                );
                // listxattr as u1000 omits trusted.secret, shows user.cjk.
                let u_list_len = call(
                    &mut u1000,
                    Operation::Listxattr,
                    [0x1600, 0x3100, 256, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await as usize;
                let u_list = mem.read_bytes(0x3100, u_list_len);
                let u_names: Vec<&str> = u_list
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| core::str::from_utf8(s).unwrap())
                    .collect();
                assert!(u_names.contains(&"user.cjk"));
                assert!(!u_names.contains(&"trusted.secret"));
                // listxattr as root includes trusted.secret.
                let r_list_len = call(
                    &mut root_p,
                    Operation::Listxattr,
                    [0x1600, 0x3200, 256, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await as usize;
                let r_list = mem.read_bytes(0x3200, r_list_len);
                let r_names: Vec<&str> = r_list
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| core::str::from_utf8(s).unwrap())
                    .collect();
                assert!(r_names.contains(&"trusted.secret"));
                assert!(r_names.contains(&"user.cjk"));

                // --- 6. Device nodes (mknodat, CAP_MKNOD, rdev in stat/statx, ENXIO vs EACCES) ---
                mem.write_cstr(0x1700, "/dev_null_priv");
                mem.write_cstr(0x1720, "/dev_blk_priv");
                mem.write_cstr(0x1740, "/sticky/fifo_u1000");
                // Unprivileged u1000 can create FIFO, refused char device -> EPERM.
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Mknodat,
                        [AT_FDCWD, 0x1740, 0o010_644, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Mknodat,
                        [AT_FDCWD, 0x1700, 0o020_666, 0x0103, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EPERM)
                );
                // Root with CAP_MKNOD creates char (1, 3) and block (8, 0) device nodes.
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Mknodat,
                        [AT_FDCWD, 0x1700, 0o020_666, 0x0103, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Mknodat,
                        [AT_FDCWD, 0x1720, 0o060_660, 0x0800, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // stat & statx report exact rdev (major=1, minor=3).
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Statx,
                        [AT_FDCWD, 0x1700, 0, 0x7ff, 0x4000, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                let statx_raw = mem.read_bytes(0x4000, 256);
                let rdev_major = u32::from_le_bytes(statx_raw[128..132].try_into().unwrap());
                let rdev_minor = u32::from_le_bytes(statx_raw[132..136].try_into().unwrap());
                assert_eq!((rdev_major, rdev_minor), (1, 3));
                // Opening char device on private mount -> ENXIO; O_PATH succeeds.
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Openat,
                        [AT_FDCWD, 0x1700, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(ENXIO)
                );
                let pfd = call(
                    &mut root_p,
                    Operation::Openat,
                    [AT_FDCWD, 0x1700, 1 << 21, 0, 0, 0], // O_PATH
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(pfd < 1024);
                call(
                    &mut root_p,
                    Operation::Close,
                    [pfd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;

                // Read-only private mount refuses chmod/mknod/setxattr even for uid 0 -> EROFS.
                mem.write_cstr(0x1800, "/ro/new");
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Mknodat,
                        [AT_FDCWD, 0x1800, 0o020_666, 0x0103, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EROFS)
                );
                mem.write_cstr(0x1820, "/ro");
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Chmod,
                        [0x1820, 0o777, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EROFS)
                );

                // Symlink fchmodat2(AT_SYMLINK_NOFOLLOW) -> EOPNOTSUPP.
                mem.write_cstr(0x1900, "/sym_chmod");
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Symlinkat,
                        [0x1600, AT_FDCWD, 0x1900, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Fchmodat2,
                        [AT_FDCWD, 0x1900, 0o644, AT_SYMLINK_NOFOLLOW, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EOPNOTSUPP)
                );

                // --- 7. capset live capability drop (CAP_MKNOD & CAP_SYS_ADMIN) ---
                let hdr = 0x4500;
                let cap_data = 0x4520;
                mem.write_bytes(hdr, &0x2008_0522u32.to_le_bytes());
                mem.write_bytes(hdr + 4, &0i32.to_le_bytes());
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Capget,
                        [hdr, cap_data, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                let mut raw_caps = mem.read_bytes(cap_data, 24);
                let lo_eff = u32::from_le_bytes(raw_caps[0..4].try_into().unwrap())
                    & !((1u32 << CAP_MKNOD) | (1u32 << CAP_SYS_ADMIN) | (1u32 << CAP_SETFCAP));
                raw_caps[0..4].copy_from_slice(&lo_eff.to_le_bytes());
                raw_caps[4..8].copy_from_slice(&lo_eff.to_le_bytes());
                mem.write_bytes(cap_data, &raw_caps);
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Capset,
                        [hdr, cap_data, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // Dropping CAP_MKNOD, CAP_SYS_ADMIN, CAP_SETFCAP immediately takes effect on root_p!
                mem.write_cstr(0x1920, "/dev_after_drop");
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Mknodat,
                        [AT_FDCWD, 0x1920, 0o020_666, 0x0103, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EPERM)
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Getxattr,
                        [0x1600, 0x2400, 0x3300, 64, 0, 0], // trusted.secret -> ENODATA
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(ENODATA)
                );
                assert_eq!(
                    call(
                        &mut root_p,
                        Operation::Setxattr,
                        [0x1600, 0x2200, 0x2240, fcap.len() as u64, 0, 0], // security.capability -> EPERM
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EPERM)
                );

                // Unused cap imports check in case tests are pared down.
                let _ = (
                    CAP_CHOWN,
                    CAP_DAC_OVERRIDE,
                    CAP_DAC_READ_SEARCH,
                    CAP_FOWNER,
                    CAP_FSETID,
                );

                // --- 8. CAP_FSETID write/truncate, S_ISGID-without-S_IXGRP, utimensat, ACL S_ISGID strip ---
                // Re-make a fresh root process (with CAP_FSETID) for privileged checks.
                let mut root_full = make_proc(6, Credentials::root());
                mem.write_cstr(0x1a00, "/fsetid_file");
                let ffd = call(
                    &mut root_full,
                    Operation::Openat,
                    [AT_FDCWD, 0x1a00, 0x42, 0o666, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(ffd < 1024);
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Fchmod,
                        [ffd, 0o6755, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Fsetxattr,
                        [ffd, 0x2200, 0x2240, fcap.len() as u64, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // CAP_FSETID write keeps S_ISUID|S_ISGID, but STILL removes security.capability!
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Write,
                        [ffd, 0x2300, 4, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    4
                );
                let after_fsetid = container
                    .filesystem()
                    .stat_resolved("/fsetid_file")
                    .await
                    .unwrap();
                assert_eq!(after_fsetid.unix.permissions & 0o6000, 0o6000);
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Fgetxattr,
                        [ffd, 0x2200, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(ENODATA)
                );
                // Mandatory-locking mode 0o2666 (S_ISGID without S_IXGRP): unprivileged write keeps S_ISGID.
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Fchmod,
                        [ffd, 0o2666, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                call(
                    &mut root_full,
                    Operation::Close,
                    [ffd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                let ufd2 = call(
                    &mut u1000,
                    Operation::Openat,
                    [AT_FDCWD, 0x1a00, 2, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(ufd2 < 1024);
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Write,
                        [ufd2, 0x2300, 4, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    4
                );
                call(
                    &mut u1000,
                    Operation::Close,
                    [ufd2, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert_eq!(
                    container
                        .filesystem()
                        .stat_resolved("/fsetid_file")
                        .await
                        .unwrap()
                        .unix
                        .permissions
                        & 0o2000,
                    0o2000
                );

                // utimensat on 0o2666 file owned by uid 0:
                // - u1000 with explicit timestamp -> EPERM
                // - u1000 with times == NULL (UTIME_NOW) -> succeeds (file is writable!)
                let mut explicit_ts = [0u8; 32];
                explicit_ts[0..8].copy_from_slice(&1_700_000_010i64.to_le_bytes());
                explicit_ts[16..24].copy_from_slice(&1_700_000_010i64.to_le_bytes());
                mem.write_bytes(0x4600, &explicit_ts);
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Utimensat,
                        [AT_FDCWD, 0x1a00, 0x4600, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EPERM)
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Utimensat,
                        [AT_FDCWD, 0x1a00, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // Make it 0o644 -> u1000 with times == NULL now fails with EACCES.
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Chmod,
                        [0x1a00, 0o644, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Utimensat,
                        [AT_FDCWD, 0x1a00, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );

                // Setting system.posix_acl_access by owner not in file's group and without CAP_FSETID
                // strips S_ISGID (`fs/posix_acl.c` `posix_acl_update_mode`).
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Chown,
                        [0x1a00, 1000, 999, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Chmod,
                        [0x1a00, 0o2644, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                let access_acl = encode_acl(&[
                    (0x01, 6, u32::MAX),
                    (0x04, 4, u32::MAX),
                    (0x20, 4, u32::MAX),
                ]);
                mem.write_cstr(0x2600, "system.posix_acl_access");
                mem.write_bytes(0x2640, &access_acl);
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Setxattr,
                        [0x1a00, 0x2600, 0x2640, access_acl.len() as u64, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    container
                        .filesystem()
                        .stat_resolved("/fsetid_file")
                        .await
                        .unwrap()
                        .unix
                        .permissions
                        & 0o2000,
                    0
                );

                // --- 9. Review regressions: authority cap clamp, create special bits, device DAC,
                // AT_EMPTY_PATH on AT_FDCWD, and renameat2 NOREPLACE/EXCHANGE checks ---
                // 9a. Container default_credentials and clamp_credentials enforce authority ceiling.
                let expected_ceiling = container.authority_cap_ceiling();
                assert_ne!(expected_ceiling & (1u64 << CAP_NET_BIND_SERVICE), 0);
                assert_eq!(expected_ceiling & (1u64 << CAP_SYS_TIME), 0);
                assert_eq!(expected_ceiling & (1u64 << CAP_NET_ADMIN), 0);
                assert_eq!(expected_ceiling & (1u64 << CAP_NET_RAW), 0);
                let default_caps = container.default_credentials().capabilities;
                assert_eq!(default_caps.effective, expected_ceiling);
                assert_eq!(default_caps.permitted, expected_ceiling);
                assert_eq!(default_caps.bounding, expected_ceiling);

                let mut override_creds = Credentials::root();
                container.clamp_credentials(&mut override_creds);
                assert_eq!(override_creds.capabilities.effective, expected_ceiling);
                assert_eq!(override_creds.capabilities.permitted, expected_ceiling);
                assert_eq!(override_creds.capabilities.bounding, expected_ceiling);

                let mut clamped_root = make_proc(7, container.default_credentials().clone());
                let mut cap_hdr = [0u8; 8];
                cap_hdr[0..4].copy_from_slice(&0x2008_0522u32.to_le_bytes()); // _LINUX_CAPABILITY_VERSION_3
                mem.write_bytes(0x4700, &cap_hdr);
                mem.write_bytes(0x4710, &[0u8; 24]);
                assert_eq!(
                    call(
                        &mut clamped_root,
                        Operation::Capget,
                        [0x4700, 0x4710, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                let mut cap_data = [0u8; 24];
                mem.read(0x4710, &mut cap_data).await.unwrap();
                let eff_lo = u32::from_le_bytes(cap_data[0..4].try_into().unwrap()) as u64;
                let eff_hi = u32::from_le_bytes(cap_data[12..16].try_into().unwrap()) as u64;
                let perm_lo = u32::from_le_bytes(cap_data[4..8].try_into().unwrap()) as u64;
                let perm_hi = u32::from_le_bytes(cap_data[16..20].try_into().unwrap()) as u64;
                assert_eq!(eff_lo | (eff_hi << 32), expected_ceiling);
                assert_eq!(perm_lo | (perm_hi << 32), expected_ceiling);
                // Trying to raise CAP_SYS_TIME back via capset fails with EPERM.
                let raised = expected_ceiling | (1u64 << CAP_SYS_TIME);
                cap_data[0..4].copy_from_slice(&(raised as u32).to_le_bytes());
                cap_data[4..8].copy_from_slice(&(raised as u32).to_le_bytes());
                cap_data[12..16].copy_from_slice(&((raised >> 32) as u32).to_le_bytes());
                cap_data[16..20].copy_from_slice(&((raised >> 32) as u32).to_le_bytes());
                mem.write_bytes(0x4710, &cap_data);
                assert_eq!(
                    call(
                        &mut clamped_root,
                        Operation::Capset,
                        [0x4700, 0x4710, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EPERM)
                );

                let ephemeral = LinuxContainer::ephemeral(
                    ContainerId::new(NonZeroU64::new(43).unwrap()),
                    ProcessAuthority::empty(),
                    &host_ns,
                );
                let eph_eff = ephemeral.default_credentials().capabilities.effective;
                assert_eq!(eph_eff & (1u64 << CAP_SYS_TIME), 0);
                assert_eq!(eph_eff & (1u64 << CAP_NET_BIND_SERVICE), 0);
                assert_eq!(eph_eff & (1u64 << CAP_NET_ADMIN), 0);
                assert_eq!(eph_eff & (1u64 << CAP_NET_RAW), 0);

                // 9b. mkdirat/openat/mknodat preserve S_ISVTX / S_IALLUGO and strip S_ISGID
                // on non-dir creation when inheriting an unowned group without CAP_FSETID.
                mem.write_cstr(0x1b00, "/sticky_direct");
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Mkdirat,
                        [AT_FDCWD, 0x1b00, 0o1777, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // Default umask 0o022 narrows 0o1777 -> 0o1755 while preserving S_ISVTX.
                assert_eq!(
                    container
                        .filesystem()
                        .stat_resolved("/sticky_direct")
                        .await
                        .unwrap()
                        .unix
                        .permissions,
                    0o1755
                );
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Chmod,
                        [0x1b00, 0o1777, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );

                // Allow u1000 to create inside /sticky_direct.
                mem.write_cstr(0x1b20, "/sticky_direct/suid_created");
                let sfd = call(
                    &mut u1000,
                    Operation::Openat,
                    [AT_FDCWD, 0x1b20, 0x42, 0o4755, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(sfd < 1024);
                call(
                    &mut u1000,
                    Operation::Close,
                    [sfd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert_eq!(
                    container
                        .filesystem()
                        .stat_resolved("/sticky_direct/suid_created")
                        .await
                        .unwrap()
                        .unix
                        .permissions,
                    0o4755
                );

                mem.write_cstr(0x1b60, "/sticky_direct/sgid_fifo");
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Mknodat,
                        [AT_FDCWD, 0x1b60, 0o010_000 | 0o2644, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    container
                        .filesystem()
                        .stat_resolved("/sticky_direct/sgid_fifo")
                        .await
                        .unwrap()
                        .unix
                        .permissions,
                    0o2644
                );

                // S_ISGID parent owned by group 999: u1000 (not in gid 999, no CAP_FSETID)
                // creating a non-directory with S_ISGID | S_IXGRP has S_ISGID stripped.
                mem.write_cstr(0x1ba0, "/sgid_strip_dir");
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Mkdirat,
                        [AT_FDCWD, 0x1ba0, 0o777, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Chown,
                        [0x1ba0, 0, 999, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Chmod,
                        [0x1ba0, 0o2777, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                mem.write_cstr(0x1bc0, "/sgid_strip_dir/exec_file");
                let efd = call(
                    &mut u1000,
                    Operation::Openat,
                    [AT_FDCWD, 0x1bc0, 0x42, 0o2755, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(efd < 1024);
                call(
                    &mut u1000,
                    Operation::Close,
                    [efd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                let exec_stat = container
                    .filesystem()
                    .stat_resolved("/sgid_strip_dir/exec_file")
                    .await
                    .unwrap();
                assert_eq!(exec_stat.unix.gid, 999);
                assert_eq!(exec_stat.unix.permissions, 0o0755);

                mem.write_cstr(0x1c00, "/sgid_strip_dir/exec_fifo");
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Mknodat,
                        [AT_FDCWD, 0x1c00, 0o010_000 | 0o2755, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                let fifo_stat = container
                    .filesystem()
                    .stat_resolved("/sgid_strip_dir/exec_fifo")
                    .await
                    .unwrap();
                assert_eq!(fifo_stat.unix.gid, 999);
                assert_eq!(fifo_stat.unix.permissions, 0o0755);

                // 9c. Device-node open enforces O_DIRECTORY and DAC before returning ENXIO.
                mem.write_cstr(0x1c40, "/dev_perm_test");
                let rdev = DeviceNumber::new(1, 3).unwrap().encode() as u64;
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Mknodat,
                        [AT_FDCWD, 0x1c40, 0o020_000 | 0o600, rdev, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // O_DIRECTORY fails with ENOTDIR.
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Openat,
                        [AT_FDCWD, 0x1c40, Abi::X86_64.o_directory(), 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(ENOTDIR)
                );
                // u1000 lacks read permission on 0o600 root-owned char device -> EACCES, not ENXIO.
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Openat,
                        [AT_FDCWD, 0x1c40, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );
                // Root passes DAC and reaches ENXIO.
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Openat,
                        [AT_FDCWD, 0x1c40, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(ENXIO)
                );
                // After chmod 0o644, u1000 O_RDONLY passes DAC -> ENXIO, O_WRONLY -> EACCES.
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Chmod,
                        [0x1c40, 0o644, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Openat,
                        [AT_FDCWD, 0x1c40, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(ENXIO)
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Openat,
                        [AT_FDCWD, 0x1c40, 1, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );

                // 9d. AT_EMPTY_PATH on AT_FDCWD operates on cwd without directory search.
                mem.write_cstr(0x1c80, "/cwd_noexec");
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Mkdirat,
                        [AT_FDCWD, 0x1c80, 0o700, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Chown,
                        [0x1c80, 1000, 100, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Chdir,
                        [0x1c80, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Chmod,
                        [0x1c80, 0o000, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                mem.write_cstr(0x1ca0, ".");
                mem.write_cstr(0x1ca8, "");
                // "." traverses cwd and requires MAY_EXEC -> EACCES.
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Newfstatat,
                        [AT_FDCWD, 0x1ca0, 0x5200, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );
                // "" with AT_EMPTY_PATH operates directly on cwd -> succeeds for stat/statx/chown/chmod.
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Newfstatat,
                        [AT_FDCWD, 0x1ca8, 0x5200, AT_EMPTY_PATH, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Statx,
                        [AT_FDCWD, 0x1ca8, AT_EMPTY_PATH, 0x07ff, 0x5300, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Fchownat,
                        [AT_FDCWD, 0x1ca8, 1000, 100, AT_EMPTY_PATH, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Fchmodat2,
                        [AT_FDCWD, 0x1ca8, 0o700, AT_EMPTY_PATH, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );
                // Restore u1000 cwd to "/".
                mem.write_cstr(0x1cb0, "/");
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Chdir,
                        [0x1cb0, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );

                // 9e. renameat2 RENAME_NOREPLACE returns EEXIST before sticky-bit EPERM,
                // and RENAME_EXCHANGE across parents requires MAY_WRITE on destination dir.
                mem.write_cstr(0x1cc0, "/sticky_direct/a");
                mem.write_cstr(0x1ce0, "/sticky_direct/b");
                let afd = call(
                    &mut u1000,
                    Operation::Openat,
                    [AT_FDCWD, 0x1cc0, 0x42, 0o644, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(afd < 1024);
                call(
                    &mut u1000,
                    Operation::Close,
                    [afd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                let bfd = call(
                    &mut u1001,
                    Operation::Openat,
                    [AT_FDCWD, 0x1ce0, 0x42, 0o644, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert!(bfd < 1024);
                call(
                    &mut u1001,
                    Operation::Close,
                    [bfd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host,
                )
                .await;
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Renameat2,
                        [AT_FDCWD, 0x1cc0, AT_FDCWD, 0x1ce0, RENAME_NOREPLACE, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EEXIST)
                );
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Renameat2,
                        [AT_FDCWD, 0x1cc0, AT_FDCWD, 0x1ce0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EPERM)
                );

                // Set umask 0 on root_full so 0o777 test directories are world-writable.
                assert_eq!(
                    call(
                        &mut root_full,
                        Operation::Umask,
                        [0, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0o022
                );
                mem.write_cstr(0x1d00, "/ex_p1");
                mem.write_cstr(0x1d10, "/ex_p2");
                mem.write_cstr(0x1d20, "/ex_p1/src_dir");
                mem.write_cstr(0x1d40, "/ex_p2/ro_dst_dir");
                mem.write_cstr(0x1d60, "/ex_p2/sib_dir");
                for (path_addr, mode) in [
                    (0x1d00, 0o777),
                    (0x1d10, 0o777),
                    (0x1d20, 0o777),
                    (0x1d40, 0o555),
                    (0x1d60, 0o777),
                ] {
                    assert_eq!(
                        call(
                            &mut root_full,
                            Operation::Mkdirat,
                            [AT_FDCWD, path_addr, mode, 0, 0, 0],
                            &mut mem,
                            &mut host
                        )
                        .await,
                        0
                    );
                }
                // Cross-parent RENAME_EXCHANGE onto read-only destination dir fails with EACCES.
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Renameat2,
                        [AT_FDCWD, 0x1d20, AT_FDCWD, 0x1d40, RENAME_EXCHANGE, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    err(EACCES)
                );
                // Same-parent RENAME_EXCHANGE of read-only dir does not rewrite `..` -> succeeds.
                assert_eq!(
                    call(
                        &mut u1000,
                        Operation::Renameat2,
                        [AT_FDCWD, 0x1d60, AT_FDCWD, 0x1d40, RENAME_EXCHANGE, 0],
                        &mut mem,
                        &mut host
                    )
                    .await,
                    0
                );

                drop(container);
                host_ns
                    .unmount(&root_auth.derive_unmount_cap("/priv").unwrap())
                    .await
                    .expect("unmount /priv");
                host_ns
                    .unmount(&root_auth.derive_unmount_cap("/ro_priv").unwrap())
                    .await
                    .expect("unmount /ro_priv");
                host_ns
                    .unmount(&root_auth.derive_unmount_cap("/shared").unwrap())
                    .await
                    .expect("unmount /shared");
            };

            futures::future::join(Box::pin(client), Box::pin(service.run(timer))).await;
        });
    }

    #[test]
    fn container_dev_pseudo_devices_and_shm() {
        use super::tests::{mount_memory, test_namespace};
        use crate::test_support::UnsupportedStorage;
        use helios_hal::vmm::PageFlags;
        use helios_linux::abi::{Abi, Operation};
        use helios_linux::syscall::{
            Clock, Denied, DirListEntry, FileAccess, FileStat, Filesystem, MemoryTotals,
            OpenOutcome, Process, Region, Stdio, Stream, SyscallOutcome, System, Thread, Tty,
            UserMemory, VirtualMemory, WriteError, dispatch,
        };
        use helios_unix::{FileDescriptor, NoNetwork, OpenFile, PtySlave};

        struct MemBacking;
        impl helios_linux::syscall::Resources for MemBacking {
            type File = (String, NodeKind, FileAccess);
            type Network = NoNetwork;
            type Data = u64;
            type Inotify = helios_unix::NoInotify;
        }
        struct FlatMem {
            bytes: Vec<u8>,
            next_map: u64,
        }
        impl FlatMem {
            fn new() -> Self {
                Self {
                    bytes: vec![0u8; 0x30000],
                    next_map: 0x10000,
                }
            }
            fn write_cstr(&mut self, addr: u64, s: &str) {
                let start = addr as usize;
                self.bytes[start..start + s.len()].copy_from_slice(s.as_bytes());
                self.bytes[start + s.len()] = 0;
            }
            fn read_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
                let start = addr as usize;
                self.bytes[start..start + len].to_vec()
            }
            fn write_bytes(&mut self, addr: u64, data: &[u8]) {
                let start = addr as usize;
                self.bytes[start..start + data.len()].copy_from_slice(data);
            }
        }
        impl UserMemory for FlatMem {
            async fn read(
                &self,
                addr: u64,
                out: &mut [u8],
            ) -> Result<(), helios_linux::syscall::MemoryFault> {
                let start = addr as usize;
                if start + out.len() > self.bytes.len() {
                    return Err(helios_linux::syscall::MemoryFault);
                }
                out.copy_from_slice(&self.bytes[start..start + out.len()]);
                Ok(())
            }
            async fn check_writable(
                &self,
                addr: u64,
                len: usize,
            ) -> Result<(), helios_linux::syscall::MemoryFault> {
                if (addr as usize) + len > self.bytes.len() {
                    return Err(helios_linux::syscall::MemoryFault);
                }
                Ok(())
            }
            async fn write(
                &mut self,
                addr: u64,
                data: &[u8],
            ) -> Result<(), helios_linux::syscall::MemoryFault> {
                let start = addr as usize;
                if start + data.len() > self.bytes.len() {
                    return Err(helios_linux::syscall::MemoryFault);
                }
                self.bytes[start..start + data.len()].copy_from_slice(data);
                Ok(())
            }
            async fn atomic_load_u32(
                &self,
                addr: u64,
            ) -> Result<u32, helios_linux::syscall::MemoryFault> {
                self.try_atomic_load_u32(addr)?
                    .ok_or(helios_linux::syscall::MemoryFault)
            }
            fn try_atomic_load_u32(
                &self,
                addr: u64,
            ) -> Result<Option<u32>, helios_linux::syscall::MemoryFault> {
                let start = addr as usize;
                if start + 4 > self.bytes.len() {
                    return Err(helios_linux::syscall::MemoryFault);
                }
                Ok(Some(u32::from_le_bytes(
                    self.bytes[start..start + 4].try_into().unwrap(),
                )))
            }
            async fn atomic_store_u32(
                &mut self,
                addr: u64,
                val: u32,
            ) -> Result<(), helios_linux::syscall::MemoryFault> {
                self.write(addr, &val.to_le_bytes()).await
            }
            async fn atomic_compare_exchange_u32(
                &mut self,
                addr: u64,
                expected: u32,
                desired: u32,
            ) -> Result<Result<u32, u32>, helios_linux::syscall::MemoryFault> {
                let cur = self.atomic_load_u32(addr).await?;
                if cur == expected {
                    self.atomic_store_u32(addr, desired).await?;
                    Ok(Ok(cur))
                } else {
                    Ok(Err(cur))
                }
            }
        }
        impl VirtualMemory for FlatMem {
            fn lowest_address(&self) -> u64 {
                0x1000
            }
            fn map_anywhere(
                &mut self,
                len: u64,
                _align: u64,
                _flags: PageFlags,
            ) -> Result<u64, helios_linux::syscall::MapError> {
                let addr = self.next_map;
                self.next_map = self.next_map.saturating_add(len.max(4096));
                let end = (addr + len) as usize;
                if end > self.bytes.len() {
                    self.bytes.resize(end, 0);
                }
                self.bytes[addr as usize..end].fill(0);
                Ok(addr)
            }
            fn map_at(
                &mut self,
                addr: u64,
                len: u64,
                _flags: PageFlags,
            ) -> Result<(), helios_linux::syscall::MapError> {
                let end = (addr + len) as usize;
                if end > self.bytes.len() {
                    self.bytes.resize(end, 0);
                }
                self.bytes[addr as usize..end].fill(0);
                Ok(())
            }
            fn unmap(&mut self, _: u64, _: u64) {}
            fn protect(
                &mut self,
                _: u64,
                _: u64,
                _: PageFlags,
            ) -> Result<(), helios_linux::syscall::MapError> {
                Ok(())
            }
            fn discard(&mut self, _: u64, _: u64) {}
            fn remap(
                &mut self,
                _: u64,
                _: u64,
                _: u64,
                _: u64,
            ) -> Result<(), helios_linux::syscall::MapError> {
                Ok(())
            }
            fn region(&self, _: u64, _: u64) -> Option<Region> {
                None
            }
            fn free_range(&self, _: u64, len: u64) -> Option<u64> {
                Some(self.next_map.max(len))
            }
        }
        struct DummyThread;
        impl Thread<MemBacking> for DummyThread {
            fn thread_pointer(&self) -> u64 {
                0
            }
            fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
                Ok(())
            }
            fn spawn_thread(
                &mut self,
                _: Process<MemBacking>,
                _: helios_linux::syscall::SpawnedThread,
            ) -> Result<(), helios_linux::syscall::SpawnError> {
                Err(helios_linux::syscall::SpawnError::Busy)
            }
        }
        struct PseudoHost<'a> {
            container: &'a LinuxContainer<UnsupportedStorage>,
            caller: ProcCaller,
            ctty: Option<PtySlave>,
            rand_seed: u8,
        }
        impl Stdio for PseudoHost<'_> {
            async fn read_input(&mut self, _: usize) -> Result<Bytes, Denied> {
                Ok(Bytes::new())
            }
            async fn write(&mut self, _: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
                Ok(bytes.len())
            }
        }
        impl Clock for PseudoHost<'_> {
            fn now_nanos(&self) -> u64 {
                1_000_000_000
            }
            async fn sleep_until(&self, _: u64) {}
        }
        impl System for PseudoHost<'_> {
            fn realtime_nanos(&self) -> u64 {
                1_000_000_000
            }
            fn set_realtime_nanos(&mut self, _: u64) -> Result<(), Denied> {
                Err(Denied)
            }
            fn cpu_nanos(&self) -> u64 {
                0
            }
            fn fill_random(&mut self, out: &mut [u8]) {
                for b in out.iter_mut() {
                    self.rand_seed = self.rand_seed.wrapping_add(37).max(1);
                    *b = self.rand_seed;
                }
            }
            fn memory(&self) -> MemoryTotals {
                MemoryTotals {
                    total_bytes: 64 * 1024 * 1024,
                    free_bytes: 32 * 1024 * 1024,
                }
            }
            fn process_count(&self) -> u32 {
                1
            }
            fn kernel_version(&self) -> &str {
                "helios-test"
            }
        }
        impl Tty for PseudoHost<'_> {
            fn controlling_pty(&self) -> Option<PtySlave> {
                self.ctty.clone()
            }
            fn set_controlling_pty(&mut self, pty: Option<PtySlave>) {
                self.ctty = pty;
            }
        }
        impl helios_linux::syscall::Network<NoNetwork> for PseudoHost<'_> {
            fn to_ip(&self, a: core::convert::Infallible) -> helios_linux::syscall::IpAddr {
                match a {}
            }
            fn encode_ip(&self, _: helios_linux::syscall::IpAddr) -> core::convert::Infallible {
                unreachable!()
            }
        }
        impl helios_linux::syscall::Drm<MemBacking> for PseudoHost<'_> {}
        impl helios_linux::syscall::UnixBridge<MemBacking> for PseudoHost<'_> {}
        impl Filesystem<MemBacking> for PseudoHost<'_> {
            fn file_access(&self, file: &(String, NodeKind, FileAccess)) -> FileAccess {
                file.2
            }
            fn file_is_directory(&self, file: &(String, NodeKind, FileAccess)) -> bool {
                file.1 == NodeKind::Directory
            }
            fn file_path<'a>(&self, file: &'a (String, NodeKind, FileAccess)) -> Option<&'a str> {
                Some(&file.0)
            }
            fn has_synthetic_dev_fallback(&self) -> bool {
                false
            }
            async fn open_descriptor(
                &mut self,
                base: Option<&(String, NodeKind, FileAccess)>,
                cwd: &str,
                path: &str,
                request: OpenRequest,
                creds: &Credentials,
            ) -> Result<Option<OpenOutcome<MemBacking>>, FsOpError> {
                let base_dir = base.map_or(cwd, |f| f.0.as_str());
                let payer = crate::StoragePayer::for_test();
                let outcome = self
                    .container
                    .filesystem()
                    .open_descriptor_at(
                        base_dir,
                        path,
                        request,
                        creds,
                        Some(self.caller),
                        100,
                        &payer,
                    )
                    .await?;
                let access = match (request.read, request.write) {
                    (true, true) => FileAccess::ReadWrite,
                    (true, false) => FileAccess::ReadOnly,
                    (false, true) => FileAccess::WriteOnly,
                    (false, false) => FileAccess::PathOnly,
                };
                Ok(Some(match outcome {
                    ContainerOpenOutcome::Node {
                        info,
                        container_path,
                        ..
                    } => OpenOutcome::Descriptor(FileDescriptor::File(OpenFile::new((
                        container_path,
                        info.metadata.kind,
                        access,
                    )))),
                    ContainerOpenOutcome::PseudoDevice(dev) => {
                        OpenOutcome::Descriptor(FileDescriptor::PseudoDevice(dev))
                    }
                    ContainerOpenOutcome::ControllingTty { .. } => {
                        OpenOutcome::ControllingTty { fallback: None }
                    }
                    ContainerOpenOutcome::PtyMaster(m) => {
                        OpenOutcome::Descriptor(FileDescriptor::PtyMaster(m))
                    }
                    ContainerOpenOutcome::PtySlave { slave, noctty } => {
                        OpenOutcome::PtySlave { slave, noctty }
                    }
                    ContainerOpenOutcome::FifoRead(r) => {
                        OpenOutcome::Descriptor(FileDescriptor::FifoRead(r))
                    }
                    ContainerOpenOutcome::FifoWrite(w) => {
                        OpenOutcome::Descriptor(FileDescriptor::FifoWrite(w))
                    }
                    ContainerOpenOutcome::FifoReadWrite(rw) => {
                        OpenOutcome::Descriptor(FileDescriptor::FifoReadWrite(rw))
                    }
                    ContainerOpenOutcome::ProcFd { fd, .. } => OpenOutcome::ReopenFd { fd },
                    ContainerOpenOutcome::DrmRenderNode { .. } => {
                        return Err(FsOpError::NoDevice);
                    }
                    ContainerOpenOutcome::NsFd(nsfd) => {
                        OpenOutcome::Descriptor(FileDescriptor::NsFd(nsfd))
                    }
                }))
            }
            async fn stat_path(
                &self,
                base: Option<&(String, NodeKind, FileAccess)>,
                cwd: &str,
                path: &str,
                follow: bool,
                creds: &Credentials,
            ) -> Result<(FileStat, String), FsOpError> {
                let base_dir = base.map_or(cwd, |f| f.0.as_str());
                let (info, resolved) = self
                    .container
                    .filesystem()
                    .stat_at_for(base_dir, path, follow, creds, Some(self.caller))
                    .await?;
                Ok((
                    FileStat {
                        dev: info.metadata.id.device.raw(),
                        ino: info.metadata.id.inode,
                        kind: info.metadata.kind,
                        permissions: info.unix.permissions,
                        nlink: info.metadata.link_count,
                        uid: info.unix.uid,
                        gid: info.unix.gid,
                        rdev: info.rdev,
                        size: info.metadata.size,
                        access_nanos: info.metadata.access_nanos,
                        modified_nanos: info.metadata.modified_nanos,
                        status_nanos: info.metadata.status_nanos,
                    },
                    resolved,
                ))
            }
            async fn read_at(
                &self,
                file: &(String, NodeKind, FileAccess),
                offset: u64,
                max_bytes: usize,
            ) -> Result<Bytes, FsOpError> {
                self.container
                    .filesystem()
                    .read_at(&file.0, offset, max_bytes)
                    .await
            }
            async fn write_at(
                &mut self,
                file: &(String, NodeKind, FileAccess),
                position: WritePosition,
                bytes: &[u8],
                creds: &Credentials,
            ) -> Result<Landed, FsOpError> {
                let payer = crate::StoragePayer::for_test();
                self.container
                    .filesystem()
                    .write_at(&file.0, position, bytes, creds, 100, &payer)
                    .await
            }
            async fn read_link(
                &self,
                base: Option<&(String, NodeKind, FileAccess)>,
                cwd: &str,
                path: &str,
                creds: &Credentials,
            ) -> Result<String, FsOpError> {
                let base_dir = base.map_or(cwd, |f| f.0.as_str());
                self.container
                    .filesystem()
                    .read_link_at_for(base_dir, path, creds, Some(self.caller))
                    .await
            }
            async fn mknod(
                &mut self,
                base: Option<&(String, NodeKind, FileAccess)>,
                cwd: &str,
                path: &str,
                kind: NodeKind,
                mode: u32,
                umask: u32,
                rdev: u64,
                creds: &Credentials,
            ) -> Result<(), FsOpError> {
                let base_dir = base.map_or(cwd, |f| f.0.as_str());
                let payer = crate::StoragePayer::for_test();
                self.container
                    .filesystem()
                    .mknod_at(base_dir, path, kind, mode, umask, rdev, creds, 100, &payer)
                    .await
            }
            async fn list_dir(
                &self,
                file: &(String, NodeKind, FileAccess),
            ) -> Result<(u64, u64, Vec<DirListEntry>), FsOpError> {
                let (s, p, entries) = self
                    .container
                    .filesystem()
                    .list_with_inodes(&file.0)
                    .await?;
                Ok((
                    s,
                    p,
                    entries
                        .into_iter()
                        .map(|e| DirListEntry {
                            name: e.name,
                            kind: e.kind,
                            inode: e.inode,
                        })
                        .collect(),
                ))
            }
            async fn unlink(
                &mut self,
                base: Option<&(String, NodeKind, FileAccess)>,
                cwd: &str,
                path: &str,
                remove_dir: bool,
                creds: &Credentials,
            ) -> Result<(), FsOpError> {
                let base_dir = base.map_or(cwd, |f| f.0.as_str());
                let payer = crate::StoragePayer::for_test();
                self.container
                    .filesystem()
                    .unlink_at(base_dir, path, remove_dir, creds, 100, &payer)
                    .await
            }
        }

        async fn syscall_call(
            proc: &mut Process<MemBacking>,
            op: Operation,
            args: [u64; 6],
            mem: &mut FlatMem,
            host: &mut PseudoHost<'_>,
        ) -> u64 {
            let num = syscall_num(Abi::X86_64, op);
            let mut thread = DummyThread;
            match Box::pin(dispatch(
                proc,
                helios_linux::syscall::Call {
                    number: num,
                    arguments: args,
                },
                mem,
                &mut thread,
                host,
            ))
            .await
            {
                ControlFlow::Continue(SyscallOutcome::Return(v)) => v,
                other => panic!("unexpected syscall outcome: {other:?}"),
            }
        }

        let host_ns = test_namespace();
        let rw = FileSystemRights::READ | FileSystemRights::WRITE;
        let _priv_fs = mount_memory(&host_ns, "/priv", rw, MountSharing::Private);
        let shared_fs = mount_memory(&host_ns, "/shared", rw, MountSharing::Shared);
        let payer = crate::StoragePayer::for_test();
        let _ = shared_fs.create_special_unix(
            FsPath::new("null_on_shared").unwrap(),
            Special::CharDevice(DeviceNumber::new(1, 3).unwrap()),
            BtrfsAttributes {
                permissions: 0o666,
                uid: 0,
                gid: 0,
                umask: 0,
            },
            1,
        );

        let mut caller_auth = ProcessAuthority::empty();
        caller_auth.insert_directory_preopen(
            DirectoryPreopen::new("/priv", "/priv", DirectoryAuthorityRights::all()).unwrap(),
        );
        caller_auth.insert_directory_preopen(
            DirectoryPreopen::new("/shared", "/shared", DirectoryAuthorityRights::all()).unwrap(),
        );
        let container = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(100).unwrap()),
            &caller_auth,
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/priv"),
                    target_path: String::from("/"),
                    rights: DirectoryAuthorityRights::all(),
                    sharing: ContainerMountSharing::Private,
                },
                mounts: vec![ContainerMountSpec {
                    source_path: String::from("/shared"),
                    target_path: String::from("/mnt"),
                    rights: DirectoryAuthorityRights::all(),
                    sharing: ContainerMountSharing::Shared,
                }],
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::from_bytes(b"helios-box").unwrap(),
                domainname: UtsField::from_bytes(b"local").unwrap(),
                socket_bridges: Vec::new(),
            },
        ))
        .expect("container create");

        let mut proc =
            Process::<MemBacking>::new(Abi::X86_64, NonZeroU32::new(1).unwrap(), 0x40_0000);
        let mut mem = FlatMem::new();
        let mut host = PseudoHost {
            container: &container,
            caller: ProcCaller { pid: 1, tid: 1 },
            ctty: None,
            rand_seed: 1,
        };
        let at_fdcwd = (-100i64) as u64;
        let err = |e: u64| e.wrapping_neg();

        block_on(async {
            // 1. /dev/null: write discards, read -> EOF, pread/pwrite/lseek allowed, epoll_ctl -> EPERM.
            mem.write_cstr(0x100, "/dev/null");
            let null_fd = syscall_call(
                &mut proc,
                Operation::Openat,
                [at_fdcwd, 0x100, 2 | 0x200, 0, 0, 0],
                &mut mem,
                &mut host,
            )
            .await;
            assert!(null_fd < 100);
            mem.write_bytes(0x200, b"discard-me");
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Write,
                    [null_fd, 0x200, 10, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                10
            );
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Read,
                    [null_fd, 0x300, 16, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                0
            );
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Pread64,
                    [null_fd, 0x300, 16, 42, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                0
            );
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Pwrite64,
                    [null_fd, 0x200, 5, 42, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                5
            );
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Lseek,
                    [null_fd, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                0
            );
            let epfd = syscall_call(
                &mut proc,
                Operation::EpollCreate1,
                [0, 0, 0, 0, 0, 0],
                &mut mem,
                &mut host,
            )
            .await;
            mem.write_bytes(0x400, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::EpollCtl,
                    [epfd, 1, null_fd, 0x400, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                err(1)
            ); // EPERM

            // 2. /dev/zero: read returns zeros, write discards, mmap MAP_PRIVATE & MAP_SHARED succeed.
            mem.write_cstr(0x120, "/dev/zero");
            let zero_fd = syscall_call(
                &mut proc,
                Operation::Openat,
                [at_fdcwd, 0x120, 2, 0, 0, 0],
                &mut mem,
                &mut host,
            )
            .await;
            mem.write_bytes(0x300, &[0xAA; 16]);
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Read,
                    [zero_fd, 0x300, 16, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                16
            );
            assert_eq!(mem.read_bytes(0x300, 16), vec![0u8; 16]);
            let map_priv = syscall_call(
                &mut proc,
                Operation::Mmap,
                [0, 4096, 3, 0x02, zero_fd, 0],
                &mut mem,
                &mut host,
            )
            .await;
            assert!(map_priv < (1u64 << 48));
            let map_shared = syscall_call(
                &mut proc,
                Operation::Mmap,
                [0, 4096, 3, 0x01, zero_fd, 0],
                &mut mem,
                &mut host,
            )
            .await;
            assert!(map_shared < (1u64 << 48));

            // 3. /dev/full: read zeros, write -> ENOSPC (28).
            mem.write_cstr(0x140, "/dev/full");
            let full_fd = syscall_call(
                &mut proc,
                Operation::Openat,
                [at_fdcwd, 0x140, 2, 0, 0, 0],
                &mut mem,
                &mut host,
            )
            .await;
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Write,
                    [full_fd, 0x200, 4, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                err(28)
            );

            // 4. /dev/urandom & /dev/random: return non-zero entropy.
            mem.write_cstr(0x160, "/dev/urandom");
            let urand_fd = syscall_call(
                &mut proc,
                Operation::Openat,
                [at_fdcwd, 0x160, 0, 0, 0, 0],
                &mut mem,
                &mut host,
            )
            .await;
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Read,
                    [urand_fd, 0x320, 16, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                16
            );
            assert!(mem.read_bytes(0x320, 16).iter().any(|&b| b != 0));

            // 5. /dev/tty without controlling terminal -> ENXIO (6).
            mem.write_cstr(0x180, "/dev/tty");
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Openat,
                    [at_fdcwd, 0x180, 2, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                err(6)
            );

            // 6. /dev/shm mode is 01777 and supports create/write/read/unlink.
            let (shm_info, _) = container
                .filesystem()
                .stat_at("/", "/dev/shm", true, &Credentials::root())
                .await
                .unwrap();
            assert_eq!(shm_info.unix.permissions, 0o1777);
            mem.write_cstr(0x1a0, "/dev/shm/cjk.txt");
            let shm_fd = syscall_call(
                &mut proc,
                Operation::Openat,
                [at_fdcwd, 0x1a0, 2 | 0x40, 0o644, 0, 0],
                &mut mem,
                &mut host,
            )
            .await;
            let payload = "日本語 한국어 中文".as_bytes();
            mem.write_bytes(0x500, payload);
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Write,
                    [shm_fd, 0x500, payload.len() as u64, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                payload.len() as u64
            );
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Pread64,
                    [shm_fd, 0x600, payload.len() as u64, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                payload.len() as u64
            );
            assert_eq!(mem.read_bytes(0x600, payload.len()), payload);

            // 7. mknod char (1, 3) on private mount opens /dev/null; unknown (99, 1) -> ENXIO; Shared NO_DEV -> EACCES (13).
            mem.write_cstr(0x1c0, "/custom_null");
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Mknodat,
                    [
                        at_fdcwd,
                        0x1c0,
                        0o020_666,
                        DeviceNumber::new(1, 3).unwrap().encode() as u64,
                        0,
                        0
                    ],
                    &mut mem,
                    &mut host
                )
                .await,
                0
            );
            let custom_null = syscall_call(
                &mut proc,
                Operation::Openat,
                [at_fdcwd, 0x1c0, 2, 0, 0, 0],
                &mut mem,
                &mut host,
            )
            .await;
            assert!(custom_null < 100);
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Write,
                    [custom_null, 0x200, 4, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                4
            );

            mem.write_cstr(0x1e0, "/custom_unknown");
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Mknodat,
                    [
                        at_fdcwd,
                        0x1e0,
                        0o020_666,
                        DeviceNumber::new(99, 1).unwrap().encode() as u64,
                        0,
                        0
                    ],
                    &mut mem,
                    &mut host
                )
                .await,
                0
            );
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Openat,
                    [at_fdcwd, 0x1e0, 0, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                err(6)
            );

            mem.write_cstr(0x240, "/mnt/null_on_shared");
            assert_eq!(
                syscall_call(
                    &mut proc,
                    Operation::Openat,
                    [at_fdcwd, 0x240, 0, 0, 0, 0],
                    &mut mem,
                    &mut host
                )
                .await,
                err(13)
            );
            let _ = payer;
        });
    }

    #[test]
    fn container_named_fifo_and_unix98_pty_semantics() {
        use super::tests::{mount_memory, test_namespace};
        let host_ns = test_namespace();
        let rw = FileSystemRights::READ | FileSystemRights::WRITE;
        let _priv_fs = mount_memory(&host_ns, "/priv", rw, MountSharing::Private);
        let mut caller_auth = ProcessAuthority::empty();
        caller_auth.insert_directory_preopen(
            DirectoryPreopen::new("/priv", "/priv", DirectoryAuthorityRights::all()).unwrap(),
        );
        let container = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(101).unwrap()),
            &caller_auth,
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/priv"),
                    target_path: String::from("/"),
                    rights: DirectoryAuthorityRights::all(),
                    sharing: ContainerMountSharing::Private,
                },
                mounts: Vec::new(),
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::from_bytes(b"pty-box").unwrap(),
                domainname: UtsField::UNSET,
                socket_bridges: Vec::new(),
            },
        ))
        .expect("container create");
        let fs = container.filesystem();
        let root = Credentials::root();
        let payer = crate::StoragePayer::for_test();
        let mk_req = |read, write, nonblock, noctty| OpenRequest {
            read,
            write,
            create: false,
            exclusive: false,
            truncate: false,
            directory: false,
            nofollow: false,
            path_only: false,
            append: false,
            sync: false,
            dsync: false,
            nonblock,
            noctty,
            mode: 0,
            umask: 0,
        };

        block_on(async {
            // --- 1. Named FIFO semantics ---
            fs.mknod_at(
                "/",
                "/pipe.fifo",
                NodeKind::Fifo,
                0o644,
                0,
                0,
                &root,
                1,
                &payer,
            )
            .await
            .unwrap();

            // O_WRONLY | O_NONBLOCK with no reader -> ENXIO (NoDevice).
            assert!(matches!(
                fs.open_descriptor_at(
                    "/",
                    "/pipe.fifo",
                    mk_req(false, true, true, false),
                    &root,
                    None,
                    2,
                    &payer
                )
                .await,
                Err(FsOpError::NoDevice)
            ));

            // O_RDONLY | O_NONBLOCK succeeds immediately and reads EOF before any writer.
            let ContainerOpenOutcome::FifoRead(rd_nb) = fs
                .open_descriptor_at(
                    "/",
                    "/pipe.fifo",
                    mk_req(true, false, true, false),
                    &root,
                    None,
                    3,
                    &payer,
                )
                .await
                .unwrap()
            else {
                panic!("expected FifoRead");
            };
            assert_eq!(rd_nb.try_read(16), helios_unix::FifoTryRead::Eof);

            // O_WRONLY | O_NONBLOCK now succeeds because a reader is open.
            let ContainerOpenOutcome::FifoWrite(wr_nb) = fs
                .open_descriptor_at(
                    "/",
                    "/pipe.fifo",
                    mk_req(false, true, true, false),
                    &root,
                    None,
                    4,
                    &payer,
                )
                .await
                .unwrap()
            else {
                panic!("expected FifoWrite");
            };
            let msg = "FIFO 日本語 한국어 中文".as_bytes();
            assert_eq!(
                wr_nb.try_write(msg),
                helios_unix::FifoTryWrite::Written(msg.len())
            );
            assert_eq!(
                rd_nb.try_read(64),
                helios_unix::FifoTryRead::Ready(Bytes::copy_from_slice(msg))
            );
            drop(wr_nb);
            assert_eq!(rd_nb.try_read(16), helios_unix::FifoTryRead::Eof);
            drop(rd_nb);

            // Blocking O_RDONLY + O_WRONLY rendezvous concurrently.
            let (r_res, w_res) = futures::future::join(
                fs.open_descriptor_at(
                    "/",
                    "/pipe.fifo",
                    mk_req(true, false, false, false),
                    &root,
                    None,
                    5,
                    &payer,
                ),
                fs.open_descriptor_at(
                    "/",
                    "/pipe.fifo",
                    mk_req(false, true, false, false),
                    &root,
                    None,
                    5,
                    &payer,
                ),
            )
            .await;
            let ContainerOpenOutcome::FifoRead(rd_blk) = r_res.unwrap() else {
                panic!("expected FifoRead");
            };
            let ContainerOpenOutcome::FifoWrite(wr_blk) = w_res.unwrap() else {
                panic!("expected FifoWrite");
            };
            assert_eq!(wr_blk.write(b"rendezvous").await, Ok(10));
            assert_eq!(rd_blk.read(32).await, Bytes::from_static(b"rendezvous"));
            drop(rd_blk);
            assert_eq!(
                wr_blk.try_write(b"x"),
                helios_unix::FifoTryWrite::BrokenPipe
            );
            drop(wr_blk);

            // O_RDWR never blocks and never observes EOF.
            let ContainerOpenOutcome::FifoReadWrite(rw_end) = fs
                .open_descriptor_at(
                    "/",
                    "/pipe.fifo",
                    mk_req(true, true, true, false),
                    &root,
                    None,
                    6,
                    &payer,
                )
                .await
                .unwrap()
            else {
                panic!("expected FifoReadWrite");
            };
            assert_eq!(rw_end.try_read(16), helios_unix::FifoTryRead::WouldBlock);
            assert_eq!(
                rw_end.try_write(b"loop"),
                helios_unix::FifoTryWrite::Written(4)
            );
            assert_eq!(
                rw_end.try_read(16),
                helios_unix::FifoTryRead::Ready(Bytes::from_static(b"loop"))
            );
            drop(rw_end);

            // --- 2. UNIX98 PTY (/dev/ptmx + /dev/pts/<n>) ---
            let ContainerOpenOutcome::PtyMaster(master) = fs
                .open_descriptor_at(
                    "/",
                    "/dev/ptmx",
                    mk_req(true, true, false, false),
                    &root,
                    None,
                    7,
                    &payer,
                )
                .await
                .unwrap()
            else {
                panic!("expected PtyMaster");
            };
            assert_eq!(master.index(), 0);
            let pts_entries = fs.list("/dev/pts").await.unwrap();
            assert!(pts_entries.iter().any(|e| e.name == "0"));

            // Locked slave returns EIO.
            assert!(matches!(
                fs.open_descriptor_at(
                    "/",
                    "/dev/pts/0",
                    mk_req(true, true, false, false),
                    &root,
                    None,
                    8,
                    &payer
                )
                .await,
                Err(FsOpError::Fs(FsError::Io))
            ));

            // Unlock and open slave.
            master.set_locked(false);
            let ContainerOpenOutcome::PtySlave { slave, noctty } = fs
                .open_descriptor_at(
                    "/",
                    "/dev/pts/0",
                    mk_req(true, true, false, true),
                    &root,
                    None,
                    9,
                    &payer,
                )
                .await
                .unwrap()
            else {
                panic!("expected PtySlave");
            };
            assert!(noctty);
            assert_eq!(slave.index(), 0);

            // Canonical + echo line discipline.
            let (written, sig) = master.write(b"hi\r");
            assert_eq!(written, 3);
            assert!(sig.is_none());
            assert_eq!(
                slave.try_read(32),
                helios_unix::PtyTryRead::Ready(Bytes::from_static(b"hi\n"))
            );
            assert_eq!(
                master.try_read(32),
                helios_unix::PtyTryRead::Ready(Bytes::from_static(b"hi\r\n"))
            );

            // Closing last slave causes master HUP / EIO.
            drop(slave);
            assert!(master.is_slave_hung_up());
            assert_eq!(master.try_read(16), helios_unix::PtyTryRead::Closed);
        });
    }

    #[test]
    fn container_proc_and_sys_isolation_and_sysctl() {
        use super::tests::{mount_memory, test_namespace};
        let host_ns = test_namespace();
        let rw = FileSystemRights::READ | FileSystemRights::WRITE;
        let _priv_a = mount_memory(&host_ns, "/priv_a", rw, MountSharing::Private);
        let _priv_b = mount_memory(&host_ns, "/priv_b", rw, MountSharing::Private);
        let mut auth = ProcessAuthority::empty();
        auth.insert_directory_preopen(
            DirectoryPreopen::new("/priv_a", "/priv_a", DirectoryAuthorityRights::all()).unwrap(),
        );
        auth.insert_directory_preopen(
            DirectoryPreopen::new("/priv_b", "/priv_b", DirectoryAuthorityRights::all()).unwrap(),
        );

        let container_a = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(201).unwrap()),
            &auth,
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/priv_a"),
                    target_path: String::from("/"),
                    rights: DirectoryAuthorityRights::all(),
                    sharing: ContainerMountSharing::Private,
                },
                mounts: Vec::new(),
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::from_bytes(b"node-a").unwrap(),
                domainname: UtsField::from_bytes(b"domain-a").unwrap(),
                socket_bridges: Vec::new(),
            },
        ))
        .unwrap();

        let container_b = block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(202).unwrap()),
            &auth,
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/priv_b"),
                    target_path: String::from("/"),
                    rights: DirectoryAuthorityRights::all(),
                    sharing: ContainerMountSharing::Private,
                },
                mounts: Vec::new(),
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::from_bytes(b"node-b").unwrap(),
                domainname: UtsField::UNSET,
                socket_bridges: Vec::new(),
            },
        ))
        .unwrap();

        let mut rec_a = crate::ProcProcessRecord::minimal(2, 1, "worker-a", "/bin/worker-a");
        rec_a.argv = vec![String::from("/bin/worker-a"), String::from("--ok")];
        rec_a.env = vec![String::from("LANG=C.UTF-8")];
        rec_a.cwd = String::from("/work");
        rec_a.fds.push(crate::ProcFdEntry {
            fd: 3,
            target: String::from("/hello.txt"),
            pos: 7,
            flags: 0,
            mnt_id: 1,
        });
        rec_a.threads.insert(
            5,
            crate::ProcThreadRecord {
                tid: 5,
                comm: String::from("worker-a"),
                state: 'R',
                utime_ticks: 1,
                stime_ticks: 0,
            },
        );
        container_a.proc_registry().register_process(rec_a);

        let rec_b = crate::ProcProcessRecord::minimal(1, 0, "secret-b", "/bin/secret-b");
        container_b.proc_registry().register_process(rec_b);

        let root = Credentials::root();
        let unpriv = Credentials::for_ids(1000, 1000, Vec::new());
        let caller_a = Some(ProcCaller { pid: 2, tid: 5 });
        let payer = crate::StoragePayer::for_test();

        block_on(async {
            let fs_a = container_a.filesystem();
            // Caller-sensitive /proc/self and /proc/thread-self.
            assert_eq!(
                fs_a.read_link_at_for("/", "/proc/self", &root, caller_a)
                    .await
                    .unwrap(),
                "2"
            );
            assert_eq!(
                fs_a.read_link_at_for("/", "/proc/thread-self", &root, caller_a)
                    .await
                    .unwrap(),
                "2/task/5"
            );
            assert_eq!(
                fs_a.read_link_at_for("/", "/proc/self/exe", &root, caller_a)
                    .await
                    .unwrap(),
                "/bin/worker-a"
            );
            assert_eq!(
                fs_a.read_link_at_for("/", "/proc/self/cwd", &root, caller_a)
                    .await
                    .unwrap(),
                "/work"
            );
            assert_eq!(
                fs_a.read_link_at_for("/", "/proc/self/fd/3", &root, caller_a)
                    .await
                    .unwrap(),
                "/hello.txt"
            );

            // Opening /proc/self/fd/3 returns ProcFd { pid: 2, fd: 3 }.
            let req_ro = OpenRequest {
                read: true,
                write: false,
                create: false,
                exclusive: false,
                truncate: false,
                directory: false,
                nofollow: false,
                path_only: false,
                append: false,
                sync: false,
                dsync: false,
                nonblock: false,
                noctty: false,
                mode: 0,
                umask: 0,
            };
            assert!(matches!(
                fs_a.open_descriptor_at(
                    "/",
                    "/proc/self/fd/3",
                    req_ro,
                    &root,
                    caller_a,
                    10,
                    &payer
                )
                .await,
                Ok(ContainerOpenOutcome::ProcFd { pid: 2, fd: 3, .. })
            ));

            // Cross-container /proc isolation: Container A does NOT see Container B's pid 1.
            assert!(matches!(
                fs_a.stat_at("/", "/proc/1", true, &root).await,
                Err(FsOpError::Fs(FsError::NoEntry))
            ));

            // Per-process files render expected fields.
            let (_, status_path) = fs_a
                .stat_at_for("/", "/proc/self/status", true, &root, caller_a)
                .await
                .unwrap();
            let status_txt =
                String::from_utf8(fs_a.read_at(&status_path, 0, 4096).await.unwrap().to_vec())
                    .unwrap();
            assert!(status_txt.contains("Name:\tworker-a"));
            assert!(status_txt.contains("Tgid:\t2"));
            let (_, fdinfo_path) = fs_a
                .stat_at_for("/", "/proc/self/fdinfo/3", true, &root, caller_a)
                .await
                .unwrap();
            let fdinfo_txt =
                String::from_utf8(fs_a.read_at(&fdinfo_path, 0, 1024).await.unwrap().to_vec())
                    .unwrap();
            assert!(fdinfo_txt.contains("pos:\t7"));

            // Container-level /proc files & /proc/sys/kernel/* CAP_SYS_ADMIN writes.
            let meminfo = String::from_utf8(
                fs_a.read_at("/proc/meminfo", 0, 4096)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(meminfo.contains("MemTotal:"));
            let mounts_txt = String::from_utf8(
                fs_a.read_at("/proc/mounts", 0, 4096)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(mounts_txt.contains(" /dev devtmpfs "));
            assert!(mounts_txt.contains(" /proc proc "));
            assert!(mounts_txt.contains(" /sys sysfs "));
            assert!(mounts_txt.contains(" /dev/shm tmpfs "));
            let net_dev = String::from_utf8(
                fs_a.read_at("/proc/net/dev", 0, 4096)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(net_dev.contains("lo:"));

            // Unprivileged write to /proc/sys/kernel/hostname -> EPERM; CAP_SYS_ADMIN updates UTS.
            assert!(matches!(
                fs_a.write_at(
                    "/proc/sys/kernel/hostname",
                    WritePosition::At(0),
                    b"denied\n",
                    &unpriv,
                    11,
                    &payer
                )
                .await,
                Err(FsOpError::PermissionDenied)
            ));
            fs_a.write_at(
                "/proc/sys/kernel/hostname",
                WritePosition::At(0),
                b"renamed-a\n",
                &root,
                12,
                &payer,
            )
            .await
            .unwrap();
            assert_eq!(container_a.hostname().as_bytes(), b"renamed-a");
            assert_eq!(container_b.hostname().as_bytes(), b"node-b");

            // /sys files & empty bus/pci/devices without device grants.
            let cpu_online = String::from_utf8(
                fs_a.read_at("/sys/devices/system/cpu/online", 0, 64)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(cpu_online.starts_with('0'));
            let lo_mtu = String::from_utf8(
                fs_a.read_at("/sys/class/net/lo/mtu", 0, 64)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert_eq!(lo_mtu.trim(), "65536");
            let null_uevent = String::from_utf8(
                fs_a.read_at("/sys/dev/char/1:3/uevent", 0, 128)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(null_uevent.contains("MAJOR=1"));
            assert!(null_uevent.contains("MINOR=3"));
            let pci_devs = fs_a.list("/sys/bus/pci/devices").await.unwrap();
            assert!(pci_devs.is_empty());
        });
    }

    fn ensure_test_user_pool() {
        const POOL_BYTES: usize = 4 * 1024 * 1024;
        if crate::memory::installed_user_memory_pool().is_some() {
            return;
        }
        let layout = alloc::alloc::Layout::from_size_align(POOL_BYTES, PhysFrame::SIZE)
            .expect("test user pool layout");
        // SAFETY: non-zero aligned allocation leaked for the test process lifetime.
        let base = unsafe { alloc::alloc::alloc_zeroed(layout) } as usize;
        assert!(base != 0, "test user pool backing");
        crate::memory::install_user_memory_pool(crate::memory::UserMemoryPool::single_node(
            1,
            &[(base, base + POOL_BYTES)],
        ));
    }

    #[test]
    fn memfd_shared_page_coherence_seals_reopen_and_reclamation() {
        use super::tests::test_namespace;
        ensure_test_user_pool();
        let pool = crate::memory::installed_user_memory_pool().unwrap();
        let avail_before = pool.stats().available_bytes();
        let host_ns = test_namespace();
        let container = LinuxContainer::ephemeral(
            ContainerId::new(NonZeroU64::new(301).unwrap()),
            ProcessAuthority::empty(),
            &host_ns,
        );
        let memfds = container.memfds();
        let creds = Credentials::for_ids(1000, 1000, Vec::new());

        // CJK name covers Chinese, Japanese, and Korean.
        let (id, path, handle) = memfds.create(
            "中文 日本語 한국어",
            helios_linux::syscall::MFD_ALLOW_SEALING | helios_linux::syscall::MFD_NOEXEC_SEAL,
            &creds,
            100,
        );
        assert_eq!(path, "/memfd:中文 日本語 한국어 (deleted)");
        assert_eq!(memfds.active_count(), 1);
        assert_eq!(memfds.get_seals(id), Some(helios_unix::F_SEAL_EXEC));

        let hold1 = handle.acquire_hold();
        let stat = memfds.stat(id).unwrap();
        assert_eq!(stat.permissions, 0o666);
        assert_eq!(stat.size, 0);

        // Write through MemfdRegistry and observe the exact same bytes through
        // the backing SharedPageObject (shared with MAP_SHARED VMAs).
        let payload = b"memfd coherence: \xe4\xb8\xad\xe6\x96\x87 \xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e \xed\x95\x9c\xea\xb5\xad\xec\x96\xb4";
        memfds
            .write_at(id, WritePosition::At(0), payload, 101)
            .unwrap();
        let obj = container.shared_files().get_or_create(stat.dev, stat.ino);
        assert!(obj.get_frame(0).is_some(), "page 0 resident after write");
        let mut via_obj = vec![0u8; payload.len()];
        obj.overlay_file_read(0, &mut via_obj);
        assert_eq!(&via_obj, payload);

        // Mutating the shared object directly is immediately visible via read_at.
        obj.apply_file_write(0, b"M");
        let read_back = memfds.read_at(id, 0, payload.len()).unwrap();
        assert_eq!(read_back[0], b'M');
        assert_eq!(&read_back[1..], &payload[1..]);

        // F_SEAL_EXEC blocks chmod changes to executable bits while allowing
        // non-exec mode changes.
        assert!(matches!(
            memfds.chmod(id, 0o755, &creds, 102),
            Err(FsOpError::PermissionDenied)
        ));
        memfds.chmod(id, 0o640, &creds, 103).unwrap();
        assert_eq!(memfds.stat(id).unwrap().permissions, 0o640);

        // F_SEAL_WRITE returns EBUSY while a writable MAP_SHARED hold exists,
        // and succeeds once that mapping drops.
        let write_map = handle.acquire_writable_map();
        assert!(matches!(
            memfds.add_seals(id, helios_unix::F_SEAL_WRITE),
            Err(FsOpError::Fs(FsError::Busy))
        ));
        // F_SEAL_FUTURE_WRITE succeeds even with an existing writable map.
        memfds
            .add_seals(id, helios_unix::F_SEAL_FUTURE_WRITE)
            .unwrap();
        assert!(matches!(
            memfds.write_at(id, WritePosition::At(0), b"x", 104),
            Err(FsOpError::PermissionDenied)
        ));
        drop(write_map);
        memfds.add_seals(id, helios_unix::F_SEAL_WRITE).unwrap();

        // F_SEAL_SHRINK / F_SEAL_GROW enforcement on set_size.
        memfds.add_seals(id, helios_unix::F_SEAL_SHRINK).unwrap();
        assert!(matches!(
            memfds.set_size(id, 4, 105),
            Err(FsOpError::PermissionDenied)
        ));
        memfds.set_size(id, 8192, 106).unwrap();
        memfds.add_seals(id, helios_unix::F_SEAL_GROW).unwrap();
        assert!(matches!(
            memfds.set_size(id, 16384, 107),
            Err(FsOpError::PermissionDenied)
        ));

        // Cross-process /proc/<pid>/fd/<n> lookup and reopen share the same inode.
        memfds.set_process_fds(7, vec![(3, stat.ino)]);
        assert_eq!(memfds.lookup_process_fd(7, 3), Some(id));
        let req_ro = OpenRequest {
            read: true,
            write: false,
            create: false,
            exclusive: false,
            truncate: false,
            directory: false,
            nofollow: false,
            path_only: false,
            append: false,
            sync: false,
            dsync: false,
            nonblock: false,
            noctty: false,
            mode: 0,
            umask: 0,
        };
        let (reopened_id, reopened_path, reopened_handle) =
            memfds.reopen(id, req_ro, &creds, 108).unwrap();
        assert_eq!(reopened_id, id);
        assert_eq!(reopened_path, path);
        let hold2 = reopened_handle.acquire_hold();

        // F_SEAL_SEAL permanently freezes seals.
        memfds.add_seals(id, helios_unix::F_SEAL_SEAL).unwrap();
        assert!(matches!(
            memfds.add_seals(id, helios_unix::F_SEAL_EXEC),
            Err(FsOpError::PermissionDenied)
        ));

        // Dropping all holds + reaping removes the inode and drops its SharedPageObject,
        // returning every allocated page back to UserMemoryPool.
        drop(obj);
        drop(hold1);
        memfds.reap_unreferenced();
        assert_eq!(memfds.active_count(), 1);
        assert!(pool.stats().available_bytes() < avail_before);
        drop(hold2);
        memfds.remove_process_fds(7);
        memfds.reap_unreferenced();
        assert_eq!(memfds.active_count(), 0);
        assert!(memfds.stat(id).is_err());
        assert_eq!(pool.stats().available_bytes(), avail_before);
    }

    #[test]
    fn sysv_shm_container_isolation_proc_sysvipc_and_frame_reclamation() {
        use super::tests::test_namespace;
        ensure_test_user_pool();
        let pool = crate::memory::installed_user_memory_pool().unwrap();
        let avail_before = pool.stats().available_bytes();
        let host_ns = test_namespace();
        let container_a = LinuxContainer::ephemeral(
            ContainerId::new(NonZeroU64::new(302).unwrap()),
            ProcessAuthority::empty(),
            &host_ns,
        );
        let container_b = LinuxContainer::ephemeral(
            ContainerId::new(NonZeroU64::new(303).unwrap()),
            ProcessAuthority::empty(),
            &host_ns,
        );
        let creds = Credentials::for_ids(1000, 1000, Vec::new());

        let key = 0x1234_5678;
        let shmid_a = container_a
            .sysv_shm()
            .shmget(
                key,
                8192,
                helios_linux::syscall::IPC_CREAT | helios_linux::syscall::IPC_EXCL | 0o600,
                10,
                &creds,
                1000,
            )
            .unwrap();
        // Container B can allocate the exact same key independently.
        let shmid_b = container_b
            .sysv_shm()
            .shmget(
                key,
                12288,
                helios_linux::syscall::IPC_CREAT | helios_linux::syscall::IPC_EXCL | 0o600,
                20,
                &creds,
                1001,
            )
            .unwrap();

        // Attach in Container A, fault a page into its SharedPageObject, and verify
        // coherence through SharedFileCache::get_sysv_shm.
        let seg_size = container_a
            .sysv_shm()
            .prepare_attach(shmid_a, false, false, &creds)
            .unwrap();
        assert_eq!(seg_size, 8192);
        let obj_a = container_a
            .shared_files()
            .get_sysv_shm(shmid_a)
            .expect("SysV shm SharedPageObject");
        let frame_a = obj_a.get_or_alloc_frame(0).unwrap();
        obj_a.apply_file_write(0, b"SHMA");
        let mut check_a = [0u8; 4];
        obj_a.overlay_file_read(0, &mut check_a);
        assert_eq!(&check_a, b"SHMA");
        container_a.sysv_shm().commit_attach(shmid_a, 10, 1002);

        // Container B's object is completely separate.
        let obj_b = container_b
            .shared_files()
            .get_sysv_shm(shmid_b)
            .expect("Container B SharedPageObject");
        assert!(obj_b.get_frame(0).is_none());

        // /proc/sysvipc/shm exposes only each container's own segments.
        block_on(async {
            container_a.sysv_shm().refresh_proc();
            container_b.sysv_shm().refresh_proc();
            let proc_a = String::from_utf8(
                container_a
                    .filesystem()
                    .read_at("/proc/sysvipc/shm", 0, 4096)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            let proc_b = String::from_utf8(
                container_b
                    .filesystem()
                    .read_at("/proc/sysvipc/shm", 0, 4096)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(proc_a.contains("key      shmid perms"));
            assert!(proc_a.contains("8192"));
            assert!(proc_a.contains("4096"));
            assert!(!proc_a.contains("12288"));
            assert!(proc_b.contains("12288"));
            assert!(!proc_b.contains("8192"));
        });

        // IPC_RMID unlinks the key immediately while keeping the attached segment
        // alive until the final detach.
        container_a
            .sysv_shm()
            .ctl_rmid(shmid_a, &creds, 1003)
            .unwrap();
        assert_eq!(
            container_a
                .sysv_shm()
                .shmget(key, 8192, 0o600, 10, &creds, 1004),
            Err(ENOENT)
        );
        let (_, stat) = container_a
            .sysv_shm()
            .ctl_stat(shmid_a, false, true, &creds)
            .unwrap();
        assert_eq!(stat.nattch, 1);
        assert_ne!(stat.perm.mode & helios_linux::syscall::SHM_DEST, 0);

        // Fork increments nattch to 2; detaching once leaves it alive; detaching
        // the second time destroys it immediately.
        container_a.sysv_shm().fork_attach(shmid_a);
        container_a.sysv_shm().detach(shmid_a, 11, 1005);
        assert_eq!(
            container_a
                .sysv_shm()
                .ctl_stat(shmid_a, false, true, &creds)
                .unwrap()
                .1
                .nattch,
            1
        );
        drop(frame_a);
        drop(obj_a);
        container_a.sysv_shm().detach(shmid_a, 10, 1006);
        assert!(
            container_a
                .sysv_shm()
                .ctl_stat(shmid_a, false, true, &creds)
                .is_err()
        );
        assert!(container_a.sysv_shm().shared_object(shmid_a).is_none());
        let (_, info) = container_a.sysv_shm().ctl_info();
        assert_eq!(info.used_ids, 0);
        assert_eq!(info.shm_tot, 0);
        assert_eq!(pool.stats().available_bytes(), avail_before);
    }

    #[test]
    fn access_exec_allows_proc_directory_traversal_and_denies_file_exec() {
        use super::tests::test_namespace;
        let host_ns = test_namespace();
        let container = LinuxContainer::ephemeral(
            ContainerId::new(NonZeroU64::new(304).unwrap()),
            ProcessAuthority::empty(),
            &host_ns,
        );
        let creds = Credentials::root();
        let exec_check = AccessCheck {
            read: false,
            write: false,
            exec: true,
            follow: true,
            use_effective: true,
        };
        futures_lite::future::block_on(async {
            // Directory traversal (`chdir("/proc/sys")` / `access(X_OK)`) must
            // succeed even on mounts without `DirectoryAuthorityRights::EXECUTE`.
            container
                .filesystem()
                .access_at("/", "/proc/sys", exec_check, &creds)
                .await
                .expect("chdir/X_OK on /proc/sys directory must succeed");
            // Executing a regular file on a no-exec mount must still be denied.
            assert!(
                matches!(
                    container
                        .filesystem()
                        .access_at("/", "/proc/version", exec_check, &creds)
                        .await,
                    Err(FsOpError::Fs(FsError::NotPermitted))
                ),
                "X_OK on regular file /proc/version must be denied"
            );
        });
    }

    #[test]
    fn container_inotify_enforces_authority_dac_isolation_and_proc_limits() {
        use super::tests::test_namespace;
        let host_ns = test_namespace();
        let lower_mem = MemoryFs::new(host_ns.table().allocate_device());
        let payer = crate::StoragePayer::for_test();
        futures_lite::future::block_on(async {
            lower_mem
                .create_directory(FsPath::new("app").unwrap(), 1, &payer)
                .await
                .expect("mkdir app");
            lower_mem
                .open(
                    FsPath::new("app/secret").unwrap(),
                    OpenFlags::CREATE,
                    1,
                    &payer,
                )
                .await
                .expect("create secret");
            lower_mem
                .set_permissions(FsPath::new("app/secret").unwrap(), 0o000, 1)
                .expect("chmod 000");
        });

        let held_lower = HeldPath::from_memory(
            lower_mem,
            MountGrant {
                rights: FileSystemRights::READ,
                sharing: MountSharing::Shared,
            },
        );
        let c1 = LinuxContainer::ephemeral_with_overlay(
            ContainerId::new(NonZeroU64::new(401).unwrap()),
            ProcessAuthority::root(),
            &host_ns,
            held_lower.clone(),
            None,
        )
        .expect("container 1");
        let c2 = LinuxContainer::ephemeral_with_overlay(
            ContainerId::new(NonZeroU64::new(402).unwrap()),
            ProcessAuthority::root(),
            &host_ns,
            held_lower,
            None,
        )
        .expect("container 2");

        // Container with NO directory READ authority on "/".
        let no_read = LinuxContainer::ephemeral(
            ContainerId::new(NonZeroU64::new(403).unwrap()),
            ProcessAuthority::empty(),
            &host_ns,
        );

        let root_creds = Credentials::root();
        let unpriv_creds = Credentials::for_ids(1000, 1000, Vec::new());

        futures_lite::future::block_on(async {
            // 1. Missing ProcessAuthority READ right on root mount -> denied.
            assert!(
                no_read
                    .filesystem()
                    .resolve_for_watch("/", "/", true, &root_creds, None)
                    .await
                    .is_err()
            );

            // 2. Private overlay mount enforces Linux DAC MAY_READ on 0o000 file for non-root.
            assert!(
                c1.filesystem()
                    .resolve_for_watch("/", "/app/secret", true, &unpriv_creds, None)
                    .await
                    .is_err()
            );
            // Root (with CAP_DAC_READ_SEARCH) can watch it.
            let (_hub_s, _node_s, is_dir_s) = c1
                .filesystem()
                .resolve_for_watch("/", "/app/secret", true, &root_creds, None)
                .await
                .expect("root watches 000 file");
            assert!(!is_dir_s);

            // 3. Cross-container isolation: watching /app in c1 sees c1 writes, never c2 writes.
            let (hub1, node1, is_dir1) = c1
                .filesystem()
                .resolve_for_watch("/", "/app", true, &root_creds, None)
                .await
                .expect("resolve /app in c1");
            assert!(is_dir1);
            let w1 = c1.fs_watch().create_watcher().expect("watcher 1");
            let _h1 = w1
                .add_watch(
                    &hub1,
                    node1,
                    true,
                    crate::FsEventMask::CREATE,
                    crate::WatchOptions::default(),
                )
                .expect("watch /app in c1");

            // Mutate /app inside c2: c1's watcher MUST remain empty.
            let payer = crate::StoragePayer::for_test();
            c2.filesystem()
                .mkdir_at("/", "/app/from_c2", 0o755, 0o022, &root_creds, 2, &payer)
                .await
                .expect("mkdir in c2");
            assert!(w1.drain_events(8).is_empty());

            // Mutate /app inside c1: c1's watcher receives CREATE | ISDIR for "from_c1".
            c1.filesystem()
                .mkdir_at("/", "/app/from_c1", 0o755, 0o022, &root_creds, 3, &payer)
                .await
                .expect("mkdir in c1");
            let events = w1.drain_events(8);
            assert_eq!(events.len(), 1);
            assert_eq!(
                events[0].mask,
                crate::FsEventMask::CREATE | crate::FsEventMask::ISDIR
            );
            assert_eq!(events[0].name, "from_c1");

            // 4. `/proc/sys/fs/inotify/*` reports the kernel's configured limits.
            let max_q = c1
                .filesystem()
                .read_at("/proc/sys/fs/inotify/max_queued_events", 0, 64)
                .await
                .expect("read max_queued_events");
            assert_eq!(
                max_q.as_ref(),
                alloc::format!("{}\n", crate::DEFAULT_MAX_QUEUED_EVENTS).as_bytes()
            );
            let max_w = c1
                .filesystem()
                .read_at("/proc/sys/fs/inotify/max_user_watches", 0, 64)
                .await
                .expect("read max_user_watches");
            assert_eq!(
                max_w.as_ref(),
                alloc::format!("{}\n", crate::DEFAULT_MAX_WATCHES).as_bytes()
            );
            let max_i = c1
                .filesystem()
                .read_at("/proc/sys/fs/inotify/max_user_instances", 0, 64)
                .await
                .expect("read max_user_instances");
            assert_eq!(
                max_i.as_ref(),
                alloc::format!("{}\n", crate::DEFAULT_MAX_INSTANCES).as_bytes()
            );
        });
    }
}
