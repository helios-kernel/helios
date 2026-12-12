//! Hierarchical Linux container namespaces (`CLONE_NEWUSER`, `CLONE_NEWPID`,
//! `CLONE_NEWNS`, `CLONE_NEWNET`, `CLONE_NEWIPC`, `CLONE_NEWUTS`), `mount(2)`,
//! `umount2(2)`, `pivot_root(2)`, `unshare(2)`, and `setns(2)` for Helios
//! containers (issue #1489).
//!
//! # Security invariants
//!
//! - Every namespace created inside a root [`crate::LinuxContainer`] inherits
//!   and never widens that container's immutable `ProcessAuthority` capability
//!   ceiling (`authority_cap_ceiling`).
//! - `mount(2)` / `MS_REMOUNT` enforces strict monotonic attenuation: a
//!   read-only mount can never be remounted read-write, and `NO_SUID`,
//!   `NO_DEV`, `NO_EXEC`, and `READ_ONLY` can never be cleared. Host block
//!   devices and unsupported filesystem types are unconditionally refused.
//! - `CLONE_NEWNET` creates a loopback-only network namespace with no external
//!   interface (`eth0`) and no external routing.
//! - `NamespaceRegistry` is strictly scoped to one root container so `setns(2)`
//!   can never cross root container boundaries.
//!
//! # Concurrency contract
//!
//! - Namespace identity (`id`, `user_ns`, `is_root`) is immutable after
//!   creation and read lock-free across processors.
//! - [`NamespaceRegistry`] and [`UtsNamespace`] synchronize through short
//!   synchronous `spin::Mutex` locks never held across an `.await`.
//! - Mount mutations inside [`MountNamespace`] take a short write lock on
//!   [`ContainerFilesystem`]'s mount vector without holding any lock across
//!   async VFS I/O.

#![cfg_attr(not(test), forbid(unsafe_code))]

extern crate alloc;

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc as StdArc, Weak as StdWeak};
use alloc::vec::Vec;
use core::num::NonZeroU32;
use core::sync::atomic::{AtomicU64, Ordering};

use helios_hal::fs::{DeviceId, FileSystem, FileSystemRights, FsError, FsPath, NodeKind};
use helios_linux::syscall::{
    CAP_SYS_ADMIN, Credentials, FsOpError, IpAddr, MNT_DETACH, MS_BIND, MS_NODEV, MS_NOEXEC,
    MS_NOSUID, MS_PRIVATE, MS_PROPAGATION_MASK, MS_RDONLY, MS_REC, MS_REMOUNT, MS_SHARED, MS_SLAVE,
    MS_UNBINDABLE, PidNamespace, SetnsOutcome, UMOUNT_NOFOLLOW, UserNamespace, UtsField,
};
use helios_unix::NamespaceKind;
use triomphe::Arc as TriompheArc;

use crate::DirectoryAuthorityRights;
use crate::linux_container::{
    ContainerFilesystem, ContainerMount, SysvShmRegistry, build_proc_mount_entries,
};
use crate::vfs::{
    ContainerNetSnapshot, HeldPath, MemoryFs, MountFlags, MountGrant, MountSharing, ProcFs,
    ProcNsIds, ProcRegistry, SharedUts, Storage, within_directory,
};

const EPERM: u64 = 1;
const ESRCH: u64 = 3;
const EINVAL: u64 = 22;

const CLONE_NEWNS: u64 = NamespaceKind::CLONE_NEWNS;
const CLONE_NEWUTS: u64 = NamespaceKind::CLONE_NEWUTS;
const CLONE_NEWIPC: u64 = NamespaceKind::CLONE_NEWIPC;
const CLONE_NEWUSER: u64 = NamespaceKind::CLONE_NEWUSER;
const CLONE_NEWPID: u64 = NamespaceKind::CLONE_NEWPID;
const CLONE_NEWNET: u64 = NamespaceKind::CLONE_NEWNET;

static NEXT_MNT_NS_ID: AtomicU64 = AtomicU64::new(0xF200_0001);
static NEXT_NET_NS_ID: AtomicU64 = AtomicU64::new(0xF300_0001);
static NEXT_IPC_NS_ID: AtomicU64 = AtomicU64::new(0xF400_0001);
static NEXT_UTS_NS_ID: AtomicU64 = AtomicU64::new(0xF500_0001);
static NEXT_DYNAMIC_DEV_ID: AtomicU64 = AtomicU64::new(0x8000_0001);

fn allocate_virtual_device() -> DeviceId {
    DeviceId::new(NEXT_DYNAMIC_DEV_ID.fetch_add(1, Ordering::Relaxed))
}

/// Mount propagation mode (`MS_PRIVATE`, `MS_SLAVE`, `MS_SHARED`,
/// `MS_UNBINDABLE`, `fs/pnode.c`, Linux v6.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum MountPropagation {
    #[default]
    Private,
    Shared,
    Slave,
    Unbindable,
}

/// Derived Linux mount namespace (`CLONE_NEWNS`, `fs/namespace.c`).
pub struct MountNamespace<S: Storage> {
    id: u64,
    user_ns: UserNamespace,
    filesystem: TriompheArc<ContainerFilesystem<S>>,
}

impl<S: Storage> Clone for MountNamespace<S> {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            user_ns: self.user_ns.clone(),
            filesystem: self.filesystem.clone(),
        }
    }
}

impl<S: Storage> MountNamespace<S> {
    pub(crate) fn new_root(
        user_ns: UserNamespace,
        filesystem: TriompheArc<ContainerFilesystem<S>>,
    ) -> Self {
        Self {
            id: NEXT_MNT_NS_ID.fetch_add(1, Ordering::Relaxed),
            user_ns,
            filesystem,
        }
    }

    pub const fn id(&self) -> u64 {
        self.id
    }

    pub fn user_ns(&self) -> &UserNamespace {
        &self.user_ns
    }

    pub fn filesystem(&self) -> &TriompheArc<ContainerFilesystem<S>> {
        &self.filesystem
    }

    /// Clones this mount namespace into an independent child mount table
    /// (`fs/namespace.c` `copy_mnt_ns`).
    ///
    /// When `lock_existing_flags` is true (child crosses into a less-privileged
    /// user namespace), every existing mount's restrictive flags (`READ_ONLY`,
    /// `NO_SUID`, `NO_DEV`, `NO_EXEC`) are permanently locked so the child
    /// cannot clear them via `MS_REMOUNT`.
    pub fn clone_for_child(&self, new_user_ns: UserNamespace, lock_existing_flags: bool) -> Self {
        let derived_fs = self.filesystem.clone_for_mount_ns(lock_existing_flags);
        Self {
            id: NEXT_MNT_NS_ID.fetch_add(1, Ordering::Relaxed),
            user_ns: new_user_ns,
            filesystem: TriompheArc::new(derived_fs),
        }
    }

    /// Executes `mount(2)` inside this mount namespace (`fs/namespace.c`
    /// `do_mount`, Linux v6.12).
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors Linux mount(source, target, fstype, flags, data) with explicit cwd, credentials, user_ns, and pid_ns ProcRegistry"
    )]
    pub async fn mount(
        &self,
        source: Option<&str>,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
        cwd: &str,
        creds: &Credentials,
        caller_user_ns: &UserNamespace,
        pid_ns_proc_registry: &ProcRegistry,
    ) -> Result<(), FsOpError> {
        if !caller_user_ns.ns_capable(creds, &self.user_ns, CAP_SYS_ADMIN) {
            return Err(FsOpError::PermissionDenied);
        }

        // 1. Mount propagation change (`MS_SHARED`/`MS_PRIVATE`/`MS_SLAVE`/`MS_UNBINDABLE`).
        let prop_bits = flags & MS_PROPAGATION_MASK;
        if prop_bits != 0 && (flags & (MS_REMOUNT | MS_BIND)) == 0 {
            let propagation = match prop_bits {
                MS_PRIVATE => MountPropagation::Private,
                MS_SHARED => MountPropagation::Shared,
                MS_SLAVE => MountPropagation::Slave,
                MS_UNBINDABLE => MountPropagation::Unbindable,
                _ => return Err(FsError::Invalid.into()),
            };
            let (resolved, _) = self
                .filesystem
                .walk_path_for(cwd, target, true, creds)
                .await?;
            let target_path = resolved.container_path().to_owned();
            let recursive = (flags & MS_REC) != 0;
            self.filesystem
                .set_mount_propagation(&target_path, propagation, recursive)?;
            return Ok(());
        }

        // 2. Remount (`MS_REMOUNT`, optionally with `MS_BIND`): strict monotonic
        //    right attenuation only — NEVER widens RO -> RW or clears
        //    `NO_SUID` / `NO_DEV` / `NO_EXEC`.
        if (flags & MS_REMOUNT) != 0 {
            let (resolved, _) = self
                .filesystem
                .walk_path_for(cwd, target, true, creds)
                .await?;
            let target_path = resolved.container_path().to_owned();
            let requested = mount_flags_from_linux(flags);
            self.filesystem.remount_monotonic(&target_path, requested)?;
            return Ok(());
        }

        // 3. Bind mount (`MS_BIND`, optionally with `MS_REC`).
        if (flags & MS_BIND) != 0 {
            let src_path = source.ok_or(FsError::Invalid)?;
            if src_path.is_empty() {
                return Err(FsError::NoEntry.into());
            }
            let (src_resolved, _) = self
                .filesystem
                .walk_path_for(cwd, src_path, true, creds)
                .await?;
            let src_meta = src_resolved.fs().stat(src_resolved.fs_path()).await?;

            let (dst_resolved, _) = self
                .filesystem
                .walk_path_for(cwd, target, true, creds)
                .await?;
            let dst_meta = dst_resolved.fs().stat(dst_resolved.fs_path()).await?;

            if (src_meta.kind == NodeKind::Directory) != (dst_meta.kind == NodeKind::Directory) {
                return Err(if dst_meta.kind == NodeKind::Directory {
                    FsError::IsDirectory.into()
                } else {
                    FsError::NotDirectory.into()
                });
            }

            let extra_flags = mount_flags_from_linux(flags);
            let recursive = (flags & MS_REC) != 0;
            self.filesystem.bind_mount(
                &src_resolved,
                dst_resolved.container_path(),
                extra_flags,
                recursive,
            )?;
            return Ok(());
        }

        // 4. New virtual filesystem mount: ONLY `tmpfs` (user-memory backed)
        //    and `proc` (scoped to caller's current PID namespace) are allowed.
        //    Host block devices and unknown filesystems are unconditionally
        //    refused.
        let fstype = fstype.ok_or(FsError::Invalid)?;
        let (dst_resolved, _) = self
            .filesystem
            .walk_path_for(cwd, target, true, creds)
            .await?;
        let dst_meta = dst_resolved.fs().stat(dst_resolved.fs_path()).await?;
        if dst_meta.kind != NodeKind::Directory {
            return Err(FsError::NotDirectory.into());
        }
        let target_path = dst_resolved.container_path().to_owned();

        let mut extra_flags = mount_flags_from_linux(flags);
        let in_child_userns = !self.user_ns.is_root();
        if in_child_userns {
            // Linux forces `MNT_NODEV` on filesystems mounted inside an
            // unprivileged user namespace (`fs/namespace.c` `do_new_mount`).
            extra_flags |= MountFlags::NO_DEV;
        }

        match fstype {
            "tmpfs" => {
                let mem = MemoryFs::with_budget(
                    allocate_virtual_device(),
                    self.filesystem.memory_storage().clone(),
                );
                let root_mode = parse_tmpfs_mode(data).unwrap_or(0o1777);
                let _ = mem.set_permissions(FsPath::ROOT, root_mode, 0);
                let mut fs_rights = FileSystemRights::READ;
                let mut auth_rights = DirectoryAuthorityRights::READ;
                if !extra_flags.contains(MountFlags::READ_ONLY) {
                    fs_rights |= FileSystemRights::WRITE;
                    auth_rights |= DirectoryAuthorityRights::WRITE
                        | DirectoryAuthorityRights::MUTATE_DIRECTORY;
                }
                if !extra_flags.contains(MountFlags::NO_EXEC) {
                    auth_rights |= DirectoryAuthorityRights::EXECUTE;
                }
                let grant = MountGrant {
                    rights: fs_rights,
                    sharing: MountSharing::Private,
                };
                let mount = ContainerMount::new_virtual(
                    target_path,
                    HeldPath::from_memory(mem, grant),
                    grant,
                    auth_rights,
                    extra_flags,
                    if in_child_userns {
                        MountFlags::NO_DEV
                    } else {
                        MountFlags::empty()
                    },
                    Some("tmpfs"),
                );
                self.filesystem.push_mount(mount)?;
                Ok(())
            }
            "proc" => {
                let proc_fs = ProcFs::new(allocate_virtual_device(), pid_ns_proc_registry.clone());
                let mut fs_rights = FileSystemRights::READ;
                let mut auth_rights = DirectoryAuthorityRights::READ;
                if !extra_flags.contains(MountFlags::READ_ONLY) {
                    fs_rights |= FileSystemRights::WRITE;
                    auth_rights |= DirectoryAuthorityRights::WRITE;
                }
                let grant = MountGrant {
                    rights: fs_rights,
                    sharing: MountSharing::Private,
                };
                let mount = ContainerMount::new_virtual(
                    target_path,
                    HeldPath::from_proc(proc_fs, grant),
                    grant,
                    auth_rights,
                    extra_flags | MountFlags::NO_DEV | MountFlags::NO_SUID,
                    MountFlags::NO_DEV | MountFlags::NO_SUID,
                    Some("proc"),
                );
                self.filesystem.push_mount(mount)?;
                Ok(())
            }
            _ => {
                // Unconditionally refuse host block devices (`ext4`, `btrfs`,
                // `xfs`, etc.) and unsupported filesystem types.
                if in_child_userns {
                    Err(FsOpError::PermissionDenied)
                } else {
                    Err(FsError::NoDevice.into())
                }
            }
        }
    }

    /// Executes `umount2(2)` inside this mount namespace (`fs/namespace.c`
    /// `ksys_umount`, Linux v6.12).
    pub async fn umount2(
        &self,
        target: &str,
        flags: u64,
        cwd: &str,
        creds: &Credentials,
        caller_user_ns: &UserNamespace,
    ) -> Result<(), FsOpError> {
        if !caller_user_ns.ns_capable(creds, &self.user_ns, CAP_SYS_ADMIN) {
            return Err(FsOpError::PermissionDenied);
        }
        let follow = (flags & UMOUNT_NOFOLLOW) == 0;
        let (resolved, _) = self
            .filesystem
            .walk_path_for(cwd, target, follow, creds)
            .await?;
        let target_path = resolved.container_path().to_owned();
        let detach = (flags & MNT_DETACH) != 0;
        self.filesystem.unmount_target(&target_path, detach)
    }

    /// Executes `pivot_root(new_root, put_old)` inside this mount namespace
    /// (`fs/namespace.c` `SYSCALL_DEFINE2(pivot_root)`, Linux v6.12).
    ///
    /// Supports both classic `pivot_root(new_root, put_old)` (where `put_old`
    /// lies underneath `new_root`) and the modern Chromium/runc
    /// `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)` idiom.
    pub async fn pivot_root(
        &self,
        new_root: &str,
        put_old: &str,
        cwd: &str,
        creds: &Credentials,
        caller_user_ns: &UserNamespace,
    ) -> Result<(), FsOpError> {
        if !caller_user_ns.ns_capable(creds, &self.user_ns, CAP_SYS_ADMIN) {
            return Err(FsOpError::PermissionDenied);
        }
        let (new_res, _) = self
            .filesystem
            .walk_path_for(cwd, new_root, true, creds)
            .await?;
        let new_meta = new_res.fs().stat(new_res.fs_path()).await?;
        if new_meta.kind != NodeKind::Directory {
            return Err(FsError::NotDirectory.into());
        }
        let new_path = new_res.container_path().to_owned();

        let (old_res, _) = self
            .filesystem
            .walk_path_for(cwd, put_old, true, creds)
            .await?;
        let old_meta = old_res.fs().stat(old_res.fs_path()).await?;
        if old_meta.kind != NodeKind::Directory {
            return Err(FsError::NotDirectory.into());
        }
        let old_path = old_res.container_path().to_owned();

        if new_path == "/" {
            return Err(FsError::Busy.into());
        }
        if !within_directory(&new_path, &old_path) {
            return Err(FsError::Invalid.into());
        }

        self.filesystem.pivot_root_mounts(&new_path, &old_path)
    }
}

fn mount_flags_from_linux(flags: u64) -> MountFlags {
    let mut out = MountFlags::empty();
    if (flags & MS_RDONLY) != 0 {
        out |= MountFlags::READ_ONLY;
    }
    if (flags & MS_NOSUID) != 0 {
        out |= MountFlags::NO_SUID;
    }
    if (flags & MS_NODEV) != 0 {
        out |= MountFlags::NO_DEV;
    }
    if (flags & MS_NOEXEC) != 0 {
        out |= MountFlags::NO_EXEC;
    }
    out
}

fn parse_tmpfs_mode(data: Option<&str>) -> Option<u32> {
    let opts = data?;
    for part in opts.split(',') {
        if let Some(val) = part.trim().strip_prefix("mode=") {
            let trimmed = val.trim_start_matches("0o");
            if let Ok(mode) = u32::from_str_radix(trimmed, 8) {
                return Some(mode & 0o7777);
            }
        }
    }
    None
}

/// Isolated network namespace (`CLONE_NEWNET`, `net/core/net_namespace.c`).
///
/// Root container network namespace (`is_root == true`) shares the root
/// container's `ProcessAuthority` network access. Any child network namespace
/// (`is_root == false`) is strictly loopback-only (`lo` / `127.0.0.0/8` / `::1`)
/// with no external `eth0` interface or external routing.
#[derive(Clone, Debug)]
pub struct NetNamespace {
    id: u64,
    user_ns: UserNamespace,
    is_root: bool,
}

impl NetNamespace {
    pub fn new_root(user_ns: UserNamespace) -> Self {
        Self {
            id: NEXT_NET_NS_ID.fetch_add(1, Ordering::Relaxed),
            user_ns,
            is_root: true,
        }
    }

    pub fn create_child(user_ns: UserNamespace) -> Self {
        Self {
            id: NEXT_NET_NS_ID.fetch_add(1, Ordering::Relaxed),
            user_ns,
            is_root: false,
        }
    }

    pub const fn id(&self) -> u64 {
        self.id
    }

    pub fn user_ns(&self) -> &UserNamespace {
        &self.user_ns
    }

    pub const fn is_root(&self) -> bool {
        self.is_root
    }

    /// True if `ip` is a loopback address (`127.0.0.0/8` or `::1`).
    pub const fn is_loopback_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(octets) => octets[0] == 127,
            IpAddr::V6(octets) => {
                octets[0] == 0
                    && octets[1] == 0
                    && octets[2] == 0
                    && octets[3] == 0
                    && octets[4] == 0
                    && octets[5] == 0
                    && octets[6] == 0
                    && octets[7] == 0
                    && octets[8] == 0
                    && octets[9] == 0
                    && octets[10] == 0
                    && octets[11] == 0
                    && octets[12] == 0
                    && octets[13] == 0
                    && octets[14] == 0
                    && octets[15] == 1
            }
        }
    }

    /// True if `ip` is the unspecified wildcard address (`0.0.0.0` or `::`).
    pub const fn is_unspecified_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(octets) => {
                octets[0] == 0 && octets[1] == 0 && octets[2] == 0 && octets[3] == 0
            }
            IpAddr::V6(octets) => {
                octets[0] == 0
                    && octets[1] == 0
                    && octets[2] == 0
                    && octets[3] == 0
                    && octets[4] == 0
                    && octets[5] == 0
                    && octets[6] == 0
                    && octets[7] == 0
                    && octets[8] == 0
                    && octets[9] == 0
                    && octets[10] == 0
                    && octets[11] == 0
                    && octets[12] == 0
                    && octets[13] == 0
                    && octets[14] == 0
                    && octets[15] == 0
            }
        }
    }

    /// Whether outbound connections/datagrams to `remote` are permitted in this
    /// network namespace. Child `CLONE_NEWNET` namespaces allow loopback only.
    pub const fn allows_remote_ip(&self, remote: IpAddr) -> bool {
        self.is_root || Self::is_loopback_ip(remote)
    }

    /// Whether binding a socket to `local` is permitted in this network
    /// namespace. Child `CLONE_NEWNET` namespaces allow loopback or wildcard.
    pub const fn allows_bind_ip(&self, local: IpAddr) -> bool {
        self.is_root || Self::is_loopback_ip(local) || Self::is_unspecified_ip(local)
    }

    /// Loopback-only `/proc/net/*` snapshot for isolated child network
    /// namespaces (only `lo`, no external NIC, no routes, no parent sockets).
    pub fn loopback_only_snapshot() -> ContainerNetSnapshot {
        ContainerNetSnapshot::default()
    }
}

/// Isolated IPC namespace (`CLONE_NEWIPC`, `ipc/namespace.c`) owning a fresh
/// [`SysvShmRegistry`].
#[derive(Clone)]
pub struct IpcNamespace {
    id: u64,
    user_ns: UserNamespace,
    sysv_shm: SysvShmRegistry,
}

impl IpcNamespace {
    pub fn new_root(user_ns: UserNamespace, sysv_shm: SysvShmRegistry) -> Self {
        Self {
            id: NEXT_IPC_NS_ID.fetch_add(1, Ordering::Relaxed),
            user_ns,
            sysv_shm,
        }
    }

    pub fn create_child(user_ns: UserNamespace, proc_registry: ProcRegistry) -> Self {
        Self {
            id: NEXT_IPC_NS_ID.fetch_add(1, Ordering::Relaxed),
            user_ns,
            sysv_shm: SysvShmRegistry::new(proc_registry),
        }
    }

    pub const fn id(&self) -> u64 {
        self.id
    }

    pub fn user_ns(&self) -> &UserNamespace {
        &self.user_ns
    }

    pub fn sysv_shm(&self) -> &SysvShmRegistry {
        &self.sysv_shm
    }
}

/// Isolated UTS namespace (`CLONE_NEWUTS`, `kernel/utsname.c`) owning a
/// copy-on-clone [`SharedUts`].
#[derive(Clone)]
pub struct UtsNamespace {
    id: u64,
    user_ns: UserNamespace,
    state: TriompheArc<spin::Mutex<SharedUts>>,
}

impl UtsNamespace {
    pub fn new_root(user_ns: UserNamespace, state: TriompheArc<spin::Mutex<SharedUts>>) -> Self {
        Self {
            id: NEXT_UTS_NS_ID.fetch_add(1, Ordering::Relaxed),
            user_ns,
            state,
        }
    }

    /// Clones the current hostname and domain name into an isolated child UTS
    /// namespace (`kernel/utsname.c` `clone_uts_ns`).
    pub fn create_child(&self, user_ns: UserNamespace) -> Self {
        let snapshot = self.state.lock().clone();
        Self {
            id: NEXT_UTS_NS_ID.fetch_add(1, Ordering::Relaxed),
            user_ns,
            state: TriompheArc::new(spin::Mutex::new(snapshot)),
        }
    }

    pub const fn id(&self) -> u64 {
        self.id
    }

    pub fn user_ns(&self) -> &UserNamespace {
        &self.user_ns
    }

    pub fn state_handle(&self) -> &TriompheArc<spin::Mutex<SharedUts>> {
        &self.state
    }

    pub fn hostname(&self) -> UtsField {
        self.state.lock().hostname
    }

    pub fn domainname(&self) -> UtsField {
        self.state.lock().domainname
    }

    pub fn set_hostname(&self, name: UtsField) {
        self.state.lock().hostname = name;
    }

    pub fn set_domainname(&self, name: UtsField) {
        self.state.lock().domainname = name;
    }
}

struct NamespaceRegistryInner<S: Storage> {
    users: BTreeMap<u64, UserNamespace>,
    pids: BTreeMap<u64, (PidNamespace, ProcRegistry)>,
    mounts: Vec<(u64, MountNamespace<S>)>,
    nets: BTreeMap<u64, NetNamespace>,
    ipcs: BTreeMap<u64, IpcNamespace>,
    utss: BTreeMap<u64, UtsNamespace>,
    /// Live process namespace ID snapshots indexed by `(pid_ns_id, pid)` for
    /// `setns(pidfd, nstype)`. Storing `ProcNsIds` instead of `MountNamespace<S>`
    /// keeps the process table non-generic and shallow for `Send` auto-traits.
    process_sets: BTreeMap<(u64, u32), StdWeak<spin::Mutex<ProcNsIds>>>,
}

/// Container-scoped registry of live namespaces for `setns(2)` and per-PID-ns
/// `ProcRegistry` lookup.
///
/// Strictly scoped to one root [`crate::LinuxContainer`] so `setns(2)` can
/// never resolve a namespace belonging to another root container.
pub struct NamespaceRegistry<S: Storage> {
    inner: TriompheArc<spin::Mutex<NamespaceRegistryInner<S>>>,
}

impl<S: Storage> Clone for NamespaceRegistry<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<S: Storage> NamespaceRegistry<S> {
    fn new() -> Self {
        Self {
            inner: TriompheArc::new(spin::Mutex::new(NamespaceRegistryInner {
                users: BTreeMap::new(),
                pids: BTreeMap::new(),
                mounts: Vec::new(),
                nets: BTreeMap::new(),
                ipcs: BTreeMap::new(),
                utss: BTreeMap::new(),
                process_sets: BTreeMap::new(),
            })),
        }
    }

    pub fn register_user(&self, ns: &UserNamespace) {
        self.inner.lock().users.insert(ns.id(), ns.clone());
    }

    pub fn register_pid(&self, ns: &PidNamespace, proc_registry: ProcRegistry) {
        proc_registry.set_pid_ns_id(ns.id());
        self.inner
            .lock()
            .pids
            .insert(ns.id(), (ns.clone(), proc_registry));
    }

    pub fn get_or_create_proc_registry(
        &self,
        ns: &PidNamespace,
        uts: &TriompheArc<spin::Mutex<SharedUts>>,
        mounts: Vec<crate::ProcMountEntry>,
    ) -> ProcRegistry {
        let mut guard = self.inner.lock();
        if let Some((_, existing)) = guard.pids.get(&ns.id()) {
            return existing.clone();
        }
        let reg = ProcRegistry::with_pid_ns_id(ns.id(), uts.clone(), 1);
        reg.set_mounts(mounts);
        guard.pids.insert(ns.id(), (ns.clone(), reg.clone()));
        reg
    }

    pub fn proc_registry_for_pid_ns(&self, pid_ns_id: u64) -> Option<ProcRegistry> {
        self.inner
            .lock()
            .pids
            .get(&pid_ns_id)
            .map(|(_, reg)| reg.clone())
    }

    pub fn register_mount(&self, ns: &MountNamespace<S>) {
        let mut guard = self.inner.lock();
        if let Some((_, slot)) = guard.mounts.iter_mut().find(|(id, _)| *id == ns.id()) {
            *slot = ns.clone();
        } else {
            guard.mounts.push((ns.id(), ns.clone()));
        }
    }

    pub fn register_net(&self, ns: &NetNamespace) {
        self.inner.lock().nets.insert(ns.id(), ns.clone());
    }

    pub fn register_ipc(&self, ns: &IpcNamespace) {
        self.inner.lock().ipcs.insert(ns.id(), ns.clone());
    }

    pub fn register_uts(&self, ns: &UtsNamespace) {
        self.inner.lock().utss.insert(ns.id(), ns.clone());
    }

    pub fn register_process_set(
        &self,
        pid_chain: &[(PidNamespace, NonZeroU32)],
        set: &LinuxNamespaceSet<S>,
    ) {
        let weak = StdArc::downgrade(&set.ids);
        let mut guard = self.inner.lock();
        for (ns, pid) in pid_chain {
            guard
                .process_sets
                .insert((ns.id(), pid.get()), weak.clone());
        }
    }

    pub fn unregister_process_set(&self, pid_chain: &[(PidNamespace, NonZeroU32)]) {
        let mut guard = self.inner.lock();
        for (ns, pid) in pid_chain {
            guard.process_sets.remove(&(ns.id(), pid.get()));
        }
    }

    fn lookup_user(&self, id: u64) -> Option<UserNamespace> {
        self.inner.lock().users.get(&id).cloned()
    }

    fn lookup_pid(&self, id: u64) -> Option<PidNamespace> {
        self.inner.lock().pids.get(&id).map(|(ns, _)| ns.clone())
    }

    fn lookup_mount(&self, id: u64) -> Option<MountNamespace<S>> {
        self.inner
            .lock()
            .mounts
            .iter()
            .find(|(entry_id, _)| *entry_id == id)
            .map(|(_, ns)| ns.clone())
    }

    fn lookup_net(&self, id: u64) -> Option<NetNamespace> {
        self.inner.lock().nets.get(&id).cloned()
    }

    fn lookup_ipc(&self, id: u64) -> Option<IpcNamespace> {
        self.inner.lock().ipcs.get(&id).cloned()
    }

    fn lookup_uts(&self, id: u64) -> Option<UtsNamespace> {
        self.inner.lock().utss.get(&id).cloned()
    }

    fn lookup_process_ids(&self, pid_ns_id: u64, pid: u32) -> Option<ProcNsIds> {
        let arc = self
            .inner
            .lock()
            .process_sets
            .get(&(pid_ns_id, pid))
            .and_then(StdWeak::upgrade)?;
        let ids = *arc.lock();
        Some(ids)
    }
}

/// Non-recursive snapshot of the namespaces attached to a single Linux process
/// (`struct nsproxy` + `cred->user_ns`).
pub struct ProcessNamespaces<S: Storage> {
    pub user: UserNamespace,
    pub pid: PidNamespace,
    pub pid_for_children: PidNamespace,
    pub mnt: MountNamespace<S>,
    pub net: NetNamespace,
    pub ipc: IpcNamespace,
    pub uts: UtsNamespace,
}

impl<S: Storage> ProcessNamespaces<S> {
    fn proc_ns_ids(&self) -> ProcNsIds {
        ProcNsIds {
            user: self.user.id(),
            pid: self.pid.id(),
            pid_for_children: self.pid_for_children.id(),
            mnt: self.mnt.id(),
            net: self.net.id(),
            ipc: self.ipc.id(),
            uts: self.uts.id(),
        }
    }
}

impl<S: Storage> Clone for ProcessNamespaces<S> {
    fn clone(&self) -> Self {
        Self {
            user: self.user.clone(),
            pid: self.pid.clone(),
            pid_for_children: self.pid_for_children.clone(),
            mnt: self.mnt.clone(),
            net: self.net.clone(),
            ipc: self.ipc.clone(),
            uts: self.uts.clone(),
        }
    }
}

/// Active namespace set (`struct nsproxy` + `cred->user_ns`) of one Linux
/// process inside a root [`crate::LinuxContainer`].
///
/// Cloning a [`LinuxNamespaceSet`] shares the same live process handle (for
/// `execve` / multi-thread sharing); use [`Self::derive_for_clone`] to create
/// an independent namespace set for a child process.
pub struct LinuxNamespaceSet<S: Storage> {
    state: StdArc<spin::Mutex<ProcessNamespaces<S>>>,
    ids: StdArc<spin::Mutex<ProcNsIds>>,
    registry: NamespaceRegistry<S>,
}

impl<S: Storage> Clone for LinuxNamespaceSet<S> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            ids: self.ids.clone(),
            registry: self.registry.clone(),
        }
    }
}

impl<S: Storage> LinuxNamespaceSet<S> {
    fn new(state: ProcessNamespaces<S>, registry: NamespaceRegistry<S>) -> Self {
        let ids = state.proc_ns_ids();
        Self {
            state: StdArc::new(spin::Mutex::new(state)),
            ids: StdArc::new(spin::Mutex::new(ids)),
            registry,
        }
    }

    pub fn registry(&self) -> &NamespaceRegistry<S> {
        &self.registry
    }

    pub fn user(&self) -> UserNamespace {
        self.state.lock().user.clone()
    }

    pub fn pid(&self) -> PidNamespace {
        self.state.lock().pid.clone()
    }

    pub fn pid_for_children(&self) -> PidNamespace {
        self.state.lock().pid_for_children.clone()
    }

    pub fn mnt(&self) -> MountNamespace<S> {
        self.state.lock().mnt.clone()
    }

    pub fn net(&self) -> NetNamespace {
        self.state.lock().net.clone()
    }

    pub fn ipc(&self) -> IpcNamespace {
        self.state.lock().ipc.clone()
    }

    pub fn uts(&self) -> UtsNamespace {
        self.state.lock().uts.clone()
    }

    /// Snapshot of all namespace inode IDs for `/proc/<pid>/ns/*`.
    pub fn proc_ns_ids(&self) -> ProcNsIds {
        let s = self.state.lock();
        ProcNsIds {
            user: s.user.id(),
            pid: s.pid.id(),
            pid_for_children: s.pid_for_children.id(),
            mnt: s.mnt.id(),
            net: s.net.id(),
            ipc: s.ipc.id(),
            uts: s.uts.id(),
        }
    }

    /// Returns the `ProcRegistry` bound to this process's current PID namespace.
    pub fn current_proc_registry(&self) -> ProcRegistry {
        let (pid, uts, mnt) = {
            let s = self.state.lock();
            (s.pid.clone(), s.uts.clone(), s.mnt.clone())
        };
        let mounts = mnt.filesystem().proc_mount_entries();
        self.registry
            .get_or_create_proc_registry(&pid, uts.state_handle(), mounts)
    }

    /// Derives a child process's namespace set for `clone(2)` / `clone3(2)`
    /// (`kernel/nsproxy.c` `copy_namespaces`).
    pub fn derive_for_clone(
        &self,
        clone_ns_flags: u64,
        child_user_ns: UserNamespace,
        child_pid_ns: PidNamespace,
    ) -> Self {
        let parent = self.state.lock().clone();
        let user_changed = child_user_ns.id() != parent.user.id();
        if user_changed {
            self.registry.register_user(&child_user_ns);
        }

        let uts = if clone_ns_flags & CLONE_NEWUTS != 0 {
            let child_uts = parent.uts.create_child(child_user_ns.clone());
            self.registry.register_uts(&child_uts);
            child_uts
        } else {
            parent.uts
        };

        let mnt = if clone_ns_flags & CLONE_NEWNS != 0 {
            let child_mnt = parent.mnt.clone_for_child(
                child_user_ns.clone(),
                user_changed || !child_user_ns.is_root(),
            );
            self.registry.register_mount(&child_mnt);
            child_mnt
        } else {
            parent.mnt
        };

        let proc_reg = self.registry.get_or_create_proc_registry(
            &child_pid_ns,
            uts.state_handle(),
            mnt.filesystem().proc_mount_entries(),
        );

        let net = if clone_ns_flags & CLONE_NEWNET != 0 {
            let child_net = NetNamespace::create_child(child_user_ns.clone());
            self.registry.register_net(&child_net);
            child_net
        } else {
            parent.net
        };

        let ipc = if clone_ns_flags & CLONE_NEWIPC != 0 {
            let child_ipc = IpcNamespace::create_child(child_user_ns.clone(), proc_reg);
            self.registry.register_ipc(&child_ipc);
            child_ipc
        } else {
            parent.ipc
        };

        Self::new(
            ProcessNamespaces {
                user: child_user_ns,
                pid: child_pid_ns.clone(),
                pid_for_children: child_pid_ns,
                mnt,
                net,
                ipc,
                uts,
            },
            self.registry.clone(),
        )
    }

    /// Applies `unshare(2)` namespace transitions atomically after `helios-linux`
    /// has validated flags, permissions, and depth caps.
    pub fn apply_unshare(
        &self,
        flags: u64,
        effective_user_ns: &UserNamespace,
        new_pid_for_children: Option<&PidNamespace>,
    ) -> Result<(), u64> {
        let mut s = self.state.lock();
        let user_changed = (flags & CLONE_NEWUSER) != 0;
        if user_changed {
            s.user = effective_user_ns.clone();
            self.registry.register_user(&s.user);
        }

        if flags & CLONE_NEWUTS != 0 {
            let child_uts = s.uts.create_child(effective_user_ns.clone());
            self.registry.register_uts(&child_uts);
            s.uts = child_uts;
        }

        if flags & CLONE_NEWNS != 0 {
            let child_mnt = s.mnt.clone_for_child(
                effective_user_ns.clone(),
                user_changed || !effective_user_ns.is_root(),
            );
            self.registry.register_mount(&child_mnt);
            s.mnt = child_mnt;
        }

        if let Some(child_pid_ns) = new_pid_for_children {
            let _ = self.registry.get_or_create_proc_registry(
                child_pid_ns,
                s.uts.state_handle(),
                s.mnt.filesystem().proc_mount_entries(),
            );
            s.pid_for_children = child_pid_ns.clone();
        }

        if flags & CLONE_NEWNET != 0 {
            let child_net = NetNamespace::create_child(effective_user_ns.clone());
            self.registry.register_net(&child_net);
            s.net = child_net;
        }

        if flags & CLONE_NEWIPC != 0 {
            let proc_reg = self.registry.get_or_create_proc_registry(
                &s.pid,
                s.uts.state_handle(),
                s.mnt.filesystem().proc_mount_entries(),
            );
            let child_ipc = IpcNamespace::create_child(effective_user_ns.clone(), proc_reg);
            self.registry.register_ipc(&child_ipc);
            s.ipc = child_ipc;
        }

        *self.ids.lock() = s.proc_ns_ids();
        Ok(())
    }

    /// Switches one namespace via an open `NsFd` (`setns(fd, nstype)`).
    pub fn apply_setns_nsfd(
        &self,
        kind: NamespaceKind,
        ns_id: u64,
        caller_creds: &Credentials,
        caller_user_ns: &UserNamespace,
        caller_pid_ns: &PidNamespace,
    ) -> Result<SetnsOutcome, u64> {
        let outcome = match kind {
            NamespaceKind::User => {
                let target = self.registry.lookup_user(ns_id).ok_or(EINVAL)?;
                if target.id() == caller_user_ns.id() {
                    return Err(EINVAL);
                }
                if !caller_user_ns.ns_capable(caller_creds, &target, CAP_SYS_ADMIN) {
                    return Err(EPERM);
                }
                self.state.lock().user = target.clone();
                SetnsOutcome::User(target)
            }
            NamespaceKind::Pid => {
                let target = self.registry.lookup_pid(ns_id).ok_or(EINVAL)?;
                if !caller_user_ns.ns_capable(caller_creds, target.user_ns(), CAP_SYS_ADMIN) {
                    return Err(EPERM);
                }
                if !caller_pid_ns.is_ancestor_or_same(&target) {
                    return Err(EINVAL);
                }
                self.state.lock().pid_for_children = target.clone();
                SetnsOutcome::Pid(target)
            }
            NamespaceKind::Mount => {
                let target = self.registry.lookup_mount(ns_id).ok_or(EINVAL)?;
                if !caller_user_ns.ns_capable(caller_creds, target.user_ns(), CAP_SYS_ADMIN)
                    || !caller_user_ns.ns_capable(caller_creds, caller_user_ns, CAP_SYS_ADMIN)
                {
                    return Err(EPERM);
                }
                self.state.lock().mnt = target;
                SetnsOutcome::Applied
            }
            NamespaceKind::Net => {
                let target = self.registry.lookup_net(ns_id).ok_or(EINVAL)?;
                if !caller_user_ns.ns_capable(caller_creds, target.user_ns(), CAP_SYS_ADMIN) {
                    return Err(EPERM);
                }
                self.state.lock().net = target;
                SetnsOutcome::Applied
            }
            NamespaceKind::Ipc => {
                let target = self.registry.lookup_ipc(ns_id).ok_or(EINVAL)?;
                if !caller_user_ns.ns_capable(caller_creds, target.user_ns(), CAP_SYS_ADMIN) {
                    return Err(EPERM);
                }
                self.state.lock().ipc = target;
                SetnsOutcome::Applied
            }
            NamespaceKind::Uts => {
                let target = self.registry.lookup_uts(ns_id).ok_or(EINVAL)?;
                if !caller_user_ns.ns_capable(caller_creds, target.user_ns(), CAP_SYS_ADMIN) {
                    return Err(EPERM);
                }
                self.state.lock().uts = target;
                SetnsOutcome::Applied
            }
        };
        *self.ids.lock() = self.state.lock().proc_ns_ids();
        Ok(outcome)
    }

    /// Switches one or more namespaces via an open `PidFd`
    /// (`setns(pidfd, nstype)`, Linux v6.12 `kernel/nsproxy.c` `prepare_nsset`).
    pub fn apply_setns_pidfd(
        &self,
        pid_ns_id: u64,
        pid: NonZeroU32,
        nstype: u64,
        caller_creds: &Credentials,
        caller_user_ns: &UserNamespace,
        caller_pid_ns: &PidNamespace,
    ) -> Result<SetnsOutcome, u64> {
        let target_ids = self
            .registry
            .lookup_process_ids(pid_ns_id, pid.get())
            .ok_or(ESRCH)?;

        let mut eff_user_ns = caller_user_ns.clone();
        let mut eff_creds = caller_creds.clone();
        let new_user = if nstype & CLONE_NEWUSER != 0 {
            let target_user = self.registry.lookup_user(target_ids.user).ok_or(ESRCH)?;
            if target_user.id() == caller_user_ns.id() {
                return Err(EINVAL);
            }
            if !caller_user_ns.ns_capable(caller_creds, &target_user, CAP_SYS_ADMIN) {
                return Err(EPERM);
            }
            eff_user_ns = target_user.clone();
            helios_linux::syscall::apply_new_userns_caps(&mut eff_creds, &eff_user_ns);
            Some(target_user)
        } else {
            None
        };

        let new_pid = if nstype & CLONE_NEWPID != 0 {
            let target_pid = self.registry.lookup_pid(target_ids.pid).ok_or(ESRCH)?;
            if !eff_user_ns.ns_capable(&eff_creds, target_pid.user_ns(), CAP_SYS_ADMIN) {
                return Err(EPERM);
            }
            if !caller_pid_ns.is_ancestor_or_same(&target_pid) {
                return Err(EINVAL);
            }
            Some(target_pid)
        } else {
            None
        };

        let new_mnt = if nstype & CLONE_NEWNS != 0 {
            let target_mnt = self.registry.lookup_mount(target_ids.mnt).ok_or(ESRCH)?;
            if !eff_user_ns.ns_capable(&eff_creds, target_mnt.user_ns(), CAP_SYS_ADMIN)
                || !eff_user_ns.ns_capable(&eff_creds, &eff_user_ns, CAP_SYS_ADMIN)
            {
                return Err(EPERM);
            }
            Some(target_mnt)
        } else {
            None
        };

        let new_net = if nstype & CLONE_NEWNET != 0 {
            let target_net = self.registry.lookup_net(target_ids.net).ok_or(ESRCH)?;
            if !eff_user_ns.ns_capable(&eff_creds, target_net.user_ns(), CAP_SYS_ADMIN) {
                return Err(EPERM);
            }
            Some(target_net)
        } else {
            None
        };

        let new_ipc = if nstype & CLONE_NEWIPC != 0 {
            let target_ipc = self.registry.lookup_ipc(target_ids.ipc).ok_or(ESRCH)?;
            if !eff_user_ns.ns_capable(&eff_creds, target_ipc.user_ns(), CAP_SYS_ADMIN) {
                return Err(EPERM);
            }
            Some(target_ipc)
        } else {
            None
        };

        let new_uts = if nstype & CLONE_NEWUTS != 0 {
            let target_uts = self.registry.lookup_uts(target_ids.uts).ok_or(ESRCH)?;
            if !eff_user_ns.ns_capable(&eff_creds, target_uts.user_ns(), CAP_SYS_ADMIN) {
                return Err(EPERM);
            }
            Some(target_uts)
        } else {
            None
        };

        let mut s = self.state.lock();
        if let Some(ref u) = new_user {
            s.user = u.clone();
        }
        if let Some(ref p) = new_pid {
            s.pid_for_children = p.clone();
        }
        if let Some(m) = new_mnt {
            s.mnt = m;
        }
        if let Some(n) = new_net {
            s.net = n;
        }
        if let Some(i) = new_ipc {
            s.ipc = i;
        }
        if let Some(u) = new_uts {
            s.uts = u;
        }
        *self.ids.lock() = s.proc_ns_ids();

        Ok(SetnsOutcome::Multiple {
            user: new_user,
            pid: new_pid,
        })
    }
}

/// Root container namespace bundle owned by [`crate::LinuxContainer`].
pub struct ContainerNamespaceRoot<S: Storage> {
    root_ns: ProcessNamespaces<S>,
    registry: NamespaceRegistry<S>,
}

impl<S: Storage> ContainerNamespaceRoot<S> {
    pub(crate) fn new(
        authority_cap_ceiling: u64,
        filesystem: TriompheArc<ContainerFilesystem<S>>,
        uts: TriompheArc<spin::Mutex<SharedUts>>,
        sysv_shm: SysvShmRegistry,
        proc_registry: ProcRegistry,
    ) -> (Self, PidNamespace) {
        let registry = NamespaceRegistry::new();
        let user = UserNamespace::new_root(authority_cap_ceiling);
        let pid = PidNamespace::new_with_user_ns(user.clone());
        let mnt = MountNamespace::new_root(user.clone(), filesystem);
        let net = NetNamespace::new_root(user.clone());
        let ipc = IpcNamespace::new_root(user.clone(), sysv_shm);
        let uts_ns = UtsNamespace::new_root(user.clone(), uts);

        registry.register_user(&user);
        registry.register_pid(&pid, proc_registry);
        registry.register_mount(&mnt);
        registry.register_net(&net);
        registry.register_ipc(&ipc);
        registry.register_uts(&uts_ns);

        let root_ns = ProcessNamespaces {
            user,
            pid: pid.clone(),
            pid_for_children: pid.clone(),
            mnt,
            net,
            ipc,
            uts: uts_ns,
        };
        (Self { root_ns, registry }, pid)
    }

    pub fn root_set(&self) -> LinuxNamespaceSet<S> {
        LinuxNamespaceSet::new(self.root_ns.clone(), self.registry.clone())
    }

    pub fn root_user_ns(&self) -> &UserNamespace {
        &self.root_ns.user
    }

    pub fn registry(&self) -> &NamespaceRegistry<S> {
        &self.registry
    }
}

/// Helper used by `ContainerFilesystem` when rebuilding `/proc/mounts` after a
/// mount mutation.
pub(crate) fn refresh_proc_mounts<S: Storage>(
    proc_registry: &ProcRegistry,
    mounts: &[TriompheArc<ContainerMount<S>>],
) {
    proc_registry.set_mounts(build_proc_mount_entries(mounts));
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use core::num::NonZeroU64;

    use helios_hal::fs::{FileSystemRights, FsPath, OpenFlags, WritePosition};
    use helios_hal::pmm::PhysFrame;
    use helios_linux::syscall::{
        CAP_NET_ADMIN, CAP_SYS_ADMIN, CAP_SYS_TIME, IPC_CREAT, IPC_EXCL, OpenRequest,
        apply_new_userns_caps,
    };

    use crate::linux_container::{
        ContainerConfig, ContainerId, ContainerMountSharing, ContainerMountSpec,
        ContainerOpenOutcome, LinuxContainer,
    };
    use crate::test_support::UnsupportedStorage;
    use crate::vfs::{
        MountTable, MountedFs, Namespace, ProcCaller, ProcProcessRecord, SharedOwner,
    };
    use crate::{
        BootFs, ClockAuthorityRights, EmbeddedBootDirectory, EmbeddedBootFs,
        NetworkAuthorityRights, ProcessAuthority, StoragePayer,
    };

    const TEST_BOOT_IMAGE: EmbeddedBootFs = EmbeddedBootFs::new(
        &[
            EmbeddedBootDirectory::new("ctr_root", 0),
            EmbeddedBootDirectory::new("ctr_ro", 0),
        ],
        &[],
    );
    const BOOT_DEVICE: DeviceId = DeviceId::new(1);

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

    fn build_test_container(
        id: u64,
        authority: ProcessAuthority,
    ) -> LinuxContainer<UnsupportedStorage> {
        let host_ns = Namespace::new(MountTable::new(
            BootFs::new(TEST_BOOT_IMAGE, BOOT_DEVICE),
            4,
        ));
        LinuxContainer::ephemeral(
            ContainerId::new(NonZeroU64::new(id).unwrap()),
            authority,
            &host_ns,
        )
    }

    async fn create_file_with_bytes(fs: &MemoryFs, path: &str, data: &[u8]) {
        let payer = StoragePayer::for_test();
        let path = FsPath::new(path).unwrap();
        let _ = fs.open(path, OpenFlags::CREATE, 0, &payer).await.unwrap();
        let _ = crate::vfs::write_bytes(fs, path, WritePosition::At(0), data, 0)
            .await
            .unwrap();
    }

    fn mount_test_memory(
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
        .expect("mount test memory fs");
        fs
    }

    fn open_request_rw_create() -> OpenRequest {
        OpenRequest {
            read: true,
            write: true,
            create: true,
            exclusive: false,
            truncate: false,
            directory: false,
            nofollow: false,
            path_only: false,
            append: false,
            nonblock: false,
            noctty: false,
            sync: false,
            dsync: false,
            mode: 0o644,
            umask: 0,
        }
    }

    fn open_request_ro() -> OpenRequest {
        OpenRequest {
            read: true,
            write: false,
            create: false,
            exclusive: false,
            truncate: false,
            directory: false,
            nofollow: false,
            path_only: false,
            append: false,
            nonblock: false,
            noctty: false,
            sync: false,
            dsync: false,
            mode: 0,
            umask: 0,
        }
    }

    fn build_ro_and_rw_container(id: u64) -> LinuxContainer<UnsupportedStorage> {
        let host_ns = Namespace::new(MountTable::new(
            BootFs::new(TEST_BOOT_IMAGE, BOOT_DEVICE),
            8,
        ));
        let rw = FileSystemRights::READ | FileSystemRights::WRITE;
        let root_mem = mount_test_memory(&host_ns, "/ctr_root", rw, MountSharing::Private);
        let ro_mem = mount_test_memory(&host_ns, "/ctr_ro", rw, MountSharing::Shared);
        let payer = StoragePayer::for_test();
        block_on(async {
            for dir in [
                "ro",
                "newroot",
                "newroot/old",
                "newroot/proc",
                "binddst",
                "mnt_tmp",
            ] {
                root_mem
                    .create_directory(FsPath::new(dir).unwrap(), 0, &payer)
                    .await
                    .unwrap();
            }
            create_file_with_bytes(&root_mem, "host_marker", b"root-marker").await;
            create_file_with_bytes(&root_mem, "newroot/child_marker", b"newroot-marker").await;
            create_file_with_bytes(&ro_mem, "secret", b"immutable").await;
        });
        let rw_rights = DirectoryAuthorityRights::READ
            | DirectoryAuthorityRights::WRITE
            | DirectoryAuthorityRights::MUTATE_DIRECTORY
            | DirectoryAuthorityRights::EXECUTE;
        let ro_rights = DirectoryAuthorityRights::READ;
        block_on(LinuxContainer::create(
            ContainerId::new(NonZeroU64::new(id).unwrap()),
            &ProcessAuthority::root(),
            &host_ns,
            ProcessAuthority::empty(),
            ContainerConfig {
                root: ContainerMountSpec {
                    source_path: String::from("/ctr_root"),
                    target_path: String::from("/"),
                    rights: rw_rights,
                    sharing: ContainerMountSharing::Private,
                },
                mounts: vec![ContainerMountSpec {
                    source_path: String::from("/ctr_ro"),
                    target_path: String::from("/ro"),
                    rights: ro_rights,
                    sharing: ContainerMountSharing::Shared,
                }],
                shared_owner: SharedOwner { uid: 0, gid: 0 },
                credentials: Credentials::root(),
                hostname: UtsField::from_bytes(b"test-container").unwrap(),
                domainname: UtsField::UNSET,
                socket_bridges: Vec::new(),
            },
        ))
        .expect("create test container")
    }

    #[test]
    fn security_proof_nested_userns_uid0_respects_root_process_authority_ceiling() {
        // Container A: empty ProcessAuthority (no wall-clock, no net-admin).
        let container_restricted = build_ro_and_rw_container(901);
        let root_user_restricted = container_restricted.namespaces_root().root_user_ns();
        assert_eq!(
            root_user_restricted.authority_cap_ceiling() & (1u64 << CAP_SYS_TIME),
            0,
            "empty ProcessAuthority must NOT grant CAP_SYS_TIME in ceiling"
        );
        assert_eq!(
            root_user_restricted.authority_cap_ceiling() & (1u64 << CAP_NET_ADMIN),
            0,
            "empty ProcessAuthority must NOT grant CAP_NET_ADMIN in ceiling"
        );

        // Container B: explicitly granted wall-clock + net-admin in ProcessAuthority.
        let mut elevated_auth = ProcessAuthority::empty();
        elevated_auth.grant_clock_rights(ClockAuthorityRights::SET_WALL_CLOCK);
        elevated_auth.grant_network_rights(NetworkAuthorityRights::ADMIN);
        let container_elevated = build_test_container(902, elevated_auth);
        let root_user_elevated = container_elevated.namespaces_root().root_user_ns();
        assert_ne!(
            root_user_elevated.authority_cap_ceiling() & (1u64 << CAP_SYS_TIME),
            0
        );
        assert_ne!(
            root_user_elevated.authority_cap_ceiling() & (1u64 << CAP_NET_ADMIN),
            0
        );

        // Inside container_restricted, an unprivileged uid 1000 enters a nested
        // user + mount + net namespace and gains child uid 0.
        let unpriv = Credentials::for_ids(1000, 1000, Vec::new());
        let child_user = root_user_restricted
            .create_child(unpriv.user.effective, unpriv.group.effective)
            .expect("child userns");
        let mut child_creds = unpriv.clone();
        apply_new_userns_caps(&mut child_creds, &child_user);

        // Security proof 1: capabilities are intersected with root ceiling.
        assert!(child_user.ns_capable(&child_creds, &child_user, CAP_SYS_ADMIN));
        assert!(!child_user.ns_capable(&child_creds, &child_user, CAP_SYS_TIME));
        assert!(!child_user.ns_capable(&child_creds, &child_user, CAP_NET_ADMIN));
        assert!(!child_user.root_capable(&child_creds, CAP_SYS_ADMIN));

        // Security proof 2: child uid 0 in CLONE_NEWNS CANNOT remount RO `/ro`
        // as RW, CANNOT clear NO_SUID/NO_DEV/NO_EXEC, and CANNOT mount ext4/btrfs!
        let root_set = container_restricted.namespaces_root().root_set();
        let child_set = root_set.derive_for_clone(
            CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET,
            child_user.clone(),
            root_set.pid(),
        );
        let proc_reg = child_set.current_proc_registry();
        block_on(async {
            // Attempting MS_REMOUNT without MS_RDONLY on read-only `/ro` MUST fail!
            let remount_rw = child_set
                .mnt()
                .mount(
                    None,
                    "/ro",
                    None,
                    MS_REMOUNT,
                    None,
                    "/",
                    &child_creds,
                    &child_user,
                    &proc_reg,
                )
                .await;
            assert!(
                matches!(remount_rw, Err(FsOpError::PermissionDenied)),
                "nested uid 0 must NEVER remount RO mount as RW: {remount_rw:?}"
            );

            // Attempting to mount host block device filesystem (`ext4` / `btrfs`) MUST fail!
            for forbidden in ["ext4", "btrfs", "xfs", "devtmpfs"] {
                let res = child_set
                    .mnt()
                    .mount(
                        Some("/dev/sda1"),
                        "/mnt_tmp",
                        Some(forbidden),
                        0,
                        None,
                        "/",
                        &child_creds,
                        &child_user,
                        &proc_reg,
                    )
                    .await;
                assert!(
                    matches!(res, Err(FsOpError::PermissionDenied)),
                    "mounting {forbidden} in child userns must be denied: {res:?}"
                );
            }
        });

        // Security proof 3: child CLONE_NEWNET blocks external IPs (loopback only).
        assert!(!child_set.net().is_root());
        assert!(child_set.net().allows_remote_ip(IpAddr::V4([127, 0, 0, 1])));
        assert!(
            child_set
                .net()
                .allows_remote_ip(IpAddr::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]))
        );
        assert!(!child_set.net().allows_remote_ip(IpAddr::V4([8, 8, 8, 8])));
        assert!(!child_set.net().allows_remote_ip(IpAddr::V4([10, 0, 2, 15])));
        assert!(!child_set.net().allows_bind_ip(IpAddr::V4([10, 0, 2, 15])));
        assert!(child_set.net().allows_bind_ip(IpAddr::V4([0, 0, 0, 0])));
        assert!(child_set.net().allows_bind_ip(IpAddr::V4([127, 0, 0, 1])));
        let lo_snap = NetNamespace::loopback_only_snapshot();
        assert_eq!(lo_snap.interfaces.len(), 1);
        assert_eq!(lo_snap.interfaces[0].name, "lo");
        assert!(lo_snap.routes.is_empty());
    }

    #[test]
    fn proc_userns_uid_map_gid_map_setgroups_single_write_and_self_map() {
        let container = build_test_container(903, ProcessAuthority::empty());
        let root_user = container.namespaces_root().root_user_ns().clone();
        let unpriv = Credentials::for_ids(1000, 1000, Vec::new());
        let child_user = root_user
            .create_child(unpriv.user.effective, unpriv.group.effective)
            .expect("child userns");
        let child_set = container.namespaces_root().root_set().derive_for_clone(
            CLONE_NEWUSER,
            child_user.clone(),
            container.pid_namespace().clone(),
        );

        let mut rec =
            ProcProcessRecord::minimal(2, 1, String::from("sandbox"), String::from("/bin/sandbox"));
        rec.credentials = unpriv.clone();
        rec.user_ns = child_user.clone();
        rec.ns_ids = child_set.proc_ns_ids();
        container.proc_registry().register_process(rec);

        let payer = StoragePayer::for_test();
        let fs = container.filesystem();
        block_on(async {
            // Initial setgroups reads "allow\n".
            let sg0 = fs.read_at("/proc/2/setgroups", 0, 64).await.unwrap();
            assert_eq!(&sg0[..], b"allow\n");

            // Writing gid_map before setgroups="deny" fails with PermissionDenied.
            let bad_gid = fs
                .write_at_with_userns(
                    "/proc/2/gid_map",
                    WritePosition::At(0),
                    b"0 1000 1\n",
                    &unpriv,
                    Some(&root_user),
                    1,
                    &payer,
                )
                .await;
            assert!(matches!(bad_gid, Err(FsOpError::PermissionDenied)));

            // Write "deny\n" to /proc/2/setgroups, then uid_map and gid_map.
            fs.write_at_with_userns(
                "/proc/2/setgroups",
                WritePosition::At(0),
                b"deny\n",
                &unpriv,
                Some(&root_user),
                2,
                &payer,
            )
            .await
            .unwrap();
            let sg1 = fs.read_at("/proc/2/setgroups", 0, 64).await.unwrap();
            assert_eq!(&sg1[..], b"deny\n");

            fs.write_at_with_userns(
                "/proc/2/uid_map",
                WritePosition::At(0),
                b"0 1000 1\n",
                &unpriv,
                Some(&root_user),
                3,
                &payer,
            )
            .await
            .unwrap();
            fs.write_at_with_userns(
                "/proc/2/gid_map",
                WritePosition::At(0),
                b"0 1000 1\n",
                &unpriv,
                Some(&root_user),
                4,
                &payer,
            )
            .await
            .unwrap();

            // Second write to uid_map is rejected (single-write rule).
            let second = fs
                .write_at_with_userns(
                    "/proc/2/uid_map",
                    WritePosition::At(0),
                    b"0 1000 1\n",
                    &unpriv,
                    Some(&root_user),
                    5,
                    &payer,
                )
                .await;
            assert!(matches!(second, Err(FsOpError::PermissionDenied)));

            // Reading back uid_map & /proc/2/status shows mapped uid 0!
            let uid_map = String::from_utf8(
                fs.read_at("/proc/2/uid_map", 0, 128)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(uid_map.contains("0") && uid_map.contains("1000") && uid_map.contains("1"));
            let status = String::from_utf8(
                fs.read_at("/proc/2/status", 0, 4096)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(
                status.contains("Uid:\t0\t0\t0\t0\n"),
                "expected mapped Uid 0 in /proc/2/status, got:\n{status}"
            );
            assert!(
                status.contains("Gid:\t0\t0\t0\t0\n"),
                "expected mapped Gid 0 in /proc/2/status, got:\n{status}"
            );
        });
    }

    #[test]
    fn mount_namespace_clone_isolation_tmpfs_bind_remount_monotonic() {
        let container = build_ro_and_rw_container(904);
        let root_set = container.namespaces_root().root_set();
        let root_user = root_set.user();
        let root_creds = Credentials::root();
        let payer = StoragePayer::for_test();

        // Derive a child mount namespace.
        let child_set = root_set.derive_for_clone(CLONE_NEWNS, root_user.clone(), root_set.pid());
        let child_mnt = child_set.mnt();
        let child_fs = child_mnt.filesystem().clone();
        let parent_fs = root_set.mnt().filesystem().clone();
        let proc_reg = child_set.current_proc_registry();

        block_on(async {
            // 1. Mount propagation (MS_PRIVATE | MS_REC) succeeds in child.
            child_mnt
                .mount(
                    None,
                    "/",
                    None,
                    MS_PRIVATE | MS_REC,
                    None,
                    "/",
                    &root_creds,
                    &root_user,
                    &proc_reg,
                )
                .await
                .unwrap();

            // 2. Mount a fresh user-memory tmpfs at /mnt_tmp in child.
            child_mnt
                .mount(
                    Some("tmpfs"),
                    "/mnt_tmp",
                    Some("tmpfs"),
                    MS_NOSUID | MS_NODEV,
                    Some("mode=0755"),
                    "/",
                    &root_creds,
                    &root_user,
                    &proc_reg,
                )
                .await
                .unwrap();
            child_fs
                .open_at(
                    "/",
                    "/mnt_tmp/hello",
                    open_request_rw_create(),
                    &root_creds,
                    10,
                    &payer,
                )
                .await
                .unwrap();
            child_fs
                .write_at(
                    "/mnt_tmp/hello",
                    WritePosition::At(0),
                    b"child-tmpfs",
                    &root_creds,
                    11,
                    &payer,
                )
                .await
                .unwrap();

            // Parent mount namespace MUST NOT see child's tmpfs file!
            assert!(parent_fs.read_at("/mnt_tmp/hello", 0, 32).await.is_err());
            assert_eq!(
                &child_fs.read_at("/mnt_tmp/hello", 0, 32).await.unwrap()[..],
                b"child-tmpfs"
            );

            // 3. Bind mount `/mnt_tmp` onto `/binddst` and read through bind target.
            child_mnt
                .mount(
                    Some("/mnt_tmp"),
                    "/binddst",
                    None,
                    MS_BIND | MS_REC,
                    None,
                    "/",
                    &root_creds,
                    &root_user,
                    &proc_reg,
                )
                .await
                .unwrap();
            assert_eq!(
                &child_fs.read_at("/binddst/hello", 0, 32).await.unwrap()[..],
                b"child-tmpfs"
            );

            // 4. Monotonic remount: attempting to drop NO_SUID/NO_DEV MUST fail!
            let drop_nosuid = child_mnt
                .mount(
                    None,
                    "/binddst",
                    None,
                    MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOEXEC,
                    None,
                    "/",
                    &root_creds,
                    &root_user,
                    &proc_reg,
                )
                .await;
            assert!(
                matches!(drop_nosuid, Err(FsOpError::PermissionDenied)),
                "clearing NO_SUID/NO_DEV during remount must be refused: {drop_nosuid:?}"
            );

            // Keeping NO_SUID/NO_DEV while tightening to RO + NOEXEC succeeds!
            child_mnt
                .mount(
                    None,
                    "/binddst",
                    None,
                    MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOEXEC | MS_NOSUID | MS_NODEV,
                    None,
                    "/",
                    &root_creds,
                    &root_user,
                    &proc_reg,
                )
                .await
                .unwrap();
            // Writing to RO-remounted `/binddst/hello` MUST fail with ReadOnly.
            let write_ro = child_fs
                .write_at(
                    "/binddst/hello",
                    WritePosition::At(0),
                    b"nope",
                    &root_creds,
                    12,
                    &payer,
                )
                .await;
            assert!(matches!(write_ro, Err(FsOpError::Fs(FsError::ReadOnly))));
            assert!(!child_fs.can_exec("/binddst/hello"));

            // Attempting to widen `/binddst` back to RW or clear NOEXEC MUST fail!
            let widen_rw = child_mnt
                .mount(
                    None,
                    "/binddst",
                    None,
                    MS_BIND | MS_REMOUNT,
                    None,
                    "/",
                    &root_creds,
                    &root_user,
                    &proc_reg,
                )
                .await;
            assert!(matches!(widen_rw, Err(FsOpError::PermissionDenied)));
        });
    }

    #[test]
    fn mount_namespace_pivot_root_and_umount2_detach_without_escaping_root() {
        let container = build_ro_and_rw_container(905);
        let root_set = container.namespaces_root().root_set();
        let root_user = root_set.user();
        let root_creds = Credentials::root();

        let child_set = root_set.derive_for_clone(CLONE_NEWNS, root_user.clone(), root_set.pid());
        let child_mnt = child_set.mnt();
        let child_fs = child_mnt.filesystem().clone();
        let parent_fs = root_set.mnt().filesystem().clone();
        let proc_reg = child_set.current_proc_registry();

        block_on(async {
            // Make `/newroot` a mount point via self-bind mount (Linux requirement).
            child_mnt
                .mount(
                    Some("/newroot"),
                    "/newroot",
                    None,
                    MS_BIND | MS_REC,
                    None,
                    "/",
                    &root_creds,
                    &root_user,
                    &proc_reg,
                )
                .await
                .unwrap();

            // Classic pivot_root("/newroot", "/newroot/old").
            child_mnt
                .pivot_root("/newroot", "/newroot/old", "/", &root_creds, &root_user)
                .await
                .unwrap();

            // Child's new `/` has `child_marker`, and old root lives at `/old`.
            assert_eq!(
                &child_fs.read_at("/child_marker", 0, 32).await.unwrap()[..],
                b"newroot-marker"
            );
            assert_eq!(
                &child_fs.read_at("/old/host_marker", 0, 32).await.unwrap()[..],
                b"root-marker"
            );

            // Detach `/old` via umount2("/old", MNT_DETACH): child can no longer
            // see `/old/host_marker`, nor escape via `/../../../host_marker`!
            child_mnt
                .umount2("/old", MNT_DETACH, "/", &root_creds, &root_user)
                .await
                .unwrap();
            assert!(child_fs.read_at("/old/host_marker", 0, 32).await.is_err());
            assert!(
                child_fs
                    .read_at("/../../../host_marker", 0, 32)
                    .await
                    .is_err()
            );
            assert_eq!(
                &child_fs.read_at("/child_marker", 0, 32).await.unwrap()[..],
                b"newroot-marker"
            );

            // Parent mount namespace is completely unaffected!
            assert_eq!(
                &parent_fs.read_at("/host_marker", 0, 32).await.unwrap()[..],
                b"root-marker"
            );

            // Also verify the Chromium/runc `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)` idiom!
            let child2_set =
                root_set.derive_for_clone(CLONE_NEWNS, root_user.clone(), root_set.pid());
            let child2_mnt = child2_set.mnt();
            let child2_fs = child2_mnt.filesystem();
            let proc_reg2 = child2_set.current_proc_registry();
            child2_mnt
                .mount(
                    Some("/newroot"),
                    "/newroot",
                    None,
                    MS_BIND | MS_REC,
                    None,
                    "/",
                    &root_creds,
                    &root_user,
                    &proc_reg2,
                )
                .await
                .unwrap();
            child2_mnt
                .pivot_root(".", ".", "/newroot", &root_creds, &root_user)
                .await
                .unwrap();
            child2_mnt
                .umount2(".", MNT_DETACH, "/", &root_creds, &root_user)
                .await
                .unwrap();
            assert_eq!(
                &child2_fs.read_at("/child_marker", 0, 32).await.unwrap()[..],
                b"newroot-marker"
            );
            assert!(child2_fs.read_at("/host_marker", 0, 32).await.is_err());
        });
    }

    #[test]
    fn mount_proc_scoped_to_child_pid_namespace() {
        let container = build_ro_and_rw_container(906);
        let root_set = container.namespaces_root().root_set();
        let root_user = root_set.user();
        let root_pid_ns = root_set.pid();
        let root_creds = Credentials::root();

        // Register parent process PID 1 and sibling PID 2 in root ProcRegistry.
        let root_proc = container.proc_registry();
        root_proc.register_process(ProcProcessRecord::minimal(
            1,
            0,
            String::from("root-init"),
            String::from("/init"),
        ));
        root_proc.register_process(ProcProcessRecord::minimal(
            2,
            1,
            String::from("sibling"),
            String::from("/bin/sibling"),
        ));

        // Create child PID namespace and mount a fresh `proc` at `/newroot/proc`.
        let child_pid_ns = root_pid_ns
            .create_child(root_user.clone())
            .expect("child pid ns");
        let child_set = root_set.derive_for_clone(
            CLONE_NEWNS | CLONE_NEWPID,
            root_user.clone(),
            child_pid_ns.clone(),
        );
        let child_proc_reg = child_set.current_proc_registry();
        child_proc_reg.register_process(ProcProcessRecord::minimal(
            1,
            0,
            String::from("sandbox-init"),
            String::from("/bin/sandbox"),
        ));

        block_on(async {
            child_set
                .mnt()
                .mount(
                    Some("proc"),
                    "/newroot/proc",
                    Some("proc"),
                    0,
                    None,
                    "/",
                    &root_creds,
                    &root_user,
                    &child_proc_reg,
                )
                .await
                .unwrap();

            // Child `/newroot/proc` sees ONLY child PID 1 (`sandbox-init`), NOT sibling PID 2!
            let comm1 = String::from_utf8(
                child_set
                    .mnt()
                    .filesystem()
                    .read_at("/newroot/proc/1/comm", 0, 64)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert_eq!(comm1, "sandbox-init\n");
            assert!(
                child_set
                    .mnt()
                    .filesystem()
                    .read_at("/newroot/proc/2/comm", 0, 64)
                    .await
                    .is_err(),
                "child /proc must NEVER expose parent/sibling PIDs"
            );

            // Root `/proc` still sees root PID 1 and sibling PID 2.
            let root_comm1 = String::from_utf8(
                root_set
                    .mnt()
                    .filesystem()
                    .read_at("/proc/1/comm", 0, 64)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert_eq!(root_comm1, "root-init\n");
            let root_comm2 = String::from_utf8(
                root_set
                    .mnt()
                    .filesystem()
                    .read_at("/proc/2/comm", 0, 64)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert_eq!(root_comm2, "sibling\n");
        });
    }

    #[test]
    fn proc_ns_symlinks_open_as_nsfd_and_setns_across_namespaces() {
        let container = build_test_container(907, ProcessAuthority::empty());
        let root_set = container.namespaces_root().root_set();
        let root_user = root_set.user();
        let root_pid_ns = root_set.pid();
        let root_creds = Credentials::root();

        let child_user = root_user
            .create_child(root_creds.user.effective, root_creds.group.effective)
            .unwrap();
        let child_pid_ns = root_pid_ns.create_child(child_user.clone()).unwrap();
        let child_set = root_set.derive_for_clone(
            CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS,
            child_user.clone(),
            child_pid_ns.clone(),
        );
        let child_ids = child_set.proc_ns_ids();

        let mut rec =
            ProcProcessRecord::minimal(5, 1, String::from("target"), String::from("/bin/target"));
        rec.credentials = root_creds.clone();
        rec.user_ns = child_user;
        rec.ns_ids = child_ids;
        container.proc_registry().register_process(rec);
        let pid_chain = vec![
            (root_pid_ns.clone(), NonZeroU32::new(5).unwrap()),
            (child_pid_ns.clone(), NonZeroU32::new(1).unwrap()),
        ];
        container
            .namespaces_root()
            .registry()
            .register_process_set(&pid_chain, &child_set);

        let payer = StoragePayer::for_test();
        let fs = container.filesystem();
        let open_ro = open_request_ro();
        block_on(async {
            // Read /proc/5/ns/* symlinks and open each as NsFd.
            let uts_link = fs
                .read_link_at_for(
                    "/",
                    "/proc/5/ns/uts",
                    &root_creds,
                    Some(ProcCaller { pid: 1, tid: 1 }),
                )
                .await
                .unwrap();
            assert_eq!(uts_link, alloc::format!("uts:[{}]", child_ids.uts));

            let opened = fs
                .open_descriptor_at(
                    "/",
                    "/proc/5/ns/uts",
                    open_ro,
                    &root_creds,
                    Some(ProcCaller { pid: 1, tid: 1 }),
                    10,
                    &payer,
                )
                .await
                .unwrap();
            let nsfd = match opened {
                ContainerOpenOutcome::NsFd(nsfd) => nsfd,
                _ => panic!("expected ContainerOpenOutcome::NsFd"),
            };
            assert_eq!(nsfd.kind(), NamespaceKind::Uts);
            assert_eq!(nsfd.id(), child_ids.uts);

            // Switch another process in the same container into child's UTS via NsFd.
            let joiner = container.namespaces_root().root_set();
            assert_ne!(joiner.uts().id(), child_ids.uts);
            joiner
                .apply_setns_nsfd(
                    nsfd.kind(),
                    nsfd.id(),
                    &root_creds,
                    &root_user,
                    &root_pid_ns,
                )
                .unwrap();
            assert_eq!(joiner.uts().id(), child_ids.uts);

            // Switch via pidfd into child's NET + IPC + PID namespaces atomically!
            let outcome = joiner
                .apply_setns_pidfd(
                    root_pid_ns.id(),
                    NonZeroU32::new(5).unwrap(),
                    CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWPID,
                    &root_creds,
                    &root_user,
                    &root_pid_ns,
                )
                .unwrap();
            assert!(matches!(
                outcome,
                SetnsOutcome::Multiple { pid: Some(_), .. }
            ));
            assert_eq!(joiner.net().id(), child_ids.net);
            assert_eq!(joiner.ipc().id(), child_ids.ipc);
            assert_eq!(joiner.pid_for_children().id(), child_ids.pid);

            // Container-scoped registry refuses unknown/foreign namespace IDs.
            assert!(matches!(
                joiner.apply_setns_nsfd(
                    NamespaceKind::Uts,
                    0xDEAD_BEEF,
                    &root_creds,
                    &root_user,
                    &root_pid_ns,
                ),
                Err(EINVAL)
            ));
        });
    }

    #[test]
    fn isolated_net_ipc_uts_namespaces() {
        ensure_test_user_pool();
        let container = build_test_container(908, ProcessAuthority::empty());
        let root_set = container.namespaces_root().root_set();
        let root_user = root_set.user();
        let root_creds = Credentials::root();

        // Set parent hostname before cloning.
        root_set
            .uts()
            .set_hostname(UtsField::from_bytes(b"parent-host").unwrap());

        let child_set = root_set.derive_for_clone(
            CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET,
            root_user,
            root_set.pid(),
        );

        // 1. UTS copy-on-clone isolation.
        assert_eq!(child_set.uts().hostname().as_bytes(), b"parent-host");
        child_set
            .uts()
            .set_hostname(UtsField::from_bytes(b"child-host").unwrap());
        assert_eq!(child_set.uts().hostname().as_bytes(), b"child-host");
        assert_eq!(root_set.uts().hostname().as_bytes(), b"parent-host");

        // 2. IPC SysV SHM isolation: same key in parent & child creates distinct
        //    segments with separate backing SharedPageObjects.
        let parent_shmid = root_set
            .ipc()
            .sysv_shm()
            .shmget(
                0x1234,
                4096,
                IPC_CREAT | IPC_EXCL | 0o600,
                1,
                &root_creds,
                100,
            )
            .expect("parent shmget");
        let child_shmid = child_set
            .ipc()
            .sysv_shm()
            .shmget(
                0x1234,
                4096,
                IPC_CREAT | IPC_EXCL | 0o600,
                2,
                &root_creds,
                101,
            )
            .expect("child shmget with same key must succeed in isolated IPC ns");
        let parent_obj = root_set
            .ipc()
            .sysv_shm()
            .shared_object(parent_shmid)
            .unwrap();
        let child_obj = child_set
            .ipc()
            .sysv_shm()
            .shared_object(child_shmid)
            .unwrap();
        parent_obj.get_or_alloc_frame(0).unwrap();
        parent_obj.apply_file_write(0, b"PARENT");
        assert!(
            child_obj.get_frame(0).is_none(),
            "child IPC namespace SHM object must not see parent's pages"
        );

        // 3. NET isolation: root allows external IPs; child allows loopback only.
        assert!(root_set.net().is_root());
        assert!(root_set.net().allows_remote_ip(IpAddr::V4([1, 1, 1, 1])));
        assert!(!child_set.net().is_root());
        assert!(child_set.net().allows_remote_ip(IpAddr::V4([127, 0, 0, 1])));
        assert!(!child_set.net().allows_remote_ip(IpAddr::V4([1, 1, 1, 1])));
    }
}
