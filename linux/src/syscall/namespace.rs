//! Nested container namespaces: hierarchical user namespaces (`CLONE_NEWUSER`,
//! `uid_map`, `gid_map`, `setgroups`), `unshare(2)`, `setns(2)`, `mount(2)`,
//! `umount2(2)`, and `pivot_root(2)`.
//!
//! Rules, limits, error precedence, and constants follow Linux v6.12
//! (`kernel/user_namespace.c`, `kernel/nsproxy.c`, `kernel/fork.c`,
//! `security/commoncap.c`, `fs/namespace.c`, `include/uapi/linux/mount.h`).
//!
//! # Security invariant
//!
//! Capabilities granted upon entering a child user namespace (`CLONE_NEWUSER`)
//! are **always** intersected with the root `LinuxContainer`'s
//! `ProcessAuthority` capability ceiling (`authority_cap_ceiling`). Furthermore,
//! host/root-container resources check root-userns privilege in addition to
//! `ProcessAuthority`, so a nested `uid 0` can never escalate beyond the root
//! container's `ProcessAuthority` or escape its root mount.
//!
//! # Concurrency contract
//!
//! - [`UserNamespace`] holds immutable hierarchy metadata (`id`, `parent`,
//!   `level`, `owner_kuid`, `owner_kgid`, `authority_cap_ceiling`) read
//!   lock-free across processors, plus `uid_map`, `gid_map`, and `setgroups`
//!   behind short synchronous `spin::Mutex` locks never held across `.await`.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use helios_unix::{FileDescriptor, NamespaceKind};

use super::fs::{Filesystem, fs_errno, read_user_path};
use super::system::{CAP_FULL_SET, CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN, Credentials};
use super::thread::{
    CLONE_FILES, CLONE_FS, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER,
    CLONE_NEWUTS, CLONE_SIGHAND, CLONE_SYSVSEM, CLONE_THREAD, CLONE_VM, PidNamespace,
};
use super::{EBADF, EINVAL, EPERM, Process, Resources, System, UserMemory, errno};

/// Maximum nesting depth of user namespaces (`kernel/user_namespace.c`
/// `create_user_ns`, Linux v6.12: `if (parent_ns->level > 32) return -EUSERS`).
pub const MAX_USERNS_DEPTH: u32 = 32;

/// Maximum nesting depth of PID namespaces (`kernel/pid_namespace.c`
/// `MAX_PID_NS_LEVEL = 32`, Linux v6.12).
pub const MAX_PIDNS_DEPTH: u32 = 32;

/// Maximum extents in `/proc/<pid>/uid_map` or `gid_map`
/// (`include/linux/user_namespace.h` `UID_GID_MAP_MAX_EXTENTS`, Linux v6.12).
pub const UID_GID_MAP_MAX_EXTENTS: usize = 340;

/// Unmapped UID/GID reported by `from_kuid_munged` / `from_kgid_munged`
/// (`kernel/sys.c`, `DEFAULT_OVERFLOWUID` = 65534).
pub const OVERFLOW_ID: u32 = 65_534;

/// `EUSERS` (`include/uapi/asm-generic/errno.h`): too many nested user
/// namespaces.
pub const EUSERS: u64 = 87;

// Linux UAPI `include/uapi/linux/mount.h` mount flags.
pub const MS_RDONLY: u64 = 1;
pub const MS_NOSUID: u64 = 2;
pub const MS_NODEV: u64 = 4;
pub const MS_NOEXEC: u64 = 8;
pub const MS_SYNCHRONOUS: u64 = 16;
pub const MS_REMOUNT: u64 = 32;
pub const MS_MANDLOCK: u64 = 64;
pub const MS_DIRSYNC: u64 = 128;
pub const MS_NOSYMFOLLOW: u64 = 256;
pub const MS_NOATIME: u64 = 1024;
pub const MS_NODIRATIME: u64 = 2048;
pub const MS_BIND: u64 = 4096;
pub const MS_MOVE: u64 = 8192;
pub const MS_REC: u64 = 16_384;
pub const MS_SILENT: u64 = 32_768;
pub const MS_UNBINDABLE: u64 = 1 << 17;
pub const MS_PRIVATE: u64 = 1 << 18;
pub const MS_SLAVE: u64 = 1 << 19;
pub const MS_SHARED: u64 = 1 << 20;
pub const MS_RELATIME: u64 = 1 << 21;
pub const MS_STRICTATIME: u64 = 1 << 24;
pub const MS_LAZYTIME: u64 = 1 << 25;
pub const MS_MGC_MSK: u64 = 0xffff_0000;
pub const MS_MGC_VAL: u64 = 0xc0ed_0000;

pub const MS_PROPAGATION_MASK: u64 = MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE;

// Linux UAPI `include/linux/fs.h` `umount2(2)` flags.
pub const MNT_FORCE: u64 = 1;
pub const MNT_DETACH: u64 = 2;
pub const MNT_EXPIRE: u64 = 4;
pub const UMOUNT_NOFOLLOW: u64 = 8;

/// `NSFS_MAGIC` (`include/uapi/linux/magic.h`).
pub const NSFS_MAGIC: i64 = 0x6e73_6673;

/// Supported `CLONE_NEW*` namespace flags for `clone`/`clone3`/`unshare`/`setns`.
pub const SUPPORTED_CLONE_NEW_FLAGS: u64 =
    CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS;

/// All flags accepted by `unshare(2)` (`kernel/fork.c` `check_unshare_flags`).
const ALLOWED_UNSHARE_FLAGS: u64 = CLONE_THREAD
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_VM
    | CLONE_SYSVSEM
    | SUPPORTED_CLONE_NEW_FLAGS;

static NEXT_USER_NS_ID: AtomicU64 = AtomicU64::new(0xF000_0001);

/// One contiguous UID or GID mapping extent (`inside_first lower_first count`)
/// matching Linux `struct uid_gid_extent` (`include/linux/user_namespace.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdMapExtent {
    pub inside_first: u32,
    pub lower_first: u32,
    pub count: u32,
}

impl IdMapExtent {
    /// Translates `id` from inside this namespace to the immediate parent
    /// namespace, if `id` falls within `[inside_first, inside_first + count)`.
    pub const fn map_down(self, id: u32) -> Option<u32> {
        if id >= self.inside_first {
            let offset = id - self.inside_first;
            if offset < self.count {
                return Some(self.lower_first + offset);
            }
        }
        None
    }

    /// Translates `lower_id` from the immediate parent namespace into this
    /// namespace, if `lower_id` falls within `[lower_first, lower_first + count)`.
    pub const fn map_up(self, lower_id: u32) -> Option<u32> {
        if lower_id >= self.lower_first {
            let offset = lower_id - self.lower_first;
            if offset < self.count {
                return Some(self.inside_first + offset);
            }
        }
        None
    }
}

/// Validated, single-write UID or GID map table for one [`UserNamespace`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdMap {
    extents: Vec<IdMapExtent>,
}

impl IdMap {
    /// Identity mapping `[0, u32::MAX)` used by the root container user
    /// namespace.
    pub fn identity() -> Self {
        Self {
            extents: vec![IdMapExtent {
                inside_first: 0,
                lower_first: 0,
                count: u32::MAX,
            }],
        }
    }

    pub fn extents(&self) -> &[IdMapExtent] {
        &self.extents
    }

    pub fn map_down(&self, id: u32) -> Option<u32> {
        for ext in &self.extents {
            if let Some(mapped) = ext.map_down(id) {
                return Some(mapped);
            }
        }
        None
    }

    pub fn map_up(&self, lower_id: u32) -> Option<u32> {
        for ext in &self.extents {
            if let Some(mapped) = ext.map_up(lower_id) {
                return Some(mapped);
            }
        }
        None
    }

    /// Formats `/proc/<pid>/{uid_map,gid_map}` matching Linux v6.12
    /// `kernel/user_namespace.c` `uid_m_show`.
    pub fn format_proc(&self) -> String {
        let mut out = String::new();
        for ext in &self.extents {
            let _ = writeln!(
                out,
                "{:>10} {:>10} {:>10}",
                ext.inside_first, ext.lower_first, ext.count
            );
        }
        out
    }

    /// Parses and validates `uid_map` / `gid_map` text (`kernel/user_namespace.c`
    /// `map_write`).
    pub fn parse(input: &[u8]) -> Result<Self, u64> {
        let text = core::str::from_utf8(input).map_err(|_| EINVAL)?;
        let mut extents: Vec<IdMapExtent> = Vec::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if extents.len() >= UID_GID_MAP_MAX_EXTENTS {
                return Err(EINVAL);
            }
            let mut fields = line.split_ascii_whitespace();
            let inside_first: u32 = fields.next().ok_or(EINVAL)?.parse().map_err(|_| EINVAL)?;
            let lower_first: u32 = fields.next().ok_or(EINVAL)?.parse().map_err(|_| EINVAL)?;
            let count: u32 = fields.next().ok_or(EINVAL)?.parse().map_err(|_| EINVAL)?;
            if fields.next().is_some() || count == 0 {
                return Err(EINVAL);
            }
            // Linux reserves `u32::MAX` (`INVALID_UID`/`INVALID_GID`), so
            // `first + count` must not exceed `u32::MAX`.
            if inside_first.checked_add(count).is_none() || lower_first.checked_add(count).is_none()
            {
                return Err(EINVAL);
            }
            let inside_end = inside_first + count;
            let lower_end = lower_first + count;
            for existing in &extents {
                let ex_in_end = existing.inside_first + existing.count;
                let ex_lo_end = existing.lower_first + existing.count;
                if inside_first < ex_in_end && existing.inside_first < inside_end {
                    return Err(EINVAL);
                }
                if lower_first < ex_lo_end && existing.lower_first < lower_end {
                    return Err(EINVAL);
                }
            }
            extents.push(IdMapExtent {
                inside_first,
                lower_first,
                count,
            });
        }
        if extents.is_empty() {
            return Err(EINVAL);
        }
        Ok(Self { extents })
    }
}

/// Per-user-namespace `setgroups(2)` permission latch
/// (`kernel/user_namespace.c` `USERNS_SETGROUPS_ALLOWED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetgroupsPolicy {
    Allow,
    Deny,
}

struct UserNamespaceInner {
    id: u64,
    parent: Option<UserNamespace>,
    level: u32,
    /// Root-container KUID/KGID of the user who created this namespace.
    owner_kuid: u32,
    owner_kgid: u32,
    /// Creator's effective UID/GID in the immediate parent user namespace.
    owner_parent_uid: u32,
    owner_parent_gid: u32,
    /// Immutable capability ceiling inherited from the root `LinuxContainer`'s
    /// `ProcessAuthority`. No nested user namespace may ever grant a capability
    /// bit outside this mask.
    authority_cap_ceiling: u64,
    uid_map: spin::Mutex<Option<IdMap>>,
    gid_map: spin::Mutex<Option<IdMap>>,
    setgroups: spin::Mutex<SetgroupsPolicy>,
}

/// Hierarchical Linux user namespace (`CLONE_NEWUSER`, `kernel/user_namespace.c`).
///
/// # Concurrency contract
///
/// Hierarchy metadata and `authority_cap_ceiling` are immutable after
/// construction and read lock-free. `uid_map`, `gid_map`, and `setgroups` use
/// short synchronous `spin::Mutex` locks never held across `.await`.
#[derive(Clone)]
pub struct UserNamespace {
    inner: Arc<UserNamespaceInner>,
}

impl core::fmt::Debug for UserNamespace {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserNamespace")
            .field("id", &self.inner.id)
            .field("level", &self.inner.level)
            .field("owner_kuid", &self.inner.owner_kuid)
            .field("owner_kgid", &self.inner.owner_kgid)
            .finish()
    }
}

impl PartialEq for UserNamespace {
    fn eq(&self, other: &Self) -> bool {
        self.inner.id == other.inner.id
    }
}

impl Eq for UserNamespace {}

impl Default for UserNamespace {
    fn default() -> Self {
        Self::new_root(CAP_FULL_SET)
    }
}

impl UserNamespace {
    /// Creates the root container user namespace (level 0, identity UID/GID
    /// map, bounded by `authority_cap_ceiling`).
    pub fn new_root(authority_cap_ceiling: u64) -> Self {
        Self {
            inner: Arc::new(UserNamespaceInner {
                id: NEXT_USER_NS_ID.fetch_add(1, Ordering::Relaxed),
                parent: None,
                level: 0,
                owner_kuid: 0,
                owner_kgid: 0,
                owner_parent_uid: 0,
                owner_parent_gid: 0,
                authority_cap_ceiling: authority_cap_ceiling & CAP_FULL_SET,
                uid_map: spin::Mutex::new(Some(IdMap::identity())),
                gid_map: spin::Mutex::new(Some(IdMap::identity())),
                setgroups: spin::Mutex::new(SetgroupsPolicy::Allow),
            }),
        }
    }

    /// Creates a child user namespace under `self` (`kernel/user_namespace.c`
    /// `create_user_ns`).
    ///
    /// - Enforces hard nesting limit [`MAX_USERNS_DEPTH`] (`EUSERS`).
    /// - Requires `owner_kuid` and `owner_kgid` to be mapped in `self` (`EPERM`).
    /// - Propagates `self.authority_cap_ceiling()` unchanged so descendants can
    ///   never widen the root container's `ProcessAuthority` ceiling.
    pub fn create_child(&self, owner_kuid: u32, owner_kgid: u32) -> Result<Self, u64> {
        if self.inner.level >= MAX_USERNS_DEPTH {
            return Err(EUSERS);
        }
        let owner_parent_uid = self.map_uid_from_root(owner_kuid).ok_or(EPERM)?;
        let owner_parent_gid = self.map_gid_from_root(owner_kgid).ok_or(EPERM)?;
        Ok(Self {
            inner: Arc::new(UserNamespaceInner {
                id: NEXT_USER_NS_ID.fetch_add(1, Ordering::Relaxed),
                parent: Some(self.clone()),
                level: self.inner.level + 1,
                owner_kuid,
                owner_kgid,
                owner_parent_uid,
                owner_parent_gid,
                authority_cap_ceiling: self.inner.authority_cap_ceiling,
                uid_map: spin::Mutex::new(None),
                gid_map: spin::Mutex::new(None),
                setgroups: spin::Mutex::new(SetgroupsPolicy::Allow),
            }),
        })
    }

    /// Unique `nsfs` inode ID exposed in `/proc/<pid>/ns/user`.
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Nesting depth (`0` for root container user namespace, `1..=32` for children).
    pub fn level(&self) -> u32 {
        self.inner.level
    }

    /// Whether this is the root container's initial user namespace.
    pub fn is_root(&self) -> bool {
        self.inner.level == 0
    }

    /// Immediate parent user namespace (`None` at root).
    pub fn parent(&self) -> Option<&UserNamespace> {
        self.inner.parent.as_ref()
    }

    /// Root-container KUID of this namespace's owner.
    pub fn owner_kuid(&self) -> u32 {
        self.inner.owner_kuid
    }

    /// Root-container KGID of this namespace's owner.
    pub fn owner_kgid(&self) -> u32 {
        self.inner.owner_kgid
    }

    /// Immutable capability mask derived from the root container's
    /// `ProcessAuthority`.
    pub fn authority_cap_ceiling(&self) -> u64 {
        self.inner.authority_cap_ceiling
    }

    /// True if `self` is equal to or an ancestor of `other`.
    pub fn is_ancestor_or_same(&self, other: &UserNamespace) -> bool {
        let mut cursor = Some(other);
        while let Some(ns) = cursor {
            if ns.inner.id == self.inner.id {
                return true;
            }
            cursor = ns.inner.parent.as_ref();
        }
        false
    }

    /// Translates `ns_uid` inside `self` down to the root container's KUID
    /// (`kernel/user_namespace.c` `make_kuid`).
    pub fn map_uid_to_root(&self, ns_uid: u32) -> Option<u32> {
        if ns_uid == u32::MAX {
            return None;
        }
        if self.inner.level == 0 {
            return Some(ns_uid);
        }
        let lower = self.inner.uid_map.lock().as_ref()?.map_down(ns_uid)?;
        match &self.inner.parent {
            Some(parent) => parent.map_uid_to_root(lower),
            None => Some(lower),
        }
    }

    /// Translates root container `kuid` up into `self` (`from_kuid`).
    pub fn map_uid_from_root(&self, kuid: u32) -> Option<u32> {
        if kuid == u32::MAX {
            return None;
        }
        if self.inner.level == 0 {
            return Some(kuid);
        }
        let parent_uid = match &self.inner.parent {
            Some(parent) => parent.map_uid_from_root(kuid)?,
            None => kuid,
        };
        self.inner.uid_map.lock().as_ref()?.map_up(parent_uid)
    }

    /// Translates root container `kuid` up into `self`, returning
    /// [`OVERFLOW_ID`] (`65534`) if unmapped (`from_kuid_munged`).
    pub fn map_uid_from_root_munged(&self, kuid: u32) -> u32 {
        self.map_uid_from_root(kuid).unwrap_or(OVERFLOW_ID)
    }

    /// Translates `ns_gid` inside `self` down to the root container's KGID
    /// (`make_kgid`).
    pub fn map_gid_to_root(&self, ns_gid: u32) -> Option<u32> {
        if ns_gid == u32::MAX {
            return None;
        }
        if self.inner.level == 0 {
            return Some(ns_gid);
        }
        let lower = self.inner.gid_map.lock().as_ref()?.map_down(ns_gid)?;
        match &self.inner.parent {
            Some(parent) => parent.map_gid_to_root(lower),
            None => Some(lower),
        }
    }

    /// Translates root container `kgid` up into `self` (`from_kgid`).
    pub fn map_gid_from_root(&self, kgid: u32) -> Option<u32> {
        if kgid == u32::MAX {
            return None;
        }
        if self.inner.level == 0 {
            return Some(kgid);
        }
        let parent_gid = match &self.inner.parent {
            Some(parent) => parent.map_gid_from_root(kgid)?,
            None => kgid,
        };
        self.inner.gid_map.lock().as_ref()?.map_up(parent_gid)
    }

    /// Translates root container `kgid` up into `self`, returning
    /// [`OVERFLOW_ID`] (`65534`) if unmapped (`from_kgid_munged`).
    pub fn map_gid_from_root_munged(&self, kgid: u32) -> u32 {
        self.map_gid_from_root(kgid).unwrap_or(OVERFLOW_ID)
    }

    /// Whether `setgroups(2)` is permitted in `self` and every ancestor user
    /// namespace (`kernel/groups.c` `may_setgroups`).
    pub fn setgroups_allowed(&self) -> bool {
        let mut cursor = Some(self);
        while let Some(ns) = cursor {
            if *ns.inner.setgroups.lock() == SetgroupsPolicy::Deny {
                return false;
            }
            cursor = ns.inner.parent.as_ref();
        }
        true
    }

    /// Checks whether a process with `(caller_creds, self)` holds capability
    /// `cap` over `target_ns` (`security/commoncap.c` `cap_capable`, Linux
    /// v6.12), strictly intersected with the root container's
    /// `authority_cap_ceiling`.
    pub fn ns_capable(
        &self,
        caller_creds: &Credentials,
        target_ns: &UserNamespace,
        cap: u32,
    ) -> bool {
        if cap > super::system::CAP_LAST_CAP {
            return false;
        }
        let bit = 1u64 << cap;
        if (self.inner.authority_cap_ceiling & bit) == 0 {
            return false;
        }
        let mut ns = target_ns;
        loop {
            if ns.inner.id == self.inner.id {
                return caller_creds.capabilities.has_effective(cap);
            }
            let Some(parent) = ns.inner.parent.as_ref() else {
                return false;
            };
            // `security/commoncap.c` `cap_capable`: the owner of a child user
            // namespace in its parent user namespace has all capabilities
            // (within `authority_cap_ceiling`) over that child namespace.
            if parent.inner.id == self.inner.id
                && caller_creds.user.effective == ns.inner.owner_kuid
            {
                return true;
            }
            ns = parent;
        }
    }

    /// Checks whether a process with `(caller_creds, self)` holds `cap` in the
    /// root container's initial user namespace (`capable(cap)` in Linux) AND
    /// within the root `ProcessAuthority` ceiling.
    pub fn root_capable(&self, caller_creds: &Credentials, cap: u32) -> bool {
        if cap > super::system::CAP_LAST_CAP {
            return false;
        }
        let bit = 1u64 << cap;
        self.is_root()
            && (self.inner.authority_cap_ceiling & bit) != 0
            && caller_creds.capabilities.has_effective(cap)
    }

    /// Renders `/proc/<pid>/uid_map`.
    pub fn read_uid_map(&self) -> String {
        self.inner
            .uid_map
            .lock()
            .as_ref()
            .map_or_else(String::new, IdMap::format_proc)
    }

    /// Renders `/proc/<pid>/gid_map`.
    pub fn read_gid_map(&self) -> String {
        self.inner
            .gid_map
            .lock()
            .as_ref()
            .map_or_else(String::new, IdMap::format_proc)
    }

    /// Renders `/proc/<pid>/setgroups` (`"allow\n"` or `"deny\n"`).
    pub fn read_setgroups(&self) -> &'static str {
        match *self.inner.setgroups.lock() {
            SetgroupsPolicy::Allow => "allow\n",
            SetgroupsPolicy::Deny => "deny\n",
        }
    }

    /// Writes `/proc/<pid>/setgroups` (`kernel/user_namespace.c`
    /// `proc_setgroups_write`, Linux v6.12).
    pub fn write_setgroups(
        &self,
        input: &[u8],
        writer_creds: &Credentials,
        writer_user_ns: &UserNamespace,
    ) -> Result<(), u64> {
        let text = core::str::from_utf8(input).map_err(|_| EINVAL)?.trim();
        let requested = match text {
            "allow" => SetgroupsPolicy::Allow,
            "deny" => SetgroupsPolicy::Deny,
            _ => return Err(EINVAL),
        };
        // Must have `CAP_SYS_ADMIN` over this user namespace (`ns_capable(ns, CAP_SYS_ADMIN)`).
        if !writer_user_ns.ns_capable(writer_creds, self, CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        if self.inner.level == 0 {
            return Err(EPERM);
        }
        // Cannot change `setgroups` once `gid_map` has been written.
        let gid_guard = self.inner.gid_map.lock();
        if gid_guard.is_some() {
            return Err(EPERM);
        }
        let mut policy = self.inner.setgroups.lock();
        match (*policy, requested) {
            (SetgroupsPolicy::Deny, SetgroupsPolicy::Allow) => return Err(EPERM),
            (_, SetgroupsPolicy::Deny) => *policy = SetgroupsPolicy::Deny,
            (SetgroupsPolicy::Allow, SetgroupsPolicy::Allow) => {}
        }
        Ok(())
    }

    /// Writes `/proc/<pid>/uid_map` (`kernel/user_namespace.c` `map_write` +
    /// `new_idmap_permitted`, Linux v6.12).
    pub fn write_uid_map(
        &self,
        input: &[u8],
        writer_creds: &Credentials,
        writer_user_ns: &UserNamespace,
    ) -> Result<(), u64> {
        self.write_id_map(true, input, writer_creds, writer_user_ns)
    }

    /// Writes `/proc/<pid>/gid_map` (`kernel/user_namespace.c` `map_write` +
    /// `new_idmap_permitted`, Linux v6.12).
    pub fn write_gid_map(
        &self,
        input: &[u8],
        writer_creds: &Credentials,
        writer_user_ns: &UserNamespace,
    ) -> Result<(), u64> {
        self.write_id_map(false, input, writer_creds, writer_user_ns)
    }

    fn write_id_map(
        &self,
        is_uid: bool,
        input: &[u8],
        writer_creds: &Credentials,
        writer_user_ns: &UserNamespace,
    ) -> Result<(), u64> {
        let Some(parent) = self.inner.parent.as_ref() else {
            // Root user namespace map is already populated and immutable.
            return Err(EPERM);
        };
        let parsed = IdMap::parse(input)?;

        // Every lower ID in every extent must already be mapped in `parent`.
        for ext in parsed.extents() {
            if !parent.range_mapped(is_uid, ext.lower_first, ext.count) {
                return Err(EPERM);
            }
        }

        // Check `new_idmap_permitted` (`kernel/user_namespace.c`):
        // 1. Privileged: writer holds `CAP_SETUID`/`CAP_SETGID` over `parent`.
        let cap = if is_uid { CAP_SETUID } else { CAP_SETGID };
        let privileged = writer_user_ns.ns_capable(writer_creds, parent, cap);

        if !privileged {
            // 2. Unprivileged single-entry self-mapping rule:
            //    - Exactly 1 extent with `count == 1`.
            //    - `lower_first` equals the namespace owner's ID in `parent`.
            //    - Writer's effective KUID equals this namespace's `owner_kuid`
            //      (and for GID, writer's effective KGID equals `owner_kgid`,
            //      AND `setgroups` must be explicitly `Deny`).
            if parsed.extents().len() != 1 || parsed.extents()[0].count != 1 {
                return Err(EPERM);
            }
            let ext = parsed.extents()[0];
            if writer_creds.user.effective != self.inner.owner_kuid {
                return Err(EPERM);
            }
            if is_uid {
                if ext.lower_first != self.inner.owner_parent_uid {
                    return Err(EPERM);
                }
            } else {
                if writer_creds.group.effective != self.inner.owner_kgid
                    || ext.lower_first != self.inner.owner_parent_gid
                {
                    return Err(EPERM);
                }
                if *self.inner.setgroups.lock() != SetgroupsPolicy::Deny {
                    return Err(EPERM);
                }
            }
        }

        let mut slot = if is_uid {
            self.inner.uid_map.lock()
        } else {
            self.inner.gid_map.lock()
        };
        if slot.is_some() {
            return Err(EPERM);
        }
        *slot = Some(parsed);
        Ok(())
    }

    fn range_mapped(&self, is_uid: bool, first: u32, count: u32) -> bool {
        if self.inner.level == 0 {
            return first.checked_add(count).is_some();
        }
        let guard = if is_uid {
            self.inner.uid_map.lock()
        } else {
            self.inner.gid_map.lock()
        };
        let Some(map) = guard.as_ref() else {
            return false;
        };
        // Check that `[first, first + count)` is completely covered by extents
        // in `self` (and transitively mapped in `parent`).
        let end = match first.checked_add(count) {
            Some(end) => end,
            None => return false,
        };
        let mut cursor = first;
        while cursor < end {
            let Some(ext) = map
                .extents()
                .iter()
                .find(|e| cursor >= e.inside_first && cursor < e.inside_first + e.count)
            else {
                return false;
            };
            let ext_end = ext.inside_first + ext.count;
            let step = (end.min(ext_end)) - cursor;
            let lower_start = ext.lower_first + (cursor - ext.inside_first);
            if let Some(parent) = self.inner.parent.as_ref()
                && !parent.range_mapped(is_uid, lower_start, step)
            {
                return false;
            }
            cursor += step;
        }
        true
    }
}

/// Grants child user-namespace capabilities intersected with the root
/// container's `ProcessAuthority` capability ceiling (`security/commoncap.c`
/// `cap_bprm` / `kernel/user_namespace.c` `create_user_ns`).
pub fn apply_new_userns_caps(creds: &mut Credentials, user_ns: &UserNamespace) {
    let ceiling = user_ns.authority_cap_ceiling();
    creds.capabilities.effective = CAP_FULL_SET & ceiling;
    creds.capabilities.permitted = CAP_FULL_SET & ceiling;
    creds.capabilities.bounding = CAP_FULL_SET & ceiling;
    creds.capabilities.inheritable = 0;
    creds.capabilities.ambient = 0;
    creds.keep_caps = false;
}

/// Outcome of a host `System::setns_namespace` or `System::setns_pidfd` call.
pub enum SetnsOutcome {
    /// Non-user/non-pid namespace(s) switched directly on the host.
    Applied,
    /// Switched into a target user namespace (Linux updates `cred->user_ns` and
    /// grants userns capabilities bounded by `authority_cap_ceiling`).
    User(UserNamespace),
    /// Switched `pid_ns_for_children` into a target PID namespace.
    Pid(PidNamespace),
    /// Multi-namespace join via `pidfd` (`setns(pidfd, nstype)`).
    Multiple {
        user: Option<UserNamespace>,
        pid: Option<PidNamespace>,
    },
}

/// `unshare(flags)` (`kernel/fork.c` `ksys_unshare`, Linux v6.12).
pub(super) fn unshare<R: Resources, S: System>(
    process: &mut Process<R>,
    args: [u64; 6],
    system: &mut S,
) -> u64 {
    let mut flags = args[0];
    if flags & !ALLOWED_UNSHARE_FLAGS != 0 {
        return errno(EINVAL);
    }
    if flags == 0 {
        return 0;
    }

    // `kernel/fork.c` `check_unshare_flags`: flag implication rules.
    if flags & CLONE_NEWUSER != 0 {
        flags |= CLONE_THREAD | CLONE_FS;
    }
    if flags & CLONE_VM != 0 {
        flags |= CLONE_SIGHAND;
    }
    if flags & CLONE_SIGHAND != 0 {
        flags |= CLONE_THREAD;
    }
    if flags & CLONE_NEWNS != 0 {
        flags |= CLONE_FS;
    }
    if flags & CLONE_NEWIPC != 0 {
        flags |= CLONE_SYSVSEM;
    }
    if flags & CLONE_NEWPID != 0 {
        flags |= CLONE_THREAD;
    }

    let single_threaded = process.shared.threads.lock().live_count() <= 1;
    if flags & CLONE_THREAD != 0 && !single_threaded {
        return errno(EINVAL);
    }
    if flags & CLONE_NEWUSER != 0 && Arc::strong_count(&process.shared.root) > 1 {
        // Linux `check_unshare_flags`: `CLONE_NEWUSER` is refused if `fs_struct`
        // is shared with another process (`current->fs->users > 1`).
        return errno(EINVAL);
    }

    let current_user_ns = process.user_ns();
    let current_creds = process.credentials.lock().clone();

    // Step 1: validate and prepare new user namespace if `CLONE_NEWUSER`.
    let new_user_ns = if flags & CLONE_NEWUSER != 0 {
        match current_user_ns
            .create_child(current_creds.user.effective, current_creds.group.effective)
        {
            Ok(ns) => Some(ns),
            Err(err) => return errno(err),
        }
    } else {
        None
    };

    let effective_user_ns = new_user_ns.as_ref().unwrap_or(&current_user_ns);
    let effective_creds = if let Some(ref child_uns) = new_user_ns {
        let mut c = current_creds.clone();
        apply_new_userns_caps(&mut c, child_uns);
        c
    } else {
        current_creds.clone()
    };

    // Step 2: check `CAP_SYS_ADMIN` in effective user namespace for any other
    // `CLONE_NEW*` namespace.
    let other_ns_flags =
        flags & (CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS);
    if other_ns_flags != 0
        && !effective_user_ns.ns_capable(&effective_creds, effective_user_ns, CAP_SYS_ADMIN)
    {
        return errno(EPERM);
    }

    // Step 3: prepare new child PID namespace if `CLONE_NEWPID`.
    let new_pid_ns = if flags & CLONE_NEWPID != 0 {
        let base_pid_ns = process.shared.pid_ns_for_children.lock().clone();
        match base_pid_ns.create_child(effective_user_ns.clone()) {
            Ok(ns) => Some(ns),
            Err(err) => return errno(err),
        }
    } else {
        None
    };

    // Step 4: apply kernel-side namespace changes (`CLONE_NEWNS`, `CLONE_NEWNET`,
    // `CLONE_NEWIPC`, `CLONE_NEWUTS`, plus registering new user/pid namespaces).
    if let Err(err) = system.unshare_namespaces(
        flags & SUPPORTED_CLONE_NEW_FLAGS,
        effective_user_ns,
        new_pid_ns.as_ref(),
    ) {
        return errno(err);
    }

    // Step 5: commit `CLONE_FILES`, `CLONE_FS`, `CLONE_NEWUSER`, `CLONE_NEWPID`
    // in `Process`.
    if flags & CLONE_FILES != 0 {
        process.unshare_files();
    }
    if flags & CLONE_FS != 0 {
        process.unshare_fs();
    }
    if let Some(child_uns) = new_user_ns {
        *process.user_ns.lock() = child_uns;
        *process.credentials.lock() = effective_creds;
    }
    if let Some(child_pns) = new_pid_ns {
        *process.shared.pid_ns_for_children.lock() = child_pns;
    }
    0
}

/// `setns(fd, nstype)` (`kernel/nsproxy.c` `SYSCALL_DEFINE2(setns)`, Linux v6.12).
pub(super) fn setns<R: Resources, S: System>(
    process: &mut Process<R>,
    args: [u64; 6],
    system: &mut S,
) -> u64 {
    let fd = args[0] as i32;
    let nstype = u64::from(args[1] as u32);

    if fd < 0 {
        return errno(EBADF);
    }
    let desc = {
        let table = process.shared.descriptors.lock();
        let Some(entry) = table.get_entry(fd) else {
            return errno(EBADF);
        };
        match &entry.descriptor {
            FileDescriptor::NsFd(nsfd) => SetnsTarget::Ns(*nsfd),
            FileDescriptor::PidFd(pidfd) => SetnsTarget::Pid(pidfd.clone()),
            _ => return errno(EINVAL),
        }
    };

    let single_threaded = process.shared.threads.lock().live_count() <= 1;
    let fs_shared = Arc::strong_count(&process.shared.root) > 1;
    let caller_user_ns = process.user_ns();
    let caller_creds = process.credentials.lock().clone();
    let caller_pid_ns = process.shared.pids.clone();

    match desc {
        SetnsTarget::Ns(nsfd) => {
            if nstype != 0 && nstype != nsfd.kind().clone_flag() {
                return errno(EINVAL);
            }
            if matches!(nsfd.kind(), NamespaceKind::User | NamespaceKind::Mount)
                && (!single_threaded || fs_shared)
            {
                return errno(EINVAL);
            }
            let outcome = match system.setns_namespace(
                nsfd.kind(),
                nsfd.id(),
                &caller_creds,
                &caller_user_ns,
                &caller_pid_ns,
            ) {
                Ok(outcome) => outcome,
                Err(err) => return errno(err),
            };
            apply_setns_outcome(process, nsfd.kind().clone_flag(), outcome);
            0
        }
        SetnsTarget::Pid(pidfd) => {
            if nstype == 0 || (nstype & !SUPPORTED_CLONE_NEW_FLAGS) != 0 {
                return errno(EINVAL);
            }
            if (nstype & (CLONE_NEWUSER | CLONE_NEWNS) != 0) && (!single_threaded || fs_shared) {
                return errno(EINVAL);
            }
            let outcome = match system.setns_pidfd(
                pidfd.namespace_id(),
                pidfd.pid(),
                nstype,
                &caller_creds,
                &caller_user_ns,
                &caller_pid_ns,
            ) {
                Ok(outcome) => outcome,
                Err(err) => return errno(err),
            };
            apply_setns_outcome(process, nstype, outcome);
            0
        }
    }
}

enum SetnsTarget {
    Ns(helios_unix::NsFd),
    Pid(helios_unix::PidFd),
}

fn apply_setns_outcome<R: Resources>(process: &mut Process<R>, nstype: u64, outcome: SetnsOutcome) {
    match outcome {
        SetnsOutcome::Applied => {
            if nstype & CLONE_NEWNS != 0 {
                *process.shared.cwd.lock() = String::from("/");
                *process.shared.root.lock() = String::from("/");
            }
        }
        SetnsOutcome::User(new_user_ns) => {
            let mut creds = process.credentials.lock();
            apply_new_userns_caps(&mut creds, &new_user_ns);
            *process.user_ns.lock() = new_user_ns;
        }
        SetnsOutcome::Pid(new_pid_ns) => {
            *process.shared.pid_ns_for_children.lock() = new_pid_ns;
        }
        SetnsOutcome::Multiple { user, pid } => {
            if let Some(new_user_ns) = user {
                let mut creds = process.credentials.lock();
                apply_new_userns_caps(&mut creds, &new_user_ns);
                *process.user_ns.lock() = new_user_ns;
            }
            if let Some(new_pid_ns) = pid {
                *process.shared.pid_ns_for_children.lock() = new_pid_ns;
            }
            if nstype & CLONE_NEWNS != 0 {
                *process.shared.cwd.lock() = String::from("/");
                *process.shared.root.lock() = String::from("/");
            }
        }
    }
}

async fn read_optional_c_string<M: UserMemory>(
    memory: &M,
    ptr: u64,
) -> Result<Option<String>, u64> {
    if ptr == 0 {
        return Ok(None);
    }
    read_user_path(memory, ptr).await.map(Some)
}

/// `mount(source, target, filesystemtype, mountflags, data)`
/// (`fs/namespace.c` `do_mount`, Linux v6.12).
pub(super) async fn mount<R: Resources, M: UserMemory, F: Filesystem<R>>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &M,
    fs: &mut F,
) -> u64 {
    let [source_ptr, target_ptr, fstype_ptr, raw_flags, data_ptr, _] = args;
    // Strip legacy Linux magic prefix `MS_MGC_VAL` if present (`fs/namespace.c`).
    let flags = if (raw_flags & MS_MGC_MSK) == MS_MGC_VAL {
        raw_flags & !MS_MGC_MSK
    } else {
        raw_flags
    };

    let target = match read_user_path(memory, target_ptr).await {
        Ok(path) => path,
        Err(err) => return err,
    };
    let source = match read_optional_c_string(memory, source_ptr).await {
        Ok(s) => s,
        Err(err) => return err,
    };
    let fstype = match read_optional_c_string(memory, fstype_ptr).await {
        Ok(s) => s,
        Err(err) => return err,
    };
    let data = match read_optional_c_string(memory, data_ptr).await {
        Ok(s) => s,
        Err(err) => return err,
    };

    let cwd = process.shared.cwd.lock().clone();
    let creds = process.credentials.lock().clone();
    let user_ns = process.user_ns();

    match fs
        .mount(
            source.as_deref(),
            &target,
            fstype.as_deref(),
            flags,
            data.as_deref(),
            &cwd,
            &creds,
            &user_ns,
        )
        .await
    {
        Ok(()) => 0,
        Err(err) => fs_errno(err),
    }
}

/// `umount2(target, flags)` (`fs/namespace.c` `ksys_umount`, Linux v6.12).
pub(super) async fn umount2<R: Resources, M: UserMemory, F: Filesystem<R>>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &M,
    fs: &mut F,
) -> u64 {
    let target_ptr = args[0];
    let flags = u64::from(args[1] as u32);
    let known = MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW;
    if flags & !known != 0 {
        return errno(EINVAL);
    }
    if (flags & MNT_EXPIRE != 0) && (flags & (MNT_FORCE | MNT_DETACH) != 0) {
        return errno(EINVAL);
    }
    let target = match read_user_path(memory, target_ptr).await {
        Ok(path) => path,
        Err(err) => return err,
    };
    let cwd = process.shared.cwd.lock().clone();
    let creds = process.credentials.lock().clone();
    let user_ns = process.user_ns();

    match fs.umount2(&target, flags, &cwd, &creds, &user_ns).await {
        Ok(()) => 0,
        Err(err) => fs_errno(err),
    }
}

/// `pivot_root(new_root, put_old)` (`fs/namespace.c` `SYSCALL_DEFINE2(pivot_root)`,
/// Linux v6.12).
pub(super) async fn pivot_root<R: Resources, M: UserMemory, F: Filesystem<R>>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &M,
    fs: &mut F,
) -> u64 {
    let [new_root_ptr, put_old_ptr, ..] = args;
    let new_root = match read_user_path(memory, new_root_ptr).await {
        Ok(path) => path,
        Err(err) => return err,
    };
    let put_old = match read_user_path(memory, put_old_ptr).await {
        Ok(path) => path,
        Err(err) => return err,
    };
    let cwd = process.shared.cwd.lock().clone();
    let creds = process.credentials.lock().clone();
    let user_ns = process.user_ns();

    match fs
        .pivot_root(&new_root, &put_old, &cwd, &creds, &user_ns)
        .await
    {
        Ok(()) => {
            *process.shared.cwd.lock() = String::from("/");
            *process.shared.root.lock() = String::from("/");
            0
        }
        Err(err) => fs_errno(err),
    }
}
