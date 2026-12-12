//! Namespace file descriptors opened from `/proc/<pid>/ns/*` for `setns(2)`
//! (`fs/nsfs.c`, Linux v6.12).
//!
//! # Concurrency contract
//!
//! [`NamespaceKind`] and [`NsFd`] are plain immutable values (`Copy`/`Clone`),
//! read lock-free across processors.

/// Linux namespace kind represented by `/proc/<pid>/ns/<name>` and `setns(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NamespaceKind {
    /// User namespace (`CLONE_NEWUSER`, `/proc/<pid>/ns/user`).
    User,
    /// PID namespace (`CLONE_NEWPID`, `/proc/<pid>/ns/pid` or `pid_for_children`).
    Pid,
    /// Mount namespace (`CLONE_NEWNS`, `/proc/<pid>/ns/mnt`).
    Mount,
    /// Network namespace (`CLONE_NEWNET`, `/proc/<pid>/ns/net`).
    Net,
    /// IPC namespace (`CLONE_NEWIPC`, `/proc/<pid>/ns/ipc`).
    Ipc,
    /// UTS namespace (`CLONE_NEWUTS`, `/proc/<pid>/ns/uts`).
    Uts,
}

impl NamespaceKind {
    // Linux UAPI `include/uapi/linux/sched.h`.
    pub const CLONE_NEWNS: u64 = 0x0002_0000;
    pub const CLONE_NEWUTS: u64 = 0x0400_0000;
    pub const CLONE_NEWIPC: u64 = 0x0800_0000;
    pub const CLONE_NEWUSER: u64 = 0x1000_0000;
    pub const CLONE_NEWPID: u64 = 0x2000_0000;
    pub const CLONE_NEWNET: u64 = 0x4000_0000;

    /// Corresponding `CLONE_NEW*` bit for `setns(2)` `nstype` matching.
    pub const fn clone_flag(self) -> u64 {
        match self {
            Self::User => Self::CLONE_NEWUSER,
            Self::Pid => Self::CLONE_NEWPID,
            Self::Mount => Self::CLONE_NEWNS,
            Self::Net => Self::CLONE_NEWNET,
            Self::Ipc => Self::CLONE_NEWIPC,
            Self::Uts => Self::CLONE_NEWUTS,
        }
    }

    /// Parses a single `CLONE_NEW*` bit into a [`NamespaceKind`].
    pub const fn from_clone_flag(flag: u64) -> Option<Self> {
        match flag {
            Self::CLONE_NEWUSER => Some(Self::User),
            Self::CLONE_NEWPID => Some(Self::Pid),
            Self::CLONE_NEWNS => Some(Self::Mount),
            Self::CLONE_NEWNET => Some(Self::Net),
            Self::CLONE_NEWIPC => Some(Self::Ipc),
            Self::CLONE_NEWUTS => Some(Self::Uts),
            _ => None,
        }
    }

    /// Entry name under `/proc/<pid>/ns/` and prefix of its symlink target
    /// (`"<name>:[<inode>]"`).
    pub const fn proc_name(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Pid => "pid",
            Self::Mount => "mnt",
            Self::Net => "net",
            Self::Ipc => "ipc",
            Self::Uts => "uts",
        }
    }

    /// Parses a `/proc/<pid>/ns/<entry>` name (excluding `pid_for_children`).
    pub fn from_proc_name(name: &str) -> Option<Self> {
        match name {
            "user" => Some(Self::User),
            "pid" => Some(Self::Pid),
            "mnt" => Some(Self::Mount),
            "net" => Some(Self::Net),
            "ipc" => Some(Self::Ipc),
            "uts" => Some(Self::Uts),
            _ => None,
        }
    }
}

/// Open `nsfs` namespace file descriptor (`fs/nsfs.c`, Linux v6.12).
///
/// Bound to one container-scoped `(kind, id)` namespace identity so `setns(2)`
/// resolves the target namespace within the caller's root container only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NsFd {
    kind: NamespaceKind,
    id: u64,
}

impl NsFd {
    pub const fn new(kind: NamespaceKind, id: u64) -> Self {
        Self { kind, id }
    }

    pub const fn kind(self) -> NamespaceKind {
        self.kind
    }

    pub const fn id(self) -> u64 {
        self.id
    }
}
