//! Clocks, entropy, identity, resource limits and the machine's
//! description.
//!
//! Every call here is decoded identically on x86-64 and aarch64: the
//! structures they exchange (`struct timespec`, `struct timeval`,
//! `struct rlimit64`, `struct sysinfo`, `struct new_utsname`) have one
//! LP64 layout in both ABIs (uapi/linux/time.h, uapi/linux/resource.h,
//! uapi/linux/sysinfo.h, uapi/linux/utsname.h, with `__kernel_long_t` from
//! uapi/asm-generic/posix_types.h), and `gid_t`/`uid_t` are 32 bits in
//! both. Only the call numbers differ, in [`crate::abi`]. The semantics
//! cited in each function are those of Linux v6.12.
//!
//! The one call that reaches a resource is `clock_settime`: the platform's
//! [`System::set_realtime_nanos`] refuses it unless the process's authority
//! holds the right WASIX's `clock_time_set` needs. Identity values are
//! reported, never authority, and the limits a process may raise are those
//! Linux lets an unprivileged process raise: no right of a process's
//! authority stands for `CAP_SYS_RESOURCE` or `CAP_SYS_NICE`.

use super::*;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::task::Poll;
use helios_unix::DescriptorLimit;

const ESRCH: u64 = 3;

const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// What the platform keeps that these calls report or change. A process
/// calls it only while dispatching one of its own system calls.
pub trait System {
    /// `CLOCK_REALTIME`: nanoseconds since the Unix epoch, as this process
    /// sees them.
    fn realtime_nanos(&self) -> u64;

    /// Sets this process's view of `CLOCK_REALTIME`. Refused when the
    /// process's authority lacks the right to set the wall clock.
    fn set_realtime_nanos(&mut self, nanos: u64) -> Result<(), Denied>;

    /// Nanoseconds the calling thread has been executing: what
    /// `CLOCK_THREAD_CPUTIME_ID` reads.
    fn cpu_nanos(&self) -> u64;

    /// Nanoseconds every thread of the process has been executing: what
    /// `CLOCK_PROCESS_CPUTIME_ID` reads.
    fn process_cpu_nanos(&self) -> u64 {
        self.cpu_nanos()
    }

    /// Kernel/system CPU time for the calling thread in nanoseconds (`getrusage(RUSAGE_THREAD)`).
    fn thread_sys_nanos(&self) -> u64 {
        0
    }

    /// Kernel/system CPU time across every thread of the process in nanoseconds
    /// (`times(2)` and `getrusage(RUSAGE_SELF)`).
    fn process_sys_nanos(&self) -> u64 {
        0
    }

    /// Peak resident set size of this process in KiB (`ru_maxrss` in `getrusage(2)`).
    fn max_rss_kib(&self) -> u64 {
        0
    }

    /// Checks container-level authority for `syslog(2)` (`klogctl`), returning
    /// `Err(Denied)` when the container does not hold diagnostic/syslog rights.
    fn syslog_check_authority(&self) -> Result<(), Denied> {
        Ok(())
    }

    /// Capacity of the kernel log ring in bytes (`SYSLOG_ACTION_SIZE_BUFFER`).
    fn syslog_buffer_size(&self) -> usize {
        65_536
    }

    /// Unread bytes currently available in the kernel log ring (`SYSLOG_ACTION_SIZE_UNREAD`).
    fn syslog_unread_size(&self) -> usize {
        0
    }

    /// Reads up to `max_bytes` from the kernel log ring (`SYSLOG_ACTION_READ*`).
    fn syslog_read(
        &mut self,
        _all: bool,
        _clear: bool,
        _max_bytes: usize,
    ) -> Result<Vec<u8>, Denied> {
        Ok(Vec::new())
    }

    /// Clears the kernel log ring read cursor (`SYSLOG_ACTION_CLEAR`).
    fn syslog_clear(&mut self) -> Result<(), Denied> {
        Ok(())
    }

    /// Online processors available to this process (`sched_getaffinity`).
    fn processor_count(&self) -> u32 {
        1
    }

    /// Fills `output` from the kernel's entropy. Never blocks: the pool is
    /// seeded before any process starts.
    fn fill_random(&mut self, output: &mut [u8]);

    /// Machine memory, in bytes.
    fn memory(&self) -> MemoryTotals;

    /// How many processes the machine runs now.
    fn process_count(&self) -> u32;

    /// What `uname` reports as the kernel's build, up to 64 bytes.
    fn kernel_version(&self) -> &str;

    /// Container's UTS hostname (`uname().nodename`), up to 64 bytes.
    fn hostname(&self) -> UtsField {
        UtsField::UNSET
    }

    /// Container's UTS domain name (`uname().domainname`), up to 64 bytes.
    fn domainname(&self) -> UtsField {
        UtsField::UNSET
    }

    /// Updates this container's UTS hostname (`sethostname`).
    fn set_hostname(&mut self, _name: UtsField) -> Result<(), Denied> {
        Err(Denied)
    }

    /// Updates this container's UTS domain name (`setdomainname`).
    fn set_domainname(&mut self, _name: UtsField) -> Result<(), Denied> {
        Err(Denied)
    }

    /// Issues a synchronous cross-processor memory and instruction-stream
    /// serializing barrier to every other processor currently executing a
    /// native slice in this container (backing `MEMBARRIER_CMD_GLOBAL` and
    /// `MEMBARRIER_CMD_GLOBAL_EXPEDITED` without disturbing parked idle
    /// processors or unrelated containers).
    fn serialize_container_slices(&self) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Checks whether a caller with `(creds, user_ns)` holds `CAP_SYS_ADMIN`
    /// over the calling process's current UTS namespace (`sethostname` /
    /// `setdomainname`, `kernel/sys.c`).
    fn can_set_uts(&self, creds: &Credentials, user_ns: &super::namespace::UserNamespace) -> bool {
        user_ns.root_capable(creds, CAP_SYS_ADMIN)
    }

    /// Applies host-side namespace creation/unsharing (`CLONE_NEWNS`,
    /// `CLONE_NEWNET`, `CLONE_NEWIPC`, `CLONE_NEWUTS`) and registers newly
    /// created user/PID namespaces in the container's namespace registry.
    fn unshare_namespaces(
        &mut self,
        _flags: u64,
        _effective_user_ns: &super::namespace::UserNamespace,
        _new_pid_for_children: Option<&super::PidNamespace>,
    ) -> Result<(), u64> {
        Ok(())
    }

    /// Switches one namespace of the calling process via an open `NsFd`
    /// (`setns(fd, nstype)`).
    fn setns_namespace(
        &mut self,
        _kind: helios_unix::NamespaceKind,
        _ns_id: u64,
        _caller_creds: &Credentials,
        _caller_user_ns: &super::namespace::UserNamespace,
        _caller_pid_ns: &super::PidNamespace,
    ) -> Result<super::namespace::SetnsOutcome, u64> {
        Err(ENOSYS)
    }

    /// Switches one or more namespaces of the calling process via an open
    /// `PidFd` (`setns(pidfd, nstype)`).
    fn setns_pidfd(
        &mut self,
        _pid_ns_id: u64,
        _pid: NonZeroU32,
        _nstype: u64,
        _caller_creds: &Credentials,
        _caller_user_ns: &super::namespace::UserNamespace,
        _caller_pid_ns: &super::PidNamespace,
    ) -> Result<super::namespace::SetnsOutcome, u64> {
        Err(ENOSYS)
    }
}

/// Maximum length of a `struct new_utsname` string field (`__NEW_UTS_LEN` in
/// `include/uapi/linux/utsname.h`), excluding the trailing NUL byte.
pub const UTS_FIELD_MAX: usize = 64;

/// Why a UTS hostname or domain name is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UtsNameError {
    #[error("UTS name exceeds {UTS_FIELD_MAX} bytes")]
    TooLong,
    #[error("UTS name contains a NUL byte")]
    InteriorNul,
}

/// A stack-stored UTS hostname or domain name (`__NEW_UTS_LEN` bytes).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UtsField {
    bytes: [u8; UTS_FIELD_MAX],
    len: u8,
}

impl UtsField {
    /// Linux's default before any hostname or domain name is set (`"(none)"`,
    /// `init/Kconfig` `CONFIG_DEFAULT_HOSTNAME` and `include/linux/uts.h`).
    pub const UNSET: Self = {
        let mut bytes = [0u8; UTS_FIELD_MAX];
        let unset = UNSET_NAME.as_bytes();
        let mut i = 0;
        while i < unset.len() {
            bytes[i] = unset[i];
            i += 1;
        }
        Self {
            bytes,
            len: unset.len() as u8,
        }
    };

    /// Builds a UTS field from raw bytes (as `sethostname` / `setdomainname`
    /// receive, up to [`UTS_FIELD_MAX`] bytes).
    pub fn from_bytes(input: &[u8]) -> Result<Self, UtsNameError> {
        if input.len() > UTS_FIELD_MAX {
            return Err(UtsNameError::TooLong);
        }
        let mut bytes = [0u8; UTS_FIELD_MAX];
        bytes[..input.len()].copy_from_slice(input);
        Ok(Self {
            bytes,
            len: input.len() as u8,
        })
    }

    /// Builds a UTS field from a configured name string. Empty becomes
    /// [`Self::UNSET`].
    pub fn from_configured(name: &str) -> Result<Self, UtsNameError> {
        if name.is_empty() {
            return Ok(Self::UNSET);
        }
        if name.as_bytes().contains(&0) {
            return Err(UtsNameError::InteriorNul);
        }
        Self::from_bytes(name.as_bytes())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl Default for UtsField {
    fn default() -> Self {
        Self::UNSET
    }
}

impl core::fmt::Debug for UtsField {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match core::str::from_utf8(self.as_bytes()) {
            Ok(text) => formatter.debug_tuple("UtsField").field(&text).finish(),
            Err(_) => formatter
                .debug_tuple("UtsField")
                .field(&self.as_bytes())
                .finish(),
        }
    }
}

/// The machine's memory as `sysinfo` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryTotals {
    pub total_bytes: u64,
    pub free_bytes: u64,
}

/// The Linux release whose UAPI this crate decodes: every number and layout
/// cited here is that release's, so it is what `uname` reports.
pub const RELEASE: &str = "6.12.0";

// Linux init/Kconfig `CONFIG_DEFAULT_HOSTNAME` and include/linux/uts.h
// `UTS_DOMAINNAME`: what a machine reports before either is set. Helios
// has neither a host name nor a domain name to set.
const UNSET_NAME: &str = "(none)";

/// Linux's own ceiling on `RLIMIT_NOFILE`'s hard value: the default of the
/// `fs.nr_open` sysctl (fs/file.c `sysctl_nr_open`).
pub const NR_OPEN_DEFAULT: u64 = 1024 * 1024;

// uapi/linux/fs.h: the soft limit a process starts with and the hard limit
// its table of descriptors is bounded by when nothing raised it.
const INR_OPEN_MAX: u64 = 4096;

// uapi/linux/resource.h `_STK_LIM`, `MLOCK_LIMIT` and `MQ_BYTES_MAX`
// (include/uapi/linux/mqueue.h), which INIT_RLIMITS (asm-generic/resource.h)
// starts the init task with.
const STACK_LIMIT: u64 = 8 * 1024 * 1024;
const MEMLOCK_LIMIT: u64 = 8 * 1024 * 1024;
const MSGQUEUE_LIMIT: u64 = 819_200;

// kernel/fork.c `set_max_threads`: the thread count is bounded so thread
// structures take an eighth of memory at THREAD_SIZE (16 KiB on x86-64 and
// arm64), within MIN_THREADS and MAX_THREADS (FUTEX_TID_MASK).
const THREAD_SIZE: u64 = 16 * 1024;
const MIN_THREADS: u64 = 20;
const MAX_THREADS: u64 = 0x3fff_ffff;

/// `RLIM_INFINITY`: uapi/asm-generic/resource.h.
pub const RLIM_INFINITY: u64 = !0;

/// A resource limit, soft and hard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rlimit {
    pub current: u64,
    pub maximum: u64,
}

impl Rlimit {
    const UNLIMITED: Self = Self {
        current: RLIM_INFINITY,
        maximum: RLIM_INFINITY,
    };
}

/// A resource `prlimit64` names, numbered as uapi/asm-generic/resource.h
/// numbers it (identical on x86-64 and aarch64).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    Cpu,
    Fsize,
    Data,
    Stack,
    Core,
    Rss,
    Nproc,
    Nofile,
    Memlock,
    As,
    Locks,
    Sigpending,
    Msgqueue,
    Nice,
    Rtprio,
    Rttime,
}

impl Resource {
    /// In Linux's numbering order, so a resource's number is its index.
    const ALL: [Self; 16] = [
        Self::Cpu,
        Self::Fsize,
        Self::Data,
        Self::Stack,
        Self::Core,
        Self::Rss,
        Self::Nproc,
        Self::Nofile,
        Self::Memlock,
        Self::As,
        Self::Locks,
        Self::Sigpending,
        Self::Msgqueue,
        Self::Nice,
        Self::Rtprio,
        Self::Rttime,
    ];

    /// The resource Linux numbers `number`; `None` from `RLIM_NLIMITS` up.
    pub fn from_number(number: u32) -> Option<Self> {
        Self::ALL.get(number as usize).copied()
    }
}

/// A process's real, effective and saved ID of one kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ids {
    pub real: u32,
    pub effective: u32,
    pub saved: u32,
}

/// Linux capability bit positions (`include/uapi/linux/capability.h`, Linux
/// v6.12). Capabilities apply inside a container and only narrow the
/// container's `ProcessAuthority`, never widen it.
pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_FSETID: u32 = 4;
pub const CAP_KILL: u32 = 5;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SETPCAP: u32 = 8;
pub const CAP_NET_BIND_SERVICE: u32 = 10;
pub const CAP_NET_BROADCAST: u32 = 11;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;
pub const CAP_SYS_CHROOT: u32 = 18;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_NICE: u32 = 23;
pub const CAP_SYS_RESOURCE: u32 = 24;
pub const CAP_SYS_TIME: u32 = 25;
pub const CAP_MKNOD: u32 = 27;
pub const CAP_SETFCAP: u32 = 31;
pub const CAP_SYSLOG: u32 = 34;
pub const CAP_LAST_CAP: u32 = 40;
pub const CAP_FULL_SET: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;

/// Process Linux capability sets (`include/linux/cred.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxCapabilities {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
    pub bounding: u64,
    pub ambient: u64,
}

impl LinuxCapabilities {
    /// Capabilities a process starts with for effective UID `euid`
    /// (`kernel/cred.c` `init_cred` / `security/commoncap.c`).
    pub const fn for_uid(euid: u32) -> Self {
        if euid == 0 {
            Self {
                effective: CAP_FULL_SET,
                permitted: CAP_FULL_SET,
                inheritable: 0,
                bounding: CAP_FULL_SET,
                ambient: 0,
            }
        } else {
            Self {
                effective: 0,
                permitted: 0,
                inheritable: 0,
                bounding: CAP_FULL_SET,
                ambient: 0,
            }
        }
    }

    pub const fn has_effective(self, cap: u32) -> bool {
        cap <= CAP_LAST_CAP && (self.effective & (1u64 << cap)) != 0
    }

    /// Clamps every capability set to `ceiling` (bounded by [`CAP_FULL_SET`]).
    pub const fn clamp(&mut self, ceiling: u64) {
        let mask = ceiling & CAP_FULL_SET;
        self.effective &= mask;
        self.permitted &= mask;
        self.inheritable &= mask;
        self.bounding &= mask;
        self.ambient &= mask;
    }

    /// `security/commoncap.c` `cap_emulate_setxuid`: drops capabilities when
    /// transitioning from namespace UID 0 (`root_kuid`) to all non-zero UIDs,
    /// and adjusts the effective set on `euid` transitions between `root_kuid`
    /// and non-root.
    fn emulate_setxuid(&mut self, old: Ids, new: Ids, root_kuid: Option<u32>, keep_caps: bool) {
        let is_root = |id: u32| root_kuid.is_some_and(|r| id == r);
        let had_root = is_root(old.real) || is_root(old.effective) || is_root(old.saved);
        let all_nonzero = !is_root(new.real) && !is_root(new.effective) && !is_root(new.saved);
        if had_root && all_nonzero {
            if !keep_caps {
                self.permitted = 0;
                self.effective = 0;
            }
            // `security/commoncap.c` `cap_emulate_setxuid`: ambient capabilities
            // are always cleared on a root -> non-root transition, even when
            // `PR_SET_KEEPCAPS` is active.
            self.ambient = 0;
        }
        if is_root(old.effective) && !is_root(new.effective) {
            self.effective = 0;
        } else if !is_root(old.effective) && is_root(new.effective) {
            self.effective = self.permitted;
        }
    }
}

impl Default for LinuxCapabilities {
    fn default() -> Self {
        Self::for_uid(0)
    }
}

/// The user/group IDs and Linux capabilities of a process inside its container.
/// Linux's permission model only narrows the container's `ProcessAuthority`,
/// never widens it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credentials {
    pub user: Ids,
    pub group: Ids,
    pub supplementary_groups: Vec<u32>,
    pub capabilities: LinuxCapabilities,
    /// `PR_SET_NO_NEW_PRIVS` one-way latch (`include/linux/sched.h`
    /// `PF_NO_NEW_PRIVS`): once set, inherited across `fork`/`clone`/`execve`
    /// and suppresses set-id and file-capability elevation on `execve`.
    pub no_new_privs: bool,
    /// `PR_SET_KEEPCAPS` (`include/uapi/linux/securebits.h` `SECURE_KEEP_CAPS`):
    /// retains permitted capabilities when transitioning all UIDs away from 0,
    /// and is always cleared across `execve` (`security/commoncap.c`).
    pub keep_caps: bool,
}

impl Default for Credentials {
    fn default() -> Self {
        Self::root()
    }
}

/// Maximum number of supplementary groups a process may hold
/// (`include/uapi/linux/limits.h` `NGROUPS_MAX`).
pub const NGROUPS_MAX: usize = 65_536;

/// Why a configured [`Credentials`] value was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CredentialsError {
    #[error("invalid user ID (u32::MAX is reserved by Linux)")]
    InvalidUid,
    #[error("invalid group ID (u32::MAX is reserved by Linux)")]
    InvalidGid,
    #[error("supplementary group list contains invalid group ID (u32::MAX is reserved by Linux)")]
    InvalidSupplementaryGid,
    #[error("supplementary group count {count} exceeds Linux NGROUPS_MAX ({NGROUPS_MAX})")]
    TooManySupplementaryGroups { count: usize },
}

impl Credentials {
    /// Root credentials (`uid 0`, `gid 0`, full Linux capability set bounded by
    /// the container's `ProcessAuthority`).
    pub fn root() -> Self {
        Self::for_ids(0, 0, Vec::new())
    }

    /// Validates and builds credentials with real/effective/saved UID = `uid`,
    /// GID = `gid`, `supplementary_groups`, and capabilities derived from `uid`.
    ///
    /// Refuses Linux's reserved `u32::MAX` sentinel and lists exceeding
    /// [`NGROUPS_MAX`].
    pub fn try_for_ids(
        uid: u32,
        gid: u32,
        supplementary_groups: Vec<u32>,
    ) -> Result<Self, CredentialsError> {
        if uid == u32::MAX {
            return Err(CredentialsError::InvalidUid);
        }
        if gid == u32::MAX {
            return Err(CredentialsError::InvalidGid);
        }
        if supplementary_groups.len() > NGROUPS_MAX {
            return Err(CredentialsError::TooManySupplementaryGroups {
                count: supplementary_groups.len(),
            });
        }
        if supplementary_groups.contains(&u32::MAX) {
            return Err(CredentialsError::InvalidSupplementaryGid);
        }
        Ok(Self {
            user: Ids {
                real: uid,
                effective: uid,
                saved: uid,
            },
            group: Ids {
                real: gid,
                effective: gid,
                saved: gid,
            },
            supplementary_groups,
            capabilities: LinuxCapabilities::for_uid(uid),
            no_new_privs: false,
            keep_caps: false,
        })
    }

    /// Credentials with real/effective/saved UID = `uid`, GID = `gid`,
    /// `supplementary_groups`, and capabilities derived from `uid`.
    ///
    /// Panics if `uid`, `gid`, or `supplementary_groups` violates Linux's
    /// credential invariants; untrusted input must use [`Self::try_for_ids`].
    pub fn for_ids(uid: u32, gid: u32, supplementary_groups: Vec<u32>) -> Self {
        Self::try_for_ids(uid, gid, supplementary_groups)
            .expect("trusted credentials satisfy Linux ID invariants")
    }

    /// Whether `gid` matches the effective GID or any supplementary group
    /// (`kernel/groups.c` `in_group_p`).
    pub fn in_group(&self, gid: u32) -> bool {
        self.group.effective == gid || self.supplementary_groups.contains(&gid)
    }

    /// Temporary credential override used by `access(2)` / `faccessat(2)`
    /// without `AT_EACCESS` (`fs/open.c` `do_faccessat`, Linux v6.12): uses
    /// real UID/GID and resets effective capabilities to permitted when real
    /// UID is 0 or empty otherwise.
    pub fn for_real_access(&self) -> Self {
        let mut out = self.clone();
        out.user.effective = self.user.real;
        out.group.effective = self.group.real;
        out.capabilities.effective = if self.user.real == 0 {
            self.capabilities.permitted
        } else {
            0
        };
        out
    }
}

/// What a process starts with that its launcher decides.
#[derive(Clone)]
pub struct Start {
    pub credentials: Credentials,
    /// The machine's memory, which sizes `RLIMIT_NPROC` and
    /// `RLIMIT_SIGPENDING` as Linux's `fork_init` does.
    pub memory_bytes: u64,
    /// The highest hard `RLIMIT_NOFILE` a process may set: the operator's
    /// `fs.nr_open`.
    pub open_files_ceiling: u64,
    /// Shared futex wait table for this process's address space.
    pub futex: helios_unix::FutexTable,
    /// Container-local PID namespace shared by processes and threads in one
    /// container. When `None`, the process uses a private standalone namespace.
    pub pids: Option<super::PidNamespace>,
    /// Container-local user namespace. When `None`, a root user namespace with
    /// full capability ceiling is created.
    pub user_ns: Option<super::namespace::UserNamespace>,
    /// Distinct process-memory identity for futex scoping; when `None`,
    /// derived from the process ID.
    pub memory_id: Option<u64>,
    /// Initial current working directory inside the container root. Defaults to `"/"`.
    pub cwd: Option<alloc::string::String>,
}

impl Default for Start {
    fn default() -> Self {
        Self {
            credentials: Credentials::default(),
            memory_bytes: 0,
            open_files_ceiling: NR_OPEN_DEFAULT,
            futex: helios_unix::FutexTable::new(),
            pids: None,
            user_ns: None,
            memory_id: None,
            cwd: None,
        }
    }
}

/// Accumulated CPU and peak-RSS accounting for `times(2)`, `getrusage(2)`,
/// `wait4(2)`, and `waitid(2)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuUsage {
    pub user_nanos: u64,
    pub sys_nanos: u64,
    pub max_rss_kib: u64,
}

impl CpuUsage {
    pub fn accumulate(&mut self, child: Self) {
        self.user_nanos = self.user_nanos.saturating_add(child.user_nanos);
        self.sys_nanos = self.sys_nanos.saturating_add(child.sys_nanos);
        self.max_rss_kib = self.max_rss_kib.max(child.max_rss_kib);
    }

    /// Encodes LP64 `struct rusage` (`include/uapi/linux/resource.h`, 144 bytes,
    /// identical on x86-64 and aarch64).
    pub fn encode_rusage(self) -> [u8; 144] {
        let mut out = [0u8; 144];
        let u_sec = (self.user_nanos / NANOS_PER_SECOND) as i64;
        let u_usec = ((self.user_nanos % NANOS_PER_SECOND) / 1_000) as i64;
        let s_sec = (self.sys_nanos / NANOS_PER_SECOND) as i64;
        let s_usec = ((self.sys_nanos % NANOS_PER_SECOND) / 1_000) as i64;
        out[0..8].copy_from_slice(&u_sec.to_le_bytes());
        out[8..16].copy_from_slice(&u_usec.to_le_bytes());
        out[16..24].copy_from_slice(&s_sec.to_le_bytes());
        out[24..32].copy_from_slice(&s_usec.to_le_bytes());
        out[32..40].copy_from_slice(&(self.max_rss_kib as i64).to_le_bytes());
        out
    }
}

/// The process-wide state these calls read and change, apart from the
/// descriptor table whose limit is `RLIMIT_NOFILE`'s soft value.
#[derive(Clone, Debug)]
pub(super) struct Attributes {
    values: [Rlimit; 16],
    open_files_ceiling: u64,
    pub(super) umask: u32,
    pub(super) nice: i32,
    pub(super) personality: u32,
    pub(super) dumpable: u8,
}

impl Attributes {
    pub(super) fn new(start: Start, open_files: DescriptorLimit) -> Self {
        // asm-generic/resource.h INIT_RLIMITS.
        let mut values = [Rlimit::UNLIMITED; 16];
        let max_threads = (start.memory_bytes / (THREAD_SIZE * 8)).clamp(MIN_THREADS, MAX_THREADS);
        let threads = Rlimit {
            current: max_threads / 2,
            maximum: max_threads / 2,
        };
        let open_files = open_files.get() as u64;
        values[Resource::Stack as usize] = Rlimit {
            current: STACK_LIMIT,
            maximum: RLIM_INFINITY,
        };
        values[Resource::Core as usize] = Rlimit {
            current: 0,
            maximum: RLIM_INFINITY,
        };
        values[Resource::Nproc as usize] = threads;
        values[Resource::Nofile as usize] = Rlimit {
            current: open_files,
            maximum: INR_OPEN_MAX.max(open_files),
        };
        values[Resource::Memlock as usize] = Rlimit {
            current: MEMLOCK_LIMIT,
            maximum: MEMLOCK_LIMIT,
        };
        values[Resource::Sigpending as usize] = threads;
        values[Resource::Msgqueue as usize] = Rlimit {
            current: MSGQUEUE_LIMIT,
            maximum: MSGQUEUE_LIMIT,
        };
        values[Resource::Nice as usize] = Rlimit {
            current: 0,
            maximum: 0,
        };
        values[Resource::Rtprio as usize] = Rlimit {
            current: 0,
            maximum: 0,
        };
        Self {
            values,
            open_files_ceiling: start.open_files_ceiling,
            // fs/fs_struct.c `init_fs`.
            umask: 0o022,
            nice: 0,
            personality: 0, // PER_LINUX
            dumpable: 1,    // SUID_DUMP_USER
        }
    }
}

/// Linux maps a nice value onto the one `RLIMIT_NICE` and `getpriority`
/// count in: `20 - nice`, from 40 for -20 down to 1 for 19
/// (include/linux/sched/prio.h `nice_to_rlimit`).
fn nice_to_rlimit(nice: i32) -> u64 {
    (20 - nice) as u64
}

impl<R: Resources> Process<R> {
    /// The limit of `resource`. `RLIMIT_NOFILE`'s soft value is the
    /// descriptor table's own limit, so a table whose owner sets it and a
    /// program that sets it through a call agree.
    pub fn limit(&self, resource: Resource) -> Rlimit {
        let mut limit = self.shared.attributes.lock().values[resource as usize];
        if resource == Resource::Nofile {
            limit.current = self.shared.descriptors.lock().limit.get() as u64;
        }
        limit
    }

    /// kernel/sys.c `do_prlimit`: the old limit, after `new` replaced it.
    fn set_limit(&mut self, resource: u32, new: Option<Rlimit>) -> Result<Rlimit, u64> {
        let resource = Resource::from_number(resource).ok_or(EINVAL)?;
        let mut attributes = self.shared.attributes.lock();
        let mut old = attributes.values[resource as usize];
        if resource == Resource::Nofile {
            old.current = self.shared.descriptors.lock().limit.get() as u64;
        }
        let Some(new) = new else { return Ok(old) };
        if new.current > new.maximum {
            return Err(EINVAL);
        }
        if resource == Resource::Nofile && new.maximum > attributes.open_files_ceiling {
            return Err(EPERM);
        }
        // Raising a hard limit is `CAP_SYS_RESOURCE`'s, which no right of a
        // process's authority names: the refusal an unprivileged Linux
        // process meets.
        if new.maximum > old.maximum {
            return Err(EPERM);
        }
        attributes.values[resource as usize] = new;
        if resource == Resource::Nofile {
            // The soft value is the table's; bounded by the ceiling above.
            self.shared.descriptors.lock().limit = DescriptorLimit::new(new.current as usize);
        }
        Ok(old)
    }

    /// Whether `pid` names this process or one of its threads: 0 is the
    /// caller.
    fn names_self(&self, pid: i32) -> bool {
        pid == 0
            || u64::try_from(pid).is_ok_and(|pid| {
                pid == self.shared.identity.id().get()
                    || u32::try_from(pid).is_ok_and(|tid| self.shared.threads.lock().contains(tid))
            })
    }
}

fn timespec(nanos: u64) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&(nanos / NANOS_PER_SECOND).to_le_bytes());
    bytes[8..].copy_from_slice(&(nanos % NANOS_PER_SECOND).to_le_bytes());
    bytes
}

async fn write_result<M: UserMemory>(memory: &mut M, address: u64, bytes: &[u8]) -> u64 {
    match memory.write(address, bytes).await {
        Ok(()) => 0,
        Err(_) => errno(EFAULT),
    }
}

/// What a `clockid_t` reads, or `None` where Linux has no clock of that
/// number the kernel can serve (kernel/time/posix-timers.c `posix_clocks`).
/// The alarm clocks answer `EINVAL` without a wake-capable real-time clock
/// device, which Helios does not have; the auxiliary clocks (`CLOCK_AUX`,
/// 16 to 23) answer as on a kernel built without `CONFIG_POSIX_AUX_CLOCKS`,
/// whose table ends at `CLOCK_TAI`; and a negative ID names a CPU-time
/// clock of a process or a dynamic POSIX clock, neither of which exists
/// here.
enum ClockSource {
    Realtime,
    Monotonic,
    ProcessCpuTime,
    ThreadCpuTime,
}

fn clock_source(id: u64) -> Option<ClockSource> {
    // uapi/linux/time.h CLOCK_*; the argument is an `int`.
    match id as u32 as i32 {
        0 | 5 | 11 => Some(ClockSource::Realtime), // REALTIME, REALTIME_COARSE, TAI
        1 | 4 | 6 | 7 => Some(ClockSource::Monotonic), // MONOTONIC, _RAW, _COARSE, BOOTTIME
        2 => Some(ClockSource::ProcessCpuTime),    // PROCESS_CPUTIME_ID
        3 => Some(ClockSource::ThreadCpuTime),     // THREAD_CPUTIME_ID
        _ => None,
    }
}

pub(super) async fn clock_gettime<M: UserMemory, O: Clock + System>(
    args: [u64; 6],
    memory: &mut M,
    output: &O,
) -> u64 {
    let nanos = match clock_source(args[0]) {
        None => return errno(EINVAL),
        // CLOCK_TAI differs from the real-time clock by the TAI offset,
        // which is zero until something sets it, and nothing here does.
        Some(ClockSource::Realtime) => output.realtime_nanos(),
        Some(ClockSource::Monotonic) => output.now_nanos(),
        Some(ClockSource::ProcessCpuTime) => output.process_cpu_nanos(),
        Some(ClockSource::ThreadCpuTime) => output.cpu_nanos(),
    };
    write_result(memory, args[1], &timespec(nanos)).await
}

pub(super) async fn clock_getres<M: UserMemory>(args: [u64; 6], memory: &mut M) -> u64 {
    if clock_source(args[0]).is_none() {
        return errno(EINVAL);
    }
    // A null `tp` asks only whether the clock exists (clock_getres(2)).
    if args[1] == 0 {
        return 0;
    }
    // Every clock here is read at the platform's full tick resolution and
    // answers hrtimer_resolution, which Linux reports as 1 ns with
    // high-resolution timers; the coarse clocks are read as finely as the
    // others.
    write_result(memory, args[1], &timespec(1)).await
}

pub(super) async fn clock_settime<M: UserMemory, O: System>(
    args: [u64; 6],
    has_cap_sys_time: bool,
    memory: &mut M,
    output: &mut O,
) -> u64 {
    // Only CLOCK_REALTIME (0) has a setter (`clock_set`); every other
    // clock answers EINVAL, as does one that does not exist.
    if args[0] as u32 != 0 {
        return errno(EINVAL);
    }
    let mut bytes = [0; 16];
    if memory.read(args[1], &mut bytes).await.is_err() {
        return errno(EFAULT);
    }
    let seconds = i64::from_le_bytes(bytes[..8].try_into().unwrap());
    let nanoseconds = u64::from_le_bytes(bytes[8..].try_into().unwrap());
    // include/linux/time64.h `timespec64_valid_settod`: no date before the
    // epoch, a normalized nanosecond count, and a second count that leaves
    // thirty years of uptime before ktime_t overflows
    // (`TIME_SETTOD_SEC_MAX`).
    const SETTOD_SECONDS_MAX: i64 = (i64::MAX / NANOS_PER_SECOND as i64) - 30 * 365 * 24 * 3600;
    if seconds < 0 || nanoseconds >= NANOS_PER_SECOND || seconds >= SETTOD_SECONDS_MAX {
        return errno(EINVAL);
    }
    // Linux narrows inside the container first (`CAP_SYS_TIME`), then the
    // container's `ProcessAuthority` (`SetWallClockCap`) bounds even uid 0.
    if !has_cap_sys_time {
        return errno(EPERM);
    }
    let nanos = seconds as u64 * NANOS_PER_SECOND + nanoseconds;
    match output.set_realtime_nanos(nanos) {
        Ok(()) => 0,
        // cap_settime: `CAP_SYS_TIME`.
        Err(Denied) => errno(EPERM),
    }
}

pub(super) async fn gettimeofday<M: UserMemory, O: System>(
    args: [u64; 6],
    memory: &mut M,
    output: &O,
) -> u64 {
    if args[0] != 0 {
        let nanos = output.realtime_nanos();
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&(nanos / NANOS_PER_SECOND).to_le_bytes());
        bytes[8..].copy_from_slice(&(nanos % NANOS_PER_SECOND / 1000).to_le_bytes());
        if memory.write(args[0], &bytes).await.is_err() {
            return errno(EFAULT);
        }
    }
    if args[1] != 0 {
        // `sys_tz`: zero minutes west and no daylight-saving correction
        // until something sets the zone, which no call here does.
        return write_result(memory, args[1], &[0; 8]).await;
    }
    0
}

pub(super) async fn time<M: UserMemory, O: System>(
    args: [u64; 6],
    memory: &mut M,
    output: &O,
) -> u64 {
    let seconds = output.realtime_nanos() / NANOS_PER_SECOND;
    if args[0] != 0 && memory.write(args[0], &seconds.to_le_bytes()).await.is_err() {
        return errno(EFAULT);
    }
    seconds
}

/// Yields to the executor once, so a long call does not hold its processor
/// the way Linux's `cond_resched` keeps a long `getrandom` from doing.
pub(super) async fn yield_now() {
    let mut yielded = false;
    poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

pub(super) async fn getrandom<M: UserMemory, O: System>(
    args: [u64; 6],
    memory: &mut M,
    output: &mut O,
) -> u64 {
    // uapi/linux/random.h: GRND_NONBLOCK, GRND_RANDOM, GRND_INSECURE.
    const NONBLOCK_RANDOM_INSECURE: u32 = 1 | 2 | 4;
    const RANDOM: u32 = 2;
    const INSECURE: u32 = 4;
    let flags = args[2] as u32;
    if flags & !NONBLOCK_RANDOM_INSECURE != 0 || flags & (RANDOM | INSECURE) == RANDOM | INSECURE {
        return errno(EINVAL);
    }
    // The pool is seeded before a process starts, so GRND_NONBLOCK never
    // meets an unready one, and GRND_RANDOM and GRND_INSECURE read the
    // same generator as plain getrandom has since Linux 5.6.
    // `import_ubuf` bounds the count at MAX_RW_COUNT.
    let count = args[1].min(MAX_RW_COUNT);
    if args[0].checked_add(count).is_none() {
        return errno(EFAULT);
    }
    // drivers/char/random.c `get_random_bytes_user` copies a page at a
    // time and gives the processor up between pages.
    const PAGES_PER_TURN: u64 = 16;
    let mut buffer = [0; 4096];
    let mut written = 0_u64;
    while written < count {
        let address = args[0] + written;
        let page_remaining = buffer.len() - (address as usize & (buffer.len() - 1));
        let size = (count - written).min(page_remaining as u64) as usize;
        output.fill_random(&mut buffer[..size]);
        if memory.write(address, &buffer[..size]).await.is_err() {
            // The bytes already copied stand; EFAULT only when none were.
            return if written == 0 { errno(EFAULT) } else { written };
        }
        written += size as u64;
        if (written / buffer.len() as u64).is_multiple_of(PAGES_PER_TURN) && written < count {
            yield_now().await;
        }
    }
    // The generator's state never outlives the call in the buffer.
    buffer.fill(0);
    written
}

pub(super) async fn uname<M: UserMemory, O: System>(
    abi: Abi,
    args: [u64; 6],
    memory: &mut M,
    output: &O,
) -> u64 {
    // uapi/linux/utsname.h `struct new_utsname`: six fields of
    // `__NEW_UTS_LEN + 1` bytes, zero padded. Both ABIs' `uname` is
    // `newuname`. `UTS_MACHINE` is x86_64 and, on a little-endian arm64
    // kernel (arch/arm64/Makefile), aarch64.
    const FIELD: usize = UTS_FIELD_MAX + 1;
    let machine = match abi {
        Abi::X86_64 => "x86_64",
        Abi::Aarch64 => "aarch64",
    };
    let hostname = output.hostname();
    let domainname = output.domainname();
    let fields: [&[u8]; 6] = [
        b"Linux",
        hostname.as_bytes(),
        RELEASE.as_bytes(),
        output.kernel_version().as_bytes(),
        machine.as_bytes(),
        domainname.as_bytes(),
    ];
    let mut bytes = [0; FIELD * 6];
    for (slot, value) in bytes.as_chunks_mut::<FIELD>().0.iter_mut().zip(fields) {
        // The last byte stays zero to terminate the string.
        let length = value.len().min(FIELD - 1);
        slot[..length].copy_from_slice(&value[..length]);
    }
    write_result(memory, args[0], &bytes).await
}

/// `sethostname` and `setdomainname` (`kernel/sys.c`).
pub(super) async fn set_uts_name<M: UserMemory, O: System>(
    operation: Operation,
    has_cap_sys_admin: bool,
    args: [u64; 6],
    memory: &M,
    output: &mut O,
) -> u64 {
    if !has_cap_sys_admin {
        return errno(EPERM);
    }
    let len = args[1] as u32 as i32;
    if !(0..=UTS_FIELD_MAX as i32).contains(&len) {
        return errno(EINVAL);
    }
    let mut buf = [0u8; UTS_FIELD_MAX];
    let len = len as usize;
    if len > 0 && memory.read(args[0], &mut buf[..len]).await.is_err() {
        return errno(EFAULT);
    }
    let field = UtsField::from_bytes(&buf[..len]).expect("len <= UTS_FIELD_MAX");
    let result = match operation {
        Operation::Sethostname => output.set_hostname(field),
        Operation::Setdomainname => output.set_domainname(field),
        _ => unreachable!("not a UTS setter"),
    };
    match result {
        Ok(()) => 0,
        Err(Denied) => errno(EPERM),
    }
}

pub(super) async fn sysinfo<M: UserMemory, O: Clock + System>(
    args: [u64; 6],
    memory: &mut M,
    output: &O,
) -> u64 {
    // uapi/linux/sysinfo.h `struct sysinfo` on LP64: 112 bytes.
    let mut bytes = [0; 112];
    let mut put = |offset: usize, value: u64| {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    };
    // Seconds since boot, rounded up (kernel/sys.c `do_sysinfo`).
    put(0, output.now_nanos().div_ceil(NANOS_PER_SECOND));
    // `loads` (8..32) stay zero: Helios keeps no load average.
    let memory_totals = output.memory();
    put(32, memory_totals.total_bytes);
    put(40, memory_totals.free_bytes);
    // `sharedram`, `bufferram`, `totalswap`, `freeswap` and the high-memory
    // fields are zero here; `mem_unit` is 1 once `do_sysinfo` has scaled
    // the memory fields to bytes.
    bytes[80..82].copy_from_slice(
        &u16::try_from(output.process_count())
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    bytes[104..108].copy_from_slice(&1_u32.to_le_bytes());
    write_result(memory, args[0], &bytes).await
}

impl Credentials {
    pub(super) fn id(
        &self,
        operation: Operation,
        user_ns: &super::namespace::UserNamespace,
    ) -> u64 {
        u64::from(match operation {
            Operation::Getuid => user_ns.map_uid_from_root_munged(self.user.real),
            Operation::Geteuid => user_ns.map_uid_from_root_munged(self.user.effective),
            Operation::Getgid => user_ns.map_gid_from_root_munged(self.group.real),
            Operation::Getegid => user_ns.map_gid_from_root_munged(self.group.effective),
            _ => unreachable!("not an identity query"),
        })
    }

    /// kernel/sys.c `getresuid` and `getresgid`: three `put_user`s that
    /// stop at the first fault.
    pub(super) async fn resolve<M: UserMemory>(
        &self,
        operation: Operation,
        user_ns: &super::namespace::UserNamespace,
        args: [u64; 6],
        memory: &mut M,
    ) -> u64 {
        let mapped = match operation {
            Operation::Getresuid => [
                user_ns.map_uid_from_root_munged(self.user.real),
                user_ns.map_uid_from_root_munged(self.user.effective),
                user_ns.map_uid_from_root_munged(self.user.saved),
            ],
            _ => [
                user_ns.map_gid_from_root_munged(self.group.real),
                user_ns.map_gid_from_root_munged(self.group.effective),
                user_ns.map_gid_from_root_munged(self.group.saved),
            ],
        };
        for (address, value) in args[..3].iter().zip(mapped) {
            if memory.write(*address, &value.to_le_bytes()).await.is_err() {
                return errno(EFAULT);
            }
        }
        0
    }

    /// kernel/groups.c `getgroups`.
    pub(super) async fn getgroups<M: UserMemory>(
        &self,
        user_ns: &super::namespace::UserNamespace,
        args: [u64; 6],
        memory: &mut M,
    ) -> u64 {
        let size = args[0] as u32 as i32;
        if size < 0 {
            return errno(EINVAL);
        }
        let count = self.supplementary_groups.len();
        if size != 0 {
            if count > size as usize {
                return errno(EINVAL);
            }
            let bytes: Vec<u8> = self
                .supplementary_groups
                .iter()
                .flat_map(|&group| user_ns.map_gid_from_root_munged(group).to_le_bytes())
                .collect();
            if !bytes.is_empty() && memory.write(args[1], &bytes).await.is_err() {
                return errno(EFAULT);
            }
        }
        count as u64
    }

    /// `kernel/sys.c` `__sys_setuid`.
    pub(super) fn setuid(
        &mut self,
        user_ns: &super::namespace::UserNamespace,
        args: [u64; 6],
    ) -> u64 {
        let raw_uid = args[0] as u32;
        let Some(uid) = user_ns.map_uid_to_root(raw_uid) else {
            return errno(EINVAL);
        };
        let old = self.user;
        let mut new = old;
        if self.capabilities.has_effective(CAP_SETUID) {
            new.real = uid;
            new.saved = uid;
        } else if uid != old.real && uid != old.saved {
            return errno(EPERM);
        }
        new.effective = uid;
        self.user = new;
        self.capabilities
            .emulate_setxuid(old, new, user_ns.map_uid_to_root(0), self.keep_caps);
        0
    }

    /// `kernel/sys.c` `__sys_setgid`.
    pub(super) fn setgid(
        &mut self,
        user_ns: &super::namespace::UserNamespace,
        args: [u64; 6],
    ) -> u64 {
        let raw_gid = args[0] as u32;
        let Some(gid) = user_ns.map_gid_to_root(raw_gid) else {
            return errno(EINVAL);
        };
        let old = self.group;
        let mut new = old;
        if self.capabilities.has_effective(CAP_SETGID) {
            new.real = gid;
            new.saved = gid;
        } else if gid != old.real && gid != old.saved {
            return errno(EPERM);
        }
        new.effective = gid;
        self.group = new;
        0
    }

    /// `kernel/sys.c` `__sys_setreuid`.
    pub(super) fn setreuid(
        &mut self,
        user_ns: &super::namespace::UserNamespace,
        args: [u64; 6],
    ) -> u64 {
        let raw_ruid = args[0] as u32;
        let raw_euid = args[1] as u32;
        let ruid = if raw_ruid == u32::MAX {
            None
        } else {
            match user_ns.map_uid_to_root(raw_ruid) {
                Some(kuid) => Some(kuid),
                None => return errno(EINVAL),
            }
        };
        let euid = if raw_euid == u32::MAX {
            None
        } else {
            match user_ns.map_uid_to_root(raw_euid) {
                Some(kuid) => Some(kuid),
                None => return errno(EINVAL),
            }
        };
        let old = self.user;
        let mut new = old;
        let privileged = self.capabilities.has_effective(CAP_SETUID);
        if let Some(ruid) = ruid {
            if !privileged && ruid != old.real && ruid != old.effective {
                return errno(EPERM);
            }
            new.real = ruid;
        }
        if let Some(euid) = euid {
            if !privileged && euid != old.real && euid != old.effective && euid != old.saved {
                return errno(EPERM);
            }
            new.effective = euid;
        }
        if ruid.is_some() || euid.is_some_and(|e| e != old.real) {
            new.saved = new.effective;
        }
        self.user = new;
        self.capabilities
            .emulate_setxuid(old, new, user_ns.map_uid_to_root(0), self.keep_caps);
        0
    }

    /// `kernel/sys.c` `__sys_setregid`.
    pub(super) fn setregid(
        &mut self,
        user_ns: &super::namespace::UserNamespace,
        args: [u64; 6],
    ) -> u64 {
        let raw_rgid = args[0] as u32;
        let raw_egid = args[1] as u32;
        let rgid = if raw_rgid == u32::MAX {
            None
        } else {
            match user_ns.map_gid_to_root(raw_rgid) {
                Some(kgid) => Some(kgid),
                None => return errno(EINVAL),
            }
        };
        let egid = if raw_egid == u32::MAX {
            None
        } else {
            match user_ns.map_gid_to_root(raw_egid) {
                Some(kgid) => Some(kgid),
                None => return errno(EINVAL),
            }
        };
        let old = self.group;
        let mut new = old;
        let privileged = self.capabilities.has_effective(CAP_SETGID);
        if let Some(rgid) = rgid {
            if !privileged && rgid != old.real && rgid != old.effective {
                return errno(EPERM);
            }
            new.real = rgid;
        }
        if let Some(egid) = egid {
            if !privileged && egid != old.real && egid != old.effective && egid != old.saved {
                return errno(EPERM);
            }
            new.effective = egid;
        }
        if rgid.is_some() || egid.is_some_and(|e| e != old.real) {
            new.saved = new.effective;
        }
        self.group = new;
        0
    }

    /// `kernel/sys.c` `__sys_setresuid`.
    pub(super) fn setresuid(
        &mut self,
        user_ns: &super::namespace::UserNamespace,
        args: [u64; 6],
    ) -> u64 {
        let raw_ruid = args[0] as u32;
        let raw_euid = args[1] as u32;
        let raw_suid = args[2] as u32;
        let ruid = if raw_ruid == u32::MAX {
            None
        } else {
            match user_ns.map_uid_to_root(raw_ruid) {
                Some(kuid) => Some(kuid),
                None => return errno(EINVAL),
            }
        };
        let euid = if raw_euid == u32::MAX {
            None
        } else {
            match user_ns.map_uid_to_root(raw_euid) {
                Some(kuid) => Some(kuid),
                None => return errno(EINVAL),
            }
        };
        let suid = if raw_suid == u32::MAX {
            None
        } else {
            match user_ns.map_uid_to_root(raw_suid) {
                Some(kuid) => Some(kuid),
                None => return errno(EINVAL),
            }
        };
        let old = self.user;
        let is_known = |id| id == old.real || id == old.effective || id == old.saved;
        let needs_cap = ruid.is_some_and(|id| !is_known(id))
            || euid.is_some_and(|id| !is_known(id))
            || suid.is_some_and(|id| !is_known(id));
        if needs_cap && !self.capabilities.has_effective(CAP_SETUID) {
            return errno(EPERM);
        }
        let new = Ids {
            real: ruid.unwrap_or(old.real),
            effective: euid.unwrap_or(old.effective),
            saved: suid.unwrap_or(old.saved),
        };
        self.user = new;
        self.capabilities
            .emulate_setxuid(old, new, user_ns.map_uid_to_root(0), self.keep_caps);
        0
    }

    /// `kernel/sys.c` `__sys_setresgid`.
    pub(super) fn setresgid(
        &mut self,
        user_ns: &super::namespace::UserNamespace,
        args: [u64; 6],
    ) -> u64 {
        let raw_rgid = args[0] as u32;
        let raw_egid = args[1] as u32;
        let raw_sgid = args[2] as u32;
        let rgid = if raw_rgid == u32::MAX {
            None
        } else {
            match user_ns.map_gid_to_root(raw_rgid) {
                Some(kgid) => Some(kgid),
                None => return errno(EINVAL),
            }
        };
        let egid = if raw_egid == u32::MAX {
            None
        } else {
            match user_ns.map_gid_to_root(raw_egid) {
                Some(kgid) => Some(kgid),
                None => return errno(EINVAL),
            }
        };
        let sgid = if raw_sgid == u32::MAX {
            None
        } else {
            match user_ns.map_gid_to_root(raw_sgid) {
                Some(kgid) => Some(kgid),
                None => return errno(EINVAL),
            }
        };
        let old = self.group;
        let is_known = |id| id == old.real || id == old.effective || id == old.saved;
        let needs_cap = rgid.is_some_and(|id| !is_known(id))
            || egid.is_some_and(|id| !is_known(id))
            || sgid.is_some_and(|id| !is_known(id));
        if needs_cap && !self.capabilities.has_effective(CAP_SETGID) {
            return errno(EPERM);
        }
        self.group = Ids {
            real: rgid.unwrap_or(old.real),
            effective: egid.unwrap_or(old.effective),
            saved: sgid.unwrap_or(old.saved),
        };
        0
    }
}

/// `kernel/groups.c` `setgroups`.
pub(super) async fn setgroups<M: UserMemory>(
    credentials: &spin::Mutex<Credentials>,
    user_ns: &super::namespace::UserNamespace,
    args: [u64; 6],
    memory: &M,
) -> u64 {
    if !user_ns.setgroups_allowed() {
        return errno(EPERM);
    }
    if !credentials.lock().capabilities.has_effective(CAP_SETGID) {
        return errno(EPERM);
    }
    let size = args[0] as u32 as i32;
    if size < 0 || size as usize > NGROUPS_MAX {
        return errno(EINVAL);
    }
    let count = size as usize;
    if count == 0 {
        credentials.lock().supplementary_groups.clear();
        return 0;
    }
    let mut raw = alloc::vec![0u8; count * 4];
    if memory.read(args[1], &mut raw).await.is_err() {
        return errno(EFAULT);
    }
    let mut groups = Vec::with_capacity(count);
    for &chunk in raw.as_chunks::<4>().0 {
        let raw_gid = u32::from_le_bytes(chunk);
        let Some(kgid) = user_ns.map_gid_to_root(raw_gid) else {
            return errno(EINVAL);
        };
        groups.push(kgid);
    }
    let mut creds = credentials.lock();
    if !creds.capabilities.has_effective(CAP_SETGID) {
        return errno(EPERM);
    }
    creds.supplementary_groups = groups;
    0
}

// `include/uapi/linux/capability.h` (Linux v6.12).
const LINUX_CAPABILITY_VERSION_1: u32 = 0x1998_0330;
const LINUX_CAPABILITY_VERSION_2: u32 = 0x2007_1026;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

async fn cap_validate_magic<M: UserMemory>(
    hdr_addr: u64,
    memory: &mut M,
) -> Result<(usize, i32), u64> {
    let mut raw = [0u8; 8];
    if memory.read(hdr_addr, &mut raw).await.is_err() {
        return Err(errno(EFAULT));
    }
    let version = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let pid = i32::from_le_bytes(raw[4..8].try_into().unwrap());
    let tocopy = match version {
        LINUX_CAPABILITY_VERSION_1 => 1,
        LINUX_CAPABILITY_VERSION_2 | LINUX_CAPABILITY_VERSION_3 => 2,
        _ => {
            if memory
                .write(hdr_addr, &LINUX_CAPABILITY_VERSION_3.to_le_bytes())
                .await
                .is_err()
            {
                return Err(errno(EFAULT));
            }
            return Err(errno(EINVAL));
        }
    };
    Ok((tocopy, pid))
}

impl<R: Resources> Process<R> {
    /// `kernel/capability.c` `sys_capget` (Linux v6.12).
    pub(super) async fn capget<M: UserMemory>(&self, args: [u64; 6], memory: &mut M) -> u64 {
        let hdr_addr = args[0];
        let data_addr = args[1];
        let (tocopy, pid) = match cap_validate_magic(hdr_addr, memory).await {
            Ok(pair) => pair,
            Err(err) => {
                // `sys_capget`: probing version with `dataptr == NULL` succeeds
                // after writing `_LINUX_CAPABILITY_VERSION_3`.
                if data_addr == 0 && err == errno(EINVAL) {
                    return 0;
                }
                return err;
            }
        };
        if data_addr == 0 {
            return 0;
        }
        if pid < 0 {
            return errno(EINVAL);
        }
        if !self.names_self(pid) {
            return errno(ESRCH);
        }
        let caps = self.credentials.lock().capabilities;
        let words = [
            [
                caps.effective as u32,
                caps.permitted as u32,
                caps.inheritable as u32,
            ],
            [
                (caps.effective >> 32) as u32,
                (caps.permitted >> 32) as u32,
                (caps.inheritable >> 32) as u32,
            ],
        ];
        let mut buf = [0u8; 24];
        for (slot, triple) in words.iter().take(tocopy).enumerate() {
            let base = slot * 12;
            buf[base..base + 4].copy_from_slice(&triple[0].to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&triple[1].to_le_bytes());
            buf[base + 8..base + 12].copy_from_slice(&triple[2].to_le_bytes());
        }
        write_result(memory, data_addr, &buf[..tocopy * 12]).await
    }

    /// `kernel/capability.c` `sys_capset` + `security/commoncap.c` `cap_capset`
    /// (Linux v6.12).
    pub(super) async fn capset<M: UserMemory>(&mut self, args: [u64; 6], memory: &mut M) -> u64 {
        let hdr_addr = args[0];
        let data_addr = args[1];
        let (tocopy, pid) = match cap_validate_magic(hdr_addr, memory).await {
            Ok(pair) => pair,
            Err(err) => return err,
        };
        if pid != 0 && pid as u32 != self.tid.get() {
            return errno(EPERM);
        }
        if data_addr == 0 {
            return errno(EFAULT);
        }
        let mut buf = [0u8; 24];
        if memory
            .read(data_addr, &mut buf[..tocopy * 12])
            .await
            .is_err()
        {
            return errno(EFAULT);
        }
        let read_u32 = |off: usize| u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        let mut effective = u64::from(read_u32(0));
        let mut permitted = u64::from(read_u32(4));
        let mut inheritable = u64::from(read_u32(8));
        if tocopy == 2 {
            effective |= u64::from(read_u32(12)) << 32;
            permitted |= u64::from(read_u32(16)) << 32;
            inheritable |= u64::from(read_u32(20)) << 32;
        }
        let mut creds = self.credentials.lock();
        let old = creds.capabilities;
        // `security/commoncap.c` `cap_capset`:
        // 1. Inheritable cannot grow beyond old.inheritable | old.permitted
        //    without CAP_SETPCAP, nor beyond old.inheritable | old.bounding.
        let allowed_inheritable = if old.has_effective(CAP_SETPCAP) {
            old.inheritable | old.permitted | old.bounding
        } else {
            old.inheritable | old.permitted
        };
        if (inheritable & !allowed_inheritable) != 0 {
            return errno(EPERM);
        }
        if (inheritable & !(old.inheritable | old.bounding)) != 0 {
            return errno(EPERM);
        }
        // 2. Permitted cannot grow beyond old.permitted.
        if (permitted & !old.permitted) != 0 {
            return errno(EPERM);
        }
        // 3. Effective must be a subset of the new permitted set.
        if (effective & !permitted) != 0 {
            return errno(EPERM);
        }
        creds.capabilities.effective = effective & CAP_FULL_SET;
        creds.capabilities.permitted = permitted & CAP_FULL_SET;
        creds.capabilities.inheritable = inheritable & CAP_FULL_SET;
        // `cap_capset` clears ambient bits not in both new permitted & inheritable.
        creds.capabilities.ambient &= creds.capabilities.permitted & creds.capabilities.inheritable;
        0
    }
}

impl<R: Resources> Process<R> {
    /// kernel/sys.c `prlimit64`, `getrlimit` and `setrlimit`.
    pub(super) async fn rlimit<M: UserMemory>(
        &mut self,
        operation: Operation,
        args: [u64; 6],
        memory: &mut M,
    ) -> u64 {
        let (resource, new_pointer, old_pointer) = match operation {
            // prlimit64(pid, resource, new_rlim, old_rlim).
            Operation::Prlimit64 => (args[1] as u32, args[2], args[3]),
            Operation::Getrlimit => (args[0] as u32, 0, args[1]),
            _ => (args[0] as u32, args[1], 0),
        };
        let new = if new_pointer == 0 {
            None
        } else {
            let mut bytes = [0; 16];
            if memory.read(new_pointer, &mut bytes).await.is_err() {
                return errno(EFAULT);
            }
            Some(Rlimit {
                current: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                maximum: u64::from_le_bytes(bytes[8..].try_into().unwrap()),
            })
        };
        if operation == Operation::Prlimit64 && !self.names_self(args[0] as u32 as i32) {
            return errno(ESRCH);
        }
        let old = match self.set_limit(resource, new) {
            Ok(old) => old,
            Err(error) => return errno(error),
        };
        if old_pointer == 0 {
            return 0;
        }
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&old.current.to_le_bytes());
        bytes[8..].copy_from_slice(&old.maximum.to_le_bytes());
        // The new limit stands when this write fails, as it does on Linux.
        write_result(memory, old_pointer, &bytes).await
    }

    /// kernel/sys.c `umask`: the previous mask, bits above the permission
    /// bits dropped from the new one.
    pub(super) fn umask(&mut self, args: [u64; 6]) -> u64 {
        let mut attributes = self.shared.attributes.lock();
        let old = attributes.umask;
        attributes.umask = args[0] as u32 & 0o777;
        u64::from(old)
    }

    /// Whether `who` names this process under `which`: a process is its own
    /// group's only member and its own user's only process that these calls
    /// can see.
    fn priority_target(&self, which: i32, who: i32) -> bool {
        // uapi/linux/resource.h PRIO_PROCESS, PRIO_PGRP and PRIO_USER.
        match which {
            0 => self.names_self(who),
            1 => who == 0,
            _ => who == 0 || who as u32 == self.credentials.lock().user.real,
        }
    }

    /// kernel/sys.c `getpriority`: `20 - nice`.
    pub(super) fn getpriority(&self, args: [u64; 6]) -> u64 {
        let (which, who) = (args[0] as u32 as i32, args[1] as u32 as i32);
        if !(0..=2).contains(&which) {
            return errno(EINVAL);
        }
        if !self.priority_target(which, who) {
            return errno(ESRCH);
        }
        nice_to_rlimit(self.shared.attributes.lock().nice)
    }

    /// kernel/sys.c `setpriority`. Lowering the nice value passes the
    /// `RLIMIT_NICE` test of kernel/sched/syscalls.c `can_nice`; the
    /// `CAP_SYS_NICE` alternative has no counterpart in a process's
    /// authority, so it never applies.
    pub(super) fn setpriority(&mut self, args: [u64; 6]) -> u64 {
        let (which, who) = (args[0] as u32 as i32, args[1] as u32 as i32);
        if !(0..=2).contains(&which) {
            return errno(EINVAL);
        }
        // include/linux/sched/prio.h MIN_NICE and MAX_NICE.
        let nice = (args[2] as u32 as i32).clamp(-20, 19);
        if !self.priority_target(which, who) {
            return errno(ESRCH);
        }
        let mut attributes = self.shared.attributes.lock();
        let allowed = attributes.values[Resource::Nice as usize].current;
        if nice < attributes.nice && nice_to_rlimit(nice) > allowed {
            return errno(EACCES);
        }
        attributes.nice = nice;
        0
    }

    /// `prctl(option, arg2, arg3, arg4, arg5)` (`kernel/sys.c` `sys_prctl`,
    /// Linux v6.12).
    pub(super) async fn prctl<M: VirtualMemory>(&mut self, args: [u64; 6], memory: &mut M) -> u64 {
        // `include/uapi/linux/prctl.h`, Linux v6.12.
        const PR_SET_PDEATHSIG: i32 = 1;
        const PR_GET_PDEATHSIG: i32 = 2;
        const PR_GET_DUMPABLE: i32 = 3;
        const PR_SET_DUMPABLE: i32 = 4;
        const PR_GET_KEEPCAPS: i32 = 7;
        const PR_SET_KEEPCAPS: i32 = 8;
        const PR_SET_NAME: i32 = 15;
        const PR_GET_NAME: i32 = 16;
        const PR_GET_SECCOMP: i32 = 21;
        const PR_SET_SECCOMP: i32 = 22;
        const PR_CAPBSET_READ: i32 = 23;
        const PR_CAPBSET_DROP: i32 = 24;
        const PR_SET_TIMERSLACK: i32 = 29;
        const PR_GET_TIMERSLACK: i32 = 30;
        const PR_SET_CHILD_SUBREAPER: i32 = 36;
        const PR_GET_CHILD_SUBREAPER: i32 = 37;
        const PR_SET_NO_NEW_PRIVS: i32 = 38;
        const PR_GET_NO_NEW_PRIVS: i32 = 39;
        const PR_CAP_AMBIENT: i32 = 47;
        const PR_SET_VMA: i32 = 0x5356_4d41;

        const PR_CAP_AMBIENT_IS_SET: u64 = 1;
        const PR_CAP_AMBIENT_RAISE: u64 = 2;
        const PR_CAP_AMBIENT_LOWER: u64 = 3;
        const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;

        const PR_SET_VMA_ANON_NAME: u64 = 0;
        /// Maximum buffer length including NUL (`include/linux/mm_types.h`
        /// `ANON_VMA_NAME_MAX_LEN = 80`: at most 79 name bytes + NUL).
        const ANON_VMA_NAME_MAX_LEN: usize = 80;

        match args[0] as u32 as i32 {
            PR_SET_PDEATHSIG => {
                let raw = args[1];
                let sig = if raw == 0 {
                    None
                } else {
                    match u8::try_from(raw).ok().and_then(Signal::new) {
                        Some(sig) => Some(sig),
                        None => return errno(EINVAL),
                    }
                };
                self.shared.pids.set_pdeathsig(self.pid(), sig);
                0
            }
            PR_GET_PDEATHSIG => {
                let val: i32 = self
                    .shared
                    .pids
                    .get_pdeathsig(self.pid())
                    .map_or(0, |s| i32::from(s.raw()));
                write_result(memory, args[1], &val.to_le_bytes()).await
            }
            PR_GET_DUMPABLE => u64::from(self.shared.attributes.lock().dumpable),
            PR_SET_DUMPABLE => {
                if args[1] != 0 && args[1] != 1 {
                    return errno(EINVAL);
                }
                self.shared.attributes.lock().dumpable = args[1] as u8;
                0
            }
            PR_GET_KEEPCAPS => u64::from(self.credentials.lock().keep_caps),
            PR_SET_KEEPCAPS => {
                if args[1] != 0 && args[1] != 1 {
                    return errno(EINVAL);
                }
                self.credentials.lock().keep_caps = args[1] == 1;
                0
            }
            PR_SET_NAME => {
                let mut comm = [0u8; 16];
                for (i, slot) in comm[..15].iter_mut().enumerate() {
                    let mut byte = [0u8; 1];
                    if memory
                        .read(args[1].wrapping_add(i as u64), &mut byte)
                        .await
                        .is_err()
                    {
                        return errno(EFAULT);
                    }
                    if byte[0] == 0 {
                        break;
                    }
                    *slot = byte[0];
                }
                self.sched.lock().comm = comm;
                0
            }
            PR_GET_NAME => {
                let comm = self.sched.lock().comm;
                write_result(memory, args[1], &comm).await
            }
            PR_GET_SECCOMP => u64::from(self.seccomp.mode().as_u32()),
            PR_SET_SECCOMP => match args[1] {
                x if x == u64::from(crate::seccomp::SECCOMP_MODE_STRICT) => {
                    self.set_seccomp_strict()
                }
                x if x == u64::from(crate::seccomp::SECCOMP_MODE_FILTER) => {
                    self.set_seccomp_filter(0, args[2], memory).await
                }
                _ => errno(EINVAL),
            },
            PR_CAPBSET_READ => {
                let cap = args[1];
                if cap > u64::from(CAP_LAST_CAP) {
                    return errno(EINVAL);
                }
                let set = self.credentials.lock().capabilities.bounding;
                u64::from((set & (1u64 << cap)) != 0)
            }
            PR_CAPBSET_DROP => {
                let cap = args[1];
                if cap > u64::from(CAP_LAST_CAP) {
                    return errno(EINVAL);
                }
                let mut creds = self.credentials.lock();
                if !creds.capabilities.has_effective(CAP_SETPCAP) {
                    return errno(EPERM);
                }
                creds.capabilities.bounding &= !(1u64 << cap);
                0
            }
            PR_SET_TIMERSLACK => {
                let slack = args[1];
                let mut sched = self.sched.lock();
                sched.timer_slack_ns = if slack == 0 {
                    sched.default_timer_slack_ns
                } else {
                    slack
                };
                0
            }
            PR_GET_TIMERSLACK => self.sched.lock().timer_slack_ns,
            PR_SET_CHILD_SUBREAPER => {
                self.shared
                    .pids
                    .set_child_subreaper(self.pid(), args[1] != 0);
                0
            }
            PR_GET_CHILD_SUBREAPER => {
                let val: i32 = i32::from(self.shared.pids.get_child_subreaper(self.pid()));
                write_result(memory, args[1], &val.to_le_bytes()).await
            }
            PR_SET_NO_NEW_PRIVS => {
                if args[1] != 1 || args[2] != 0 || args[3] != 0 || args[4] != 0 {
                    return errno(EINVAL);
                }
                self.credentials.lock().no_new_privs = true;
                0
            }
            PR_GET_NO_NEW_PRIVS => {
                if args[1] != 0 || args[2] != 0 || args[3] != 0 || args[4] != 0 {
                    return errno(EINVAL);
                }
                u64::from(self.credentials.lock().no_new_privs)
            }
            PR_CAP_AMBIENT => match args[1] {
                PR_CAP_AMBIENT_IS_SET => {
                    if args[3] != 0 || args[4] != 0 || args[2] > u64::from(CAP_LAST_CAP) {
                        return errno(EINVAL);
                    }
                    let amb = self.credentials.lock().capabilities.ambient;
                    u64::from((amb & (1u64 << args[2])) != 0)
                }
                PR_CAP_AMBIENT_RAISE => {
                    if args[3] != 0 || args[4] != 0 || args[2] > u64::from(CAP_LAST_CAP) {
                        return errno(EINVAL);
                    }
                    let bit = 1u64 << args[2];
                    let mut creds = self.credentials.lock();
                    if (creds.capabilities.permitted & bit) == 0
                        || (creds.capabilities.inheritable & bit) == 0
                    {
                        return errno(EPERM);
                    }
                    creds.capabilities.ambient |= bit;
                    0
                }
                PR_CAP_AMBIENT_LOWER => {
                    if args[3] != 0 || args[4] != 0 || args[2] > u64::from(CAP_LAST_CAP) {
                        return errno(EINVAL);
                    }
                    self.credentials.lock().capabilities.ambient &= !(1u64 << args[2]);
                    0
                }
                PR_CAP_AMBIENT_CLEAR_ALL => {
                    if args[2] != 0 || args[3] != 0 || args[4] != 0 {
                        return errno(EINVAL);
                    }
                    self.credentials.lock().capabilities.ambient = 0;
                    0
                }
                _ => errno(EINVAL),
            },
            PR_SET_VMA => {
                if args[1] != PR_SET_VMA_ANON_NAME {
                    return errno(EINVAL);
                }
                let addr = args[2];
                let len = args[3];
                let name_ptr = args[4];
                if addr & 4095 != 0 {
                    return errno(EINVAL);
                }
                let name = if name_ptr == 0 {
                    None
                } else {
                    let mut raw = Vec::new();
                    let mut found_nul = false;
                    for i in 0..ANON_VMA_NAME_MAX_LEN {
                        let mut byte = [0u8; 1];
                        if memory
                            .read(name_ptr.wrapping_add(i as u64), &mut byte)
                            .await
                            .is_err()
                        {
                            return errno(EFAULT);
                        }
                        if byte[0] == 0 {
                            found_nul = true;
                            break;
                        }
                        // `mm/vma.c` / `kernel/sys.c` `is_valid_name_char`:
                        // printable ASCII (0x20..=0x7e) excluding `\`, `` ` ``,
                        // `$`, `[`, `]`.
                        let b = byte[0];
                        if !(0x20..=0x7e).contains(&b)
                            || matches!(b, b'\\' | b'`' | b'$' | b'[' | b']')
                        {
                            return errno(EINVAL);
                        }
                        raw.push(b);
                    }
                    if !found_nul {
                        return errno(EINVAL);
                    }
                    let Ok(s) = alloc::string::String::from_utf8(raw) else {
                        return errno(EINVAL);
                    };
                    Some(s)
                };
                super::memory::set_anon_vma_name(self, addr, len, name, memory)
            }
            _ => errno(EINVAL),
        }
    }

    /// `personality(persona)` (`kernel/exec_domain.c`).
    pub(super) fn personality(&mut self, args: [u64; 6]) -> u64 {
        const PER_MASK: u32 = 0x00ff;
        const QUERY_PERSONA: u32 = 0xffff_ffff;
        let requested = args[0] as u32;
        let mut attrs = self.shared.attributes.lock();
        let previous = attrs.personality;
        if requested == QUERY_PERSONA {
            return u64::from(previous);
        }
        // Only `PER_LINUX` (0x00) execution domain is supported; harmless flag
        // bits (e.g. `ADDR_NO_RANDOMIZE`, `UNAME26`, `READ_IMPLIES_EXEC`, etc.)
        // are accepted.
        if (requested & PER_MASK) != 0 {
            return errno(EINVAL);
        }
        attrs.personality = requested;
        u64::from(previous)
    }

    /// Transitions this thread into `SECCOMP_MODE_STRICT`
    /// (`kernel/seccomp.c` `seccomp_set_mode_strict`).
    pub(super) fn set_seccomp_strict(&mut self) -> u64 {
        match self.shared.threads.lock().set_seccomp_strict(&self.seccomp) {
            Ok(()) => 0,
            Err(err) => errno(err),
        }
    }

    /// Reads, verifies, and attaches a classic BPF seccomp filter from user
    /// memory (`kernel/seccomp.c` `seccomp_set_mode_filter`).
    pub(super) async fn set_seccomp_filter<M: UserMemory>(
        &mut self,
        flags: u32,
        uargs: u64,
        memory: &M,
    ) -> u64 {
        if flags & !crate::seccomp::SECCOMP_FILTER_FLAG_SUPPORTED_MASK != 0 {
            return errno(EINVAL);
        }
        if uargs == 0 {
            return errno(EFAULT);
        }
        let mut fprog_raw = [0u8; crate::seccomp::SOCK_FPROG_SIZE];
        if memory.read(uargs, &mut fprog_raw).await.is_err() {
            return errno(EFAULT);
        }
        let (len, filter_ptr) = crate::seccomp::decode_sock_fprog(&fprog_raw);
        let count = usize::from(len);
        if count == 0 || count > crate::seccomp::BPF_MAXINSNS {
            return errno(EINVAL);
        }
        if filter_ptr == 0 {
            return errno(EFAULT);
        }
        let mut raw_insns = alloc::vec![0u8; count * crate::seccomp::SOCK_FILTER_SIZE];
        if memory.read(filter_ptr, &mut raw_insns).await.is_err() {
            return errno(EFAULT);
        }
        let insns = crate::seccomp::decode_sock_filters(&raw_insns);
        let Ok(prog) = crate::seccomp::VerifiedProgram::verify(&insns) else {
            return errno(EINVAL);
        };
        match self.shared.threads.lock().attach_seccomp_filter(
            self.tid,
            &self.seccomp,
            &self.credentials,
            prog,
            flags,
        ) {
            Ok(val) => val,
            Err(err) => errno(err),
        }
    }

    /// `seccomp(operation, flags, args)` (`kernel/seccomp.c` `do_seccomp`,
    /// Linux v6.12).
    pub(super) async fn seccomp<M: UserMemory>(&mut self, args: [u64; 6], memory: &M) -> u64 {
        let op = args[0] as u32;
        let flags = args[1] as u32;
        let uargs = args[2];
        match op {
            crate::seccomp::SECCOMP_SET_MODE_STRICT => {
                if flags != 0 || uargs != 0 {
                    return errno(EINVAL);
                }
                self.set_seccomp_strict()
            }
            crate::seccomp::SECCOMP_SET_MODE_FILTER => {
                self.set_seccomp_filter(flags, uargs, memory).await
            }
            crate::seccomp::SECCOMP_GET_ACTION_AVAIL => {
                if flags != 0 {
                    return errno(EINVAL);
                }
                if uargs == 0 {
                    return errno(EFAULT);
                }
                let mut raw = [0u8; 4];
                if memory.read(uargs, &mut raw).await.is_err() {
                    return errno(EFAULT);
                }
                let action = u32::from_le_bytes(raw);
                if crate::seccomp::is_action_available(action) {
                    0
                } else {
                    errno(EOPNOTSUPP)
                }
            }
            _ => errno(EINVAL),
        }
    }
}

/// `times(buf)` (`kernel/sys.c`, `USER_HZ = 100`).
pub(super) async fn times<R: Resources, M: UserMemory, O: Clock + System>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &mut M,
    output: &O,
) -> u64 {
    // Linux `USER_HZ = 100` -> 10_000_000 ns per tick.
    const NANOS_PER_USER_TICK: u64 = NANOS_PER_SECOND / 100;
    let buf = args[0];
    if buf != 0 {
        let utime = (output.process_cpu_nanos() / NANOS_PER_USER_TICK) as i64;
        let stime = (output.process_sys_nanos() / NANOS_PER_USER_TICK) as i64;
        let children = *process.shared.children_usage.lock();
        let cutime = (children.user_nanos / NANOS_PER_USER_TICK) as i64;
        let cstime = (children.sys_nanos / NANOS_PER_USER_TICK) as i64;
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&utime.to_le_bytes());
        out[8..16].copy_from_slice(&stime.to_le_bytes());
        out[16..24].copy_from_slice(&cutime.to_le_bytes());
        out[24..32].copy_from_slice(&cstime.to_le_bytes());
        if memory.write(buf, &out).await.is_err() {
            return errno(EFAULT);
        }
    }
    output.now_nanos() / NANOS_PER_USER_TICK
}

/// `getrusage(who, usage)` (`kernel/sys.c`, `include/uapi/linux/resource.h`).
pub(super) async fn getrusage<R: Resources, M: UserMemory, O: System>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &mut M,
    output: &O,
) -> u64 {
    const RUSAGE_SELF: i32 = 0;
    const RUSAGE_CHILDREN: i32 = -1;
    const RUSAGE_THREAD: i32 = 1;
    let who = args[0] as u32 as i32;
    let usage = match who {
        RUSAGE_SELF => CpuUsage {
            user_nanos: output.process_cpu_nanos(),
            sys_nanos: output.process_sys_nanos(),
            max_rss_kib: output.max_rss_kib(),
        },
        RUSAGE_CHILDREN => *process.shared.children_usage.lock(),
        RUSAGE_THREAD => CpuUsage {
            user_nanos: output.cpu_nanos(),
            sys_nanos: output.thread_sys_nanos(),
            max_rss_kib: output.max_rss_kib(),
        },
        _ => return errno(EINVAL),
    };
    write_result(memory, args[1], &usage.encode_rusage()).await
}

/// `syslog(type, bufp, len)` (`kernel/printk/printk.c` `do_syslog`).
pub(super) async fn syslog<R: Resources, M: UserMemory, O: System>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &mut M,
    output: &mut O,
) -> u64 {
    const SYSLOG_ACTION_CLOSE: i32 = 0;
    const SYSLOG_ACTION_OPEN: i32 = 1;
    const SYSLOG_ACTION_READ: i32 = 2;
    const SYSLOG_ACTION_READ_ALL: i32 = 3;
    const SYSLOG_ACTION_READ_CLEAR: i32 = 4;
    const SYSLOG_ACTION_CLEAR: i32 = 5;
    const SYSLOG_ACTION_CONSOLE_OFF: i32 = 6;
    const SYSLOG_ACTION_CONSOLE_ON: i32 = 7;
    const SYSLOG_ACTION_CONSOLE_LEVEL: i32 = 8;
    const SYSLOG_ACTION_SIZE_UNREAD: i32 = 9;
    const SYSLOG_ACTION_SIZE_BUFFER: i32 = 10;

    let action = args[0] as u32 as i32;
    let buf_ptr = args[1];
    let len = args[2] as u32 as i32;

    if !(SYSLOG_ACTION_CLOSE..=SYSLOG_ACTION_SIZE_BUFFER).contains(&action) {
        return errno(EINVAL);
    }

    let has_cap = {
        let creds = process.credentials.lock().clone();
        let user_ns = process.user_ns();
        user_ns.root_capable(&creds, CAP_SYSLOG) || user_ns.root_capable(&creds, CAP_SYS_ADMIN)
    };
    if !has_cap || output.syslog_check_authority().is_err() {
        return errno(EPERM);
    }

    match action {
        SYSLOG_ACTION_CLOSE
        | SYSLOG_ACTION_OPEN
        | SYSLOG_ACTION_CONSOLE_OFF
        | SYSLOG_ACTION_CONSOLE_ON => 0,
        SYSLOG_ACTION_CONSOLE_LEVEL => {
            if !(1..=8).contains(&len) {
                return errno(EINVAL);
            }
            0
        }
        SYSLOG_ACTION_SIZE_BUFFER => output.syslog_buffer_size() as u64,
        SYSLOG_ACTION_SIZE_UNREAD => output.syslog_unread_size() as u64,
        SYSLOG_ACTION_CLEAR => match output.syslog_clear() {
            Ok(()) => 0,
            Err(Denied) => errno(EPERM),
        },
        SYSLOG_ACTION_READ | SYSLOG_ACTION_READ_ALL | SYSLOG_ACTION_READ_CLEAR => {
            if len < 0 {
                return errno(EINVAL);
            }
            if len == 0 {
                return 0;
            }
            if buf_ptr == 0 {
                return errno(EINVAL);
            }
            let max_bytes = len as usize;
            if memory.check_writable(buf_ptr, max_bytes).await.is_err() {
                return errno(EFAULT);
            }
            let all = matches!(action, SYSLOG_ACTION_READ_ALL | SYSLOG_ACTION_READ_CLEAR);
            let clear = action == SYSLOG_ACTION_READ_CLEAR;
            match output.syslog_read(all, clear, max_bytes) {
                Ok(data) => {
                    let count = data.len().min(max_bytes);
                    if count > 0 && memory.write(buf_ptr, &data[..count]).await.is_err() {
                        return errno(EFAULT);
                    }
                    count as u64
                }
                Err(Denied) => errno(EPERM),
            }
        }
        _ => errno(EINVAL),
    }
}

/// `membarrier(2)` commands (`include/uapi/linux/membarrier.h`, Linux v6.12).
pub const MEMBARRIER_CMD_QUERY: i32 = 0;
pub const MEMBARRIER_CMD_GLOBAL: i32 = 1 << 0;
pub const MEMBARRIER_CMD_GLOBAL_EXPEDITED: i32 = 1 << 1;
pub const MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED: i32 = 1 << 2;
pub const MEMBARRIER_CMD_PRIVATE_EXPEDITED: i32 = 1 << 3;
pub const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED: i32 = 1 << 4;
pub const MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 5;
pub const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 6;
pub const MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ: i32 = 1 << 7;
pub const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ: i32 = 1 << 8;
pub const MEMBARRIER_CMD_GET_REGISTRATIONS: i32 = 1 << 9;

/// `membarrier(2)` flag requesting a single CPU target for RSEQ commands
/// (`include/uapi/linux/membarrier.h`, Linux v6.12).
pub const MEMBARRIER_CMD_FLAG_CPU: u32 = 1 << 0;

// Internal per-mm registration state bits matching `include/linux/sched/mm.h`
// (Linux v6.12 `enum` under `CONFIG_MEMBARRIER`).
const MEMBARRIER_STATE_PRIVATE_EXPEDITED_READY: u32 = 1 << 0;
const MEMBARRIER_STATE_PRIVATE_EXPEDITED: u32 = 1 << 1;
const MEMBARRIER_STATE_GLOBAL_EXPEDITED_READY: u32 = 1 << 2;
const MEMBARRIER_STATE_GLOBAL_EXPEDITED: u32 = 1 << 3;
const MEMBARRIER_STATE_PRIVATE_EXPEDITED_SYNC_CORE_READY: u32 = 1 << 4;
const MEMBARRIER_STATE_PRIVATE_EXPEDITED_SYNC_CORE: u32 = 1 << 5;

/// Bitmask of supported commands returned by `membarrier(MEMBARRIER_CMD_QUERY, 0)`
/// (`kernel/sched/membarrier.c` `MEMBARRIER_CMD_BITMASK`, without RSEQ).
const MEMBARRIER_SUPPORTED_MASK: u64 = (MEMBARRIER_CMD_GLOBAL
    | MEMBARRIER_CMD_GLOBAL_EXPEDITED
    | MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED
    | MEMBARRIER_CMD_PRIVATE_EXPEDITED
    | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED
    | MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE
    | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
    | MEMBARRIER_CMD_GET_REGISTRATIONS) as u64;

/// `membarrier(cmd, flags, cpu_id)` (`kernel/sched/membarrier.c`
/// `SYSCALL_DEFINE3(membarrier)`, Linux v6.12).
pub(super) fn membarrier<R: Resources, M: VirtualMemory, O: System>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &M,
    output: &O,
) -> u64 {
    use core::sync::atomic::Ordering;

    let cmd = args[0] as u32 as i32;
    let flags = args[1] as u32;

    // Linux v6.12 `SYSCALL_DEFINE3(membarrier)`: `flags` must be 0 for every
    // command except `MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ` (which is not
    // supported here and falls through to `-EINVAL` regardless of `flags`).
    if flags != 0 {
        return errno(EINVAL);
    }

    let state = &process.shared.membarrier_state;
    match cmd {
        MEMBARRIER_CMD_QUERY => MEMBARRIER_SUPPORTED_MASK,
        MEMBARRIER_CMD_GLOBAL | MEMBARRIER_CMD_GLOBAL_EXPEDITED => {
            // `kernel/sched/membarrier.c`: neither `GLOBAL` nor
            // `GLOBAL_EXPEDITED` requires prior registration by the caller.
            output.serialize_container_slices();
            0
        }
        MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED => {
            if state.load(Ordering::Acquire) & MEMBARRIER_STATE_GLOBAL_EXPEDITED_READY == 0 {
                state.fetch_or(MEMBARRIER_STATE_GLOBAL_EXPEDITED, Ordering::SeqCst);
                memory.serialize_active_slices();
                state.fetch_or(MEMBARRIER_STATE_GLOBAL_EXPEDITED_READY, Ordering::SeqCst);
            }
            0
        }
        MEMBARRIER_CMD_PRIVATE_EXPEDITED => {
            if state.load(Ordering::Acquire) & MEMBARRIER_STATE_PRIVATE_EXPEDITED_READY == 0 {
                return errno(EPERM);
            }
            memory.serialize_active_slices();
            0
        }
        MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED => {
            if state.load(Ordering::Acquire) & MEMBARRIER_STATE_PRIVATE_EXPEDITED_READY == 0 {
                state.fetch_or(MEMBARRIER_STATE_PRIVATE_EXPEDITED, Ordering::SeqCst);
                memory.serialize_active_slices();
                state.fetch_or(MEMBARRIER_STATE_PRIVATE_EXPEDITED_READY, Ordering::SeqCst);
            }
            0
        }
        MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE => {
            if state.load(Ordering::Acquire) & MEMBARRIER_STATE_PRIVATE_EXPEDITED_SYNC_CORE_READY
                == 0
            {
                return errno(EPERM);
            }
            memory.serialize_active_slices();
            0
        }
        MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE => {
            if state.load(Ordering::Acquire) & MEMBARRIER_STATE_PRIVATE_EXPEDITED_SYNC_CORE_READY
                == 0
            {
                // Matches Linux v6.12 `membarrier_register_private_expedited`:
                // sets `PRIVATE_EXPEDITED | PRIVATE_EXPEDITED_SYNC_CORE`,
                // synchronises active threads, and marks only
                // `PRIVATE_EXPEDITED_SYNC_CORE_READY` ready.
                state.fetch_or(
                    MEMBARRIER_STATE_PRIVATE_EXPEDITED
                        | MEMBARRIER_STATE_PRIVATE_EXPEDITED_SYNC_CORE,
                    Ordering::SeqCst,
                );
                memory.serialize_active_slices();
                state.fetch_or(
                    MEMBARRIER_STATE_PRIVATE_EXPEDITED_SYNC_CORE_READY,
                    Ordering::SeqCst,
                );
            }
            0
        }
        MEMBARRIER_CMD_GET_REGISTRATIONS => {
            // Matches Linux v6.12 `membarrier_get_registrations()`.
            let bits = state.load(Ordering::Acquire);
            let mut registrations = 0i32;
            if bits & (MEMBARRIER_STATE_GLOBAL_EXPEDITED | MEMBARRIER_STATE_GLOBAL_EXPEDITED_READY)
                != 0
            {
                registrations |= MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED;
            }
            if bits
                & (MEMBARRIER_STATE_PRIVATE_EXPEDITED | MEMBARRIER_STATE_PRIVATE_EXPEDITED_READY)
                != 0
            {
                registrations |= MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED;
            }
            if bits
                & (MEMBARRIER_STATE_PRIVATE_EXPEDITED_SYNC_CORE
                    | MEMBARRIER_STATE_PRIVATE_EXPEDITED_SYNC_CORE_READY)
                != 0
            {
                registrations |= MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE;
            }
            registrations as u64
        }
        _ => errno(EINVAL),
    }
}
