#![cfg(feature = "runtime")]

helios_hal::critical_section::set_local_interrupt_mask_impl!(
    helios_hal::critical_section::NoopInterruptMask
);

use core::future::Future;
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use helios_hal::vmm::PageFlags;
use helios_linux::abi::Abi;
use helios_linux::syscall::{
    CAP_FULL_SET, CAP_KILL, CAP_NET_ADMIN, CAP_SYS_ADMIN, CAP_SYS_TIME, Call, Clock, Credentials,
    Denied, Drm, EUSERS, Filesystem, FsOpError, IpAddr, MAX_USERNS_DEPTH, MNT_DETACH, MS_BIND,
    MS_RDONLY, MS_REMOUNT, MapError, MemoryFault, MemoryTotals, NSFS_MAGIC, Network, NoBacking,
    OVERFLOW_ID, PidNamespace, Process, Region, SetnsOutcome, SpawnError, SpawnedProcess,
    SpawnedThread, Start, Stdio, Stream, SyscallOutcome, System, Thread, Tty, UserMemory,
    UserNamespace, UtsField, VirtualMemory, WriteError, dispatch as linux_dispatch,
    standard_streams,
};
use helios_unix::{FileDescriptor, FileDescriptorEntry, NamespaceKind, NoNetwork, NsFd, Signal};

const EPERM: u64 = 1u64.wrapping_neg();
const ESRCH: u64 = 3u64.wrapping_neg();
const ENOMEM: u64 = 12u64.wrapping_neg();
const EINVAL: u64 = 22u64.wrapping_neg();
const EUSERS_NEG: u64 = EUSERS.wrapping_neg();

const CLONE_FS: u64 = 0x0000_0200;
const CLONE_FILES: u64 = 0x0000_0400;
const CLONE_VM: u64 = 0x0000_0100;
const CLONE_SIGHAND: u64 = 0x0000_0800;
const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_NEWNS: u64 = NamespaceKind::CLONE_NEWNS;
const CLONE_NEWUTS: u64 = NamespaceKind::CLONE_NEWUTS;
const CLONE_NEWIPC: u64 = NamespaceKind::CLONE_NEWIPC;
const CLONE_NEWUSER: u64 = NamespaceKind::CLONE_NEWUSER;
const CLONE_NEWPID: u64 = NamespaceKind::CLONE_NEWPID;
const CLONE_NEWNET: u64 = NamespaceKind::CLONE_NEWNET;
const SIGCHLD: u64 = 17;
const SIGTERM: u64 = 15;
const SIGKILL: u64 = 9;
const SIGUSR1: u64 = 10;

// x86-64 syscall numbers.
const NR_GETPID_X86: u64 = 39;
const NR_GETPPID_X86: u64 = 110;
const NR_CLONE_X86: u64 = 56;
const NR_WAIT4_X86: u64 = 61;
const NR_KILL_X86: u64 = 62;
const NR_GETUID_X86: u64 = 102;
const NR_GETGID_X86: u64 = 104;
const NR_SETUID_X86: u64 = 105;
const NR_SETGID_X86: u64 = 106;
const NR_GETEUID_X86: u64 = 107;
const NR_GETEGID_X86: u64 = 108;
const NR_SETGROUPS_X86: u64 = 116;
const NR_SYSLOG_X86: u64 = 103;
const NR_FSTATFS_X86: u64 = 138;
const NR_PIVOT_ROOT_X86: u64 = 155;
const NR_MOUNT_X86: u64 = 165;
const NR_UMOUNT2_X86: u64 = 166;
const NR_SETHOSTNAME_X86: u64 = 170;
const NR_CLOCK_SETTIME_X86: u64 = 227;
const NR_UNSHARE_X86: u64 = 272;
const NR_SETNS_X86: u64 = 308;
const NR_RT_SIGACTION_X86: u64 = 13;
const NR_PIDFD_OPEN_X86: u64 = 434;

// aarch64 syscall numbers.
const NR_UMOUNT2_ARM: u64 = 39;
const NR_MOUNT_ARM: u64 = 40;
const NR_PIVOT_ROOT_ARM: u64 = 41;
const NR_UNSHARE_ARM: u64 = 97;
const NR_SETNS_ARM: u64 = 268;

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("namespace test future must complete synchronously"),
    }
}

/// Simple flat byte-addressed memory for syscall tests.
struct FlatMemory {
    base: u64,
    bytes: Vec<u8>,
}

impl FlatMemory {
    fn new() -> Self {
        Self {
            base: 0x10_0000,
            bytes: vec![0u8; 65_536],
        }
    }

    fn write_cstr(&mut self, offset: usize, text: &str) -> u64 {
        let mut raw = text.as_bytes().to_vec();
        raw.push(0);
        self.bytes[offset..offset + raw.len()].copy_from_slice(&raw);
        self.base + offset as u64
    }

    fn write_bytes(&mut self, offset: usize, data: &[u8]) -> u64 {
        self.bytes[offset..offset + data.len()].copy_from_slice(data);
        self.base + offset as u64
    }

    fn read_i64(&self, offset: usize) -> i64 {
        i64::from_le_bytes(self.bytes[offset..offset + 8].try_into().unwrap())
    }

    fn read_i32(&self, offset: usize) -> i32 {
        i32::from_le_bytes(self.bytes[offset..offset + 4].try_into().unwrap())
    }
}

impl UserMemory for FlatMemory {
    async fn read(&self, addr: u64, dst: &mut [u8]) -> Result<(), MemoryFault> {
        let off = addr.checked_sub(self.base).ok_or(MemoryFault)? as usize;
        let end = off.checked_add(dst.len()).ok_or(MemoryFault)?;
        if end > self.bytes.len() {
            return Err(MemoryFault);
        }
        dst.copy_from_slice(&self.bytes[off..end]);
        Ok(())
    }

    async fn check_writable(&self, addr: u64, len: usize) -> Result<(), MemoryFault> {
        let off = addr.checked_sub(self.base).ok_or(MemoryFault)? as usize;
        let end = off.checked_add(len).ok_or(MemoryFault)?;
        if end > self.bytes.len() {
            return Err(MemoryFault);
        }
        Ok(())
    }

    async fn write(&mut self, addr: u64, src: &[u8]) -> Result<(), MemoryFault> {
        let off = addr.checked_sub(self.base).ok_or(MemoryFault)? as usize;
        let end = off.checked_add(src.len()).ok_or(MemoryFault)?;
        if end > self.bytes.len() {
            return Err(MemoryFault);
        }
        self.bytes[off..end].copy_from_slice(src);
        Ok(())
    }

    async fn atomic_load_u32(&self, addr: u64) -> Result<u32, MemoryFault> {
        let mut buf = [0u8; 4];
        self.read(addr, &mut buf).await?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_atomic_load_u32(&self, addr: u64) -> Result<Option<u32>, MemoryFault> {
        let off = addr.checked_sub(self.base).ok_or(MemoryFault)? as usize;
        if off + 4 > self.bytes.len() {
            return Err(MemoryFault);
        }
        Ok(Some(u32::from_le_bytes(
            self.bytes[off..off + 4].try_into().unwrap(),
        )))
    }

    async fn atomic_store_u32(&mut self, addr: u64, val: u32) -> Result<(), MemoryFault> {
        self.write(addr, &val.to_le_bytes()).await
    }

    async fn atomic_compare_exchange_u32(
        &mut self,
        addr: u64,
        expected: u32,
        desired: u32,
    ) -> Result<Result<u32, u32>, MemoryFault> {
        let cur = self.atomic_load_u32(addr).await?;
        if cur == expected {
            self.atomic_store_u32(addr, desired).await?;
            Ok(Ok(cur))
        } else {
            Ok(Err(cur))
        }
    }
}

impl VirtualMemory for FlatMemory {
    fn lowest_address(&self) -> u64 {
        self.base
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

#[derive(Default)]
struct SharedHost {
    users: BTreeMap<u64, UserNamespace>,
    pids: BTreeMap<u64, PidNamespace>,
    utss: BTreeMap<u64, (UserNamespace, UtsField)>,
    process_users: BTreeMap<(u64, u32), UserNamespace>,
    process_pids: BTreeMap<(u64, u32), PidNamespace>,
    mount_log: Vec<(Option<String>, String, Option<String>, u64)>,
    umount_log: Vec<(String, u64)>,
    pivot_log: Vec<(String, String)>,
    unshare_log: Vec<u64>,
    next_uts_id: u64,
}

struct TestThreads {
    spawned_children: Vec<SpawnedProcess<NoBacking>>,
    spawned_threads: Vec<(Process<NoBacking>, SpawnedThread)>,
}

impl TestThreads {
    fn new() -> Self {
        Self {
            spawned_children: Vec::new(),
            spawned_threads: Vec::new(),
        }
    }
}

struct TestPlatform {
    host: Arc<Mutex<SharedHost>>,
    uts_id: u64,
    allow_wall_clock: bool,
    allow_syslog: bool,
    threads: TestThreads,
}

impl TestPlatform {
    fn new(root_user: &UserNamespace, root_pid: &PidNamespace) -> Self {
        let mut host = SharedHost {
            next_uts_id: 1,
            ..SharedHost::default()
        };
        host.users.insert(root_user.id(), root_user.clone());
        host.pids.insert(root_pid.id(), root_pid.clone());
        let uts_id = host.next_uts_id;
        host.next_uts_id += 1;
        host.utss.insert(
            uts_id,
            (root_user.clone(), UtsField::from_bytes(b"host").unwrap()),
        );
        Self {
            host: Arc::new(Mutex::new(host)),
            uts_id,
            allow_wall_clock: true,
            allow_syslog: true,
            threads: TestThreads::new(),
        }
    }

    fn derive_for_child(&self, child: &SpawnedProcess<NoBacking>) -> Self {
        let mut host = self.host.lock().unwrap();
        let child_user = child.child.user_ns();
        let child_pid_ns = child.child.pid_namespace().clone();
        host.users.insert(child_user.id(), child_user.clone());
        host.pids.insert(child_pid_ns.id(), child_pid_ns.clone());
        for (ns, pid_in_ns) in child.child.pid_chain() {
            host.process_users
                .insert((ns.id(), pid_in_ns.get()), child_user.clone());
            host.process_pids
                .insert((ns.id(), pid_in_ns.get()), child_pid_ns.clone());
        }
        let uts_id = if child.clone_ns_flags & CLONE_NEWUTS != 0 {
            let cur = host.utss[&self.uts_id].1;
            let id = host.next_uts_id;
            host.next_uts_id += 1;
            host.utss.insert(id, (child_user, cur));
            id
        } else {
            self.uts_id
        };
        drop(host);
        Self {
            host: self.host.clone(),
            uts_id,
            allow_wall_clock: self.allow_wall_clock,
            allow_syslog: self.allow_syslog,
            threads: TestThreads::new(),
        }
    }
}

impl Stdio for TestPlatform {
    async fn write(&mut self, _: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
        Ok(bytes.len())
    }
    async fn read_input(&mut self, _: usize) -> Result<bytes::Bytes, Denied> {
        Ok(bytes::Bytes::new())
    }
}

impl Tty for TestPlatform {}

impl Filesystem<NoBacking> for TestPlatform {
    async fn mount(
        &mut self,
        source: Option<&str>,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        _data: Option<&str>,
        _cwd: &str,
        creds: &Credentials,
        user_ns: &UserNamespace,
    ) -> Result<(), FsOpError> {
        if !user_ns.ns_capable(creds, user_ns, CAP_SYS_ADMIN) {
            return Err(FsOpError::PermissionDenied);
        }
        self.host.lock().unwrap().mount_log.push((
            source.map(String::from),
            String::from(target),
            fstype.map(String::from),
            flags,
        ));
        Ok(())
    }

    async fn umount2(
        &mut self,
        target: &str,
        flags: u64,
        _cwd: &str,
        creds: &Credentials,
        user_ns: &UserNamespace,
    ) -> Result<(), FsOpError> {
        if !user_ns.ns_capable(creds, user_ns, CAP_SYS_ADMIN) {
            return Err(FsOpError::PermissionDenied);
        }
        self.host
            .lock()
            .unwrap()
            .umount_log
            .push((String::from(target), flags));
        Ok(())
    }

    async fn pivot_root(
        &mut self,
        new_root: &str,
        put_old: &str,
        _cwd: &str,
        creds: &Credentials,
        user_ns: &UserNamespace,
    ) -> Result<(), FsOpError> {
        if !user_ns.ns_capable(creds, user_ns, CAP_SYS_ADMIN) {
            return Err(FsOpError::PermissionDenied);
        }
        self.host
            .lock()
            .unwrap()
            .pivot_log
            .push((String::from(new_root), String::from(put_old)));
        Ok(())
    }
}

impl Clock for TestPlatform {
    fn now_nanos(&self) -> u64 {
        1_000_000_000
    }
    async fn sleep_until(&self, _: u64) {}
}

impl Drm<NoBacking> for TestPlatform {}
impl helios_linux::syscall::UnixBridge<NoBacking> for TestPlatform {}

impl System for TestPlatform {
    fn realtime_nanos(&self) -> u64 {
        1_000_000_000
    }
    fn cpu_nanos(&self) -> u64 {
        0
    }
    fn process_count(&self) -> u32 {
        1
    }
    fn set_realtime_nanos(&mut self, _: u64) -> Result<(), Denied> {
        if self.allow_wall_clock {
            Ok(())
        } else {
            Err(Denied)
        }
    }
    fn syslog_check_authority(&self) -> Result<(), Denied> {
        if self.allow_syslog {
            Ok(())
        } else {
            Err(Denied)
        }
    }
    fn syslog_read(&mut self, _: bool, _: bool, _: usize) -> Result<Vec<u8>, Denied> {
        if self.allow_syslog {
            Ok(b"ok".to_vec())
        } else {
            Err(Denied)
        }
    }
    fn processor_count(&self) -> u32 {
        2
    }
    fn fill_random(&mut self, output: &mut [u8]) {
        output.fill(0x5a);
    }
    fn memory(&self) -> MemoryTotals {
        MemoryTotals {
            total_bytes: 64 * 1024 * 1024,
            free_bytes: 32 * 1024 * 1024,
        }
    }
    fn kernel_version(&self) -> &str {
        "#1 Helios"
    }
    fn hostname(&self) -> UtsField {
        self.host.lock().unwrap().utss[&self.uts_id].1
    }
    fn set_hostname(&mut self, name: UtsField) -> Result<(), Denied> {
        self.host
            .lock()
            .unwrap()
            .utss
            .get_mut(&self.uts_id)
            .unwrap()
            .1 = name;
        Ok(())
    }
    fn can_set_uts(&self, creds: &Credentials, user_ns: &UserNamespace) -> bool {
        let host = self.host.lock().unwrap();
        let owner_ns = &host.utss[&self.uts_id].0;
        user_ns.ns_capable(creds, owner_ns, CAP_SYS_ADMIN)
    }
    fn unshare_namespaces(
        &mut self,
        flags: u64,
        effective_user_ns: &UserNamespace,
        new_pid_for_children: Option<&PidNamespace>,
    ) -> Result<(), u64> {
        let mut host = self.host.lock().unwrap();
        host.unshare_log.push(flags);
        if flags & CLONE_NEWUSER != 0 {
            host.users
                .insert(effective_user_ns.id(), effective_user_ns.clone());
        }
        if let Some(pid_ns) = new_pid_for_children {
            host.pids.insert(pid_ns.id(), pid_ns.clone());
        }
        if flags & CLONE_NEWUTS != 0 {
            let cur = host.utss[&self.uts_id].1;
            let id = host.next_uts_id;
            host.next_uts_id += 1;
            host.utss.insert(id, (effective_user_ns.clone(), cur));
            self.uts_id = id;
        }
        Ok(())
    }
    fn setns_namespace(
        &mut self,
        kind: NamespaceKind,
        ns_id: u64,
        caller_creds: &Credentials,
        caller_user_ns: &UserNamespace,
        caller_pid_ns: &PidNamespace,
    ) -> Result<SetnsOutcome, u64> {
        let host = self.host.lock().unwrap();
        match kind {
            NamespaceKind::User => {
                let target = host.users.get(&ns_id).cloned().ok_or(22u64)?;
                if target.id() == caller_user_ns.id() {
                    return Err(22);
                }
                if !caller_user_ns.ns_capable(caller_creds, &target, CAP_SYS_ADMIN) {
                    return Err(1);
                }
                Ok(SetnsOutcome::User(target))
            }
            NamespaceKind::Pid => {
                let target = host.pids.get(&ns_id).cloned().ok_or(22u64)?;
                if !caller_user_ns.ns_capable(caller_creds, target.user_ns(), CAP_SYS_ADMIN) {
                    return Err(1);
                }
                if !caller_pid_ns.is_ancestor_or_same(&target) {
                    return Err(22);
                }
                Ok(SetnsOutcome::Pid(target))
            }
            NamespaceKind::Uts => {
                let (owner, _) = host.utss.get(&ns_id).ok_or(22u64)?;
                if !caller_user_ns.ns_capable(caller_creds, owner, CAP_SYS_ADMIN) {
                    return Err(1);
                }
                self.uts_id = ns_id;
                Ok(SetnsOutcome::Applied)
            }
            _ => Ok(SetnsOutcome::Applied),
        }
    }
    fn setns_pidfd(
        &mut self,
        pid_ns_id: u64,
        pid: NonZeroU32,
        nstype: u64,
        caller_creds: &Credentials,
        caller_user_ns: &UserNamespace,
        caller_pid_ns: &PidNamespace,
    ) -> Result<SetnsOutcome, u64> {
        let host = self.host.lock().unwrap();
        let target_user = host
            .process_users
            .get(&(pid_ns_id, pid.get()))
            .cloned()
            .ok_or(3u64)?;
        let target_pid = host
            .process_pids
            .get(&(pid_ns_id, pid.get()))
            .cloned()
            .ok_or(3u64)?;
        let mut out_user = None;
        let mut out_pid = None;
        if nstype & CLONE_NEWUSER != 0 {
            if !caller_user_ns.ns_capable(caller_creds, &target_user, CAP_SYS_ADMIN) {
                return Err(1);
            }
            out_user = Some(target_user);
        }
        if nstype & CLONE_NEWPID != 0 {
            if !caller_pid_ns.is_ancestor_or_same(&target_pid) {
                return Err(22);
            }
            out_pid = Some(target_pid);
        }
        Ok(SetnsOutcome::Multiple {
            user: out_user,
            pid: out_pid,
        })
    }
}

impl Network<NoNetwork> for TestPlatform {
    fn to_ip(&self, address: core::convert::Infallible) -> IpAddr {
        match address {}
    }
    fn encode_ip(&self, _: IpAddr) -> core::convert::Infallible {
        unreachable!("NoNetwork has no addresses")
    }
}

impl Thread<NoBacking> for TestThreads {
    fn thread_pointer(&self) -> u64 {
        0
    }
    fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
        Ok(())
    }
    fn spawn_thread(
        &mut self,
        child: Process<NoBacking>,
        state: SpawnedThread,
    ) -> Result<(), SpawnError> {
        self.spawned_threads.push((child, state));
        Ok(())
    }
    async fn spawn_process(&mut self, state: SpawnedProcess<NoBacking>) -> Result<(), SpawnError> {
        self.spawned_children.push(state);
        Ok(())
    }
}

fn call_sys(
    proc: &mut Process<NoBacking>,
    mem: &mut FlatMemory,
    plat: &mut TestPlatform,
    number: u64,
    arguments: [u64; 6],
) -> u64 {
    let mut threads = core::mem::replace(&mut plat.threads, TestThreads::new());
    let outcome = block_on(linux_dispatch(
        proc,
        Call { number, arguments },
        mem,
        &mut threads,
        plat,
    ));
    plat.threads = threads;
    match outcome {
        ControlFlow::Continue(SyscallOutcome::Return(v)) => v,
        other => panic!("unexpected syscall outcome for #{number}: {other:?}"),
    }
}

fn make_root_process(
    abi: Abi,
    creds: Credentials,
    authority_cap_ceiling: u64,
) -> (
    Process<NoBacking>,
    PidNamespace,
    UserNamespace,
    TestPlatform,
) {
    let root_user = UserNamespace::new_root(authority_cap_ceiling);
    let root_pid = PidNamespace::new_with_user_ns(root_user.clone());
    let pid = root_pid.allocate_process().expect("root pid 1");
    let plat = TestPlatform::new(&root_user, &root_pid);
    let proc = Process::<NoBacking>::with_descriptors(
        abi,
        pid,
        0x20_0000,
        standard_streams::<NoBacking>(),
        Start {
            credentials: creds,
            pids: Some(root_pid.clone()),
            user_ns: Some(root_user.clone()),
            ..Start::default()
        },
    );
    (proc, root_pid, root_user, plat)
}

#[test]
fn user_ns_depth_cap_32_and_eusers_at_33() {
    let creds = Credentials::for_ids(1000, 1000, Vec::new());
    let (mut proc, _root_pid, _root_user, mut plat) =
        make_root_process(Abi::X86_64, creds.clone(), CAP_FULL_SET);
    let mut mem = FlatMemory::new();

    for expected_depth in 1..=MAX_USERNS_DEPTH {
        let parent_ns = proc.user_ns();
        let rc = call_sys(
            &mut proc,
            &mut mem,
            &mut plat,
            NR_UNSHARE_X86,
            [CLONE_NEWUSER, 0, 0, 0, 0, 0],
        );
        assert_eq!(rc, 0, "depth {expected_depth} must succeed");
        let child_ns = proc.user_ns();
        assert_eq!(child_ns.level(), expected_depth);

        if expected_depth == 1 {
            // Linux `create_user_ns`: nesting another userns before mapping
            // uid/gid in the current userns fails with -EPERM.
            assert_eq!(
                call_sys(
                    &mut proc,
                    &mut mem,
                    &mut plat,
                    NR_UNSHARE_X86,
                    [CLONE_NEWUSER, 0, 0, 0, 0, 0]
                ),
                EPERM
            );
        }

        // Map caller's UID/GID inside the new userns so the next nesting level
        // has a valid owner UID/GID in its parent userns.
        let parent_uid = parent_ns.map_uid_from_root(creds.user.effective).unwrap();
        let parent_gid = parent_ns.map_gid_from_root(creds.group.effective).unwrap();
        let uid_line = format!("0 {parent_uid} 1\n");
        let gid_line = format!("0 {parent_gid} 1\n");
        child_ns
            .write_setgroups(b"deny\n", &creds, &parent_ns)
            .expect("deny setgroups");
        child_ns
            .write_uid_map(uid_line.as_bytes(), &creds, &parent_ns)
            .expect("uid_map");
        child_ns
            .write_gid_map(gid_line.as_bytes(), &creds, &parent_ns)
            .expect("gid_map");
    }

    // Depth 33 MUST fail with -EUSERS.
    let overflow = call_sys(
        &mut proc,
        &mut mem,
        &mut plat,
        NR_UNSHARE_X86,
        [CLONE_NEWUSER, 0, 0, 0, 0, 0],
    );
    assert_eq!(overflow, EUSERS_NEG);
    assert_eq!(proc.user_ns().level(), MAX_USERNS_DEPTH);

    // clone(CLONE_NEWUSER) at depth 32 also fails with -EUSERS.
    let clone_overflow = call_sys(
        &mut proc,
        &mut mem,
        &mut plat,
        NR_CLONE_X86,
        [CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0, 0],
    );
    assert_eq!(clone_overflow, EUSERS_NEG);
}

#[test]
fn user_ns_uid_gid_map_setgroups_and_id_translation() {
    let creds = Credentials::for_ids(1000, 1000, Vec::new());
    let (mut proc, _root_pid, root_user, mut plat) =
        make_root_process(Abi::X86_64, creds.clone(), CAP_FULL_SET);
    let mut mem = FlatMemory::new();

    // Unprivileged user creates a child user namespace.
    assert_eq!(
        call_sys(
            &mut proc,
            &mut mem,
            &mut plat,
            NR_UNSHARE_X86,
            [CLONE_NEWUSER, 0, 0, 0, 0, 0]
        ),
        0
    );
    let child_user_ns = proc.user_ns();
    assert_eq!(child_user_ns.level(), 1);

    // Before uid_map/gid_map is written, getuid/getgid return OVERFLOW_ID (65534).
    assert_eq!(
        call_sys(&mut proc, &mut mem, &mut plat, NR_GETUID_X86, [0; 6]),
        u64::from(OVERFLOW_ID)
    );
    assert_eq!(
        call_sys(&mut proc, &mut mem, &mut plat, NR_GETEUID_X86, [0; 6]),
        u64::from(OVERFLOW_ID)
    );
    assert_eq!(
        call_sys(&mut proc, &mut mem, &mut plat, NR_GETGID_X86, [0; 6]),
        u64::from(OVERFLOW_ID)
    );
    assert_eq!(
        call_sys(&mut proc, &mut mem, &mut plat, NR_GETEGID_X86, [0; 6]),
        u64::from(OVERFLOW_ID)
    );

    // Unprivileged gid_map write BEFORE setgroups="deny" MUST fail with EPERM.
    assert_eq!(
        child_user_ns.write_gid_map(b"0 1000 1\n", &creds, &root_user),
        Err(1)
    );

    // Write setgroups="deny".
    child_user_ns
        .write_setgroups(b"deny\n", &creds, &root_user)
        .expect("setgroups deny");
    // Re-enabling allow after deny MUST fail with EPERM.
    assert_eq!(
        child_user_ns.write_setgroups(b"allow\n", &creds, &root_user),
        Err(1)
    );

    // Multi-entry map without parent CAP_SETUID fails; single-entry self-map succeeds.
    assert_eq!(
        child_user_ns.write_uid_map(b"0 1000 2\n", &creds, &root_user),
        Err(1)
    );
    child_user_ns
        .write_uid_map(b"0 1000 1\n", &creds, &root_user)
        .expect("single self uid_map");
    // Second write to uid_map MUST fail with EPERM (single-write rule).
    assert_eq!(
        child_user_ns.write_uid_map(b"0 1000 1\n", &creds, &root_user),
        Err(1)
    );

    // Single-entry self gid_map succeeds now that setgroups is denied.
    child_user_ns
        .write_gid_map(b"0 1000 1\n", &creds, &root_user)
        .expect("single self gid_map");

    // Now getuid/getgid/geteuid/getegid report 0 inside the child userns!
    assert_eq!(
        call_sys(&mut proc, &mut mem, &mut plat, NR_GETUID_X86, [0; 6]),
        0
    );
    assert_eq!(
        call_sys(&mut proc, &mut mem, &mut plat, NR_GETEUID_X86, [0; 6]),
        0
    );
    assert_eq!(
        call_sys(&mut proc, &mut mem, &mut plat, NR_GETGID_X86, [0; 6]),
        0
    );
    assert_eq!(
        call_sys(&mut proc, &mut mem, &mut plat, NR_GETEGID_X86, [0; 6]),
        0
    );

    // setuid(0) succeeds, setuid(1) (unmapped) fails with -EINVAL.
    assert_eq!(
        call_sys(
            &mut proc,
            &mut mem,
            &mut plat,
            NR_SETUID_X86,
            [0, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        call_sys(
            &mut proc,
            &mut mem,
            &mut plat,
            NR_SETUID_X86,
            [1, 0, 0, 0, 0, 0]
        ),
        EINVAL
    );
    assert_eq!(
        call_sys(
            &mut proc,
            &mut mem,
            &mut plat,
            NR_SETGID_X86,
            [1, 0, 0, 0, 0, 0]
        ),
        EINVAL
    );

    // setgroups(2) syscall MUST fail with -EPERM when setgroups is denied.
    let grp_ptr = mem.write_bytes(0, &0u32.to_le_bytes());
    assert_eq!(
        call_sys(
            &mut proc,
            &mut mem,
            &mut plat,
            NR_SETGROUPS_X86,
            [1, grp_ptr, 0, 0, 0, 0]
        ),
        EPERM
    );
}

#[test]
fn user_ns_security_proof_nested_uid0_cannot_exceed_root_authority() {
    // Root container has a restricted ProcessAuthority ceiling: ONLY CAP_SYS_ADMIN
    // and CAP_KILL (NO CAP_SYS_TIME, NO CAP_NET_ADMIN).
    let restricted_ceiling = (1u64 << CAP_SYS_ADMIN) | (1u64 << CAP_KILL);
    let unpriv_creds = Credentials::for_ids(1000, 1000, Vec::new());
    let (mut parent, root_pid, root_user, mut plat) =
        make_root_process(Abi::X86_64, unpriv_creds.clone(), restricted_ceiling);
    let mut mem = FlatMemory::new();

    // Clone a child into a new user namespace (nested uid 0 inside child).
    let child_pid = call_sys(
        &mut parent,
        &mut mem,
        &mut plat,
        NR_CLONE_X86,
        [CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0, 0],
    );
    assert!(child_pid > 1);
    let spawned = plat.threads.spawned_children.pop().expect("child spawned");
    let mut child_plat = plat.derive_for_child(&spawned);
    let mut child = spawned.child;

    // Map child uid 0 -> 1000.
    let child_user = child.user_ns();
    child_user
        .write_setgroups(b"deny", &unpriv_creds, &root_user)
        .unwrap();
    child_user
        .write_uid_map(b"0 1000 1", &unpriv_creds, &root_user)
        .unwrap();
    child_user
        .write_gid_map(b"0 1000 1", &unpriv_creds, &root_user)
        .unwrap();
    assert_eq!(
        call_sys(&mut child, &mut mem, &mut child_plat, NR_GETUID_X86, [0; 6]),
        0
    );

    // 1. Capabilities in child userns are ALWAYS intersected with root ceiling:
    //    CAP_SYS_ADMIN is within ceiling -> allowed inside child userns,
    //    CAP_NET_ADMIN & CAP_SYS_TIME are outside ceiling -> NEVER granted!
    let child_creds = child.credentials_handle().lock().clone();
    assert!(child_user.ns_capable(&child_creds, &child_user, CAP_SYS_ADMIN));
    assert!(!child_user.ns_capable(&child_creds, &child_user, CAP_NET_ADMIN));
    assert!(!child_user.ns_capable(&child_creds, &child_user, CAP_SYS_TIME));
    assert!(!child_user.ns_capable(&child_creds, &root_user, CAP_SYS_ADMIN));
    assert!(!child_user.root_capable(&child_creds, CAP_SYS_ADMIN));

    // 2. Host clock_settime MUST be refused with -EPERM even though platform
    //    allow_wall_clock is true (nested userns can NEVER set host clock).
    let ts_ptr = mem.write_bytes(0, &[0u8; 16]);
    assert_eq!(
        call_sys(
            &mut child,
            &mut mem,
            &mut child_plat,
            NR_CLOCK_SETTIME_X86,
            [0, ts_ptr, 0, 0, 0, 0]
        ),
        EPERM
    );

    // 3. Host syslog (SYSLOG_ACTION_READ_ALL = 3) MUST be refused with -EPERM.
    let buf_ptr = mem.base + 256;
    assert_eq!(
        call_sys(
            &mut child,
            &mut mem,
            &mut child_plat,
            NR_SYSLOG_X86,
            [3, buf_ptr, 64, 0, 0, 0]
        ),
        EPERM
    );

    // 4. Child uid 0 in child userns CANNOT mutate parent UTS namespace
    //    (owned by root_user, not child_user).
    let host_ptr = mem.write_cstr(512, "pwned");
    assert_eq!(
        call_sys(
            &mut child,
            &mut mem,
            &mut child_plat,
            NR_SETHOSTNAME_X86,
            [host_ptr, 5, 0, 0, 0, 0]
        ),
        EPERM
    );

    // 5. Child uid 0 in child userns CANNOT signal a different-UID process in
    //    root userns (even with CAP_KILL in child userns).
    let other_root_pid = root_pid.allocate_process().unwrap();
    let other_creds = Credentials::for_ids(2000, 2000, Vec::new());
    let _other = Process::<NoBacking>::with_descriptors(
        Abi::X86_64,
        other_root_pid,
        0x20_0000,
        standard_streams::<NoBacking>(),
        Start {
            credentials: other_creds,
            pids: Some(root_pid.clone()),
            user_ns: Some(root_user.clone()),
            ..Start::default()
        },
    );
    assert_eq!(
        call_sys(
            &mut child,
            &mut mem,
            &mut child_plat,
            NR_KILL_X86,
            [u64::from(other_root_pid.get()), SIGTERM, 0, 0, 0, 0]
        ),
        EPERM
    );
}

#[test]
fn pid_ns_clone_newpid_and_unshare_newpid_hierarchy() {
    let root_creds = Credentials::root();
    let (mut parent, root_pid, _root_user, mut plat) =
        make_root_process(Abi::X86_64, root_creds, CAP_FULL_SET);
    let mut mem = FlatMemory::new();

    // 1. clone(CLONE_NEWPID): child sees PID 1 and PPID 0, parent sees ancestor PID >= 2.
    let child_ancestor_pid = call_sys(
        &mut parent,
        &mut mem,
        &mut plat,
        NR_CLONE_X86,
        [CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0, 0],
    );
    assert!(child_ancestor_pid >= 2);
    let spawned = plat.threads.spawned_children.pop().expect("child spawned");
    assert!(spawned.entered_new_pid_ns);
    let mut child_plat = plat.derive_for_child(&spawned);
    let mut child = spawned.child;

    assert_eq!(
        call_sys(&mut child, &mut mem, &mut child_plat, NR_GETPID_X86, [0; 6]),
        1
    );
    assert_eq!(
        call_sys(
            &mut child,
            &mut mem,
            &mut child_plat,
            NR_GETPPID_X86,
            [0; 6]
        ),
        0
    );
    assert_eq!(child.pid_namespace().level(), 1);
    assert_eq!(
        child.pid_in_namespace(root_pid.id()).unwrap().get() as u64,
        child_ancestor_pid
    );

    // Descendant CANNOT see parent's PID in its own PID namespace (ESRCH on kill(parent_pid)).
    // Note: parent has PID 1 in root_pid, while child itself is PID 1 in child_pid_ns.
    // Spawn a sibling in root_pid (e.g. PID 3) and verify child cannot see it!
    let sibling_pid = call_sys(
        &mut parent,
        &mut mem,
        &mut plat,
        NR_CLONE_X86,
        [SIGCHLD, 0, 0, 0, 0, 0],
    );
    assert!(sibling_pid > child_ancestor_pid);
    assert_eq!(
        call_sys(
            &mut child,
            &mut mem,
            &mut child_plat,
            NR_KILL_X86,
            [sibling_pid, 0, 0, 0, 0, 0]
        ),
        ESRCH
    );

    // 2. unshare(CLONE_NEWPID): parent's own PID stays 1, but its next child enters a new PID ns as PID 1.
    assert_eq!(
        call_sys(
            &mut parent,
            &mut mem,
            &mut plat,
            NR_UNSHARE_X86,
            [CLONE_NEWPID, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        call_sys(&mut parent, &mut mem, &mut plat, NR_GETPID_X86, [0; 6]),
        1
    );
    assert_eq!(parent.pid_ns_for_children().level(), 1);

    let unshared_child_ancestor = call_sys(
        &mut parent,
        &mut mem,
        &mut plat,
        NR_CLONE_X86,
        [SIGCHLD, 0, 0, 0, 0, 0],
    );
    assert!(unshared_child_ancestor > sibling_pid);
    let spawned2 = plat.threads.spawned_children.pop().expect("second child");
    assert!(spawned2.entered_new_pid_ns);
    assert_eq!(spawned2.child.pid().get(), 1);
    assert_eq!(
        spawned2.child.pid_namespace().id(),
        parent.pid_ns_for_children().id()
    );

    // Parent can reap child 1 via wait4 using child's ancestor PID once child exits.
    child
        .pid_namespace()
        .mark_exited(child.pid(), helios_unix::ChildTermination::Exited(42));
    let wstatus_ptr = mem.base + 1024;
    let reaped = call_sys(
        &mut parent,
        &mut mem,
        &mut plat,
        NR_WAIT4_X86,
        [child_ancestor_pid, wstatus_ptr, 0, 0, 0, 0],
    );
    assert_eq!(reaped, child_ancestor_pid);
    let wstatus = mem.read_i32(1024);
    assert_eq!((wstatus >> 8) & 0xff, 42);
}

#[test]
fn pid_ns_init_signal_unkillable_and_exit_zaps_subtree_and_marks_dead() {
    let root_creds = Credentials::root();
    let (mut parent, _root_pid, _root_user, mut plat) =
        make_root_process(Abi::X86_64, root_creds, CAP_FULL_SET);
    let mut mem = FlatMemory::new();

    // Create child PID namespace with child PID 1.
    let child_ancestor_pid = call_sys(
        &mut parent,
        &mut mem,
        &mut plat,
        NR_CLONE_X86,
        [CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0, 0],
    );
    let spawned_init = plat.threads.spawned_children.pop().expect("child init");
    let mut init_plat = plat.derive_for_child(&spawned_init);
    let mut child_init = spawned_init.child;
    let child_pid_ns = child_init.pid_namespace().clone();

    // Child PID 1 forks a grandchild (PID 2 inside child PID ns).
    let grandchild_pid = call_sys(
        &mut child_init,
        &mut mem,
        &mut init_plat,
        NR_CLONE_X86,
        [SIGCHLD, 0, 0, 0, 0, 0],
    );
    assert_eq!(grandchild_pid, 2);
    let spawned_gc = init_plat
        .threads
        .spawned_children
        .pop()
        .expect("grandchild");
    let mut gc_plat = init_plat.derive_for_child(&spawned_gc);
    let mut grandchild = spawned_gc.child;

    // Grandchild sends unhandled SIGTERM and SIGKILL to child PID 1:
    // Linux SIGNAL_UNKILLABLE drops unhandled signals from inside the same PID ns!
    assert_eq!(
        call_sys(
            &mut grandchild,
            &mut mem,
            &mut gc_plat,
            NR_KILL_X86,
            [1, SIGTERM, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        call_sys(
            &mut grandchild,
            &mut mem,
            &mut gc_plat,
            NR_KILL_X86,
            [1, SIGKILL, 0, 0, 0, 0]
        ),
        0
    );
    assert!(
        !child_init.thread_signals().has_deliverable_signal(),
        "child PID 1 must ignore unhandled SIGTERM/SIGKILL from inside its PID ns"
    );

    // Installing a custom handler for SIGUSR1 allows SIGUSR1 from inside the ns.
    let mut sa = [0u8; 32];
    sa[0..8].copy_from_slice(&0x401000u64.to_le_bytes()); // sa_handler
    let sa_ptr = mem.write_bytes(0, &sa);
    assert_eq!(
        call_sys(
            &mut child_init,
            &mut mem,
            &mut init_plat,
            NR_RT_SIGACTION_X86,
            [SIGUSR1, sa_ptr, 0, 8, 0, 0]
        ),
        0
    );
    assert_eq!(
        call_sys(
            &mut grandchild,
            &mut mem,
            &mut gc_plat,
            NR_KILL_X86,
            [1, SIGUSR1, 0, 0, 0, 0]
        ),
        0
    );
    assert!(
        child_init.thread_signals().has_deliverable_signal(),
        "child PID 1 must receive signals with an installed handler"
    );

    // Ancestor sends SIGKILL to child PID 1 -> forced delivery succeeds!
    assert_eq!(
        call_sys(
            &mut parent,
            &mut mem,
            &mut plat,
            NR_KILL_X86,
            [child_ancestor_pid, SIGKILL, 0, 0, 0, 0]
        ),
        0
    );
    assert!(
        child_init
            .thread_signals()
            .pending_set()
            .contains(Signal::SIGKILL)
    );

    // When child PID 1 exits, all descendants (grandchild PID 2) get force-killed
    // and the child PID namespace is marked dead so further forks fail with -ENOMEM.
    child_pid_ns.mark_exited(
        child_init.pid(),
        helios_unix::ChildTermination::Signaled(helios_unix::SignalTermination {
            signal: SIGKILL as u8,
            core_dumped: false,
        }),
    );
    assert!(child_pid_ns.is_dead());
    assert!(
        grandchild
            .thread_signals()
            .pending_set()
            .contains(Signal::SIGKILL),
        "grandchild must be force-killed when child PID 1 exits"
    );
    assert_eq!(
        call_sys(
            &mut grandchild,
            &mut mem,
            &mut gc_plat,
            NR_CLONE_X86,
            [SIGCHLD, 0, 0, 0, 0, 0]
        ),
        ENOMEM
    );
}

#[test]
fn unshare_validation_multithreaded_and_combined_user_and_others() {
    let unpriv_creds = Credentials::for_ids(1000, 1000, Vec::new());
    let (mut proc, _root_pid, _root_user, mut plat) =
        make_root_process(Abi::X86_64, unpriv_creds, CAP_FULL_SET);
    let mut mem = FlatMemory::new();

    // Unprivileged unshare(CLONE_NEWNS) without CLONE_NEWUSER fails with -EPERM.
    assert_eq!(
        call_sys(
            &mut proc,
            &mut mem,
            &mut plat,
            NR_UNSHARE_X86,
            [CLONE_NEWNS, 0, 0, 0, 0, 0]
        ),
        EPERM
    );

    // Combined CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS
    // succeeds for an unprivileged single-threaded process (Chromium sandbox pattern!).
    let all_ns = CLONE_NEWUSER
        | CLONE_NEWNS
        | CLONE_NEWPID
        | CLONE_NEWNET
        | CLONE_NEWIPC
        | CLONE_NEWUTS
        | CLONE_FILES
        | CLONE_FS;
    assert_eq!(
        call_sys(
            &mut proc,
            &mut mem,
            &mut plat,
            NR_UNSHARE_X86,
            [all_ns, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(proc.user_ns().level(), 1);
    assert_eq!(proc.pid_ns_for_children().level(), 1);

    // Now the process owns its own UTS namespace inside the child userns, so
    // sethostname succeeds and is isolated from the root UTS namespace!
    let name_ptr = mem.write_cstr(0, "sandbox-uts");
    assert_eq!(
        call_sys(
            &mut proc,
            &mut mem,
            &mut plat,
            NR_SETHOSTNAME_X86,
            [name_ptr, 11, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(plat.hostname().as_bytes(), b"sandbox-uts");

    // Multi-threaded process MUST be rejected for unshare(CLONE_NEWUSER) with -EINVAL.
    let thread_flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    let tid = call_sys(
        &mut proc,
        &mut mem,
        &mut plat,
        NR_CLONE_X86,
        [thread_flags, 0x10_4000, 0, 0, 0, 0],
    );
    assert!(tid > 1);
    assert_eq!(
        call_sys(
            &mut proc,
            &mut mem,
            &mut plat,
            NR_UNSHARE_X86,
            [CLONE_NEWUSER, 0, 0, 0, 0, 0]
        ),
        EINVAL
    );
}

#[test]
fn setns_nsfd_and_pidfd_validation_and_fstatfs_nsfs_magic() {
    let root_creds = Credentials::root();
    let (mut parent, _root_pid, _root_user, mut plat) =
        make_root_process(Abi::X86_64, root_creds, CAP_FULL_SET);
    let mut mem = FlatMemory::new();

    // Clone a child in a new user + PID + UTS namespace.
    let child_pid = call_sys(
        &mut parent,
        &mut mem,
        &mut plat,
        NR_CLONE_X86,
        [
            CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWUTS | SIGCHLD,
            0,
            0,
            0,
            0,
            0,
        ],
    );
    assert!(child_pid >= 2);
    let spawned = plat.threads.spawned_children.pop().unwrap();
    let child_plat = plat.derive_for_child(&spawned);
    let child_pid_ns = spawned.child.pid_namespace().clone();
    let child_user_ns = spawned.child.user_ns();

    // Insert an NsFd pointing to child's PID namespace into parent's descriptor table.
    let ns_fd = parent
        .descriptors_handle()
        .lock()
        .insert_entry(FileDescriptorEntry::new(
            FileDescriptor::NsFd(NsFd::new(NamespaceKind::Pid, child_pid_ns.id())),
            false,
        ))
        .expect("insert nsfd") as u64;

    // fstatfs on NsFd reports NSFS_MAGIC.
    let statfs_ptr = mem.base + 2048;
    assert_eq!(
        call_sys(
            &mut parent,
            &mut mem,
            &mut plat,
            NR_FSTATFS_X86,
            [ns_fd, statfs_ptr, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(mem.read_i64(2048), NSFS_MAGIC);

    // Mismatched nstype fails with -EINVAL.
    assert_eq!(
        call_sys(
            &mut parent,
            &mut mem,
            &mut plat,
            NR_SETNS_X86,
            [ns_fd, CLONE_NEWNET, 0, 0, 0, 0]
        ),
        EINVAL
    );

    // Matching nstype (CLONE_NEWPID) succeeds and updates parent's pid_ns_for_children!
    assert_eq!(
        call_sys(
            &mut parent,
            &mut mem,
            &mut plat,
            NR_SETNS_X86,
            [ns_fd, CLONE_NEWPID, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(parent.pid_ns_for_children().id(), child_pid_ns.id());

    // setns(pidfd, CLONE_NEWUSER | CLONE_NEWPID) switches via pidfd!
    let pidfd = call_sys(
        &mut parent,
        &mut mem,
        &mut plat,
        NR_PIDFD_OPEN_X86,
        [child_pid, 0, 0, 0, 0, 0],
    );
    assert!(pidfd <= i32::MAX as u64);
    // nstype == 0 on pidfd is invalid (-EINVAL).
    assert_eq!(
        call_sys(
            &mut parent,
            &mut mem,
            &mut plat,
            NR_SETNS_X86,
            [pidfd, 0, 0, 0, 0, 0]
        ),
        EINVAL
    );
    assert_eq!(
        call_sys(
            &mut parent,
            &mut mem,
            &mut plat,
            NR_SETNS_X86,
            [pidfd, CLONE_NEWUSER | CLONE_NEWPID, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(parent.user_ns().id(), child_user_ns.id());
    drop(child_plat);
}

#[test]
fn mount_umount2_pivot_root_syscall_dispatch_x86_64_and_aarch64() {
    for (abi, nr_mount, nr_umount2, nr_pivot, nr_unshare, nr_setns) in [
        (
            Abi::X86_64,
            NR_MOUNT_X86,
            NR_UMOUNT2_X86,
            NR_PIVOT_ROOT_X86,
            NR_UNSHARE_X86,
            NR_SETNS_X86,
        ),
        (
            Abi::Aarch64,
            NR_MOUNT_ARM,
            NR_UMOUNT2_ARM,
            NR_PIVOT_ROOT_ARM,
            NR_UNSHARE_ARM,
            NR_SETNS_ARM,
        ),
    ] {
        let (mut proc, _root_pid, _root_user, mut plat) =
            make_root_process(abi, Credentials::root(), CAP_FULL_SET);
        let mut mem = FlatMemory::new();

        assert_eq!(
            call_sys(
                &mut proc,
                &mut mem,
                &mut plat,
                nr_unshare,
                [CLONE_NEWNS, 0, 0, 0, 0, 0]
            ),
            0
        );
        let src = mem.write_cstr(0, "tmpfs");
        let target = mem.write_cstr(64, "/tmp");
        let fstype = mem.write_cstr(128, "tmpfs");
        let put_old = mem.write_cstr(192, "/tmp/old");

        assert_eq!(
            call_sys(
                &mut proc,
                &mut mem,
                &mut plat,
                nr_mount,
                [src, target, fstype, MS_BIND | MS_REMOUNT | MS_RDONLY, 0, 0]
            ),
            0
        );
        assert_eq!(
            call_sys(
                &mut proc,
                &mut mem,
                &mut plat,
                nr_pivot,
                [target, put_old, 0, 0, 0, 0]
            ),
            0
        );
        assert_eq!(
            call_sys(
                &mut proc,
                &mut mem,
                &mut plat,
                nr_umount2,
                [put_old, MNT_DETACH, 0, 0, 0, 0]
            ),
            0
        );
        // Invalid fd on setns returns -EBADF (-9).
        assert_eq!(
            call_sys(
                &mut proc,
                &mut mem,
                &mut plat,
                nr_setns,
                [99, 0, 0, 0, 0, 0]
            ),
            9u64.wrapping_neg()
        );

        let host = plat.host.lock().unwrap();
        assert_eq!(host.mount_log.len(), 1);
        assert_eq!(host.mount_log[0].1, "/tmp");
        assert_eq!(
            host.pivot_log,
            vec![(String::from("/tmp"), String::from("/tmp/old"))]
        );
        assert_eq!(
            host.umount_log,
            vec![(String::from("/tmp/old"), MNT_DETACH)]
        );
    }
}
